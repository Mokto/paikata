use crate::scanners::providers::{Match, Provider, Tool};
use std::{path::Path, time::Instant};
use tree_sitter::Node;

pub(crate) struct Taint;

const SQL: &str = "python-sql-injection";
const PATH: &str = "python-path-traversal";
const TEMPLATE: &str = "python-template-injection";
const RESPONSE: &str = "python-reflected-xss";
const REDIRECT: &str = "python-open-redirect";
const LOG: &str = "python-sensitive-logging";
pub(super) const RULES: &[&str] = &[SQL, PATH, TEMPLATE, RESPONSE, REDIRECT, LOG];

impl Provider for Taint {
    fn tool(&self) -> Tool {
        Tool::Opengrep
    }

    fn policies(&self) -> &'static [&'static str] {
        RULES
    }

    fn selects(&self, path: &Path) -> bool {
        // Opengrep also selects extensionless scripts by shebang.
        path.extension()
            .is_none_or(|e| e.eq_ignore_ascii_case("py") || e.eq_ignore_ascii_case("pyi"))
    }

    fn analyse(&self, path: &Path, src: &[u8], deadline: Instant) -> Option<Vec<Match>> {
        if path.extension().is_none()
            && !src.starts_with(b"#!")
            && !path.file_name()?.as_encoded_bytes().starts_with(b".")
        {
            return Some(vec![]);
        }
        let src = std::str::from_utf8(src).ok()?;
        if src.contains('\0') || Instant::now() >= deadline {
            return None;
        }
        let tree = crate::parsers::tree(src, "py", deadline).ok()?;
        let mut file = File {
            src,
            request: src.contains("evt") || src.contains("event"),
            has_request_name: src.contains("req"),
            shutil: src.contains("shutil"),
            pathlib: src.contains("pathlib"),
            calls: Vec::new(),
        };
        file.collect(tree.root_node(), 0, deadline)?;
        let mut matches = Vec::new();
        for (call, rule) in &file.calls {
            if Instant::now() >= deadline {
                return None;
            }
            // SQL formatting is a source by itself. Logging matches names, not flows.
            if !file.request && !matches!(*rule, SQL | LOG) {
                continue;
            }
            if let Some(node) = file.check(*call, rule)? {
                let point = node.start_position();
                matches.push(Match {
                    start: node.start_byte(),
                    end: node.end_byte(),
                    rule,
                    line: point.row + 1,
                    column: point.column + 1,
                });
            }
        }
        matches.sort_unstable();
        Some(matches)
    }
}

fn policy(name: &str) -> Option<&'static str> {
    Some(match name {
        "execute" | "executemany" | "executescript" | "exec_driver_sql" | "raw" | "RawSQL"
        | "text" | "read_sql" | "read_sql_query" | "extra" => SQL,
        "open" | "remove" | "unlink" | "rename" | "rmtree" | "copy" | "copyfile" | "move"
        | "send_file" | "FileResponse" | "Path" => PATH,
        "render_template_string" | "Template" | "from_string" => TEMPLATE,
        "make_response" | "Response" | "HttpResponse" | "route" => RESPONSE,
        "redirect"
        | "HttpResponseRedirect"
        | "HttpResponsePermanentRedirect"
        | "RedirectResponse" => REDIRECT,
        "debug" | "info" | "warning" | "warn" | "error" | "exception" | "critical" | "log" => LOG,
        _ => return None,
    })
}

struct File<'a> {
    src: &'a str,
    request: bool,
    has_request_name: bool,
    shutil: bool,
    pathlib: bool,
    calls: Vec<(Node<'a>, &'static str)>,
}

impl<'a> File<'a> {
    fn text(&self, node: Node) -> &'a str {
        &self.src[node.byte_range()]
    }

    fn collect(&mut self, node: Node<'a>, depth: usize, deadline: Instant) -> Option<()> {
        if depth > 192 || self.calls.len() > 1024 || (depth == 1 && Instant::now() >= deadline) {
            return None;
        }
        match node.kind() {
            "aliased_import" => {
                let name = node.child_by_field_name("name")?;
                if name
                    .named_children(&mut name.walk())
                    .any(|n| policy(self.text(n)).is_some())
                {
                    return None;
                }
            }
            "import_from_statement" if !self.request => {
                self.request = self.text(node).contains("request");
            }
            "decorator" if !self.request => {
                self.request = [
                    "get",
                    "post",
                    "put",
                    "delete",
                    "patch",
                    "api_route",
                    "websocket",
                ]
                .iter()
                .any(|name| self.text(node).contains(name));
            }
            "attribute" if !self.request && self.has_request_name => {
                self.request = request_field(self.text(node.child_by_field_name("attribute")?));
            }
            "call" => {
                let function = node.child_by_field_name("function")?;
                if function.kind() == "parenthesized_expression" {
                    return None;
                }
                let name = function
                    .child_by_field_name("attribute")
                    .unwrap_or(function);
                if name.kind() == "identifier"
                    && let Some(rule) = policy(self.text(name))
                {
                    self.calls.push((node, rule));
                }
            }
            _ => {}
        }
        for child in node.named_children(&mut node.walk()) {
            self.collect(child, depth + 1, deadline)?;
        }
        Some(())
    }

    // None delegates the whole file, including any earlier matches, to Opengrep.
    fn check(&self, call: Node<'a>, rule: &str) -> Option<Option<Node<'a>>> {
        let function = call.child_by_field_name("function")?;
        let name = self.text(function);
        let args = call.child_by_field_name("arguments")?;
        if args.kind() != "argument_list" {
            return None;
        }
        if rule == LOG {
            return Some(self.logs_secret(function, args)?.then_some(call));
        }
        let method = self.text(
            function
                .child_by_field_name("attribute")
                .unwrap_or(function),
        );
        match method {
            "route" | "extra" | "RawSQL" => return None,
            "copy" | "copyfile" | "move" | "rmtree" if !self.shutil => {
                return Some(None);
            }
            "Path" if !self.pathlib => return Some(None),
            _ => {}
        }
        let Some(arg) = args.named_child(0) else {
            return Some(None);
        };
        if literal(arg) {
            return Some(None);
        }
        match name {
            "cursor.execute"
            | "cur.execute"
            | "db.execute"
            | "conn.execute"
            | "sqlalchemy.text"
            | "text"
            | "open"
            | "io.open"
            | "flask.send_file"
            | "flask.render_template_string"
            | "jinja2.Template"
            | "flask.make_response"
            | "flask.Response"
            | "django.http.HttpResponse"
            | "flask.redirect"
            | "django.shortcuts.redirect" => {}
            _ => return None,
        }
        let statement = call.parent()?;
        if !matches!(
            statement.kind(),
            "return_statement" | "expression_statement"
        ) {
            return None;
        }
        let block = statement.parent()?;
        let function = block.parent()?;
        if block.kind() != "block"
            || function.kind() != "function_definition"
            || function.parent()?.kind() != "module"
        {
            return None;
        }
        let params = function.child_by_field_name("parameters")?;
        if !params
            .named_children(&mut params.walk())
            .any(|p| p.kind() == "identifier" && self.text(p) == "request")
        {
            return None;
        }
        Some(self.request_value(arg, statement)?.then_some(arg))
    }

    fn request_value(&self, mut value: Node<'a>, mut statement: Node<'a>) -> Option<bool> {
        for _ in 0..64 {
            if literal(value) {
                return Some(false);
            }
            if value.kind() != "identifier" {
                break;
            }
            statement = statement.prev_named_sibling()?;
            if statement.kind() != "expression_statement" {
                return None;
            }
            let assignment = statement.named_child(0)?;
            let left = assignment.child_by_field_name("left")?;
            if assignment.kind() != "assignment"
                || left.kind() != "identifier"
                || self.text(left) != self.text(value)
            {
                return None;
            }
            value = assignment.child_by_field_name("right")?;
        }
        let field = match value.kind() {
            "subscript" => value.child_by_field_name("value")?,
            "call" => {
                let method = value.child_by_field_name("function")?;
                if self.text(method.child_by_field_name("attribute")?) != "get" {
                    return None;
                }
                method.child_by_field_name("object")?
            }
            _ => value,
        };
        if statement.prev_named_sibling().is_some() {
            return None;
        }
        request_field(self.text(field).strip_prefix("request.")?).then_some(true)
    }

    fn logs_secret(&self, function: Node, args: Node) -> Option<bool> {
        let Some(object) = function.child_by_field_name("object") else {
            return Some(false);
        };
        if !matches!(object.kind(), "identifier" | "attribute") || !self.text(object).is_ascii() {
            return None;
        }
        let receiver = self.text(object).to_ascii_lowercase();
        if receiver != "logging"
            && !matches!(
                receiver.strip_prefix("self.").unwrap_or(&receiver),
                "log" | "_log" | "logger" | "_logger"
            )
        {
            return Some(false);
        }
        for arg in args.named_children(&mut args.walk()) {
            if literal(arg) || arg.kind() == "comment" {
                continue;
            }
            if arg.kind() == "string" {
                for part in arg
                    .named_children(&mut arg.walk())
                    .filter(|n| n.kind() == "interpolation")
                {
                    if part.named_child_count() != 1 {
                        return None;
                    }
                    if self.secret(part.child_by_field_name("expression")?)? {
                        return Some(true);
                    }
                }
            } else if self.secret(arg)? {
                return Some(true);
            }
        }
        Some(false)
    }

    fn secret(&self, arg: Node) -> Option<bool> {
        let name = self.text(arg);
        if !matches!(arg.kind(), "identifier" | "attribute")
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.'))
        {
            return None;
        }
        Some(matches!(
            name.rsplit('.').next()?.to_ascii_lowercase().as_str(),
            "password"
                | "passwd"
                | "pwd"
                | "secret"
                | "client_secret"
                | "api_key"
                | "apikey"
                | "access_token"
                | "refresh_token"
                | "auth_token"
                | "id_token"
                | "token"
                | "private_key"
                | "authorization"
                | "credential"
                | "credentials"
        ))
    }
}

fn request_field(name: &str) -> bool {
    matches!(
        name,
        "GET"
            | "POST"
            | "body"
            | "COOKIES"
            | "META"
            | "headers"
            | "FILES"
            | "data"
            | "query_params"
            | "args"
            | "form"
            | "values"
            | "json"
            | "cookies"
            | "files"
            | "get_json"
            | "get_data"
            | "path_params"
            | "query"
            | "match_info"
            | "rel_url"
            | "url"
            | "path"
            | "full_path"
    )
}

fn literal(node: Node) -> bool {
    node.kind() == "string"
        && !node
            .named_children(&mut node.walk())
            .any(|n| n.kind() == "interpolation")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn analyse(src: &str) -> Option<Vec<Match>> {
        Taint.analyse(
            Path::new("app.py"),
            src.as_bytes(),
            Instant::now() + std::time::Duration::from_secs(5),
        )
    }

    #[test]
    fn native_matches_keep_opengrep_byte_ranges() {
        let src = include_str!("../../../tests/python/flows.py");
        let mut matches = analyse(src).unwrap();
        assert!(matches.is_sorted());
        matches.sort_by_key(|m| (m.rule, m.start, m.end));
        let actual: String = matches
            .iter()
            .map(|m| {
                assert_eq!(m.line, src[..m.start].matches('\n').count() + 1);
                assert_eq!(
                    m.column,
                    src[..m.start].rsplit('\n').next().unwrap().len() + 1
                );
                format!("flows.py\t{}\t{}\t{}\n", m.rule, m.start, m.end)
            })
            .collect();
        assert_eq!(actual, include_str!("../../../tests/python/expected.tsv"));
        assert!(RULES.iter().all(|id| matches.iter().any(|m| m.rule == *id)));
    }

    #[test]
    fn ambiguous_files_stay_with_opengrep() {
        for src in [
            "cursor.execute(request.GET['q'])\n",
            "connection.executemany(sql, values)\n",
            "db.exec_driver_sql(sql)\n",
            "Model.objects.raw(sql)\n",
            "RawSQL(sql, ())\n",
            "sqlalchemy.text(sql)\n",
            "pandas.read_sql_query(sql, connection)\n",
            "query.extra(select={'value': sql})\n",
            "cursor.executescript(sql)\n",
            "pandas.read_sql(sql, conn)\n",
            "from sqlalchemy import text as statement\nstatement(sql)\n",
            "(cursor.execute)(sql)\n",
            "(text)(sql)\n",
            "from pandas import read_sql as read\nread(sql, conn)\n",
            "cursor.execute(request.GET['q']\n",
            "def broken(:\n    pass # text\n",
            "def f(request):\n    if allowed:\n        open(request.GET['file'])\n",
            "def f(request):\n    return flask.redirect(helper(request.GET['q']))\n",
            "@app.route('/')\ndef f():\n    return request.args['q']\n",
            "logging.info(user.token)\ncursor.execute(unknown)\n",
            "from flask import redirect as go\ngo(request.args['q'])\n",
            "def f(event):\n    open(event['body'])\n",
            "@api.get('/')\ndef f(q):\n    return flask.redirect(q)\n",
        ] {
            assert_eq!(analyse(src), None, "{src}");
        }
        for src in [
            "value = request.GET['q']\n",
            "draw(value)\n",
            "text = 'cursor.execute(sql)'\n",
            "# query.extra(where=value)\n",
        ] {
            assert_eq!(analyse(src), Some(Vec::new()), "{src}");
        }
    }
}
