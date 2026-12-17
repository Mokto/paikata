use crate::parsers::py::{Node, Trees};
use crate::scanners::providers::{Match, Provider, Tool};
use std::{
    collections::{BTreeSet, HashMap},
    path::{Path, PathBuf},
    sync::Mutex,
    time::Instant,
};

mod flow;
mod patterns;
mod project;
mod receivers;
mod screen;
use patterns::http_method;
pub(super) use receivers::refine;

// An empty set means the whole policy group is unresolved, never that the file is clean.
pub(super) type Pending = HashMap<PathBuf, (usize, BTreeSet<&'static str>)>;
#[derive(Default)]
pub(crate) struct Session {
    pub(super) pending: Pending,
    pub(super) project: project::Project,
}

pub(crate) struct Python<'a>(pub Option<(&'a Trees, &'a Mutex<Session>)>);

const COMMAND: &str = "python-command-injection";
const CODE: &str = "python-code-injection";
const SSRF: &str = "python-ssrf";
const SQL: &str = "python-sql-injection";
const PATH: &str = "python-path-traversal";
const TEMPLATE: &str = "python-template-injection";
const RESPONSE: &str = "python-reflected-xss";
const REDIRECT: &str = "python-open-redirect";
const LOG: &str = "python-sensitive-logging";
pub(super) const RULES: &[&str] = &[
    "python-disabled-tls-check",
    "python-httpx-tls",
    "python-requests-timeout",
    "python-httpx-timeout",
    "python-legacy-tls-protocol",
    "python-openssl-legacy-method",
    "python-legacy-tls-default",
    "python-implicit-tls-version",
    "django-production-redirect",
    "django-production-hsts",
    "python-unverified-context",
    "python-urllib3-tls",
    "django-session-cookie-secure",
    "django-session-cookie-httponly",
    "django-csrf-cookie-secure",
    "django-production-debug",
    "flask-session-cookie-secure",
    "flask-session-cookie-httponly",
    "python-command-injection",
    "python-code-injection",
    "python-sql-injection",
    "python-path-traversal",
    "python-ssrf",
    "python-open-redirect",
    "python-template-injection",
    "python-reflected-xss",
    "python-unsafe-markup",
    "jinja2-autoescape-disabled",
    "python-pickle-deserialization",
    "python-unsafe-yaml-load",
    "python-torch-unsafe-load",
    "python-xml-external-entities",
    "python-weak-hash",
    "python-password-fast-hash",
    "python-weak-cipher",
    "python-insecure-random",
    "python-jwt-unverified",
    "python-jwt-hardcoded-secret",
    "flask-hardcoded-secret-key",
    "django-hardcoded-secret-key",
    "flask-debug-enabled",
    "python-cors-any-origin-credentials",
    "python-ssh-auto-add-host-key",
    "python-insecure-temp-file",
    "python-sensitive-logging",
];

pub(super) fn targets(
    root: &Path,
    paths: &[PathBuf],
    deadline: Instant,
) -> Option<Vec<serde_json::Value>> {
    let mut files = Vec::new();
    for path in paths {
        if Instant::now() >= deadline {
            return None;
        }
        let name = path.file_name()?.to_str()?;
        if !name.ends_with(".py") && !name.ends_with(".pyi") {
            continue;
        }
        let path = root.join(path);
        let metadata = path.symlink_metadata().ok()?;
        if !metadata.is_file() || metadata.len() > super::MAX_BYTES {
            return None;
        }
        files.push(serde_json::Value::String(path.to_str()?.to_owned()));
    }
    Some(files)
}

impl Provider for Python<'_> {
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
        let mut pending = BTreeSet::new();
        let result = self.evaluate(path, src, deadline, &mut pending);
        if result.is_some() && pending.is_empty() {
            return result;
        }
        let (_, fallback) = self.0?;
        let mut files = fallback.lock().ok()?;
        if files.pending.len() < super::MAX_EXPLICIT_TARGETS {
            if result.is_none() {
                pending.clear();
            }
            files.pending.insert(path.to_owned(), (src.len(), pending));
        }
        None
    }
}

impl Python<'_> {
    fn evaluate(
        &self,
        path: &Path,
        src: &[u8],
        deadline: Instant,
        pending: &mut BTreeSet<&'static str>,
    ) -> Option<Vec<Match>> {
        if path.extension().is_none()
            && !matches!(path.file_name()?.to_str()?, ".py" | ".pyi")
            && !(src.starts_with(b"#!")
                && src
                    .split(|&b| b == b'\n')
                    .next()?
                    .windows(6)
                    .any(|s| s.eq_ignore_ascii_case(b"python")))
        {
            return Some(vec![]);
        }
        let src = std::str::from_utf8(src).ok()?;
        if src.contains('\0') || Instant::now() >= deadline {
            return None;
        }
        let local = Trees::default();
        let trees = self.0.map_or(&local, |(trees, _)| trees);
        trees.analyse(src, deadline, path.ends_with("setup.py"), |doc| {
            if let Some((_, session)) = self.0
                && path.extension().is_some_and(|ext| ext == "py")
                && let Some(parsed) = doc.parsed()
                && let Some(module) = project::Module::collect(path, src, parsed)
            {
                session.lock().ok()?.project.insert(path, src.len(), module);
            }
            let irrelevant = doc
                .parsed()
                .is_some_and(|parsed| screen::irrelevant(path, src, parsed));
            if Instant::now() >= deadline {
                return None;
            }
            if irrelevant {
                return Some(vec![]);
            }
            let tree = doc.syntax(src, deadline, trees).ok()?;
            let mut matches = self.check_file(path, src, deadline, pending, tree.root())?;
            // Standalone providers compare raw candidates with Opengrep. The scanner
            // refines both sources of candidates before assigning occurrence IDs.
            if self.0.is_some()
                && matches.iter().any(|m| receivers::candidate(m.rule))
                && let Some(parsed) = doc.parsed()
            {
                let unrelated = receivers::unrelated(parsed, src);
                matches.retain(|m| {
                    !receivers::candidate(m.rule) || !unrelated.contains(&(m.start, m.end))
                });
            }
            Some(matches)
        })
    }

    fn check_file(
        &self,
        path: &Path,
        src: &str,
        deadline: Instant,
        pending: &mut BTreeSet<&'static str>,
        root: Node,
    ) -> Option<Vec<Match>> {
        let mut file = File {
            src,
            request: false,
            has_event_name: src.contains("evt") || src.contains("event"),
            has_request_name: src.contains("req"),
            imports: HashMap::new(),
            functions: HashMap::new(),
            path,
            calls: Vec::new(),
            matches: Vec::new(),
            cors: false,
            allow_all: Vec::new(),
        };
        root.visit(&mut |node, depth| file.collect(node, depth, deadline))?;
        let mut matches = std::mem::take(&mut file.matches);
        let mut flows = flow::Flows::new();
        for &(call, function) in &file.calls {
            if Instant::now() >= deadline {
                return None;
            }
            let method = file.text(
                function
                    .child_by_field_name("attribute")
                    .unwrap_or(function),
            );
            let qualified = file.qualified(function)?;
            let name = qualified.as_ref();
            let args = call.child_by_field_name("arguments")?;
            let before = matches.len();
            file.patterns(call, name, method, args, &mut matches, &mut flows)?;
            if let Some(rule) = policy(name, method)
                && (file.request || matches!(rule, SQL | LOG))
            {
                match file.check(call, name, rule, &mut flows) {
                    Some(Some(node)) => matches.push(finding(node, rule)),
                    Some(None) => (),
                    None if self.0.is_some() && rule != LOG => {
                        pending.insert(rule);
                    }
                    None => return None,
                }
            }
            if matches.len() != before && call.parent()?.kind() == "parenthesized_expression" {
                return None;
            }
        }
        if file.cors {
            matches.extend(
                file.allow_all
                    .into_iter()
                    .map(|n| finding(n, "python-cors-any-origin-credentials")),
            );
        }
        if !pending.is_empty() {
            // Never mix native and fallback matches in one file. Recheck positive flows too.
            for m in &matches {
                if !matches!(
                    m.rule,
                    COMMAND | CODE | SSRF | SQL | PATH | TEMPLATE | RESPONSE | REDIRECT
                ) {
                    return None;
                }
                pending.insert(m.rule);
            }
        } else {
            matches.sort_unstable();
            matches.dedup();
        }
        Some(matches)
    }
}

fn finding(node: Node, rule: &'static str) -> Match {
    let point = node.start_position();
    Match {
        start: node.start_byte(),
        end: node.end_byte(),
        rule,
        line: point.row + 1,
        column: point.column + 1,
    }
}

fn logger(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name == "logging"
        || matches!(
            name.strip_prefix("self.").unwrap_or(&name),
            "log" | "_log" | "logger" | "_logger"
        )
}

fn relevant_import(module: &str, imported: &str) -> bool {
    imported == "log"
        || (policy(imported, imported) == Some(LOG) && logger(module))
        || match module {
            "django" => matches!(
                imported,
                "db" | "http" | "shortcuts" | "template" | "urls" | "utils"
            ),
            "django.db" | "django.db.models" => imported == "RawSQL",
            _ => patterns::module(module),
        }
}

fn policy(name: &str, method: &str) -> Option<&'static str> {
    if matches!(name.rsplit_once('.'), Some(("subprocess", _))) {
        return Some(COMMAND);
    }
    if matches!(
        name,
        "os.system"
            | "os.popen"
            | "os.execl"
            | "os.execlp"
            | "os.execv"
            | "os.execvp"
            | "os.spawnl"
            | "os.spawnlp"
            | "asyncio.create_subprocess_shell"
    ) {
        return Some(COMMAND);
    }
    if matches!(name, "eval" | "exec" | "compile") {
        return Some(CODE);
    }
    if matches!(
        name,
        "urllib.request.urlopen" | "urllib.request.Request" | "urllib3.request"
    ) || matches!(name.rsplit_once('.'), Some(("requests" | "httpx", _))) && http_method(method)
    {
        return Some(SSRF);
    }
    Some(match method {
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
    has_event_name: bool,
    path: &'a Path,
    imports: HashMap<&'a str, (&'a str, &'a str, usize)>,
    functions: HashMap<&'a str, Option<Node<'a>>>,
    calls: Vec<(Node<'a>, Node<'a>)>,
    matches: Vec<Match>,
    cors: bool,
    allow_all: Vec<Node<'a>>,
}

impl<'a> File<'a> {
    fn text(&self, node: Node) -> &'a str {
        &self.src[node.byte_range()]
    }

    fn collect(&mut self, node: Node<'a>, depth: usize, deadline: Instant) -> Option<bool> {
        if depth > 192 || self.calls.len() > 4096 || (depth == 1 && Instant::now() >= deadline) {
            return None;
        }
        match node.kind() {
            "string" if !self.text(node).contains('{') => return Some(false),
            // Opengrep reports partial parsing for starred subscripts and variadic types.
            "splat_type" => return None,
            "list_splat" if node.parent()?.kind() == "subscript" => return None,
            "import_from_statement" => {
                let module = self.text(node.child_by_field_name("module_name")?);
                if module.bytes().any(|b| b.is_ascii_whitespace()) {
                    return None;
                }
                self.request |= module == "flask.request"
                    || (module == "flask" && self.text(node).contains("request"));
                for child in node.children_by_field_name("name") {
                    let name = self.text(child.child_by_field_name("alias").unwrap_or(child));
                    if self.imports.contains_key(name) {
                        return None;
                    }
                    let imported = self.text(child.child_by_field_name("name").unwrap_or(child));
                    if relevant_import(module, imported) {
                        if (child.kind() != "dotted_name" && module != "django")
                            || node.parent()?.kind() != "module"
                        {
                            return None;
                        }
                        self.imports
                            .insert(name, (module, imported, node.end_byte()));
                    }
                }
            }
            "wildcard_import"
                if patterns::module(
                    self.text(node.parent()?.child_by_field_name("module_name")?),
                ) =>
            {
                return None;
            }
            "identifier"
                if !self.imports.is_empty() && self.imports.contains_key(self.text(node)) =>
            {
                let parent = node.parent()?;
                if matches!(
                    parent.kind(),
                    "parameters"
                        | "lambda_parameters"
                        | "typed_parameter"
                        | "default_parameter"
                        | "typed_default_parameter"
                        | "as_pattern_target"
                        | "list_splat_pattern"
                        | "dictionary_splat_pattern"
                ) || (parent.kind() != "binary_operator"
                    && parent.child_by_field_name("left") == Some(node))
                    || (parent.kind() != "keyword_argument"
                        && parent.child_by_field_name("name") == Some(node))
                {
                    return None;
                }
            }
            "import_statement" if !self.imports.is_empty() => {
                for child in node.children_by_field_name("name") {
                    let bound = self.text(child.child_by_field_name("alias").unwrap_or(child));
                    if self.imports.contains_key(bound.split('.').next()?) {
                        return None;
                    }
                }
            }
            "aliased_import" => {
                let name = self.text(node.child_by_field_name("name")?);
                let alias = self.text(node.child_by_field_name("alias")?);
                if matches!(name, "numpy" | "pandas")
                    && node.parent()?.kind() == "import_statement"
                    && node.parent()?.parent()?.kind() == "module"
                    && !patterns::module(alias)
                    && policy(alias, alias).is_none()
                {
                    if self
                        .imports
                        .insert(alias, (name, "", node.end_byte()))
                        .is_some()
                    {
                        return None;
                    }
                } else if patterns::module(name)
                    || name == "flask.request"
                    || policy(name, name).is_some()
                    || name.bytes().any(|b| b.is_ascii_whitespace())
                {
                    return None;
                }
            }
            "function_definition" => {
                self.functions
                    .entry(self.text(node.child_by_field_name("name")?))
                    .and_modify(|f| *f = None)
                    .or_insert(Some(node));
            }
            "assignment" => self.assignment(node)?,
            "default_parameter" | "typed_default_parameter" => self.default_parameter(node)?,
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
            "identifier"
                if !self.request
                    && self.has_event_name
                    && matches!(self.text(node), "event" | "evt") =>
            {
                let parent = node.parent()?;
                self.request = match parent.kind() {
                    "subscript" => parent.child_by_field_name("value") == Some(node),
                    "attribute" => {
                        self.text(parent.child_by_field_name("attribute")?) == "get"
                            && parent
                                .parent()?
                                .child_by_field_name("arguments")
                                .and_then(|args| args.named_child(0))
                                .and_then(|key| patterns::simple_string(self.text(key)))
                                .is_none_or(|key| {
                                    matches!(
                                        key,
                                        "body" | "queryStringParameters" | "pathParameters"
                                    )
                                })
                    }
                    "parenthesized_expression" => true,
                    _ => false,
                };
            }
            "attribute" if !self.request && self.has_request_name => {
                let receiver = node.child_by_field_name("object")?;
                if request_field(self.text(node.child_by_field_name("attribute")?)) {
                    self.request = match receiver.kind() {
                        "identifier" => matches!(self.text(receiver), "req" | "request"),
                        "attribute" => {
                            self.text(receiver.child_by_field_name("attribute")?) == "request"
                        }
                        _ => self.text(receiver).contains("req"),
                    };
                }
            }
            "call" => {
                let function = node.child_by_field_name("function")?;
                if function.kind() == "parenthesized_expression" {
                    return None;
                }
                if matches!(function.kind(), "attribute" | "identifier") {
                    self.calls.push((node, function));
                }
            }
            _ => {}
        }
        Some(true)
    }

    // None keeps this rule pending; Some(None) rules out a match.
    fn check(
        &self,
        call: Node<'a>,
        name: &str,
        rule: &str,
        flows: &mut flow::Flows<'a>,
    ) -> Option<Option<Node<'a>>> {
        let function = call.child_by_field_name("function")?;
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
            "route" | "extra" => return None,
            "RawSQL" if self.keyword(args, "sql").is_some() => return None,
            "copy" | "copyfile" | "move" | "rmtree" if !name.starts_with("shutil.") => {
                return Some(None);
            }
            "remove" | "rename" | "unlink" if !name.starts_with("os.") => return Some(None),
            "Path" if name != "pathlib.Path" => return Some(None),
            "Path" => {
                let parent = call.parent()?;
                if parent.kind() != "parenthesized_expression"
                    && (parent.kind() != "attribute"
                        || !matches!(parent.parent()?.kind(), "call" | "parenthesized_expression"))
                {
                    return Some(None);
                }
            }
            "open"
                if function.kind() == "attribute" && !matches!(name, "io.open" | "codecs.open") =>
            {
                return Some(None);
            }
            "Response" if name != "flask.Response" => return Some(None),
            "Template"
                if !matches!(
                    name,
                    "django.template.Template" | "jinja2.Template" | "mako.template.Template"
                ) =>
            {
                return Some(None);
            }
            _ => {}
        }
        if matches!(
            name,
            "os.system" | "subprocess.getoutput" | "subprocess.getstatusoutput"
        ) && args.named_child_count() != 1
        {
            return None;
        }
        if rule == COMMAND
            && name.starts_with("subprocess.")
            && !matches!(method, "getoutput" | "getstatusoutput")
            && !self.flag(args, "shell", true)?
        {
            return Some(None);
        }
        if matches!(
            name,
            "os.spawnl"
                | "os.spawnlp"
                | "urllib3.request"
                | "requests.request"
                | "httpx.request"
                | "urllib.request.urlopen"
                | "urllib.request.Request"
        ) {
            return None;
        }
        let Some(arg) = args.named_child(0) else {
            return Some(None);
        };
        if arg.kind() == "keyword_argument"
            && matches!(rule, SSRF | TEMPLATE | REDIRECT | RESPONSE)
            && args
                .named_children()
                .all(|n| matches!(n.kind(), "keyword_argument" | "comment"))
        {
            return Some(None);
        }
        if literal(arg)
            || (arg.kind() == "concatenated_string"
                && arg
                    .named_children()
                    .all(|n| literal(n) || n.kind() == "comment"))
        {
            return Some(None);
        }
        if rule == SQL {
            if !self.sql_sink(function, name, method)? {
                return Some(None);
            }
            if flows.formatted_query(self, call, arg)? {
                return Some(Some(arg));
            }
            if !self.request && flows.check(self, call, arg, rule) == Some(false) {
                return Some(None);
            }
        }
        if rule == TEMPLATE
            && name == "django.template.Template"
            && arg.kind() == "attribute"
            && self.text(arg.child_by_field_name("object")?) == "self"
            && !flows.check(self, call, arg, rule)?
        {
            return Some(None);
        }
        match name {
            _ if matches!(rule, COMMAND | CODE | SSRF | SQL) => {}
            "open"
            | "io.open"
            | "flask.send_file"
            | "flask.render_template_string"
            | "jinja2.Template"
            | "flask.make_response"
            | "flask.Response"
            | "django.http.HttpResponse"
            | "flask.redirect"
            | "django.shortcuts.redirect"
            | "django.http.HttpResponseRedirect"
            | "django.http.HttpResponsePermanentRedirect" => {}
            _ => return None,
        }
        if matches!(rule, REDIRECT | RESPONSE) {
            if arg.kind() == "keyword_argument" {
                return Some(None);
            }
            if name == "flask.redirect" && arg.kind() == "string" {
                return None;
            }
            return Some(flows.check(self, call, arg, rule)?.then_some(arg));
        }
        let statement = call.parent()?;
        if !matches!(
            statement.kind(),
            "return_statement" | "expression_statement"
        ) {
            return None;
        }
        let block = statement.parent()?;
        if block.kind() == "module" && rule == SQL {
            return Some(self.request_value(arg, statement)?.then_some(arg));
        }
        let function = block.parent()?;
        if block.kind() != "block"
            || function.kind() != "function_definition"
            || function.parent()?.kind() != "module"
        {
            return None;
        }
        let params = function.child_by_field_name("parameters")?;
        if !params
            .named_children()
            .any(|p| p.kind() == "identifier" && self.text(p) == "request")
        {
            return None;
        }
        Some(self.request_value(arg, statement)?.then_some(arg))
    }

    fn sql_sink(&self, function: Node, name: &str, method: &str) -> Option<bool> {
        match method {
            "execute" | "executemany" | "executescript" | "exec_driver_sql" => {
                let receiver = self.text(function.child_by_field_name("object")?);
                if !receiver
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.'))
                {
                    return None;
                }
                let leaf = receiver.rsplit('.').next()?.to_ascii_lowercase();
                Some(
                    matches!(
                        leaf.as_str(),
                        "database" | "session" | "engine" | "tx" | "transaction"
                    ) || ["cur", "cursor", "conn", "connection", "db"]
                        .iter()
                        .any(|suffix| leaf.ends_with(suffix)),
                )
            }
            "raw" => Some(function.kind() == "attribute"),
            _ => matches!(
                name,
                "RawSQL"
                    | "django.db.models.expressions.RawSQL"
                    | "sqlalchemy.text"
                    | "text"
                    | "pandas.read_sql"
                    | "pandas.read_sql_query"
            )
            .then_some(true),
        }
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
        let receiver = if let Some(object) = function.child_by_field_name("object") {
            if !matches!(object.kind(), "identifier" | "attribute") || !self.text(object).is_ascii()
            {
                return args.named_children().all(literal).then_some(false);
            }
            self.text(object)
        } else if let Some(&(module, imported, _)) = self.imports.get(self.text(function)) {
            if imported == "log" { imported } else { module }
        } else {
            return Some(false);
        };
        if !logger(receiver) {
            return Some(false);
        }
        for arg in args.named_children() {
            if literal(arg)
                || matches!(
                    arg.kind(),
                    "comment"
                        | "integer"
                        | "float"
                        | "true"
                        | "false"
                        | "none"
                        | "concatenated_string"
                )
            {
                continue;
            }
            if arg.kind() == "string" {
                for part in arg.named_children().filter(|n| n.kind() == "interpolation") {
                    if part.children().any(|child| child.kind() == "=") {
                        return None;
                    }
                    if part.named_child_count() == 1
                        && self.secret(part.child_by_field_name("expression")?)?
                    {
                        return Some(true);
                    }
                }
            } else if arg.kind() == "binary_operator"
                && self.text(arg.child_by_field_name("operator")?) == "%"
                && literal(arg.child_by_field_name("left")?)
            {
                if self.secret(arg.child_by_field_name("right")?)? {
                    return Some(true);
                }
            } else if arg.kind() == "call" {
                let function = arg.child_by_field_name("function")?;
                if function.kind() == "parenthesized_expression" {
                    return None;
                }
                if function
                    .child_by_field_name("attribute")
                    .is_some_and(|attr| self.text(attr) == "format")
                {
                    let values = arg.child_by_field_name("arguments")?;
                    if !literal(function.child_by_field_name("object")?) {
                        if values
                            .named_children()
                            .all(|n| n.kind() == "keyword_argument")
                        {
                            continue;
                        }
                        return None;
                    }
                    for value in values.named_children() {
                        if self.secret(value)? {
                            return Some(true);
                        }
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
        if matches!(
            arg.kind(),
            "subscript"
                | "integer"
                | "float"
                | "true"
                | "false"
                | "none"
                | "call"
                | "list"
                | "dictionary"
                | "boolean_operator"
                | "conditional_expression"
                | "keyword_argument"
        ) {
            return Some(false);
        }
        if arg.kind() == "attribute"
            && matches!(
                arg.child_by_field_name("object")?.kind(),
                "call" | "subscript"
            )
        {
            return Some(false);
        }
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
    node.kind() == "string" && !node.named_children().any(|n| n.kind() == "interpolation")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn analyse(src: &str) -> Option<Vec<Match>> {
        Python(None).analyse(
            Path::new("app.py"),
            src.as_bytes(),
            Instant::now() + std::time::Duration::from_secs(5),
        )
    }

    #[test]
    fn unrelated_receivers_do_not_hide_other_calls() {
        let trees = Trees::default();
        let pending = Mutex::default();
        let python = Python(Some((&trees, &pending)));
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        let check = |src: &str| {
            python
                .analyse(Path::new("app.py"), src.as_bytes(), deadline)
                .unwrap()
                .into_iter()
                .map(|m| (m.rule, m.line))
                .collect::<Vec<_>>()
        };
        let debug = "flask-debug-enabled";
        let ssh = "python-ssh-auto-add-host-key";
        assert_eq!(
            check("import asyncio\nasyncio.run(main(), debug=True); app.run(debug=True)"),
            [(debug, 2)]
        );
        assert!(check("from asyncio import run\nrun(main(), debug=True)").is_empty());
        assert_eq!(
            check("import asyncio\ndef start(asyncio):\n    asyncio.run(debug=True)"),
            [(debug, 3)]
        );
        assert_eq!(
            check("import asyncio\nasyncio = factory()\nasyncio.run(debug=True)"),
            [(debug, 3)]
        );
        assert_eq!(
            check("import asyncio\nfrom apps import *\nasyncio.run(debug=True)"),
            [(debug, 3)]
        );
        assert_eq!(
            check("import asyncio\nasyncio.run = app.run\nasyncio.run(debug=True)"),
            [(debug, 3)]
        );
        assert_eq!(
            check("app = 1\napp.run(debug=True)\napp = factory()\napp.run(debug=True)"),
            [(debug, 4)]
        );
        assert_eq!(
            check(
                "client = None\nclient.set_missing_host_key_policy(paramiko.WarningPolicy)\nother.set_missing_host_key_policy(paramiko.WarningPolicy)"
            ),
            [(ssh, 3)]
        );
        assert_eq!(
            check("app = 1\nif enabled:\n    app = factory()\napp.run(debug=True)"),
            [(debug, 4)]
        );
        assert_eq!(
            check("asyncio.run(debug=True)\napp.debug = True\napp.config['DEBUG'] = True"),
            [(debug, 1), (debug, 2), (debug, 3)]
        );
    }

    #[test]
    fn ruff_preserves_native_ranges_and_deferrals() {
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        let trees = Trees::default();
        for src in [
            "café = 'ø'; requests.get(url)",
            "import requests\r\nname = 'ø'\r\nrequests.get(url, verify=False)\r\n",
            "from pickle import loads\nloads(data)",
            "def f(request):\n    x = request.GET['k']\n    return eval(x)",
            "def f(x):\n    sql = f'select {x}'\n    cursor.execute(sql)",
            "cursor.execute(unknown)",
            "app.config['SECRET_KEY'] = 'example'",
            "from django.urls import reverse\nreverse = other",
            "import numpy as np\nnp.load(data, allow_pickle=True)",
        ] {
            let doc = trees.parse(src, deadline);
            let syntax = doc.syntax(src, deadline, &trees).unwrap();
            let fallback = crate::parsers::tree(src, "py", deadline).unwrap();
            assert_eq!(
                matches!(syntax, crate::parsers::py::Syntax::Ruff(_)),
                !src.contains(';')
            );
            let pending = Mutex::default();
            let python = Python(Some((&trees, &pending)));
            let check = |root| {
                let mut rules = BTreeSet::new();
                let result =
                    python.check_file(Path::new("app.py"), src, deadline, &mut rules, root);
                (result, rules)
            };
            assert_eq!(
                check(syntax.root()),
                check(Node::fallback(fallback.root_node()))
            );
        }
    }

    #[test]
    fn native_matches_keep_opengrep_byte_ranges() {
        let mut actual = String::new();
        let mut covered = std::collections::BTreeSet::new();
        for path in [
            "branches.py",
            "checks.py",
            "expressions.py",
            "flows.py",
            "panel.py",
            "queries.py",
            "requests_flow.py",
            "selection.py",
            "settings/production.py",
            "views.py",
        ] {
            let src = std::fs::read_to_string(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/python")
                    .join(path),
            )
            .unwrap();
            let mut matches = Python(None)
                .analyse(
                    Path::new(path),
                    src.as_bytes(),
                    Instant::now() + std::time::Duration::from_secs(5),
                )
                .unwrap_or_else(|| panic!("unexpected fallback for {path}"));
            assert!(matches.is_sorted());
            matches.sort_by_key(|m| (m.rule, m.start, m.end));
            for m in matches {
                covered.insert(m.rule);
                assert_eq!(m.line, src[..m.start].matches('\n').count() + 1);
                assert_eq!(
                    m.column,
                    src[..m.start].rsplit('\n').next().unwrap().len() + 1
                );
                actual.push_str(&format!("{path}\t{}\t{}\t{}\n", m.rule, m.start, m.end));
            }
        }
        assert_eq!(covered, RULES.iter().copied().collect());
        assert_eq!(actual, include_str!("../../../tests/python/expected.tsv"));
    }

    #[test]
    fn extensionless_targets_can_belong_to_another_language() {
        let check = |src: &[u8]| {
            Python(None).analyse(
                Path::new("tool"),
                src,
                Instant::now() + std::time::Duration::from_secs(5),
            )
        };
        assert_eq!(check(b"#!/usr/bin/env ruby\nputs :ready\n"), Some(vec![]));
        assert_eq!(
            check(b"#!/usr/bin/env python3\nrequests.get(url)\n").unwrap()[0].rule,
            "python-requests-timeout"
        );
    }

    #[test]
    fn ambiguous_files_stay_with_opengrep() {
        for src in [
            "from pickle import loads\ndef f(loads):\n    loads(data)\n",
            "from pickle import *\nloads(data)\n",
            "from audit import log\ndef f(log):\n    log(token)\n",
            "if enabled:\n    from . import log\n",
            "from . import log as emit\n",
            "x = 1\ry = 2\r",
            "import numpy as np\nimport other as np\nnp.load(data, allow_pickle=True)\n",
            "import pandas as pd\nimport pd\npd.read_pickle(path)\n",
            "import numpy as np\ndef read(np):\n    np.load(data, allow_pickle=True)\n",
            "class View:\n    def __init__(self, request):\n        self.url = request.path\n    def show(self, request):\n        return flask.redirect(self.url)\n",
            "def f(x: tuple[*Ts]): pass\nrequests.get(url)\n",
            "x = values[*args]\nrequests.get(url)\n",
            "get_logger().info(token)\n",
            "def f(x):\n    conn.execute('select %s' % (int(x),))\n",
            "def f(x):\n    if x not in allowed: return\n    conn.execute('select ' + x)\n",
            "def f(x):\n    if x: return\n    else: raise Error\n    conn.execute(f'select {x}')\n",
            "def f(x):\n    try: return\n    finally: pass\n    conn.execute('select %s' % x)\n",
            "def f(x):\n    while True: return\n    conn.execute('select %s' % x)\n",
            "from pickle import loads\nfrom other import loads\nloads(data)\n",
            "(pickle.loads(data))\n",
            "hashlib.sha256(data.encode(password))\n",
            "def f(request):\n    return os.system(request.path, extra)\n",
            "cursor.execute(query)\n",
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
            "def helper(x):\n    return 'fixed'\ndef f(request):\n    return flask.redirect(helper(request.GET['q']))\n",
            "def f(request):\n    x = request.path\n    if x in allowed:\n        return flask.redirect(x)\n",
            "def f(request):\n    x = request.path\n    if enabled:\n        x = '/'\n    return flask.redirect(x)\n",
            "def f(request):\n    items = []\n    items.append(request.path)\n    return flask.redirect(items)\n",
            "def f(request):\n    if False:\n        return flask.redirect(request.path)\n",
            "def f(request):\n    u=request.path\n    enabled=True\n    if enabled:\n        u=reverse('home')\n    return flask.redirect(u)\n",
            "def f(request):\n    u=request.path\n    if check(u):\n        u=clean()\n    else:\n        u=home()\n    return flask.redirect(u)\n",
            "class C:\n    def fill(self,v):\n        self.tpl=v\n    def render(self,request):\n        self.fill(request.GET)\n        return django.template.Template(self.tpl)\n",
            "class C:\n    def f(self,request):\n        self.go(request.GET,request)\n    def go(self,obj,request):\n        return flask.redirect(obj.get_absolute_url())\n",
            "def f(x):\n    queries=[]\n    queries.append(f'select {x}')\n    for query in queries:\n        cursor.execute(query)\n",
            "def f(request):\n    return None\n    return flask.redirect(request.path)\n",
            "def f(request, x):\n    return flask.redirect(x)\ndef g(request):\n    return f(request, request.path)\n",
            "def f(request, event):\n    return flask.redirect(event['body'])\n",
            "def f(request):\n    x = request.path\n    with conn() as x:\n        return flask.redirect(x)\n",
            "def f(request):\n    return django.http.HttpResponse(api.get(key=request.GET))\n",
            "def f(request):\n    data = {'x': request.GET, 'other': ''}\n    return django.http.HttpResponse(data['other'])\n",
            "def query(x):\n    if x in allowed:\n        cursor.execute(f'select {x}')\n",
            "def f(x):\n    h = ''\n    if c:\n        h = f'{x}'\n        return\n    return flask.Markup(h)\n",
            "logger.info(f'{token=}')\n",
            "@app.route('/')\ndef f():\n    return request.args['q']\n",
            "logging.info(user.token)\ncursor.execute(unknown)\n",
            "from flask import redirect as go\ngo(request.args['q'])\n",
            "def f(event):\n    open(event['body'])\n",
            "from pathlib import Path\ndef f(request):\n    return Path(request.path).read_text()\n",
            "from os import open\ndef f(request):\n    return open(request.path)\n",
            "from django import http as response\nresponse.HttpResponse(request.path)\n",
            "from django.shortcuts import redirect\nredirect(request.path)\n",
            "from django.utils.safestring import mark_safe\ns = 'text'\nmark_safe(s)\n",
            "@api.get('/')\ndef f(q):\n    return flask.redirect(q)\n",
        ] {
            assert_eq!(analyse(src), None, "{src}");
        }
        for src in [
            "value = request.GET['q']\n",
            "draw(value)\n",
            "yaml.load(stream=data)\n",
            "def f(request):\n    return requests.Session().get(request.path)\n",
            "text = 'cursor.execute(sql)'\n",
            "# query.extra(where=value)\n",
        ] {
            assert_eq!(analyse(src), Some(Vec::new()), "{src}");
        }
    }
}
