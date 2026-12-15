//! Native Perl policies: Opengrep has no Perl parser. Request taint is local to a file and to each
//! subroutine plus the file scope, and follows assignments, loops, interpolation and expressions.
use super::{ConfigurationIssue, Context, Finding, Severity};
use crate::Reason;
use anyhow::{Context as _, Result, ensure};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::ControlFlow,
    path::{Path, PathBuf},
    time::Instant,
};
use tree_sitter::{Node, ParseOptions, Parser};

const POLICIES: &str = include_str!("perl.json");
const EXTENSIONS: &[&str] = &["pl", "pm", "cgi", "psgi", "fcgi"];
// Opengrep 2.1's built-in ignores plus Perl's test, build and local library directories.
const SKIPPED: &[&str] = &[
    ".git",
    ".svn",
    ".hg",
    "_darcs",
    "CVS",
    "build",
    "vendor",
    "dist",
    ".env",
    ".tox",
    "node_modules",
    ".npm",
    ".yarn",
    ".venv",
    "_opam",
    "_build",
    "_cargo",
    "test",
    "tests",
    "testsuite",
    "t",
    "xt",
    "blib",
    "local",
];
const MAX_ENTRIES: usize = 500_000;
const MAX_FILES: usize = 10_000;
const MAX_BYTES: u64 = 1_000_000;
const MAX_NODES: usize = 2_000_000;

const REQUEST_METHODS: &[&str] = &[
    "param",
    "url_param",
    "multi_param",
    "every_param",
    "cookie",
    "query_parameters",
    "body_parameters",
    "route_parameters",
    "upload",
    "Vars",
];
const REQUEST_OBJECT_METHODS: &[&str] = &[
    "body",
    "content",
    "json",
    "header",
    "headers",
    "params",
    "parameters",
    "query",
    "uri",
    "path_info",
    "raw_body",
];
const REQUEST_FUNCTIONS: &[&str] = &[
    "param",
    "url_param",
    "multi_param",
    "cookie",
    "params",
    "query_parameters",
    "body_parameters",
    "route_parameters",
];
const SANITIZERS: &[&str] = &[
    "int",
    "length",
    "defined",
    "ref",
    "scalar",
    "exists",
    "quotemeta",
    "looks_like_number",
    "basename",
    "encode_entities",
    "escapeHTML",
    "escape_html",
    "html_escape",
    "xml_escape",
    "uri_escape",
    "uri_escape_utf8",
    "url_escape",
    "quote",
    "quote_identifier",
    "header",
    "redirect",
    "redirect_to",
];
const DBI_METHODS: &[&str] = &[
    "do",
    "prepare",
    "prepare_cached",
    "selectall_arrayref",
    "selectall_hashref",
    "selectall_array",
    "selectrow_array",
    "selectrow_arrayref",
    "selectrow_hashref",
    "selectcol_arrayref",
];
const WEAK_HASHES: &[&str] = &[
    "md5",
    "md5_hex",
    "md5_base64",
    "sha1",
    "sha1_hex",
    "sha1_base64",
];
const FAST_HASHES: &[&str] = &[
    "md5",
    "md5_hex",
    "md5_base64",
    "sha1",
    "sha1_hex",
    "sha1_base64",
    "sha256",
    "sha256_hex",
    "sha256_base64",
    "sha512",
    "sha512_hex",
    "sha512_base64",
];

#[derive(Deserialize)]
struct Policies {
    rules: Vec<Policy>,
}

#[derive(Deserialize)]
struct Policy {
    id: String,
    severity: String,
    message: String,
    metadata: Metadata,
}

#[derive(Deserialize)]
struct Metadata {
    cwe: String,
}

/// Returns findings in path, line and rule order, whether every Perl file was fully analysed and
/// the files that were not.
pub(super) fn scan(
    ctx: &Context,
    deadline: Instant,
) -> (Vec<Finding>, bool, Vec<ConfigurationIssue>) {
    let Ok(policies) = serde_json::from_str::<Policies>(POLICIES) else {
        return (vec![], false, vec![]);
    };
    let root = Path::new(&ctx.input);
    let Ok((files, mut complete)) = walk(root) else {
        return (vec![], false, vec![]);
    };
    let mut findings = Vec::new();
    let mut issues = Vec::new();
    for path in files {
        let (matches, parsed) = match analyze(&path, deadline) {
            Ok(result) => result,
            Err(error) => {
                complete = false;
                let reason = if Instant::now() >= deadline {
                    Reason::Timeout
                } else {
                    Reason::classify(&error)
                };
                issues
                    .extend(file(ctx, &path).map(|f| ConfigurationIssue::source(f, None, reason)));
                continue;
            }
        };
        if !parsed {
            complete = false;
            issues.extend(
                file(ctx, &path)
                    .map(|f| ConfigurationIssue::source(f, None, Reason::ExtractionFailed)),
            );
        }
        let mut ordinals = BTreeMap::new();
        for (line, id) in matches {
            let Some(policy) = policies.rules.iter().find(|p| p.id == id) else {
                complete = false;
                continue;
            };
            let ordinal = ordinals.entry(id).or_insert(0);
            *ordinal += 1;
            findings.push(
                Finding {
                    scope: ctx.scope("sast"),
                    tool: "paikata".into(),
                    rule_id: id.into(),
                    title: id.replace('-', " "),
                    detail: policy.message.clone(),
                    severity: Severity::parse(&policy.severity.as_str().into()),
                    file: file(ctx, &path),
                    line: Some(line),
                    ids: vec![policy.metadata.cwe.clone()],
                    ..Default::default()
                }
                .identify(&ordinal.to_string()),
            );
        }
    }
    (findings, complete, issues)
}

fn file(ctx: &Context, path: &Path) -> Option<String> {
    path.to_str().and_then(|p| ctx.file(p))
}

fn walk(root: &Path) -> Result<(Vec<PathBuf>, bool)> {
    use std::os::unix::fs::PermissionsExt;
    let mut files = Vec::new();
    let mut entries = 0;
    let mut pending = vec![root.to_owned()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            entries += 1;
            if entries > MAX_ENTRIES || files.len() > MAX_FILES {
                return Ok((vec![], false));
            }
            let ty = entry.file_type()?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if ty.is_dir() {
                if !SKIPPED.contains(&name.as_ref()) {
                    pending.push(entry.path());
                }
                continue;
            }
            // Links are never followed; their targets are scanned where they live in the tree.
            if !ty.is_file() {
                continue;
            }
            let ext = name
                .rsplit_once('.')
                .map(|(_, ext)| ext.to_ascii_lowercase());
            let script = !name.trim_start_matches('.').contains('.')
                && entry.metadata()?.permissions().mode() & 0o111 != 0;
            if ext.as_deref().is_some_and(|ext| EXTENSIONS.contains(&ext))
                || (script && perl_shebang(&entry.path()))
            {
                files.push(entry.path());
            }
        }
    }
    files.sort();
    Ok((files, true))
}

fn perl_shebang(path: &Path) -> bool {
    use std::io::Read;
    let mut head = [0; 128];
    let Ok(n) = crate::regular_file(path).and_then(|mut f| Ok(f.read(&mut head)?)) else {
        return false;
    };
    let line = head[..n].split(|&b| b == b'\n').next().unwrap_or_default();
    line.starts_with(b"#!")
        && line
            .split(|b| b.is_ascii_whitespace() || *b == b'/')
            .any(|word| word.starts_with(b"perl"))
}

type Match = (u64, &'static str);

fn analyze(path: &Path, deadline: Instant) -> Result<(Vec<Match>, bool)> {
    let bytes = crate::evidence(path, MAX_BYTES)?;
    let src = std::str::from_utf8(&bytes)?;
    let mut parser = Parser::new();
    parser.set_language(&ts_parser_perl::LANGUAGE.into())?;
    let mut cancel = |_: &tree_sitter::ParseState| {
        if Instant::now() >= deadline {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    };
    let tree = parser
        .parse_with_options(
            &mut |offset, _| &src.as_bytes()[offset..],
            None,
            Some(ParseOptions::new().progress_callback(&mut cancel)),
        )
        .context("parse cancelled")?;
    let root = tree.root_node();
    let mut file = File::new(src, root)?;
    file.propagate();
    let mut matches = file.matches();
    matches.sort_unstable();
    matches.dedup();
    Ok((matches, !root.has_error()))
}

struct File<'a> {
    src: &'a str,
    nodes: Vec<Node<'a>>,
    heredocs: BTreeMap<usize, Node<'a>>,
    tainted: BTreeSet<(usize, String)>,
}

impl<'a> File<'a> {
    fn new(src: &'a str, root: Node<'a>) -> Result<Self> {
        let mut nodes = Vec::new();
        let mut cursor = root.walk();
        loop {
            nodes.push(cursor.node());
            ensure!(nodes.len() <= MAX_NODES, "file too large to analyse");
            if cursor.goto_first_child() {
                continue;
            }
            while !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    let tokens = nodes.iter().filter(|n| n.kind() == "heredoc_token");
                    let bodies = nodes.iter().filter(|n| n.kind() == "heredoc_content");
                    let heredocs = tokens.zip(bodies).map(|(t, b)| (t.id(), *b)).collect();
                    return Ok(Self {
                        src,
                        nodes,
                        heredocs,
                        tainted: BTreeSet::new(),
                    });
                }
            }
        }
    }

    fn text(&self, node: Node) -> &'a str {
        &self.src[node.byte_range()]
    }

    fn propagate(&mut self) {
        let bindings: Vec<_> = self
            .nodes
            .iter()
            .filter_map(|n| match n.kind() {
                "assignment_expression" => Some((
                    n.child_by_field_name("left")?,
                    n.child_by_field_name("right")?,
                )),
                "for_statement" => Some((
                    n.child_by_field_name("variable")?,
                    n.child_by_field_name("list")?,
                )),
                _ => None,
            })
            .collect();
        for _ in 0..8 {
            let mut changed = false;
            for &(left, right) in &bindings {
                if !self.tainted(right, 0) {
                    continue;
                }
                let scope = scope(left);
                for name in self.names(left) {
                    changed |= self.tainted.insert((scope, name));
                }
            }
            if !changed {
                break;
            }
        }
    }

    /// Variables written by an assignment target. Element writes taint the whole container.
    fn names(&self, node: Node) -> Vec<String> {
        match node.kind() {
            "scalar" | "array" | "hash" => self.variable(node).into_iter().collect(),
            "hash_element_expression" | "array_element_expression" => {
                self.container(node).into_iter().collect()
            }
            "variable_declaration" | "parenthesized_expression" | "list_expression" => node
                .named_children(&mut node.walk())
                .flat_map(|child| self.names(child))
                .collect(),
            _ => vec![],
        }
    }

    fn variable(&self, node: Node) -> Option<String> {
        let sigil = match node.kind() {
            "scalar" => '$',
            "array" => '@',
            "hash" => '%',
            _ => return None,
        };
        let name = node.named_child(0).filter(|n| n.kind() == "varname")?;
        Some(format!("{sigil}{}", self.text(name)))
    }

    fn container(&self, node: Node) -> Option<String> {
        let sigil = if node.kind() == "hash_element_expression" {
            '%'
        } else {
            '@'
        };
        let field = if sigil == '%' { "hash" } else { "array" };
        if let Some(base) = node.child_by_field_name(field) {
            let name = base.named_child(0).filter(|n| n.kind() == "varname")?;
            return Some(format!("{sigil}{}", self.text(name)));
        }
        let base = node.named_child(0)?;
        match base.kind() {
            "hash_element_expression" | "array_element_expression" => self.container(base),
            _ => self.variable(base),
        }
    }

    fn is_tainted_name(&self, node: Node, name: &str) -> bool {
        let scope = scope(node);
        self.tainted.contains(&(scope, name.to_owned()))
            || self.tainted.contains(&(0, name.to_owned()))
    }

    fn call_name(&self, node: Node) -> Option<&'a str> {
        match node.kind() {
            "function_call_expression"
            | "ambiguous_function_call_expression"
            | "func0op_call_expression"
            | "func1op_call_expression" => Some(self.text(node.child_by_field_name("function")?)),
            "method_call_expression" => Some(self.text(node.child_by_field_name("method")?)),
            _ => None,
        }
    }

    fn source(&self, node: Node) -> bool {
        match node.kind() {
            "method_call_expression" => {
                let Some(method) = self.call_name(node) else {
                    return false;
                };
                let invocant = node
                    .child_by_field_name("invocant")
                    .map_or("", |n| self.text(n));
                REQUEST_METHODS.contains(&method)
                    || (REQUEST_OBJECT_METHODS.contains(&method) && request_object(invocant))
            }
            "function_call_expression" | "ambiguous_function_call_expression" => self
                .call_name(node)
                .is_some_and(|name| REQUEST_FUNCTIONS.contains(&name)),
            "bareword" => {
                self.text(node) == "params"
                    && node
                        .parent()
                        .is_some_and(|p| p.kind() == "hash_element_expression")
            }
            "hash_element_expression" => {
                let Some(key) = node.child_by_field_name("key") else {
                    return false;
                };
                let key = self.text(key).trim_matches(['\'', '"']);
                self.container(node).as_deref() == Some("%ENV")
                    && (key.starts_with("HTTP_")
                        || matches!(
                            key,
                            "QUERY_STRING" | "REQUEST_URI" | "PATH_INFO" | "CONTENT_TYPE"
                        ))
            }
            _ => false,
        }
    }

    fn tainted(&self, node: Node, depth: usize) -> bool {
        if depth > 64 {
            return false;
        }
        if self.source(node) {
            return true;
        }
        if self
            .call_name(node)
            .is_some_and(|name| SANITIZERS.contains(&name))
        {
            return false;
        }
        match node.kind() {
            "scalar" | "array" | "hash" => {
                return self
                    .variable(node)
                    .is_some_and(|name| self.is_tainted_name(node, &name));
            }
            "hash_element_expression" | "array_element_expression" => {
                return self
                    .container(node)
                    .is_some_and(|name| self.is_tainted_name(node, &name));
            }
            // Regex matches yield booleans or captures that passed the pattern (Perl's untaint idiom).
            "binary_expression"
                if node
                    .child_by_field_name("operator")
                    .is_some_and(|op| matches!(self.text(op), "=~" | "!~")) =>
            {
                return false;
            }
            "heredoc_token" => {
                return self
                    .heredocs
                    .get(&node.id())
                    .is_some_and(|body| self.tainted(*body, depth + 1));
            }
            "block" | "anonymous_subroutine_expression" => return false,
            _ => (),
        }
        node.named_children(&mut node.walk())
            .any(|child| self.tainted(child, depth + 1))
    }

    /// Arguments of a call, flattening one list expression.
    fn arguments(&self, node: Node<'a>) -> Vec<Node<'a>> {
        let Some(args) = node.child_by_field_name("arguments") else {
            return vec![];
        };
        if matches!(args.kind(), "list_expression" | "parenthesized_expression") {
            args.named_children(&mut args.walk()).collect()
        } else {
            vec![args]
        }
    }

    /// Values after `key =>` pairs among call arguments.
    fn pairs(&self, items: &[Node<'a>]) -> Vec<(&'a str, Node<'a>)> {
        items
            .windows(2)
            .filter(|w| {
                matches!(
                    w[0].kind(),
                    "autoquoted_bareword" | "string_literal" | "interpolated_string_literal"
                )
            })
            .map(|w| (self.text(w[0]).trim_matches(['\'', '"', '-']), w[1]))
            .collect()
    }

    fn literal(&self, node: Node) -> Option<&'a str> {
        match node.kind() {
            "number" => Some(self.text(node)),
            "string_literal" | "interpolated_string_literal"
                if !node
                    .named_children(&mut node.walk())
                    .any(|c| c.named_child_count() > 0) =>
            {
                Some(self.text(node).trim_matches(['\'', '"']))
            }
            _ => None,
        }
    }

    fn dynamic_sql(&self, node: Node, depth: usize) -> bool {
        if depth > 32 || self.call_name(node) == Some("quote") {
            return false;
        }
        match node.kind() {
            "interpolated_string_literal" | "heredoc_content" => node_contains(
                node,
                &[
                    "scalar",
                    "array",
                    "hash_element_expression",
                    "array_element_expression",
                    "method_call_expression",
                ],
            ),
            "heredoc_token" => self
                .heredocs
                .get(&node.id())
                .is_some_and(|body| self.dynamic_sql(*body, depth + 1)),
            "binary_expression" => node.named_children(&mut node.walk()).any(|child| {
                self.dynamic_sql(child, depth + 1)
                    || child.kind() == "scalar" && self.tainted(child, 0)
            }),
            "function_call_expression" if self.call_name(node) == Some("sprintf") => self
                .arguments(node)
                .iter()
                .skip(1)
                .any(|arg| self.literal(*arg).is_none()),
            _ => self.tainted(node, 0),
        }
    }

    fn matches(&self) -> Vec<Match> {
        let mut found = Vec::new();
        for &node in &self.nodes {
            let line = node.start_position().row as u64 + 1;
            let mut emit = |id| found.push((line, id));
            match node.kind() {
                "command_string" if self.tainted(node, 0) => emit("perl-command-injection"),
                "eval_expression" => {
                    let body = node.named_children(&mut node.walk()).last();
                    if body.is_some_and(|b| b.kind() != "block" && self.tainted(b, 0)) {
                        emit("perl-code-injection");
                    }
                }
                "require_expression"
                    if node
                        .named_children(&mut node.walk())
                        .any(|c| c.kind() != "bareword" && self.tainted(c, 0)) =>
                {
                    emit("perl-code-injection")
                }
                "assignment_expression" => self.assignment(node, &mut emit),
                "function_call_expression"
                | "ambiguous_function_call_expression"
                | "func1op_call_expression"
                | "func0op_call_expression" => self.function(node, &mut emit),
                "method_call_expression" => self.method(node, &mut emit),
                "list_expression" => self.options(node, &mut emit),
                _ => (),
            }
        }
        found
    }

    /// Key-value lists in any call: TLS verification switched off.
    fn options(&self, node: Node<'a>, emit: &mut impl FnMut(&'static str)) {
        let items: Vec<_> = node.named_children(&mut node.walk()).collect();
        if self.pairs(&items).iter().any(|(key, value)| {
            matches!(*key, "verify_hostname" | "verify_SSL" | "SSL_verify_mode")
                && (matches!(self.literal(*value), Some("0" | ""))
                    || self.text(*value).ends_with("SSL_VERIFY_NONE"))
        }) {
            emit("perl-tls-verification-disabled");
        }
    }

    fn assignment(&self, node: Node<'a>, emit: &mut impl FnMut(&'static str)) {
        let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) else {
            return;
        };
        if self.text(left).replace(' ', "") == "$ENV{PERL_LWP_SSL_VERIFY_HOSTNAME}"
            && matches!(self.literal(right), Some("0" | ""))
        {
            emit("perl-tls-verification-disabled");
        }
        let secret = self.names(left).iter().any(|name| {
            let name = name.to_ascii_lowercase();
            [
                "token",
                "secret",
                "passw",
                "nonce",
                "salt",
                "otp",
                "apikey",
                "api_key",
                "session_id",
                "sessionid",
                "csrf",
                "reset",
            ]
            .iter()
            .any(|word| name.contains(word))
        });
        if secret && node_calls(self, right, "rand") {
            emit("perl-insecure-random");
        }
    }

    fn function(&self, node: Node<'a>, emit: &mut impl FnMut(&'static str)) {
        let Some(name) = self.call_name(node) else {
            return;
        };
        let name = name.rsplit("::").next().unwrap_or(name);
        let args = self.arguments(node);
        let tainted = |i: usize| args.get(i).is_some_and(|a| self.tainted(*a, 0));
        match name {
            "system" | "exec" if tainted(0) => emit("perl-command-injection"),
            "open" => match args.len() {
                2 if tainted(1) => emit("perl-command-injection"),
                3.. => {
                    let mode = self.literal(args[1]).unwrap_or_default();
                    if mode.contains('|') && args[2..].iter().any(|a| self.tainted(*a, 0)) {
                        emit("perl-command-injection");
                    } else if !mode.contains('|') && tainted(2) {
                        emit("perl-path-traversal");
                    }
                }
                _ => (),
            },
            "sysopen" if tainted(1) => emit("perl-path-traversal"),
            "unlink" | "rmdir" | "rename" | "read_file" | "write_file" | "path" | "slurp"
                if tainted(0) =>
            {
                emit("perl-path-traversal")
            }
            "opendir" if tainted(1) => emit("perl-path-traversal"),
            "print" | "printf" | "say" => {
                let handle = node
                    .named_children(&mut node.walk())
                    .find(|c| c.kind() == "indirect_object");
                if handle.is_none_or(|h| self.text(h) == "STDOUT")
                    && args.iter().any(|a| self.tainted(*a, 0))
                {
                    emit("perl-reflected-xss");
                }
            }
            "redirect" if tainted(0) => emit("perl-open-redirect"),
            "thaw" | "retrieve" | "fd_retrieve" | "nretrieve" => {
                emit("perl-unsafe-deserialization")
            }
            "mktemp" | "tmpnam" => emit("perl-insecure-temp-file"),
            _ => (),
        }
        if WEAK_HASHES.contains(&name) {
            emit("perl-weak-hash");
        }
        if FAST_HASHES.contains(&name) && args.iter().any(|a| password(self, *a)) {
            emit("perl-password-fast-hash");
        }
    }

    fn method(&self, node: Node<'a>, emit: &mut impl FnMut(&'static str)) {
        let Some(method) = self.call_name(node) else {
            return;
        };
        let invocant = node
            .child_by_field_name("invocant")
            .map_or("", |n| self.text(n));
        let args = self.arguments(node);
        let first_tainted = args.first().is_some_and(|a| self.tainted(*a, 0));
        let pairs = self.pairs(&args);
        let nested: Vec<_> = std::iter::once(node)
            .chain(descendants(node, "list_expression"))
            .flat_map(|list| {
                let items: Vec<_> = list.named_children(&mut list.walk()).collect();
                self.pairs(&items)
            })
            .collect();
        match method {
            m if DBI_METHODS.contains(&m)
                && database_handle(invocant)
                && args.first().is_some_and(|a| self.dynamic_sql(*a, 0)) =>
            {
                emit("perl-sql-injection")
            }
            "redirect" | "redirect_to" if first_tainted => emit("perl-open-redirect"),
            "render" | "render_to_string" => {
                if pairs
                    .iter()
                    .any(|(k, v)| *k == "text" && self.tainted(*v, 0))
                {
                    emit("perl-reflected-xss");
                }
                if pairs
                    .iter()
                    .any(|(k, v)| *k == "inline" && self.tainted(*v, 0))
                {
                    emit("perl-code-injection");
                }
            }
            "insecure" if args.first().and_then(|a| self.literal(*a)) == Some("1") => {
                emit("perl-tls-verification-disabled")
            }
            "secrets" | "secret"
                if args.first().is_some_and(|a| {
                    self.literal(*a).is_some_and(|s| !s.is_empty())
                        || (a.kind() == "anonymous_array_expression"
                            && a.named_children(&mut a.walk())
                                .any(|s| self.literal(s).is_some_and(|s| !s.is_empty())))
                }) =>
            {
                emit("perl-hardcoded-secret")
            }
            "new" if matches!(invocant, "Digest::MD5" | "Digest::SHA1") => emit("perl-weak-hash"),
            "new"
                if invocant == "Digest::SHA"
                    && args.first().and_then(|a| self.literal(*a)) == Some("1") =>
            {
                emit("perl-weak-hash")
            }
            "thaw" if invocant == "Storable" => emit("perl-unsafe-deserialization"),
            _ => (),
        }
        let set = |keys: &[&str], value| {
            nested
                .iter()
                .any(|(k, v)| keys.contains(k) && self.literal(*v) == Some(value))
        };
        if (invocant.contains("XML::LibXML")
            || matches!(method, "load_xml" | "parse_string" | "parse_file"))
            && set(&["expand_entities", "load_ext_dtd"], "1")
        {
            emit("perl-xml-external-entities");
        }
        if (method.eq_ignore_ascii_case("cookie") || invocant.contains("Cookie"))
            && set(&["secure", "httponly", "HttpOnly"], "0")
        {
            emit("perl-cookie-insecure");
        }
    }
}

fn scope(node: Node) -> usize {
    let mut current = node.parent();
    while let Some(n) = current {
        if matches!(
            n.kind(),
            "subroutine_declaration_statement"
                | "anonymous_subroutine_expression"
                | "method_declaration_statement"
        ) {
            return n.id();
        }
        current = n.parent();
    }
    0
}

fn descendants<'a>(node: Node<'a>, kind: &str) -> Vec<Node<'a>> {
    let mut found = Vec::new();
    for child in node.named_children(&mut node.walk()) {
        if child.kind() == kind {
            found.push(child);
        }
        found.extend(descendants(child, kind));
    }
    found
}

fn node_contains(node: Node, kinds: &[&str]) -> bool {
    node.named_children(&mut node.walk())
        .any(|c| kinds.contains(&c.kind()) || node_contains(c, kinds))
}

fn node_calls(file: &File, node: Node, name: &str) -> bool {
    file.call_name(node) == Some(name)
        || node
            .named_children(&mut node.walk())
            .any(|c| node_calls(file, c, name))
}

fn password(file: &File, node: Node) -> bool {
    let names = match node.kind() {
        "scalar" => file.variable(node).into_iter().collect::<Vec<_>>(),
        "hash_element_expression" => node
            .child_by_field_name("key")
            .map(|k| vec![file.text(k).to_owned()])
            .unwrap_or_default(),
        _ => return false,
    };
    names.iter().any(|n| {
        let n = n.trim_start_matches(['$', '@', '%']).to_ascii_lowercase();
        matches!(
            n.as_str(),
            "password" | "passwd" | "pass" | "pwd" | "passphrase"
        ) || n.ends_with("_password")
    })
}

fn request_object(invocant: &str) -> bool {
    let last = invocant.rsplit("->").next().unwrap_or(invocant);
    matches!(last.trim_start_matches('$'), "req" | "request")
}

fn database_handle(invocant: &str) -> bool {
    let last = invocant
        .rsplit("->")
        .next()
        .unwrap_or(invocant)
        .trim_start_matches('$')
        .to_ascii_lowercase();
    invocant.contains("DBI->connect")
        || [
            "dbh",
            "db",
            "database",
            "conn",
            "connection",
            "handle",
            "storage",
            "sth",
        ]
        .iter()
        .any(|word| last == *word || last.ends_with(&format!("_{word}")))
}

#[test]
fn keeps_partial_matches_and_skips_links() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path().canonicalize()?;
    std::fs::write(root.join("broken.pl"), "my $x = ;\nsystem(param('cmd'));\n")?;
    std::fs::create_dir(root.join("t"))?;
    std::fs::write(root.join("t/ignored.pl"), "system(param('cmd'));\n")?;
    std::os::unix::fs::symlink(root.join("broken.pl"), root.join("link.pl"))?;
    let (files, complete) = walk(&root)?;
    assert!(complete);
    assert_eq!(files, [root.join("broken.pl")]);
    let deadline = Instant::now() + std::time::Duration::from_secs(10);
    let (matches, parsed) = analyze(&files[0], deadline)?;
    assert!(!parsed);
    assert_eq!(matches, [(2, "perl-command-injection")]);
    Ok(())
}
