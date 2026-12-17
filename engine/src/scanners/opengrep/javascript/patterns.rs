use super::{
    finding,
    taint::{self, args, named, optional, unwrap},
};
use crate::scanners::providers::Match;
use regex::Regex;
use std::{collections::HashMap, sync::LazyLock, time::Instant};
use tree_sitter::Node;

pub(super) const RULES: [&str; 26] = [
    "js-dynamic-function",
    "node-https-legacy-minimum",
    "node-https-request-tls",
    "node-global-tls",
    "node-https-agent-tls",
    "node-tls-client",
    "react-dangerous-html",
    "angular-trust-bypass",
    "node-unsafe-deserialization",
    "node-xml-external-entities",
    "node-weak-hash",
    "node-password-fast-hash",
    "node-weak-cipher",
    "node-insecure-random",
    "jwt-none-algorithm",
    "jwt-ignore-expiration",
    "jwt-hardcoded-secret",
    "express-session-hardcoded-secret",
    "node-cookie-insecure",
    "express-cors-any-origin-credentials",
    "helmet-protection-disabled",
    "node-tls-options-unverified",
    "node-sensitive-logging",
    "frontend-env-secret",
    "postmessage-any-origin",
    "electron-insecure-webpreferences",
];

const DESERIALIZERS: &[&str] = &["node-serialize", "serialize-to-js", "funcster", "cryo"];
const DESERIALIZE: &[&str] = &["unserialize", "deserialize", "parse", "deepDeserialize"];
const LOG_LEVELS: &[&str] = &[
    "log", "info", "warn", "error", "debug", "trace", "verbose", "fatal",
];

macro_rules! regex {
    ($pattern:literal) => {{
        static RE: LazyLock<Regex> = LazyLock::new(|| Regex::new($pattern).unwrap());
        &*RE
    }};
}

pub(super) fn log_start(src: &str) -> Option<usize> {
    regex!(r"(?i-u:\b(?:console|log|logger|winston|pino|bunyan)\b)")
        .find(src)
        .map(|m| m.start())
}

pub(super) fn random_name() -> &'static Regex {
    regex!(
        r"(?i)(token|secret|passw|nonce|salt|otp|apikey|api_key|sessionid|session_id|csrf|reset|verif|invite|activation)"
    )
}

fn secret_name(name: &str) -> bool {
    regex!(r"(?i)^(?-u:\w+\.)*(password|passwd|pwd|secret|client_?secret|api_?key|access_?token|refresh_?token|auth_?token|id_?token|token|private_?key|authorization|credentials?)$").is_match(name)
}

pub(super) fn candidate(word: &str, logging: bool) -> bool {
    matches!(
        word,
        "Function"
            | "minVersion"
            | "NODE_TLS_REJECT_UNAUTHORIZED"
            | "rejectUnauthorized"
            | "dangerouslySetInnerHTML"
            | "require"
            | "noent"
            | "createHash"
            | "createHmac"
            | "createCipher"
            | "createCipheriv"
            | "createDecipher"
            | "createDecipheriv"
            | "verify"
            | "sign"
            | "secret"
            | "cookieSession"
            | "cookieParser"
            | "secure"
            | "httpOnly"
            | "helmet"
            | "strictSSL"
            | "tlsAllowInvalidCertificates"
            | "tlsAllowInvalidHostnames"
            | "tlsInsecure"
            | "sslValidate"
            | "checkServerIdentity"
            | "postMessage"
            | "webPreferences"
    ) || word.starts_with("bypassSecurityTrust")
        || DESERIALIZERS.contains(&word)
        || (word.contains('_')
            && regex!(r"^(NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|GATSBY|PUBLIC)_")
                .is_match(word))
        || logging && secret_name(word)
}

#[derive(Clone, Debug, PartialEq)]
enum Value {
    Text(String),
    Bool(bool),
    Number(f64),
    Null,
    Undefined,
}

struct Write<'a> {
    node: Node<'a>,
    scope: Node<'a>,
    value: Option<Node<'a>>,
}

#[derive(Clone, Copy)]
struct Import<'a> {
    node: Node<'a>,
    scope: Node<'a>,
    module: &'a str,
    local: &'a str,
    imported: Option<&'a str>,
    canonical: bool,
}

struct File<'a> {
    src: &'a str,
    nodes: Vec<Node<'a>>,
    writes: HashMap<&'a str, Vec<Write<'a>>>,
    aliases: HashMap<&'a str, Vec<Import<'a>>>,
    deserializers: Vec<Import<'a>>,
    matches: Vec<Match>,
    work: std::cell::Cell<usize>,
    log_start: Option<usize>,
}

type Check<T> = Result<T, ()>;

pub(super) fn analyze(root: Node<'_>, src: &str, deadline: Instant) -> Option<(Vec<Match>, bool)> {
    let mut file = File {
        src,
        nodes: Vec::new(),
        writes: HashMap::new(),
        aliases: HashMap::new(),
        deserializers: Vec::new(),
        matches: Vec::new(),
        work: Default::default(),
        log_start: log_start(src),
    };
    file.collect(root, deadline).ok()?;
    file.check(deadline).ok()?;
    let flow = taint::relevant(src)
        && (taint::may_import_sink(src)
            || file
                .nodes
                .iter()
                .any(|&node| taint::possible_sink(node, src)))
        && (src.contains("addEventListener") && src.contains("message")
            || file
                .nodes
                .iter()
                .any(|&node| taint::possible_source(node, src)));
    Some((file.matches, flow))
}

fn parenthesized(mut n: Node) -> Node {
    while let Some(p) = n
        .parent()
        .filter(|p| p.kind() == "parenthesized_expression")
    {
        n = p;
    }
    n
}

fn regex_node(mut n: Node, non_null: bool) -> Option<Node> {
    loop {
        n = match n.kind() {
            "non_null_expression" if !non_null => return None,
            "non_null_expression" | "as_expression" | "satisfies_expression" => n.named_child(0)?,
            "type_assertion" => n.named_child(1)?,
            "parenthesized_expression" => {
                let innermost = unwrap(n);
                return (innermost.kind() == "identifier").then_some(innermost);
            }
            _ => return Some(n),
        };
    }
}

fn contains(outer: Node, inner: Node) -> bool {
    outer.start_byte() <= inner.start_byte() && inner.end_byte() <= outer.end_byte()
}

fn scope(node: Node<'_>) -> Node<'_> {
    let mut scope = node;
    while let Some(p) = scope.parent() {
        scope = p;
        if block_scope(p.kind()) {
            break;
        }
    }
    scope
}

fn block_scope(kind: &str) -> bool {
    matches!(
        kind,
        "program"
            | "statement_block"
            | "switch_case"
            | "switch_default"
            | "class_body"
            | "arrow_function"
    )
}

fn standalone_binding(write: &Write<'_>) -> bool {
    // Opengrep can propagate a declaration past a standalone block.
    write.node.kind() == "variable_declarator"
        && write.scope.kind() == "statement_block"
        && write
            .scope
            .parent()
            .is_some_and(|p| matches!(p.kind(), "program" | "statement_block"))
}

fn field<'a>(node: Node<'a>, name: &str) -> Option<Node<'a>> {
    node.child_by_field_name(name).map(unwrap)
}

fn member(node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    (node.kind() == "member_expression").then_some(())?;
    Some((
        field(node, "object")?,
        node.child_by_field_name("property")?,
    ))
}

fn callee(node: Node<'_>) -> Option<Node<'_>> {
    field(
        node,
        if node.kind() == "new_expression" {
            "constructor"
        } else {
            "function"
        },
    )
}

fn function(node: Node) -> bool {
    matches!(
        node.kind(),
        "function_declaration"
            | "generator_function_declaration"
            | "function_expression"
            | "generator_function"
            | "arrow_function"
            | "method_definition"
    )
}

impl<'a> File<'a> {
    fn text(&self, n: Node) -> &'a str {
        &self.src[n.byte_range()]
    }

    fn write(&mut self, node: Node<'a>, name: Node<'a>, value: Option<Node<'a>>, scope: Node<'a>) {
        if matches!(
            name.kind(),
            "identifier"
                | "undefined"
                | "shorthand_property_identifier_pattern"
                | "property_identifier"
        ) {
            self.writes
                .entry(self.text(name))
                .or_default()
                .push(Write { node, scope, value });
        } else if matches!(
            name.kind(),
            "object_pattern"
                | "array_pattern"
                | "rest_pattern"
                | "assignment_pattern"
                | "object_assignment_pattern"
                | "pair_pattern"
        ) {
            if let Some(value) = field(name, "value").filter(|_| name.kind() == "pair_pattern") {
                self.write(node, value, None, scope);
            } else {
                for name in
                    named(name)
                        .into_iter()
                        .take(if name.kind().ends_with("assignment_pattern") {
                            1
                        } else {
                            usize::MAX
                        })
                {
                    self.write(node, name, None, scope);
                }
            }
        }
    }

    fn collect(&mut self, root: Node<'a>, deadline: Instant) -> Check<()> {
        let mut cursor = root.walk();
        let mut count = 0;
        let mut depth = 0;
        let mut scopes = vec![(0, root)];
        loop {
            let n = cursor.node();
            let kind = n.kind();
            if n.is_named() {
                count += 1;
                if depth > 1024 || count % 1024 == 0 && Instant::now() >= deadline {
                    return Err(());
                }
                let enclosing = scopes.last().unwrap().1;
                match kind {
                    "variable_declarator" => {
                        if let Some(name) = field(n, "name") {
                            self.write(n, name, n.child_by_field_name("value"), enclosing);
                        }
                        self.nodes.push(n);
                    }
                    "assignment_expression"
                    | "augmented_assignment_expression"
                    | "update_expression" => {
                        if let Some(name) = field(n, "left").or_else(|| field(n, "argument")) {
                            self.write(
                                n,
                                name,
                                n.child_by_field_name("right")
                                    .filter(|_| kind == "assignment_expression"),
                                enclosing,
                            );
                            if let Some((_, prop)) = member(name).filter(|(r, p)| {
                                r.kind() == "this" && p.kind() == "property_identifier"
                            }) {
                                self.write(n, prop, n.child_by_field_name("right"), enclosing);
                            }
                        }
                        self.nodes.push(n);
                    }
                    "public_field_definition" | "field_definition" => {
                        if let Some(name) = field(n, "name").or_else(|| field(n, "property")) {
                            self.write(n, name, n.child_by_field_name("value"), enclosing);
                        }
                    }
                    "import_statement"
                    | "decorator"
                    | "call_expression"
                    | "new_expression"
                    | "object"
                    | "member_expression"
                    | "jsx_element"
                    | "jsx_self_closing_element" => self.nodes.push(n),
                    "for_in_statement" => {
                        if let Some(name) = field(n, "left") {
                            self.write(n, name, None, n);
                        }
                    }
                    "function_declaration"
                    | "generator_function_declaration"
                    | "function_expression"
                    | "generator_function"
                    | "arrow_function"
                    | "method_definition"
                    | "catch_clause" => {
                        if let Some(p) = field(n, "parameters").or_else(|| field(n, "parameter")) {
                            let params = if p.kind() == "formal_parameters" {
                                named(p)
                            } else {
                                vec![p]
                            };
                            for p in params {
                                self.write(n, field(p, "pattern").unwrap_or(p), None, n);
                            }
                        }
                        if let Some(name) =
                            field(n, "name").filter(|_| kind.ends_with("declaration"))
                        {
                            self.write(n, name, None, enclosing);
                        }
                    }
                    _ => (),
                }
            }
            if cursor.goto_first_child() {
                if depth != 0 && block_scope(kind) {
                    scopes.push((depth, n));
                }
                depth += 1;
                continue;
            }
            while !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    return Ok(());
                }
                depth -= 1;
                if depth != 0 && scopes.last().unwrap().0 == depth {
                    scopes.pop();
                }
            }
        }
    }

    fn literal(&self, n: Node) -> Option<&'a str> {
        let s = self.text(n);
        match n.kind() {
            "string" => s.get(1..s.len().checked_sub(1)?),
            "template_string" if !named(n).iter().any(|n| n.kind() == "template_substitution") => {
                s.get(1..s.len().checked_sub(1)?)
            }
            _ => None,
        }
    }

    fn text_value(&self, n: Node) -> Check<Option<String>> {
        Ok(match self.value(n, 0)? {
            Some(Value::Text(s)) => Some(s),
            _ => None,
        })
    }

    fn has_text(&self, n: Node, s: &str) -> Check<bool> {
        Ok(self.text_value(n)?.as_deref() == Some(s))
    }

    fn is(&self, n: Node, value: Value) -> Check<bool> {
        Ok(self.value(n, 0)? == Some(value))
    }

    fn value(&self, node: Node, depth: usize) -> Check<Option<Value>> {
        self.work.set(self.work.get() + 1);
        if depth >= 24 || self.work.get() > 200_000 {
            return Err(());
        }
        let n = unwrap(node);
        if let Some(s) = self.literal(n) {
            return Ok(Some(Value::Text(s.to_owned())));
        }
        let val = |n| self.value(n, depth + 1);
        let binding_value = |mut n: Node| {
            while n.kind() == "parenthesized_expression" {
                n = n.named_child(0).ok_or(())?;
            }
            // Opengrep strips type wrappers when matching expressions, not when folding initializers.
            if matches!(
                n.kind(),
                "as_expression" | "type_assertion" | "satisfies_expression" | "non_null_expression"
            ) {
                Ok(None)
            } else {
                self.value(n, depth + 1)
            }
        };
        let result = match n.kind() {
            "true" => Some(Value::Bool(true)),
            "false" => Some(Value::Bool(false)),
            "null" => Some(Value::Null),
            "number" => self
                .text(n)
                .replace('_', "")
                .parse()
                .ok()
                .map(Value::Number),
            "identifier" | "undefined" | "shorthand_property_identifier" => {
                let writes = self.writes.get(self.text(n)).map_or(&[][..], Vec::as_slice);
                self.work.set(self.work.get() + writes.len());
                if self.work.get() > 200_000 {
                    return Err(());
                }
                let binding = writes
                    .iter()
                    .filter(|w| {
                        contains(w.scope, n)
                            && !matches!(
                                w.node.kind(),
                                "assignment_expression"
                                    | "augmented_assignment_expression"
                                    | "update_expression"
                            )
                    })
                    .min_by_key(|w| w.scope.end_byte() - w.scope.start_byte());
                if let Some(w) = binding {
                    let initial = w
                        .value
                        .filter(|_| w.node.end_byte() <= n.start_byte())
                        .map(binding_value)
                        .transpose()?
                        .flatten();
                    if initial.is_some()
                        && matches!(w.scope.kind(), "switch_case" | "switch_default")
                    {
                        return Err(());
                    }
                    for other in writes.iter().filter(|other| {
                        if other.node == w.node || other.node.start_byte() >= n.start_byte() {
                            return false;
                        }
                        if other.scope == w.scope {
                            return true;
                        }
                        if !contains(w.scope, other.scope) {
                            return false;
                        }
                        matches!(
                            other.node.kind(),
                            "assignment_expression"
                                | "augmented_assignment_expression"
                                | "update_expression"
                        ) || standalone_binding(other)
                    }) {
                        // A branch can only leave a constant here if at least one incoming value is constant.
                        if initial.is_some()
                            || other
                                .value
                                .map(binding_value)
                                .transpose()?
                                .flatten()
                                .is_some()
                        {
                            return Err(());
                        }
                    }
                    initial
                } else if writes.iter().any(|w| {
                    w.node.start_byte() < n.start_byte()
                        && (w.node.kind() == "assignment_expression" || standalone_binding(w))
                }) {
                    return Err(());
                } else if self.text(n) == "undefined" {
                    Some(Value::Undefined)
                } else {
                    None
                }
            }
            "member_expression" if member(n).is_some_and(|(o, _)| o.kind() == "this") => {
                let name = self.text(member(n).ok_or(())?.1);
                let mut class = n;
                while let Some(p) = class.parent().filter(|_| class.kind() != "class_body") {
                    class = p;
                }
                let writes = self
                    .writes
                    .get(name)
                    .into_iter()
                    .flatten()
                    .filter(|w| contains(class, w.node));
                let mut initializer = None;
                for w in writes {
                    if w.scope == class
                        && matches!(
                            w.node.kind(),
                            "public_field_definition" | "field_definition"
                        )
                        && w.node.end_byte() <= n.start_byte()
                        && initializer.is_none()
                    {
                        initializer = w.value;
                    } else if matches!(
                        w.node.kind(),
                        "public_field_definition"
                            | "field_definition"
                            | "assignment_expression"
                            | "augmented_assignment_expression"
                            | "update_expression"
                    ) {
                        return Err(());
                    }
                }
                if let Some(v) = initializer {
                    binding_value(v)?
                } else {
                    None
                }
            }
            "ternary_expression" => {
                let a = val(field(n, "consequence").ok_or(())?)?;
                let b = val(field(n, "alternative").ok_or(())?)?;
                if a == b { a } else { None }
            }
            "binary_expression" => {
                let a = val(field(n, "left").ok_or(())?)?;
                let b = val(field(n, "right").ok_or(())?)?;
                match (
                    self.text(n.child_by_field_name("operator").ok_or(())?),
                    a,
                    b,
                ) {
                    ("+", Some(Value::Text(mut a)), Some(Value::Text(b))) => {
                        a.push_str(&b);
                        if a.len() > super::super::MAX_BYTES as usize {
                            return Err(());
                        }
                        Some(Value::Text(a))
                    }
                    ("&&", Some(Value::Bool(a)), Some(Value::Bool(b))) => Some(Value::Bool(a && b)),
                    ("||", Some(Value::Bool(a)), Some(Value::Bool(b))) => Some(Value::Bool(a || b)),
                    ("===" | "!==", Some(a), Some(b)) => Some(Value::Bool(
                        (a == b)
                            == (self.text(n.child_by_field_name("operator").ok_or(())?) == "==="),
                    )),
                    (_, Some(_), Some(_)) => return Err(()),
                    _ => None,
                }
            }
            "unary_expression" => {
                let a = val(field(n, "argument").ok_or(())?)?;
                match (self.text(n.child_by_field_name("operator").ok_or(())?), a) {
                    ("!", Some(Value::Bool(b))) => Some(Value::Bool(!b)),
                    ("void", _) => None,
                    (_, Some(_)) => return Err(()),
                    _ => None,
                }
            }
            "template_string" => {
                let mut parts = String::new();
                for child in named(n) {
                    if child.kind() == "template_substitution" {
                        let item = named(child).first().copied().ok_or(())?;
                        match val(item)? {
                            Some(Value::Text(s)) => parts.push_str(&s),
                            Some(_) => return Err(()),
                            None => return Ok(None),
                        }
                    } else {
                        parts.push_str(self.text(child));
                    }
                    if parts.len() > super::super::MAX_BYTES as usize {
                        return Err(());
                    }
                }
                Some(Value::Text(parts))
            }
            "call_expression"
                if callee(n)
                    .and_then(member)
                    .is_some_and(|(_, p)| self.text(p) == "concat") =>
            {
                let (recv, _) = member(callee(n).ok_or(())?).ok_or(())?;
                let Some(Value::Text(mut s)) = val(recv)? else {
                    return Ok(None);
                };
                for a in args(n) {
                    match val(a)? {
                        Some(Value::Text(part)) => s.push_str(&part),
                        Some(_) => return Err(()),
                        None => return Ok(None),
                    }
                    if s.len() > super::super::MAX_BYTES as usize {
                        return Err(());
                    }
                }
                Some(Value::Text(s))
            }
            _ => None,
        };
        Ok(result)
    }

    fn properties<'b>(
        &'b self,
        node: &'b Node<'a>,
        cursor: &'b mut tree_sitter::TreeCursor<'a>,
    ) -> impl Iterator<Item = (&'a str, Node<'a>)> + 'b {
        let n = node;
        n.named_children(cursor)
            .take(if n.kind() == "object" { usize::MAX } else { 0 })
            .filter_map(|p| match p.kind() {
                "pair" => {
                    let key = field(p, "key")?;
                    if !matches!(key.kind(), "property_identifier" | "string" | "number") {
                        return None;
                    }
                    Some((
                        self.literal(key).unwrap_or_else(|| self.text(key)),
                        field(p, "value")?,
                    ))
                }
                "shorthand_property_identifier" => Some((self.text(p), p)),
                "method_definition" => Some((self.text(field(p, "name")?), p)),
                _ => None,
            })
    }

    fn has(&self, n: Node<'a>, name: &str, test: impl Fn(Node<'a>) -> Check<bool>) -> Check<bool> {
        let n = unwrap(n);
        if n.kind() != "object" {
            return Ok(false);
        }
        Self::property_matches(self.properties(&n, &mut n.walk()), name, test)
    }

    fn property_matches(
        props: impl IntoIterator<Item = (&'a str, Node<'a>)>,
        name: &str,
        test: impl Fn(Node<'a>) -> Check<bool>,
    ) -> Check<bool> {
        for (k, v) in props {
            if k == name && test(v)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn flag(&self, n: Node<'a>, name: &str, enabled: bool) -> Check<bool> {
        self.has(n, name, |v| self.is(v, Value::Bool(enabled)))
    }

    fn property_text(&self, n: Node<'a>, name: &str, value: &str) -> Check<bool> {
        self.has(n, name, |v| {
            Ok(self.text_value(v)?.as_deref() == Some(value))
        })
    }

    fn name(&self, node: Node, parts: &[&str]) -> bool {
        let n = unwrap(node);
        match parts {
            [] => false,
            [last] => {
                matches!(
                    n.kind(),
                    "identifier" | "this" | "meta_property" | "undefined"
                ) && self.text(n) == *last
            }
            [head @ .., last] => {
                !optional(n)
                    && member(n).is_some_and(|(o, p)| self.text(p) == *last && self.name(o, head))
            }
        }
    }

    fn active(&self, alias: Import<'a>, at: Node) -> bool {
        alias.node.end_byte() <= at.start_byte() && contains(alias.scope, at)
    }

    fn aliases<'b>(&'b self, n: Node<'b>) -> impl Iterator<Item = Import<'a>> + 'b {
        let name = self.text(n);
        self.aliases
            .get(name)
            .into_iter()
            .flatten()
            .copied()
            .filter(move |a| {
                n.kind() == "identifier"
                    && self.active(*a, n)
                    && !self.writes.get(name).into_iter().flatten().any(|w| {
                        w.node != a.node
                            && contains(a.scope, w.scope)
                            && contains(w.scope, n)
                            && w.node.kind() != "assignment_expression"
                    })
            })
    }

    fn canonical(&self, node: Node, parts: &[&str]) -> bool {
        let n = unwrap(node);
        let kind = n.kind();
        match parts {
            [head @ .., last] if !head.is_empty() && kind == "member_expression" => {
                n.child_by_field_name("property")
                    .is_some_and(|p| self.text(p) == *last)
                    && !optional(n)
                    && n.child_by_field_name("object")
                        .is_some_and(|recv| self.canonical(recv, head))
            }
            [module] => {
                matches!(kind, "identifier" | "this" | "meta_property" | "undefined")
                    && self.text(n) == *module
                    || kind == "identifier"
                        && self
                            .aliases(n)
                            .any(|a| a.module == *module && a.imported.is_none())
            }
            [module, method] if kind == "identifier" => self
                .aliases(n)
                .any(|a| a.module == *module && a.imported == Some(*method)),
            _ => false,
        }
    }

    fn add_alias(&mut self, mut alias: Import<'a>) {
        if DESERIALIZERS.contains(&alias.module) {
            self.deserializers.push(alias);
        }
        if alias.canonical {
            if alias.node.kind() == "import_statement" {
                alias.module = alias.module.rsplit('/').next().unwrap_or(alias.module);
            }
            self.aliases.entry(alias.local).or_default().push(alias);
        }
    }

    fn textual_member(&self, n: Node) -> Option<&'a str> {
        (n.kind() == "member_expression")
            .then(|| n.child_by_field_name("property"))
            .flatten()
            .map(|p| self.text(p))
    }

    fn record_aliases(&mut self, n: Node<'a>) -> Check<()> {
        let src = self.src;
        let text = |n: Node| &src[n.byte_range()];
        if n.kind() == "import_statement" {
            let Some(module) = field(n, "source").and_then(|n| self.literal(n)) else {
                return Ok(());
            };
            let Some(clause) = named(n).into_iter().find(|c| c.kind() == "import_clause") else {
                return Ok(());
            };
            for part in named(clause) {
                let mut add = |local, imported, canonical| {
                    self.add_alias(Import {
                        node: n,
                        scope: scope(n),
                        module,
                        local,
                        imported,
                        canonical,
                    })
                };
                match part.kind() {
                    "identifier" if DESERIALIZERS.contains(&module) => add(text(part), None, false),
                    "namespace_import" => {
                        if let Some(local) = named(part).first() {
                            add(text(*local), None, true);
                        }
                    }
                    "named_imports" => {
                        for spec in named(part) {
                            if let Some(name) = field(spec, "name") {
                                add(
                                    text(field(spec, "alias").unwrap_or(name)),
                                    Some(text(name)),
                                    true,
                                );
                            }
                        }
                    }
                    _ => (),
                }
            }
        } else if let Some(call) = field(
            n,
            if n.kind() == "assignment_expression" {
                "right"
            } else {
                "value"
            },
        )
        .filter(|c| {
            c.kind() == "call_expression" && callee(*c).is_some_and(|f| self.name(f, &["require"]))
        }) {
            let a = args(call);
            let [arg] = a.as_slice() else {
                return Ok(());
            };
            let Some(target) = field(
                n,
                if n.kind() == "assignment_expression" {
                    "left"
                } else {
                    "name"
                },
            ) else {
                return Ok(());
            };
            let module = if let Some(m) = self.literal(unwrap(*arg)) {
                m
            } else {
                // The import patterns fold a module expression, but import-name resolution only uses quoted literals.
                if self
                    .text_value(*arg)?
                    .is_some_and(|m| DESERIALIZERS.contains(&m.as_str()))
                {
                    return Err(());
                }
                return Ok(());
            };
            let mut add = |local, imported| {
                self.add_alias(Import {
                    node: n,
                    scope: scope(n),
                    module,
                    local,
                    imported,
                    canonical: n.kind() == "variable_declarator" && arg.kind() == "string",
                })
            };
            match target.kind() {
                "identifier" | "member_expression" => add(text(target), None),
                "object_pattern" => {
                    for p in named(target) {
                        if p.kind() == "shorthand_property_identifier_pattern" {
                            add(text(p), Some(text(p)));
                        } else if let (Some(k), Some(v)) = (field(p, "key"), field(p, "value")) {
                            // The rule's shorthand binding and Opengrep's require-alias matching are not interchangeable.
                            if DESERIALIZERS.contains(&module)
                                && DESERIALIZE.contains(&text(k))
                                && text(k) != text(v)
                            {
                                return Err(());
                            }
                            add(text(v), Some(text(k)));
                        }
                    }
                }
                _ => (),
            }
        }
        Ok(())
    }

    fn hit(&mut self, rule: usize, n: Node) {
        self.matches.push(finding(parenthesized(n), RULES[rule]));
    }

    fn array_text(&self, n: Node, test: impl Fn(&str) -> bool) -> Check<bool> {
        let n = unwrap(n);
        if n.kind() == "array" {
            for item in named(n) {
                if self.text_value(item)?.as_deref().is_some_and(&test) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn calls(
        &mut self,
        n: Node<'a>,
        headers: &mut Vec<(Node<'a>, Node<'a>, &'a str, bool)>,
    ) -> Check<()> {
        let Some(f) = callee(n) else {
            return Ok(());
        };
        let new = n.kind() == "new_expression";
        let prop = self.textual_member(f);
        let method = prop.unwrap_or_else(|| self.text(f));
        if !matches!(
            method,
            "Function"
                | "Agent"
                | "request"
                | "get"
                | "connect"
                | "parseXml"
                | "parseXmlString"
                | "parseXmlAsync"
                | "SaxParser"
                | "DOMParser"
                | "createHash"
                | "createHmac"
                | "update"
                | "createCipher"
                | "createDecipher"
                | "createCipheriv"
                | "createDecipheriv"
                | "random"
                | "verify"
                | "sign"
                | "jwt"
                | "expressjwt"
                | "session"
                | "cookieSession"
                | "cookieParser"
                | "cookie"
                | "set"
                | "cors"
                | "enableCors"
                | "header"
                | "setHeader"
                | "helmet"
                | "postMessage"
                | "bypassSecurityTrustHtml"
                | "bypassSecurityTrustScript"
                | "bypassSecurityTrustStyle"
                | "bypassSecurityTrustUrl"
                | "bypassSecurityTrustResourceUrl"
        ) && !LOG_LEVELS.contains(&method)
            && !DESERIALIZE.contains(&method)
            && !self.aliases.contains_key(method)
        {
            return Ok(());
        }
        let a = args(n);
        let count = a.len();
        let mut hits = Vec::new();
        let mut hit = |rule: usize| hits.push(finding(parenthesized(n), RULES[rule]));
        let tls = |n| self.flag(n, "rejectUnauthorized", false);
        let any = |test: &dyn Fn(Node<'a>) -> Check<bool>| -> Check<bool> {
            for &n in &a {
                if test(n)? {
                    return Ok(true);
                }
            }
            Ok(false)
        };
        if new
            && self.canonical(f, &["Function"])
            && regex!(r"(?-u:\bFunction\b)").is_match(self.src)
        {
            hit(0);
        }
        if new && count == 1 && self.canonical(f, &["https", "Agent"]) {
            if self.has(a[0], "minVersion", |v| {
                Ok(matches!(
                    self.text_value(v)?.as_deref(),
                    Some("TLSv1" | "TLSv1.1")
                ))
            })? {
                hit(1);
            }
            if self.flag(a[0], "rejectUnauthorized", false)? {
                hit(4);
            }
        }
        if !new
            && (self.canonical(f, &["https", "get"]) || self.canonical(f, &["https", "request"]))
            && any(&tls)?
        {
            hit(2);
        }
        if !new && self.canonical(f, &["tls", "connect"]) && any(&tls)? {
            hit(5);
        }
        if !new
            && count == 1
            && prop.is_some_and(|p| {
                matches!(
                    p,
                    "bypassSecurityTrustHtml"
                        | "bypassSecurityTrustScript"
                        | "bypassSecurityTrustStyle"
                        | "bypassSecurityTrustUrl"
                        | "bypassSecurityTrustResourceUrl"
                )
            })
        {
            let arg = unwrap(a[0]);
            if arg.kind() != "template_string"
                && self.text_value(arg)?.is_none()
                && !callee(arg).is_some_and(|f| self.canonical(f, &["DOMPurify", "sanitize"]))
            {
                hit(7);
            }
        }
        if !new
            && !optional(f)
            && self.deserializers.iter().copied().any(|i| {
                self.active(i, n)
                    && if let Some(imported) = i.imported {
                        DESERIALIZE.contains(&imported)
                            && (prop == Some(imported)
                                || self.name(f, &[imported])
                                || self.name(f, &[i.local]))
                    } else {
                        DESERIALIZE.contains(&self.text(f))
                            || member(f).is_some_and(|(o, p)| {
                                self.text(o) == i.local && DESERIALIZE.contains(&self.text(p))
                            })
                    }
            })
        {
            hit(8);
        }
        if ((!new
            && count == 2
            && matches!(prop, Some("parseXml" | "parseXmlString" | "parseXmlAsync")))
            || (new && count == 1 && matches!(prop, Some("SaxParser" | "DOMParser"))))
            && self.flag(a[count - 1], "noent", true)?
        {
            hit(9);
        }
        let hash = count == 1
            && (self.canonical(f, &["crypto", "createHash"]) || self.name(f, &["createHash"]))
            || count >= 1
                && (self.canonical(f, &["crypto", "createHmac"]) || self.name(f, &["createHmac"]));
        if !new
            && hash
            && self.text_value(a[0])?.is_some_and(|v| {
                matches!(
                    v.to_ascii_lowercase().as_str(),
                    "md2" | "md4" | "md5" | "sha1" | "sha-1" | "ripemd" | "ripemd160" | "rmd160"
                )
            })
        {
            hit(10);
        }
        if !new
            && count >= 1
            && !optional(f)
            && prop == Some("update")
            && let Some((recv, _)) = member(f)
            && recv.kind() == "call_expression"
            && args(recv).len() == 1
            && let Some(hash) = callee(recv)
        {
            let qualified = self.canonical(hash, &["crypto", "createHash"]);
            let pw = regex!(r"(?i)^(.*[._])?(pass(word|wd|phrase)?|pwd)$");
            if (qualified || self.name(hash, &["createHash"]))
                && regex_node(a[0], true).is_some_and(|n| pw.is_match(self.text(n)))
                || qualified && self.password_inside(a[0], pw)?
            {
                hit(11);
            }
        }
        if !new && (self.canonical(f, &["crypto", "createCipher"]) || self.canonical(f, &["crypto", "createDecipher"]) || count >= 1 && (self.canonical(f, &["crypto", "createCipheriv"]) || self.canonical(f, &["crypto", "createDecipheriv"]) || self.name(f, &["createCipheriv"]) || self.name(f, &["createDecipheriv"])) && self.text_value(a[0])?.is_some_and(|s| regex!(r"(?i)(^(des|des3|des-ede|des-ede3|rc2|rc4|bf|blowfish|cast|idea|seed)(-|$))|^.*-ecb$|^aes[0-9]*$").is_match(&s))) { hit(12); }
        if !new && count >= 2 && prop == Some("verify") {
            if matches!(self.value(a[1], 0)?, Some(Value::Null | Value::Undefined))
                || count >= 3
                    && self.has(a[2], "algorithms", |a| self.array_text(a, |s| s == "none"))?
            {
                hit(14);
            }
            if count >= 3 && self.flag(a[2], "ignoreExpiration", true)? {
                hit(15);
            }
        }
        if !new
            && count >= 3
            && prop == Some("sign")
            && self.property_text(a[2], "algorithm", "none")?
        {
            hit(14);
        }
        let key = |n| {
            Ok(self
                .text_value(n)?
                .is_some_and(|s| !s.is_empty() && !s.contains('\n')))
        };
        if !new
            && (count >= 2
                && ["jwt", "jsonwebtoken"]
                    .into_iter()
                    .any(|m| self.canonical(f, &[m, "sign"]) || self.canonical(f, &[m, "verify"]))
                && key(a[1])?
                || count == 1
                    && (self.canonical(f, &["jwt"]) || self.canonical(f, &["expressjwt"]))
                    && self.has(a[0], "secret", key)?)
        {
            hit(16);
        }
        let session = !new && count == 1 && self.canonical(f, &["session"]);
        let cookie = !new && count == 1 && self.canonical(f, &["cookieSession"]);
        let str_val = |n| Ok(self.text_value(n)?.is_some());
        if session
            && (self.has(a[0], "secret", str_val)?
                || self.has(a[0], "secret", |a| self.array_text(a, |_| true))?)
            || cookie
                && (self.has(a[0], "secret", str_val)?
                    || self.has(a[0], "keys", |a| self.array_text(a, |_| true))?)
            || !new && count == 1 && self.canonical(f, &["cookieParser"]) && str_val(a[0])?
        {
            hit(17);
        }
        let insecure =
            |n| Ok::<_, ()>(self.flag(n, "secure", false)? || self.flag(n, "httpOnly", false)?);
        if session && self.has(a[0], "cookie", insecure)?
            || cookie && insecure(a[0])?
            || !new && count == 3 && matches!(prop, Some("cookie" | "set")) && insecure(a[2])?
        {
            hit(18);
        }
        if !new
            && count == 1
            && (self.canonical(f, &["cors"]) || prop == Some("enableCors"))
            && self.flag(a[0], "origin", true)?
            && self.flag(a[0], "credentials", true)?
        {
            hit(19);
        }
        if !new
            && count == 2
            && let Some((o, p)) = member(f)
            && matches!(self.text(p), "header" | "setHeader" | "set")
        {
            if self.name(a[1], &["req", "headers", "origin"])
                || self.textual_member(unwrap(a[1])) == Some("origin")
                    && member(unwrap(a[1])).is_some_and(|(o, _)| {
                        !optional(o) && self.textual_member(o) == Some("headers")
                    })
            {
                if self.has_text(a[0], "Access-Control-Allow-Origin")? {
                    headers.push((n, o, self.text(p), false));
                }
            } else {
                headers.push((n, o, self.text(p), true));
            }
        }
        if !new && count == 1 && self.canonical(f, &["helmet"]) {
            let options = unwrap(a[0]);
            for (name, value) in self.properties(&options, &mut options.walk()) {
                if matches!(
                    name,
                    "contentSecurityPolicy"
                        | "frameguard"
                        | "xFrameOptions"
                        | "hsts"
                        | "strictTransportSecurity"
                        | "noSniff"
                        | "xContentTypeOptions"
                ) && self.is(value, Value::Bool(false))?
                {
                    hit(20);
                    break;
                }
            }
        }
        if !new
            && count > 0
            && self
                .log_start
                .is_some_and(|p| p <= parenthesized(n).start_byte())
            && self.logger(f)
        {
            for &n_arg in &a {
                if self.logged_secret(n_arg)? {
                    hit(22);
                    break;
                }
            }
        }
        if !new
            && count >= 2
            && (prop == Some("postMessage") || self.canonical(f, &["postMessage"]))
            && self.has_text(a[1], "*")?
            || !new
                && count == 2
                && prop == Some("postMessage")
                && self.property_text(a[1], "targetOrigin", "*")?
        {
            hit(24);
        }
        self.matches.extend(hits);
        if !new && count == 0 && self.canonical(f, &["Math", "random"]) {
            self.random(n)?;
        }
        Ok(())
    }

    fn password_inside(&self, node: Node, re: &Regex) -> Check<bool> {
        let mut todo = vec![node];
        while let Some(n) = todo.pop() {
            self.work.set(self.work.get() + 1);
            if self.work.get() > 200_000 {
                return Err(());
            }
            if regex_node(n, true).is_some_and(|n| re.is_match(self.text(n))) {
                return Ok(true);
            }
            let n = unwrap(n);
            if !matches!(
                n.kind(),
                "template_string"
                    | "member_expression"
                    | "subscript_expression"
                    | "object"
                    | "string"
                    | "type_annotation"
            ) && !function(n)
            {
                todo.extend(named(n));
            }
        }
        Ok(false)
    }

    fn logger(&self, callee: Node) -> bool {
        let re = regex!(r"(?i)^(console|(this\.)?(log|logger|winston|pino|bunyan))$");
        if let Some((recv, prop)) = member(callee) {
            !optional(callee)
                && LOG_LEVELS.contains(&self.text(prop))
                && (re.is_match(self.text(recv))
                    || self
                        .aliases(recv)
                        .any(|i| i.imported.is_none() && re.is_match(i.module)))
        } else {
            self.aliases(callee).any(|i| {
                i.imported.is_some_and(|name| {
                    LOG_LEVELS.contains(&name)
                        && (re.is_match(i.module) || name == i.local && re.is_match(name))
                })
            })
        }
    }

    fn logged_secret(&self, arg: Node) -> Check<bool> {
        let expr = unwrap(arg);
        let secret = |n: Node| {
            regex_node(n, false).is_some_and(|n| n.kind() != "string" && secret_name(self.text(n)))
        };
        Ok(match expr.kind() {
            "template_string" => named(expr)
                .into_iter()
                .filter(|n| n.kind() == "template_substitution")
                .flat_map(named)
                .any(|n| unwrap(n).kind() == "identifier" && secret(n)),
            "binary_expression"
                if expr
                    .child_by_field_name("operator")
                    .is_some_and(|o| self.text(o) == "+") =>
            {
                let left = field(expr, "left").ok_or(())?;
                let right = expr.child_by_field_name("right").ok_or(())?;
                secret(right) && self.text_value(left)?.is_some()
            }
            _ => secret(arg),
        })
    }

    fn random(&mut self, call: Node<'a>) -> Check<()> {
        let name = random_name();
        let mut n = call;
        let mut return_value = false;
        let mut crossed_function = false;
        while let Some(p) = n.parent() {
            self.work.set(self.work.get() + 1);
            if self.work.get() > 200_000 {
                return Err(());
            }
            match p.kind() {
                "return_statement" => return_value = true,
                "arrow_function"
                    if field(p, "body")
                        .is_some_and(|b| b.kind() != "statement_block" && contains(b, call)) =>
                {
                    return_value = true;
                    crossed_function = true;
                }
                "arrow_function" | "function_expression" | "generator_function" => {
                    crossed_function = true
                }
                "function_declaration" | "generator_function_declaration" | "method_definition" => {
                    if return_value && field(p, "name").is_some_and(|n| name.is_match(self.text(n)))
                    {
                        self.hit(13, p);
                    }
                    crossed_function = true;
                }
                "variable_declarator" | "assignment_expression" | "pair" => {
                    let key = match p.kind() {
                        "variable_declarator" => "name",
                        "pair" => "key",
                        _ => "left",
                    };
                    if field(p, key).is_some_and(|k| name.is_match(self.text(k)))
                        && field(p, if key == "left" { "right" } else { "value" })
                            .is_some_and(|v| contains(v, call))
                    {
                        if crossed_function {
                            if return_value
                                && p.kind() == "variable_declarator"
                                && field(p, "value").is_some_and(function)
                            {
                                let decl = p.parent().ok_or(())?;
                                let end =
                                    decl.end_byte() - usize::from(self.text(decl).ends_with(';'));
                                self.matches.push(Match {
                                    end,
                                    ..finding(decl, RULES[13])
                                });
                            } else if return_value
                                && p.kind() == "pair"
                                && field(p, "value").is_some_and(function)
                            {
                                self.hit(13, p);
                            }
                        } else if p.kind() == "pair" {
                            self.hit(13, p.parent().ok_or(())?);
                        } else {
                            self.hit(13, p);
                        }
                    }
                }
                _ => (),
            }
            n = p;
        }
        Ok(())
    }

    fn html(&self, outer: Node<'a>, jsx: bool) -> Check<bool> {
        self.has(outer, "__html", |v| {
            if self.text_value(v)?.is_some() {
                return Ok(false);
            }
            let sanitized = v.kind() == "call_expression"
                && callee(v).is_some_and(|f| {
                    !optional(f) && self.textual_member(f) == Some("sanitize")
                        || jsx
                            && (self.canonical(f, &["sanitize"])
                                || self.canonical(f, &["sanitizeHtml"]))
                });
            Ok(!sanitized)
        })
    }

    fn tls_excluded(&self, mut n: Node) -> bool {
        while let Some(p) = n.parent() {
            if let Some(f) = callee(p)
                && (p.kind() == "new_expression" && self.canonical(f, &["https", "Agent"])
                    || p.kind() == "call_expression"
                        && (self.canonical(f, &["https", "request"])
                            || self.canonical(f, &["https", "get"])
                            || self.canonical(f, &["tls", "connect"])))
            {
                return true;
            }
            n = p;
        }
        false
    }

    fn objects(&mut self, n: Node<'a>) -> Check<()> {
        let props: Vec<_> = self.properties(&n, &mut n.walk()).collect();
        let entries = || props.iter().copied();
        if Self::property_matches(entries(), "dangerouslySetInnerHTML", |v| {
            self.html(v, false)
        })? {
            self.hit(6, n);
        }
        let tls_flags = [
            ("rejectUnauthorized", false),
            ("strictSSL", false),
            ("tlsAllowInvalidCertificates", true),
            ("tlsAllowInvalidHostnames", true),
            ("tlsInsecure", true),
            ("sslValidate", false),
        ];
        let mut tls = false;
        for (name, want) in tls_flags {
            if Self::property_matches(entries(), name, |v| self.is(v, Value::Bool(want)))? {
                tls = true;
                break;
            }
        }
        let tls = tls
            || Self::property_matches(entries(), "checkServerIdentity", |f| {
                if !function(f)
                    || field(f, "parameter").is_some()
                    || field(f, "parameters").is_some_and(|p| !named(p).is_empty())
                {
                    return Ok(false);
                }
                let Some(b) = field(f, "body") else {
                    return Ok(false);
                };
                if b.kind() == "statement_block" {
                    let stmts = named(b);
                    Ok(stmts.is_empty()
                        || matches!(stmts.as_slice(), [r] if r.kind() == "return_statement" && named(*r).first().is_some_and(|v| self.name(*v, &["undefined"]))))
                } else {
                    Ok(self.name(b, &["undefined"]))
                }
            })?;
        let electron = Self::property_matches(entries(), "webPreferences", |v| {
            for (name, want) in [
                ("nodeIntegration", true),
                ("nodeIntegrationInWorker", true),
                ("nodeIntegrationInSubFrames", true),
                ("contextIsolation", false),
                ("webSecurity", false),
                ("sandbox", false),
                ("allowRunningInsecureContent", true),
            ] {
                if self.flag(v, name, want)? {
                    return Ok(true);
                }
            }
            Ok(false)
        })?;
        if tls && !self.tls_excluded(n) {
            self.hit(21, n);
        }
        if electron {
            self.hit(25, n);
        }
        Ok(())
    }

    fn cors(&mut self, headers: &[(Node, Node, &str, bool)]) -> Check<()> {
        fn list(n: Node) -> bool {
            matches!(
                n.kind(),
                "program" | "statement_block" | "switch_case" | "switch_default"
            )
        }
        if !headers.iter().any(|h| !h.3) {
            return Ok(());
        }
        if headers.len() > 128 {
            return Err(());
        }
        for &(from, recv, method, _) in headers.iter().filter(|h| !h.3) {
            let mut first = from;
            let body = loop {
                let p = first.parent().ok_or(())?;
                if list(p) {
                    break Some(p);
                }
                if matches!(
                    p.kind(),
                    "if_statement"
                        | "else_clause"
                        | "for_statement"
                        | "while_statement"
                        | "arrow_function"
                ) {
                    break None;
                }
                first = p;
            };
            let Some(body) = body else {
                continue;
            };
            for &(to, other, last_method, _) in headers.iter().filter(|h| h.3) {
                if method != last_method
                    || !contains(body, to)
                    || to.start_byte() < first.end_byte()
                {
                    continue;
                }
                if !matches!(recv.kind(), "identifier" | "this")
                    || !matches!(other.kind(), "identifier" | "this")
                {
                    if self.text(recv) != self.text(other) {
                        return Err(());
                    }
                } else if self.text(recv) != self.text(other) {
                    continue;
                }
                let args = args(to);
                if !self.has_text(args[0], "Access-Control-Allow-Credentials")?
                    || !self.has_text(args[1], "true")?
                {
                    continue;
                }
                let mut last = to;
                while let Some(p) = last.parent().filter(|p| *p != body) {
                    last = p;
                }
                if self.matches.len() >= super::MAX_MATCHES {
                    return Err(());
                }
                self.matches.push(Match {
                    end: last.end_byte(),
                    ..finding(first, RULES[19])
                });
            }
        }
        Ok(())
    }

    fn check(&mut self, deadline: Instant) -> Check<()> {
        let mut headers = Vec::new();
        for i in 0..self.nodes.len() {
            let n = self.nodes[i];
            if i % 256 == 0 && Instant::now() >= deadline {
                return Err(());
            }
            if matches!(
                n.kind(),
                "import_statement" | "variable_declarator" | "assignment_expression"
            ) {
                self.record_aliases(n)?;
            }
        }
        for i in 0..self.nodes.len() {
            let n = self.nodes[i];
            if i % 256 == 0 && Instant::now() >= deadline {
                return Err(());
            }
            if self.matches.len() > super::MAX_MATCHES {
                return Err(());
            }
            match n.kind() {
                "call_expression" | "new_expression" => self.calls(n, &mut headers)?,
                "object" => self.objects(n)?,
                "jsx_element" | "jsx_self_closing_element" => {
                    let open = if n.kind() == "jsx_element" {
                        field(n, "open_tag").ok_or(())?
                    } else {
                        n
                    };
                    let mut attrs = named(open).into_iter().filter(|a| {
                        a.kind() == "jsx_attribute"
                            && a.named_child(0)
                                .is_some_and(|id| self.text(id) == "dangerouslySetInnerHTML")
                    });
                    if let Some(a) = attrs.next()
                        && let Some(expression) =
                            a.named_child(1).filter(|c| c.kind() == "jsx_expression")
                    {
                        if attrs.next().is_some() {
                            return Err(());
                        }
                        if let Some(obj) = named(expression).first()
                            && self.html(*obj, true)?
                        {
                            self.hit(6, n);
                        }
                    }
                }
                "assignment_expression"
                    if field(n, "left").is_some_and(|n| {
                        self.canonical(n, &["process", "env", "NODE_TLS_REJECT_UNAUTHORIZED"])
                    }) && self.has_text(field(n, "right").ok_or(())?, "0")? =>
                {
                    self.hit(3, n);
                }
                "member_expression" => {
                    let (obj, prop) = member(n).ok_or(())?;
                    if self.text(prop).contains('_') && !optional(n) && regex!(r"^(NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|GATSBY|PUBLIC)_(?-u:\w)*(SECRET|PRIVATE|PASSWORD|PASSWD|SERVICE_ROLE|SERVICE_KEY|ADMIN_KEY)(?-u:\w)*$").is_match(self.text(prop)) && (self.canonical(obj, &["process", "env"]) || self.name(obj, &["import.meta", "env"])) { self.hit(23, n); }
                }
                _ => (),
            }
        }
        self.cors(&headers)
    }
}
