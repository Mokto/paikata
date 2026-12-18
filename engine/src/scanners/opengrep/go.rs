use crate::scanners::providers::{Match, Provider, Tool};
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    path::Path,
    time::Instant,
};
use tree_sitter::Node;

mod calls;

pub(crate) struct Go;

pub(super) const RULES: &[&str] = &[
    "go-disabled-tls-check",
    "go-legacy-tls-minimum",
    "go-sql-injection",
    "go-command-injection",
    "go-path-traversal",
    "go-archive-path-traversal",
    "go-ssrf",
    "go-open-redirect",
    "go-reflected-xss",
    "go-template-injection",
    "go-text-template-html",
    "go-math-rand-secret",
    "go-http-server-timeouts",
    "go-gin-debug-mode",
    "go-weak-hash",
    "go-weak-cipher",
    "go-jwt-none-algorithm",
    "go-hardcoded-jwt-secret",
    "go-cookie-insecure",
    "go-cors-any-origin-credentials",
    "go-world-writable-permissions",
];

impl Provider for Go {
    fn tool(&self) -> Tool {
        Tool::Opengrep
    }
    fn policies(&self) -> &'static [&'static str] {
        RULES
    }
    fn selects(&self, path: &Path) -> bool {
        path.file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.ends_with(".go") && !s.ends_with("_test.go"))
    }
    fn analyse(&self, _: &Path, src: &[u8], deadline: Instant) -> Option<Vec<Match>> {
        let src = std::str::from_utf8(src).ok()?;
        if src.contains('\0') || Instant::now() >= deadline {
            return None;
        }
        let tree = crate::parsers::tree(src, "go", deadline).ok()?;
        let root = tree.root_node();
        if root.has_error() || root.descendant_count() > 250_000 {
            return None;
        }
        let mut check = Check {
            src,
            deadline,
            scopes: vec![Scope::default()],
            functions: HashMap::new(),
            imports: Default::default(),
            aliases: HashMap::new(),
            returns: Vec::new(),
            matches: Vec::new(),
            random: false,
            crypto_random: false,
            text_template: false,
            secret: false,
            jwt: false,
            has_goto: src.contains("goto"),
            steps: 0,
        };
        for item in children(root) {
            if matches!(item.kind(), "function_declaration" | "method_declaration") {
                let name = check.text(field(item, "name")?);
                if item.kind() == "function_declaration" && check.aliases.contains_key(name) {
                    return None;
                }
                let body = match item.kind() {
                    "function_declaration" => Some(item),
                    _ if field(item, "result").is_none_or(|t| check.text(t) == "string") => {
                        Some(item)
                    }
                    _ => check.forwarder(item, name),
                };
                check
                    .functions
                    .entry(name)
                    .and_modify(|f| *f = None)
                    .or_insert(body);
            } else if item.kind() == "var_declaration" {
                let specs = children(item).next()?;
                let list = if specs.kind() == "var_spec_list" {
                    specs
                } else {
                    item
                };
                for var in children(list) {
                    for id in var.children_by_field_name("name", &mut var.walk()) {
                        check.set(check.text(id), Value::input(PACKAGE))?;
                    }
                }
            } else if item.kind() != "const_declaration" {
                check.visit(item, 1)?;
            }
        }
        // Mutable names are visible throughout the file. Opengrep folds constants only after their declaration.
        for item in children(root).filter(|n| {
            matches!(
                n.kind(),
                "function_declaration"
                    | "method_declaration"
                    | "const_declaration"
                    | "var_declaration"
            )
        }) {
            check.visit(item, 1)?;
        }
        if Instant::now() >= deadline || check.matches.len() > 4096 {
            return None;
        }
        check.matches.sort_unstable();
        check.matches.dedup();
        if check
            .matches
            .windows(2)
            .any(|w| w[0].rule == w[1].rule && w[0].end > w[1].start)
        {
            return None;
        }
        Some(check.matches)
    }
}

fn children(n: Node) -> impl Iterator<Item = Node> {
    let mut cursor = n.walk();
    let mut more = cursor.goto_first_child();
    std::iter::from_fn(move || {
        while more {
            let item = cursor.node();
            more = cursor.goto_next_sibling();
            if item.is_named() && !item.is_extra() {
                return Some(item);
            }
        }
        None
    })
}

fn field<'a>(n: Node<'a>, name: &str) -> Option<Node<'a>> {
    n.child_by_field_name(name)
}

fn last_statement(block: Node) -> Option<Node> {
    children(block)
        .last()
        .filter(|n| n.kind() == "statement_list")
        .and_then(|list| children(list).last())
}

fn contains_call(n: Node) -> bool {
    let Some(n) = ungroup(n) else { return false };
    n.kind() == "call_expression"
        || n.kind() == "binary_expression" && children(n).any(contains_call)
}

fn ungroup(mut value: Node) -> Option<Node> {
    while value.kind() == "parenthesized_expression" {
        value = children(value).next()?;
    }
    Some(value)
}

const SQL: u16 = 1;
const COMMAND: u16 = 2;
const PATH: u16 = 4;
const ARCHIVE: u16 = 8;
const HTTP: u16 = 16;
const REDIRECT: u16 = 32;
const HTML: u16 = 64;
const TEMPLATE: u16 = 128;
const SHELL: u16 = 256;
const FOLDED: u16 = 512;
const UNKNOWN: u16 = 1024;
const PACKAGE: u16 = 2048;
const REQUEST: u16 = SQL | COMMAND | PATH | HTTP | REDIRECT | HTML | TEMPLATE;

#[derive(Default, Clone, Copy)]
struct Value<'a> {
    flow: u16,
    // A nonempty member limits this flow to one field or decimal index.
    member: &'a str,
    parameter: bool,
    concrete: &'a str,
    ty: &'a str,
    literal: Option<&'a str>,
    fixed: bool,
}

impl<'a> Value<'a> {
    fn join(self, other: Self) -> Option<Self> {
        let ty = match (self.ty, other.ty) {
            (a, b) if a == b => a,
            ("" | "string", "" | "string") => "",
            ("", t) | (t, "") if plain(t) => t,
            (a, b) if plain(a) && plain(b) => "",
            _ => return None,
        };
        Some(Self {
            flow: self.flow | other.flow,
            member: match (self.flow, other.flow) {
                (0, _) => other.member,
                (_, 0) => self.member,
                _ if self.member == other.member => self.member,
                _ => return None,
            },
            ty,
            literal: self.literal.filter(|_| self.literal == other.literal),
            fixed: self.fixed && other.fixed,
            parameter: false,
            concrete: if self.concrete == other.concrete {
                self.concrete
            } else {
                ""
            },
        })
    }

    fn input(flow: u16) -> Self {
        Self {
            flow,
            ..Self::default()
        }
    }
}

type Writes<'a> = HashMap<&'a str, Value<'a>>;

#[derive(Default)]
struct Scope<'a> {
    // Branch-local declarations shadow names; only assignments to outer bindings join.
    writes: Option<Writes<'a>>,
    vars: Writes<'a>,
    content: HashMap<&'a str, bool>,
    credentials: HashSet<&'a str>,
    origins: HashMap<&'a str, Vec<Node<'a>>>,
    guarded_archive: bool,
    iteration: bool,
}

struct Check<'a> {
    src: &'a str,
    deadline: Instant,
    scopes: Vec<Scope<'a>>,
    functions: HashMap<&'a str, Option<Node<'a>>>,
    imports: std::collections::HashSet<&'a str>,
    aliases: HashMap<&'a str, &'a str>,
    returns: Vec<Value<'a>>,
    matches: Vec<Match>,
    random: bool,
    crypto_random: bool,
    text_template: bool,
    secret: bool,
    jwt: bool,
    has_goto: bool,
    steps: usize,
}

/// A type no policy looks at. The others carry meaning a merge of two branches would lose.
fn plain(ty: &str) -> bool {
    !matches!(
        ty,
        "*http.Request"
            | "*gin.Context"
            | "echo.Context"
            | "*fiber.Ctx"
            | "httprouter.Params"
            | "*tar.Header"
            | "*zip.File"
            | "*template.Template"
            | "http.ResponseWriter"
            | "time.Duration"
            | "decoder"
            | "literal bytes"
            | "clean path"
            | "trim slash"
            | "next result"
    )
}

fn pointer(ty: &str) -> &'static str {
    match ty {
        "http.Request" => "*http.Request",
        "gin.Context" => "*gin.Context",
        "fiber.Ctx" => "*fiber.Ctx",
        "tar.Header" => "*tar.Header",
        "zip.File" => "*zip.File",
        "template.Template" => "*template.Template",
        _ => "",
    }
}

fn sensitive(name: &str, function: bool) -> bool {
    let name = name.to_ascii_lowercase();
    [
        "token", "secret", "passw", "nonce", "salt", "otp", "session", "csrf", "apikey", "api_key",
    ]
    .iter()
    .any(|s| name.contains(s))
        || function
            && ["genkey", "generatekey", "randomstring", "randstr"]
                .iter()
                .any(|s| name.contains(s))
}

impl<'a> Check<'a> {
    fn text(&self, n: Node) -> &'a str {
        &self.src[n.byte_range()]
    }
    fn import(&mut self, n: Node<'a>) -> Option<()> {
        let path = self
            .text(field(n, "path")?)
            .strip_prefix('"')?
            .strip_suffix('"')?;
        if path.contains('\\') {
            return None;
        }
        let mut parts = path.rsplit('/');
        let mut last = parts.next().unwrap_or_default();
        if last.starts_with('v') && last[1..].bytes().all(|b| b.is_ascii_digit()) && last.len() > 1
        {
            last = parts.next().unwrap_or_default();
        }
        let bound = field(n, "name").map_or(last, |a| self.text(a));
        if bound != "_"
            && bound != "."
            && bound
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            self.imports.insert(bound);
        }
        self.random |= matches!(path, "math/rand" | "math/rand/v2");
        self.crypto_random |= path == "crypto/rand";
        self.text_template |= path == "text/template";
        // Unqualified strconv calls don't match the qualified conversion exclusions.
        if path == "strconv" && field(n, "name").is_some_and(|alias| self.text(alias) == ".") {
            return Some(());
        }
        if let Some(alias) = field(n, "name").map(|a| self.text(a)).filter(|&a| a != "_") {
            let mut parts = path.rsplit('/');
            let mut package = parts.next()?;
            if let Some(version) = package.strip_prefix('v')
                && version.starts_with(|c: char| c.is_ascii_digit())
            {
                if !version.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                package = parts.next()?;
            }
            // Opengrep can match both the written qualifier and the resolved package.
            if alias == "."
                || (alias != package && calls::policy_receiver(alias))
                || package.is_empty()
                || package.len() > 128
                || alias.len() > 128
            {
                return None;
            }
            // A last segment such as `go-radix` or `yaml.v3` is no Go identifier, so no policy names it.
            let identifier = package
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_');
            if identifier && self.aliases.insert(alias, package).is_some() {
                return None;
            }
        }
        Some(())
    }

    fn package(&self, name: &'a str) -> &'a str {
        self.aliases.get(name).copied().unwrap_or(name)
    }

    fn qualified(&self, name: &'a str) -> Cow<'a, str> {
        if !self.aliases.is_empty()
            && let Some((head, tail)) = name.split_once('.')
            && let Some(package) = self.aliases.get(head)
            && *package != head
        {
            return Cow::Owned(format!("{package}.{tail}"));
        }
        Cow::Borrowed(name)
    }

    fn ty(&self, n: Node) -> &'a str {
        let raw = self.text(n);
        if self.aliases.is_empty() {
            return raw;
        }
        if let Some(inner) = raw.strip_prefix('*') {
            let ptr = pointer(&self.qualified(inner));
            if !ptr.is_empty() {
                return ptr;
            }
        }
        match self.qualified(raw).as_ref() {
            "http.ResponseWriter" => "http.ResponseWriter",
            "httprouter.Params" => "httprouter.Params",
            "echo.Context" => "echo.Context",
            _ => raw,
        }
    }

    fn get(&self, name: &str) -> Value<'a> {
        self.scopes
            .iter()
            .rev()
            .find_map(|s| s.vars.get(name).or_else(|| s.writes.as_ref()?.get(name)))
            .copied()
            .unwrap_or_default()
    }
    fn set(&mut self, name: &'a str, value: Value<'a>) -> Option<()> {
        if self.aliases.contains_key(name) {
            return None;
        }
        if name != "_" {
            self.scopes.last_mut()?.vars.insert(name, value);
        }
        Some(())
    }
    fn package_binding(&self, name: &str) -> bool {
        let [package, params, body] = self.scopes.as_slice() else {
            return false;
        };
        body.writes.is_none()
            && package.vars.get(name).is_some_and(|v| v.flow == PACKAGE)
            && !params.vars.contains_key(name)
    }

    fn update(&mut self, name: &'a str, value: Value<'a>) -> Option<()> {
        if name == "_" {
            return Some(());
        }
        if !self.scopes.last()?.vars.contains_key(name) && !self.package_binding(name) {
            if self.scopes.last()?.writes.is_some()
                && self
                    .scopes
                    .iter()
                    .skip(1)
                    .any(|s| s.vars.contains_key(name))
            {
                self.scopes.last_mut()?.writes.as_mut()?.insert(name, value);
                return Some(());
            }
            if self.get(name).flow != 0 || value.flow != 0 {
                return None;
            }
        }
        self.set(name, value)
    }

    fn report(&mut self, n: Node, rule: &'static str) {
        self.matches.push(super::finding(n, rule));
    }
    fn step(&mut self, depth: usize) -> Option<()> {
        self.steps += 1;
        if depth >= 128
            || self.steps > 500_000
            || self.matches.len() > 4096
            || (self.steps.is_multiple_of(256) && Instant::now() >= self.deadline)
        {
            return None;
        }

        Some(())
    }

    fn folded(&self, n: Node) -> Option<String> {
        fn append(check: &Check, n: Node, s: &mut String, remaining: usize) -> Option<()> {
            let n = ungroup(n)?;
            let part = match n.kind() {
                "binary_expression" if remaining > 0 && field(n, "operator")?.kind() == "+" => {
                    append(check, field(n, "left")?, s, remaining - 1)?;
                    return append(check, field(n, "right")?, s, remaining - 1);
                }
                "identifier" => check.get(check.text(n)).literal?,
                "interpreted_string_literal" | "raw_string_literal" => {
                    &check.src[n.start_byte() + 1..n.end_byte() - 1]
                }
                _ => return None,
            };
            if s.len() + part.len() > 16384 || part.contains('\\') {
                return None;
            }
            s.push_str(part);
            Some(())
        }
        let mut s = String::new();
        append(self, n, &mut s, 4)?;
        Some(s)
    }

    fn visit(&mut self, n: Node<'a>, depth: usize) -> Option<Value<'a>> {
        self.step(depth)?;
        let next = depth + 1;
        let mut v = Value::default();
        match n.kind() {
            "import_spec" => self.import(n)?,
            "function_declaration" | "method_declaration" | "func_literal" => {
                if !self.returns.is_empty() {
                    return None;
                }
                self.function(n, None, next)?;
            }
            "for_statement"
                if children(n)
                    .next()
                    .is_some_and(|c| matches!(c.kind(), "range_clause" | "for_clause")) =>
            {
                self.iteration(n, next)?
            }
            "statement_list" if self.has_goto => {
                let mut stmts = children(n);
                while let Some(stmt) = stmts.next() {
                    if stmt.kind() == "if_statement"
                        && let Some(jump) = last_statement(field(stmt, "consequence")?)
                            .filter(|s| s.kind() == "goto_statement")
                    {
                        self.forward_branch(stmt, jump, stmts.next()?, stmts.next()?, next)?;
                    } else {
                        self.visit(stmt, next)?;
                    }
                }
            }
            "block" if n.parent()?.kind() == "statement_list" => {
                if self.scopes.last()?.writes.is_some() {
                    return None;
                }
                let scope = self.arm(n, next)?;
                for (name, value) in scope.writes? {
                    self.update(name, value)?;
                }
                // Opengrep carries shadowed bindings out of bare blocks, but not conditional arms.
                for (name, value) in scope.vars {
                    if self.scopes.iter().any(|s| s.vars.contains_key(name)) {
                        if self.get(name).flow & !value.flow != 0 {
                            return None;
                        }
                        self.update(name, value)?;
                    }
                }
            }
            "block" | "for_statement" | "expression_case" | "default_case" => {
                self.scopes.push(Scope::default());
                for item in children(n) {
                    self.visit(item, next)?;
                }
                self.scopes.pop();
            }
            "if_statement" => self.branch(n, next)?,
            "expression_switch_statement" => self.switch(n, next)?,
            "fallthrough_statement" => return None,
            "var_spec" | "const_spec" | "short_var_declaration" | "assignment_statement" => {
                self.assign(n, next)?
            }
            "defer_statement" => {
                let before = self.matches.len();
                self.visit(children(n).next()?, next)?;
                if before != self.matches.len() {
                    return None;
                }
            }
            "unary_expression" => {
                let operand = field(n, "operand")?;
                let value = self.visit(operand, next)?;
                v.flow = value.flow;
                let op = field(n, "operator")?.kind();
                if op == "*" {
                    v.member = value.member;
                } else if !value.member.is_empty() {
                    return None;
                }
                if op == "&" && operand.kind() == "composite_literal" {
                    v.ty = pointer(&self.qualified(self.text(field(operand, "type")?)));
                    v.concrete = value.concrete;
                }
            }
            "range_clause" => {
                let rhs = field(n, "right")?;
                let source = self.visit(rhs, next)?;
                if let Some(list) = field(n, "left") {
                    for (i, id) in children(list).enumerate() {
                        let mut val = Value::input(source.flow);
                        if i == 1 && self.text(rhs).ends_with(".File") {
                            val.ty = "*zip.File";
                        }
                        self.set(self.text(id), val)?;
                    }
                }
            }
            "return_statement" if !self.returns.is_empty() => {
                let items = children(n).next()?;
                for item in children(items) {
                    let value = self.visit(item, next)?;
                    if !value.member.is_empty() && children(items).nth(1).is_some() {
                        return None;
                    }
                    let result = self.returns.last_mut()?;
                    *result = result.join(Value {
                        flow: value.flow,
                        member: value.member,
                        ..Value::default()
                    })?;
                }
            }
            "return_statement" if self.jwt => {
                let list = children(n).next()?;
                let mut args = children(list).peekable();
                let a = args.next()?;
                if self.visit(a, next)?.ty == "literal bytes"
                    && args.peek().is_some_and(|x| x.kind() == "nil")
                {
                    self.report(n, "go-hardcoded-jwt-secret");
                }
                for item in args {
                    self.visit(item, next)?;
                }
            }
            "identifier" => {
                v = self.get(self.text(n));
                // Opengrep does not propagate constant prefixes through loop back edges.
                if v.fixed
                    && n.parent()?.kind() == "binary_expression"
                    && self.scopes.iter().any(|scope| scope.iteration)
                {
                    v.fixed = false;
                    v.literal = None;
                }
                if v.flow & UNKNOWN != 0 {
                    return None;
                }
            }
            "goto_statement" => return None,
            "interpreted_string_literal" | "raw_string_literal" => {
                let s = self.text(n);
                if s.len() > 16384 {
                    return None;
                }
                v.literal = Some(&s[1..s.len() - 1]);
                v.fixed = true;
            }
            "selector_expression" => {
                let object = field(n, "operand")?;
                let base = self.visit(object, next)?;
                let name = self.text(field(n, "field")?);
                if self.package(self.text(object)) == "jwt"
                    && matches!(name, "SigningMethodNone" | "UnsafeAllowNoneSignatureType")
                {
                    self.report(n, "go-jwt-none-algorithm");
                }
                v.flow = match (base.ty, name) {
                    (
                        "*http.Request",
                        "URL" | "Form" | "PostForm" | "MultipartForm" | "Header" | "Body"
                        | "RequestURI" | "Host" | "Trailer",
                    )
                    | ("*gin.Context", "Request") => REQUEST,
                    ("*zip.File" | "*tar.Header", "Name") | ("*tar.Header", "Linkname") => ARCHIVE,
                    _ if !base.member.is_empty() && base.member != name => 0,
                    _ => base.flow,
                };
            }
            "index_expression" => {
                let base = self.visit(field(n, "operand")?, next)?;
                let key = field(n, "index")?;
                v.flow = self.visit(key, next)?.flow;
                let key = ungroup(key)?;
                if base.member.is_empty()
                    || match key.kind() {
                        "int_literal" => self.index(key)? == base.member,
                        "interpreted_string_literal" | "raw_string_literal" => false,
                        _ => true,
                    }
                {
                    v.flow |= base.flow;
                }
            }
            "composite_literal" => {
                self.composite(n)?;
                let body = field(n, "body")?;
                v = self.visit(body, next)?;
                let ty = field(n, "type")?;
                if ty.kind() == "type_identifier" {
                    v.concrete = self.text(ty);
                }
                v.fixed = self.text(ty) == "[]string"
                    && children(body)
                        .next()
                        .and_then(|a| children(a).next())
                        .is_some_and(|x| {
                            matches!(
                                x.kind(),
                                "interpreted_string_literal" | "raw_string_literal"
                            )
                        });
            }
            "type_conversion_expression" => {
                let arg = self.visit(field(n, "operand")?, next)?;
                v.flow = arg.flow;
                if self.text(field(n, "type")?) == "[]byte" && arg.literal.is_some() {
                    v.ty = "literal bytes";
                }
            }
            "binary_expression" => {
                let left = self.visit(field(n, "left")?, next)?;
                let right = self.visit(field(n, "right")?, next)?;
                v.flow = left.flow | right.flow;
                if field(n, "operator")?.kind() == "+" {
                    v.fixed = left.fixed && right.fixed;
                    if left.fixed && left.literal.is_none() && !right.fixed {
                        if let Some(prefix) = self.folded(field(n, "left")?) {
                            calls::prefix(&mut v, &prefix, false);
                        } else {
                            v.flow |= FOLDED;
                        }
                    }
                    if let Some(prefix) = left.literal {
                        calls::prefix(&mut v, prefix, false);
                        if prefix == "/" && right.ty == "trim slash" {
                            v.flow &= !REDIRECT;
                        }
                    }
                    if right.literal.is_some() && !left.fixed {
                        v.flow |= SHELL;
                    }
                }
            }
            "call_expression" => v = self.call(n, next)?,
            "parenthesized_expression" => {
                let inner = ungroup(n)?;
                v = self.visit(inner, next)?;
                let parent = n.parent()?;
                match parent.kind() {
                    "selector_expression" if calls::policy_receiver(self.text(inner)) => {
                        return None;
                    }
                    "selector_expression"
                        if parent.parent()?.kind() == "call_expression"
                            && !matches!(
                                inner.kind(),
                                "composite_literal" | "unary_expression"
                            ) =>
                    {
                        return None;
                    }
                    "selector_expression" => (),
                    "expression_list"
                        if parent.parent()?.kind() == "assignment_statement"
                            && field(parent.parent()?, "operator")?.kind() == "+="
                            && inner.kind() == "binary_expression" => {}
                    _ if !v.ty.is_empty() => return None,
                    "argument_list" | "binary_expression" | "index_expression"
                    | "unary_expression" => (),
                    _ if v.flow != 0 => return None,
                    _ => (),
                }
            }
            _ => {
                for item in children(n) {
                    v.flow |= self.visit(item, next)?.flow;
                }
            }
        }
        Some(v)
    }

    fn helper(
        &mut self,
        decl: Node<'a>,
        args: &[(Node<'a>, Value<'a>)],
        depth: usize,
    ) -> Option<Value<'a>> {
        let name = self.text(field(decl, "name")?);
        if self.returns.len() >= 5
            || self.jwt
            || self.scopes.iter().any(|s| s.vars.contains_key(name))
        {
            return None;
        }
        let caller = self.scopes.split_off(1);
        self.returns.push(Value::default());
        let write = self.function(decl, Some(args), depth)?;
        self.scopes.extend(caller);
        if let Some(updated) = write {
            let arg = args.first()?.0;
            if arg.kind() != "identifier" {
                return None;
            }
            let key = self.text(arg);
            let dst = self.scopes.last_mut()?.vars.get_mut(key)?;
            if dst.flow != 0 || updated.ty.strip_prefix('*') != Some(dst.concrete) {
                return None;
            }
            dst.flow = updated.flow;
            dst.member = updated.member;
        }
        self.returns.pop()
    }

    fn function(
        &mut self,
        n: Node<'a>,
        args: Option<&[(Node<'a>, Value<'a>)]>,
        depth: usize,
    ) -> Option<Option<Value<'a>>> {
        let mut values = args.unwrap_or_default().iter();
        self.scopes.push(Scope::default());
        let prev = self.secret;
        if let Some(name) = field(n, "name") {
            self.secret = self.random && sensitive(self.text(name), true);
        }
        for list in [field(n, "receiver"), field(n, "parameters")]
            .into_iter()
            .flatten()
        {
            for p in children(list) {
                if args.is_some()
                    && Some(list) != field(n, "receiver")
                    && (!matches!(
                        p.kind(),
                        "parameter_declaration" | "variadic_parameter_declaration"
                    ) || field(p, "name").is_none())
                {
                    return None;
                }
                let ty = self.ty(field(p, "type")?);
                for id in p.children_by_field_name("name", &mut p.walk()) {
                    let (flow, member) = if args.is_none() || Some(list) == field(n, "receiver") {
                        (0, "")
                    } else if p.kind() == "variadic_parameter_declaration" {
                        let first = values.next().map(|(_, v)| *v).unwrap_or_default();
                        if !first.member.is_empty()
                            || values
                                .by_ref()
                                .any(|(_, v)| v.flow != first.flow || !v.member.is_empty())
                        {
                            return None;
                        }
                        (first.flow, "")
                    } else {
                        let value = values.next()?.1;
                        (value.flow, value.member)
                    };
                    self.set(
                        self.text(id),
                        Value {
                            flow,
                            member,
                            ty,
                            parameter: true,
                            ..Value::default()
                        },
                    )?;
                }
            }
        }
        let mut write = None;
        if values.next().is_some() {
            return None;
        }
        if let Some((stmt, param)) = self.setter(n) {
            if self.get(param).flow != 0 {
                return None;
            }
            self.visit(stmt, depth)?;
            let updated = self.get(param);
            if updated.flow != 0 {
                write = Some(updated);
            }
        } else if args.is_some() {
            self.scopes.push(Scope::default());
            let mut stmts = children(children(field(n, "body")?).next()?).peekable();
            while let Some(stmt) = stmts.next() {
                match (stmt.kind(), stmts.peek().is_none()) {
                    (
                        "short_var_declaration"
                        | "const_declaration"
                        | "var_declaration"
                        | "if_statement"
                        | "expression_switch_statement"
                        | "for_statement",
                        false,
                    )
                    | ("return_statement", true) => {}
                    ("assignment_statement", false)
                        if self.text(field(stmt, "left")?) == "_"
                            || children(field(stmt, "left")?).next().is_some_and(|id| {
                                matches!(id.kind(), "selector_expression" | "index_expression")
                            }) => {}
                    ("expression_statement", _) if field(n, "result").is_none() => {}
                    _ => return None,
                }
                self.visit(stmt, depth)?;
            }
            self.scopes.pop();
        } else if let Some(body) = field(n, "body") {
            self.visit(body, depth)?;
        }
        self.secret = prev;
        self.scopes.pop();
        Some(write)
    }

    fn setter(&self, n: Node<'a>) -> Option<(Node<'a>, &'a str)> {
        if n.kind() != "function_declaration" || field(n, "result").is_some() {
            return None;
        }
        let mut stmts = children(children(field(n, "body")?).next()?);
        let stmt = stmts.next()?;
        if stmt.kind() != "assignment_statement"
            || stmts.next().is_some()
            || field(stmt, "operator")?.kind() != "="
        {
            return None;
        }
        let param = children(field(n, "parameters")?).next()?;
        let name = self.text(field(param, "name")?);
        let mut left = children(field(stmt, "left")?);
        let id = left.next()?;
        (left.next().is_none()
            && field(param, "type")?.kind() == "pointer_type"
            && id.kind() == "selector_expression"
            && self.text(field(id, "operand")?) == name)
            .then_some((stmt, name))
    }

    fn iteration(&mut self, n: Node<'a>, depth: usize) -> Option<()> {
        let clause = children(n).next()?;
        let body = field(n, "body")?;
        self.scopes.push(Scope {
            iteration: true,
            ..Scope::default()
        });
        self.visit(clause, depth)?;
        let scope = self.arm(body, depth)?;
        let locals = self.scopes.pop()?;
        for (name, value) in scope.vars {
            if self.scopes.iter().any(|s| s.vars.contains_key(name))
                && (value.flow != 0 || self.get(name).flow != 0)
            {
                self.set(name, Value::input(UNKNOWN))?;
            }
        }
        let writes = scope.writes?;
        if writes.is_empty() {
            return Some(());
        }
        if writes.len() != 1 {
            return None;
        }
        let (name, after) = writes.into_iter().next()?;
        if locals.vars.contains_key(name) {
            return None;
        }
        let before = self.get(name);
        // A single join covers zero or more iterations only for a pure, single-target concatenation.
        if self.accumulator(body, name, depth)?
            && before.member.is_empty()
            && after.member.is_empty()
        {
            if clause.kind() == "for_clause"
                && (self.text(clause).contains(name)
                    || field(clause, "update")?.kind() != "inc_statement")
            {
                return None;
            }
            let mut merged = before.join(after)?;
            merged.fixed = false;
            merged.literal = None;
            return self.update(name, merged);
        }
        if clause.kind() != "range_clause" {
            return None;
        }
        let stmt = last_statement(body)?;
        let call = children(field(stmt, "right")?).next()?;
        let collection = children(field(call, "arguments")?).next()?;
        // A single pass is sufficient only if no earlier iteration can affect a read.
        if field(stmt, "operator")?.kind() != "="
            || self.text(field(call, "function")?) != "append"
            || self.text(collection) != name
            || self.src[n.start_byte()..stmt.start_byte()].contains(name)
            || self.src[collection.end_byte()..n.end_byte()].contains(name)
        {
            return None;
        }
        let mut value = before;
        value.flow |= after.flow;
        self.update(name, value)
    }

    fn accumulator(&mut self, body: Node, name: &str, depth: usize) -> Option<bool> {
        self.step(depth)?;
        let mut stmts = children(children(body).next()?);
        let stmt = stmts.next()?;
        if stmts.next().is_some() {
            return Some(false);
        }
        if stmt.kind() == "if_statement" && field(stmt, "initializer").is_none() {
            if self.text(field(stmt, "condition")?).contains(name) {
                return None;
            }
            if let Some(other) = field(stmt, "alternative")
                && (other.kind() != "block" || !self.accumulator(other, name, depth + 1)?)
            {
                return Some(false);
            }
            return self.accumulator(field(stmt, "consequence")?, name, depth + 1);
        }
        if stmt.kind() != "assignment_statement"
            || self.text(field(stmt, "left")?) != name
            || field(stmt, "operator")?.kind() != "="
        {
            return Some(false);
        }
        let mut rhs = children(field(stmt, "right")?);
        let mut expr = rhs.next()?;
        if rhs.next().is_some() {
            return Some(false);
        }
        while field(expr, "operator").is_some_and(|op| op.kind() == "+") {
            if !matches!(
                field(expr, "right")?.kind(),
                "identifier" | "interpreted_string_literal" | "raw_string_literal"
            ) {
                return Some(false);
            }
            expr = field(expr, "left")?;
        }
        Some(expr.kind() == "identifier")
    }

    fn index(&self, n: Node) -> Option<&'a str> {
        let key = self.text(n);
        (n.kind() == "int_literal"
            && (key == "0" || !key.starts_with('0') && key.bytes().all(|b| b.is_ascii_digit())))
        .then_some(key)
    }

    fn store_member(&mut self, n: Node, id: Node, count: usize, value: Value) -> Option<()> {
        if count != 1 || field(n, "operator")?.kind() != "=" || !value.member.is_empty() {
            return None;
        }
        let name = self.text(field(id, "operand").filter(|b| b.kind() == "identifier")?);
        let key = match id.kind() {
            "selector_expression" => self.text(field(id, "field")?),
            "index_expression" => self.index(ungroup(field(id, "index")?)?)?,
            _ => return None,
        };
        if self.package_binding(name) && !self.scopes.last()?.vars.contains_key(name) {
            self.set(name, Value::default())?;
        }
        let object = self.scopes.last_mut()?.vars.get_mut(name)?;
        if object.flow != 0 && object.member != key {
            return None;
        }
        object.flow = value.flow;
        object.member = if value.flow == 0 { "" } else { key };
        object.fixed = false;
        Some(())
    }

    fn assign(&mut self, n: Node<'a>, depth: usize) -> Option<()> {
        let left = if let Some(list) = field(n, "left") {
            children(list).collect::<Vec<_>>()
        } else {
            n.children_by_field_name("name", &mut n.walk()).collect()
        };
        let mut values = Vec::new();
        let rhs = field(n, "right").or_else(|| field(n, "value"));
        if let Some(list) = rhs {
            let prev = self.secret;
            if self.random && left.len() == 1 && n.kind() != "const_spec" {
                let id = field(left[0], "operand").unwrap_or(left[0]);
                self.secret |= sensitive(self.text(id), false);
            }
            for (i, item) in children(list).enumerate() {
                if self.random && left.len() > 1 {
                    self.secret = prev || sensitive(self.text(*left.get(i)?), false);
                }
                values.push(self.visit(item, depth)?);
            }
            self.secret = prev;
        }
        for (i, id) in left.iter().enumerate() {
            let name = self.text(*id);
            let mut v = match values.as_slice() {
                [only] if i > 0 => Value::input(only.flow),
                _ => values.get(i).copied().unwrap_or_default(),
            };
            if v.ty == "next result" {
                v.ty = if n.kind() == "short_var_declaration"
                    && left.len() == 2
                    && values.len() == 1
                {
                    "*tar.Header"
                } else {
                    ""
                };
            }
            if let Some(ty) = field(n, "type")
                && v.ty != "literal bytes"
            {
                v.ty = self.ty(ty);
            }
            if id.kind() != "identifier" {
                let previous = self.visit(*id, depth)?;
                if let Some(key) = field(*id, "field")
                    && matches!(self.text(key), "InsecureSkipVerify" | "MinVersion")
                {
                    if left.len() != 1 || values.len() != 1 {
                        return None;
                    }
                    self.tls(n, self.text(key), children(rhs?).next()?)?;
                }
                if previous.flow != 0 || v.flow != 0 {
                    self.store_member(n, *id, left.len(), v)?;
                }
                continue;
            }
            if n.kind() == "assignment_statement" {
                let old = self.get(name);
                if old.ty == "literal bytes" || v.ty == "literal bytes" {
                    return None;
                }
                match field(n, "operator")?.kind() {
                    "+=" => {
                        if self.scopes.last()?.writes.is_none()
                            && self.scopes.last()?.vars.contains_key(name)
                            && self
                                .scopes
                                .iter()
                                .rev()
                                .skip(1)
                                .any(|s| s.vars.contains_key(name))
                        {
                            return None;
                        }
                        if v.fixed
                            && v.literal.is_none()
                            && let Some(expr) = children(rhs?).next()
                            && let Some(lhs) = field(expr, "left")
                            && !matches!(
                                lhs.kind(),
                                "interpreted_string_literal" | "raw_string_literal"
                            )
                        {
                            if lhs.kind() != "binary_expression" || !contains_call(lhs) {
                                return None;
                            }
                            v.flow |= SQL;
                        }
                        v.flow |= old.flow;
                        if !v.fixed {
                            v.flow |= SQL;
                        }
                        v.literal = None;
                        v.fixed &= old.fixed;
                    }
                    "=" => (),
                    _ if old.flow != 0 || v.flow != 0 => return None,
                    _ => (),
                }
                self.update(name, v)?;
                continue;
            }
            if self.scopes.len() == 1 {
                if n.kind() == "var_spec" {
                    // Opengrep tracks writes within the current function, not across package storage.
                    v.flow = PACKAGE;
                    v.literal = None;
                    v.fixed = false;
                } else if v.flow != 0 {
                    return None;
                }
            }
            self.set(name, v)?;
        }
        Some(())
    }

    fn forward_branch(
        &mut self,
        stmt: Node<'a>,
        jump: Node,
        other: Node<'a>,
        label: Node<'a>,
        depth: usize,
    ) -> Option<()> {
        if field(stmt, "initializer").is_some()
            || field(stmt, "alternative").is_some()
            || label.kind() != "labeled_statement"
            || self.text(children(jump).next()?) != self.text(field(label, "label")?)
        {
            return None;
        }
        let mut yes = children(children(field(stmt, "consequence")?).next()?);
        let first = yes.next()?;
        if yes.next() != Some(jump)
            || first.kind() != "assignment_statement"
            || other.kind() != "assignment_statement"
        {
            return None;
        }
        let test = field(stmt, "condition")?;
        if !matches!(test.kind(), "identifier" | "true" | "false")
            && !field(test, "operator")
                .is_some_and(|op| matches!(op.kind(), "==" | "!=" | "<" | ">" | "<=" | ">="))
        {
            return None;
        }
        self.visit(test, depth)?;
        let mut writes = self.arm(first, depth)?.writes?;
        let alt = self.arm(other, depth)?.writes?;
        self.merge(&mut writes, alt, depth)?;
        for (name, value) in writes {
            self.update(name, value)?;
        }
        self.visit(label, depth)?;
        Some(())
    }

    fn branch(&mut self, n: Node<'a>, depth: usize) -> Option<()> {
        let init = field(n, "initializer");
        let scoped = init.is_some_and(|s| s.kind() == "short_var_declaration");
        if let Some(init) = init {
            if scoped {
                self.scopes.push(Scope::default());
            }
            self.visit(init, depth)?;
        }
        let cond = field(n, "condition")?;
        let tested = self.visit(cond, depth)?;
        let neg = field(cond, "operator").is_some_and(|op| op.kind() == "!");
        let test = if neg { field(cond, "operand")? } else { cond };
        let mut guard = None;
        if let Some(init) = init
            && init.kind() == "short_var_declaration"
            && let Some(right) = field(init, "right").and_then(|r| children(r).next())
            && right.kind() == "index_expression"
            && let Some(ok) = children(field(init, "left")?).nth(1)
            && self.text(ok) == self.text(test)
        {
            guard = Some((self.text(field(right, "index")?), REQUEST | ARCHIVE));
        } else if test.kind() == "index_expression" {
            guard = Some((self.text(field(test, "index")?), u16::MAX));
        } else if test.kind() == "call_expression" {
            let function = self.qualified(self.text(field(test, "function")?));
            let f = function.as_ref();
            let mut args = children(field(test, "arguments")?);
            if matches!(f, "strings.HasPrefix" | "filepath.IsLocal" | "filepath.Rel")
                || f == "strings.Contains" && args.nth(1).is_some_and(|s| self.text(s) == "\"..\"")
            {
                self.scopes.last_mut()?.guarded_archive = true;
            }
            guard = match f {
                "slices.Contains" => Some((self.text(args.nth(1)?), u16::MAX)),
                "filepath.IsLocal" => Some((self.text(args.next()?), PATH)),
                "strings.HasPrefix" => {
                    let key = self.text(args.next()?);
                    let v = self.get(key);
                    (v.ty == "clean path").then_some((key, PATH))
                }
                _ => None,
            };
        } else if matches!(field(test, "operator").map(|o| o.kind()), Some("&&" | "||"))
            // A condition that reads no flowing value has no guard to model.
            && tested.flow != 0
            && (self.text(test).contains("Contains")
                || self.text(test).contains("HasPrefix")
                || self.text(test).contains("IsLocal")
                || self.text(test).contains('['))
        {
            return None;
        }
        let body = field(n, "consequence")?;
        let returns =
            |block: Node<'a>| last_statement(block).is_some_and(|s| s.kind() == "return_statement");
        let exits = neg
            && guard.is_some()
            && last_statement(body).is_some_and(|s| {
                matches!(
                    s.kind(),
                    "return_statement" | "break_statement" | "continue_statement"
                ) || children(s)
                    .next()
                    .and_then(|c| field(c, "function"))
                    .is_some_and(|f| {
                        matches!(
                            self.text(f),
                            "panic" | "log.Fatal" | "log.Fatalf" | "log.Fatalln" | "os.Exit"
                        )
                    })
            });
        let apply = |this: &mut Self| {
            if let Some((key, mask)) = guard {
                let mut v = this.get(key);
                v.flow &= !mask;
                if mask == u16::MAX {
                    v.fixed = true;
                }
                this.set(key, v)?;
            }
            Some(())
        };
        if !neg && guard.is_some() {
            self.scopes.push(Scope::default());
            apply(self)?;
        }
        let mut yes = self.arm(body, depth)?.writes?;
        if !neg && guard.is_some() {
            self.scopes.pop();
        }
        let other = field(n, "alternative");
        let no = if let Some(other) = other {
            self.arm(other, depth)?.writes?
        } else {
            Writes::new()
        };
        if guard.is_some_and(|(key, _)| yes.contains_key(key) || no.contains_key(key)) {
            return None;
        }
        if returns(body) {
            yes = no;
        } else if !other.is_some_and(returns) {
            self.merge(&mut yes, no, depth)?;
        }
        if scoped {
            for (name, v) in self.scopes.pop()?.vars {
                yes.remove(name);
                if v.flow != 0 || self.get(name).flow != 0 {
                    // Opengrep may keep an initializer's binding after the if. Defer only on a later read.
                    self.set(name, Value::input(UNKNOWN))?;
                }
            }
        }
        for (name, value) in yes {
            self.update(name, value)?;
        }
        if exits {
            apply(self)?;
        }
        Some(())
    }

    fn merge(&mut self, yes: &mut Writes<'a>, mut no: Writes<'a>, depth: usize) -> Option<()> {
        for (&name, v) in yes.iter_mut() {
            self.step(depth)?;
            *v = v.join(no.remove(name).unwrap_or_else(|| self.get(name)))?;
        }
        for (name, v) in no {
            yes.insert(name, self.get(name).join(v)?);
        }

        Some(())
    }

    fn switch(&mut self, n: Node<'a>, depth: usize) -> Option<()> {
        if field(n, "initializer").is_some() {
            return None;
        }
        if let Some(tag) = field(n, "value") {
            let v = self.visit(tag, depth)?;
            if !matches!(tag.kind(), "selector_expression" | "call_expression")
                && !v.parameter
                && v.flow == 0
            {
                return None;
            }
        }
        // Without a default, the original bindings can reach the end untouched.
        let mut joined = (!children(n).any(|s| s.kind() == "default_case")).then(Writes::new);
        for child in children(n).filter(|s| matches!(s.kind(), "default_case" | "expression_case"))
        {
            let writes = self.arm(child, depth)?.writes?;
            if last_statement(child).is_some_and(|s| s.kind() == "return_statement") {
                continue;
            }
            if let Some(previous) = &mut joined {
                self.merge(previous, writes, depth)?;
            } else {
                joined = Some(writes);
            }
        }
        if let Some(writes) = joined {
            for (name, value) in writes {
                self.update(name, value)?;
            }
        }
        Some(())
    }

    fn arm(&mut self, body: Node<'a>, depth: usize) -> Option<Scope<'a>> {
        self.scopes.push(Scope {
            writes: Some(Writes::new()),
            ..Scope::default()
        });
        if matches!(body.kind(), "block" | "expression_case" | "default_case") {
            for list in children(body) {
                self.visit(list, depth)?;
            }
        } else {
            self.visit(body, depth)?;
        }
        let scope = self.scopes.pop()?;
        if matches!(body.kind(), "expression_case" | "default_case")
            && scope
                .vars
                .keys()
                .any(|name| self.scopes.iter().any(|s| s.vars.contains_key(name)))
        {
            return None;
        }
        Some(scope)
    }

    fn tls(&mut self, n: Node, key: &str, value: Node<'a>) -> Option<()> {
        if n.kind() == "assignment_statement" && value.kind() == "parenthesized_expression" {
            return None;
        }
        let value = ungroup(value)?;
        match key {
            "InsecureSkipVerify" if value.kind() == "true" => {
                self.report(n, "go-disabled-tls-check")
            }
            "MinVersion"
                if value.kind() == "selector_expression"
                    && self.package(self.text(ungroup(field(value, "operand")?)?)) == "tls"
                    && matches!(
                        self.text(field(value, "field")?),
                        "VersionTLS10" | "VersionTLS11"
                    ) =>
            {
                self.report(n, "go-legacy-tls-minimum")
            }
            _ => (),
        }
        Some(())
    }

    fn composite(&mut self, n: Node<'a>) -> Option<()> {
        let qualified = self.qualified(self.text(field(n, "type")?));
        let ty = qualified.as_ref();
        let mut header = None;
        let mut read = false;
        let mut credentials = false;
        let mut wildcard = false;
        for item in children(field(n, "body")?).filter(|i| i.kind() == "keyed_element") {
            let key = self.text(field(item, "key")?);
            let value_node = children(field(item, "value")?).next()?;
            let value = self.text(value_node);
            match (ty, key) {
                ("tls.Config", _) => self.tls(n, key, value_node)?,
                ("http.Cookie" | "sessions.Options", "Secure" | "HttpOnly")
                    if ungroup(value_node)?.kind() == "false" =>
                {
                    self.report(n, "go-cookie-insecure")
                }
                ("http.Server", "ReadHeaderTimeout") => {
                    header = Some(ungroup(value_node)?);
                }
                ("http.Server", "ReadTimeout") => read = true,
                (_, "AllowCredentials") => credentials = value == "true",
                ("cors.Options", "AllowedOrigins") => {
                    if value_node.kind() != "composite_literal" {
                        return None;
                    }
                    let mut origins = children(field(value_node, "body")?);
                    wildcard = origins
                        .next()
                        .is_some_and(|s| matches!(self.text(s), "\"*\"" | "`*`"))
                        && origins.next().is_none();
                }
                (_, "AllowOriginFunc") => return None,
                _ => (),
            }
        }
        if credentials && wildcard {
            self.report(n, "go-cors-any-origin-credentials");
        }
        if ty == "http.Server" && !read {
            let missing = match header {
                None => !self.later_timeout(n)?,
                Some(v) => match v.kind() {
                    "int_literal" => {
                        let digits = match self.text(v).as_bytes() {
                            [b'0', b'x' | b'X' | b'b' | b'B' | b'o' | b'O', rest @ ..] => rest,
                            all => all,
                        };
                        digits.iter().all(|b| matches!(b, b'0' | b'_'))
                    }
                    "identifier" => {
                        let timeout = self.get(self.text(v));
                        if !timeout.parameter || timeout.ty != "time.Duration" {
                            return None;
                        }
                        false
                    }
                    "binary_expression" | "call_expression" | "selector_expression" => false,
                    _ => return None,
                },
            };
            if missing {
                self.report(n, "go-http-server-timeouts");
            }
        }
        Some(())
    }

    fn later_timeout(&mut self, mut n: Node) -> Option<bool> {
        if n.parent()?.kind() == "unary_expression" {
            n = n.parent()?;
        }
        let mut members = HashSet::new();
        if n.parent()?.kind() == "literal_element" {
            let item = n.parent()?.parent()?;
            field(item, "key")?;
            let body = item.parent()?;
            n = body.parent()?;
            if n.kind() != "composite_literal" {
                return None;
            }
            let outer = n.parent()?.kind() == "unary_expression";
            // The rule excludes the enclosing declaration, not just the field assigned later.
            for sibling in children(body) {
                self.step(0)?;
                let mut value = children(field(sibling, "value")?).next()?;
                if outer {
                    if value.kind() != "unary_expression" || field(value, "operator")?.kind() != "&"
                    {
                        continue;
                    }
                    value = field(value, "operand")?;
                }
                if value.kind() == "composite_literal"
                    && self.qualified(self.text(field(value, "type")?)) == "http.Server"
                {
                    members.insert(self.text(field(sibling, "key")?));
                }
            }
            if members.is_empty() {
                return Some(false);
            }
            if outer {
                n = n.parent()?;
            }
            if n.parent()?.kind() == "literal_element" {
                return None;
            }
        }
        let Some(list) = n.parent().filter(|l| l.kind() == "expression_list") else {
            return Some(false);
        };
        let mut stmt = list.parent()?;
        if !members.is_empty() && stmt.kind() != "short_var_declaration" {
            return Some(false);
        }
        let name = if let Some(left) = field(stmt, "left") {
            self.text(left)
        } else if stmt.kind() == "var_spec" {
            let name = self.text(field(stmt, "name")?);
            stmt = stmt.parent()?;
            name
        } else {
            return Some(false);
        };
        while let Some(next) = stmt.next_named_sibling() {
            if self.timeout_write(next, name, &members, 0)? {
                return Some(true);
            }
            stmt = next;
        }
        Some(false)
    }

    fn timeout_write(
        &mut self,
        n: Node,
        name: &str,
        members: &HashSet<&str>,
        depth: usize,
    ) -> Option<bool> {
        self.step(depth)?;
        if n.kind() == "assignment_statement" && field(n, "operator")?.kind() == "=" {
            for id in children(field(n, "left")?) {
                if let Some((obj, key)) = self.text(id).rsplit_once('.')
                    && matches!(key, "ReadTimeout" | "ReadHeaderTimeout")
                    && if members.is_empty() {
                        obj == name
                    } else {
                        obj.rsplit_once('.')
                            .is_some_and(|(base, key)| base == name && members.contains(key))
                    }
                {
                    return Some(true);
                }
            }
        }
        for item in children(n) {
            if self.timeout_write(item, name, members, depth + 1)? {
                return Some(true);
            }
        }
        Some(false)
    }
}
