use crate::scanners::providers::{Match, Provider, Tool};
use mago_span::{HasSpan, Span};
use mago_syntax::cst::{
    Access, Argument, ArrayElement, Call, Construct, Expression as Expr, ForeachTarget, Literal,
    Node, UnaryPrefixOperator, Variable,
};
use std::{
    collections::{HashMap, HashSet},
    path::Path,
    time::Instant,
};

mod flow;
mod patterns;

pub(crate) struct Php;

pub(super) const RULES: &[&str] = &[
    "php-curl-peer",
    "php-curl-host",
    "php-command-injection",
    "php-code-injection",
    "php-file-inclusion",
    "php-sql-injection",
    "php-path-traversal",
    "php-ssrf",
    "php-reflected-xss",
    "php-open-redirect",
    "php-unsafe-deserialization",
    "php-extract-request",
    "php-xml-external-entities",
    "php-weak-hash",
    "php-password-fast-hash",
    "php-weak-cipher",
    "php-insecure-random",
    "php-tls-verification-disabled",
    "php-display-errors",
    "php-cookie-insecure",
];

impl Provider for Php {
    fn tool(&self) -> Tool {
        Tool::Opengrep
    }
    fn policies(&self) -> &'static [&'static str] {
        RULES
    }
    fn selects(&self, path: &Path) -> bool {
        path.file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.ends_with(".php") || s.ends_with(".phtml") || s.ends_with(".tpl"))
    }
    fn analyse(&self, _: &Path, src: &[u8], deadline: Instant) -> Option<Vec<Match>> {
        let src = std::str::from_utf8(src).ok()?;
        let arena = mago_allocator::LocalArena::new();
        let program = crate::parsers::php::program(&arena, src.as_bytes(), deadline)?;
        let mut check = Check {
            src,
            deadline,
            lines: std::iter::once(0)
                .chain(src.match_indices('\n').map(|(i, _)| i + 1))
                .collect(),
            findings: vec![],
            values: HashMap::new(),
            sinks: HashMap::new(),
            classes: HashSet::new(),
            scope: Scope::default(),
            declared: HashMap::new(),
            ambiguous: false,
            source: false,
            called: HashSet::new(),
            aliases: HashSet::new(),
            uncertain: false,
            dynamic_key: false,
            dynamic_read: false,
            literals: HashSet::new(),
            unresolved: false,
            nodes: 0,
            statement: None,
        };
        check.visit(Node::Program(program), 0)?;
        if check.dynamic_key
            && [
                "verify",
                "verify_peer",
                "verify_peer_name",
                "allow_self_signed",
            ]
            .iter()
            .any(|key| check.may_form(key.as_bytes()))
            || check.dynamic_read && check.may_form(b"php://input")
            || !check.sinks.is_empty()
                && check.source
                && (check.uncertain || check.declared.keys().any(|k| check.called.contains(k)))
                && !flow::resolve(&mut check, Node::Program(program))
            || Instant::now() >= deadline
        {
            return None;
        }
        check.findings.sort_unstable();
        check.findings.dedup();
        Some(check.findings)
    }
}

const COMMAND: u16 = 1;
const CODE: u16 = 2;
const INCLUDE: u16 = 4;
const SQL: u16 = 8;
const PATH: u16 = 16;
const SSRF: u16 = 32;
const XSS: u16 = 64;
const REDIRECT: u16 = 128;
const TAINT: u16 = 255;
const PASSWORD: u16 = 256;
const RANDOM: u16 = 512;
const NOENT: u16 = 1024;
const DTD: u16 = 2048;
const INPUT: u16 = 4096;

#[derive(Default)]
struct Scope<'a> {
    vars: HashMap<&'a str, u16>,
    uncertain: bool,
    returned: bool,
    foreach_key: Option<&'a str>,
    source: bool,
    sink: bool,
    params: HashSet<&'a str>,
}

struct Check<'a> {
    src: &'a str,
    deadline: Instant,
    lines: Vec<usize>,
    nodes: usize,
    statement: Option<Span>,
    findings: Vec<Match>,
    values: HashMap<*const Expr<'a>, u16>,
    sinks: HashMap<*const Expr<'a>, u16>,
    classes: HashSet<String>,
    scope: Scope<'a>,
    uncertain: bool,
    dynamic_key: bool,
    dynamic_read: bool,
    literals: HashSet<&'a [u8]>,
    unresolved: bool,
    declared: HashMap<String, &'a str>,
    ambiguous: bool,
    called: HashSet<String>,
    aliases: HashSet<String>,
    source: bool,
}

fn string<'a>(e: &Expr<'a>) -> Option<&'a str> {
    if let Expr::Literal(Literal::String(s)) = e.unparenthesized() {
        std::str::from_utf8(s.value?).ok()
    } else {
        None
    }
}

impl<'a> Check<'a> {
    fn text(&self, node: &impl HasSpan) -> &'a str {
        &self.src[node.span().to_range_usize()]
    }

    fn emit(&mut self, span: Span, rule: &'static str) {
        let range = span.to_range_usize();
        let line = self.lines.partition_point(|&offset| offset <= range.start);
        self.findings.push(Match {
            start: range.start,
            end: range.end,
            rule,
            line,
            column: range.start - self.lines[line - 1] + 1,
        });
    }

    fn flags(&self, e: &Expr<'a>) -> u16 {
        self.values
            .get(&std::ptr::from_ref(e))
            .copied()
            .unwrap_or_default()
    }

    fn literal(&mut self, value: Option<&'a [u8]>) {
        match value {
            Some(s) if (1..=b"allow_self_signed".len()).contains(&s.len()) => {
                self.literals.insert(s);
            }
            None => self.unresolved = true,
            _ => {}
        }
    }

    // Opengrep folds concatenations. Allow any order and reuse, even across scopes.
    fn may_form(&self, key: &[u8]) -> bool {
        if self.unresolved {
            return true;
        }
        let mut possible = vec![true];
        for end in 1..=key.len() {
            possible.push(
                (0..end).any(|start| possible[start] && self.literals.contains(&key[start..end])),
            );
        }
        possible[key.len()]
    }

    fn input(&mut self) -> u16 {
        self.source = true;
        self.scope.source = true;
        TAINT | INPUT
    }

    fn sink(&mut self, kind: u16, e: &Expr<'a>) {
        if e.is_literal() {
            return;
        }
        self.scope.sink = true;
        self.sinks.insert(std::ptr::from_ref(e), kind);
        if self.flags(e) & kind != 0 {
            let focus = e.unparenthesized();
            if self.text(focus).starts_with('(')
                || matches!(focus, Expr::Binary(b) if matches!(b.rhs, Expr::Parenthesized(_)) || kind==REDIRECT)
                || matches!(focus, Expr::UnaryPrefix(u) if matches!(u.operand,Expr::Parenthesized(_)))
            {
                self.scope.uncertain = true;
            }
            self.emit(focus.span(), RULES[2 + kind.trailing_zeros() as usize]);
        }
    }

    fn visit(&mut self, node: Node<'a, 'a>, depth: usize) -> Option<u16> {
        self.nodes += 1;
        if depth > 256
            || self.nodes > 200_000
            || self.nodes.is_multiple_of(512) && Instant::now() >= self.deadline
        {
            return None;
        }
        let statement = self.statement;
        let mut outer = None;
        let key = self.scope.foreach_key;
        match node {
            Node::Program(_) => outer = Some(Scope::default()),
            Node::Class(class) => {
                self.classes
                    .insert(self.text(&class.name).to_ascii_lowercase());
            }
            Node::Function(f) => {
                let name = self.text(&f.name);
                self.ambiguous |= self
                    .declared
                    .insert(name.to_ascii_lowercase(), name)
                    .is_some();
                outer = Some(std::mem::take(&mut self.scope));
            }
            Node::Method(f) => {
                let name = self.text(&f.name).to_ascii_lowercase();
                self.uncertain |= name.starts_with("__");
                self.ambiguous |= self.declared.insert(name, self.text(&f.name)).is_some();
                outer = Some(std::mem::take(&mut self.scope));
            }
            Node::FunctionLikeParameter(p) => {
                self.scope.params.insert(self.text(&p.variable));
            }
            Node::ArrowFunction(_) | Node::Closure(_) => {
                self.uncertain = true;
                outer = Some(std::mem::take(&mut self.scope));
            }
            Node::LiteralString(s) => self.literal(s.value),
            Node::LiteralStringPart(s) => self.literal(s.value),
            Node::Statement(_) if self.scope.returned => self.scope.uncertain = true,
            Node::ExpressionStatement(s) => {
                self.statement = (!matches!(s.expression, Expr::Parenthesized(_))).then(|| s.span())
            }
            Node::Return(s) => {
                self.scope.returned = true;
                self.statement = s.value.map(|v| s.r#return.span().join(v.span()));
            }
            Node::Throw(_) => self.scope.uncertain = true,
            Node::UseItem(i) => {
                if let Some(alias) = &i.alias
                    && !self.text(&i.name).trim_start_matches('\\').contains('\\')
                {
                    self.aliases
                        .insert(self.text(&alias.identifier).to_ascii_lowercase());
                }
            }
            Node::StaticItem(item) => {
                self.scope.uncertain = true;
                self.scope
                    .vars
                    .entry(self.text(item.variable()))
                    .or_default();
            }
            Node::ForeachTarget(target) => {
                self.scope.uncertain = true;
                self.scope.foreach_key = match target {
                    ForeachTarget::KeyValue(t)
                        if matches!(t.key, Expr::Variable(Variable::Direct(_)))
                            && matches!(t.value, Expr::Variable(Variable::Direct(_))) =>
                    {
                        Some(self.text(t.key))
                    }
                    _ => None,
                }
            }
            Node::If(_)
            | Node::While(_)
            | Node::For(_)
            | Node::DoWhile(_)
            | Node::Try(_)
            | Node::Switch(_)
            | Node::Match(_)
            | Node::Conditional(_)
            | Node::Goto(_)
            | Node::Unset(_)
            | Node::Global(_) => self.scope.uncertain = true,
            _ => {}
        }
        let sinks = self.sinks.len();
        let mut result = Some(0);
        node.visit_children(|child| {
            result = result.and_then(|bits| Some(bits | self.visit(child, depth + 1)?));
        });
        let mut bits = result?;
        match node {
            Node::Expression(expr) => {
                if self.sinks.len() != sinks
                    && let Expr::Call(call) = expr
                {
                    let nested = match call {
                        Call::Method(f) => Some((f.object, self.text(&f.method))),
                        Call::NullSafeMethod(f) => Some((f.object, self.text(&f.method))),
                        _ => None,
                    };
                    if let Some((object, method)) = nested
                        && matches!(self.receiver(object), "$req" | "$request")
                        && method.eq_ignore_ascii_case("query")
                    {
                        return None;
                    }
                }
                bits = self.expression(expr, bits)?;
                if bits != 0 {
                    self.values.insert(std::ptr::from_ref(expr), bits);
                    bits &= !INPUT;
                }
            }
            Node::Echo(s) if s.values.len() == 1 => self.sink(XSS, s.values.first()?),
            Node::EchoTag(s) if s.values.len() == 1 => self.sink(XSS, s.values.first()?),
            _ => {}
        }
        self.statement = statement;
        if matches!(node, Node::Foreach(_)) {
            self.scope.foreach_key = key;
        }
        if let Some(scope) = outer {
            self.uncertain |= self.scope.uncertain && self.scope.source && self.scope.sink;
            self.scope = scope;
            bits = 0;
        }
        Some(bits)
    }

    fn expression(&mut self, e: &'a Expr<'a>, mut bits: u16) -> Option<u16> {
        match e {
            Expr::Variable(_) => {
                let name = self.text(e);
                if matches!(
                    name,
                    "$_GET" | "$_POST" | "$_COOKIE" | "$_FILES" | "$_REQUEST"
                ) {
                    bits |= self.input();
                }
                if patterns::password(name) {
                    bits |= PASSWORD;
                }
                if let Some(value) = self.scope.vars.get(name) {
                    bits |= value;
                }
            }
            Expr::ConstantAccess(_) | Expr::Identifier(_) => {
                let name = self.text(e).trim_start_matches('\\');
                if !self.aliases.is_empty() && self.aliases.contains(&name.to_ascii_lowercase()) {
                    return None;
                }
                match name {
                    "LIBXML_NOENT" => bits |= NOENT,
                    "LIBXML_DTDLOAD" => bits |= DTD,
                    _ => {}
                }
            }
            Expr::ArrayAccess(a) if self.text(a.array.unparenthesized()) == "$_SERVER" => {
                match string(a.index) {
                    Some(
                        "QUERY_STRING" | "REQUEST_URI" | "PHP_SELF" | "PATH_INFO" | "HTTP_REFERER"
                        | "HTTP_USER_AGENT" | "HTTP_HOST",
                    ) => bits |= self.input(),
                    None => {
                        self.scope.uncertain = true;
                        self.input();
                        bits |= INPUT;
                    }
                    _ => {}
                }
            }
            Expr::ArrayAccess(a)
                if matches!(
                    a.array.unparenthesized(),
                    Expr::Array(_) | Expr::LegacyArray(_)
                ) =>
            {
                self.scope.uncertain = true
            }
            Expr::Assignment(a) => {
                bits = self.flags(a.rhs) & !INPUT;
                if a.lhs.is_variable() {
                    self.scope
                        .vars
                        .insert(self.text(a.lhs.unparenthesized()), bits & TAINT);
                }
                if !a.operator.is_assign()
                    || !matches!(a.lhs.unparenthesized(), Expr::Variable(Variable::Direct(_)))
                    || a.rhs.is_reference()
                {
                    self.scope.uncertain = true
                }
                if a.operator.is_assign()
                    && bits & RANDOM != 0
                    && patterns::sensitive(self.text(a.lhs))
                {
                    self.emit(self.statement?, "php-insecure-random");
                }
            }
            Expr::UnaryPrefix(u) => match u.operator {
                UnaryPrefixOperator::IntCast(..) => bits &= !(COMMAND | CODE | SQL | SSRF | XSS),
                UnaryPrefixOperator::FloatCast(..) => bits &= !(CODE | SSRF),
                _ => {}
            },
            Expr::Array(_) | Expr::LegacyArray(_) => self.array(e)?,
            Expr::Call(call) => bits = self.call(call, bits)?,
            Expr::Instantiation(n) => {
                self.called.insert("__construct".to_string());
                if let Some(args) = &n.argument_list
                    && let Some(a) = args.arguments.first()
                {
                    match self
                        .text(n.class)
                        .trim_start_matches('\\')
                        .to_ascii_lowercase()
                        .as_str()
                    {
                        "binaryfileresponse" => self.sink(PATH, a.value()),
                        "redirectresponse" => self.sink(REDIRECT, a.value()),
                        _ => {}
                    }
                }
            }
            Expr::Construct(c) => match c {
                Construct::Eval(a) => self.sink(CODE, a.value),
                Construct::Include(a) => self.sink(INCLUDE, a.value),
                Construct::IncludeOnce(a) => self.sink(INCLUDE, a.value),
                Construct::Require(a) => self.sink(INCLUDE, a.value),
                Construct::RequireOnce(a) => self.sink(INCLUDE, a.value),
                Construct::Print(a) => self.sink(XSS, a.value),
                Construct::Die(a) => {
                    if let Some(v) = a.arguments.as_ref().and_then(|a| a.arguments.first()) {
                        self.sink(XSS, v.value())
                    }
                }
                Construct::Exit(a) => {
                    if let Some(v) = a.arguments.as_ref().and_then(|a| a.arguments.first()) {
                        self.sink(XSS, v.value())
                    }
                }
                _ => {}
            },
            _ => {}
        }
        Some(bits)
    }

    fn receiver(&self, object: &Expr<'a>) -> &'a str {
        let object = object.unparenthesized();
        let (base, property) = match object {
            Expr::Access(Access::Property(p)) => (p.object, self.text(&p.property)),
            Expr::Access(Access::NullSafeProperty(p)) => (p.object, self.text(&p.property)),
            Expr::Call(Call::Function(f)) if f.argument_list.arguments.is_empty() => {
                let name = self.text(f.function).trim_start_matches('\\');
                if name.eq_ignore_ascii_case("response") {
                    return "response()";
                }
                if name.eq_ignore_ascii_case("redirect") {
                    return "redirect()";
                }
                return "";
            }
            _ => return self.text(object),
        };
        if matches!(self.text(base.unparenthesized()), "$request" | "$req")
            && matches!(property, "query" | "request" | "cookies" | "headers")
        {
            "$request->bag"
        } else {
            ""
        }
    }

    fn call(&mut self, call: &Call<'a>, mut bits: u16) -> Option<u16> {
        let (target, receiver, raw) = match call {
            Call::Function(f) => {
                if matches!(f.function, Expr::Parenthesized(_))
                    && matches!(
                        f.function.unparenthesized(),
                        Expr::Identifier(_)
                            | Expr::ConstantAccess(_)
                            | Expr::Access(Access::ClassConstant(_))
                    )
                {
                    return None;
                }
                ("", "", self.text(f.function))
            }
            Call::Method(f) => ("->", self.receiver(f.object), self.text(&f.method)),
            Call::NullSafeMethod(f) => ("->", self.receiver(f.object), self.text(&f.method)),
            Call::StaticMethod(f) => {
                let class = self
                    .text(f.class.unparenthesized())
                    .trim_start_matches('\\');
                let target = ["DB", "Http", "Request", "Storage"]
                    .into_iter()
                    .find(|c| class.eq_ignore_ascii_case(c))
                    .unwrap_or("::");
                (target, "", self.text(&f.method))
            }
        };
        let name = raw.trim_start_matches('\\').to_ascii_lowercase();
        let args = call.get_argument_list().arguments.as_slice();
        let before = self.findings.len();
        let complex = args.iter().any(|a| !a.is_positional() || a.is_unpacked());
        if complex {
            self.scope.uncertain = true;
        }
        if raw.contains(['$', '{']) {
            self.uncertain = true;
        }

        if !args.is_empty()
            && name == "query"
            && (target == "Request" || receiver == "$request->bag")
        {
            return None;
        }
        // Opengrep also matches static calls against patterns with a metavariable receiver.
        let target = match (target, name.as_str()) {
            ("", _) => "",
            (
                _,
                "query" | "prepare" | "whereraw" | "orwhereraw" | "selectraw" | "orderbyraw"
                | "havingraw" | "groupbyraw" | "exec" | "multi_query" | "request" | "loadxml"
                | "load" | "quote" | "real_escape_string",
            ) => "->",
            _ => target,
        };
        if let Some(a) = args.first() {
            let first = a.value();
            match (target, name.as_str()) {
                ("", "exec" | "system" | "passthru" | "popen" | "proc_open" | "pcntl_exec") => {
                    self.sink(COMMAND, first)
                }
                ("", "shell_exec") if args.len() == 1 => self.sink(COMMAND, first),
                ("", "assert" | "call_user_func" | "call_user_func_array") => {
                    self.sink(CODE, first)
                }
                ("", "create_function") if args.len() == 2 => self.sink(CODE, args[1].value()),
                ("", "mysqli_query" | "sqlite_query") if args.len() >= 2 => {
                    self.sink(SQL, args[1].value())
                }
                ("", "mysqli_multi_query" | "mysqli_prepare" | "pg_query") if args.len() == 2 => {
                    self.sink(SQL, args[1].value())
                }
                ("", "mysql_query") => self.sink(SQL, first),
                ("", "pg_query") if args.len() == 1 => self.sink(SQL, first),
                ("->", "query") if !matches!(receiver, "$request" | "$req") => {
                    self.sink(SQL, first)
                }
                (
                    "->",
                    "prepare" | "whereraw" | "orwhereraw" | "selectraw" | "orderbyraw"
                    | "havingraw" | "groupbyraw",
                )
                | ("DB", "select" | "statement" | "insert" | "update" | "delete") => {
                    self.sink(SQL, first)
                }
                ("->", "exec" | "multi_query") | ("DB", "raw" | "unprepared")
                    if args.len() == 1 =>
                {
                    self.sink(SQL, first)
                }
                (
                    "",
                    "fopen" | "readfile" | "file" | "file_put_contents" | "unlink" | "copy"
                    | "rename",
                )
                | ("Storage", "download") => self.sink(PATH, first),
                ("", "move_uploaded_file") if args.len() == 2 => self.sink(PATH, args[1].value()),
                ("Storage", "get" | "delete") if args.len() == 1 => self.sink(PATH, first),
                ("->", "file" | "download") if receiver == "response()" => self.sink(PATH, first),
                ("", "file_get_contents") => {
                    if string(first) == Some("php://input") {
                        if args.len() == 1 {
                            bits |= self.input();
                        }
                    } else {
                        if args.len() == 1
                            && !first.unparenthesized().is_literal()
                            && self.flags(first) & TAINT == 0
                        {
                            self.dynamic_read = true;
                        }
                        self.sink(PATH, first)
                    }
                }
                ("", "curl_init") if args.len() == 1 => {
                    if !matches!(first.unparenthesized(), Expr::Binary(b) if b.operator.is_concatenation() && string(b.lhs).is_some())
                    {
                        self.sink(SSRF, first)
                    }
                }
                ("", "curl_setopt")
                    if args.len() == 3
                        && self
                            .text(args[1].value().unparenthesized())
                            .trim_start_matches('\\')
                            == "CURLOPT_URL" =>
                {
                    self.sink(SSRF, args[2].value())
                }
                ("Http", "get" | "post") => self.sink(SSRF, first),
                ("->", "request") if args.len() >= 2 => self.sink(SSRF, args[1].value()),
                ("", "printf") => {
                    for a in args {
                        self.sink(XSS, a.value())
                    }
                }
                ("", "header") => {
                    if let Expr::Binary(b) = first.unparenthesized()
                        && b.operator.is_concatenation()
                    {
                        if let Some(s) = string(b.lhs) {
                            if s.split_once(':')
                                .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("location"))
                            {
                                self.sink(REDIRECT, b.rhs)
                            }
                        } else if bits & TAINT != 0 {
                            return None;
                        }
                    }
                }
                ("", "redirect") => self.sink(REDIRECT, first),
                ("->", "to" | "away") if receiver == "redirect()" => self.sink(REDIRECT, first),
                _ => {}
            }
        }
        match (target, name.as_str()) {
            ("", "request") | ("Request", "input" | "get" | "query" | "all") => {
                bits |= self.input()
            }
            ("->", _)
                if matches!(receiver, "$req" | "$request" | "$request->bag")
                    && matches!(
                        raw,
                        "input"
                            | "get"
                            | "query"
                            | "post"
                            | "all"
                            | "only"
                            | "except"
                            | "cookie"
                            | "header"
                            | "route"
                            | "file"
                            | "json"
                            | "getContent"
                            | "toArray"
                    ) =>
            {
                bits |= self.input()
            }
            ("", "intval") => bits &= !(COMMAND | CODE | SQL | PATH | SSRF | XSS),
            ("", "floatval") => bits &= !(CODE | SSRF),
            ("", "filter_var")
                if args.len() >= 2
                    && self
                        .text(args[1].value().unparenthesized())
                        .trim_start_matches('\\')
                        == "FILTER_VALIDATE_INT" =>
            {
                bits &= !(CODE | SSRF)
            }
            ("", "escapeshellarg" | "escapeshellcmd") => bits &= !COMMAND,
            ("", "mysqli_real_escape_string" | "pg_escape_string" | "pg_escape_literal")
            | ("->", "real_escape_string" | "quote") => bits &= !SQL,
            ("", "basename") => bits &= !PATH,
            (
                "",
                "htmlspecialchars" | "htmlentities" | "json_encode" | "urlencode" | "rawurlencode"
                | "e" | "esc_html" | "esc_attr" | "number_format",
            ) => bits &= !XSS,
            ("", "rand" | "mt_rand" | "uniqid" | "lcg_value" | "str_shuffle") if raw == name => {
                bits |= RANDOM
            }
            _ => {}
        }
        self.patterns(target, &name, args, call.span())?;
        self.called.insert(name);
        if complex && self.findings.len() != before {
            return None;
        }
        Some(bits)
    }
}
