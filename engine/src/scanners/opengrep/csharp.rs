use crate::scanners::providers::{Match, Provider, Tool};
use std::{collections::HashSet, path::Path, time::Instant};
use tree_sitter::Node;

macro_rules! re {
    ($name:ident, $re:expr) => {
        static $name: std::sync::LazyLock<regex::Regex> =
            std::sync::LazyLock::new(|| regex::Regex::new($re).unwrap());
    };
}

mod flow;
mod structural;
mod taint;

pub(crate) struct CSharp;

pub(super) const MAX_BYTES: u64 = 512 * 1024;

pub(super) const RULES: &[&str] = &[
    "dotnet-cookie-httponly",
    "dotnet-cookie-secure",
    "dotnet-https-metadata",
    "csharp-sql-injection",
    "csharp-command-injection",
    "csharp-code-injection",
    "csharp-unsafe-reflection",
    "csharp-path-traversal",
    "csharp-ssrf",
    "csharp-open-redirect",
    "csharp-reflected-xss",
    "csharp-ldap-injection",
    "csharp-xpath-injection",
    "csharp-regex-injection",
    "csharp-template-injection",
    "csharp-nosql-injection",
    "csharp-unsafe-deserialization",
    "csharp-xml-external-entities",
    "csharp-xslt-script",
    "csharp-tls-verification-disabled",
    "csharp-legacy-tls",
    "csharp-weak-hash",
    "csharp-weak-cipher",
    "csharp-weak-key-derivation",
    "csharp-insecure-random",
    "csharp-jwt-validation-disabled",
    "csharp-hardcoded-secret",
    "csharp-cookie-insecure",
    "csharp-cors-any-origin-credentials",
    "aspnet-developer-exception-page",
    "aspnet-csrf-disabled",
    "aspnet-request-validation-disabled",
    "csharp-mass-assignment",
];

impl Provider for CSharp {
    fn tool(&self) -> Tool {
        Tool::Opengrep
    }
    fn policies(&self) -> &'static [&'static str] {
        RULES
    }
    fn max_bytes(&self) -> u64 {
        MAX_BYTES
    }
    // Handlers and web services embed C# after a directive; Opengrep reads those.
    fn selects(&self, path: &Path) -> bool {
        path.extension()
            .is_some_and(|ext| ext == "cs" || ext == "ashx" || ext == "asmx")
    }
    fn analyse(&self, path: &Path, src: &[u8], deadline: Instant) -> Option<Vec<Match>> {
        if path.extension().is_none_or(|ext| ext != "cs")
            || src.len() as u64 > MAX_BYTES
            || src.contains(&0)
            || Instant::now() >= deadline
        {
            return None;
        }
        let bom = src.starts_with(b"\xef\xbb\xbf");
        let owned;
        let src = if bom {
            // Opengrep reports offsets in the original bytes; three spaces keep every offset.
            owned = format!("   {}", std::str::from_utf8(&src[3..]).ok()?);
            owned.as_str()
        } else {
            std::str::from_utf8(src).ok()?
        };
        let mut tree = crate::parsers::csharp::parse(src, deadline).ok()?;
        // Opengrep's grammar skips preprocessor directives like comments; blank them so both
        // grammars read the same code, then require that code to parse.
        let blanked;
        let src = if src.contains('#') {
            let mut bytes = src.as_bytes().to_vec();
            let mut changed = false;
            let mut start = 0;
            for line in src.split_inclusive('\n') {
                let trimmed = line.trim_start();
                let at = start + (line.len() - trimmed.len());
                if trimmed.starts_with('#')
                    && let Some(node) = tree.root_node().descendant_for_byte_range(at, at + 1)
                    && std::iter::successors(Some(node), |n| n.parent())
                        .map(|n| n.kind())
                        .find(|k| {
                            k.starts_with("preproc")
                                || k.contains("string")
                                || k.contains("comment")
                                || *k == "character_literal"
                        })
                        .is_some_and(|k| k.starts_with("preproc"))
                {
                    let end = start + line.trim_end_matches(['\n', '\r']).len();
                    bytes[at..end].fill(b' ');
                    changed = true;
                }
                start += line.len();
            }
            if changed {
                blanked = String::from_utf8(bytes).ok()?;
                tree = crate::parsers::csharp::parse(&blanked, deadline).ok()?;
                blanked.as_str()
            } else {
                src
            }
        } else {
            src
        };
        let root = tree.root_node();
        if root.has_error() || root.descendant_count() > 300_000 {
            return None;
        }
        let mut nodes = Vec::new();
        let mut cursor = root.walk();
        'walk: loop {
            let n = cursor.node();
            if n.is_named() && !n.is_extra() {
                nodes.push(n);
            }
            if cursor.goto_first_child() {
                continue;
            }
            while !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    break 'walk;
                }
            }
        }
        let lost: Vec<Node> = nodes.iter().filter_map(|n| lost_root(*n)).collect();
        let ids = nodes
            .iter()
            .filter(|n| n.kind() == "identifier")
            .map(|n| &src[n.byte_range()])
            .collect();
        let mut file = File {
            src,
            nodes,
            ids,
            deadline,
            matches: Vec::new(),
            lost: lost.iter().map(|n| n.id()).collect(),
        };
        structural::check(&mut file)?;
        taint::check(&mut file)?;
        if Instant::now() >= deadline {
            return None;
        }
        let mut matches = file.matches;
        matches.retain(|m| {
            !lost
                .iter()
                .any(|l| l.start_byte() <= m.start && m.end <= l.end_byte())
        });
        matches.sort_unstable();
        matches.dedup();
        // Opengrep's column on a first line that starts with a byte order mark is not ours.
        if bom && matches.iter().any(|m| m.line == 1) {
            return None;
        }
        Some(matches)
    }
}

pub(super) struct File<'a> {
    pub src: &'a str,
    /// Every named node in document order.
    pub nodes: Vec<Node<'a>>,
    /// Every identifier written in the file.
    pub ids: HashSet<&'a str>,
    pub deadline: Instant,
    pub matches: Vec<Match>,
    /// Expressions Opengrep's parser loses; see `lost_root`.
    pub lost: HashSet<usize>,
}

#[derive(Clone, Debug, PartialEq)]
pub(super) enum Const {
    Str(String),
    /// A string constant whose value Opengrep doesn't track, such as one of two literals.
    AnyStr,
    Int(i128),
    Bool(bool),
}

impl Const {
    /// Whether the constant matches the pattern `"..."`.
    pub fn is_str(&self) -> bool {
        matches!(self, Const::Str(_) | Const::AnyStr)
    }
}

/// Opengrep's join of two constants on merging paths.
fn join_const(a: Option<Const>, b: Option<Const>) -> Option<Const> {
    match (a, b) {
        (Some(a), Some(b)) if a == b => Some(a),
        (Some(a), Some(b)) if a.is_str() && b.is_str() => Some(Const::AnyStr),
        _ => None,
    }
}

/// A call as Opengrep's patterns see it.
pub(super) struct Call<'a> {
    pub node: Node<'a>,
    /// The receiver, without parentheses, for `x.M(...)`.
    pub recv: Option<Node<'a>>,
    pub name: &'a str,
    /// `M<T>(...)`.
    pub generic: bool,
    /// Argument expressions in order.
    pub args: Vec<Node<'a>>,
    /// Which arguments are named; those never bind a positional metavariable.
    pub named: Vec<bool>,
    /// No argument is named or passed by reference.
    pub plain: bool,
    /// `x?.M(...)`: Opengrep matches it with `$X.M(...)` but not with a receiver regex.
    pub conditional: bool,
}

impl<'a> Call<'a> {
    /// The `i`th argument when it can bind a positional metavariable.
    pub fn pos(&self, i: usize) -> Option<Node<'a>> {
        self.args.get(i).copied().filter(|_| !self.named[i])
    }
}

impl<'a> New<'a> {
    pub fn pos(&self, i: usize) -> Option<Node<'a>> {
        self.args.get(i).copied().filter(|_| !self.named[i])
    }
}

pub(super) struct New<'a> {
    pub ty: &'a str,
    pub args: Vec<Node<'a>>,
    pub named: Vec<bool>,
    pub plain: bool,
    /// Whether the creation has an argument list at all.
    pub parens: bool,
    pub init: Option<Node<'a>>,
}

pub(super) fn kids<'a>(n: Node<'a>) -> impl Iterator<Item = Node<'a>> {
    let mut cursor = n.walk();
    let mut more = cursor.goto_first_child();
    std::iter::from_fn(move || {
        while more {
            let item = cursor.node();
            more = cursor.goto_next_sibling();
            // The grammar's `this` and `base` expressions are anonymous nodes.
            if (item.is_named() || matches!(item.kind(), "this" | "base")) && !item.is_extra() {
                return Some(item);
            }
        }
        None
    })
}

/// For a type argument list with a named tuple element, `M<(string A, int B)>(x)`, outside the
/// head of an expression statement, the expression Opengrep loses. Its parser reads such a call as
/// the comparisons `M < (string A, int B) > (x)` and drops them along with every operand that binds
/// more tightly: member accesses, calls, unary and arithmetic operators on either side.
fn lost_root(n: Node) -> Option<Node> {
    if n.kind() != "type_argument_list" || !named_tuple_first(n) {
        return None;
    }
    let generic = n.parent().filter(|g| g.kind() == "generic_name")?;
    let mut top = match generic.parent()? {
        p if matches!(
            p.kind(),
            "object_creation_expression" | "invocation_expression"
        ) =>
        {
            p
        }
        p if p.kind() == "member_access_expression" && field(p, "name") == Some(generic) => {
            p.parent().filter(|c| c.kind() == "invocation_expression")?
        }
        _ => return None,
    };
    // At the head of an expression statement the call parses as written.
    let mut head = top;
    while let Some(p) = head.parent() {
        let receiver = match p.kind() {
            "member_access_expression" => field(p, "expression") == Some(head),
            "invocation_expression" => field(p, "function") == Some(head),
            "await_expression" => true,
            _ => false,
        };
        if !receiver {
            break;
        }
        head = p;
    }
    if head
        .parent()
        .is_some_and(|p| p.kind() == "expression_statement")
    {
        return None;
    }
    while let Some(p) = top.parent() {
        let tighter = match p.kind() {
            "member_access_expression"
            | "invocation_expression"
            | "element_access_expression"
            | "prefix_unary_expression"
            | "postfix_unary_expression"
            | "cast_expression"
            | "await_expression"
            | "conditional_access_expression"
            | "member_binding_expression" => true,
            "binary_expression" => field(p, "operator").is_some_and(|o| {
                matches!(o.kind(), "+" | "-" | "*" | "/" | "%" | "<<" | ">>" | ">>>")
            }),
            _ => false,
        };
        if !tighter {
            break;
        }
        top = p;
    }
    Some(top)
}

/// Whether a type argument list opens with a named tuple, `<(string A, int B), ...>`, directly or
/// through the first argument of a generic type, `<List<(string A, int B)>>`.
fn named_tuple_first(list: Node) -> bool {
    let mut first = kids(list).next();
    while let Some(t) = first {
        match t.kind() {
            "tuple_type" => {
                return kids(t).any(|e| e.kind() == "tuple_element" && field(e, "name").is_some());
            }
            "generic_name" => {
                first = kids(t)
                    .find(|k| k.kind() == "type_argument_list")
                    .and_then(|l| kids(l).next())
            }
            _ => return false,
        }
    }
    false
}

/// Named nodes below `n`, in no particular order.
pub(super) fn descendants<'a>(n: Node<'a>) -> impl Iterator<Item = Node<'a>> {
    let mut stack: Vec<Node<'a>> = kids(n).collect();
    std::iter::from_fn(move || {
        let next = stack.pop()?;
        stack.extend(kids(next));
        Some(next)
    })
}

/// The value after `=` in a declarator or enum member.
pub(super) fn initializer(n: Node) -> Option<Node> {
    let mut cursor = n.walk();
    let mut seen = false;
    for c in n.children(&mut cursor) {
        if seen && c.is_named() && !c.is_extra() {
            return Some(c);
        }
        seen |= c.kind() == "=";
    }
    None
}

pub(super) fn field<'a>(n: Node<'a>, name: &str) -> Option<Node<'a>> {
    n.child_by_field_name(name)
}

/// Opengrep matches through parentheses.
pub(super) fn strip(mut n: Node) -> Node {
    while n.kind() == "parenthesized_expression" {
        match kids(n).next() {
            Some(inner) => n = inner,
            None => break,
        }
    }
    n
}

/// The expression of an interpolation without alignment or format.
fn hole(interpolation: Node) -> Option<Node> {
    let mut parts = kids(interpolation).filter(|k| k.kind() != "interpolation_brace");
    match (parts.next(), parts.next()) {
        (Some(e), None) => Some(e),
        _ => None,
    }
}

pub(super) fn within(inner: Node, outer: Node) -> bool {
    outer.start_byte() <= inner.start_byte() && inner.end_byte() <= outer.end_byte()
}

pub(super) fn ancestors<'a>(n: Node<'a>) -> impl Iterator<Item = Node<'a>> {
    std::iter::successors(n.parent(), |p| p.parent())
}

fn arguments<'a>(list: Option<Node<'a>>) -> (Vec<Node<'a>>, Vec<bool>, bool) {
    let Some(list) = list else {
        return (vec![], vec![], true);
    };
    let mut out = Vec::new();
    let mut named = Vec::new();
    let mut plain = true;
    for arg in kids(list) {
        if arg.kind() != "argument" {
            plain = false;
            continue;
        }
        let Some(e) = kids(arg).last() else {
            plain = false;
            continue;
        };
        // A named argument doesn't bind a positional metavariable; `ref x` binds `x`.
        let is_named = field(arg, "name").is_some();
        if is_named || arg.child_count() != 1 || e.kind() == "declaration_expression" {
            plain = false;
        }
        out.push(e);
        named.push(is_named);
    }
    (out, named, plain)
}

impl<'a> File<'a> {
    pub fn text(&self, n: Node) -> &'a str {
        &self.src[n.byte_range()]
    }

    pub fn has(&self, names: &[&str]) -> bool {
        names.iter().any(|n| self.ids.contains(n))
    }

    pub fn push(&mut self, n: Node, rule: &'static str) {
        self.push_range(n.start_byte(), n.end_byte(), n.start_position(), rule);
    }

    pub fn push_range(
        &mut self,
        start: usize,
        end: usize,
        at: tree_sitter::Point,
        rule: &'static str,
    ) {
        self.matches.push(Match {
            start,
            end,
            rule,
            line: at.row + 1,
            column: at.column + 1,
        });
    }

    pub fn of_kind(&self, kind: &'static str) -> impl Iterator<Item = Node<'a>> + '_ {
        self.nodes.iter().copied().filter(move |n| n.kind() == kind)
    }

    pub fn call(&self, n: Node<'a>) -> Option<Call<'a>> {
        if n.kind() != "invocation_expression" {
            return None;
        }
        let function = field(n, "function")?;
        let mut conditional = false;
        let (recv, name) = match function.kind() {
            "identifier" => (None, function),
            "generic_name" => (None, function),
            "member_access_expression" => {
                let recv = strip(field(function, "expression")?);
                if recv.kind() == "member_binding_expression" {
                    return None;
                }
                (Some(recv), field(function, "name")?)
            }
            "member_binding_expression" => {
                let parent = ancestors(n).find(|p| {
                    p.kind() == "conditional_access_expression"
                        && kids(*p).next().is_some_and(|c| !within(n, c))
                })?;
                conditional = true;
                (Some(strip(kids(parent).next()?)), field(function, "name")?)
            }
            _ => return None,
        };
        let (generic, name) = if name.kind() == "generic_name" {
            (true, kids(name).next()?)
        } else {
            (false, name)
        };
        let (args, named, plain) = arguments(field(n, "arguments"));
        Some(Call {
            node: n,
            recv,
            name: self.text(name),
            generic,
            args,
            named,
            plain,
            conditional,
        })
    }

    pub fn new_object(&self, n: Node<'a>) -> Option<New<'a>> {
        if n.kind() != "object_creation_expression" {
            return None;
        }
        let list = field(n, "arguments");
        let (args, named, plain) = arguments(list);
        Some(New {
            ty: self.text(field(n, "type")?),
            args,
            named,
            plain,
            parens: list.is_some(),
            init: field(n, "initializer"),
        })
    }

    /// `recv.name` with `recv` as written.
    pub fn member(&self, n: Node<'a>) -> Option<(Node<'a>, &'a str)> {
        if n.kind() != "member_access_expression" {
            return None;
        }
        let name = field(n, "name")?;
        (name.kind() == "identifier")
            .then(|| (field(n, "expression"), self.text(name)))?
            .0
            .map(|e| (strip(e), self.text(name)))
    }

    /// `A.B` where `A` is the identifier `head`.
    pub fn is_member(&self, n: Node, head: &str, name: &str) -> bool {
        let n = strip(n);
        self.member(n)
            .is_some_and(|(e, m)| m == name && e.kind() == "identifier" && self.text(e) == head)
    }

    pub fn is_ident(&self, n: Node, name: &str) -> bool {
        let n = strip(n);
        n.kind() == "identifier" && self.text(n) == name
    }

    /// The literal `true` or `false`, through constant propagation.
    pub fn is_bool(&self, n: Node<'a>, value: bool) -> Option<bool> {
        self.const_matches(n, |c| *c == Const::Bool(value))
    }

    /// Whether `n` matches the pattern `"..."`: a string constant, or a variable holding one of
    /// unknown value.
    pub fn is_literal(&self, n: Node<'a>) -> Option<bool> {
        let named = matches!(strip(n).kind(), "identifier" | "member_access_expression");
        self.const_matches(n, |c| matches!(c, Const::Str(_)) || named && c.is_str())
    }

    /// Whether Opengrep propagates a constant satisfying `test` to `n`; `None` when unsure.
    pub fn const_matches(&self, n: Node<'a>, test: impl Fn(&Const) -> bool) -> Option<bool> {
        if let Some(values) = self.possible(n, 0)
            && !values.iter().any(&test)
        {
            return Some(false);
        }
        Some(self.constant(n)?.is_some_and(|c| test(&c)))
    }

    /// The constant value Opengrep propagates to an expression: `None` when unsure, `Some(None)`
    /// for a value that is not constant.
    pub fn constant(&self, n: Node<'a>) -> Option<Option<Const>> {
        self.constant_at(n, 0)
    }

    /// Every constant `n` could hold, ignoring control flow; `None` when unbounded.
    pub fn possible(&self, n: Node<'a>, depth: usize) -> Option<Vec<Const>> {
        if depth > 8 {
            return None;
        }
        let n = strip(n);
        Some(match n.kind() {
            "string_literal"
            | "verbatim_string_literal"
            | "boolean_literal"
            | "integer_literal" => {
                vec![self.constant_at(n, 0)??]
            }
            "interpolated_string_expression" => {
                let mut out = vec![String::new()];
                for k in kids(n) {
                    match k.kind() {
                        "string_content" | "escape_sequence" => {
                            out.iter_mut().for_each(|s| s.push_str(self.text(k)))
                        }
                        "interpolation" => {
                            let e = hole(k)?;
                            let values = self.possible(e, depth + 1)?;
                            if values.is_empty() {
                                return Some(vec![]);
                            }
                            let mut next = Vec::new();
                            for s in &out {
                                for v in &values {
                                    let Const::Str(v) = v else { return None };
                                    next.push(format!("{s}{v}"));
                                }
                            }
                            if next.len() > 64 {
                                return None;
                            }
                            out = next;
                        }
                        _ => {}
                    }
                }
                out.into_iter().map(Const::Str).collect()
            }
            "binary_expression" => {
                let op = self.text(field(n, "operator")?);
                let left = self.possible(field(n, "left")?, depth + 1);
                let right = self.possible(field(n, "right")?, depth + 1);
                if left.as_ref().is_some_and(Vec::is_empty)
                    || right.as_ref().is_some_and(Vec::is_empty)
                {
                    return Some(vec![]);
                }
                let (left, right) = (left?, right?);
                if left.len() * right.len() > 64 {
                    return None;
                }
                let mut out = Vec::new();
                for l in &left {
                    for r in &right {
                        match (op, l, r) {
                            ("+", Const::Str(a), Const::Str(b)) => {
                                out.push(Const::Str(format!("{a}{b}")))
                            }
                            ("+", Const::Int(a), Const::Int(b)) => out.push(Const::Int(a + b)),
                            ("-", Const::Int(a), Const::Int(b)) => out.push(Const::Int(a - b)),
                            ("*", Const::Int(a), Const::Int(b)) => out.push(Const::Int(a * b)),
                            ("+", Const::Str(_), Const::Int(_))
                            | ("+", Const::Int(_), Const::Str(_)) => {}
                            _ => return None,
                        }
                    }
                }
                out
            }
            "prefix_unary_expression" => {
                if !self.text(n).starts_with('-') {
                    return None;
                }
                let values = self.possible(kids(n).next()?, depth + 1)?;
                values
                    .into_iter()
                    .map(|v| match v {
                        Const::Int(i) => Some(Const::Int(-i)),
                        _ => None,
                    })
                    .collect::<Option<Vec<_>>>()?
            }
            "cast_expression" => return self.possible(field(n, "value")?, depth + 1),
            "conditional_expression" => {
                let mut a = self.possible(field(n, "consequence")?, depth + 1)?;
                a.extend(self.possible(field(n, "alternative")?, depth + 1)?);
                a
            }
            "identifier" => return self.possible_name(self.text(n), depth),
            "member_access_expression" => {
                let (recv, name) = self.member(n)?;
                if matches!(recv.kind(), "this" | "base") {
                    return self.possible_name(name, depth);
                }
                vec![]
            }
            "invocation_expression" => {
                if field(n, "function").is_some_and(|f| self.text(f) == "nameof") {
                    // Opengrep doesn't fold `nameof`; the name is all it could become.
                    let arg = field(n, "arguments")?;
                    let last = self
                        .text(arg)
                        .rsplit(['.', '('])
                        .next()?
                        .trim_end_matches(')');
                    return Some(vec![Const::Str(last.trim().to_owned())]);
                }
                vec![]
            }
            "object_creation_expression"
            | "element_access_expression"
            | "lambda_expression"
            | "anonymous_method_expression"
            | "array_creation_expression"
            | "await_expression"
            | "typeof_expression"
            | "null_literal"
            | "this"
            | "default_expression"
            | "implicit_object_creation_expression"
            | "anonymous_object_creation_expression"
            | "is_expression"
            | "as_expression"
            | "is_pattern_expression"
            | "real_literal"
            | "character_literal"
            | "postfix_unary_expression"
            | "collection_expression"
            | "implicit_array_creation_expression"
            | "conditional_access_expression"
            | "switch_expression"
            | "query_expression"
            | "tuple_expression"
            | "base"
            | "sizeof_expression"
            | "checked_expression"
            | "throw_expression"
            | "with_expression"
            | "range_expression"
            | "raw_string_literal" => {
                if n.kind() == "raw_string_literal" {
                    return None;
                }
                vec![]
            }
            _ => return None,
        })
    }

    /// Every constant written to a name anywhere in the file.
    fn possible_name(&self, name: &str, depth: usize) -> Option<Vec<Const>> {
        let mut out = Vec::new();
        for n in self.nodes.iter().copied() {
            let value = match n.kind() {
                "variable_declarator" if field(n, "name").is_some_and(|i| self.text(i) == name) => {
                    initializer(n)
                }
                "assignment_expression" => {
                    let Some(left) = field(n, "left").map(strip) else {
                        continue;
                    };
                    let target = self.is_ident(left, name)
                        || self
                            .member(left)
                            .is_some_and(|(r, m)| m == name && matches!(r.kind(), "this" | "base"));
                    if !target {
                        continue;
                    }
                    if self.text(field(n, "operator")?) != "=" {
                        return None;
                    }
                    field(n, "right")
                }
                "property_declaration"
                    if field(n, "name").is_some_and(|i| self.text(i) == name) =>
                {
                    let mut stack = vec![n];
                    while let Some(x) = stack.pop() {
                        stack.extend(kids(x));
                        if x.kind() == "accessor_declaration"
                            && field(x, "body").is_some_and(|b| b.kind() == "block")
                        {
                            return None;
                        }
                    }
                    match field(n, "value") {
                        Some(v) if v.kind() == "arrow_expression_clause" => kids(v).next(),
                        v => v,
                    }
                }
                _ => continue,
            };
            if let Some(v) = value {
                out.extend(self.possible(v, depth + 1)?);
                if out.len() > 64 {
                    return None;
                }
            }
        }
        Some(out)
    }

    fn constant_at(&self, n: Node<'a>, depth: usize) -> Option<Option<Const>> {
        if depth > 12 {
            return None;
        }
        let n = strip(n);
        let text = self.text(n);
        Some(match n.kind() {
            "string_literal" => {
                if kids(n)
                    .any(|k| !matches!(k.kind(), "string_literal_content" | "escape_sequence"))
                {
                    return None;
                }
                Some(Const::Str(
                    text.strip_prefix('"')?.strip_suffix('"')?.to_owned(),
                ))
            }
            "verbatim_string_literal" => Some(Const::Str(
                text.strip_prefix("@\"")?.strip_suffix('"')?.to_owned(),
            )),
            "interpolated_string_expression" => {
                if !text.starts_with("$\"") {
                    return None;
                }
                let mut out = String::new();
                for k in kids(n) {
                    match k.kind() {
                        "string_content" | "escape_sequence" => out.push_str(self.text(k)),
                        "interpolation" => match self.constant_at(hole(k)?, depth + 1)? {
                            None => return Some(None),
                            Some(Const::Str(s)) => out.push_str(&s),
                            Some(_) => return None,
                        },
                        "interpolation_start" => {}
                        _ => return None,
                    }
                }
                Some(Const::Str(out))
            }
            "boolean_literal" => Some(Const::Bool(text == "true")),
            "integer_literal" => {
                let digits = text.replace('_', "");
                let value =
                    if let Some(hex) = digits.strip_prefix("0x").or(digits.strip_prefix("0X")) {
                        i128::from_str_radix(hex, 16).ok()?
                    } else if digits.bytes().all(|b| b.is_ascii_digit()) {
                        digits.parse().ok()?
                    } else {
                        return None;
                    };
                Some(Const::Int(value))
            }
            "null_literal" => None,
            "prefix_unary_expression" => {
                let operand = kids(n).next()?;
                if !text.starts_with('-') {
                    return None;
                }
                match self.constant_at(operand, depth + 1)? {
                    Some(Const::Int(i)) => Some(Const::Int(-i)),
                    None => None,
                    _ => return None,
                }
            }
            "binary_expression" => {
                let op = self.text(field(n, "operator")?);
                let left = self.constant_at(field(n, "left")?, depth + 1)?;
                let right = self.constant_at(field(n, "right")?, depth + 1)?;
                match (op, left, right) {
                    (_, None, _) | (_, _, None) => None,
                    ("+", Some(Const::Str(a)), Some(Const::Str(b))) => Some(Const::Str(a + &b)),
                    ("+", Some(a), Some(b)) if a.is_str() && b.is_str() => Some(Const::AnyStr),
                    ("+", Some(Const::Int(a)), Some(Const::Int(b))) => Some(Const::Int(a + b)),
                    ("-", Some(Const::Int(a)), Some(Const::Int(b))) => Some(Const::Int(a - b)),
                    ("*", Some(Const::Int(a)), Some(Const::Int(b))) => Some(Const::Int(a * b)),
                    ("+", Some(Const::Str(_) | Const::AnyStr), Some(Const::Int(_)))
                    | ("+", Some(Const::Int(_)), Some(Const::Str(_) | Const::AnyStr)) => None,
                    _ => return None,
                }
            }
            "cast_expression" => self.constant_at(field(n, "value")?, depth + 1)?,
            "conditional_expression" => {
                let c = strip(field(n, "condition")?);
                if c.kind() == "boolean_literal" {
                    return None;
                }
                let a = self.constant_at(field(n, "consequence")?, depth + 1)?;
                let b = self.constant_at(field(n, "alternative")?, depth + 1)?;
                join_const(a, b)
            }
            "identifier" => return self.variable(n, depth),
            "member_access_expression" => {
                let (recv, name) = self.member(n)?;
                if matches!(recv.kind(), "this" | "base") {
                    if self.binds_locally(n, name) {
                        return None;
                    }
                    return self.field_constant(name, depth);
                }
                None
            }
            "invocation_expression" => {
                if field(n, "function").is_some_and(|f| self.text(f) == "nameof") {
                    return None;
                }
                None
            }
            "object_creation_expression"
            | "element_access_expression"
            | "this"
            | "array_creation_expression"
            | "lambda_expression"
            | "anonymous_method_expression"
            | "typeof_expression"
            | "await_expression"
            | "implicit_object_creation_expression"
            | "anonymous_object_creation_expression"
            | "default_expression"
            | "real_literal"
            | "character_literal"
            | "is_pattern_expression"
            | "as_expression"
            | "is_expression" => None,
            _ => return None,
        })
    }

    /// Whether the function holding `at` declares `name` itself.
    fn binds_locally(&self, at: Node<'a>, name: &str) -> bool {
        let Some(function) = function_of(at) else {
            return false;
        };
        let mut stack = vec![function];
        while let Some(n) = stack.pop() {
            stack.extend(kids(n));
            if matches!(n.kind(), "variable_declarator" | "parameter")
                && field(n, "name").is_some_and(|i| self.text(i) == name)
            {
                return true;
            }
        }
        false
    }

    /// The constant a variable holds where `at` reads it, following Opengrep's flow-sensitive
    /// propagation through the statements of the function before the read.
    fn variable(&self, at: Node<'a>, depth: usize) -> Option<Option<Const>> {
        let name = self.text(at);
        let function = function_of(at);
        // Bindings in the innermost function, and whether any enclosing function binds it.
        let mut local = false;
        let mut assigned = false;
        let mut stop = vec![];
        if let Some(function) = function {
            let mut stack = vec![function];
            while let Some(n) = stack.pop() {
                stack.extend(kids(n));
                match self.binding(n, name) {
                    Binding::None => {}
                    Binding::Declared => local = true,
                    Binding::Assigned => assigned = true,
                    Binding::Opaque => stop.push(n),
                }
            }
            for outer in
                ancestors(function).filter(|a| function_of(*a).is_some() || is_function(*a))
            {
                if is_function(outer) {
                    let mut stack: Vec<Node> = kids(outer).collect();
                    while let Some(n) = stack.pop() {
                        if within(n, function) {
                            continue;
                        }
                        stack.extend(kids(n));
                        if !matches!(self.binding(n, name), Binding::None) {
                            return None;
                        }
                    }
                }
            }
        }
        if !local && !assigned && stop.is_empty() {
            return self.field_constant(name, depth);
        }
        if let (Some(function), [param]) = (function, stop.as_slice())
            && !local
            && assigned
            && param.kind() == "parameter"
            && param.parent() == field(function, "parameters")
            && let Some(body) = field(function, "body").filter(|b| b.kind() == "block")
        {
            // A reassigned parameter starts out unknown.
            return match self.flow(body, name, Some(at), Some(None), depth)? {
                Flow::Reached(v) => Some(v),
                Flow::Passed(_) => None,
            };
        }
        if !stop.is_empty() || !local {
            // Parameters and other non-constant bindings, unless some write may store a constant.
            if !assigned
                && self
                    .possible_name(name, depth)
                    .is_some_and(|v| v.is_empty())
            {
                return Some(None);
            }
            if !assigned && local {
                return None;
            }
            if !assigned {
                return Some(None);
            }
            return None;
        }
        let function = function?;
        let body = field(function, "body")?;
        if body.kind() != "block" {
            return None;
        }
        match self.flow(body, name, Some(at), None, depth)? {
            Flow::Reached(v) => Some(v),
            Flow::Passed(_) => None,
        }
    }

    fn binding(&self, n: Node<'a>, name: &str) -> Binding {
        match n.kind() {
            "variable_declarator" if field(n, "name").is_some_and(|i| self.text(i) == name) => {
                let statement = n.parent().and_then(|d| d.parent());
                if statement.is_some_and(|s| s.kind() == "local_declaration_statement") {
                    Binding::Declared
                } else {
                    Binding::Opaque
                }
            }
            "assignment_expression" if field(n, "left").is_some_and(|l| self.is_ident(l, name)) => {
                Binding::Assigned
            }
            "parameter"
            | "foreach_statement"
            | "catch_declaration"
            | "declaration_expression"
            | "declaration_pattern"
            | "recursive_pattern"
            | "var_pattern"
            | "from_clause"
            | "let_clause"
            | "join_clause"
            | "query_continuation"
            | "tuple_element"
            | "parenthesized_variable_designation"
                if kids(n).any(|k| k.kind() == "identifier" && self.text(k) == name)
                    || field(n, "name").is_some_and(|i| self.text(i) == name)
                    || field(n, "left").is_some_and(|i| self.text(i) == name) =>
            {
                Binding::Opaque
            }
            "implicit_parameter" if self.text(n) == name => Binding::Opaque,
            "lambda_expression" if field(n, "parameters").is_some_and(|p| self.text(p) == name) => {
                Binding::Opaque
            }
            "prefix_unary_expression" | "postfix_unary_expression"
                if kids(n).any(|k| self.is_ident(k, name)) =>
            {
                Binding::Opaque
            }
            "argument"
                if n.child_count() > 1
                    && kids(n).last().is_some_and(|e| self.is_ident(e, name)) =>
            {
                Binding::Opaque
            }
            _ => Binding::None,
        }
    }

    /// Whether `n` writes `name` anywhere inside it.
    fn writes(&self, n: Node<'a>, name: &str) -> bool {
        let mut stack = vec![n];
        while let Some(x) = stack.pop() {
            if !matches!(self.binding(x, name), Binding::None) {
                return true;
            }
            stack.extend(kids(x));
        }
        false
    }

    /// Runs the statements of `block` from `state` until `at`, or all of them.
    fn flow(
        &self,
        block: Node<'a>,
        name: &str,
        at: Option<Node<'a>>,
        mut state: Option<Option<Const>>,
        depth: usize,
    ) -> Option<Flow> {
        let statements: Vec<Node> = if block.kind() == "block" {
            kids(block).collect()
        } else {
            vec![block]
        };
        for s in statements {
            if let Some(at) = at
                && within(at, s)
            {
                return match s.kind() {
                    "block" => self.flow(s, name, Some(at), state, depth),
                    "if_statement" => {
                        let condition = field(s, "condition")?;
                        if self.writes(condition, name) {
                            return None;
                        }
                        if within(at, condition) {
                            return Some(Flow::Reached(state?));
                        }
                        for branch in ["consequence", "alternative"] {
                            if let Some(b) = field(s, branch)
                                && within(at, b)
                            {
                                let b = if b.kind() == "else_clause" {
                                    kids(b).next()?
                                } else {
                                    b
                                };
                                return self.flow(b, name, Some(at), state, depth);
                            }
                        }
                        None
                    }
                    "foreach_statement" => {
                        if self.writes(s, name) {
                            return None;
                        }
                        Some(Flow::Reached(state?))
                    }
                    // Opengrep doesn't carry constants from before a `for`, `while` or `do` loop
                    // into it.
                    "while_statement" | "for_statement" | "do_statement" => {
                        let body = field(s, "body")?;
                        let declared_inside = {
                            let mut stack = vec![body];
                            let mut found = false;
                            while let Some(x) = stack.pop() {
                                found |= matches!(self.binding(x, name), Binding::Declared);
                                stack.extend(kids(x));
                            }
                            found
                        };
                        if declared_inside && within(at, body) {
                            return self.flow(body, name, Some(at), None, depth);
                        }
                        if self.writes(s, name) {
                            return None;
                        }
                        state?;
                        Some(Flow::Reached(None))
                    }
                    "try_statement" | "using_statement" | "lock_statement"
                    | "checked_statement" | "unsafe_statement" | "fixed_statement"
                    | "labeled_statement" => {
                        if self.writes(s, name) {
                            return None;
                        }
                        Some(Flow::Reached(state?))
                    }
                    _ => {
                        if self.writes(s, name) {
                            return None;
                        }
                        Some(Flow::Reached(state?))
                    }
                };
            }
            if at.is_some_and(|at| s.start_byte() > at.start_byte()) {
                break;
            }
            state = self.transfer(s, name, state, depth)?;
        }
        Some(Flow::Passed(state))
    }

    /// The value of `name` after statement `s`; `None` when unsure.
    fn transfer(
        &self,
        s: Node<'a>,
        name: &str,
        state: Option<Option<Const>>,
        depth: usize,
    ) -> Option<Option<Option<Const>>> {
        if !self.writes(s, name) {
            return Some(state);
        }
        match s.kind() {
            "local_declaration_statement" => {
                let declaration = kids(s).find(|k| k.kind() == "variable_declaration")?;
                let mut out = state;
                for d in kids(declaration).filter(|k| k.kind() == "variable_declarator") {
                    if field(d, "name").is_some_and(|i| self.text(i) == name) {
                        out = Some(match initializer(d) {
                            Some(init) => {
                                if self.writes(init, name) {
                                    return None;
                                }
                                self.constant_at(init, depth + 1)?
                            }
                            None => None,
                        });
                    } else if self.writes(d, name) {
                        return None;
                    }
                }
                Some(out)
            }
            "expression_statement" => {
                let e = kids(s).next()?;
                if e.kind() != "assignment_expression"
                    || !field(e, "left").is_some_and(|l| self.is_ident(l, name))
                {
                    return None;
                }
                let op = self.text(field(e, "operator")?);
                if op != "=" {
                    let right = field(e, "right")?;
                    if self.writes(right, name) {
                        return None;
                    }
                    // A compound assignment keeps an unknown value unknown; `+=` appends strings.
                    return match (op, state) {
                        (_, Some(None)) => Some(Some(None)),
                        ("+=", Some(Some(Const::Str(a)))) => {
                            match self.constant_at(right, depth + 1)? {
                                Some(Const::Str(b)) => Some(Some(Some(Const::Str(a + &b)))),
                                Some(Const::AnyStr) => Some(Some(Some(Const::AnyStr))),
                                _ => None,
                            }
                        }
                        ("+=", Some(Some(Const::AnyStr))) => {
                            match self.constant_at(right, depth + 1)? {
                                Some(c) if c.is_str() => Some(Some(Some(Const::AnyStr))),
                                _ => None,
                            }
                        }
                        _ => None,
                    };
                }
                let right = field(e, "right")?;
                if self.writes(right, name) {
                    return None;
                }
                Some(Some(self.constant_at(right, depth + 1)?))
            }
            "block" => match self.flow(s, name, None, state, depth)? {
                Flow::Passed(v) => Some(v),
                Flow::Reached(_) => None,
            },
            "if_statement" => {
                if self.writes(field(s, "condition")?, name) {
                    return None;
                }
                let branch = |b: Option<Node<'a>>| -> Option<Option<Option<Const>>> {
                    let Some(b) = b else {
                        return Some(state.clone());
                    };
                    let b = if b.kind() == "else_clause" {
                        kids(b).next()?
                    } else {
                        b
                    };
                    if self.jumps(b) && self.writes(b, name) {
                        return None;
                    }
                    let b = if b.kind() == "block" {
                        b
                    } else {
                        return self.transfer(b, name, state.clone(), depth);
                    };
                    match self.flow(b, name, None, state.clone(), depth)? {
                        Flow::Passed(v) => Some(v),
                        Flow::Reached(_) => None,
                    }
                };
                let a = branch(field(s, "consequence"))?;
                let b = branch(field(s, "alternative"))?;
                Some(match (a, b) {
                    (Some(a), Some(b)) => Some(join_const(a, b)),
                    _ => None,
                })
            }
            _ => None,
        }
    }

    fn jumps(&self, n: Node) -> bool {
        let mut stack = vec![n];
        while let Some(x) = stack.pop() {
            if matches!(
                x.kind(),
                "return_statement"
                    | "throw_statement"
                    | "break_statement"
                    | "continue_statement"
                    | "goto_statement"
                    | "yield_statement"
            ) {
                return true;
            }
            stack.extend(kids(x));
        }
        false
    }

    /// A constant or readonly field of the file.
    fn field_constant(&self, name: &str, depth: usize) -> Option<Option<Const>> {
        let mut found = None;
        let mut assigned = false;
        for n in self.nodes.iter().copied() {
            match n.kind() {
                "variable_declarator" if field(n, "name").is_some_and(|i| self.text(i) == name) => {
                    let declaration = n.parent()?.parent()?;
                    match declaration.kind() {
                        "field_declaration" => {}
                        // A local of another member doesn't reach this one.
                        "local_declaration_statement"
                        | "using_statement"
                        | "for_statement"
                        | "fixed_statement" => continue,
                        _ => return None,
                    }
                    let fixed = kids(declaration).any(|m| {
                        m.kind() == "modifier" && matches!(self.text(m), "const" | "readonly")
                    });
                    let value = match initializer(n) {
                        Some(init) if fixed => self.constant_at(init, depth + 1)?,
                        _ => None,
                    };
                    if found.is_some() {
                        return None;
                    }
                    found = Some(value);
                }
                "property_declaration" | "enum_member_declaration" | "event_declaration"
                    if field(n, "name").is_some_and(|i| self.text(i) == name) =>
                {
                    return None;
                }
                "assignment_expression"
                    if field(n, "left").is_some_and(|l| {
                        let l = strip(l);
                        self.is_ident(l, name) || self.member(l).is_some_and(|(_, m)| m == name)
                    }) =>
                {
                    assigned = true
                }
                _ => {}
            }
        }
        match found {
            Some(Some(_)) if assigned => None,
            found => Some(found.flatten()),
        }
    }
}

enum Binding {
    None,
    /// A local declaration statement.
    Declared,
    /// `name = value`.
    Assigned,
    /// A parameter, pattern, loop variable or any other write.
    Opaque,
}

enum Flow {
    /// The value where the read happens.
    Reached(Option<Const>),
    /// The value after the statements, when the read wasn't among them.
    Passed(Option<Option<Const>>),
}

fn is_function(n: Node) -> bool {
    matches!(
        n.kind(),
        "method_declaration"
            | "constructor_declaration"
            | "local_function_statement"
            | "lambda_expression"
            | "anonymous_method_expression"
            | "accessor_declaration"
            | "operator_declaration"
            | "conversion_operator_declaration"
            | "destructor_declaration"
            | "property_declaration"
            | "indexer_declaration"
    )
}

fn function_of(n: Node) -> Option<Node> {
    ancestors(n).find(|p| {
        matches!(
            p.kind(),
            "method_declaration"
                | "constructor_declaration"
                | "local_function_statement"
                | "lambda_expression"
                | "anonymous_method_expression"
                | "accessor_declaration"
                | "operator_declaration"
                | "conversion_operator_declaration"
                | "destructor_declaration"
                | "property_declaration"
                | "indexer_declaration"
        )
    })
}
