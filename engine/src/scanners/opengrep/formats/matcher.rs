//! Matches `rules.yaml` patterns: a small tree per format, patterns lowered to the same tree, and
//! the rule operators over the matched ranges.
use super::taint::{Marks, Mask};
use fancy_regex::Regex;
use granit_parser::{Event, Parser, ScalarStyle, Span};
use std::{
    cell::Cell,
    collections::{BTreeSet, HashMap, HashSet},
    sync::{Arc, LazyLock, OnceLock},
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Kind {
    /// `$X`
    Meta,
    /// `...`
    Dots,
    /// `<... x ...>`
    Deep,
    /// A string literal whose contents fit an expression.
    Like(Like),
    /// A string literal, by its contents.
    Lit,
    /// Unordered fields: a YAML mapping or a Terraform body.
    Map,
    Pair,
    /// Ordered items.
    List,
    Str,
    Num(f64),
    Bool(bool),
    Null,
    /// A Terraform block: its labels, then its body.
    Block,
    /// A pipeline's stages.
    Pipe,
    /// A Java or Kotlin name, by the variable it refers to. Its kids are the full names it can
    /// stand for.
    Name(usize),
    /// An expression with a constant value: that value, then the expression.
    Value,
    /// A value no pattern spells out.
    Other,
}

/// Only patterns have these, so they live as long as the process.
#[derive(Clone, Copy)]
pub(super) struct Like(&'static Regex);

impl PartialEq for Like {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_str() == other.0.as_str()
    }
}

impl std::fmt::Debug for Like {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        self.0.as_str().fmt(f)
    }
}

/// The kind of a pattern such as `"=~/a+/"`.
pub(super) fn like(re: &str) -> Kind {
    let re = Regex::new(re).expect("embedded expressions compile");
    Kind::Like(Like(Box::leak(Box::new(re))))
}

/// Text that nodes share.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct Text(Arc<str>);

impl std::ops::Deref for Text {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl<T: Into<Arc<str>>> From<T> for Text {
    fn from(text: T) -> Self {
        Text(text.into())
    }
}

impl PartialEq<str> for Text {
    fn eq(&self, other: &str) -> bool {
        *self.0 == *other
    }
}

impl PartialEq<&str> for Text {
    fn eq(&self, other: &&str) -> bool {
        *self.0 == **other
    }
}

#[derive(Clone, Debug)]
pub(super) struct Node {
    pub(super) kind: Kind,
    pub(super) text: Text,
    pub(super) kids: Vec<Node>,
    pub(super) start: usize,
    pub(super) end: usize,
}

impl Node {
    pub(super) fn new(kind: Kind, text: impl Into<Text>, start: usize, end: usize) -> Self {
        Node {
            kind,
            text: text.into(),
            kids: Vec::new(),
            start,
            end,
        }
    }
    fn same(&self, other: &Node) -> bool {
        match (self.kind, other.kind) {
            (Kind::Value, _) => return self.kids[1].same(other),
            (_, Kind::Value) => return self.same(&other.kids[1]),
            (Kind::Name(a), Kind::Name(b)) => {
                let known = a != usize::MAX && b != usize::MAX;
                return self.text == other.text && (a == b || !known);
            }
            _ => {}
        }
        // A variable is the same one whatever string it holds.
        let held = |n: &Node| n.kind == Kind::Str && n.kids.iter().all(|k| k.kind == Kind::Lit);
        if self.kind != other.kind || self.text != other.text {
            return false;
        }
        // A field's name can come with its type.
        let bare = |n: &Node| n.kids.iter().all(|k| k.text == TYPE);
        if self.kind == Kind::Str && bare(self) && bare(other) {
            return true;
        }
        held(self) && held(other)
            || self.kids.len() == other.kids.len()
                && self.kids.iter().zip(&other.kids).all(|(a, b)| a.same(b))
    }
    fn get(&self, key: &str) -> Option<&Node> {
        self.kids
            .iter()
            .find(|p| p.kind == Kind::Pair && p.kids[0].text == key)
            .map(|p| &p.kids[1])
    }
}

/// Starts the text between the values of a Kotlin string template.
pub(super) const SEGMENT: char = '\u{1}';

/// The type that a name was declared with, which belongs to no expression.
pub(super) const TYPE: &str = "\0type";

/// What an import calls a Python name, spelled out like a pattern.
pub(super) const IMPORT: &str = "\0import";
/// A Python function, whose pattern leaves out decorators and `async`.
pub(super) const DEF: &str = "\0def";

type Env<'t> = Vec<(String, &'t Node)>;

fn bind<'t>(env: &mut Env<'t>, name: &str, node: &'t Node) -> bool {
    if let Some((_, old)) = env.iter().find(|(n, _)| n == name) {
        return old.same(node);
    }
    env.push((name.into(), node));
    true
}

/// Work left for a file. Repeated keys could otherwise multiply the ways to match.
pub(super) struct Budget {
    left: Cell<u64>,
    lang: Language,
    /// The words of the file, where a pattern needs its own to be among them.
    seen: Option<HashSet<u64>>,
}

impl Budget {
    fn new(lang: Language, src: &str) -> Self {
        // These try far more patterns on each node.
        let left = if lang.is_code() {
            250_000_000
        } else {
            50_000_000
        };
        Budget {
            left: Cell::new(left),
            lang,
            seen: matches!(lang, Language::Python | Language::Ruby)
                .then(|| words(src.trim_start_matches('\u{feff}')).collect()),
        }
    }
    fn spend(&self) -> bool {
        self.left.set(self.left.get().saturating_sub(1));
        self.left.get() > 0
    }
    pub(super) fn exhausted(&self) -> bool {
        self.left.get() == 0
    }
}

/// Calls `then` once per way `p` matches `n`.
fn matches<'t>(
    left: &Budget,
    p: &Node,
    n: &'t Node,
    env: &mut Env<'t>,
    then: &mut dyn FnMut(&mut Env<'t>),
) {
    if !left.spend() {
        return;
    }
    let mark = env.len();
    match (p.kind, n.kind) {
        (Kind::Deep, _) => deep(left, &p.kids[0], n, env, then),
        (Kind::Num(_), Kind::Value) if left.lang == Language::Php => {
            matches(left, p, &n.kids[0], env, then)
        }
        (Kind::Lit | Kind::Like(_) | Kind::Bool(_), Kind::Value) => {
            matches(left, p, &n.kids[0], env, then)
        }
        (Kind::Like(re), Kind::Lit) => {
            if !n.text.starts_with('\0') && re.0.is_match(&n.text).unwrap_or(false) {
                then(env)
            }
        }
        (Kind::Other, _) if p.text == "typed" => {
            let name = match n.kind {
                Kind::Other if n.text == "dot" => n.kids.last(),
                _ => Some(n),
            };
            let known = name.and_then(|n| n.kids.iter().find(|k| k.text == TYPE));
            if let Some(ty) = known {
                matches(left, &p.kids[1], &ty.kids[0], env, &mut |env| {
                    matches(left, &p.kids[0], n, env, then)
                })
            }
        }
        // A field's name with its type.
        (Kind::Str, Kind::Str)
            if p.text == n.text && matches!(&n.kids[..], [only] if only.text == TYPE) =>
        {
            then(env)
        }
        // A name stands for its value as well.
        (Kind::Meta, Kind::Value) => {
            if bind(env, &p.text, n) {
                then(env)
            }
            if n.kids[1].text == "cast"
                && let Some(value) = n.kids[1].kids.first()
            {
                env.truncate(mark);
                matches(left, p, value, env, then)
            }
        }
        (_, Kind::Value) => matches(left, p, &n.kids[1], env, then),
        (Kind::Lit | Kind::Bool(_) | Kind::Str | Kind::Other, Kind::Other)
            if n.text == "cast" && !n.kids.is_empty() && p.text != "cast" =>
        {
            matches(left, p, &n.kids[0], env, then)
        }
        (Kind::Other, Kind::Other) if p.text == "cast" && n.text == "cast" => {
            let count = p.kids.len().min(n.kids.len());
            sequence(left, &p.kids, &n.kids[..count], env, then)
        }
        (Kind::Str, Kind::Name(_))
            if p.text == n.text
                || n.kids
                    .iter()
                    .any(|k| k.kind == Kind::Lit && k.text == p.text) =>
        {
            then(env)
        }
        (Kind::Str | Kind::Other, Kind::Name(_)) if n.kids.iter().any(|k| k.text == IMPORT) => {
            for full in n.kids.iter().filter(|k| k.text == IMPORT) {
                matches(left, p, &full.kids[0], env, then)
            }
            if (p.kind == Kind::Str && p.text == n.text)
                || dotted(p).is_some_and(|p| n.kids.iter().any(|k| k.text == p[..]))
            {
                then(env)
            }
        }
        (Kind::Other, Kind::Other) if p.text == DEF && n.text == DEF => {
            let ([noted, waits, rest @ ..], [notes, waited, parts @ ..]) =
                (&p.kids[..], &n.kids[..])
            else {
                return;
            };
            if waits.kind == Kind::Bool(true) && waited.kind != waits.kind {
                return;
            }
            let Some(noted) = noted.kids.first() else {
                return sequence(left, rest, parts, env, then);
            };
            for note in &notes.kids {
                let mut rest = |env: &mut Env<'t>| sequence(left, rest, parts, env, then);
                // `@a.b(...)` is `@a.b` as well.
                match &noted.kids[..] {
                    [name, args] if note.text == "dot" && args.text == "args" => {
                        matches(left, name, note, env, &mut rest)
                    }
                    _ => matches(left, noted, note, env, &mut rest),
                }
            }
        }
        // `a and b and c` is `a` and the rest as well as the rest and `c`.
        (Kind::Other, Kind::Other)
            if p.text == n.text
                && matches!(&p.text[..], "and" | "or")
                && n.kids.len() == 2
                && matches!(&p.kids[..], [_, rest] if rest.kind == Kind::Meta) =>
        {
            sequence(left, &p.kids, &n.kids, env, then);
            let mut first = &n.kids[0];
            while let Some(next) = split(first, &n.text) {
                first = next
            }
            if !std::ptr::eq(first, &n.kids[0]) {
                matches(left, &p.kids[0], first, env, &mut |env| {
                    if bind(env, &p.kids[1].text, &n.kids[1]) {
                        then(env)
                    }
                })
            }
        }
        (Kind::Other, Kind::Name(_)) if p.text == "dot" && !n.kids.is_empty() => {
            if let Some(full) = dotted(p)
                && n.kids.iter().any(|k| k.text == full[..])
            {
                then(env)
            }
        }
        (Kind::Other, _) if p.text == "expr" && p.kids[0].kind == Kind::Meta => {
            if bind(env, &p.kids[0].text, n) {
                then(env)
            }
        }
        (Kind::Other, Kind::Other) if p.text == "expr" => statement(left, &p.kids[0], n, env, then),
        (Kind::Other, Kind::Other) if p.text == "param" && n.text == "param" => {
            matches(left, &p.kids[0], &n.kids[0], env, &mut |env| {
                matches(left, &p.kids[1], &n.kids[1], env, &mut |env| {
                    let Some(want) = p.kids.get(2) else {
                        return then(env);
                    };
                    for note in &n.kids[2..] {
                        matches(left, want, note, env, then)
                    }
                })
            })
        }
        (Kind::Other, Kind::Other) if p.text == "variable" && n.text == "variable" => {
            let (set, want) = (n.kids.last().unwrap(), p.kids.last().unwrap());
            if set.kids.len() == 2 && modifiers(&p.kids[0], &n.kids[0]) {
                let typed = |env: &mut Env<'t>, then: &mut dyn FnMut(&mut Env<'t>)| {
                    if p.kids[1].kind == Kind::Null {
                        then(env)
                    } else {
                        matches(left, &p.kids[1], &n.kids[1], env, then)
                    }
                };
                typed(env, &mut |env| {
                    matches(left, &want.kids[0], &set.kids[0], env, &mut |env| {
                        if want.kids[1].kind == Kind::Dots {
                            then(env)
                        } else {
                            matches(left, &want.kids[1], &set.kids[1], env, then)
                        }
                    })
                })
            }
        }
        (Kind::Other, Kind::Other) if p.text == "function" && n.text == "function" => {
            if modifiers(&p.kids[0], &n.kids[0])
                && match p.kids[1].kind {
                    Kind::Null => true,
                    Kind::Meta => n.kids[1].kind != Kind::Null,
                    _ => p.kids[1].text == n.kids[1].text,
                }
                && (p.kids[2].kind == Kind::Meta || p.kids[2].text == n.kids[2].text)
            {
                let (want, body) = (&p.kids[4], &n.kids[4]);
                matches(left, &p.kids[3], &n.kids[3], env, &mut |env| match (
                    &want.kids[..],
                    &body.kids[..],
                ) {
                    _ if want.text != body.text => {}
                    ([], []) => then(env),
                    ([want], _) if skips(want) => then(env),
                    ([want], [body]) if body.text == "expr" => {
                        matches(left, &want.kids[0], &body.kids[0], env, then)
                    }
                    _ => {}
                })
            }
        }
        (Kind::Other, Kind::Other) if p.text == "lambda" && n.text == "lambda" => {
            let (want, body) = (&p.kids[1].kids, &n.kids[1].kids);
            matches(left, &p.kids[0], &n.kids[0], env, &mut |env| {
                if want[..]
                    .iter()
                    .all(|w| w.text == "expr" && w.kids[0].kind == Kind::Dots)
                {
                    return then(env);
                }
                let ([want], [body]) = (&want[..], &body[..]) else {
                    return;
                };
                if want.kids[0].kind != Kind::Meta {
                    matches(left, want, body, env, then)
                } else if body.text == "expr"
                    && body.start == body.kids[0].start
                    && bind(env, &want.kids[0].text, &body.kids[0])
                {
                    then(env)
                }
            })
        }
        (Kind::Other, Kind::Other | Kind::Lit)
            if left.lang == Language::JavaScript
                && p.text == "js.template"
                && (n.text == "template_string" || n.kind == Kind::Lit) =>
        {
            then(env)
        }
        (Kind::Lit, Kind::Lit) if p.text == "..." && n.text != "\0mixed" || p.text == n.text => {
            then(env)
        }
        (Kind::Lit, Kind::Lit) if p.text.starts_with('$') => {
            if n.kids.first().is_some_and(|k| bind(env, &p.text, k)) {
                then(env)
            }
        }
        // A variable stands for the string it holds.
        (Kind::Lit, Kind::Str) => {
            if let Some(text) = n.kids.first().filter(|k| k.kind == Kind::Lit) {
                matches(left, p, text, env, then)
            }
        }
        // A call as a statement matches inside a larger simple statement.
        (Kind::Other, Kind::Other) if p.text == "expression_statement" => {
            if matches!(
                &n.text[..],
                "expression_statement" | "return_statement" | "throw_statement" | "var"
            ) {
                nested(left, &p.kids[0], n, env, then)
            }
        }
        (Kind::Other, Kind::Other)
            if p.text == "assignment_expression" && n.text == "init_declarator" =>
        {
            sequence(left, &p.kids, &n.kids, env, then)
        }
        // A pattern without `else` matches an `if` that has one.
        (Kind::Other, Kind::Other)
            if (p.text == "if" || p.text.starts_with("if_"))
                && n.text == p.text
                && p.kids.len() < n.kids.len() =>
        {
            sequence(left, &p.kids, &n.kids[..p.kids.len()], env, then)
        }
        (Kind::Str, Kind::Other)
            if left.lang == Language::Ruby && n.text.strip_prefix("rb.key:") == Some(&p.text) =>
        {
            then(env)
        }
        (Kind::Str, Kind::Other)
            if left.lang == Language::Ruby && n.text == "rb.symbol" && p.text == n.kids[0].text =>
        {
            then(env)
        }
        (Kind::Str | Kind::Other, Kind::Other)
            if left.lang == Language::Ruby
                && n.text == "rb.call"
                && n.kids[1].kids.is_empty()
                && (p.kind == Kind::Str || p.text == "rb.dot") =>
        {
            matches(left, p, &n.kids[0], env, then)
        }
        (Kind::Other, Kind::Str | Kind::Other)
            if left.lang == Language::Ruby
                && p.text == "rb.call"
                && n.text != "rb.call"
                && (n.kind == Kind::Str || n.text == "rb.dot")
                && p.kids[1].kids.iter().all(|k| k.kind == Kind::Dots) =>
        {
            matches(left, &p.kids[0], n, env, then)
        }
        (Kind::Other, Kind::Other) if !p.kids.is_empty() && p.text == n.text => {
            sequence(left, &p.kids, &n.kids, env, then)
        }
        (Kind::Meta, Kind::Other)
            if left.lang == Language::JavaScript
                && matches!(&*n.text, "named_imports" | "js.prefix") => {}
        (Kind::Meta, _) => {
            // The text between a template's values isn't a value.
            if n.text != "named"
                && (n.kind != Kind::Other || n.text != "keyword")
                && !n.text.starts_with(SEGMENT)
                && bind(env, &p.text, n)
            {
                then(env);
            }
            // A cast also counts as the value in it.
            if n.kind == Kind::Other
                && n.text == "cast"
                && let Some(value) = n.kids.first()
            {
                env.truncate(mark);
                matches(left, p, value, env, then)
            }
        }
        (Kind::Map, Kind::Map) => {
            let want: Vec<_> = p.kids.iter().filter(|k| k.kind != Kind::Dots).collect();
            if want.len() == n.kids.len()
                || (want.len() < p.kids.len() && want.len() <= n.kids.len())
            {
                fields(left, &want, n, &mut Vec::new(), env, then);
            }
        }
        (Kind::Str, Kind::Str) if !p.kids.is_empty() && p.text == n.text => {
            sequence(left, &p.kids, &n.kids, env, then)
        }
        (Kind::List, Kind::List)
            if p.text == "block" && n.text == "block" && p.kids.iter().any(skips) =>
        {
            body(left, &p.kids, &n.kids, env, then)
        }
        // `{...}` is a set or a dictionary.
        (Kind::List, Kind::List)
            if p.text == "set"
                && n.text == "dict"
                && matches!(&p.kids[..], [only] if only.kind == Kind::Dots) =>
        {
            then(env)
        }
        // Keywords come in any order.
        (Kind::List, Kind::List)
            if p.text == "args"
                && n.text == "args"
                && p.kids.iter().any(|k| k.text == "keyword") =>
        {
            let want = p.kids.iter().partition(|k| k.text != "keyword");
            let (order, named): (Vec<_>, Vec<_>) = want;
            keywords(
                left,
                &order,
                &named,
                &n.kids.iter().collect::<Vec<_>>(),
                env,
                then,
            )
        }
        (Kind::Other, Kind::Other)
            if p.text == "parameter"
                && matches!(
                    &n.text[..],
                    "default_parameter" | "typed_parameter" | "typed_default_parameter"
                ) =>
        {
            matches(left, &p.kids[0], &n.kids[0], env, then)
        }
        (Kind::Other, Kind::Other)
            if p.text == "default_parameter" && n.text == "typed_default_parameter" =>
        {
            matches(left, &p.kids[0], &n.kids[0], env, &mut |env| {
                matches(left, &p.kids[1], &n.kids[2], env, then)
            })
        }
        (Kind::List | Kind::Block, _) if p.kind == n.kind && p.text == n.text => {
            sequence(left, &p.kids, &n.kids, env, then)
        }
        (Kind::Pair, Kind::Pair) => matches(left, &p.kids[0], &n.kids[0], env, &mut |env| {
            matches(left, &p.kids[1], &n.kids[1], env, then)
        }),
        (Kind::Num(a), Kind::Num(b)) if a == b => then(env),
        _ if p.kind == n.kind && p.text == n.text && p.kids.is_empty() && n.kids.is_empty() => {
            then(env)
        }
        _ => {}
    }
    env.truncate(mark);
}

/// The left side of the same operator.
fn split<'t>(n: &'t Node, op: &str) -> Option<&'t Node> {
    match n.kind {
        Kind::Value => split(&n.kids[1], op),
        Kind::Other if n.text == *op => n.kids.first(),
        _ => None,
    }
}

fn modifiers(p: &Node, n: &Node) -> bool {
    let has = |m: &Node| n.kids.iter().any(|k| k.text == m.text);
    p.kids.iter().all(has)
}

/// The name a pattern such as `a.b.C` spells out.
fn dotted(p: &Node) -> Option<String> {
    match p.kind {
        Kind::Str => Some(p.text.to_string()),
        Kind::Other if p.text == "dot" => {
            Some(format!("{}.{}", dotted(&p.kids[0])?, &*p.kids[1].text))
        }
        _ => None,
    }
}

/// An expression as a statement matches inside a Java or Kotlin statement. Opengrep searches all
/// of a declaration or `return`, but leaves some operands out of others.
fn statement<'t>(
    left: &Budget,
    p: &Node,
    n: &'t Node,
    env: &mut Env<'t>,
    then: &mut dyn FnMut(&mut Env<'t>),
) {
    let all = match &n.text[..] {
        "expr" => false,
        "return" | "variable" => true,
        _ => return,
    };
    for k in &n.kids {
        operands(left, p, k, all, env, then)
    }
}

fn operands<'t>(
    left: &Budget,
    p: &Node,
    n: &'t Node,
    all: bool,
    env: &mut Env<'t>,
    then: &mut dyn FnMut(&mut Env<'t>),
) {
    match n.kind {
        Kind::Value => return operands(left, p, &n.kids[1], all, env, then),
        Kind::Name(_) => return matches(left, p, n, env, then),
        // Statements are matched on their own.
        Kind::List if n.text == "block" => return,
        _ => {}
    }
    matches(left, p, n, env, then);
    let mut kids = &n.kids[..];
    if !all && n.kind == Kind::Other {
        match &n.text[..] {
            "ternary_expression"
            | "new"
            | "array_access"
            | "array_creation_expression"
            | "indexing_expression"
            | "lambda"
            | "switch_value"
            | "method_reference"
            | "callable_reference"
            | "object_literal"
            | "try_expression"
            | "when_entry"
            | "safe" => return,
            "assign" | "update" => kids = &kids[1..],
            _ => {}
        }
    }
    for k in kids {
        if all && k.kind == Kind::Other && k.text == "expr" {
            // A lambda's body without braces.
            operands(left, p, &k.kids[0], all, env, then)
        } else {
            operands(left, p, k, all, env, then)
        }
    }
}

/// The statements inside a statement, which `...` can also skip into.
fn flatten<'t>(left: &Budget, n: &'t Node, end: usize, out: &mut Vec<(&'t Node, usize)>) {
    if !left.spend() {
        return;
    }
    match n.kind {
        Kind::Value => return flatten(left, &n.kids[1], end, out),
        _ if closed(n) => return,
        _ => {}
    }
    for k in &n.kids {
        if n.kind == Kind::List && n.text == "block" {
            out.push((k, end))
        }
        flatten(left, k, end, out)
    }
}

/// Whether a pattern's statement is `...` or `$...X`.
fn skips(n: &Node) -> bool {
    n.kind == Kind::Dots || n.text == "expr" && n.kids[0].kind == Kind::Dots
}

/// Matches all the statements between two braces.
fn body<'t>(
    left: &Budget,
    p: &[Node],
    n: &'t [Node],
    env: &mut Env<'t>,
    then: &mut dyn FnMut(&mut Env<'t>),
) {
    let Some((first, rest)) = p.split_first() else {
        if n.is_empty() {
            then(env)
        }
        return;
    };
    if !skips(first) {
        if let Some((head, tail)) = n.split_first() {
            matches(left, first, head, env, &mut |env| {
                body(left, rest, tail, env, then)
            })
        }
        return;
    }
    let name = first.kids.first().map_or("", |d| &d.text);
    if rest.is_empty() {
        let mark = env.len();
        if let (false, [first, ..]) = (name.is_empty(), n) {
            env.push((name.into(), first));
            env.push((format!("{name} end"), n.last().unwrap()));
        }
        then(env);
        env.truncate(mark);
        return;
    }
    for i in 0..=n.len() {
        body(left, rest, &n[i..], env, then)
    }
    // `...` can also end inside a statement, and the rest then ends that block.
    for k in n {
        blocks(left, k, &mut |inner| body(left, p, inner, env, then))
    }
}

/// The blocks right inside a statement.
fn blocks<'t>(left: &Budget, n: &'t Node, f: &mut dyn FnMut(&'t [Node])) {
    if !left.spend() || closed(n) {
        return;
    }
    if n.kind == Kind::List && n.text == "block" {
        return f(&n.kids);
    }
    for k in &n.kids {
        blocks(left, k, f)
    }
}

/// Whether Opengrep doesn't look for statements in here.
fn closed(n: &Node) -> bool {
    match n.kind {
        Kind::Name(_) => true,
        Kind::Other => matches!(
            &n.text[..],
            "anonymous"
                | "object_literal"
                | "switch_value"
                | "if_expression"
                | "when_expression"
                | "try_expression"
        ),
        _ => false,
    }
}

/// Matches statements in order. `then` gets the end of the last outer statement as well.
fn run<'t>(
    left: &Budget,
    p: &[Node],
    n: &[(&'t Node, usize)],
    end: usize,
    env: &mut Env<'t>,
    then: &mut dyn FnMut(&mut Env<'t>, usize),
) {
    let Some((first, rest)) = p.split_first() else {
        return then(env, end);
    };
    if skips(first) {
        if rest.is_empty() {
            return then(env, n.last().map_or(end, |n| n.1.max(end)));
        }
        let mut inside = Vec::new();
        for (k, end) in n {
            inside.push((*k, *end));
            flatten(left, k, *end, &mut inside)
        }
        for i in 0..inside.len() {
            run(left, rest, &inside[i..], end, env, then)
        }
    } else if let Some(((head, end), tail)) = n.split_first() {
        matches(left, first, head, env, &mut |env| {
            run(left, rest, tail, *end, env, then)
        })
    }
}

/// Like `deep`, without the operands Opengrep leaves out for a statement.
fn nested<'t>(
    left: &Budget,
    p: &Node,
    n: &'t Node,
    env: &mut Env<'t>,
    then: &mut dyn FnMut(&mut Env<'t>),
) {
    if matches!(
        &n.text[..],
        "subscript_expression" | "lambda_expression" | "new_expression"
    ) && n.kind == Kind::Other
    {
        return;
    }
    matches(left, p, n, env, then);
    for k in &n.kids {
        if k.kind == Kind::Other
            && k.text == "conditional_expression"
            && n.text != "init_declarator"
            && n.text != "initializer_list"
            && n.kind != Kind::List
        {
            continue;
        }
        nested(left, p, k, env, then)
    }
}

fn deep<'t>(
    left: &Budget,
    p: &Node,
    n: &'t Node,
    env: &mut Env<'t>,
    then: &mut dyn FnMut(&mut Env<'t>),
) {
    if left.lang == Language::Php
        && n.kind == Kind::Other
        && (n.text == "named"
            || p.text == "function_call_expression" && super::php::statement(n).is_some())
    {
        return;
    }
    // The names of keywords and attributes and the text of strings aren't values.
    if p.kind == Kind::Meta
        && n.kind == Kind::Str
        && n.text != IMPORT
        && left.lang == Language::Python
    {
        return;
    }
    matches(left, p, n, env, then);
    if n.text == "func_literal"
        || matches!(n.kind, Kind::Name(_))
            && matches!(left.lang, Language::Python | Language::JavaScript)
    {
        return;
    }
    for (i, k) in n.kids.iter().enumerate() {
        if left.lang == Language::JavaScript && i == 1 && n.text == "dot" {
            continue;
        }
        deep(left, p, k, env, then)
    }
}

fn fields<'t>(
    left: &Budget,
    want: &[&Node],
    n: &'t Node,
    used: &mut Vec<usize>,
    env: &mut Env<'t>,
    then: &mut dyn FnMut(&mut Env<'t>),
) {
    let Some((first, rest)) = want.split_first() else {
        return then(env);
    };
    // `...` skips into nested Terraform blocks as well.
    if first.kind == Kind::Block {
        for kid in n.kids.iter().filter(|k| k.kind == Kind::Block) {
            matches(left, first, kid, env, &mut |env| {
                fields(left, rest, n, used, env, then)
            });
            if let Some(body) = kid.kids.last() {
                fields(left, want, body, &mut Vec::new(), env, then)
            }
        }
        return;
    }
    for (i, kid) in n.kids.iter().enumerate() {
        if used.contains(&i) {
            continue;
        }
        used.push(i);
        matches(left, first, kid, env, &mut |env| {
            fields(left, rest, n, used, env, then)
        });
        used.pop();
    }
}

fn keywords<'t>(
    left: &Budget,
    order: &[&Node],
    named: &[&Node],
    n: &[&'t Node],
    env: &mut Env<'t>,
    then: &mut dyn FnMut(&mut Env<'t>),
) {
    if let Some((first, named)) = named.split_first() {
        for (i, kid) in n.iter().enumerate().filter(|(_, k)| k.text == "keyword") {
            let rest: Vec<_> = [&n[..i], &n[i + 1..]].concat();
            matches(left, first, kid, env, &mut |env| {
                keywords(left, order, named, &rest, env, then)
            })
        }
        return;
    }
    match order.split_first() {
        None if n.is_empty() => then(env),
        None => {}
        Some((first, rest)) if first.kind == Kind::Dots => {
            for i in 0..=n.len() {
                keywords(left, rest, &[], &n[i..], env, then)
            }
        }
        Some((first, rest)) => {
            if let Some((head, tail)) = n.split_first() {
                matches(left, first, head, env, &mut |env| {
                    keywords(left, rest, &[], tail, env, then)
                })
            }
        }
    }
}

fn sequence<'t>(
    left: &Budget,
    p: &[Node],
    n: &'t [Node],
    env: &mut Env<'t>,
    then: &mut dyn FnMut(&mut Env<'t>),
) {
    match p.split_first() {
        None => {
            if n.is_empty() {
                then(env)
            }
        }
        Some((dots, rest)) if dots.kind == Kind::Dots => {
            for i in 0..=n.len() {
                sequence(left, rest, &n[i..], env, then);
            }
        }
        Some((first, rest)) => {
            if let Some((head, tail)) = n.split_first() {
                matches(left, first, head, env, &mut |env| {
                    sequence(left, rest, tail, env, then)
                });
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Language {
    Bash,
    C,
    Docker,
    Go,
    Java,
    JavaScript,
    Json,
    Kotlin,
    Php,
    Python,
    Ruby,
    Rust,
    Terraform,
    Yaml,
}

impl Language {
    /// Whether it is read with both the matcher and the taint engine.
    pub(super) fn is_code(self) -> bool {
        use Language::*;
        matches!(self, Go | Java | JavaScript | Kotlin | Php | Python | Ruby)
    }
}

#[derive(Debug)]
enum Formula {
    /// With the words that it needs.
    Pattern(Lazy<Node>, Vec<u64>),
    Inside(Box<Formula>),
    Regex(Lazy<Regex>),
    Or(Vec<Formula>),
    And {
        outside: Vec<Formula>,
        of: Vec<(String, Formula)>,
        all: Vec<Formula>,
        not: Vec<Formula>,
        tests: Vec<Test>,
        focus: Option<String>,
    },
}

#[derive(Debug)]
pub(super) struct Rule {
    pub(super) id: String,
    include: Vec<String>,
    exclude: Vec<String>,
    formula: Formula,
}

struct Range<'t> {
    start: usize,
    end: usize,
    env: Env<'t>,
}

fn inside(f: &Formula) -> bool {
    match f {
        Formula::Inside(_) => true,
        Formula::Or(l) => l.iter().all(inside),
        _ => false,
    }
}

/// A pattern or an expression, compiled when it is first needed. Every job of a worker starts from
/// nothing, and most files need few of them.
#[derive(Clone)]
struct Lazy<T>(Arc<(Text, Language, OnceLock<T>)>);

impl<T> std::fmt::Debug for Lazy<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        self.0.0.fmt(f)
    }
}

impl<T> Lazy<T> {
    fn new(text: &str, lang: Language) -> Self {
        Lazy(Arc::new((text.into(), lang, OnceLock::new())))
    }
}

impl Lazy<Node> {
    fn get(&self) -> &Node {
        let (text, lang, node) = &*self.0;
        node.get_or_init(|| pattern(text, *lang).expect("embedded patterns compile"))
    }
}

impl Lazy<Regex> {
    fn get(&self) -> &Regex {
        let (text, _, re) = &*self.0;
        re.get_or_init(|| Regex::new(text).expect("embedded expressions compile"))
    }
}

/// Shares the patterns and expressions that policies repeat.
struct Compiler {
    lang: Language,
    patterns: HashMap<Text, Lazy<Node>>,
    expressions: HashMap<String, Lazy<Regex>>,
}

impl Compiler {
    fn new(lang: Language) -> Self {
        Compiler {
            lang,
            patterns: HashMap::new(),
            expressions: HashMap::new(),
        }
    }

    fn pattern(&mut self, text: &Text) -> Option<Lazy<Node>> {
        if cfg!(test) && !self.patterns.contains_key(text) {
            pattern(text, self.lang)?;
        }
        let new = || Lazy::new(text, self.lang);
        Some(
            self.patterns
                .entry(text.clone())
                .or_insert_with(new)
                .clone(),
        )
    }

    fn needs(&self, text: &str) -> Vec<u64> {
        match self.lang {
            Language::Python => needs(text),
            Language::Ruby => {
                static SKIP: LazyLock<Regex> =
                    LazyLock::new(|| Regex::new(r"\b(do|end|unless)\b").unwrap());
                needs(&SKIP.replace_all(text, " "))
            }
            _ => Vec::new(),
        }
    }

    fn expression(&mut self, text: &str) -> Option<Lazy<Regex>> {
        if cfg!(test) && !self.expressions.contains_key(text) {
            Regex::new(text).ok()?;
        }
        let new = || Lazy::new(text, self.lang);
        Some(
            self.expressions
                .entry(text.into())
                .or_insert_with(new)
                .clone(),
        )
    }
}

/// What a variable's text has to look like.
#[derive(Debug)]
struct Test {
    name: String,
    re: Lazy<Regex>,
    /// The same without its anchors for Python, which some text in the file has to match.
    loose: Option<Lazy<Regex>>,
}

/// The words of a file or a pattern, without variables, strings and numbers. Hashes that collide
/// only cost time.
fn words(text: &str) -> impl Iterator<Item = u64> {
    let mut rest = text.as_bytes();
    std::iter::from_fn(move || {
        let word = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_' || !b.is_ascii();
        let start = rest.iter().position(word)?;
        let len = rest[start..].iter().position(|b| !word(b));
        let (found, after) = rest[start..].split_at(len.unwrap_or(rest.len() - start));
        rest = after;
        let hash = |h: u64, b: &u8| (h ^ u64::from(*b)).wrapping_mul(0x100_0000_01b3);
        Some(found.iter().fold(0xcbf2_9ce4_8422_2325, hash))
    })
}

/// The words that a file needs to have for a pattern to match.
fn needs(text: &str) -> Vec<u64> {
    static SKIP: LazyLock<Regex> = LazyLock::new(|| {
        let keywords = "True|False|None|and|as|async|def|else|for|if|in|is|lambda|not|or|return";
        let skip = format!(r#"(?s)[rbf]*".*?"|\$\.*\w+|\b(?:{keywords}|\d\w*)\b"#);
        Regex::new(&skip).unwrap()
    });
    words(&SKIP.replace_all(text, " ")).collect()
}

/// Whether a formula can match at all.
fn may(left: &Budget, f: &Formula, src: &str) -> bool {
    let Some(seen) = &left.seen else {
        return true;
    };
    match f {
        Formula::Pattern(_, needs) => needs.iter().all(|w| seen.contains(w)),
        Formula::Inside(f) => may(left, f, src),
        Formula::Or(all) => all.iter().any(|f| may(left, f, src)),
        Formula::Regex(re) => re.get().is_match(src).unwrap_or(true),
        Formula::And { all, tests, .. } => {
            all.iter().all(|f| may(left, f, src))
                && (all.iter().any(names)
                    || tests
                        .iter()
                        .filter_map(|t| t.loose.as_ref())
                        .all(|re| re.get().is_match(src).unwrap_or(true)))
        }
    }
}

/// Whether every way to match a formula needs some word.
fn names(f: &Formula) -> bool {
    match f {
        Formula::Pattern(_, needs) => !needs.is_empty(),
        Formula::Inside(f) => names(f),
        Formula::Or(all) => all.iter().all(names),
        Formula::And { all, .. } => all.iter().any(names),
        Formula::Regex(_) => true,
    }
}

/// Whether any policy can match in a file.
pub(super) fn relevant(rules: &[Rule], flows: &Flows, lang: Language, src: &str) -> bool {
    let left = Budget::new(lang, src);
    let any = |part: usize| may(&left, &flows.parts[part], src);
    rules.iter().any(|r| may(&left, &r.formula, src))
        || flows
            .list
            .iter()
            .any(|f| f.sinks.iter().any(|s| any(s.0)) && f.sources.iter().any(|s| any(s.0)))
}

fn formula(n: &Node, to: &mut Compiler) -> Option<Formula> {
    let list = |n: &Node, to: &mut Compiler| {
        let all = n.kids.iter().map(|k| formula(k, to));
        all.collect::<Option<Vec<_>>>()
    };
    // A pattern, or a formula of its own.
    let either = |v: &Node, to: &mut Compiler| match v.kind {
        Kind::Map => formula(v, to),
        _ => Some(Formula::Pattern(to.pattern(&v.text)?, to.needs(&v.text))),
    };
    if let Some(v) = n.get("pattern-inside") {
        return Some(Formula::Inside(Box::new(either(v, to)?)));
    }
    if let Some(v) = n.get("pattern") {
        return Some(Formula::Pattern(to.pattern(&v.text)?, to.needs(&v.text)));
    }
    if let Some(v) = n.get("pattern-regex") {
        return Some(Formula::Regex(to.expression(&format!("(?m){}", &*v.text))?));
    }
    if let Some(v) = n.get("pattern-either") {
        return Some(Formula::Or(list(v, to)?));
    }
    let (mut all, mut not, mut tests, mut focus) = (vec![], vec![], vec![], None);
    let (mut outside, mut of) = (vec![], vec![]);
    for k in &n.get("patterns")?.kids {
        let [pair] = &k.kids[..] else { return None };
        let v = &pair.kids[1];
        match &pair.kids[0].text[..] {
            "pattern-not" => not.push(either(v, to)?),
            "pattern-not-regex" => {
                not.push(Formula::Regex(to.expression(&format!("(?m){}", &*v.text))?))
            }
            "pattern-not-inside" => outside.push(either(v, to)?),
            "metavariable-pattern" => {
                let mut rest = v.clone();
                rest.kids.retain(|p| p.kids[0].text != "metavariable");
                of.push((v.get("metavariable")?.text.to_string(), formula(&rest, to)?));
            }
            "metavariable-regex" => {
                let re = &v.get("regex")?.text;
                let loose = match to.lang {
                    Language::Python => {
                        let open = re.replace("[^", "\0").replace(['^', '$'], "");
                        Some(to.expression(&open.replace('\0', "[^"))?)
                    }
                    _ => None,
                };
                tests.push(Test {
                    name: v.get("metavariable")?.text.to_string(),
                    re: to.expression(re)?,
                    loose,
                })
            }
            "focus-metavariable" => focus = Some(v.text.to_string()),
            _ => all.push(formula(k, to)?),
        }
    }
    all.sort_by_key(inside);
    Some(Formula::And {
        all,
        not,
        outside,
        of,
        tests,
        focus,
    })
}

/// Policies that follow values from sources to sinks. They share most of their parts, so each part
/// is searched for once.
#[derive(Debug)]
pub(super) struct Flows {
    parts: Vec<Formula>,
    pub(super) list: Vec<Flow>,
}

#[derive(Debug)]
pub(super) struct Flow {
    pub(super) id: String,
    /// The policy's bits: one per label if a sink takes only some, or a single one.
    pub(super) mask: Mask,
    /// Whether a source changes the place it names.
    sources: Vec<(usize, Mask, bool)>,
    sanitizers: Vec<(usize, bool)>,
    /// What each passes on, and where to.
    passes: Vec<[usize; 2]>,
    sinks: Vec<(usize, Mask)>,
}

fn follows(r: &Node) -> bool {
    r.get("mode").is_some_and(|m| m.text == "taint")
}

pub(super) fn flows(text: &str, lang: Language) -> Option<Flows> {
    let docs = yaml(text, false).ok()?;
    let mut to = Compiler::new(lang);
    let mut parts: Vec<Formula> = Vec::new();
    // Equal text means an equal part.
    let mut known: HashMap<(&str, Option<&str>), usize> = HashMap::new();
    let mut list = Vec::new();
    let mut bits = 0;
    for r in &docs.first()?.get("rules")?.kids {
        if !follows(r) {
            continue;
        }
        let mut part = |k: &Node, focus: Option<&Node>| {
            let from = (
                text.get(k.start..k.end)?,
                focus.and_then(|f| text.get(f.start..f.end)),
            );
            if let Some(known) = known.get(&from) {
                return Some(*known);
            }
            let mut part = formula(k, &mut to)?;
            if let Some(name) = focus {
                part = Formula::And {
                    all: vec![part],
                    not: vec![],
                    outside: vec![],
                    of: vec![],
                    tests: vec![],
                    focus: Some(name.text.to_string()),
                }
            }
            parts.push(part);
            known.insert(from, parts.len() - 1);
            Some(parts.len() - 1)
        };
        let all = |name| r.get(name).map_or(&[][..], |n| &n.kids[..]);
        let (sources, sinks) = (all("pattern-sources"), all("pattern-sinks"));
        let mut labels: Vec<&str> = Vec::new();
        let label = |k: &'_ Node| k.get("label").map_or(String::new(), |l| l.text.to_string());
        let names: Vec<_> = sources.iter().map(label).collect();
        let takes = |k: &Node, label: &str| {
            let of = k.get("requires");
            of.is_none_or(|t| t.text.split(" or ").any(|t| t == label))
        };
        let some = sinks.iter().any(|s| names.iter().any(|l| !takes(s, l)));
        if some {
            for name in &names {
                if !labels.contains(&&name[..]) {
                    labels.push(name)
                }
            }
        } else {
            labels.push("")
        }
        let bit = |name: &str| {
            let at = labels.iter().position(|l| *l == name || !some);
            (1 << at.unwrap_or(0)) << bits
        };
        let mask = labels.iter().fold(0, |m, l| m | bit(l));
        let on = |k: &Node, name| k.get(name).is_some_and(|v| v.kind == Kind::Bool(true));
        list.push(Flow {
            id: r.get("id")?.text.to_string(),
            mask,
            sources: {
                let all = sources.iter().zip(&names);
                all.map(|(k, l)| Some((part(k, None)?, bit(l), on(k, "by-side-effect"))))
                    .collect::<Option<_>>()?
            },
            sanitizers: {
                let all = all("pattern-sanitizers").iter();
                all.map(|k| {
                    Some((
                        part(k, None)?,
                        lang == Language::Ruby
                            && k.get("exact").is_some_and(|v| v.kind == Kind::Bool(true)),
                    ))
                })
                .collect::<Option<_>>()?
            },
            passes: {
                let all = all("pattern-propagators").iter();
                all.map(|k| Some([part(k, k.get("from"))?, part(k, k.get("to"))?]))
                    .collect::<Option<_>>()?
            },
            sinks: {
                let taken = |k| {
                    let labels = labels.iter().filter(|l| !some || takes(k, l));
                    labels.fold(0, |m, l| m | bit(l))
                };
                let all = sinks.iter();
                all.map(|k| Some((part(k, None)?, taken(k))))
                    .collect::<Option<_>>()?
            },
        });
        bits += labels.len();
    }
    Some(Flows { parts, list })
}

/// Where each policy's sources, sanitizers and sinks are, or `None` when the search ran out of
/// budget. A policy without a source or a sink has no marks at all.
pub(super) fn marks(flows: &Flows, lang: Language, src: &str, root: &Node) -> Option<Marks> {
    let left = Budget::new(lang, src);
    let mut out = Marks::default();
    let roots = std::slice::from_ref(root);
    let mut known: Vec<Option<Vec<(usize, usize)>>> = vec![None; flows.parts.len()];
    let mut find = |part: usize| {
        let found = known[part].get_or_insert_with(|| {
            let found = eval(&left, &flows.parts[part], roots, src, lang);
            found.iter().map(|r| (r.start, r.end)).collect()
        });
        found.clone()
    };
    let mut passed = HashMap::new();
    for flow in &flows.list {
        if flow.mask.count_ones() > 1 {
            out.labels.push(flow.mask)
        }
        let any = |part: usize| may(&left, &flows.parts[part], src);
        if !flow.sinks.iter().any(|s| any(s.0)) || !flow.sources.iter().any(|s| any(s.0)) {
            continue;
        }
        let mut sinks = Vec::new();
        for (part, mask) in &flow.sinks {
            sinks.extend(find(*part).into_iter().map(|at| (at, *mask)))
        }
        if sinks.is_empty() {
            continue;
        }
        let (mut sources, mut filled) = (Vec::new(), Vec::new());
        for (part, mask, fills) in &flow.sources {
            let to = if *fills { &mut filled } else { &mut sources };
            to.extend(find(*part).into_iter().map(|(a, b)| (a, b, *mask)))
        }
        if sources.is_empty() && filled.is_empty() {
            continue;
        }
        // A sink inside another one doesn't count.
        sinks.sort_unstable_by_key(|((start, end), _)| (*start, std::cmp::Reverse(*end)));
        let mut outer = (0, 0);
        for (sink, mask) in sinks {
            if sink.1 > outer.1 || sink == outer {
                outer = sink;
                *out.sinks.entry(sink).or_default() |= mask
            } else {
                out.inner.entry(sink).or_insert((0, outer)).0 |= mask
            }
        }
        out.sources.extend(sources);
        for (start, end, mask) in filled {
            *out.filled.entry((start, end)).or_default() |= mask
        }
        let mut exact = Vec::new();
        for &(part, only) in &flow.sanitizers {
            let found = find(part).into_iter();
            if only {
                exact.extend(found);
            } else {
                out.sanitizers.extend(found.map(|(a, b)| (a, b, flow.mask)))
            }
        }
        // Like sinks, only the outermost exact sanitizer applies.
        exact.sort_unstable_by_key(|&(start, end)| (start, std::cmp::Reverse(end)));
        let mut end = 0;
        for span in exact {
            if span.1 > end {
                end = span.1;
                *out.exact.entry(span).or_default() |= flow.mask;
            }
        }
        for [from, to] in &flow.passes {
            // Both come from the same matches, in the same order.
            for (from, to) in find(*from).into_iter().zip(find(*to)) {
                let i = *passed.entry((from, to)).or_insert_with(|| {
                    out.passes.push(0);
                    let i = out.passes.len() - 1;
                    out.from.entry(from).or_default().push(i);
                    out.to.entry(to).or_default().push(i);
                    i
                });
                out.passes[i] |= flow.mask
            }
        }
    }
    for list in [&mut out.sources, &mut out.sanitizers] {
        list.sort_unstable();
        list.dedup()
    }
    (!left.exhausted()).then_some(out)
}

/// The policies of an embedded-layout config.
pub(super) fn rules(text: &str, lang: Language) -> Option<Vec<Rule>> {
    let mut to = Compiler::new(lang);
    let mut java = Compiler::new(Language::Java);
    yaml(text, false)
        .ok()?
        .first()?
        .get("rules")?
        .kids
        .iter()
        .filter(|r| !follows(r))
        .map(|r| {
            let include = r.get("paths").and_then(|p| p.get("include"));
            let exclude = r.get("paths").and_then(|p| p.get("exclude"));
            let globs = |n: &Node| n.kids.iter().map(|k| k.text.to_string()).collect();
            // A policy for both languages is written in Java.
            let shared = |n: &Node| n.kids.iter().any(|k| k.text == "java");
            let to = match r.get("languages").is_some_and(shared) {
                true => &mut java,
                false => &mut to,
            };
            Some(Rule {
                id: r.get("id")?.text.to_string(),
                include: include.map_or(Vec::new(), globs),
                exclude: exclude.map_or(Vec::new(), globs),
                formula: formula(r, to)?,
            })
        })
        .collect()
}

fn pattern(text: &str, lang: Language) -> Option<Node> {
    match lang {
        Language::Yaml | Language::Json => {
            let mut docs = yaml(&dots(text), true).ok()?;
            let mut n = docs.pop()?;
            // A pattern of one key matches that entry; several keys match their mapping.
            if lang == Language::Yaml && n.kind == Kind::Map && n.kids.len() == 1 {
                n = n.kids.pop()?;
            }
            Some(n)
        }
        Language::Terraform => {
            let mut n = super::hcl::parse(text, true, far())?.0;
            (n.kids.len() == 1).then(|| n.kids.pop())?
        }
        Language::Bash => {
            let mut n = super::shell::parse(text.trim(), true, far())?.0;
            (n.kids.len() == 1).then(|| n.kids.pop())?
        }
        Language::Docker => {
            let mut n = super::docker::parse(text.trim(), true)?.0;
            (n.kids.len() == 1).then(|| n.kids.pop())?
        }
        Language::C => super::c::pattern(text),
        Language::Go => super::go::pattern(text),
        Language::JavaScript => super::javascript::pattern(text),
        Language::Php => super::php::pattern(text),
        Language::Python => super::python::pattern(text),
        Language::Ruby => super::ruby::pattern(text),
        Language::Rust => super::rust::pattern(text),
        Language::Java | Language::Kotlin => super::jvm::pattern(text, lang),
    }
}

/// `...` as a key of its own, which YAML would read as a document end or join to the next line.
fn dots(text: &str) -> String {
    let mut out = String::new();
    let lines: Vec<_> = text.lines().collect();
    let indent = |l: &str| l.len() - l.trim_start().len();
    for (i, line) in lines.iter().enumerate() {
        let pad = &line[..indent(line)];
        // `- ...` with fields below it is an item with other fields, not skipped items.
        let item = lines.get(i + 1).is_some_and(|l| indent(l) > indent(line));
        out += &match line.trim() {
            "..." => format!("{pad}__DOTS__: 0"),
            "- ..." if item => format!("{pad}- __DOTS__: 0"),
            _ => line.to_string(),
        };
        out.push('\n');
    }
    for (a, b) in [
        ("[..., ", "[__DOTS__, "),
        (", ...]", ", __DOTS__]"),
        (", ...}", ", __DOTS__: 0}"),
    ] {
        out = out.replace(a, b)
    }
    out
}

/// Patterns are our own and short; they need no deadline.
pub(super) fn far() -> Instant {
    Instant::now() + Duration::from_secs(60)
}

fn node_pattern(n: &mut Node) {
    if n.kind == Kind::Pair && n.kids[0].text == "__DOTS__"
        || n.kind == Kind::Str && (n.text == "__DOTS__" || n.text == "...")
    {
        *n = Node::new(Kind::Dots, "", n.start, n.end);
    } else if n.kind == Kind::Str
        && n.text.starts_with('$')
        && n.text[1..]
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b == b'_' || b.is_ascii_digit())
    {
        n.kind = Kind::Meta;
    }
    n.kids.iter_mut().for_each(node_pattern);
}

/// A plain scalar's type under YAML 1.1.
fn plain(text: &str) -> Kind {
    match text {
        "" | "~" | "null" | "Null" | "NULL" => return Kind::Null,
        "y" | "Y" | "yes" | "Yes" | "YES" | "true" | "True" | "TRUE" | "on" | "On" | "ON" => {
            return Kind::Bool(true);
        }
        "n" | "N" | "no" | "No" | "NO" | "false" | "False" | "FALSE" | "off" | "Off" | "OFF" => {
            return Kind::Bool(false);
        }
        _ => {}
    }
    let t = text.trim_start_matches(['-', '+']);
    let sign = if text.starts_with('-') { -1.0 } else { 1.0 };
    if let Some(v) = t.strip_prefix("0x") {
        return i64::from_str_radix(v, 16).map_or(Kind::Str, |v| Kind::Num(sign * v as f64));
    }
    if t.starts_with(|c: char| c.is_ascii_digit() || c == '.')
        && t.bytes()
            .all(|b| b.is_ascii_digit() || b"._eE+-".contains(&b))
        && let Ok(v) = t.replace('_', "").parse::<f64>()
    {
        return Kind::Num(sign * v);
    }
    Kind::Str
}

/// The documents of a YAML stream, or the offset where it doesn't parse.
pub(super) fn yaml(text: &str, is_pattern: bool) -> Result<Vec<Node>, usize> {
    let mut at = 0;
    documents(text, is_pattern, &mut at).ok_or(at)
}

fn documents(text: &str, is_pattern: bool, at: &mut usize) -> Option<Vec<Node>> {
    let mut docs = Vec::new();
    let mut stack: Vec<(Node, usize)> = Vec::new();
    let mut anchors: HashMap<usize, Node> = HashMap::new();
    let mut budget = 2_000_000usize;
    for item in Parser::new_from_str(text) {
        let (event, span): (Event, Span) = item
            .inspect_err(|e| *at = e.marker().byte_offset().unwrap_or(*at))
            .ok()?;
        let range = span.byte_range()?;
        *at = range.start;
        let (node, anchor) = match event {
            Event::MappingStart {
                anchor_id: anchor, ..
            } => {
                stack.push((Node::new(Kind::Map, "", range.start, range.end), anchor));
                continue;
            }
            Event::SequenceStart {
                anchor_id: anchor, ..
            } => {
                stack.push((Node::new(Kind::List, "", range.start, range.end), anchor));
                continue;
            }
            Event::MappingEnd { .. } | Event::SequenceEnd { .. } => {
                let (mut n, anchor) = stack.pop()?;
                if n.kind == Kind::Map {
                    if n.kids.len() % 2 != 0 {
                        return None;
                    }
                    let mut kids = std::mem::take(&mut n.kids).into_iter();
                    while let (Some(k), Some(v)) = (kids.next(), kids.next()) {
                        let mut end = v.end.max(k.end);
                        if v.start == v.end {
                            let rest = &text[k.end..];
                            let gap = rest.len() - rest.trim_start_matches(' ').len();
                            if rest[gap..].starts_with(':') {
                                end = end.max(k.end + gap + 1)
                            }
                        }
                        let mut pair = Node::new(Kind::Pair, "", k.start, end);
                        pair.kids = vec![k, v];
                        n.kids.push(pair);
                    }
                }
                // Opengrep ends a flow collection before its closing bracket.
                n.end = n.kids.last().map_or(n.start + 1, |last| last.end);
                (n, anchor)
            }
            Event::Scalar {
                value,
                style,
                anchor_id: anchor,
                ..
            } => {
                // Opengrep ignores tags and types block scalars like plain ones.
                let block = matches!(
                    style,
                    ScalarStyle::Literal { .. } | ScalarStyle::Folded { .. }
                );
                let kind = if block || matches!(style, ScalarStyle::Plain { .. }) {
                    plain(&value)
                } else {
                    Kind::Str
                };
                let mut end = range.end;
                if block {
                    let raw = &text[range.start..range.end];
                    end = range.start + raw.trim_end_matches([' ', '\t']).len();
                }
                let value = if matches!(kind, Kind::Bool(_) | Kind::Null) {
                    String::new()
                } else {
                    value.into_owned()
                };
                // Its scalars start at their anchor.
                let start = if anchor == 0 {
                    range.start
                } else {
                    text[..range.start].rfind('&')?
                };
                (Node::new(kind, value, start, end), anchor)
            }
            Event::Alias { anchor_id: id, .. } => {
                let mut n = anchors.get(&id)?.clone();
                budget = budget.checked_sub(size(&n))?;
                (n.start, n.end) = (range.start, range.end);
                (n, 0)
            }
            Event::UnresolvedAlias { .. } => return None,
            _ => continue,
        };
        if anchor != 0 {
            anchors.insert(anchor, node.clone());
        }
        match stack.last_mut() {
            Some((parent, _)) => parent.kids.push(node),
            None => docs.push(node),
        }
    }
    if is_pattern {
        docs.iter_mut().for_each(node_pattern)
    }
    Some(docs)
}

fn size(n: &Node) -> usize {
    1 + n.kids.iter().map(size).sum::<usize>()
}

fn visit<'t>(lang: Language, n: &'t Node, f: &mut dyn FnMut(&'t Node)) {
    match n.kind {
        Kind::Value => return visit(lang, &n.kids[1], f),
        Kind::Other if n.text == TYPE => return,
        Kind::Other if n.text == "cast" && lang != Language::Php => {
            // Three are the value inside, the type and the value on its own.
            let kids = &n.kids[usize::from(n.kids.len() == 3)..];
            return kids.iter().for_each(|k| visit(lang, k, f));
        }
        _ => {}
    }
    if lang == Language::Ruby && n.kind == Kind::Other && n.text.starts_with("rb.key:") {
        return;
    }
    f(n);
    if lang == Language::JavaScript && n.kind == Kind::Other {
        if matches!(&*n.text, "required_parameter" | "optional_parameter") {
            return;
        }
        if n.text == "dot" || n.text == "js.optional" {
            return visit(lang, &n.kids[0], f);
        }
    }
    if lang == Language::Ruby && n.kind == Kind::Other {
        match (&*n.text, &n.kids[..]) {
            ("rb.call", [name, args]) => {
                if let ("rb.dot", [obj, _]) = (&*name.text, &name.kids[..]) {
                    visit(lang, obj, f)
                }
                return visit(lang, args, f);
            }
            ("rb.dot", [obj, _]) => return visit(lang, obj, f),
            ("rb.symbol", _) => return,
            ("rb.def" | "rb.block", [.., body]) => return visit(lang, body, f),
            _ => {}
        }
    }
    // A parameter's type and name aren't expressions.
    let kids = match n.kind {
        Kind::Name(_) => return,
        // A Terraform attribute can have this name too, without children.
        Kind::Other if n.text == "param" => n.kids.get(2..).unwrap_or_default(),
        _ => &n.kids[..],
    };
    for k in kids {
        visit(lang, k, f)
    }
}

fn unify<'t>(a: &Env<'t>, b: &Env<'t>) -> Option<Env<'t>> {
    let mut env = a.clone();
    b.iter().all(|(n, v)| bind(&mut env, n, v)).then_some(env)
}

fn eval<'t>(
    left: &Budget,
    f: &Formula,
    roots: &'t [Node],
    src: &str,
    lang: Language,
) -> Vec<Range<'t>> {
    match f {
        Formula::Pattern(..) if !may(left, f, src) => Vec::new(),
        Formula::Pattern(p, _) => {
            let p = p.get();
            let mut out = Vec::new();
            for root in roots {
                if root.kind == Kind::Value {
                    matches(left, p, root, &mut Vec::new(), &mut |env| {
                        out.push(Range {
                            start: root.start,
                            end: root.end,
                            env: env.clone(),
                        })
                    })
                }
                visit(lang, root, &mut |n| {
                    if lang == Language::Php
                        && p.kind == Kind::Other
                        && p.text == "php.stmt"
                        && let [call] = &p.kids[..]
                        && call.text == "function_call_expression"
                    {
                        if let Some((start, end, value)) = super::php::statement(n) {
                            deep(left, call, value, &mut Vec::new(), &mut |env| {
                                out.push(Range {
                                    start,
                                    end,
                                    env: env.clone(),
                                })
                            })
                        }
                        return;
                    }
                    // A pattern of some stages matches the first ones.
                    if p.kind == Kind::Pipe && n.kind == Kind::Pipe {
                        for j in 1..=n.kids.len() {
                            sequence(left, &p.kids, &n.kids[..j], &mut Vec::new(), &mut |env| {
                                out.push(Range {
                                    start: n.start,
                                    end: n.kids[j - 1].end,
                                    env: env.clone(),
                                })
                            });
                        }
                        return;
                    }
                    if p.kind == Kind::List && p.text == "run" && lang.is_code() {
                        if n.kind == Kind::List && n.text == "block" {
                            let list: Vec<_> = n.kids.iter().map(|k| (k, k.end)).collect();
                            for (i, (k, end)) in list.iter().enumerate() {
                                let start = k.start;
                                let mut env = Vec::new();
                                run(
                                    left,
                                    &p.kids,
                                    &list[i..],
                                    *end,
                                    &mut env,
                                    &mut |env, end| {
                                        let env = env.clone();
                                        out.push(Range { start, end, env })
                                    },
                                );
                            }
                        }
                        return;
                    }
                    if p.kind == Kind::List && p.text == "run" {
                        if n.kind == Kind::List && n.text == "block" {
                            for i in 0..n.kids.len() {
                                let end = n.kids.last().unwrap().end;
                                sequence(
                                    left,
                                    &p.kids,
                                    &n.kids[i..],
                                    &mut Vec::new(),
                                    &mut |env| {
                                        out.push(Range {
                                            start: n.kids[i].start,
                                            end,
                                            env: env.clone(),
                                        })
                                    },
                                );
                            }
                        }
                        return;
                    }
                    if lang == Language::Ruby {
                        if p.kind == Kind::Str
                            && n.text == "rb.call"
                            && n.kind == Kind::Other
                            && n.kids[0].kind == Kind::Str
                            && n.kids[0].text == p.text
                        {
                            let name = &n.kids[0];
                            out.push(Range {
                                start: name.start,
                                end: name.end,
                                env: vec![],
                            });
                        }
                        if n.kind == Kind::List
                            && matches!(&*n.text, "block" | "args" | "rb.params")
                            || n.kind == Kind::Other && n.text == "rb.content"
                        {
                            return;
                        }
                    }
                    // A parameter is no expression.
                    if lang == Language::Python && n.start == n.end {
                        return;
                    }
                    matches(left, p, n, &mut Vec::new(), &mut |env| {
                        out.push(Range {
                            start: n.start,
                            end: n.end,
                            env: env.clone(),
                        })
                    });
                });
            }
            out
        }
        Formula::Regex(r) => r
            .get()
            .find_iter(src)
            .flatten()
            .map(|m| Range {
                start: m.start(),
                end: m.end(),
                env: vec![],
            })
            .collect(),
        Formula::Or(list) => list
            .iter()
            .flat_map(|f| eval(left, f, roots, src, lang))
            .collect(),
        Formula::Inside(f) => eval(left, f, roots, src, lang),
        Formula::And {
            all,
            not,
            outside,
            of,
            tests,
            focus,
        } => {
            let mut parts = all
                .iter()
                .map(|f| (inside(f), eval(left, f, roots, src, lang)));
            let whole = || {
                let all = roots.iter().map(|r| Range {
                    start: r.start,
                    end: r.end,
                    env: vec![],
                });
                all.collect()
            };
            let mut out = parts.next().map_or_else(whole, |p| p.1);
            while !out.is_empty()
                && let Some((within, next)) = parts.next()
            {
                let mut both = Vec::new();
                for a in &out {
                    for b in &next {
                        if !within
                            && (a.start, a.end) != (b.start, b.end)
                            && lang == Language::Ruby
                            && matches!(all.first(), Some(Formula::Pattern(p, _)) if p.get().kind == Kind::Meta)
                        {
                            continue;
                        }
                        let small = if a.start >= b.start && a.end <= b.end {
                            a
                        } else if !within && b.start >= a.start && b.end <= a.end {
                            b
                        } else {
                            continue;
                        };
                        if let Some(env) = unify(&a.env, &b.env) {
                            both.push(Range {
                                start: small.start,
                                end: small.end,
                                env,
                            })
                        }
                    }
                }
                out = both;
            }
            out.retain(|r| {
                tests.iter().all(|Test { name, re, .. }| {
                    r.env
                        .iter()
                        .find(|(n, _)| *n == name[..])
                        .is_some_and(|(_, v)| {
                            let fits = |text: &str| re.get().is_match(text).unwrap_or(false);
                            fits(content(v, src, lang))
                                || lang == Language::JavaScript
                                    && v.kind == Kind::Str
                                    && fits(&v.text)
                                || lang == Language::Python && imported(v).iter().any(|t| fits(t))
                        })
                })
            });
            for f in outside {
                if out.is_empty() {
                    break;
                }
                let bad = eval(left, f, roots, src, lang);
                out.retain(|a| {
                    !bad.iter().any(|b| {
                        a.start >= b.start && a.end <= b.end && unify(&a.env, &b.env).is_some()
                    })
                });
            }
            out.retain(|r| {
                of.iter().all(|(name, f)| {
                    r.env
                        .iter()
                        .find(|(n, _)| *n == name[..])
                        .is_some_and(|(_, v)| {
                            eval(left, f, std::slice::from_ref(*v), src, lang)
                                .iter()
                                .any(|r| {
                                    lang == Language::JavaScript
                                        || r.start == v.start && r.end == v.end
                                })
                        })
                })
            });
            for f in not {
                if let Formula::Regex(re) = f {
                    out.retain(|a| {
                        let text = &src[a.start..a.end];
                        match re.get().find(text) {
                            Ok(None) => true,
                            // Prism treated a single continued method access as one expression.
                            Ok(Some(m)) => {
                                lang == Language::Ruby
                                    && m.start() == 0
                                    && text[m.end()..].strip_prefix('\n').is_some_and(|tail| {
                                        tail.trim_start().starts_with('.') && !tail.contains('\n')
                                    })
                            }
                            Err(_) => {
                                left.left.set(0);
                                false
                            }
                        }
                    });
                    continue;
                }
                if out.is_empty() {
                    break;
                }
                let bad = eval(left, f, roots, src, lang);
                out.retain(|a| {
                    !bad.iter().any(|b| {
                        a.start == b.start && a.end == b.end && unify(&a.env, &b.env).is_some()
                    })
                });
            }
            if let Some(name) = focus {
                let bound = |r: &Range<'t>, name: &str| {
                    let mut env = r.env.iter();
                    env.find(|(n, _)| n == name).map(|(_, v)| *v)
                };
                // `$...X` stands for some statements, or none.
                if name.starts_with("$...") {
                    out.retain(|r| bound(r, name).is_some())
                }
                for r in &mut out {
                    if let Some(v) = bound(r, name) {
                        let last = bound(r, &format!("{name} end")).unwrap_or(v);
                        (r.start, r.end) = (v.start, last.end);
                        // Opengrep leaves out the parentheses around a name here.
                        let name = if v.kind == Kind::Value { &v.kids[1] } else { v };
                        if lang == Language::Python
                            && matches!(name.kind, Kind::Name(_))
                            && let Some(at) = src[r.start..r.end].find(&*name.text)
                        {
                            r.start += at;
                            r.end = r.start + name.text.len()
                        }
                    }
                }
            }
            out
        }
    }
}

/// The modules behind a Python name, or behind what an import puts in front of it. Opengrep doesn't
/// try those with a dot.
fn imported(n: &Node) -> Vec<&str> {
    match n.kind {
        Kind::Value => imported(&n.kids[1]),
        Kind::Name(_) => {
            let all = n.kids.iter().filter(|k| k.text == IMPORT);
            all.flat_map(|k| imported(&k.kids[0])).collect()
        }
        Kind::Str => vec![&n.text],
        _ => Vec::new(),
    }
}

fn content<'a>(n: &'a Node, src: &'a str, lang: Language) -> &'a str {
    // Bash words drop their double quotes.
    if lang == Language::Bash
        && n.kind == Kind::Str
        && !n.text.is_empty()
        && src[n.start..].starts_with('"')
        && !n.text.starts_with('"')
    {
        return &n.text;
    }
    if matches!(lang, Language::Python | Language::JavaScript) {
        let name = if n.kind == Kind::Value { &n.kids[1] } else { n };
        if matches!(name.kind, Kind::Name(_)) {
            return &name.text;
        }
    }
    // Opengrep's text for a bare `${x}` fits none of the policies.
    if n.kind == Kind::Str && n.text == "${" {
        return "";
    }
    // A constant that isn't written out in the source.
    if n.start == n.end {
        return &n.text;
    }
    &src[n.start..n.end]
}

/// The rule ids and byte ranges that match, or `None` when the search ran out of budget.
pub(super) fn search<'r>(
    rules: &'r [Rule],
    lang: Language,
    path: &str,
    src: &str,
    roots: &[Node],
) -> Option<BTreeSet<(usize, usize, &'r str)>> {
    let left = Budget::new(lang, src);
    let mut out = BTreeSet::new();
    for rule in rules
        .iter()
        .filter(|r| may(&left, &r.formula, src))
        .filter(|r| r.include.is_empty() || r.include.iter().any(|g| included(g, path)))
        .filter(|r| !r.exclude.iter().any(|g| included(g, path)))
    {
        for r in eval(&left, &rule.formula, roots, src, lang) {
            out.insert((r.start, r.end, &rule.id[..]));
        }
    }
    (!left.exhausted()).then_some(out)
}

/// The two shapes of `paths.include` in our rules: `**/name` and `**/dir/*.ext`.
fn included(glob: &str, path: &str) -> bool {
    let tail = glob.strip_prefix("**/").unwrap_or(glob);
    let full = format!("/{path}");
    match tail.split_once('*') {
        Some((dir, ext)) => full.rsplit_once('/').is_some_and(|(d, name)| {
            format!("{d}/").ends_with(&format!("/{dir}")) && name.ends_with(ext)
        }),
        None => full.ends_with(&format!("/{tail}")),
    }
}

/// One JSON document or the offset where it doesn't parse, with the comments and trailing commas Opengrep accepts. Strings keep their
/// escapes, which its patterns compare.
pub(super) fn json(src: &str) -> Result<Node, usize> {
    let mut p = Json { src, at: 0 };
    let n = p.value(0).ok_or(p.at)?;
    p.space();
    if p.at == src.len() { Ok(n) } else { Err(p.at) }
}

struct Json<'a> {
    src: &'a str,
    at: usize,
}

impl Json<'_> {
    fn rest(&self) -> &str {
        &self.src[self.at..]
    }

    fn space(&mut self) {
        loop {
            let rest = self.rest();
            let t = rest.trim_start();
            self.at += rest.len() - t.len();
            let t = self.rest();
            self.at += if t.starts_with("//") {
                t.find('\n').unwrap_or(t.len())
            } else if t.starts_with("/*") {
                t.find("*/").map_or(t.len(), |i| i + 2)
            } else {
                return;
            };
        }
    }

    fn eat(&mut self, c: char) -> bool {
        let ok = self.rest().starts_with(c);
        self.at += usize::from(ok);
        ok
    }

    fn value(&mut self, depth: usize) -> Option<Node> {
        if depth > 512 {
            return None;
        }
        self.space();
        let start = self.at;
        let mut n = match self.rest().chars().next()? {
            '"' => {
                self.at += 1;
                let mut escaped = false;
                let len = self.rest().bytes().position(|b| {
                    let end = b == b'"' && !escaped;
                    escaped = b == b'\\' && !escaped;
                    end
                })?;
                let n = Node::new(Kind::Str, &self.src[self.at..self.at + len], start, 0);
                self.at += len + 1;
                n
            }
            open @ ('{' | '[') => {
                self.at += 1;
                let (close, kind) = if open == '{' {
                    ('}', Kind::Map)
                } else {
                    (']', Kind::List)
                };
                let mut n = Node::new(kind, "", start, 0);
                loop {
                    self.space();
                    if self.eat(close) {
                        break;
                    }
                    let item = self.value(depth + 1)?;
                    if kind == Kind::Map {
                        self.space();
                        if item.kind != Kind::Str || !self.eat(':') {
                            return None;
                        }
                        let v = self.value(depth + 1)?;
                        let mut pair = Node::new(Kind::Pair, "", item.start, v.end);
                        pair.kids = vec![item, v];
                        n.kids.push(pair);
                    } else {
                        n.kids.push(item)
                    }
                    self.space();
                    if !self.eat(',') && !self.rest().starts_with(close) {
                        return None;
                    }
                }
                n
            }
            _ => {
                let len = self
                    .rest()
                    .find(|c: char| !c.is_ascii_alphanumeric() && !"+-.".contains(c))
                    .unwrap_or(self.rest().len());
                let t = &self.src[start..start + len];
                self.at += len;
                let kind = match t {
                    "true" => Kind::Bool(true),
                    "false" => Kind::Bool(false),
                    "null" => Kind::Null,
                    _ => Kind::Num(t.parse().ok()?),
                };
                Node::new(kind, t, start, 0)
            }
        };
        n.end = self.at;
        Some(n)
    }
}
