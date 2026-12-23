//! Lowers Python to the shared tree.
use super::jvm::{Const, State};
use super::matcher::{DEF, IMPORT, Kind, Node, SEGMENT, far};
use super::program::Program;
use program::Build;
use regex::Regex;
use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    sync::LazyLock,
    time::Instant,
};
use tree_sitter as ts;

mod program;

/// Longer strings match only `"..."`.
const MAX_STRING: usize = 4096;
/// More meanings of one name, or more `import *`, than any real file has.
const MAX_IMPORTS: usize = 64;
/// What `self` refers to, which isn't the parameter.
const SELF: usize = usize::MAX - 1;

pub(super) fn syntax(src: &str, deadline: Instant) -> Option<ts::Tree> {
    let parse = |src: &str| super::tree(src, &tree_sitter_python::LANGUAGE.into(), deadline);
    let mut tree = parse(src)?;
    if tree.root_node().has_error()
        && let Some(text) = defaults(src, deadline)
        && let Some(recovered) = parse(&text)
        && !recovered.root_node().has_error()
    {
        tree = recovered;
    }
    Some(tree)
}

/// The source's tree and the position of its first syntax error.
pub(super) fn parse(src: &str, deadline: Instant) -> Option<(Node, Option<usize>, Program)> {
    let tree = syntax(src, deadline)?;
    let mut names = Names::new(src, deadline);
    names.import(tree.root_node());
    names.constants(tree.root_node());
    names.visit(tree.root_node());
    if names.late {
        return None;
    }
    let program = Build::run(&names, tree.root_node());
    let lower = Lower {
        pattern: false,
        folded: RefCell::default(),
        names,
    };
    let out = lower.block(tree.root_node());
    (Instant::now() < deadline).then(|| (out, super::error(&tree), program))
}

/// Tree-sitter accepts `class A[T, int]` but not Python 3.13's `class A[T = int]`.
/// Change only the separator in a Ruff-validated type parameter, preserving every offset.
fn defaults(src: &str, deadline: Instant) -> Option<String> {
    use ruff_python_ast::{PythonVersion, TypeParam, visitor::Visitor};
    use ruff_text_size::Ranged;

    struct Defaults<'a> {
        src: &'a str,
        out: Option<Vec<u8>>,
    }
    impl<'a> Visitor<'a> for Defaults<'_> {
        fn visit_type_param(&mut self, param: &'a TypeParam) {
            static SIMPLE: LazyLock<Regex> =
                LazyLock::new(|| Regex::new(r"^[\w.,\[\]: \t]+=[\w.,\[\] \t]+$").unwrap());
            let text = &self.src[param.range()];
            if param.default().is_some()
                && SIMPLE.is_match(text)
                && let Some(i) = text.find('=')
            {
                let out = self.out.get_or_insert_with(|| self.src.as_bytes().to_vec());
                out[param.start().to_usize() + i] = b',';
            }
        }
    }
    let parsed = crate::parsers::py::validated_for(src, deadline, PythonVersion::PY313)?;
    let mut defaults = Defaults { src, out: None };
    defaults.visit_body(parsed.suite());
    String::from_utf8(defaults.out?).ok()
}

pub(super) fn pattern(text: &str) -> Option<Node> {
    static PARAMS: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?m)^((?:async )?def \$\w+\()(.*)(\).*:)").unwrap());
    let text = text.trim();
    let name = |c: char| c.is_ascii_uppercase() || c == '_';
    if text.strip_prefix('$').is_some_and(|t| t.chars().all(name)) {
        return Some(Node::new(Kind::Meta, text, 0, 0));
    }
    // `...` is an expression in Python, but not a parameter or an entry.
    let code = PARAMS.replace_all(text, |m: &regex::Captures| {
        format!("{}{}{}", &m[1], m[2].replace("...", "DOTS__"), &m[3])
    });
    let code = code
        .replace("$...", "META__DOTS__")
        .replace("\"...\"", "\"ANY__\"")
        .replace("<... ", "DEEP__(")
        .replace(" ...>", ")")
        .replace("{..., ", "{DOTS__: 0, ")
        .replace(", ...}", ", DOTS__: 0}")
        .replace('$', "META__")
        + "\n";
    let tree = super::tree(&code, &tree_sitter_python::LANGUAGE.into(), far())?;
    if tree.root_node().has_error() {
        return None;
    }
    let lower = Lower {
        pattern: true,
        folded: RefCell::default(),
        names: Names::new(&code, far()),
    };
    let mut root = lower.block(tree.root_node());
    if root.kids.len() > 1 {
        root.text = "run".into();
        return Some(root);
    }
    let only = root.kids.pop()?;
    Some(if only.text == "expr" {
        only.kids.into_iter().next()?
    } else {
        only
    })
}

fn kids(n: ts::Node) -> Vec<ts::Node> {
    let mut c = n.walk();
    n.named_children(&mut c)
        .filter(|k| !k.is_extra() && k.kind() != "line_continuation")
        .collect()
}

fn token<'t>(n: ts::Node<'t>, kind: &str) -> Option<ts::Node<'t>> {
    let mut c = n.walk();
    n.children(&mut c).find(|k| k.kind() == kind)
}

fn list<'t>(n: ts::Node<'t>, field: &str) -> Vec<ts::Node<'t>> {
    let mut c = n.walk();
    n.children_by_field_name(field, &mut c)
        .filter(|k| k.is_named())
        .collect()
}

/// The parts of `a, b` on either side of an assignment.
fn parts(n: ts::Node) -> Option<Vec<ts::Node>> {
    match n.kind() {
        "pattern_list" | "tuple_pattern" | "list_pattern" | "expression_list" | "tuple" => {
            Some(kids(n))
        }
        "parenthesized_expression" => parts(*kids(n).first()?),
        _ => None,
    }
}

/// A function's or class's own node, without its decorators.
fn inner(n: ts::Node) -> ts::Node {
    match n.kind() {
        "decorated_definition" => n.child_by_field_name("definition").unwrap_or(n),
        _ => n,
    }
}

/// The values in `{x}` of an f-string, with those in its format.
fn shown<'t>(src: &str, n: ts::Node<'t>) -> Vec<ts::Node<'t>> {
    let mut inside = Vec::new();
    let mut all: Vec<_> = kids(n)
        .into_iter()
        .filter(|k| k.kind() == "format_specifier")
        .collect();
    while let Some(k) = all.pop() {
        match k.child_by_field_name("expression") {
            Some(value) => inside.push(value),
            None => all.extend(kids(k)),
        }
    }
    // It reads `#` as the start of a comment.
    let format = n.utf8_text(src.as_bytes()).unwrap_or("");
    let value = n.child_by_field_name("expression");
    let hidden = value.is_some_and(|v| format[v.end_byte() - n.start_byte()..].starts_with(":#"));
    inside.extend(value.filter(|_| !hidden));
    inside.reverse();
    inside
}

/// Whether the grammar took `*a.b` for `(*a).b`.
fn splat(n: ts::Node) -> bool {
    n.parent()
        .is_some_and(|p| matches!(p.kind(), "attribute" | "subscript" | "call"))
}

/// Where an expression starts, without a `*` that belongs in front of all of it.
fn start(src: &str, n: ts::Node) -> usize {
    let at = n.start_byte();
    match n.kind() {
        "attribute" | "subscript" | "call" => {
            let text = &src[at..n.end_byte()];
            at + text.len() - text.trim_start_matches(['*', ' ']).len()
        }
        _ => at,
    }
}

/// The names a function's parameters bind, with their node.
fn params(n: ts::Node) -> Vec<(Option<ts::Node>, ts::Node)> {
    let all = n.child_by_field_name("parameters").map_or(Vec::new(), kids);
    all.into_iter().map(|p| (named(p), p)).collect()
}

fn named(p: ts::Node) -> Option<ts::Node> {
    match p.kind() {
        "identifier" => Some(p),
        "keyword_separator" | "positional_separator" | "tuple_pattern" => None,
        _ => {
            let name = p.child_by_field_name("name");
            named(name.or_else(|| kids(p).first().copied())?)
        }
    }
}

/// Which declaration each name refers to, by the name's position, and what is known of it there.
struct Names<'s> {
    src: &'s str,
    deadline: Instant,
    late: bool,
    scopes: Vec<Scope<'s>>,
    ids: HashMap<usize, usize>,
    state: State,
    values: HashMap<usize, Const>,
    /// The full names that imports give a name, and where.
    imports: HashMap<&'s str, Vec<(usize, Node)>>,
    imported: HashSet<(&'s str, Option<&'s str>, &'s str)>,
    /// Where `from x import *` is.
    stars: Vec<(usize, &'s str)>,
    single: HashSet<&'s str>,
    once: HashMap<usize, Const>,
    /// What is known at each `break` of the loops around.
    breaks: Vec<Vec<State>>,
    /// What is known wherever each `try` around may be left by an exception.
    thrown: Vec<Option<State>>,
    /// The variables set so far.
    sets: Vec<usize>,
}

#[derive(Default)]
struct Scope<'s> {
    names: HashMap<&'s str, usize>,
    /// Names that `global` or `nonlocal` leave to an outer scope.
    outer: HashSet<&'s str>,
    class: bool,
}

impl<'s> Names<'s> {
    fn new(src: &'s str, deadline: Instant) -> Self {
        Names {
            src,
            deadline,
            late: false,
            scopes: vec![Scope::default()],
            ids: HashMap::new(),
            state: State::new(),
            values: HashMap::new(),
            imports: HashMap::new(),
            imported: HashSet::new(),
            stars: Vec::new(),
            single: HashSet::new(),
            once: HashMap::new(),
            breaks: Vec::new(),
            thrown: Vec::new(),
            sets: Vec::new(),
        }
    }

    fn text(&self, n: ts::Node) -> &'s str {
        &self.src[n.byte_range()]
    }

    /// The module's variable of this name.
    fn global(&self, name: &str) -> Option<usize> {
        self.scopes[0].names.get(name).copied()
    }

    /// Finds the module's names that are set only once. What they hold is known from there on,
    /// whatever happens in between.
    fn constants(&mut self, root: ts::Node) {
        fn count<'s>(names: &Names<'s>, n: ts::Node, set: &mut HashMap<&'s str, usize>) {
            let mut left = |k: Option<ts::Node>, times: usize| {
                let mut all: Vec<_> = k.into_iter().collect();
                while let Some(k) = all.pop() {
                    match k.kind() {
                        "identifier" => *set.entry(names.text(k)).or_default() += times,
                        "attribute" | "subscript" => all.extend(kids(k).first()),
                        _ => all.extend(kids(k)),
                    }
                }
            };
            match n.kind() {
                "function_definition" | "class_definition" | "lambda" => return,
                "assignment" => {
                    fn kind<'t>(k: Option<ts::Node<'t>>) -> &'t str {
                        k.map_or("", |k| k.kind())
                    }
                    let to = n.child_by_field_name("left");
                    let plain = kind(to) == "identifier"
                        && kind(n.parent()) != "assignment"
                        && kind(n.child_by_field_name("right")) != "assignment"
                        && n.child_by_field_name("type").is_none();
                    left(to, if plain { 1 } else { 2 })
                }
                "augmented_assignment" | "for_statement" => left(n.child_by_field_name("left"), 2),
                "named_expression" => left(n.child_by_field_name("name"), 2),
                "as_pattern_target" => left(kids(n).first().copied(), 2),
                _ => {}
            }
            kids(n).into_iter().for_each(|k| count(names, k, set))
        }
        fn globals<'s>(names: &Names<'s>, n: ts::Node, set: &mut HashMap<&'s str, usize>) {
            if n.kind() == "global_statement" {
                for k in kids(n) {
                    *set.entry(names.text(k)).or_default() += 2
                }
            } else if n.kind().ends_with("_definition")
                || n.kind().ends_with("statement")
                || matches!(n.kind(), "block" | "module" | "expression_statement")
                || n.kind().ends_with("_clause")
            {
                kids(n).into_iter().for_each(|k| globals(names, k, set))
            }
        }
        let mut set = HashMap::new();
        count(self, root, &mut set);
        globals(self, root, &mut set);
        self.single = set.into_iter().filter(|s| s.1 == 1).map(|s| s.0).collect()
    }

    fn import(&mut self, n: ts::Node) {
        let from = n.child_by_field_name("module_name").map(|m| self.text(m));
        if !n.kind().starts_with("import_") {
            for k in kids(n) {
                self.import(k)
            }
            return;
        }
        if let (Some(from), Some(_)) =
            (from, kids(n).iter().find(|k| k.kind() == "wildcard_import"))
        {
            if !self.stars.iter().any(|s| s.1 == from) {
                self.stars.push((n.start_byte(), from))
            }
            self.late |= self.stars.len() > MAX_IMPORTS
        }
        for name in list(n, "name") {
            let (given, alias) = match name.kind() {
                "aliased_import" => (
                    name.child_by_field_name("name"),
                    name.child_by_field_name("alias"),
                ),
                _ => (Some(name), None),
            };
            let Some(name) = given.map(|p| self.text(p)) else {
                continue;
            };
            let mut full = Node::new(Kind::Other, IMPORT, 0, 0);
            full.kids.push(match from {
                Some(from) => path(&format!("{from}.{name}")),
                None => path(name),
            });
            let bound = match (alias, from) {
                (Some(alias), _) => self.text(alias),
                (None, Some(_)) => name,
                // `import a.b` binds `a` itself.
                (None, None) => continue,
            };
            // The first one of each counts from there on.
            if self.imported.insert((bound, from, name)) {
                let all = self.imports.entry(bound).or_default();
                all.push((n.start_byte(), full));
                self.late |= all.len() > MAX_IMPORTS
            }
        }
    }

    fn define(&mut self, name: ts::Node) -> usize {
        let text = self.text(name);
        let id = name.start_byte();
        self.scopes.last_mut().unwrap().names.insert(text, id);
        self.ids.insert(id, id);
        id
    }

    fn find(&self, name: &str) -> Option<usize> {
        let last = self.scopes.len() - 1;
        let mut scopes = self.scopes.iter().enumerate().rev();
        scopes.find_map(|(i, s)| {
            // A function doesn't see the names of the class around it.
            let seen = i == last || !s.class;
            s.names.get(name).filter(|_| seen).copied()
        })
    }

    /// The variable that an assignment sets, which is local unless said otherwise.
    fn target(&mut self, name: ts::Node) -> usize {
        let text = self.text(name);
        let scope = self.scopes.last().unwrap();
        let found = match scope.outer.contains(text) {
            true => self.find(text),
            false => scope.names.get(text).copied(),
        };
        match found {
            Some(id) => {
                self.ids.insert(name.start_byte(), id);
                id
            }
            None => self.define(name),
        }
    }

    /// The constant an expression that was already visited evaluates to.
    fn eval(&self, n: ts::Node) -> Option<Const> {
        match n.kind() {
            "string" => {
                let (text, mut at) = contents(self.src, n);
                let end = at + text.len();
                let mut full = String::new();
                for k in kids(n).into_iter().filter(|k| k.kind() == "interpolation") {
                    let ([value], None) = (&kids(k)[..], token(k, "=")) else {
                        return None;
                    };
                    match self.eval(*value)? {
                        Const::Text(value) => {
                            full.push_str(&self.src[at..k.start_byte()]);
                            full.push_str(&value)
                        }
                        Const::Some => return Some(Const::Some),
                        _ => return None,
                    }
                    at = k.end_byte()
                }
                full.push_str(&self.src[at..end]);
                let text = &full[..];
                Some(if text.len() > MAX_STRING {
                    Const::Some
                } else {
                    Const::Text(text.into())
                })
            }
            "concatenated_string" => {
                let mut out = Const::Text("".into());
                for k in kids(n) {
                    out = sum("+", out, self.eval(k)?)?
                }
                Some(out)
            }
            "integer" => number(self.text(n)).map(Const::Int),
            "call" if self.text(n.child_by_field_name("function")?) == "len" => {
                match self.eval(*kids(n.child_by_field_name("arguments")?).first()?)? {
                    Const::Text(text) => Some(Const::Int(text.chars().count() as i64)),
                    _ => None,
                }
            }
            "true" => Some(Const::Bool(true)),
            "false" => Some(Const::Bool(false)),
            "none" => Some(Const::Null),
            "identifier" => self.values.get(&n.start_byte()).cloned(),
            "parenthesized_expression" => self.eval(*kids(n).first()?),
            "not_operator" => match self.eval(n.child_by_field_name("argument")?)? {
                Const::Bool(b) => Some(Const::Bool(!b)),
                _ => None,
            },
            "boolean_operator" => {
                let (a, b) = (
                    self.eval(n.child_by_field_name("left")?)?,
                    self.eval(n.child_by_field_name("right")?)?,
                );
                let and = n.child_by_field_name("operator")?.kind() == "and";
                match (a, b) {
                    (Const::Bool(a), Const::Bool(b)) => {
                        Some(Const::Bool(if and { a && b } else { a || b }))
                    }
                    _ => None,
                }
            }
            "binary_operator" => {
                let (mut left, mut rest) = (n, Vec::new());
                // A long concatenation nests to the left.
                while left.kind() == "binary_operator" {
                    let op = left.child_by_field_name("operator")?.kind();
                    rest.push((op, left.child_by_field_name("right")?));
                    left = left.child_by_field_name("left")?;
                }
                let mut out = self.eval(left)?;
                for (op, right) in rest.into_iter().rev() {
                    out = sum(op, out, self.eval(right)?)?
                }
                Some(out)
            }
            _ => None,
        }
    }

    fn set(&mut self, id: usize, value: Option<Const>) {
        self.sets.push(id);
        match value {
            Some(value) => self.state.insert(id, value),
            None => self.state.remove(&id),
        };
    }

    fn all(&mut self, n: ts::Node) {
        for k in kids(n) {
            self.visit(k)
        }
    }

    /// Visits statements in order. Returns whether the last one can be left.
    fn sequence(&mut self, body: &[ts::Node]) -> bool {
        let mut open = true;
        for k in body {
            self.visit(*k);
            let leaves = matches!(
                k.kind(),
                "return_statement" | "break_statement" | "continue_statement" | "raise_statement"
            );
            // Nothing is known in code that can't be reached.
            if leaves {
                open = false;
                self.state.clear()
            }
        }
        open
    }

    /// Visits paths that all start from here.
    fn paths(&mut self, bodies: &[Vec<ts::Node>], skip: bool) {
        let before = self.state.clone();
        let mut after = skip.then(|| before.clone());
        for body in bodies {
            self.state = before.clone();
            if self.sequence(body) {
                let end = std::mem::take(&mut self.state);
                after = Some(after.map_or_else(|| end.clone(), |a| join(&a, &end)));
            }
        }
        self.state = after.unwrap_or_default();
    }

    /// Reads code that may run at any time, or never.
    fn aside(&mut self, scope: Scope<'s>, f: impl FnOnce(&mut Self)) {
        let (before, sets) = (self.state.clone(), self.sets.len());
        self.scopes.push(scope);
        f(self);
        self.scopes.pop();
        self.state = before;
        for id in &self.sets[sets..] {
            self.state.remove(id);
        }
    }

    fn may_throw(&mut self) {
        for thrown in &mut self.thrown {
            *thrown = Some(match thrown {
                Some(known) => join(known, &self.state),
                None => self.state.clone(),
            })
        }
        self.late |= !self.thrown.is_empty() && Instant::now() >= self.deadline
    }

    fn assign(&mut self, left: ts::Node, op: &str, value: Option<Const>) {
        if let Some(parts) = parts(left) {
            for k in parts {
                self.assign(k, "=", None)
            }
            return;
        }
        match left.kind() {
            "identifier" => {
                let before = self
                    .find(self.text(left))
                    .and_then(|id| self.state.get(&id));
                let value = match op {
                    "=" => value,
                    "+=" => before.cloned().and_then(|a| sum("+", a, value?)),
                    _ => None,
                };
                let id = self.target(left);
                self.set(id, value)
            }
            "list_splat_pattern" | "parenthesized_expression" => {
                if let Some(k) = kids(left).first() {
                    self.assign(*k, op, value)
                }
            }
            _ => {
                self.visit(left);
                let mut base = left;
                while let Some(next) = base
                    .child_by_field_name("object")
                    .or_else(|| base.child_by_field_name("value"))
                {
                    base = next
                }
                if let Some(id) = self.ids.get(&base.start_byte()).copied() {
                    self.set(id, None)
                }
            }
        }
    }

    fn visit(&mut self, n: ts::Node) {
        let kind = n.kind();
        let field = |name| n.child_by_field_name(name);
        // Each path and loop copies the state.
        if kind.ends_with("_statement") || kind == "lambda" || kind.ends_with("_definition") {
            self.late |= Instant::now() >= self.deadline;
        }
        if self.late {
            return;
        }
        match kind {
            "identifier" => {
                let id = self.find(self.text(n));
                if let Some(id) = id {
                    self.ids.insert(n.start_byte(), id);
                }
                let known = id.and_then(|id| self.state.get(&id).or_else(|| self.once.get(&id)));
                match known.cloned() {
                    Some(value) => self.values.insert(n.start_byte(), value),
                    None => self.values.remove(&n.start_byte()),
                };
            }
            "attribute" => {
                if let Some(object) = field("object") {
                    self.visit(object)
                }
            }
            "keyword_argument" => {
                if let Some(value) = field("value") {
                    self.visit(value)
                }
            }
            "assignment" | "augmented_assignment" => {
                let (Some(left), right) = (field("left"), field("right")) else {
                    return;
                };
                if let Some(right) = right {
                    self.visit(right)
                }
                let op = field("operator").map_or("=", |o| o.kind());
                let value = right.and_then(|r| self.eval(r));
                let top = self.scopes.len() == 1;
                if top
                    && kind == "assignment"
                    && field("type").is_none()
                    && n.parent().is_some_and(|p| p.kind() != "assignment")
                    && self.single.contains(self.text(left))
                    && let Some(value) = &value
                {
                    let id = self.target(left);
                    self.once.insert(id, value.clone());
                }
                // Opengrep forgets these.
                let raw = |k: ts::Node| {
                    let edge = token(k, "string_start").map_or("", |s| self.text(s));
                    k.kind() == "string" && edge.contains(['b', 'B', 'r', 'R'])
                };
                let part = |k: Option<ts::Node>| k.is_some_and(|k| k.kind() == "assignment");
                let forgets =
                    self.scopes.last().unwrap().class || right.is_some_and(raw) || part(n.parent());
                if right.is_some() {
                    self.assign(left, op, value.filter(|_| !forgets))
                }
            }
            "named_expression" => {
                if let (Some(name), Some(value)) = (field("name"), field("value")) {
                    self.visit(value);
                    let class = self.scopes.last().unwrap().class;
                    let value = self.eval(value).filter(|_| !class);
                    let id = self.target(name);
                    self.set(id, value)
                }
            }
            "delete_statement" => self.all(n),
            "global_statement" | "nonlocal_statement" => {
                for k in kids(n) {
                    let text = self.text(k);
                    let last = self.scopes.len() - 1;
                    if kind == "global_statement" && !self.scopes[0].names.contains_key(text) {
                        self.scopes[0].names.insert(text, k.start_byte());
                    }
                    self.scopes[last].outer.insert(text);
                }
            }
            "decorated_definition" => {
                let definition = inner(n);
                for k in kids(n).into_iter().filter(|k| *k != definition) {
                    self.visit(k)
                }
                self.visit(definition)
            }
            "function_definition" | "lambda" => {
                for (_, p) in params(n) {
                    for part in ["type", "value"] {
                        if let Some(k) = p.child_by_field_name(part) {
                            self.visit(k)
                        }
                    }
                }
                if let Some(name) = field("name") {
                    self.define(name);
                }
                // A function inside another one starts with what is known here, and what follows it
                // knows what holds with and without it.
                let outer = self.scopes.iter().skip(1).any(|s| !s.class) || kind == "lambda";
                let before = self.state.clone();
                if !outer {
                    self.state.clear()
                }
                self.scopes.push(Scope::default());
                let breaks = std::mem::take(&mut self.breaks);
                let thrown = std::mem::take(&mut self.thrown);
                for (name, _) in params(n) {
                    if let Some(name) = name {
                        self.define(name);
                    }
                }
                let open = match field("body") {
                    Some(body) if kind == "lambda" => {
                        self.visit(body);
                        true
                    }
                    Some(body) => self.sequence(&kids(body)),
                    None => true,
                };
                self.breaks = breaks;
                self.thrown = thrown;
                self.scopes.pop();
                self.state = match outer && open {
                    true => join(&before, &self.state),
                    false => before,
                }
            }
            "class_definition" => {
                if let Some(k) = field("superclasses") {
                    self.visit(k)
                }
                if let Some(name) = field("name") {
                    self.define(name);
                }
                let scope = Scope {
                    class: true,
                    ..Default::default()
                };
                self.aside(scope, |names| {
                    if let Some(body) = field("body") {
                        names.visit(body)
                    }
                })
            }
            "block" | "module" => {
                self.sequence(&kids(n));
            }
            "if_statement" => {
                if let Some(k) = field("condition") {
                    self.visit(k)
                }
                let mut bodies: Vec<_> = field("consequence").map(kids).into_iter().collect();
                let mut last = false;
                for other in list(n, "alternative") {
                    last |= other.kind() == "else_clause";
                    bodies.push(kids(other))
                }
                self.paths(&bodies, !last)
            }
            "elif_clause" | "else_clause" | "finally_clause" => self.all(n),
            "match_statement" => {
                list(n, "subject").iter().for_each(|k| self.visit(*k));
                let cases = field("body").map_or(Vec::new(), kids);
                let bodies: Vec<_> = cases.into_iter().map(|c| vec![c]).collect();
                self.paths(&bodies, true)
            }
            "case_clause" => {
                for k in kids(n) {
                    match k.kind() {
                        "case_pattern" => self.bind(k),
                        _ => self.visit(k),
                    }
                }
            }
            "for_statement" | "while_statement" => self.repeat(n),
            "try_statement" => {
                let body = field("body").map_or(Vec::new(), kids);
                self.thrown.push(None);
                let open = self.sequence(&body);
                let thrown = self.thrown.pop().flatten();
                let part = |kind: &str| kids(n).into_iter().filter(|k| k.kind() == kind).collect();
                let other: Vec<_> = part("else_clause");
                other.iter().for_each(|k| self.visit(*k));
                let mut after = open.then(|| self.state.clone());
                for k in kids(n)
                    .into_iter()
                    .filter(|k| k.kind().starts_with("except"))
                {
                    let mut open = thrown.is_some();
                    self.state = thrown.clone().unwrap_or_default();
                    for part in kids(k) {
                        match part.kind() {
                            "block" => open &= self.sequence(&kids(part)),
                            _ => self.visit(part),
                        }
                    }
                    if open {
                        let end = self.state.clone();
                        after = Some(after.map_or_else(|| end.clone(), |a| join(&a, &end)));
                    }
                }
                self.state = after.unwrap_or_default();
                let last: Vec<_> = part("finally_clause");
                last.iter().for_each(|k| self.visit(*k));
                self.may_throw()
            }
            "as_pattern" => {
                let all = kids(n);
                if let Some(k) = all.first() {
                    self.visit(*k)
                }
                if let Some(k) = field("alias").and_then(|a| kids(a).first().copied()) {
                    if n.parent().is_some_and(|p| p.kind().starts_with("except")) {
                        self.fresh(k)
                    }
                    self.assign(k, "=", None)
                }
            }
            "list_comprehension"
            | "set_comprehension"
            | "dictionary_comprehension"
            | "generator_expression" => {
                // Opengrep takes it for a loop.
                self.state.clear();
                self.aside(Scope::default(), |names| {
                    let body = field("body");
                    for k in kids(n).into_iter().filter(|k| Some(*k) != body) {
                        if k.kind() == "for_in_clause" {
                            list(k, "right").iter().for_each(|r| names.visit(*r));
                            for left in list(k, "left") {
                                names.assign(left, "=", None)
                            }
                        } else {
                            names.visit(k)
                        }
                    }
                    if let Some(body) = body {
                        names.visit(body)
                    }
                })
            }
            "import_statement" | "import_from_statement" | "future_import_statement" => {}
            "expression_statement" => {
                self.all(n);
                if kids(n)
                    .first()
                    .is_some_and(|k| k.kind() == "binary_operator")
                {
                    self.may_throw()
                }
            }
            "call" | "raise_statement" => {
                self.all(n);
                // `eval` is no call to Opengrep.
                let name = field("function").map_or("", |f| self.text(f));
                if !matches!(name, "eval" | "getattr") {
                    self.may_throw()
                }
            }
            "yield" => {
                self.all(n);
                self.state.clear()
            }
            "break_statement" => {
                let state = self.state.clone();
                if let Some(last) = self.breaks.last_mut() {
                    last.push(state)
                }
            }
            _ => self.all(n),
        }
    }

    /// Names that a `case` binds.
    fn bind(&mut self, n: ts::Node) {
        for k in kids(n) {
            match k.kind() {
                "dotted_name" if kids(k).len() == 1 && self.text(k) != "_" => {
                    self.define(kids(k)[0]);
                }
                "keyword_pattern" => {
                    if let Some(k) = kids(k).last() {
                        self.bind(*k)
                    }
                }
                _ => self.bind(k),
            }
        }
    }

    /// Declares the variables of a loop or `except`, which are other ones than those before it.
    fn fresh(&mut self, n: ts::Node) {
        match n.kind() {
            "identifier" => {
                if !self.scopes.last().unwrap().outer.contains(self.text(n)) {
                    self.define(n);
                }
            }
            "attribute" | "subscript" => {}
            _ => kids(n).into_iter().for_each(|k| self.fresh(k)),
        }
    }

    fn repeat(&mut self, n: ts::Node) {
        let field = |name| n.child_by_field_name(name);
        if let Some(k) = field("right").or(field("condition")) {
            self.visit(k)
        }
        if let Some(k) = field("left") {
            self.fresh(k);
            self.assign(k, "=", None)
        }
        let body = field("body").map_or(Vec::new(), kids);
        let endless = n.kind() == "while_statement"
            && field("condition").is_some_and(|k| self.eval(k) == Some(Const::Bool(true)));
        // Whatever can come round again knows nothing.
        if again(&body) {
            self.state.clear()
        }
        let before = self.state.clone();
        self.breaks.push(Vec::new());
        self.sequence(&body);
        let mut left = self.breaks.pop().unwrap_or_default();
        if !endless {
            left.push(before)
        }
        let first = left.pop().unwrap_or_default();
        self.state = left.iter().fold(first, |a, b| join(&a, b));
        if let Some(k) = field("alternative") {
            self.visit(k)
        }
    }
}

/// What holds after either of two paths.
fn join(a: &State, b: &State) -> State {
    let same = |(id, value): &(&usize, &Const)| b.get(id) == Some(value);
    let both = a.iter().filter(same);
    both.map(|(id, value)| (*id, value.clone())).collect()
}

/// Whether a loop's body can start over.
fn again(body: &[ts::Node]) -> bool {
    fn continues(n: ts::Node) -> bool {
        match n.kind() {
            "continue_statement" => true,
            "for_statement" | "while_statement" | "function_definition" | "class_definition" => {
                false
            }
            _ => kids(n).into_iter().any(continues),
        }
    }
    let leaves = |k: &ts::Node| {
        matches!(
            k.kind(),
            "return_statement" | "break_statement" | "raise_statement"
        )
    };
    let last = body.iter().position(leaves);
    last.is_none() || body[..last.unwrap()].iter().any(|k| continues(*k))
}

/// The text between a string's quotes, and where it starts in the node.
fn contents<'s>(src: &'s str, n: ts::Node) -> (&'s str, usize) {
    let edge = |kind| token(n, kind);
    let start = edge("string_start").map_or(n.start_byte(), |k| k.end_byte());
    let end = edge("string_end").map_or(n.end_byte(), |k| k.start_byte());
    (&src[start..end.max(start)], start)
}

fn number(text: &str) -> Option<i64> {
    let text = text.replace('_', "").to_ascii_lowercase();
    let (digits, radix) = match text.get(..2) {
        Some("0x") => (&text[2..], 16),
        Some("0b") => (&text[2..], 2),
        Some("0o") => (&text[2..], 8),
        _ => (&text[..], 10),
    };
    i64::from_str_radix(digits, radix).ok()
}

fn sum(op: &str, a: Const, b: Const) -> Option<Const> {
    match (op, a, b) {
        ("+", Const::Text(a), Const::Text(b)) if a.len() + b.len() <= MAX_STRING => {
            Some(Const::Text([&*a, &*b].concat().into()))
        }
        ("+", Const::Text(_) | Const::Some, Const::Text(_) | Const::Some) => Some(Const::Some),
        ("+", Const::Int(a), Const::Int(b)) => a.checked_add(b).map(Const::Int),
        _ => None,
    }
}

struct Lower<'s> {
    pattern: bool,
    folded: RefCell<HashMap<usize, Option<Const>>>,
    names: Names<'s>,
}

impl<'s> Lower<'s> {
    fn text(&self, n: ts::Node) -> &'s str {
        self.names.text(n)
    }

    fn node(&self, text: &str, n: ts::Node, kids: Vec<Node>) -> Node {
        let mut out = Node::new(Kind::Other, text, start(self.names.src, n), n.end_byte());
        out.kids = kids;
        out
    }

    fn list(&self, text: &str, n: ts::Node, kids: Vec<Node>) -> Node {
        let mut out = self.node(text, n, kids);
        out.kind = Kind::List;
        out
    }

    fn null(&self) -> Node {
        Node::new(Kind::Null, "", 0, 0)
    }

    /// A name that no variable is behind, such as an attribute.
    fn word(&self, n: ts::Node) -> Node {
        let text = self.text(n);
        let node = |kind, text: &str| Node::new(kind, text, n.start_byte(), n.end_byte());
        if self.pattern {
            if text == "DOTS__" || text == "..." {
                return node(Kind::Dots, "");
            }
            if let Some(name) = text.strip_prefix("META__DOTS__") {
                return node(Kind::Dots, &format!("$...{name}"));
            }
            if let Some(name) = text.strip_prefix("META__") {
                return node(Kind::Meta, &format!("${name}"));
            }
        }
        node(Kind::Str, text)
    }

    fn name(&self, n: ts::Node) -> Node {
        let mut out = self.word(n);
        if self.pattern {
            return out;
        }
        let id = self.names.ids.get(&n.start_byte());
        // `self` stands for the object, not the parameter.
        let used = self.text(n) == "self" && id != Some(&n.start_byte());
        out.kind = Kind::Name(match id {
            _ if used => SELF,
            Some(id) => *id,
            None => usize::MAX,
        });
        let all = self.names.imports.get(self.text(n));
        for (at, full) in all.into_iter().flatten() {
            if *at < n.start_byte() {
                let mut full = full.clone();
                // What comes before the last dot stands where the name does.
                if let [dot] = &mut full.kids[..]
                    && let [first, _] = &mut dot.kids[..]
                {
                    (first.start, first.end) = (n.start_byte(), n.end_byte())
                }
                out.kids.push(full)
            }
        }
        for (_, from) in self.names.stars.iter().filter(|s| s.0 < n.start_byte()) {
            let full = format!("{from}.{}", self.text(n));
            out.kids.push(Node::new(Kind::Lit, full, 0, 0))
        }
        self.valued(n, out)
    }

    /// `eval`, remembered for the parts of a long concatenation.
    fn fold(&self, n: ts::Node) -> Option<Const> {
        if n.kind() != "binary_operator" {
            return self.names.eval(n);
        }
        if let Some(known) = self.folded.borrow().get(&n.id()) {
            return known.clone();
        }
        let part = |name| self.fold(n.child_by_field_name(name)?);
        let op = n.child_by_field_name("operator").map_or("", |o| o.kind());
        let out = part("left").and_then(|a| sum(op, a, part("right")?));
        self.folded.borrow_mut().insert(n.id(), out.clone());
        out
    }

    fn valued(&self, n: ts::Node, out: Node) -> Node {
        if self.pattern {
            return out;
        }
        let value = match self.fold(n) {
            Some(Const::Text(t)) => {
                let mut lit = Node::new(Kind::Lit, "", 0, 0);
                let mut text = Node::new(Kind::Str, "", 0, 0);
                (lit.text, text.text) = (t.clone(), t);
                lit.kids.push(text);
                lit
            }
            Some(Const::Some) => {
                let mut lit = Node::new(Kind::Lit, "\0some", 0, 0);
                lit.kids.push(Node::new(Kind::Str, "\0some", 0, 0));
                lit
            }
            Some(Const::Bool(b)) => Node::new(Kind::Bool(b), "", 0, 0),
            _ => return out,
        };
        let mut node = Node::new(Kind::Value, "", out.start, out.end);
        node.kids = vec![value, out];
        node
    }

    fn many(&self, all: Vec<ts::Node>) -> Vec<Node> {
        all.into_iter().map(|k| self.lower(k)).collect()
    }

    fn block(&self, n: ts::Node) -> Node {
        let mut out = Node::new(Kind::List, "block", n.start_byte(), n.end_byte());
        for k in kids(n) {
            self.statement(k, &mut out.kids)
        }
        // `...` and `x` in a pattern's body may go on after `x`.
        let skips = |k: &Node| k.text == "expr" && k.kids[0].kind == Kind::Dots;
        if self.pattern
            && n.kind() == "block"
            && out.kids.first().is_some_and(skips)
            && !out.kids.last().is_some_and(skips)
        {
            out.kids.push(Node::new(Kind::Dots, "", 0, 0))
        }
        out
    }

    fn statement(&self, n: ts::Node, out: &mut Vec<Node>) {
        let field = |name| n.child_by_field_name(name);
        let block = |k: Option<ts::Node>| {
            let mut inner = Node::new(Kind::List, "block", 0, 0);
            if let Some(k) = k {
                inner = self.block(k)
            }
            inner
        };
        match n.kind() {
            "expression_statement" => match kids(n)[..] {
                [k] if matches!(k.kind(), "assignment" | "augmented_assignment") => {
                    self.assignment(k, out)
                }
                [k] => out.push(self.node("expr", n, vec![self.lower(k)])),
                _ => {
                    out.push(self.node("expr", n, vec![self.list("tuple", n, self.many(kids(n)))]))
                }
            },
            "return_statement" => out.push(self.node("return", n, self.many(kids(n)))),
            "if_statement" => {
                let mut chain = vec![(n, field("condition"), field("consequence"))];
                let mut last = None;
                for other in list(n, "alternative") {
                    match other.kind() {
                        "elif_clause" => chain.push((
                            other,
                            other.child_by_field_name("condition"),
                            other.child_by_field_name("consequence"),
                        )),
                        _ => last = other.child_by_field_name("body").map(|b| self.block(b)),
                    }
                }
                for (k, test, body) in chain.into_iter().rev() {
                    let mut parts: Vec<_> = test.map(|t| self.lower(t)).into_iter().collect();
                    parts.push(block(body));
                    parts.extend(last.take());
                    let mut one = self.node("if", k, parts);
                    one.end = n.end_byte();
                    let mut inner = Node::new(Kind::List, "block", k.start_byte(), n.end_byte());
                    inner.kids.push(one);
                    last = Some(inner)
                }
                out.extend(last.into_iter().flat_map(|l| l.kids))
            }
            "decorated_definition" => {
                let mut one = self.definition(inner(n));
                let all = kids(n).into_iter().filter(|k| k.kind() == "decorator");
                let all = all.flat_map(kids).map(|k| self.lower(k)).collect();
                one.kids[0] = self.list("decorators", n, all);
                one.start = n.start_byte();
                out.push(one)
            }
            "function_definition" | "class_definition" => out.push(self.definition(n)),
            "import_statement" | "import_from_statement" | "future_import_statement" => {
                out.push(self.node("import", n, Vec::new()))
            }
            "pass_statement" | "break_statement" | "continue_statement" => {
                out.push(self.node(n.kind(), n, Vec::new()))
            }
            // The blocks in other statements.
            _ => {
                let mut parts = Vec::new();
                for k in kids(n) {
                    match k.kind() {
                        "block" => parts.push(self.block(k)),
                        "else_clause"
                        | "finally_clause"
                        | "except_clause"
                        | "except_group_clause"
                        | "case_clause"
                        | "with_clause"
                        | "with_item" => {
                            let mut inner = Vec::new();
                            self.statement(k, &mut inner);
                            parts.extend(inner)
                        }
                        _ => parts.push(self.lower(k)),
                    }
                }
                out.push(self.node(n.kind(), n, parts))
            }
        }
    }

    fn assignment(&self, n: ts::Node, out: &mut Vec<Node>) {
        let field = |name| n.child_by_field_name(name);
        let (Some(left), Some(right)) = (field("left"), field("right")) else {
            // `x: int`
            return out.push(self.node("declare", n, self.many(kids(n))));
        };
        let kind = match field("operator").map(|o| o.kind()) {
            None => "assign",
            Some("+=") => "update",
            _ => "change",
        };
        if right.kind() == "assignment" {
            // `a = b = c` sets a tuple of both.
            let (mut all, mut value) = (vec![self.lower(left)], right);
            while let ("assignment", Some(left), Some(right)) = (
                value.kind(),
                value.child_by_field_name("left"),
                value.child_by_field_name("right"),
            ) {
                all.push(self.lower(left));
                value = right
            }
            let end = all.last().map_or(0, |k| k.end);
            let mut names = self.list("tuple", n, all);
            names.end = end;
            return out.push(self.node(kind, n, vec![names, self.lower(value)]));
        }
        let value = self.lower(right);
        out.push(self.node(kind, n, vec![self.lower(left), value]));
        // `a, b = c, d` also sets each of them.
        if let (Some(a), Some(b)) = (parts(left), parts(right))
            && a.len() == b.len()
        {
            for (a, b) in a.into_iter().zip(b) {
                out.push(self.node(kind, n, vec![self.lower(a), self.lower(b)]))
            }
        }
    }

    /// Decorators, `async`, name, parameters and body.
    fn definition(&self, n: ts::Node) -> Node {
        let field = |name| n.child_by_field_name(name);
        let mut decorators = Node::new(Kind::List, "decorators", 0, 0);
        decorators.kids = Vec::new();
        let is_async = Node::new(Kind::Bool(token(n, "async").is_some()), "", 0, 0);
        let name = field("name").map_or(self.null(), |k| self.word(k));
        let body = field("body").map_or(self.null(), |b| self.block(b));
        let given = match n.kind() {
            "class_definition" => {
                let all = field("superclasses").map_or(Vec::new(), |k| self.many(kids(k)));
                self.list("params", n, all)
            }
            _ => self.parameters(n),
        };
        let kind = match n.kind() {
            "function_definition" => DEF,
            kind => kind,
        };
        let mut out = self.node(kind, n, vec![decorators, is_async, name, given, body]);
        // It ends with its last statement.
        out.end = field("body").map_or(n.end_byte(), |b| {
            kids(b).last().map_or(b.end_byte(), |k| k.end_byte())
        });
        out
    }

    fn parameters(&self, n: ts::Node) -> Node {
        let mut out = Node::new(Kind::List, "params", 0, 0);
        for (name, p) in params(n) {
            let part = |field| p.child_by_field_name(field).map(|k| self.lower(k));
            let Some(name) = name else {
                out.kids.push(self.node(p.kind(), p, Vec::new()));
                continue;
            };
            let word = self.word(name);
            if word.kind == Kind::Dots {
                out.kids.push(word);
                continue;
            }
            let mut word = word;
            if !self.pattern {
                word = self.name(name);
                word.end = word.start
            }
            let mut parts = vec![word];
            parts.extend(part("type"));
            parts.extend(part("value"));
            let kind = match p.kind() {
                "identifier" => "parameter",
                "typed_parameter" if kids(p)[0].kind() != "identifier" => "splat_parameter",
                kind => kind,
            };
            out.kids.push(self.node(kind, p, parts))
        }
        out
    }

    fn lower(&self, n: ts::Node) -> Node {
        let field = |name| n.child_by_field_name(name);
        let other = || self.node(n.kind(), n, self.many(kids(n)));
        match n.kind() {
            "identifier" => self.name(n),
            "ellipsis" if self.pattern => self.word(n),
            "integer" => {
                let mut out = self.word(n);
                if let Some(value) = number(self.text(n)) {
                    out.text = value.to_string().into()
                }
                out
            }
            "float" | "none" | "ellipsis" => self.word(n),
            "true" | "false" => {
                let kind = Kind::Bool(n.kind() == "true");
                Node::new(kind, "", n.start_byte(), n.end_byte())
            }
            "string" => self.string(n),
            "concatenated_string" => {
                let out = self.node("strings", n, self.many(kids(n)));
                self.valued(n, out)
            }
            "parenthesized_expression" => {
                let Some(k) = kids(n).first().copied() else {
                    return other();
                };
                let mut out = self.lower(k);
                let mut next = (!self.pattern).then_some(&mut out);
                while let Some(node) = next {
                    (node.start, node.end) = (n.start_byte(), n.end_byte());
                    next = node.kids.get_mut(1).filter(|_| node.kind == Kind::Value);
                }
                out
            }
            "list_splat" if splat(n) => self.lower(kids(n)[0]),
            "attribute" => match (field("object"), field("attribute")) {
                (Some(object), Some(name)) => {
                    self.node("dot", n, vec![self.lower(object), self.word(name)])
                }
                _ => other(),
            },
            "subscript" => {
                let mut parts: Vec<_> = field("value").map(|v| self.lower(v)).into_iter().collect();
                let mut at = self.many(list(n, "subscript"));
                if at.len() > 1 {
                    let mut all = self.list("tuple", n, Vec::new());
                    (all.start, all.end) = (at[0].start, at.last().unwrap().end);
                    all.kids = at;
                    at = vec![all]
                }
                parts.extend(at);
                self.node("index", n, parts)
            }
            "slice" => {
                let mut parts = vec![self.null()];
                let mut c = n.walk();
                for k in n.children(&mut c) {
                    match k.kind() {
                        ":" => parts.push(self.null()),
                        _ if k.is_named() && !k.is_extra() => {
                            *parts.last_mut().unwrap() = self.lower(k)
                        }
                        _ => {}
                    }
                }
                self.node("slice", n, parts)
            }
            "class_pattern" => {
                let mut all = kids(n).into_iter();
                let name = all.next().map(|k| match kids(k)[..] {
                    [only] => self.lower(only),
                    _ => path(self.text(k)),
                });
                let args = self.list("args", n, self.many(all.collect()));
                self.node("call", n, name.into_iter().chain([args]).collect())
            }
            "call" => {
                let (Some(target), Some(args)) = (field("function"), field("arguments")) else {
                    return other();
                };
                let deep = self.pattern && self.text(target) == "DEEP__";
                // `f(x for x in y)` has no list around it.
                let all = match args.kind() {
                    "argument_list" => self.many(kids(args)),
                    _ => vec![self.lower(args)],
                };
                if deep {
                    let mut out = self.node("", n, all);
                    out.kind = Kind::Deep;
                    return out;
                }
                let args = self.list("args", args, all);
                self.node("call", n, vec![self.lower(target), args])
            }
            "keyword_argument" => match (field("name"), field("value")) {
                (Some(name), Some(value)) => {
                    self.node("keyword", n, vec![self.word(name), self.lower(value)])
                }
                _ => other(),
            },
            "binary_operator" => {
                let op = field("operator").map_or("", |o| o.kind());
                let parts = [field("left"), field("right")].into_iter().flatten();
                let out = match op {
                    "%" => self.right(n),
                    "+" => self.node("py+", n, self.many(parts.collect())),
                    _ => self.node(op, n, self.many(parts.collect())),
                };
                self.valued(n, out)
            }
            "named_expression" => self.node("assign", n, self.many(kids(n))),
            "lambda" => {
                let body = field("body").map(|b| {
                    let value = self.lower(b);
                    self.node("return", b, vec![value])
                });
                let mut block = self.list("block", n, body.into_iter().collect());
                block.start = field("body").map_or(n.end_byte(), |b| b.start_byte());
                self.node("lambda", n, vec![self.parameters(n), block])
            }
            "list_comprehension" | "set_comprehension" | "dictionary_comprehension" => {
                let text = match n.kind() {
                    "list_comprehension" => "list",
                    "set_comprehension" => "set",
                    _ => "dict",
                };
                self.list(
                    text,
                    n,
                    vec![self.node("comprehension", n, self.many(kids(n)))],
                )
            }
            "boolean_operator" => {
                let op = field("operator").map_or("", |o| o.kind());
                let parts = [field("left"), field("right")].into_iter().flatten();
                let out = self.node(op, n, self.many(parts.collect()));
                self.valued(n, out)
            }
            "comparison_operator" => {
                let mut c = n.walk();
                let ops: Vec<_> = n
                    .children_by_field_name("operators", &mut c)
                    .map(|k| k.kind())
                    .collect();
                // Opengrep drops all but the last two values of `a < b < c`.
                let values = kids(n);
                let skip = values.len().saturating_sub(2);
                let ops = &ops[skip.min(ops.len())..];
                self.node(&ops.join(" "), n, self.many(values[skip..].to_vec()))
            }
            "not_operator" => {
                let value = field("argument").map(|k| self.lower(k));
                let out = self.node("not", n, value.into_iter().collect());
                self.valued(n, out)
            }
            "list" | "tuple" | "expression_list" | "pattern_list" | "tuple_pattern"
            | "list_pattern" | "set" => {
                let text = match n.kind() {
                    "expression_list" | "pattern_list" | "tuple_pattern" => "tuple",
                    "list_pattern" => "list",
                    kind => kind,
                };
                self.list(text, n, self.many(kids(n)))
            }
            "dictionary" => {
                let mut out = self.list("dict", n, Vec::new());
                for k in kids(n) {
                    let key = k.child_by_field_name("key");
                    if self.pattern && key.is_some_and(|k| self.text(k) == "DOTS__") {
                        out.kids.push(Node::new(Kind::Dots, "", 0, 0));
                        continue;
                    }
                    out.kids.push(match k.kind() {
                        "pair" => self.node("entry", k, self.many(kids(k))),
                        _ => self.lower(k),
                    })
                }
                out
            }
            "conditional_expression" => self.node("ternary", n, self.many(kids(n))),
            "assignment" | "augmented_assignment" => {
                let mut inner = Vec::new();
                self.assignment(n, &mut inner);
                inner.into_iter().next().unwrap_or(self.null())
            }
            "type" if kids(n).len() == 1 => self.lower(kids(n)[0]),
            _ => other(),
        }
    }

    /// `a % b % c` as Opengrep reads it, from the right.
    fn right(&self, n: ts::Node) -> Node {
        let (mut all, mut left) = (Vec::new(), n);
        while left.kind() == "binary_operator"
            && left
                .child_by_field_name("operator")
                .is_some_and(|o| o.kind() == "%")
            && let (Some(a), Some(b)) = (
                left.child_by_field_name("left"),
                left.child_by_field_name("right"),
            )
        {
            all.push(b);
            left = a
        }
        let mut out = self.lower(all.remove(0));
        for k in all.into_iter().chain([left]) {
            let k = self.lower(k);
            let mut one = Node::new(Kind::Other, "%", k.start, n.end_byte());
            one.kids = vec![k, out];
            out = one
        }
        out
    }

    fn string(&self, n: ts::Node) -> Node {
        let (text, start) = contents(self.names.src, n);
        let format = token(n, "string_start")
            .is_some_and(|s| self.text(s).to_ascii_lowercase().contains('f'));
        let word = |text: &str| match text {
            "ANY__" => "...".into(),
            _ => text.replace("META__", "$"),
        };
        let values = kids(n).iter().any(|k| k.kind() == "interpolation");
        if !format {
            let mut out = Node::new(Kind::Lit, text, n.start_byte(), n.end_byte());
            out.kids = vec![Node::new(Kind::Str, text, start, start + text.len())];
            if text.contains('\\')
                && let Some(edge) = token(n, "string_start")
                && self.text(edge).contains(['r', 'R'])
            {
                out.kids.push(Node::new(Kind::Str, "raw", 0, 0))
            }
            if self.pattern {
                out.text = word(text).into()
            }
            return out;
        }
        // Text and values in turn.
        let mut out = self.node("template", n, Vec::new());
        let mut at = start;
        let segment = |from: usize, to: usize, all: &mut Vec<Node>| {
            if from >= to {
                return;
            }
            let text = &self.names.src[from..to];
            if self.pattern && text == "..." {
                return all.push(Node::new(Kind::Dots, "", 0, 0));
            }
            let mut lit = Node::new(Kind::Lit, format!("{SEGMENT}{text}"), from, to);
            if self.pattern {
                lit.text = word(text).into()
            }
            lit.kids = vec![Node::new(Kind::Str, text, from, to)];
            all.push(lit)
        };
        for k in kids(n).into_iter().filter(|k| k.kind() == "interpolation") {
            segment(at, k.start_byte(), &mut out.kids);
            at = k.end_byte();
            let mut all = self.many(shown(self.names.src, k));
            for value in all.iter_mut().filter(|v| v.kind == Kind::Lit) {
                value.text = format!("{SEGMENT}{}", &*value.text).into()
            }
            // One that is formatted is a string of its own.
            let plain = kids(k).len() == 1 && token(k, "=").is_none();
            out.kids.push(match all.len() {
                1 if plain => all.remove(0),
                0 => self.node("hidden", k, all),
                _ => self.node("template", k, all),
            })
        }
        segment(at, start + text.len(), &mut out.kids);
        if !self.pattern && !values && !text.is_empty() && !text.contains(['{', '}']) {
            // Without values it is a plain string too.
            let mut lit = Node::new(Kind::Lit, text, 0, 0);
            lit.kids = vec![Node::new(Kind::Str, text, 0, 0)];
            let mut both = Node::new(Kind::Value, "", out.start, out.end);
            both.kids = vec![lit, out];
            return both;
        }
        out
    }
}

/// `a.b.c` as the tree that a pattern would have.
fn path(full: &str) -> Node {
    let mut out: Option<Node> = None;
    for part in full.split('.') {
        let word = Node::new(Kind::Str, part, 0, 0);
        out = Some(match out {
            None => word,
            Some(left) => {
                let mut dot = Node::new(Kind::Other, "dot", 0, 0);
                dot.kids = vec![left, word];
                dot
            }
        })
    }
    out.unwrap_or(Node::new(Kind::Null, "", 0, 0))
}
