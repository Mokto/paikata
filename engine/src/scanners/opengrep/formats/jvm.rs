//! Lowers Java and Kotlin to one tree, so a policy for both languages is a single pattern.
use super::matcher::{Kind, Language, Node, SEGMENT, Text, far};
use super::program::Program;
use program::Build;
use regex::Regex;
use std::{
    collections::{HashMap, HashSet},
    sync::LazyLock,
    time::Instant,
};
use tree_sitter as ts;

pub(super) mod program;

/// Longer strings match only `"..."`.
const MAX_STRING: usize = 4096;
/// Loops nested deeper than this are read once, so that nesting can't multiply the work.
const MAX_LOOPS: usize = 4;

/// Every dotted name in the policies and its prefixes: the imports worth resolving.
static PATHS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    let dotted = Regex::new(r"\b[a-z]\w*(?:\.\w+)+").unwrap();
    let mut out = HashSet::new();
    for path in dotted.find_iter(super::RULES) {
        let path = path.as_str();
        out.extend(path.match_indices('.').map(|(at, _)| &path[..at]));
        out.insert(path);
    }
    out
});

fn grammar(lang: Language) -> ts::Language {
    if lang == Language::Java {
        tree_sitter_java::LANGUAGE.into()
    } else {
        tree_sitter_kt::LANGUAGE.into()
    }
}

/// The source's tree and the position of its first syntax error.
pub(super) fn parse(
    src: &str,
    lang: Language,
    deadline: Instant,
) -> Option<(Node, Option<usize>, Program)> {
    let tree = super::tree(src, &grammar(lang), deadline)?;
    let error = super::error(&tree);
    if error.is_some()
        && let Some(fixed) = repair(src, lang)
    {
        let tree = super::tree(&fixed, &grammar(lang), deadline)?;
        if !tree.root_node().has_error() {
            let (node, program) = lower(&fixed, &tree, lang, false, deadline)?;
            return Some((node, None, program));
        }
    }
    let (node, program) = lower(src, &tree, lang, false, deadline)?;
    Some((node, error, program))
}

/// Valid syntax that the grammars reject, rewritten without moving anything.
fn repair(src: &str, lang: Language) -> Option<String> {
    static VARARGS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"@[\w.]+(\s*\.\.\.)").unwrap());
    static GUARD: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?m)^(\s*)else( if [^\n{}]*->)").unwrap());
    static INLINE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\b(?:no|cross)?inline(\s+va[lr]\b)").unwrap());
    let blank = |text: &str, re: &Regex| {
        re.replace_all(text, |m: &regex::Captures| {
            format!("{}{}", " ".repeat(m[0].len() - m[1].len()), &m[1])
        })
        .into_owned()
    };
    let fixed = if lang == Language::Java {
        blank(src, &VARARGS)
    } else {
        GUARD.replace_all(&blank(src, &INLINE), "${1}null$2").into()
    };
    (fixed != src).then_some(fixed)
}

pub(super) fn pattern(text: &str, lang: Language) -> Option<Node> {
    let text = text.trim();
    let java = lang == Language::Java;
    let name = |c: char| c.is_ascii_uppercase() || c == '_';
    if text.strip_prefix('$').is_some_and(|t| t.chars().all(name)) {
        return Some(Node::new(Kind::Meta, text, 0, 0));
    }
    let method = text.contains(" checkServerTrusted(");
    let annotation = text.starts_with('@');
    let lines = text.lines().map(|l| match l.trim() {
        "..." if java => "DOTS__;",
        "..." => "DOTS__",
        _ => l,
    });
    let mut code = lines.collect::<Vec<_>>().join("\n");
    // A parameter list needs a type for each `...` in it.
    let params = text.starts_with("$RET $M(") || text.starts_with("fun $M(");
    if params {
        let any = if java { "Object DOTS__" } else { "DOTS__: Any" };
        code = code.replacen("(..., ", &format!("({any}, "), 1);
        code = code.replacen(", ...)", &format!(", {any})"), 1);
    }
    if java {
        code = code.replace("{ ... }", "{ ...; }");
        code = code.replace("$...THEN }", "$...THEN; }");
    }
    code = code.replace("\"...\"", "\"ANY__\"").replace("${", "\0{");
    code = code.replace('$', "META__").replace("\0{", "${");
    code = code.replace(
        "...",
        match (method, annotation) {
            (true, _) if java => "Object DOTS__",
            (true, _) => "DOTS__: Any",
            (_, true) => "DOTS__ = 1",
            _ => "DOTS__",
        },
    );
    let statement = text.ends_with([';', '}']) || text.contains('\n');
    let src = match (method, annotation) {
        _ if !java => code,
        _ if method || params => format!("class A {{ {code} }}"),
        (_, true) => format!("{code} class A {{}}"),
        _ if statement => format!("class A {{ void f() {{ {code} }} }}"),
        _ => format!("class A {{ Object f = {code}; }}"),
    };
    let tree = super::tree(&src, &grammar(lang), far())?;
    if tree.root_node().has_error() {
        return None;
    }
    let mut root = lower(&src, &tree, lang, true, far())?.0;
    if !java {
        if root.kids.len() > 1 {
            root.text = "run".into();
            return Some(root);
        }
        let only = root.kids.pop()?;
        return Some(if only.text == "expr" {
            only.kids.into_iter().next()?
        } else {
            only
        });
    }
    let mut class = root.kids.pop()?;
    let mut find = |text: &str| {
        let at = class.kids.iter().position(|k| k.text == text)?;
        Some(class.kids.swap_remove(at))
    };
    if annotation {
        return find("annotations")?.kids.pop();
    }
    let mut member = find("block")?.kids.pop()?;
    if method || params {
        return Some(member);
    }
    if !statement {
        // The field's initial value.
        return member.kids.pop()?.kids.pop();
    }
    let mut block = member.kids.into_iter().find(|k| k.text == "block")?;
    if block.kids.len() > 1 {
        block.text = "run".into();
        return Some(block);
    }
    block.kids.pop()
}

fn lower(
    src: &str,
    tree: &ts::Tree,
    lang: Language,
    pattern: bool,
    deadline: Instant,
) -> Option<(Node, Program)> {
    let root = tree.root_node();
    let mut names = Names {
        src,
        java: lang == Language::Java,
        deadline,
        late: false,
        scopes: vec![Scope::default()],
        ids: HashMap::new(),
        others: HashMap::new(),
        state: State::new(),
        fixed: HashMap::new(),
        sets: HashMap::new(),
        keeps: HashSet::new(),
        finals: HashSet::new(),
        late_sets: State::new(),
        values: HashMap::new(),
        loops: 0,
        first: true,
        frozen: false,
    };
    let mut imports = Imports::default();
    if !pattern {
        // The first pass finds the variables that only ever hold one constant.
        names.visit(root);
        let sets = std::mem::take(&mut names.sets);
        // A `final` or `val` keeps the constant it was declared with.
        names.fixed.retain(|id, _| names.finals.contains(id));
        let single = sets
            .into_iter()
            .filter(|(id, (count, _))| *count == 1 && names.keeps.contains(id))
            .filter_map(|(id, (_, value))| Some((id, value?)));
        for (id, value) in single {
            names.fixed.entry(id).or_insert(value);
        }
        let later = std::mem::take(&mut names.late_sets);
        for id in later.keys().filter(|id| !names.finals.contains(id)) {
            if let Some(value) = names.fixed.remove(id) {
                names.late_sets.insert(*id, value);
            }
        }
        names.first = false;
        names.scopes = vec![Scope::default()];
        names.ids.clear();
        names.values.clear();
        names.others.clear();
        names.state.clear();
        names.visit(root);
        if names.late {
            return None;
        }
        imports.read(src, root);
    }
    let program = match pattern {
        true => Program::new(lang),
        false => Build::run(&names, lang == Language::Java, root),
    };
    let lower = Lower {
        src,
        java: lang == Language::Java,
        pattern,
        names,
        imports,
    };
    let out = lower.block(root, "block");
    (Instant::now() < deadline).then_some((out, program))
}

#[derive(Clone, Debug, PartialEq)]
pub(super) enum Const {
    Text(Text),
    /// Some string.
    Some,
    Bool(bool),
    Int(i64),
    Null,
}

pub(super) type State = HashMap<usize, Const>;

fn either(a: &Const, b: &Const) -> Option<Const> {
    let string = |c: &Const| matches!(c, Const::Text(_) | Const::Some);
    if a == b {
        Some(a.clone())
    } else {
        (string(a) && string(b)).then_some(Const::Some)
    }
}

/// What holds after either of two paths.
pub(super) fn join(a: &State, b: &State) -> State {
    a.iter()
        .filter_map(|(id, x)| Some((*id, either(x, b.get(id)?)?)))
        .collect()
}

#[derive(Default)]
struct Scope<'s> {
    names: HashMap<&'s str, usize>,
    class: bool,
}

/// Which declaration each name refers to, by the name's position, and the constant it holds there.
struct Names<'s> {
    src: &'s str,
    java: bool,
    deadline: Instant,
    late: bool,
    scopes: Vec<Scope<'s>>,
    ids: HashMap<usize, usize>,
    /// Variables declared elsewhere, such as in a superclass.
    others: HashMap<&'s str, usize>,
    state: State,
    /// Variables with one constant value wherever they are used.
    fixed: State,
    /// How often each variable is set, and its last value.
    sets: HashMap<usize, (usize, Option<Const>)>,
    /// Variables that can only be set in one place, and the ones declared so.
    keeps: HashSet<usize>,
    finals: HashSet<usize>,
    /// Constants that a constructor or an initializer sets, which hold only after it.
    late_sets: State,
    values: State,
    loops: usize,
    first: bool,
    /// Whether values aren't followed here, as in an initializer.
    frozen: bool,
}

fn kids<'t>(n: ts::Node<'t>) -> Vec<ts::Node<'t>> {
    let mut c = n.walk();
    n.named_children(&mut c)
        .filter(|k| !k.kind().ends_with("comment"))
        .collect()
}

fn child<'t>(n: ts::Node<'t>, kind: &str) -> Option<ts::Node<'t>> {
    let mut c = n.walk();
    n.children(&mut c).find(|k| k.kind() == kind)
}

/// The node after an anonymous token, such as the value after `=`.
fn child_token<'t>(n: ts::Node<'t>, kind: &str) -> Option<ts::Node<'t>> {
    let mut c = n.walk();
    n.children(&mut c).find(|k| k.kind() == kind)
}

fn after<'t>(n: ts::Node<'t>, token: &str) -> Option<ts::Node<'t>> {
    let mut c = n.walk();
    let mut kids = n.children(&mut c);
    kids.find(|k| k.kind() == token)?;
    kids.find(|k| k.is_named() && !k.kind().ends_with("comment"))
}

/// The declared variables with their names, and the value of each.
fn declared<'t>(n: ts::Node<'t>) -> Vec<(ts::Node<'t>, ts::Node<'t>, Option<ts::Node<'t>>)> {
    if n.kind() == "property_declaration" {
        let Some(var) = child(n, "variable_declaration") else {
            return Vec::new();
        };
        let delegate = || child(n, "property_delegate").and_then(|d| after(d, "by"));
        return match child(var, "simple_identifier") {
            Some(name) => vec![(var, name, after(n, "=").or_else(delegate))],
            None => Vec::new(),
        };
    }
    if n.kind() == "resource" {
        let name = n.child_by_field_name("name");
        return name
            .map(|name| (n, name, n.child_by_field_name("value")))
            .into_iter()
            .collect();
    }
    let mut c = n.walk();
    n.children_by_field_name("declarator", &mut c)
        .filter_map(|d| {
            let name = d.child_by_field_name("name")?;
            Some((d, name, d.child_by_field_name("value")))
        })
        .collect()
}

fn has_modifier(n: ts::Node, wanted: &[&str]) -> bool {
    child(n, "modifiers").is_some_and(|m| {
        let mut c = m.walk();
        m.children(&mut c).any(|k| wanted.contains(&k.kind()))
    })
}

fn is_class(kind: &str) -> bool {
    matches!(
        kind,
        "class_body"
            | "enum_body"
            | "enum_class_body"
            | "interface_body"
            | "annotation_type_body"
            | "source_file"
    )
}

impl<'s> Names<'s> {
    fn text(&self, n: ts::Node) -> &'s str {
        &self.src[n.byte_range()]
    }

    fn define(&mut self, name: ts::Node) {
        let id = name.start_byte();
        let text = self.text(name);
        self.scopes.last_mut().unwrap().names.insert(text, id);
        self.ids.insert(id, id);
    }

    fn find(&self, name: &str, field: bool) -> Option<usize> {
        let mut scopes = self.scopes.iter().rev().filter(|s| s.class || !field);
        scopes.find_map(|s| s.names.get(name)).copied()
    }

    /// The variable an expression names, resolved where it stands.
    fn variable(&mut self, n: ts::Node, create: bool) -> Option<usize> {
        let (name, field) = self.named(n)?;
        let text = self.text(name);
        if let Some(id) = self.find(text, field) {
            return Some(id);
        }
        if field {
            return None;
        }
        // Ids of declared names are offsets into the source.
        let next = usize::MAX - self.others.len();
        if create {
            return Some(*self.others.entry(text).or_insert(next));
        }
        self.others.get(text).copied()
    }

    /// The name in `x` or `this.x`, and whether it can only be a field.
    fn named<'t>(&self, n: ts::Node<'t>) -> Option<(ts::Node<'t>, bool)> {
        match n.kind() {
            "identifier" | "simple_identifier" => Some((n, false)),
            "directly_assignable_expression" if n.named_child_count() == 1 => {
                self.named(n.named_child(0)?)
            }
            "parenthesized_expression" => self.named(n.named_child(0)?),
            "field_access" | "navigation_expression" | "directly_assignable_expression" => {
                let object = n.named_child(0)?;
                if self.text(object) != "this" || kids(n).len() > 2 {
                    return None;
                }
                Some((*member(n)?.first()?, true))
            }
            _ => None,
        }
    }

    fn set(&mut self, id: usize, value: Option<Const>) {
        let entry = self.sets.entry(id).or_default();
        *entry = (entry.0 + 1, value.clone());
        match value {
            Some(value) => self.state.insert(id, value),
            None => self.state.remove(&id),
        };
    }

    /// The constant an expression that was already visited evaluates to.
    fn eval(&self, n: ts::Node) -> Option<Const> {
        self.value(n, false)
    }

    /// A stored string isn't followed through a number added to it.
    fn value(&self, n: ts::Node, stored: bool) -> Option<Const> {
        let text = |s: String| {
            Some(if s.len() > MAX_STRING {
                Const::Some
            } else {
                Const::Text(s.into())
            })
        };
        let bool = |n| match self.value(n, stored)? {
            Const::Bool(b) => Some(b),
            _ => None,
        };
        match n.kind() {
            "string_literal" if self.java => text(inner(self.text(n)).0.into()),
            "string_literal" => {
                let mut out = String::new();
                let mut some = false;
                for k in kids(n) {
                    match k.kind() {
                        "string_content" | "character_escape_seq" => out += self.text(k),
                        "interpolated_identifier" | "interpolated_expression" => {
                            match self.value(k, stored)? {
                                Const::Text(t) => out += &t,
                                Const::Some => some = true,
                                _ => return None,
                            }
                        }
                        _ => {}
                    }
                    if out.len() > MAX_STRING {
                        some = true;
                        out.clear();
                    }
                }
                if some { Some(Const::Some) } else { text(out) }
            }
            "interpolated_expression" => self.value(n.named_child(0)?, stored),
            "decimal_integer_literal" | "integer_literal" => {
                self.text(n).parse().ok().map(Const::Int)
            }
            "null_literal" | "null" => Some(Const::Null),
            "true" => Some(Const::Bool(true)),
            "false" => Some(Const::Bool(false)),
            "boolean_literal" => Some(Const::Bool(self.text(n) == "true")),
            "identifier"
            | "simple_identifier"
            | "interpolated_identifier"
            | "field_access"
            | "navigation_expression" => self.values.get(&key(n)).cloned(),
            "parenthesized_expression" => self.value(kids(n).first().copied()?, stored),
            "unary_expression" | "prefix_expression" if self.text(n).starts_with('-') => {
                match self.value(kids(n).pop()?, stored)? {
                    Const::Int(i) => i.checked_neg().map(Const::Int),
                    _ => None,
                }
            }
            "unary_expression" | "prefix_expression" if self.text(n).starts_with('!') => {
                Some(Const::Bool(!bool(kids(n).pop()?)?))
            }
            "conjunction_expression" | "disjunction_expression" => {
                let [a, b] = kids(n)[..] else { return None };
                let (a, b) = (bool(a)?, bool(b)?);
                let and = n.kind().starts_with("con");
                Some(Const::Bool(if and { a && b } else { a || b }))
            }
            "binary_expression" | "additive_expression" => {
                let mut left = n;
                let mut rest = Vec::new();
                // A long concatenation nests to the left.
                while left.kind() == n.kind() {
                    let [a, b] = kids(left)[..] else { return None };
                    rest.push((left.child(1)?.kind(), b));
                    left = a;
                }
                let mut out = self.value(left, stored)?;
                for (op, right) in rest.into_iter().rev() {
                    out = match (op, out, self.value(right, stored)?) {
                        ("&&", Const::Bool(a), Const::Bool(b)) => Const::Bool(a && b),
                        ("||", Const::Bool(a), Const::Bool(b)) => Const::Bool(a || b),
                        (op, a, b) => {
                            if stored
                                && matches!((&a, &b), (Const::Text(_) | Const::Some, Const::Int(_)))
                            {
                                return None;
                            }
                            self.sum(op, a, b)?
                        }
                    };
                }
                Some(out)
            }
            "ternary_expression" => either(
                &self.value(n.child_by_field_name("consequence")?, stored)?,
                &self.value(n.child_by_field_name("alternative")?, stored)?,
            ),
            "method_invocation" => {
                let object = n.child_by_field_name("object")?;
                let format = self.text(object) == "String"
                    && self.text(n.child_by_field_name("name")?) == "format";
                let args = kids(n.child_by_field_name("arguments")?);
                (format
                    && !args.is_empty()
                    && args.iter().all(|a| self.value(*a, stored).is_some()))
                .then_some(Const::Some)
            }
            _ => None,
        }
    }

    fn sum(&self, op: &str, a: Const, b: Const) -> Option<Const> {
        let b = match (&a, b) {
            (Const::Int(a), Const::Int(b)) if self.java => {
                return (op == "+").then(|| a.checked_add(b).map(Const::Int))?;
            }
            (_, Const::Int(b)) if self.java => Const::Text(b.to_string().into()),
            (_, b) => b,
        };
        match (op, a, b) {
            ("+", Const::Text(a), Const::Text(b)) if a.len() + b.len() <= MAX_STRING => {
                Some(Const::Text([&*a, &*b].concat().into()))
            }
            ("+", Const::Text(_) | Const::Some, Const::Text(_) | Const::Some) => Some(Const::Some),
            _ => None,
        }
    }

    /// Like `eval`, for a value that is stored: Kotlin's `if` and `when` set it on each path.
    fn stored(&self, n: ts::Node) -> Option<Const> {
        let bodies: Vec<_> = match n.kind() {
            "if_expression" => {
                n.child_by_field_name("alternative")?;
                kids(n)
            }
            "when_expression" => {
                let entries = kids(n).into_iter().filter(|k| k.kind() == "when_entry");
                entries
                    .filter_map(|e| child(e, "control_structure_body"))
                    .collect()
            }
            _ => return self.value(n, true),
        };
        let mut out: Option<Const> = None;
        for body in bodies
            .iter()
            .filter(|k| k.kind() == "control_structure_body")
        {
            let mut last = kids(*body).pop()?;
            if last.kind() == "statements" {
                last = kids(last).pop()?;
            }
            let value = self.stored(last)?;
            out = Some(match out {
                Some(out) => either(&out, &value)?,
                None => value,
            });
        }
        out
    }

    fn all(&mut self, n: ts::Node) {
        for k in kids(n) {
            self.visit(k)
        }
    }

    fn scoped(&mut self, n: ts::Node) {
        self.scopes.push(Scope::default());
        self.all(n);
        self.scopes.pop();
    }

    /// Visits an `if` branch, which keeps its names to itself.
    fn branch(&mut self, n: ts::Node) -> Option<State> {
        self.scopes.push(Scope::default());
        let after = self.path(n);
        self.scopes.pop();
        after
    }

    /// Visits a path and returns what holds after it, unless it leaves.
    fn path(&mut self, n: ts::Node) -> Option<State> {
        self.visit(n);
        let leaves = |k: &ts::Node| {
            matches!(
                k.kind(),
                "return_statement"
                    | "break_statement"
                    | "continue_statement"
                    | "throw_statement"
                    | "yield_statement"
                    | "jump_expression"
            )
        };
        let mut body = kids(n);
        if let [only] = body[..]
            && only.kind() == "statements"
        {
            body = kids(only);
        }
        (!leaves(&n) && !body.iter().any(leaves)).then(|| self.state.clone())
    }

    /// Visits the paths of a statement that all start from here.
    fn paths(&mut self, bodies: &[ts::Node], skip: bool) {
        let before = self.state.clone();
        let mut after = skip.then(|| before.clone());
        for body in bodies {
            self.state = before.clone();
            if let Some(end) = self.branch(*body) {
                after = Some(after.map_or_else(|| end.clone(), |a| join(&a, &end)));
            }
        }
        self.state = after.unwrap_or(before);
    }

    fn visit(&mut self, n: ts::Node) {
        let kind = n.kind();
        // Each path and loop copies the state.
        let copies = kind.starts_with("if_")
            || kind.starts_with("switch_")
            || kind.starts_with("when_")
            || kind.starts_with("try_")
            || kind.starts_with("lambda_")
            || kind.contains("for_")
            || kind.starts_with("while_");
        self.late |= copies && Instant::now() >= self.deadline;
        if self.late {
            return;
        }
        match kind {
            "identifier" | "simple_identifier" | "interpolated_identifier" => {
                let text = self.text(n);
                let found = self.find(text, false);
                if let Some(id) = found {
                    self.ids.entry(n.start_byte()).or_insert(id);
                }
                self.record(n, found.or_else(|| self.others.get(text).copied()));
            }
            "field_access" | "navigation_expression" => {
                if let Some(object) = n.named_child(0) {
                    self.visit(object)
                }
                let id = self.variable(n, false);
                self.record(n, id);
            }
            "field_declaration"
            | "local_variable_declaration"
            | "constant_declaration"
            | "resource"
            | "property_declaration" => self.declaration(n),
            "formal_parameter"
            | "spread_parameter"
            | "catch_formal_parameter"
            | "class_parameter"
            | "parameter"
            | "variable_declaration"
            | "parameter_with_optional_type" => {
                let name = n
                    .child_by_field_name("name")
                    .or_else(|| child(n, "simple_identifier"))
                    .or_else(|| child(n, "variable_declarator")?.child_by_field_name("name"));
                for k in kids(n).into_iter().filter(|k| Some(*k) != name) {
                    self.visit(k)
                }
                if let Some(name) = name {
                    self.define(name)
                }
            }
            "assignment_expression" | "assignment" => self.assignment(n),
            "update_expression" | "postfix_expression" => {
                self.all(n);
                let set = self.text(n).ends_with(['+', '-']) || kind.starts_with("update");
                if let Some(id) = kids(n).first().and_then(|k| self.variable(*k, false))
                    && set
                {
                    let step = if self.text(n).contains("++") { 1 } else { -1 };
                    let value = match self.state.get(&id) {
                        Some(Const::Int(i)) => i.checked_add(step).map(Const::Int),
                        _ => None,
                    };
                    self.set(id, value)
                }
            }
            "expression_statement" => {
                self.all(n);
                if let Some(call) = n.named_child(0) {
                    self.forget(call)
                }
            }
            "statements" | "source_file" => {
                for k in kids(n) {
                    self.visit(k);
                    self.forget(k)
                }
            }
            _ if is_class(kind) => {
                self.scopes.push(Scope {
                    class: true,
                    ..Default::default()
                });
                let outer = std::mem::take(&mut self.state);
                let members = kids(n).into_iter().flat_map(|k| {
                    if k.kind() == "enum_body_declarations" {
                        kids(k)
                    } else {
                        vec![k]
                    }
                });
                let members: Vec<_> = members.collect();
                for (_, name, _) in members
                    .iter()
                    .filter(|k| !k.kind().starts_with("local"))
                    .flat_map(|k| declared(*k))
                {
                    self.define(name)
                }
                let frozen = std::mem::replace(&mut self.frozen, true);
                for k in members {
                    self.visit(k);
                    self.state.clear();
                }
                self.frozen = frozen;
                self.state = outer;
                self.scopes.pop();
            }
            "method_declaration"
            | "constructor_declaration"
            | "compact_constructor_declaration"
            | "secondary_constructor"
            | "function_declaration"
            | "static_initializer"
            | "anonymous_initializer" => {
                // A Kotlin function in a function sees its variables.
                let local = kind == "function_declaration"
                    && n.parent().is_some_and(|p| p.kind() == "statements");
                let outer = (self.state.clone(), self.frozen);
                if !local {
                    self.state.clear();
                }
                self.frozen = kind.ends_with("initializer");
                self.scoped(n);
                if local {
                    self.state = join(&outer.0, &self.state);
                } else {
                    self.state = outer.0;
                }
                self.frozen = outer.1;
            }
            "if_statement" | "if_expression" => {
                self.scopes.push(Scope::default());
                if let Some(c) = n.child_by_field_name("condition") {
                    self.visit(c)
                }
                let mut bodies = Vec::new();
                bodies.extend(n.child_by_field_name("consequence"));
                let other = n.child_by_field_name("alternative");
                bodies.extend(other);
                self.paths(&bodies, other.is_none());
                self.scopes.pop();
            }
            "switch_expression" | "when_expression" => self.switch(n),
            "while_statement" | "for_statement" | "enhanced_for_statement" => self.repeat(n),
            "do_statement" | "do_while_statement" => {
                let before = std::mem::take(&mut self.sets);
                self.all(n);
                let inside = std::mem::replace(&mut self.sets, before);
                self.state.retain(|id, _| inside.contains_key(id));
                for (id, (count, value)) in inside {
                    let entry = self.sets.entry(id).or_default();
                    *entry = (entry.0 + count, value);
                }
            }
            "try_statement" | "try_with_resources_statement" | "try_expression" => {
                let before = self.state.clone();
                let (mut catches, mut last, mut left) = (Vec::new(), Vec::new(), false);
                for k in kids(n) {
                    match k.kind() {
                        "catch_clause" | "catch_block" => catches.push(k),
                        "finally_clause" | "finally_block" => last.push(k),
                        "block" | "statements" => left = self.path(k).is_none(),
                        _ => self.visit(k),
                    }
                }
                let tried = self.state.clone();
                let mut after = (!left).then(|| tried.clone());
                for k in catches {
                    self.state = join(&before, &tried);
                    let body = k
                        .child_by_field_name("body")
                        .or_else(|| child(k, "statements"));
                    for k in kids(k).into_iter().filter(|k| Some(*k) != body) {
                        self.visit(k)
                    }
                    let end = match body {
                        Some(body) => self.path(body),
                        None => Some(self.state.clone()),
                    };
                    if let Some(end) = end {
                        after = Some(after.map_or_else(|| end.clone(), |a| join(&a, &end)));
                    }
                }
                self.state = after.unwrap_or(tried);
                for k in last {
                    self.visit(k)
                }
            }
            "lambda_expression" | "lambda_literal" | "anonymous_function" => {
                let before = self.state.clone();
                let frozen = std::mem::take(&mut self.frozen);
                self.scopes.push(Scope::default());
                if let Some(p) = n
                    .child_by_field_name("parameters")
                    .filter(|p| p.kind() == "identifier")
                {
                    self.define(p)
                } else if let Some(p) = child(n, "inferred_parameters") {
                    kids(p).into_iter().for_each(|p| self.define(p))
                }
                self.all(n);
                self.scopes.pop();
                self.frozen = frozen;
                self.state = join(&before, &self.state);
            }
            "class_declaration" | "object_declaration" | "enum_declaration"
            | "record_declaration" => self.scoped(n),
            "getter"
            | "setter"
            | "import_declaration"
            | "import_list"
            | "package_header"
            | "package_declaration" => {}
            _ => self.all(n),
        }
    }

    fn record(&mut self, n: ts::Node, id: Option<usize>) {
        let value = id.as_ref().and_then(|id| {
            let state = || self.state.get(id).filter(|_| !self.frozen);
            self.fixed.get(id).or_else(state)
        });
        match value.cloned() {
            Some(value) => self.values.insert(key(n), value),
            None => self.values.remove(&key(n)),
        };
    }

    fn declaration(&mut self, n: ts::Node) {
        let kind = n.kind();
        let field = n.parent().is_some_and(|p| {
            is_class(p.kind()) && p.kind() != "source_file" || p.kind() == "enum_body_declarations"
        });
        let finals = if kind == "property_declaration" {
            child(n, "binding_pattern_kind").is_some_and(|k| self.text(k) == "val")
        } else {
            has_modifier(n, &["final"])
        };
        let keeps = finals || self.java && field && has_modifier(n, &["private"]);
        let vars = declared(n);
        let names: Vec<_> = vars.iter().map(|(_, name, _)| *name).collect();
        for k in kids(n) {
            if k.kind() == "variable_declaration" || k.kind() == "multi_variable_declaration" {
                if vars.is_empty() {
                    self.visit(k)
                }
            } else if k.kind() == "variable_declarator" {
                if let Some(value) = k.child_by_field_name("value") {
                    self.visit(value)
                }
            } else if !names.contains(&k) {
                self.visit(k)
            }
        }
        let values: Vec<_> = vars
            .iter()
            .map(|v| {
                (
                    v.2.and_then(|v| self.stored(v)),
                    v.2.and_then(|v| self.eval(v)),
                )
            })
            .collect();
        for ((_, name, init), (value, whole)) in vars.into_iter().zip(values) {
            self.define(name);
            let id = name.start_byte();
            if keeps {
                self.keeps.insert(id);
            }
            if init.is_some() {
                if finals {
                    self.finals.insert(id);
                }
                if keeps
                    && self.first
                    && let Some(whole) = whole
                {
                    self.fixed.entry(id).or_insert(whole);
                }
                self.set(id, value)
            } else {
                self.state.remove(&id);
            }
        }
    }

    fn assignment(&mut self, n: ts::Node) {
        let (Some(left), Some(right)) = (n.named_child(0), kids(n).pop()) else {
            return;
        };
        self.visit(right);
        self.visit(left);
        let op = n.child(1).map_or("", |o| o.kind());
        let Some(id) = self.variable(left, true) else {
            // Setting a part changes the whole.
            if let Some(base) = base(left)
                && let Some(id) = self.variable(base, false)
            {
                self.state.remove(&id);
            }
            return;
        };
        let value = match op {
            "=" => self.stored(right),
            "+=" => self
                .state
                .get(&id)
                .cloned()
                .and_then(|a| self.sum("+", a, self.value(right, true)?)),
            _ => None,
        };
        if self.named(left).is_some_and(|l| l.1) {
            // Opengrep doesn't follow `this.x = y`.
            let entry = self.sets.entry(id).or_default();
            *entry = (entry.0 + 1, value);
        } else {
            self.set(id, value);
        }
        // Only a constructor or an initializer gives a field its one value.
        if self.java && self.keeps.contains(&id) {
            let mut up = n.parent();
            let mut nested = 0;
            while let Some(p) = up {
                match p.kind() {
                    "constructor_declaration" | "static_initializer" => break,
                    "block" | "expression_statement" | "constructor_body" | "class_body" => {}
                    _ => nested += 1,
                }
                up = p.parent();
            }
            if nested > 0 || up.is_none() {
                self.sets.entry(id).or_default().0 += 1;
            } else if self.first {
                self.late_sets.insert(id, Const::Some);
            } else if let Some(value) = self.late_sets.get(&id) {
                self.fixed.insert(id, value.clone());
            }
        } else if !self.java && self.keeps.contains(&id) {
            self.sets.entry(id).or_default().0 += 1;
        }
    }

    /// A method called for its effect may change the variable it is called on.
    fn forget(&mut self, call: ts::Node) {
        let object = match call.kind() {
            "method_invocation" => call.child_by_field_name("object"),
            "call_expression" => call
                .named_child(0)
                .filter(|f| f.kind() == "navigation_expression")
                .and_then(|f| f.named_child(0)),
            _ => None,
        };
        let Some(mut object) = object else { return };
        while let "field_access" | "navigation_expression" | "parenthesized_expression" =
            object.kind()
        {
            if self.named(object).is_some() {
                break;
            }
            let Some(next) = object.named_child(0) else {
                return;
            };
            object = next;
        }
        if let Some(id) = self.variable(object, false) {
            self.state.remove(&id);
        }
    }

    fn switch(&mut self, n: ts::Node) {
        let (mut cases, mut rest) = (Vec::new(), false);
        for k in kids(n) {
            match k.kind() {
                "switch_block" => cases = kids(k),
                "when_entry" => cases.push(k),
                _ => self.visit(k),
            }
        }
        for case in &cases {
            let label = child(*case, "switch_label").unwrap_or(*case);
            rest |= label
                .child(0)
                .is_some_and(|k| matches!(k.kind(), "default" | "else"));
        }
        let before = self.state.clone();
        let mut after = (!rest).then(|| before.clone());
        for case in cases {
            self.state = before.clone();
            let mut end = Some(());
            for k in kids(case) {
                if matches!(k.kind(), "block" | "control_structure_body") {
                    end = self.path(k).map(|_| ());
                } else {
                    self.visit(k)
                }
                if matches!(k.kind(), "return_statement" | "throw_statement") {
                    end = None;
                }
            }
            if end.is_some() {
                after = Some(match after {
                    Some(after) => join(&after, &self.state),
                    None => self.state.clone(),
                });
            }
        }
        self.state = after.unwrap_or(before);
    }

    fn repeat(&mut self, n: ts::Node) {
        let body = n
            .child_by_field_name("body")
            .or_else(|| child(n, "control_structure_body"));
        for k in kids(n) {
            let name = n.child_by_field_name("name") == Some(k);
            if name && n.kind() == "enhanced_for_statement" {
                self.define(k)
            } else if Some(k) != body {
                self.visit(k)
            }
        }
        if let Some(body) = body {
            let before = std::mem::take(&mut self.state);
            self.loops += 1;
            self.path(body);
            let once = join(&before, &self.state);
            // A second pass sees what the first one set.
            if !once.is_empty() && self.loops <= MAX_LOOPS {
                self.state = once.clone();
                let sets = self.sets.clone();
                self.path(body);
                self.sets = sets;
            }
            self.loops -= 1;
            self.state = join(&before, &self.state);
        }
    }
}

/// Where a name's constant is kept. A field access ends at its name, a variable starts at it.
fn key(n: ts::Node) -> usize {
    match n.kind() {
        "field_access" | "navigation_expression" => member(n)
            .and_then(|m| m.first().map(|m| m.start_byte()))
            .unwrap_or(n.start_byte()),
        _ => n.start_byte(),
    }
}

fn navigation(suffix: ts::Node) -> &'static str {
    match suffix.child(0).map_or("", |k| k.kind()) {
        "?." => "safe",
        "::" => "callable_reference",
        _ => "dot",
    }
}

/// The member that `a.b` or `a?.b` names.
fn member(n: ts::Node) -> Option<Vec<ts::Node>> {
    if let Some(field) = n.child_by_field_name("field") {
        return Some(vec![field]);
    }
    Some(kids(child(n, "navigation_suffix")?))
}

/// The variable whose part an assignment changes.
fn base(mut n: ts::Node) -> Option<ts::Node> {
    loop {
        n = match n.kind() {
            "identifier" | "simple_identifier" => return Some(n),
            "field_access"
            | "array_access"
            | "navigation_expression"
            | "indexing_expression"
            | "directly_assignable_expression"
            | "parenthesized_expression" => n.named_child(0)?,
            _ => return None,
        }
    }
}

/// A string literal's contents and where they start in it.
fn inner(text: &str) -> (&str, usize) {
    let quote = if text.len() >= 6 && text.ends_with("\"\"\"") {
        "\"\"\""
    } else {
        "\""
    };
    let start = text.find(quote).map_or(0, |at| at + quote.len());
    let end = text.len().saturating_sub(quote.len()).max(start);
    (&text[start..end], start)
}

#[derive(Default)]
struct Imports<'s> {
    named: HashMap<&'s str, String>,
    packages: Vec<String>,
}

impl<'s> Imports<'s> {
    fn read(&mut self, src: &'s str, root: ts::Node) {
        let mut packages = HashSet::new();
        let list = child(root, "import_list");
        for n in kids(root)
            .into_iter()
            .chain(list.into_iter().flat_map(kids))
        {
            let Some(path) = child(n, "scoped_identifier").or_else(|| child(n, "identifier"))
            else {
                continue;
            };
            let full: String = src[path.byte_range()].split_whitespace().collect();
            match n.kind() {
                "import_declaration" | "import_header" => {}
                _ => continue,
            }
            if child(n, "asterisk")
                .or(child(n, "wildcard_import"))
                .is_some()
            {
                if PATHS.contains(&full[..]) {
                    packages.insert(full);
                }
                continue;
            }
            let last = kids(path).pop().unwrap_or(path);
            let alias = child(n, "import_alias").and_then(|a| kids(a).pop());
            self.named
                .insert(&src[alias.unwrap_or(last).byte_range()], full);
        }
        self.packages.extend(packages);
    }

    /// The full names that `name` can stand for, if a policy uses them.
    fn resolve(&self, name: &str) -> Vec<String> {
        if let Some(path) = self.named.get(name) {
            let used = path.contains('.') && PATHS.contains(&path[..]);
            return used.then(|| path.clone()).into_iter().collect();
        }
        let full = self.packages.iter().map(|p| format!("{p}.{name}"));
        full.filter(|p| PATHS.contains(&p[..])).collect()
    }
}

struct Lower<'s> {
    src: &'s str,
    java: bool,
    pattern: bool,
    names: Names<'s>,
    imports: Imports<'s>,
}

impl<'s> Lower<'s> {
    fn text(&self, n: ts::Node) -> &'s str {
        &self.src[n.byte_range()]
    }

    fn node(&self, text: &str, n: ts::Node, kids: Vec<Node>) -> Node {
        let mut out = Node::new(Kind::Other, text, n.start_byte(), n.end_byte());
        out.kids = kids;
        out
    }

    fn list(&self, text: &str, n: ts::Node, kids: Vec<Node>) -> Node {
        let mut out = self.node(text, n, kids);
        out.kind = Kind::List;
        out
    }

    fn word(&self, n: ts::Node) -> Node {
        let t = self.text(n);
        let node = |kind, text: &str| Node::new(kind, text, n.start_byte(), n.end_byte());
        if self.pattern {
            if t == "DOTS__" {
                return node(Kind::Dots, "");
            }
            if let Some(m) = t.strip_prefix("META__DOTS__") {
                return node(Kind::Dots, &format!("$...{m}"));
            }
            if let Some(m) = t.strip_prefix("META__") {
                return node(Kind::Meta, &format!("${m}"));
            }
        }
        node(Kind::Str, t)
    }

    /// A name that may be a variable or an imported one.
    fn name(&self, n: ts::Node) -> Node {
        let mut out = self.word(n);
        if self.pattern || out.kind != Kind::Str {
            return out;
        }
        let id = self.names.ids.get(&n.start_byte()).copied();
        out.kind = Kind::Name(id.unwrap_or(usize::MAX));
        if id.is_none() {
            let paths = self.imports.resolve(&out.text).into_iter();
            out.kids = paths.map(|p| Node::new(Kind::Str, p, 0, 0)).collect();
        }
        out
    }

    /// The statements in a body, which may be a single one without braces.
    fn block(&self, n: ts::Node, text: &str) -> Node {
        let mut out = self.body(n, text);
        // `if (a) $B` stands for any body.
        if self.pattern
            && text == "block"
            && !self.text(n).starts_with('{')
            && let [only] = &out.kids[..]
            && only.text == "expr"
            && only.kids[0].kind == Kind::Meta
        {
            return only.kids[0].clone();
        }
        // In Kotlin, `{ ... x }` may go on after `x`.
        let skips = |k: &Node| k.text == "expr" && k.kids[0].kind == Kind::Dots;
        if self.pattern
            && !self.java
            && text == "block"
            && out.kids.iter().any(skips)
            && !out.kids.last().is_some_and(skips)
            && self.text(n).starts_with('{')
        {
            out.kids.push(Node::new(Kind::Dots, "", 0, 0))
        }
        out
    }

    fn body(&self, n: ts::Node, text: &str) -> Node {
        let mut out = self.list(text, n, Vec::new());
        let whole = matches!(
            n.kind(),
            "program"
                | "source_file"
                | "statements"
                | "block"
                | "constructor_body"
                | "function_body"
                | "control_structure_body"
                | "switch_block_statement_group"
                | "switch_rule"
                | "enum_body_declarations"
        ) || is_class(n.kind());
        if whole {
            for k in kids(n) {
                if k.kind() == "statements" || k.kind() == "enum_body_declarations" {
                    out.kids.extend(self.block(k, text).kids)
                } else {
                    self.statement(k, &mut out.kids)
                }
            }
            if self.java && n.kind() == "block" && child(n, ";").is_some() {
                out.kids.push(self.node("empty", n, Vec::new()))
            }
        } else {
            self.statement(n, &mut out.kids)
        }
        out
    }

    fn statement(&self, n: ts::Node, out: &mut Vec<Node>) {
        match n.kind() {
            "expression_statement" => {
                let kids = kids(n).into_iter().map(|k| self.lower(k)).collect();
                out.push(self.node("expr", n, kids))
            }
            "return_statement" | "yield_statement" => {
                let value = kids(n).pop();
                let mut node = self.node(
                    "return",
                    n,
                    value.map(|v| self.lower(v)).into_iter().collect(),
                );
                node.end = value.map_or(n.start_byte() + 6, |v| v.end_byte());
                out.push(node)
            }
            "local_variable_declaration"
            | "field_declaration"
            | "constant_declaration"
            | "resource"
            | "property_declaration" => self.variables(n, out),
            "switch_label"
            | "getter"
            | "setter"
            | "package_declaration"
            | "import_declaration"
            | "package_header"
            | "import_list" => {}
            _ if self.java => out.push(self.lower(n)),
            "while_statement"
            | "for_statement"
            | "do_while_statement"
            | "function_declaration"
            | "class_declaration"
            | "object_declaration"
            | "companion_object"
            | "secondary_constructor"
            | "anonymous_initializer"
            | "enum_entry" => out.push(self.lower(n)),
            _ => out.push(self.node("expr", n, vec![self.lower(n)])),
        }
    }

    fn variables(&self, n: ts::Node, out: &mut Vec<Node>) {
        let vars = declared(n);
        let (mods, notes) = self.modifiers(n);
        let kotlin = n.kind() == "property_declaration";
        if vars.is_empty() {
            return out.push(self.other(n));
        }
        let count = vars.len();
        for (i, (var, name, value)) in vars.into_iter().enumerate() {
            let mut mods = mods.clone();
            let ty = if kotlin {
                if let Some(k) = child(n, "binding_pattern_kind") {
                    mods.kids.push(self.word(k))
                }
                kids(var)
                    .into_iter()
                    .find(|k| k.kind() != "simple_identifier")
            } else {
                n.child_by_field_name("type")
            };
            let ty = ty.map_or(Node::new(Kind::Null, "", 0, 0), |t| {
                let mut out = self.word(t);
                out.kids = self.notes(t);
                out
            });
            let mut set = self.node("assign", name, vec![self.name(name)]);
            if let Some(value) = value {
                set.end = value.end_byte();
                set.kids.push(self.lower(value));
            } else {
                set.text = "declare".into();
            }
            let mut node = self.node("variable", n, vec![mods, ty]);
            if i == 0 {
                node.kids.extend(notes.clone());
            }
            node.kids.push(set);
            // Only a local variable's last name takes the semicolon.
            if !kotlin && (i + 1 < count || n.kind() != "local_variable_declaration") {
                node.end = var.end_byte();
            }
            out.push(node)
        }
    }

    /// The modifiers of a declaration, and its annotations if it has any.
    fn modifiers(&self, n: ts::Node) -> (Node, Option<Node>) {
        let mut mods = self.list("mods", n, Vec::new());
        let mut notes = self.list("annotations", n, Vec::new());
        for m in [child(n, "modifiers"), child(n, "parameter_modifiers")]
            .into_iter()
            .flatten()
        {
            let mut c = m.walk();
            for k in m.children(&mut c) {
                if k.kind().ends_with("annotation") {
                    notes.kids.push(self.lower(k))
                } else if !k.kind().ends_with("comment") {
                    mods.kids.push(self.word(k))
                }
            }
        }
        let any = !notes.kids.is_empty();
        (mods, any.then_some(notes))
    }

    /// The annotations inside a type.
    fn notes(&self, n: ts::Node) -> Vec<Node> {
        if n.kind().ends_with("annotation") {
            return if self.java {
                vec![]
            } else {
                vec![self.lower(n)]
            };
        }
        kids(n).into_iter().flat_map(|k| self.notes(k)).collect()
    }

    fn function(&self, n: ts::Node) -> Node {
        let (mods, notes) = self.modifiers(n);
        let name = n
            .child_by_field_name("name")
            .or_else(|| child(n, "simple_identifier"));
        let list = n
            .child_by_field_name("parameters")
            .or_else(|| child(n, "function_value_parameters"));
        let method = name.is_some_and(|n| self.text(n) == "checkServerTrusted");
        let ty = n
            .child_by_field_name("type")
            .map_or(Node::new(Kind::Null, "", 0, 0), |t| self.word(t));
        let mut params = self.list("params", list.unwrap_or(n), Vec::new());
        let mut before = Vec::new();
        for p in list.into_iter().flat_map(kids) {
            if p.kind() == "parameter_modifiers" {
                before = self.notes(p);
                continue;
            }
            let name = p
                .child_by_field_name("name")
                .or_else(|| child(p, "simple_identifier"));
            let ty = p.child_by_field_name("type").or_else(|| {
                let mut all = kids(p).into_iter();
                all.find(|k| k.kind().ends_with("_type") && p.kind() == "parameter")
            });
            let (Some(name), Some(ty)) = (name, ty) else {
                params.kids.push(self.lower(p));
                continue;
            };
            let word = self.name(name);
            if self.pattern && (word.kind == Kind::Dots || method) {
                params.kids.push(word);
                continue;
            }
            let mut kids = vec![self.word(ty), word];
            kids.append(&mut before);
            kids.extend(self.modifiers(p).1.into_iter().flat_map(|m| m.kids));
            params.kids.push(self.node("param", p, kids))
        }
        let body = n
            .child_by_field_name("body")
            .or_else(|| child(n, "function_body"));
        let mut end = n.end_byte();
        let interface = n.parent().is_some_and(|p| p.kind() == "interface_body");
        let native = has_modifier(n, &["native"]);
        if self.java && (body.is_none() && !native || interface) {
            // Opengrep ends a method without a body at the last name in its head.
            let throws = child(n, "throws").and_then(|t| kids(t).pop());
            let last = list.and_then(|l| kids(l).pop()).map(|p| {
                p.child_by_field_name("name")
                    .or_else(|| child(p, "variable_declarator")?.child_by_field_name("name"))
                    .unwrap_or(p)
            });
            end = throws.or(last).or(name).map_or(end, |n| n.end_byte());
        }
        let body = match body {
            Some(b) if child(b, "=").is_some() => self.block(b, "value"),
            Some(b) => self.block(b, "block"),
            None if self.java => self.list("block", n, Vec::new()),
            None => self.list("none", n, Vec::new()),
        };
        let name = name.map_or(Node::new(Kind::Null, "", 0, 0), |n| self.word(n));
        let mut out = self.node("function", n, vec![mods, ty, name, params, body]);
        out.kids.extend(notes);
        out.end = end;
        out
    }

    fn lambda(&self, n: ts::Node) -> Node {
        let mut params = self.list("params", n, Vec::new());
        let (mut start, body);
        let mut notes = Vec::new();
        if self.java {
            let list = n.child_by_field_name("parameters");
            let given = match list {
                Some(p) if p.kind() == "identifier" => vec![p],
                Some(p) => kids(p),
                None => Vec::new(),
            };
            let arrow = child_token(n, "->").unwrap_or(n);
            start = given.first().unwrap_or(&arrow).start_byte();
            for p in given {
                let name = p.child_by_field_name("name").unwrap_or(p);
                params.kids.push(self.name(name));
                notes.extend(self.modifiers(p).1)
            }
            body = n.child_by_field_name("body").map(|b| {
                if b.kind() == "block" {
                    return self.block(b, "block");
                }
                let mut value = self.lower(b);
                (value.start, value.end) = (b.start_byte(), b.end_byte());
                self.list("value", b, vec![self.node("expr", b, vec![value])])
            });
        } else {
            start = n.start_byte();
            if let Some(list) = child(n, "lambda_parameters") {
                for p in kids(list) {
                    params.kids.push(match child(p, "simple_identifier") {
                        Some(name) => self.name(name),
                        None => self.other(p),
                    })
                }
            } else if child(n, "->").is_none() {
                params.kids.push(Node::new(Kind::Str, "\0it", 0, 0))
            }
            body = child(n, "statements").map(|b| self.block(b, "block"));
        }
        let body = body.unwrap_or_else(|| self.list("block", n, Vec::new()));
        if self.pattern {
            start = n.start_byte();
        }
        let mut out = self.node("lambda", n, vec![params, body]);
        out.kids.extend(notes);
        out.start = start;
        out
    }

    /// An unknown construct, with its parts.
    fn other(&self, n: ts::Node) -> Node {
        let mut out = self.node(n.kind(), n, Vec::new());
        if matches!(
            n.kind(),
            "binary_expression"
                | "unary_expression"
                | "prefix_expression"
                | "additive_expression"
                | "multiplicative_expression"
                | "conjunction_expression"
                | "disjunction_expression"
                | "check_expression"
                | "comparison_expression"
                | "equality_expression"
        ) {
            let mut c = n.walk();
            let signs = n.children(&mut c).filter(|k| !k.is_named());
            let signs: String = signs.map(|k| k.kind()).collect();
            out.text = format!("{}{signs}", n.kind()).into()
        }
        let labels = matches!(n.kind(), "labeled_statement");
        for k in kids(n).into_iter().skip(usize::from(labels)) {
            match k.kind() {
                "modifiers" | "parameter_modifiers" => {
                    // Opengrep drops the annotations here.
                    let dropped = matches!(
                        n.kind(),
                        "enum_constant" | "enhanced_for_statement" | "catch_formal_parameter"
                    );
                    out.kids.extend(self.modifiers(n).1.filter(|_| !dropped))
                }
                "type_parameters" if self.java => {}
                "type_identifier" | "user_type" | "nullable_type" | "generic_type" => {
                    out.kids.extend(self.notes(k))
                }
                "block"
                | "control_structure_body"
                | "class_body"
                | "enum_body"
                | "enum_class_body"
                | "interface_body"
                | "annotation_type_body"
                | "statements"
                | "switch_block_statement_group"
                | "switch_rule"
                | "constructor_body"
                | "function_body" => out.kids.push(self.block(k, "block")),
                "local_variable_declaration" => {
                    let from = out.kids.len();
                    self.variables(k, &mut out.kids);
                    // Not a statement of its own in a loop's head.
                    out.kids[from..]
                        .iter_mut()
                        .for_each(|v| v.text = "init".into());
                }
                "resource" => out.kids.push(self.block(k, "block")),
                _ if k.kind().ends_with("_statement") => out.kids.push(self.block(k, "block")),
                _ => out.kids.push(self.lower(k)),
            }
        }
        // Opengrep ends these at their last part, before the closing bracket.
        if matches!(
            n.kind(),
            "do_statement" | "do_while_statement" | "switch_expression" | "when_expression"
        ) {
            let mut last = &out;
            while !self.src[last.start..last.end].starts_with('{') || last.text == "switch_block" {
                match last.kids.last() {
                    Some(k) if last.start == out.start || last.kind == Kind::List => last = k,
                    Some(k)
                        if last.text.starts_with("switch_") || last.text.starts_with("when_") =>
                    {
                        last = k
                    }
                    _ => break,
                }
            }
            out.end = last.end;
        }
        out
    }

    fn valued(&self, n: ts::Node, out: Node) -> Node {
        if self.pattern {
            return out;
        }
        // The longest constant start of a concatenation has a value, not each part of it.
        let part = n.parent().is_some_and(|p| {
            p.kind() == n.kind()
                && matches!(n.kind(), "binary_expression" | "additive_expression")
                && p.named_child(1)
                    .is_none_or(|right| self.names.eval(right).is_some())
        });
        if part {
            return out;
        }
        let value = match self.names.eval(n) {
            Some(Const::Text(t)) => {
                let mut lit = Node::new(Kind::Lit, "", 0, 0);
                let mut text = Node::new(Kind::Str, "", 0, 0);
                (lit.text, text.text) = (t.clone(), t);
                lit.kids.push(text);
                lit
            }
            Some(Const::Some) => Node::new(Kind::Lit, "\0some", 0, 0),
            Some(Const::Bool(b)) => Node::new(Kind::Bool(b), "", 0, 0),
            Some(Const::Int(_) | Const::Null) | None => return out,
        };
        let mut node = Node::new(Kind::Value, "", out.start, out.end);
        node.kids = vec![value, out];
        node
    }

    /// A string template's values and the text between them.
    fn parts(&self, n: ts::Node) -> Vec<Node> {
        let mut out: Vec<Node> = Vec::new();
        for k in kids(n) {
            if k.kind().starts_with("interpolated") {
                out.push(self.lower(k))
            } else if k.kind().starts_with("interpolation") {
                continue;
            } else if self.pattern && self.text(k) == "DOTS__" {
                out.push(self.word(k))
            } else if let Some(last) = out.last_mut().filter(|l| l.kind == Kind::Lit) {
                last.end = k.end_byte();
                last.text = format!("{SEGMENT}{}", &self.src[last.start..last.end]).into();
            } else {
                let mut text = self.node(&format!("{SEGMENT}{}", self.text(k)), k, Vec::new());
                text.kind = Kind::Lit;
                out.push(text)
            }
        }
        out
    }

    fn call(&self, n: ts::Node, target: Node, args: ts::Node) -> Node {
        let mut out = self.node("call", n, vec![target, self.arguments(args)]);
        out.end = args.end_byte();
        out
    }

    fn arguments(&self, n: ts::Node) -> Node {
        self.list(
            "args",
            n,
            kids(n).into_iter().map(|k| self.lower(k)).collect(),
        )
    }

    fn dot(&self, n: ts::Node) -> Node {
        let [object, ..] = kids(n)[..] else {
            return self.other(n);
        };
        let kind = child(n, "navigation_suffix").map_or("dot", navigation);
        let name = match member(n).as_deref() {
            Some([name]) => self.word(*name),
            _ => return self.other(n),
        };
        self.node(kind, n, vec![self.lower(object), name])
    }

    fn lower(&self, n: ts::Node) -> Node {
        let field = |name| n.child_by_field_name(name);
        match n.kind() {
            "identifier" | "simple_identifier" | "interpolated_identifier" => {
                self.valued(n, self.name(n))
            }
            "string_literal" => {
                let text = self.text(n);
                let mut c = n.walk();
                let value = |k: &ts::Node| k.kind().starts_with("interpolated");
                if !self.java && kids(n).iter().any(value) {
                    return self.valued(n, self.node("template", n, self.parts(n)));
                }
                let (text, at) = inner(text);
                if !self.java && text.is_empty() && n.children(&mut c).all(|k| !k.is_named()) {
                    return self.node("empty", n, Vec::new());
                }
                let start = n.start_byte() + at;
                let part = |text: &str| Node::new(Kind::Str, text, start, start + text.len());
                let mut out = self.node("", n, vec![part(text)]);
                out.kind = Kind::Lit;
                out.text = text.into();
                if self.pattern {
                    out.text = match text {
                        "ANY__" => "...".into(),
                        t => t.replace("META__", "$").into(),
                    };
                }
                out
            }
            "true" | "false" | "boolean_literal" => {
                let kind = Kind::Bool(self.text(n) == "true");
                Node::new(kind, "", n.start_byte(), n.end_byte())
            }
            "parenthesized_expression"
            | "annotated_lambda"
            | "value_argument"
            | "interpolated_expression"
                if kids(n).len() == 1 || n.kind() == "annotated_lambda" =>
            {
                let mut out = kids(n)
                    .pop()
                    .map_or_else(|| self.other(n), |k| self.lower(k));
                // The ones around a condition belong to its statement.
                let head = n.parent().is_some_and(|p| {
                    p.child_by_field_name("condition") == Some(n)
                        && p.kind() != "ternary_expression"
                        || p.kind() == "synchronized_statement"
                });
                let mut inner = n;
                while inner.kind() == "parenthesized_expression"
                    && let Some(k) = kids(inner).pop()
                {
                    inner = k
                }
                let name = matches!(inner.kind(), "identifier" | "simple_identifier");
                if n.kind() == "parenthesized_expression"
                    && !head
                    && !name
                    && !self.pattern
                    && out.start < out.end
                {
                    let mut inner = Some(&mut out);
                    while let Some(node) = inner {
                        (node.start, node.end) = (n.start_byte(), n.end_byte());
                        inner = node.kids.get_mut(1).filter(|_| node.kind == Kind::Value);
                    }
                }
                out
            }
            "prefix_expression" if child(n, "label").is_some() => kids(n)
                .pop()
                .map_or_else(|| self.other(n), |k| self.lower(k)),
            "value_argument" => {
                let kids = kids(n);
                match (child(n, "="), &kids[..]) {
                    (Some(_), [name, value]) => {
                        self.node("named", n, vec![self.word(*name), self.lower(*value)])
                    }
                    _ => self.other(n),
                }
            }
            "element_value_pair" => match (field("key"), field("value")) {
                (Some(key), _) if self.pattern && self.text(key) == "DOTS__" => self.word(key),
                (Some(key), Some(value)) => {
                    self.node("named", n, vec![self.word(key), self.lower(value)])
                }
                _ => self.other(n),
            },
            "annotation" | "marker_annotation" => {
                let call = child(n, "constructor_invocation").unwrap_or(n);
                let name = field("name").or_else(|| child(call, "user_type"));
                let args = field("arguments").or_else(|| child(call, "value_arguments"));
                match (name, args) {
                    (Some(name), Some(args)) => {
                        let args = self.arguments(args);
                        self.node("annotation", n, vec![self.word(name), args])
                    }
                    (Some(name), None) if !self.java => {
                        self.node("annotation", n, vec![self.word(name)])
                    }
                    _ => self.other(n),
                }
            }
            "cast_expression" | "as_expression" => {
                let value = field("value").or_else(|| n.named_child(0));
                self.node(
                    "cast",
                    n,
                    value.map(|v| self.lower(v)).into_iter().collect(),
                )
            }
            "method_invocation" => {
                let (Some(name), Some(args)) = (field("name"), field("arguments")) else {
                    return self.other(n);
                };
                let target = match field("object") {
                    Some(object) => {
                        let mut dot =
                            self.node("dot", n, vec![self.lower(object), self.word(name)]);
                        dot.end = name.end_byte();
                        dot
                    }
                    None => self.name(name),
                };
                self.valued(n, self.call(n, target, args))
            }
            "call_expression" => {
                let (Some(target), Some(suffix)) = (n.named_child(0), child(n, "call_suffix"))
                else {
                    return self.other(n);
                };
                let mut out = self.lower(target);
                if let Some(args) = child(suffix, "value_arguments") {
                    out = self.call(n, out, args)
                }
                if let Some(lambda) = child(suffix, "annotated_lambda") {
                    let args = self.list("args", lambda, vec![self.lower(lambda)]);
                    out = self.node("call", n, vec![out, args])
                }
                out
            }
            "field_access" | "navigation_expression" => self.valued(n, self.dot(n)),
            "directly_assignable_expression" if n.named_child_count() == 1 => n
                .named_child(0)
                .map_or_else(|| self.other(n), |k| self.lower(k)),
            "directly_assignable_expression" => {
                let mut parts = kids(n).into_iter();
                let mut out = parts
                    .next()
                    .map_or_else(|| self.other(n), |k| self.lower(k));
                for part in parts {
                    let end = part.end_byte();
                    out = match kids(part).last() {
                        Some(name) if part.kind() == "navigation_suffix" => {
                            let kind = navigation(part);
                            self.node(kind, n, vec![out, self.word(*name)])
                        }
                        _ => self.node("indexing_expression", n, vec![out, self.other(part)]),
                    };
                    out.end = end;
                }
                out
            }
            "object_creation_expression" => {
                let ty = field("type").map_or(Node::new(Kind::Null, "", 0, 0), |t| self.word(t));
                let args = field("arguments").map(|a| self.arguments(a));
                let body = child(n, "class_body").map(|b| self.block(b, "block"));
                let kind = if body.is_some() { "anonymous" } else { "new" };
                self.node(kind, n, [ty].into_iter().chain(args).chain(body).collect())
            }
            "assignment_expression" | "assignment" => {
                let (Some(left), Some(right)) = (n.named_child(0), kids(n).pop()) else {
                    return self.other(n);
                };
                let set = n.child(1).is_some_and(|o| o.kind() == "=");
                let kind = if set { "assign" } else { "update" };
                self.node(kind, n, vec![self.lower(left), self.lower(right)])
            }
            "block" => self.block(n, "block"),
            // Opengrep never matches the policy that names one.
            "method_reference" if self.pattern => self.node("reference", n, Vec::new()),
            "lambda_expression" | "lambda_literal" => self.lambda(n),
            "method_declaration" | "constructor_declaration" | "function_declaration" => {
                self.function(n)
            }
            "switch_expression" => {
                let mut out = self.other(n);
                let value = n.parent().is_none_or(|p| {
                    p.kind().ends_with("expression")
                        || matches!(
                            p.kind(),
                            "argument_list"
                                | "variable_declarator"
                                | "return_statement"
                                | "yield_statement"
                                | "method_invocation"
                                | "expression_statement"
                        )
                });
                if value {
                    out.text = "switch_value".into();
                }
                out
            }
            "binary_expression"
            | "additive_expression"
            | "ternary_expression"
            | "unary_expression"
            | "prefix_expression"
            | "conjunction_expression"
            | "disjunction_expression" => self.valued(n, self.other(n)),
            "constructor_delegation_call" => self.node("delegation", n, Vec::new()),
            _ => self.other(n),
        }
    }
}
