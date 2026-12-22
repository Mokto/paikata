//! Lowers Go to the shared tree.
use super::jvm::{Const, State, join};
use super::matcher::{Kind, Node, TYPE, far, like};
use super::program::Program;
use program::Build;
use regex::Regex;
use std::{cell::RefCell, collections::HashMap, sync::LazyLock, time::Instant};
use tree_sitter as ts;

mod program;

/// Longer strings match only `"..."`.
const MAX_STRING: usize = 4096;
/// What a repair calls `new` with a value, which the grammar rejects.
const RENAMED: &str = "n3w";
/// Loops nested deeper than this are read once, so that nesting can't multiply the work.
const MAX_LOOPS: usize = 4;

/// The source's tree and the position of its first syntax error.
pub(super) fn parse(src: &str, deadline: Instant) -> Option<(Node, Option<usize>, Program)> {
    let mut tree = super::tree(src, &tree_sitter_go::LANGUAGE.into(), deadline)?;
    let fixed;
    let mut src = src;
    if tree.root_node().has_error() {
        fixed = crate::parsers::go::repair(src, deadline).ok()?;
        if fixed != src {
            tree = super::tree(&fixed, &tree_sitter_go::LANGUAGE.into(), deadline)?;
            src = &fixed
        }
    }
    let mut names = Names::new(src, deadline);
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

pub(super) fn pattern(text: &str) -> Option<Node> {
    static TYPED: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\((\$\w+) : ([\w.*]+)\)").unwrap());
    let text = text.trim();
    let name = |c: char| c.is_ascii_uppercase() || c == '_';
    if text.strip_prefix('$').is_some_and(|t| t.chars().all(name)) {
        return Some(Node::new(Kind::Meta, text, 0, 0));
    }
    // A typed variable reads as `$X.(func() T)`.
    let code = TYPED.replace_all(text, "$1.(func() $2)");
    let code = code
        .replace("\"...\"", "\"ANY__\"")
        .replace("<... ", "DEEP__(")
        .replace(" ...>", ")")
        .replace("...", "DOTS__")
        .replace('$', "META__")
        + "\n";
    let tree = super::tree(&code, &tree_sitter_go::LANGUAGE.into(), far())?;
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
    n.named_children(&mut c).filter(|k| !k.is_extra()).collect()
}

fn list<'t>(n: ts::Node<'t>, field: &str) -> Vec<ts::Node<'t>> {
    n.child_by_field_name(field).map_or(Vec::new(), |l| {
        if l.kind() == "expression_list" {
            kids(l)
        } else {
            vec![l]
        }
    })
}

/// The statements of a block, a case or the file.
fn statements(n: ts::Node) -> Vec<ts::Node> {
    kids(n)
        .into_iter()
        .flat_map(|k| match k.kind() {
            "statement_list" => kids(k),
            _ => vec![k],
        })
        .collect()
}

/// The variables that a `var` or `const` declares together, with their type and values.
fn specs(n: ts::Node) -> Vec<ts::Node> {
    kids(n)
        .into_iter()
        .flat_map(|k| match k.kind() {
            "var_spec_list" => kids(k),
            _ => vec![k],
        })
        .collect()
}

fn declared<'t>(spec: ts::Node<'t>) -> Vec<ts::Node<'t>> {
    let mut c = spec.walk();
    spec.children_by_field_name("name", &mut c)
        .filter(|n| n.kind() == "identifier")
        .collect()
}

/// Where an expression's own tokens are. Opengrep leaves out the parentheses at either end.
fn span(src: &str, n: ts::Node) -> (usize, usize) {
    (
        edge(src, n, false).start_byte(),
        edge(src, n, true).end_byte(),
    )
}

/// Whether a call makes a value, which Opengrep reads without the function's name.
fn makes(src: &str, n: ts::Node) -> bool {
    let name = n.child_by_field_name("function");
    n.kind() == "call_expression"
        && name.is_some_and(|f| matches!(&src[f.byte_range()], "make" | "new" | RENAMED))
}

/// The function that `f[T]` names, unless the index can't be a type.
fn callee(n: ts::Node) -> ts::Node {
    fn is_type(n: ts::Node) -> bool {
        match n.kind() {
            "identifier" => true,
            "selector_expression" => kids(n)[0].kind() == "identifier",
            "parenthesized_expression" => kids(n).first().is_some_and(|k| is_type(*k)),
            "unary_expression" => {
                n.child(0).is_some_and(|o| o.kind() == "*") && kids(n).iter().all(|k| is_type(*k))
            }
            kind => kind.ends_with("_type"),
        }
    }
    match &kids(n)[..] {
        [f, rest @ ..]
            if n.kind() == "type_instantiation_expression"
                || n.kind() == "index_expression" && rest.iter().all(|k| is_type(*k)) =>
        {
            *f
        }
        _ => n,
    }
}

/// The first or last token.
fn edge<'t>(src: &str, mut at: ts::Node<'t>, last: bool) -> ts::Node<'t> {
    loop {
        let next = if at.kind().starts_with("parenthesized_") {
            kids(at).first().copied()
        } else if makes(src, at) {
            at.child_by_field_name("arguments")
        } else {
            let mut c = at.walk();
            let mut all = at
                .children(&mut c)
                .filter(|k| !k.is_extra() && !matches!(k.kind(), "\n" | ";" | "\0"));
            if last { all.last() } else { all.next() }
        };
        match next {
            Some(k) => at = k,
            None => return at,
        }
    }
}

/// An element of a composite literal without its wrapper.
fn element(n: ts::Node) -> ts::Node {
    match kids(n)[..] {
        [only] if n.kind() == "literal_element" => only,
        _ => n,
    }
}

/// The operand of `[]byte(x)`, whose parentheses Opengrep counts.
fn operand(n: ts::Node) -> (usize, usize) {
    let mut c = n.walk();
    let open = n.children(&mut c).find(|k| k.kind() == "(");
    (
        open.map_or(n.start_byte(), |o| o.start_byte()),
        n.end_byte(),
    )
}

/// A type as the policies name it: the node that says so, and the pointers before it.
#[derive(Clone, Copy)]
struct Ty<'t> {
    pointer: bool,
    node: ts::Node<'t>,
}

/// Which declaration each name refers to, by the name's position, and what is known of it there.
struct Names<'s, 't> {
    src: &'s str,
    deadline: Instant,
    late: bool,
    scopes: Vec<HashMap<&'s str, usize>>,
    ids: HashMap<usize, usize>,
    state: State,
    /// Constants of the whole file.
    fixed: State,
    /// Variables that nothing here declares, such as named results.
    others: HashMap<&'s str, usize>,
    values: HashMap<usize, Const>,
    types: HashMap<usize, Ty<'t>>,
    /// The last part of each renamed import's path.
    packages: HashMap<&'s str, &'s str>,
    loops: usize,
    /// The variables set so far.
    sets: Vec<usize>,
}

impl<'s, 't> Names<'s, 't> {
    fn new(src: &'s str, deadline: Instant) -> Self {
        Names {
            src,
            deadline,
            late: false,
            scopes: vec![HashMap::new()],
            ids: HashMap::new(),
            state: State::new(),
            fixed: State::new(),
            others: HashMap::new(),
            values: HashMap::new(),
            types: HashMap::new(),
            packages: HashMap::new(),
            loops: 0,
            sets: Vec::new(),
        }
    }

    fn text(&self, n: ts::Node) -> &'s str {
        &self.src[n.byte_range()]
    }

    fn define(&mut self, name: ts::Node<'t>, ty: Option<Ty<'t>>) {
        let id = name.start_byte();
        let text = self.text(name);
        self.scopes.last_mut().unwrap().insert(text, id);
        self.ids.insert(id, id);
        if let Some(ty) = ty {
            self.types.insert(id, ty);
        }
    }

    fn find(&self, name: &str) -> Option<usize> {
        self.scopes.iter().rev().find_map(|s| s.get(name)).copied()
    }

    fn exists(&self, name: ts::Node) -> bool {
        let text = self.text(name);
        self.find(text).is_some() || self.others.contains_key(text)
    }

    /// The declared type an expression has.
    fn ty(&self, n: ts::Node<'t>) -> Option<Ty<'t>> {
        match n.kind() {
            "parenthesized_expression" => self.ty(*kids(n).first()?),
            "identifier" | "field_identifier" => {
                self.types.get(self.ids.get(&n.start_byte())?).copied()
            }
            "selector_expression" => self.ty(n.child_by_field_name("field")?),
            "unary_expression" if self.text(n).starts_with('&') => {
                let inner = self.ty(n.child_by_field_name("operand")?)?;
                (!inner.pointer).then_some(Ty {
                    pointer: true,
                    ..inner
                })
            }
            "composite_literal" => Some(written(n.child_by_field_name("type")?)),
            "call_expression"
                if matches!(
                    self.text(n.child_by_field_name("function")?),
                    "new" | RENAMED
                ) =>
            {
                let args = kids(n.child_by_field_name("arguments")?);
                let ty = written(*args.first()?);
                (!ty.pointer).then_some(Ty {
                    pointer: true,
                    ..ty
                })
            }
            _ => None,
        }
    }

    /// The type that a variable takes over from its value.
    fn copied(&self, n: ts::Node<'t>) -> Option<Ty<'t>> {
        match n.kind() {
            "parenthesized_expression" => self.copied(*kids(n).first()?),
            "identifier" => self.ty(n),
            _ => self.made(n),
        }
    }

    /// The type of a value that is made where it stands.
    fn made(&self, n: ts::Node<'t>) -> Option<Ty<'t>> {
        let kind = n.kind();
        matches!(
            kind,
            "composite_literal" | "unary_expression" | "call_expression"
        )
        .then(|| self.ty(n))?
    }

    /// The constant an expression that was already visited evaluates to.
    fn eval(&self, n: ts::Node) -> Option<Const> {
        match n.kind() {
            "interpreted_string_literal" | "raw_string_literal" => {
                let text = self.text(n);
                let text = text.get(1..text.len() - 1)?;
                Some(if text.len() > MAX_STRING {
                    Const::Some
                } else {
                    Const::Text(text.into())
                })
            }
            "int_literal" => number(self.text(n)).map(Const::Int),
            "identifier" => self.values.get(&n.start_byte()).cloned(),
            "parenthesized_expression" => self.eval(*kids(n).first()?),
            "binary_expression" => {
                let (mut left, mut rest) = (n, Vec::new());
                // A long concatenation nests to the left.
                while left.kind() == "binary_expression" {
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

    fn all(&mut self, n: ts::Node<'t>) {
        for k in kids(n) {
            self.visit(k)
        }
    }

    fn scoped(&mut self, f: impl FnOnce(&mut Self)) {
        self.scopes.push(HashMap::new());
        f(self);
        self.scopes.pop();
    }

    /// Visits statements in order. Returns whether the last one can be left.
    fn sequence(&mut self, body: &[ts::Node<'t>]) -> bool {
        let mut open = true;
        for k in body {
            self.visit(*k);
            let leaves = matches!(
                k.kind(),
                "return_statement" | "break_statement" | "continue_statement" | "goto_statement"
            );
            // Nothing is known in code that can't be reached.
            if leaves {
                open = false;
                self.state.clear()
            }
        }
        open
    }

    /// Visits a path and returns what holds after it, unless it leaves.
    fn path(&mut self, body: &[ts::Node<'t>], scoped: bool) -> Option<State> {
        let mut open = true;
        if scoped {
            self.scoped(|names| open = names.sequence(body))
        } else {
            open = self.sequence(body)
        }
        open.then(|| self.state.clone())
    }

    /// Visits paths that all start from here.
    fn paths(&mut self, bodies: &[Vec<ts::Node<'t>>], skip: bool, scoped: bool) {
        let before = self.state.clone();
        let mut after = skip.then(|| before.clone());
        for body in bodies {
            self.state = before.clone();
            if let Some(end) = self.path(body, scoped) {
                after = Some(after.map_or_else(|| end.clone(), |a| join(&a, &end)));
            }
        }
        self.state = after.unwrap_or_default();
    }

    fn visit(&mut self, n: ts::Node<'t>) {
        let kind = n.kind();
        let field = |name| n.child_by_field_name(name);
        // Each path and loop copies the state.
        if kind.ends_with("_statement") || kind == "func_literal" {
            self.late |= Instant::now() >= self.deadline;
        }
        if self.late {
            return;
        }
        match kind {
            "identifier" | "field_identifier" => {
                let text = self.text(n);
                if let Some(id) = self.find(text).or_else(|| self.others.get(text).copied()) {
                    self.ids.insert(n.start_byte(), id);
                    let value = self.fixed.get(&id).or_else(|| self.state.get(&id));
                    match value.filter(|_| kind == "identifier").cloned() {
                        Some(value) => self.values.insert(n.start_byte(), value),
                        None => self.values.remove(&n.start_byte()),
                    };
                }
            }
            "import_spec" => self.import(n),
            "var_spec" | "const_spec" => {
                let values = list(n, "value");
                values.iter().for_each(|v| self.visit(*v));
                if let Some(ty) = field("type") {
                    self.visit(ty)
                }
                let names = declared(n);
                let whole = names.len() == values.len();
                for (i, name) in names.into_iter().enumerate() {
                    let value = values.get(i).filter(|_| whole);
                    let ty = field("type").map(written);
                    self.define(name, ty.or_else(|| self.copied(*value?)));
                    let value = value.and_then(|v| self.eval(*v));
                    let id = name.start_byte();
                    match value {
                        Some(value) if kind == "const_spec" => {
                            self.fixed.insert(id, value);
                        }
                        value => self.set(id, value),
                    }
                }
            }
            "short_var_declaration" | "assignment_statement" => {
                let (left, right) = (list(n, "left"), list(n, "right"));
                right.iter().for_each(|v| self.visit(*v));
                // Opengrep follows no value that is set along with others.
                let whole = left.len() == 1 && right.len() == 1;
                let known: Vec<_> = (0..left.len())
                    .map(|i| {
                        let value = right.get(i).filter(|_| whole);
                        (
                            value.and_then(|v| self.eval(*v)),
                            value.and_then(|v| self.copied(*v)),
                        )
                    })
                    .collect();
                let op = field("operator").map_or("=", |o| o.kind());
                // `a, b := f()` sets the variables that exist already.
                let fresh = |names: &Self, name: ts::Node| {
                    kind == "short_var_declaration"
                        && name.kind() == "identifier"
                        && (whole || !names.exists(name))
                };
                for (name, (value, ty)) in left.into_iter().zip(known) {
                    if fresh(self, name) {
                        self.define(name, ty);
                        self.set(name.start_byte(), value);
                        continue;
                    }
                    self.visit(name);
                    self.assign(name, op, value)
                }
            }
            "inc_statement" | "dec_statement" => {
                self.all(n);
                if let Some(name) = n.named_child(0) {
                    let step = if kind.starts_with("inc") { 1 } else { -1 };
                    self.assign(name, "+=", Some(Const::Int(step)))
                }
            }
            "parameter_declaration" | "variadic_parameter_declaration" | "field_declaration" => {
                if let Some(ty) = field("type") {
                    self.visit(ty)
                }
                let ty = field("type")
                    .map(written)
                    .filter(|_| kind != "variadic_parameter_declaration");
                let mut c = n.walk();
                let names: Vec<_> = n.children_by_field_name("name", &mut c).collect();
                for name in names.into_iter().filter(|n| n.is_named()) {
                    self.define(name, ty);
                    self.state.remove(&name.start_byte());
                }
            }
            "method_elem" | "function_type" => {
                let list = field("parameters").map_or(Vec::new(), kids);
                for ty in list.iter().filter_map(|p| p.child_by_field_name("type")) {
                    self.visit(ty)
                }
            }
            "function_declaration" | "method_declaration" => {
                let outer = std::mem::take(&mut self.state);
                self.scoped(|names| {
                    for part in ["receiver", "parameters", "body"] {
                        if let Some(k) = field(part) {
                            names.visit(k)
                        }
                    }
                });
                self.state = outer;
            }
            "func_literal" => {
                let (before, sets) = (self.state.clone(), self.sets.len());
                self.scoped(|names| {
                    for part in ["parameters", "body"] {
                        if let Some(k) = field(part) {
                            names.visit(k)
                        }
                    }
                });
                self.state = before;
                for id in &self.sets[sets..] {
                    self.state.remove(id);
                }
            }
            "defer_statement" => {
                let before = self.state.clone();
                self.all(n);
                self.state = before
            }
            "if_statement" => {
                for part in ["initializer", "condition"] {
                    if let Some(k) = field(part) {
                        self.visit(k)
                    }
                }
                let other = field("alternative");
                let mut bodies: Vec<_> = field("consequence").map(statements).into_iter().collect();
                bodies.extend(other.map(|k| match k.kind() {
                    "block" => statements(k),
                    _ => vec![k],
                }));
                self.paths(&bodies, other.is_none(), true)
            }
            "expression_switch_statement" | "type_switch_statement" | "select_statement" => {
                for part in ["initializer", "value"] {
                    if let Some(k) = field(part) {
                        self.visit(k)
                    }
                }
                for name in list(n, "alias") {
                    match self.find(self.text(name)) {
                        Some(_) => self.visit(name),
                        None => self.define(name, None),
                    }
                }
                let (mut bodies, mut last) = (Vec::new(), false);
                for case in kids(n).iter().filter(|k| k.kind().ends_with("_case")) {
                    last |= case.kind() == "default_case";
                    if case.kind() == "expression_case" {
                        list(*case, "value").iter().for_each(|v| self.visit(*v))
                    }
                    let mut body: Vec<_> = case
                        .child_by_field_name("communication")
                        .into_iter()
                        .collect();
                    let skip: Vec<_> = {
                        let mut c = case.walk();
                        let types = case.children_by_field_name("type", &mut c);
                        types.chain(case.child_by_field_name("value")).collect()
                    };
                    body.extend(statements(*case).into_iter().filter(|k| {
                        !skip.contains(k)
                            && k.kind() != "receive_statement"
                            && k.kind() != "send_statement"
                    }));
                    bodies.push(body)
                }
                self.paths(&bodies, !last || kind == "select_statement", false)
            }
            "receive_statement" => {
                list(n, "right").iter().for_each(|v| self.visit(*v));
                for name in list(n, "left") {
                    if name.kind() == "identifier" && !self.exists(name) {
                        self.define(name, None);
                        continue;
                    }
                    self.visit(name);
                    self.assign(name, "=", None)
                }
            }
            "for_statement" => self.repeat(n),
            "statement_list" => {
                self.sequence(&kids(n));
            }
            _ => self.all(n),
        }
    }

    fn assign(&mut self, name: ts::Node, op: &str, value: Option<Const>) {
        // Opengrep doesn't follow `*x = y`.
        if name.kind() == "unary_expression" {
            return;
        }
        let mut base = name;
        let whole = name.kind() == "identifier";
        while let Some(next) = base.child_by_field_name("operand").or_else(|| {
            kids(base)
                .first()
                .copied()
                .filter(|_| base.kind().starts_with("parenthesized_"))
        }) {
            base = next
        }
        let id = match self.ids.get(&base.start_byte()) {
            Some(id) => *id,
            None if whole && base.kind() == "identifier" => {
                // Other ids are offsets into the source.
                let next = usize::MAX / 2 + self.others.len();
                let id = *self.others.entry(self.text(base)).or_insert(next);
                self.ids.insert(base.start_byte(), id);
                id
            }
            None => return,
        };
        let value = match op {
            _ if !whole => None,
            "=" => value,
            "+=" => (|| sum("+", self.state.get(&id)?.clone(), value?))(),
            _ => None,
        };
        self.set(id, value)
    }

    fn repeat(&mut self, n: ts::Node<'t>) {
        let body = n.child_by_field_name("body");
        let head = kids(n).into_iter().find(|k| Some(*k) != body);
        match head {
            Some(head) if head.kind() == "range_clause" => {
                list(head, "right").iter().for_each(|v| self.visit(*v));
                let fresh = self.text(head).contains(":=");
                for name in list(head, "left") {
                    if fresh && name.kind() == "identifier" {
                        self.define(name, None);
                        self.state.remove(&name.start_byte());
                    } else {
                        self.visit(name);
                        self.assign(name, "=", None)
                    }
                }
            }
            Some(head) if head.kind() == "for_clause" => self.all(head),
            Some(head) => self.visit(head),
            None => {}
        }
        let Some(body) = body else { return };
        // The body starts with nothing known, and a second pass sees what the first one set.
        let before = std::mem::take(&mut self.state);
        self.loops += 1;
        self.visit(body);
        let once = join(&before, &self.state);
        if !once.is_empty() && self.loops <= MAX_LOOPS {
            self.state = once;
            self.visit(body)
        }
        self.loops -= 1;
        self.state = join(&before, &self.state)
    }

    fn import(&mut self, n: ts::Node) {
        let (Some(name), Some(path)) =
            (n.child_by_field_name("name"), n.child_by_field_name("path"))
        else {
            return;
        };
        let path = self.text(path).trim_matches(['"', '`']);
        let mut parts = path.rsplit('/');
        let mut last = parts.next().unwrap_or("");
        let version = last
            .strip_prefix('v')
            .is_some_and(|v| v.bytes().all(|b| b.is_ascii_digit()));
        if version && let Some(next) = parts.next() {
            last = next
        }
        if name.kind() == "package_identifier" {
            self.packages.insert(self.text(name), last);
        }
    }

    /// What a name stands for when it is an import's.
    fn package(&self, n: ts::Node) -> Option<&'s str> {
        let own = self.ids.contains_key(&n.start_byte());
        self.packages.get(self.text(n)).copied().filter(|_| !own)
    }
}

fn written(mut n: ts::Node) -> Ty {
    let mut pointer = false;
    loop {
        let inner = kids(n).first().copied();
        n = match (n.kind(), inner) {
            ("parenthesized_type" | "parenthesized_expression", Some(k)) => k,
            ("pointer_type", Some(k)) if !pointer => {
                pointer = true;
                k
            }
            _ => return Ty { pointer, node: n },
        }
    }
}

fn number(text: &str) -> Option<i64> {
    let text = text.replace('_', "").to_ascii_lowercase();
    let (digits, radix) = match text.get(..2) {
        Some("0x") => (&text[2..], 16),
        Some("0b") => (&text[2..], 2),
        Some("0o") => (&text[2..], 8),
        Some(_) if text.starts_with('0') => (&text[1..], 8),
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

struct Lower<'s, 't> {
    pattern: bool,
    folded: RefCell<HashMap<usize, Option<Const>>>,
    names: Names<'s, 't>,
}

impl<'s> Lower<'s, '_> {
    fn text(&self, n: ts::Node) -> &'s str {
        self.names.text(n)
    }

    fn node(&self, text: &str, n: ts::Node, kids: Vec<Node>) -> Node {
        let (start, end) = span(self.names.src, n);
        let mut out = Node::new(Kind::Other, text, start, end);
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

    /// A name that no variable is behind, such as a field's.
    fn word(&self, n: ts::Node) -> Node {
        let text = self.text(n);
        let node = |kind, text: &str| Node::new(kind, text, n.start_byte(), n.end_byte());
        if self.pattern {
            if text == "DOTS__" {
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
        out.kind = Kind::Name(id.copied().unwrap_or(usize::MAX));
        if let Some(package) = self.names.package(n) {
            out.kids.push(Node::new(Kind::Lit, package, 0, 0))
        }
        out.kids.extend(self.typed(n));
        self.valued(n, out)
    }

    /// A type that a policy could name. A variable can be called like its own type's package.
    fn plain(&self, n: ts::Node) -> Node {
        let field = |name| n.child_by_field_name(name);
        let (package, name) = match n.kind() {
            "qualified_type" => (field("package"), field("name")),
            _ => (field("operand"), field("field")),
        };
        if let (Some(package), Some(name)) = (package, name) {
            return self.node("dot", n, vec![self.plain(package), self.word(name)]);
        }
        let mut out = self.word(n);
        out.kind = Kind::Name(usize::MAX);
        if let Some(package) = self.names.packages.get(self.text(n)) {
            out.kids.push(Node::new(Kind::Lit, *package, 0, 0))
        }
        out
    }

    /// The type a name was declared with.
    fn typed(&self, n: ts::Node) -> Option<Node> {
        let ty = self.names.types.get(self.names.ids.get(&n.start_byte())?)?;
        let mut out = self.plain(ty.node);
        if ty.pointer {
            out = self.node("pointer", ty.node, vec![out])
        }
        let mut wrap = Node::new(Kind::Other, TYPE, 0, 0);
        wrap.kids.push(out);
        Some(wrap)
    }

    /// `eval`, remembered for the parts of a long concatenation.
    fn fold(&self, n: ts::Node) -> Option<Const> {
        if n.kind() != "binary_expression" {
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
            Some(Const::Some) => Node::new(Kind::Lit, "\0some", 0, 0),
            _ => return out,
        };
        let mut node = Node::new(Kind::Value, "", out.start, out.end);
        node.kids = vec![value, out];
        node
    }

    fn tuple(&self, all: &[ts::Node]) -> Node {
        if let [only] = all {
            return self.lower(*only);
        }
        let start = all.first().map_or(0, |k| k.start_byte());
        let end = all.last().map_or(0, |k| k.end_byte());
        let mut out = Node::new(Kind::List, "many", start, end);
        out.kids = self.many(all.to_vec());
        out
    }

    fn many(&self, all: Vec<ts::Node>) -> Vec<Node> {
        all.into_iter().map(|k| self.lower(k)).collect()
    }

    /// The statements of a block, a case or the file.
    fn block(&self, n: ts::Node) -> Node {
        let mut out = Node::new(Kind::List, "block", n.start_byte(), n.end_byte());
        for k in statements(n) {
            self.statement(k, &mut out.kids)
        }
        // `{ ... x }` may go on after `x`.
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
        // `a, b = c, d` sets each of them, and all at once.
        let pairs = |left: Vec<ts::Node>, right: Vec<ts::Node>, kind: &str| {
            let one = |a: &ts::Node, b: &ts::Node| {
                self.node(kind, n, vec![self.lower(*a), self.lower(*b)])
            };
            if let ([left], [right]) = (&left[..], &right[..]) {
                return vec![one(left, right)];
            }
            let mut out = vec![self.node(kind, n, vec![self.tuple(&left), self.tuple(&right)])];
            if left.len() == right.len() {
                out.extend(left.iter().zip(&right).map(|(a, b)| one(a, b)))
            }
            out
        };
        match n.kind() {
            "expression_statement" => out.extend(kids(n).first().map(|k| {
                let mut inner = self.lower(*k);
                if inner.kind == Kind::Dots {
                    inner = self.node("expr", n, vec![inner]);
                    return inner;
                }
                self.node("expr", n, vec![inner])
            })),
            "short_var_declaration" => {
                out.extend(pairs(list(n, "left"), list(n, "right"), "define"))
            }
            "assignment_statement" => {
                let kind = match field("operator").map_or("=", |o| o.kind()) {
                    "=" => "assign",
                    "+=" => "update",
                    _ => "change",
                };
                out.extend(pairs(list(n, "left"), list(n, "right"), kind))
            }
            "var_declaration" | "const_declaration" => {
                let all = specs(n);
                let group = all.len() > 1;
                let mut each = Vec::new();
                for spec in all {
                    let (names, values) = (declared(spec), list(spec, "value"));
                    let ty = spec.child_by_field_name("type");
                    each.extend(ty.map(|t| self.lower(t)));
                    if values.is_empty() {
                        each.push(self.node("declare", spec, self.many(names)))
                    } else {
                        each.extend(pairs(names, values, "define"))
                    }
                }
                if group {
                    let mut block = Node::new(Kind::List, "block", n.start_byte(), n.end_byte());
                    block.kids = each;
                    each = vec![block]
                }
                out.extend(each)
            }
            "import_declaration" => {
                for spec in kids(n).into_iter().flat_map(|k| match k.kind() {
                    "import_spec_list" => kids(k),
                    _ => vec![k],
                }) {
                    let path = spec.child_by_field_name("path");
                    out.push(self.node(
                        "import",
                        spec,
                        path.map(|p| self.lower(p)).into_iter().collect(),
                    ))
                }
            }
            "labeled_statement" => {
                let mut inner = Node::new(Kind::List, "block", n.start_byte(), n.end_byte());
                for k in kids(n).into_iter().filter(|k| k.kind() != "label_name") {
                    self.statement(k, &mut inner.kids)
                }
                out.push(inner)
            }
            "if_statement" => {
                let mut parts = Vec::new();
                parts.extend(field("condition").map(|c| self.lower(c)));
                parts.extend(field("consequence").map(|b| self.block(b)));
                parts.extend(field("alternative").map(|b| match b.kind() {
                    "block" => self.block(b),
                    _ => {
                        let mut inner =
                            Node::new(Kind::List, "block", b.start_byte(), b.end_byte());
                        self.statement(b, &mut inner.kids);
                        inner
                    }
                }));
                self.started(n, self.node("if", n, parts), out)
            }
            "for_statement" => {
                let body = field("body");
                let head = kids(n).into_iter().find(|k| Some(*k) != body);
                let block = body.map(|b| self.block(b));
                match head.filter(|h| h.kind() == "range_clause") {
                    Some(head) => {
                        let mut names = Node::new(Kind::List, "many", 0, 0);
                        names.kids = self.many(list(head, "left"));
                        let of = head.child_by_field_name("right").map(|r| self.lower(r));
                        let parts = [names].into_iter().chain(of).chain(block);
                        out.push(self.node("range", n, parts.collect()))
                    }
                    None => {
                        let mut parts = Vec::new();
                        for k in head.into_iter().flat_map(|h| match h.kind() {
                            "for_clause" => kids(h),
                            _ => vec![h],
                        }) {
                            match k.kind().ends_with("_statement")
                                || k.kind().ends_with("_declaration")
                            {
                                true => {
                                    let mut inner = Node::new(
                                        Kind::List,
                                        "block",
                                        k.start_byte(),
                                        k.end_byte(),
                                    );
                                    self.statement(k, &mut inner.kids);
                                    parts.push(inner)
                                }
                                false => parts.push(self.lower(k)),
                            }
                        }
                        out.push(self.node("for", n, parts.into_iter().chain(block).collect()))
                    }
                }
            }
            "expression_switch_statement" | "type_switch_statement" | "select_statement" => {
                let mut parts: Vec<_> = field("value").map(|v| self.lower(v)).into_iter().collect();
                for case in kids(n).into_iter().filter(|k| k.kind().ends_with("_case")) {
                    let mut body = self.block(case);
                    let values: Vec<_> = list(case, "value");
                    let tests = body
                        .kids
                        .iter()
                        .take_while(|k| values.iter().any(|v| v.byte_range().contains(&k.start)));
                    let count = tests.count();
                    body.kids.drain(..count);
                    let mut all = self.many(values);
                    all.push(body);
                    parts.push(self.node("case", case, all))
                }
                self.started(n, self.node("switch", n, parts), out)
            }
            "receive_statement" => match list(n, "left") {
                left if left.is_empty() => {
                    out.extend(field("right").map(|r| self.node("expr", n, vec![self.lower(r)])))
                }
                left => out.extend(pairs(left, list(n, "right"), "define")),
            },
            "block" => out.push(self.block(n)),
            "return_statement" => {
                let values = kids(n).first().map_or(Vec::new(), |k| kids(*k));
                out.push(self.node("return", n, self.many(values)))
            }
            "function_declaration" | "method_declaration" => out.push(self.function(n)),
            "package_clause" | "empty_statement" => {}
            _ => out.push(self.lower(n)),
        }
    }

    /// `if a; b { }` is a block of both.
    fn started(&self, n: ts::Node, then: Node, out: &mut Vec<Node>) {
        let Some(first) = n.child_by_field_name("initializer") else {
            return out.push(then);
        };
        let mut block = Node::new(Kind::List, "block", n.start_byte(), n.end_byte());
        self.statement(first, &mut block.kids);
        block.kids.push(then);
        out.push(block)
    }

    fn function(&self, n: ts::Node) -> Node {
        let field = |name| n.child_by_field_name(name);
        let body = field("body").map_or(self.null(), |b| self.block(b));
        let part = |name| field(name).map_or(self.null(), |p| self.lower(p));
        let name = field("name").map_or(self.null(), |p| self.word(p));
        // `func() (b bool)` returns a `bool`.
        let result = || match field("result").map(|r| (r.kind(), kids(r))) {
            Some(("parameter_list", all)) if all.len() == 1 => {
                let ty = all[0].child_by_field_name("type");
                ty.map_or(self.null(), |t| self.lower(t))
            }
            _ => part("result"),
        };
        let kids = match n.kind() {
            "func_literal" => vec![part("parameters"), result(), body],
            _ => vec![part("receiver"), name, part("parameters"), body],
        };
        let mut out = self.node(n.kind(), n, kids);
        out.start = n.start_byte();
        out
    }

    fn lower(&self, n: ts::Node) -> Node {
        let field = |name| n.child_by_field_name(name);
        let other = || self.node(n.kind(), n, self.many(kids(n)));
        match n.kind() {
            "identifier" | "type_identifier" | "package_identifier" => self.name(n),
            "field_identifier" | "label_name" | "blank_identifier" | "int_literal"
            | "float_literal" | "imaginary_literal" | "rune_literal" | "true" | "false" | "nil"
            | "iota" => {
                let mut out = self.word(n);
                if n.kind() == "int_literal"
                    && let Some(value) = number(self.text(n))
                {
                    out.text = value.to_string().into()
                }
                if n.kind() == "field_identifier" && !self.pattern {
                    out.kids.extend(self.typed(n))
                }
                out
            }
            "interpreted_string_literal" | "raw_string_literal" => {
                let text = self.text(n);
                let text = text.get(1..text.len() - 1).unwrap_or("");
                let start = n.start_byte() + 1;
                let mut out = Node::new(Kind::Lit, text, n.start_byte(), n.end_byte());
                out.kids = vec![Node::new(Kind::Str, text, start, start + text.len())];
                if self.pattern {
                    if let Some(re) = text.strip_prefix("=~/").and_then(|t| t.strip_suffix('/')) {
                        out.kind = like(&re.replace("META__", "$"));
                    }
                    out.text = match text {
                        "ANY__" => "...".into(),
                        t => t.replace("META__", "$").into(),
                    };
                }
                out
            }
            "parenthesized_expression" | "parenthesized_type" => match kids(n).first() {
                Some(k) => self.lower(*k),
                None => other(),
            },
            "selector_expression" => match (field("operand"), field("field")) {
                (Some(object), Some(name)) => {
                    self.node("dot", n, vec![self.lower(object), self.lower(name)])
                }
                _ => other(),
            },
            "qualified_type" => match (field("package"), field("name")) {
                (Some(package), Some(name)) => {
                    self.node("dot", n, vec![self.name(package), self.word(name)])
                }
                _ => other(),
            },
            "pointer_type" => self.node("pointer", n, self.many(kids(n))),
            "generic_type" if !self.pattern => other(),
            "call_expression" => {
                let (Some(target), Some(args)) = (field("function"), field("arguments")) else {
                    return other();
                };
                let deep = self.pattern && self.text(target) == "DEEP__";
                let mut all = self.many(kids(args));
                if deep {
                    let mut out = self.node("", n, all);
                    out.kind = Kind::Deep;
                    return out;
                }
                // `new(T)` counts as `T{}`.
                if matches!(self.text(target), "new" | RENAMED) && !self.pattern && all.len() == 1 {
                    let fields = Node::new(Kind::List, "fields", 0, 0);
                    let ty = self.plain(kids(args)[0]);
                    all.clear();
                    let mut made = self.node("literal", args, vec![ty, fields]);
                    (made.start, made.end) = (args.start_byte(), args.end_byte());
                    all.push(made)
                }
                let args = self.list("args", args, all);
                self.node("call", n, vec![self.lower(callee(target)), args])
            }
            "type_conversion_expression" => {
                let (Some(ty), Some(value)) = (field("type"), field("operand")) else {
                    return other();
                };
                // `f[T](x)`
                if ty.kind() == "generic_type"
                    && let Some(target) = ty.child_by_field_name("type")
                {
                    let mut args = Node::new(Kind::List, "args", 0, 0);
                    args.kids.push(self.lower(value));
                    return self.node("call", n, vec![self.lower(target), args]);
                }
                let name = value.kind() == "identifier";
                let mut value = self.lower(value);
                let (start, end) = operand(n);
                // A policy sees a plain name without them when it looks into the conversion.
                let plain = (name && !self.pattern).then(|| value.clone());
                let mut next = (!self.pattern).then_some(&mut value);
                while let Some(node) = next {
                    (node.start, node.end) = (start, end);
                    next = node.kids.get_mut(1).filter(|_| node.kind == Kind::Value);
                }
                let ty = self.lower(ty);
                let parts = match plain {
                    Some(plain) => vec![plain, ty, value],
                    None => vec![value, ty],
                };
                self.node("cast", n, parts)
            }
            "type_assertion_expression" => {
                let (Some(value), Some(ty)) = (field("operand"), field("type")) else {
                    return other();
                };
                let result = ty.child_by_field_name("result");
                match result.filter(|_| self.pattern && ty.kind() == "function_type") {
                    Some(ty) => self.node("typed", n, vec![self.lower(value), self.lower(ty)]),
                    None => self.node("assertion", n, vec![self.lower(value), self.lower(ty)]),
                }
            }
            "binary_expression" => {
                let op = field("operator").map_or("", |o| o.kind());
                let parts = [field("left"), field("right")];
                let parts = parts.into_iter().flatten().collect();
                let out = self.node(op, n, self.many(parts));
                self.valued(n, out)
            }
            "unary_expression" => {
                let op = field("operator").map_or("", |o| o.kind());
                let value = field("operand").map(|k| self.lower(k));
                self.node(&format!("unary{op}"), n, value.into_iter().collect())
            }
            "composite_literal" => {
                let (Some(ty), Some(body)) = (field("type"), field("body")) else {
                    return other();
                };
                let map = matches!(
                    ty.kind(),
                    "map_type" | "slice_type" | "array_type" | "implicit_length_array_type"
                );
                let fields = self.list("fields", body, self.fields(body, map));
                self.node("literal", n, vec![self.lower(ty), fields])
            }
            "literal_value" => self.list("fields", n, self.fields(n, true)),
            "literal_element" if kids(n).len() == 1 => self.lower(kids(n)[0]),
            "variadic_argument" => self.node("spread", n, self.many(kids(n))),
            "func_literal" => self.function(n),
            "block" => self.block(n),
            "parameter_list" => {
                let mut out = Node::new(Kind::List, "params", n.start_byte(), n.end_byte());
                for p in kids(n) {
                    let ty = p.child_by_field_name("type");
                    if self.pattern && ty.is_some_and(|t| self.text(t) == "DOTS__") {
                        out.kids.push(Node::new(Kind::Dots, "", 0, 0));
                        continue;
                    }
                    let mut c = p.walk();
                    let names: Vec<_> = p
                        .children_by_field_name("name", &mut c)
                        .filter(|k| k.is_named())
                        .collect();
                    let whole = |t: &ts::Node| self.pattern && self.text(*t).starts_with("META__");
                    if let Some(all) = ty.filter(whole).filter(|_| names.is_empty()) {
                        out.kids.push(self.word(all));
                        continue;
                    }
                    let ty = || ty.map(|t| self.lower(t));
                    if names.is_empty() {
                        out.kids
                            .push(self.node("parameter", p, ty().into_iter().collect()))
                    }
                    for name in names {
                        let parts = [self.word(name)].into_iter().chain(ty());
                        out.kids.push(self.node("parameter", p, parts.collect()))
                    }
                }
                out
            }
            _ => other(),
        }
    }

    fn fields(&self, n: ts::Node, map: bool) -> Vec<Node> {
        let field = |k: ts::Node| {
            let (Some(key), Some(value)) =
                (k.child_by_field_name("key"), k.child_by_field_name("value"))
            else {
                return self.lower(element(k));
            };
            let mut key = element(key);
            while key.kind() == "parenthesized_expression"
                && let Some(inner) = kids(key).first()
            {
                key = *inner
            }
            let key = match key.kind() {
                "identifier" if !map => self.word(key),
                _ => self.lower(key),
            };
            self.node("keyed", k, vec![key, self.lower(element(value))])
        };
        kids(n).into_iter().map(field).collect()
    }
}
