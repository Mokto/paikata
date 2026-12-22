//! A Java or Kotlin file reduced to what taint analysis follows: values, places and control flow.
use super::{
    Const, Names, after, child, child_token, declared, has_modifier, is_class, kids, member,
};
use std::{
    collections::{HashMap, HashSet},
    rc::Rc,
};
use tree_sitter as ts;

pub(in super::super) type Name = Rc<str>;
/// A variable, by where it is declared. Others are numbered by name, from the top.
pub(in super::super) type Var = usize;

#[derive(Debug)]
pub(in super::super) struct Expr {
    pub start: usize,
    pub end: usize,
    pub kind: E,
}

#[derive(Debug)]
pub(in super::super) enum E {
    /// Nothing to follow.
    Value,
    Text(Name),
    Number(i64),
    Var(Var),
    /// `this.x`
    Own(Var),
    This,
    Field(Box<Expr>, Name),
    /// `x?.y`, which Opengrep doesn't see as a place.
    Safe(Box<Expr>, Name),
    Index(Box<Expr>, Box<Expr>),
    Call(On, Name, Vec<Expr>),
    New(Name, Vec<Expr>),
    Named(Name, Box<Expr>),
    Lambda(usize),
    /// Tainted when any part is.
    All(Vec<Expr>),
    Array(Vec<Expr>),
    Paren(Box<Expr>),
    /// The same value in another place, such as a cast.
    Same(Box<Expr>),
    /// `a instanceof B b`
    Is(Box<Expr>, Var),
    /// Values of which one is taken, after a condition.
    Either(Box<Expr>, Vec<Expr>),
    Assign(Box<Expr>, Box<Expr>),
    Update(Box<Expr>, Box<Expr>),
    /// A statement that has a value.
    Do(Box<S>),
}

#[derive(Debug)]
pub(in super::super) enum On {
    /// A call without a receiver.
    Bare,
    This,
    Super,
    Value(Box<Expr>),
    /// `x?.f()`
    Safe(Box<Expr>),
    /// A variable that holds a function.
    Code(Var),
}

#[derive(Debug)]
pub(in super::super) struct Case {
    pub tests: Vec<Expr>,
    /// Whether a constant takes it.
    pub always: Option<bool>,
    pub body: Vec<S>,
}

#[derive(Debug)]
pub(in super::super) struct Loop {
    pub start: Vec<S>,
    pub test: Option<Expr>,
    /// A constant test.
    pub always: Option<bool>,
    pub step: Vec<Expr>,
    pub body: Vec<S>,
    /// The body runs before the test.
    pub first: bool,
}

#[derive(Debug)]
pub(in super::super) enum S {
    Expr(Expr),
    Let(Vec<Var>, Option<Expr>),
    If(Expr, Option<bool>, Vec<S>, Vec<S>),
    Loop(Loop),
    Each(Vec<Var>, Expr, Vec<S>),
    Switch {
        on: Option<Box<S>>,
        cases: Vec<Case>,
        falls: bool,
        default: bool,
    },
    Try {
        with: Vec<S>,
        body: Vec<S>,
        catches: Vec<(Option<Var>, Vec<S>)>,
        last: Option<Vec<S>>,
    },
    Return(Option<Expr>),
    Throw(Expr),
    Break(Option<Name>),
    Continue(Option<Name>),
    Block(Vec<S>),
    Labeled(Name, Vec<S>),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(in super::super) enum Role {
    Method,
    Constructor,
    /// Code that runs when an object is made.
    Start,
    Lambda,
}

#[derive(Debug)]
pub(in super::super) struct Function {
    pub class: usize,
    pub role: Role,
    /// Each parameter, and whether it takes the remaining arguments.
    pub params: Vec<(Var, bool)>,
    pub names: Vec<Name>,
    pub body: Option<Vec<S>>,
    /// Whether the last statement is the result.
    pub value: bool,
    /// The fields it names as `this.x`.
    pub own: HashSet<Var>,
}

#[derive(Debug, Default)]
pub(in super::super) struct Class {
    pub name: Name,
    pub outer: Option<usize>,
    /// The last function of each name.
    pub functions: HashMap<Name, usize>,
    pub made: Vec<usize>,
    pub fields: HashMap<Name, Var>,
    /// Fields that keep the value they are declared with.
    pub fixed: Vec<(Var, Expr)>,
}

#[derive(Debug, Default)]
pub(in super::super) struct Program {
    pub java: bool,
    pub functions: Vec<Function>,
    pub classes: Vec<Class>,
    /// Where the lambdas are.
    pub lambdas: HashSet<(usize, usize)>,
    /// Declared types, without packages and arguments.
    pub types: HashMap<Var, Name>,
    /// The classes of the objects that variables start with.
    pub starts: HashMap<Var, Name>,
    /// Numbers for names that nothing declares.
    pub others: HashMap<Name, Var>,
}

pub(super) struct Build<'a, 's> {
    pub(super) names: &'a Names<'s>,
    pub(super) out: Program,
    class: usize,
    own: HashSet<Var>,
}

impl<'a, 's> Build<'a, 's> {
    pub(super) fn run(names: &'a Names<'s>, java: bool, root: ts::Node) -> Program {
        let mut b = Build {
            names,
            out: Program {
                java,
                ..Default::default()
            },
            class: 0,
            own: HashSet::new(),
        };
        // Kotlin's functions outside classes, and a script's statements.
        b.out.classes.push(Class::default());
        b.members(root);
        b.out
    }

    fn text(&self, n: ts::Node) -> &'s str {
        self.names.text(n)
    }

    fn other(&mut self, name: &str) -> Var {
        let next = usize::MAX - self.out.others.len();
        *self.out.others.entry(name.into()).or_insert(next)
    }

    fn var(&mut self, name: ts::Node) -> Var {
        match self.names.ids.get(&name.start_byte()) {
            Some(id) if *id < usize::MAX / 2 => *id,
            _ => self.other(self.text(name)),
        }
    }

    /// The field that `this.x` names here.
    fn own(&mut self, name: &str) -> Var {
        let mut class = Some(self.class);
        let mut found = None;
        while let Some(c) = class {
            found = self.out.classes[c].fields.get(name).copied();
            if found.is_some() {
                break;
            }
            class = self.out.classes[c].outer;
        }
        let id = found.unwrap_or_else(|| self.other(name));
        self.own.insert(id);
        id
    }

    /// A type's name without its package and arguments.
    fn ty(&self, n: ts::Node) -> Name {
        let text = self.text(n);
        let text = text.split(['<', '?', '(', ' ']).next().unwrap_or("");
        text.rsplit('.').next().unwrap_or("").into()
    }

    fn made(&self, value: &Expr) -> Option<Name> {
        match &value.kind {
            E::New(ty, _) => Some(ty.clone()),
            E::Call(On::Bare, name, _)
                if !self.out.java && name.starts_with(|c: char| c.is_uppercase()) =>
            {
                Some(name.clone()).filter(|n| !super::super::taint::is_map(n, false))
            }
            E::Paren(e) => self.made(e),
            _ => None,
        }
    }

    // Classes and functions

    fn class(&mut self, n: ts::Node, name: Name) -> usize {
        let id = self.out.classes.len();
        self.out.classes.push(Class {
            name,
            outer: Some(self.class),
            ..Default::default()
        });
        let outer = std::mem::replace(&mut self.class, id);
        self.members(n);
        self.class = outer;
        if n.kind() == "companion_object" {
            let functions = self.out.classes[id].functions.clone();
            for (name, f) in functions {
                let all = &mut self.out.classes[outer].functions;
                all.entry(name).or_insert(f);
            }
        }
        id
    }

    fn members(&mut self, n: ts::Node) {
        let mut all = Vec::new();
        for k in kids(n) {
            match k.kind() {
                "class_body"
                | "enum_body"
                | "enum_class_body"
                | "interface_body"
                | "enum_body_declarations"
                | "annotation_type_body" => {
                    for k in kids(k) {
                        if k.kind() == "enum_body_declarations" {
                            all.extend(kids(k))
                        } else {
                            all.push(k)
                        }
                    }
                }
                "primary_constructor" => {
                    let list = child(k, "class_parameters").unwrap_or(k);
                    all.extend(kids(list))
                }
                _ => all.push(k),
            }
        }
        // Fields first: a method can come before the field it uses.
        for k in &all {
            let class = &mut self.out.classes[self.class];
            for (_, name, _) in declared(*k) {
                class
                    .fields
                    .insert(self.names.text(name).into(), name.start_byte());
            }
            if k.kind() == "class_parameter"
                && let Some(name) = child(*k, "simple_identifier")
            {
                class
                    .fields
                    .insert(self.names.text(name).into(), name.start_byte());
            }
        }
        let mut script = Vec::new();
        for k in all {
            if !self.out.java && self.class == 0 && !kind_is_head(k.kind()) {
                match k.kind() {
                    "property_declaration" => script.push(k),
                    "function_declaration" | "class_declaration" | "object_declaration" => {}
                    _ => {
                        script.push(k);
                        continue;
                    }
                }
            }
            self.member(k)
        }
        if !script.is_empty() {
            let mut body = Vec::new();
            for k in script {
                self.statement(k, &mut body)
            }
            self.start(body)
        }
    }

    fn member(&mut self, n: ts::Node) {
        match n.kind() {
            "field_declaration" | "constant_declaration" | "property_declaration" => {
                let fixed = has_modifier(n, &["final"])
                    || child(n, "binding_pattern_kind").is_some_and(|k| self.text(k) == "val")
                    || n.kind() == "constant_declaration";
                let fixed = fixed && child(n, "property_delegate").is_none();
                let own = std::mem::take(&mut self.own);
                for s in self.variables(n) {
                    let S::Let(vars, Some(value)) = s else {
                        continue;
                    };
                    if fixed && let [var] = vars[..] {
                        self.out.classes[self.class].fixed.push((var, value))
                    } else {
                        self.start(vec![S::Expr(value)])
                    }
                }
                self.own = own;
                for k in kids(n) {
                    if matches!(k.kind(), "getter" | "setter") {
                        self.function(k, Role::Method, "");
                    }
                }
            }
            "class_parameter" => {
                if let (Some(name), Some(ty)) = (child(n, "simple_identifier"), kids(n).pop()) {
                    let ty = self.ty(ty);
                    self.out.types.insert(name.start_byte(), ty);
                }
            }
            "method_declaration" | "function_declaration" => {
                let name = n
                    .child_by_field_name("name")
                    .or_else(|| child(n, "simple_identifier"));
                let name = name.map_or("", |n| self.text(n));
                self.function(n, Role::Method, name);
            }
            "constructor_declaration"
            | "compact_constructor_declaration"
            | "secondary_constructor" => {
                self.function(n, Role::Constructor, "");
            }
            // Opengrep doesn't analyse `static { }`.
            "block" => {
                let body = self.block(n);
                self.start(body)
            }
            "anonymous_initializer" => {
                let body = child(n, "statements").map_or(Vec::new(), |b| self.block(b));
                self.start(body)
            }
            "enum_constant" | "enum_entry" => {
                if let Some(args) = n.child_by_field_name("arguments") {
                    let args = self.args(args).into_iter().map(S::Expr).collect();
                    self.start(args)
                }
                if kids(n).iter().any(|k| k.kind().ends_with("_body")) {
                    self.class(n, "".into());
                }
            }
            "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration"
            | "annotation_type_declaration"
            | "object_declaration"
            | "companion_object" => {
                let name = n
                    .child_by_field_name("name")
                    .or_else(|| child(n, "type_identifier"));
                let name = name.map_or("".into(), |n| self.text(n).into());
                self.class(n, name);
            }
            _ => {}
        }
    }

    fn start(&mut self, body: Vec<S>) {
        let id = self.out.functions.len();
        self.out.functions.push(Function {
            class: self.class,
            role: Role::Start,
            params: Vec::new(),
            names: Vec::new(),
            body: Some(body),
            value: false,
            own: std::mem::take(&mut self.own),
        });
        self.out.classes[self.class].made.push(id);
    }

    fn function(&mut self, n: ts::Node, role: Role, name: &str) -> usize {
        let outer = std::mem::take(&mut self.own);
        let list = n
            .child_by_field_name("parameters")
            .or_else(|| child(n, "function_value_parameters"))
            .or_else(|| child(n, "lambda_parameters"))
            .or_else(|| child(n, "inferred_parameters"));
        let (mut params, mut names) = (Vec::new(), Vec::new());
        let given = match list {
            Some(p) if p.kind() == "identifier" => vec![p],
            Some(p) => kids(p),
            None => Vec::new(),
        };
        let (mut rest, mut first) = (false, Vec::new());
        for p in given {
            if p.kind() == "parameter_modifiers" {
                continue;
            }
            if p.kind() == "multi_variable_declaration" {
                let whole = usize::MAX / 2 + p.start_byte();
                let vars = kids(p)
                    .into_iter()
                    .filter_map(|v| child(v, "simple_identifier"));
                let vars = vars.map(|v| self.var(v)).collect();
                let value = Expr {
                    kind: E::Var(whole),
                    ..value(p)
                };
                first.push(S::Let(vars, Some(value)));
                names.push("".into());
                params.push((whole, false));
                continue;
            }
            let name = match p.kind() {
                "identifier" => Some(p),
                "spread_parameter" => {
                    rest = true;
                    child(p, "variable_declarator").and_then(|d| d.child_by_field_name("name"))
                }
                "formal_parameter" | "parameter" | "variable_declaration" => p
                    .child_by_field_name("name")
                    .or_else(|| child(p, "simple_identifier")),
                _ => None,
            };
            let Some(name) = name else { continue };
            let var = self.var(name);
            let ty = p
                .child_by_field_name("type")
                .or_else(|| kids(p).into_iter().find(|k| k.kind().ends_with("_type")));
            if let Some(ty) = ty {
                let ty = self.ty(ty);
                self.out.types.insert(var, ty);
            }
            names.push(self.text(name).into());
            params.push((var, std::mem::take(&mut rest)))
        }
        if role == Role::Lambda && !self.out.java && list.is_none() {
            let it = self.other("it");
            names.push("it".into());
            params.push((it, false))
        }
        let mut value = false;
        let body = n
            .child_by_field_name("body")
            .or_else(|| child(n, "function_body"))
            .or_else(|| child(n, "statements"));
        let body = body.map(|b| match b.kind() {
            "block" | "constructor_body" | "statements" => {
                value = role == Role::Lambda && !self.out.java;
                self.block(b)
            }
            "function_body" => match after(b, "=") {
                Some(e) => vec![S::Expr(self.expr(e))],
                None => child(b, "statements").map_or(Vec::new(), |b| self.block(b)),
            },
            // Opengrep follows no result from `x -> y` or `fun f() = y`.
            _ => vec![S::Expr(self.expr(b))],
        });
        let body = body.map(|b| first.into_iter().chain(b).collect());
        let own = std::mem::replace(&mut self.own, outer);
        if role == Role::Lambda {
            self.own.extend(&own)
        }
        let id = self.out.functions.len();
        self.out.functions.push(Function {
            class: self.class,
            role,
            params,
            names,
            body,
            value,
            own,
        });
        let class = &mut self.out.classes[self.class];
        match role {
            // Calls don't find extension functions.
            Role::Method if child_token(n, ".").is_none() => {
                class.functions.insert(name.into(), id);
            }
            Role::Constructor => class.made.push(id),
            _ => {}
        }
        id
    }

    // Statements

    /// The statements of a body, which may be a single one without braces.
    fn block(&mut self, n: ts::Node) -> Vec<S> {
        let mut out = Vec::new();
        match n.kind() {
            "block"
            | "constructor_body"
            | "statements"
            | "control_structure_body"
            | "switch_block_statement_group"
            | "switch_rule" => {
                for k in kids(n) {
                    match k.kind() {
                        "statements" => out.extend(self.block(k)),
                        "label" | "switch_label" => {}
                        _ => self.statement(k, &mut out),
                    }
                }
            }
            _ => self.statement(n, &mut out),
        }
        out
    }

    fn variables(&mut self, n: ts::Node) -> Vec<S> {
        let mut out = Vec::new();
        if let Some(many) = child(n, "multi_variable_declaration") {
            let vars = kids(many)
                .into_iter()
                .filter_map(|v| child(v, "simple_identifier"));
            let vars = vars.map(|v| self.var(v)).collect();
            let value = after(n, "=").map(|v| self.expr(v));
            return vec![S::Let(vars, value)];
        }
        let shared = n.child_by_field_name("type").map(|t| self.ty(t));
        for (var, name, value) in declared(n) {
            let id = self.var(name);
            let value = value.map(|v| self.expr(v));
            let own = kids(var)
                .into_iter()
                .find(|k| k.kind().ends_with("_type"))
                .filter(|_| !self.out.java)
                .map(|t| self.ty(t));
            let ty = shared.clone().filter(|t| **t != *"var").or(own);
            let start = value.as_ref().and_then(|v| self.made(v));
            if let Some(ty) = &start {
                self.out.starts.insert(id, ty.clone());
            }
            if let Some(ty) = ty.or(start) {
                self.out.types.insert(id, ty);
            }
            out.push(S::Let(vec![id], value))
        }
        out
    }

    /// The outcome of a test that Opengrep can work out.
    fn constant(&self, n: ts::Node) -> Option<bool> {
        let inner = || kids(n).pop();
        match n.kind() {
            "parenthesized_expression" => self.constant(inner()?),
            "unary_expression" | "prefix_expression" if self.text(n).starts_with('!') => {
                Some(!self.constant(inner()?)?)
            }
            "binary_expression"
            | "comparison_expression"
            | "equality_expression"
            | "conjunction_expression"
            | "disjunction_expression" => {
                let [a, b] = kids(n)[..] else { return None };
                let op = n.child(1)?.kind();
                match op {
                    "&&" | "||" => {
                        let (a, b) = (self.constant(a)?, self.constant(b)?);
                        return Some(if op == "&&" { a && b } else { a || b });
                    }
                    _ => {}
                }
                let equal = match (self.number(a), self.number(b)) {
                    (Some(a), Some(b)) => {
                        return Some(match op {
                            "<" => a < b,
                            ">" => a > b,
                            "<=" => a <= b,
                            ">=" => a >= b,
                            "==" => a == b,
                            "!=" => a != b,
                            _ => return None,
                        });
                    }
                    _ => match (self.names.eval(a)?, self.names.eval(b)?) {
                        (Const::Some, _) | (_, Const::Some) => return None,
                        (Const::Null, Const::Null) => true,
                        (Const::Null, _) | (_, Const::Null) => false,
                        (Const::Text(a), Const::Text(b)) => a == b,
                        (Const::Bool(a), Const::Bool(b)) => a == b,
                        _ => return None,
                    },
                };
                match op {
                    "==" => Some(equal),
                    "!=" => Some(!equal),
                    _ => None,
                }
            }
            _ => match self.names.eval(n) {
                Some(Const::Bool(b)) => Some(b),
                _ => None,
            },
        }
    }

    fn number(&self, n: ts::Node) -> Option<f64> {
        match n.kind() {
            "parenthesized_expression" => self.number(kids(n).pop()?),
            "unary_expression" | "prefix_expression" if self.text(n).starts_with('-') => {
                Some(-self.number(kids(n).pop()?)?)
            }
            "decimal_floating_point_literal" | "real_literal" => self.text(n).parse().ok(),
            "hex_integer_literal" | "hex_literal" => {
                let digits = self.text(n).get(2..)?;
                Some(i64::from_str_radix(digits, 16).ok()? as f64)
            }
            "binary_expression" | "additive_expression" | "multiplicative_expression" => {
                let [a, b] = kids(n)[..] else { return None };
                let (a, b) = (self.number(a)?, self.number(b)?);
                match n.child(1)?.kind() {
                    "+" => Some(a + b),
                    "-" => Some(a - b),
                    "*" => Some(a * b),
                    "/" if b != 0.0 => Some((a / b).trunc()),
                    _ => None,
                }
            }
            _ => match self.names.eval(n) {
                Some(Const::Int(i)) => Some(i as f64),
                _ => None,
            },
        }
    }

    /// Whether a `case` is the one a constant takes.
    fn same(&self, on: Option<ts::Node>, test: ts::Node) -> Option<bool> {
        match (self.number(on?), self.number(test)) {
            (Some(a), Some(b)) => return Some(a == b),
            (None, None) => {}
            _ => return None,
        }
        match (self.names.eval(on?)?, self.names.eval(test)?) {
            (Const::Text(a), Const::Text(b)) => Some(a == b),
            _ => None,
        }
    }

    /// Whether a test names nothing that could change.
    fn steady(&self, test: ts::Node) -> bool {
        !matches!(test.kind(), "identifier" | "simple_identifier")
            && kids(test).into_iter().all(|k| self.steady(k))
    }

    fn label(&self, n: ts::Node) -> Option<Name> {
        kids(n)
            .into_iter()
            .find(|k| matches!(k.kind(), "identifier" | "label"))
            .map(|k| self.text(k).trim_matches('@').into())
    }

    fn statement(&mut self, n: ts::Node, out: &mut Vec<S>) {
        let field = |name| n.child_by_field_name(name);
        match n.kind() {
            "local_variable_declaration" | "resource" | "property_declaration" => {
                let vars = self.variables(n);
                if vars.is_empty() {
                    out.extend(kids(n).into_iter().map(|k| S::Expr(self.expr(k))))
                }
                out.extend(vars)
            }
            "block" | "statements" | "control_structure_body" => {
                let body = self.block(n);
                out.push(S::Block(body))
            }
            "labeled_statement" => {
                let mut body = Vec::new();
                if let Some(k) = kids(n).pop() {
                    self.statement(k, &mut body)
                }
                match self.label(n) {
                    Some(name) => out.push(S::Labeled(name, body)),
                    None => out.extend(body),
                }
            }
            "expression_statement" | "synchronized_statement" | "assert_statement" => {
                for k in kids(n) {
                    if k.kind() == "block" {
                        out.extend(self.block(k))
                    } else {
                        self.statement(k, out)
                    }
                }
            }
            "if_statement" | "if_expression" => {
                let Some(test) = field("condition") else {
                    return;
                };
                let always = self.constant(test);
                let test = self.expr(test);
                let yes = field("consequence").map_or(Vec::new(), |b| self.block(b));
                let no = field("alternative").map_or(Vec::new(), |b| self.block(b));
                out.push(S::If(test, always, yes, no))
            }
            "while_statement" | "do_statement" | "do_while_statement" | "for_statement"
                if self.out.java || n.kind() != "for_statement" =>
            {
                let body = field("body").or_else(|| {
                    child(n, "control_structure_body").or_else(|| child(n, "statements"))
                });
                let test = field("condition").or_else(|| {
                    let mut all = kids(n).into_iter();
                    all.find(|k| Some(*k) != body && !self.out.java)
                });
                let mut c = n.walk();
                let first: Vec<_> = n.children_by_field_name("init", &mut c).collect();
                let mut c = n.walk();
                let step: Vec<_> = n.children_by_field_name("update", &mut c).collect();
                let mut start = Vec::new();
                for k in first {
                    self.statement(k, &mut start)
                }
                out.push(S::Loop(Loop {
                    start,
                    always: match test {
                        // A variable can change inside the loop.
                        Some(t) if self.steady(t) => self.constant(t),
                        Some(_) => None,
                        None => Some(true),
                    },
                    test: test.map(|t| self.expr(t)),
                    step: step.into_iter().map(|k| self.expr(k)).collect(),
                    body: body.map_or(Vec::new(), |b| self.block(b)),
                    first: n.kind().starts_with("do_"),
                }))
            }
            "enhanced_for_statement" | "for_statement" => {
                let body = field("body").or_else(|| child(n, "control_structure_body"));
                let vars: Vec<_> = match field("name") {
                    Some(name) => vec![name],
                    None => kids(n)
                        .into_iter()
                        .filter(|k| k.kind().ends_with("variable_declaration"))
                        .flat_map(|k| match k.kind() {
                            "multi_variable_declaration" => kids(k),
                            _ => vec![k],
                        })
                        .filter_map(|k| child(k, "simple_identifier"))
                        .collect(),
                };
                let vars: Vec<_> = vars.into_iter().map(|v| self.var(v)).collect();
                if let (Some(ty), [var]) = (field("type"), &vars[..]) {
                    let ty = self.ty(ty);
                    if *ty != *"var" {
                        self.out.types.insert(*var, ty);
                    }
                }
                let of = field("value").or_else(|| after(n, "in"));
                let Some(of) = of else { return };
                let of = self.expr(of);
                let body = body.map_or(Vec::new(), |b| self.block(b));
                out.push(S::Each(vars, of, body))
            }
            "switch_expression" | "when_expression" => {
                let s = self.switch(n);
                out.push(s)
            }
            "try_statement" | "try_with_resources_statement" | "try_expression" => {
                let s = self.attempt(n);
                out.push(s)
            }
            // Opengrep follows no value out of `yield`.
            "return_statement" => {
                let value = kids(n).pop().map(|v| self.expr(v));
                out.push(S::Return(value))
            }
            "yield_statement" => {
                out.extend(kids(n).pop().map(|v| S::Expr(self.expr(v))));
                out.push(S::Expr(value(n)));
                out.push(S::Break(None))
            }
            "throw_statement" => {
                if let Some(v) = kids(n).pop() {
                    out.push(S::Throw(self.expr(v)))
                }
            }
            "break_statement" => out.push(S::Break(self.label(n))),
            "continue_statement" => out.push(S::Continue(self.label(n))),
            "jump_expression" => {
                let word = self.text(n);
                let value = kids(n).into_iter().find(|k| k.kind() != "label");
                let to = child(n, "label").map(|l| self.text(l).trim_matches('@').into());
                out.push(match word {
                    _ if word.starts_with("return") => S::Return(value.map(|v| self.expr(v))),
                    _ if word.starts_with("throw") => match value {
                        Some(v) => S::Throw(self.expr(v)),
                        None => return,
                    },
                    _ if word.starts_with("break") => S::Break(to),
                    _ => S::Continue(to),
                })
            }
            // A Kotlin function in a function sees its variables.
            "function_declaration" => {
                self.member(n);
                let id = self.out.functions.len() - 1;
                out.push(S::Expr(Expr {
                    kind: E::Lambda(id),
                    ..value(n)
                }))
            }
            _ if is_class(n.kind()) || n.kind().ends_with("_declaration") => self.member(n),
            "explicit_constructor_invocation" => {
                let args = field("arguments").map_or(Vec::new(), |a| self.args(a));
                out.extend(args.into_iter().map(S::Expr))
            }
            ";" | "line_comment" | "block_comment" | "multiline_comment" => {}
            _ => out.push(S::Expr(self.expr(n))),
        }
    }

    fn switch(&mut self, n: ts::Node) -> S {
        let mut on = Vec::new();
        let subject = n.child_by_field_name("condition");
        if let Some(c) = subject {
            on.push(S::Expr(self.expr(c)))
        } else if let Some(c) = child(n, "when_subject") {
            let value = kids(c).pop().map(|v| self.expr(v));
            match child(c, "variable_declaration").and_then(|v| child(v, "simple_identifier")) {
                // Opengrep doesn't follow this one.
                Some(name) => {
                    let var = self.var(name);
                    on.push(S::Block(vec![
                        S::Expr(value.unwrap_or_else(|| self::value(c))),
                        S::Let(vec![var], None),
                    ]))
                }
                None => on.extend(value.map(S::Expr)),
            }
        }
        let body = n.child_by_field_name("body").unwrap_or(n);
        let (mut cases, mut falls, mut default) = (Vec::new(), false, false);
        for k in kids(body) {
            let (mut tests, mut always) = (Vec::new(), Some(false));
            match k.kind() {
                "switch_block_statement_group" | "switch_rule" => {
                    falls |= k.kind() != "switch_rule";
                    for l in kids(k) {
                        if l.kind() == "switch_label" {
                            let last = self.text(l).starts_with("default");
                            default |= last;
                            for t in kids(l) {
                                always = match (always, self.same(subject, t)) {
                                    (Some(true), _) | (_, Some(true)) => Some(true),
                                    (Some(false), Some(false)) => Some(false),
                                    _ => None,
                                }
                            }
                            if last {
                                always = None
                            }
                            tests.extend(kids(l).into_iter().map(|t| self.expr(t)))
                        }
                    }
                }
                "when_entry" => {
                    default |= self.text(k).starts_with("else");
                    always = None;
                    for l in kids(k) {
                        if l.kind() == "when_condition" {
                            tests.extend(kids(l).into_iter().map(|t| self.expr(t)))
                        }
                    }
                }
                _ => continue,
            }
            let body = match child(k, "control_structure_body") {
                Some(b) => self.block(b),
                None => self.block(k),
            };
            cases.push(Case {
                tests,
                always,
                body,
            })
        }
        S::Switch {
            on: on.pop().map(Box::new),
            cases,
            falls,
            default,
        }
    }

    fn attempt(&mut self, n: ts::Node) -> S {
        let mut with = Vec::new();
        let (mut body, mut catches, mut last) = (Vec::new(), Vec::new(), None);
        for k in kids(n) {
            match k.kind() {
                "resource_specification" => {
                    for r in kids(k) {
                        self.statement(r, &mut with)
                    }
                }
                "block" | "statements" => body = self.block(k),
                "catch_clause" | "catch_block" => {
                    let name = child(k, "catch_formal_parameter")
                        .and_then(|p| p.child_by_field_name("name"))
                        .or_else(|| child(k, "simple_identifier"));
                    let var = name.map(|n| self.var(n));
                    let body = k
                        .child_by_field_name("body")
                        .or_else(|| child(k, "statements"));
                    catches.push((var, body.map_or(Vec::new(), |b| self.block(b))))
                }
                "finally_clause" | "finally_block" => {
                    let body = child(k, "block").or_else(|| child(k, "statements"));
                    last = Some(body.map_or(Vec::new(), |b| self.block(b)))
                }
                _ => {}
            }
        }
        S::Try {
            with,
            body,
            catches,
            last,
        }
    }

    // Expressions

    fn args(&mut self, n: ts::Node) -> Vec<Expr> {
        kids(n).into_iter().map(|k| self.expr(k)).collect()
    }

    fn boxed(&mut self, n: ts::Node) -> Box<Expr> {
        Box::new(self.expr(n))
    }

    fn all(&mut self, n: ts::Node) -> E {
        E::All(self.args(n))
    }

    /// The operands of a long sum, which nests to the left.
    fn sum(&mut self, n: ts::Node) -> E {
        let mut parts = Vec::new();
        let mut next = n;
        while next.kind() == n.kind()
            && let [left, right] = kids(next)[..]
        {
            parts.push(right);
            next = left
        }
        if parts.is_empty() {
            return self.all(n);
        }
        parts.push(next);
        E::All(parts.into_iter().rev().map(|k| self.expr(k)).collect())
    }

    fn access(&mut self, object: Expr, name: ts::Node, safe: bool) -> E {
        let text = self.text(name);
        match object.kind {
            _ if safe => E::Safe(Box::new(object), text.into()),
            E::This => E::Own(self.own(text)),
            _ => E::Field(Box::new(object), text.into()),
        }
    }

    fn lambda(&mut self, n: ts::Node) -> E {
        E::Lambda(self.function(n, Role::Lambda, ""))
    }

    fn expr(&mut self, n: ts::Node) -> Expr {
        let kind = self.kind(n);
        let (mut start, mut end) = (n.start_byte(), n.end_byte());
        // As the patterns see them.
        match n.kind() {
            "lambda_expression" => {
                let params = n.child_by_field_name("parameters");
                let first = params.and_then(|p| match p.kind() {
                    "identifier" => Some(p),
                    _ => p.named_child(0),
                });
                let first = first.or_else(|| child_token(n, "->"));
                start = first.map_or(start, |f| f.start_byte());
                self.out.lambdas.insert((start, end));
            }
            "lambda_literal" => {
                self.out.lambdas.insert((start, end));
            }
            "when_expression" | "switch_expression" => end = last(n),
            _ => {}
        }
        Expr { start, end, kind }
    }

    fn on(object: Expr) -> On {
        match object.kind {
            E::This => On::This,
            _ => On::Value(Box::new(object)),
        }
    }

    fn call(&mut self, target: ts::Node, args: Vec<Expr>) -> E {
        match target.kind() {
            "simple_identifier" => {
                let on = match self.names.ids.get(&target.start_byte()) {
                    Some(id) if *id < usize::MAX / 2 => On::Code(*id),
                    _ => On::Bare,
                };
                E::Call(on, self.text(target).into(), args)
            }
            "navigation_expression" => {
                let (Some(object), Some(name)) = (target.named_child(0), member(target)) else {
                    return E::All(args);
                };
                let [name, ..] = name[..] else {
                    return E::All(args);
                };
                let on = if object.kind() == "super_expression" {
                    On::Super
                } else if child(target, "navigation_suffix").is_some_and(safe) {
                    On::Safe(self.boxed(object))
                } else {
                    Self::on(self.expr(object))
                };
                E::Call(on, self.text(name).into(), args)
            }
            _ => {
                let on = self.expr(target);
                E::Call(Self::on(on), "invoke".into(), args)
            }
        }
    }

    fn kind(&mut self, n: ts::Node) -> E {
        let field = |name| n.child_by_field_name(name);
        match n.kind() {
            "identifier" | "simple_identifier" | "interpolated_identifier" => match self.text(n) {
                "this" => E::This,
                _ => E::Var(self.var(n)),
            },
            "this" | "this_expression" => E::This,
            "super" | "super_expression" => E::Var(self.other("super")),
            "string_literal" => {
                let parts: Vec<_> = kids(n)
                    .into_iter()
                    .filter(|k| k.kind().starts_with("interpolated"))
                    .collect();
                if self.out.java || parts.is_empty() {
                    return E::Text(super::inner(self.text(n)).0.into());
                }
                E::All(parts.into_iter().map(|k| self.expr(k)).collect())
            }
            "decimal_integer_literal" | "integer_literal" => {
                self.text(n).parse().map_or(E::Value, E::Number)
            }
            "parenthesized_expression" => match kids(n)[..] {
                [e] => E::Paren(self.boxed(e)),
                _ => self.all(n),
            },
            "value_argument" if child_token(n, "=").is_some() => match kids(n)[..] {
                [name, value] => E::Named(self.text(name).into(), self.boxed(value)),
                _ => self.all(n),
            },
            "annotated_lambda" | "value_argument" | "interpolated_expression" => {
                match kids(n).pop() {
                    Some(e) => self.kind(e),
                    None => E::Value,
                }
            }
            "directly_assignable_expression" => {
                let mut parts = kids(n).into_iter();
                let Some(first) = parts.next() else {
                    return E::Value;
                };
                let mut out = self.expr(first);
                for part in parts {
                    let end = part.end_byte();
                    let last = kids(part).pop();
                    out.kind = match (part.kind(), last) {
                        ("navigation_suffix", Some(name)) => {
                            let object = std::mem::replace(&mut out, value(n));
                            out.start = object.start;
                            self.access(object, name, safe(part))
                        }
                        (_, Some(at)) => {
                            let object = std::mem::replace(&mut out, value(n));
                            out.start = object.start;
                            E::Index(Box::new(object), self.boxed(at))
                        }
                        _ => return E::Value,
                    };
                    out.end = end;
                }
                out.kind
            }
            "field_access" => match (field("object"), field("field")) {
                (Some(object), Some(name)) => {
                    let object = self.expr(object);
                    self.access(object, name, false)
                }
                _ => self.all(n),
            },
            "navigation_expression" => match (n.named_child(0), member(n)) {
                (Some(object), Some(name)) if name.len() == 1 => {
                    let object = self.expr(object);
                    let safe = child(n, "navigation_suffix").is_some_and(safe);
                    self.access(object, name[0], safe)
                }
                _ => self.all(n),
            },
            "array_access" | "indexing_expression" => {
                let mut parts = kids(n);
                match (parts.pop(), parts.pop()) {
                    (Some(at), Some(object)) => {
                        let at = match at.kind() {
                            "indexing_suffix" => kids(at).pop().unwrap_or(at),
                            _ => at,
                        };
                        E::Index(self.boxed(object), self.boxed(at))
                    }
                    _ => E::Value,
                }
            }
            "method_invocation" => {
                let args = field("arguments").map_or(Vec::new(), |a| self.args(a));
                let name = field("name").map_or("", |n| self.text(n));
                let on = match field("object") {
                    None => On::Bare,
                    Some(o) if o.kind() == "super" => On::Super,
                    Some(o) => Self::on(self.expr(o)),
                };
                E::Call(on, name.into(), args)
            }
            "call_expression" => {
                let (Some(target), Some(suffix)) = (n.named_child(0), child(n, "call_suffix"))
                else {
                    return self.all(n);
                };
                let mut args =
                    child(suffix, "value_arguments").map_or(Vec::new(), |a| self.args(a));
                args.extend(child(suffix, "annotated_lambda").map(|l| self.expr(l)));
                self.call(target, args)
            }
            "infix_expression" => match kids(n)[..] {
                [left, name, right] => {
                    let left = self.expr(left);
                    let right = self.expr(right);
                    E::Call(Self::on(left), self.text(name).into(), vec![right])
                }
                _ => self.all(n),
            },
            "object_creation_expression" => {
                let ty = field("type").map_or("".into(), |t| self.ty(t));
                let args = field("arguments").map_or(Vec::new(), |a| self.args(a));
                if child(n, "class_body").is_some() {
                    self.class(n, "".into());
                    return E::New("\0".into(), args);
                }
                E::New(ty, args)
            }
            "object_literal" => {
                self.class(n, "".into());
                E::Value
            }
            "array_creation_expression" => {
                let sizes = kids(n)
                    .into_iter()
                    .filter(|k| k.kind() == "dimensions_expr");
                let sizes = sizes.filter_map(|k| kids(k).pop()).collect();
                let parts = field("value").map_or(sizes, kids);
                E::New("".into(), parts.into_iter().map(|k| self.expr(k)).collect())
            }
            "array_initializer" | "collection_literal" => E::Array(self.args(n)),
            "lambda_expression" | "lambda_literal" | "anonymous_function" => self.lambda(n),
            "assignment_expression" | "assignment" => {
                let (Some(left), Some(right)) = (n.named_child(0), kids(n).pop()) else {
                    return self.all(n);
                };
                let set = n.child(1).is_some_and(|o| o.kind() == "=");
                let (left, right) = (self.boxed(left), self.boxed(right));
                if set {
                    E::Assign(left, right)
                } else {
                    E::Update(left, right)
                }
            }
            "cast_expression" => match field("value") {
                Some(v) => E::Same(self.boxed(v)),
                None => self.all(n),
            },
            "as_expression" | "postfix_expression" | "update_expression" => {
                match n.named_child(0) {
                    Some(v) => E::Same(self.boxed(v)),
                    None => E::Value,
                }
            }
            "prefix_expression" => match kids(n).pop() {
                Some(v) => E::All(vec![self.expr(v)]),
                None => E::Value,
            },
            "ternary_expression" => {
                let mut c = n.walk();
                let parts: Vec<_> = n.named_children(&mut c).collect();
                match parts[..] {
                    [test, a, b] => match self.constant(test) {
                        Some(yes) => E::Same(self.boxed(if yes { a } else { b })),
                        None => E::Either(self.boxed(test), vec![self.expr(a), self.expr(b)]),
                    },
                    _ => self.all(n),
                }
            }
            "elvis_expression" => match kids(n)[..] {
                [a, b] => E::Either(Box::new(value(n)), vec![self.expr(a), self.expr(b)]),
                _ => self.all(n),
            },
            "instanceof_expression" => {
                let Some(left) = field("left") else {
                    return self.all(n);
                };
                match field("name") {
                    Some(name) => {
                        let left = self.boxed(left);
                        E::Is(left, self.var(name))
                    }
                    None => E::All(vec![self.expr(left)]),
                }
            }
            "binary_expression" | "additive_expression" => self.sum(n),
            "check_expression" if child_token(n, "in").is_some() => self.all(n),
            "check_expression" => match n.named_child(0) {
                Some(v) => E::All(vec![self.expr(v)]),
                None => E::Value,
            },
            "if_expression" | "switch_expression" | "when_expression" | "try_expression"
            | "jump_expression" => {
                let mut out = Vec::new();
                self.statement(n, &mut out);
                match out.pop() {
                    Some(s) => E::Do(Box::new(s)),
                    None => E::Value,
                }
            }
            "class_literal" | "method_reference" | "callable_reference" | "line_comment"
            | "block_comment" | "multiline_comment" => E::Value,
            _ => self.all(n),
        }
    }
}

fn safe(suffix: ts::Node) -> bool {
    super::navigation(suffix) == "safe"
}

/// Where the last branch of a `when` or `switch` ends.
fn last(n: ts::Node) -> usize {
    let body = n.child_by_field_name("body").unwrap_or(n);
    let Some(branch) = kids(body).pop().and_then(|b| kids(b).pop()) else {
        return n.end_byte();
    };
    match &kids(branch)[..] {
        [only] if only.kind() == n.kind() => last(*only),
        _ => branch.end_byte(),
    }
}

fn value(n: ts::Node) -> Expr {
    Expr {
        start: n.start_byte(),
        end: n.start_byte(),
        kind: E::Value,
    }
}

fn kind_is_head(kind: &str) -> bool {
    matches!(
        kind,
        "package_header"
            | "import_list"
            | "import_header"
            | "file_annotation"
            | "line_comment"
            | "multiline_comment"
            | "shebang_line"
            | "type_alias"
    )
}
