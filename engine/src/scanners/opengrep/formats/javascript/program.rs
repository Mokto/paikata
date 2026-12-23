use super::super::{
    matcher::Language,
    program::{Case, Class, E, Expr, Function, Loop, Name, On, Program, Role, S, Var},
};
use std::{
    collections::{HashMap, HashSet},
    time::Instant,
};
use tree_sitter::Node;

pub(super) fn build(root: Node, src: &str, deadline: Instant) -> Option<Program> {
    if root.descendant_count() > 1_000_000
        || root.end_byte() > src.len()
        || Instant::now() >= deadline
    {
        return None;
    }
    let mut b = Build {
        src,
        deadline,
        steps: 0,
        out: Program::new(Language::JavaScript),
        class: 0,
        own: HashSet::new(),
        module: root.id(),
        scopes: vec![],
        bindings: HashMap::new(),
        methods: HashSet::new(),
        next: 0,
    };
    b.out.classes.push(Class::default());
    b.collect(root, root.id(), root.id(), 0)?;
    b.function(root, Role::Start, None)?;
    (Instant::now() < deadline).then_some(b.out)
}

struct Build<'s> {
    src: &'s str,
    deadline: Instant,
    steps: usize,
    out: Program,
    class: usize,
    own: HashSet<Var>,
    module: usize,
    scopes: Vec<usize>,
    bindings: HashMap<usize, HashMap<&'s str, Var>>,
    methods: HashSet<(Var, Name)>,
    next: Var,
}

fn kids(n: Node) -> Vec<Node> {
    n.named_children(&mut n.walk())
        .filter(|k| !k.is_extra())
        .collect()
}

fn first(n: Node) -> Option<Node> {
    n.named_children(&mut n.walk()).find(|k| !k.is_extra())
}

fn at(n: Node, kind: E) -> Expr {
    Expr {
        start: n.start_byte(),
        end: n.end_byte(),
        kind,
    }
}

fn temp(var: Var) -> Expr {
    Expr {
        start: 0,
        end: 0,
        kind: E::Var(var),
    }
}

fn inner(n: Node) -> Option<Node> {
    match n.kind() {
        "parenthesized_expression"
        | "as_expression"
        | "satisfies_expression"
        | "non_null_expression"
        | "instantiation_expression" => first(n),
        "type_assertion" => kids(n).last().copied(),
        _ => None,
    }
}

fn unwrap(mut n: Node) -> Node {
    while let Some(k) = inner(n) {
        n = k
    }
    n
}

fn literal(n: Node) -> Option<bool> {
    match unwrap(n).kind() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn declared(n: Node) -> bool {
    matches!(
        n.kind(),
        "function_declaration" | "generator_function_declaration"
    )
}

fn lambda(n: Node) -> bool {
    matches!(
        n.kind(),
        "arrow_function" | "function_expression" | "generator_function" | "function"
    )
}

impl<'s> Build<'s> {
    fn tick(&mut self) -> Option<()> {
        self.steps += 1;
        (!self.steps.is_multiple_of(512) || Instant::now() < self.deadline).then_some(())
    }

    fn text(&self, n: Node) -> &'s str {
        self.src.get(n.byte_range()).unwrap_or_default()
    }

    fn name(&self, n: Node) -> Name {
        match n.kind() {
            "computed_property_name" => Name::default(),
            "string" => self.text(n).trim_matches(['\'', '"']).into(),
            _ => self.text(n).into(),
        }
    }

    fn fresh(&mut self) -> Var {
        self.next += 1;
        self.next
    }

    fn var(&mut self, n: Node) -> Var {
        let name = self.text(n);
        for scope in self.scopes.iter().rev() {
            if let Some(v) = self.bindings.get(scope).and_then(|b| b.get(name)) {
                return *v;
            }
        }
        *self.out.others.entry(name.into()).or_insert_with(|| {
            self.next += 1;
            self.next
        })
    }

    fn field(&mut self, name: Name) -> Var {
        *self.out.classes[self.class]
            .fields
            .entry(name)
            .or_insert_with(|| {
                self.next += 1;
                self.next
            })
    }

    fn declare(&mut self, n: Node, scope: usize) {
        match n.kind() {
            "identifier" | "type_identifier" | "shorthand_property_identifier_pattern" => {
                let name = self.text(n);
                self.bindings
                    .entry(scope)
                    .or_default()
                    .entry(name)
                    .or_insert_with(|| {
                        self.next += 1;
                        self.next
                    });
            }
            "object_pattern" | "array_pattern" | "rest_pattern" => {
                for k in kids(n) {
                    self.declare(k, scope)
                }
            }
            "pair_pattern" | "object_assignment_pattern" | "assignment_pattern" => {
                if let Some(k) = n.child_by_field_name(if n.kind() == "pair_pattern" {
                    "value"
                } else {
                    "left"
                }) {
                    self.declare(k, scope)
                }
            }
            _ => {}
        }
    }

    // Bind before reading any closures: `var` belongs to the function, `let` to the block.
    fn collect(
        &mut self,
        n: Node,
        mut scope: usize,
        mut function: usize,
        depth: usize,
    ) -> Option<()> {
        self.tick()?;
        if depth > 512 {
            return None;
        }
        if declared(n) || matches!(n.kind(), "class_declaration" | "abstract_class_declaration") {
            let name = n.child_by_field_name("name")?;
            self.declare(name, scope);
            let var = *self.bindings.get(&scope)?.get(self.text(name))?;
            if !declared(n) {
                self.out.types.insert(var, self.name(name));
            } else if scope == self.module {
                self.out.names.insert(var, self.name(name));
            }
        }
        if declared(n)
            || lambda(n)
            || matches!(n.kind(), "method_definition" | "class_static_block")
        {
            function = n.id();
            scope = function;
        }
        match n.kind() {
            "statement_block" | "switch_body" | "for_statement" => scope = n.id(),
            "catch_clause" => {
                scope = n.id();
                if let Some(p) = n.child_by_field_name("parameter") {
                    self.declare(p, scope)
                }
            }
            "for_in_statement" => {
                scope = n.id();
                if let Some(kind) = n.child_by_field_name("kind") {
                    self.declare(
                        n.child_by_field_name("left")?,
                        if kind.kind() == "var" {
                            function
                        } else {
                            scope
                        },
                    );
                }
            }
            "variable_declaration" | "lexical_declaration" => {
                let owner = if n.kind() == "variable_declaration" {
                    function
                } else {
                    scope
                };
                for d in kids(n) {
                    if let Some(name) = d.child_by_field_name("name") {
                        self.declare(name, owner)
                    }
                }
            }
            _ => {}
        }
        for k in n.named_children(&mut n.walk()).filter(|k| !k.is_extra()) {
            self.collect(k, scope, function, depth + 1)?;
        }
        Some(())
    }

    fn typed(&mut self, n: Node, var: Var) {
        if let Some(ty) = n.child_by_field_name("type").and_then(first)
            && ty.kind() == "type_identifier"
        {
            self.out.types.insert(var, self.name(ty));
        }
    }

    fn function(&mut self, n: Node, role: Role, name: Option<Name>) -> Option<usize> {
        self.scopes.push(n.id());
        let own = std::mem::take(&mut self.own);
        let mut params = vec![];
        let mut names = vec![];
        let mut body = vec![];
        let args = match n.child_by_field_name("parameters") {
            Some(list) => kids(list),
            None => n.child_by_field_name("parameter").into_iter().collect(),
        };
        for p in args {
            let pattern = p
                .child_by_field_name("pattern")
                .or_else(|| p.child_by_field_name("name"))
                .unwrap_or(p);
            if pattern.kind() == "this" {
                continue;
            }
            self.declare(pattern, n.id());
            let simple = pattern.kind() == "identifier";
            let v = if simple {
                self.var(pattern)
            } else {
                self.fresh()
            };
            self.typed(p, v);
            params.push((v, pattern.kind() == "rest_pattern"));
            names.push(if simple {
                self.name(pattern)
            } else {
                Name::default()
            });
            let default = p.child_by_field_name("value");
            if simple && default.is_none() && p.child_by_field_name("decorator").is_none() {
                continue;
            }
            let mut input = at(pattern, E::Var(v));
            if let Some(default) = default {
                input = at(
                    p,
                    E::Either(Box::new(at(p, E::Value)), vec![input, self.expr(default)?]),
                );
            }
            body.push(S::Expr(self.bind(pattern, input)?));
        }
        let block = if n.id() == self.module {
            n
        } else {
            n.child_by_field_name("body")?
        };
        if n.kind() == "arrow_function" && block.kind() != "statement_block" {
            body.push(S::Return(Some(self.expr(block)?)));
        } else {
            body.extend(self.block(block)?);
        }
        self.scopes.pop();
        let id = self.out.functions.len();
        self.out.functions.push(Function {
            class: self.class,
            role,
            params,
            names,
            body: Some(body),
            value: false,
            own: std::mem::replace(&mut self.own, own),
            alone: false,
            returns: false,
        });
        let span = (n.start_byte(), n.end_byte());
        self.out.spans.insert(id, span);
        let class = &mut self.out.classes[self.class];
        match role {
            Role::Start | Role::Constructor => class.made.push(id),
            Role::Method => {
                class.functions.insert(name?, id);
            }
            Role::Lambda => {
                self.out.lambdas.insert(span);
            }
        }
        Some(id)
    }

    fn class(&mut self, n: Node) -> Option<()> {
        let outer = self.class;
        self.class = self.out.classes.len();
        let name = n
            .child_by_field_name("name")
            .map(|k| self.name(k))
            .unwrap_or_default();
        self.out.classes.push(Class {
            name,
            outer: Some(outer),
            ..Class::default()
        });
        for member in kids(n.child_by_field_name("body")?) {
            if member.kind() == "class_static_block" {
                self.function(member, Role::Start, None)?;
                continue;
            }
            let Some(key) = member
                .child_by_field_name("name")
                .or_else(|| member.child_by_field_name("property"))
            else {
                continue;
            };
            let key = self.name(key);
            if member.kind() == "method_definition" {
                let role = if &*key == "constructor" {
                    Role::Constructor
                } else {
                    Role::Method
                };
                self.function(member, role, Some(key))?;
            } else if let Some(value) = member.child_by_field_name("value") {
                if lambda(unwrap(value)) {
                    let id = self.function(unwrap(value), Role::Lambda, None)?;
                    let var = self.field(key);
                    self.out.classes[self.class]
                        .fixed
                        .push((var, at(value, E::Lambda(id))));
                } else {
                    let var = self.field(key);
                    let value = self.expr(value)?;
                    self.out.classes[self.class].fixed.push((var, value));
                }
            }
        }
        self.class = outer;
        Some(())
    }

    fn block(&mut self, n: Node) -> Option<Vec<S>> {
        if !matches!(n.kind(), "statement_block" | "program" | "ERROR") {
            return Some(vec![self.stmt(n)?]);
        }
        self.scopes.push(n.id());
        let (functions, rest): (Vec<_>, Vec<_>) = kids(n)
            .into_iter()
            .map(|k| k.child_by_field_name("declaration").unwrap_or(k))
            .partition(|k| declared(*k));
        let body = functions
            .into_iter()
            .chain(rest)
            .map(|k| self.stmt(k))
            .collect();
        self.scopes.pop();
        body
    }

    fn stmt(&mut self, n: Node) -> Option<S> {
        self.tick()?;
        let field = |key| n.child_by_field_name(key);
        let label = field("label").map(|k| self.name(k));
        Some(match n.kind() {
            "statement_block" | "ERROR" => S::Block(self.block(n)?),
            "export_statement" | "else_clause" => {
                let k = field("declaration")
                    .or_else(|| field("value"))
                    .or_else(|| first(n))?;
                self.stmt(k)?
            }
            "expression_statement" => S::Expr(self.expr(first(n)?)?),
            "class_declaration" | "abstract_class_declaration" => {
                self.class(n)?;
                S::Block(vec![])
            }
            "function_declaration" | "generator_function_declaration" => {
                let name = field("name")?;
                let v = self.var(name);
                let code = if let Some(name) = self.out.names.get(&v).cloned() {
                    E::Defined(self.function(n, Role::Method, Some(name))?)
                } else {
                    let id = self.function(n, Role::Lambda, None)?;
                    let name = self.name(name);
                    self.out.classes[0].functions.insert(name, id);
                    E::Lambda(id)
                };
                S::Let(vec![v], Some(at(n, code)))
            }
            "lexical_declaration" | "variable_declaration" => {
                let mut out = vec![];
                for d in kids(n) {
                    let name = d.child_by_field_name("name")?;
                    let var = (name.kind() == "identifier").then(|| self.var(name));
                    if let Some(v) = var {
                        self.typed(d, v);
                    }
                    let module = self.scopes.last() == Some(&self.module);
                    let Some(value) = d.child_by_field_name("value") else {
                        if module && let Some(v) = var {
                            let key = self.name(name);
                            self.out.classes[0].fields.insert(key, v);
                        }
                        continue;
                    };
                    let first = self.out.functions.len();
                    let value = self.expr(value)?;
                    if module {
                        for f in &mut self.out.functions[first..] {
                            f.alone = f.role == Role::Lambda;
                        }
                    }
                    if let Some(v) = var {
                        if let E::New(ty, _) = &value.kind {
                            self.out.starts.insert(v, ty.clone());
                            out.push(S::Let(vec![v], Some(value)));
                            continue;
                        }
                        if module {
                            self.out.once.insert(v);
                            if let E::Lambda(id) = value.kind {
                                let name = self.name(name);
                                self.out.classes[0].functions.insert(name, id);
                            }
                        }
                    }
                    out.push(S::Expr(at(d, self.bind(name, value)?.kind)));
                }
                S::Block(out)
            }
            "if_statement" => {
                let test = field("condition")?;
                S::If(
                    self.expr(test)?,
                    literal(test),
                    self.block(field("consequence")?)?,
                    match field("alternative") {
                        Some(k) => self.block(k)?,
                        None => vec![],
                    },
                )
            }
            "for_in_statement" => {
                self.scopes.push(n.id());
                let v = self.fresh();
                let of = self.expr(field("right")?)?;
                let mut body = vec![S::Expr(self.bind(field("left")?, temp(v))?)];
                body.extend(self.block(field("body")?)?);
                self.scopes.pop();
                S::Each(vec![v], of, body)
            }
            "while_statement" | "do_statement" | "for_statement" => {
                self.scopes.push(n.id());
                let test = field("condition").filter(|k| k.kind() != "empty_statement");
                let l = Loop {
                    start: field("initializer")
                        .into_iter()
                        .map(|k| self.stmt(k))
                        .collect::<Option<_>>()?,
                    test: match test {
                        Some(k) => Some(self.expr(k)?),
                        None => None,
                    },
                    always: test.map_or(Some(true), literal),
                    step: field("increment")
                        .into_iter()
                        .map(|k| self.expr(k))
                        .collect::<Option<_>>()?,
                    body: self.block(field("body")?)?,
                    first: n.kind() == "do_statement",
                };
                self.scopes.pop();
                S::Loop(l)
            }
            "switch_statement" => {
                let on = Some(Box::new(S::Expr(self.expr(field("value")?)?)));
                let block = field("body")?;
                self.scopes.push(block.id());
                let mut cases = vec![];
                let mut default = false;
                for c in kids(block) {
                    default |= c.kind() == "switch_default";
                    let tests = c
                        .child_by_field_name("value")
                        .into_iter()
                        .map(|k| self.expr(k))
                        .collect::<Option<_>>()?;
                    let body = c
                        .children_by_field_name("body", &mut c.walk())
                        .map(|k| self.stmt(k))
                        .collect::<Option<_>>()?;
                    cases.push(Case {
                        tests,
                        always: None,
                        body,
                    });
                }
                self.scopes.pop();
                S::Switch {
                    on,
                    cases,
                    falls: true,
                    default,
                }
            }
            "try_statement" => {
                let body = self.block(field("body")?)?;
                let mut catches = vec![];
                if let Some(c) = field("handler") {
                    self.scopes.push(c.id());
                    let var = c
                        .child_by_field_name("parameter")
                        .filter(|p| p.kind() == "identifier")
                        .map(|p| self.var(p));
                    catches.push((var, self.block(c.child_by_field_name("body")?)?));
                    self.scopes.pop();
                }
                let last = match field("finalizer") {
                    Some(f) => Some(self.block(f.child_by_field_name("body")?)?),
                    None => None,
                };
                S::Try {
                    with: vec![],
                    body,
                    other: vec![],
                    catches,
                    last,
                }
            }
            "labeled_statement" => S::Labeled(label?, self.block(field("body")?)?),
            "break_statement" => S::Break(label),
            "continue_statement" => S::Continue(label),
            "return_statement" => S::Return(match first(n) {
                Some(k) => Some(self.expr(k)?),
                None => None,
            }),
            "throw_statement" => S::Throw(self.expr(first(n)?)?),
            _ => S::Expr(self.expr(n)?),
        })
    }

    fn bind(&mut self, pattern: Node, value: Expr) -> Option<Expr> {
        self.tick()?;
        let kind = match pattern.kind() {
            "object_pattern" | "array_pattern" => {
                let var = self.fresh();
                let mut body = vec![S::Let(vec![var], Some(value))];
                let mut index = 0;
                for k in pattern.children(&mut pattern.walk()) {
                    if k.kind() == "," {
                        index += 1
                    }
                    if !k.is_named() || k.is_extra() {
                        continue;
                    }
                    let key = k
                        .child_by_field_name("key")
                        .or_else(|| k.child_by_field_name("left"))
                        .unwrap_or(k);
                    let target = k.child_by_field_name("value").unwrap_or(k);
                    let part = if k.kind() == "rest_pattern" {
                        E::Var(var)
                    } else if pattern.kind() == "array_pattern" {
                        E::Index(Box::new(temp(var)), Box::new(at(k, E::Number(index))))
                    } else {
                        E::Field(Box::new(temp(var)), self.name(key))
                    };
                    body.push(S::Expr(self.bind(target, at(target, part))?));
                }
                body.push(S::Expr(temp(var)));
                E::Do(Box::new(S::Block(body)))
            }
            "assignment_pattern" | "object_assignment_pattern" => {
                let default = self.expr(pattern.child_by_field_name("right")?)?;
                let value = at(
                    pattern,
                    E::Either(Box::new(at(pattern, E::Value)), vec![value, default]),
                );
                return self.bind(pattern.child_by_field_name("left")?, value);
            }
            "rest_pattern" => return self.bind(first(pattern)?, value),
            _ => {
                let left = self.expr(pattern)?;
                match (&left.kind, &value.kind) {
                    (E::Var(v), E::Record(items)) => {
                        for (key, item) in items {
                            if let (Some(key), E::Lambda(_)) = (key, &item.kind) {
                                self.methods.insert((*v, key.clone()));
                            }
                        }
                    }
                    (E::Field(obj, key), E::Lambda(_)) if let E::Var(v) = obj.kind => {
                        self.methods.insert((v, key.clone()));
                    }
                    _ => {}
                }
                E::Assign(Box::new(left), Box::new(value))
            }
        };
        Some(at(pattern, kind))
    }

    fn call(&mut self, n: Node) -> Option<E> {
        let new = n.kind() == "new_expression";
        let callee = unwrap(n.child_by_field_name(if new { "constructor" } else { "function" })?);
        let args = match n.child_by_field_name("arguments") {
            Some(a) if a.kind() == "template_string" => vec![self.expr(a)?],
            Some(a) => self.parts(a)?,
            None => vec![],
        };
        if new {
            let name = match callee.kind() {
                "identifier" => self.name(callee),
                "member_expression" => self.name(callee.child_by_field_name("property")?),
                _ => Name::default(),
            };
            return Some(E::New(name, args));
        }
        let (on, name) = match callee.kind() {
            "identifier" => {
                let v = self.var(callee);
                let on = if self.out.names.contains_key(&v) {
                    On::Bare
                } else {
                    On::Code(v)
                };
                (on, self.name(callee))
            }
            "member_expression" => {
                let obj = callee.child_by_field_name("object")?;
                let name = self.name(callee.child_by_field_name("property")?);
                let on = match obj.kind() {
                    "this" => On::This,
                    "super" => On::Super,
                    _ if callee.child_by_field_name("optional_chain").is_some() => {
                        On::Safe(Box::new(self.expr(obj)?))
                    }
                    _ => {
                        let object = self.expr(obj)?;
                        if let E::Var(v) = object.kind
                            && self.methods.contains(&(v, name.clone()))
                        {
                            let code = at(callee, E::Field(Box::new(object), name));
                            return Some(E::Call(On::Value(Box::new(code)), "invoke".into(), args));
                        }
                        On::Value(Box::new(object))
                    }
                };
                (on, name)
            }
            _ => (On::Value(Box::new(self.expr(callee)?)), "invoke".into()),
        };
        Some(E::Call(on, name, args))
    }

    fn parts(&mut self, n: Node) -> Option<Vec<Expr>> {
        kids(n).into_iter().map(|k| self.expr(k)).collect()
    }

    fn expr(&mut self, n: Node) -> Option<Expr> {
        self.tick()?;
        let field = |key| n.child_by_field_name(key);
        let kind = match n.kind() {
            "identifier"
            | "shorthand_property_identifier"
            | "shorthand_property_identifier_pattern" => E::Var(self.var(n)),
            "this" => E::This,
            "string" => E::Text(self.name(n)),
            "number" => self.text(n).parse().map_or(E::Value, E::Number),
            "import_statement"
            | "type_annotation"
            | "type_arguments"
            | "type_alias_declaration"
            | "interface_declaration"
            | "regex" => E::Value,
            "class" => {
                self.class(n)?;
                E::Value
            }
            "member_expression" => {
                let object = field("object")?;
                let key = self.name(field("property")?);
                if field("optional_chain").is_some() {
                    E::Safe(Box::new(self.expr(object)?), key)
                } else if object.kind() == "this" {
                    let v = self.field(key);
                    self.own.insert(v);
                    E::Own(v)
                } else {
                    E::Field(Box::new(self.expr(object)?), key)
                }
            }
            "subscript_expression" => E::Index(
                Box::new(self.expr(field("object")?)?),
                Box::new(self.expr(field("index")?)?),
            ),
            "call_expression" | "new_expression" => self.call(n)?,
            _ if lambda(n) || n.kind() == "method_definition" => {
                E::Lambda(self.function(n, Role::Lambda, None)?)
            }
            "parenthesized_expression" => E::Paren(Box::new(self.expr(first(n)?)?)),
            "as_expression"
            | "satisfies_expression"
            | "type_assertion"
            | "non_null_expression"
            | "instantiation_expression" => E::Same(Box::new(self.expr(inner(n)?)?)),
            "await_expression" | "spread_element" | "template_substitution" => {
                E::Same(Box::new(self.expr(first(n)?)?))
            }
            "yield_expression" => E::Yield(match first(n) {
                Some(k) => Some(Box::new(self.expr(k)?)),
                None => None,
            }),
            "unary_expression" if field("operator").is_some_and(|op| op.kind() == "typeof") => {
                let arg = field("argument")?;
                let read = self.expr(arg)?;
                // A by-side-effect sanitizer on the operand also changes later reads.
                if matches!(read.kind, E::Var(_) | E::Own(_) | E::Field(..)) {
                    E::Assign(Box::new(self.expr(arg)?), Box::new(read))
                } else {
                    E::Same(Box::new(read))
                }
            }
            "ternary_expression" => E::Either(
                Box::new(self.expr(field("condition")?)?),
                vec![
                    self.expr(field("consequence")?)?,
                    self.expr(field("alternative")?)?,
                ],
            ),
            "assignment_expression" | "augmented_assignment_expression" => {
                let left = unwrap(field("left")?);
                let value = self.expr(field("right")?)?;
                if left.kind() == "identifier" {
                    let v = self.var(left);
                    self.out.once.remove(&v);
                    if let E::New(ty, _) = &value.kind {
                        self.out.starts.insert(v, ty.clone());
                    }
                }
                if n.kind() == "assignment_expression" {
                    self.bind(left, value)?.kind
                } else {
                    E::Update(Box::new(self.expr(left)?), Box::new(value))
                }
            }
            "array" => {
                let mut values = vec![];
                let mut index = 0;
                for k in n.children(&mut n.walk()) {
                    if k.kind() == "," {
                        index += 1
                    }
                    if k.is_named() && !k.is_extra() {
                        values.resize_with(index, || Expr {
                            start: 0,
                            end: 0,
                            kind: E::Value,
                        });
                        values.push(self.expr(k)?);
                    }
                }
                E::Tuple(values)
            }
            "object" => {
                let mut items = vec![];
                for k in kids(n) {
                    let key = match k.kind() {
                        "pair" => k.child_by_field_name("key"),
                        "method_definition" => k.child_by_field_name("name"),
                        "shorthand_property_identifier" => Some(k),
                        _ => None,
                    };
                    let value = k.child_by_field_name("value").unwrap_or(k);
                    items.push((key.map(|k| self.name(k)), self.expr(value)?));
                }
                E::Record(items)
            }
            "sequence_expression" => E::Do(Box::new(S::Block(
                self.parts(n)?.into_iter().map(S::Expr).collect(),
            ))),
            _ if n.named_child_count() == 0 => E::Value,
            _ => E::All(self.parts(n)?),
        };
        Some(at(n, kind))
    }
}

#[test]
fn closure_captures_the_block_binding_at_the_original_byte_offset() {
    let src = "function f(x: string) { { const x = 'é'; run(() => x); } return x; }";
    let deadline = super::super::matcher::far();
    let tree = crate::parsers::tree(src, "ts", deadline).unwrap();
    let program = build(tree.root_node(), src, deadline).unwrap();
    let returned = |f: &Function| {
        let Some(S::Return(Some(Expr {
            start,
            end,
            kind: E::Var(v),
        }))) = f.body.as_ref()?.last()
        else {
            return None;
        };
        Some((*v, *start, *end))
    };
    let f = &program.functions[program.classes[0].functions["f"]];
    let (param, _, _) = returned(f).unwrap();
    assert_eq!(param, f.params[0].0);
    let callback = program
        .functions
        .iter()
        .find(|f| f.role == Role::Lambda)
        .unwrap();
    let (captured, start, end) = returned(callback).unwrap();
    assert_ne!(captured, param);
    assert_eq!((start, end), (src.find("x);").unwrap(), start + 1));
}
