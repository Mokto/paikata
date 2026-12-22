//! Reduces a Go file for taint analysis.
use super::super::jvm::Const;
use super::super::matcher::Language;
use super::super::program::{
    Case, Class, E, Expr, Function, Loop, Name, On, Program, Role, S, Var,
};
use super::{
    Names, RENAMED, callee, declared, kids, list, number, operand, span, specs, statements, written,
};
use std::collections::HashSet;
use tree_sitter as ts;

/// Numbers for fields, which aren't declared where a position could stand for them.
const FIELDS: Var = usize::MAX / 4;
/// What `_` is set to, which nothing reads.
const NOTHING: Var = usize::MAX / 4 - 1;

pub(super) struct Build<'a, 's, 't> {
    names: &'a Names<'s, 't>,
    out: Program,
    class: usize,
    /// The variable that methods here call their object.
    receiver: Option<Var>,
    own: HashSet<Var>,
    fields: usize,
    /// The names of this file's functions that call others.
    named: HashSet<&'s str>,
}

impl<'a, 's, 't> Build<'a, 's, 't> {
    pub(super) fn run(names: &'a Names<'s, 't>, root: ts::Node) -> Program {
        let mut b = Build {
            names,
            out: Program::new(Language::Go),
            class: 0,
            receiver: None,
            own: HashSet::new(),
            fields: FIELDS,
            named: HashSet::new(),
        };
        for n in statements(root) {
            if n.kind().ends_with("function_declaration") || n.kind() == "method_declaration" {
                let name = n.child_by_field_name("name");
                let body = n.child_by_field_name("body").filter(|b| calls(*b));
                b.named
                    .extend(name.filter(|_| body.is_some()).map(|n| names.text(n)))
            }
        }
        // The functions that aren't methods.
        b.out.classes.push(Class::default());
        let mut start = Vec::new();
        for n in statements(root) {
            b.member(n, &mut start)
        }
        b.function(Role::Start, "", None, Some(start));
        b.out
    }

    fn text(&self, n: ts::Node) -> &'s str {
        self.names.text(n)
    }

    fn var(&mut self, name: ts::Node) -> Var {
        match self.names.ids.get(&name.start_byte()) {
            Some(id) => *id,
            None if let Some(id) = self.names.others.get(self.text(name)) => *id,
            None => {
                let next = usize::MAX - self.out.others.len();
                *self
                    .out
                    .others
                    .entry(self.text(name).into())
                    .or_insert(next)
            }
        }
    }

    fn class(&mut self, name: &str) -> usize {
        let found = self.out.classes.iter().position(|c| *c.name == *name);
        found.unwrap_or_else(|| {
            self.out.classes.push(Class {
                name: name.into(),
                ..Default::default()
            });
            self.out.classes.len() - 1
        })
    }

    /// The field that `t.x` names in a method of `t`.
    fn own(&mut self, name: &str) -> Var {
        let next = self.fields;
        let fields = &mut self.out.classes[self.class].fields;
        let id = *fields.entry(name.into()).or_insert(next);
        if id == next {
            self.fields += 1
        }
        self.own.insert(id);
        id
    }

    /// The name of a type here, or one that no class has. A map or `interface{}` says nothing.
    fn ty(&self, n: ts::Node) -> Option<Name> {
        let node = written(n).node;
        let node = node
            .child_by_field_name("type")
            .filter(|_| node.kind() == "generic_type")
            .unwrap_or(node);
        match node.kind() {
            "type_identifier" | "identifier" => Some(self.text(node).into()),
            "map_type" | "interface_type" => None,
            _ => Some("?".into()),
        }
    }

    fn typed(&mut self, var: Var, ty: ts::Node) {
        if let Some(ty) = self.ty(ty) {
            self.out.types.insert(var, ty);
        }
    }

    fn member(&mut self, n: ts::Node, start: &mut Vec<S>) {
        let field = |name| n.child_by_field_name(name);
        match n.kind() {
            "function_declaration" | "method_declaration" => {
                let name = field("name").map_or("", |n| self.text(n));
                let object = field("receiver").and_then(|r| kids(r).first().copied());
                if let Some(object) = object {
                    let ty = object.child_by_field_name("type").and_then(|t| self.ty(t));
                    self.class = self.class(&ty.unwrap_or("?".into()));
                    let name = object.child_by_field_name("name");
                    self.receiver = name.map(|n| self.var(n));
                }
                if let Some(body) = field("body") {
                    let body = self.block(body);
                    let id = self.function(Role::Method, name, field("parameters"), Some(body));
                    self.out.functions[id].returns = field("result").is_some()
                }
                self.class = 0;
                self.receiver = None
            }
            "var_declaration" => {
                for spec in specs(n) {
                    let (names, values) = (declared(spec), list(spec, "value"));
                    // A function in a variable is called like any other.
                    if let ([name], [value]) = (&names[..], &values[..])
                        && value.kind() == "func_literal"
                    {
                        let body = value.child_by_field_name("body");
                        let body = body.map_or(Vec::new(), |b| self.block(b));
                        let params = value.child_by_field_name("parameters");
                        self.function(Role::Method, self.text(*name), params, Some(body));
                        continue;
                    }
                    self.declare(names, values, start)
                }
            }
            // What an interface declares counts as a method that does nothing.
            "type_declaration" => {
                for spec in kids(n) {
                    let parts = ["name", "type"].map(|name| spec.child_by_field_name(name));
                    let [Some(name), Some(ty)] = parts else {
                        continue;
                    };
                    let methods = kids(ty).into_iter().filter(|k| k.kind() == "method_elem");
                    for method in methods.filter(|_| ty.kind() == "interface_type") {
                        self.class = self.class(self.text(name));
                        let name = method.child_by_field_name("name");
                        self.function(Role::Method, name.map_or("", |n| self.text(n)), None, None);
                        self.class = 0
                    }
                }
            }
            "import_declaration" | "package_clause" => {}
            _ => self.statement(n, start),
        }
    }

    fn function(
        &mut self,
        role: Role,
        name: &str,
        params: Option<ts::Node>,
        body: Option<Vec<S>>,
    ) -> usize {
        let (mut vars, mut names) = (Vec::new(), Vec::new());
        for p in params.map_or(Vec::new(), kids) {
            let rest = p.kind() == "variadic_parameter_declaration";
            let mut c = p.walk();
            let given: Vec<_> = p
                .children_by_field_name("name", &mut c)
                .filter(|k| k.is_named())
                .collect();
            if given.is_empty() {
                vars.push((NOTHING, rest));
                names.push("".into());
            }
            for name in given {
                let var = self.var(name);
                if let Some(ty) = p.child_by_field_name("type") {
                    self.typed(var, ty)
                }
                vars.push((var, rest));
                names.push(self.text(name).into())
            }
        }
        let id = self.out.functions.len();
        self.out.functions.push(Function {
            class: self.class,
            role,
            params: vars,
            names,
            body,
            value: false,
            own: match role {
                Role::Lambda => self.own.clone(),
                _ => std::mem::take(&mut self.own),
            },
            alone: false,
            returns: false,
        });
        let class = &mut self.out.classes[self.class];
        match role {
            Role::Method => {
                class.functions.insert(name.into(), id);
            }
            Role::Start => class.made.push(id),
            _ => {}
        }
        id
    }

    // Statements

    fn block(&mut self, n: ts::Node) -> Vec<S> {
        let mut out = Vec::new();
        for k in statements(n) {
            self.statement(k, &mut out)
        }
        out
    }

    fn known(&mut self, var: Var, name: ts::Node, value: Option<ts::Node>) {
        let made = value.and_then(|v| match v.kind() {
            "interpreted_string_literal"
            | "raw_string_literal"
            | "int_literal"
            | "float_literal"
            | "rune_literal" => Some("?".into()),
            _ => self.ty(self.names.made(v)?.node),
        });
        if let Some(ty) = made {
            self.out.starts.insert(var, ty.clone());
            self.out.types.insert(var, ty);
        } else if let Some(ty) = self.names.types.get(&name.start_byte()) {
            self.typed(var, ty.node)
        }
    }

    fn declare(&mut self, names: Vec<ts::Node>, values: Vec<ts::Node>, out: &mut Vec<S>) {
        let whole = names.len() == values.len();
        let mut value = self.values(&values);
        let known = |k: &ts::Node| {
            let id = self.names.ids.get(&k.start_byte());
            id.is_some_and(|id| *id != k.start_byte())
        };
        if let Some(value) = value.take_if(|_| names.iter().any(known)) {
            let first = names[0];
            let kind = match names.len() {
                1 => E::Assign(Box::new(self.expr(first)), Box::new(value)),
                _ => E::Spread(self.many(names), Box::new(value)),
            };
            return out.push(S::Expr(empty(first, kind)));
        }
        let mut vars = Vec::new();
        for (i, name) in names.into_iter().enumerate() {
            if self.text(name) == "_" || name.kind() != "identifier" {
                vars.push(NOTHING);
                continue;
            }
            let var = self.var(name);
            self.known(var, name, values.get(i).copied().filter(|_| whole));
            vars.push(var)
        }
        out.push(S::Let(vars, value))
    }

    /// One value, or some that are set or returned together.
    fn values(&mut self, all: &[ts::Node]) -> Option<Expr> {
        match all {
            [] => None,
            [only] => Some(self.expr(*only)),
            [first, .., last] => Some(Expr {
                start: first.start_byte(),
                end: first.start_byte().min(last.start_byte()),
                kind: E::Tuple(all.iter().map(|v| self.expr(*v)).collect()),
            }),
        }
    }

    /// The outcome of a test that Opengrep can work out, which excludes `true`.
    fn constant(&self, n: ts::Node) -> Option<bool> {
        match n.kind() {
            "parenthesized_expression" => self.constant(*kids(n).first()?),
            "unary_expression" if self.text(n).starts_with('!') => {
                Some(!self.constant(n.child_by_field_name("operand")?)?)
            }
            "binary_expression" => {
                let (a, b) = (
                    n.child_by_field_name("left")?,
                    n.child_by_field_name("right")?,
                );
                let op = n.child_by_field_name("operator")?.kind();
                if op == "&&" || op == "||" {
                    let (a, b) = (self.constant(a)?, self.constant(b)?);
                    return Some(if op == "&&" { a && b } else { a || b });
                }
                let order = match (self.names.eval(a)?, self.names.eval(b)?) {
                    (Const::Int(a), Const::Int(b)) => a.cmp(&b),
                    (Const::Text(a), Const::Text(b)) if op == "==" || op == "!=" => (*a).cmp(&*b),
                    _ => return None,
                };
                Some(match op {
                    "<" => order.is_lt(),
                    ">" => order.is_gt(),
                    "<=" => order.is_le(),
                    ">=" => order.is_ge(),
                    "==" => order.is_eq(),
                    "!=" => order.is_ne(),
                    _ => return None,
                })
            }
            _ => None,
        }
    }

    /// Whether a test names nothing that could change.
    fn steady(&self, test: ts::Node) -> bool {
        test.kind() != "identifier" && kids(test).into_iter().all(|k| self.steady(k))
    }

    fn label(&self, n: ts::Node) -> Option<Name> {
        let all = kids(n).into_iter();
        let mut all = all.filter(|k| k.kind() == "label_name");
        all.next().map(|k| self.text(k).into())
    }

    fn statement(&mut self, n: ts::Node, out: &mut Vec<S>) {
        let field = |name| n.child_by_field_name(name);
        match n.kind() {
            "var_declaration" | "const_declaration" => {
                for spec in specs(n) {
                    self.declare(declared(spec), list(spec, "value"), out)
                }
            }
            "short_var_declaration" => {
                self.declare(list(n, "left"), list(n, "right"), out);
            }
            "assignment_statement" => {
                let (left, right) = (list(n, "left"), list(n, "right"));
                let Some(value) = self.values(&right) else {
                    return;
                };
                let set = field("operator").is_some_and(|o| o.kind() == "=");
                let kind = match &left[..] {
                    [left] if set => E::Assign(Box::new(self.expr(*left)), Box::new(value)),
                    [left] => E::Update(Box::new(self.expr(*left)), Box::new(value)),
                    _ => {
                        let left = left.into_iter().map(|l| self.expr(l)).collect();
                        E::Spread(left, Box::new(value))
                    }
                };
                out.push(S::Expr(empty(n, kind)))
            }
            "expression_statement"
            | "go_statement"
            | "send_statement"
            | "inc_statement"
            | "dec_statement" => out.extend(kids(n).into_iter().map(|k| S::Expr(self.expr(k)))),
            // Opengrep doesn't follow these, unless a function literal counts on its own.
            "defer_statement" => {
                for k in kids(n) {
                    self.expr(k);
                }
            }
            "block" => {
                let body = self.block(n);
                out.push(S::Block(body))
            }
            "labeled_statement" => {
                let mut body = Vec::new();
                for k in kids(n).into_iter().filter(|k| k.kind() != "label_name") {
                    self.statement(k, &mut body)
                }
                if let Some(name) = self.label(n) {
                    out.push(S::Label(name.clone()));
                    out.push(S::Labeled(name, body))
                }
            }
            "goto_statement" => out.extend(self.label(n).map(S::Goto)),
            "break_statement" => out.push(S::Break(self.label(n))),
            "continue_statement" => out.push(S::Continue(self.label(n))),
            "return_statement" => {
                let values = kids(n).first().map_or(Vec::new(), |k| kids(*k));
                let values = self.values(&values);
                out.push(S::Return(values))
            }
            "if_statement" => {
                if let Some(first) = field("initializer") {
                    self.statement(first, out)
                }
                let Some(test) = field("condition") else {
                    return;
                };
                let always = self.constant(test);
                let test = self.expr(test);
                let yes = field("consequence").map_or(Vec::new(), |b| self.block(b));
                let mut no = Vec::new();
                match field("alternative") {
                    Some(b) if b.kind() == "block" => no = self.block(b),
                    Some(b) => self.statement(b, &mut no),
                    None => {}
                }
                out.push(S::If(test, always, yes, no))
            }
            "for_statement" => self.repeat(n, out),
            "expression_switch_statement" | "type_switch_statement" | "select_statement" => {
                self.switch(n, out)
            }
            "receive_statement" => {
                let left = list(n, "left");
                let right = list(n, "right");
                if left.is_empty() {
                    out.extend(right.into_iter().map(|k| S::Expr(self.expr(k))))
                } else {
                    self.declare(left, right, out)
                }
            }
            "fallthrough_statement" | "empty_statement" | "type_declaration" => {}
            _ => out.push(S::Expr(self.expr(n))),
        }
    }

    fn repeat(&mut self, n: ts::Node, out: &mut Vec<S>) {
        let body = n.child_by_field_name("body");
        let head = kids(n).into_iter().find(|k| Some(*k) != body);
        let block = body.map_or(Vec::new(), |b| self.block(b));
        if let Some(head) = head.filter(|h| h.kind() == "range_clause") {
            let left = list(head, "left").into_iter();
            let vars = left
                .filter(|k| k.kind() == "identifier" && self.text(*k) != "_")
                .collect::<Vec<_>>();
            let vars = vars.into_iter().map(|k| self.var(k)).collect();
            if let Some(of) = head.child_by_field_name("right") {
                let of = self.expr(of);
                out.push(S::Each(vars, of, block))
            }
            return;
        }
        let clause = |name| head.and_then(|h| h.child_by_field_name(name));
        let test = clause("condition").or(head.filter(|h| h.kind() != "for_clause"));
        let (mut start, mut step) = (Vec::new(), Vec::new());
        if let Some(k) = clause("initializer") {
            self.statement(k, &mut start)
        }
        if let Some(k) = clause("update") {
            self.statement(k, &mut step)
        }
        let step = step.into_iter().map(|s| empty(n, E::Do(Box::new(s))));
        out.push(S::Loop(Loop {
            start,
            always: match test {
                Some(t) if self.steady(t) => self.constant(t),
                Some(_) => None,
                None => Some(true),
            },
            test: test.map(|t| self.expr(t)),
            step: step.collect(),
            body: block,
            first: false,
        }))
    }

    fn switch(&mut self, n: ts::Node, out: &mut Vec<S>) {
        if let Some(first) = n.child_by_field_name("initializer") {
            self.statement(first, out)
        }
        let on = n.child_by_field_name("value");
        let mut value = on.map(|v| S::Expr(self.expr(v)));
        if let ([name, ..], Some(on)) = (&list(n, "alias")[..], on) {
            let var = self.var(*name);
            value = Some(S::Let(vec![var], Some(self.expr(on))))
        }
        let (mut cases, mut default) = (Vec::new(), false);
        for k in kids(n).into_iter().filter(|k| k.kind().ends_with("_case")) {
            default |= k.kind() == "default_case";
            let tests = match k.kind() {
                "expression_case" => list(k, "value"),
                _ => Vec::new(),
            };
            let same = |t: &ts::Node| match (self.names.eval(on?)?, self.names.eval(*t)?) {
                (Const::Some, _) | (_, Const::Some) => None,
                (a, b) => Some(a == b),
            };
            let always = tests.iter().map(same).reduce(|a, b| match (a, b) {
                (Some(true), _) | (_, Some(true)) => Some(true),
                (Some(false), Some(false)) => Some(false),
                _ => None,
            });
            let mut body = Vec::new();
            if let Some(first) = k.child_by_field_name("communication") {
                self.statement(first, &mut body)
            }
            for s in kids(k).into_iter().filter(|s| s.kind() == "statement_list") {
                body.extend(self.block(s))
            }
            cases.push(Case {
                tests: tests.into_iter().map(|t| self.expr(t)).collect(),
                always: always.flatten(),
                body,
            })
        }
        out.push(S::Switch {
            on: value.map(Box::new),
            cases,
            falls: false,
            default,
        })
    }

    // Expressions

    fn many(&mut self, all: Vec<ts::Node>) -> Vec<Expr> {
        all.into_iter().map(|k| self.expr(k)).collect()
    }

    fn boxed(&mut self, n: ts::Node) -> Box<Expr> {
        Box::new(self.expr(n))
    }

    fn expr(&mut self, n: ts::Node) -> Expr {
        let (start, end) = span(self.names.src, n);
        let kind = self.kind(n);
        Expr { start, end, kind }
    }

    fn sum(&mut self, n: ts::Node) -> E {
        let (mut parts, mut next) = (Vec::new(), n);
        while next.kind() == n.kind()
            && let [left, right] = kids(next)[..]
        {
            parts.push(right);
            next = left
        }
        parts.push(next);
        parts.reverse();
        E::All(self.many(parts))
    }

    fn call(&mut self, target: ts::Node, args: Vec<Expr>) -> E {
        let target = callee(target);
        match target.kind() {
            "identifier" => {
                let name = self.text(target);
                let on = match self.names.ids.get(&target.start_byte()) {
                    Some(id) => On::Code(*id),
                    None => On::Bare,
                };
                E::Call(on, name.into(), args)
            }
            "selector_expression" => {
                let field = |name| target.child_by_field_name(name);
                let (Some(object), Some(name)) = (field("operand"), field("field")) else {
                    return E::All(args);
                };
                let object = self.expr(object);
                let on = match object.kind {
                    E::This => On::This,
                    _ => On::Value(Box::new(object)),
                };
                E::Call(on, self.text(name).into(), args)
            }
            "parenthesized_expression" if kids(target).len() == 1 => {
                self.call(kids(target)[0], args)
            }
            _ => {
                let on = self.boxed(target);
                E::Call(On::Value(on), "invoke".into(), args)
            }
        }
    }

    fn fields(&mut self, n: ts::Node, map: bool, out: &mut Vec<Expr>) {
        for k in kids(n) {
            match k.kind() {
                "keyed_element" => {
                    let key = k.child_by_field_name("key");
                    if let Some(key) = key.filter(|_| map) {
                        self.element(key, out)
                    }
                    if let Some(value) = k.child_by_field_name("value") {
                        self.element(value, out)
                    }
                }
                _ => self.element(k, out),
            }
        }
    }

    fn element(&mut self, n: ts::Node, out: &mut Vec<Expr>) {
        match (n.kind(), &kids(n)[..]) {
            ("literal_element", [inner]) => self.element(*inner, out),
            ("literal_value", _) => self.fields(n, true, out),
            _ => out.push(self.expr(n)),
        }
    }

    /// Whether code calls a function of this file.
    fn calls(&self, n: ts::Node) -> bool {
        let own = || {
            let target = callee(n.child_by_field_name("function")?);
            let name = target.child_by_field_name("field").unwrap_or(target);
            self.named.get(self.text(name))
        };
        n.kind() == "call_expression" && own().is_some()
            || kids(n).into_iter().any(|k| self.calls(k))
    }

    fn kind(&mut self, n: ts::Node) -> E {
        let field = |name| n.child_by_field_name(name);
        match n.kind() {
            "identifier" if self.text(n) == "_" => E::Value,
            "identifier" => match self.var(n) {
                var if Some(var) == self.receiver => E::This,
                var => E::Var(var),
            },
            "interpreted_string_literal" | "raw_string_literal" => {
                let text = self.text(n);
                E::Text(text.get(1..text.len() - 1).unwrap_or("").into())
            }
            "int_literal" => number(self.text(n)).map_or(E::Value, E::Number),
            "parenthesized_expression" => match kids(n)[..] {
                [e] => self.kind(e),
                _ => E::Value,
            },
            "selector_expression" => match (field("operand"), field("field")) {
                (Some(object), Some(name)) => {
                    let object = self.expr(object);
                    match object.kind {
                        E::This => E::Own(self.own(self.text(name))),
                        _ => E::Field(Box::new(object), self.text(name).into()),
                    }
                }
                _ => E::Value,
            },
            "index_expression" => match (field("operand"), field("index")) {
                (Some(object), Some(at)) => E::Index(self.boxed(object), self.boxed(at)),
                _ => E::Value,
            },
            "slice_expression" => E::Lost(self.many(kids(n))),
            "call_expression" => {
                let (Some(target), Some(args)) = (field("function"), field("arguments")) else {
                    return E::Value;
                };
                let args = self.many(kids(args));
                match self.text(target) {
                    "new" | RENAMED => E::Value,
                    _ => self.call(target, args),
                }
            }
            "type_conversion_expression" => match field("operand") {
                Some(value)
                    if let Some(ty) = field("type").filter(|t| t.kind() == "generic_type")
                        && let Some(target) = ty.child_by_field_name("type") =>
                {
                    let args = vec![self.expr(value)];
                    match target.kind() {
                        "type_identifier" => E::Call(On::Bare, self.text(target).into(), args),
                        _ => E::All(args),
                    }
                }
                Some(value) => {
                    let kind = self.kind(value);
                    let (start, end) = match value.kind() {
                        "identifier" => span(self.names.src, value),
                        _ => operand(n),
                    };
                    E::All(vec![Expr { start, end, kind }])
                }
                None => E::Value,
            },
            "type_assertion_expression" => match field("operand") {
                Some(value) => E::All(vec![self.expr(value)]),
                None => E::Value,
            },
            "unary_expression" => {
                let Some(value) = field("operand") else {
                    return E::Value;
                };
                let mut inner = value;
                while inner.kind() == "parenthesized_expression"
                    && let Some(k) = kids(inner).first()
                {
                    inner = *k
                }
                match self.text(n).starts_with('*') && inner.kind() == "identifier" {
                    true => E::Same(self.boxed(value)),
                    false => E::All(vec![self.expr(value)]),
                }
            }
            "binary_expression" => self.sum(n),
            "composite_literal" => {
                let mut parts = Vec::new();
                let map = field("type").is_some_and(|t| {
                    matches!(
                        t.kind(),
                        "map_type" | "slice_type" | "array_type" | "implicit_length_array_type"
                    )
                });
                if let Some(body) = field("body") {
                    self.fields(body, map, &mut parts)
                }
                match field("type").filter(|t| t.kind() == "type_identifier") {
                    Some(ty) => E::New(self.text(ty).into(), parts),
                    None => E::All(parts),
                }
            }
            "variadic_argument" => match kids(n)[..] {
                [e] => E::Same(self.boxed(e)),
                _ => E::Value,
            },
            "func_literal" => {
                let outer = std::mem::take(&mut self.own);
                let body = field("body").map_or(Vec::new(), |b| self.block(b));
                let id = self.function(Role::Lambda, "", field("parameters"), Some(body));
                self.out.functions[id].alone = field("body").is_some_and(|b| self.calls(b));
                self.own.extend(outer);
                let (start, end) = span(self.names.src, n);
                self.out.lambdas.insert((start, end));
                E::Lambda(id)
            }
            _ => E::Value,
        }
    }
}

fn calls(n: ts::Node) -> bool {
    n.kind() == "call_expression" || kids(n).into_iter().any(calls)
}

fn empty(n: ts::Node, kind: E) -> Expr {
    Expr {
        start: n.start_byte(),
        end: n.start_byte(),
        kind,
    }
}
