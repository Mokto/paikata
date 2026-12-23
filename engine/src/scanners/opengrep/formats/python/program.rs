//! Reduces a Python file for taint analysis.
use super::super::jvm::Const;
use super::super::matcher::Language;
use super::super::program::{
    Case, Class, Clause, E, Expr, Function, Loop, Name, On, Program, Role, S, Var,
};
use super::{Names, contents, inner, kids, list, number, params, parts, shown, token};
use std::collections::HashSet;
use tree_sitter as ts;

/// Numbers for attributes, which aren't declared where a position could stand for them.
const FIELDS: Var = usize::MAX / 4;

pub(super) struct Build<'a, 's> {
    names: &'a Names<'s>,
    out: Program,
    class: usize,
    /// The variable that methods here call their object.
    receiver: Option<Var>,
    own: HashSet<Var>,
    fields: usize,
    /// The module's functions.
    functions: HashSet<Var>,
}

impl<'a, 's> Build<'a, 's> {
    pub(super) fn run(names: &'a Names<'s>, root: ts::Node) -> Program {
        let mut b = Build {
            names,
            out: Program::new(Language::Python),
            class: 0,
            receiver: None,
            own: HashSet::new(),
            fields: FIELDS,
            functions: HashSet::new(),
        };
        for k in kids(root) {
            let definition = inner(k);
            if definition.kind() == "function_definition"
                && let Some(name) = definition.child_by_field_name("name")
                && let Some(id) = names.ids.get(&name.start_byte())
            {
                b.functions.insert(*id);
                b.out.names.insert(*id, names.text(name).into());
            }
        }
        let once = names.single.iter().filter_map(|n| names.global(n));
        b.out.once.extend(once);
        // The module.
        b.out.classes.push(Class::default());
        let start = b.members(root);
        b.function(Role::Start, "", Vec::new(), start);
        b.out
    }

    fn text(&self, n: ts::Node) -> &'s str {
        self.names.text(n)
    }

    fn var(&mut self, name: ts::Node) -> Var {
        match self.names.ids.get(&name.start_byte()) {
            Some(id) => *id,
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

    /// The attribute that `self.x` names.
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

    // Classes and functions

    /// The statements of a module or class that aren't functions or classes.
    fn members(&mut self, n: ts::Node) -> Vec<S> {
        let mut start = Vec::new();
        for k in kids(n) {
            let definition = inner(k);
            match definition.kind() {
                "function_definition" => {
                    let name = definition.child_by_field_name("name");
                    let name = name.map_or("", |n| self.text(n));
                    self.method(k, name)
                }
                "class_definition" => self.nested(definition),
                _ => self.statement(k, &mut start),
            }
        }
        start
    }

    fn nested(&mut self, n: ts::Node) {
        let name = n.child_by_field_name("name").map_or("", |k| self.text(k));
        self.out.classes.push(Class {
            name: name.into(),
            outer: Some(self.class),
            ..Default::default()
        });
        let id = self.out.classes.len() - 1;
        let outer = std::mem::replace(&mut self.class, id);
        let receiver = self.receiver.take();
        let own = std::mem::take(&mut self.own);
        let start = n
            .child_by_field_name("body")
            .map_or(Vec::new(), |b| self.members(b));
        self.function(Role::Start, "", Vec::new(), start);
        self.own = own;
        self.receiver = receiver;
        self.class = outer
    }

    /// A function of the module or a class.
    fn method(&mut self, n: ts::Node, name: &str) {
        let definition = inner(n);
        let mut all = params(definition);
        let plain = kids(n)
            .iter()
            .any(|k| k.kind() == "decorator" && self.text(*k).contains("staticmethod"));
        if self.class != 0 && !plain && !all.is_empty() {
            let (first, _) = all.remove(0);
            self.receiver = first.map(|k| self.var(k))
        }
        let body = definition
            .child_by_field_name("body")
            .map_or(Vec::new(), |b| self.block(b));
        let role = match self.class != 0 && name == "__init__" {
            true => Role::Constructor,
            false => Role::Method,
        };
        let id = self.function(role, name, all, body);
        self.out.spans.insert(id, (n.start_byte(), n.end_byte()));
        self.receiver = None
    }

    fn function(
        &mut self,
        role: Role,
        name: &str,
        given: Vec<(Option<ts::Node>, ts::Node)>,
        body: Vec<S>,
    ) -> usize {
        let (mut vars, mut names) = (Vec::new(), Vec::new());
        for (name, p) in given {
            // `*` alone keeps what comes after it from taking a value by its place.
            let Some(name) = name else {
                if p.kind() == "keyword_separator" {
                    vars.push((usize::MAX / 2 + p.start_byte(), true));
                    names.push("*".into())
                }
                continue;
            };
            let splat = |k: &ts::Node| k.kind().ends_with("splat_pattern");
            let rest = splat(&p) || p.kind() == "typed_parameter" && splat(&kids(p)[0]);
            let var = self.var(name);
            if let Some(ty) = p.child_by_field_name("type") {
                self.typed(var, ty)
            }
            vars.push((var, rest));
            names.push(self.text(name).into())
        }
        let id = self.out.functions.len();
        self.out.functions.push(Function {
            class: self.class,
            role,
            params: vars,
            names,
            body: Some(body),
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
            Role::Constructor | Role::Start => class.made.push(id),
            Role::Lambda => {}
        }
        id
    }

    fn typed(&mut self, var: Var, ty: ts::Node) {
        let text = self.text(ty).trim_matches(['"', '\'']);
        let text = text.split('[').next().unwrap_or("");
        let name = text.rsplit('.').next().unwrap_or("");
        self.out.types.insert(var, name.into());
    }

    /// The class that `T(...)` makes an object of.
    fn made(&self, value: &Expr) -> Option<Name> {
        match &value.kind {
            E::Call(On::Bare | On::Code(_) | On::Value(_), name, _)
                if name.starts_with(|c: char| c.is_uppercase()) =>
            {
                Some(name.clone())
            }
            _ => None,
        }
    }

    // Statements

    fn block(&mut self, n: ts::Node) -> Vec<S> {
        let mut out = Vec::new();
        for k in kids(n) {
            self.statement(k, &mut out)
        }
        out
    }

    /// The outcome of a test that Opengrep can work out.
    fn constant(&self, n: ts::Node) -> Option<bool> {
        match n.kind() {
            "parenthesized_expression" => self.constant(*kids(n).first()?),
            "not_operator" => Some(!self.constant(n.child_by_field_name("argument")?)?),
            "boolean_operator" => {
                let part = |name| self.constant(n.child_by_field_name(name)?);
                let (a, b) = (part("left")?, part("right")?);
                let and = n.child_by_field_name("operator")?.kind() == "and";
                Some(if and { a && b } else { a || b })
            }
            "comparison_operator" => {
                let [a, b] = kids(n)[..] else { return None };
                let op = n.child_by_field_name("operators")?.kind();
                let (a, b) = (self.names.eval(a)?, self.names.eval(b)?);
                match op {
                    "==" | "is" if a != Const::Some && b != Const::Some => return Some(a == b),
                    "!=" | "is not" if a != Const::Some && b != Const::Some => return Some(a != b),
                    _ => {}
                }
                let (Const::Int(a), Const::Int(b)) = (a, b) else {
                    return None;
                };
                let order = a.cmp(&b);
                Some(match op {
                    "<" => order.is_lt(),
                    ">" => order.is_gt(),
                    "<=" => order.is_le(),
                    ">=" => order.is_ge(),
                    _ => return None,
                })
            }
            _ => match self.names.eval(n)? {
                Const::Bool(b) => Some(b),
                _ => None,
            },
        }
    }

    /// Whether a test names nothing that could change.
    fn steady(&self, test: ts::Node) -> bool {
        test.kind() != "identifier" && kids(test).into_iter().all(|k| self.steady(k))
    }

    fn statement(&mut self, n: ts::Node, out: &mut Vec<S>) {
        let field = |name| n.child_by_field_name(name);
        match n.kind() {
            "expression_statement" => {
                for k in kids(n) {
                    let kind = self.kind(k);
                    let (start, end) = match k.kind() {
                        "assignment" | "augmented_assignment" => (k.start_byte(), k.start_byte()),
                        _ => (k.start_byte(), k.end_byte()),
                    };
                    out.push(S::Expr(Expr { start, end, kind }))
                }
            }
            "return_statement" => {
                let value = kids(n).first().map(|v| self.expr(*v));
                out.push(S::Return(value))
            }
            "raise_statement" => {
                let all = kids(n);
                match all.first() {
                    Some(v) => out.push(S::Throw(self.expr(*v))),
                    None => out.push(S::Throw(empty(n, E::Value))),
                }
            }
            "break_statement" => out.push(S::Break(None)),
            "continue_statement" => out.push(S::Continue(None)),
            "if_statement" => {
                let Some(test) = field("condition") else {
                    return;
                };
                let always = self.constant(test);
                let test = self.expr(test);
                let yes = field("consequence").map_or(Vec::new(), |b| self.block(b));
                let no = self.otherwise(&list(n, "alternative"));
                out.push(S::If(test, always, yes, no))
            }
            "while_statement" => {
                self.after(n, out);
                let test = field("condition");
                out.push(S::Loop(Loop {
                    start: Vec::new(),
                    always: test
                        .filter(|t| self.steady(*t))
                        .and_then(|t| self.constant(t)),
                    test: test.map(|t| self.expr(t)),
                    step: Vec::new(),
                    body: field("body").map_or(Vec::new(), |b| self.block(b)),
                    first: false,
                }))
            }
            "for_statement" => {
                self.after(n, out);
                let of = list(n, "right");
                let vars = field("left").map_or(Vec::new(), |k| self.targets(k));
                let of = self.together(n, &of);
                let body = field("body").map_or(Vec::new(), |b| self.block(b));
                out.push(S::Each(vars, of, body))
            }
            "try_statement" => {
                let body = field("body").map_or(Vec::new(), |b| self.block(b));
                let (mut catches, mut last, mut other) = (Vec::new(), None, Vec::new());
                for k in kids(n) {
                    match k.kind() {
                        "except_clause" | "except_group_clause" => {
                            let (mut var, mut inside) = (None, Vec::new());
                            for part in kids(k) {
                                match part.kind() {
                                    "block" => inside = self.block(part),
                                    "as_pattern" => {
                                        let alias = part.child_by_field_name("alias");
                                        let name = alias.and_then(|a| kids(a).first().copied());
                                        var = name.map(|k| self.var(k))
                                    }
                                    _ => {}
                                }
                            }
                            catches.push((var, inside))
                        }
                        "else_clause" => {
                            let more = k.child_by_field_name("body");
                            other = more.map_or(Vec::new(), |b| self.block(b))
                        }
                        "finally_clause" => {
                            let inside = kids(k).into_iter().find(|k| k.kind() == "block");
                            last = Some(inside.map_or(Vec::new(), |b| self.block(b)))
                        }
                        _ => {}
                    }
                }
                out.push(S::Try {
                    with: Vec::new(),
                    body,
                    other,
                    catches,
                    last,
                })
            }
            "with_statement" => {
                for item in kids(n).into_iter().filter(|k| k.kind() == "with_clause") {
                    for item in kids(item) {
                        let value = item.child_by_field_name("value").unwrap_or(item);
                        match value.kind() {
                            "as_pattern" => self.named(value, out),
                            _ => out.push(S::Expr(self.expr(value))),
                        }
                    }
                }
                if let Some(body) = field("body") {
                    let body = self.block(body);
                    out.push(S::Block(body))
                }
            }
            "match_statement" => self.switch(n, out),
            "function_definition" | "decorated_definition" | "class_definition" => {
                let definition = inner(n);
                if definition.kind() == "class_definition" {
                    return self.nested(definition);
                }
                // It sees the variables around it, wherever it is called.
                let outer = std::mem::take(&mut self.own);
                let given = params(definition);
                let body = definition.child_by_field_name("body");
                let body = body.map_or(Vec::new(), |b| self.block(b));
                let id = self.function(Role::Lambda, "", given, body);
                self.out.functions[id].alone = true;
                self.out.spans.insert(id, (n.start_byte(), n.end_byte()));
                self.own.extend(outer);
                if let Some(name) = definition.child_by_field_name("name") {
                    let var = self.var(name);
                    out.push(S::Let(vec![var], Some(empty(n, E::Defined(id)))))
                }
            }
            "global_statement" => {
                for k in kids(n) {
                    self.own.extend(self.names.global(self.text(k)))
                }
            }
            "assert_statement" | "delete_statement" | "print_statement" | "exec_statement" => {
                out.extend(kids(n).into_iter().map(|k| S::Expr(self.expr(k))))
            }
            "block" => {
                let body = self.block(n);
                out.push(S::Block(body))
            }
            _ => {}
        }
    }

    /// What follows `if` when it doesn't hold.
    fn otherwise(&mut self, all: &[ts::Node]) -> Vec<S> {
        let Some((first, rest)) = all.split_first() else {
            return Vec::new();
        };
        if first.kind() != "elif_clause" {
            let body = first.child_by_field_name("body");
            return body.map_or(Vec::new(), |b| self.block(b));
        }
        let Some(test) = first.child_by_field_name("condition") else {
            return Vec::new();
        };
        let always = self.constant(test);
        let test = self.expr(test);
        let yes = first.child_by_field_name("consequence");
        let yes = yes.map_or(Vec::new(), |b| self.block(b));
        let no = self.otherwise(rest);
        vec![S::If(test, always, yes, no)]
    }

    /// The `else` of a loop, which Opengrep doesn't connect to the loop.
    fn after(&mut self, n: ts::Node, out: &mut Vec<S>) {
        let other = n.child_by_field_name("alternative");
        if let Some(body) = other.and_then(|k| k.child_by_field_name("body")) {
            let body = self.block(body);
            out.push(S::If(empty(n, E::Value), None, body, Vec::new()))
        }
    }

    /// `x as y`
    fn named(&mut self, n: ts::Node, out: &mut Vec<S>) {
        let Some(value) = kids(n).first().map(|k| self.expr(*k)) else {
            return;
        };
        let alias = n.child_by_field_name("alias");
        let name = alias.and_then(|a| kids(a).first().copied());
        out.push(match name {
            Some(name) => S::Expr(self.set(name, value)),
            None => S::Expr(value),
        })
    }

    /// The variables that a loop sets.
    fn targets(&mut self, n: ts::Node) -> Vec<Var> {
        match n.kind() {
            "identifier" => vec![self.var(n)],
            "attribute" | "subscript" => Vec::new(),
            _ => kids(n).into_iter().flat_map(|k| self.targets(k)).collect(),
        }
    }

    fn switch(&mut self, n: ts::Node, out: &mut Vec<S>) {
        let on = list(n, "subject");
        let value = self.together(n, &on);
        let body = n.child_by_field_name("body");
        let (mut cases, mut default) = (Vec::new(), false);
        for k in body.map_or(Vec::new(), kids) {
            if k.kind() != "case_clause" {
                continue;
            }
            let (mut vars, mut inside) = (Vec::new(), Vec::new());
            let mut tests = Vec::new();
            for part in kids(k) {
                match part.kind() {
                    "case_pattern" => {
                        default |= self.text(part) == "_";
                        self.bound(part, &mut vars)
                    }
                    "if_clause" => tests.extend(kids(part).into_iter().map(|t| self.expr(t))),
                    "block" => inside = self.block(part),
                    _ => {}
                }
            }
            if !vars.is_empty() {
                // Each gets all of it.
                let of = self.together(n, &on);
                let of = Expr {
                    end: of.start,
                    kind: E::All(vec![of]),
                    start: n.start_byte(),
                };
                let first = S::Each(vars, of, inside);
                inside = vec![first]
            }
            cases.push(Case {
                tests,
                always: None,
                body: inside,
            })
        }
        out.push(S::Switch {
            on: Some(Box::new(S::Expr(value))),
            cases,
            falls: false,
            default,
        })
    }

    fn bound(&mut self, n: ts::Node, out: &mut Vec<Var>) {
        for k in kids(n) {
            match k.kind() {
                "dotted_name" if kids(k).len() == 1 && self.text(k) != "_" => {
                    out.push(self.var(kids(k)[0]))
                }
                "keyword_pattern" => {
                    if let Some(k) = kids(k).last() {
                        self.bound(*k, out)
                    }
                }
                _ => self.bound(k, out),
            }
        }
    }

    // Expressions

    fn many(&mut self, all: Vec<ts::Node>) -> Vec<Expr> {
        all.into_iter().map(|k| self.expr(k)).collect()
    }

    fn boxed(&mut self, n: ts::Node) -> Box<Expr> {
        Box::new(self.expr(n))
    }

    fn expr(&mut self, n: ts::Node) -> Expr {
        let kind = self.kind(n);
        let (start, end) = (super::start(self.names.src, n), n.end_byte());
        Expr { start, end, kind }
    }

    /// One value, or a tuple without parentheses.
    fn together(&mut self, n: ts::Node, all: &[ts::Node]) -> Expr {
        match all {
            [only] => self.expr(*only),
            _ => empty(n, E::Tuple(self.many(all.to_vec()))),
        }
    }

    /// Sets a name, an attribute, an entry or some of them.
    fn set(&mut self, left: ts::Node, value: Expr) -> Expr {
        if let ("identifier", Some(ty)) = (left.kind(), self.made(&value)) {
            let var = self.var(left);
            self.out.starts.insert(var, ty.clone());
            self.out.types.insert(var, ty);
        }
        let kind = match parts(left) {
            Some(all) => E::Spread(
                all.into_iter().map(|k| self.target(k)).collect(),
                Box::new(value),
            ),
            None => E::Assign(self.boxed(left), Box::new(value)),
        };
        empty(left, kind)
    }

    /// One of several places that are set together, which can be several again.
    fn target(&mut self, n: ts::Node) -> Expr {
        match parts(n) {
            Some(all) => {
                let all = all.into_iter().map(|k| self.target(k)).collect();
                empty(n, E::Tuple(all))
            }
            None => self.expr(n),
        }
    }

    fn sum(&mut self, n: ts::Node) -> E {
        let (mut all, mut next) = (Vec::new(), n);
        while next.kind() == n.kind()
            && let (Some(left), Some(right)) = (
                next.child_by_field_name("left"),
                next.child_by_field_name("right"),
            )
        {
            all.push(right);
            next = left
        }
        all.push(next);
        all.reverse();
        E::All(self.many(all))
    }

    fn call(&mut self, target: ts::Node, args: Vec<Expr>) -> E {
        let field = |name| target.child_by_field_name(name);
        match target.kind() {
            "identifier" => {
                let name = self.text(target);
                let on = match self.names.ids.get(&target.start_byte()) {
                    Some(id) if self.functions.contains(id) => On::Bare,
                    Some(id) => On::Code(*id),
                    None => On::Bare,
                };
                E::Call(on, name.into(), args)
            }
            "attribute" => {
                let (Some(object), Some(name)) = (field("object"), field("attribute")) else {
                    return E::All(args);
                };
                let known = match self.names.eval(object) {
                    Some(Const::Text(_) | Const::Some) => Some(E::Text("".into())),
                    _ => None,
                };
                let mut object = self.expr(object);
                if let Some(known) = known.filter(|_| matches!(object.kind, E::Var(_))) {
                    object.kind = known
                }
                let on = match object.kind {
                    E::This => On::This,
                    E::Call(On::Bare | On::Code(_), ref f, _) if **f == *"super" => On::Super,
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

    fn kind(&mut self, n: ts::Node) -> E {
        let field = |name| n.child_by_field_name(name);
        match n.kind() {
            "identifier" if self.text(n) == "_" => E::Value,
            "identifier" => match self.var(n) {
                var if Some(var) == self.receiver => E::This,
                var => E::Var(var),
            },
            "string" => {
                let values = kids(n).into_iter().filter(|k| k.kind() == "interpolation");
                let values: Vec<_> = values.flat_map(|k| shown(self.names.src, k)).collect();
                match values.is_empty() {
                    true => E::Text(contents(self.names.src, n).0.into()),
                    false => E::All(self.many(values)),
                }
            }
            "integer" => number(self.text(n)).map_or(E::Value, E::Number),
            "parenthesized_expression" => match kids(n)[..] {
                [e] => E::Paren(self.boxed(e)),
                _ => E::Value,
            },
            "attribute" => match (field("object"), field("attribute")) {
                (Some(object), Some(name)) => {
                    let object = self.expr(object);
                    match object.kind {
                        E::This => E::Own(self.own(self.text(name))),
                        _ => E::Field(Box::new(object), self.text(name).into()),
                    }
                }
                _ => E::Value,
            },
            "subscript" => {
                let at = list(n, "subscript");
                let Some(object) = field("value") else {
                    return E::Value;
                };
                match at[..] {
                    [at] if at.kind() != "slice" => E::Index(self.boxed(object), self.boxed(at)),
                    _ => {
                        let mut all = vec![self.expr(object)];
                        all.extend(self.many(at));
                        E::Lost(all)
                    }
                }
            }
            "slice" => E::All(self.many(kids(n))),
            "call" => {
                let (Some(target), Some(args)) = (field("function"), field("arguments")) else {
                    return E::Value;
                };
                let args = match args.kind() {
                    "argument_list" => self.many(kids(args)),
                    _ => vec![self.expr(args)],
                };
                self.call(target, args)
            }
            "keyword_argument" => match (field("name"), field("value")) {
                (Some(name), Some(value)) => E::Named(self.text(name).into(), self.boxed(value)),
                _ => E::Value,
            },
            "list_splat" | "dictionary_splat" | "await" => match kids(n)[..] {
                [e] => E::Same(self.boxed(e)),
                _ => E::Value,
            },
            "yield" => E::Yield(kids(n).first().map(|k| self.boxed(*k))),
            "binary_operator" => match self.sum(n) {
                E::All(all) => E::Sum(all),
                other => other,
            },
            "boolean_operator" => self.sum(n),
            "comparison_operator" => {
                let all = kids(n);
                E::All(self.many(all[all.len().saturating_sub(2)..].to_vec()))
            }
            "not_operator" | "unary_operator" | "concatenated_string" => E::All(self.many(kids(n))),
            "conditional_expression" => match kids(n)[..] {
                [yes, test, no] => match self.constant(test) {
                    Some(holds) => E::Same(self.boxed(if holds { yes } else { no })),
                    None => E::Either(self.boxed(test), vec![self.expr(yes), self.expr(no)]),
                },
                _ => E::Value,
            },
            "list" | "tuple" | "expression_list" => {
                let all = kids(n);
                let splat = all.iter().any(|k| k.kind() == "list_splat");
                let all = self.many(all);
                match splat {
                    true => E::All(all),
                    false => E::Tuple(all),
                }
            }
            "set" => E::All(self.many(kids(n))),
            "dictionary" => self.dictionary(n),
            "lambda" => {
                let outer = std::mem::take(&mut self.own);
                let body =
                    field("body").map_or(Vec::new(), |b| vec![S::Return(Some(self.expr(b)))]);
                let id = self.function(Role::Lambda, "", params(n), body);
                self.own.extend(outer);
                self.out.lambdas.insert((n.start_byte(), n.end_byte()));
                E::Lambda(id)
            }
            "list_comprehension"
            | "set_comprehension"
            | "dictionary_comprehension"
            | "generator_expression" => {
                let mut clauses = Vec::new();
                let body = field("body");
                for k in kids(n).into_iter().filter(|k| Some(*k) != body) {
                    if k.kind() == "for_in_clause" {
                        let of = list(k, "right");
                        let of = self.together(k, &of);
                        let vars = k.child_by_field_name("left");
                        let vars = vars.map_or(Vec::new(), |k| self.targets(k));
                        clauses.push(Clause::Each(vars, of))
                    } else {
                        clauses.extend(kids(k).into_iter().map(|t| Clause::Test(self.expr(t))))
                    }
                }
                let values = body.map_or(Vec::new(), |b| match b.kind() {
                    "pair" => self.many(kids(b)),
                    _ => vec![self.expr(b)],
                });
                E::Gather(clauses, values)
            }
            "named_expression" => match (field("name"), field("value")) {
                (Some(name), Some(value)) => {
                    let value = self.expr(value);
                    E::Assign(self.boxed(name), Box::new(value))
                }
                _ => E::Value,
            },
            "assignment" => {
                let (Some(left), Some(right)) = (field("left"), field("right")) else {
                    return E::Value;
                };
                let value = self.expr(right);
                let set = self.set(left, value);
                if let (Some(ty), "identifier") = (field("type"), left.kind()) {
                    let var = self.var(left);
                    self.typed(var, ty)
                }
                set.kind
            }
            "augmented_assignment" => match (field("left"), field("right")) {
                (Some(left), Some(right)) => E::Update(self.boxed(left), self.boxed(right)),
                _ => E::Value,
            },
            "as_pattern" => match kids(n).first() {
                Some(k) => self.kind(*k),
                None => E::Value,
            },
            _ => E::Value,
        }
    }

    /// The values of `{"a": x, "b": y}` by their keys.
    fn dictionary(&mut self, n: ts::Node) -> E {
        let mut all = Vec::new();
        for k in kids(n) {
            let (Some(key), Some(value)) =
                (k.child_by_field_name("key"), k.child_by_field_name("value"))
            else {
                // `**x` can set any of them.
                return E::All(self.many(kids(n)));
            };
            let name = match key.kind() {
                "string" if token(key, "interpolation").is_none() => {
                    Some(contents(self.names.src, key).0.into())
                }
                _ => None,
            };
            let value = self.expr(value);
            all.push((name, value))
        }
        E::Record(all)
    }
}

fn empty(n: ts::Node, kind: E) -> Expr {
    Expr {
        start: n.start_byte(),
        end: n.start_byte(),
        kind,
    }
}
