use super::super::matcher::{Kind, Language, Node};
use super::super::program::{
    Case, Class, E, Expr, Function, Loop, Name, On, Program, Role, S, Var,
};
use std::collections::{HashMap, HashSet};

pub(super) fn build(root: &Node) -> Program {
    fn globals<'a>(n: &'a Node, vars: &mut HashMap<&'a str, Var>) {
        if n.kind == Kind::Other && n.text == "global_declaration" {
            for k in &n.kids {
                if matches!(k.kind, Kind::Name(_)) {
                    let id = vars.len() + 1;
                    vars.entry(&k.text).or_insert(id);
                }
            }
        }
        for k in &n.kids {
            globals(k, vars)
        }
    }
    let mut shared = HashMap::new();
    globals(root, &mut shared);
    let mut b = Build {
        out: Program::new(Language::Php),
        class: 0,
        vars: HashMap::new(),
        own: HashSet::new(),
        next: shared.len(),
        shared,
        assigned: HashSet::new(),
    };
    b.out.classes.push(Class::default());
    let main = b.function(root, Role::Method);
    b.out.functions[main].own.clear();
    b.out
}

struct Build<'a> {
    out: Program,
    class: usize,
    vars: HashMap<&'a str, Var>,
    shared: HashMap<&'a str, Var>,
    assigned: HashSet<Var>,
    own: HashSet<Var>,
    next: usize,
}

fn name(n: &Node) -> Name {
    (&*n.text).into()
}

impl<'a> Build<'a> {
    fn var(&mut self, n: &'a Node) -> Var {
        let n = if n.kind == Kind::Value { &n.kids[1] } else { n };
        *self.vars.entry(&n.text).or_insert_with(|| {
            self.next += 1;
            self.next
        })
    }

    fn function(&mut self, n: &'a Node, mut role: Role) -> usize {
        let declared = matches!(&*n.text, "method_declaration" | "function_definition");
        let id_name = n
            .kids
            .iter()
            .find(|k| k.kind == Kind::Str && declared)
            .map(name);
        if id_name.as_deref() == Some("__construct") {
            role = Role::Constructor
        }
        let mut params = Vec::new();
        let mut names = Vec::new();
        let vars = std::mem::take(&mut self.vars);
        let own = std::mem::take(&mut self.own);
        if role == Role::Method && n.kind == Kind::List {
            self.vars.clone_from(&self.shared);
        }
        if let Some(args) = n.kids.iter().find(|k| k.text == "formal_parameters") {
            for p in &args.kids {
                if let Some(v) = p.kids.iter().find(|k| matches!(k.kind, Kind::Name(_))) {
                    let var = self.var(v);
                    if let Some(ty) = p
                        .kids
                        .iter()
                        .find(|k| k.text == "named_type")
                        .and_then(|k| k.kids.first())
                    {
                        self.out.types.insert(var, name(ty));
                    }
                    params.push((var, p.text == "variadic_parameter"));
                    names.push(name(v));
                }
            }
        }
        let body = if n.text == "arrow_function" {
            vec![S::Return(n.kids.last().map(|k| self.expr(k)))]
        } else if n.text == "block" {
            self.body(n)
        } else {
            n.kids
                .iter()
                .find(|k| k.text == "block")
                .map_or_else(Vec::new, |k| self.body(k))
        };
        let id = self.out.functions.len();
        self.out.functions.push(Function {
            class: self.class,
            role,
            params,
            names,
            body: Some(body),
            value: false,
            own: std::mem::replace(&mut self.own, own),
            alone: role == Role::Lambda,
            returns: false,
        });
        self.vars = vars;
        let class = &mut self.out.classes[self.class];
        if role == Role::Constructor {
            class.made.push(id)
        } else if let Some(name) = id_name {
            class.functions.insert(name, id);
        }
        id
    }

    fn body(&mut self, n: &'a Node) -> Vec<S> {
        if matches!(&*n.text, "block" | "finally_clause") {
            n.kids.iter().map(|k| self.stmt(k)).collect()
        } else {
            vec![self.stmt(n)]
        }
    }

    fn stmt(&mut self, n: &'a Node) -> S {
        if n.kind == Kind::List && n.text == "block" {
            return S::Block(self.body(n));
        }
        if n.kind == Kind::Other {
            match (&*n.text, &n.kids[..]) {
                (
                    "class_declaration"
                    | "trait_declaration"
                    | "interface_declaration"
                    | "enum_declaration",
                    [.., body],
                ) => {
                    let class = self.class;
                    self.class = self.out.classes.len();
                    let name = n
                        .kids
                        .iter()
                        .find(|k| k.kind == Kind::Str)
                        .map(name)
                        .unwrap_or_default();
                    self.out.classes.push(Class {
                        name,
                        ..Default::default()
                    });
                    self.function(body, Role::Start);
                    self.class = class;
                    return S::Block(vec![]);
                }
                ("function_definition" | "method_declaration", _) => {
                    self.function(n, Role::Method);
                    return S::Block(vec![]);
                }
                ("global_declaration", vars) => {
                    for v in vars {
                        if let Some(id) = self.shared.get(&*v.text) {
                            self.vars.insert(&v.text, *id);
                            self.own.insert(*id);
                        }
                    }
                    return S::Block(vec![]);
                }
                ("php.stmt", [e]) => return self.stmt(e),
                ("if_php", [test, yes, rest @ ..]) => {
                    let always = if let Kind::Bool(v) = test.kind {
                        Some(v)
                    } else {
                        None
                    };
                    return S::If(
                        self.expr(test),
                        always,
                        self.body(yes),
                        rest.iter().map(|k| self.stmt(k)).collect(),
                    );
                }
                ("foreach_statement", [value, key, body]) => {
                    let vars = if key.text == "pair" {
                        key.kids.iter().map(|k| self.var(k)).collect()
                    } else {
                        vec![self.var(key)]
                    };
                    return S::Each(vars, self.expr(value), self.body(body));
                }
                ("while_statement" | "for_statement" | "do_statement", [parts @ .., last]) => {
                    let (first, test, body) = if n.text == "do_statement" {
                        (true, Some(last), parts.first())
                    } else {
                        (false, parts.get(usize::from(parts.len() == 3)), Some(last))
                    };
                    let start = if parts.len() == 3 {
                        vec![self.stmt(&parts[0])]
                    } else {
                        vec![]
                    };
                    let step = parts.get(2).map(|k| self.expr(k)).into_iter().collect();
                    return S::Loop(Loop {
                        start,
                        test: test.map(|k| self.expr(k)),
                        always: None,
                        step,
                        body: body.map_or_else(Vec::new, |k| self.body(k)),
                        first,
                    });
                }
                ("switch_statement", [subject, block]) => {
                    let on = Some(Box::new(S::Expr(self.expr(subject))));
                    let mut cases = Vec::new();
                    let mut default = false;
                    for c in &block.kids {
                        let mut parts = c.kids.iter();
                        let mut tests = Vec::new();
                        if c.text == "default_statement" {
                            default = true
                        } else if let Some(test) = parts.next() {
                            tests.push(self.expr(test))
                        }
                        cases.push(Case {
                            tests,
                            always: None,
                            body: parts.map(|k| self.stmt(k)).collect(),
                        });
                    }
                    return S::Switch {
                        on,
                        cases,
                        falls: true,
                        default,
                    };
                }
                ("try_statement", [body, clauses @ ..]) => {
                    let mut catches = Vec::new();
                    let mut last = None;
                    for c in clauses {
                        if c.text == "finally_clause" {
                            last = Some(self.body(c))
                        } else if let Some(k) = c.kids.last() {
                            let v = c
                                .kids
                                .iter()
                                .find(|v| matches!(v.kind, Kind::Name(_)))
                                .map(|k| self.var(k));
                            catches.push((v, self.body(k)))
                        }
                    }
                    return S::Try {
                        with: vec![],
                        body: self.body(body),
                        other: vec![],
                        catches,
                        last,
                    };
                }
                ("return_statement", args) => return S::Return(args.first().map(|k| self.expr(k))),
                ("throw_expression" | "exit_statement", _) => return S::Throw(self.expr(n)),
                ("break_statement", _) => return S::Break(None),
                ("continue_statement", _) => return S::Continue(None),
                _ => {}
            }
        }
        S::Expr(self.expr(n))
    }

    fn args(&mut self, n: &'a Node) -> Vec<Expr> {
        n.kids.iter().map(|k| self.expr(k)).collect()
    }

    fn expr(&mut self, n: &'a Node) -> Expr {
        let kind = match (n.kind, &*n.text, &n.kids[..]) {
            (Kind::Value, _, [_, v]) => return self.expr(v),
            (Kind::Lit, _, _) => E::Text(name(n)),
            (Kind::Num(v), _, _) => E::Number(v as i64),
            (Kind::Name(_), "$this", _) => E::This,
            (Kind::Name(_), _, _) => E::Var(self.var(n)),
            (
                Kind::Other,
                "assignment_expression"
                | "reference_assignment_expression"
                | "static_variable_declaration",
                [lhs, rhs],
            ) => {
                let a = self.expr(lhs);
                let b = self.expr(rhs);
                let mut target = &a;
                while let E::Index(o, _) | E::Field(o, _) = &target.kind {
                    target = o
                }
                if let E::Var(var) = target.kind
                    && var <= self.shared.len()
                {
                    if self.assigned.insert(var)
                        && matches!(a.kind, E::Var(_))
                        && matches!(lhs.kind, Kind::Name(_))
                    {
                        self.out.once.insert(var);
                    } else {
                        self.out.once.remove(&var);
                    }
                }
                if let (E::Var(var), E::New(ty, _)) = (&a.kind, &b.kind) {
                    self.out.starts.insert(*var, ty.clone());
                }
                E::Assign(Box::new(a), Box::new(b))
            }
            (Kind::Other, "augmented_assignment_expression", [a, b]) => {
                E::Update(Box::new(self.expr(a)), Box::new(self.expr(b)))
            }
            (Kind::Other, "conditional_expression", [cond, yes, no]) => E::Either(
                Box::new(self.expr(cond)),
                vec![self.expr(yes), self.expr(no)],
            ),
            (Kind::Other, "function_call_expression", [f, args]) => {
                let on = match f.kind {
                    Kind::Name(_) => On::Code(self.var(f)),
                    Kind::Str => On::Bare,
                    _ => On::Value(Box::new(self.expr(f))),
                };
                let target = if matches!(&*f.text, "arrow_function" | "anonymous_function") {
                    "invoke".into()
                } else {
                    name(f)
                };
                E::Call(on, target, self.args(args))
            }
            (Kind::Other, "member_call_expression", [obj, method, args]) => {
                let on = if matches!(&*obj.text, "$this" | "self" | "static") {
                    On::This
                } else {
                    On::Value(Box::new(self.expr(obj)))
                };
                E::Call(on, name(method), self.args(args))
            }
            (
                Kind::Other,
                "member_access_expression" | "scoped_property_access_expression",
                [obj, key],
            ) => {
                let key = name(super::literal(key).unwrap_or(key));
                if obj.text == "$this" {
                    let var = *self.out.classes[self.class]
                        .fields
                        .entry(key)
                        .or_insert_with(|| {
                            self.next += 1;
                            self.next
                        });
                    self.own.insert(var);
                    E::Own(var)
                } else {
                    E::Field(Box::new(self.expr(obj)), key)
                }
            }
            (Kind::Other, "list_literal", _) | (Kind::List, "php.array", _) => {
                E::Tuple(self.args(n))
            }
            (Kind::Other, "cast", [expr, _]) => E::Same(Box::new(self.expr(expr))),
            (Kind::Other, "subscript_expression", [array]) => {
                let object = self.expr(array);
                if !matches!(object.kind, E::Own(_)) {
                    return object;
                }
                E::Index(
                    Box::new(object),
                    Box::new(Expr {
                        start: 0,
                        end: 0,
                        kind: E::Value,
                    }),
                )
            }
            (Kind::Other, "subscript_expression", [obj, key]) => {
                E::Index(Box::new(self.expr(obj)), Box::new(self.expr(key)))
            }
            (Kind::Other, "object_creation_expression", [ty, args]) => {
                E::New(name(ty), self.args(args))
            }
            (Kind::Other, "arrow_function" | "anonymous_function", _) => {
                self.out.lambdas.insert((n.start, n.end));
                E::Lambda(self.function(n, Role::Lambda))
            }
            (Kind::List, "block", _) => E::Do(Box::new(self.stmt(n))),
            (_, _, []) => E::Value,
            _ => E::All(self.args(n)),
        };
        Expr {
            start: n.start,
            end: n.end,
            kind,
        }
    }
}
