use super::super::matcher::{Kind, Language, Node};
use super::super::program::{Case, Class, E, Expr, Function, Loop, Program, Role, S};
use std::collections::HashMap;

fn inline(n: &Node) -> bool {
    match (n.kind, &*n.text, &n.kids[..]) {
        (Kind::Str, name, _) => name.starts_with('@'),
        (Kind::Other, "rb.symbol", _) => true,
        (Kind::Other, "rb.dot", [obj, method]) => {
            !method.text.starts_with(char::is_alphanumeric) && inline(obj)
        }
        (Kind::Other, "rb.interp" | "rb.with" | "rb.assign" | "rb.lambda", _) => false,
        (_, _, kids) => kids.iter().all(inline),
    }
}

// A bare eval is an expression in the reference control flow. At an implicit
// return it needs an instruction of its own or a preceding assignment.
fn implicit_return(root: &Node, body: &mut [S]) {
    fn assigned(n: &Node) -> bool {
        match (&*n.text, &n.kids[..]) {
            ("rb.assign", [left, right]) => {
                left.text != "rb.dot"
                    && (left.text.starts_with('@')
                        || !matches!(&*right.text, "rb.paren" | "rb.try" | "block"))
            }
            ("rb.paren", [value]) => assigned(value),
            ("block", stmts) => stmts.last().is_none_or(assigned),
            ("if_rb" | "if_unless", [_, yes, no]) => assigned(yes) || assigned(no),
            ("if_rb" | "if_unless" | "rb.loop" | "rb.update" | "rb.multi", _) => true,
            ("rb.call", [f, ..]) => {
                matches!(&*f.text, "eval" | "require" | "require_relative" | "load")
                    || matches!(&f.kids[..],[_,method] if method.text=="[]=")
            }
            _ => false,
        }
    }
    fn tail(n: &Node) -> bool {
        let value = match (&*n.text, &n.kids[..]) {
            ("rb.rescue_modifier", [value, _]) | ("rb.assign", [_, value]) => value,
            _ => n,
        };
        value.text == "rb.call"
            && matches!(&value.kids[..], [f,args] if f.kind==Kind::Str && f.text=="eval" && inline(args))
    }
    if root.text != "block" || root.kids.len() != body.len() || !root.kids.last().is_some_and(tail)
    {
        return;
    }
    let Some(at) = root.kids.iter().rposition(|n| !tail(n)).map(|i| i + 1) else {
        return;
    };
    let Some(i) = root.kids[..at].iter().rposition(|n| {
        if let ("rb.update", [left, right]) = (&*n.text, &n.kids[..]) {
            left.text.starts_with('@') || !inline(right)
        } else {
            true
        }
    }) else {
        return;
    };
    let prev = &root.kids[i];
    if let S::If(_, _, yes, no) = &mut body[i]
        && let [_, a, rest @ ..] = &prev.kids[..]
        && matches!(&*prev.text, "if_rb" | "if_unless")
    {
        let (yes, no) = if prev.text == "if_rb" {
            (yes, no)
        } else {
            (no, yes)
        };
        if !assigned(a) {
            yes.push(S::Return(None))
        }
        if rest.first().is_some_and(|b| !assigned(b)) {
            no.push(S::Return(None))
        }
        return;
    }
    if assigned(prev) {
        return;
    }
    // A value used by an assignment or rescue still reached the former
    // provider unless an intervening statement forced external analysis.
    if body.len() == at + 1
        && root.kids[at].text != "rb.call"
        && !root.kids[..at].iter().any(|n| {
            matches!(n.kind, Kind::Str | Kind::Name(_))
                || matches!(
                    &*n.text,
                    "rb.call" | "rb.dot" | "rb.with" | "if_rb" | "if_unless"
                )
                || n.text == "rb.assign"
                    && n.kids.last().is_some_and(
                        |rhs| matches!(&rhs.kids[..],[k] if matches!(k.kind,Kind::Name(_))),
                    )
        })
    {
        return;
    }
    for stmt in &mut body[at..] {
        let S::Expr(expr) = stmt else { continue };
        let call = match &mut expr.kind {
            E::Assign(_, value) => &mut value.kind,
            E::All(parts) if parts.first().is_some_and(|p| matches!(p.kind, E::All(_))) => {
                &mut parts[0].kind
            }
            kind => kind,
        };
        if let E::All(parts) = call
            && let [_, args] = &mut parts[..]
            && let E::All(args) = &mut args.kind
            && let Some(arg) = args.first_mut()
        {
            let kind = std::mem::replace(&mut arg.kind, E::Value);
            arg.kind = E::Lost(vec![Expr {
                start: 0,
                end: 0,
                kind,
            }]);
        }
    }
}

pub(super) fn build(root: &Node) -> Program {
    let mut b = Build {
        vars: HashMap::new(),
        scope: "",
        out: Program::new(Language::Ruby),
    };
    b.out.classes.push(Class::default());
    b.function(root);
    b.out
}

struct Build<'a> {
    vars: HashMap<(bool, &'a str), usize>,
    out: Program,
    scope: &'a str,
}

impl<'a> Build<'a> {
    fn function(&mut self, root: &'a Node) {
        let mut body = self.statements(root);
        if self.scope == "rb.def" {
            implicit_return(root, &mut body)
        }
        self.out.functions.push(Function {
            class: 0,
            role: Role::Method,
            params: vec![],
            names: vec![],
            body: Some(body),
            value: false,
            own: Default::default(),
            alone: false,
            returns: false,
        });
    }

    fn statements(&mut self, n: &'a Node) -> Vec<S> {
        if n.kind == Kind::List && n.text == "block" {
            n.kids.iter().map(|k| self.statement(k)).collect()
        } else {
            vec![self.statement(n)]
        }
    }

    fn block(&mut self, body: &'a Node) -> Vec<S> {
        let scope = self.scope;
        if scope == "rb.module" {
            self.scope = "rb.block"
        }
        let statements = self.statements(body);
        self.scope = scope;
        statements
    }

    fn statement(&mut self, n: &'a Node) -> S {
        if n.kind == Kind::Other {
            match (&*n.text, &n.kids[..]) {
                ("if_rb" | "if_unless", [cond, yes, rest @ ..]) => {
                    let test = self.expr(cond);
                    let mut yes = self.statements(yes);
                    let mut no = rest.first().map_or_else(Vec::new, |k| self.statements(k));
                    if n.text == "if_unless" {
                        std::mem::swap(&mut yes, &mut no);
                    }
                    let always = match cond.kind {
                        Kind::Bool(v) => Some(v),
                        Kind::Null => Some(false),
                        _ => None,
                    };
                    return S::If(test, always, yes, no);
                }
                ("rb.case", [first, ..]) => {
                    let subject = first.text != "rb.when";
                    let on = subject.then(|| Box::new(S::Expr(self.expr(first))));
                    let mut default = false;
                    let mut cases = Vec::new();
                    for c in &n.kids[usize::from(subject)..] {
                        let (tests, body) = if c.text == "rb.when" && !c.kids.is_empty() {
                            let (body, tests) = c.kids.split_last().unwrap();
                            (
                                tests.iter().map(|n| self.expr(n)).collect(),
                                self.statements(body),
                            )
                        } else {
                            default = true;
                            (vec![], self.statements(c))
                        };
                        cases.push(Case {
                            tests,
                            always: None,
                            body,
                        });
                    }
                    return S::Switch {
                        on,
                        cases,
                        falls: false,
                        default,
                    };
                }
                ("rb.try", [body, clauses @ .., other, last]) => {
                    let catches = clauses
                        .iter()
                        .map(|k| {
                            (
                                None,
                                k.kids.iter().flat_map(|k| self.statements(k)).collect(),
                            )
                        })
                        .collect();
                    return S::Try {
                        with: vec![],
                        body: self.statements(body),
                        other: self.statements(other),
                        catches,
                        last: Some(self.statements(last)),
                    };
                }
                ("rb.with", [call, block]) if block.kids.len() == 2 => {
                    return S::If(self.expr(call), None, self.block(&block.kids[1]), vec![]);
                }
                ("rb.loop", [test, body]) => {
                    return S::Loop(Loop {
                        start: vec![],
                        test: Some(self.expr(test)),
                        always: None,
                        step: vec![],
                        body: self.statements(body),
                        first: false,
                    });
                }
                ("rb.call", [f, args]) if f.kind == Kind::Str => {
                    if matches!(&*f.text, "raise" | "fail") {
                        return S::Throw(self.expr(n));
                    }
                    if let Some(arg) = args.kids.first() {
                        let import = matches!(&*f.text, "require" | "require_relative")
                            || f.text == "load" && matches!(arg.kind, Kind::Str | Kind::Name(_));
                        if (self.scope == "rb.def" && import)
                            || (matches!(self.scope, "rb.module" | "rb.block") && f.text == "eval")
                            || (self.scope == "rb.class"
                                && f.text == "eval"
                                && matches!(arg.kind, Kind::Name(_)))
                        {
                            self.out.ruby_standalone.insert((arg.start, arg.end));
                        }
                    }
                }
                ("rb.return", _) => return S::Return(n.kids.first().map(|k| self.expr(k))),
                ("rb.break", _) => return S::Break(None),
                ("rb.next", _) => return S::Continue(None),
                _ => {}
            }
        }
        S::Expr(self.expr(n))
    }

    fn variable(&mut self, name: &'a str, instance: bool) -> E {
        let next = self.vars.len();
        E::Var(*self.vars.entry((instance, name)).or_insert(next))
    }

    fn expr(&mut self, n: &'a Node) -> Expr {
        let all = |b: &mut Self| n.kids.iter().map(|k| b.expr(k)).collect();
        let kind = match (n.kind, &*n.text, &n.kids[..]) {
            (Kind::Str | Kind::Name(_), name, _) => self.variable(
                name.strip_prefix('@').unwrap_or(name),
                n.kind == Kind::Str || name.starts_with('@'),
            ),
            (Kind::Lit, _, _) => E::Text((&*n.text).into()),
            (Kind::Other, "rb.symbol", _) => E::Value,
            (Kind::Value, _, [_, expr]) => return self.expr(expr),
            (Kind::Other, "rb.multi", [targets @ .., rhs]) => {
                let left = Expr {
                    start: n.start,
                    end: rhs.start,
                    kind: E::Tuple(targets.iter().map(|t| self.expr(t)).collect()),
                };
                E::Assign(Box::new(left), Box::new(self.expr(rhs)))
            }
            (Kind::Other, "rb.paren", [expr]) => E::Paren(Box::new(self.expr(expr))),
            (Kind::Other, "rb.def" | "rb.class" | "rb.module", [.., body]) => {
                let scope = std::mem::replace(&mut self.scope, &n.text);
                self.function(body);
                self.scope = scope;
                E::Value
            }
            (Kind::Other, "rb.lambda", [.., body])
                if matches!(self.scope, "rb.class" | "rb.lambda") =>
            {
                let scope = std::mem::replace(&mut self.scope, "rb.def");
                self.function(body);
                self.scope = scope;
                E::Value
            }
            (Kind::Other, "rb.splat", [arg]) if arg.text == "rb.with" => {
                self.out.lambdas.insert((n.start, n.end));
                E::All(all(self))
            }
            (Kind::Other, "rb.with", [call, block]) if block.kids.len() == 2 => {
                self.out.lambdas.insert((n.start, n.end));
                let body = self.expr(&block.kids[1]);
                let branch = Expr {
                    start: block.start,
                    end: block.end,
                    kind: E::Lost(vec![body]),
                };
                E::All(vec![self.expr(call), branch])
            }
            (Kind::Other, "rb.case", [_, ..]) | (Kind::Other, "rb.try", [_, _, _, ..]) => {
                E::Do(Box::new(self.statement(n)))
            }
            (Kind::Other, "rb.update", [lhs, rhs]) => {
                E::Update(Box::new(self.expr(lhs)), Box::new(self.expr(rhs)))
            }
            (Kind::Other, "rb.call", [name, args])
                if name.text == "rb.dot"
                    && name.kids.len() == 2
                    && name.kids[1].text == "[]="
                    && (name.kids[0].kind != Kind::Str || name.kids[0].text.starts_with('@'))
                    && args.kids.len() == 2 =>
            {
                let key = &args.kids[0];
                let obj = &name.kids[0];
                let mut target = self.expr(obj);
                if obj.text.starts_with('@') {
                    target = Expr {
                        start: 0,
                        end: 0,
                        kind: E::Field(Box::new(target), "\0elements".into()),
                    };
                }
                let lhs = Expr {
                    start: n.start,
                    end: key.end,
                    kind: E::Index(Box::new(target), Box::new(self.expr(key))),
                };
                E::Assign(Box::new(lhs), Box::new(self.expr(&args.kids[1])))
            }
            (Kind::Other, "rb.assign", [lhs, _]) if lhs.text == "rb.dot" => E::All(all(self)),
            (Kind::Other, "rb.assign", [_, rhs])
                if self.scope == "rb.module" && rhs.text == "rb.lambda" =>
            {
                let scope = std::mem::replace(&mut self.scope, "rb.lambda");
                let value = self.expr(rhs);
                self.scope = scope;
                return value;
            }
            (Kind::Other, "rb.assign", [lhs, rhs]) => {
                if self.scope == "rb.block" {
                    E::Lost(all(self))
                } else {
                    E::Assign(Box::new(self.expr(lhs)), Box::new(self.expr(rhs)))
                }
            }
            (Kind::Other, "rb.call", [f, args]) if f.kind == Kind::Str => {
                let callee = Expr {
                    start: f.start,
                    end: f.end,
                    kind: self.variable(&f.text, false),
                };
                E::All(vec![callee, self.expr(args)])
            }
            (Kind::Other, "rb.dot", [obj, _])
                if obj.text.starts_with('@') || matches!(obj.kind, Kind::Name(_)) =>
            {
                E::All(vec![self.expr(obj)])
            }
            (Kind::Other, "rb.dot", [obj, name]) => {
                E::Field(Box::new(self.expr(obj)), (&*name.text).into())
            }
            (Kind::Other, "rb.call", [name, args])
                if name.text == "rb.dot"
                    && name.kids.len() == 2
                    && name.kids[1].text == "[]"
                    && args.kids.len() == 1 =>
            {
                let obj = &name.kids[0];
                if obj.kind == Kind::Str && !obj.text.starts_with('@') {
                    E::All(vec![self.expr(name), self.expr(&args.kids[0])])
                } else {
                    E::All(vec![self.expr(obj), self.expr(&args.kids[0])])
                }
            }
            (Kind::Other, "if_rb" | "if_unless", [cond, yes, rest @ ..]) => E::Either(
                Box::new(self.expr(cond)),
                std::iter::once(yes)
                    .chain(rest)
                    .map(|k| self.expr(k))
                    .collect(),
            ),
            (Kind::List, "block", _) => E::Do(Box::new(S::Block(self.statements(n)))),
            (Kind::List, "rb.array", _) => E::Tuple(all(self)),
            (_, _, []) => E::Value,
            _ => E::All(all(self)),
        };
        Expr {
            start: n.start,
            end: n.end,
            kind,
        }
    }
}
