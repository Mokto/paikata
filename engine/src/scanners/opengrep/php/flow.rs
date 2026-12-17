use super::{
    Access, Argument, ArrayElement, Call, Check, Construct, Expr, ForeachTarget, HasSpan, HashMap,
    HashSet, INPUT, Instant, Node, REDIRECT, RULES, SQL, TAINT, UnaryPrefixOperator, Variable,
};
use Taint::{Clean, Possible, Tainted};
use mago_syntax::cst::{
    ClassLikeMemberSelector, FunctionLikeParameterList, Hint, IfBody, Statement,
};

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
enum Taint {
    #[default]
    Clean,
    Possible,
    Tainted,
}

impl Taint {
    fn uncertain(self) -> Self {
        self.min(Possible)
    }
}

#[derive(Default)]
struct Scope<'a> {
    id: usize,
    name: &'a str,
    known: HashSet<&'a str>,
    external: HashSet<&'a str>,
    assigned: HashSet<&'a str>,
    guarded: bool,
    conditional: usize,
}

#[derive(Default)]
struct Flow<'a> {
    vars: HashSet<(usize, &'a str)>,
    fields: HashSet<&'a str>,
    inputs: HashMap<&'a str, Vec<Taint>>,
    outputs: HashMap<&'a str, Taint>,
    callbacks: HashSet<usize>,
    values: HashMap<*const Expr<'a>, Taint>,
    hits: Vec<(&'a Expr<'a>, u16)>,
    nodes: usize,
    changed: bool,
    unresolved: bool,
}

// A potential path can become a definite match in a later pass. Only publish
// after convergence, and defer the entire file if any sink is still uncertain.
pub(super) fn resolve<'a>(c: &mut Check<'a>, root: Node<'a, 'a>) -> bool {
    if c.ambiguous || c.classes.len() > 1 {
        return false;
    }
    let mut flow = Flow::default();
    for _ in 0..10 {
        flow.changed = false;
        flow.unresolved = false;
        flow.hits.clear();
        if flow.visit(c, root, &mut Scope::default()).is_none() {
            return false;
        }
        if !flow.changed {
            if flow.unresolved {
                return false;
            }
            c.findings.retain(|m| !RULES[2..10].contains(&m.rule));
            for (e, kind) in flow.hits {
                c.emit(e.span(), RULES[2 + kind.trailing_zeros() as usize]);
            }
            return true;
        }
    }
    false
}

fn terminates(statement: &Statement<'_>) -> bool {
    match statement {
        Statement::Return(_) | Statement::Break(_) | Statement::Continue(_) => true,
        Statement::Expression(e) => matches!(
            e.expression,
            Expr::Throw(_) | Expr::Construct(Construct::Exit(_) | Construct::Die(_))
        ),
        _ => false,
    }
}

fn variable_condition(e: &Expr<'_>) -> bool {
    match e.unparenthesized() {
        Expr::Call(_) | Expr::Access(_) => true,
        Expr::Binary(b) => {
            b.operator.is_instanceof() || variable_condition(b.lhs) || variable_condition(b.rhs)
        }
        Expr::UnaryPrefix(u) => variable_condition(u.operand),
        Expr::Assignment(a) => variable_condition(a.rhs),
        _ => false,
    }
}

impl<'a> Flow<'a> {
    fn value(&self, e: &Expr<'a>) -> Taint {
        self.values
            .get(&std::ptr::from_ref(e))
            .copied()
            .unwrap_or_default()
    }

    fn assign(
        &mut self,
        c: &Check<'a>,
        scope: &mut Scope<'a>,
        lhs: &Expr<'a>,
        v: Taint,
    ) -> Option<()> {
        let lhs = lhs.unparenthesized();
        match lhs {
            Expr::ArrayAccess(a) => self.assign(c, scope, a.array, v.uncertain())?,
            Expr::ArrayAppend(a) => self.assign(c, scope, a.array, v.uncertain())?,
            Expr::Variable(Variable::Direct(_)) => {
                let name = c.text(lhs);
                scope.assigned.insert(name);
                if v != Clean {
                    self.changed |= self.vars.insert((scope.id, name));
                }
                if v == Tainted && (scope.conditional == 0 || scope.known.contains(name)) {
                    scope.known.insert(name);
                } else {
                    scope.known.remove(name);
                }
            }
            Expr::Access(Access::Property(p))
                if matches!(p.property, ClassLikeMemberSelector::Identifier(_)) =>
            {
                if v != Clean {
                    if !matches!(p.object, Expr::Variable(Variable::Direct(_))) {
                        return None;
                    }
                    if c.text(p.object) != "$this" {
                        self.changed |= self.vars.insert((scope.id, c.text(p.object)));
                    }
                    self.changed |= self.fields.insert(c.text(&p.property));
                }
            }
            Expr::Access(Access::StaticProperty(p))
                if matches!(p.property, Variable::Direct(_)) =>
            {
                if v != Clean {
                    self.changed |= self
                        .fields
                        .insert(c.text(&p.property).trim_start_matches('$'));
                }
            }
            Expr::Array(a) => {
                for item in a.elements.iter() {
                    let ArrayElement::Value(el) = item else {
                        return None;
                    };
                    self.assign(c, scope, el.value, v.uncertain())?;
                }
            }
            _ => return None,
        }
        Some(())
    }

    fn arguments(
        &mut self,
        name: &'a str,
        args: &[Argument<'a>],
        source: bool,
        exact: bool,
    ) -> Option<()> {
        if args.len() > 64 {
            return None;
        }
        let input = self.inputs.entry(name).or_default();
        input.resize(input.len().max(args.len()), Clean);
        for (arg, slot) in args.iter().zip(input) {
            if !arg.is_positional() || arg.is_unpacked() {
                return None;
            }
            let mut v = self
                .values
                .get(&std::ptr::from_ref(arg.value()))
                .copied()
                .unwrap_or_default();
            if source {
                v = v.max(Possible)
            }
            if !exact {
                v = v.uncertain()
            }
            if v > *slot {
                *slot = v;
                self.changed = true;
            }
        }
        Some(())
    }

    fn parameters(
        &mut self,
        c: &Check<'a>,
        scope: &mut Scope<'a>,
        params: &FunctionLikeParameterList<'a>,
    ) -> Option<()> {
        let input = self
            .inputs
            .get(scope.name)
            .map(Vec::as_slice)
            .unwrap_or_default();
        for (i, p) in params.parameters.iter().enumerate() {
            if p.is_reference() && scope.name != "*" {
                return None;
            }
            let name = c.text(&p.variable);
            if let Some(Hint::Identifier(h)) = &p.hint
                && !c
                    .classes
                    .contains(&c.text(h).rsplit('\\').next()?.to_ascii_lowercase())
            {
                scope.external.insert(name);
            }
            let v = if scope.name == "*" && self.callbacks.contains(&scope.id) {
                Possible
            } else if p.is_variadic() {
                input
                    .iter()
                    .skip(i)
                    .max()
                    .copied()
                    .unwrap_or_default()
                    .uncertain()
            } else {
                input.get(i).copied().unwrap_or_default()
            };
            if v != Clean {
                self.changed |= self.vars.insert((scope.id, name));
                if v == Tainted {
                    scope.known.insert(name);
                }
                if p.is_promoted_property() {
                    self.changed |= self.fields.insert(name.trim_start_matches('$'));
                }
            }
        }
        Some(())
    }

    fn call(
        &mut self,
        c: &Check<'a>,
        scope: &mut Scope<'a>,
        call: &Call<'a>,
        source: bool,
        mut t: Taint,
    ) -> Option<Taint> {
        let (raw, obj) = match call {
            Call::Function(f) => (c.text(f.function), ""),
            Call::Method(f) => (c.text(&f.method), c.text(f.object)),
            Call::NullSafeMethod(f) => (c.text(&f.method), c.text(f.object)),
            Call::StaticMethod(f) => (c.text(&f.method), c.text(f.class)),
        };
        let name = raw.trim_start_matches('\\').to_ascii_lowercase();
        let args = call.get_argument_list().arguments.as_slice();
        let dynamic = name.contains(['$', '{']);
        if let Call::Function(f) = call {
            if !matches!(
                f.function,
                Expr::Identifier(_) | Expr::ConstantAccess(_) | Expr::Variable(Variable::Direct(_))
            ) {
                t = Possible;
            }
        } else if dynamic {
            t = Possible;
        }
        if matches!(name.as_str(), "in_array" | "array_key_exists") {
            scope.guarded = true;
        }
        let declared = c.declared.get(&name);
        if t != Clean
            && (declared.is_some()
                || dynamic
                || args
                    .iter()
                    .any(|a| matches!(a.value(), Expr::Closure(_) | Expr::ArrowFunction(_))))
        {
            self.changed |= self.callbacks.insert(scope.id);
        }
        if dynamic && self.outputs.contains_key("*") {
            t = Possible;
        }
        if let Some(&callee) = declared
            && (!scope.external.contains(obj) || scope.assigned.contains(obj))
        {
            let exact = raw == callee
                && matches!(call,Call::Method(f) if obj=="$this" || f.object.is_call());
            self.arguments(
                callee,
                args,
                source,
                exact && scope.name != "*" && !scope.guarded,
            )?;
            let returned = self.outputs.get(callee).copied().unwrap_or_default();
            t = t.uncertain().max(if exact {
                returned
            } else {
                returned.uncertain()
            });
        }
        if matches!(
            name.as_str(),
            "intval"
                | "quote"
                | "real_escape_string"
                | "pg_escape_literal"
                | "pg_escape_string"
                | "mysqli_real_escape_string"
        ) {
            t = t.uncertain();
        }
        Some(t)
    }

    fn expression(
        &mut self,
        c: &Check<'a>,
        scope: &mut Scope<'a>,
        e: &'a Expr<'a>,
        mut t: Taint,
    ) -> Option<Taint> {
        let flags = c.flags(e);
        let source = flags & INPUT != 0;
        match e {
            Expr::Variable(Variable::Direct(_)) => {
                let name = c.text(e);
                if scope.known.contains(name) {
                    t = Tainted;
                } else if self.vars.contains(&(scope.id, name)) {
                    t = t.max(Possible);
                }
            }
            Expr::Variable(_) => return None,
            Expr::Access(access) => {
                let field = match access {
                    Access::Property(p)
                        if matches!(p.property, ClassLikeMemberSelector::Identifier(_)) =>
                    {
                        Some(c.text(&p.property))
                    }
                    Access::NullSafeProperty(p)
                        if matches!(p.property, ClassLikeMemberSelector::Identifier(_)) =>
                    {
                        Some(c.text(&p.property))
                    }
                    Access::StaticProperty(p) if matches!(p.property, Variable::Direct(_)) => {
                        Some(c.text(&p.property).trim_start_matches('$'))
                    }
                    Access::ClassConstant(_) => Some(""),
                    _ => None,
                };
                if field.is_none_or(|name| self.fields.contains(name)) {
                    t = t.max(Possible);
                }
            }
            Expr::Conditional(b) if matches!(b.condition, Expr::Access(_) | Expr::Call(_)) => {
                t = t
                    .uncertain()
                    .max(self.value(b.then.unwrap_or(b.condition)))
                    .max(self.value(b.r#else));
            }
            Expr::Assignment(a) => {
                t = if a.operator.is_assign() {
                    self.value(a.rhs)
                } else {
                    t.uncertain()
                };
                self.assign(c, scope, a.lhs, t)?;
            }
            Expr::UnaryPrefix(u) if matches!(u.operator, UnaryPrefixOperator::Reference(_)) => {
                return None;
            }
            Expr::Call(call) => t = self.call(c, scope, call, source, t)?,
            Expr::Instantiation(n) => {
                if t != Clean
                    && let Some(&ctor) = c.declared.get("__construct")
                    && let Some(args) = &n.argument_list
                    && (!matches!(n.class, Expr::Identifier(_))
                        || c.classes
                            .contains(&c.text(n.class).rsplit('\\').next()?.to_ascii_lowercase()))
                {
                    self.arguments(ctor, args.arguments.as_slice(), false, false)?;
                }
            }
            _ => t = t.uncertain(),
        }
        if source {
            t = if flags & TAINT == TAINT {
                Tainted
            } else {
                Possible
            };
        }
        let key = std::ptr::from_ref(e);
        self.values.insert(key, t);
        if let Some(&kind) = c.sinks.get(&key)
            && t != Clean
        {
            if t == Tainted
                && matches!(kind, SQL | REDIRECT)
                && !scope.guarded
                && matches!(
                    e,
                    Expr::Variable(Variable::Direct(_)) | Expr::Call(Call::Method(_))
                )
            {
                self.hits.push((e, kind));
            } else {
                self.unresolved = true;
            }
        }
        Some(t)
    }

    fn visit(&mut self, c: &Check<'a>, node: Node<'a, 'a>, scope: &mut Scope<'a>) -> Option<Taint> {
        self.nodes += 1;
        if self.nodes > 300_000 || self.nodes.is_multiple_of(512) && Instant::now() >= c.deadline {
            return None;
        }
        let name = match node {
            Node::Function(f) => Some(c.text(&f.name)),
            Node::Method(f) => Some(c.text(&f.name)),
            Node::ArrowFunction(_) | Node::Closure(_) => Some("*"),
            _ => None,
        };
        let mut local;
        let scope = if let Some(name) = name {
            local = Scope {
                name,
                id: if name == "*" {
                    scope.id
                } else {
                    node.span().to_range_usize().start + 1
                },
                ..Scope::default()
            };
            &mut local
        } else {
            scope
        };
        match node {
            Node::Block(b) if b.statements.as_slice().iter().rev().skip(1).any(terminates) => {
                return None;
            }
            Node::Program(p) if p.statements.as_slice().iter().rev().skip(1).any(terminates) => {
                return None;
            }
            Node::Global(_) | Node::Goto(_) => return None,
            Node::StaticItem(item) => {
                let name = c.text(item.variable());
                scope.known.remove(name);
                scope.assigned.insert(name);
                self.changed |= self.vars.insert((scope.id, name));
            }
            Node::If(i) if !variable_condition(i.condition) => scope.guarded = true,
            Node::While(w) if !variable_condition(w.condition) => scope.guarded = true,
            Node::IssetConstruct(_) => scope.guarded = true,
            _ => {}
        }
        let conditional = matches!(
            node,
            Node::If(_)
                | Node::Conditional(_)
                | Node::While(_)
                | Node::DoWhile(_)
                | Node::Switch(_)
                | Node::Try(_)
                | Node::For(_)
                | Node::Foreach(_)
                | Node::Match(_)
        );
        scope.conditional += conditional as usize;
        let mut result = Some(Clean);
        node.visit_children(|child| {
            if let Some(v) = result {
                result = self.visit(c, child, scope).map(|t| t.max(v));
            }
        });
        scope.conditional -= conditional as usize;
        let t = result?;
        match node {
            Node::If(i) if matches!(&i.body,IfBody::Statement(body) if body.else_clause.is_some()) => {
                scope.guarded = true
            }
            Node::Function(_) | Node::Method(_) => return Some(Clean),
            Node::ArrowFunction(_) | Node::Closure(_) => {
                if t != Clean && self.outputs.insert("*", Possible).is_none() {
                    self.changed = true;
                }
                return Some(Clean);
            }
            Node::FunctionLikeParameterList(p) => self.parameters(c, scope, p)?,
            Node::Return(_) if t != Clean && scope.name != "*" => {
                let v = self.outputs.entry(scope.name).or_default();
                let returned = if scope.guarded { t.uncertain() } else { t };
                if returned > *v {
                    *v = returned;
                    self.changed = true;
                }
            }
            Node::Foreach(f) => match &f.target {
                ForeachTarget::Value(v) => self.assign(c, scope, v.value, t.uncertain())?,
                ForeachTarget::KeyValue(v) => {
                    self.assign(c, scope, v.key, t.uncertain())?;
                    self.assign(c, scope, v.value, t.uncertain())?;
                }
            },
            Node::Expression(e) => return self.expression(c, scope, e, t),
            _ => {}
        }
        Some(t)
    }
}
