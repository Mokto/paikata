//! Runs parsed templates with the Go, Sprig and Helm functions that charts use most.
use super::{
    Run, Stop,
    parse::{self, Expr, Node, Pipe, Templates},
    value::{self, Generated, V, map, text},
};
use base64::Engine as _;
use sha2::Digest;
use std::{collections::BTreeMap, rc::Rc};

/// The version Helm 4.3.2 assumes in Trivy 0.77.0, from its Kubernetes client.
pub(super) const KUBE_VERSION: &str = "v1.37.0";
const API_VERSIONS: &str = "\
    v1 admissionregistration.k8s.io/v1 admissionregistration.k8s.io/v1alpha1 \
    admissionregistration.k8s.io/v1beta1 internal.apiserver.k8s.io/v1alpha1 apps/v1 apps/v1beta1 \
    apps/v1beta2 authentication.k8s.io/v1 authentication.k8s.io/v1alpha1 \
    authentication.k8s.io/v1beta1 authorization.k8s.io/v1 authorization.k8s.io/v1beta1 \
    autoscaling/v1 autoscaling/v2 batch/v1 batch/v1beta1 certificates.k8s.io/v1 \
    certificates.k8s.io/v1beta1 certificates.k8s.io/v1alpha1 coordination.k8s.io/v1alpha2 \
    coordination.k8s.io/v1beta1 coordination.k8s.io/v1 discovery.k8s.io/v1 \
    discovery.k8s.io/v1beta1 events.k8s.io/v1 events.k8s.io/v1beta1 extensions/v1beta1 \
    flowcontrol.apiserver.k8s.io/v1 flowcontrol.apiserver.k8s.io/v1beta1 \
    flowcontrol.apiserver.k8s.io/v1beta2 flowcontrol.apiserver.k8s.io/v1beta3 \
    lifecycle.k8s.io/v1alpha1 networking.k8s.io/v1 networking.k8s.io/v1beta1 node.k8s.io/v1 \
    node.k8s.io/v1alpha1 node.k8s.io/v1beta1 policy/v1 policy/v1beta1 rbac.authorization.k8s.io/v1 \
    rbac.authorization.k8s.io/v1beta1 rbac.authorization.k8s.io/v1alpha1 resource.k8s.io/v1 \
    resource.k8s.io/v1beta2 resource.k8s.io/v1beta1 resource.k8s.io/v1alpha3 \
    scheduling.k8s.io/v1alpha3 scheduling.k8s.io/v1beta1 scheduling.k8s.io/v1 \
    storage.k8s.io/v1beta1 storage.k8s.io/v1 storage.k8s.io/v1alpha1 storagemigration.k8s.io/v1 \
    storagemigration.k8s.io/v1beta1 apiextensions.k8s.io/v1beta1 apiextensions.k8s.io/v1";

enum Flow {
    Next,
    Break,
    Continue,
}

pub(super) struct Machine<'a> {
    pub templates: &'a Templates,
    /// Files `.Files` can read, which are the ones Trivy passes to Helm.
    pub files: &'a [String],
    /// The maps Helm gives its own type: the root and `.Values`.
    pub typed: Vec<value::Map>,
    pub steps: usize,
    pub bytes: usize,
    pub slots: usize,
}

pub(super) const SLOT: &str = "paikataGeneratedValue";

struct Frame {
    vars: Vec<(String, V)>,
    depth: usize,
}

fn fails<T>() -> Run<T> {
    Err(Stop::Fails)
}

fn unsure<T>() -> Run<T> {
    Err(Stop::Unsure)
}

fn string(v: &V) -> Run<&Rc<str>> {
    match v {
        V::Str(s) => Ok(s),
        V::Opaque | V::Files | V::Capabilities | V::KubeVersion | V::ApiVersions => unsure(),
        _ => fails(),
    }
}

fn integer(v: &V) -> Run<i64> {
    match v {
        V::Int(n) => Ok(*n),
        V::Opaque => unsure(),
        _ => fails(),
    }
}

fn table(v: &V) -> Run<&value::Map> {
    match v {
        V::Map(m) => Ok(m),
        // A nil is a valid empty map, except to `set`.
        V::None | V::Null | V::Opaque => unsure(),
        _ => fails(),
    }
}

fn items(v: &V) -> Run<&Rc<Vec<V>>> {
    match v {
        V::List(l) => Ok(l),
        V::Bool(_) | V::Int(_) | V::Int64(_) | V::Float(_) | V::Str(_) | V::Map(_) => fails(),
        _ => unsure(),
    }
}

/// Sprig's `int64`, for values whose conversion is plain.
fn whole(v: &V) -> Run<i64> {
    Ok(match v {
        V::None | V::Null => 0,
        V::Bool(b) => i64::from(*b),
        V::Int(n) | V::Int64(n) => *n,
        V::Float(f) if f.abs() < 1e15 => *f as i64,
        V::Str(s) if s.is_empty() => 0,
        V::Str(s)
            if s.len() <= 15
                && s.bytes().all(|b| b.is_ascii_digit())
                && (&**s == "0" || !s.starts_with('0')) =>
        {
            s.parse().map_err(|_| Stop::Unsure)?
        }
        _ => return unsure(),
    })
}

/// Go's `%q`.
fn quote(s: &str) -> Run<String> {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if c.is_ascii_control() || !c.is_ascii() && !c.is_alphanumeric() => return unsure(),
            c => out.push(c),
        }
    }
    out.push('"');
    Ok(out)
}

fn same(a: &V, b: &V) -> Run<bool> {
    Ok(match (a, b) {
        (V::None | V::Null, V::None | V::Null) => true,
        (V::Bool(a), V::Bool(b)) => a == b,
        (V::Int(a) | V::Int64(a), V::Int(b) | V::Int64(b)) => a == b,
        (V::Float(a), V::Float(b)) => a == b,
        (V::Str(a), V::Str(b)) => a == b,
        (a, b) => {
            a.kind()?;
            b.kind()?;
            if !a.is_nil() && !b.is_nil() {
                return fails();
            }
            false
        }
    })
}

fn less(a: &V, b: &V) -> Run<bool> {
    Ok(match (a, b) {
        (V::Int(a) | V::Int64(a), V::Int(b) | V::Int64(b)) => a < b,
        (V::Float(a), V::Float(b)) => a < b,
        (V::Str(a), V::Str(b)) => a < b,
        (a, b) => {
            a.kind()?;
            b.kind()?;
            return fails();
        }
    })
}

/// Checks a release against a subset of Helm's Masterminds semver constraints.
pub(super) fn compatible(constraint: &str, version: &str) -> Run<bool> {
    static PART: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"^[\s,]*(>=|<=|<|\^)\s*v?(0|[1-9][0-9]{0,5})(?:\.(0|[1-9][0-9]{0,5}))?(?:\.(0|[1-9][0-9]{0,5}))?(?:-([0-9A-Za-z][0-9A-Za-z.]*))?(?:[\s,]+|$)").unwrap()
    });
    if constraint.len() > 512
        || constraint.matches("||").count() >= 32
        || !constraint.is_ascii()
        || constraint.contains('\x0b')
    {
        return unsure();
    }
    let version = semver::Version::parse(version.strip_prefix('v').unwrap_or(version))
        .map_err(|_| Stop::Unsure)?;
    if !version.pre.is_empty() || !version.build.is_empty() {
        return unsure();
    }
    let mut any = false;
    for group in constraint.split("||") {
        if group.split(',').any(|s| s.trim().is_empty()) {
            return unsure();
        }
        let mut rest = group;
        let mut all = true;
        while !rest.trim().is_empty() {
            let part = PART.captures(rest).ok_or(Stop::Unsure)?;
            let number = |i| part.get(i).map_or("0", |m| m.as_str());
            let mut bound = format!("{}.{}.{}", number(2), number(3), number(4));
            if let Some(pre) = part.get(5) {
                bound = format!("{bound}-{}", pre.as_str());
            }
            let bound = semver::Version::parse(&bound).map_err(|_| Stop::Unsure)?;
            all &= match &part[1] {
                ">=" => version >= bound,
                "<" => version < bound,
                "<=" if part.get(3).is_none() => version.major <= bound.major,
                "<=" if part.get(4).is_none() => {
                    (version.major, version.minor) <= (bound.major, bound.minor)
                }
                "<=" => version <= bound,
                "^" if bound.major > 0 => version >= bound && version.major == bound.major,
                _ => return unsure(),
            };
            rest = &rest[part[0].len()..];
        }
        any |= all;
    }
    Ok(any)
}

/// A pattern Go's and Rust's engines read the same way.
pub(super) fn pattern(source: &str) -> Run<regex::Regex> {
    if !source.is_ascii()
        || source.contains("(?")
        || source.contains("&&")
        || source.contains("--")
        || source.contains("~~")
        || source.contains("[[")
        || source.split('\\').skip(1).any(|s| {
            !s.starts_with([
                '.', '-', '/', '+', '*', '?', '(', ')', '[', ']', '$', '^', '|',
            ])
        })
    {
        return unsure();
    }
    regex::Regex::new(source).map_err(|_| Stop::Unsure)
}

impl Machine<'_> {
    fn spend(&mut self, bytes: usize) -> Run<()> {
        self.steps = self.steps.checked_sub(1).ok_or(Stop::Unsure)?;
        self.bytes = self.bytes.checked_sub(bytes).ok_or(Stop::Unsure)?;
        Ok(())
    }

    /// Runs a template with `dot` as its data.
    pub(super) fn run(&mut self, nodes: &[Node], dot: &V, depth: usize) -> Run<String> {
        let mut out = String::new();
        self.enter(nodes, dot, depth, &mut out)?;
        Ok(out)
    }

    fn enter(&mut self, nodes: &[Node], dot: &V, depth: usize, out: &mut String) -> Run<()> {
        if depth > 40 {
            return unsure();
        }
        let mut frame = Frame {
            vars: vec![("$".into(), dot.clone())],
            depth,
        };
        self.walk(nodes, dot, &mut frame, out)?;
        Ok(())
    }

    fn walk(&mut self, nodes: &[Node], dot: &V, frame: &mut Frame, out: &mut String) -> Run<Flow> {
        for node in nodes {
            match node {
                Node::Text(s) => {
                    self.spend(s.len())?;
                    out.push_str(s);
                }
                Node::Action(pipe) => {
                    let value = self.pipe(pipe, dot, frame)?;
                    if pipe.names.is_empty() {
                        let s = if let V::Generated(g) = value {
                            // Nested output could be fed back into a template or a predicate.
                            if frame.depth != 0 {
                                return unsure();
                            }
                            self.slots += 1;
                            match g {
                                Generated::Quoted => format!("\"{SLOT}\""),
                                Generated::Encoded => SLOT.to_owned(),
                                _ => return unsure(),
                            }
                        } else if value.is_nil() {
                            "<no value>".to_owned()
                        } else {
                            value.show()?
                        };
                        self.spend(s.len())?;
                        out.push_str(&s);
                    }
                }
                Node::If(pipe, body, other) | Node::With(pipe, body, other) => {
                    let mark = frame.vars.len();
                    let value = self.pipe(pipe, dot, frame)?;
                    let flow = if !value.truth()? {
                        self.walk(other, dot, frame, out)?
                    } else if matches!(node, Node::With(..)) {
                        self.walk(body, &value, frame, out)?
                    } else {
                        self.walk(body, dot, frame, out)?
                    };
                    frame.vars.truncate(mark);
                    if !matches!(flow, Flow::Next) {
                        return Ok(flow);
                    }
                }
                Node::Range(pipe, body, other) => {
                    let mark = frame.vars.len();
                    let value = self.pipe(pipe, dot, frame)?;
                    let entries: Vec<(V, V)> = match &value {
                        V::None | V::Null => Vec::new(),
                        V::List(l) => l
                            .iter()
                            .enumerate()
                            .map(|(i, v)| (V::Int(i as i64), v.clone()))
                            .collect(),
                        // Go sorts the entries before the first iteration.
                        V::Map(m) => m
                            .borrow()
                            .iter()
                            .map(|(k, v)| (text(k.as_str()), v.clone()))
                            .collect(),
                        V::Bool(_) | V::Str(_) | V::Float(_) => return fails(),
                        _ => return unsure(),
                    };
                    let empty = entries.is_empty();
                    let inner = frame.vars.len();
                    for (key, item) in entries {
                        self.spend(0)?;
                        let names = pipe.names.len();
                        if names > 0 {
                            frame.vars[inner - 1].1 = item.clone();
                        }
                        if names > 1 {
                            frame.vars[inner - 2].1 = key;
                        }
                        let flow = self.walk(body, &item, frame, out)?;
                        frame.vars.truncate(inner);
                        if matches!(flow, Flow::Break) {
                            break;
                        }
                    }
                    if empty {
                        let flow = self.walk(other, dot, frame, out)?;
                        if !matches!(flow, Flow::Next) {
                            return Ok(flow);
                        }
                    }
                    frame.vars.truncate(mark);
                }
                Node::Template(name, pipe) => {
                    let templates = self.templates;
                    let Some(body) = templates.get(name) else {
                        return fails();
                    };
                    let data = match pipe {
                        Some(pipe) => self.pipe(pipe, dot, frame)?,
                        None => V::None,
                    };
                    self.enter(body, &data, frame.depth + 1, out)?;
                }
                Node::Break => return Ok(Flow::Break),
                Node::Continue => return Ok(Flow::Continue),
            }
        }
        Ok(Flow::Next)
    }

    fn pipe(&mut self, pipe: &Pipe, dot: &V, frame: &mut Frame) -> Run<V> {
        let mut last = None;
        for command in &pipe.commands {
            let value = self.command(command, last, dot, frame)?;
            last = Some(if value.is_nil() { V::None } else { value });
        }
        let value = last.ok_or(Stop::Unsure)?;
        for name in &pipe.names {
            if pipe.assign {
                let slot = frame.vars.iter_mut().rev().find(|(n, _)| n == name);
                slot.ok_or(Stop::Unsure)?.1 = value.clone();
            } else {
                frame.vars.push((name.clone(), value.clone()));
            }
        }
        Ok(value)
    }

    fn command(&mut self, command: &[Expr], last: Option<V>, dot: &V, frame: &mut Frame) -> Run<V> {
        self.spend(0)?;
        let (first, args) = command.split_first().ok_or(Stop::Unsure)?;
        match first {
            Expr::Func(name) => self.function(name, args, last, dot, frame),
            Expr::Field(_) | Expr::Var(..) | Expr::Chain(..)
                if !args.is_empty() || last.is_some() =>
            {
                let (receiver, method) = match first {
                    Expr::Field(names) => self.method(dot.clone(), names)?,
                    Expr::Var(name, names) if !names.is_empty() => {
                        self.method(variable(frame, name)?, names)?
                    }
                    Expr::Chain(pipe, names) => {
                        let value = self.pipe(pipe, dot, frame)?;
                        self.method(value, names)?
                    }
                    _ => return fails(),
                };
                let mut values = Vec::new();
                for arg in args {
                    values.push(self.argument(arg, dot, frame)?);
                }
                values.extend(last);
                match (&receiver, method.as_str(), values.as_slice()) {
                    (V::ApiVersions, "Has", [V::Str(s)]) => Ok(V::Bool(
                        API_VERSIONS.split_ascii_whitespace().any(|v| v == &**s),
                    )),
                    (V::Files, "Get", [V::Str(s)]) if !self.files.iter().any(|f| **f == **s) => {
                        Ok(text(""))
                    }
                    (V::Map(_), ..) if !VALUES_METHODS.contains(&method.as_str()) => fails(),
                    _ => unsure(),
                }
            }
            _ if !args.is_empty() || last.is_some() => fails(),
            Expr::Nil => fails(),
            first => self.argument(first, dot, frame),
        }
    }

    fn method(&mut self, receiver: V, names: &[String]) -> Run<(V, String)> {
        let (last, path) = names.split_last().ok_or(Stop::Unsure)?;
        Ok((fields(receiver, path)?, last.clone()))
    }

    fn argument(&mut self, arg: &Expr, dot: &V, frame: &mut Frame) -> Run<V> {
        self.spend(0)?;
        Ok(match arg {
            Expr::Dot => dot.clone(),
            Expr::Nil => V::Null,
            Expr::Bool(b) => V::Bool(*b),
            Expr::Int(n) => V::Int(*n),
            Expr::Float(f) => V::Float(*f),
            Expr::Str(s) => text(s.as_str()),
            Expr::Field(names) => fields(dot.clone(), names)?,
            Expr::Var(name, names) => fields(variable(frame, name)?, names)?,
            Expr::Chain(pipe, names) => {
                let value = self.pipe(pipe, dot, frame)?;
                fields(value, names)?
            }
            Expr::Pipe(pipe) => self.pipe(pipe, dot, frame)?,
            Expr::Func(name) => self.function(name, &[], None, dot, frame)?,
        })
    }

    fn function(
        &mut self,
        name: &str,
        args: &[Expr],
        last: Option<V>,
        dot: &V,
        frame: &mut Frame,
    ) -> Run<V> {
        if name == "and" || name == "or" {
            let mut value = None;
            for arg in args {
                let v = self.argument(arg, dot, frame)?;
                if v.truth()? == (name == "or") {
                    return Ok(v);
                }
                value = Some(v);
            }
            return last.or(value).ok_or(Stop::Unsure);
        }
        let mut values = Vec::with_capacity(args.len() + 1);
        for arg in args {
            values.push(self.argument(arg, dot, frame)?);
        }
        values.extend(last);
        let result = self.call(name, &values, frame.depth)?;
        if let V::Str(s) = &result {
            self.spend(s.len())?;
        }
        Ok(result)
    }

    fn call(&mut self, name: &str, args: &[V], depth: usize) -> Run<V> {
        use Generated::*;
        if args.iter().any(|v| matches!(v, V::Generated(_)))
            || matches!(name, "genCA" | "genSelfSignedCert")
        {
            let host = |name: &V| matches!(name, V::Str(s) if s.len() <= 253 && s.is_ascii());
            let valid = |cn: &V, ips: &V, dns: &V| {
                host(cn)
                    && (ips.is_nil()
                        || matches!(ips, V::List(l) if l.len() <= 64 && l.iter().all(|ip| matches!(ip, V::Str(s) if s.parse::<std::net::IpAddr>().is_ok()))))
                    && (dns.is_nil()
                        || matches!(dns, V::List(l) if l.len() <= 64 && l.iter().all(host)))
            };
            return Ok(match (name, args) {
                ("genCA", [cn, V::Int(1..=36500)]) if host(cn) => V::Generated(Ca),
                ("genSignedCert", [cn, ips, dns, V::Int(1..=36500), V::Generated(Ca)])
                | ("genSelfSignedCert", [cn, ips, dns, V::Int(1..=36500)])
                    if valid(cn, ips, dns) =>
                {
                    V::Generated(Certificate)
                }
                ("lower" | "upper", [V::Generated(Password)]) => V::Generated(Password),
                ("b64enc", [V::Generated(Password | Pem)]) => V::Generated(Encoded),
                ("quote" | "squote", [V::Generated(Password | Encoded)]) => V::Generated(Quoted),
                ("default", [V::Generated(Password), value])
                    if value.is_nil() || matches!(value, V::Str(_)) =>
                {
                    if value.truth()? {
                        value.clone()
                    } else {
                        V::Generated(Password)
                    }
                }
                _ => return unsure(),
            });
        }
        Ok(match (name, args) {
            ("randAlphaNum" | "randAlpha" | "randNumeric", [V::Int(1..=4096)]) => {
                V::Generated(Password)
            }
            ("include", [name, data]) => {
                let templates = self.templates;
                let Some(body) = templates.get(&**string(name)?) else {
                    return fails();
                };
                let data = if data.is_nil() { &V::None } else { data };
                text(self.run(body, data, depth + 1)?)
            }
            ("tpl", [source, data]) => {
                let source = string(source)?;
                let mut defined = Templates::new();
                let nodes = parse::parse(source, &mut defined)?;
                if !defined.is_empty() {
                    return unsure();
                }
                let data = if data.is_nil() { &V::None } else { data };
                let out = self.run(&nodes, data, depth + 1)?;
                text(out.replace("<no value>", ""))
            }
            ("required", [message, value]) => {
                string(message)?;
                if value.is_nil() || matches!(value, V::Str(s) if s.is_empty()) {
                    return fails();
                }
                value.clone()
            }
            ("fail", [message]) => {
                string(message)?;
                return fails();
            }
            ("lookup", [a, b, c, d]) => {
                for arg in [a, b, c, d] {
                    string(arg)?;
                }
                map(BTreeMap::new())
            }

            ("default", [other]) => other.clone(),
            ("default", [other, value, ..]) => if value.truth()? { value } else { other }.clone(),
            ("empty", [value]) => V::Bool(!value.truth()?),
            ("coalesce", values) => {
                for value in values {
                    if value.truth()? {
                        return Ok(value.clone());
                    }
                }
                V::Null
            }
            ("all" | "any", values) => {
                for value in values {
                    if value.truth()? == (name == "any") {
                        return Ok(V::Bool(name == "any"));
                    }
                }
                V::Bool(name == "all")
            }
            ("ternary", [yes, no, V::Bool(b)]) => if *b { yes } else { no }.clone(),
            ("ternary", [_, _, V::Opaque]) => return unsure(),
            ("ternary", [_, _, _]) => return fails(),
            ("not", [value]) => V::Bool(!value.truth()?),
            ("eq", [a, rest @ ..]) if !rest.is_empty() => {
                for b in rest {
                    if same(a, b)? {
                        return Ok(V::Bool(true));
                    }
                }
                V::Bool(false)
            }
            ("ne", [a, b]) => V::Bool(!same(a, b)?),
            ("lt", [a, b]) => V::Bool(less(a, b)?),
            ("le", [a, b]) => V::Bool(less(a, b)? || same(a, b)?),
            ("gt", [a, b]) => V::Bool(!(less(a, b)? || same(a, b)?)),
            ("ge", [a, b]) => V::Bool(!less(a, b)?),
            ("len", [value]) => V::Int(match value {
                V::Str(s) => s.len(),
                V::List(l) | V::Unordered(l) => l.len(),
                V::Map(m) => m.borrow().len(),
                V::Split(m) => m.len(),
                V::None | V::Null | V::Bool(_) | V::Int(_) | V::Int64(_) | V::Float(_) => {
                    return fails();
                }
                _ => return unsure(),
            } as i64),
            ("index", [first, rest @ ..]) => {
                let mut value = first.clone();
                if value.is_nil() {
                    return fails();
                }
                for index in rest {
                    value = match (&value, index) {
                        (V::Map(m), V::Str(k)) => m.borrow().get(&**k).cloned().unwrap_or(V::Null),
                        (V::Split(m), V::Str(k)) => {
                            m.get(&**k).cloned().unwrap_or_else(|| text(""))
                        }
                        (V::List(l), V::Int(i) | V::Int64(i)) => {
                            let i = usize::try_from(*i).map_err(|_| Stop::Fails)?;
                            l.get(i).cloned().ok_or(Stop::Fails)?
                        }
                        (V::None | V::Null, _) => return fails(),
                        _ => return unsure(),
                    };
                }
                value
            }

            ("quote" | "squote", values) => {
                let mut out = Vec::new();
                for value in values.iter().filter(|v| !v.is_nil()) {
                    let s = value.show()?;
                    out.push(if name == "quote" {
                        quote(&s)?
                    } else {
                        format!("'{s}'")
                    });
                }
                text(out.join(" "))
            }
            ("toString", [value]) => text(value.show()?),
            ("print", values) => {
                let mut out = String::new();
                for (i, value) in values.iter().enumerate() {
                    let words = |v: &V| matches!(v, V::Str(_));
                    if i > 0 && !words(value) && !words(&values[i - 1]) {
                        out.push(' ');
                    }
                    out.push_str(&value.show()?);
                }
                text(out)
            }
            ("printf", [format, rest @ ..]) => text(printf(string(format)?, rest)?),
            ("trim", [s]) => text(string(s)?.trim()),
            ("upper", [s]) if string(s)?.is_ascii() => text(string(s)?.to_ascii_uppercase()),
            ("lower", [s]) if string(s)?.is_ascii() => text(string(s)?.to_ascii_lowercase()),
            ("trimAll" | "trimall", [cut, s]) => {
                let cut: Vec<char> = string(cut)?.chars().collect();
                text(string(s)?.trim_matches(cut.as_slice()))
            }
            ("trimSuffix", [end, s]) => {
                let (end, s) = (string(end)?, string(s)?);
                text(s.strip_suffix(&**end).unwrap_or(s))
            }
            ("trimPrefix", [start, s]) => {
                let (start, s) = (string(start)?, string(s)?);
                text(s.strip_prefix(&**start).unwrap_or(s))
            }
            ("contains", [part, s]) => V::Bool(string(s)?.contains(&**string(part)?)),
            ("hasPrefix", [part, s]) => V::Bool(string(s)?.starts_with(&**string(part)?)),
            ("hasSuffix", [part, s]) => V::Bool(string(s)?.ends_with(&**string(part)?)),
            ("replace", [old, new, s]) => {
                let (old, new, s) = (string(old)?, string(new)?, string(s)?);
                let grown = s.len().saturating_mul(new.len().max(1));
                if old.is_empty() || grown > 4 << 20 {
                    return unsure();
                }
                text(s.replace(&**old, new))
            }
            ("trunc", [n, s]) => {
                let (n, s) = (integer(n)?, string(s)?);
                let len = s.len() as i64;
                let range = if n < 0 && len + n > 0 {
                    (len + n) as usize..s.len()
                } else if n >= 0 && len > n {
                    0..n as usize
                } else {
                    0..s.len()
                };
                // Go could cut a character in two.
                text(s.get(range).ok_or(Stop::Unsure)?)
            }
            ("substr", [start, end, s]) => {
                let (start, end, s) = (integer(start)?, integer(end)?, string(s)?);
                let len = s.len() as i64;
                let range = match (start, end) {
                    (..0, end) => 0..end,
                    (start, end) if end < 0 || end > len => start..len,
                    (start, end) => start..end,
                };
                if range.start > range.end || range.start < 0 || range.end > len {
                    return fails();
                }
                // Go could cut a character in two.
                text(
                    s.get(range.start as usize..range.end as usize)
                        .ok_or(Stop::Unsure)?,
                )
            }
            ("base", [path]) => {
                let path = string(path)?;
                let end = path.trim_end_matches('/');
                text(match end.rsplit('/').next().unwrap_or(end) {
                    "" if path.is_empty() => ".",
                    "" => "/",
                    last => last,
                })
            }
            ("indent" | "nindent", [n, s]) => {
                let (n, s) = (integer(n)?, string(s)?);
                if !(0..=256).contains(&n) || s.len() > 1 << 20 {
                    return unsure();
                }
                let pad = " ".repeat(n as usize);
                let grown = s.matches('\n').count() * pad.len();
                self.spend(grown)?;
                let start = if name == "nindent" { "\n" } else { "" };
                text(format!(
                    "{start}{pad}{}",
                    s.replace('\n', &format!("\n{pad}"))
                ))
            }
            ("b64enc", [s]) => {
                text(base64::engine::general_purpose::STANDARD.encode(string(s)?.as_bytes()))
            }
            ("b64dec", [s]) => {
                let data = base64::engine::general_purpose::STANDARD
                    .decode(string(s)?.as_bytes())
                    .map_err(|_| Stop::Unsure)?;
                text(String::from_utf8(data).map_err(|_| Stop::Unsure)?)
            }
            ("sha256sum", [s]) => {
                let hash = sha2::Sha256::digest(string(s)?.as_bytes());
                text(hash.iter().map(|b| format!("{b:02x}")).collect::<String>())
            }
            (
                "regexReplaceAll"
                | "regexReplaceAllLiteral"
                | "mustRegexReplaceAll"
                | "mustRegexReplaceAllLiteral",
                [source, s, new],
            ) => {
                let (regex, s, new) = (pattern(string(source)?)?, string(s)?, string(new)?);
                // The engines could count empty matches differently.
                if new.contains('$')
                    || regex.is_match("")
                    || s.len().saturating_mul(new.len()) > 4 << 20
                {
                    return unsure();
                }
                text(&*regex.replace_all(s, &**new))
            }
            ("regexMatch" | "mustRegexMatch", [source, s]) => {
                V::Bool(pattern(string(source)?)?.is_match(string(s)?))
            }
            ("regexFind" | "mustRegexFind", [source, s]) => {
                let (regex, s) = (pattern(string(source)?)?, string(s)?);
                text(regex.find(s).map_or("", |m| m.as_str()))
            }
            ("semverCompare", [constraint, version]) => {
                V::Bool(compatible(string(constraint)?, string(version)?)?)
            }

            ("int", [value]) => V::Int(whole(value)?),
            ("int64", [value]) => V::Int64(whole(value)?),
            ("add", values) => {
                let mut sum = 0i64;
                for value in values {
                    sum = sum.checked_add(whole(value)?).ok_or(Stop::Unsure)?;
                }
                V::Int64(sum)
            }
            ("add1", [a]) => V::Int64(whole(a)?.checked_add(1).ok_or(Stop::Unsure)?),
            ("sub", [a, b]) => V::Int64(whole(a)?.checked_sub(whole(b)?).ok_or(Stop::Unsure)?),
            ("mul", [first, rest @ ..]) => {
                let mut product = whole(first)?;
                for value in rest {
                    product = product.checked_mul(whole(value)?).ok_or(Stop::Unsure)?;
                }
                V::Int64(product)
            }
            ("div" | "mod", [a, b]) => {
                let (a, b) = (whole(a)?, whole(b)?);
                if b == 0 {
                    return fails();
                }
                let n = if name == "div" {
                    a.checked_div(b)
                } else {
                    a.checked_rem(b)
                };
                V::Int64(n.ok_or(Stop::Unsure)?)
            }
            ("max" | "min", [first, rest @ ..]) => {
                let mut best = whole(first)?;
                for value in rest {
                    let value = whole(value)?;
                    best = if name == "max" {
                        best.max(value)
                    } else {
                        best.min(value)
                    };
                }
                V::Int64(best)
            }
            ("until", [n]) => {
                let n = integer(n)?;
                if !(0..=10_000).contains(&n) {
                    return unsure();
                }
                V::List(Rc::new((0..n).map(V::Int).collect()))
            }

            ("list" | "tuple", values) => V::List(Rc::new(values.iter().map(stored).collect())),
            ("append" | "push", [list, value]) => {
                let mut list = items(list)?.to_vec();
                self.spend(list.len() * 16)?;
                list.push(stored(value));
                V::List(Rc::new(list))
            }
            ("prepend" | "mustPrepend", [list, value]) => {
                let list = items(list)?;
                self.spend(list.len() * 16)?;
                let first = std::iter::once(stored(value));
                V::List(Rc::new(first.chain(list.iter().cloned()).collect()))
            }
            ("rest" | "initial" | "mustRest" | "mustInitial", [list]) => {
                let list = items(list)?;
                self.spend(list.len() * 16)?;
                // Go returns a nil list for an empty one.
                let (_, rest) = list.split_first().ok_or(Stop::Unsure)?;
                V::List(Rc::new(
                    if name.ends_with("est") {
                        rest
                    } else {
                        &list[..rest.len()]
                    }
                    .to_vec(),
                ))
            }
            ("reverse" | "mustReverse", [list]) => {
                let list = items(list)?;
                self.spend(list.len() * 16)?;
                V::List(Rc::new(list.iter().rev().cloned().collect()))
            }
            ("compact" | "mustCompact", [list]) => {
                let list = items(list)?;
                self.spend(list.len() * 16)?;
                let mut out = Vec::new();
                for item in list.iter() {
                    if item.truth()? {
                        out.push(item.clone());
                    }
                }
                V::List(Rc::new(out))
            }
            ("sortAlpha", [V::List(list) | V::Unordered(list)]) => {
                self.spend(list.len() * 16)?;
                let mut out = Vec::new();
                for item in list.iter().filter(|v| !v.is_nil()) {
                    out.push(item.show()?);
                }
                out.sort_unstable();
                V::List(Rc::new(out.into_iter().map(text).collect()))
            }
            ("keys", maps) => {
                let mut out = Vec::new();
                for m in maps {
                    out.extend(table(m)?.borrow().keys().map(|k| text(k.as_str())));
                    self.spend(out.len() * 16)?;
                }
                // Go walks a map in a random order.
                if out.len() > 1 {
                    V::Unordered(Rc::new(out))
                } else {
                    V::List(Rc::new(out))
                }
            }
            ("concat", lists) => {
                let mut out = Vec::new();
                for list in lists {
                    out.extend(items(list)?.iter().cloned());
                    self.spend(out.len() * 16)?;
                }
                V::List(Rc::new(out))
            }
            ("first", [list]) => items(list)?.first().cloned().unwrap_or(V::Null),
            ("last", [list]) => items(list)?.last().cloned().unwrap_or(V::Null),
            ("has", [value, list]) => {
                if list.is_nil() {
                    return Ok(V::Bool(false));
                }
                for item in items(list)?.iter() {
                    if item.same(value, 0)? {
                        return Ok(V::Bool(true));
                    }
                }
                V::Bool(false)
            }
            ("uniq", [list]) => {
                let mut out: Vec<V> = Vec::new();
                for item in items(list)?.iter() {
                    self.spend(out.len())?;
                    let mut seen = false;
                    for v in &out {
                        seen |= v.same(item, 0)?;
                    }
                    if !seen {
                        out.push(item.clone());
                    }
                }
                V::List(Rc::new(out))
            }
            ("without", [list, dropped @ ..]) => {
                let mut out = Vec::new();
                for item in items(list)?.iter() {
                    let mut drop = false;
                    for v in dropped {
                        drop |= v.same(item, 0)?;
                    }
                    if !drop {
                        out.push(item.clone());
                    }
                }
                V::List(Rc::new(out))
            }
            ("join", [sep, list]) => {
                let sep = string(sep)?;
                let list = match list {
                    V::List(l) => l,
                    _ => return unsure(),
                };
                let mut out = Vec::new();
                for item in list.iter().filter(|v| !v.is_nil()) {
                    out.push(item.show()?);
                }
                text(out.join(sep))
            }
            ("split" | "splitList", [sep, s]) => {
                let (sep, s) = (string(sep)?, string(s)?);
                if sep.is_empty() {
                    return unsure();
                }
                self.spend(s.len() * 16)?;
                if name == "split" {
                    self.spend(s.len() * 48)?;
                    V::Split(Rc::new(
                        s.split(&**sep)
                            .enumerate()
                            .map(|(i, part)| (format!("_{i}"), text(part)))
                            .collect(),
                    ))
                } else {
                    V::List(Rc::new(s.split(&**sep).map(text).collect()))
                }
            }

            ("dict", values) => {
                let mut out = BTreeMap::new();
                for pair in values.chunks(2) {
                    let value = pair.get(1).map_or_else(|| text(""), stored);
                    out.insert(pair[0].show()?, value);
                }
                map(out)
            }
            ("get", [m, key]) => {
                let (m, key) = (table(m)?, string(key)?);
                m.borrow().get(&**key).cloned().unwrap_or_else(|| text(""))
            }
            ("hasKey", [m, key]) => {
                let (m, key) = (table(m)?, string(key)?);
                V::Bool(m.borrow().contains_key(&**key))
            }
            ("set", [m, key, value]) => {
                let (table, key) = (table(m)?, string(key)?);
                table.borrow_mut().insert(key.to_string(), stored(value));
                m.clone()
            }
            ("unset", [m, key]) => {
                table(m)?.borrow_mut().remove(&**string(key)?);
                m.clone()
            }
            (
                "merge" | "mustMerge" | "mergeOverwrite" | "mustMergeOverwrite",
                [first, rest @ ..],
            ) => {
                for source in rest {
                    self.merge(
                        table(first)?,
                        table(source)?,
                        name.ends_with("Overwrite"),
                        0,
                    )?;
                }
                table(first)?;
                first.clone()
            }
            ("pick" | "omit", [m, keys @ ..]) => {
                let mut names = Vec::new();
                for key in keys {
                    names.push(string(key)?);
                }
                let entries = table(m)?.borrow();
                self.spend(entries.len() * 16)?;
                map(entries
                    .iter()
                    .filter(|(k, _)| names.iter().any(|n| ***n == ***k) == (name == "pick"))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect())
            }
            ("dig", [keys @ .., other, m]) if !keys.is_empty() => {
                let mut value = V::Map(table(m)?.clone());
                for key in keys {
                    let next = match &value {
                        // Go panics on these, whose type isn't a plain map, unless a function
                        // returned them.
                        V::Map(m) if self.typed.iter().any(|t| Rc::ptr_eq(t, m)) => {
                            return unsure();
                        }
                        V::Map(m) => m.borrow().get(&**string(key)?).cloned(),
                        _ => return unsure(),
                    };
                    match next {
                        Some(next) => value = next,
                        None => return Ok(other.clone()),
                    }
                }
                value
            }
            ("deepCopy", [value]) if !value.is_nil() => {
                self.spend(value::json(value, 0)?.len())?;
                value.copy(0)?
            }

            ("kindIs", [kind, value]) => V::Bool(&**string(kind)? == value.kind()?),
            ("kindOf", [value]) => text(value.kind()?),
            ("typeOf", [V::List(_) | V::Map(_)]) => return unsure(),
            ("typeOf", [value]) if value.is_nil() => text("<nil>"),
            ("typeOf", [value]) => text(value.kind()?),
            ("typeIs", [name, value]) => {
                let name = string(name)?;
                match value {
                    V::List(_) | V::Map(_) if name.contains(['[', '.', '*']) => return unsure(),
                    V::List(_) | V::Map(_) => V::Bool(false),
                    value if value.is_nil() => V::Bool(&**name == "<nil>"),
                    value => V::Bool(&**name == value.kind()?),
                }
            }
            ("toYaml", [value]) => {
                let out = value::yaml(value)?;
                self.spend(out.len())?;
                text(out)
            }
            ("toJson", [value]) => text(value::json(value, 0)?),
            ("urlParse", [source]) => {
                // net/url preserves the host's case, explicit default ports, dot segments and empty path.
                static URL: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
                    regex::Regex::new(r"^([a-z][a-z0-9+.-]*)://(([A-Za-z0-9_.-]+)(?::[0-9]+)?)(/[A-Za-z0-9_./~-]*)?(?:\?([A-Za-z0-9_.=&+-]+))?(?:#([A-Za-z0-9_.-]+))?$").unwrap()
                });
                let source = string(source)?;
                self.spend(source.len() * 2)?;
                let parts = URL.captures(source).ok_or(Stop::Unsure)?;
                map([
                    "scheme", "host", "hostname", "path", "query", "fragment", "opaque", "userinfo",
                ]
                .into_iter()
                .enumerate()
                .map(|(i, key)| {
                    (
                        key.into(),
                        text(parts.get(i + 1).map_or("", |v| v.as_str())),
                    )
                })
                .collect())
            }
            ("fromYamlArray", [source]) => {
                let source = string(source)?;
                self.spend(source.len() * 16)?;
                match value::read(source)? {
                    value @ V::List(_) => value,
                    _ => return unsure(),
                }
            }
            ("fromYaml", [source]) => match value::read(string(source)?)? {
                V::None | V::Null => map(BTreeMap::new()),
                value @ V::Map(_) => value,
                _ => return unsure(),
            },
            _ => return unsure(),
        })
    }
}

impl Machine<'_> {
    /// Mergo's `deepMerge` for maps: it changes `to` in place and shares the values it takes.
    fn merge(&mut self, to: &value::Map, from: &value::Map, over: bool, depth: usize) -> Run<()> {
        if depth > 32 {
            return unsure();
        }
        let keys: Vec<String> = from.borrow().keys().cloned().collect();
        self.spend(keys.len() * 16)?;
        for key in keys {
            let new = from.borrow().get(&key).cloned().ok_or(Stop::Unsure)?;
            let old = to.borrow().get(&key).cloned();
            let take = match (&old, &new) {
                (_, V::None | V::Null) => over,
                (Some(V::Map(a)), V::Map(b)) => {
                    self.merge(a, b, over, depth + 1)?;
                    a.borrow().is_empty()
                }
                (Some(old), _) => over || !old.truth()?,
                (None, _) => true,
            };
            if take {
                to.borrow_mut().insert(key, new);
            }
        }
        Ok(())
    }
}

/// What a value becomes when Go stores it as `any`.
fn stored(value: &V) -> V {
    if value.is_nil() {
        V::Null
    } else {
        value.clone()
    }
}

/// `.Values` and `.Template` have these methods, which come before a key of the same name.
const VALUES_METHODS: [&str; 5] = ["YAML", "Table", "AsMap", "Encode", "PathValue"];

fn variable(frame: &Frame, name: &str) -> Run<V> {
    let found = frame.vars.iter().rev().find(|(n, _)| n == name);
    Ok(found.ok_or(Stop::Unsure)?.1.clone())
}

fn fields(mut value: V, names: &[String]) -> Run<V> {
    for name in names {
        value = match &value {
            V::None => V::None,
            V::Null => return fails(),
            V::Map(_) if VALUES_METHODS.contains(&name.as_str()) => return unsure(),
            V::Map(m) => m.borrow().get(name).cloned().unwrap_or(V::Null),
            V::Split(m) => m.get(name).cloned().unwrap_or_else(|| text("")),
            V::Bool(_) | V::Int(_) | V::Int64(_) | V::Float(_) | V::Str(_) | V::List(_) => {
                return fails();
            }
            V::Generated(Generated::Ca | Generated::Certificate)
                if matches!(name.as_str(), "Key" | "Cert") =>
            {
                V::Generated(Generated::Pem)
            }
            V::Capabilities => match name.as_str() {
                "KubeVersion" => V::KubeVersion,
                "APIVersions" => V::ApiVersions,
                _ => return unsure(),
            },
            V::KubeVersion => match name.as_str() {
                "Version" | "GitVersion" | "String" => text(KUBE_VERSION),
                "Major" => text("1"),
                "Minor" => text("37"),
                _ => return unsure(),
            },
            _ => return unsure(),
        };
    }
    Ok(value)
}

fn printf(format: &str, args: &[V]) -> Run<String> {
    let mut out = String::new();
    let mut args = args.iter();
    let mut rest = format;
    while let Some((before, after)) = rest.split_once('%') {
        out.push_str(before);
        let verb = after.chars().next().ok_or(Stop::Unsure)?;
        rest = &after[verb.len_utf8()..];
        if verb == '%' {
            out.push('%');
            continue;
        }
        let value = args.next().ok_or(Stop::Unsure)?;
        match (verb, value) {
            ('v', v) => out.push_str(&v.show()?),
            ('s', V::Str(s)) => out.push_str(s),
            ('q', V::Str(s)) => out.push_str(&quote(s)?),
            ('d', V::Int(n) | V::Int64(n)) => out.push_str(&n.to_string()),
            ('t', V::Bool(b)) => out.push_str(if *b { "true" } else { "false" }),
            // Go writes a mismatch into the output.
            ('s' | 'd' | 'q' | 't', v) if v.is_nil() => {
                out.push_str(&format!("%!{verb}(<nil>)"));
            }
            ('s', V::Bool(_) | V::Int(_) | V::Int64(_) | V::Float(_))
            | ('d', V::Bool(_) | V::Float(_) | V::Str(_)) => {
                out.push_str(&format!("%!{verb}({}={})", value.kind()?, value.show()?));
            }
            _ => return unsure(),
        }
    }
    if args.next().is_some() {
        return unsure();
    }
    out.push_str(rest);
    Ok(out)
}
