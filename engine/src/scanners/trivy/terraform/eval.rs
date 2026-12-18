//! Trivy 0.77's Terraform evaluator (`pkg/iac/scanners/terraform/parser` and
//! `pkg/iac/terraform`), restricted to what the native gate admits. Values Rust can't
//! reproduce exactly are unknown, and the gate then leaves the configuration to Trivy.

use super::hcl::{self, Expr, Op, Step};
use super::value::{self, NULL, Number, Ty, Value, convert, unify};
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    rc::Rc,
};

const MAX_ITERATIONS: usize = 32;

#[derive(Default)]
pub(super) struct Ctx {
    vars: RefCell<BTreeMap<String, Value>>,
    parent: Option<Rc<Ctx>>,
}

impl Ctx {
    pub fn root() -> Rc<Ctx> {
        Rc::new(Ctx::default())
    }

    pub fn child(self: &Rc<Self>) -> Rc<Ctx> {
        Rc::new(Ctx {
            vars: RefCell::default(),
            parent: Some(self.clone()),
        })
    }

    pub fn set_var(&self, name: &str, value: Value) {
        self.vars.borrow_mut().insert(name.into(), value);
    }

    fn lookup(&self, name: &str) -> Option<Value> {
        if let Some(v) = self.vars.borrow().get(name) {
            return Some(v.clone());
        }
        self.parent.as_ref()?.lookup(name)
    }

    fn get(&self, parts: &[&str]) -> Option<Value> {
        let vars = self.vars.borrow();
        let mut cur = vars.get(parts[0])?.clone();
        for part in &parts[1..] {
            let Value::Object(attrs) = cur else {
                return None;
            };
            cur = attrs.get(*part)?.clone();
        }
        Some(cur)
    }

    fn set(&self, value: Value, parts: &[&str]) {
        let mut vars = self.vars.borrow_mut();
        let old = vars.remove(parts[0]).unwrap_or(Value::Unknown);
        vars.insert(parts[0].to_string(), merge_vars(old, &parts[1..], value));
    }

    fn replace(&self, value: Value, parts: &[&str]) {
        self.vars.borrow_mut().remove(parts[0]);
        self.set(value, parts);
    }
}

fn non_empty_object(v: &Value) -> bool {
    matches!(v, Value::Object(attrs) if !attrs.is_empty())
}

fn merge_vars(src: Value, parts: &[&str], value: Value) -> Value {
    if parts.is_empty() {
        return if non_empty_object(&src) && non_empty_object(&value) {
            merge_objects(src, value)
        } else {
            value
        };
    }
    let (mut data, src) = match src {
        Value::Object(mut attrs) if !attrs.is_empty() => {
            let next = attrs
                .remove(parts[0])
                .unwrap_or(Value::Object(BTreeMap::new()));
            (attrs, next)
        }
        other => (BTreeMap::new(), other),
    };
    data.insert(parts[0].to_string(), merge_vars(src, &parts[1..], value));
    Value::Object(data)
}

fn merge_objects(a: Value, b: Value) -> Value {
    let (Value::Object(mut out), Value::Object(b)) = (a, b) else {
        unreachable!()
    };
    for (k, v) in b {
        let merged = match out.remove(&k) {
            Some(old) if non_empty_object(&old) && non_empty_object(&v) => merge_objects(old, v),
            _ => v,
        };
        out.insert(k, merged);
    }
    Value::Object(out)
}

// ---- references ----

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Key {
    None,
    Int(i64),
    Str(String),
}

#[derive(Debug, Clone)]
pub(super) struct Ref {
    pub kind: &'static str,
    pub typ: String,
    pub name: String,
    pub key: Key,
    remainder: Vec<String>,
}

const KINDS: [(&str, &str); 11] = [
    ("check", ""),
    ("data", ""),
    ("import", ""),
    ("locals", "local"),
    ("module", ""),
    ("moved", ""),
    ("output", ""),
    ("provider", ""),
    ("resource", ""),
    ("terraform", ""),
    ("variable", "var"),
];

impl Ref {
    pub fn new(parts: &[&str]) -> Ref {
        let kind = KINDS
            .iter()
            .find(|(name, short)| *short == parts[0] || (short.is_empty() && *name == parts[0]))
            .map_or("resource", |(name, _)| name);
        let (mut typ, mut name) = (String::new(), String::new());
        if kind == "resource" && parts[0] != "resource" {
            typ = parts[0].into();
            name = parts.get(1).map_or_else(String::new, |s| s.to_string());
        } else if parts.len() > 1 {
            typ = parts[1].into();
            if parts.len() > 2 {
                name = parts[2].into();
            } else {
                name = std::mem::take(&mut typ);
            }
        }
        Ref {
            kind,
            typ,
            name,
            key: Key::None,
            remainder: parts.iter().skip(3).map(|s| s.to_string()).collect(),
        }
    }

    pub fn set_key(&mut self, key: &Value) {
        self.key = match key {
            Value::Number(n) => Key::Int(n.get() as i64),
            Value::String(s) => Key::Str(s.clone()),
            Value::Unknown | Value::Null(_) => return,
            _ => Key::None,
        };
    }

    pub fn key_text(&self) -> String {
        match &self.key {
            Key::None => String::new(),
            Key::Int(i) => i.to_string(),
            Key::Str(s) => s.clone(),
        }
    }

    pub fn extend(&self, name: &str) -> Ref {
        let mut r = self.clone();
        r.remainder.push(name.into());
        r
    }

    pub fn refers_to(&self, other: &Ref) -> bool {
        self.kind == other.kind
            && self.typ == other.typ
            && self.name == other.name
            && ((self.key_text().is_empty() && other.key_text().is_empty())
                || self.key_text() == other.key_text())
    }

    /// `Reference.String()`. `None` for keys Go would quote differently.
    pub fn text(&self) -> Option<String> {
        let mut base = if self.kind == "resource" {
            if self.name.is_empty() {
                self.typ.clone()
            } else {
                format!("{}.{}", self.typ, self.name)
            }
        } else {
            let mut base = self.kind.to_string();
            for part in [&self.typ, &self.name] {
                if !part.is_empty() {
                    base.push('.');
                    base.push_str(part);
                }
            }
            base
        };
        match &self.key {
            Key::Int(i) => base.push_str(&format!("[{i}]")),
            Key::Str(s) if !s.is_empty() => {
                base.push('[');
                base.push_str(&value::go_quote(s)?);
                base.push(']');
            }
            _ => {}
        }
        for r in &self.remainder {
            base.push('.');
            base.push_str(r);
        }
        Some(base)
    }
}

/// `createDotReferenceFromTraversal` for one traversal.
pub(super) fn traversal_ref(root: &str, steps: &[Step]) -> Ref {
    let mut parts = vec![root];
    let mut key = None;
    for step in steps {
        match step {
            Step::Attr(name) => parts.push(name),
            Step::Index(k) => key = Some(k),
        }
    }
    let mut r = Ref::new(&parts);
    if let Some(k) = key {
        r.set_key(k);
    }
    r
}

// ---- blocks ----

pub(super) struct ModuleInfo {
    pub full_name: String,
    pub root: Rc<str>,
}

#[derive(Clone)]
pub(super) struct Attr {
    pub name: String,
    pub expr: Expr,
    pub start: u32,
    #[cfg(test)]
    pub end: u32,
    #[cfg(test)]
    pub meta: String,
}

#[derive(Clone)]
pub(super) struct Block {
    pub id: String,
    pub kind: String,
    pub labels: Vec<String>,
    pub reference: Ref,
    pub meta: String,
    pub root: Rc<str>,
    pub file: Rc<str>,
    pub start: u32,
    #[cfg(test)]
    pub end: u32,
    pub attrs: Vec<Attr>,
    pub children: Vec<Block>,
    pub expanded: bool,
    pub ctx: Rc<Ctx>,
    pub module: Option<Rc<ModuleInfo>>,
    pub has_parent: bool,
    src: Rc<hcl::Block>,
    clone_index: Rc<Cell<usize>>,
}

pub(super) struct Ids(Cell<usize>);

impl Ids {
    pub fn new() -> Ids {
        Ids(Cell::new(0))
    }

    fn next(&self) -> String {
        let n = self.0.get() + 1;
        self.0.set(n);
        format!("00000000-0000-4000-8000-{n:012x}")
    }
}

pub(super) struct BlockArgs<'a> {
    pub ctx: Rc<Ctx>,
    pub module: Option<Rc<ModuleInfo>>,
    pub parent_root: Option<Rc<str>>,
    pub file: Rc<str>,
    pub ids: &'a Ids,
}

impl Block {
    /// `terraform.NewBlock`. `None` when a reference can't be rendered like Go.
    pub fn new(src: Rc<hcl::Block>, args: &BlockArgs, key: Option<&Value>) -> Option<Block> {
        let mut parts: Vec<&str> = Vec::new();
        if src.kind != "resource" || src.labels.is_empty() {
            parts.push(&src.kind);
        }
        parts.extend(src.labels.iter().map(String::as_str));
        let mut reference = Ref::new(&parts);
        if let Some(k) = key {
            reference.set_key(k);
        }
        let meta = reference.text()?;
        let root: Rc<str> = match (&args.parent_root, &args.module) {
            (Some(r), _) => r.clone(),
            (None, Some(m)) => m.root.clone(),
            (None, None) => meta.as_str().into(),
        };
        let child_args = BlockArgs {
            ctx: args.ctx.clone(),
            module: args.module.clone(),
            parent_root: Some(root.clone()),
            file: args.file.clone(),
            ids: args.ids,
        };
        let children = src
            .body
            .blocks
            .iter()
            .map(|b| Block::new(Rc::new(b.clone()), &child_args, None))
            .collect::<Option<Vec<_>>>()?;
        let attrs = src
            .body
            .attrs
            .iter()
            .map(|a| {
                let r = reference.extend(&a.name);
                let text = r.text()?;
                #[cfg(not(test))]
                let _ = text;
                Some(Attr {
                    name: a.name.clone(),
                    expr: a.expr.clone(),
                    start: a.start,
                    #[cfg(test)]
                    end: a.end,
                    #[cfg(test)]
                    meta: text,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Block {
            id: args.ids.next(),
            kind: src.kind.clone(),
            labels: src.labels.clone(),
            reference,
            meta,
            root,
            file: args.file.clone(),
            start: src.body.start,
            #[cfg(test)]
            end: src.body.end,
            attrs,
            children,
            expanded: false,
            ctx: args.ctx.clone(),
            module: args.module.clone(),
            has_parent: args.parent_root.is_some(),
            src,
            clone_index: Rc::new(Cell::new(0)),
        })
    }

    pub fn attr(&self, name: &str) -> Option<&Attr> {
        self.attrs.iter().find(|a| a.name == name)
    }

    pub fn block(&self, kind: &str) -> Option<&Block> {
        self.children.iter().find(|b| b.kind == kind)
    }

    pub fn blocks<'a>(&'a self, kind: &'a str) -> impl Iterator<Item = &'a Block> + 'a {
        self.children.iter().filter(move |b| b.kind == kind)
    }

    pub fn type_label(&self) -> &str {
        self.labels.first().map_or("", String::as_str)
    }

    pub fn name_label(&self) -> &str {
        self.labels.get(1).map_or("", String::as_str)
    }

    pub fn label(&self) -> String {
        self.labels.join(".")
    }

    /// `Attribute.Value()`: null is reported as unknown.
    pub fn value(&self, attr: &Attr) -> Value {
        match eval(&attr.expr, &self.ctx) {
            Value::Null(_) => Value::Unknown,
            v => v,
        }
    }

    pub fn eval(&self, expr: &Expr) -> Value {
        eval(expr, &self.ctx)
    }

    fn nullable(&self, attr: &Attr) -> Value {
        match eval(&attr.expr, &self.ctx) {
            Value::Unknown => NULL,
            v => v,
        }
    }

    fn preset_values(&self) -> BTreeMap<String, Value> {
        let mut out = BTreeMap::new();
        let typ = self.type_label();
        out.insert("id".into(), Value::str(&self.id));
        if typ.starts_with("aws_") {
            out.insert("arn".into(), Value::str(&self.id));
        }
        match typ {
            "aws_iam_policy_document" => {
                out.insert("json".into(), Value::str(&self.id));
            }
            "aws_region" => {
                out.insert("name".into(), Value::str("current-region"));
            }
            // A random integer differs on every evaluation in Trivy.
            "random_integer" => {
                out.insert("result".into(), Value::Unknown);
            }
            _ => {}
        }
        let random: &[&str] = match typ {
            "aws_launch_template" => &["name"],
            "random_id" => &["hex", "dec", "b64_url", "b64_std"],
            "random_password" => &["result", "bcrypt_hash"],
            "random_string" | "random_uuid" => &["result"],
            "random_bytes" => &["base64", "hex"],
            _ => &[],
        };
        for (i, name) in random.iter().enumerate() {
            let n = &self.id[self.id.len() - 12..];
            out.insert(
                name.to_string(),
                Value::str(format!("00000000-0000-4000-9{i:03x}-{n}")),
            );
        }
        out
    }

    /// `Block.Values()` or `NullableValues()`.
    pub fn values(&self, nullable: bool) -> Value {
        let mut out = self.preset_values();
        for a in &self.attrs {
            if a.name == "for_each" {
                continue;
            }
            let v = if nullable {
                self.nullable(a)
            } else {
                self.value(a)
            };
            out.insert(a.name.clone(), v);
        }
        let typ = self.type_label();
        if typ.starts_with("aws_s3_bucket") {
            if let Some(bucket) = out.get("bucket").cloned() {
                out.insert("id".into(), bucket);
            } else {
                out.insert("bucket".into(), Value::str(&self.id));
            }
        }
        if typ == "aws_s3_bucket" {
            let name = match out.get("bucket") {
                Some(Value::String(s)) => s.clone(),
                _ => String::new(),
            };
            out.insert("arn".into(), Value::str(format!("arn:aws:s3:::{name}")));
        }
        Value::Object(out)
    }

    fn clone_with(&self, ctx: Rc<Ctx>, key: Option<&Value>, ids: &Ids) -> Option<Block> {
        let args = BlockArgs {
            ctx,
            module: self.module.clone(),
            parent_root: None,
            file: self.file.clone(),
            ids,
        };
        Block::new(self.src.clone(), &args, key)
    }

    /// `Block.Clone`.
    fn clone_at(&self, index: &Value, ids: &Ids) -> Option<Block> {
        let ctx = self.ctx.child();
        let mut clone = self.clone_with(ctx.clone(), Some(index), ids)?;
        if self.has_parent {
            return None;
        }
        if let Some(last) = clone.labels.last_mut() {
            *last = match index {
                Value::Number(n) => format!("{last}[{}]", n.get() as i64),
                Value::String(s) => format!("{last}[{}]", value::go_quote(s)?),
                _ => format!("{last}[{}]", self.clone_index.get()),
            };
        }
        let count = match index {
            Value::Number(_) => index.clone(),
            _ => Value::Unknown,
        };
        ctx.set(count, &["count", "index"]);
        clone.expanded = true;
        self.clone_index.set(self.clone_index.get() + 1);
        Some(clone)
    }
}

// ---- expressions ----

fn number(v: Value) -> Option<Number> {
    match convert(&v, &Ty::Number)? {
        Value::Number(n) => Some(n),
        _ => None,
    }
}

fn boolean(v: Value) -> Option<bool> {
    match convert(&v, &Ty::Bool)? {
        Value::Bool(b) => Some(b),
        _ => None,
    }
}

fn string(v: Value) -> Option<String> {
    match convert(&v, &Ty::String)? {
        Value::String(s) => Some(s),
        _ => None,
    }
}

fn get_attr(v: Value, name: &str) -> Value {
    match v {
        Value::Object(mut m) | Value::Map(_, mut m) => m.remove(name).unwrap_or(Value::Unknown),
        _ => Value::Unknown,
    }
}

pub(super) fn index(coll: Value, key: &Value) -> Value {
    if !key.known() || key.null() {
        return Value::Unknown;
    }
    match coll {
        Value::List(_, items) | Value::Tuple(items) => {
            let Some(i) = number(key.clone()).and_then(Number::as_int) else {
                return Value::Unknown;
            };
            usize::try_from(i)
                .ok()
                .and_then(|i| items.into_iter().nth(i))
                .unwrap_or(Value::Unknown)
        }
        Value::Map(_, mut m) | Value::Object(mut m) => string(key.clone())
            .and_then(|k| m.remove(&k))
            .unwrap_or(Value::Unknown),
        _ => Value::Unknown,
    }
}

fn traverse(mut v: Value, steps: &[Step]) -> Value {
    for step in steps {
        v = match step {
            Step::Attr(name) => get_attr(v, name),
            Step::Index(k) => index(v, k),
        };
    }
    v
}

pub(super) fn eval(expr: &Expr, ctx: &Ctx) -> Value {
    eval_opt(expr, ctx).unwrap_or(Value::Unknown)
}

fn eval_opt(expr: &Expr, ctx: &Ctx) -> Option<Value> {
    Some(match expr {
        Expr::Lit(v) => v.clone(),
        Expr::Template(parts) => {
            let mut out = String::new();
            let mut unknown = false;
            for p in parts {
                match eval(p, ctx) {
                    Value::Unknown => unknown = true,
                    v if v.null() => return None,
                    v => out.push_str(&v.as_string()?),
                }
            }
            if unknown {
                return None;
            }
            Value::String(out)
        }
        Expr::Wrap(e) | Expr::Paren(e) => eval(e, ctx),
        Expr::Scope(root, steps) => traverse(ctx.lookup(root)?, steps),
        Expr::Rel(src, steps) => traverse(eval(src, ctx), steps),
        Expr::Index(c, k) => index(eval(c, ctx), &eval(k, ctx)),
        Expr::Call(name, args, expand) => {
            if *expand {
                return None;
            }
            let args: Vec<Value> = args.iter().map(|a| eval(a, ctx)).collect();
            call(name, args)?
        }
        Expr::Tuple(items) => Value::Tuple(items.iter().map(|e| eval(e, ctx)).collect()),
        Expr::Object(items) => {
            let mut out = BTreeMap::new();
            for (k, forced, v) in items {
                let key = match k.keyword() {
                    Some(name) if !forced => name.to_string(),
                    _ => match eval(k, ctx) {
                        Value::Unknown => return None,
                        v if v.null() => return None,
                        v => string(v)?,
                    },
                };
                out.insert(key, eval(v, ctx));
            }
            Value::Object(out)
        }
        Expr::Not(e) => Value::Bool(!boolean(known(eval(e, ctx))?)?),
        Expr::Neg(e) => Value::Number(number(known(eval(e, ctx))?)?.neg()),
        Expr::Binary(op @ (Op::Eq | Op::Ne), a, b) => {
            let eq = eval(a, ctx).equals(&eval(b, ctx))?;
            Value::Bool(eq == (*op == Op::Eq))
        }
        Expr::Binary(op, a, b) => {
            let (a, b) = (known(eval(a, ctx))?, known(eval(b, ctx))?);
            match op {
                Op::And | Op::Or => {
                    let (a, b) = (boolean(a)?, boolean(b)?);
                    Value::Bool(if *op == Op::And { a && b } else { a || b })
                }
                Op::Lt | Op::Le | Op::Gt | Op::Ge => {
                    let (a, b) = (number(a)?.get(), number(b)?.get());
                    Value::Bool(match op {
                        Op::Lt => a < b,
                        Op::Le => a <= b,
                        Op::Gt => a > b,
                        _ => a >= b,
                    })
                }
                _ => Value::Number(value::arithmetic(*op, number(a)?, number(b)?)?),
            }
        }
        Expr::Cond(c, t, f) => {
            let (t, f) = (eval(t, ctx), eval(f, ctx));
            if !t.known() || !f.known() {
                return None;
            }
            let ty = if t == NULL {
                f.ty()
            } else if f == NULL {
                t.ty()
            } else {
                unify(&[t.ty(), f.ty()])?
            };
            let chosen = if boolean(known(eval(c, ctx))?)? { t } else { f };
            convert(&chosen, &ty)?
        }
        Expr::Other(_) => return None,
    })
}

fn known(v: Value) -> Option<Value> {
    (v.known() && !v.null()).then_some(v)
}

fn ascii(s: &str) -> Option<&str> {
    (s.is_ascii() && !s.contains('\r')).then_some(s)
}

/// The functions the native gate admits, as Trivy's parser registers them.
fn call(name: &str, args: Vec<Value>) -> Option<Value> {
    if !args.iter().all(Value::wholly_known) {
        return None;
    }
    let arg = |i: usize| args.get(i).cloned();
    let list_of = |v: Value, elem: Ty| convert(&v, &Ty::List(Box::new(elem)));
    let items = |v: &Value| match v {
        Value::List(_, items) => Some(items.clone()),
        _ => None,
    };
    Some(match (name, args.len()) {
        ("lower" | "upper" | "trimspace", 1) => {
            let s = string(known(arg(0)?)?)?;
            let s = ascii(&s)?;
            Value::String(match name {
                "lower" => s.to_ascii_lowercase(),
                "upper" => s.to_ascii_uppercase(),
                _ => s
                    .trim_matches([' ', '\t', '\n', '\x0b', '\x0c'])
                    .to_string(),
            })
        }
        ("length", 1) => {
            let v = known(arg(0)?)?;
            match &v {
                Value::String(s) => Value::Number(Number::int(ascii(s)?.len() as i64)),
                _ => Value::Number(Number::int(v.len()? as i64)),
            }
        }
        ("contains", 2) => {
            let coll = known(arg(0)?)?;
            if !matches!(coll, Value::List(..) | Value::Tuple(_) | Value::Set(..)) {
                return None;
            }
            let needle = arg(1)?;
            let mut found = false;
            for (_, item) in coll.elements()? {
                found |= needle.equals(item)?;
            }
            Value::Bool(found)
        }
        ("lookup", 2 | 3) => {
            let key = string(known(arg(1)?)?)?;
            match known(arg(0)?)? {
                Value::Object(mut m) => match m.remove(&key) {
                    Some(v) => v,
                    None => arg(2)?,
                },
                Value::Map(elem, mut m) => match m.remove(&key) {
                    Some(v) => v,
                    None => convert(&arg(2)?, &elem)?,
                },
                _ => return None,
            }
        }
        ("tobool", 1) => convert(&arg(0)?, &Ty::Bool)?,
        ("tonumber", 1) => convert(&arg(0)?, &Ty::Number)?,
        ("tostring", 1) => convert(&arg(0)?, &Ty::String)?,
        ("toset", 1) => convert(&arg(0)?, &Ty::Set(Box::new(Ty::Dynamic)))?,
        ("tolist", 1) => convert(&arg(0)?, &Ty::List(Box::new(Ty::Dynamic)))?,
        ("tomap", 1) => convert(&arg(0)?, &Ty::Map(Box::new(Ty::Dynamic)))?,
        ("coalesce", n) if n > 0 => {
            let ty = unify(&args.iter().map(Value::ty).collect::<Vec<_>>())?;
            args.iter()
                .map(|a| convert(a, &ty))
                .collect::<Option<Vec<_>>>()?
                .into_iter()
                .find(|v| !v.null() && !(ty == Ty::String && *v == Value::str("")))?
        }
        ("merge", n) if n > 0 => {
            if args
                .iter()
                .any(|a| !matches!(a, Value::Map(..) | Value::Object(_)))
            {
                return None;
            }
            let first = args[0].ty();
            let matching = args.iter().all(|a| a.ty() == first);
            let mut out = BTreeMap::new();
            for a in &args {
                for (k, v) in a.elements()? {
                    let Value::String(k) = k else { return None };
                    out.insert(k, v.clone());
                }
            }
            match first {
                Ty::Map(elem) if matching => Value::Map(*elem, out),
                _ => Value::Object(out),
            }
        }
        ("zipmap", 2) => {
            let keys = items(&list_of(known(arg(0)?)?, Ty::String)?)?;
            let values = known(arg(1)?)?;
            let vals = match &values {
                Value::List(_, v) | Value::Tuple(v) => v.clone(),
                _ => return None,
            };
            if keys.len() != vals.len() {
                return None;
            }
            let mut out = BTreeMap::new();
            for (k, v) in keys.into_iter().zip(vals) {
                let Value::String(k) = k else { return None };
                out.insert(k, v);
            }
            match values {
                Value::List(elem, _) => Value::Map(elem, out),
                _ => Value::Object(out),
            }
        }
        ("distinct", 1) => {
            let Value::List(elem, list) = list_of(known(arg(0)?)?, Ty::Dynamic)? else {
                return None;
            };
            let mut out: Vec<Value> = Vec::new();
            for v in list {
                let mut seen = false;
                for o in &out {
                    seen |= o.equals(&v)?;
                }
                if !seen {
                    out.push(v);
                }
            }
            Value::List(elem, out)
        }
        ("jsonencode", 1) => {
            let mut out = String::new();
            value::json(&arg(0)?, &mut out)?;
            Value::String(out)
        }
        ("keys" | "values", 1) => match known(arg(0)?)? {
            Value::Map(elem, m) => {
                if name == "keys" {
                    Value::List(Ty::String, m.into_keys().map(Value::String).collect())
                } else {
                    Value::List(elem, m.into_values().collect())
                }
            }
            Value::Object(m) => Value::Tuple(if name == "keys" {
                m.into_keys().map(Value::String).collect()
            } else {
                m.into_values().collect()
            }),
            _ => return None,
        },
        ("sort" | "compact", 1) => {
            let mut list = Vec::new();
            for v in items(&list_of(known(arg(0)?)?, Ty::String)?)? {
                match v {
                    Value::String(s) => list.push(s),
                    _ if name == "compact" => {}
                    _ => return None,
                }
            }
            if name == "sort" {
                list.sort();
            } else {
                list.retain(|s| !s.is_empty());
            }
            Value::List(Ty::String, list.into_iter().map(Value::String).collect())
        }
        ("element", 2) => {
            let list = match known(arg(0)?)? {
                Value::List(_, v) | Value::Tuple(v) => v,
                _ => return None,
            };
            let i = number(known(arg(1)?)?)?.as_int()?;
            let n = i64::try_from(list.len()).ok().filter(|n| *n > 0)?;
            list.into_iter().nth(i.rem_euclid(n) as usize)?
        }
        ("alltrue" | "anytrue", 1) => {
            let list = items(&list_of(known(arg(0)?)?, Ty::Bool)?)?;
            let all = name == "alltrue";
            let mut result = all;
            for v in list {
                let b = matches!(v, Value::Bool(true));
                if all && !b {
                    return Some(Value::Bool(false));
                }
                if !all && b {
                    return Some(Value::Bool(true));
                }
                result = if all { result && b } else { result || b };
            }
            Value::Bool(result)
        }
        _ => return None,
    })
}

// ---- type constraints ----

/// `typeexpr.TypeConstraint` without `optional`.
pub(super) fn type_constraint(expr: &Expr) -> Option<Ty> {
    match expr {
        Expr::Scope(name, steps) if steps.is_empty() => match name.as_str() {
            "string" => Some(Ty::String),
            "number" => Some(Ty::Number),
            "bool" => Some(Ty::Bool),
            "any" => Some(Ty::Dynamic),
            _ => None,
        },
        Expr::Call(name, args, false) if args.len() == 1 => match (name.as_str(), &args[0]) {
            ("list", e) => Some(Ty::List(Box::new(type_constraint(e)?))),
            ("set", e) => Some(Ty::Set(Box::new(type_constraint(e)?))),
            ("map", e) => Some(Ty::Map(Box::new(type_constraint(e)?))),
            ("tuple", Expr::Tuple(items)) => Some(Ty::Tuple(
                items.iter().map(type_constraint).collect::<Option<_>>()?,
            )),
            ("object", Expr::Object(items)) => {
                let mut attrs = BTreeMap::new();
                for (k, forced, v) in items {
                    let name = k.keyword().filter(|_| !forced)?;
                    if attrs
                        .insert(name.to_string(), type_constraint(v)?)
                        .is_some()
                    {
                        return None;
                    }
                }
                Some(Ty::Object(attrs))
            }
            _ => None,
        },
        _ => None,
    }
}

// ---- modules ----

pub(super) struct Module {
    pub path: String,
    pub blocks: Vec<Block>,
    pub has_parent: bool,
}

pub(super) struct Source<'a> {
    /// Parsed `.tf` and `.tofu` files by path, in path order.
    pub files: &'a BTreeMap<String, Rc<hcl::Body>>,
    pub ids: &'a Ids,
}

struct Evaluator<'a> {
    src: &'a Source<'a>,
    ctx: Rc<Ctx>,
    blocks: Vec<Block>,
    inputs: Option<BTreeMap<String, Value>>,
    path: String,
    module: Option<Rc<ModuleInfo>>,
}

struct Submodule<'a> {
    name: String,
    definition: Block,
    eval: Evaluator<'a>,
    modules: Vec<Module>,
    last: Option<Value>,
}

fn dir_of(path: &str) -> &str {
    path.rsplit_once('/').map_or(".", |(d, _)| d)
}

/// `path.Join` of a module directory and a relative source, `None` outside the scan.
pub(super) fn join(dir: &str, source: &str) -> Option<String> {
    let mut parts: Vec<&str> = if dir == "." {
        Vec::new()
    } else {
        dir.split('/').collect()
    };
    for part in source.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            p => parts.push(p),
        }
    }
    Some(if parts.is_empty() {
        ".".into()
    } else {
        parts.join("/")
    })
}

impl<'a> Evaluator<'a> {
    fn new(
        src: &'a Source<'a>,
        dir: &str,
        module: Option<Rc<ModuleInfo>>,
        inputs: Option<BTreeMap<String, Value>>,
        root: &str,
    ) -> Option<Evaluator<'a>> {
        let ctx = Ctx::root();
        ctx.set(Value::str("default"), &["terraform", "workspace"]);
        ctx.set(Value::str(root), &["path", "root"]);
        ctx.set(Value::str(dir), &["path", "module"]);
        ctx.set(Value::str("/.paikata"), &["path", "cwd"]);
        let mut blocks = Vec::new();
        for (path, body) in src.files.iter().filter(|(p, _)| dir_of(p) == dir) {
            let args = BlockArgs {
                ctx: ctx.child(),
                module: module.clone(),
                parent_root: None,
                file: path.as_str().into(),
                ids: src.ids,
            };
            for b in &body.blocks {
                let mut block = Block::new(Rc::new(b.clone()), &args, None)?;
                block.ctx = ctx.child();
                blocks.push(block);
            }
        }
        if blocks.is_empty() {
            return None;
        }
        sort_by_hierarchy(&mut blocks, module.as_deref());
        Some(Evaluator {
            src,
            ctx,
            blocks,
            inputs,
            path: dir.into(),
            module,
        })
    }

    fn variable(&self, b: &Block) -> Option<Value> {
        if b.label().is_empty() {
            return None;
        }
        let ty = match b.attr("type") {
            Some(t) => Some(type_constraint(&t.expr)?),
            None => None,
        };
        let val = match (&self.inputs, b.attr("default")) {
            (Some(inputs), _) if inputs.contains_key(&b.label()) => inputs[&b.label()].clone(),
            (None, None) => Value::Unknown,
            (_, Some(d)) => b.nullable(d),
            (Some(_), None) => return None,
        };
        match ty {
            Some(ty) => convert(&val, &ty),
            None => Some(val),
        }
    }

    fn values_of(&self, kind: &str) -> Value {
        let mut out = BTreeMap::new();
        for b in self.blocks.iter().filter(|b| b.kind == kind) {
            match kind {
                "variable" => {
                    if let Some(v) = self.variable(b) {
                        out.insert(b.label(), v);
                    }
                }
                "output" => {
                    if let Some(a) = b.attr("value") {
                        out.insert(b.label(), b.value(a));
                    }
                }
                "locals" => {
                    if let Value::Object(m) = b.values(false) {
                        out.extend(m);
                    }
                }
                "provider" | "module" => {
                    if !b.label().is_empty() {
                        out.insert(b.label(), b.values(false));
                    }
                }
                "data" => {
                    if b.labels.len() < 2 {
                        continue;
                    }
                    let typ = b.reference.typ.clone();
                    let mut by_type = match out.remove(&typ) {
                        Some(Value::Object(m)) => m,
                        _ => BTreeMap::new(),
                    };
                    let v = instance_values(b, &by_type, b.values(false));
                    by_type.insert(b.reference.name.clone(), v);
                    out.insert(typ, Value::Object(by_type));
                }
                _ => {}
            }
        }
        Value::Object(out)
    }

    fn resources(&self) -> BTreeMap<String, Value> {
        let mut out: BTreeMap<String, BTreeMap<String, Value>> = BTreeMap::new();
        for b in self
            .blocks
            .iter()
            .filter(|b| b.kind == "resource" && b.labels.len() >= 2)
        {
            let by_type = out.entry(b.reference.typ.clone()).or_default();
            let v = instance_values(b, by_type, b.values(false));
            by_type.insert(b.reference.name.clone(), v);
        }
        out.into_iter()
            .map(|(k, v)| (k, Value::Object(v)))
            .collect()
    }

    fn step(&self) {
        self.ctx.set(self.values_of("variable"), &["var"]);
        self.ctx.set(self.values_of("locals"), &["local"]);
        self.ctx.set(self.values_of("provider"), &["provider"]);
        for (typ, v) in self.resources() {
            self.ctx.set(v, &[&typ]);
        }
        self.ctx.set(self.values_of("data"), &["data"]);
        self.ctx.set(self.values_of("output"), &["output"]);
        self.ctx.set(self.values_of("module"), &["module"]);
    }

    fn steps(&self) {
        let mut last = None;
        for i in 0..MAX_ITERATIONS {
            self.step();
            let now = self.ctx.vars.borrow().clone();
            if i > 0 && last.as_ref() == Some(&now) {
                break;
            }
            last = Some(now);
        }
    }

    fn set_dot(&self, value: Value, path: &str) {
        let parts: Vec<&str> = path.split('.').collect();
        self.ctx.set(value, &parts);
    }

    fn expand_counts(&self, blocks: Vec<Block>) -> Option<Vec<Block>> {
        let mut out = Vec::new();
        for block in blocks {
            let supported = matches!(block.kind.as_str(), "module" | "resource" | "data");
            let Some(attr) = block.attr("count").filter(|_| !block.expanded && supported) else {
                out.push(block);
                continue;
            };
            let count = match block.value(attr) {
                Value::Number(n) => n.get() as i64,
                Value::Unknown | Value::Null(_) => 1,
                _ => 1,
            };
            let mut clones = Vec::new();
            for i in 0..count.max(0) {
                let clone = block.clone_at(&Value::Number(Number::int(i)), self.src.ids)?;
                let v = clone.values(false);
                clones.push(v.clone());
                self.set_dot(v, &clone.meta);
                out.push(clone);
            }
            self.set_dot(Value::Tuple(clones), &block.meta);
        }
        Some(out)
    }

    fn defer_for_each(&self, attr: &Attr) -> bool {
        let mut refs = Vec::new();
        attr.expr.variables(&mut refs);
        refs.iter().any(|(root, steps)| {
            let r = traversal_ref(root, steps);
            if r.kind != "locals" {
                return false;
            }
            let Some(Value::Object(m)) = self.ctx.get(&["local", &r.name]) else {
                return false;
            };
            m.values().any(|v| {
                !v.known()
                    || v.ty() == Ty::Dynamic
                    || matches!(v, Value::Object(sub) if sub.values().any(|s| s.ty() == Ty::Dynamic))
            })
        })
    }

    fn expand_for_each(&self, blocks: Vec<Block>) -> Option<Vec<Block>> {
        let mut out = Vec::new();
        for block in blocks {
            let supported = matches!(block.kind.as_str(), "module" | "resource" | "data");
            let Some(attr) = block.attr("for_each") else {
                out.push(block);
                continue;
            };
            if block.expanded || !supported {
                out.push(block);
                continue;
            }
            // Deferred expansion keeps an unexpanded template; leave that to Trivy.
            if self.defer_for_each(attr) {
                return None;
            }
            let each = block.value(attr);
            if !matches!(
                each,
                Value::List(..)
                    | Value::Set(..)
                    | Value::Map(..)
                    | Value::Tuple(_)
                    | Value::Object(_)
            ) {
                // Trivy drops a block it can't expand and keeps sibling values Replace would
                // clear. Rust may lack a value Trivy has, so the results could diverge.
                return None;
            }
            let keyed_by_value = matches!(each, Value::List(..) | Value::Set(..) | Value::Tuple(_));
            let mut clones = BTreeMap::new();
            for (key, val) in each.elements()? {
                if val.null() {
                    continue;
                }
                let Some(idx) = string(key.clone()) else {
                    continue;
                };
                let idx = if keyed_by_value {
                    match string(val.clone()) {
                        Some(s) => s,
                        None => continue,
                    }
                } else {
                    idx
                };
                let idx_val = Value::String(idx.clone());
                let clone = block.clone_at(&idx_val, self.src.ids)?;
                self.copy_variables(&block, &clone);
                let each_obj = Value::Object(BTreeMap::from([
                    ("key".to_string(), idx_val),
                    ("value".to_string(), val.clone()),
                ]));
                clone.ctx.set(each_obj.clone(), &["each"]);
                clone.ctx.set(each_obj, &[block.type_label()]);
                clones.insert(idx, clone.values(false));
                out.push(clone);
            }
            let parts: Vec<&str> = block.meta.split('.').collect();
            if clones.is_empty() {
                self.ctx.set(Value::Tuple(Vec::new()), &parts);
            } else {
                self.ctx.replace(Value::Object(clones), &parts);
            }
        }
        Some(out)
    }

    fn copy_variables(&self, from: &Block, to: &Block) {
        let (base, rel, to_rel) = match from.kind.as_str() {
            "resource" => (from.type_label(), from.name_label(), to.name_label()),
            "module" => ("module", from.type_label(), to.type_label()),
            _ => return,
        };
        if let Some(v) = self.ctx.get(&[base, rel]) {
            self.ctx.set(v, &[base, to_rel]);
        }
    }

    fn expand_dynamic(&self, block: &mut Block) -> Option<()> {
        let mut expanded = Vec::new();
        for child in block.children.iter_mut().filter(|c| c.kind == "dynamic") {
            if child.expanded {
                continue;
            }
            let label = child.type_label().to_string();
            if label.is_empty() || child.attr("iterator").is_some() {
                return None;
            }
            let Some(each) = child.attr("for_each").map(|a| child.value(a)) else {
                continue;
            };
            if !matches!(
                each,
                Value::List(..)
                    | Value::Set(..)
                    | Value::Map(..)
                    | Value::Tuple(_)
                    | Value::Object(_)
            ) {
                continue;
            }
            let Some(content) = child.block("content").cloned() else {
                continue;
            };
            let mut generated = Vec::new();
            for (key, val) in each.elements()? {
                if val.null() || !val.known() {
                    continue;
                }
                let ctx = child.ctx.child();
                ctx.set(
                    Value::Object(BTreeMap::from([
                        ("key".to_string(), key),
                        ("value".to_string(), val.clone()),
                    ])),
                    &[&label],
                );
                let args = BlockArgs {
                    ctx,
                    module: content.module.clone(),
                    parent_root: Some(content.root.clone()),
                    file: content.file.clone(),
                    ids: self.src.ids,
                };
                let mut inherited = Block::new(content.src.clone(), &args, None)?;
                inherited.kind = label.clone();
                inherited.labels.clear();
                if inherited.children.iter().any(|c| c.kind == "dynamic") {
                    return None;
                }
                generated.push(inherited);
            }
            if !generated.is_empty() {
                child.expanded = true;
            }
            expanded.extend(generated);
        }
        block.children.extend(expanded);
        Some(())
    }

    fn expand(&self, blocks: Vec<Block>) -> Option<Vec<Block>> {
        let mut blocks = self.expand_for_each(self.expand_counts(blocks)?)?;
        for b in &mut blocks {
            self.expand_dynamic(b)?;
        }
        Some(blocks)
    }

    fn outputs(&self) -> Value {
        let mut out = BTreeMap::new();
        for b in self.blocks.iter().filter(|b| b.kind == "output") {
            if let Some(a) = b.attr("value") {
                out.insert(b.label(), b.value(a));
            }
        }
        Value::Object(out)
    }

    fn submodules(&self) -> Option<Vec<Submodule<'a>>> {
        let mut subs = Vec::new();
        for b in self.blocks.iter().filter(|b| b.kind == "module") {
            if b.label().is_empty() {
                continue;
            }
            let Some(Value::String(source)) = b.attr("source").map(|a| b.value(a)) else {
                continue;
            };
            if !source.starts_with("./") && !source.starts_with("../") {
                // Registry modules are never downloaded.
                continue;
            }
            let dir = join(&self.path, &source)?;
            let info = Rc::new(ModuleInfo {
                full_name: match &self.module {
                    Some(m) => format!("{}.{}", m.full_name, b.meta),
                    None => b.meta.clone(),
                },
                root: b.root.clone(),
            });
            let inputs = match b.values(false) {
                Value::Object(m) => m,
                _ => return None,
            };
            let root = self
                .ctx
                .get(&["path", "root"])
                .and_then(|v| v.as_string())?;
            let Some(eval) = Evaluator::new(self.src, &dir, Some(info), Some(inputs), &root) else {
                continue;
            };
            subs.push(Submodule {
                name: b.label(),
                definition: b.clone(),
                eval,
                modules: Vec::new(),
                last: None,
            });
        }
        Some(subs)
    }

    fn evaluate_submodule(&self, sm: &mut Submodule<'a>) -> Option<bool> {
        let inputs = sm.definition.values(true);
        if !sm.modules.is_empty() && sm.last.as_ref() == Some(&inputs) {
            return Some(false);
        }
        let Value::Object(m) = inputs else {
            return None;
        };
        sm.eval.inputs = Some(m);
        sm.modules = sm.eval.evaluate_all()?;
        let outputs = sm.eval.outputs();
        let name = sm.definition.reference.name.clone();
        let module_values = match self.ctx.get(&["module"]) {
            Some(Value::Object(m)) => m,
            _ => BTreeMap::new(),
        };
        self.ctx.set(
            instance_values(&sm.definition, &module_values, outputs.clone()),
            &["module", &name],
        );
        self.ctx.set(outputs, &["module", &sm.name]);
        sm.last = Some(sm.definition.values(true));
        self.steps();
        Some(true)
    }

    fn evaluate_all(&mut self) -> Option<Vec<Module>> {
        self.steps();
        let blocks = std::mem::take(&mut self.blocks);
        let blocks = self.expand(blocks)?;
        self.blocks = self.expand(blocks)?;
        self.ctx.replace(self.values_of("locals"), &["local"]);
        let blocks = std::mem::take(&mut self.blocks);
        self.blocks = self.expand_for_each(blocks)?;
        let mut subs = self.submodules()?;
        let mut modules = vec![Module {
            path: self.path.clone(),
            blocks: Vec::new(),
            has_parent: self.module.is_some(),
        }];
        if !subs.is_empty() {
            for _ in 0..MAX_ITERATIONS {
                let mut changed = false;
                for sm in &mut subs {
                    changed = changed || self.evaluate_submodule(sm)?;
                }
                if !changed {
                    break;
                }
            }
            self.steps();
            for sm in subs {
                modules.extend(sm.modules);
            }
        }
        self.steps();
        modules[0].blocks = self.blocks.clone();
        Some(modules)
    }
}

/// `sortBlocksByHierarchy`: blocks iterated by others come later, then by full name.
fn sort_by_hierarchy(blocks: &mut [Block], module: Option<&ModuleInfo>) {
    fn depth(
        i: usize,
        blocks: &[Block],
        cache: &mut BTreeMap<String, usize>,
        seen: &mut Vec<usize>,
    ) -> usize {
        if let Some(d) = cache.get(&blocks[i].meta) {
            return *d;
        }
        if seen.contains(&i) {
            return 0;
        }
        seen.push(i);
        let mut max = 0;
        let mut recursion = false;
        for name in ["for_each", "count"] {
            let Some(attr) = blocks[i].attr(name) else {
                continue;
            };
            recursion = true;
            let mut vars = Vec::new();
            attr.expr.variables(&mut vars);
            let refs: Vec<Ref> = vars.iter().map(|(r, s)| traversal_ref(r, s)).collect();
            for j in 0..blocks.len() {
                if refs.iter().any(|r| r.refers_to(&blocks[j].reference)) {
                    max = max.max(depth(j, blocks, cache, seen));
                }
            }
        }
        seen.pop();
        let d = max + recursion as usize;
        cache.insert(blocks[i].meta.clone(), d);
        d
    }
    let mut cache = BTreeMap::new();
    let keys: Vec<(usize, String)> = (0..blocks.len())
        .map(|i| {
            let local = &blocks[i].meta;
            let full = module.map_or_else(|| local.clone(), |m| format!("{}.{local}", m.full_name));
            (depth(i, blocks, &mut cache, &mut Vec::new()), full)
        })
        .collect();
    let mut order: Vec<usize> = (0..blocks.len()).collect();
    order.sort_by(|&a, &b| keys[a].cmp(&keys[b]));
    let sorted: Vec<Block> = order.iter().map(|&i| blocks[i].clone()).collect();
    blocks.clone_from_slice(&sorted);
}

fn instance_values(b: &Block, by_type: &BTreeMap<String, Value>, values: Value) -> Value {
    let name = &b.reference.name;
    match &b.reference.key {
        Key::Int(i) if b.attr("count").is_some() => {
            let mut list = match by_type.get(name) {
                Some(Value::Tuple(items)) => items.clone(),
                _ => Vec::new(),
            };
            let i = *i as usize;
            if list.len() <= i {
                list.resize(i + 1, Value::Unknown);
            }
            list[i] = values;
            Value::Tuple(list)
        }
        key @ (Key::Int(_) | Key::Str(_)) if b.attr("for_each").is_some() => {
            let mut instances = match by_type.get(name) {
                Some(Value::Object(m)) => m.clone(),
                _ => BTreeMap::new(),
            };
            let k = match key {
                Key::Int(i) => i.to_string(),
                Key::Str(s) => s.clone(),
                Key::None => unreachable!(),
            };
            instances.insert(k, values);
            Value::Object(instances)
        }
        _ => values,
    }
}

/// `Parser.EvaluateAll` for one root directory: the root module first, then every child.
pub(super) fn evaluate(src: &Source, root: &str) -> Option<Vec<Module>> {
    let mut eval = Evaluator::new(src, root, None, None, root)?;
    eval.evaluate_all()
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    fn run(files: &[(&str, &str)]) -> Vec<Module> {
        let parsed: BTreeMap<String, Rc<hcl::Body>> = files
            .iter()
            .map(|(p, s)| (p.to_string(), Rc::new(hcl::parse(s).unwrap())))
            .collect();
        let ids = Ids::new();
        let src = Source {
            files: &parsed,
            ids: &ids,
        };
        evaluate(&src, "m").unwrap()
    }

    #[test]
    fn evaluates_variables_locals_counts_and_modules() {
        let modules = run(&[
            (
                "m/main.tf",
                "variable \"n\" {\n  default = 2\n}\nlocals {\n  names = toset([\"a\", \"b\"])\n  tag = \"x-${var.n}\"\n}\nresource \"aws_s3_bucket\" \"b\" {\n  count = var.n\n  bucket = \"${local.tag}-${count.index}\"\n}\nresource \"aws_s3_bucket_acl\" \"a\" {\n  for_each = local.names\n  bucket = aws_s3_bucket.b[0].id\n  acl = each.value\n}\nmodule \"child\" {\n  source = \"./child\"\n  on = true\n}\n",
            ),
            (
                "m/child/main.tf",
                "variable \"on\" {}\nresource \"aws_ebs_volume\" \"v\" {\n  encrypted = var.on\n}\noutput \"enc\" {\n  value = aws_ebs_volume.v.encrypted\n}\n",
            ),
        ]);
        let root = &modules[0];
        let buckets: Vec<_> = root
            .blocks
            .iter()
            .filter(|b| b.type_label() == "aws_s3_bucket")
            .collect();
        assert_eq!(buckets.len(), 2);
        assert_eq!(buckets[1].meta, "aws_s3_bucket.b[1]");
        assert_eq!(
            buckets[1].value(buckets[1].attr("bucket").unwrap()),
            Value::str("x-2-1")
        );
        let acls: Vec<_> = root
            .blocks
            .iter()
            .filter(|b| b.type_label() == "aws_s3_bucket_acl")
            .collect();
        assert_eq!(
            acls.iter().map(|b| b.meta.as_str()).collect::<Vec<_>>(),
            ["aws_s3_bucket_acl.a[\"a\"]", "aws_s3_bucket_acl.a[\"b\"]"]
        );
        assert_eq!(
            acls[0].value(acls[0].attr("bucket").unwrap()),
            Value::str("x-2-0")
        );
        let volume = modules[1]
            .blocks
            .iter()
            .find(|b| b.type_label() == "aws_ebs_volume")
            .unwrap();
        assert_eq!(volume.root.as_ref(), "module.child");
        assert_eq!(
            volume.value(volume.attr("encrypted").unwrap()),
            Value::Bool(true)
        );
    }

    fn ty_json(t: &Ty) -> serde_json::Value {
        use serde_json::json;
        match t {
            Ty::Dynamic => json!("dynamic"),
            Ty::Bool => json!("bool"),
            Ty::Number => json!("number"),
            Ty::String => json!("string"),
            Ty::List(e) => json!(["list", ty_json(e)]),
            Ty::Set(e) => json!(["set", ty_json(e)]),
            Ty::Map(e) => json!(["map", ty_json(e)]),
            Ty::Tuple(es) => json!(["tuple", es.iter().map(ty_json).collect::<Vec<_>>()]),
            Ty::Object(m) => json!([
                "object",
                m.iter()
                    .map(|(k, v)| (k.clone(), ty_json(v)))
                    .collect::<serde_json::Map<_, _>>()
            ]),
        }
    }

    fn val_json(v: &Value) -> serde_json::Value {
        use serde_json::json;
        match v {
            Value::Unknown => json!(null),
            Value::Null(_) => json!(null),
            Value::Bool(b) => json!(b),
            Value::Number(n) => serde_json::from_str(&n.text()).unwrap(),
            Value::String(s) => json!(s),
            Value::List(_, i) | Value::Set(_, i) | Value::Tuple(i) => {
                i.iter().map(val_json).collect()
            }
            Value::Map(_, m) | Value::Object(m) => m
                .iter()
                .map(|(k, v)| (k.clone(), val_json(v)))
                .collect::<serde_json::Map<_, _>>()
                .into(),
        }
    }

    pub(in super::super) fn block_json(b: &Block) -> serde_json::Value {
        let attrs: Vec<_> = b
            .attrs
            .iter()
            .map(|a| {
                let v = b.value(a);
                let value = if v.wholly_known() {
                    serde_json::json!({"type": ty_json(&v.ty()), "value": val_json(&v)})
                } else {
                    serde_json::json!({"unknown": true})
                };
                serde_json::json!({"name": a.name, "start": a.start, "end": a.end, "ref": a.meta, "value": value})
            })
            .collect();
        serde_json::json!({"type": b.kind, "labels": b.labels, "ref": b.meta, "file": &*b.file, "start": b.start, "end": b.end,
            "expanded": b.expanded, "root": &*b.root, "attrs": attrs, "children": b.children.iter().map(block_json).collect::<Vec<_>>()})
    }

    /// Dump evaluated modules for the roots of a Go `tfdump` file.
    #[test]
    #[ignore]
    fn evaluation_matches_trivy() {
        let dir = std::path::PathBuf::from(std::env::var("PAIKATA_TF_DIR").unwrap());
        let dump: serde_json::Value = serde_json::from_slice(
            &std::fs::read(std::env::var("PAIKATA_TF_DUMP").unwrap()).unwrap(),
        )
        .unwrap();
        let paths: Vec<String> = serde_json::from_slice(
            &std::fs::read(std::env::var("PAIKATA_TF_PATHS").unwrap()).unwrap(),
        )
        .unwrap();
        let mut parsed = BTreeMap::new();
        let mut failed = Vec::new();
        for p in paths
            .iter()
            .filter(|p| p.ends_with(".tf") || p.ends_with(".tofu"))
        {
            match hcl::parse(&std::fs::read_to_string(dir.join(p)).unwrap()) {
                Some(body) => {
                    parsed.insert(p.clone(), Rc::new(body));
                }
                None => failed.push(p.clone()),
            }
        }
        let ids = Ids::new();
        let src = Source {
            files: &parsed,
            ids: &ids,
        };
        let mut roots = Vec::new();
        for r in dump["roots"].as_array().unwrap() {
            let root = r["root"].as_str().unwrap();
            let modules = evaluate(&src, root).map(|ms| {
                ms.iter()
                    .map(|m| serde_json::json!({"path": m.path, "blocks": m.blocks.iter().map(block_json).collect::<Vec<_>>()}))
                    .collect::<Vec<_>>()
            });
            roots.push(serde_json::json!({"root": root, "modules": modules}));
        }
        let out = serde_json::json!({"parse_failed": failed, "roots": roots});
        std::fs::write(
            std::env::var("PAIKATA_TF_OUT").unwrap(),
            serde_json::to_vec(&out).unwrap(),
        )
        .unwrap();
    }
}
