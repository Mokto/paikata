//! The part of go-cty that Trivy's native Terraform subset reaches. Anything whose exact
//! cty result is uncertain becomes `Unknown`, which sends the configuration to Trivy.

use std::collections::BTreeMap;

/// A number that both f64 and cty's 512-bit floats print identically: at most 15
/// significant digits, so integers are exact up to 10^15.
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd)]
pub(super) struct Number(f64);

impl Number {
    pub fn parse(text: &str) -> Option<Number> {
        let mantissa = text.split(['e', 'E']).next()?;
        let digits = mantissa.trim_start_matches(['+', '-']).replace('.', "");
        let significant = digits.trim_start_matches('0').trim_end_matches('0');
        if significant.len() > 15 {
            return None;
        }
        let f: f64 = text.parse().ok()?;
        (f.is_finite() && f.abs() < 1e15).then_some(Number(if f == 0.0 { 0.0 } else { f }))
    }

    pub fn neg(self) -> Number {
        Number(-self.0 + 0.0)
    }

    pub fn int(i: i64) -> Number {
        Number(i as f64)
    }

    pub fn get(self) -> f64 {
        self.0
    }

    pub fn as_int(self) -> Option<i64> {
        (self.0.fract() == 0.0).then_some(self.0 as i64)
    }

    /// `big.Float.Text('f', -1)`.
    pub fn text(self) -> String {
        format!("{}", self.0)
    }

    fn checked(f: f64) -> Option<Number> {
        (f.fract() == 0.0 && f.abs() < 1e15).then_some(Number(f + 0.0))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Ty {
    Dynamic,
    Bool,
    Number,
    String,
    List(Box<Ty>),
    Set(Box<Ty>),
    Map(Box<Ty>),
    Tuple(Vec<Ty>),
    Object(BTreeMap<String, Ty>),
}

impl Ty {
    fn primitive(&self) -> bool {
        matches!(self, Ty::Bool | Ty::Number | Ty::String)
    }

    pub fn has_dynamic(&self) -> bool {
        match self {
            Ty::Dynamic => true,
            Ty::List(e) | Ty::Set(e) | Ty::Map(e) => e.has_dynamic(),
            Ty::Tuple(es) => es.iter().any(Ty::has_dynamic),
            Ty::Object(attrs) => attrs.values().any(Ty::has_dynamic),
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Value {
    Unknown,
    Null(Ty),
    Bool(bool),
    Number(Number),
    String(String),
    List(Ty, Vec<Value>),
    Set(Ty, Vec<Value>),
    Map(Ty, BTreeMap<String, Value>),
    Tuple(Vec<Value>),
    Object(BTreeMap<String, Value>),
}

pub(super) const NULL: Value = Value::Null(Ty::Dynamic);

impl Value {
    pub fn str(s: impl Into<String>) -> Value {
        Value::String(s.into())
    }

    pub fn ty(&self) -> Ty {
        match self {
            Value::Unknown => Ty::Dynamic,
            Value::Null(t) => t.clone(),
            Value::Bool(_) => Ty::Bool,
            Value::Number(_) => Ty::Number,
            Value::String(_) => Ty::String,
            Value::List(t, _) => Ty::List(Box::new(t.clone())),
            Value::Set(t, _) => Ty::Set(Box::new(t.clone())),
            Value::Map(t, _) => Ty::Map(Box::new(t.clone())),
            Value::Tuple(items) => Ty::Tuple(items.iter().map(Value::ty).collect()),
            Value::Object(attrs) => {
                Ty::Object(attrs.iter().map(|(k, v)| (k.clone(), v.ty())).collect())
            }
        }
    }

    pub fn known(&self) -> bool {
        !matches!(self, Value::Unknown)
    }

    pub fn null(&self) -> bool {
        matches!(self, Value::Null(_))
    }

    pub fn wholly_known(&self) -> bool {
        match self {
            Value::Unknown => false,
            Value::List(_, v) | Value::Set(_, v) | Value::Tuple(v) => {
                v.iter().all(Value::wholly_known)
            }
            Value::Map(_, m) | Value::Object(m) => m.values().all(Value::wholly_known),
            _ => true,
        }
    }

    /// Elements in cty iteration order, with their keys.
    pub fn elements(&self) -> Option<Vec<(Value, &Value)>> {
        Some(match self {
            Value::List(_, v) | Value::Tuple(v) => v
                .iter()
                .enumerate()
                .map(|(i, v)| (Value::Number(Number::int(i as i64)), v))
                .collect(),
            Value::Set(_, v) => v.iter().map(|v| (v.clone(), v)).collect(),
            Value::Map(_, m) | Value::Object(m) => {
                m.iter().map(|(k, v)| (Value::str(k.clone()), v)).collect()
            }
            _ => return None,
        })
    }

    pub fn len(&self) -> Option<usize> {
        match self {
            Value::List(_, v) | Value::Set(_, v) | Value::Tuple(v) => Some(v.len()),
            Value::Map(_, m) | Value::Object(m) => Some(m.len()),
            _ => None,
        }
    }

    /// `cty.Value.Equals` for known values; `None` when cty would answer unknown.
    pub fn equals(&self, other: &Value) -> Option<bool> {
        if !self.known() || !other.known() {
            return None;
        }
        if self.null() || other.null() {
            return Some(self.null() && other.null());
        }
        if self.ty() != other.ty() {
            return Some(false);
        }
        let all = |a: &[Value], b: &[Value]| -> Option<bool> {
            let mut out = true;
            for (x, y) in a.iter().zip(b) {
                out &= x.equals(y)?;
            }
            Some(out && a.len() == b.len())
        };
        Some(match (self, other) {
            (Value::List(_, a), Value::List(_, b))
            | (Value::Set(_, a), Value::Set(_, b))
            | (Value::Tuple(a), Value::Tuple(b)) => all(a, b)?,
            (Value::Map(_, a), Value::Map(_, b)) | (Value::Object(a), Value::Object(b)) => {
                a.keys().eq(b.keys()) && {
                    let a: Vec<_> = a.values().cloned().collect();
                    let b: Vec<_> = b.values().cloned().collect();
                    all(&a, &b)?
                }
            }
            _ => self == other,
        })
    }

    /// The primitive string form cty converts to, if any.
    pub fn as_string(&self) -> Option<String> {
        match self {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.text()),
            Value::Bool(b) => Some(b.to_string()),
            _ => None,
        }
    }
}

fn set_of(ty: Ty, mut items: Vec<Value>) -> Option<Value> {
    // cty orders strings and numbers in sets; other element types are left to Trivy.
    match ty {
        Ty::String => {
            items.sort_by(|a, b| match (a, b) {
                (Value::String(a), Value::String(b)) => a.cmp(b),
                _ => std::cmp::Ordering::Equal,
            });
        }
        Ty::Number => items.sort_by(|a, b| match (a, b) {
            (Value::Number(a), Value::Number(b)) => a.partial_cmp(b).unwrap(),
            _ => std::cmp::Ordering::Equal,
        }),
        Ty::Bool => items.sort_by_key(|v| matches!(v, Value::Bool(true))),
        _ => return None,
    }
    if items.iter().any(|v| !v.known() || v.null()) {
        return None;
    }
    items.dedup();
    Some(Value::Set(ty, items))
}

/// `convert.UnifyUnsafe`, limited to identical types and primitive mixes.
pub(super) fn unify(types: &[Ty]) -> Option<Ty> {
    let first = types.first()?;
    if types.iter().all(|t| t == first) {
        return Some(first.clone());
    }
    let concrete: Vec<_> = types.iter().filter(|t| **t != Ty::Dynamic).collect();
    if concrete.len() != types.len() {
        return None;
    }
    if concrete.iter().all(|t| t.primitive()) {
        // Mixed primitives unify to string; number and bool alone do not.
        return concrete.contains(&&Ty::String).then_some(Ty::String);
    }
    None
}

/// `convert.Convert`. `None` covers both conversion errors and results not reproduced here.
pub(super) fn convert(value: &Value, want: &Ty) -> Option<Value> {
    let have = value.ty();
    if have == *want || *want == Ty::Dynamic {
        return Some(value.clone());
    }
    match value {
        Value::Unknown => return Some(Value::Unknown),
        Value::Null(_) => return (!want.has_dynamic()).then(|| Value::Null(want.clone())),
        _ => {}
    }
    match (value, want) {
        (Value::Number(n), Ty::String) => Some(Value::String(n.text())),
        (Value::Bool(b), Ty::String) => Some(Value::String(b.to_string())),
        (Value::String(s), Ty::Number) => {
            // cty accepts decimal text only; keep to plain forms.
            let plain = !s.is_empty()
                && s.bytes()
                    .all(|c| c.is_ascii_digit() || matches!(c, b'.' | b'-'))
                && !s.starts_with('.')
                && !s.ends_with('.');
            plain.then(|| Number::parse(s)).flatten().map(Value::Number)
        }
        (Value::String(s), Ty::Bool) => match s.as_str() {
            "true" => Some(Value::Bool(true)),
            "false" => Some(Value::Bool(false)),
            _ => None,
        },
        (
            Value::List(_, items) | Value::Set(_, items) | Value::Tuple(items),
            Ty::List(e) | Ty::Set(e),
        ) => {
            let elem = match **e {
                Ty::Dynamic => {
                    if items.is_empty() {
                        match value {
                            Value::List(t, _) | Value::Set(t, _) => t.clone(),
                            _ => Ty::Dynamic,
                        }
                    } else {
                        unify(&items.iter().map(Value::ty).collect::<Vec<_>>())?
                    }
                }
                ref t => t.clone(),
            };
            if elem.has_dynamic() && !items.is_empty() {
                return None;
            }
            let items = items
                .iter()
                .map(|v| convert(v, &elem))
                .collect::<Option<Vec<_>>>()?;
            if items.iter().any(|v| !v.known()) {
                return None;
            }
            match want {
                Ty::List(_) => {
                    if matches!(value, Value::Set(..))
                        && !matches!(elem, Ty::String | Ty::Number | Ty::Bool)
                    {
                        return None;
                    }
                    Some(Value::List(elem, items))
                }
                _ => set_of(elem, items),
            }
        }
        (Value::Map(_, attrs) | Value::Object(attrs), Ty::Map(e)) => {
            let elem = match **e {
                Ty::Dynamic => {
                    if attrs.is_empty() {
                        match value {
                            Value::Map(t, _) => t.clone(),
                            _ => Ty::Dynamic,
                        }
                    } else {
                        unify(&attrs.values().map(Value::ty).collect::<Vec<_>>())?
                    }
                }
                ref t => t.clone(),
            };
            if elem.has_dynamic() && !attrs.is_empty() {
                return None;
            }
            let attrs = attrs
                .iter()
                .map(|(k, v)| Some((k.clone(), convert(v, &elem)?)))
                .collect::<Option<BTreeMap<_, _>>>()?;
            if attrs.values().any(|v| !v.known()) {
                return None;
            }
            Some(Value::Map(elem, attrs))
        }
        (Value::Map(_, attrs) | Value::Object(attrs), Ty::Object(want)) => {
            // Extra attributes are dropped; every wanted attribute must be present.
            let mut out = BTreeMap::new();
            for (k, t) in want {
                out.insert(k.clone(), convert(attrs.get(k)?, t)?);
            }
            Some(Value::Object(out))
        }
        (Value::Tuple(items) | Value::List(_, items), Ty::Tuple(want))
            if items.len() == want.len() =>
        {
            Some(Value::Tuple(
                items
                    .iter()
                    .zip(want)
                    .map(|(v, t)| convert(v, t))
                    .collect::<Option<_>>()?,
            ))
        }
        _ => None,
    }
}

/// Go's `encoding/json` string encoding, which escapes HTML characters.
pub(super) fn json_string(s: &str, out: &mut String) -> Option<()> {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if (c as u32) < 0x20 => return None,
            c => out.push(c),
        }
    }
    out.push('"');
    Some(())
}

/// cty's JSON marshalling, as `jsonencode` produces it.
pub(super) fn json(value: &Value, out: &mut String) -> Option<()> {
    match value {
        Value::Unknown => return None,
        Value::Null(_) => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.text()),
        Value::String(s) => json_string(s, out)?,
        Value::List(_, items) | Value::Set(_, items) | Value::Tuple(items) => {
            out.push('[');
            for (i, v) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                json(v, out)?;
            }
            out.push(']');
        }
        Value::Map(_, attrs) | Value::Object(attrs) => {
            out.push('{');
            for (i, (k, v)) in attrs.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                json_string(k, out)?;
                out.push(':');
                json(v, out)?;
            }
            out.push('}');
        }
    }
    Some(())
}

/// Go's `%q` for the printable ASCII keys Trivy writes into references.
pub(super) fn go_quote(s: &str) -> Option<String> {
    if !s.bytes().all(|c| (0x20..0x7f).contains(&c)) {
        return None;
    }
    Some(format!(
        "\"{}\"",
        s.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

pub(super) fn arithmetic(op: super::hcl::Op, a: Number, b: Number) -> Option<Number> {
    use super::hcl::Op;
    let (x, y) = (a.as_int()?, b.as_int()?);
    let r = match op {
        Op::Add => x.checked_add(y)?,
        Op::Sub => x.checked_sub(y)?,
        Op::Mul => x.checked_mul(y)?,
        Op::Div => {
            if y == 0 || x % y != 0 {
                return None;
            }
            x / y
        }
        Op::Mod => {
            if y <= 0 || x < 0 {
                return None;
            }
            x % y
        }
        _ => return None,
    };
    Number::checked(r as f64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cty_conversion_and_encoding() {
        let tuple = Value::Tuple(vec![
            Value::str("b"),
            Value::Number(Number::int(1)),
            Value::str("b"),
        ]);
        assert_eq!(
            convert(&tuple, &Ty::Set(Box::new(Ty::Dynamic))),
            Some(Value::Set(
                Ty::String,
                vec![Value::str("1"), Value::str("b")]
            ))
        );
        assert_eq!(
            convert(&Value::str("12"), &Ty::Number),
            Some(Value::Number(Number::int(12)))
        );
        assert_eq!(convert(&Value::str("yes"), &Ty::Bool), None);
        let mut out = String::new();
        let obj = Value::Object(BTreeMap::from([
            ("b".into(), Value::str("<&>")),
            ("a".into(), Value::Number(Number::parse("1.50").unwrap())),
        ]));
        json(&obj, &mut out).unwrap();
        assert_eq!(out, r#"{"a":1.5,"b":"\u003c\u0026\u003e"}"#);
        assert_eq!(Number::parse("1234567890123456"), None);
        assert_eq!(
            Value::str("1").equals(&Value::Number(Number::int(1))),
            Some(false)
        );
    }
}
