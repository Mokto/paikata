//! Trivy 0.77's Terraform adapters (`pkg/iac/adapters/terraform`), producing the compact
//! Rego state the native checks read. Only resource types and data sources the gate admits
//! can occur, so lookups of other types are omitted. When a value can't be reproduced
//! exactly, `unsure` marks the configuration for Trivy.

mod aws;
mod azure;
pub(super) mod cloudformation;
mod google;
mod other;

use super::eval::{Attr, Block, Module, Ref, traversal_ref};
use super::value::Value;
use serde_json::{Map, Value as J, json};
use std::{cell::Cell, rc::Rc};

thread_local! {
    static UNSURE: Cell<bool> = const { Cell::new(false) };
}

pub(super) fn unsure() {
    UNSURE.with(|u| u.set(true));
}

#[derive(Clone)]
pub(super) struct Meta {
    file: Rc<str>,
    start: u32,
    root: Rc<str>,
    managed: bool,
    unresolvable: bool,
}

impl Meta {
    pub fn none() -> Meta {
        Meta {
            file: "".into(),
            start: 0,
            root: "".into(),
            managed: false,
            unresolvable: false,
        }
    }

    pub fn of(b: &Block) -> Meta {
        Meta {
            file: b.file.clone(),
            start: b.start,
            root: b.root.clone(),
            managed: true,
            unresolvable: false,
        }
    }

    pub fn attr(b: &Block, a: &Attr) -> Meta {
        Meta {
            start: a.start,
            ..Meta::of(b)
        }
    }

    fn unresolved(mut self) -> Meta {
        self.unresolvable = true;
        self
    }

    pub fn json(&self) -> J {
        json!({
            "filepath": &*self.file,
            "managed": self.managed,
            "resource": &*self.root,
            "startline": self.start,
            "unresolvable": self.unresolvable,
        })
    }

    pub fn val(&self, v: impl Into<J>) -> J {
        let mut m = self.json();
        m["value"] = v.into();
        m
    }

    /// A struct with this metadata. `J::Null` fields are omitted, like zero values in Go.
    pub fn obj(&self, fields: impl IntoIterator<Item = (&'static str, J)>) -> J {
        let mut m = Map::new();
        m.insert("__defsec_metadata".into(), self.json());
        for (k, v) in fields {
            if !v.is_null() {
                m.insert(k.into(), v);
            }
        }
        J::Object(m)
    }
}

/// `nil` slices are omitted from the state; empty non-nil slices are kept.
pub(super) fn list(items: Vec<J>) -> J {
    if items.is_empty() {
        J::Null
    } else {
        J::Array(items)
    }
}

// ---- attribute conversions (terraform/attribute.go) ----

fn is_bool(v: &Value) -> bool {
    match v {
        Value::Bool(_) | Value::Number(_) => true,
        Value::String(s) => {
            let s = s.trim_matches('"');
            s.eq_ignore_ascii_case("true") || s.eq_ignore_ascii_case("false")
        }
        _ => false,
    }
}

pub(super) fn is_true(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::String(s) => s.trim_matches('"').eq_ignore_ascii_case("true"),
        Value::Number(n) => n.get() > 0.0,
        _ => false,
    }
}

fn parse_float(s: &str) -> Option<f64> {
    // strconv.ParseFloat also accepts hex, infinities and underscores; leave those to Trivy.
    let plain = !s.is_empty()
        && s.bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'.' | b'-' | b'+' | b'e' | b'E'));
    if !plain {
        if s.bytes().any(|c| c.is_ascii_digit())
            || s.to_ascii_lowercase().contains("inf")
            || s.to_ascii_lowercase().contains("nan")
        {
            unsure();
        }
        return None;
    }
    s.parse().ok()
}

pub(super) fn is_number(v: &Value) -> bool {
    match v {
        Value::Number(_) => true,
        Value::String(s) => parse_float(s).is_some(),
        _ => false,
    }
}

pub(super) fn as_number(v: &Value) -> f64 {
    match v {
        Value::Number(n) => n.get(),
        Value::String(s) => parse_float(s).unwrap_or(0.0),
        _ => 0.0,
    }
}

/// A resolvable value: known and not null.
pub(super) fn resolved(b: &Block, a: &Attr) -> Option<Value> {
    Some(b.value(a)).filter(Value::known)
}

pub(super) fn string(b: &Block, name: &str, def: &str) -> J {
    string_of(b, b.attr(name), b, def)
}

/// `AsStringValueOrDefault` for an attribute of `owner`, defaulting to `parent`.
pub(super) fn string_of(owner: &Block, a: Option<&Attr>, parent: &Block, def: &str) -> J {
    let Some(a) = a else {
        return Meta::of(parent).val(def);
    };
    match resolved(owner, a) {
        Some(Value::String(s)) => Meta::attr(owner, a).val(s),
        _ => Meta::attr(owner, a).unresolved().val(""),
    }
}

pub(super) fn boolean(b: &Block, name: &str, def: bool) -> J {
    bool_of(b, b.attr(name), b, def)
}

pub(super) fn bool_of(owner: &Block, a: Option<&Attr>, parent: &Block, def: bool) -> J {
    let Some(a) = a else {
        return Meta::of(parent).val(def);
    };
    match resolved(owner, a) {
        Some(v) if is_bool(&v) => Meta::attr(owner, a).val(is_true(&v)),
        _ => Meta::attr(owner, a).unresolved().val(false),
    }
}

pub(super) fn int(b: &Block, name: &str, def: i64) -> J {
    int_of(b, b.attr(name), b, def)
}

pub(super) fn int_of(owner: &Block, a: Option<&Attr>, parent: &Block, def: i64) -> J {
    let Some(a) = a else {
        return Meta::of(parent).val(def);
    };
    match resolved(owner, a) {
        Some(v) if is_number(&v) => Meta::attr(owner, a).val(as_number(&v) as i64),
        _ => Meta::attr(owner, a).unresolved().val(0),
    }
}

fn value_to_string(v: &Value, meta: &Meta) -> J {
    match v {
        Value::String(s) => meta.val(s.as_str()),
        Value::Number(_) | Value::Bool(_) => meta.val(v.as_string().unwrap_or_default()),
        _ => meta.clone().unresolved().val(""),
    }
}

fn values_to_strings(v: &Value, meta: &Meta) -> Vec<J> {
    match v {
        Value::Unknown | Value::Null(_) => vec![meta.clone().unresolved().val("")],
        Value::List(_, items) | Value::Tuple(items) | Value::Set(_, items) => {
            items.iter().map(|i| value_to_string(i, meta)).collect()
        }
        _ => Vec::new(),
    }
}

/// `AsStringValues`.
pub(super) fn strings_of(owner: &Block, a: &Attr) -> Vec<J> {
    use super::hcl::Expr;
    let meta = Meta::attr(owner, a);
    match &a.expr {
        Expr::Tuple(items) => items
            .iter()
            .map(|e| value_to_string(&owner.eval(e), &meta))
            .collect(),
        Expr::Template(parts) => parts
            .iter()
            .map(|e| value_to_string(&owner.eval(e), &meta))
            .collect(),
        Expr::Scope(root, _) if root == "data" => vec![meta.unresolved().val("")],
        e => values_to_strings(&owner.eval(e), &meta),
    }
}

/// `AsStringValueSliceOrEmpty`.
pub(super) fn strings(b: &Block, name: &str) -> Vec<J> {
    b.attr(name).map(|a| strings_of(b, a)).unwrap_or_default()
}

/// `AsMapValue`: string entries only.
pub(super) fn map_of(b: &Block, a: &Attr) -> J {
    match resolved(b, a) {
        Some(Value::Map(_, m) | Value::Object(m)) => {
            let entries: Map<String, J> = m
                .into_iter()
                .filter_map(|(k, v)| match v {
                    Value::String(s) => Some((k, J::String(s))),
                    _ => None,
                })
                .collect();
            Meta::attr(b, a).val(J::Object(entries))
        }
        // An empty `MapValue{}` is a zero value and omitted.
        _ => J::Null,
    }
}

/// `Attribute.Equals` with a string, as adapters use it; a missing attribute is not equal.
pub(super) fn equals(b: &Block, name: &str, want: &str) -> bool {
    match b.attr(name).and_then(|a| resolved(b, a)) {
        Some(Value::String(s)) => s.eq_ignore_ascii_case(want),
        _ => false,
    }
}

/// `Attribute.IsTrue`; a missing or unknown attribute is false.
pub(super) fn attr_true(b: &Block, name: &str) -> bool {
    b.attr(name)
        .and_then(|a| resolved(b, a))
        .is_some_and(|v| is_true(&v))
}

/// `Block.FullName`.
pub(super) fn full_name(b: &Block) -> String {
    match &b.module {
        Some(m) => format!("{}.{}", m.full_name, b.meta),
        None => b.meta.clone(),
    }
}

/// Go's `base64.StdEncoding.DecodeString`: padding required, CR and LF ignored, trailing bits
/// allowed.
pub(super) fn go_base64(text: &str) -> Option<Vec<u8>> {
    use base64::{
        Engine,
        engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
    };
    const GO: GeneralPurpose = GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(DecodePaddingMode::RequireCanonical),
    );
    let clean: String = text.chars().filter(|c| *c != '\r' && *c != '\n').collect();
    GO.decode(clean).ok()
}

// ---- references (terraform/module.go, modules.go) ----

pub(super) fn references(a: &Attr) -> Vec<Ref> {
    let mut vars = Vec::new();
    a.expr.variables(&mut vars);
    vars.iter()
        .map(|(root, steps)| traversal_ref(root, steps))
        .collect()
}

pub(super) fn references_block(a: &Attr, b: &Block) -> bool {
    references(a).iter().any(|r| r.refers_to(&b.reference))
}

pub(super) struct Modules<'a>(pub &'a [Module]);

impl<'a> Modules<'a> {
    pub fn blocks(&self) -> impl Iterator<Item = &'a Block> {
        self.0.iter().flat_map(|m| &m.blocks)
    }

    pub fn resources(&self, typ: &'a str) -> impl Iterator<Item = &'a Block> + 'a {
        self.0
            .iter()
            .flat_map(|m| &m.blocks)
            .filter(move |b| b.kind == "resource" && b.type_label() == typ)
    }

    pub fn datas(&self, typ: &'a str) -> impl Iterator<Item = &'a Block> + 'a {
        self.0
            .iter()
            .flat_map(|m| &m.blocks)
            .filter(move |b| b.kind == "data" && b.type_label() == typ)
    }

    /// `Module.GetReferencedBlock` within one module.
    pub fn referenced_in(module: &'a Module, a: &Attr, parent: &Block) -> Option<&'a Block> {
        for r in references(a) {
            if r.typ == "each"
                && let Some(each) = parent.attr("for_each")
                && let Some(b) = Self::referenced_in(module, each, parent)
            {
                return Some(b);
            }
            for b in &module.blocks {
                if r.refers_to(&b.reference) {
                    return Some(b);
                }
                let mut keyed = r.clone();
                keyed.key = parent.reference.key.clone();
                if !matches!(keyed.key, super::eval::Key::None) && keyed.refers_to(&b.reference) {
                    return Some(b);
                }
            }
        }
        None
    }

    /// `Modules.GetReferencedBlock`: prefer a match in the parent's own module.
    pub fn referenced(&self, a: &Attr, parent: &Block) -> Option<&'a Block> {
        let mut best: Option<&'a Block> = None;
        for m in self.0 {
            if let Some(b) = Self::referenced_in(m, a, parent) {
                let same = match (&b.module, &parent.module) {
                    (Some(x), Some(y)) => Rc::ptr_eq(x, y),
                    (None, None) => true,
                    _ => false,
                };
                if best.is_none() || same {
                    best = Some(b);
                }
            }
        }
        best
    }

    /// `GetReferencingResources`, including duplicates from `each` references.
    pub fn referencing(&self, original: &Block, label: &'a str, attr: &str) -> Vec<&'a Block> {
        let mut out = Vec::new();
        for b in self.resources(label) {
            let Some(a) = b.attr(attr) else { continue };
            if references_block(a, original) {
                out.push(b);
                continue;
            }
            for r in references(a) {
                if r.typ == "each"
                    && b.attr("for_each")
                        .is_some_and(|fe| references_block(fe, original))
                {
                    out.push(b);
                }
            }
        }
        out
    }

    pub fn by_id(&self, id: &str) -> Option<&'a Block> {
        self.blocks().find(|b| b.id == id)
    }
}

/// `IsResourceBlockReference`.
pub(super) fn is_reference_to(a: &Attr, typ: &str) -> bool {
    matches!(&a.expr, super::hcl::Expr::Scope(root, _) if root == typ)
}

/// Orphan tracking (`GetChildResourceIDMapByType`), in block order.
pub(super) struct Orphans<'a> {
    blocks: Vec<(&'a Block, bool)>,
}

impl<'a> Orphans<'a> {
    pub fn new(modules: &Modules<'a>, types: &[&'a str]) -> Orphans<'a> {
        Orphans {
            blocks: types
                .iter()
                .flat_map(|t| modules.resources(t))
                .map(|b| (b, false))
                .collect(),
        }
    }

    pub fn resolve(&mut self, id: &str) {
        for (b, done) in &mut self.blocks {
            if b.id == id {
                *done = true;
            }
        }
    }

    pub fn orphans(&self) -> impl Iterator<Item = &'a Block> + '_ {
        self.blocks.iter().filter(|(_, d)| !d).map(|(b, _)| *b)
    }
}

// ---- state ----

static SQUEALER: std::sync::LazyLock<Vec<regex::Regex>> = std::sync::LazyLock::new(|| {
    serde_json::from_str::<Vec<String>>(include_str!("squealer.json"))
        .expect("squealer rules")
        .iter()
        .map(|r| go(r))
        .collect()
});

fn transgression(text: &str) -> bool {
    SQUEALER.iter().any(|r| r.is_match(text))
}

/// The decoder's `compact`: bound the state and replace secrets with booleans.
fn compact(data: &mut J, budget: &mut i64) -> bool {
    *budget -= 1;
    if *budget < 0 {
        return false;
    }
    match data {
        J::Array(items) => items.iter_mut().all(|i| compact(i, budget)),
        J::Object(m) => {
            if m.contains_key("startline") {
                return true;
            }
            let named = m.contains_key("name") && !m.contains_key("__defsec_metadata");
            for (key, item) in m.iter_mut() {
                if key == "userdata" || key == "customdata" || key == "value" && named {
                    let Some(text) = item.get("value").and_then(J::as_str) else {
                        return false;
                    };
                    if text.len() > 65536 {
                        return false;
                    }
                    let found = !text.is_empty() && transgression(text);
                    item["value"] = J::Bool(found);
                }
                if matches!(key.as_str(), "plaintextvalue" | "adminpassword" | "rawkey")
                    && item.get("value").is_some_and(|v| v != "")
                {
                    item["value"] = "present".into();
                }
                if !compact(item, budget) {
                    return false;
                }
            }
            true
        }
        _ => true,
    }
}

/// `adapter.Adapt(modules).ToRego()` followed by `compact`. A state Rust can't reproduce
/// exactly is `unsupported`; one exceeding the budget or a secret-scan limit is `limit`.
pub(super) fn state(modules: &[Module], budget: &mut i64) -> Result<J, &'static str> {
    UNSURE.with(|u| u.set(false));
    let m = Modules(modules);
    let mut state = json!({
        "aws": aws::adapt(&m),
        "azure": azure::adapt(&m),
        "google": google::adapt(&m),
    });
    other::adapt(&m, &mut state);
    if UNSURE.with(|u| u.replace(false)) {
        return Err("unsupported");
    }
    if compact(&mut state, budget) {
        Ok(state)
    } else {
        Err("limit")
    }
}

/// Go's RE2 `\s`, `\d` and `\w` are ASCII-only, and `\s` excludes `\v`.
fn go(pattern: &str) -> regex::Regex {
    regex::Regex::new(
        &pattern
            .replace(r"\s", r"[\t\n\x0C\r ]")
            .replace(r"\d", "[0-9]")
            .replace(r"\w", "[0-9A-Za-z_]"),
    )
    .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore]
    fn squealer_matches_go() {
        let inputs: Vec<String> = serde_json::from_slice(
            &std::fs::read(std::env::var("PAIKATA_SQ_INPUTS").unwrap()).unwrap(),
        )
        .unwrap();
        let go: Vec<bool> = serde_json::from_slice(
            &std::fs::read(std::env::var("PAIKATA_SQ_ORACLE").unwrap()).unwrap(),
        )
        .unwrap();
        let mut diff = 0;
        for (text, want) in inputs.iter().zip(go) {
            if transgression(text) != want {
                diff += 1;
                println!("DIFF go={want} {:?}", &text[..text.len().min(120)]);
            }
        }
        println!("{} inputs, {diff} differ", inputs.len());
    }

    #[test]
    fn squealer_rules_compile_and_match() {
        assert!(transgression(
            "export AWS_ACCESS_KEY_ID=AKIAABCDEFGHIJKLMNOP"
        ));
        assert!(transgression("password: hunter2!"));
        assert!(!transgression("#!/bin/sh\necho hello\n"));
    }
}
