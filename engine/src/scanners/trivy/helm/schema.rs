//! Proves that values satisfy a chart's JSON schema. Unknown keywords, formats and remote references
//! are left to Trivy.
use super::{Run, Stop, exec::pattern, value::V};
use serde_json::Value;

struct Schema<'a> {
    root: &'a Value,
    /// Draft 7 ignores the keywords next to `$ref`.
    old: bool,
    steps: usize,
}

pub(super) fn valid(source: &str, values: &V) -> Run<bool> {
    let root: Value = serde_json::from_str(source).map_err(|_| Stop::Unsure)?;
    let draft = root["$schema"].as_str().ok_or(Stop::Unsure)?;
    let draft = draft
        .trim_end_matches('#')
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    let old = match draft {
        "json-schema.org/draft-07/schema" => true,
        "json-schema.org/draft/2020-12/schema" => false,
        _ => return Err(Stop::Unsure),
    };
    let mut schema = Schema {
        root: &root,
        old,
        steps: 200_000,
    };
    // Go checks the whole schema first, even the parts that no value reaches.
    schema.well_formed(&root, 0, true)?;
    schema.accepts(&root, values, 0)
}

fn equal(a: &Value, b: &V) -> bool {
    match (a, b) {
        (Value::Null, V::None | V::Null) => true,
        (Value::Bool(a), V::Bool(b)) => a == b,
        (Value::Number(a), V::Float(b)) => a.as_f64() == Some(*b),
        (Value::String(a), V::Str(b)) => **a == **b,
        (Value::Array(a), V::List(b)) => {
            a.len() == b.len() && a.iter().zip(b.iter()).all(|(a, b)| equal(a, b))
        }
        (Value::Object(a), V::Map(b)) => {
            let b = b.borrow();
            a.len() == b.len() && a.iter().all(|(k, a)| b.get(k).is_some_and(|b| equal(a, b)))
        }
        _ => false,
    }
}

fn same(a: &V, b: &V) -> bool {
    match (a, b) {
        (V::Float(a), V::Float(b)) => a == b,
        (V::Str(a), V::Str(b)) => a == b,
        (V::Bool(a), V::Bool(b)) => a == b,
        (V::Null, V::Null) => true,
        (V::List(a), V::List(b)) => {
            a.len() == b.len() && a.iter().zip(b.iter()).all(|(a, b)| same(a, b))
        }
        (V::Map(a), V::Map(b)) => {
            let (a, b) = (a.borrow(), b.borrow());
            a.len() == b.len() && a.iter().all(|(k, a)| b.get(k).is_some_and(|b| same(a, b)))
        }
        _ => false,
    }
}

impl<'a> Schema<'a> {
    fn well_formed(&mut self, schema: &Value, depth: usize, root: bool) -> Run<()> {
        self.steps = self.steps.checked_sub(1).ok_or(Stop::Unsure)?;
        if depth > 32 {
            return Err(Stop::Unsure);
        }
        let map = match schema {
            Value::Bool(_) => return Ok(()),
            Value::Object(map) => map,
            _ => return Err(Stop::Unsure),
        };
        let reference = map.contains_key("$ref");
        for (key, value) in map {
            let ok = match key.as_str() {
                "$schema" => root,
                "title" | "description" | "$comment" => value.is_string(),
                "default" | "const" => true,
                "deprecated" | "uniqueItems" => value.is_boolean(),
                "examples" => value.is_array(),
                "enum" => value.as_array().is_some_and(|l| !l.is_empty()),
                "type" => {
                    let known = |v: &Value| {
                        v.as_str().is_some_and(|t| {
                            matches!(
                                t,
                                "null"
                                    | "boolean"
                                    | "object"
                                    | "array"
                                    | "number"
                                    | "string"
                                    | "integer"
                            )
                        })
                    };
                    known(value)
                        || value.as_array().is_some_and(|l| {
                            !l.is_empty()
                                && l.iter().all(known)
                                && (1..l.len()).all(|i| !l[..i].contains(&l[i]))
                        })
                }
                "required" => value.as_array().is_some_and(|l| {
                    l.iter().all(Value::is_string) && (1..l.len()).all(|i| !l[..i].contains(&l[i]))
                }),
                "minimum" | "maximum" | "exclusiveMinimum" | "exclusiveMaximum" => {
                    value.is_number()
                }
                "minLength" | "maxLength" | "minItems" | "maxItems" | "minProperties"
                | "maxProperties" => value.is_u64(),
                "pattern" => {
                    pattern(value.as_str().ok_or(Stop::Unsure)?)?;
                    true
                }
                "$ref" => {
                    self.target(value)?;
                    true
                }
                "properties" | "definitions" | "$defs" => {
                    // Draft 7 doesn't know `$defs`, so Go wouldn't check it.
                    if key == "$defs" && self.old {
                        return Err(Stop::Unsure);
                    }
                    for schema in value.as_object().ok_or(Stop::Unsure)?.values() {
                        self.well_formed(schema, depth + 1, false)?;
                    }
                    true
                }
                "additionalProperties" | "items" | "not" | "if" | "then" | "else" => {
                    self.well_formed(value, depth + 1, false)?;
                    true
                }
                "anyOf" | "allOf" | "oneOf" => {
                    let all = value.as_array().ok_or(Stop::Unsure)?;
                    for schema in all {
                        self.well_formed(schema, depth + 1, false)?;
                    }
                    !all.is_empty()
                }
                _ => false,
            };
            let note = matches!(key.as_str(), "$ref" | "title" | "description" | "$comment")
                || key == "default";
            if !ok || reference && self.old && !note {
                return Err(Stop::Unsure);
            }
        }
        Ok(())
    }

    fn target(&self, reference: &Value) -> Run<&'a Value> {
        let path = reference.as_str().ok_or(Stop::Unsure)?;
        let name = path
            .strip_prefix("#/definitions/")
            .or_else(|| path.strip_prefix("#/$defs/"))
            .filter(|n| {
                n.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            })
            .ok_or(Stop::Unsure)?;
        let group = if path.starts_with("#/$defs/") {
            "$defs"
        } else {
            "definitions"
        };
        self.root[group].get(name).ok_or(Stop::Unsure)
    }

    fn accepts(&mut self, schema: &Value, value: &V, depth: usize) -> Run<bool> {
        self.steps = self.steps.checked_sub(1).ok_or(Stop::Unsure)?;
        if depth > 64 {
            return Err(Stop::Unsure);
        }
        let map = match schema {
            Value::Bool(b) => return Ok(*b),
            Value::Object(map) => map,
            _ => return Err(Stop::Unsure),
        };
        for (key, rule) in map {
            let limit = || rule.as_f64().unwrap_or(f64::NAN);
            let count = || rule.as_u64().unwrap_or(u64::MAX) as usize;
            let ok = match (key.as_str(), value) {
                ("$ref", _) => {
                    let target = self.target(rule)?;
                    self.accepts(target, value, depth + 1)?
                }
                ("type", _) => {
                    let is = |name: &Value| {
                        matches!(
                            (name.as_str().unwrap_or_default(), value),
                            ("null", V::Null)
                                | ("boolean", V::Bool(_))
                                | ("object", V::Map(_))
                                | ("array", V::List(_))
                                | ("number", V::Float(_))
                                | ("string", V::Str(_))
                        ) || name == "integer" && matches!(value, V::Float(f) if f.fract() == 0.0)
                    };
                    rule.as_array()
                        .map_or_else(|| is(rule), |l| l.iter().any(is))
                }
                ("enum", _) => rule
                    .as_array()
                    .is_some_and(|l| l.iter().any(|v| equal(v, value))),
                ("const", _) => equal(rule, value),
                ("minimum", V::Float(f)) => *f >= limit(),
                ("maximum", V::Float(f)) => *f <= limit(),
                ("exclusiveMinimum", V::Float(f)) => *f > limit(),
                ("exclusiveMaximum", V::Float(f)) => *f < limit(),
                ("minLength", V::Str(s)) => s.chars().count() >= count(),
                ("maxLength", V::Str(s)) => s.chars().count() <= count(),
                ("pattern", V::Str(s)) => pattern(rule.as_str().ok_or(Stop::Unsure)?)?.is_match(s),
                ("minItems", V::List(l)) => l.len() >= count(),
                ("maxItems", V::List(l)) => l.len() <= count(),
                ("uniqueItems", V::List(l)) if rule == true => {
                    self.steps = self
                        .steps
                        .checked_sub(l.len() * l.len())
                        .ok_or(Stop::Unsure)?;
                    (1..l.len()).all(|i| !l[..i].iter().any(|v| same(v, &l[i])))
                }
                ("items", V::List(l)) => {
                    let mut ok = true;
                    for item in l.iter() {
                        ok &= self.accepts(rule, item, depth + 1)?;
                    }
                    ok
                }
                ("minProperties", V::Map(m)) => m.borrow().len() >= count(),
                ("maxProperties", V::Map(m)) => m.borrow().len() <= count(),
                ("required", V::Map(m)) => rule.as_array().is_some_and(|l| {
                    l.iter()
                        .all(|k| k.as_str().is_some_and(|k| m.borrow().contains_key(k)))
                }),
                ("properties", V::Map(m)) => {
                    let mut ok = true;
                    for (name, schema) in rule.as_object().ok_or(Stop::Unsure)? {
                        if let Some(value) = m.borrow().get(name) {
                            ok &= self.accepts(schema, value, depth + 1)?;
                        }
                    }
                    ok
                }
                ("additionalProperties", V::Map(m)) => {
                    let mut ok = true;
                    for (name, value) in m.borrow().iter() {
                        if map.get("properties").and_then(|p| p.get(name)).is_none() {
                            ok &= self.accepts(rule, value, depth + 1)?;
                        }
                    }
                    ok
                }
                ("not", _) => !self.accepts(rule, value, depth + 1)?,
                ("anyOf" | "allOf" | "oneOf", _) => {
                    let all = rule.as_array().ok_or(Stop::Unsure)?;
                    let mut accepted = 0;
                    for schema in all {
                        accepted += usize::from(self.accepts(schema, value, depth + 1)?);
                    }
                    match key.as_str() {
                        "anyOf" => accepted > 0,
                        "allOf" => accepted == all.len(),
                        _ => accepted == 1,
                    }
                }
                ("if", _) => {
                    let branch = if self.accepts(rule, value, depth + 1)? {
                        "then"
                    } else {
                        "else"
                    };
                    match map.get(branch) {
                        Some(schema) => self.accepts(schema, value, depth + 1)?,
                        None => true,
                    }
                }
                _ => true,
            };
            if !ok {
                return Ok(false);
            }
        }
        Ok(true)
    }
}
