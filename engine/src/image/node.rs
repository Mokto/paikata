use super::{licensing, os::Package};
use serde::{Deserialize, Deserializer, de};
use serde_json::value::RawValue;
use std::collections::BTreeMap;

/// Object members in order, keeping duplicates that a map would merge.
struct Members<'a>(Vec<(String, &'a RawValue)>);

impl<'de> Deserialize<'de> for Members<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = Members<'de>;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an object")
            }

            fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut members = Vec::new();
                while let Some(member) = map.next_entry()? {
                    members.push(member);
                }
                Ok(Members(members))
            }
        }
        deserializer.deserialize_map(Visitor)
    }
}

impl<'a> Members<'a> {
    /// Go matches field names without case. Repeated fields decline, since later ones can merge.
    fn fields<const N: usize>(self, names: [&str; N]) -> Option<[Option<&'a str>; N]> {
        let mut found = [None; N];
        for (key, value) in self.0 {
            // These two letters also fold to ASCII ones.
            if key.contains(['\u{17f}', '\u{212a}']) {
                return None;
            }
            if let Some(i) = names.iter().position(|n| key.eq_ignore_ascii_case(n))
                && found[i].replace(value.get()).is_some()
            {
                return None;
            }
        }
        Some(found)
    }
}

/// `Some(None)` is a value Go can't decode into a string.
fn text(raw: Option<&str>) -> Option<Option<String>> {
    match raw {
        None | Some("null") => Some(Some(String::new())),
        Some(raw) if raw.starts_with('"') => serde_json::from_str(raw).ok().map(Some),
        _ => Some(None),
    }
}

/// Trivy decodes declared ranges but never treats them as installed packages.
fn ranges(raw: Option<&str>) -> Option<bool> {
    match raw {
        None | Some("null") => Some(true),
        Some(raw) if raw.starts_with('{') => {
            let deps: BTreeMap<String, serde_json::Value> = serde_json::from_str(raw).ok()?;
            Some(deps.values().all(|v| v.is_string() || v.is_null()))
        }
        _ => Some(false),
    }
}

/// Trivy fails on other shapes here instead of skipping the file.
fn workspaces(raw: Option<&str>) -> Option<()> {
    let strings = |v: &serde_json::Value| {
        v.as_array()
            .is_some_and(|a| a.iter().all(|v| v.is_string()))
    };
    let value: serde_json::Value = serde_json::from_str(raw.unwrap_or("null")).ok()?;
    match &value {
        serde_json::Value::Array(_) => strings(&value),
        serde_json::Value::Object(o) => o.get("packages").is_none_or(strings),
        _ => true,
    }
    .then_some(())
}

fn licence_type(raw: &str) -> Option<Option<String>> {
    if raw == "null" {
        return Some(Some(String::new()));
    }
    if !raw.starts_with('{') {
        return Some(None);
    }
    let [kind] = serde_json::from_str::<Members>(raw)
        .ok()?
        .fields(["type"])?;
    text(kind)
}

/// A string, or the older object and array forms. Trivy ignores any other shape.
fn licences(raw: Option<&str>) -> Option<Vec<String>> {
    let names = match raw {
        Some(raw) if raw.starts_with('"') => vec![serde_json::from_str(raw).ok()?],
        Some(raw) if raw.starts_with('{') => licence_type(raw)?.into_iter().collect(),
        Some(raw) if raw.starts_with('[') => {
            let items: Vec<&RawValue> = serde_json::from_str(raw).ok()?;
            let types: Vec<_> = items
                .into_iter()
                .map(|v| licence_type(v.get()))
                .collect::<Option<_>>()?;
            types.into_iter().collect::<Option<_>>().unwrap_or_default()
        }
        _ => Vec::new(),
    };
    names
        .iter()
        .all(|l: &String| l.is_ascii() && l.len() <= 1024 && !l.starts_with(licensing::TEXT))
        .then(|| licensing::normalize_all(&names))
}

pub(super) fn valid_name(name: &str) -> bool {
    let plain = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
    };
    name.strip_prefix('@')
        .and_then(|n| n.split_once('/'))
        .map_or_else(|| plain(name), |(scope, name)| plain(scope) && plain(name))
}

pub(super) fn valid_version(version: &str) -> bool {
    (1..=64).contains(&version.len())
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._+".contains(&b))
}

/// `None` declines. `Some(None)` is a file Trivy reads without reporting a package.
pub(super) fn manifest(bytes: &[u8]) -> Option<Option<Package>> {
    // RawValue skips the depth check; stay below Go's 10,000 nested JSON containers.
    if bytes.iter().filter(|&&b| matches!(b, b'[' | b'{')).count() > 10_000 {
        return None;
    }
    let mut input = serde_json::Deserializer::from_slice(bytes);
    let members = Members::deserialize(&mut input).ok()?;
    input.end().ok()?;
    let [name, version, license, deps, optional, dev, spaces] = members.fields([
        "name",
        "version",
        "license",
        "dependencies",
        "optionalDependencies",
        "devDependencies",
        "workspaces",
    ])?;
    let (name, version, licenses) = (text(name)?, text(version)?, licences(license)?);
    let mut decoded = true;
    for raw in [deps, optional, dev] {
        decoded &= ranges(raw)?;
    }
    let (Some(name), Some(version), true) = (name, version, decoded) else {
        return Some(None);
    };
    if !name.is_empty() && !valid_name(&name) {
        return Some(None);
    }
    workspaces(spaces)?;
    if name.is_empty() || version.is_empty() {
        return Some(None);
    }
    if name.len() > 214 || !valid_version(&version) {
        return None;
    }
    Some(Some(Package {
        id: format!("{name}@{version}"),
        // The CycloneDX component takes its name from the package URL, which is lowercase.
        name: name.to_ascii_lowercase(),
        version,
        licenses,
        ..Default::default()
    }))
}

#[test]
fn manifests_follow_go_decoding() {
    let parse = |s: &str| manifest(s.as_bytes());
    let package = |s: &str| parse(s).unwrap().unwrap();
    for none in [
        "{}",
        r#"{"type":"commonjs","sideEffects":false}"#,
        r#"{"name":"x"}"#,
        r#"{"name":null,"version":"1.0.0"}"#,
        r#"{"name":"x","version":1}"#,
        r#"{"name":"a b","version":"1.0.0"}"#,
        r#"{"name":"x","version":"1.0.0","dependencies":[]}"#,
        r#"{"name":"x","version":"1.0.0","devDependencies":{"y":1}}"#,
    ] {
        assert!(parse(none).unwrap().is_none(), "{none}");
    }
    for declined in [
        "[]",
        r#"{"name":"x","version":"1.0.0"}{}"#,
        r#"{"name":"x","name":"y","version":"1.0.0"}"#,
        r#"{"name":"x","VERSION":"2.0.0","version":"1.0.0"}"#,
        r#"{"name":"x","version":"1.0.0","licen\u017fe":"MIT"}"#,
        r#"{"name":"x","version":"1 0"}"#,
        r#"{"name":"x","version":"1.0.0","workspaces":[1]}"#,
        r#"{"name":"x","version":"1.0.0","workspaces":{"packages":"a"}}"#,
        r#"{"name":"x","version":"1.0.0","license":{"type":"MIT","Type":"ISC"}}"#,
    ] {
        assert!(parse(declined).is_none(), "{declined}");
    }
    let pkg = package(r#"{"Name":"@Demo/JSONStream","version":"1.0.0-rc.1+b","main":1,"main":2}"#);
    assert_eq!(pkg.name, "@demo/jsonstream");
    assert_eq!(pkg.id, "@Demo/JSONStream@1.0.0-rc.1+b");
    for (license, expected) in [
        (r#""MIT""#, vec!["MIT"]),
        (r#"{"type":"MIT","url":"x"}"#, vec!["MIT"]),
        (
            r#"[{"type":"MIT"},null,{"Type":"ISC"}]"#,
            vec!["MIT", "ISC"],
        ),
        (r#"[{"type":"MIT"},"ISC"]"#, vec![]),
        (r#"["MIT"]"#, vec![]),
        (r#"{"type":1}"#, vec![]),
        ("null", vec![]),
        ("7", vec![]),
    ] {
        let s = format!(
            r#"{{"name":"x","version":"1.0.0","license":{license},"workspaces":{{"packages":["a"]}}}}"#
        );
        assert_eq!(package(&s).licenses, expected, "{license}");
    }
}
