use crate::image::licensing;
use serde::Deserialize;
use serde_json::{Value, value::RawValue};

pub(super) fn names(raw: &RawValue) -> Option<Vec<String>> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Legacy {
        #[serde(rename = "type")]
        name: String,
        #[serde(rename = "url")]
        _url: Option<String>,
    }
    let text = raw.get();
    if text.len() > 16 << 10 {
        return None;
    }
    let entries = if text.starts_with('[') {
        serde_json::from_str::<Vec<&RawValue>>(text).ok()?
    } else {
        vec![raw]
    };
    if entries.len() > 4 {
        return None;
    }
    let mut names = Vec::new();
    for entry in entries {
        let name = match entry.get().as_bytes().first()? {
            b'"' if !text.starts_with('[') => serde_json::from_str::<String>(entry.get()).ok()?,
            b'{' => serde_json::from_str::<Legacy>(entry.get()).ok()?.name,
            _ => return None,
        };
        let name = normalize(&name);
        if !name.is_empty() && !names.contains(&name) {
            names.push(name);
        }
    }
    Some(names)
}

/// A name outside ASCII stays as it is, and `choices` declines it.
pub(super) fn normalize(name: &str) -> String {
    if name.is_ascii() {
        licensing::normalize_name(name)
    } else {
        name.into()
    }
}

/// CycloneDX writes several SPDX declarations as one expression when any of them is an expression.
pub(super) fn choices(names: &Value) -> Option<Vec<Value>> {
    let names = Vec::<String>::deserialize(names).ok()?;
    if !(1..=4).contains(&names.len()) || names.iter().any(|n| n.starts_with(licensing::TEXT)) {
        return None;
    }
    licensing::cyclonedx(&names)
}

#[test]
fn declarations_match_trivy() {
    use serde_json::json;
    for (source, name, saved, category, severity) in [
        (
            "The Apache Software License, Version 2.0",
            "Apache-2.0",
            json!({"license":{"id":"Apache-2.0"}}),
            "notice",
            "LOW",
        ),
        (
            "Bouncy Castle Licence",
            "MIT",
            json!({"license":{"id":"MIT"}}),
            "notice",
            "LOW",
        ),
        (
            "Public Domain",
            "Public Domain",
            json!({"license":{"name":"Public-Domain"}}),
            "unknown",
            "UNKNOWN",
        ),
        (
            "Business Source License 1.1",
            "Business Source License 1.1",
            json!({"license":{"name":"Business-Source-License-1.1"}}),
            "unknown",
            "UNKNOWN",
        ),
        (
            "(MIT OR GPL-2.0+)",
            "(MIT OR GPL-2.0+)",
            json!({"expression":"MIT OR GPL-2.0-or-later"}),
            "notice",
            "LOW",
        ),
        (
            "MIT AND (MPL-2.0 OR GPL-3.0-only)",
            "MIT AND (MPL-2.0 OR GPL-3.0-only)",
            json!({"expression":"MIT AND (MPL-2.0 OR GPL-3.0-only)"}),
            "reciprocal",
            "MEDIUM",
        ),
        (
            "GPL-2.0-only WITH Classpath-exception-2.0",
            "GPL-2.0-only WITH Classpath-exception-2.0",
            json!({"expression":"GPL-2.0-only WITH Classpath-exception-2.0"}),
            "unknown",
            "UNKNOWN",
        ),
    ] {
        assert_eq!(normalize(source), name);
        assert_eq!(choices(&json!([name])), Some(vec![saved]));
        assert_eq!(
            licensing::result("p", name).unwrap(),
            json!({"Name":name,"PkgName":"p","Severity":severity,"Category":category})
        );
    }
    assert_eq!(
        choices(&json!(["MIT OR ISC", "Zlib"])),
        Some(vec![json!({"expression":"MIT OR ISC AND Zlib"})])
    );
    for declined in ["Licença", "text://custom"] {
        assert_eq!(choices(&json!([declined])), None);
    }
}
