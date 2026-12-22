use crate::Severity;
use serde::Deserialize;
use serde_json::{Value, json, value::RawValue};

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

pub(super) fn normalize(name: &str) -> String {
    let name = name.trim();
    let base = name.strip_suffix('+').unwrap_or(name);
    if matches!(
        base,
        "GPL-1.0"
            | "GPL-2.0"
            | "GPL-3.0"
            | "LGPL-2.0"
            | "LGPL-2.1"
            | "LGPL-3.0"
            | "AGPL-1.0"
            | "AGPL-3.0"
    ) {
        let suffix = if name == base { "only" } else { "or-later" };
        return format!("{base}-{suffix}");
    }
    match name {
        "mit" | "Mit" | "MIT License" => "MIT",
        "BSD" => "BSD-3-Clause",
        "Apache" | "Apache2" | "Apache 2.0" | "Apache License 2.0" | "apache-2.0" => "Apache-2.0",
        _ => name,
    }
    .into()
}

struct Expression {
    text: String,
    category: &'static str,
    severity: Severity,
    disjunction: bool,
}

fn parse(input: &str, depth: usize) -> Option<Expression> {
    use Severity::*;
    if depth > 16 || input.len() > 256 || input.trim() != input {
        return None;
    }
    let mut level = 0usize;
    let mut split = None;
    for (i, c) in input.char_indices() {
        match c {
            '(' => level += 1,
            ')' => level = level.checked_sub(1)?,
            ' ' if level == 0 => {
                if input[i..].starts_with(" OR ") {
                    split = Some((i, " OR "));
                } else if split.is_none() && input[i..].starts_with(" AND ") {
                    split = Some((i, " AND "));
                }
            }
            _ => {}
        }
    }
    if level != 0 {
        return None;
    }
    if let Some((i, op)) = split {
        let mut left = parse(&input[..i], depth + 1)?;
        let mut right = parse(&input[i + op.len()..], depth + 1)?;
        let or = op == " OR ";
        if !or {
            for side in [&mut left, &mut right] {
                if side.disjunction {
                    side.text = format!("({})", side.text);
                }
            }
        }
        // Both operators propagate unknown. Equal severities keep the left category.
        let risk = match (left.severity, right.severity) {
            (Unknown, _) => &left,
            (_, Unknown) => &right,
            (a, b) if (or && b < a) || (!or && b > a) => &right,
            _ => &left,
        };
        return Some(Expression {
            text: format!("{}{op}{}", left.text, right.text),
            category: risk.category,
            severity: risk.severity,
            disjunction: or,
        });
    }
    if let Some(inner) = input.strip_prefix('(') {
        return parse(inner.strip_suffix(')')?, depth + 1);
    }
    let id = normalize(input);
    let (category, severity) = match id.as_str() {
        "MIT"
        | "Apache-2.0"
        | "Apache-1.1"
        | "ISC"
        | "Zlib"
        | "BSD-1-Clause"
        | "BSD-2-Clause"
        | "BSD-3-Clause"
        | "BSD-4-Clause"
        | "BSD-2-Clause-FreeBSD"
        | "BSD-3-Clause-Clear"
        | "CC-BY-2.5"
        | "CC-BY-3.0"
        | "CC-BY-4.0"
        | "BSL-1.0"
        | "Python-2.0"
        | "Artistic-2.0"
        | "NCSA"
        | "Unicode-DFS-2016"
        | "UPL-1.0"
        | "X11"
        | "OpenSSL"
        | "AFL-3.0"
        | "ZPL-2.1"
        | "AFL-1.1"
        | "AFL-1.2"
        | "AFL-2.0"
        | "AFL-2.1"
        | "Apache-1.0"
        | "Artistic-1.0"
        | "Artistic-1.0-Perl"
        | "Artistic-1.0-cl8"
        | "BSD-2-Clause-NetBSD"
        | "BSD-3-Clause-Attribution"
        | "BSD-3-Clause-LBNL"
        | "BSD-4-Clause-UC"
        | "BSD-Protection"
        | "CC-BY-1.0"
        | "CC-BY-2.0"
        | "FTL"
        | "ImageMagick"
        | "LPL-1.0"
        | "LPL-1.02"
        | "Libpng"
        | "Linux-OpenIB"
        | "MS-PL"
        | "PHP-3.0"
        | "PHP-3.01"
        | "PostgreSQL"
        | "SGI-B-1.0"
        | "SGI-B-1.1"
        | "SGI-B-2.0"
        | "Unicode-DFS-2015"
        | "Unicode-TOU"
        | "W3C"
        | "W3C-19980720"
        | "W3C-20150513"
        | "Xnet"
        | "ZPL-1.1"
        | "ZPL-2.0"
        | "Zend-2.0"
        | "zlib-acknowledgement" => ("notice", Low),
        "0BSD" | "CC0-1.0" | "Unlicense" | "MIT-0" => ("unencumbered", Low),
        "MPL-2.0" | "MPL-1.1" | "EPL-1.0" | "EPL-2.0" | "CDDL-1.0" | "APSL-1.0" | "APSL-1.1"
        | "APSL-1.2" | "APSL-2.0" | "CDDL-1.1" | "CPL-1.0" | "FreeImage" | "IPL-1.0"
        | "MPL-1.0" | "Ruby" => ("reciprocal", Medium),
        "GPL-1.0-only" | "GPL-1.0-or-later" | "GPL-2.0-only" | "GPL-2.0-or-later"
        | "GPL-3.0-only" | "GPL-3.0-or-later" | "LGPL-2.0-only" | "LGPL-2.0-or-later"
        | "LGPL-2.1-only" | "LGPL-2.1-or-later" | "LGPL-3.0-only" | "LGPL-3.0-or-later"
        | "OSL-3.0" | "CC-BY-SA-3.0" | "CC-BY-SA-4.0" | "CC-BY-ND-1.0" | "CC-BY-ND-2.0"
        | "CC-BY-ND-2.5" | "CC-BY-ND-3.0" | "CC-BY-ND-4.0" | "CC-BY-SA-1.0" | "CC-BY-SA-2.0"
        | "CC-BY-SA-2.5" | "NPL-1.0" | "NPL-1.1" | "OSL-1.0" | "OSL-1.1" | "OSL-2.0"
        | "OSL-2.1" | "QPL-1.0" | "Sleepycat" => ("restricted", High),
        "AGPL-1.0-only" | "AGPL-1.0-or-later" | "AGPL-3.0-only" | "AGPL-3.0-or-later"
        | "CC-BY-NC-4.0" | "WTFPL" | "CC-BY-NC-1.0" | "CC-BY-NC-2.0" | "CC-BY-NC-2.5"
        | "CC-BY-NC-3.0" | "CC-BY-NC-ND-1.0" | "CC-BY-NC-ND-2.0" | "CC-BY-NC-ND-2.5"
        | "CC-BY-NC-ND-3.0" | "CC-BY-NC-ND-4.0" | "CC-BY-NC-SA-1.0" | "CC-BY-NC-SA-2.0"
        | "CC-BY-NC-SA-2.5" | "CC-BY-NC-SA-3.0" | "CC-BY-NC-SA-4.0" => ("forbidden", Critical),
        "BlueOak-1.0.0" | "BUSL-1.1" | "PSF-2.0" | "Unicode-3.0" | "EUPL-1.2" | "OFL-1.1"
        | "SSPL-1.0" | "Beerware" => ("unknown", Unknown),
        _ => return None,
    };
    Some(Expression {
        text: id,
        category,
        severity,
        disjunction: false,
    })
}

pub(super) struct License<'a> {
    pub name: &'a str,
    pub category: &'static str,
    pub severity: Severity,
    pub choice: Value,
}

pub(super) fn choices(names: &Value) -> Option<Vec<License<'_>>> {
    let names = names.as_array()?;
    if !(1..=4).contains(&names.len()) {
        return None;
    }
    let mut choices = Vec::new();
    for name in names {
        let name = name.as_str()?;
        let label = match name {
            "UNLICENSED" | "Unlicensed" | "NOASSERTION" | "NONE" | "Proprietary"
            | "proprietary" => Some(name),
            "Business Source License 1.0" | "Business-Source-License-1.0" if names.len() == 1 => {
                Some("Business-Source-License-1.0")
            }
            "Business Source License 1.1" | "Business-Source-License-1.1" if names.len() == 1 => {
                Some("Business-Source-License-1.1")
            }
            "MIT/X11" | "MIT-X11" if names.len() == 1 => Some("MIT-X11"),
            "SIL OPEN FONT LICENSE" | "SIL-OPEN-FONT-LICENSE" if names.len() == 1 => {
                Some("SIL-OPEN-FONT-LICENSE")
            }
            // `EUPL-1.1+` isn't an SPDX ID, so Trivy writes the expression as a name.
            "(MIT OR EUPL-1.1+)" | "MIT OR EUPL-1.1+" if names.len() == 1 => {
                Some("MIT OR EUPL-1.1+")
            }
            _ => None,
        };
        // npm's pointer to a licence file. Trivy writes its spaces as hyphens.
        let pointer = name.replace(' ', "-");
        let label = label.or_else(|| {
            let file = pointer.strip_prefix("SEE-LICENSE-IN-")?;
            super::native::plain(file).then_some(&*pointer)
        });
        if let Some(label) = label {
            choices.push(License {
                name,
                category: "unknown",
                severity: Severity::Unknown,
                choice: json!({"license":{"name":label}}),
            });
            continue;
        }
        let expr = parse(name, 0)?;
        let choice = if expr.text.contains(' ') {
            if names.len() != 1 || expr.text.len() > 256 {
                return None;
            }
            json!({"expression":expr.text})
        } else {
            json!({"license":{"id":expr.text}})
        };
        choices.push(License {
            name,
            choice,
            category: expr.category,
            severity: expr.severity,
        });
    }
    Some(choices)
}

#[test]
fn unrecognized_names_match_trivy() {
    for (name, saved) in [
        ("MIT/X11", "MIT-X11"),
        ("SIL OPEN FONT LICENSE", "SIL-OPEN-FONT-LICENSE"),
        ("(MIT OR EUPL-1.1+)", "MIT OR EUPL-1.1+"),
    ] {
        for name in [name, saved] {
            let names = json!([name]);
            let license = choices(&names).unwrap().pop().unwrap();
            assert_eq!(license.name, name);
            assert_eq!(license.choice, json!({"license":{"name":saved}}));
            assert_eq!(
                (license.category, license.severity),
                ("unknown", Severity::Unknown)
            );
            assert!(choices(&json!([name, "MIT"])).is_none());
        }
    }
}

#[test]
fn business_source_names_are_not_spdx_ids() {
    for version in ["1.0", "1.1"] {
        let source = format!("Business Source License {version}");
        let saved = source.replace(' ', "-");
        for name in [&source, &saved] {
            let names = json!([name]);
            let license = choices(&names).unwrap().pop().unwrap();
            assert_eq!(license.name, name);
            assert_eq!(license.choice, json!({"license":{"name":saved}}));
            assert_eq!(
                (license.category, license.severity),
                ("unknown", Severity::Unknown)
            );
        }
        assert!(choices(&json!([source, saved])).is_none());
    }
    assert_eq!(
        choices(&json!(["BUSL-1.1"])).unwrap()[0].choice,
        json!({"license":{"id":"BUSL-1.1"}})
    );
    assert!(choices(&json!(["Business Source License 1.1 OR MIT"])).is_none());
}

#[test]
fn expressions_preserve_source_and_recheck_spelling() {
    use Severity::*;
    for (source, saved, category, severity) in [
        (
            "(MIT OR GPL-2.0+)",
            "MIT OR GPL-2.0-or-later",
            "notice",
            Low,
        ),
        (
            "MIT AND (MPL-2.0 OR GPL-3.0-only)",
            "MIT AND (MPL-2.0 OR GPL-3.0-only)",
            "reciprocal",
            Medium,
        ),
        (
            "GPL-3.0 OR MIT AND AGPL-3.0",
            "GPL-3.0-only OR MIT AND AGPL-3.0-only",
            "restricted",
            High,
        ),
        (
            "MIT AND AGPL-3.0-only",
            "MIT AND AGPL-3.0-only",
            "forbidden",
            Critical,
        ),
        ("0BSD OR MIT", "0BSD OR MIT", "unencumbered", Low),
        (
            "MIT OR BlueOak-1.0.0",
            "MIT OR BlueOak-1.0.0",
            "unknown",
            Unknown,
        ),
    ] {
        let names = json!([source]);
        let license = choices(&names).unwrap().pop().unwrap();
        assert_eq!(license.name, source);
        assert_eq!(license.choice, json!({"expression":saved}));
        assert_eq!((license.category, license.severity), (category, severity));
    }
    for invalid in [
        "MIT OR",
        "MIT AND (ISC",
        "MIT OR other",
        "GPL-2.0 WITH extra",
        "MIT OR ISC)",
    ] {
        assert!(choices(&json!([invalid])).is_none());
    }
    assert!(parse(&format!("{}MIT{}", "(".repeat(17), ")".repeat(17)), 0).is_none());
}
