use super::{licensing, os::Package};

pub(super) fn matches(path: &str, name: &str, version: &str) -> bool {
    let Some((dist, v)) = path
        .strip_suffix(".dist-info/METADATA")
        .and_then(|p| p.rsplit('/').next())
        .and_then(|p| p.rsplit_once('-'))
    else {
        return false;
    };
    v == version
        && !version.split('.').any(str::is_empty)
        && version.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name.ends_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && crate::upgrade::pypi::normalize(dist) == crate::upgrade::pypi::normalize(name)
}

pub(super) fn purl(name: &str, version: &str) -> String {
    format!(
        "pkg:pypi/{}@{version}",
        name.to_ascii_lowercase().replace('_', "-")
    )
}

/// The package, and the licence file Trivy would classify if the layer holds it.
pub(super) fn metadata(path: &str, bytes: &[u8]) -> Option<(Package, Option<String>)> {
    let (mut name, mut version, mut expression, mut license) = (None, None, None, None);
    let mut classifiers = Vec::new();
    let mut license_file = None;
    for line in std::str::from_utf8(bytes).ok()?.lines() {
        if line.is_empty() {
            break;
        }
        let (key, value) = line.split_once(':')?;
        if key.is_empty()
            || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || value.bytes().any(|b| b.is_ascii_control() && b != b'\t')
        {
            return None;
        }
        let value = value.trim_matches([' ', '\t']);
        let field = match key.to_ascii_lowercase().as_str() {
            "name" => &mut name,
            "version" => &mut version,
            "license-expression" => &mut expression,
            "license" => &mut license,
            "license-file" => {
                license_file.get_or_insert(value);
                continue;
            }
            "classifier" => {
                if let Some(value) = value.strip_prefix("License :: ") {
                    let label = value.split(" :: ").last()?;
                    if label.is_empty() || classifiers.len() >= 32 {
                        return None;
                    }
                    if label != "OSI Approved" {
                        classifiers.push(label);
                    }
                }
                continue;
            }
            _ => continue,
        };
        if field.replace(value).is_some() {
            return None;
        }
    }
    let (name, version) = (name?, version?);
    if name.len() > 255 || version.len() > 64 || !matches(path, name, version) {
        return None;
    }
    let labels = classifiers.join(", ");
    let selected = expression
        .filter(|s| !s.is_empty())
        .or_else(|| (!labels.is_empty()).then_some(labels.as_str()))
        .or(license)
        .unwrap_or_default();
    if selected.len() > 1024 || !selected.is_ascii() {
        return None;
    }
    let mut file = None;
    if selected.is_empty()
        && let Some(declared) = license_file.filter(|f| !f.is_empty())
    {
        let whole = format!("file://{declared}");
        // Trivy looks beside METADATA for the last path segment, not under `licenses/`.
        let base = declared.rsplit('/').next()?;
        if !super::relative(declared) || licensing::split(&whole) != [whole.as_str()] {
            return None;
        }
        file = Some(format!("{}{base}", path.strip_suffix("METADATA")?));
    }
    let licenses = licensing::split(selected);
    if licenses.len() > 32
        || licenses
            .iter()
            .any(|l| l.starts_with("file://") || l.starts_with(licensing::TEXT))
    {
        return None;
    }
    let pkg = Package {
        name: name.into(),
        version: version.into(),
        licenses: licensing::normalize_all(&licenses),
        ..Default::default()
    };
    Some((pkg, file))
}

#[test]
fn wheel_headers_are_not_dependency_or_directory_inference() {
    let path = "site-packages/demo_pkg-1.0.dist-info/METADATA";
    let parse = |extra: &str| {
        metadata(
            path,
            format!("nAmE: Demo.Pkg\nVersion: 1.0\n{extra}").as_bytes(),
        )
    };
    let file = |extra: &str| parse(extra).unwrap().1;
    let beside = "site-packages/demo_pkg-1.0.dist-info/COPYING";
    assert_eq!(
        file("License-File: a/COPYING\nLicense-File: b").unwrap(),
        beside
    );
    assert!(file("License-File: COPYING\nLicense: MIT").is_none());
    assert!(file("License-File:\nLicense-File: COPYING").is_none());
    let (pkg, _) =
        parse("License: Apache License, Version 2.0\nRequires-Dist: other\n\nLicense: ISC")
            .unwrap();
    assert_eq!(pkg.name, "Demo.Pkg");
    assert_eq!(purl(&pkg.name, &pkg.version), "pkg:pypi/demo.pkg@1.0");
    assert!(pkg.id.is_empty() && pkg.depends_on.is_empty());
    assert_eq!(pkg.licenses, ["Apache-2.0"]);
    let classified = parse(concat!(
        "License: ISC\nClassifier: License :: OSI Approved\n",
        "Classifier: License :: MIT License\nClassifier: License :: BSD License"
    ))
    .unwrap();
    assert_eq!(classified.0.licenses, ["MIT", "BSD-3-Clause"]);
    let overlap = parse("Classifier: License :: A :: :: MIT").unwrap();
    assert_eq!(overlap.0.licenses, [":: MIT"]);
    for invalid in [
        "Version: 2",
        "name: duplicate",
        " folded",
        "bad header",
        "License-File: ../COPYING",
        "License-File: MIT or ISC",
        "License: file://COPYING",
        "License: permission is hereby granted",
    ] {
        assert!(parse(invalid).is_none());
    }
    for invalid in [
        "Name: demo_pkg",
        "Version: 1.0",
        "Name: other\nVersion: 1.0",
        "Name: demo_pkg\nVersion: 1.1",
    ] {
        assert!(metadata(path, invalid.as_bytes()).is_none());
    }
}
