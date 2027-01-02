use super::{licensing, os::Package};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    io::{Cursor, Read},
};

pub(super) fn bundled(path: &str) -> bool {
    path == "pip/_vendor/bom.cdx.json" || path.ends_with("/pip/_vendor/bom.cdx.json")
}

pub(super) fn bundled_ref(name: &str, version: &str) -> Option<String> {
    (name.len() <= 255
        && name
            .split('-')
            .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric()))
        && version.len() <= 64
        && numeric(version))
    .then(|| format!("pkg:pypi/{name}@{version}"))
}

/// The vendoring tool's flat CycloneDX graph. The unversioned pip root has no purl.
pub(super) fn vendored(bytes: &[u8], budget: &mut usize) -> Option<Vec<Package>> {
    let bom: Value = serde_json::from_slice(bytes).ok()?;
    let root = json!({"bom-ref":"bom-ref:pip","name":"pip","type":"library"});
    let components = bom["components"].as_array()?;
    let edges = bom["dependencies"].as_array()?;
    if !(2..=129).contains(&components.len())
        || edges.len() != components.len()
        || bom.as_object()?.len() != 7
        || bom["$schema"] != "http://cyclonedx.org/schema/bom-1.4.schema.json"
        || bom["bomFormat"] != "CycloneDX"
        || bom["specVersion"] != "1.4"
        || bom["version"] != 1
        || bom["metadata"]
            != json!({"component":root,"tools":[{"name":"vendoring","version":"1.4.0"}]})
        || components[0] != root
        || edges[0].as_object()?.len() != 2
        || edges[0]["ref"] != "bom-ref:pip"
        || !crate::deps::same_json_tokens(&bom, bytes)
    {
        return None;
    }
    let children = edges[0]["dependsOn"].as_array()?;
    if children.len() + 1 != components.len() {
        return None;
    }
    *budget = budget.checked_sub(children.len() * 1024)?;
    let mut names = HashSet::new();
    let mut packages = Vec::new();
    for ((c, edge), child) in components[1..].iter().zip(&edges[1..]).zip(children) {
        let name = c["name"].as_str()?;
        let version = c["version"].as_str()?;
        let id = bundled_ref(name, version)?;
        if c.as_object()?.len() != 5
            || c["type"] != "library"
            || c["bom-ref"] != id
            || c["purl"] != id
            || edge.as_object()?.len() != 1
            || edge["ref"] != id
            || child != &id
            || !names.insert(name.to_ascii_lowercase())
        {
            return None;
        }
        packages.push(Package {
            id: format!("{name}@{version}"),
            name: name.into(),
            version: version.into(),
            ..Default::default()
        });
    }
    Some(packages)
}

pub(super) fn egg_metadata(bytes: &[u8], remaining: &mut usize) -> Option<Vec<u8>> {
    let (body, end) = bytes.split_at_checked(bytes.len().checked_sub(22)?)?;
    let count = u16::from_le_bytes(end[10..12].try_into().ok()?) as usize;
    let size = u32::from_le_bytes(end[12..16].try_into().ok()?) as usize;
    let start = u32::from_le_bytes(end[16..20].try_into().ok()?) as usize;
    if !end.starts_with(b"PK\x05\x06\0\0\0\0")
        || end[20..] != [0, 0]
        || end[8..10] != end[10..12]
        || !(1..=256).contains(&count)
        || size > 65536
        || start.checked_add(size)? != body.len()
        || memchr::memmem::find(body, b"PK\x05\x06").is_some()
        || memchr::memmem::find(body, b"PK\x06\x07").is_some()
    {
        return None;
    }
    let mut zip = zip::ZipArchive::new(Cursor::new(bytes)).ok()?;
    if zip.len() != count || zip.offset() != 0 || zip.central_directory_start() != start as u64 {
        return None;
    }
    zip.validate_header_consistency().ok()?;
    for raw in zip.file_names_raw() {
        let path = std::str::from_utf8(raw).ok()?;
        if !path.is_ascii()
            || !super::relative(path.strip_suffix('/').unwrap_or(path))
            || (path != "EGG-INFO/PKG-INFO" && path.ends_with("EGG-INFO/PKG-INFO"))
            || path.ends_with(".egg-info")
            || path.ends_with(".egg-info/PKG-INFO")
            || path.ends_with(".egg-info/METADATA")
        {
            return None;
        }
    }
    let index = zip.index_for_name_raw(b"EGG-INFO/PKG-INFO")?;
    let mut file = zip.by_index(index).ok()?;
    let limit = (*remaining).min(1 << 20);
    if !file.is_file() || file.encrypted() || file.size() > limit as u64 {
        return None;
    }
    let mut metadata = Vec::new();
    file.by_ref()
        .take(limit as u64 + 1)
        .read_to_end(&mut metadata)
        .ok()?;
    if metadata.len() as u64 != file.size() {
        return None;
    }
    *remaining -= metadata.len();
    Some(metadata)
}

fn numeric(v: &str) -> bool {
    v.split('.')
        .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
}

pub(super) fn matches(path: &str, name: &str, version: &str) -> bool {
    let stem = if let Some(wheel) = path.strip_suffix(".dist-info/METADATA") {
        wheel
    } else if let Some(egg) = path
        .strip_suffix(".egg")
        .or_else(|| path.strip_suffix(".egg/EGG-INFO/PKG-INFO"))
    {
        let Some((stem, python)) = egg.rsplit_once("-py") else {
            return false;
        };
        if !numeric(python) {
            return false;
        }
        stem
    } else {
        return false;
    };
    let Some((dist, v)) = stem.rsplit('/').next().and_then(|p| p.rsplit_once('-')) else {
        return false;
    };
    let release = [".post", "a", "b", "rc"]
        .iter()
        .find_map(|tag| version.split_once(tag))
        .filter(|(_, n)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .map_or(version, |(base, _)| base);
    v == version
        && numeric(release)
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
    let (mut in_license, mut folded) = (false, false);
    for line in std::str::from_utf8(bytes).ok()?.lines() {
        if line.is_empty() {
            break;
        }
        if in_license && line.starts_with([' ', '\t']) {
            if line.contains('\x0c') {
                // Go's ReadMIMEHeader returns only the fields before this malformed logical line.
                license = None;
                folded = false;
                break;
            }
            if line.bytes().any(|b| b.is_ascii_control() && b != b'\t') {
                return None;
            }
            folded = true;
            continue;
        }
        let (key, value) = line.split_once(':')?;
        in_license = key.eq_ignore_ascii_case("license");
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
        .or_else(|| (!labels.is_empty()).then_some(labels.as_str()));
    if folded && selected.is_none() {
        return None;
    }
    let selected = selected.or(license).unwrap_or_default();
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
fn egg_reader_bounds_metadata_and_checks_the_member() {
    use std::io::Write;
    use zip::write::SimpleFileOptions;
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let name = "EGG-INFO/PKG-INFO";
    let options = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    zip.start_file(name, options).unwrap();
    let data = b"Name: demo\nVersion: 1.0\n";
    zip.write_all(data).unwrap();
    let mut bytes = zip.finish().unwrap().into_inner();
    let mut budget = data.len();
    assert_eq!(egg_metadata(&bytes, &mut budget).unwrap(), data);
    assert_eq!(budget, 0);
    assert!(egg_metadata(&bytes, &mut budget).is_none());
    assert!(egg_metadata(&bytes[..bytes.len() - 1], &mut 1024).is_none());
    let start = memchr::memmem::find(&bytes, data).unwrap();
    bytes[start] ^= 1;
    assert!(egg_metadata(&bytes, &mut 1024).is_none());
}

#[test]
fn installed_releases_match_the_metadata_path() {
    for suffix in ["1.0.post0", "1.0.post12", "1.0a2", "0.48b0", "1.0rc1"] {
        let stem = format!("lib/demo_pkg-{suffix}");
        for path in [
            ".dist-info/METADATA",
            "-py3.7.egg",
            "-py3.7.egg/EGG-INFO/PKG-INFO",
        ] {
            assert!(matches(&format!("{stem}{path}"), "Demo-Pkg", suffix));
        }
    }
    for v in [
        "1.post",
        "1.post0.1",
        "1..post1",
        "1.0rc",
        "1.0beta0",
        "1.0b1.post1",
        "1.post1.post2",
    ] {
        assert!(!matches(&format!("demo-{v}.dist-info/METADATA"), "demo", v));
    }
}

#[test]
fn vendored_packages_require_unique_matching_identities_and_leaf_edges() {
    let root = json!({"bom-ref":"bom-ref:pip","name":"pip","type":"library"});
    let id = "pkg:pypi/Demo@1.2";
    let bom = json!({
        "$schema":"http://cyclonedx.org/schema/bom-1.4.schema.json",
        "bomFormat":"CycloneDX","specVersion":"1.4","version":1,
        "metadata":{"component":root,"tools":[{"name":"vendoring","version":"1.4.0"}]},
        "components":[root,{"name":"Demo","type":"library","version":"1.2","bom-ref":id,"purl":id}],
        "dependencies":[{"ref":"bom-ref:pip","dependsOn":[id]},{"ref":id}]
    });
    let raw = bom.to_string();
    let mut budget = 1024;
    let packages = vendored(raw.as_bytes(), &mut budget).unwrap();
    assert_eq!(packages[0].id, "Demo@1.2");
    assert_eq!(budget, 0);
    assert!(vendored(raw.as_bytes(), &mut budget).is_none());
    for invalid in [
        raw.replace(r#""name":"Demo""#, r#""name":"Other","name":"Demo""#),
        raw.replacen(id, "pkg:pypi/other@1.2", 1),
        raw.replace(r#""version":"1.2""#, r#""version":"1.3""#),
        raw.replace(r#""ref":"pkg:"#, r#""dependsOn":[],"ref":"pkg:"#),
        raw.replace(r#""name":"Demo""#, r#""name":"Demo","licenses":[]"#),
    ] {
        assert!(vendored(invalid.as_bytes(), &mut 1024).is_none());
    }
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
    let broken = "License: MIT\r\n folded\r\n \x0c\r\nClassifier: License :: ISC\r\n";
    assert!(parse(broken).unwrap().0.licenses.is_empty());
    assert_eq!(
        parse(&format!("License-Expression: MIT\n{broken}"))
            .unwrap()
            .0
            .licenses,
        ["MIT"]
    );
    assert!(
        metadata(
            path,
            format!("{broken}Name: demo_pkg\nVersion: 1.0").as_bytes()
        )
        .is_none()
    );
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
