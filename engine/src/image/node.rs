use super::{licensing, os::Package};
use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use serde_json::value::RawValue;
use std::{collections::BTreeMap, io::Read};

pub(super) fn manifest(
    data: &mut dyn Read,
    path: &str,
    remaining: &mut usize,
) -> Option<Option<Package>> {
    if path.len() > 4096 || path.contains('\\') || path.chars().any(char::is_control) {
        return None;
    }
    *remaining = remaining.checked_sub(path.len() + 1024)?;
    let limit = (*remaining).min(1 << 20);
    let mut bytes = Vec::new();
    data.take(limit as u64 + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() > limit {
        return None;
    }
    *remaining -= bytes.len();
    // RawValue skips the depth check; stay below Go's 10,000 nested JSON containers.
    if bytes.iter().filter(|&&b| matches!(b, b'[' | b'{')).count() > 10_000 {
        return None;
    }
    let mut input = serde_json::Deserializer::from_slice(&bytes);
    let mut fields: BTreeMap<String, &RawValue> = crate::dependency::unique(&mut input).ok()?;
    input.end().ok()?;
    if fields.len() == 1
        && fields
            .get("type")
            .is_some_and(|v| matches!(v.get(), "\"module\"" | "\"commonjs\""))
    {
        return Some(None);
    }
    let name: String = serde_json::from_str(fields.remove("name")?.get()).ok()?;
    let version: String = serde_json::from_str(fields.remove("version")?.get()).ok()?;
    if !crate::deps::valid_node_name(&name)
        || version.len() > 64
        || !version.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        || semver::Version::parse(&version).is_err()
    {
        return None;
    }
    let mut licenses = Vec::new();
    if let Some(raw) = fields.remove("license") {
        let license: String = serde_json::from_str(raw.get()).ok()?;
        if !license.is_ascii() || license.len() > 1024 || license.starts_with(licensing::TEXT) {
            return None;
        }
        licenses = licensing::normalize_all(&[license]);
    }
    // Trivy validates these fields but never treats declared ranges as installed packages.
    for key in ["dependencies", "optionalDependencies", "devDependencies"] {
        if let Some(raw) = fields.remove(key) {
            serde_json::from_str::<BTreeMap<String, String>>(raw.get()).ok()?;
        }
    }
    if let Some(raw) = fields.remove("workspaces") {
        serde_json::from_str::<Vec<String>>(raw.get()).ok()?;
    }
    // Go's JSON decoder also accepts case-insensitive field names.
    let known = [
        "name",
        "version",
        "license",
        "dependencies",
        "optionalDependencies",
        "devDependencies",
        "workspaces",
    ];
    if fields
        .keys()
        .any(|k| !k.is_ascii() || known.iter().any(|field| k.eq_ignore_ascii_case(field)))
    {
        return None;
    }
    let hash = digest(&SHA1_FOR_LEGACY_USE_ONLY, &bytes);
    let hex = hash.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    Some(Some(Package {
        id: format!("{name}@{version}"),
        name,
        version,
        licenses,
        digest: Some(("SHA-1", hex, "file-content")),
        ..Default::default()
    }))
}
