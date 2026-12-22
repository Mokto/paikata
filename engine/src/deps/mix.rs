use super::{Package, native};
use serde_json::json;
use std::collections::BTreeSet;

pub(super) fn parse(text: &str, limit: usize) -> Option<Vec<Package>> {
    if !text.is_ascii() {
        return None;
    }
    let mut packages = Vec::new();
    let mut seen = BTreeSet::new();
    for (i, line) in text.lines().enumerate() {
        if line.len() >= 65535 {
            return None;
        }
        let Some((name, body)) = line.trim().split_once(':') else {
            if !matches!(line.trim(), "" | "%{" | "}") {
                return None;
            }
            continue;
        };
        let name = name.strip_prefix('"')?.strip_suffix('"')?;
        if !native::plain(name)
            || name.bytes().any(|b| b.is_ascii_uppercase())
            || !seen.insert(name)
        {
            return None;
        }
        let fields: Vec<_> = body
            .split(|c: char| c.is_ascii_whitespace() || c == ',')
            .filter(|s| !s.is_empty())
            .collect();
        match *fields.first()? {
            "{:git" | "{:hex" if fields.len() < 8 => continue,
            // Trivy only skips a Git dependency with few options. Otherwise it reads the commit
            // as the version.
            "{:git" | "{:hex" if fields.len() >= 8 && packages.len() < limit => {}
            _ => return None,
        }
        let version = fields[2].strip_prefix('"')?.strip_suffix('"')?;
        let mut pkg = native::package("hex", name, version, None, vec![])?;
        pkg.metadata
            .insert("Locations".into(), json!([{"StartLine":i+1,"EndLine":i+1}]));
        packages.push(pkg);
    }
    Some(packages)
}

#[test]
fn mix_lock_keeps_hex_packages_and_leaves_ambiguous_entries() {
    let entry = r#"{:hex, :plug, "1.18.0", "aa", [:mix], [], "hexpm", "bb"}"#;
    let git = r#"{:git, "https://github.com/example/x.git", "0123", [tag: "v1"]}"#;
    let lock = format!("%{{\n  \"plug\": {entry},\n  \"x\": {git},\n}}\n");
    let packages = parse(&lock, 1).unwrap();
    assert_eq!(packages.len(), 1);
    let data = &packages[0].metadata;
    assert_eq!(data["Identifier"]["PURL"], "pkg:hex/plug@1.18.0");
    assert_eq!(data["Locations"], json!([{"StartLine":2,"EndLine":2}]));
    let options = lock.replace("[tag: \"v1\"]", "[tag: \"v1\", sparse: \"a\", depth: 1]");
    let packages = parse(&options, 2).unwrap();
    assert_eq!(packages[1].metadata["Version"], "0123");
    assert!(parse(&options, 1).is_none());
    let old = lock.replace(", \"bb\"", "");
    assert!(parse(&old, 1).unwrap().is_empty());
    for invalid in [
        lock.replace("\"x\"", "\"plug\""),
        lock.replace(":hex", ":path"),
        lock.replace('\n', ""),
    ] {
        assert!(parse(&invalid, 2).is_none());
    }
}
