use super::{Package, native};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn parse(text: &str, limit: usize, inventory: bool) -> Option<(Vec<Package>, bool)> {
    let mut shared = true;
    let mut section = "";
    let mut specs = false;
    let mut first = true;
    let mut entries = Vec::new();
    let mut direct = BTreeSet::new();
    let mut edges = 50_000usize;
    let mut declared = false;
    let mut bundled_with = false;
    for (i, line) in text.lines().enumerate() {
        if line.len() > 8192 || line.contains(['\t', '\r', '\0']) {
            return None;
        }
        if line.is_empty() {
            section = "";
            continue;
        }
        let body = line.trim_start_matches(' ');
        let indent = line.len() - body.len();
        match (section, indent) {
            (_, 0) => {
                match body {
                    "GEM" if first => first = false,
                    "DEPENDENCIES" if !declared => declared = true,
                    "PLATFORMS" | "CHECKSUMS" | "RUBY VERSION" | "BUNDLED WITH" => (),
                    _ => return None,
                }
                section = body;
            }
            ("GEM", 2) if !specs && body == "remote: https://rubygems.org/" => (),
            ("GEM", 2) if !specs && body == "remote: http://rubygems.org/" => shared = false,
            ("GEM", 2) if !specs && body == "specs:" => specs = true,
            ("GEM", 4) if specs => {
                let (name, raw) = body.strip_suffix(')')?.split_once(" (")?;
                let version = raw.split_once('-').map_or(raw, |(v, _)| v);
                if entries.len() == limit || !native::plain(name) || !native::plain(raw) {
                    return None;
                }
                entries.push((name, version, i + 1, Vec::new()));
            }
            ("GEM", 6) if specs => {
                edges = edges.checked_sub(1)?;
                entries.last_mut()?.3.push(body.split_whitespace().next()?);
            }
            ("DEPENDENCIES", 2) => {
                let name = body.split_whitespace().next()?;
                if direct.len() == limit || !native::plain(name) || !direct.insert(name) {
                    return None;
                }
            }
            ("BUNDLED WITH", 3) => bundled_with = semver::Version::parse(body).is_ok(),
            ("PLATFORMS" | "CHECKSUMS", 2) | ("RUBY VERSION", 3) => (),
            _ => return None,
        }
    }
    let mut locked = BTreeMap::new();
    for (name, version, line, mut children) in entries {
        // Trivy preserves repeated dependency constraints as repeated CycloneDX edges.
        children.sort_unstable();
        // Trivy retains the last platform's line; OSV reads every platform.
        if let Some((old, _, deps)) = locked.insert(name, (version, line, children))
            && (old != version || deps != locked[name].2)
        {
            return None;
        }
    }
    if !declared || locked.is_empty() {
        return None;
    }
    // Trivy only labels resolved specs. OSV must still review declarations absent on this platform.
    shared &= direct.iter().all(|name| locked.contains_key(name));
    let indices: BTreeMap<_, _> = locked.keys().copied().zip(0..).collect();
    let mut graph = vec![BTreeSet::new(); locked.len()];
    let mut roots = BTreeSet::new();
    let mut packages = Vec::with_capacity(locked.len());
    for (i, (name, (version, line, children))) in locked.iter().enumerate() {
        let relation = if direct.contains(name) {
            roots.insert(i);
            "direct"
        } else {
            "indirect"
        };
        let mut deps = Vec::new();
        for child in children {
            // BUNDLED WITH records the resolver version, not an installed gem.
            if *child == "bundler" && !locked.contains_key(child) {
                shared &= bundled_with;
                continue;
            }
            graph[i].insert(*indices.get(child)?);
            deps.push(format!("{child}@{}", locked[child].0));
        }
        let (mut pkg, stable) = native::gem(name, version, Some(relation), deps)?;
        shared &= stable;
        pkg.metadata.insert(
            "Locations".into(),
            json!([{"StartLine":line,"EndLine":line}]),
        );
        packages.push(pkg);
    }
    native::rooted(&graph, &roots)?;
    (inventory || shared).then_some((packages, shared))
}

#[test]
fn platform_variants_must_agree_on_versions_and_edges() {
    let lock = "GEM\n  specs:\n    app (1.0)\n      rack (~> 2.0)\n    rack (2.0.5)\n    rack (2.0.5-java)\n\nDEPENDENCIES\n  app\n";
    let (rows, shared) = parse(lock, 3, false).unwrap();
    assert!(shared);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].metadata["DependsOn"], json!(["rack@2.0.5"]));
    assert_eq!(rows[1].metadata["Locations"][0]["StartLine"], 6);
    let repeated = lock.replace("      rack", "      rack (>= 2)\n      rack");
    let (rows, _) = parse(&repeated, 3, true).unwrap();
    assert_eq!(
        rows[0].metadata["DependsOn"],
        json!(["rack@2.0.5", "rack@2.0.5"])
    );
    assert!(parse(lock, 2, true).is_none());
    let tool = lock.replace("      rack", "      bundler (>= 1.0)\n      rack");
    assert!(parse(&tool, 3, false).is_none());
    let (rows, _) = parse(&format!("{tool}\nBUNDLED WITH\n   2.2.0\n"), 3, false).unwrap();
    assert_eq!(rows[0].metadata["DependsOn"], json!(["rack@2.0.5"]));
    for inventory in [
        tool,
        format!("{lock}  missing\n"),
        lock.replace("2.0.5", "2.0.5.rc1"),
        lock.replace("GEM\n", "GEM\n  remote: http://rubygems.org/\n"),
    ] {
        assert!(parse(&inventory, 3, false).is_none());
        let (rows, shared) = parse(&inventory, 3, true).unwrap();
        assert!(!shared);
        assert_eq!(rows.len(), 2);
    }
    for bad in [
        lock.replace("2.0.5-java", "2.0.6-java"),
        lock.replace("-java)", "-java)\n      app"),
        lock.replace("rack (~>", "missing (~>"),
        lock.replace("GEM", "GIT"),
        lock.replace("GEM", "PATH"),
        lock.replace("  specs:", "  revision: 0123\n  specs:"),
    ] {
        assert!(parse(&bad, 3, true).is_none());
    }
}
