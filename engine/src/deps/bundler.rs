use super::{Package, native};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn parse(text: &str, limit: usize) -> Option<(Vec<Package>, bool)> {
    let mut shared = true;
    let mut section = "";
    let mut specs = false;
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
                section = match body {
                    "GEM" => {
                        shared &= entries.is_empty();
                        "GEM"
                    }
                    // Trivy reads a gem from Git or a folder like any other.
                    "GIT" | "PATH" => {
                        shared = false;
                        "GEM"
                    }
                    "DEPENDENCIES" if !declared => {
                        declared = true;
                        body
                    }
                    "PLATFORMS" | "CHECKSUMS" | "RUBY VERSION" | "BUNDLED WITH" => body,
                    _ => return None,
                };
                specs = false;
            }
            ("GEM", 2) if !specs && body == "specs:" => specs = true,
            ("GEM", 2) if !specs => match body.split_once(": ")? {
                ("remote", url) => shared &= url == "https://rubygems.org/",
                ("revision" | "ref" | "branch" | "tag" | "glob" | "submodules", _) => {}
                _ => return None,
            },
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
                // Bundler marks a gem with its own source as `name!`, which Trivy doesn't recognize
                // as a direct dependency.
                let name = body.split_whitespace().next()?;
                if direct.len() == limit
                    || !native::plain(name.strip_suffix('!').unwrap_or(name))
                    || !direct.insert(name)
                {
                    return None;
                }
            }
            ("BUNDLED WITH", 2 | 3) => bundled_with = semver::Version::parse(body).is_ok(),
            ("PLATFORMS" | "CHECKSUMS", 2) | ("RUBY VERSION", 2 | 3) => (),
            _ => return None,
        }
    }
    let mut locked = BTreeMap::<_, (_, _, Vec<_>)>::new();
    let mut edges = BTreeMap::new();
    for (name, version, line, mut children) in entries {
        // Trivy preserves repeated dependency constraints as repeated CycloneDX edges.
        children.sort_unstable();
        // Of a gem's platforms, Trivy keeps the last version and line, and the last edges any
        // copy of that version lists. OSV reads every platform.
        if children.is_empty() {
            children = edges.get(&(name, version)).cloned().unwrap_or_default();
        } else {
            edges.insert((name, version), children.clone());
        }
        if let Some((old, _, deps)) = locked.insert(name, (version, line, children)) {
            shared &= old == version && deps == locked[name].2;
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
            // Trivy leaves out a dependency the lock doesn't resolve.
            let Some(&index) = indices.get(child) else {
                shared = false;
                continue;
            };
            graph[i].insert(index);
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
    Some((packages, shared))
}

#[test]
fn platform_variants_must_agree_on_versions_and_edges() {
    let lock = "GEM\n  specs:\n    app (1.0)\n      rack (~> 2.0)\n    rack (2.0.5)\n    rack (2.0.5-java)\n\nDEPENDENCIES\n  app\n";
    let (rows, shared) = parse(lock, 3).unwrap();
    assert!(shared);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].metadata["DependsOn"], json!(["rack@2.0.5"]));
    assert_eq!(rows[1].metadata["Locations"][0]["StartLine"], 6);
    let repeated = lock.replace("      rack", "      rack (>= 2)\n      rack");
    let (rows, _) = parse(&repeated, 3).unwrap();
    assert_eq!(
        rows[0].metadata["DependsOn"],
        json!(["rack@2.0.5", "rack@2.0.5"])
    );
    assert!(parse(lock, 2).is_none());
    let tool = lock.replace("      rack", "      bundler (>= 1.0)\n      rack");
    let (rows, _) = parse(&format!("{tool}\nBUNDLED WITH\n   2.2.0\n"), 3).unwrap();
    assert_eq!(rows[0].metadata["DependsOn"], json!(["rack@2.0.5"]));
    // These read the same packages but leave OSV to extract the lock itself.
    for inventory in [
        tool,
        format!("{lock}  missing\n"),
        lock.replace("2.0.5", "2.0.5.rc1"),
        lock.replace("GEM\n", "GEM\n  remote: http://rubygems.org/\n"),
    ] {
        let (rows, shared) = parse(&inventory, 3).unwrap();
        assert!(!shared);
        assert_eq!(rows.len(), 2);
    }
    // The last platform's version wins, and a copy without edges keeps the earlier one's.
    let (rows, shared) = parse(&lock.replace("2.0.5-java", "2.0.6-java"), 3).unwrap();
    assert!(!shared);
    assert_eq!(rows[0].metadata["DependsOn"], json!(["rack@2.0.6"]));
    let copies = lock.replace("rack (2.0.5)", "app (1.0-java)\n    rack (2.0.5)");
    let (rows, _) = parse(&copies, 4).unwrap();
    assert_eq!(rows[0].metadata["DependsOn"], json!(["rack@2.0.5"]));
    let (rows, _) = parse(&lock.replace("rack (~>", "missing (~>"), 3).unwrap();
    assert!(!rows[0].metadata.contains_key("DependsOn"));
    let git = lock
        .replace("  app\n", "  app!\n\nBUNDLED WITH\n  4.0.12\n")
        .replace("GEM", "PATH\n  remote: .\n  specs:\n    own (0.1)\n\nGEM");
    let (rows, shared) = parse(&git, 4).unwrap();
    assert!(!shared);
    // Trivy doesn't recognize `app!` as a direct dependency.
    assert!(
        rows.iter()
            .all(|p| p.relationship.as_deref() == Some("indirect"))
    );
    assert_eq!(rows.len(), 3);
    for bad in [
        lock.replace("GEM", "PLUGIN SOURCE"),
        lock.replace("  specs:", "  unknown: 0123\n  specs:"),
        lock.replace("DEPENDENCIES", "DEPENDENCIES\n  app\n\nDEPENDENCIES"),
    ] {
        assert!(parse(&bad, 4).is_none());
    }
}
