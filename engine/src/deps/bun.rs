use super::{Package, native, node::valid_name};
use serde::Deserialize;
use serde_json::{json, value::RawValue};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize)]
struct Object<'a>(
    #[serde(borrow, deserialize_with = "native::unique")] BTreeMap<&'a str, &'a RawValue>,
);

fn strings(raw: &RawValue) -> Option<BTreeMap<&str, &RawValue>> {
    let Object(fields) = serde_json::from_str(raw.get()).ok()?;
    fields
        .values()
        .all(|v| v.get().starts_with('"'))
        .then_some(fields)
}

// Blank generated trailing commas in place so RawValue spans still refer to the original lines.
fn jsonc(text: &str) -> Option<String> {
    if text.contains('\\') {
        return None;
    }
    let mut bytes = text.as_bytes().to_vec();
    let mut quoted = false;
    let mut comma = None;
    let mut previous = None;
    for (i, b) in text.bytes().enumerate() {
        if b == b'"' {
            quoted = !quoted;
        }
        if quoted || b.is_ascii_whitespace() {
            continue;
        }
        if b == b',' && matches!(previous, Some(b',' | b'[' | b'{')) {
            return None;
        }
        previous = Some(b);
        if matches!(b, b'}' | b']')
            && let Some(at) = comma
        {
            bytes[at] = b' ';
        }
        comma = (b == b',').then_some(i);
    }
    String::from_utf8(bytes).ok()
}

pub(super) fn parse(text: &str, limit: usize) -> Option<Vec<Package>> {
    let text = jsonc(text)?;
    native::distinct(&text)?;
    let Object(lock) = serde_json::from_str(&text).ok()?;
    if lock.get("lockfileVersion")?.get() != "1"
        || lock.iter().any(|(key, value)| match *key {
            "lockfileVersion" | "workspaces" | "packages" => false,
            "configVersion" => !matches!(value.get(), "0" | "1"),
            // Trivy ignores these; OSV-Scanner always reads a Bun lock itself.
            "overrides"
            | "trustedDependencies"
            | "patchedDependencies"
            | "catalog"
            | "catalogs" => false,
            _ => true,
        })
    {
        return None;
    }
    let Object(workspaces) = serde_json::from_str(lock.get("workspaces")?.get()).ok()?;
    let Object(packages) = serde_json::from_str(lock.get("packages")?.get()).ok()?;
    if workspaces.len() != 1 || packages.len() > limit {
        return None;
    }
    let Object(root) = serde_json::from_str(workspaces.get("")?.get()).ok()?;
    let paths: BTreeMap<_, _> = packages.keys().copied().zip(0..).collect();
    let mut prod = Vec::new();
    let mut direct = BTreeSet::new();
    for (field, raw) in root {
        match field {
            "name" | "version" if raw.get().starts_with('"') => continue,
            "dependencies" | "devDependencies" | "peerDependencies" | "optionalDependencies" => {}
            _ => return None,
        }
        for name in strings(raw)?.into_keys() {
            if !valid_name(name) {
                return None;
            }
            let index = *paths.get(name)?;
            direct.insert(index);
            if field != "devDependencies" {
                prod.push(index);
            }
        }
    }
    let lines: Vec<_> = text.match_indices('\n').map(|(i, _)| i).collect();
    let line = |offset| lines.partition_point(|&i| i < offset) + 1;
    let mut entries = Vec::new();
    let mut graph = Vec::new();
    let mut parents = BTreeMap::new();
    let mut lookups = 200_000usize;
    for (path, raw) in packages {
        let (id, registry, Object(info), hash): (&str, &str, Object, &str) =
            serde_json::from_str(raw.get()).ok()?;
        let (name, version) = id.rsplit_once('@')?;
        if !valid_name(name)
            || !registry.is_empty()
            || !super::node::integrity(hash)
            || path.len() > 1024
            || version.len() > 64
            || semver::Version::parse(version).is_err()
        {
            return None;
        }
        if path != name {
            let parent = path.strip_suffix(name)?.strip_suffix('/')?;
            // A scoped name is one path segment. Parents sort before their installations.
            if !parents.contains_key(parent) {
                return None;
            }
            parents.insert(path, parent);
        } else {
            parents.insert(path, "");
        }
        let mut children = BTreeSet::new();
        let mut deps = BTreeMap::new();
        for (field, value) in info {
            match field {
                "os" | "cpu" | "bin" if value.get().starts_with('"') => {}
                "bundled" if matches!(value.get(), "true" | "false") => {}
                "optionalPeers" => {
                    serde_json::from_str::<Vec<String>>(value.get()).ok()?;
                }
                "dependencies" => deps = strings(value)?,
                "optionalDependencies" | "peerDependencies" | "bin" => {
                    strings(value)?;
                }
                _ => return None,
            }
        }
        for dep in deps.into_keys() {
            if !valid_name(dep) {
                return None;
            }
            let mut dir = path;
            loop {
                lookups = lookups.checked_sub(1)?;
                if dir.is_empty() {
                    children.insert(*paths.get(dep)?);
                    break;
                }
                if let Some(&child) = paths.get(format!("{dir}/{dep}").as_str()) {
                    children.insert(child);
                    break;
                }
                dir = parents[dir];
            }
        }
        graph.push(children);
        entries.push((id, text.substr_range(raw.get())?));
    }
    // Resolve production reachability before merging copies: their nearest children can differ.
    let production = native::walk(&graph, prod);
    let mut copies = BTreeMap::<_, Vec<usize>>::new();
    for (i, (id, _)) in entries.iter().enumerate() {
        copies.entry(*id).or_default().push(i);
    }
    let mut packages = Vec::new();
    for (id, mut indices) in copies {
        let (name, version) = id.rsplit_once('@')?;
        let role = if indices.iter().any(|i| direct.contains(i)) {
            "direct"
        } else {
            "indirect"
        };
        let deps: BTreeSet<_> = indices
            .iter()
            .flat_map(|&i| &graph[i])
            .map(|&j| entries[j].0)
            .collect();
        let mut pkg = native::package(
            "npm",
            name,
            version,
            Some(role),
            deps.into_iter().map(String::from).collect(),
        )?;
        if indices.iter().all(|i| !production.contains(i)) {
            pkg.metadata.insert("Dev".into(), json!(true));
        }
        indices.sort_unstable_by_key(|&i| entries[i].1.start);
        let locations = indices
            .into_iter()
            .map(|i| {
                let span = &entries[i].1;
                json!({"StartLine":line(span.start),"EndLine":line(span.end)})
            })
            .collect();
        pkg.metadata
            .insert("Locations".into(), serde_json::Value::Array(locations));
        packages.push(pkg);
    }
    Some(packages)
}

#[test]
fn copies_resolve_before_merging_and_keep_their_source_lines() {
    let lock = r#"{"lockfileVersion":1,"workspaces":{"":{"dependencies":{"a":"1"},"devDependencies":{"@x/b":"1"},}},"packages":{
        "a":["a@1.0.0","",{"dependencies":{"leaf":"1"},"optionalDependencies":{"unused":"*"}},"sha512-AA=="],
        "leaf":["leaf@1.0.0","",{},"sha512-AA=="],
        "@x/b":["@x/b@1.0.0","",{"dependencies":{"a":"1"}},"sha512-AA=="],
        "@x/b/a":["a@1.0.0","",{"dependencies":{"leaf":"2"}},
            "sha512-AA=="],
        "@x/b/leaf":["leaf@2.0.0","",{},"sha512-AA=="],
    },}"#;
    let rows = parse(lock, 5).unwrap();
    assert_eq!(rows.len(), 4);
    let pkg = |id: &str| rows.iter().find(|p| p.id.as_deref() == Some(id)).unwrap();
    let a = pkg("a@1.0.0");
    assert_eq!(a.relationship.as_deref(), Some("direct"));
    assert_eq!(
        a.metadata["Locations"],
        json!([{"StartLine":2,"EndLine":2},{"StartLine":5,"EndLine":6}])
    );
    assert_eq!(a.metadata["DependsOn"], json!(["leaf@1.0.0", "leaf@2.0.0"]));
    assert!(!a.metadata.contains_key("Dev"));
    assert!(!pkg("leaf@1.0.0").metadata.contains_key("Dev"));
    assert_eq!(pkg("leaf@2.0.0").metadata["Dev"], true);
    assert!(parse(lock, 4).is_none());
    for bad in [
        lock.replace("@x/b/leaf", "missing/leaf"),
        lock.replace("leaf@1.0.0", "alias@1.0.0"),
        lock.replace("leaf@1.0.0", "leaf@workspace:app"),
        lock.replace("leaf@1.0.0", "leaf@file:../other"),
        lock.replace("\"leaf\":\"1\"", "\"other\":\"1\""),
        lock.replace("\"leaf\":\"1\"", "\"leaf\":\"1\",\"leaf\":\"2\""),
        lock.replace("{}", "{,}"),
        lock.replace("},}", "},,}"),
    ] {
        assert!(parse(&bad, 5).is_none());
    }
}
