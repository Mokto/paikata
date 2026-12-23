use super::{Package, native};
use crate::scanners::osv;
use serde::Deserialize;
use serde_json::{json, value::RawValue};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Lock<'a> {
    version: u8,
    #[serde(borrow, deserialize_with = "native::unique")]
    dependencies: BTreeMap<&'a str, Target<'a>>,
}

#[derive(Deserialize)]
struct Target<'a>(
    #[serde(borrow, deserialize_with = "native::unique")] BTreeMap<&'a str, &'a RawValue>,
);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    resolved: Option<&'a str>,
    #[serde(default, deserialize_with = "native::unique")]
    dependencies: BTreeMap<&'a str, String>,
    #[serde(rename = "contentHash")]
    _hash: Option<&'a str>,
    #[serde(rename = "requested")]
    _requested: Option<&'a str>,
}

pub(super) fn lock(text: &str, mut limit: usize) -> Option<Vec<Package>> {
    let lock: Lock = serde_json::from_str(text).ok()?;
    if !matches!(lock.version, 1 | 2) {
        return None;
    }
    let lines: Vec<_> = text.match_indices('\n').map(|(i, _)| i).collect();
    let line = |offset| lines.partition_point(|&i| i < offset) + 1;
    let mut names = BTreeMap::new();
    let mut ids = BTreeMap::new();
    let mut packages: Vec<Package> = Vec::new();
    let mut graph = Vec::new();
    let mut edges = 100_000usize;
    let mut direct = BTreeSet::new();
    for Target(target) in lock.dependencies.into_values() {
        limit = limit.checked_sub(target.len())?;
        let mut local = BTreeMap::new();
        let mut pending = Vec::new();
        for (name, raw) in target {
            let entry: Entry = serde_json::from_str(raw.get()).ok()?;
            let project = entry.kind == "Project";
            let identity = (name, project);
            if !native::plain(name)
                || names
                    .insert(name.to_ascii_lowercase(), identity)
                    .is_some_and(|old| old != identity)
            {
                return None;
            }
            edges = edges.checked_sub(entry.dependencies.len())?;
            if project && entry.resolved.is_none() {
                continue;
            }
            let relation = match entry.kind {
                "Direct" => "direct",
                "Transitive" | "CentralTransitive" => "indirect",
                _ => return None,
            };
            let version = entry.resolved?;
            let index = *ids.entry((name, version)).or_insert(packages.len());
            if index == packages.len() {
                let mut pkg = native::package("nuget", name, version, Some(relation), vec![])?;
                pkg.metadata.insert("Locations".into(), json!([]));
                packages.push(pkg);
                graph.push(BTreeSet::new());
                if relation == "direct" {
                    direct.insert(index);
                }
            }
            let pkg = &mut packages[index];
            if pkg.relationship.as_deref()? != relation {
                return None;
            }
            let span = text.substr_range(raw.get())?;
            pkg.metadata
                .get_mut("Locations")?
                .as_array_mut()?
                .push(json!({"StartLine":line(span.start),"EndLine":line(span.end)}));
            local.insert(name, index);
            pending.push((index, entry.dependencies));
        }
        // Each framework resolves its own edges before equal installations are merged.
        for (index, deps) in pending {
            for name in deps.keys() {
                graph[index].insert(*local.get(name)?);
            }
        }
    }
    if packages.is_empty() {
        return None;
    }
    native::rooted(&graph, &direct)?;
    for (i, children) in graph.iter().enumerate() {
        let locations = packages[i].metadata.get_mut("Locations")?.as_array_mut()?;
        locations.sort_by_key(|v| (v["StartLine"].as_u64(), v["EndLine"].as_u64()));
        if !children.is_empty() {
            let deps: BTreeSet<_> = children
                .iter()
                .map(|&j| packages[j].id.as_deref())
                .collect::<Option<_>>()?;
            let deps = json!(deps);
            packages[i].metadata.insert("DependsOn".into(), deps);
        }
    }
    native::sort(&mut packages);
    Some(packages)
}

pub(super) fn xml(
    text: &str,
    file: &str,
    limit: usize,
    scan: &mut Option<osv::Scan>,
) -> Option<(Vec<Package>, usize)> {
    if text.split('<').any(|tag| tag.matches('=').count() > 128) {
        return None;
    }
    if text.contains("<![CDATA[") {
        return None;
    }
    let doc = native::xml(text)?;
    let config = file.ends_with("packages.config");
    let project = osv::project(file);
    let root = doc.root_element();
    if !root.has_tag_name(if config { "packages" } else { "Project" }) {
        return None;
    }
    let mut seen = BTreeSet::new();
    let mut packages = Vec::new();
    for node in root.descendants().filter(|n| n.is_element()) {
        let tag = node.tag_name().name();
        if !matches!(tag, "package" | "PackageReference" | "PackageVersion") {
            continue;
        }
        if seen.len() == limit || node.attributes().any(|a| a.namespace().is_some()) {
            return None;
        }
        let (name, version, dev) = if config {
            if tag != "package" || node.parent()? != root {
                return None;
            }
            let dev = match node.attribute("developmentDependency") {
                None | Some("false" | "False" | "0") => false,
                Some("true" | "True" | "1") => true,
                _ => return None,
            };
            (node.attribute("id")?, node.attribute("version")?, dev)
        } else {
            let parent = node.parent()?;
            if tag == "package"
                || !parent.has_tag_name("ItemGroup")
                || parent.parent()? != root
                || node.attribute("Update").is_some()
            {
                return None;
            }
            (
                node.attribute("Include")?,
                node.attribute("Version")?,
                false,
            )
        };
        if !native::plain(name) || !seen.insert(name.to_ascii_lowercase()) {
            return None;
        }
        // Trivy skips development packages; Scalibr reads PackageReference, not PackageVersion.
        if !project && !dev {
            let mut pkg = native::package("nuget", name, version, None, vec![])?;
            if config {
                pkg.id = None;
            }
            packages.push(pkg);
        }
        if let Some(scan) = scan
            && tag != "PackageVersion"
        {
            scan.locked("nuget", name, version, file, project)?;
        }
    }
    if !project && packages.is_empty() {
        return None;
    }
    native::sort(&mut packages);
    Some((packages, seen.len()))
}

#[test]
fn targets_resolve_children_locally_and_merge_locations() {
    let text = r#"{"version":2,"dependencies":{
"net9.0":{
  "App":{"type":"Direct","resolved":"1.0.0","dependencies":{"Lib":"1.0"}},
  "Lib":{"type":"Transitive","resolved":"1.0.0.1"}
},
"net8.0":{
  "App":{"type":"Direct","resolved":"1.0.0","dependencies":{"Lib":"1.0"}},
  "Lib":{"type":"Transitive","resolved":"1.0.0"}
}}}"#;
    let rows = lock(text, 4).unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(
        rows[0].metadata["Locations"],
        json!([{"StartLine":3,"EndLine":3},{"StartLine":7,"EndLine":7}])
    );
    assert_eq!(
        rows[0].metadata["DependsOn"],
        json!(["Lib@1.0.0", "Lib@1.0.0.1"])
    );
    assert_eq!(
        rows[1].metadata["Identifier"]["PURL"],
        "pkg:nuget/Lib@1.0.0"
    );
    assert!(lock(text, 3).is_none());
    for bad in [
        text.replace("net8.0", "net9.0"),
        text.replacen("Direct", "Transitive", 1),
        text.replacen("\"Lib\":{", "\"Other\":{", 1),
        text.replacen("\"resolved\":", "\"Resolved\":\"2.0.0\",\"resolved\":", 1),
        text.replacen("\"1.0\"", "false", 1),
    ] {
        assert!(lock(&bad, 4).is_none());
    }
}
