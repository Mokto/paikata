use super::{Package, license, native};
use serde::Deserialize;
use serde_json::{json, value::RawValue};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize)]
struct Object<'a>(
    #[serde(borrow, deserialize_with = "native::unique")] BTreeMap<String, &'a RawValue>,
);

impl<'a> Object<'a> {
    fn parse(text: &'a str) -> Option<Self> {
        let fields: Self = serde_json::from_str(text).ok()?;
        // Both Go readers also match struct fields case-insensitively.
        fields
            .0
            .keys()
            .all(|k| k.is_ascii() && !k.contains(|c: char| c.is_ascii_uppercase()))
            .then_some(fields)
    }

    fn links(&self, key: &str) -> Option<BTreeSet<String>> {
        let Some(raw) = self.0.get(key) else {
            return Some(BTreeSet::new());
        };
        // Unlike the fields above, package names are map keys, which Go compares exactly.
        let links: Self = serde_json::from_str(raw.get()).ok()?;
        for value in links.0.values() {
            serde_json::from_str::<String>(value.get()).ok()?;
        }
        Some(links.0.into_keys().filter(|n| n.contains('/')).collect())
    }
}

fn licenses(raw: &RawValue) -> Option<Vec<String>> {
    if raw.get().len() > 16 << 10 {
        return None;
    }
    let mut names = Vec::new();
    let mut add = |name: &str| {
        let name = license::normalize(name);
        if names.len() == 4 || name.is_empty() || names.contains(&name) {
            return None;
        }
        names.push(name);
        Some(())
    };
    if raw.get().starts_with('[') {
        for name in serde_json::from_str::<Vec<String>>(raw.get()).ok()? {
            add(&name)?;
        }
    } else {
        // Only scalar declarations split on lowercase separators. SPDX OR/AND stay intact.
        let value: String = serde_json::from_str(raw.get()).ok()?;
        for name in value
            .split(',')
            .flat_map(|s| s.split(" or "))
            .flat_map(|s| s.split(" and "))
        {
            add(name)?;
        }
    }
    Some(names)
}

pub(super) fn parse(text: &str, manifest: Option<&str>, limit: usize) -> Option<Vec<Package>> {
    native::distinct(text)?;
    let lock = Object::parse(text)?;
    if let Some(aliases) = lock.0.get("aliases")
        && !serde_json::from_str::<Vec<&RawValue>>(aliases.get())
            .ok()?
            .is_empty()
    {
        return None;
    }
    let mut declared = BTreeSet::new();
    if let Some(text) = manifest {
        let project = Object::parse(text)?;
        declared = project.links("require")?;
        declared.extend(project.links("require-dev")?);
    }
    let mut packages = Vec::new();
    let mut ids = BTreeMap::new();
    let mut direct = BTreeSet::new();
    let mut requirements = Vec::new();
    let mut remaining = 100_000usize;
    let lines: Vec<_> = text.match_indices('\n').map(|(i, _)| i).collect();
    let line = |offset| lines.partition_point(|&i| i < offset) + 1;
    for key in ["packages", "packages-dev"] {
        let Some(array) = lock.0.get(key) else {
            continue;
        };
        let entries: Vec<&RawValue> = serde_json::from_str(array.get()).ok()?;
        if entries.len() > limit - packages.len() {
            return None;
        }
        for raw in entries {
            let entry = Object::parse(raw.get())?;
            let fields = &entry.0;
            let name: String = serde_json::from_str(fields.get("name")?.get()).ok()?;
            let version: String = serde_json::from_str(fields.get("version")?.get()).ok()?;
            let index = packages.len();
            if ids.insert(name.clone(), index).is_some() {
                return None;
            }
            // Offline Packagist matches use the locked version even when dist carries a commit.
            if let Some(dist) = fields.get("dist") {
                let dist = Object::parse(dist.get())?;
                if let Some(value) = dist.0.get("reference") {
                    let reference: String = serde_json::from_str(value.get()).ok()?;
                    if !reference.is_empty()
                        && !reference.contains('.')
                        && !(reference.len() == 40
                            && reference.bytes().all(|b| b.is_ascii_hexdigit()))
                    {
                        return None;
                    }
                }
            }
            let role = if declared.contains(&name) {
                direct.insert(index);
                Some("direct")
            } else {
                manifest.map(|_| "indirect")
            };
            let mut pkg = native::package("composer", &name, &version, role, vec![])?;
            if let Some(raw) = fields.get("license")
                && let names = licenses(raw)?
                && !names.is_empty()
            {
                pkg.metadata.insert("Licenses".into(), json!(names));
            }
            if key == "packages-dev" {
                pkg.metadata.insert("Dev".into(), json!(true));
            }
            let span = text.substr_range(raw.get())?;
            pkg.metadata.insert(
                "Locations".into(),
                json!([{"StartLine":line(span.start),"EndLine":line(span.end)}]),
            );
            let deps = entry.links("require")?;
            remaining = remaining.checked_sub(deps.len())?;
            requirements.push(deps);
            packages.push(pkg);
        }
    }
    if packages.is_empty() {
        return None;
    }
    let mut graph = Vec::new();
    for (i, deps) in requirements.into_iter().enumerate() {
        // Trivy leaves out a requirement another package replaces or provides.
        let children: BTreeSet<_> = deps.iter().filter_map(|n| ids.get(n).copied()).collect();
        if children.contains(&i) {
            return None;
        }
        if !children.is_empty() {
            let mut edges = children
                .iter()
                .map(|&j| packages[j].id.as_deref())
                .collect::<Option<Vec<_>>>()?;
            edges.sort_unstable();
            let edges = json!(edges);
            packages[i].metadata.insert("DependsOn".into(), edges);
        }
        graph.push(children);
    }
    native::rooted(&graph, &direct)?;
    native::sort(&mut packages);
    Some(packages)
}

#[test]
fn locked_edges_use_installed_versions_and_manifest_directness() {
    let lock = r#"{"packages":[
        {"name":"demo/app","version":"1.0.0","require":{"php":"^8","ext-json":"*","ext-vendor/lib":"^2"}},
        {"name":"ext-vendor/lib",
         "version":"v2.1.0","license":"MIT or BSD-2-Clause"}],
        "packages-dev":[{"name":"demo/test","version":"1.0.0","license":["MIT OR BSD-2-Clause"]}]}"#;
    let project = r#"{"require":{"demo/app":"*"},"require-dev":{"demo/test":"^1"}}"#;
    let rows = parse(lock, Some(project), 3).unwrap();
    assert_eq!(
        rows[0].metadata["DependsOn"],
        json!(["ext-vendor/lib@v2.1.0"])
    );
    assert_eq!(rows[1].relationship.as_deref(), Some("direct"));
    assert_eq!(rows[1].metadata["Dev"], true);
    assert_eq!(rows[1].metadata["Licenses"], json!(["MIT OR BSD-2-Clause"]));
    assert_eq!(rows[2].relationship.as_deref(), Some("indirect"));
    assert_eq!(
        rows[2].metadata["Locations"],
        json!([{"StartLine":3,"EndLine":4}])
    );
    assert_eq!(rows[2].metadata["Licenses"], json!(["MIT", "BSD-2-Clause"]));
    assert!(
        parse(lock, None, 3)
            .unwrap()
            .iter()
            .all(|p| p.relationship.is_none())
    );
    assert!(parse(lock, None, 2).is_none());
    for input in [
        lock.replace("demo/test", "demo/app"),
        lock.replace("\"name\":", "\"Name\":\"x/y\",\"name\":"),
        lock.replace("\"^2\"", "false"),
    ] {
        assert!(parse(&input, Some(project), 3).is_none());
    }
    let replaced = lock.replace("\"^2\"", "\"^2\",\"missing/Dep\":\"*\"");
    let rows = parse(&replaced, Some(project), 3).unwrap();
    assert_eq!(
        rows[0].metadata["DependsOn"],
        json!(["ext-vendor/lib@v2.1.0"])
    );
}
