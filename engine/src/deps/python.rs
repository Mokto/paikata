use super::{Package, native};
use crate::upgrade::pypi;
use serde::Deserialize;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use toml::{Table, Value};

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Lock {
    version: Option<u32>,
    revision: Option<u32>,
    requires_python: Option<String>,
    metadata: Option<Table>,
    resolution_markers: Option<serde::de::IgnoredAny>,
    options: Option<serde::de::IgnoredAny>,
    manifest: Option<Table>,
    package: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Entry {
    name: String,
    version: String,
    source: Option<Table>,
    dependencies: Option<Value>,
    optional: Option<bool>,
    marker: Option<String>,
    description: Option<String>,
    python_versions: Option<String>,
    #[serde(default)]
    dev_dependencies: BTreeMap<String, Vec<Table>>,
    #[serde(default)]
    optional_dependencies: BTreeMap<String, Vec<Table>>,
    category: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde::de::IgnoredAny>,
}

fn uv_edge(edge: &Table, ids: &BTreeMap<&str, usize>) -> Option<usize> {
    if edge.keys().any(|k| {
        !matches!(
            k.as_str(),
            "name" | "marker" | "extra" | "version" | "source"
        )
    }) {
        return None;
    }
    ids.get(edge.get("name")?.as_str()?).copied()
}

fn project(text: &str) -> Option<(BTreeSet<String>, BTreeSet<String>)> {
    let doc: Table = toml::from_str(text).ok()?;
    let empty = Table::new();
    let section = |t: &Table| t.keys().all(|k| !k.bytes().any(|b| b.is_ascii_uppercase()));
    let project = doc.get("project").map_or(Some(&empty), Value::as_table)?;
    let tool = doc.get("tool").map_or(Some(&empty), Value::as_table)?;
    let poetry = tool.get("poetry").map_or(Some(&empty), Value::as_table)?;
    let legacy = poetry
        .get("dependencies")
        .map_or(Some(&empty), Value::as_table)?;
    if ![&doc, project, tool, poetry].into_iter().all(section) {
        return None;
    }
    let mut main = BTreeSet::new();
    let mut group = BTreeSet::new();
    let mut pep = |items: &Value| -> Option<()> {
        for item in items.as_array()? {
            let raw = item.as_str()?.trim_start();
            let end = raw
                .find(|c: char| c.is_whitespace() || "><=([".contains(c))
                .unwrap_or(raw.len());
            let name = &raw[..end];
            if !native::plain(name) {
                return None;
            }
            main.insert(pypi::normalize(name));
        }
        Some(())
    };
    // Trivy takes the PEP 621 declarations in preference to the Poetry table,
    // whereas upgrade verification must consider constraints from both.
    if project.contains_key("dependencies") || project.contains_key("optional-dependencies") {
        if let Some(items) = project.get("dependencies") {
            pep(items)?;
        }
        if let Some(extras) = project.get("optional-dependencies") {
            for items in extras.as_table()?.values() {
                pep(items)?;
            }
        }
    } else {
        main.extend(legacy.keys().map(|s| pypi::normalize(s)));
    }
    if let Some(groups) = poetry.get("group") {
        for group_data in groups.as_table()?.values() {
            let data = group_data.as_table()?;
            if !section(data) {
                return None;
            }
            if let Some(deps) = data.get("dependencies") {
                group.extend(deps.as_table()?.keys().map(|s| pypi::normalize(s)));
            }
        }
    }
    Some((main, group))
}

fn poetry_edges(
    entry: &Entry,
    ids: &BTreeMap<&str, usize>,
    entries: &[Entry],
) -> Option<BTreeSet<usize>> {
    let mut edges = BTreeSet::new();
    let Some(deps) = &entry.dependencies else {
        return Some(edges);
    };
    for (name, value) in deps.as_table()? {
        let name = pypi::normalize(name);
        let &i = ids.get(name.as_str())?;
        let target = &entries[i];
        // Legacy category=dev packages are not candidates for Poetry's lock edges.
        if target.category.as_deref() == Some("dev") {
            continue;
        }
        if !edges.insert(i) {
            return None;
        }
        let range = match value {
            Value::String(range) => range.as_str(),
            Value::Table(t)
                if t.keys().all(|k| {
                    matches!(
                        k.as_str(),
                        "version" | "markers" | "optional" | "extras" | "python"
                    )
                }) =>
            {
                t.get("version")?.as_str()?
            }
            _ => return None,
        };
        if !pypi::locked(range, &target.version)? {
            return None;
        }
    }
    Some(edges)
}

pub(super) fn parse(
    text: &str,
    uv: bool,
    manifest: Option<&str>,
    limit: usize,
) -> Option<(Vec<Package>, bool, bool)> {
    let lock: Lock = toml::from_str(text).ok()?;
    let entries = lock.package;
    if entries.is_empty() || entries.len() > limit {
        return None;
    }
    if uv {
        if lock.version != Some(1) || lock.metadata.is_some() {
            return None;
        }
        // The members of a workspace have a role of their own.
        if lock
            .manifest
            .as_ref()
            .is_some_and(|m| m.contains_key("members"))
        {
            return None;
        }
    } else if lock.version.is_some()
        || lock.resolution_markers.is_some()
        || lock.options.is_some()
        || lock.manifest.is_some()
        || lock.revision.is_some()
        || lock.requires_python.is_some()
        || lock
            .metadata
            .as_ref()
            .and_then(|m| m.get("lock-version"))
            .is_some_and(|v| !matches!(v.as_str(), Some("1.1" | "2.0" | "2.1")))
    {
        return None;
    }
    let mut shared = lock.revision.is_none_or(|r| r <= 3)
        && lock.resolution_markers.is_none()
        && lock.options.is_none()
        && lock.manifest.is_none();
    let mut ids = BTreeMap::new();
    let mut versions = BTreeSet::new();
    let mut root = None;
    let mut editable = false;
    for (i, p) in entries.iter().enumerate() {
        if p.version.len() > 64
            || !native::plain(&p.name)
            || pypi::normalize(&p.name) != p.name
            || p.name.starts_with('-')
            || p.name.ends_with('-')
            || !versions.insert((&p.name, &p.version))
        {
            return None;
        }
        // uv can lock several versions of a package. Trivy resolves every edge to the last one.
        if ids.insert(p.name.as_str(), i).is_some() {
            if !uv {
                return None;
            }
            shared = false;
        }
        if uv {
            if p.optional.is_some()
                || p.marker.is_some()
                || p.description.is_some()
                || p.python_versions.is_some()
                || !p.groups.is_empty()
                || p.category.is_some()
                || p.extra.keys().any(|k| {
                    !matches!(
                        k.as_str(),
                        "metadata" | "sdist" | "wheels" | "resolution-markers"
                    )
                })
            {
                return None;
            }
            let src = p.source.as_ref()?;
            if src.len() != 1 {
                return None;
            }
            match src.iter().next()? {
                (key, Value::String(url)) if key == "registry" && url.starts_with("https://") => {
                    shared &= url == "https://pypi.org/simple";
                }
                (key, Value::String(dir))
                    if matches!(key.as_str(), "editable" | "virtual")
                        && dir == "."
                        && root.is_none() =>
                {
                    root = Some(i);
                    editable = key == "editable";
                }
                _ => return None,
            }
        } else if p.source.is_some()
            || !p.dev_dependencies.is_empty()
            || !p.optional_dependencies.is_empty()
            || p.extra
                .keys()
                .any(|k| !matches!(k.as_str(), "markers" | "files" | "extras" | "develop"))
        {
            return None;
        }
    }
    let mut direct = BTreeSet::new();
    let mut todo = Vec::new();
    if let Some(i) = root {
        todo.push(i);
    }
    if let Some(text) = manifest {
        let (main, groups) = project(text)?;
        todo.extend(main.iter().filter_map(|s| ids.get(s.as_str()).copied()));
        direct.extend(todo.iter().copied());
        direct.extend(groups.iter().filter_map(|s| ids.get(s.as_str()).copied()));
    }
    let mut graph = Vec::new();
    let mut remaining = 100_000usize;
    for p in &entries {
        let edges = if uv {
            let mut edges = BTreeSet::new();
            if let Some(deps) = &p.dependencies {
                for edge in deps.as_array()? {
                    edges.insert(uv_edge(edge.as_table()?, &ids)?);
                }
            }
            for edge in p.optional_dependencies.values().flatten() {
                edges.insert(uv_edge(edge, &ids)?);
            }
            edges
        } else {
            poetry_edges(p, &ids, &entries)?
        };
        remaining = remaining.checked_sub(edges.len())?;
        graph.push(edges);
    }
    // Trivy decides roles by name, so every version of a package shares the last one's.
    let production = native::walk(&graph, todo);
    let last = |i: usize| ids[entries[i].name.as_str()];
    for (i, p) in entries.iter().enumerate() {
        for edge in p.dev_dependencies.values().flatten() {
            remaining = remaining.checked_sub(1)?;
            graph[i].insert(uv_edge(edge, &ids)?);
        }
        if graph[i].contains(&i) || root.is_some_and(|r| graph[i].contains(&r)) {
            return None;
        }
    }
    if let Some(i) = root {
        direct.extend(graph[i].iter().copied());
    }
    native::rooted(&graph, &direct)?;
    let mut packages = Vec::new();
    for (i, p) in entries.iter().enumerate() {
        let role = if Some(i) == root {
            Some("root")
        } else if direct.contains(&last(i)) {
            Some("direct")
        } else if uv || manifest.is_some() {
            Some("indirect")
        } else {
            None
        };
        let mut deps: Vec<_> = graph[i]
            .iter()
            .map(|&j| format!("{}@{}", entries[j].name, entries[j].version))
            .collect();
        deps.sort_unstable();
        let mut pkg = package(&p.name, &p.version, role, deps)?;
        if (role.is_some() && !production.contains(&last(i)))
            || p.category.as_deref() == Some("dev")
            || (!p.groups.is_empty() && !p.groups.iter().any(|g| g == "main"))
        {
            pkg.metadata.insert("Dev".into(), json!(true));
        }
        packages.push(pkg);
    }
    native::sort(&mut packages);
    Some((packages, editable, shared))
}

pub(super) fn package(
    name: &str,
    version: &str,
    role: Option<&str>,
    deps: Vec<String>,
) -> Option<Package> {
    if version.is_empty() {
        return None;
    }
    let mut pkg = native::package("pypi", name, version, role, deps)?;
    pkg.id = Some(format!("{name}@{version}"));
    Some(pkg)
}

#[test]
fn poetry_checks_ranges_and_preserves_manifest_precedence() {
    let lock = r#"[[package]]
name = "client"
version = "1.0"
[package.dependencies]
Foo_Bar = { version = ">=2,!=2.1.*,<3" }
[[package]]
name = "foo-bar"
version = "2.2.1"
"#;
    let pyproject = r#"[project]
dependencies = ["Client[extra]>=1"]
[tool.poetry.dependencies]
foo-bar = "^2"
"#;
    let parse_lock = |s: &str| parse(s, false, Some(pyproject), 2);
    assert!(
        project("[project]\ndependencies = ['client']\n[tool.poetry]\ndependencies = 1").is_none()
    );
    let (rows, ..) = parse_lock(lock).unwrap();
    assert_eq!(rows[0].relationship.as_deref(), Some("direct"));
    assert_eq!(rows[0].metadata["DependsOn"], json!(["foo-bar@2.2.1"]));
    assert_eq!(rows[1].relationship.as_deref(), Some("indirect"));
    assert!(
        parse(lock, false, None, 2)
            .unwrap()
            .0
            .iter()
            .all(|p| p.relationship.is_none())
    );
    for bad in [
        lock.replace("2.2.1", "2.1.1"),
        lock.replace(">=2,!=2.1.*,<3", "^2"),
        lock.replace("Foo_Bar", "missing"),
        format!("{lock}optional = 'false'"),
        format!("{lock}source = {{type='git'}}"),
    ] {
        assert!(parse_lock(&bad).is_none());
    }
}

#[test]
fn uv_distinguishes_editable_and_virtual_roots_from_registry_packages() {
    let lock = r#"version = 1
[[package]]
name = "app"
version = "1.0"
source = { virtual = "." }
[package.dev-dependencies]
test = [{name="dep"}]
[[package]]
name = "dep"
version = "2.0"
source = { registry = "https://pypi.org/simple" }
"#;
    for (kind, include) in [("virtual", false), ("editable", true)] {
        let (rows, editable, _) = parse(&lock.replace("virtual", kind), true, None, 2).unwrap();
        assert_eq!(editable, include);
        assert_eq!(rows[0].metadata["DependsOn"], json!(["dep@2.0"]));
        assert_eq!(rows[1].relationship.as_deref(), Some("direct"));
        assert_eq!(rows[1].metadata["Dev"], true);
    }
    // Trivy gives every version of a package the role and edges of its name's last one.
    let copies = lock.replace(
        "version = 1\n",
        "version = 1\nrevision = 5\nresolution-markers = ['a']\n",
    ) + "[[package]]\nname = \"dep\"\nversion = \"3.0\"\nresolution-markers = ['a']\nsource = { registry = \"https://example.org\" }\n";
    let (rows, _, shared) = parse(&copies, true, None, 3).unwrap();
    assert!(!shared);
    assert_eq!(rows[0].metadata["DependsOn"], json!(["dep@3.0"]));
    assert!(
        rows[1..]
            .iter()
            .all(|p| p.relationship.as_deref() == Some("direct"))
    );
    for bad in [
        lock.to_owned() + &lock[lock.rfind("[[package]]").unwrap()..],
        lock.replace(
            "version = 1\n",
            "version = 1\nmanifest = { members = ['app'] }\n",
        ),
        lock.replace("https://pypi.org", "file://example.invalid"),
        lock.replace("name = \"dep\"", "name = \"app\""),
        lock.replace("virtual", "directory"),
        lock.replace("name=\"dep\"", "name=\"unknown\""),
    ] {
        assert!(parse(&bad, true, None, 2).is_none());
    }
    assert!(parse(lock, true, None, 1).is_none());
}
