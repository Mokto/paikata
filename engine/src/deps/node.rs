use super::{
    Package, license,
    native::{package, plain, unique},
};
use crate::scanners::osv;
use serde::Deserialize;
use serde_json::{json, value::RawValue};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn valid_name(name: &str) -> bool {
    name.len() <= 214
        && !name.bytes().any(|b| b.is_ascii_uppercase())
        && (plain(name)
            || name
                .strip_prefix('@')
                .and_then(|n| n.split_once('/'))
                .is_some_and(|(scope, name)| plain(scope) && plain(name)))
}

fn spec(value: &str) -> bool {
    let range = value.strip_prefix(['^', '~']).unwrap_or(value);
    value.len() <= 64
        && range.split('.').count() <= 3
        && range.split('.').all(|part| {
            matches!(part, "x" | "*")
                || (!part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        })
}

fn integrity(s: &str) -> bool {
    s.split_once('-').is_some_and(|(alg, hash)| {
        matches!(alg, "sha1" | "sha256" | "sha384" | "sha512")
            && !hash.is_empty()
            && hash
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
    })
}

type Graph = BTreeMap<String, Vec<String>>;

fn resolve(
    graph: Graph,
    prod: BTreeSet<String>,
    dev: BTreeSet<String>,
    kind: Option<&str>,
) -> Option<Vec<Package>> {
    let mut development = BTreeMap::new();
    for (roots, is_dev) in [(&prod, false), (&dev, true)] {
        let mut todo: Vec<_> = roots.iter().collect();
        while let Some(id) = todo.pop() {
            if let std::collections::btree_map::Entry::Vacant(entry) = development.entry(id) {
                entry.insert(is_dev);
                todo.extend(graph.get(id)?);
            }
        }
    }
    let mut packages = Vec::new();
    for (id, deps) in &graph {
        let (name, version) = id.split('(').next()?.rsplit_once('@')?;
        if !valid_name(name) || !plain(version) {
            return None;
        }
        // A direct dev dependency also reached from production is indirect
        // in Yarn's final walk. pnpm keeps the importer relationship.
        // Trivy marks a pnpm package as production only when a production root reaches it.
        let is_dev = match development.get(id) {
            Some(dev) => *dev,
            None if kind == Some("pnpm") => true,
            None => return None,
        };
        let direct = prod.contains(id) || (dev.contains(id) && (kind == Some("pnpm") || is_dev));
        let role = kind.map(|_| if direct { "direct" } else { "indirect" });
        let mut pkg = package("npm", name, version, role, deps.clone())?;
        if id.contains('(') {
            pkg.id = Some(id.clone());
        }
        if is_dev {
            pkg.metadata.insert("Dev".into(), json!(true));
        }
        packages.push(pkg);
    }
    Some(packages)
}

/// The package of a snapshot key such as `a@1.0.0(b@2.0.0(c@3.0.0))(c@3.0.0)`.
pub(super) fn peer_base(id: &str) -> Option<&str> {
    // Each group holds `name@version`, optionally followed by that peer's own groups.
    fn groups(mut rest: &str, depth: usize) -> Option<&str> {
        while let Some(inner) = rest.strip_prefix('(') {
            let end = inner.find(['(', ')'])?;
            // pnpm hashes a suffix that would be too long.
            let hash = &inner[..end];
            if hash.len() == 32 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                rest = inner[end..].strip_prefix(')')?;
                continue;
            }
            let (name, version) = inner[..end].rsplit_once('@')?;
            if depth > 8
                || !valid_name(name)
                || !plain(version)
                || semver::Version::parse(version).is_err()
            {
                return None;
            }
            rest = groups(&inner[end..], depth + 1)?.strip_prefix(')')?;
        }
        Some(rest)
    }
    let (base, _) = id.split_once('(')?;
    (id.len() <= 1024 && groups(&id[base.len()..], 0)?.is_empty()).then_some(base)
}

// A flow collection on one line, without nesting or characters the line filter rejects.
fn flat(value: &str, open: char, close: char) -> bool {
    value
        .strip_prefix(open)
        .and_then(|v| v.strip_suffix(close))
        .is_some_and(|inner| !inner.contains(['[', ']', '{', '}', '#', '\\', '"']))
}

// pnpm quotes a message that plain YAML would misread; Go's decoder rejects a plain one with `: `.
fn message(line: &str) -> bool {
    let Some(value) = line.strip_prefix("deprecated: ") else {
        return false;
    };
    if let Some(inner) = value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')) {
        return !inner.replace("''", "").contains('\'');
    }
    !value.is_empty()
        && !value.starts_with(|c: char| "[]{}#&*!|>'\"%@`,?:-".contains(c))
        && !value.contains(": ")
        && !value.contains(" #")
        && !value.contains(['[', ']', '{', '}', '#', '\\'])
}

fn pnpm_package(info: &serde_json::Value) -> Option<()> {
    if info == "{}" {
        return Some(());
    }
    for (key, value) in info.as_object()? {
        match key.as_str() {
            // Platform filters, notices and peer metadata; neither reference tool reads them.
            "cpu" | "os" | "libc" if flat(value.as_str()?, '[', ']') => {}
            "deprecated" if value.is_string() => {}
            "peerDependenciesMeta" => {
                for (name, meta) in value.as_object()? {
                    if !valid_name(name)
                        || meta.as_object()?.iter().any(|(k, v)| {
                            k != "optional" || !matches!(v.as_str(), Some("true" | "false"))
                        })
                    {
                        return None;
                    }
                }
            }
            "resolution" => {
                let hash = value
                    .as_str()?
                    .strip_prefix("{integrity: ")?
                    .strip_suffix('}')?;
                if !integrity(hash) {
                    return None;
                }
            }
            "engines" if flat(value.as_str()?, '{', '}') => {}
            "peerDependencies" => {
                for (name, req) in value.as_object()? {
                    let req = req.as_str()?;
                    if !valid_name(name)
                        || req.is_empty()
                        || req.len() > 256
                        || !req
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b".<>=^~*|+ -".contains(&b))
                    {
                        return None;
                    }
                }
            }
            "hasBin" if matches!(value.as_str()?, "true" | "false") => {}
            _ => return None,
        }
    }
    Some(())
}

pub(super) fn pnpm(text: &str, limit: usize) -> Option<Vec<Package>> {
    if !text.is_ascii() || text.lines().count() > 150_000 {
        return None;
    }
    for line in text.lines() {
        if line.len() > 8192 || line.bytes().any(|b| b.is_ascii_control()) {
            return None;
        }
        let line = line.trim_start();
        if line.starts_with('#') {
            continue;
        }
        let platform = ["cpu: ", "os: ", "libc: "]
            .iter()
            .any(|k| line.strip_prefix(k).is_some_and(|v| flat(v, '[', ']')));
        let engines = line
            .strip_prefix("engines: ")
            .is_some_and(|v| flat(v, '{', '}'));
        if line.starts_with("deprecated:") {
            if message(line) {
                continue;
            }
            return None;
        }
        if platform || engines {
            continue;
        }
        if line.contains(['#', '\\', '[', ']'])
            || line.starts_with("---")
            || line.contains(['{', '}'])
                && !(line.ends_with(": {}") || line.starts_with("resolution: {integrity: "))
        {
            return None;
        }
    }
    let data = osv::yaml(text)?;
    if data["lockfileVersion"] != "9.0"
        || data.as_object()?.keys().any(|k| {
            !matches!(
                k.as_str(),
                "lockfileVersion" | "settings" | "importers" | "packages" | "snapshots"
            )
        })
    {
        return None;
    }
    if let Some(settings) = data.get("settings") {
        for (key, value) in settings.as_object()? {
            if !matches!(
                key.as_str(),
                "autoInstallPeers" | "excludeLinksFromLockfile"
            ) || !matches!(value.as_str()?, "true" | "false")
            {
                return None;
            }
        }
    }
    let packages = data["packages"].as_object()?;
    let snapshots = data["snapshots"].as_object()?;
    // OSV extracts packages, while Trivy walks snapshots. Neither section is a substitute for the other.
    if packages.len() > limit
        || packages.len() != snapshots.len()
        || data["importers"].as_object()?.len() != 1
    {
        return None;
    }
    let mut prod = BTreeSet::new();
    let mut dev = BTreeSet::new();
    for (group, entries) in data["importers"]["."].as_object()? {
        let roots = match group.as_str() {
            "dependencies" => &mut prod,
            "devDependencies" => &mut dev,
            _ => return None,
        };
        for (name, pin) in entries.as_object()? {
            if !valid_name(name)
                || roots.len() == limit
                || pin.as_object()?.len() != 2
                || !spec(pin["specifier"].as_str()?)
            {
                return None;
            }
            roots.insert(format!("{name}@{}", pin["version"].as_str()?));
        }
    }
    let mut graph = Graph::new();
    let mut remaining = 100_000usize;
    let mut seen = BTreeSet::new();
    for (id, snapshot) in snapshots {
        let base = if id.contains('(') { peer_base(id)? } else { id };
        if !seen.insert(base) {
            return None;
        }
        pnpm_package(packages.get(base)?)?;
        let mut deps = BTreeMap::new();
        if snapshot != "{}" {
            for (group, entries) in snapshot.as_object()? {
                match group.as_str() {
                    "dependencies" | "optionalDependencies" => {}
                    "optional" if matches!(entries.as_str(), Some("true" | "false")) => continue,
                    "transitivePeerDependencies" => {
                        if entries
                            .as_array()?
                            .iter()
                            .any(|n| !n.as_str().is_some_and(valid_name))
                        {
                            return None;
                        }
                        continue;
                    }
                    _ => return None,
                }
                for (name, version) in entries.as_object()? {
                    remaining = remaining.checked_sub(1)?;
                    // Trivy looks up an alias such as `b-cjs: b@1.0.0` under its own name and drops it.
                    if let Some((real, at)) = version
                        .as_str()?
                        .split_once('(')
                        .map_or(version.as_str()?.rsplit_once('@'), |(v, _)| {
                            v.rsplit_once('@')
                        })
                        && !real.is_empty()
                    {
                        if !valid_name(name) || !packages.contains_key(&format!("{real}@{at}")) {
                            return None;
                        }
                        continue;
                    }
                    if !valid_name(name)
                        || deps
                            .insert(name, format!("{name}@{}", version.as_str()?))
                            .is_some()
                    {
                        return None;
                    }
                }
            }
        }
        graph.insert(id.clone(), deps.into_values().collect());
    }
    resolve(graph, prod, dev, Some("pnpm"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Root {
    name: String,
    version: String,
    #[serde(default, deserialize_with = "unique")]
    dependencies: BTreeMap<String, String>,
    #[serde(default, deserialize_with = "unique")]
    dev_dependencies: BTreeMap<String, String>,
    #[serde(default, deserialize_with = "unique")]
    optional_dependencies: BTreeMap<String, String>,
    license: Option<Box<RawValue>>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde::de::IgnoredAny>,
}

fn unquote(value: &str) -> Option<&str> {
    if let Some(s) = value.strip_prefix('"') {
        s.strip_suffix('"')
    } else {
        Some(value)
    }
}

fn yarn_fields<'a>(
    lines: impl Iterator<Item = &'a str>,
    berry: bool,
    name: &str,
    version: &str,
) -> Option<Vec<String>> {
    let mut deps = Vec::new();
    let mut fields = BTreeSet::new();
    let mut dependencies = false;
    for line in lines {
        if let Some(pair) = line.strip_prefix("    ") {
            if !dependencies {
                return None;
            }
            let (dep, req) = pair.split_once(if berry { ": " } else { " " })?;
            let dep = unquote(dep)?;
            let req = unquote(req)?;
            deps.push(pattern(dep, req, berry)?);
            continue;
        }
        let line = line.strip_prefix("  ")?;
        let (key, value) = line.split_once(' ').unwrap_or((line, ""));
        if !fields.insert(key) {
            return None;
        }
        dependencies = line == "dependencies:";
        match (berry, key) {
            (_, "dependencies:") if dependencies => {}
            (false, "resolved") => {
                let url = unquote(value)?;
                let path = if let Some((path, hash)) = url.split_once('#') {
                    if hash.len() != 40 || !hash.bytes().all(|c| c.is_ascii_hexdigit()) {
                        return None;
                    }
                    path
                } else {
                    url
                };
                let path = path
                    .strip_prefix("https://registry.yarnpkg.com/")
                    .or_else(|| path.strip_prefix("https://registry.npmjs.org/"))?;
                if path != format!("{name}/-/{}-{version}.tgz", name.rsplit('/').next()?) {
                    return None;
                }
            }
            (false, "integrity") if integrity(value) => {}
            (true, "resolution:") if unquote(value)? == format!("{name}@npm:{version}") => {}
            (true, "languageName:") if value == "node" => {}
            (true, "linkType:") if value == "hard" => {}
            (true, "checksum:")
                if value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'/') => {}
            _ => return None,
        }
    }

    fields
        .contains(if berry { "resolution:" } else { "resolved" })
        .then_some(deps)
}

fn pattern(name: &str, req: &str, berry: bool) -> Option<String> {
    let req = if berry {
        req.strip_prefix("npm:")?
    } else {
        req
    };
    (valid_name(name) && spec(req)).then(|| format!("{name}@{req}"))
}

pub(super) fn yarn(text: &str, manifest: Option<&str>, limit: usize) -> Option<Vec<Package>> {
    let root = manifest
        .map(serde_json::from_str::<Root>)
        .transpose()
        .ok()?;
    if !text.is_ascii() || text.contains('\r') || text.contains('\t') {
        return None;
    }
    let mut patterns = BTreeMap::new();
    let mut graph = Graph::new();
    let mut locations = BTreeMap::new();
    let mut names = BTreeSet::new();
    let mut repeated = BTreeSet::new();
    let mut berry = false;
    let mut workspace = false;
    let mut remaining = 100_000usize;
    let mut line_number = 1;
    for raw in text.split("\n\n") {
        if raw.len() >= 65534 {
            return None;
        }
        let block = raw.trim_start_matches('\n');
        let start = line_number + raw.len() - block.len();
        line_number += raw.bytes().filter(|b| *b == b'\n').count() + 2;
        let mut lines = block.lines();
        let Some(header) = lines.next() else { continue };
        if header.starts_with('#') && lines.clone().all(|l| l.starts_with('#')) {
            continue;
        }
        if header == "__metadata:" && graph.is_empty() && !berry {
            if !matches!(
                lines.next()?,
                "  version: 4" | "  version: 5" | "  version: 6" | "  version: 7" | "  version: 8"
            ) || !lines.all(|l| l.strip_prefix("  cacheKey: ").is_some_and(plain))
            {
                return None;
            }
            berry = true;
            continue;
        }
        let header = header.strip_suffix(':')?;
        if berry && header.ends_with("@workspace:.\"") {
            if workspace
                || header != format!("\"{}@workspace:.\"", root.as_ref()?.name)
                || !lines.all(|l| l.starts_with("  "))
            {
                return None;
            }
            workspace = true;
            continue;
        }
        if graph.len() >= limit {
            return None;
        }
        let version = unquote(lines.next()?.strip_prefix(if berry {
            "  version: "
        } else {
            "  version "
        })?)?;
        if version.len() > 64 || !plain(version) {
            return None;
        }
        let header = if berry { unquote(header)? } else { header };
        let mut name = None;
        for key in header.split(", ") {
            remaining = remaining.checked_sub(1)?;
            let (n, req) = unquote(key)?.rsplit_once('@')?;
            if name.replace(n).is_some_and(|prev| prev != n)
                || patterns
                    .insert(pattern(n, req, berry)?, format!("{n}@{version}"))
                    .is_some()
            {
                return None;
            }
        }
        let name = name?;
        if !names.insert(name) {
            repeated.insert(name);
        }
        let id = format!("{name}@{version}");
        let deps = yarn_fields(lines, berry, name, version)?;
        remaining = remaining.checked_sub(deps.len())?;
        if graph.insert(id.clone(), deps).is_some() {
            return None;
        }
        locations.insert(
            id,
            json!([{"StartLine":start,"EndLine":start+block.lines().count()-1}]),
        );
    }
    let mut top: BTreeSet<_> = graph.keys().cloned().collect();
    for children in graph.values_mut() {
        for dep in children.iter_mut() {
            *dep = patterns.get(dep)?.clone();
            top.remove(dep);
        }
        children.sort_unstable();
        if children.windows(2).any(|w| w[0] == w[1]) {
            return None;
        }
    }
    if graph.is_empty() || graph.len() + usize::from(root.is_some()) > limit {
        return None;
    }
    let mut rows = if let Some(mut root) = root {
        if !valid_name(&root.name)
            || !plain(&root.version)
            || names.contains(root.name.as_str())
            || root.extra.keys().any(|k| {
                !matches!(
                    k.as_str(),
                    "private"
                        | "scripts"
                        | "description"
                        | "main"
                        | "type"
                        | "author"
                        | "keywords"
                        | "repository"
                        | "homepage"
                        | "bugs"
                        | "engines"
                        | "packageManager"
                )
            })
        {
            return None;
        }
        root.dependencies.append(&mut root.optional_dependencies);
        let ids = |deps: BTreeMap<String, String>| -> Option<BTreeSet<String>> {
            deps.into_iter()
                .map(|(name, req)| {
                    if repeated.contains(name.as_str()) || !valid_name(&name) || !spec(&req) {
                        return None;
                    }
                    patterns.get(&format!("{name}@{req}")).cloned()
                })
                .collect()
        };
        let prod = ids(root.dependencies)?;
        let dev = ids(root.dev_dependencies)?;
        if !prod.is_disjoint(&dev) {
            return None;
        }
        let mut pkg = package(
            "npm",
            &root.name,
            &root.version,
            Some("root"),
            prod.union(&dev).cloned().collect(),
        )?;
        if let Some(raw) = root.license
            && let names = license::names(&raw)?
            && !names.is_empty()
        {
            pkg.metadata.insert("Licenses".into(), json!(names));
        }
        let mut rows = resolve(graph, prod, dev, Some("yarn"))?;
        rows.push(pkg);
        rows
    } else {
        resolve(graph, top, BTreeSet::new(), None)?
    };
    for pkg in &mut rows {
        if let Some(location) = locations.remove(pkg.id.as_ref()?) {
            pkg.metadata.insert("Locations".into(), location);
        }
    }
    super::native::sort(&mut rows);
    Some(rows)
}

#[test]
fn pnpm_needs_distinct_snapshot_owners_and_a_closed_graph() {
    let lock = "lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      a:
        specifier: ^1
        version: 1.0.0(b@2.0.0)
packages:
  a@1.0.0: {}
  b@2.0.0: {}
snapshots:
  a@1.0.0(b@2.0.0):
    dependencies:
      b: 2.0.0
  b@2.0.0: {}
";
    let pkgs = pnpm(lock, 2).unwrap();
    assert_eq!(pkgs[0].id.as_deref(), Some("a@1.0.0(b@2.0.0)"));
    assert_eq!(pkgs[1].relationship.as_deref(), Some("indirect"));
    for bad in [
        lock.replace("b: 2.0.0", "b: 2.1.0"),
        lock.replace("b@2.0.0: {}", "b@2.0.0: &shared {}"),
        lock.replace("a@1.0.0: {}", "a@1.0.0:\n    resolution: {commit: abc}"),
        format!("{lock}  a@1.0.0(b@3.0.0): {{}}\n"),
        format!("{lock}  b@2.0.0: {{}}\n"),
        format!("{lock}---\n{lock}"),
    ] {
        assert!(pnpm(&bad, 8).is_none());
    }
    assert!(pnpm(lock, 1).is_none());
}

#[test]
fn pnpm_ignores_metadata_and_drops_alias_edges_as_trivy_does() {
    let lock = "lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      a:
        specifier: ^1
        version: 1.0.0(b@2.0.0(c@3.0.0))(c@3.0.0)
packages:
  a@1.0.0:
    resolution: {integrity: sha512-AA==}
    engines: {node: '>=18', npm: '>=9'}
    deprecated: 'Use Array#sort(); see ''docs'''
    peerDependencies:
      b: '>=2 || ^3.0.0-0'
    peerDependenciesMeta:
      b:
        optional: true
    cpu: [x64]
    os: ['!win32']
    libc: [glibc]
  b@2.0.0: {}
  c@3.0.0: {}
  d@4.0.0: {}
snapshots:
  a@1.0.0(b@2.0.0(c@3.0.0))(c@3.0.0):
    dependencies:
      b: 2.0.0(c@3.0.0)(0123456789abcdef0123456789abcdef)
      c: 3.0.0
      d-cjs: d@4.0.0
    transitivePeerDependencies:
      - supports-color
  b@2.0.0(c@3.0.0)(0123456789abcdef0123456789abcdef):
    optional: true
  c@3.0.0: {}
  d@4.0.0: {}
";
    let pkgs = pnpm(lock, 8).unwrap();
    assert_eq!(
        pkgs[0].metadata["DependsOn"],
        json!([
            "b@2.0.0(c@3.0.0)(0123456789abcdef0123456789abcdef)",
            "c@3.0.0"
        ])
    );
    // Reached only through the dropped alias edge, so Trivy keeps the defaults.
    let d = pkgs.iter().find(|p| p.metadata["Name"] == "d").unwrap();
    assert_eq!(d.metadata["Dev"], json!(true));
    assert_eq!(d.relationship.as_deref(), Some("indirect"));
    for bad in [
        lock.replace("d-cjs: d@4.0.0", "d-cjs: d@5.0.0"),
        lock.replace("'Use Array#sort(); see ''docs'''", "Use it: now"),
        lock.replace("cpu: [x64]", "cpu: [x64, [arm]]"),
        lock.replace(
            "(0123456789abcdef0123456789abcdef)",
            "(0123456789ABCDEF0123456789ABCDEF)",
        ),
        lock.replace("optional: true\n  c@", "optional: maybe\n  c@"),
    ] {
        assert!(pnpm(&bad, 8).is_none(), "{bad}");
    }
}

#[test]
fn yarn_keeps_block_locations_and_refuses_ambiguous_patterns() {
    let lock = "# yarn lockfile v1\n\n\na@^1, a@1.0.0:\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/a/-/a-1.0.0.tgz\"\n";
    let rows = yarn(lock, None, 1).unwrap();
    assert_eq!(
        rows[0].metadata["Locations"],
        json!([{"StartLine":4,"EndLine":6}])
    );
    assert!(rows[0].relationship.is_none());
    let root = r#"{"name":"app","version":"1.0.0","dependencies":{"a":"^1"}}"#;
    assert_eq!(
        yarn(lock, Some(root), 2).unwrap()[1]
            .relationship
            .as_deref(),
        Some("direct")
    );
    for bad in [
        lock.replace("a@^1", "a@npm:b@^1"),
        lock.replace("a@^1", "a@^2"),
        lock.replace("registry.yarnpkg.com", "example.invalid"),
        lock.repeat(2),
    ] {
        assert!(yarn(&bad, Some(root), 4).is_none());
    }
}
