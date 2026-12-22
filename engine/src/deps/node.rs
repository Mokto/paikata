use super::{
    Package, license,
    native::{package, plain, unique},
};
use crate::{scanners::osv, upgrade::advisories::exact};
use serde::Deserialize;
use serde_json::{json, value::RawValue};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) fn valid_name(name: &str) -> bool {
    !name.bytes().any(|b| b.is_ascii_uppercase()) && peer_name(name)
}

fn peer_name(name: &str) -> bool {
    name.len() <= 214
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

pub(super) fn integrity(s: &str) -> bool {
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
            if id.is_empty() {
                continue;
            }
            if let std::collections::btree_map::Entry::Vacant(entry) = development.entry(id) {
                entry.insert(is_dev);
                todo.extend(graph.get(id)?);
            }
        }
    }
    let mut packages = Vec::new();
    for (id, deps) in &graph {
        let (name, version) = id.split('(').next()?.rsplit_once('@')?;
        if !(valid_name(name) || kind == Some("pnpm") && peer_name(name)) || !plain(version) {
            return None;
        }
        // A direct dev dependency also reached from production is indirect
        // in Yarn's final walk. pnpm keeps the importer relationship.
        // Trivy marks a pnpm package as production only when a production root reaches it.
        let (is_dev, reached) = match development.get(id) {
            Some(dev) => (*dev, true),
            None if kind == Some("pnpm") => (true, true),
            // Trivy leaves a Yarn package that no root dependency reaches without a relationship.
            None if kind == Some("yarn") => (false, false),
            None => return None,
        };
        let direct = prod.contains(id) || (dev.contains(id) && (kind == Some("pnpm") || is_dev));
        let role = kind
            .filter(|_| reached)
            .map(|_| if direct { "direct" } else { "indirect" });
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
/// The ID without its peer suffix. With `links`, a peer can also be a workspace package, which
/// pnpm writes as its path with `+` for `/`, like `vue@packages+vue`.
pub(super) fn peer_base(id: &str, links: bool) -> Option<&str> {
    // Each group holds `name@version`, optionally followed by that peer's own groups.
    fn groups(mut rest: &str, depth: usize, links: bool) -> Option<&str> {
        while let Some(inner) = rest.strip_prefix('(') {
            let end = inner.find(['(', ')'])?;
            // pnpm hashes a suffix that would be too long.
            let hash = &inner[..end];
            if hash.len() == 32 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                rest = inner[end..].strip_prefix(')')?;
                continue;
            }
            let (name, version) = inner[..end].rsplit_once('@')?;
            let linked = || links && version.split('+').all(plain);
            if depth > 8
                || !valid_name(name)
                || !(plain(version) && semver::Version::parse(version).is_ok() || linked())
            {
                return None;
            }
            rest = groups(&inner[end..], depth + 1, links)?.strip_prefix(')')?;
        }
        Some(rest)
    }
    let (base, _) = id.split_once('(')?;
    (id.len() <= 1024 && groups(&id[base.len()..], 0, links)?.is_empty()).then_some(base)
}

// A flow collection on one line, without nesting or characters the line filter rejects.
fn flat(value: &str, open: char, close: char) -> bool {
    value
        .strip_prefix(open)
        .and_then(|v| v.strip_suffix(close))
        .is_some_and(|inner| !inner.contains(['[', ']', '{', '}', '#', '\\', '"', '@', '`']))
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
            "bundledDependencies" if value.is_array() || value.as_str() == Some("true") => {}
            "deprecated" if value.is_string() => {}
            "peerDependenciesMeta" => {
                for (name, meta) in value.as_object()? {
                    if !peer_name(name)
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
                    let req = if let Some(alias) = req.strip_prefix("npm:") {
                        let (real, range) = alias.rsplit_once('@')?;
                        if !valid_name(real) {
                            return None;
                        }
                        range
                    } else {
                        req
                    };
                    if !peer_name(name)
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

pub(super) fn pnpm(text: &str, limit: usize) -> Option<(Vec<Package>, bool)> {
    if !text.is_ascii() || text.lines().count() > 150_000 {
        return None;
    }
    if let Some((env, project)) = text
        .strip_prefix("---\n")
        .unwrap_or(text)
        .split_once("\n---\n")
    {
        // pnpm 11 can prepend a separate package-manager environment, not project dependencies.
        let (tools, _) = pnpm_document(env, limit, true)?;
        let (packages, _) = pnpm_document(project, limit.checked_sub(tools.len())?, false)?;
        return Some((packages, false));
    }
    pnpm_document(text, limit, false)
}

/// The document without notices written as block scalars, which neither tool reads.
fn without_notices(text: &str) -> String {
    let indent = |line: &str| line.len() - line.trim_start_matches(' ').len();
    let mut notice = None;
    text.split_inclusive('\n')
        .filter(|line| {
            if notice.is_some_and(|at| line.trim().is_empty() || indent(line) > at) {
                return false;
            }
            let marker = line.trim_start().strip_prefix("deprecated: ");
            notice = marker
                .filter(|m| matches!(m.trim_end(), "|" | "|-" | "|+" | ">" | ">-" | ">+"))
                .map(|_| indent(line));
            notice.is_none()
        })
        .collect()
}

fn pnpm_document(text: &str, limit: usize, env: bool) -> Option<(Vec<Package>, bool)> {
    let text = &without_notices(text);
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
                "lockfileVersion"
                    | "settings"
                    | "importers"
                    | "packages"
                    | "snapshots"
                    | "overrides"
                    | "catalogs"
            )
        })
    {
        return None;
    }
    if let Some(settings) = data.get("settings") {
        for (key, value) in settings.as_object()? {
            if !matches!(
                key.as_str(),
                "autoInstallPeers" | "excludeLinksFromLockfile" | "dedupePeers"
            ) || !matches!(value.as_str()?, "true" | "false")
            {
                return None;
            }
        }
    }
    let packages = data["packages"].as_object()?;
    let snapshots = data["snapshots"].as_object()?;
    let importers = data["importers"].as_object()?;
    if snapshots.len() > limit
        || packages.len() > snapshots.len()
        || !importers.contains_key(".")
        || importers.len() > 512
    {
        return None;
    }
    let workspace = importers.len() > 1;
    if env && workspace {
        return None;
    }
    // OSV reads packages, not snapshots, and can also see the environment document.
    let mut shared = !workspace && packages.len() == snapshots.len();
    if let Some(overrides) = data.get("overrides") {
        overrides.as_object()?;
        shared = false;
    }
    if let Some(catalogs) = data.get("catalogs") {
        catalogs.as_object()?;
        shared = false;
    }
    let mut prod_bases = BTreeSet::new();
    let mut dev_bases = BTreeSet::new();
    let mut remaining = 100_000usize;
    for (path, importer) in importers {
        if path != "." && !path.split('/').all(plain) {
            return None;
        }
        if importer == "{}" && workspace {
            continue;
        }
        for (group, entries) in importer.as_object()? {
            let roots = match (env, group.as_str()) {
                (false, "dependencies") | (true, "packageManagerDependencies") => &mut prod_bases,
                (false, "devDependencies") => &mut dev_bases,
                (true, "configDependencies") if entries == "{}" => continue,
                _ => return None,
            };
            for (name, pin) in entries.as_object()? {
                remaining = remaining.checked_sub(1)?;
                if !peer_name(name) || pin.as_object()?.len() != 2 {
                    return None;
                }
                let req = pin["specifier"].as_str()?;
                let version = pin["version"].as_str()?;
                if workspace && req.starts_with("workspace:") && workspace_link(version) {
                    continue;
                }
                // Trivy reads only the resolved version.
                shared &= spec(req);
                // An alias has the version of another package, which Trivy doesn't match.
                let id = format!("{name}@{version}");
                shared &= snapshots.contains_key(&id);
                roots.insert(id.split('(').next()?.to_owned());
            }
        }
    }
    if env && prod_bases.is_empty() {
        return None;
    }
    let mut prod = BTreeSet::new();
    let mut dev = BTreeSet::new();
    let mut graph = Graph::new();
    let mut seen = BTreeSet::new();
    for (id, snapshot) in snapshots {
        let base = if id.contains('(') {
            peer_base(id, workspace)?
        } else {
            id
        };
        if seen.insert(base) {
            pnpm_package(packages.get(base)?)?;
        }
        // All peer sets of an imported version are direct; edges still use the full snapshot ID.
        if prod_bases.contains(base) {
            prod.insert(id.clone());
        } else if dev_bases.contains(base) {
            dev.insert(id.clone());
        }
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
                            .any(|n| !n.as_str().is_some_and(peer_name))
                        {
                            return None;
                        }
                        continue;
                    }
                    _ => return None,
                }
                for (name, version) in entries.as_object()? {
                    remaining = remaining.checked_sub(1)?;
                    let version = version.as_str()?;
                    // Trivy drops workspace links and aliases such as `b-cjs: b@1.0.0`.
                    let bare = version.split('(').next()?;
                    let target = if workspace && workspace_link(version)
                        || bare.contains('@') && packages.contains_key(bare)
                    {
                        None
                    } else {
                        let id = format!("{name}@{version}");
                        snapshots.get(&id)?;
                        Some(id)
                    };
                    if !peer_name(name) {
                        return None;
                    }
                    // Trivy prefers `dependencies` over an optional copy.
                    if group == "dependencies" {
                        deps.insert(name, target);
                    } else {
                        deps.entry(name).or_insert(target);
                    }
                }
            }
        }
        graph.insert(id.clone(), deps.into_values().flatten().collect());
    }
    if seen.len() != packages.len() {
        return None;
    }
    Some((resolve(graph, prod, dev, Some("pnpm"))?, shared))
}

fn workspace_link(version: &str) -> bool {
    version.strip_prefix("link:").is_some_and(|path| {
        path.len() <= 512 && path.split('/').all(|part| part == ".." || plain(part))
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Root {
    name: String,
    #[serde(default)]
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
) -> Option<(Vec<String>, bool)> {
    let mut shared = true;
    let mut deps = Vec::new();
    let mut fields = BTreeSet::new();
    let mut dependencies = false;
    let mut optional = false;
    let mut ignored = false;
    for line in lines {
        if let Some(pair) = line.strip_prefix("    ") {
            if ignored {
                continue;
            }
            if !dependencies && !optional {
                return None;
            }
            let (dep, req) = pair.split_once(if berry { ": " } else { " " })?;
            let dep = unquote(dep)?;
            let req = unquote(req)?;
            shared &= berry || spec(req);
            // Trivy keeps an empty pattern for a dependency on another protocol, such as Git.
            let key = pattern(dep, req, berry)?.unwrap_or_default();
            if dependencies {
                deps.push(key);
            }
            continue;
        }
        let line = line.strip_prefix("  ")?;
        let (key, value) = line.split_once(' ').unwrap_or((line, ""));
        if !fields.insert(key) {
            return None;
        }
        dependencies = line == "dependencies:";
        optional = !berry && line == "optionalDependencies:";
        // Trivy reads only `version` and `dependencies` in a block.
        ignored = berry
            && matches!(
                line,
                "peerDependencies:" | "peerDependenciesMeta:" | "dependenciesMeta:" | "bin:"
            );
        match (berry, key) {
            (_, "dependencies:") if dependencies => {}
            _ if optional => {}
            _ if ignored => {}
            (true, "conditions:") if !value.is_empty() && !value.contains('"') => {}
            (false, "resolved") => {
                let url = unquote(value)?;
                let (path, hash) = url.split_once('#').unwrap_or((url, ""));
                let tarball = format!("{name}/-/{}-{version}.tgz", name.rsplit('/').next()?);
                shared &= matches!(hash.len(), 0 | 40)
                    && hash.bytes().all(|c| c.is_ascii_hexdigit())
                    && [
                        "https://registry.yarnpkg.com/",
                        "https://registry.npmjs.org/",
                    ]
                    .iter()
                    .any(|host| path.strip_prefix(host) == Some(&tarball));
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
        .then_some((deps, shared))
}

/// The key Trivy gives a range, or the inner None when it skips the range's protocol.
#[allow(clippy::option_option)]
fn pattern(name: &str, req: &str, berry: bool) -> Option<Option<String>> {
    // Trivy matches Berry ranges as text, so any npm range a lock can hold works except an alias.
    let range = |r: &str| {
        r.len() <= 128 && r.trim() == r && !r.is_empty() && !r.contains(['"', '\\', ':', '@', ','])
    };
    let npm = req.strip_prefix("npm:");
    let ok = match npm {
        Some(r) if berry => range(r),
        // Yarn 1 writes an alias as `npm:name@range`.
        Some(r) => r
            .rsplit_once('@')
            .is_some_and(|(real, r)| valid_name(real) && range(r)),
        None if berry => false,
        None => {
            if let Some((protocol, rest)) = req.split_once(':')
                && !protocol.is_empty()
                && !req.contains([' ', '"', '\\', ','])
                && !rest.is_empty()
            {
                return valid_name(name).then_some(None);
            }
            range(req)
        }
    };
    (valid_name(name) && ok).then(|| Some(format!("{name}@{}", npm.unwrap_or(req))))
}

/// The packages, and whether OSV-Scanner reads the same names from the lock.
pub(super) fn yarn(
    text: &str,
    manifest: Option<&str>,
    file: &str,
    limit: usize,
) -> Option<(Vec<Package>, bool)> {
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
    let mut shared = true;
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
                "  version: 4"
                    | "  version: 5"
                    | "  version: 6"
                    | "  version: 7"
                    | "  version: 8"
                    | "  version: 9"
                    | "  version: 10"
            ) || !lines.all(|l| l.strip_prefix("  cacheKey: ").is_some_and(plain))
            {
                return None;
            }
            berry = true;
            continue;
        }
        let header = header.strip_suffix(':')?;
        if !berry && block.contains("\n  optionalDependencies:") {
            shared = false;
        }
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
        // Trivy skips a block whose first pattern is a patch, such as Yarn's built-in `fsevents` patch.
        if berry
            && unquote(header)?.split(", ").all(|key| {
                key.split_once("@patch:").is_some_and(|(name, rest)| {
                    valid_name(name) && rest.starts_with(&format!("{name}@npm%3A"))
                })
            })
        {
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
        // OSV-Scanner names a block after a first range such as `npm:latest`, which it reads as an alias.
        if let Some((_, range)) = header.split(", ").next()?.rsplit_once("@npm:") {
            shared &= !range.starts_with(|c: char| c.is_ascii_alphanumeric())
                || semver::Version::parse(range).is_ok();
        }
        let mut name = None;
        let mut skipped = false;
        for key in header.split(", ") {
            remaining = remaining.checked_sub(1)?;
            let key = unquote(key)?;
            let at = key.get(1..)?.find('@')? + 1;
            let (n, req) = (&key[..at], &key[at + 1..]);
            shared &= berry || spec(req);
            let first = *name.get_or_insert(n);
            if first != n {
                // Trivy files every pattern of a block under the first one's name.
                if berry || !valid_name(n) {
                    return None;
                }
                shared = false;
            }
            let Some(key) = pattern(first, req, berry)? else {
                skipped = true;
                continue;
            };
            if skipped || patterns.insert(key, format!("{first}@{version}")).is_some() {
                return None;
            }
        }
        let name = name?;
        if skipped {
            // Trivy leaves out a block of another protocol. A second pattern could differ.
            if header.contains(", ") {
                return None;
            }
            shared = false;
            continue;
        }
        if !names.insert(name) {
            repeated.insert(name);
        }
        let id = format!("{name}@{version}");
        let (deps, registry) = yarn_fields(lines, berry, name, version)?;
        shared &= registry;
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
            // Trivy keeps an empty ID for a pattern no block declares, as `resolutions` leave behind.
            *dep = patterns.get(dep).cloned().unwrap_or_default();
            top.remove(dep);
        }
        children.sort_unstable();
        if children
            .windows(2)
            .any(|w| w[0] == w[1] && !w[0].is_empty())
        {
            return None;
        }
    }
    if graph.is_empty() || graph.len() + usize::from(root.is_some()) > limit {
        return None;
    }
    let mut rows = if let Some(mut root) = root {
        if !peer_name(&root.name)
            || !(root.version.is_empty() || plain(&root.version))
            || names.contains(root.name.as_str())
            || root.extra.keys().any(|k| {
                // Go matches the fields it reads whatever their case.
                [
                    "name",
                    "version",
                    "license",
                    "dependencies",
                    "optionalDependencies",
                    "devDependencies",
                    "workspaces",
                ]
                .iter()
                .any(|field| field.eq_ignore_ascii_case(k))
            })
        {
            return None;
        }
        root.dependencies.append(&mut root.optional_dependencies);
        let ids = |deps: BTreeMap<String, String>| -> Option<BTreeSet<String>> {
            let mut ids = BTreeSet::new();
            for (name, req) in deps {
                if !valid_name(&name) {
                    return None;
                }
                // Trivy marks each locked version that the root's pattern names or its range matches.
                let exact = patterns.get(&format!("{name}@{req}"));
                let prefix = format!("{name}@");
                for id in graph.range(prefix.clone()..) {
                    let Some(version) = id.0.strip_prefix(&prefix) else {
                        break;
                    };
                    if Some(id.0) == exact || exact::npm(version, &req)? {
                        ids.insert(id.0.clone());
                    }
                }
            }
            Some(ids)
        };
        let prod = ids(root.dependencies)?;
        let dev = ids(root.dev_dependencies)?;
        if !prod.is_disjoint(&dev) {
            return None;
        }
        let children = prod.union(&dev).cloned().collect();
        let mut pkg = package("npm", &root.name, &root.version, Some("root"), children)?;
        if root.version.is_empty() {
            // Trivy names a project without a version after its file.
            let dir = file.strip_suffix("yarn.lock")?;
            pkg.id = Some(format!("{dir}package.json"));
        }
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
    Some((rows, shared))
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
    let (pkgs, shared) = pnpm(lock, 2).unwrap();
    assert!(shared);
    assert_eq!(pkgs[0].id.as_deref(), Some("a@1.0.0(b@2.0.0)"));
    assert_eq!(pkgs[1].relationship.as_deref(), Some("indirect"));
    for bad in [
        lock.replace("b: 2.0.0", "b: 2.1.0"),
        lock.replace("b@2.0.0: {}", "b@2.0.0: &shared {}"),
        lock.replace("a@1.0.0: {}", "a@1.0.0:\n    resolution: {commit: abc}"),
        lock.replace("b@2.0.0: {}\nsnapshots", "c@3.0.0: {}\nsnapshots"),
        format!("{lock}  b@2.0.0: {{}}\n"),
        format!("{lock}---\n{lock}"),
    ] {
        assert!(pnpm(&bad, 8).is_none());
    }
    assert!(pnpm(lock, 1).is_none());
    let peers =
        format!("{lock}  a@1.0.0(b@3.0.0):\n    dependencies:\n      b: 3.0.0\n  b@3.0.0: {{}}\n")
            .replace("snapshots:", "  b@3.0.0: {}\nsnapshots:");
    let workspace = peers.replace(
        "  .:\n",
        "  .:
    devDependencies:
      a:
        specifier: ^1
        version: 1.0.0(b@3.0.0)
  packages/demo:
",
    );
    for input in [&peers, &workspace] {
        let (pkgs, shared) = pnpm(input, 4).unwrap();
        assert!(!shared);
        assert_eq!(pkgs.len(), 4);
        assert!(pkgs.iter().all(|pkg| !pkg.metadata.contains_key("Dev")));
        for (pkg, version) in pkgs.iter().zip(["2.0.0", "3.0.0"]) {
            assert_eq!(pkg.relationship.as_deref(), Some("direct"));
            assert_eq!(pkg.metadata["DependsOn"], json!([format!("b@{version}")]));
        }
        assert!(pnpm(input, 3).is_none());
    }
    // Trivy matches an importer by version alone, never an alias, and ignores overrides.
    let base = workspace.replace("version: 1.0.0(b@3.0.0)", "version: 1.0.0");
    let ids = |text: &str| {
        json!(
            pnpm(text, 4)
                .unwrap()
                .0
                .iter()
                .map(|p| (&p.id, &p.relationship, &p.metadata))
                .collect::<Vec<_>>()
        )
    };
    assert_eq!(ids(&base), ids(&workspace));
    let alias = lock.replace("version: 1.0.0(b@2.0.0)", "version: x@1.0.0(b@2.0.0)")
        + "overrides:\n  'a@<2>b': '>=1.0.0-rc.1'\n";
    let (rows, shared) = pnpm(&alias, 2).unwrap();
    assert!(!shared);
    assert!(
        rows.iter()
            .all(|p| p.relationship.as_deref() == Some("indirect"))
    );
    let both = lock
        .replace(
            "    dependencies:\n      b: 2.0.0\n",
            "    optionalDependencies:\n      b: x@9.0.0\n    dependencies:\n      b: 2.0.0\n",
        )
        .replace("packages:\n", "packages:\n  x@9.0.0: {}\n")
        + "  x@9.0.0: {}\n";
    let (rows, _) = pnpm(&both, 3).unwrap();
    assert_eq!(rows[0].metadata["DependsOn"], json!(["b@2.0.0"]));
    let notice = lock.replace("  a@1.0.0: {}", "  a@1.0.0:\n    deprecated: |-\n      Use [b]: \"x\"\n\n        # now\n    bundledDependencies:\n      - c");
    assert_eq!(pnpm(&notice, 2).unwrap().0.len(), 2);
    let (rows, _) = pnpm(
        &lock
            .replace("b: 2", "B: 2")
            .replace("b@2.0.0: ", "B@2.0.0: "),
        2,
    )
    .unwrap();
    assert_eq!(rows[1].metadata["DependsOn"], json!(["B@2.0.0"]));
    assert_eq!(rows[0].metadata["Identifier"]["PURL"], "pkg:npm/b@2.0.0");
    let env = lock.replace(
        "dependencies:\n      a:",
        "packageManagerDependencies:\n      a:",
    );
    let combined = format!("---\n{env}---\n{workspace}");
    let (project, shared) = pnpm(&combined, 6).unwrap();
    assert!(!shared);
    assert_eq!(project.len(), 4);
    assert!(pnpm(&combined, 5).is_none());
    for bad in [
        env,
        combined.replace("packageManagerDependencies:", "dependencies:"),
        format!("{combined}---\n{lock}"),
        workspace.replace("packages/demo", "../demo"),
        workspace.replace("devDependencies:", "configDependencies:"),
        workspace.replace("  b@3.0.0: {}\nsnapshots", "snapshots"),
        workspace.replace("      b: 3.0.0", "      b: 2.0.0(c@1.0.0)"),
    ] {
        assert!(pnpm(&bad, 8).is_none());
    }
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
      LegacyPeer: '>=2 || ^3.0.0-0'
    peerDependenciesMeta:
      LegacyPeer:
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
      - LegacyPeer
  b@2.0.0(c@3.0.0)(0123456789abcdef0123456789abcdef):
    optional: true
  c@3.0.0: {}
  d@4.0.0: {}
";
    let (pkgs, shared) = pnpm(lock, 8).unwrap();
    assert!(shared);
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
    let (rows, shared) = yarn(lock, None, "yarn.lock", 1).unwrap();
    assert!(shared);
    assert_eq!(
        rows[0].metadata["Locations"],
        json!([{"StartLine":4,"EndLine":6}])
    );
    assert!(rows[0].relationship.is_none());
    let root = r#"{"name":"app","version":"1.0.0","dependencies":{"a":"^1"}}"#;
    assert_eq!(
        yarn(lock, Some(root), "yarn.lock", 2).unwrap().0[1]
            .relationship
            .as_deref(),
        Some("direct")
    );
    let ranges = lock.replace("a@^1, a@1.0.0", "\"a@^1 || ^2\"")
        + "  dependencies:\n    b \">= 1 < 3\"\n  optionalDependencies:\n    c \"^2\"\n\n\"b@>= 1 < 3\":\n  version \"2.0.0\"\n  resolved \"https://registry.yarnpkg.com/b/-/b-2.0.0.tgz\"\n";
    let (rows, shared) = yarn(&ranges, None, "yarn.lock", 2).unwrap();
    assert!(!shared);
    assert_eq!(rows[0].metadata["DependsOn"], json!(["b@2.0.0"]));
    let mirror = lock.replace("registry.yarnpkg.com", "example.invalid");
    assert!(!yarn(&mirror, Some(root), "yarn.lock", 4).unwrap().1);
    for bad in [
        lock.replace("a@^1", "a@git:b, a@^1"),
        lock.replace("a@1.0.0", "a@^1"),
        lock.repeat(2),
    ] {
        assert!(yarn(&bad, Some(root), "yarn.lock", 4).is_none());
    }
    // Trivy files an alias, and every other pattern of its block, under the alias's name.
    let block = |header: &str, deps: &str| {
        format!(
            "{header}:\n  version \"1.0.0\"\n  resolved \"https://example.invalid/x.tgz\"\n{deps}\n"
        )
    };
    let alias = block("\"x-cjs@npm:x@^1\", x@^1", "")
        + &block(
            "app@1",
            "  dependencies:\n    x \"^1\"\n    x-cjs \"npm:x@^1\"\n    y \"https://example.org/y.tgz\"\n",
        )
        + &block("\"y@https://example.org/y.tgz\"", "");
    let nameless = r#"{"name":"App","eslintConfig":{},"dependencies":{"app":"1","y":"https://example.org/y.tgz"}}"#;
    let (rows, shared) = yarn(&alias, Some(nameless), "web/yarn.lock", 4).unwrap();
    assert!(!shared);
    let get = |id: &str| rows.iter().find(|p| p.id.as_deref() == Some(id)).unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(
        get("app@1.0.0").metadata["DependsOn"],
        json!(["", "", "x-cjs@1.0.0"])
    );
    assert_eq!(
        get("web/package.json").metadata["DependsOn"],
        json!(["app@1.0.0"])
    );
}

#[test]
fn berry_matches_trivy_on_patches_resolutions_and_root_ranges() {
    let block = |name: &str, version: &str, deps: &str| {
        format!(
            "\"{name}@npm:{version}\":\n  version: {version}\n  resolution: \"{name}@npm:{version}\"\n{deps}  languageName: node\n  linkType: hard\n"
        )
    };
    let lock = [
        "__metadata:\n  version: 10\n  cacheKey: 10c0\n".to_owned(),
        block(
            "a",
            "1.2.0",
            "  dependencies:\n    b: \"npm:^2.0.0\"\n    c: \"npm:1.0.0\"\n    d: \"npm:>= 1.0.0 < 2\"\n  peerDependencies:\n    react: \"^18 || ^19\"\n  peerDependenciesMeta:\n    react:\n      optional: true\n  bin:\n    a: cli.js\n  conditions: os=darwin\n",
        ),
        block("a", "1.3.0", ""),
        block("b", "2.0.0", "  dependenciesMeta:\n    fsevents:\n      optional: true\n"),
        block("c", "1.1.0", ""),
        "\"b@patch:b@npm%3A^2.0.0#optional!builtin<compat/b>\":\n  version: 2.0.0\n  resolution: \"b@patch:b@npm%3A2.0.0#optional!builtin<compat/b>::version=2.0.0&hash=1\"\n  languageName: node\n  linkType: hard\n".into(),
        block("d", "1.5.0", ""),
        "\"app@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"app@workspace:.\"\n  languageName: unknown\n  linkType: soft\n".into(),
    ]
    .join("\n");
    let lock = lock
        .replacen("\"d@npm:1.5.0\":", "\"d@npm:>= 1.0.0 < 2\":", 1)
        .replacen("\"b@npm:2.0.0\":", "\"b@npm:^2.0.0\":", 1);
    let root = r#"{"name":"app","version":"1.0.0","resolutions":{"c@npm:1.0.0":"1.1.0"},"dependencies":{"a":"^1.2.0"}}"#;
    let (rows, shared) = yarn(&lock, Some(root), "yarn.lock", 8).unwrap();
    assert!(shared);
    let latest = lock.replace("\"b@npm:^2.0.0\":", "\"b@npm:latest\":");
    assert!(
        !yarn(
            &latest.replace("b: \"npm:^2.0.0\"", "b: \"npm:latest\""),
            Some(root),
            "yarn.lock",
            8
        )
        .unwrap()
        .1
    );
    let get = |id: &str| rows.iter().find(|p| p.id.as_deref() == Some(id)).unwrap();
    assert_eq!(rows.len(), 6);
    // `a@1.3.0` has no pattern of its own, but the root's range matches it.
    assert_eq!(get("a@1.3.0").relationship.as_deref(), Some("direct"));
    assert_eq!(
        get("a@1.2.0").metadata["DependsOn"],
        json!(["", "b@2.0.0", "d@1.5.0"])
    );
    // Only the resolution's leftover pattern names `c`, so nothing reaches it.
    assert!(get("c@1.1.0").relationship.is_none());
    assert!(!get("c@1.1.0").metadata.contains_key("Dev"));
    for bad in [
        lock.replace("version: 10", "version: 11"),
        lock.replace("conditions: os=darwin", "conditions: \"os\""),
        lock.replace("  bin:\n", "  binaries:\n"),
        lock.replace("b@patch:b@npm%3A", "b@patch:other@npm%3A"),
        lock.replace("\"npm:1.0.0\"", "\"npm:e@1.0.0\""),
        lock.replace(
            "a@npm:1.3.0\":\n  version: 1.3.0",
            "a@npm:1.3.0\":\n  version: 1.3.0-rc.1",
        ),
    ] {
        assert!(yarn(&bad, Some(root), "yarn.lock", 8).is_none(), "{bad}");
    }
}
