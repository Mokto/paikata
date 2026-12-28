use super::{Release, Upgrade};
use crate::{
    Context, Finding, Reason,
    dependency::{Kind, unique},
    evidence,
};
use serde::{Deserialize, Deserializer, Serialize, de};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::Path,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Compatibility {
    InRange,
    ManifestChangeRequired,
    Unknown,
}

fn version(raw: &str) -> Option<[u64; 3]> {
    Release::parse_version(raw).filter(|parts| parts.iter().all(|&n| n < 1 << 53))
}

fn partial(raw: &str) -> Option<([u64; 3], usize, bool)> {
    let (raw, pre) = match raw.split_once('-') {
        Some((raw, tag)) => {
            let valid = |id: &str| {
                !id.is_empty()
                    && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    && !(id.len() > 1
                        && id.starts_with('0')
                        && id.bytes().all(|b| b.is_ascii_digit()))
            };
            (tag.split('.').all(valid) && version(raw).is_some()).then_some((raw, true))?
        }
        None => (raw, false),
    };
    let mut lower = [0; 3];
    let mut parts = raw.split('.');
    let mut given = 0;
    for (i, part) in parts.by_ref().enumerate() {
        if i == 3 {
            return None;
        }
        if ["x", "X", "*"].contains(&part) {
            continue;
        }
        if given < i {
            return None;
        }
        given += 1;
        lower[i] = version(&format!("{part}.0.0"))?[0];
    }
    Some((lower, given, pre))
}

fn accepts(range: &str, candidate: [u64; 3]) -> Option<bool> {
    let mut matched = false;
    for branch in range.split("||") {
        if branch.trim().is_empty() {
            return None;
        }
        let mut allowed = true;
        let mut terms = branch.split_ascii_whitespace();
        while let Some(term) = terms.next() {
            let raw = term.trim_start_matches(['^', '~', '=', '>', '<']);
            let operator = &term[..term.len() - raw.len()];
            let (lower, given, pre) = partial(if raw.is_empty() { terms.next()? } else { raw })?;
            if given == 0 {
                allowed &= match operator {
                    "" | "=" | ">=" => true,
                    _ => return None,
                };
                continue;
            }
            let mut upper = lower;
            let bump = match operator {
                "^" => lower[..given]
                    .iter()
                    .position(|&n| n != 0)
                    .unwrap_or(given - 1),
                "~" => given.min(2) - 1,
                _ => given - 1,
            };
            upper[bump] += 1;
            upper[bump + 1..].fill(0);
            // Candidates are always stable, so a prerelease bound only moves the edge to its release.
            allowed &= match operator {
                "" | "=" if pre => false,
                "<=" if pre => candidate < lower,
                ">" if pre => candidate >= lower,
                "" | "=" if given == 3 => candidate == lower,
                "<=" if given == 3 => candidate <= lower,
                ">" if given == 3 => candidate > lower,
                "<" => candidate < lower,
                ">=" => candidate >= lower,
                ">" => candidate >= upper,
                "" | "=" | "<=" | "~" | "^" => {
                    (operator == "<=" || candidate >= lower) && candidate < upper
                }
                _ => return None,
            };
        }
        matched |= allowed;
    }
    Some(matched)
}

fn override_names<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<BTreeSet<String>>, D::Error> {
    struct Rules<'a> {
        names: &'a mut BTreeSet<String>,
        depth: u8,
    }

    fn range(spec: &str) -> bool {
        spec.len() <= 256 && accepts(spec, [0; 3]).is_some()
    }

    fn replacement(spec: &str, names: &mut BTreeSet<String>) -> bool {
        let Some(alias) = spec.strip_prefix("npm:") else {
            return range(spec);
        };
        let Some((name, constraint)) = alias.rsplit_once('@') else {
            return false;
        };
        if !npm_name(name) || constraint.len() > 256 {
            return false;
        }
        if !range(constraint) {
            return false;
        }
        names.insert(name.to_owned());
        true
    }

    impl<'de> de::DeserializeSeed<'de> for Rules<'_> {
        type Value = ();

        fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
            d.deserialize_any(self)
        }
    }

    impl<'de> de::Visitor<'de> for Rules<'_> {
        type Value = ();

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("npm override rules")
        }

        fn visit_str<E: de::Error>(self, spec: &str) -> Result<(), E> {
            replacement(spec, self.names)
                .then_some(())
                .ok_or_else(|| E::custom("unsupported override"))
        }

        fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            if self.depth > 16 {
                return Err(de::Error::custom("too many nested overrides"));
            }
            let mut keys = BTreeSet::new();
            while let Some(key) = map.next_key::<String>()? {
                if keys.len() >= 100_000 || !keys.insert(key.clone()) {
                    return Err(de::Error::custom("too many or duplicate overrides"));
                }
                if key == "." && self.depth > 0 {
                    if !replacement(&map.next_value::<String>()?, self.names) {
                        return Err(de::Error::custom("invalid self override"));
                    }
                    continue;
                }
                let name = match key.rsplit_once('@') {
                    Some((name, spec)) if !name.is_empty() && range(spec) => name,
                    _ => &key,
                };
                if !npm_name(name) {
                    return Err(de::Error::custom("unsupported override selector"));
                }
                self.names.insert(name.to_owned());
                map.next_value_seed(Rules {
                    names: self.names,
                    depth: self.depth + 1,
                })?;
            }
            Ok(())
        }
    }

    let mut names = BTreeSet::new();
    deserializer.deserialize_map(Rules {
        names: &mut names,
        depth: 0,
    })?;
    Ok(Some(names))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Lock {
    lockfile_version: u8,
    #[serde(default, deserialize_with = "unique")]
    packages: BTreeMap<String, Package>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Package {
    name: Option<String>,
    version: Option<String>,
    link: Option<bool>,
    in_bundle: Option<bool>,
    has_shrinkwrap: Option<bool>,
    workspaces: Option<de::IgnoredAny>,
    #[serde(default, deserialize_with = "override_names")]
    overrides: Option<BTreeSet<String>>,
    #[serde(default, deserialize_with = "unique")]
    dependencies: BTreeMap<String, String>,
    #[serde(default, deserialize_with = "unique")]
    dev_dependencies: BTreeMap<String, String>,
    #[serde(default, deserialize_with = "unique")]
    optional_dependencies: BTreeMap<String, String>,
    #[serde(default, deserialize_with = "unique")]
    peer_dependencies: BTreeMap<String, String>,
}

impl Package {
    fn ambiguous_installation(&self, name: &str) -> bool {
        self.workspaces.is_some()
            || self.in_bundle == Some(true)
            || self.name.as_deref().is_some_and(|actual| actual != name)
    }

    fn overridden(&self, name: &str) -> bool {
        self.overrides
            .as_ref()
            .is_some_and(|names| names.contains(name))
    }

    fn root_declaration(&self, name: &str) -> Option<&str> {
        if self.workspaces.is_some()
            || self.overridden(name)
            || self.peer_dependencies.contains_key(name)
        {
            return None;
        }
        self.declaration(name)
    }

    fn declaration(&self, name: &str) -> Option<&str> {
        let mut declarations = [
            &self.dependencies,
            &self.dev_dependencies,
            &self.optional_dependencies,
            &self.peer_dependencies,
        ]
        .into_iter()
        .filter_map(|section| section.get(name));
        let range = declarations.next()?;
        (range.len() <= 256 && declarations.next().is_none()).then_some(range)
    }
}

fn npm_name(name: &str) -> bool {
    let valid = |part: &str| {
        !part.is_empty()
            && !part.starts_with(['.', '_'])
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    };
    name.len() <= 214
        && match name.strip_prefix('@') {
            Some(scoped) => scoped
                .split_once('/')
                .is_some_and(|(scope, leaf)| valid(scope) && valid(leaf)),
            None => valid(name),
        }
}

impl Lock {
    fn root_version(&self, name: &str, range: &str) -> Option<&str> {
        let entry = self.packages.get(&format!("node_modules/{name}"))?;
        let installed = entry.version.as_deref()?;
        if entry.link == Some(true) || entry.ambiguous_installation(name) {
            return None;
        }
        accepts(range, version(installed)?)?.then_some(installed)
    }

    fn resolve(&self, from: &str, name: &str, peer: bool) -> Option<&str> {
        let mut parent = from;
        loop {
            let path = if parent.is_empty() {
                format!("node_modules/{name}")
            } else {
                format!("{parent}/node_modules/{name}")
            };
            if let Some((path, _)) = self.packages.get_key_value(&path) {
                if peer && (parent == from || path == from) {
                    return None;
                }
                return Some(path);
            }
            if parent.is_empty() {
                return None;
            }
            parent = parent
                .rsplit_once("/node_modules/")
                .map_or("", |(base, _)| base);
        }
    }

    fn check_parents<'a>(
        &'a self,
        manifest: &Package,
        mut upgrades: BTreeMap<(&'a str, &'a str), Vec<&mut Upgrade>>,
        direct: &BTreeSet<(&str, &str)>,
    ) -> Option<()> {
        let root = self.packages.get("")?;
        if root.in_bundle == Some(true)
            || root.link.is_some()
            || root.workspaces.is_some()
            || manifest.workspaces.is_some()
            || manifest.dependencies != root.dependencies
            || manifest.dev_dependencies != root.dev_dependencies
            || manifest.optional_dependencies != root.optional_dependencies
            || manifest.peer_dependencies != root.peer_dependencies
        {
            return None;
        }
        let mut wanted = upgrades
            .keys()
            .map(|(name, _)| *name)
            .filter(|name| !manifest.overridden(name))
            .collect::<BTreeSet<_>>();
        let mut installs = BTreeMap::<_, Vec<_>>::new();
        let mut incoming = BTreeMap::<_, Vec<_>>::new();
        for (path, entry) in &self.packages {
            if path.len() > 2048
                || path.matches("node_modules/").count() > 32
                || entry.has_shrinkwrap == Some(true)
                || entry.overrides.is_some()
            {
                return None;
            }
            if !path.is_empty() && (entry.link == Some(true) || !path.starts_with("node_modules/"))
            {
                let installed = path.rsplit("node_modules/").next();
                for name in [installed, entry.name.as_deref()]
                    .into_iter()
                    .flatten()
                    .chain(
                        [
                            &entry.dependencies,
                            &entry.dev_dependencies,
                            &entry.optional_dependencies,
                            &entry.peer_dependencies,
                        ]
                        .into_iter()
                        .flat_map(BTreeMap::keys)
                        .map(String::as_str),
                    )
                {
                    wanted.remove(name);
                }
                continue;
            }
            if path.is_empty() {
                for name in entry.peer_dependencies.keys() {
                    wanted.remove(name.as_str());
                }
                for name in entry
                    .dependencies
                    .keys()
                    .chain(entry.dev_dependencies.keys())
                    .chain(entry.optional_dependencies.keys())
                {
                    if !wanted.contains(name.as_str()) {
                        continue;
                    }
                    if let Some(release) = entry
                        .root_declaration(name)
                        .and_then(|range| self.root_version(name, range))
                    {
                        if !direct.contains(&(name.as_str(), release)) {
                            upgrades.remove(&(name, release));
                        }
                    } else {
                        wanted.remove(name.as_str());
                    }
                }
                continue;
            }
            for name in entry.dev_dependencies.keys() {
                wanted.remove(name.as_str());
            }
            let relative = path.strip_prefix("node_modules/")?;
            let parent = relative.rsplit("/node_modules/").next()?;
            let actual = entry.name.as_deref().unwrap_or(parent);
            if !npm_name(parent)
                || !npm_name(actual)
                || path
                    .rsplit_once("/node_modules/")
                    .is_some_and(|(base, _)| !self.packages.contains_key(base))
            {
                return None;
            }
            if let Some(release) = entry.version.as_deref() {
                if entry.ambiguous_installation(parent) {
                    upgrades.remove(&(parent, release));
                    upgrades.remove(&(actual, release));
                } else if wanted.contains(parent) {
                    installs
                        .entry((parent, release))
                        .or_default()
                        .push(path.as_str());
                }
            } else {
                wanted.remove(parent);
                wanted.remove(actual);
            }
            for name in entry
                .dependencies
                .keys()
                .chain(entry.optional_dependencies.keys())
                .chain(entry.peer_dependencies.keys())
            {
                if !wanted.contains(name.as_str()) {
                    continue;
                }
                if let Some(child) =
                    self.resolve(path, name, entry.peer_dependencies.contains_key(name))
                {
                    incoming.entry(child).or_default().push((parent, entry));
                } else {
                    wanted.remove(name.as_str());
                }
            }
        }
        let blockers = |name: &str, installed: &str, target: &str| {
            let current = version(installed)?;
            let candidate = version(target)?;
            let mut blocked = BTreeSet::new();
            for path in installs.get(&(name, installed))? {
                let parents = match incoming.get(path) {
                    Some(parents) => parents.as_slice(),
                    None if direct.contains(&(name, installed)) => &[],
                    None => return None,
                };
                for &(parent, entry) in parents {
                    if entry.ambiguous_installation(parent) || manifest.overridden(parent) {
                        return None;
                    }
                    let range = entry.declaration(name)?;
                    let release = entry.version.as_deref()?;
                    partial(release).filter(|&(_, given, _)| given == 3)?;
                    if !accepts(range, current)? {
                        return None;
                    }
                    if !accepts(range, candidate)? {
                        blocked.insert(format!("{parent}@{release}"));
                        if blocked.len() > 8 {
                            return None;
                        }
                    }
                }
            }
            Some(blocked.into_iter().collect::<Vec<_>>())
        };
        for ((name, installed), rows) in upgrades {
            if wanted.contains(name)
                && let Some(blocked) = blockers(name, installed, &rows[0].version)
            {
                for row in rows {
                    row.blocking_parents = Some(blocked.clone());
                }
            }
        }
        Some(())
    }
}

/// Resolve each installation before collapsing equal package IDs. The union of two
/// copies' edges can otherwise join a direct dependency to the other copy's child.
pub(crate) fn npm_routes(bytes: &[u8], direct: &BTreeSet<&str>) -> Option<Vec<String>> {
    let lock: Lock = serde_json::from_slice(bytes).ok()?;
    if lock.lockfile_version == 1 {
        return Some(Vec::new());
    }
    if !matches!(lock.lockfile_version, 2 | 3) {
        return None;
    }
    let root = lock.packages.get("")?;
    let mut ids = BTreeMap::new();
    let mut roots = Vec::new();
    for (path, entry) in &lock.packages {
        if path.is_empty() {
            continue;
        }
        let relative = path.strip_prefix("node_modules/")?;
        let name = relative.rsplit("/node_modules/").next()?;
        if !npm_name(name) || path.len() > 1024 || entry.link == Some(true) {
            return None;
        }
        let version = entry.version.as_deref()?;
        let actual = entry.name.as_deref().unwrap_or(name);
        if !npm_name(actual)
            || version.is_empty()
            || version.len() > 128
            || !version
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._+-~".contains(&c))
        {
            return None;
        }
        let id = format!("{actual}@{version}");
        if name == relative
            && direct.contains(id.as_str())
            && [
                &root.dependencies,
                &root.dev_dependencies,
                &root.optional_dependencies,
                &root.peer_dependencies,
            ]
            .iter()
            .any(|deps| deps.contains_key(name))
        {
            roots.push(path.as_str());
        }
        ids.insert(path.as_str(), id);
    }
    let mut graph = BTreeMap::new();
    let mut affected = BTreeSet::new();
    let mut budget = 200_000usize;
    let mut outgoing = BTreeMap::<_, BTreeSet<_>>::new();
    for (&path, id) in &ids {
        let entry = &lock.packages[path];
        let mut children = BTreeSet::new();
        for name in entry
            .dependencies
            .keys()
            .chain(entry.optional_dependencies.keys())
            .chain(entry.peer_dependencies.keys())
        {
            budget = budget.checked_sub(1 + path.matches("node_modules/").count())?;
            if !npm_name(name) {
                return None;
            }
            if let Some(child) = lock.resolve(path, name, false) {
                children.insert(child);
            }
        }
        let edges = children.iter().map(|p| &ids[p]).collect::<BTreeSet<_>>();
        if let Some(previous) = outgoing.get(id)
            && previous != &edges
        {
            budget = budget.checked_sub(previous.len())?;
            affected.extend(previous.iter().copied());
            affected.extend(edges.iter().copied());
        }
        outgoing.entry(id).or_default().extend(edges);
        let mut children: Vec<_> = children.into_iter().collect();
        children.sort_by_key(|p| &ids[p]);
        graph.insert(path, children);
    }
    if affected.is_empty() {
        return Some(Vec::new());
    }
    let mut queue = VecDeque::new();
    let mut parents = BTreeMap::new();
    let mut best = BTreeMap::new();
    for path in roots {
        parents.insert(path, None);
        queue.push_back(path);
    }
    while let Some(path) = queue.pop_front() {
        best.entry(&ids[path]).or_insert(path);
        for &child in &graph[path] {
            if let std::collections::btree_map::Entry::Vacant(slot) = parents.entry(child) {
                slot.insert(Some(path));
                queue.push_back(child);
            }
        }
    }
    let mut pending = affected.iter().copied().collect::<Vec<_>>();
    while let Some(id) = pending.pop() {
        for &child in &outgoing[id] {
            if affected.insert(child) {
                pending.push(child);
            }
        }
    }
    let mut remaining = 4usize << 20;
    let mut rows = Vec::new();
    for id in affected {
        if direct.contains(id.as_str()) {
            continue;
        }
        // A singleton records that no bounded installation path is known.
        let mut route = vec![id];
        let mut cursor = best.get(id).and_then(|path| parents[path]);
        while let Some(path) = cursor {
            if route.len() == 64 {
                route.truncate(1);
                break;
            }
            route.push(&ids[path]);
            cursor = parents[path];
        }
        route.reverse();
        let value = serde_json::to_string(&route).ok()?;
        remaining = remaining.checked_sub(value.len())?;
        rows.push(value);
    }
    Some(rows)
}

#[test]
fn legacy_npm_locks_do_not_mark_repeated_packages_ambiguous() {
    let direct = BTreeSet::new();
    let v1 = br#"{"lockfileVersion":1,"dependencies":{"a":{"version":"1"}}}"#;
    assert_eq!(npm_routes(v1, &direct), Some(vec![]));
    assert_eq!(npm_routes(br#"{"lockfileVersion":3}"#, &direct), None);
}

fn check_directory(
    dir: &Path,
    rows: Vec<(Kind, &str, &str, &mut Upgrade)>,
    remaining: &mut u64,
) -> Option<()> {
    if dir.canonicalize().ok()? != dir || dir.join("npm-shrinkwrap.json").try_exists().ok()? {
        return None;
    }
    let mut read = |file: &str, limit: u64| {
        let limit = limit.min(*remaining);
        let bytes = evidence(&dir.join(file), limit);
        match bytes {
            Ok(bytes) => {
                *remaining -= bytes.len() as u64;
                Some(bytes)
            }
            Err(error) => {
                if error.downcast_ref() == Some(&Reason::ResourceLimit) {
                    *remaining -= limit;
                }
                None
            }
        }
    };
    let manifest: Package = serde_json::from_slice(&read("package.json", 1024 * 1024)?).ok()?;
    let lock: Lock = serde_json::from_slice(&read("package-lock.json", 16 * 1024 * 1024)?).ok()?;
    if !matches!(lock.lockfile_version, 2 | 3) {
        return None;
    }
    let root = lock.packages.get("")?;
    let mut nested_or_aliased = BTreeSet::new();
    for (path, entry) in &lock.packages {
        if path.is_empty() {
            continue;
        }
        let relative = path.strip_prefix("node_modules/").unwrap_or(path);
        let name = entry
            .name
            .as_deref()
            .unwrap_or_else(|| relative.rsplit("/node_modules/").next().unwrap());
        if name != relative
            && let Some(v) = &entry.version
        {
            nested_or_aliased.insert((name, v.as_str()));
        }
    }
    let mut parents = BTreeMap::<_, Vec<_>>::new();
    let mut direct = BTreeSet::new();
    for (kind, name, installed, upgrade) in rows {
        if kind == Kind::Transitive {
            parents.entry((name, installed)).or_default().push(upgrade);
            continue;
        }
        let Some(range) = manifest.root_declaration(name) else {
            continue;
        };
        if root.overrides.is_some()
            || root.root_declaration(name) != Some(range)
            || lock.root_version(name, range) != Some(installed)
            || nested_or_aliased.contains(&(name, installed))
        {
            continue;
        }
        upgrade.manifest_compatibility = Some(
            match version(&upgrade.version).and_then(|v| accepts(range, v)) {
                Some(true) => Compatibility::InRange,
                Some(false) => Compatibility::ManifestChangeRequired,
                None => Compatibility::Unknown,
            },
        );
        direct.insert((name, installed));
        parents.entry((name, installed)).or_default().push(upgrade);
    }
    if !parents.is_empty() {
        lock.check_parents(&manifest, parents, &direct)?;
    }
    Some(())
}

pub fn check_manifests(ctx: &Context, rows: &mut [Finding]) {
    let mut dirs = BTreeMap::<_, Vec<_>>::new();
    for row in rows {
        let (Some("npm"), Some(upgrade)) = (row.ecosystem, &mut row.upgrade) else {
            continue;
        };
        upgrade.manifest_compatibility = Some(Compatibility::Unknown);
        let (Some(file), Some(name), Some(installed)) =
            (&row.file, &row.package, &row.installed_version)
        else {
            continue;
        };
        let file = Path::new(file);
        if let Some(kind @ (Kind::Direct | Kind::Transitive)) =
            row.dependency.as_ref().map(|d| d.kind)
            && file.ends_with("package-lock.json")
            && file
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_)))
            && !name.contains("/node_modules/")
        {
            dirs.entry(file.parent().unwrap()).or_default().push((
                kind,
                name.as_str(),
                installed.as_str(),
                upgrade,
            ));
        }
    }
    if dirs.is_empty() {
        return;
    }
    let Ok(root) = Path::new(&ctx.input).canonicalize() else {
        return;
    };
    let deadline = Instant::now() + Duration::from_secs(ctx.cli.timeout.min(600));
    let mut remaining = 128 * 1024 * 1024;
    for (dir, group) in dirs.into_iter().take(10_000) {
        if remaining == 0 || Instant::now() >= deadline {
            break;
        }
        check_directory(&root.join(dir), group, &mut remaining);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dependency::Dependency;
    use serde_json::json;
    use std::{fs, os::unix::fs::symlink};

    #[test]
    fn stable_npm_ranges_do_not_guess_unsupported_terms() {
        for (range, candidate, expected) in [
            ("1.2.3", [1, 2, 4], false),
            ("=1.2.3", [1, 2, 3], true),
            ("^1.2.3", [1, 3, 0], true),
            ("^1.2.3", [2, 0, 0], false),
            ("^0.2.3", [0, 3, 0], false),
            ("^0.0.3", [0, 0, 4], false),
            ("~1.2.3", [1, 2, 10], true),
            ("~1.2.3", [1, 3, 0], false),
            (">=1.2.3 <1.3.0", [1, 3, 0], false),
            (">= 1.2.3 < 1.3.0", [1, 2, 3], true),
            (">= 1.2.3 < 1.3.0", [1, 3, 0], false),
            ("1.2.3 || >1.2.5 <=1.3.0", [1, 3, 0], true),
            ("*", [1, 3, 0], true),
            ("x", [1, 3, 0], true),
            ("^1", [1, 9, 9], true),
            ("^1", [2, 0, 0], false),
            ("^0", [0, 9, 0], true),
            ("^0", [1, 0, 0], false),
            ("^0.0", [0, 1, 0], false),
            ("^0.2", [0, 2, 9], true),
            ("^1.2", [1, 1, 9], false),
            ("~1", [1, 9, 0], true),
            ("~1.2", [1, 3, 0], false),
            ("3.x", [3, 5, 1], true),
            ("3.X.x", [4, 0, 0], false),
            ("1.2", [1, 2, 9], true),
            ("1.2", [1, 3, 0], false),
            (">1.2", [1, 2, 9], false),
            (">1.2", [1, 3, 0], true),
            ("<=1.2", [1, 2, 9], true),
            ("<=1.2", [1, 3, 0], false),
            ("<1", [0, 9, 9], true),
            ("<1", [1, 0, 0], false),
            (">=1", [1, 0, 0], true),
            ("2 || 3 || 4 || 5", [5, 7, 2], true),
            ("2 || 3 || 4 || 5", [6, 0, 0], false),
            ("^3 || ^4", [4, 0, 4], true),
            ("2 >=2.2.1 || 3.x || 4 || 5 || 7", [7, 5, 2], true),
            ("2 >=2.2.1 || 3.x", [2, 2, 0], false),
            ("^7.0.0-0", [7, 1, 0], true),
            ("^7.0.0-0", [8, 0, 0], false),
            ("^1.2.3-beta.1", [1, 2, 3], true),
            ("1.2.3-beta", [1, 2, 3], false),
            ("<=1.2.3-rc.1", [1, 2, 3], false),
            ("<=1.2.3-rc.1", [1, 2, 2], true),
            (">1.2.3-rc.1", [1, 2, 3], true),
            (">=7.0.0-beta-2.0 <8", [7, 9, 0], true),
        ] {
            assert_eq!(accepts(range, candidate), Some(expected), "{range}");
        }
        for range in [
            "",
            "1.2.3-",
            "1.2.3-01",
            "1.2.3-a..b",
            "1.2.3+build",
            "npm:other@^1.0.0",
            "workspace:*",
            "latest",
            "1.02.3",
            ">= 1.2.3 <",
            "> =1.2.3",
            ">= ^1.2.3",
            "* || invalid",
            "1.2.3 ||",
            "^9007199254740992.0.0",
            "^9007199254740992",
            "1.x.3",
            "x.1",
            "1.2.3.4",
            "1.",
            "01",
            "v1",
            "^*",
            "<x",
            "1 - 2",
            "^1.2.x-beta",
        ] {
            assert_eq!(accepts(range, [1, 2, 3]), None, "{range}");
        }
    }

    #[test]
    fn ambiguous_override_maps_are_not_compatibility_evidence() {
        let duplicate = r#"{"overrides":{"a":{"b":"1.0.0","b":"2.0.0"}}}"#;
        assert!(serde_json::from_str::<Package>(duplicate).is_err());
        let deep = (0..18).fold(json!("1.0.0"), |child, _| json!({"a":child}));
        assert!(serde_json::from_value::<Package>(json!({"overrides":deep})).is_err());
    }

    fn with_manifest(
        packages: serde_json::Value,
        manifest: serde_json::Value,
    ) -> Option<Vec<String>> {
        let lock: Lock =
            serde_json::from_value(json!({"lockfileVersion":3, "packages":packages})).unwrap();
        let manifest = serde_json::from_value(manifest).ok()?;
        let mut upgrade = Upgrade {
            version: "1.3.0".into(),
            advisories: 1,
            manifest_compatibility: Some(Compatibility::Unknown),
            blocking_parents: None,
        };
        lock.check_parents(
            &manifest,
            BTreeMap::from([(("@test/leaf", "1.2.3"), vec![&mut upgrade])]),
            &BTreeSet::new(),
        );
        upgrade.blocking_parents
    }

    #[test]
    fn peers_constrain_siblings_and_hoisted_copies_but_not_private_children() {
        let root = json!({"dependencies":{"@scope/a":"1.0.0","b":"1.0.0"}});
        let a = "node_modules/@scope/a";
        let b = "node_modules/b";
        let leaf = "node_modules/@test/leaf";
        let nested = format!("{a}/{leaf}");
        let check = |packages| with_manifest(packages, root.clone());
        let mut peer = json!({
            "":root,
            a:{"version":"1.0.0","peerDependencies":{"@test/leaf":"~1.2.3"}},
            b:{"version":"1.0.0","dependencies":{"@test/leaf":"^1.2.3"}},
            leaf:{"version":"1.2.3"}
        });
        assert_eq!(check(peer.clone()).unwrap(), ["@scope/a@1.0.0"]);
        peer[a]["peerDependenciesMeta"] = json!({"@test/leaf":{"optional":true}});
        assert_eq!(check(peer.clone()).unwrap(), ["@scope/a@1.0.0"]);
        peer[a]["peerDependencies"]["@test/leaf"] = json!(">= 1.2.3");
        assert_eq!(check(peer.clone()), Some(vec![]));
        for range in ["^2.0.0", "latest", "1.2.3 - 1.3.0"] {
            peer[a]["peerDependencies"]["@test/leaf"] = json!(range);
            assert_eq!(check(peer.clone()), None, "{range}");
        }
        peer[a]["peerDependencies"]["@test/leaf"] = json!("^1.2.3");
        peer[&nested] = json!({"version":"1.2.4"});
        assert_eq!(check(peer.clone()), None);

        peer[&nested]["version"] = json!("1.2.3");
        peer[leaf]["version"] = json!("1.2.4");
        peer[a] =
            json!({"version":"1.0.0","dependencies":{"@test/leaf":"^1.2.3","plugin":"1.0.0"}});
        peer[format!("{a}/node_modules/plugin")] =
            json!({"version":"1.0.0","peerDependencies":{"@test/leaf":"1.2.3"}});
        assert_eq!(check(peer.clone()).unwrap(), ["plugin@1.0.0"]);
        peer.as_object_mut().unwrap().remove(leaf);
        peer[b] = json!({"version":"1.0.0","peerDependencies":{"@test/leaf":"*"}});
        assert_eq!(check(peer), None);
    }

    #[test]
    fn parent_ranges_follow_nearest_installations_and_require_complete_evidence() {
        let root = json!({"dependencies":{"@scope/a":"1.0.0","b":"1.0.0"}});
        let a = "node_modules/@scope/a";
        let b = "node_modules/b";
        let leaf = "node_modules/@test/leaf";
        let nested = format!("{a}/{leaf}");
        let check = |packages| with_manifest(packages, root.clone());
        let mut packages = json!({
            "":root,
            a:{"version":"1.0.0","dependencies":{"@test/leaf":"~1.2.3"}},
            b:{"version":"1.0.0","optionalDependencies":{"@test/leaf":"^1.2.3"}},
            leaf:{"version":"1.2.3"}
        });
        assert_eq!(check(packages.clone()).unwrap(), ["@scope/a@1.0.0"]);
        for (release, named) in [
            ("1.0.0-1", true),
            ("1.0.0-beta.1", true),
            ("1.0.0-01", false),
            ("1.0.0+build", false),
            ("1.0.x", false),
            ("v1.0.0", false),
        ] {
            let mut input = packages.clone();
            input[a]["version"] = json!(release);
            assert_eq!(
                check(input),
                named.then(|| vec![format!("@scope/a@{release}")]),
                "{release}"
            );
        }
        for (overrides, known) in [
            (json!({"unrelated":"^7.33.0"}), true),
            (
                json!({"@scope/other@^1.0.0":{".":"1.2.3","child":"~2.0.0"}}),
                true,
            ),
            (json!({"@test/leaf":"1.2.3"}), false),
            (json!({"other":{"@test/leaf@^1.0.0":"1.2.3"}}), false),
            (json!({"@scope/a":"1.0.0"}), false),
            (json!({"other":"npm:@scope/replacement@1"}), true),
            (json!({"other":{".":"npm:replacement@^2.0.0"}}), true),
            (json!({"@test/leaf":"npm:replacement@1"}), false),
            (json!({"other":"npm:@test/leaf@1.2.3"}), false),
            (json!({"other":{"child":{".":"npm:@scope/a@1"}}}), false),
            (json!({"other":"npm:b@1"}), false),
            (json!({"other":"npm:@bad@1"}), false),
            (json!({"other":"npm:replacement@latest"}), false),
            (json!({"other":"npm:foo@npm:bar@1"}), false),
            (json!({"other":"npm:replacement@01"}), false),
            (json!({"other":"$reference"}), false),
            (json!({"other":false}), false),
            (json!({"../other":"1.0.0"}), false),
        ] {
            let mut manifest = root.clone();
            manifest["overrides"] = overrides.clone();
            assert_eq!(
                with_manifest(packages.clone(), manifest),
                known.then(|| vec!["@scope/a@1.0.0".to_owned()]),
                "{overrides}"
            );
        }
        packages[&nested] = json!({"version":"1.2.4"});
        assert_eq!(check(packages.clone()), Some(vec![]));
        for (field, value) in [
            ("name", json!("other")),
            ("inBundle", json!(true)),
            ("workspaces", json!(["packages/*"])),
        ] {
            let mut input = packages.clone();
            input[a][field] = value;
            assert_eq!(check(input.clone()), Some(vec![]));
            input.as_object_mut().unwrap().remove(&nested);
            assert_eq!(check(input), None);
        }
        packages[&nested]["version"] = json!("1.2.3");
        assert_eq!(check(packages.clone()).unwrap(), ["@scope/a@1.0.0"]);
        for section in ["dependencies", "devDependencies", "optionalDependencies"] {
            let mut input = packages.clone();
            input[""][section]["@test/leaf"] = json!("^2.0.0");
            input[leaf]["version"] = json!("2.0.0");
            input[b]["optionalDependencies"]["@test/leaf"] = json!("^2.0.0");
            let manifest = input[""].clone();
            assert_eq!(
                with_manifest(input.clone(), manifest.clone()).unwrap(),
                ["@scope/a@1.0.0"]
            );
            input[a]["dependencies"]["@test/leaf"] = json!("^1.2.3");
            assert_eq!(with_manifest(input.clone(), manifest.clone()), Some(vec![]));
            input[leaf]["version"] = json!("3.0.0");
            assert_eq!(with_manifest(input.clone(), manifest.clone()), None);
            input[leaf] = json!({"version":"2.0.0","name":"other"});
            assert_eq!(with_manifest(input.clone(), manifest.clone()), None);
            input.as_object_mut().unwrap().remove(leaf);
            assert_eq!(with_manifest(input, manifest), None);
        }
        let mut same = packages.clone();
        same[""]["dependencies"]["@test/leaf"] = json!("^1.2.3");
        assert_eq!(with_manifest(same.clone(), same[""].clone()), None);
        let mut workspace = packages.clone();
        workspace["node_modules/unrelated"] =
            json!({"version":"1.0.0","workspaces":["packages/*"]});
        assert_eq!(check(workspace).unwrap(), ["@scope/a@1.0.0"]);
        let mut linked = packages.clone();
        linked[""]["dependencies"]["local"] = json!("file:../local");
        linked["node_modules/local"] = json!({"resolved":"../local","link":true});
        linked["../local"] =
            json!({"name":"local","version":"1.0.0","dependencies":{"other":"^1"}});
        let check_linked =
            |input: &serde_json::Value| with_manifest(input.clone(), input[""].clone());
        assert_eq!(check_linked(&linked).unwrap(), ["@scope/a@1.0.0"]);
        for (path, section) in [
            ("../local", "devDependencies"),
            ("../local/node_modules/x", "peerDependencies"),
        ] {
            let mut input = linked.clone();
            input[path][section] = json!({"@test/leaf":"*"});
            assert_eq!(check_linked(&input), None, "{path}");
        }
        linked[""]["link"] = json!(false);
        assert_eq!(check_linked(&linked), None);
        let alias = "node_modules/another";
        packages[alias] = json!({"name":"@test/leaf","version":"1.2.4"});
        packages["node_modules/unrelated"] = json!({"inBundle":true,"version":"1.2.3"});
        assert_eq!(check(packages.clone()).unwrap(), ["@scope/a@1.0.0"]);
        for case in [
            "aliased-copy",
            "bundled-copy",
            "workspace-copy",
            "root-workspace",
            "stale",
            "unsupported",
            "peer",
            "override",
            "alias",
            "link",
            "orphan",
            "wrong-root",
            "unsafe",
        ] {
            let mut input = packages.clone();
            match case {
                "aliased-copy" => input[alias]["version"] = json!("1.2.3"),
                "bundled-copy" => input[&nested]["inBundle"] = json!(true),
                "workspace-copy" => input[&nested]["workspaces"] = json!(["packages/*"]),
                "root-workspace" => input[""]["workspaces"] = json!(["packages/*"]),
                "stale" => input[b]["optionalDependencies"]["@test/leaf"] = json!("^2.0.0"),
                "unsupported" => {
                    input[b]["optionalDependencies"]["@test/leaf"] = json!("file:PRIVATE_SENTINEL")
                }
                "peer" => input[a]["peerDependencies"] = json!({"@test/leaf":"*"}),
                "override" => input[""]["overrides"] = json!({}),
                "alias" => input[&nested]["name"] = json!("alias"),
                "link" => input[b]["link"] = json!(true),
                "orphan" => input[b]["optionalDependencies"] = json!({}),
                "wrong-root" => input[""]["dependencies"]["b"] = json!("2.0.0"),
                "unsafe" => input[a]["version"] = json!("PRIVATE_SENTINEL"),
                _ => unreachable!(),
            }
            assert_eq!(check(input), None, "{case}");
        }
    }

    #[test]
    fn compatibility_requires_one_direct_matching_installation_per_manifest() {
        use Compatibility::*;
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = crate::fixture();
        ctx.input = tmp.path().to_str().unwrap().into();
        let mut rows = Vec::new();
        let mut expected = Vec::new();
        for (case, status) in [
            ("compatible", InRange),
            ("unrelated-override", InRange),
            ("target-override", Unknown),
            ("unrelated-alias", InRange),
            ("replacement", Unknown),
            ("workspace-entry", Unknown),
            ("root-peer", Unknown),
            ("pinned", ManifestChangeRequired),
            ("workspace", Unknown),
            ("alias", Unknown),
            ("duplicate", Unknown),
            ("nested", Unknown),
            ("bundled", Unknown),
            ("stale", Unknown),
            ("wrong-version", Unknown),
            ("missing", Unknown),
            ("transitive", Unknown),
            ("symlink", Unknown),
            ("unsupported", Unknown),
            ("prerelease", InRange),
            ("hyphen", Unknown),
            ("external-link", InRange),
            ("external-copy", Unknown),
            ("link", Unknown),
        ] {
            let dir = tmp.path().join(case);
            fs::create_dir(&dir).unwrap();
            let range = match case {
                "pinned" => "1.2.3",
                "unsupported" => "file:../SENTINEL",
                "prerelease" => "^1.2.3-beta.1",
                "hyphen" => "1.2.3 - 1.3.0",
                _ => "^1.2.3",
            };
            let mut manifest = json!({"devDependencies":{"@scope/module":range}});
            let entry = "node_modules/@scope/module";
            let mut packages = json!({"":manifest, entry:{"version":"1.2.3"}});
            match case {
                "workspace" => {
                    manifest["workspaces"] = json!(["apps/*"]);
                    packages["apps/b"] = json!({"dependencies":{"@scope/module":"1.2.3"}});
                }
                "unrelated-override" => manifest["overrides"] = json!({"other":"^1.2.3"}),
                "target-override" => manifest["overrides"] = json!({"@scope/module":"^1.2.3"}),
                "unrelated-alias" => manifest["overrides"] = json!({"other":"npm:@test/fork@1"}),
                "replacement" => manifest["overrides"] = json!({"other":"npm:@scope/module@1"}),
                "workspace-entry" => packages[entry]["workspaces"] = json!(["packages/*"]),
                "external-link" | "external-copy" => {
                    manifest["dependencies"] = json!({"local":"file:../local"});
                    packages[""] = manifest.clone();
                    packages["node_modules/local"] = json!({"resolved":"../local","link":true});
                    let name = if case == "external-copy" {
                        "@scope/module"
                    } else {
                        "local"
                    };
                    packages["../local"] = json!({"name":name,"version":"1.2.3"});
                }
                "root-peer" => {
                    manifest = json!({"peerDependencies":{"@scope/module":"^1.2.3"}});
                    packages[""] = manifest.clone();
                }
                "alias" => packages[entry]["name"] = json!("other"),
                "bundled" => packages[entry]["inBundle"] = json!(true),
                "nested" => {
                    packages["node_modules/a/node_modules/@scope/module"] = packages[entry].clone()
                }
                "stale" => packages[""]["devDependencies"]["@scope/module"] = json!("1.2.3"),
                "wrong-version" => packages[entry]["version"] = json!("1.2.2"),
                "link" => packages[entry]["link"] = json!(true),
                _ => (),
            }
            let path = dir.join("package.json");
            match case {
                "missing" => (),
                "symlink" => symlink("../compatible/package.json", path).unwrap(),
                "duplicate" => fs::write(
                    path,
                    r#"{"devDependencies":{"@scope/module":"1.2.3","@scope/module":"^1.2.3"}}"#,
                )
                .unwrap(),
                _ => fs::write(path, manifest.to_string()).unwrap(),
            }
            fs::write(
                dir.join("package-lock.json"),
                json!({"lockfileVersion":2,"packages":packages}).to_string(),
            )
            .unwrap();
            rows.push(Finding {
                file: Some(format!("{case}/package-lock.json")),
                ecosystem: Some("npm"),
                package: Some("@scope/module".into()),
                installed_version: Some("1.2.3".into()),
                dependency: Some(Dependency {
                    kind: if case == "transitive" {
                        Kind::Transitive
                    } else {
                        Kind::Direct
                    },
                    path: vec![],
                    declared: false,
                }),
                upgrade: Some(Upgrade {
                    version: "1.3.0".into(),
                    advisories: 1,
                    manifest_compatibility: None,
                    blocking_parents: None,
                }),
                ..Default::default()
            });
            expected.push(status);
        }
        check_manifests(&ctx, &mut rows);
        for (row, status) in rows.iter().zip(expected) {
            let parents = &row.upgrade.as_ref().unwrap().blocking_parents;
            assert_eq!(
                parents.as_deref(),
                (status != Unknown).then_some(&[][..]),
                "{:?}",
                row.file
            );
            assert_eq!(
                row.upgrade.as_ref().unwrap().manifest_compatibility,
                Some(status),
                "{:?}",
                row.file
            );
        }
    }

    #[test]
    fn direct_installations_report_parents_that_share_them() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = crate::fixture();
        ctx.input = tmp.path().to_str().unwrap().into();
        let root = json!({"dependencies":{"body-parser":"^1.20.3","express":"4.21.1"}});
        let base = json!({
            "":root,
            "node_modules/body-parser":{"version":"1.20.3"},
            "node_modules/express":{"version":"4.21.1","dependencies":{"body-parser":"1.20.3"}},
        });
        let mut nested = base.clone();
        nested["node_modules/express/node_modules/body-parser"] = json!({"version":"1.20.3"});
        let mut accepting = base.clone();
        accepting["node_modules/express"]["dependencies"]["body-parser"] = json!("^1.20.3");
        let mut invalid = base.clone();
        invalid["node_modules/express"]["dependencies"]["body-parser"] = json!("1.20.2");
        let cases = [
            ("blocked", base, Some(vec!["express@4.21.1".to_owned()])),
            ("accepting", accepting, Some(vec![])),
            ("nested", nested, None),
            ("invalid", invalid, None),
        ];
        let mut rows = Vec::new();
        for (case, packages, _) in &cases {
            let dir = tmp.path().join(case);
            fs::create_dir(&dir).unwrap();
            fs::write(dir.join("package.json"), root.to_string()).unwrap();
            fs::write(
                dir.join("package-lock.json"),
                json!({"lockfileVersion":3,"packages":packages}).to_string(),
            )
            .unwrap();
            rows.push(Finding {
                file: Some(format!("{case}/package-lock.json")),
                ecosystem: Some("npm"),
                package: Some("body-parser".into()),
                installed_version: Some("1.20.3".into()),
                dependency: Some(Dependency {
                    kind: Kind::Direct,
                    path: vec![],
                    declared: false,
                }),
                upgrade: Some(Upgrade {
                    version: "1.20.9".into(),
                    advisories: 1,
                    manifest_compatibility: None,
                    blocking_parents: None,
                }),
                ..Default::default()
            });
        }
        check_manifests(&ctx, &mut rows);
        for (row, (case, _, parents)) in rows.iter().zip(cases) {
            let upgrade = row.upgrade.as_ref().unwrap();
            let compatibility = if case == "nested" {
                Compatibility::Unknown
            } else {
                Compatibility::InRange
            };
            assert_eq!(
                upgrade.manifest_compatibility,
                Some(compatibility),
                "{case}"
            );
            assert_eq!(upgrade.blocking_parents, parents, "{case}");
        }
    }
}
