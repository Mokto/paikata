use super::{Package, native};
use crate::upgrade::advisories::exact;
use semver::Version;
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};
use toml::{Table, Value};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Lock {
    version: u8,
    package: Vec<Crate>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Crate {
    name: String,
    version: String,
    source: Option<String>,
    checksum: Option<String>,
    #[serde(default)]
    dependencies: Vec<String>,
}

pub(super) struct Inventory {
    pub packages: Vec<Package>,
    /// Every locked crate, and whether it came from crates.io.
    pub locked: Vec<(String, String, bool)>,
    /// Whether every crate is local or from crates.io, so OSV needs no source revision.
    pub shared: bool,
    /// The `Cargo.toml` files that describe this lock.
    pub manifests: Vec<PathBuf>,
}

pub(super) fn parse(
    file: &Path,
    files: &[PathBuf],
    mut read: impl FnMut(&Path) -> Option<String>,
) -> Option<Inventory> {
    let text = read(file)?;
    if text.lines().any(|line| line.len() >= 65535) {
        return None;
    }
    let lock: Lock = toml::from_str(&text).ok()?;
    let crates = lock.package;
    if !matches!(lock.version, 3 | 4) || crates.is_empty() || crates.len() > 10_000 {
        return None;
    }
    let mut ids = BTreeMap::new();
    let mut names = BTreeMap::new();
    let mut locked = Vec::with_capacity(crates.len());
    let mut shared = true;
    for (i, pkg) in crates.iter().enumerate() {
        let registry = match pkg.source.as_deref() {
            Some("registry+https://github.com/rust-lang/crates.io-index") => true,
            None => false,
            Some(_) => {
                shared = false;
                false
            }
        };
        if pkg.name.is_empty()
            || pkg.name.len() > 128
            || !pkg
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            || pkg.version.len() > 64
            || Version::parse(&pkg.version).is_err()
            || pkg.checksum.as_ref().is_some_and(|s| {
                pkg.source.is_none() || s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit())
            })
            || ids
                .insert((pkg.name.as_str(), pkg.version.as_str()), i)
                .is_some()
        {
            return None;
        }
        names
            .entry(pkg.name.as_str())
            .and_modify(|v| *v = None)
            .or_insert(Some(i));
        locked.push((pkg.name.clone(), pkg.version.clone(), registry));
    }
    let mut edges = Vec::new();
    let mut remaining = 100_000usize;
    for pkg in &crates {
        remaining = remaining.checked_sub(pkg.dependencies.len())?;
        let mut deps = BTreeSet::new();
        for dep in &pkg.dependencies {
            let fields: Vec<_> = dep.split(' ').collect();
            let index = match fields[..] {
                [name] => (*names.get(name)?)?,
                [name, version] | [name, version, _] => *ids.get(&(name, version))?,
                _ => return None,
            };
            if !deps.insert(index) {
                return None;
            }
        }
        edges.push(deps);
    }

    let mut manifests = Vec::new();
    let mut roles = vec![None; crates.len()];
    let mut virtual_root = None;
    let manifest = file.with_file_name("Cargo.toml");
    let described = files.contains(&manifest);
    if described {
        virtual_root = Workspace {
            files,
            crates: &crates,
            edges: &mut edges,
            ids: &ids,
            manifests: &mut manifests,
        }
        .roles(manifest, &mut read, &mut roles)?;
    }

    let id = |i: usize| format!("{}@{}", crates[i].name, crates[i].version);
    let mut packages = Vec::new();
    let mut lines = text.lines().enumerate().peekable();
    for (i, pkg) in crates.iter().enumerate() {
        let (header, line) = lines.find(|(_, line)| line.trim().starts_with('['))?;
        if line != "[[package]]"
            || lines.next()?.1 != format!("name = \"{}\"", pkg.name)
            || lines.next()?.1 != format!("version = \"{}\"", pkg.version)
        {
            return None;
        }
        // Trivy's location ends before the first blank line or next table.
        let start = header + 1;
        let mut end = start + 2;
        while let Some((index, line)) = lines.next_if(|(_, line)| !line.trim().starts_with('[')) {
            if line.trim().is_empty() {
                break;
            }
            end = index + 1;
        }
        if described && roles[i].is_none() {
            continue;
        }
        let mut deps: Vec<_> = edges[i].iter().map(|&child| id(child)).collect();
        deps.sort_unstable();
        let mut package = native::package("cargo", &pkg.name, &pkg.version, roles[i], deps)?;
        package.metadata.insert(
            "Locations".into(),
            json!([{"StartLine":start,"EndLine":end}]),
        );
        packages.push(package);
    }
    native::sort(&mut packages);
    if let Some((hash, members)) = virtual_root {
        let members: Vec<_> = members.into_iter().map(id).collect();
        packages.insert(0, nameless(hash, members));
    }
    Some(Inventory {
        packages,
        locked,
        shared,
        manifests,
    })
}

/// The root Trivy adds for a workspace whose `Cargo.toml` has no package.
pub(super) fn nameless(id: String, members: Vec<String>) -> Package {
    let mut metadata = BTreeMap::from([("Identifier".into(), json!({"UID":id}))]);
    if !members.is_empty() {
        metadata.insert("DependsOn".into(), json!(members));
    }
    Package {
        id: Some(id),
        relationship: Some("root".into()),
        metadata,
    }
}

#[derive(Clone, PartialEq)]
struct Requirement {
    name: String,
    version: String,
}

struct Manifest {
    /// None for a workspace without a package.
    package: Option<(String, String)>,
    requirements: BTreeMap<String, Requirement>,
    members: Vec<String>,
    workspace_version: String,
    hash: String,
}

fn requirements(table: &Table) -> Option<BTreeMap<String, Requirement>> {
    let mut found = BTreeMap::new();
    for (key, value) in table {
        let (name, version) = match value {
            Value::String(version) => (key.as_str(), version.as_str()),
            Value::Table(fields) => (
                fields
                    .get("package")
                    .map_or(Some(key.as_str()), Value::as_str)?,
                fields.get("version").map_or(Some(""), Value::as_str)?,
            ),
            _ => return None,
        };
        found.insert(
            key.clone(),
            Requirement {
                name: name.into(),
                version: version.into(),
            },
        );
    }
    Some(found)
}

/// A field Go's decoder reads by this exact name. It would also accept another case.
fn field<'a>(table: &'a Table, name: &str) -> Option<Option<&'a Value>> {
    if table
        .keys()
        .any(|key| key != name && key.eq_ignore_ascii_case(name))
    {
        return None;
    }
    Some(table.get(name))
}

fn table<'a>(parent: &'a Table, name: &str) -> Option<Option<&'a Table>> {
    match field(parent, name)? {
        Some(value) => Some(Some(value.as_table()?)),
        None => Some(None),
    }
}

impl Manifest {
    fn parse(text: &str, inherited: &str) -> Option<Self> {
        let data: Table = toml::from_str(text).ok()?;
        let mut found = match table(&data, "dependencies")? {
            Some(deps) => requirements(deps)?,
            None => BTreeMap::new(),
        };
        if let Some(targets) = table(&data, "target")? {
            // Go visits targets in map order, so a crate they declare differently has no one answer.
            let mut platform: BTreeMap<String, Requirement> = BTreeMap::new();
            for target in targets.values() {
                let target = target.as_table()?;
                if target.values().any(|section| !section.is_table()) {
                    return None;
                }
                if let Some(deps) = target.get("dependencies") {
                    for (key, value) in requirements(deps.as_table()?)? {
                        if platform.get(&key).is_some_and(|other| *other != value) {
                            return None;
                        }
                        platform.insert(key, value);
                    }
                }
            }
            found.extend(platform);
        }
        let mut members = Vec::new();
        let mut workspace_version = inherited.to_owned();
        if let Some(workspace) = table(&data, "workspace")? {
            if let Some(deps) = table(workspace, "dependencies")? {
                found.extend(requirements(deps)?);
            }
            if let Some(list) = field(workspace, "members")? {
                for member in list.as_array()? {
                    members.push(member.as_str()?.to_owned());
                }
            }
            if let Some(package) = table(workspace, "package")?
                && let Some(version) = field(package, "version")?
                && workspace_version.is_empty()
            {
                workspace_version = version.as_str()?.into();
            }
        }
        let package = match table(&data, "package")? {
            None => None,
            Some(package) => {
                let name = field(package, "name")?.and_then(Value::as_str)?;
                let version = match field(package, "version")? {
                    None => workspace_version.as_str(),
                    Some(Value::String(version)) => version,
                    Some(Value::Table(fields))
                        if fields.get("workspace") == Some(&Value::Boolean(true)) =>
                    {
                        workspace_version.as_str()
                    }
                    Some(_) => return None,
                };
                Some((name.to_owned(), version.to_owned()))
            }
        };
        Some(Self {
            hash: if package.is_none() {
                format!("{:x}", hash::manifest(&data)?)
            } else {
                String::new()
            },
            package,
            requirements: found,
            members,
            workspace_version,
        })
    }
}

/// `hashstructure` v2 (MIT) over the fields Trivy decodes, which it uses as the ID of a workspace
/// without a package.
mod hash {
    use super::{Table, Value};

    fn fnv(bytes: &[u8]) -> u64 {
        bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, &b| {
            hash.wrapping_mul(0x100_0000_01b3) ^ u64::from(b)
        })
    }

    fn ordered(a: u64, b: u64) -> u64 {
        let mut bytes = [0; 16];
        bytes[..8].copy_from_slice(&a.to_le_bytes());
        bytes[8..].copy_from_slice(&b.to_le_bytes());
        fnv(&bytes)
    }

    fn finish(hash: u64) -> u64 {
        fnv(&hash.to_le_bytes())
    }

    fn value(value: &Value) -> Option<u64> {
        Some(match value {
            Value::String(s) => fnv(s.as_bytes()),
            Value::Integer(n) => fnv(&n.to_le_bytes()),
            Value::Float(n) => fnv(&n.to_le_bytes()),
            Value::Boolean(b) => fnv(&[u8::from(*b)]),
            Value::Array(items) => {
                let mut hash = 0;
                for item in items {
                    hash = ordered(hash, self::value(item)?);
                }
                hash
            }
            Value::Table(table) => map(table)?,
            Value::Datetime(_) => return None,
        })
    }

    fn map(table: &Table) -> Option<u64> {
        let mut hash = 0;
        for (key, item) in table {
            hash ^= ordered(fnv(key.as_bytes()), value(item)?);
        }
        Some(finish(hash))
    }

    /// Fields keep their declaration order: each one refinishes the running hash.
    fn fields(name: &str, fields: &[(&str, Option<u64>)]) -> u64 {
        let mut hash = fnv(name.as_bytes());
        for (field, value) in fields {
            if let Some(value) = value {
                hash = finish(hash ^ ordered(fnv(field.as_bytes()), *value));
            }
        }
        hash
    }

    pub(super) fn manifest(data: &Table) -> Option<u64> {
        let get = |name| match data.get(name) {
            Some(section) => value(section).map(Some),
            None => Some(None),
        };
        let workspace = match data.get("workspace") {
            None => None,
            Some(workspace) => {
                let get = |name| match workspace.get(name) {
                    Some(section) => value(section).map(Some),
                    None => Some(None),
                };
                let (dependencies, members) = (get("dependencies")?, get("members")?);
                let version = workspace
                    .get("package")
                    .and_then(|package| package.get("version"))
                    .and_then(Value::as_str)
                    .filter(|version| !version.is_empty());
                let package = version.map(|v| fields("", &[("Version", Some(fnv(v.as_bytes())))]));
                (dependencies.is_some() || members.is_some() || package.is_some()).then(|| {
                    fields(
                        "cargoTomlWorkspace",
                        &[
                            ("Dependencies", dependencies),
                            ("Members", members),
                            ("Package", package),
                        ],
                    )
                })
            }
        };
        Some(fields(
            "cargoToml",
            &[
                ("Dependencies", get("dependencies")?),
                ("Target", get("target")?),
                ("Workspace", workspace),
            ],
        ))
    }
}

/// Files matching a workspace member, in the order Go's `fs.Glob` returns them.
fn member_files(root: &Path, member: &str, files: &[PathBuf]) -> Option<Vec<PathBuf>> {
    if member.contains(['?', '[', '\\']) {
        return None;
    }
    let mut pattern: Vec<&str> = Vec::new();
    for part in root.parent()?.to_str()?.split('/').chain(member.split('/')) {
        match part {
            "" | "." => {}
            ".." => {
                pattern.pop()?;
            }
            part => pattern.push(part),
        }
    }
    pattern.push("Cargo.toml");
    let mut found: Vec<Vec<&str>> = files
        .iter()
        .filter_map(|file| {
            let parts: Vec<_> = file.to_str()?.split('/').collect();
            (parts.len() == pattern.len()
                && parts
                    .iter()
                    .zip(&pattern)
                    .all(|(name, glob)| matches(glob, name)))
            .then_some(parts)
        })
        .collect();
    found.sort_unstable();
    Some(found.iter().map(|parts| parts.iter().collect()).collect())
}

fn matches(glob: &str, name: &str) -> bool {
    let Some((prefix, rest)) = glob.split_once('*') else {
        return glob == name;
    };
    let Some(mut name) = name.strip_prefix(prefix) else {
        return false;
    };
    let mut parts: Vec<_> = rest.split('*').collect();
    let Some(suffix) = parts.pop() else {
        return false;
    };
    for part in parts {
        let Some(at) = name.find(part) else {
            return false;
        };
        name = &name[at + part.len()..];
    }
    name.ends_with(suffix)
}

struct Workspace<'a> {
    files: &'a [PathBuf],
    crates: &'a [Crate],
    edges: &'a mut Vec<BTreeSet<usize>>,
    ids: &'a BTreeMap<(&'a str, &'a str), usize>,
    manifests: &'a mut Vec<PathBuf>,
}

impl Workspace<'_> {
    /// Trivy's `removeDevDependencies`: keeps what the root and its members declare as normal
    /// dependencies. Returns the ID and members of a root that has no package.
    fn roles(
        self,
        path: PathBuf,
        read: &mut impl FnMut(&Path) -> Option<String>,
        roles: &mut [Option<&'static str>],
    ) -> Option<Option<(String, Vec<usize>)>> {
        let root = Manifest::parse(&read(&path)?, "")?;
        let index = |package: &Option<(String, String)>| {
            let (name, version) = package.as_ref()?;
            self.ids.get(&(name.as_str(), version.as_str())).copied()
        };
        let top = match &root.package {
            Some(_) => Some(index(&root.package)?),
            None => None,
        };
        let mut declared = root.requirements;
        let mut members = Vec::new();
        self.manifests.push(path.clone());
        for member in &root.members {
            for file in member_files(&path, member, self.files)? {
                let manifest = Manifest::parse(&read(&file)?, &root.workspace_version)?;
                let id = index(&manifest.package)?;
                if members.contains(&id) || self.manifests.len() > 512 {
                    return None;
                }
                members.push(id);
                if file != path {
                    self.manifests.push(file);
                }
                for (key, requirement) in manifest.requirements {
                    declared.entry(key).or_insert(requirement);
                }
            }
        }
        let own = |i: usize| top == Some(i) || members.contains(&i);
        let mut linked = BTreeSet::new();
        for i in top.iter().chain(&members) {
            linked.extend(self.edges[*i].iter().copied());
        }
        let mut by_name: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        for (i, pkg) in self.crates.iter().enumerate() {
            by_name.entry(&pkg.name).or_default().push(i);
        }
        for versions in by_name.values_mut() {
            versions.sort_unstable_by_key(|&i| &self.crates[i].version);
        }
        let mut kept = BTreeSet::new();
        for requirement in declared.values() {
            for &i in by_name.get(requirement.name.as_str()).into_iter().flatten() {
                if own(i) || (requirement.version.is_empty() && !linked.contains(&i)) {
                    continue;
                }
                if requirement.version.is_empty()
                    || exact::cargo(&self.crates[i].version, &requirement.version)?
                {
                    kept.insert(i);
                    break;
                }
            }
        }
        for &i in &kept {
            roles[i] = Some("direct");
        }
        let mut queue: Vec<_> = kept.iter().copied().collect();
        while let Some(i) = queue.pop() {
            for &child in &self.edges[i] {
                if kept.insert(child) {
                    roles[child] = Some("indirect");
                    queue.push(child);
                }
            }
        }
        for i in top.iter().chain(&members).copied() {
            // Go decides an edge to a root that nothing else kept by map order.
            if let Some(top) = top
                && i != top
                && self.edges[i].contains(&top)
                && !kept.contains(&top)
                && !members.contains(&top)
            {
                return None;
            }
            self.edges[i].retain(|child| kept.contains(child) || members.contains(child));
        }
        for &i in &members {
            roles[i] = Some("workspace");
        }
        match top {
            Some(top) => {
                roles[top] = Some("root");
                Some(None)
            }
            None if members.is_empty() => None,
            None => Some(Some((root.hash, members))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCK: &str = r#"version = 4

[[package]]
name = "app"
version = "1.0.0"
dependencies = ["fixture", "lib 1.0.0", "tool"]

[[package]]
name = "fixture"
version = "0.3.0+sdk-1.3"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "lib"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "lib"
version = "2.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = ["fixture"]

[[package]]
name = "tool"
version = "1.0.0"
dependencies = ["lib 2.0.0"]
"#;

    fn load(files: &[(&str, &str)]) -> Option<Inventory> {
        let mut paths: Vec<PathBuf> = files.iter().map(|(name, _)| name.into()).collect();
        paths.sort();
        let lock = paths.iter().find(|p| p.ends_with("Cargo.lock"))?.clone();
        parse(&lock, &paths, |path| {
            let (_, text) = files.iter().find(|(name, _)| Path::new(name) == path)?;
            Some((*text).to_owned())
        })
    }

    fn shape(found: &Inventory) -> Vec<(&str, Option<&str>, serde_json::Value)> {
        found
            .packages
            .iter()
            .map(|p| {
                (
                    p.id.as_deref().unwrap(),
                    p.relationship.as_deref(),
                    p.metadata.get("DependsOn").cloned().unwrap_or_default(),
                )
            })
            .collect()
    }

    #[test]
    fn a_lock_alone_keeps_every_crate_without_roles() {
        let found = load(&[("Cargo.lock", LOCK)]).unwrap();
        assert!(found.shared && found.packages.iter().all(|p| p.relationship.is_none()));
        assert_eq!(found.packages.len(), 5);
        assert_eq!(
            found.packages[0].metadata["Locations"],
            json!([{"StartLine":3,"EndLine":6}])
        );
        let git = LOCK.replacen(
            "registry+https://github.com/rust-lang/crates.io-index",
            "git+https://example.com/x?rev=1#1",
            1,
        );
        assert!(!load(&[("Cargo.lock", &git)]).unwrap().shared);
        for invalid in [
            LOCK.replace("lib 1.0.0", "lib"),
            LOCK.replace("lib 1.0.0", "lib 3.0.0"),
            LOCK.replace("2.0.0", "1.0.0"),
            format!("{LOCK}\n[[patch.unused]]\nname = \"a\"\nversion = \"1.0.0\"\n"),
        ] {
            assert!(load(&[("Cargo.lock", &invalid)]).is_none());
        }
    }

    #[test]
    fn workspace_members_supply_normal_dependencies_only() {
        let root = "[workspace]\nmembers = [\"crates/*\"]\n[workspace.package]\nversion = \"1.0.0\"\n[workspace.dependencies]\nold = { package = \"lib\", version = \"1\" }";
        let app = "[package]\nname = \"app\"\nversion.workspace = true\n[dependencies]\nold.workspace = true\ntool = { path = \"../tool\" }\n[dev-dependencies]\nfixture = \"0.3\"";
        let tool = "[package]\nname = \"tool\"\nversion = \"1.0.0\"\n[target.'cfg(unix)'.dependencies]\nlib = \"2\"";
        let files = [
            ("x/Cargo.lock", LOCK),
            ("x/Cargo.toml", root),
            ("x/crates/app/Cargo.toml", app),
            ("x/crates/tool/Cargo.toml", tool),
            ("x/other/Cargo.toml", "not read"),
        ];
        let found = load(&files).unwrap();
        assert_eq!(found.manifests.len(), 3);
        assert_eq!(found.locked.len(), 5);
        let rows = shape(&found);
        assert_eq!(rows[0].1, Some("root"));
        assert_eq!(rows[0].2, json!(["app@1.0.0", "tool@1.0.0"]));
        assert_eq!(
            rows[1..],
            [
                (
                    "app@1.0.0",
                    Some("workspace"),
                    json!(["fixture@0.3.0+sdk-1.3", "lib@1.0.0", "tool@1.0.0"])
                ),
                ("tool@1.0.0", Some("workspace"), json!(["lib@2.0.0"])),
                ("lib@1.0.0", Some("direct"), json!(null)),
                (
                    "lib@2.0.0",
                    Some("direct"),
                    json!(["fixture@0.3.0+sdk-1.3"])
                ),
                ("fixture@0.3.0+sdk-1.3", Some("indirect"), json!(null)),
            ]
        );
        for (from, to) in [
            ("crates/*", "../../crates/*"),
            ("crates/*", "crates/[at]*"),
            ("[workspace.dep", "[Workspace.dep"),
            ("version = \"1\"", "version = \"!=1\""),
        ] {
            let mut files = files;
            let root = root.replace(from, to);
            files[1].1 = &root;
            assert!(load(&files).is_none(), "{to}");
        }
    }

    #[test]
    fn a_workspace_without_a_package_has_trivys_hash() {
        let root = "[workspace]\nresolver = \"3\"\nmembers = ['apps/desktop']\n[workspace.package]\nversion = \"0.1.0\"\nedition = \"2024\"\n[workspace.dependencies]\ngpui = \"0.2.2\"";
        assert_eq!(Manifest::parse(root, "").unwrap().hash, "2637725f84779d46");
    }

    #[test]
    fn conflicting_platform_requirements_have_no_single_answer() {
        let toml = |b: &str| {
            format!(
                "[package]\nname = \"a\"\nversion = \"1.0.0\"\n[target.a.dependencies]\nx = \"1\"\n[target.b.dependencies]\nx = \"{b}\""
            )
        };
        assert!(Manifest::parse(&toml("1"), "").is_some());
        assert!(Manifest::parse(&toml("2"), "").is_none());
    }
}
