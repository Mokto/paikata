use super::{Package, native};
use crate::scanners::osv;
use semver::{Version, VersionReq};
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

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

pub(super) fn parse(
    files: &[PathBuf],
    mut read: impl FnMut(&Path) -> Option<String>,
) -> Option<(Vec<Package>, osv::Scan)> {
    let text = read(Path::new("Cargo.lock"))?;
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
    let mut scan = osv::Scan::default();
    for (i, pkg) in crates.iter().enumerate() {
        let registry = match pkg.source.as_deref() {
            Some("registry+https://github.com/rust-lang/crates.io-index") => true,
            None => false,
            _ => return None,
        };
        if pkg.name.is_empty()
            || pkg.name.len() > 128
            || !pkg
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            || pkg.version.len() > 32
            || !Version::parse(&pkg.version).ok()?.pre.is_empty()
            || pkg.version.contains('+')
            || pkg.checksum.as_ref().is_some_and(|s| {
                !registry || s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit())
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
        scan.locked("cargo", &pkg.name, &pkg.version, "Cargo.lock", registry)?;
    }
    let mut edges = Vec::new();
    let mut remaining = 100_000usize;
    for pkg in &crates {
        remaining = remaining.checked_sub(pkg.dependencies.len())?;
        let mut deps = BTreeSet::new();
        for dep in &pkg.dependencies {
            let index = match dep.split_once(' ') {
                Some(key) => *ids.get(&key)?,
                None => (*names.get(dep.as_str())?)?,
            };
            if !deps.insert(index) {
                return None;
            }
        }
        edges.push(deps);
    }

    let roles = roles(files, read, &crates, &edges, &ids, &names)?;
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
        if files.len() > 1 && roles[i].is_none() {
            continue;
        }
        let mut deps = Vec::new();
        for &child in &edges[i] {
            if files.len() == 1 || roles[child].is_some() {
                deps.push(format!("{}@{}", crates[child].name, crates[child].version));
            }
        }
        deps.sort_unstable();
        let mut package = native::package("cargo", &pkg.name, &pkg.version, roles[i], deps)?;
        package.metadata.insert(
            "Locations".into(),
            json!([{"StartLine":start,"EndLine":end}]),
        );
        packages.push(package);
    }
    native::sort(&mut packages);
    Some((packages, scan))
}

fn roles(
    files: &[PathBuf],
    mut read: impl FnMut(&Path) -> Option<String>,
    crates: &[Crate],
    edges: &[BTreeSet<usize>],
    ids: &BTreeMap<(&str, &str), usize>,
    names: &BTreeMap<&str, Option<usize>>,
) -> Option<Vec<Option<&'static str>>> {
    let mut roles = vec![None; crates.len()];
    if files.len() == 1 {
        return Some(roles);
    }
    let mut manifests = vec![PathBuf::from("Cargo.toml")];
    let mut queue = Vec::new();
    let mut declarations = 10_000usize;
    let mut pos = 0;
    while pos < manifests.len() {
        let path = &manifests[pos];
        if !files.contains(path) || path.as_os_str().len() > 1024 {
            return None;
        }
        let data: toml::Table = toml::from_str(&read(path)?).ok()?;
        if data.keys().any(|k| {
            !matches!(
                k.as_str(),
                "package"
                    | "workspace"
                    | "lib"
                    | "bin"
                    | "bench"
                    | "example"
                    | "test"
                    | "features"
                    | "profile"
                    | "lints"
                    | "dependencies"
                    | "dev-dependencies"
                    | "build-dependencies"
            )
        }) {
            return None;
        }
        if let Some(workspace) = data.get("workspace") {
            if pos != 0
                || workspace
                    .as_table()?
                    .keys()
                    .any(|k| !matches!(k.as_str(), "members" | "resolver"))
            {
                return None;
            }
            for member in workspace.get("members")?.as_array()? {
                let member = member.as_str()?;
                if manifests.len() >= files.len() - 1 || !member.split('/').all(native::plain) {
                    return None;
                }
                manifests.push(Path::new(member).join("Cargo.toml"));
            }
        }
        let pkg = data.get("package")?;
        let id = *ids.get(&(pkg.get("name")?.as_str()?, pkg.get("version")?.as_str()?))?;
        if crates[id].source.is_some() || roles[id].is_some() {
            return None;
        }
        roles[id] = Some(if pos == 0 { "root" } else { "workspace" });
        if let Some(deps) = data.get("dependencies") {
            for (key, decl) in deps.as_table()? {
                declarations = declarations.checked_sub(1)?;
                let req = if let Some(req) = decl.as_str() {
                    req
                } else {
                    if decl.as_table()?.keys().any(|k| {
                        !matches!(
                            k.as_str(),
                            "version" | "features" | "default-features" | "optional"
                        )
                    }) {
                        return None;
                    }
                    decl.get("version")?.as_str()?
                };
                let index = (*names.get(key.as_str())?)?;
                if crates[index].source.is_none()
                    || !edges[id].contains(&index)
                    || !req
                        .trim_start_matches('^')
                        .bytes()
                        .all(|b| b.is_ascii_digit() || b == b'.')
                    || !VersionReq::parse(req)
                        .ok()?
                        .matches(&Version::parse(&crates[index].version).ok()?)
                {
                    return None;
                }
                if roles[index].is_none() {
                    roles[index] = Some("direct");
                    queue.push(index);
                }
            }
        }
        pos += 1;
    }
    if manifests.len() + 1 != files.len()
        || crates
            .iter()
            .enumerate()
            .any(|(i, p)| p.source.is_none() && roles[i].is_none())
    {
        return None;
    }
    while let Some(id) = queue.pop() {
        for &child in &edges[id] {
            match roles[child] {
                None => {
                    roles[child] = Some("indirect");
                    queue.push(child);
                }
                Some("root" | "workspace") => return None,
                _ => {}
            }
        }
    }

    Some(roles)
}

#[test]
fn cargo_requires_unique_edges_and_accounted_sources() {
    let source = "registry+https://github.com/rust-lang/crates.io-index";
    let lock = format!(
        r#"version = 3

[[package]]
name = "demo"
version = "1.0.0"
dependencies = ["lib 1.0.0"]

[[package]]
name = "lib"
version = "1.0.0"
source = "{source}"

[[package]]
name = "lib"
version = "2.0.0"
source = "{source}"
"#
    );
    let load = |text: &str| {
        parse(&["Cargo.lock".into()], |_| Some(text.to_owned())).map(|(packages, _)| packages)
    };
    let packages = load(&lock).unwrap();
    assert_eq!(
        packages[0].metadata["Locations"],
        json!([{"StartLine":3,"EndLine":6}])
    );
    assert_eq!(packages[0].metadata["DependsOn"], json!(["lib@1.0.0"]));
    assert!(packages.iter().all(|p| p.relationship.is_none()));
    for invalid in [
        lock.replace("lib 1.0.0", "lib"),
        lock.replace("lib 1.0.0", "lib 3.0.0"),
        lock.replace("2.0.0", "1.0.0"),
        lock.replace(source, "registry+https://example.invalid"),
        lock.replace(source, "git+https://example.invalid"),
        lock.replace("2.0.0", "2.0.0-rc.1"),
    ] {
        assert!(load(&invalid).is_none());
    }
    let mut reads = 0;
    let paths = [
        "Cargo.lock".into(),
        "Cargo.toml".into(),
        "member/Cargo.toml".into(),
    ];
    assert!(
        parse(&paths, |path| {
            reads += 1;
            match path.to_str()? {
                "Cargo.lock" => Some(lock.clone()),
                "Cargo.toml" => Some("[workspace]\nmembers = ['../outside']".into()),
                _ => panic!("read unexpected workspace member"),
            }
        })
        .is_none()
    );
    assert_eq!(reads, 2);
}
