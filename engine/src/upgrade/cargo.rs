use super::{Compatibility, Upgrade};
use crate::{Context, Finding, dependency::Kind, evidence};
use semver::{Version, VersionReq};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Component, Path, PathBuf},
    time::{Duration, Instant},
};
use toml::{Table, Value};

/// A registry requirement, or `None` for git, path, other-registry or unparsable declarations.
type Requirement = Option<VersionReq>;

fn declarations(
    manifest: &Table,
    inherited: &Table,
    out: &mut BTreeMap<String, Vec<Requirement>>,
    paths: &mut Vec<String>,
) {
    let kinds = ["dependencies", "dev-dependencies", "build-dependencies"];
    let targets = manifest
        .get("target")
        .and_then(Value::as_table)
        .into_iter()
        .flat_map(|t| t.values().filter_map(Value::as_table));
    for table in std::iter::once(manifest)
        .chain(targets)
        .flat_map(|t| kinds.iter().filter_map(|k| t.get(*k)?.as_table()))
    {
        for (key, entry) in table {
            let entry = match entry {
                Value::Table(t) if t.get("workspace") == Some(&Value::Boolean(true)) => {
                    let mut merged = inherited.get(key).cloned().unwrap_or(Value::Boolean(false));
                    if let (Value::Table(m), Some(Value::String(p))) =
                        (&mut merged, t.get("package"))
                    {
                        m.insert("package".into(), Value::String(p.clone()));
                    }
                    merged
                }
                other => other.clone(),
            };
            let (name, requirement) = match &entry {
                Value::String(req) => (key.as_str(), VersionReq::parse(req).ok()),
                Value::Table(t) => {
                    if let Some(Value::String(path)) = t.get("path") {
                        paths.push(path.clone());
                    }
                    let registry = ["git", "path", "registry", "registry-index"]
                        .iter()
                        .all(|k| !t.contains_key(*k));
                    let name = t.get("package").and_then(Value::as_str).unwrap_or(key);
                    let req = t.get("version").and_then(Value::as_str);
                    (
                        name,
                        req.filter(|_| registry)
                            .and_then(|r| VersionReq::parse(r).ok()),
                    )
                }
                _ => (key.as_str(), None),
            };
            out.entry(name.to_owned()).or_default().push(requirement);
        }
    }
}

fn contained(base: &Path, relative: &str) -> Option<PathBuf> {
    let mut out = base.to_path_buf();
    for c in Path::new(relative).components() {
        match c {
            Component::Normal(part) => out.push(part),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            _ => return None,
        }
    }
    Some(out)
}

/// Workspace member directories; none for glob shapes other than one trailing `*`.
fn members(root: &Path, manifest: &Table) -> Option<Vec<PathBuf>> {
    let workspace = manifest.get("workspace").and_then(Value::as_table);
    let list = |key| {
        workspace
            .and_then(|w| w.get(key))
            .and_then(Value::as_array)
            .map(|a| a.iter().map(Value::as_str).collect::<Option<Vec<_>>>())
            .unwrap_or(Some(Vec::new()))
    };
    let exclude = list("exclude")?
        .into_iter()
        .map(|p| contained(root, p))
        .collect::<Option<BTreeSet<_>>>()?;
    let mut out = Vec::new();
    for member in list("members")? {
        let (prefix, glob) = match member.strip_suffix("/*") {
            Some(prefix) => (prefix, true),
            None if member == "*" => ("", true),
            None => (member, false),
        };
        if prefix.contains(['*', '?', '[', ']', '{', '}']) {
            return None;
        }
        let path = contained(root, prefix)?;
        if !path.starts_with(root) {
            return None;
        }
        if !glob {
            out.push(path);
            continue;
        }
        let mut found = std::fs::read_dir(&path)
            .ok()?
            .take(10_000)
            .map(|e| e.map(|e| e.path()))
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        found.retain(|p| p.join("Cargo.toml").is_file());
        out.extend(found);
    }
    out.retain(|p| !exclude.contains(p));
    Some(out)
}

fn check_directory(
    dir: &Path,
    rows: Vec<(&str, &str, &mut Upgrade)>,
    remaining: &mut u64,
) -> Option<()> {
    if dir.canonicalize().ok()? != dir {
        return None;
    }
    let mut read = |path: &Path, limit: u64| -> Option<Table> {
        // A symlinked directory could lead outside the checkout.
        if path.parent()?.canonicalize().ok()? != path.parent()? {
            return None;
        }
        let limit = limit.min(*remaining);
        let bytes = evidence(path, limit).ok();
        *remaining -= bytes.as_ref().map_or(limit, |b| b.len() as u64);
        toml::from_str(std::str::from_utf8(&bytes?).ok()?).ok()
    };
    let lock = read(&dir.join("Cargo.lock"), 16 * 1024 * 1024)?;
    let mut versions = BTreeMap::<&str, Vec<&str>>::new();
    for package in lock.get("package")?.as_array()? {
        versions
            .entry(package.get("name")?.as_str()?)
            .or_default()
            .push(package.get("version")?.as_str()?);
    }
    let root = read(&dir.join("Cargo.toml"), 1024 * 1024)?;
    let inherited = root
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
        .and_then(Value::as_table)
        .cloned()
        .unwrap_or_default();
    // Patches and replacements can swap in a different source for the locked version.
    let mut unsafe_names = BTreeSet::new();
    for source in root
        .get("patch")
        .and_then(Value::as_table)
        .into_iter()
        .flat_map(Table::values)
    {
        for (key, entry) in source.as_table()? {
            unsafe_names.insert(
                entry
                    .get("package")
                    .and_then(Value::as_str)
                    .unwrap_or(key)
                    .to_owned(),
            );
        }
    }
    if root.contains_key("replace") {
        return None;
    }
    let mut declared = BTreeMap::new();
    let mut seen = BTreeSet::from([dir.to_path_buf()]);
    let mut queue = vec![(dir.to_path_buf(), root.clone())];
    for member in members(dir, &root)? {
        if seen.insert(member.clone()) {
            queue.push((
                member.clone(),
                read(&member.join("Cargo.toml"), 1024 * 1024)?,
            ));
        }
    }
    while let Some((base, manifest)) = queue.pop() {
        if seen.len() > 1_000 {
            return None;
        }
        let mut paths = Vec::new();
        declarations(&manifest, &inherited, &mut declared, &mut paths);
        for path in paths {
            let target = contained(&base, &path)?;
            if !target.starts_with(dir) {
                return None;
            }
            if seen.insert(target.clone()) {
                queue.push((
                    target.clone(),
                    read(&target.join("Cargo.toml"), 1024 * 1024)?,
                ));
            }
        }
    }
    for (name, installed, upgrade) in rows {
        let (Ok(from), Ok(to)) = (Version::parse(installed), Version::parse(&upgrade.version))
        else {
            continue;
        };
        let Some(reqs) = declared.get(name) else {
            continue;
        };
        if unsafe_names.contains(name)
            || versions.get(name).map(Vec::as_slice) != Some(&[installed][..])
        {
            continue;
        }
        let Some(reqs) = reqs.iter().cloned().collect::<Option<Vec<_>>>() else {
            continue;
        };
        if reqs.iter().all(|r| r.matches(&from)) {
            upgrade.manifest_compatibility = Some(if reqs.iter().all(|r| r.matches(&to)) {
                Compatibility::InRange
            } else {
                Compatibility::ManifestChangeRequired
            });
        }
    }
    Some(())
}

pub fn check_manifests(ctx: &Context, rows: &mut [Finding]) {
    let mut dirs = BTreeMap::<_, Vec<_>>::new();
    for row in rows {
        let (Some("cargo"), Some(upgrade)) = (row.ecosystem, &mut row.upgrade) else {
            continue;
        };
        upgrade.manifest_compatibility = Some(Compatibility::Unknown);
        let (Some(file), Some(name), Some(installed)) =
            (&row.file, &row.package, &row.installed_version)
        else {
            continue;
        };
        let file = Path::new(file);
        if row.dependency.as_ref().map(|d| d.kind) == Some(Kind::Direct)
            && file.ends_with("Cargo.lock")
            && file.components().all(|c| matches!(c, Component::Normal(_)))
        {
            dirs.entry(file.parent().unwrap()).or_default().push((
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
    use std::fs;

    const LOCK: &str = r#"version = 3
[[package]]
name = "app"
version = "0.1.0"
[[package]]
name = "regex"
version = "1.5.4"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "time"
version = "0.2.22"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "time"
version = "0.3.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;

    fn checked(files: &[(&str, &str)], rows: &[(&str, &str, &str)]) -> Vec<Option<Compatibility>> {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path().canonicalize().unwrap();
        for (path, body) in files {
            let path = dir.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, body).unwrap();
        }
        let mut upgrades: Vec<_> = rows
            .iter()
            .map(|(_, _, to)| Upgrade {
                version: (*to).into(),
                advisories: 1,
                manifest_compatibility: None,
                blocking_parents: None,
            })
            .collect();
        let group = rows
            .iter()
            .zip(&mut upgrades)
            .map(|(&(name, from, _), u)| (name, from, u))
            .collect();
        check_directory(&dir, group, &mut (1 << 30));
        upgrades
            .into_iter()
            .map(|u| u.manifest_compatibility)
            .collect()
    }

    #[test]
    fn cargo_requirements_across_workspace_members_decide_compatibility() {
        use Compatibility::*;
        let regex = [("regex", "1.5.4", "1.5.5")];
        let single = |req: &str| {
            checked(
                &[
                    ("Cargo.lock", LOCK),
                    ("Cargo.toml", &format!("[dependencies]\nregex = {req}\n")),
                ],
                &regex,
            )[0]
        };
        assert_eq!(single(r#""1.5""#), Some(InRange));
        assert_eq!(
            single(r#"{ version = "~1.5.4", features = ["std"] }"#),
            Some(InRange)
        );
        assert_eq!(single(r#""=1.5.4""#), Some(ManifestChangeRequired));
        assert_eq!(single(r#""1.6""#), None);
        for unclear in [
            r#"{ git = "https://example.invalid/regex", version = "1.5" }"#,
            r#"{ version = "1.5", registry = "internal" }"#,
            r#"{ path = "vendor/regex", version = "1.5" }"#,
            r#""not a requirement""#,
            "{ workspace = true }",
        ] {
            assert_eq!(single(unclear), None, "{unclear}");
        }
        let workspace = r#"[workspace]
members = ["crates/*", "tools/cli"]
exclude = ["crates/skipped"]
[workspace.dependencies]
re = { package = "regex", version = "1.5" }
"#;
        let member = |req: &str| {
            format!(
                "[package]\nname = \"m\"\n[target.'cfg(unix)'.dev-dependencies]\nregex = {req}\n"
            )
        };
        let files = |req: &str, skipped: &str| {
            [
                ("Cargo.lock", LOCK.to_owned()),
                ("Cargo.toml", workspace.to_owned()),
                (
                    "crates/a/Cargo.toml",
                    "[dependencies]\nre = { workspace = true, features = [\"x\"] }\n".to_owned(),
                ),
                ("crates/skipped/Cargo.toml", member(skipped)),
                ("tools/cli/Cargo.toml", member(req)),
            ]
        };
        let run = |req: &str, skipped: &str, rows: &[(&str, &str, &str)]| {
            let f = files(req, skipped);
            checked(
                &f.iter().map(|(p, b)| (*p, b.as_str())).collect::<Vec<_>>(),
                rows,
            )
        };
        assert_eq!(run(r#""^1.5.2""#, r#""=1.0.0""#, &regex), [Some(InRange)]);
        assert_eq!(
            run(r#""<1.5.5""#, r#""1""#, &regex),
            [Some(ManifestChangeRequired)]
        );
        assert_eq!(run(r#""~1.4""#, r#""1""#, &regex), [None]);
        assert_eq!(
            run(r#""0.2""#, r#""1""#, &[("time", "0.2.22", "0.2.23")]),
            [None]
        );
        let mut patched = files(r#""1""#, r#""1""#);
        patched[1]
            .1
            .push_str("[patch.crates-io]\nregex = { git = \"https://example.invalid/regex\" }\n");
        assert_eq!(
            checked(
                &patched
                    .iter()
                    .map(|(p, b)| (*p, b.as_str()))
                    .collect::<Vec<_>>(),
                &regex
            ),
            [None]
        );
        let outside = [
            ("Cargo.lock", LOCK),
            (
                "Cargo.toml",
                "[dependencies]\nregex = \"1\"\nlocal = { path = \"../elsewhere\" }\n",
            ),
        ];
        assert_eq!(checked(&outside, &regex), [None]);
        let nested = [
            ("Cargo.lock", LOCK),
            (
                "Cargo.toml",
                "[dependencies]\nregex = \"1\"\nlocal = { path = \"libs/local\" }\n",
            ),
            (
                "libs/local/Cargo.toml",
                "[dependencies]\nregex = \"=1.5.4\"\n",
            ),
        ];
        assert_eq!(checked(&nested, &regex), [Some(ManifestChangeRequired)]);
        let glob = [
            ("Cargo.lock", LOCK),
            ("Cargo.toml", "[workspace]\nmembers = [\"crates/a*\"]\n"),
        ];
        assert_eq!(checked(&glob, &regex), [None]);
        let broken = [
            ("Cargo.lock", LOCK),
            ("Cargo.toml", "[dependencies\nregex = \"1\"\n"),
        ];
        assert_eq!(checked(&broken, &regex), [None]);
    }
}
