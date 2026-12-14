use super::{Release, Upgrade};
use crate::{Context, Finding, Reason, dependency::Kind, evidence};
use serde::{Deserialize, Deserializer, Serialize, de};
use std::{
    collections::{BTreeMap, BTreeSet},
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

fn accepts(range: &str, candidate: [u64; 3]) -> Option<bool> {
    let mut matched = false;
    for branch in range.split("||") {
        if branch.trim().is_empty() {
            return None;
        }
        let mut allowed = true;
        for term in branch.split_ascii_whitespace() {
            if term == "*" {
                continue;
            }
            let raw = term.trim_start_matches(['^', '~', '=', '>', '<']);
            let lower = version(raw)?;
            allowed &= match &term[..term.len() - raw.len()] {
                "" | "=" => candidate == lower,
                "<" => candidate < lower,
                "<=" => candidate <= lower,
                ">" => candidate > lower,
                ">=" => candidate >= lower,
                "~" => candidate >= lower && candidate[..2] == lower[..2],
                "^" => {
                    let boundary = lower.iter().position(|&n| n != 0).unwrap_or(2);
                    candidate >= lower && candidate[..=boundary] == lower[..=boundary]
                }
                _ => return None,
            };
        }
        matched |= allowed;
    }
    Some(matched)
}

fn unique<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, T>, D::Error> {
    struct Map<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> de::Visitor<'de> for Map<T> {
        type Value = BTreeMap<String, T>;

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("unique package entries")
        }

        fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut entries = BTreeMap::new();
            while let Some((key, value)) = map.next_entry()? {
                if entries.len() >= 100_000 || entries.insert(key, value).is_some() {
                    return Err(de::Error::custom("too many or duplicate package entries"));
                }
            }
            Ok(entries)
        }
    }
    deserializer.deserialize_map(Map(std::marker::PhantomData))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Lock {
    lockfile_version: u8,
    #[serde(deserialize_with = "unique")]
    packages: BTreeMap<String, Package>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Package {
    name: Option<String>,
    version: Option<String>,
    link: Option<bool>,
    workspaces: Option<de::IgnoredAny>,
    overrides: Option<de::IgnoredAny>,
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
    fn declaration(&self, name: &str) -> Option<&str> {
        if self.workspaces.is_some()
            || self.overrides.is_some()
            || self.peer_dependencies.contains_key(name)
        {
            return None;
        }
        let mut declarations = [
            &self.dependencies,
            &self.dev_dependencies,
            &self.optional_dependencies,
        ]
        .into_iter()
        .filter_map(|section| section.get(name));
        let range = declarations.next()?;
        (range.len() <= 256 && declarations.next().is_none()).then_some(range)
    }
}

fn check_directory(
    dir: &Path,
    rows: Vec<(&str, &str, &mut Upgrade)>,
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
        let relative = path.strip_prefix("node_modules/")?;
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
    for (name, installed, upgrade) in rows {
        let Some(range) = manifest.declaration(name) else {
            continue;
        };
        let Some(entry) = lock.packages.get(&format!("node_modules/{name}")) else {
            continue;
        };
        if root.declaration(name) != Some(range)
            || entry.link == Some(true)
            || entry.name.as_deref().is_some_and(|n| n != name)
            || entry.version.as_deref() != Some(installed)
            || nested_or_aliased.contains(&(name, installed))
            || version(installed).and_then(|v| accepts(range, v)) != Some(true)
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
        if row
            .dependency
            .as_ref()
            .is_some_and(|d| d.kind == Kind::Direct)
            && file.ends_with("package-lock.json")
            && file
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_)))
            && !name.contains("/node_modules/")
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
            ("1.2.3 || >1.2.5 <=1.3.0", [1, 3, 0], true),
            ("*", [1, 3, 0], true),
        ] {
            assert_eq!(accepts(range, candidate), Some(expected), "{range}");
        }
        for range in [
            "",
            "^1.2.3-beta.1",
            "1.2.3+build",
            "npm:other@^1.0.0",
            "workspace:*",
            "latest",
            "1.02.3",
            "* || invalid",
            "1.2.3 ||",
            "^9007199254740992.0.0",
        ] {
            assert_eq!(accepts(range, [1, 2, 3]), None, "{range}");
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
            ("pinned", ManifestChangeRequired),
            ("workspace", Unknown),
            ("alias", Unknown),
            ("duplicate", Unknown),
            ("nested", Unknown),
            ("stale", Unknown),
            ("wrong-version", Unknown),
            ("missing", Unknown),
            ("transitive", Unknown),
            ("symlink", Unknown),
            ("unsupported", Unknown),
            ("prerelease", Unknown),
            ("link", Unknown),
        ] {
            let dir = tmp.path().join(case);
            fs::create_dir(&dir).unwrap();
            let range = match case {
                "pinned" => "1.2.3",
                "unsupported" => "file:../SENTINEL",
                "prerelease" => "^1.2.3-beta.1",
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
                "alias" => packages[entry]["name"] = json!("other"),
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
                }),
                upgrade: Some(Upgrade {
                    version: "1.3.0".into(),
                    advisories: 1,
                    manifest_compatibility: None,
                }),
                ..Default::default()
            });
            expected.push(status);
        }
        check_manifests(&ctx, &mut rows);
        for (row, status) in rows.iter().zip(expected) {
            assert_eq!(
                row.upgrade.as_ref().unwrap().manifest_compatibility,
                Some(status),
                "{:?}",
                row.file
            );
        }
    }
}
