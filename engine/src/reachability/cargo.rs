use super::{Finding, Packages, Reason, evidence};
use anyhow::{Result, ensure};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
};

pub(super) struct Crate<'a> {
    pub packages: &'a Packages,
    workspace: Option<(PathBuf, Value)>,
    aliases: Option<[BTreeMap<String, String>; 2]>,
}

impl<'a> Crate<'a> {
    pub fn locked(packages: &'a Packages) -> Self {
        Self {
            packages,
            workspace: None,
            aliases: None,
        }
    }

    pub fn module<'s>(&'s self, name: &'s str, build: bool) -> Option<&'s str> {
        match &self.aliases {
            None => Some(name),
            Some(aliases) => aliases[usize::from(build)].get(name).map(String::as_str),
        }
    }

    pub fn mentioned(&self, src: &str, build: bool) -> bool {
        fn any<V>(names: &BTreeMap<String, V>, src: &str) -> bool {
            names.len() > 32 || names.keys().any(|name| src.contains(name))
        }
        match &self.aliases {
            Some(names) => any(&names[usize::from(build)], src),
            None => any(self.packages, src),
        }
    }

    pub fn active(&self) -> bool {
        self.aliases
            .as_ref()
            .is_none_or(|a| a.iter().any(|map| !map.is_empty()))
    }

    pub fn manifest(
        &self,
        dir: &Path,
        root: bool,
        rows: &[Finding],
        remaining: &mut u64,
    ) -> Result<Option<Arc<Self>>> {
        let inherited = if root {
            &Value::Null
        } else {
            let Some((base, workspace)) = &self.workspace else {
                return Ok(None);
            };
            if !member(dir.strip_prefix(base)?, workspace) {
                return Ok(None);
            }
            &workspace["dependencies"]
        };
        let path = dir.join("Cargo.toml");
        ensure!(path.canonicalize()? == path, Reason::ExtractionFailed);
        let bytes = evidence(&path, (*remaining).min(1 << 20))?;
        *remaining -= bytes.len() as u64;
        let mut manifest: Value = toml::from_str(std::str::from_utf8(&bytes)?)?;
        if manifest.get("patch").is_some()
            || manifest.get("replace").is_some()
            || (!root && manifest.get("workspace").is_some())
        {
            return Ok(None);
        }
        let mut aliases: [BTreeMap<String, String>; 2] = Default::default();
        let targets = manifest["target"]
            .as_object()
            .into_iter()
            .flat_map(|t| t.values());
        for table in std::iter::once(&manifest).chain(targets) {
            for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
                for (key, spec) in table[section].as_object().into_iter().flatten() {
                    let spec = if spec["workspace"] == true {
                        &inherited[key]
                    } else {
                        spec
                    };
                    let name = spec["package"].as_str().unwrap_or(key);
                    let module = name.replace('-', "_");
                    let registry = ["git", "path", "registry", "registry-index"]
                        .iter()
                        .all(|k| spec.get(k).is_none());
                    let req = spec
                        .as_str()
                        .or_else(|| spec["version"].as_str())
                        .and_then(|v| semver::VersionReq::parse(v).ok());
                    let matches = self.packages.get(&module).is_some_and(|indices| {
                        let row = &rows[indices[0]];
                        row.package.as_deref() == Some(name)
                            && row
                                .installed_version
                                .as_deref()
                                .and_then(|v| semver::Version::parse(v).ok())
                                .is_some_and(|v| req.is_some_and(|r| r.matches(&v)))
                    });
                    let module = if registry && matches {
                        module
                    } else {
                        String::new()
                    };
                    aliases[usize::from(section == "build-dependencies")]
                        .entry(key.replace('-', "_"))
                        .and_modify(|previous| {
                            if previous != &module {
                                previous.clear();
                            }
                        })
                        .or_insert(module);
                }
            }
        }
        for map in &mut aliases {
            map.retain(|_, name| !name.is_empty());
        }
        let workspace = manifest
            .get_mut("workspace")
            .map(|w| (dir.to_path_buf(), w.take()));
        Ok(Some(Arc::new(Self {
            packages: self.packages,
            aliases: Some(aliases),
            workspace,
        })))
    }
}

#[test]
fn build_scripts_conflicts_and_non_registry_sources_do_not_leak_aliases() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    std::fs::write(
        root.join("Cargo.toml"),
        r#"
[dependencies]
ok = { package="sample-lib", version="1", features=["test"] }
old = { package="sample-lib", version="0.9" }
local = { package="sample-lib", path="./local", version="1" }
ambiguous = { package="sample-lib", version="1" }
[target.'cfg(unix)'.dependencies]
ambiguous = { package="other", version="1" }
[build-dependencies]
builder = { package="sample-lib", version="1" }
"#,
    )
    .unwrap();
    let rows = [Finding {
        package: Some("sample-lib".into()),
        installed_version: Some("1.2.3".into()),
        ..Default::default()
    }];
    let packages = Packages::from([("sample_lib".into(), vec![0])]);
    let scope = Crate::locked(&packages)
        .manifest(&root, true, &rows, &mut (1 << 20))
        .unwrap()
        .unwrap();
    assert!(scope.mentioned("ok::f()", false));
    assert!(!scope.mentioned("ok::f()", true));
    assert!(scope.mentioned("builder::f()", true));
    assert_eq!(scope.module("ok", false), Some("sample_lib"));
    assert_eq!(scope.module("builder", true), Some("sample_lib"));
    assert_eq!(scope.module("ok", true), None);
    for name in ["sample_lib", "builder", "ambiguous", "local", "old"] {
        assert_eq!(scope.module(name, false), None);
    }
}

fn member(relative: &Path, workspace: &Value) -> bool {
    let matches = |key: &str| {
        workspace[key]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .any(|p| {
                let pattern = Path::new(p);
                pattern == relative
                    || (pattern.ends_with("*") && pattern.parent() == relative.parent())
            })
    };
    matches("members") && !matches("exclude")
}
