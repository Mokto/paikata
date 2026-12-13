use crate::{Context, Finding, deps, report::required, tool};
use anyhow::{Result, ensure};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Serialize)]
pub struct Upgrade {
    pub version: String,
    pub advisories: usize,
}

pub fn ecosystem(kind: &str) -> Option<&'static str> {
    match kind {
        "npm" | "yarn" | "pnpm" | "node-pkg" => Some("npm"),
        "cargo" => Some("cargo"),
        "gomod" | "gobinary" => Some("golang"),
        _ => None,
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct Release {
    eco: &'static str,
    name: String,
    version: [u64; 3],
}

impl Release {
    fn new(eco: &'static str, name: &str, version: &str) -> Option<Self> {
        if name.is_empty()
            || name.len() > 512
            || name.starts_with('/')
            || name.contains("//")
            || name.trim_start_matches('@').contains('@')
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"@./_-".contains(&b))
        {
            return None;
        }
        let raw = if eco == "golang" {
            version.strip_prefix('v').unwrap_or(version)
        } else {
            version
        };
        let mut parts = raw.split('.');
        let mut version = [0; 3];
        for part in &mut version {
            let s = parts.next()?;
            if !s.bytes().all(|b| b.is_ascii_digit()) || (s.starts_with('0') && s.len() > 1) {
                return None;
            }
            *part = s.parse().ok()?;
        }
        parts.next().is_none().then(|| Self {
            eco,
            name: name.into(),
            version,
        })
    }

    fn number(&self) -> String {
        let [major, minor, patch] = self.version;
        format!("{major}.{minor}.{patch}")
    }

    fn candidates(&self, fixes: &str) -> impl Iterator<Item = Self> {
        fixes.split(',').filter_map(|s| {
            let raw = s.trim().strip_prefix(">=").unwrap_or(s).trim();
            let next = Self::new(self.eco, &self.name, raw)?;
            let [major, minor, _] = self.version;
            (next.version > self.version
                && major == next.version[0]
                && (major != 0 || (minor != 0 && minor == next.version[1])))
                .then_some(next)
        })
    }

    fn component(&self) -> Value {
        let version = self.number();
        let name = self.name.replace('@', "%40");
        let purl = format!("pkg:{}/{name}@{version}", self.eco);
        json!({"type":"library","name":self.name,"version":version,"bom-ref":purl,"purl":purl})
    }
}

#[derive(Default)]
struct Checked {
    ids: BTreeSet<String>,
    blocked: bool,
    fixes: BTreeSet<Release>,
}

fn inventory(requested: &BTreeSet<Release>) -> Result<tempfile::NamedTempFile> {
    let components: Vec<_> = requested.iter().map(Release::component).collect();
    let inventory = tempfile::Builder::new().suffix(".cdx.json").tempfile()?;
    serde_json::to_writer(
        &inventory,
        &json!({
            "bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":components
        }),
    )?;
    Ok(inventory)
}

fn verify(ctx: &Context, requested: &BTreeSet<Release>) -> Result<BTreeMap<Release, Checked>> {
    let inventory = inventory(requested)?;
    let mut cmd = deps::trivy(ctx, "sbom");
    cmd.args([
        "--skip-db-update",
        "--skip-java-db-update",
        "--scanners",
        "vuln",
        "--format",
        "json",
        "--list-all-pkgs=true",
    ]);
    let result: Value = tool::json(cmd.arg(inventory.path()), ctx.cli.timeout, &[0])?;
    checked(&result, requested)
}

fn checked(result: &Value, requested: &BTreeSet<Release>) -> Result<BTreeMap<Release, Checked>> {
    let mut seen = BTreeMap::new();
    for row in deps::results(result)? {
        let eco = ecosystem(required(row, "Type")?)
            .ok_or_else(|| anyhow::anyhow!("unknown ecosystem"))?;
        let release = |v: &Value, name, version| {
            Release::new(eco, required(v, name)?, required(v, version)?)
                .ok_or_else(|| anyhow::anyhow!("invalid release"))
        };
        for package in deps::list(row, "Packages")? {
            seen.entry(release(package, "Name", "Version")?)
                .or_insert_with(Checked::default);
        }
        for vuln in deps::list(row, "Vulnerabilities")? {
            let key = release(vuln, "PkgName", "InstalledVersion")?;
            let entry = seen
                .get_mut(&key)
                .ok_or_else(|| anyhow::anyhow!("unmatched advisory"))?;
            entry
                .ids
                .insert(required(vuln, "VulnerabilityID")?.to_owned());
            if let Some(fixes) = vuln["FixedVersion"].as_str() {
                entry.fixes.extend(key.candidates(fixes));
            }
        }
    }
    ensure!(
        requested.iter().all(|k| seen.contains_key(k)),
        "incomplete package recheck"
    );
    Ok(seen)
}

#[derive(Default)]
struct Plan {
    rows: Vec<usize>,
    candidates: BTreeSet<Release>,
}

fn cargo_check(ctx: &Context, requested: &BTreeSet<Release>) -> Result<BTreeSet<Release>> {
    let inventory = inventory(requested)?;
    let mut cmd = tool::binary("osv-scanner");
    cmd.args([
        "scan",
        "source",
        "--offline",
        "--no-resolve",
        "--config",
        "/dev/null",
        "--all-packages",
        "--format",
        "json",
    ]);
    if !ctx.cli.offline {
        cmd.arg("--download-offline-databases");
    }
    let report: Value = tool::json(
        cmd.arg("-L").arg(inventory.path()),
        ctx.cli.timeout,
        &[0, 1],
    )?;
    let mut seen = BTreeSet::new();
    let mut blocked = BTreeSet::new();
    for row in deps::list(&report, "results")? {
        for entry in deps::list(row, "packages")? {
            let p = &entry["package"];
            ensure!(p["ecosystem"] == "crates.io", "unexpected OSV ecosystem");
            let key = Release::new("cargo", required(p, "name")?, required(p, "version")?)
                .ok_or_else(|| anyhow::anyhow!("invalid OSV release"))?;
            seen.insert(key.clone());
            if !deps::list(entry, "vulnerabilities")?.is_empty() {
                blocked.insert(key);
            }
        }
    }
    ensure!(&seen == requested, "incomplete OSV recheck");
    Ok(blocked)
}

pub fn apply(ctx: &Context, rows: &mut [Finding]) -> Result<()> {
    let mut complete = true;
    plan(rows, |batch| {
        let mut results = verify(ctx, batch)?;
        // Trivy and the OSV crates.io snapshot can cover different RustSec advisories.
        let cargo: BTreeSet<_> = results
            .iter()
            .filter(|(k, status)| k.eco == "cargo" && status.ids.is_empty())
            .map(|(k, _)| k.clone())
            .collect();
        if !cargo.is_empty() {
            let blocked = cargo_check(ctx, &cargo).unwrap_or_else(|_| {
                complete = false;
                cargo
            });
            for key in blocked {
                results.get_mut(&key).unwrap().blocked = true;
            }
        }
        Ok(results)
    })?;
    ensure!(complete, "incomplete OSV recheck");
    Ok(())
}

fn plan(
    rows: &mut [Finding],
    mut verify: impl FnMut(&BTreeSet<Release>) -> Result<BTreeMap<Release, Checked>>,
) -> Result<()> {
    let mut plans = BTreeMap::<Release, Plan>::new();
    for (i, f) in rows.iter().enumerate() {
        let (Some(eco), Some(name), Some(version)) =
            (f.ecosystem, &f.package, &f.installed_version)
        else {
            continue;
        };
        let Some(key) = Release::new(eco, name, version) else {
            continue;
        };
        let group = plans.entry(key.clone()).or_default();
        group.rows.push(i);
        if let Some(fixes) = &f.fixed_version {
            group.candidates.extend(key.candidates(fixes));
        }
    }
    plans.retain(|_, p| !p.candidates.is_empty());
    let mut known = BTreeMap::new();
    // A proposed fix can introduce a different advisory with its own later fix.
    let mut complete = true;
    for _ in 0..3 {
        if plans.is_empty() {
            break;
        }
        let pending: BTreeSet<_> = plans
            .iter()
            .flat_map(|(k, p)| std::iter::once(k).chain(&p.candidates))
            .filter(|k| !known.contains_key(*k))
            .cloned()
            .collect();
        if !pending.is_empty() {
            ensure!(pending.len() <= 10_000, "too many upgrade candidates");
            known.extend(verify(&pending)?);
        }
        for (current, group) in &mut plans {
            let original = &known[current];
            if group
                .rows
                .iter()
                .any(|&i| !original.ids.contains(&rows[i].rule_id))
            {
                complete = false;
                group.candidates.clear();
                continue;
            }
            if let Some(next) = group.candidates.iter().find(|k| {
                let status = &known[*k];
                status.ids.is_empty() && !status.blocked
            }) {
                let mut version = next.number();
                if next.eco == "golang" {
                    version.insert(0, 'v');
                }
                for &i in &group.rows {
                    rows[i].upgrade = Some(Upgrade {
                        version: version.clone(),
                        advisories: original.ids.len(),
                    });
                }
                group.candidates.clear();
            } else {
                group.candidates = group
                    .candidates
                    .iter()
                    .flat_map(|k| known[k].fixes.iter().cloned())
                    .collect();
            }
        }
        plans.retain(|_, p| !p.candidates.is_empty());
    }
    ensure!(complete, "advisory not reproduced");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(id: &str, fixes: &str) -> Finding {
        Finding {
            ecosystem: Some("npm"),
            package: Some("@scope/module".into()),
            installed_version: Some("1.2.3".into()),
            fixed_version: Some(fixes.into()),
            rule_id: id.into(),
            ..Default::default()
        }
        .identify("1.2.3")
    }

    #[test]
    fn only_stable_forward_compatible_boundaries_are_considered() {
        for (eco, current, fixes, expected) in [
            (
                "npm",
                "1.2.3",
                ">= 1.2.4, 1.0.0, 2.0.0, 1.3.0-beta.1",
                vec!["1.2.4"],
            ),
            ("cargo", "0.2.9", "0.2.10, 0.3.0", vec!["0.2.10"]),
            ("golang", "v1.2.3", "v1.2.4, 1.2.5", vec!["1.2.4", "1.2.5"]),
            ("npm", "0.0.1", "0.0.2", vec![]),
            (
                "npm",
                "1.2.3",
                "1.2, 1.2.3, >1.2.3, 1.02.4, 1.3.0+build",
                vec![],
            ),
        ] {
            let from = Release::new(eco, "example", current).unwrap();
            assert_eq!(
                from.candidates(fixes)
                    .map(|k| k.number())
                    .collect::<Vec<_>>(),
                expected
            );
        }
        assert!(Release::new("npm", "https://invalid", "1.2.3").is_none());
        assert_eq!(ecosystem("debian"), None);
    }

    #[test]
    fn shared_plan_follows_new_advisories_without_recommending_a_blocked_release() {
        let mut rows = [
            finding("A", "1.2.4, 2.0.0"),
            finding("B", "1.2.5"),
            finding("A", "1.2.4"),
        ];
        let mut batches = Vec::new();
        plan(&mut rows, |requested| {
            batches.push(requested.iter().map(Release::number).collect::<Vec<_>>());
            Ok(requested
                .iter()
                .map(|k| {
                    let mut status = Checked::default();
                    match k.number().as_str() {
                        "1.2.3" => status.ids.extend(["A".into(), "B".into()]),
                        "1.2.4" => {
                            status.ids.insert("B".into());
                        }
                        "1.2.5" => {
                            status.ids.insert("C".into());
                            status.fixes.extend(k.candidates("1.2.11, 1.2.9, 1.2.10"));
                        }
                        "1.2.9" => status.blocked = true,
                        _ => {}
                    }
                    (k.clone(), status)
                })
                .collect())
        })
        .unwrap();
        assert_eq!(
            batches,
            [
                vec!["1.2.3", "1.2.4", "1.2.5"],
                vec!["1.2.9", "1.2.10", "1.2.11"]
            ]
        );
        for row in rows {
            let upgrade = row.upgrade.unwrap();
            assert_eq!(upgrade.version, "1.2.10");
            assert_eq!(upgrade.advisories, 2);
        }
    }

    #[test]
    fn incomplete_or_unreproduced_results_never_justify_an_upgrade() {
        let mut rows = [finding("A", "1.2.4")];
        let mut report = json!({"SchemaVersion":2,"Results":[{"Type":"node-pkg","Packages":[
            {"Name":"@scope/module","Version":"1.2.3"}]}]});
        assert!(plan(&mut rows, |keys| checked(&report, keys)).is_err());
        report["Results"][0]["Packages"]
            .as_array_mut()
            .unwrap()
            .push(json!({"Name":"@scope/module","Version":"1.2.4"}));
        assert!(plan(&mut rows, |keys| checked(&report, keys)).is_err());
        assert!(rows[0].upgrade.is_none());
        report["Results"][0]["Vulnerabilities"] = json!([
            {"VulnerabilityID":"A","PkgName":"@scope/module","InstalledVersion":"1.2.3"},
            {"VulnerabilityID":"unfixed","PkgName":"@scope/module","InstalledVersion":"1.2.4"}]);
        plan(&mut rows, |keys| checked(&report, keys)).unwrap();
        assert!(rows[0].upgrade.is_none());
    }
}
