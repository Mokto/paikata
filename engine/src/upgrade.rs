use crate::{Context, Finding, deps, report::required, tool};
use anyhow::{Context as _, Result, ensure};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) mod advisories;
mod cargo;
mod composer;
mod gem;
mod npm;
pub(crate) mod pypi;
pub use npm::Compatibility;

pub fn check_manifests(ctx: &Context, rows: &mut [Finding]) {
    npm::check_manifests(ctx, rows);
    composer::check_manifests(ctx, rows);
    cargo::check_manifests(ctx, rows);
    gem::check_manifests(ctx, rows);
    pypi::check_manifests(ctx, rows);
}

type LockRows<'a> = Vec<(crate::dependency::Kind, &'a str, &'a str, &'a mut Upgrade)>;

/// Calls `check` for each lockfile named in `names` with its direct and transitive upgrade rows.
fn lockfiles<'a>(
    ctx: &Context,
    rows: &'a mut [Finding],
    ecosystem: &str,
    names: &[&str],
    mut check: impl FnMut(&std::path::Path, LockRows<'a>, &mut u64),
) {
    use crate::dependency::Kind;
    use std::path::{Component, Path};
    let mut locks = BTreeMap::<_, LockRows>::new();
    for row in rows {
        let (Some(eco), Some(upgrade)) = (row.ecosystem, &mut row.upgrade) else {
            continue;
        };
        if eco != ecosystem {
            continue;
        }
        upgrade.manifest_compatibility = Some(Compatibility::Unknown);
        let (Some(file), Some(name), Some(installed)) =
            (&row.file, &row.package, &row.installed_version)
        else {
            continue;
        };
        let file = Path::new(file);
        if let Some(kind @ (Kind::Direct | Kind::Transitive)) =
            row.dependency.as_ref().map(|d| d.kind)
            && file
                .file_name()
                .is_some_and(|n| names.iter().any(|&m| n == m))
            && file.components().all(|c| matches!(c, Component::Normal(_)))
        {
            locks
                .entry(file)
                .or_default()
                .push((kind, name.as_str(), installed.as_str(), upgrade));
        }
    }
    if locks.is_empty() {
        return;
    }
    let Ok(root) = Path::new(&ctx.input).canonicalize() else {
        return;
    };
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(ctx.cli.timeout.min(600));
    let mut remaining = 128 * 1024 * 1024;
    for (file, group) in locks.into_iter().take(10_000) {
        if remaining == 0 || std::time::Instant::now() >= deadline {
            break;
        }
        let path = root.join(file);
        if path.parent().and_then(|p| p.canonicalize().ok()).as_deref() == path.parent() {
            check(&path, group, &mut remaining);
        }
    }
}

/// Reads a UTF-8 file of at most `cap` bytes, charging the shared read budget.
fn text(path: &std::path::Path, cap: u64, remaining: &mut u64) -> Option<String> {
    let limit = (*remaining).min(cap);
    let bytes = crate::evidence(path, limit).ok();
    *remaining -= bytes.as_ref().map_or(limit, |b| b.len() as u64);
    String::from_utf8(bytes?).ok()
}

#[derive(Clone, Serialize)]
pub struct Upgrade {
    pub version: String,
    pub advisories: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_compatibility: Option<Compatibility>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocking_parents: Option<Vec<String>>,
}

pub fn ecosystem(kind: &str) -> Option<&'static str> {
    match kind {
        "npm" | "yarn" | "pnpm" | "bun" | "node-pkg" => Some("npm"),
        "cargo" => Some("cargo"),
        "gomod" | "gobinary" => Some("golang"),
        "pip" | "pipenv" | "poetry" | "uv" | "pdm" | "pylock" | "python-pkg" => Some("pypi"),
        "jar" | "pom" | "gradle" | "sbt" => Some("maven"),
        "bundler" | "gemspec" => Some("gem"),
        "nuget" | "dotnet-core" | "packages-props" => Some("nuget"),
        "composer" | "composer-vendor" => Some("composer"),
        "hex" | "mix" => Some("hex"),
        "pub" => Some("pub"),
        "swift" => Some("swift"),
        "conan" => Some("conan"),
        _ => None,
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct Release {
    pub(crate) eco: &'static str,
    pub(crate) name: String,
    version: [u64; 4],
    suffix: &'static str,
    text: String,
}

impl Release {
    pub(crate) fn installed(eco: &'static str, name: &str, version: &str) -> Option<Self> {
        Self::parse(eco, name, version, true)
    }

    fn new(eco: &'static str, name: &str, version: &str) -> Option<Self> {
        Self::parse(eco, name, version, false)
    }

    fn parse(eco: &'static str, name: &str, version: &str, installed: bool) -> Option<Self> {
        if eco == "cpan"
            || name.is_empty()
            || name.len() > 512
            || name.starts_with('/')
            || name.contains("//")
            || name.trim_start_matches('@').contains('@')
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"@./_:-".contains(&b))
        {
            return None;
        }
        let raw = if matches!(eco, "golang" | "composer") {
            version.strip_prefix('v').unwrap_or(version)
        } else {
            version
        };
        // Maven treats these qualifiers as the release itself; the artifact name keeps them.
        let suffix = match eco {
            "maven" if installed && raw.ends_with("-SNAPSHOT") => "-SNAPSHOT",
            "maven" => [".Final", ".RELEASE"]
                .into_iter()
                .find(|s| raw.ends_with(s))
                .unwrap_or(""),
            _ => "",
        };
        // PEP 440, RubyGems and Maven pad missing release parts with zeros.
        let parts = match eco {
            "pypi" | "gem" | "maven" => 1..=4,
            "nuget" | "hex" | "swift" if installed => 1..=4,
            _ => 3..=3,
        };
        let mut number = &raw[..raw.len() - suffix.len()];
        if installed
            && eco == "pub"
            && let Some((base, build)) = raw.split_once('+')
        {
            if raw.len() > 64 || build.is_empty() || semver::BuildMetadata::new(build).is_err() {
                return None;
            }
            number = base;
        }
        if installed
            && matches!(eco, "golang" | "npm")
            && let Some((base, pre)) = raw.split_once('-')
        {
            if raw.len() > 64 || pre.is_empty() || semver::Prerelease::new(pre).is_err() {
                return None;
            }
            number = base;
        }
        // An installed RubyGems prerelease keeps its release for the package key; Trivy's
        // comparison of the full version is ported in `advisories::exact`.
        if installed && eco == "gem" && raw.bytes().any(|b| b.is_ascii_alphabetic()) {
            if raw.len() > 64 || !advisories::exact::handled(eco, raw) {
                return None;
            }
            number = raw
                .split(|c: char| c.is_ascii_alphabetic())
                .next()?
                .trim_end_matches('.');
        }
        // The same applies to Cargo, Pub, Hex and Swift prereleases and builds.
        if installed
            && matches!(eco, "cargo" | "pub" | "hex" | "swift")
            && advisories::exact::handled(eco, raw)
        {
            if raw.len() > 64 {
                return None;
            }
            number = raw
                .split(|c: char| !c.is_ascii_digit() && c != '.')
                .next()?;
        }
        // Preserve padded versions in inventories, never synthesize them for upgrades.
        let version = if installed && matches!(eco, "maven" | "hex" | "swift") && number.len() <= 40
        {
            Self::numeric_parts(number, parts)?
        } else {
            Self::parts(number, parts)?
        };
        Some(Self {
            eco,
            name: name.into(),
            version,
            suffix,
            text: raw.into(),
        })
    }

    fn parts(raw: &str, count: std::ops::RangeInclusive<usize>) -> Option<[u64; 4]> {
        if raw.split('.').any(|s| s.starts_with('0') && s.len() > 1) {
            return None;
        }
        Self::numeric_parts(raw, count)
    }

    pub(crate) fn numeric_parts(
        raw: &str,
        count: std::ops::RangeInclusive<usize>,
    ) -> Option<[u64; 4]> {
        let mut version = [0; 4];
        let mut given = 0;
        for s in raw.split('.') {
            if given == *count.end() || s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            version[given] = s.parse().ok()?;
            given += 1;
        }
        count.contains(&given).then_some(version)
    }

    fn parse_version(raw: &str) -> Option<[u64; 3]> {
        let [major, minor, patch, _] = Self::parts(raw, 3..=3)?;
        Some([major, minor, patch])
    }

    fn number(&self) -> String {
        self.text.clone()
    }

    fn candidates(&self, fixes: &str) -> impl Iterator<Item = Self> {
        fixes.split(',').filter_map(|s| {
            let s = s.trim();
            let raw = s
                .strip_prefix(">=")
                .or_else(|| s.strip_prefix("~>").filter(|_| self.eco == "gem"))
                .unwrap_or(s)
                .trim();
            let next = Self::new(self.eco, &self.name, raw)?;
            let [major, minor, ..] = self.version;
            (next.version > self.version
                && next.suffix == self.suffix
                && major == next.version[0]
                && (major != 0 || (minor != 0 && minor == next.version[1])))
                .then_some(next)
        })
    }

    pub(crate) fn affected_fix(&self, range: &Value) -> Option<Self> {
        if range["type"] != "SEMVER" {
            return None;
        }
        let [start, end] = range["events"].as_array()?.as_slice() else {
            return None;
        };
        let lower = start["introduced"].as_str()?;
        if lower != "0" && Self::new(self.eco, &self.name, lower)?.version > self.version {
            return None;
        }
        self.candidates(end["fixed"].as_str()?).next()
    }

    fn component(&self) -> Value {
        let version = self.number();
        let name = if self.eco == "maven" {
            self.name.replace(':', "/")
        } else {
            self.name.replace('@', "%40")
        };
        let purl = format!("pkg:{}/{name}@{}", self.eco, version.replace('+', "%2B"));
        json!({"type":"library","name":self.name,"version":version,"bom-ref":purl,"purl":purl})
    }
}

#[derive(Debug, Default, PartialEq)]
struct Checked {
    ids: BTreeSet<String>,
    fixes: BTreeSet<Release>,
}

fn inventory(requested: &BTreeSet<Release>) -> Result<tempfile::NamedTempFile> {
    let components: Vec<_> = requested.iter().map(Release::component).collect();
    let inventory = tempfile::Builder::new().suffix(".cdx.json").tempfile()?;
    tool::write_input(
        &inventory,
        &json!({
            "bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":components
        }),
    )?;
    Ok(inventory)
}

fn verify(
    ctx: &Context,
    snapshot: &advisories::Snapshot,
    requested: &BTreeSet<Release>,
) -> Result<BTreeMap<Release, Checked>> {
    let mut verified = advisories::verify(snapshot, requested);
    if verified.len() < requested.len() {
        let pending = requested
            .iter()
            .filter(|k| !verified.contains_key(*k))
            .cloned()
            .collect();
        verified.extend(trivy_verify(ctx, &pending)?);
    }
    Ok(verified)
}

fn trivy_verify(
    ctx: &Context,
    requested: &BTreeSet<Release>,
) -> Result<BTreeMap<Release, Checked>> {
    checked(&trivy_packages(ctx, requested)?, requested)
}

pub(crate) fn trivy_packages(ctx: &Context, requested: &BTreeSet<Release>) -> Result<Value> {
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
    tool::advisory_json(cmd.arg(inventory.path()), ctx.cli.timeout)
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

fn fill<K: Ord + Clone, V>(
    known: &mut BTreeMap<K, V>,
    required: &BTreeSet<K>,
    predicted: impl Iterator<Item = K>,
    verify: impl Fn(&BTreeSet<K>) -> Result<BTreeMap<K, V>>,
) -> Result<()> {
    let pending: BTreeSet<_> = required
        .iter()
        .filter(|k| !known.contains_key(*k))
        .cloned()
        .collect();
    let mut expanded = pending.clone();
    expanded.extend(predicted.filter(|k| !known.contains_key(k)));
    if expanded.len() > pending.len()
        && let Ok(results) = verify(&expanded)
    {
        known.extend(results);
    } else if !pending.is_empty() {
        known.extend(verify(&pending)?);
    }
    Ok(())
}

pub fn apply(
    ctx: &Context,
    rows: &mut [Finding],
    mut confirmed: crate::scanners::osv::Matches,
    snapshot: Option<advisories::Snapshot>,
) -> Result<()> {
    let mut snapshot = snapshot.unwrap_or_default();
    let mut first_trivy = true;
    let mut ahead = BTreeMap::<Release, Checked>::new();
    let mut first = ctx.cli.cached_databases();
    let osv_findings = rows
        .iter()
        .any(|f| f.tool == "osv-scanner" && f.ecosystem.is_some());
    plan(rows, |batch| {
        let trivy: BTreeSet<_> = batch
            .iter()
            .filter(|k| {
                matches!(
                    k.eco,
                    "npm"
                        | "cargo"
                        | "golang"
                        | "maven"
                        | "pypi"
                        | "gem"
                        | "composer"
                        | "nuget"
                        | "hex"
                        | "swift"
                        | "pub"
                )
            })
            .cloned()
            .collect();
        let keys: BTreeMap<_, _> = batch
            .iter()
            .map(|k| {
                let pkg = crate::scanners::osv::Package::new(k.eco, &k.name, &k.number())
                    .ok_or_else(|| anyhow::anyhow!("unknown ecosystem"))?;
                Ok((k, pkg))
            })
            .collect::<Result<_>>()?;
        let hints = if std::mem::take(&mut first) {
            crate::scanners::osv::forecast(batch)
        } else {
            BTreeSet::new()
        };
        let mut check_trivy = || {
            if std::mem::take(&mut first_trivy) {
                // OSV can propose upgrades for development crates absent from the production graph.
                let missing = trivy
                    .iter()
                    .filter(|r| advisories::key(r).is_some_and(|k| !snapshot.contains_key(&k)));
                let deadline = std::time::Instant::now()
                    + std::time::Duration::from_secs(ctx.cli.timeout.min(600));
                if let Some(extra) = advisories::load(missing, deadline, false)
                    && snapshot.len() + extra.rows.len() <= 10_000
                    && snapshot
                        .values()
                        .chain(extra.rows.values())
                        .map(advisories::size)
                        .sum::<usize>()
                        <= 16 << 20
                {
                    snapshot.extend(extra.rows);
                }
            }
            fill(&mut ahead, &trivy, hints.iter().cloned(), |batch| {
                verify(ctx, &snapshot, batch)
            })?;
            trivy
                .iter()
                .map(|k| {
                    Ok((
                        k.clone(),
                        ahead.remove(k).context("missing Trivy coordinate")?,
                    ))
                })
                .collect::<Result<BTreeMap<_, _>>>()
        };
        let mut check_osv = || {
            let predicted = hints
                .iter()
                .filter_map(|k| crate::scanners::osv::Package::new(k.eco, &k.name, &k.number()));
            fill(
                &mut confirmed,
                &keys.values().cloned().collect(),
                predicted,
                |batch| crate::scanners::osv::verify(ctx, batch),
            )
        };
        let both = osv_findings || trivy.len() != batch.len();
        let (results, status) = if !trivy.is_empty() && (both || !hints.is_empty()) {
            std::thread::scope(|scope| {
                let queued = scope.spawn(&mut check_osv);
                (check_trivy(), Some(queued.join().unwrap()))
            })
        } else {
            (check_trivy(), None)
        };
        let mut results = results?;
        if !both && results.values().all(|v| !v.ids.is_empty()) {
            return Ok(results);
        }
        status.unwrap_or_else(check_osv)?;
        for (release, pkg) in keys {
            let entry = results.entry(release.clone()).or_default();
            for alert in confirmed.get(&pkg).context("missing OSV coordinate")? {
                entry.ids.extend(alert.ids.iter().cloned());
                for version in &alert.fixes {
                    entry.fixes.extend(release.candidates(version));
                }
            }
        }
        Ok(results)
    })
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
            ensure!(pending.len() <= 10_000, crate::Reason::ResourceLimit);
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
                status.ids.is_empty()
            }) {
                let mut version = next.number();
                if next.eco == "golang" {
                    version.insert(0, 'v');
                }
                let advisories = group
                    .rows
                    .iter()
                    .map(|&i| crate::scanners::osv::advisory(&rows[i].rule_id, &rows[i].ids))
                    .collect::<BTreeSet<_>>()
                    .len();
                for &i in &group.rows {
                    rows[i].upgrade = Some(Upgrade {
                        version: version.clone(),
                        advisories,
                        manifest_compatibility: None,
                        blocking_parents: None,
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
    fn snapshot_checks_installed_versions_and_follows_new_fixes() {
        let db = serde_json::from_str(
            r#"{"npm::@scope/module":{
            "first":{"VulnerableVersions":[">=1.2.0 <1.2.4"],"PatchedVersions":["1.2.4"]},
            "second":{"VulnerableVersions":[">=1.2.4-rc.1, <1.2.5", "=1.2.8"]},
            "unfixed":{"VulnerableVersions":[">=1.2.6"]}
        }}"#,
        )
        .unwrap();
        let mut rows = [finding("first", "1.2.4")];
        plan(&mut rows, |batch| Ok(advisories::verify(&db, batch))).unwrap();
        assert_eq!(rows[0].upgrade.as_ref().unwrap().version, "1.2.5");
        let mut rows = [finding("first", "1.2.6")];
        plan(&mut rows, |batch| Ok(advisories::verify(&db, batch))).unwrap();
        assert!(rows[0].upgrade.is_none());
    }

    #[test]
    fn failed_predictions_retry_only_required_coordinates() {
        let mut known = BTreeMap::from([(1, "installed")]);
        let required = BTreeSet::from([1, 2]);
        fill(&mut known, &required, [3].into_iter(), |batch| {
            assert!(!batch.contains(&1));
            ensure!(!batch.contains(&3), "speculative lookup failed");
            Ok(BTreeMap::from([(2, "checked")]))
        })
        .unwrap();
        assert_eq!(known.len(), 2);
        assert!(
            fill(
                &mut known,
                &BTreeSet::from([3]),
                std::iter::empty(),
                |_| anyhow::bail!("missing")
            )
            .is_err()
        );
    }

    #[test]
    fn stable_interval_prediction_does_not_cross_version_boundaries() {
        let range = json!({"type":"SEMVER","events":[{"introduced":"1.0.2"},{"fixed":"1.0.7"}]});
        for (version, matched) in [
            ("1.0.1", false),
            ("1.0.2", true),
            ("1.0.6", true),
            ("1.0.7", false),
        ] {
            let release = Release::new("cargo", "test", version).unwrap();
            assert_eq!(release.affected_fix(&range).is_some(), matched);
            assert!(
                release
                    .affected_fix(&json!({"type":"GIT","events":range["events"]}))
                    .is_none()
            );
        }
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
            (
                "composer",
                "v5.4.45",
                "5.4.46, v5.4.50, 6.4.0",
                vec!["5.4.46", "5.4.50"],
            ),
            ("npm", "0.0.1", "0.0.2", vec![]),
            ("npm", "1.2.3", "1.2.3.1, 1.2.4.Final", vec![]),
            ("pypi", "4.2", "4.2.1, 4.2.01, 4.2.1rc1, 5.0", vec!["4.2.1"]),
            ("pypi", "5.3", "5.3.1, 5.4", vec!["5.3.1", "5.4"]),
            (
                "gem",
                "7.0.4",
                ">= 7.0.4.1, ~> 7.0.8, >= 7.0.4.2.1, 7.0.5.beta1, ~> 8.0.1",
                vec!["7.0.4.1", "7.0.8"],
            ),
            (
                "maven",
                "4.1.86.Final",
                "4.1.108.Final, 4.1.90, 4.1.91.RELEASE, 4.2.0.Final, 4.1.92.Final.1",
                vec!["4.1.108.Final", "4.2.0.Final"],
            ),
            ("maven", "1.70", "1.74, 2.0", vec!["1.74"]),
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
        assert!(Release::new("maven", "example", "30.1-jre").is_none());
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
                        "1.2.9" => {
                            status.ids.insert("unfixed".into());
                        }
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
