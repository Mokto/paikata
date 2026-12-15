use super::{Context, Finding, Reason, Severity, list, manifests::identifier, required};
use anyhow::{Context as _, Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub(super) type Packages = BTreeMap<(String, String), BTreeSet<String>>;
const FILE: &str = "paikata:cpan:manifest";
const DB: &str = "/usr/share/cpansa/cpan-security-advisory.json";

pub(super) fn component(name: &str, version: &str, paths: &BTreeSet<String>) -> Value {
    let properties: Vec<_> = paths
        .iter()
        .map(|p| json!({"name":FILE,"value":p}))
        .collect();
    json!({"type":"library","name":name,"version":version,"purl":format!("pkg:cpan/{name}@{version}"),"properties":properties})
}

pub(super) fn read(ctx: &Context, item: &Value, packages: &mut Packages) -> Result<()> {
    let name = required(item, "name")?;
    let version = required(item, "version")?;
    ensure!(
        identifier(name)
            && identifier(version)
            && item["purl"] == format!("pkg:cpan/{name}@{version}"),
        Reason::UnsupportedInput
    );
    ensure!(packages.len() < 16384, Reason::ResourceLimit);
    let paths = packages.entry((name.into(), version.into())).or_default();
    for prop in list(item, "properties")? {
        if prop["name"] == FILE {
            let path = ctx
                .file(required(prop, "value")?)
                .context(Reason::ExtractionFailed)?;
            ensure!(
                path.len() <= 4096 && paths.len() < 8192,
                Reason::ResourceLimit
            );
            paths.insert(path);
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct Database {
    dists: BTreeMap<String, Distribution>,
}
#[derive(Deserialize)]
struct Distribution {
    advisories: Vec<Advisory>,
}
#[derive(Deserialize)]
struct Advisory {
    id: String,
    cves: Vec<String>,
    severity: Option<String>,
    affected_versions: Vec<String>,
    fixed_versions: Vec<String>,
}

// Perl decimals use three-digit fractional groups: 1.2 == v1.200.0, not v1.2.0.
fn version(raw: &str) -> Option<Vec<u32>> {
    let dotted = raw.starts_with('v') || raw.matches('.').count() > 1;
    let raw = raw.strip_prefix('v').unwrap_or(raw);
    let joined;
    let raw = if let Some((base, suffix)) = raw.split_once('_') {
        if !base.contains('.')
            || base.ends_with('.')
            || suffix.is_empty()
            || !suffix.bytes().all(|c| c.is_ascii_digit())
        {
            return None;
        }
        joined = format!("{base}{suffix}");
        &joined
    } else {
        raw
    };
    if raw
        .split('.')
        .any(|p| p.is_empty() || !p.bytes().all(|c| c.is_ascii_digit()))
    {
        return None;
    }
    let mut parts = if dotted {
        raw.split('.')
            .map(str::parse)
            .collect::<Result<Vec<_>, _>>()
            .ok()?
    } else {
        let (major, decimal) = raw.split_once('.').unwrap_or((raw, ""));
        let mut parts = vec![major.parse().ok()?];
        for chunk in decimal.as_bytes().chunks(3) {
            let part: u32 = std::str::from_utf8(chunk).ok()?.parse().ok()?;
            parts.push(part * [0, 100, 10, 1][chunk.len()]);
        }
        parts
    };
    while parts.last() == Some(&0) {
        parts.pop();
    }
    Some(parts)
}

fn affected(installed: &[u32], range: &str) -> Option<bool> {
    if range.contains(",==") {
        return None;
    }
    for bound in range.split(',') {
        let (op, raw) = bound.split_at(bound.find(|c: char| c.is_ascii_digit() || c == 'v')?);
        let limit = version(raw)?;
        let matches = match op {
            "<" => installed < limit.as_slice(),
            "<=" => installed <= limit.as_slice(),
            ">" => installed > limit.as_slice(),
            ">=" => installed >= limit.as_slice(),
            "==" => installed == limit.as_slice(),
            "!=" => installed != limit.as_slice(),
            _ => return None,
        };
        if !matches {
            return Some(false);
        }
    }
    Some(true)
}

pub(super) fn check(
    ctx: &Context,
    kind: &str,
    packages: &Packages,
    rows: &mut Vec<Finding>,
) -> Result<()> {
    let data = crate::evidence(DB.as_ref(), 8 << 20).context(Reason::MissingAdvisoryData)?;
    ensure!(
        format!("{:x}", Sha256::digest(&data))
            == "1f2d066b7e7364eb86d1797062956a188fd9d8caab8b41400fade49505a9fa63",
        Reason::MissingAdvisoryData
    );
    let db: Database = serde_json::from_slice(&data)?;
    let mut complete = true;
    let mut budget = 100_000;
    let start = rows.len();
    for ((name, release), paths) in packages {
        let Some(installed) = version(release) else {
            complete = false;
            continue;
        };
        let Some(dist) = db.dists.get(name) else {
            continue;
        };
        let mut seen = BTreeSet::new();
        for advisory in &dist.advisories {
            ensure!(budget > 0, Reason::ResourceLimit);
            budget -= 1;
            if !advisory.affected_versions.iter().any(|range| {
                affected(&installed, range).unwrap_or_else(|| {
                    complete = false;
                    false
                })
            }) {
                continue;
            }
            let fixed_version = match advisory.fixed_versions.as_slice() {
                [only] => only
                    .strip_prefix(">=")
                    .filter(|v| version(v).is_some_and(|fixed| fixed > installed)),
                _ => None,
            };
            if ctx.cli.ignore_unfixed && fixed_version.is_none() {
                continue;
            }
            if !seen.insert(&advisory.id) {
                continue;
            }
            let mut ids = vec![advisory.id.clone()];
            ids.extend(advisory.cves.iter().cloned());
            let severity = match advisory.severity.as_deref() {
                Some("critical") => Severity::Critical,
                Some("high") => Severity::High,
                Some("medium" | "moderate") => Severity::Medium,
                Some("low" | "minor") => Severity::Low,
                _ => Severity::Unknown,
            };
            for file in paths
                .iter()
                .cloned()
                .map(Some)
                .chain(paths.is_empty().then_some(None))
            {
                ensure!(rows.len() - start < 16384, Reason::ResourceLimit);
                rows.push(
                    Finding {
                        scope: ctx.scope(kind),
                        tool: "cpansa".into(),
                        severity,
                        rule_id: advisory.id.clone(),
                        ids: ids.clone(),
                        package: Some(name.clone()),
                        installed_version: Some(release.clone()),
                        fixed_version: fixed_version.map(str::to_owned),
                        package_type: Some("CPAN".into()),
                        ecosystem: Some("cpan"),
                        dependency: Some(Default::default()),
                        title: format!("{} in {name} {release}", advisory.id),
                        detail: format!("https://metacpan.org/dist/{name}"),
                        file,
                        ..Default::default()
                    }
                    .identify(&format!("CPAN:{release}")),
                );
            }
        }
    }
    ensure!(complete, Reason::UnsupportedInput);
    Ok(())
}

#[test]
fn perl_decimal_and_dotted_versions_have_distinct_bounds() {
    assert_eq!(version("1.2"), version("v1.200.0"));
    assert_eq!(version("1.001002003"), version("v1.1.2.3"));
    let v = version("0.082").unwrap();
    assert_eq!(affected(&v, ">=0.08,<0.083"), Some(true));
    assert_eq!(affected(&v, "<0.082"), Some(false));
    assert_eq!(version("1.023_004"), version("v1.23.4"));
    assert_eq!(affected(&v, "<0.08_03"), Some(false));
    assert_eq!(affected(&v, "<0.08_beta3"), None);
    assert_eq!(affected(&v, "==0.082,==0.083"), None);
    assert_eq!(version("1..2"), None);
}
