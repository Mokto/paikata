//! Trivy's Debian, Ubuntu and Alpine drivers and `vulnerability.FillInfo`, as `trivy sbom`
//! applies them to the inventory this module writes.
use super::{
    os::{Inventory, Package},
    versions,
};
use crate::upgrade::advisories::{self, Detail};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{cmp::Ordering, collections::BTreeSet, time::Instant};

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Advisory {
    #[serde(default)]
    fixed_version: String,
    #[serde(default)]
    affected_version: String,
    #[serde(default)]
    severity: u8,
    #[serde(default)]
    status: u8,
    #[serde(rename = "VendorIDs", default)]
    vendor_ids: Vec<String>,
}

const LABELS: [&str; 5] = ["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"];

fn rank(label: &str) -> usize {
    LABELS.iter().position(|l| *l == label).unwrap_or(0)
}

/// `autoDetectSeverity`, overridden by a package-specific Debian severity.
fn severity(
    id: &str,
    detail: Option<&Detail>,
    source: &str,
    package: Option<u8>,
) -> Option<String> {
    let Some(detail) = detail else {
        return Some(match package {
            Some(n) => LABELS.get(n as usize)?.to_string(),
            None => "UNKNOWN".into(),
        });
    };
    if let Some(n) = package {
        return Some(LABELS.get(n as usize)?.to_string());
    }
    let lookup = |key: &str| detail.vendor_severity.as_ref()?.get(key).copied();
    if let Some(n) = lookup(source) {
        return Some(LABELS.get(n)?.to_string());
    }
    let mut sources = vec![source];
    if id.starts_with("GHSA-") {
        sources.push("ghsa");
    }
    sources.push("nvd");
    if let Some(n) = sources.iter().find_map(|s| lookup(s))
        && n != 0
    {
        return Some(LABELS.get(n)?.to_string());
    }
    Some(if detail.severity.is_empty() {
        "UNKNOWN".into()
    } else {
        detail.severity.clone()
    })
}

struct Found {
    id: String,
    vendor_ids: Option<Vec<String>>,
    pkg_name: String,
    pkg_id: String,
    installed: String,
    fixed: String,
    title: String,
    severity: String,
}

fn bucket(inventory: &Inventory) -> Option<String> {
    let name = &inventory.os.name;
    Some(match inventory.os.family.as_str() {
        "debian" => format!("debian {}", name.split('.').next()?),
        "ubuntu" => format!("ubuntu {name}"),
        "alpine" => {
            let mut parts = name.splitn(3, '.');
            match (parts.next(), parts.next()) {
                (Some(major), Some(minor)) => format!("alpine {major}.{minor}"),
                _ => format!("alpine {name}"),
            }
        }
        _ => return None,
    })
}

fn source_name(pkg: &Package) -> &str {
    if pkg.src_name.is_empty() {
        &pkg.name
    } else {
        &pkg.src_name
    }
}

fn source_version(pkg: &Package) -> String {
    if pkg.src_version.is_empty() {
        pkg.full_version()
    } else {
        pkg.full_src_version()
    }
}

enum Installed {
    Deb(versions::Deb),
    Apk(String),
}

impl Installed {
    fn parse(alpine: bool, raw: &str) -> Option<Option<Self>> {
        Some(if alpine {
            versions::apk_valid(raw)?.then(|| Self::Apk(raw.into()))
        } else {
            versions::Deb::parse(raw)?.map(Self::Deb)
        })
    }

    fn cmp(&self, other: &Self) -> Option<Ordering> {
        match (self, other) {
            (Self::Deb(a), Self::Deb(b)) => Some(a.cmp(b)),
            (Self::Apk(a), Self::Apk(b)) => versions::apk_cmp(a, b),
            _ => None,
        }
    }
}

/// Rows in the shape of `deps::RECHECK` for the OS result and its licences.
pub(super) fn rows(
    inventory: &Inventory,
    licenses: &[Vec<String>],
    target: &str,
    ignore_unfixed: bool,
    deadline: Instant,
) -> Option<Value> {
    let family = inventory.os.family.as_str();
    let alpine = family == "alpine";
    let bucket = bucket(inventory)?;
    let packages: Vec<&Package> = inventory
        .packages
        .iter()
        .filter(|p| p.name != "gpg-pubkey" && p.third_party != Some(true))
        .collect();
    let names: BTreeSet<String> = packages.iter().map(|p| source_name(p).to_owned()).collect();
    let db = advisories::os_advisories(&bucket, &names, deadline)?;
    let mut found = Vec::new();
    for pkg in packages {
        let Some(records) = db.rows.get(source_name(pkg)) else {
            continue;
        };
        let Some(installed) = Installed::parse(alpine, &source_version(pkg))? else {
            continue;
        };
        for (id, raw) in records {
            let adv: Advisory = serde_json::from_str(raw.get()).ok()?;
            if adv.severity as usize >= LABELS.len() {
                return None;
            }
            if alpine && !adv.affected_version.is_empty() {
                let Some(affected) = Installed::parse(true, &adv.affected_version)? else {
                    continue;
                };
                if affected.cmp(&installed)? == Ordering::Greater {
                    continue;
                }
            } else if !adv.affected_version.is_empty() {
                return None;
            }
            if !adv.fixed_version.is_empty() {
                let Some(fixed) = Installed::parse(alpine, &adv.fixed_version)? else {
                    continue;
                };
                if installed.cmp(&fixed)? != Ordering::Less {
                    continue;
                }
            }
            if ignore_unfixed && adv.fixed_version.is_empty() {
                if adv.status == 3 {
                    return None;
                }
                continue;
            }
            let package = (family == "debian" && adv.severity != 0).then_some(adv.severity);
            let detail = db.details.get(id);
            found.push(Found {
                id: id.clone(),
                vendor_ids: (family == "debian" && !adv.vendor_ids.is_empty())
                    .then_some(adv.vendor_ids),
                pkg_name: pkg.name.clone(),
                pkg_id: pkg.id.clone(),
                installed: pkg.full_version(),
                fixed: adv.fixed_version,
                title: detail.map(|d| d.title.clone()).unwrap_or_default(),
                severity: severity(id, detail, &db.source, package)?,
            });
        }
    }
    found.sort_by(|a, b| {
        a.pkg_name
            .cmp(&b.pkg_name)
            .then_with(|| a.pkg_id.cmp(&b.pkg_id))
            .then_with(|| a.installed.cmp(&b.installed))
            .then_with(|| rank(&b.severity).cmp(&rank(&a.severity)))
            .then_with(|| a.id.cmp(&b.id))
    });
    let vulnerabilities: Vec<Value> = found
        .into_iter()
        .map(|f| {
            let opt = |s: String| if s.is_empty() { Value::Null } else { json!(s) };
            json!([
                f.id,
                f.vendor_ids,
                f.pkg_name,
                null,
                f.installed,
                opt(f.fixed),
                opt(f.title),
                f.severity
            ])
        })
        .collect();
    let mut detected = Vec::new();
    for (pkg, names) in inventory.packages.iter().zip(licenses) {
        for name in names {
            if name.trim().is_empty() {
                continue;
            }
            let (category, label) = super::licensing::scan(name)?;
            detected
                .push(json!({"Name":name,"PkgName":pkg.name,"Severity":label,"Category":category}));
        }
    }
    let mut rows = vec![json!({
        "Target": format!("{target} ({family} {})", inventory.os.name),
        "Type": family,
        "Licenses": null,
        "Vulnerabilities": vulnerabilities,
    })];
    if !detected.is_empty() {
        rows.push(
            json!({"Target":"OS Packages","Type":null,"Licenses":detected,"Vulnerabilities":[]}),
        );
    }
    Some(Value::Array(rows))
}
