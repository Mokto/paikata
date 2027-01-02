//! Trivy's OS drivers and `vulnerability.FillInfo`, as `trivy sbom`
//! applies them to the inventory this module writes.
use super::{
    os::{Inventory, Package, library_type},
    rpm, versions,
};
use crate::Context;
use crate::upgrade::advisories::{self, Detail};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    borrow::Cow,
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    time::Instant,
};

pub(super) struct Library<'a> {
    pub name: Cow<'a, str>,
    /// Empty when Trivy can't tell a Go main module's version.
    pub version: &'a str,
    /// Empty for Go modules, whose target is the binary.
    pub path: &'a str,
    pub licenses: Vec<String>,
}

/// Libraries by Trivy's application type and result target, the order it reports licences in.
pub(super) type Applications<'a> = BTreeMap<(&'static str, &'a str), Vec<Library<'a>>>;

pub(super) fn sort(apps: &mut Applications) {
    for libs in apps.values_mut() {
        libs.sort_unstable_by(|a, b| {
            (&a.name, a.version, a.path).cmp(&(&b.name, b.version, b.path))
        });
    }
}

/// `licenses` lists the OS packages first, as `encode::licenses` does.
fn applications<'a>(inventory: &'a Inventory, licenses: &[Vec<String>]) -> Applications<'a> {
    let mut apps = Applications::new();
    let mut licenses = licenses.iter().skip(inventory.packages.len());
    for (path, group) in &inventory.libraries {
        let kind = library_type(path);
        let (target, path) = match kind {
            "python-pkg" if super::python::bundled(path) => ("Python", ""),
            "python-pkg" => ("Python", path.as_str()),
            "node-pkg" => ("Node.js", path.as_str()),
            _ => (path.as_str(), ""),
        };
        apps.entry((kind, target))
            .or_default()
            .extend(
                group
                    .iter()
                    .zip(licenses.by_ref())
                    .map(|(pkg, names)| Library {
                        name: Cow::Borrowed(&pkg.name),
                        version: &pkg.version,
                        path,
                        licenses: names.clone(),
                    }),
            );
    }
    sort(&mut apps);
    apps
}

#[derive(Debug, Default, PartialEq)]
pub(crate) struct Licenses {
    pub os: Vec<Value>,
    /// Result target and rows.
    pub applications: Vec<(String, Vec<Value>)>,
}

/// Trivy reads the advisories of these builds from the supplier's own feed.
fn supplied(alpine: bool, pkg: &Package) -> bool {
    [&pkg.name, &pkg.src_name]
        .iter()
        .any(|n| n.to_lowercase().starts_with("seal-"))
        || if alpine {
            pkg.version.split("-r").skip(1).any(|r| {
                matches!(r.as_bytes(), [a, b'0', b'0', b'7', b, ..] if a.is_ascii_digit() && b.is_ascii_digit())
            })
        } else {
            pkg.full_version().contains(".root.io")
        }
}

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
        family @ ("debian" | "rocky" | "alma") => format!("{family} {}", name.split('.').next()?),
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

fn rpm_matches(
    family: &str,
    bucket: &str,
    packages: &[&Package],
    deadline: Instant,
) -> Option<Vec<Found>> {
    let names: BTreeSet<_> = packages.iter().map(|p| p.name.clone()).collect();
    if names.len() != packages.len() || packages.iter().any(|p| p.version.contains('-')) {
        return None;
    }
    let db = advisories::os_advisories(bucket, &names, deadline)?;
    if db.source != family {
        return None;
    }
    let mut found = Vec::new();
    for pkg in packages {
        if Instant::now() >= deadline {
            return None;
        }
        let Some(records) = db.rows.get(&pkg.name) else {
            continue;
        };
        if family == "alma" && pkg.release.contains(".module_el") {
            continue;
        }
        let installed = pkg.full_version();
        for (id, raw) in records {
            let Some(fixed) = rpm::fixed(raw.get(), family, &pkg.arch, &installed)? else {
                continue;
            };
            let detail = db.details.get(id);
            found.push(Found {
                id: id.clone(),
                vendor_ids: None,
                pkg_name: pkg.name.clone(),
                pkg_id: pkg.id.clone(),
                installed: installed.clone(),
                fixed,
                title: detail.map(|d| d.title.clone()).unwrap_or_default(),
                severity: severity(id, detail, &db.source, None)?,
            });
        }
    }
    Some(found)
}

fn source_matches(
    family: &str,
    bucket: &str,
    packages: &[&Package],
    ignore_unfixed: bool,
    deadline: Instant,
) -> Option<Vec<Found>> {
    let alpine = family == "alpine";
    let names: BTreeSet<String> = packages.iter().map(|p| source_name(p).to_owned()).collect();
    let db = advisories::os_advisories(bucket, &names, deadline)?;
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
    Some(found)
}

fn vulnerabilities(
    inventory: &Inventory,
    target: &str,
    ignore_unfixed: bool,
    deadline: Instant,
) -> Option<Value> {
    let family = inventory.os.family.as_str();
    let bucket = bucket(inventory)?;
    if !rpm::family(family)
        && inventory
            .packages
            .iter()
            .any(|p| supplied(family == "alpine", p))
    {
        return None;
    }
    let packages: Vec<&Package> = inventory
        .packages
        .iter()
        .filter(|p| p.name != "gpg-pubkey" && p.third_party != Some(true))
        .collect();
    let mut found = if rpm::family(family) {
        rpm_matches(family, &bucket, &packages, deadline)?
    } else {
        source_matches(family, &bucket, &packages, ignore_unfixed, deadline)?
    };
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
    Some(json!({
        "Target": format!("{target} ({family} {})", inventory.os.name),
        "Type": family,
        "Licenses": null,
        "Vulnerabilities": vulnerabilities,
    }))
}

fn classified<'a>(packages: impl Iterator<Item = (&'a str, &'a [String])>) -> Option<Vec<Value>> {
    packages
        .flat_map(|(pkg, names)| names.iter().map(move |name| (pkg, name)))
        .filter(|(_, name)| !name.trim().is_empty())
        .map(|(pkg, name)| super::licensing::result(pkg, name))
        .collect()
}

/// Rows in the shape of `deps::RECHECK` for an archive's inventory.
pub(super) fn archive(
    ctx: &Context,
    inventory: &Inventory,
    licenses: &[Vec<String>],
    target: &str,
    deadline: Instant,
) -> Option<Value> {
    let apps = applications(inventory, licenses);
    let packages = inventory.packages.iter().zip(licenses);
    let licenses = Licenses {
        os: classified(packages.map(|(p, l)| (p.name.as_str(), l.as_slice())))?,
        applications: apps
            .iter()
            .map(|((_, target), libs)| {
                let rows = classified(libs.iter().map(|l| (&*l.name, l.licenses.as_slice())))?;
                Some((target.to_string(), rows))
            })
            .collect::<Option<_>>()?,
    };
    rows(ctx, inventory, &apps, &licenses, target, deadline)
}

/// Rows in the shape of `deps::RECHECK`, in the order of `trivy sbom`.
pub(super) fn rows(
    ctx: &Context,
    inventory: &Inventory,
    apps: &Applications,
    licenses: &Licenses,
    target: &str,
    deadline: Instant,
) -> Option<Value> {
    let mut rows = Vec::new();
    if !inventory.os.family.is_empty() {
        rows.push(vulnerabilities(
            inventory,
            target,
            ctx.cli.ignore_unfixed,
            deadline,
        )?);
    }
    if !apps.is_empty() {
        let apps = apps.iter().map(|(&(kind, target), libs)| {
            let versioned = libs.iter().filter(|l| !l.version.is_empty());
            let packages = versioned.map(|l| (&*l.name, l.version, l.path));
            (kind, target, packages)
        });
        rows.extend(crate::deps::installed(ctx, apps, deadline)?);
    }
    let os = [("OS Packages", &licenses.os)];
    let apps = licenses.applications.iter().map(|(t, l)| (t.as_str(), l));
    for (target, detected) in os.into_iter().chain(apps) {
        if !detected.is_empty() {
            rows.push(
                json!({"Target":target,"Type":null,"Licenses":detected,"Vulnerabilities":[]}),
            );
        }
    }
    Some(Value::Array(rows))
}
