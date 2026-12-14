mod index;
pub(crate) use index::forecast;

use crate::{
    Context, Finding, Report, Severity,
    deps::list,
    report::{required, write_json},
    tool,
};
use anyhow::{Context as _, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

const TYPES: &[(&str, &str)] = &[
    ("npm", "npm"),
    ("cargo", "crates.io"),
    ("golang", "Go"),
    ("pypi", "PyPI"),
    ("composer", "Packagist"),
    ("maven", "Maven"),
    ("gem", "RubyGems"),
    ("nuget", "NuGet"),
    ("hex", "Hex"),
    ("pub", "Pub"),
    ("hackage", "Hackage"),
    ("conan", "ConanCenter"),
    ("cran", "CRAN"),
    ("swift", "SwiftURL"),
    ("julia", "Julia"),
    ("opam", "opam"),
];

#[derive(Debug, Clone, Ord, PartialOrd, Eq, PartialEq, Deserialize, Serialize)]
pub struct Package {
    #[serde(default)]
    ecosystem: String,
    name: String,
    #[serde(default)]
    version: String,
}

impl Package {
    pub fn new(kind: &str, name: &str, version: &str) -> Option<Self> {
        let eco = TYPES.iter().find(|p| p.0 == kind)?.1;
        Some(
            Self {
                ecosystem: eco.into(),
                name: name.into(),
                version: version.into(),
            }
            .normalize(),
        )
    }

    fn kind(&self) -> Option<&'static str> {
        TYPES.iter().find(|p| p.1 == self.ecosystem).map(|p| p.0)
    }

    fn debian(&self) -> Option<&str> {
        let suite = self.ecosystem.strip_prefix("Debian:")?;
        match suite {
            "7" | "8" | "9" | "10" | "11" | "12" | "13" | "14" => Some(suite),
            _ => None,
        }
    }

    fn normalize(mut self) -> Self {
        // OSV uses major suites from Debian 7 onward. Older releases include e.g. 3.0 and 3.1.
        if let Some((major, minor)) = self.ecosystem.split_once('.')
            && major.starts_with("Debian:")
            && !minor.is_empty()
            && minor.bytes().all(|b| b.is_ascii_digit())
        {
            self.ecosystem.truncate(major.len());
        }
        if self.ecosystem == "Go" && self.version.starts_with('v') {
            self.version.remove(0);
        }
        if self.ecosystem == "PyPI" {
            self.name = self.name.to_ascii_lowercase().replace(['_', '.'], "-");
        }
        if self.ecosystem == "NuGet" {
            self.name.make_ascii_lowercase();
        }
        self
    }

    fn valid(&self) -> bool {
        let supported = if self.debian().is_some() {
            self.name.len() >= 2
                && self.name.as_bytes()[0].is_ascii_alphanumeric()
                && self
                    .name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+.-".contains(&b))
        } else {
            self.kind().is_some()
        };
        supported
            && !self.name.is_empty()
            && !self.version.is_empty()
            && self.name.len() <= 512
            && self.version.len() <= 128
            && !self.name.trim_start_matches('@').contains('@')
            && !self.name.contains("://")
            && self
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"@./_:+-".contains(&b))
            && self
                .version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._:+~-".contains(&b))
    }
}

#[derive(Deserialize)]
struct Output {
    results: Vec<Source>,
}
#[derive(Deserialize)]
struct Source {
    source: Value,
    packages: Vec<Entry>,
}
#[derive(Deserialize)]
struct Extracted {
    #[serde(flatten)]
    key: Package,
    purl: Option<String>,
    commit: Option<String>,
}
#[derive(Deserialize)]
struct Entry {
    package: Extracted,
    #[serde(default)]
    groups: Vec<Group>,
    #[serde(default)]
    vulnerabilities: Vec<Vulnerability>,
}
#[derive(Deserialize)]
struct Group {
    ids: Vec<String>,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    max_severity: String,
}
#[derive(Deserialize)]
struct Vulnerability {
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    affected: Vec<Value>,
    #[serde(default)]
    database_specific: Value,
    withdrawn: Option<String>,
}

pub type Matches = BTreeMap<Package, Vec<Alert>>;

#[derive(Default)]
pub struct Scan {
    files: BTreeMap<Package, BTreeSet<String>>,
    alerts: Matches,
    explicit: bool,
    incomplete: bool,
    failed_scopes: Vec<String>,
    needs_source: bool,
}
pub struct Alert {
    pub ids: Vec<String>,
    severity: Severity,
    pub fixes: BTreeSet<String>,
    symbols: crate::reachability::Symbols,
}

fn alerts(entry: Entry, reachability: bool) -> Result<Vec<Alert>> {
    let mut groups = entry.groups;
    let mut vulns = BTreeMap::new();
    for vuln in entry.vulnerabilities {
        ensure!(!vuln.id.is_empty(), "missing OSV id");
        if !groups.iter().any(|g| g.ids.contains(&vuln.id)) {
            groups.push(Group {
                ids: vec![vuln.id.clone()],
                aliases: vuln.aliases.clone(),
                max_severity: String::new(),
            });
        }
        vulns.insert(vuln.id.clone(), vuln);
    }
    let mut out = Vec::new();
    for group in groups {
        let mut fixes = BTreeSet::new();
        let mut symbols = crate::reachability::Symbols::new();
        ensure!(!group.ids.is_empty(), "empty OSV group");
        let mut ids = Vec::new();
        let mut severity = match group.max_severity.parse::<f64>() {
            Ok(n) if (9.0..=10.0).contains(&n) => Severity::Critical,
            Ok(n) if (7.0..9.0).contains(&n) => Severity::High,
            Ok(n) if (4.0..7.0).contains(&n) => Severity::Medium,
            Ok(n) if (0.0..4.0).contains(&n) => Severity::Low,
            _ => Severity::Unknown,
        };
        for id in group.ids {
            let v = vulns.get(&id).context("missing OSV advisory")?;
            if v.withdrawn.is_some() {
                continue;
            }
            if !v.affected.is_empty()
                && v.affected.iter().all(|a| {
                    matches!(
                        a["database_specific"]["informational"].as_str(),
                        Some("unmaintained" | "notice")
                    )
                })
            {
                continue;
            }
            severity = severity.max(Severity::parse(&v.database_specific["severity"]));
            ids.push(id);
            if reachability && entry.package.key.ecosystem == "Go" {
                crate::reachability::go_symbols(&mut symbols, &v.affected, &entry.package.key.name);
            }
            for affected in &v.affected {
                if affected["package"]["ecosystem"] != entry.package.key.ecosystem
                    || affected["package"]["name"]
                        .as_str()
                        .is_none_or(|name| !name.eq_ignore_ascii_case(&entry.package.key.name))
                {
                    continue;
                }
                for range in list(affected, "ranges")? {
                    if !matches!(range["type"].as_str(), Some("SEMVER" | "ECOSYSTEM")) {
                        continue;
                    }
                    for event in list(range, "events")? {
                        if let Some(fix) = event["fixed"].as_str().filter(|s| !s.is_empty()) {
                            fixes.insert(fix.to_owned());
                        }
                    }
                }
            }
        }
        if ids.is_empty() {
            continue;
        }
        ids.sort();
        ids.sort_by_key(|s| (!s.starts_with("MAL-"), s.starts_with("GHSA-")));
        for alias in group.aliases {
            if !ids.contains(&alias) {
                ids.push(alias)
            }
        }
        out.push(Alert {
            ids,
            severity,
            fixes,
            symbols,
        });
    }
    Ok(out)
}

enum Input<'a> {
    Inventory,
    Source,
    Packages(&'a BTreeSet<Package>),
}

fn run(ctx: &Context, input: Input, view: Result<Option<tempfile::TempDir>>) -> Result<Scan> {
    let mut cmd = tool::binary("osv-scanner");
    if let Ok(Some(cache)) = &view {
        cmd.env(index::CACHE, cache.path());
    }
    cmd.args([
        "scan",
        "source",
        "--offline",
        "--no-resolve",
        "--no-ignore",
        "--all-packages",
        "--config",
        "/dev/null",
        "--verbosity",
        "error",
        "--format",
        "json",
    ]);
    if matches!(input, Input::Inventory) {
        cmd.args(["--x-disable-plugins", "vulnmatch/osvlocal"]);
    } else if !ctx.cli.cached_databases() {
        cmd.arg("--download-offline-databases");
    }
    let (file, debian);
    if let Input::Packages(keys) = input {
        let mut packages = Vec::new();
        let mut components = Vec::new();
        for p in keys {
            if let Some(suite) = p.debian() {
                // The pinned osv-scanner: JSON extractor routes Debian coordinates to GIT.
                let purl = format!(
                    "pkg:deb/debian/{}@{}?distro=debian-{suite}",
                    p.name, p.version
                );
                components
                    .push(json!({"type":"library","name":p.name,"version":p.version,"purl":purl}));
            } else {
                packages.push(json!({"package":p}));
            }
        }
        if !packages.is_empty() {
            file = tempfile::NamedTempFile::new()?;
            tool::write_input(&file, &json!({"results":[{"packages":packages}]}))?;
            cmd.arg("-L")
                .arg(format!("osv-scanner:{}", file.path().display()));
        }
        if !components.is_empty() {
            debian = tempfile::Builder::new().suffix(".cdx.json").tempfile()?;
            tool::write_input(
                &debian,
                &json!({"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":components}),
            )?;
            cmd.arg("-L").arg(debian.path());
        }
    } else {
        cmd.args([
            "--recursive",
            "--allow-no-lockfiles",
            "--x-plugins",
            "julia/manifesttoml,ocaml/opam,erlang/rebarlock",
            &ctx.input,
        ]);
    }
    // A partial OSV run with matches exits 1, just like a complete run with matches.
    let errors = tempfile::tempfile()?;
    cmd.stderr(errors.try_clone()?);
    let (output, status) = tool::json_status::<Output>(&mut cmd, ctx.cli.timeout, &[0, 1, 127])?;
    let mut scan = Scan {
        explicit: matches!(input, Input::Packages(_)) && matches!(view, Ok(Some(_))),
        incomplete: view.is_err() || status == 127 || errors.metadata()?.len() != 0,
        ..Default::default()
    };
    for row in output.results {
        let file = if !matches!(input, Input::Packages(_)) {
            Some(
                ctx.file(required(&row.source, "path")?)
                    .context("invalid OSV path")?,
            )
        } else {
            None
        };
        for entry in row.packages {
            let key = entry.package.key.clone().normalize();
            if matches!(input, Input::Inventory)
                && (key.ecosystem != "npm"
                    || entry.package.commit.is_some()
                    || !entry
                        .package
                        .purl
                        .as_deref()
                        .is_some_and(|p| p.ends_with("?source=PUBLIC_REGISTRY")))
            {
                scan.needs_source = true;
            }
            if !key.valid() {
                scan.incomplete = true;
                continue;
            }
            if let Some(path) = &file {
                scan.files
                    .entry(key.clone())
                    .or_default()
                    .insert(path.clone());
            }
            // An empty point-release match is not evidence about the major suite.
            if key.debian().is_some() && key.ecosystem != entry.package.key.ecosystem {
                continue;
            }
            if let std::collections::btree_map::Entry::Vacant(slot) = scan.alerts.entry(key) {
                match alerts(
                    entry,
                    matches!(
                        ctx.cli.command,
                        crate::Mode::Scan { .. } | crate::Mode::Run(_)
                    ),
                ) {
                    Ok(found) => {
                        slot.insert(found);
                    }
                    Err(_) => scan.incomplete = true,
                }
            }
        }
    }
    if let Input::Packages(keys) = input {
        scan.incomplete |= keys.iter().any(|k| !scan.alerts.contains_key(k));
    }
    Ok(scan)
}

fn packages(ctx: &Context, keys: &BTreeSet<Package>) -> Result<Scan> {
    let view = if ctx.cli.cached_databases()
        && let Some(root) = index::root()
    {
        index::select(&root, keys.iter())
    } else {
        Ok(None)
    };
    run(ctx, Input::Packages(keys), view)
}

fn scan_source(ctx: &Context) -> Result<Scan> {
    if ctx.cli.cached_databases()
        && let Some(root) = index::root()
        && let Ok(inventory) = run(ctx, Input::Inventory, Ok(None))
        && !inventory.incomplete
    {
        if inventory.files.is_empty() {
            return Ok(inventory);
        }
        // Only public npm coordinates are independent of workspace and commit metadata here.
        if !inventory.needs_source {
            let keys = inventory.files.keys().cloned().collect();
            let mut matched = packages(ctx, &keys)?;
            matched.files = inventory.files;
            return Ok(matched);
        }
        let view = index::select(&root, inventory.files.keys());
        let mut matched = run(ctx, Input::Source, view)?;
        matched.incomplete |= matched.files != inventory.files;
        return Ok(matched);
    }
    run(ctx, Input::Source, Ok(None))
}

pub fn source(ctx: &Context) -> Scan {
    scan_source(ctx).unwrap_or_else(|_| Scan {
        incomplete: true,
        ..Default::default()
    })
}

pub fn verify(ctx: &Context, keys: &BTreeSet<Package>) -> Result<BTreeMap<Package, Vec<Alert>>> {
    let scan = packages(ctx, keys)?;
    ensure!(!scan.incomplete, "incomplete OSV lookup");
    Ok(scan.alerts)
}

const EXTRA: &str = "paikata:osv:package";

fn catalog(
    ctx: &Context,
    bom: &Value,
    incomplete: &mut bool,
) -> Result<BTreeMap<Package, BTreeSet<String>>> {
    let mut files = BTreeMap::<Package, BTreeSet<String>>::new();
    let mut refs = BTreeMap::new();
    let mut apps = Vec::new();
    for c in list(bom, "components")? {
        let key = c["bom-ref"].as_str();
        if c["type"] == "application" {
            if let (Some(k), Some(name)) = (key, c["name"].as_str().and_then(|s| ctx.file(s))) {
                apps.push((k, name));
            }
            continue;
        }
        let Some((kind, _)) = c["purl"]
            .as_str()
            .and_then(|p| p.strip_prefix("pkg:"))
            .and_then(|p| p.split_once('/'))
        else {
            continue;
        };
        let Some(version) = c["version"].as_str().filter(|s| !s.is_empty()) else {
            if c["type"] == "library" && c["purl"].as_str().is_some_and(|p| p.contains('@')) {
                *incomplete = true;
            }
            continue;
        };
        let Some(name) = c["name"].as_str() else {
            continue;
        };
        let group = c["group"].as_str().unwrap_or_default();
        let name = if group.is_empty() {
            name.to_owned()
        } else if kind == "maven" {
            format!("{group}:{name}")
        } else {
            format!("{group}/{name}")
        };
        let Some(pkg) = Package::new(kind, &name, version) else {
            if c["type"] == "library"
                && !matches!(
                    kind,
                    "deb"
                        | "apk"
                        | "rpm"
                        | "alpm"
                        | "generic"
                        | "oci"
                        | "docker"
                        | "swid"
                        | "golang-binary"
                )
            {
                *incomplete = true;
            }
            continue;
        };
        if !pkg.valid() {
            *incomplete = true;
            continue;
        }
        files.entry(pkg.clone()).or_default();
        if let Some(k) = key {
            refs.insert(k, pkg);
        }
    }
    let mut edges = BTreeMap::new();
    for row in list(bom, "dependencies")? {
        if let Some(k) = row["ref"].as_str() {
            edges.insert(k, list(row, "dependsOn")?);
        }
    }
    for (app, file) in apps {
        let mut queue = vec![app];
        let mut seen = BTreeSet::new();
        while let Some(k) = queue.pop() {
            if !seen.insert(k) {
                continue;
            }
            if let Some(pkg) = refs.get(k) {
                files.get_mut(pkg).unwrap().insert(file.clone());
            }
            if let Some(children) = edges.get(k) {
                queue.extend(children.iter().filter_map(Value::as_str));
            }
        }
    }
    for p in list(&bom["metadata"], "properties")? {
        if p["name"] == EXTRA {
            let (pkg, file): (Package, String) = serde_json::from_str(required(p, "value")?)?;
            let pkg = pkg.normalize();
            ensure!(pkg.valid(), "invalid package property");
            files
                .entry(pkg)
                .or_default()
                .insert(ctx.file(&file).context("invalid package path")?);
        }
    }
    Ok(files)
}

fn supplement(
    bom: &mut Value,
    scan: &Scan,
    files: &BTreeMap<Package, BTreeSet<String>>,
) -> Result<bool> {
    let mut changed = false;
    for (pkg, paths) in &scan.files {
        for file in paths {
            if files.get(pkg).is_some_and(|paths| paths.contains(file)) {
                continue;
            }
            if bom["metadata"]["properties"].is_null() {
                bom["metadata"]["properties"] = json!([]);
            }
            let props = bom["metadata"]["properties"]
                .as_array_mut()
                .context("missing inventory properties")?;
            props.push(json!({"name":EXTRA,"value":json!([pkg,file]).to_string()}));
            changed = true;
        }
    }
    Ok(changed)
}

pub fn inventory(ctx: &Context, bom: &mut Value) -> Result<()> {
    let mut scan = run(ctx, Input::Inventory, Ok(None))?;
    let files = catalog(ctx, bom, &mut scan.incomplete)?;
    supplement(bom, &scan, &files)?;
    ensure!(!scan.incomplete, "incomplete OSV inventory");
    Ok(())
}

pub fn lookup(ctx: &Context, source: Option<Scan>, bom: Option<&mut Value>) -> Scan {
    let native = source.is_some();
    let mut scan = source.unwrap_or_default();
    let pending_source = scan.alerts.len() < scan.files.len();
    let source_incomplete = scan.incomplete;
    if let Some(bom) = bom {
        if let Ok(files) = catalog(ctx, bom, &mut scan.incomplete) {
            if native
                && supplement(bom, &scan, &files)
                    .and_then(|changed| {
                        if changed {
                            write_json(&ctx.cli.out.join("sbom.cdx.json"), bom)?;
                        }
                        Ok(())
                    })
                    .is_err()
            {
                scan.failed_scopes.push(ctx.scope("sbom"));
            }
            for (pkg, paths) in files {
                scan.files.entry(pkg).or_default().extend(paths);
            }
        } else {
            scan.incomplete = true;
        }
    }
    let missing: BTreeSet<_> = scan
        .files
        .keys()
        .filter(|k| !scan.alerts.contains_key(*k))
        .cloned()
        .collect();
    if !missing.is_empty() {
        match packages(ctx, &missing) {
            Ok(extra) => {
                scan.incomplete |= extra.incomplete;
                if !native {
                    scan.explicit = extra.explicit;
                }
                scan.alerts.extend(extra.alerts);
            }
            Err(_) => scan.incomplete = true,
        }
    }
    if native && (source_incomplete || (pending_source && scan.incomplete)) {
        scan.failed_scopes.push(ctx.scope("malware"));
    }
    scan
}

pub fn merge(
    ctx: &Context,
    report: &mut Report,
    start: usize,
    kind: &str,
    native: bool,
    scan: Scan,
) -> Matches {
    report.failed_scopes.extend(scan.failed_scopes);
    if scan.incomplete && !report.failed_scopes.contains(&ctx.scope(kind)) {
        eprintln!("OSV package coverage: incomplete");
        report.failed_scopes.push(ctx.scope(kind));
    }
    let rows = &mut report.findings;
    let mut index = BTreeMap::<_, BTreeMap<Option<String>, Vec<usize>>>::new();
    for (i, f) in rows.iter().enumerate().skip(start) {
        if let (Some(eco), Some(name), Some(version)) =
            (f.ecosystem, &f.package, &f.installed_version)
            && let Some(pkg) = Package::new(eco, name, version)
        {
            index
                .entry(pkg)
                .or_default()
                .entry(f.file.clone())
                .or_default()
                .push(i);
        }
    }
    for (pkg, files) in scan.files {
        let Some(alerts) = scan.alerts.get(&pkg) else {
            continue;
        };
        let files = if files.is_empty() {
            vec![None]
        } else {
            files.into_iter().map(Some).collect()
        };
        for file in files {
            let existing = match index.get(&pkg) {
                None => Vec::new(),
                Some(map) if file.is_none() => map.values().flatten().copied().collect(),
                Some(map) => map.get(&file).cloned().unwrap_or_default(),
            };
            for alert in alerts {
                let id = &alert.ids[0];
                let malware = id.starts_with("MAL-");
                if malware && !native {
                    continue;
                }
                let mut matched = false;
                for &i in &existing {
                    let f = &mut rows[i];
                    if f.ids.iter().any(|id| alert.ids.contains(id)) {
                        for alias in &alert.ids {
                            if !f.ids.contains(alias) {
                                f.ids.push(alias.clone());
                            }
                        }
                        f.add_symbols(&alert.symbols);
                        matched = true;
                    }
                }
                if matched || (!malware && ctx.cli.ignore_unfixed && alert.fixes.is_empty()) {
                    continue;
                }
                let version = if pkg.ecosystem == "Go" {
                    format!("v{}", pkg.version)
                } else {
                    pkg.version.clone()
                };
                let label = if malware {
                    format!(
                        "Malicious {} package: {} {}",
                        pkg.ecosystem, pkg.name, version
                    )
                } else {
                    format!("{id} in {} {version}", pkg.name)
                };
                let mut finding = Finding {
                    scope: ctx.scope(if malware { "malware" } else { kind }),
                    dependency: Some(Default::default()),
                    tool: "osv-scanner".into(),
                    severity: if malware {
                        Severity::Critical
                    } else {
                        alert.severity
                    },
                    rule_id: id.clone(),
                    ids: alert.ids.clone(),
                    package: Some(pkg.name.clone()),
                    installed_version: Some(version.clone()),
                    fixed_version: (!alert.fixes.is_empty())
                        .then(|| alert.fixes.iter().cloned().collect::<Vec<_>>().join(", ")),
                    ecosystem: if malware { None } else { pkg.kind() },
                    title: label,
                    detail: format!("https://osv.dev/vulnerability/{id}"),
                    file: file.clone(),
                    ..Default::default()
                }
                .identify(&format!("{}:{version}", pkg.ecosystem));
                if !malware {
                    finding.add_symbols(&alert.symbols);
                }
                rows.push(finding);
            }
        }
    }
    if scan.explicit && !scan.incomplete {
        scan.alerts
    } else {
        Matches::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debian_suites_are_distinct_and_not_semver_upgrades() {
        let pkg = |release: &str| {
            Package {
                ecosystem: format!("Debian:{release}"),
                name: "python3.7".into(),
                version: "3.7.3-2+deb10u1".into(),
            }
            .normalize()
        };
        assert_eq!(pkg("10.13"), pkg("10"));
        assert_ne!(pkg("10.13"), pkg("11.13"));
        assert!(pkg("10.13").valid());
        assert_eq!(pkg("10").kind(), None);
        for invalid in ["", "3.1", "10.", "10.1.1", "10.x", "10/../../", "99"] {
            assert!(!pkg(invalid).valid());
        }
    }

    #[test]
    fn only_fix_events_for_this_package_and_active_advisories_count() {
        let data = json!({
            "package":{"ecosystem":"PyPI","name":"example","version":"1.0.0"},
            "groups":[{"ids":["PYSEC-1","GHSA-a"],"aliases":["CVE-1","GHSA-a"],"max_severity":"9.1"}],
            "vulnerabilities":[
                {"id":"PYSEC-1","affected":[
                    {"package":{"ecosystem":"PyPI","name":"other"},"ranges":[{"type":"ECOSYSTEM","events":[{"fixed":"9.0.0"}]}]},
                    {"package":{"ecosystem":"PyPI","name":"example"},"ranges":[
                        {"type":"GIT","events":[{"fixed":"SENTINEL"}]},
                        {"type":"ECOSYSTEM","events":[{"fixed":"1.0.2"}]}]}]},
                {"id":"GHSA-a"},{"id":"withdrawn","withdrawn":"2026-01-01"},
                {"id":"notice","affected":[{"database_specific":{"informational":"unmaintained"}}]}
            ]
        });
        let issues = alerts(serde_json::from_value(data).unwrap(), false).unwrap();
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].ids, ["PYSEC-1", "GHSA-a", "CVE-1"]);
        assert_eq!(issues[0].severity, Severity::Critical);
        assert_eq!(issues[0].fixes, BTreeSet::from(["1.0.2".into()]));
    }

    #[test]
    fn aliases_preserve_identity_and_never_cross_manifests_or_ecosystems() {
        let ctx = crate::fixture();
        let data = serde_json::from_str(include_str!("../fixtures/json/deps.json")).unwrap();
        let rows = crate::deps::parse(&ctx, data, "deps").unwrap();
        let before = rows[0].fingerprint.clone();
        let mut scan = Scan::default();
        for kind in ["npm", "cargo"] {
            let package = Package::new(kind, "lodash", "4.17.10").unwrap();
            scan.files.insert(
                package.clone(),
                BTreeSet::from(["package-lock.json".into(), "other".into()]),
            );
            scan.alerts.insert(
                package,
                vec![Alert {
                    ids: vec!["GHSA-test".into(), "CVE-2019-10744".into()],
                    severity: Severity::High,
                    symbols: Default::default(),
                    fixes: BTreeSet::new(),
                }],
            );
        }
        let mut report = Report::new();
        report.findings = rows;
        merge(&ctx, &mut report, 0, "deps", true, scan);
        let rows = report.findings;
        assert_eq!(rows.len(), 5);
        assert_eq!(rows[0].fingerprint, before);
        assert!(rows[0].ids.contains(&"GHSA-test".to_string()));
        assert_eq!(
            rows.iter()
                .map(|f| &f.fingerprint)
                .collect::<BTreeSet<_>>()
                .len(),
            5
        );
    }
}
