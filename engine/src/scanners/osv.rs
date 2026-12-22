mod cpan;
mod index;
mod jvm;
mod lockfiles;
mod manifests;
mod native;
pub mod pom;
mod setup_py;
pub(crate) use index::{forecast, prepare};
pub(crate) use lockfiles::yaml;
pub(crate) use manifests::project;

use crate::{
    Context, Finding, Reason, Report, Severity, dependency,
    deps::list,
    report::{Source as Attribution, required, write_json},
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
    pub(crate) ecosystem: String,
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) version: String,
}

impl Package {
    pub fn identity(row: &Finding) -> [String; 3] {
        let name = row.package.as_deref().unwrap_or_default();
        let version = row.installed_version.as_deref().unwrap_or_default();
        let pkg = row
            .ecosystem
            .and_then(|kind| Self::new(kind, name, version))
            .unwrap_or_else(|| {
                Self {
                    ecosystem: row.package_type.clone().unwrap_or_default(),
                    name: name.into(),
                    version: version.into(),
                }
                .normalize()
            });
        [pkg.ecosystem, pkg.name, pkg.version]
    }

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

    pub(crate) fn kind(&self) -> Option<&'static str> {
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
            // `[1.2.3]` and `[1.2.3, 1.2.3]` are NuGet's exact-version ranges.
            if let Some(range) = self
                .version
                .strip_prefix('[')
                .and_then(|v| v.strip_suffix(']'))
            {
                let (low, high) = range.split_once(',').unwrap_or((range, range));
                if low.trim() == high.trim() && !low.trim().is_empty() {
                    self.version = low.trim().to_owned();
                }
            }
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
    dependency_groups: Vec<String>,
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
    unresolved_pypi: BTreeSet<String>,
    supplemental: BTreeSet<Package>,
    inventory_only: BTreeMap<String, Value>,
    cpan: cpan::Packages,
    cpan_modules: cpan::Modules,
    perl: bool,
    gaps: BTreeSet<Reason>,
    gap_files: BTreeSet<(String, Reason)>,
    alerts: Matches,
    explicit: bool,
    problems: BTreeSet<Reason>,
    malware: BTreeSet<Reason>,
    malware_gaps: BTreeSet<Reason>,
    sbom_failed: bool,
    needs_source: bool,
}
impl Scan {
    pub(crate) fn locked(
        &mut self,
        kind: &str,
        name: &str,
        version: &str,
        file: &str,
        supplemental: bool,
    ) -> Option<()> {
        let pkg = Package::new(kind, name, version)?;
        if !pkg.valid() {
            return None;
        }
        if supplemental {
            self.supplemental.insert(pkg.clone());
        }
        self.files.entry(pkg).or_default().insert(file.into());
        Some(())
    }

    /// A requirement without a version in `file`, handled as extraction handles one.
    pub(crate) fn versionless(&mut self, name: &str, file: &str) -> Option<()> {
        let name = Package::new("pypi", name, "")?.name;
        if !name
            .split('-')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric()))
        {
            return None;
        }
        if !frozen(file, &name, &self.files) && !fixture(file) {
            self.unresolved_pypi.insert(name);
            self.gap_files
                .insert((file.into(), Reason::UnresolvedPythonVersion));
        }
        Some(())
    }

    /// A gap in one named file. The scope is still checked; see `merge`.
    fn gap(&mut self, file: &str, reason: Reason) {
        if fixture(file) {
            return;
        }
        self.gaps.insert(reason);
        self.gap_files.insert((file.to_owned(), reason));
    }

    /// A gap that isn't attributed to one file, which fails the scope.
    fn unnamed(&mut self, reason: Reason) {
        self.gaps.insert(reason);
        self.problems.insert(reason);
    }
}

#[derive(Debug, Default, PartialEq)]
pub struct Alert {
    pub ids: Vec<String>,
    severity: Severity,
    pub fixes: BTreeSet<String>,
    symbols: crate::reachability::Symbols,
}

impl Alert {
    fn fixed_version(&self) -> Option<String> {
        (!self.fixes.is_empty()).then(|| self.fixes.iter().cloned().collect::<Vec<_>>().join(", "))
    }
}

fn fixes_for(affected: &Value, key: &Package, out: &mut BTreeSet<String>) -> Result<()> {
    if affected["package"]["ecosystem"] != key.ecosystem
        || affected["package"]["name"]
            .as_str()
            .is_none_or(|name| !name.eq_ignore_ascii_case(&key.name))
    {
        return Ok(());
    }
    for range in list(affected, "ranges")? {
        if !matches!(range["type"].as_str(), Some("SEMVER" | "ECOSYSTEM")) {
            continue;
        }
        for event in list(range, "events")? {
            if let Some(fix) = event["fixed"].as_str().filter(|s| !s.is_empty()) {
                out.insert(fix.to_owned());
            }
        }
    }
    Ok(())
}

fn informational(affected: &[Value]) -> bool {
    !affected.is_empty()
        && affected.iter().all(|a| {
            matches!(
                a["database_specific"]["informational"].as_str(),
                Some("unmaintained" | "notice")
            )
        })
}

fn severity(score: Option<f64>) -> Severity {
    match score {
        Some(n) if (9.0..=10.0).contains(&n) => Severity::Critical,
        Some(n) if (7.0..9.0).contains(&n) => Severity::High,
        Some(n) if (4.0..7.0).contains(&n) => Severity::Medium,
        Some(n) if (0.0..4.0).contains(&n) => Severity::Low,
        _ => Severity::Unknown,
    }
}

fn sort_ids(ids: &mut [String]) {
    ids.sort();
    ids.sort_by_key(|s| (!s.starts_with("MAL-"), s.starts_with("GHSA-")));
}

fn alerts(entry: Entry, reachability: bool) -> Result<Vec<Alert>> {
    let mut groups = entry.groups;
    let mut vulns = BTreeMap::new();
    for vuln in entry.vulnerabilities {
        ensure!(!vuln.id.is_empty(), "missing OSV id");
        if !groups.iter().any(|g| g.ids.contains(&vuln.id)) {
            groups.push(Group {
                ids: vec![vuln.id.clone()],
                aliases: Vec::new(),
                max_severity: String::new(),
            });
        }
        vulns.insert(vuln.id.clone(), vuln);
    }
    let mut out = Vec::new();
    for group in groups {
        let mut aliases = group.aliases;
        let mut fixes = BTreeSet::new();
        let mut symbols = crate::reachability::Symbols::new();
        ensure!(!group.ids.is_empty(), "empty OSV group");
        let mut ids = Vec::new();
        let mut severity = severity(group.max_severity.parse().ok());
        for id in group.ids {
            let v = vulns.get(&id).context("missing OSV advisory")?;
            if v.withdrawn.is_some() {
                continue;
            }
            if informational(&v.affected) {
                continue;
            }
            severity = severity.max(Severity::parse(&v.database_specific["severity"]));
            ids.push(id);
            aliases.extend(v.aliases.iter().cloned());
            let key = &entry.package.key;
            if reachability && matches!(key.ecosystem.as_str(), "Go" | "crates.io") {
                crate::reachability::symbols(
                    &mut symbols,
                    &v.affected,
                    &key.ecosystem,
                    &key.name,
                    &v.id,
                    &key.version,
                );
            }
            for affected in &v.affected {
                fixes_for(affected, key, &mut fixes)?;
            }
        }
        if ids.is_empty() {
            continue;
        }
        sort_ids(&mut ids);
        for alias in aliases {
            if !alias.is_empty() && !ids.contains(&alias) {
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
    cmd.env("PAIKATA_OSV_OUTPUT", "advisories-v1");
    if let Ok(Some(cache)) = &view {
        crate::deps::tune_go(&mut cmd);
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
            "julia/manifesttoml,ocaml/opam,erlang/rebarlock,dotnet/paketlock,dotnet/projectassetsjson,go/vendormodules,php/composerinstalled,javascript/yarnpnp",
            &ctx.input,
        ]);
    }
    // A partial OSV run with matches exits 1, just like a complete run with matches.
    let mut errors = tempfile::tempfile()?;
    cmd.stderr(errors.try_clone()?);
    let result = tool::json_status::<Output>(&mut cmd, ctx.cli.timeout, &[0, 1, 127]);
    let (unreadable, reason) = stderr(ctx, &mut errors)?;
    let (output, status) = result.map_err(|error| {
        if let Some(reason) = reason
            && reason != Reason::InternalError
            && Reason::classify(&error) != Reason::Timeout
        {
            return anyhow::Error::new(reason);
        }
        error
    })?;
    let mut scan = Scan {
        explicit: matches!(input, Input::Packages(_)) && matches!(view, Ok(Some(_))),
        ..Default::default()
    };
    if view.is_err() {
        scan.problems.insert(Reason::MissingAdvisoryData);
    }
    // OSV-Scanner exits 127 when an extractor fails; with no other error the named files are the gap.
    if let Some(reason) = reason {
        scan.problems.insert(reason);
    } else if status == 127 && unreadable.is_empty() {
        scan.problems.insert(Reason::InternalError);
    }
    for file in unreadable {
        scan.gap(&file, Reason::ExtractionFailed);
    }
    let mut versionless = Vec::new();
    let mut bun_locks = BTreeMap::new();
    let mut uv_locks = BTreeMap::new();
    let mut nuget_locks = BTreeMap::new();
    let mut swift_locks = BTreeMap::new();
    let mut poms = pom::Poms::new(&ctx.input);
    for row in output.results {
        let file = if !matches!(input, Input::Packages(_)) {
            let Some(path) = row.source["path"].as_str().and_then(|path| ctx.file(path)) else {
                scan.problems.insert(Reason::ExtractionFailed);
                continue;
            };
            Some(path)
        } else {
            None
        };
        for entry in row.packages {
            let key = entry.package.key.clone().normalize();
            let purl = entry.package.purl.as_deref();
            // Bun lists workspace members, which are project code, as `workspace:<path>` versions.
            if key.ecosystem == "npm" && key.version.starts_with("workspace:") && file.is_some() {
                continue;
            }
            if matches!(input, Input::Inventory)
                && (key.ecosystem != "npm"
                    || entry.package.commit.is_some()
                    || !purl.is_some_and(|p| p.ends_with("?source=PUBLIC_REGISTRY")))
            {
                scan.needs_source = true;
            }
            if file.is_some()
                && key.version.is_empty()
                && key.ecosystem == "PyPI"
                && entry.package.commit.is_none()
                && purl.and_then(|p| p.strip_prefix("pkg:pypi/")) == Some(&key.name)
                && key.name.len() <= 512
                && key
                    .name
                    .split('-')
                    .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric()))
            {
                if let Some(file) = &file
                    && !(file.rsplit('/').next() == Some("uv.lock")
                        && uv_locks
                            .entry(file.clone())
                            .or_insert_with(|| uv_members(ctx, file))
                            .contains(&key.name))
                {
                    versionless.push((file.clone(), key.name));
                }
                continue;
            }
            // A NuGet lockfile's project references are project code, and the packages it resolves
            // take precedence over the version expressions in the project file beside it.
            if key.ecosystem == "NuGet"
                && let Some(file) = file.as_deref()
                && let name = file.rsplit('/').next().unwrap_or(file)
                && let project = name == "packages.lock.json"
                && (project && key.version.is_empty() || manifests::project(name) && !key.valid())
                && let Some(lock) = std::path::Path::new(file)
                    .with_file_name("packages.lock.json")
                    .to_str()
                    .map(str::to_owned)
                && nuget_locks
                    .entry(lock.clone())
                    .or_insert_with(|| nuget_lock(ctx, &lock))
                    .get(&key.name)
                    == Some(&project)
            {
                continue;
            }
            if key.ecosystem == "npm"
                && let Some(file) = file.as_deref()
                && file.rsplit('/').next() == Some("bun.lock")
                && (key.version.starts_with("link:") && manifests::local(file, &key.version)
                    || key.version.is_empty()
                        && bun_path(
                            file,
                            bun_locks.entry(file.to_owned()).or_insert_with(|| {
                                crate::evidence(
                                    &std::path::Path::new(&ctx.input).join(file),
                                    64 << 20,
                                )
                                .ok()
                                .and_then(|b| String::from_utf8(b).ok())
                            }),
                            &key.name,
                        ))
            {
                continue;
            }
            // A Git dependency pinned to a commit has no registry release for advisories to
            // match. OSV keeps a `mix.lock` `:git` entry's commit but drops a SwiftPM revision's.
            if key.version.is_empty()
                && let Some(file) = file.as_deref()
                && match key.ecosystem.as_str() {
                    "Hex" => entry.package.commit.as_deref().is_some_and(git_commit),
                    "SwiftURL" => swift_locks
                        .entry(file.to_owned())
                        .or_insert_with(|| swift_revisions(ctx, file))
                        .contains(&swift_location(&key.name)),
                    _ => false,
                }
            {
                continue;
            }
            // A Maven dependency whose version a remote parent POM or imported BOM manages.
            if key.version.is_empty()
                && key.ecosystem == "Maven"
                && let Some(file) = file.as_deref()
                && file.rsplit('/').next() == Some("pom.xml")
                && let Some(version) = poms.version(file, &key.name)
                && scan
                    .locked("maven", &key.name, &version, file, true)
                    .is_some()
            {
                continue;
            }
            if !key.valid() {
                // A registry package without a version, such as a Maven dependency managed by a
                // remote parent POM, needs resolution; other shapes aren't supported.
                let reason = if key.version.is_empty() && key.kind().is_some() {
                    Reason::UnresolvedDependency
                } else {
                    Reason::UnsupportedInput
                };
                // Trivy lists Git-sourced npm packages as registry purls; keep the gap for rechecks.
                match &file {
                    Some(file) => scan.gap(file, reason),
                    None => {
                        scan.problems.insert(reason);
                    }
                }
                continue;
            }
            if let Some(path) = &file {
                if key.ecosystem == "crates.io"
                    && std::path::Path::new(path).ends_with("Cargo.lock")
                    && entry
                        .dependency_groups
                        .iter()
                        .any(|g| g == "paikata:crates.io")
                    && key
                        .name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
                    && semver::Version::parse(&key.version).is_ok()
                {
                    scan.supplemental.insert(key.clone());
                }
                if manifests::extra(path) {
                    scan.supplemental.insert(key.clone());
                }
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
                    Err(_) => {
                        scan.problems.insert(Reason::ExtractionFailed);
                    }
                }
            }
        }
    }
    for (file, name) in versionless {
        if !frozen(&file, &name, &scan.files) && !fixture(&file) {
            scan.unresolved_pypi.insert(name);
            scan.gap_files
                .insert((file, Reason::UnresolvedPythonVersion));
        }
    }
    if let Input::Packages(keys) = input
        && scan.problems.is_empty()
        && keys.iter().any(|k| !scan.alerts.contains_key(k))
    {
        scan.problems.insert(Reason::ExtractionFailed);
    }
    Ok(scan)
}

/// Files named by OSV-Scanner's "Error running <plugin> extractor: <path>: <error>" log lines. It
/// prints paths without the leading slash, so each is resolved against the input and kept only if
/// it is a regular file there.
/// Files OSV-Scanner could not extract, and the reason for any other error it logged. A failure
/// attributed to a file is that file's gap, not a failure of the whole run.
fn stderr(ctx: &Context, errors: &mut std::fs::File) -> Result<(BTreeSet<String>, Option<Reason>)> {
    use std::io::{Read, Seek};
    let mut bytes = Vec::new();
    errors.rewind()?;
    errors.take(64 * 1024).read_to_end(&mut bytes)?;
    let text = String::from_utf8_lossy(&bytes);
    let mut files = BTreeSet::new();
    let mut other = String::new();
    for line in text.lines() {
        match extractor_failure(line).and_then(|path| existing(ctx, path)) {
            Some(file) => {
                files.insert(file);
            }
            None => {
                other.push_str(line);
                other.push('\n');
            }
        }
    }
    Ok((files, tool::diagnose_text(&other)))
}

fn existing(ctx: &Context, path: &str) -> Option<String> {
    [format!("/{path}"), path.to_owned()]
        .iter()
        .filter_map(|p| ctx.file(p))
        .find(|rel| {
            std::fs::symlink_metadata(std::path::Path::new(&ctx.input).join(rel))
                .is_ok_and(|m| m.is_file())
        })
}

fn extractor_failure(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("Error running ")?;
    let (_, rest) = rest.split_once(" extractor: ")?;
    Some(rest.split_once(": ")?.0)
}

#[derive(Clone, Copy, PartialEq)]
enum Purpose {
    Source,
    Inventory,
    Upgrade,
}

fn packages(ctx: &Context, keys: &BTreeSet<Package>, purpose: Purpose) -> Result<Scan> {
    let Some(root) = ctx.cli.cached_databases().then(index::root).flatten() else {
        return run(ctx, Input::Packages(keys), Ok(None));
    };
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(ctx.cli.timeout.min(600));
    let matched = native::lookup(&root, keys, purpose, deadline).unwrap_or_default();
    if matched.len() == keys.len() {
        return Ok(Scan {
            alerts: matched,
            explicit: true,
            ..Default::default()
        });
    }
    let pending: BTreeSet<_> = keys
        .iter()
        .filter(|k| !matched.contains_key(*k))
        .cloned()
        .collect();
    let view = index::select(&root, pending.iter());
    let mut scan = match run(ctx, Input::Packages(&pending), view) {
        Ok(scan) => scan,
        Err(error) if !matched.is_empty() => Scan {
            problems: BTreeSet::from([Reason::classify(&error)]),
            ..Default::default()
        },
        Err(error) => return Err(error),
    };
    scan.alerts.extend(matched);
    Ok(scan)
}

fn extract(ctx: &Context, native: Option<Scan>) -> Result<Scan> {
    if let Some(scan) = native
        && std::env::var_os("OSV_SCANNER_BIN").is_none()
    {
        return Ok(scan);
    }
    run(ctx, Input::Inventory, Ok(None))
}

fn scan_source(ctx: &Context, native: Option<Scan>) -> Result<Scan> {
    // A native inventory records unpinned requirements as extraction does, so their gaps carry over.
    let reused = native.is_some() && std::env::var_os("OSV_SCANNER_BIN").is_none();
    if ctx.cli.cached_databases()
        && let Some(root) = index::root()
        && let Ok(inventory) = extract(ctx, native)
        && inventory.problems.is_empty()
        && (inventory.gap_files.is_empty()
            || reused
                && !inventory.needs_source
                && inventory
                    .gap_files
                    .iter()
                    .all(|(_, reason)| *reason == Reason::UnresolvedPythonVersion))
    {
        if inventory.files.is_empty() {
            return Ok(inventory);
        }
        if !inventory.needs_source {
            let keys = inventory.files.keys().cloned().collect();
            let mut matched = packages(ctx, &keys, Purpose::Source)?;
            matched.files = inventory.files;
            matched.supplemental = inventory.supplemental;
            matched.gap_files = inventory.gap_files;
            matched.unresolved_pypi = inventory.unresolved_pypi;
            return Ok(matched);
        }
        let view = index::select(&root, inventory.files.keys());
        let mut matched = run(ctx, Input::Source, view)?;
        if matched.files != inventory.files
            && matched.problems.is_empty()
            && matched.gap_files.is_empty()
        {
            matched.problems.insert(Reason::ExtractionFailed);
        }
        return Ok(matched);
    }
    run(ctx, Input::Source, Ok(None))
}

pub fn source(ctx: &Context, native: Option<Scan>) -> Scan {
    let mut scan = scan_source(ctx, native).unwrap_or_else(|error| Scan {
        problems: BTreeSet::from([Reason::classify(&error)]),
        ..Default::default()
    });
    manifests::collect(ctx, &mut scan);
    scan
}

pub fn verify(ctx: &Context, keys: &BTreeSet<Package>) -> Result<Matches> {
    let scan = packages(ctx, keys, Purpose::Upgrade)?;
    if let Some(reason) = scan.problems.first() {
        return Err((*reason).into());
    }
    Ok(scan.alerts)
}

/// Whether every `bun.lock` entry for `name` that is not a registry version installs a `file:` or
/// `link:` directory inside the repository, like Phoenix's `file:../deps/phoenix`, which
/// OSV-Scanner lists without a version. Registry versions are listed with theirs.
/// uv.lock packages built from a directory inside the repository, such as workspace members.
/// uv omits their version when it is dynamic; they are project code.
fn uv_members(ctx: &Context, file: &str) -> BTreeSet<String> {
    let Some(lock) = crate::evidence(&std::path::Path::new(&ctx.input).join(file), 64 << 20)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|text| toml::from_str::<Value>(&text).ok())
    else {
        return BTreeSet::new();
    };
    lock["package"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| p.get("version").is_none())
        .filter(|p| {
            ["editable", "virtual", "directory"].iter().any(|kind| {
                p["source"][kind].as_str().is_some_and(|path| {
                    !path.starts_with(['/', '~', '\\'])
                        && manifests::local(file, &format!("./{path}"))
                })
            })
        })
        .filter_map(|p| Package::new("pypi", p["name"].as_str()?, "").map(|p| p.name))
        .collect()
}

fn git_commit(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn swift_location(url: &str) -> String {
    let url = url.trim().to_ascii_lowercase();
    let url = url.split_once("://").map_or(url.as_str(), |(_, rest)| rest);
    let url = url
        .strip_prefix("git@")
        .map_or(url.to_owned(), |rest| rest.replacen(':', "/", 1));
    let url = url.trim_end_matches('/');
    url.strip_suffix(".git").unwrap_or(url).to_owned()
}

/// Locations that a `Package.resolved` (v1 to v3) pins to a commit without a release version.
fn swift_revisions(ctx: &Context, file: &str) -> BTreeSet<String> {
    let Some(lock) = crate::evidence(&std::path::Path::new(&ctx.input).join(file), 64 << 20)
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
    else {
        return BTreeSet::new();
    };
    let pins = lock["pins"]
        .as_array()
        .or(lock["object"]["pins"].as_array());
    pins.into_iter()
        .flatten()
        .filter(|p| {
            p["state"]["version"].is_null()
                && p["state"]["revision"].as_str().is_some_and(git_commit)
        })
        .filter_map(|p| p["location"].as_str().or(p["repositoryURL"].as_str()))
        .map(swift_location)
        .collect()
}

#[test]
fn swift_revision_pins_match_osv_names() {
    assert_eq!(
        swift_location("https://github.com/Acme/Term.git/"),
        "github.com/acme/term"
    );
    assert_eq!(
        swift_location("git@github.com:acme/term.git"),
        "github.com/acme/term"
    );
    assert_eq!(
        swift_location("github.com/acme/Term"),
        "github.com/acme/term"
    );
    assert!(git_commit("2f36f54742d3882e69ff009d084e8675b80934bd"));
    assert!(!git_commit("codeedit"));
}

/// Package names in a `packages.lock.json`: `true` for a project reference without a version,
/// `false` for a package resolved to a version in every target framework.
fn nuget_lock(ctx: &Context, file: &str) -> BTreeMap<String, bool> {
    let Some(lock) = crate::evidence(&std::path::Path::new(&ctx.input).join(file), 64 << 20)
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
    else {
        return BTreeMap::new();
    };
    let mut names = BTreeMap::new();
    let mut mixed = BTreeSet::new();
    for (name, entry) in lock["dependencies"]
        .as_object()
        .into_iter()
        .flat_map(|targets| targets.values())
        .filter_map(Value::as_object)
        .flatten()
    {
        let name = name.to_ascii_lowercase();
        let project = match (entry["type"].as_str(), entry["resolved"].as_str()) {
            (Some("Project"), None) => true,
            (Some(_), Some(version)) if !version.is_empty() => false,
            _ => {
                mixed.insert(name);
                continue;
            }
        };
        if *names.entry(name.clone()).or_insert(project) != project {
            mixed.insert(name);
        }
    }
    names.retain(|name, _| !mixed.contains(name));
    names
}

fn bun_path(file: &str, text: &Option<String>, name: &str) -> bool {
    let Some(text) = text else {
        return false;
    };
    let entry = format!("[\"{name}@");
    let mut found = false;
    for (at, _) in text.match_indices(&entry) {
        let spec = &text[at + entry.len()..];
        let Some(spec) = spec.split('"').next() else {
            return false;
        };
        if spec.starts_with(|c: char| c.is_ascii_digit()) {
            continue;
        }
        if !(spec.starts_with("file:") || spec.starts_with("link:"))
            || !manifests::local(file, spec)
        {
            return false;
        }
        found = true;
    }
    found
}

/// Test data and scaffolding templates, which the project never installs. Their manifests and
/// sources are still checked, but one that can't be read, resolved or parsed doesn't leave the
/// scope incomplete. The platform hides findings under the same test data directories, but not
/// templates.
pub(crate) fn fixture(file: &str) -> bool {
    let dirs: Vec<_> = file.split('/').collect();
    let dirs = &dirs[..dirs.len() - 1];
    dirs.iter().any(|d| {
        ["fixture", "fixtures", "__fixtures__", "testdata"]
            .iter()
            .any(|f| d.eq_ignore_ascii_case(f))
    }) || dirs.windows(3).any(|w| {
        w[..2] == ["src", "test"]
            && (w[2] == "projects" || w[2] == "resources" || w[2].starts_with("resources-"))
    }) || dirs
        .iter()
        .skip_while(|d| !d.starts_with("create-"))
        .skip(1)
        .any(|d| *d == "template" || *d == "templates" || d.starts_with("template-"))
}

#[test]
fn excuses_only_test_data_directories() {
    for path in [
        "tests/Fixtures/repo/composer.json",
        "fixture/package.json",
        "a/__fixtures__/x/package-lock.json",
        "pkg/testdata/go.mod",
        "its/src/test/resources/x/a.pom",
        "core/src/test/resources-project-builder/foo/pom.xml",
        "core/src/test/projects/MNG-7648/pom.xml",
        "packages/create-vite/template-lit/package.json",
        "packages/create-next-app/templates/app/js/package.json",
    ] {
        assert!(fixture(path), "{path}");
    }
    for path in [
        "fixtures",
        "fixtures.json",
        "src/fixtures-app/package.json",
        "src/test/java/pom.xml",
        "src/test/pom.xml",
        "src/test/resourcesx/pom.xml",
        "src/main/projects/pom.xml",
        "resources/src/test/package.json",
        "package.json",
        "packages/create-vite/package.json",
        "templates/create-app/package.json",
        "packages/app/template-lit/package.json",
    ] {
        assert!(!fixture(path), "{path}");
    }
}

pub(crate) const EXTRA: &str = "paikata:osv:package";
pub(crate) use manifests::{GAP, component};

pub(crate) fn source_property(prop: &Value) -> Option<(Package, String)> {
    let raw = prop["value"].as_str()?;
    if raw.len() > 4096 {
        return None;
    }
    let (pkg, file): (Package, String) = serde_json::from_str(raw).ok()?;
    (pkg.valid()
        && file.len() <= 1024
        && !file.contains('\\')
        && !file.chars().any(char::is_control)
        && !file.split('/').any(|p| matches!(p, "" | "." | ".."))
        && *prop
            == serde_json::json!({"name":EXTRA,"value":serde_json::json!([pkg,file]).to_string()}))
    .then_some((pkg, file))
}

fn catalog(
    ctx: &Context,
    bom: &Value,
    saved: &[dependency::Link],
    scan: &mut Scan,
) -> Result<BTreeMap<Package, BTreeSet<String>>> {
    let problems = &mut scan.problems;
    let mut files = BTreeMap::<Package, BTreeSet<String>>::new();
    let mut refs = BTreeMap::new();
    let mut flagged = Vec::new();
    let mut versionless_pypi = BTreeMap::new();
    let mut apps = Vec::new();
    for c in list(bom, "components")? {
        let key = c["bom-ref"].as_str();
        if c["type"] == "application" {
            if let (Some(k), Some(name)) = (key, c["name"].as_str().and_then(|s| ctx.file(s))) {
                apps.push((k, name));
            }
            continue;
        }
        let Some((kind, path)) = c["purl"]
            .as_str()
            .and_then(|p| p.strip_prefix("pkg:"))
            .and_then(|p| p.split_once('/'))
        else {
            continue;
        };
        if kind == "cpan" {
            if let Err(error) = cpan::read(ctx, c, &mut scan.cpan) {
                problems.insert(Reason::classify(&error));
            }
            continue;
        }
        let Some(version) = c["version"].as_str().filter(|s| !s.is_empty()) else {
            if c["type"] == "library" {
                if path.contains('@') {
                    flagged.push((key, Reason::ExtractionFailed));
                } else if kind == "pypi" {
                    match key {
                        Some(k) => {
                            let name = path.split(['?', '#']).next().unwrap_or_default();
                            versionless_pypi
                                .insert(k, Package::new("pypi", name, "").map(|p| p.name));
                        }
                        None => {
                            problems.insert(Reason::UnresolvedPythonVersion);
                        }
                    }
                }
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
                flagged.push((key, Reason::UnsupportedInput));
            }
            continue;
        };
        if !pkg.valid() {
            flagged.push((key, Reason::UnsupportedInput));
            continue;
        }
        files.entry(pkg.clone()).or_default();
        if let Some(k) = key {
            refs.insert(k, pkg);
        }
    }
    let mut edges = BTreeMap::new();
    for (key, children) in dependency::links(list(bom, "dependencies")?, saved) {
        edges.insert(key, children?);
    }
    let mut named = BTreeSet::new();
    let refs_flagged: BTreeSet<_> = flagged.iter().filter_map(|f| f.0).collect();
    let mut reached = BTreeMap::<&str, BTreeSet<String>>::new();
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
            if versionless_pypi.contains_key(k) || refs_flagged.contains(k) {
                reached.entry(k).or_default().insert(file.clone());
            }
            if let Some(children) = edges.get(k) {
                queue.extend(children.iter());
            }
        }
    }
    for p in list(&bom["metadata"], "properties")? {
        if p["name"] == manifests::GAP {
            problems.insert(match p["value"].as_str() {
                Some("unresolved_dependency") => Reason::UnresolvedDependency,
                Some("resource_limit") => Reason::ResourceLimit,
                Some("extraction_failed") => Reason::ExtractionFailed,
                _ => Reason::UnsupportedInput,
            });
        }
        if p["name"] == EXTRA {
            let (pkg, file): (Package, String) = serde_json::from_str(required(p, "value")?)?;
            let pkg = pkg.normalize();
            ensure!(pkg.valid(), "invalid package property");
            let file = ctx.file(&file).context("invalid package path")?;
            if (pkg.ecosystem == "crates.io" || manifests::extra(&file) || mirrored(&pkg, &file))
                && files.get(&pkg).is_some_and(BTreeSet::is_empty)
            {
                scan.supplemental.insert(pkg.clone());
            }
            files.entry(pkg).or_default().insert(file);
        }
    }
    let excused =
        |sources: &BTreeSet<String>| !sources.is_empty() && sources.iter().all(|f| fixture(f));
    for (key, reason) in flagged {
        let sources = key.and_then(|k| reached.get(k));
        if !sources.is_some_and(excused) {
            if sources.is_none_or(BTreeSet::is_empty) {
                problems.insert(reason);
            }
            named.extend(
                sources
                    .into_iter()
                    .flatten()
                    .filter(|f| !fixture(f))
                    .map(|f| (f.clone(), reason)),
            );
        }
    }
    for (k, name) in versionless_pypi {
        let sources = reached.remove(k).unwrap_or_default();
        if excused(&sources) {
            continue;
        }
        if sources.is_empty()
            || !sources
                .iter()
                .all(|f| name.as_ref().is_some_and(|n| frozen(f, n, &files)))
        {
            if sources.is_empty() {
                problems.insert(Reason::UnresolvedPythonVersion);
            }
            named.extend(
                sources
                    .into_iter()
                    .map(|f| (f, Reason::UnresolvedPythonVersion)),
            );
        }
    }
    scan.gap_files.extend(named);
    Ok(files)
}

/// Whether a versionless PyPI requirement in `file` is the input to a freeze: an unpinned
/// `base_requirements.txt` beside a `requirements.txt` that pins the same project, like
/// `requirements.in`.
fn frozen(file: &str, name: &str, files: &BTreeMap<Package, BTreeSet<String>>) -> bool {
    let (dir, base) = file.rsplit_once('/').unwrap_or(("", file));
    let sibling = if dir.is_empty() {
        "requirements.txt".to_owned()
    } else {
        format!("{dir}/requirements.txt")
    };
    base != "requirements.txt"
        && base.contains("requirements")
        && base.ends_with(".txt")
        && files.iter().any(|(pkg, paths)| {
            pkg.ecosystem == "PyPI" && pkg.name == name && paths.contains(&sibling)
        })
}

fn supplement(
    bom: &mut Value,
    scan: &Scan,
    files: &BTreeMap<Package, BTreeSet<String>>,
) -> Result<bool> {
    let mut changed = false;
    if !scan.unresolved_pypi.is_empty() {
        let components = bom["components"]
            .as_array_mut()
            .context("missing components")?;
        let mut missing: BTreeSet<_> = scan.unresolved_pypi.iter().map(String::as_str).collect();
        for c in components.iter() {
            if c["type"] == "library"
                && c["version"].as_str().is_none_or(str::is_empty)
                && let Some(name) = c["purl"].as_str().and_then(|p| p.strip_prefix("pkg:pypi/"))
            {
                missing.remove(name);
            }
        }
        for name in missing {
            components
                .push(json!({"type":"library", "name":name, "purl":format!("pkg:pypi/{name}")}));
            changed = true;
        }
    }
    for pkg in &scan.supplemental {
        if files.contains_key(pkg) {
            continue;
        }
        let mut component = manifests::component(pkg)?;
        if scan
            .files
            .get(pkg)
            .is_some_and(|paths| !paths.is_empty() && paths.iter().all(|p| manifests::declared(p)))
        {
            component["properties"] = json!([declared()]);
        }
        bom["components"]
            .as_array_mut()
            .context("missing components")?
            .push(component);
        changed = true;
    }
    for ((name, version), paths) in &scan.cpan {
        bom["components"]
            .as_array_mut()
            .context("missing components")?
            .push(cpan::component(name, version, paths));
        changed = true;
    }
    for component in scan.inventory_only.values() {
        bom["components"]
            .as_array_mut()
            .context("missing components")?
            .push(component.clone());
        changed = true;
    }
    for gap in &scan.gaps {
        if bom["metadata"]["properties"].is_null() {
            bom["metadata"]["properties"] = json!([]);
        }
        bom["metadata"]["properties"]
            .as_array_mut()
            .context("missing inventory properties")?
            .push(json!({"name":manifests::GAP, "value":gap}));
        changed = true;
    }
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

pub fn inventory(
    ctx: &Context,
    bom: &mut Value,
    native: Option<Scan>,
    issues: &mut Vec<crate::scanners::trivy::ConfigurationIssue>,
) -> Result<()> {
    let mut scan = extract(ctx, native).unwrap_or_else(|error| Scan {
        problems: BTreeSet::from([Reason::classify(&error)]),
        ..Default::default()
    });
    manifests::collect(ctx, &mut scan);
    let files = catalog(ctx, bom, &[], &mut scan)?;
    supplement(bom, &scan, &files)?;
    issues.extend(scan.gap_files.iter().map(|(file, reason)| {
        crate::scanners::trivy::ConfigurationIssue::dependency(file, *reason)
    }));
    let gaps = scan.gap_files.iter().map(|(_, reason)| reason);
    if let Some(reason) = scan.problems.iter().chain(gaps).min() {
        return Err((*reason).into());
    }
    Ok(())
}

pub fn lookup(
    ctx: &Context,
    source: Option<Scan>,
    bom: Option<&mut Value>,
    saved: &[dependency::Link],
) -> Scan {
    let native = source.is_some();
    let mut scan = source.unwrap_or_default();
    let pending_source = scan.alerts.len() < scan.files.len();
    if native {
        scan.malware = scan.problems.clone();
        scan.malware_gaps = scan.gap_files.iter().map(|&(_, r)| r).collect();
    }
    if let Some(bom) = bom {
        if let Ok(files) = catalog(ctx, bom, saved, &mut scan) {
            if native {
                scan.supplemental.retain(|pkg| !files.contains_key(pkg));
            }
            if native
                && supplement(bom, &scan, &files)
                    .and_then(|changed| {
                        if changed {
                            bom.sort_all_objects();
                            write_json(&ctx.cli.out.join("sbom.cdx.json"), bom)?;
                        }
                        Ok(())
                    })
                    .is_err()
            {
                scan.sbom_failed = true;
            }
            for (pkg, paths) in files {
                scan.files.entry(pkg).or_default().extend(paths);
            }
        } else {
            scan.problems.insert(Reason::ExtractionFailed);
        }
    }
    let missing: BTreeSet<_> = scan
        .files
        .keys()
        .filter(|k| !scan.alerts.contains_key(*k))
        .cloned()
        .collect();
    if !missing.is_empty() {
        let purpose = if native {
            Purpose::Source
        } else {
            Purpose::Inventory
        };
        match packages(ctx, &missing, purpose) {
            Ok(extra) => {
                scan.problems.extend(extra.problems);
                if !native {
                    scan.explicit = extra.explicit;
                }
                scan.alerts.extend(extra.alerts);
            }
            Err(error) => {
                scan.problems.insert(Reason::classify(&error));
            }
        }
    }
    if native && pending_source {
        scan.malware = scan.problems.clone();
        scan.malware_gaps = scan.gap_files.iter().map(|&(_, r)| r).collect();
    }
    scan
}

pub fn advisory<'a>(primary: &'a str, ids: &'a [String]) -> &'a str {
    if primary.starts_with("MAL-") {
        return primary;
    }
    for prefix in ["CVE-", "GHSA-"] {
        let mut matches = ids.iter().filter(|id| id.starts_with(prefix));
        if let Some(first) = matches.next() {
            return if matches.all(|id| id == first) {
                first
            } else {
                primary
            };
        }
    }
    primary
}

fn equivalent(row: &Finding, alert: &Alert) -> bool {
    if !row.ids.iter().any(|id| {
        (id == &row.rule_id
            || id == &alert.ids[0]
            || id.starts_with("CVE-")
            || id.starts_with("GHSA-"))
            && alert.ids.contains(id)
    }) {
        return false;
    }
    if row.rule_id == alert.ids[0] {
        return true;
    }
    // A group or vendor bulletin can refer to several distinct CVEs.
    let mut cves = row
        .ids
        .iter()
        .chain(&alert.ids)
        .filter(|id| id.starts_with("CVE-"));
    cves.next().is_none_or(|first| cves.all(|id| id == first))
}

impl Finding {
    fn attribution(&self) -> Attribution {
        Attribution {
            fingerprint: Some(self.fingerprint.clone()),
            tool: self.tool.clone(),
            rule_id: self.rule_id.clone(),
            severity: self.severity,
            fixed_version: self.fixed_version.clone(),
        }
    }

    fn corroborate(&mut self, other: &Self) {
        self.attribute(other.attribution());
        self.severity = self.severity.max(other.severity);
        if self.fixed_version.is_none() {
            self.fixed_version.clone_from(&other.fixed_version);
        }
        for id in &other.ids {
            if !self.ids.contains(id) {
                self.ids.push(id.clone());
            }
        }
    }

    fn attribute(&mut self, source: Attribution) {
        if self.sources.is_empty() {
            self.sources.push(self.attribution());
        }
        if !self.sources.contains(&source) {
            self.sources.push(source);
        }
    }
}

fn coalesce(rows: &mut Vec<Finding>, start: usize, redundant: &BTreeSet<usize>) {
    let mut seen = BTreeMap::new();
    let mut next = start;
    for i in start..rows.len() {
        if redundant.contains(&i) {
            continue;
        }
        let row = &mut rows[i];
        if matches!(
            row.scope.split(':').next(),
            Some("deps" | "image" | "malware")
        ) {
            row.issue_id = row.issue();
            let key = (
                row.scope.clone(),
                row.issue_id.clone(),
                row.file.clone(),
                row.line,
            );
            if let Some(&j) = seen.get(&key) {
                let mut other = std::mem::take(row);
                let first: &mut Finding = &mut rows[j];
                let rank = |row: &Finding| {
                    (
                        row.tool != "trivy",
                        row.rule_id != advisory(&row.rule_id, &row.ids),
                    )
                };
                if (rank(&other), &other.rule_id) < (rank(first), &first.rule_id) {
                    std::mem::swap(first, &mut other);
                }
                first.corroborate(&other);
                for source in other.sources {
                    first.attribute(source);
                }
                if let Some(evidence) = other.reachability {
                    first.add_symbols(&evidence.symbols);
                }
                continue;
            }
            seen.insert(key, next);
        }
        rows.swap(next, i);
        next += 1;
    }
    rows.truncate(next);
}

/// Whether Trivy can't locate `pkg` in `path`: a file it doesn't read, or a POM whose version
/// came from the POM mirror.
fn untracked(scan: &Scan, pkg: &Package, path: &str) -> bool {
    manifests::extra(path) || mirrored(pkg, path) && scan.supplemental.contains(pkg)
}

fn mirrored(pkg: &Package, path: &str) -> bool {
    pkg.ecosystem == "Maven" && path.rsplit('/').next() == Some("pom.xml")
}

/// Marks a package that only manifests declare, without a lock.
pub(crate) fn declared() -> Value {
    json!({"name":"paikata:manifest:declared","value":"true"})
}

/// Whether Trivy doesn't read `path`, so a saved inventory lists its packages without a manifest.
pub(crate) fn unlisted(path: &str) -> bool {
    manifests::extra(path)
}

fn check_supplemental(ctx: &Context, scan: &Scan) -> Result<Vec<Finding>> {
    let packages: Vec<_> = scan
        .supplemental
        .iter()
        .filter(|pkg| {
            scan.files
                .get(*pkg)
                .is_some_and(|paths| paths.iter().any(|p| untracked(scan, pkg, p)))
        })
        .collect();
    if packages.is_empty() {
        return Ok(Vec::new());
    }
    let flat = packages
        .iter()
        .map(|pkg| (pkg.kind().unwrap_or_default(), &*pkg.name, &*pkg.version));
    if let Some(findings) = crate::deps::flat(ctx, flat) {
        return Ok(findings);
    }
    let components = packages
        .into_iter()
        .map(manifests::component)
        .collect::<Result<Vec<_>>>()?;
    ctx.cli.fallback("recheck", "supplemental");
    let input = tempfile::Builder::new().suffix(".cdx.json").tempfile()?;
    tool::write_input(
        &input,
        &json!({"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":components}),
    )?;
    crate::deps::recheck(
        ctx,
        input.path().to_str().context(Reason::UnsupportedInput)?,
        "deps",
        None,
    )
}

// Flat libraries get a language label or no target. If Trivy already has
// the same release in a lockfile it emits only the lockfile occurrence.
fn locate_supplemental(scan: &Scan, rows: &mut Vec<Finding>, start: usize) -> Result<()> {
    let extra: BTreeMap<_, _> = scan
        .files
        .iter()
        .filter_map(|(pkg, files)| {
            let paths: Vec<_> = files.iter().filter(|p| untracked(scan, pkg, p)).collect();
            (!paths.is_empty()).then_some((pkg, paths))
        })
        .collect();
    if extra.is_empty() {
        return Ok(());
    }
    let end = rows.len();
    let mut seen = BTreeSet::new();
    for i in start..end {
        let row = &rows[i];
        let (Some(eco), Some(name), Some(version)) =
            (row.ecosystem, &row.package, &row.installed_version)
        else {
            continue;
        };
        let Some(pkg) = Package::new(eco, name, version) else {
            continue;
        };
        let Some(paths) = extra.get(&pkg) else {
            continue;
        };
        let flat = scan.supplemental.contains(&pkg)
            && matches!(
                row.file.as_deref(),
                None | Some("Node.js" | "Ruby" | "Java" | "Python")
            );
        if !flat
            && !row
                .file
                .as_ref()
                .is_some_and(|p| scan.files[&pkg].contains(p) && !untracked(scan, &pkg, p))
        {
            continue;
        }
        if !seen.insert((pkg, row.rule_id.clone())) {
            continue;
        }
        let version = version.clone();
        for (j, &path) in paths.iter().enumerate() {
            let at = if flat && j == 0 {
                i
            } else {
                ensure!(rows.len() - end < 32768, Reason::ResourceLimit);
                rows.push(rows[i].clone());
                rows.len() - 1
            };
            let mut found = std::mem::take(&mut rows[at]);
            found.file = Some(path.clone());
            found.dependency.get_or_insert_default().declared = manifests::declared(path);
            rows[at] = found.identify(&version);
        }
    }
    Ok(())
}

pub fn merge(
    ctx: &Context,
    report: &mut Report,
    start: usize,
    kind: &str,
    native: bool,
    scan: Scan,
) -> Matches {
    if native {
        match check_supplemental(ctx, &scan) {
            Ok(rows) => report.findings.extend(rows),
            Err(error) => {
                report.fail(ctx.scope("deps"), Reason::classify(&error));
                report.fail(ctx.scope("license"), Reason::classify(&error));
            }
        }
    }
    if kind == "deps"
        && let Err(error) = locate_supplemental(&scan, &mut report.findings, start)
    {
        report.fail(ctx.scope("deps"), Reason::classify(&error));
    }
    if native {
        report
            .configuration_issues
            .extend(scan.gap_files.iter().map(|(file, reason)| {
                crate::scanners::trivy::ConfigurationIssue::dependency(file, *reason)
            }));
    }
    if native && (scan.perl || !scan.cpan.is_empty()) {
        report.fail(ctx.scope("malware"), Reason::UnsupportedInput);
    }
    if !scan.cpan.is_empty()
        && let Err(e) = cpan::check(ctx, kind, &scan.cpan, &mut report.findings)
    {
        report.fail(ctx.scope(kind), Reason::classify(&e));
    }
    if scan.sbom_failed {
        report.fail(ctx.scope("sbom"), Reason::InternalError);
    }
    let gaps: BTreeSet<_> = scan.gap_files.iter().map(|&(_, reason)| reason).collect();
    // Only a source scan names the files behind a gap. If no dependency file could be checked,
    // the scope failed rather than skipped a few files.
    let skipped = native && !scan.files.is_empty();
    let mut flag = |scope: &str, global: &BTreeSet<Reason>, gaps: &BTreeSet<Reason>| {
        for &reason in global.union(gaps) {
            if skipped && !global.contains(&reason) {
                report.skip(ctx.scope(scope), reason);
            } else {
                report.fail(ctx.scope(scope), reason);
            }
        }
    };
    flag("malware", &scan.malware, &scan.malware_gaps);
    if !scan.problems.is_empty() || !gaps.is_empty() {
        eprintln!("OSV package coverage: incomplete");
        flag(kind, &scan.problems, &gaps);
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
    let mut redundant = BTreeSet::new();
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
                // A flat SBOM can have a Trivy language label but no OSV file. Enrich
                // each occurrence independently instead of inventing a location.
                Some(map) if file.is_none() => map.values().flatten().copied().collect(),
                Some(map) => map.get(&file).cloned().unwrap_or_default(),
            };
            // Preserve the OSV fingerprint when adding Trivy coverage to an OSV-only input.
            let (existing, flat) = if file.as_deref().is_some_and(manifests::osv_only) {
                (&[][..], Some(existing.as_slice()))
            } else if !native
                && kind == "deps"
                && scan.supplemental.contains(&pkg)
                && file
                    .as_deref()
                    .is_some_and(|p| std::path::Path::new(p).ends_with("Cargo.lock"))
            {
                (
                    existing.as_slice(),
                    index
                        .get(&pkg)
                        .and_then(|by_file| by_file.get(&None))
                        .map(Vec::as_slice),
                )
            } else {
                (existing.as_slice(), None)
            };
            for alert in alerts {
                let id = &alert.ids[0];
                let malware = id.starts_with("MAL-");
                if malware && !native {
                    continue;
                }
                let mut matched = false;
                for &i in existing {
                    let f = &mut rows[i];
                    if !malware && equivalent(f, alert) {
                        f.attribute(Attribution {
                            fingerprint: None,
                            tool: "osv-scanner".into(),
                            rule_id: id.clone(),
                            severity: alert.severity,
                            fixed_version: alert.fixed_version(),
                        });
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
                    dependency: Some(crate::dependency::Dependency {
                        declared: file.as_deref().is_some_and(manifests::declared),
                        ..Default::default()
                    }),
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
                    fixed_version: alert.fixed_version(),
                    package_type: Some(pkg.ecosystem.clone()),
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
                if let Some(flat) = flat {
                    for &i in flat {
                        let other = &rows[i];
                        if !equivalent(other, alert) {
                            continue;
                        }
                        if other.severity != finding.severity
                            || other.fixed_version != finding.fixed_version
                            || other.ids.iter().any(|id| !finding.ids.contains(id))
                        {
                            finding.corroborate(other);
                        }
                        redundant.insert(i);
                    }
                }
                rows.push(finding);
            }
        }
    }
    coalesce(rows, start, &redundant);
    if scan.explicit && scan.problems.is_empty() && scan.gap_files.is_empty() {
        scan.alerts
    } else {
        Matches::new()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn extractor_failures_name_the_file() {
        let log = "Error running python/poetrylock extractor: repo/a/poetry.lock: could not extract: toml: line 1\n\
                   Error running javascript/packagelockjson extractor: repo/b: c/package-lock.json: bad\n\
                   Scanned repo/x\nError running nothing\n";
        assert_eq!(
            log.lines()
                .filter_map(super::extractor_failure)
                .collect::<Vec<_>>(),
            ["repo/a/poetry.lock", "repo/b"]
        );
    }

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
    fn aliases_do_not_bridge_distinct_cves_or_change_the_primary_fingerprint() {
        let cve = "CVE-2019-10744";
        let ghsa = "GHSA-jf85-cpcp-j695";
        let make = |rule: &str, alias: &str| {
            Finding {
                scope: "deps:repo".into(),
                package: Some("lodash".into()),
                installed_version: Some("4.17.10".into()),
                file: Some("package-lock.json".into()),
                ecosystem: Some("npm"),
                tool: "trivy".into(),
                rule_id: rule.into(),
                ids: vec![rule.into(), alias.into()],
                ..Default::default()
            }
            .identify("4.17.10")
        };
        let primary = make(cve, ghsa).fingerprint;
        let mut image = make(cve, ghsa);
        image.scope = "image:other".into();
        assert_eq!(image.issue(), make(cve, ghsa).issue());
        image.installed_version = Some("4.17.9".into());
        assert_ne!(image.issue(), make(cve, ghsa).issue());
        let conflict = make("CVE-2020-8203", ghsa);
        let alert = Alert {
            ids: vec![ghsa.into(), cve.into()],
            severity: Severity::High,
            fixes: BTreeSet::new(),
            symbols: Default::default(),
        };
        assert!(!equivalent(&conflict, &alert));
        for reverse in [true, false] {
            let mut rows = vec![make(cve, ghsa), make(ghsa, cve)];
            if reverse {
                rows.reverse();
            }
            rows.push(make("CVE-2020-8203", ghsa));
            coalesce(&mut rows, 0, &BTreeSet::new());
            assert_eq!(rows.len(), 2);
            assert_eq!(rows[0].fingerprint, primary);
            assert_eq!(rows[0].sources.len(), 2);
            assert_ne!(rows[0].issue_id, rows[1].issue_id);
        }
    }

    #[test]
    fn flat_crate_alias_keeps_stronger_evidence_and_unmatched_advisories() {
        let ctx = crate::fixture();
        let pkg = Package::new("cargo", "example", "1.0.0").unwrap();
        let mut scan = Scan::default();
        scan.supplemental.insert(pkg.clone());
        scan.files
            .insert(pkg.clone(), BTreeSet::from(["Cargo.lock".into()]));
        scan.alerts.insert(
            pkg,
            vec![Alert {
                ids: vec!["RUSTSEC-test".into(), "GHSA-shared".into()],
                severity: Severity::Low,
                fixes: BTreeSet::new(),
                symbols: Default::default(),
            }],
        );
        let mut report = Report::new();
        for id in ["GHSA-shared", "GHSA-unrelated"] {
            report.findings.push(
                Finding {
                    scope: ctx.scope("deps"),
                    package: Some("example".into()),
                    installed_version: Some("1.0.0".into()),
                    ecosystem: Some("cargo"),
                    rule_id: id.into(),
                    ids: vec![id.into()],
                    tool: "trivy".into(),
                    severity: Severity::High,
                    fixed_version: Some("1.0.1".into()),
                    ..Default::default()
                }
                .identify("1.0.0"),
            );
        }
        merge(&ctx, &mut report, 0, "deps", false, scan);
        let [independent, merged] = report.findings.as_slice() else {
            panic!()
        };
        assert_eq!(independent.rule_id, "GHSA-unrelated");
        assert_eq!(merged.file.as_deref(), Some("Cargo.lock"));
        assert_eq!(merged.rule_id, "RUSTSEC-test");
        assert_eq!(merged.sources.len(), 2);
        assert_eq!(merged.severity, Severity::High);
        assert_eq!(merged.fixed_version.as_deref(), Some("1.0.1"));
    }

    #[test]
    fn aliases_preserve_identity_and_never_cross_manifests_or_ecosystems() {
        let ctx = crate::fixture();
        let data = serde_json::from_str(include_str!("../../../fixtures/json/deps.json")).unwrap();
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
        assert_eq!(
            rows[0]
                .sources
                .iter()
                .map(|s| s.tool.as_str())
                .collect::<Vec<_>>(),
            ["trivy", "osv-scanner"]
        );
        assert_eq!(
            rows[0].issue_id,
            "9ce2b5b8daa927f7af94d33bd20daf785d9de2c95c53751dbdba33c5872c160c"
        );
        for row in rows.iter().skip(2) {
            assert_eq!(
                rows[0].issue_id == row.issue_id,
                row.ecosystem == Some("npm")
            );
        }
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
