use super::{Package, Row, TrivyReport, Vulnerability, license};
use crate::{
    Context, Severity,
    image::licensing,
    scanners::providers,
    upgrade::{
        self, Release,
        advisories::{self, Advisory, Detail, Records},
    },
};
use serde::Deserialize;
use serde_json::{Value, json, value::RawValue};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

pub(crate) struct Prepared {
    report: TrivyReport,
    deadline: Instant,
    pub osv: Option<crate::scanners::osv::Scan>,
}

pub(crate) fn prepare(ctx: &Context) -> Option<Prepared> {
    let mut reason = "settings";
    let prepared = prepared(ctx, &mut reason);
    if prepared.is_none() {
        ctx.cli.fallback("packages", reason);
    }
    prepared
}

/// The ecosystem whose advisories cover a lock type. Findings name no ecosystem for CocoaPods.
pub(super) fn ecosystem(kind: &str) -> Option<&'static str> {
    match kind {
        "cocoapods" => Some("cocoapods"),
        _ => upgrade::ecosystem(kind),
    }
}

fn reader(manifest: &str) -> &'static str {
    match manifest {
        "requirements.txt" => "reader_pip",
        "poetry.lock" | "uv.lock" => "reader_python",
        "composer.lock" => "reader_composer",
        "pom.xml" => "reader_maven",
        "gradle.lockfile" => "reader_gradle",
        "Gemfile.lock" => "reader_bundler",
        "pubspec.lock" => "reader_pub",
        "go.mod" => "reader_go",
        "Cargo.lock" => "reader_cargo",
        "Package.resolved" => "reader_swift",
        "mix.lock" => "reader_mix",
        "Podfile.lock" => "reader_cocoapods",
        "bun.lock" => "reader_bun",
        "package-lock.json" => "reader_npm",
        "pnpm-lock.yaml" => "reader_pnpm",
        "yarn.lock" => "reader_yarn",
        _ => "reader",
    }
}

pub(super) const TRIVY_VERSION: &str = "0.77.0";

/// Package records across the tree, before merging. Each reader is also limited to this many.
pub(super) const PACKAGES: usize = 50_000;

fn prepared(ctx: &Context, reason: &mut &'static str) -> Option<Prepared> {
    if !ctx.cli.cached_databases() {
        *reason = "online";
        return None;
    }
    if advisories::custom_settings() {
        return None;
    }
    let root = Path::new(&ctx.input);
    let deadline = Instant::now() + Duration::from_secs(ctx.cli.timeout.min(600));
    let (files, share_osv) = providers::dependency_manifests(root, deadline)
        .map_err(|r| *reason = r)
        .ok()?;
    let mut budget = 16 << 20;
    let mut read = |file: &Path| {
        let path = root.join(file);
        if Instant::now() >= deadline || path.canonicalize().ok()? != path {
            return None;
        }
        let bytes = crate::evidence(&path, budget.min(4 << 20)).ok()?;
        budget -= bytes.len() as u64;
        String::from_utf8(bytes).ok()
    };
    let mut count = 0;
    let mut rows = Vec::new();
    let mut osv = Some(crate::scanners::osv::Scan::default());
    let mut checked = BTreeSet::new();
    let mut crates = BTreeSet::new();
    let mut maven = super::maven::Reader::new(root);
    for file in &files {
        *reason = "limit";
        if Instant::now() >= deadline || count > PACKAGES {
            return None;
        }
        let name = match file.file_name()?.to_str()? {
            "buildscript-gradle.lockfile" => "gradle.lockfile",
            name => name,
        };
        if matches!(
            name,
            "go.sum"
                | "package.json"
                | "pyproject.toml"
                | "composer.json"
                | "Gemfile"
                | "pubspec.yaml"
                | "Cargo.toml"
        ) {
            continue;
        }
        *reason = "local_cache";
        if checked.insert(name) && !isolated(name)? {
            return None;
        }
        *reason = reader(name);
        let target = file.to_str()?;
        let (kind, mut packages) = if name == "Cargo.lock" {
            let cargo = super::cargo::parse(file, &files, &mut read)?;
            if !cargo.shared || target.len() > 1024 {
                osv = None;
            } else if let Some(scan) = &mut osv {
                for (name, version, registry) in &cargo.locked {
                    scan.locked("cargo", name, version, target, *registry)?;
                }
            }
            crates.extend(cargo.manifests);
            ("cargo", cargo.packages)
        } else {
            let limit = PACKAGES;
            if crate::scanners::osv::project(name) {
                // Only OSV-Scanner reads a project file, so it can also take one Rust can't read.
                let entries = read(file)
                    .filter(|_| target.len() <= 1024)
                    .and_then(|text| super::nuget::xml(&text, target, limit, &mut osv));
                match entries {
                    Some((_, entries)) => count += entries,
                    None => osv = None,
                }
                continue;
            }
            let text = if name == "pom.xml" {
                String::new()
            } else {
                read(file)?
            };
            let mut sibling = |name| -> Option<Option<String>> {
                let path = file.with_file_name(name);
                if files
                    .binary_search_by(|p| p.as_os_str().cmp(path.as_os_str()))
                    .is_ok()
                {
                    Some(Some(read(&path)?))
                } else {
                    Some(None)
                }
            };
            let mut include_root = false;
            let (kind, packages, shared) = match name {
                "packages.lock.json" => ("nuget", super::nuget::lock(&text, limit)?, true),
                // OSV's extractor also records the revisions these locks pin.
                "Package.resolved" | "mix.lock" | "Podfile.lock" => {
                    let (kind, mut packages) = match name {
                        "mix.lock" => ("hex", super::mix::parse(&text, limit)?),
                        "Podfile.lock" => ("cocoapods", super::cocoapods::parse(&text, limit)?),
                        _ => ("swift", super::swift::parse(&text, limit)?),
                    };
                    sort(&mut packages);
                    (kind, packages, false)
                }
                "packages.config" | "Directory.Packages.props" => {
                    let (packages, entries) = super::nuget::xml(&text, target, limit, &mut osv)?;
                    count += entries - packages.len();
                    (
                        if name == "packages.config" {
                            "nuget"
                        } else {
                            "packages-props"
                        },
                        packages,
                        true,
                    )
                }
                "pom.xml" => {
                    let (packages, extra) = maven.packages(&root.join(file), limit, &mut read)?;
                    let shared = extra.is_some();
                    let extra = extra.unwrap_or_default();
                    count += extra.len();
                    if let Some(scan) = &mut osv {
                        for (name, version) in extra {
                            scan.locked("maven", &name, &version, target, false)?;
                        }
                    }
                    ("pom", packages, shared)
                }
                "yarn.lock" => {
                    let (packages, shared) = super::node::yarn(
                        &text,
                        sibling("package.json")?.as_deref(),
                        target,
                        limit,
                    )?;
                    ("yarn", packages, shared)
                }
                "composer.lock" => (
                    "composer",
                    super::composer::parse(&text, sibling("composer.json")?.as_deref(), limit)?,
                    true,
                ),
                "poetry.lock" | "uv.lock" => {
                    let uv = name == "uv.lock";
                    let manifest = if uv { None } else { sibling("pyproject.toml")? };
                    let (packages, editable, shared) =
                        super::python::parse(&text, uv, manifest.as_deref(), limit)?;
                    include_root = editable;
                    (if uv { "uv" } else { "poetry" }, packages, shared)
                }
                "Gemfile.lock" => {
                    let (mut packages, shared) = super::bundler::parse(&text, limit)?;
                    sort(&mut packages);
                    ("bundler", packages, shared)
                }
                "go.mod" => {
                    let (packages, shared) = modules(&text, sibling("go.sum")?.as_deref(), limit)?;
                    ("gomod", packages, shared)
                }
                _ => parse(name, &text, limit)?,
            };
            if !shared || target.len() > 1024 {
                osv = None;
            } else if let Some(scan) = &mut osv {
                if name == "requirements.txt" {
                    for line in text.lines() {
                        if let Some(project) = unpinned(line) {
                            scan.versionless(project, target)?;
                        }
                    }
                }
                let eco = ecosystem(kind)?;
                for pkg in packages
                    .iter()
                    .filter(|_| !matches!(name, "packages.config" | "Directory.Packages.props"))
                {
                    if include_root || pkg.relationship.as_deref() != Some("root") {
                        scan.locked(
                            eco,
                            pkg.metadata["Name"].as_str()?,
                            pkg.metadata["Version"].as_str()?,
                            target,
                            false,
                        )?;
                    }
                }
            }
            // Trivy writes no application for a lock without packages.
            if packages.is_empty() {
                continue;
            }
            (kind, packages)
        };
        if kind == "gomod" {
            let sum = file.with_file_name("go.sum");
            if files
                .binary_search_by(|p| p.as_os_str().cmp(sum.as_os_str()))
                .is_ok()
            {
                digests(&mut packages, &read(&sum)?)?;
            }
        }
        count += packages
            .iter()
            .map(|pkg| {
                pkg.metadata
                    .get("Locations")
                    .and_then(Value::as_array)
                    .map_or(1, Vec::len)
            })
            .sum::<usize>();
        rows.push(Row {
            target: target.into(),
            package_type: Some(kind.into()),
            class: Some("lang-pkgs".into()),
            packages: Some(packages),
            vulnerabilities: None,
            licenses: None,
        });
    }
    *reason = "limit";
    if count > PACKAGES {
        return None;
    }
    // Trivy ignores a manifest outside every lock's workspace. OSV's review of it must not.
    if files
        .iter()
        .any(|file| file.ends_with("Cargo.toml") && !crates.contains(file))
    {
        osv = None;
    }
    Some(Prepared {
        deadline,
        osv: if share_osv { osv } else { None },
        report: TrivyReport {
            schema_version: 2,
            results: Some(rows),
            metadata: BTreeMap::from([
                ("ArtifactName".into(), json!(ctx.input)),
                ("ArtifactType".into(), json!("filesystem")),
                ("Trivy".into(), json!({"Version":TRIVY_VERSION})),
            ]),
        },
    })
}

/// The report from native matching, or the fallback reason.
pub(super) fn source(
    ctx: &Context,
    mut input: Prepared,
    check: bool,
) -> Result<(TrivyReport, Option<advisories::Snapshot>), &'static str> {
    let rows = input.report.results.as_mut().ok_or("advisories")?;
    for row in rows.iter() {
        licenses(row.packages.as_deref().ok_or("advisories")?).ok_or("license")?;
    }
    let snapshot = if check {
        Some(detect(ctx, rows, input.deadline).ok_or("advisories")?)
    } else {
        None
    };
    Ok((input.report, snapshot))
}

// Trivy supplements these manifests with licences and edges from local installations.
fn isolated(file: &str) -> Option<bool> {
    let home = || {
        env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    let absent = |p: &Path| p.try_exists().ok().map(|exists| !exists);
    match file {
        "packages.lock.json" | "packages.config" => Some(
            env::var_os("NUGET_PACKAGES").is_none() && absent(&home()?.join(".nuget/packages"))?,
        ),
        "go.mod" => Some(env::var_os("GOPATH").is_none() && absent(&home()?.join("go/pkg/mod"))?),
        "pubspec.lock" => Some(
            env::var_os("PUB_CACHE").is_none()
                && absent(&home()?.join(".pub_cache"))?
                && absent(&home()?.join(".pub-cache"))?,
        ),
        "pom.xml" => Some(env::var_os("MAVEN_HOME").is_none() && absent(&home()?.join(".m2"))?),
        "gradle.lockfile" => Some(
            env::var_os("GRADLE_USER_HOME").is_none() && absent(&home()?.join(".gradle/caches"))?,
        ),
        "requirements.txt" => {
            if env::var_os("VIRTUAL_ENV").is_some() {
                return None;
            }
            let path = env::var_os("PATH")?;
            for bin in env::split_paths(&path) {
                if !absent(&bin.join("python3"))? {
                    if bin != Path::new("/usr/bin") {
                        return None;
                    }
                    break;
                }
            }
            if !absent(Path::new("/lib/site-packages"))? {
                return None;
            }
            for (i, entry) in fs::read_dir("/usr/lib").ok()?.enumerate() {
                let entry = entry.ok()?;
                if i >= 4096
                    || (entry.file_name().to_str()?.starts_with("python")
                        && entry.file_type().ok()?.is_dir()
                        && !absent(&entry.path().join("site-packages"))?)
                {
                    return None;
                }
            }
            Some(true)
        }
        _ => Some(true),
    }
}

pub(super) fn package(
    eco: &'static str,
    name: &str,
    version: &str,
    relation: Option<&str>,
    deps: Vec<String>,
) -> Option<Package> {
    if version.is_empty() {
        if relation != Some("root") {
            return None;
        }
    } else {
        advisories::key(&Release::installed(eco, name, version)?)?;
    }
    Some(package_metadata(eco, name, version, relation, deps))
}

pub(super) fn gem(
    name: &str,
    version: &str,
    relation: Option<&str>,
    deps: Vec<String>,
) -> Option<(Package, bool)> {
    // OSV's own extraction must read a prerelease spelling.
    let stable = !version.bytes().any(|b| b.is_ascii_alphabetic());
    Some((package("gem", name, version, relation, deps)?, stable))
}

pub(super) fn package_url(eco: &str, name: &str, version: &str) -> String {
    if eco == "cocoapods" {
        // A subspec such as `Demo/Core` goes after the version.
        let name = name.replace('+', "%2B");
        let (pod, subspec) = name.split_once('/').unwrap_or((&name, ""));
        let mark = if subspec.is_empty() { "" } else { "#" };
        return format!("pkg:cocoapods/{pod}@{version}{mark}{subspec}");
    }
    let mut purl = format!(
        "pkg:{eco}/{}",
        match eco {
            "pypi" => name.to_ascii_lowercase().replace('_', "-"),
            "maven" => name.replace(':', "/"),
            "cargo" | "nuget" | "gem" | "pub" | "swift" => name.to_owned(),
            _ => name.to_ascii_lowercase().replace('@', "%40"),
        }
    );
    if !version.is_empty() {
        purl.push('@');
        if matches!(eco, "cargo" | "pub" | "swift" | "hex" | "golang") && version.contains('+') {
            purl.push_str(&version.replace('+', "%2B"));
        } else {
            purl.push_str(version);
        }
    }
    purl
}

pub(super) fn package_metadata(
    eco: &str,
    name: &str,
    version: &str,
    relation: Option<&str>,
    deps: Vec<String>,
) -> Package {
    let purl = package_url(eco, name, version);
    let id = match eco {
        "pypi" => None,
        _ if version.is_empty() => Some(name.to_string()),
        "maven" => Some(format!("{name}:{version}")),
        _ => Some(format!("{name}@{version}")),
    };
    let mut metadata = BTreeMap::from([
        ("Name".into(), json!(name)),
        ("Identifier".into(), json!({"PURL":purl,"UID":purl})),
    ]);
    if !version.is_empty() {
        metadata.insert("Version".into(), json!(version));
    }
    if !deps.is_empty() {
        metadata.insert("DependsOn".into(), json!(deps));
    }
    if relation == Some("indirect") {
        metadata.insert("Indirect".into(), json!(true));
    }
    Package {
        id,
        relationship: relation.map(String::from),
        metadata,
    }
}

pub(super) fn xml(text: &str) -> Option<roxmltree::Document<'_>> {
    use roxmltree::{Document, ParsingOptions};
    if text.len() > 1 << 20 || text.contains("<!DOCTYPE") {
        return None;
    }
    if let Some(decl) = text.trim_start_matches('\u{feff}').strip_prefix("<?xml") {
        let decl = decl.split_once("?>")?.0;
        if decl.contains("encoding") && !decl.to_ascii_lowercase().contains("encoding=\"utf-8\"") {
            return None;
        }
    }
    Document::parse_with_options(
        text,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 100_000,
        },
    )
    .ok()
}

/// A `requirements.txt` line naming a project without a version, as OSV-Scanner normalizes it.
fn unpinned(line: &str) -> Option<&str> {
    let line = line.trim_matches(' ');
    (line.len() <= 512
        && line
            .split(['-', '_', '.'])
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric())))
    .then_some(line)
}

/// The name and version Trivy reads from a `requirements.txt` line. The outer None leaves the file
/// to Trivy.
#[allow(clippy::option_option)]
fn pinned(line: &str) -> Option<Option<(String, String)>> {
    let mut text = line.replace([' ', '\\'], "");
    for marker in ["#", ";", "--"] {
        if let Some(at) = text.find(marker) {
            text.truncate(at);
            text.truncate(text.trim_end().len());
        }
    }
    if !text.is_ascii() {
        return None;
    }
    if text.contains(['[', ']']) {
        match (text.split_once('['), text.matches(['[', ']']).count()) {
            (Some((name, rest)), 2) if rest.contains(']') => {
                let rest = &rest[rest.find(']')? + 1..];
                text = format!("{name}{rest}");
            }
            // Trivy skips a line with unbalanced brackets.
            _ => return Some(None),
        }
    }
    let end = text
        .find(|c: char| !c.is_ascii_alphanumeric() && !"._-".contains(c))
        .unwrap_or(text.len());
    let (name, specs) = text.split_at(end);
    let version = specs.split(',').find_map(|spec| spec.strip_prefix("=="));
    Some(match version {
        Some(version) if !name.is_empty() => {
            // Trivy skips a wildcard, which isn't a version.
            if version.contains('*') {
                return Some(None);
            }
            // A name of another form or an invalid version needs Trivy.
            (plain(name) && plain(&version.replace(['+', '!'], ""))).then_some(())?;
            Some((name.into(), version.into()))
        }
        _ => None,
    })
}

pub(super) fn plain(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 512
        && !matches!(name, "." | "..")
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

fn parse(file: &str, text: &str, limit: usize) -> Option<(&'static str, Vec<Package>, bool)> {
    let (kind, mut packages, shared) = match file {
        "bun.lock" => ("bun", super::bun::parse(text, limit)?, false),
        "package-lock.json" => {
            let (packages, registry) = npm(text, limit)?;
            ("npm", packages, registry)
        }
        "pnpm-lock.yaml" => {
            let (packages, shared) = super::node::pnpm(text, limit)?;
            ("pnpm", packages, shared)
        }
        "pubspec.lock" => {
            let (packages, shared) = super::dart::parse(text, limit)?;
            ("pub", packages, shared)
        }
        "requirements.txt" | "gradle.lockfile" => {
            let pip = file == "requirements.txt";
            let mut shared = true;
            let mut rows = Vec::new();
            let mut seen = BTreeSet::new();
            for (i, line) in text.lines().enumerate() {
                if line.len() > 8192 {
                    return None;
                }
                let line = line.trim_matches(' ');
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if !pip
                    && line
                        .strip_prefix("empty=")
                        .is_some_and(|s| s.is_empty() || s.split(',').all(plain))
                {
                    continue;
                }
                if rows.len() == limit {
                    return None;
                }
                // Trivy skips an unpinned requirement; OSV-Scanner's reader leaves a coverage gap.
                if pip && let Some(name) = unpinned(line) {
                    shared &= seen.insert(name.to_ascii_lowercase().replace('_', "-"));
                    continue;
                }
                let mut pkg = if pip {
                    let Some((name, version)) = pinned(line)? else {
                        shared = false;
                        continue;
                    };
                    if !seen.insert(name.to_ascii_lowercase().replace('_', "-")) {
                        return None;
                    }
                    // Scalibr rejects leading/trailing separators and collapses runs unlike Trivy.
                    shared &= !line.contains(['[', ',', ';', '#', '\\'])
                        && !line.contains("--")
                        && line
                            .split("==")
                            .all(|side| !side.trim_matches(' ').contains(' '))
                        && name.split(['.', '_', '-']).all(|part| !part.is_empty());
                    package("pypi", &name, &version, None, vec![])?
                } else {
                    let (coord, configs) = line.split_once('=')?;
                    let (name, version) = coord.rsplit_once(':')?;
                    let (group, artifact) = name.split_once(':')?;
                    if !plain(group)
                        || !plain(artifact)
                        || !configs.split(',').all(plain)
                        || !seen.insert(name.to_owned())
                    {
                        return None;
                    }
                    // Scalibr prepends the lowercased PURL namespace to mixed-case group IDs.
                    shared &= !group.bytes().any(|b| b.is_ascii_uppercase());
                    let mut pkg = package("maven", name, version, None, vec![])?;
                    if configs.split(',').all(|c| c.starts_with("test")) {
                        pkg.metadata.insert("Dev".into(), json!(true));
                    }
                    pkg
                };
                pkg.metadata
                    .insert("Locations".into(), json!([{"StartLine":i+1,"EndLine":i+1}]));
                rows.push(pkg);
            }
            (if pip { "pip" } else { "gradle" }, rows, shared)
        }
        _ => return None,
    };
    if packages.len() > limit {
        return None;
    }
    sort(&mut packages);
    Some((kind, packages, shared))
}

pub(super) fn walk(graph: &[BTreeSet<usize>], mut todo: Vec<usize>) -> BTreeSet<usize> {
    let mut seen = BTreeSet::new();
    while let Some(i) = todo.pop() {
        if seen.insert(i) {
            todo.extend(graph[i].iter().copied());
        }
    }
    seen
}

pub(super) fn rooted(graph: &[BTreeSet<usize>], direct: &BTreeSet<usize>) -> Option<()> {
    let mut top = vec![true; graph.len()];
    for &child in graph.iter().flatten() {
        top[child] = false;
    }
    let starts = (0..graph.len()).filter(|i| top[*i] || direct.contains(i));
    if walk(graph, starts.collect()).len() != graph.len() {
        return None;
    }
    Some(())
}

pub(super) fn sort(packages: &mut [Package]) {
    fn order(pkg: &Package) -> (u8, &str, &str, Option<&str>) {
        let role = match pkg.relationship.as_deref() {
            Some("root") => 0,
            Some("workspace") => 1,
            Some("direct") => 2,
            _ => 3,
        };
        (
            role,
            pkg.metadata["Name"].as_str().unwrap_or_default(),
            pkg.metadata
                .get("Version")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            pkg.id.as_deref(),
        )
    }
    packages.sort_by(|a, b| order(a).cmp(&order(b)));
}

fn digests(packages: &mut [Package], text: &str) -> Option<()> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let mut modules = BTreeMap::new();
    for (i, line) in text.lines().enumerate() {
        if i >= 50_000 || !line.is_ascii() || line.len() > 8192 {
            return None;
        }
        let mut fields = line.split_ascii_whitespace();
        let (name, version, hash) = (fields.next()?, fields.next()?, fields.next()?);
        if fields.next().is_some() {
            return None;
        }
        if version.ends_with("/go.mod") {
            continue;
        }
        if modules.insert((name, version), hash).is_some() {
            return None;
        }
    }
    for pkg in packages {
        if pkg.relationship.as_deref() == Some("root") {
            continue;
        }
        let key = (
            pkg.metadata["Name"].as_str()?,
            pkg.metadata["Version"].as_str()?,
        );
        let Some(hash) = modules.get(&key) else {
            continue;
        };
        let bytes: [u8; 32] = STANDARD
            .decode(hash.strip_prefix("h1:")?)
            .ok()?
            .try_into()
            .ok()?;
        let digest = format!(
            "sha256:{:x}",
            sha2::digest::Output::<sha2::Sha256>::from(bytes)
        );
        pkg.metadata.insert(
            "Digests".into(),
            json!([{"Digest":digest,"Source":"go-module-h1"}]),
        );
    }
    Some(())
}

pub(super) fn module_name(name: &str) -> bool {
    name.len() <= 512
        && (name.contains('/') || name.contains('.'))
        && name
            .split('/')
            .all(|s| plain(s) && !s.starts_with('.') && !s.ends_with('.'))
}

fn go_version(version: &str) -> Option<semver::Version> {
    semver::Version::parse(version.strip_prefix('v')?).ok()
}

/// A module path and version `go.mod` can require together, and the package Trivy reports.
fn module(name: &str, version: &str, relation: &str) -> Option<Package> {
    let major = go_version(version)?.major.to_string();
    // Go marks a module past v1 without a `/vN` path this way.
    let incompatible = version.ends_with("+incompatible");
    let suffix = name
        .rsplit('/')
        .next()?
        .strip_prefix('v')
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit() || b == b'.'));
    if !module_name(name)
        || version.contains('+') && !incompatible
        || if name.starts_with("gopkg.in/") {
            incompatible || name.rsplit_once(".v")?.1 != major
        } else {
            match suffix {
                Some(n) => n != major || matches!(n, "0" | "1") || incompatible,
                None => matches!(&*major, "0" | "1") == incompatible,
            }
        }
    {
        return None;
    }
    package("golang", name, version, Some(relation), vec![])
}

/// Every module `go.sum` lists at its highest version, for a Go release whose `go.mod` can leave
/// indirect ones out.
fn summed(text: &str) -> Option<BTreeMap<&str, &str>> {
    let mut latest = BTreeMap::<&str, (semver::Version, &str)>::new();
    for line in text.lines() {
        let mut fields = line.split_ascii_whitespace();
        let (Some(name), Some(version)) = (fields.next(), fields.next()) else {
            continue;
        };
        let version = version.strip_suffix("/go.mod").unwrap_or(version);
        let parsed = go_version(version)?;
        if latest
            .get(name)
            .is_none_or(|(old, _)| parsed.cmp_precedence(old).is_gt())
        {
            latest.insert(name, (parsed, version));
        }
    }
    Some(latest.into_iter().map(|(name, (_, v))| (name, v)).collect())
}

/// The modules, and whether OSV-Scanner reads the same ones.
fn modules(text: &str, sum: Option<&str>, limit: usize) -> Option<(Vec<Package>, bool)> {
    if !text.is_ascii() || limit == 0 {
        return None;
    }
    let mut root = None;
    let mut go = None;
    let mut toolchain = false;
    let mut block = None;
    let mut shared = true;
    let mut required = BTreeMap::new();
    let mut replaced = Vec::new();
    for line in text.lines() {
        let (code, comment) = line.split_once("//").unwrap_or((line, ""));
        if code.contains(['"', '`', '\\']) || code.contains("/*") {
            return None;
        }
        let mut words: Vec<_> = code.split_ascii_whitespace().collect();
        if words.is_empty() {
            continue;
        }
        if block.is_some() && words == [")"] {
            block = None;
            continue;
        }
        let verb = match block {
            Some(verb) => verb,
            None => words.remove(0),
        };
        if block.is_none() && words == ["("] {
            if !matches!(
                verb,
                "require" | "exclude" | "replace" | "retract" | "tool" | "ignore"
            ) {
                return None;
            }
            block = Some(verb);
            continue;
        }
        if verb != "retract" && code.contains(['(', ')', '[', ']', '{', '}', ',']) {
            return None;
        }
        // OSV-Scanner also reads the toolchain and replacements.
        shared &= matches!(verb, "module" | "go" | "require");
        match (verb, &words[..]) {
            ("module", [name]) if root.is_none() => {
                if !(module_name(name) || plain(name)) {
                    return None;
                }
                root = Some(*name);
            }
            ("go", [version]) if go.is_none() => {
                let minor = version.strip_prefix("1.")?;
                let (minor, patch) = minor.split_once('.').unwrap_or((minor, "0"));
                for part in [minor, patch] {
                    if part.is_empty()
                        || !part.bytes().all(|b| b.is_ascii_digit())
                        || part.len() > 1 && part.starts_with('0')
                    {
                        return None;
                    }
                }
                go = Some(minor.parse::<u32>().ok()?);
            }
            ("toolchain", [name]) if !toolchain => {
                (name.starts_with("go1.") && plain(name)).then_some(())?;
                toolchain = true;
            }
            ("require", [name, version]) => {
                let mut words = comment.split_ascii_whitespace();
                let indirect = matches!(
                    (words.next(), words.next()),
                    (Some("indirect"), None) | (Some("indirect;"), Some(_))
                );
                let relation = if indirect { "indirect" } else { "direct" };
                let pkg = module(name, version, relation)?;
                if required.len() >= limit || required.insert(*name, pkg).is_some() {
                    return None;
                }
            }
            ("exclude", [name, version]) => {
                module(name, version, "direct")?;
            }
            ("replace", [name, "=>", new @ ..]) => replaced.push((*name, None, new.to_vec())),
            ("replace", [name, version, "=>", new @ ..]) => {
                module(name, version, "direct")?;
                replaced.push((*name, Some(*version), new.to_vec()));
            }
            ("retract", [_, ..]) => {
                let list = code.trim().strip_prefix("retract").unwrap_or(code).trim();
                let range = list.strip_prefix('[').and_then(|s| s.strip_suffix(']'));
                let versions: Vec<_> = match range {
                    Some(range) => range.split(',').map(str::trim).collect(),
                    None => vec![list],
                };
                if range.is_some() && versions.len() != 2
                    || versions.iter().any(|v| go_version(v).is_none())
                {
                    return None;
                }
            }
            ("tool" | "ignore", [path]) if path.split('/').all(plain) => {}
            _ => return None,
        }
    }
    if root.is_none() && block.is_none() && required.is_empty() {
        return Some((vec![], false));
    }
    let root = root.filter(|_| block.is_none())?;
    if required.contains_key(root) {
        return None;
    }
    // A missing directive means Go 1.16. Before 1.17, `go.mod` could leave out indirect modules.
    let partial = go.unwrap_or(16) < 17;
    if partial {
        required.retain(|_, pkg| pkg.relationship.as_deref() == Some("direct"));
        shared = false;
    }
    for (name, version, new) in replaced {
        if new.len() != 1 && new.len() != 2 {
            return None;
        }
        let local = new.len() == 1;
        if local
            != (matches!(new[0], "." | "..")
                || ["/", "./", "../"].iter().any(|p| new[0].starts_with(p)))
        {
            return None;
        }
        let Some(old) = required.get(name) else {
            continue;
        };
        if version.is_some_and(|v| old.metadata["Version"] != v) {
            continue;
        }
        let relation = old.relationship.clone()?;
        required.remove(name);
        // Trivy leaves out a module replaced by a local folder.
        if !local {
            go_version(new[1])?;
            if !module_name(new[0]) || new[0] == root {
                return None;
            }
            let pkg = package("golang", new[0], new[1], Some(&relation), vec![])?;
            required.insert(new[0], pkg);
        }
    }
    if partial && let Some(sum) = sum {
        for (name, version) in summed(sum)? {
            if name != root && !required.contains_key(name) {
                let pkg = package("golang", name, version, Some("indirect"), vec![])?;
                required.insert(name, pkg);
            }
        }
    }
    if required.len() >= limit {
        return None;
    }
    let mut rows: Vec<_> = required.into_values().collect();
    let mut children = rows
        .iter()
        .map(|pkg| pkg.id.clone())
        .collect::<Option<Vec<_>>>()?;
    children.sort();
    rows.push(package("golang", root, "", Some("root"), children)?);
    sort(&mut rows);
    Some((rows, shared))
}

/// Trivy's JSON decoder rejects a repeated key anywhere in a lock, even in a field nothing reads.
pub(super) fn distinct(text: &str) -> Option<()> {
    struct Key<'a>(std::borrow::Cow<'a, str>);
    impl<'de> Deserialize<'de> for Key<'de> {
        fn deserialize<D: serde::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
            #[derive(Deserialize)]
            struct Text<'a>(#[serde(borrow)] std::borrow::Cow<'a, str>);
            Text::deserialize(input).map(|text| Self(text.0))
        }
    }
    struct Distinct;
    impl<'de> Deserialize<'de> for Distinct {
        fn deserialize<D: serde::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
            input.deserialize_any(Self)
        }
    }
    impl<'de> serde::de::Visitor<'de> for Distinct {
        type Value = Self;
        fn expecting(&self, out: &mut std::fmt::Formatter) -> std::fmt::Result {
            out.write_str("JSON without repeated keys")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self, A::Error> {
            let mut keys = std::collections::HashSet::new();
            while let Some((key, Self)) = map.next_entry::<Key, Self>()? {
                if !keys.insert(key.0) {
                    return Err(serde::de::Error::custom("repeated key"));
                }
            }
            Ok(self)
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self, A::Error> {
            while seq.next_element::<Self>()?.is_some() {}
            Ok(self)
        }
        fn visit_str<E>(self, _: &str) -> Result<Self, E> {
            Ok(self)
        }
        fn visit_bool<E>(self, _: bool) -> Result<Self, E> {
            Ok(self)
        }
        fn visit_u64<E>(self, _: u64) -> Result<Self, E> {
            Ok(self)
        }
        fn visit_i64<E>(self, _: i64) -> Result<Self, E> {
            Ok(self)
        }
        fn visit_f64<E>(self, _: f64) -> Result<Self, E> {
            Ok(self)
        }
        fn visit_unit<E>(self) -> Result<Self, E> {
            Ok(self)
        }
    }
    serde_json::from_str::<Distinct>(text).ok().map(|_| ())
}

pub(super) fn unique<'de, D, K, V>(input: D) -> Result<BTreeMap<K, V>, D::Error>
where
    D: serde::Deserializer<'de>,
    K: Deserialize<'de> + Ord,
    V: Deserialize<'de>,
{
    struct Entries<K, V>(std::marker::PhantomData<(K, V)>);
    impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> serde::de::Visitor<'de>
        for Entries<K, V>
    {
        type Value = BTreeMap<K, V>;
        fn expecting(&self, out: &mut std::fmt::Formatter) -> std::fmt::Result {
            out.write_str("unique lockfile keys")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> Result<Self::Value, A::Error> {
            let mut rows = BTreeMap::new();
            while let Some((key, value)) = map.next_entry()? {
                if rows.len() > PACKAGES || rows.insert(key, value).is_some() {
                    return Err(serde::de::Error::custom("ambiguous or oversized lockfile"));
                }
            }
            Ok(rows)
        }
    }
    input.deserialize_map(Entries(std::marker::PhantomData))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Lock<'a> {
    lockfile_version: u8,
    #[serde(borrow)]
    packages: Option<Installations<'a>>,
    #[serde(default, borrow, deserialize_with = "unique")]
    dependencies: BTreeMap<&'a str, &'a RawValue>,
    #[serde(rename = "name")]
    _name: Option<String>,
    #[serde(rename = "version")]
    _version: Option<String>,
    #[serde(rename = "requires")]
    _requires: Option<bool>,
}

#[derive(Deserialize)]
struct Installations<'a>(
    #[serde(borrow, deserialize_with = "unique")] BTreeMap<&'a str, &'a RawValue>,
);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Legacy<'a> {
    version: String,
    #[serde(default)]
    dev: bool,
    #[serde(default, deserialize_with = "unique")]
    requires: BTreeMap<String, String>,
    #[serde(default, borrow, deserialize_with = "unique")]
    dependencies: BTreeMap<&'a str, &'a RawValue>,
    resolved: Option<String>,
    #[serde(rename = "integrity")]
    _integrity: Option<serde::de::IgnoredAny>,
    #[serde(rename = "optional")]
    _optional: Option<bool>,
    #[serde(rename = "peer")]
    _peer: Option<bool>,
    #[serde(default)]
    extraneous: bool,
    #[serde(rename = "bundled")]
    _bundled: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerMeta {
    #[serde(rename = "optional")]
    _optional: Option<bool>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct Entry {
    name: Option<String>,
    version: String,
    #[serde(deserialize_with = "unique")]
    dependencies: BTreeMap<String, String>,
    #[serde(deserialize_with = "unique")]
    dev_dependencies: BTreeMap<String, String>,
    #[serde(deserialize_with = "unique")]
    optional_dependencies: BTreeMap<String, String>,
    #[serde(deserialize_with = "unique")]
    peer_dependencies: BTreeMap<String, String>,
    // OSV-Scanner can't read a lock where this has another shape.
    #[serde(rename = "peerDependenciesMeta")]
    _peer_meta: Option<BTreeMap<String, PeerMeta>>,
    #[serde(rename = "os")]
    _os: Option<serde::de::IgnoredAny>,
    #[serde(rename = "cpu")]
    _cpu: Option<serde::de::IgnoredAny>,
    #[serde(rename = "libc")]
    _libc: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    link: bool,
    #[serde(default)]
    extraneous: bool,
    // Neither reference tool uses bundling, or a dependency's own workspaces.
    #[serde(rename = "inBundle")]
    _in_bundle: Option<bool>,
    #[serde(rename = "bundleDependencies")]
    _bundle_dependencies: Option<serde::de::IgnoredAny>,
    #[serde(rename = "bundledDependencies")]
    _bundled_dependencies: Option<serde::de::IgnoredAny>,
    workspaces: Option<Value>,
    #[serde(rename = "hasInstallScript")]
    _has_install_script: Option<bool>,
    #[serde(rename = "deprecated")]
    _deprecated: Option<String>,
    #[serde(rename = "optional")]
    _optional: Option<bool>,
    #[serde(rename = "peer")]
    _peer: Option<bool>,
    #[serde(rename = "devOptional")]
    _dev_optional: Option<bool>,
    dev: bool,
    license: Option<Box<RawValue>>,
    resolved: Option<String>,
    #[serde(rename = "integrity")]
    _integrity: Option<serde::de::IgnoredAny>,
    #[serde(rename = "engines")]
    _engines: Option<serde::de::IgnoredAny>,
    #[serde(rename = "funding")]
    _funding: Option<serde::de::IgnoredAny>,
    #[serde(rename = "bin")]
    _bin: Option<serde::de::IgnoredAny>,
}

fn licenses(packages: &[Package]) -> Option<Vec<Value>> {
    let mut results = Vec::new();
    for p in packages {
        let Some(licenses) = p.metadata.get("Licenses") else {
            continue;
        };
        license::choices(licenses)?;
        for name in licenses.as_array()? {
            results.push(licensing::result(
                p.metadata["Name"].as_str()?,
                name.as_str()?,
            )?);
        }
    }
    Some(results)
}

impl Entry {
    fn parse(raw: &RawValue) -> Option<Self> {
        let mut entry: Self = serde_json::from_str(raw.get()).ok()?;
        entry.dependencies.append(&mut entry.optional_dependencies);
        Some(entry)
    }
}

/// Moves each folder npm links into `node_modules` to its link, as Trivy does, and adds linked
/// workspaces to the root's dependencies.
fn linked<'a>(
    installed: BTreeMap<String, (&'a RawValue, Entry)>,
    root: &mut Entry,
) -> Option<BTreeMap<String, (&'a RawValue, Entry)>> {
    let links: BTreeMap<_, _> = installed
        .iter()
        .filter(|(_, (_, entry))| entry.link)
        .map(|(path, (_, entry))| {
            let target = entry.resolved.clone().filter(|t| !t.is_empty())?;
            (path.starts_with("node_modules/") && !target.starts_with("node_modules"))
                .then(|| (target, path.clone()))
        })
        .collect::<Option<_>>()?;
    if links.len() != installed.values().filter(|(_, e)| e.link).count() {
        return None;
    }
    let patterns = match &root.workspaces {
        None => vec![],
        Some(Value::Object(fields)) => fields.get("packages")?.as_array()?.clone(),
        Some(list) => list.as_array()?.clone(),
    };
    let patterns: Vec<_> = patterns
        .iter()
        .map(|p| {
            p.as_str()
                .filter(|p| p.split('/').all(|s| s == "*" || plain(s)))
        })
        .collect::<Option<_>>()?;
    let workspace = |path: &str| {
        patterns.iter().any(|pattern| {
            pattern.split('/').count() == path.split('/').count()
                && pattern
                    .split('/')
                    .zip(path.split('/'))
                    .all(|(p, s)| p == "*" || p == s)
        })
    };
    let mut moved = BTreeMap::new();
    let mut targets = BTreeSet::new();
    for (path, entry) in &installed {
        let mut owners = links.iter().filter_map(|(target, link)| {
            let rest = path.strip_prefix(target.as_str())?;
            (rest.is_empty() || rest.starts_with('/')).then_some((link, rest))
        });
        if let Some((link, rest)) = owners.next() {
            // Nested targets resolve in map order.
            if owners.next().is_some() || entry.1.link {
                return None;
            }
            if rest.is_empty() {
                targets.insert(link.clone());
            }
            if workspace(path) {
                let name = link.rsplit("node_modules/").next()?;
                root.dependencies.insert(name.into(), String::new());
            }
            moved.insert(format!("{link}{rest}"), path.clone());
        } else {
            moved.entry(path.clone()).or_insert_with(|| path.clone());
        }
    }
    // A link without its target keeps no version.
    if links.values().any(|link| !targets.contains(link)) {
        return None;
    }
    let mut installed = installed;
    let mut result = BTreeMap::new();
    for (path, from) in moved {
        // Trivy reads only what ends up under this prefix, even without a slash after it.
        if path.starts_with("node_modules") {
            result.insert(path, installed.remove(&from)?);
        }
    }
    Some(result)
}

fn npm(text: &str, limit: usize) -> Option<(Vec<Package>, bool)> {
    const NESTED: &str = "/node_modules/";
    distinct(text)?;
    let lock: Lock = serde_json::from_str(text).ok()?;
    let legacy = lock.lockfile_version == 1;
    let mut installed = BTreeMap::new();
    if legacy {
        if lock.packages.is_some() {
            return None;
        }
    } else {
        let Installations(packages) = lock.packages?;
        if !matches!(lock.lockfile_version, 2 | 3)
            || packages.len() > limit + 1
            || lock.lockfile_version == 3 && !lock.dependencies.is_empty()
        {
            return None;
        }
        for (path, raw) in packages {
            installed.insert(path.to_owned(), (raw, Entry::parse(raw)?));
        }
    }
    // v2 carries a second v1 tree. Trivy decodes it but uses only packages for the graph.
    let mut stack = vec![(String::new(), lock.dependencies)];
    let mut remaining = 10_000usize;
    let mut legacy_bytes = 16usize << 20;
    while let Some((prefix, children)) = stack.pop() {
        for (name, raw) in children {
            remaining = remaining.checked_sub(1)?;
            legacy_bytes = legacy_bytes.checked_sub(raw.get().len())?;
            let child: Legacy = serde_json::from_str(raw.get()).ok()?;
            let path = format!("{prefix}node_modules/{name}");
            if path.len() > 1024 || name.contains("node_modules") {
                return None;
            }
            if !child.dependencies.is_empty() {
                stack.push((format!("{path}/"), child.dependencies));
            }
            if legacy {
                let entry = Entry {
                    version: child.version,
                    resolved: child.resolved,
                    dependencies: child.requires,
                    dev: child.dev,
                    extraneous: child.extraneous,
                    ..Default::default()
                };
                if installed.len() >= limit || installed.insert(path, (raw, entry)).is_some() {
                    return None;
                }
            }
        }
    }
    let mut root = if legacy {
        Entry::default()
    } else {
        installed.remove("")?.1
    };
    let mut registry = !installed
        .iter()
        .any(|(path, (_, e))| e.link || e.extraneous || !path.starts_with("node_modules/"));
    if !legacy {
        installed = linked(installed, &mut root)?;
    }
    root.dependencies.append(&mut root.dev_dependencies);
    root.dependencies.append(&mut root.peer_dependencies);
    let lines: Vec<_> = text.match_indices('\n').map(|(i, _)| i).collect();
    let line = |offset| lines.partition_point(|&i| i < offset) + 1;
    let mut entries = Vec::with_capacity(installed.len());
    let mut edges = 100_000usize;
    for (path, (raw, pkg)) in &installed {
        let path = path.as_str();
        let tail = path.strip_prefix("node_modules/")?;
        let (parent, name) = path.rsplit_once(NESTED).unwrap_or(("", tail));
        if path.len() > 1024 || (!parent.is_empty() && !installed.contains_key(parent)) {
            return None;
        }
        let scoped = name
            .strip_prefix('@')
            .and_then(|s| s.split_once('/'))
            .is_some_and(|(scope, package)| plain(scope) && plain(package));
        if !(plain(name) || scoped) || name.contains("node_modules") || pkg.version.len() > 64 {
            return None;
        }
        // An alias installs the package in `name` under another folder. Both tools report the real
        // name, while Trivy's edges keep the folder name.
        let real = match pkg.name.as_deref() {
            Some(real) if super::node::valid_name(real) => real,
            Some(_) => return None,
            None => name,
        };
        // OSV can use the resolution rather than the version, even on a duplicate installation.
        if let Some(url) = pkg.resolved.as_deref().filter(|url| !url.is_empty()) {
            let base = real.rsplit('/').next()?;
            registry &= url
                == format!(
                    "https://registry.npmjs.org/{real}/-/{base}-{}.tgz",
                    pkg.version
                );
        }
        edges = edges.checked_sub(pkg.dependencies.len() + pkg.peer_dependencies.len())?;
        let span = text.substr_range(raw.get())?;
        entries.push((span, path, parent, name, real, pkg));
    }
    entries.sort_unstable_by_key(|e| e.0.start);
    let versions: BTreeMap<_, _> = entries
        .iter()
        .map(|(_, _, parent, name, _, p)| ((*parent, *name), p.version.as_str()))
        .collect();
    let mut packages = BTreeMap::new();
    let mut lookups = 200_000usize;
    let mut urls = BTreeSet::new();
    for (span, path, parent, name, real, p) in &entries {
        let mut deps = Vec::new();
        for dep in p.dependencies.keys().chain(
            p.peer_dependencies
                .keys()
                .filter(|dep| !p.dependencies.contains_key(*dep)),
        ) {
            let mut dir = *path;
            loop {
                lookups = lookups.checked_sub(1)?;
                if let Some(version) = versions.get(&(dir, dep.as_str())) {
                    deps.push(match *version {
                        "" => dep.clone(),
                        version => format!("{dep}@{version}"),
                    });
                    break;
                }
                // Trivy drops an unresolved edge, such as an optional one for another platform.
                if dir.is_empty() {
                    break;
                }
                dir = dir.rsplit_once(NESTED).map_or("", |(parent, _)| parent);
            }
        }
        deps.sort_unstable();
        let direct = parent.is_empty() && root.dependencies.contains_key(*name);
        let relation = (!legacy).then_some(if direct { "direct" } else { "indirect" });
        let mut pkg = if p.version.is_empty() {
            package_metadata("npm", real, "", relation, deps)
        } else {
            package("npm", real, &p.version, relation, deps)?
        };
        if let Some(declaration) = &p.license
            && let names = license::names(declaration)?
            && !names.is_empty()
        {
            pkg.metadata.insert("Licenses".into(), json!(names));
        }
        if p.dev {
            pkg.metadata.insert("Dev".into(), json!(true));
        }
        let location = json!({"StartLine":line(span.start),"EndLine":line(span.end)});
        match packages.entry((*real, &p.version)) {
            std::collections::btree_map::Entry::Vacant(slot) => {
                // Names differing only in case share a package URL, and Trivy matches them alike.
                if !urls.insert(pkg.metadata["Identifier"]["PURL"].as_str()?.to_owned()) {
                    return None;
                }
                pkg.metadata.insert("Locations".into(), json!([location]));
                slot.insert(pkg);
            }
            std::collections::btree_map::Entry::Occupied(mut slot) => {
                let saved = slot.get_mut();
                // Trivy collapses installations by ID and keeps the edges of whichever copy Go's
                // map iteration reaches first. The union holds every result it can give.
                if saved.metadata.get("DependsOn") != pkg.metadata.get("DependsOn") {
                    let deps: BTreeSet<String> = [&*saved, &pkg]
                        .iter()
                        .filter_map(|p| p.metadata.get("DependsOn")?.as_array())
                        .flatten()
                        .filter_map(|dep| Some(dep.as_str()?.to_owned()))
                        .collect();
                    edges = edges.checked_sub(deps.len())?;
                    saved.metadata.insert("DependsOn".into(), json!(deps));
                }
                // A missing licence is filled from any copy, but of two Trivy keeps the first.
                match (
                    saved.metadata.get("Licenses"),
                    pkg.metadata.remove("Licenses"),
                ) {
                    (Some(a), Some(b)) if *a != b => return None,
                    (None, Some(b)) => {
                        saved.metadata.insert("Licenses".into(), b);
                    }
                    _ => {}
                }
                saved
                    .metadata
                    .get_mut("Locations")?
                    .as_array_mut()?
                    .push(location);
                if !p.dev {
                    saved.metadata.remove("Dev");
                }
                if direct {
                    saved.relationship = pkg.relationship;
                    saved.metadata.remove("Indirect");
                }
            }
        }
    }
    Some((packages.into_values().collect(), registry))
}

impl Detail {
    fn severity(&self, id: &str) -> Option<Value> {
        let lookup = |key: &str| self.vendor_severity.as_ref()?.get(key).copied();
        let primary = lookup(&self.source);
        let level = primary
            .or_else(|| id.starts_with("GHSA-").then(|| lookup("ghsa")).flatten())
            .or_else(|| lookup("nvd"));
        let label = match level {
            Some(0) if primary.is_none() => self.severity.as_str(),
            Some(n) => *["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"].get(n)?,
            None => self.severity.as_str(),
        };
        Some(json!(label))
    }
}

fn matches(
    release: &Release,
    records: &Records,
    info: &BTreeMap<String, Detail>,
) -> Option<Vec<Vulnerability>> {
    if !records.keys().eq(info.keys()) {
        return None;
    }
    let mut found = Vec::new();
    for (id, raw) in records {
        let adv: Advisory = serde_json::from_str(raw.get()).ok()?;
        let info = info.get(id)?;
        if id.is_empty() || info.source.is_empty() {
            return None;
        }
        if !adv.affects(release)? {
            continue;
        }
        found.push(Vulnerability {
            severity: info.severity(id)?,
            fixed_version: adv.fixed_version(),
            id: id.clone(),
            vendor_ids: adv.vendor_ids,
            pkg_name: release.name.clone(),
            pkg_path: None,
            installed_version: String::new(),
            title: (!info.title.is_empty()).then(|| info.title.clone()),
        });
    }
    Some(found)
}

/// Trivy looks up advisories only for packages with a version.
fn checked(eco: &str, pkg: &Package) -> bool {
    pkg.metadata.contains_key("Version")
        && (pkg.relationship.as_deref() != Some("root") || eco != "golang")
}

fn coordinate(eco: &'static str, pkg: &Package) -> Option<Release> {
    Release::installed(
        eco,
        pkg.metadata.get("Name")?.as_str()?,
        pkg.metadata.get("Version")?.as_str()?,
    )
}

fn fallback(
    ctx: &Context,
    pending: &BTreeSet<Release>,
) -> Option<BTreeMap<Release, Vec<Vulnerability>>> {
    let report: TrivyReport =
        serde_json::from_value(upgrade::trivy_packages(ctx, pending).ok()?).ok()?;
    if report.schema_version != 2 {
        return None;
    }
    let mut found = BTreeMap::new();
    for row in report.results? {
        let eco = ecosystem(&row.package_type?)?;
        for pkg in row.packages? {
            found.entry(coordinate(eco, &pkg)?).or_insert_with(Vec::new);
        }
        for vuln in row.vulnerabilities.unwrap_or_default() {
            let release = Release::installed(eco, &vuln.pkg_name, &vuln.installed_version)?;
            found.get_mut(&release)?.push(vuln);
        }
    }
    found.keys().eq(pending.iter()).then_some(found)
}

pub(super) fn detect(
    ctx: &Context,
    rows: &mut Vec<Row>,
    deadline: Instant,
) -> Option<advisories::Snapshot> {
    let mut requested = BTreeMap::new();
    let mut license_rows = Vec::new();
    for row in &*rows {
        let licenses = licenses(row.packages.as_deref()?)?;
        if !licenses.is_empty() {
            license_rows.push((row.package_type.clone()?, row.target.clone(), licenses));
        }
        let eco = ecosystem(row.package_type.as_deref()?)?;
        for pkg in row.packages.as_ref()? {
            if checked(eco, pkg) {
                *requested.entry(coordinate(eco, pkg)?).or_insert(0usize) += 1;
            }
        }
    }
    let snapshot = if requested.is_empty() {
        advisories::empty(deadline)?
    } else {
        advisories::load(requested.keys(), deadline, true)?
    };
    let mut results = BTreeMap::new();
    let mut pending = BTreeSet::new();
    let mut budget = 32usize << 20;
    for (release, occurrences) in requested {
        if Instant::now() >= deadline {
            return None;
        }
        let key = advisories::key(&release)?;
        let raw = snapshot.rows.get(&key)?;
        let info = snapshot.details.get(&key)?;
        let bytes = advisories::size(raw) + info.values().map(Detail::size).sum::<usize>();
        budget = budget.checked_sub(bytes.checked_mul(occurrences)?)?;
        match matches(&release, raw, info) {
            Some(found) => {
                results.insert(release, found);
            }
            None => {
                pending.insert(release);
            }
        }
    }
    if !pending.is_empty() {
        results.extend(fallback(ctx, &pending)?);
    }
    let mut remaining = 100_000usize;
    for row in rows.iter_mut() {
        let eco = ecosystem(row.package_type.as_deref()?)?;
        let found = row.vulnerabilities.get_or_insert_default();
        for pkg in row.packages.as_ref()? {
            if !checked(eco, pkg) {
                continue;
            }
            let vulns = results.get(&coordinate(eco, pkg)?)?;
            remaining = remaining.checked_sub(vulns.len())?;
            for v in vulns {
                if ctx.cli.ignore_unfixed && v.fixed_version.is_none() {
                    continue;
                }
                let mut v = v.clone();
                v.installed_version = pkg.metadata.get("Version")?.as_str()?.into();
                found.push(v);
            }
        }
        found.sort_by(|a, b| {
            a.pkg_name
                .cmp(&b.pkg_name)
                .then_with(|| a.installed_version.cmp(&b.installed_version))
                .then_with(|| Severity::parse(&b.severity).cmp(&Severity::parse(&a.severity)))
                .then_with(|| a.id.cmp(&b.id))
        });
    }
    // Trivy preserves application order (type, then path) for licences, not the path order of package results.
    license_rows.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
    rows.extend(license_rows.into_iter().map(|(_, target, licenses)| Row {
        target,
        class: Some("license".into()),
        package_type: None,
        packages: None,
        vulnerabilities: None,
        licenses: Some(licenses),
    }));
    Some(snapshot.rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ambiguous_osv_names_leave_the_whole_manifest_to_the_extractor() {
        for name in ["_pkg", "pkg-", "my._pkg", "my__pkg"] {
            let pins = format!("{name}==1.0\nother==2.0");
            assert!(!parse("requirements.txt", &pins, 2).unwrap().2);
        }
        for (group, shared) in [("org.Example", false), ("org.example", true)] {
            let lock = format!("{group}:MyLib:1.0=test\na:b:2.0=compile");
            assert_eq!(parse("gradle.lockfile", &lock, 2).unwrap().2, shared);
        }
    }

    #[test]
    fn pinned_extras_keep_the_base_package_and_independent_osv_extraction() {
        let (_, packages, shared) =
            parse("requirements.txt", "# pins\nDemo[one, two]==1.0", 2).unwrap();
        assert!(!shared);
        assert_eq!(packages[0].metadata["Name"], "Demo");
        assert_eq!(packages[0].metadata["Locations"][0]["StartLine"], 2);
        // Trivy skips unbalanced brackets, and cuts a line at `--` first.
        for (extra, count) in [
            ("[]", 1),
            ("[one,]", 1),
            ("[one][two]", 0),
            ("[one--two]", 0),
            ("[one", 0),
        ] {
            let pin = format!("demo{extra}==1.0");
            let (_, packages, shared) = parse("requirements.txt", &pin, 2).unwrap();
            assert_eq!((packages.len(), shared), (count, false), "{extra}");
        }
    }

    #[test]
    fn incompatible_modules_have_no_version_suffix() {
        let read = |line: &str| {
            let text = format!("module example.org/a\ngo 1.22\nrequire {line}\n");
            modules(&text, None, 9).map(|(packages, _)| packages)
        };
        let packages = read("github.com/docker/cli v29.3.0+incompatible").unwrap();
        assert_eq!(packages[1].metadata["Version"], "v29.3.0+incompatible");
        assert_eq!(
            packages[1].metadata["Identifier"]["PURL"],
            "pkg:golang/github.com/docker/cli@v29.3.0%2Bincompatible"
        );
        for line in [
            "github.com/docker/cli v29.3.0",
            "github.com/docker/cli v1.3.0+incompatible",
            "github.com/docker/cli/v29 v29.3.0+incompatible",
            "gopkg.in/yaml.v3 v3.0.0+incompatible",
        ] {
            assert!(read(line).is_none(), "{line}");
        }
    }

    #[test]
    fn module_directives_follow_trivy() {
        let read = |go: &str, rest: &str, sum: Option<&str>| {
            let text = format!(
                "// Deprecated: x\nmodule app\n{go}\nrequire (\n\t// why\n\texample.org/a v1.2.3\n\texample.org/b v0.1.0 // indirect\n)\n{rest}\n"
            );
            modules(&text, sum, 9).map(|(packages, shared)| {
                let ids: Vec<_> = packages.into_iter().filter_map(|p| p.id).collect();
                (ids.join(" "), shared)
            })
        };
        let all = "app example.org/a@v1.2.3 example.org/b@v0.1.0";
        for (rest, shared, expected) in [
            ("", true, all),
            ("toolchain go1.22.5", false, all),
            ("tool example.org/a/cmd", false, all),
            ("exclude example.org/a v1.2.2", false, all),
            ("retract v1.0.0-beta1 // no \".\" after beta", false, all),
            ("retract (\n[v1.0.0, v1.0.5]\n)", false, all),
            ("replace example.org/a v1.0.0 => ../a", false, all),
            ("replace example.org/x => ../x", false, all),
            (
                "replace example.org/a => ../a",
                false,
                "app example.org/b@v0.1.0",
            ),
            (
                "replace example.org/a v1.2.3 => example.org/c v1.3.0",
                false,
                "app example.org/c@v1.3.0 example.org/b@v0.1.0",
            ),
        ] {
            let found = read("go 1.22", rest, None).unwrap();
            assert_eq!(found, (expected.into(), shared), "{rest}");
        }
        // Go before 1.17 needs `go.sum` for the indirect modules.
        let sum = "example.org/a v1.9.0/go.mod h1:x\nexample.org/b v0.9.0 h1:x\nexample.org/b v0.10.0/go.mod h1:x\n";
        for go in ["go 1.16", ""] {
            assert_eq!(
                read(go, "", Some(sum)).unwrap(),
                (
                    "app example.org/a@v1.2.3 example.org/b@v0.10.0".into(),
                    false
                )
            );
            assert_eq!(read(go, "", None).unwrap().0, "app example.org/a@v1.2.3");
        }
        for rest in [
            "replace example.org/a => ../a v1.0.0",
            "replace example.org/a => example.org/c",
            "replace example.org/a => \"../a b\"",
            "retract [v1.0.0, v1.0.5",
            "retract latest",
            "require example.org/a v1.2.3",
            "unknown x",
            "require (",
            "go 1.23",
        ] {
            assert!(read("go 1.22", rest, None).is_none(), "{rest}");
        }
    }

    #[test]
    fn npm_links_take_the_place_of_their_folder() {
        let lock = r#"{"lockfileVersion":3,"packages":{
            "":{"workspaces":["packages/*"]},
            "docs":{"version":"9.0.0"},
            "lib":{"name":"@x/lib","devDependencies":{"a":"1"},"dependencies":{"a":"1"}},
            "packages/web":{"version":"1.0.0","dependencies":{"a":"1","lib":"1"}},
            "packages/web/node_modules/a":{"version":"2.0.0"},
            "node_modules/a":{"version":"1.0.0","extraneous":true},
            "node_modules/lib":{"resolved":"lib","link":true},
            "node_modules/web":{"resolved":"packages/web","link":true}
        }}"#;
        let (packages, shared) = npm(lock, 9).unwrap();
        assert!(!shared);
        let get = |id: &str| {
            packages
                .iter()
                .find(|p| p.id.as_deref() == Some(id))
                .unwrap()
        };
        assert_eq!(packages.len(), 4);
        // Only a workspace becomes a direct dependency.
        assert_eq!(get("web@1.0.0").relationship.as_deref(), Some("direct"));
        assert_eq!(
            get("web@1.0.0").metadata["DependsOn"],
            json!(["a@2.0.0", "lib"])
        );
        assert_eq!(get("@x/lib").relationship.as_deref(), Some("indirect"));
        assert!(!get("@x/lib").metadata.contains_key("Version"));
        for bad in [
            lock.replace("\"packages/*\"", "\"packages/w*\""),
            lock.replace("\"resolved\":\"lib\"", "\"resolved\":\"packages/web\""),
            lock.replace("\"resolved\":\"lib\"", "\"resolved\":\"missing\""),
            lock.replace("\"resolved\":\"lib\"", "\"resolved\":\"packages\""),
        ] {
            assert!(npm(&bad, 9).is_none(), "{bad}");
        }
    }

    #[test]
    fn unpinned_requirements_add_no_package() {
        let (_, packages, shared) =
            parse("requirements.txt", "Flask==2.2.2\ngunicorn\n", 2).unwrap();
        assert!(shared);
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].metadata["Locations"][0]["StartLine"], 1);
        let (_, packages, shared) = parse("requirements.txt", "gunicorn", 2).unwrap();
        assert!(shared && packages.is_empty());
        for text in [
            "a==1.0\n-e .",
            "a==1.0\n-r other.txt",
            "a==1.0\ngunicorn[gevent]",
            "a==1.0\ngunicorn>=20",
            "a==1.0 ; python_version > '3'\nb @ https://example.org/b.zip",
            "a==1 .0",
            "a>=0.9,==1.0 --hash=sha256:00 \\\n    --hash=sha256:11",
            "a==1.0  # pinned\n--index-url https://example.org/simple",
            "a==1.0\nb >= 2.8.1, == 2.8.*",
        ] {
            let (_, packages, shared) = parse("requirements.txt", text, 3).unwrap();
            assert_eq!((packages.len(), shared), (1, false), "{text}");
            assert_eq!(packages[0].metadata["Version"], "1.0");
        }
        for text in ["a==1.0\ngunicorn\nGunicorn==2", "a===1.0", "é==1.0"] {
            assert!(parse("requirements.txt", text, 3).is_none(), "{text}");
        }
    }

    #[test]
    fn preserve_locations_relationships_and_version_spellings() {
        let (_, packages, shared) =
            parse("requirements.txt", "# pins\r\n\nMy_Pkg == 1.2\n", 1).unwrap();
        assert!(shared);
        let p = &packages[0];
        assert_eq!(p.metadata["Locations"][0]["StartLine"], 3);
        assert_eq!(p.metadata["Identifier"]["PURL"], "pkg:pypi/my-pkg@1.2");
        assert_eq!(p.relationship, None);
        let (_, packages, shared) = parse(
            "gradle.lockfile",
            "org.example:demo:19.08.02=testCompile\n",
            1,
        )
        .unwrap();
        assert!(shared);
        assert_eq!(packages[0].id.as_deref(), Some("org.example:demo:19.08.02"));
        assert_eq!(packages[0].metadata["Dev"], true);
        let go = "module example.org/app\n\ngo 1.22\nrequire (\nexample.org/a v1.2.3\nexample.org/b/v2 v2.1.0 // indirect\n)";
        let (mut packages, _) = modules(go, None, 3).unwrap();
        let sum = "example.org/a v1.2.3 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n";
        digests(&mut packages, sum).unwrap();
        assert_eq!(
            packages[1].metadata["Digests"][0]["Digest"],
            format!("sha256:{}", "0".repeat(64))
        );
        assert!(digests(&mut packages, &sum.repeat(2)).is_none());
        assert!(digests(&mut packages, "example.org/a v1.2.3 h1:AA==").is_none());
        assert!(modules("module x/y\ngo 1.22\nrequire x/a/v2.0 v0.5.0", None, 9).is_none());
        assert_eq!(
            packages[0].metadata["DependsOn"],
            json!(["example.org/a@v1.2.3", "example.org/b/v2@v2.1.0"])
        );
        assert_eq!(packages[2].relationship.as_deref(), Some("indirect"));
        let lock = r#"{"lockfileVersion":3,"packages":{
            "":{"dependencies":{"z":"1"}},
            "node_modules/a":{"version":"1.0.0"},
            "node_modules/z":{
                "version":"1.2.3", "dependencies":{"a":"1"}
            }
        }}"#;
        let (_, packages, _) = parse("package-lock.json", lock, 2).unwrap();
        assert_eq!(
            packages[0].metadata["Locations"],
            json!([{"StartLine":4,"EndLine":6}])
        );
        assert_eq!(packages[0].metadata["DependsOn"], json!(["a@1.0.0"]));
        assert_eq!(packages[1].relationship.as_deref(), Some("indirect"));
        assert!(parse("package-lock.json", lock, 1).is_none());
    }

    #[test]
    fn aliases_bundles_and_other_platforms_follow_trivy() {
        let lock = r#"{"lockfileVersion":3,"packages":{
            "":{"dependencies":{"a":"1","b-cjs":"npm:b@^1"}},
            "node_modules/a":{"version":"1.0.0","dependencies":{"b-cjs":"1"},"optionalDependencies":{"a-win32":"1"},"bundleDependencies":["c"],"workspaces":["x"]},
            "node_modules/a/node_modules/c":{"version":"1.0.0-placeholder-for-preset-env.2","inBundle":true,"libc":["glibc"]},
            "node_modules/b-cjs":{"name":"b","version":"1.0.0","resolved":"https://registry.npmjs.org/b/-/b-1.0.0.tgz"}
        }}"#;
        let (_, packages, registry) = parse("package-lock.json", lock, 3).unwrap();
        assert!(registry);
        let ids: Vec<_> = packages.iter().map(|p| p.id.as_deref().unwrap()).collect();
        assert_eq!(
            ids,
            ["a@1.0.0", "b@1.0.0", "c@1.0.0-placeholder-for-preset-env.2"]
        );
        // Trivy names the package after `name`, but its edge after the folder.
        assert_eq!(packages[0].metadata["DependsOn"], json!(["b-cjs@1.0.0"]));
        assert_eq!(packages[1].relationship.as_deref(), Some("direct"));
        for bad in [
            lock.replace(r#""optionalDependencies""#, r#""dependencies""#),
            lock.replace(r#""name":"b""#, r#""name":"B""#),
            lock.replace(r#""inBundle":true"#, r#""link":true"#),
        ] {
            assert!(parse("package-lock.json", &bad, 3).is_none());
        }
    }

    #[test]
    fn nearest_installation_wins_and_copies_merge_their_edges() {
        let lock = r#"{"lockfileVersion":3,"packages":{
            "":{"dependencies":{"a":"1","shared":"1"}},
            "node_modules/a":{"version":"1.0.0","optionalDependencies":{"@org/b":"1"}},
            "node_modules/a/node_modules/@org/b":{"version":"1.0.0","peerDependencies":{"shared":"1","c":"1"}},
            "node_modules/a/node_modules/shared":{"version":"1.0.0","dev":true},
            "node_modules/shared":{"version":"1.0.0"},
            "node_modules/a/node_modules/c":{"version":"1.0.0"},
            "node_modules/c":{"version":"2.0.0"}
        }}"#;
        let (_, packages, _) = parse("package-lock.json", lock, 6).unwrap();
        assert_eq!(packages.len(), 5);
        assert_eq!(packages[0].metadata["DependsOn"], json!(["@org/b@1.0.0"]));
        let shared = &packages[1];
        assert_eq!(shared.relationship.as_deref(), Some("direct"));
        assert!(!shared.metadata.contains_key("Dev") && !shared.metadata.contains_key("Indirect"));
        assert_eq!(
            shared.metadata["Locations"],
            json!([{"StartLine":5,"EndLine":5},{"StartLine":6,"EndLine":6}])
        );
        assert_eq!(
            packages[2].metadata["DependsOn"],
            json!(["c@1.0.0", "shared@1.0.0"])
        );
        // The two copies of `shared` resolve `c` to different versions; the merged package keeps both.
        let children = lock.replace(r#""dev":true"#, r#""dependencies":{"c":"1"}"#);
        let children = children.replace(
            r#""node_modules/shared":{"version":"1.0.0"}"#,
            r#""node_modules/shared":{"version":"1.0.0","dependencies":{"c":"2"}}"#,
        );
        let (_, packages, _) = parse("package-lock.json", &children, 6).unwrap();
        assert_eq!(packages[1].id.as_deref(), Some("shared@1.0.0"));
        assert_eq!(
            packages[1].metadata["DependsOn"],
            json!(["c@1.0.0", "c@2.0.0"])
        );
        let one_sided = lock.replace(r#""dev":true"#, r#""dependencies":{"c":"1"}"#);
        let (_, packages, _) = parse("package-lock.json", &one_sided, 6).unwrap();
        assert_eq!(packages[1].metadata["DependsOn"], json!(["c@1.0.0"]));
        // Trivy fills a missing licence from any copy, but keeps whichever of two it reaches first.
        let licensed = lock.replace(r#""dev":true"#, r#""license":"MIT""#);
        let (_, packages, _) = parse("package-lock.json", &licensed, 6).unwrap();
        assert_eq!(packages[1].metadata["Licenses"], json!(["MIT"]));
        let conflict = licensed.replace(
            r#""node_modules/shared":{"version":"1.0.0"}"#,
            r#""node_modules/shared":{"version":"1.0.0","license":"ISC"}"#,
        );
        assert!(npm(&conflict, 6).is_none());
        assert!(
            npm(
                &lock.replace(
                    "node_modules/a/node_modules/c",
                    "node_modules/missing/node_modules/c"
                ),
                6
            )
            .is_none()
        );
        let meta = |value: &str| {
            let field = format!(r#""peerDependenciesMeta":{{"c":{value}}},"version""#);
            lock.replacen(r#""version""#, &field, 1)
        };
        assert!(npm(&meta(r#"{"optional":true}"#), 6).is_some());
        assert!(npm(&meta(r#""c""#), 6).is_none());
        assert!(npm(&meta(r#"{"optional":"yes"}"#), 6).is_none());
        assert!(npm(&lock.replace("\"node_modules/a/", "\"node_modules1/a/"), 6).is_none());
        let (packages, _) = npm(&lock.replace(r#""c":"1""#, r#""missing":"1""#), 6).unwrap();
        assert!(
            !json!(packages.iter().map(|p| &p.metadata).collect::<Vec<_>>())
                .to_string()
                .contains("missing")
        );
    }

    #[test]
    fn uppercase_names_keep_their_case_outside_the_package_url() {
        let lock = r#"{"lockfileVersion":3,"packages":{
            "":{"dependencies":{"JSONStream":"1"}},
            "node_modules/JSONStream":{"version":"1.3.5","dependencies":{"through":"2"}},
            "node_modules/through":{"version":"2.3.8"}
        }}"#;
        let (_, packages, registry) = parse("package-lock.json", lock, 2).unwrap();
        assert!(registry);
        assert_eq!(packages[0].id.as_deref(), Some("JSONStream@1.3.5"));
        assert_eq!(
            packages[0].metadata["Identifier"]["PURL"],
            "pkg:npm/jsonstream@1.3.5"
        );
        assert_eq!(packages[0].relationship.as_deref(), Some("direct"));
        let collision = lock.replace(
            r#""node_modules/through":{"version":"2.3.8"}"#,
            r#""node_modules/through":{"version":"2.3.8"},"node_modules/through/node_modules/jsonstream":{"version":"1.3.5"}"#,
        );
        assert!(npm(&collision, 3).is_none());
    }

    #[test]
    fn legacy_locks_preserve_unknown_directness_and_reject_case_collisions() {
        let lock = r#"{"lockfileVersion":1,"dependencies":{"Lib":{"version":"1.0.0","requires":{"child":"1"}},"child":{"version":"1.0.0"}}}"#;
        let (packages, _) = npm(lock, 2).unwrap();
        assert!(packages.iter().all(|p| p.relationship.is_none()));
        assert_eq!(packages[0].metadata["DependsOn"], json!(["child@1.0.0"]));
        assert!(npm(&lock.replace("child", "lib"), 2).is_none());
        assert!(npm(lock, 1).is_none());
    }

    #[test]
    fn npm_source_checks_every_installation_before_merging() {
        let lock = r#"{"lockfileVersion":3,"packages":{
            "":{},
            "node_modules/a":{"version":"1.0.0"},
            "node_modules/@org/b":{"version":"1.2.3"},
            "node_modules/a/node_modules/@org/b":{"version":"1.2.3","resolved":"URL"}
        }}"#;
        for (url, shared) in [
            ("https://registry.npmjs.org/@org/b/-/b-1.2.3.tgz", true),
            ("https://registry.npmjs.org/@org/b/-/b-2.0.0.tgz", false),
            ("https://example.invalid/npm/b.tgz", false),
            ("file:../b", false),
            ("git+https://example.invalid/b.git#abc", false),
        ] {
            let (pkgs, registry) = npm(&lock.replace("URL", url), 3).unwrap();
            assert_eq!(pkgs.len(), 2);
            assert_eq!(registry, shared);
        }
        let legacy = r#"{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","resolved":"file:../a"}}}"#;
        assert!(!npm(legacy, 1).unwrap().1);
        assert!(npm(&legacy.replace("resolved", "Resolved"), 1).is_none());
        let funding = legacy.replace(
            "{\"a\"",
            "{\"b\":{\"version\":\"1.0.0\",\"integrity\":[{\"x\":1,\"\\u0078\":2}]},\"a\"",
        );
        assert!(npm(&funding, 2).is_none());
        assert!(npm(&funding.replace("\\u0078", "y"), 2).is_some());
        assert!(
            npm(
                &legacy.replace("1,\"dependencies\"", "1,\"packages\":{},\"dependencies\""),
                1
            )
            .is_none()
        );
    }

    #[test]
    fn ambiguous_manifests_and_other_inputs_require_the_full_scanner() {
        for (file, text) in [
            ("requirements.txt", "a==1.0\na==2.0"),
            ("gradle.lockfile", "org.example:a:=test"),
            (
                "package-lock.json",
                r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"version":"1.2.3","license":{"type":true}}}}"#,
            ),
            (
                "package-lock.json",
                r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"version":"1.2.3","license":["MIT","ISC"]}}}"#,
            ),
            (
                "package-lock.json",
                r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{},"node_modules/a":{"version":"1.2.3"}}}"#,
            ),
        ] {
            assert!(parse(file, text, 10).is_none(), "{file}");
        }
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let files =
            || providers::dependency_manifests(&root, Instant::now() + Duration::from_secs(2));
        fs::write(root.join("requirements.txt"), "demo==1").unwrap();
        assert_eq!(
            files().unwrap(),
            (vec![PathBuf::from("requirements.txt")], true)
        );
        for file in [
            "Gemfile",
            "pubspec.yaml",
            "go.sum",
            "pyproject.toml",
            "composer.json",
            "package.json",
        ] {
            fs::write(root.join(file), "").unwrap();
            assert!(!files().unwrap().1, "{file}");
            fs::remove_file(root.join(file)).unwrap();
        }
        for (dir, file) in [
            ("var/lib/dpkg/status.d", "Gemfile"),
            (".yarn", "package.json"),
            ("usr/share/buildinfo", "composer.json"),
        ] {
            fs::create_dir_all(root.join(dir)).unwrap();
            fs::write(root.join(dir).join(file), "").unwrap();
            assert_eq!(files().err(), Some("unpaired_manifest"));
            fs::remove_dir_all(root.join(dir)).unwrap();
        }
        fs::create_dir(root.join("member")).unwrap();
        fs::write(root.join("member/package.json"), "{}").unwrap();
        fs::write(root.join("yarn.lock"), "").unwrap();
        assert!(!files().unwrap().1);
        fs::create_dir(root.join("other")).unwrap();
        fs::rename(root.join("yarn.lock"), root.join("other/yarn.lock")).unwrap();
        assert!(!files().unwrap().1);
        fs::write(root.join("other/bun.lock"), "{}").unwrap();
        assert_eq!(files().err(), Some("conflicting_locks"));
        fs::remove_dir_all(root.join("other")).unwrap();
        fs::remove_dir_all(root.join("member")).unwrap();
        for dir in ["sys", "dev", "proc"] {
            fs::create_dir(root.join(dir)).unwrap();
            fs::write(root.join(dir).join("bun.lock"), "{}").unwrap();
            assert_eq!(
                files().unwrap(),
                (vec![PathBuf::from("requirements.txt")], false)
            );
            fs::remove_dir_all(root.join(dir)).unwrap();
            fs::create_dir_all(root.join("nested").join(dir)).unwrap();
            fs::write(root.join("nested").join(dir).join("bun.lock"), "{}").unwrap();
            assert_eq!(
                files().unwrap().0,
                [
                    Path::new("nested").join(dir).join("bun.lock"),
                    PathBuf::from("requirements.txt")
                ]
            );
            fs::remove_dir_all(root.join("nested")).unwrap();
        }
        for (file, reason) in [
            ("package_config.json", "unsupported_file"),
            ("Dockerfile.cdx.json", "unsupported_file"),
            ("environment.yml", "unsupported_file"),
            ("inventory.SpDX.yaml", "unsupported_file"),
            ("settings-gradle.lockfile", "unsupported_file"),
            ("Pipfile.lock", "unsupported_file"),
            ("bom.json", "unsupported_file"),
        ] {
            fs::write(root.join(file), "").unwrap();
            assert_eq!(files().err(), Some(reason), "{file}");
            fs::remove_file(root.join(file)).unwrap();
        }
        assert!(files().unwrap().1);
        for file in [
            "gems.locked",
            "requirements-dev.txt",
            "Directory.Build.props",
            "npm-shrinkwrap.json",
            "App.CSPROJ",
        ] {
            fs::write(root.join(file), "").unwrap();
            let (found, shared) = files().unwrap();
            assert!(
                !shared && found == [Path::new("requirements.txt")],
                "{file}"
            );
            fs::remove_file(root.join(file)).unwrap();
        }
        for dir in [
            "etc",
            "var/lib/dpkg",
            "usr/lib",
            "lib/apk/db",
            ".yarn/cache",
        ] {
            fs::create_dir_all(root.join(dir)).unwrap();
            fs::write(root.join(dir).join("x"), "").unwrap();
            assert_eq!(files().err(), Some("unsupported_file"), "{dir}");
            fs::remove_dir_all(root.join(dir.split('/').next().unwrap())).unwrap();
        }
        // Neither reference tool reads these with the flags Paikata passes.
        for file in [
            "LICENSE",
            "README",
            "yarn.lock.bak",
            "notes.txt",
            "logo.ai",
            "config.toml",
            ".npmrc",
            "data.json",
            "ci.yml",
            "lib/x.erb",
        ] {
            let path = root.join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, "").unwrap();
        }
        use std::os::unix::fs::PermissionsExt;
        let binary = root.join("tool");
        fs::write(&binary, b"\x7fELF\0").unwrap();
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(files().unwrap().0.len(), 1);
        fs::remove_file(root.join("requirements.txt")).unwrap();
        assert!(files().unwrap().0.is_empty());
        for (dir, companion) in [("node_modules", "yarn.lock"), ("vendor", "go.mod")] {
            let installed = root.join(dir).join("example");
            fs::create_dir_all(&installed).unwrap();
            for name in [".keep", "site.scss", "index.js"] {
                fs::write(installed.join(name), "").unwrap();
            }
            assert_eq!(files().unwrap(), (vec![], false));
            fs::write(root.join(companion), "").unwrap();
            assert_eq!(files().unwrap().0, [Path::new(companion)]);
            for name in ["README", "Licence.md", "UNLICENSE", "copying.lib", "NOTICE"] {
                fs::write(installed.join(name), "").unwrap();
                assert_eq!(files().err(), Some("installed"), "{name}");
                fs::remove_file(installed.join(name)).unwrap();
            }
            fs::write(installed.join("README"), "").unwrap();
            fs::remove_file(root.join(companion)).unwrap();
            fs::write(installed.join("package.json"), "{}").unwrap();
            assert_eq!(files().err(), Some("installed"));
            fs::remove_dir_all(root.join(dir)).unwrap();
        }
        std::os::unix::fs::symlink("requirements.txt", root.join("go.mod")).unwrap();
        std::os::unix::fs::symlink(&root, root.join("node_modules")).unwrap();
        assert_eq!(files().unwrap(), (vec![], true));
        fs::write(root.join("app.csproj"), "not XML").unwrap();
        assert_eq!(files().unwrap(), (vec![PathBuf::from("app.csproj")], false));
    }

    #[test]
    fn source_matches_keep_aliases_and_select_vendor_severity() {
        let release = Release::installed("pypi", "demo", "1.0").unwrap();
        let rows = serde_json::from_str(
            r#"{"CVE-1":{"VendorIDs":["GHSA-2"],"VulnerableVersions":["<2.0", "<2.0", "<=1.5"]}}"#,
        )
        .unwrap();
        let details = serde_json::from_str(r#"{"CVE-1":{"Source":"ghsa","Title":"test","Severity":"LOW","VendorSeverity":{"ghsa":3,"nvd":4}}}"#).unwrap();
        let found = matches(&release, &rows, &details).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].severity, "HIGH");
        assert_eq!(found[0].vendor_ids, Some(vec![json!("GHSA-2")]));
        assert_eq!(found[0].fixed_version.as_deref(), Some("2.0"));
        assert!(matches(&release, &rows, &BTreeMap::new()).is_none());
    }
}
