use crate::{Context, Finding, Severity, report::required, tool};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    process::Command,
};

mod cyclonedx;
pub(crate) use cyclonedx::{Saved, property, same_json_tokens, uuid};
mod bun;
mod bundler;
mod cargo;
mod cocoapods;
mod composer;
mod dart;
mod license;
mod maven;
mod mix;
mod native;
mod node;
mod nuget;
mod python;
mod swift;
pub(crate) use native::prepare;
pub(crate) use node::valid_name as valid_node_name;

pub type Relationships = BTreeMap<String, Vec<(String, String)>>;

pub fn tune_go(cmd: &mut Command) {
    if std::env::var_os("GOGC").is_none() && std::env::var_os("GOMEMLIMIT").is_none() {
        cmd.env("GOGC", "200").env("GOMEMLIMIT", "200MiB");
    }
}

pub fn trivy(ctx: &Context, mode: &str) -> Command {
    // Native installs may have stock Trivy on PATH. Only the helper guarantees no module downloads.
    let mut cmd = tool::binary(if mode == "config" {
        "paikata-trivy"
    } else {
        "trivy"
    });
    cmd.arg(mode).args([
        if mode == "k8s" {
            "--quiet=false"
        } else {
            "--quiet"
        },
        "--disable-telemetry",
        "--skip-version-check",
        "--ignorefile",
        "/dev/null",
    ]);
    // At its own limit, 5 minutes by default, Trivy can skip the remaining Helm charts and still
    // succeed. Ours must end the scan first, so that it counts as incomplete.
    let limit = ctx.cli.timeout.saturating_add(60).min(31_536_000);
    cmd.arg("--timeout").arg(format!("{limit}s"));
    if matches!(mode, "fs" | "config") {
        tune_go(&mut cmd);
    }
    if matches!(mode, "fs" | "image" | "sbom") {
        cmd.arg("--offline-scan");
    }
    if mode == "fs" {
        cmd.arg("--include-dev-deps");
    }
    if ctx.cli.cached_databases() {
        cmd.env("TRIVY_SKIP_DB_UPDATE", "true")
            .env("TRIVY_SKIP_JAVA_DB_UPDATE", "true")
            .env("TRIVY_SKIP_CHECK_UPDATE", "true");
    }
    cmd
}

#[test]
fn trivy_never_reaches_its_own_time_limit_first() {
    use clap::Parser;
    for (seconds, limit) in [("600", "660s"), ("18446744073709551615", "31536000s")] {
        let ctx = Context {
            cli: Box::leak(Box::new(crate::Cli::parse_from([
                "paikata",
                "scan",
                "/data/repo",
                "--timeout",
                seconds,
            ]))),
            ..crate::fixture()
        };
        for mode in ["config", "fs", "image", "k8s", "sbom"] {
            let cmd = trivy(&ctx, mode);
            let args: Vec<_> = cmd.get_args().collect();
            assert!(args.windows(2).any(|a| a == ["--timeout", limit]), "{mode}");
        }
    }
}

fn scan(ctx: &Context, mode: &str, scanners: &str) -> Command {
    let mut cmd = trivy(ctx, mode);
    cmd.args(["--scanners", scanners]);
    if ctx.cli.ignore_unfixed {
        cmd.arg("--ignore-unfixed");
    }
    cmd
}

// Serde accepts a sequence in Vulnerability field order. Match Trivy's omitempty for optional strings.
const RECHECK: &str = r#"[{{range $i, $r := .}}{{if $i}},{{end}}
{"Target":{{mustToJson .Target}},"Type":{{mustToJson .Type}},"Licenses":{{mustToJson .Licenses}},
"Vulnerabilities":[{{range $j, $v := .Vulnerabilities}}{{if $j}},{{end}}
{{mustToJson (list .VulnerabilityID .VendorIDs .PkgName (or .PkgPath nil) .InstalledVersion (or .FixedVersion nil) (or .Title nil) .Severity)}}{{end}}]}{{end}}]"#;

/// Findings from rows in the `RECHECK` template's shape, produced without Trivy.
pub(crate) fn rows(ctx: &Context, rows: Value, kind: &str) -> Result<Vec<Finding>> {
    let mut rows: Vec<Row> = serde_json::from_value(rows)?;
    take_findings(ctx, &mut rows, kind, true)
}

pub fn recheck(
    ctx: &Context,
    path: &str,
    kind: &str,
    licenses: Option<&crate::image::Licenses>,
) -> Result<Vec<Finding>> {
    let scanners = if licenses.is_some() {
        "vuln"
    } else {
        "vuln,license"
    };
    let mut cmd = scan(ctx, "sbom", scanners);
    cmd.args([
        "--list-all-pkgs=false",
        "--format",
        "template",
        "--template",
        RECHECK,
        path,
    ]);
    let mut rows: Vec<Row> = tool::advisory_json(&mut cmd, ctx.cli.timeout)?;
    let mut findings = take_findings(ctx, &mut rows, kind, true)?;
    if let Some(licenses) = licenses {
        append_licenses(ctx, "OS Packages", &licenses.os, &mut findings)?;
        for (target, rows) in &licenses.applications {
            append_licenses(ctx, target, rows, &mut findings)?;
        }
    }
    Ok(findings)
}

/// Advisories of installed packages, as rows in the `RECHECK` template's shape and Trivy's target
/// order. An application is its type, target and packages by name, version and path.
pub(crate) fn installed<'a, P>(
    ctx: &Context,
    apps: impl Iterator<Item = (&'static str, &'a str, P)>,
    deadline: std::time::Instant,
) -> Option<Vec<Value>>
where
    P: Iterator<Item = (&'a str, &'a str, &'a str)>,
{
    let mut rows = Vec::new();
    for (kind, target, packages) in apps {
        let eco = native::ecosystem(kind)?;
        let packages = packages.map(|(name, version, path)| {
            let mut pkg = native::package(eco, name, version, None, vec![])?;
            if !path.is_empty() {
                pkg.metadata.insert("FilePath".into(), path.into());
            }
            Some(pkg)
        });
        rows.push(Row {
            target: target.into(),
            package_type: Some(kind.into()),
            class: Some("lang-pkgs".into()),
            packages: Some(packages.collect::<Option<_>>()?),
            vulnerabilities: None,
            licenses: None,
        });
    }
    native::detect(ctx, &mut rows, deadline)?;
    rows.sort_by(|a, b| a.target.cmp(&b.target));
    rows.into_iter()
        .map(|row| {
            let vulns = serde_json::to_value(row.vulnerabilities?).ok()?;
            Some(serde_json::json!({"Target":row.target,"Type":row.package_type,"Licenses":null,"Vulnerabilities":vulns}))
        })
        .collect()
}

/// Packages without a lock, grouped as Trivy groups a saved inventory's unreferenced components.
fn flat_rows<'a>(packages: impl Iterator<Item = (&'a str, &'a str, &'a str)>) -> Option<Vec<Row>> {
    let mut rows = BTreeMap::new();
    for (eco, name, version) in packages {
        let (eco, target, kind) = match eco {
            "npm" if node::valid_name(name) => ("npm", "Node.js", "node-pkg"),
            "maven" => ("maven", "Java", "jar"),
            "pypi" => ("pypi", "Python", "python-pkg"),
            "gem" => ("gem", "Ruby", "gemspec"),
            "cargo" => ("cargo", "", "cargo"),
            "composer" => ("composer", "", "composer"),
            "hex" => ("hex", "", "hex"),
            "nuget" => ("nuget", "", "nuget"),
            "pub" => ("pub", "", "pub"),
            // Trivy skips packages of a type it doesn't know.
            "cran" | "hackage" | "opam" => continue,
            _ => return None,
        };
        if version.len() > 64 {
            return None;
        }
        // Trivy sorts its results by target.
        rows.entry((target, kind))
            .or_insert_with(Vec::new)
            .push(native::package(eco, name, version, None, vec![])?);
    }
    Some(
        rows.into_iter()
            .map(|((target, kind), packages)| Row {
                target: target.into(),
                package_type: Some(kind.into()),
                class: Some("lang-pkgs".into()),
                packages: Some(packages),
                vulnerabilities: None,
                licenses: None,
            })
            .collect(),
    )
}

/// Findings for packages only the OSV inventory lists, or None to leave them to Trivy.
pub(crate) fn flat<'a>(
    ctx: &Context,
    packages: impl Iterator<Item = (&'a str, &'a str, &'a str)>,
) -> Option<Vec<Finding>> {
    take_findings(ctx, &mut matched(ctx, packages)?, "deps", true).ok()
}

fn matched<'a>(
    ctx: &Context,
    packages: impl Iterator<Item = (&'a str, &'a str, &'a str)>,
) -> Option<Vec<Row>> {
    if !ctx.cli.cached_databases() || crate::upgrade::advisories::custom_settings() {
        return None;
    }
    let mut rows = flat_rows(packages)?;
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(ctx.cli.timeout.min(600));
    native::detect(ctx, &mut rows, deadline)?;
    Some(rows)
}

/// Paths that cannot change dependency, license, lifecycle or remediation results. Unknown names can.
pub fn unrelated(path: &str) -> bool {
    let name = path
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let ext = name.rsplit_once('.').map_or("", |(_, ext)| ext);
    !path.split('/').any(|dir| {
        matches!(
            dir,
            "node_modules"
                | "vendor"
                | "site-packages"
                | "dist-packages"
                | "bower_components"
                | "conda-meta"
                | "wp-includes"
                | ".yarn"
        ) || dir.ends_with(".dist-info")
            || dir.ends_with(".egg-info")
    }) && !name.starts_with(".pnp.")
        && !matches!(
            name.as_str(),
            "setup.py" | "conanfile.py" | "gems.rb" | "package.swift"
        )
        && (name.starts_with("dockerfile")
            || name.starts_with("containerfile")
            || matches!(
                ext,
                "md" | "markdown"
                    | "mdx"
                    | "rst"
                    | "adoc"
                    | "rs"
                    | "go"
                    | "java"
                    | "kt"
                    | "cs"
                    | "js"
                    | "jsx"
                    | "ts"
                    | "tsx"
                    | "mjs"
                    | "cjs"
                    | "mts"
                    | "cts"
                    | "py"
                    | "pyi"
                    | "rb"
                    | "php"
                    | "c"
                    | "h"
                    | "cc"
                    | "cpp"
                    | "hpp"
                    | "swift"
                    | "css"
                    | "scss"
                    | "less"
                    | "html"
                    | "htm"
                    | "vue"
                    | "svelte"
                    | "png"
                    | "jpg"
                    | "jpeg"
                    | "gif"
                    | "webp"
                    | "svg"
                    | "ico"
                    | "dockerfile"
                    | "containerfile"
            ))
}

#[test]
fn only_known_inert_paths_skip_dependency_checks() {
    for path in [
        "README.md",
        "src/a b.ts",
        "lib/x.rb",
        "app/Dockerfile.prod",
        "docs/x.svg",
    ] {
        assert!(unrelated(path), "{path}");
    }
    for path in [
        "Cargo.toml",
        "Cargo.lock",
        "CHANGELOG",
        "notes.txt",
        "package.json",
        ".nvmrc",
        "setup.py",
        "sub/gems.rb",
        ".pnp.cjs",
        "Package.swift",
        "vendor/a/b.go",
        "node_modules/x/index.js",
        "lib/x-1.0.dist-info/x.py",
        "build.gradle.kts",
    ] {
        assert!(!unrelated(path), "{path}");
    }
}

pub struct Source {
    pub labels: Relationships,
    native: bool,
    pub inventory: TrivyReport,
    pub snapshot: Option<crate::upgrade::advisories::Snapshot>,
}

fn filesystem(ctx: &Context, check: bool) -> Result<TrivyReport> {
    let scanners = if check { "vuln,license" } else { "license" };
    let mut cmd = scan(ctx, "fs", scanners);
    cmd.args(["--list-all-pkgs=true", "--format", "json", &ctx.input]);
    tool::advisory_json(&mut cmd, ctx.cli.timeout)
}

pub fn source(
    ctx: &Context,
    findings: Option<&mut Vec<Finding>>,
    input: Option<native::Prepared>,
) -> Result<Source> {
    let check = findings.is_some();
    let (mut report, snapshot, native) =
        match input.map(|prepared| native::source(ctx, prepared, check)) {
            Some(Ok((report, snapshot))) => (report, snapshot, true),
            result => {
                if let Some(Err(reason)) = result {
                    ctx.cli.fallback("packages", reason);
                }
                (filesystem(ctx, check)?, None, false)
            }
        };
    ensure!(report.schema_version == 2, crate::Reason::ExtractionFailed);
    let rows = report.results.as_deref_mut().unwrap_or_default();
    let renamed = rename_yarn_aliases(ctx, rows);
    link_pnpm_aliases(ctx, rows);
    if findings.is_some() && !renamed.is_empty() {
        let mut found = BTreeMap::<_, Vec<Vulnerability>>::new();
        for vuln in alias_advisories(ctx, &renamed)? {
            found
                .entry((vuln.pkg_name.clone(), vuln.installed_version.clone()))
                .or_default()
                .push(vuln);
        }
        for (i, name, version) in renamed {
            if let Some(vulns) = found.get(&(name, version)) {
                rows[i]
                    .vulnerabilities
                    .get_or_insert_default()
                    .extend(vulns.iter().cloned());
            }
        }
    }
    let mut labels = Relationships::new();
    let mut route_bytes = 128u64 << 20;
    for row in report.results.iter().flatten() {
        let Some(file) = ctx.file(&row.target) else {
            continue;
        };
        let Some(packages) = &row.packages else {
            continue;
        };
        let mut rows = Vec::new();
        for package in packages {
            if let (Some(id), Some(relation)) = (&package.id, package.relationship.as_deref())
                && !id.is_empty()
                && matches!(relation, "direct" | "indirect" | "root")
            {
                rows.push((relation.to_owned(), id.clone()));
            }
        }
        let repeated = |p: &Package| {
            p.metadata
                .get("Locations")
                .and_then(Value::as_array)
                .is_some_and(|a| a.len() > 1)
        };
        if row.package_type.as_deref() == Some("npm")
            && std::path::Path::new(&file).ends_with("package-lock.json")
            && packages
                .iter()
                .any(|p| repeated(p) && p.metadata.contains_key("DependsOn"))
        {
            let path = std::path::Path::new(&ctx.input).join(&file);
            let limit = route_bytes.min(16 << 20);
            let routes = (|| {
                if limit == 0 || path.canonicalize().ok()? != path {
                    return None;
                }
                route_bytes -= limit;
                let bytes = crate::evidence(&path, limit).ok()?;
                route_bytes += limit - bytes.len() as u64;
                let direct = rows
                    .iter()
                    .filter(|(k, _)| k == "direct")
                    .map(|(_, id)| id.as_str())
                    .collect();
                crate::upgrade::npm_routes(&bytes, &direct)
            })();
            if let Some(routes) = routes {
                rows.extend(routes.into_iter().map(|value| ("npm-path".into(), value)));
            } else {
                for p in packages.iter().filter(|p| repeated(p)) {
                    if let Some(id) = &p.id {
                        rows.push(("npm-ambiguous".into(), id.clone()));
                    }
                }
            }
        }
        if !rows.is_empty() {
            labels.entry(file).or_default().extend(rows);
        }
    }
    if let Some(findings) = findings {
        findings.extend(take_findings(
            ctx,
            report.results.as_deref_mut().unwrap_or_default(),
            "deps",
            false,
        )?);
    }
    Ok(Source {
        labels,
        native,
        inventory: report,
        snapshot,
    })
}

// Trivy names a transitive yarn.lock entry after its first pattern, so `string-width-cjs@npm:string-width@^4`
// reaches the report and advisory matching as `string-width-cjs`. Rename it to the installed package and
// replace the advisories matched against the alias.
fn rename_yarn_aliases(ctx: &Context, rows: &mut [Row]) -> Vec<(usize, String, String)> {
    let mut renamed = Vec::new();
    let mut remaining: u64 = 128 << 20;
    for (i, row) in rows.iter_mut().enumerate() {
        if row.package_type.as_deref() != Some("yarn") {
            continue;
        }
        let Some(file) = ctx.file(&row.target) else {
            continue;
        };
        let limit = remaining.min(64 << 20);
        let Ok(bytes) = crate::evidence(&std::path::Path::new(&ctx.input).join(file), limit) else {
            remaining -= limit;
            continue;
        };
        remaining -= bytes.len() as u64;
        let Ok(text) = std::str::from_utf8(&bytes) else {
            continue;
        };
        let aliases = yarn_aliases(text);
        let mut dropped = BTreeSet::new();
        for package in row.packages.iter_mut().flatten() {
            let (Some(Value::String(name)), Some(Value::String(version))) = (
                package.metadata.get("Name"),
                package.metadata.get("Version"),
            ) else {
                continue;
            };
            let key = (name.clone(), version.clone());
            let Some(real) = aliases.get(&key) else {
                continue;
            };
            if package.id.as_deref() != Some(format!("{}@{}", key.0, key.1).as_str()) {
                continue;
            }
            let purl = format!(
                "pkg:npm/{}@{}",
                real.replace('@', "%40"),
                key.1.replace('+', "%2B")
            );
            package.metadata.insert("Name".into(), real.clone().into());
            if let Some(Value::Object(identifier)) = package.metadata.get_mut("Identifier") {
                identifier.insert("PURL".into(), purl.into());
            }
            renamed.push((i, real.clone(), key.1.clone()));
            dropped.insert(key);
        }
        if let Some(vulns) = &mut row.vulnerabilities {
            vulns.retain(|v| !dropped.contains(&(v.pkg_name.clone(), v.installed_version.clone())));
        }
    }
    renamed
}

// Trivy's pnpm v9 parser matches importer and snapshot dependencies by their alias name, so an
// `npm:` alias loses its edge and a direct alias or optional dependency is reported as transitive.
fn link_pnpm_aliases(ctx: &Context, rows: &mut [Row]) {
    let mut remaining: u64 = 128 << 20;
    for row in rows {
        if row.package_type.as_deref() != Some("pnpm") {
            continue;
        }
        let Some(file) = ctx.file(&row.target) else {
            continue;
        };
        let limit = remaining.min(64 << 20);
        let Ok(bytes) = crate::evidence(&std::path::Path::new(&ctx.input).join(file), limit) else {
            remaining -= limit;
            continue;
        };
        remaining -= bytes.len() as u64;
        let Ok(text) = std::str::from_utf8(&bytes) else {
            continue;
        };
        let (direct, edges) = pnpm_aliases(text);
        let Some(packages) = &mut row.packages else {
            continue;
        };
        let ids: BTreeSet<_> = packages.iter().filter_map(|p| p.id.clone()).collect();
        for package in packages {
            let Some(id) = package.id.as_deref() else {
                continue;
            };
            let bare = id.split_once('(').map_or(id, |(bare, _)| bare);
            if direct.contains(bare) {
                package.relationship = Some("direct".into());
            }
            let Some(extra) = edges.get(id) else {
                continue;
            };
            let Value::Array(depends) = package
                .metadata
                .entry("DependsOn".into())
                .or_insert_with(|| Value::Array(Vec::new()))
            else {
                continue;
            };
            for target in extra.iter().filter(|t| ids.contains(*t)) {
                if !depends.iter().any(|d| d == target) {
                    depends.push(target.clone().into());
                }
            }
            depends.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
        }
    }
}

/// From the project document of a pnpm v9 lockfile: the `name@version` of every package an importer
/// declares, including through an alias or as optional, and the aliased dependencies of each snapshot.
fn pnpm_aliases(text: &str) -> (BTreeSet<String>, BTreeMap<String, Vec<String>>) {
    let unquote = |s: &str| s.trim().trim_matches(['\'', '"']).to_owned();
    // An alias resolves to `name@version`; a plain version, link or URL does not start with a name.
    let alias = |value: &str| {
        let at = value.get(1..)?.find('@')? + 1;
        let (name, version) = (&value[..at], &value[at + 1..]);
        let bare = name
            .strip_prefix('@')
            .and_then(|n| n.split_once('/'))
            .map_or(name, |(_, n)| n);
        (version.starts_with(|c: char| c.is_ascii_digit())
            && !bare.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"@/-._~".contains(&b)))
        .then(|| value.to_owned())
    };
    for document in text.split("\n---") {
        let (mut section, mut sub, mut key, mut dep) = ("", "", String::new(), String::new());
        let (mut version, mut env) = (0.0, false);
        let mut direct = BTreeSet::new();
        let mut edges = BTreeMap::<String, Vec<String>>::new();
        for line in document.lines() {
            let indent = line.len() - line.trim_start_matches(' ').len();
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let (name, value) = trimmed
                .split_once(": ")
                .unwrap_or((trimmed.trim_end_matches(':'), ""));
            match indent {
                0 => {
                    section = name;
                    if name == "lockfileVersion" {
                        version = unquote(value).parse().unwrap_or(0.0);
                    }
                }
                2 => key = unquote(name),
                4 => {
                    sub = name;
                    env |= section == "importers"
                        && matches!(name, "configDependencies" | "packageManagerDependencies");
                }
                6 if section == "importers" => dep = unquote(name),
                6 if section == "snapshots"
                    && matches!(sub, "dependencies" | "optionalDependencies") =>
                {
                    if let Some(target) = alias(&unquote(value)) {
                        edges.entry(key.clone()).or_default().push(target);
                    }
                }
                8 if section == "importers"
                    && name == "version"
                    && matches!(
                        sub,
                        "dependencies" | "devDependencies" | "optionalDependencies"
                    ) =>
                {
                    let value = unquote(value);
                    let value = value.split_once('(').map_or(value.as_str(), |(v, _)| v);
                    match alias(value) {
                        Some(target) => direct.insert(target),
                        None if sub == "optionalDependencies" => {
                            direct.insert(format!("{dep}@{value}"))
                        }
                        None => false,
                    };
                }
                _ => (),
            }
        }
        if version >= 9.0 && !env {
            return (direct, edges);
        }
    }
    Default::default()
}

fn alias_advisories(
    ctx: &Context,
    renamed: &[(usize, String, String)],
) -> Result<Vec<Vulnerability>> {
    let components: BTreeSet<_> = renamed.iter().map(|(_, n, v)| (n, v)).collect();
    let flat = components
        .iter()
        .map(|(n, v)| ("npm", n.as_str(), v.as_str()));
    if let Some(rows) = matched(ctx, flat) {
        return Ok(rows
            .into_iter()
            .flat_map(|r| r.vulnerabilities.unwrap_or_default())
            .collect());
    }
    ctx.cli.fallback("recheck", "supplemental");
    let components: Vec<_> = components
        .into_iter()
        .map(|(name, version)| {
            let purl = format!(
                "pkg:npm/{}@{}",
                name.replace('@', "%40"),
                version.replace('+', "%2B")
            );
            serde_json::json!({"type":"library","name":name,"version":version,"purl":purl})
        })
        .collect();
    let input = tempfile::Builder::new().suffix(".cdx.json").tempfile()?;
    tool::write_input(
        &input,
        &serde_json::json!({"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":components}),
    )?;
    let mut cmd = scan(ctx, "sbom", "vuln");
    cmd.args([
        "--list-all-pkgs=false",
        "--format",
        "template",
        "--template",
        RECHECK,
    ])
    .arg(input.path());
    let rows: Vec<Row> = tool::advisory_json(&mut cmd, ctx.cli.timeout)?;
    Ok(rows
        .into_iter()
        .flat_map(|r| r.vulnerabilities.unwrap_or_default())
        .collect())
}

/// Maps a yarn.lock entry's Trivy identity, its first pattern's name and resolved version, to the
/// registry package it installs when an `npm:` alias makes the two differ. Berry records the package
/// in `resolution`; v1 only in the pattern, where a bare `alias@npm:name` could also be a dist-tag.
fn yarn_aliases(text: &str) -> BTreeMap<(String, String), String> {
    let mut blocks: Vec<[Option<&str>; 3]> = Vec::new();
    for line in text.lines() {
        if !line.starts_with([' ', '#']) && line.ends_with(':') {
            let first = line
                .trim_end_matches(':')
                .split(", ")
                .next()
                .unwrap_or_default();
            blocks.push([Some(first.trim_matches('"')), None, None]);
        } else if let Some(block) = blocks.last_mut() {
            if let Some(v) = line.strip_prefix("  version") {
                block[1] = Some(v.trim_start_matches(':').trim().trim_matches('"'));
            } else if let Some(r) = line.strip_prefix("  resolution:") {
                block[2] = Some(r.trim().trim_matches('"'));
            }
        }
    }
    let valid = |name: &str| {
        let bare = match name.strip_prefix('@') {
            Some(scoped) => match scoped.split_once('/') {
                Some((scope, rest)) if !scope.is_empty() => scope
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-._~".contains(&b))
                    .then_some(rest),
                _ => None,
            },
            None => Some(name),
        };
        bare.is_some_and(|n| {
            !n.is_empty()
                && !n.starts_with(['.', '_'])
                && n.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-._~".contains(&b))
        })
    };
    let mut seen = BTreeMap::<(String, String), Option<String>>::new();
    for [first, version, resolution] in blocks {
        let (Some(first), Some(version)) = (first, version) else {
            continue;
        };
        let Some(at) = first.get(1..).and_then(|s| s.find('@')) else {
            continue;
        };
        let (name, spec) = (&first[..=at], &first[at + 2..]);
        let real = match resolution {
            Some(r) => r.get(1..).and_then(|s| s.find("@npm:")).map(|i| &r[..=i]),
            None => match spec.strip_prefix("npm:") {
                Some(target) => match target.get(1..).and_then(|s| s.find('@')) {
                    Some(i) => Some(&target[..=i]),
                    None => target.starts_with('@').then_some(target),
                },
                None => Some(name),
            },
        };
        let Some(real) = real.filter(|r| valid(r)) else {
            continue;
        };
        seen.entry((name.to_owned(), version.to_owned()))
            .and_modify(|old| {
                if old.as_deref() != Some(real) {
                    *old = None
                }
            })
            .or_insert_with(|| Some(real.to_owned()));
    }
    seen.into_iter()
        .filter_map(|(key, real)| real.filter(|r| *r != key.0).map(|r| (key, r)))
        .collect()
}

pub fn list<'a>(v: &'a Value, key: &str) -> Result<&'a [Value]> {
    match &v[key] {
        Value::Array(a) => Ok(a),
        Value::Null => Ok(&[]),
        _ => anyhow::bail!("expected array"),
    }
}

pub fn results(v: &Value) -> Result<&[Value]> {
    ensure!(v["SchemaVersion"] == 2, "unsupported Trivy report");
    list(v, "Results")
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct TrivyReport {
    schema_version: u8,
    results: Option<Vec<Row>>,
    #[serde(flatten)]
    metadata: BTreeMap<String, Value>,
}

impl TrivyReport {
    pub fn write_conversion_input(mut self, file: impl std::io::Write) -> Result<()> {
        // Anonymous Cargo roots lose the lockfile path on recheck. Unversioned uv workspace
        // members are project code, not installed packages.
        for row in self.results.iter_mut().flatten() {
            let uv = row.package_type.as_deref() == Some("uv");
            if let Some(packages) = &mut row.packages {
                packages.retain(|p| {
                    let filled = |key: &str| {
                        p.metadata
                            .get(key)
                            .and_then(Value::as_str)
                            .is_some_and(|s| !s.is_empty())
                    };
                    match p.relationship.as_deref() {
                        Some("root") => filled("Name") && (!uv || filled("Version")),
                        Some("workspace") if uv => filled("Version"),
                        _ => true,
                    }
                });
            }
        }
        tool::write_input(file, &self)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
struct Row {
    target: String,
    #[serde(rename = "Type")]
    package_type: Option<String>,
    class: Option<String>,
    packages: Option<Vec<Package>>,
    #[serde(skip_serializing)]
    vulnerabilities: Option<Vec<Vulnerability>>,
    #[serde(skip_serializing)]
    licenses: Option<Vec<Value>>,
}

#[derive(Deserialize, Serialize)]
struct Package {
    #[serde(rename = "ID", skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    #[serde(rename = "Relationship", skip_serializing_if = "Option::is_none")]
    relationship: Option<String>,
    #[serde(flatten)]
    metadata: BTreeMap<String, Value>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
struct Vulnerability {
    #[serde(rename = "VulnerabilityID")]
    id: String,
    #[serde(rename = "VendorIDs")]
    vendor_ids: Option<Vec<Value>>,
    pkg_name: String,
    pkg_path: Option<String>,
    installed_version: String,
    fixed_version: Option<String>,
    title: Option<String>,
    #[serde(default)]
    severity: Value,
}

#[cfg(test)]
pub fn parse(ctx: &Context, report: TrivyReport, kind: &str) -> Result<Vec<Finding>> {
    ensure!(report.schema_version == 2, "unsupported Trivy report");
    take_findings(
        ctx,
        &mut report.results.unwrap_or_default(),
        kind,
        kind == "image",
    )
}

fn take_findings(
    ctx: &Context,
    rows: &mut [Row],
    kind: &str,
    inventory: bool,
) -> Result<Vec<Finding>> {
    let mut findings = Vec::new();
    for row in rows {
        let target = row.target.as_str();
        // Trivy leaves the target empty for some third-party SBOMs without manifest paths.
        ensure!(!target.is_empty() || inventory, "missing target");
        let file = ctx.file(target);
        for vuln in row.vulnerabilities.take().unwrap_or_default() {
            let id = vuln.id;
            let package = vuln.pkg_name;
            let version = vuln.installed_version;
            ensure!(
                !id.is_empty() && !package.is_empty() && !version.is_empty(),
                "missing vulnerability field"
            );
            let mut ids = vec![id.clone()];
            ids.extend(
                vuln.vendor_ids
                    .unwrap_or_default()
                    .iter()
                    .filter_map(Value::as_str)
                    .filter(|s| s.starts_with("CVE-") || s.starts_with("GHSA-"))
                    .map(String::from),
            );
            findings.push(
                Finding {
                    scope: ctx.scope(kind),
                    package_type: row.package_type.clone(),
                    ecosystem: crate::upgrade::ecosystem(
                        row.package_type.as_deref().unwrap_or_default(),
                    ),
                    dependency: Some(Default::default()),
                    tool: "trivy".into(),
                    title: format!("{id} in {package} {version}"),
                    severity: Severity::parse(&vuln.severity),
                    detail: vuln.title.unwrap_or_else(|| id.clone()),
                    rule_id: id,
                    package: Some(package),
                    installed_version: Some(version.clone()),
                    fixed_version: vuln.fixed_version,
                    ids,
                    file: vuln
                        .pkg_path
                        .as_deref()
                        .map_or_else(|| file.clone(), |path| ctx.file(path)),
                    ..Default::default()
                }
                .identify(&version),
            );
        }
        if let Some(licenses) = row.licenses.take() {
            append_licenses(ctx, target, &licenses, &mut findings)?;
        }
    }
    Ok(findings)
}

fn append_licenses(
    ctx: &Context,
    target: &str,
    licenses: &[Value],
    findings: &mut Vec<Finding>,
) -> Result<()> {
    let file = ctx.file(target);
    for lic in licenses {
        let name = required(lic, "Name")?;
        let pkg = lic["PkgName"].as_str().unwrap_or(target);
        findings.push(
            Finding {
                scope: ctx.scope("license"),
                dependency: Some(Default::default()),
                tool: "trivy".into(),
                rule_id: format!("license/{name}"),
                title: format!("{pkg}: {name}"),
                severity: Severity::parse(&lic["Severity"]),
                detail: format!(
                    "License category: {}",
                    lic["Category"].as_str().unwrap_or("unclassified")
                ),
                package: Some(pkg.into()),
                license_file_only: lic["PkgName"].as_str().is_none(),
                file: file.clone(),
                ..Default::default()
            }
            .identify(""),
        );
    }
    Ok(())
}

#[test]
fn includes_low_risk_licenses_and_fixes() {
    let v = serde_json::from_str(include_str!("../../fixtures/json/deps.json")).unwrap();
    let f = parse(&crate::fixture(), v, "deps").unwrap();
    assert_eq!(f.len(), 2);
    assert_eq!(f[0].fixed_version.as_deref(), Some("4.17.12"));
    assert_eq!(f[1].severity, Severity::Low);
    assert_eq!(f[1].scope, "license:repo");
    assert!(serde_json::from_str::<TrivyReport>("null").is_err());
}

#[test]
fn conversion_input_preserves_metadata_and_only_omits_project_rows() -> Result<()> {
    let report: TrivyReport = serde_json::from_value(
        serde_json::json!({"SchemaVersion":2,"ArtifactName":"fixture","Results":[
            {"Target":"Cargo.lock","Type":"cargo","Class":"lang-pkgs","Packages":[
                {"Relationship":"root","Name":""},
                {"ID":"demo","Relationship":"root","Name":"demo"},
                {"Name":"dep","DependsOn":["other"],"Version":"1"}
            ]},
            {"Target":"uv.lock","Type":"uv","Class":"lang-pkgs","Packages":[
                {"Relationship":"root","Name":"dynamic"},
                {"Relationship":"workspace","Version":""},
                {"Relationship":"workspace","Name":"member","Version":"1"},
                {"Relationship":"direct","Name":"other"}
            ]},
            {"Target":"empty","Type":null,"Class":null,"Packages":null}
        ]}),
    )?;
    let mut data = serde_json::to_value(&report)?;
    let mut bytes = Vec::new();
    report.write_conversion_input(&mut bytes)?;
    data["Results"][0]["Packages"]
        .as_array_mut()
        .unwrap()
        .remove(0);
    data["Results"][1]["Packages"]
        .as_array_mut()
        .unwrap()
        .drain(..2);
    assert_eq!(bytes, serde_json::to_vec(&data)?);
    Ok(())
}

#[test]
fn trivy_projection_preserves_paths_aliases_and_validation() {
    let mut report: Value =
        serde_json::from_str(include_str!("../../fixtures/json/deps.json")).unwrap();
    let vuln = &mut report["Results"][0]["Vulnerabilities"][0];
    vuln["VendorIDs"] = serde_json::json!(["GHSA-test", "CVE-2019-0001", "other", null]);
    vuln["PkgPath"] = "/data/repo/nested/package.json".into();
    vuln["Title"] = Value::Null;
    let check = |v: &Value| {
        parse(
            &crate::fixture(),
            serde_json::from_value(v.clone())?,
            "deps",
        )
    };
    let rows = check(&report).unwrap();
    assert_eq!(
        rows[0].ids,
        ["CVE-2019-10744", "GHSA-test", "CVE-2019-0001"]
    );
    assert_eq!(rows[0].file.as_deref(), Some("nested/package.json"));
    assert_eq!(rows[0].detail, rows[0].rule_id);
    let mut compact: Vec<Row> = serde_json::from_value(serde_json::json!([{
        "Target": "package-lock.json", "Type": "npm",
        "Vulnerabilities": [["CVE-2019-10744", ["GHSA-test","CVE-2019-0001","other",null],
            "lodash", "/data/repo/nested/package.json", "4.17.10", "4.17.12", null, "CRITICAL"]]
    }]))
    .unwrap();
    let projected = take_findings(&crate::fixture(), &mut compact, "deps", false).unwrap();
    assert_eq!(
        serde_json::to_value(&projected[0]).unwrap(),
        serde_json::to_value(&rows[0]).unwrap()
    );
    report["Results"][0]["Vulnerabilities"][0]["InstalledVersion"] = "".into();
    assert!(check(&report).is_err());
    report["Results"][0]["Vulnerabilities"] = Value::Null;
    assert_eq!(check(&report).unwrap().len(), 1);
    report["SchemaVersion"] = 3.into();
    assert!(check(&report).is_err());
}

#[test]
fn pnpm_aliases_restore_direct_packages_and_edges() {
    let lock = "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    configDependencies:\n      x:\n        \
                version: x@1.0.0\n---\nlockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      \
                old-lodash:\n        specifier: npm:lodash@4.17.10\n        version: lodash@4.17.10\n      \
                react:\n        specifier: ^18\n        version: 18.2.0\n      local:\n        specifier: link:../l\n        \
                version: link:../l\n    optionalDependencies:\n      fsevents:\n        specifier: ^2\n        \
                version: 2.3.3\n  packages/a:\n    devDependencies:\n      '@t/x':\n        specifier: npm:@types/y@1\n        \
                version: '@types/y@1.0.0(react@18.2.0)'\n\npackages:\n\n  lodash@4.17.10:\n    resolution: {}\n\n\
                snapshots:\n\n  lodash@4.17.11: {}\n\n  '@w/wrapper@1.0.0(react@18.2.0)':\n    dependencies:\n      \
                inner: lodash@4.17.11\n      react: 18.2.0\n      tar: https://x/y.tgz\n";
    let (direct, edges) = pnpm_aliases(lock);
    assert_eq!(
        direct.into_iter().collect::<Vec<_>>(),
        ["@types/y@1.0.0", "fsevents@2.3.3", "lodash@4.17.10"]
    );
    assert_eq!(
        edges.into_iter().collect::<Vec<_>>(),
        [(
            "@w/wrapper@1.0.0(react@18.2.0)".to_owned(),
            vec!["lodash@4.17.11".to_owned()]
        )]
    );
    assert_eq!(
        pnpm_aliases(&lock.replace("'9.0'", "'6.0'")),
        Default::default()
    );
}

#[test]
fn yarn_aliases_name_the_installed_package() {
    let berry = r#"__metadata:
  version: 8

"@typescript/native@npm:typescript@7.0.2, typescript@npm:^5.6 || 6 || 7":
  version: 7.0.2
  resolution: "typescript@npm:7.0.2"

"typescript@npm:@typescript/typescript6@6.0.2":
  version: 6.0.2
  resolution: "@typescript/typescript6@npm:6.0.2"

"foo-ms@npm:ms":
  version: 2.1.3
  resolution: "ms@npm:2.1.3"

"lodash@npm:4.17.10":
  version: 4.17.10
  resolution: "lodash@npm:4.17.10"

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."

"typescript@patch:typescript@npm%3A@typescript/typescript6@6.0.2#optional!builtin<compat/typescript>":
  version: 6.0.2
  resolution: "typescript@patch:@typescript/typescript6@npm%3A6.0.2#optional!builtin<compat/typescript>::version=6.0.2&hash=5786d5"

"bad@npm:Not-A-Name@1":
  version: 1.0.0
  resolution: "Not-A-Name@npm:1.0.0"
"#;
    let v1 = r#"# yarn lockfile v1


"string-width-cjs@npm:string-width@^4.2.0", string-width@^4.1.0:
  version "4.2.3"
  resolved "https://registry.yarnpkg.com/string-width/-/string-width-4.2.3.tgz"

"foo-uuid@npm:@types/uuid":
  version "9.0.7"

"foo-ms@npm:ms":
  version "2.1.3"

"node-gyp@npm:latest":
  version "10.0.1"

"clash@npm:a@1":
  version "1.0.0"

"clash@npm:b@1":
  version "1.0.0"

"same@npm:lodash@1":
  version "4.17.21"

same@4.17.21:
  version "4.17.21"
"#;
    let pairs = |text| {
        yarn_aliases(text)
            .into_iter()
            .map(|((n, v), r)| format!("{n}@{v}={r}"))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        pairs(berry),
        [
            "@typescript/native@7.0.2=typescript",
            "foo-ms@2.1.3=ms",
            "typescript@6.0.2=@typescript/typescript6",
        ]
    );
    assert_eq!(
        pairs(v1),
        [
            "foo-uuid@9.0.7=@types/uuid",
            "string-width-cjs@4.2.3=string-width"
        ]
    );
}
