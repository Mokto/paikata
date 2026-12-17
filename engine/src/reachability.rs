mod cargo;

use crate::parsers::{self, php};

use crate::{
    Analysis, Context, Finding, Reason, dependency::Kind, evidence,
    scanners::trivy::ConfigurationIssue,
};
use anyhow::{Result, ensure};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

#[derive(Default)]
pub struct Usage {
    issues: std::sync::Mutex<Vec<ConfigurationIssue>>,
}

#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
enum Level {
    #[default]
    Unknown,
    Imported,
    PackageCall,
    AffectedCall,
}

#[derive(Clone, Default, Serialize)]
pub struct Evidence {
    #[serde(skip)]
    pub(crate) symbols: Symbols,
    level: Level,
    #[serde(skip_serializing_if = "Option::is_none")]
    file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    symbol: Option<String>,
}

pub type Symbols = BTreeMap<String, BTreeSet<String>>;

/// Whether a file contains any of `words`, read in bounded chunks up to `limit` bytes.
fn mentions(path: &Path, words: &[&str], limit: u64, deadline: Instant) -> Result<bool> {
    use std::io::Read;
    let mut file = crate::regular_file(path)?.take(limit);
    let overlap = words.iter().map(|w| w.len()).max().unwrap_or(1) - 1;
    let mut window = Vec::with_capacity((1 << 20) + overlap);
    let mut buf = vec![0; 1 << 20];
    loop {
        ensure!(Instant::now() < deadline, crate::Reason::Timeout);
        let n = file.read(&mut buf)?;
        if n == 0 {
            return Ok(false);
        }
        window.extend_from_slice(&buf[..n]);
        if words
            .iter()
            .any(|w| window.windows(w.len()).any(|chunk| chunk == w.as_bytes()))
        {
            return Ok(true);
        }
        window.drain(..window.len().saturating_sub(overlap));
    }
}

impl Finding {
    pub fn add_symbols(&mut self, symbols: &Symbols) {
        for (path, names) in symbols {
            self.reachability
                .get_or_insert_default()
                .symbols
                .entry(path.clone())
                .or_default()
                .extend(names.iter().cloned());
        }
    }
}

type RustBounds = BTreeMap<&'static str, BTreeMap<&'static str, Vec<semver::VersionReq>>>;
static RUST_BOUNDS: std::sync::LazyLock<RustBounds> = std::sync::LazyLock::new(|| {
    serde_json::from_str(include_str!("reachability/rustsec.json")).unwrap()
});

pub fn symbols(
    out: &mut Symbols,
    affected: &[serde_json::Value],
    ecosystem: &str,
    package: &str,
    advisory: &str,
    version: &str,
) {
    let mut entries = affected
        .iter()
        .filter(|a| a["package"]["ecosystem"] == ecosystem && a["package"]["name"] == package);
    let Some(entry) = entries.next() else { return };
    // OSV matched the advisory, not a particular affected block with its own version range.
    if entries.next().is_some() {
        return;
    }
    if ecosystem == "crates.io" {
        let Some(bounds) = RUST_BOUNDS.get(advisory) else {
            return;
        };
        let Ok(version) = semver::Version::parse(version) else {
            return;
        };
        if !version.pre.is_empty() {
            return;
        }
        let krate = package.replace('-', "_");
        for function in entry["ecosystem_specific"]["affects"]["functions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| s.as_str())
        {
            if let Some((root, name)) = function.split_once("::")
                && root == krate
                && !name.contains("::")
                && bounds
                    .get(function)
                    .is_some_and(|ranges| ranges.iter().any(|r| r.matches(&version)))
            {
                out.entry(krate.clone())
                    .or_default()
                    .insert(name.to_owned());
            }
        }
        return;
    }
    for import in entry["ecosystem_specific"]["imports"]
        .as_array()
        .into_iter()
        .flatten()
    {
        if let (Some(path), Some(names)) = (import["path"].as_str(), import["symbols"].as_array()) {
            out.entry(path.into()).or_default().extend(
                names
                    .iter()
                    .filter_map(|s| s.as_str())
                    .filter(|s| !s.contains('.'))
                    .map(str::to_owned),
            );
        }
    }
}

fn npm_symbol(package: &str, symbol: &str, ids: &[String]) -> bool {
    ids.iter().any(|id| {
        matches!(
            (package, id.as_str(), symbol),
            ("lodash" | "lodash-es", "GHSA-35jh-r3h4-6jhm", "template")
                | (
                    "lodash" | "lodash-es",
                    "GHSA-29mw-wpgm-hmr9",
                    "toNumber" | "trim" | "trimEnd"
                )
                | (
                    "lodash" | "lodash-es",
                    "GHSA-p6mc-m468-83gw",
                    "setWith" | "updateWith" | "zipObjectDeep"
                )
                | (
                    "lodash",
                    "GHSA-4xc9-xhrj-v574",
                    "defaultsDeep" | "merge" | "mergeWith"
                )
                | (
                    "lodash" | "lodash-es" | "lodash-amd",
                    "GHSA-jf85-cpcp-j695",
                    "defaultsDeep"
                )
                | (
                    "lodash" | "lodash-es" | "lodash-amd",
                    "GHSA-xxjr-mmjv-4gpg",
                    "unset" | "omit" | "pullAt"
                )
                | ("validator", "GHSA-9965-vmph-33xx", "isURL")
                | ("validator", "GHSA-vghf-hv5q-vc2g", "isLength")
                | (
                    "jsonwebtoken",
                    "GHSA-qwph-4952-7xr6" | "GHSA-27h2-hvpr-p74q",
                    "verify"
                )
        )
    })
}

type Packages = BTreeMap<String, Vec<usize>>;

fn record(rows: &mut [Finding], packages: &Packages, file: &Path, usage: parsers::Usage) {
    let path = usage.module;
    if path.split('/').any(|p| matches!(p, "" | "." | "..")) {
        return;
    }
    let mut name = if file.extension().is_some_and(|ext| ext == "py") {
        path.split('.').next().unwrap()
    } else {
        path
    };
    loop {
        if let Some(indices) = packages.get(name) {
            // A dot import doesn't tell us which unqualified calls belong to this package.
            if usage.dot
                && !indices.iter().any(|&i| {
                    rows[i]
                        .reachability
                        .as_ref()
                        .unwrap()
                        .symbols
                        .get(path)
                        .is_some_and(|names| names.contains(usage.call.unwrap()))
                })
            {
                return;
            }
            for &i in indices {
                let row = &mut rows[i];
                let current = row.reachability.as_mut().unwrap();
                let affected = usage.call.and_then(|symbol| match row.ecosystem? {
                    "npm" => {
                        let export = if path == name {
                            symbol
                        } else if symbol == "default" && matches!(name, "lodash" | "lodash-es") {
                            let subpath = &path[name.len() + 1..];
                            subpath.strip_suffix(".js").unwrap_or(subpath)
                        } else {
                            return None;
                        };
                        npm_symbol(name, export, &row.ids).then_some(export)
                    }
                    "pypi" => row
                        .ids
                        .iter()
                        .any(|id| {
                            matches!(
                                (path, id.as_str(), symbol),
                                (
                                    "yaml",
                                    "GHSA-8q59-q68h-6hv4" | "PYSEC-2021-142",
                                    "full_load"
                                ) | ("yaml", "GHSA-rprw-h62v-c2w7" | "PYSEC-2018-49", "load")
                                    | ("numpy", "GHSA-9fq2-x9r6-wfmf", "load")
                                    | (
                                        "PIL.ImageFont",
                                        "GHSA-8ghj-p4vj-mr35" | "PYSEC-2023-227",
                                        "truetype"
                                    )
                            )
                        })
                        .then_some(symbol),
                    _ => current
                        .symbols
                        .get(path)?
                        .contains(symbol)
                        .then_some(symbol),
                });
                let level = match (affected, usage.call) {
                    (Some(_), _) => Level::AffectedCall,
                    (_, Some(_)) => Level::PackageCall,
                    _ => Level::Imported,
                };
                if level > current.level {
                    current.level = level;
                    current.file = Some(file.to_string_lossy().into_owned());
                    current.line = Some(usage.line);
                    current.symbol = affected.map(str::to_owned);
                }
            }
            return;
        }
        let Some((parent, _)) = name.rsplit_once('/') else {
            return;
        };
        name = parent;
    }
}

/// A Composer PSR-4 or PSR-0 namespace prefix, lowercased without a trailing separator.
struct Namespace {
    prefix: String,
    psr0: bool,
    package: String,
}

fn autoload(lock: &serde_json::Value) -> Option<Vec<Namespace>> {
    let mut out = Vec::new();
    for section in ["packages", "packages-dev"] {
        let Some(packages) = lock.get(section) else {
            continue;
        };
        for package in packages.as_array()? {
            let name = package["name"].as_str()?;
            for (standard, psr0) in [("psr-4", false), ("psr-0", true)] {
                let map = &package["autoload"][standard];
                // PHP encodes an empty map as [].
                if map.is_null() || map.as_array().is_some_and(Vec::is_empty) {
                    continue;
                }
                for prefix in map.as_object()?.keys() {
                    let prefix = prefix.trim_end_matches('\\').to_ascii_lowercase();
                    if !prefix.is_empty() {
                        out.push(Namespace {
                            prefix,
                            psr0,
                            package: name.to_owned(),
                        });
                    }
                }
            }
        }
    }
    Some(out)
}

/// The package with the longest prefix that owns a name; none when two packages share it.
fn owner<'t>(table: &'t [Namespace], fqn: &str) -> Option<&'t str> {
    let mut best: Option<&Namespace> = None;
    let mut tied = false;
    for entry in table {
        let Some(rest) = fqn.strip_prefix(entry.prefix.as_str()) else {
            continue;
        };
        if !(rest.is_empty()
            || rest.starts_with('\\')
            || entry.psr0 && (rest.starts_with('_') || entry.prefix.ends_with('_')))
        {
            continue;
        }
        match best {
            Some(b) if b.prefix.len() > entry.prefix.len() => {}
            Some(b) if b.prefix.len() == entry.prefix.len() => tied |= b.package != entry.package,
            _ => {
                best = Some(entry);
                tied = false;
            }
        }
    }
    best.filter(|_| !tied).map(|b| b.package.as_str())
}

fn python_module(package: &str) -> String {
    match package.to_ascii_lowercase().as_str() {
        "pyyaml" => "yaml".into(),
        "pillow" => "PIL".into(),
        name => name.replace('-', "_"),
    }
}

fn pins(src: &str) -> BTreeMap<String, &str> {
    let mut pins = BTreeMap::new();
    for line in src.lines() {
        let line = line.split('#').next().unwrap().trim();
        let name = line
            .split(|c: char| !c.is_ascii_alphanumeric() && !"-_.".contains(c))
            .next()
            .unwrap();
        if name.is_empty() {
            continue;
        }
        let version = line[name.len()..]
            .trim_start()
            .strip_prefix("==")
            .unwrap_or_default();
        pins.entry(python_module(name))
            .and_modify(|v| *v = "")
            .or_insert(version.trim());
    }
    pins
}

impl Analysis for Usage {
    fn name(&self) -> &'static str {
        "dependency reachability"
    }
    fn prefixes(&self) -> &'static [&'static str] {
        &["reachability"]
    }
    fn issues(&self) -> Vec<ConfigurationIssue> {
        std::mem::take(&mut self.issues.lock().unwrap())
    }
    fn run(&self, ctx: &Context, rows: &mut Vec<Finding>) -> Result<()> {
        let mut manifests = BTreeMap::<PathBuf, Packages>::new();
        let scope = ctx.scope("deps");
        for (i, row) in rows.iter_mut().enumerate() {
            if row.scope != scope
                || !matches!(
                    row.ecosystem,
                    Some("golang" | "npm" | "pypi" | "cargo" | "composer")
                )
            {
                continue;
            }
            row.reachability.get_or_insert_default();
            let (Some(file), Some(name)) = (&row.file, &row.package) else {
                continue;
            };
            let kind = row.dependency.as_ref().map(|d| &d.kind);
            let requirements =
                row.ecosystem == Some("pypi") && Path::new(file).ends_with("requirements.txt");
            if !matches!(kind, Some(Kind::Direct))
                && (!requirements || matches!(kind, Some(Kind::Transitive)))
            {
                continue;
            }
            let module = match row.ecosystem {
                Some("pypi") => python_module(name),
                Some("cargo") => name.replace('-', "_"),
                _ => name.clone(),
            };
            manifests
                .entry(file.into())
                .or_default()
                .entry(module)
                .or_default()
                .push(i);
        }
        let deadline = Instant::now() + Duration::from_secs(ctx.cli.timeout.min(600));
        let root = Path::new(&ctx.input);
        let mut remaining = 128 * 1024 * 1024;
        let mut complete = true;
        let mut problem = crate::Reason::ExtractionFailed;
        let mut namespaces = BTreeMap::<PathBuf, Vec<Namespace>>::new();
        let mut skipped = BTreeMap::new();
        for (path, packages) in &mut manifests {
            ensure!(Instant::now() < deadline, crate::Reason::Timeout);
            let bytes;
            let composer = path.ends_with("composer.lock");
            let pins = if path.ends_with("requirements.txt") || composer {
                let file = root.join(path);
                let limit = if composer { 8 } else { 1 } * 1024 * 1024;
                let read = || -> Result<_> {
                    ensure!(file.starts_with(root) && file.canonicalize()? == file);
                    evidence(&file, limit)
                };
                let Ok(input) = read() else {
                    complete = false;
                    packages.clear();
                    continue;
                };
                bytes = input;
                ensure!(
                    bytes.len() as u64 <= remaining,
                    crate::Reason::ResourceLimit
                );
                remaining -= bytes.len() as u64;
                if composer {
                    let Some(table) = serde_json::from_slice(&bytes)
                        .ok()
                        .and_then(|lock| autoload(&lock))
                    else {
                        complete = false;
                        packages.clear();
                        continue;
                    };
                    namespaces.insert(path.clone(), table);
                    None
                } else {
                    let Ok(src) = std::str::from_utf8(&bytes) else {
                        complete = false;
                        packages.clear();
                        continue;
                    };
                    Some(pins(src))
                }
            } else {
                None
            };
            packages.retain(|name, indices| {
                let first = &rows[indices[0]];
                let Some(version) = first.installed_version.as_deref() else {
                    return false;
                };
                pins.as_ref()
                    .is_none_or(|pins| pins.get(name) == Some(&version))
                    && indices.iter().all(|&i| {
                        rows[i].installed_version == first.installed_version
                            && rows[i].package == first.package
                    })
            });
        }
        if manifests.values().all(Packages::is_empty) {
            ensure!(complete, problem);
            return Ok(());
        }
        let mut pending = vec![(PathBuf::new(), None, None, None, None, None)];
        let mut entries_left = 250_000;
        while let Some((dir, mut go, mut js, mut py, mut rust, mut php)) = pending.pop() {
            ensure!(Instant::now() < deadline, crate::Reason::Timeout);
            let mut entries = fs::read_dir(root.join(&dir))?
                .take(entries_left + 1)
                .collect::<std::io::Result<Vec<_>>>()?;
            ensure!(entries.len() <= entries_left, crate::Reason::ResourceLimit);
            entries_left -= entries.len();
            entries.sort_by_cached_key(|e| e.file_name());
            let has = |name: &str| {
                entries
                    .binary_search_by(|e| e.file_name().as_os_str().cmp(std::ffi::OsStr::new(name)))
                    .is_ok()
            };
            if has("go.mod") {
                go = manifests.get(&dir.join("go.mod"));
            }
            let select = |names: &[&str], boundary: &str, inherited| {
                let mut locks = names.iter().filter(|name| has(name));
                match locks.next() {
                    Some(lock) if locks.next().is_none() => {
                        manifests.get(&dir.join(lock)).filter(|p| !p.is_empty())
                    }
                    None if !has(boundary) => inherited,
                    _ => None,
                }
            };
            js = select(
                &[
                    "package-lock.json",
                    "npm-shrinkwrap.json",
                    "yarn.lock",
                    "pnpm-lock.yaml",
                    "bun.lock",
                    "bun.lockb",
                ],
                "package.json",
                js,
            );
            if has("setup.py") || has("setup.cfg") || has("Pipfile") {
                py = None;
            }
            py = select(
                &[
                    "requirements.txt",
                    "poetry.lock",
                    "Pipfile.lock",
                    "uv.lock",
                    "pdm.lock",
                ],
                "pyproject.toml",
                py,
            );
            let locked = has("Cargo.lock");
            if locked {
                rust = manifests
                    .get(&dir.join("Cargo.lock"))
                    .filter(|p| !p.is_empty())
                    .map(|p| std::sync::Arc::new(cargo::Crate::locked(p)));
            }
            if has("Cargo.toml")
                && let Some(parent) = &rust
            {
                rust = parent
                    .manifest(&root.join(&dir), locked, rows, &mut remaining)
                    .unwrap_or_else(|_| {
                        complete = false;
                        skipped.insert(dir.join("Cargo.toml"), Reason::ExtractionFailed);
                        None
                    });
            }
            let crates = rust.as_ref().filter(|c| c.active());
            let lock = dir.join("composer.lock");
            php = select(&["composer.lock"], "composer.json", php.map(|(p, _)| p))
                .and_then(|p| Some((p, namespaces.get(&lock).or(php.map(|(_, n)| n))?)));
            for entry in &entries {
                let name = entry.file_name();
                let kind = entry.file_type()?;
                if kind.is_dir() {
                    // `.yarn` holds Yarn's own release, plugins and cache, not project code.
                    if !matches!(
                        name.to_str(),
                        Some(".git" | "node_modules" | "vendor" | ".yarn")
                    ) {
                        let child_py =
                            if matches!(name.to_str(), Some(".venv" | "venv" | "__pycache__")) {
                                None
                            } else {
                                py
                            };
                        let child_rust = if name == "target" { None } else { rust.clone() };
                        pending.push((dir.join(name), go, js, child_py, child_rust, php));
                    }
                    continue;
                }
                // Yarn generates the Plug'n'Play loader; it maps packages and imports none of them.
                if matches!(name.to_str(), Some(".pnp.cjs" | ".pnp.loader.mjs")) {
                    continue;
                }
                let file = dir.join(name);
                let Some(ext) = file.extension().and_then(|e| e.to_str()) else {
                    continue;
                };
                let Some(packages) = (match ext {
                    "go" => go,
                    "py" => py,
                    "rs" => crates.map(|c| c.packages),
                    "php" => php.map(|(p, _)| p),
                    "js" | "jsx" | "ts" | "tsx" | "cjs" | "mjs" | "cts" | "mts" => js,
                    _ => None,
                }) else {
                    continue;
                };
                if !kind.is_file() || file.to_str().is_none() {
                    complete = false;
                    skipped.insert(file, Reason::ExtractionFailed);
                    continue;
                }
                ensure!(Instant::now() < deadline, crate::Reason::Timeout);
                let size = entry.metadata()?.len();
                if size == 0 {
                    continue;
                }
                if size > 1024 * 1024 {
                    // Python, JavaScript and Go reach a package only through these keywords.
                    let markers: &[&str] = match ext {
                        "py" | "go" => &["import"],
                        "rs" | "php" => &[],
                        _ => &["import", "require"],
                    };
                    let unused = !markers.is_empty() && size <= remaining && {
                        remaining -= size;
                        !mentions(&entry.path(), markers, size, deadline).unwrap_or(true)
                    };
                    if !unused {
                        problem = crate::Reason::ResourceLimit;
                        complete = false;
                        skipped.insert(file, Reason::ResourceLimit);
                    }
                    continue;
                }
                ensure!(size <= remaining, crate::Reason::ResourceLimit);
                remaining -= size;
                let mut parsed = || -> Result<()> {
                    let bytes = evidence(&entry.path(), 1024 * 1024)?;
                    if let Some((_, table)) = php.filter(|_| ext == "php") {
                        for name in php::names(std::str::from_utf8(&bytes)?, deadline)? {
                            if let Some(package) = owner(table, &name.fqn) {
                                let usage = parsers::Usage {
                                    module: package,
                                    call: name.call.then_some(""),
                                    line: name.line,
                                    dot: false,
                                };
                                record(rows, packages, &file, usage);
                            }
                        }
                        return Ok(());
                    }
                    let src = std::str::from_utf8(&bytes)?;
                    let usages = if ext == "py" && !src.contains('\0') {
                        ctx.python.usages(src, deadline)?
                    } else if ext == "rs" {
                        ctx.rust.usages(src, deadline, || {
                            crates.is_none_or(|c| c.mentioned(src, file.ends_with("build.rs")))
                        })?
                    } else {
                        parsers::parse(src, ext, deadline)?
                    };
                    for mut usage in usages {
                        if ext == "rs" {
                            let Some(name) = crates
                                .and_then(|c| c.module(usage.module, file.ends_with("build.rs")))
                            else {
                                continue;
                            };
                            usage.module = name;
                        }
                        if ext == "py" {
                            let name = usage.module.split('.').next().unwrap();
                            if has(name) || has(&format!("{name}.py")) {
                                continue;
                            }
                        }
                        record(rows, packages, &file, usage);
                    }
                    Ok(())
                };
                if parsed().is_err() {
                    if Instant::now() >= deadline {
                        return Err(crate::Reason::Timeout.into());
                    }
                    complete = false;
                    skipped.insert(file, Reason::ExtractionFailed);
                }
            }
        }
        self.issues
            .lock()
            .unwrap()
            .extend(skipped.into_iter().filter_map(|(file, reason)| {
                Some(ConfigurationIssue::source(
                    file.to_str()?.to_owned(),
                    None,
                    reason,
                ))
            }));
        ensure!(complete, problem);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn oversized_marker_search_spans_chunk_boundaries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("data.py");
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut body = vec![b'x'; (1 << 20) - 3];
        body.extend_from_slice(b"import yaml\n");
        std::fs::write(&path, &body).unwrap();
        assert!(mentions(&path, &["import"], 2 << 20, deadline).unwrap());
        assert!(!mentions(&path, &["import"], 1 << 20, deadline).unwrap());
        assert!(!mentions(&path, &["require"], 2 << 20, deadline).unwrap());
    }

    #[test]
    fn rust_functions_require_matching_osv_and_rustsec_evidence() {
        let block = json!({
            "package":{"name":"rand","ecosystem":"crates.io"},
            "ecosystem_specific":{"affects":{"functions":["rand::rng","rand::thread_rng","rand::other"]}}
        });
        let resolve = |blocks: &[_], advisory, version| {
            let mut names = Symbols::new();
            symbols(&mut names, blocks, "crates.io", "rand", advisory, version);
            names.remove("rand").unwrap_or_default()
        };
        let id = "RUSTSEC-2026-0097";
        let blocks = std::slice::from_ref(&block);
        assert_eq!(
            resolve(blocks, id, "0.8.5"),
            BTreeSet::from(["thread_rng".into()])
        );
        assert_eq!(
            resolve(blocks, id, "0.10.0"),
            BTreeSet::from(["rng".into()])
        );
        for version in ["0.6.1", "0.9", "0.9.0-beta.1", "bad"] {
            assert!(resolve(blocks, id, version).is_empty());
        }
        assert!(resolve(blocks, "unknown", "0.9.0").is_empty());
        assert!(resolve(&[block.clone(), block], id, "0.9.0").is_empty());
    }

    #[test]
    fn composer_namespaces_choose_one_owner() {
        let lock = json!({
            "packages": [
                {"name": "symfony/symfony", "autoload": {"psr-4": {"Symfony\\Component\\": "src/"}}},
                {"name": "symfony/mime", "autoload": {"psr-4": {"Symfony\\Component\\Mime\\": ""}, "psr-0": []}},
                {"name": "fork/mime", "autoload": {"psr-4": {"Symfony\\Component\\Mime\\": ""}}},
                {"name": "vendor/fallback", "autoload": {"psr-4": {"": "src/"}, "classmap": ["lib/"]}},
                {"name": "pimple/pimple", "autoload": {"psr-0": {"Pimple": "src/"}}}
            ],
            "packages-dev": [{"name": "twig/twig", "autoload": {"psr-0": {"Twig_": "lib/"}}}]
        });
        let table = autoload(&lock).unwrap();
        for (fqn, package) in [
            ("symfony\\component\\yaml\\yaml", Some("symfony/symfony")),
            ("symfony\\component", Some("symfony/symfony")),
            ("symfony\\componentx\\a", None),
            ("symfony\\component\\mime\\email", None),
            ("twig_environment", Some("twig/twig")),
            ("pimple", Some("pimple/pimple")),
            ("pimple_container", Some("pimple/pimple")),
            ("pimplex", None),
            ("app\\kernel", None),
        ] {
            assert_eq!(owner(&table, fqn), package, "{fqn}");
        }
        for bad in [
            json!({"packages": {}}),
            json!({"packages": [{"autoload": {}}]}),
            json!({"packages": [{"name": "a/b", "autoload": {"psr-4": "src"}}]}),
        ] {
            assert!(autoload(&bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn affected_symbols_are_package_and_advisory_specific() {
        let block = json!({
            "package":{"name":"example.com/lib","ecosystem":"Go"},
            "ecosystem_specific":{"imports":[{"path":"example.com/lib/sub","symbols":["Parse","Parser.Parse"]}]}
        });
        let mut names = Symbols::new();
        symbols(
            &mut names,
            std::slice::from_ref(&block),
            "Go",
            "other",
            "",
            "",
        );
        symbols(
            &mut names,
            &[block.clone(), block.clone()],
            "Go",
            "example.com/lib",
            "",
            "",
        );
        assert!(names.is_empty());
        symbols(&mut names, &[block], "Go", "example.com/lib", "", "");
        assert_eq!(
            names["example.com/lib/sub"],
            BTreeSet::from(["Parse".into()])
        );
        let ids = ["GHSA-qwph-4952-7xr6".to_owned()];
        assert!(npm_symbol("jsonwebtoken", "verify", &ids));
        assert!(!npm_symbol("unrelated", "verify", &ids));
        assert!(!npm_symbol("jsonwebtoken", "sign", &ids));
        let ids = ["GHSA-vghf-hv5q-vc2g".to_owned()];
        assert!(npm_symbol("validator", "isLength", &ids));
        assert!(!npm_symbol("validator", "isURL", &ids));
    }
}
