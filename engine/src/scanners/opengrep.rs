use crate::scanners::providers::{self, Provider as _, Tool};
use crate::{
    Analysis, Context, Finding, Severity, report::required, scanners::trivy::ConfigurationIssue,
    tool,
};
use anyhow::{Context as _, Result, ensure};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

pub(crate) mod csharp;
pub(crate) mod formats;
pub(crate) mod go;
pub(crate) mod javascript;
pub(crate) mod php;
pub(crate) mod python;
pub(crate) mod ruby;
pub(crate) mod rust;
use super::perl;

const JS: &str = "javascript, typescript";
const JVM: &str = "java, kotlin";
const RULES: &str = include_str!("../../../rules.yaml");

// Superset of Opengrep 2.1's extensions and special filenames for our embedded rules.
const GROUPS: &[(&str, &[&str])] = &[
    ("bash", &["sh", "bash"]),
    (
        "c, cpp",
        &["c", "h", "cc", "cpp", "cxx", "c++", "hh", "hpp", "hxx"],
    ),
    ("csharp", &["cs", "ashx", "asmx"]),
    ("dockerfile", &["dockerfile"]),
    ("go", &["go"]),
    ("java", &["java"]),
    (JVM, &["java", "kt", "kts"]),
    (JS, &["cjs", "js", "jsx", "mjs", "ts", "tsx", "cts", "mts"]),
    ("json", &["json", "ipynb"]),
    ("kotlin", &["kt", "kts"]),
    ("php", &["php", "tpl", "phtml"]),
    ("python", &["py", "pyi"]),
    ("ruby", &["rb"]),
    ("rust", &["rs"]),
    ("terraform", &["tf", "tfvars", "hcl"]),
    ("yaml", &["yaml", "yml"]),
];

const MAX_EXPLICIT_TARGETS: usize = 256;
/// Explicit targets travel in argv, which Linux caps near 128 KiB in the worst case (small stack limit) and macOS at 1 MiB.
const MAX_TARGET_ARGV: usize = 96 * 1024;
const SERIAL_FILES: usize = 192;
const SERIAL_BYTES: u64 = 64 * 1024;

fn weighted_bytes(language: &str, bytes: u64) -> u64 {
    match language {
        JS | "ruby" | "csharp" | "java" | JVM => bytes.saturating_mul(2),
        _ => bytes,
    }
}

#[derive(Default)]
pub struct Sast {
    pub(crate) sources: providers::Sources,
    languages: BTreeSet<&'static str>,
    targets: usize,
    weighted_bytes: u64,
    custom_ignore: bool,
    discovery_failed: bool,
    csharp_present: bool,
    javascript_targets_unknown: bool,
    python_dependencies: bool,
    cargo_lock: bool,
    /// Extensionless executables that Opengrep reads as shell scripts.
    scripts: Vec<PathBuf>,
    issues: std::sync::Mutex<Vec<ConfigurationIssue>>,
}

impl Sast {
    pub fn all() -> Self {
        let mut sast = Self {
            discovery_failed: true,
            javascript_targets_unknown: true,
            ..Self::default()
        };
        sast.require_all();
        sast
    }

    pub fn require_all(&mut self) {
        if self.languages.len() == GROUPS.len() {
            return;
        }
        self.languages.extend(GROUPS.iter().map(|g| g.0));
        self.targets = GROUPS.len();
        self.weighted_bytes = u64::MAX;
    }

    pub fn observe(&mut self, entry: &std::fs::DirEntry, name: &str, ext: &str) {
        use std::os::unix::fs::PermissionsExt;
        self.cargo_lock |= name == "cargo.lock";
        self.python_dependencies |= matches!(
            name,
            "requirements.txt"
                | "poetry.lock"
                | "pipfile.lock"
                | "uv.lock"
                | "pdm.lock"
                | "setup.py"
                | "setup.cfg"
                | "pyproject.toml"
        );
        self.csharp_present |= matches!(ext, "cs" | "ashx" | "asmx");
        self.custom_ignore |= matches!(name, ".semgrepignore" | ".opengrepignore");
        // Extensionless executables (including dotfiles) may select a language by shebang.
        let mut ext = ext;
        if name != "dockerfile"
            && !name.trim_start_matches('.').contains('.')
            && !entry
                .metadata()
                .is_ok_and(|m| m.permissions().mode() & 0o111 == 0)
        {
            match shebang(&entry.path()) {
                Some(Shebang::Shell) => {
                    self.scripts.push(entry.path());
                    self.javascript_targets_unknown |= javascript::extensionless(&entry.path());
                    ext = "sh";
                }
                Some(Shebang::Perl) if ext.is_empty() => return,
                Some(Shebang::None) => return,
                _ => {
                    self.javascript_targets_unknown = true;
                    self.require_all();
                    return;
                }
            }
        }
        if self.languages.len() == GROUPS.len() {
            return;
        }
        let suffix = if name == "dockerfile" { name } else { ext };
        let mut groups = GROUPS.iter().filter(|(_, exts)| exts.contains(&suffix));
        if let Some(&(language, _)) = groups.next() {
            self.languages.insert(language);
            self.languages.extend(groups.map(|g| g.0));
            self.targets += 1;
            if self.targets <= SERIAL_FILES {
                let size = entry.metadata().map_or(u64::MAX, |m| m.len());
                self.weighted_bytes = self
                    .weighted_bytes
                    .saturating_add(weighted_bytes(language, size));
            }
        }
    }

    fn single_job(&self) -> bool {
        self.targets <= 2
            || (self.targets <= SERIAL_FILES
                && self.languages.len() < GROUPS.len()
                && self.weighted_bytes <= SERIAL_BYTES)
    }

    fn selected(&self) -> Option<String> {
        // Only split the fixed layout of our embedded policy file. Unknown layouts use all rules.
        let mut selected = String::new();
        let mut chunks = RULES.split("\n  - ");
        if chunks.next()? != "rules:" {
            return None;
        }
        for chunk in chunks {
            let rule = chunk.strip_prefix("id: ")?;
            let languages = rule
                .lines()
                .nth(1)?
                .strip_prefix("    languages: [")?
                .strip_suffix(']')?;
            if !GROUPS.iter().any(|g| g.0 == languages) {
                return None;
            }
            if self.languages.contains(languages) {
                if selected.is_empty() {
                    selected.push_str("rules:");
                }
                selected.push_str("\n  - ");
                selected.push_str(chunk);
            }
        }
        // A block scalar in the last selected rule keeps its final line break.
        if !selected.is_empty() && !selected.ends_with('\n') {
            selected.push('\n');
        }
        Some(selected)
    }
}

impl Analysis for Sast {
    fn name(&self) -> &'static str {
        "static analysis"
    }
    fn prefixes(&self) -> &'static [&'static str] {
        &["sast"]
    }
    fn issues(&self) -> Vec<ConfigurationIssue> {
        std::mem::take(&mut self.issues.lock().unwrap())
    }
    fn run(&self, ctx: &Context, findings: &mut Vec<Finding>) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(ctx.cli.timeout);
        let (perl, perl_complete, perl_issues) = perl::scan(ctx, deadline);
        let opengrep = self.opengrep(ctx, findings);
        findings.extend(perl);
        let mut issues = self.issues.lock().unwrap();
        issues.extend(perl_issues);
        issues.sort_by(|a, b| a.file.cmp(&b.file));
        drop(issues);
        if let Err(error) = &opengrep
            && !error.is::<crate::report::Skipped>()
        {
            return opengrep;
        }
        ensure!(perl_complete, crate::Reason::ExtractionFailed);
        opengrep
    }
}

fn targets(
    provider: &dyn providers::Provider,
    root: &Path,
    paths: &[PathBuf],
    deadline: Instant,
) -> Option<Vec<Value>> {
    let mut files = Vec::new();
    for path in paths.iter().filter(|p| provider.selects(p)) {
        let path = root.join(path);
        let metadata = path.symlink_metadata().ok()?;
        if Instant::now() >= deadline || !metadata.is_file() || metadata.len() > MAX_BYTES {
            return None;
        }
        files.push(Value::String(path.to_str()?.to_owned()));
    }
    Some(files)
}

impl Sast {
    fn opengrep(&self, ctx: &Context, findings: &mut Vec<Finding>) -> Result<()> {
        if self.custom_ignore && self.languages.len() == 1 && self.languages.contains("csharp") {
            return Err(crate::Reason::UnsupportedInput.into());
        }
        let selected = if self.custom_ignore {
            Some(RULES.to_owned())
        } else {
            self.selected()
        };
        let single_job = match selected {
            Some(_) => !self.custom_ignore && self.single_job(),
            None => self.targets <= 2,
        };
        let all = selected.as_deref().unwrap_or(RULES);
        if all.is_empty() {
            return Ok(());
        }
        // A root ignore file replaces the built-in list the native walk follows, so Opengrep keeps
        // the rules instead of falling back for each file the walk skipped.
        let session = std::sync::Mutex::default();
        let python = python::Python(Some((&ctx.python, &session)));
        let checks = rust::Checks::new(self.cargo_lock.then_some(&ctx.rust));
        let rust = rust::Rust(Some(&checks));
        let root = Path::new(&ctx.input);
        let state = formats::State {
            scripts: self
                .scripts
                .iter()
                .filter_map(|p| Some(p.strip_prefix(root).ok()?.to_owned()))
                .collect(),
            ..Default::default()
        };
        let formats = formats::formats(&state);
        let mut providers: Vec<&dyn providers::Provider> = providers::providers(Tool::Opengrep)
            .filter(|_| selected.is_some() && !self.custom_ignore)
            .filter(|p| p.policies().iter().any(|id| has_rule(all, id)))
            .map(|p| {
                if p.policies() == python::RULES {
                    &python as &dyn providers::Provider
                } else if p.policies() == rust::RULES {
                    &rust
                } else if let Some(f) = formats.iter().find(|f| f.policies() == p.policies()) {
                    f
                } else {
                    p
                }
            })
            .collect();
        let deadline = Instant::now() + Duration::from_secs(ctx.cli.timeout);
        let paths =
            providers::targets(root, Tool::Opengrep, &providers, deadline).unwrap_or_else(|| {
                providers.clear();
                Vec::new()
            });
        let mut javascript_paths = Vec::new();
        if providers.iter().any(|p| p.policies() == javascript::RULES) {
            if !self.javascript_targets_unknown
                && let Some(files) = javascript::targets(root, &paths, deadline)
            {
                javascript_paths = files;
            } else {
                providers.retain(|p| p.policies() != javascript::RULES);
            }
        }
        let mut native_paths = Vec::new();
        providers.retain(|&provider| {
            if provider.policies() == csharp::RULES {
                return self.csharp_present;
            }
            // Without complete discovery Opengrep selects the files.
            if formats::owns(provider.policies()) {
                return self.languages.len() < GROUPS.len();
            }
            if provider.policies() != rust::RULES
                && provider.policies() != php::RULES
                && provider.policies() != go::RULES
                && provider.policies() != ruby::RULES
            {
                return true;
            }
            if self.languages.len() < GROUPS.len()
                && let Some(files) = targets(provider, root, &paths, deadline)
            {
                native_paths.extend(files);
                true
            } else {
                false
            }
        });
        let native: BTreeSet<&str> = providers
            .iter()
            .flat_map(|p| p.policies().iter().copied())
            .filter(|id| has_rule(all, id))
            .collect();
        let native_python = providers.iter().any(|p| p.policies() == python::RULES);
        let csharp = providers.iter().any(|p| p.policies() == csharp::RULES);
        let csharp_unknown = self.discovery_failed || (self.csharp_present && !csharp);
        let mut config = if native.is_empty() && !all.contains("\n    languages: [csharp]\n") {
            all.to_owned()
        } else {
            policies(all, |id| {
                !native.contains(id) && !csharp::RULES.contains(&id)
            })
        };
        let mut python_paths = Vec::new();
        if native_python {
            if self.python_dependencies {
                ctx.python.enable();
            }
            // Executable scripts, links and uncertain discovery require Opengrep's own targeting.
            if self.languages.len() < GROUPS.len()
                && let Some(files) = python::targets(root, &paths, deadline)
            {
                python_paths = files;
            } else {
                config.push_str(
                    "  - id: python-targets
    languages: [python]
    message: Target selection.
    severity: INFO
    pattern-regex: '\\A(?!)'
",
                );
            }
        }
        let jobs = if single_job {
            1
        } else {
            tool::parallelism().min(16)
        };
        let analyse = || {
            providers::analyse_targets(
                root,
                Tool::Opengrep,
                &providers,
                &paths,
                tool::parallelism(),
                deadline,
                &self.sources,
            )
        };
        let empty = || serde_json::json!({"paths":{"scanned":[]},"results":[],"errors":[]});
        let mut opengrep_failure = Ok(());
        let (mut data, analysis) = if config == "rules:\n" {
            (empty(), Some(analyse()))
        } else {
            let rules = config_file(&config)?;
            let (data, analysis) = std::thread::scope(|s| {
                let analysis = (!providers.is_empty()).then(|| s.spawn(analyse));
                let data = scan(rules.path(), [root], ctx.cli.timeout, jobs, MAX_BYTES);
                (data, analysis.map(|a| a.join().unwrap_or_default()))
            });
            let data = data.unwrap_or_else(|error| {
                opengrep_failure = Err(error);
                empty()
            });
            (data, analysis)
        };
        let mut gaps = Vec::new();
        for (i, provider) in providers.iter().enumerate().filter(|(_, p)| alone(**p)) {
            let complete = analysis.as_ref().and_then(|a| a.get(i));
            for rel in paths.iter().filter(|p| provider.selects(p)) {
                let path = root.join(rel);
                let name = path.to_str().context("invalid target")?.to_owned();
                if complete.is_some_and(|files| files.contains_key(rel)) {
                    native_paths.push(Value::String(name));
                } else {
                    let reason = if path
                        .symlink_metadata()
                        .is_ok_and(|m| m.len() > provider.max_bytes())
                    {
                        crate::Reason::ResourceLimit
                    } else if Instant::now() >= deadline {
                        crate::Reason::Timeout
                    } else {
                        crate::Reason::ExtractionFailed
                    };
                    let entry = serde_json::json!({ "path": name });
                    if provider.policies() == csharp::RULES
                        || !unmatchable(ctx, &entry) && !test_data(ctx, &entry["path"])
                    {
                        gaps.push((name, reason));
                    }
                }
            }
        }
        gaps.sort_unstable();
        if !python_paths.is_empty() || !javascript_paths.is_empty() || !native_paths.is_empty() {
            data["paths"]["scanned"]
                .as_array_mut()
                .context("missing scanned paths")?
                .extend(
                    python_paths
                        .into_iter()
                        .chain(javascript_paths)
                        .chain(native_paths),
                );
        }
        if !native_python && let Some(rows) = data["results"].as_array_mut() {
            python::refine(root, rows, deadline);
        }
        let mut status = data.get_mut("errors").map(Value::take).unwrap_or_default();
        if let Some(errors) = status.as_array_mut() {
            let mut found = std::mem::take(&mut *state.errors.lock().unwrap());
            found.sort_unstable();
            errors.extend(found.into_iter().map(|(rel, line)| {
                let spans = [serde_json::json!({"start": {"line": line}})];
                serde_json::json!({"path": root.join(rel), "type": "Syntax error", "spans": spans})
            }));
        }
        let mut fallback = Ok(());
        if let Some(analysis) = analysis {
            let native = Native {
                providers: &providers,
                policies: &native,
                analysis: &analysis,
                pending: &session.lock().unwrap_or_else(|e| e.into_inner()).pending,
            };
            fallback = native.merge(ctx, &mut data, &mut status, jobs, deadline);
        }
        if self.custom_ignore || self.languages.contains("rust") {
            checks.finish(
                ctx,
                &data,
                native.contains(rust::RULES[0]),
                deadline,
                findings,
                &mut status,
            )?;
        }
        let mut recovered = BTreeSet::new();
        if let Some(errors) = status.as_array().filter(|errors| !errors.is_empty()) {
            let deadline = Instant::now() + Duration::from_secs(ctx.cli.timeout.min(600));
            let paths: BTreeSet<_> = errors.iter().filter_map(repairable).collect();
            let copies: Vec<_> = paths
                .into_iter()
                .take(64)
                .filter_map(|path| repair(ctx, path, deadline).ok().map(|copy| (path, copy)))
                .take(8)
                .collect();
            let all_rules = config_file(&policies(all, |id| !csharp::RULES.contains(&id)))?;
            let retries = match retry(ctx, all_rules.path(), &copies, deadline) {
                Ok(matches) => matches,
                Err(_) if copies.len() > 1 => copies
                    .chunks(1)
                    .filter_map(|one| retry(ctx, all_rules.path(), one, deadline).ok())
                    .flatten()
                    .collect(),
                Err(_) => BTreeMap::new(),
            };
            // Recovered occurrences stay after Opengrep's initial matches.
            for (path, matches) in retries {
                let rows = data["results"].as_array_mut().context("missing matches")?;
                let previous: BTreeSet<_> = rows
                    .iter()
                    .filter(|r| r["path"] == path)
                    .map(location)
                    .collect();
                let extra: Vec<_> = matches
                    .into_iter()
                    .filter(|r| !previous.contains(&location(r)))
                    .collect();
                rows.extend(extra);
                recovered.insert(path);
            }
        }
        let unexplained: Vec<_> = status
            .as_array()
            .into_iter()
            .flatten()
            .filter(|e| {
                !repairable(e).is_some_and(|p| recovered.contains(p))
                    && !unmatchable_yaml(ctx, e)
                    && !helm_template(ctx, e)
                    && !test_data(ctx, &e["path"])
            })
            .collect();
        let skipped = data["paths"]["skipped"].take();
        let large: Vec<_> = skipped
            .as_array()
            .into_iter()
            .flatten()
            .filter(|s| s["reason"] == "exceeded_size_limit" && !unmatchable(ctx, s))
            .filter_map(|s| s["path"].as_str())
            .filter(|p| {
                let path = Path::new(p);
                [".json", ".yaml", ".yml"].iter().any(|e| p.ends_with(e))
                    && path.starts_with(&ctx.input)
                    && path.canonicalize().is_ok_and(|c| c == path)
                    && std::fs::symlink_metadata(path)
                        .is_ok_and(|m| m.is_file() && m.len() <= MAX_DATA_BYTES)
            })
            .collect();
        let deadline = Instant::now() + Duration::from_secs(ctx.cli.timeout.min(600));
        let (rescanned, rows) = if large.is_empty() {
            Default::default()
        } else {
            rescan(config_file(&config)?.path(), &large, deadline).unwrap_or_default()
        };
        data["results"]
            .as_array_mut()
            .context("missing matches")?
            .extend(rows);
        let skipped: Vec<_> = skipped
            .as_array()
            .into_iter()
            .flatten()
            .filter(|s| {
                !unmatchable(ctx, s)
                    && !s["path"].as_str().is_some_and(|p| rescanned.contains(p))
                    && !test_data(ctx, &s["path"])
            })
            .filter_map(|s| Some((s["path"].as_str(), skip_gap(s)?, None)))
            .chain(
                gaps.iter()
                    .map(|(path, reason)| (Some(path.as_str()), *reason, None)),
            )
            .collect();
        let errors = unexplained.iter().map(|e| {
            (
                e["path"].as_str(),
                error_kind(e),
                e["spans"][0]["start"]["line"].as_u64(),
            )
        });
        self.issues
            .lock()
            .unwrap()
            .extend(unanalysed_files(ctx, errors.chain(skipped.iter().copied())));
        let mut session = session.into_inner().unwrap_or_else(|e| e.into_inner());
        if !native_python && all.contains("\n    languages: [python]\n") {
            session.project.read_scanned(root, &data, deadline);
        }
        let complete = !csharp_unknown
            && opengrep_failure.is_ok()
            && fallback.is_ok()
            && status.is_array()
            && unexplained.is_empty()
            && skipped.is_empty();
        let linked = session.project.finish(root, &mut data, deadline, complete);
        findings.extend(parse(ctx, &data)?);
        linked?;
        opengrep_failure?;
        fallback?;
        ensure!(!csharp_unknown, crate::Reason::UnsupportedInput);
        ensure!(status.is_array(), crate::Reason::ExtractionFailed);
        let reason = match (unexplained.is_empty(), skipped.first()) {
            (true, None) => return Ok(()),
            (true, Some(&(_, reason, _))) => reason,
            (false, _) => crate::Reason::ExtractionFailed,
        };
        let named = |path: Option<&str>| path.and_then(|p| ctx.file(p));
        let errored: BTreeSet<_> = unexplained.iter().map(|e| e["path"].as_str()).collect();
        // A scan that analysed no file completely is not a scan with a few files skipped.
        let analysed = data["paths"]["scanned"]
            .as_array()
            .is_some_and(|paths| paths.iter().any(|p| !errored.contains(&p.as_str())));
        if analysed
            && errored.iter().all(|p| named(*p).is_some())
            && skipped.iter().all(|(p, _, _)| named(*p).is_some())
        {
            return Err(crate::report::Skipped(reason).into());
        }
        Err(reason.into())
    }
}

/// Test data that Opengrep can't fully parse, such as a deliberately malformed fixture, doesn't
/// leave `sast` incomplete. Matches in it are still reported.
fn test_data(ctx: &Context, path: &Value) -> bool {
    path.as_str()
        .and_then(|p| ctx.file(p))
        .is_some_and(|file| crate::scanners::osv::fixture(&file))
}

/// Whether Opengrep never gets the files a provider can't complete.
fn alone(provider: &dyn providers::Provider) -> bool {
    provider.policies() == csharp::RULES || formats::owns(provider.policies())
}

fn config_file(config: &str) -> Result<tempfile::NamedTempFile> {
    let file = tempfile::Builder::new().suffix(".yaml").tempfile()?;
    std::fs::write(file.path(), config)?;
    Ok(file)
}

fn has_rule(config: &str, id: &str) -> bool {
    config.contains(&format!("\n  - id: {id}\n"))
}

/// The rules of an embedded-layout config whose ids pass `keep`.
fn policies(config: &str, keep: impl Fn(&str) -> bool) -> String {
    let mut out = String::from("rules:");
    for chunk in config.split("\n  - ").skip(1) {
        let id = chunk.strip_prefix("id: ").and_then(|c| c.lines().next());
        if id.is_some_and(&keep) {
            out.push_str("\n  - ");
            out.push_str(chunk);
        }
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

/// A rule's message, severity and CWE from rules.yaml, as Opengrep reports them.
fn metadata(id: &str) -> Option<(&'static str, &'static str, Option<&'static str>)> {
    static BY_ID: std::sync::LazyLock<BTreeMap<&str, &str>> = std::sync::LazyLock::new(|| {
        RULES
            .split("\n  - ")
            .filter_map(|chunk| Some((chunk.strip_prefix("id: ")?.lines().next()?, chunk)))
            .collect()
    });
    let chunk = BY_ID.get(id)?;
    let field = |prefix: &str| {
        chunk
            .lines()
            .find_map(|l| l.strip_prefix(prefix))
            .filter(|v| !v.starts_with(['"', '\'', '|', '>']))
    };
    Some((
        field("    message: ")?,
        field("    severity: ")?,
        field("      cwe: "),
    ))
}

fn finding(n: tree_sitter::Node, rule: &'static str) -> providers::Match {
    let point = n.start_position();
    providers::Match {
        start: n.start_byte(),
        end: n.end_byte(),
        rule,
        line: point.row + 1,
        column: point.column + 1,
    }
}

fn native_match(path: &Path, m: &providers::Match) -> Result<Value> {
    let (message, severity, cwe) = metadata(m.rule).context("missing rule metadata")?;
    Ok(serde_json::json!({
        "check_id": m.rule,
        "path": path,
        "start": {"line": m.line, "col": m.column, "offset": m.start},
        "end": {"offset": m.end},
        "extra": {"message": message, "severity": severity, "metadata": {"cwe": cwe}},
    }))
}

/// Native analysis of some of the selected policies.
struct Native<'a> {
    providers: &'a [&'a dyn crate::scanners::providers::Provider],
    /// The selected policies the providers answer.
    policies: &'a BTreeSet<&'a str>,
    analysis: &'a [crate::scanners::providers::Complete],
    pending: &'a python::Pending,
}

impl Native<'_> {
    fn split<'a>(
        &self,
        root: &Path,
        files: &mut BTreeSet<&'a str>,
    ) -> Option<(BTreeSet<&'a str>, BTreeSet<&'static str>)> {
        if self.pending.is_empty()
            || self.pending.len() >= MAX_EXPLICIT_TARGETS
            || self.analysis.len() != self.providers.len()
        {
            return None;
        }
        let mut bytes = 0;
        let mut candidates = Vec::new();
        for &path in files.iter() {
            let (size, ids) = self.pending.get(Path::new(path).strip_prefix(root).ok()?)?;
            bytes += size;
            if !ids.is_empty() {
                candidates.push((*size, path, ids));
            }
        }
        // A second process only pays off when both batches have substantial work.
        candidates.sort_by_key(|v| std::cmp::Reverse(v.0));
        let mut subset = BTreeSet::new();
        let mut rules = BTreeSet::new();
        let mut used = 0;
        for (size, path, ids) in candidates {
            if used >= bytes / 2 {
                break;
            }
            used += size;
            subset.insert(path);
            rules.extend(ids);
        }
        if used < SERIAL_BYTES as usize || used < bytes / 3 || used > bytes * 2 / 3 {
            return None;
        }
        files.retain(|p| !subset.contains(p));
        Some((subset, rules))
    }

    fn fallback<'a>(
        &self,
        root: &Path,
        rules: &Path,
        mut files: BTreeSet<&'a str>,
        jobs: usize,
        seconds: u64,
    ) -> Result<Vec<(BTreeSet<&'a str>, Result<Value>)>> {
        let jobs = jobs.min(files.len());
        if files.iter().map(|f| f.len() + 1).sum::<usize>() > MAX_TARGET_ARGV {
            return Ok(vec![(files, scan(rules, [root], seconds, jobs, MAX_BYTES))]);
        }
        let run = |rules: &Path, files: &BTreeSet<&str>, workers: usize| {
            scan(
                rules,
                files.iter().map(Path::new),
                seconds,
                workers.min(files.len()),
                MAX_BYTES,
            )
        };
        if jobs >= 2
            && let Some((subset, ids)) = self.split(root, &mut files)
        {
            let reduced = config_file(&policies(RULES, |id| ids.contains(id)))?;
            let (flows, full) = std::thread::scope(|s| {
                let flows = s.spawn(|| run(reduced.path(), &subset, jobs / 2));
                let full = run(rules, &files, jobs - jobs / 2);
                (flows.join().unwrap(), full)
            });
            return Ok(vec![(subset, flows), (files, full)]);
        }
        // Size the pool for the Python files left to Opengrep, not the original tree.
        let small = files.len() <= SERIAL_FILES
            && files
                .iter()
                .try_fold(0, |sum, path| {
                    let (size, _) = self.pending.get(Path::new(path).strip_prefix(root).ok()?)?;
                    Some(sum + size)
                })
                .is_some_and(|bytes| bytes <= 128 * 1024);
        let jobs = if small { 1 } else { jobs };
        let report = run(rules, &files, jobs);
        Ok(vec![(files, report)])
    }

    /// Adds the native matches of the files Opengrep scanned, in Opengrep's result order. Scanned
    /// files a provider did not complete get its policies from Opengrep, whose errors join the main
    /// run's.
    fn merge(
        &self,
        ctx: &Context,
        data: &mut Value,
        status: &mut Value,
        jobs: usize,
        deadline: Instant,
    ) -> Result<()> {
        let root = Path::new(&ctx.input);
        let scanned: BTreeSet<String> = data["paths"]["scanned"]
            .as_array()
            .context("missing scanned paths")?
            .iter()
            .filter_map(Value::as_str)
            .map(String::from)
            .collect();
        let mut rows = Vec::new();
        let mut outcome = Ok(());
        // The scanned files each provider left to Opengrep.
        let mut fallback = vec![BTreeSet::new(); self.providers.len()];
        for path in &scanned {
            let rel = Path::new(path)
                .strip_prefix(root)
                .unwrap_or(Path::new(path));
            for (i, provider) in self.providers.iter().enumerate() {
                if !provider.selects(rel) {
                    continue;
                }
                let Some(matches) = self.analysis.get(i).and_then(|c| c.get(rel)) else {
                    if !alone(*provider) {
                        fallback[i].insert(path.as_str());
                    }
                    continue;
                };
                for m in matches.iter().filter(|m| self.policies.contains(m.rule)) {
                    rows.push(native_match(Path::new(path), m)?);
                }
            }
        }
        let files: BTreeSet<&str> = fallback.iter().flatten().copied().collect();
        if !files.is_empty() {
            let owner = |id: &str| {
                self.providers
                    .iter()
                    .position(|p| p.policies().contains(&id))
            };
            let run = || {
                let remaining = deadline.saturating_duration_since(Instant::now());
                ensure!(!remaining.is_zero(), crate::Reason::Timeout);
                let rules = config_file(&policies(RULES, |id| {
                    self.policies.contains(id) && owner(id).is_some_and(|i| !fallback[i].is_empty())
                }))?;
                self.fallback(root, rules.path(), files, jobs, remaining.as_secs().max(1))
            };
            let reports = run().unwrap_or_else(|error| {
                outcome = Err(error);
                Vec::new()
            });
            for (mut missing, report) in reports {
                let mut report = match report {
                    Ok(report) => report,
                    Err(error) => {
                        outcome = Err(error);
                        continue;
                    }
                };
                if let Value::Array(mut found) = report["results"].take() {
                    python::refine(root, &mut found, deadline);
                    rows.extend(found.into_iter().filter(|r| {
                        let rule = r["check_id"].as_str().and_then(owner);
                        r["path"].as_str().is_some_and(|p| {
                            missing.contains(p) && rule.is_some_and(|i| fallback[i].contains(p))
                        })
                    }));
                } else {
                    outcome = Err(crate::Reason::ExtractionFailed.into());
                }
                let (Value::Array(status), Value::Array(errors)) =
                    (&mut *status, report["errors"].take())
                else {
                    outcome = Err(crate::Reason::ExtractionFailed.into());
                    continue;
                };
                let previous = status.len();
                for error in errors {
                    if let Some(path) = error["path"].as_str()
                        && !missing.contains(path)
                    {
                        continue;
                    }
                    status.push(error);
                }
                for path in report["paths"]["scanned"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .chain(status[previous..].iter().filter_map(|e| e["path"].as_str()))
                {
                    missing.remove(path);
                }
                if let Some(i) = self
                    .providers
                    .iter()
                    .position(|p| p.policies() == javascript::RULES)
                    && let Some(skipped) = report["paths"]["skipped"].as_array()
                {
                    let mut gaps = Vec::new();
                    for entry in skipped {
                        if let Some(path) = entry["path"].as_str()
                            && fallback[i].contains(path)
                            && missing.remove(path)
                            && skip_gap(entry).is_some()
                        {
                            gaps.push(entry.clone());
                        }
                    }
                    if !gaps.is_empty() {
                        if data["paths"]["skipped"].is_null() {
                            data["paths"]["skipped"] = Value::Array(Vec::new());
                        }
                        data["paths"]["skipped"]
                            .as_array_mut()
                            .context("invalid skipped paths")?
                            .extend(gaps);
                    }
                }
                status.extend(
                    missing
                        .into_iter()
                        .map(|path| serde_json::json!({"path":path,"type":"MissingTarget"})),
                );
            }
        }
        let results = data["results"].as_array_mut().context("missing matches")?;
        results.extend(rows);
        let order = |r: &Value| {
            (
                r["path"].as_str().map(str::to_owned),
                r["start"]["offset"].as_u64(),
                r["end"]["offset"].as_u64(),
                r["check_id"].as_str().map(str::to_owned),
            )
        };
        results.sort_by_cached_key(order);
        outcome
    }
}

/// Opengrep's default `--max-target-bytes`, the Perl analysis limit.
const MAX_BYTES: u64 = 1_000_000;
const MAX_DATA_BYTES: u64 = 8_000_000;

/// JSON and YAML parse quickly, so a large file that a rule could read is scanned again on its own
/// with a higher limit. Returns the files scanned without errors and their matches.
fn rescan<'a>(
    rules: &Path,
    paths: &[&'a str],
    deadline: Instant,
) -> Result<(BTreeSet<&'a str>, Vec<Value>)> {
    if paths.is_empty() {
        return Ok(Default::default());
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    ensure!(!remaining.is_zero());
    let mut report = scan(
        rules,
        paths.iter().map(Path::new),
        remaining.as_secs().max(1),
        1,
        MAX_DATA_BYTES,
    )?;
    ensure!(report["errors"].as_array().is_some_and(Vec::is_empty));
    let scanned = report["paths"]["scanned"]
        .as_array()
        .context("missing rescan paths")?;
    let done = paths
        .iter()
        .copied()
        .filter(|p| scanned.iter().any(|s| s == p))
        .collect();
    let Value::Array(rows) = report["results"].take() else {
        anyhow::bail!("missing rescan results");
    };
    Ok((done, rows))
}

/// Whether no embedded rule could read a file: every JSON rule names its files, and the YAML
/// shortcut is explained at `unmatchable_yaml`.
fn unmatchable(ctx: &Context, entry: &Value) -> bool {
    let path = entry["path"].as_str().unwrap_or_default();
    let name = path.rsplit('/').next().unwrap_or_default();
    (path.ends_with(".json") || path.ends_with(".ipynb"))
        && !matches!(
            name,
            "package.json" | "package-lock.json" | "npm-shrinkwrap.json"
        )
        || unmatchable_yaml(ctx, entry)
}

fn error_kind(error: &Value) -> crate::Reason {
    use crate::Reason;
    match error["type"]
        .as_str()
        .or(error["type"][0].as_str())
        .unwrap_or_default()
    {
        k if k.contains("imeout") => Reason::Timeout,
        k if k.contains("memory") || k.starts_with("Too many") => Reason::ResourceLimit,
        _ => Reason::ExtractionFailed,
    }
}

/// Why a file Opengrep skipped is a coverage gap. Path exclusions are the scan's scope, and the
/// other excused reasons can't hide a match or also appear as errors. Unknown reasons are gaps.
fn skip_gap(skipped: &Value) -> Option<crate::Reason> {
    match skipped["reason"].as_str().unwrap_or_default() {
        "always_skipped"
        | "semgrepignore_patterns_match"
        | "excluded_by_config"
        | "wrong_language"
        | "irrelevant_rule"
        | "cli_exclude_flags_match"
        | "analysis_failed_parser_or_internal_error"
        | "too_many_matches" => None,
        "exceeded_size_limit" | "too_big" | "minified" => Some(crate::Reason::ResourceLimit),
        _ => Some(crate::Reason::ExtractionFailed),
    }
}

/// One issue per file and kind behind an incomplete scan, at the first skipped line when known.
fn unanalysed_files<'a>(
    ctx: &Context,
    gaps: impl IntoIterator<Item = (Option<&'a str>, crate::Reason, Option<u64>)>,
) -> Vec<ConfigurationIssue> {
    let mut files = BTreeMap::new();
    for (path, reason, line) in gaps {
        let Some(file) = path.and_then(|p| ctx.file(p)) else {
            continue;
        };
        let entry = files.entry((file, reason)).or_insert(line);
        *entry = match (*entry, line) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
    }
    files
        .into_iter()
        .map(|((file, reason), line)| ConfigurationIssue::source(file, line, reason))
        .collect()
}

fn dockerfile(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or_default();
    name == "Dockerfile" || name.starts_with("Dockerfile.") || name.ends_with(".dockerfile")
}

fn shell(path: &str) -> bool {
    path.ends_with(".sh") || path.ends_with(".bash")
}

/// A file without an extension may be a shell script that Opengrep selected by its shebang.
fn extensionless(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or_default();
    !name.trim_start_matches('.').contains('.')
}

enum Shebang {
    Shell,
    Perl,
    Other,
    None,
}

fn shebang(path: &Path) -> Option<Shebang> {
    use std::io::Read;
    let mut prefix = Vec::new();
    crate::regular_file(path)
        .ok()?
        .take(256)
        .read_to_end(&mut prefix)
        .ok()?;
    let line = prefix.split(|b| *b == b'\n').next().unwrap_or_default();
    Some(if !line.starts_with(b"#!") {
        Shebang::None
    } else if matches!(
        line,
        b"#!/usr/bin/perl" | b"#!/usr/local/bin/perl" | b"#!/usr/bin/env perl"
    ) {
        Shebang::Perl
    } else if shebang_shell(&String::from_utf8_lossy(line)) {
        Shebang::Shell
    } else {
        Shebang::Other
    })
}

fn shebang_shell(src: &str) -> bool {
    let Some(line) = src.lines().next().and_then(|l| l.strip_prefix("#!")) else {
        return false;
    };
    let mut words = line.split_whitespace();
    let mut program = words.next().unwrap_or_default().rsplit('/').next();
    if program == Some("env") {
        program = words.find(|w| !w.starts_with('-'));
    }
    matches!(program, Some("sh" | "bash" | "dash" | "ksh"))
}

fn c_family(path: &str) -> Option<&str> {
    let ext = path.rsplit_once('.')?.1;
    matches!(ext, "c" | "h" | "cc" | "cpp" | "cxx" | "hh" | "hpp" | "hxx")
        .then(|| &path[path.len() - ext.len() - 1..])
}

fn repairable(error: &Value) -> Option<&str> {
    let path = error["path"].as_str()?;
    (error["type"][0] == "PartialParsing"
        && (path.ends_with(".ts")
            || path.ends_with(".rb")
            || dockerfile(path)
            || shell(path)
            || extensionless(path)
            || c_family(path).is_some()))
    .then_some(path)
}

/// Opengrep rejects some valid YAML, such as non-Latin locale files. Outside workflow paths only
/// the Kubernetes rules read YAML, and each needs a `kind` key, so a file without one can't match.
fn unmatchable_yaml(ctx: &Context, error: &Value) -> bool {
    let Some(path) = error["path"].as_str() else {
        return false;
    };
    let name = path.rsplit('/').next().unwrap_or_default();
    if !(path.ends_with(".yml") || path.ends_with(".yaml"))
        || path.contains("/.github/workflows/")
        || name.starts_with("action.")
    {
        return false;
    }
    let source = Path::new(path);
    source.starts_with(&ctx.input)
        && crate::regular_file(source)
            .is_ok_and(|file| kind_key_in(file, 128 * 1024 * 1024) == Some(false))
}

/// Searches a file for a `kind` key in 1 MiB chunks; `None` if it can't be read within `limit`.
fn kind_key_in(mut file: impl std::io::Read, limit: u64) -> Option<bool> {
    let mut window = Vec::new();
    let mut buf = vec![0; 1 << 20];
    let mut read = 0;
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            return Some(false);
        }
        read += n as u64;
        if read > limit {
            return None;
        }
        window.extend_from_slice(&buf[..n]);
        if kind_key(&window) {
            return Some(true);
        }
        // Keep a key that the next chunk may complete: `kind`, a quote and any blanks after it.
        let blanks = window
            .iter()
            .rev()
            .take_while(|b| matches!(b, b' ' | b'\t'))
            .count();
        window.drain(..window.len() - (blanks + 5).min(window.len()));
    }
}

/// Opengrep can't parse Go templating in a Helm chart's `templates/` directory as YAML. The iac
/// scope renders and checks the chart with Trivy, so such a parse error leaves no gap.
fn helm_template(ctx: &Context, error: &Value) -> bool {
    let Some(path) = error["path"].as_str() else {
        return false;
    };
    let source = Path::new(path);
    if !(path.ends_with(".yml") || path.ends_with(".yaml")) || !source.starts_with(&ctx.input) {
        return false;
    }
    let chart = source
        .ancestors()
        .skip(1)
        .take_while(|dir| dir.starts_with(&ctx.input))
        .find(|dir| dir.file_name() == Some("templates".as_ref()))
        .and_then(Path::parent);
    chart.is_some_and(|chart| crate::regular_file(&chart.join("Chart.yaml")).is_ok())
        && crate::evidence(source, 16 * 1024 * 1024).is_ok_and(|b| b.windows(2).any(|w| w == b"{{"))
}

/// Opengrep's Bash parser rejects `for name do`, the POSIX loop over the positional parameters.
/// `for name; do` is equivalent, so replace the blank before `do`, keeping every offset.
fn implicit_for(src: &str) -> Option<String> {
    let mut out = src.as_bytes().to_vec();
    let mut changed = false;
    let mut offset = 0;
    for line in src.split_inclusive('\n') {
        let body = line.trim_start_matches([' ', '\t']);
        if let Some(rest) = body
            .strip_prefix("for")
            .filter(|r| r.starts_with([' ', '\t']))
        {
            let rest = rest.trim_start_matches([' ', '\t']);
            let name = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(rest.len());
            let after = &rest[name..];
            let tail = after.trim_start_matches([' ', '\t']);
            let keyword = tail
                .strip_prefix("do")
                .is_some_and(|t| t.is_empty() || t.starts_with([' ', '\t', '\r', '\n', ';']));
            if name > 0 && tail.len() < after.len() && keyword {
                out[offset + line.len() - after.len()] = b';';
                changed = true;
            }
        }
        offset += line.len();
    }
    changed.then(|| String::from_utf8(out).ok()).flatten()
}

/// Opengrep's Bash parser rejects `<`, `>`, `;`, `(`, `)`, `|` and `&` in the word of a parameter
/// expansion such as `${v:-<unset>}` or `${v%;}`, where the shell reads them literally. Each becomes
/// `_`, keeping every offset. An operand with a command substitution or a line break is left alone.
fn expansion_operands(src: &str) -> Option<String> {
    const OPERATORS: [&[u8]; 12] = [
        b":-", b":=", b":+", b":?", b"%%", b"##", b"-", b"=", b"+", b"?", b"%", b"#",
    ];
    let bytes = src.as_bytes();
    let mut out = bytes.to_vec();
    let mut changed = false;
    for (at, _) in src.match_indices("${") {
        let name = at + 2;
        let mut i = name;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        let Some(op) = OPERATORS.iter().find(|op| bytes[i..].starts_with(op)) else {
            continue;
        };
        if i == name {
            continue;
        }
        i += op.len();
        let (mut depth, mut literal) = (1, Vec::new());
        while i < bytes.len() && depth > 0 {
            match bytes[i] {
                b'\\' => i += 1,
                b'\n' | b'`' => break,
                b'$' if bytes.get(i + 1) == Some(&b'(') => break,
                b'$' if bytes.get(i + 1) == Some(&b'{') => {
                    depth += 1;
                    i += 1;
                }
                b'}' => depth -= 1,
                b'<' | b'>' | b';' | b'(' | b')' | b'|' | b'&' if depth == 1 => literal.push(i),
                _ => {}
            }
            i += 1;
        }
        if depth == 0 {
            for at in literal {
                out[at] = b'_';
                changed = true;
            }
        }
    }
    changed.then(|| String::from_utf8(out).ok()).flatten()
}

/// Opengrep's Bash parser rejects a brace expansion that starts a line with a nested brace, such
/// as `{{,us-}ascii,arabic}` in a word list. `{` followed by another character is never a group
/// command, so the first brace becomes `_`, keeping every offset.
fn brace_words(src: &str) -> Option<String> {
    let mut out = src.as_bytes().to_vec();
    let mut changed = false;
    let mut offset = 0;
    for line in src.split_inclusive('\n') {
        let indent = line.len() - line.trim_start_matches([' ', '\t']).len();
        if line[indent..].starts_with("{{") {
            out[offset + indent] = b'_';
            changed = true;
        }
        offset += line.len();
    }
    changed.then(|| String::from_utf8(out).ok()).flatten()
}

/// Opengrep's Ruby parser rejects Ruby 3.1's anonymous block argument, `&`, when a line break
/// follows it in an argument list. It becomes the variable name `_`, keeping every offset.
fn anonymous_blocks(src: &str) -> Option<String> {
    let mut out = src.as_bytes().to_vec();
    let mut changed = false;
    for (at, _) in src.match_indices('&') {
        let before = src[..at].trim_end();
        let after = &src[at + 1..];
        let rest = after.trim_start();
        if (before.ends_with('(') || before.ends_with(','))
            && rest.starts_with(')')
            && after[..after.len() - rest.len()].contains('\n')
        {
            out[at] = b'_';
            changed = true;
        }
    }
    changed.then(|| String::from_utf8(out).ok()).flatten()
}

/// Windows and GLib macros that Opengrep's C and C++ parser doesn't expand. SAL annotations and
/// calling conventions only annotate a declaration, so they become spaces. `g_autoptr(T) v`
/// declares a `T *` with automatic cleanup and becomes `T *` right-aligned in the same span.
/// Comments, strings and preprocessor lines are left alone, and every offset is kept.
fn platform_macros(src: &str) -> Option<String> {
    const BLANK: [&str; 22] = [
        "_In_",
        "_In_opt_",
        "_In_z_",
        "_In_opt_z_",
        "_Out_",
        "_Out_opt_",
        "_Inout_",
        "_Inout_opt_",
        "_Inout_z_",
        "_Outptr_",
        "_Outptr_opt_",
        "_Ret_maybenull_",
        "_Ret_notnull_",
        "_Check_return_",
        "_Use_decl_annotations_",
        "WINAPI",
        "APIENTRY",
        "CALLBACK",
        "__stdcall",
        "__cdecl",
        "__fastcall",
        "__vectorcall",
    ];
    let bytes = src.as_bytes();
    let mut out = bytes.to_vec();
    let mut changed = false;
    let mut i = 0;
    let mut line_start = true;
    while i < bytes.len() {
        let b = bytes[i];
        if line_start && b == b'#' {
            while i < bytes.len() && !(bytes[i] == b'\n' && bytes[i - 1] != b'\\') {
                i += 1;
            }
            continue;
        }
        if b == b'\n' {
            line_start = true;
            i += 1;
            continue;
        }
        if !b.is_ascii_whitespace() {
            line_start = false;
        }
        if bytes[i..].starts_with(b"//") {
            i += bytes[i..]
                .iter()
                .position(|&c| c == b'\n')
                .unwrap_or(bytes.len() - i);
        } else if bytes[i..].starts_with(b"/*") {
            i += src[i + 2..]
                .find("*/")
                .map_or(bytes.len() - i, |end| end + 4);
        } else if b == b'"' || b == b'\'' {
            i += 1;
            while i < bytes.len() && bytes[i] != b && bytes[i] != b'\n' {
                i += if bytes[i] == b'\\' { 2 } else { 1 };
            }
            i += 1;
        } else if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &src[start..i];
            let spaced = bytes.get(i).is_some_and(u8::is_ascii_whitespace);
            if BLANK.contains(&word) && (spaced || bytes.get(i) == Some(&b'(')) {
                out[start..i].fill(b' ');
                changed = true;
            } else if word == "g_autoptr"
                && let Some(rest) = src[i..].strip_prefix('(')
                && let Some(len) = rest.find(')')
                && let name = &rest[..len]
                && !name.is_empty()
                && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                && rest[len + 1..].starts_with([' ', '\t'])
            {
                let end = i + 1 + len + 1;
                let span = &mut out[start..end];
                span.fill(b' ');
                let at = span.len() - name.len() - 2;
                span[at..at + name.len()].copy_from_slice(name.as_bytes());
                span[span.len() - 1] = b'*';
                changed = true;
                i = end;
            }
        } else {
            i += 1;
        }
    }
    changed.then(|| String::from_utf8(out).ok()).flatten()
}

#[test]
fn repairs_keep_offsets() {
    type Fix = fn(&str) -> Option<String>;
    let cases: [(Fix, &str, &str); 9] = [
        (
            expansion_operands,
            "echo \"${v:-<unset>}\" ${x%;}\n",
            "echo \"${v:-_unset_}\" ${x%_}\n",
        ),
        (
            expansion_operands,
            "a=${v:-${w:-(x)}}\n",
            "a=${v:-${w:-_x_}}\n",
        ),
        (
            expansion_operands,
            "a=${v:-$(date; id)}\n",
            "a=${v:-$(date; id)}\n",
        ),
        (
            brace_words,
            "{{,us-}ascii,arabic}\n  {{a,b},c}\n",
            "_{,us-}ascii,arabic}\n  _{a,b},c}\n",
        ),
        (
            anonymous_blocks,
            "f(\n  a: 1,\n  &\n)\n",
            "f(\n  a: 1,\n  _\n)\n",
        ),
        (
            platform_macros,
            "int APIENTRY f(_In_ HINSTANCE i);\nusing F = BOOL __stdcall(HWND h);\n",
            "int          f(     HINSTANCE i);\nusing F = BOOL          (HWND h);\n",
        ),
        (
            platform_macros,
            "  g_autoptr(GError) error = nullptr;\n",
            "           GError * error = nullptr;\n",
        ),
        (
            platform_macros,
            "#define CB WINAPI\n// WINAPI\nconst char* s = \"WINAPI \";\n",
            "#define CB WINAPI\n// WINAPI\nconst char* s = \"WINAPI \";\n",
        ),
        (
            anonymous_blocks,
            "f(a, &)\nx && (y)\n",
            "f(a, &)\nx && (y)\n",
        ),
    ];
    for (fix, src, expected) in cases {
        let fixed = fix(src).unwrap_or_else(|| src.to_owned());
        assert_eq!(fixed, expected);
        assert_eq!(fixed.len(), src.len());
    }
    assert!(shebang_shell("#!/usr/bin/env bash\n") && shebang_shell("#!/bin/sh -e\n"));
    assert!(!shebang_shell("#!/usr/bin/env python3\n") && !shebang_shell("echo\n"));
    assert_eq!(c_family("a/b.cpp"), Some(".cpp"));
    assert!(extensionless("bin/mvn") && !extensionless("a.b/x.sh"));
}

/// Opengrep's TypeScript parser skips the rest of a type argument list that starts with an
/// import type (`$type<import("./m").T>()`, common with Drizzle). An import type has no runtime
/// effect, so replace `import("m")` with an identifier of the same length, keeping every offset.
fn import_types(src: &str) -> Option<String> {
    let mut out = src.as_bytes().to_vec();
    let mut changed = false;
    for (at, _) in src.match_indices("import(") {
        if !src[..at].trim_end_matches([' ', '\t', '(']).ends_with('<') {
            continue;
        }
        let module = &src[at + 7..];
        let Some(quote) = module.chars().next().filter(|c| matches!(c, '"' | '\'')) else {
            continue;
        };
        let Some(len) = module[1..].find([quote, '\n', '\\']) else {
            continue;
        };
        let tail = &module[1 + len..];
        let qualified = tail.strip_prefix(quote).and_then(|t| t.strip_prefix(")."));
        if !qualified.is_some_and(|t| t.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_'))
        {
            continue;
        }
        out[at..at + 10 + len].fill(b'_');
        changed = true;
    }
    changed.then(|| String::from_utf8(out).ok()).flatten()
}

/// Whether `kind`, optionally quoted, is followed by optional spaces and a colon anywhere.
fn kind_key(bytes: &[u8]) -> bool {
    bytes.windows(4).enumerate().any(|(i, w)| {
        w == b"kind" && {
            let rest = &bytes[i + 4..];
            let rest = rest
                .strip_prefix(b"\"")
                .or(rest.strip_prefix(b"'"))
                .unwrap_or(rest);
            rest.iter().find(|b| !matches!(b, b' ' | b'\t')) == Some(&b':')
        }
    })
}

/// Opengrep's Dockerfile parser rejects `ARG NAME=` with an empty default. Dropping the `=`
/// keeps every byte offset, and the default value doesn't affect any rule.
fn empty_args(src: &str) -> Option<String> {
    let mut changed = false;
    let mut out = String::with_capacity(src.len());
    for line in src.split_inclusive('\n') {
        let body = line.trim_end_matches(['\n', '\r']);
        let words: Vec<_> = body.split_whitespace().collect();
        if let [arg, assignment] = words[..]
            && arg.eq_ignore_ascii_case("ARG")
            && let Some(name) = assignment.strip_suffix('=')
            && !name.is_empty()
            && !name.contains('=')
        {
            let at = body.rfind('=')?;
            out.push_str(&line[..at]);
            out.push(' ');
            out.push_str(&line[at + 1..]);
            changed = true;
        } else {
            out.push_str(line);
        }
    }
    changed.then_some(out)
}

fn location(row: &Value) -> (Option<&str>, Option<u64>) {
    (row["check_id"].as_str(), row["start"]["offset"].as_u64())
}

fn repair(ctx: &Context, path: &str, deadline: Instant) -> Result<tempfile::NamedTempFile> {
    let source = Path::new(path);
    ensure!(source.starts_with(&ctx.input) && source.canonicalize()? == source);
    let bytes = crate::evidence(source, 1024 * 1024)?;
    let src = std::str::from_utf8(&bytes)?;
    let (fixed, suffix) = if dockerfile(path) {
        (empty_args(src).context("no repair")?, ".dockerfile")
    } else if shell(path) || extensionless(path) && shebang_shell(src) {
        let fixed = [implicit_for, brace_words, expansion_operands]
            .iter()
            .fold(None, |done: Option<String>, fix| {
                fix(done.as_deref().unwrap_or(src)).or(done)
            });
        (fixed.context("no repair")?, ".sh")
    } else if path.ends_with(".rb") {
        (anonymous_blocks(src).context("no repair")?, ".rb")
    } else if let Some(suffix) = c_family(path) {
        (platform_macros(src).context("no repair")?, suffix)
    } else {
        ensure!(path.ends_with(".ts"), "no repair");
        let typed = import_types(src);
        let base = typed.as_deref().unwrap_or(src);
        let fixed = match crate::parsers::overloads(base, deadline) {
            Ok((fixed, _)) => fixed,
            Err(_) if typed.is_some() => base.to_owned(),
            Err(e) => return Err(e),
        };
        (fixed, ".ts")
    };
    let copy = tempfile::Builder::new()
        .prefix("repaired")
        .suffix(suffix)
        .tempfile()?;
    std::fs::write(copy.path(), fixed)?;
    Ok(copy)
}

fn retry<'a>(
    ctx: &Context,
    rules: &Path,
    copies: &[(&'a str, tempfile::NamedTempFile)],
    deadline: Instant,
) -> Result<BTreeMap<&'a str, Vec<Value>>> {
    if copies.is_empty() {
        return Ok(BTreeMap::new());
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    ensure!(!remaining.is_zero());
    let mut report = scan(
        rules,
        copies.iter().map(|(_, file)| file.path()),
        remaining.as_secs().max(1),
        1,
        MAX_BYTES,
    )?;
    ensure!(report["errors"].as_array().is_some_and(Vec::is_empty));
    let scanned = report["paths"]["scanned"]
        .as_array()
        .context("missing retry paths")?;
    let mut matches = BTreeMap::new();
    for (path, copy) in copies {
        let name = copy.path().to_str().context("invalid temporary path")?;
        ensure!(scanned.iter().any(|file| file == name));
        matches.insert(name, (*path, Vec::new()));
    }
    parse(ctx, &report)?;
    for row in report["results"]
        .as_array_mut()
        .context("missing retry results")?
    {
        let (path, rows) = matches
            .get_mut(required(row, "path")?)
            .context("unknown retry path")?;
        row["path"] = (*path).into();
        rows.push(row.take());
    }
    Ok(matches.into_values().collect())
}

fn scan<'a>(
    rules: &Path,
    inputs: impl IntoIterator<Item = &'a Path>,
    timeout: u64,
    jobs: usize,
    max_bytes: u64,
) -> Result<Value> {
    let mut cmd = tool::binary("opengrep");
    let inputs = inputs.into_iter();
    if (jobs > 1 || (max_bytes == MAX_BYTES && inputs.size_hint().0 > 1))
        && std::env::var_os("OCAMLRUNPARAM").is_none()
        && std::env::var_os("CAMLRUNPARAM").is_none()
    {
        cmd.env("OCAMLRUNPARAM", "s=4000000");
    }
    cmd.env("OPENGREP_SEND_METRICS", "off")
        .env("SEMGREP_SEND_METRICS", "off")
        .args(["scan", "--config"])
        .arg(rules)
        .arg("--jobs")
        .arg(jobs.to_string())
        .args([
            "--no-rewrite-rule-ids",
            "--disable-nosem",
            "--no-git-ignore",
            // Lists the files Opengrep skipped, with reasons; the log on stderr is discarded.
            "--verbose",
            "--json",
            // Yarn Plug'n'Play's generated package map, often over the size limit.
            "--exclude=.pnp.cjs",
            "--exclude=.pnp.js",
            "--exclude=.pnp.loader.mjs",
        ])
        .arg(format!("--max-target-bytes={max_bytes}"))
        .args(inputs);
    let dir = tempfile::tempdir()?;
    let (mut output, _) = tool::run_status(cmd.current_dir(dir.path()), timeout, &[0])?;
    let mut bytes = Vec::new();
    output.read_to_end(&mut bytes)?;
    report(&bytes)
}

/// Opengrep copies raw bytes of a non-UTF-8 target, such as a binary named `.js`, into its JSON.
/// Replacing them is safe in messages and source lines, but not in a path a result refers to.
fn report(bytes: &[u8]) -> Result<Value> {
    let text = String::from_utf8_lossy(bytes);
    let report: Value = serde_json::from_str(&text)?;
    fn rows(v: &Value) -> impl Iterator<Item = &Value> {
        v.as_array().into_iter().flatten()
    }
    let mangled = |v: &Value| v.as_str().is_some_and(|p| p.contains('\u{FFFD}'));
    let entries = [
        &report["results"],
        &report["errors"],
        &report["paths"]["skipped"],
    ];
    ensure!(
        matches!(text, std::borrow::Cow::Borrowed(_))
            || !(rows(&report["paths"]["scanned"]).any(mangled)
                || entries
                    .into_iter()
                    .flat_map(rows)
                    .any(|r| mangled(&r["path"]))),
        crate::Reason::ExtractionFailed
    );
    Ok(report)
}

#[test]
fn reads_reports_with_raw_target_bytes() {
    let skipped = b"{\"results\":[],\"errors\":[],\"paths\":{\"scanned\":[\"a.js\"],\"skipped\":[{\"path\":\"fake.js\",\"details\":\"`\x89` was unexpected\"}]}}";
    assert_eq!(
        report(skipped).unwrap()["paths"]["skipped"][0]["path"],
        "fake.js"
    );
    let renamed =
        b"{\"results\":[{\"path\":\"bad\xff.js\"}],\"errors\":[],\"paths\":{\"scanned\":[]}}";
    let error = report(renamed).unwrap_err();
    assert_eq!(
        crate::Reason::classify(&error),
        crate::Reason::ExtractionFailed
    );
    assert!(report(b"{\"results\":[").is_err());
}

fn parse(ctx: &Context, v: &Value) -> Result<Vec<Finding>> {
    let mut ordinals = std::collections::BTreeMap::new();
    let mut seen = BTreeSet::new();
    v["results"]
        .as_array()
        .context("missing matches")?
        .iter()
        // Opengrep can repeat a taint match once per identical trace.
        .filter(|m| seen.insert((m["path"].as_str(), location(m), m["end"]["offset"].as_u64())))
        .map(|m| {
            let id = required(m, "check_id")?;
            let file = required(m, "path")?;
            let extra = &m["extra"];
            let ordinal = ordinals.entry((file, id)).or_insert(0);
            *ordinal += 1;
            let cwe = extra["metadata"]["cwe"].as_str().filter(|cwe| {
                cwe.strip_prefix("CWE-")
                    .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
            });
            Ok(Finding {
                scope: ctx.scope("sast"),
                tool: "opengrep".into(),
                rule_id: id.into(),
                title: id.replace('-', " "),
                detail: required(extra, "message")?.into(),
                severity: Severity::parse(&extra["severity"]),
                file: ctx.file(file),
                line: m["start"]["line"].as_u64(),
                ids: cwe.map(String::from).into_iter().collect(),
                ..Default::default()
            }
            .identify(&ordinal.to_string()))
        })
        .collect()
}

#[test]
fn sizes_opengrep_jobs() -> Result<()> {
    let repo = tempfile::tempdir()?;
    let discover = || crate::scanners::trivy::discover(repo.path()).unwrap().1;
    for name in ["a.py", "b.py", "c.py", "file.ts"] {
        std::fs::write(repo.path().join(name), vec![b' '; 16 * 1024])?;
    }
    assert!(!discover().single_job());
    std::fs::rename(repo.path().join("file.ts"), repo.path().join("file.py"))?;
    assert!(discover().single_job());
    std::fs::write(repo.path().join("extra.go"), "x")?;
    assert!(!discover().single_job());

    let mut tiny = Sast {
        targets: SERIAL_FILES,
        ..Default::default()
    };
    assert!(tiny.single_job());
    tiny.targets += 1;
    assert!(!tiny.single_job());
    assert!(!Sast::all().single_job());
    Ok(())
}

#[test]
fn selects_complete_language_groups() -> Result<()> {
    use std::{fs, os::unix::fs::PermissionsExt};

    let repo = tempfile::tempdir()?;
    let select = || {
        crate::scanners::trivy::discover(repo.path())
            .unwrap()
            .1
            .selected()
            .unwrap()
    };
    fs::write(repo.path().join("README.md"), "")?;
    assert_eq!(select(), "");
    for (name, group) in [
        ("deploy.sh", "bash"),
        ("install.bash", "bash"),
        ("server.c", "c, cpp"),
        ("server.h", "c, cpp"),
        ("Session.cpp", "c, cpp"),
        ("table.hpp", "c, cpp"),
        ("App.ashx", "csharp"),
        ("api.asmx", "csharp"),
        ("Dockerfile", "dockerfile"),
        ("build.dockerfile", "dockerfile"),
        ("pkg.go", "go"),
        ("App.java", "java, kotlin|java"),
        ("Main.kt", "java, kotlin|kotlin"),
        ("build.gradle.kts", "java, kotlin|kotlin"),
        ("app.mts", "javascript, typescript"),
        (".py", "python"),
        ("api.pyi", "python"),
        ("example.ipynb", "json"),
        ("package-lock.json", "json"),
        ("page.tpl", "php"),
        ("main.rb", "ruby"),
        ("lib.rs", "rust"),
        ("terraform.tfvars", "terraform"),
        ("inputs.hcl", "terraform"),
        ("config.yml", "yaml"),
    ] {
        let path = repo.path().join(name);
        fs::write(&path, "{}")?;
        let config = select();
        let languages: BTreeSet<_> = config
            .lines()
            .filter_map(|line| line.strip_prefix("    languages: "))
            .collect();
        let expected: BTreeSet<_> = group.split('|').map(|g| format!("[{g}]")).collect();
        assert_eq!(
            languages,
            expected.iter().map(String::as_str).collect(),
            "{name}"
        );
        fs::remove_file(path)?;
    }
    let script = repo.path().join(".hook");
    fs::write(&script, "#!/usr/bin/env python3\n")?;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755))?;
    assert_eq!(select(), RULES);
    fs::remove_file(&script)?;
    // A shell script, an executable Dockerfile or a binary doesn't make every language possible.
    for (name, body, group) in [
        ("mvn", "#!/bin/sh\n", "bash"),
        ("run", "#!/usr/bin/env bash\n", "bash"),
        ("Dockerfile", "FROM scratch\n", "dockerfile"),
        ("tool", "\x7fELF", ""),
    ] {
        let path = repo.path().join(name);
        fs::write(&path, body)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
        let config = select();
        let languages: BTreeSet<_> = config
            .lines()
            .filter_map(|line| line.strip_prefix("    languages: "))
            .collect();
        let expected: BTreeSet<_> = (!group.is_empty())
            .then(|| format!("[{group}]"))
            .into_iter()
            .collect();
        assert_eq!(
            languages,
            expected.iter().map(String::as_str).collect(),
            "{name}"
        );
        fs::remove_file(path)?;
    }
    fs::write(repo.path().join("pkg.go"), "{}")?;
    fs::write(repo.path().join("misérables.webp"), "")?;
    assert_eq!(
        select().matches("    languages: [go]").count(),
        select().matches("    languages: ").count()
    );
    assert!(!select().is_empty());
    std::os::unix::fs::symlink("missing", repo.path().join("link"))?;
    assert_eq!(select(), RULES);
    Ok(())
}

#[test]
fn selected_rules_parse_and_cover_each_group() {
    for &(group, _) in GROUPS {
        let sast = Sast {
            languages: BTreeSet::from([group]),
            ..Default::default()
        };
        let config = sast.selected().unwrap();
        assert!(config.starts_with("rules:\n  - id: "), "{group}");
    }
}

#[test]
fn native_policies_come_from_the_embedded_rules() {
    let all: BTreeSet<&str> = crate::scanners::providers::providers(Tool::Opengrep)
        .flat_map(|p| p.policies().iter().copied())
        .collect();
    let native = policies(RULES, |id| all.contains(id));
    let ids: BTreeSet<_> = native
        .lines()
        .filter_map(|l| l.strip_prefix("  - id: "))
        .collect();
    assert_eq!(ids, all);
    let javascript: BTreeSet<_> = RULES
        .split("\n  - id: ")
        .filter(|r| r.contains("\n    languages: [javascript, typescript]\n"))
        .filter_map(|r| r.lines().next())
        .collect();
    assert_eq!(javascript, javascript::RULES.iter().copied().collect());
    let python: BTreeSet<_> = RULES
        .split("\n  - id: ")
        .filter(|r| r.contains("\n    languages: [python]"))
        .filter_map(|r| r.lines().next())
        .collect();
    assert_eq!(python, python::RULES.iter().copied().collect());
    let php: BTreeSet<_> = RULES
        .split("\n  - id: ")
        .filter(|r| r.contains("\n    languages: [php]\n"))
        .filter_map(|r| r.lines().next())
        .collect();
    assert_eq!(php, php::RULES.iter().copied().collect());
    let go: BTreeSet<_> = RULES
        .split("\n  - id: ")
        .filter(|r| r.contains("\n    languages: [go]\n"))
        .filter_map(|r| r.lines().next())
        .collect();
    assert_eq!(go, go::RULES.iter().copied().collect());
    let ruby: BTreeSet<_> = RULES
        .split("\n  - id: ")
        .filter(|r| r.contains("\n    languages: [ruby]\n"))
        .filter_map(|r| r.lines().next())
        .collect();
    assert_eq!(ruby, ruby::RULES.iter().copied().collect());
    let csharp: BTreeSet<_> = RULES
        .split("\n  - id: ")
        .filter(|r| r.contains("\n    languages: [csharp]\n"))
        .filter_map(|r| r.lines().next())
        .collect();
    assert_eq!(csharp, csharp::RULES.iter().copied().collect());
    let mut formats = Vec::new();
    for (language, ids) in [
        ("bash", formats::BASH),
        ("c, cpp", formats::C),
        ("dockerfile", formats::DOCKER),
        ("json", formats::JSON),
        ("terraform", formats::TERRAFORM),
        ("yaml", formats::YAML),
    ] {
        let listed: BTreeSet<_> = RULES
            .split("\n  - id: ")
            .filter(|r| r.contains(&format!("\n    languages: [{language}]\n")))
            .filter_map(|r| r.lines().next())
            .collect();
        assert_eq!(listed, ids.iter().copied().collect(), "{language}");
        formats.extend(ids);
    }
    // The taint policies for Java and Kotlin still run in Opengrep.
    for (language, ids) in [("java", formats::JAVA), ("kotlin", formats::KOTLIN)] {
        let listed: BTreeSet<_> = RULES
            .split("\n  - id: ")
            .filter(|r| {
                [language, JVM]
                    .iter()
                    .any(|l| r.contains(&format!("\n    languages: [{l}]\n")))
                    && !r.contains("\n    mode: taint\n")
            })
            .filter_map(|r| r.lines().next())
            .collect();
        assert_eq!(listed, ids.iter().copied().collect(), "{language}");
        formats.extend(ids);
    }
    // Native providers pin the matching semantics or sink vocabulary here; they read only metadata.
    let matching: String = native
        .lines()
        .filter(|l| {
            !["    message: ", "    severity: ", "      cwe: "]
                .iter()
                .any(|p| l.starts_with(p))
        })
        .collect::<Vec<_>>()
        .join("\n");
    let digest = format!("{:x}", <sha2::Sha256 as sha2::Digest>::digest(matching));
    assert_eq!(
        digest, "2d38c9b25615b33a5b0442031d01b783fddeac73b2edf3416cf30ab43f4a55bf",
        "a natively analysed policy changed: update its provider in engine/src to match, check it against Opengrep, then update this digest"
    );
    assert!(
        native
            .lines()
            .filter(|l| l.starts_with("    languages: "))
            .all(|l| l == format!("    languages: [{JS}]")
                || matches!(
                    l,
                    "    languages: [python]"
                        | "    languages: [rust]"
                        | "    languages: [php]"
                        | "    languages: [go]"
                        | "    languages: [ruby]"
                        | "    languages: [csharp]"
                        | "    languages: [bash]"
                        | "    languages: [c, cpp]"
                        | "    languages: [dockerfile]"
                        | "    languages: [java]"
                        | "    languages: [java, kotlin]"
                        | "    languages: [json]"
                        | "    languages: [kotlin]"
                        | "    languages: [terraform]"
                        | "    languages: [yaml]"
                ))
    );
    for &id in &ids {
        let (message, severity, cwe) = metadata(id).unwrap();
        assert!(
            message.ends_with('.')
                && matches!(severity, "ERROR" | "WARNING" | "INFO")
                && cwe.map_or(formats.contains(&id), |cwe| cwe.starts_with("CWE-")),
            "{id}"
        );
    }
    let rest = policies(RULES, |id| !all.contains(id));
    assert!(!rest.lines().any(|l| {
        l.strip_prefix("  - id: ")
            .is_some_and(|id| ids.contains(id))
    }));
    assert_eq!(
        rest.matches("\n  - id: ").count() + native.matches("\n  - id: ").count(),
        RULES.matches("\n  - id: ").count()
    );
}

#[test]
fn preserves_native_findings_when_fallback_runs_out_of_time() -> Result<()> {
    let ctx = crate::fixture();
    let provider = javascript::JavaScript;
    let analysis = [providers::Complete::from([(
        "app.js".into(),
        vec![providers::Match {
            start: 0,
            end: 15,
            rule: "js-dynamic-function",
            line: 1,
            column: 1,
        }],
    )])];
    let native = Native {
        providers: &[&provider],
        policies: &BTreeSet::from(["js-dynamic-function"]),
        analysis: &analysis,
        pending: &Default::default(),
    };
    let mut data = serde_json::json!({"results": [], "paths": {"scanned": ["/data/repo/app.js", "/data/repo/fallback.ts"]}});
    let err = native
        .merge(
            &ctx,
            &mut data,
            &mut serde_json::json!([]),
            1,
            Instant::now(),
        )
        .unwrap_err();
    assert_eq!(crate::Reason::classify(&err), crate::Reason::Timeout);
    let findings = parse(&ctx, &data)?;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].file.as_deref(), Some("app.js"));
    Ok(())
}

#[test]
fn detects_both_interpolation_contexts() {
    let v = serde_json::from_str(include_str!("../../../fixtures/json/sast.json")).unwrap();
    let f = parse(&crate::fixture(), &v).unwrap();
    assert_eq!(f.len(), 2);
    assert_eq!(f[0].severity, Severity::High);
    assert_ne!(f[0].fingerprint, f[1].fingerprint);
    assert!(f.iter().all(|f| f.ids.is_empty()));
    let mut v = v;
    v["results"][0]["extra"]["metadata"] = serde_json::json!({"cwe": "CWE-78"});
    v["results"][1]["extra"]["metadata"] = serde_json::json!({"cwe": "CWE-78 <script>"});
    let f = parse(&crate::fixture(), &v).unwrap();
    assert_eq!(f[0].ids, ["CWE-78"]);
    assert!(f[1].ids.is_empty());
    let repeated = v["results"][0].clone();
    v["results"].as_array_mut().unwrap().insert(1, repeated);
    let deduped = parse(&crate::fixture(), &v).unwrap();
    assert_eq!(deduped.len(), 2);
    assert_eq!(deduped[1].fingerprint, f[1].fingerprint);
}

#[test]
fn parse_recovery_is_limited_to_rules_that_could_match() {
    assert!(kind_key(b"apiVersion: v1\nkind: Pod\n"));
    assert!(kind_key(b"{\"kind\" : \"Pod\"}"));
    assert!(kind_key(b"- 'kind':\tPod"));
    assert!(!kind_key(
        "title: этот kind of текст\nkinds: x\n".as_bytes()
    ));
    let split = |head: &str, tail: &str| {
        let mut data = vec![b'#'; (1 << 20) - head.len()];
        data.extend_from_slice(head.as_bytes());
        data.extend_from_slice(tail.as_bytes());
        kind_key_in(&data[..], 1 << 30)
    };
    assert_eq!(split("\nki", "nd: Pod\n"), Some(true));
    assert_eq!(split("\n'kind'  ", "  : Pod\n"), Some(true));
    assert_eq!(split("\nkinds  ", ": x\n"), Some(false));
    assert_eq!(kind_key_in(&[b'x'; 300][..], 100), None);
    let src = "FROM a\nARG URL=\r\n  arg Other=  \nARG SET=1\nARG A= B=\nFROM b\n";
    let fixed = empty_args(src).unwrap();
    assert_eq!(
        fixed,
        "FROM a\nARG URL \r\n  arg Other   \nARG SET=1\nARG A= B=\nFROM b\n"
    );
    assert_eq!(fixed.len(), src.len());
    assert_eq!(empty_args("FROM a\nARG SET=1\n"), None);
    // The YAML and JSON shortcuts and the Dockerfile repair rely on what the embedded rules can match.
    let (mut kube, mut docker, mut json) = (0, 0, 0);
    for rule in RULES.split("\n  - ").skip(1) {
        if rule.contains("languages: [json]") {
            let include = rule
                .split_once("include: [")
                .and_then(|(_, rest)| rest.split_once(']'))
                .expect(rule)
                .0;
            for glob in include.split(", ") {
                let name = glob.trim_matches('"').strip_prefix("**/").expect(rule);
                let entry = serde_json::json!({ "path": format!("/data/repo/{name}") });
                assert!(!unmatchable(&crate::fixture(), &entry), "{rule}");
                json += 1;
            }
        }
        if rule.contains("languages: [yaml]") && !rule.contains(".github/workflows/") {
            assert!(rule.contains("kind: "), "{rule}");
            kube += 1;
        }
        if rule.contains("languages: [dockerfile]") {
            for line in rule
                .lines()
                .filter_map(|l| l.trim().strip_prefix("- pattern"))
            {
                let pattern = line
                    .split_once(": ")
                    .map_or("", |(_, p)| p.trim_matches(['"', '\'']));
                assert!(
                    ["FROM ", "ADD "].iter().any(|i| pattern.starts_with(i)
                        || line.starts_with("-regex") && pattern.contains(i.trim())),
                    "{rule}"
                );
                docker += 1;
            }
        }
    }
    assert!(
        kube >= 9 && docker >= 4 && json >= 3,
        "{kube} {docker} {json}"
    );
    let other = serde_json::json!({"path": "/data/repo/api/swagger.json"});
    assert!(unmatchable(&crate::fixture(), &other));
}

#[test]
fn recovers_import_types_and_explains_helm_templates() {
    let src = "a.$type<import('./m.ts').T[]>();\nb.$type<(import(\"m\").U & { x?: 1 })[]>();\n";
    let fixed = import_types(src).unwrap();
    assert_eq!(
        fixed,
        "a.$type<________________.T[]>();\nb.$type<(___________.U & { x?: 1 })[]>();\n"
    );
    for kept in [
        "const m = await import('./m').then(f);\n",
        "f(a, import('m').b);\n",
        "a.$type<import(m).T>();\n",
        "a.$type<import('m')>();\n",
        "a.$type<import('m\n').T>();\n",
    ] {
        assert_eq!(import_types(kept), None, "{kept}");
    }

    let script = "set -eu\nfor ecosystem do\n  for x  do echo \"$x\"; done\ndone\n";
    assert_eq!(
        implicit_for(script).unwrap(),
        "set -eu\nfor ecosystem;do\n  for x; do echo \"$x\"; done\ndone\n"
    );
    for kept in [
        "for x; do\n",
        "for x in a b; do\n",
        "for x\ndo\n",
        "for (( i=0; i<3; i++ )) do\n",
        "forx do\n",
        "for x done\n",
    ] {
        assert_eq!(implicit_for(kept), None, "{kept}");
    }

    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().canonicalize().unwrap();
    let mut ctx = crate::fixture();
    ctx.input = input.to_str().unwrap().into();
    let write = |path: &str, body: &str| {
        let file = input.join(path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, body).unwrap();
    };
    let templated = "kind: Deployment\nmetadata:\n  name: {{ .Release.Name }}\n";
    write("chart/Chart.yaml", "name: x\n");
    write("chart/templates/sub/app.yaml", templated);
    write("chart/templates/plain.yaml", "kind: Pod\n");
    write("other/templates/app.yaml", templated);
    write("chart/values.yaml", templated);
    let error = |path: &str| serde_json::json!({"path": input.join(path).to_str().unwrap()});
    assert!(helm_template(&ctx, &error("chart/templates/sub/app.yaml")));
    for control in [
        "chart/templates/plain.yaml",
        "other/templates/app.yaml",
        "chart/values.yaml",
        "chart/templates/missing.yaml",
    ] {
        assert!(!helm_template(&ctx, &error(control)), "{control}");
    }
}

#[test]
fn names_each_file_behind_an_incomplete_scan() {
    let span = |line| serde_json::json!({"start": {"line": line}});
    let errors = serde_json::json!([
        {"type": ["PartialParsing", []], "path": "/data/repo/b.c", "spans": [span(40), span(9)]},
        {"type": ["PartialParsing", []], "path": "/data/repo/b.c", "spans": [span(7)]},
        {"type": "Syntax error", "path": "/data/repo/a.sh"},
        {"type": "Timeout", "path": "/data/repo/b.c", "rule_id": "c-gets"},
        {"type": "Out of memory", "path": "/data/repo/c.rb"},
        {"type": "Syntax error", "path": "/elsewhere/d.c"},
        {"type": "Rule parse error", "message": "bad rule"},
    ]);
    let skipped = serde_json::json!([
        {"path": "/data/repo/big.js", "reason": "exceeded_size_limit", "details": "x"},
        {"path": "/data/repo/locked.py", "reason": "insufficient_permissions"},
        {"path": "/data/repo/odd.go", "reason": "some_future_reason"},
        {"path": "/data/repo/tests", "reason": "semgrepignore_patterns_match"},
        {"path": "/data/repo/app.min.js", "reason": "always_skipped"},
        {"path": "/data/repo/b.c", "reason": "analysis_failed_parser_or_internal_error"},
        {"path": "/data/repo/a.py", "reason": "irrelevant_rule", "rule_id": "x"},
    ]);
    let errors = errors.as_array().unwrap().iter().map(|e| {
        (
            e["path"].as_str(),
            error_kind(e),
            e["spans"][0]["start"]["line"].as_u64(),
        )
    });
    let skipped = skipped
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| Some((s["path"].as_str(), skip_gap(s)?, None)));
    let issues = unanalysed_files(&crate::fixture(), errors.chain(skipped));
    assert_eq!(
        serde_json::to_value(issues).unwrap(),
        serde_json::json!([
            {"file": "a.sh", "code": "unparsed_source_file"},
            {"file": "b.c", "code": "source_analysis_limit_reached"},
            {"file": "b.c", "code": "unparsed_source_file", "line": 7},
            {"file": "big.js", "code": "source_analysis_limit_reached"},
            {"file": "c.rb", "code": "source_analysis_limit_reached"},
            {"file": "locked.py", "code": "unparsed_source_file"},
            {"file": "odd.go", "code": "unparsed_source_file"},
        ])
    );
}
