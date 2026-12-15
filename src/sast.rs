use crate::{Analysis, Context, Finding, Severity, report::required, tool};
use anyhow::{Context as _, Result, ensure};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

mod javascript;

const JS: &str = "javascript, typescript";
const RULES: &str = include_str!("../rules.yaml");

// Superset of Opengrep 2.1's extensions and special filenames for our embedded rules.
const GROUPS: &[(&str, &[&str])] = &[
    ("csharp", &["cs", "ashx", "asmx"]),
    ("dockerfile", &["dockerfile"]),
    ("go", &["go"]),
    ("java", &["java"]),
    (JS, &["cjs", "js", "jsx", "mjs", "ts", "tsx", "cts", "mts"]),
    ("json", &["json", "ipynb"]),
    ("php", &["php", "tpl", "phtml"]),
    ("python", &["py", "pyi"]),
    ("ruby", &["rb"]),
    ("rust", &["rs"]),
    ("terraform", &["tf", "tfvars", "hcl"]),
    ("yaml", &["yaml", "yml"]),
];

const MAX_INPUTS: usize = 4096;
const SERIAL_FILES: usize = 192;
const SERIAL_BYTES: u64 = 64 * 1024;

fn weighted_bytes(language: &str, bytes: u64) -> u64 {
    match language {
        JS | "ruby" | "csharp" | "java" => bytes.saturating_mul(2),
        _ => bytes,
    }
}

#[derive(Default)]
pub struct Sast {
    languages: BTreeSet<&'static str>,
    targets: usize,
    weighted_bytes: u64,
    script_count: usize,
    scripts: BTreeMap<PathBuf, Option<u64>>,
    typescript: BTreeSet<(u64, PathBuf)>,
    inputs: Vec<PathBuf>,
    custom_ignore: bool,
}

impl Sast {
    pub fn all() -> Self {
        let mut sast = Self::default();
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
        if matches!(name, ".semgrepignore" | ".opengrepignore") {
            self.custom_ignore = true;
            self.require_all();
        }
        if self.custom_ignore {
            return;
        }
        let file_size = || entry.metadata().map_or(u64::MAX, |m| m.len());
        let size = matches!(ext, "ts" | "tsx").then(file_size);
        if let Some(bytes) = size.filter(|n| (2048..=256 * 1024).contains(n)) {
            self.typescript.insert((bytes, entry.path()));
            if self.typescript.len() > 512 {
                self.typescript.pop_first();
            }
        }
        if self.inputs.len() > MAX_INPUTS && self.languages.len() == GROUPS.len() {
            return;
        }
        let suffix = if name == "dockerfile" { name } else { ext };
        let group = GROUPS.iter().find(|(_, exts)| exts.contains(&suffix));
        // Extensionless executables (including dotfiles) may select a language by shebang.
        let executable = !name.trim_start_matches('.').contains('.')
            && !entry
                .metadata()
                .is_ok_and(|m| m.permissions().mode() & 0o111 == 0);
        if (group.is_some() || executable) && self.inputs.len() <= MAX_INPUTS {
            self.inputs.push(entry.path());
        }
        if executable {
            self.require_all();
        }
        if self.languages.len() == GROUPS.len() {
            return;
        }
        if let Some(&(language, _)) = group {
            self.languages.insert(language);
            self.targets += 1;
            let bytes = (self.targets <= SERIAL_FILES + javascript::MAX_FILES)
                .then(|| size.unwrap_or_else(file_size));
            if let Some(size) = bytes {
                self.weighted_bytes = self
                    .weighted_bytes
                    .saturating_add(weighted_bytes(language, size));
            }
            if language == JS {
                self.script_count += 1;
                self.scripts.insert(entry.path(), bytes);
                if self.scripts.len() > javascript::MAX_FILES {
                    self.scripts.pop_last();
                }
            }
        }
    }

    fn remaining(&self, root: &Path, excluded: &[String]) -> Option<Vec<&Path>> {
        if excluded.len() < 16 || self.inputs.len() > MAX_INPUTS || self.custom_ignore {
            return None;
        }
        let excluded: BTreeSet<_> = excluded
            .iter()
            .map(|name| name.trim_start_matches('/'))
            .collect();
        let mut files = Vec::new();
        let mut budget = 384usize * 1024;
        for path in &self.inputs {
            let name = path.strip_prefix(root).ok()?.to_str()?;
            if excluded.contains(name) {
                continue;
            }
            budget = budget.checked_sub(path.as_os_str().len() + 1)?;
            if !path.symlink_metadata().ok()?.is_file() || path.canonicalize().ok()? != *path {
                return None;
            }
            files.push(path.as_path());
        }
        files.sort_unstable();
        (!files.is_empty()).then_some(files)
    }

    fn single_job(&self, native_files: usize, native_bytes: u64) -> bool {
        let remaining = self.targets - native_files;
        remaining <= 2
            || (remaining <= SERIAL_FILES
                && self.languages.len() < GROUPS.len()
                && self
                    .weighted_bytes
                    .saturating_sub(weighted_bytes(JS, native_bytes))
                    <= SERIAL_BYTES)
    }

    fn selected(&self, native_js: bool) -> Option<String> {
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
            if self.languages.contains(languages) && !(native_js && languages == JS) {
                if selected.is_empty() {
                    selected.push_str("rules:");
                }
                selected.push_str("\n  - ");
                selected.push_str(chunk);
            }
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
    fn run(&self, ctx: &Context, findings: &mut Vec<Finding>) -> Result<()> {
        let (native, mut excluded, native_bytes) =
            if self.languages.len() < GROUPS.len() && !self.scripts.is_empty() {
                javascript::scan(ctx, &self.scripts, self.script_count).unwrap_or_default()
            } else {
                Default::default()
            };
        let start = findings.len();
        let all_scripts = !excluded.is_empty() && excluded.len() == self.script_count;
        let selected = self.selected(all_scripts);
        let single_job = if selected.is_some() {
            findings.extend(native);
            self.single_job(excluded.len(), native_bytes)
        } else {
            self.targets <= 2
        };
        let native_count = excluded.len();
        if all_scripts || selected.is_none() {
            excluded.clear();
        } else if !self.custom_ignore
            && !self.typescript.is_empty()
            && excluded.len() < javascript::TS_LIMIT
            && let Ok(paths) = javascript::typescript(ctx, &self.typescript, &excluded)
        {
            excluded.extend(paths);
        }
        let config = selected.as_deref().unwrap_or(RULES);
        if config.is_empty() {
            return Ok(());
        }
        let rules = tempfile::Builder::new().suffix(".yaml").tempfile()?;
        std::fs::write(rules.path(), config)?;
        let jobs = if single_job {
            1
        } else {
            tool::parallelism().min(16)
        };
        let root = Path::new(&ctx.input);
        let mut data = if let Some(files) = self.remaining(root, &excluded) {
            scan(rules.path(), files, ctx.cli.timeout, jobs, &[], Some(root))?
        } else {
            // Never drop a native finding's exclusion. Limit only the extra parser exclusions.
            excluded.truncate(native_count.max(64));
            excluded.sort_unstable();
            scan(rules.path(), [root], ctx.cli.timeout, jobs, &excluded, None)?
        };
        // Opengrep orders the initial matches by file. Recovered occurrences stay at the end.
        let initial = findings.len() + data["results"].as_array().context("missing matches")?.len();
        let status = data.get_mut("errors").map(Value::take).unwrap_or_default();
        let mut recovered = BTreeSet::new();
        if let Some(errors) = status.as_array().filter(|errors| !errors.is_empty()) {
            let deadline = Instant::now() + Duration::from_secs(ctx.cli.timeout.min(600));
            let paths: BTreeSet<_> = errors.iter().filter_map(partial_ts).collect();
            let copies: Vec<_> = paths
                .into_iter()
                .take(8)
                .filter_map(|path| repair(ctx, path, deadline).ok().map(|copy| (path, copy)))
                .collect();
            let retries = match retry(ctx, rules.path(), &copies, deadline) {
                Ok(matches) => matches,
                Err(_) if copies.len() > 1 => copies
                    .chunks(1)
                    .filter_map(|one| retry(ctx, rules.path(), one, deadline).ok())
                    .flatten()
                    .collect(),
                Err(_) => BTreeMap::new(),
            };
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
        let complete = status.as_array().is_some_and(|errors| {
            errors
                .iter()
                .all(|e| partial_ts(e).is_some_and(|p| recovered.contains(p)))
        });
        let merge = findings.len() > start;
        findings.extend(parse(ctx, &data)?);
        if merge {
            findings[start..initial].sort_by(|a, b| a.file.cmp(&b.file));
        }
        ensure!(complete, crate::Reason::ExtractionFailed);
        Ok(())
    }
}

fn partial_ts(error: &Value) -> Option<&str> {
    let path = error["path"].as_str()?;
    (error["type"][0] == "PartialParsing" && path.ends_with(".ts")).then_some(path)
}

fn location(row: &Value) -> (Option<&str>, Option<u64>) {
    (row["check_id"].as_str(), row["start"]["offset"].as_u64())
}

fn repair(ctx: &Context, path: &str, deadline: Instant) -> Result<tempfile::NamedTempFile> {
    let source = Path::new(path);
    ensure!(source.starts_with(&ctx.input) && source.canonicalize()? == source);
    let bytes = crate::evidence(source, 1024 * 1024)?;
    let (fixed, _) = crate::reachability::overloads(std::str::from_utf8(&bytes)?, deadline)?;
    let copy = tempfile::Builder::new()
        .prefix("overloads")
        .suffix(".ts")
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
        &[],
        None,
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
    excluded: &[String],
    project: Option<&Path>,
) -> Result<Value> {
    let mut cmd = tool::binary("opengrep");
    if jobs > 1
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
            "--quiet",
            "--json",
        ])
        .args(
            excluded
                .iter()
                .flat_map(|name| ["--exclude", name.as_str()]),
        );
    if let Some(root) = project {
        // Explicit files otherwise bypass Opengrep's ignore, extension and size filters.
        cmd.arg("--project-root").arg(root).arg("--force-exclude");
    }
    cmd.args(inputs);
    tool::json(&mut cmd, timeout, &[0])
}

fn finding(
    ctx: &Context,
    file: &str,
    id: &str,
    message: &str,
    severity: Severity,
    line: Option<u64>,
    ordinal: usize,
) -> Finding {
    Finding {
        scope: ctx.scope("sast"),
        tool: "opengrep".into(),
        rule_id: id.into(),
        title: id.replace('-', " "),
        detail: message.into(),
        severity,
        file: ctx.file(file),
        line,
        ..Default::default()
    }
    .identify(&ordinal.to_string())
}

fn parse(ctx: &Context, v: &Value) -> Result<Vec<Finding>> {
    let mut ordinals = std::collections::BTreeMap::new();
    v["results"]
        .as_array()
        .context("missing matches")?
        .iter()
        .map(|m| {
            let id = required(m, "check_id")?;
            let file = required(m, "path")?;
            let extra = &m["extra"];
            let ordinal = ordinals.entry((file, id)).or_insert(0);
            *ordinal += 1;
            Ok(finding(
                ctx,
                file,
                id,
                required(extra, "message")?,
                Severity::parse(&extra["severity"]),
                m["start"]["line"].as_u64(),
                *ordinal,
            ))
        })
        .collect()
}

#[test]
fn sizes_opengrep_after_native_exclusions() -> Result<()> {
    let repo = tempfile::tempdir()?;
    let discover = || crate::iac::discover(repo.path()).unwrap().1;
    for name in ["a.py", "b.py", "c.py", "file.ts"] {
        std::fs::write(repo.path().join(name), vec![b' '; 16 * 1024])?;
    }
    let mixed = discover();
    assert!(!mixed.single_job(0, 0));
    assert!(mixed.single_job(1, 16 * 1024));
    std::fs::rename(repo.path().join("file.ts"), repo.path().join("file.py"))?;
    assert!(discover().single_job(0, 0));
    std::fs::write(repo.path().join("extra.go"), "x")?;
    assert!(!discover().single_job(0, 0));

    let mut tiny = Sast {
        targets: SERIAL_FILES,
        ..Default::default()
    };
    assert!(tiny.single_job(0, 0));
    tiny.targets += 1;
    assert!(!tiny.single_job(0, 0));
    assert!(!Sast::all().single_job(0, 0));
    Ok(())
}

#[test]
fn explicit_targets_require_a_bounded_list_of_regular_files() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path().canonicalize()?;
    let file = root.join("a.ts");
    std::fs::write(&file, "")?;
    let mut sast = Sast::default();
    let excluded: Vec<_> = (0..16).map(|i| format!("/{i}.ts")).collect();
    sast.inputs.push(file.clone());
    assert_eq!(sast.remaining(&root, &excluded), Some(vec![file.as_path()]));
    assert!(sast.remaining(&root, &excluded[..15]).is_none());
    sast.inputs.push(root.join("link.ts"));
    std::os::unix::fs::symlink(&file, &sast.inputs[1])?;
    assert!(sast.remaining(&root, &excluded).is_none());
    sast.inputs = vec![file; MAX_INPUTS + 1];
    assert!(sast.remaining(&root, &excluded).is_none());
    Ok(())
}

#[test]
fn selects_complete_language_groups() -> Result<()> {
    use std::{fs, os::unix::fs::PermissionsExt};

    let repo = tempfile::tempdir()?;
    let select = || {
        crate::iac::discover(repo.path())
            .unwrap()
            .1
            .selected(false)
            .unwrap()
    };
    fs::write(repo.path().join("README.md"), "")?;
    assert_eq!(select(), "");
    for (name, group) in [
        ("App.ashx", "csharp"),
        ("api.asmx", "csharp"),
        ("Dockerfile", "dockerfile"),
        ("build.dockerfile", "dockerfile"),
        ("pkg.go", "go"),
        ("App.java", "java"),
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
        assert_eq!(
            languages,
            BTreeSet::from([format!("[{group}]").as_str()]),
            "{name}"
        );
        fs::remove_file(path)?;
    }
    let script = repo.path().join(".hook");
    fs::write(&script, "#!/usr/bin/env python3\n")?;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755))?;
    assert_eq!(select(), RULES);
    fs::remove_file(&script)?;
    std::os::unix::fs::symlink("missing", repo.path().join("link"))?;
    assert_eq!(select(), RULES);
    Ok(())
}

#[test]
fn detects_both_interpolation_contexts() {
    let v = serde_json::from_str(include_str!("../fixtures/json/sast.json")).unwrap();
    let f = parse(&crate::fixture(), &v).unwrap();
    assert_eq!(f.len(), 2);
    assert_eq!(f[0].severity, Severity::High);
    assert_ne!(f[0].fingerprint, f[1].fingerprint);
}
