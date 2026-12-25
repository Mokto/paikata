use crate::scanners::providers::{self, Tool};
use crate::{
    Analysis, Context, Finding, Severity, report::required, scanners::trivy::ConfigurationIssue,
    tool,
};
use anyhow::{Context as _, Result, ensure};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    time::{Duration, Instant},
};

pub(crate) mod csharp;
pub(crate) mod files;
pub(crate) mod formats;
mod python;
pub(crate) mod rust;
use super::perl;

#[cfg(test)]
const JS: &str = "javascript, typescript";
#[cfg(test)]
const JVM: &str = "java, kotlin";
const RULES: &str = include_str!("../../../rules.yaml");

#[derive(Default)]
pub struct Sast {
    pub(crate) sources: providers::Sources,
    python_dependencies: bool,
    cargo_lock: bool,
    issues: std::sync::Mutex<Vec<ConfigurationIssue>>,
}

impl Sast {
    /// Notes the manifests, by lowercase name, whose findings use the parsed sources.
    pub fn observe(&mut self, name: &str) {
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

impl Sast {
    fn opengrep(&self, ctx: &Context, findings: &mut Vec<Finding>) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(ctx.cli.timeout);
        let root = Path::new(&ctx.input);
        let files = files::select(root, deadline);
        let paths = &files.paths;
        if paths.is_empty() && files.gaps.is_empty() && files.failure.is_none() {
            return Ok(());
        }
        let checks = rust::Checks::new(self.cargo_lock.then_some(&ctx.rust));
        let state = formats::State {
            scripts: files.scripts,
            trees: Some(&ctx.python),
            rust: Some(&checks),
            ..Default::default()
        };
        let formats = formats::formats(&state);
        let providers: Vec<&dyn providers::Provider> = std::iter::once(&csharp::CSharp as _)
            .chain(formats.iter().map(|f| f as _))
            .collect();
        if self.python_dependencies {
            ctx.python.enable();
        }
        let analysis = providers::analyse_targets(
            root,
            Tool::Opengrep,
            &providers,
            paths,
            tool::parallelism(),
            deadline,
            &self.sources,
        );
        let mut gaps = Vec::new();
        for (rel, reason) in files.gaps {
            let path = root.join(rel);
            gaps.push((path.to_string_lossy().into_owned(), reason));
        }
        let mut native_paths = Vec::new();
        let mut rows = Vec::new();
        for (provider, complete) in providers.iter().zip(&analysis) {
            for rel in paths.iter().filter(|p| provider.selects(p)) {
                let path = root.join(rel);
                let name = path.to_str().context("invalid target")?.to_owned();
                if let Some(matches) = complete.get(rel) {
                    for m in matches {
                        rows.push(native_match(&path, m)?);
                    }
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
        let mut found = std::mem::take(&mut *state.errors.lock().unwrap());
        found.sort_unstable();
        let mut status: Value = found
            .into_iter()
            .map(|(rel, line)| {
                let spans = [serde_json::json!({"start": {"line": line}})];
                serde_json::json!({"path": root.join(rel), "type": "Syntax error", "spans": spans})
            })
            .collect();
        rows.sort_by_cached_key(|r| {
            (
                r["path"].as_str().map(str::to_owned),
                r["start"]["offset"].as_u64(),
                r["end"]["offset"].as_u64(),
                r["check_id"].as_str().map(str::to_owned),
            )
        });
        let mut data = serde_json::json!({"paths": {"scanned": native_paths}, "results": rows});
        checks.finish(ctx, &data, findings, &mut status)?;
        let unexplained: Vec<_> = status
            .as_array()
            .into_iter()
            .flatten()
            .filter(|e| {
                !unmatchable_yaml(ctx, e) && !helm_template(ctx, e) && !test_data(ctx, &e["path"])
            })
            .collect();
        let errors = unexplained.iter().map(|e| {
            (
                e["path"].as_str(),
                error_kind(e),
                e["spans"][0]["start"]["line"].as_u64(),
            )
        });
        let skipped = gaps
            .iter()
            .map(|(p, reason)| (Some(p.as_str()), *reason, None));
        let issues = unanalysed_files(ctx, errors.chain(skipped));
        self.issues.lock().unwrap().extend(issues);
        let complete = files.failure.is_none() && unexplained.is_empty() && gaps.is_empty();
        let project = std::mem::take(&mut *state.project.lock().unwrap());
        let linked = project.finish(root, &mut data, deadline, complete);
        findings.extend(parse(ctx, &data)?);
        linked?;
        if let Some(reason) = files.failure {
            return Err(reason.into());
        }
        let reason = match (unexplained.is_empty(), gaps.first()) {
            (true, None) => return Ok(()),
            (true, Some(&(_, reason))) => reason,
            (false, _) => crate::Reason::ExtractionFailed,
        };
        let errored: BTreeSet<_> = unexplained.iter().map(|e| e["path"].as_str()).collect();
        // A scan that analysed no file completely is not a scan with a few files skipped.
        let analysed = data["paths"]["scanned"]
            .as_array()
            .is_some_and(|paths| paths.iter().any(|p| !errored.contains(&p.as_str())));
        if analysed
            && errored
                .iter()
                .all(|p| p.and_then(|p| ctx.file(p)).is_some())
            && gaps.iter().all(|(p, _)| ctx.file(p).is_some())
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

/// Opengrep's default `--max-target-bytes`, the Perl analysis limit.
const MAX_BYTES: u64 = 1_000_000;
const MAX_DATA_BYTES: u64 = 8_000_000;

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
    let cases: [(Fix, &str, &str); 7] = [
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
    ];
    for (fix, src, expected) in cases {
        let fixed = fix(src).unwrap_or_else(|| src.to_owned());
        assert_eq!(fixed, expected);
        assert_eq!(fixed.len(), src.len());
    }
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

fn location(row: &Value) -> (Option<&str>, Option<u64>) {
    (row["check_id"].as_str(), row["start"]["offset"].as_u64())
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
    assert_eq!(javascript, formats::JAVASCRIPT.iter().copied().collect());
    let python: BTreeSet<_> = RULES
        .split("\n  - id: ")
        .filter(|r| r.contains("\n    languages: [python]"))
        .filter_map(|r| r.lines().next())
        .collect();
    assert_eq!(python, formats::PYTHON.iter().copied().collect());
    let php: BTreeSet<_> = RULES
        .split("\n  - id: ")
        .filter(|r| r.contains("\n    languages: [php]\n"))
        .filter_map(|r| r.lines().next())
        .collect();
    assert_eq!(php, formats::PHP.iter().copied().collect());
    let ruby: BTreeSet<_> = RULES
        .split("\n  - id: ")
        .filter(|r| r.contains("\n    languages: [ruby]\n"))
        .filter_map(|r| r.lines().next())
        .collect();
    assert_eq!(ruby, formats::RUBY.iter().copied().collect());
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
        ("go", formats::GO),
        ("json", formats::JSON),
        ("rust", formats::RUST),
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
    for (language, ids) in [("java", formats::JAVA), ("kotlin", formats::KOTLIN)] {
        let listed: BTreeSet<_> = RULES
            .split("\n  - id: ")
            .filter(|r| {
                [language, JVM]
                    .iter()
                    .any(|l| r.contains(&format!("\n    languages: [{l}]\n")))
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
        digest, "74456198cc2d7e1a18f7f784075f68653b04e4d9d43df7157d29c1789c9ffab5",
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
fn repairs_implicit_loops_and_explains_helm_templates() {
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
    let skipped = [
        ("/data/repo/big.js", crate::Reason::ResourceLimit),
        ("/data/repo/locked.py", crate::Reason::ExtractionFailed),
        ("/elsewhere/e.c", crate::Reason::ExtractionFailed),
    ];
    let errors = errors.as_array().unwrap().iter().map(|e| {
        (
            e["path"].as_str(),
            error_kind(e),
            e["spans"][0]["start"]["line"].as_u64(),
        )
    });
    let skipped = skipped.map(|(path, reason)| (Some(path), reason, None));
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
        ])
    );
}
