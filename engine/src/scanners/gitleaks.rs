use crate::{Analysis, Context, Finding, Severity, report::required, tool};
use anyhow::{Context as _, Result};
use serde_json::Value;

#[cfg(packaged_gitleaks)]
mod history;
#[cfg(packaged_gitleaks)]
mod native;
// Plain builds only run its tests.
#[cfg_attr(not(packaged_gitleaks), allow(dead_code))]
mod pack;

#[derive(Default)]
pub struct Tree {
    pub(crate) sources: super::providers::Sources,
}

pub fn full_history(ctx: &Context, base: Option<&str>, findings: &mut Vec<Finding>) -> Result<()> {
    #[cfg(not(packaged_gitleaks))]
    {
        findings.extend(run(
            ctx,
            "git",
            "history",
            base,
            Input::Scan,
            ctx.cli.timeout,
        )?);
        Ok(())
    }
    #[cfg(packaged_gitleaks)]
    {
        use std::{
            io::Seek,
            time::{Duration, Instant},
        };
        let timeout = ctx.cli.timeout;
        let end = Instant::now()
            .checked_add(Duration::from_secs(timeout))
            .context("invalid timeout")?;
        let (mut file, status) = if std::env::var_os("GIT_BIN").is_some() {
            let mut git = crate::runner::git(std::path::Path::new(&ctx.input));
            git.args(["log", "-p", "-U0"]);
            if let Some(base) = base {
                git.arg(format!("{base}..HEAD"));
            } else {
                git.args(["--full-history", "--all", "--diff-filter=tuxdb"]);
            }
            (tool::run(&mut git, timeout, &[0])?, Ok(()))
        } else {
            let mut file = tempfile::tempfile()?;
            let status = crate::history::patch::full(&ctx.input, base, end, &mut file);
            (file, status)
        };
        file.rewind()?;
        let left = end
            .checked_duration_since(Instant::now())
            .ok_or(crate::Reason::Timeout)?;
        findings.extend(run(
            ctx,
            "git",
            "history",
            base,
            Input::Full(file),
            left.as_secs().max(1),
        )?);
        status
    }
}

/// Screens history natively and verifies candidates with Gitleaks, or None for a full scan.
pub fn history(_ctx: &Context, _base: Option<&str>) -> Option<Result<Vec<Finding>>> {
    #[cfg(packaged_gitleaks)]
    return history::scan(_ctx, _base);
    #[cfg(not(packaged_gitleaks))]
    None
}

enum Input {
    Scan,
    #[cfg(packaged_gitleaks)]
    Full(std::fs::File),
    /// Candidate paths for a directory scan.
    #[cfg(packaged_gitleaks)]
    Paths(std::fs::File),
    /// Selected `git log -p` sections for a history scan.
    #[cfg(packaged_gitleaks)]
    History(std::fs::File),
}

fn run(
    ctx: &Context,
    mode: &str,
    kind: &str,
    base: Option<&str>,
    input: Input,
    timeout: u64,
) -> Result<Vec<Finding>> {
    let mut cmd = tool::binary("gitleaks");
    if std::env::var_os("GOMAXPROCS").is_none() {
        let cpus = match &input {
            #[cfg(packaged_gitleaks)]
            Input::Full(patch) if patch.metadata().is_ok_and(|m| m.len() <= 64 * 1024) => 1,
            _ => tool::parallelism(),
        };
        cmd.env("GOMAXPROCS", cpus.to_string());
    }
    cmd.env_remove("PAIKATA_SCREENED")
        .env_remove("PAIKATA_HISTORY");
    match input {
        #[cfg(packaged_gitleaks)]
        Input::Full(patch) => {
            cmd.env("PAIKATA_HISTORY", "1").stdin(patch);
        }
        Input::Scan => {}
        #[cfg(packaged_gitleaks)]
        Input::Paths(paths) => {
            cmd.env("PAIKATA_SCREENED", "1").stdin(paths);
        }
        #[cfg(packaged_gitleaks)]
        Input::History(patch) => {
            cmd.env("PAIKATA_SCREENED", "1")
                .env("PAIKATA_HISTORY", "1")
                .stdin(patch);
        }
    }
    if let Some(base) = base {
        cmd.arg(format!("--log-opts={base}..HEAD"));
    }
    cmd.arg(mode);
    if mode == "git" {
        cmd.arg("--platform=none");
    }
    cmd.env("GIT_CONFIG_COUNT", "1")
        .env("GIT_CONFIG_KEY_0", "safe.directory")
        .env("GIT_CONFIG_VALUE_0", &ctx.input)
        .env_remove("GITLEAKS_CONFIG")
        .env(
            "GITLEAKS_CONFIG_TOML",
            include_str!("../../../gitleaks.toml"),
        )
        .args([
            "--redact",
            "--no-banner",
            "--exit-code",
            "0",
            "--report-format",
            "json",
            "--report-path",
            "-",
            "--gitleaks-ignore-path",
            "/dev/null",
            "--ignore-gitleaks-allow",
            &ctx.input,
        ]);
    parse(ctx, &tool::json(&mut cmd, timeout, &[0])?, kind)
}

pub fn parse(ctx: &Context, v: &Value, kind: &str) -> Result<Vec<Finding>> {
    let mut seen = std::collections::BTreeMap::new();
    let mut rows: Vec<_> = v
        .as_array()
        .context("missing gitleaks results")?
        .iter()
        .collect();
    rows.sort_unstable_by_key(|&r| {
        (
            r["StartLine"].as_u64(),
            r["File"].as_str(),
            r["RuleID"].as_str(),
            r["Commit"].as_str(),
        )
    });
    rows.into_iter()
        .map(|r| {
            let id = required(r, "RuleID")?;
            let file = required(r, "File")?;
            let commit = r["Commit"].as_str().unwrap_or_default();
            let ordinal = seen.entry((id, file, commit)).or_insert(0);
            *ordinal += 1;
            Ok(Finding {
                scope: ctx.scope(kind),
                title: format!("Possible credential ({id})"),
                severity: Severity::High,
                detail: "Rotate the credential before removing it from source control.".into(),
                file: ctx.file(file),
                line: r["StartLine"].as_u64(),
                tool: "gitleaks".into(),
                rule_id: id.into(),
                ..Default::default()
            }
            .identify(&format!("{commit}:{ordinal}")))
        })
        .collect()
}

impl Analysis for Tree {
    fn name(&self) -> &'static str {
        "working tree secrets"
    }
    fn prefixes(&self) -> &'static [&'static str] {
        &["secrets"]
    }
    #[cfg(not(packaged_gitleaks))]
    fn run(&self, ctx: &Context, findings: &mut Vec<Finding>) -> Result<()> {
        findings.extend(run(
            ctx,
            "dir",
            "secrets",
            None,
            Input::Scan,
            ctx.cli.timeout,
        )?);
        Ok(())
    }
    #[cfg(packaged_gitleaks)]
    fn run(&self, ctx: &Context, findings: &mut Vec<Finding>) -> Result<()> {
        let start = std::time::Instant::now();
        use std::{
            io::Write,
            os::{fd::OwnedFd, unix::net::UnixStream},
        };
        let (reader, writer) = UnixStream::pair()?;
        writer.set_write_timeout(Some(std::time::Duration::from_secs(ctx.cli.timeout)))?;
        let (notify, receive) = std::sync::mpsc::sync_channel(1);
        let done = std::thread::scope(|s| -> Result<bool> {
            let handle = s.spawn(move || -> Result<bool> {
                let stream = std::sync::Mutex::new((writer, false));
                let result = ctx.cli.timed("native_screen", || {
                    native::screen(ctx, &self.sources, |path| {
                        let mut stream = stream.lock().ok()?;
                        if !stream.1 {
                            notify.send(()).ok()?;
                            stream.1 = true;
                        }
                        stream
                            .0
                            .write_all(path.as_os_str().as_encoded_bytes())
                            .ok()?;
                        stream.0.write_all(&[0]).ok()
                    })
                });
                let (mut writer, started) = stream.into_inner().unwrap();
                if result.is_none() {
                    return Ok(false);
                }
                if started {
                    writer.write_all(&[0])?;
                }
                Ok(true)
            });
            let verified = receive.recv().ok().map(|_| {
                let timeout = ctx.cli.timeout.saturating_sub(start.elapsed().as_secs());
                anyhow::ensure!(timeout > 0, crate::Reason::Timeout);
                run(
                    ctx,
                    "dir",
                    "secrets",
                    None,
                    Input::Paths(std::fs::File::from(OwnedFd::from(reader))),
                    timeout,
                )
            });
            if !handle.join().unwrap()? {
                return Ok(false);
            }
            if let Some(result) = verified {
                findings.extend(result?)
            }
            Ok(true)
        })?;
        if !done {
            let timeout = ctx.cli.timeout.saturating_sub(start.elapsed().as_secs());
            anyhow::ensure!(timeout > 0, crate::Reason::Timeout);
            findings.extend(run(ctx, "dir", "secrets", None, Input::Scan, timeout)?);
        }
        Ok(())
    }
}

#[test]
fn parallel_matches_on_the_same_line_have_stable_order() {
    let mut rows = serde_json::json!([
        {"RuleID":"key","File":"a","StartLine":1,"Commit":"first"},
        {"RuleID":"key","File":"a","StartLine":1,"Commit":"second"},
        {"RuleID":"token","File":"a","StartLine":1,"Commit":"first"},
        {"RuleID":"key","File":"b","StartLine":1,"Commit":"first"}
    ]);
    let ctx = crate::fixture();
    let report = |v: &Value| serde_json::to_value(parse(&ctx, v, "history").unwrap()).unwrap();
    let expected = report(&rows);
    rows.as_array_mut().unwrap().reverse();
    assert_eq!(report(&rows), expected);
}

#[test]
fn raw_matches_never_reach_output() {
    let mut v: Value =
        serde_json::from_str(include_str!("../../../fixtures/json/dir.json")).unwrap();
    for key in ["Secret", "Match", "Message", "Description", "Author"] {
        v[0][key] = "SENTINEL".into();
    }
    let f = parse(&crate::fixture(), &v, "secrets").unwrap();
    assert_eq!(f[0].file.as_deref(), Some("example.env"));
    assert!(!serde_json::to_string(&f).unwrap().contains("SENTINEL"));
}
