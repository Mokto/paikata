use crate::scanners::gitleaks as secrets;
use crate::{Analysis, Context, Finding, tool};
use anyhow::{Result, ensure};
use std::path::Path;

/// The merge base, and a signal sent once the native screen is done or declined.
pub struct History<'a>(pub Option<&'a str>, pub std::sync::mpsc::Sender<()>);
impl Analysis for History<'_> {
    fn name(&self) -> &'static str {
        "git history"
    }
    fn prefixes(&self) -> &'static [&'static str] {
        &["history"]
    }
    fn run(&self, ctx: &Context, findings: &mut Vec<Finding>) -> Result<()> {
        let git = Path::new(&ctx.input).join(".git");
        // The native path checks every object it reads, and falls back on anything unusual.
        let native = git
            .exists()
            .then(|| secrets::history(ctx, self.0))
            .flatten();
        let _ = self.1.send(());
        ensure!(git.exists(), crate::Reason::UnsupportedInput);
        if let Some(result) = native {
            findings.extend(result?);
            return Ok(());
        }
        findings.extend(secrets::scan(ctx, "git", "history", self.0)?);
        // A base comes from runner::merge_base, which rejects a shallow boundary inside the range.
        ensure!(
            self.0.is_some() || !git.join("shallow").exists(),
            crate::Reason::UnsupportedInput
        );
        walk(&ctx.input, self.0, ctx.cli.timeout)
    }
}

/// Gitleaks exits 0 with no leaks when `git log` stops at a missing commit or blob, as in a
/// bundle made from a shallow clone. Walk the objects in the range it scanned.
fn walk(input: &str, base: Option<&str>, timeout: u64) -> Result<()> {
    let mut cmd = tool::binary("git");
    cmd.current_dir(input)
        .env("GIT_CONFIG_COUNT", "1")
        .env("GIT_CONFIG_KEY_0", "safe.directory")
        .env("GIT_CONFIG_VALUE_0", input)
        .args(["rev-list", "--objects", "--quiet"])
        .arg(base.map_or_else(|| "--all".into(), |base| format!("{base}..HEAD")));
    match tool::run(&mut cmd, timeout, &[0]) {
        Err(error) if error.downcast_ref::<crate::Reason>().is_none() => {
            Err(crate::Reason::UnsupportedInput.into())
        }
        result => result.map(drop),
    }
}

#[test]
fn missing_history_objects_are_not_complete() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().to_str().unwrap();
    let git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .current_dir(input)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}");
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    git(&["init", "-q"]);
    for name in ["a", "b"] {
        std::fs::write(dir.path().join(name), name).unwrap();
        git(&["add", name]);
        git(&["commit", "-qm", name]);
    }
    let first = git(&["rev-parse", "HEAD~1"]);
    walk(input, None, 60).unwrap();
    walk(input, Some(&first), 60).unwrap();
    let blob = git(&["rev-parse", "HEAD~1:a"]);
    std::fs::remove_file(
        dir.path()
            .join(".git/objects")
            .join(&blob[..2])
            .join(&blob[2..]),
    )
    .unwrap();
    let error = walk(input, None, 60).unwrap_err();
    assert!(matches!(
        error.downcast_ref(),
        Some(crate::Reason::UnsupportedInput)
    ));
    walk(input, Some(&first), 60).unwrap();
}

#[test]
fn history_is_scoped_separately() {
    let v = serde_json::from_str(include_str!("../../fixtures/json/git.json")).unwrap();
    let f = secrets::parse(&crate::fixture(), &v, "history").unwrap();
    assert_eq!(f[0].scope, "history:repo");
    assert_eq!(f[0].line, Some(2));
}
