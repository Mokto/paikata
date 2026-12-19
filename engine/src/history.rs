use crate::scanners::gitleaks as secrets;
use crate::{Analysis, Context, Finding, tool};
use anyhow::{Result, ensure};
use std::{
    path::Path,
    time::{Duration, Instant},
};

#[cfg(any(test, packaged_gitleaks))]
pub(crate) mod patch;

pub(crate) fn open(input: &str) -> Result<gix::Repository> {
    Ok(gix::open_opts(
        input,
        gix::open::Options::isolated().filter_config_section(|_| false),
    )?)
}

fn revisions<'repo>(
    repo: &'repo gix::Repository,
    base: Option<&str>,
) -> Result<gix::revision::Walk<'repo>> {
    let mut tips = Vec::new();
    if let Some(head) = repo.head()?.id() {
        tips.push(head.detach());
    }
    if base.is_none() {
        for reference in repo.references()?.all()?.peeled()? {
            let object = reference?.id().object()?;
            if object.kind == gix::objs::Kind::Commit {
                tips.push(object.id);
            }
        }
        tips.sort_unstable();
        tips.dedup();
    } else {
        ensure!(!tips.is_empty(), "missing head");
    }
    let hidden = base
        .map(|s| gix::ObjectId::from_hex(s.as_bytes()))
        .transpose()?;
    Ok(repo
        .rev_walk(tips)
        .use_commit_graph(false)
        .with_hidden(hidden)
        .all()?)
}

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
        secrets::full_history(ctx, self.0, findings)?;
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
    if std::env::var_os("GIT_BIN").is_none() {
        return check_objects(input, base, timeout).map_err(|error| {
            if error.is::<crate::Reason>() {
                error
            } else {
                crate::Reason::UnsupportedInput.into()
            }
        });
    }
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

fn check_objects(input: &str, base: Option<&str>, timeout: u64) -> Result<()> {
    let start = Instant::now();
    let repo = open(input)?;
    let mut seen = std::collections::HashSet::new();
    let hidden = base
        .map(|s| gix::ObjectId::from_hex(s.as_bytes()))
        .transpose()?;
    let commits = revisions(&repo, base)?.map(|info| info.map(|i| i.id));
    for id in hidden.into_iter().map(Ok).chain(commits) {
        let id = id?;
        let mut trees = vec![repo.find_commit(id)?.tree_id()?.detach()];
        while let Some(tree) = trees.pop() {
            ensure!(
                start.elapsed() < Duration::from_secs(timeout),
                crate::Reason::Timeout
            );
            if !seen.insert(tree) {
                continue;
            }
            for entry in repo.find_tree(tree)?.iter() {
                let entry = entry?;
                if entry.mode().is_tree() {
                    trees.push(entry.object_id());
                } else if !entry.mode().is_commit()
                    && seen.insert(entry.object_id())
                    && Some(id) != hidden
                {
                    ensure!(
                        repo.find_header(entry.object_id())?.kind() == gix::objs::Kind::Blob,
                        "missing blob"
                    );
                }
            }
        }
    }
    Ok(())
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
    let mut patch = Vec::new();
    patch::full(
        input,
        None,
        Instant::now() + Duration::from_secs(60),
        &mut patch,
    )
    .unwrap();
    let text = String::from_utf8(patch).unwrap();
    assert!(text.contains(&format!("commit {first}\n")));
    assert!(text.contains("diff --git a/a b/a\n"));
    assert!(text.contains("diff --git a/b b/b\n"));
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
