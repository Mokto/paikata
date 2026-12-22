use crate::{Analysis, Context, Finding, Severity, tool};
use anyhow::{Context as _, Result};
use detect::{DETECTOR, Row};
use std::{
    io::{BufReader, Seek},
    path::Path,
    time::{Duration, Instant},
};

mod detect;
mod history;
mod native;
mod pack;

#[derive(Default)]
pub struct Tree {
    pub(crate) sources: super::providers::Sources,
}

fn deadline(ctx: &Context) -> Result<Instant> {
    Instant::now()
        .checked_add(Duration::from_secs(ctx.cli.timeout))
        .context("invalid timeout")
}

pub fn full_history(ctx: &Context, base: Option<&str>, findings: &mut Vec<Finding>) -> Result<()> {
    let end = deadline(ctx)?;
    let (mut file, status) = if std::env::var_os("GIT_BIN").is_some() {
        let mut git = crate::runner::git(Path::new(&ctx.input));
        git.args(["log", "-p", "-U0"]);
        if let Some(base) = base {
            git.arg(format!("{base}..HEAD"));
        } else {
            git.args(["--full-history", "--all", "--diff-filter=tuxdb"]);
        }
        (tool::run(&mut git, ctx.cli.timeout, &[0])?, Ok(()))
    } else {
        let mut file = tempfile::tempfile()?;
        let status = crate::history::patch::full(&ctx.input, base, end, &mut file);
        (file, status)
    };
    file.rewind()?;
    let threads = if file.metadata()?.len() <= 256 << 10 {
        1
    } else {
        tool::parallelism()
    };
    let rows = DETECTOR.patch(BufReader::new(file), end, threads)?;
    findings.extend(report(ctx, rows, "history"));
    status
}

/// Screens and verifies history from one pack, or None for a full scan.
pub fn history(ctx: &Context, base: Option<&str>) -> Option<Result<Vec<Finding>>> {
    history::scan(ctx, base)
}

fn report(ctx: &Context, mut rows: Vec<Row>, kind: &str) -> Vec<Finding> {
    let ignored = detect::ignored(Path::new(&ctx.input));
    rows.retain(|row| !row.excluded(&ignored));
    rows.sort_unstable();
    let mut seen = std::collections::BTreeMap::new();
    rows.iter()
        .map(|row| {
            let ordinal = seen.entry((row.rule, &row.file, &row.commit)).or_insert(0);
            *ordinal += 1;
            Finding {
                scope: ctx.scope(kind),
                title: format!("Possible credential ({})", row.rule),
                severity: Severity::High,
                detail: "Rotate the credential before removing it from source control.".into(),
                file: ctx.file(&row.file),
                line: Some(row.line),
                tool: "gitleaks".into(),
                rule_id: row.rule.into(),
                ..Default::default()
            }
            .identify(&format!("{}:{ordinal}", row.commit))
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
    fn run(&self, ctx: &Context, findings: &mut Vec<Finding>) -> Result<()> {
        let end = deadline(ctx)?;
        let rows = ctx
            .cli
            .timed("native_screen", || native::scan(ctx, &self.sources, end))?;
        findings.extend(report(ctx, rows, "secrets"));
        Ok(())
    }
}

#[test]
fn parallel_matches_on_the_same_line_have_stable_order() {
    let row = |rule, file: &str, commit: &str| Row {
        line: 1,
        file: file.into(),
        rule,
        commit: commit.into(),
    };
    let rows = || {
        vec![
            row("key", "a", "first"),
            row("key", "a", "second"),
            row("token", "a", "first"),
            row("key", "b", "first"),
        ]
    };
    let ctx = crate::fixture();
    let json = |rows| serde_json::to_value(report(&ctx, rows, "history")).unwrap();
    let mut reversed = rows();
    reversed.reverse();
    assert_eq!(json(reversed), json(rows()));
}
