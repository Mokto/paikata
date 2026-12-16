use crate::{Analysis, Context, Finding, Severity, report::required, tool};
use anyhow::{Context as _, Result};
use serde_json::Value;

pub struct Tree;

pub fn scan(ctx: &Context, mode: &str, kind: &str, base: Option<&str>) -> Result<Vec<Finding>> {
    let mut cmd = tool::binary("gitleaks");
    if std::env::var_os("GOMAXPROCS").is_none() {
        cmd.env("GOMAXPROCS", tool::parallelism().to_string());
    }
    if let Some(base) = base {
        cmd.arg(format!("--log-opts={base}..HEAD"));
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
            mode,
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
    parse(ctx, &tool::json(&mut cmd, ctx.cli.timeout, &[0])?, kind)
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
    fn run(&self, ctx: &Context, findings: &mut Vec<Finding>) -> Result<()> {
        findings.extend(scan(ctx, "dir", "secrets", None)?);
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
