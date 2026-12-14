use crate::{Analysis, Context, Finding, Severity, report::required, tool};
use anyhow::{Context as _, Result, ensure};
use serde_json::Value;

pub struct Sast;

impl Analysis for Sast {
    fn name(&self) -> &'static str {
        "static analysis"
    }
    fn prefixes(&self) -> &'static [&'static str] {
        &["sast"]
    }
    fn run(&self, ctx: &Context, findings: &mut Vec<Finding>) -> Result<()> {
        let rules = tempfile::Builder::new().suffix(".yaml").tempfile()?;
        std::fs::write(rules.path(), include_bytes!("../rules.yaml"))?;
        let mut cmd = tool::binary("opengrep");
        cmd.env("OPENGREP_SEND_METRICS", "off")
            .env("SEMGREP_SEND_METRICS", "off")
            .args(["scan", "--config"])
            .arg(rules.path())
            .arg("--jobs")
            .arg(tool::parallelism().min(16).to_string())
            .args([
                "--no-rewrite-rule-ids",
                "--disable-nosem",
                "--no-git-ignore",
                "--quiet",
                "--json",
                &ctx.input,
            ]);
        let data = tool::json(&mut cmd, ctx.cli.timeout, &[0])?;
        findings.extend(parse(ctx, &data)?);
        ensure!(
            data["errors"].as_array().is_some_and(Vec::is_empty),
            "partial analysis"
        );
        Ok(())
    }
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
            Ok(Finding {
                scope: ctx.scope("sast"),
                tool: "opengrep".into(),
                rule_id: id.into(),
                title: id.replace('-', " "),
                detail: required(extra, "message")?.into(),
                severity: Severity::parse(&extra["severity"]),
                file: ctx.file(file),
                line: m["start"]["line"].as_u64(),
                ..Default::default()
            }
            .identify(&ordinal.to_string()))
        })
        .collect()
}

#[test]
fn detects_both_interpolation_contexts() {
    let v = serde_json::from_str(include_str!("../fixtures/json/sast.json")).unwrap();
    let f = parse(&crate::fixture(), &v).unwrap();
    assert_eq!(f.len(), 2);
    assert_eq!(f[0].severity, Severity::High);
    assert_ne!(f[0].fingerprint, f[1].fingerprint);
}
