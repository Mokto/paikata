use crate::{
    Analysis, Context, Finding, Severity,
    deps::{list, results, trivy},
    report::required,
    tool,
};
use anyhow::Result;
use serde_json::Value;

pub struct Iac;
impl Analysis for Iac {
    fn name(&self) -> &'static str {
        "infrastructure as code"
    }
    fn prefixes(&self) -> &'static [&'static str] {
        &["iac"]
    }
    fn run(&self, ctx: &Context, findings: &mut Vec<Finding>) -> Result<()> {
        let mut cmd = trivy(ctx, "config");
        cmd.args(["--format", "json", "--skip-check-update", &ctx.input]);
        findings.extend(parse(ctx, &tool::json(&mut cmd, ctx.cli.timeout, &[0])?)?);
        Ok(())
    }
}

fn parse(ctx: &Context, v: &Value) -> Result<Vec<Finding>> {
    let mut findings = Vec::new();
    for row in results(v)? {
        let path = required(row, "Target")?;
        findings.extend(checks(ctx, row, "iac", path)?);
    }
    Ok(findings)
}

pub fn checks(ctx: &Context, row: &Value, kind: &str, target: &str) -> Result<Vec<Finding>> {
    let mut findings = Vec::new();
    for m in list(row, "Misconfigurations")? {
        if m["Status"] == "PASS" {
            continue;
        }
        let id = required(m, "ID")?;
        let title = required(m, "Title")?;
        let meta = &m["CauseMetadata"];
        let resource = meta["Resource"].as_str().unwrap_or_default();
        let loc = meta["StartLine"].as_u64().filter(|n| *n > 0);
        let source = kind == "iac";
        findings.push(
            Finding {
                scope: ctx.scope(kind),
                tool: "trivy".into(),
                rule_id: id.into(),
                title: if source {
                    title.into()
                } else {
                    format!("{target}: {title}")
                },
                detail: m["Resolution"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .unwrap_or(id)
                    .to_owned(),
                severity: Severity::parse(&m["Severity"]),
                file: if source { ctx.file(target) } else { None },
                line: if source { loc } else { None },
                ..Default::default()
            }
            .identify(&format!("{target}:{resource}")),
        );
    }
    Ok(findings)
}

#[test]
fn parses_dockerfile_checks() {
    let v = serde_json::from_str(include_str!("../fixtures/json/iac.json")).unwrap();
    let f = parse(&crate::fixture(), &v).unwrap();
    assert_eq!(f[0].rule_id, "DS-0002");
    assert_eq!(f[0].line, Some(2));
    assert_eq!(f.len(), 2);
}
