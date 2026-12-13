use crate::{Analysis, Context, Finding, Severity, report::required, tool};
use anyhow::{Context as _, Result, ensure};
use serde_json::Value;
use std::process::Command;

pub struct Dependencies;

pub fn trivy(ctx: &Context, mode: &str) -> Command {
    let mut cmd = tool::binary("trivy");
    cmd.arg(mode).args([
        "--quiet",
        "--disable-telemetry",
        "--skip-version-check",
        "--ignorefile",
        "/dev/null",
    ]);
    if matches!(mode, "fs" | "image" | "sbom") {
        cmd.arg("--offline-scan");
    }
    if mode == "fs" {
        cmd.arg("--include-dev-deps");
    }
    if ctx.cli.offline {
        cmd.env("TRIVY_SKIP_DB_UPDATE", "true")
            .env("TRIVY_SKIP_JAVA_DB_UPDATE", "true")
            .env("TRIVY_SKIP_CHECK_UPDATE", "true");
    }
    cmd
}

pub fn scan(ctx: &Context, mode: &str, path: &str, kind: &str) -> Result<Vec<Finding>> {
    let mut cmd = trivy(ctx, mode);
    cmd.args([
        "--scanners",
        "vuln,license",
        "--format",
        "json",
        "--list-all-pkgs=false",
    ]);
    if ctx.cli.ignore_unfixed {
        cmd.arg("--ignore-unfixed");
    }
    parse(
        ctx,
        &tool::json(cmd.arg(path), ctx.cli.timeout, &[0])?,
        kind,
    )
}

pub fn list<'a>(v: &'a Value, key: &str) -> Result<&'a [Value]> {
    match &v[key] {
        Value::Array(a) => Ok(a),
        Value::Null => Ok(&[]),
        _ => anyhow::bail!("expected array"),
    }
}

pub fn results(v: &Value) -> Result<&[Value]> {
    ensure!(v["SchemaVersion"] == 2, "unsupported Trivy report");
    list(v, "Results")
}

pub fn parse(ctx: &Context, v: &Value, kind: &str) -> Result<Vec<Finding>> {
    let mut findings = Vec::new();
    for row in results(v)? {
        let target = required(row, "Target")?;
        let file = ctx.file(target);
        for vuln in list(row, "Vulnerabilities")? {
            let id = required(vuln, "VulnerabilityID")?;
            let package = required(vuln, "PkgName")?;
            let version = required(vuln, "InstalledVersion")?;
            let mut ids = vec![id.to_string()];
            ids.extend(
                list(vuln, "VendorIDs")?
                    .iter()
                    .filter_map(Value::as_str)
                    .filter(|s| s.starts_with("CVE-") || s.starts_with("GHSA-"))
                    .map(String::from),
            );
            let location = vuln["PkgPath"].as_str().unwrap_or(target);
            findings.push(
                Finding {
                    scope: ctx.scope(kind),
                    tool: "trivy".into(),
                    rule_id: id.into(),
                    title: format!("{id} in {package} {version}"),
                    severity: Severity::parse(&vuln["Severity"]),
                    detail: vuln["Title"].as_str().unwrap_or(id).to_owned(),
                    package: Some(package.into()),
                    installed_version: Some(version.into()),
                    fixed_version: vuln["FixedVersion"].as_str().map(String::from),
                    ids,
                    file: ctx.file(location),
                    ..Default::default()
                }
                .identify(version),
            );
        }
        for lic in list(row, "Licenses")? {
            let name = required(lic, "Name")?;
            let pkg = lic["PkgName"].as_str().unwrap_or(target);
            findings.push(
                Finding {
                    scope: ctx.scope("license"),
                    tool: "trivy".into(),
                    rule_id: format!("license/{name}"),
                    title: format!("{pkg}: {name}"),
                    severity: Severity::parse(&lic["Severity"]),
                    detail: format!(
                        "License category: {}",
                        lic["Category"].as_str().unwrap_or("unclassified")
                    ),
                    package: Some(pkg.into()),
                    file: file.clone(),
                    ..Default::default()
                }
                .identify(""),
            );
        }
    }
    Ok(findings)
}

impl Analysis for Dependencies {
    fn name(&self) -> &'static str {
        "dependencies and licenses"
    }
    fn prefixes(&self) -> &'static [&'static str] {
        &["deps", "license"]
    }
    fn run(&self, ctx: &Context, findings: &mut Vec<Finding>) -> Result<()> {
        findings.extend(scan(ctx, "fs", &ctx.input, "deps").context("filesystem scan")?);
        Ok(())
    }
}

#[test]
fn includes_low_risk_licenses_and_fixes() {
    let v = serde_json::from_str(include_str!("../fixtures/json/deps.json")).unwrap();
    let f = parse(&crate::fixture(), &v, "deps").unwrap();
    assert_eq!(f.len(), 2);
    assert_eq!(f[0].fixed_version.as_deref(), Some("4.17.12"));
    assert_eq!(f[1].severity, Severity::Low);
    assert_eq!(f[1].scope, "license:repo");
    assert!(parse(&crate::fixture(), &Value::Null, "deps").is_err());
}
