use crate::{Analysis, Context, Finding, Severity, report::required, tool};
use anyhow::{Context as _, Result, ensure};
use serde::Deserialize;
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
    parse(ctx, tool::json(cmd.arg(path), ctx.cli.timeout, &[0])?, kind)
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

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct TrivyReport {
    schema_version: u8,
    results: Option<Vec<Row>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Row {
    target: String,
    vulnerabilities: Option<Vec<Vulnerability>>,
    licenses: Option<Vec<Value>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Vulnerability {
    #[serde(rename = "VulnerabilityID")]
    id: String,
    #[serde(rename = "VendorIDs")]
    vendor_ids: Option<Vec<Value>>,
    pkg_name: String,
    pkg_path: Option<String>,
    installed_version: String,
    fixed_version: Option<String>,
    title: Option<String>,
    #[serde(default)]
    severity: Value,
}

pub fn parse(ctx: &Context, report: TrivyReport, kind: &str) -> Result<Vec<Finding>> {
    ensure!(report.schema_version == 2, "unsupported Trivy report");
    let mut findings = Vec::new();
    for row in report.results.unwrap_or_default() {
        let target = row.target.as_str();
        ensure!(!target.is_empty(), "missing target");
        let file = ctx.file(target);
        for vuln in row.vulnerabilities.unwrap_or_default() {
            let id = vuln.id;
            let package = vuln.pkg_name;
            let version = vuln.installed_version;
            ensure!(
                !id.is_empty() && !package.is_empty() && !version.is_empty(),
                "missing vulnerability field"
            );
            let mut ids = vec![id.clone()];
            ids.extend(
                vuln.vendor_ids
                    .unwrap_or_default()
                    .iter()
                    .filter_map(Value::as_str)
                    .filter(|s| s.starts_with("CVE-") || s.starts_with("GHSA-"))
                    .map(String::from),
            );
            findings.push(
                Finding {
                    scope: ctx.scope(kind),
                    tool: "trivy".into(),
                    title: format!("{id} in {package} {version}"),
                    severity: Severity::parse(&vuln.severity),
                    detail: vuln.title.unwrap_or_else(|| id.clone()),
                    rule_id: id,
                    package: Some(package),
                    installed_version: Some(version.clone()),
                    fixed_version: vuln.fixed_version,
                    ids,
                    file: vuln
                        .pkg_path
                        .as_deref()
                        .map_or_else(|| file.clone(), |path| ctx.file(path)),
                    ..Default::default()
                }
                .identify(&version),
            );
        }
        for lic in &row.licenses.unwrap_or_default() {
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
    let f = parse(&crate::fixture(), v, "deps").unwrap();
    assert_eq!(f.len(), 2);
    assert_eq!(f[0].fixed_version.as_deref(), Some("4.17.12"));
    assert_eq!(f[1].severity, Severity::Low);
    assert_eq!(f[1].scope, "license:repo");
    assert!(serde_json::from_str::<TrivyReport>("null").is_err());
}

#[test]
fn trivy_projection_preserves_paths_aliases_and_validation() {
    let mut report: Value =
        serde_json::from_str(include_str!("../fixtures/json/deps.json")).unwrap();
    let vuln = &mut report["Results"][0]["Vulnerabilities"][0];
    vuln["VendorIDs"] = serde_json::json!(["GHSA-test", "CVE-2019-0001", "other", null]);
    vuln["PkgPath"] = "/data/repo/nested/package.json".into();
    vuln["Title"] = Value::Null;
    let check = |v: &Value| {
        parse(
            &crate::fixture(),
            serde_json::from_value(v.clone())?,
            "deps",
        )
    };
    let rows = check(&report).unwrap();
    assert_eq!(
        rows[0].ids,
        ["CVE-2019-10744", "GHSA-test", "CVE-2019-0001"]
    );
    assert_eq!(rows[0].file.as_deref(), Some("nested/package.json"));
    assert_eq!(rows[0].detail, rows[0].rule_id);
    report["Results"][0]["Vulnerabilities"][0]["InstalledVersion"] = "".into();
    assert!(check(&report).is_err());
    report["Results"][0]["Vulnerabilities"] = Value::Null;
    assert_eq!(check(&report).unwrap().len(), 1);
    report["SchemaVersion"] = 3.into();
    assert!(check(&report).is_err());
}
