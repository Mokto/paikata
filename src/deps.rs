use crate::{Context, Finding, Severity, report::required, tool};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, process::Command};

pub type Relationships = BTreeMap<String, Vec<(String, String)>>;

pub fn tune_go(cmd: &mut Command) {
    if std::env::var_os("GOGC").is_none() && std::env::var_os("GOMEMLIMIT").is_none() {
        cmd.env("GOGC", "200").env("GOMEMLIMIT", "200MiB");
    }
}

pub fn trivy(ctx: &Context, mode: &str) -> Command {
    // Only the helper's config command disables Terraform module downloads.
    let mut cmd = tool::binary(if mode == "config" {
        "paikata-trivy"
    } else {
        "trivy"
    });
    cmd.arg(mode).args([
        "--quiet",
        "--disable-telemetry",
        "--skip-version-check",
        "--ignorefile",
        "/dev/null",
    ]);
    if matches!(mode, "fs" | "config") {
        tune_go(&mut cmd);
    }
    if matches!(mode, "fs" | "image" | "sbom") {
        cmd.arg("--offline-scan");
    }
    if mode == "fs" {
        cmd.arg("--include-dev-deps");
    }
    if ctx.cli.cached_databases() {
        cmd.env("TRIVY_SKIP_DB_UPDATE", "true")
            .env("TRIVY_SKIP_JAVA_DB_UPDATE", "true")
            .env("TRIVY_SKIP_CHECK_UPDATE", "true");
    }
    cmd
}

fn scan(ctx: &Context, mode: &str, scanners: &str) -> Command {
    let mut cmd = trivy(ctx, mode);
    cmd.args(["--scanners", scanners]);
    if ctx.cli.ignore_unfixed {
        cmd.arg("--ignore-unfixed");
    }
    cmd
}

// Serde accepts a sequence in Vulnerability field order. Match Trivy's omitempty for optional strings.
const RECHECK: &str = r#"[{{range $i, $r := .}}{{if $i}},{{end}}
{"Target":{{mustToJson .Target}},"Type":{{mustToJson .Type}},"Licenses":{{mustToJson .Licenses}},
"Vulnerabilities":[{{range $j, $v := .Vulnerabilities}}{{if $j}},{{end}}
{{mustToJson (list .VulnerabilityID .VendorIDs .PkgName (or .PkgPath nil) .InstalledVersion (or .FixedVersion nil) (or .Title nil) .Severity)}}{{end}}]}{{end}}]"#;

pub fn recheck(ctx: &Context, path: &str, kind: &str) -> Result<Vec<Finding>> {
    let mut cmd = scan(ctx, "sbom", "vuln,license");
    cmd.args([
        "--list-all-pkgs=false",
        "--format",
        "template",
        "--template",
        RECHECK,
        path,
    ]);
    let mut rows: Vec<Row> = tool::advisory_json(&mut cmd, ctx.cli.timeout)?;
    take_findings(ctx, &mut rows, kind)
}

pub struct Source {
    pub labels: Relationships,
    pub inventory: TrivyReport,
}

pub fn source(ctx: &Context, findings: Option<&mut Vec<Finding>>) -> Result<Source> {
    let scanners = if findings.is_some() {
        "vuln,license"
    } else {
        "license"
    };
    let mut cmd = scan(ctx, "fs", scanners);
    cmd.args(["--list-all-pkgs=true", "--format", "json", &ctx.input]);
    let mut report: TrivyReport = tool::advisory_json(&mut cmd, ctx.cli.timeout)?;
    ensure!(report.schema_version == 2, crate::Reason::ExtractionFailed);
    let mut labels = Relationships::new();
    for row in report.results.iter().flatten() {
        let Some(file) = ctx.file(&row.target) else {
            continue;
        };
        let Some(packages) = &row.packages else {
            continue;
        };
        let mut rows = Vec::new();
        for package in packages {
            if let (Some(id), Some(relation)) = (&package.id, package.relationship.as_deref())
                && !id.is_empty()
                && matches!(relation, "direct" | "indirect" | "root")
            {
                rows.push((relation.to_owned(), id.clone()));
            }
        }
        if !rows.is_empty() {
            labels.entry(file).or_default().extend(rows);
        }
    }
    if let Some(findings) = findings {
        findings.extend(take_findings(
            ctx,
            report.results.as_deref_mut().unwrap_or_default(),
            "deps",
        )?);
    }
    Ok(Source {
        labels,
        inventory: report,
    })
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

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct TrivyReport {
    schema_version: u8,
    results: Option<Vec<Row>>,
    #[serde(flatten)]
    metadata: BTreeMap<String, Value>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
struct Row {
    target: String,
    #[serde(rename = "Type")]
    package_type: Option<String>,
    class: Option<String>,
    packages: Option<Vec<Package>>,
    #[serde(skip_serializing)]
    vulnerabilities: Option<Vec<Vulnerability>>,
    #[serde(skip_serializing)]
    licenses: Option<Vec<Value>>,
}

#[derive(Deserialize, Serialize)]
struct Package {
    #[serde(rename = "ID", skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    #[serde(rename = "Relationship", skip_serializing_if = "Option::is_none")]
    relationship: Option<String>,
    #[serde(flatten)]
    metadata: BTreeMap<String, Value>,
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

#[cfg(test)]
pub fn parse(ctx: &Context, report: TrivyReport, kind: &str) -> Result<Vec<Finding>> {
    ensure!(report.schema_version == 2, "unsupported Trivy report");
    take_findings(ctx, &mut report.results.unwrap_or_default(), kind)
}

fn take_findings(ctx: &Context, rows: &mut [Row], kind: &str) -> Result<Vec<Finding>> {
    let mut findings = Vec::new();
    for row in rows {
        let target = row.target.as_str();
        // Trivy leaves the target empty for some third-party SBOMs without manifest paths.
        ensure!(
            !target.is_empty()
                || matches!(
                    ctx.cli.command,
                    crate::Mode::Sbom { .. }
                        | crate::Mode::Image { .. }
                        | crate::Mode::Deployed { .. }
                ),
            "missing target"
        );
        let file = ctx.file(target);
        for vuln in row.vulnerabilities.take().unwrap_or_default() {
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
                    package_type: row.package_type.clone(),
                    ecosystem: crate::upgrade::ecosystem(
                        row.package_type.as_deref().unwrap_or_default(),
                    ),
                    dependency: Some(Default::default()),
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
        for lic in &row.licenses.take().unwrap_or_default() {
            let name = required(lic, "Name")?;
            let pkg = lic["PkgName"].as_str().unwrap_or(target);
            findings.push(
                Finding {
                    scope: ctx.scope("license"),
                    dependency: Some(Default::default()),
                    tool: "trivy".into(),
                    rule_id: format!("license/{name}"),
                    title: format!("{pkg}: {name}"),
                    severity: Severity::parse(&lic["Severity"]),
                    detail: format!(
                        "License category: {}",
                        lic["Category"].as_str().unwrap_or("unclassified")
                    ),
                    package: Some(pkg.into()),
                    license_file_only: lic["PkgName"].as_str().is_none(),
                    file: file.clone(),
                    ..Default::default()
                }
                .identify(""),
            );
        }
    }
    Ok(findings)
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
    let mut compact: Vec<Row> = serde_json::from_value(serde_json::json!([{
        "Target": "package-lock.json", "Type": "npm",
        "Vulnerabilities": [["CVE-2019-10744", ["GHSA-test","CVE-2019-0001","other",null],
            "lodash", "/data/repo/nested/package.json", "4.17.10", "4.17.12", null, "CRITICAL"]]
    }]))
    .unwrap();
    let projected = take_findings(&crate::fixture(), &mut compact, "deps").unwrap();
    assert_eq!(
        serde_json::to_value(&projected[0]).unwrap(),
        serde_json::to_value(&rows[0]).unwrap()
    );
    report["Results"][0]["Vulnerabilities"][0]["InstalledVersion"] = "".into();
    assert!(check(&report).is_err());
    report["Results"][0]["Vulnerabilities"] = Value::Null;
    assert_eq!(check(&report).unwrap().len(), 1);
    report["SchemaVersion"] = 3.into();
    assert!(check(&report).is_err());
}
