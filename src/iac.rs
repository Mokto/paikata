#[cfg(test)]
mod nightly;
mod pods;

use crate::{
    Context, Finding, Report, Severity,
    deps::{list, results, trivy},
    report::required,
    tool,
};
use anyhow::Result;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Seek,
    path::Path,
};

fn npm_metadata(path: &Path) -> Result<bool> {
    if fs::metadata(path)?.len() > 16 * 1024 * 1024 {
        return Ok(false);
    }
    let fields: BTreeMap<String, serde::de::IgnoredAny> = serde_json::from_slice(&fs::read(path)?)?;
    Ok(fields.keys().all(|key| {
        matches!(
            key.as_str(),
            "name"
                | "version"
                | "lockfileVersion"
                | "requires"
                | "packages"
                | "dependencies"
                | "devDependencies"
                | "peerDependencies"
                | "optionalDependencies"
                | "scripts"
                | "description"
                | "license"
                | "private"
                | "workspaces"
                | "type"
                | "main"
                | "engines"
                | "repository"
                | "author"
        )
    }))
}

// Keep this a superset of the pinned Trivy config analyzers. Uncertain inputs take the full scan.
enum Plan {
    Skip,
    Pods(Vec<String>),
    Trivy,
}

fn plan(root: &Path) -> Result<Plan> {
    let mut pods = Vec::new();
    let mut pending = vec![root.to_owned()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let ty = entry.file_type()?;
            if ty.is_dir() {
                if entry.file_name() != ".git" {
                    pending.push(entry.path());
                }
                continue;
            }
            if !ty.is_file() {
                return Ok(Plan::Trivy);
            }
            let name = entry.file_name();
            let Some(name) = name.to_str().filter(|s| s.is_ascii()) else {
                return Ok(Plan::Trivy);
            };
            if matches!(
                name,
                "package-lock.json" | "package.json" | "npm-shrinkwrap.json"
            ) && npm_metadata(&entry.path())?
            {
                continue;
            }
            let lower = name.to_ascii_lowercase();
            let ext = lower.rsplit_once('.').map_or("", |(_, ext)| ext);
            if lower.starts_with("dockerfile")
                || lower.starts_with("containerfile")
                || matches!(lower.as_str(), "ansible.cfg" | "notes.txt" | "chart.yaml")
            {
                return Ok(Plan::Trivy);
            }
            if matches!(ext, "yaml" | "yml") {
                let path = entry.path();
                let Some(relative) = path.strip_prefix(root)?.to_str() else {
                    return Ok(Plan::Trivy);
                };
                if !(name.ends_with(".yml") || name.ends_with(".yaml"))
                    || matches!(relative.split('/').next(), Some("proc" | "sys" | "dev"))
                    || pods.len() >= 8192
                {
                    return Ok(Plan::Trivy);
                }
                pods.push(relative.to_owned());
                continue;
            }
            if matches!(
                ext,
                "" | "tf"
                    | "tfvars"
                    | "tofu"
                    | "tfplan"
                    | "json"
                    | "tpl"
                    | "helmignore"
                    | "tar"
                    | "tgz"
                    | "gz"
                    | "ini"
                    | "dockerfile"
                    | "containerfile"
            ) {
                return Ok(Plan::Trivy);
            }
        }
    }
    Ok(if pods.is_empty() {
        Plan::Skip
    } else {
        pods.sort_unstable();
        Plan::Pods(pods)
    })
}

#[test]
fn discovery_never_treats_ambiguous_configs_as_empty() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("nested");
    fs::create_dir(&dir).unwrap();
    let lock = dir.join("package-lock.json");
    fs::write(
        &lock,
        include_bytes!("../fixtures/transitive/package-lock.json"),
    )
    .unwrap();
    assert!(matches!(plan(root.path()).unwrap(), Plan::Skip));
    for name in [
        "main.tf",
        "main.tofu",
        "vars.tfvars",
        "plan.tfplan",
        "Dockerfile.dev",
        "DocKerfile.dev",
        "test.Containerfile",
        "CHART.YAML",
        "service.json",
        ".helmignore",
        "hosts",
        "play.ini",
        "ansible.cfg",
        "chart.tar.gz",
    ] {
        let file = dir.join(name);
        fs::write(&file, "").unwrap();
        assert!(matches!(plan(root.path()).unwrap(), Plan::Trivy), "{name}");
        fs::remove_file(file).unwrap();
    }
    fs::write(dir.join("pod.yaml"), "").unwrap();
    assert!(
        matches!(plan(root.path()).unwrap(), Plan::Pods(files) if files == ["nested/pod.yaml"])
    );
    fs::write(&lock, r#"{"Resources":{}}"#).unwrap();
    assert!(matches!(plan(root.path()).unwrap(), Plan::Trivy));
    fs::write(&lock, "{").unwrap();
    assert!(plan(root.path()).is_err());
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum IssueCode {
    InvalidKubernetesSyntax,
    InvalidTerraformSyntax,
    KubernetesContainersRequired,
    TerraformVersioningBlockRequired,
}

#[derive(serde::Deserialize, serde::Serialize)]
pub struct ConfigurationIssue {
    file: String,
    code: IssueCode,
    #[serde(skip_serializing_if = "Option::is_none")]
    line: Option<std::num::NonZeroU64>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Review {
    checks: Vec<Value>,
    private: BTreeMap<String, BTreeSet<u64>>,
    issues: Vec<ConfigurationIssue>,
    incomplete: bool,
}

fn filter_private(findings: &mut Vec<Finding>, private: &BTreeMap<String, BTreeSet<u64>>) {
    // Number repeated findings before suppressing any so later fingerprints remain stable.
    findings.retain(|f| {
        f.rule_id != "KSV-0020"
            || !f.file.as_ref().zip(f.line).is_some_and(|(path, line)| {
                private.get(path).is_some_and(|lines| lines.contains(&line))
            })
    });
}

pub fn scan(ctx: &Context, report: &mut Report) -> Result<()> {
    match plan(Path::new(&ctx.input)) {
        Ok(Plan::Skip) => return Ok(()),
        Ok(Plan::Pods(paths)) => {
            if let Ok(native) = pods::scan(ctx, paths) {
                report.findings.extend(native);
                return Ok(());
            }
        }
        _ => {}
    }
    fallback(ctx, report)
}

fn fallback(ctx: &Context, report: &mut Report) -> Result<()> {
    let config = config(ctx).map(|rows| report.findings.extend(rows));
    review(ctx, report)?;
    config
}

fn manifests(ctx: &Context) -> Result<Review> {
    let mut cmd = tool::binary("paikata-trivy");
    crate::deps::tune_trivy(&mut cmd);
    cmd.args(["manifests", &ctx.input]);
    tool::json(&mut cmd, ctx.cli.timeout, &[0])
}

fn review(ctx: &Context, report: &mut Report) -> Result<()> {
    let findings = &mut report.findings;
    let data = manifests(ctx)?;
    let mut deployments = Vec::new();
    for row in &data.checks {
        deployments.push(finding(
            ctx,
            row,
            "iac",
            required(row, "Path")?,
            "DeploymentConfig",
            row["Line"].as_u64().filter(|n| *n > 0),
        )?);
    }
    deployments.sort_by(|a, b| (&a.file, &a.rule_id, a.line).cmp(&(&b.file, &b.rule_id, b.line)));
    let mut invalid_buckets = BTreeSet::new();
    for issue in &data.issues {
        anyhow::ensure!(
            ctx.file(&issue.file).as_ref() == Some(&issue.file),
            crate::Reason::ExtractionFailed
        );
        if matches!(issue.code, IssueCode::TerraformVersioningBlockRequired)
            && let Some(line) = issue.line
        {
            invalid_buckets.insert((&issue.file, line.get()));
        }
    }
    filter_private(findings, &data.private);
    findings.retain(|f| {
        f.rule_id != "GCP-0078"
            || !f
                .file
                .as_ref()
                .zip(f.line)
                .is_some_and(|key| invalid_buckets.contains(&key))
    });
    findings.extend(finish(ctx, deployments));
    report.configuration_issues = data.issues;
    anyhow::ensure!(!data.incomplete, crate::Reason::ExtractionFailed);
    Ok(())
}

fn config(ctx: &Context) -> Result<Vec<Finding>> {
    if matches!(&ctx.cli.command, crate::Mode::Run(job) if job.warm_config) {
        return parse(ctx, &crate::worker::config(ctx)?);
    }
    let mut cmd = trivy(ctx, "config");
    cmd.args([
        "--format",
        "json",
        "--skip-check-update",
        "--cache-backend",
        "memory",
        &ctx.input,
    ]);
    parse(ctx, &tool::json(&mut cmd, ctx.cli.timeout, &[0])?)
}

fn parse(ctx: &Context, v: &Value) -> Result<Vec<Finding>> {
    let mut findings = Vec::new();
    for row in results(v)? {
        let path = required(row, "Target")?;
        findings.extend(checks(ctx, row, "iac", path)?);
    }
    Ok(finish(ctx, findings))
}

fn finish(ctx: &Context, mut findings: Vec<Finding>) -> Vec<Finding> {
    // Trivy can return identical checks on sibling containers in either order.
    for repeated in findings.chunk_by_mut(|a, b| a.fingerprint == b.fingerprint) {
        repeated.sort_by_key(|f| f.line);
    }
    let mut findings = distinct(findings);
    let paths: BTreeSet<_> = findings
        .iter()
        .filter(|f| f.rule_id == "KSV-0012")
        .filter_map(|f| f.file.as_deref())
        .collect();
    if !paths.is_empty()
        && let Ok(safe) = nonroot_files(ctx, &paths)
    {
        findings.retain(|f| {
            f.rule_id != "KSV-0012" || !f.file.as_ref().is_some_and(|p| safe.contains(p))
        });
    }
    findings
}

// Trivy tests runAsNonRoot, not the effective UID. Keep every finding unless
// the Kubernetes decoder can account for every container in the whole file.
fn nonroot_files(ctx: &Context, paths: &BTreeSet<&str>) -> Result<BTreeSet<String>> {
    let mut input = tempfile::tempfile()?;
    tool::write_input(&mut input, paths)?;
    input.rewind()?;
    let mut cmd = tool::binary("paikata-psa");
    cmd.args(["nonroot", &ctx.input]).stdin(input);
    tool::json(&mut cmd, ctx.cli.timeout, &[0])
}

pub fn distinct(mut findings: Vec<Finding>) -> Vec<Finding> {
    let mut seen = std::collections::HashMap::new();
    for finding in &mut findings {
        // Trivy can omit resource names for multiple containers in a single manifest.
        let count = seen.entry(finding.fingerprint.clone()).or_insert(0);
        *count += 1;
        if *count > 1 {
            let key = format!("{}:{count}", finding.fingerprint);
            *finding = std::mem::take(finding).identify(&key);
        }
    }
    findings
}

pub fn checks(ctx: &Context, row: &Value, kind: &str, target: &str) -> Result<Vec<Finding>> {
    let mut findings = Vec::new();
    for m in list(row, "Misconfigurations")? {
        if m["Status"] == "PASS" {
            continue;
        }
        let meta = &m["CauseMetadata"];
        let resource = meta["Resource"].as_str().unwrap_or_default();
        let loc = meta["StartLine"].as_u64().filter(|n| *n > 0);
        findings.push(finding(ctx, m, kind, target, resource, loc)?);
    }
    Ok(findings)
}

fn finding(
    ctx: &Context,
    m: &Value,
    kind: &str,
    target: &str,
    resource: &str,
    loc: Option<u64>,
) -> Result<Finding> {
    let id = required(m, "ID")?;
    let title = required(m, "Title")?;
    let source = kind == "iac";
    Ok(Finding {
        scope: ctx.scope(kind),
        tool: "trivy".into(),
        rule_id: id.into(),
        title: if id == "KSV-0012" && source {
            "Non-root execution is not explicitly required".into()
        } else if source {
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
    .identify(&format!("{target}:{resource}")))
}

#[test]
fn parses_dockerfile_checks() {
    let v = serde_json::from_str(include_str!("../fixtures/json/iac.json")).unwrap();
    let f = parse(&crate::fixture(), &v).unwrap();
    assert_eq!(f[0].rule_id, "DS-0002");
    assert_eq!(f[0].line, Some(2));
    assert_eq!(f.len(), 2);
}

#[test]
fn repeated_checks_keep_the_same_locations_when_trivy_reorders_them() {
    let mut v: Value = serde_json::from_str(include_str!("../fixtures/json/iac.json")).unwrap();
    let checks = v["Results"][0]["Misconfigurations"].as_array_mut().unwrap();
    checks[1] = checks[0].clone();
    checks[0]["CauseMetadata"]["StartLine"] = 12.into();
    let first = parse(&crate::fixture(), &v).unwrap();
    v["Results"][0]["Misconfigurations"]
        .as_array_mut()
        .unwrap()
        .reverse();
    let second = parse(&crate::fixture(), &v).unwrap();
    assert_eq!(first[0].line, Some(2));
    assert_eq!(first[0].fingerprint, second[0].fingerprint);
    assert_eq!(first[0].line, second[0].line);
}

#[test]
fn repeated_resources_keep_the_first_identity_and_do_not_depend_on_line_numbers() {
    let mut v: Value = serde_json::from_str(include_str!("../fixtures/json/iac.json")).unwrap();
    let scan = |v: &Value| {
        parse(&crate::fixture(), v)
            .unwrap()
            .into_iter()
            .map(|f| f.fingerprint)
            .collect::<Vec<_>>()
    };
    let original = scan(&v);
    let checks = v["Results"][0]["Misconfigurations"].as_array_mut().unwrap();
    checks.push(checks[0].clone());
    let repeated = scan(&v);
    assert_eq!(repeated[..2], original);
    assert_ne!(repeated[0], repeated[2]);
    v["Results"][0]["Misconfigurations"][2]["CauseMetadata"]["StartLine"] = 101.into();
    assert_eq!(scan(&v), repeated);
}
