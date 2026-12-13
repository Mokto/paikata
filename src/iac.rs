use crate::{
    Analysis, Context, Finding, Severity,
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
fn needed(root: &Path) -> Result<bool> {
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
                return Ok(true);
            }
            let name = entry.file_name();
            let Some(name) = name.to_str().filter(|s| s.is_ascii()) else {
                return Ok(true);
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
                || matches!(lower.as_str(), "ansible.cfg" | "notes.txt")
                || matches!(
                    ext,
                    "" | "tf"
                        | "tfvars"
                        | "tofu"
                        | "tfplan"
                        | "json"
                        | "yaml"
                        | "yml"
                        | "tpl"
                        | "helmignore"
                        | "tar"
                        | "tgz"
                        | "gz"
                        | "ini"
                        | "dockerfile"
                        | "containerfile"
                )
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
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
    assert!(!needed(root.path()).unwrap());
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
        assert!(needed(root.path()).unwrap(), "{name}");
        fs::remove_file(file).unwrap();
    }
    fs::write(&lock, r#"{"Resources":{}}"#).unwrap();
    assert!(needed(root.path()).unwrap());
    fs::write(&lock, "{").unwrap();
    assert!(needed(root.path()).is_err());
}

pub struct Iac;
impl Analysis for Iac {
    fn name(&self) -> &'static str {
        "infrastructure as code"
    }
    fn prefixes(&self) -> &'static [&'static str] {
        &["iac"]
    }
    fn run(&self, ctx: &Context, findings: &mut Vec<Finding>) -> Result<()> {
        if matches!(needed(Path::new(&ctx.input)), Ok(false)) {
            return Ok(());
        }
        if matches!(&ctx.cli.command, crate::Mode::Run(job) if job.warm_config) {
            findings.extend(parse(ctx, &crate::worker::config(ctx)?)?);
            return Ok(());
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
    Ok(findings)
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
