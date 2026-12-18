mod configmap;
mod docker;
mod kcv;
#[cfg(test)]
mod nightly;
mod pods;
mod terraform;
mod yaml;

use crate::{
    Context, Finding, Report, Severity,
    deps::{list, results, trivy},
    report::required,
    scanners::opengrep::Sast,
    tool,
};
use anyhow::{Result, ensure};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Seek,
    path::Path,
};

fn package_metadata(path: &Path, name: &str) -> Result<bool> {
    let limit = if name == "composer.json" {
        256 << 10
    } else {
        16 << 20
    };
    if fs::metadata(path)?.len() > limit {
        return Ok(false);
    }
    let bytes = crate::evidence(path, limit)?;
    let fields: BTreeMap<String, serde::de::IgnoredAny> = serde_json::from_slice(&bytes)?;
    if matches!(name, "composer.json" | "packages.lock.json") {
        let text = std::str::from_utf8(&bytes)?;
        if text.contains("apiVersion") && text.contains("kind") {
            return Ok(false);
        }
        if name == "packages.lock.json" {
            return Ok(fields.len() == 2
                && fields.contains_key("version")
                && fields.contains_key("dependencies")
                && !text.contains("\\u"));
        }
        return Ok(fields.keys().all(|key| {
            matches!(
                key.as_str(),
                "name"
                    | "version"
                    | "type"
                    | "description"
                    | "license"
                    | "require"
                    | "require-dev"
                    | "autoload"
                    | "autoload-dev"
                    | "scripts"
                    | "authors"
            )
        }));
    }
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

// Trivy interprets skip-files as CSV and doublestar patterns, not literal paths.
fn literal(path: &str) -> bool {
    path.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b))
}

// Keep this a superset of the pinned Trivy config analyzers. Uncertain inputs take the full scan.
pub(crate) enum Plan {
    Skip,
    Native {
        paths: Vec<String>,
        mixed: bool,
        manifests: usize,
    },
    Trivy,
}

fn terraform_input(path: &str) -> bool {
    path.ends_with(".tf") || path.ends_with(".tofu") || path.ends_with(".tfvars")
}

#[cfg(test)]
fn plan(root: &Path) -> Result<Plan> {
    discover(root).map(|(plan, _)| plan)
}

pub(crate) fn discover(root: &Path) -> Result<(Plan, Sast)> {
    let mut sast = Sast::default();
    let mut links = false;
    let mut paths = Vec::new();
    let mut terraform_inputs = 0;
    let mut json = Vec::new();
    let mut mixed = false;
    let mut manifests = 0;
    let mut extensionless = false;
    let mut projects = BTreeSet::new();
    let mut entries = 0;
    let mut pending = vec![root.to_owned()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            entries += 1;
            if entries > 500_000 {
                return Ok((Plan::Trivy, Sast::all()));
            }
            let ty = entry.file_type()?;
            if ty.is_dir() {
                let name = entry.file_name();
                if matches!(
                    name.to_str(),
                    Some("roles" | "group_vars" | "host_vars" | "inventory" | "playbooks")
                ) {
                    projects.insert(dir.strip_prefix(root)?.to_owned());
                    mixed = true;
                }
                if name != ".git" {
                    pending.push(entry.path());
                }
                continue;
            }
            if ty.is_symlink() {
                // Keep full Trivy and Opengrep targeting.
                if matches!(
                    entry.file_name().to_str(),
                    Some(".semgrepignore" | ".opengrepignore")
                ) {
                    return Ok((Plan::Trivy, Sast::all()));
                }
                links = true;
                sast.require_all();
                continue;
            }
            if !ty.is_file() {
                return Ok((Plan::Trivy, Sast::all()));
            }
            let name = entry.file_name();
            let Some(name) = name.to_str().filter(|s| s.is_ascii()) else {
                return Ok((Plan::Trivy, Sast::all()));
            };
            let lower = name.to_ascii_lowercase();
            let ext = lower.rsplit_once('.').map_or("", |(_, ext)| ext);
            sast.observe(&entry, &lower, ext);
            if links {
                continue;
            }
            // Match manifests.go even for JSON files excluded from native discovery.
            manifests += usize::from(matches!(
                ext,
                "yaml" | "yml" | "json" | "tf" | "tofu" | "tfvars"
            ));
            if (matches!(
                name,
                "package-lock.json" | "package.json" | "npm-shrinkwrap.json"
            ) || (matches!(name, "composer.json" | "packages.lock.json") && manifests <= 512))
                && package_metadata(&entry.path(), name)?
            {
                continue;
            }
            if matches!(lower.as_str(), "chart.yaml" | "ansible.cfg" | "inventory") {
                projects.insert(dir.strip_prefix(root)?.to_owned());
            }
            let docker = lower.starts_with("dockerfile")
                || lower.starts_with("containerfile")
                || matches!(ext, "dockerfile" | "containerfile");
            if matches!(ext, "tf" | "tfvars" | "tofu" | "tfplan")
                || lower.ends_with(".tf.json")
                || lower.ends_with(".tfvars.json")
                || lower.ends_with(".tofu.json")
                || matches!(lower.as_str(), "modules.json" | "tfplan")
            {
                terraform_inputs += 1;
            }
            if lower == "chart.yaml"
                || (docker
                    && matches!(
                        ext,
                        "tf" | "json" | "yaml" | "yml" | "tofu" | "tfvars" | "tfplan"
                    ))
            {
                mixed = true;
            } else if docker || matches!(ext, "yaml" | "yml" | "tf" | "tofu" | "tfvars") {
                let path = entry.path();
                let Some(relative) = path.strip_prefix(root)?.to_str() else {
                    return Ok((Plan::Trivy, Sast::all()));
                };
                if (!docker && !name.ends_with(&format!(".{ext}")))
                    || matches!(relative.split('/').next(), Some("proc" | "sys" | "dev"))
                    || !literal(relative)
                    || paths.len() >= 8192
                {
                    mixed = true;
                } else {
                    paths.push(relative.to_owned());
                }
            } else if ext == "json" && name.ends_with(".json") && json.len() < 8192 {
                if let Some(path) = entry.path().strip_prefix(root)?.to_str().filter(|p| {
                    literal(p)
                        && !matches!(p.split('/').next(), Some("proc" | "sys" | "dev"))
                        && lower != "values.schema.json"
                }) {
                    json.push(path.to_owned());
                } else {
                    mixed = true;
                }
            } else if ext.is_empty()
                && !matches!(
                    lower.as_str(),
                    "inventory" | "group_vars" | "host_vars" | "roles" | "playbooks" | "tfplan"
                )
            {
                extensionless = true;
            } else if matches!(lower.as_str(), "ansible.cfg" | "notes.txt")
                || matches!(
                    ext,
                    "" | "tfplan" | "json" | "tpl" | "helmignore" | "tar" | "tgz" | "gz" | "ini"
                )
            {
                mixed = true;
            }
        }
    }
    if links {
        return Ok((Plan::Trivy, sast));
    }
    // Terraform's decoder reviews JSON alongside the module but leaves its checks to Trivy.
    if terraform_inputs == 0 && paths.len() + json.len() <= 8192 {
        paths.append(&mut json);
    }
    mixed |= !json.is_empty();
    // Never split a Terraform module or remove chart/Ansible inputs from Trivy.
    let count = paths.len();
    paths.retain(|p| {
        (!terraform_input(p)
            || !p.split('/').any(|s| {
                s.starts_with('.') || s.ends_with("override.tf") || s.ends_with("override.tofu")
            }))
            && !Path::new(p).ancestors().any(|dir| projects.contains(dir))
    });
    if paths.iter().filter(|p| terraform_input(p)).count() != terraform_inputs
        || (terraform_inputs != 0
            && !paths
                .iter()
                .any(|p| p.ends_with(".tf") || p.ends_with(".tofu")))
    {
        paths.retain(|p| !terraform_input(p));
        mixed = true;
    }
    // Extensionless files (e.g. LICENSE) can feed Ansible, but cannot start
    // an Ansible project without a project marker or YAML playbook.
    mixed |= paths.len() != count
        || (extensionless
            && (terraform_inputs == 0 || paths.len() != terraform_inputs || !projects.is_empty()));
    let plan = if paths.is_empty() {
        if mixed { Plan::Trivy } else { Plan::Skip }
    } else {
        if paths.iter().any(|p| terraform_input(p)) && paths.len() + json.len() <= 8192 {
            paths.extend(json);
        }
        paths.sort_unstable();
        Plan::Native {
            paths,
            mixed,
            manifests,
        }
    };
    Ok((plan, sast))
}

#[test]
fn discovery_never_treats_ambiguous_configs_as_empty() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("nested");
    fs::create_dir(&dir).unwrap();
    let lock = dir.join("package-lock.json");
    fs::write(
        &lock,
        include_bytes!("../../../fixtures/transitive/package-lock.json"),
    )
    .unwrap();
    assert!(matches!(plan(root.path()).unwrap(), Plan::Skip));
    let nuget = dir.join("packages.lock.json");
    fs::write(&nuget, r#"{"version":1,"dependencies":{"net8.0":{}}}"#).unwrap();
    assert!(matches!(plan(root.path()).unwrap(), Plan::Skip));
    for body in [
        r#"{"version":1,"dependencies":{},"Resources":{}}"#,
        r#"{"version":1,"dependencies":{"apiVersion":"v1","kind":"Pod"}}"#,
    ] {
        fs::write(&nuget, body).unwrap();
        assert!(
            matches!(plan(root.path()).unwrap(), Plan::Native { paths, .. } if paths == ["nested/packages.lock.json"])
        );
    }
    fs::remove_file(nuget).unwrap();
    let composer = dir.join("composer.json");
    fs::write(
        &composer,
        r#"{"require":{"demo/pkg":"^1"},"require-dev":{}}"#,
    )
    .unwrap();
    assert!(matches!(plan(root.path()).unwrap(), Plan::Skip));
    fs::write(&composer, r#"{"require":{},"Resources":{}}"#).unwrap();
    assert!(
        matches!(plan(root.path()).unwrap(), Plan::Native { paths, .. } if paths == ["nested/composer.json"])
    );
    fs::remove_file(composer).unwrap();
    for name in [
        "vars.tfvars",
        "plan.tfplan",
        "DocKerfile.dev",
        "CHART.YAML",
        "values.schema.json",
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
    for name in [
        "main.tf",
        "main.tofu",
        "Dockerfile.dev",
        "test.Containerfile",
        "service.json",
    ] {
        let file = dir.join(name);
        fs::write(&file, "").unwrap();
        assert!(matches!(
            plan(root.path()).unwrap(),
            Plan::Native { mixed: false, .. }
        ));
        if name == "main.tf" {
            fs::write(dir.join("LICENSE"), "").unwrap();
            fs::write(dir.join("other.tf"), "").unwrap();
            assert!(
                matches!(plan(root.path()).unwrap(), Plan::Native { paths, mixed: false, manifests: 3 } if paths.len() == 2)
            );
            fs::write(dir.join("example.tfvars"), "enabled = false").unwrap();
            assert!(
                matches!(plan(root.path()).unwrap(), Plan::Native { paths, mixed: false, manifests: 4 } if paths.len() == 3)
            );
            fs::remove_file(dir.join("example.tfvars")).unwrap();
            for extra in [
                "example.tfvars.json",
                "tfplan",
                "other.tf.json",
                "override.tf",
                "example.tofu.json",
                ".hidden.tf",
                "modules.json",
            ] {
                fs::write(dir.join(extra), "").unwrap();
                assert!(matches!(plan(root.path()).unwrap(), Plan::Trivy));
                fs::remove_file(dir.join(extra)).unwrap();
            }
            fs::write(dir.join("inventory"), "").unwrap();
            assert!(matches!(plan(root.path()).unwrap(), Plan::Trivy));
            fs::remove_file(dir.join("inventory")).unwrap();
            fs::remove_file(dir.join("LICENSE")).unwrap();
            fs::remove_file(dir.join("other.tf")).unwrap();
        }
        fs::remove_file(file).unwrap();
    }
    fs::write(dir.join("pod.yaml"), "").unwrap();
    assert!(
        matches!(plan(root.path()).unwrap(), Plan::Native { paths, mixed: false, manifests: 2 } if paths == ["nested/pod.yaml"])
    );
    fs::write(&lock, r#"{"Resources":{}}"#).unwrap();
    fs::write(root.path().join("*.yaml"), "").unwrap();
    assert!(
        matches!(plan(root.path()).unwrap(), Plan::Native { paths, mixed: true, manifests: 3 } if paths == ["nested/package-lock.json", "nested/pod.yaml"])
    );
    fs::write(dir.join("Chart.yaml"), "").unwrap();
    assert!(matches!(plan(root.path()).unwrap(), Plan::Trivy));
    fs::write(&lock, "{").unwrap();
    assert!(plan(root.path()).is_err());
}

#[derive(serde::Deserialize, serde::Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
enum IssueCode {
    InvalidKubernetesSyntax,
    InvalidTerraformSyntax,
    KubernetesContainersRequired,
    TerraformVersioningBlockRequired,
    UnlockedDependencies,
    UnsupportedDependencyFile,
    UnreadableDependencyFile,
    DependencyLimitReached,
    UnparsedSourceFile,
    SourceAnalysisLimitReached,
}

#[derive(serde::Deserialize, serde::Serialize)]
pub struct ConfigurationIssue {
    pub(crate) file: String,
    code: IssueCode,
    #[serde(skip_serializing_if = "Option::is_none")]
    line: Option<std::num::NonZeroU64>,
}

impl ConfigurationIssue {
    /// Several analyses can name the same file for the same reason.
    pub fn dedup(issues: &mut Vec<Self>) {
        let mut seen = BTreeSet::new();
        issues.retain(|i| seen.insert((i.file.clone(), i.code)));
    }

    pub fn dependency(file: &str, reason: crate::Reason) -> Self {
        use crate::Reason::*;
        let code = match reason {
            UnresolvedDependency | UnresolvedPythonVersion => IssueCode::UnlockedDependencies,
            UnsupportedInput => IssueCode::UnsupportedDependencyFile,
            ResourceLimit | Timeout => IssueCode::DependencyLimitReached,
            _ => IssueCode::UnreadableDependencyFile,
        };
        Self {
            file: file.to_owned(),
            code,
            line: None,
        }
    }

    pub fn source(file: String, line: Option<u64>, reason: crate::Reason) -> Self {
        use crate::Reason::*;
        let code = match reason {
            ResourceLimit | Timeout => IssueCode::SourceAnalysisLimitReached,
            _ => IssueCode::UnparsedSourceFile,
        };
        Self {
            file,
            code,
            line: line.and_then(std::num::NonZeroU64::new),
        }
    }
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

type Hit = (&'static str, u16, Option<u64>);

#[derive(serde::Deserialize)]
struct Configuration {
    paths: Vec<String>,
    states: Vec<Value>,
}

#[derive(Default, serde::Deserialize)]
struct Decoded {
    #[serde(skip)]
    nonroot: BTreeMap<String, bool>,
    files: Vec<Option<Vec<Value>>>,
    terraform: Option<Vec<Configuration>>,
    reviewed_manifests: usize,
    #[cfg(test)]
    #[serde(default)]
    terraform_fallback: BTreeMap<String, usize>,
    rules: Value,
    private: BTreeMap<String, BTreeSet<u64>>,
}

fn native(ctx: &Context, paths: Vec<String>) -> Result<(Vec<Finding>, Vec<String>, usize)> {
    let data = match yaml::decode(ctx, &paths) {
        Some(data) => data,
        None => decode(ctx, &paths)?,
    };
    evaluate(ctx, paths, data)
}

pub(crate) fn embedded_policies() -> bool {
    !std::env::vars_os()
        .any(|(key, _)| key.as_encoded_bytes().starts_with(b"TRIVY_") && key != "TRIVY_CACHE_DIR")
}

pub(crate) fn policies() -> Option<Value> {
    if !embedded_policies() {
        return None;
    }
    let env = |name| {
        std::env::var_os(name)
            .filter(|s| !s.is_empty())
            .map(std::path::PathBuf::from)
    };
    let cache = env("TRIVY_CACHE_DIR").unwrap_or_else(|| {
        env("XDG_CACHE_HOME")
            .or_else(|| env("HOME").map(|h| h.join(".cache")))
            .unwrap_or_else(std::env::temp_dir)
            .join("trivy")
    });
    if !cache.is_absolute() || cache.join("policy/content").try_exists().ok()? {
        return None;
    }
    let rules = crate::evidence(
        Path::new("/usr/share/paikata/trivy-rules.json"),
        1024 * 1024,
    )
    .ok()?;
    serde_json::from_slice(&rules).ok()
}

fn decode(ctx: &Context, paths: &[String]) -> Result<Decoded> {
    ensure!(embedded_policies());

    let mut input = tempfile::tempfile()?;
    tool::write_input(&mut input, &paths)?;
    input.rewind()?;
    let mut cmd = tool::binary("paikata-decode");
    crate::deps::tune_go(&mut cmd);
    cmd.arg(&ctx.input).stdin(input);
    let data: Decoded = tool::json(&mut cmd, ctx.cli.timeout, &[0])?;
    ensure!(data.files.len() == paths.len());
    ensure!(
        paths
            .iter()
            .zip(&data.files)
            .all(|(p, docs)| !p.ends_with(".json") || docs.is_none())
    );
    Ok(data)
}

fn rule<'a>(rules: &'a Value, prefix: &str, id: u16) -> &'a Value {
    match (prefix, id) {
        ("KSV", 1010) => &rules["KSV-01010"],
        ("KSV", 1011) => &rules["KSV-01011"],
        _ => &rules[format!("{prefix}-{id:04}")],
    }
}

fn evaluate(
    ctx: &Context,
    paths: Vec<String>,
    data: Decoded,
) -> Result<(Vec<Finding>, Vec<String>, usize)> {
    let mut findings = Vec::new();
    let mut handled = Vec::new();
    let reviewed = data.reviewed_manifests;
    let inputs = paths.iter().filter(|p| terraform_input(p)).count();
    ensure!(reviewed == 0 || (inputs > 0 && (inputs..=paths.len()).contains(&reviewed)));
    'configuration: for config in data.terraform.into_iter().flatten() {
        ensure!(!config.states.is_empty() && !config.paths.is_empty());
        let mut hits = Vec::new();
        for state in config.states {
            ensure!(state.is_object());
            let Ok(root) = terraform::checks(&state, &data.rules) else {
                continue 'configuration;
            };
            ensure!(findings.len() + hits.len() + root.len() <= 250_000);
            hits.extend(root);
        }
        ensure!(reviewed > 0 && config.paths.is_sorted());
        for path in &config.paths {
            ensure!(terraform_input(path) && paths.binary_search(path).is_ok());
        }
        for (path, id, resource, line) in hits {
            ensure!(config.paths.binary_search(&path).is_ok());
            findings.push(finding(
                ctx,
                &data.rules[id],
                "iac",
                &path,
                &resource,
                Some(line),
            )?);
        }
        handled.extend(config.paths);
    }
    for (docs, path) in data.files.iter().zip(paths) {
        let Some(docs) = docs else { continue };
        ensure!(!docs.is_empty());
        let hits = match Path::new(&path).extension().and_then(|s| s.to_str()) {
            Some("yaml" | "yml" | "json") => pods::checks(docs, &data.rules, true, None),
            _ => docker::checks(docs),
        };
        let Ok(hits) = hits else { continue };
        let start = findings.len();
        ensure!(start + hits.len() <= 250_000);
        for (prefix, id, line) in hits {
            let rule = rule(&data.rules, prefix, id);
            findings.push(finding(ctx, rule, "iac", &path, "", line)?);
        }
        // Trivy sorts IDs lexically: KSV-01010 precedes KSV-0109.
        findings[start..].sort_unstable_by(|a, b| (&a.rule_id, a.line).cmp(&(&b.rule_id, b.line)));
        handled.push(path);
    }
    handled.sort_unstable();
    ensure!(handled.windows(2).all(|pair| pair[0] != pair[1]));
    findings.sort_by(|a, b| a.file.cmp(&b.file));
    let mut findings = finish(ctx, findings, &data.nonroot);
    filter_private(&mut findings, &data.private);
    Ok((findings, handled, reviewed))
}

pub(crate) fn scan(ctx: &Context, report: &mut Report, plan: Plan) -> Result<()> {
    let (paths, mixed, manifests) = match plan {
        Plan::Skip => return Ok(()),
        Plan::Native {
            paths,
            mixed,
            manifests,
        } => (paths, mixed, manifests),
        Plan::Trivy => return fallback(ctx, report, &[], true),
    };
    if manifests == 0
        && let [path] = paths.as_slice()
        && docker::requires_trivy(Path::new(&ctx.input), path).unwrap_or(true)
    {
        return fallback(ctx, report, &[], false);
    }
    let count = paths.len();
    let Ok((native, handled, reviewed)) = native(ctx, paths) else {
        return fallback(ctx, report, &[], manifests != 0);
    };
    let needs_review = manifests != reviewed;
    if !mixed && handled.len() == count {
        report.findings.extend(native);
        return Ok(());
    }

    // Bound both the process argument list and the private worker request.
    let bytes = handled
        .iter()
        .map(|p| ctx.input.len() + p.len() + 33)
        .sum::<usize>();
    if handled.is_empty() || !literal(&ctx.input) || bytes > 128 * 1024 {
        return fallback(ctx, report, &[], needs_review);
    }
    let skip: Vec<_> = handled
        .iter()
        .map(|p| format!("{}/{p}", ctx.input))
        .collect();
    report.findings.extend(native);
    fallback(ctx, report, &skip, needs_review)
}

fn fallback(ctx: &Context, report: &mut Report, skip: &[String], manifests: bool) -> Result<()> {
    let config = config(ctx, skip).map(|rows| {
        report.findings.extend(rows);
        if !skip.is_empty() {
            report.findings.sort_by(|a, b| a.file.cmp(&b.file));
        }
    });
    let reviewed = if manifests {
        review(ctx, report)
    } else {
        Ok(())
    };
    match reviewed {
        Err(error) if !error.is::<crate::report::Skipped>() => Err(error),
        reviewed => config.and(reviewed),
    }
}

fn manifests(ctx: &Context) -> Result<Review> {
    let mut cmd = tool::binary("paikata-trivy");
    crate::deps::tune_go(&mut cmd);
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
    findings.extend(finish(ctx, deployments, &BTreeMap::new()));
    let syntax = data.issues.iter().any(|i| {
        matches!(
            i.code,
            IssueCode::InvalidKubernetesSyntax | IssueCode::InvalidTerraformSyntax
        )
    });
    report.configuration_issues = data.issues;
    anyhow::ensure!(!data.incomplete, crate::Reason::ExtractionFailed);
    if syntax {
        return Err(crate::report::Skipped(crate::Reason::ExtractionFailed).into());
    }
    Ok(())
}

fn config(ctx: &Context, skip: &[String]) -> Result<Vec<Finding>> {
    if matches!(&ctx.cli.command, crate::Mode::Run(job) if job.warm_config) {
        return parse(ctx, &crate::worker::config(ctx, skip)?);
    }
    let mut cmd = trivy(ctx, "config");
    for path in skip {
        cmd.arg("--skip-files").arg(path);
    }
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
    Ok(finish(ctx, findings, &BTreeMap::new()))
}

fn finish(
    ctx: &Context,
    mut findings: Vec<Finding>,
    nonroot: &BTreeMap<String, bool>,
) -> Vec<Finding> {
    // Trivy can return identical checks on sibling containers in either order.
    for repeated in findings.chunk_by_mut(|a, b| a.fingerprint == b.fingerprint) {
        repeated.sort_by_key(|f| f.line);
    }
    let mut findings = distinct(findings);
    let paths: BTreeSet<_> = findings
        .iter()
        .filter(|f| f.rule_id == "KSV-0012")
        .filter_map(|f| f.file.as_deref())
        .filter(|path| !nonroot.contains_key(*path))
        .collect();
    let safe = if paths.is_empty() {
        BTreeSet::new()
    } else {
        nonroot_files(ctx, &paths).unwrap_or_default()
    };
    findings.retain(|f| {
        f.rule_id != "KSV-0012"
            || !f
                .file
                .as_ref()
                .is_some_and(|p| nonroot.get(p) == Some(&true) || safe.contains(p))
    });
    findings
}

// Trivy tests runAsNonRoot, not the effective UID. Keep every finding unless
// the Kubernetes decoder can account for every container in the whole file.
fn nonroot_files(ctx: &Context, paths: &BTreeSet<&str>) -> Result<BTreeSet<String>> {
    if std::env::var_os("PAIKATA_PSA_BIN").is_none() {
        let deadline =
            std::time::Instant::now() + std::time::Duration::from_secs(ctx.cli.timeout.min(600));
        return Ok(crate::psa::nonroot_files(
            ctx.input.as_ref(),
            paths,
            deadline,
        ));
    }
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

pub(crate) fn live(
    ctx: &Context,
    doc: &Value,
    rules: &Value,
    category: &str,
    target: &str,
    version: Option<&semver::Version>,
) -> Result<Vec<Finding>> {
    let mut findings = Vec::new();
    for (prefix, id, _) in pods::checks(std::slice::from_ref(doc), rules, false, version)? {
        let rule = rule(rules, prefix, id);
        findings.push(finding(ctx, rule, category, target, "", None)?);
    }
    findings.sort_by(|a, b| a.rule_id.cmp(&b.rule_id));
    Ok(findings)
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
    let v = serde_json::from_str(include_str!("../../../fixtures/json/iac.json")).unwrap();
    let f = parse(&crate::fixture(), &v).unwrap();
    assert_eq!(f[0].rule_id, "DS-0002");
    assert_eq!(f[0].line, Some(2));
    assert_eq!(f.len(), 2);
}

#[test]
fn repeated_checks_keep_the_same_locations_when_trivy_reorders_them() {
    let mut v: Value =
        serde_json::from_str(include_str!("../../../fixtures/json/iac.json")).unwrap();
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
    let mut v: Value =
        serde_json::from_str(include_str!("../../../fixtures/json/iac.json")).unwrap();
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
