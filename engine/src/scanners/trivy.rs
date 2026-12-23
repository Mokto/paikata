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

// The manifest review ignores files without both literal markers.
fn reviewable(bytes: &[u8]) -> bool {
    let has = |word: &[u8]| bytes.windows(word.len()).any(|w| w == word);
    has(b"apiVersion") && has(b"kind")
}

/// Whether a package manifest has only metadata fields, and if so whether the manifest review reads it.
fn package_metadata(path: &Path, name: &str) -> Result<Option<bool>> {
    let limit = if name == "composer.json" {
        256 << 10
    } else {
        16 << 20
    };
    if fs::metadata(path)?.len() > limit {
        return Ok(None);
    }
    let bytes = crate::evidence(path, limit)?;
    let fields: BTreeMap<String, serde::de::IgnoredAny> = serde_json::from_slice(&bytes)?;
    let review = reviewable(&bytes);
    if matches!(name, "composer.json" | "packages.lock.json") && review {
        return Ok(None);
    }
    if name == "packages.lock.json" {
        return Ok((fields.len() == 2
            && fields.contains_key("version")
            && fields.contains_key("dependencies")
            && !bytes.windows(2).any(|w| w == b"\\u"))
        .then_some(false));
    }
    if name == "composer.json" {
        return Ok(fields
            .keys()
            .all(|key| {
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
            })
            .then_some(false));
    }
    Ok(fields
        .keys()
        .all(|key| {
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
        })
        .then_some(review))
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
        // A Dockerfile left for Trivy joins its batch, and one failing policy drops results for all.
        docker_mixed: bool,
        /// Files that could hold Ansible tasks.
        tasks: Vec<String>,
    },
    Trivy,
}

fn dockerfile(path: &str) -> bool {
    let lower = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    let ext = lower.rsplit_once('.').map_or("", |(_, e)| e);
    lower.starts_with("dockerfile")
        || lower.starts_with("containerfile")
        || matches!(ext, "dockerfile" | "containerfile")
}

fn terraform_input(path: &str) -> bool {
    path.ends_with(".tf") || path.ends_with(".tofu") || path.ends_with(".tfvars")
}

/// Whether a gzipped tar could hold a `Chart.yaml`. Its name is contiguous in every header format,
/// so an archive without those bytes holds no chart.
fn chart_archive(path: &Path, budget: &mut u64) -> Result<bool> {
    use std::io::{BufRead, Read};
    let mut file = std::io::BufReader::new(crate::regular_file(path)?);
    // Trivy ignores an archive without a gzip header.
    if !file.fill_buf()?.starts_with(b"\x1f\x8b") {
        return Ok(false);
    }
    let mut data = Vec::new();
    flate2::bufread::MultiGzDecoder::new(file)
        .take(*budget + 1)
        .read_to_end(&mut data)?;
    let exceeded = data.len() as u64 > *budget;
    *budget = budget.saturating_sub(data.len() as u64);
    ensure!(!exceeded);
    Ok(memchr::memmem::find(&data, b"Chart.yaml").is_some())
}

/// Whether Trivy's Ansible checks can find nothing, given every file its projects could load tasks
/// from. Its adapter reads only `s3_bucket` tasks. Includes and role dependencies can recurse without
/// end, which crashes Trivy, so they stay with it.
fn no_ansible_findings(root: &Path, files: &[String]) -> bool {
    let mut budget: u64 = 64 << 20;
    let continued = regex::bytes::Regex::new(r"\\\r?\n\s*").unwrap();
    files.iter().all(|path| {
        (|| {
            let data = crate::evidence(&root.join(path), budget.min(16 << 20)).ok()?;
            budget -= data.len() as u64;
            // A double-quoted key can continue on the next line.
            let data = continued.replace_all(&data, &b""[..]);
            let text = String::from_utf8_lossy(&data);
            let mut words = ["s3_bucket", "include_", "import_"].iter();
            let dependencies = path.contains("meta/") && text.contains("dependencies");
            // yaml.v3 also reads UTF-16.
            (!text.contains('\0')
                && !dependencies
                && !yaml::hidden(&text)
                && !words.any(|word| text.contains(word)))
            .then_some(())
        })()
        .is_some()
    })
}

#[cfg(test)]
fn plan(root: &Path) -> Result<Plan> {
    discover(root).map(|(plan, _)| plan)
}

pub(crate) fn discover(root: &Path) -> Result<(Plan, Sast)> {
    let mut sast = Sast::default();
    let mut paths = Vec::new();
    let mut terraform_inputs = 0;
    let mut mixed = false;
    let mut docker_mixed = false;
    let mut full_trivy = false;
    let mut manifests = 0;
    let mut candidates = 0;
    let mut ansible_inputs = false;
    let mut tasks = Vec::new();
    let mut ansible = BTreeSet::new();
    let mut json = Vec::new();
    let mut projects = BTreeSet::new();
    let mut entries = 0;
    let mut unpacked = 32 << 20;
    let mut pending = vec![root.to_owned()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            entries += 1;
            if entries > 500_000 {
                return Ok((Plan::Trivy, Sast::all()));
            }
            let ty = entry.file_type()?;
            // Go's case mapping and folding turn only these into ASCII letters, so Trivy may detect
            // a name, a Dockerfile included, that ASCII matching misses.
            if entry
                .file_name()
                .to_string_lossy()
                .contains(['\u{130}', '\u{131}', '\u{17F}', '\u{212A}'])
            {
                mixed = true;
                docker_mixed = true;
            }
            if (ty.is_dir() || ty.is_file())
                && matches!(
                    entry.file_name().to_str(),
                    Some("roles" | "group_vars" | "host_vars" | "inventory" | "playbooks")
                )
            {
                ansible.insert(dir.strip_prefix(root)?.to_owned());
            }
            if ty.is_dir() {
                let name = entry.file_name();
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
                // Trivy's walker and the manifest review read regular files only and don't follow
                // links, so a link and everything behind it is invisible to configuration checks.
                sast.require_all();
                continue;
            }
            if !ty.is_file() {
                return Ok((Plan::Trivy, Sast::all()));
            }
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                return Ok((Plan::Trivy, Sast::all()));
            };
            let lower = name.to_ascii_lowercase();
            let ext = lower.rsplit_once('.').map_or("", |(_, ext)| ext);
            sast.observe(&entry, &lower, ext);
            if full_trivy {
                continue;
            }
            // Match manifests.go even for JSON files excluded from native discovery.
            let manifest = matches!(ext, "yaml" | "yml" | "json" | "tf" | "tofu" | "tfvars");
            candidates += usize::from(manifest);
            manifests += usize::from(manifest);
            if matches!(
                name,
                "package-lock.json" | "package.json" | "npm-shrinkwrap.json"
            ) || (matches!(name, "composer.json" | "packages.lock.json") && candidates <= 512)
            {
                match package_metadata(&entry.path(), name) {
                    Ok(Some(review)) => {
                        manifests -= usize::from(!review);
                        continue;
                    }
                    Ok(None) => {}
                    Err(_) => {
                        full_trivy = true;
                        continue;
                    }
                }
            }
            if matches!(lower.as_str(), "chart.yaml" | "ansible.cfg") {
                projects.insert(dir.strip_prefix(root)?.to_owned());
            }
            if name == "main" || name.ends_with(".yaml") || name.ends_with(".yml") {
                match entry.path().strip_prefix(root)?.to_str() {
                    Some(path) => tasks.push(path.to_owned()),
                    None => return Ok((Plan::Trivy, Sast::all())),
                }
            }
            let docker = dockerfile(name);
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
                docker_mixed |= docker;
                mixed = true;
            } else if docker || matches!(ext, "yaml" | "yml" | "tf" | "tofu" | "tfvars") {
                let path = entry.path();
                let Some(relative) = path.strip_prefix(root)?.to_str() else {
                    return Ok((Plan::Trivy, Sast::all()));
                };
                // Trivy can't exclude other names, so only YAML may have them; it rescans those.
                if (!docker && !name.ends_with(&format!(".{ext}")))
                    || matches!(relative.split('/').next(), Some("proc" | "sys" | "dev"))
                    || (!literal(relative) && !matches!(ext, "yaml" | "yml"))
                    || paths.len() >= 8192
                {
                    docker_mixed |= docker;
                    mixed = true;
                } else {
                    paths.push(relative.to_owned());
                }
            } else if ext == "json" && name.ends_with(".json") && json.len() < 8192 {
                // The decoder shows whether Trivy's built-in checks read it.
                if let Some(path) = entry.path().strip_prefix(root)?.to_str().filter(|p| {
                    !matches!(p.split('/').next(), Some("proc" | "sys" | "dev"))
                        && !matches!(lower.as_str(), "values.schema.json" | "modules.json")
                        && ![".tf.json", ".tofu.json", ".tfvars.json"]
                            .iter()
                            .any(|s| lower.ends_with(s))
                }) {
                    json.push(path.to_owned());
                } else {
                    mixed = true;
                }
            } else if (ext.is_empty() || ext == "ini") && lower != "tfplan" {
                ansible_inputs = true;
            } else if lower == "ansible.cfg" || matches!(ext, "" | "tfplan" | "json") {
                mixed = true;
            } else if ext == "tgz" || lower.ends_with(".tar.gz") {
                // Helm finds charts by Chart.yaml (above) or in these archives, so templates,
                // other archives and ignore files elsewhere are inert.
                mixed |= chart_archive(&entry.path(), &mut unpacked).unwrap_or(true);
            }
        }
    }
    if full_trivy {
        return Ok((Plan::Trivy, sast));
    }
    if !ansible.is_empty() && !no_ansible_findings(root, &tasks) {
        projects.append(&mut ansible);
        mixed = true;
    }
    if paths.len() + json.len() <= 8192 {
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
    // Extensionless and INI files (e.g. LICENSE) can feed Ansible, but cannot start an Ansible
    // project without a project marker or YAML playbook. The helper reports possible playbooks.
    mixed |= paths.len() != count || (ansible_inputs && !projects.is_empty());
    let plan = if paths.is_empty() {
        if mixed { Plan::Trivy } else { Plan::Skip }
    } else {
        paths.sort_unstable();
        Plan::Native {
            paths,
            mixed,
            manifests,
            docker_mixed,
            tasks,
        }
    };
    Ok((plan, sast))
}

#[test]
fn links_and_non_ascii_names_keep_native_discovery() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("æøå");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("pod.yaml"), "").unwrap();
    fs::write(root.path().join("新.md"), "").unwrap();
    // Trivy never follows a link, so linked configuration and folders are invisible to it.
    std::os::unix::fs::symlink("æøå/pod.yaml", root.path().join("link.yaml")).unwrap();
    std::os::unix::fs::symlink("æøå", root.path().join("roles")).unwrap();
    std::os::unix::fs::symlink("æøå", root.path().join("Dockerfile")).unwrap();
    assert!(
        matches!(plan(root.path()).unwrap(), Plan::Native { paths, mixed: false, docker_mixed: false, .. } if paths == ["æøå/pod.yaml"])
    );
    // Go lowercases a Kelvin sign to `k`: Trivy reads this Dockerfile and evaluates it with others.
    fs::write(dir.join("Doc\u{212A}erfile"), "").unwrap();
    assert!(matches!(
        plan(root.path()).unwrap(),
        Plan::Native {
            mixed: true,
            docker_mixed: true,
            ..
        }
    ));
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
    // The helper decides whether Trivy's checks read other JSON, such as a CloudFormation template.
    fs::write(&composer, r#"{"require":{},"Resources":{}}"#).unwrap();
    assert!(
        matches!(plan(root.path()).unwrap(), Plan::Native { paths, mixed: false, manifests: 1, .. } if paths == ["nested/composer.json"])
    );
    fs::remove_file(composer).unwrap();
    // Without an Ansible project marker or YAML that could be a playbook, Trivy ignores extensionless files.
    // Helm templates and ignore files outside a chart are inert too.
    for name in [
        "hosts",
        "play.ini",
        "_helpers.tpl",
        ".helmignore",
        "NOTES.txt",
    ] {
        fs::write(dir.join(name), "").unwrap();
    }
    assert!(matches!(plan(root.path()).unwrap(), Plan::Skip));
    // Trivy's Ansible checks read only `s3_bucket` tasks.
    fs::create_dir(dir.join("roles")).unwrap();
    assert!(matches!(plan(root.path()).unwrap(), Plan::Skip));
    fs::create_dir(dir.join("roles/meta")).unwrap();
    for (name, text, plain) in [
        (
            "play.yml",
            "- hosts: all\n  tasks: [{apt: {name: a}}]\n",
            true,
        ),
        ("play.yml", "run: |\n  a \\\n    b\n", true),
        (
            "play.yml",
            "- hosts: all\n  tasks: [{s3_bucket: {name: a}}]\n",
            false,
        ),
        (
            "play.yml",
            "- hosts: all\n  tasks: [{\"s3\\x5fbucket\": {}}]\n",
            false,
        ),
        (
            "play.yml",
            "- hosts: all\n  tasks: [{\"s3_\\\n  bucket\": {}}]\n",
            false,
        ),
        (
            "play.yml",
            "- hosts: all\n  tasks: [{include_tasks: play.yml}]\n",
            false,
        ),
        ("main", "- amazon.aws.s3_bucket: {name: a}\n", false),
        ("roles/meta/main.yml", "dependencies: [{role: a}]\n", false),
    ] {
        fs::write(dir.join(name), text).unwrap();
        let split = matches!(
            plan(root.path()).unwrap(),
            Plan::Trivy | Plan::Native { mixed: true, .. }
        );
        assert_eq!(split, !plain, "{text}");
        fs::remove_file(dir.join(name)).unwrap();
    }
    fs::remove_dir_all(dir.join("roles")).unwrap();
    for name in [
        "hosts",
        "play.ini",
        "_helpers.tpl",
        ".helmignore",
        "NOTES.txt",
    ] {
        fs::remove_file(dir.join(name)).unwrap();
    }
    for name in [
        "vars.tfvars",
        "plan.tfplan",
        "DocKerfile.dev",
        "CHART.YAML",
        "values.schema.json",
        "ansible.cfg",
        "chart.tar.gz",
        "chart.tgz",
    ] {
        let file = dir.join(name);
        let mut body = Vec::new();
        if name.starts_with("chart.t") {
            use std::io::Write;
            let gzip = |text: &[u8]| {
                let mut gzip = flate2::write::GzEncoder::new(Vec::new(), Default::default());
                gzip.write_all(text).unwrap();
                gzip.finish().unwrap()
            };
            body = gzip(b"demo/Chart.yaml\0");
            // Without a chart, or uncompressed, the archive is inert.
            for (name, body) in [
                ("chart.tar", &body),
                ("other.tgz", &gzip(b"demo/notes\0")),
                ("corrupt.tgz", &b"Chart.yaml".to_vec()),
            ] {
                fs::write(dir.join(name), body).unwrap();
                assert!(matches!(plan(root.path()).unwrap(), Plan::Skip), "{name}");
                fs::remove_file(dir.join(name)).unwrap();
            }
        }
        fs::write(&file, body).unwrap();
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
                matches!(plan(root.path()).unwrap(), Plan::Native { paths, mixed: false, manifests: 2, .. } if paths.len() == 2)
            );
            fs::write(dir.join("example.tfvars"), "enabled = false").unwrap();
            assert!(
                matches!(plan(root.path()).unwrap(), Plan::Native { paths, mixed: false, manifests: 3, .. } if paths.len() == 3)
            );
            fs::remove_file(dir.join("example.tfvars")).unwrap();
            fs::write(dir.join("settings.json"), "{}").unwrap();
            assert!(
                matches!(plan(root.path()).unwrap(), Plan::Native { paths, mixed: false, manifests: 3, .. } if paths.len() == 3)
            );
            fs::remove_file(dir.join("settings.json")).unwrap();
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
            assert!(matches!(
                plan(root.path()).unwrap(),
                Plan::Native { mixed: false, .. }
            ));
            fs::write(dir.join("tasks.yml"), "- s3_bucket: {}\n").unwrap();
            assert!(matches!(plan(root.path()).unwrap(), Plan::Trivy));
            fs::remove_file(dir.join("tasks.yml")).unwrap();
            fs::remove_file(dir.join("inventory")).unwrap();
            fs::remove_file(dir.join("LICENSE")).unwrap();
            fs::remove_file(dir.join("other.tf")).unwrap();
        }
        fs::remove_file(file).unwrap();
    }
    fs::write(dir.join("pod.yaml"), "").unwrap();
    assert!(
        matches!(plan(root.path()).unwrap(), Plan::Native { paths, mixed: false, manifests: 1, .. } if paths == ["nested/pod.yaml"])
    );
    fs::write(&lock, r#"{"Resources":{}}"#).unwrap();
    fs::write(root.path().join("*.yaml"), "").unwrap();
    assert!(
        matches!(plan(root.path()).unwrap(), Plan::Native { paths, mixed: false, manifests: 3, .. } if paths == ["*.yaml", "nested/package-lock.json", "nested/pod.yaml"])
    );
    fs::write(dir.join("Chart.yaml"), "").unwrap();
    assert!(
        matches!(plan(root.path()).unwrap(), Plan::Native { paths, mixed: true, .. } if paths == ["*.yaml"])
    );
    fs::write(&lock, "{").unwrap();
    assert!(matches!(plan(root.path()).unwrap(), Plan::Trivy));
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
    UnevaluatedConfigurationFile,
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
    /// YAML and JSON files the Rust decoder left to the Go one, which counts its no-op reviews,
    /// plus Terraform inputs Rust reviewed.
    #[serde(skip)]
    declined: Option<usize>,
    files: Vec<Option<Vec<Value>>>,
    inert: Vec<bool>,
    ansible: bool,
    terraform: Option<Vec<Configuration>>,
    /// CloudFormation templates Rust adapted, one per file.
    #[serde(default)]
    cloudformation: Vec<Configuration>,
    reviewed_manifests: usize,
    #[cfg(test)]
    #[serde(default)]
    terraform_fallback: BTreeMap<String, usize>,
    rules: Value,
    private: BTreeMap<String, BTreeSet<u64>>,
}

struct Evaluated {
    findings: Vec<Finding>,
    handled: Vec<String>,
    /// Files Trivy's built-in checks ignore. Trivy still reads them when it runs.
    inert: usize,
    inert_paths: Vec<String>,
    reviewed: usize,
    declined: Option<usize>,
    ansible: bool,
}

fn native(ctx: &Context, paths: Vec<String>) -> Result<Evaluated> {
    // The Go decoder is a test-only reference, selected explicitly.
    let data = match yaml::decode(ctx, &paths) {
        Some(data) => data,
        None if std::env::var_os("PAIKATA_DECODE_BIN").is_some() => decode(ctx, &paths)?,
        None => anyhow::bail!("no rule metadata"),
    };
    ensure!(data.files.len() == paths.len() && data.inert.len() == paths.len());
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
    ensure!(data.files.len() == paths.len() && data.inert.len() == paths.len());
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

fn evaluate(ctx: &Context, paths: Vec<String>, data: Decoded) -> Result<Evaluated> {
    let mut findings = Vec::new();
    let mut handled = Vec::new();
    let reviewed = data.reviewed_manifests;
    ensure!(reviewed <= paths.len());
    let mut inert = 0;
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
    'template: for config in data.cloudformation {
        let [path] = config.paths.as_slice() else {
            anyhow::bail!("one template per configuration");
        };
        let mut hits = Vec::new();
        for state in &config.states {
            let Ok(found) = terraform::template_checks(state, &data.rules, path) else {
                continue 'template;
            };
            hits.extend(found);
        }
        ensure!(paths.binary_search(path).is_ok() && findings.len() + hits.len() <= 250_000);
        for (file, id, resource, line) in hits {
            ensure!(file == *path);
            let line = (line > 0).then_some(line);
            findings.push(finding(ctx, &data.rules[id], "iac", path, &resource, line)?);
        }
        handled.push(path.clone());
    }
    let mut latest_failed = false;
    let mut inert_paths = Vec::new();
    for ((docs, path), &quiet) in data.files.iter().zip(paths).zip(&data.inert) {
        let Some(docs) = docs else {
            ensure!(!quiet || !terraform_input(&path));
            inert += usize::from(quiet);
            if quiet {
                inert_paths.push(path);
            }
            continue;
        };
        ensure!(!quiet && !docs.is_empty());
        let hits = match Path::new(&path).extension().and_then(|s| s.to_str()) {
            Some("yaml" | "yml" | "json") => pods::checks(docs, &data.rules, true, None),
            _ => docker::checks(docs).map(|(hits, failed)| {
                latest_failed |= failed;
                hits
            }),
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
    // An evaluation error in DS001 for one Dockerfile makes Trivy drop it for all of them.
    if latest_failed {
        findings.retain(|f| f.rule_id != "DS-0001");
    }
    handled.sort_unstable();
    ensure!(handled.windows(2).all(|pair| pair[0] != pair[1]));
    findings.sort_by(|a, b| a.file.cmp(&b.file));
    let mut findings = finish(ctx, findings, &data.nonroot);
    filter_private(&mut findings, &data.private);
    Ok(Evaluated {
        findings,
        handled,
        inert,
        inert_paths,
        reviewed,
        declined: data.declined,
        ansible: data.ansible,
    })
}

pub(crate) fn scan(ctx: &Context, report: &mut Report, plan: Plan) -> Result<()> {
    let (paths, mixed, manifests, docker_mixed, tasks) = match plan {
        Plan::Skip => return Ok(()),
        Plan::Native {
            paths,
            mixed,
            manifests,
            docker_mixed,
            tasks,
        } => (paths, mixed, manifests, docker_mixed, tasks),
        Plan::Trivy => {
            ctx.cli.fallback("config", "plan");
            return fallback(ctx, report, &[], true);
        }
    };
    let count = paths.len();
    // Trivy evaluates every Dockerfile it reads as one batch, so they go to it together.
    let dockers = !docker_mixed;
    let all_dockers: Vec<String> = paths.iter().filter(|p| dockerfile(p)).cloned().collect();
    let Ok(mut native) = native(ctx, paths) else {
        ctx.cli.fallback("config", "helper");
        return fallback(ctx, report, &[], manifests != 0);
    };
    let needs_review = manifests != native.reviewed;
    // A possible playbook can make neighbouring files part of an Ansible project, so Trivy sees them all.
    if native.ansible && !no_ansible_findings(Path::new(&ctx.input), &tasks) {
        ctx.cli.fallback("config", "ansible");
        return fallback(ctx, report, &[], needs_review);
    }
    if !mixed && native.handled.len() + native.inert == count {
        report.findings.extend(native.findings);
        // Rust-decoded manifests need no review, as when every file is native.
        if native.inert > 0
            && native
                .declined
                .map_or(needs_review, |n| native.reviewed < n)
        {
            ctx.cli.fallback("config", "review");
            review(ctx, report)?;
        }
        return Ok(());
    }
    ctx.cli
        .fallback("config", if mixed { "mixed" } else { "unhandled" });
    if !dockers
        || all_dockers
            .iter()
            .any(|p| !native.handled.contains(p) && !native.inert_paths.contains(p))
    {
        native.handled.retain(|p| !dockerfile(p));
    }
    // Trivy reads skip-files as patterns, so it rescans files with other names itself.
    let (handled, mut rescanned): (Vec<_>, Vec<_>) =
        native.handled.into_iter().partition(|p| literal(p));
    rescanned.extend(all_dockers.into_iter().filter(|p| !handled.contains(p)));
    let mut findings = native.findings;
    findings.retain(|f| f.file.as_ref().is_none_or(|file| !rescanned.contains(file)));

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
    report.findings.extend(findings);
    fallback(ctx, report, &skip, needs_review)
}

fn fallback(ctx: &Context, report: &mut Report, skip: &[String], manifests: bool) -> Result<()> {
    let mut crashed = Vec::new();
    let config = isolate(ctx, skip).map(|(rows, files)| {
        report.findings.extend(rows);
        if !skip.is_empty() || !files.is_empty() {
            report.findings.sort_by(|a, b| a.file.cmp(&b.file));
        }
        crashed = files;
    });
    let reviewed = if manifests {
        review(ctx, report)
    } else {
        Ok(())
    };
    let config = config.and_then(|()| {
        if crashed.is_empty() {
            return Ok(());
        }
        report
            .configuration_issues
            .extend(crashed.into_iter().map(|file| ConfigurationIssue {
                file,
                code: IssueCode::UnevaluatedConfigurationFile,
                line: None,
            }));
        Err(crate::report::Skipped(crate::Reason::ExtractionFailed).into())
    });
    match reviewed {
        Err(error) if !error.is::<crate::report::Skipped>() => Err(error),
        reviewed => config.and(reviewed),
    }
}

/// Trivy can panic on a single input (0.77 dereferences the missing `state` of a Google DNS zone's
/// `dnssec_config`), which would lose the whole scan. Bisect for the files it crashes on and skip
/// them, so the other files keep their results; the caller reports the skipped files.
/// ponytail: bisects only while the skip list stays within the 128 KiB argument bound, so a crash
/// in a tree with thousands of configuration files still fails the scope; skip by directory to go further.
fn isolate(ctx: &Context, skip: &[String]) -> Result<(Vec<Finding>, Vec<String>)> {
    let crash = match config_once(ctx, skip)? {
        Ok(rows) => return Ok((rows, Vec::new())),
        Err(crash) => crash,
    };
    let root = Path::new(&ctx.input);
    let Ok(mut files) = configuration_files(root) else {
        return Err(crash);
    };
    files.retain(|f| !skip.contains(&format!("{}/{f}", ctx.input)));
    if !literal(&ctx.input) || files.iter().any(|f| !literal(f)) {
        return Err(crash);
    }
    let bytes = files
        .iter()
        .map(|f| ctx.input.len() + f.len() + 33)
        .sum::<usize>();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(ctx.cli.timeout);
    let mut bad: Vec<String> = Vec::new();
    let attempt = |extra: &[&String]| -> Result<Option<Vec<Finding>>> {
        ensure!(std::time::Instant::now() < deadline, crate::Reason::Timeout);
        let mut all = skip.to_vec();
        all.extend(extra.iter().map(|f| format!("{}/{f}", ctx.input)));
        Ok(config_once(ctx, &all)?.ok())
    };
    while bytes <= 128 * 1024 && bad.len() < 8 {
        // Files skipped while Trivy still crashed hold no culprit the search needs.
        let mut parked: Vec<&String> = Vec::new();
        let mut candidates: Vec<&String> = files.iter().filter(|f| !bad.contains(f)).collect();
        while candidates.len() > 1 {
            let rest = candidates.split_off(candidates.len() / 2);
            let extra: Vec<&String> = bad
                .iter()
                .chain(parked.iter().copied())
                .chain(candidates.iter().copied())
                .collect();
            if attempt(&extra)?.is_none() {
                parked.append(&mut candidates);
                candidates = rest;
            }
        }
        let Some(culprit) = candidates.pop() else {
            break;
        };
        bad.push(culprit.clone());
        if let Some(rows) = attempt(&bad.iter().collect::<Vec<_>>())? {
            bad.sort();
            return Ok((rows, bad));
        }
    }
    Err(crash)
}

/// Files Trivy's configuration analyzers could read, relative to `root`.
fn configuration_files(root: &Path) -> Result<Vec<String>> {
    let mut files = Vec::new();
    let mut pending = vec![root.to_owned()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let ty = entry.file_type()?;
            let path = entry.path();
            if ty.is_dir() && entry.file_name() != ".git" {
                pending.push(path);
            } else if ty.is_file() {
                let rel = path.strip_prefix(root)?.to_string_lossy().into_owned();
                let ext = rel.rsplit_once('.').map_or("", |(_, e)| e);
                if dockerfile(&rel)
                    || terraform_input(&rel)
                    || matches!(ext, "json" | "yaml" | "yml" | "template" | "tpl")
                {
                    files.push(rel);
                }
            }
        }
        ensure!(files.len() <= 100_000, crate::Reason::ResourceLimit);
    }
    files.sort();
    Ok(files)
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

/// One Trivy configuration scan. The inner error is a crash (a Go panic: exit 2, or the warm
/// helper's "crashed"), which `isolate` can work around; the outer one is any other failure.
fn config_once(ctx: &Context, skip: &[String]) -> Result<Result<Vec<Finding>, anyhow::Error>> {
    if matches!(&ctx.cli.command, crate::Mode::Run(job) if job.warm_config) {
        let v = crate::worker::config(ctx, skip)?;
        if v == "crashed" {
            return Ok(Err(crate::Reason::InternalError.into()));
        }
        return Ok(Ok(parse(ctx, &v)?));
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
    let dir = tempfile::tempdir()?;
    let (output, code) = tool::run_status(cmd.current_dir(dir.path()), ctx.cli.timeout, &[0, 2])?;
    if code == 2 {
        return Ok(Err(crate::Reason::InternalError.into()));
    }
    let v: Value = serde_json::from_reader(std::io::BufReader::new(output))?;
    Ok(Ok(parse(ctx, &v)?))
}

fn parse(ctx: &Context, v: &Value) -> Result<Vec<Finding>> {
    let mut findings = Vec::new();
    for row in results(v)? {
        // Trivy groups checks it cannot place in a file, such as a property an ARM or Terraform
        // resource omits, under an empty target; they stay findings without a file.
        let path = row["Target"].as_str();
        ensure!(path.is_some(), crate::Reason::ExtractionFailed);
        findings.extend(checks(ctx, row, "iac", path.unwrap_or_default())?);
    }
    Ok(finish(ctx, findings, &BTreeMap::new()))
}

#[test]
fn checks_without_a_file_keep_the_located_ones() {
    let mut v: Value =
        serde_json::from_str(include_str!("../../../fixtures/json/iac.json")).unwrap();
    let mut unplaced = v["Results"][0].clone();
    unplaced["Target"] = "".into();
    unplaced["Misconfigurations"]
        .as_array_mut()
        .unwrap()
        .truncate(1);
    unplaced["Misconfigurations"][0]["CauseMetadata"] = serde_json::json!({});
    v["Results"].as_array_mut().unwrap().push(unplaced);
    let f = parse(&crate::fixture(), &v).unwrap();
    assert_eq!(f.len(), 3);
    assert_eq!(
        f.iter()
            .filter(|f| f.file.is_none() && f.line.is_none())
            .count(),
        1
    );
    v["Results"][1].as_object_mut().unwrap().remove("Target");
    assert!(parse(&crate::fixture(), &v).is_err());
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
