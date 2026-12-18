use anyhow::{Result, ensure};
use serde::{Serialize, Serializer};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{BufWriter, Write},
    path::Path,
};

#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Serialize,
    serde::Deserialize,
    clap::ValueEnum,
)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    #[default]
    Unknown,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn parse(s: &Value) -> Self {
        match s.as_str().unwrap_or_default() {
            "LOW" | "INFO" => Self::Low,
            "MEDIUM" | "WARNING" => Self::Medium,
            "HIGH" | "ERROR" => Self::High,
            "CRITICAL" => Self::Critical,
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    Timeout,
    ResourceLimit,
    MissingAdvisoryData,
    OfflineLookupDisabled,
    UnresolvedPythonVersion,
    UnresolvedDependency,
    UnsupportedInput,
    ExtractionFailed,
    ToolUnavailable,
    InternalError,
}

impl Reason {
    pub fn classify(error: &anyhow::Error) -> Self {
        if let Some(reason) = error.downcast_ref::<Self>() {
            return *reason;
        }
        if let Some(Skipped(reason)) = error.downcast_ref::<Skipped>() {
            return *reason;
        }
        if let Some(io) = error.downcast_ref::<std::io::Error>() {
            match io.raw_os_error() {
                Some(
                    libc::ENOMEM
                    | libc::ENOSPC
                    | libc::EMFILE
                    | libc::ENFILE
                    | libc::EFBIG
                    | libc::EDQUOT,
                ) => return Self::ResourceLimit,
                Some(libc::ETIMEDOUT) => return Self::Timeout,
                _ => {}
            }
        }
        if error.is::<serde_json::Error>() || error.is::<std::str::Utf8Error>() {
            return Self::ExtractionFailed;
        }
        Self::InternalError
    }

    fn message(self) -> &'static str {
        match self {
            Self::Timeout => {
                "The analysis timed out. Check worker load or increase the scan timeout."
            }
            Self::ResourceLimit => {
                "A resource limit was reached. Check input size and worker memory, disk and file limits."
            }
            Self::MissingAdvisoryData => {
                "Required advisory data was unavailable. Refresh the advisory snapshot and verify its mount and ecosystem coverage."
            }
            Self::OfflineLookupDisabled => {
                "A required lookup is disabled offline. Run this check with approved feed access."
            }
            Self::UnresolvedPythonVersion => {
                "A Python dependency has no resolved version. Supply exact pins or a lockfile and rescan the source."
            }
            Self::UnresolvedDependency => {
                "A dependency declaration could not be resolved offline. Supply a supported lockfile or exact registry pins."
            }
            Self::UnsupportedInput => "Check the supported formats, ecosystems and versions.",
            Self::ExtractionFailed => {
                "The scanner could not fully read or parse the input or results. Check input validity and scanner versions."
            }
            Self::ToolUnavailable => {
                "A required executable could not be started. Verify the scanner installation and permissions."
            }
            Self::InternalError => {
                "The analysis failed unexpectedly. Retry with a healthy worker and check the scanner installation."
            }
        }
    }
}

impl std::fmt::Display for Reason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}
impl std::error::Error for Reason {}

/// An incomplete result whose every gap is a file named in `configuration_issues`.
#[derive(Debug)]
pub struct Skipped(pub Reason);

impl std::fmt::Display for Skipped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}
impl std::error::Error for Skipped {}

#[derive(Serialize)]
pub struct Diagnostic {
    scope: String,
    code: Reason,
    message: &'static str,
}

#[derive(Clone, Serialize, PartialEq, Eq)]
pub struct Source {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    pub tool: String,
    pub rule_id: String,
    pub severity: Severity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fixed_version: Option<String>,
}

#[derive(Clone, Default, Serialize)]
pub struct Finding {
    pub fingerprint: String,
    pub issue_id: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<Source>,
    #[serde(skip)]
    pub package_type: Option<String>,
    #[serde(skip)]
    pub license_file_only: bool,
    pub scope: String,
    pub title: String,
    pub severity: Severity,
    pub detail: String,
    pub remediation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dependency: Option<crate::dependency::Dependency>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reachability: Option<Box<crate::reachability::Evidence>>,
    #[serde(skip)]
    pub ecosystem: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upgrade: Option<crate::upgrade::Upgrade>,
    pub tool: String,
    pub rule_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installed_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fixed_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub epss: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kev: Option<bool>,
}

impl Finding {
    pub fn identify(mut self, discriminator: &str) -> Self {
        let identity = (
            &self.scope,
            &self.rule_id,
            &self.package,
            &self.file,
            discriminator,
        );
        self.fingerprint = format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&identity).unwrap())
        );
        self
    }

    pub fn issue(&self) -> String {
        let kind = self.scope.split(':').next().unwrap();
        let package = self.package.as_deref();
        let version = self.installed_version.as_deref();
        let data = match kind {
            "deps" | "image" | "malware" => {
                let category = if kind == "malware" {
                    "malware"
                } else {
                    "vulnerability"
                };
                let coordinate = crate::scanners::osv::Package::identity(self);
                let advisory = crate::scanners::osv::advisory(&self.rule_id, &self.ids);
                json!([category, coordinate, advisory])
            }
            "license" => json!([
                kind,
                self.rule_id,
                package.filter(|_| !self.license_file_only)
            ]),
            "eol" => json!([kind, package, version]),
            "secrets" | "history" => json!(["credential", self.tool, self.rule_id]),
            _ => json!([kind, self.tool, self.rule_id]),
        };
        format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&("paikata/issue/v1", data)).unwrap())
        )
    }

    fn package_guidance(&self, image: bool) -> String {
        use crate::dependency::Kind;
        let blockers = self
            .upgrade
            .as_ref()
            .and_then(|u| u.blocking_parents.as_deref());
        let mut advice = match &self.dependency {
            Some(dep) if dep.kind == Kind::Transitive => match (blockers, dep.path.first()) {
                (Some([]), _) => "All locked parent ranges accept this candidate. Refresh the lockfile.".into(),
                (Some(parents), _) => format!("Blocked by {}. Upgrade these parents or the dependencies that bring them in, then refresh the lockfile.", parents.join(", ")),
                (None, Some(parent)) => format!("Update {parent} or its constraints. Check other dependency paths too."),
                (None, None) => "Check which direct dependencies pull in this package and update their constraints.".into(),
            },
            Some(dep) if dep.kind == Kind::Direct => match self.upgrade.as_ref().and_then(|u| u.manifest_compatibility) {
                Some(compatibility @ (crate::upgrade::Compatibility::InRange | crate::upgrade::Compatibility::ManifestChangeRequired))
                    if blockers.is_some_and(|parents| !parents.is_empty()) =>
                {
                    let parents = blockers.unwrap_or_default().join(", ");
                    let declared = if compatibility == crate::upgrade::Compatibility::InRange {
                        "The declared range accepts this candidate"
                    } else {
                        "Change the declared range to allow this candidate"
                    };
                    format!("{declared}, but {parents} also use this installation and exclude it, so the lockfile would keep the current version for them. Upgrade them too, then refresh the lockfile.")
                }
                Some(crate::upgrade::Compatibility::InRange) =>
                    "The declared range accepts this candidate. Refresh the lockfile.".into(),
                Some(crate::upgrade::Compatibility::ManifestChangeRequired) =>
                    "Change the declared range to allow this candidate and refresh the lockfile.".into(),
                _ if matches!(self.ecosystem, Some("npm" | "composer" | "cargo" | "gem")) && self.upgrade.is_some() =>
                    "Check the declared range and refresh the lockfile.".into(),
                _ => "Update the manifest and refresh the lockfile.".into(),
            },
            _ if image => "Update the layer or base image supplying this package.".into(),
            _ => "Trace this package to its manifest and update the dependency that supplies it.".into(),
        };
        if let Some(upgrade) = &self.upgrade {
            advice.push_str(&format!(
                " Candidate: {} {}. No matches on package recheck. Verify release availability and compatibility.",
                self.package.as_deref().unwrap_or_default(), upgrade.version
            ));
        } else if let Some(fixes) = self
            .fixed_version
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            advice.push_str(&format!(
                " Reported fixes for this advisory only: {fixes}. Check other advisories before upgrading."
            ));
        } else {
            advice.push_str(
                " No fixed version was reported. Check upstream mitigations or replace the package."
            );
        }
        advice.push_str(if image {
            " Rebuild and rescan before redeploying."
        } else {
            " Test and rescan."
        });
        advice
    }

    pub fn remediate(&mut self) {
        let scope = self.scope.split(':').next().unwrap_or_default();
        self.remediation = match scope {
            "deps" | "image" => self.package_guidance(scope == "image"),
            "malware" => "Remove the package and review the dependency chain. If it ran, isolate affected builds and rotate exposed credentials before rebuilding from trusted inputs.".into(),
            "license" => "Check licence compatibility and include required notices before distribution.".into(),
            "eol" => "Move to a supported release, test the migration and rescan the rebuilt artifact.".into(),
            "web" => match self.rule_id.as_str() {
                "10020-1" => "Set a Content-Security-Policy frame-ancestors directive and verify legitimate embeds.".into(),
                "10038-1" => "Define a Content Security Policy, test it in report-only mode and enforce it after review.".into(),
                _ => format!("Review the ZAP guidance at {} and repeat the passive check after the change.", self.detail),
            },
            "iac" | "k8s" | "rbac" if self.detail == self.rule_id =>
                "Review the Trivy check for this resource, update the configuration and rescan.".into(),
            _ => self.detail.clone(),
        };
    }

    fn sarif(&self) -> Value {
        let level = match self.severity {
            Severity::Unknown | Severity::Low => "note",
            Severity::Medium => "warning",
            _ => "error",
        };
        let mut message = format!("{}: {}", self.title, self.detail);
        if self.remediation != self.detail && !self.remediation.is_empty() {
            message.push(' ');
            message.push_str(&self.remediation);
        }
        let mut result = json!({"ruleId":format!("{}/{}",self.tool,self.rule_id),"level":level,
          "message":{"text":message},
          "partialFingerprints":{"wipSec/v1":self.fingerprint},
          "properties":{"scope":self.scope,"issue_id":self.issue_id,"severity":self.severity,"epss":self.epss,"kev":self.kev,
                        "remediation":self.remediation}});
        if !self.sources.is_empty() {
            result["properties"]["sources"] = json!(self.sources);
        }
        if !self.ids.is_empty() {
            result["properties"]["ids"] = json!(self.ids);
        }
        if let Some(dep) = &self.dependency {
            result["properties"]["dependency"] = json!(dep);
        }
        if let Some(evidence) = &self.reachability {
            result["properties"]["reachability"] = json!(evidence);
        }
        if let Some(upgrade) = &self.upgrade {
            result["properties"]["upgrade"] = json!(upgrade);
        }
        if let Some(path) = &self.file {
            use std::fmt::Write;
            let mut uri = String::with_capacity(path.len());
            for b in path.bytes() {
                if b.is_ascii_alphanumeric() || b"-._/~".contains(&b) {
                    uri.push(char::from(b));
                } else {
                    write!(uri, "%{b:02X}").unwrap();
                }
            }
            result["locations"] = json!([{"physicalLocation":{"artifactLocation":{"uri":uri},
                "region":{"startLine":self.line.unwrap_or(1).max(1)}}}]);
        }
        // Mago enables serde_json's preserve_order transitively; keep the original sorted SARIF.
        result.sort_all_objects();
        result
    }
}

/// History covers only the commits added since `base`; earlier findings are the platform's to carry.
#[derive(Serialize)]
pub struct HistoryRange {
    pub base: String,
}

#[derive(Serialize)]
pub struct Report {
    pub schema_version: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<crate::runner::Source>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changes: Option<crate::runner::Changes>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub history: Option<HistoryRange>,
    pub findings: Vec<Finding>,
    pub failed_scopes: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub skipped_scopes: Vec<String>,
    pub diagnostics: Vec<Diagnostic>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub configuration_issues: Vec<crate::scanners::trivy::ConfigurationIssue>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub deployments: BTreeMap<String, BTreeSet<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pod_security: Option<crate::psa::Summary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cloud: Option<crate::cloud::Summary>,
}

#[derive(Serialize)]
struct Sarif<'a> {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: [Run<'a>; 1],
}

#[derive(Serialize)]
struct Run<'a> {
    tool: Value,
    properties: Value,
    #[serde(serialize_with = "sarif_results")]
    results: &'a [Finding],
}

fn sarif_results<S: Serializer>(rows: &[Finding], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(rows.iter().map(Finding::sarif))
}

impl Report {
    pub fn new() -> Self {
        Self {
            schema_version: 1,
            source: None,
            changes: None,
            history: None,
            findings: vec![],
            failed_scopes: vec![],
            skipped_scopes: vec![],
            diagnostics: vec![],
            configuration_issues: vec![],
            deployments: BTreeMap::new(),
            pod_security: None,
            cloud: None,
        }
    }
    pub fn fail(&mut self, scope: String, code: Reason) {
        self.skipped_scopes.retain(|s| *s != scope);
        self.add(scope, code, false);
    }

    /// Fails a scope whose only gaps are files named in `configuration_issues`. A scope that
    /// also has another failure stays out of `skipped_scopes`.
    pub fn skip(&mut self, scope: String, code: Reason) {
        self.add(scope, code, true);
    }

    pub fn record(&mut self, scope: String, error: &anyhow::Error) {
        if error.is::<Skipped>() {
            self.skip(scope, Reason::classify(error));
        } else {
            self.fail(scope, Reason::classify(error));
        }
    }

    fn add(&mut self, scope: String, code: Reason, skipped: bool) {
        if !self.failed_scopes.contains(&scope) {
            self.failed_scopes.push(scope.clone());
            if skipped {
                self.skipped_scopes.push(scope.clone());
            }
        } else if self
            .diagnostics
            .iter()
            .any(|d| d.scope == scope && d.code == code)
        {
            return;
        }
        let message = if code == Reason::UnsupportedInput && scope.starts_with("history:") {
            "History checks require a full, non-shallow Git checkout."
        } else {
            code.message()
        };
        self.diagnostics.push(Diagnostic {
            scope,
            code,
            message,
        });
    }

    pub fn write(&self, out: &Path) -> Result<()> {
        let mut properties =
            json!({"failed_scopes":self.failed_scopes, "diagnostics":self.diagnostics});
        if !self.skipped_scopes.is_empty() {
            properties["skipped_scopes"] = serde_json::to_value(&self.skipped_scopes)?;
        }
        if let Some(changes) = &self.changes {
            properties["changes"] = serde_json::to_value(changes)?;
        }
        if let Some(history) = &self.history {
            properties["history"] = serde_json::to_value(history)?;
        }
        if !self.configuration_issues.is_empty() {
            properties["configuration_issues"] = serde_json::to_value(&self.configuration_issues)?;
        }
        if !self.deployments.is_empty() {
            properties["deployments"] = serde_json::to_value(&self.deployments)?;
        }
        if let Some(summary) = &self.pod_security {
            properties["pod_security"] = serde_json::to_value(summary)?;
        }
        if let Some(summary) = &self.cloud {
            properties["cloud"] = serde_json::to_value(summary)?;
        }
        properties.sort_all_objects();
        let sarif = Sarif {
            schema: "https://json.schemastore.org/sarif-2.1.0.json",
            version: "2.1.0",
            runs: [Run {
                tool: json!({"driver":{"name":"paikata","version":env!("CARGO_PKG_VERSION")}}),
                properties,
                results: &self.findings,
            }],
        };
        write_json(&out.join("findings.sarif"), &sarif)?;
        write_json(&out.join("findings.json"), self)
    }
}

pub fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let mut tmp = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
    {
        let mut writer = BufWriter::new(&mut tmp);
        serde_json::to_writer_pretty(&mut writer, value)?;
        writer.flush()?;
    }
    tmp.persist(path)?;
    Ok(())
}

pub fn required<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    let s = v[key].as_str().unwrap_or_default();
    ensure!(!s.is_empty(), Reason::ExtractionFailed);
    Ok(s)
}

#[test]
fn skipped_scopes_exclude_other_failures() {
    let mut report = Report::new();
    report.skip("deps:x".into(), Reason::UnresolvedDependency);
    report.skip("sast:x".into(), Reason::ExtractionFailed);
    report.fail("sast:x".into(), Reason::Timeout);
    report.fail("iac:x".into(), Reason::InternalError);
    report.skip("iac:x".into(), Reason::ExtractionFailed);
    report.record("eol:x".into(), &Skipped(Reason::ExtractionFailed).into());
    assert_eq!(report.failed_scopes, ["deps:x", "sast:x", "iac:x", "eol:x"]);
    assert_eq!(report.skipped_scopes, ["deps:x", "eol:x"]);
    assert_eq!(report.diagnostics.len(), 6);
}

#[test]
fn issue_keys_separate_rules_products_versions_and_policy_levels() {
    let make = |scope: &str, rule: &str, package: &str, version: &str| {
        Finding {
            scope: format!("{scope}:target"),
            rule_id: rule.into(),
            package: Some(package.into()),
            installed_version: Some(version.into()),
            ..Default::default()
        }
        .issue()
    };
    assert_eq!(
        make("secrets", "token", "", ""),
        make("history", "token", "", "")
    );
    assert_ne!(
        make("eol", "end-of-life", "python", "3.7"),
        make("eol", "end-of-life", "python", "3.8")
    );
    assert_ne!(
        make("license", "license/MIT", "one", ""),
        make("license", "license/MIT", "two", "")
    );
    assert_ne!(
        make("psa-baseline-v1.34", "check", "", ""),
        make("psa-restricted-v1.34", "check", "", "")
    );
}

#[test]
fn identity_does_not_depend_on_line_or_wording() {
    let make = |n| {
        Finding {
            scope: "sast:repo".into(),
            rule_id: "abc".into(),
            file: Some("src/é #.rs".into()),
            line: Some(n),
            title: n.to_string(),
            ..Default::default()
        }
        .identify("")
    };
    assert_eq!(make(1).fingerprint, make(10).fingerprint);
    let mut moved = make(10);
    moved.scope = "sast:another".into();
    moved.file = Some("moved.rs".into());
    moved.severity = Severity::Critical;
    moved.detail = "new description".into();
    moved.remediation = "new fix".into();
    let moved = moved.identify("2");
    assert_ne!(make(1).fingerprint, moved.fingerprint);
    assert_eq!(make(1).issue(), moved.issue());
    let mut different = moved;
    different.rule_id = "other".into();
    assert_ne!(make(1).issue(), different.issue());
    let result = make(1).sarif();
    let mut sorted = result.clone();
    sorted.sort_all_objects();
    assert_eq!(result.to_string(), sorted.to_string());
    assert_eq!(
        make(1).sarif()["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "src/%C3%A9%20%23.rs"
    );
}
