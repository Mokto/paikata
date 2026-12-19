use anyhow::{Result, ensure};
use serde::{
    Serialize, Serializer,
    ser::{SerializeMap, SerializeSeq},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    fmt::Arguments,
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

    fn write_sarif_result<S: SerializeSeq>(&self, results: &mut S) -> Result<(), S::Error> {
        let level = match self.severity {
            Severity::Unknown | Severity::Low => "note",
            Severity::Medium => "warning",
            _ => "error",
        };
        let text = if self.remediation != self.detail && !self.remediation.is_empty() {
            format_args!("{}: {} {}", self.title, self.detail, self.remediation)
        } else {
            format_args!("{}: {}", self.title, self.detail)
        };
        let locations = self.file.as_deref().map(|path| {
            [Location {
                physical_location: PhysicalLocation {
                    artifact_location: ArtifactLocation {
                        uri: artifact_uri(path),
                    },
                    region: Region {
                        start_line: self.line.unwrap_or(1).max(1),
                    },
                },
            }]
        });
        results.serialize_element(&SarifResult {
            level,
            locations,
            message: Message { text },
            partial_fingerprints: Fingerprints {
                fingerprint: &self.fingerprint,
            },
            properties: self,
            rule_id: format_args!("{}/{}", self.tool, self.rule_id),
        })
    }

    fn sarif_properties<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        if let Some(dep) = &self.dependency {
            map.serialize_entry("dependency", &SarifDetail(dep))?;
        }
        map.serialize_entry("epss", &self.epss)?;
        if !self.ids.is_empty() {
            map.serialize_entry("ids", &self.ids)?;
        }
        map.serialize_entry("issue_id", &self.issue_id)?;
        map.serialize_entry("kev", &self.kev)?;
        if let Some(evidence) = &self.reachability {
            map.serialize_entry("reachability", &Sorted(evidence))?;
        }
        map.serialize_entry("remediation", &self.remediation)?;
        map.serialize_entry("scope", &self.scope)?;
        map.serialize_entry("severity", &self.severity)?;
        if !self.sources.is_empty() {
            map.serialize_entry("sources", &SarifDetail(self.sources.as_slice()))?;
        }
        if let Some(upgrade) = &self.upgrade {
            map.serialize_entry("upgrade", &SarifDetail(upgrade))?;
        }
        map.end()
    }
}

// SARIF keys are lexicographic even where the JSON report uses declaration order.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult<'a> {
    level: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    locations: Option<[Location<'a>; 1]>,
    message: Message<'a>,
    partial_fingerprints: Fingerprints<'a>,
    #[serde(serialize_with = "Finding::sarif_properties")]
    properties: &'a Finding,
    rule_id: Arguments<'a>,
}

#[derive(Serialize)]
struct Message<'a> {
    text: Arguments<'a>,
}

#[derive(Serialize)]
struct Fingerprints<'a> {
    #[serde(rename = "wipSec/v1")]
    fingerprint: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Location<'a> {
    physical_location: PhysicalLocation<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PhysicalLocation<'a> {
    artifact_location: ArtifactLocation<'a>,
    region: Region,
}

#[derive(Serialize)]
struct ArtifactLocation<'a> {
    uri: Cow<'a, str>,
}

fn artifact_uri(path: &str) -> Cow<'_, str> {
    let safe = |b: u8| b.is_ascii_alphanumeric() || b"-._/~".contains(&b);
    let Some(start) = path.bytes().position(|b| !safe(b)) else {
        return Cow::Borrowed(path);
    };
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut uri = String::with_capacity(path.len() + 8);
    uri.push_str(&path[..start]);
    for b in path[start..].bytes() {
        if safe(b) {
            uri.push(char::from(b));
        } else {
            uri.push('%');
            uri.push(char::from(HEX[usize::from(b >> 4)]));
            uri.push(char::from(HEX[usize::from(b & 15)]));
        }
    }
    Cow::Owned(uri)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Region {
    start_line: u64,
}

struct SarifDetail<T>(T);

impl Serialize for SarifDetail<&crate::dependency::Dependency> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let crate::dependency::Dependency {
            declared,
            kind,
            path,
        } = self.0;
        let mut map = serializer.serialize_map(None)?;
        if *declared {
            map.serialize_entry("declared", declared)?;
        }
        map.serialize_entry("kind", kind)?;
        if !path.is_empty() {
            map.serialize_entry("path", path)?;
        }
        map.end()
    }
}

impl Serialize for SarifDetail<&[Source]> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(SarifDetail))
    }
}

impl Serialize for SarifDetail<&Source> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let Source {
            fingerprint,
            fixed_version,
            rule_id,
            severity,
            tool,
        } = self.0;
        let mut map = serializer.serialize_map(None)?;
        if let Some(value) = fingerprint {
            map.serialize_entry("fingerprint", value)?;
        }
        if let Some(value) = fixed_version {
            map.serialize_entry("fixed_version", value)?;
        }
        map.serialize_entry("rule_id", rule_id)?;
        map.serialize_entry("severity", severity)?;
        map.serialize_entry("tool", tool)?;
        map.end()
    }
}

impl Serialize for SarifDetail<&crate::upgrade::Upgrade> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let crate::upgrade::Upgrade {
            advisories,
            blocking_parents,
            manifest_compatibility,
            version,
        } = self.0;
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("advisories", advisories)?;
        if let Some(value) = blocking_parents {
            map.serialize_entry("blocking_parents", value)?;
        }
        if let Some(value) = manifest_compatibility {
            map.serialize_entry("manifest_compatibility", value)?;
        }
        map.serialize_entry("version", version)?;
        map.end()
    }
}

struct Sorted<T>(T);

impl<T: Serialize> Serialize for Sorted<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut value = serde_json::to_value(&self.0).map_err(serde::ser::Error::custom)?;
        value.sort_all_objects();
        value.serialize(serializer)
    }
}

struct SortedRows<'a, T>(&'a [T]);

impl<T: Serialize> Serialize for SortedRows<'_, T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(Sorted))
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
    #[serde(serialize_with = "Report::sarif_properties")]
    properties: &'a Report,
    #[serde(serialize_with = "sarif_results")]
    results: &'a [Finding],
}

fn sarif_results<S: Serializer>(rows: &[Finding], serializer: S) -> Result<S::Ok, S::Error> {
    let mut results = serializer.serialize_seq(Some(rows.len()))?;
    for row in rows {
        row.write_sarif_result(&mut results)?;
    }
    results.end()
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

    fn sarif_properties<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        if let Some(changes) = &self.changes {
            map.serialize_entry("changes", &Sorted(changes))?;
        }
        if let Some(summary) = &self.cloud {
            map.serialize_entry("cloud", &Sorted(summary))?;
        }
        if !self.configuration_issues.is_empty() {
            map.serialize_entry(
                "configuration_issues",
                &SortedRows(&self.configuration_issues),
            )?;
        }
        if !self.deployments.is_empty() {
            map.serialize_entry("deployments", &self.deployments)?;
        }
        map.serialize_entry("diagnostics", &SortedRows(&self.diagnostics))?;
        map.serialize_entry("failed_scopes", &self.failed_scopes)?;
        if let Some(history) = &self.history {
            map.serialize_entry("history", history)?;
        }
        if let Some(summary) = &self.pod_security {
            map.serialize_entry("pod_security", &Sorted(summary))?;
        }
        if !self.skipped_scopes.is_empty() {
            map.serialize_entry("skipped_scopes", &self.skipped_scopes)?;
        }
        map.end()
    }

    pub fn write(&self, out: &Path) -> Result<()> {
        let sarif = Sarif {
            schema: "https://json.schemastore.org/sarif-2.1.0.json",
            version: "2.1.0",
            runs: [Run {
                tool: json!({"driver":{"name":"paikata","version":env!("CARGO_PKG_VERSION")}}),
                properties: self,
                results: &self.findings,
            }],
        };
        let (sarif, json) = std::thread::scope(|scope| -> Result<_> {
            let json = || stage_json(out, self);
            let pending = if self.findings.len() + self.deployments.len() >= 1024
                && crate::tool::parallelism() > 1
            {
                std::thread::Builder::new().spawn_scoped(scope, json).ok()
            } else {
                None
            };
            let sarif = stage_json(out, &sarif)?;
            let json = match pending {
                Some(handle) => handle.join().unwrap()?,
                None => json()?,
            };
            Ok((sarif, json))
        })?;
        sarif.persist(out.join("findings.sarif"))?;
        json.persist(out.join("findings.json"))?;
        Ok(())
    }
}

// Batch the optional comma, newline and two spaces per level into one write.
struct ReportFormat {
    prefix: Vec<u8>,
    empty: bool,
}

impl ReportFormat {
    fn open(&mut self, w: &mut (impl Write + ?Sized), token: u8) -> std::io::Result<()> {
        self.prefix.extend_from_slice(b"  ");
        self.empty = true;
        w.write_all(&[token])
    }

    fn close(&mut self, w: &mut (impl Write + ?Sized), token: u8) -> std::io::Result<()> {
        self.prefix.truncate(self.prefix.len() - 2);
        if !self.empty {
            w.write_all(&self.prefix[1..])?;
        }
        // Even an empty child makes its parent nonempty.
        self.empty = false;
        w.write_all(&[token])
    }
}

impl serde_json::ser::Formatter for ReportFormat {
    fn begin_object<W: Write + ?Sized>(&mut self, w: &mut W) -> std::io::Result<()> {
        self.open(w, b'{')
    }

    fn end_object<W: Write + ?Sized>(&mut self, w: &mut W) -> std::io::Result<()> {
        self.close(w, b'}')
    }

    fn begin_array<W: Write + ?Sized>(&mut self, w: &mut W) -> std::io::Result<()> {
        self.open(w, b'[')
    }

    fn end_array<W: Write + ?Sized>(&mut self, w: &mut W) -> std::io::Result<()> {
        self.close(w, b']')
    }

    fn begin_array_value<W: Write + ?Sized>(
        &mut self,
        w: &mut W,
        first: bool,
    ) -> std::io::Result<()> {
        self.empty = false;
        w.write_all(&self.prefix[usize::from(first)..])
    }

    fn begin_object_key<W: Write + ?Sized>(
        &mut self,
        w: &mut W,
        first: bool,
    ) -> std::io::Result<()> {
        self.begin_array_value(w, first)
    }

    fn begin_object_value<W: Write + ?Sized>(&mut self, w: &mut W) -> std::io::Result<()> {
        w.write_all(b": ")
    }
}

fn stage_json(dir: &Path, value: &impl Serialize) -> Result<tempfile::NamedTempFile> {
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    {
        let mut writer = BufWriter::with_capacity(64 * 1024, &mut tmp);
        let format = ReportFormat {
            prefix: b",\n".to_vec(),
            empty: true,
        };
        value.serialize(&mut serde_json::Serializer::with_formatter(
            &mut writer,
            format,
        ))?;
        writer.flush()?;
    }
    Ok(tmp)
}

pub fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    stage_json(path.parent().unwrap(), value)?.persist(path)?;
    Ok(())
}

pub fn required<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    let s = v[key].as_str().unwrap_or_default();
    ensure!(!s.is_empty(), Reason::ExtractionFailed);
    Ok(s)
}

#[cfg(test)]
fn sample_row() -> Finding {
    Finding {
        fingerprint: "a".repeat(64),
        issue_id: "b".repeat(64),
        scope: "example:repo".into(),
        tool: "example".into(),
        rule_id: "format".into(),
        severity: Severity::Medium,
        title: "Formatting".into(),
        detail: "Check the formatting.".into(),
        remediation: "Run the formatter.".into(),
        file: Some("src/é #.rs".into()),
        line: Some(0),
        ..Default::default()
    }
}

#[cfg(test)]
fn benchmark_writes(report: Report, repeats: usize) -> Result<()> {
    let out = tempfile::tempdir()?;
    let rows = report.findings.len() + report.deployments.len();
    let start = std::time::Instant::now();
    for _ in 0..repeats {
        report.write(out.path())?;
    }
    println!("{rows} rows x {repeats}: {:?}", start.elapsed());
    for name in ["findings.json", "findings.sarif"] {
        let mut hash = Sha256::new();
        std::io::copy(&mut std::fs::File::open(out.path().join(name))?, &mut hash)?;
        println!("{name} {:x}", hash.finalize());
    }
    Ok(())
}

#[test]
fn report_format_matches_serde_pretty_printing() -> Result<()> {
    let out = tempfile::tempdir()?;
    let path = out.path().join("output.json");
    let mut nested = json!({"empty": [], "other": [null, true, -2.5, {}, ["é\n\"", []]]});
    for _ in 0..32 {
        nested = json!([{}, {"nested": nested}, []]);
    }
    for value in [json!({}), json!([]), json!(false), nested] {
        write_json(&path, &value)?;
        assert_eq!(std::fs::read(&path)?, serde_json::to_vec_pretty(&value)?);
    }
    Ok(())
}

#[test]
fn large_report_stages_both_files_before_publishing_json() -> Result<()> {
    let out = tempfile::tempdir()?;
    let mut report = Report::new();
    report.findings = vec![sample_row(); 1024];
    let json = out.path().join("findings.json");
    let sarif = out.path().join("findings.sarif");
    std::fs::create_dir(&sarif)?;
    assert!(report.write(out.path()).is_err());
    assert_eq!(std::fs::read_dir(out.path())?.count(), 1);
    assert!(!json.exists());
    std::fs::remove_dir(&sarif)?;
    report.write(out.path())?;
    assert_eq!(std::fs::read(json)?, serde_json::to_vec_pretty(&report)?);
    let results: Value = serde_json::from_slice(&std::fs::read(sarif)?)?;
    assert_eq!(
        results["runs"][0]["results"].as_array().unwrap().len(),
        1024
    );
    Ok(())
}

#[test]
#[ignore = "report I/O benchmark; run in release mode"]
fn report_write_small() -> Result<()> {
    let mut report = Report::new();
    report.findings.push(sample_row());
    benchmark_writes(report, 1000)
}

#[test]
#[ignore = "report I/O benchmark; run in release mode"]
fn report_write_large() -> Result<()> {
    let mut report = Report::new();
    report.findings = vec![sample_row(); 10_000];
    for (i, row) in report.findings.iter_mut().enumerate() {
        row.line = Some(i as u64 + 1);
    }
    benchmark_writes(report, 5)
}

#[test]
#[ignore = "report I/O benchmark; run in release mode"]
fn report_write_plain_paths() -> Result<()> {
    let mut report = Report::new();
    report.findings = vec![sample_row(); 10_000];
    for (i, row) in report.findings.iter_mut().enumerate() {
        row.file = Some(format!("src/components/{i}/example-file_v2.rs"));
        row.detail = "Check \"formatting\".\nUse UTF-8.".into();
        row.remediation.clone_from(&row.detail);
    }
    benchmark_writes(report, 5)
}

#[test]
#[ignore = "report I/O benchmark; run in release mode"]
fn report_write_metadata() -> Result<()> {
    let mut report = Report::new();
    report.deployments = (0..10_000)
        .map(|i| {
            (
                format!("image-{i}"),
                BTreeSet::from([format!("service-{i}")]),
            )
        })
        .collect();
    benchmark_writes(report, 5)
}

#[cfg(test)]
fn detailed_row() -> Finding {
    let mut row = sample_row();
    row.sources.push(Source {
        fingerprint: Some("example".into()),
        tool: "tool".into(),
        rule_id: "format".into(),
        severity: Severity::Low,
        fixed_version: Some("2".into()),
    });
    row.sources.push(Source {
        fingerprint: None,
        tool: "other".into(),
        rule_id: "format-2".into(),
        severity: Severity::Medium,
        fixed_version: None,
    });
    row.ids.push("id".into());
    row.dependency = Some(crate::dependency::Dependency {
        declared: true,
        path: vec!["parent".into()],
        ..Default::default()
    });
    row.reachability = Some(Default::default());
    row.upgrade = Some(crate::upgrade::Upgrade {
        version: "2".into(),
        advisories: 1,
        manifest_compatibility: None,
        blocking_parents: Some(vec!["parent".into()]),
    });
    row
}

#[test]
#[ignore = "report I/O benchmark; run in release mode"]
fn report_write_details() -> Result<()> {
    let mut report = Report::new();
    report.findings = vec![detailed_row(); 10_000];
    benchmark_writes(report, 5)
}

#[test]
fn sarif_details_match_sorted_json_with_optional_fields() {
    let mut upgrade = detailed_row().upgrade.unwrap();
    upgrade.manifest_compatibility = Some(crate::upgrade::Compatibility::InRange);
    for parents in [None, Some(vec![])] {
        upgrade.blocking_parents = parents;
        assert_eq!(
            serde_json::to_vec(&SarifDetail(&upgrade)).unwrap(),
            serde_json::to_vec(&Sorted(&upgrade)).unwrap()
        );
    }
    let dep = crate::dependency::Dependency::default();
    assert_eq!(
        serde_json::to_vec(&SarifDetail(&dep)).unwrap(),
        serde_json::to_vec(&Sorted(&dep)).unwrap()
    );
}

#[test]
fn sarif_preserves_sorted_properties_and_locations() {
    let mut report = Report::new();
    report.skip("example:repo".into(), Reason::UnsupportedInput);
    report
        .configuration_issues
        .push(crate::scanners::trivy::ConfigurationIssue::dependency(
            "example",
            Reason::UnsupportedInput,
        ));
    report
        .deployments
        .insert("image".into(), BTreeSet::from(["b".into(), "a".into()]));
    report.findings = vec![detailed_row(), Finding::default()];
    let out = tempfile::tempdir().unwrap();
    report.write(out.path()).unwrap();
    let read = |name| {
        serde_json::from_slice::<Value>(&std::fs::read(out.path().join(name)).unwrap()).unwrap()
    };
    let sarif = read("findings.sarif");
    let json = read("findings.json");
    let run = &sarif["runs"][0];
    let mut properties = json.clone();
    properties.as_object_mut().unwrap().remove("findings");
    properties.as_object_mut().unwrap().remove("schema_version");
    properties.sort_all_objects();
    assert_eq!(run["properties"].to_string(), properties.to_string());
    let row = &run["results"][0];
    let mut expected = json!({
        "ruleId": "example/format",
        "level": "warning",
        "message": {"text": "Formatting: Check the formatting. Run the formatter."},
        "partialFingerprints": {"wipSec/v1": "a".repeat(64)},
        "properties": {"epss": null, "kev": null},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": "src/%C3%A9%20%23.rs"},
            "region": {"startLine": 1}
        }}]
    });
    for key in [
        "scope",
        "issue_id",
        "severity",
        "remediation",
        "sources",
        "ids",
        "dependency",
        "reachability",
        "upgrade",
    ] {
        expected["properties"][key] = json["findings"][0][key].clone();
    }
    expected.sort_all_objects();
    assert_eq!(row.to_string(), expected.to_string());
    let empty = &run["results"][1];
    assert!(empty.get("locations").is_none());
    assert_eq!(empty["properties"].as_object().unwrap().len(), 6);
}

#[test]
fn sarif_escapes_strings_once_and_omits_duplicate_advice() {
    assert!(matches!(artifact_uri("src/a-_.~/50.rs"), Cow::Borrowed(_)));
    let mut report = Report::new();
    for advice in ["", "line\n\"two\"", "try \\ again"] {
        let mut row = sample_row();
        row.file = Some("src/a-_.~/50%+🦀".into());
        row.tool = "t\"ool".into();
        row.rule_id = "a\\b".into();
        row.detail = "line\n\"two\"".into();
        row.remediation = advice.into();
        report.findings.push(row);
    }
    let out = tempfile::tempdir().unwrap();
    report.write(out.path()).unwrap();
    let bytes = std::fs::read(out.path().join("findings.sarif")).unwrap();
    let doc: Value = serde_json::from_slice(&bytes).unwrap();
    let rows = &doc["runs"][0]["results"];
    assert_eq!(rows[0]["ruleId"], "t\"ool/a\\b");
    assert_eq!(
        rows[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "src/a-_.~/50%25%2B%F0%9F%A6%80"
    );
    assert_eq!(rows[0]["message"]["text"], "Formatting: line\n\"two\"");
    assert_eq!(rows[1]["message"], rows[0]["message"]);
    assert_eq!(
        rows[2]["message"]["text"],
        "Formatting: line\n\"two\" try \\ again"
    );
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
}
