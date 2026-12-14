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

#[derive(Default, Serialize)]
pub struct Finding {
    pub fingerprint: String,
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

    fn package_guidance(&self, image: bool) -> String {
        use crate::dependency::Kind;
        let mut advice = match &self.dependency {
            Some(dep) if dep.kind == Kind::Transitive => match dep.path.first() {
                Some(parent) => format!("Update {parent} or its constraints. Check other dependency paths too."),
                None => "Check which direct dependencies pull in this package and update their constraints.".into(),
            },
            Some(dep) if dep.kind == Kind::Direct =>
                "Update the manifest and refresh the lockfile.".into(),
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
          "properties":{"scope":self.scope,"severity":self.severity,"epss":self.epss,"kev":self.kev,
                        "remediation":self.remediation}});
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
        result
    }
}

#[derive(Serialize)]
pub struct Report {
    pub schema_version: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<crate::runner::Source>,
    pub findings: Vec<Finding>,
    pub failed_scopes: Vec<String>,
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
            findings: vec![],
            failed_scopes: vec![],
            deployments: BTreeMap::new(),
            pod_security: None,
            cloud: None,
        }
    }
    pub fn write(&self, out: &Path) -> Result<()> {
        let mut properties = json!({"failed_scopes":self.failed_scopes});
        if !self.deployments.is_empty() {
            properties["deployments"] = serde_json::to_value(&self.deployments)?;
        }
        if let Some(summary) = &self.pod_security {
            properties["pod_security"] = serde_json::to_value(summary)?;
        }
        if let Some(summary) = &self.cloud {
            properties["cloud"] = serde_json::to_value(summary)?;
        }
        let sarif = Sarif {
            schema: "https://json.schemastore.org/sarif-2.1.0.json",
            version: "2.1.0",
            runs: [Run {
                tool: json!({"driver":{"name":"wip-sec","version":env!("CARGO_PKG_VERSION")}}),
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
    ensure!(!s.is_empty(), "missing required string");
    Ok(s)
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
    assert_eq!(
        make(1).sarif()["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "src/%C3%A9%20%23.rs"
    );
}
