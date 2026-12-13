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
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, clap::ValueEnum,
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

    fn sarif(&self) -> Value {
        let level = match self.severity {
            Severity::Unknown | Severity::Low => "note",
            Severity::Medium => "warning",
            _ => "error",
        };
        let mut result = json!({"ruleId":format!("{}/{}",self.tool,self.rule_id),"level":level,
          "message":{"text":format!("{}: {}", self.title,self.detail)},
          "partialFingerprints":{"wipSec/v1":self.fingerprint},
          "properties":{"scope":self.scope,"severity":self.severity,"epss":self.epss,"kev":self.kev}});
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
