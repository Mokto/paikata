//! 20020 `ServerSideVersionScanRule` (pscanrules 77) with `KnownVulnerabilities`.
//!
//! The data is the add-on's bundled class path resource `php-known-vulnerabilities.json`, which is
//! what ZAP loads at runtime (`KnownVulnerabilitiesUpdater` is a build-time tool).

use crate::web::jericho::Source;
use crate::web::pscan::alert::{
    AlertBuilder, CONFIDENCE_LOW, CONFIDENCE_MEDIUM, RISK_HIGH, RISK_LOW, RISK_MEDIUM,
};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use regex::Regex;
use serde::Deserialize;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashSet};
use std::sync::LazyLock;

const PREFIX: &str = "pscanrules.serversideversion.";
const PHP_HELP_URL: &str =
    "https://www.zaproxy.org/docs/desktop/addons/passive-scan-rules/php-known-vulnerabilities/";

/// `(?<![\w-])PHP/(\d{1,6}(?:\.\d{1,6}){0,2})` (`CASE_INSENSITIVE`, ASCII classes). The lookbehind
/// is checked by [`versions`]: no later match can start inside a rejected one, as its only `P`s
/// are the first and third characters.
static PHP_VERSION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[Pp][Hh][Pp]/([0-9]{1,6}(?:\.[0-9]{1,6}){0,2})").expect("PHP version pattern")
});

static PHP: LazyLock<Vec<Vulnerability>> = LazyLock::new(|| {
    load(include_str!(
        "data/server-side-version-php-known-vulnerabilities.json"
    ))
});

/// ZAP's static `ALERTED` set of site, technology and version combinations already alerted
/// on, which its session listener empties: one per scan.
#[derive(Default)]
struct Alerted(HashSet<String>);

#[derive(Deserialize)]
struct KnownVulnerabilities {
    vulnerabilities: Option<Vec<Vulnerability>>,
}

#[derive(Deserialize)]
struct Vulnerability {
    cve: Option<String>,
    severity: Option<String>,
    affected: Option<Vec<VersionRange>>,
}

#[derive(Deserialize)]
struct VersionRange {
    introduced: Option<String>,
    fixed: Option<String>,
    #[serde(default)]
    assumed: bool,
}

/// `KnownVulnerabilities.load`, dropping entries `isValid` rejects. The bundled file is fixed, so
/// a parse failure is a build error rather than ZAP's empty fallback.
fn load(json: &str) -> Vec<Vulnerability> {
    let all: KnownVulnerabilities =
        serde_json::from_str(json).expect("bundled known vulnerabilities");
    all.vulnerabilities
        .unwrap_or_default()
        .into_iter()
        .filter(|v| {
            v.cve.is_some()
                && v.affected.as_ref().is_some_and(|a| {
                    a.iter().all(|r| {
                        r.introduced.as_deref().is_some_and(is_version)
                            && r.fixed.as_deref().is_none_or(is_version)
                    })
                })
        })
        .collect()
}

/// `\d{1,18}(?:\.\d{1,18})*` fully matched.
fn is_version(v: &str) -> bool {
    v.split('.')
        .all(|c| (1..=18).contains(&c.len()) && c.bytes().all(|b| b.is_ascii_digit()))
}

/// `compareVersions`: dotted numerics, missing trailing components are zero. Both sides are
/// `isVersion` strings or header captures (at most 6 digits), so `Long.parseLong` cannot fail.
fn compare_versions(a: &str, b: &str) -> Ordering {
    let (pa, pb): (Vec<&str>, Vec<&str>) = (a.split('.').collect(), b.split('.').collect());
    let component = |p: &[&str], i: usize| p.get(i).map_or(0, |c| c.parse::<i64>().unwrap_or(0));
    (0..pa.len().max(pb.len()))
        .map(|i| component(&pa, i).cmp(&component(&pb, i)))
        .find(|o| o.is_ne())
        .unwrap_or(Ordering::Equal)
}

impl VersionRange {
    fn contains(&self, version: &str) -> bool {
        let introduced = self.introduced.as_deref().unwrap_or_default();
        compare_versions(version, introduced).is_ge()
            && self
                .fixed
                .as_deref()
                .is_none_or(|f| compare_versions(version, f).is_lt())
    }
}

/// `Severity`, most severe first: (key, risk).
const SEVERITIES: [(&str, i32); 4] = [
    ("critical", RISK_HIGH),
    ("high", RISK_HIGH),
    ("medium", RISK_MEDIUM),
    ("low", RISK_LOW),
];

impl Vulnerability {
    fn cve(&self) -> &str {
        self.cve.as_deref().unwrap_or_default()
    }

    fn matching_range(&self, version: &str) -> Option<&VersionRange> {
        self.affected.as_ref()?.iter().find(|r| r.contains(version))
    }

    /// `Severity.of`: index into [`SEVERITIES`], `LOW` when missing or not recognised.
    fn severity(&self) -> usize {
        let value = self
            .severity
            .as_deref()
            .map(|s| s.trim_matches(|c| c <= ' ').to_uppercase());
        SEVERITIES
            .iter()
            .position(|(k, _)| value.as_deref() == Some(&k.to_uppercase()))
            .unwrap_or(3)
    }
}

/// `getVulnerabilities`: the ones affecting `version`, by severity then `String.compareTo` of the
/// CVE (UTF-16 order; the CVE IDs are ASCII).
fn known_vulnerabilities(version: &str) -> Vec<&'static Vulnerability> {
    let mut found: Vec<_> = PHP
        .iter()
        .filter(|v| v.matching_range(version).is_some())
        .collect();
    found.sort_by(|a, b| {
        a.severity()
            .cmp(&b.severity())
            .then_with(|| a.cve().encode_utf16().cmp(b.cve().encode_utf16()))
    });
    found
}

/// `DetectedVersion`.
struct Detected {
    header: String,
    version: String,
    evidence: String,
}

/// `getVersions(header)`: every match in every header field, in field order.
fn versions(msg: &HttpMessage) -> Vec<Detected> {
    let mut found = Vec::new();
    for field in msg.response_header.headers() {
        for caps in PHP_VERSION.captures_iter(&field.value) {
            let m = caps.get(0).expect("match");
            let before = field.value[..m.start()].chars().next_back();
            if before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
                continue;
            }
            found.push(Detected {
                header: field.name.clone(),
                version: caps[1].to_string(),
                evidence: m.as_str().to_string(),
            });
        }
    }
    found
}

/// `STATIC_ALERT_TAGS`.
fn static_tags() -> BTreeMap<String, String> {
    [
        (
            "OWASP_2025_A03",
            "https://owasp.org/Top10/2025/A03_2025-Software_Supply_Chain_Failures/",
        ),
        (
            "OWASP_2021_A06",
            "https://owasp.org/Top10/2021/A06_2021-Vulnerable_and_Outdated_Components/",
        ),
        (
            "OWASP_2017_A09",
            "https://owasp.org/www-project-top-ten/2017/A9_2017-Using_Components_with_Known_Vulnerabilities.html",
        ),
        (
            "WSTG-v42-INFO-08",
            "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/01-Information_Gathering/08-Fingerprint_Web_Application_Framework",
        ),
        ("POLICY_API", ""),
        ("POLICY_PENTEST", ""),
        ("POLICY_QA_CICD", ""),
        ("POLICY_QA_FULL", ""),
        ("POLICY_QA_STD", ""),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

/// `CommonAlertTag.putCve` for each vulnerability.
fn tags<'a>(
    vulnerabilities: impl IntoIterator<Item = &'a Vulnerability>,
) -> BTreeMap<String, String> {
    let mut tags = static_tags();
    for v in vulnerabilities {
        tags.insert(
            v.cve().to_string(),
            format!("https://nvd.nist.gov/vuln/detail/{}", v.cve()),
        );
    }
    tags
}

fn other_info(d: &Detected, vulnerabilities: &[&Vulnerability], assumed_only: bool) -> String {
    let mut by_severity: [Vec<&str>; 4] = Default::default();
    for v in vulnerabilities {
        by_severity[v.severity()].push(v.cve());
    }
    let counts: Vec<String> = std::iter::once(vulnerabilities.len())
        .chain(by_severity.iter().map(Vec::len))
        .map(|n| n.to_string())
        .collect();
    let counts: Vec<&str> = counts.iter().map(String::as_str).collect();
    let mut other = messages::format(
        &format!("{PREFIX}otherinfo.disclosed"),
        &[
            &messages::string(&format!("{PREFIX}php.tech")),
            &d.version,
            &d.header,
        ],
    );
    other.push_str("\n\n");
    other.push_str(&messages::format(
        &format!("{PREFIX}otherinfo.counts"),
        &counts,
    ));
    if assumed_only {
        other.push_str("\n\n");
        other.push_str(&messages::string(&format!("{PREFIX}otherinfo.assumed")));
    }
    for ((key, _), cves) in SEVERITIES.iter().zip(&by_severity) {
        if !cves.is_empty() {
            other.push_str("\n\n");
            other.push_str(&messages::format(
                &format!("{PREFIX}otherinfo.severity.{key}"),
                &[&cves.join(", ")],
            ));
        }
    }
    other
}

fn build_alert(cx: &ScanContext, d: &Detected, vulnerabilities: &[&Vulnerability]) -> AlertBuilder {
    let assumed_only = vulnerabilities
        .iter()
        .all(|v| v.matching_range(&d.version).is_some_and(|r| r.assumed));
    let complete = d.version.split('.').count() >= 3;
    let reference = std::iter::once(messages::string(&format!("{PREFIX}php.refs")))
        .chain(
            vulnerabilities
                .iter()
                .map(|v| format!("{PHP_HELP_URL}#{}", v.cve().to_lowercase())),
        )
        .collect::<Vec<_>>()
        .join("\n");
    cx.new_alert()
        .set_name(messages::string(&format!("{PREFIX}php.name")))
        .set_alert_ref("20020-1")
        .set_risk(SEVERITIES[vulnerabilities[0].severity()].1)
        .set_confidence(if assumed_only || !complete {
            CONFIDENCE_LOW
        } else {
            CONFIDENCE_MEDIUM
        })
        .set_description(messages::string(&format!("{PREFIX}desc")))
        .set_other_info(other_info(d, vulnerabilities, assumed_only))
        .set_solution(messages::string(&format!("{PREFIX}php.soln")))
        .set_reference(reference)
        .set_tags(Some(tags(vulnerabilities.iter().copied())))
        .set_evidence(d.evidence.clone())
        .set_cwe_id(1395)
        .set_wasc_id(13)
}

#[derive(Default)]
pub struct ServerSideVersion;

impl PassiveScanRule for ServerSideVersion {
    fn plugin_id(&self) -> i32 {
        20020
    }

    fn name(&self) -> String {
        messages::string(&format!("{PREFIX}name"))
    }

    /// `getAlertTags()`: the static tags plus every known CVE.
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        Some(tags(PHP.iter()))
    }

    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
        _source: &Source,
    ) -> Result<(), RuleError> {
        let detected = versions(msg);
        if detected.is_empty() {
            return Ok(());
        }
        let header = &msg.request_header;
        let site = format!(
            "{}://{}:{}",
            if header.is_secure() { "https" } else { "http" },
            header.host_name().unwrap_or("null"),
            header.host_port()
        );
        for d in &detected {
            if !cx.tech_includes("PHP") {
                continue;
            }
            let key = format!("{site}|PHP|{}", d.version);
            if cx.state::<Alerted>().0.contains(&key) {
                continue;
            }
            let vulnerabilities = known_vulnerabilities(&d.version);
            if !vulnerabilities.is_empty() && cx.state::<Alerted>().0.insert(key) {
                cx.raise(build_alert(cx, d, &vulnerabilities))?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_data_loads_whole() {
        let raw: serde_json::Value = serde_json::from_str(include_str!(
            "data/server-side-version-php-known-vulnerabilities.json"
        ))
        .expect("json");
        assert_eq!(
            PHP.len(),
            raw["vulnerabilities"].as_array().map_or(0, Vec::len)
        );
        assert_eq!(PHP.len(), 63);
    }

    #[test]
    fn version_comparison() {
        assert!(compare_versions("8.1", "8.1.0").is_eq());
        assert!(compare_versions("8.1.29", "8.1.3").is_gt());
        assert!(compare_versions("8", "8.0.1").is_lt());
        assert!(compare_versions("08.01", "8.1").is_eq());
        assert!(!is_version("8..1") && !is_version("") && is_version("0"));
    }
}
