//! 10035 `StrictTransportSecurityScanRule`.

use crate::web::jericho::Source;
use crate::web::message::header::status;
use crate::web::message::uri::Uri;
use crate::web::pscan::alert::{
    AlertBuilder, CONFIDENCE_HIGH, RISK_INFO, RISK_LOW, eq_ignore_case,
};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{
    AlertThreshold, HttpMessage, PassiveScanRule, RuleError, ScanContext,
};
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::LazyLock;

const STS_HEADER: &str = "Strict-Transport-Security";

// java.util.regex with CASE_INSENSITIVE only: ASCII case folding, ASCII \s \d \b.
static BAD_MAX_AGE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i-u)\bmax-age\s*=\s*'*"*\s*0\s*"*'*\s*"#).expect("bad max-age pattern")
});
static MAX_AGE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i-u)\bmax-age\s*=\s*'*"*\s*\s*\d+\s*"*'*\s*"#).expect("max-age pattern")
});
static MALFORMED_MAX_AGE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i-u)['+|"+]\s*max"#).expect("malformed max-age pattern"));

#[derive(Clone, Copy)]
enum VulnType {
    Missing = 1,
    MaxAgeDisabled = 2,
    MultipleHeaders = 3,
    OnPlainResp = 4,
    MaxAgeMissing = 5,
    Meta = 6,
    MalformedMaxAge = 7,
    MalformedContent = 8,
}

impl VulnType {
    fn element(self, element: &str) -> String {
        let key = match self {
            VulnType::Missing => "",
            VulnType::MaxAgeDisabled => "max.age.",
            VulnType::MultipleHeaders => "compliance.multiple.header.",
            VulnType::OnPlainResp => "plain.resp.",
            VulnType::MaxAgeMissing => "compliance.max.age.missing.",
            VulnType::Meta => "compliance.meta.",
            VulnType::MalformedMaxAge => "compliance.max.age.malformed.",
            VulnType::MalformedContent => "compliance.malformed.content.",
        };
        messages::string(&format!(
            "pscanrules.stricttransportsecurity.{key}{element}"
        ))
    }

    fn risk(self) -> i32 {
        match self {
            VulnType::OnPlainResp => RISK_INFO,
            _ => RISK_LOW,
        }
    }
}

fn build_alert(cx: &ScanContext, vt: VulnType, evidence: &str) -> AlertBuilder {
    cx.new_alert()
        .set_name(vt.element("name"))
        .set_risk(vt.risk())
        .set_confidence(CONFIDENCE_HIGH)
        .set_description(vt.element("desc"))
        .set_solution(vt.element("soln"))
        .set_reference(vt.element("refs"))
        .set_evidence(evidence)
        .set_cwe_id(319)
        .set_wasc_id(15)
        .set_alert_ref(format!("10035-{}", vt as i32))
}

fn meta_hsts_evidence(source: &Source) -> Option<String> {
    source
        .all_elements_named("meta")
        .iter()
        .filter_map(|meta| meta.attribute_value("http-equiv"))
        .find(|v| eq_ignore_case(STS_HEADER, v))
}

/// The `try` block of the redirect check: `Some(true)` when the redirect stays on the same
/// HTTPS origin or is relative; `None` where Java throws (caught, so the header is reported).
fn same_origin_https_redirect(msg: &HttpMessage) -> Option<bool> {
    let location = msg.response_header.header("location")?;
    let src = msg.request_header.uri();
    let redirect = Uri::new(location, false).ok()?;
    let Some(scheme) = redirect.scheme() else {
        return Some(true);
    };
    if !eq_ignore_case(scheme, "https") {
        return Some(false);
    }
    let host = redirect.host().ok()??;
    let src_host = src.host().ok()?;
    Some(src_host.as_deref() == Some(host.as_str()) && redirect.port() == src.port())
}

#[derive(Default)]
pub struct StrictTransportSecurity;

impl PassiveScanRule for StrictTransportSecurity {
    fn plugin_id(&self) -> i32 {
        10035
    }

    fn name(&self) -> String {
        messages::string("pscanrules.stricttransportsecurity.rule.name")
    }

    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        Some(BTreeMap::from(
            [
                (
                    "OWASP_2025_A02",
                    "https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/",
                ),
                (
                    "OWASP_2021_A05",
                    "https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/",
                ),
                (
                    "OWASP_2017_A06",
                    "https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration.html",
                ),
                (
                    "SYSTEMIC",
                    "https://www.zaproxy.org/docs/desktop/addons/common-library/alerttags/#systemic",
                ),
                ("POLICY_PENTEST", ""),
                ("POLICY_QA_STD", ""),
            ]
            .map(|(k, v)| (k.to_string(), v.to_string())),
        ))
    }

    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
        source: &Source,
    ) -> Result<(), RuleError> {
        let sts = msg.response_header.header_values(STS_HEADER);
        let meta = meta_hsts_evidence(source);
        let low = cx.alert_threshold() == AlertThreshold::Low;

        if msg.request_header.is_secure() {
            if sts.is_empty() {
                let report = low
                    || !status::is_redirection(msg.response_header.status_code())
                    || !same_origin_https_redirect(msg).unwrap_or(false);
                if report {
                    cx.raise(build_alert(cx, VulnType::Missing, ""))?;
                }
            } else if sts.len() > 1 {
                cx.raise(build_alert(cx, VulnType::MultipleHeaders, ""))?;
            } else {
                let value = sts[0].as_str();
                if !value.chars().all(|c| (' '..='~').contains(&c)) {
                    cx.raise(build_alert(cx, VulnType::MalformedContent, STS_HEADER))?;
                } else if let Some(bad) = BAD_MAX_AGE.find(value) {
                    cx.raise(build_alert(cx, VulnType::MaxAgeDisabled, bad.as_str()))?;
                } else if !MAX_AGE.is_match(value) {
                    cx.raise(build_alert(cx, VulnType::MaxAgeMissing, value))?;
                } else if MALFORMED_MAX_AGE.is_match(value) {
                    cx.raise(build_alert(cx, VulnType::MalformedMaxAge, value))?;
                }
            }
        } else if low && !sts.is_empty() {
            cx.raise(build_alert(cx, VulnType::OnPlainResp, &sts[0]))?;
        }

        if let Some(meta) = meta {
            cx.raise(build_alert(cx, VulnType::Meta, &meta))?;
        }
        Ok(())
    }
}
