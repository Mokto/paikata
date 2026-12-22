//! 90022 `ApplicationErrorScanRule` with core's `ContentMatcher` over application_errors.xml.

use super::debug_errors::{
    POLICY_PENTEST, POLICY_QA_STD, WSTG_V42_ERRH_01, contains_control_chars, is_java_script,
    java_regex, tags,
};
use crate::web::jericho::Source;
use crate::web::pscan::alert::{CONFIDENCE_MEDIUM, RISK_LOW, RISK_MEDIUM};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{
    AlertThreshold, HttpMessage, PassiveScanRule, RuleError, ScanContext,
};
use std::collections::BTreeMap;
use std::sync::LazyLock;

const PREFIX: &str = "pscanrules.applicationerrors.";

pub(super) const OWASP_2025_A02: (&str, &str) = (
    "OWASP_2025_A02",
    "https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/",
);
pub(super) const OWASP_2021_A05: (&str, &str) = (
    "OWASP_2021_A05",
    "https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/",
);
pub(super) const OWASP_2017_A06: (&str, &str) = (
    "OWASP_2017_A06",
    "https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration.html",
);
const WSTG_V42_ERRH_02: (&str, &str) = (
    "WSTG-v42-ERRH-02",
    "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/08-Testing_for_Error_Handling/02-Testing_for_Stack_Traces",
);

/// `ContentMatcher`: string patterns (checked first, in file order) and regex patterns.
struct ContentMatcher {
    strings: Vec<String>,
    patterns: Vec<regex::Regex>,
}

static MATCHER: LazyLock<ContentMatcher> = LazyLock::new(|| {
    let xml = include_str!("data/application_errors.xml");
    let doc = roxmltree::Document::parse(xml).expect("application_errors.xml");
    let mut m = ContentMatcher {
        strings: Vec::new(),
        patterns: Vec::new(),
    };
    for entry in doc
        .root_element()
        .children()
        .filter(|n| n.has_tag_name("Pattern"))
    {
        let value = entry.text().unwrap_or("").trim();
        if value.is_empty() {
            continue;
        }
        if entry
            .attribute("type")
            .is_some_and(|t| t.eq_ignore_ascii_case("regex"))
        {
            m.patterns.push(java_regex(value, false));
        } else {
            m.strings.push(value.to_string());
        }
    }
    m
});

impl ContentMatcher {
    fn find_in_content(&self, content: &str) -> Option<String> {
        if let Some(s) = self.strings.iter().find(|s| content.contains(s.as_str())) {
            return Some(s.clone());
        }
        self.patterns
            .iter()
            .find_map(|p| p.find(content).map(|m| m.as_str().to_string()))
    }
}

#[derive(Default)]
pub struct ApplicationError;

impl PassiveScanRule for ApplicationError {
    fn plugin_id(&self) -> i32 {
        90022
    }
    fn name(&self) -> String {
        messages::string(&format!("{PREFIX}name"))
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        tags(&[
            OWASP_2025_A02,
            OWASP_2021_A05,
            OWASP_2017_A06,
            WSTG_V42_ERRH_01,
            WSTG_V42_ERRH_02,
            POLICY_PENTEST,
            POLICY_QA_STD,
        ])
    }
    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
        _source: &Source,
    ) -> Result<(), RuleError> {
        let body = msg.response_body.to_string()?;
        if contains_control_chars(body) {
            return Ok(());
        }
        let alert = |cx: &ScanContext, evidence: String| {
            cx.new_alert()
                .set_risk(RISK_MEDIUM)
                .set_confidence(CONFIDENCE_MEDIUM)
                .set_description(messages::string(&format!("{PREFIX}desc")))
                .set_solution(messages::string(&format!("{PREFIX}soln")))
                .set_evidence(evidence)
                .set_cwe_id(550)
                .set_wasc_id(13)
        };
        if cx.is_page_500(msg) {
            if cx.alert_threshold() == AlertThreshold::High {
                return Ok(());
            }
            let a = alert(cx, msg.response_header.prime_header()).set_risk(RISK_LOW);
            return cx.raise(a);
        }
        if cx.is_page_404(msg) || msg.response_header.has_content_type(&["application/wasm"]) {
            return Ok(());
        }
        if cx.alert_threshold() != AlertThreshold::Low
            && (is_java_script(msg) || msg.response_header.is_css() || msg.request_header.is_css())
        {
            return Ok(());
        }
        // The custom payload provider is empty without the custom payloads add-on's config.
        if let Some(evidence) = MATCHER.find_in_content(body) {
            let a = alert(cx, evidence);
            return cx.raise(a);
        }
        Ok(())
    }
}
