//! 10041 `InsecureFormLoadScanRule`, and the scan 10042 `InsecureFormPostScanRule` shares.

use super::mixed_content::WSTG_V42_CRYP_03;
use super::params::{lower, tag};
use crate::web::jericho::Source;
use crate::web::message::uri::java_trim;
use crate::web::pscan::alert::{CONFIDENCE_MEDIUM, RISK_MEDIUM};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use std::collections::BTreeMap;

pub(super) fn alert_tags() -> Option<BTreeMap<String, String>> {
    tag::map(&[
        (
            "OWASP_2025_A04",
            "https://owasp.org/Top10/2025/A04_2025-Cryptographic_Failures/",
        ),
        (
            "OWASP_2021_A02",
            "https://owasp.org/Top10/2021/A02_2021-Cryptographic_Failures/",
        ),
        tag::OWASP_2017_A06,
        WSTG_V42_CRYP_03,
        tag::PENTEST,
        tag::DEV_STD,
        tag::QA_STD,
    ])
}

/// Alerts on every form whose trimmed, lowercased action starts with `action_prefix`, on 200
/// HTML pages requested over HTTPS (`https`) or not.
pub(super) fn scan(
    cx: &mut ScanContext,
    msg: &HttpMessage,
    source: &Source,
    prefix: &str,
    https: bool,
    action_prefix: &str,
) -> Result<(), RuleError> {
    let is_https = msg.request_header.uri().scheme() == Some("https");
    let html = msg.response_header.header("Content-Type").is_some_and(|c| {
        c.contains("text/html")
            || c.contains("application/xhtml+xml")
            || c.contains("application/xhtml")
    });
    if !cx.is_page_200(msg) || is_https != https || !html {
        return Ok(());
    }
    let text = |key: &str| messages::string(&format!("{prefix}{key}"));
    for form in source.all_elements_named("form") {
        let Some(action) = form.attribute_value("action") else {
            continue;
        };
        if !lower(java_trim(&action)).starts_with(action_prefix) {
            continue;
        }
        let other = messages::format(
            &format!("{prefix}extrainfo"),
            &[&msg.request_header.uri().to_string(), &form.text()],
        );
        cx.raise(
            cx.new_alert()
                .set_risk(RISK_MEDIUM)
                .set_confidence(CONFIDENCE_MEDIUM)
                .set_description(text("desc"))
                .set_other_info(other)
                .set_solution(text("soln"))
                .set_evidence(java_trim(&action))
                .set_cwe_id(319)
                .set_wasc_id(15),
        )?;
    }
    Ok(())
}

const PREFIX: &str = "pscanrules.insecureformload.";

#[derive(Default)]
pub struct InsecureFormLoad;

impl PassiveScanRule for InsecureFormLoad {
    fn plugin_id(&self) -> i32 {
        10041
    }
    fn name(&self) -> String {
        messages::string(&format!("{PREFIX}name"))
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        alert_tags()
    }
    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
        source: &Source,
    ) -> Result<(), RuleError> {
        scan(cx, msg, source, PREFIX, false, "https://")
    }
}
