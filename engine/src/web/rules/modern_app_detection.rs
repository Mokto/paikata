//! 10109 `ModernAppDetectionScanRule`.

use super::params::tag;
use crate::web::jericho::Source;
use crate::web::pscan::alert::{CONFIDENCE_MEDIUM, RISK_INFO};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use std::collections::BTreeMap;

const PREFIX: &str = "pscanrules.modernapp.";

fn text(key: &str) -> String {
    messages::string(&format!("{PREFIX}{key}"))
}

#[derive(Default)]
pub struct ModernAppDetection;

impl PassiveScanRule for ModernAppDetection {
    fn plugin_id(&self) -> i32 {
        10109
    }
    fn name(&self) -> String {
        text("name")
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        tag::map(&[tag::SYSTEMIC, tag::PENTEST, tag::DEV_STD, tag::QA_STD])
    }
    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
        source: &Source,
    ) -> Result<(), RuleError> {
        if !msg.response_header.is_html() {
            return Ok(());
        }
        let mut found = None;
        let links = source.all_elements_named("a");
        if links.is_empty() {
            if let Some(script) = source.all_elements_named("script").first() {
                found = Some((script.text(), "other.nolinks"));
            }
        } else {
            for link in links {
                let href = link.attribute_value("href");
                if href.as_deref().is_none_or(|h| h.is_empty() || h == "#") {
                    found = Some((link.text(), "other.links"));
                    break;
                }
                if link.attribute_value("target").as_deref() == Some("_self") {
                    found = Some((link.text(), "other.self"));
                    break;
                }
            }
        }
        if found.is_none() {
            found = source
                .first_element("noscript")
                .map(|e| (e.text(), "other.noscript"));
        }
        match found {
            Some((evidence, other)) if !evidence.is_empty() => cx.raise(
                cx.new_alert()
                    .set_risk(RISK_INFO)
                    .set_confidence(CONFIDENCE_MEDIUM)
                    .set_description(text("desc"))
                    .set_other_info(text(other))
                    .set_solution(text("soln"))
                    .set_evidence(evidence),
            ),
            _ => Ok(()),
        }
    }
}
