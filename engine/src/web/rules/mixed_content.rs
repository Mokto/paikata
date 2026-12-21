//! 10040 `MixedContentScanRule`.

use super::params::{lower, tag};
use crate::web::jericho::{Element, Source};
use crate::web::pscan::alert::{CONFIDENCE_MEDIUM, RISK_LOW, RISK_MEDIUM};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use std::collections::BTreeMap;

const PREFIX: &str = "pscanrules.mixedcontent.";

pub(super) const WSTG_V42_CRYP_03: tag::Tag = (
    "WSTG-v42-CRYP-03",
    "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/09-Testing_for_Weak_Cryptography/03-Testing_for_Sensitive_Information_Sent_via_Unencrypted_Channels",
);

fn text(key: &str) -> String {
    messages::string(&format!("{PREFIX}{key}"))
}

#[derive(Default)]
pub struct MixedContent;

/// `addAttsContainingHttpContent`: `(tag, attribute, value)` entries.
fn add(element: &Element, attribute: &'static str, list: &mut Vec<(String, &str, String)>) -> bool {
    match element.attribute_value(attribute) {
        Some(value) if lower(&value).starts_with("http:") => {
            list.push((element.name(), attribute, value));
            true
        }
        _ => false,
    }
}

impl PassiveScanRule for MixedContent {
    fn plugin_id(&self) -> i32 {
        10040
    }
    fn name(&self) -> String {
        text("name")
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        tag::map(&[
            tag::OWASP_2025_A02,
            tag::OWASP_2021_A05,
            tag::OWASP_2017_A06,
            WSTG_V42_CRYP_03,
            tag::SYSTEMIC,
            tag::PENTEST,
            tag::DEV_STD,
            tag::QA_STD,
        ])
    }
    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
        source: &Source,
    ) -> Result<(), RuleError> {
        if !msg.request_header.is_secure()
            || msg.response_body.length() == 0
            || !msg.response_header.is_html()
        {
            return Ok(());
        }
        let mut list = Vec::new();
        let mut inc_script = false;
        for element in source.all_elements() {
            if add(&element, "src", &mut list) && element.name() == "script" {
                inc_script = true;
            }
            // MEDIUM threshold also checks the form targets.
            for attribute in [
                "background",
                "classid",
                "codebase",
                "data",
                "icon",
                "usemap",
                "action",
                "formaction",
            ] {
                add(&element, attribute, &mut list);
            }
        }
        let Some(first) = list.first() else {
            return Ok(());
        };
        let all: String = list
            .iter()
            .map(|(tag, att, value)| format!("tag={tag} {att}={value}\n"))
            .collect();
        let (name, risk) = if inc_script {
            (text("name.inclscripts"), RISK_MEDIUM)
        } else {
            (text("name"), RISK_LOW)
        };
        cx.raise(
            cx.new_alert()
                .set_name(name)
                .set_risk(risk)
                .set_confidence(CONFIDENCE_MEDIUM)
                .set_description(text("desc"))
                .set_other_info(all)
                .set_solution(text("soln"))
                .set_reference(text("refs"))
                .set_evidence(first.2.clone())
                .set_cwe_id(311)
                .set_wasc_id(4),
        )
    }
}
