//! 10021 `XContentTypeOptionsScanRule`.

use crate::web::jericho::Source;
use crate::web::message::header::status;
use crate::web::pscan::alert::{AlertBuilder, CONFIDENCE_MEDIUM, RISK_LOW};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{
    AlertThreshold, HttpMessage, PassiveScanRule, RuleError, ScanContext,
};
use std::collections::BTreeMap;

const X_CONTENT_TYPE_OPTIONS: &str = "x-content-type-options";

#[derive(Default)]
pub struct XContentTypeOptions;

fn build_alert(cx: &ScanContext, evidence: &str) -> AlertBuilder {
    cx.new_alert()
        .set_risk(RISK_LOW)
        .set_confidence(CONFIDENCE_MEDIUM)
        .set_description(messages::string("pscanrules.xcontenttypeoptions.desc"))
        .set_param(X_CONTENT_TYPE_OPTIONS)
        .set_other_info(messages::string("pscanrules.xcontenttypeoptions.otherinfo"))
        .set_solution(messages::string("pscanrules.xcontenttypeoptions.soln"))
        .set_reference(messages::string("pscanrules.xcontenttypeoptions.refs"))
        .set_evidence(evidence)
        .set_cwe_id(693)
        .set_wasc_id(15)
}

impl PassiveScanRule for XContentTypeOptions {
    fn plugin_id(&self) -> i32 {
        10021
    }

    fn name(&self) -> String {
        messages::string("pscanrules.xcontenttypeoptions.name")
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
        _source: &Source,
    ) -> Result<(), RuleError> {
        let include_error_redirects = cx.alert_threshold() == AlertThreshold::Low;
        if msg.response_body.length() == 0 {
            return Ok(());
        }
        if !include_error_redirects
            && (cx.is_server_error(msg)
                || cx.is_client_error(msg)
                || status::is_redirection(msg.response_header.status_code()))
        {
            return Ok(());
        }
        let values = msg.response_header.header_values(X_CONTENT_TYPE_OPTIONS);
        if values.is_empty() {
            return cx.raise(build_alert(cx, ""));
        }
        for value in values {
            if !value.to_lowercase().contains("nosniff") {
                cx.raise(build_alert(cx, value))?;
            }
        }
        Ok(())
    }
}
