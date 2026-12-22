//! 10036 `ServerHeaderInfoLeakScanRule`.

use crate::web::jericho::Source;
use crate::web::pscan::alert::{AlertBuilder, CONFIDENCE_HIGH, RISK_INFO, RISK_LOW};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{
    AlertThreshold, HttpMessage, PassiveScanRule, RuleError, ScanContext,
};
use std::collections::BTreeMap;

/// `Pattern.compile(".*\\d.*").matcher(s).matches()`: Java's `.` stops at line terminators.
fn has_version(s: &str) -> bool {
    !s.contains(['\n', '\r', '\u{85}', '\u{2028}', '\u{2029}'])
        && s.bytes().any(|b| b.is_ascii_digit())
}

fn create_alert(cx: &ScanContext, directive: &str, alert_ref: &str) -> AlertBuilder {
    cx.new_alert()
        .set_confidence(CONFIDENCE_HIGH)
        .set_solution(messages::string(
            "pscanrules.serverheaderinfoleak.general.soln",
        ))
        .set_reference(messages::string(
            "pscanrules.serverheaderinfoleak.general.refs",
        ))
        .set_evidence(directive)
        .set_cwe_id(497)
        .set_wasc_id(13)
        .set_alert_ref(format!("10036-{alert_ref}"))
}

#[derive(Default)]
pub struct ServerHeader;

impl PassiveScanRule for ServerHeader {
    fn plugin_id(&self) -> i32 {
        10036
    }

    fn name(&self) -> String {
        messages::string("pscanrules.serverheader.rule.name")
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
                    "WSTG-v42-INFO-02",
                    "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server",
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
        for directive in msg.response_header.header_values("Server") {
            if has_version(directive) {
                cx.raise(
                    create_alert(cx, directive, "2")
                        .set_risk(RISK_LOW)
                        .set_name(messages::string(
                            "pscanrules.serverheaderversioninfoleak.name",
                        ))
                        .set_description(messages::string(
                            "pscanrules.serverheaderversioninfoleak.desc",
                        )),
                )?;
            } else if cx.alert_threshold() == AlertThreshold::Low {
                cx.raise(
                    create_alert(cx, directive, "1")
                        .set_risk(RISK_INFO)
                        .set_name(messages::string("pscanrules.serverheaderinfoleak.name"))
                        .set_description(messages::string("pscanrules.serverheaderinfoleak.desc")),
                )?;
            }
        }
        Ok(())
    }
}
