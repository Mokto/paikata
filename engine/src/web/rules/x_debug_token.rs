//! 10056 `XDebugTokenScanRule`.

use super::x_powered_by::header_lines;
use crate::web::jericho::Source;
use crate::web::pscan::alert::{CONFIDENCE_HIGH, RISK_LOW};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use std::collections::BTreeMap;

#[derive(Default)]
pub struct XDebugToken;

impl PassiveScanRule for XDebugToken {
    fn plugin_id(&self) -> i32 {
        10056
    }

    fn name(&self) -> String {
        messages::string("pscanrules.xdebugtoken.name")
    }

    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        Some(BTreeMap::from(
            [
                ("OWASP_2025_A01", "https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/"),
                ("OWASP_2021_A01", "https://owasp.org/Top10/2021/A01_2021-Broken_Access_Control/"),
                ("OWASP_2017_A03", "https://owasp.org/www-project-top-ten/2017/A3_2017-Sensitive_Data_Exposure.html"),
                ("WSTG-v42-ERRH-01", "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/08-Testing_for_Error_Handling/01-Testing_For_Improper_Error_Handling"),
                ("SYSTEMIC", "https://www.zaproxy.org/docs/desktop/addons/common-library/alerttags/#systemic"),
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
        // The "Link" variant first: it is of greater concern.
        for header in ["X-Debug-Token-Link", "X-Debug-Token"] {
            if msg.response_header.header_values(header).is_empty() {
                continue;
            }
            let headers = msg.response_header.to_string();
            let Some(evidence) = header_lines(&headers, header).first().copied() else {
                return Err(RuleError::Exception(
                    "IndexOutOfBoundsException: Index 0 out of bounds for length 0".into(),
                ));
            };
            return cx.raise(
                cx.new_alert()
                    .set_risk(RISK_LOW)
                    .set_confidence(CONFIDENCE_HIGH)
                    .set_description(messages::string("pscanrules.xdebugtoken.desc"))
                    .set_other_info(messages::string("pscanrules.xdebugtoken.otherinfo"))
                    .set_solution(messages::string("pscanrules.xdebugtoken.soln"))
                    .set_reference(messages::string("pscanrules.xdebugtoken.refs"))
                    .set_evidence(evidence)
                    .set_cwe_id(489)
                    .set_wasc_id(13),
            );
        }
        Ok(())
    }
}
