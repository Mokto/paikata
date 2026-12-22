//! 10061 `XAspNetVersionScanRule`.

use crate::web::jericho::Source;
use crate::web::pscan::alert::{CONFIDENCE_HIGH, RISK_LOW};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use std::collections::BTreeMap;

#[derive(Default)]
pub struct XAspNetVersion;

impl PassiveScanRule for XAspNetVersion {
    fn plugin_id(&self) -> i32 {
        10061
    }

    fn name(&self) -> String {
        messages::string("pscanrules.xaspnetversion.name")
    }

    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        Some(BTreeMap::from(
            [
                ("OWASP_2025_A02", "https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/"),
                ("OWASP_2021_A05", "https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/"),
                ("OWASP_2017_A06", "https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration.html"),
                ("WSTG-v42-INFO-08", "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/01-Information_Gathering/08-Fingerprint_Web_Application_Framework"),
                ("SYSTEMIC", "https://www.zaproxy.org/docs/desktop/addons/common-library/alerttags/#systemic"),
                ("POLICY_PENTEST", ""),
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
        for header in ["X-AspNet-Version", "X-AspNetMvc-Version"] {
            if let Some(evidence) = msg.response_header.header(header) {
                cx.raise(
                    cx.new_alert()
                        .set_risk(RISK_LOW)
                        .set_confidence(CONFIDENCE_HIGH)
                        .set_description(messages::string("pscanrules.xaspnetversion.desc"))
                        .set_other_info(messages::string("pscanrules.xaspnetversion.extrainfo"))
                        .set_solution(messages::string("pscanrules.xaspnetversion.soln"))
                        .set_reference(messages::string("pscanrules.xaspnetversion.refs"))
                        .set_evidence(evidence)
                        .set_cwe_id(933)
                        .set_wasc_id(14),
                )?;
            }
        }
        Ok(())
    }
}
