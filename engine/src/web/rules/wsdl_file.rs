//! 90030 `WSDLFilePassiveScanRule` (soap add-on 32).

use super::authhelper::ends_with_ignore_case;
use crate::web::jericho::Source;
use crate::web::message::uri::java_trim;
use crate::web::pscan::alert::{CONFIDENCE_MEDIUM, RISK_INFO};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use std::collections::BTreeMap;

#[derive(Default)]
pub struct WsdlFile;

impl PassiveScanRule for WsdlFile {
    fn plugin_id(&self) -> i32 {
        90030
    }

    fn name(&self) -> String {
        messages::string("soap.wsdlfilepscan.name")
    }

    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        Some(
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
                ("POLICY_QA_STD", ""),
                ("POLICY_PENTEST", ""),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        )
    }

    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
        _source: &Source,
    ) -> Result<(), RuleError> {
        if cx.is_page_404(msg) || cx.is_page_500(msg) {
            return Ok(());
        }
        let header = &msg.response_header;
        if msg.response_body.length() == 0 || !header.is_text() || header.is_html() {
            return Ok(());
        }
        let url = msg.request_header.uri().to_string();
        let url = java_trim(&url);
        // isText() implies a Content-Type header.
        let content_type = java_trim(header.header("Content-Type").unwrap_or_default());
        if url.ends_with(".wsdl")
            || ends_with_ignore_case(url, "?wsdl")
            || content_type == "application/wsdl+xml"
        {
            let alert = cx
                .new_alert()
                .set_risk(RISK_INFO)
                .set_confidence(CONFIDENCE_MEDIUM)
                .set_description(messages::string("soap.wsdlfilepscan.desc"))
                .set_other_info(messages::string("soap.wsdlfilepscan.other"))
                .set_solution(messages::string("soap.wsdlfilepscan.soln"))
                .set_evidence(content_type)
                .set_cwe_id(651)
                .set_wasc_id(13);
            cx.raise(alert)?;
        }
        Ok(())
    }
}
