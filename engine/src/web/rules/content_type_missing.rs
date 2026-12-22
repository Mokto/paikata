//! 10019 `ContentTypeMissingScanRule`.

use crate::web::jericho::Source;
use crate::web::message::header::CONTENT_TYPE;
use crate::web::pscan::alert::{AlertBuilder, CONFIDENCE_MEDIUM, RISK_INFO};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use std::collections::BTreeMap;

fn build_alert(cx: &ScanContext, missing: bool) -> AlertBuilder {
    let (issue, alert_ref) = if missing {
        (
            messages::string("pscanrules.contenttypemissing.name"),
            "10019-1",
        )
    } else {
        (
            messages::string("pscanrules.contenttypemissing.name.empty"),
            "10019-2",
        )
    };
    cx.new_alert()
        .set_name(issue)
        .set_risk(RISK_INFO)
        .set_confidence(CONFIDENCE_MEDIUM)
        .set_description(messages::string("pscanrules.contenttypemissing.desc"))
        .set_param(CONTENT_TYPE)
        .set_solution(messages::string("pscanrules.contenttypemissing.soln"))
        .set_reference(messages::string("pscanrules.contenttypemissing.refs"))
        .set_cwe_id(345)
        .set_wasc_id(12)
        .set_alert_ref(alert_ref)
}

#[derive(Default)]
pub struct ContentTypeMissing;

impl PassiveScanRule for ContentTypeMissing {
    fn plugin_id(&self) -> i32 {
        10019
    }

    fn name(&self) -> String {
        messages::string("pscanrules.contenttypemissing.name")
    }

    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        Some(BTreeMap::from(
            [
                ("OWASP_2025_A02", "https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/"),
                ("OWASP_2021_A05", "https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/"),
                ("OWASP_2017_A06", "https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration.html"),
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
        if msg.response_body.length() == 0 {
            return Ok(());
        }
        let values = msg.response_header.header_values(CONTENT_TYPE);
        if values.is_empty() {
            return cx.raise(build_alert(cx, true));
        }
        for value in values {
            if value.is_empty() {
                cx.raise(build_alert(cx, false))?;
            }
        }
        Ok(())
    }
}
