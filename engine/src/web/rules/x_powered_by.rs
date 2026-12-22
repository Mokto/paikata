//! 10037 `XPoweredByHeaderInfoLeakScanRule`.

use crate::web::jericho::Source;
use crate::web::pscan::alert::{CONFIDENCE_MEDIUM, RISK_LOW};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use std::collections::BTreeMap;

const HEADER_NAME: &str = "X-Powered-By";

/// `getHeaders`/`getXPoweredByHeaders`: for each line of the response header's `toString()`,
/// `Pattern.compile("^" + name + ".*", CASE_INSENSITIVE).matcher(line).find()` then `group()`,
/// i.e. an ASCII case-insensitive prefix, then everything up to Java's first line terminator.
pub(super) fn header_lines<'a>(headers: &'a str, name: &str) -> Vec<&'a str> {
    headers
        .split("\r\n")
        .filter(|line| {
            line.get(..name.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(name))
        })
        .map(|line| {
            let end = line
                .find(['\n', '\r', '\u{85}', '\u{2028}', '\u{2029}'])
                .unwrap_or(line.len());
            &line[..end]
        })
        .collect()
}

#[derive(Default)]
pub struct XPoweredBy;

impl PassiveScanRule for XPoweredBy {
    fn plugin_id(&self) -> i32 {
        10037
    }

    fn name(&self) -> String {
        messages::string("pscanrules.xpoweredbyheaderinfoleak.name")
    }

    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        Some(BTreeMap::from(
            [
                (
                    "OWASP_2025_A01",
                    "https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/",
                ),
                (
                    "OWASP_2021_A01",
                    "https://owasp.org/Top10/2021/A01_2021-Broken_Access_Control/",
                ),
                (
                    "OWASP_2017_A03",
                    "https://owasp.org/www-project-top-ten/2017/A3_2017-Sensitive_Data_Exposure.html",
                ),
                (
                    "WSTG-v42-INFO-08",
                    "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/01-Information_Gathering/08-Fingerprint_Web_Application_Framework",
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
        if msg.response_header.header_values(HEADER_NAME).is_empty() {
            return Ok(());
        }
        let headers = msg.response_header.to_string();
        let matched = header_lines(&headers, HEADER_NAME);
        // Java: xpbHeaders.get(0) on an empty list.
        let Some(evidence) = matched.first() else {
            return Err(RuleError::Exception(
                "IndexOutOfBoundsException: Index 0 out of bounds for length 0".into(),
            ));
        };
        let mut other = String::new();
        if matched.len() > 1 {
            other.push_str(&messages::string(
                "pscanrules.xpoweredbyheaderinfoleak.otherinfo.msg",
            ));
            for header in &matched[1..] {
                other.push_str(header);
                other.push_str("\r\n");
            }
        }
        cx.raise(
            cx.new_alert()
                .set_risk(RISK_LOW)
                .set_confidence(CONFIDENCE_MEDIUM)
                .set_description(messages::string("pscanrules.xpoweredbyheaderinfoleak.desc"))
                .set_other_info(other)
                .set_solution(messages::string("pscanrules.xpoweredbyheaderinfoleak.soln"))
                .set_reference(messages::string("pscanrules.xpoweredbyheaderinfoleak.refs"))
                .set_evidence(*evidence)
                .set_cwe_id(497)
                .set_wasc_id(13),
        )
    }
}
