//! 10034 `HeartBleedScanRule`.

use super::debug_errors::{POLICY_PENTEST, tags};
use crate::web::jericho::Source;
use crate::web::pscan::alert::{CONFIDENCE_LOW, RISK_HIGH, eq_ignore_case};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::LazyLock;

const PREFIX: &str = "pscanrules.heartbleed.";

/// `Server:.*?(OpenSSL/([0-9.]+[a-z-0-9]+))` with ASCII-only `CASE_INSENSITIVE`.
static VERSION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        "[Ss][Ee][Rr][Vv][Ee][Rr]:[^\n\r\u{85}\u{2028}\u{2029}]*?\
         ([Oo][Pp][Ee][Nn][Ss][Ss][Ll]/([0-9.]+[a-zA-Z0-9-]+))",
    )
    .expect("heartbleed pattern")
});

const VULNERABLE: [&str; 11] = [
    "1.0.1-Beta1",
    "1.0.1-Beta2",
    "1.0.1-Beta3",
    "1.0.1",
    "1.0.1a",
    "1.0.1b",
    "1.0.1c",
    "1.0.1d",
    "1.0.1e",
    "1.0.1f",
    "1.0.2-beta",
];

#[derive(Default)]
pub struct HeartBleed;

impl PassiveScanRule for HeartBleed {
    fn plugin_id(&self) -> i32 {
        10034
    }
    fn name(&self) -> String {
        messages::string(&format!("{PREFIX}name"))
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        tags(&[
            (
                "OWASP_2025_A04",
                "https://owasp.org/Top10/2025/A04_2025-Cryptographic_Failures/",
            ),
            (
                "OWASP_2021_A06",
                "https://owasp.org/Top10/2021/A06_2021-Vulnerable_and_Outdated_Components/",
            ),
            (
                "OWASP_2017_A09",
                "https://owasp.org/www-project-top-ten/2017/A9_2017-Using_Components_with_Known_Vulnerabilities.html",
            ),
            (
                "WSTG-v42-CRYP-01",
                "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/09-Testing_for_Weak_Cryptography/01-Testing_for_Weak_Transport_Layer_Security",
            ),
            POLICY_PENTEST,
            (
                "CVE-2014-0160",
                "https://nvd.nist.gov/vuln/detail/CVE-2014-0160",
            ),
        ])
    }
    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
        _source: &Source,
    ) -> Result<(), RuleError> {
        let headers = msg.response_header.headers_as_string();
        for caps in VERSION.captures_iter(headers) {
            let full = &caps[1];
            if VULNERABLE.iter().any(|v| eq_ignore_case(&caps[2], v)) {
                let s = |k: &str| messages::string(&format!("{PREFIX}{k}"));
                let a = cx
                    .new_alert()
                    .set_risk(RISK_HIGH)
                    .set_confidence(CONFIDENCE_LOW)
                    .set_description(s("desc"))
                    .set_other_info(messages::format(&format!("{PREFIX}extrainfo"), &[full]))
                    .set_solution(s("soln"))
                    .set_reference(s("refs"))
                    .set_evidence(full)
                    .set_cwe_id(119)
                    .set_wasc_id(20);
                return cx.raise(a);
            }
        }
        Ok(())
    }
}
