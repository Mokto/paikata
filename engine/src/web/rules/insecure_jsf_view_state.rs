//! 90001 `InsecureJsfViewStatePassiveScanRule`.

use super::application_error::OWASP_2017_A06;
use super::debug_errors::{POLICY_PENTEST, POLICY_QA_STD, java_base64_decode, java_lower, tags};
use super::hash_disclosure::{OWASP_2021_A04, OWASP_2025_A06};
use crate::web::jericho::Source;
use crate::web::message::encoding::{CodingError, ContentEncoding};
use crate::web::pscan::alert::{CONFIDENCE_LOW, RISK_MEDIUM};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use std::collections::BTreeMap;

const PREFIX: &str = "pscanrules.insecurejsfviewstate.";

pub(super) const OWASP_2025_A08: (&str, &str) = (
    "OWASP_2025_A08",
    "https://owasp.org/Top10/2025/A08_2025-Software_or_Data_Integrity_Failures/",
);

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// `isViewStateSecure`; `new String(bytes)` keeps ASCII bytes as they are under any default
/// charset ZAP runs with, so the `"java"` check is a byte search.
fn is_view_state_secure(view_state: Option<&str>) -> Result<bool, RuleError> {
    let Some(view_state) = view_state.filter(|v| !v.is_empty()) else {
        return Ok(true);
    };
    let raw_secure = |v: &[u8]| !contains(v, b"java");
    let Some(decoded) = java_base64_decode(view_state) else {
        return Ok(raw_secure(view_state.as_bytes()));
    };
    if decoded.len() < 4 || decoded[..2] != [0x1f, 0x8b] {
        return Ok(raw_secure(&decoded));
    }
    match ContentEncoding::Gzip.decode(&decoded) {
        Ok(out) => Ok(raw_secure(&out)),
        Err(CodingError::Malformed) => Ok(raw_secure(view_state.as_bytes())),
        Err(e) => Err(RuleError::Unsupported(format!("JSF ViewState gzip: {e:?}"))),
    }
}

#[derive(Default)]
pub struct InsecureJsfViewState;

impl PassiveScanRule for InsecureJsfViewState {
    fn plugin_id(&self) -> i32 {
        90001
    }
    fn name(&self) -> String {
        messages::string(&format!("{PREFIX}name"))
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        tags(&[
            OWASP_2025_A06,
            OWASP_2025_A08,
            OWASP_2021_A04,
            OWASP_2017_A06,
            POLICY_PENTEST,
            POLICY_QA_STD,
        ])
    }
    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
        source: &Source,
    ) -> Result<(), RuleError> {
        if msg.response_body.length() == 0 || !msg.response_header.is_text() {
            return Ok(());
        }
        for element in source.all_elements_named("input") {
            let Some(src) = element.attribute_value("id") else {
                continue;
            };
            let lower =
                String::from_utf16_lossy(&java_lower(&src.encode_utf16().collect::<Vec<_>>()));
            if !lower.contains("javax.faces.viewstate") {
                continue;
            }
            let val = element.attribute_value("value");
            if val
                .as_deref()
                .is_some_and(|v| v.starts_with('_') || v.contains(':'))
            {
                return Ok(());
            }
            if !is_view_state_secure(val.as_deref())? {
                let a = cx
                    .new_alert()
                    .set_risk(RISK_MEDIUM)
                    .set_confidence(CONFIDENCE_LOW)
                    .set_description(messages::string(&format!("{PREFIX}desc")))
                    .set_other_info(messages::format(&format!("{PREFIX}extrainfo"), &[&src]))
                    .set_solution(messages::string(&format!("{PREFIX}soln")))
                    .set_reference(messages::string(&format!("{PREFIX}refs")))
                    .set_cwe_id(642)
                    .set_wasc_id(14)
                    .set_message(msg);
                cx.raise(a)?;
            }
        }
        Ok(())
    }
}
