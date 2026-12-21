//! 90002 `JsoScanRule` (Java serialized objects).

use super::debug_errors::{POLICY_PENTEST, tags};
use super::hash_disclosure::{OWASP_2021_A04, OWASP_2025_A06};
use crate::web::jericho::Source;
use crate::web::message::body::HttpBody;
use crate::web::message::cookie::HttpCookie;
use crate::web::message::header::HttpHeaderField;
use crate::web::pscan::alert::{CONFIDENCE_MEDIUM, RISK_MEDIUM};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use std::collections::BTreeMap;

const PREFIX: &str = "pscanrules.jso.";
const BYTE_MAGIC: [u8; 4] = [0xac, 0xed, 0x00, 0x05];
const BASE64_MAGIC: &str = "rO0AB";
const URI_ENCODED_MAGIC: &str = "%C2%AC%C3%AD%00%05";

const OWASP_2017_A08: (&str, &str) = (
    "OWASP_2017_A08",
    "https://owasp.org/www-project-top-ten/2017/A8_2017-Insecure_Deserialization.html",
);

fn has_magic(value: &str) -> bool {
    value.starts_with(BASE64_MAGIC) || value.starts_with(URI_ENCODED_MAGIC)
}

/// `String.split(String.valueOf(c))`: trailing empty strings removed.
fn java_split(s: &str, c: char) -> Vec<&str> {
    let mut parts: Vec<&str> = s.split(c).collect();
    if s.is_empty() {
        return parts;
    }
    while parts.last() == Some(&"") {
        parts.pop();
    }
    parts
}

#[derive(Default)]
pub struct Jso;

impl Jso {
    fn alert(cx: &mut ScanContext, evidence: String) -> Result<(), RuleError> {
        let s = |k: &str| messages::string(&format!("{PREFIX}{k}"));
        let a = cx
            .new_alert()
            .set_risk(RISK_MEDIUM)
            .set_confidence(CONFIDENCE_MEDIUM)
            .set_description(s("desc"))
            .set_solution(s("soln"))
            .set_reference(s("refs"))
            .set_evidence(evidence)
            .set_cwe_id(502);
        cx.raise(a)
    }

    fn headers(cx: &mut ScanContext, headers: Vec<HttpHeaderField>) -> Result<(), RuleError> {
        for h in headers.into_iter().filter(|h| has_magic(&h.value)) {
            Self::alert(cx, h.to_string())?;
        }
        Ok(())
    }

    fn cookies(cx: &mut ScanContext, cookies: Vec<HttpCookie>) -> Result<(), RuleError> {
        for c in cookies.into_iter().filter(|c| has_magic(&c.value)) {
            Self::alert(cx, c.to_string())?;
        }
        Ok(())
    }

    fn body(cx: &mut ScanContext, body: &HttpBody) -> Result<(), RuleError> {
        if body.bytes().starts_with(&BYTE_MAGIC) || body.to_string()?.starts_with(BASE64_MAGIC) {
            Self::alert(cx, String::new())?;
        }
        Ok(())
    }
}

impl PassiveScanRule for Jso {
    fn plugin_id(&self) -> i32 {
        90002
    }
    fn name(&self) -> String {
        messages::string(&format!("{PREFIX}name"))
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        tags(&[
            OWASP_2025_A06,
            OWASP_2021_A04,
            OWASP_2017_A08,
            POLICY_PENTEST,
        ])
    }
    fn scan_http_request_send(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
    ) -> Result<(), RuleError> {
        if let Some(query) = msg.request_header.uri().escaped_query() {
            for param in java_split(query, '&') {
                let strings = java_split(param, '=');
                if strings.len() > 1 && has_magic(strings[1]) {
                    Self::alert(cx, String::new())?;
                }
            }
        }
        Self::headers(cx, msg.request_header.headers())?;
        Self::cookies(cx, msg.request_header.http_cookies())?;
        Self::body(cx, &msg.request_body)
    }
    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
        _source: &Source,
    ) -> Result<(), RuleError> {
        Self::headers(cx, msg.response_header.headers())?;
        Self::cookies(cx, msg.response_header.http_cookies(None))?;
        Self::body(cx, &msg.response_body)
    }
}
