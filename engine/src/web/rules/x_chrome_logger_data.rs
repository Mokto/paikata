//! 10052 `XChromeLoggerDataInfoLeakScanRule`.

use crate::web::jericho::Source;
use crate::web::message::uri::java_utf8;
use crate::web::pscan::alert::{CONFIDENCE_HIGH, RISK_MEDIUM};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use std::collections::BTreeMap;

/// `Base64.getDecoder().decode(String)` (JDK 17): `None` where it throws
/// `IllegalArgumentException`. Padding is optional, but when present must complete the unit;
/// unused trailing bits are not checked.
fn java_base64(s: &str) -> Option<Vec<u8>> {
    fn value(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some(u32::from(c - b'A')),
            b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    // String.getBytes(ISO_8859_1) maps anything else to '?', itself illegal.
    if !s.is_ascii() {
        return None;
    }
    let src = s.as_bytes();
    let mut out = Vec::with_capacity(src.len() / 4 * 3 + 2);
    let (mut bits, mut shift, mut sp) = (0u32, 18i32, 0);
    while sp < src.len() {
        let c = src[sp];
        sp += 1;
        if c == b'=' {
            if shift == 18 || (shift == 6 && (sp == src.len() || src[sp] != b'=')) {
                return None;
            }
            if shift == 6 {
                sp += 1;
            }
            break;
        }
        bits |= value(c)? << shift;
        shift -= 6;
        if shift < 0 {
            out.extend_from_slice(&[(bits >> 16) as u8, (bits >> 8) as u8, bits as u8]);
            shift = 18;
            bits = 0;
        }
    }
    match shift {
        6 => out.push((bits >> 16) as u8),
        0 => out.extend_from_slice(&[(bits >> 16) as u8, (bits >> 8) as u8]),
        12 => return None,
        _ => {}
    }
    (sp == src.len()).then_some(out)
}

fn other_info(value: &str) -> String {
    match java_base64(value) {
        Some(bytes) => format!(
            "{}\n{}",
            messages::string("pscanrules.xchromeloggerdata.otherinfo.msg"),
            java_utf8(&bytes)
        ),
        None => format!(
            "{} {value}",
            messages::string("pscanrules.xchromeloggerdata.otherinfo.error")
        ),
    }
}

#[derive(Default)]
pub struct XChromeLoggerData;

impl PassiveScanRule for XChromeLoggerData {
    fn plugin_id(&self) -> i32 {
        10052
    }

    fn name(&self) -> String {
        messages::string("pscanrules.xchromeloggerdata.name")
    }

    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        Some(BTreeMap::from(
            [
                ("OWASP_2025_A06", "https://owasp.org/Top10/2025/A06_2025-Insecure_Design/"),
                ("OWASP_2021_A04", "https://owasp.org/Top10/2021/A04_2021-Insecure_Design/"),
                ("OWASP_2017_A03", "https://owasp.org/www-project-top-ten/2017/A3_2017-Sensitive_Data_Exposure.html"),
                ("WSTG-v42-INFO-05", "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/01-Information_Gathering/05-Review_Webpage_Content_for_Information_Leakage"),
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
        let header = &msg.response_header;
        for field in header
            .header_values("X-ChromeLogger-Data")
            .iter()
            .chain(header.header_values("X-ChromePhp-Data"))
        {
            cx.raise(
                cx.new_alert()
                    .set_risk(RISK_MEDIUM)
                    .set_confidence(CONFIDENCE_HIGH)
                    .set_description(messages::string("pscanrules.xchromeloggerdata.desc"))
                    .set_other_info(other_info(field))
                    .set_solution(messages::string("pscanrules.xchromeloggerdata.soln"))
                    .set_reference(messages::string("pscanrules.xchromeloggerdata.refs"))
                    .set_evidence(field)
                    .set_cwe_id(532)
                    .set_wasc_id(13),
            )?;
        }
        Ok(())
    }
}
