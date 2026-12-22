//! 10105 `InsecureAuthenticationScanRule`.

use super::cookie_http_only::{java_split, tag, tag_map};
use crate::web::jericho::Source;
use crate::web::message::uri::{java_trim, java_utf8};
use crate::web::pscan::alert::{CONFIDENCE_MEDIUM, RISK_HIGH, RISK_MEDIUM};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::LazyLock;

/// `Base64.getDecoder().decode(String)` (JDK 17): padding optional, leftover bits ignored,
/// anything after the padding rejected. `None` is its `IllegalArgumentException`.
fn java_base64_decode(s: &str) -> Option<Vec<u8>> {
    // decode(String) goes through ISO-8859-1, so any char above U+00FF is an invalid '?'.
    let src: Vec<u8> = s.chars().map(|c| u8::try_from(c).unwrap_or(b'?')).collect();
    if src.len() == 1 {
        return None;
    }
    let value = |b: u8| match b {
        b'A'..=b'Z' => Some(u32::from(b - b'A')),
        b'a'..=b'z' => Some(u32::from(b - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(b - b'0') + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    };
    let (mut out, mut bits, mut shift, mut sp) = (Vec::new(), 0u32, 18i32, 0);
    while sp < src.len() {
        let b = src[sp];
        sp += 1;
        let Some(v) = value(b) else {
            if b != b'=' {
                return None;
            }
            if shift == 18 || (shift == 6 && (sp == src.len() || src[sp] != b'=')) {
                return None;
            }
            if shift == 6 {
                sp += 1;
            }
            break;
        };
        bits |= v << shift;
        shift -= 6;
        if shift < 0 {
            out.extend([(bits >> 16) as u8, (bits >> 8) as u8, bits as u8]);
            shift = 18;
            bits = 0;
        }
    }
    match shift {
        6 => out.push((bits >> 16) as u8),
        0 => out.extend([(bits >> 16) as u8, (bits >> 8) as u8]),
        12 => return None,
        _ => {}
    }
    (sp == src.len()).then_some(out)
}

fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

#[derive(Default)]
pub struct InsecureAuthentication;

impl PassiveScanRule for InsecureAuthentication {
    fn plugin_id(&self) -> i32 {
        10105
    }
    fn name(&self) -> String {
        messages::string("pscanrules.insecureauthentication.name")
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        tag_map(&[
            tag::OWASP_2025_A01_BROKEN_AC,
            tag::OWASP_2025_A04_CRYPTO_FAIL,
            tag::OWASP_2025_A07_AUTH_FAIL,
            tag::OWASP_2021_A01_BROKEN_AC,
            tag::OWASP_2021_A02_CRYPO_FAIL,
            tag::OWASP_2017_A02_BROKEN_AUTH,
            tag::OWASP_2017_A03_DATA_EXPOSED,
            tag::WSTG_V42_ATHN_01_CREDS_NO_CRYPTO,
            tag::POLICY_PENTEST,
            tag::POLICY_DEV_STD,
            tag::POLICY_QA_STD,
        ])
    }
    fn scan_http_request_send(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
    ) -> Result<(), RuleError> {
        static DIGEST_USERNAME: LazyLock<Regex> = LazyLock::new(|| {
            // Java `.*username="([^"]+)".*` with matches(); `.` excludes Java line terminators.
            Regex::new(
                r#"\A[^\n\r\x{85}\x{2028}\x{2029}]*username="([^"]+)"[^\n\r\x{85}\x{2028}\x{2029}]*\z"#,
            )
            .expect("digest username pattern")
        });
        if msg.request_header.is_secure() {
            return Ok(());
        }
        let uri = msg.request_header.uri().to_string();
        let method = msg.request_header.method();
        for value in msg.request_header.header_values("authorization") {
            // Only ASCII letters lower-case to the letters of "basic " and "digest ".
            if !starts_with_ignore_ascii_case(value, "basic ")
                && !starts_with_ignore_ascii_case(value, "digest ")
            {
                continue;
            }
            let mechanism = java_trim(&value[..6]);
            let (risk, extra_info) = if mechanism.eq_ignore_ascii_case("basic") {
                let parts = java_split(value, ' ');
                if parts.len() != 2 {
                    continue;
                }
                let (username, password) = match java_base64_decode(parts[1]) {
                    Some(bytes) => {
                        let decoded = java_utf8(&bytes);
                        match decoded.split_once(':') {
                            Some((u, p)) => (u.to_string(), Some(p.to_string())),
                            None => (decoded, None),
                        }
                    }
                    None => ("null".to_string(), None),
                };
                let risk = if password.is_some() {
                    RISK_HIGH
                } else {
                    RISK_MEDIUM
                };
                let password = password.unwrap_or_else(|| "null".to_string());
                (
                    risk,
                    messages::format(
                        "pscanrules.authenticationcredentialscaptured.alert.basicauth.extrainfo",
                        &[method, &uri, mechanism, &username, &password],
                    ),
                )
            } else {
                let Some((_, rest)) = value.split_once(' ') else {
                    continue;
                };
                let Some(username) = DIGEST_USERNAME.captures(rest).map(|c| c[1].to_string())
                else {
                    continue;
                };
                (
                    RISK_MEDIUM,
                    messages::format(
                        "pscanrules.authenticationcredentialscaptured.alert.digestauth.extrainfo",
                        &[method, &uri, mechanism, &username, rest],
                    ),
                )
            };
            cx.raise(
                cx.new_alert()
                    .set_name(messages::string(
                        "pscanrules.authenticationcredentialscaptured.name",
                    ))
                    .set_risk(risk)
                    .set_confidence(CONFIDENCE_MEDIUM)
                    .set_description(messages::string(
                        "pscanrules.authenticationcredentialscaptured.desc",
                    ))
                    .set_other_info(extra_info)
                    .set_solution(messages::string(
                        "pscanrules.authenticationcredentialscaptured.soln",
                    ))
                    .set_reference(messages::string(
                        "pscanrules.authenticationcredentialscaptured.refs",
                    ))
                    .set_cwe_id(287)
                    .set_wasc_id(1)
                    .set_alert_ref("10105-1"),
            )?;
        }
        Ok(())
    }
    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
        _source: &Source,
    ) -> Result<(), RuleError> {
        if msg.request_header.is_secure() {
            return Ok(());
        }
        for auth in msg.response_header.header_values("www-authenticate") {
            let lower = auth.to_lowercase();
            if lower.contains("basic") || lower.contains("digest") {
                cx.raise(
                    cx.new_alert()
                        .set_risk(RISK_MEDIUM)
                        .set_confidence(CONFIDENCE_MEDIUM)
                        .set_description(messages::string("pscanrules.insecureauthentication.desc"))
                        .set_solution(messages::string("pscanrules.insecureauthentication.soln"))
                        .set_reference(messages::string("pscanrules.insecureauthentication.refs"))
                        .set_evidence(format!("www-authenticate: {auth}"))
                        .set_cwe_id(326)
                        .set_wasc_id(4)
                        .set_alert_ref("10105-2"),
                )?;
            }
        }
        Ok(())
    }
}
