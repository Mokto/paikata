//! 90033 `CookieLooselyScopedScanRule`.

use super::cookie_http_only::{tag, tag_map};
use crate::web::jericho::Source;
use crate::web::message::cookie::{self, HttpCookie};
use crate::web::message::header::{SET_COOKIE, SET_COOKIE2};
use crate::web::pscan::alert::{CONFIDENCE_LOW, RISK_INFO};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use std::collections::BTreeMap;

#[derive(Default)]
pub struct CookieLooselyScoped;

fn npe() -> RuleError {
    RuleError::Exception("NullPointerException".into())
}

/// `isLooselyScopedCookie(cookie, originDomain)`.
fn is_loosely_scoped(cookie: &HttpCookie, origin: Option<&str>) -> Result<bool, RuleError> {
    let Some(domain) = cookie.domain.as_deref().filter(|d| !d.is_empty()) else {
        return Ok(false);
    };
    let domain = domain.to_lowercase();
    let origin = origin.ok_or_else(npe)?.to_lowercase();
    let domain = domain.strip_prefix('.').unwrap_or(&domain);
    if domain == origin || domain.encode_utf16().count() > origin.encode_utf16().count() {
        return Ok(false);
    }
    Ok(origin.ends_with(&format!(".{domain}")))
}

/// Java 17 `\b` word chars: `Character.isLetterOrDigit` or `_`. Non-ASCII neighbours (letters,
/// non-spacing marks) are not modelled.
fn word(c: Option<char>) -> Result<bool, RuleError> {
    match c {
        None => Ok(false),
        Some(c) if c.is_ascii() => Ok(c.is_ascii_alphanumeric() || c == '_'),
        Some(_) => Err(RuleError::Unsupported(
            "\\b next to a non-ASCII character".into(),
        )),
    }
}

/// `Pattern.compile("\\bdomain\\b\\s*=\\s*[^;]+", CASE_INSENSITIVE)` matches, in `find()` order.
fn domain_matches(header: &str) -> Result<Vec<&str>, RuleError> {
    let mut out = Vec::new();
    let mut from = 0;
    'scan: while from < header.len() {
        for (i, _) in header[from..].char_indices().map(|(i, c)| (i + from, c)) {
            let end = i + "domain".len();
            if header.len() < end || !header.as_bytes()[i..end].eq_ignore_ascii_case(b"domain") {
                continue;
            }
            if word(header[..i].chars().next_back())? || word(header[end..].chars().next())? {
                continue;
            }
            let rest = &header[end..];
            let rest = rest.trim_start_matches([' ', '\t', '\n', '\u{b}', '\u{c}', '\r']);
            let Some(value) = rest.strip_prefix('=') else {
                continue;
            };
            let stop = value.find(';').unwrap_or(value.len());
            if stop == 0 {
                continue;
            }
            let m_end = header.len() - value.len() + stop;
            out.push(&header[i..m_end]);
            from = m_end;
            continue 'scan;
        }
        break;
    }
    Ok(out)
}

/// `extractEvidence(msg, cookie)`.
fn extract_evidence(msg: &HttpMessage, cookie: &HttpCookie) -> Result<Option<String>, RuleError> {
    let domain = cookie.domain.as_deref().unwrap_or_default();
    let headers = msg
        .response_header
        .header_values(SET_COOKIE)
        .iter()
        .chain(msg.response_header.header_values(SET_COOKIE2));
    for header in headers {
        let parsed = cookie::parse(header)
            .map_err(|e| RuleError::Exception(format!("IllegalArgumentException: {e}")))?;
        for parsed_cookie in parsed {
            if parsed_cookie.name != cookie.name {
                continue;
            }
            if parsed_cookie.domain.as_deref().ok_or_else(npe)? != domain {
                continue;
            }
            for evidence in domain_matches(header)? {
                if evidence.to_lowercase().contains(domain) {
                    return Ok(Some(evidence.to_string()));
                }
            }
        }
    }
    Ok(None)
}

impl PassiveScanRule for CookieLooselyScoped {
    fn plugin_id(&self) -> i32 {
        90033
    }
    fn name(&self) -> String {
        messages::string("pscanrules.cookielooselyscoped.name")
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        tag_map(&[
            tag::OWASP_2025_A08_INTEGRITY_FAIL,
            tag::OWASP_2021_A08_INTEGRITY_FAIL,
            tag::OWASP_2017_A06_SEC_MISCONFIG,
            tag::WSTG_V42_SESS_02_COOKIE_ATTRS,
            tag::SYSTEMIC,
            tag::POLICY_PENTEST,
            tag::POLICY_DEV_STD,
            tag::POLICY_QA_STD,
        ])
    }
    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
        _source: &Source,
    ) -> Result<(), RuleError> {
        let host = msg.request_header.host_name();
        let mut loose = Vec::new();
        for cookie in msg.response_header.http_cookies(host) {
            if is_loosely_scoped(&cookie, host)? {
                loose.push(cookie);
            }
        }
        let Some(first) = loose.first() else {
            return Ok(());
        };
        let evidence = extract_evidence(msg, first)?;
        let cookies: String = loose
            .iter()
            .map(|c| {
                messages::format(
                    "pscanrules.cookielooselyscoped.extrainfo.cookie",
                    &[&c.name],
                )
            })
            .collect();
        cx.raise(
            cx.new_alert()
                .set_risk(RISK_INFO)
                .set_confidence(CONFIDENCE_LOW)
                .set_description(messages::string("pscanrules.cookielooselyscoped.desc"))
                .set_evidence(evidence.unwrap_or_default())
                .set_other_info(messages::format(
                    "pscanrules.cookielooselyscoped.extrainfo",
                    &[host.unwrap_or("null"), &cookies],
                ))
                .set_solution(messages::string("pscanrules.cookielooselyscoped.soln"))
                .set_reference(messages::string("pscanrules.cookielooselyscoped.refs"))
                .set_cwe_id(565)
                .set_wasc_id(15),
        )
    }
}
