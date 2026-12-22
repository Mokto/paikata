//! 10025 `InformationDisclosureReferrerScanRule`.

use super::binlist;
use super::params::{
    URL_SENSITIVE_INFORMATION, find_credit_card, find_email, find_ssn, lower, tag,
};
use crate::web::message::uri::Uri;
use crate::web::pscan::alert::{AlertBuilder, CONFIDENCE_HIGH, CONFIDENCE_MEDIUM, RISK_INFO};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use std::collections::BTreeMap;

const PREFIX: &str = "pscanrules.informationdisclosurereferrer.";

fn text(key: &str) -> String {
    messages::string(&format!("{PREFIX}{key}"))
}

#[derive(Default)]
pub struct InformationDisclosureReferrer;

fn build_alert(cx: &ScanContext, evidence: &str, other: String) -> AlertBuilder {
    cx.new_alert()
        .set_risk(RISK_INFO)
        .set_description(text("desc"))
        .set_solution(text("soln"))
        .set_cwe_id(598)
        .set_wasc_id(13)
        .set_confidence(CONFIDENCE_MEDIUM)
        .set_other_info(other)
        .set_evidence(evidence)
}

fn npe() -> RuleError {
    RuleError::Exception("NullPointerException: request host name".into())
}

/// `isRequestedURLSameDomainAsHTTPReferrer`.
fn same_domain(host: Option<&str>, referrer: &str) -> Result<bool, RuleError> {
    if referrer.starts_with('/') {
        return Ok(true);
    }
    let Ok(uri) = Uri::new(referrer, true) else {
        return Ok(false);
    };
    match uri.host() {
        Ok(Some(referrer_host)) => Ok(lower(&referrer_host) == lower(host.ok_or_else(npe)?)),
        _ => Ok(false),
    }
}

/// `doesURLContainsSensitiveInformation`: the original-case text at the lowercased match.
fn sensitive_information(url: &str) -> Result<Option<String>, RuleError> {
    let original: Vec<u16> = url.encode_utf16().collect();
    let lc: Vec<u16> = lower(url).encode_utf16().collect();
    for m in URL_SENSITIVE_INFORMATION {
        let m: Vec<u16> = m.encode_utf16().collect();
        if let Some(start) = lc.windows(m.len()).position(|w| w == m) {
            let found = original.get(start..start + m.len()).ok_or_else(|| {
                RuleError::Exception("StringIndexOutOfBoundsException: substring".into())
            })?;
            return String::from_utf16(found)
                .map(Some)
                .map_err(|_| RuleError::Unsupported("evidence splits a surrogate pair".into()));
        }
    }
    Ok(None)
}

/// `PiiUtils.isValidLuhn` over the ASCII digits of a credit card match.
fn is_valid_luhn(digits: &[u16]) -> bool {
    let parity = digits.len() % 2;
    let sum: u32 = digits
        .iter()
        .enumerate()
        .map(|(i, &u)| {
            let d = u32::from(u - u16::from(b'0'));
            match (i % 2 == parity, d * 2) {
                (true, d2) if d2 > 9 => d2 - 9,
                (true, d2) => d2,
                (false, _) => d,
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

fn span(t: &[u16], (s, e): (usize, usize)) -> String {
    String::from_utf16_lossy(&t[s..e])
}

impl PassiveScanRule for InformationDisclosureReferrer {
    fn plugin_id(&self) -> i32 {
        10025
    }
    fn name(&self) -> String {
        text("name")
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        tag::map(&[
            tag::OWASP_2025_A01,
            tag::OWASP_2021_A01,
            tag::OWASP_2017_A03,
            tag::SYSTEMIC,
            tag::PENTEST,
            tag::DEV_STD,
            tag::QA_STD,
        ])
    }
    fn scan_http_request_send(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
    ) -> Result<(), RuleError> {
        let header = &msg.request_header;
        let Some(first) = header.header("referer") else {
            return Ok(());
        };
        if same_domain(header.host_name(), first)? {
            return Ok(());
        }
        for referrer in header.header_values("referer") {
            if let Some(evidence) = sensitive_information(referrer)? {
                cx.raise(build_alert(cx, &evidence, text("otherinfo.sensitiveinfo")))?;
            }
            let t: Vec<u16> = referrer.encode_utf16().collect();
            if let Some((s, e)) = find_credit_card(&t)
                && is_valid_luhn(&t[s..e])
            {
                let evidence = span(&t, (s, e));
                let mut other = text("otherinfo.cc");
                let rec = binlist::get(&evidence);
                if let Some(rec) = &rec {
                    other = format!("{other}\n{}", binlist::record_string(PREFIX, rec));
                }
                let confidence = if rec.is_some() {
                    CONFIDENCE_HIGH
                } else {
                    CONFIDENCE_MEDIUM
                };
                cx.raise(build_alert(cx, &evidence, other).set_confidence(confidence))?;
            }
            if let Some(m) = find_email(&t) {
                cx.raise(build_alert(cx, &span(&t, m), text("otherinfo.email")))?;
            }
            if let Some(m) = find_ssn(&t) {
                cx.raise(build_alert(cx, &span(&t, m), text("otherinfo.ssn")))?;
            }
        }
        Ok(())
    }
}
