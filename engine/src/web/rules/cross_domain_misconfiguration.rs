//! 10098 `CrossDomainMisconfigurationScanRule`.

use super::cookie_http_only::{tag, tag_map};
use crate::web::jericho::Source;
use crate::web::pscan::alert::{CONFIDENCE_MEDIUM, RISK_MEDIUM};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use std::collections::BTreeMap;

const ACCESS_CONTROL_ALLOW_ORIGIN: &str = "access-control-allow-origin";

/// `String.indexOf(needle, from)` in UTF-16 units, or -1.
pub(super) fn index_of_utf16(haystack: &[u16], needle: &[u16], from: usize) -> Option<usize> {
    if needle.is_empty() {
        return Some(from.min(haystack.len()));
    }
    haystack
        .get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|i| i + from)
}

/// `extractEvidence`: the index found in the lower-cased header applied to the original one.
fn extract_evidence(header: &str, name: &str) -> Result<String, RuleError> {
    let lower: Vec<u16> = header.to_lowercase().encode_utf16().collect();
    let name: Vec<u16> = name.encode_utf16().collect();
    let original: Vec<u16> = header.encode_utf16().collect();
    let out_of_bounds = || RuleError::Exception("StringIndexOutOfBoundsException".into());
    let start = index_of_utf16(&lower, &name, 0).ok_or_else(out_of_bounds)?;
    let end = index_of_utf16(&original, &[u16::from(b'\r')], start).ok_or_else(out_of_bounds)?;
    String::from_utf16(&original[start..end])
        .map_err(|_| RuleError::Unsupported("evidence splits a surrogate pair".into()))
}

#[derive(Default)]
pub struct CrossDomainMisconfiguration;

impl PassiveScanRule for CrossDomainMisconfiguration {
    fn plugin_id(&self) -> i32 {
        10098
    }
    fn name(&self) -> String {
        messages::string("pscanrules.crossdomain.name")
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        tag_map(&[
            tag::OWASP_2025_A01_BROKEN_AC,
            tag::OWASP_2021_A01_BROKEN_AC,
            tag::OWASP_2017_A05_BROKEN_AC,
            tag::SYSTEMIC,
            tag::POLICY_PENTEST,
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
        if msg.response_header.header(ACCESS_CONTROL_ALLOW_ORIGIN) != Some("*") {
            return Ok(());
        }
        let evidence = extract_evidence(
            &msg.response_header.to_string(),
            ACCESS_CONTROL_ALLOW_ORIGIN,
        )?;
        cx.raise(
            cx.new_alert()
                .set_risk(RISK_MEDIUM)
                .set_confidence(CONFIDENCE_MEDIUM)
                .set_description(messages::string("pscanrules.crossdomain.desc"))
                .set_other_info(messages::string("pscanrules.crossdomain.extrainfo"))
                .set_solution(messages::string("pscanrules.crossdomain.soln"))
                .set_reference(messages::string("pscanrules.crossdomain.refs"))
                .set_evidence(evidence)
                .set_cwe_id(264)
                .set_wasc_id(14),
        )
    }
}
