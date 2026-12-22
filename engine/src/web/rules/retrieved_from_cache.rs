//! 10050 `RetrievedFromCacheScanRule`.

use super::cookie_http_only::{tag, tag_map};
use crate::web::jericho::Source;
use crate::web::message::uri::java_parse_long;
use crate::web::pscan::alert::{CONFIDENCE_MEDIUM, RISK_INFO};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use std::collections::BTreeMap;

#[derive(Default)]
pub struct RetrievedFromCache;

fn raise(cx: &mut ScanContext, evidence: &str, compliant: bool) -> Result<(), RuleError> {
    cx.raise(
        cx.new_alert()
            .set_risk(RISK_INFO)
            .set_confidence(CONFIDENCE_MEDIUM)
            .set_description(messages::string("pscanrules.retrievedfromcache.desc"))
            .set_solution(messages::string("pscanrules.retrievedfromcache.soln"))
            .set_reference(messages::string("pscanrules.retrievedfromcache.refs"))
            .set_cwe_id(525)
            .set_evidence(evidence)
            .set_other_info(if compliant {
                messages::string("pscanrules.retrievedfromcache.extrainfo.http11ageheader")
            } else {
                String::new()
            })
            .set_alert_ref(if compliant { "10050-2" } else { "10050-1" }),
    )
}

impl PassiveScanRule for RetrievedFromCache {
    fn plugin_id(&self) -> i32 {
        10050
    }
    fn name(&self) -> String {
        messages::string("pscanrules.retrievedfromcache.name")
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        tag_map(&[
            tag::OWASP_2025_A07_AUTH_FAIL,
            tag::OWASP_2021_A07_AUTH_FAIL,
            tag::OWASP_2017_A02_BROKEN_AUTH,
            tag::WSTG_V42_ATHN_06_CACHE_WEAKNESS,
            tag::SYSTEMIC,
            tag::POLICY_PENTEST,
        ])
    }
    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
        _source: &Source,
    ) -> Result<(), RuleError> {
        // Empty pieces of Java's split(",") can never be a HIT, so plain split is equivalent.
        for value in msg.response_header.header_values("X-Cache") {
            for details in value.split(',') {
                let details = details.strip_prefix(' ').unwrap_or(details);
                let first = details.split(' ').next().unwrap_or_default();
                if first.to_uppercase() == "HIT" {
                    return raise(cx, details, false);
                }
            }
        }
        for value in msg.response_header.header_values("Age") {
            if java_parse_long(value).is_some_and(|age| age >= 0) {
                return raise(cx, &format!("Age: {value}"), true);
            }
        }
        Ok(())
    }
}
