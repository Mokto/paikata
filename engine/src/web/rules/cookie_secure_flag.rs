//! 10011 `CookieSecureFlagScanRule`.

use super::cookie_http_only::{
    cookie_name, has_attribute, is_expired, set_cookie_plus_name, set_cookie_values, tag, tag_map,
};
use crate::web::jericho::Source;
use crate::web::pscan::alert::{CONFIDENCE_MEDIUM, RISK_LOW};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use std::collections::BTreeMap;

#[derive(Default)]
pub struct CookieSecureFlag;

impl PassiveScanRule for CookieSecureFlag {
    fn plugin_id(&self) -> i32 {
        10011
    }
    fn name(&self) -> String {
        messages::string("pscanrules.cookiesecureflag.name")
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        tag_map(&[
            tag::OWASP_2025_A02_SEC_MISCONFIG,
            tag::OWASP_2021_A05_SEC_MISCONFIG,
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
        if !msg.request_header.is_secure() {
            return Ok(());
        }
        for value in set_cookie_values(msg) {
            if has_attribute(value, "Secure") || is_expired(value)? {
                continue;
            }
            let evidence = set_cookie_plus_name(&msg.response_header.to_string(), value)?;
            cx.raise(
                cx.new_alert()
                    .set_risk(RISK_LOW)
                    .set_confidence(CONFIDENCE_MEDIUM)
                    .set_description(messages::string("pscanrules.cookiesecureflag.desc"))
                    .set_param(cookie_name(value).unwrap_or_default())
                    .set_solution(messages::string("pscanrules.cookiesecureflag.soln"))
                    .set_reference(messages::string("pscanrules.cookiesecureflag.refs"))
                    .set_evidence(evidence.unwrap_or_default())
                    .set_cwe_id(614)
                    .set_wasc_id(13),
            )?;
        }
        Ok(())
    }
}
