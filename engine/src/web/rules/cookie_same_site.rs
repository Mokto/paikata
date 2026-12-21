//! 10054 `CookieSameSiteScanRule`.

use super::cookie_http_only::{
    attribute_value, cookie_name, is_expired, set_cookie_plus_name, tag, tag_map,
};
use crate::web::jericho::Source;
use crate::web::message::header::{SET_COOKIE, SET_COOKIE2};
use crate::web::pscan::alert::{AlertBuilder, CONFIDENCE_MEDIUM, RISK_LOW, eq_ignore_case};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{
    AlertThreshold, HttpMessage, PassiveScanRule, RuleError, ScanContext,
};
use std::collections::BTreeMap;

#[derive(Default)]
pub struct CookieSameSite;

const PREFIX: &str = "pscanrules.cookiesamesite.";

fn msg_key(key: &str) -> String {
    messages::string(&format!("{PREFIX}{key}"))
}

impl CookieSameSite {
    fn check_cookies(
        cx: &mut ScanContext,
        msg: &HttpMessage,
        header: &str,
    ) -> Result<(), RuleError> {
        for cookie in msg.response_header.header_values(header) {
            if is_expired(cookie)? {
                continue;
            }
            let (name, desc, alert_ref) = match attribute_value(cookie, "SameSite") {
                None => (None, "desc", "10054-1"),
                Some(v)
                    if eq_ignore_case(v, "None")
                        && cx.alert_threshold() != AlertThreshold::High =>
                {
                    (Some("none.name"), "none.desc", "10054-2")
                }
                Some(v)
                    if !(eq_ignore_case(v, "Strict")
                        || eq_ignore_case(v, "Lax")
                        || eq_ignore_case(v, "None")) =>
                {
                    (Some("badval.name"), "badval.desc", "10054-3")
                }
                Some(_) => continue,
            };
            let header = msg.response_header.to_string();
            let alert = Self::build(cx, &header, cookie)?;
            let alert = match name {
                Some(key) => alert.set_name(msg_key(key)),
                None => alert,
            };
            cx.raise(
                alert
                    .set_description(msg_key(desc))
                    .set_alert_ref(alert_ref),
            )?;
        }
        Ok(())
    }

    fn build(cx: &ScanContext, header: &str, cookie: &str) -> Result<AlertBuilder, RuleError> {
        Ok(cx
            .new_alert()
            .set_risk(RISK_LOW)
            .set_confidence(CONFIDENCE_MEDIUM)
            .set_param(cookie_name(cookie).unwrap_or_default())
            .set_solution(msg_key("soln"))
            .set_reference(msg_key("refs"))
            .set_evidence(set_cookie_plus_name(header, cookie)?.unwrap_or_default())
            .set_cwe_id(1275)
            .set_wasc_id(13))
    }
}

impl PassiveScanRule for CookieSameSite {
    fn plugin_id(&self) -> i32 {
        10054
    }
    fn name(&self) -> String {
        msg_key("name")
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        tag_map(&[
            tag::OWASP_2025_A01_BROKEN_AC,
            tag::OWASP_2021_A01_BROKEN_AC,
            tag::OWASP_2017_A05_BROKEN_AC,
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
        Self::check_cookies(cx, msg, SET_COOKIE)?;
        Self::check_cookies(cx, msg, SET_COOKIE2)
    }
}
