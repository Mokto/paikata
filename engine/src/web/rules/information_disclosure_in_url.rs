//! 10024 `InformationDisclosureInUrlScanRule`.

use super::params::{
    URL_SENSITIVE_INFORMATION, find_credit_card, find_email, find_ssn, lower, tag, url_params,
};
use crate::web::pscan::alert::{AlertBuilder, CONFIDENCE_MEDIUM, RISK_INFO};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use std::collections::BTreeMap;

const PREFIX: &str = "pscanrules.informationdisclosureinurl.";

fn text(key: &str) -> String {
    messages::string(&format!("{PREFIX}{key}"))
}

fn units(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

#[derive(Default)]
pub struct InformationDisclosureInUrl;

fn build_alert(cx: &ScanContext, param: &str, evidence: &str, other: String) -> AlertBuilder {
    cx.new_alert()
        .set_risk(RISK_INFO)
        .set_confidence(CONFIDENCE_MEDIUM)
        .set_description(text("desc"))
        .set_param(param)
        .set_other_info(other)
        .set_solution(text("soln"))
        .set_evidence(evidence)
        .set_cwe_id(598)
        .set_wasc_id(13)
}

impl PassiveScanRule for InformationDisclosureInUrl {
    fn plugin_id(&self) -> i32 {
        10024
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
        for param in url_params(msg) {
            let name = lower(&param.name);
            if let Some(m) = URL_SENSITIVE_INFORMATION.iter().find(|m| name.contains(*m)) {
                let other = messages::format(
                    &format!("{PREFIX}otherinfo.sensitiveinfo"),
                    &[m, &param.name],
                );
                cx.raise(build_alert(cx, &param.name, &param.name, other))?;
            }
            let value = units(&param.value);
            if find_credit_card(&value).is_some() {
                cx.raise(build_alert(
                    cx,
                    &param.name,
                    &param.value,
                    text("otherinfo.cc"),
                ))?;
            }
            if find_email(&value).is_some() {
                cx.raise(build_alert(
                    cx,
                    &param.name,
                    &param.value,
                    text("otherinfo.email"),
                ))?;
            }
            if find_ssn(&value).is_some() {
                cx.raise(build_alert(
                    cx,
                    &param.name,
                    &param.value,
                    text("otherinfo.ssn"),
                ))?;
            }
        }
        Ok(())
    }
}
