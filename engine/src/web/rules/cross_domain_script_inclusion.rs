//! 10017 `CrossDomainScriptInclusionScanRule`.

use super::params::{lower, tag};
use crate::web::jericho::Source;
use crate::web::message::uri::{Uri, java_trim};
use crate::web::pscan::alert::{CONFIDENCE_MEDIUM, RISK_LOW};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use std::collections::BTreeMap;

const PREFIX: &str = "pscanrules.crossdomainscriptinclusion.";

fn text(key: &str) -> String {
    messages::string(&format!("{PREFIX}{key}"))
}

#[derive(Default)]
pub struct CrossDomainScriptInclusion;

/// `isScriptFromOtherDomain`. The rule's trusted-domains option is unset (no trusted domains).
fn is_script_from_other_domain(host: Option<&str>, script_url: &str) -> Result<bool, RuleError> {
    if !script_url.starts_with("//")
        && (script_url.starts_with('/')
            || script_url.starts_with("./")
            || script_url.starts_with("../"))
    {
        return Ok(false);
    }
    let Ok(script_uri) = Uri::new(script_url, true) else {
        return Ok(false);
    };
    let Ok(Some(script_host)) = script_uri.host() else {
        return Ok(false);
    };
    let Some(host) = host else {
        return Err(RuleError::Exception(
            "NullPointerException: request header host name is null".into(),
        ));
    };
    if lower(&script_host) == lower(host) {
        return Ok(false);
    }
    // At MEDIUM threshold ZAP drops a script whose URL is in a session context that also contains
    // the page. Rules cannot see the session contexts, and paikata's only context is the target
    // origin followed by `/.*`, whose unescaped dots match any character. ponytail: so fail closed
    // only where such a context could cover both hosts; arbitrary contexts need ScanContext to
    // expose them.
    let (a, b) = (lower(&script_host), lower(host));
    if a.chars().count() == b.chars().count()
        && a.chars()
            .zip(b.chars())
            .all(|(x, y)| x == y || x == '.' || y == '.')
    {
        return Err(RuleError::Unsupported(
            "10017: a session context may include the cross-domain script".into(),
        ));
    }
    Ok(true)
}

impl PassiveScanRule for CrossDomainScriptInclusion {
    fn plugin_id(&self) -> i32 {
        10017
    }
    fn name(&self) -> String {
        text("name")
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        tag::map(&[
            tag::OWASP_2025_A08,
            tag::OWASP_2021_A08,
            tag::SYSTEMIC,
            tag::PENTEST,
            tag::DEV_STD,
            tag::QA_STD,
        ])
    }
    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
        source: &Source,
    ) -> Result<(), RuleError> {
        if msg.response_body.length() == 0 || !msg.response_header.is_html() {
            return Ok(());
        }
        for script in source.all_elements_named("script") {
            let Some(src) = script.attribute_value("src") else {
                continue;
            };
            if !is_script_from_other_domain(msg.request_header.host_name(), &src)? {
                continue;
            }
            let integrity = script.attribute_value("integrity");
            if integrity.is_none_or(|i| java_trim(&i).is_empty()) {
                cx.raise(
                    cx.new_alert()
                        .set_risk(RISK_LOW)
                        .set_confidence(CONFIDENCE_MEDIUM)
                        .set_description(text("desc"))
                        .set_param(&src)
                        .set_solution(text("soln"))
                        .set_evidence(script.text())
                        .set_cwe_id(829)
                        .set_wasc_id(15),
                )?;
            }
        }
        Ok(())
    }
}
