//! 10108 `LinkTargetScanRule` (no trusted domains configured).

use super::cookie_http_only::{tag, tag_map};
use crate::web::jericho::{Element, Source};
use crate::web::message::uri::Uri;
use crate::web::pscan::alert::{CONFIDENCE_MEDIUM, RISK_MEDIUM, eq_ignore_case};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use crate::web::pscan::store::ContextUrl;
use std::collections::BTreeMap;

/// `isLinkFromOtherDomain` at MEDIUM threshold with no trusted domains; `contexts` are the
/// session contexts holding the page.
fn is_link_from_other_domain(
    link: Option<&str>,
    host: Option<&str>,
    contexts: &[ContextUrl],
) -> bool {
    let Some(link) = link else {
        return false;
    };
    if !link.starts_with("//")
        && (link.starts_with('/') || link.starts_with("./") || link.starts_with("../"))
    {
        return false;
    }
    let Ok(uri) = Uri::new(link, true) else {
        return false;
    };
    let Ok(Some(link_host)) = uri.host() else {
        return false;
    };
    if host.is_some_and(|host| eq_ignore_case(&link_host, host)) {
        return false;
    }
    let link = uri.to_string();
    !contexts.iter().any(|c| c.is_included(&link))
}

/// `checkElement` at MEDIUM threshold, without raising.
fn opener_target(link: &Element) -> bool {
    if link.attribute_value("target").is_none() {
        return false;
    }
    link.attribute_value("rel")
        .map(|rel| rel.to_lowercase())
        .is_some_and(|rel| rel.contains("opener") && !rel.contains("noopener"))
}

#[derive(Default)]
pub struct LinkTarget;

impl PassiveScanRule for LinkTarget {
    fn plugin_id(&self) -> i32 {
        10108
    }
    fn name(&self) -> String {
        messages::string("pscanrules.linktarget.name")
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        tag_map(&[
            tag::OWASP_2025_A06_INSECURE_DESIGN,
            tag::OWASP_2021_A04_INSECURE_DESIGN,
            tag::OWASP_2017_A06_SEC_MISCONFIG,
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
        source: &Source,
    ) -> Result<(), RuleError> {
        if msg.response_body.length() == 0 || !msg.response_header.is_html() {
            return Ok(());
        }
        let host = msg.request_header.host_name();
        let page = msg.request_header.uri().to_string();
        let contexts: Vec<ContextUrl> = cx.contexts_for_url(&page).into_iter().cloned().collect();
        let mut elements = source.all_elements_named("a");
        elements.extend(source.all_elements_named("area"));
        for link in &elements {
            let href = link.attribute_value("href");
            if is_link_from_other_domain(href.as_deref(), host, &contexts) && opener_target(link) {
                return cx.raise(
                    cx.new_alert()
                        .set_risk(RISK_MEDIUM)
                        .set_confidence(CONFIDENCE_MEDIUM)
                        .set_description(messages::string("pscanrules.linktarget.desc"))
                        .set_solution(messages::string("pscanrules.linktarget.soln"))
                        .set_reference(messages::string("pscanrules.linktarget.refs"))
                        .set_evidence(link.text())
                        .set_cwe_id(1022),
                );
            }
        }
        Ok(())
    }
}
