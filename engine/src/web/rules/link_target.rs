//! 10108 `LinkTargetScanRule` (no trusted domains configured).

use super::cookie_http_only::{tag, tag_map};
use crate::web::jericho::{Element, Source};
use crate::web::message::uri::Uri;
use crate::web::pscan::alert::{CONFIDENCE_MEDIUM, RISK_MEDIUM, eq_ignore_case};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use std::collections::BTreeMap;

/// Whether a session context could hold both the page and the link (`getContextsForUrl` then
/// `isInContext(linkURIStr)`). Rules cannot see the session contexts; paikata's are
/// `<origin>/.*` (`web::origin`: http(s), dot-separated `[A-Za-z0-9-]` labels, optional port),
/// compiled case-insensitive with unescaped dots, so this asks whether any such origin matches
/// both URLs. ponytail: fail closed there; exact needs `ScanContext` to expose the contexts.
fn may_share_context(page: &str, link: &str) -> bool {
    let chars = |s: &str| -> Vec<char> {
        match s.find('?') {
            Some(i) if i > 0 => s[..i].chars().collect(),
            _ => s.chars().collect(),
        }
    };
    let (p, l) = (chars(page), chars(link));
    let both = |i: usize, f: &dyn Fn(char) -> bool| match (p.get(i), l.get(i)) {
        (Some(a), Some(b)) => f(*a) && a.eq_ignore_ascii_case(b),
        _ => false,
    };
    let Some(start) = ["http://", "https://"]
        .into_iter()
        .find(|x| {
            x.chars()
                .enumerate()
                .all(|(i, c)| both(i, &|a| a.eq_ignore_ascii_case(&c)))
        })
        .map(str::len)
    else {
        return false;
    };
    let label = |i| both(i, &|c: char| c.is_ascii_alphanumeric() || c == '-');
    let mut i = start;
    while i < p.len().min(l.len()) {
        if !label(i) {
            if i == start || !label(i - 1) {
                return false;
            }
        } else {
            let h = i + 1;
            if both(h, &|c| c == '/') {
                return true;
            }
            if both(h, &|c| c == ':') {
                let digits = (h + 1..)
                    .take_while(|&j| both(j, &|c| c.is_ascii_digit()))
                    .count();
                if (1..=5).contains(&digits) && both(h + 1 + digits, &|c| c == '/') {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

/// `isLinkFromOtherDomain` at MEDIUM threshold with no trusted domains: `None` when only the
/// session contexts could decide.
fn is_link_from_other_domain(msg: &HttpMessage, link: Option<&str>) -> Option<bool> {
    let Some(link) = link else {
        return Some(false);
    };
    if !link.starts_with("//")
        && (link.starts_with('/') || link.starts_with("./") || link.starts_with("../"))
    {
        return Some(false);
    }
    let Ok(uri) = Uri::new(link, true) else {
        return Some(false);
    };
    let Ok(Some(link_host)) = uri.host() else {
        return Some(false);
    };
    if msg
        .request_header
        .host_name()
        .is_some_and(|host| eq_ignore_case(&link_host, host))
    {
        return Some(false);
    }
    if may_share_context(&msg.request_header.uri().to_string(), &uri.to_string()) {
        return None;
    }
    Some(true)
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
        let mut elements = source.all_elements_named("a");
        elements.extend(source.all_elements_named("area"));
        for link in &elements {
            match is_link_from_other_domain(msg, link.attribute_value("href").as_deref()) {
                Some(false) => {}
                // Attribute reads leave the Source unchanged, so peeking at the outcome is safe.
                None if opener_target(link) => {
                    return Err(RuleError::Unsupported(
                        "10108: a session context may include the cross-domain link".into(),
                    ));
                }
                None => {}
                Some(true) if opener_target(link) => {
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
                Some(true) => {}
            }
        }
        Ok(())
    }
}
