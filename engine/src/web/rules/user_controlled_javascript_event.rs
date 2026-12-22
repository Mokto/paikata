//! 10043 `UserControlledJavascriptEventScanRule`.

use super::params::{HtmlParameter, form_and_url_params, lower, split, tag};
use crate::web::jericho::{Attribute, Source};
use crate::web::pscan::alert::{CONFIDENCE_LOW, RISK_INFO, eq_ignore_case};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use std::collections::BTreeMap;

const PREFIX: &str = "pscanrules.usercontrolledjavascriptevent.";

/// Sorted, as `Arrays.binarySearch` needs.
const JAVASCRIPT_EVENTS: [&str; 38] = [
    "onabort",
    "onbeforeunload",
    "onblur",
    "onchange",
    "onclick",
    "oncontextmenu",
    "ondblclick",
    "ondrag",
    "ondragend",
    "ondragenter",
    "ondragleave",
    "ondragover",
    "ondragstart",
    "ondrop",
    "onerror",
    "onfocus",
    "onhashchange",
    "onkeydown",
    "onkeypress",
    "onkeyup",
    "onload",
    "onmessage",
    "onmousedown",
    "onmousemove",
    "onmouseout",
    "onmouseover",
    "onmouseup",
    "onmousewheel",
    "onoffline",
    "ononline",
    "onpopstate",
    "onreset",
    "onresize",
    "onscroll",
    "onselect",
    "onstorage",
    "onsubmit",
    "onunload",
];

fn text(key: &str) -> String {
    messages::string(&format!("{PREFIX}{key}"))
}

#[derive(Default)]
pub struct UserControlledJavascriptEvent;

fn is_response_html(msg: &HttpMessage) -> bool {
    msg.response_header
        .header("content-type")
        .is_some_and(|ct| {
            ct.contains("text/html")
                || ct.contains("application/xhtml+xml")
                || ct.contains("application/xhtml")
        })
}

fn check_event(
    cx: &mut ScanContext,
    msg: &HttpMessage,
    attribute: &Attribute,
    param: &HtmlParameter,
) -> Result<(), RuleError> {
    let Some(value) = &attribute.value else {
        return Err(RuleError::Exception(
            "NullPointerException: attribute.getValue() is null".into(),
        ));
    };
    for s in split(value, &[';', '=', ',', ':']) {
        if eq_ignore_case(s, &param.value) {
            let other = messages::format(
                &format!("{PREFIX}extrainfo"),
                &[
                    &msg.request_header.uri().to_string(),
                    &attribute.name,
                    value,
                    &param.value,
                ],
            );
            cx.raise(
                cx.new_alert()
                    .set_risk(RISK_INFO)
                    .set_confidence(CONFIDENCE_LOW)
                    .set_description(text("desc"))
                    .set_param(&param.name)
                    .set_other_info(other)
                    .set_solution(text("soln"))
                    .set_reference(text("refs"))
                    .set_cwe_id(20)
                    .set_wasc_id(20),
            )?;
        }
    }
    Ok(())
}

impl PassiveScanRule for UserControlledJavascriptEvent {
    fn plugin_id(&self) -> i32 {
        10043
    }
    fn name(&self) -> String {
        text("name")
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        tag::map(&[
            tag::OWASP_2025_A05,
            tag::OWASP_2021_A03,
            tag::OWASP_2017_A01,
            tag::PENTEST,
        ])
    }
    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
        source: &Source,
    ) -> Result<(), RuleError> {
        if !cx.is_page_200(msg) || !is_response_html(msg) {
            return Ok(());
        }
        let params = form_and_url_params(msg)?;
        if params.is_empty() {
            return Ok(());
        }
        for element in source.all_elements() {
            let Some(attributes) = element.start_tag().attributes() else {
                continue;
            };
            for attribute in &attributes {
                if JAVASCRIPT_EVENTS
                    .binary_search(&lower(&attribute.name).as_str())
                    .is_ok()
                {
                    for param in params.iter().filter(|p| !p.value.is_empty()) {
                        check_event(cx, msg, attribute, param)?;
                    }
                }
            }
        }
        Ok(())
    }
}
