//! 10015 `CacheControlScanRule`, plus commonlib's `ResourceIdentificationUtils`.

use super::cookie_http_only::{tag, tag_map};
use crate::web::jericho::Source;
use crate::web::message::header::status;
use crate::web::pscan::alert::{CONFIDENCE_LOW, RISK_INFO};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{
    AlertThreshold, HttpMessage, PassiveScanRule, RuleError, ScanContext,
};
use std::collections::BTreeMap;

fn escaped_path_ends_with(msg: &HttpMessage, extensions: &[&str]) -> bool {
    msg.request_header.uri().escaped_path().is_some_and(|path| {
        let path = path.as_bytes();
        extensions.iter().any(|ext| {
            path.len() >= ext.len()
                && path[path.len() - ext.len()..].eq_ignore_ascii_case(ext.as_bytes())
        })
    })
}

/// `ResourceIdentificationUtils.isJavaScript`.
pub(super) fn is_java_script(msg: &HttpMessage) -> bool {
    msg.response_header.is_java_script() || escaped_path_ends_with(msg, &[".js", ".jsx"])
}

/// `ResourceIdentificationUtils.isImage`.
pub(super) fn is_image(msg: &HttpMessage) -> bool {
    msg.response_header.is_image() || msg.request_header.is_image()
}

/// `ResourceIdentificationUtils.isCss`.
pub(super) fn is_css(msg: &HttpMessage) -> bool {
    msg.response_header.is_css() || msg.request_header.is_css()
}

/// Java's `List.toString()` of header values.
pub(super) fn list_to_string(values: &[String]) -> String {
    format!("[{}]", values.join(", "))
}

#[derive(Default)]
pub struct CacheControl;

impl PassiveScanRule for CacheControl {
    fn plugin_id(&self) -> i32 {
        10015
    }
    fn name(&self) -> String {
        messages::string("pscanrules.cachecontrol.name")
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
        if !(msg.request_header.is_secure()
            && msg.response_body.length() > 0
            && msg.request_header.method() != "POST"
            && !is_image(msg))
        {
            return Ok(());
        }
        if cx.alert_threshold() != AlertThreshold::Low
            && (status::is_redirection(msg.response_header.status_code())
                || cx.is_client_error(msg)
                || cx.is_server_error(msg)
                || !msg.response_header.is_text()
                || is_java_script(msg)
                || is_css(msg))
        {
            return Ok(());
        }
        let values = msg.response_header.header_values("cache-control");
        let headers = if values.is_empty() {
            String::new()
        } else {
            list_to_string(values).to_lowercase()
        };
        if headers.is_empty()
            || !headers.contains("no-store")
            || !headers.contains("no-cache")
            || !headers.contains("must-revalidate")
        {
            let mut evidence = headers.as_str();
            if evidence.len() >= 2 && evidence.starts_with('[') && evidence.ends_with(']') {
                evidence = &evidence[1..evidence.len() - 1];
            }
            cx.raise(
                cx.new_alert()
                    .set_risk(RISK_INFO)
                    .set_confidence(CONFIDENCE_LOW)
                    .set_description(messages::string("pscanrules.cachecontrol.desc"))
                    .set_param("cache-control")
                    .set_solution(messages::string("pscanrules.cachecontrol.soln"))
                    .set_reference(messages::string("pscanrules.cachecontrol.refs"))
                    .set_evidence(evidence)
                    .set_cwe_id(525)
                    .set_wasc_id(13),
            )?;
        }
        Ok(())
    }
}
