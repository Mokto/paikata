//! 10038 `ContentSecurityPolicyMissingScanRule`.

use crate::web::jericho::Source;
use crate::web::message::header::status;
use crate::web::pscan::alert::{
    AlertBuilder, CONFIDENCE_HIGH, RISK_INFO, RISK_MEDIUM, eq_ignore_case,
};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{
    AlertThreshold, HttpMessage, PassiveScanRule, RuleError, ScanContext,
};
use std::collections::BTreeMap;

const CONTENT_SECURITY_POLICY: &str = "content-security-policy";

fn attr(key: &str) -> String {
    messages::string(&format!("pscanrules.contentsecuritypolicymissing.{key}"))
}

/// `CspUtils.hasMetaCsp`.
pub(super) fn has_meta_csp(source: &Source) -> bool {
    source.all_elements_named("meta").iter().any(|meta| {
        meta.attribute_value("http-equiv")
            .is_some_and(|v| eq_ignore_case(CONTENT_SECURITY_POLICY, &v))
    })
}

#[derive(Default)]
pub struct CspMissing;

fn build_alert(cx: &ScanContext, risk: i32, num: i32) -> AlertBuilder {
    cx.new_alert()
        .set_risk(risk)
        .set_confidence(CONFIDENCE_HIGH)
        .set_cwe_id(693)
        .set_wasc_id(15)
        .set_solution(attr("soln"))
        .set_reference(attr("refs"))
        .set_alert_ref(format!("10038-{num}"))
}

impl PassiveScanRule for CspMissing {
    fn plugin_id(&self) -> i32 {
        10038
    }

    fn name(&self) -> String {
        attr("name")
    }

    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        Some(BTreeMap::from(
            [
                (
                    "OWASP_2025_A02",
                    "https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/",
                ),
                (
                    "OWASP_2021_A05",
                    "https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/",
                ),
                (
                    "OWASP_2017_A06",
                    "https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration.html",
                ),
                (
                    "SYSTEMIC",
                    "https://www.zaproxy.org/docs/desktop/addons/common-library/alerttags/#systemic",
                ),
                ("POLICY_PENTEST", ""),
                ("POLICY_QA_STD", ""),
            ]
            .map(|(k, v)| (k.to_string(), v.to_string())),
        ))
    }

    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
        source: &Source,
    ) -> Result<(), RuleError> {
        let header = &msg.response_header;
        if (!header.is_html() || status::is_redirection(header.status_code()))
            && cx.alert_threshold() != AlertThreshold::Low
        {
            return Ok(());
        }
        if header.header_values(CONTENT_SECURITY_POLICY).is_empty() && !has_meta_csp(source) {
            cx.raise(build_alert(cx, RISK_MEDIUM, 1).set_description(attr("desc")))?;
        }
        if !header.header_values("X-Content-Security-Policy").is_empty()
            || !header.header_values("X-WebKit-CSP").is_empty()
        {
            cx.raise(
                build_alert(cx, RISK_INFO, 2)
                    .set_name(attr("obs.name"))
                    .set_description(attr("obs.desc")),
            )?;
        }
        if !header
            .header_values("Content-Security-Policy-Report-Only")
            .is_empty()
        {
            cx.raise(
                build_alert(cx, RISK_INFO, 3)
                    .set_name(attr("ro.name"))
                    .set_description(attr("ro.desc"))
                    .set_reference(attr("ro.refs")),
            )?;
        }
        Ok(())
    }
}
