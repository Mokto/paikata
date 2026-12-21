//! 10020 `AntiClickjackingScanRule`.

use crate::web::jericho::Source;
use crate::web::message::header::status;
use crate::web::pscan::alert::{
    AlertBuilder, CONFIDENCE_MEDIUM, RISK_LOW, RISK_MEDIUM, eq_ignore_case,
};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{
    AlertThreshold, HttpMessage, PassiveScanRule, RuleError, ScanContext,
};
use std::collections::BTreeMap;

const PREFIX: &str = "pscanrules.anticlickjacking.";
const X_FRAME_OPTION: &str = "x-frame-options";

#[derive(Clone, Copy)]
enum VulnType {
    Missing = 1,
    MultipleHeaders = 2,
    Meta = 3,
    MalformedSetting = 4,
}

impl VulnType {
    fn element(self, element: &str) -> String {
        let key = match self {
            VulnType::Missing => "missing.",
            VulnType::MultipleHeaders => "multiple.header.",
            VulnType::Meta => "compliance.meta.",
            VulnType::MalformedSetting => "compliance.malformed.setting.",
        };
        messages::string(&format!("{PREFIX}{key}{element}"))
    }
}

#[derive(Default)]
pub struct AntiClickjacking {
    included_in_csp: bool,
}

impl AntiClickjacking {
    fn build_alert(&self, cx: &ScanContext, evidence: &str, vt: VulnType) -> AlertBuilder {
        let (risk, other) = if self.included_in_csp {
            (RISK_LOW, messages::string(&format!("{PREFIX}incInCsp")))
        } else {
            (RISK_MEDIUM, String::new())
        };
        cx.new_alert()
            .set_name(vt.element("name"))
            .set_risk(risk)
            .set_confidence(CONFIDENCE_MEDIUM)
            .set_description(vt.element("desc"))
            .set_param(X_FRAME_OPTION)
            .set_other_info(other)
            .set_solution(vt.element("soln"))
            .set_reference(vt.element("refs"))
            .set_evidence(evidence)
            .set_cwe_id(1021)
            .set_wasc_id(15)
            .set_alert_ref(format!("10020-{}", vt as i32))
    }
}

fn meta_xfo_evidence(source: &Source) -> Option<String> {
    source
        .all_elements_named("meta")
        .into_iter()
        .find(|meta| {
            meta.attribute_value("http-equiv")
                .is_some_and(|v| eq_ignore_case(X_FRAME_OPTION, &v))
        })
        .map(|meta| meta.text())
}

impl PassiveScanRule for AntiClickjacking {
    fn plugin_id(&self) -> i32 {
        10020
    }

    fn name(&self) -> String {
        messages::string(&format!("{PREFIX}name"))
    }

    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        Some(BTreeMap::from(
            [
                ("OWASP_2025_A02", "https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/"),
                ("OWASP_2021_A05", "https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/"),
                ("OWASP_2017_A06", "https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration.html"),
                ("WSTG-v42-CLNT-09", "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/11-Client-side_Testing/09-Testing_for_Clickjacking"),
                ("SYSTEMIC", "https://www.zaproxy.org/docs/desktop/addons/common-library/alerttags/#systemic"),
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
        let low = cx.alert_threshold() == AlertThreshold::Low;
        let header = &msg.response_header;
        if !low && !header.is_html() {
            return Ok(());
        }
        if msg.response_body.length() == 0 || !header.is_text() {
            return Ok(());
        }
        if !low
            && (cx.is_server_error(msg)
                || cx.is_client_error(msg)
                || status::is_redirection(header.status_code()))
        {
            return Ok(());
        }
        let csp = header.header_values("Content-Security-Policy");
        self.included_in_csp =
            !csp.is_empty() && format!("[{}]", csp.join(", ")).contains("frame-ancestors");
        if self.included_in_csp && !low {
            return Ok(());
        }
        let xfo = header.header_values(X_FRAME_OPTION);
        if xfo.is_empty() {
            cx.raise(self.build_alert(cx, "", VulnType::Missing))?;
        } else {
            for param in xfo {
                let lower = param.to_lowercase();
                if !lower.contains("deny") && !lower.contains("sameorigin") {
                    cx.raise(self.build_alert(cx, param, VulnType::MalformedSetting))?;
                }
            }
            if xfo.len() > 1 {
                cx.raise(self.build_alert(cx, "", VulnType::MultipleHeaders))?;
            }
        }
        if let Some(meta) = meta_xfo_evidence(source) {
            cx.raise(self.build_alert(cx, &meta, VulnType::Meta))?;
        }
        Ok(())
    }
}
