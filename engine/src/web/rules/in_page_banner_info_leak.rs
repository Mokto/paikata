//! 10009 `InPageBannerInfoLeakScanRule`.

use super::params::tag;
use crate::web::jericho::Source;
use crate::web::pscan::alert::{CONFIDENCE_HIGH, RISK_LOW};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::LazyLock;

const PREFIX: &str = "pscanrules.inpagebanner.";

fn text(key: &str) -> String {
    messages::string(&format!("{PREFIX}{key}"))
}

/// `BannerPattern` in order. `CASE_INSENSITIVE` without `UNICODE_CASE` folds ASCII only, and
/// `\d` is `[0-9]`.
static BANNER_PATTERNS: LazyLock<[Regex; 5]> = LazyLock::new(|| {
    [
        r"(?i-u:tomcat)/[0-9]\.[0-9]\.[0-9]{1,2}",
        r"(?i-u:apache)/[0-9]\.[0-9]\.[0-9]{1,2}",
        r"(?i-u:nginx)/[0-9]\.[0-9]{1,2}\.[0-9]{1,2}",
        r"(?i-u:jetty)://[0-9]\.[0-9]{1,2}",
        r"(?i-u:squid)/[0-9]\.[0-9]{1,2}",
    ]
    .map(|p| Regex::new(p).expect("valid banner pattern"))
});

#[derive(Default)]
pub struct InPageBannerInfoLeak;

impl PassiveScanRule for InPageBannerInfoLeak {
    fn plugin_id(&self) -> i32 {
        10009
    }
    fn name(&self) -> String {
        text("name")
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        tag::map(&[
            tag::OWASP_2025_A02,
            tag::OWASP_2021_A05,
            tag::OWASP_2017_A06,
            tag::WSTG_V42_INFO_02,
            tag::SYSTEMIC,
            tag::PENTEST,
            tag::QA_STD,
        ])
    }
    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
        _source: &Source,
    ) -> Result<(), RuleError> {
        // The LOW-threshold branch (success or page 200) never runs at MEDIUM.
        if !cx.is_client_error(msg) && !cx.is_server_error(msg) {
            return Ok(());
        }
        let body = msg.response_body.to_string()?;
        let Some(found) = BANNER_PATTERNS.iter().find_map(|p| p.find(body)) else {
            return Ok(());
        };
        cx.raise(
            cx.new_alert()
                .set_risk(RISK_LOW)
                .set_confidence(CONFIDENCE_HIGH)
                .set_description(text("desc"))
                .set_other_info(text("other"))
                .set_solution(text("soln"))
                .set_reference(text("refs"))
                .set_evidence(found.as_str())
                .set_cwe_id(497)
                .set_wasc_id(13),
        )
    }
}
