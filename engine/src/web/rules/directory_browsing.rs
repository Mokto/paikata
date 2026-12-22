//! 10033 `DirectoryBrowsingScanRule`.

use super::debug_errors::java_regex;
use super::params::tag;
use crate::web::jericho::Source;
use crate::web::pscan::alert::{CONFIDENCE_MEDIUM, RISK_MEDIUM};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::LazyLock;

const PREFIX: &str = "pscanrules.directorybrowsing.";

/// `serverPatterns`, in order (MULTILINE and DOTALL change nothing: no `^`, `$` or `.`).
static SERVER_PATTERNS: LazyLock<[(Regex, &str); 2]> = LazyLock::new(|| {
    [
        (
            java_regex("<title>Index of /[^<]+?</title>", false),
            "Apache 2",
        ),
        (
            java_regex(
                r#"<pre><A\s+HREF\s*=\s*"/[^>]*">\[To Parent Directory\]</A><br><br>"#,
                false,
            ),
            "Microsoft IIS",
        ),
    ]
});

fn text(key: &str) -> String {
    messages::string(&format!("{PREFIX}{key}"))
}

#[derive(Default)]
pub struct DirectoryBrowsing;

impl PassiveScanRule for DirectoryBrowsing {
    fn plugin_id(&self) -> i32 {
        10033
    }
    fn name(&self) -> String {
        text("name")
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        tag::map(&[
            tag::OWASP_2025_A02,
            tag::OWASP_2021_A05,
            tag::OWASP_2017_A06,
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
        let body = msg.response_body.to_string()?;
        let Some((evidence, server)) = SERVER_PATTERNS
            .iter()
            .find_map(|(re, server)| re.find(body).map(|m| (m.as_str(), *server)))
        else {
            return Ok(());
        };
        if evidence.is_empty() {
            return Ok(());
        }
        cx.raise(
            cx.new_alert()
                .set_name(text("name"))
                .set_risk(RISK_MEDIUM)
                .set_confidence(CONFIDENCE_MEDIUM)
                .set_description(text("desc"))
                .set_other_info(messages::format(&format!("{PREFIX}extrainfo"), &[server]))
                .set_solution(text("soln"))
                .set_reference(text("refs"))
                .set_evidence(evidence)
                .set_cwe_id(548)
                .set_wasc_id(16),
        )
    }
}
