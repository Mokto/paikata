//! 10115 `PolyfillCdnScriptScanRule`.

use super::debug_errors::java_regex;
use super::params::{lower, tag};
use crate::web::jericho::Source;
use crate::web::pscan::alert::{CONFIDENCE_HIGH, CONFIDENCE_LOW, RISK_HIGH};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::LazyLock;

const PREFIX: &str = "pscanrules.polyfillcdnscript.";

const DOMAINS: [&str; 9] = [
    "polyfill.io/",
    "bootcss.com/",
    "bootcdn.net/",
    "staticfile.net/",
    "staticfile.org/",
    "unionadjs.com/",
    "xhsbpza.com/",
    "union.macoms.la/",
    "newcrbpc.com/",
];

/// `(pattern for find(), the same anchored for matches())` per domain; the domains' dots are
/// unescaped wildcards in ZAP too.
static PATTERNS: LazyLock<Vec<(Regex, Regex)>> = LazyLock::new(|| {
    DOMAINS
        .iter()
        .map(|d| {
            let re = java_regex(&format!(r"http[s]?://.*{d}.*\w"), true);
            let full = Regex::new(&format!(r"\A(?:{})\z", re.as_str())).unwrap();
            (re, full)
        })
        .collect()
});

fn text(key: &str) -> String {
    messages::string(&format!("{PREFIX}{key}"))
}

#[derive(Default)]
pub struct PolyfillCdnScript;

impl PassiveScanRule for PolyfillCdnScript {
    fn plugin_id(&self) -> i32 {
        10115
    }
    fn name(&self) -> String {
        text("name")
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        tag::map(&[
            (
                "OWASP_2025_A03",
                "https://owasp.org/Top10/2025/A03_2025-Software_Supply_Chain_Failures/",
            ),
            (
                "OWASP_2021_A06",
                "https://owasp.org/Top10/2021/A06_2021-Vulnerable_and_Outdated_Components/",
            ),
            (
                "OWASP_2017_A09",
                "https://owasp.org/www-project-top-ten/2017/A9_2017-Using_Components_with_Known_Vulnerabilities.html",
            ),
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
        let alert = |cx: &ScanContext, confidence, desc: &str, evidence: String, r: i32| {
            cx.new_alert()
                .set_risk(RISK_HIGH)
                .set_confidence(confidence)
                .set_description(text(desc))
                .set_solution(text("soln"))
                .set_reference(text("refs"))
                .set_evidence(evidence)
                .set_cwe_id(829)
                .set_wasc_id(15)
                .set_alert_ref(format!("10115-{r}"))
        };
        let scripts = source.all_elements_named("script");
        let mut raised = false;
        for script in &scripts {
            let Some(src) = script.attribute_value("src") else {
                continue;
            };
            for (_, full) in PATTERNS.iter() {
                if full.is_match(&src) {
                    let a = alert(cx, CONFIDENCE_HIGH, "desc1", script.text(), 1).set_param(&src);
                    cx.raise(a)?;
                    raised = true;
                }
            }
        }
        if raised {
            return Ok(());
        }
        for script in &scripts {
            let contents = script.content();
            let contents_lc = lower(&contents);
            for (domain, (re, _)) in DOMAINS.iter().zip(PATTERNS.iter()) {
                if !contents_lc.contains(domain) {
                    continue;
                }
                if let Some(m) = re.find(&contents) {
                    cx.raise(alert(cx, CONFIDENCE_LOW, "desc2", m.as_str().into(), 2))?;
                    break;
                }
            }
        }
        Ok(())
    }
}
