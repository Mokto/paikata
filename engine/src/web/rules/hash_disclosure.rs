//! 10097 `HashDisclosureScanRule`.
//!
//! At the MEDIUM threshold only the CONFIDENCE_HIGH patterns run; the `\b` ones (Salted SHA-1,
//! SHA-*, LanMan, MD4/MD5) are all CONFIDENCE_LOW and so are skipped.

use super::debug_errors::{OWASP_2017_A03, POLICY_PENTEST, is_java_script, java_regex, tags};
use crate::web::jericho::Source;
use crate::web::pscan::alert::{CONFIDENCE_HIGH, CONFIDENCE_MEDIUM, RISK_HIGH};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{
    AlertThreshold, HttpMessage, PassiveScanRule, RuleError, ScanContext,
};
use std::collections::BTreeMap;
use std::sync::LazyLock;

const PREFIX: &str = "pscanrules.hashdisclosure.";

pub(super) const OWASP_2025_A06: (&str, &str) = (
    "OWASP_2025_A06",
    "https://owasp.org/Top10/2025/A06_2025-Insecure_Design/",
);
pub(super) const OWASP_2021_A04: (&str, &str) = (
    "OWASP_2021_A04",
    "https://owasp.org/Top10/2021/A04_2021-Insecure_Design/",
);

struct HashAlert {
    description: &'static str,
    risk: i32,
    confidence: i32,
    alert_ref: i32,
}

/// `hashPatterns` in insertion order: (pattern, CASE_INSENSITIVE, alert).
const PATTERNS: [(&str, bool, HashAlert); 13] = {
    const fn high(description: &'static str, alert_ref: i32) -> HashAlert {
        HashAlert {
            description,
            risk: RISK_HIGH,
            confidence: CONFIDENCE_HIGH,
            alert_ref,
        }
    }
    [
        (r"\$LM\$[a-f0-9]{16}", true, high("LanMan / DES", 1)),
        (r"\$K4\$[a-f0-9]{16},", true, high("Kerberos AFS DES", 2)),
        (
            r"\$2a\$05\$[a-z0-9\+\-_./=]{53}",
            true,
            high("OpenBSD Blowfish", 3),
        ),
        (
            r"\$2y\$05\$[a-z0-9\+\-_./=]{53}",
            true,
            high("OpenBSD Blowfish", 3),
        ),
        (
            r"\$1\$[./0-9A-Za-z]{0,8}\$[./0-9A-Za-z]{22}",
            false,
            high("MD5 Crypt", 4),
        ),
        (
            r"\$5\$[./0-9A-Za-z]{0,16}\$[./0-9A-Za-z]{43}",
            false,
            high("SHA-256 Crypt", 5),
        ),
        (
            r"\$5\$rounds=[0-9]+\$[./0-9A-Za-z]{0,16}\$[./0-9A-Za-z]{43}",
            false,
            high("SHA-256 Crypt", 5),
        ),
        (
            r"\$6\$[./0-9A-Za-z]{0,16}\$[./0-9A-Za-z]{86}",
            false,
            high("SHA-512 Crypt", 6),
        ),
        (
            r"\$6\$rounds=[0-9]+\$[./0-9A-Za-z]{0,16}\$[./0-9A-Za-z]{86}",
            false,
            high("SHA-512 Crypt", 6),
        ),
        (
            r"\$2\$[0-9]{2}\$[./0-9A-Za-z]{53}",
            false,
            high("BCrypt", 7),
        ),
        (
            r"\$2a\$[0-9]{2}\$[./0-9A-Za-z]{53}",
            false,
            high("BCrypt", 7),
        ),
        (r"\$3\$\$[0-9a-f]{32}", false, high("NTLM", 8)),
        (r"\$NT\$[0-9a-f]{32}", false, high("NTLM", 8)),
    ]
};

static REGEXES: LazyLock<Vec<regex::Regex>> = LazyLock::new(|| {
    PATTERNS
        .iter()
        .map(|(p, ci, _)| java_regex(p, *ci))
        .collect()
});

#[derive(Default)]
pub struct HashDisclosure;

impl HashDisclosure {
    fn check_for_hashes(
        &self,
        cx: &mut ScanContext,
        haystacks: [&str; 2],
    ) -> Result<(), RuleError> {
        let minimum = match cx.alert_threshold() {
            AlertThreshold::Medium => CONFIDENCE_MEDIUM,
            _ => return Err(RuleError::Unsupported("10097 below/above MEDIUM".into())),
        };
        for ((_, _, alert), re) in PATTERNS.iter().zip(REGEXES.iter()) {
            if alert.confidence < minimum {
                continue;
            }
            for haystack in haystacks {
                for m in re.find_iter(haystack) {
                    let a = cx
                        .new_alert()
                        .set_name(format!("{} - {}", self.name(), alert.description))
                        .set_risk(alert.risk)
                        .set_confidence(alert.confidence)
                        .set_description(format!(
                            "{} - {}",
                            messages::string(&format!("{PREFIX}desc")),
                            alert.description
                        ))
                        .set_solution(messages::string(&format!("{PREFIX}soln")))
                        .set_reference(messages::string(&format!("{PREFIX}refs")))
                        .set_evidence(m.as_str())
                        .set_cwe_id(497)
                        .set_wasc_id(13)
                        .set_alert_ref(format!("10097-{}", alert.alert_ref));
                    cx.raise(a)?;
                }
            }
        }
        Ok(())
    }
}

impl PassiveScanRule for HashDisclosure {
    fn plugin_id(&self) -> i32 {
        10097
    }
    fn name(&self) -> String {
        messages::string(&format!("{PREFIX}name"))
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        tags(&[
            OWASP_2025_A06,
            OWASP_2021_A04,
            OWASP_2017_A03,
            POLICY_PENTEST,
        ])
    }
    fn scan_http_request_send(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
    ) -> Result<(), RuleError> {
        let body = msg.request_body.to_string()?;
        self.check_for_hashes(cx, [msg.request_header.headers_as_string(), body])
    }
    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
        _source: &Source,
    ) -> Result<(), RuleError> {
        if !msg.response_header.is_text() {
            return Ok(());
        }
        if is_java_script(msg) && cx.alert_threshold() != AlertThreshold::Low {
            return Ok(());
        }
        let body = msg.response_body.to_string()?;
        self.check_for_hashes(cx, [msg.response_header.headers_as_string(), body])
    }
}
