//! 10062 `PiiScanRule` (credit card numbers).

use super::charset_mismatch::java_whitespace;
use super::debug_errors::{
    OWASP_2017_A03, POLICY_PENTEST, POLICY_QA_STD, ends_with_ascii_ci, tags,
};
use super::hash_disclosure::{OWASP_2021_A04, OWASP_2025_A06};
use crate::web::jericho::Source;
use crate::web::pscan::alert::{CONFIDENCE_MEDIUM, RISK_HIGH};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::LazyLock;

const PREFIX: &str = "pscanrules.pii.";

/// The `CreditCard` patterns; their `\b...\b` only match a whole candidate, which is all ASCII digits.
static CARDS: LazyLock<Vec<(&str, Regex)>> =
    LazyLock::new(|| {
        [
        ("American Express", r"3[47][0-9]{13}"),
        ("DinersClub", r"3(?:0[0-5]|[68][0-9])[0-9]{11}"),
        ("Discover", r"6(?:011|5[0-9]{2})(?:[0-9]{12})"),
        ("Jcb", r"(?:2131|1800|35[0-9]{3})[0-9]{11}"),
        ("Maestro", r"(?:5[0678][0-9][0-9]|6304|6390|67[0-9][0-9])[0-9]{8,15}"),
        (
            "Mastercard",
            r"(?:5[1-5][0-9]{2}|222[1-9]|22[3-9][0-9]|2[3-6][0-9]{2}|27[01][0-9]|2720)[0-9]{12}",
        ),
        ("Visa", r"(?:4[0-9]{12})(?:[0-9]{3})?"),
    ]
    .into_iter()
    .map(|(name, p)| (name, Regex::new(&format!("^(?:{p})$")).expect("card pattern")))
    .collect()
    });

/// RE2/J `(?:\d{3,}[\s]*)+`: RE2's `\s` has no vertical tab.
static SEQUENCE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new("(?:[0-9]{3,}[\t\n\x0C\r ]*)+").expect("sequence pattern"));

static FLOAT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new("^-?[0-9]+(?:[eE]-?[0-9]+)?$").expect("float pattern"));

/// Java regex `\s`.
fn java_space(u: u16) -> bool {
    matches!(u, 0x20 | 0x09..=0x0d)
}

struct Candidate {
    original: String,
    candidate: String,
    /// `containingString`, whitespace removed.
    containing: Vec<u16>,
}

/// `getNumberSequences(inputString, 3, MEDIUM)`.
fn number_sequences(input: &str) -> Vec<Candidate> {
    let len16 = input.encode_utf16().count();
    let (mut byte, mut unit) = (0, 0);
    let mut to16 = |b: usize| {
        unit += input[byte..b].encode_utf16().count();
        byte = b;
        unit
    };
    let units: Vec<u16> = input.encode_utf16().collect();
    let mut out = Vec::new();
    for m in SEQUENCE.find_iter(input) {
        let start = to16(m.start());
        let end = to16(m.end());
        let from = if start > 3 { start - 3 } else { start };
        let to = if len16 > end + 3 { end + 3 } else { len16 };
        let containing: Vec<u16> = units[from..to]
            .iter()
            .copied()
            .filter(|&u| !java_space(u))
            .collect();
        if containing.contains(&u16::from(b'_')) {
            continue;
        }
        out.push(Candidate {
            original: m.as_str().to_owned(),
            candidate: m.as_str().chars().filter(char::is_ascii_digit).collect(),
            containing,
        });
    }
    out
}

fn is_valid_luhn(digits: &str) -> bool {
    let parity = digits.len() % 2;
    let sum: u32 = digits
        .bytes()
        .enumerate()
        .map(|(i, b)| {
            let d = u32::from(b - b'0');
            match (i % 2 == parity, d * 2) {
                (true, x) if x > 9 => x - 9,
                (true, x) => x,
                _ => d,
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

/// `isSci`: contains `e`/`E` and `Float.parseFloat` accepts what is left of `[0-9eE-]`.
fn is_sci(containing: &[u16]) -> bool {
    if !containing.iter().any(|&u| u == 0x65 || u == 0x45) {
        return false;
    }
    let kept: String = containing
        .iter()
        .filter_map(|&u| char::from_u32(u32::from(u)))
        .filter(|c| c.is_ascii_digit() || matches!(c, 'e' | 'E' | '-'))
        .collect();
    FLOAT.is_match(&kept)
}

/// `BinList.getSingleton().get(evidence) == null`. Every key of commonlib's binlist-data.csv is
/// six ASCII digits, so only such a prefix needs the list, which this port does not embed.
fn bin_record_absent(evidence: &str) -> Result<(), RuleError> {
    let prefix: Vec<u16> = evidence.encode_utf16().take(6).collect();
    if prefix.len() == 6 && prefix.iter().all(|u| (0x30..=0x39).contains(u)) {
        return Err(RuleError::Unsupported(
            "PII credit card BIN lookup (binlist-data.csv not embedded)".into(),
        ));
    }
    Ok(())
}

fn suitable(msg: &HttpMessage) -> bool {
    let h = &msg.response_header;
    let pdf = h.has_content_type(&["pdf"])
        || msg
            .request_header
            .uri()
            .escaped_path()
            .is_some_and(|p| ends_with_ascii_ci(p, ".pdf"));
    (h.is_html() || h.is_json() || h.is_xml()) && !pdf
}

#[derive(Default)]
pub struct Pii;

impl PassiveScanRule for Pii {
    fn plugin_id(&self) -> i32 {
        10062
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
            POLICY_QA_STD,
        ])
    }
    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
        source: &Source,
    ) -> Result<(), RuleError> {
        let (req, resp) = (&msg.request_header, &msg.response_header);
        if resp.is_css() || req.is_css() || resp.is_image() || req.is_image() {
            return Ok(());
        }
        if !suitable(msg) {
            return Ok(());
        }
        let mut strings = vec![source.text_extractor()];
        strings.extend(source.all_elements_named("script").iter().map(|e| e.text()));
        for text in strings {
            if text.chars().all(java_whitespace) {
                continue;
            }
            for c in number_sequences(&text) {
                for (name, pattern) in CARDS.iter() {
                    if !pattern.is_match(&c.candidate) {
                        continue;
                    }
                    if c.containing.contains(&u16::from(b'.')) {
                        return Ok(());
                    }
                    if is_valid_luhn(&c.candidate) && !is_sci(&c.containing) {
                        bin_record_absent(&c.original)?;
                        let s = |k: &str| messages::string(&format!("{PREFIX}{k}"));
                        let a = cx
                            .new_alert()
                            .set_risk(RISK_HIGH)
                            .set_confidence(CONFIDENCE_MEDIUM)
                            .set_description(s("desc"))
                            .set_other_info(messages::format(
                                &format!("{PREFIX}extrainfo"),
                                &[name],
                            ))
                            .set_evidence(c.original.clone())
                            .set_solution(s("soln"))
                            .set_cwe_id(359)
                            .set_wasc_id(13);
                        cx.raise(a)?;
                    }
                }
            }
        }
        Ok(())
    }
}
