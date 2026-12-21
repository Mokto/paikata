//! 10027 `InformationDisclosureSuspiciousCommentsScanRule`.

use super::debug_errors::{
    OWASP_2017_A03, OWASP_2021_A01, OWASP_2025_A01, POLICY_PENTEST, from_units, is_font,
    is_java_script, java_word_boundary, tags,
};
use super::js_lexer;
use crate::web::jericho::{Source, TagType};
use crate::web::pscan::alert::{CONFIDENCE_MEDIUM, RISK_INFO, string_hash};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use std::collections::BTreeMap;

const PREFIX: &str = "pscanrules.informationdisclosuresuspiciouscomments.";
const MAX_ELEMENT_CHRS_TO_REPORT: usize = 128;
const EVIDENCE_CONTEXT_CHARS: usize = 20;

const WSTG_V42_INFO_05: (&str, &str) = (
    "WSTG-v42-INFO-05",
    "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/01-Information_Gathering/05-Review_Webpage_Content_for_Information_Leakage",
);

/// `DEFAULT_PAYLOADS`; the image has no custom payloads add-on to replace them.
const PAYLOADS: [&str; 16] = [
    "TODO",
    "FIXME",
    "BUG",
    "BUGS",
    "XXX",
    "QUERY",
    "DB",
    "ADMIN",
    "ADMINISTRATOR",
    "USER",
    "USERNAME",
    "SELECT",
    "WHERE",
    "FROM",
    "LATER",
    "DEBUG",
];

fn text(key: &str) -> String {
    messages::string(&format!("{PREFIX}{key}"))
}

/// One `AlertSummary`, as UTF-16 units.
struct Summary {
    detail: Vec<u16>,
    evidence: Vec<u16>,
}

/// `alertMap`: patterns in insertion order with their summaries.
type AlertMap = Vec<(&'static str, Vec<Summary>)>;

/// `Pattern.compile("\\b" + payload + "\\b", CASE_INSENSITIVE).matcher(comment).find()`:
/// `CASE_INSENSITIVE` without `UNICODE_CASE` folds ASCII only.
fn find(comment: &[u16], word: &str) -> Option<(usize, usize)> {
    let word: Vec<u16> = word.encode_utf16().collect();
    let n = word.len();
    (0..=comment.len().checked_sub(n)?)
        .find(|&i| {
            java_word_boundary(comment, i)
                && comment[i..i + n]
                    .iter()
                    .zip(&word)
                    .all(|(&c, &w)| c < 128 && (c as u8).eq_ignore_ascii_case(&(w as u8)))
                && java_word_boundary(comment, i + n)
        })
        .map(|i| (i, i + n))
}

fn search_suspicious_comments(map: &mut AlertMap, comment: &str) {
    let comment: Vec<u16> = comment.encode_utf16().collect();
    for word in PAYLOADS {
        if let Some((start, end)) = find(&comment, word) {
            let context_start = start.saturating_sub(EVIDENCE_CONTEXT_CHARS);
            let context_end = comment.len().min(end + EVIDENCE_CONTEXT_CHARS);
            let summary = Summary {
                evidence: comment[context_start..context_end].to_vec(),
                detail: comment,
            };
            match map.iter_mut().find(|e| e.0 == word) {
                Some(entry) => entry.1.push(summary),
                None => map.push((word, vec![summary])),
            }
            return;
        }
    }
}

fn check_js_comments(map: &mut AlertMap, target: &str) -> Result<(), RuleError> {
    if !target.contains("//") && !target.contains("/*") {
        return Ok(());
    }
    let comments = js_lexer::comments(target).map_err(|_| {
        RuleError::Unsupported("JavaScriptLexer popMode on an empty mode stack".into())
    })?;
    for comment in comments {
        search_suspicious_comments(map, &comment);
    }
    Ok(())
}

/// The order `HashMap<String, _>.entrySet()` visits the given distinct keys inserted in order.
/// With at most 16 keys the table has 16 or 32 bins and no bin is treeified.
fn hash_map_order(keys: &mut AlertMap) {
    let cap: u32 = if keys.len() > 12 { 32 } else { 16 };
    let bin = |pattern: &str| {
        let h = string_hash(&pattern_string(pattern)) as u32;
        (h ^ (h >> 16)) & (cap - 1)
    };
    keys.sort_by_key(|e| bin(e.0));
}

/// `Pattern.toString()`.
fn pattern_string(word: &str) -> String {
    format!("\\b{word}\\b")
}

/// `Integer` formatted by `MessageFormat` (`NumberFormat.getInstance()`, English grouping).
fn group_digits(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// `truncateString`: the first 128 UTF-16 units.
fn truncate(s: &[u16]) -> &[u16] {
    &s[..s.len().min(MAX_ELEMENT_CHRS_TO_REPORT)]
}

#[derive(Default)]
pub struct SuspiciousComments;

impl PassiveScanRule for SuspiciousComments {
    fn plugin_id(&self) -> i32 {
        10027
    }
    fn name(&self) -> String {
        text("name")
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        tags(&[
            OWASP_2025_A01,
            OWASP_2021_A01,
            OWASP_2017_A03,
            WSTG_V42_INFO_05,
            POLICY_PENTEST,
        ])
    }
    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
        source: &Source,
    ) -> Result<(), RuleError> {
        let mut map: AlertMap = Vec::new();
        if msg.response_body.length() > 0 && msg.response_header.is_text() && !is_font(msg) {
            if is_java_script(msg) {
                check_js_comments(&mut map, msg.response_body.to_string()?)?;
            } else {
                source.full_sequential_parse();
                for tag in source.all_tags_of_type(TagType::Comment) {
                    let parent = match tag.element() {
                        Some(element) => element.parent().map_err(|_| {
                            RuleError::Exception("IllegalStateException: getParentElement".into())
                        })?,
                        None => None,
                    };
                    if parent.is_some_and(|p| p.name() == "script") {
                        continue;
                    }
                    search_suspicious_comments(&mut map, &tag.text());
                }
                // getNextElement(offset, "script") after the full sequential parse: the next
                // cached normal start tag named "script" at or after offset.
                let mut offset = 0;
                for tag in source.all_start_tags_named("script") {
                    if tag.begin() < offset {
                        continue;
                    }
                    let el = tag.element().ok_or_else(|| {
                        RuleError::Unsupported("start tag without an element".into())
                    })?;
                    check_js_comments(&mut map, &el.content())?;
                    offset = el.end();
                }
            }
        }
        hash_map_order(&mut map);
        for (word, summaries) in &map {
            let first = &summaries[0];
            let pattern = pattern_string(word);
            let detail = from_units(truncate(&first.detail))?;
            let other = if summaries.len() == 1 {
                messages::format(&format!("{PREFIX}otherinfo"), &[&pattern, &detail])
            } else {
                messages::format(
                    &format!("{PREFIX}otherinfo2"),
                    &[&pattern, &detail, &group_digits(summaries.len())],
                )
            };
            cx.raise(
                cx.new_alert()
                    .set_risk(RISK_INFO)
                    .set_confidence(CONFIDENCE_MEDIUM)
                    .set_description(text("desc"))
                    .set_other_info(other)
                    .set_solution(text("soln"))
                    .set_cwe_id(615)
                    .set_wasc_id(13)
                    .set_evidence(from_units(&first.evidence)?),
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_map_bins_stay_small() {
        for cap in [16u32, 32] {
            let mut bins = BTreeMap::new();
            for w in PAYLOADS {
                let h = string_hash(&pattern_string(w)) as u32;
                *bins.entry((h ^ (h >> 16)) & (cap - 1)).or_insert(0) += 1;
            }
            assert!(bins.values().all(|&n| n < 8));
        }
        assert_eq!(group_digits(999), "999");
        assert_eq!(group_digits(1234567), "1,234,567");
    }

    /// ZAP would report a lone surrogate when truncation splits a pair: not representable here.
    #[test]
    fn split_surrogate_is_unsupported() {
        let detail: Vec<u16> = format!("<!-- TODO {}\u{1F600} -->", "x".repeat(117))
            .encode_utf16()
            .collect();
        assert!(matches!(
            from_units(truncate(&detail)),
            Err(RuleError::Unsupported(_))
        ));
    }
}
