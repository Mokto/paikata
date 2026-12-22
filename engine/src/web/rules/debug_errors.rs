//! 10023 `InformationDisclosureDebugErrorsScanRule`, plus the Java helpers the batch-4 rules share.

use crate::web::jericho::Source;
use crate::web::pscan::alert::{CONFIDENCE_MEDIUM, RISK_LOW};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{
    AlertThreshold, HttpMessage, PassiveScanRule, RuleError, ScanContext,
};
use std::collections::BTreeMap;
use std::sync::LazyLock;

#[allow(clippy::duplicate_mod)]
#[path = "../jericho/chars.rs"]
mod chars;

/// `String.toLowerCase()` over UTF-16 units (default, non-Turkish locale).
pub(super) fn java_lower(s: &[u16]) -> Vec<u16> {
    chars::java_lower(s)
}

/// `String.trim()` over UTF-16 units.
pub(super) fn java_trim(s: &[u16]) -> &[u16] {
    chars::trim(s)
}

/// `Character.toLowerCase(char)` / `Character.toUpperCase(char)` for BMP units.
pub(super) fn char_lower(c: u16) -> u16 {
    chars::to_lower(c)
}
pub(super) fn char_upper(c: u16) -> u16 {
    chars::to_upper(c)
}

/// `String.indexOf(needle, from)` over UTF-16 units.
pub(super) fn index_of(hay: &[u16], needle: &[u16], from: usize) -> Option<usize> {
    if from > hay.len() {
        return None;
    }
    if needle.is_empty() {
        return Some(from);
    }
    hay[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

/// `String` from UTF-16 units; lone surrogates cannot be represented.
pub(super) fn from_units(s: &[u16]) -> Result<String, RuleError> {
    String::from_utf16(s).map_err(|_| RuleError::Unsupported("lone UTF-16 surrogate".into()))
}

/// `getAlertTags()` maps: `CommonAlertTag.toMap(...)` plus policy tags.
pub(super) fn tags(pairs: &[(&str, &str)]) -> Option<BTreeMap<String, String>> {
    Some(
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect(),
    )
}

pub(super) const OWASP_2025_A01: (&str, &str) = (
    "OWASP_2025_A01",
    "https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/",
);
pub(super) const OWASP_2021_A01: (&str, &str) = (
    "OWASP_2021_A01",
    "https://owasp.org/Top10/2021/A01_2021-Broken_Access_Control/",
);
pub(super) const OWASP_2017_A03: (&str, &str) = (
    "OWASP_2017_A03",
    "https://owasp.org/www-project-top-ten/2017/A3_2017-Sensitive_Data_Exposure.html",
);
pub(super) const WSTG_V42_ERRH_01: (&str, &str) = (
    "WSTG-v42-ERRH-01",
    "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/08-Testing_for_Error_Handling/01-Testing_For_Improper_Error_Handling",
);
pub(super) const POLICY_PENTEST: (&str, &str) = ("POLICY_PENTEST", "");
pub(super) const POLICY_DEV_STD: (&str, &str) = ("POLICY_DEV_STD", "");
pub(super) const POLICY_QA_STD: (&str, &str) = ("POLICY_QA_STD", "");
pub(super) const POLICY_DEV_CICD: (&str, &str) = ("POLICY_DEV_CICD", "");
pub(super) const POLICY_QA_CICD: (&str, &str) = ("POLICY_QA_CICD", "");

/// `ResourceIdentificationUtils.isJavaScript`.
pub(super) fn is_java_script(msg: &HttpMessage) -> bool {
    msg.response_header.is_java_script()
        || msg
            .request_header
            .uri()
            .escaped_path()
            .is_some_and(|p| ends_with_ascii_ci(p, ".js") || ends_with_ascii_ci(p, ".jsx"))
}

/// `ResourceIdentificationUtils.isFont`.
pub(super) fn is_font(msg: &HttpMessage) -> bool {
    msg.response_header.has_content_type(&["font"])
        || msg.request_header.uri().escaped_path().is_some_and(|p| {
            [".ttf", ".woff", ".woff2", ".otf"]
                .iter()
                .any(|e| ends_with_ascii_ci(p, e))
        })
}

pub(super) fn ends_with_ascii_ci(s: &str, suffix: &str) -> bool {
    s.len() >= suffix.len()
        && s.as_bytes()[s.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

/// Java 17 `Character.isLetterOrDigit` and `NON_SPACING_MARK` code point ranges.
static WORD_TABLES: LazyLock<[Vec<(u32, u32)>; 2]> = LazyLock::new(|| {
    let mut tables: [Vec<(u32, u32)>; 2] = [Vec::new(), Vec::new()];
    let mut section = None;
    for line in include_str!("data/timestamp-disclosure-java-word-chars.txt").lines() {
        if let Some(name) = line.strip_prefix("# Character.") {
            section = Some(usize::from(!name.starts_with("isLetterOrDigit")));
        } else if let (Some(i), Some((a, b))) = (section, line.split_once(' ')) {
            let hex = |h: &str| u32::from_str_radix(h, 16).expect("hex");
            tables[i].push((hex(a), hex(b)));
        }
    }
    tables
});

fn in_table(table: &[(u32, u32)], cp: u32) -> bool {
    table
        .binary_search_by(|&(a, b)| {
            if b < cp {
                std::cmp::Ordering::Less
            } else if a > cp {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// `Character.isLetterOrDigit(int)`.
pub(super) fn is_letter_or_digit(cp: u32) -> bool {
    in_table(&WORD_TABLES[0], cp)
}

fn is_nsm(cp: u32) -> bool {
    in_table(&WORD_TABLES[1], cp)
}

/// `Character.codePointAt(seq, i)`.
pub(super) fn code_point_at(s: &[u16], i: usize) -> u32 {
    let c = u32::from(s[i]);
    if (0xD800..0xDC00).contains(&c)
        && let Some(&d) = s.get(i + 1)
        && (0xDC00..0xE000).contains(&d)
    {
        return 0x10000 + ((c - 0xD800) << 10) + (u32::from(d) - 0xDC00);
    }
    c
}

/// `Character.codePointBefore(seq, i)`.
pub(super) fn code_point_before(s: &[u16], i: usize) -> u32 {
    let c = u32::from(s[i - 1]);
    if (0xDC00..0xE000).contains(&c) && i >= 2 && (0xD800..0xDC00).contains(&s[i - 2]) {
        return 0x10000 + ((u32::from(s[i - 2]) - 0xD800) << 10) + (c - 0xDC00);
    }
    c
}

/// Whether Java 17's `\b` (`Pattern.Bound`, default flags, matcher over the whole of `s`)
/// matches at UTF-16 index `i`.
pub(super) fn java_word_boundary(s: &[u16], i: usize) -> bool {
    let is_word = |cp: u32| cp == u32::from(b'_') || is_letter_or_digit(cp);
    let has_base = |i: usize| {
        for x in (0..=i).rev() {
            let cp = code_point_at(s, x);
            if is_letter_or_digit(cp) {
                return true;
            }
            if !is_nsm(cp) {
                return false;
            }
        }
        false
    };
    let left = i > 0 && {
        let cp = code_point_before(s, i);
        is_word(cp) || (is_nsm(cp) && has_base(i - 1))
    };
    let right = i < s.len() && {
        let cp = code_point_at(s, i);
        is_word(cp) || (is_nsm(cp) && has_base(i))
    };
    left ^ right
}

/// `Base64.getDecoder().decode(String)`; `None` where Java throws `IllegalArgumentException`.
pub(super) fn java_base64_decode(s: &str) -> Option<Vec<u8>> {
    let value = |c: char| -> Option<u32> {
        Some(match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            'a'..='z' => c as u32 - 'a' as u32 + 26,
            '0'..='9' => c as u32 - '0' as u32 + 52,
            '+' => 62,
            '/' => 63,
            _ => return None,
        })
    };
    let src: Vec<char> = s.chars().collect();
    if src.is_empty() {
        return Some(Vec::new());
    }
    let (mut out, mut bits, mut shift, mut sp) = (Vec::new(), 0u32, 18i32, 0);
    while sp < src.len() {
        let c = src[sp];
        sp += 1;
        let Some(b) = value(c) else {
            if c == '=' {
                if (shift == 6 && (sp == src.len() || src[sp] != '=')) || shift == 18 {
                    return None;
                }
                if shift == 6 {
                    sp += 1;
                }
                break;
            }
            return None;
        };
        bits |= b << shift;
        shift -= 6;
        if shift < 0 {
            out.extend_from_slice(&[(bits >> 16) as u8, (bits >> 8) as u8, bits as u8]);
            (shift, bits) = (18, 0);
        }
    }
    match shift {
        6 => out.push((bits >> 16) as u8),
        0 => out.extend_from_slice(&[(bits >> 16) as u8, (bits >> 8) as u8]),
        12 => return None,
        _ => {}
    }
    (sp == src.len()).then_some(out)
}

/// `ResourceIdentificationUtils.responseContainsControlChars`: a code point that is
/// `Character.isISOControl` but not `Character.isWhitespace`.
pub(super) fn contains_control_chars(body: &str) -> bool {
    body.chars()
        .any(|c| matches!(c, '\0'..='\x08' | '\x0E'..='\x1B' | '\x7F'..='\u{9F}'))
}

/// Translates a `java.util.regex.Pattern` (default flags, optionally a leading `(?i)` or
/// `CASE_INSENSITIVE`) to the `regex` crate: ASCII-only case folding, `\s\d\w` as ASCII
/// classes, `.` excluding Java's line terminators, punctuation escapes as literals.
/// Panics on constructs it does not translate (`\b`, lookaround, `$`, nested classes).
pub(super) fn java_regex(pattern: &str, case_insensitive: bool) -> regex::Regex {
    let (mut ci, mut p) = (case_insensitive, pattern);
    if let Some(rest) = p.strip_prefix("(?i)") {
        (ci, p) = (true, rest);
    }
    let class_escape = |c: char| match c {
        's' => Some(r"\t\n\x0B\x0C\r "),
        'd' => Some("0-9"),
        'w' => Some("a-zA-Z0-9_"),
        _ => None,
    };
    let letter = |c: char, out: &mut String| {
        if ci && c.is_ascii_alphabetic() {
            out.push(c.to_ascii_lowercase());
            out.push(c.to_ascii_uppercase());
        } else {
            out.push_str(&regex::escape(&c.to_string()));
        }
    };
    let mut out = String::new();
    let mut it = p.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\\' => {
                let e = it.next().expect("dangling escape");
                if let Some(set) = class_escape(e.to_ascii_lowercase()) {
                    let neg = if e.is_ascii_uppercase() { "^" } else { "" };
                    out.push_str(&format!("[{neg}{set}]"));
                } else if e.is_ascii_alphanumeric() {
                    assert!(
                        "tnrfx".contains(e),
                        "untranslated escape \\{e} in {pattern}"
                    );
                    out.push('\\');
                    out.push(e);
                } else {
                    out.push_str(&regex::escape(&e.to_string()));
                }
            }
            '.' => out.push_str(r"[^\n\r\x{85}\x{2028}\x{2029}]"),
            '$' => panic!("untranslated $ in {pattern}"),
            '(' if it.peek() == Some(&'?') => {
                it.next();
                assert_eq!(it.next(), Some(':'), "untranslated group in {pattern}");
                out.push_str("(?:");
            }
            '[' => {
                out.push('[');
                if it.peek() == Some(&'^') {
                    out.push(it.next().unwrap_or('^'));
                }
                loop {
                    let lo = match it.next().expect("unterminated class") {
                        ']' => break,
                        '[' | '&' => panic!("untranslated class in {pattern}"),
                        '\\' => {
                            let e = it.next().expect("dangling escape");
                            if let Some(set) = class_escape(e) {
                                out.push_str(set);
                                continue;
                            }
                            assert!(
                                !e.is_ascii_alphanumeric(),
                                "untranslated \\{e} in {pattern}"
                            );
                            e
                        }
                        c => c,
                    };
                    let mut look = it.clone();
                    let range = look.next() == Some('-') && look.peek().is_some_and(|n| *n != ']');
                    if !range {
                        letter(lo, &mut out);
                        continue;
                    }
                    it.next();
                    let mut hi = it.next().unwrap_or('-');
                    if hi == '\\' {
                        hi = it.next().expect("dangling escape");
                        assert!(
                            !hi.is_ascii_alphanumeric(),
                            "untranslated range in {pattern}"
                        );
                    }
                    let esc = |c: char| regex::escape(&c.to_string());
                    out.push_str(&format!("{}-{}", esc(lo), esc(hi)));
                    if ci && (lo.is_ascii_alphabetic() || hi.is_ascii_alphabetic()) {
                        let same = lo.is_ascii_lowercase() == hi.is_ascii_lowercase();
                        assert!(lo.is_ascii_alphabetic() && hi.is_ascii_alphabetic() && same);
                        let flip = |c: char| {
                            if c.is_ascii_lowercase() {
                                c.to_ascii_uppercase()
                            } else {
                                c.to_ascii_lowercase()
                            }
                        };
                        out.push_str(&format!("{}-{}", flip(lo), flip(hi)));
                    }
                }
                out.push(']');
            }
            c if ci && c.is_ascii_alphabetic() => {
                out.push('[');
                letter(c, &mut out);
                out.push(']');
            }
            c => out.push(c),
        }
    }
    regex::Regex::new(&out).unwrap_or_else(|e| panic!("{pattern} -> {out}: {e}"))
}

const PREFIX: &str = "pscanrules.informationdisclosuredebugerrors.";

/// `loadFile`: lines not starting with `#`, trimmed and lower-cased.
static ERRORS: LazyLock<Vec<Vec<u16>>> = LazyLock::new(|| {
    include_str!("data/debug-error-messages.txt")
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| java_lower(java_trim(&l.encode_utf16().collect::<Vec<_>>())))
        .collect()
});

#[derive(Default)]
pub struct DebugErrors;

impl PassiveScanRule for DebugErrors {
    fn plugin_id(&self) -> i32 {
        10023
    }
    fn name(&self) -> String {
        messages::string(&format!("{PREFIX}name"))
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        tags(&[
            OWASP_2025_A01,
            OWASP_2021_A01,
            OWASP_2017_A03,
            WSTG_V42_ERRH_01,
            POLICY_PENTEST,
        ])
    }
    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
        _source: &Source,
    ) -> Result<(), RuleError> {
        if cx.alert_threshold() != AlertThreshold::Low && is_java_script(msg) {
            return Ok(());
        }
        if msg.response_body.length() == 0 || !msg.response_header.is_text() {
            return Ok(());
        }
        let body: Vec<u16> = msg.response_body.to_string()?.encode_utf16().collect();
        let lower = java_lower(&body);
        for error in ERRORS.iter() {
            if let Some(start) = index_of(&lower, error, 0) {
                let end = start + error.len();
                let evidence = body.get(start..end).ok_or_else(|| {
                    RuleError::Exception("StringIndexOutOfBoundsException".into())
                })?;
                return cx.raise(
                    cx.new_alert()
                        .set_risk(RISK_LOW)
                        .set_confidence(CONFIDENCE_MEDIUM)
                        .set_description(messages::string(&format!("{PREFIX}desc")))
                        .set_solution(messages::string(&format!("{PREFIX}soln")))
                        .set_evidence(from_units(evidence)?)
                        .set_cwe_id(1295)
                        .set_wasc_id(13),
                );
            }
        }
        Ok(())
    }
}
