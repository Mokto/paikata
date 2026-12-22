//! 10032 `ViewstateScanRule`.

use super::application_error::OWASP_2017_A06;
use super::debug_errors::{POLICY_PENTEST, tags};
use super::hash_disclosure::{OWASP_2021_A04, OWASP_2025_A06};
use super::insecure_jsf_view_state::OWASP_2025_A08;
use super::timestamp_disclosure::SYSTEMIC;
use crate::web::jericho::{Source, Tag, TagType};
use crate::web::message::uri::{java_parse_int, java_utf8};
use crate::web::pscan::alert::{
    AlertBuilder, CONFIDENCE_LOW, CONFIDENCE_MEDIUM, RISK_HIGH, RISK_INFO, RISK_LOW, RISK_MEDIUM,
    string_hash,
};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::LazyLock;

const PREFIX: &str = "pscanrules.viewstate.";

fn s(key: &str) -> String {
    messages::string(&format!("{PREFIX}{key}"))
}

static PATTERNS: LazyLock<[(Regex, &str, i32); 2]> = LazyLock::new(|| {
    [
        (
            Regex::new(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,4}").unwrap(),
            "content.email.",
            2,
        ),
        (
            Regex::new(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}").unwrap(),
            "content.ip.",
            1,
        ),
    ]
});

enum B64Error {
    /// The message contains "ending unit" or "Last unit ": `base64Decode` retries without the last char.
    Retry,
    Other,
}

/// `Base64.getDecoder().decode(byte[])` (JDK 17), distinguishing the messages `base64Decode` retries on.
fn base64(src: &[u8]) -> Result<Vec<u8>, B64Error> {
    if src.is_empty() {
        return Ok(Vec::new());
    }
    if src.len() < 2 {
        return Err(B64Error::Other);
    }
    let value = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => u32::from(c - b'A'),
            b'a'..=b'z' => u32::from(c - b'a') + 26,
            b'0'..=b'9' => u32::from(c - b'0') + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        })
    };
    let (mut out, mut bits, mut shift, mut sp) = (Vec::new(), 0u32, 18i32, 0);
    while sp < src.len() {
        let c = src[sp];
        sp += 1;
        let Some(b) = value(c) else {
            if c == b'=' {
                if shift == 6 && (sp == src.len() || src[sp] != b'=') || shift == 18 {
                    return Err(B64Error::Retry);
                }
                if shift == 6 {
                    sp += 1;
                }
                break;
            }
            return Err(B64Error::Other);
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
        12 => return Err(B64Error::Retry),
        _ => {}
    }
    if sp < src.len() {
        return Err(B64Error::Other);
    }
    Ok(out)
}

/// `base64Decode`; `None` where it throws `IllegalArgumentException`.
fn base64_decode(value: &str) -> Option<String> {
    let ascii = |s: &str| -> Vec<u8> {
        s.chars()
            .map(|c| if c.is_ascii() { c as u8 } else { b'?' })
            .collect()
    };
    let bytes = match base64(&ascii(value)) {
        Ok(b) => b,
        Err(B64Error::Other) => return None,
        Err(B64Error::Retry) => {
            // substring(0, length() - 1) leaves a lone high surrogate, which encodes as '?'.
            let mut src = ascii(value);
            if value.chars().last().is_some_and(|c| c.len_utf16() == 1) {
                src.pop();
            }
            base64(&src).ok()?
        }
    };
    Some(java_utf8(&bytes))
}

#[derive(PartialEq)]
enum Version {
    AspNet1,
    AspNet2,
    Unknown,
}

struct Viewstate {
    decoded: Vec<u16>,
    split: bool,
    version: Version,
}

impl Viewstate {
    /// The constructors; `None` when `isValid()` is false.
    fn new(base64_value: &str, split: bool) -> Option<Self> {
        let decoded = base64_decode(base64_value)?;
        let version = if base64_value.starts_with("dD") {
            Version::AspNet1
        } else if base64_value.starts_with("/w") {
            Version::AspNet2
        } else {
            Version::Unknown
        };
        (version != Version::Unknown).then(|| Viewstate {
            decoded: decoded.encode_utf16().collect(),
            split,
            version,
        })
    }

    fn mac_marker(&self) -> &'static [u16] {
        match self.version {
            Version::AspNet2 => &[0x64, 0x64],
            _ => &[0x3e, 0x3e],
        }
    }

    fn has_mac_test1(&self) -> Result<bool, RuleError> {
        let l = self.decoded.len();
        if l < 22 {
            return Err(RuleError::Exception(format!(
                "StringIndexOutOfBoundsException: begin {}, end {}, length {l}",
                l as i64 - 22,
                l as i64 - 20
            )));
        }
        Ok(&self.decoded[l - 22..l - 20] == self.mac_marker())
    }

    fn has_mac_test2(&self) -> bool {
        let l = self.decoded.len();
        &self.decoded[l - 2..] != self.mac_marker()
    }
}

/// Java `HashSet<String>` iteration order for the given distinct strings in insertion order;
/// `None` if a bin would be treeified (not modelled).
fn hash_set_order(items: Vec<String>) -> Option<Vec<String>> {
    let spread = |s: &str| {
        let h = string_hash(s) as u32;
        h ^ (h >> 16)
    };
    let mut cap = 16u32;
    let mut hashes: Vec<u32> = Vec::new();
    for item in &items {
        let h = spread(item);
        let bin = hashes
            .iter()
            .filter(|&&o| o & (cap - 1) == h & (cap - 1))
            .count();
        if bin >= 8 {
            return None;
        }
        hashes.push(h);
        if hashes.len() as u64 * 4 > u64::from(cap) * 3 {
            cap *= 2;
        }
    }
    let mut order: Vec<(u32, String)> = hashes
        .into_iter()
        .map(|h| h & (cap - 1))
        .zip(items)
        .collect();
    order.sort_by_key(|o| o.0);
    Some(order.into_iter().map(|o| o.1).collect())
}

fn is_key(name: &str) -> bool {
    name.starts_with("__VIEWSTATE")
}

/// `getHiddenFields`. The input tags are exact; the start tags found by
/// `getAllStartTags("name", __.*)` are not reproducible here (the lazy search walks Jericho's
/// enclosing-tag lookup), so any other start tag (from a fresh lazy Source, a superset of both
/// search modes) that could add a viewstate key is `Unsupported`.
fn hidden_fields(source: &Source) -> Result<BTreeMap<String, Tag>, RuleError> {
    let inputs = source.all_start_tags_named("input");
    let text = source.substring(0, source.len());
    if text.contains("VIEWSTATE") || text.contains("&#") {
        let fresh = Source::new(&text);
        let mut others = fresh.all_start_tags_of_type(TagType::Normal);
        others.extend(fresh.all_start_tags_of_type(TagType::XmlDeclaration));
        for t in others {
            // A lazily valid input tag missing from `inputs` means the shared Source was fully
            // parsed without it, so the full-parse name search cannot return it either.
            if t.name() == "input"
                || inputs
                    .iter()
                    .any(|i| i.begin() == t.begin() && i.end() == t.end())
            {
                continue;
            }
            let Some(name) = t.attribute_value("name") else {
                continue;
            };
            let matches = name.starts_with("__")
                && !name.contains(['\n', '\r', '\u{85}', '\u{2028}', '\u{2029}']);
            if matches && is_key(&t.attribute_value("id").unwrap_or(name)) {
                return Err(RuleError::Unsupported(
                    "viewstate key on a start tag found by name pattern".into(),
                ));
            }
        }
    }
    let mut map = BTreeMap::new();
    for st in inputs {
        if let Some(name) = st
            .attribute_value("id")
            .or_else(|| st.attribute_value("name"))
        {
            map.insert(name, st);
        }
    }
    Ok(map)
}

fn npe() -> RuleError {
    RuleError::Exception("NullPointerException".into())
}

fn extract_viewstate(fields: &BTreeMap<String, Tag>) -> Result<Option<Viewstate>, RuleError> {
    let Some(count) = fields.get("__VIEWSTATEFIELDCOUNT") else {
        let Some(tag) = fields.get("__VIEWSTATE") else {
            return Ok(None);
        };
        let value = tag.attribute_value("value").ok_or_else(npe)?;
        return Ok(Viewstate::new(&value, false));
    };
    let value = |tag: &Tag| {
        tag.attribute_value("value")
            .unwrap_or_else(|| "null".into())
    };
    let mut tmp = value(fields.get("__VIEWSTATE").ok_or_else(npe)?);
    let max = count
        .attribute_value("value")
        .as_deref()
        .and_then(java_parse_int)
        .ok_or_else(|| RuleError::Exception("NumberFormatException".into()))?;
    for i in 1..max {
        tmp.push_str(&value(
            fields.get(&format!("__VIEWSTATE{i}")).ok_or_else(npe)?,
        ));
    }
    Ok(Viewstate::new(&tmp, true))
}

#[derive(Default)]
pub struct Viewstate10032;

impl Viewstate10032 {
    fn base(cx: &ScanContext) -> AlertBuilder {
        cx.new_alert().set_cwe_id(642).set_wasc_id(14)
    }
}

impl PassiveScanRule for Viewstate10032 {
    fn plugin_id(&self) -> i32 {
        10032
    }
    fn name(&self) -> String {
        s("name")
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        tags(&[
            OWASP_2025_A06,
            OWASP_2025_A08,
            OWASP_2021_A04,
            OWASP_2017_A06,
            SYSTEMIC,
            POLICY_PENTEST,
        ])
    }
    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        _msg: &HttpMessage,
        _id: i32,
        source: &Source,
    ) -> Result<(), RuleError> {
        let fields = hidden_fields(source)?;
        if fields.is_empty() {
            return Ok(());
        }
        let Some(v) = extract_viewstate(&fields)? else {
            return Ok(());
        };
        if !v.has_mac_test1()? && !v.has_mac_test2() {
            let a = Self::base(cx)
                .set_name(s("nomac.sure.name"))
                .set_risk(RISK_HIGH)
                .set_confidence(CONFIDENCE_MEDIUM)
                .set_description(s("nomac.sure.desc"))
                .set_solution(s("nomac.sure.soln"))
                .set_reference(s("nomac.sure.refs"))
                .set_alert_ref("10032-5");
            cx.raise(a)?;
        }
        if v.version != Version::AspNet2 {
            let a = Self::base(cx)
                .set_name(s("oldver.name"))
                .set_risk(RISK_LOW)
                .set_confidence(CONFIDENCE_MEDIUM)
                .set_description(s("oldver.desc"))
                .set_solution(s("oldver.soln"))
                .set_alert_ref("10032-3");
            cx.raise(a)?;
        }
        let decoded = String::from_utf16(&v.decoded)
            .map_err(|_| RuleError::Unsupported("viewstate with lone surrogate".into()))?;
        for (pattern, key, alert_ref) in PATTERNS.iter() {
            let mut found: Vec<String> = Vec::new();
            for m in pattern.find_iter(&decoded) {
                if !found.iter().any(|f| f == m.as_str()) {
                    found.push(m.as_str().to_owned());
                }
            }
            if found.is_empty() {
                continue;
            }
            let order = hash_set_order(found)
                .ok_or_else(|| RuleError::Unsupported("treeified HashSet bin".into()))?;
            let a = Self::base(cx)
                .set_name(s(&format!("{key}name")))
                .set_risk(RISK_MEDIUM)
                .set_confidence(CONFIDENCE_MEDIUM)
                .set_description(s(&format!("{key}desc")))
                .set_other_info(format!("[{}]", order.join(", ")))
                .set_solution(s("soln"))
                .set_alert_ref(format!("10032-{alert_ref}"));
            cx.raise(a)?;
        }
        if v.split {
            let a = Self::base(cx)
                .set_name(s("split.name"))
                .set_risk(RISK_INFO)
                .set_confidence(CONFIDENCE_LOW)
                .set_description(s("split.desc"))
                .set_solution(s("split.soln"))
                .set_alert_ref("10032-6");
            cx.raise(a)?;
        }
        Ok(())
    }
}
