//! `org.parosproxy.paros.core.scanner.Alert`, its `Builder` and `PluginPassiveScanner.AlertBuilder`.

use super::chars::{to_lower, to_upper};
use super::scan::{HttpMessage, RuleError};
use crate::web::message::uri::{Uri, java_cmp};
use std::cmp::Ordering;
use std::collections::BTreeMap;

pub const RISK_INFO: i32 = 0;
pub const RISK_LOW: i32 = 1;
pub const RISK_MEDIUM: i32 = 2;
pub const RISK_HIGH: i32 = 3;
pub const CONFIDENCE_FALSE_POSITIVE: i32 = 0;
pub const CONFIDENCE_LOW: i32 = 1;
pub const CONFIDENCE_MEDIUM: i32 = 2;
pub const CONFIDENCE_HIGH: i32 = 3;
pub const CONFIDENCE_USER_CONFIRMED: i32 = 4;

/// What an alert keeps of the `HttpMessage` it was built with (`Alert.setMessage`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AlertMessage {
    /// Id of the message's (persisted, non-temporary) `HistoryReference`, if it has one.
    pub history_id: Option<i32>,
    /// `getRequestHeader().getURI().toString()`.
    pub uri: String,
    pub method: String,
    /// `SessionStructure.getNodeName(model, msg)`; `None` when that threw.
    pub node_name: Option<String>,
    /// `SessionStructure.getHostName(msgUri)`; `None` when that threw.
    pub host: Option<String>,
}

impl AlertMessage {
    pub fn of(msg: &HttpMessage) -> Self {
        let uri = msg.request_header.uri();
        Self {
            history_id: msg.history.map(|h| h.id),
            uri: uri.to_string(),
            method: msg.request_header.method().to_string(),
            node_name: msg.node_name.clone(),
            host: host_name(uri),
        }
    }
}

/// `SessionStructure.getHostName(URI)`.
pub fn host_name(uri: &Uri) -> Option<String> {
    let port = uri.port();
    let scheme = match uri.scheme() {
        Some(s) => s.to_ascii_lowercase(),
        None if port == 443 => "https".into(),
        None => "http".into(),
    };
    let host = uri.host().ok()?.unwrap_or_else(|| "null".into());
    let mut out = format!("{scheme}://{host}");
    if port != -1
        && ((port == 80 && scheme != "http")
            || (port == 443 && scheme != "https")
            || (port != 80 && port != 443))
    {
        out.push_str(&format!(":{port}"));
    }
    Some(out)
}

#[derive(Clone, Debug)]
pub struct Alert {
    pub alert_id: i32,
    pub plugin_id: i32,
    pub name: String,
    pub risk: i32,
    pub confidence: i32,
    pub description: String,
    pub uri: String,
    pub param: String,
    pub attack: String,
    pub other_info: String,
    pub solution: String,
    pub reference: String,
    pub evidence: String,
    pub input_vector: String,
    pub cwe_id: i32,
    pub wasc_id: i32,
    pub alert_ref: String,
    pub method: String,
    pub node_name: Option<String>,
    pub tags: BTreeMap<String, String>,
    pub message: AlertMessage,
}

impl Alert {
    /// `new Alert(pluginId)`.
    pub fn new(plugin_id: i32) -> Self {
        Self {
            alert_id: -1,
            plugin_id,
            name: String::new(),
            risk: RISK_INFO,
            confidence: CONFIDENCE_MEDIUM,
            description: String::new(),
            uri: String::new(),
            param: String::new(),
            attack: String::new(),
            other_info: String::new(),
            solution: String::new(),
            reference: String::new(),
            evidence: String::new(),
            input_vector: String::new(),
            cwe_id: -1,
            wasc_id: -1,
            alert_ref: if plugin_id > -1 {
                plugin_id.to_string()
            } else {
                String::new()
            },
            method: String::new(),
            node_name: None,
            tags: BTreeMap::new(),
            message: AlertMessage::default(),
        }
    }

    pub fn is_systemic(&self) -> bool {
        self.tags.contains_key("SYSTEMIC")
    }

    /// `Alert.compareTo`.
    pub fn compare_to(&self, o: &Alert) -> Ordering {
        if self.alert_id == o.alert_id {
            return Ordering::Equal;
        }
        let blank = |n: &Option<String>| n.as_deref().is_none_or(|n| n.chars().all(java_ws));
        self.risk
            .cmp(&o.risk)
            .then(self.confidence.cmp(&o.confidence))
            .then(self.plugin_id.cmp(&o.plugin_id))
            .then_with(|| java_cmp(&self.alert_ref, &o.alert_ref))
            .then_with(|| cmp_ignore_case(&self.name, &o.name))
            .then_with(|| cmp_ignore_case(&self.method, &o.method))
            .then_with(|| match (&self.node_name, &o.node_name) {
                (Some(a), Some(b)) if !blank(&self.node_name) && !blank(&o.node_name) => {
                    java_cmp(a, b)
                }
                _ => java_cmp(&self.uri, &o.uri),
            })
            .then_with(|| cmp_ignore_case(&self.param, &o.param))
            .then_with(|| java_cmp(&self.evidence, &o.evidence))
            .then_with(|| java_cmp(&self.input_vector, &o.input_vector))
            .then_with(|| java_cmp(&self.attack, &o.attack))
    }

    /// `Alert.equals`.
    pub fn java_equals(&self, o: &Alert) -> bool {
        if self.alert_id == o.alert_id {
            return true;
        }
        let location = match (&self.node_name, &o.node_name) {
            (Some(a), Some(b)) => a == b,
            _ => self.uri == o.uri,
        };
        self.risk == o.risk
            && self.confidence == o.confidence
            && self.plugin_id == o.plugin_id
            && self.alert_ref == o.alert_ref
            && self.name == o.name
            && eq_ignore_case(&self.method, &o.method)
            && location
            && eq_ignore_case(&self.param, &o.param)
            && eq_ignore_case(&self.other_info, &o.other_info)
            && self.evidence == o.evidence
            && self.input_vector == o.input_vector
            && self.attack == o.attack
    }

    /// `Alert.hashCode`.
    pub fn java_hash(&self) -> i32 {
        let mut r: i32 = 1;
        let mut add = |v: i32| r = r.wrapping_mul(31).wrapping_add(v);
        add(self.risk);
        add(self.confidence);
        add(string_hash(&self.evidence));
        add(string_hash(&self.input_vector));
        add(string_hash(&self.name));
        add(string_hash(&self.other_info));
        add(string_hash(&self.param));
        add(self.plugin_id);
        add(string_hash(&self.alert_ref));
        add(string_hash(&self.method));
        add(string_hash(self.node_name.as_ref().unwrap_or(&self.uri)));
        add(string_hash(&self.attack));
        r
    }
}

/// `PluginPassiveScanner.AlertBuilder`, from `newAlert()`: plugin id, name and alert tags from the
/// rule, the scanned message, and `Alert.Builder` defaults for everything else.
#[derive(Clone, Debug)]
pub struct AlertBuilder {
    alert_id: i32,
    plugin_id: i32,
    name: String,
    risk: i32,
    confidence: i32,
    description: String,
    uri: String,
    param: String,
    other_info: String,
    solution: String,
    reference: String,
    evidence: String,
    input_vector: String,
    cwe_id: i32,
    wasc_id: i32,
    alert_ref: Option<String>,
    tags: Option<BTreeMap<String, String>>,
    message: AlertMessage,
}

impl AlertBuilder {
    pub(super) fn new(
        plugin_id: i32,
        name: String,
        tags: Option<BTreeMap<String, String>>,
        message: AlertMessage,
    ) -> Self {
        Self {
            alert_id: -1,
            plugin_id,
            name,
            risk: RISK_INFO,
            confidence: CONFIDENCE_MEDIUM,
            description: String::new(),
            uri: String::new(),
            param: String::new(),
            other_info: String::new(),
            solution: String::new(),
            reference: String::new(),
            evidence: String::new(),
            input_vector: String::new(),
            cwe_id: -1,
            wasc_id: -1,
            alert_ref: None,
            tags,
            message,
        }
    }

    pub fn set_alert_id(mut self, v: i32) -> Self {
        self.alert_id = v;
        self
    }
    pub fn set_plugin_id(mut self, v: i32) -> Self {
        self.plugin_id = v;
        self
    }
    pub fn set_name(mut self, v: impl Into<String>) -> Self {
        self.name = v.into();
        self
    }
    pub fn set_risk(mut self, v: i32) -> Self {
        self.risk = v;
        self
    }
    pub fn set_confidence(mut self, v: i32) -> Self {
        self.confidence = v;
        self
    }
    pub fn set_description(mut self, v: impl Into<String>) -> Self {
        self.description = v.into();
        self
    }
    /// An empty URI means the message's URI, as `null` does.
    pub fn set_uri(mut self, v: impl Into<String>) -> Self {
        self.uri = v.into();
        self
    }
    pub fn set_param(mut self, v: impl Into<String>) -> Self {
        self.param = v.into();
        self
    }
    pub fn set_other_info(mut self, v: impl Into<String>) -> Self {
        self.other_info = v.into();
        self
    }
    pub fn set_solution(mut self, v: impl Into<String>) -> Self {
        self.solution = v.into();
        self
    }
    pub fn set_reference(mut self, v: impl Into<String>) -> Self {
        self.reference = v.into();
        self
    }
    pub fn set_evidence(mut self, v: impl Into<String>) -> Self {
        self.evidence = v.into();
        self
    }
    pub fn set_input_vector(mut self, v: impl Into<String>) -> Self {
        self.input_vector = v.into();
        self
    }
    pub fn set_cwe_id(mut self, v: i32) -> Self {
        self.cwe_id = v;
        self
    }
    pub fn set_wasc_id(mut self, v: i32) -> Self {
        self.wasc_id = v;
        self
    }
    /// Validated in [`Self::build`], as `Alert.setAlertRef` does.
    pub fn set_alert_ref(mut self, v: impl Into<String>) -> Self {
        self.alert_ref = Some(v.into());
        self
    }
    /// `setMessage(other)`: the alert then belongs to that message (URI, method, node name and
    /// history reference), though the scanned message still raises it.
    pub fn set_message(mut self, msg: &HttpMessage) -> Self {
        self.message = AlertMessage::of(msg);
        self
    }
    /// `setTags(null)` is `None`.
    pub fn set_tags(mut self, tags: Option<BTreeMap<String, String>>) -> Self {
        self.tags = tags;
        self
    }
    pub fn add_tag(mut self, tag: impl Into<String>, value: impl Into<String>) -> Self {
        self.tags
            .get_or_insert_default()
            .insert(tag.into(), value.into());
        self
    }
    pub fn remove_tag(mut self, tag: &str) -> Self {
        if let Some(tags) = &mut self.tags {
            tags.remove(tag);
        }
        self
    }

    /// `Alert.Builder.build()`; an invalid alert reference is the `IllegalArgumentException`
    /// `setAlertRef` throws.
    pub fn build(self) -> Result<Alert, RuleError> {
        let mut alert = Alert::new(self.plugin_id);
        alert.alert_id = self.alert_id;
        alert.name = self.name;
        alert.risk = self.risk;
        alert.confidence = self.confidence;
        alert.description = self.description;
        alert.uri = if self.uri.is_empty() {
            self.message.uri.clone()
        } else {
            self.uri
        };
        alert.param = self.param;
        alert.other_info = self.other_info;
        alert.solution = self.solution;
        alert.reference = self.reference;
        alert.evidence = self.evidence;
        alert.input_vector = self.input_vector;
        alert.cwe_id = self.cwe_id;
        alert.wasc_id = self.wasc_id;
        alert.method = self.message.method.clone();
        alert.message = self.message;
        if let Some(r) = self.alert_ref {
            if !r.is_empty()
                && (r.encode_utf16().count() >= 256 || !r.starts_with(&alert.plugin_id.to_string()))
            {
                return Err(RuleError::Exception(
                    "IllegalArgumentException: invalid alert reference".into(),
                ));
            }
            alert.alert_ref = r;
        }
        let mut tags = self.tags.unwrap_or_default();
        if self.cwe_id > 0 {
            tags.insert(
                format!("CWE-{}", self.cwe_id),
                format!(
                    "https://cwe.mitre.org/data/definitions/{}.html",
                    self.cwe_id
                ),
            );
        }
        alert.tags = tags;
        Ok(alert)
    }
}

/// `Character.isWhitespace`, as `StringUtils.isBlank` uses it.
fn java_ws(c: char) -> bool {
    (c.is_whitespace() && !matches!(c, '\u{85}' | '\u{a0}' | '\u{2007}' | '\u{202f}'))
        || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// `String.hashCode`.
pub fn string_hash(s: &str) -> i32 {
    s.encode_utf16()
        .fold(0i32, |h, u| h.wrapping_mul(31).wrapping_add(i32::from(u)))
}

/// `Character.toUpperCase(int)` / `toLowerCase(int)`: Java 17 tables for the BMP; Rust's
/// single-char mappings above it, minus scripts cased after Unicode 13 (Vithkuqi, Garay).
fn map_cp(cp: u32, upper: bool) -> u32 {
    if let Ok(unit) = u16::try_from(cp) {
        return u32::from(if upper {
            to_upper(unit)
        } else {
            to_lower(unit)
        });
    }
    if (0x10570..=0x105BF).contains(&cp) || (0x10D40..=0x10D8F).contains(&cp) {
        return cp;
    }
    let Some(c) = char::from_u32(cp) else {
        return cp;
    };
    let mut mapped: Vec<char> = if upper {
        c.to_uppercase().collect()
    } else {
        c.to_lowercase().collect()
    };
    match (mapped.pop(), mapped.is_empty()) {
        (Some(m), true) => u32::from(m),
        _ => cp,
    }
}

fn cmp_code_point_ci(a: u32, b: u32) -> i64 {
    let (a, b) = (map_cp(a, true), map_cp(b, true));
    if a == b {
        return 0;
    }
    i64::from(map_cp(a, false)) - i64::from(map_cp(b, false))
}

fn is_high(u: u16) -> bool {
    (0xD800..0xDC00).contains(&u)
}
fn is_low(u: u16) -> bool {
    (0xDC00..0xE000).contains(&u)
}
fn to_cp(h: u16, l: u16) -> u32 {
    0x10000 + ((u32::from(h) - 0xD800) << 10) + (u32::from(l) - 0xDC00)
}

/// `StringUTF16.codePointIncluding`: `(code point, skip the next unit)`.
fn code_point_including(s: &[u16], i: usize) -> (u32, bool) {
    let u = s[i];
    if is_low(u) && i > 0 && is_high(s[i - 1]) {
        (to_cp(s[i - 1], u), false)
    } else if is_high(u) && i + 1 < s.len() && is_low(s[i + 1]) {
        (to_cp(u, s[i + 1]), true)
    } else {
        (u32::from(u), false)
    }
}

/// `String.compareToIgnoreCase` (JDK 17 `StringUTF16.compareToCIImpl`); only the sign is
/// meaningful, as in Java.
pub fn compare_ignore_case(a: &str, b: &str) -> i64 {
    let (a, b): (Vec<u16>, Vec<u16>) = (a.encode_utf16().collect(), b.encode_utf16().collect());
    let (mut k1, mut k2) = (0, 0);
    while k1 < a.len() && k2 < b.len() {
        let (c1, c2) = (a[k1], b[k2]);
        if c1 != c2 && cmp_code_point_ci(u32::from(c1), u32::from(c2)) != 0 {
            let (cp1, skip1) = code_point_including(&a, k1);
            let (cp2, skip2) = code_point_including(&b, k2);
            k1 += usize::from(skip1);
            k2 += usize::from(skip2);
            let diff = cmp_code_point_ci(cp1, cp2);
            if diff != 0 {
                return diff;
            }
        }
        k1 += 1;
        k2 += 1;
    }
    a.len() as i64 - b.len() as i64
}

pub fn cmp_ignore_case(a: &str, b: &str) -> Ordering {
    compare_ignore_case(a, b).cmp(&0)
}

/// `String.equalsIgnoreCase`.
pub fn eq_ignore_case(a: &str, b: &str) -> bool {
    a.encode_utf16().count() == b.encode_utf16().count() && compare_ignore_case(a, b) == 0
}
