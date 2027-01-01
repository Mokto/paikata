//! 10010 `CookieHttpOnlyScanRule`, plus what batch B2's rules share: commonlib's `CookieUtils`,
//! `HttpDateUtils.parse` and the `CommonAlertTag`/`PolicyTag` values they use.

use crate::web::jericho::Source;
use crate::web::message::header::{SET_COOKIE, SET_COOKIE2};
use crate::web::message::uri::java_trim;
use crate::web::pscan::alert::{CONFIDENCE_MEDIUM, RISK_LOW, eq_ignore_case};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) mod tag {
    pub(in crate::web::rules) const OWASP_2017_A01_INJECTION: (&str, &str) = (
        "OWASP_2017_A01",
        "https://owasp.org/www-project-top-ten/2017/A1_2017-Injection.html",
    );
    pub(in crate::web::rules) const OWASP_2017_A02_BROKEN_AUTH: (&str, &str) = (
        "OWASP_2017_A02",
        "https://owasp.org/www-project-top-ten/2017/A2_2017-Broken_Authentication.html",
    );
    pub(in crate::web::rules) const OWASP_2017_A03_DATA_EXPOSED: (&str, &str) = (
        "OWASP_2017_A03",
        "https://owasp.org/www-project-top-ten/2017/A3_2017-Sensitive_Data_Exposure.html",
    );
    pub(in crate::web::rules) const OWASP_2017_A05_BROKEN_AC: (&str, &str) = (
        "OWASP_2017_A05",
        "https://owasp.org/www-project-top-ten/2017/A5_2017-Broken_Access_Control.html",
    );
    pub(in crate::web::rules) const OWASP_2017_A06_SEC_MISCONFIG: (&str, &str) = (
        "OWASP_2017_A06",
        "https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration.html",
    );
    pub(in crate::web::rules) const OWASP_2021_A01_BROKEN_AC: (&str, &str) = (
        "OWASP_2021_A01",
        "https://owasp.org/Top10/2021/A01_2021-Broken_Access_Control/",
    );
    pub(in crate::web::rules) const OWASP_2021_A02_CRYPO_FAIL: (&str, &str) = (
        "OWASP_2021_A02",
        "https://owasp.org/Top10/2021/A02_2021-Cryptographic_Failures/",
    );
    pub(in crate::web::rules) const OWASP_2021_A03_INJECTION: (&str, &str) = (
        "OWASP_2021_A03",
        "https://owasp.org/Top10/2021/A03_2021-Injection/",
    );
    pub(in crate::web::rules) const OWASP_2021_A04_INSECURE_DESIGN: (&str, &str) = (
        "OWASP_2021_A04",
        "https://owasp.org/Top10/2021/A04_2021-Insecure_Design/",
    );
    pub(in crate::web::rules) const OWASP_2021_A05_SEC_MISCONFIG: (&str, &str) = (
        "OWASP_2021_A05",
        "https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/",
    );
    pub(in crate::web::rules) const OWASP_2021_A07_AUTH_FAIL: (&str, &str) = (
        "OWASP_2021_A07",
        "https://owasp.org/Top10/2021/A07_2021-Identification_and_Authentication_Failures/",
    );
    pub(in crate::web::rules) const OWASP_2021_A08_INTEGRITY_FAIL: (&str, &str) = (
        "OWASP_2021_A08",
        "https://owasp.org/Top10/2021/A08_2021-Software_and_Data_Integrity_Failures/",
    );
    pub(in crate::web::rules) const OWASP_2025_A01_BROKEN_AC: (&str, &str) = (
        "OWASP_2025_A01",
        "https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/",
    );
    pub(in crate::web::rules) const OWASP_2025_A02_SEC_MISCONFIG: (&str, &str) = (
        "OWASP_2025_A02",
        "https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/",
    );
    pub(in crate::web::rules) const OWASP_2025_A04_CRYPTO_FAIL: (&str, &str) = (
        "OWASP_2025_A04",
        "https://owasp.org/Top10/2025/A04_2025-Cryptographic_Failures/",
    );
    pub(in crate::web::rules) const OWASP_2025_A05_INJECTION: (&str, &str) = (
        "OWASP_2025_A05",
        "https://owasp.org/Top10/2025/A05_2025-Injection/",
    );
    pub(in crate::web::rules) const OWASP_2025_A06_INSECURE_DESIGN: (&str, &str) = (
        "OWASP_2025_A06",
        "https://owasp.org/Top10/2025/A06_2025-Insecure_Design/",
    );
    pub(in crate::web::rules) const OWASP_2025_A07_AUTH_FAIL: (&str, &str) = (
        "OWASP_2025_A07",
        "https://owasp.org/Top10/2025/A07_2025-Authentication_Failures/",
    );
    pub(in crate::web::rules) const OWASP_2025_A08_INTEGRITY_FAIL: (&str, &str) = (
        "OWASP_2025_A08",
        "https://owasp.org/Top10/2025/A08_2025-Software_or_Data_Integrity_Failures/",
    );
    pub(in crate::web::rules) const SYSTEMIC: (&str, &str) = (
        "SYSTEMIC",
        "https://www.zaproxy.org/docs/desktop/addons/common-library/alerttags/#systemic",
    );
    pub(in crate::web::rules) const WSTG_V42_ATHN_01_CREDS_NO_CRYPTO: (&str, &str) = (
        "WSTG-v42-ATHN-01",
        "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/04-Authentication_Testing/01-Testing_for_Credentials_Transported_over_an_Encrypted_Channel",
    );
    pub(in crate::web::rules) const WSTG_V42_ATHN_06_CACHE_WEAKNESS: (&str, &str) = (
        "WSTG-v42-ATHN-06",
        "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/04-Authentication_Testing/06-Testing_for_Browser_Cache_Weaknesses",
    );
    pub(in crate::web::rules) const WSTG_V42_CLNT_04_OPEN_REDIR: (&str, &str) = (
        "WSTG-v42-CLNT-04",
        "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/11-Client-side_Testing/04-Testing_for_Client-side_URL_Redirect",
    );
    pub(in crate::web::rules) const WSTG_V42_INFO_05_CONTENT_LEAK: (&str, &str) = (
        "WSTG-v42-INFO-05",
        "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/01-Information_Gathering/05-Review_Webpage_Content_for_Information_Leakage",
    );
    pub(in crate::web::rules) const WSTG_V42_SESS_02_COOKIE_ATTRS: (&str, &str) = (
        "WSTG-v42-SESS-02",
        "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/06-Session_Management_Testing/02-Testing_for_Cookies_Attributes",
    );
    pub(in crate::web::rules) const WSTG_V42_CONF_08_RIA_CROSS_DOMAIN: (&str, &str) = (
        "WSTG-v42-CONF-08",
        "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/08-Test_RIA_Cross_Domain_Policy",
    );
    pub(in crate::web::rules) const POLICY_PENTEST: (&str, &str) = ("POLICY_PENTEST", "");
    pub(in crate::web::rules) const POLICY_DEV_STD: (&str, &str) = ("POLICY_DEV_STD", "");
    pub(in crate::web::rules) const POLICY_QA_STD: (&str, &str) = ("POLICY_QA_STD", "");
}

pub(super) fn tag_map(tags: &[(&str, &str)]) -> Option<BTreeMap<String, String>> {
    Some(
        tags.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    )
}

/// `String.split(regex)` for a one-char literal: trailing empty strings removed, and the whole
/// string when the separator never occurs.
pub(super) fn java_split(s: &str, sep: char) -> Vec<&str> {
    if !s.contains(sep) {
        return vec![s];
    }
    let mut parts: Vec<&str> = s.split(sep).collect();
    while parts.last() == Some(&"") {
        parts.pop();
    }
    parts
}

/// `Character.isWhitespace`.
pub(super) fn java_whitespace(c: char) -> bool {
    (c.is_whitespace() && !matches!(c, '\u{85}' | '\u{a0}' | '\u{2007}' | '\u{202f}'))
        || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// `CookieUtils.hasAttribute`.
pub(super) fn has_attribute(header_value: &str, attribute: &str) -> bool {
    if header_value.is_empty() || attribute.is_empty() {
        return false;
    }
    let elements = java_split(header_value, ';');
    if elements.len() == 1 {
        return false;
    }
    elements.iter().skip(1).any(|e| {
        let name = e.split('=').next().unwrap_or_default();
        eq_ignore_case(attribute, java_trim(name))
    })
}

/// `CookieUtils.getAttributeValue`.
pub(super) fn attribute_value<'a>(header_value: &'a str, attribute: &str) -> Option<&'a str> {
    if header_value.is_empty() || attribute.is_empty() {
        return None;
    }
    let elements = java_split(header_value, ';');
    if elements.len() == 1 {
        return None;
    }
    elements.iter().skip(1).find_map(|e| {
        let (name, value) = e.split_once('=')?;
        eq_ignore_case(attribute, java_trim(name)).then(|| java_trim(value))
    })
}

/// `CookieUtils.getCookieName`.
pub(super) fn cookie_name(header_value: &str) -> Option<&str> {
    if header_value.is_empty() {
        return None;
    }
    match (header_value.find('='), header_value.find(';')) {
        (None, _) => Some(""),
        (Some(eq), Some(semi)) if eq > semi => Some(""),
        (Some(eq), _) => Some(java_trim(&header_value[..eq])),
    }
}

/// A line terminator for `.` without `DOTALL`.
fn java_line_terminator(c: char) -> bool {
    matches!(c, '\n' | '\r' | '\u{85}' | '\u{2028}' | '\u{2029}')
}

/// `String.indexOf(needle)` in UTF-16 units, or -1.
fn index_of_utf16(haystack: &[u16], needle: &[u16]) -> i64 {
    if needle.is_empty() {
        return 0;
    }
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
        .map_or(-1, |i| i as i64)
}

/// `CookieUtils.getSetCookiePlusName`: `Pattern.compile("Set-Cookie.*" + quote(value),
/// CASE_INSENSITIVE).matcher(header).find()` cut after the cookie name.
pub(super) fn set_cookie_plus_name(
    header: &str,
    header_value: &str,
) -> Result<Option<String>, RuleError> {
    if header.is_empty() || header_value.is_empty() {
        return Ok(None);
    }
    let Some(name) = cookie_name(header_value) else {
        return Ok(None);
    };
    let bytes = header.as_bytes();
    let needle = header_value.as_bytes();
    // ASCII-only case folding: CASE_INSENSITIVE without UNICODE_CASE.
    let at = |i: usize, lit: &[u8]| {
        bytes.len() - i >= lit.len() && bytes[i..i + lit.len()].eq_ignore_ascii_case(lit)
    };
    let found = header.char_indices().find_map(|(i, _)| {
        if !at(i, b"set-cookie") {
            return None;
        }
        let after = i + "set-cookie".len();
        let line_end = header[after..]
            .find(java_line_terminator)
            .map_or(header.len(), |e| after + e);
        (after..=line_end)
            .rev()
            .find(|&p| at(p, needle))
            .map(|p| &header[i..p + needle.len()])
    });
    let Some(matched) = found else {
        return Ok(None);
    };
    if name.chars().all(java_whitespace) {
        return Ok(Some(match matched.find(';') {
            None => matched.to_string(),
            Some(end) => matched[..end].to_string(),
        }));
    }
    let m16: Vec<u16> = matched.encode_utf16().collect();
    let n16: Vec<u16> = name.encode_utf16().collect();
    let end = index_of_utf16(&m16, &n16) + n16.len() as i64;
    String::from_utf16(&m16[..end as usize])
        .map(Some)
        .map_err(|_| RuleError::Unsupported("evidence ends inside a surrogate pair".into()))
}

/// `CookieUtils.isExpired`: true when `expires` is in the past or cannot be parsed.
pub(super) fn is_expired(header_value: &str) -> Result<bool, RuleError> {
    let Some(expiry) = attribute_value(header_value, "expires") else {
        return Ok(false);
    };
    let Some(seconds) = parse_http_date(expiry)? else {
        return Ok(true);
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| RuleError::Unsupported("clock before 1970".into()))?;
    #[cfg(test)]
    let now = super::tests::ORACLE_TIME.get().unwrap_or(now);
    Ok(i128::from(seconds) * 1_000_000_000 < now.as_nanos() as i128)
}

/// Every `Set-Cookie` then `Set-Cookie2` value, as the rules' `IteratorChain` reads them.
pub(super) fn set_cookie_values(msg: &HttpMessage) -> impl Iterator<Item = &String> {
    msg.response_header
        .header_values(SET_COOKIE)
        .iter()
        .chain(msg.response_header.header_values(SET_COOKIE2))
}

// ---- HttpDateUtils.parse: java.time formatters, as far as these inputs need them ----

fn unsupported(what: &str) -> RuleError {
    RuleError::Unsupported(format!("HttpDateUtils.parse: {what}"))
}

type Step<T> = Result<Option<T>, RuleError>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Sign {
    Normal,
    NotNegative,
    ExceedsPad,
}

impl Sign {
    /// `SignStyle.parse(positive, strict, fixedWidth)`.
    fn allows(self, positive: bool, strict: bool, fixed: bool) -> bool {
        match self {
            Sign::Normal => !positive || !strict,
            Sign::ExceedsPad => true,
            Sign::NotNegative => !strict && !fixed,
        }
    }
}

/// `Character.toUpperCase` / `toLowerCase` (simple mappings).
fn upper(c: char) -> char {
    let mut u = c.to_uppercase();
    match (u.next(), u.next()) {
        (Some(x), None) => x,
        _ => c,
    }
}
fn lower(c: char) -> char {
    let mut l = c.to_lowercase();
    match (l.next(), l.next()) {
        (Some(x), None) => x,
        _ => c,
    }
}

struct DateParser<'a> {
    t: &'a [char],
    ci: bool,
    strict: bool,
}

#[derive(Default)]
struct Fields {
    dow: Option<i64>,
    dom: i64,
    moy: i64,
    year: Option<i64>,
    yoe: Option<i64>,
    hod: i64,
    moh: i64,
    som: i64,
    offset: i64,
}

const SHORT_DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const SHORT_MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
const FULL_DAYS: [&str; 7] = [
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
];
const FULL_MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

impl DateParser<'_> {
    fn char_eq(&self, a: char, b: char) -> bool {
        a == b || (self.ci && (upper(a) == upper(b) || lower(a) == lower(b)))
    }

    fn literal(&self, pos: usize, lit: &str) -> Option<usize> {
        let mut p = pos;
        for c in lit.chars() {
            if p >= self.t.len() || !self.char_eq(self.t[p], c) {
                return None;
            }
            p += 1;
        }
        Some(p)
    }

    /// `NumberPrinterParser.parse` with no subsequent width (always followed by a literal).
    fn number(&self, pos: usize, min: usize, max: usize, sign: Sign) -> Step<(i64, usize)> {
        let t = self.t;
        let mut p = pos;
        if p >= t.len() {
            return Ok(None);
        }
        let (mut negative, mut positive) = (false, false);
        if t[p] == '+' {
            if !sign.allows(true, self.strict, min == max) {
                return Ok(None);
            }
            positive = true;
            p += 1;
        } else if t[p] == '-' {
            if !sign.allows(false, self.strict, min == max) {
                return Ok(None);
            }
            negative = true;
            p += 1;
        }
        let (eff_min, eff_max) = if self.strict { (min, max) } else { (1, 9) };
        let start = p;
        if start + eff_min > t.len() {
            return Ok(None);
        }
        let end = (start + eff_max).min(t.len());
        let mut total: i64 = 0;
        while p < end {
            let Some(d) = t[p].to_digit(10).filter(|_| t[p].is_ascii_digit()) else {
                break;
            };
            if p - start >= 18 {
                return Err(unsupported("more than 18 digits"));
            }
            total = total * 10 + i64::from(d);
            p += 1;
        }
        if p < start + eff_min {
            return Ok(None);
        }
        if negative {
            if total == 0 && self.strict {
                return Ok(None);
            }
            total = -total;
        } else if sign == Sign::ExceedsPad && self.strict {
            let len = p - start;
            if (positive && len <= min) || (!positive && len > min) {
                return Ok(None);
            }
        }
        Ok(Some((total, p)))
    }

    /// `TextPrinterParser.parse`: names longest first; lenient falls back to a number.
    fn text(&self, pos: usize, names: &[&[&str]], narrow: &str) -> Step<(i64, usize)> {
        let mut candidates: Vec<(usize, &str)> = names
            .iter()
            .flat_map(|list| list.iter().enumerate().map(|(i, n)| (i + 1, *n)))
            .collect();
        candidates.sort_by_key(|(_, n)| std::cmp::Reverse(n.len()));
        for (value, name) in candidates {
            if let Some(end) = self.literal(pos, name) {
                return Ok(Some((value as i64, end)));
            }
        }
        if self.strict {
            return Ok(None);
        }
        if let Some(&c) = self.t.get(pos)
            && narrow.chars().any(|n| self.char_eq(c, n))
        {
            return Err(unsupported("narrow text"));
        }
        self.number(pos, 1, 19, Sign::Normal)
    }

    /// `ZoneIdPrinterParser.parse` for a zone ending the text: `Ok(Some(()))` for zones at
    /// offset zero with nothing after them.
    fn zone(&self, pos: usize) -> Step<()> {
        let t = self.t;
        let rest = &t[pos.min(t.len())..];
        let Some(&first) = rest.first() else {
            return Ok(None);
        };
        if first == '+' || first == '-' {
            return Err(unsupported("offset zone"));
        }
        let prefix = if rest.len() >= 2 && self.char_eq(first, 'U') && self.char_eq(rest[1], 'T') {
            if rest.len() >= 3 && self.char_eq(rest[2], 'C') {
                3
            } else {
                2
            }
        } else if rest.len() >= 3
            && self.char_eq(first, 'G')
            && self.char_eq(rest[1], 'M')
            && self.char_eq(rest[2], 'T')
        {
            if rest.len() >= 4 && self.char_eq(rest[3], '0') {
                return Ok((rest.len() == 4).then_some(()));
            }
            3
        } else {
            if rest.len() == 1 && self.char_eq(first, 'Z') {
                return Ok(Some(()));
            }
            // Zone ids and the root locale's zone names all start with an ASCII capital.
            if !(upper(first).is_ascii_uppercase() && (self.ci || first.is_ascii_uppercase())) {
                return Ok(None);
            }
            return Err(unsupported("zone name"));
        };
        match rest.get(prefix) {
            None => Ok(Some(())),
            Some('+' | '-') => Err(unsupported("offset zone")),
            Some(_) => Ok(None),
        }
    }

    /// `appendOffset("+HHMM", "GMT")` (lenient) ending the text.
    fn offset(&self, pos: usize) -> Step<i64> {
        let t = self.t;
        if pos >= t.len() {
            return Ok(None);
        }
        if let Some(end) = self.literal(pos, "GMT") {
            return Ok((end == t.len()).then_some(0));
        }
        let negative = match t[pos] {
            '+' => false,
            '-' => true,
            _ => return Ok(None),
        };
        let two = |p: usize| -> Option<i64> {
            let (a, b) = (*t.get(p)?, *t.get(p + 1)?);
            (a.is_ascii_digit() && b.is_ascii_digit())
                .then(|| i64::from(a as u8 - b'0') * 10 + i64::from(b as u8 - b'0'))
                .filter(|v| *v <= 59)
        };
        let Some(hours) = two(pos + 1) else {
            return Ok(None);
        };
        let (mut minutes, mut seconds, mut end) = (0, 0, pos + 3);
        if let Some(m) = two(end) {
            minutes = m;
            end += 2;
            if let Some(s) = two(end) {
                seconds = s;
                end += 2;
            }
        }
        if hours > 23 || end != t.len() {
            return Ok(None);
        }
        let total = hours * 3600 + minutes * 60 + seconds;
        if total > 18 * 3600 {
            return Ok(None);
        }
        Ok(Some(if negative { -total } else { total }))
    }
}

macro_rules! lit {
    ($e:expr) => {
        match $e {
            Some(v) => v,
            None => return Ok(None),
        }
    };
}

macro_rules! step {
    ($e:expr) => {
        match $e? {
            Some(v) => v,
            None => return Ok(None),
        }
    };
}

/// `DateTimeFormatter.RFC_1123_DATE_TIME`.
fn rfc_1123(t: &[char]) -> Step<Fields> {
    let p = DateParser {
        t,
        ci: true,
        strict: false,
    };
    let mut f = Fields::default();
    let mut pos = 0;
    if let Some((dow, end)) = p.text(0, &[&SHORT_DAYS], "")?
        && let Some(end) = p.literal(end, ", ")
    {
        f.dow = Some(dow);
        pos = end;
    }
    (f.dom, pos) = step!(p.number(pos, 1, 2, Sign::NotNegative));
    pos = lit!(p.literal(pos, " "));
    (f.moy, pos) = step!(p.text(pos, &[&SHORT_MONTHS], ""));
    pos = lit!(p.literal(pos, " "));
    let year;
    (year, pos) = step!(p.number(pos, 4, 4, Sign::NotNegative));
    f.year = Some(year);
    pos = lit!(p.literal(pos, " "));
    (f.hod, pos) = step!(p.number(pos, 2, 2, Sign::NotNegative));
    pos = lit!(p.literal(pos, ":"));
    (f.moh, pos) = step!(p.number(pos, 2, 2, Sign::NotNegative));
    if let Some(end) = p.literal(pos, ":")
        && let Some((som, end)) = p.number(end, 2, 2, Sign::NotNegative)?
    {
        f.som = som;
        pos = end;
    }
    pos = lit!(p.literal(pos, " "));
    f.offset = step!(p.offset(pos));
    Ok(Some(f))
}

/// `ofPattern("EEE, dd-MMM-yyyy HH:mm:ss zzz", Locale.ROOT)`.
fn rfc_1123_hyphens(t: &[char]) -> Step<Fields> {
    let p = DateParser {
        t,
        ci: false,
        strict: true,
    };
    let mut f = Fields::default();
    let (dow, mut pos) = step!(p.text(0, &[&SHORT_DAYS], ""));
    f.dow = Some(dow);
    pos = lit!(p.literal(pos, ", "));
    (f.dom, pos) = step!(p.number(pos, 2, 2, Sign::NotNegative));
    pos = lit!(p.literal(pos, "-"));
    (f.moy, pos) = step!(p.text(pos, &[&SHORT_MONTHS], ""));
    pos = lit!(p.literal(pos, "-"));
    let yoe;
    (yoe, pos) = step!(p.number(pos, 4, 19, Sign::ExceedsPad));
    f.yoe = Some(yoe);
    pos = lit!(p.literal(pos, " "));
    (f.hod, pos) = step!(p.number(pos, 2, 2, Sign::NotNegative));
    pos = lit!(p.literal(pos, ":"));
    (f.moh, pos) = step!(p.number(pos, 2, 2, Sign::NotNegative));
    pos = lit!(p.literal(pos, ":"));
    (f.som, pos) = step!(p.number(pos, 2, 2, Sign::NotNegative));
    pos = lit!(p.literal(pos, " "));
    step!(p.zone(pos));
    Ok(Some(f))
}

/// The RFC 1036 formatter: two-digit years relative to 50 years ago.
fn rfc_1036(t: &[char]) -> Step<Fields> {
    let p = DateParser {
        t,
        ci: true,
        strict: false,
    };
    let mut f = Fields::default();
    let (dow, mut pos) = step!(p.text(0, &[&FULL_DAYS, &SHORT_DAYS], "MTWFS"));
    f.dow = Some(dow);
    pos = lit!(p.literal(pos, ", "));
    (f.dom, pos) = step!(p.number(pos, 2, 2, Sign::NotNegative));
    pos = lit!(p.literal(pos, "-"));
    (f.moy, pos) = step!(p.text(pos, &[&FULL_MONTHS, &SHORT_MONTHS], "JFMASOND"));
    pos = lit!(p.literal(pos, "-"));
    let start = pos;
    let mut yoe;
    (yoe, pos) = step!(p.number(pos, 2, 2, Sign::NotNegative));
    if pos - start == 2 && yoe >= 0 {
        let base = base_year();
        let base_part = base - base % 100;
        yoe += base_part;
        if yoe < base {
            yoe += 100;
        }
    }
    f.yoe = Some(yoe);
    pos = lit!(p.literal(pos, " "));
    (f.hod, pos) = step!(p.number(pos, 2, 2, Sign::NotNegative));
    pos = lit!(p.literal(pos, ":"));
    (f.moh, pos) = step!(p.number(pos, 2, 2, Sign::NotNegative));
    pos = lit!(p.literal(pos, ":"));
    (f.som, pos) = step!(p.number(pos, 2, 2, Sign::NotNegative));
    pos = lit!(p.literal(pos, " "));
    step!(p.zone(pos));
    Ok(Some(f))
}

/// `LocalDate.now().minusYears(50)`'s year, when `HttpDateUtils` loads.
fn base_year() -> i64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    civil_from_days(secs.div_euclid(86_400)).0 - 50
}

/// `ofPattern("EEE MMM ppd HH:mm:ss yyyy", Locale.ROOT).withZone(UTC)`.
fn asctime(t: &[char]) -> Step<Fields> {
    let p = DateParser {
        t,
        ci: false,
        strict: true,
    };
    let mut f = Fields::default();
    let (dow, mut pos) = step!(p.text(0, &[&SHORT_DAYS], ""));
    f.dow = Some(dow);
    pos = lit!(p.literal(pos, " "));
    (f.moy, pos) = step!(p.text(pos, &[&SHORT_MONTHS], ""));
    pos = lit!(p.literal(pos, " "));
    // padNext(2) around appendValue(DAY_OF_MONTH): the number fills the two padded chars.
    let end = pos + 2;
    if end > t.len() {
        return Ok(None);
    }
    let mut q = pos;
    while q < end && t[q] == ' ' {
        q += 1;
    }
    let padded = DateParser {
        t: &t[..end],
        ci: false,
        strict: true,
    };
    let (dom, dom_end) = step!(padded.number(q, 1, 19, Sign::Normal));
    if dom_end != end {
        return Ok(None);
    }
    f.dom = dom;
    pos = lit!(p.literal(end, " "));
    (f.hod, pos) = step!(p.number(pos, 2, 2, Sign::NotNegative));
    pos = lit!(p.literal(pos, ":"));
    (f.moh, pos) = step!(p.number(pos, 2, 2, Sign::NotNegative));
    pos = lit!(p.literal(pos, ":"));
    (f.som, pos) = step!(p.number(pos, 2, 2, Sign::NotNegative));
    pos = lit!(p.literal(pos, " "));
    let yoe;
    (yoe, pos) = step!(p.number(pos, 4, 19, Sign::ExceedsPad));
    f.yoe = Some(yoe);
    Ok((pos == t.len()).then_some(f))
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

fn is_leap(y: i64) -> bool {
    y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)
}

/// `Parsed.resolve` (SMART) and `ZonedDateTime.from(..).toEpochSecond()`.
fn resolve(f: Fields) -> Option<i64> {
    let year = match (f.year, f.yoe) {
        (Some(y), _) => y,
        (None, Some(yoe)) if (1..=1_000_000_000).contains(&yoe) => yoe,
        _ => return None,
    };
    if !(-999_999_999..=999_999_999).contains(&year)
        || !(1..=12).contains(&f.moy)
        || !(1..=31).contains(&f.dom)
    {
        return None;
    }
    let dom = match f.moy {
        4 | 6 | 9 | 11 => f.dom.min(30),
        2 => f.dom.min(if is_leap(year) { 29 } else { 28 }),
        _ => f.dom,
    };
    let mut days = days_from_civil(year, f.moy, dom);
    if !(0..=59).contains(&f.moh) {
        return None;
    }
    if f.hod == 24 && f.moh == 0 && f.som == 0 {
        if let Some(dow) = f.dow
            && (days + 3).rem_euclid(7) + 1 != dow
        {
            return None;
        }
        days += 1;
        return Some(days * 86_400 - f.offset);
    }
    if !(0..=23).contains(&f.hod) || !(0..=59).contains(&f.som) {
        return None;
    }
    if let Some(dow) = f.dow
        && (days + 3).rem_euclid(7) + 1 != dow
    {
        return None;
    }
    Some(days * 86_400 + f.hod * 3600 + f.moh * 60 + f.som - f.offset)
}

/// `HttpDateUtils.parse(date)` as epoch seconds; `None` is Java's `null`.
pub(super) fn parse_http_date(date: &str) -> Result<Option<i64>, RuleError> {
    if date.is_empty() {
        return Ok(None);
    }
    let t: Vec<char> = date.chars().collect();
    for parse in [rfc_1123, rfc_1123_hyphens, rfc_1036, asctime] {
        if let Some(seconds) = parse(&t)?.and_then(resolve) {
            return Ok(Some(seconds));
        }
    }
    Ok(None)
}

/// 10010 `CookieHttpOnlyScanRule`.
#[derive(Default)]
pub struct CookieHttpOnly;

impl PassiveScanRule for CookieHttpOnly {
    fn plugin_id(&self) -> i32 {
        10010
    }
    fn name(&self) -> String {
        messages::string("pscanrules.cookiehttponly.name")
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        tag_map(&[
            tag::OWASP_2025_A02_SEC_MISCONFIG,
            tag::OWASP_2021_A05_SEC_MISCONFIG,
            tag::OWASP_2017_A06_SEC_MISCONFIG,
            tag::WSTG_V42_SESS_02_COOKIE_ATTRS,
            tag::SYSTEMIC,
            tag::POLICY_PENTEST,
            tag::POLICY_DEV_STD,
            tag::POLICY_QA_STD,
        ])
    }
    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
        _source: &Source,
    ) -> Result<(), RuleError> {
        for value in set_cookie_values(msg) {
            if has_attribute(value, "HttpOnly") || is_expired(value)? {
                continue;
            }
            let evidence = set_cookie_plus_name(&msg.response_header.to_string(), value)?;
            cx.raise(
                cx.new_alert()
                    .set_risk(RISK_LOW)
                    .set_confidence(CONFIDENCE_MEDIUM)
                    .set_description(messages::string("pscanrules.cookiehttponly.desc"))
                    .set_param(cookie_name(value).unwrap_or_default())
                    .set_solution(messages::string("pscanrules.cookiehttponly.soln"))
                    .set_reference(messages::string("pscanrules.cookiehttponly.refs"))
                    .set_evidence(evidence.unwrap_or_default())
                    .set_cwe_id(1004)
                    .set_wasc_id(13),
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod probe_tmp {
    #[test]
    fn probe_dates() {
        let Ok(text) = std::fs::read_to_string("/tmp/b2probe/out.jsonl") else {
            return;
        };
        let mut bad = 0;
        for line in text.lines() {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            let input = v[0].as_str().unwrap();
            let want = v[1].as_i64();
            let got = super::parse_http_date(input);
            let ok = matches!(&got, Ok(g) if *g == want);
            if !ok {
                bad += 1;
                println!("MISMATCH {input:?}: java {want:?} ours {got:?}");
            }
        }
        println!("probe mismatches: {bad}");
    }
}
