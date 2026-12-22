//! 10031 `UserControlledHTMLAttributesScanRule`.

use super::params::{
    HtmlParameter, form_and_url_params, is_space_char, java_len, lower, split, tag,
};
use crate::web::jericho::{Element, Source};
use crate::web::message::uri::{java_digit, java_trim};
use crate::web::pscan::alert::{CONFIDENCE_LOW, RISK_INFO, eq_ignore_case};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use std::collections::BTreeMap;

const PREFIX: &str = "pscanrules.usercontrolledhtmlattributes.";

fn text(key: &str) -> String {
    messages::string(&format!("{PREFIX}{key}"))
}

#[derive(Default)]
pub struct UserControlledHtmlAttributes;

fn is_response_html(msg: &HttpMessage) -> bool {
    msg.response_header
        .header("content-type")
        .is_some_and(|ct| {
            ct.contains("text/html")
                || ct.contains("application/xhtml+xml")
                || ct.contains("application/xhtml")
        })
}

/// `attrValue.matches("^\\s*?[0-9]+?\\s*?;\\s*?url\\s*?=.*")` (`.` excludes line terminators).
fn is_meta_refresh(v: &str) -> bool {
    let space = |c: char| matches!(c, ' ' | '\t' | '\n' | '\u{b}' | '\u{c}' | '\r');
    let rest = v.trim_start_matches(space);
    let digits = rest.len() - rest.trim_start_matches(|c: char| c.is_ascii_digit()).len();
    if digits == 0 {
        return false;
    }
    let Some(rest) = rest[digits..].trim_start_matches(space).strip_prefix(';') else {
        return false;
    };
    let Some(rest) = rest.trim_start_matches(space).strip_prefix("url") else {
        return false;
    };
    let Some(rest) = rest.trim_start_matches(space).strip_prefix('=') else {
        return false;
    };
    !rest.contains(['\n', '\r', '\u{85}', '\u{2028}', '\u{2029}'])
}

/// The parts of the `java.net.URL` the rule reads.
struct Url {
    protocol: String,
    authority: Option<String>,
    query: Option<String>,
}

/// `new URI(attrValue).toURL()`: `Ok(None)` where it throws `URISyntaxException` or
/// `MalformedURLException` (the rule catches both); other exceptions escape the rule.
fn to_url(value: &str) -> Result<Option<Url>, RuleError> {
    let units: Vec<u16> = value.encode_utf16().collect();
    let absolute = match (UriParser {
        input: &units,
        ipv6_byte_count: 0,
    })
    .parse()
    {
        Ok(absolute) => absolute,
        Err(UriError::Syntax) => return Ok(None),
        Err(UriError::NumberFormat) => {
            return Err(RuleError::Exception(
                "NumberFormatException: URI IPv4 byte".into(),
            ));
        }
    };
    if !absolute {
        return Err(RuleError::Exception(
            "IllegalArgumentException: URI is not absolute".into(),
        ));
    }
    new_url(&units)
}

/// `new URL((URL) null, spec, null)` (JDK 17) for a valid absolute `java.net.URI`.
fn new_url(spec: &[u16]) -> Result<Option<Url>, RuleError> {
    let s = |a: usize, b: usize| String::from_utf16_lossy(&spec[a..b]);
    let mut limit = spec.len();
    while limit > 0 && spec[limit - 1] <= 0x20 {
        limit -= 1;
    }
    let mut start = 0;
    while start < limit && spec[start] <= 0x20 {
        start += 1;
    }
    if spec.len() >= start + 4 && s(start, start + 4).eq_ignore_ascii_case("url:") {
        start += 4;
    }
    let mut protocol = None;
    if spec.get(start) != Some(&u16::from(b'#')) {
        let mut i = start;
        while i < limit && spec[i] != u16::from(b'/') {
            if spec[i] == u16::from(b':') {
                let candidate = s(start, i).to_ascii_lowercase();
                let valid = candidate
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic())
                    && candidate
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-'));
                if valid {
                    protocol = Some(candidate);
                    start = i + 1;
                } else if !candidate.is_ascii() {
                    // ponytail: Character.isLetter for non-ASCII protocols is not ported; such
                    // a protocol would have no handler either way, so both paths give null.
                    return Ok(None);
                }
                break;
            }
            i += 1;
        }
    }
    let Some(protocol) = protocol else {
        return Ok(None);
    };
    match protocol.as_str() {
        "http" | "https" | "ftp" | "file" => {}
        "jar" | "jrt" | "jmod" | "mailto" => {
            return Err(RuleError::Unsupported(format!(
                "10031: java.net.URL {protocol} handler is not ported"
            )));
        }
        _ => return Ok(None),
    }
    if let Some(i) = spec[start..].iter().position(|&c| c == u16::from(b'#')) {
        limit = start + i;
    }
    Ok(parse_url(spec, start, limit).map(|(authority, query)| Url {
        protocol,
        authority,
        query,
    }))
}

fn index_of(t: &[u16], c: u8, from: usize) -> Option<usize> {
    t.get(from..)?
        .iter()
        .position(|&u| u == u16::from(c))
        .map(|i| i + from)
}

/// `Integer.parseInt(s, begin, end, 10)`.
fn parse_int(t: &[u16]) -> Option<i32> {
    let (negative, digits) = match t.first() {
        Some(&c) if c == u16::from(b'-') => (true, &t[1..]),
        Some(&c) if c == u16::from(b'+') => (false, &t[1..]),
        Some(_) => (false, t),
        None => return None,
    };
    if digits.is_empty() {
        return None;
    }
    let mut value: i64 = 0;
    for &c in digits {
        value = value * 10 + i64::try_from(java_digit(c)?).ok()?;
        if value > i64::from(i32::MAX) + 1 {
            return None;
        }
    }
    let value = if negative { -value } else { value };
    i32::try_from(value).ok()
}

/// `URLStreamHandler.parseURL` + `setURL` for a fresh URL: `(authority, query)`, `None` where
/// it throws (the URL constructor turns that into `MalformedURLException`).
fn parse_url(
    spec: &[u16],
    mut start: usize,
    mut limit: usize,
) -> Option<(Option<String>, Option<String>)> {
    let st = |t: &[u16]| String::from_utf16_lossy(t);
    let mut spec = spec;
    let mut query = None;
    if start < limit
        && let Some(q) = index_of(spec, b'?', 0).filter(|&q| q < limit)
    {
        query = Some(st(&spec[q + 1..limit]));
        limit = q;
        spec = &spec[..q];
    }
    let slash = |i: usize| spec.get(i) == Some(&u16::from(b'/'));
    let unc = start + 4 <= limit && (0..4).all(|k| slash(start + k));
    let mut authority = None;
    let mut host: Option<&[u16]> = None;
    if !unc && start + 2 <= limit && slash(start) && slash(start + 1) {
        start += 2;
        let i = index_of(spec, b'/', start)
            .filter(|&i| i <= limit)
            .or_else(|| index_of(spec, b'?', start).filter(|&i| i <= limit))
            .unwrap_or(limit);
        let auth = &spec[start..i];
        authority = Some(st(auth));
        let ats: Vec<usize> = (0..auth.len())
            .filter(|&k| auth[k] == u16::from(b'@'))
            .collect();
        host = match ats.as_slice() {
            [] => Some(auth),
            [at] => Some(&auth[at + 1..]),
            _ => None,
        };
        let mut port = -1;
        if let Some(h) = host {
            if h.first() == Some(&u16::from(b'[')) {
                let ind = index_of(h, b']', 0).filter(|&ind| ind > 2)?;
                if !is_ipv6_literal(&h[1..ind]) {
                    return None;
                }
                host = Some(&h[..=ind]);
                if h.len() > ind + 1 {
                    if h[ind + 1] != u16::from(b':') {
                        return None;
                    }
                    if h.len() > ind + 2 {
                        port = parse_int(&h[ind + 2..])?;
                    }
                }
            } else if let Some(ind) = index_of(h, b':', 0) {
                if h.len() > ind + 1 {
                    port = parse_int(&h[ind + 1..])?;
                }
                host = Some(&h[..ind]);
            }
        }
        if port < -1 {
            return None;
        }
    }
    // setURL: IPAddressUtil.checkHostString(host) for the built-in handlers.
    const OTHERS: [u16; 17] = [
        8263, 8264, 8265, 8448, 8449, 8453, 8454, 10868, 65109, 65110, 65119, 65131, 65283, 65295,
        65306, 65311, 65312,
    ];
    let bad = |c: u16| c < 0x20 || c == 0x7F || c == u16::from(b'/') || OTHERS.contains(&c);
    if host.unwrap_or(&[]).iter().any(|&c| bad(c)) {
        return None;
    }
    Some((authority, query))
}

/// `IPAddressUtil.isIPv6LiteralAddress` (JDK 17, ambiguous literals not allowed).
fn is_ipv6_literal(src: &[u16]) -> bool {
    let hex = |c: u16| (c < 0x80).then(|| (c as u8 as char).to_digit(16)).flatten();
    if src.len() < 2 {
        return false;
    }
    let mut len = src.len();
    if let Some(pc) = src.iter().position(|&c| c == u16::from(b'%')) {
        if pc == len - 1 {
            return false;
        }
        len = pc;
    }
    let colon = u16::from(b':');
    let mut colonp: Option<usize> = None;
    let mut i = 0;
    let mut j = 0;
    if src[i] == colon {
        i += 1;
        if src[i] != colon {
            return false;
        }
    }
    let mut curtok = i;
    let mut saw_xdigit = false;
    let mut val: u32 = 0;
    while i < len {
        let ch = src[i];
        i += 1;
        if let Some(d) = hex(ch) {
            val = (val << 4) | d;
            if val > 0xffff {
                return false;
            }
            saw_xdigit = true;
            continue;
        }
        if ch == colon {
            curtok = i;
            if !saw_xdigit {
                if colonp.is_some() {
                    return false;
                }
                colonp = Some(j);
                continue;
            } else if i == len {
                return false;
            }
            if j + 2 > 16 {
                return false;
            }
            j += 2;
            saw_xdigit = false;
            val = 0;
            continue;
        }
        if ch == u16::from(b'.') && j + 4 <= 16 {
            let ia4 = &src[curtok..len];
            if ia4.iter().filter(|&&c| c == u16::from(b'.')).count() != 3 || !is_ipv4_literal(ia4) {
                return false;
            }
            j += 4;
            saw_xdigit = false;
            break;
        }
        return false;
    }
    if saw_xdigit {
        if j + 2 > 16 {
            return false;
        }
        j += 2;
    }
    if colonp.is_some() {
        if j == 16 {
            return false;
        }
        j = 16;
    }
    j == 16
}

/// `IPAddressUtil.textToNumericFormatV4(src) != null` (ASCII digits).
fn is_ipv4_literal(src: &[u16]) -> bool {
    if src.is_empty() || src.len() > 15 {
        return false;
    }
    let mut value: i64 = 0;
    let mut byte = 0;
    let mut new_octet = true;
    for &c in src {
        if c == u16::from(b'.') {
            if new_octet || value > 0xff || byte == 3 {
                return false;
            }
            byte += 1;
            value = 0;
            new_octet = true;
        } else {
            let Some(d) = (c < 0x80).then(|| (c as u8 as char).to_digit(10)).flatten() else {
                return false;
            };
            value = value * 10 + i64::from(d);
            new_octet = false;
        }
    }
    !(new_octet || value >= (1i64 << ((4 - byte) * 8)))
}

impl UserControlledHtmlAttributes {
    fn raise(
        cx: &mut ScanContext,
        msg: &HttpMessage,
        element: &Element,
        attribute: &str,
        param: &HtmlParameter,
        value: &str,
    ) -> Result<(), RuleError> {
        let other = messages::format(
            &format!("{PREFIX}extrainfo"),
            &[
                &msg.request_header.uri().to_string(),
                &element.name(),
                attribute,
                &param.name,
                &param.value,
                value,
            ],
        );
        cx.raise(
            cx.new_alert()
                .set_risk(RISK_INFO)
                .set_confidence(CONFIDENCE_LOW)
                .set_description(text("desc"))
                .set_param(&param.name)
                .set_other_info(other)
                .set_solution(text("soln"))
                .set_reference(text("refs"))
                .set_cwe_id(20)
                .set_wasc_id(20),
        )
    }

    fn check_attribute(
        cx: &mut ScanContext,
        msg: &HttpMessage,
        params: &[HtmlParameter],
        element: &Element,
        name: &str,
        value: &str,
    ) -> Result<(), RuleError> {
        let mut value = lower(value);
        let meta_content =
            eq_ignore_case(&element.name(), "meta") && eq_ignore_case(name, "content");
        if meta_content && is_meta_refresh(&value) {
            let from = value.find("url=").map_or(3, |i| i + 4);
            value = java_trim(&value[from..]).to_string();
        }
        if value.is_empty() {
            return Ok(());
        }
        let mut url = None;
        if value.find("://").is_some_and(|i| i > 0) {
            let Some(parsed) = to_url(&value)? else {
                return Ok(());
            };
            url = Some(parsed);
        }
        let protocol = url.as_ref().map(|u| u.protocol.as_str());
        let domain = url.as_ref().and_then(|u| u.authority.as_deref());
        let token = url
            .as_ref()
            .and_then(|u| u.query.as_deref())
            .map(|q| match q.find('/') {
                Some(i) if i > 0 => &q[..i],
                _ => q,
            });
        let eq = |a: &str, b: Option<&str>| b.is_some_and(|b| eq_ignore_case(a, b));
        for param in params {
            let param_value = lower(&param.value);
            let short = java_len(&param_value) <= 1;
            if meta_content {
                if value.contains("charset") || short {
                    continue;
                }
                for s in split(&value, &[';', '=', ',']) {
                    if java_trim(s) == param_value {
                        return Self::raise(cx, msg, element, name, param, &value);
                    }
                }
            }
            if !short
                && (value.starts_with(&param_value)
                    || eq(&param_value, protocol)
                    || eq(&param_value, domain)
                    || eq(&param_value, token)
                    || (value.find("://").is_some_and(|i| i > 0)
                        && param_value.starts_with(&value)))
            {
                Self::raise(cx, msg, element, name, param, &value)?;
            }
        }
        Ok(())
    }
}

impl PassiveScanRule for UserControlledHtmlAttributes {
    fn plugin_id(&self) -> i32 {
        10031
    }
    fn name(&self) -> String {
        text("name")
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        tag::map(&[
            tag::OWASP_2025_A05,
            tag::OWASP_2021_A03,
            tag::OWASP_2017_A01,
            tag::PENTEST,
        ])
    }
    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
        source: &Source,
    ) -> Result<(), RuleError> {
        if !cx.is_page_200(msg) || !is_response_html(msg) {
            return Ok(());
        }
        let elements = source.all_elements();
        if elements.is_empty() {
            return Ok(());
        }
        let params = form_and_url_params(msg)?;
        if params.is_empty() {
            return Ok(());
        }
        for element in &elements {
            let Some(attributes) = element.start_tag().attributes() else {
                continue;
            };
            for attribute in attributes {
                if let Some(value) = &attribute.value {
                    Self::check_attribute(cx, msg, &params, element, &attribute.name, value)?;
                }
            }
        }
        Ok(())
    }
}

// `java.net.URI.Parser` (OpenJDK 17), copied from jericho/render.rs, which keeps it private.
const L_DIGIT: u64 = 0x3FF000000000000;
const H_ALPHA: u64 = 0x7FFFFFE07FFFFFE;
const L_ALPHANUM: u64 = L_DIGIT;
const H_ALPHANUM: u64 = H_ALPHA;
const L_HEX: u64 = L_DIGIT;
const H_HEX: u64 = 0x7E0000007E;
const L_MARK: u64 = 0x678200000000;
const H_MARK: u64 = 0x4000000080000000;
const L_UNRESERVED: u64 = L_ALPHANUM | L_MARK;
const H_UNRESERVED: u64 = H_ALPHANUM | H_MARK;
const L_RESERVED: u64 = 0xAC00985000000000;
const H_RESERVED: u64 = 0x28000001;
const L_ESCAPED: u64 = 1;
const L_URIC: u64 = L_RESERVED | L_UNRESERVED | L_ESCAPED;
const H_URIC: u64 = H_RESERVED | H_UNRESERVED;
const L_PCHAR: u64 = L_UNRESERVED | L_ESCAPED | 0x2400185000000000;
const H_PCHAR: u64 = H_UNRESERVED | 0x1;
const L_PATH: u64 = L_PCHAR | 0x800800000000000;
const H_PATH: u64 = H_PCHAR;
const L_DASH: u64 = 0x200000000000;
const L_DOT: u64 = 0x400000000000;
const L_USERINFO: u64 = L_UNRESERVED | L_ESCAPED | 0x2C00185000000000;
const H_USERINFO: u64 = H_UNRESERVED;
const L_REG_NAME: u64 = L_UNRESERVED | L_ESCAPED | 0x2C00185000000000;
const H_REG_NAME: u64 = H_UNRESERVED | 0x1;
const L_SERVER: u64 = L_USERINFO | L_ALPHANUM | L_DASH | 0x400400000000000;
const H_SERVER: u64 = H_USERINFO | H_ALPHANUM | 0x28000001;
const L_SERVER_PERCENT: u64 = L_SERVER | 0x2000000000;
const H_SERVER_PERCENT: u64 = H_SERVER;
const L_SCHEME: u64 = L_DIGIT | 0x680000000000;
const H_SCHEME: u64 = H_ALPHA;
const L_SCOPE_ID: u64 = L_ALPHANUM | 0x400000000000;
const H_SCOPE_ID: u64 = H_ALPHANUM | 0x80000000;

fn mask_match(c: u16, low: u64, high: u64) -> bool {
    match c {
        0 => false,
        1..=63 => (1u64 << c) & low != 0,
        64..=127 => (1u64 << (c - 64)) & high != 0,
        _ => false,
    }
}

/// `Character.isISOControl`.
fn is_iso_control(c: u16) -> bool {
    c <= 0x1F || (0x7F..=0x9F).contains(&c)
}

/// What `new URI(str)` throws.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UriError {
    Syntax,
    /// `NumberFormatException` from `scanByte` inside an IPv6 reference.
    NumberFormat,
}

/// `java.net.URI.Parser` from OpenJDK 17, keeping only what decides success and the scheme.
struct UriParser<'a> {
    input: &'a [u16],
    ipv6_byte_count: i32,
}

type U<T> = Result<T, UriError>;

impl UriParser<'_> {
    fn ch(&self, i: usize) -> u16 {
        self.input[i]
    }

    fn at(&self, start: usize, end: usize, c: u8) -> bool {
        start < end && self.ch(start) == u16::from(c)
    }

    fn at_str(&self, start: usize, end: usize, s: &str) -> bool {
        let s = s.as_bytes();
        s.len() <= end.saturating_sub(start)
            && s.iter()
                .enumerate()
                .all(|(i, &c)| self.ch(start + i) == u16::from(c))
    }

    fn scan_char(&self, start: usize, end: usize, c: u8) -> usize {
        if self.at(start, end, c) {
            start + 1
        } else {
            start
        }
    }

    /// `scan(start, end, err, stop)`: `None` for -1.
    fn scan_err_stop(&self, start: usize, end: usize, err: &str, stop: &str) -> Option<usize> {
        let mut p = start;
        while p < end {
            let c = self.ch(p);
            if err.bytes().any(|e| u16::from(e) == c) {
                return None;
            }
            if stop.bytes().any(|s| u16::from(s) == c) {
                break;
            }
            p += 1;
        }
        Some(p)
    }

    fn scan_stop(&self, start: usize, end: usize, stop: &str) -> usize {
        self.scan_err_stop(start, end, "", stop).unwrap_or(start)
    }

    fn scan_escape(&self, p: usize, n: usize, c: u16) -> U<usize> {
        if c == u16::from(b'%') {
            if p + 3 <= n
                && mask_match(self.ch(p + 1), L_HEX, H_HEX)
                && mask_match(self.ch(p + 2), L_HEX, H_HEX)
            {
                return Ok(p + 3);
            }
            return Err(UriError::Syntax);
        }
        if c > 128 && !is_space_char(c) && !is_iso_control(c) {
            return Ok(p + 1);
        }
        Ok(p)
    }

    fn scan_mask(&self, start: usize, n: usize, low: u64, high: u64) -> U<usize> {
        let mut p = start;
        while p < n {
            let c = self.ch(p);
            if mask_match(c, low, high) {
                p += 1;
                continue;
            }
            if low & L_ESCAPED != 0 {
                let q = self.scan_escape(p, n, c)?;
                if q > p {
                    p = q;
                    continue;
                }
            }
            break;
        }
        Ok(p)
    }

    fn check_chars(&self, start: usize, end: usize, low: u64, high: u64) -> U<()> {
        if self.scan_mask(start, end, low, high)? < end {
            return Err(UriError::Syntax);
        }
        Ok(())
    }

    /// `parse(false)`; `Ok(true)` when a scheme was found.
    fn parse(&mut self) -> U<bool> {
        let n = self.input.len();
        let mut p;
        let scheme = match self.scan_err_stop(0, n, "/?#", ":") {
            Some(colon) if self.at(colon, n, b':') => {
                if colon == 0 {
                    return Err(UriError::Syntax);
                }
                self.check_chars(0, 1, 0, H_ALPHA)?;
                self.check_chars(1, colon, L_SCHEME, H_SCHEME)?;
                p = colon + 1;
                if self.at(p, n, b'/') {
                    p = self.parse_hierarchical(p, n)?;
                } else {
                    let q = self.scan_stop(p, n, "#");
                    if q <= p {
                        return Err(UriError::Syntax);
                    }
                    self.check_chars(p, q, L_URIC, H_URIC)?;
                    p = q;
                }
                true
            }
            _ => {
                p = self.parse_hierarchical(0, n)?;
                false
            }
        };
        if self.at(p, n, b'#') {
            self.check_chars(p + 1, n, L_URIC, H_URIC)?;
            p = n;
        }
        if p < n {
            return Err(UriError::Syntax);
        }
        Ok(scheme)
    }

    fn parse_hierarchical(&mut self, start: usize, n: usize) -> U<usize> {
        let mut p = start;
        if self.at(p, n, b'/') && self.at(p + 1, n, b'/') {
            p += 2;
            let q = self.scan_stop(p, n, "/?#");
            if q > p {
                p = self.parse_authority(p, q)?;
            } else if q >= n {
                return Err(UriError::Syntax);
            }
        }
        let q = self.scan_stop(p, n, "?#");
        self.check_chars(p, q, L_PATH, H_PATH)?;
        p = q;
        if self.at(p, n, b'?') {
            p += 1;
            let q = self.scan_stop(p, n, "#");
            self.check_chars(p, q, L_URIC, H_URIC)?;
            p = q;
        }
        Ok(p)
    }

    fn parse_authority(&mut self, p: usize, n: usize) -> U<usize> {
        let server_chars = if self.scan_stop(p, n, "]") > p {
            self.scan_mask(p, n, L_SERVER_PERCENT, H_SERVER_PERCENT)? == n
        } else {
            self.scan_mask(p, n, L_SERVER, H_SERVER)? == n
        };
        let reg_chars = self.scan_mask(p, n, L_REG_NAME, H_REG_NAME)? == n;
        if reg_chars && !server_chars {
            return Ok(n);
        }
        let skip_parse_exception = reg_chars;
        let mut q = p;
        if server_chars {
            match self.parse_server(p, n, skip_parse_exception) {
                Ok(end) if end < n => {
                    if skip_parse_exception {
                        q = p;
                    } else {
                        return Err(UriError::Syntax);
                    }
                }
                Ok(end) => q = end,
                Err(UriError::Syntax) => q = p,
                Err(e) => return Err(e),
            }
        }
        if q < n && !reg_chars {
            return Err(UriError::Syntax);
        }
        Ok(n)
    }

    fn parse_server(&mut self, start: usize, n: usize, skip_parse_exception: bool) -> U<usize> {
        let mut p = start;
        if let Some(q) = self.scan_err_stop(p, n, "/?#", "@")
            && self.at(q, n, b'@')
        {
            self.check_chars(p, q, L_USERINFO, H_USERINFO)?;
            p = q + 1;
        }
        if self.at(p, n, b'[') {
            p += 1;
            let q = self.scan_err_stop(p, n, "/?#", "]");
            match q {
                Some(q) if q > p && self.at(q, n, b']') => {
                    let r = self.scan_stop(p, q, "%");
                    if r > p {
                        self.parse_ipv6_reference(p, r)?;
                        if r + 1 == q {
                            return Err(UriError::Syntax);
                        }
                        self.check_chars(r + 1, q, L_SCOPE_ID, H_SCOPE_ID)?;
                    } else {
                        self.parse_ipv6_reference(p, q)?;
                    }
                    p = q + 1;
                }
                _ => return Err(UriError::Syntax),
            }
        } else {
            let q = self.parse_ipv4_address(p, n);
            p = match q {
                Some(q) if q > p => q,
                _ => self.parse_hostname(p, n, skip_parse_exception)?,
            };
        }
        if self.at(p, n, b':') {
            p += 1;
            let q = self.scan_stop(p, n, "/");
            if q > p {
                self.check_chars(p, q, L_DIGIT, 0)?;
                self.parse_int(p, q).map_err(|_| UriError::Syntax)?;
                p = q;
            }
        } else if p < n && skip_parse_exception {
            return Ok(p);
        }
        if p < n {
            return Err(UriError::Syntax);
        }
        Ok(p)
    }

    /// `Integer.parseInt` over ASCII digits.
    fn parse_int(&self, p: usize, q: usize) -> U<i32> {
        String::from_utf16(&self.input[p..q])
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or(UriError::NumberFormat)
    }

    fn scan_byte(&self, p: usize, n: usize) -> U<usize> {
        let q = self.scan_mask(p, n, L_DIGIT, 0)?;
        if q <= p {
            return Ok(q);
        }
        if self.parse_int(p, q)? > 255 {
            return Ok(p);
        }
        Ok(q)
    }

    /// `scanIPv4Address`: `Ok(None)` for -1.
    fn scan_ipv4_address(&self, start: usize, n: usize, strict: bool) -> U<Option<usize>> {
        let mut p = start;
        let m = self.scan_mask(p, n, L_DIGIT | L_DOT, 0)?;
        if m <= p || (strict && m != n) {
            return Ok(None);
        }
        for step in 0..7 {
            let q = if step % 2 == 0 {
                self.scan_byte(p, m)?
            } else {
                self.scan_char(p, m, b'.')
            };
            if q <= p {
                return Err(UriError::Syntax);
            }
            p = q;
        }
        if p < m {
            return Err(UriError::Syntax);
        }
        Ok(Some(p))
    }

    fn take_ipv4_address(&self, start: usize, n: usize) -> U<usize> {
        match self.scan_ipv4_address(start, n, true)? {
            Some(p) if p > start => Ok(p),
            _ => Err(UriError::Syntax),
        }
    }

    fn parse_ipv4_address(&self, start: usize, n: usize) -> Option<usize> {
        let p = self.scan_ipv4_address(start, n, false).ok()??;
        if p > start && p < n && self.ch(p) != u16::from(b':') {
            return None;
        }
        Some(p)
    }

    fn parse_hostname(&self, start: usize, n: usize, skip_parse_exception: bool) -> U<usize> {
        let mut p = start;
        let mut last_label: Option<usize> = None;
        loop {
            let q = self.scan_mask(p, n, L_ALPHANUM, H_ALPHANUM)?;
            if q <= p {
                break;
            }
            last_label = Some(p);
            p = q;
            let q = self.scan_mask(p, n, L_ALPHANUM | L_DASH, H_ALPHANUM)?;
            if q > p {
                if self.ch(q - 1) == u16::from(b'-') {
                    return Err(UriError::Syntax);
                }
                p = q;
            }
            let q = self.scan_char(p, n, b'.');
            if q <= p {
                break;
            }
            p = q;
            if p >= n {
                break;
            }
        }
        if p < n && !self.at(p, n, b':') {
            if skip_parse_exception {
                return Ok(p);
            }
            return Err(UriError::Syntax);
        }
        let Some(l) = last_label else {
            return Err(UriError::Syntax);
        };
        if l > start && !mask_match(self.ch(l), 0, H_ALPHA) {
            return Err(UriError::Syntax);
        }
        Ok(p)
    }

    fn parse_ipv6_reference(&mut self, start: usize, n: usize) -> U<usize> {
        let mut p = start;
        let mut compressed_zeros = false;
        let q = self.scan_hex_seq(p, n)?;
        match q {
            Some(q) if q > p => {
                p = q;
                if self.at_str(p, n, "::") {
                    compressed_zeros = true;
                    p = self.scan_hex_post(p + 2, n)?;
                } else if self.at(p, n, b':') {
                    p = self.take_ipv4_address(p + 1, n)?;
                    self.ipv6_byte_count += 4;
                }
            }
            _ => {
                if self.at_str(p, n, "::") {
                    compressed_zeros = true;
                    p = self.scan_hex_post(p + 2, n)?;
                }
            }
        }
        if p < n
            || self.ipv6_byte_count > 16
            || (!compressed_zeros && self.ipv6_byte_count < 16)
            || (compressed_zeros && self.ipv6_byte_count == 16)
        {
            return Err(UriError::Syntax);
        }
        Ok(p)
    }

    fn scan_hex_post(&mut self, start: usize, n: usize) -> U<usize> {
        let mut p = start;
        if p == n {
            return Ok(p);
        }
        match self.scan_hex_seq(p, n)? {
            Some(q) if q > p => {
                p = q;
                if self.at(p, n, b':') {
                    p = self.take_ipv4_address(p + 1, n)?;
                    self.ipv6_byte_count += 4;
                }
            }
            _ => {
                p = self.take_ipv4_address(p, n)?;
                self.ipv6_byte_count += 4;
            }
        }
        Ok(p)
    }

    /// `scanHexSeq`: `Ok(None)` for -1.
    fn scan_hex_seq(&mut self, start: usize, n: usize) -> U<Option<usize>> {
        let mut p = start;
        let q = self.scan_mask(p, n, L_HEX, H_HEX)?;
        if q <= p || self.at(q, n, b'.') {
            return Ok(None);
        }
        if q > p + 4 {
            return Err(UriError::Syntax);
        }
        self.ipv6_byte_count += 2;
        p = q;
        while p < n {
            if !self.at(p, n, b':') || self.at(p + 1, n, b':') {
                break;
            }
            p += 1;
            let q = self.scan_mask(p, n, L_HEX, H_HEX)?;
            if q <= p {
                return Err(UriError::Syntax);
            }
            if self.at(q, n, b'.') {
                p -= 1;
                break;
            }
            if q > p + 4 {
                return Err(UriError::Syntax);
            }
            self.ipv6_byte_count += 2;
            p = q;
        }
        Ok(Some(p))
    }
}
