//! 10028 `UserControlledOpenRedirectScanRule`, with the parts of `HttpMessage.getUrlParams` /
//! `getFormParams` (default `StandardParameterParser`), `java.net.URI(String)` and
//! `URI.toURL().getAuthority()` (JDK 17) it needs.

use super::cookie_http_only::{tag, tag_map};
use crate::web::jericho::Source;
use crate::web::message::header::status;
use crate::web::message::uri::{java_cmp, java_digit, java_parse_int, java_trim, java_utf8};
use crate::web::pscan::alert::{CONFIDENCE_MEDIUM, RISK_HIGH, eq_ignore_case};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use std::cmp::Ordering;
use std::collections::BTreeMap;

// ---- HtmlParameter sets ----

/// `HtmlParameter.Type` in ordinal order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ParamType {
    Form,
    Url,
}

struct HtmlParameter {
    kind: ParamType,
    name: String,
    value: String,
}

impl HtmlParameter {
    /// `HtmlParameter.compareTo` (values are never null from the standard parser).
    fn compare(&self, o: &Self) -> Ordering {
        self.kind
            .cmp(&o.kind)
            .then_with(|| java_cmp(&self.name, &o.name))
            .then_with(|| java_cmp(&self.value, &o.value))
    }
}

/// `TreeSet.add` for each parameter.
fn tree_set_add(set: &mut Vec<HtmlParameter>, params: Vec<HtmlParameter>) {
    for p in params {
        if let Err(i) = set.binary_search_by(|q| q.compare(&p)) {
            set.insert(i, p);
        }
    }
}

/// `Integer.parseInt(s, i, i + 2, 16)` over two UTF-16 units.
fn parse_hex2(a: u16, b: u16) -> Option<i32> {
    let digit = |u: u16| -> Option<i32> {
        if let Some(d) = java_digit(u) {
            return Some(d as i32);
        }
        match u {
            0x41..=0x46 | 0x61..=0x66 | 0xFF21..=0xFF26 | 0xFF41..=0xFF46 => {
                Some(i32::from(u & 0xF) + 9)
            }
            _ => None,
        }
    };
    match a {
        0x2D => digit(b).map(|d| -d),
        0x2B => digit(b),
        _ => Some(digit(a)? * 16 + digit(b)?),
    }
}

/// `URLDecoder.decode(s, "UTF-8")`; `None` is its `IllegalArgumentException`.
fn url_decode(s: &str) -> Option<String> {
    let units: Vec<u16> = s.encode_utf16().collect();
    let n = units.len();
    let mut out: Vec<u16> = Vec::with_capacity(n);
    let mut i = 0;
    while i < n {
        match units[i] {
            0x2B => {
                out.push(0x20);
                i += 1;
            }
            0x25 => {
                let mut bytes = Vec::new();
                while i + 2 < n && units[i] == 0x25 {
                    let v = parse_hex2(units[i + 1], units[i + 2]).filter(|v| *v >= 0)?;
                    bytes.push(v as u8);
                    i += 3;
                }
                if i < n && units[i] == 0x25 {
                    return None;
                }
                out.extend(java_utf8(&bytes).encode_utf16());
            }
            u => {
                out.push(u);
                i += 1;
            }
        }
    }
    Some(String::from_utf16_lossy(&out))
}

/// `StandardParameterParser.parseParameters` with the default `&` and `=` separators.
fn parse_parameters(kind: ParamType, parameters: &str) -> Vec<HtmlParameter> {
    let mut pairs: Vec<&str> = parameters.split('&').collect();
    if pairs.len() > 1 {
        while pairs.last() == Some(&"") {
            pairs.pop();
        }
    }
    let decode = |s: &str| url_decode(s).unwrap_or_else(|| s.to_string());
    pairs
        .into_iter()
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            HtmlParameter {
                kind,
                name: decode(name),
                value: decode(value),
            }
        })
        .collect()
}

/// `new TreeSet<>(msg.getUrlParams())` then `addAll(msg.getFormParams())`.
fn url_and_form_params(msg: &HttpMessage) -> Result<Vec<HtmlParameter>, RuleError> {
    const FORM: &str = "application/x-www-form-urlencoded";
    let mut set = Vec::new();
    if let Some(query) = msg.request_header.uri().escaped_query() {
        tree_set_add(&mut set, parse_parameters(ParamType::Url, query));
    }
    if let Some(content_type) = msg.request_header.header("content-type") {
        let prefix: Vec<u16> = java_trim(content_type)
            .encode_utf16()
            .take(FORM.len())
            .collect();
        if eq_ignore_case(&String::from_utf16_lossy(&prefix), FORM) {
            let body = msg.request_body.to_string()?;
            tree_set_add(&mut set, parse_parameters(ParamType::Form, body));
        }
    }
    Ok(set)
}

// ---- java.net.URI(String) as a validator ----

#[derive(Debug)]
enum UriFailure {
    /// `URISyntaxException`.
    Syntax,
    /// `NumberFormatException` escaping the parser (an overlong IPv4 byte in an IPv6 literal).
    NumberFormat,
}

type Parsed<T> = Result<T, UriFailure>;

const L_DIGIT: u64 = 0x3FF000000000000;
const H_ALPHA: u64 = 0x7FFFFFE | 0x7FFFFFE00000000;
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
const L_SCHEME: u64 = L_DIGIT | 0x680000000000;
const H_SCHEME: u64 = H_ALPHA;
const L_SCOPE_ID: u64 = L_ALPHANUM | 0x400000000000;
const H_SCOPE_ID: u64 = H_ALPHANUM | 0x80000000;

/// `Character.isSpaceChar` for units above U+0080.
fn is_space_char(c: u16) -> bool {
    matches!(
        c,
        0xA0 | 0x1680 | 0x2000..=0x200A | 0x2028 | 0x2029 | 0x202F | 0x205F | 0x3000
    )
}

fn mask_match(c: u16, low: u64, high: u64) -> bool {
    match c {
        0 => false,
        1..64 => (1u64 << c) & low != 0,
        64..128 => (1u64 << (c - 64)) & high != 0,
        _ => false,
    }
}

/// `java.net.URI.Parser`, indices as Java ints.
struct UriParser<'a> {
    s: &'a [u16],
    has_scheme: bool,
    ipv6_byte_count: i32,
}

impl UriParser<'_> {
    fn ch(&self, p: i64) -> u16 {
        self.s[p as usize]
    }
    fn at(&self, start: i64, end: i64, c: u8) -> bool {
        start < end && self.ch(start) == u16::from(c)
    }
    fn at_str(&self, start: i64, end: i64, lit: &str) -> bool {
        lit.len() as i64 <= end - start
            && lit
                .bytes()
                .enumerate()
                .all(|(i, b)| self.ch(start + i as i64) == u16::from(b))
    }
    fn scan_char(&self, start: i64, end: i64, c: u8) -> i64 {
        if self.at(start, end, c) {
            start + 1
        } else {
            start
        }
    }
    fn scan_err_stop(&self, start: i64, end: i64, err: &str, stop: &str) -> i64 {
        let mut p = start;
        while p < end {
            let c = self.ch(p);
            if err.encode_utf16().any(|e| e == c) {
                return -1;
            }
            if stop.encode_utf16().any(|e| e == c) {
                break;
            }
            p += 1;
        }
        p
    }
    fn scan_stop(&self, start: i64, end: i64, stop: &str) -> i64 {
        let mut p = start;
        while p < end && !stop.encode_utf16().any(|e| e == self.ch(p)) {
            p += 1;
        }
        p
    }
    fn scan_escape(&self, p: i64, n: i64, c: u16) -> Parsed<i64> {
        if c == u16::from(b'%') {
            if p + 3 <= n
                && mask_match(self.ch(p + 1), L_HEX, H_HEX)
                && mask_match(self.ch(p + 2), L_HEX, H_HEX)
            {
                return Ok(p + 3);
            }
            return Err(UriFailure::Syntax);
        }
        if c > 128 && !is_space_char(c) && c > 0x9F {
            return Ok(p + 1);
        }
        Ok(p)
    }
    fn scan_mask(&self, start: i64, n: i64, low: u64, high: u64) -> Parsed<i64> {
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
    fn check_chars(&self, start: i64, end: i64, low: u64, high: u64) -> Parsed<()> {
        if self.scan_mask(start, end, low, high)? < end {
            return Err(UriFailure::Syntax);
        }
        Ok(())
    }
    /// `Integer.parseInt(input, p, q, 10)` over ASCII digits.
    fn parse_int(&self, p: i64, q: i64) -> Option<i32> {
        java_parse_int(&String::from_utf16_lossy(&self.s[p as usize..q as usize]))
    }

    fn parse(&mut self) -> Parsed<()> {
        let n = self.s.len() as i64;
        let mut p = self.scan_err_stop(0, n, "/?#", ":");
        if p >= 0 && self.at(p, n, b':') {
            if p == 0 {
                return Err(UriFailure::Syntax);
            }
            self.check_chars(0, 1, 0, H_ALPHA)?;
            self.check_chars(1, p, L_SCHEME, H_SCHEME)?;
            self.has_scheme = true;
            p += 1;
            if self.at(p, n, b'/') {
                p = self.parse_hierarchical(p, n)?;
            } else {
                let q = self.scan_stop(p, n, "#");
                if q <= p {
                    return Err(UriFailure::Syntax);
                }
                self.check_chars(p, q, L_URIC, H_URIC)?;
                p = q;
            }
        } else {
            p = self.parse_hierarchical(0, n)?;
        }
        if self.at(p, n, b'#') {
            self.check_chars(p + 1, n, L_URIC, H_URIC)?;
            p = n;
        }
        if p < n {
            return Err(UriFailure::Syntax);
        }
        Ok(())
    }

    fn parse_hierarchical(&mut self, start: i64, n: i64) -> Parsed<i64> {
        let mut p = start;
        if self.at(p, n, b'/') && self.at(p + 1, n, b'/') {
            p += 2;
            let q = self.scan_stop(p, n, "/?#");
            if q > p {
                p = self.parse_authority(p, q)?;
            } else if q >= n {
                return Err(UriFailure::Syntax);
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

    fn parse_authority(&mut self, start: i64, n: i64) -> Parsed<i64> {
        let p = start;
        let mut q = p;
        let mut ex = None;
        let server_chars = if self.scan_stop(p, n, "]") > p {
            self.scan_mask(p, n, L_SERVER_PERCENT, H_SERVER)? == n
        } else {
            self.scan_mask(p, n, L_SERVER, H_SERVER)? == n
        };
        let reg_chars = self.scan_mask(p, n, L_REG_NAME, H_REG_NAME)? == n;
        if reg_chars && !server_chars {
            return Ok(n);
        }
        let skip = reg_chars;
        if server_chars {
            match self.parse_server(p, n, skip) {
                Ok(r) => {
                    q = r;
                    if q < n {
                        if skip {
                            q = p;
                        } else {
                            ex = Some(UriFailure::Syntax);
                            q = p;
                        }
                    }
                }
                Err(UriFailure::Syntax) => {
                    ex = Some(UriFailure::Syntax);
                    q = p;
                }
                Err(e) => return Err(e),
            }
        }
        if q < n && !reg_chars {
            return Err(ex.unwrap_or(UriFailure::Syntax));
        }
        Ok(n)
    }

    fn parse_server(&mut self, start: i64, n: i64, skip: bool) -> Parsed<i64> {
        let mut p = start;
        let q = self.scan_err_stop(p, n, "/?#", "@");
        if q >= p && self.at(q, n, b'@') {
            self.check_chars(p, q, L_USERINFO, H_USERINFO)?;
            p = q + 1;
        }
        if self.at(p, n, b'[') {
            p += 1;
            let q = self.scan_err_stop(p, n, "/?#", "]");
            if q > p && self.at(q, n, b']') {
                let r = self.scan_stop(p, q, "%");
                if r > p {
                    self.parse_ipv6_reference(p, r)?;
                    if r + 1 == q {
                        return Err(UriFailure::Syntax);
                    }
                    self.check_chars(r + 1, q, L_SCOPE_ID, H_SCOPE_ID)?;
                } else {
                    self.parse_ipv6_reference(p, q)?;
                }
                p = q + 1;
            } else {
                return Err(UriFailure::Syntax);
            }
        } else {
            let mut q = self.parse_ipv4_address(p, n);
            if q <= p {
                q = self.parse_hostname(p, n, skip)?;
            }
            p = q;
        }
        if self.at(p, n, b':') {
            p += 1;
            let q = self.scan_stop(p, n, "/");
            if q > p {
                self.check_chars(p, q, L_DIGIT, 0)?;
                self.parse_int(p, q).ok_or(UriFailure::Syntax)?;
                p = q;
            }
        } else if p < n && skip {
            return Ok(p);
        }
        if p < n {
            return Err(UriFailure::Syntax);
        }
        Ok(p)
    }

    fn scan_byte(&self, start: i64, n: i64) -> Parsed<i64> {
        let p = start;
        let q = self.scan_mask(p, n, L_DIGIT, 0)?;
        if q <= p {
            return Ok(q);
        }
        match self.parse_int(p, q) {
            None => Err(UriFailure::NumberFormat),
            Some(v) if v > 255 => Ok(p),
            Some(_) => Ok(q),
        }
    }

    fn scan_ipv4_address(&self, start: i64, n: i64, strict: bool) -> Parsed<i64> {
        let mut p = start;
        let m = self.scan_mask(p, n, L_DIGIT | L_DOT, 0)?;
        if m <= p || (strict && m != n) {
            return Ok(-1);
        }
        for i in 0..7 {
            let q = if i % 2 == 0 {
                self.scan_byte(p, m)?
            } else {
                self.scan_char(p, m, b'.')
            };
            if q <= p {
                return Err(UriFailure::Syntax);
            }
            p = q;
        }
        if p < m {
            return Err(UriFailure::Syntax);
        }
        Ok(p)
    }

    fn take_ipv4_address(&self, start: i64, n: i64) -> Parsed<i64> {
        let p = self.scan_ipv4_address(start, n, true)?;
        if p <= start {
            return Err(UriFailure::Syntax);
        }
        Ok(p)
    }

    fn parse_ipv4_address(&self, start: i64, n: i64) -> i64 {
        let Ok(mut p) = self.scan_ipv4_address(start, n, false) else {
            return -1;
        };
        if p > start && p < n && self.ch(p) != u16::from(b':') {
            p = -1;
        }
        p
    }

    fn parse_hostname(&self, start: i64, n: i64, skip: bool) -> Parsed<i64> {
        let mut p = start;
        let mut l = -1;
        loop {
            let q = self.scan_mask(p, n, L_ALPHANUM, H_ALPHANUM)?;
            if q <= p {
                break;
            }
            l = p;
            p = q;
            let q = self.scan_mask(p, n, L_ALPHANUM | L_DASH, H_ALPHANUM)?;
            if q > p {
                if self.ch(q - 1) == u16::from(b'-') {
                    return Err(UriFailure::Syntax);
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
            if skip {
                return Ok(p);
            }
            return Err(UriFailure::Syntax);
        }
        if l < 0 || (l > start && !mask_match(self.ch(l), 0, H_ALPHA)) {
            return Err(UriFailure::Syntax);
        }
        Ok(p)
    }

    fn parse_ipv6_reference(&mut self, start: i64, n: i64) -> Parsed<i64> {
        let mut p = start;
        let mut compressed = false;
        let q = self.scan_hex_seq(p, n)?;
        if q > p {
            p = q;
            if self.at_str(p, n, "::") {
                compressed = true;
                p = self.scan_hex_post(p + 2, n)?;
            } else if self.at(p, n, b':') {
                p = self.take_ipv4_address(p + 1, n)?;
                self.ipv6_byte_count += 4;
            }
        } else if self.at_str(p, n, "::") {
            compressed = true;
            p = self.scan_hex_post(p + 2, n)?;
        }
        let count = self.ipv6_byte_count;
        if p < n || count > 16 || (!compressed && count < 16) || (compressed && count == 16) {
            return Err(UriFailure::Syntax);
        }
        Ok(p)
    }

    fn scan_hex_post(&mut self, start: i64, n: i64) -> Parsed<i64> {
        let mut p = start;
        if p == n {
            return Ok(p);
        }
        let q = self.scan_hex_seq(p, n)?;
        if q > p {
            p = q;
            if self.at(p, n, b':') {
                p += 1;
                p = self.take_ipv4_address(p, n)?;
                self.ipv6_byte_count += 4;
            }
        } else {
            p = self.take_ipv4_address(p, n)?;
            self.ipv6_byte_count += 4;
        }
        Ok(p)
    }

    fn scan_hex_seq(&mut self, start: i64, n: i64) -> Parsed<i64> {
        let mut p = start;
        let q = self.scan_mask(p, n, L_HEX, H_HEX)?;
        if q <= p || self.at(q, n, b'.') {
            return Ok(-1);
        }
        if q > p + 4 {
            return Err(UriFailure::Syntax);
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
                return Err(UriFailure::Syntax);
            }
            if self.at(q, n, b'.') {
                p -= 1;
                break;
            }
            if q > p + 4 {
                return Err(UriFailure::Syntax);
            }
            self.ipv6_byte_count += 2;
            p = q;
        }
        Ok(p)
    }
}

// ---- URI.toURL().getAuthority() ----

/// What `new java.net.URI(location).toURL()` does before `getAuthority()`.
enum UrlOutcome {
    /// `URISyntaxException` or `MalformedURLException`: the rule returns.
    Rejected,
    /// The URL's authority (`null` is `None`).
    Authority(Option<Vec<u16>>),
}

fn index_of(s: &[u16], c: u8, from: usize) -> Option<usize> {
    s.get(from..)?
        .iter()
        .position(|&u| u == u16::from(c))
        .map(|i| i + from)
}

/// `Integer.parseInt(s)` that, like the URL constructor, turns failure into rejection.
fn url_port(s: &[u16]) -> Option<i32> {
    java_parse_int(&String::from_utf16(s).ok()?)
}

fn to_url_authority(location: &str) -> Result<UrlOutcome, RuleError> {
    let s: Vec<u16> = location.encode_utf16().collect();
    let mut parser = UriParser {
        s: &s,
        has_scheme: false,
        ipv6_byte_count: 0,
    };
    match parser.parse() {
        Ok(()) => {}
        Err(UriFailure::Syntax) => return Ok(UrlOutcome::Rejected),
        Err(UriFailure::NumberFormat) => {
            return Err(RuleError::Exception(
                "NumberFormatException in new URI".into(),
            ));
        }
    }
    if !parser.has_scheme {
        return Err(RuleError::Exception(
            "IllegalArgumentException: URI is not absolute".into(),
        ));
    }
    // new URL(null, uri.toString(), null): the URI string is the location itself.
    let mut limit = s.len();
    while limit > 0 && s[limit - 1] <= 0x20 {
        limit -= 1;
    }
    let mut start = 0;
    while start < limit && s[start] <= 0x20 {
        start += 1;
    }
    if s.len() >= start + 4
        && String::from_utf16_lossy(&s[start..start + 4]).eq_ignore_ascii_case("url:")
    {
        start += 4;
    }
    let mut protocol = None;
    let mut i = start;
    while i < limit && s[i] != u16::from(b'/') {
        if s[i] == u16::from(b':') {
            let candidate = &s[start..i];
            if candidate.iter().any(|&u| u >= 0x80) {
                return Err(RuleError::Unsupported(
                    "URL protocol with non-ASCII characters".into(),
                ));
            }
            let valid = candidate
                .first()
                .is_some_and(|&u| mask_match(u, 0, H_ALPHA))
                && candidate[1..]
                    .iter()
                    .all(|&u| mask_match(u, L_SCHEME, H_SCHEME));
            if valid {
                protocol = Some(String::from_utf16_lossy(candidate).to_ascii_lowercase());
                start = i + 1;
            }
            break;
        }
        i += 1;
    }
    let Some(protocol) = protocol else {
        return Ok(UrlOutcome::Rejected);
    };
    match protocol.as_str() {
        "http" | "https" | "ftp" | "file" => {}
        "jar" | "jmod" | "jrt" | "mailto" | "netdoc" => {
            return Err(RuleError::Unsupported(format!(
                "URL handler for {protocol} not ported"
            )));
        }
        _ => return Ok(UrlOutcome::Rejected),
    }
    if let Some(hash) = index_of(&s, b'#', start) {
        limit = hash;
    }
    // URLStreamHandler.parseURL
    let mut spec: &[u16] = &s;
    if start < limit
        && let Some(query) = index_of(spec, b'?', 0)
        && query < limit
    {
        limit = query;
        spec = &spec[..query];
    }
    let slash = |k: usize| spec.get(k) == Some(&u16::from(b'/'));
    let unc = start + 4 <= limit && (start..start + 4).all(slash);
    if unc || !(start + 2 <= limit && slash(start) && slash(start + 1)) {
        return Ok(UrlOutcome::Authority(None));
    }
    start += 2;
    let end = match index_of(spec, b'/', start).filter(|&i| i <= limit) {
        Some(i) => i,
        None => index_of(spec, b'?', start)
            .filter(|&i| i <= limit)
            .unwrap_or(limit),
    };
    let authority = spec[start..end].to_vec();
    let ats: Vec<usize> = (0..authority.len())
        .filter(|&k| authority[k] == u16::from(b'@'))
        .collect();
    let host: Option<&[u16]> = match ats.as_slice() {
        [] => Some(&authority),
        [at] => Some(&authority[at + 1..]),
        _ => None,
    };
    if let Some(host) = host {
        let port = if host.first() == Some(&u16::from(b'[')) {
            let Some(close) = index_of(host, b']', 0).filter(|&c| c > 2) else {
                return Ok(UrlOutcome::Rejected);
            };
            let literal = &host[1..close];
            if literal
                .iter()
                .any(|&u| u == u16::from(b'.') || u == u16::from(b'%'))
            {
                return Err(RuleError::Unsupported(
                    "IPAddressUtil.isIPv6LiteralAddress with IPv4 part or scope not ported".into(),
                ));
            }
            match &host[close + 1..] {
                [] => -1,
                [colon, rest @ ..] if *colon == u16::from(b':') => {
                    if rest.is_empty() {
                        -1
                    } else {
                        match url_port(rest) {
                            Some(p) => p,
                            None => return Ok(UrlOutcome::Rejected),
                        }
                    }
                }
                _ => return Ok(UrlOutcome::Rejected),
            }
        } else {
            match index_of(host, b':', 0) {
                Some(colon) if colon + 1 < host.len() => match url_port(&host[colon + 1..]) {
                    Some(p) => p,
                    None => return Ok(UrlOutcome::Rejected),
                },
                _ => -1,
            }
        };
        if port < -1 {
            return Ok(UrlOutcome::Rejected);
        }
    }
    Ok(UrlOutcome::Authority(Some(authority)))
}

// ---- the rule ----

#[derive(Default)]
pub struct UserControlledOpenRedirect;

impl PassiveScanRule for UserControlledOpenRedirect {
    fn plugin_id(&self) -> i32 {
        10028
    }
    fn name(&self) -> String {
        messages::string("pscanrules.usercontrolledopenredirect.name")
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        tag_map(&[
            tag::OWASP_2025_A05_INJECTION,
            tag::OWASP_2021_A03_INJECTION,
            tag::OWASP_2017_A01_INJECTION,
            tag::WSTG_V42_CLNT_04_OPEN_REDIR,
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
        let code = msg.response_header.status_code();
        if code != status::MOVED_PERMANENTLY && code != status::FOUND {
            return Ok(());
        }
        let Some(location) = msg.response_header.header("location") else {
            return Ok(());
        };
        let params = url_and_form_params(msg)?;
        if params.is_empty() || location.is_empty() {
            return Ok(());
        }
        let request_domain = msg.request_header.uri().authority().ok().flatten();
        let has_separator = location.find("://").is_some_and(|i| i > 0);
        let domain = if has_separator {
            match to_url_authority(location)? {
                UrlOutcome::Rejected => return Ok(()),
                UrlOutcome::Authority(authority) => authority
                    .map(|a| {
                        String::from_utf16(&a).map_err(|_| {
                            RuleError::Unsupported("authority splits a surrogate pair".into())
                        })
                    })
                    .transpose()?,
            }
        } else {
            None
        };
        if let (Some(request), Some(domain)) = (&request_domain, &domain)
            && eq_ignore_case(request, domain)
        {
            return Ok(());
        }
        let uri = msg.request_header.uri().to_string();
        let method = msg.request_header.method();
        for param in &params {
            if param.value.is_empty() {
                continue;
            }
            let matches_domain = domain
                .as_deref()
                .is_some_and(|d| eq_ignore_case(&param.value, d));
            if !(matches_domain || (has_separator && param.value.contains(location))) {
                continue;
            }
            let mut other = String::new();
            if eq_ignore_case(method, "GET") {
                other.push_str(&messages::string(
                    "pscanrules.usercontrolledopenredirect.extrainfo.get",
                ));
            } else if eq_ignore_case(method, "POST") {
                other.push_str(&messages::string(
                    "pscanrules.usercontrolledopenredirect.extrainfo.post",
                ));
            }
            other.push_str(&messages::format(
                "pscanrules.usercontrolledopenredirect.extrainfo.common",
                &[&uri, &param.name, &param.value, location],
            ));
            cx.raise(
                cx.new_alert()
                    .set_risk(RISK_HIGH)
                    .set_confidence(CONFIDENCE_MEDIUM)
                    .set_description(messages::string(
                        "pscanrules.usercontrolledopenredirect.desc",
                    ))
                    .set_param(param.name.clone())
                    .set_other_info(other)
                    .set_solution(messages::string(
                        "pscanrules.usercontrolledopenredirect.soln",
                    ))
                    .set_reference(messages::string(
                        "pscanrules.usercontrolledopenredirect.refs",
                    ))
                    .set_cwe_id(601)
                    .set_wasc_id(38),
            )?;
        }
        Ok(())
    }
}
