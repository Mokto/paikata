//! `org.apache.commons.httpclient.URI` as forked in ZAP 2.17 core (Apache-2.0), plus the
//! small `java.lang` behaviours (trim, parseInt, UTF-8 decoding, string order) the HTTP
//! message model depends on.

use std::cmp::Ordering;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UriError(pub &'static str);

impl fmt::Display for UriError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for UriError {}

/// `String.trim()`: strips every char up to U+0020, not Unicode whitespace.
pub(crate) fn java_trim(s: &str) -> &str {
    s.trim_matches(|c: char| c <= ' ')
}

/// `String.compareTo`: UTF-16 code unit order.
pub(crate) fn java_cmp(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// Zero code points of the BMP decimal digit runs `Character.digit(char, 10)` accepts (JDK 17).
const DIGIT_ZEROS: [u16; 37] = [
    48, 1632, 1776, 1984, 2406, 2534, 2662, 2790, 2918, 3046, 3174, 3302, 3430, 3558, 3664, 3792,
    3872, 4160, 4240, 6112, 6160, 6470, 6608, 6784, 6800, 6992, 7088, 7232, 7248, 42528, 43216,
    43264, 43472, 43504, 43600, 44016, 65296,
];

/// `Character.digit(unit, 10)`.
pub(crate) fn java_digit(unit: u16) -> Option<i128> {
    DIGIT_ZEROS
        .iter()
        .find(|&&zero| unit >= zero && unit < zero + 10)
        .map(|&zero| i128::from(unit - zero))
}

fn java_parse_signed(s: &str, min: i128, max: i128) -> Option<i128> {
    let units: Vec<u16> = s.encode_utf16().collect();
    let (negative, digits) = match units.first()? {
        0x2d => (true, &units[1..]),
        0x2b => (false, &units[1..]),
        _ => (false, &units[..]),
    };
    if digits.is_empty() {
        return None;
    }
    let mut value: i128 = 0;
    for &unit in digits {
        value = value * 10 + java_digit(unit)?;
        if (negative && -value < min) || (!negative && value > max) {
            return None;
        }
    }
    Some(if negative { -value } else { value })
}

/// `Integer.parseInt(s)`.
pub(crate) fn java_parse_int(s: &str) -> Option<i32> {
    java_parse_signed(s, i32::MIN.into(), i32::MAX.into()).map(|v| v as i32)
}

/// `Long.parseLong(s)`.
pub(crate) fn java_parse_long(s: &str) -> Option<i64> {
    java_parse_signed(s, i64::MIN.into(), i64::MAX.into()).map(|v| v as i64)
}

/// `new String(bytes, UTF_8)` in JDK 17, including how many U+FFFD it emits for malformed input.
pub(crate) fn java_utf8(src: &[u8]) -> String {
    const REPL: char = '\u{fffd}';
    let cont = |b: u8| b & 0xc0 == 0x80;
    let mut out = String::with_capacity(src.len());
    let sl = src.len();
    let mut sp = 0;
    while sp < sl {
        let b1 = src[sp];
        sp += 1;
        if b1 < 0x80 {
            out.push(b1 as char);
        } else if b1 >> 5 == 0b110 && b1 & 0x1e != 0 {
            if sp < sl {
                let b2 = src[sp];
                sp += 1;
                if !cont(b2) {
                    out.push(REPL);
                    sp -= 1;
                } else {
                    let c = (u32::from(b1 & 0x1f) << 6) | u32::from(b2 & 0x3f);
                    out.push(char::from_u32(c).unwrap_or(REPL));
                }
                continue;
            }
            out.push(REPL);
            break;
        } else if b1 >> 4 == 0b1110 {
            let malformed3_2 = |b2: u8| (b1 == 0xe0 && b2 & 0xe0 == 0x80) || !cont(b2);
            if sp + 1 < sl {
                let (b2, b3) = (src[sp], src[sp + 1]);
                sp += 2;
                if malformed3_2(b2) || !cont(b3) {
                    out.push(REPL);
                    sp -= 2;
                    sp += usize::from(!malformed3_2(b2));
                } else {
                    let c = (u32::from(b1 & 0x0f) << 12)
                        | (u32::from(b2 & 0x3f) << 6)
                        | u32::from(b3 & 0x3f);
                    out.push(char::from_u32(c).unwrap_or(REPL));
                }
                continue;
            }
            if sp < sl && malformed3_2(src[sp]) {
                out.push(REPL);
                continue;
            }
            out.push(REPL);
            break;
        } else if b1 >> 3 == 0b11110 {
            let malformed4_2 = |b2: u8| {
                (b1 == 0xf0 && !(0x90..=0xbf).contains(&b2))
                    || (b1 == 0xf4 && b2 & 0xf0 != 0x80)
                    || !cont(b2)
            };
            if sp + 2 < sl {
                let (b2, b3, b4) = (src[sp], src[sp + 1], src[sp + 2]);
                sp += 3;
                let uc = (u32::from(b1 & 0x07) << 18)
                    | (u32::from(b2 & 0x3f) << 12)
                    | (u32::from(b3 & 0x3f) << 6)
                    | u32::from(b4 & 0x3f);
                if !cont(b2) || !cont(b3) || !cont(b4) || !(0x10000..0x110000).contains(&uc) {
                    out.push(REPL);
                    sp -= 3;
                    if !(b1 > 0xf4 || malformed4_2(b2)) {
                        sp += if cont(b3) { 2 } else { 1 };
                    }
                } else {
                    out.push(char::from_u32(uc).unwrap_or(REPL));
                }
                continue;
            }
            if b1 > 0xf4 || (sp < sl && malformed4_2(src[sp])) {
                out.push(REPL);
                continue;
            }
            sp += 1;
            out.push(REPL);
            if sp < sl && !cont(src[sp]) {
                continue;
            }
            break;
        } else {
            out.push(REPL);
        }
    }
    out
}

type CharSet = u128;

const fn chars(s: &[u8]) -> CharSet {
    let mut set = 0;
    let mut i = 0;
    while i < s.len() {
        set |= 1 << s[i];
        i += 1;
    }
    set
}

const fn range(from: u8, to: u8) -> CharSet {
    let mut set = 0;
    let mut c = from;
    while c <= to {
        set |= 1 << c;
        c += 1;
    }
    set
}

const DIGIT: CharSet = range(b'0', b'9');
const ALPHA: CharSet = range(b'a', b'z') | range(b'A', b'Z');
const ALPHANUM: CharSet = ALPHA | DIGIT;
const HEX: CharSet = DIGIT | range(b'a', b'f') | range(b'A', b'F');
const ESCAPED: CharSet = chars(b"%") | HEX;
const MARK: CharSet = chars(b"-_.!~*'()");
const UNRESERVED: CharSet = ALPHANUM | MARK;
const RESERVED: CharSet = chars(b";/?:@&=+$,");
const URIC: CharSet = RESERVED | UNRESERVED | ESCAPED;
const PCHAR: CharSet = UNRESERVED | ESCAPED | chars(b":@&=+$,");
const SEGMENT: CharSet = PCHAR | chars(b";");
const ABS_PATH: CharSet = SEGMENT | chars(b"/");
const URIC_NO_SLASH: CharSet = UNRESERVED | ESCAPED | chars(b";?@&=+$,");
const OPAQUE_PART: CharSet = URIC_NO_SLASH | URIC;
const IPV4ADDRESS: CharSet = DIGIT | chars(b".");
const IPV6ADDRESS: CharSet = HEX | chars(b":") | IPV4ADDRESS;
const IPV6REFERENCE: CharSet = IPV6ADDRESS | chars(b"[]");
const HOSTNAME: CharSet = ALPHANUM | chars(b"-._");
const USERINFO: CharSet = UNRESERVED | ESCAPED | chars(b";:&=+$,");
const REG_NAME: CharSet = UNRESERVED | ESCAPED | chars(b"$,;:@&=+");
const SCHEME: CharSet = ALPHA | DIGIT | chars(b"+-.");
const REL_SEGMENT: CharSet = UNRESERVED | ESCAPED | chars(b";@&=+$,");
const REL_PATH: CharSet = REL_SEGMENT | ABS_PATH;
const DELIMS: CharSet = chars(b"<>#%\"");
const DISALLOWED_REL_PATH: CharSet = URIC & !REL_PATH;
const DISALLOWED_OPAQUE_PART: CharSet = URIC & !OPAQUE_PART;
const PERCENT: CharSet = chars(b"%");
const ALLOWED_REG_NAME: CharSet = REG_NAME & !PERCENT;
const ALLOWED_USERINFO: CharSet = USERINFO & !PERCENT;
const ALLOWED_IPV6REFERENCE: CharSet = IPV6REFERENCE & !chars(b"[]");
const ALLOWED_ABS_PATH: CharSet = ABS_PATH & !chars(b"%+");
const ALLOWED_REL_PATH: CharSet = REL_PATH & !chars(b"%+");
const ALLOWED_QUERY: CharSet = URIC & !PERCENT;
const ALLOWED_FRAGMENT: CharSet = URIC & !PERCENT;

fn has(set: CharSet, c: char) -> bool {
    (c as u32) < 128 && set >> (c as u32) & 1 == 1
}

fn validate(s: &str, set: CharSet) -> bool {
    s.chars().all(|c| has(set, c))
}

fn prevalidate(s: &str, disallowed: CharSet) -> bool {
    !s.chars().any(|c| has(disallowed, c))
}

/// `URLCodec.encodeUrl(allowed, s.getBytes(UTF-8))`.
fn encode(s: &str, allowed: CharSet) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b < 128 && allowed >> b & 1 == 1 {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `URLCodec.decodeUrl(getAsciiBytes(s))` then `new String(bytes, UTF-8)`.
fn decode(s: &str) -> Result<String, UriError> {
    let ascii: Vec<u8> = s
        .chars()
        .map(|c| if c.is_ascii() { c as u8 } else { b'?' })
        .collect();
    let mut bytes = Vec::with_capacity(ascii.len());
    let mut i = 0;
    while i < ascii.len() {
        match ascii[i] {
            b'+' => bytes.push(b' '),
            b'%' => {
                let digit = |at: usize| {
                    ascii
                        .get(at)
                        .and_then(|&b| (b as char).to_digit(16))
                        .ok_or(UriError("Invalid URL encoding"))
                };
                bytes.push((digit(i + 1)? << 4 | digit(i + 2)?) as u8);
                i += 2;
            }
            b => bytes.push(b),
        }
        i += 1;
    }
    Ok(java_utf8(&bytes))
}

fn index_first_of(s: &str, delims: &[u8], offset: usize) -> Option<usize> {
    s.as_bytes()
        .get(offset..)?
        .iter()
        .position(|b| delims.contains(b))
        .map(|i| i + offset)
}

/// Java `lastIndexOf(ch, from)`: last match at or before `from`.
fn last_index_of(s: &str, ch: u8, from: isize) -> Option<usize> {
    if from < 0 {
        return None;
    }
    let end = (from as usize + 1).min(s.len());
    s.as_bytes()[..end].iter().rposition(|&b| b == ch)
}

fn normalize(path: &str) -> String {
    let mut n = path.to_string();
    if n.starts_with("./") {
        n.drain(..1);
    } else if n.starts_with("..") {
        n.drain(..2);
    }
    while let Some(i) = n.find("/./") {
        n.replace_range(i..i + 2, "");
    }
    if n.ends_with("/.") {
        n.pop();
    }
    let mut start = 0;
    while let Some(i) = n
        .get(start..)
        .and_then(|t| t.find("/../"))
        .map(|i| i + start)
    {
        match last_index_of(&n, b'/', i as isize - 1) {
            Some(slash) => n.replace_range(slash..i + 3, ""),
            None => start = i + 3,
        }
    }
    if n.ends_with("/..")
        && let Some(slash) = last_index_of(&n, b'/', n.len() as isize - 4)
    {
        n.truncate(slash + 1);
    }
    while let Some(i) = n.find("/../") {
        if last_index_of(&n, b'/', i as isize - 1).is_some() {
            break;
        }
        n.drain(..i + 3);
    }
    if n.ends_with("/..") && last_index_of(&n, b'/', n.len() as isize - 4).is_none() {
        n = "/".to_string();
    }
    n
}

fn resolve_path(base: Option<&str>, rel: Option<&str>) -> Option<String> {
    match rel {
        None | Some("") => base.map(normalize),
        Some(rel) if rel.starts_with('/') => Some(normalize(rel)),
        Some(rel) => {
            let base = base.unwrap_or("");
            let dir = match base.rfind('/') {
                Some(at) => &base[..=at],
                None => "/",
            };
            Some(normalize(&format!("{dir}{rel}")))
        }
    }
}

/// A commons-httpclient 3.1 URI (ZAP fork). Components are kept escaped, as upstream does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Uri {
    uri: Option<String>,
    scheme: Option<String>,
    opaque: Option<String>,
    authority: Option<String>,
    userinfo: Option<String>,
    host: Option<String>,
    port: i32,
    path: Option<String>,
    query: Option<String>,
    fragment: Option<String>,
    is_opaque_part: bool,
    is_net_path: bool,
    is_abs_path: bool,
    is_rel_path: bool,
    is_reg_name: bool,
    is_server: bool,
}

impl Uri {
    fn empty() -> Self {
        Uri {
            uri: None,
            scheme: None,
            opaque: None,
            authority: None,
            userinfo: None,
            host: None,
            port: -1,
            path: None,
            query: None,
            fragment: None,
            is_opaque_part: false,
            is_net_path: false,
            is_abs_path: false,
            is_rel_path: false,
            is_reg_name: false,
            is_server: false,
        }
    }

    /// `new URI(s, escaped)`.
    pub fn new(s: &str, escaped: bool) -> Result<Self, UriError> {
        let mut uri = Uri::empty();
        uri.parse_uri_reference(s, escaped)?;
        Ok(uri)
    }

    /// `new URI(base, relative, escaped)`.
    pub fn with_base(base: &Uri, relative: &str, escaped: bool) -> Result<Self, UriError> {
        Uri::resolve(base, &Uri::new(relative, escaped)?)
    }

    /// `URI.fromAuthority(authority)`, used for `CONNECT` request targets.
    pub fn from_authority(authority: &str) -> Result<Self, UriError> {
        let mut uri = Uri::empty();
        uri.parse_authority(authority, true)?;
        uri.uri = Some(authority.to_string());
        Ok(uri)
    }

    /// `new URI(base, relative)`.
    pub fn resolve(base: &Uri, relative: &Uri) -> Result<Self, UriError> {
        if base.scheme.is_none() {
            return Err(UriError("base URI required"));
        }
        let mut this = Uri::empty();
        this.scheme = base.scheme.clone();
        this.authority = base.authority.clone();
        this.is_net_path = base.is_net_path;
        if base.is_opaque_part || relative.is_opaque_part {
            this.is_opaque_part = true;
            this.opaque = relative.opaque.clone();
            this.fragment = relative.fragment.clone();
            this.set_uri();
            return Ok(this);
        }
        let schemes_equal = base.scheme == relative.scheme;
        if relative.scheme.is_some() && (!schemes_equal || relative.authority.is_some()) {
            this.scheme = relative.scheme.clone();
            this.take_authority(relative);
            this.is_abs_path = relative.is_abs_path;
            this.is_rel_path = relative.is_rel_path;
            this.path = relative.path.clone();
        } else if base.authority.is_some() && relative.scheme.is_none() {
            this.take_authority(base);
        }
        if relative.authority.is_some() {
            this.take_authority(relative);
            this.is_abs_path = relative.is_abs_path;
            this.is_rel_path = relative.is_rel_path;
            this.path = relative.path.clone();
        }
        if relative.authority.is_none() && (relative.scheme.is_none() || schemes_equal) {
            if relative.path.as_deref().is_none_or(str::is_empty) && relative.query.is_none() {
                this.path = base.path.clone();
                this.query = base.query.clone();
            } else {
                this.path = resolve_path(base.path.as_deref(), relative.path.as_deref());
            }
        }
        if relative.query.is_some() {
            this.query = relative.query.clone();
        }
        if relative.fragment.is_some() {
            this.fragment = relative.fragment.clone();
        }
        this.set_uri();
        let escaped = this.uri.clone().unwrap_or_default();
        this.parse_uri_reference(&escaped, true)?;
        Ok(this)
    }

    fn take_authority(&mut self, from: &Uri) {
        self.is_net_path = from.is_net_path;
        self.authority = from.authority.clone();
        if from.is_server {
            self.is_server = true;
            self.userinfo = from.userinfo.clone();
            self.host = from.host.clone();
            self.port = from.port;
        } else if from.is_reg_name {
            self.is_reg_name = true;
        }
    }

    fn parse_uri_reference(&mut self, original: &str, escaped: bool) -> Result<(), UriError> {
        let mut tmp = java_trim(original);
        if tmp.len() >= 2
            && tmp.chars().next().is_some_and(|c| has(DELIMS, c))
            && tmp.chars().last().is_some_and(|c| has(DELIMS, c))
        {
            tmp = &tmp[1..tmp.len() - 1];
        }
        let length = tmp.len();
        let byte = |i: usize| tmp.as_bytes().get(i).copied();
        let mut from = 0;
        let at_colon = tmp.find(':');
        let at_slash = tmp.find('/');
        let started_from_path = (at_colon.is_none_or(|c| c == 0) && !tmp.starts_with("//"))
            || matches!((at_slash, at_colon), (Some(s), Some(c)) if s < c);
        let delims: &[u8] = if started_from_path { b"/?#" } else { b":/?#" };
        let mut at = index_first_of(tmp, delims, 0).unwrap_or(0);
        if at > 0 && byte(at) == Some(b':') {
            let target = tmp[..at].to_lowercase();
            if !validate(&target, SCHEME) {
                return Err(UriError("incorrect scheme"));
            }
            self.scheme = Some(target);
            at += 1;
            from = at;
        }
        self.is_net_path = false;
        self.is_abs_path = false;
        self.is_rel_path = false;
        if byte(at) == Some(b'/') {
            if at + 2 < length && byte(at + 1) == Some(b'/') && !started_from_path {
                let next = index_first_of(tmp, b"/?#", at + 2).unwrap_or(length);
                self.parse_authority(&tmp[at + 2..next], escaped)?;
                at = next;
                from = next;
                self.is_net_path = true;
            }
            if from == at {
                self.is_abs_path = true;
            }
        }
        if from < length {
            let next = index_first_of(tmp, b"?#", from).unwrap_or(length);
            let s = &tmp[from..next];
            if !self.is_abs_path {
                if (!escaped && prevalidate(s, DISALLOWED_REL_PATH))
                    || (escaped && validate(s, REL_PATH))
                {
                    self.is_rel_path = true;
                } else if (!escaped && prevalidate(s, DISALLOWED_OPAQUE_PART))
                    || (escaped && validate(s, OPAQUE_PART))
                {
                    self.is_opaque_part = true;
                } else {
                    self.path = None;
                }
            }
            if escaped {
                self.set_raw_path(s)?;
            } else {
                self.set_path(s)?;
            }
            at = next;
        }
        if at + 1 < length && byte(at) == Some(b'?') {
            let next = tmp[at + 1..].find('#').map_or(length, |i| i + at + 1);
            let query = &tmp[at + 1..next];
            if escaped {
                if !validate(query, URIC) {
                    return Err(UriError("Invalid query"));
                }
                self.query = Some(query.to_string());
            } else {
                self.query = Some(encode(query, ALLOWED_QUERY));
            }
            at = next;
        }
        if at < length && byte(at) == Some(b'#') {
            let fragment = &tmp[at + 1..];
            self.fragment = Some(if escaped || fragment.is_empty() {
                fragment.to_string()
            } else {
                encode(fragment, ALLOWED_FRAGMENT)
            });
        }
        self.set_uri();
        Ok(())
    }

    fn parse_authority(&mut self, original: &str, escaped: bool) -> Result<(), UriError> {
        self.is_reg_name = false;
        self.is_server = false;
        let mut is_ipv6 = false;
        let mut has_port = true;
        let mut from = 0;
        if let Some(next) = original.find('@') {
            let userinfo = &original[..next];
            self.userinfo = Some(if escaped {
                userinfo.to_string()
            } else {
                encode(userinfo, ALLOWED_USERINFO)
            });
            from = next + 1;
        }
        let next;
        if original[from..].contains('[') {
            next = original[from..]
                .find(']')
                .ok_or(UriError("IPv6reference"))?
                + from
                + 1;
            let host = &original[from..next];
            self.host = Some(if escaped {
                host.to_string()
            } else {
                encode(host, ALLOWED_IPV6REFERENCE)
            });
            is_ipv6 = true;
        } else {
            next = match original[from..].find(':') {
                Some(i) => i + from,
                None => {
                    has_port = false;
                    original.len()
                }
            };
            let host = &original[from..next];
            self.host = Some(host.to_string());
            self.is_reg_name = !validate(host, IPV4ADDRESS) && !validate(host, HOSTNAME);
        }
        if self.is_reg_name && !is_ipv6 {
            if escaped {
                if !validate(original, REG_NAME) {
                    return Err(UriError("Invalid authority"));
                }
                self.authority = Some(original.to_string());
            } else {
                self.authority = Some(encode(original, ALLOWED_REG_NAME));
            }
        } else {
            self.is_reg_name = false;
            if original.len() > next + 1 && has_port && original.as_bytes()[next] == b':' {
                self.port =
                    java_parse_int(&original[next + 1..]).ok_or(UriError("invalid port number"))?;
            }
            let mut buf = String::new();
            if let Some(userinfo) = &self.userinfo {
                buf.push_str(userinfo);
                buf.push('@');
            }
            if let Some(host) = &self.host {
                buf.push_str(host);
                if self.port != -1 {
                    buf.push(':');
                    buf.push_str(&self.port.to_string());
                }
            }
            self.authority = Some(buf);
            self.is_server = true;
        }
        Ok(())
    }

    fn set_uri(&mut self) {
        let mut buf = String::new();
        if let Some(scheme) = &self.scheme {
            buf.push_str(scheme);
            buf.push(':');
        }
        if self.is_net_path {
            buf.push_str("//");
            if let Some(authority) = &self.authority {
                buf.push_str(authority);
            }
        }
        match (&self.opaque, &self.path) {
            (Some(opaque), _) if self.is_opaque_part => buf.push_str(opaque),
            (_, Some(path)) => buf.push_str(path),
            _ => {}
        }
        if let Some(query) = &self.query {
            buf.push('?');
            buf.push_str(query);
        }
        self.uri = Some(buf);
    }

    fn set_raw_path(&mut self, path: &str) -> Result<(), UriError> {
        if path.is_empty() {
            self.path = Some(String::new());
            self.opaque = Some(String::new());
            self.set_uri();
            return Ok(());
        }
        let path = path.split('#').next().unwrap_or_default();
        if self.is_net_path || self.is_abs_path {
            if !path.starts_with('/') {
                return Err(UriError("not absolute path"));
            }
            if !validate(path, ABS_PATH) {
                return Err(UriError("escaped absolute path not valid"));
            }
            self.path = Some(path.to_string());
        } else if self.is_rel_path {
            let invalid = match path.find('/') {
                Some(0) => return Err(UriError("incorrect path")),
                Some(at) => !validate(&path[..at], REL_SEGMENT) && !validate(&path[at..], ABS_PATH),
                None => !validate(path, REL_SEGMENT),
            };
            if invalid {
                return Err(UriError("escaped relative path not valid"));
            }
            self.path = Some(path.to_string());
        } else if self.is_opaque_part {
            let mut rest = path.chars();
            let first = rest.next().unwrap_or_default();
            if !has(URIC_NO_SLASH, first) && !validate(rest.as_str(), URIC) {
                return Err(UriError("escaped opaque part not valid"));
            }
            self.opaque = Some(path.to_string());
        } else {
            return Err(UriError("incorrect path"));
        }
        self.set_uri();
        Ok(())
    }

    fn set_path(&mut self, path: &str) -> Result<(), UriError> {
        if path.is_empty() {
            self.path = Some(String::new());
            self.opaque = Some(String::new());
            self.set_uri();
            return Ok(());
        }
        if self.is_net_path || self.is_abs_path {
            self.path = Some(encode(path, ALLOWED_ABS_PATH));
        } else if self.is_rel_path {
            self.path = Some(match path.find('/') {
                Some(0) => return Err(UriError("incorrect relative path")),
                Some(at) => {
                    encode(&path[..at], ALLOWED_REL_PATH) + &encode(&path[at..], ALLOWED_ABS_PATH)
                }
                None => encode(path, ALLOWED_REL_PATH),
            });
        } else if self.is_opaque_part {
            let mut rest = path.chars();
            let first = rest.next().unwrap_or_default().to_string();
            self.opaque = Some(encode(&first, URIC_NO_SLASH) + &encode(rest.as_str(), URIC));
        } else {
            return Err(UriError("incorrect path"));
        }
        self.set_uri();
        Ok(())
    }

    fn raw_path(&self) -> Option<&str> {
        if self.is_opaque_part {
            self.opaque.as_deref()
        } else {
            self.path.as_deref()
        }
    }

    /// `getEscapedURI()` / `toString()`: scheme, authority, path and query, never the fragment.
    pub fn escaped_uri(&self) -> &str {
        self.uri.as_deref().unwrap_or_default()
    }

    pub fn scheme(&self) -> Option<&str> {
        self.scheme.as_deref()
    }

    pub fn escaped_authority(&self) -> Option<&str> {
        self.authority.as_deref()
    }

    pub fn authority(&self) -> Result<Option<String>, UriError> {
        self.authority.as_deref().map(decode).transpose()
    }

    pub fn host(&self) -> Result<Option<String>, UriError> {
        self.host.as_deref().map(decode).transpose()
    }

    /// `-1` when the authority names no port.
    pub fn port(&self) -> i32 {
        self.port
    }

    pub fn escaped_path(&self) -> Option<&str> {
        self.raw_path()
    }

    pub fn path(&self) -> Result<Option<String>, UriError> {
        self.raw_path().map(decode).transpose()
    }

    pub fn escaped_query(&self) -> Option<&str> {
        self.query.as_deref()
    }

    pub fn query(&self) -> Result<Option<String>, UriError> {
        self.query.as_deref().map(decode).transpose()
    }

    pub fn escaped_fragment(&self) -> Option<&str> {
        self.fragment.as_deref()
    }

    pub fn fragment(&self) -> Result<Option<String>, UriError> {
        self.fragment.as_deref().map(decode).transpose()
    }

    /// Uses the hierarchical path even for opaque URIs, as upstream does.
    pub fn escaped_path_query(&self) -> Option<String> {
        if self.path.is_none() && self.query.is_none() {
            return None;
        }
        let mut buf = self.path.clone().unwrap_or_default();
        if let Some(query) = &self.query {
            buf.push('?');
            buf.push_str(query);
        }
        Some(buf)
    }

    pub fn path_query(&self) -> Result<Option<String>, UriError> {
        self.escaped_path_query().as_deref().map(decode).transpose()
    }
}

impl fmt::Display for Uri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.escaped_uri())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn exc<T: Into<Value>>(r: Result<Option<T>, UriError>) -> Value {
        match r {
            Ok(v) => v.map_or(Value::Null, Into::into),
            Err(_) => json!("EXC:URIException"),
        }
    }

    fn dump(uri: Result<Uri, UriError>) -> Value {
        let Ok(u) = uri else {
            return json!("EXC:URIException");
        };
        json!([
            u.to_string(),
            u.scheme(),
            exc(u.host()),
            u.port(),
            exc(u.path()),
            u.escaped_path(),
            exc(u.query()),
            u.escaped_query(),
            exc(u.fragment()),
            u.escaped_fragment(),
            exc(u.path_query()),
            u.escaped_path_query(),
            u.escaped_authority(),
        ])
    }

    #[test]
    fn matches_zap_oracle() {
        oracle::replay("uri.jsonl", |key, expected| {
            if key == "zeros" {
                let bmp: Vec<Value> = expected[0]
                    .as_array()
                    .expect("zeros")
                    .iter()
                    .filter(|z| z[0].as_u64().is_some_and(|c| c < 0x1_0000))
                    .cloned()
                    .collect();
                let ours: Vec<Value> = DIGIT_ZEROS.iter().map(|&z| json!([z, true])).collect();
                return if bmp == ours
                    && (0..=u16::MAX).all(|u| {
                        java_digit(u).is_some() == DIGIT_ZEROS.iter().any(|&z| u >= z && u < z + 10)
                    }) {
                    expected.clone()
                } else {
                    json!(ours)
                };
            }
            let (kind, rest) = key.split_once(':').expect("kind");
            let (escaped, input) = rest.split_once(':').expect("escaped");
            let escaped = escaped == "true";
            match kind {
                "uri" => dump(Uri::new(input, escaped)),
                "res" => {
                    let (base, rel) = input.split_once('|').expect("base|rel");
                    dump(Uri::new(base, true).and_then(|b| Uri::with_base(&b, rel, escaped)))
                }
                _ => panic!("unknown oracle kind {kind}"),
            }
        });
    }
}

/// Replays `[key, expected]` JSON lines recorded from ZAP 2.17 under `tests/web/oracle/`.
#[cfg(test)]
pub(crate) mod oracle {
    use serde_json::Value;

    pub(crate) fn replay(file: &str, mut actual: impl FnMut(&str, &Value) -> Value) -> usize {
        let path = format!(
            concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/web/oracle/{}"),
            file
        );
        let data = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        let mut failures = Vec::new();
        let mut count = 0;
        for line in data.lines().filter(|l| !l.trim().is_empty()) {
            let entry: Value = serde_json::from_str(line).expect("oracle line");
            let key = entry[0].as_str().expect("key");
            let got = actual(key, &entry[1]);
            count += 1;
            if got != entry[1] {
                failures.push(format!("{key:?}\n  zap:  {}\n  rust: {got}", entry[1]));
            }
        }
        assert!(count > 0, "{path} is empty");
        assert!(
            failures.is_empty(),
            "{file}: {} of {count} cases differ; first ones:\n{}",
            failures.len(),
            failures
                .iter()
                .take(30)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n")
        );
        eprintln!("{file}: {count} cases match");
        count
    }
}
