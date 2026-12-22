//! 90003 `SubResourceIntegrityAttributeScanRule`.

use super::params::{is_space_char, lower, tag};
use crate::web::jericho::{Element, Source};
use crate::web::message::uri::Uri;
use crate::web::pscan::alert::{CONFIDENCE_HIGH, RISK_MEDIUM, eq_ignore_case};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext, SiteRef};
use base64::Engine;
use sha2::{Digest, Sha384};
use std::collections::BTreeMap;

const PREFIX: &str = "pscanrules.sri-integrity.";

fn text(key: &str) -> String {
    messages::string(&format!("{PREFIX}{key}"))
}

/// `new URI(s)`: `Ok((isAbsolute(), getHost()))`.
fn java_uri(s: &str) -> Result<(bool, Option<String>), UriError> {
    let uri = JavaUri::parse(s)?;
    Ok((uri.scheme.is_some(), uri.host))
}

/// A `java.net.URI`'s components.
struct JavaUri {
    string: String,
    scheme: Option<String>,
    opaque: bool,
    authority: Option<String>,
    user_info: Option<String>,
    host: Option<String>,
    port: i32,
    path: Option<String>,
    query: Option<String>,
    fragment: Option<String>,
}

impl JavaUri {
    fn parse(s: &str) -> Result<Self, UriError> {
        let units: Vec<u16> = s.encode_utf16().collect();
        let mut p = UriParser {
            input: &units,
            ipv6_byte_count: 0,
            host: None,
            scheme: None,
            opaque: false,
            authority: None,
            user_info: None,
            port: -1,
            path: None,
            query: None,
            fragment: None,
        };
        p.parse()?;
        let part =
            |r: Option<(usize, usize)>| r.map(|(a, b)| String::from_utf16_lossy(&units[a..b]));
        Ok(Self {
            string: s.to_string(),
            scheme: part(p.scheme),
            opaque: p.opaque,
            authority: part(p.authority),
            user_info: part(p.user_info),
            host: part(p.host),
            port: p.port,
            path: part(p.path),
            query: part(p.query),
            fragment: part(p.fragment),
        })
    }

    /// `self.resolve(child).toString()` (OpenJDK 17).
    fn resolve(&self, child: &JavaUri) -> String {
        if child.opaque || self.opaque {
            return child.string.clone();
        }
        let child_path = child.path.as_deref().unwrap_or_default();
        let mut ru = JavaUri {
            string: String::new(),
            scheme: self.scheme.clone(),
            opaque: false,
            authority: self.authority.clone(),
            user_info: self.user_info.clone(),
            host: self.host.clone(),
            port: self.port,
            path: self.path.clone(),
            query: child.query.clone(),
            fragment: child.fragment.clone(),
        };
        if child.scheme.is_none()
            && child.authority.is_none()
            && child_path.is_empty()
            && child.fragment.is_some()
            && child.query.is_none()
        {
            if self.fragment.is_some() && child.fragment == self.fragment {
                return self.string.clone();
            }
            ru.query = self.query.clone();
            return ru.define_string();
        }
        if child.scheme.is_some() {
            return child.string.clone();
        }
        if child.authority.is_none() {
            ru.path = Some(if child_path.starts_with('/') {
                child_path.to_string()
            } else {
                resolve_path(
                    self.path.as_deref().unwrap_or_default(),
                    child_path,
                    self.scheme.is_some(),
                )
            });
        } else {
            ru.authority = child.authority.clone();
            ru.host = child.host.clone();
            ru.user_info = child.user_info.clone();
            ru.port = child.port;
            ru.path = child.path.clone();
        }
        ru.define_string()
    }

    /// `defineString()` for a hierarchical URI.
    fn define_string(&self) -> String {
        let mut sb = String::new();
        if let Some(scheme) = &self.scheme {
            sb.push_str(scheme);
            sb.push(':');
        }
        if let Some(host) = &self.host {
            sb.push_str("//");
            if let Some(u) = &self.user_info {
                sb.push_str(u);
                sb.push('@');
            }
            let brackets = host.contains(':') && !host.starts_with('[') && !host.ends_with(']');
            if brackets {
                sb.push('[');
            }
            sb.push_str(host);
            if brackets {
                sb.push(']');
            }
            if self.port != -1 {
                sb.push_str(&format!(":{}", self.port));
            }
        } else if let Some(a) = &self.authority {
            sb.push_str("//");
            sb.push_str(a);
        }
        if let Some(path) = &self.path {
            sb.push_str(path);
        }
        if let Some(q) = &self.query {
            sb.push('?');
            sb.push_str(q);
        }
        if let Some(f) = &self.fragment {
            sb.push('#');
            sb.push_str(f);
        }
        sb
    }
}

/// `URI.resolvePath(base, child, absolute)`.
fn resolve_path(base: &str, child: &str, absolute: bool) -> String {
    let i = base.rfind('/');
    let path = if child.is_empty() {
        i.map_or(String::new(), |i| base[..=i].to_string())
    } else if i.is_some() || !absolute {
        format!("{}{child}", &base[..i.map_or(0, |i| i + 1)])
    } else {
        format!("/{child}")
    };
    normalize(&path)
}

/// `URI.normalize(String)`: collapses repeated slashes, removes `.` and `x/..` segments and
/// prefixes `./` to a relative path whose new first segment holds a colon.
fn normalize(ps: &str) -> String {
    let absolute = ps.starts_with('/');
    let parts: Vec<&str> = ps.split('/').collect();
    let mut segs: Vec<(&str, bool)> = parts
        .iter()
        .enumerate()
        .filter(|(_, s)| !s.is_empty())
        .map(|(i, s)| (*s, i + 1 < parts.len()))
        .collect();
    let mut keep = vec![true; segs.len()];
    for i in 0..segs.len() {
        match segs[i].0 {
            "." => keep[i] = false,
            ".." => {
                if let Some(j) = (0..i).rev().find(|&j| keep[j])
                    && segs[j].0 != ".."
                {
                    keep[i] = false;
                    keep[j] = false;
                }
            }
            _ => {}
        }
    }
    if !absolute
        && let Some(f) = keep.iter().position(|&k| k)
        && f > 0
        && segs[f].0.contains(':')
    {
        segs[0] = (".", true);
        keep[0] = true;
    }
    let mut out = if absolute {
        "/".to_string()
    } else {
        String::new()
    };
    for (&(seg, slash), _) in segs.iter().zip(&keep).filter(|(_, k)| **k) {
        out.push_str(seg);
        if slash {
            out.push('/');
        }
    }
    out
}

/// `new RegexTrust(hostName).isTrusted(host)`, i.e. `Pattern.compile(hostName).matcher(host)
/// .matches()`. ponytail: only host names of `[A-Za-z0-9_.-]` are modelled (their `.` matches
/// any character a `java.net.URI` host can hold); others are `Unsupported` up front.
fn regex_trust(host_name: &str, host: &str) -> bool {
    host_name.len() == host.encode_utf16().count()
        && host_name
            .bytes()
            .zip(host.encode_utf16())
            .all(|(p, c)| p == b'.' || u16::from(p) == c)
}

/// `SupportedElements` whose `isRelevant(element)` holds: `"src"` for SCRIPT, `"href"` for LINK.
fn relevant(element: &Element) -> bool {
    let name = element.name();
    if eq_ignore_case("script", &name) {
        return true;
    }
    eq_ignore_case("link", &name)
        && element.attribute_value("rel").is_none_or(|rel| {
            lower(&rel)
                .split(' ')
                .any(|t| ["stylesheet", "preload", "modulepreload"].contains(&t))
        })
}

/// `SupportedElements.valueOf(name.toUpperCase(Locale.ROOT)).attribute` for a relevant name,
/// whose characters are ASCII letters or ones equal to them ignoring case (ſ, ı, K, İ).
fn url_attribute(name: &str) -> Result<&'static str, RuleError> {
    let upper: String = name
        .chars()
        .map(|c| match c {
            'ſ' => 'S',
            'ı' => 'I',
            c => c.to_ascii_uppercase(),
        })
        .collect();
    match upper.as_str() {
        "SCRIPT" => Ok("src"),
        "LINK" => Ok("href"),
        _ => Err(RuleError::Exception(format!(
            "IllegalArgumentException: No enum constant {upper}"
        ))),
    }
}

/// `SupportedElements.getHost`: `None` for `Optional.empty()`.
fn resource_host(element: &Element, origin: &str) -> Result<Option<String>, RuleError> {
    let url = element.attribute_value(url_attribute(&element.name())?);
    let Some(url) = url.filter(|u| !u.starts_with("data:")) else {
        return Ok(Some(origin.into()));
    };
    match java_uri(&url) {
        Ok((false, _)) => Ok(Some(origin.into())),
        Ok((true, host)) => Ok(host),
        Err(UriError::Syntax) => Ok(None),
        Err(UriError::NumberFormat) => Err(RuleError::Exception(
            "NumberFormatException: URI IPv6 byte".into(),
        )),
    }
}

/// `calculateIntegrityHash`: the SHA-384 of the response body of the Sites tree node `src`
/// resolves to, `""` where ZAP catches an exception (no node, unparsable URIs).
fn integrity_hash(
    cx: &ScanContext,
    msg: &HttpMessage,
    element: &Element,
) -> Result<String, RuleError> {
    let Some(src) = element.attribute_value("src") else {
        return Ok(String::new());
    };
    let (Ok(base), Ok(child)) = (
        JavaUri::parse(&msg.request_header.uri().to_string()),
        JavaUri::parse(&src),
    ) else {
        return Ok(String::new());
    };
    let Ok(uri) = Uri::new(&base.resolve(&child), true) else {
        return Ok(String::new());
    };
    match cx.session().find_node(&uri)? {
        Some(SiteRef::Record(node)) if node.response_from_target_host => {
            let digest = Sha384::digest(node.response_body.to_string()?.as_bytes());
            Ok(format!(
                "sha384-{}",
                base64::engine::general_purpose::STANDARD.encode(digest)
            ))
        }
        _ => Ok(String::new()),
    }
}

#[derive(Default)]
pub struct SubResourceIntegrity;

impl PassiveScanRule for SubResourceIntegrity {
    fn plugin_id(&self) -> i32 {
        90003
    }
    fn name(&self) -> String {
        text("name")
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        tag::map(&[
            tag::OWASP_2025_A02,
            tag::OWASP_2021_A05,
            tag::OWASP_2017_A06,
            tag::SYSTEMIC,
            tag::PENTEST,
            tag::DEV_STD,
            tag::QA_STD,
        ])
    }
    /// The trusted-domains rule option is ZAP's default (empty): only the page's host is trusted.
    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
        source: &Source,
    ) -> Result<(), RuleError> {
        let Some(origin) = msg.request_header.host_name() else {
            return Err(RuleError::Exception(
                "NullPointerException: host name".into(),
            ));
        };
        let literal = |b: u8| b.is_ascii_alphanumeric() || b"_.-".contains(&b);
        match origin.bytes().position(|b| !literal(b)) {
            None => {}
            Some(i) if origin.as_bytes()[i] == b'[' && !origin[i..].contains(']') => {
                return Err(RuleError::Exception(
                    "PatternSyntaxException: Unclosed character class".into(),
                ));
            }
            Some(_) => {
                return Err(RuleError::Unsupported(format!(
                    "90003: host name with regex metacharacters {origin:?}"
                )));
            }
        }
        let mut impacted = Vec::new();
        for element in source.all_elements() {
            if !relevant(&element) {
                continue;
            }
            let host = resource_host(&element, origin)?;
            if element.attribute_value("integrity").is_none()
                && !host.is_some_and(|h| regex_trust(origin, &h))
            {
                impacted.push(element);
            }
        }
        for element in impacted {
            let hash = integrity_hash(cx, msg, &element)?;
            let other = if hash.is_empty() {
                hash
            } else {
                messages::format(&format!("{PREFIX}otherinfo"), &[&hash])
            };
            cx.raise(
                cx.new_alert()
                    .set_risk(RISK_MEDIUM)
                    .set_confidence(CONFIDENCE_HIGH)
                    .set_description(text("desc"))
                    .set_solution(text("soln"))
                    .set_reference(text("refs"))
                    .set_evidence(element.text())
                    .set_cwe_id(345)
                    .set_wasc_id(15)
                    .set_other_info(other),
            )?;
        }
        Ok(())
    }
}

// `java.net.URI.Parser` (OpenJDK 17), copied from user_controlled_html_attributes.rs (private
// there) with the host recorded as `URI.getHost()` keeps it.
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

/// `java.net.URI.Parser` from OpenJDK 17, keeping what decides success, the scheme and the host.
struct UriParser<'a> {
    input: &'a [u16],
    ipv6_byte_count: i32,
    host: Option<(usize, usize)>,
    scheme: Option<(usize, usize)>,
    opaque: bool,
    authority: Option<(usize, usize)>,
    user_info: Option<(usize, usize)>,
    port: i32,
    path: Option<(usize, usize)>,
    query: Option<(usize, usize)>,
    fragment: Option<(usize, usize)>,
}

type U<T> = Result<T, UriError>;

impl UriParser<'_> {
    /// `parseAuthority`'s "undo results of failed parse".
    fn reset_server(&mut self) {
        self.user_info = None;
        self.host = None;
        self.port = -1;
    }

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
                self.scheme = Some((0, colon));
                p = colon + 1;
                if self.at(p, n, b'/') {
                    p = self.parse_hierarchical(p, n)?;
                } else {
                    let q = self.scan_stop(p, n, "#");
                    if q <= p {
                        return Err(UriError::Syntax);
                    }
                    self.check_chars(p, q, L_URIC, H_URIC)?;
                    self.opaque = true;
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
            self.fragment = Some((p + 1, n));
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
        self.path = Some((p, q));
        p = q;
        if self.at(p, n, b'?') {
            p += 1;
            let q = self.scan_stop(p, n, "#");
            self.check_chars(p, q, L_URIC, H_URIC)?;
            self.query = Some((p, q));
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
        self.authority = Some((p, n));
        if reg_chars && !server_chars {
            return Ok(n);
        }
        let skip_parse_exception = reg_chars;
        let mut q = p;
        if server_chars {
            match self.parse_server(p, n, skip_parse_exception) {
                Ok(end) if end < n => {
                    if skip_parse_exception {
                        self.reset_server();
                        q = p;
                    } else {
                        return Err(UriError::Syntax);
                    }
                }
                Ok(end) => q = end,
                Err(UriError::Syntax) => {
                    self.reset_server();
                    q = p;
                }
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
            self.user_info = Some((p, q));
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
                    self.host = Some((p - 1, q + 1));
                    p = q + 1;
                }
                _ => return Err(UriError::Syntax),
            }
        } else {
            let q = self.parse_ipv4_address(p, n);
            let h = p;
            p = match q {
                Some(q) if q > p => q,
                _ => self.parse_hostname(p, n, skip_parse_exception)?,
            };
            self.host = Some((h, p));
        }
        if self.at(p, n, b':') {
            p += 1;
            let q = self.scan_stop(p, n, "/");
            if q > p {
                self.check_chars(p, q, L_DIGIT, 0)?;
                self.port = self.parse_int(p, q).map_err(|_| UriError::Syntax)?;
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
