//! The cookie state of a sender with local cookies (the spider's): httpclient5 5.6.4
//! `BasicCookieStore`, the RELAXED `RFC6265LaxSpec` over ZAP's forked `RFC6265CookieSpec`,
//! `ZapRequestAddCookies` and `ResponseProcessCookies` (Apache-2.0).

use super::Error;
use super::wire::{is_blank, parse_token};
use crate::web::message::uri::{java_cmp, java_parse_int, java_trim};
use regex::Regex;
use std::cmp::Ordering;
use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};

/// `CookieOrigin`.
pub(super) struct Origin {
    pub(super) host: String,
    pub(super) path: String,
    pub(super) secure: bool,
}

impl Origin {
    /// `ZapRequestAddCookies`: the request authority's host and the path before `?` or `#`.
    pub(super) fn new(host: &str, raw_path: &str, secure: bool) -> Self {
        let end = raw_path.find(['?', '#']).unwrap_or(raw_path.len());
        let path = match &raw_path[..end] {
            p if p.is_empty() || is_blank(raw_path) => "/",
            p => p,
        };
        Self {
            host: host.to_lowercase(),
            path: path.to_string(),
            secure,
        }
    }
}

#[derive(Debug, Clone)]
struct Cookie {
    name: String,
    value: String,
    domain: Option<String>,
    path: Option<String>,
    /// Milliseconds since the epoch.
    expiry: Option<i128>,
    secure: bool,
    domain_attribute: bool,
    created: Option<u64>,
}

impl Cookie {
    fn expired(&self, now: i128) -> bool {
        self.expiry.is_some_and(|expiry| expiry <= now)
    }

    /// `CookieIdentityComparator`.
    fn identity(&self, other: &Cookie) -> Ordering {
        java_cmp(&self.name, &other.name)
            .then_with(|| {
                let lower = |d: &Option<String>| d.as_deref().unwrap_or("").to_lowercase();
                java_cmp(&lower(&self.domain), &lower(&other.domain))
            })
            .then_with(|| {
                let path = |p: &Option<String>| p.clone().unwrap_or_else(|| "/".into());
                java_cmp(&path(&self.path), &path(&other.path))
            })
    }
}

fn now_millis() -> i128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i128)
}

#[derive(Default)]
pub(crate) struct Jar {
    /// Kept in `CookieIdentityComparator` order, as the `TreeSet` iterates.
    cookies: Vec<Cookie>,
    created: u64,
}

impl Jar {
    /// `BasicCookieStore.addCookie`.
    fn add(&mut self, cookie: Cookie) {
        self.cookies
            .retain(|c| c.identity(&cookie) != Ordering::Equal);
        if !cookie.expired(now_millis()) {
            let at = self
                .cookies
                .partition_point(|c| c.identity(&cookie) == Ordering::Less);
            self.cookies.insert(at, cookie);
        }
    }

    /// `ZapRequestAddCookies.process`: the value of the `Cookie` header to append, carrying every
    /// stored cookie matching `origin` merged with (and replacing) the request's `Cookie`
    /// headers; `None`, headers untouched, when none match.
    pub(super) fn add_header(
        &mut self,
        origin: &Origin,
        headers: &mut Vec<(String, String)>,
    ) -> Option<String> {
        let now = now_millis();
        if self.cookies.iter().any(|c| c.expired(now)) {
            self.cookies.retain(|c| !c.expired(now));
        }
        let mut matched: Vec<Cookie> = self
            .cookies
            .iter()
            .filter(|c| matches(c, origin))
            .cloned()
            .collect();
        if matched.is_empty() {
            return None;
        }
        if headers
            .iter()
            .any(|(n, _)| n.eq_ignore_ascii_case("Cookie"))
        {
            let mut all: Vec<Cookie> = Vec::new();
            let put = |all: &mut Vec<Cookie>, cookie: Cookie| match all
                .iter_mut()
                .find(|c| c.name == cookie.name)
            {
                Some(slot) => *slot = cookie,
                None => all.push(cookie),
            };
            for (_, value) in headers
                .iter()
                .filter(|(n, _)| n.eq_ignore_ascii_case("Cookie"))
            {
                for piece in java_split(value, ';') {
                    let (name, value) = match piece.split_once('=') {
                        Some((n, v)) => (java_trim(n), java_trim(v)),
                        None => ("", java_trim(piece)),
                    };
                    put(&mut all, plain(name, value));
                }
            }
            for cookie in matched {
                put(&mut all, cookie);
            }
            matched = all;
            headers.retain(|(n, _)| !n.eq_ignore_ascii_case("Cookie"));
        }
        // `CookiePriorityComparator` in a stable sort.
        matched.sort_by(|a, b| {
            let len = |c: &Cookie| c.path.as_ref().map_or(1, |p| p.encode_utf16().count());
            len(b)
                .cmp(&len(a))
                .then_with(|| match (a.created, b.created) {
                    (Some(x), Some(y)) => x.cmp(&y),
                    _ => Ordering::Equal,
                })
        });
        let value = matched
            .iter()
            .map(|c| match c.name.as_str() {
                "" => c.value.clone(),
                name => format!("{name}={}", c.value),
            })
            .collect::<Vec<_>>()
            .join("; ");
        Some(value)
    }

    /// `ResponseProcessCookies.process` for the response's `Set-Cookie` headers. Fails only where
    /// Java throws an unchecked exception (an `expires` date `ZonedDateTime.of` rejects).
    pub(super) fn process(&mut self, set_cookies: &[&str], origin: &Origin) -> Result<(), Error> {
        for header in set_cookies {
            let Some(cookie) = self.parse(header, origin)? else {
                continue;
            };
            let host = &origin.host;
            let domain = cookie.domain.as_deref().unwrap_or_default();
            if host == domain || domain_match(domain, host) {
                self.add(cookie);
            }
        }
        Ok(())
    }

    /// ZAP's `RFC6265CookieSpec.parse` with the lax attribute handlers; `None` when the header
    /// holds no cookie or is rejected as malformed.
    fn parse(&mut self, header: &str, origin: &Origin) -> Result<Option<Cookie>, Error> {
        let buf: Vec<char> = header.chars().collect();
        let mut pos = 0;
        let data = |pos: &mut usize, delim: &dyn Fn(char) -> bool| {
            let start = *pos;
            while *pos < buf.len() && !delim(buf[*pos]) {
                *pos += 1;
            }
            java_trim(&buf[start..*pos].iter().collect::<String>()).to_string()
        };
        let name = data(&mut pos, &|c| c == '=' || c == ';');
        if pos == buf.len() {
            return Ok(None);
        }
        if buf[pos] != '=' {
            return Ok(None);
        }
        pos += 1;
        let value = data(&mut pos, &|c| c == ';');
        if pos < buf.len() {
            pos += 1;
        }
        let mut attributes: Vec<(String, Option<String>)> = Vec::new();
        while pos < buf.len() {
            let name = parse_token(&buf, &mut pos, |c| c == '=' || c == ';').to_lowercase();
            let mut value = None;
            if pos < buf.len() {
                let delim = buf[pos];
                pos += 1;
                if delim == '=' {
                    value = Some(parse_token(&buf, &mut pos, |c| c == ';'));
                    if pos < buf.len() {
                        pos += 1;
                    }
                }
            }
            match attributes.iter_mut().find(|(n, _)| *n == name) {
                Some(slot) => slot.1 = value,
                None => attributes.push((name, value)),
            }
        }
        if attributes.iter().any(|(n, _)| n == "max-age") {
            attributes.retain(|(n, _)| n != "expires");
        }
        let default_path = match origin.path.rfind('/') {
            Some(0) => "/".to_string(),
            Some(i) => origin.path[..i].to_string(),
            None => origin.path.clone(),
        };
        self.created += 1;
        let mut cookie = Cookie {
            name,
            value,
            domain: Some(origin.host.clone()),
            path: Some(default_path),
            expiry: None,
            secure: false,
            domain_attribute: attributes.iter().any(|(n, _)| n == "domain"),
            created: Some(self.created),
        };
        for (name, value) in attributes {
            let value = value.as_deref();
            let blank = value.is_none_or(is_blank);
            match name.as_str() {
                "path" => cookie.path = Some(if blank { "/" } else { value.unwrap() }.into()),
                "domain" if blank => return Ok(None),
                "domain" => {
                    let value = value.unwrap();
                    if !value.ends_with('.') {
                        let domain = value.strip_prefix('.').unwrap_or(value);
                        cookie.domain = Some(domain.to_lowercase());
                    }
                }
                "max-age" if !blank => {
                    let value = value.unwrap();
                    if MAX_AGE.is_match(value)
                        && let Some(age) = java_parse_int(value)
                    {
                        cookie.expiry = Some(if age >= 0 {
                            now_millis() + i128::from(age) * 1000
                        } else {
                            0
                        });
                    }
                }
                "secure" => cookie.secure = true,
                "expires" if !blank => match expires(value.unwrap())? {
                    Some(at) => cookie.expiry = Some(at),
                    None => return Ok(None),
                },
                _ => {}
            }
        }
        Ok(Some(cookie))
    }
}

static MAX_AGE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^-?[0-9]+$").expect("max-age"));

fn plain(name: &str, value: &str) -> Cookie {
    Cookie {
        name: name.into(),
        value: value.into(),
        domain: None,
        path: None,
        expiry: None,
        secure: false,
        domain_attribute: false,
        created: None,
    }
}

/// `String.split(String)` with a one-char literal: trailing empty strings dropped.
fn java_split(s: &str, c: char) -> Vec<&str> {
    let mut parts: Vec<&str> = s.split(c).collect();
    if s.is_empty() {
        return parts;
    }
    while parts.len() > 1 && parts.last() == Some(&"") {
        parts.pop();
    }
    if parts == [""] {
        parts.clear();
    }
    parts
}

static IPV4: LazyLock<Regex> = LazyLock::new(|| {
    let octet = "([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])";
    Regex::new(&format!(r"^({octet}\.){{3}}{octet}$")).expect("ipv4")
});
static IPV6_STD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9a-fA-F]{1,4}(:[0-9a-fA-F]{1,4}){7}$").expect("ipv6"));
static IPV6_COMPRESSED: LazyLock<Regex> = LazyLock::new(|| {
    let fields = "(([0-9A-Fa-f]{1,4}(:[0-9A-Fa-f]{1,4}){0,5})?)";
    Regex::new(&format!("^{fields}::{fields}$")).expect("ipv6")
});
static SCOPE_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9\-]+$").expect("scope"));

/// `InetAddressUtils.isIPv4(host) || isIPv6(host)`.
fn is_ip(host: &str) -> bool {
    let v6 = |a: &str| {
        (2..=7).contains(&a.matches(':').count())
            && (IPV6_STD.is_match(a) || IPV6_COMPRESSED.is_match(a))
    };
    IPV4.is_match(host)
        || match host.split_once('%') {
            None => v6(host),
            Some((address, scope)) => v6(address) && SCOPE_ID.is_match(scope),
        }
}

/// `BasicDomainHandler.domainMatch`.
fn domain_match(domain: &str, host: &str) -> bool {
    if is_ip(host) {
        return false;
    }
    let domain = domain.strip_prefix('.').unwrap_or(domain);
    let Some(prefix) = host.strip_suffix(domain) else {
        return false;
    };
    prefix.is_empty() || (prefix.len() > 1 && prefix.ends_with('.'))
}

/// The RELAXED spec's `match`: path, public suffix filter, domain and secure handlers.
fn matches(cookie: &Cookie, origin: &Origin) -> bool {
    path_match(&origin.path, cookie.path.as_deref())
        && domain_matches(cookie, origin)
        && (!cookie.secure || origin.secure)
}

/// `BasicPathHandler.pathMatch`.
fn path_match(uri_path: &str, cookie_path: Option<&str>) -> bool {
    let mut path = cookie_path.unwrap_or("/");
    if path.len() > 1 && path.ends_with('/') {
        path = &path[..path.len() - 1];
    }
    match uri_path.strip_prefix(path) {
        Some(rest) => path == "/" || rest.is_empty() || rest.starts_with('/'),
        None => false,
    }
}

/// `PublicSuffixDomainFilter.match` around `BasicDomainHandler.match`.
// ponytail: without the public suffix list a single-label domain other than the origin host is
// the only suffix recognised (the list's implicit `*` rule); a cookie whose domain is a multi-label
// public suffix (`co.uk`, `github.io`) would be sent where ZAP withholds it. Upgrade: embed the
// list httpclient5 ships (MPL-2.0) and port `PublicSuffixMatcher`.
fn domain_matches(cookie: &Cookie, origin: &Origin) -> bool {
    let Some(domain) = cookie.domain.as_deref() else {
        return false;
    };
    if !domain.contains('.') && !domain.eq_ignore_ascii_case(&origin.host) {
        return false;
    }
    let domain = domain.strip_prefix('.').unwrap_or(domain).to_lowercase();
    origin.host == domain || (cookie.domain_attribute && domain_match(&domain, &origin.host))
}

static TIME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([0-9]{1,2}):([0-9]{1,2}):([0-9]{1,2})([^0-9][^\n\r\u{85}\u{2028}\u{2029}]*)?$")
        .expect("time")
});
static DAY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([0-9]{1,2})([^0-9][^\n\r\u{85}\u{2028}\u{2029}]*)?$").expect("day")
});
static YEAR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([0-9]{2,4})([^0-9][^\n\r\u{85}\u{2028}\u{2029}]*)?$").expect("year")
});

const LINE_TERMINATORS: [char; 5] = ['\n', '\r', '\u{85}', '\u{2028}', '\u{2029}'];

/// `MONTH_PATTERN` (ASCII case-insensitive) matching `token`.
fn month_of(token: &str) -> Option<i64> {
    let names = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];
    let (name, rest) = (token.get(..3)?, &token[3..]);
    if rest.contains(LINE_TERMINATORS) {
        return None;
    }
    let name = name.to_ascii_lowercase();
    names.iter().position(|m| *m == name).map(|i| i as i64 + 1)
}

fn delimiter(c: char) -> bool {
    matches!(c as u32, 0x9 | 0x20..=0x2f | 0x3b..=0x40 | 0x5b..=0x60 | 0x7b..=0x7e)
}

/// `LaxExpiresHandler.parse`: `Ok(None)` for a malformed date (cookie rejected), `Err` where
/// `ZonedDateTime.of` throws (an impossible day of the month).
fn expires(value: &str) -> Result<Option<i128>, Error> {
    let (mut time, mut day, mut month, mut year) = (None, None, None, None);
    let digits = |s: &str| s.parse::<i64>().unwrap_or(0);
    for token in value.split(delimiter).filter(|t| !t.is_empty()) {
        if time.is_none()
            && let Some(c) = TIME.captures(token)
        {
            time = Some((digits(&c[1]), digits(&c[2]), digits(&c[3])));
        } else if day.is_none()
            && let Some(c) = DAY.captures(token)
        {
            day = Some(digits(&c[1]));
        } else if month.is_none()
            && let Some(m) = month_of(token)
        {
            month = Some(m);
        } else if year.is_none()
            && let Some(c) = YEAR.captures(token)
        {
            year = Some(digits(&c[1]));
        }
    }
    let (Some((hour, minute, second)), Some(day), Some(month), Some(mut year)) =
        (time, day, month, year)
    else {
        return Ok(None);
    };
    if (70..=99).contains(&year) {
        year += 1900;
    }
    if (0..=69).contains(&year) {
        year += 2000;
    }
    if !(1..=31).contains(&day) || year < 1601 || hour > 23 || minute > 59 || second > 59 {
        return Ok(None);
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if day > days_in_month {
        let month_name = [
            "JANUARY",
            "FEBRUARY",
            "MARCH",
            "APRIL",
            "MAY",
            "JUNE",
            "JULY",
            "AUGUST",
            "SEPTEMBER",
            "OCTOBER",
            "NOVEMBER",
            "DECEMBER",
        ];
        let message = if month == 2 && day == 29 {
            format!("Invalid date 'February 29' as '{year}' is not a leap year")
        } else {
            format!("Invalid date '{} {day}'", month_name[month as usize - 1])
        };
        return Err(Error::runtime(format!(
            "java.time.DateTimeException: {message}"
        )));
    }
    // Days from the civil date (Howard Hinnant's algorithm).
    let (y, m) = if month <= 2 {
        (year - 1, month + 9)
    } else {
        (year, month - 3)
    };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let seconds = days * 86_400 + hour * 3600 + minute * 60 + second;
    Ok(Some(i128::from(seconds) * 1000))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lax_expires_dates() {
        assert_eq!(
            expires("Wed, 21 Oct 2015 07:28:00 GMT").unwrap(),
            Some(1_445_412_480_000)
        );
        assert_eq!(
            expires("21-oct-15 07:28:00").unwrap(),
            Some(1_445_412_480_000)
        );
        assert_eq!(expires("Thu, 01 Jan 1970 00:00:00 GMT").unwrap(), Some(0));
        assert_eq!(expires("Wed, 21 Oct 2015").unwrap(), None);
        assert_eq!(expires("Wed, 32 Oct 2015 07:28:00").unwrap(), None);
        assert_eq!(
            expires("Mon, 31 Feb 2030 00:00:00 GMT")
                .unwrap_err()
                .message,
            "java.time.DateTimeException: Invalid date 'FEBRUARY 31'"
        );
    }

    #[test]
    fn matches_paths_and_domains() {
        assert!(path_match("/a/b", Some("/a/")));
        assert!(!path_match("/ab", Some("/a")));
        assert!(path_match("/", None));
        assert!(domain_match("example.com", "www.example.com"));
        assert!(!domain_match("ample.com", "www.example.com"));
        assert!(!domain_match("0.0.1", "127.0.0.1"));
        assert_eq!(java_split("a=1;;b=2;;", ';'), ["a=1", "", "b=2"]);
    }
}
