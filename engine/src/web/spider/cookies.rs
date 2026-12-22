//! The spider's cookie jar: HttpClient 5 `BasicCookieStore` with ZAP's patched
//! `RFC6265CookieSpec` in RELAXED mode (`ZapRequestAddCookies`, `ResponseProcessCookies`).

use crate::web::message::uri::{java_cmp, java_trim};
use std::cmp::Ordering;
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Clone, Debug)]
struct Cookie {
    name: String,
    value: String,
    domain: String,
    path: String,
    secure: bool,
    domain_attribute: bool,
    /// Milliseconds since the epoch.
    expiry: Option<i128>,
    created: u64,
}

/// `CookieOrigin`.
pub struct Origin {
    pub host: String,
    pub path: String,
    pub secure: bool,
}

impl Origin {
    /// `ZapRequestAddCookies.normalizeRequestPath` of the raw request target.
    pub fn new(host: &str, raw_path_query: &str, secure: bool) -> Self {
        let end = raw_path_query
            .find(['?', '#'])
            .unwrap_or(raw_path_query.len());
        let path = if raw_path_query.trim().is_empty() || end == 0 {
            "/"
        } else {
            &raw_path_query[..end]
        };
        Origin {
            host: host.to_lowercase(),
            path: path.to_string(),
            secure,
        }
    }
}

#[derive(Default)]
pub struct Jar {
    cookies: Vec<Cookie>,
    created: u64,
}

fn identity(a: &Cookie, b: &Cookie) -> Ordering {
    java_cmp(&a.name, &b.name)
        .then_with(|| java_cmp(&a.domain.to_lowercase(), &b.domain.to_lowercase()))
        .then_with(|| java_cmp(&a.path, &b.path))
}

fn expired(c: &Cookie, now: i128) -> bool {
    c.expiry.is_some_and(|e| e <= now)
}

impl Jar {
    /// `ZapRequestAddCookies.process`: the `Cookie` header value to add, if any cookie matches.
    pub fn header(&mut self, origin: &Origin, now: i128) -> Option<String> {
        self.cookies.retain(|c| !expired(c, now));
        let mut matched: Vec<&Cookie> =
            self.cookies.iter().filter(|c| matches(c, origin)).collect();
        if matched.is_empty() {
            return None;
        }
        matched.sort_by(|a, b| {
            let (la, lb) = (a.path.encode_utf16().count(), b.path.encode_utf16().count());
            lb.cmp(&la).then(a.created.cmp(&b.created))
        });
        Some(
            matched
                .iter()
                .map(|c| {
                    if c.name.is_empty() {
                        c.value.clone()
                    } else {
                        format!("{}={}", c.name, c.value)
                    }
                })
                .collect::<Vec<_>>()
                .join("; "),
        )
    }

    /// `ResponseProcessCookies`: every `Set-Cookie` header value, in order.
    pub fn store<'a>(&mut self, values: impl Iterator<Item = &'a str>, origin: &Origin, now: i128) {
        for value in values {
            self.created += 1;
            let Some(cookie) = parse(value, origin, now, self.created) else {
                continue;
            };
            if !(origin.host == cookie.domain || domain_match(&cookie.domain, &origin.host)) {
                continue;
            }
            self.cookies
                .retain(|c| identity(c, &cookie) != Ordering::Equal);
            if !expired(&cookie, now) {
                let at = self
                    .cookies
                    .partition_point(|c| identity(c, &cookie) == Ordering::Less);
                self.cookies.insert(at, cookie);
            }
        }
    }
}

fn domain_match(domain: &str, host: &str) -> bool {
    if host.parse::<Ipv4Addr>().is_ok() || host.parse::<Ipv6Addr>().is_ok() {
        return false;
    }
    let domain = domain.strip_prefix('.').unwrap_or(domain);
    host.ends_with(domain) && {
        let prefix = host.len() - domain.len();
        prefix == 0 || (prefix > 1 && host.as_bytes()[prefix - 1] == b'.')
    }
}

fn path_match(uri_path: &str, cookie_path: &str) -> bool {
    let normalized = if cookie_path.len() > 1 && cookie_path.ends_with('/') {
        &cookie_path[..cookie_path.len() - 1]
    } else {
        cookie_path
    };
    uri_path.starts_with(normalized)
        && (normalized == "/"
            || uri_path.len() == normalized.len()
            || uri_path.as_bytes()[normalized.len()] == b'/')
}

fn matches(c: &Cookie, origin: &Origin) -> bool {
    if !path_match(&origin.path, &c.path) {
        return false;
    }
    let domain = c
        .domain
        .strip_prefix('.')
        .unwrap_or(&c.domain)
        .to_lowercase();
    // ponytail: the public suffix filter is not ported; it only rejects cookies set for a
    // public suffix such as `com`.
    let domain_ok =
        origin.host == domain || (c.domain_attribute && domain_match(&domain, &origin.host));
    domain_ok && (!c.secure || origin.secure)
}

fn blank(s: Option<&str>) -> bool {
    s.is_none_or(|s| s.chars().all(char::is_whitespace))
}

fn http_whitespace(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

/// httpcore5 `Tokenizer.parseToken`.
fn parse_token(s: &[char], pos: &mut usize, delims: &[char]) -> String {
    let mut dst = String::new();
    let mut whitespace = false;
    while *pos < s.len() {
        let c = s[*pos];
        if delims.contains(&c) {
            break;
        } else if http_whitespace(c) {
            while *pos < s.len() && http_whitespace(s[*pos]) {
                *pos += 1;
            }
            whitespace = true;
        } else {
            if whitespace && !dst.is_empty() {
                dst.push(' ');
            }
            while *pos < s.len() && !delims.contains(&s[*pos]) && !http_whitespace(s[*pos]) {
                dst.push(s[*pos]);
                *pos += 1;
            }
            whitespace = false;
        }
    }
    dst
}

fn parse_data(s: &[char], pos: &mut usize, delims: &[char]) -> String {
    let start = *pos;
    while *pos < s.len() && !delims.contains(&s[*pos]) {
        *pos += 1;
    }
    s[start..*pos].iter().collect()
}

/// `RFC6265CookieSpec.parse` (ZAP's patched copy) with the RELAXED attribute handlers.
fn parse(header: &str, origin: &Origin, now: i128, created: u64) -> Option<Cookie> {
    let s: Vec<char> = header.chars().collect();
    let mut pos = 0;
    let name = java_trim(&parse_data(&s, &mut pos, &['=', ';'])).to_string();
    if pos >= s.len() || s[pos] != '=' {
        return None;
    }
    pos += 1;
    let value = java_trim(&parse_data(&s, &mut pos, &[';'])).to_string();
    if pos < s.len() {
        pos += 1;
    }
    let mut cookie = Cookie {
        name,
        value,
        domain: origin.host.clone(),
        path: match origin.path.rfind('/') {
            Some(0) => "/".to_string(),
            Some(i) => origin.path[..i].to_string(),
            None => origin.path.clone(),
        },
        secure: false,
        domain_attribute: false,
        expiry: None,
        created,
    };
    let mut attributes: Vec<(String, Option<String>)> = Vec::new();
    while pos < s.len() {
        let name = parse_token(&s, &mut pos, &['=', ';']).to_lowercase();
        let mut value = None;
        if pos < s.len() {
            let delim = s[pos];
            pos += 1;
            if delim == '=' {
                value = Some(parse_token(&s, &mut pos, &[';']));
                if pos < s.len() {
                    pos += 1;
                }
            }
        }
        if name == "domain" {
            cookie.domain_attribute = true;
        }
        match attributes.iter_mut().find(|(n, _)| *n == name) {
            Some(entry) => entry.1 = value,
            None => attributes.push((name, value)),
        }
    }
    if attributes.iter().any(|(n, _)| n == "max-age") {
        attributes.retain(|(n, _)| n != "expires");
    }
    for (name, value) in &attributes {
        let value = value.as_deref();
        match name.as_str() {
            "path" => cookie.path = if blank(value) { "/" } else { value? }.to_string(),
            "domain" => {
                if blank(value) {
                    return None;
                }
                let value = value?;
                if !value.ends_with('.') {
                    cookie.domain = value.strip_prefix('.').unwrap_or(value).to_lowercase();
                }
            }
            "max-age" => {
                if let Some(v) = value.filter(|v| {
                    let digits = v.strip_prefix('-').unwrap_or(v);
                    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
                }) && let Ok(age) = v.parse::<i32>()
                {
                    cookie.expiry = Some(if age >= 0 {
                        now + i128::from(age) * 1000
                    } else {
                        0
                    });
                }
            }
            "secure" => cookie.secure = true,
            "expires" if !blank(value) => cookie.expiry = Some(lax_expires(value?)?),
            _ => {}
        }
    }
    Some(cookie)
}

/// `LaxExpiresHandler.parse`: milliseconds since the epoch, `None` when malformed.
fn lax_expires(value: &str) -> Option<i128> {
    let delim =
        |c: char| matches!(c as u32, 0x09 | 0x20..=0x2f | 0x3b..=0x40 | 0x5b..=0x60 | 0x7b..=0x7e);
    let digits = |s: &str, min: usize, max: usize| -> Option<(i64, bool)> {
        let n = s.bytes().take_while(u8::is_ascii_digit).count();
        (min..=max)
            .contains(&n)
            .then(|| (s[..n].parse().unwrap_or(0), n == s.len()))
    };
    let (mut time, mut day, mut month, mut year) = (None, None, None, None);
    for token in value.split(delim).filter(|t| !t.is_empty()) {
        if time.is_none() {
            let parts: Vec<&str> = token.splitn(3, ':').collect();
            if parts.len() == 3
                && let (Some((h, true)), Some((m, true))) =
                    (digits(parts[0], 1, 2), digits(parts[1], 1, 2))
                && let Some((sec, _)) = digits(parts[2], 1, 2)
            {
                time = Some((h, m, sec));
                continue;
            }
        }
        if day.is_none()
            && let Some((d, _)) = digits(token, 1, 2)
        {
            day = Some(d);
            continue;
        }
        if month.is_none() && token.len() >= 3 && token.is_char_boundary(3) {
            const MONTHS: [&str; 12] = [
                "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
            ];
            if let Some(m) = MONTHS
                .iter()
                .position(|m| token[..3].eq_ignore_ascii_case(m))
            {
                month = Some(m as i64 + 1);
                continue;
            }
        }
        if year.is_none()
            && let Some((y, _)) = digits(token, 2, 4)
        {
            year = Some(y);
            continue;
        }
    }
    let ((hour, minute, second), day, month, mut year) = (time?, day?, month?, year?);
    if (70..=99).contains(&year) {
        year += 1900;
    }
    if (0..=69).contains(&year) {
        year += 2000;
    }
    if !(1..=31).contains(&day) || year < 1601 || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let days_in_month = match month {
        2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if day > days_in_month {
        return None;
    }
    // Days from civil (Howard Hinnant).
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
    Some(i128::from(((days * 24 + hour) * 60 + minute) * 60 + second) * 1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expires_dates() {
        assert_eq!(lax_expires("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(
            lax_expires("Fri, 01 Jan 2100 00:00:01 GMT"),
            Some(4_102_444_801_000)
        );
        assert_eq!(
            lax_expires("Sun, 06-Nov-94 08:49:37"),
            Some(784_111_777_000)
        );
        assert_eq!(lax_expires("30 Feb 2020 00:00:00"), None);
        assert_eq!(lax_expires("nonsense"), None);
    }
}
