//! `java.net.HttpCookie` (JDK 17) parsing as ZAP 2.17 uses it for `Set-Cookie` and `Cookie`
//! headers (`HttpResponseHeader.getHttpCookies`, `HttpRequestHeader.getHttpCookies`).

use super::uri::{java_cmp, java_digit, java_parse_int, java_parse_long, java_trim};
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

/// `IllegalArgumentException` from `HttpCookie`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IllegalCookie(pub &'static str);

impl fmt::Display for IllegalCookie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for IllegalCookie {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpCookie {
    pub name: String,
    pub value: String,
    pub domain: Option<String>,
    pub path: Option<String>,
    pub version: i32,
    /// Seconds; `-1` when unspecified. `Expires` becomes seconds from parse time, at least 0.
    pub max_age: i64,
    pub http_only: bool,
    pub secure: bool,
    pub portlist: Option<String>,
    pub discard: bool,
    pub comment: Option<String>,
    pub comment_url: Option<String>,
}

fn is_token(name: &str) -> bool {
    name.chars()
        .all(|c| (' '..'\u{7f}').contains(&c) && !",; ".contains(c))
}

impl HttpCookie {
    /// `new HttpCookie(name, value)`: version 1, rejecting names that are not tokens or start with `$`.
    pub fn new(name: &str, value: &str) -> Result<Self, IllegalCookie> {
        let name = java_trim(name);
        if name.is_empty() || !is_token(name) || name.starts_with('$') {
            return Err(IllegalCookie("Illegal cookie name"));
        }
        Ok(HttpCookie {
            name: name.to_string(),
            value: value.to_string(),
            domain: None,
            path: None,
            version: 1,
            max_age: -1,
            http_only: false,
            secure: false,
            portlist: None,
            discard: false,
            comment: None,
            comment_url: None,
        })
    }

    /// `setDomain`: lower-cases the domain.
    pub fn set_domain(&mut self, domain: Option<&str>) {
        self.domain = domain.map(str::to_lowercase);
    }
}

impl fmt::Display for HttpCookie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.version == 0 {
            return write!(f, "{}={}", self.name, self.value);
        }
        write!(f, "{}=\"{}\"", self.name, self.value)?;
        for (label, value) in [
            ("Path", &self.path),
            ("Domain", &self.domain),
            ("Port", &self.portlist),
        ] {
            if let Some(value) = value {
                write!(f, ";${label}=\"{value}\"")?;
            }
        }
        Ok(())
    }
}

/// `Character.toUpperCase` / `toLowerCase`: single-char mappings only.
fn simple_upper(c: char) -> char {
    let mut upper = c.to_uppercase();
    match (upper.next(), upper.next()) {
        (Some(u), None) => u,
        _ => c,
    }
}

fn simple_lower(c: char) -> char {
    let mut lower = c.to_lowercase();
    match (lower.next(), lower.next()) {
        (Some(l), None) => l,
        _ => c,
    }
}

/// `String.regionMatches(true, ...)` for one char.
fn java_eq_ignore_case(a: char, b: char) -> bool {
    let (ua, ub) = (simple_upper(a), simple_upper(b));
    a == b || ua == ub || simple_lower(ua) == simple_lower(ub)
}

/// Byte length of `s`'s prefix that matches the ASCII `prefix` ignoring case, Java style.
fn ignore_case_prefix(s: &str, prefix: &str) -> Option<usize> {
    let mut chars = s.char_indices();
    for expected in prefix.chars() {
        let (_, c) = chars.next()?;
        if !java_eq_ignore_case(c, expected) {
            return None;
        }
    }
    Some(chars.next().map_or(s.len(), |(i, _)| i))
}

fn guess_version(header: &str) -> i32 {
    let lower = header.to_lowercase();
    if lower.contains("expires=") {
        0
    } else if lower.contains("version=")
        || lower.contains("max-age")
        || ignore_case_prefix(&lower, "set-cookie2:").is_some()
    {
        1
    } else {
        0
    }
}

fn strip_quotes(s: &str) -> &str {
    let quoted = |q: char| s.len() > 2 && s.starts_with(q) && s.ends_with(q);
    if quoted('"') || quoted('\'') {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

fn split_multi_cookies(header: &str) -> Vec<&str> {
    let mut cookies = Vec::new();
    let mut quotes = 0;
    let mut start = 0;
    for (i, c) in header.char_indices() {
        if c == '"' {
            quotes += 1;
        }
        if c == ',' && quotes % 2 == 0 {
            cookies.push(&header[start..i]);
            start = i + 1;
        }
    }
    cookies.push(&header[start..]);
    cookies
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

fn assign_attribute(
    cookie: &mut HttpCookie,
    name: &str,
    value: Option<&str>,
    created: i64,
) -> Result<(), IllegalCookie> {
    let value = value.map(strip_quotes);
    match name.to_lowercase().as_str() {
        "comment" if cookie.comment.is_none() => cookie.comment = value.map(str::to_string),
        "commenturl" if cookie.comment_url.is_none() => {
            cookie.comment_url = value.map(str::to_string);
        }
        "discard" => cookie.discard = true,
        "domain" if cookie.domain.is_none() => cookie.set_domain(value),
        "max-age" => {
            let max_age = value
                .and_then(java_parse_long)
                .ok_or(IllegalCookie("Illegal cookie max-age attribute"))?;
            if cookie.max_age == -1 {
                cookie.max_age = max_age;
            }
        }
        "path" if cookie.path.is_none() => cookie.path = value.map(str::to_string),
        "port" if cookie.portlist.is_none() => {
            cookie.portlist = Some(value.unwrap_or_default().to_string());
        }
        "secure" => cookie.secure = true,
        "httponly" => cookie.http_only = true,
        "version" => {
            if let Some(version) = value.and_then(java_parse_int) {
                if version != 0 && version != 1 {
                    return Err(IllegalCookie("cookie version should be 0 or 1"));
                }
                cookie.version = version;
            }
        }
        "expires" if cookie.max_age == -1 => {
            let delta = value
                .and_then(expiry_millis)
                .map_or(0, |expiry| (expiry - created) / 1000);
            cookie.max_age = delta.max(0);
        }
        _ => {}
    }
    Ok(())
}

fn parse_internal(header: &str, created: i64) -> Result<HttpCookie, IllegalCookie> {
    let mut tokens = header.split(';').filter(|t| !t.is_empty());
    let first = tokens
        .next()
        .ok_or(IllegalCookie("Empty cookie header string"))?;
    let (name, value) = first
        .split_once('=')
        .ok_or(IllegalCookie("Invalid cookie name-value pair"))?;
    let mut cookie = HttpCookie::new(java_trim(name), strip_quotes(java_trim(value)))?;
    for token in tokens {
        let (name, value) = match token.split_once('=') {
            Some((name, value)) => (java_trim(name), Some(java_trim(value))),
            None => (java_trim(token), None),
        };
        assign_attribute(&mut cookie, name, value, created)?;
    }
    Ok(cookie)
}

fn parse_at(header: &str, created: i64) -> Result<Vec<HttpCookie>, IllegalCookie> {
    let version = guess_version(header);
    let header = ignore_case_prefix(header, "set-cookie2:")
        .or_else(|| ignore_case_prefix(header, "set-cookie:"))
        .map_or(header, |end| &header[end..]);
    if version == 0 {
        let mut cookie = parse_internal(header, created)?;
        cookie.version = 0;
        return Ok(vec![cookie]);
    }
    split_multi_cookies(header)
        .into_iter()
        .map(|part| {
            let mut cookie = parse_internal(part, created)?;
            cookie.version = 1;
            Ok(cookie)
        })
        .collect()
}

/// `HttpCookie.parse(header)`.
pub fn parse(header: &str) -> Result<Vec<HttpCookie>, IllegalCookie> {
    parse_at(header, now_millis())
}

fn parse_set_cookie_at(value: &str, default_domain: Option<&str>, created: i64) -> Vec<HttpCookie> {
    let parsed = parse_at(value, created).or_else(|e| {
        if value.contains(',') {
            parse_at(&value.replace(',', ";"), created)
        } else {
            Err(e)
        }
    });
    let mut cookies = parsed.unwrap_or_default();
    if default_domain.is_some() {
        for cookie in cookies.iter_mut().filter(|c| c.domain.is_none()) {
            cookie.set_domain(default_domain);
        }
    }
    cookies
}

/// `HttpResponseHeader.parseCookieString`: retries with `,` as `;`, drops unparseable values.
pub(crate) fn parse_set_cookie(value: &str, default_domain: Option<&str>) -> Vec<HttpCookie> {
    parse_set_cookie_at(value, default_domain, now_millis())
}

/// `new HtmlParameter(cookieLine)` name and value.
fn cookie_param(line: &str) -> (&str, &str) {
    let first = line.split(';').next().unwrap_or_default();
    match first.split_once('=') {
        Some((name, value)) => (java_trim(name), java_trim(value)),
        None => ("", java_trim(first)),
    }
}

/// `HttpRequestHeader.getCookieParams()` over the `Cookie` header values: names and values in
/// `TreeSet<HtmlParameter>` order, duplicates removed.
pub(crate) fn cookie_params(values: &[String]) -> Vec<(&str, &str)> {
    let mut params: Vec<(&str, &str)> = Vec::new();
    for line in values {
        let mut line = line.as_str();
        if line.to_uppercase().starts_with("COOKIE:") {
            line = line.char_indices().nth(7).map_or("", |(i, _)| &line[i..]);
        }
        if line.is_empty() {
            continue;
        }
        let mut pieces: Vec<&str> = line.split(';').collect();
        while pieces.last() == Some(&"") {
            pieces.pop();
        }
        params.extend(pieces.into_iter().map(cookie_param));
    }
    params.sort_by(|a, b| java_cmp(a.0, b.0).then_with(|| java_cmp(a.1, b.1)));
    params.dedup();
    params
}

/// `HttpRequestHeader.getHttpCookies()` over the `Cookie` header values.
pub(crate) fn parse_cookie_headers(values: &[String]) -> Vec<HttpCookie> {
    cookie_params(values)
        .into_iter()
        .filter(|(name, _)| !name.is_empty())
        .filter_map(|(name, value)| HttpCookie::new(name, value).ok())
        .collect()
}

// Cookie dates: `HttpCookie.expiryDate2DeltaSeconds`, i.e. non-lenient `SimpleDateFormat`
// in GMT and Locale.US over the six JDK patterns, with Julian dates before the 1582 cutover.
// ponytail: numeric fields take plain decimal digits; DecimalFormat's exponent forms and zone
// names (Z as "PST") fail here instead of parsing.

const WEEKDAYS: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];
const MONTHS: [&str; 12] = [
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

#[derive(Clone, Copy)]
enum DateToken {
    Weekday,
    Month,
    Day,
    Year,
    Hour,
    Minute,
    Second,
    Zone,
    Literal(&'static str),
}

use DateToken::{Day, Hour, Literal, Minute, Month, Second, Weekday, Year, Zone};

const DASHED: [DateToken; 16] = [
    Weekday,
    Literal(","),
    Literal(" "),
    Day,
    Literal("-"),
    Month,
    Literal("-"),
    Year,
    Literal(" "),
    Hour,
    Literal(":"),
    Minute,
    Literal(":"),
    Second,
    Literal(" "),
    Literal("GMT"),
];
const SPACED: [DateToken; 16] = [
    Weekday,
    Literal(","),
    Literal(" "),
    Day,
    Literal(" "),
    Month,
    Literal(" "),
    Year,
    Literal(" "),
    Hour,
    Literal(":"),
    Minute,
    Literal(":"),
    Second,
    Literal(" "),
    Literal("GMT"),
];
const ZONED: [DateToken; 16] = [
    Weekday,
    Literal(" "),
    Month,
    Literal(" "),
    Day,
    Literal(" "),
    Year,
    Literal(" "),
    Hour,
    Literal(":"),
    Minute,
    Literal(":"),
    Second,
    Literal(" "),
    Literal("GMT"),
    Zone,
];

#[derive(Default)]
struct ParsedDate {
    weekday: i64,
    year: i64,
    month: i64,
    day: i64,
    hour: i64,
    minute: i64,
    second: i64,
    offset_minutes: i64,
}

/// Longest case-insensitive name match at `pos`, long names before short ones.
fn match_name(text: &[char], pos: usize, names: &[&str]) -> Option<(i64, usize)> {
    let matches = |name: &str| {
        let len = name.chars().count();
        (text.len() >= pos + len
            && name
                .chars()
                .zip(&text[pos..])
                .all(|(n, &t)| java_eq_ignore_case(t, n)))
        .then_some(len)
    };
    let best = |short: bool| {
        names
            .iter()
            .enumerate()
            .filter_map(|(i, name)| {
                let name: String = if short {
                    name.chars().take(3).collect()
                } else {
                    (*name).to_string()
                };
                matches(&name).map(|len| (i as i64, len))
            })
            .max_by_key(|&(_, len)| len)
    };
    best(false).or_else(|| best(true))
}

fn date_digit(c: Option<&char>) -> Option<u8> {
    c.and_then(|&c| u16::try_from(u32::from(c)).ok())
        .and_then(java_digit)
        .map(|d| d as u8)
}

/// Optional `-`, then Unicode digits with leading zeros dropped: (negative, significant digits,
/// significant digit count, end). `None` without a digit.
fn decimal_digits(text: &[char], mut pos: usize) -> Option<(bool, String, i32, usize)> {
    let negative = text.get(pos) == Some(&'-');
    pos += usize::from(negative);
    let (mut digits, mut seen) = (String::new(), false);
    while let Some(d) = date_digit(text.get(pos)) {
        seen = true;
        if d != 0 || !digits.is_empty() {
            digits.push(char::from(b'0' + d));
        }
        pos += 1;
    }
    let count = i32::try_from(digits.len()).unwrap_or(i32::MAX);
    seen.then_some((negative, digits, count, pos))
}

/// `DecimalFormat.parse` as `SimpleDateFormat` calls it (Locale.US, integer only, no grouping,
/// `E` exponent, `NaN`), narrowed by `Number.intValue()`: wrapping for a `Long`, truncating and
/// saturating for a `Double`. Returns (value, end).
fn parse_number(text: &[char], pos: usize) -> Option<(i64, usize)> {
    if text[pos..].starts_with(&['N', 'a', 'N']) {
        return Some((0, pos + 3));
    }
    // An infinite result saturates and is out of range for every date field.
    if text[pos..].starts_with(&['\u{221e}']) || text[pos..].starts_with(&['-', '\u{221e}']) {
        return None;
    }
    let (negative, digits, count, mut end) = decimal_digits(text, pos)?;
    let mut decimal_at = count;
    // The exponent counts only when it fits a long; it is then narrowed to an int.
    if text.get(end) == Some(&'E')
        && let Some((exp_negative, exp_digits, _, exp_end)) = decimal_digits(text, end + 1)
        && exp_digits.len() <= 20
    {
        let magnitude: i128 = exp_digits.parse().unwrap_or(0);
        if let Ok(exponent) = i64::try_from(if exp_negative { -magnitude } else { magnitude }) {
            decimal_at = decimal_at.wrapping_add(exponent as i32);
            end = exp_end;
        }
    }
    let significant = digits.trim_end_matches('0');
    let count = significant.len() as i32;
    if count == 0 {
        return Some((0, end));
    }
    if decimal_at >= count && decimal_at <= 19 {
        let zeros = "0".repeat((decimal_at - count) as usize);
        let magnitude: i128 = format!("{significant}{zeros}").parse().ok()?;
        let value = if negative { -magnitude } else { magnitude };
        if let Ok(long) = i64::try_from(value) {
            return Some((i64::from(long as i32), end));
        }
    }
    let double: f64 = format!("0.{significant}E{decimal_at}").parse().ok()?;
    let double = if negative { -double } else { double };
    Some((i64::from(double as i32), end))
}

/// RFC 822 `+hhmm` (`colon == false`) or `GMT+h:mm` (`colon == true`) offsets.
fn parse_numeric_zone(text: &[char], mut pos: usize, colon: bool) -> Option<(i64, usize)> {
    let digit = |pos: usize| text.get(pos).and_then(|c| c.to_digit(10)).map(i64::from);
    let mut hours = digit(pos)?;
    pos += 1;
    match digit(pos) {
        Some(d) => {
            hours = hours * 10 + d;
            pos += 1;
        }
        None if colon => {}
        None => return None,
    }
    if hours > 23 {
        return None;
    }
    if colon {
        (text.get(pos) == Some(&':')).then_some(())?;
        pos += 1;
    }
    let minutes = digit(pos)? * 10 + digit(pos + 1)?;
    if minutes > 59 {
        return None;
    }
    Some((hours * 60 + minutes, pos + 2))
}

/// The `Z` field after blanks were skipped from `start` to `pos`.
fn parse_zone(text: &[char], start: usize, pos: usize) -> Option<(i64, usize)> {
    let sign = |c: Option<&char>| match c {
        Some('+') => Some(1),
        Some('-') => Some(-1),
        _ => None,
    };
    if let Some(sign) = sign(text.get(pos)) {
        let (minutes, end) = parse_numeric_zone(text, pos + 1, false)?;
        return Some((sign * minutes, end));
    }
    let ci_prefix = |at: usize, name: &str| {
        let len = name.chars().count();
        text.get(at..at + len)
            .is_some_and(|t| {
                t.iter()
                    .zip(name.chars())
                    .all(|(&t, n)| java_eq_ignore_case(t, n))
            })
            .then_some(at + len)
    };
    if matches!(text.get(pos), Some('G' | 'g'))
        && let Some(after) = ci_prefix(start, "GMT")
    {
        return match sign(text.get(after)) {
            None => Some((0, after)),
            Some(sign) => {
                let (minutes, end) = parse_numeric_zone(text, after + 1, true)?;
                Some((sign * minutes, end))
            }
        };
    }
    // ponytail: of the JDK's zone display names only the parser's own zone (GMT) resolves here.
    // Other names (`PST`, `UTC`, ...) go through the JVM default zone and tzdb name tables, so
    // ZAP's result depends on its host; they fail here and the cookie expires at once.
    ci_prefix(pos, "Greenwich Mean Time")
        .or_else(|| ci_prefix(pos, "GMT"))
        .map(|end| (0, end))
}

fn parse_pattern(text: &[char], pattern: &[DateToken], two_digit_year: bool) -> Option<ParsedDate> {
    let mut date = ParsedDate::default();
    let mut pos = 0;
    for &token in pattern {
        if let Literal(literal) = token {
            for expected in literal.chars() {
                (text.get(pos) == Some(&expected)).then_some(())?;
                pos += 1;
            }
            continue;
        }
        // `subParse` skips blanks before every field, but names match at the original position.
        let start = pos;
        while matches!(text.get(pos), Some(' ' | '\t')) {
            pos += 1;
        }
        text.get(pos)?;
        let (value, end) = match token {
            Weekday => match_name(text, start, &WEEKDAYS).map(|(i, len)| (i, start + len))?,
            Month => match_name(text, start, &MONTHS).map(|(i, len)| (i + 1, start + len))?,
            Zone => parse_zone(text, start, pos)?,
            _ => {
                let (mut value, end) = parse_number(text, pos)?;
                let two_digits = end == pos + 2
                    && date_digit(text.get(pos)).is_some()
                    && date_digit(text.get(pos + 1)).is_some();
                if matches!(token, Year) && two_digit_year && two_digits {
                    value += if value < 70 { 2000 } else { 1900 };
                }
                (value, end)
            }
        };
        match token {
            Weekday => date.weekday = value,
            Month => date.month = value,
            Day => date.day = value,
            Year => date.year = value,
            Hour => date.hour = value,
            Minute => date.minute = value,
            Second => date.second = value,
            Zone => date.offset_minutes = value,
            Literal(_) => {}
        }
        pos = end;
    }
    Some(date)
}

fn is_gregorian(year: i64, month: i64, day: i64) -> bool {
    (year, month, day) >= (1582, 10, 15)
}

fn julian_day(year: i64, month: i64, day: i64, gregorian: bool) -> i64 {
    let a = (14 - month) / 12;
    let y = year + 4800 - a;
    let m = month + 12 * a - 3;
    let base = day + (153 * m + 2) / 5 + 365 * y + y / 4;
    if gregorian {
        base - y / 100 + y / 400 - 32045
    } else {
        base - 32083
    }
}

fn civil_from_julian_day(jdn: i64) -> (i64, i64, i64) {
    let mut f = jdn + 1401;
    if jdn >= 2_299_161 {
        f += (((4 * jdn + 274_277) / 146_097) * 3) / 4 - 38;
    }
    let e = 4 * f + 3;
    let g = (e % 1461) / 4;
    let h = 5 * g + 2;
    let day = (h % 153) / 5 + 1;
    let month = (h / 153 + 2) % 12 + 1;
    let year = e / 1461 - 4716 + (14 - month) / 12;
    (year, month, day)
}

fn days_in_month(year: i64, month: i64, gregorian: bool) -> i64 {
    match month {
        2 if year % 4 == 0 && (!gregorian || year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

const EPOCH_JULIAN_DAY: i64 = 2_440_588;
const DAY_MS: i64 = 86_400_000;

/// Validates like a non-lenient `GregorianCalendar` and returns epoch milliseconds.
fn date_millis(date: &ParsedDate) -> Option<i64> {
    let ParsedDate {
        year,
        month,
        day,
        hour,
        minute,
        second,
        ..
    } = *date;
    let gregorian = is_gregorian(year, month, day);
    let valid = (1..=292_278_994).contains(&year)
        && (1..=days_in_month(year, month, gregorian)).contains(&day)
        && (gregorian || (year, month, day) <= (1582, 10, 4))
        && (0..24).contains(&hour)
        && (0..60).contains(&minute)
        && (0..60).contains(&second)
        && (-13 * 60..=14 * 60).contains(&date.offset_minutes);
    let jdn = julian_day(year, month, day, gregorian);
    if !valid || (jdn + 1) % 7 != date.weekday {
        return None;
    }
    Some(
        (jdn - EPOCH_JULIAN_DAY) * DAY_MS
            + ((hour * 60 + minute - date.offset_minutes) * 60 + second) * 1000,
    )
}

/// The expiry instant `HttpCookie` reads from an `Expires` value.
fn expiry_millis(value: &str) -> Option<i64> {
    let text: Vec<char> = value.chars().collect();
    for (pattern, two_digit) in [
        (&DASHED, false),
        (&SPACED, false),
        (&ZONED, false),
        (&DASHED, true),
        (&SPACED, true),
        (&ZONED, true),
    ] {
        let Some(millis) = parse_pattern(&text, pattern, two_digit).and_then(|d| date_millis(&d))
        else {
            continue;
        };
        if !two_digit {
            return Some(millis);
        }
        let jdn = millis.div_euclid(DAY_MS) + EPOCH_JULIAN_DAY;
        let (year, month, day) = civil_from_julian_day(jdn);
        let year = year % 100 + if year % 100 < 70 { 2000 } else { 1900 };
        return Some(
            (julian_day(year, month, 1, true) + day - 1 - EPOCH_JULIAN_DAY) * DAY_MS
                + millis.rem_euclid(DAY_MS),
        );
    }
    None
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::web::message::header::{HttpRequestHeader, HttpResponseHeader};
    use crate::web::message::uri::oracle;
    use serde_json::{Value, json};

    /// The oracle's `dc(list)` columns for each cookie.
    pub(crate) fn dump(cookies: &[HttpCookie]) -> Value {
        cookies
            .iter()
            .map(|c| {
                json!([
                    c.name,
                    c.value,
                    c.domain,
                    c.path,
                    c.version,
                    if c.max_age.unsigned_abs() < 1 << 53 {
                        json!(c.max_age)
                    } else {
                        json!(c.max_age.to_string())
                    },
                    c.http_only,
                    c.secure,
                    c.portlist,
                    c.discard,
                    c.comment,
                    c.to_string()
                ])
            })
            .collect()
    }

    const ILLEGAL: &str = "EXC:IllegalArgumentException";

    fn response_cookies(raw: &str, domain: Option<&str>) -> Value {
        HttpResponseHeader::parse(raw).map_or(json!("EXC:HttpMalformedHeaderException"), |h| {
            dump(&h.http_cookies(domain))
        })
    }

    /// `expires` dates whose zone is a display name other than GMT's. The JDK resolves those
    /// through the JVM default zone and its tzdb name table (host-dependent); the port fails the
    /// date, so the cookie gets max-age 0.
    const ZONE_NAME_DATES: [&str; 5] = [
        "date:Wed Oct 21 2099 07:28:00 GMTUTC",
        "date:Wed Oct 21 2099 07:28:00 GMTPST",
        "date:Wed Oct 21 2099 07:28:00 GMTCET",
        "date:Wed Oct 21 2099 07:28:00 GMTEST",
        "date:Wed Oct 21 2099 07:28:00 GMTPacific Standard Time",
    ];

    #[test]
    fn matches_zap_oracle() {
        oracle::replay("cookie.jsonl", |key, expected| {
            if ZONE_NAME_DATES.contains(&key) {
                let (_, input) = key.split_once(':').expect("kind");
                assert_eq!(
                    parse_at(&format!("a=b; expires={input}"), 0).expect("cookie")[0].max_age,
                    0,
                    "{key}"
                );
                return expected.clone();
            }
            let (kind, input) = key.split_once(':').expect("kind");
            match kind {
                "cookie" => json!([
                    parse(input).map_or(json!(ILLEGAL), |c| dump(&c)),
                    response_cookies(
                        &format!("HTTP/1.1 200 OK\r\nSet-Cookie: {input}\r\n\r\n"),
                        Some("Ex.COM")
                    ),
                    response_cookies(
                        &format!(
                            "HTTP/1.1 200 OK\r\nSet-Cookie2: {input}\r\nSet-Cookie: z=1\r\n\r\n"
                        ),
                        None
                    ),
                ]),
                // The JDK takes the creation time between the recorded clock readings.
                "date" => {
                    let header = format!("a=b; expires={input}");
                    let max_age = |created: &Value| {
                        parse_at(&header, created.as_i64().expect("millis"))
                            .map_or(json!(ILLEGAL), |c| json!(c[0].max_age))
                    };
                    let (late, early) = (max_age(&expected[2]), max_age(&expected[1]));
                    let within = |v: &Value| v.as_i64().map(|v| (late.as_i64(), early.as_i64(), v));
                    let ok = expected[0] == late
                        || expected[0] == early
                        || matches!(within(&expected[0]), Some((Some(lo), Some(hi), v)) if lo <= v && v <= hi);
                    json!([
                        if ok {
                            expected[0].clone()
                        } else {
                            json!([late, early])
                        },
                        expected[1],
                        expected[2]
                    ])
                }
                "reqcookie" => {
                    let lines: Vec<String> = serde_json::from_str(input).expect("lines");
                    let raw: String = lines.iter().map(|l| format!("Cookie: {l}\r\n")).collect();
                    HttpRequestHeader::parse(
                        &format!("GET / HTTP/1.1\r\nHost: h\r\n{raw}\r\n"),
                        false,
                    )
                    .map_or(json!("EXC:HttpMalformedHeaderException"), |h| {
                        let params: Vec<Value> = h
                            .cookie_params()
                            .into_iter()
                            .map(|(n, v)| json!([n, v, 0]))
                            .collect();
                        json!([dump(&h.http_cookies()), params])
                    })
                }
                _ => panic!("unknown oracle kind {kind}"),
            }
        });
    }
}
