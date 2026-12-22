//! ZAP 2.17 `HttpHeader`, `HttpRequestHeader`, `HttpResponseHeader`, `HttpHeaderField` and
//! `HttpStatusCode` (Apache-2.0), parsed from the raw head string as the Java constructors do.

use super::cookie::{self, HttpCookie};
use super::uri::{Uri, java_parse_int, java_trim};
use regex::Regex;
use std::collections::HashMap;
use std::fmt;
use std::ops::Deref;
use std::sync::LazyLock;

pub const CRLF: &str = "\r\n";
pub const CONTENT_LENGTH: &str = "content-length";
pub const CONTENT_TYPE: &str = "content-type";
pub const COOKIE: &str = "cookie";
pub const SET_COOKIE: &str = "set-cookie";
pub const SET_COOKIE2: &str = "set-cookie2";
pub const HOST: &str = "host";

/// `HttpMalformedHeaderException`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpMalformedHeader;

impl fmt::Display for HttpMalformedHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("malformed HTTP header")
    }
}

impl std::error::Error for HttpMalformedHeader {}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HttpHeaderField {
    pub name: String,
    pub value: String,
}

impl fmt::Display for HttpHeaderField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[Name={}, Value={}]", self.name, self.value)
    }
}

/// The fields `HttpHeader.parse` builds, shared by requests and responses.
#[derive(Debug, Clone)]
pub struct HttpHeader {
    start_line: String,
    msg_header: String,
    fields: HashMap<String, Vec<String>>,
    content_length: i32,
}

fn normalised_header_name(name: &str) -> String {
    name.to_uppercase()
}

impl HttpHeader {
    fn parse(data: &str) -> Result<Self, HttpMalformedHeader> {
        let mut header = HttpHeader {
            start_line: String::new(),
            msg_header: String::new(),
            fields: HashMap::new(),
            content_length: -1,
        };
        if data.is_empty() {
            return Ok(header);
        }
        let mut normalised = String::with_capacity(data.len() + 16);
        let mut previous = '\0';
        for c in data.chars() {
            if c == '\n' && previous != '\r' {
                normalised.push('\r');
            }
            normalised.push(c);
            previous = c;
        }
        let mut lines: Vec<&str> = normalised.split(CRLF).collect();
        while lines.last() == Some(&"") {
            lines.pop();
        }
        let (start_line, rest) = lines.split_first().ok_or(HttpMalformedHeader)?;
        header.start_line = (*start_line).to_string();
        for line in rest.iter().filter(|line| !line.is_empty()) {
            let (name, value) = line.split_once(':').ok_or(HttpMalformedHeader)?;
            let (name, value) = (java_trim(name), java_trim(value));
            if name.eq_ignore_ascii_case(CONTENT_LENGTH)
                && let Some(length) = java_parse_int(value)
            {
                header.content_length = length;
            }
            header
                .msg_header
                .push_str(&format!("{name}: {value}{CRLF}"));
            header
                .fields
                .entry(normalised_header_name(name))
                .or_default()
                .push(value.to_string());
        }
        Ok(header)
    }

    /// `getHeaderValues(name)`: every value, in order, matched case-insensitively.
    pub fn header_values(&self, name: &str) -> &[String] {
        self.fields
            .get(&normalised_header_name(name))
            .map_or(&[], Vec::as_slice)
    }

    /// `getHeader(name)`: the first value.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.header_values(name).first().map(String::as_str)
    }

    /// `getHeaders()`: every field in received order with the original name case.
    pub fn headers(&self) -> Vec<HttpHeaderField> {
        self.msg_header
            .split(CRLF)
            .filter_map(|line| line.split_once(':'))
            .map(|(name, value)| HttpHeaderField {
                name: java_trim(name).to_string(),
                value: java_trim(value).to_string(),
            })
            .collect()
    }

    /// `getHeadersAsString()`: `Name: value\r\n` per field.
    pub fn headers_as_string(&self) -> &str {
        &self.msg_header
    }

    /// `hasContentType(types)`: true when no types are given.
    pub fn has_content_type(&self, types: &[&str]) -> bool {
        if types.is_empty() {
            return true;
        }
        self.normalised_content_type_value()
            .is_some_and(|value| types.iter().any(|t| value.contains(t)))
    }

    pub fn normalised_content_type_value(&self) -> Option<String> {
        self.header(CONTENT_TYPE).map(str::to_lowercase)
    }

    pub fn charset(&self) -> Option<String> {
        static CHARSET: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(
                r#"[Cc][Hh][Aa][Rr][Ss][Ee][Tt] *= *(?:'([^';\t\n\x0B\x0C\r ]+)|"?([^";\t\n\x0B\x0C\r ]+)"?)"#,
            )
            .expect("charset pattern")
        });
        let caps = CHARSET.captures(self.header(CONTENT_TYPE)?)?;
        caps.get(2)
            .or_else(|| caps.get(1))
            .map(|m| m.as_str().to_string())
    }
}

fn status_line() -> &'static Regex {
    static STATUS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"([Hh][Tt][Tt][Pp]/[0-9]+(?:\.[0-9]+)?) +([0-9]{3}) *([^\x00-\x1f\r\n]*)")
            .expect("status line pattern")
    });
    &STATUS
}

fn request_line() -> &'static Regex {
    static REQUEST: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"([A-Za-z0-9_]+) +([^\r\n]+) +([Hh][Tt][Tt][Pp]/[0-9]+(?:\.[0-9]+)?)")
            .expect("request line pattern")
    });
    &REQUEST
}

#[derive(Debug, Clone)]
pub struct HttpResponseHeader {
    header: HttpHeader,
    version: String,
    status_code: i32,
    reason_phrase: String,
}

impl Deref for HttpResponseHeader {
    type Target = HttpHeader;

    fn deref(&self) -> &HttpHeader {
        &self.header
    }
}

impl HttpResponseHeader {
    /// `new HttpResponseHeader()`: a message without response yet.
    pub fn empty() -> Self {
        HttpResponseHeader {
            header: HttpHeader::parse("").expect("empty header"),
            version: String::new(),
            status_code: 0,
            reason_phrase: String::new(),
        }
    }

    /// `new HttpResponseHeader(data)`.
    pub fn parse(data: &str) -> Result<Self, HttpMalformedHeader> {
        let header = HttpHeader::parse(data)?;
        let caps = status_line()
            .captures(&header.start_line)
            .ok_or(HttpMalformedHeader)?;
        let status_code = caps[2].parse().map_err(|_| HttpMalformedHeader)?;
        Ok(HttpResponseHeader {
            version: caps[1].to_string(),
            status_code,
            reason_phrase: caps[3].to_string(),
            header,
        })
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn status_code(&self) -> i32 {
        self.status_code
    }

    pub fn reason_phrase(&self) -> &str {
        &self.reason_phrase
    }

    pub fn prime_header(&self) -> String {
        let mut prime = format!("{} {}", self.version, self.status_code);
        if !self.reason_phrase.is_empty() {
            prime.push(' ');
            prime.push_str(&self.reason_phrase);
        }
        prime
    }

    /// `getContentLength()`: zero for bodiless statuses and for a missing length outside 2xx.
    pub fn content_length(&self) -> i32 {
        let len = self.header.content_length;
        let code = self.status_code;
        if (100..200).contains(&code) || code == status::NO_CONTENT || code == status::NOT_MODIFIED
        {
            0
        } else if (200..300).contains(&code) || len > 0 {
            len
        } else {
            0
        }
    }

    pub fn is_image(&self) -> bool {
        self.has_content_type(&["image"])
    }

    pub fn is_text(&self) -> bool {
        self.has_content_type(&["text", "html", "javascript", "json", "xml"])
    }

    pub fn is_html(&self) -> bool {
        self.has_content_type(&["html"])
    }

    pub fn is_xml(&self) -> bool {
        self.has_content_type(&["xml"])
    }

    pub fn is_json(&self) -> bool {
        self.has_content_type(&["json"])
    }

    pub fn is_java_script(&self) -> bool {
        self.has_content_type(&["javascript"])
    }

    pub fn is_css(&self) -> bool {
        self.has_content_type(&["css"])
    }

    /// `getHttpCookies(defaultDomain)`: `Set-Cookie` then `Set-Cookie2` cookies.
    pub fn http_cookies(&self, default_domain: Option<&str>) -> Vec<HttpCookie> {
        self.header_values(SET_COOKIE)
            .iter()
            .chain(self.header_values(SET_COOKIE2))
            .flat_map(|value| cookie::parse_set_cookie(value, default_domain))
            .collect()
    }
}

impl fmt::Display for HttpResponseHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{CRLF}{}{CRLF}", self.prime_header(), self.msg_header)
    }
}

#[derive(Debug, Clone)]
pub struct HttpRequestHeader {
    header: HttpHeader,
    method: String,
    uri: Uri,
    version: String,
    host_name: Option<String>,
    host_port: i32,
    secure: bool,
}

impl Deref for HttpRequestHeader {
    type Target = HttpHeader;

    fn deref(&self) -> &HttpHeader {
        &self.header
    }
}

/// Character.digit(unit, 16) != -1 for the units `Integer.parseInt(hex, 16)` reads.
fn java_hex_digit(unit: u16) -> bool {
    char::from_u32(unit.into()).is_some_and(|c| {
        c.is_ascii_hexdigit()
            || ('\u{ff21}'..='\u{ff26}').contains(&c)
            || ('\u{ff41}'..='\u{ff46}').contains(&c)
            || java_parse_int(&c.to_string()).is_some()
    })
}

/// `HttpRequestHeader.parseURI`: escapes delimiters, unwise chars, spaces and stray `%`.
fn parse_request_uri(s: &str) -> Result<Uri, HttpMalformedHeader> {
    let mut out = String::with_capacity(s.len());
    for (i, c) in s.char_indices() {
        match c {
            '<' | '>' | '#' | '"' | '{' | '}' | '|' | '\\' | '^' | '[' | ']' | '`' => {
                out.push_str(&format!("%{:02X}", c as u32));
            }
            '%' => {
                let hex: Vec<u16> = s[i + 1..].encode_utf16().take(2).collect();
                let valid = match hex[..] {
                    [0x2b | 0x2d, digit] => java_hex_digit(digit),
                    [a, b] => java_hex_digit(a) && java_hex_digit(b),
                    _ => false,
                };
                out.push_str(if valid { "%" } else { "%25" });
            }
            ' ' => out.push_str("%20"),
            c => out.push(c),
        }
    }
    Uri::new(&out, true).map_err(|_| HttpMalformedHeader)
}

fn host_port(port: i32, secure: bool) -> i32 {
    match port {
        p if p > -1 => p,
        _ if secure => 443,
        _ => 80,
    }
}

impl HttpRequestHeader {
    /// `new HttpRequestHeader(data, isSecure)`; `new HttpRequestHeader(data)` passes `false`.
    pub fn parse(data: &str, is_secure: bool) -> Result<Self, HttpMalformedHeader> {
        let header = HttpHeader::parse(data)?;
        let caps = request_line()
            .captures(&header.start_line)
            .ok_or(HttpMalformedHeader)?;
        let (method, target, version) = (&caps[1], &caps[2], &caps[3]);
        let mut secure = is_secure;
        let (uri, host_name, port) = if method.eq_ignore_ascii_case("CONNECT") {
            let skip = target
                .char_indices()
                .nth(2)
                .map_or(target.len(), |(i, _)| i);
            let (host_name, port) = match target[skip..].find(':').map(|i| i + skip) {
                Some(pos) => (
                    java_trim(&target[..pos]),
                    java_parse_int(&target[pos + 1..]).unwrap_or(-1),
                ),
                None => (java_trim(target), -1),
            };
            let uri = Uri::from_authority(target).map_err(|_| HttpMalformedHeader)?;
            let host_name = match uri.host() {
                Ok(Some(host)) => Some(host),
                _ => Some(host_name.to_string()),
            };
            (uri, host_name, port)
        } else {
            let mut uri = parse_request_uri(target)?;
            if uri.scheme().is_none_or(str::is_empty) {
                let host = header.header(HOST).unwrap_or("null");
                uri = Uri::new(&format!("http://{host}{uri}"), true)
                    .map_err(|_| HttpMalformedHeader)?;
            }
            if secure && uri.scheme().is_some_and(|s| s.eq_ignore_ascii_case("http")) {
                uri = Uri::new(&uri.to_string().replacen("http", "https", 1), true)
                    .map_err(|_| HttpMalformedHeader)?;
            }
            if uri
                .scheme()
                .is_some_and(|s| s.eq_ignore_ascii_case("https"))
            {
                secure = true;
            }
            let host_name = uri.host().map_err(|_| HttpMalformedHeader)?;
            let port = uri.port();
            (uri, host_name, port)
        };
        Ok(HttpRequestHeader {
            method: method.to_string(),
            version: version.to_string(),
            host_port: host_port(port, secure),
            uri,
            host_name,
            secure,
            header,
        })
    }

    pub fn method(&self) -> &str {
        &self.method
    }

    pub fn uri(&self) -> &Uri {
        &self.uri
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn host_name(&self) -> Option<&str> {
        self.host_name.as_deref()
    }

    pub fn host_port(&self) -> i32 {
        self.host_port
    }

    pub fn is_secure(&self) -> bool {
        self.secure
    }

    pub fn prime_header(&self) -> String {
        format!("{} {} {}", self.method, self.uri, self.version)
    }

    /// `getContentLength()`: zero when no valid `Content-Length` was received.
    pub fn content_length(&self) -> i32 {
        match self.header.content_length {
            -1 => 0,
            len => len,
        }
    }

    fn path_ends_with(&self, extensions: &[&str]) -> bool {
        let Ok(Some(path)) = self.uri.path() else {
            return false;
        };
        let path = path.as_bytes();
        extensions.iter().any(|ext| {
            path.len() > ext.len()
                && path[path.len() - ext.len() - 1] == b'.'
                && path[path.len() - ext.len()..].eq_ignore_ascii_case(ext.as_bytes())
        })
    }

    pub fn is_image(&self) -> bool {
        self.path_ends_with(&[
            "bmp", "ico", "jpg", "jpeg", "gif", "tiff", "tif", "png", "svg",
        ])
    }

    pub fn is_css(&self) -> bool {
        self.path_ends_with(&["css"])
    }

    /// `getCookieParams()`: the `Cookie` header pairs as (name, value), sorted and deduplicated.
    pub fn cookie_params(&self) -> Vec<(&str, &str)> {
        cookie::cookie_params(self.header_values(COOKIE))
    }

    /// `getHttpCookies()`: the `Cookie` header pairs as `HttpCookie`s, sorted and deduplicated.
    pub fn http_cookies(&self) -> Vec<HttpCookie> {
        cookie::parse_cookie_headers(self.header_values(COOKIE))
    }
}

impl fmt::Display for HttpRequestHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{CRLF}{}{CRLF}", self.prime_header(), self.msg_header)
    }
}

/// `HttpStatusCode`.
pub mod status {
    pub const CONTINUE: i32 = 100;
    pub const SWITCHING_PROTOCOLS: i32 = 101;
    pub const OK: i32 = 200;
    pub const CREATED: i32 = 201;
    pub const ACCEPTED: i32 = 202;
    pub const NON_AUTHORITATIVE_INFORMATION: i32 = 203;
    pub const NO_CONTENT: i32 = 204;
    pub const RESET_CONTENT: i32 = 205;
    pub const PARTIAL_CONTENT: i32 = 206;
    pub const MULTIPLE_CHOICES: i32 = 300;
    pub const MOVED_PERMANENTLY: i32 = 301;
    pub const FOUND: i32 = 302;
    pub const SEE_OTHER: i32 = 303;
    pub const NOT_MODIFIED: i32 = 304;
    pub const USE_PROXY: i32 = 305;
    pub const TEMPORARY_REDIRECT: i32 = 306;
    pub const BAD_REQUEST: i32 = 400;
    pub const UNAUTHORIZED: i32 = 401;
    pub const PAYMENT_REQUIRED: i32 = 402;
    pub const FORBIDDEN: i32 = 403;
    pub const NOT_FOUND: i32 = 404;
    pub const METHOD_NOT_ALLOWED: i32 = 405;
    pub const NOT_ACCEPTABLE: i32 = 406;
    pub const PROXY_AUTHENTICATION_REQUIRED: i32 = 407;
    pub const REQUEST_TIME_OUT: i32 = 408;
    pub const CONFLICT: i32 = 409;
    pub const GONE: i32 = 410;
    pub const LENGTH_REQUIRED: i32 = 411;
    pub const PRECONDITION_FAILED: i32 = 412;
    pub const REQUEST_ENTITY_TOO_LARGE: i32 = 413;
    pub const REQUEST_URI_TOO_LARGE: i32 = 414;
    pub const UNSUPPORTED_MEDIA_TYPE: i32 = 415;
    pub const REQUESTED_RANGE_NOT_SATISFIABLE: i32 = 416;
    pub const EXPECTATION_FAILED: i32 = 417;
    pub const INTERNAL_SERVER_ERROR: i32 = 500;
    pub const NOT_IMPLEMENTED: i32 = 501;
    pub const BAD_GATEWAY: i32 = 502;
    pub const SERVICE_UNAVAILABLE: i32 = 503;
    pub const GATEWAY_TIMEOUT: i32 = 504;
    pub const HTTP_VERSION_NOT_SUPPORTED: i32 = 505;

    pub fn is_informational(code: i32) -> bool {
        (100..200).contains(&code)
    }

    pub fn is_success(code: i32) -> bool {
        (200..300).contains(&code)
    }

    pub fn is_redirection(code: i32) -> bool {
        (300..400).contains(&code)
    }

    pub fn is_client_error(code: i32) -> bool {
        (400..500).contains(&code)
    }

    /// Any code from 500 up, including non-standard ones such as 999.
    pub fn is_server_error(code: i32) -> bool {
        code >= 500
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::message::cookie::tests::dump as dump_cookies;
    use crate::web::message::uri::oracle;
    use serde_json::{Value, json};

    const MALFORMED: &str = "EXC:HttpMalformedHeaderException";

    const LOOKUPS: [&str; 12] = [
        "x",
        "X",
        "content-length",
        "Content-Type",
        "I",
        "\u{131}",
        "STRASSE",
        "stra\u{df}e",
        "X-SS",
        "x-\u{df}",
        "",
        "set-cookie",
    ];

    fn dump_response(h: &HttpResponseHeader) -> Value {
        let fields: Vec<Value> = h
            .headers()
            .into_iter()
            .map(|f| json!([f.name, f.value]))
            .collect();
        let lookups: Vec<Value> = LOOKUPS
            .iter()
            .map(|name| {
                let values = h.header_values(name);
                json!([
                    h.header(name),
                    values.len(),
                    (!values.is_empty()).then_some(values.len())
                ])
            })
            .collect();
        json!([
            h.status_code(),
            h.reason_phrase(),
            h.version(),
            h.prime_header(),
            h.to_string(),
            h.headers_as_string(),
            fields,
            h.content_length(),
            h.charset(),
            h.normalised_content_type_value(),
            [
                h.is_html(),
                h.is_text(),
                h.is_xml(),
                h.is_java_script(),
                h.is_css(),
                h.is_json(),
                h.is_image(),
                h.has_content_type(&[]),
                h.has_content_type(&["html", "css"]),
                h.has_content_type(&[""])
            ],
            lookups
        ])
    }

    fn dump_request(h: &HttpRequestHeader) -> Value {
        json!([
            h.method(),
            h.uri().to_string(),
            h.host_name(),
            h.host_port(),
            h.is_secure(),
            h.version(),
            h.prime_header(),
            h.to_string(),
            h.headers_as_string(),
            h.content_length(),
            h.is_image(),
            h.is_css(),
            dump_cookies(&h.http_cookies()),
            h.header(HOST)
        ])
    }

    #[test]
    fn matches_zap_oracle() {
        oracle::replay("header.jsonl", |key, _| {
            let (kind, rest) = key.split_once(':').expect("kind");
            match kind {
                "resp" => {
                    HttpResponseHeader::parse(rest).map_or(json!(MALFORMED), |h| dump_response(&h))
                }
                "req" => {
                    let (secure, raw) = rest.split_once(':').expect("secure");
                    HttpRequestHeader::parse(raw, secure == "true")
                        .map_or(json!(MALFORMED), |h| dump_request(&h))
                }
                "status" => {
                    let code: i32 = rest.parse().expect("code");
                    json!([
                        status::is_informational(code),
                        status::is_success(code),
                        status::is_redirection(code),
                        status::is_client_error(code),
                        status::is_server_error(code)
                    ])
                }
                _ => panic!("unknown oracle kind {kind}"),
            }
        });
    }
}
