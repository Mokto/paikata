//! HTTP/1.1 framing as httpcore5 5.4.3 does it with the configuration `HttpSenderApache` sets up
//! (lenient header lines, no line or header-count limits, UTF-8 with replacement), Apache-2.0.

use super::Error;
use crate::web::message::uri::{java_digit, java_parse_int, java_parse_long, java_utf8};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

// ponytail: Java buffers heads and bodies without limit; these caps make an oversized response a
// failed send (unknown), never a truncated page.
pub(super) const MAX_HEAD: usize = 8 << 20;
pub(super) const MAX_BODY: usize = 64 << 20;

pub(super) trait Stream: Read + Write + Send {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
}

impl Stream for TcpStream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, timeout)
    }
}

/// A connection with the session input buffer that outlives each response.
pub(super) struct Conn {
    pub(super) stream: Box<dyn Stream>,
    buf: Vec<u8>,
    pos: usize,
    head: usize,
}

impl Conn {
    pub(super) fn new(stream: Box<dyn Stream>) -> Self {
        Self {
            stream,
            buf: Vec::new(),
            pos: 0,
            head: 0,
        }
    }

    /// Reads more input; `Ok(0)` at end of stream.
    fn fill(&mut self) -> Result<usize, Error> {
        if self.pos > 0 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        let len = self.buf.len();
        self.buf.resize(len + 8192, 0);
        let read = self.stream.read(&mut self.buf[len..]);
        self.buf.truncate(len + *read.as_ref().unwrap_or(&0));
        read.map_err(Error::io)
    }

    /// `BHttpConnectionBase.isStale`: end of stream within a millisecond.
    pub(super) fn is_stale(&mut self) -> bool {
        if self
            .stream
            .set_read_timeout(Some(Duration::from_millis(1)))
            .is_err()
        {
            return true;
        }
        match self.fill() {
            Ok(n) => n == 0,
            Err(e) => !e.timed_out(),
        }
    }

    /// `SessionInputBufferImpl.readLine`: up to LF, without the LF and one preceding CR;
    /// `None` at end of stream with nothing read.
    fn read_line(&mut self) -> Result<Option<Vec<u8>>, Error> {
        let mut scanned = 0;
        loop {
            let found = self.buf[self.pos + scanned..]
                .iter()
                .position(|&b| b == b'\n');
            let end = match found {
                Some(i) => self.pos + scanned + i,
                None => {
                    scanned = self.buf.len() - self.pos;
                    if self.head + scanned > MAX_HEAD {
                        return Err(Error::too_large("response head"));
                    }
                    if self.fill()? > 0 {
                        continue;
                    }
                    if scanned == 0 {
                        return Ok(None);
                    }
                    self.buf.len()
                }
            };
            let mut line = self.buf[self.pos..end].to_vec();
            self.pos = (end + 1).min(self.buf.len());
            self.head += line.len() + 1;
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok(Some(line));
        }
    }

    /// Up to `max` bytes; empty at end of stream.
    fn read_some(&mut self, max: usize) -> Result<&[u8], Error> {
        if self.pos == self.buf.len() && self.fill()? == 0 {
            return Ok(&[]);
        }
        let n = max.min(self.buf.len() - self.pos);
        self.pos += n;
        Ok(&self.buf[self.pos - n..self.pos])
    }
}

pub(super) fn is_ws(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

/// `Character.isWhitespace`.
pub(super) fn java_whitespace(c: char) -> bool {
    (c.is_whitespace() && !matches!(c, '\u{85}' | '\u{a0}' | '\u{2007}' | '\u{202f}'))
        || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// `TextUtils.isBlank`.
pub(super) fn is_blank(s: &str) -> bool {
    s.chars().all(java_whitespace)
}

fn skip_ws(buf: &[char], pos: &mut usize) {
    while *pos < buf.len() && is_ws(buf[*pos]) {
        *pos += 1;
    }
}

/// `Tokenizer.parseToken`: up to a delimiter, whitespace runs collapsed to one space.
pub(super) fn parse_token(buf: &[char], pos: &mut usize, delim: impl Fn(char) -> bool) -> String {
    let mut dst = String::new();
    let mut whitespace = false;
    while *pos < buf.len() {
        let c = buf[*pos];
        if delim(c) {
            break;
        } else if is_ws(c) {
            skip_ws(buf, pos);
            whitespace = true;
        } else {
            if whitespace && !dst.is_empty() {
                dst.push(' ');
            }
            while *pos < buf.len() && !delim(buf[*pos]) && !is_ws(buf[*pos]) {
                dst.push(buf[*pos]);
                *pos += 1;
            }
            whitespace = false;
        }
    }
    dst
}

/// `CharArrayBuffer.substringTrimmed`.
pub(super) fn trimmed(buf: &[char], from: usize) -> String {
    let rest = &buf[from..];
    let start = rest.iter().position(|&c| !is_ws(c)).unwrap_or(rest.len());
    let end = rest
        .iter()
        .rposition(|&c| !is_ws(c))
        .map_or(start, |i| i + 1);
    rest[start..end].iter().collect()
}

/// Comma-separated tokens of every header named `name`, as `MessageSupport.parseTokens` and
/// `BasicTokenIterator` yield them (blank tokens dropped).
pub(super) fn tokens<'a>(
    headers: &'a [(String, String)],
    name: &'a str,
) -> impl Iterator<Item = String> + 'a {
    named(headers, name).flat_map(|value| {
        let buf: Vec<char> = value.chars().collect();
        let mut pos = 0;
        let mut out = Vec::new();
        while pos < buf.len() {
            out.push(parse_token(&buf, &mut pos, |c| c == ','));
            if pos < buf.len() && buf[pos] == ',' {
                pos += 1;
            }
        }
        out.into_iter().filter(|t| !is_blank(t))
    })
}

pub(super) fn named<'a, 'n>(
    headers: &'a [(String, String)],
    name: &'n str,
) -> impl Iterator<Item = &'a str> + use<'a, 'n> {
    headers
        .iter()
        .filter(move |(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// `ParseException(description, buffer, 0, len, offset)` message.
fn parse_error(description: &str, buf: &[char], offset: Option<usize>) -> String {
    let mut message = description.to_string();
    if let Some(offset) = offset {
        let units: usize = buf[..offset].iter().map(|c| c.len_utf16()).sum();
        message.push_str(&format!("; error at offset {units}"));
    }
    let len: usize = buf.iter().map(|c| c.len_utf16()).sum();
    if len < 1024 {
        message.push_str(&format!(": <{}>", buf.iter().collect::<String>()));
    }
    message
}

#[derive(Debug)]
pub(super) struct Head {
    pub(super) major: i32,
    pub(super) minor: i32,
    pub(super) code: i32,
    pub(super) reason: String,
    pub(super) headers: Vec<(String, String)>,
}

impl Head {
    pub(super) fn version(&self) -> String {
        format!("HTTP/{}.{}", self.major, self.minor)
    }

    pub(super) fn count(&self, name: &str) -> usize {
        named(&self.headers, name).count()
    }

    pub(super) fn first(&self, name: &str) -> Option<&str> {
        named(&self.headers, name).next()
    }
}

/// `BasicLineParser.parseStatusLine` with `ProtocolVersionParser` and `HttpVersion.get`.
fn parse_status_line(buf: &[char]) -> Result<(i32, i32, i32, String), Error> {
    let fail = |description: &str, pos| {
        Error::http("ParseException", parse_error(description, buf, Some(pos)))
    };
    let mut pos = 0;
    skip_ws(buf, &mut pos);
    if pos + 8 > buf.len() || buf[pos..pos + 5] != ['H', 'T', 'T', 'P', '/'] {
        return Err(fail("Invalid protocol version", pos));
    }
    pos += 5;
    let major = parse_token(buf, &mut pos, |c| matches!(c, '.' | ' ' | '\t'));
    let major =
        java_parse_int(&major).ok_or_else(|| fail("Invalid HTTP major version number", pos))?;
    let minor = if pos < buf.len() && buf[pos] == '.' {
        pos += 1;
        let minor = parse_token(buf, &mut pos, |c| matches!(c, ' ' | '\t'));
        java_parse_int(&minor).ok_or_else(|| fail("Invalid HTTP minor version number", pos))?
    } else {
        major
    };
    if major < 0 || minor < 0 {
        let which = if major < 0 { "major" } else { "minor" };
        return Err(Error::runtime(format!(
            "java.lang.IllegalArgumentException: Protocol {which} version may not be negative"
        )));
    }
    skip_ws(buf, &mut pos);
    let mut code = 0;
    for _ in 0..3 {
        match buf.get(pos).and_then(|c| c.to_digit(10)) {
            Some(d) => code = code * 10 + d as i32,
            None => return Err(fail("Status line contains invalid status code", pos)),
        }
        pos += 1;
    }
    if pos < buf.len() {
        if !is_ws(buf[pos]) {
            return Err(fail("Status line contains invalid status code", pos));
        }
        pos += 1;
    }
    skip_ws(buf, &mut pos);
    Ok((major, minor, code, trimmed(buf, pos)))
}

/// `BasicLineParser.parseHeader` behind `LenientMessageParserFactory`: a malformed line becomes
/// a header named after the whole line with an empty value.
fn parse_header(buf: &[char]) -> (String, String) {
    let mut pos = 0;
    skip_ws(buf, &mut pos);
    let name = parse_token(buf, &mut pos, |c| c == ':');
    if pos == 0 || pos == buf.len() || buf[pos] != ':' || name.is_empty() || is_ws(buf[pos - 1]) {
        return (buf.iter().collect(), String::new());
    }
    (name, trimmed(buf, pos + 1))
}

fn decode(line: &[u8]) -> Vec<char> {
    java_utf8(line).chars().collect()
}

/// `DefaultHttpResponseParser.parse` and `DefaultBHttpClientConnection.receiveResponseHeader`.
pub(super) fn read_head(conn: &mut Conn, host: &str) -> Result<Head, Error> {
    conn.head = 0;
    let mut status = None;
    for _ in 0..10 {
        match conn.read_line()? {
            None => return Err(Error::no_response(host)),
            Some(line) if !line.is_empty() => {
                status = Some(parse_status_line(&decode(&line))?);
                break;
            }
            Some(_) => {}
        }
    }
    let (major, minor, code, reason) = status.ok_or_else(|| {
        Error::io_class(
            "org.apache.hc.core5.http.MessageConstraintException",
            "Maximum empty line limit exceeded",
        )
    })?;
    let mut lines: Vec<Vec<char>> = Vec::new();
    while let Some(line) = conn.read_line()? {
        if line.is_empty() {
            break;
        }
        let line = decode(&line);
        match lines.last_mut() {
            Some(previous) if line[0] == ' ' || line[0] == '\t' => {
                let start = line
                    .iter()
                    .position(|&c| c != ' ' && c != '\t')
                    .unwrap_or(line.len());
                previous.push(' ');
                previous.extend_from_slice(&line[start..]);
            }
            _ => lines.push(line),
        }
    }
    if major >= 2 {
        return Err(Error::http(
            "UnsupportedHttpVersionException",
            format!("Unsupported version: HTTP/{major}.{minor}"),
        ));
    }
    if code < 100 {
        return Err(Error::http(
            "ProtocolException",
            format!("Invalid response: {code}"),
        ));
    }
    Ok(Head {
        major,
        minor,
        code,
        reason,
        headers: lines.iter().map(|l| parse_header(l)).collect(),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Framing {
    None,
    Length(u64),
    Chunked,
    Eof,
}

/// `DefaultContentLengthStrategy.determineLength`.
pub(super) fn framing(head: &Head) -> Result<Framing, Error> {
    if let Some(te) = head.first("Transfer-Encoding") {
        let mut chunked = None;
        for token in tokens(&head.headers, "Transfer-Encoding") {
            chunked = Some(token.eq_ignore_ascii_case("chunked") && chunked.is_none());
        }
        if chunked == Some(true) {
            return Ok(Framing::Chunked);
        }
        return Err(Error::http(
            "NotImplementedException",
            format!("Unsupported transfer encoding: {te}"),
        ));
    }
    if head.count("Content-Length") > 1 {
        return Err(Error::http(
            "ProtocolException",
            "Multiple Content-Length headers".into(),
        ));
    }
    match head.first("Content-Length") {
        Some(s) => match java_parse_long(s) {
            Some(len) if len < 0 => Err(Error::http(
                "ProtocolException",
                format!("Negative content length: {s}"),
            )),
            Some(0) => Ok(Framing::None),
            Some(len) => Ok(Framing::Length(len as u64)),
            None => Err(Error::http(
                "ProtocolException",
                format!("Invalid content length: {s}"),
            )),
        },
        None => Ok(Framing::Eof),
    }
}

/// `Long.parseLong(s, 16)`.
fn parse_hex(s: &str) -> Option<i64> {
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
        let digit = match unit {
            0x30..=0x39 => i128::from(unit - 0x30),
            0x41..=0x46 => i128::from(unit - 0x41 + 10),
            0x61..=0x66 => i128::from(unit - 0x61 + 10),
            0xff21..=0xff26 => i128::from(unit - 0xff21 + 10),
            0xff41..=0xff46 => i128::from(unit - 0xff41 + 10),
            _ => java_digit(unit)?,
        };
        value = value * 16 + digit;
        if (negative && -value < i128::from(i64::MIN)) || (!negative && value > i64::MAX.into()) {
            return None;
        }
    }
    Some(if negative { -value } else { value } as i64)
}

fn premature(message: String) -> Error {
    Error::io_class(
        "org.apache.hc.core5.http.ConnectionClosedException",
        &message,
    )
}

fn malformed_chunk(message: String) -> Error {
    Error::io_class(
        "org.apache.hc.core5.http.MalformedChunkCodingException",
        &message,
    )
}

/// The response body as `HttpSenderApache.getBytes` buffers it. A "Premature end" leaves the
/// bytes read so far; any other failure fails the send. Returns whether the stream ended cleanly.
pub(super) fn read_body(conn: &mut Conn, framing: Framing) -> Result<(Vec<u8>, bool), Error> {
    let mut body = Vec::new();
    let result = match framing {
        Framing::None => Ok(()),
        Framing::Length(len) => read_length(conn, len, &mut body),
        Framing::Eof => loop {
            let chunk = conn.read_some(4096)?;
            if chunk.is_empty() {
                break Ok(());
            }
            push(&mut body, chunk)?;
        },
        Framing::Chunked => read_chunked(conn, &mut body),
    };
    match result {
        Ok(()) => Ok((body, true)),
        Err(e) if e.message.starts_with("Premature end") => Ok((body, false)),
        Err(e) => Err(e),
    }
}

fn push(body: &mut Vec<u8>, chunk: &[u8]) -> Result<(), Error> {
    if body.len() + chunk.len() > MAX_BODY {
        return Err(Error::too_large("response body"));
    }
    body.extend_from_slice(chunk);
    Ok(())
}

fn read_length(conn: &mut Conn, len: u64, body: &mut Vec<u8>) -> Result<(), Error> {
    if len > i32::MAX as u64 {
        return Err(Error::runtime(format!(
            "java.lang.IllegalArgumentException: HTTP entity too large to be buffered in memory): {len} is out of range [-1, {}]",
            i32::MAX
        )));
    }
    let mut pos = 0;
    while pos < len {
        let chunk = conn.read_some((len - pos).min(4096) as usize)?;
        if chunk.is_empty() {
            return Err(premature(format!(
                "Premature end of Content-Length delimited message body (expected: {len}; received: {pos})"
            )));
        }
        pos += chunk.len() as u64;
        push(body, chunk)?;
    }
    Ok(())
}

/// `ChunkedInputStream`.
fn read_chunked(conn: &mut Conn, body: &mut Vec<u8>) -> Result<(), Error> {
    let mut first = true;
    loop {
        if !first {
            match conn.read_line()? {
                None => return Err(malformed_chunk("CRLF expected at end of chunk".into())),
                Some(line) if !line.is_empty() => {
                    return Err(malformed_chunk(
                        "Unexpected content at the end of chunk".into(),
                    ));
                }
                Some(_) => {}
            }
        }
        first = false;
        let Some(line) = conn.read_line()? else {
            return Err(premature(
                "Premature end of chunk coded message body: closing chunk expected".into(),
            ));
        };
        let line = decode(&line);
        let end = line.iter().position(|&c| c == ';').unwrap_or(line.len());
        let size = trimmed(&line[..end], 0);
        let size =
            parse_hex(&size).ok_or_else(|| malformed_chunk(format!("Bad chunk header: {size}")))?;
        if size < 0 {
            return Err(malformed_chunk("Negative chunk size".into()));
        }
        if size == 0 {
            return read_trailers(conn);
        }
        let mut pos = 0;
        while pos < size {
            let chunk = conn.read_some((size - pos).min(4096) as usize)?;
            if chunk.is_empty() {
                return Err(Error::io_class(
                    "org.apache.hc.core5.http.TruncatedChunkException",
                    &format!("Truncated chunk (expected size: {size}; actual size: {pos})"),
                ));
            }
            pos += chunk.len() as i64;
            push(body, chunk)?;
        }
    }
}

/// `AbstractMessageParser.parseHeaders` with `LazyLineParser` (strict `BufferedHeader`).
fn read_trailers(conn: &mut Conn) -> Result<(), Error> {
    let mut lines: Vec<Vec<char>> = Vec::new();
    while let Some(line) = conn.read_line()? {
        if line.is_empty() {
            break;
        }
        let line = decode(&line);
        match lines.last_mut() {
            Some(previous) if line[0] == ' ' || line[0] == '\t' => {
                let start = line
                    .iter()
                    .position(|&c| c != ' ' && c != '\t')
                    .unwrap_or(line.len());
                previous.push(' ');
                previous.extend_from_slice(&line[start..]);
            }
            _ => lines.push(line),
        }
    }
    for line in &lines {
        let invalid = |offset| {
            let cause = parse_error("Invalid header", line, offset);
            malformed_chunk(format!("Invalid trailing header: {cause}"))
                .caused_by(format!("org.apache.hc.core5.http.ParseException: {cause}"))
        };
        let colon = match line.iter().position(|&c| c == ':') {
            Some(colon) if colon > 0 => colon,
            _ => return Err(invalid(None)),
        };
        if is_ws(line[colon - 1]) {
            return Err(invalid(Some(colon - 1)));
        }
        if trimmed(&line[..colon], 0).is_empty() {
            return Err(invalid(Some(colon)));
        }
    }
    Ok(())
}

/// `DefaultHttpRequestWriter` + `BasicLineFormatter`: the request head, UTF-8 encoded.
pub(super) fn write_head(
    method: &str,
    target: &str,
    version: (i32, i32),
    headers: &[(String, String)],
    raw: &[String],
) -> Vec<u8> {
    let mut out = format!("{method} {target} HTTP/{}.{}\r\n", version.0, version.1);
    for (name, value) in headers {
        out.push_str(name);
        out.push_str(": ");
        out.extend(value.chars().map(|c| match c {
            '\r' | '\n' | '\u{c}' | '\u{b}' => ' ',
            c => c,
        }));
        out.push_str("\r\n");
    }
    for line in raw {
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_status_lines_like_basic_line_parser() {
        let parse = |s: &str| parse_status_line(&s.chars().collect::<Vec<_>>());
        assert_eq!(parse("HTTP/1.1 200 OK").unwrap(), (1, 1, 200, "OK".into()));
        assert_eq!(parse("HTTP/1 200").unwrap(), (1, 1, 200, String::new()));
        assert_eq!(
            parse("HTTP/+1.0 404  a  b ").unwrap(),
            (1, 0, 404, "a  b".into())
        );
        assert_eq!(
            parse("http/1.1 200 OK").unwrap_err().message,
            "Invalid protocol version; error at offset 0: <http/1.1 200 OK>"
        );
        assert_eq!(
            parse("HTTP/1.1 20x").unwrap_err().message,
            "Status line contains invalid status code; error at offset 11: <HTTP/1.1 20x>"
        );
        assert_eq!(
            parse("HTTP/x.1 200").unwrap_err().message,
            "Invalid HTTP major version number; error at offset 6: <HTTP/x.1 200>"
        );
    }

    #[test]
    fn parses_header_lines_leniently() {
        let parse = |s: &str| parse_header(&s.chars().collect::<Vec<_>>());
        assert_eq!(parse("Bad  Name: v "), ("Bad Name".into(), "v".into()));
        assert_eq!(parse(" x :v"), (" x :v".into(), String::new()));
        assert_eq!(parse(":v"), (":v".into(), String::new()));
        assert_eq!(parse("a:"), ("a".into(), String::new()));
        assert_eq!(parse("a: b: c"), ("a".into(), "b: c".into()));
    }

    #[test]
    fn parses_chunk_sizes_like_long_parse_long() {
        assert_eq!(parse_hex("1aF"), Some(431));
        assert_eq!(parse_hex("-1"), Some(-1));
        assert_eq!(parse_hex("\u{ff21}"), Some(10));
        assert_eq!(parse_hex("\u{0661}0"), Some(16));
        assert_eq!(parse_hex("8000000000000000"), None);
        assert_eq!(parse_hex(""), None);
    }
}
