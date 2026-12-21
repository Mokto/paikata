//! `HttpRequestBody` and `HttpResponseBody` as ZAP 2.17 fills them in
//! `HttpMessage.setRequestBody(byte[])` and `setResponseBody(byte[])`, with the network
//! add-on's `DefaultCharsetProvider` and `ContentEncodingsHandler`.

use super::charset::{Charset, Undecodable};
use super::encoding::{CodingError, ContentEncoding};
use regex::bytes::Regex;
use std::sync::{LazyLock, OnceLock};

/// Why this port cannot produce what ZAP would.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unsupported {
    /// Brotli content (decoded by brotli4j on linux-x86_64).
    Brotli,
    /// Decoded content over [`super::encoding::MAX_DECODED`].
    TooLarge,
    Charset(Undecodable),
}

#[derive(Clone, Debug)]
pub struct HttpBody {
    raw: Vec<u8>,
    charset: Option<Charset>,
    encoding: Option<ContentEncoding>,
    response: bool,
    decoded: OnceLock<Decoded>,
}

#[derive(Clone, Debug)]
struct Decoded {
    content: Result<Option<Vec<u8>>, Unsupported>,
    text: Result<String, Unsupported>,
    charset: Option<Charset>,
}

/// `DefaultCharsetProvider.get`: the header's `getCharset()`, else `UTF-8` when
/// `hasContentType("application/json")`.
pub fn provided_charset(header_charset: Option<&str>, json: bool) -> Option<&str> {
    match header_charset {
        Some(cs) if !cs.chars().all(java_whitespace) => Some(cs),
        _ => json.then_some("UTF-8"),
    }
}

// `Character.isWhitespace`, as `StringUtils.isBlank` uses it.
fn java_whitespace(c: char) -> bool {
    (c.is_whitespace() && !matches!(c, '\u{85}' | '\u{a0}' | '\u{2007}' | '\u{202f}'))
        || ('\u{1c}'..='\u{1f}').contains(&c)
}

impl HttpBody {
    /// A response body. `charset` is the provider's value ([`provided_charset`]) and
    /// `content_encoding` the `Content-Encoding` header value.
    pub fn response(raw: Vec<u8>, charset: Option<&str>, content_encoding: Option<&str>) -> Self {
        Self::new(raw, charset, content_encoding, true)
    }

    /// A request body; see [`Self::response`].
    pub fn request(raw: Vec<u8>, charset: Option<&str>, content_encoding: Option<&str>) -> Self {
        Self::new(raw, charset, content_encoding, false)
    }

    fn new(raw: Vec<u8>, charset: Option<&str>, encoding: Option<&str>, response: bool) -> Self {
        Self {
            raw,
            // `setCharset`: an unknown or illegal name leaves the (fresh) body without one.
            charset: charset.and_then(|name| Charset::for_name(name).ok()),
            encoding: ContentEncoding::from_header(encoding),
            response,
            decoded: OnceLock::new(),
        }
    }

    /// `length()`: of the bytes as received, still content-encoded.
    pub fn length(&self) -> usize {
        self.raw.len()
    }

    /// `getBytes()`: the bytes as received, still content-encoded.
    pub fn bytes(&self) -> &[u8] {
        &self.raw
    }

    /// `getContent()`: decoded content, or the received bytes when decoding fails.
    pub fn content(&self) -> Result<&[u8], Unsupported> {
        match &self.decoded().content {
            Ok(decoded) => Ok(decoded.as_deref().unwrap_or(&self.raw)),
            Err(e) => Err(*e),
        }
    }

    /// `hasContentEncodingErrors()` once the body has been decoded.
    pub fn content_encoding_errors(&self) -> bool {
        matches!(self.decoded().content, Ok(None) if self.encoding.is_some())
    }

    /// `toString()`.
    pub fn to_string(&self) -> Result<&str, Unsupported> {
        match &self.decoded().text {
            Ok(text) => Ok(text),
            Err(e) => Err(*e),
        }
    }

    /// `getCharset()`, which a response's `toString()` may change from the default to the
    /// charset it determined.
    pub fn charset(&self) -> &'static str {
        self.decoded
            .get()
            .map_or(self.charset, |d| d.charset)
            .unwrap_or(Charset::ISO_8859_1)
            .name()
    }

    fn decoded(&self) -> &Decoded {
        self.decoded.get_or_init(|| {
            let content = match self.encoding.map(|e| e.decode(&self.raw)) {
                None | Some(Err(CodingError::Malformed)) => Ok(None),
                Some(Ok(decoded)) => Ok(Some(decoded)),
                Some(Err(CodingError::Unsupported)) => Err(Unsupported::Brotli),
                Some(Err(CodingError::TooLarge)) => Err(Unsupported::TooLarge),
            };
            let (text, charset) = match &content {
                Ok(decoded) => self.text(decoded.as_deref().unwrap_or(&self.raw)),
                Err(e) => (Err(*e), self.charset),
            };
            Decoded {
                content,
                text,
                charset,
            }
        })
    }

    fn text(&self, content: &[u8]) -> (Result<String, Unsupported>, Option<Charset>) {
        let decode = |cs: Charset| cs.decode(content).map_err(Unsupported::Charset);
        if let Some(cs) = self.charset {
            return (decode(cs), Some(cs));
        }
        let latin1 = || Ok(content.iter().map(|&b| char::from(b)).collect());
        if !self.response {
            return (latin1(), None);
        }
        // HttpResponseBody.createStringWithMetaCharset
        static META: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r#"(?i-u)<META +[^>]+charset *= *['"]?([^>'";]+)['"]? */?>"#).unwrap()
        });
        if let Some(found) = META.captures(content) {
            let name: String = found[1].iter().map(|&b| char::from(b)).collect();
            return match Charset::for_name(&name) {
                Ok(cs) => (decode(cs), Some(cs)),
                Err(_) => (latin1(), None),
            };
        }
        match decode(Charset::UTF_8) {
            Ok(utf8) if utf8.len() == content.len() => (Ok(utf8), Some(Charset::UTF_8)),
            _ => (latin1(), None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::encoding::MAX_DECODED;
    use super::*;

    fn unhex(h: &str) -> Vec<u8> {
        (0..h.len() / 2)
            .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn units(s: &str) -> String {
        let units: Vec<_> = s.encode_utf16().map(|u| format!("{u:x}")).collect();
        units.join(" ")
    }

    // From body-p1.js: HttpMessage.setResponseHeader/setRequestHeader then setXBody(byte[]),
    // with the provider charset worked out from the Content-Type. Columns: input, provided
    // charset, JSON content type, Content-Encoding, request, getCharset() before and after
    // toString(), hasContentEncodingErrors(), getContent(), toString() as UTF-16 units.
    type Case = (
        &'static str,
        &'static str,
        Option<&'static str>,
        bool,
        Option<&'static str>,
        bool,
        [&'static str; 2],
        bool,
        &'static str,
        &'static str,
    );

    #[rustfmt::skip]
    const ORACLE: &[Case] = &[
        ("plain-none", "636166c3a9", None, false, None, false, ["ISO-8859-1", "UTF-8"], false, "636166c3a9", "63 61 66 e9"),
        ("plain-latin", "636166e9", None, false, None, false, ["ISO-8859-1", "ISO-8859-1"], false, "636166e9", "63 61 66 e9"),
        ("html-nocs-utf8", "636166c3a9", None, false, None, false, ["ISO-8859-1", "UTF-8"], false, "636166c3a9", "63 61 66 e9"),
        ("html-utf8", "636166c3a9", Some("utf-8"), false, None, false, ["UTF-8", "UTF-8"], false, "636166c3a9", "63 61 66 e9"),
        ("html-latin1", "636166c3a9", Some("ISO-8859-1"), false, None, false, ["ISO-8859-1", "ISO-8859-1"], false, "636166c3a9", "63 61 66 c3 a9"),
        ("html-foo", "636166c3a9", Some("foo"), false, None, false, ["ISO-8859-1", "UTF-8"], false, "636166c3a9", "63 61 66 e9"),
        ("html-illegal", "636166c3a9", Some("-x"), false, None, false, ["ISO-8859-1", "UTF-8"], false, "636166c3a9", "63 61 66 e9"),
        ("html-sjis", "6162", Some("Shift_JIS"), false, None, false, ["Shift_JIS", "Shift_JIS"], false, "6162", "61 62"),
        ("json-nocs", "636166e9", None, true, None, false, ["UTF-8", "UTF-8"], false, "636166e9", "63 61 66 fffd"),
        ("json-nocs-utf8", "636166c3a9", None, true, None, false, ["UTF-8", "UTF-8"], false, "636166c3a9", "63 61 66 e9"),
        ("json-latin", "636166c3a9", Some("iso-8859-1"), true, None, false, ["ISO-8859-1", "ISO-8859-1"], false, "636166c3a9", "63 61 66 c3 a9"),
        ("jsonpatch", "636166e9", None, true, None, false, ["UTF-8", "UTF-8"], false, "636166e9", "63 61 66 fffd"),
        ("JSON-upper", "636166e9", None, true, None, false, ["UTF-8", "UTF-8"], false, "636166e9", "63 61 66 fffd"),
        ("vndjson", "636166e9", None, false, None, false, ["ISO-8859-1", "ISO-8859-1"], false, "636166e9", "63 61 66 e9"),
        ("json-foo", "636166e9", Some("foo"), true, None, false, ["ISO-8859-1", "ISO-8859-1"], false, "636166e9", "63 61 66 e9"),
        ("json-empty-cs", "636166e9", None, true, None, false, ["UTF-8", "UTF-8"], false, "636166e9", "63 61 66 fffd"),
        ("json-quoted", "636166e9", None, true, None, false, ["UTF-8", "UTF-8"], false, "636166e9", "63 61 66 fffd"),
        ("gzip", "1f8b08000000000000ff4b4e4c3bbc52c11100b7a5e6d407000000", None, false, Some("gzip"), false, ["ISO-8859-1", "UTF-8"], false, "636166c3a92041", "63 61 66 e9 20 41"),
        ("x-gzip", "1f8b08000000000000ff4b4e4c3bbc52c11100b7a5e6d407000000", None, false, Some("x-gzip"), false, ["ISO-8859-1", "UTF-8"], false, "636166c3a92041", "63 61 66 e9 20 41"),
        ("GZIP", "1f8b08000000000000ff4b4e4c3bbc52c11100b7a5e6d407000000", None, false, Some("GZIP"), false, ["ISO-8859-1", "ISO-8859-1"], false, "1f8b08000000000000ff4b4e4c3bbc52c11100b7a5e6d407000000", "1f 8b 8 0 0 0 0 0 0 ff 4b 4e 4c 3b bc 52 c1 11 0 b7 a5 e6 d4 7 0 0 0"),
        ("gzip-deflate", "1f8b08000000000000ff4b4e4c3bbc52c11100b7a5e6d407000000", None, false, Some("gzip, deflate"), false, ["ISO-8859-1", "ISO-8859-1"], true, "1f8b08000000000000ff4b4e4c3bbc52c11100b7a5e6d407000000", "1f 8b 8 0 0 0 0 0 0 ff 4b 4e 4c 3b bc 52 c1 11 0 b7 a5 e6 d4 7 0 0 0"),
        ("deflate", "789c4b4e4c3bbc52c111000c8802f8", None, false, Some("deflate"), false, ["ISO-8859-1", "UTF-8"], false, "636166c3a92041", "63 61 66 e9 20 41"),
        ("deflate-gzip", "789c4b4e4c3bbc52c111000c8802f8", None, false, Some("deflate, gzip"), false, ["ISO-8859-1", "UTF-8"], false, "636166c3a92041", "63 61 66 e9 20 41"),
        ("br", "1f8b08000000000000ff4b4e4c3bbc52c11100b7a5e6d407000000", None, false, Some("br"), false, ["ISO-8859-1", "ISO-8859-1"], false, "1f8b08000000000000ff4b4e4c3bbc52c11100b7a5e6d407000000", "1f 8b 8 0 0 0 0 0 0 ff 4b 4e 4c 3b bc 52 c1 11 0 b7 a5 e6 d4 7 0 0 0"),
        ("identity", "1f8b08000000000000ff4b4e4c3bbc52c11100b7a5e6d407000000", None, false, Some("identity"), false, ["ISO-8859-1", "ISO-8859-1"], false, "1f8b08000000000000ff4b4e4c3bbc52c11100b7a5e6d407000000", "1f 8b 8 0 0 0 0 0 0 ff 4b 4e 4c 3b bc 52 c1 11 0 b7 a5 e6 d4 7 0 0 0"),
        ("gzip-bad", "636166c3a9", None, false, Some("gzip"), false, ["ISO-8859-1", "UTF-8"], true, "636166c3a9", "63 61 66 e9"),
        ("gzip-empty", "", None, false, Some("gzip"), false, ["ISO-8859-1", "UTF-8"], false, "", ""),
        ("deflate-1", "78", None, false, Some("deflate"), false, ["ISO-8859-1", "UTF-8"], true, "78", "78"),
        ("gzip-trunc", "1f8b08000000000000ff4b4e4c3bbc52c11100b7a5e6d40700", None, false, Some("gzip"), false, ["ISO-8859-1", "ISO-8859-1"], true, "1f8b08000000000000ff4b4e4c3bbc52c11100b7a5e6d40700", "1f 8b 8 0 0 0 0 0 0 ff 4b 4e 4c 3b bc 52 c1 11 0 b7 a5 e6 d4 7 0"),
        ("gzip-trail", "1f8b08000000000000ff4b4e4c3bbc52c11100b7a5e6d40700000000", None, false, Some("gzip"), false, ["ISO-8859-1", "UTF-8"], false, "636166c3a92041", "63 61 66 e9 20 41"),
        ("gzip-twice", "1f8b08000000000000ff4b4e4c3bbc52c11100b7a5e6d4070000001f8b08000000000000ff4b4e4c3bbc52c11100b7a5e6d407000000", None, false, Some("gzip"), false, ["ISO-8859-1", "UTF-8"], false, "636166c3a92041636166c3a92041", "63 61 66 e9 20 41 63 61 66 e9 20 41"),
        ("deflate-trail", "789c4b4e4c3bbc52c111000c8802f8ffff", None, false, Some("deflate"), false, ["ISO-8859-1", "UTF-8"], false, "636166c3a92041", "63 61 66 e9 20 41"),
        ("deflate-trunc", "789c4b4e4c3bbc52c111000c8802", None, false, Some("deflate"), false, ["ISO-8859-1", "ISO-8859-1"], true, "789c4b4e4c3bbc52c111000c8802", "78 9c 4b 4e 4c 3b bc 52 c1 11 0 c 88 2"),
        ("req-none", "636166c3a9", None, false, None, true, ["ISO-8859-1", "ISO-8859-1"], false, "636166c3a9", "63 61 66 c3 a9"),
        ("req-utf8", "636166c3a9", Some("utf-8"), false, None, true, ["UTF-8", "UTF-8"], false, "636166c3a9", "63 61 66 e9"),
        ("req-json", "636166c3a9", None, true, None, true, ["UTF-8", "UTF-8"], false, "636166c3a9", "63 61 66 e9"),
        ("req-gzip", "1f8b08000000000000ff4b4e4c3bbc52c11100b7a5e6d407000000", Some("utf-8"), false, Some("gzip"), true, ["UTF-8", "UTF-8"], false, "636166c3a92041", "63 61 66 e9 20 41"),
        ("req-foo", "636166c3a9", Some("foo"), false, None, true, ["ISO-8859-1", "ISO-8859-1"], false, "636166c3a9", "63 61 66 c3 a9"),
        ("meta1", "3c6d6574612020636861727365743d7574662d383ec3a9", None, false, None, false, ["ISO-8859-1", "UTF-8"], false, "3c6d6574612020636861727365743d7574662d383ec3a9", "3c 6d 65 74 61 20 20 63 68 61 72 73 65 74 3d 75 74 66 2d 38 3e e9"),
        ("meta1b", "3c6d65746120636861727365743d7574662d383ee9", None, false, None, false, ["ISO-8859-1", "ISO-8859-1"], false, "3c6d65746120636861727365743d7574662d383ee9", "3c 6d 65 74 61 20 63 68 61 72 73 65 74 3d 75 74 66 2d 38 3e e9"),
        ("meta2", "3c6d65746120687474702d65717569763d22436f6e74656e742d547970652220636f6e74656e743d22746578742f68746d6c3b20636861727365743d77696e646f77732d31323531223ee9", None, false, None, false, ["ISO-8859-1", "windows-1251"], false, "3c6d65746120687474702d65717569763d22436f6e74656e742d547970652220636f6e74656e743d22746578742f68746d6c3b20636861727365743d77696e646f77732d31323531223ee9", "3c 6d 65 74 61 20 68 74 74 70 2d 65 71 75 69 76 3d 22 43 6f 6e 74 65 6e 74 2d 54 79 70 65 22 20 63 6f 6e 74 65 6e 74 3d 22 74 65 78 74 2f 68 74 6d 6c 3b 20 63 68 61 72 73 65 74 3d 77 69 6e 64 6f 77 73 2d 31 32 35 31 22 3e 439"),
        ("meta-space", "3c6d6574612020636861727365743d7574662d38203ec3a9", None, false, None, false, ["ISO-8859-1", "ISO-8859-1"], false, "3c6d6574612020636861727365743d7574662d38203ec3a9", "3c 6d 65 74 61 20 20 63 68 61 72 73 65 74 3d 75 74 66 2d 38 20 3e c3 a9"),
        ("meta-q", "3c4d455441202063686172736574203d20275554463827202f3ec3a9", None, false, None, false, ["ISO-8859-1", "UTF-8"], false, "3c4d455441202063686172736574203d20275554463827202f3ec3a9", "3c 4d 45 54 41 20 20 63 68 61 72 73 65 74 20 3d 20 27 55 54 46 38 27 20 2f 3e e9"),
        ("meta-foo", "3c6d6574612020636861727365743d666f6f3ec3a9", None, false, None, false, ["ISO-8859-1", "ISO-8859-1"], false, "3c6d6574612020636861727365743d666f6f3ec3a9", "3c 6d 65 74 61 20 20 63 68 61 72 73 65 74 3d 66 6f 6f 3e c3 a9"),
        ("meta-illegal", "3c6d6574612020636861727365743d66e93ec3a9", None, false, None, false, ["ISO-8859-1", "ISO-8859-1"], false, "3c6d6574612020636861727365743d66e93ec3a9", "3c 6d 65 74 61 20 20 63 68 61 72 73 65 74 3d 66 e9 3e c3 a9"),
        ("meta-sjis", "3c6d6574612020636861727365743d736a69733e8140", None, false, None, false, ["ISO-8859-1", "Shift_JIS"], false, "3c6d6574612020636861727365743d736a69733e8140", "3c 6d 65 74 61 20 20 63 68 61 72 73 65 74 3d 73 6a 69 73 3e 3000"),
        ("meta-case", "3c4d6554612020436841725365543d6c6174696e313ec3a9", None, false, None, false, ["ISO-8859-1", "ISO-8859-1"], false, "3c4d6554612020436841725365543d6c6174696e313ec3a9", "3c 4d 65 54 61 20 20 43 68 41 72 53 65 54 3d 6c 61 74 69 6e 31 3e c3 a9"),
        ("meta-nl", "3c6d6574610a20636861727365743d7574662d383ec3a9", None, false, None, false, ["ISO-8859-1", "UTF-8"], false, "3c6d6574610a20636861727365743d7574662d383ec3a9", "3c 6d 65 74 61 a 20 63 68 61 72 73 65 74 3d 75 74 66 2d 38 3e e9"),
        ("meta-nl2", "3c6d657461200a20636861727365743d7574662d383ec3a9", None, false, None, false, ["ISO-8859-1", "UTF-8"], false, "3c6d657461200a20636861727365743d7574662d383ec3a9", "3c 6d 65 74 61 20 a 20 63 68 61 72 73 65 74 3d 75 74 66 2d 38 3e e9"),
        ("meta-two", "3c6d6574612020636861727365743d666f6f3e3c6d6574612020636861727365743d7574662d383ec3a9", None, false, None, false, ["ISO-8859-1", "ISO-8859-1"], false, "3c6d6574612020636861727365743d666f6f3e3c6d6574612020636861727365743d7574662d383ec3a9", "3c 6d 65 74 61 20 20 63 68 61 72 73 65 74 3d 66 6f 6f 3e 3c 6d 65 74 61 20 20 63 68 61 72 73 65 74 3d 75 74 66 2d 38 3e c3 a9"),
        ("meta-in-html-cs", "3c6d6574612020636861727365743d7574662d383ec3a9", Some("iso-8859-1"), false, None, false, ["ISO-8859-1", "ISO-8859-1"], false, "3c6d6574612020636861727365743d7574662d383ec3a9", "3c 6d 65 74 61 20 20 63 68 61 72 73 65 74 3d 75 74 66 2d 38 3e c3 a9"),
        ("cesu", "eda08078", None, false, None, false, ["ISO-8859-1", "UTF-8"], false, "eda08078", "fffd 78"),
        ("trunc3", "e182", None, false, None, false, ["ISO-8859-1", "ISO-8859-1"], false, "e182", "e1 82"),
        ("bad1", "ff41", None, false, None, false, ["ISO-8859-1", "ISO-8859-1"], false, "ff41", "ff 41"),
        ("utf16bom", "feff0041", None, false, None, false, ["ISO-8859-1", "ISO-8859-1"], false, "feff0041", "fe ff 0 41"),
        ("html-utf16", "feff0041d800", Some("utf-16"), false, None, false, ["UTF-16", "UTF-16"], false, "feff0041d800", "41 fffd"),
        ("html-utf32", "0000feff00000041", Some("utf-32"), false, None, false, ["UTF-32", "UTF-32"], false, "0000feff00000041", "41"),
    ];

    #[test]
    fn matches_zap() {
        for &(
            name,
            input,
            charset,
            json,
            coding,
            request,
            [before, after],
            errors,
            content,
            text,
        ) in ORACLE
        {
            let charset = provided_charset(charset, json);
            let body = if request {
                HttpBody::request(unhex(input), charset, coding)
            } else {
                HttpBody::response(unhex(input), charset, coding)
            };
            assert_eq!(body.length(), input.len() / 2, "{name}");
            assert_eq!(body.bytes(), unhex(input), "{name}");
            assert_eq!(body.charset(), before, "{name}");
            match name {
                // brotli4j is not available on the arm64 oracle; linux-x86_64 decodes it.
                "br" => assert_eq!(body.to_string(), Err(Unsupported::Brotli)),
                "html-sjis" | "meta-sjis" => assert_eq!(
                    body.to_string(),
                    Err(Unsupported::Charset(Undecodable::Unimplemented(
                        "Shift_JIS"
                    )))
                ),
                _ => {
                    assert_eq!(units(body.to_string().unwrap()), text, "{name}");
                    assert_eq!(hex(body.content().unwrap()), content, "{name}");
                    assert_eq!(body.content_encoding_errors(), errors, "{name}");
                }
            }
            assert_eq!(body.charset(), after, "{name}");
        }
    }

    #[test]
    fn provides_charsets_as_the_network_add_on() {
        assert_eq!(provided_charset(Some("utf-8"), true), Some("utf-8"));
        assert_eq!(provided_charset(Some("foo"), false), Some("foo"));
        assert_eq!(provided_charset(None, true), Some("UTF-8"));
        assert_eq!(provided_charset(None, false), None);
        assert_eq!(
            provided_charset(Some("\u{2028}\u{1f}"), true),
            Some("UTF-8")
        );
        assert_eq!(provided_charset(Some("\u{a0}"), true), Some("\u{a0}"));
    }

    #[test]
    fn sniffs_utf8_only_when_it_reencodes_to_the_same_length() {
        // A CESU-8 surrogate is one U+FFFD of three bytes, so ZAP still takes it as UTF-8.
        let body = HttpBody::response(unhex("eda08078"), None, None);
        assert_eq!(body.to_string(), Ok("\u{fffd}x"));
        assert_eq!(body.charset(), "UTF-8");
        let body = HttpBody::response(unhex("e182"), None, None);
        assert_eq!(body.to_string(), Ok("\u{e1}\u{82}"));
        assert_eq!(body.charset(), "ISO-8859-1");
    }

    #[test]
    fn sniffs_meta_charsets_and_keeps_unsupported_ones_latin1() {
        let body = HttpBody::response(b"<meta  charset=windows-1251>\xe9".to_vec(), None, None);
        assert_eq!(body.to_string(), Ok("<meta  charset=windows-1251>\u{439}"));
        assert_eq!(body.charset(), "windows-1251");
        let body = HttpBody::response(b"<meta  charset=utf-8 >\xc3\xa9".to_vec(), None, None);
        assert_eq!(body.to_string(), Ok("<meta  charset=utf-8 >\u{c3}\u{a9}"));
        assert_eq!(body.charset(), "ISO-8859-1");
        // Request bodies are never sniffed.
        let body = HttpBody::request(b"<meta  charset=utf-8>\xc3\xa9".to_vec(), None, None);
        assert_eq!(body.to_string(), Ok("<meta  charset=utf-8>\u{c3}\u{a9}"));
    }

    #[test]
    fn bounds_decompression() {
        let mut z = flate2::Compress::new(flate2::Compression::new(9), true);
        let zeros = vec![0; MAX_DECODED + 1];
        let mut out = Vec::with_capacity(1 << 20);
        z.compress_vec(&zeros, &mut out, flate2::FlushCompress::Finish)
            .unwrap();
        let body = HttpBody::response(out, None, Some("deflate"));
        assert_eq!(body.to_string(), Err(Unsupported::TooLarge));
        assert_eq!(body.content(), Err(Unsupported::TooLarge));
    }
}
