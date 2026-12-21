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
    use super::super::charset::oracle::{self, hex, same_text, unhex};
    use super::super::encoding::MAX_DECODED;
    use super::*;
    use std::collections::HashSet;

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Case {
        request: bool,
        content_type: Option<String>,
        content_encoding: Option<String>,
        hex: String,
        zap: Answer,
    }

    // The header's getCharset() and hasContentType("application/json"), the body's
    // content codings, getCharset() before and after toString(), hasContentEncodingErrors(),
    // length(), getContent() and toString().
    #[derive(serde::Deserialize, Debug)]
    #[serde(rename_all = "camelCase")]
    struct Answer {
        header_charset: Option<String>,
        json: bool,
        codings: String,
        before: String,
        after: String,
        errors: bool,
        length: usize,
        content: String,
        units: String,
    }

    fn differs(c: &Case, unimplemented: &HashSet<String>) -> Option<String> {
        let zap = &c.zap;
        let charset = provided_charset(zap.header_charset.as_deref(), zap.json);
        let coding = c.content_encoding.as_deref();
        let body = if c.request {
            HttpBody::request(unhex(&c.hex), charset, coding)
        } else {
            HttpBody::response(unhex(&c.hex), charset, coding)
        };
        let before = body.charset();
        let codings = match ContentEncoding::from_header(coding) {
            Some(ContentEncoding::Gzip) => "HttpEncodingGzip",
            Some(ContentEncoding::Deflate) => "HttpEncodingDeflate",
            // brotli4j has no native library on the arm64 oracle, which leaves the body raw.
            None | Some(ContentEncoding::Brotli) => "",
        };
        let text = body.to_string();
        let same = body.length() == zap.length
            && hex(body.bytes()) == c.hex
            && before == zap.before
            && codings == zap.codings
            && match text {
                Err(Unsupported::Brotli) => zap.content == c.hex && !zap.errors,
                Err(Unsupported::TooLarge) => false,
                Err(Unsupported::Charset(e)) => {
                    same_text(Err(e), &zap.units, unimplemented) && body.charset() == zap.after
                }
                Ok(s) => {
                    same_text(Ok(s), &zap.units, unimplemented)
                        && body.content().map(hex).as_deref() == Ok(&zap.content)
                        && body.content_encoding_errors() == zap.errors
                        && body.charset() == zap.after
                }
            };
        (!same).then(|| {
            format!(
                "request {} type {:?} coding {coding:?} body {}: zap {zap:?} port before {before} after {} text {text:?} content {:?}",
                c.request,
                c.content_type,
                c.hex,
                body.charset(),
                body.content().map(hex)
            )
        })
    }

    #[test]
    fn decodes_every_recorded_message_as_zap() {
        let file = "body-message.jsonl";
        let unimplemented = oracle::unimplemented();
        let all: Vec<Case> = oracle::cases(file);
        let differences: Vec<_> = all
            .iter()
            .filter_map(|c| differs(c, &unimplemented))
            .collect();
        oracle::check(file, all.len(), &differences);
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
