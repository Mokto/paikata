//! The spider parsers ZAP 2.17 runs, in `SpiderController` order: `SvgHrefParser` (registered
//! by the add-on itself), robots.txt, sitemap.xml, redirects, HTTP headers, HTML, forms (a no-op
//! without `processForm`), OData Atom and plain text.

use super::url;
use crate::web::jericho::{Element, Source, TagType};
use crate::web::message::header::{HttpResponseHeader, status};
use crate::web::message::uri::{Uri, java_trim};
use regex::Regex;
use std::sync::LazyLock;

/// What a parser sees of a fetched message (`ParseContext`).
pub struct Page<'a> {
    pub uri: &'a Uri,
    pub header: &'a HttpResponseHeader,
    pub raw: &'a [u8],
    pub text: &'a str,
    pub source: &'a Source,
}

/// The parsers' state across messages: `SpiderHtmlParser.baseTagSet` is never reset.
#[derive(Default)]
pub struct Parsers {
    base_tag_set: bool,
}

/// Receives `processUrl(ctx, localUrl, baseUrl)` calls.
pub trait Found {
    fn found(&mut self, local: &str, base: &str);
}

const WS: &str = r" \t\n\x0B\x0C\r";

fn re(pattern: &str) -> Regex {
    Regex::new(&pattern.replace("WS", WS)).expect("spider pattern")
}

static URL_PATTERN: LazyLock<Regex> = LazyLock::new(|| {
    re(r#"(?:[uU][rR][lL][WS]*=|[rR][eE][pP][oO][rR][tT]-[uU][rR][iI])[WS]*["']?([^;'"]+)"#)
});
static PLAIN_COMMENTS_URL: LazyLock<Regex> =
    LazyLock::new(|| re(r#"(?:[hH][tT][tT][pP][sS]?:)?//[^\x00-\x1f"'WS<>#()\[\]{}]+"#));
static INLINE_CONTENT_URL: LazyLock<Regex> = LazyLock::new(|| {
    re(r#"(?:[hH][tT][tT][pP][sS]?://|(?:[WS]|\B)\.{0,2}//?)[^\x00-\x1f"'WS<>#()\[\]{}]+"#)
});
static SRCSET: LazyLock<Regex> = LazyLock::new(|| re(r#"[^"'=WS,]+\.[^WS,]+"#));
static TEXT_URL: LazyLock<Regex> =
    LazyLock::new(|| re(r#"[^a-zA-Z_0-9]([hH][tT][tT][pP][sS]?://[^\x00-\x1f"'WS<>#()\[\]{}]+)"#));
static ODATA_URL: LazyLock<Regex> = LazyLock::new(|| re(r#"href="([a-zA-Z_0-9();&'/,=\-]*)""#));
static ODATA_BASE: LazyLock<Regex> =
    LazyLock::new(|| re(r#"base="(https?://[^\x00-\x1f"'WS<>#]+)""#));
static HTML_TAG: LazyLock<Regex> = LazyLock::new(|| re(r"<[^>]+>"));

/// Java regex `.` does not match these.
fn line_terminator(c: char) -> bool {
    matches!(c, '\n' | '\r' | '\u{85}' | '\u{2028}' | '\u{2029}')
}

impl Parsers {
    /// `SpiderTask.processResource`: every parser that can parse the page, in order.
    pub fn parse(&mut self, page: &Page, path: &str, out: &mut dyn Found) {
        let base = page.uri.to_string();
        let mut consumed = false;
        if is_svg(page) || contains_svg(page) {
            consumed |= svg(page, &base, out);
        }
        if path.eq_ignore_ascii_case("/robots.txt") {
            consumed |= robots(page, &base, out);
        }
        if path.ends_with("/sitemap.xml") {
            consumed |= sitemap(page, &base, out);
        }
        if status::is_redirection(page.header.status_code()) {
            if let Some(location) = page.header.header("location").filter(|l| !l.is_empty()) {
                out.found(location, &base);
            }
            consumed = true;
        }
        http_headers(page, &base, out);
        if !consumed && page.header.is_html() {
            self.html(page, &base, out);
        }
        if !consumed && page.header.is_xml() {
            consumed |= odata(page, &base, out);
        }
        if !consumed && page.header.is_text() && !page.header.is_html() {
            for caps in TEXT_URL.captures_iter(page.text) {
                out.found(&caps[1], &base);
            }
        }
    }

    fn html(&mut self, page: &Page, page_url: &str, out: &mut dyn Found) {
        let source = page.source;
        let mut base_url = page_url.to_string();
        let bases = source.all_elements_named("base");
        if let Some(href) = bases
            .first()
            .and_then(|b| b.attribute_value("href"))
            .filter(|h| !h.is_empty())
        {
            // A null base resolves like an empty one until the inline-text step throws.
            base_url = url::canonical(&href, &base_url, |_| false).unwrap_or_default();
            self.base_tag_set = true;
        }
        for el in &bases {
            attribute(el, "href", page_url, out);
        }
        if self.parse_source(source, &base_url, out).is_none() {
            return;
        }
        for comment in source.all_start_tags_of_type(TagType::Comment) {
            let content = comment.tag_content();
            let inner = Source::new(&content);
            let Some(found) = self.parse_source(&inner, &base_url, out) else {
                return;
            };
            if !found {
                for m in PLAIN_COMMENTS_URL.find_iter(&content) {
                    out.found(m.as_str(), &base_url);
                }
            }
        }
        for doctype in source.all_start_tags_of_type(TagType::DoctypeDeclaration) {
            for part in doctype.tag_content().split(' ') {
                if part == "\"" {
                    // `substring(1, 0)` throws and ends the parse.
                    return;
                }
                if part.starts_with('"') && part.ends_with('"') {
                    out.found(&part[1..part.len() - 1], &base_url);
                }
            }
        }
    }

    /// `None` where ZAP throws (a null base reaching the inline-text step).
    fn parse_source(&self, source: &Source, base: &str, out: &mut dyn Found) -> Option<bool> {
        let mut found = false;
        let attrs = |name: &str, attributes: &[&str], out: &mut dyn Found| {
            let mut found = false;
            for el in source.all_elements_named(name) {
                for a in attributes {
                    found |= attribute(&el, a, base, out);
                }
            }
            found
        };
        found |= attrs("a", &["href", "ping"], out);
        found |= attrs("applet", &["archive", "codebase", "src"], out);
        found |= attrs("area", &["href", "ping"], out);
        found |= attrs("audio", &["src"], out);
        found |= attrs("blockquote", &["cite"], out);
        found |= attrs("embed", &["src"], out);
        found |= attrs("frame", &["src"], out);
        found |= attrs("iframe", &["src"], out);
        found |= attrs("input", &["src"], out);
        found |= attrs("isindex", &["action"], out);
        found |= attrs("link", &["href"], out);
        found |= attrs("object", &["data", "codebase"], out);
        found |= attrs("param", &["value"], out);
        found |= attrs("script", &["src"], out);
        found |= attrs("table", &["background"], out);
        found |= attrs("td", &["background"], out);
        for el in source.all_elements_named("video") {
            found |= attribute(&el, "src", base, out);
            for inner in elements_within(source, &el, "source") {
                found |= attribute(&inner, "src", base, out);
            }
            found |= attribute(&el, "poster", base, out);
        }
        for el in source.all_elements_named("img") {
            for a in ["src", "longdesc", "lowsrc", "dynsrc"] {
                found |= attribute(&el, a, base, out);
            }
            if let Some(srcset) = el.attribute_value("srcset") {
                for m in SRCSET.find_iter(&srcset) {
                    out.found(m.as_str(), base);
                }
                found = true;
            }
        }
        found |= attrs("IMPORT", &["implementation"], out);

        if base.is_empty() {
            return None;
        }
        let base_for_text = if base.ends_with('/') {
            base.to_string()
        } else {
            format!("{base}/")
        };
        let base_path = match java_split(&base_for_text, '/').get(3) {
            Some(p) if !p.is_empty() => format!("/{p}/"),
            _ => String::new(),
        };
        for tag in [
            "p",
            "title",
            "h1",
            "h2",
            "h3",
            "h4",
            "h5",
            "h6",
            "li",
            "blockquote",
        ] {
            for el in source.all_elements_named(tag) {
                let text = el.render_content();
                for m in INLINE_CONTENT_URL.find_iter(&text) {
                    let mut url = java_trim(m.as_str()).to_string();
                    if self.base_tag_set
                        && url.starts_with('/')
                        && !url.starts_with("//")
                        && (base_path.is_empty() || !url.starts_with(&base_path))
                    {
                        url.remove(0);
                    }
                    if url.starts_with('.')
                        && let Some(i) = url.find('/')
                    {
                        url = url[i..].to_string();
                    }
                    out.found(&url, &base_for_text);
                    found = true;
                }
            }
        }
        for el in source.all_elements_named("meta") {
            let equiv = el.attribute_value("http-equiv");
            let name = el.attribute_value("name");
            let content = el.attribute_value("content");
            if let (Some(equiv), Some(content)) = (&equiv, &content) {
                if ["refresh", "location", "content-security-policy"]
                    .iter()
                    .any(|e| equiv.eq_ignore_ascii_case(e))
                    && let Some(caps) = URL_PATTERN.captures(content)
                {
                    out.found(&caps[1], base);
                    found = true;
                }
            } else if name
                .as_deref()
                .is_some_and(|n| n.eq_ignore_ascii_case("msapplication-config"))
                && let Some(content) =
                    content.filter(|c| !c.is_empty() && !c.eq_ignore_ascii_case("none"))
            {
                out.found(&content, base);
                found = true;
            }
        }
        found |= attrs("html", &["manifest"], out);
        found |= attrs("body", &["background"], out);
        Some(found)
    }
}

/// `String.split(String)`: trailing empty strings removed.
fn java_split(s: &str, sep: char) -> Vec<&str> {
    let mut parts: Vec<&str> = s.split(sep).collect();
    while parts.last() == Some(&"") {
        parts.pop();
    }
    parts
}

/// `SpiderHtmlParser.processAttributeElement`.
fn attribute(el: &Element, name: &str, base: &str, out: &mut dyn Found) -> bool {
    let Some(value) = el.attribute_value(name) else {
        return false;
    };
    if name.eq_ignore_ascii_case("ping") {
        for ping in value.split([' ', '\t', '\n', '\x0B', '\x0C', '\r']) {
            if !ping.is_empty() {
                out.found(ping, base);
            }
        }
    } else {
        out.found(&value, base);
    }
    true
}

/// Jericho `Segment.getAllElements(name)` on an element.
fn elements_within(source: &Source, el: &Element, name: &str) -> Vec<Element> {
    let (begin, end) = (el.begin(), el.end());
    let mut out = Vec::new();
    for tag in source.all_start_tags_named(name) {
        if tag.begin() < begin {
            continue;
        }
        if tag.end() > end {
            break;
        }
        let Some(element) = tag.element() else {
            break;
        };
        if element.end() > end {
            break;
        }
        out.push(element);
    }
    out
}

fn http_headers(page: &Page, base: &str, out: &mut dyn Found) {
    if let Some(location) = page
        .header
        .header("content-location")
        .filter(|l| !l.is_empty())
    {
        out.found(location, base);
    }
    if let Some(refresh) = page.header.header("refresh").filter(|r| !r.is_empty())
        && let Some(caps) = URL_PATTERN.captures(refresh)
    {
        out.found(&caps[1], base);
    }
    for value in page.header.header_values("link") {
        let mut offset = 0;
        while let Some(i) = value[offset..].find('<').map(|i| i + offset) {
            let Some(j) = value[i..].find('>').map(|j| j + i) else {
                break;
            };
            out.found(&value[i + 1..j], base);
            offset = j;
        }
    }
}

fn robots(page: &Page, base: &str, out: &mut dyn Found) -> bool {
    for line in page.text.split('\n').filter(|l| !l.is_empty()) {
        let line = line.find('#').map_or(line, |i| &line[..i]);
        let line = HTML_TAG.replace_all(line, "");
        let line = java_trim(&line);
        if line.is_empty() || line.contains(line_terminator) {
            continue;
        }
        let rest = if line.len() >= 9
            && line.is_char_boundary(9)
            && line[..9].eq_ignore_ascii_case("disallow:")
        {
            &line[9..]
        } else if line.len() >= 6
            && line.is_char_boundary(6)
            && line[..6].eq_ignore_ascii_case("allow:")
        {
            &line[6..]
        } else {
            continue;
        };
        let mut path = java_trim(rest);
        if let Some(p) = path.strip_suffix('*') {
            path = java_trim(p);
        }
        if !path.is_empty() {
            out.found(path, base);
        }
    }
    true
}

/// Bytes as the XML parser decodes them: BOM, then the declared encoding, else UTF-8.
fn xml_text(raw: &[u8]) -> Option<String> {
    if let Some(rest) = raw.strip_prefix(b"\xef\xbb\xbf") {
        return String::from_utf8(rest.to_vec()).ok();
    }
    let utf16 = |bytes: &[u8], be: bool| {
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| {
                if be {
                    u16::from_be_bytes(c)
                } else {
                    u16::from_le_bytes(c)
                }
            })
            .collect();
        String::from_utf16(&units).ok()
    };
    if let Some(rest) = raw.strip_prefix(b"\xfe\xff") {
        return utf16(rest, true);
    }
    if let Some(rest) = raw.strip_prefix(b"\xff\xfe") {
        return utf16(rest, false);
    }
    let head = &raw[..raw.len().min(200)];
    let decl = String::from_utf8_lossy(head).to_ascii_lowercase();
    if decl.starts_with("<?xml")
        && let Some(end) = decl.find("?>")
        && let Some(i) = decl[..end].find("encoding")
    {
        let enc = decl[i + 8..end]
            .trim_start_matches([' ', '=', '"', '\''])
            .split(['"', '\''])
            .next()
            .unwrap_or("");
        if matches!(
            enc,
            "iso-8859-1" | "latin1" | "iso8859-1" | "us-ascii" | "ascii"
        ) {
            return Some(raw.iter().map(|&b| b as char).collect());
        }
    }
    String::from_utf8(raw.to_vec()).ok()
}

fn xml_parse(text: &str) -> Option<roxmltree::Document<'_>> {
    roxmltree::Document::parse(text).ok()
}

/// The attribute's qualified name as a namespace-unaware DOM reports it.
fn qualified(node: roxmltree::Node, attr: &roxmltree::Attribute) -> String {
    match attr.namespace().and_then(|ns| node.lookup_prefix(ns)) {
        Some(prefix) if !prefix.is_empty() => format!("{prefix}:{}", attr.name()),
        _ => attr.name().to_string(),
    }
}

fn href_nodes<'a, 'i>(
    doc: &'a roxmltree::Document<'i>,
) -> impl Iterator<Item = roxmltree::Node<'a, 'i>> {
    doc.descendants().filter(|n| {
        n.is_element()
            && n.attributes()
                .any(|a| a.name() == "href" || a.name() == "HREF")
    })
}

fn named_attr(node: roxmltree::Node, name: &str) -> Option<String> {
    node.attributes()
        .find(|a| qualified(node, a) == name)
        .map(|a| a.value().to_string())
}

fn sitemap(page: &Page, base: &str, out: &mut dyn Found) -> bool {
    let code = page.header.status_code();
    if !page.header.is_xml() || status::is_client_error(code) || status::is_server_error(code) {
        return false;
    }
    let Some(text) = xml_text(page.raw) else {
        return false;
    };
    let Some(doc) = xml_parse(&text) else {
        return false;
    };
    let mut consumed = false;
    let root = doc.root_element();
    if root.tag_name().name() == "urlset" {
        for url in root
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "url")
        {
            for loc in url
                .children()
                .filter(|n| n.is_element() && n.tag_name().name() == "loc")
            {
                for text in loc.children().filter(roxmltree::Node::is_text) {
                    out.found(text.text().unwrap_or(""), base);
                    consumed = true;
                }
            }
        }
    }
    for node in href_nodes(&doc) {
        for name in ["href", "HREF"] {
            if let Some(value) = named_attr(node, name) {
                out.found(&value, base);
                consumed = true;
            }
        }
    }
    consumed
}

fn is_svg(page: &Page) -> bool {
    !page.raw.is_empty()
        && (page.header.has_content_type(&["svg"])
            || page.uri.escaped_path().is_some_and(|p| {
                p.len() >= 4
                    && p.is_char_boundary(p.len() - 4)
                    && p[p.len() - 4..].eq_ignore_ascii_case(".svg")
            }))
}

fn contains_svg(page: &Page) -> bool {
    page.header.is_html() && page.source.first_element("svg").is_some()
}

const SVG_ATTRIBUTES: [&str; 4] = ["href", "HREF", "xlink:href", "XLINK:HREF"];

fn svg(page: &Page, base: &str, out: &mut dyn Found) -> bool {
    if is_svg(page) {
        let Some(text) = xml_text(page.raw) else {
            return false;
        };
        let Some(doc) = xml_parse(&text) else {
            return false;
        };
        let nodes: Vec<_> = href_nodes(&doc).collect();
        if nodes.is_empty() {
            return false;
        }
        for node in nodes {
            let extracted = SVG_ATTRIBUTES
                .iter()
                .filter_map(|name| named_attr(node, name))
                .find(|v| !v.is_empty())
                .unwrap_or_default();
            if extracted.is_empty() {
                continue;
            }
            // `URI.create` throws an unchecked exception that aborts the whole parse.
            if !url::java_parses(&extracted) {
                return false;
            }
            out.found(&extracted, base);
        }
        return true;
    }
    let source = page.source;
    let svgs = source.all_elements_named("svg");
    if svgs.is_empty() {
        return false;
    }
    let mut svg_base = base.to_string();
    if let Some(href) = source
        .first_element("base")
        .and_then(|b| b.attribute_value("href"))
        .filter(|h| !h.is_empty())
    {
        // A null base resolves like an empty one.
        svg_base = url::canonical(&href, &svg_base, |_| false).unwrap_or_default();
    }
    let tags = |sub: &str, out: &mut dyn Found| {
        let mut found = false;
        for el in &svgs {
            for tag in elements_within(source, el, sub) {
                if let Some(href) = SVG_ATTRIBUTES
                    .iter()
                    .filter_map(|a| tag.attribute_value(a))
                    .find(|v| !v.is_empty())
                {
                    out.found(&href, &svg_base);
                    found = true;
                }
            }
        }
        found
    };
    tags("image", out) || tags("script", out)
}

fn odata(page: &Page, base: &str, out: &mut dyn Found) -> bool {
    let base = ODATA_BASE
        .captures(page.text)
        .map_or(base.to_string(), |c| unescape_xml(&c[1]));
    let mut found = false;
    for caps in ODATA_URL.captures_iter(page.text) {
        out.found(&unescape_xml(&caps[1]), &base);
        found = true;
    }
    found
}

/// commons-text `StringEscapeUtils.unescapeXml`.
fn unescape_xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let named = [
            ("&amp;", '&'),
            ("&lt;", '<'),
            ("&gt;", '>'),
            ("&quot;", '"'),
            ("&apos;", '\''),
        ]
        .into_iter()
        .find(|(e, _)| rest.starts_with(e));
        if let Some((entity, c)) = named {
            out.push(c);
            rest = &rest[entity.len()..];
            continue;
        }
        let numeric = rest.strip_prefix("&#").and_then(|r| {
            let (hex, digits) = match r.strip_prefix(['x', 'X']) {
                Some(h) => (true, h),
                None => (false, r),
            };
            let n = digits
                .bytes()
                .take_while(|b| {
                    if hex {
                        b.is_ascii_hexdigit()
                    } else {
                        b.is_ascii_digit()
                    }
                })
                .count();
            let value = u32::from_str_radix(&digits[..n], if hex { 16 } else { 10 }).ok()?;
            let c = char::from_u32(value)?;
            let consumed = 2 + usize::from(hex) + n + usize::from(digits[n..].starts_with(';'));
            Some((c, consumed))
        });
        match numeric {
            Some((c, len)) if len > 2 => {
                out.push(c);
                rest = &rest[len..];
            }
            _ => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}
