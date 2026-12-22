//! `UrlResolver`, `UrlCanonicalizer.getCanonicalUrl` and the parts of `java.net.URI`,
//! `java.net.URL` and commons-httpclient `URIUtil.encodeQuery` they rely on.

use crate::web::message::uri::{Uri, java_cmp, java_parse_int, java_trim};

/// `UrlResolver.resolveUrl(baseUrl, relativeUrl)`.
pub fn resolve(base: &str, relative: &str) -> String {
    let relative = java_trim(relative);
    resolve_parsed(parse(java_trim(base)), relative).to_string()
}

#[derive(Clone, Default)]
struct Parts {
    scheme: Option<String>,
    location: Option<String>,
    path: Option<String>,
    parameters: Option<String>,
    query: Option<String>,
    fragment: Option<String>,
}

impl std::fmt::Display for Parts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(s) = &self.scheme {
            write!(f, "{s}:")?;
        }
        if let Some(l) = &self.location {
            write!(f, "//{l}")?;
        }
        if let Some(p) = &self.path {
            f.write_str(p)?;
        }
        if let Some(p) = &self.parameters {
            write!(f, ";{p}")?;
        }
        if let Some(q) = &self.query {
            write!(f, "?{q}")?;
        }
        if let Some(fr) = &self.fragment {
            write!(f, "#{fr}")?;
        }
        Ok(())
    }
}

fn index_of(s: &str, c: u8, from: usize, to: usize) -> Option<usize> {
    s.as_bytes()[from..to]
        .iter()
        .position(|&b| b == c)
        .map(|i| i + from)
}

fn parse(spec: &str) -> Parts {
    let mut url = Parts::default();
    let mut start = 0;
    let mut end = spec.len();
    if let Some(i) = index_of(spec, b'#', start, end) {
        url.fragment = Some(spec[i + 1..end].to_string());
        end = i;
    }
    if let Some(i) = index_of(spec, b':', start, end).filter(|&i| i > 0) {
        let scheme = &spec[start..i];
        if valid_scheme(scheme) {
            url.scheme = Some(scheme.to_string());
            start = i + 1;
        }
    }
    let (loc_start, mut loc_end): (Option<usize>, Option<usize>);
    if spec[start..].starts_with("//") {
        loc_start = Some(start + 2);
        loc_end = index_of(spec, b'/', start + 2, end);
        if let Some(e) = loc_end {
            start = e;
        }
    } else {
        loc_start = None;
        loc_end = None;
    }
    if let Some(q) = index_of(spec, b'?', start, end) {
        if loc_start.is_some() && loc_end.is_none() {
            loc_end = Some(q);
            start = q;
        }
        url.query = Some(spec[q + 1..end].to_string());
        end = q;
    }
    if let Some(sc) = index_of(spec, b';', start, end) {
        if loc_start.is_some() && loc_end.is_none() {
            loc_end = Some(sc);
            start = sc;
        }
        url.parameters = Some(spec[sc + 1..end].to_string());
        end = sc;
    }
    if loc_start.is_some() && loc_end.is_none() {
        loc_end = Some(end);
    } else if start < end {
        url.path = Some(spec[start..end].to_string());
    }
    if let (Some(s), Some(e)) = (loc_start, loc_end) {
        url.location = Some(spec[s..e].to_string());
    }
    url
}

fn valid_scheme(scheme: &str) -> bool {
    let mut chars = scheme.chars();
    chars.next().is_some_and(char::is_alphabetic)
        && chars.all(|c| c.is_alphanumeric() || matches!(c, '.' | '+' | '-'))
}

fn resolve_parsed(base: Parts, relative: &str) -> Parts {
    let mut url = parse(relative);
    if relative.is_empty() {
        return base;
    }
    if url.scheme.is_some() {
        return url;
    }
    url.scheme = base.scheme;
    if url.location.is_some() {
        return url;
    }
    url.location = base.location;
    if let Some(p) = &url.path
        && p.starts_with('/')
    {
        url.path = Some(remove_leading_slash_points(p).to_string());
        return url;
    }
    let Some(rel_path) = url.path.clone() else {
        url.path = base.path;
        if url.parameters.is_some() {
            return url;
        }
        url.parameters = base.parameters;
        if url.query.is_some() {
            return url;
        }
        url.query = base.query;
        return url;
    };
    let mut path = match &base.path {
        Some(bp) => bp
            .rfind('/')
            .map_or(String::new(), |i| bp[..=i].to_string()),
        None => "/".to_string(),
    };
    path.push_str(&rel_path);
    while let Some(i) = path.find("/./") {
        path.replace_range(i + 1..i + 3, "");
    }
    if path.ends_with("/.") {
        path.pop();
    }
    while let Some(i) = path.find("/../").filter(|&i| i > 0) {
        let segment = &path[..i];
        // ponytail: ZAP loops forever when the segment before "/../" has no slash or is
        // itself ".."; stopping instead keeps the remaining dot segments.
        let Some(slash) = segment.rfind('/') else {
            break;
        };
        if &segment[slash..] == "/.." {
            break;
        }
        path.replace_range(slash + 1..i + 4, "");
    }
    if path.ends_with("/..") {
        let segment = &path[..path.len() - 3];
        if let Some(slash) = segment.rfind('/') {
            path.truncate(slash + 1);
        }
    }
    url.path = Some(remove_leading_slash_points(&path).to_string());
    url
}

fn remove_leading_slash_points(mut path: &str) -> &str {
    while path.starts_with("/..") {
        path = &path[3..];
    }
    path
}

/// `java.net.URI` components, as parsed by its RFC 2396 parser (JDK 17).
#[derive(Default, Debug)]
struct JavaUri {
    scheme: Option<String>,
    authority: Option<String>,
    host: Option<String>,
    port: i32,
    path: Option<String>,
    query: Option<String>,
}

struct Malformed;

const ALPHA: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const DIGIT: &str = "0123456789";
const MARK: &str = "-_.!~*'()";
const RESERVED: &str = ";/?:@&=+$,[]";

#[derive(Clone, Copy)]
struct Mask {
    chars: &'static [&'static str],
    escaped: bool,
}

const URIC: Mask = Mask {
    chars: &[ALPHA, DIGIT, MARK, RESERVED],
    escaped: true,
};
const PATH: Mask = Mask {
    chars: &[ALPHA, DIGIT, MARK, ":@&=+$,;/"],
    escaped: true,
};
const USERINFO: Mask = Mask {
    chars: &[ALPHA, DIGIT, MARK, ";:&=+$,"],
    escaped: true,
};
const REG_NAME: Mask = Mask {
    chars: &[ALPHA, DIGIT, MARK, "$,;:@&=+"],
    escaped: true,
};
const SERVER_PERCENT: Mask = Mask {
    chars: &[ALPHA, DIGIT, MARK, ";:&=+$,", "-.:@[]%"],
    escaped: true,
};
const SCHEME: Mask = Mask {
    chars: &[ALPHA, DIGIT, "+-."],
    escaped: false,
};
const ALPHANUM: Mask = Mask {
    chars: &[ALPHA, DIGIT],
    escaped: false,
};
const ALPHANUM_DASH: Mask = Mask {
    chars: &[ALPHA, DIGIT, "-"],
    escaped: false,
};
const DIGITS: Mask = Mask {
    chars: &[DIGIT],
    escaped: false,
};
const DIGIT_DOT: Mask = Mask {
    chars: &[DIGIT, "."],
    escaped: false,
};

fn java_space_char(c: char) -> bool {
    matches!(
        c,
        ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
    )
}

struct Parser<'a> {
    s: &'a [char],
    uri: JavaUri,
}

impl Parser<'_> {
    fn at(&self, p: usize, c: char) -> bool {
        self.s.get(p) == Some(&c)
    }

    fn scan_stop(&self, start: usize, end: usize, stop: &str) -> usize {
        (start..end)
            .find(|&p| stop.contains(self.s[p]))
            .unwrap_or(end)
    }

    fn scan_err_stop(&self, start: usize, end: usize, err: &str, stop: &str) -> Option<usize> {
        for (p, &c) in self.s.iter().enumerate().take(end).skip(start) {
            if err.contains(c) {
                return None;
            }
            if stop.contains(c) {
                return Some(p);
            }
        }
        Some(end)
    }

    fn scan(&self, start: usize, end: usize, mask: Mask) -> Result<usize, Malformed> {
        let mut p = start;
        while p < end {
            let c = self.s[p];
            if c.is_ascii() && mask.chars.iter().any(|set| set.contains(c)) {
                p += 1;
                continue;
            }
            if mask.escaped {
                if c == '%' {
                    if p + 3 <= end
                        && self.s[p + 1].is_ascii_hexdigit()
                        && self.s[p + 2].is_ascii_hexdigit()
                    {
                        p += 3;
                        continue;
                    }
                    return Err(Malformed);
                }
                if c as u32 > 128 && !java_space_char(c) && !c.is_control() {
                    p += 1;
                    continue;
                }
            }
            break;
        }
        Ok(p)
    }

    fn check(&self, start: usize, end: usize, mask: Mask) -> Result<(), Malformed> {
        if self.scan(start, end, mask)? < end {
            return Err(Malformed);
        }
        Ok(())
    }

    fn sub(&self, a: usize, b: usize) -> String {
        self.s[a..b].iter().collect()
    }

    fn parse(&mut self) -> Result<(), Malformed> {
        let n = self.s.len();
        let mut p = match self.scan_err_stop(0, n, "/?#", ":") {
            Some(p) if self.at(p, ':') => {
                if p == 0 {
                    return Err(Malformed);
                }
                if !self.s[0].is_ascii_alphabetic() {
                    return Err(Malformed);
                }
                self.check(1, p, SCHEME)?;
                self.uri.scheme = Some(self.sub(0, p));
                let p = p + 1;
                if self.at(p, '/') {
                    self.hierarchical(p, n)?
                } else {
                    let q = self.scan_stop(p, n, "#");
                    if q <= p {
                        return Err(Malformed);
                    }
                    self.check(p, q, URIC)?;
                    q
                }
            }
            _ => self.hierarchical(0, n)?,
        };
        if self.at(p, '#') {
            self.check(p + 1, n, URIC)?;
            p = n;
        }
        if p < n {
            return Err(Malformed);
        }
        Ok(())
    }

    fn hierarchical(&mut self, start: usize, n: usize) -> Result<usize, Malformed> {
        let mut p = start;
        if self.at(p, '/') && self.at(p + 1, '/') {
            p += 2;
            let q = self.scan_stop(p, n, "/?#");
            if q > p {
                p = self.authority(p, q)?;
            } else if q >= n {
                return Err(Malformed);
            }
        }
        let q = self.scan_stop(p, n, "?#");
        self.check(p, q, PATH)?;
        self.uri.path = Some(self.sub(p, q));
        p = q;
        if self.at(p, '?') {
            p += 1;
            let q = self.scan_stop(p, n, "#");
            self.check(p, q, URIC)?;
            self.uri.query = Some(self.sub(p, q));
            p = q;
        }
        Ok(p)
    }

    fn authority(&mut self, p: usize, n: usize) -> Result<usize, Malformed> {
        // `scan(p, n, "]") > p` holds for every non-empty authority not starting with ']'.
        let server_chars = if self.scan_stop(p, n, "]") > p {
            self.scan(p, n, SERVER_PERCENT)? == n
        } else {
            false
        };
        let reg_chars = self.scan(p, n, REG_NAME)? == n;
        if reg_chars && !server_chars {
            self.uri.authority = Some(self.sub(p, n));
            return Ok(n);
        }
        let mut q = p;
        let mut failed = false;
        if server_chars {
            match self.server(p, n) {
                Ok(end) if end >= n => {
                    self.uri.authority = Some(self.sub(p, n));
                    q = end;
                }
                _ => {
                    self.uri.host = None;
                    self.uri.port = -1;
                    failed = true;
                }
            }
        }
        if q < n || failed {
            if reg_chars {
                self.uri.authority = Some(self.sub(p, n));
            } else {
                return Err(Malformed);
            }
        }
        Ok(n)
    }

    fn server(&mut self, start: usize, n: usize) -> Result<usize, Malformed> {
        let mut p = start;
        if let Some(q) = self.scan_err_stop(p, n, "/?#", "@")
            && self.at(q, '@')
        {
            self.check(p, q, USERINFO)?;
            p = q + 1;
        }
        if self.at(p, '[') {
            p += 1;
            let q = self.scan_err_stop(p, n, "/?#", "]").ok_or(Malformed)?;
            if q > p && self.at(q, ']') {
                // ponytail: IPv6 literals are only checked for their character set.
                if !self.s[p..q]
                    .iter()
                    .all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '.' | '%'))
                {
                    return Err(Malformed);
                }
                self.uri.host = Some(self.sub(p - 1, q + 1));
                p = q + 1;
            } else {
                return Err(Malformed);
            }
        } else {
            p = match self.ipv4(p, n) {
                Some(q) => q,
                None => self.hostname(p, n)?,
            };
        }
        if self.at(p, ':') {
            p += 1;
            let q = self.scan(p, n, DIGITS)?;
            if q > p {
                self.uri.port = java_parse_int(&self.sub(p, q)).ok_or(Malformed)?;
                p = q;
            }
        }
        if p < n {
            return Err(Malformed);
        }
        Ok(p)
    }

    fn scan_byte(&self, start: usize, n: usize) -> Result<usize, Malformed> {
        let q = self.scan(start, n, DIGITS)?;
        if q <= start {
            return Ok(q);
        }
        match self.sub(start, q).parse::<u64>() {
            Ok(v) if v <= 255 => Ok(q),
            Ok(_) => Ok(start),
            Err(_) => Err(Malformed),
        }
    }

    fn ipv4(&mut self, start: usize, n: usize) -> Option<usize> {
        let m = self.scan(start, n, DIGIT_DOT).ok()?;
        if m <= start {
            return None;
        }
        let mut p = self.scan_byte(start, m).ok().filter(|&q| q > start)?;
        for _ in 0..3 {
            if !(p < m && self.at(p, '.')) {
                return None;
            }
            p = self.scan_byte(p + 1, m).ok().filter(|&q| q > p + 1)?;
        }
        if p < m || (p < n && self.s[p] != ':') {
            return None;
        }
        self.uri.host = Some(self.sub(start, p));
        Some(p)
    }

    fn hostname(&mut self, start: usize, n: usize) -> Result<usize, Malformed> {
        let mut p = start;
        let mut last = None;
        loop {
            let q = self.scan(p, n, ALPHANUM)?;
            if q <= p {
                break;
            }
            last = Some(p);
            p = q;
            let q = self.scan(p, n, ALPHANUM_DASH)?;
            if q > p {
                if self.s[q - 1] == '-' {
                    return Err(Malformed);
                }
                p = q;
            }
            if !self.at(p, '.') {
                break;
            }
            p += 1;
            if p >= n {
                break;
            }
        }
        if p < n && !self.at(p, ':') {
            return Err(Malformed);
        }
        let last = last.ok_or(Malformed)?;
        if last > start && !self.s[last].is_ascii_alphabetic() {
            return Err(Malformed);
        }
        self.uri.host = Some(self.sub(start, p));
        Ok(p)
    }
}

fn java_uri(s: &str) -> Result<JavaUri, Malformed> {
    let chars: Vec<char> = s.chars().collect();
    let mut parser = Parser {
        s: &chars,
        uri: JavaUri {
            port: -1,
            ..JavaUri::default()
        },
    };
    parser.parse()?;
    Ok(parser.uri)
}

/// `java.net.URI.normalize()` applied to a path.
fn normalize(path: &str) -> String {
    let p: Vec<char> = path.chars().collect();
    let end = p.len();
    // needsNormalization
    let mut normal = true;
    let mut i = 0;
    while i < end && p[i] == '/' {
        i += 1;
    }
    if i > 1 {
        normal = false;
    }
    while i < end {
        if p[i] == '.'
            && (i + 1 == end
                || p[i + 1] == '/'
                || (p[i + 1] == '.' && (i + 2 == end || p[i + 2] == '/')))
        {
            normal = false;
        }
        while i < end {
            i += 1;
            if p[i - 1] != '/' {
                continue;
            }
            while i < end && p[i] == '/' {
                normal = false;
                i += 1;
            }
            break;
        }
    }
    if normal {
        return path.to_string();
    }
    let absolute = p.first() == Some(&'/');
    let segments: Vec<String> = path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    let trailing = path.ends_with('/');
    let mut keep: Vec<Option<String>> = segments.into_iter().map(Some).collect();
    let mut i = 0;
    while i < keep.len() {
        let dots = match keep[i].as_deref() {
            Some(".") => 1,
            Some("..") => 2,
            _ => 0,
        };
        if dots == 1 {
            keep[i] = None;
        } else if dots == 2
            && let Some(j) = (0..i).rev().find(|&j| keep[j].is_some())
            && keep[j].as_deref() != Some("..")
        {
            keep[i] = None;
            keep[j] = None;
        }
        i += 1;
    }
    // join keeps a segment's trailing slash when the original segment had one.
    let n = keep.len();
    let mut out = String::new();
    if absolute {
        out.push('/');
    }
    for (idx, seg) in keep.iter().enumerate() {
        if let Some(seg) = seg {
            out.push_str(seg);
            if idx + 1 < n || trailing {
                out.push('/');
            }
        }
    }
    if !absolute
        && let Some(first) = keep.iter().position(Option::is_some)
        && first > 0
        && keep[first].as_deref().is_some_and(|s| s.contains(':'))
    {
        out.insert_str(0, "./");
    }
    out
}

/// commons-httpclient `URIUtil.encodeQuery(s)`: UTF-8 bytes outside `allowed_query` as `%XX`.
fn encode_query(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        let allowed = b.is_ascii_alphanumeric() || b"-_.!~*'();/?:@&=+$,[]".contains(&b);
        if allowed {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn starts_with_ci(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len()
        && s.is_char_boundary(prefix.len())
        && s[..prefix.len()].eq_ignore_ascii_case(prefix)
}

/// `UrlCanonicalizer.getCanonicalUrl(ctx, url, baseURL)`.
pub fn canonical(url: &str, base: &str, irrelevant: impl Fn(&str) -> bool) -> Option<String> {
    if starts_with_ci(url, "javascript:")
        || starts_with_ci(url, "tel:")
        || starts_with_ci(url, "mailto:")
        || url == "//"
    {
        return None;
    }
    let resolved = resolve(base, url);
    let uri = java_uri(&resolved)
        .or_else(|_| java_uri(&encode_query(&resolved)))
        .ok()?;
    let scheme = uri.scheme.as_deref()?;
    uri.authority.as_ref()?;
    let host = uri.host.as_deref()?;
    let mut path = normalize(uri.path.as_deref()?);
    while path.contains("//") {
        path = path.replace("//", "/");
    }
    while path.starts_with("/../") {
        path = path[3..].to_string();
    }
    let mut path = java_trim(&path).to_string();
    let query = canonical_query(uri.query.as_deref(), irrelevant);
    if path.is_empty() {
        path = "/".to_string();
    }
    let port = match (scheme.to_ascii_lowercase().as_str(), uri.port) {
        ("http", 80) | ("https", 443) => -1,
        (_, p) => p,
    };
    if port < -1 {
        return None;
    }
    let host = host.to_lowercase();
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host
    };
    let file = path.replace("%7E", "~").replace(' ', "%20")
        + &if query.is_empty() {
            String::new()
        } else {
            format!("?{query}")
        };
    let authority = if port == -1 {
        host
    } else {
        format!("{host}:{port}")
    };
    Some(format!("{}://{authority}{file}", scheme.to_lowercase()))
}

fn canonical_query(query: Option<&str>, irrelevant: impl Fn(&str) -> bool) -> String {
    let Some(query) = query.filter(|q| !q.is_empty()) else {
        return String::new();
    };
    let mut params: Vec<(&str, &str)> = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((name, value)) => (name, value),
            None => (pair, ""),
        })
        .collect();
    params.sort_by(|a, b| java_cmp(a.0, b.0).then_with(|| java_cmp(a.1, b.1)));
    params.dedup();
    let mut out = String::new();
    for (name, value) in params {
        if irrelevant(&name.to_lowercase()) {
            continue;
        }
        if !out.is_empty() {
            out.push('&');
        }
        out.push_str(name);
        if !value.is_empty() {
            out.push('=');
            out.push_str(value);
        }
    }
    out
}

/// Whether `java.net.URI` accepts the string.
pub fn java_parses(s: &str) -> bool {
    java_uri(s).is_ok()
}

/// `SpiderController.createURI`: escaped first, then unescaped.
pub fn create_uri(uri: &str) -> Option<Uri> {
    Uri::new(uri, true).or_else(|_| Uri::new(uri, false)).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_like_zap() {
        let base = "http://h:1/a/b/c?q#f";
        for (rel, want) in [
            ("d", "http://h:1/a/b/d"),
            ("../d", "http://h:1/a/d"),
            ("../../../../d", "http://h:1/d"),
            ("./d/.", "http://h:1/a/b/d/"),
            ("?x", "http://h:1/a/b/c?x"),
            ("#y", "http://h:1/a/b/c?q#y"),
            ("//o/p", "http://o/p"),
            ("/../x", "http://h:1/x"),
            ("", base),
        ] {
            assert_eq!(resolve(base, rel), want, "{rel}");
        }
    }

    #[test]
    fn canonicalises_like_zap() {
        let base = "http://127.0.0.1:8081/";
        let no = |_: &str| false;
        for (rel, want) in [
            ("/p/q?b=2&a=1", Some("http://127.0.0.1:8081/p/q?a=1&b=2")),
            ("/p/a b", Some("http://127.0.0.1:8081/p/a%20b")),
            ("/p/pct%zz", Some("http://127.0.0.1:8081/p/pct%25zz")),
            (
                "/p//double//slash",
                Some("http://127.0.0.1:8081/p/double/slash"),
            ),
            ("/p/%7Etilde", Some("http://127.0.0.1:8081/p/~tilde")),
            ("http://127.0.0.1:80/x", Some("http://127.0.0.1/x")),
            ("http://user:pw@H/x", Some("http://h/x")),
            ("http://a_b/x", None),
            ("mailto:x", None),
            ("about:blank", None),
            ("/p/q?=v&e=", Some("http://127.0.0.1:8081/p/q?=v&e")),
        ] {
            assert_eq!(canonical(rel, base, no).as_deref(), want, "{rel}");
        }
    }
}
