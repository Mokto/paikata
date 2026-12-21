//! Port of the ZAP 2.17 traditional spider (spider add-on 0.20.0, Apache-2.0) as the
//! automation plan's `spider` job runs it: context `site`, maxDepth 3, maxChildren 15,
//! one thread, no forms, other options at their defaults.
//!
//! The spider parsers of the graphql, openapi and soap add-ons are not ported.

mod cookies;
mod parsers;
mod url;

use crate::web::jericho::Source;
use crate::web::message::body::{HttpBody, provided_charset};
use crate::web::message::header::{HttpResponseHeader, status};
use crate::web::message::uri::{Uri, java_cmp};
use regex::Regex;
use std::collections::{HashSet, VecDeque};
use std::io;
use std::sync::LazyLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_DEPTH: i32 = 3;
const MAX_CHILDREN: usize = 15;
const MAX_PARSE_SIZE_BYTES: usize = 2_621_440;
const MAX_REDIRECTS: usize = 100;
/// The job's `maxDuration` of one minute plus the five seconds it waits before stopping the scan.
const MAX_DURATION: Duration = Duration::from_secs(65);
const HTTP11: &str = "HTTP/1.1";
const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36";

/// One request as ZAP's `HttpRequestHeader` holds it, plus the `Cookie` field its sender adds.
#[derive(Clone, Debug)]
pub struct Request {
    pub method: String,
    pub uri: Uri,
    pub version: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Response {
    pub status_line: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Sends one request without following redirects.
pub trait Fetch {
    fn fetch(&mut self, request: &Request) -> io::Result<Response>;
}

/// A message in the order ZAP adds it to the history; the first is the job's own request with
/// redirects followed (its last response).
pub struct Exchange {
    pub request: Request,
    pub response: io::Result<Response>,
}

impl Request {
    /// `new HttpRequestHeader(method, uri, version)`.
    fn new(method: &str, uri: Uri, user_agent: &str) -> Self {
        let mut headers = Vec::new();
        if let Ok(host) = uri.host() {
            let port = if uri.port() > 0 {
                format!(":{}", uri.port())
            } else {
                String::new()
            };
            headers.push((
                "Host".into(),
                format!("{}{port}", host.as_deref().unwrap_or("null")),
            ));
        }
        headers.push(("User-Agent".into(), user_agent.into()));
        headers.push(("Pragma".into(), "no-cache".into()));
        headers.push(("Cache-Control".into(), "no-cache".into()));
        Request {
            method: method.into(),
            uri,
            version: HTTP11.into(),
            headers,
            body: Vec::new(),
        }
    }

    /// `setHeader(name, value)`: replaces the first field in place, else appends.
    fn set_header(&mut self, name: &str, value: &str) {
        match self
            .headers
            .iter_mut()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
        {
            Some(field) => field.1 = value.into(),
            None => self.headers.push((name.into(), value.into())),
        }
    }
}

struct Message {
    header: HttpResponseHeader,
    body: HttpBody,
}

fn message(response: &Response) -> Option<Message> {
    let mut head = response.status_line.clone();
    for (name, value) in &response.headers {
        head.push_str(&format!("\r\n{name}: {value}"));
    }
    let header = HttpResponseHeader::parse(&head).ok()?;
    let charset = header.charset();
    let json = header.has_content_type(&["application/json"]);
    let body = HttpBody::response(
        response.body.clone(),
        provided_charset(charset.as_deref(), json),
        header.header("content-encoding"),
    );
    Some(Message { header, body })
}

struct Task {
    request: Request,
    depth: i32,
}

struct Spider<'a> {
    fetch: &'a mut dyn Fetch,
    context: Regex,
    exchanges: Vec<Exchange>,
    queue: VecDeque<Task>,
    visited: HashSet<String>,
    jar: cookies::Jar,
    tree: SiteTree,
    parsers: parsers::Parsers,
    started: Instant,
}

/// Runs the job against `origin` (scheme, host and port, no trailing slash).
pub fn spider(origin: &str, fetch: &mut dyn Fetch) -> Vec<Exchange> {
    let mut spider = Spider {
        fetch,
        context: Regex::new(&format!("(?i)^(?:{origin}/.*)$")).unwrap_or_else(|_| {
            Regex::new(&format!("(?i)^(?:{}/.*)$", regex::escape(origin))).expect("context")
        }),
        exchanges: Vec::new(),
        queue: VecDeque::new(),
        visited: HashSet::new(),
        jar: cookies::Jar::default(),
        tree: SiteTree::default(),
        parsers: parsers::Parsers::default(),
        started: Instant::now(),
    };
    if let Some(seed) = spider.request_url(&format!("{origin}/")) {
        spider.run(seed);
    }
    spider.exchanges
}

fn now_millis() -> i128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i128)
}

impl Spider<'_> {
    /// `SpiderJob.UrlRequester.requestUrl`: the context URL with redirects followed, no cookies.
    fn request_url(&mut self, url: &str) -> Option<Uri> {
        let uri = Uri::new(url, true).ok()?;
        let original = Request::new("GET", uri.clone(), DEFAULT_USER_AGENT);
        let mut current = original.clone();
        let mut last;
        let mut redirects = 0;
        loop {
            let response = self.fetch.fetch(&current);
            let Ok(response) = response else {
                self.exchanges.push(Exchange {
                    request: original,
                    response,
                });
                return None;
            };
            last = response;
            let code = message(&last).map_or(0, |m| m.header.status_code());
            if redirects == MAX_REDIRECTS || !matches!(code, 301 | 302 | 303 | 307 | 308) {
                break;
            }
            let Some(location) =
                message(&last).and_then(|m| m.header.header("location").map(String::from))
            else {
                break;
            };
            let Ok(next) = Uri::with_base(&current.uri, &location, true)
                .or_else(|_| Uri::with_base(&current.uri, &location, false))
            else {
                return None;
            };
            current.uri = next;
            redirects += 1;
        }
        let image = message(&last).is_some_and(|m| m.header.is_image());
        self.exchanges.push(Exchange {
            request: original,
            response: Ok(last),
        });
        self.tree.add(&uri);
        (!image).then_some(uri)
    }

    fn run(&mut self, seed: Uri) {
        let mut seeds = vec![seed.clone()];
        for file in ["robots.txt", "sitemap.xml"] {
            let raw_host = raw_host(&seed);
            let port = match (
                seed.scheme().map(str::to_ascii_lowercase).as_deref(),
                seed.port(),
            ) {
                (_, -1) | (Some("http"), 80) | (Some("https"), 443) => String::new(),
                (_, p) => format!(":{p}"),
            };
            let s = format!(
                "{}://{raw_host}{port}/{file}",
                seed.scheme().unwrap_or("null")
            );
            if let Ok(uri) = Uri::new(&s, true) {
                seeds.push(uri);
            }
        }
        seeds.retain(|uri| self.fetch_filter(uri));
        for uri in seeds {
            if self.visited.insert(format!("GET {uri}\n\n")) {
                self.queue.push_back(Task {
                    request: Request::new("GET", uri, DEFAULT_USER_AGENT),
                    depth: 0,
                });
            }
        }
        while let Some(task) = self.queue.pop_front() {
            if self.started.elapsed() > MAX_DURATION {
                return;
            }
            self.run_task(task);
        }
    }

    /// `SpiderTask.runImpl`.
    fn run_task(&mut self, task: Task) {
        let mut request = task.request;
        request.headers.retain(|(n, _)| {
            !n.eq_ignore_ascii_case("if-modified-since") && !n.eq_ignore_ascii_case("if-none-match")
        });
        request.set_header("User-Agent", "");
        let origin = cookie_origin(&request.uri);
        if let Some(cookie) = origin
            .as_ref()
            .and_then(|o| self.jar.header(o, now_millis()))
        {
            request.headers.push(("Cookie".into(), cookie));
        }
        let response = self.fetch.fetch(&request);
        let parsed = response.as_ref().ok().and_then(message);
        if let (Some(m), Some(origin)) = (&parsed, &origin) {
            let values = m.header.header_values("set-cookie").to_vec();
            self.jar
                .store(values.iter().map(String::as_str), origin, now_millis());
        }
        let uri = request.uri.clone();
        self.exchanges.push(Exchange { request, response });
        let Some(m) = parsed else {
            return;
        };
        if self.started.elapsed() > MAX_DURATION {
            return;
        }
        let filtered = self.tree.too_many_children(&uri) || default_parse_filtered(&uri, &m);
        self.tree.add(&uri);
        if filtered || task.depth >= MAX_DEPTH {
            return;
        }
        let text = m.body.to_string().unwrap_or_default().to_string();
        let source = Source::new(&text);
        let page = parsers::Page {
            uri: &uri,
            header: &m.header,
            raw: m.body.bytes(),
            text: &text,
            source: &source,
        };
        let path = uri.path().ok().flatten().unwrap_or_default();
        let mut found = Found(Vec::new());
        self.parsers.parse(&page, &path, &mut found);
        let referer = uri.to_string();
        for (local, base) in found.0 {
            if let Some(url) = url::canonical(&local, &base, irrelevant_parameter) {
                self.resource_found(&url, &referer, task.depth + 1);
            }
        }
    }

    /// `SpiderController.resourceFound`.
    fn resource_found(&mut self, url: &str, referer: &str, depth: i32) {
        let Some(uri) = url::create_uri(url) else {
            return;
        };
        if !self.visited.insert(format!("GET {uri}\n\n")) || !self.fetch_filter(&uri) {
            return;
        }
        let mut request = Request::new("GET", uri, DEFAULT_USER_AGENT);
        request.set_header("Referer", referer);
        self.queue.push_back(Task { request, depth });
    }

    /// `DefaultFetchFilter` then `MaxChildrenFetchFilter`.
    fn fetch_filter(&self, uri: &Uri) -> bool {
        // ponytail: the enabled global URL exclusions (browser update and telemetry hosts) are
        // not ported; they only matter when the target is one of those hosts.
        let scheme_ok = uri
            .scheme()
            .is_some_and(|s| s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https"));
        if !scheme_ok {
            return false;
        }
        let s = uri.to_string();
        let s = match s.find('?') {
            Some(i) if i > 0 => &s[..i],
            _ => &s,
        };
        self.context.is_match(s) && !self.tree.too_many_children(uri)
    }
}

/// `URI.getRawHost()`: the escaped host of the authority.
fn raw_host(uri: &Uri) -> String {
    let authority = uri.escaped_authority().unwrap_or_default();
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    match host.rfind(':') {
        Some(i) if !host[i..].contains(']') => host[..i].to_string(),
        _ => host.to_string(),
    }
}

fn cookie_origin(uri: &Uri) -> Option<cookies::Origin> {
    let host = uri.host().ok().flatten()?;
    let secure = uri
        .scheme()
        .is_some_and(|s| s.eq_ignore_ascii_case("https"));
    Some(cookies::Origin::new(
        &host,
        &uri.escaped_path_query().unwrap_or_default(),
        secure,
    ))
}

/// `DefaultParseFilter.filtered`.
fn default_parse_filtered(uri: &Uri, m: &Message) -> bool {
    static ROOT_FILES: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)/(?:robots.txt|sitemap.xml)$").expect("root files"));
    if uri.escaped_path().is_some_and(|p| ROOT_FILES.is_match(p)) {
        return false;
    }
    if m.body.length() > MAX_PARSE_SIZE_BYTES {
        return true;
    }
    if status::is_redirection(m.header.status_code()) {
        return false;
    }
    !m.header.is_text()
}

/// `SpiderParam.isIrrelevantUrlParameter` with the default `utm_.*` parameter, default session
/// tokens and partially matched default anti-CSRF tokens.
fn irrelevant_parameter(name: &str) -> bool {
    const SESSION: [&str; 11] = [
        "asp.net_sessionid",
        "aspsessionid",
        "siteserver",
        "cfid",
        "cftoken",
        "jsessionid",
        "phpsessid",
        "sessid",
        "sid",
        "viewstate",
        "zenid",
    ];
    const CSRF: [&str; 15] = [
        "anticsrf",
        "csrftoken",
        "__requestverificationtoken",
        "csrfmiddlewaretoken",
        "authenticity_token",
        "owasp_csrftoken",
        "anoncsrf",
        "csrf_token",
        "_csrf",
        "_csrfsecret",
        "__csrf_magic",
        "csrf",
        "_token",
        "_csrf_token",
        "_csrftoken",
    ];
    let lower = name.to_lowercase();
    name.starts_with("utm_") && !name.contains(['\n', '\r', '\u{85}', '\u{2028}', '\u{2029}'])
        || SESSION.contains(&lower.as_str())
        || CSRF.iter().any(|t| lower.contains(t))
}

struct Found(Vec<(String, String)>);

impl parsers::Found for Found {
    fn found(&mut self, local: &str, base: &str) {
        self.0.push((local.to_string(), base.to_string()));
    }
}

/// The parts of ZAP's Sites tree (`SiteMap`) that `maxChildren` reads: node names per parent.
#[derive(Default)]
struct SiteTree {
    names: Vec<String>,
    children: Vec<Vec<usize>>,
}

impl SiteTree {
    fn child(&self, parent: Option<usize>, name: &str) -> Option<usize> {
        let ids = match parent {
            Some(p) => self.children.get(p)?,
            None => &self.roots(),
        };
        ids.iter().copied().find(|&i| self.names[i] == name)
    }

    fn roots(&self) -> Vec<usize> {
        let mut has_parent = vec![false; self.names.len()];
        for c in self.children.iter().flatten() {
            has_parent[*c] = true;
        }
        (0..self.names.len()).filter(|&i| !has_parent[i]).collect()
    }

    fn add_child(&mut self, parent: Option<usize>, name: &str) -> usize {
        if let Some(i) = self.child(parent, name) {
            return i;
        }
        self.names.push(name.to_string());
        self.children.push(Vec::new());
        let id = self.names.len() - 1;
        if let Some(p) = parent {
            self.children[p].push(id);
        }
        id
    }

    /// `SiteMap.addPath(ref, msg)` for a GET without body.
    fn add(&mut self, uri: &Uri) {
        let (Some(host), Some(path)) = (host_name(uri), tree_path(uri)) else {
            return;
        };
        let mut parent = self.add_child(None, &host);
        for (i, folder) in path.iter().enumerate() {
            if folder.is_empty() {
                continue;
            }
            if i == path.len() - 1 {
                self.add_child(Some(parent), &leaf_name(folder, uri));
            } else {
                parent = self.add_child(Some(parent), folder);
            }
        }
    }

    /// `SiteMap.findClosestParent(uri).getChildCount() > maxChildren`.
    fn too_many_children(&self, uri: &Uri) -> bool {
        let Some(host) = host_name(uri) else {
            return false;
        };
        let Some(mut parent) = self.child(None, &host) else {
            return false;
        };
        let mut last = parent;
        if let Some(path) = tree_path(uri) {
            for (i, folder) in path.iter().enumerate() {
                if folder.is_empty() {
                    continue;
                }
                if i == path.len() - 1 {
                    last = parent;
                } else {
                    let Some(next) = self.child(Some(parent), folder) else {
                        break;
                    };
                    parent = next;
                    last = parent;
                }
            }
        }
        self.children[last].len() > MAX_CHILDREN
    }
}

/// `SessionStructure.getHostName(uri)`.
fn host_name(uri: &Uri) -> Option<String> {
    let host = uri.host().ok()?;
    let port = uri.port();
    let scheme = match uri.scheme() {
        Some(s) => s.to_lowercase(),
        None if port == 443 => "https".into(),
        None => "http".into(),
    };
    let mut name = format!("{scheme}://{}", host.as_deref().unwrap_or("null"));
    if port != -1
        && ((port == 80 && scheme != "http")
            || (port == 443 && scheme != "https")
            || (port != 80 && port != 443))
    {
        name.push_str(&format!(":{port}"));
    }
    Some(name)
}

/// `StandardParameterParser.getTreePath(uri)` without structural parameters.
fn tree_path(uri: &Uri) -> Option<Vec<String>> {
    let Some(path) = uri.path().ok()? else {
        return Some(Vec::new());
    };
    let mut parts: Vec<String> = java_split(&path, '/')
        .into_iter()
        .skip(1)
        .map(String::from)
        .collect();
    if path.ends_with('/') {
        parts.push("/".into());
    }
    Some(parts)
}

/// `String.split`: trailing empty strings removed, an input without a match kept whole.
fn java_split(s: &str, sep: char) -> Vec<&str> {
    if !s.contains(sep) {
        return vec![s];
    }
    let mut parts: Vec<&str> = s.split(sep).collect();
    while parts.last() == Some(&"") {
        parts.pop();
    }
    parts
}

/// `SessionStructure.getLeafName(nodeName, msg, params)` for a GET without body.
fn leaf_name(folder: &str, uri: &Uri) -> String {
    let mut names: Vec<String> = uri
        .escaped_query()
        .map(|q| {
            java_split(q, '&')
                .into_iter()
                .map(|pair| url_decode(pair.split_once('=').map_or(pair, |(n, _)| n)))
                .collect()
        })
        .unwrap_or_default();
    names.sort_by(|a, b| java_cmp(a, b));
    let mut params = String::new();
    for name in names {
        if !params.is_empty() {
            params.push(',');
        }
        let units: Vec<u16> = name.encode_utf16().collect();
        if units.len() > 40 {
            params.push_str(&String::from_utf16_lossy(&units[..40]));
            params.push_str("...");
        } else {
            params.push_str(&name);
        }
    }
    if params.is_empty() {
        format!("GET:{folder}")
    } else {
        format!("GET:{folder}({params})")
    }
}

/// `URLDecoder.decode(s, "UTF-8")`, the input itself when it throws.
fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                let Some(hex) = s.get(i + 1..i + 3) else {
                    return s.to_string();
                };
                let Ok(b) = u8::from_str_radix(hex, 16) else {
                    return s.to_string();
                };
                if hex.starts_with('+') {
                    return s.to_string();
                }
                out.push(b);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests;
