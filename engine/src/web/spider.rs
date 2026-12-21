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
use crate::web::message::header::{HttpRequestHeader, HttpResponseHeader, status};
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
    /// The tasks submitted right after this message (the seeds after the first, then the
    /// resources its parsing found), each of which writes a `TYPE_SPIDER_TASK` record.
    pub queued: Vec<Request>,
    /// A spider parser this port lacks would have parsed the response.
    pub unported: Option<&'static str>,
}

impl Exchange {
    fn new(request: Request, response: io::Result<Response>) -> Self {
        Self {
            request,
            response,
            queued: Vec::new(),
            unported: None,
        }
    }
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
                "host".into(),
                format!("{}{port}", host.as_deref().unwrap_or("null")),
            ));
        }
        headers.push(("user-agent".into(), user_agent.into()));
        headers.push(("pragma".into(), "no-cache".into()));
        headers.push(("cache-control".into(), "no-cache".into()));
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
                self.exchanges.push(Exchange::new(original, response));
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
        self.exchanges.push(Exchange::new(original, Ok(last)));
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
                self.submit(Task {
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
        request.set_header("user-agent", "");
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
        self.exchanges.push(Exchange::new(request, response));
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
        if let Some(parser) = unported_parser(&uri, &m.header, &text)
            && let Some(last) = self.exchanges.last_mut()
        {
            last.unported = Some(parser);
        }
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
        request.set_header("referer", referer);
        self.submit(Task { request, depth });
    }

    /// `Spider.submitTask`: the `SpiderTask` constructor writes the task's record.
    fn submit(&mut self, task: Task) {
        if let Some(last) = self.exchanges.last_mut() {
            last.queued.push(task.request.clone());
        }
        self.queue.push_back(task);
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

/// The spider parser of the graphql (0.35.0), openapi (58) or soap (32) add-on that would parse
/// the response: their `canParseResource` (for soap also a non-blank body, as `WSDLParser`
/// is not reproduced). Their parsers send requests of their own.
fn unported_parser(uri: &Uri, header: &HttpResponseHeader, text: &str) -> Option<&'static str> {
    let url = uri.to_string();
    let left = |n: usize| -> String {
        let mut units = 0;
        text.chars()
            .take_while(|c| {
                units += c.len_utf16();
                units <= n
            })
            .collect::<String>()
            .to_lowercase()
    };
    let content_type = header.header("content-type").map(str::to_lowercase);
    if let Some(ct) = &content_type
        && !url.ends_with(".graphql")
        && !url.ends_with(".graphqls")
        && ct.starts_with("application/json")
    {
        let start: String = left(50)
            .chars()
            .filter(|c| !matches!(c, ' ' | '\t' | '\n' | '\u{b}' | '\u{c}' | '\r'))
            .collect();
        if ["{\"errors\":", "{\"data\":", "{\"extensions\":"]
            .iter()
            .any(|p| start.starts_with(p))
        {
            return Some("GraphQL");
        }
    }
    if let Some(ct) = &content_type {
        let start = left(250);
        if ct.starts_with("application/vnd.oai.openapi")
            || ((ct.contains("json") || ct.contains("yaml"))
                && (start.contains("swagger") || start.contains("openapi")))
        {
            return Some("OpenAPI");
        }
    }
    (url.ends_with(".wsdl") && !text.trim_matches(|c| c <= ' ').is_empty()).then_some("WSDL")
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

/// ZAP's Sites tree (`SiteMap`): node names per parent and, for the passive scan, each node's
/// history reference.
#[derive(Default)]
pub(crate) struct SiteTree {
    names: Vec<String>,
    children: Vec<Vec<usize>>,
    roots: Vec<usize>,
    hrefs: Vec<Href>,
    /// Leaves whose name is only known up to its `METHOD:folder` prefix (`names` holds it).
    unknown: Vec<bool>,
}

/// A Sites tree node's `getHistoryReference()`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Href {
    /// Spider bookkeeping only.
    None,
    /// The `TYPE_TEMPORARY` record `createReference` writes for a host or folder node: a GET
    /// with an empty response.
    Temporary(i32),
    /// A history record: `(id, response status code)`.
    Record(i32, i32),
}

/// The Sites tree's answer cannot be told: a leaf name it would compare is unknown.
#[derive(Debug)]
pub(crate) struct Unknown;

impl SiteTree {
    fn child(&self, parent: Option<usize>, name: &str) -> Option<usize> {
        self.find(parent, name).ok().flatten()
    }

    /// `findChild(parent, name)`; `Err` when a leaf of unknown name could be the match.
    fn find(&self, parent: Option<usize>, name: &str) -> Result<Option<usize>, Unknown> {
        let ids = match parent {
            Some(p) => &self.children[p],
            None => &self.roots,
        };
        let mut found = None;
        for &i in ids {
            if self.unknown[i] {
                if name.starts_with(&self.names[i]) {
                    return Err(Unknown);
                }
            } else if self.names[i] == name {
                found = Some(i);
            }
        }
        Ok(found)
    }

    fn push(&mut self, parent: Option<usize>, name: &str, href: Href, unknown: bool) -> usize {
        self.names.push(name.to_string());
        self.children.push(Vec::new());
        self.hrefs.push(href);
        self.unknown.push(unknown);
        let id = self.names.len() - 1;
        match parent {
            Some(p) => self.children[p].push(id),
            None => self.roots.push(id),
        }
        id
    }

    fn add_child(&mut self, parent: Option<usize>, name: &str) -> usize {
        match self.child(parent, name) {
            Some(i) => i,
            None => self.push(parent, name, Href::None, false),
        }
    }

    /// `findAndAddChild`: a new host or folder node gets a `TYPE_TEMPORARY` record, the next
    /// history id.
    fn find_and_add_child(
        &mut self,
        parent: Option<usize>,
        name: &str,
        last_id: &mut i32,
    ) -> Result<usize, Unknown> {
        if let Some(i) = self.find(parent, name)? {
            return Ok(i);
        }
        *last_id += 1;
        Ok(self.push(parent, name, Href::Temporary(*last_id), false))
    }

    /// `SiteMap.addPath(ref, msg)` for history record `id` whose request is `method uri` and
    /// whose `SessionStructure.getNodeName` is `node_name`; new host and folder nodes take ids
    /// after `last_id`. `Err` leaves the tree as far as ZAP is known to have built it.
    pub(crate) fn add_path(
        &mut self,
        uri: &Uri,
        method: &str,
        node_name: Option<&str>,
        status: i32,
        id: i32,
        last_id: &mut i32,
    ) -> Result<(), Unknown> {
        // `getHostName` or `createReference`'s `getURI().getPath()` throwing adds nothing.
        let (Some(host), Some(path)) = (host_name(uri), tree_path(uri)) else {
            return Ok(());
        };
        let mut parent = self.find_and_add_child(None, &host, last_id)?;
        let mut leaf = None;
        for (i, folder) in path.iter().enumerate() {
            if folder.is_empty() {
                continue;
            }
            if i == path.len() - 1 {
                leaf = Some(self.find_and_add_leaf(
                    parent, folder, &host, &path, method, node_name, status, id,
                )?);
            } else {
                parent = self.find_and_add_child(Some(parent), folder, last_id)?;
            }
        }
        if leaf.is_none() {
            self.hrefs[parent] = Href::Record(id, status);
        }
        Ok(())
    }

    /// `findAndAddLeaf`: the leaf name is `METHOD:folder` plus the parameters part of the
    /// message's node name (both are `getParamsString(session, msg)`).
    #[allow(clippy::too_many_arguments)]
    fn find_and_add_leaf(
        &mut self,
        parent: usize,
        folder: &str,
        host: &str,
        path: &[String],
        method: &str,
        node_name: Option<&str>,
        status: i32,
        id: i32,
    ) -> Result<usize, Unknown> {
        let prefix = format!("{method}:{folder}");
        let url = paths_to_url(host, path);
        let params = node_name.and_then(|n| {
            let rest = n.strip_prefix(url.as_str())?;
            match rest.strip_prefix(' ') {
                Some(p) if p.starts_with('(') => Some(p),
                None if rest.is_empty() => Some(""),
                _ => None,
            }
        });
        let Some(params) = params else {
            return Ok(self.push(Some(parent), &prefix, Href::Record(id, status), true));
        };
        let name = format!("{prefix}{params}");
        let Some(node) = self.find(Some(parent), &name)? else {
            return Ok(self.push(Some(parent), &name, Href::Record(id, status), false));
        };
        if let Href::Record(_, current) = self.hrefs[node]
            && (status == status::OK || status == current)
        {
            self.hrefs[node] = Href::Record(id, status);
        }
        Ok(node)
    }

    /// The top-level node names.
    pub(crate) fn roots(&self) -> Vec<&str> {
        self.roots.iter().map(|&i| self.names[i].as_str()).collect()
    }

    /// `SiteMap.findNode(uri)`: the structural node, else the GET leaf.
    pub(crate) fn find_node(&self, uri: &Uri) -> Result<Option<Href>, Unknown> {
        let node = match self.find_node_with(uri, false)? {
            Some(n) => Some(n),
            None => self.find_node_with(uri, true)?,
        };
        Ok(node.map(|n| self.hrefs[n]))
    }

    /// `findNode(uri, method, null)` with `method` null or GET; exceptions it catches return the
    /// node reached so far.
    fn find_node_with(&self, uri: &Uri, get: bool) -> Result<Option<usize>, Unknown> {
        let Some(host) = host_name(uri) else {
            return Ok(None);
        };
        let Some(mut node) = self.find(None, &host)? else {
            return Ok(None);
        };
        let Some(path) = tree_path(uri) else {
            return Ok(Some(node));
        };
        for (i, folder) in path.iter().enumerate() {
            if folder.is_empty() {
                continue;
            }
            if get && i == path.len() - 1 {
                // `new HttpMessage(uri)` re-parses the request line.
                let Ok(header) =
                    HttpRequestHeader::parse(&format!("GET {uri} HTTP/1.1\r\n\r\n"), false)
                else {
                    return Ok(Some(node));
                };
                return self.find(Some(node), &leaf_name(folder, header.uri()));
            }
            match self.find(Some(node), folder)? {
                Some(n) => node = n,
                None => return Ok(None),
            }
        }
        Ok(Some(node))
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

/// `SessionStructure.getNodeName(model, msg)` for a GET without body; `None` where it throws.
pub(crate) fn node_name(uri: &Uri) -> Option<String> {
    let url = site_url(uri)?;
    let leaf = leaf_name("", uri);
    let params = leaf.strip_prefix("GET:").unwrap_or_default();
    Some(if params.is_empty() {
        url
    } else {
        format!("{url} {params}")
    })
}

/// The node name without parameters: a Sites tree node's `getHierarchicNodeName(false)`.
pub(crate) fn site_url(uri: &Uri) -> Option<String> {
    Some(paths_to_url(&host_name(uri)?, &tree_path(uri)?))
}

/// The status code ZAP reads from a response, 0 when its header is malformed.
pub(crate) fn status_code(response: &Response) -> i32 {
    message(response).map_or(0, |m| m.header.status_code())
}

/// `SessionStructure.pathsToUrl(host, paths, paths.size())`.
fn paths_to_url(host: &str, path: &[String]) -> String {
    let mut url = host.to_string();
    for p in path {
        if !url.is_empty() && !p.starts_with('/') {
            url.push('/');
        }
        url.push_str(p);
    }
    url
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
pub(crate) mod tests;

#[cfg(test)]
mod site_tree_tests {
    use super::{Href, SiteTree, Unknown};
    use crate::web::message::uri::Uri;

    fn uri(url: &str) -> Uri {
        Uri::new(url, true).unwrap()
    }

    /// `Session::add`: the record takes the next id, then new host/folder nodes the ones after.
    fn add(
        t: &mut SiteTree,
        last: &mut i32,
        url: &str,
        method: &str,
        name: Option<&str>,
        status: i32,
    ) -> i32 {
        *last += 1;
        let id = *last;
        t.add_path(&uri(url), method, name, status, id, last)
            .unwrap();
        id
    }

    fn find(t: &SiteTree, url: &str) -> Result<Option<Href>, Unknown> {
        t.find_node(&uri(url))
    }

    fn get(t: &SiteTree, url: &str) -> Option<Href> {
        find(t, url).unwrap()
    }

    const H: &str = "https://h.example";

    #[test]
    fn host_and_folders_take_temporary_ids_and_host_is_replaced_by_a_record() {
        let (mut t, mut last) = (SiteTree::default(), 0);
        let leaf = add(
            &mut t,
            &mut last,
            &format!("{H}/a/b"),
            "GET",
            Some(&format!("{H}/a/b")),
            200,
        );
        assert_eq!((leaf, last), (1, 3));
        assert_eq!(get(&t, H), Some(Href::Temporary(2)));
        assert_eq!(get(&t, &format!("{H}/a")), Some(Href::Temporary(3)));
        assert_eq!(get(&t, &format!("{H}/a/b")), Some(Href::Record(1, 200)));
        let host = add(&mut t, &mut last, H, "GET", Some(H), 404);
        assert_eq!((host, last), (4, 4));
        assert_eq!(get(&t, H), Some(Href::Record(4, 404)));
    }

    #[test]
    fn existing_leaf_keeps_its_record_unless_status_is_200_or_unchanged() {
        let (mut t, mut last) = (SiteTree::default(), 0);
        let url = format!("{H}/y");
        let name = Some(url.as_str());
        let first = add(&mut t, &mut last, &url, "GET", name, 302);
        add(&mut t, &mut last, &url, "GET", name, 404);
        assert_eq!(get(&t, &url), Some(Href::Record(first, 302)));
        let same = add(&mut t, &mut last, &url, "GET", name, 302);
        assert_eq!(get(&t, &url), Some(Href::Record(same, 302)));
        let ok = add(&mut t, &mut last, &url, "GET", name, 200);
        assert_eq!(get(&t, &url), Some(Href::Record(ok, 200)));
        add(&mut t, &mut last, &url, "GET", name, 500);
        assert_eq!(get(&t, &url), Some(Href::Record(ok, 200)));
    }

    #[test]
    fn unknown_leaf_name_poisons_lookups_it_could_match() {
        let (mut t, mut last) = (SiteTree::default(), 0);
        add(&mut t, &mut last, &format!("{H}/z?q=1"), "GET", None, 200);
        add(
            &mut t,
            &mut last,
            &format!("{H}/w"),
            "GET",
            Some(&format!("{H}/w")),
            200,
        );
        assert!(find(&t, &format!("{H}/z?q=1")).is_err());
        assert!(find(&t, &format!("{H}/zz")).is_err());
        assert!(matches!(get(&t, &format!("{H}/w")), Some(Href::Record(..))));
        assert!(
            t.add_path(
                &uri(&format!("{H}/z")),
                "GET",
                Some(&format!("{H}/z")),
                200,
                9,
                &mut last
            )
            .is_err()
        );
        let mut other = SiteTree::default();
        add(
            &mut other,
            &mut last,
            &format!("{H}/z"),
            "GET",
            Some(&format!("{H}/zz")),
            200,
        );
        assert!(find(&other, &format!("{H}/z")).is_err());
        let mut params = SiteTree::default();
        let id = add(
            &mut params,
            &mut last,
            &format!("{H}/z"),
            "GET",
            Some(&format!("{H}/z (x)")),
            200,
        );
        assert_eq!(
            get(&params, &format!("{H}/z?x=1")),
            Some(Href::Record(id, 200))
        );
        assert_eq!(get(&params, &format!("{H}/z")), None);
    }

    #[test]
    fn lookup_misses() {
        let (mut t, mut last) = (SiteTree::default(), 0);
        add(
            &mut t,
            &mut last,
            &format!("{H}/p"),
            "POST",
            Some(&format!("{H}/p")),
            200,
        );
        assert_eq!(get(&t, "https://other.example/p"), None);
        assert_eq!(get(&t, "http://h.example/p"), None);
        assert_eq!(get(&t, &format!("{H}/nothere")), None);
        assert_eq!(get(&t, &format!("{H}/no/such/folder")), None);
        assert_eq!(
            get(&t, &format!("{H}/p")),
            None,
            "only a GET leaf is looked up"
        );
    }

    #[test]
    fn query_parameter_names_are_part_of_the_leaf_name() {
        let (mut t, mut last) = (SiteTree::default(), 0);
        let id = add(
            &mut t,
            &mut last,
            &format!("{H}/q?b=1&a=2"),
            "GET",
            Some(&format!("{H}/q (a,b)")),
            200,
        );
        assert_eq!(
            get(&t, &format!("{H}/q?a=9&b=8")),
            Some(Href::Record(id, 200))
        );
        assert_eq!(get(&t, &format!("{H}/q")), None);
        assert_eq!(get(&t, &format!("{H}/q?a=1")), None);
        let bare = add(
            &mut t,
            &mut last,
            &format!("{H}/q"),
            "GET",
            Some(&format!("{H}/q")),
            200,
        );
        assert_eq!(get(&t, &format!("{H}/q")), Some(Href::Record(bare, 200)));
        assert_eq!(
            get(&t, &format!("{H}/q?b=&a=")),
            Some(Href::Record(id, 200))
        );
    }

    #[test]
    fn folder_node_wins_over_leaf_of_the_same_path() {
        let (mut t, mut last) = (SiteTree::default(), 0);
        let leaf = add(
            &mut t,
            &mut last,
            &format!("{H}/e"),
            "GET",
            Some(&format!("{H}/e")),
            200,
        );
        assert_eq!(get(&t, &format!("{H}/e")), Some(Href::Record(leaf, 200)));
        add(
            &mut t,
            &mut last,
            &format!("{H}/e/f"),
            "GET",
            Some(&format!("{H}/e/f")),
            200,
        );
        let folder = last;
        assert_eq!(get(&t, &format!("{H}/e")), Some(Href::Temporary(folder)));
        let slash = add(
            &mut t,
            &mut last,
            &format!("{H}/d/"),
            "GET",
            Some(&format!("{H}/d/")),
            200,
        );
        assert_eq!(get(&t, &format!("{H}/d")), Some(Href::Temporary(last)));
        assert_eq!(get(&t, &format!("{H}/d/")), Some(Href::Record(slash, 200)));
    }
}

#[cfg(test)]
mod unported_tests {
    use super::*;

    fn check(url: &str, content_type: &str, body: &str) -> Option<&'static str> {
        let header = HttpResponseHeader::parse(&format!(
            "HTTP/1.1 200 OK\r\ncontent-type: {content_type}\r\n\r\n"
        ))
        .unwrap();
        unported_parser(&Uri::new(url, true).unwrap(), &header, body)
    }

    #[test]
    fn add_on_parser_triggers() {
        let u = "http://h/x";
        assert_eq!(
            check(u, "application/json", "{ \"data\" : {}}"),
            Some("GraphQL")
        );
        assert_eq!(
            check("http://h/s.graphql", "application/json", "{\"data\":1}"),
            None
        );
        assert_eq!(check(u, "text/yaml", "openapi: 3.0.0"), Some("OpenAPI"));
        assert_eq!(check(u, "application/vnd.oai.openapi", ""), Some("OpenAPI"));
        assert_eq!(check(u, "text/html", "swagger openapi"), None);
        assert_eq!(
            check("http://h/a.wsdl", "text/plain", " <x/>"),
            Some("WSDL")
        );
        assert_eq!(check("http://h/a.wsdl", "text/plain", " \n"), None);
        assert_eq!(check(u, "application/json", "{\"items\":[]}"), None);
    }
}
