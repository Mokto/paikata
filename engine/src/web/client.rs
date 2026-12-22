//! Port of ZAP 2.17 client behaviour (Apache-2.0): `HttpSenderApache` and `BaseHttpSender` of the
//! network add-on 0.33.0 over httpclient5 5.6.4 / httpcore5 5.4.3, as the passive baseline's
//! senders use them. What goes over the wire and what ZAP's `HttpMessage` holds afterwards are
//! reproduced; the connection pool is shared between senders like `HttpSenderApache`'s.

mod cookies;
mod tls;
mod wire;

use crate::web::message::header::{CONTENT_LENGTH, CRLF, HttpRequestHeader, HttpResponseHeader};
use crate::web::message::uri::{Uri, java_parse_int, java_parse_long, java_trim};
use regex::{NoExpand, Regex};
use std::collections::HashMap;
use std::fmt;
use std::io::{self, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};
use wire::{Conn, Framing, Head};

pub(crate) use cookies::Jar;

/// `ConnectionOptions.DEFAULT_TIMEOUT`: connect, socket read and TLS handshake.
pub const TIMEOUT: Duration = Duration::from_secs(20);
/// `BaseHttpSenderContext.maxRedirects`.
pub const MAX_REDIRECTS: usize = 100;
/// `ConnectionParam` default of `setMaxRetriesOnIoError`.
const MAX_RETRIES: u32 = 3;
/// `PoolingHttpClientConnectionManager.resolveValidateAfterInactivity` default.
const VALIDATE_AFTER_INACTIVITY: Duration = Duration::from_secs(2);
/// `RequestConfig.DEFAULT_CONN_KEEP_ALIVE`.
const KEEP_ALIVE: Duration = Duration::from_secs(180);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// An `IOException` `DefaultHttpRequestRetryStrategy` retries.
    Retriable,
    Final,
    /// A `SocketTimeoutException`, which `HttpSenderApache.sendImpl` rethrows as
    /// `ZapSocketTimeoutException`.
    Timeout,
}

/// The exception a ZAP send throws.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    /// The exception and its causes as `class: message`, outermost first.
    pub chain: Vec<String>,
    message: String,
    kind: Kind,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.chain[0])
    }
}

impl std::error::Error for Error {}

/// `IOException` subclasses `HttpSenderContextApache.NON_RETRIABLE_EXCEPTIONS` names, with the
/// subclasses httpcore5 and the JDK throw here.
const NON_RETRIABLE: [&str; 5] = [
    "org.apache.hc.core5.http.ConnectionClosedException",
    "java.net.UnknownHostException",
    "java.net.NoRouteToHostException",
    "org.apache.hc.client5.http.HttpHostConnectException",
    "org.apache.hc.client5.http.ConnectTimeoutException",
];

impl Error {
    fn new(class: &str, message: &str, kind: Kind) -> Self {
        Self {
            chain: vec![format!("{class}: {message}")],
            message: message.to_string(),
            kind,
        }
    }

    /// An `IOException` subclass thrown by name.
    fn io_class(class: &str, message: &str) -> Self {
        let kind = if NON_RETRIABLE.contains(&class) || class.starts_with("javax.net.ssl.") {
            Kind::Final
        } else {
            Kind::Retriable
        };
        Self::new(class, message, kind)
    }

    /// A socket error as the JDK reports it.
    fn io(e: io::Error) -> Self {
        use io::ErrorKind::*;
        match e.kind() {
            TimedOut | WouldBlock => Self::new(
                "java.net.SocketTimeoutException",
                "Read timed out",
                Kind::Timeout,
            ),
            ConnectionReset => Self::io_class("java.net.SocketException", "Connection reset"),
            BrokenPipe => Self::io_class("java.net.SocketException", "Broken pipe"),
            _ => Self::io_class("java.io.IOException", &e.to_string()),
        }
    }

    fn timed_out(&self) -> bool {
        self.kind == Kind::Timeout
    }

    /// `NoHttpResponseException` as `HttpRequestRetryExec` rethrows it once retries are spent.
    fn no_response(host: &str) -> Self {
        Self::io_class(
            "org.apache.hc.core5.http.NoHttpResponseException",
            &format!("{host} failed to respond"),
        )
    }

    /// An `HttpException` (`org.apache.hc.core5.http.<class>`) wrapped by `InternalHttpClient`.
    fn http(class: &str, message: String) -> Self {
        Self {
            chain: vec![
                format!("org.apache.hc.client5.http.ClientProtocolException: {message}"),
                format!("org.apache.hc.core5.http.{class}: {message}"),
            ],
            message,
            kind: Kind::Final,
        }
    }

    /// A `RuntimeException` (`class: message`) that `sendImpl` wraps in an `IOException`.
    fn runtime(exception: String) -> Self {
        Self {
            chain: vec![
                format!("java.io.IOException: {exception}"),
                exception.clone(),
            ],
            message: exception,
            kind: Kind::Final,
        }
    }

    fn too_large(what: &str) -> Self {
        Self::new(
            "paikata.ResponseTooLarge",
            &format!("{what} exceeds the client limit"),
            Kind::Final,
        )
    }

    fn caused_by(mut self, cause: String) -> Self {
        self.chain.push(cause);
        self
    }

    /// `HttpSenderApache.sendImpl`'s rethrow of socket timeouts.
    fn surfaced(mut self) -> Self {
        if self.kind == Kind::Timeout {
            self.chain = vec![format!(
                "org.zaproxy.addon.network.common.ZapSocketTimeoutException: {}",
                self.message
            )];
        }
        self
    }
}

/// `HttpRequestConfig` and the sender context settings a send uses.
#[derive(Debug, Clone, Copy)]
pub struct Config {
    /// `HttpRequestConfig.isFollowRedirects`, followed by `BaseHttpSender.followRedirections`.
    pub follow_redirects: bool,
    /// `HttpRequestConfig.setSoTimeout`: replaces the socket read timeout for this send.
    pub so_timeout: Option<Duration>,
}

/// What ZAP's `HttpMessage` holds after `sendAndReceive`.
#[derive(Debug, Clone)]
pub struct Exchange {
    /// `getRequestHeader().toString()`: the headers as sent once the send got a response.
    pub request: String,
    pub request_body: Vec<u8>,
    /// `getResponseHeader().toString()`; `None` while ZAP holds its empty response header.
    pub response: Option<String>,
    pub body: Vec<u8>,
    pub from_target: bool,
    pub error: Option<Error>,
    /// Each redirection followed, as the message `followRedirections` sent for it.
    pub redirects: Vec<Exchange>,
}

impl Exchange {
    pub fn request_header(&self) -> Option<HttpRequestHeader> {
        HttpRequestHeader::parse(&self.request, false).ok()
    }

    pub fn response_header(&self) -> Option<HttpResponseHeader> {
        HttpResponseHeader::parse(self.response.as_deref()?).ok()
    }
}

/// `Character.toUpperCase` per char, as `normalisedHeaderName` (`Locale.ROOT`) does.
fn upper(name: &str) -> String {
    name.to_uppercase()
}

/// ZAP's `HttpHeader` fields: the `mMsgHeader` text and the `mHeaderFields` map, mutated as
/// `addHeader`, `setHeader` and `setContentLength` do (the two can disagree, as upstream).
#[derive(Debug, Clone)]
struct Fields {
    text: String,
    map: HashMap<String, Vec<String>>,
    content_length: i32,
}

impl Fields {
    fn new() -> Self {
        Self {
            text: String::new(),
            map: HashMap::new(),
            content_length: -1,
        }
    }

    /// `HttpHeader.parse` of header lines as `getHeadersAsString` returns them.
    fn parse(text: &str) -> Self {
        let mut fields = Self::new();
        for line in text.split(CRLF).filter(|l| !l.is_empty()) {
            if let Some((name, value)) = line.split_once(':') {
                let (name, value) = (java_trim(name), java_trim(value));
                if name.eq_ignore_ascii_case(CONTENT_LENGTH)
                    && let Some(len) = java_parse_int(value)
                {
                    fields.content_length = len;
                }
                fields.add(name, value);
            }
        }
        fields
    }

    fn add(&mut self, name: &str, value: &str) {
        self.text.push_str(&format!("{name}: {value}{CRLF}"));
        self.map.entry(upper(name)).or_default().push(value.into());
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.map.get(&upper(name))?.first().map(String::as_str)
    }

    /// `setHeader`: appends when absent, otherwise rewrites (or deletes) every line the
    /// `^ *\Qname\E *: *[^\r\n]*\r\n` (`CASE_INSENSITIVE | MULTILINE`) pattern matches.
    fn set(&mut self, name: &str, value: Option<&str>) {
        if self.map.get(&upper(name)).is_none_or(Vec::is_empty) && value.is_some() {
            self.add(name, value.unwrap_or_default());
            return;
        }
        let mut pattern = String::from(r"(?mR)^ *");
        for c in name.chars() {
            if c.is_ascii_alphabetic() {
                pattern.push_str(&format!(
                    "[{}{}]",
                    c.to_ascii_lowercase(),
                    c.to_ascii_uppercase()
                ));
            } else {
                pattern.push_str(&regex::escape(&c.to_string()));
            }
        }
        // ponytail: Java's MULTILINE `^` also follows U+0085, U+2028 and U+2029; a header value
        // holding one could have a following "name:" rewritten by ZAP and not here.
        pattern.push_str(" *: *[^\r\n]*\r\n");
        let line = value.map_or(String::new(), |v| format!("{name}: {v}{CRLF}"));
        if let Ok(re) = Regex::new(&pattern) {
            self.text = re.replace_all(&self.text, NoExpand(&line)).into_owned();
        }
        match value {
            Some(v) => {
                self.map.insert(upper(name), vec![v.into()]);
            }
            None => {
                self.map.remove(&upper(name));
            }
        }
    }

    fn set_content_length(&mut self, len: i32) {
        if self.content_length != len {
            self.set(CONTENT_LENGTH, Some(&len.to_string()));
            self.content_length = len;
        }
    }

    /// `getHeaders()`.
    fn headers(&self) -> Vec<(String, String)> {
        self.text
            .split(CRLF)
            .filter_map(|line| line.split_once(':'))
            .map(|(n, v)| (java_trim(n).to_string(), java_trim(v).to_string()))
            .collect()
    }

    /// `HttpSenderApache.copyHeaders`.
    fn copy(&mut self, headers: &[(String, String)]) {
        for (name, value) in headers {
            if name.eq_ignore_ascii_case(CONTENT_LENGTH) {
                if let Some(len) = java_parse_int(value) {
                    self.set_content_length(len);
                }
                self.set(name, Some(value));
            } else {
                self.add(name, value);
            }
        }
    }
}

/// ZAP's `HttpMessage` while it is being sent.
#[derive(Debug, Clone)]
struct Message {
    method: String,
    uri: Uri,
    version: String,
    secure: bool,
    request: Fields,
    body: Vec<u8>,
    /// The `setMessage` start line `copyResponse` builds, and the copied headers.
    response: Option<(String, Fields)>,
    response_body: Vec<u8>,
    from_target: bool,
    /// Whether `updateRequestHeaders` ran: the start line was re-parsed.
    updated: bool,
}

impl Message {
    fn new(header: &HttpRequestHeader, body: &[u8]) -> Self {
        Self {
            method: header.method().into(),
            uri: header.uri().clone(),
            version: header.version().into(),
            secure: header.is_secure(),
            request: Fields::parse(header.headers_as_string()),
            body: body.into(),
            response: None,
            response_body: Vec::new(),
            from_target: false,
            updated: false,
        }
    }

    fn prime(&self) -> String {
        let prime = format!("{} {} {}", self.method, self.uri, self.version);
        if !self.updated {
            return prime;
        }
        HttpRequestHeader::parse(&prime, false).map_or(prime, |h| h.prime_header())
    }

    fn exchange(&self, error: Option<Error>) -> Exchange {
        let response = self.response.as_ref().map(|(start, fields)| {
            let prime =
                HttpResponseHeader::parse(start).map_or(start.clone(), |h| h.prime_header());
            format!("{prime}{CRLF}{}{CRLF}", fields.text)
        });
        Exchange {
            request: format!("{}{CRLF}{}{CRLF}", self.prime(), self.request.text),
            request_body: self.body.clone(),
            response,
            body: self.response_body.clone(),
            from_target: self.from_target,
            error,
            redirects: Vec::new(),
        }
    }

    /// `HttpRequestHeader.getHostName`.
    fn host_name(&self) -> String {
        self.uri.host().ok().flatten().unwrap_or_default()
    }

    /// `HttpRequestHeader.getHostPort`.
    fn host_port(&self) -> i32 {
        match self.uri.port() {
            p if p > -1 => p,
            _ if self.secure => 443,
            _ => 80,
        }
    }

    /// `HttpSenderApache.createExpectedHost`: the raw host, with the port when not the default.
    fn expected_host(&self) -> String {
        let Some(authority) = self.uri.escaped_authority() else {
            return String::new();
        };
        let host = authority
            .find('@')
            .map_or(authority, |at| &authority[at + 1..]);
        let end = if host.starts_with('[') {
            host.find(']').map_or(host.len(), |i| i + 1)
        } else {
            host.find(':').unwrap_or(host.len())
        };
        let mut host = host[..end].to_string();
        let port = self.uri.port();
        if port != -1 && port != if self.secure { 443 } else { 80 } {
            host.push_str(&format!(":{port}"));
        }
        host
    }
}

/// `HttpRoute` target: `HttpHost` compares its name case-insensitively.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Route {
    scheme: String,
    host: String,
    port: u16,
}

impl fmt::Display for Route {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://{}:{}", self.scheme, self.host, self.port)
    }
}

/// The `BasicClassicHttpRequest` `createHttpRequest` builds.
struct Outgoing {
    method: String,
    target: String,
    version: (i32, i32),
    headers: Vec<(String, String)>,
    route: Route,
    cookie_host: String,
}

/// A response head the exec chain returned, with its connection.
struct Received {
    conn: Conn,
    head: Head,
    framing: Option<Framing>,
    /// `Some(expiry)` when `DefaultConnectionReuseStrategy` keeps the connection.
    reuse: Option<Option<Instant>>,
    te_removed: bool,
    /// The request headers as sent, `Cookie` included.
    sent: Vec<(String, String)>,
}

struct Pooled {
    route: Route,
    conn: Conn,
    idle_since: Instant,
    expiry: Option<Instant>,
}

/// `HttpSenderApache`: one connection pool shared by every sender.
pub struct Client {
    timeout: Duration,
    pool: Vec<Pooled>,
}

impl Default for Client {
    fn default() -> Self {
        Self::new(TIMEOUT)
    }
}

impl Client {
    pub fn new(timeout: Duration) -> Self {
        Self {
            timeout,
            pool: Vec::new(),
        }
    }

    /// `HttpSender.sendAndReceive(msg, config)`. `jar` is the sender's local cookie store
    /// (`CookieUsage.LOCAL`, the spider's); `None` ignores cookies (the requestor's
    /// `IGNORE` spec, global state being off).
    pub fn send(
        &mut self,
        header: &HttpRequestHeader,
        body: &[u8],
        config: &Config,
        mut jar: Option<&mut Jar>,
    ) -> Exchange {
        let mut message = Message::new(header, body);
        if let Err(e) = self.send_message(&mut message, config, jar.as_deref_mut()) {
            return message.exchange(Some(e));
        }
        let mut redirects = Vec::new();
        let mut error = None;
        if config.follow_redirects {
            error = self.follow(&mut message, config, jar, &mut redirects).err();
        }
        let mut exchange = message.exchange(error);
        exchange.redirects = redirects;
        exchange
    }

    /// `BaseHttpSender.followRedirections`; `message` ends with the last response received.
    fn follow(
        &mut self,
        message: &mut Message,
        config: &Config,
        mut jar: Option<&mut Jar>,
        redirects: &mut Vec<Exchange>,
    ) -> Result<(), Error> {
        let mut hop = message.clone();
        for _ in 0..MAX_REDIRECTS {
            let Some((_, response)) = &hop.response else {
                return Ok(());
            };
            let code = response_code(&hop);
            if !matches!(code, 301 | 302 | 303 | 307 | 308) {
                return Ok(());
            }
            let Some(location) = response.get("Location").map(str::to_string) else {
                return Ok(());
            };
            let target = Uri::with_base(&hop.uri, &location, true).or_else(|escaped| {
                Uri::with_base(&hop.uri, &location, false).map_err(|_| {
                    Error::io_class(
                        "org.apache.commons.httpclient.InvalidRedirectLocationException",
                        &format!("Invalid redirect location: {location}"),
                    )
                    .caused_by(format!(
                        "org.apache.commons.httpclient.URIException: {}",
                        escaped.0
                    ))
                })
            })?;
            let rewrite = match code {
                301 | 302 => hop.method.eq_ignore_ascii_case("POST"),
                _ => {
                    code == 303
                        && !(hop.method.eq_ignore_ascii_case("GET")
                            || hop.method.eq_ignore_ascii_case("HEAD"))
                }
            };
            let mut next = hop.clone();
            next.request = Fields::parse(&hop.request.text);
            next.response = None;
            next.response_body.clear();
            next.from_target = false;
            next.updated = false;
            next.secure = target
                .scheme()
                .is_some_and(|s| s.eq_ignore_ascii_case("https"));
            next.uri = target;
            if rewrite {
                next.method = "GET".into();
                next.request.set("content-type", None);
                next.request.set(CONTENT_LENGTH, None);
                next.body.clear();
            }
            let result = self.send_message(&mut next, config, jar.as_deref_mut());
            redirects.push(next.exchange(result.clone().err()));
            result?;
            message.response = next.response.clone();
            message.response_body = next.response_body.clone();
            hop = next;
        }
        Ok(())
    }

    /// `HttpSenderApache.sendImpl0` without authentication, proxies or HTTP/2.
    fn send_message(
        &mut self,
        message: &mut Message,
        config: &Config,
        mut jar: Option<&mut Jar>,
    ) -> Result<(), Error> {
        message.from_target = false;
        let outgoing = self.outgoing(message)?;
        let timeout = config.so_timeout.unwrap_or(self.timeout);
        let mut attempt = 1;
        let received = loop {
            match self.attempt(&outgoing, &message.body, timeout, jar.as_deref_mut()) {
                Ok(received) => break received,
                Err(e) if e.kind == Kind::Retriable && attempt <= MAX_RETRIES => attempt += 1,
                Err(e) => return Err(e.surfaced()),
            }
        };
        let Received {
            mut conn,
            head,
            framing,
            reuse,
            te_removed,
            sent,
        } = received;

        message.from_target = true;
        let start = format!(
            "{} {} {} {} {}",
            head.code,
            head.reason,
            head.version(),
            head.code,
            head.reason
        );
        let mut fields = Fields::new();
        fields.copy(&head.headers);
        let event_stream = fields
            .get("content-type")
            .is_some_and(|t| t.to_lowercase().contains("text/event-stream"));
        message.response = Some((start, fields));

        let mut clean = true;
        if !event_stream && let Some(framing) = framing {
            let (body, ended) = wire::read_body(&mut conn, framing).map_err(Error::surfaced)?;
            message.response_body = body;
            clean = ended;
        } else {
            message.response_body.clear();
        }
        if let Some(expiry) = reuse
            && clean
        {
            self.pool.push(Pooled {
                route: outgoing.route.clone(),
                conn,
                idle_since: Instant::now(),
                expiry,
            });
        }

        message.updated = true;
        message.request = Fields::new();
        message.request.copy(&sent);
        if te_removed && !event_stream {
            let len = message.response_body.len() as i32;
            if let Some((_, fields)) = &mut message.response {
                fields.set_content_length(len);
            }
        }
        Ok(())
    }

    /// `createHttpRequest`: host normalisation on the message, then the copy that is sent.
    fn outgoing(&self, message: &mut Message) -> Result<Outgoing, Error> {
        let expected = message.expected_host();
        if message.request.get("host").is_none() {
            message.request.add("host", &expected);
        } else {
            let name = message
                .request
                .headers()
                .into_iter()
                .map(|(n, _)| n)
                .find(|n| n.eq_ignore_ascii_case("host"))
                .unwrap_or_else(|| "host".into());
            message.request.set(&name, Some(&expected));
        }
        let mut headers = Vec::new();
        let mut host_seen = false;
        for (name, value) in message.request.headers() {
            if name == "host" {
                if host_seen {
                    continue;
                }
                host_seen = true;
            }
            headers.push((name, value));
        }
        if message.version.eq_ignore_ascii_case("HTTP/2") {
            return Err(Error::new(
                "paikata.UnsupportedVersion",
                "HTTP/2 requests are not supported",
                Kind::Final,
            ));
        }
        let version = java_version(&message.version)?;
        if message
            .uri
            .escaped_authority()
            .is_some_and(|a| a.contains('@'))
        {
            return Err(Error::http(
                "ProtocolException",
                "Request URI authority contains deprecated userinfo component".into(),
            ));
        }
        let port = message.host_port();
        let scheme = message.uri.scheme().unwrap_or("http").to_lowercase();
        let host = message.host_name();
        Ok(Outgoing {
            method: message.method.clone(),
            target: message
                .uri
                .escaped_path_query()
                .unwrap_or_else(|| "/".into()),
            version,
            headers,
            route: Route {
                scheme,
                host: host.to_lowercase(),
                port: u16::try_from(port).map_err(|_| {
                    Error::runtime(format!(
                        "java.lang.IllegalArgumentException: port out of range:{port}"
                    ))
                })?,
            },
            cookie_host: host,
        })
    }

    /// One pass of the exec chain below `HttpRequestRetryExec`: lease, `MainClientExec`'s
    /// request interceptors, `ZapHttpRequestExecutor`, response interceptors and the reuse
    /// decision.
    fn attempt(
        &mut self,
        outgoing: &Outgoing,
        body: &[u8],
        timeout: Duration,
        jar: Option<&mut Jar>,
    ) -> Result<Received, Error> {
        let route = &outgoing.route;
        let mut conn = self.lease(route)?;
        conn.stream
            .set_read_timeout((!timeout.is_zero()).then_some(timeout))
            .map_err(Error::io)?;

        let mut headers = outgoing.headers.clone();
        let mut raw = Vec::new();
        let tracked = !outgoing.method.eq_ignore_ascii_case("CONNECT")
            && !outgoing.method.eq_ignore_ascii_case("TRACE");
        let origin = cookies::Origin::new(
            &outgoing.cookie_host,
            &outgoing.target,
            route.scheme == "https",
        );
        let mut jar = jar.filter(|_| tracked);
        if let Some(jar) = jar.as_deref_mut()
            && let Some(value) = jar.add_header(&origin, &mut headers)
        {
            raw.push(format!("Cookie: {value}"));
            headers.push(("Cookie".into(), value));
        }
        let written = headers.len() - raw.len();
        let mut bytes = wire::write_head(
            &outgoing.method,
            &outgoing.target,
            outgoing.version,
            &headers[..written],
            &raw,
        );
        bytes.extend_from_slice(body);
        conn.stream.write_all(&bytes).map_err(Error::io)?;
        conn.stream.flush().map_err(Error::io)?;

        let host = format!("{}:{}", route.host, route.port);
        let head = loop {
            let head = wire::read_head(&mut conn, &host)?;
            if head.code >= 200 || head.code == 101 {
                break head;
            }
        };
        let event_stream = wire::named(&head.headers, "Content-Type")
            .any(|t| t.to_lowercase().contains("event-stream"));
        let has_body = can_have_body(&outgoing.method, head.code);
        let framing = if head.code == 101 || event_stream || !has_body {
            None
        } else {
            Some(wire::framing(&head)?)
        };
        let mut head = head;
        if let Some(jar) = jar {
            let set_cookies: Vec<&str> = wire::named(&head.headers, "Set-Cookie").collect();
            jar.process(&set_cookies, &origin)?;
        }
        let te_removed = head.count("Transfer-Encoding") > 0;
        head.headers
            .retain(|(n, _)| !n.eq_ignore_ascii_case("Transfer-Encoding"));
        let reuse =
            (head.code != 101 && !event_stream && keep_alive(&outgoing.method, &headers, &head))
                .then(|| keep_alive_expiry(&head));
        Ok(Received {
            conn,
            head,
            framing,
            reuse,
            te_removed,
            sent: headers,
        })
    }

    /// `PoolingHttpClientConnectionManager.lease`: the most recently released live connection
    /// of the route, validated after 2 s idle, else a new one.
    fn lease(&mut self, route: &Route) -> Result<Conn, Error> {
        let now = Instant::now();
        while let Some(i) = self.pool.iter().rposition(|p| p.route == *route) {
            let mut pooled = self.pool.remove(i);
            if pooled.expiry.is_some_and(|e| e <= now) {
                continue;
            }
            if now.duration_since(pooled.idle_since) >= VALIDATE_AFTER_INACTIVITY
                && pooled.conn.is_stale()
            {
                continue;
            }
            return Ok(pooled.conn);
        }
        connect(route, self.timeout).map(Conn::new)
    }
}

fn response_code(message: &Message) -> i32 {
    message
        .response
        .as_ref()
        .and_then(|(start, _)| HttpResponseHeader::parse(start).ok())
        .map_or(0, |h| h.status_code())
}

/// `HttpSenderApache.toHttpVersion`.
fn java_version(version: &str) -> Result<(i32, i32), Error> {
    let rest = &version[version.find('/').map_or(0, |i| i + 1)..];
    let (major, minor) = match rest.split_once('.') {
        Some((major, minor)) => (major, Some(minor)),
        None => (rest, None),
    };
    let parse = |s: &str| {
        java_parse_int(s).ok_or_else(|| {
            Error::runtime(format!(
                "java.lang.NumberFormatException: For input string: \"{s}\""
            ))
        })
    };
    let major = parse(major)?;
    let minor = minor.map_or(Ok(0), parse)?;
    if major < 0 || minor < 0 {
        let which = if major < 0 { "major" } else { "minor" };
        return Err(Error::runtime(format!(
            "java.lang.IllegalArgumentException: Protocol {which} version may not be negative"
        )));
    }
    Ok((major, minor))
}

/// `MessageSupport.canResponseHaveBody(method, response)`.
fn can_have_body(method: &str, code: i32) -> bool {
    if method.eq_ignore_ascii_case("HEAD")
        || (method.eq_ignore_ascii_case("CONNECT") && code == 200)
    {
        return false;
    }
    code >= 200 && code != 204 && code != 304
}

/// `DefaultClientConnectionReuseStrategy.keepAlive`, after `RemoveTransferEncoding`.
fn keep_alive(method: &str, request: &[(String, String)], head: &Head) -> bool {
    if method.eq_ignore_ascii_case("CONNECT") && head.code == 200 {
        return true;
    }
    let has = |name: &str| request.iter().any(|(n, _)| n.eq_ignore_ascii_case(name));
    if has("Content-Length") && has("Transfer-Encoding") {
        return false;
    }
    if wire::tokens(request, "Connection").any(|t| t.eq_ignore_ascii_case("close")) {
        return false;
    }
    let te = head.first("Transfer-Encoding").is_some();
    if !te && can_have_body(method, head.code) && head.count("Content-Length") != 1 {
        return false;
    }
    let http11 = (head.major, head.minor) >= (1, 1);
    if !http11 && te {
        return false;
    }
    if head.code == 204
        && (te
            || head
                .first("Content-Length")
                .and_then(java_parse_long)
                .is_some_and(|len| len > 0))
    {
        return false;
    }
    let name = if head.first("Connection").is_some() {
        "Connection"
    } else {
        "Proxy-Connection"
    };
    if head.first(name).is_some() {
        let mut tokens = wire::tokens(&head.headers, name);
        return if http11 {
            !tokens.any(|t| t.eq_ignore_ascii_case("close"))
        } else {
            tokens.any(|t| t.eq_ignore_ascii_case("keep-alive"))
        };
    }
    http11
}

/// `DefaultConnectionKeepAliveStrategy`: `Keep-Alive: timeout=N`, else three minutes; a
/// non-positive duration never expires.
fn keep_alive_expiry(head: &Head) -> Option<Instant> {
    let seconds = wire::named(&head.headers, "Keep-Alive")
        .flat_map(|v| v.split(','))
        .filter_map(|element| {
            let (name, value) = element.split_once('=')?;
            let value = value.trim().trim_matches('"');
            name.trim().eq_ignore_ascii_case("timeout").then_some(value)
        })
        .find_map(java_parse_long);
    match seconds {
        Some(s) if s <= 0 => None,
        Some(s) => Instant::now().checked_add(Duration::from_secs(s as u64)),
        None => Instant::now().checked_add(KEEP_ALIVE),
    }
}

/// `DefaultHttpClientConnectionOperator.connect`: every resolved address in turn (IPv4 first,
/// as `InetAddress.getAllByName`), failures enhanced by `ConnectExceptionSupport`.
fn connect(route: &Route, timeout: Duration) -> Result<Box<dyn wire::Stream>, Error> {
    let host = route.host.trim_start_matches('[').trim_end_matches(']');
    let unknown = || {
        Error::new(
            "org.zaproxy.addon.network.common.ZapUnknownHostException",
            &format!("{host}: Name or service not known"),
            Kind::Final,
        )
    };
    let mut addresses: Vec<SocketAddr> = (host, route.port)
        .to_socket_addrs()
        .map_err(|_| unknown())?
        .collect();
    addresses.sort_by_key(SocketAddr::is_ipv6);
    let last = addresses.len().checked_sub(1).ok_or_else(unknown)?;
    for (i, address) in addresses.iter().enumerate() {
        let stream = if timeout.is_zero() {
            TcpStream::connect(address)
        } else {
            TcpStream::connect_timeout(address, timeout)
        };
        match stream {
            Ok(stream) => {
                stream.set_nodelay(true).map_err(Error::io)?;
                if route.scheme == "https" {
                    return tls::connect(stream, &route.host, timeout);
                }
                return Ok(Box::new(stream));
            }
            Err(e) if i == last => return Err(enhance(&e, route)),
            Err(_) => {}
        }
    }
    Err(unknown())
}

/// `ConnectExceptionSupport.enhance`.
fn enhance(e: &io::Error, route: &Route) -> Error {
    use io::ErrorKind::*;
    let (class, cause) = match e.kind() {
        TimedOut | WouldBlock => (
            "org.apache.hc.client5.http.ConnectTimeoutException",
            "Connect timed out",
        ),
        ConnectionRefused => (
            "org.apache.hc.client5.http.HttpHostConnectException",
            "Connection refused",
        ),
        NetworkUnreachable => (
            "org.apache.hc.client5.http.HttpHostConnectException",
            "Network is unreachable",
        ),
        HostUnreachable => {
            return Error::io_class("java.net.NoRouteToHostException", "No route to host");
        }
        _ => return Error::io(io::Error::new(e.kind(), e.to_string())),
    };
    Error::io_class(class, &format!("Connect to {route} failed: {cause}"))
}

#[cfg(test)]
mod tests;
