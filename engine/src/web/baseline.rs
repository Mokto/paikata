//! The passive baseline ZAP's automation framework used to run for `paikata web`: context
//! `site` = `<origin>/`, the spider job, passive scanning of in-scope history records
//! (`scanOnlyInScope`) and the traditional-json report, read as `web::parse` reads it.
//!
//! ZAP's passive scanner runs concurrently with the spider. Records are scanned in history id
//! order, each as if the scanner kept up (right after the record and its Sites tree records were
//! written); a lookup whose answer depends on when the scanner actually got there (10112's
//! history search, Sites tree nodes) is unsupported, which leaves the scan incomplete.

use super::client::{Client, Config};
use super::message::body::{HttpBody, provided_charset};
use super::message::header::{HttpHeader, HttpRequestHeader, HttpResponseHeader, status};
use super::pscan::scan::{HttpMessage, Options, PassiveScan, RuleError, Session, TYPE_SPIDER};
use super::pscan::store::{self, AlertStore, ContextUrl};
use super::spider::{self, Fetch, Request, Response};
use super::{message::uri::Uri, rules};
use crate::{Context, Finding, Reason};
use anyhow::{Context as _, Result, bail};
use std::io;
use std::time::{Duration, Instant};

const TYPE_SPIDER_TASK: i32 = 9;
const TYPE_SPIDER_TEMPORARY: i32 = 19;
/// The plan's `passiveScan-wait` `maxDuration`.
const PASSIVE_SCAN_WAIT: Duration = Duration::from_secs(120);

/// The spider's sender: ZAP's HTTP client without redirects or cookies of its own (the spider
/// keeps its cookie jar and adds the `Cookie` field itself).
pub struct Sender(pub Client);

impl Fetch for Sender {
    fn fetch(&mut self, request: &Request) -> io::Result<Response> {
        let secure = request
            .uri
            .scheme()
            .is_some_and(|s| s.eq_ignore_ascii_case("https"));
        let header =
            HttpRequestHeader::parse(&request_text(request), secure).map_err(io::Error::other)?;
        let config = Config {
            follow_redirects: false,
            so_timeout: None,
        };
        let exchange = self.0.send(&header, &request.body, &config, None);
        if let Some(e) = exchange.error {
            return Err(io::Error::other(e));
        }
        let text = exchange
            .response
            .ok_or_else(|| io::Error::other("no response"))?;
        let mut lines = text.split("\r\n").filter(|l| !l.is_empty());
        let status_line = lines.next().unwrap_or_default().to_string();
        let headers = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(n, v)| (n.to_string(), v.trim_start().to_string()))
            .collect();
        Ok(Response {
            status_line,
            headers,
            body: exchange.body,
        })
    }
}

/// `HttpRequestHeader.toString()` of a spider request.
fn request_text(r: &Request) -> String {
    let mut text = format!("{} {} {}\r\n", r.method, r.uri, r.version);
    for (name, value) in &r.headers {
        text.push_str(&format!("{name}: {value}\r\n"));
    }
    text.push_str("\r\n");
    text
}

/// `setRequestBody(byte[])` / `setResponseBody(byte[])`.
fn body(raw: Vec<u8>, header: &HttpHeader, response: bool) -> HttpBody {
    let charset = header.charset();
    let charset = provided_charset(
        charset.as_deref(),
        header.has_content_type(&["application/json"]),
    );
    let coding = header.header("content-encoding");
    if response {
        HttpBody::response(raw, charset, coding)
    } else {
        HttpBody::request(raw, charset, coding)
    }
}

fn malformed() -> anyhow::Error {
    anyhow::Error::new(Reason::ExtractionFailed).context("malformed HTTP header")
}

/// The message as the history table stores it; `response` `None` is ZAP's empty response.
fn http_message(request: &Request, response: Option<(String, Vec<u8>)>) -> Result<HttpMessage> {
    let request_header =
        HttpRequestHeader::parse(&request_text(request), false).map_err(|_| malformed())?;
    let request_body = body(request.body.clone(), &request_header, false);
    let from_target = response.is_some();
    let (response_header, raw) = match response {
        Some((head, raw)) => (
            HttpResponseHeader::parse(&head).map_err(|_| malformed())?,
            raw,
        ),
        None => (HttpResponseHeader::empty(), Vec::new()),
    };
    let response_body = body(raw, &response_header, true);
    let node_name = spider::node_name(request_header.uri());
    Ok(HttpMessage {
        request_header,
        request_body,
        response_header,
        response_body,
        response_from_target_host: from_target,
        history: None,
        node_name,
    })
}

fn response_text(r: &Response) -> String {
    let mut text = format!("{}\r\n", r.status_line);
    for (name, value) in &r.headers {
        text.push_str(&format!("{name}: {value}\r\n"));
    }
    text.push_str("\r\n");
    text
}

/// `SpiderTask.setErrorResponse` (the stack trace is not reproduced).
fn error_response(e: &io::Error) -> (String, Vec<u8>) {
    let body = format!("{e}\n\nStack Trace:\n").into_bytes();
    let head = format!(
        "HTTP/1.1 400 ZAP IO Error\r\ncontent-type: text/plain; charset=UTF-8\r\ncontent-length: {}\r\n\r\n",
        body.len()
    );
    (head, body)
}

/// `Session.isInScope(href)`: the Sites tree node's `getHierarchicNodeName(false)`, else the
/// request URI.
fn in_scope(contexts: &[ContextUrl], uri: &Uri) -> bool {
    let url = spider::site_url(uri).unwrap_or_else(|| uri.to_string());
    store::in_scope(contexts, &url)
}

fn unsupported(what: String) -> anyhow::Error {
    anyhow::Error::new(Reason::UnsupportedInput).context(what)
}

/// Runs the baseline against `ctx.input` (an origin) through `fetch`.
pub(crate) fn run(ctx: &Context, fetch: &mut dyn Fetch, findings: &mut Vec<Finding>) -> Result<()> {
    let started = Instant::now();
    let deadline = Duration::from_secs(ctx.cli.timeout);
    let contexts = vec![
        ContextUrl::new(&format!("{}/", ctx.input))
            .ok_or_else(|| unsupported("origin not usable as a context URL".into()))?,
    ];
    let exchanges = spider::spider(&ctx.input, fetch);
    // `SpiderJob.UrlRequester`: a failed request is a job error, a status other than 200 a job
    // warning; either makes ZAP exit non-zero.
    match exchanges.first().map(|e| &e.response) {
        Some(Ok(r)) if spider::status_code(r) == status::OK => {}
        _ => bail!("the start URL did not answer 200 OK"),
    }
    if let Some(parser) = exchanges.iter().find_map(|e| e.unported) {
        return Err(unsupported(format!("{parser} spider parser is not ported")));
    }
    let mut session = Session::default();
    let mut scanned = Vec::new();
    for exchange in &exchanges {
        match &exchange.response {
            Ok(r) => {
                let msg =
                    http_message(&exchange.request, Some((response_text(r), r.body.clone())))?;
                let scope = in_scope(&contexts, msg.request_header.uri());
                let id = session.add(msg, TYPE_SPIDER, true);
                if scope {
                    scanned.push(id);
                }
            }
            Err(e) => {
                let msg = http_message(&exchange.request, Some(error_response(e)))?;
                session.add(msg, TYPE_SPIDER_TEMPORARY, false);
            }
        }
        for task in &exchange.queued {
            session.add(http_message(task, None)?, TYPE_SPIDER_TASK, false);
        }
    }
    let options = Options::default();
    let mut scan = PassiveScan::new(&rules::all(), options)
        .map_err(|id| anyhow::anyhow!("unknown passive rule {id}"))?
        .with_contexts(contexts.clone());
    let mut alerts = AlertStore::default();
    let scanning = Instant::now();
    for id in scanned {
        if started.elapsed() > deadline || scanning.elapsed() > PASSIVE_SCAN_WAIT {
            bail!(Reason::Timeout);
        }
        session.set_scanning(id);
        let msg = session.history(id).context("scanned record")?;
        match scan.scan(msg, &session, &mut alerts) {
            Ok(_) => {}
            Err(RuleError::Unsupported(e) | RuleError::Exception(e)) => {
                return Err(unsupported(format!("passive rule: {e}")));
            }
        }
    }
    store::findings(ctx, &alerts, &contexts, &session.sites(), findings)
}

#[cfg(test)]
mod tests;
