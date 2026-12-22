//! Replays recordings of ZAP 2.17's `HttpSender` (tests/web/net-record.sh) against an in-process
//! copy of tests/web/net-server.py, comparing the raw requests received and what ZAP held.

use super::*;
use serde_json::Value;
use std::fs;
use std::io::Read;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;

const SITES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/web/sites");
const EXPECTED: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/web/expected");
const NOT_FOUND: &[u8] =
    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

type Log = Arc<Mutex<Vec<(usize, Vec<u8>)>>>;

fn json(path: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn jsonl(path: &Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| char::from(b)).collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// net-server.py: returns the port and the log of (connection number, raw request).
/// Responses naming the recorder's port (8082) name this server's instead.
fn serve(site: PathBuf) -> (u16, Log) {
    let routes = json(&site.join("server.json"));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = Log::default();
    let accepted = log.clone();
    thread::spawn(move || {
        for (number, conn) in listener.incoming().enumerate() {
            let (site, routes, log) = (site.clone(), routes.clone(), accepted.clone());
            thread::spawn(move || serve_conn(conn.unwrap(), number, port, &site, &routes, &log));
        }
    });
    (port, log)
}

fn read_request(conn: &mut TcpStream, buf: &mut Vec<u8>) -> Option<Vec<u8>> {
    let mut chunk = [0; 65536];
    let end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        match conn.read(&mut chunk) {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = latin1(&buf[..end]);
    let length: usize = head
        .split("\r\n")
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .find(|(n, _)| n.trim().eq_ignore_ascii_case("content-length"))
        .map_or(0, |(_, v)| v.trim().parse().unwrap());
    while buf.len() < end + length {
        match conn.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    let take = (end + length).min(buf.len());
    Some(buf.drain(..take).collect())
}

fn serve_conn(
    mut conn: TcpStream,
    number: usize,
    port: u16,
    site: &Path,
    routes: &Value,
    log: &Log,
) {
    let mut buf = Vec::new();
    while let Some(request) = read_request(&mut conn, &mut buf) {
        log.lock().unwrap().push((number, request.clone()));
        let target = latin1(request.split(|&b| b == b' ').nth(1).unwrap_or_default());
        let Some(route) = routes.get(&target) else {
            let _ = conn.write_all(NOT_FOUND);
            return;
        };
        let raw = fs::read(site.join(route["raw"].as_str().unwrap())).unwrap();
        let raw = latin1(&raw).replace(":8082", &format!(":{port}"));
        let raw: Vec<u8> = raw.chars().map(|c| c as u8).collect();
        let _ = conn.write_all(&raw);
        match route["then"].as_str().unwrap() {
            "close" => return,
            "hang" => {
                thread::sleep(Duration::from_secs(route["seconds"].as_u64().unwrap()));
                return;
            }
            _ => {}
        }
    }
}

/// Sends every scenario of tests/web/sites/NAME/scenarios.json as net-probe.js does (the spider's
/// sender with local cookies and no redirects, or the requestor's following them) and compares
/// with tests/web/expected/NAME. Returns the number of scenarios.
fn replay(name: &str) -> usize {
    let (port, log) = serve(Path::new(SITES).join(name));
    let fix = |s: &str| s.replace(":8082", &format!(":{port}"));
    let scenarios = json(&Path::new(SITES).join(name).join("scenarios.json"));
    let recorded = jsonl(&Path::new(EXPECTED).join(name).join("zap.jsonl"));
    let scenarios = scenarios.as_array().unwrap();
    assert_eq!(scenarios.len(), recorded.len());

    let mut client = Client::default();
    let mut jar = Jar::default();
    for (scenario, zap) in scenarios.iter().zip(&recorded) {
        let name = zap["name"].as_str().unwrap();
        assert_eq!(zap.get("probeError"), None, "{name}");
        let header =
            HttpRequestHeader::parse(&fix(zap["request"].as_str().unwrap()), false).unwrap();
        let body = scenario["body"].as_str().unwrap_or_default().as_bytes();
        let requestor = scenario["sender"] == "requestor";
        let config = Config {
            follow_redirects: requestor,
            so_timeout: scenario["timeout"].as_u64().map(Duration::from_secs),
        };
        if let Some(seconds) = scenario["sleep"].as_f64() {
            thread::sleep(Duration::from_secs_f64(seconds));
        }
        let exchange = client.send(&header, body, &config, (!requestor).then_some(&mut jar));
        let error: Vec<String> = zap["error"].as_array().map_or(Vec::new(), |e| {
            e.iter().map(|c| fix(c.as_str().unwrap())).collect()
        });
        assert_eq!(
            exchange.error.map(|e| e.chain).unwrap_or_default(),
            error,
            "{name}: error"
        );
        assert_eq!(
            exchange.request,
            fix(zap["sent"].as_str().unwrap()),
            "{name}: request"
        );
        assert_eq!(
            exchange.response.as_deref().unwrap_or("HTTP/1.0 0\r\n\r\n"),
            zap["response"].as_str().unwrap(),
            "{name}: response"
        );
        assert_eq!(
            hex(&exchange.body),
            zap["body"].as_str().unwrap(),
            "{name}: body"
        );
        assert_eq!(
            exchange.from_target,
            zap["fromTarget"].as_bool().unwrap(),
            "{name}"
        );
    }

    let expected: Vec<(u64, String)> =
        jsonl(&Path::new(EXPECTED).join(name).join("requests.jsonl"))
            .iter()
            .map(|r| (r["conn"].as_u64().unwrap(), fix(r["raw"].as_str().unwrap())))
            .collect();
    let actual: Vec<(u64, String)> = log
        .lock()
        .unwrap()
        .iter()
        .map(|(conn, raw)| (*conn as u64, latin1(raw)))
        .collect();
    for (i, (actual, expected)) in actual.iter().zip(&expected).enumerate() {
        assert_eq!(actual, expected, "request {i}");
    }
    assert_eq!(actual.len(), expected.len());
    scenarios.len()
}

#[test]
fn replays_zap_wire_recording() {
    assert_eq!(replay("net-wire"), 61);
}

#[test]
fn replays_zap_connection_and_redirect_recording() {
    assert_eq!(replay("net-more"), 33);
}

#[test]
fn sets_headers_like_zap_http_header() {
    let mut fields = Fields::parse("Host: a\r\nX: 1\r\nhost: b\r\n");
    fields.set("HOST", Some("c"));
    assert_eq!(fields.text, "HOST: c\r\nX: 1\r\nHOST: c\r\n");
    assert_eq!(fields.get("host"), Some("c"));
    fields.set("x", None);
    assert_eq!(fields.text, "HOST: c\r\nHOST: c\r\n");
    fields.copy(&[
        ("Content-Length".into(), "3".into()),
        ("content-length".into(), "4".into()),
    ]);
    assert_eq!(fields.text, "HOST: c\r\nHOST: c\r\ncontent-length: 4\r\n");
    fields.set_content_length(4);
    assert_eq!(fields.content_length, 4);
}

#[test]
fn parses_versions_like_to_http_version() {
    assert_eq!(java_version("HTTP/1.1").unwrap(), (1, 1));
    assert_eq!(java_version("HTTP/1").unwrap(), (1, 0));
    assert_eq!(
        java_version("HTTP/x.1").unwrap_err().chain[1],
        "java.lang.NumberFormatException: For input string: \"x\""
    );
}
