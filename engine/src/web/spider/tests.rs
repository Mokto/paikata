//! Replays every recorded spider scenario against a fake server that answers like
//! `tests/web/server.py`, and compares the requests with what ZAP sent.

use super::{Fetch, Request, Response, spider};
use serde_json::Value;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/web");
const ORIGIN: &str = "http://127.0.0.1:8081";

struct Logged {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: String,
}

struct Site {
    dir: PathBuf,
    log: Vec<Logged>,
}

/// `urllib.parse.quote(target, safe="")`.
fn quote(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"_.-~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

impl Fetch for Site {
    fn fetch(&mut self, request: &Request) -> io::Result<Response> {
        if request.uri.host().ok().flatten().as_deref() != Some("127.0.0.1")
            || request.uri.port() != 8081
        {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "not the site",
            ));
        }
        let mut target = request.uri.escaped_path_query().unwrap_or_default();
        if !target.starts_with('/') {
            target.insert(0, '/');
        }
        self.log.push(Logged {
            method: request.method.clone(),
            target: target.clone(),
            headers: request.headers.clone(),
            body: request.body.iter().map(|&b| b as char).collect(),
        });
        let file = [quote(&target) + ".http", "404.http".into()]
            .into_iter()
            .map(|f| self.dir.join(f))
            .find(|p| p.is_file());
        let raw = match file {
            Some(p) => fs::read(p)?,
            None => {
                b"HTTP/1.1 404 Not Found\nContent-Type: text/plain\nContent-Length: 9\n\nNot Found"
                    .to_vec()
            }
        };
        let split = raw.windows(2).position(|w| w == b"\n\n");
        let (head, body) = match split {
            Some(i) => (&raw[..i], raw[i + 2..].to_vec()),
            None => (&raw[..], Vec::new()),
        };
        let head = String::from_utf8_lossy(head);
        let mut lines = head.split('\n');
        let status_line = lines.next().unwrap_or_default().to_string();
        let mut headers: Vec<(String, String)> = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(n, v)| (n.to_string(), v.trim_start().to_string()))
            .collect();
        if !headers.iter().any(|(n, _)| {
            n.eq_ignore_ascii_case("content-length") || n.eq_ignore_ascii_case("transfer-encoding")
        }) {
            headers.push(("Content-Length".into(), body.len().to_string()));
        }
        let body = if request.method == "HEAD" {
            Vec::new()
        } else {
            body
        };
        Ok(Response {
            status_line,
            headers,
            body,
        })
    }
}

fn first_difference(expected: &Path, log: &[Logged]) -> Option<String> {
    let text = fs::read_to_string(expected).ok()?;
    let want: Vec<Value> = text
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_str(l).expect("requests.jsonl line"))
        .collect();
    for (i, w) in want.iter().enumerate() {
        let Some(got) = log.get(i) else {
            return Some(format!("#{i}: missing {} {}", w["method"], w["target"]));
        };
        let headers: Vec<(String, String)> = w["headers"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|h| {
                (
                    h[0].as_str().unwrap_or_default().into(),
                    h[1].as_str().unwrap_or_default().into(),
                )
            })
            .collect();
        let same_headers = headers.len() == got.headers.len()
            && headers
                .iter()
                .zip(&got.headers)
                .all(|(a, b)| a.0.eq_ignore_ascii_case(&b.0) && a.1 == b.1);
        if w["method"] != got.method.as_str()
            || w["target"] != got.target.as_str()
            || !same_headers
            || w["body"] != got.body.as_str()
        {
            return Some(format!(
                "#{i}: want {} {} {headers:?}, got {} {} {:?}",
                w["method"], w["target"], got.method, got.target, got.headers
            ));
        }
    }
    log.get(want.len()).map(|extra| {
        format!(
            "#{}: unexpected {} {}",
            want.len(),
            extra.method,
            extra.target
        )
    })
}

#[test]
fn requests_match_zap() {
    let mut sites: Vec<String> = fs::read_dir(format!("{ROOT}/sites"))
        .expect("sites")
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.starts_with("spider-") || n == "fixture")
        .collect();
    sites.sort();
    let mut failures = Vec::new();
    for name in &sites {
        let mut site = Site {
            dir: PathBuf::from(format!("{ROOT}/sites/{name}")),
            log: Vec::new(),
        };
        spider(ORIGIN, &mut site);
        let expected = PathBuf::from(format!("{ROOT}/expected/{name}/requests.jsonl"));
        let diff = if expected.is_file() {
            first_difference(&expected, &site.log)
        } else {
            Some("not recorded".into())
        };
        if let Some(diff) = diff {
            println!("{name}: {diff}");
            failures.push(name.clone());
        }
    }
    println!(
        "{}/{} spider scenarios match ZAP",
        sites.len() - failures.len(),
        sites.len()
    );
    assert!(failures.is_empty(), "{failures:?}");
}
