//! Differential replay of tests/web/rules/cases/<file>.json against ZAP's answers in
//! tests/web/rules/expected/<file>.jsonl (recorded by tests/web/rules/oracle.sh).

use super::all;
use crate::web::message::body::{HttpBody, provided_charset};
use crate::web::message::header::{HttpHeader, HttpRequestHeader, HttpResponseHeader};
use crate::web::pscan::alert::Alert;
use crate::web::pscan::scan::{
    HttpMessage, Options, PassiveScan, PassiveScanRule, RuleError, RuleFactory, Session,
};
use crate::web::pscan::store::{AlertStore, ContextUrl};
use base64::Engine;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::time::Duration;

thread_local! {
    pub(super) static ORACLE_TIME: std::cell::Cell<Option<Duration>> = const { std::cell::Cell::new(None) };
}

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/web/rules/");

#[derive(Deserialize)]
struct Case {
    name: String,
    messages: Vec<Message>,
    #[serde(default)]
    contexts: Vec<CaseContext>,
}

#[derive(Deserialize)]
struct CaseContext {
    include: Vec<String>,
}

/// The cases' contexts all come from plan URLs, i.e. the include regex `url + ".*"`.
fn contexts(case: &Case) -> Vec<ContextUrl> {
    case.contexts
        .iter()
        .flat_map(|c| &c.include)
        .map(|r| {
            r.strip_suffix(".*")
                .and_then(ContextUrl::new)
                .unwrap_or_else(|| panic!("{}: unsupported context {r}", case.name))
        })
        .collect()
}

#[derive(Deserialize)]
struct Message {
    #[serde(rename = "type")]
    kind: i32,
    tree: Option<String>,
    from_target_host: bool,
    request_header: String,
    request_body: Body,
    response_header: String,
    response_body: Body,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Body {
    Text(String),
    Base64 { base64: String },
}

impl Body {
    fn bytes(&self) -> Vec<u8> {
        match self {
            Body::Text(s) => s.as_bytes().to_vec(),
            Body::Base64 { base64 } => base64::engine::general_purpose::STANDARD
                .decode(base64)
                .expect("base64 body"),
        }
    }
}

/// ZAP's answer for one case.
#[derive(Deserialize)]
struct Answer {
    #[serde(default)]
    messages: Vec<Stored>,
    #[serde(default)]
    alerts: Vec<Value>,
    #[serde(default)]
    errors: Vec<Value>,
    fatal: Option<String>,
}

/// The message as ZAP read it back from the history table.
#[derive(Deserialize)]
struct Stored {
    id: i32,
    node: Option<String>,
    request_header: Option<String>,
    response_header: Option<String>,
    from_target_host: Option<bool>,
}

/// Every case file's stem (`site-fixture`, `rule-10020`, ...), sorted.
fn case_files() -> Vec<String> {
    let mut files: Vec<_> = fs::read_dir(format!("{DIR}cases"))
        .expect("tests/web/rules/cases")
        .filter_map(|e| {
            let name = e.expect("dir entry").file_name().into_string().ok()?;
            Some(name.strip_suffix(".json")?.to_string())
        })
        .collect();
    files.sort();
    files
}

fn cases(file: &str) -> Vec<Case> {
    let path = format!("{DIR}cases/{file}.json");
    serde_json::from_slice(&fs::read(&path).expect("case file"))
        .unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// ZAP's answers for one case file, by case name (missing file: none).
fn answers(file: &str) -> HashMap<String, Answer> {
    let path = format!("{DIR}expected/{file}.jsonl");
    let Ok(text) = fs::read_to_string(&path) else {
        return HashMap::new();
    };
    let mut lines = text.lines();
    let header: Value =
        serde_json::from_str(lines.next().expect("oracle header")).expect("oracle header");
    ORACLE_TIME.set(Some(Duration::from_millis(
        header["oracle"]["time"].as_u64().expect("oracle time"),
    )));
    lines
        .filter_map(|l| {
            let v: Value = serde_json::from_str(l).unwrap_or_else(|e| panic!("{path}: {e}"));
            let name = v.get("case")?.as_str()?.to_string();
            Some((name, serde_json::from_value(v).expect("answer")))
        })
        .collect()
}

/// `new HttpMessage(reqHeader, reqBody, resHeader, resBody)` as the history table rebuilds it.
fn http_message(m: &Message, s: &Stored) -> HttpMessage {
    let request = s.request_header.as_deref().unwrap_or(&m.request_header);
    let response = s.response_header.as_deref().unwrap_or(&m.response_header);
    let request_header = HttpRequestHeader::parse(request, false).expect("request header");
    let response_header = HttpResponseHeader::parse(response).expect("response header");
    assert_eq!(
        request_header.to_string(),
        request,
        "request header round trip"
    );
    assert_eq!(
        response_header.to_string(),
        response,
        "response header round trip"
    );
    let request_body = body(m.request_body.bytes(), &request_header, false);
    let response_body = body(m.response_body.bytes(), &response_header, true);
    HttpMessage {
        request_header,
        request_body,
        response_header,
        response_body,
        response_from_target_host: s.from_target_host.unwrap_or(m.from_target_host),
        history: None,
        node_name: s.node.clone(),
    }
}

/// `setRequestBody(byte[])` / `setResponseBody(byte[])`: the header's charset (UTF-8 for JSON)
/// and content encoding.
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

/// An alert as oracle.js prints it, minus `has_message` (alert tree bookkeeping).
fn record(a: &Alert, ids: &[i32]) -> Value {
    let msg = a
        .message
        .history_id
        .and_then(|id| ids.iter().position(|&i| i == id))
        .map_or(-1, |i| i as i64);
    json!({
        "msg": msg, "plugin": a.plugin_id, "ref": a.alert_ref, "name": a.name, "risk": a.risk,
        "confidence": a.confidence, "uri": a.uri, "method": a.method, "param": a.param,
        "attack": a.attack, "evidence": a.evidence, "other": a.other_info,
        "input_vector": a.input_vector, "cwe": a.cwe_id, "wasc": a.wasc_id,
        "description": a.description, "solution": a.solution, "reference": a.reference,
        "tags": a.tags,
    })
}

/// Rule failures ZAP logged ("Scan rule 'NAME' failed on record N"), as (message, rule name).
fn oracle_exceptions(errors: &[Value]) -> Vec<(i64, String)> {
    errors
        .iter()
        .filter_map(|e| {
            let line = e["line"].as_str()?;
            let name = line.split("Scan rule '").nth(1)?.split("' failed").next()?;
            Some((e["msg"].as_i64().unwrap_or(-1), name.to_string()))
        })
        .collect()
}

#[derive(Default)]
struct Tally {
    pass: usize,
    fail: usize,
    first: Option<String>,
}

#[derive(Default)]
struct Totals {
    tally: BTreeMap<i32, Tally>,
    oracle_counts: BTreeMap<i64, usize>,
    missing: Vec<String>,
}

/// Replays every case with `factories`; per registered plugin id, the cases that match ZAP.
fn compare(factories: &[RuleFactory]) -> (BTreeMap<i32, String>, BTreeMap<i32, Tally>) {
    let names: BTreeMap<i32, String> = factories
        .iter()
        .map(|f| {
            let r = f();
            (r.plugin_id(), r.name())
        })
        .collect();
    let mut totals = Totals {
        tally: names.keys().map(|&id| (id, Tally::default())).collect(),
        ..Totals::default()
    };
    let mut total = 0;
    for file in case_files() {
        let answers = answers(&file);
        let cases = cases(&file);
        total += cases.len();
        for case in &cases {
            replay(
                factories,
                &names,
                case,
                answers.get(&case.name),
                &mut totals,
            );
        }
        ORACLE_TIME.set(None);
    }
    let Totals {
        tally,
        oracle_counts,
        missing,
    } = totals;
    println!("{total} cases; ZAP alerts per plugin in the corpus: {oracle_counts:?}");
    assert!(
        missing.is_empty(),
        "cases without an oracle answer (run tests/web/rules/oracle.sh on their files): {missing:?}"
    );
    (names, tally)
}

/// Replays one case and tallies, per registered plugin id, whether it matches ZAP's answer.
fn replay(
    factories: &[RuleFactory],
    names: &BTreeMap<i32, String>,
    case: &Case,
    answer: Option<&Answer>,
    totals: &mut Totals,
) {
    let Some(answer) = answer else {
        totals.missing.push(case.name.clone());
        return;
    };
    assert!(answer.fatal.is_none(), "{}: oracle failed", case.name);
    assert_eq!(answer.messages.len(), case.messages.len(), "{}", case.name);
    for e in &answer.errors {
        let line = e["line"].as_str().unwrap_or_default();
        assert!(!line.starts_with("TIMEOUT"), "{}: {line}", case.name);
    }
    for a in &answer.alerts {
        *totals
            .oracle_counts
            .entry(a["plugin"].as_i64().unwrap_or(-1))
            .or_default() += 1;
    }
    let ids: Vec<i32> = answer.messages.iter().map(|s| s.id).collect();
    let mut scan = PassiveScan::new(factories, Options::default())
        .expect("known ids")
        .with_contexts(contexts(case));
    // As the oracle does: every record and its Sites tree nodes before the scanner wakes.
    let mut session = Session::default();
    for (m, s) in case.messages.iter().zip(&answer.messages) {
        let id = session.add(http_message(m, s), m.kind, m.tree.is_some());
        assert_eq!(id, s.id, "{}: history id", case.name);
    }
    let mut store = AlertStore::default();
    let mut exceptions = Vec::new();
    let mut unsupported = None;
    for (i, &id) in ids.iter().enumerate() {
        let msg = session.history(id).expect("added");
        match scan.scan(msg, &session, &mut store) {
            Ok(outcome) => {
                exceptions.extend(outcome.exceptions.into_iter().map(|(id, _)| (i as i64, id)))
            }
            Err(RuleError::Unsupported(e) | RuleError::Exception(e)) => {
                unsupported = Some(format!("message {i}: unsupported: {e}"));
                break;
            }
        }
    }
    let ours: Vec<Value> = store
        .tree()
        .flat_map(|(_, _, alerts)| alerts.map(|a| record(a, &ids)).collect::<Vec<_>>())
        .collect();
    let theirs_exc = oracle_exceptions(&answer.errors);
    for (&id, name) in names {
        let pick = |v: &[Value]| -> Vec<Value> {
            v.iter()
                .filter(|a| a["plugin"] == id)
                .map(|a| {
                    let mut a = a.clone();
                    a.as_object_mut().map(|o| o.remove("has_message"));
                    a
                })
                .collect()
        };
        let (want, got) = (pick(&answer.alerts), pick(&ours));
        let want_exc: Vec<i64> = theirs_exc
            .iter()
            .filter(|e| &e.1 == name)
            .map(|e| e.0)
            .collect();
        let got_exc: Vec<i64> = exceptions
            .iter()
            .filter(|e| e.1 == id)
            .map(|e| e.0)
            .collect();
        let diff = if let Some(u) = &unsupported {
            Some(u.clone())
        } else if want != got {
            let i = want.iter().zip(&got).take_while(|(a, b)| a == b).count();
            Some(format!(
                "alert #{i}: ZAP {} / ours {} (ZAP raised {}, ours {})",
                want.get(i).map_or("none".into(), Value::to_string),
                got.get(i).map_or("none".into(), Value::to_string),
                want.len(),
                got.len()
            ))
        } else if want_exc != got_exc {
            Some(format!(
                "exceptions on messages: ZAP {want_exc:?} / ours {got_exc:?}"
            ))
        } else {
            None
        };
        let t = totals.tally.get_mut(&id).expect("registered");
        match diff {
            None => t.pass += 1,
            Some(d) => {
                t.fail += 1;
                t.first.get_or_insert(format!("{}: {d}", case.name));
            }
        }
    }
}

#[test]
fn rules_match_zap() {
    let (names, tally) = compare(&all());
    for (id, t) in &tally {
        println!("{id} {}: {} pass, {} fail", names[id], t.pass, t.fail);
        if let Some(first) = &t.first {
            println!("  first difference: {first}");
        }
    }
    assert!(tally.values().all(|t| t.fail == 0), "rules differ from ZAP");
}

/// The replay notices a rule that raises nothing where ZAP raised alerts.
#[test]
fn harness_detects_missing_alerts() {
    #[derive(Default)]
    struct Silent;
    impl PassiveScanRule for Silent {
        fn plugin_id(&self) -> i32 {
            10020
        }
        fn name(&self) -> String {
            "silent".into()
        }
    }
    let (_, tally) = compare(&[super::rule::<Silent>]);
    assert!(tally[&10020].fail > 0 && tally[&10020].pass > 0);
}
