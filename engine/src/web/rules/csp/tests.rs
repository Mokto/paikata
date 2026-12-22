//! Replays tests/web/rules/csp/corpus.json against htmlunit-csp's answers in expected.jsonl
//! (recorded by tests/web/rules/csp/oracle.sh): errors in consumer order, exceptions and the
//! queries 10055 makes on every parsed policy.

use super::policy::{self, FetchDirectiveKind, JavaException, Policy};
use super::{URLS, WILDCARD_CHECKS, allows};
use serde_json::{Value, json};
use std::path::Path;

fn bit(b: bool) -> char {
    if b { '1' } else { '0' }
}

fn governing(p: &Policy, kind: FetchDirectiveKind) -> Value {
    p.governing(kind).map_or(Value::Null, |d| {
        json!({
            "e": d.unsafe_eval(),
            "h": d.unsafe_hashes(),
            "x": d.hashes().iter().map(ToString::to_string).collect::<Vec<_>>(),
        })
    })
}

fn summary(p: &Policy) -> Result<Value, JavaException> {
    let mut q = String::new();
    for (_, check) in WILDCARD_CHECKS {
        for url in URLS.iter() {
            q.push(bit(allows(p, check, url)?));
        }
    }
    q.push(bit(p.allows_unsafe_inline_script()));
    q.push(bit(p.allows_unsafe_inline_style()));
    let m: String = [p.has_sandbox(), p.has_frame_ancestors(), p.has_report_uri()]
        .into_iter()
        .map(bit)
        .collect();
    Ok(json!({
        "s": p.serialize(),
        "q": q,
        "gs": governing(p, FetchDirectiveKind::ScriptSrc),
        "gt": governing(p, FetchDirectiveKind::StyleSrc),
        "m": m,
    }))
}

fn exception(e: &JavaException) -> Value {
    json!(format!("{}: {}", e.class(), e.message()))
}

fn answer(s: &str) -> Result<Value, JavaException> {
    let mut list_errors = Vec::new();
    let list = match policy::parse_serialized_csp_list(s, &mut |sev, m, p, d, v| {
        list_errors.push(json!([sev.name(), m, p, d, v]))
    }) {
        Ok(policies) => json!({
            "x": null,
            "p": policies.iter().map(summary).collect::<Result<Vec<_>, _>>()?,
        }),
        Err(e) => json!({"x": exception(&e), "p": []}),
    };
    let mut meta_errors = Vec::new();
    let meta = match policy::parse_serialized_csp(
        s,
        &mut |sev, m, d, v| meta_errors.push(json!([sev.name(), m, d, v])),
        true,
    ) {
        Ok(p) => json!({"x": null, "p": summary(&p)?}),
        Err(e) => json!({"x": exception(&e), "p": null}),
    };
    let with = |mut v: Value, e: Vec<Value>| {
        v["e"] = Value::Array(e);
        v
    };
    Ok(json!({"list": with(list, list_errors), "meta": with(meta, meta_errors)}))
}

#[test]
fn parser_matches_htmlunit_csp() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/web/rules/csp");
    let corpus: Vec<String> =
        serde_json::from_str(&std::fs::read_to_string(dir.join("corpus.json")).expect("corpus"))
            .expect("corpus json");
    let expected = std::fs::read_to_string(dir.join("expected.jsonl")).expect("expected");
    let rows: Vec<Value> = expected
        .split('\n')
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_str(l).expect("expected json"))
        .collect();
    assert_eq!(
        rows.len(),
        corpus.len(),
        "rerun tests/web/rules/csp/oracle.sh"
    );
    let (mut pass, mut fail) = (0, 0);
    for (s, row) in corpus.iter().zip(&rows) {
        let mut want = row.clone();
        want.as_object_mut().map(|o| o.remove("i"));
        match answer(s) {
            Ok(got) if got == want => pass += 1,
            got => {
                fail += 1;
                if fail <= 5 {
                    println!("csp {:?}\n  ZAP  {want}\n  ours {got:?}", s);
                }
            }
        }
    }
    println!("csp parser: {pass} pass, {fail} fail");
    assert_eq!(fail, 0);
}
