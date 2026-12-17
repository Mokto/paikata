//! How `scan` splits policies between the native providers and Opengrep, with a stub Opengrep that
//! records each call and answers like Opengrep would.
use serde_json::Value;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

fn javascript() -> Vec<&'static str> {
    include_str!("../rules.yaml")
        .split("\n  - id: ")
        .filter(|rule| rule.contains("\n    languages: [javascript, typescript]\n"))
        .filter_map(|rule| rule.lines().next())
        .collect()
}

const ROUTE: &str = "app.get('/', (req, res) => {\n  res.send(req.query.q);\n});\n";

struct Run {
    report: Value,
    /// Each Opengrep call's config and the targets after the options.
    calls: Vec<(String, Vec<String>)>,
    jobs: Vec<usize>,
}

fn row(path: &Path, rule: &str, line: u64, start: u64, end: u64) -> Value {
    serde_json::json!({
        "check_id": rule,
        "path": path,
        "start": {"line": line, "col": 3, "offset": start},
        "end": {"offset": end},
        "extra": {"severity": "ERROR", "message": "Stub match.", "metadata": {"cwe": "CWE-79"}},
    })
}

/// The stub reports every file as scanned except `omitted.py` on fallback.
fn scan(
    files: &[(&str, &str)],
    main: impl Fn(&Path) -> Vec<Value>,
    fallback: impl Fn(&Path) -> Vec<Value>,
) -> Run {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    for (path, src) in files {
        fs::create_dir_all(root.join(path).parent().unwrap()).unwrap();
        fs::write(root.join(path), src).unwrap();
    }
    let root = fs::canonicalize(root).unwrap();
    let scanned: Vec<PathBuf> = files
        .iter()
        .filter(|(p, _)| !p.starts_with('.'))
        .map(|(p, _)| root.join(p))
        .collect();
    let answer = |results: Vec<Value>, scanned: &[PathBuf]| {
        serde_json::json!({"results": results, "errors": [], "paths": {"scanned": scanned}})
            .to_string()
    };
    fs::write(dir.path().join("main.json"), answer(main(&root), &scanned)).unwrap();
    let mut scanned = scanned;
    scanned.retain(|p| !p.ends_with("omitted.py"));
    fs::write(
        dir.path().join("fallback.json"),
        answer(fallback(&root), &scanned),
    )
    .unwrap();
    let stub = dir.path().join("opengrep");
    let calls = dir.path().join("calls");
    fs::write(
        &stub,
        format!(
            r#"#!/bin/sh
n=0
while ! mkdir "{calls}/$n" 2>/dev/null; do n=$((n+1)); test "$n" -lt 10 || exit 1; done
cp "$3" "{calls}/$n/config"
printf '%s\n' "$@" > "{calls}/$n/args"
for arg do case "$arg" in */failed.py) exit 2 ;; esac; done
if [ -d "$arg" ]; then
    test ! -f "$arg/main-error.go" || exit 2
    cat "{dir}/main.json"
else
    cat "{dir}/fallback.json"
fi
"#,
            calls = calls.display(),
            dir = dir.path().display()
        ),
    )
    .unwrap();
    fs::set_permissions(&stub, fs::Permissions::from_mode(0o700)).unwrap();
    fs::create_dir(&calls).unwrap();
    let out = dir.path().join("out");
    let status = Command::new(env!("CARGO_BIN_EXE_paikata"))
        .env_clear()
        .env("OPENGREP_BIN", &stub)
        .env("PAIKATA_WORKER_CPUS", "2")
        .env("PATH", "/usr/bin:/bin")
        .args(["scan", "--offline", "--target", "test", "--out"])
        .arg(&out)
        .arg(&root)
        .status()
        .unwrap();
    assert!(status.success());
    let report = serde_json::from_slice(&fs::read(out.join("findings.json")).unwrap()).unwrap();
    let mut calls: Vec<_> = fs::read_dir(&calls)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    calls.sort_by_key(|p| {
        p.file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .parse::<u32>()
            .unwrap()
    });
    let mut jobs = Vec::new();
    let calls = calls
        .iter()
        .map(|call| {
            let args = fs::read_to_string(call.join("args")).unwrap();
            jobs.push(
                args.lines()
                    .skip_while(|a| *a != "--jobs")
                    .nth(1)
                    .unwrap()
                    .parse()
                    .unwrap(),
            );
            let targets = args
                .lines()
                .skip_while(|a| !a.starts_with("--max-target-bytes="))
                .skip(1)
                .map(|t| {
                    t.strip_prefix(root.to_str().unwrap())
                        .unwrap_or(t)
                        .to_owned()
                })
                .collect();
            (fs::read_to_string(call.join("config")).unwrap(), targets)
        })
        .collect();
    Run {
        report,
        calls,
        jobs,
    }
}

fn ids(config: &str) -> Vec<&str> {
    config
        .lines()
        .filter_map(|l| l.strip_prefix("  - id: "))
        .collect()
}

fn sast(report: &Value) -> Vec<(String, String, u64)> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["scope"] == "sast:test")
        .map(|f| {
            (
                f["rule_id"].as_str().unwrap().to_owned(),
                f["file"].as_str().unwrap().to_owned(),
                f["line"].as_u64().unwrap(),
            )
        })
        .collect()
}

#[test]
fn javascript_only_scans_need_no_opengrep_when_native_analysis_finishes() {
    let run = scan(
        &[
            ("app.js", ROUTE),
            ("lib.ts", "export const x = 1;\n"),
            (".tsx", "new Function();\n"),
            ("tests/ignored.js", "new Function();\n"),
            ("bundle.min.js", "new Function();\n"),
            (".pnp.cjs", "new Function();\n"),
        ],
        |_| vec![],
        |_| vec![],
    );
    assert!(run.calls.is_empty());
    assert_eq!(
        sast(&run.report),
        [
            ("js-dynamic-function".into(), ".tsx".into(), 1),
            ("node-reflected-xss".into(), "app.js".into(), 2),
        ]
    );
    let finding = run.report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule_id"] == "node-reflected-xss")
        .unwrap();
    assert_eq!(finding["tool"], "opengrep");
    assert_eq!(finding["severity"], "HIGH");
    assert_eq!(finding["ids"], serde_json::json!(["CWE-79"]));
}

#[test]
fn a_failed_non_javascript_scan_keeps_native_findings() {
    let run = scan(
        &[("app.js", ROUTE), ("main-error.go", "package main\n")],
        |_| vec![],
        |_| vec![],
    );
    assert_eq!(run.calls.len(), 1);
    assert_eq!(
        sast(&run.report),
        [("node-reflected-xss".into(), "app.js".into(), 2)]
    );
    assert!(
        run.report["failed_scopes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|scope| scope == "sast:test")
    );
}

#[test]
fn unparsed_files_get_the_native_policies_from_opengrep() {
    let broken = "app.get('/', (req, res) => {\n  res.send(req.query.q)\n";
    let run = scan(
        &[
            ("app.js", ROUTE),
            ("src/broken.ts", broken),
            ("tool.go", "package main\n"),
        ],
        // The main run never has native policies; were it to return one, it would be kept.
        |_| vec![],
        |root| {
            vec![
                row(&root.join("src/broken.ts"), "node-reflected-xss", 2, 31, 52),
                // A completed file keeps its native matches only.
                row(&root.join("app.js"), "node-sql-injection", 1, 0, 3),
            ]
        },
    );
    let [(main, main_targets), (fallback, targets)] = run.calls.as_slice() else {
        panic!("two Opengrep calls expected: {:?}", run.calls.len());
    };
    assert!(javascript().iter().all(|id| !ids(main).contains(id)));
    assert_eq!(main_targets, &[""]);
    assert_eq!(ids(fallback), javascript());
    assert_eq!(targets, &["/src/broken.ts"]);
    assert_eq!(
        sast(&run.report),
        [
            ("node-reflected-xss".into(), "app.js".into(), 2),
            ("node-reflected-xss".into(), "src/broken.ts".into(), 2),
        ]
    );
}

#[test]
fn python_only_scans_need_no_opengrep_when_native_analysis_finishes() {
    for padding in [String::new(), "# context\n".repeat(7000)] {
        let run = scan(
            &[
                ("app.py", "requests.get(url)\n"),
                ("types.pyi", "requests.get(url)\n"),
                ("db.py", "cursor.execute(request.GET['q'])\n"),
                ("large.py", &padding),
                (".semgrep/example.py", "requests.get(url)\n"),
                ("tests/example.py", "requests.get(url)\n"),
                ("app.min.js/example.py", "requests.get(url)\n"),
                ("foo_test.go/example.py", "requests.get(url)\n"),
                (".pnp.js/example.py", "requests.get(url)\n"),
                ("ignored.PY", "requests.get(url)\n"),
            ],
            |_| vec![],
            |_| vec![],
        );
        assert!(run.calls.is_empty());
        assert_eq!(
            sast(&run.report),
            [
                (
                    "python-requests-timeout".into(),
                    ".semgrep/example.py".into(),
                    1
                ),
                ("python-requests-timeout".into(), "app.py".into(), 1),
                ("python-sql-injection".into(), "db.py".into(), 1),
                ("python-requests-timeout".into(), "types.pyi".into(), 1)
            ]
        );
        assert!(
            !run.report["failed_scopes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s == "sast:test")
        );
    }
}

#[test]
fn oversized_python_files_keep_opengrep_target_selection() {
    let run = scan(
        &[("big.py", &"#".repeat(1_000_001))],
        |_| vec![],
        |_| vec![],
    );
    assert_eq!(ids(&run.calls[0].0), ["python-targets"]);
    assert_eq!(run.calls[0].1, [""]);
}

#[test]
fn python_unresolved_files_stay_with_opengrep() {
    let db = ("db.py", "cursor.execute(unknown_query)\n");
    let matches = |root: &Path| vec![row(&root.join(db.0), "python-sql-injection", 1, 15, 31)];
    let small = scan(&[db], |_| vec![], matches);
    assert_eq!(small.calls.len(), 1);
    assert!(ids(&small.calls[0].0).contains(&"python-sql-injection"));

    let padding = "# context\n".repeat(7000);
    let run = scan(
        &[
            db,
            ("safe.py", "value = request.GET['q']\n"),
            ("large.py", &padding),
        ],
        |_| vec![],
        matches,
    );
    let [(fallback, targets)] = run.calls.as_slice() else {
        panic!("one fallback expected: {:?}", run.calls.len());
    };
    let python: Vec<_> = include_str!("../rules.yaml")
        .split("\n  - id: ")
        .filter(|r| r.contains("\n    languages: [python]"))
        .filter_map(|r| r.lines().next())
        .collect();
    assert_eq!(ids(fallback), python);
    assert_eq!(targets, &["/db.py"]);
    assert_eq!(run.report["findings"], small.report["findings"]);
    assert_eq!(
        sast(&run.report),
        [("python-sql-injection".into(), "db.py".into(), 1)]
    );
}

#[test]
fn python_flows_and_fallback_share_one_report() {
    let run = scan(
        &[
            ("flows.py", include_str!("../engine/tests/python/flows.py")),
            (
                "guard.py",
                "def f(request):\n    if allowed:\n        open(request.GET['file'])\n",
            ),
            ("large.py", &"# context\n".repeat(7000)),
        ],
        |_| vec![],
        |root| {
            vec![row(
                &root.join("guard.py"),
                "python-path-traversal",
                3,
                45,
                64,
            )]
        },
    );
    let [(_, targets)] = run.calls.as_slice() else {
        panic!("expected one fallback")
    };
    assert_eq!(targets, &["/guard.py"]);
    let rows = sast(&run.report);
    assert_eq!(rows.len(), 8);
    assert_eq!(
        rows[0],
        ("python-sql-injection".into(), "flows.py".into(), 8)
    );
    assert_eq!(
        rows[7],
        ("python-path-traversal".into(), "guard.py".into(), 3)
    );
}

#[test]
fn a_missing_fallback_target_keeps_native_findings_but_fails_coverage() {
    let run = scan(
        &[
            ("app.py", "requests.get(url)\n"),
            ("omitted.py", "cursor.execute(unknown)\n"),
            ("padding.py", &"# context\n".repeat(7000)),
        ],
        |_| vec![],
        |_| vec![],
    );
    assert_eq!(
        sast(&run.report),
        [("python-requests-timeout".into(), "app.py".into(), 1)]
    );
    assert!(
        run.report["failed_scopes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|scope| scope == "sast:test")
    );
}

#[test]
fn python_fallback_workers_follow_the_remaining_input_size() {
    let native = "#".repeat(200_000);
    let import = "from pickle import *\n#";
    for (bytes, jobs) in [(128 * 1024, 1), (128 * 1024 + 1, 2)] {
        let padded = format!("{import}{}", "x".repeat(bytes - 2 * import.len()));
        let run = scan(
            &[("native.py", &native), ("a.py", import), ("b.py", &padded)],
            |_| vec![],
            |_| vec![],
        );
        assert_eq!(run.jobs, [jobs]);
        assert_eq!(run.calls[0].1, ["/a.py", "/b.py"]);
        assert_eq!(ids(&run.calls[0].0).len(), 45);
    }
}

#[test]
fn python_flow_batch_rechecks_positives_and_keeps_independent_results() {
    let padding = "# context\n".repeat(7000);
    let flows = format!("def f(request):\n    open(request.path)\ncursor.execute(sql)\n{padding}");
    let mixed = format!("cursor.execute(sql)\nrequests.get(url)\n{padding}");
    for other in ["mixed.py", "omitted.py", "failed.py"] {
        let run = scan(
            &[
                ("flows.py", &flows),
                (other, &mixed),
                ("local.py", "requests.get(url)\n"),
            ],
            |_| vec![],
            |root| {
                let mut hits = vec![row(
                    &root.join("flows.py"),
                    "python-path-traversal",
                    2,
                    25,
                    37,
                )];
                if other == "mixed.py" {
                    hits.push(row(&root.join(other), "python-requests-timeout", 2, 20, 37));
                }
                hits
            },
        );
        assert_eq!(run.calls.len(), 2);
        for (config, targets) in &run.calls {
            if targets == &["/flows.py"] {
                assert_eq!(
                    ids(config),
                    ["python-sql-injection", "python-path-traversal"]
                );
            } else {
                assert_eq!(targets, &[format!("/{other}")]);
                assert_eq!(ids(config).len(), 45);
            }
        }
        let hits = sast(&run.report);
        assert_eq!(hits.len(), if other == "mixed.py" { 3 } else { 2 });
        assert_eq!(
            hits[0],
            ("python-path-traversal".into(), "flows.py".into(), 2)
        );
        assert_eq!(
            hits[1],
            ("python-requests-timeout".into(), "local.py".into(), 1)
        );
        assert_eq!(
            run.report["failed_scopes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|scope| scope == "sast:test"),
            other != "mixed.py"
        );
    }
}

#[test]
fn a_root_ignore_file_keeps_every_policy_in_opengrep() {
    let run = scan(
        &[("app.js", ROUTE), (".semgrepignore", "vendor/\n")],
        |root| vec![row(&root.join("app.js"), "node-reflected-xss", 2, 31, 52)],
        |_| vec![],
    );
    let [(config, _)] = run.calls.as_slice() else {
        panic!("one Opengrep call expected");
    };
    assert!(javascript().iter().all(|id| ids(config).contains(id)));
    assert_eq!(
        sast(&run.report),
        [("node-reflected-xss".into(), "app.js".into(), 2)]
    );
}

#[test]
fn native_matches_keep_opengrep_order_and_fingerprints() {
    // Opengrep orders matches by path, then start and end offset, then policy; ordinals and so
    // fingerprints follow that order.
    let two =
        "app.get('/', (req, res) => {\n  res.send(req.query.a);\n  res.send(req.query.b);\n});\n";
    let first = scan(&[("a.js", two), ("b.js", ROUTE)], |_| vec![], |_| vec![]);
    let again = scan(&[("b.js", ROUTE), ("a.js", two)], |_| vec![], |_| vec![]);
    assert_eq!(
        sast(&first.report),
        [
            ("node-reflected-xss".into(), "a.js".into(), 2),
            ("node-reflected-xss".into(), "a.js".into(), 3),
            ("node-reflected-xss".into(), "b.js".into(), 2),
        ]
    );
    let prints = |r: &Value| -> Vec<Value> {
        r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["fingerprint"].clone())
            .collect()
    };
    assert_eq!(prints(&first.report), prints(&again.report));
    let unique: std::collections::BTreeSet<_> = prints(&first.report)
        .into_iter()
        .map(|v| v.to_string())
        .collect();
    assert_eq!(unique.len(), 3);
}
