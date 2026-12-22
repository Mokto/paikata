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
    policies(&["javascript, typescript"])
}

fn policies(languages: &[&str]) -> Vec<&'static str> {
    let of = |rule: &str, l: &str| rule.contains(&format!("\n    languages: [{l}]\n"));
    include_str!("../rules.yaml")
        .split("\n  - id: ")
        .filter(|rule| languages.iter().any(|l| of(rule, l)))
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
/// Opengrep picks the files itself for scripts without an extension.
const SCRIPT: &str = "#!/usr/bin/env python3\n";

/// Opengrep picks the Python files itself when one is too large; the others stay native.
fn large() -> String {
    "#".repeat(1_000_001)
}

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
        if src.starts_with("#!") {
            fs::set_permissions(root.join(path), fs::Permissions::from_mode(0o755)).unwrap();
        }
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
for arg do case "$arg" in */failed.py|*/failed.php|*/failed.rb) exit 2 ;; esac; done
if [ -d "$arg" ]; then
    test ! -f "$arg/main-error.py" || exit 2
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
fn rust_tracks_request_values_not_framework_names_or_unsafe_blocks() {
    let source = r#"use hyper::Request;
#[derive(serde::Deserialize)]
struct Search { query: String }
async fn handle(req: Request<Body>) {
    if let Some(q) = req.uri().query() {
        tokio::fs::read(q).await;
    }
}
async fn find(body: axum::Json<Search>) {
    match Some(body.query) {
        Some(q) => sqlx::query(&q),
        None => sqlx::query("select 1"),
    };
    let n = body.query.parse::<u32>()?;
    sqlx::query(&format!("select {n}"));
    let data: Search = serde_json::from_slice(bytes)?;
    let mut slot = std::mem::MaybeUninit::<u8>::uninit();
    slot.write(1);
    unsafe { slot.assume_init() };
}
mod local {
    mod md5 {}
    fn f() { md5::compute(data); }
}"#;
    let run = scan(&[("src/main.rs", source)], |_| vec![], |_| vec![]);
    assert!(run.calls.is_empty());
    let mut rows = sast(&run.report);
    rows.sort();
    assert_eq!(
        rows,
        [
            ("rust-path-traversal".into(), "src/main.rs".into(), 6),
            ("rust-sql-injection".into(), "src/main.rs".into(), 11),
        ]
    );
}

#[test]
fn rust_follows_one_helper_without_leaking_caller_scope_or_repeating_sinks() {
    let source = r#"use std::fs::read;
async fn handler(axum::extract::Path(q): axum::extract::Path<String>) {
    use local::read;
    lookup(&q);
    lookup(&q);
    std::fs::read(select("ok", &q));
    std::fs::read(select(&q, "unused"));
    read(&q);
    let lookup = |_: &str| ();
    lookup(&q);
    std::fs::read(guarded(&q));
    std::fs::read(recurse(&q));
}
fn lookup(path: &str) {
    read(path);
    md5::compute("label");
    client.danger_accept_invalid_certs(true);
}
fn select<'a>(path: &'a str, _: &str) -> &'a str { return path; }
fn guarded(path: &str) -> &str {
    if !matches!(path,"a"|"b") { return "other"; }
    path
}
fn recurse(path: &str) -> &str { recurse(path) }
fn shadow(q: axum::extract::Query<String>) {
    let select = |a,b| "constant";
    read(select(q, "unused"));
    ambiguous(q);
}
#[cfg(feature = "one")]
fn ambiguous(name: String) { read(name); }
#[cfg(not(feature = "one"))]
fn ambiguous(_: String) {}
mod inner {
    fn handler(q: axum::extract::Query<String>) { lookup(q); }
}"#;
    let run = scan(&[("src/main.rs", source)], |_| vec![], |_| vec![]);
    assert!(run.calls.is_empty());
    let mut rows = sast(&run.report);
    rows.sort();
    assert_eq!(
        rows,
        [
            ("rust-md5".into(), "src/main.rs".into(), 16),
            ("rust-path-traversal".into(), "src/main.rs".into(), 7),
            ("rust-path-traversal".into(), "src/main.rs".into(), 15),
            ("rust-reqwest-certificates".into(), "src/main.rs".into(), 17),
        ]
    );
}

#[test]
fn rust_retries_legacy_try_without_hiding_other_parse_errors() {
    let source = r#"fn load() {
    let value = try!(example::get());
    try!(store(md5::compute(value)));
}"#;
    let run = scan(
        &[
            ("old.rs", source),
            ("bad.rs", "fn f(){try!(get()); let bad = ;}"),
        ],
        |_| vec![],
        |_| vec![],
    );
    assert_eq!(run.calls.len(), 1);
    assert_eq!(run.calls[0].1, ["/bad.rs"]);
    assert_eq!(sast(&run.report), [("rust-md5".into(), "old.rs".into(), 3)]);
    assert!(
        run.report["failed_scopes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|scope| scope == "sast:test")
    );
}

#[test]
fn rust_rejects_uninitialized_growth_but_not_initialized_or_reserved_storage() {
    let source = r#"fn resize(len: usize) {
    let mut buffer = vec![0u8; 4];
    buffer.reserve(len - 4);
    unsafe { buffer.set_len(len) };
    let mut ready = vec![0u8; 4];
    ready.reserve(len - 4);
    ready.resize(len, 0);
    unsafe { ready.set_len(len) };
    let mut slots: Vec<std::mem::MaybeUninit<u8>> = Vec::with_capacity(len);
    unsafe { slots.set_len(len) };
    let mut empty = Vec::<u8>::with_capacity(len);
    let zero = 0;
    unsafe { empty.set_len(zero) };
}
macro_rules! init {
    (bad) => { unsafe { std::mem::uninitialized::<u16>() } };
    (good) => { 0u16 };
}
fn item() { let _ = (init!(bad), init!(bad), init!(good)); }"#;
    let run = scan(&[("src/main.rs", source)], |_| vec![], |_| vec![]);
    assert!(run.calls.is_empty());
    let mut rows = sast(&run.report);
    rows.sort();
    assert_eq!(
        rows,
        [
            ("rust-uninitialized-value".into(), "src/main.rs".into(), 16),
            ("rust-uninitialized-vector".into(), "src/main.rs".into(), 4),
        ]
    );
}

#[test]
fn rust_distinguishes_uninitialized_storage_from_initialized_elements() {
    let source = r#"use core::mem::MaybeUninit as Slot;
fn buffers() {
    let safe: [Slot<u32>; 8] = unsafe { Slot::uninit().assume_init() };
    let invalid: [u32; 8] = unsafe { Slot::uninit().assume_init() };
    let mixed: [Slot<u32>; 8] = unsafe {
        let n: u32 = Slot::uninit().assume_init();
        Slot::uninit().assume_init()
    };
}"#;
    let run = scan(&[("src/main.rs", source)], |_| vec![], |_| vec![]);
    assert!(run.calls.is_empty());
    assert_eq!(
        sast(&run.report),
        [
            ("rust-assume-uninitialized".into(), "src/main.rs".into(), 4),
            ("rust-assume-uninitialized".into(), "src/main.rs".into(), 6),
        ]
    );
}

#[test]
fn rust_requires_evidence_of_an_unchecked_length_or_a_predictable_credential() {
    let source = r#"use std::{process::id as pid, slice::from_raw_parts as view};
fn prefix(bytes: &[u8], n: usize) -> &[u8] {
    let ptr = bytes.as_ptr();
    unsafe { view(ptr, n) }
}
fn checked(bytes: &[u8], n: usize) -> &[u8] {
    if n > bytes.len() { return &[]; }
    unsafe { view(bytes.as_ptr(), n) }
}
unsafe fn caller_checked(bytes: &[u8], n: usize) -> &[u8] {
    unsafe { view(bytes.as_ptr(), n) }
}
fn bounded(bytes: &[u8], n: usize) -> &[u8] {
    unsafe { view(bytes.as_ptr(), n.min(bytes.len())) }
}
fn generate_reset_token() -> String { format!("reset-{}", pid()) }
fn session_token(secret: &str) -> String { format!("{}-{secret}", pid()) }
fn request_label() -> String { format!("worker-{}", pid()) }
fn session_key() -> String {
    fn pid() -> String { secure_random() }
    format!("key-{}", pid())
}"#;
    let run = scan(&[("src/lib.rs", source)], |_| vec![], |_| vec![]);
    assert!(run.calls.is_empty());
    assert_eq!(
        sast(&run.report),
        [
            ("rust-unchecked-slice-length".into(), "src/lib.rs".into(), 4),
            (
                "rust-weak-secret-randomness".into(),
                "src/lib.rs".into(),
                16
            ),
        ]
    );
}

#[test]
fn rust_scans_native_and_ambiguous_files_without_losing_independent_matches() {
    let source = r#"pub use axum::extract::Query as Q;
impl Handler for Route {
    async fn run(Q(name): Q<String>) {
        let search = || db::raw(format!("select {name}"));
        let name = "safe";
        tokio::fs::read(name).await;
        client.danger_accept_invalid_hostnames(true);
    }
}
mod db { pub use diesel::sql_query as raw; }"#;
    let run = scan(
        &[
            ("lib.rs", source),
            ("copy.rs", source),
            ("tests/ignored.rs", source),
        ],
        |_| vec![],
        |_| vec![],
    );
    assert!(run.calls.is_empty());
    let mut rows = sast(&run.report);
    rows.sort();
    assert_eq!(
        rows,
        [
            ("rust-reqwest-hostnames".into(), "copy.rs".into(), 7),
            ("rust-reqwest-hostnames".into(), "lib.rs".into(), 7),
            ("rust-sql-injection".into(), "copy.rs".into(), 4),
            ("rust-sql-injection".into(), "lib.rs".into(), 4),
        ]
    );

    let run = scan(
        &[
            ("lib.rs", source),
            (
                "fallback.rs",
                "fn f(){let yes=true; client.danger_accept_invalid_certs(yes); md5::compute(data);}",
            ),
            ("broken.rs", "fn broken("),
        ],
        |_| vec![],
        |root| {
            vec![row(
                &root.join("fallback.rs"),
                "rust-reqwest-certificates",
                1,
                22,
                60,
            )]
        },
    );
    assert_eq!(run.calls.len(), 1);
    assert_eq!(
        ids(&run.calls[0].0),
        ["rust-reqwest-certificates", "rust-reqwest-hostnames"]
    );
    assert_eq!(run.calls[0].1, ["/broken.rs", "/fallback.rs"]);
    let rows = sast(&run.report);
    assert_eq!(rows.len(), 4);
    assert!(rows.contains(&("rust-md5".into(), "fallback.rs".into(), 1)));
    assert!(rows.contains(&("rust-reqwest-certificates".into(), "fallback.rs".into(), 1)));
    assert!(
        run.report["failed_scopes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|scope| scope == "sast:test")
    );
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
fn go_uses_native_policies_and_limits_fallback_to_unresolved_files() {
    let source = "package demo\nfunc sum(b []byte) { _ = md5.Sum(b) }\n";
    let run = scan(
        &[
            ("sum.go", source),
            (
                "alias.go",
                "package demo\nimport h \"crypto/md5\"\nfunc f(b []byte) { _ = h.Sum(b) }\n",
            ),
            ("sum_test.go", source),
            ("vendor/copy.go", source),
        ],
        |_| vec![],
        |_| vec![],
    );
    assert!(run.calls.is_empty());
    assert_eq!(
        sast(&run.report),
        [
            ("go-weak-hash".into(), "alias.go".into(), 3),
            ("go-weak-hash".into(), "sum.go".into(), 2)
        ]
    );
    let run = scan(
        &[
            ("sum.go", source),
            (
                "shadow.go",
                "package demo\nimport h \"crypto/md5\"\nfunc f(b []byte) { _ = h.Sum(b) }\nfunc g(h Handler) { h.Sum(nil) }\n",
            ),
            ("broken.go", "package demo\nfunc broken( {\n"),
            (
                "carried.go",
                "package demo\nfunc f(z *zip.Reader) {var paths []string; for _, f := range z.File {os.Create(paths[0]); paths = append(paths, f.Name)}}\n",
            ),
            (
                "cycle.go",
                "package demo\nfunc f(r *http.Request,n int){s:=\"\";for i:=0;i<n;i++{os.Open(s);s=r.URL.Path+s}}\n",
            ),
            (
                "conversion.go",
                "package demo\nvar r *http.Request\ntype T struct{}\nfunc (T) Itoa(i int) string {return r.URL.Path}\nfunc f(){strconv:=T{};db.Query(strconv.Itoa(1))}\n",
            ),
            (
                "deferred.go",
                "package demo\nfunc f(r *http.Request){defer func(){db.Query(r.URL.Path)}()}\n",
            ),
            (
                "dispatch.go",
                "package demo\nfunc (x *X) send(v string){os.Open(v)}\nfunc f(r *http.Request,x Sender){x.send(r.URL.Path)}\n",
            ),
            (
                "fields.go",
                "package demo\nfunc f(r *http.Request){ var p pair; p.A=r.URL.Path; p.B=r.Host }\n",
            ),
            (
                "global.go",
                "package demo\nvar q string\nfunc read(){db.Query(q)}\nfunc set(r *http.Request){q=r.URL.Path}\n",
            ),
            (
                "jump.go",
                "package demo\nfunc f(ok bool){repeat: if ok {goto repeat}}\n",
            ),
            (
                "mixed.go",
                "package demo\nfunc first(parts ...string) string {return parts[0]}\nfunc f(r *http.Request){ os.Open(first(\"local\", r.URL.Path)) }\n",
            ),
            (
                "servers.go",
                "package demo\nfunc f(){ x:=&app{A:&http.Server{}, B:&box{S:&http.Server{}}}; x.A.ReadTimeout=1 }\n",
            ),
            (
                "recursive.go",
                "package demo\nfunc loop(x string) string { return loop(x) }\nfunc f(r *http.Request){ os.Open(loop(r.URL.Path)) }\n",
            ),
        ],
        |_| vec![],
        |root| vec![row(&root.join("shadow.go"), "go-weak-hash", 3, 58, 66)],
    );
    let [(config, paths)] = run.calls.as_slice() else {
        panic!("expected a single fallback")
    };
    assert_eq!(
        paths,
        &[
            "/broken.go",
            "/carried.go",
            "/conversion.go",
            "/cycle.go",
            "/deferred.go",
            "/dispatch.go",
            "/fields.go",
            "/jump.go",
            "/mixed.go",
            "/recursive.go",
            "/servers.go",
            "/shadow.go"
        ]
    );
    assert_eq!(ids(config).len(), 21);
    assert!(ids(config).iter().all(|id| id.starts_with("go-")));
    let mut rows = sast(&run.report);
    rows.sort();
    assert_eq!(
        rows,
        [
            ("go-weak-hash".into(), "shadow.go".into(), 3),
            ("go-weak-hash".into(), "sum.go".into(), 2)
        ]
    );
}

#[test]
fn csharp_reports_unsupported_files_without_invoking_opengrep() {
    let source = "class C { void M() { var md5 = MD5.Create(); } }\n";
    let run = scan(
        &[("Hash.cs", source), ("tests/Ignored.cs", source)],
        |_| vec![],
        |_| vec![],
    );
    assert!(run.calls.is_empty());
    assert_eq!(
        sast(&run.report),
        [("csharp-weak-hash".into(), "Hash.cs".into(), 1)]
    );
    let large = " ".repeat(1_000_001);
    let run = scan(
        &[
            ("Hash.cs", source),
            ("Broken.cs", "class C { void M( }\n"),
            ("Handler.ashx", "handler"),
            ("Service.asmx", "service"),
            ("Oversized.cs", &large),
        ],
        |_| vec![],
        |_| vec![],
    );
    assert!(run.calls.is_empty());
    assert_eq!(
        sast(&run.report),
        [("csharp-weak-hash".into(), "Hash.cs".into(), 1)]
    );
    assert!(
        run.report["failed_scopes"]
            .as_array()
            .unwrap()
            .contains(&"sast:test".into())
    );
    assert!(
        run.report["skipped_scopes"]
            .as_array()
            .unwrap()
            .contains(&"sast:test".into())
    );
    assert_eq!(
        run.report["configuration_issues"],
        serde_json::json!([
            {"file": "Broken.cs", "code": "unparsed_source_file"},
            {"file": "Handler.ashx", "code": "unparsed_source_file"},
            {"file": "Oversized.cs", "code": "source_analysis_limit_reached"},
            {"file": "Service.asmx", "code": "unparsed_source_file"}
        ])
    );
}

#[test]
fn csharp_only_gaps_do_not_look_partially_complete() {
    for files in [
        vec![("Only.cs", "class C { void M( }")],
        vec![("Only.cs", "class C {}"), (".semgrepignore", "excluded/")],
        vec![(".opengrepignore", "excluded/"), ("Only.cs", "class C {}")],
    ] {
        let run = scan(&files, |_| vec![], |_| vec![]);
        assert!(run.calls.is_empty());
        assert!(
            run.report["failed_scopes"]
                .as_array()
                .unwrap()
                .contains(&"sast:test".into())
        );
        assert!(run.report.get("skipped_scopes").is_none());
    }
}

#[test]
fn broad_language_selection_does_not_invalidate_csharp_discovery() {
    let run = scan(
        &[("Good.cs", "class Good {}"), ("report", SCRIPT)],
        |_| vec![],
        |_| vec![],
    );
    let [(config, _)] = run.calls.as_slice() else {
        panic!("expected one external run for the non-C# file")
    };
    assert!(!config.contains("languages: [csharp]"));
    assert!(
        !run.report["failed_scopes"]
            .as_array()
            .unwrap()
            .contains(&"sast:test".into())
    );
}

#[test]
fn java_and_kotlin_never_start_opengrep() {
    let java =
        "class A { void f(HttpServletRequest request) { r.exec(request.getHeader(\"a\")); } }";
    let kotlin = "fun f(request: HttpServletRequest) { rt.exec(request.getHeader(\"a\")) }";
    let run = scan(
        &[
            ("A.java", java),
            ("b.kt", kotlin),
            ("Broken.java", "class {"),
        ],
        |_| vec![],
        |_| vec![],
    );
    assert!(run.calls.is_empty());
    assert_eq!(
        sast(&run.report),
        [
            ("java-command-injection".into(), "A.java".into(), 1),
            ("kotlin-command-injection".into(), "b.kt".into(), 1),
        ]
    );
    assert_eq!(
        run.report["configuration_issues"],
        serde_json::json!([{"file": "Broken.java", "code": "unparsed_source_file", "line": 1}])
    );
}

#[test]
fn plain_perl_scripts_do_not_request_external_languages() {
    let run = scan(
        &[
            ("report", "#!/usr/bin/env perl\n"),
            ("other", "#!/usr/bin/perl\n"),
            ("main.js", "const value = 1;\n"),
        ],
        |root| {
            for name in ["report", "other"] {
                fs::set_permissions(root.join(name), fs::Permissions::from_mode(0o755)).unwrap();
            }
            vec![]
        },
        |_| vec![],
    );
    assert!(run.calls.is_empty());
    assert!(
        !run.report["failed_scopes"]
            .as_array()
            .unwrap()
            .contains(&"sast:test".into())
    );
}

#[test]
fn unknown_ignore_rules_still_leave_csharp_incomplete() {
    let run = scan(
        &[("Good.cs", "class Good {}")],
        |root| {
            std::os::unix::fs::symlink("missing", root.join(".semgrepignore")).unwrap();
            vec![]
        },
        |_| vec![],
    );
    assert!(
        run.report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["scope"] == "sast:test" && d["code"] == "unsupported_input")
    );
    assert!(
        run.calls
            .iter()
            .all(|(config, _)| !config.contains("languages: [csharp]"))
    );
}

#[test]
fn mixed_scans_never_send_csharp_rules_or_fallback_targets() {
    for extra in [
        ("broken.py", "def unfinished("),
        (".semgrepignore", "excluded/"),
    ] {
        let run = scan(
            &[
                ("Only.cs", "class C { void M( }"),
                ("report", SCRIPT),
                extra,
            ],
            |_| vec![],
            |_| vec![],
        );
        assert_eq!(
            run.calls.len(),
            if extra.0.ends_with(".py") { 2 } else { 1 }
        );
        for (config, targets) in &run.calls {
            assert!(!config.contains("languages: [csharp]"));
            assert!(!targets.iter().any(|path| path.ends_with(".cs")));
        }
        assert!(
            run.report["failed_scopes"]
                .as_array()
                .unwrap()
                .contains(&"sast:test".into())
        );
    }
}

#[test]
fn a_failed_non_javascript_scan_keeps_native_findings() {
    let run = scan(
        &[("app.js", ROUTE), ("main-error.py", &large())],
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
            ("tool.py", &large()),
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
    assert_eq!(
        ids(fallback),
        policies(&["javascript, typescript", "python"])
    );
    assert_eq!(targets, &["/src/broken.ts", "/tool.py"]);
    assert_eq!(
        sast(&run.report),
        [
            ("node-reflected-xss".into(), "app.js".into(), 2),
            ("node-reflected-xss".into(), "src/broken.ts".into(), 2),
        ]
    );
}

#[test]
fn ruby_only_sends_unresolved_files_to_opengrep() {
    let source = ("main.rb", "eval(params[:code])");
    let run = scan(
        &[source, ("vendor/gem.rb", "eval(params)")],
        |_| vec![],
        |_| vec![],
    );
    let expected = [("ruby-code-injection".into(), "main.rb".into(), 1)];
    assert!(run.calls.is_empty());
    assert_eq!(sast(&run.report), expected);
    let run = scan(
        &[
            source,
            ("failed.rb", "def unfinished("),
            ("guard.rb", "eval(params[:q]) if false"),
        ],
        |_| vec![],
        |_| vec![],
    );
    assert_eq!(run.calls.len(), 1);
    let (config, targets) = &run.calls[0];
    assert_eq!(targets, &["/failed.rb", "/guard.rb"]);
    assert_eq!(ids(config).len(), 26);
    assert_eq!(sast(&run.report), expected);
    assert!(
        run.report["failed_scopes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s == "sast:test")
    );
}

#[test]
fn php_fallback_keeps_completed_findings_and_failed_coverage() {
    let page = ("page.phtml", "<?= $_GET['q'] ?>");
    let run = scan(
        &[page, ("vendor/dep.php", "<?php md5($x);")],
        |_| vec![],
        |_| vec![],
    );
    assert!(run.calls.is_empty());
    let expected = [("php-reflected-xss".into(), "page.phtml".into(), 1)];
    assert_eq!(sast(&run.report), expected);
    let run = scan(
        &[page, ("failed.php", "<?php function broken(")],
        |_| vec![],
        |_| vec![],
    );
    assert_eq!(run.calls.len(), 1);
    let (config, targets) = &run.calls[0];
    assert_eq!(targets, &["/failed.php"]);
    let rules = ids(config);
    assert_eq!(rules.len(), 20);
    assert!(rules.iter().all(|id| id.starts_with("php-")));
    assert_eq!(sast(&run.report), expected);
    assert!(
        run.report["failed_scopes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s == "sast:test")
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
fn a_root_ignore_file_keeps_javascript_policies_in_opengrep() {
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
