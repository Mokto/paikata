//! Static analysis of `scan`, with a stub Opengrep on `PATH` that fails the test if anything starts it.
use serde_json::Value;
use std::{fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

const ROUTE: &str = "app.get('/', (req, res) => {\n  res.send(req.query.q);\n});\n";

struct Run {
    report: Value,
}

fn large() -> String {
    "#".repeat(1_000_001)
}

fn scan(files: &[(&str, &str)]) -> Run {
    scan_with(files, |_| ())
}

fn scan_with(files: &[(&str, &str)], prepare: impl Fn(&Path)) -> Run {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    for (path, src) in files {
        fs::create_dir_all(root.join(path).parent().unwrap()).unwrap();
        fs::write(root.join(path), src).unwrap();
        if src.starts_with("#!") {
            fs::set_permissions(root.join(path), fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
    prepare(&root);
    let stub = dir.path().join("opengrep");
    let called = dir.path().join("called");
    fs::write(&stub, format!("#!/bin/sh\ntouch '{}'\n", called.display())).unwrap();
    fs::set_permissions(&stub, fs::Permissions::from_mode(0o700)).unwrap();
    let out = dir.path().join("out");
    let status = Command::new(env!("CARGO_BIN_EXE_paikata"))
        .env_clear()
        .env("OPENGREP_BIN", &stub)
        .env("PAIKATA_WORKER_CPUS", "2")
        .env("PATH", format!("{}:/usr/bin:/bin", dir.path().display()))
        .args(["scan", "--offline", "--target", "test", "--out"])
        .arg(&out)
        .arg(&root)
        .status()
        .unwrap();
    assert!(status.success());
    assert!(!called.exists());
    let report = serde_json::from_slice(&fs::read(out.join("findings.json")).unwrap()).unwrap();
    Run { report }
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
    let run = scan(&[("src/main.rs", source)]);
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
    let run = scan(&[("src/main.rs", source)]);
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
    let run = scan(&[
        ("old.rs", source),
        ("bad.rs", "fn f(){try!(get()); let bad = ;}"),
    ]);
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
    let run = scan(&[("src/main.rs", source)]);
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
    let run = scan(&[("src/main.rs", source)]);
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
    let run = scan(&[("src/lib.rs", source)]);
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
fn rust_scans_literal_and_computed_flags_without_losing_independent_matches() {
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
    let run = scan(&[
        ("lib.rs", source),
        ("copy.rs", source),
        ("tests/ignored.rs", source),
    ]);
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

    let run = scan(&[
        ("lib.rs", source),
        (
            "computed.rs",
            "fn f(){let yes=true; client.danger_accept_invalid_certs(yes); md5::compute(data);}",
        ),
        ("broken.rs", "fn broken("),
        (
            "partial.rs",
            "fn f(){ b.danger_accept_invalid_hostnames(!false); let x = ; }",
        ),
    ]);
    let rows = sast(&run.report);
    assert_eq!(rows.len(), 5);
    assert!(rows.contains(&("rust-reqwest-hostnames".into(), "partial.rs".into(), 1)));
    assert_eq!(
        run.report["configuration_issues"],
        serde_json::json!([
            {"file":"broken.rs","code":"unparsed_source_file"},
            {"file":"partial.rs","code":"unparsed_source_file","line":1}
        ])
    );
    assert!(rows.contains(&("rust-md5".into(), "computed.rs".into(), 1)));
    assert!(rows.contains(&("rust-reqwest-certificates".into(), "computed.rs".into(), 1)));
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
    let run = scan(&[
        ("app.js", ROUTE),
        ("lib.ts", "export const x = 1;\n"),
        (".tsx", "new Function();\n"),
        ("tests/ignored.js", "new Function();\n"),
        ("bundle.min.js", "new Function();\n"),
        (".pnp.cjs", "new Function();\n"),
    ]);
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
fn terraform_names_do_not_clash_with_syntax_labels() {
    let run = scan(&[(
        "main.tf",
        "module \"m\" {\n  param = 1\n  cast = 2\n  param {\n    param = \"x\"\n  }\n}\n\
         resource \"aws_s3_bucket\" \"b\" {\n  force_destroy = true\n  param = param.param\n}\n",
    )]);
    assert_eq!(
        sast(&run.report),
        [("terraform-aws-s3-force-destroy".into(), "main.tf".into(), 8)]
    );
    let failed = run.report["failed_scopes"].as_array().unwrap();
    assert!(!failed.contains(&"sast:test".into()));
}

#[test]
fn go_never_starts_opengrep() {
    let source = "package demo\nfunc sum(b []byte) { _ = md5.Sum(b) }\n";
    let run = scan(&[
        ("sum.go", source),
        (
            "alias.go",
            "package demo\nimport h \"crypto/md5\"\nfunc f(b []byte) { _ = h.Sum(b) }\n",
        ),
        ("sum_test.go", source),
        ("vendor/copy.go", source),
    ]);
    assert_eq!(
        sast(&run.report),
        [
            ("go-weak-hash".into(), "alias.go".into(), 3),
            ("go-weak-hash".into(), "sum.go".into(), 2)
        ]
    );
    let run = scan(&[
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
    ]);
    let mut rows = sast(&run.report);
    rows.sort();
    let found = [
        ("go-archive-path-traversal", "carried.go", 2),
        ("go-path-traversal", "cycle.go", 2),
        ("go-sql-injection", "conversion.go", 5),
        ("go-weak-hash", "shadow.go", 3),
        ("go-weak-hash", "sum.go", 2),
    ];
    assert_eq!(rows, found.map(|(a, b, line)| (a.into(), b.into(), line)));
    assert_eq!(
        run.report["configuration_issues"],
        serde_json::json!([{"file": "broken.go", "code": "unparsed_source_file", "line": 2}])
    );
}

#[test]
fn csharp_reports_unsupported_files_without_invoking_opengrep() {
    let source = "class C { void M() { var md5 = MD5.Create(); } }\n";
    let run = scan(&[("Hash.cs", source), ("tests/Ignored.cs", source)]);
    assert_eq!(
        sast(&run.report),
        [("csharp-weak-hash".into(), "Hash.cs".into(), 1)]
    );
    let large = " ".repeat(1_000_001);
    let run = scan(&[
        ("Hash.cs", source),
        ("Broken.cs", "class C { void M( }\n"),
        ("Handler.ashx", "handler"),
        ("Service.asmx", "service"),
        ("Oversized.cs", &large),
    ]);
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
        vec![
            ("Only.cs", "class C { void M( }"),
            (".semgrepignore", "excluded/"),
        ],
    ] {
        let run = scan(&files);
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
fn java_and_kotlin_never_start_opengrep() {
    let java =
        "class A { void f(HttpServletRequest request) { r.exec(request.getHeader(\"a\")); } }";
    let kotlin = "fun f(request: HttpServletRequest) { rt.exec(request.getHeader(\"a\")) }";
    let run = scan(&[
        ("A.java", java),
        ("b.kt", kotlin),
        ("Broken.java", "class {"),
    ]);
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
fn rust_match_limits_keep_independent_checks() {
    let source = format!(
        "fn f(){{ md5::compute(data); {} }}",
        "b.danger_accept_invalid_certs(true);".repeat(4097)
    );
    let run = scan(&[("large.rs", &source)]);
    assert_eq!(
        sast(&run.report),
        [("rust-md5".into(), "large.rs".into(), 1)]
    );
    assert!(
        run.report["failed_scopes"]
            .as_array()
            .unwrap()
            .contains(&"sast:test".into())
    );
    assert_eq!(
        run.report["configuration_issues"],
        serde_json::json!([{"file":"large.rs","code":"source_analysis_limit_reached"}])
    );
}

#[test]
fn oversized_rust_keeps_native_javascript_findings() {
    let run = scan(&[("app.js", ROUTE), ("main-error.rs", &large())]);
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
fn malformed_typescript_and_oversized_rust_keep_native_matches() {
    let broken = "app.get('/', (req, res) => {\n  res.send(req.query.q)\n";
    let app = ("app.js", ROUTE);
    let broken = ("src/broken.ts", broken);
    let run = scan(&[app, broken]);
    let mut expected = vec![
        ("node-reflected-xss".into(), "app.js".into(), 2),
        ("node-reflected-xss".into(), "src/broken.ts".into(), 2),
    ];
    assert_eq!(sast(&run.report), expected);
    let failed = run.report["failed_scopes"].as_array().unwrap();
    assert!(failed.iter().any(|s| s == "sast:test"));
    let issues = run.report["configuration_issues"].as_array().unwrap();
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0]["file"], "src/broken.ts");
    assert_eq!(issues[0]["code"], "unparsed_source_file");

    let run = scan(&[
        app,
        broken,
        ("tool.rs", &large()),
        ("lib.rs", "fn f(){ md5::compute(data); }"),
    ]);
    assert!(
        run.report["configuration_issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|issue| issue["file"] == "tool.rs"
                && issue["code"] == "source_analysis_limit_reached")
    );
    expected.insert(0, ("rust-md5".into(), "lib.rs".into(), 1));
    assert_eq!(sast(&run.report), expected);
}

#[test]
fn oversized_javascript_is_incomplete_without_opengrep() {
    let run = scan(&[("app.js", ROUTE), ("large.js", &large())]);
    assert_eq!(
        sast(&run.report),
        [("node-reflected-xss".into(), "app.js".into(), 2)]
    );
    let failed = run.report["failed_scopes"].as_array().unwrap();
    assert!(failed.iter().any(|s| s == "sast:test"));
    assert_eq!(
        run.report["configuration_issues"],
        serde_json::json!([{"file": "large.js", "code": "source_analysis_limit_reached"}])
    );
}

#[test]
fn ruby_never_starts_opengrep() {
    let source = ("main.rb", "eval(params[:code])");
    let run = scan(&[source, ("vendor/gem.rb", "eval(params)")]);
    let expected = [("ruby-code-injection".into(), "main.rb".into(), 1)];
    assert_eq!(sast(&run.report), expected);
    let failed = run.report["failed_scopes"].as_array().unwrap();
    assert!(!failed.iter().any(|s| s == "sast:test"));

    let run = scan(&[
        source,
        ("failed.rb", "def unfinished("),
        ("guard.rb", "eval(params[:q]) if false"),
    ]);
    assert_eq!(sast(&run.report), expected);
    for key in ["failed_scopes", "skipped_scopes"] {
        let scopes = run.report[key].as_array().unwrap();
        assert!(scopes.iter().any(|s| s == "sast:test"));
    }
    let issues = run.report["configuration_issues"].as_array().unwrap();
    assert!(
        issues.iter().any(|issue| {
            issue["file"] == "failed.rb" && issue["code"] == "unparsed_source_file"
        })
    );
}

#[test]
fn php_never_starts_opengrep() {
    let page = ("page.phtml", "<?= $_GET['q'] ?>");
    let page_match = ("php-reflected-xss".into(), "page.phtml".into(), 1);
    let run = scan(&[
        page,
        ("artisan", "#!/usr/bin/env php\n<?php md5($data);"),
        ("lib.php", "<?php md5($data);"),
        ("view.tpl", "<?= $_GET['name'] ?>"),
        ("vendor/dep.php", "<?php md5($x);"),
    ]);
    assert_eq!(
        sast(&run.report),
        [
            ("php-weak-hash".into(), "artisan".into(), 2),
            ("php-weak-hash".into(), "lib.php".into(), 1),
            page_match.clone(),
            ("php-reflected-xss".into(), "view.tpl".into(), 1),
        ]
    );
    let failed = run.report["failed_scopes"].as_array().unwrap();
    assert!(!failed.iter().any(|s| s == "sast:test"));

    for (file, source, code, findings) in [
        (
            "artisan",
            "#!/usr/bin/php -d display_errors=0\n<?php function broken(",
            "unparsed_source_file",
            vec![page_match.clone()],
        ),
        (
            "failed.php",
            "<?php function broken(",
            "unparsed_source_file",
            vec![page_match.clone()],
        ),
        (
            "broken.php",
            "<?php\nmd5($data);\nfunction broken(",
            "unparsed_source_file",
            vec![
                ("php-weak-hash".into(), "broken.php".into(), 2),
                page_match.clone(),
            ],
        ),
        (
            "large.php",
            large().as_str(),
            "source_analysis_limit_reached",
            vec![page_match],
        ),
    ] {
        let run = scan(&[page, (file, source)]);
        assert_eq!(sast(&run.report), findings);
        for key in ["failed_scopes", "skipped_scopes"] {
            let scopes = run.report[key].as_array().unwrap();
            assert!(scopes.iter().any(|s| s == "sast:test"));
        }
        let issues = run.report["configuration_issues"].as_array().unwrap();
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0]["file"], file);
        assert_eq!(issues[0]["code"], code);
    }
}

#[test]
fn python_only_scans_need_no_opengrep_when_native_analysis_finishes() {
    for padding in [String::new(), "# context\n".repeat(7000)] {
        let run = scan(&[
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
        ]);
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
fn python_never_starts_opengrep() {
    let run = scan(&[
        ("db.py", "cursor.execute(unknown_query)\n"),
        ("star.py", "from pickle import *\nloads(data)\n"),
        (
            "guard.py",
            "def f(request):\n    if allowed:\n        open(request.GET['file'])\n",
        ),
        (
            "script",
            "#!/usr/bin/env python3\nimport requests\nrequests.get(url)\n",
        ),
    ]);
    let failed = run.report["failed_scopes"].as_array().unwrap();
    assert!(!failed.iter().any(|s| s == "sast:test"));
    assert_eq!(
        sast(&run.report),
        [
            ("python-path-traversal".into(), "guard.py".into(), 3),
            ("python-requests-timeout".into(), "script".into(), 3),
            ("python-pickle-deserialization".into(), "star.py".into(), 2),
        ]
    );
    for bad in [
        ("unfinished.py", "def unfinished(".into()),
        ("broken.py", "requests.get(url".into()),
        ("big.py", large()),
    ] {
        let run = scan(&[("app.py", "requests.get(url)\n"), (bad.0, &bad.1)]);
        assert_eq!(
            sast(&run.report),
            [("python-requests-timeout".into(), "app.py".into(), 1)]
        );
        let failed = run.report["failed_scopes"].as_array().unwrap();
        assert!(failed.iter().any(|s| s == "sast:test"), "{}", bad.0);
    }
}

/// Every case that used to leave the choice of files to Opengrep.
#[test]
fn ignore_files_scripts_and_links_keep_every_language_native() {
    let run = scan_with(
        &[
            (".semgrepignore", "generated/\n:include .extra\n"),
            (".extra", "*.gen.js\n"),
            ("app.js", ROUTE),
            ("app.gen.js", ROUTE),
            ("generated/app.js", ROUTE),
            ("tests/app.js", ROUTE),
            ("lib/.semgrepignore", "/skip.rb\n"),
            ("lib/skip.rb", "eval(params[:code])\n"),
            ("lib/keep.rb", "eval(params[:code])\n"),
            ("serve", &format!("#!/usr/bin/env node\n{ROUTE}")),
            (
                "serve-ts",
                &format!("#!/usr/bin/env ts-node\nlet n: number;\n{ROUTE}"),
            ),
            ("cli.cjs", &format!("#!/usr/bin/env node\n{ROUTE}")),
            ("deno", &format!("#!/usr/bin/env deno\n{ROUTE}")),
            ("report", "#!/usr/bin/env perl\n"),
            ("dash", "#!/bin/dash\ncurl -k https://x.test\n"),
            ("env", "#!/usr/bin/env -i bash\ncurl -k https://x.test\n"),
            ("ksh", "#!/bin/ksh\ncurl -k https://x.test\n"),
            ("zsh", "#!/bin/zsh\ncurl -k https://x.test\n"),
            ("Good.cs", "class Good {}"),
        ],
        |root| {
            std::os::unix::fs::symlink("app.js", root.join("link.js")).unwrap();
            std::os::unix::fs::symlink("missing", root.join("broken")).unwrap();
        },
    );
    let xss = |file: &str, line| ("node-reflected-xss".into(), file.into(), line);
    let tls = |file: &str| ("shell-tls-verification-disabled".into(), file.into(), 2);
    assert_eq!(
        sast(&run.report),
        [
            xss("app.js", 2),
            xss("cli.cjs", 3),
            tls("dash"),
            tls("env"),
            tls("ksh"),
            ("ruby-code-injection".into(), "lib/keep.rb".into(), 1),
            xss("serve", 3),
            xss("serve-ts", 4),
            xss("tests/app.js", 2),
        ]
    );
    let failed = run.report["failed_scopes"].as_array().unwrap();
    assert!(!failed.contains(&"sast:test".into()));
}

#[test]
fn native_matches_keep_opengrep_order_and_fingerprints() {
    // Opengrep orders matches by path, then start and end offset, then policy; ordinals and so
    // fingerprints follow that order.
    let two =
        "app.get('/', (req, res) => {\n  res.send(req.query.a);\n  res.send(req.query.b);\n});\n";
    let first = scan(&[("a.js", two), ("b.js", ROUTE)]);
    let again = scan(&[("b.js", ROUTE), ("a.js", two)]);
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
