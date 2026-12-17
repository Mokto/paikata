use super::checks::{captures, credential_name, sensitive};
use std::time::Instant;

fn integer(literal: &str) -> bool {
    if let Some(octal) = literal.strip_prefix("0o") {
        return octal.bytes().all(|c| matches!(c, b'0'..=b'7' | b'_'));
    }
    let suffix = literal.trim_start_matches(|c: char| c.is_ascii_digit() || c == '_');
    suffix.is_empty()
        || matches!(
            suffix.strip_prefix(['i', 'u']),
            Some("8" | "16" | "32" | "64" | "128" | "size")
        )
}

// A negative answer needs a valid parse and no possible source or API for any rule.
// Include the original import name even when the call uses an alias.
pub(super) fn clear(src: &str, deadline: Instant) -> bool {
    use ra_ap_parser::{Edition::Edition2024, LexedStr, Step, SyntaxKind::*, TopEntryPoint};
    if src.len() > 96 << 10 || src.contains("danger_accept_invalid_") || src.contains("\"/tmp/") {
        return false;
    }
    let lex = LexedStr::new(Edition2024, src);
    if lex.len() > 24_576 || lex.errors().next().is_some() || Instant::now() >= deadline {
        return false;
    }
    let mut log = false;
    let mut credential = false;
    let mut cookie = false;
    let mut process = false;
    let mut id = false;
    let mut frames = Vec::new();
    let mut work = 0;
    for i in 0..lex.len() {
        let kind = lex.kind(i);
        if kind.is_trivia() {
            continue;
        }
        // Bound both nested groups and delimiter-free recursion before entering the parser.
        work += 1;
        if work > 512 || frames.len() > 48 {
            return false;
        }
        match kind {
            SHEBANG | FRONTMATTER | ERROR => return false,
            L_PAREN | L_CURLY | L_BRACK => frames.push(work),
            R_PAREN | R_CURLY | R_BRACK => {
                let Some(parent) = frames.pop() else {
                    return false;
                };
                work = if kind == R_CURLY && frames.is_empty() {
                    0
                } else {
                    parent
                };
            }
            SEMICOLON => work = frames.last().copied().unwrap_or_default(),
            INT_NUMBER if !integer(lex.text(i)) => return false,
            IDENT => match lex.text(i).trim_start_matches("r#") {
                "axum" | "actix_web" | "rocket" | "Request" | "jsonwebtoken" | "actix_session"
                | "openssl" | "ssl_verify_peer" | "ssl_verify_host" | "md5" | "sha1"
                | "fastrand" | "rand" | "tar" | "ZipArchive" | "ZipFile" | "temp_dir"
                | "CString" | "uninitialized" | "zeroed" | "uninit" | "set_len"
                | "from_raw_parts" | "from_raw_parts_mut" => {
                    return false;
                }
                "cookie" => cookie = true,
                "process" => process = true,
                "id" => id = true,
                "println" | "eprintln" | "dbg" | "log" | "tracing" => log = true,
                name if !credential => credential = credential_name(name),
                _ => (),
            },
            STRING | BYTE_STRING | C_STRING => credential |= captures(lex.text(i)).any(sensitive),
            _ => (),
        }
    }
    if !frames.is_empty()
        || ((log || (process && id)) && credential)
        || (cookie && src.contains("Key"))
        || Instant::now() >= deadline
    {
        return false;
    }
    let input = lex.to_input(Edition2024);
    let parsed = TopEntryPoint::SourceFile.parse(&input);
    // The event grammar accepts some recovery shapes without emitting an error.
    // Leave those (including expression attributes and incomplete bounds) to Tree-sitter.
    let mut prev = EOF;
    let mut parents = Vec::new();
    for step in parsed.iter() {
        match step {
            Step::Error { .. } | Step::FloatSplit { .. } => return false,
            Step::Enter { kind } => {
                if parents.len() >= 128 {
                    return false;
                }
                match kind {
                    ERROR | NOT_NULL => return false,
                    RANGE_PAT if parents.last() != Some(&MATCH_ARM) => return false,
                    _ if parents.last() == Some(&RANGE_PAT) && kind != LITERAL_PAT => return false,
                    PARENTHESIZED_ARG_LIST if !parents.contains(&TYPE_BOUND) => return false,
                    ARRAY_EXPR if prev == DOT2 => return false,
                    LET_EXPR if !matches!(prev, IF_KW | WHILE_KW | AMP2) => return false,
                    ATTR if !matches!(
                        prev,
                        EOF | L_CURLY
                            | R_CURLY
                            | R_BRACK
                            | SEMICOLON
                            | COMMA
                            | OUTER_DOC_COMMENT
                            | INNER_DOC_COMMENT
                    ) =>
                    {
                        return false;
                    }
                    PATH_EXPR | NAME_REF => (),
                    _ if parents.last() == Some(&RECORD_EXPR_FIELD) && prev != COLON => {
                        return false;
                    }
                    _ => (),
                }
                parents.push(kind);
            }
            Step::Exit => match (parents.pop(), prev) {
                (Some(TYPE_BOUND_LIST), PLUS | COLON) | (Some(RANGE_PAT), DOT2EQ | DOT3) => {
                    return false;
                }
                _ => (),
            },
            Step::Token { kind, .. } => {
                if matches!((prev, kind), (L_ANGLE, R_ANGLE) | (IMPL_KW | FOR_KW, BANG)) {
                    return false;
                }
                if kind == COLON2
                    && parents.ends_with(&[PATH_TYPE, PATH, PATH_SEGMENT, GENERIC_ARG_LIST])
                {
                    return false;
                }
                prev = kind;
            }
        }
    }
    Instant::now() < deadline
}

#[test]
fn syntax_only_requires_valid_bounded_code_and_no_policy_candidates() {
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    let ordinary = r#"fn example() { let md = "md5::compute"; println!("status"); }"#;
    assert!(clear(ordinary, deadline));
    assert!(clear(
        r#"fn password(id: u32) -> &'static str { "subprocess" }"#,
        deadline
    ));
    assert!(clear(
        "fn f(n: i32){match n { ..=0 => (), 1..=4 => (), 5.. => () }}",
        deadline
    ));
    assert!(!clear(ordinary, Instant::now()));
    for src in [
        "fn broken(){ let value = ; }",
        "fn broken(){ let f=0bad; }",
        "fn broken(){ if true {} lse { Some(x) } }",
        "fn broken(){ *let x = 1; }",
        "fn broken(){ let !x = 0; }",
        "fn broken(){ let f = #[test] x; }",
        "fn broken(){ let f: Option<>; }",
        "fn broken(){ let f: Option<T+>; }",
        "fn broken(){ match v { ..Some(x) => x } }",
        "fn broken(){ let x..= vec![1]; }",
        "fn broken(){ match v { 1..= => () } }",
        "fn broken(){ match v { 1... => () } }",
        "use http::Request as R; fn f(q: R){ reqwest::get(q.uri()); }",
        "use hyper::{Request as R}; fn f(q: R){ reqwest::get(q.uri()); }",
        "fn broken(){ let value = \"; }",
        "use md5::compute as sum; fn f(){sum(data);}",
        "use log::info as event; fn f(){ event!(r#\"{access_token:?}\"#); }",
        "fn f(){ dbg!(api_key); }",
        "use std::process::id as pid; fn create_session_key()->u32 { pid() }",
        "fn f(){ b.danger_accept_invalid_hostnames(false); }",
        "fn f(){ std::fs::write(\"/tmp/output\", data); }",
        "use cookie::Key as K; fn f(){K::from(b\"fixture\");}",
        "fn f(){unsafe{std::mem::zeroed::<&u8>()};}",
        &format!("fn f(){{{}true;}}", "!".repeat(200)),
        &format!("fn f(){{{}0{};}}", "(".repeat(60), ")".repeat(60)),
        &format!("//{}", "x".repeat(100_000)),
    ] {
        assert!(!clear(src, deadline));
    }
}
