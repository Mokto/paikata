use oxc_allocator::Allocator;
use oxc_parser::{Kind, ParseOptions, Parser, config::TokensParserConfig};
use oxc_span::SourceType;
use regex::Regex;
use std::sync::LazyLock;
use std::time::Instant;

// Oxc is recursive and has no progress callback. Count possible recursive
// productions even in comments and literals. Fall back before parsing.
fn bounded(src: &str) -> bool {
    if src.len() > 64 * 1024
        || src
            .match_indices('\r')
            .any(|(i, _)| src.as_bytes().get(i + 1) != Some(&b'\n'))
    {
        return false;
    }
    let mut opens = 0;
    let mut depth = 0usize;
    let mut operators = 0;
    for b in src.bytes() {
        match b {
            b'(' | b'[' | b'{' => {
                opens += 1;
                depth += 1;
                if depth > 64 || opens > 2048 {
                    return false;
                }
            }
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b'<' | b'=' | b'?' | b'!' | b'~' | b'+' | b'-' | b'*' | b':' => {
                operators += 1;
                if operators > 1536 {
                    return false;
                }
            }
            _ => (),
        }
    }
    src.split(|c: char| !c.is_ascii_alphabetic())
        .filter(|s| {
            matches!(
                *s,
                "new"
                    | "await"
                    | "yield"
                    | "typeof"
                    | "delete"
                    | "void"
                    | "keyof"
                    | "readonly"
                    | "infer"
                    | "unique"
                    | "do"
            )
        })
        .nth(255)
        .is_none()
}

pub(super) fn contextual(src: &str, deadline: Instant) -> Option<tree_sitter::Tree> {
    if !src.contains("using") || !bounded(src) || Instant::now() >= deadline {
        return None;
    }
    let allocator = Allocator::new();
    let parsed = Parser::new(&allocator, src, SourceType::ts())
        .with_config(TokensParserConfig)
        .parse();
    if parsed.fatal_error || !parsed.diagnostics.is_empty() {
        return None;
    }
    let mut fixed = src.as_bytes().to_vec();
    for token in &parsed.tokens {
        if token.kind() == Kind::Using {
            fixed[token.start() as usize] = b'_';
        }
    }
    crate::parsers::tree(std::str::from_utf8(&fixed).ok()?, "ts", deadline).ok()
}

pub(in super::super) fn irrelevant(src: &str, ext: &str, deadline: Instant) -> bool {
    if !bounded(src) || Instant::now() >= deadline {
        return false;
    }
    let source_type = match ext {
        "ts" | "mts" | "cts" => SourceType::ts(),
        "tsx" => SourceType::tsx(),
        _ => SourceType::jsx(),
    };
    let allocator = Allocator::new();
    let parsed = Parser::new(&allocator, src, source_type)
        .with_config(TokensParserConfig)
        .with_options(ParseOptions {
            enable_ident_hashes: false,
            ..Default::default()
        })
        .parse();
    if parsed.fatal_error || !parsed.diagnostics.is_empty() || parsed.is_flow_language {
        return false;
    }
    let text = |token: &oxc_parser::Token| &src[token.start() as usize..token.end() as usize];
    let mut last = Kind::Eof;
    let mut source = false;
    let mut sink = may_import_sink(src);
    let mut random = false;
    let mut origin = false;
    let message = src.contains("message");
    let logging = log_start(src).is_some();
    for (i, token) in parsed.tokens.iter().enumerate() {
        let kind = token.kind();
        let raw = text(token);
        let previous = std::mem::replace(&mut last, kind);
        // Keep syntax with known grammar differences on the existing recovery path.
        let uncertain = match (previous, kind) {
            (Kind::Type, Kind::Star)
            | (Kind::Import, Kind::LParen | Kind::Source | Kind::Defer)
            | (Kind::LAngle | Kind::Comma, Kind::In | Kind::Out)
            | (_, Kind::Using | Kind::Accessor) => true,
            (Kind::LAngle, Kind::LAngle) | (_, Kind::ShiftLeft) => source_type.is_typescript(),
            (Kind::LAngle, Kind::Slash) | (Kind::Slash, Kind::RAngle) => {
                !source_type.is_typescript()
            }
            (_, Kind::LAngle) => {
                token.is_on_new_line()
                    && source_type.is_typescript()
                    && (!source_type.is_jsx()
                        || previous == Kind::RAngle
                        || previous.is_identifier_name())
            }
            (_, Kind::Str | Kind::JSXText) => source_type.is_jsx() && raw.contains('&'),
            _ => false,
        };
        if uncertain || i % 1024 == 0 && Instant::now() >= deadline {
            return false;
        }
        let word = if kind == Kind::Str {
            raw[1..raw.len() - 1].rsplit('/').next().unwrap()
        } else if kind.is_identifier_name() {
            raw
        } else {
            continue;
        };
        if candidate(word, logging) {
            return false;
        }
        random |= word == "random";
        origin |= word == "origin";
        source |= word == "addEventListener" && message
            || previous == Kind::At && DECORATORS.contains(&word)
            || previous == Kind::Dot && i >= 2 && source_member(text(&parsed.tokens[i - 2]), word);
        sink = sink || sink_word(word);
    }
    !(source && sink)
        && !(random && random_name().is_match(src))
        && !(origin && (src.contains("headers") || src.contains("credentials")))
        && Instant::now() < deadline
}

const DESERIALIZERS: &[&str] = &["node-serialize", "serialize-to-js", "funcster", "cryo"];

macro_rules! regex {
    ($pattern:literal) => {{
        static RE: LazyLock<Regex> = LazyLock::new(|| Regex::new($pattern).unwrap());
        &*RE
    }};
}

fn log_start(src: &str) -> Option<usize> {
    regex!(r"(?i-u:\b(?:console|log|logger|winston|pino|bunyan)\b)")
        .find(src)
        .map(|m| m.start())
}

fn random_name() -> &'static Regex {
    regex!(
        r"(?i)(token|secret|passw|nonce|salt|otp|apikey|api_key|sessionid|session_id|csrf|reset|verif|invite|activation)"
    )
}

fn secret_name(name: &str) -> bool {
    regex!(r"(?i)^(?-u:\w+\.)*(password|passwd|pwd|secret|client_?secret|api_?key|access_?token|refresh_?token|auth_?token|id_?token|token|private_?key|authorization|credentials?)$").is_match(name)
}

fn candidate(word: &str, logging: bool) -> bool {
    matches!(
        word,
        "Function"
            | "minVersion"
            | "NODE_TLS_REJECT_UNAUTHORIZED"
            | "rejectUnauthorized"
            | "dangerouslySetInnerHTML"
            | "require"
            | "noent"
            | "createHash"
            | "createHmac"
            | "createCipher"
            | "createCipheriv"
            | "createDecipher"
            | "createDecipheriv"
            | "verify"
            | "sign"
            | "secret"
            | "cookieSession"
            | "cookieParser"
            | "secure"
            | "httpOnly"
            | "helmet"
            | "strictSSL"
            | "tlsAllowInvalidCertificates"
            | "tlsAllowInvalidHostnames"
            | "tlsInsecure"
            | "sslValidate"
            | "checkServerIdentity"
            | "postMessage"
            | "webPreferences"
    ) || word.starts_with("bypassSecurityTrust")
        || DESERIALIZERS.contains(&word)
        || (word.contains('_')
            && regex!(r"^(NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|GATSBY|PUBLIC)_")
                .is_match(word))
        || logging && secret_name(word)
}

const REQUEST_FIELDS: &[&str] = &[
    "query",
    "body",
    "params",
    "headers",
    "cookies",
    "signedCookies",
    "url",
    "originalUrl",
    "path",
    "payload",
    "nextUrl",
];
const EVENT_FIELDS: &[&str] = &[
    "queryStringParameters",
    "multiValueQueryStringParameters",
    "pathParameters",
    "body",
];
const DECORATORS: &[&str] = &[
    "Body", "Query", "Param", "Params", "Headers", "Req", "Request",
];

const RAW_SQL: &[&str] = &[
    "$queryRawUnsafe",
    "$executeRawUnsafe",
    "raw",
    "whereRaw",
    "orWhereRaw",
    "havingRaw",
    "orderByRaw",
    "joinRaw",
    "groupByRaw",
];
const BUILDERS: &[&str] = &[
    "where",
    "andWhere",
    "orWhere",
    "having",
    "andHaving",
    "orHaving",
    "orderBy",
    "addOrderBy",
    "groupBy",
];
const FINDS: &[&str] = &[
    "find",
    "findOne",
    "findOneAndUpdate",
    "findOneAndDelete",
    "findOneAndReplace",
    "findOneAndRemove",
    "update",
    "updateOne",
    "updateMany",
    "remove",
    "deleteOne",
    "deleteMany",
    "replaceOne",
    "countDocuments",
    "count",
    "distinct",
    "exists",
];

fn may_import_sink(src: &str) -> bool {
    [
        "child_process",
        "'vm",
        "\"vm",
        "node:vm",
        "'fs",
        "\"fs",
        "node:fs",
    ]
    .iter()
    .any(|name| src.contains(name))
}

fn source_member(receiver: &str, property: &str) -> bool {
    match receiver {
        // A grouped or cast receiver needs the full expression, not just the preceding token.
        "req" | "request" | "ctx" | ")" => {
            REQUEST_FIELDS.contains(&property)
                || receiver == ")" && EVENT_FIELDS.contains(&property)
                || matches!(
                    property,
                    "get" | "header" | "param" | "json" | "text" | "formData"
                )
        }
        "event" | "evt" => EVENT_FIELDS.contains(&property),
        "location" => matches!(property, "hash" | "search" | "href"),
        "window" => property == "name",
        "document" => matches!(property, "URL" | "documentURI" | "referrer"),
        _ => false,
    }
}

fn direct_sink(name: &str) -> bool {
    matches!(
        name,
        "eval"
            | "Function"
            | "RegExp"
            | "setTimeout"
            | "setInterval"
            | "execaCommand"
            | "execaCommandSync"
            | "fetch"
            | "axios"
            | "got"
            | "request"
            | "redirect"
    )
}

fn sink_word(word: &str) -> bool {
    direct_sink(word)
        || matches!(
            word,
            "needle"
                | "superagent"
                | "innerHTML"
                | "outerHTML"
                | "query"
                | "execute"
                | "redirect"
                | "insertAdjacentHTML"
                | "html"
                | "append"
                | "prepend"
                | "sendFile"
                | "download"
                | "send"
                | "write"
                | "end"
                | "get"
                | "exec"
                | "command"
                | "commandSync"
                | "literal"
                | "writeln"
        )
        || RAW_SQL.contains(&word)
        || BUILDERS.contains(&word)
        || FINDS.contains(&word)
}

#[test]
fn only_complete_negative_parses_can_finish_here() {
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    for (ext, src) in [
        (
            "js",
            "// new Function(x)\nconst π = 'console.log(password)';",
        ),
        ("cjs", "module.exports = x => x + 1;"),
        ("ts", "const increment = (x: number) => x + 1;"),
        ("tsx", "export const view = <section>{label}</section>;"),
    ] {
        assert!(irrelevant(src, ext, deadline), "{ext}");
    }
    for (ext, src) in [
        ("js", "const π = 1; console.log(`${password}`);"),
        ("js", "const options = { 'rejectUnauthorized': false }"),
        (
            "mjs",
            "import { createHash as digest } from 'crypto'; digest('md5')",
        ),
        (
            "ts",
            "import { readFile as read } from 'node:fs'; read((req as Req).query.file)",
        ),
        ("ts", "class C { handle(@Body() x: string) { fetch(x); } }"),
        ("js", "document.body.innerHTML = location.hash;"),
        ("js", "const token = Math.random();"),
        (
            "tsx",
            "const x = <div dangerouslySetInnerHTML={{__html: input}}/>;",
        ),
        ("ts", "export type * from './types';"),
        ("ts", "check<<T extends string>(x: T) => T>();"),
        ("ts", "interface F { (x: T): T\n  <U>(x: U): U }"),
        ("tsx", "const a = <a href='?x=1&y=2' />"),
        ("js", "const view = ;"),
        ("tsx", "const view = <div>{x};"),
        ("ts", "const a = 0;\rconst b = 1;"),
    ] {
        assert!(!irrelevant(src, ext, deadline), "{ext}");
    }
    assert!(!irrelevant("const a = 0;", "js", Instant::now()));
    for src in [
        " ".repeat(65537),
        "(".repeat(512),
        "new ".repeat(512),
        "!".repeat(4096),
    ] {
        assert!(!bounded(&src));
    }
}
