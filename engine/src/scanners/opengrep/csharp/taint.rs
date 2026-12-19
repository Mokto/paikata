//! The taint policies. Sinks are matched exactly; request data and built strings are followed
//! through a file to them. A file whose possible flows this can't settle goes to Opengrep.
use super::{Call, File, ancestors, field, kids, strip};
use regex::Regex;
use std::{collections::HashSet, sync::LazyLock, time::Instant};
use tree_sitter::Node;

pub(super) const TAINT: &[&str] = &[
    "csharp-sql-injection",
    "csharp-command-injection",
    "csharp-code-injection",
    "csharp-unsafe-reflection",
    "csharp-path-traversal",
    "csharp-ssrf",
    "csharp-open-redirect",
    "csharp-reflected-xss",
    "csharp-ldap-injection",
    "csharp-xpath-injection",
    "csharp-regex-injection",
    "csharp-template-injection",
    "csharp-nosql-injection",
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Needs {
    Any,
    Request,
    Built,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Sink<'a> {
    pub rule: &'static str,
    pub focus: Node<'a>,
    pub needs: Needs,
}

re!(
    SQL_COMMAND,
    r"^(\w+[. ])*(Sql|SqlCe|OleDb|Odbc|Npgsql|MySql|SQLite|Sqlite|Oracle|DB2|Fb|Db)(Command|DataAdapter)$"
);
re!(
    DAPPER_RECV,
    r"(?i)^(.*\.)?_?(\w*conn\w*|cnn|db|database|sql\w*|session|transaction|tx)$"
);
re!(
    SHELL,
    r#"(?i)^@?"(((/usr)?/bin/)?(ba|z|da|k)?sh|(.*\\)?(cmd|powershell|pwsh)(\.exe)?)"$"#
);
re!(
    FILE_METHOD,
    r"^(ReadAllText|ReadAllTextAsync|ReadAllBytes|ReadAllBytesAsync|ReadAllLines|ReadAllLinesAsync|ReadLines|ReadLinesAsync|WriteAllText|WriteAllTextAsync|WriteAllBytes|WriteAllBytesAsync|WriteAllLines|WriteAllLinesAsync|AppendAllText|AppendAllTextAsync|AppendAllLines|AppendAllLinesAsync|Open|OpenRead|OpenWrite|OpenText|OpenHandle|Create|CreateText|AppendText|Delete|Copy|Move|Replace|SetAttributes|Encrypt|Decrypt)$"
);
re!(
    DIRECTORY_METHOD,
    r"^(Delete|CreateDirectory|GetFiles|GetDirectories|GetFileSystemEntries|EnumerateFiles|EnumerateDirectories|EnumerateFileSystemEntries|Move)$"
);
re!(
    SSRF_ANY,
    r"^(GetStringAsync|GetByteArrayAsync|GetStreamAsync|GetFromJsonAsync|PostAsJsonAsync|PutAsJsonAsync|PatchAsJsonAsync|DeleteFromJsonAsync|DownloadString|DownloadStringAsync|DownloadStringTaskAsync|DownloadData|DownloadDataAsync|DownloadDataTaskAsync|DownloadFile|DownloadFileAsync|DownloadFileTaskAsync|UploadString|UploadStringAsync|UploadStringTaskAsync|UploadData|UploadDataTaskAsync|UploadValues|UploadValuesTaskAsync|UploadFile|UploadFileTaskAsync|OpenReadTaskAsync)$"
);
re!(
    SSRF_CLIENT,
    r"^(GetAsync|PostAsync|PutAsync|PatchAsync|DeleteAsync|OpenRead|OpenReadAsync)$"
);
re!(CLIENT_RECV, r"(?i)^(.*\.)?_?\w*(client|http|web)\w*$");
re!(RESPONSE, r"(?i)^(.*\.)?(resp|response|httpresponse)$");
re!(HTML_TYPE, r"(?i)^text/html");
re!(
    LDAP_RECV,
    r"(?i)^(.*\.)?_?\w*(search|ldap|request|query)\w*$"
);
re!(
    XPATH_RECV,
    r"(?i)^(.*\.)?_?\w*(nav|navigator|xpath|doc|document|xml)\w*$"
);
re!(TEMPLATE_RECV, r"(?i)^(.*\.)?_?\w*(razor|engine)\w*$");
re!(
    REGEX_METHOD,
    r"^(IsMatch|Match|Matches|Split|Count|EnumerateMatches|Replace)$"
);
re!(
    NOSQL_METHOD,
    r"^(Find|FindAsync|FindOneAndDelete|FindOneAndUpdate|CountDocuments|CountDocumentsAsync|DeleteOne|DeleteOneAsync|DeleteMany|DeleteManyAsync|UpdateOne|UpdateOneAsync|UpdateMany|UpdateManyAsync)$"
);
re!(
    DAPPER,
    r"^(Query|QueryAsync|QueryFirst|QueryFirstAsync|QueryFirstOrDefault|QueryFirstOrDefaultAsync|QuerySingle|QuerySingleAsync|QuerySingleOrDefault|QuerySingleOrDefaultAsync|QueryMultiple|QueryMultipleAsync|Execute|ExecuteAsync|ExecuteScalar|ExecuteScalarAsync|ExecuteReader|ExecuteReaderAsync)$"
);
re!(
    REQUEST_RECV,
    r"(?i)^(.*\.)?(req|request|httprequest|_?httpRequest)$"
);
re!(REQUEST_READ_RECV, r"(?i)^(.*\.)?(req|request|httprequest)$");
re!(
    REQUEST_PROP,
    r"^(Query|QueryString|Form|Headers|Cookies|Path|PathBase|Body|BodyReader|RouteValues|Params|Url|RawUrl|UrlReferrer|UserAgent|Files|InputStream|ServerVariables|Host|PathInfo|Unvalidated)$"
);
re!(
    REQUEST_READ,
    r"^(ReadFromJsonAsync|ReadFormAsync|GetQueryNameValuePairs|GetTypedHeaders)$"
);
re!(
    CONTROLLER_BASE,
    r"^(\w+\.)*(\w*Controller(Base)?|ApiController|PageModel|Hub(<.*>)?)$"
);
re!(MAP, r"^Map(Get|Post|Put|Delete|Patch|Methods|Fallback)?$");

/// Identifiers that every sink of a rule names.
fn triggers(rule: &str) -> &'static [&'static str] {
    match rule {
        "csharp-sql-injection" => &[
            "CommandText",
            "FromSqlRaw",
            "ExecuteSqlRaw",
            "ExecuteSqlRawAsync",
            "SqlQueryRaw",
            "CreateSQLQuery",
            "CreateSqlQuery",
            "FromSql",
            "SqlQuery",
            "ExecuteSqlCommand",
            "ExecuteSqlCommandAsync",
            "ExecuteStoreQuery",
            "ExecuteStoreCommand",
            "Query",
            "QueryAsync",
            "QueryFirst",
            "QueryFirstAsync",
            "QueryFirstOrDefault",
            "QueryFirstOrDefaultAsync",
            "QuerySingle",
            "QuerySingleAsync",
            "QuerySingleOrDefault",
            "QuerySingleOrDefaultAsync",
            "QueryMultiple",
            "QueryMultipleAsync",
            "Execute",
            "ExecuteAsync",
            "ExecuteScalar",
            "ExecuteScalarAsync",
            "ExecuteReader",
            "ExecuteReaderAsync",
        ],
        "csharp-command-injection" => &["Process", "ProcessStartInfo", "FileName", "Arguments"],
        "csharp-code-injection" => &[
            "CSharpScript",
            "CSharpSyntaxTree",
            "CompileAssemblyFromSource",
            "DynamicExpressionParser",
            "JScriptEvaluate",
        ],
        "csharp-unsafe-reflection" => &[
            "GetType",
            "Assembly",
            "GetMethod",
            "InvokeMember",
            "Activator",
            "CreateInstanceAndUnwrap",
        ],
        "csharp-path-traversal" => &[
            "File",
            "Directory",
            "FileStream",
            "FileInfo",
            "DirectoryInfo",
            "PhysicalFile",
            "ZipFile",
            "StreamReader",
            "StreamWriter",
        ],
        "csharp-ssrf" => &[
            "GetStringAsync",
            "GetByteArrayAsync",
            "GetStreamAsync",
            "GetFromJsonAsync",
            "PostAsJsonAsync",
            "PutAsJsonAsync",
            "PatchAsJsonAsync",
            "DeleteFromJsonAsync",
            "DownloadString",
            "DownloadStringAsync",
            "DownloadStringTaskAsync",
            "DownloadData",
            "DownloadDataAsync",
            "DownloadDataTaskAsync",
            "DownloadFile",
            "DownloadFileAsync",
            "DownloadFileTaskAsync",
            "UploadString",
            "UploadStringAsync",
            "UploadStringTaskAsync",
            "UploadData",
            "UploadDataTaskAsync",
            "UploadValues",
            "UploadValuesTaskAsync",
            "UploadFile",
            "UploadFileTaskAsync",
            "OpenReadTaskAsync",
            "GetAsync",
            "PostAsync",
            "PutAsync",
            "PatchAsync",
            "DeleteAsync",
            "OpenRead",
            "OpenReadAsync",
            "HttpRequestMessage",
            "RequestUri",
            "BaseAddress",
            "WebRequest",
            "HttpWebRequest",
            "RestClient",
        ],
        "csharp-open-redirect" => &[
            "Redirect",
            "RedirectPermanent",
            "RedirectPreserveMethod",
            "RedirectPermanentPreserveMethod",
            "RedirectResult",
            "RedirectLocation",
            "Location",
            "Headers",
            "AddHeader",
            "AppendHeader",
        ],
        "csharp-reflected-xss" => &[
            "HtmlString",
            "MarkupString",
            "Html",
            "AppendHtml",
            "AppendHtmlLine",
            "Content",
            "ContentResult",
            "Results",
            "Write",
            "BinaryWrite",
            "WriteAsync",
            "Output",
        ],
        "csharp-ldap-injection" => &[
            "DirectorySearcher",
            "DirectoryEntry",
            "SearchRequest",
            "Filter",
        ],
        "csharp-xpath-injection" => &[
            "SelectNodes",
            "SelectSingleNode",
            "XPathSelectElement",
            "XPathSelectElements",
            "XPathEvaluate",
            "XPathExpression",
            "Select",
            "Evaluate",
            "Compile",
            "Matches",
        ],
        "csharp-regex-injection" => &["Regex"],
        "csharp-template-injection" => &[
            "RunCompile",
            "Compile",
            "AddTemplate",
            "CompileRenderStringAsync",
        ],
        "csharp-nosql-injection" => &[
            "BsonDocument",
            "JsonFilterDefinition",
            "BsonJavaScript",
            "Find",
            "FindAsync",
            "FindOneAndDelete",
            "FindOneAndUpdate",
            "CountDocuments",
            "CountDocumentsAsync",
            "DeleteOne",
            "DeleteOneAsync",
            "DeleteMany",
            "DeleteManyAsync",
            "UpdateOne",
            "UpdateOneAsync",
            "UpdateMany",
            "UpdateManyAsync",
        ],
        _ => &[],
    }
}

/// Where Opengrep reports a sink: its range, except that an interpolated string ends with its
/// last part, before the closing brace or quote.
fn focus_range(f: &File, n: Node) -> Option<(usize, usize, tree_sitter::Point)> {
    if n.kind() == "parenthesized_expression" {
        return None;
    }
    let _ = f;
    // An expression ending with an interpolated string ends, for Opengrep, before that string's
    // closing quote, or before the closing brace when it ends with an interpolation.
    let mut last = n;
    while last.kind() != "interpolated_string_expression" {
        match kids(last).last() {
            Some(k) if k.end_byte() == n.end_byte() => last = k,
            _ => return Some((n.start_byte(), n.end_byte(), n.start_position())),
        }
    }
    let part = kids(last)
        .filter(|k| {
            matches!(
                k.kind(),
                "string_content" | "interpolation" | "escape_sequence"
            )
        })
        .last()?;
    let end = if part.kind() == "interpolation" {
        let mut parts = kids(part).filter(|k| k.kind() != "interpolation_brace");
        let (Some(e), None) = (parts.next(), parts.next()) else {
            return None;
        };
        e.end_byte()
    } else {
        part.end_byte()
    };
    Some((n.start_byte(), end, n.start_position()))
}

/// Whether `class` is a controller, page model or hub as the request-parameter source sees it:
/// its first base type, or an `[ApiController]` attribute.
pub(super) fn controller_class(f: &File, class: Node) -> Option<bool> {
    if !matches!(
        class.kind(),
        "class_declaration" | "struct_declaration" | "record_declaration"
    ) {
        return Some(false);
    }
    if kids(class).any(|k| {
        k.kind() == "attribute_list"
            && kids(k).any(|a| {
                a.kind() == "attribute"
                    && field(a, "name").is_some_and(|n| f.text(n) == "ApiController")
            })
    }) {
        return Some(true);
    }
    let Some(bases) = kids(class).find(|k| k.kind() == "base_list") else {
        return Some(false);
    };
    let Some(first) = kids(bases).next() else {
        return Some(false);
    };
    // Opengrep doesn't read a base type with constructor arguments, `: ApiController(bus)`.
    if first.kind() == "primary_constructor_base_type"
        || kids(bases).any(|k| k.kind() == "argument_list")
    {
        return Some(false);
    }
    let text = f.text(first);
    let bare = text.split('<').next().unwrap_or(text).trim();
    Some(CONTROLLER_BASE.is_match(text) || CONTROLLER_BASE.is_match(bare))
}

/// Parameters of a minimal API handler `$APP.Map*($ROUTE, (...) => ...)` that Opengrep treats as
/// request data.
pub(super) fn map_lambda_params<'a>(f: &File<'a>, lambda: Node<'a>) -> Option<HashSet<&'a str>> {
    let mut out = HashSet::new();
    let Some(arg) = lambda.parent().filter(|p| p.kind() == "argument") else {
        return Some(out);
    };
    let list = arg.parent()?;
    let call = list.parent()?;
    let Some(c) = f.call(call) else {
        return Some(out);
    };
    if !MAP.is_match(c.name) || c.recv.is_none() || c.args.len() != 2 || c.generic || c.conditional
    {
        return Some(out);
    }
    if c.args[1] != lambda || !c.plain || lambda.kind() != "lambda_expression" {
        return Some(out);
    }
    static STRINGS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(string\??|string\[\]|StringValues|IFormFile|IFormFileCollection)$").unwrap()
    });
    static FROM: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^From(Query|Route|Body|Form|Header)(\(.*\))?$").unwrap());
    let Some(params) = field(lambda, "parameters") else {
        return Some(out);
    };
    if params.kind() != "parameter_list" {
        return Some(out);
    }
    for p in kids(params).filter(|k| k.kind() == "parameter") {
        let Some(name) = field(p, "name") else {
            continue;
        };
        let Some(ty) = field(p, "type") else { continue };
        let attrs: Vec<Node> = kids(p).filter(|k| k.kind() == "attribute_list").collect();
        let typed = attrs.is_empty() && STRINGS.is_match(f.text(ty));
        let attributed = attrs.len() == 1 && {
            let mut a = kids(attrs[0]).filter(|k| k.kind() == "attribute");
            matches!((a.next(), a.next()), (Some(x), None) if FROM.is_match(f.text(x)))
        };
        if attrs.len() > 1 {
            return None;
        }
        if typed || attributed {
            out.insert(f.text(name));
        }
    }
    Some(out)
}

/// `$REQ.$PROP`, `$REQ[$K]`, `$REQ.$READ(...)` and `$CTX.GetRouteValue(...)`.
pub(super) fn request_source(f: &File, n: Node) -> bool {
    match n.kind() {
        "member_access_expression" => f.member(n).is_some_and(|(recv, name)| {
            REQUEST_PROP.is_match(name) && REQUEST_RECV.is_match(text(f, recv))
        }),
        // `$REQ[$K]` shares a `pattern-either` with `$REQ.$READ(...)`, so the regex on `$READ`
        // leaves it unmatched.
        "invocation_expression" => f.call(n).is_some_and(|c| {
            !c.generic
                && !c.conditional
                && c.recv.is_some()
                && (c.name == "GetRouteValue"
                    || REQUEST_READ.is_match(c.name)
                        && c.recv
                            .is_some_and(|r| REQUEST_READ_RECV.is_match(text(f, r))))
        }),
        _ => false,
    }
}

pub(super) fn dotted_name(f: &File, n: Node) -> Option<String> {
    dotted(f, n)
}

pub(super) fn check(f: &mut File) -> Option<()> {
    let rules: Vec<&'static str> = TAINT
        .iter()
        .copied()
        .filter(|r| {
            f.has(triggers(r))
                || *r == "csharp-sql-injection" && f.ids.iter().any(|i| SQL_COMMAND.is_match(i))
        })
        .collect();
    if rules.is_empty() {
        return Some(());
    }
    let sinks = sinks(f, &rules)?;

    if sinks.is_empty() {
        return Some(());
    }
    let request = Flow::over(f, false)?;
    let mut flagged: Vec<&'static str> = sinks
        .iter()
        .filter(|s| s.needs != Needs::Built && request.reaches(f, s.focus))
        .map(|s| s.rule)
        .collect();
    let built_sinks: Vec<_> = sinks
        .iter()
        .filter(|s| s.needs == Needs::Built || s.rule == "csharp-sql-injection")
        .collect();
    if !built_sinks.is_empty() {
        let built = Flow::over(f, true)?;
        flagged.extend(
            built_sinks
                .iter()
                .filter(|s| built.reaches(f, s.focus))
                .map(|s| s.rule),
        );
    }
    flagged.sort_unstable();
    flagged.dedup();
    for rule in flagged {
        let found = super::flow::Engine::run(f, rule, &sinks)?;
        let mut ranges: Vec<(usize, usize, tree_sitter::Point)> = Vec::new();
        for n in found {
            ranges.push(focus_range(f, n)?);
        }
        ranges.sort_unstable_by_key(|r| (r.0, r.1));
        ranges.dedup_by_key(|r| (r.0, r.1));
        // Nested findings of one policy: Opengrep keeps one of them.
        if ranges.windows(2).any(|w| w[1].0 < w[0].1) {
            return None;
        }
        for (start, end, at) in ranges {
            f.push_range(start, end, at, rule);
        }
    }
    Some(())
}

/// The text of `n` as a metavariable regex sees it.
fn text<'a>(f: &File<'a>, n: Node) -> &'a str {
    f.text(strip(n))
}

/// Every sink of the given rules in the file, or `None` for a sink shape Opengrep may read
/// differently.
pub(super) fn sinks<'a>(f: &File<'a>, rules: &[&'static str]) -> Option<Vec<Sink<'a>>> {
    let on = |r: &str| rules.contains(&r);
    let mut out = Vec::new();
    let mut push = |rule: &'static str, focus: Node<'a>, needs: Needs| {
        if on(rule) {
            out.push(Sink { rule, focus, needs });
        }
    };
    let ident = |n: Option<Node>, name: &str| n.is_some_and(|n| f.is_ident(n, name));
    for n in f.nodes.iter().copied() {
        match n.kind() {
            "invocation_expression" => {
                let Some(c) = f.call(n) else {
                    // `x?.M(...)` and other call shapes.
                    let function = field(n, "function")?;
                    let name = match function.kind() {
                        "member_binding_expression" => field(function, "name").map(|m| f.text(m)),
                        _ => None,
                    };
                    if let Some(name) = name
                        && rules.iter().any(|r| triggers(r).contains(&name))
                    {
                        return None;
                    }
                    continue;
                };
                call_sinks(f, &c, &mut push, ident)?;
            }
            "object_creation_expression" => {
                let new = f.new_object(n)?;
                creation_sinks(f, &new, &mut push)?;
            }
            "implicit_object_creation_expression" => {
                if let Some(init) = kids(n).find(|k| k.kind() == "initializer_expression")
                    && kids(init).any(|m| {
                        m.kind() == "assignment_expression"
                            && field(m, "left").is_some_and(|l| {
                                matches!(
                                    f.text(l),
                                    "CommandText"
                                        | "FileName"
                                        | "Arguments"
                                        | "RequestUri"
                                        | "BaseAddress"
                                        | "Content"
                                        | "ContentType"
                                        | "Filter"
                                )
                            })
                    })
                {
                    return None;
                }
            }
            "assignment_expression" => {
                assignment_sinks(f, n, &mut push)?;
            }
            "cast_expression" if field(n, "type").is_some_and(|t| f.text(t) == "MarkupString") => {
                push("csharp-reflected-xss", field(n, "value")?, Needs::Any);
            }
            _ => {}
        }
    }
    Some(out)
}

fn call_sinks<'a>(
    f: &File<'a>,
    c: &Call<'a>,
    push: &mut impl FnMut(&'static str, Node<'a>, Needs),
    _ident: impl Fn(Option<Node>, &str) -> bool,
) -> Option<()> {
    let name = c.name;
    let recv = c.recv;
    // `File`, or a dotted name such as `System.IO.File`.
    let head = recv.and_then(|r| dotted(f, r)).map(|h| match h.as_str() {
        "System.IO.File" => "File",
        "System.IO.Directory" => "Directory",
        "System.Type" => "Type",
        "Microsoft.JScript.Eval" => "Eval",
        _ if h.contains('.') => "",
        _ => f.text(strip(recv.unwrap_or(c.node))),
    });
    // Type arguments: Opengrep matches `M(...)` only without and `M<$T>(...)` only with one.
    let g = if c.generic { type_args(f, c)? } else { 0 };
    // A receiver regex never matches the receiver of `x?.M(...)`.
    let regex = |re: &Regex, r: Node| !c.conditional && re.is_match(text(f, r));
    if c.conditional && head.is_some_and(|h| !h.is_empty() && h.starts_with(char::is_uppercase)) {
        // `File?.M(...)` and the like: a type is never null, so this is some other receiver.
        if rules_named(name) {
            return None;
        }
    }
    let arg = |i: usize| c.pos(i);
    let n = c.args.len();
    let any = recv.is_some();
    let mut sink = |rule: &'static str, i: usize, needs: Needs| {
        if let Some(a) = arg(i) {
            push(rule, a, needs)
        }
    };
    match (head, name) {
        // SQL
        (
            _,
            "FromSqlRaw" | "ExecuteSqlRaw" | "ExecuteSqlRawAsync" | "CreateSQLQuery"
            | "CreateSqlQuery",
        ) if any && n >= 1 && g == 0 => sink("csharp-sql-injection", 0, Needs::Any),
        (_, "SqlQueryRaw") if any && n >= 1 && g == 1 => {
            sink("csharp-sql-injection", 0, Needs::Any)
        }
        (
            _,
            "FromSql"
            | "SqlQuery"
            | "ExecuteSqlCommand"
            | "ExecuteSqlCommandAsync"
            | "ExecuteStoreQuery"
            | "ExecuteStoreCommand",
        ) if any && n >= 1 => {
            let ok = match name {
                "SqlQuery" => g <= 1,
                "ExecuteStoreQuery" => g == 1,
                _ => g == 0,
            };
            if ok && let Some(sql) = arg(0) {
                // `pattern-not: $"..."`
                if strip(sql).kind() != "interpolated_string_expression" {
                    push("csharp-sql-injection", sql, Needs::Any);
                }
            }
        }
        (_, q) if DAPPER.is_match(q) && any && n >= 1 && matches!(g, 0 | 1 | 3) => {
            if regex(&DAPPER_RECV, recv?) {
                sink("csharp-sql-injection", 0, Needs::Any);
            }
        }
        // Command
        (Some("Process"), "Start") if n >= 1 && g == 0 => {
            sink("csharp-command-injection", 0, Needs::Request);
            sink("csharp-command-injection", 1, Needs::Request);
            if n == 2 && arg(0).is_some_and(|a| SHELL.is_match(f.text(a))) {
                sink("csharp-command-injection", 1, Needs::Built);
            }
        }
        // Code
        (Some("CSharpScript"), "EvaluateAsync" | "RunAsync" | "Create") if n >= 1 && g <= 1 => {
            sink("csharp-code-injection", 0, Needs::Any)
        }
        (Some("CSharpSyntaxTree"), "ParseText") if n >= 1 && g == 0 => {
            sink("csharp-code-injection", 0, Needs::Any)
        }
        (_, "CompileAssemblyFromSource") if any && n >= 2 && g == 0 && arg(0).is_some() => {
            for i in 1..n {
                sink("csharp-code-injection", i, Needs::Any);
            }
        }
        (Some("DynamicExpressionParser"), "ParseLambda") if n >= 1 && g == 0 => {
            for i in 0..n {
                sink("csharp-code-injection", i, Needs::Any);
            }
        }
        (Some("Eval"), "JScriptEvaluate") if n >= 1 && g == 0 => {
            sink("csharp-code-injection", 0, Needs::Any)
        }
        // Reflection
        (_, "GetType" | "GetMethod" | "InvokeMember") if any && n >= 1 && g == 0 => {
            sink("csharp-unsafe-reflection", 0, Needs::Any)
        }
        (Some("Assembly"), "Load" | "LoadFrom" | "LoadFile") if n >= 1 && g == 0 => {
            sink("csharp-unsafe-reflection", 0, Needs::Any)
        }
        (Some("Assembly"), "UnsafeLoadFrom") if n == 1 && g == 0 => {
            sink("csharp-unsafe-reflection", 0, Needs::Any)
        }
        (Some("Activator"), "CreateInstance") if n >= 2 && g == 0 && arg(0).is_some() => {
            sink("csharp-unsafe-reflection", 1, Needs::Any)
        }
        (Some("Activator"), "CreateInstanceFrom") if n >= 1 && g == 0 => {
            sink("csharp-unsafe-reflection", 0, Needs::Any);
            if arg(0).is_some() {
                sink("csharp-unsafe-reflection", 1, Needs::Any);
            }
        }
        (_, "CreateInstanceAndUnwrap") if any && n >= 1 && g == 0 => {
            sink("csharp-unsafe-reflection", 0, Needs::Any);
            if arg(0).is_some() {
                sink("csharp-unsafe-reflection", 1, Needs::Any);
            }
        }
        // Path
        (Some("File"), m) if FILE_METHOD.is_match(m) && n >= 1 && g == 0 => {
            sink("csharp-path-traversal", 0, Needs::Any);
            if matches!(m, "Copy" | "Move") && arg(0).is_some() {
                sink("csharp-path-traversal", 1, Needs::Any);
            }
        }
        (Some("Directory"), m) if DIRECTORY_METHOD.is_match(m) && n >= 1 && g == 0 => {
            sink("csharp-path-traversal", 0, Needs::Any)
        }
        (None, "PhysicalFile") if n >= 1 && g == 0 => sink("csharp-path-traversal", 0, Needs::Any),
        (Some("ZipFile"), "ExtractToDirectory") if n >= 1 && g == 0 => {
            sink("csharp-path-traversal", 0, Needs::Any);
            if arg(0).is_some() {
                sink("csharp-path-traversal", 1, Needs::Any);
            }
        }
        (Some("ZipFile"), "OpenRead") if n == 1 && g == 0 => {
            sink("csharp-path-traversal", 0, Needs::Any)
        }
        (Some("ZipFile"), "Open") if n >= 1 && g == 0 => {
            sink("csharp-path-traversal", 0, Needs::Any)
        }
        // SSRF
        (_, m) if SSRF_ANY.is_match(m) && any && n >= 1 && g <= 1 => {
            sink("csharp-ssrf", 0, Needs::Any)
        }
        (_, m) if SSRF_CLIENT.is_match(m) && any && n >= 1 && g == 0 => {
            if regex(&CLIENT_RECV, recv?) {
                sink("csharp-ssrf", 0, Needs::Any);
            }
        }
        (Some("WebRequest"), "Create" | "CreateHttp") | (Some("HttpWebRequest"), "Create")
            if n == 1 && g == 0 =>
        {
            sink("csharp-ssrf", 0, Needs::Any)
        }
        // Redirect
        (
            _,
            "Redirect"
            | "RedirectPermanent"
            | "RedirectPreserveMethod"
            | "RedirectPermanentPreserveMethod",
        ) if n >= 1 && g == 0 => match recv {
            None if n == 1 => sink("csharp-open-redirect", 0, Needs::Any),
            Some(_) if matches!(name, "Redirect" | "RedirectPermanent") => {
                sink("csharp-open-redirect", 0, Needs::Any)
            }
            _ => {}
        },
        (_, "Add" | "Append" | "AddHeader" | "AppendHeader") if n == 2 && any && g == 0 => {
            let headers = matches!(name, "Add" | "Append")
                && f.member(recv?).is_some_and(|(_, m)| m == "Headers");
            if (headers || matches!(name, "AddHeader" | "AppendHeader"))
                && let Some(a) = arg(0)
                && string_is(f, a, "Location")?
            {
                sink("csharp-open-redirect", 1, Needs::Any);
            }
        }
        // XSS
        (Some("Html"), "Raw") if n == 1 && g == 0 => sink("csharp-reflected-xss", 0, Needs::Any),
        (_, "AppendHtml" | "AppendHtmlLine") if any && n == 1 && g == 0 => {
            sink("csharp-reflected-xss", 0, Needs::Any)
        }
        (None, "Content") if n >= 2 && g == 0 => {
            if let Some(t) = arg(1)
                && html(f, t)?
            {
                sink("csharp-reflected-xss", 0, Needs::Any);
            }
        }
        (Some("Results"), "Content" | "Text") if n >= 2 && g == 0 => {
            if let Some(t) = arg(1)
                && html(f, t)?
            {
                sink("csharp-reflected-xss", 0, Needs::Any);
            }
        }
        (_, "Write" | "BinaryWrite") if any && n >= 1 && g == 0 => {
            let r = recv?;
            if n == 1 && regex(&RESPONSE, r) {
                sink("csharp-reflected-xss", 0, Needs::Any);
            } else if name == "Write"
                && !c.conditional
                && let Some((inner, "Output")) = f.member(r)
                && RESPONSE.is_match(text(f, inner))
            {
                sink("csharp-reflected-xss", 0, Needs::Any);
            }
        }
        (_, "WriteAsync") if any && n >= 1 && g == 0 => {
            if html_response_before(f, c.node)? {
                sink("csharp-reflected-xss", 0, Needs::Any);
            }
        }
        // XPath
        (
            _,
            "SelectNodes"
            | "SelectSingleNode"
            | "XPathSelectElement"
            | "XPathSelectElements"
            | "XPathEvaluate",
        ) if any && n >= 1 && g == 0 => sink("csharp-xpath-injection", 0, Needs::Any),
        (Some("XPathExpression"), "Compile") if n >= 1 && g == 0 => {
            sink("csharp-xpath-injection", 0, Needs::Any)
        }
        (_, "Select" | "Evaluate" | "Compile" | "Matches") if any && n >= 1 && g == 0 => {
            let r = recv?;
            let one = matches!(name, "Select" | "Compile" | "Matches");
            if regex(&XPATH_RECV, r)
                && (!one || n == 1)
                && !(name == "Select"
                    && arg(0).is_some_and(|a| one_param_expression_lambda(f, strip(a))))
            {
                sink("csharp-xpath-injection", 0, Needs::Any);
            }
            if name == "Compile" && regex(&TEMPLATE_RECV, r) {
                sink("csharp-template-injection", 0, Needs::Any);
            }
        }
        // Regex
        (Some("Regex"), m)
            if REGEX_METHOD.is_match(m)
                && (n == 2 || n == 3 || m == "Replace" && n == 4)
                && g == 0 =>
        {
            // `Regex.$M($IN, $RE[, $OPTS])` and `Regex.Replace($IN, $RE, $REPL[, $OPTS])`.
            if (0..n).all(|i| arg(i).is_some()) {
                let options = if n >= 3 { arg(n - 1) } else { None };
                if !options.is_some_and(|o| non_backtracking(f, o)) {
                    sink("csharp-regex-injection", 1, Needs::Any);
                }
            }
        }
        // Template
        (_, "RunCompile" | "AddTemplate" | "CompileRenderStringAsync") if any && g == 0 => {
            if regex(&TEMPLATE_RECV, recv?) {
                match name {
                    "RunCompile" if n >= 1 => sink("csharp-template-injection", 0, Needs::Any),
                    "AddTemplate" if n == 2 && arg(0).is_some() => {
                        sink("csharp-template-injection", 1, Needs::Any)
                    }
                    "CompileRenderStringAsync" if n >= 2 && arg(0).is_some() => {
                        sink("csharp-template-injection", 1, Needs::Any)
                    }
                    _ => {}
                }
            }
        }
        // NoSQL
        (Some("BsonDocument"), "Parse") if n >= 1 && g == 0 => {
            sink("csharp-nosql-injection", 0, Needs::Any)
        }
        (_, m) if NOSQL_METHOD.is_match(m) && any && n >= 1 && g <= 1 => {
            if let Some(q) = arg(0)
                && built_query(f, q)?
            {
                push("csharp-nosql-injection", q, Needs::Any);
            }
        }
        _ => {}
    }
    Some(())
}

/// Whether some sink pattern names this method.
fn rules_named(name: &str) -> bool {
    TAINT.iter().any(|r| triggers(r).contains(&name))
}

/// `$RESP.ContentType = "text/html..."; ...` or `$RESP.Headers.ContentType = ...; ...` before the
/// statement holding `call`, in the same block.
fn html_response_before(f: &File, call: Node) -> Option<bool> {
    for a in ancestors(call) {
        let Some(block) = a.parent() else { break };
        if block.kind() != "block" {
            continue;
        }
        for s in kids(block) {
            if s.start_byte() >= a.start_byte() {
                break;
            }
            if s.kind() != "expression_statement" {
                continue;
            }
            let Some(e) = kids(s).next() else { continue };
            if e.kind() != "assignment_expression" || f.text(field(e, "operator")?) != "=" {
                continue;
            }
            let left = strip(field(e, "left")?);
            if f.member(left).is_some_and(|(_, m)| m == "ContentType")
                && html(f, field(e, "right")?)?
            {
                return Some(true);
            }
        }
    }
    Some(false)
}

fn creation_sinks<'a>(
    f: &File<'a>,
    new: &super::New<'a>,
    push: &mut impl FnMut(&'static str, Node<'a>, Needs),
) -> Option<()> {
    let ty = new.ty;
    let n = new.args.len();
    // `new T(...)` patterns don't match a creation with an initializer.
    let arg = |i: usize| new.pos(i).filter(|_| new.init.is_none());
    let init_member = |name: &str| -> Option<Vec<Node<'a>>> {
        let Some(init) = new.init else {
            return Some(vec![]);
        };
        // `new T { ... }` doesn't match a creation with arguments.
        if !new.args.is_empty() && !(ty == "ProcessStartInfo" && name == "Arguments" && n == 1) {
            return Some(vec![]);
        }
        let mut out = vec![];
        for m in kids(init) {
            if m.kind() == "assignment_expression"
                && field(m, "left").is_some_and(|l| f.text(l) == name)
            {
                if f.text(field(m, "operator")?) != "=" {
                    return None;
                }
                out.push(field(m, "right")?);
            }
        }
        Some(out)
    };
    match ty {
        t if SQL_COMMAND.is_match(t) && n >= 1 => {
            if let Some(a) = arg(0) {
                push("csharp-sql-injection", a, Needs::Any)
            }
        }
        "ProcessStartInfo" => {
            if n >= 1
                && let Some(a) = arg(0)
            {
                push("csharp-command-injection", a, Needs::Request)
            };
            if n >= 2 {
                if let Some(a) = arg(1) {
                    push("csharp-command-injection", a, Needs::Request)
                };
                if n == 2
                    && arg(0).is_some_and(|a| SHELL.is_match(f.text(a)))
                    && let Some(a) = arg(1)
                {
                    push("csharp-command-injection", a, Needs::Built)
                };
            }
            let names = init_member("FileName")?;
            let args = init_member("Arguments")?;
            for a in names.iter().chain(&args) {
                push("csharp-command-injection", *a, Needs::Request);
            }
            let shell = if n == 1 {
                new.pos(0).is_some_and(|a| SHELL.is_match(f.text(a)))
            } else {
                names.iter().any(|s| SHELL.is_match(f.text(*s)))
            };
            if shell {
                for a in &args {
                    push("csharp-command-injection", *a, Needs::Built);
                }
            }
        }
        "FileStream" if n >= 1 => {
            if let Some(a) = arg(0) {
                push("csharp-path-traversal", a, Needs::Any)
            }
        }
        "FileInfo" | "DirectoryInfo" if n == 1 => {
            if let Some(a) = arg(0) {
                push("csharp-path-traversal", a, Needs::Any)
            }
        }
        "StreamReader" | "StreamWriter" if n >= 1 => {
            let Some(a) = arg(0) else { return Some(()) };
            if !stream_argument(f, a) {
                push("csharp-path-traversal", a, Needs::Any);
            }
        }
        "HttpRequestMessage" => {
            if n == 2
                && let Some(a) = arg(1)
            {
                push("csharp-ssrf", a, Needs::Any)
            };
            for a in init_member("RequestUri")? {
                push("csharp-ssrf", a, Needs::Any);
            }
        }
        "HttpClient" => {
            for a in init_member("BaseAddress")? {
                push("csharp-ssrf", a, Needs::Any);
            }
        }
        "RestClient" if n >= 1 => {
            if let Some(a) = arg(0) {
                push("csharp-ssrf", a, Needs::Any)
            }
        }
        "RedirectResult" if n >= 1 => {
            if let Some(a) = arg(0) {
                push("csharp-open-redirect", a, Needs::Any)
            }
        }
        "HtmlString" | "MarkupString" if n == 1 => {
            if let Some(a) = arg(0) {
                push("csharp-reflected-xss", a, Needs::Any)
            }
        }
        "ContentResult" => {
            let content = init_member("Content")?;
            let types = init_member("ContentType")?;
            let mut html_type = false;
            for t in types {
                html_type |= html(f, t)?;
            }
            if html_type {
                for c in content {
                    push("csharp-reflected-xss", c, Needs::Any);
                }
            }
        }
        "DirectorySearcher" => {
            if n == 1 {
                if let Some(a) = arg(0) {
                    push("csharp-ldap-injection", a, Needs::Any)
                };
            } else if n >= 2
                && let Some(a) = arg(1)
            {
                push("csharp-ldap-injection", a, Needs::Any)
            };
            for a in init_member("Filter")? {
                push("csharp-ldap-injection", a, Needs::Any);
            }
        }
        "DirectoryEntry" if n >= 1 => {
            if let Some(a) = arg(0) {
                push("csharp-ldap-injection", a, Needs::Any)
            }
        }
        "SearchRequest" if n >= 1 => {
            if let Some(a) = arg(0) {
                push("csharp-ldap-injection", a, Needs::Any)
            };
            if n >= 2
                && let Some(a) = arg(1)
            {
                push("csharp-ldap-injection", a, Needs::Any)
            };
        }
        "Regex" if n == 1 || n == 2 => {
            if (n == 1 || arg(1).is_some_and(|o| !non_backtracking(f, o)))
                && let Some(a) = arg(0)
            {
                push("csharp-regex-injection", a, Needs::Any)
            };
        }
        "BsonDocument" if n == 2 => {
            if let Some(k) = arg(0)
                && string_is(f, k, "$where")?
                && let Some(a) = arg(1)
            {
                push("csharp-nosql-injection", a, Needs::Any)
            };
        }
        "BsonJavaScript" if n == 1 => {
            if let Some(a) = arg(0) {
                push("csharp-nosql-injection", a, Needs::Any)
            }
        }
        t if t.starts_with("JsonFilterDefinition<") && n == 1 => {
            if let Some(a) = arg(0) {
                push("csharp-nosql-injection", a, Needs::Any)
            }
        }
        _ => {}
    }
    // `new T { CommandText = ... }` for any T.
    for a in init_member("CommandText")? {
        push("csharp-sql-injection", a, Needs::Any);
    }
    Some(())
}

fn assignment_sinks<'a>(
    f: &File<'a>,
    n: Node<'a>,
    push: &mut impl FnMut(&'static str, Node<'a>, Needs),
) -> Option<()> {
    let left = strip(field(n, "left")?);
    let op = f.text(field(n, "operator")?);
    let right = field(n, "right")?;
    match left.kind() {
        "member_access_expression" => {
            let Some((recv, name)) = f.member(left) else {
                return Some(());
            };
            match (name, op) {
                ("CommandText", "=" | "+=") => push("csharp-sql-injection", right, Needs::Any),
                ("FileName" | "Arguments", "=") => {
                    push("csharp-command-injection", right, Needs::Request);
                    if name == "Arguments" && f.src.contains("FileName") {
                        // `$PSI.FileName = $SHELL; ... $PSI.Arguments = $CMD`
                        if shell_before(f, n, recv)? {
                            push("csharp-command-injection", right, Needs::Built);
                        }
                    }
                }
                ("RequestUri" | "BaseAddress", "=") => push("csharp-ssrf", right, Needs::Any),
                ("RedirectLocation", "=") => push("csharp-open-redirect", right, Needs::Any),
                ("Location", "=") => {
                    if f.member(recv).is_some_and(|(_, m)| m == "Headers") {
                        push("csharp-open-redirect", right, Needs::Any);
                    }
                }
                ("Filter", "=") => {
                    let r = text(f, recv);
                    if LDAP_RECV.is_match(r) {
                        push("csharp-ldap-injection", right, Needs::Any);
                    }
                }
                _ => {}
            }
        }
        "element_access_expression" => {
            // `$R.Headers["Location"] = $URL`
            let target = strip(field(left, "expression")?);
            if op == "=" && f.member(target).is_some_and(|(_, m)| m == "Headers") {
                let subscript = field(left, "subscript")?;
                let mut keys = kids(subscript);
                if let (Some(k), None) = (keys.next(), keys.next())
                    && k.child_count() == 1
                    && string_is(f, kids(k).next()?, "Location")?
                {
                    push("csharp-open-redirect", right, Needs::Any);
                }
            }
        }
        _ => {}
    }
    Some(())
}

/// A constant string argument equal to `value`, as Opengrep matches a literal pattern.
fn string_is(f: &File, n: Node, value: &str) -> Option<bool> {
    f.const_matches(n, |c| matches!(c, super::Const::Str(s) if s == value))
}

fn html(f: &File, n: Node) -> Option<bool> {
    f.const_matches(
        n,
        |c| matches!(c, super::Const::Str(s) if HTML_TYPE.is_match(s)),
    )
}

fn non_backtracking(f: &File, n: Node) -> bool {
    let mut stack = vec![n];
    while let Some(x) = stack.pop() {
        if f.is_member(x, "RegexOptions", "NonBacktracking") {
            return true;
        }
        stack.extend(kids(x));
    }
    false
}

fn stream_argument(f: &File, n: Node) -> bool {
    let n = strip(n);
    if let Some((_, m)) = f.member(n)
        && matches!(m, "Body" | "InputStream" | "BodyReader")
    {
        return true;
    }
    if let Some(c) = f.call(n)
        && matches!(c.name, "OpenReadStream" | "GetStream")
        && c.recv.is_some()
    {
        return true;
    }
    f.new_object(n)
        .is_some_and(|o| o.ty == "MemoryStream" && o.parens)
}

/// `"..." + $V`, `$V + "..."`, `$"...{$V}..."` or `string.Format(...)`.
fn built_query(f: &File, n: Node) -> Option<bool> {
    let n = strip(n);
    Some(match n.kind() {
        "binary_expression" => {
            if f.text(field(n, "operator")?) != "+" {
                return Some(false);
            }
            let is_lit = |x: Node| {
                matches!(
                    strip(x).kind(),
                    "string_literal" | "verbatim_string_literal"
                )
            };
            let (l, r) = (field(n, "left")?, field(n, "right")?);
            if is_lit(l) || is_lit(r) {
                true
            } else if matches!(strip(l).kind(), "identifier")
                || matches!(strip(r).kind(), "identifier")
            {
                // A constant on either side also matches `"..."`.
                return None;
            } else {
                false
            }
        }
        "interpolated_string_expression" => kids(n).any(|k| k.kind() == "interpolation"),
        "invocation_expression" => f.call(n).is_some_and(|c| {
            c.name == "Format"
                && c.recv
                    .is_some_and(|r| f.is_ident(r, "string") || f.text(r) == "string")
        }),
        _ => false,
    })
}

fn shell_before(f: &File, assign: Node, recv: Node) -> Option<bool> {
    let statement = assign.parent()?;
    if statement.kind() != "expression_statement" {
        return None;
    }
    let name = f.text(recv);
    for n in f.nodes.iter().copied() {
        if n.kind() != "assignment_expression" || n.end_byte() > assign.start_byte() {
            continue;
        }
        let left = strip(field(n, "left")?);
        if let Some((r, "FileName")) = f.member(left)
            && f.text(r) == name
            && SHELL.is_match(f.text(field(n, "right")?))
        {
            return None;
        }
    }
    Some(false)
}

/// `$P => $E` or `($P) => $E`.
fn one_param_expression_lambda(f: &File, n: Node) -> bool {
    if n.kind() != "lambda_expression" || field(n, "body").is_none_or(|b| b.kind() == "block") {
        return false;
    }
    match field(n, "parameters") {
        Some(p) if p.kind() == "parameter_list" => {
            kids(p).filter(|k| k.kind() == "parameter").count() == 1
        }
        Some(_) => true,
        None => {
            let _ = f;
            kids(n).filter(|k| k.kind() == "implicit_parameter").count() == 1
        }
    }
}

fn type_args(f: &File, c: &Call) -> Option<usize> {
    let function = field(c.node, "function")?;
    let generic = if function.kind() == "generic_name" {
        function
    } else {
        field(function, "name")?
    };
    let list = kids(generic).find(|k| k.kind() == "type_argument_list")?;
    let _ = f;
    Some(kids(list).count())
}

/// A whole-file over-approximation of where request data and built strings can go: every name a
/// tainted value may be written to, ignoring order, scopes and sanitizers.
struct Flow<'a> {
    names: HashSet<&'a str>,
    /// Source expressions, by start offset.
    sources: Vec<(usize, usize)>,
    /// The furthest end among the sources up to each index.
    reach: Vec<usize>,
}

/// A possible flow from the names read in `from` to the names in `to`.
struct Fact<'a> {
    from: Option<Node<'a>>,
    to: Vec<&'a str>,
    seeded: bool,
}

impl<'a> Flow<'a> {
    fn over(f: &File<'a>, built: bool) -> Option<Self> {
        let mut sources = Vec::new();
        let mut seeds: Vec<&'a str> = Vec::new();
        let params = |n: Node<'a>, out: &mut Vec<&'a str>| parameters(f, n, out);
        for n in f.nodes.iter().copied() {
            match n.kind() {
                "member_access_expression" if !built => {
                    if let Some((recv, name)) = f.member(n)
                        && REQUEST_PROP.is_match(name)
                        && REQUEST_RECV.is_match(&squash(text(f, recv)))
                    {
                        sources.push(n);
                    }
                }
                "member_binding_expression" if !built => {
                    if field(n, "name").is_some_and(|m| REQUEST_PROP.is_match(f.text(m))) {
                        sources.push(n.parent()?);
                    }
                }

                "invocation_expression" => {
                    if let Some(c) = f.call(n) {
                        if !built
                            && (c.name == "GetRouteValue" && c.recv.is_some()
                                || REQUEST_READ.is_match(c.name)
                                    && c.recv.is_some_and(|r| {
                                        REQUEST_READ_RECV.is_match(&squash(text(f, r)))
                                    }))
                        {
                            sources.push(n);
                        }
                        if !built && MAP.is_match(c.name) && c.recv.is_some() {
                            for a in &c.args {
                                if matches!(
                                    strip(*a).kind(),
                                    "lambda_expression" | "anonymous_method_expression"
                                ) {
                                    params(strip(*a), &mut seeds);
                                }
                            }
                        }
                        if built
                            && (c.name == "Format" || c.name == "Concat" || c.name == "Join")
                            && c.recv
                                .is_some_and(|r| matches!(f.text(r), "string" | "String"))
                        {
                            sources.push(n);
                        }
                    } else if !built {
                        // Calls Opengrep may see as request reads.
                        let t = f.text(n);
                        if t.contains("GetRouteValue")
                            || REQUEST_READ.find(t).is_some()
                            || t.contains("Read")
                        {
                            sources.push(n);
                        }
                    }
                }
                "binary_expression" if built => {
                    if f.text(field(n, "operator")?) == "+" {
                        sources.push(n);
                    }
                }
                "interpolated_string_expression" if built => {
                    if kids(n).any(|k| k.kind() == "interpolation") {
                        sources.push(n);
                    }
                }
                "assignment_expression" if built => {
                    if f.text(field(n, "operator")?) == "+=" {
                        sources.push(n);
                    }
                }
                "class_declaration"
                | "struct_declaration"
                | "record_declaration"
                | "interface_declaration"
                    if !built =>
                {
                    let controller = kids(n).any(|k| {
                        k.kind() == "base_list"
                            && kids(k).any(|b| {
                                let t = f.text(b);
                                CONTROLLER_BASE.is_match(t)
                                    || ["Controller", "Hub", "PageModel"]
                                        .iter()
                                        .any(|w| t.contains(w))
                            })
                    }) || kids(n).any(|k| {
                        k.kind() == "attribute_list" && f.text(k).contains("ApiController")
                    });
                    if controller {
                        let mut stack = vec![n];
                        while let Some(m) = stack.pop() {
                            stack.extend(kids(m));
                            if matches!(m.kind(), "method_declaration" | "local_function_statement")
                            {
                                params(m, &mut seeds);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        let mut flow = Flow {
            names: HashSet::new(),
            sources: sources
                .iter()
                .map(|s| (s.start_byte(), s.end_byte()))
                .collect(),
            reach: Vec::new(),
        };
        flow.sources.sort_unstable();
        flow.reach = flow
            .sources
            .iter()
            .scan(0, |m, s| {
                *m = (*m).max(s.1);
                Some(*m)
            })
            .collect();
        if flow.sources.is_empty() && seeds.is_empty() {
            return Some(flow);
        }
        // Parameters of the file's functions and constructors, by name.
        let mut functions: std::collections::HashMap<&'a str, Vec<&'a str>> = Default::default();
        for n in f.nodes.iter().copied() {
            if matches!(
                n.kind(),
                "method_declaration" | "local_function_statement" | "constructor_declaration"
            ) && let Some(name) = field(n, "name")
            {
                let entry = functions.entry(f.text(name)).or_default();
                params(n, entry);
            }
        }
        let mut facts: Vec<Fact<'a>> = Vec::new();
        let names_in = |n: Node<'a>| -> Vec<&'a str> {
            let mut out = Vec::new();
            let mut stack = vec![n];
            while let Some(x) = stack.pop() {
                if x.kind() == "identifier" {
                    out.push(f.text(x));
                }
                stack.extend(kids(x));
            }
            out
        };
        for n in f.nodes.iter().copied() {
            match n.kind() {
                "variable_declarator" => {
                    if let Some(init) = super::initializer(n) {
                        facts.push(Fact {
                            from: Some(init),
                            to: vec![f.text(field(n, "name")?)],
                            seeded: false,
                        });
                    }
                }
                "assignment_expression" => {
                    facts.push(Fact {
                        from: Some(field(n, "right")?),
                        to: names_in(field(n, "left")?),
                        seeded: false,
                    });
                }
                "invocation_expression" => {
                    let Some(args) = field(n, "arguments") else {
                        continue;
                    };
                    let function = field(n, "function")?;
                    let mut to = Vec::new();
                    // Receivers of propagators and of calls with side effects.
                    match function.kind() {
                        "member_access_expression" => {
                            to.extend(names_in(field(function, "expression")?))
                        }
                        "member_binding_expression" => {
                            if let Some(p) = n.parent()
                                && p.kind() == "conditional_access_expression"
                            {
                                to.extend(names_in(kids(p).next()?));
                            }
                        }
                        _ => {}
                    }
                    for a in kids(args) {
                        if a.child_count() > 1 {
                            to.extend(names_in(a));
                        }
                    }
                    let name = match function.kind() {
                        "identifier" => Some(function),
                        "generic_name" => kids(function).next(),
                        _ => field(function, "name").and_then(|m| {
                            if m.kind() == "generic_name" {
                                kids(m).next()
                            } else {
                                Some(m)
                            }
                        }),
                    };
                    if let Some(name) = name
                        && let Some(p) = functions.get(f.text(name))
                    {
                        to.extend(p.iter().copied());
                    }
                    facts.push(Fact {
                        from: Some(args),
                        to,
                        seeded: false,
                    });
                    // Data reaching a call reaches the parameters of its callbacks.
                    let mut callbacks = Vec::new();
                    for a in kids(args) {
                        if let Some(e) = kids(a).last()
                            && matches!(
                                strip(e).kind(),
                                "lambda_expression" | "anonymous_method_expression"
                            )
                        {
                            params(strip(e), &mut callbacks);
                        }
                    }
                    if !callbacks.is_empty() {
                        facts.push(Fact {
                            from: Some(n),
                            to: callbacks,
                            seeded: false,
                        });
                    }
                }
                "object_creation_expression" => {
                    if let Some(args) = field(n, "arguments") {
                        let ty = f.text(field(n, "type")?);
                        let ty = ty.rsplit('.').next().unwrap_or(ty);
                        let ty = ty.split('<').next().unwrap_or(ty);
                        let mut to = functions.get(ty).cloned().unwrap_or_default();
                        let mut callbacks = Vec::new();
                        for a in kids(args) {
                            if let Some(e) = kids(a).last()
                                && matches!(
                                    strip(e).kind(),
                                    "lambda_expression" | "anonymous_method_expression"
                                )
                            {
                                params(strip(e), &mut callbacks);
                            }
                        }
                        to.extend(callbacks);
                        facts.push(Fact {
                            from: Some(args),
                            to,
                            seeded: false,
                        });
                    }
                }
                "return_statement" | "arrow_expression_clause" | "yield_statement" => {
                    if let Some(e) = kids(n).next()
                        && let Some(owner) = ancestors(n).find(|a| {
                            matches!(
                                a.kind(),
                                "method_declaration"
                                    | "local_function_statement"
                                    | "property_declaration"
                                    | "lambda_expression"
                                    | "anonymous_method_expression"
                                    | "indexer_declaration"
                                    | "operator_declaration"
                                    | "conversion_operator_declaration"
                                    | "accessor_declaration"
                            )
                        })
                    {
                        let owner = if owner.kind() == "accessor_declaration" {
                            ancestors(owner).find(|a| {
                                matches!(a.kind(), "property_declaration" | "indexer_declaration")
                            })?
                        } else {
                            owner
                        };
                        let mut to = Vec::new();
                        if let Some(name) = field(owner, "name") {
                            to.push(f.text(name));
                        }
                        if owner.kind() == "indexer_declaration" {
                            to.push("this");
                        }
                        facts.push(Fact {
                            from: Some(e),
                            to,
                            seeded: false,
                        });
                    }
                }
                "property_declaration" => {
                    if let Some(v) = field(n, "value") {
                        facts.push(Fact {
                            from: Some(v),
                            to: vec![f.text(field(n, "name")?)],
                            seeded: false,
                        });
                    }
                }
                "foreach_statement" => {
                    facts.push(Fact {
                        from: Some(field(n, "right")?),
                        to: names_in(field(n, "left")?),
                        seeded: false,
                    });
                }
                "is_pattern_expression"
                | "declaration_expression"
                | "switch_expression"
                | "switch_statement"
                | "from_clause"
                | "join_clause"
                | "let_clause"
                | "query_continuation"
                | "tuple_expression"
                | "using_statement"
                | "catch_clause"
                | "is_expression" => {
                    facts.push(Fact {
                        from: Some(n),
                        to: names_in(n),
                        seeded: false,
                    });
                }
                _ => {}
            }
        }
        for s in seeds {
            flow.names.insert(s);
        }
        // Propagate: a fact fires when its source expression reads a source or a tainted name.
        let mut readers: std::collections::HashMap<&'a str, Vec<usize>> = Default::default();
        let mut queue: Vec<usize> = Vec::new();
        for (i, fact) in facts.iter_mut().enumerate() {
            let Some(from) = fact.from else { continue };
            if flow.has_source(from) {
                fact.seeded = true;
                queue.push(i);
                continue;
            }
            let mut stack = vec![from];
            while let Some(x) = stack.pop() {
                if x.kind() == "identifier" {
                    readers.entry(f.text(x)).or_default().push(i);
                }
                stack.extend(kids(x));
            }
        }
        let mut fired = vec![false; facts.len()];
        let mut pending: Vec<&'a str> = flow.names.iter().copied().collect();
        loop {
            if Instant::now() >= f.deadline {
                return None;
            }
            if let Some(i) = queue.pop() {
                if std::mem::replace(&mut fired[i], true) {
                    continue;
                }
                for t in &facts[i].to {
                    if flow.names.insert(t) {
                        pending.push(t);
                    }
                }
            } else if let Some(name) = pending.pop() {
                if let Some(rs) = readers.get(name) {
                    queue.extend(rs.iter().copied().filter(|i| !fired[*i]));
                }
            } else {
                break;
            }
        }
        Some(flow)
    }

    fn has_source(&self, n: Node) -> bool {
        let (start, end) = (n.start_byte(), n.end_byte());
        // A source inside `n`, or `n` inside a source.
        let i = self.sources.partition_point(|s| s.0 < start);
        self.sources.get(i).is_some_and(|s| s.0 < end) || i > 0 && self.reach[i - 1] >= end
    }

    fn tainted(&self, f: &File<'a>, n: Node<'a>) -> bool {
        if self.has_source(n) {
            return true;
        }
        if self.names.is_empty() {
            return false;
        }
        let mut stack = vec![n];
        while let Some(x) = stack.pop() {
            if x.kind() == "identifier" && self.names.contains(f.text(x)) {
                return true;
            }
            stack.extend(kids(x));
        }
        false
    }

    fn reaches(&self, f: &File<'a>, focus: Node<'a>) -> bool {
        self.tainted(f, focus)
    }
}

fn parameters<'a>(f: &File<'a>, function: Node<'a>, out: &mut Vec<&'a str>) {
    let mut stack = vec![function];
    while let Some(x) = stack.pop() {
        match x.kind() {
            "parameter" => {
                if let Some(name) = field(x, "name") {
                    out.push(f.text(name));
                }
            }
            "implicit_parameter" => out.push(f.text(x)),
            // A `params` array.
            "identifier" if x.parent().is_some_and(|p| p.kind() == "parameter_list") => {
                out.push(f.text(x))
            }
            _ => {}
        }
        if x == function || matches!(x.kind(), "parameter_list") {
            stack.extend(kids(x));
        }
    }
    if function.kind() == "lambda_expression"
        && let Some(p) = field(function, "parameters")
        && p.kind() == "identifier"
    {
        out.push(f.text(p));
    }
}

/// `a.b.c` made only of identifiers, without whitespace.
fn dotted(f: &File, n: Node) -> Option<String> {
    let n = strip(n);
    match n.kind() {
        "identifier" | "predefined_type" => Some(f.text(n).to_owned()),
        "member_access_expression" => {
            let (recv, name) = f.member(n)?;
            Some(format!("{}.{name}", dotted(f, recv)?))
        }
        _ => None,
    }
}

fn squash(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}
