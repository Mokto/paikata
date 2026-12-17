//! Intrafile taint analysis for the JavaScript and TypeScript taint policies in rules.yaml, with
//! Opengrep 2.1's results for them: field-sensitive variables, local function summaries, closures,
//! sanitizer ranges and import-scoped sinks.
use crate::scanners::providers::Match;
use std::{
    borrow::Cow,
    cell::{Cell, RefCell},
    collections::{BTreeSet, HashMap, HashSet},
    time::Instant,
};
use tree_sitter::Node;

/// Policy ids; the index of each is its taint bit.
pub(super) const RULES: [&str; 10] = [
    "node-command-injection",
    "node-code-injection",
    "node-sql-injection",
    "node-nosql-injection",
    "node-path-traversal",
    "node-ssrf",
    "node-open-redirect",
    "node-reflected-xss",
    "dom-xss",
    "node-regex-injection",
];

type Mask = u16;
const CMD: Mask = 1;
const CODE: Mask = 1 << 1;
const SQL: Mask = 1 << 2;
const NOSQL: Mask = 1 << 3;
const PATH: Mask = 1 << 4;
const SSRF: Mask = 1 << 5;
const REDIRECT: Mask = 1 << 6;
const XSS: Mask = 1 << 7;
const DOM: Mask = 1 << 8;
const REGEX: Mask = 1 << 9;
const REQUEST: Mask = ((1 << 10) - 1) & !DOM;

const MAX_WORK: usize = 5_000_000;
const MAX_DEPTH: usize = 1_500;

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
pub(super) const DECORATORS: &[&str] = &[
    "Body", "Query", "Param", "Params", "Headers", "Req", "Request",
];
const LOCATIONS: &[&str] = &[
    "location.hash",
    "location.search",
    "location.href",
    "window.location.hash",
    "window.location.search",
    "window.location.href",
    "document.location.hash",
    "document.location.search",
    "document.URL",
    "document.documentURI",
    "document.referrer",
    "window.name",
];
const COMMANDS: &[&str] = &[
    "exec",
    "execSync",
    "execFile",
    "execFileSync",
    "spawn",
    "spawnSync",
];
const VM: &[&str] = &[
    "runInContext",
    "runInNewContext",
    "runInThisContext",
    "compileFunction",
    "Script",
];
const FS: &[&str] = &[
    "readFile",
    "readFileSync",
    "writeFile",
    "writeFileSync",
    "appendFile",
    "appendFileSync",
    "createReadStream",
    "createWriteStream",
    "unlink",
    "unlinkSync",
    "rm",
    "rmSync",
    "rmdir",
    "rmdirSync",
    "readdir",
    "readdirSync",
    "open",
    "openSync",
    "copyFile",
    "copyFileSync",
    "rename",
    "renameSync",
    "mkdir",
    "mkdirSync",
    "stat",
    "statSync",
    "access",
    "accessSync",
    "outputFile",
    "remove",
    "copy",
    "move",
    "readJson",
    "writeJson",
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
const DATABASES: &[&str] = &[
    "database",
    "conn",
    "connection",
    "client",
    "pool",
    "sequelize",
    "knex",
    "manager",
    "entitymanager",
    "datasource",
    "queryrunner",
    "repository",
    "repo",
    "tx",
    "trx",
    "transaction",
    "sql",
    "mysql",
    "pg",
    "sqlite",
];
const COLLECTIONS: &[&str] = &[
    "coll",
    "collection",
    "model",
    "user",
    "users",
    "account",
    "accounts",
    "db",
];
// A single-argument call of these returns the receiver's taint only, not the argument's.
const RECEIVER_ONLY: &[&str] = &[
    "get",
    "find",
    "map",
    "filter",
    "forEach",
    "some",
    "every",
    "join",
    "at",
    "findIndex",
    "flatMap",
    "push",
    "unshift",
];
const CALLBACKS: &[&str] = &[
    "map",
    "filter",
    "forEach",
    "some",
    "every",
    "find",
    "findIndex",
    "flatMap",
];
const ESCAPED_REGEX: &str = r"/[.*+?^${}()|[\]\\]/g";

/// Whether a file can contain a source of any policy; files without one need no parse.
pub(super) fn relevant(src: &str) -> bool {
    [
        "req", "ctx", "context", "event", "evt", "@", "location", "document", "window", "message",
    ]
    .iter()
    .any(|w| src.contains(w))
}

pub(super) fn may_import_sink(src: &str) -> bool {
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

pub(super) fn source_member(receiver: &str, property: &str) -> bool {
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

fn member_sink(p: &str, receiver: Option<(&str, bool)>) -> bool {
    let recv = receiver.map(|(name, _)| name);
    let trimmed = recv.map(str::trim);
    RAW_SQL.contains(&p)
        || BUILDERS.contains(&p)
        || (FINDS.contains(&p) && recv.is_none_or(collection))
        || (matches!(p, "query" | "execute") && recv.is_none_or(database))
        || matches!(p, "redirect" | "insertAdjacentHTML")
        || (matches!(p, "html" | "append" | "prepend") && receiver.is_none_or(|(_, call)| call))
        || (matches!(p, "sendFile" | "download" | "send" | "write" | "end")
            && matches!(
                trimmed,
                None | Some("res" | "response" | "reply" | "document")
            ))
        || (matches!(p, "get" | "request")
            && matches!(trimmed, None | Some("http" | "https" | "undici")))
        || matches!(
            p,
            "exec" | "command" | "commandSync" | "literal" | "writeln"
        )
}

fn client(name: &str) -> bool {
    matches!(name, "axios" | "got" | "needle" | "superagent" | "request")
}

pub(super) fn sink_word(word: &str) -> bool {
    direct_sink(word)
        || client(word)
        || matches!(word, "innerHTML" | "outerHTML")
        || member_sink(word, None)
}

// Imported sinks are checked separately: a binding can give them an arbitrary local name.
pub(super) fn possible_sink(n: Node, src: &str) -> bool {
    let t = |n: Node| &src[n.byte_range()];
    let prop = |n: Node| n.child_by_field_name("property").map(t);
    match n.kind() {
        "assignment_expression" | "augmented_assignment_expression" => n
            .child_by_field_name("left")
            .is_some_and(|left| matches!(prop(unwrap(left)), Some("innerHTML" | "outerHTML"))),
        "new_expression" => n
            .child_by_field_name("constructor")
            .is_some_and(|f| matches!(t(callable(f)), "Function" | "RegExp")),
        "call_expression" => {
            let Some(f) = n.child_by_field_name("function").map(callable) else {
                return false;
            };
            if direct_sink(t(f)) {
                return true;
            }
            let Some(o) = f.child_by_field_name("object") else {
                return false;
            };
            let Some(p) = prop(f) else {
                return false;
            };
            let recv = t(callable(o));
            client(recv.trim())
                || member_sink(p, Some((recv, unwrap(o).kind() == "call_expression")))
        }
        _ => false,
    }
}

pub(super) fn possible_source(n: Node, src: &str) -> bool {
    match n.kind() {
        "decorator" => true,
        "member_expression" => source_access(n, src) != 0,
        "call_expression" => n
            .child_by_field_name("function")
            .is_some_and(|f| request_call(callable(f), src, 0)),
        _ => false,
    }
}

/// Sinks reached in a parsed file, or `None` when the file exceeds the analysis budget.
pub(super) fn analyze(root: Node, src: &str, deadline: Instant) -> Option<Vec<Match>> {
    let mut file = File {
        src,
        deadline,
        functions: HashMap::new(),
        reassigned: HashSet::new(),
        imports: Vec::new(),
        hits: RefCell::default(),
        quiet: Cell::new(0),
        memo: RefCell::default(),
        returns: RefCell::default(),
        locals: RefCell::default(),
        events: RefCell::default(),
        inside: Cell::new(0),
        cleaned: Cell::new(0),
        exited: Cell::new(false),
        fields: RefCell::default(),
        work: Cell::new(0),
        depth: Cell::new(0),
    };
    file.collect(root)?;
    file.eval(root, &mut Env::new());
    // `this` fields assigned in one method reach the others, in any order.
    if file.fields.borrow().values().any(|m| *m != 0) {
        file.memo.borrow_mut().clear();
        file.eval(root, &mut Env::new());
    }
    if file.work.get() > MAX_WORK {
        return None;
    }
    let hits = file.hits.into_inner();
    // A sink nested in another sink of the same policy is reported once, at the outer range.
    let mut out: Vec<Match> = hits
        .iter()
        .filter(|&&(bit, s0, e0, ..)| {
            !hits
                .iter()
                .any(|&(b, s1, e1, ..)| b == bit && s1 <= s0 && e0 <= e1 && (s1, e1) != (s0, e0))
        })
        .map(|&(bit, start, end, line, column)| Match {
            start,
            end,
            rule: RULES[bit.trailing_zeros() as usize],
            line,
            column,
        })
        .collect();
    out.sort();
    Some(out)
}

#[derive(Clone, Copy, Default)]
struct Slot {
    own: Mask,
    fields: Mask,
}

type Env = HashMap<String, Slot>;

struct Import {
    family: Mask,
    after: usize,
    scope: (usize, usize),
    /// Imported and local names of named imports.
    names: Vec<(String, String)>,
    object: Option<String>,
}

type Key = (usize, Vec<Mask>, Mask);

/// Where a function is defined, which decides the calls Opengrep resolves to it.
#[derive(Clone, Copy, PartialEq)]
enum Owner<'a> {
    /// A function declaration or a variable holding a function, in this block or program.
    Scope(Node<'a>),
    /// A class member; `method` is false for a field holding a function.
    Class { class: Node<'a>, method: bool },
    /// A method or function property of an object literal assigned to this variable.
    Object(&'a str),
}

#[derive(Clone, Copy)]
struct Def<'a> {
    function: Node<'a>,
    owner: Owner<'a>,
    variable: bool,
}

impl Def<'_> {
    /// Where the definition starts; of two definitions with one name, the later one wins.
    fn at(&self) -> usize {
        match self.function.parent() {
            Some(p) if p.kind() == "variable_declarator" || p.kind() == "ternary_expression" => {
                p.start_byte()
            }
            _ => self.function.start_byte(),
        }
    }
}
type Sink = (Mask, usize, usize, usize, usize);

struct File<'a> {
    src: &'a str,
    deadline: Instant,
    /// Function definitions by name.
    functions: HashMap<&'a str, Vec<Def<'a>>>,
    /// Variables assigned after their declaration, whose function value Opengrep follows by flow.
    reassigned: HashSet<&'a str>,
    imports: Vec<Import>,
    /// Policy bit, byte range, line and column of each sink reached.
    hits: RefCell<BTreeSet<Sink>>,
    quiet: Cell<Mask>,
    memo: RefCell<HashMap<Key, Option<Mask>>>,
    returns: RefCell<Vec<Mask>>,
    locals: RefCell<Vec<Option<BTreeSet<String>>>>,
    events: RefCell<Vec<&'a str>>,
    /// Taint of everything inside a source's range, such as a source call's arguments.
    inside: Cell<Mask>,
    /// Policies the node just evaluated sanitizes, which `inside` doesn't override.
    cleaned: Cell<Mask>,
    /// Whether the statements evaluated so far return or throw on every path.
    exited: Cell<bool>,
    fields: RefCell<HashMap<String, Mask>>,
    work: Cell<usize>,
    depth: Cell<usize>,
}

pub(super) fn unwrap(n: Node) -> Node {
    strip_wrappers(n, true)
}

fn callable(n: Node) -> Node {
    // Opengrep matches call targets through casts and grouping, but not a non-null assertion.
    strip_wrappers(n, false)
}

fn strip_wrappers(mut n: Node, non_null: bool) -> Node {
    loop {
        let i = match n.kind() {
            "type_assertion" => 1,
            "parenthesized_expression" | "as_expression" | "satisfies_expression" => 0,
            "non_null_expression" if non_null => 0,
            _ => break,
        };
        let Some(child) = n.named_child(i) else { break };
        n = child;
    }
    n
}

pub(super) fn named(n: Node) -> Vec<Node> {
    n.named_children(&mut n.walk())
        .filter(|c| c.kind() != "comment")
        .collect()
}

pub(super) fn args(call: Node) -> Vec<Node> {
    match call.child_by_field_name("arguments") {
        Some(a) if a.kind() == "template_string" => vec![a],
        Some(a) => named(a),
        None => vec![],
    }
}

fn compact(s: &str) -> Cow<'_, str> {
    if s.bytes()
        .any(|b| b.is_ascii_whitespace() || b == b'\x0b' || !b.is_ascii())
        && s.chars().any(char::is_whitespace)
    {
        return Cow::Owned(s.chars().filter(|c| !c.is_whitespace()).collect());
    }
    Cow::Borrowed(s)
}

fn word(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn last_segment(text: &str) -> Option<&str> {
    let seg = text.rsplit('.').next()?;
    (!text.contains('\n') && word(seg)).then_some(seg)
}

/// `(?i)^(.*\.)?(\w*db|database|...)$`
fn database(text: &str) -> bool {
    last_segment(text).is_some_and(|seg| {
        let seg = seg.to_ascii_lowercase();
        seg.ends_with("db") || DATABASES.contains(&seg.as_str())
    })
}

/// `^(.*\.)?([A-Z]\w*|(?i:\w*(coll|...|db)))$|^(.*\.)?db\.\w+$|^.*\.collection\(.*\)$`
fn collection(text: &str) -> bool {
    if text.contains('\n') {
        return false;
    }
    let capital_or_named = last_segment(text).is_some_and(|seg| {
        let lower = seg.to_ascii_lowercase();
        seg.starts_with(|c: char| c.is_ascii_uppercase())
            || COLLECTIONS.iter().any(|c| lower.ends_with(c))
    });
    let db_member = text
        .rsplit_once('.')
        .is_some_and(|(head, seg)| word(seg) && (head == "db" || head.ends_with(".db")));
    capital_or_named || db_member || (text.ends_with(')') && text.find(".collection(").is_some())
}

fn is_request(object: &str) -> bool {
    matches!(
        object,
        "req" | "request" | "ctx" | "ctx.request" | "context.request"
    )
}

fn source_access(n: Node, src: &str) -> Mask {
    let (Some(obj), Some(prop)) = (
        n.child_by_field_name("object"),
        n.child_by_field_name("property"),
    ) else {
        return 0;
    };
    let p = &src[prop.byte_range()];
    if matches!(
        p,
        "hash" | "search" | "href" | "URL" | "documentURI" | "referrer" | "name"
    ) && !optional(n)
        && LOCATIONS.contains(&compact(&src[n.byte_range()]).as_ref())
    {
        return DOM;
    }
    let request = REQUEST_FIELDS.contains(&p);
    let event = EVENT_FIELDS.contains(&p);
    if (request || event) && !optional(n) {
        let o = compact(&src[callable(obj).byte_range()]);
        if request && is_request(&o) || event && matches!(o.as_ref(), "event" | "evt") {
            return REQUEST;
        }
    }
    0
}

fn request_call(callee: Node, src: &str, nargs: usize) -> bool {
    callee.kind() == "member_expression"
        && callee.child_by_field_name("property").is_some_and(|p| {
            let p = &src[p.byte_range()];
            matches!(p, "get" | "header" | "param")
                || nargs == 0 && matches!(p, "json" | "text" | "formData")
        })
        && !optional(callee)
        && callee
            .child_by_field_name("object")
            .is_some_and(|o| is_request(&compact(&src[callable(o).byte_range()])))
}

/// A member access through `?.`, which no member pattern matches.
pub(super) fn optional(n: Node) -> bool {
    n.kind() == "member_expression"
        && n.children(&mut n.walk())
            .any(|c| c.kind() == "optional_chain")
}

fn is_function(n: Node) -> bool {
    matches!(
        n.kind(),
        "arrow_function" | "function_expression" | "function"
    )
}

impl<'a> File<'a> {
    fn t(&self, n: Node) -> &'a str {
        &self.src[n.byte_range()]
    }

    fn string(&self, n: Node) -> Option<&'a str> {
        let n = unwrap(n);
        (n.kind() == "string").then(|| self.t(n).get(1..self.t(n).len() - 1))?
    }

    fn object_has(&self, n: Node, key: &str, value: Option<&str>) -> bool {
        let n = unwrap(n);
        n.kind() == "object"
            && named(n).iter().any(|p| match p.kind() {
                "pair" => {
                    let k = p.child_by_field_name("key").map(|k| self.t(k));
                    k.is_some_and(|k| k.trim_matches(['"', '\'']) == key)
                        && value.is_none_or(|v| {
                            p.child_by_field_name("value")
                                .is_some_and(|x| self.t(unwrap(x)) == v)
                        })
                }
                "shorthand_property_identifier" => value.is_none() && self.t(*p) == key,
                _ => false,
            })
    }

    fn concatenated(&self, n: Node) -> bool {
        let found = match n.kind() {
            "binary_expression" => n
                .child_by_field_name("operator")
                .is_some_and(|o| self.t(o) == "+"),
            "template_string" => named(n).iter().any(|c| c.kind() == "template_substitution"),
            _ => false,
        };
        found || named(n).into_iter().any(|c| self.concatenated(c))
    }

    // "$LIT" + $X or `$LIT${$X}...`
    fn literal_prefixed(&self, n: Node) -> bool {
        let n = unwrap(n);
        match n.kind() {
            "binary_expression" => {
                n.child_by_field_name("operator")
                    .is_some_and(|o| self.t(o) == "+")
                    && n.child_by_field_name("left")
                        .is_some_and(|l| unwrap(l).kind() == "string")
            }
            "template_string" => {
                let kids = named(n);
                kids.first().is_some_and(|k| k.kind() == "string_fragment")
                    && kids.iter().any(|k| k.kind() == "template_substitution")
            }
            _ => false,
        }
    }

    fn collect(&mut self, root: Node<'a>) -> Option<()> {
        let mut stack = vec![root];
        while let Some(n) = stack.pop() {
            self.work.set(self.work.get() + 1);
            if self.work.get() > MAX_WORK
                || self.work.get().is_multiple_of(1024) && Instant::now() >= self.deadline
            {
                return None;
            }
            self.function_entry(n);
            let found = self.import(n);
            self.imports.extend(found);
            stack.extend(n.named_children(&mut n.walk()));
        }
        self.work.set(0);
        Some(())
    }

    fn function_entry(&mut self, n: Node<'a>) {
        let parent = |n: Node<'a>| {
            n.parent().map(|p| {
                if p.kind() == "export_statement" {
                    p.parent().unwrap_or(p)
                } else {
                    p
                }
            })
        };
        let class = |member: Node<'a>| {
            member
                .parent()
                .filter(|b| b.kind() == "class_body")
                .and_then(|b| b.parent())
        };
        let object = |member: Node<'a>| {
            member
                .parent()
                .filter(|o| o.kind() == "object")
                .and_then(|o| o.parent())
                .filter(|d| d.kind() == "variable_declarator")
                .and_then(|d| d.child_by_field_name("name"))
                .map(|x| self.t(x))
        };
        let mut found = Vec::new();
        let mut add = |name: &'a str, function: Node<'a>, owner: Owner<'a>, variable: bool| {
            found.push((
                name,
                Def {
                    function,
                    owner,
                    variable,
                },
            ));
        };
        let name = |field: &str| n.child_by_field_name(field).map(|x| self.t(x));
        match n.kind() {
            "function_declaration" | "generator_function_declaration" => {
                if let (Some(x), Some(scope)) = (name("name"), parent(n)) {
                    add(x, n, Owner::Scope(scope), false);
                }
            }
            "method_definition" | "public_field_definition" | "field_definition" | "pair" => {
                let value = if n.kind() == "method_definition" {
                    Some(n)
                } else {
                    n.child_by_field_name("value").filter(|v| is_function(*v))
                };
                let key = name("name")
                    .or_else(|| name("property"))
                    .or_else(|| name("key"));
                let (Some(x), Some(f)) = (key, value) else {
                    return;
                };
                if let Some(c) = class(n) {
                    let method = n.kind() == "method_definition";
                    add(x, f, Owner::Class { class: c, method }, false);
                } else if let Some(o) = object(n) {
                    add(x, f, Owner::Object(o), false);
                }
            }
            "variable_declarator" => {
                let (Some(x), Some(v)) = (
                    n.child_by_field_name("name")
                        .filter(|x| x.kind() == "identifier"),
                    n.child_by_field_name("value").map(unwrap),
                ) else {
                    return;
                };
                let Some(scope) = n.parent().and_then(parent) else {
                    return;
                };
                // Of a choice between functions, Opengrep calls the first.
                let v = if v.kind() == "ternary_expression" {
                    v.child_by_field_name("consequence").map_or(v, unwrap)
                } else {
                    v
                };
                if is_function(v) {
                    add(self.t(x), v, Owner::Scope(scope), true);
                }
            }
            "assignment_expression" => {
                if let Some(x) = n
                    .child_by_field_name("left")
                    .filter(|x| x.kind() == "identifier")
                {
                    self.reassigned.insert(self.t(x));
                }
            }
            _ => {}
        }
        for (name, def) in found {
            self.functions.entry(name).or_default().push(def);
        }
    }

    /// The functions Opengrep resolves a call to, or `None` when it doesn't resolve it.
    fn resolve(&self, call: Node<'a>, callee: Node<'a>) -> Option<Vec<Node<'a>>> {
        let callee = unwrap(callee);
        if is_function(callee) {
            return Some(vec![callee]);
        }
        let pick =
            |defs: Vec<&Def<'a>>| defs.iter().max_by_key(|d| d.at()).map(|d| vec![d.function]);
        match callee.kind() {
            "identifier" => {
                let name = self.t(callee);
                let defs = self.functions.get(name)?;
                let usable = |d: &&Def<'a>| !(d.variable && self.reassigned.contains(name));
                let mut at = call.parent();
                while let Some(p) = at {
                    if is_function(p)
                        || matches!(
                            p.kind(),
                            "function_declaration"
                                | "method_definition"
                                | "generator_function_declaration"
                        )
                    {
                        let params = p
                            .child_by_field_name("parameters")
                            .or_else(|| p.child_by_field_name("parameter"));
                        if params.is_some_and(|ps| {
                            let mut names = Env::new();
                            self.bind(ps, 0, &mut names);
                            names.contains_key(name)
                        }) {
                            return None;
                        }
                    }
                    let here: Vec<_> = defs
                        .iter()
                        .filter(|d| d.owner == Owner::Scope(p))
                        .filter(usable)
                        .collect();
                    if !here.is_empty() {
                        return pick(here);
                    }
                    at = p.parent();
                }
                pick(
                    defs.iter()
                        .filter(|d| matches!(d.owner, Owner::Scope(_)))
                        .filter(usable)
                        .collect(),
                )
            }
            "member_expression" => {
                let object = unwrap(callee.child_by_field_name("object")?);
                let prop = self.t(callee.child_by_field_name("property")?);
                let defs = self.functions.get(prop)?;
                let members = |class: Node<'a>| -> Vec<&Def<'a>> {
                    defs.iter()
                        .filter(|d| matches!(d.owner, Owner::Class { class: c, .. } if c == class))
                        .collect()
                };
                match object.kind() {
                    "this" => {
                        let mut at = call.parent();
                        while let Some(p) = at {
                            if matches!(
                                p.kind(),
                                "class_declaration" | "class" | "abstract_class_declaration"
                            ) {
                                let own = members(p);
                                if !own.is_empty() {
                                    return pick(own);
                                }
                                break;
                            }
                            at = p.parent();
                        }
                    }
                    "new_expression" => {
                        let c = object.child_by_field_name("constructor").map(|c| self.t(c));
                        let own: Vec<_> = defs
                            .iter()
                            .filter(|d| match d.owner {
                                Owner::Class { class, .. } => {
                                    class.child_by_field_name("name").map(|x| self.t(x)) == c
                                }
                                _ => false,
                            })
                            .collect();
                        if !own.is_empty() {
                            return pick(own);
                        }
                    }
                    "identifier" => {
                        let o = self.t(object);
                        let own: Vec<_> = defs
                            .iter()
                            .filter(|d| d.owner == Owner::Object(o))
                            .collect();
                        if !own.is_empty() {
                            return pick(own);
                        }
                    }
                    _ => {}
                }
                // Otherwise a method name resolves only when one class defines it.
                let methods: Vec<_> = defs
                    .iter()
                    .filter(|d| matches!(d.owner, Owner::Class { method: true, .. }))
                    .collect();
                (methods.len() == 1).then(|| vec![methods[0].function])
            }
            _ => None,
        }
    }

    fn module_family(module: &str) -> Mask {
        match module.strip_prefix("node:").unwrap_or(module) {
            "child_process" => CMD,
            "vm" => CODE,
            "fs" | "fs/promises" => PATH,
            _ if module == "fs-extra" => PATH,
            _ => 0,
        }
    }

    /// Imports and requires of the modules behind import-scoped sinks. A binding applies to the
    /// code after its statement in the same block.
    fn import(&self, n: Node<'a>) -> Vec<Import> {
        let mut out = vec![];
        let statement = |n: Node<'a>| {
            let scope = n.parent()?;
            Some((n.end_byte(), (scope.start_byte(), scope.end_byte())))
        };
        let mut add =
            |family, at: Option<(usize, (usize, usize))>, names: Vec<(String, String)>, object| {
                if let Some((after, scope)) = at.filter(|_| family != 0 || !names.is_empty()) {
                    out.push(Import {
                        family,
                        after,
                        scope,
                        names,
                        object,
                    });
                }
            };
        match n.kind() {
            "import_statement" => {
                let Some(module) = n.child_by_field_name("source").and_then(|s| self.string(s))
                else {
                    return out;
                };
                let family = Self::module_family(module);
                let Some(clause) = named(n).into_iter().find(|c| c.kind() == "import_clause")
                else {
                    return out;
                };
                for part in named(clause) {
                    match part.kind() {
                        "identifier" => {
                            add(family, statement(n), vec![], Some(self.t(part).into()))
                        }
                        "namespace_import" => {
                            let local = named(part).into_iter().find(|c| c.kind() == "identifier");
                            add(
                                family,
                                statement(n),
                                vec![],
                                local.map(|l| self.t(l).into()),
                            );
                        }
                        "named_imports" => {
                            let mut names = vec![];
                            for spec in named(part) {
                                if let Some(x) = spec.child_by_field_name("name") {
                                    let local = spec.child_by_field_name("alias").unwrap_or(x);
                                    names.push((self.t(x).to_owned(), self.t(local).to_owned()));
                                }
                            }
                            add(family, statement(n), names, None);
                        }
                        _ => {}
                    }
                }
            }
            "variable_declarator" | "assignment_expression" => {
                let (target, value) = if n.kind() == "variable_declarator" {
                    (
                        n.child_by_field_name("name"),
                        n.child_by_field_name("value"),
                    )
                } else {
                    (
                        n.child_by_field_name("left"),
                        n.child_by_field_name("right"),
                    )
                };
                let (Some(target), Some(value)) = (target, value) else {
                    return out;
                };
                let value = unwrap(value);
                if value.kind() != "call_expression"
                    || value
                        .child_by_field_name("function")
                        .is_none_or(|f| self.t(f) != "require")
                {
                    return out;
                }
                let a = args(value);
                let Some(module) = a
                    .first()
                    .filter(|_| a.len() == 1)
                    .and_then(|m| self.string(*m))
                else {
                    return out;
                };
                let family = Self::module_family(module);
                let mut stmt = n;
                while let Some(p) = stmt.parent() {
                    if matches!(
                        p.kind(),
                        "program" | "statement_block" | "switch_case" | "class_body"
                    ) {
                        break;
                    }
                    stmt = p;
                }
                match target.kind() {
                    "object_pattern" if n.kind() == "variable_declarator" => {
                        let mut names = vec![];
                        for p in named(target) {
                            match p.kind() {
                                "shorthand_property_identifier_pattern" => {
                                    names.push((self.t(p).to_owned(), self.t(p).to_owned()))
                                }
                                "pair_pattern" => {
                                    if let (Some(k), Some(v)) = (
                                        p.child_by_field_name("key"),
                                        p.child_by_field_name("value"),
                                    ) {
                                        names.push((self.t(k).to_owned(), self.t(v).to_owned()));
                                    }
                                }
                                _ => {}
                            }
                        }
                        add(family, statement(stmt), names, None);
                    }
                    "identifier" | "member_expression" => add(
                        family,
                        statement(stmt),
                        vec![],
                        Some(compact(self.t(target)).into_owned()),
                    ),
                    _ => {}
                }
            }
            _ => {}
        }
        out
    }

    /// Whether an import-scoped sink `$FN(...)` or `$M.$FN(...)` of a module family matches at a
    /// call, for a function name in `allowed`.
    fn imported(&self, family: Mask, call: Node, callee: Node, allowed: &[&str]) -> bool {
        let at = call.start_byte();
        let scoped = self.imports.iter().filter(|i| {
            i.family == family && at >= i.after && i.scope.0 <= at && call.end_byte() <= i.scope.1
        });
        match callee.kind() {
            "identifier" => {
                let f = self.t(callee);
                scoped.clone().any(|i| {
                    (i.object.is_some() && allowed.contains(&f))
                        || i.names.iter().any(|(imported, local)| {
                            (imported == f || local == f) && allowed.contains(&imported.as_str())
                        })
                })
            }
            "member_expression" => {
                let (Some(o), Some(p)) = (
                    callee.child_by_field_name("object"),
                    callee.child_by_field_name("property"),
                ) else {
                    return false;
                };
                let (o, f) = (compact(self.t(o)), self.t(p));
                scoped.clone().any(|i| {
                    (i.object.as_deref() == Some(o.as_ref()) && allowed.contains(&f))
                        || i.names.iter().any(|(imported, local)| {
                            (imported == f || local == f) && allowed.contains(&imported.as_str())
                        })
                })
            }
            _ => false,
        }
    }

    fn new_script(&self, call: Node) -> bool {
        let at = call.start_byte();
        self.imports.iter().any(|i| {
            i.family == CODE
                && at >= i.after
                && i.scope.0 <= at
                && call.end_byte() <= i.scope.1
                && i.names.iter().any(|(n, _)| VM.contains(&n.as_str()))
        })
    }

    /// The source taint of a member expression or of a member it reads a field of.
    fn source_chain(&self, mut n: Node) -> Mask {
        while n.kind() == "member_expression" {
            let m = self.source_member(n);
            if m != 0 {
                return m;
            }
            n = match n.child_by_field_name("object") {
                Some(o) => unwrap(o),
                None => break,
            };
        }
        0
    }

    fn source_member(&self, n: Node) -> Mask {
        if optional(n) {
            return 0;
        }
        let direct = source_access(n, self.src);
        if direct != 0 {
            return direct;
        }
        let (Some(obj), Some(prop)) = (
            n.child_by_field_name("object"),
            n.child_by_field_name("property"),
        ) else {
            return 0;
        };
        let p = self.t(prop);
        let obj = unwrap(obj);
        if p == "data" && obj.kind() == "identifier" && self.events.borrow().contains(&self.t(obj))
        {
            return DOM;
        }
        0
    }

    fn source_call(&self, callee: Node, nargs: usize) -> bool {
        request_call(callee, self.src, nargs)
    }

    /// Policies whose sanitizer matches a call or `new` expression.
    fn sanitizer(&self, callee: Node, a: &[Node], new: bool) -> Mask {
        let name = compact(self.t(callee));
        let prop = (callee.kind() == "member_expression")
            .then(|| callee.child_by_field_name("property").map(|p| self.t(p)))
            .flatten();
        if new {
            return if name == "ObjectId" { NOSQL } else { 0 };
        }
        let numeric = CMD | CODE | SQL | NOSQL | SSRF;
        let mut bits = match name.as_ref() {
            "parseInt" => numeric | PATH | XSS | DOM,
            "Number" => numeric | PATH | XSS | DOM,
            "parseFloat" => numeric,
            "Number.parseInt" | "Number.parseFloat" => CMD | CODE | SQL | SSRF,
            "String" | "Boolean" | "sanitize" | "mongoSanitize" | "ObjectId" => NOSQL,
            "path.basename" | "basename" => PATH,
            "escape" | "encodeURI" | "he.encode" | "he.escape" | "validator.escape" | "xss"
            | "filterXSS" | "JSON.stringify" => XSS,
            "escapeHtml" | "encodeURIComponent" | "DOMPurify.sanitize" | "sanitizeHtml" => {
                XSS | DOM
            }
            "escapeRegExp" | "escapeStringRegexp" | "_.escapeRegExp" | "lodash.escapeRegExp" => {
                REGEX
            }
            _ => 0,
        };
        match prop {
            Some("toString") if a.is_empty() => bits |= NOSQL,
            Some("parse" | "validate" | "validateSync" | "ObjectId") => bits |= NOSQL,
            Some("readFileSync" | "readFile") if !optional(callee) => bits |= XSS,
            Some("replace")
                if a.first()
                    .is_some_and(|r| r.kind() == "regex" && self.t(*r) == ESCAPED_REGEX) =>
            {
                bits |= REGEX
            }
            _ => {}
        }
        if callee.kind() == "identifier"
            && self.imports.iter().any(|i| {
                callee.start_byte() >= i.after
                    && i.scope.0 <= callee.start_byte()
                    && callee.end_byte() <= i.scope.1
                    && i.names.iter().any(|(imported, local)| {
                        matches!(imported.as_str(), "readFile" | "readFileSync") && local == &name
                    })
            })
        {
            bits |= XSS;
        }
        bits
    }

    fn hit(&self, bits: Mask, n: Node) {
        let p = n.start_position();
        let mut bits = bits & !self.quiet.get();
        if bits != 0 && self.hits.borrow().len() >= super::MAX_MATCHES {
            self.work.set(MAX_WORK + 1);
            return;
        }
        while bits != 0 {
            let bit = bits.isolate_lowest_one();
            bits &= !bit;
            self.hits.borrow_mut().insert((
                bit,
                n.start_byte(),
                n.end_byte(),
                p.row + 1,
                p.column + 1,
            ));
        }
    }

    fn sinks(&self, call: Node, callee: Node, a: &[Node], masks: &[Mask], new: bool) {
        if masks.iter().all(|&m| m == 0) {
            return;
        }
        let name = compact(self.t(callee));
        let member = callee.kind() == "member_expression" && !optional(callee);
        let obj = member
            .then(|| callee.child_by_field_name("object"))
            .flatten();
        let o = obj.map(|o| compact(self.t(callable(o))));
        let o = o.as_deref();
        let prop = member
            .then(|| callee.child_by_field_name("property").map(|p| self.t(p)))
            .flatten();
        let n = a.len();
        let reach = |bits: Mask, i: usize| {
            if let Some(m) = masks.get(i) {
                self.hit(bits & m, a[i]);
            }
        };
        if new {
            if n > 0 && name == "Function" {
                reach(CODE | DOM, n - 1);
            }
            if n > 0 && name == "RegExp" {
                reach(REGEX, 0);
            }
            if n > 0
                && (name == "Script" || (member && prop == Some("Script")))
                && self.new_script(call)
            {
                reach(CODE, 0);
            }
            return;
        }
        if n == 0 {
            return;
        }
        // Command injection
        if self.imported(CMD, call, callee, COMMANDS) {
            reach(CMD, 0);
        }
        if n >= 3
            && self.object_has(a[2], "shell", Some("true"))
            && self.imported(CMD, call, callee, &COMMANDS[2..])
        {
            reach(CMD, 1);
        }
        if matches!(
            name.as_ref(),
            "shell.exec"
                | "execa.command"
                | "execa.commandSync"
                | "execaCommand"
                | "execaCommandSync"
        ) {
            reach(CMD, 0);
        }
        // Code injection and DOM XSS through code
        match name.as_ref() {
            "eval" if n == 1 => reach(CODE | DOM, 0),
            "Function" => reach(CODE, n - 1),
            "setTimeout" => reach(CODE | DOM, 0),
            "setInterval" => reach(CODE, 0),
            _ => {}
        }
        if self.imported(CODE, call, callee, VM) {
            reach(CODE, 0);
        }
        // SQL injection
        if let (Some(obj), Some(p)) = (obj, prop) {
            if matches!(p, "query" | "execute") && database(self.t(callable(obj))) {
                reach(SQL, 0);
            }
            if RAW_SQL.contains(&p) {
                reach(SQL, 0);
            }
            if BUILDERS.contains(&p) && self.concatenated(unwrap(a[0])) {
                reach(SQL, 0);
            }
            if FINDS.contains(&p)
                && collection(self.t(callable(obj)))
                && !self.object_has(a[0], "where", None)
            {
                reach(NOSQL, 0);
            }
        }
        if n == 1 && matches!(name.as_ref(), "Sequelize.literal" | "sequelize.literal") {
            reach(SQL, 0);
        }
        // Path traversal
        if self.imported(PATH, call, callee, FS) {
            reach(PATH, 0);
        }
        if matches!(o, Some("res" | "response" | "reply")) {
            match prop {
                Some("sendFile") if n == 1 || (n == 2 && !self.object_has(a[1], "root", None)) => {
                    reach(PATH, 0)
                }
                Some("download") => reach(PATH, 0),
                _ => {}
            }
        }
        // SSRF
        let ssrf = matches!(
            name.as_ref(),
            "fetch"
                | "axios"
                | "got"
                | "request"
                | "http.get"
                | "http.request"
                | "https.get"
                | "https.request"
                | "undici.request"
        ) || matches!(
            o,
            Some("axios" | "got" | "needle" | "superagent" | "request")
        );
        if ssrf && !self.literal_prefixed(a[0]) {
            reach(SSRF, 0);
        }
        // Open redirect
        if prop == Some("redirect") {
            if n == 1 && !self.literal_prefixed(a[0]) {
                reach(REDIRECT, 0);
            }
            if n == 2 {
                reach(REDIRECT, 1);
            }
        }
        if matches!(
            name.as_ref(),
            "redirect" | "NextResponse.redirect" | "Response.redirect"
        ) {
            reach(REDIRECT, 0);
        }
        // Reflected XSS
        if matches!(o, Some("res" | "response")) {
            match prop {
                Some("send") if n == 1 && !matches!(unwrap(a[0]).kind(), "object" | "array") => {
                    reach(XSS, 0)
                }
                Some("write" | "end") => reach(XSS, 0),
                _ => {}
            }
        }
        // DOM XSS
        if n == 1 && matches!(name.as_ref(), "document.write" | "document.writeln") {
            reach(DOM, 0);
        }
        if n == 2 && prop == Some("insertAdjacentHTML") {
            reach(DOM, 1);
        }
        if n == 1
            && matches!(prop, Some("html" | "append" | "prepend"))
            && obj.is_some_and(|o| unwrap(o).kind() == "call_expression")
        {
            reach(DOM, 0);
        }
        // Regular expression injection
        if name == "RegExp" {
            reach(REGEX, 0);
        }
    }

    fn key(&self, n: Node) -> Option<String> {
        let n = unwrap(n);
        match n.kind() {
            "identifier"
            | "shorthand_property_identifier"
            | "shorthand_property_identifier_pattern" => Some(self.t(n).to_owned()),
            "this" => Some("this".into()),
            "member_expression" => {
                let o = self.key(n.child_by_field_name("object")?)?;
                let p = n.child_by_field_name("property")?;
                matches!(
                    p.kind(),
                    "property_identifier" | "private_property_identifier"
                )
                .then(|| format!("{o}.{}", self.t(p)))
            }
            _ => None,
        }
    }

    /// The taint a field read inherits from an expression: its own, not other fields'.
    fn inherited(&self, n: Node<'a>, env: &mut Env) -> Mask {
        let n = unwrap(n);
        let source = self.source_chain(n);
        if source != 0 {
            return source;
        }
        match self.key(n) {
            Some(k) => match env.get(&k) {
                Some(slot) => slot.own,
                None if n.kind() == "member_expression" => {
                    let o = n.child_by_field_name("object").unwrap();
                    self.inherited(o, env) | self.field(&k)
                }
                None => 0,
            },
            None => self.eval(n, env),
        }
    }

    fn field(&self, key: &str) -> Mask {
        if key.starts_with("this.") {
            self.fields.borrow().get(key).copied().unwrap_or(0)
        } else {
            0
        }
    }

    /// A variable or field read without evaluating sources, for callback receivers.
    fn stored(&self, n: Node, env: &Env) -> Mask {
        let Some(k) = self.key(n) else { return 0 };
        let mut prefix = k.as_str();
        if let Some(slot) = env.get(prefix) {
            return slot.own | slot.fields;
        }
        while let Some((head, _)) = prefix.rsplit_once('.') {
            prefix = head;
            if let Some(slot) = env.get(prefix) {
                return slot.own;
            }
        }
        0
    }

    fn inherited_key(env: &Env, key: &str) -> Mask {
        let mut prefix = key;
        while let Some((head, _)) = prefix.rsplit_once('.') {
            prefix = head;
            if let Some(slot) = env.get(prefix) {
                return slot.own;
            }
        }
        0
    }

    /// Assigns a variable or field: replaces its taint and its fields'.
    fn write(&self, env: &mut Env, key: String, mask: Mask) {
        let nested = format!("{key}.");
        if env.keys().any(|k| k.starts_with(&nested)) {
            env.retain(|k, _| !k.starts_with(&nested));
        }
        self.add_fields(env, &key, mask);
        env.insert(
            key.clone(),
            Slot {
                own: mask,
                fields: 0,
            },
        );
        self.record(&key, mask);
    }

    /// Adds taint to a variable or field, keeping what it had.
    fn add(&self, env: &mut Env, key: String, mask: Mask) {
        self.add_fields(env, &key, mask);
        let base = Self::inherited_key(env, &key);
        env.entry(key.clone())
            .or_insert(Slot {
                own: base,
                fields: 0,
            })
            .own |= mask;
        self.record(&key, mask);
    }

    fn add_fields(&self, env: &mut Env, key: &str, mask: Mask) {
        if mask == 0 {
            return;
        }
        let mut prefix = key;
        while let Some((head, _)) = prefix.rsplit_once('.') {
            prefix = head;
            let base = Self::inherited_key(env, prefix);
            env.entry(prefix.to_owned())
                .or_insert(Slot {
                    own: base,
                    fields: 0,
                })
                .fields |= mask;
        }
    }

    fn record(&self, key: &str, mask: Mask) {
        if mask != 0 && key.starts_with("this.") {
            *self.fields.borrow_mut().entry(key.to_owned()).or_insert(0) |= mask;
        }
    }

    fn bind(&self, pattern: Node, mask: Mask, env: &mut Env) {
        match pattern.kind() {
            "identifier"
            | "shorthand_property_identifier_pattern"
            | "member_expression"
            | "this" => {
                if let Some(k) = self.key(pattern) {
                    self.write(env, k, mask);
                }
            }
            "subscript_expression" => {
                if let Some(k) = pattern
                    .child_by_field_name("object")
                    .and_then(|o| self.key(o))
                {
                    self.add(env, k, mask);
                }
            }
            "pair_pattern" => {
                if let Some(v) = pattern.child_by_field_name("value") {
                    self.bind(v, mask, env)
                }
            }
            "assignment_pattern" | "object_assignment_pattern" => {
                if let Some(l) = pattern.child_by_field_name("left") {
                    self.bind(l, mask, env)
                }
            }
            _ => {
                for k in named(pattern) {
                    self.bind(k, mask, env);
                }
            }
        }
    }

    fn function(&self, n: Node<'a>, env: &mut Env, masks: Option<&[Mask]>, escape: bool) -> Mask {
        let mut inner = env.clone();
        let mut params = BTreeSet::new();
        if let Some(list) = n
            .child_by_field_name("parameters")
            .or_else(|| n.child_by_field_name("parameter"))
        {
            let list = if list.kind() == "identifier" {
                vec![list]
            } else {
                named(list)
            };
            for (i, p) in list.into_iter().enumerate() {
                let decorated = named(p).iter().any(|d| {
                    d.kind() == "decorator"
                        && named(*d).first().is_some_and(|e| {
                            let e = match e.kind() {
                                "call_expression" => e.child_by_field_name("function"),
                                _ => Some(*e),
                            };
                            e.is_some_and(|e| DECORATORS.contains(&self.t(e)))
                        })
                });
                let pattern = p.child_by_field_name("pattern").unwrap_or(p);
                let given = masks.map_or(0, |m| m.get(i).copied().unwrap_or(0));
                let mut names = Env::new();
                self.bind(pattern, 0, &mut names);
                for (k, _) in names {
                    params.insert(k.clone());
                    self.write(&mut inner, k, if decorated { REQUEST } else { given });
                }
            }
        }
        self.returns.borrow_mut().push(0);
        self.locals.borrow_mut().push(escape.then_some(params));
        let exited = self.exited.replace(false);
        let mut m = 0;
        if let Some(body) = n.child_by_field_name("body") {
            m = self.eval(body, &mut inner);
            if body.kind() == "statement_block" {
                m = 0;
            }
        }
        self.exited.set(exited);
        if let Some(locals) = self.locals.borrow_mut().pop().flatten() {
            for (k, slot) in inner {
                let root = k.split('.').next().unwrap_or(&k);
                if locals.contains(root) {
                    continue;
                }
                if let Some(outer) = env.get_mut(&k) {
                    outer.own |= slot.own;
                    outer.fields |= slot.fields;
                } else if slot.own != 0 && env.contains_key(root) {
                    self.add(env, k, slot.own);
                }
            }
        }
        m | self.returns.borrow_mut().pop().unwrap_or(0)
    }

    fn summary(&self, f: Node<'a>, masks: &[Mask]) -> Mask {
        let key = (f.id(), masks.to_vec(), self.quiet.get());
        if let Some(m) = self.memo.borrow().get(&key) {
            return m.unwrap_or_else(|| masks.iter().fold(0, |a, b| a | b));
        }
        self.memo.borrow_mut().insert(key.clone(), None);
        let m = self.function(f, &mut Env::new(), Some(masks), false);
        self.memo.borrow_mut().insert(key, Some(m));
        m
    }

    fn call(&self, n: Node<'a>, callee: Node<'a>, a: &[Node<'a>], env: &mut Env) -> Mask {
        let member = callee.kind() == "member_expression";
        let prop = member
            .then(|| callee.child_by_field_name("property").map(|p| self.t(p)))
            .flatten();
        let callback = prop.filter(|p| CALLBACKS.contains(p));
        let callback_receiver = callback.and_then(|_| callee.child_by_field_name("object"));
        let early = callback_receiver
            .filter(|o| self.key(*o).is_none())
            .map(|o| self.eval(o, env));
        let receiver =
            early.unwrap_or_else(|| callback_receiver.map_or(0, |o| self.stored(o, env)));
        let event = (member
            && prop == Some("addEventListener")
            && a.len() == 2
            && self.string(a[0]) == Some("message"))
        .then(|| {
            let f = a[1];
            let list = f
                .child_by_field_name("parameters")
                .or_else(|| f.child_by_field_name("parameter"))?;
            let params = if list.kind() == "identifier" {
                vec![list]
            } else {
                named(list)
            };
            let p = params
                .first()
                .filter(|_| params.len() == 1 && is_function(f))?;
            let p = p.child_by_field_name("pattern").unwrap_or(*p);
            (p.kind() == "identifier").then(|| self.t(p))
        })
        .flatten();
        let source = self.source_call(callee, a.len());
        let inside = self.inside.get();
        if source {
            self.inside.set(inside | REQUEST);
        }
        // A callback's writes reach the caller, and its result the result of a method call.
        let mut returned = 0;
        let mut masks = Vec::with_capacity(a.len());
        for (i, x) in a.iter().enumerate() {
            let m = if is_function(*x) && !(i == 1 && event.is_some()) {
                let param = if callback.is_some() { receiver } else { 0 };
                let r = self.function(*x, env, Some(&[param]), true);
                // A method's result carries the callback's own sources, not its captures.
                let own = if member && r != 0 {
                    let quiet = self.quiet.replace(Mask::MAX);
                    let own = self.function(*x, &mut Env::new(), Some(&[param]), false);
                    self.quiet.set(quiet);
                    own
                } else {
                    0
                };
                returned |= own;
                if callback.is_some() && a.len() == 1 {
                    own
                } else {
                    0
                }
            } else if i == 1 && event.is_some() {
                self.events.borrow_mut().push(event.unwrap());
                self.eval(*x, env);
                self.events.borrow_mut().pop();
                0
            } else {
                self.eval(*x, env)
            };
            masks.push(m);
        }
        self.inside.set(inside);
        let receiver_mask = match callee.kind() {
            "member_expression" => early.unwrap_or_else(|| {
                callee
                    .child_by_field_name("object")
                    .map_or(0, |o| self.eval(o, env))
            }),
            _ => self.eval(callee, env),
        };
        self.sinks(n, callee, a, &masks, false);
        if source {
            return REQUEST;
        }
        let name = compact(self.t(callee));
        if let Some(functions) = self.resolve(n, callee) {
            return functions
                .iter()
                .fold(0, |m, f| m | self.summary(*f, &masks));
        }
        if member {
            if matches!(prop, Some("push" | "unshift" | "add"))
                && masks.len() == 1
                && masks[0] != 0
                && let Some(k) = callee
                    .child_by_field_name("object")
                    .and_then(|o| self.key(o))
            {
                self.add(env, k, masks[0]);
            }
            // `m.set(key, value)` taints `m` with the value, except on `this`.
            if prop == Some("set")
                && masks.len() == 2
                && masks[1] != 0
                && let Some(k) = callee
                    .child_by_field_name("object")
                    .and_then(|o| self.key(o))
                    .filter(|k| k != "this" && !k.starts_with("this."))
            {
                self.add(env, k, masks[1]);
            }
            if prop.is_some_and(|p| RECEIVER_ONLY.contains(&p))
                && masks.len() == 1
                && !name.starts_with("this.")
            {
                return receiver_mask | returned;
            }
        } else if RECEIVER_ONLY.contains(&name.as_ref()) && masks.len() == 1 {
            return receiver_mask;
        }
        masks.iter().fold(receiver_mask | returned, |x, y| x | y)
    }

    fn children(&self, n: Node<'a>, env: &mut Env) -> Mask {
        let mut m = 0;
        for k in n.named_children(&mut n.walk()) {
            // Statements after a return or throw are unreachable.
            if self.exited.get() {
                break;
            }
            m |= self.eval(k, env);
        }
        m
    }

    /// Evaluates alternative paths from `env`; it becomes the join of those that don't exit.
    fn branches(&self, paths: &[Option<Node<'a>>], env: &mut Env) {
        let mut joined: Option<Env> = None;
        for path in paths {
            let mut e = env.clone();
            self.exited.set(false);
            if let Some(p) = path {
                self.eval(*p, &mut e);
            }
            if !self.exited.get() {
                match &mut joined {
                    Some(j) => merge(j, e),
                    None => joined = Some(e),
                }
            }
        }
        self.exited.set(joined.is_none());
        if let Some(j) = joined {
            *env = j;
        }
    }

    fn eval(&self, n: Node<'a>, env: &mut Env) -> Mask {
        let work = self.work.get() + 1;
        self.work.set(work);
        let depth = self.depth.get();
        if work > MAX_WORK
            || depth > MAX_DEPTH
            || work.is_multiple_of(1024) && Instant::now() >= self.deadline
        {
            self.work.set(MAX_WORK + 1);
            return 0;
        }
        self.depth.set(depth + 1);
        let m = self.step(n, env);
        self.depth.set(depth);
        m | (self.inside.get() & !self.cleaned.replace(0))
    }

    fn step(&self, n: Node<'a>, env: &mut Env) -> Mask {
        match n.kind() {
            "comment"
            | "string"
            | "number"
            | "regex"
            | "true"
            | "false"
            | "null"
            | "undefined"
            | "type_annotation"
            | "type_alias_declaration"
            | "interface_declaration"
            | "import_statement"
            | "type_arguments"
            | "string_fragment"
            | "property_identifier" => 0,
            "identifier" | "shorthand_property_identifier" | "this" => match env.get(self.t(n)) {
                Some(slot) => slot.own | slot.fields,
                None => 0,
            },
            "function_declaration" | "generator_function_declaration" | "method_definition" => {
                self.function(n, env, None, false);
                0
            }
            "function_expression" | "function" | "arrow_function" | "generator_function" => {
                self.function(n, env, None, false);
                0
            }
            "return_statement" => {
                let m = self.children(n, env);
                if let Some(top) = self.returns.borrow_mut().last_mut() {
                    *top |= m;
                }
                self.exited.set(true);
                0
            }
            "throw_statement" => {
                self.children(n, env);
                self.exited.set(true);
                0
            }
            "unary_expression" => {
                let m = self.children(n, env);
                let typeof_ = n
                    .child_by_field_name("operator")
                    .is_some_and(|o| self.t(o) == "typeof");
                if let Some(k) = typeof_
                    .then(|| n.child_by_field_name("argument").and_then(|a| self.key(a)))
                    .flatten()
                {
                    let slot = env.get(&k).copied();
                    let own = slot.map_or_else(|| Self::inherited_key(env, &k), |s| s.own);
                    let fields = slot.map_or(0, |s| s.fields);
                    env.insert(
                        k,
                        Slot {
                            own: own & !NOSQL,
                            fields: fields & !NOSQL,
                        },
                    );
                }
                if typeof_ { m & !NOSQL } else { m }
            }
            "ternary_expression" => {
                if let Some(c) = n.child_by_field_name("condition") {
                    self.eval(c, env);
                }
                let a = n
                    .child_by_field_name("consequence")
                    .map_or(0, |c| self.eval(c, env));
                a | n
                    .child_by_field_name("alternative")
                    .map_or(0, |c| self.eval(c, env))
            }
            "member_expression" => {
                let source = self.source_chain(n);
                if source != 0 {
                    return source;
                }
                if let Some(k) = self.key(n) {
                    if let Some(slot) = env.get(&k) {
                        return slot.own | slot.fields;
                    }
                    let o = n.child_by_field_name("object").unwrap();
                    return self.inherited(o, env) | self.field(&k);
                }
                n.child_by_field_name("object")
                    .map_or(0, |o| self.eval(o, env))
            }
            "subscript_expression" => {
                let i = n
                    .child_by_field_name("index")
                    .map_or(0, |i| self.eval(i, env));
                i | n
                    .child_by_field_name("object")
                    .map_or(0, |o| self.eval(o, env))
            }
            "call_expression" => {
                let Some(callee) = n.child_by_field_name("function").map(callable) else {
                    return self.children(n, env);
                };
                let args = args(n);
                let clean = self.sanitizer(callee, &args, false);
                let quiet = self.quiet.get();
                self.quiet.set(quiet | clean);
                let m = self.call(n, callee, &args, env);
                self.quiet.set(quiet);
                self.cleaned.set(clean);
                m & !clean
            }
            "new_expression" => {
                let Some(callee) = n.child_by_field_name("constructor").map(callable) else {
                    return self.children(n, env);
                };
                let a = args(n);
                let clean = self.sanitizer(callee, &a, true);
                let quiet = self.quiet.get();
                self.quiet.set(quiet | clean);
                let masks: Vec<Mask> = a
                    .iter()
                    .map(|x| {
                        if is_function(*x) {
                            self.function(*x, env, Some(&[0]), true);
                            0
                        } else {
                            self.eval(*x, env)
                        }
                    })
                    .collect();
                self.sinks(n, callee, &a, &masks, true);
                self.quiet.set(quiet);
                self.cleaned.set(clean);
                masks.iter().fold(0, |x, y| x | y) & !clean
            }
            "variable_declarator" => {
                let m = n
                    .child_by_field_name("value")
                    .map_or(0, |v| self.eval(v, env));
                if let Some(name) = n.child_by_field_name("name") {
                    if let Some(Some(locals)) = self.locals.borrow_mut().last_mut() {
                        if name.kind() == "identifier" {
                            locals.insert(self.t(name).to_owned());
                        } else {
                            let mut names = Env::new();
                            self.bind(name, 0, &mut names);
                            locals.extend(names.into_keys());
                        }
                    }
                    self.bind(name, m, env);
                }
                0
            }
            "assignment_expression" | "augmented_assignment_expression" => {
                let Some(right) = n.child_by_field_name("right") else {
                    return self.children(n, env);
                };
                let mut m = self.eval(right, env);
                let Some(left) = n.child_by_field_name("left") else {
                    return m;
                };
                let left = unwrap(left);
                // Opengrep reads `a += b` as `a = a + b`.
                if n.kind() == "augmented_assignment_expression" {
                    m |= self.eval(left, env);
                }
                if left.kind() == "member_expression"
                    && left
                        .child_by_field_name("property")
                        .is_some_and(|p| matches!(self.t(p), "innerHTML" | "outerHTML"))
                    && m & DOM != 0
                {
                    // Opengrep reads `a += b` as `a = a + b`, a value spanning the whole expression.
                    let value = if n.kind() == "assignment_expression" {
                        right
                    } else {
                        n
                    };
                    self.hit(DOM, value);
                }
                if n.kind() == "assignment_expression" {
                    self.bind(left, m, env);
                } else if let Some(k) = self.key(left) {
                    self.add(env, k, m);
                }
                m
            }
            "if_statement" => {
                if let Some(c) = n.child_by_field_name("condition") {
                    self.eval(c, env);
                }
                self.branches(
                    &[
                        n.child_by_field_name("consequence"),
                        n.child_by_field_name("alternative"),
                    ],
                    env,
                );
                0
            }
            "for_statement" | "for_in_statement" | "while_statement" | "do_statement" => {
                let mut a = env.clone();
                if n.kind() == "for_in_statement" {
                    let m = n
                        .child_by_field_name("right")
                        .map_or(0, |r| self.eval(r, &mut a));
                    if let Some(l) = n.child_by_field_name("left") {
                        self.bind(l, m, &mut a);
                    }
                    if let Some(b) = n.child_by_field_name("body") {
                        self.eval(b, &mut a);
                        self.exited.set(false);
                        self.eval(b, &mut a);
                    }
                } else {
                    self.children(n, &mut a);
                    self.exited.set(false);
                    self.children(n, &mut a);
                }
                // The body may not run, and a body that always exits leaves nothing behind.
                if !self.exited.replace(false) {
                    merge(env, a);
                }
                0
            }
            "try_statement" => {
                let handler = n.child_by_field_name("handler");
                let mut a = env.clone();
                self.exited.set(false);
                if let Some(body) = n.child_by_field_name("body") {
                    self.eval(body, &mut a);
                }
                let body_exits = self.exited.get();
                if let Some(h) = handler {
                    let mut paths = vec![Some(h)];
                    if !body_exits {
                        paths.push(None);
                    }
                    let mut b = env.clone();
                    self.branches(&paths, &mut b);
                    if !body_exits && !self.exited.get() {
                        merge(&mut b, a);
                    }
                    *env = b;
                } else {
                    self.exited.set(body_exits);
                    if !body_exits {
                        *env = a;
                    }
                }
                let exits = self.exited.replace(false);
                if let Some(f) = n.child_by_field_name("finalizer") {
                    self.eval(f, env);
                }
                self.exited.set(exits);
                0
            }
            "switch_statement" => {
                if let Some(v) = n.child_by_field_name("value") {
                    self.eval(v, env);
                }
                let cases: Vec<Node> = n.child_by_field_name("body").map(named).unwrap_or_default();
                let mut paths: Vec<Option<Node>> = cases.iter().map(|c| Some(*c)).collect();
                if !cases.iter().any(|c| c.kind() == "switch_default") {
                    paths.push(None);
                }
                self.branches(&paths, env);
                self.exited.set(false);
                0
            }
            _ => self.children(n, env),
        }
    }
}

/// Joins two branches: a variable is tainted if either branch taints it.
fn merge(a: &mut Env, b: Env) {
    let before = a.clone();
    for (k, v) in &mut *a {
        if !b.contains_key(k) {
            v.own |= File::inherited_key(&b, k);
        }
    }
    for (k, v) in b {
        let base = File::inherited_key(&before, &k);
        let slot = a.entry(k).or_insert(Slot {
            own: base,
            fields: 0,
        });
        slot.own |= v.own;
        slot.fields |= v.fields;
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    fn hits(src: &str) -> BTreeSet<(&'static str, usize)> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        assert!(!tree.root_node().has_error());
        let deadline = super::Instant::now() + std::time::Duration::from_secs(30);
        super::analyze(tree.root_node(), src, deadline)
            .unwrap()
            .into_iter()
            .map(|h| (h.rule.strip_prefix("node-").unwrap_or(h.rule), h.line))
            .collect()
    }

    // Each line's expectation is Opengrep 2.1's result for this file with rules.yaml.
    #[test]
    fn matches_opengrep_taint_semantics() {
        let src = r#"import { exec as run } from 'child_process';
import vm from 'vm';
const logs = [];
function show(res, x) { res.send(x); }
app.get('/a', (req, res) => {
  const t = req.query.a;
  run(t);
  exec(parseInt(t));
  res.send(escape(t) + t);
  escape(res.send(t));
  User.find({ where: t });
  User.find({ id: t });
  user?.update(t);
  db.query('x' + t);
  getDb().query(t);
  vm.runInNewContext(t);
  new vm.Script(t);
  show(res, t);
  const b = req.body;
  b.id = 'x';
  res.send(b.id);
  res.write(b.name);
  if (typeof t !== 'string') return;
  Orders.find(t);
  const found = list.find((l) => l === req.query.b);
  res.end(found);
  res.end(foo((l) => req.query.b));
  request.get('/fixed');
  logs.push(req.query.c);
});
const handlers = { b: (req, res) => { res.send(logs.join()); } };
window.addEventListener('message', (e) => { el.innerHTML = e.data; });
el.innerHTML = foo.location.hash;
"#;
        let expected = BTreeSet::from([
            ("command-injection", 7),
            ("reflected-xss", 4),
            ("reflected-xss", 9),
            ("nosql-injection", 12),
            ("sql-injection", 14),
            ("code-injection", 16),
            ("reflected-xss", 22),
            ("reflected-xss", 26),
            ("ssrf", 28),
            ("reflected-xss", 31),
            ("dom-xss", 32),
        ]);
        assert_eq!(hits(src), expected);
    }

    #[test]
    fn exits_and_lone_callbacks_follow_opengrep() {
        let src = r#"app.get('/a', (req, res) => {
  let t = 'x';
  if (a) {
    t = req.query.a;
    return;
  }
  res.send(t);
  let u = 'x';
  if (a) u = req.query.a; else return;
  res.send(u);
  const users = req.body.users;
  users.find((v) => v.id === 1);
  const w = req.query.w;
  accounts.find((v) => v.id === w);
  accounts.find((v) => v.id === req.query.w);
  let s = 'x';
  switch (k) {
    case 1:
      s = req.query.a;
      return;
  }
  res.send(s);
});
"#;
        let expected = BTreeSet::from([
            ("reflected-xss", 10),
            ("nosql-injection", 12),
            ("nosql-injection", 15),
        ]);
        assert_eq!(hits(src), expected);
    }

    #[test]
    fn decorated_parameters_are_sources() {
        let src = "import * as fs from 'fs';\nclass A {\n  a(@/* x */Body() name: string) {\n    return fs.readFileSync(name);\n  }\n  b(name: string) {\n    return fs.readFileSync(name);\n  }\n}\n";
        assert_eq!(hits(src), BTreeSet::from([("path-traversal", 4)]));
    }
}
