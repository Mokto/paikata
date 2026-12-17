use super::*;

// Bits 0..10 index TAINT. BUILT marks a runtime shell string without request data.
pub(super) const SQL: u16 = 1;
pub(super) const CMD: u16 = 2;
pub(super) const CODE: u16 = 4;
pub(super) const REFLECT: u16 = 8;
pub(super) const PATH: u16 = 16;
pub(super) const SSRF: u16 = 32;
pub(super) const REDIRECT: u16 = 64;
const XSS: u16 = 128;
const TEMPLATE: u16 = 256;
const DESER: u16 = 512;
pub(super) const REGEX: u16 = 1024;
pub(super) const BUILT: u16 = 2048;
pub(super) const ALL: u16 = BUILT - 1;
pub(super) const POSSIBLE: u16 = 4096;
pub(super) const TAINT: &[&str] = &[
    "ruby-sql-injection",
    "ruby-command-injection",
    "ruby-code-injection",
    "ruby-unsafe-reflection",
    "ruby-path-traversal",
    "ruby-ssrf",
    "ruby-open-redirect",
    "ruby-reflected-xss",
    "ruby-template-injection",
    "ruby-unsafe-deserialization",
    "ruby-regex-injection",
];

static SQL_TEXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)^(format\(|sprintf\(|)\s*("|<<[~-]?|%Q?[\[({|]).*(\b(select\b.*\bfrom|insert\s+into|update\s+\S+\s+set|delete\s+from|merge\s+into|where|order\s+by|group\s+by|having|values|like|and|or|asc|desc)\b|\bin\s*\(|[=<>])"#).unwrap()
});
static LOCAL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r##"^"/[^/\\"#]"##).unwrap());
static HOST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r##"^"https?://[^/"#]+/"##).unwrap());
fn unsafe_part(x: &Node<'_>) -> u16 {
    if literal(x).is_some()
        || structural::constant(x)
        || matches!(text(x), "table_name" | "quoted_table_name" | "primary_key")
    {
        return 0;
    }
    if let Some(c) = x.as_call_node() {
        let (obj, name) = (receiver(&c), string(c.name().as_slice()));
        if !obj.is_empty() && c.arguments().is_none() {
            match name {
                "to_i" | "to_f" | "id" | "size" | "length" | "count" | "table_name"
                | "quoted_table_name" | "primary_key" => return 0,
                "shellescape" | "shelljoin" | "pid" => return SQL,
                _ => {}
            }
        }
        match (obj, name) {
            ("", "Integer" | "Float" | "sanitize_sql_for_conditions")
            | (
                _,
                "quote" | "sanitize" | "quote_value" | "sanitize_sql" | "sanitize_sql_array"
                | "sanitize_sql_like",
            ) => return 0,
            (_, "quote_column_name" | "quote_table_name") if !obj.is_empty() => return 0,
            ("Shellwords", "escape" | "shellescape" | "join") => return SQL,
            _ => {}
        }
    }
    if matches!(text(x), "__FILE__" | "__dir__" | "$$" | "Rails.root") {
        SQL
    } else {
        SQL | BUILT
    }
}

impl<'a> Check<'a> {
    fn expanded(&self, n: &Node<'a>) -> &'a str {
        if let Some(i) = n.as_interpolated_string_node()
            && let Some(l) = i.opening_loc()
            && l.as_slice().starts_with(b"<<")
            && let Some(r) = i.closing_loc()
            && let Some(loc) = l.join(&r)
        {
            return string(loc.as_slice());
        }
        text(n)
    }

    pub(super) fn part(&self, x: &Node<'a>) -> u16 {
        if self.fixed(x) || x.as_x_string_node().is_some() {
            return 0;
        }
        if structural::constant(x) && self.assigned_constants.contains(text(x)) {
            return BUILT | POSSIBLE;
        }
        let mut v = unsafe_part(x);
        let s = self.scopes.last().unwrap();
        if s.constants.contains(text(x)) || text(x).lines().count() > 2 {
            v |= POSSIBLE
        }
        if s.escaped.contains(text(x)) {
            v &= !BUILT
        }
        v
    }

    pub(super) fn built(&self, n: &Node<'a>, parts: NodeList<'a>) -> u16 {
        let mut v = interpolations(parts).fold(0, |bits, x| bits | self.part(&x));
        if !SQL_TEXT.is_match(self.expanded(n)) {
            v &= !SQL;
        }
        v
    }
}
pub(super) fn sanitize_string(n: &Node<'_>, mut v: u16) -> u16 {
    if v & (SSRF | REDIRECT | XSS) != 0 {
        if LOCAL.is_match(text(n)) {
            v &= !(SSRF | REDIRECT | XSS);
        }
        if HOST.is_match(text(n)) {
            v &= !SSRF
        }
    }
    v
}

fn query_method(name: &str) -> bool {
    matches!(
        name,
        "where"
            | "rewhere"
            | "not"
            | "having"
            | "order"
            | "reorder"
            | "group"
            | "select"
            | "pluck"
            | "joins"
            | "left_joins"
            | "left_outer_joins"
            | "from"
            | "lock"
            | "find_by_sql"
            | "count_by_sql"
            | "find_by"
            | "find_by!"
            | "delete_all"
            | "update_all"
            | "destroy_all"
            | "delete_by"
            | "destroy_by"
            | "calculate"
            | "sum"
            | "average"
            | "minimum"
            | "maximum"
            | "optimizer_hints"
    )
}

fn numeric(c: &Call<'_>) -> bool {
    if c.obj.is_empty() {
        return matches!(c.name, "Integer" | "Float" | "BigDecimal");
    }
    c.name.ends_with('?')
        || matches!(c.name, "==" | "!=")
        || c.args.is_empty()
            && matches!(
                c.name,
                "to_i" | "to_f" | "to_r" | "to_d" | "size" | "length" | "count"
            )
}

fn sanitized(c: &Call<'_>, mut v: u16) -> u16 {
    let (obj, name) = (c.obj, c.name);
    if numeric(c)
        || name == "[]"
            && matches!(obj, "params" | ":params" | "params()")
            && matches!(
                c.first(),
                ":action"
                    | ":controller"
                    | r#""action""#
                    | r#""controller""#
                    | "'action'"
                    | "'controller'"
            )
    {
        return v & DESER;
    }
    match (obj, name) {
        (
            _,
            "sanitize_sql"
            | "sanitize_sql_array"
            | "sanitize_sql_like"
            | "sanitize_sql_for_conditions"
            | "sanitize_sql_for_order"
            | "quote"
            | "quote_value",
        ) => v &= !SQL,
        (
            _,
            "quote_string" | "quote_column_name" | "quote_table_name" | "escape_string" | "literal",
        ) if !obj.is_empty() => v &= !SQL,
        ("", "sanitize") => v &= !(SQL | XSS),
        (_, "sanitize") => v &= !SQL,
        ("Shellwords", "escape") => v &= !(CMD | BUILT | SQL),
        ("Shellwords", "shellescape" | "join") => v &= !(CMD | BUILT),
        (_, "shellescape" | "shelljoin") if !obj.is_empty() && c.args.is_empty() => {
            v &= !(CMD | BUILT)
        }
        ("File", "basename") | ("Tempfile", "new" | "create") => v &= !PATH,
        (_, "basename" | "tempfile") if !obj.is_empty() && c.args.is_empty() => v &= !PATH,
        (_, "path")
            if c.args.is_empty() && c.parent_method() == "[]" && obj.starts_with("params[") =>
        {
            v &= !PATH
        }
        ("", "url_from") => v &= !REDIRECT,
        ("", x) if x.ends_with("_url") || x.ends_with("_path") => v &= !REDIRECT,
        (_, "merge")
            if c.keyword("only_path").is_some_and(|x| text(&x) == "true")
                || c.keyword("host").is_some_and(|x| literal(&x).is_some()) =>
        {
            v &= !REDIRECT
        }
        (
            _,
            "find" | "find_by" | "find_by!" | "where" | "find_or_create_by" | "find_or_create_by!"
            | "create" | "create!" | "new",
        ) if !obj.is_empty() => v &= !REDIRECT,
        ("", "h" | "html_escape" | "strip_tags" | "json_escape" | "url_encode")
        | ("ERB::Util", "html_escape" | "h" | "url_encode")
        | ("Rack::Utils", "escape_html")
        | ("CGI", "escapeHTML") => v &= !XSS,
        (_, "to_json") if !obj.is_empty() && c.args.is_empty() => v &= !XSS,
        ("CGI", "escape") => v &= !(SQL | XSS),
        (_, "escape") if !obj.is_empty() => v &= !SQL,
        ("Regexp", "union") => v &= !REGEX,
        (_, x) if !obj.is_empty() && x.starts_with("find_by_") => v &= !REDIRECT,
        _ => {}
    }
    if obj == "Regexp" && matches!(name, "escape" | "quote") {
        v &= !REGEX
    }
    if c.parent_method() == "[]"
        && c.receiver
            .as_ref()
            .and_then(|r| r.as_call_node())
            .and_then(|r| r.receiver())
            .is_some_and(|r| method(&r) == "arel_table")
    {
        v &= !SQL
    }
    v
}

impl<'a> Check<'a> {
    pub(super) fn sink(&mut self, n: &Node<'a>, kind: u16, v: u16) {
        if let Some(h) = n.as_keyword_hash_node()
            && kind != SQL
            && h.elements()
                .first()
                .is_none_or(|a| a.as_assoc_splat_node().is_none())
        {
            return;
        }
        let mut v = v;
        if kind == SQL && v & SQL == 0 {
            for (parent, _) in self.stack.iter().rev() {
                if let Some(i) = parent.as_interpolated_string_node() {
                    v |= self.built(parent, i.parts()) & (SQL | POSSIBLE);
                }
                if let Some(c) = parent.as_call_node()
                    && matches!(c.name().as_slice(), b"%" | b"+" | b"format" | b"sprintf")
                    && SQL_TEXT.is_match(text(parent))
                {
                    v |= SQL
                }
                if boundary(parent) {
                    break;
                }
            }
        }
        self.scope().sinks |= kind;
        if v & kind != 0 || kind == CMD && v & BUILT != 0 {
            if v & POSSIBLE != 0 || self.unreachable {
                self.failed = true;
                return;
            }
            self.scope().hits |= kind;
            self.emit(&n.location(), TAINT[kind.trailing_zeros() as usize]);
        }
    }

    fn focus(&mut self, n: &Node<'a>, kind: u16) {
        self.sink(n, kind, self.bits(n))
    }

    fn sql(&mut self, c: &Call<'a>) {
        let (obj, name) = (c.obj, c.name);
        let first = &c.args[0];
        let direct = query_method(name);
        let many = matches!(name, "select" | "pluck" | "order" | "reorder" | "group");
        let keys = matches!(
            name,
            "where" | "rewhere" | "not" | "find_by" | "find_by!" | "exists?"
        );
        let finder = matches!(
            name,
            "find"
                | "all"
                | "first"
                | "last"
                | "count"
                | "sum"
                | "average"
                | "minimum"
                | "maximum"
                | "calculate"
                | "exists?"
                | "scoped"
                | "named_scope"
                | "scope"
                | "default_scope"
                | "with_scope"
                | "find_each"
                | "find_in_batches"
                | "paginate"
                | "update_all"
                | "delete_all"
                | "destroy_all"
                | "has_many"
                | "has_one"
                | "belongs_to"
                | "has_and_belongs_to_many"
        );
        if !obj.is_empty() && name.ends_with('?') {
            return;
        }
        if direct || keys || finder {
            let keyword = c.args.last().is_some_and(|x| {
                x.as_keyword_hash_node().is_some()
                    && pairs(x).any(|(k, _)| k.as_symbol_node().is_some())
            });
            for (i, x) in c.args.iter().enumerate() {
                if x.as_keyword_hash_node().is_some() {
                    if direct
                        && i == 0
                        && x.as_keyword_hash_node()
                            .unwrap()
                            .elements()
                            .first()
                            .is_some_and(|p| p.as_assoc_splat_node().is_some())
                    {
                        self.focus(x, SQL);
                    }
                    for (k, v) in pairs(x) {
                        if keys && k.as_symbol_node().is_none() {
                            self.focus(&k, SQL);
                        }
                        if many && k.as_symbol_node().is_none() && !keyword {
                            self.focus(x, SQL);
                        }
                        if finder
                            && matches!(
                                symbol(&k),
                                "conditions"
                                    | "order"
                                    | "select"
                                    | "group"
                                    | "having"
                                    | "joins"
                                    | "from"
                                    | "lock"
                            )
                        {
                            if let Some(arr) = v.as_array_node() {
                                if let Some(e) = arr.elements().first() {
                                    self.focus(&e, SQL)
                                }
                            } else if v.as_hash_node().is_none()
                                && !matches!(method(&v), "permit" | "slice")
                            {
                                self.focus(&v, SQL)
                            }
                        }
                    }
                } else if text(x).starts_with("%W")
                    && x.as_array_node().is_some()
                    && (many || i == 0 && direct)
                {
                    let b = self.bits(x);
                    self.sink(x, SQL, if b & BUILT != 0 { b | SQL } else { b });
                } else if let Some(arr) = x.as_array_node() {
                    if i == 0
                        && matches!(
                            name,
                            "where"
                                | "rewhere"
                                | "not"
                                | "having"
                                | "order"
                                | "find_by_sql"
                                | "count_by_sql"
                                | "exists?"
                                | "find_by"
                                | "delete_all"
                                | "update_all"
                                | "destroy_all"
                        )
                        && let Some(el) = arr.elements().first()
                    {
                        self.focus(&el, SQL)
                    }
                } else if !keyword
                    && (many || i == 0 && direct)
                    && x.as_hash_node().is_none()
                    && !matches!(method(x), "permit" | "slice")
                {
                    let mut v = self.bits(x);
                    if i == 0
                        && direct
                        && let Some(s) = x.as_interpolated_string_node()
                    {
                        for p in interpolations(s.parts()) {
                            v |= self.part(&p) & (SQL | POSSIBLE)
                        }
                    }
                    self.sink(x, SQL, v);
                }
            }
        }
        if matches!(
            (obj, name),
            ("Arel", "sql") | ("Arel::Nodes::SqlLiteral", "new") | ("Sequel", "lit")
        ) || matches!(
            name,
            "execute"
                | "exec_query"
                | "exec_update"
                | "exec_delete"
                | "exec_insert"
                | "select_all"
                | "select_one"
                | "select_rows"
                | "select_value"
                | "select_values"
                | "insert"
                | "update"
                | "delete"
                | "query"
                | "query_value"
                | "query_values"
        ) && (c.parent_method() == "connection" || self.scope().connections.contains(obj))
            || matches!(
                name,
                "exec"
                    | "exec_params"
                    | "async_exec"
                    | "query"
                    | "execute"
                    | "execute_batch"
                    | "prepare"
                    | "run"
                    | "fetch"
                    | "get_first_row"
                    | "get_first_value"
            ) && self.scope().databases.contains(obj)
        {
            self.focus(first, SQL)
        }
    }

    fn sinks(&mut self, c: &Call<'a>) {
        let (obj, name) = (c.obj, c.name);
        let args = &c.args;
        let Some(first) = args.first() else { return };
        let n = args.len();
        self.sql(c);
        if matches!(
            (obj, name),
            ("" | "Kernel", "system" | "spawn" | "open" | "exec")
                | ("Process", "spawn" | "exec")
                | ("PTY", "spawn")
                | (
                    "IO",
                    "popen" | "read" | "readlines" | "foreach" | "write" | "binread"
                )
                | ("Open3", _)
        ) {
            let env = first.as_hash_node().is_some()
                && matches!(
                    (obj, name),
                    ("", "system" | "spawn")
                        | ("Process", "spawn")
                        | ("IO", "popen")
                        | ("Open3", _)
                );
            if let Some(cmd) = args.get(env as usize) {
                let options = args
                    .last()
                    .is_some_and(|x| x.as_keyword_hash_node().is_some());
                let built = if env {
                    n == 2 && name == "system"
                } else if obj == "IO" {
                    name == "popen"
                } else {
                    n == 1 && name != "open"
                        || options
                            && (obj == "Open3" || name == "spawn" && matches!(obj, "" | "Process"))
                };
                if obj == "IO"
                    && name == "popen"
                    && let Some(el) = cmd.as_array_node().and_then(|a| a.elements().first())
                {
                    self.sink(&el, CMD, self.bits(&el) & CMD)
                }
                if cmd.as_hash_node().is_none()
                    && (cmd.as_array_node().is_none() || text(cmd).starts_with("%W"))
                {
                    self.sink(
                        cmd,
                        CMD,
                        self.bits(cmd)
                            & if built {
                                CMD | BUILT | POSSIBLE
                            } else {
                                CMD | POSSIBLE
                            },
                    )
                }
            }
        }
        match (obj, name) {
            (_, "eval" | "instance_eval" | "class_eval" | "module_eval")
            | ("RubyVM::InstructionSequence", "compile")
            | ("" | "Kernel", "load") => self.focus(first, CODE),
            ("", "require" | "require_relative") if n == 1 => self.focus(first, CODE),
            (_, "__send__" | "const_get") => self.focus(first, REFLECT),
            (_, "send" | "public_send") if obj.is_empty() || first.as_symbol_node().is_none() => {
                self.focus(first, REFLECT)
            }
            (_, "try" | "try!") if !obj.is_empty() => self.focus(first, REFLECT),
            (_, "method") if n == 1 => self.focus(first, REFLECT),
            (
                "File",
                "open" | "read" | "readlines" | "foreach" | "write" | "binread" | "binwrite"
                | "new" | "delete" | "unlink" | "rename" | "truncate" | "symlink" | "link"
                | "chmod" | "chown" | "readlink" | "copy_stream",
            )
            | ("FileUtils", _) => {
                for a in args {
                    self.focus(a, PATH)
                }
            }
            (
                "Dir",
                "glob" | "[]" | "entries" | "children" | "each_child" | "foreach" | "mkdir"
                | "rmdir" | "unlink" | "delete" | "chdir",
            )
            | ("", "send_file")
            | ("YAML", "load_file" | "parse_file" | "safe_load_file")
            | ("Psych" | "JSON", "load_file")
            | ("CSV", "read" | "foreach" | "open") => self.focus(first, PATH),
            ("", "render" | "render_to_string") => {
                if first.as_hash_node().is_none() && first.as_keyword_hash_node().is_none() {
                    self.focus(first, PATH)
                }
                for key in ["file", "template", "partial", "action", "inline", "text"] {
                    if name == "render_to_string" && matches!(key, "action" | "text") {
                        continue;
                    }
                    if let Some(v) = c.keyword(key) {
                        self.focus(
                            &v,
                            match key {
                                "inline" => TEMPLATE,
                                "text" => XSS,
                                _ => PATH,
                            },
                        )
                    }
                }
            }
            ("Net::HTTP", "get" | "get_response" | "post" | "post_form" | "new" | "start")
            | ("URI", "open")
            | ("HTTParty" | "Faraday" | "RestClient" | "Excon" | "HTTP" | "Typhoeus", _)
            | ("Typhoeus::Request", "new")
            | ("HTTPClient.new", _) => {
                if first.as_keyword_hash_node().is_none() {
                    self.focus(first, SSRF)
                }
                if obj == "Faraday"
                    && name == "new"
                    && let Some(v) = c.keyword("url")
                {
                    self.focus(&v, SSRF)
                }
            }
            ("RestClient::Request", "execute") => {
                if let Some(v) = c.keyword("url") {
                    self.focus(&v, SSRF)
                }
            }
            ("", "redirect" | "redirect_to" | "redirect_back_or_to") => {
                if matches!(method(first), "permit" | "slice") {
                    if name == "redirect_to"
                        && let Some(p) = first.as_call_node()
                        && let Some(r) = p.receiver()
                        && p.arguments().is_some_and(|l| {
                            l.arguments().iter().any(|a| {
                                matches!(
                                    literal(&a).unwrap_or_else(|| symbol(&a)),
                                    "host" | "domain" | "subdomain" | "protocol" | "port"
                                )
                            })
                        })
                    {
                        self.focus(&r, REDIRECT)
                    }
                } else if first.as_hash_node().is_none()
                    && first.as_keyword_hash_node().is_none()
                    && (name == "redirect"
                        || !c
                            .keyword("allow_other_host")
                            .is_some_and(|v| text(&v) == "false"))
                {
                    self.focus(first, REDIRECT)
                }
            }
            ("", "redirect_back") => {
                if let Some(v) = c.keyword("fallback_location") {
                    self.focus(&v, REDIRECT)
                }
            }
            (_, "safe_concat") if !obj.is_empty() && n == 1 => self.focus(first, XSS),
            ("", "raw") | ("ActiveSupport::SafeBuffer", "new") if n == 1 => self.focus(first, XSS),
            (_, "link_to")
                if n >= 2
                    && args[1].as_hash_node().is_none()
                    && args[1].as_keyword_hash_node().is_none() =>
            {
                self.focus(&args[1], XSS)
            }
            ("ERB" | "Erubi::Engine" | "Erubis::Eruby" | "Haml::Engine", "new") => {
                self.focus(first, TEMPLATE)
            }
            ("Marshal" | "JSON", "load" | "restore")
            | ("YAML" | "Psych", "load" | "unsafe_load" | "load_stream")
            | ("YAML", "load_documents")
            | ("CSV", "load")
            | ("Oj", "object_load") => self.focus(first, DESER),
            ("JSON", "parse")
                if c.keyword("create_additions")
                    .is_some_and(|n| text(&n) == "true") =>
            {
                self.focus(first, DESER)
            }
            ("Oj", "load")
                if !c.keyword("mode").is_some_and(|n| {
                    matches!(symbol(&n), "strict" | "compat" | "json" | "null" | "rails")
                }) =>
            {
                self.focus(first, DESER)
            }
            ("Regexp", "new" | "compile") => self.focus(first, REGEX),
            _ => {}
        }
    }

    pub(super) fn call(&mut self, c: &Call<'a>, mut v: u16) -> u16 {
        let (obj, name) = (c.obj, c.name);
        if matches!(name, "include?" | "member?" | "key?" | "has_key?" | "in?") {
            self.scope().guards = true;
        }
        if matches!(
            (obj, name),
            ("", "params")
                | (
                    "request" | "request()",
                    "params"
                        | "parameters"
                        | "query_parameters"
                        | "request_parameters"
                        | "path_parameters"
                        | "GET"
                        | "POST"
                        | "headers"
                        | "env"
                        | "cookies"
                        | "body"
                        | "raw_post"
                        | "query_string"
                        | "referer"
                        | "referrer"
                        | "user_agent"
                        | "fullpath"
                        | "original_fullpath"
                        | "path"
                        | "path_info"
                        | "origin"
                        | "authorization"
                )
                | ("cookies", "[]")
        ) {
            v |= ALL;
        }
        if let Some(r) = &c.receiver {
            if c.args.is_empty() {
                match name {
                    "html_safe" => self.focus(r, XSS),
                    "constantize" | "safe_constantize" => self.focus(r, REFLECT),
                    _ => {}
                }
            }
            if matches!(name, "open" | "read")
                && let Some(uri) = r.as_call_node()
                && matches!(
                    (receiver(&uri), string(uri.name().as_slice())),
                    ("", "URI") | ("URI", "parse")
                )
                && let Some(url) = arg(&uri)
            {
                self.focus(&url, SSRF)
            }
            if matches!(name, "<<" | "concat" | "[]=")
                && v != 0
                && r.as_local_variable_read_node().is_some()
            {
                let s = self.scope();
                *s.vars.entry(obj).or_default() |= v | POSSIBLE;
            }
        }
        if let ("Tilt::ERBTemplate" | "Slim::Template", "new") = (obj, name)
            && let Some(b) = c
                .block
                .as_ref()
                .and_then(|b| b.as_block_node())
                .and_then(|b| b.body())
                .and_then(|n| n.as_statements_node())
                .and_then(|l| l.body().last())
        {
            self.focus(&b, TEMPLATE)
        }
        if let Some(first) = c.args.first() {
            if matches!(name, "+" | "%") && c.receiver.as_ref().is_some_and(|r| self.fixed(r)) {
                let part = self.part(first);
                v |= part & POSSIBLE;
                if name == "+" {
                    v |= part & BUILT;
                }
                if SQL_TEXT.is_match(string(c.loc.as_slice())) {
                    v |= part & SQL;
                }
            }
            if obj.is_empty()
                && matches!(name, "format" | "sprintf")
                && literal(first).is_some()
                && SQL_TEXT.is_match(string(c.loc.as_slice()))
                && c.args[1..].iter().any(|a| unsafe_part(a) & SQL != 0)
            {
                v |= SQL;
            }
        }
        self.sinks(c);
        if name == "+" && c.receiver.as_ref().is_some_and(|r| literal(r).is_some()) {
            if LOCAL.is_match(string(c.loc.as_slice())) {
                v &= !(SSRF | REDIRECT | XSS);
            }
            if HOST.is_match(string(c.loc.as_slice())) {
                v &= !SSRF
            }
        }
        sanitized(c, v)
    }
}
