use super::super::finding;
use super::*;
use regex::Regex;
use std::sync::LazyLock;

static SQL_TEXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)^\s*(select\b.*\bfrom|insert\s+into|update\s+\S+\s+set|delete\s+from|merge\s+into|with\s|.*\b(where|order\s+by|and|or|values)\b)").unwrap()
});
static DATABASE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^(.*\.)?\w*(db|tx|conn|pool|database|sqlx|gorm|stmt|store|repo)(\.\w+\(.*\))*$",
    )
    .unwrap()
});
static NUMERIC: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([^%]|%%|%[-+# 0-9.]*[dtfegxXbo])*$").unwrap());
static MODE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^0[oO]?[0-7]?[0-7][0-7][2367]$").unwrap());
static SHELL_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(/usr)?(/bin/)?(ba|z|da|k)?sh$").unwrap());

pub(super) fn prefix(v: &mut Value, prefix: &str, format: bool) {
    if !v.fixed {
        v.flow |= SHELL;
        if SQL_TEXT.is_match(prefix) && !(format && NUMERIC.is_match(prefix)) {
            v.flow |= SQL;
        }
    }
    if prefix
        .strip_prefix("https://")
        .or_else(|| prefix.strip_prefix("http://"))
        .and_then(|s| s.split_once('/'))
        .is_some_and(|(host, _)| !host.is_empty() && !host.contains('%'))
    {
        v.flow &= !(HTTP | REDIRECT);
    } else if prefix.starts_with('/')
        && prefix
            .as_bytes()
            .get(1)
            .is_some_and(|b| !matches!(b, b'/' | b'\\' | b'%'))
    {
        v.flow &= !REDIRECT;
    }
}

// Opengrep spans the first and last expression tokens, not their grouping parentheses.
fn argument(n: Node, rule: &'static str) -> Match {
    let mut start = n;
    let mut end = n;
    while let Some(node) = match start.kind() {
        "parenthesized_expression" => children(start).next(),
        "binary_expression" => field(start, "left"),
        "selector_expression" | "index_expression" | "slice_expression" => field(start, "operand"),
        "call_expression" => field(start, "function"),
        _ => None,
    } {
        start = node;
    }
    while let Some(node) = match end.kind() {
        "parenthesized_expression" => children(end).next(),
        "binary_expression" => field(end, "right"),
        "unary_expression" => field(end, "operand"),
        _ => None,
    } {
        end = node;
    }
    Match {
        end: end.end_byte(),
        ..finding(start, rule)
    }
}

fn sniffs_html(prefix: &str) -> bool {
    prefix.trim_start().chars().next().is_none_or(|c| c == '<')
}

fn sniff_expression(check: &Check, mut n: Node, bytes: bool) -> bool {
    let src = check.src;
    if bytes {
        let Some(inner) = field(n, "operand")
            .filter(|_| field(n, "type").is_some_and(|ty| &src[ty.byte_range()] == "[]byte"))
        else {
            return true;
        };
        n = inner;
    }
    let first = if bytes
        && field(n, "function").is_some_and(|f| check.qualified(check.text(f)) == "fmt.Sprintf")
    {
        field(n, "arguments").and_then(|args| children(args).next())
    } else if field(n, "operator").is_some_and(|op| op.kind() == "+") {
        field(n, "left")
    } else {
        None
    };
    first.is_none_or(|prefix| {
        !matches!(
            prefix.kind(),
            "interpreted_string_literal" | "raw_string_literal"
        ) || sniffs_html(&src[prefix.start_byte() + 1..prefix.end_byte() - 1])
    })
}

pub(super) fn policy_receiver(alias: &str) -> bool {
    const PACKAGES: &str = "blowfish chi cors des echo exec fiber filepath fmt gin html http httprouter \
        httputil io ioutil json jwt md5 mux net os path pq rand rc4 sessions sha1 slices strconv \
        strings syscall tar template tls url uuid xml zip";
    PACKAGES.split_ascii_whitespace().any(|name| name == alias)
        || DATABASE.is_match(alias)
        || alias.to_ascii_lowercase().ends_with("client")
}

fn request(ty: &str) -> bool {
    matches!(
        ty,
        "*http.Request" | "*gin.Context" | "echo.Context" | "*fiber.Ctx" | "httprouter.Params"
    )
}

fn source(ty: &str, name: &str) -> bool {
    match ty {
        "*http.Request" => matches!(
            name,
            "FormValue"
                | "PostFormValue"
                | "FormFile"
                | "Cookie"
                | "Cookies"
                | "PathValue"
                | "Referer"
                | "UserAgent"
                | "MultipartReader"
                | "BasicAuth"
        ),
        "*gin.Context" => matches!(
            name,
            "Query"
                | "DefaultQuery"
                | "GetQuery"
                | "QueryArray"
                | "GetQueryArray"
                | "QueryMap"
                | "GetQueryMap"
                | "Param"
                | "PostForm"
                | "DefaultPostForm"
                | "GetPostForm"
                | "PostFormArray"
                | "GetPostFormArray"
                | "PostFormMap"
                | "GetPostFormMap"
                | "FormFile"
                | "MultipartForm"
                | "GetHeader"
                | "Cookie"
                | "GetRawData"
        ),
        "echo.Context" => matches!(
            name,
            "QueryParam"
                | "QueryParams"
                | "QueryString"
                | "Param"
                | "ParamValues"
                | "FormValue"
                | "FormParams"
                | "FormFile"
                | "MultipartForm"
                | "Cookie"
                | "Cookies"
                | "Request"
        ),
        "*fiber.Ctx" => matches!(
            name,
            "Query"
                | "Queries"
                | "Params"
                | "AllParams"
                | "FormValue"
                | "FormFile"
                | "MultipartForm"
                | "Get"
                | "GetReqHeaders"
                | "Cookies"
                | "Body"
                | "BodyRaw"
                | "OriginalURL"
                | "Hostname"
        ),
        "httprouter.Params" => name == "ByName",
        _ => false,
    }
}

fn binds(name: &str) -> bool {
    matches!(
        name,
        "Bind"
            | "BindJSON"
            | "BindQuery"
            | "BindUri"
            | "BindHeader"
            | "BindXML"
            | "BindYAML"
            | "BindWith"
            | "ShouldBind"
            | "ShouldBindJSON"
            | "ShouldBindQuery"
            | "ShouldBindUri"
            | "ShouldBindHeader"
            | "ShouldBindXML"
            | "ShouldBindYAML"
            | "ShouldBindWith"
            | "ShouldBindBodyWith"
            | "BodyParser"
            | "QueryParser"
            | "ParamsParser"
            | "ReqHeaderParser"
    )
}

fn random(name: &str) -> bool {
    matches!(
        name,
        "Int"
            | "Intn"
            | "IntN"
            | "Int31"
            | "Int31n"
            | "Int32"
            | "Int32N"
            | "Int63"
            | "Int63n"
            | "Int64"
            | "Int64N"
            | "Uint32"
            | "Uint64"
            | "Uint64N"
            | "N"
            | "Read"
            | "Perm"
            | "Shuffle"
            | "Float64"
            | "Float32"
    )
}

struct Call<'a, 'p> {
    path: &'p str,
    base: &'a str,
    name: &'a str,
    receiver: Value<'a>,
    args: Vec<(Node<'a>, Value<'a>)>,
    src: &'a str,
    external: bool,
}

impl<'a> Call<'a, '_> {
    fn arg(&self, i: usize) -> &'a str {
        self.args
            .get(i)
            .map_or("", |(n, _)| &self.src[n.byte_range()])
    }

    fn value(&self, i: usize) -> Value<'a> {
        self.args.get(i).map(|(_, v)| *v).unwrap_or_default()
    }

    fn literal(&self, i: usize) -> &'a str {
        self.value(i).literal.unwrap_or("")
    }
}

impl<'a> Check<'a> {
    pub(super) fn forwarder(&self, method: Node<'a>, name: &str) -> Option<Node<'a>> {
        let mut params = children(field(method, "parameters")?);
        let param = params.next()?;
        if params.next().is_some() || self.ty(field(param, "type")?) != "*http.Request" {
            return None;
        }
        let mut stmts = children(children(field(method, "body")?).next()?);
        let mut ret = stmts.next()?;
        if ret.kind() == "expression_statement" {
            ret = stmts.next()?;
        }
        if ret.kind() != "return_statement" || stmts.next().is_some() {
            return None;
        }
        let mut results = children(children(ret).next()?);
        let call = results.next()?;
        let fun = field(call, "function")?;
        let mut args = children(field(call, "arguments")?);
        (results.next().is_none()
            && field(fun, "operand")?.kind() == "selector_expression"
            && self.text(field(fun, "field")?) == name
            && self.text(args.next()?) == self.text(field(param, "name")?)
            && args.next().is_none())
        .then_some(method)
    }

    fn propagate(&mut self, to: &'a str, flow: u16) -> Option<()> {
        if flow != 0 {
            if !self.returns.is_empty() {
                return None;
            }
            for scope in self.scopes.iter_mut().rev() {
                if let Some(target) = scope.vars.get_mut(to) {
                    if !target.member.is_empty() {
                        return None;
                    }
                    target.flow |= flow;
                    return Some(());
                }
                if scope.writes.is_some() {
                    return None;
                }
            }
            return None;
        }
        Some(())
    }

    /// `(*T)(x)` and `(T)(x)` convert one value to a type declared elsewhere. Nothing but flow survives.
    fn conversion(&mut self, n: Node<'a>, fun: Node<'a>, depth: usize) -> Option<Value<'a>> {
        let mut inner = children(fun).next()?;
        if inner.kind() == "unary_expression" && field(inner, "operator")?.kind() == "*" {
            inner = field(inner, "operand")?;
        }
        let name = match inner.kind() {
            "identifier" => self.text(inner),
            "selector_expression" => self.text(field(inner, "operand")?),
            _ => return None,
        };
        if self.functions.contains_key(name)
            || self.scopes.iter().any(|s| s.vars.contains_key(name))
        {
            return None;
        }
        let mut args = children(field(n, "arguments")?);
        let arg = args.next()?;
        if args.next().is_some() {
            return None;
        }
        let value = self.visit(arg, depth)?;
        if !value.ty.is_empty()
            || !value.member.is_empty()
            || value.literal.is_some()
            || value.fixed
        {
            return None;
        }
        Some(Value::input(value.flow))
    }

    /// Whether a receiver expression can only be a type declared outside this file: a chain of
    /// selections and calls rooted at an imported package or a request, with no assertion or
    /// conversion that could name a local type.
    fn external(&self, mut n: Node<'a>) -> bool {
        loop {
            n = match n.kind() {
                "selector_expression" | "index_expression" => match field(n, "operand") {
                    Some(operand) => operand,
                    None => return false,
                },
                "call_expression" => match field(n, "function") {
                    Some(function) => function,
                    None => return false,
                },
                "parenthesized_expression" => match children(n).next() {
                    Some(inner) => inner,
                    None => return false,
                },
                "identifier" => {
                    let root = self.text(n);
                    return if self.scopes.iter().any(|s| s.vars.contains_key(root)) {
                        request(self.get(root).ty)
                    } else {
                        self.imports.contains(root)
                    };
                }
                _ => return false,
            };
        }
    }

    pub(super) fn call(&mut self, n: Node<'a>, depth: usize) -> Option<Value<'a>> {
        let fun = field(n, "function")?;
        let path = self.text(fun);
        if path == "(*string)"
            && !self.functions.contains_key("string")
            && !self.scopes.iter().any(|s| s.vars.contains_key("string"))
        {
            let mut args = children(field(n, "arguments")?);
            let value = self.visit(args.next()?, depth)?;
            return args.next().is_none().then_some(Value::input(value.flow));
        }
        if fun.kind() == "parenthesized_expression" {
            return self.conversion(n, fun, depth);
        }
        let mut external = false;
        let (base, name, receiver) = if fun.kind() == "selector_expression" {
            let obj = field(fun, "operand")?;
            let base = self.text(obj);
            let name = self.text(field(fun, "field")?);
            if path.strip_prefix(base)?.strip_prefix('.')? != name {
                return None;
            }
            external = self.external(obj);
            (self.package(base), name, self.visit(obj, depth)?)
        } else {
            ("", path, self.visit(fun, depth)?)
        };
        if !self.aliases.is_empty() && path.len() > 4096 {
            return None;
        }
        let qualified = self.qualified(path);
        let path = qualified.as_ref();
        let args = field(n, "arguments")?;
        let prev = self.jwt;
        self.jwt |= matches!(path, "jwt.Parse" | "jwt.ParseWithClaims");
        let mut values = Vec::new();
        let mut result = Value::input(receiver.flow);
        for arg in children(args) {
            if values.len() >= 256 {
                return None;
            }
            let v = self.visit(arg, depth)?;
            result.flow |= v.flow;
            values.push((ungroup(arg)?, v));
        }
        self.jwt = prev;
        let call = Call {
            path,
            base,
            name,
            receiver,
            args: values,
            src: self.src,
            external,
        };
        self.patterns(n, &call)?;
        // A direct deferred call is a syntactic match but not a sink in Opengrep's flow graph.
        if call.args.iter().any(|(_, v)| v.flow != 0) && n.parent()?.kind() != "defer_statement" {
            self.sinks(&call)?;
        }
        self.transfer(&call, result, depth)
    }

    fn transfer(
        &mut self,
        call: &Call<'a, '_>,
        mut result: Value<'a>,
        depth: usize,
    ) -> Option<Value<'a>> {
        let Call {
            path,
            base,
            name,
            receiver,
            ref args,
            ..
        } = *call;
        let ty = receiver.ty;
        let len = args.len();
        if let Some(decl) = self.functions.get(name).copied().filter(|_| !call.external) {
            // A method call on a typed receiver with no data flowing in or out gives the method nothing to do.
            let relevant = result.flow != 0
                || (!ty.is_empty() && (base.is_empty() || request(ty)))
                || args.iter().any(|(_, v)| request(v.ty));
            if !base.is_empty()
                && let Some(method) = decl
                && method.kind() == "method_declaration"
                && (relevant
                    || (!receiver.concrete.is_empty() && field(method, "result").is_some()))
                && (field(method, "result").is_none() || self.forwarder(method, name).is_none())
            {
                let param = children(field(method, "receiver")?).next()?;
                let concrete = if receiver.concrete.is_empty() {
                    ty.trim_start_matches('*')
                } else {
                    receiver.concrete
                };
                if receiver.flow != 0
                    || self.text(field(param, "type")?).trim_start_matches('*') != concrete
                {
                    return None;
                }
                if field(method, "result").is_none() {
                    return self.helper(method, args, depth);
                }
                // The SQL exclusion matches the written call path. It must not clear flow from a local method.
                if result.flow != 0 || len != 1 || self.helper(method, args, depth)?.flow != 0 {
                    return None;
                }
            }
            if base.is_empty()
                && let Some(decl) = decl
                && decl.kind() == "function_declaration"
            {
                let first = field(decl, "body")
                    .and_then(|b| children(b).next())
                    .and_then(|list| children(list).next());
                if relevant
                    || first.is_some_and(|s| {
                        s.kind() == "return_statement"
                            || s.kind() == "assignment_statement" && self.setter(decl).is_some()
                    })
                    || children(field(decl, "parameters")?)
                        .any(|p| field(p, "type").is_some_and(|t| request(self.ty(t))))
                {
                    return self.helper(decl, args, depth);
                }
            }
            if relevant
                && !(result.flow == 0
                    && !base.is_empty()
                    && len == 1
                    && decl.is_some_and(|d| d.kind() == "method_declaration"))
            {
                return None;
            }
        }
        if name == "Query" && source(ty, name) && DATABASE.is_match(base) {
            return None;
        }
        if source(ty, name) || matches!(path, "mux.Vars" | "chi.URLParam" | "chi.URLParamFromCtx") {
            result.flow |= REQUEST;
        }
        if matches!(ty, "*gin.Context" | "echo.Context" | "*fiber.Ctx")
            && binds(name)
            && let Some(dest) = call.arg(0).strip_prefix('&')
        {
            self.propagate(dest, REQUEST)?;
        }
        match path {
            "new" if len == 1 => result.ty = pointer(&self.qualified(call.arg(0))),
            "string" if len == 1 && call.value(0).literal.is_some() => result.fixed = true,
            "json.Unmarshal" | "xml.Unmarshal" => {
                if let Some(dest) = call.arg(1).strip_prefix('&') {
                    self.propagate(dest, call.value(0).flow & !REDIRECT)?;
                }
            }
            "json.NewDecoder" | "xml.NewDecoder" => result.ty = "decoder",
            "strconv.Atoi" | "strconv.ParseInt" | "strconv.ParseUint" | "strconv.ParseFloat"
            | "strconv.ParseBool" | "uuid.Parse" | "uuid.MustParse" => {
                result.flow &= TEMPLATE | ARCHIVE
            }
            "strconv.Itoa"
            | "strconv.FormatInt"
            | "strconv.FormatUint"
            | "strconv.FormatFloat"
            | "strconv.FormatBool"
            | "pq.QuoteIdentifier"
            | "pq.QuoteLiteral" => result.fixed = true,
            "html.EscapeString"
            | "template.HTMLEscapeString"
            | "template.JSEscapeString"
            | "url.PathEscape"
            | "url.QueryEscape"
            | "json.Marshal" => result.flow &= !HTML,
            "filepath.Base" | "path.Base" => result.flow &= !(PATH | ARCHIVE),
            "path.Join"
            | "filepath.Join"
            | "path.Abs"
            | "filepath.Abs"
            | "path.EvalSymlinks"
            | "filepath.EvalSymlinks"
            | "path.Clean"
            | "filepath.Clean" => {
                result.ty = "clean path";
                if name == "Clean"
                    && let Some((a, _)) = args.first()
                    && let Some(left) = field(*a, "left")
                    && field(*a, "operator")?.kind() == "+"
                {
                    let prefix = self.text(left);
                    if prefix == "\"/\""
                        || (base == "filepath"
                            && prefix
                                .strip_prefix("string(")
                                .and_then(|s| s.strip_suffix(')'))
                                .is_some_and(|s| self.qualified(s) == "os.PathSeparator"))
                    {
                        result.flow &= !PATH;
                    }
                    if base == "path" && prefix == "\"/\"" {
                        result.flow &= !REDIRECT;
                    }
                }
            }
            "fmt.Sprintf" => {
                let format = call.value(0);
                let folded = if format.fixed && format.literal.is_none() {
                    Some(self.folded(args.first()?.0)?)
                } else {
                    None
                };
                if let Some(s) = format.literal.or(folded.as_deref()) {
                    result.fixed = args.iter().skip(1).all(|(_, v)| v.fixed);
                    prefix(&mut result, s, true);
                    result.fixed |= NUMERIC.is_match(s);
                }
            }
            "strings.TrimLeft" | "strings.Trim" if call.literal(1) == "/" => {
                result.ty = "trim slash"
            }
            "strings.Join" if !call.value(0).fixed => result.flow |= SHELL,

            _ => (),
        }
        match name {
            "Decode" if ty == "decoder" => {
                if let Some(dest) = call.arg(0).strip_prefix('&') {
                    self.propagate(dest, receiver.flow & !REDIRECT)?;
                }
            }
            "WriteString"
                if len == 1
                    && !base.is_empty()
                    && ty != "http.ResponseWriter"
                    && !base.ends_with(".Writer") =>
            {
                self.propagate(base, call.value(0).flow & !REDIRECT)?
            }
            "Next" if len == 0 && !base.is_empty() => result.ty = "next result",

            _ => (),
        }
        Some(result)
    }

    fn patterns(&mut self, n: Node<'a>, call: &Call<'a, '_>) -> Option<()> {
        let Call {
            path,
            base,
            name,
            receiver,
            ..
        } = *call;
        let ty = receiver.ty;
        let len = call.args.len();
        match path {
            "http.ListenAndServe" | "http.ListenAndServeTLS" | "http.Serve" | "http.ServeTLS" => {
                self.report(n, "go-http-server-timeouts")
            }
            "md5.New" | "sha1.New" if len == 0 => self.report(n, "go-weak-hash"),
            "md5.Sum" | "sha1.Sum" => self.report(n, "go-weak-hash"),
            "des.NewCipher"
            | "des.NewTripleDESCipher"
            | "rc4.NewCipher"
            | "blowfish.NewCipher"
            | "blowfish.NewSaltedCipher" => self.report(n, "go-weak-cipher"),
            "gin.SetMode"
                if len == 1
                    && (self.qualified(call.arg(0)) == "gin.DebugMode"
                        || call.literal(0) == "debug") =>
            {
                self.report(n, "go-gin-debug-mode")
            }
            "gin.SetMode"
                if call
                    .args
                    .first()
                    .is_some_and(|(x, _)| x.kind() == "binary_expression") =>
            {
                return None;
            }
            _ => (),
        }

        match name {
            "SetCookie"
                if ty == "*gin.Context"
                    && len == 7
                    && (call.arg(5) == "false" || call.arg(6) == "false") =>
            {
                self.report(n, "go-cookie-insecure")
            }
            "SetCookie"
                if ty == "*gin.Context"
                    && len == 7
                    && (call.arg(5) != "true" || call.arg(6) != "true") =>
            {
                return None;
            }
            "Chmod"
                if !base.is_empty()
                    && (len == 1 || base == "os" && len == 2)
                    && MODE.is_match(call.arg(len - 1)) =>
            {
                self.report(n, "go-world-writable-permissions")
            }
            "SignedString"
                if !base.is_empty() && len == 1 && call.value(0).ty == "literal bytes" =>
            {
                self.report(n, "go-hardcoded-jwt-secret")
            }
            "Execute" | "ExecuteTemplate"
                if !base.is_empty()
                    && self.text_template
                    && (call.value(0).ty == "http.ResponseWriter"
                        || name == "Execute"
                            && (call
                                .arg(0)
                                .strip_suffix(".Writer")
                                .is_some_and(|s| self.get(s).ty == "*gin.Context")
                                || call
                                    .arg(0)
                                    .trim_end_matches(".Writer")
                                    .strip_suffix(".Response()")
                                    .is_some_and(|s| self.get(s).ty == "echo.Context"))) =>
            {
                self.report(n, "go-text-template-html")
            }
            _ if self.random && self.secret && base == "rand" && random(name) => {
                if self.crypto_random {
                    return None;
                }
                self.report(n, "go-math-rand-secret")
            }
            _ => (),
        }
        if name == "Set"
            && len == 2
            && let Some(writer) = base.strip_suffix(".Header()")
        {
            let scope = self.scopes.last_mut()?;
            match call.literal(0) {
                "Content-Type" => {
                    scope.content.insert(
                        writer,
                        call.literal(1).to_ascii_lowercase().contains("text/html"),
                    );
                }
                "Access-Control-Allow-Credentials" if call.literal(1) == "true" => {
                    scope.credentials.insert(writer);
                    for origin in scope.origins.remove(writer).unwrap_or_default() {
                        self.report(origin, "go-cors-any-origin-credentials");
                    }
                }
                "Access-Control-Allow-Origin"
                    if call.arg(1).ends_with(".Header.Get(\"Origin\")") =>
                {
                    if scope.credentials.contains(writer) {
                        self.report(n, "go-cors-any-origin-credentials");
                    } else {
                        scope.origins.entry(writer).or_default().push(n);
                    }
                }
                _ => (),
            }
        }

        Some(())
    }

    fn sinks(&mut self, call: &Call<'a, '_>) -> Option<()> {
        let Call {
            path,
            base,
            name,
            receiver,
            ref args,
            ..
        } = *call;
        let ty = receiver.ty;
        let len = args.len();
        let writer = match path {
            "fmt.Fprintf" | "fmt.Fprint" | "fmt.Fprintln" | "io.WriteString"
                if call.value(0).ty == "http.ResponseWriter" =>
            {
                Some((call.arg(0), 1))
            }
            _ if name == "Write" && ty == "http.ResponseWriter"
                || matches!(name, "Write" | "WriteString")
                    && base
                        .strip_suffix(".Writer")
                        .is_some_and(|s| self.get(s).ty == "*gin.Context") =>
            {
                Some((base, 0))
            }
            _ => None,
        };
        let sniff = match path {
            "fmt.Fprintf" => sniffs_html(call.literal(1)),
            "io.WriteString" => args
                .get(1)
                .is_none_or(|(a, _)| sniff_expression(self, *a, false)),
            _ if name == "Write" => args
                .first()
                .is_none_or(|(a, _)| sniff_expression(self, *a, true)),
            _ => true,
        };

        let mut uncertain = false;
        let mut sink = |i: usize, mask: u16, rule| {
            let flow = call.value(i).flow;
            if flow & FOLDED != 0
                && (mask & (SHELL | REDIRECT | HTTP) != 0 || mask == SQL && flow & SQL == 0)
            {
                uncertain = true;
            }
            if let Some((a, v)) = args.get(i)
                && v.flow & mask != 0
            {
                self.matches.push(argument(*a, rule));
            }
        };
        let query = match name {
            "Query" | "Exec" | "QueryRow" | "Queryx" | "QueryRowx" | "MustExec" | "NamedExec"
            | "NamedQuery" | "Raw" => Some(0),
            "Prepare" | "Order" | "Group" if len == 1 => Some(0),
            "Where" | "Having" | "Not" | "Or"
                if !call.arg(0).starts_with('&')
                    && args.first()?.0.kind() != "composite_literal" =>
            {
                Some(0)
            }
            "QueryContext" | "QueryRowContext" | "ExecContext" | "Select" | "Get" => Some(1),
            "PrepareContext" if len == 2 => Some(1),
            "SelectContext" | "GetContext" => Some(2),
            _ => None,
        };
        if let Some(i) = query
            && DATABASE.is_match(base)
        {
            sink(i, SQL, "go-sql-injection");
            if matches!(name, "Query" | "QueryRow" | "Exec")
                && (call.arg(0).eq_ignore_ascii_case("ctx")
                    || call.arg(0).ends_with(".Context()")
                    || call.arg(0).starts_with("context."))
            {
                sink(1, SQL, "go-sql-injection");
            }
        }
        if matches!(
            path,
            "exec.Command" | "exec.CommandContext" | "syscall.Exec" | "os.StartProcess"
        ) {
            let start = usize::from(name == "CommandContext");
            let shell = base == "exec"
                && (SHELL_NAME.is_match(call.literal(start)) && call.literal(start + 1) == "-c"
                    || name == "Command"
                        && matches!(
                            call.literal(0).to_ascii_lowercase().as_str(),
                            "cmd" | "cmd.exe"
                        )
                        && call.literal(1) == "/C");
            for i in start..len {
                sink(
                    i,
                    if shell && i == start + 2 {
                        SHELL | COMMAND
                    } else {
                        COMMAND
                    },
                    "go-command-injection",
                );
            }
        }
        let file = match path {
            "os.Open" | "os.OpenFile" | "os.ReadFile" | "os.WriteFile" | "os.Create"
            | "os.Remove" | "os.RemoveAll" | "os.Mkdir" | "os.MkdirAll" | "os.ReadDir"
            | "os.Rename" | "ioutil.ReadFile" | "ioutil.WriteFile" | "ioutil.ReadDir" => Some(0),
            "http.ServeFile" => Some(2),
            _ => match (ty, name) {
                ("*gin.Context", "File" | "FileAttachment")
                | ("echo.Context", "File" | "Attachment")
                | ("*fiber.Ctx", "SendFile" | "Download") => Some(0),
                _ => None,
            },
        };
        if let Some(i) = file {
            sink(i, PATH, "go-path-traversal");
        }
        if path == "os.Rename" {
            sink(1, PATH, "go-path-traversal");
        }
        if !self.scopes.iter().any(|s| s.guarded_archive) {
            if matches!(
                path,
                "os.Create"
                    | "os.OpenFile"
                    | "os.WriteFile"
                    | "os.Mkdir"
                    | "os.MkdirAll"
                    | "os.Symlink"
            ) {
                sink(0, ARCHIVE, "go-archive-path-traversal");
            }
            if matches!(path, "os.Symlink" | "os.Link") {
                sink(1, ARCHIVE, "go-archive-path-traversal");
            }
        }
        match path {
            "http.Get" | "http.Head" | "http.Post" | "http.PostForm" => sink(0, HTTP, "go-ssrf"),
            "http.NewRequest" | "net.Dial" | "net.DialTimeout" => sink(1, HTTP, "go-ssrf"),
            "http.NewRequestWithContext" => sink(2, HTTP, "go-ssrf"),
            "httputil.NewSingleHostReverseProxy" => sink(0, HTTP, "go-ssrf"),
            "http.Redirect" => sink(2, REDIRECT, "go-open-redirect"),
            "template.HTML" | "template.HTMLAttr" | "template.JS" | "template.URL"
            | "template.CSS" | "template.Srcset" => sink(0, HTML, "go-reflected-xss"),
            _ => match name {
                "Get" | "Head" | "Post" | "PostForm"
                    if base.to_ascii_lowercase().ends_with("client") =>
                {
                    sink(0, HTTP, "go-ssrf")
                }
                "Redirect" if matches!(ty, "*gin.Context" | "echo.Context") => {
                    sink(1, REDIRECT, "go-open-redirect")
                }
                "Redirect" if ty == "*fiber.Ctx" => sink(0, REDIRECT, "go-open-redirect"),
                "Set" if base.ends_with(".Header()") && call.literal(0) == "Location" => {
                    sink(1, REDIRECT, "go-open-redirect")
                }
                "Data"
                    if ty == "*gin.Context"
                        && call.literal(1).to_ascii_lowercase().contains("text/html") =>
                {
                    sink(2, HTML, "go-reflected-xss")
                }
                "HTML" | "HTMLBlob" if ty == "echo.Context" => sink(1, HTML, "go-reflected-xss"),
                "Parse" if ty == "*template.Template" || path.starts_with("template.New(") => {
                    sink(0, TEMPLATE, "go-template-injection")
                }
                _ => (),
            },
        }
        if let Some((w, start)) = writer {
            let html = self
                .scopes
                .iter()
                .rev()
                .find_map(|s| s.content.get(w))
                .copied();
            if html.unwrap_or(sniff) {
                for i in start..len {
                    sink(i, HTML, "go-reflected-xss");
                }
            }
        }

        (!uncertain).then_some(())
    }
}
