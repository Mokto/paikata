use super::super::{
    CODE, COMMAND, Match, PATH, REDIRECT, RESPONSE, SQL, SSRF, TEMPLATE, policy, request_field,
};
use super::{Class, Function, Module, Origin, Parameter, Step};
use ruff_python_ast::{
    CmpOp, Expr, ExprCall, ModModule, Operator, Stmt, StmtFunctionDef, UnaryOp, token::TokenKind,
};
use ruff_python_parser::Parsed;
use ruff_text_size::Ranged;
use std::{
    collections::{BTreeSet, HashMap},
    path::Path,
};

struct Names<'a> {
    module: String,
    imports: HashMap<&'a str, String>,
    routers: BTreeSet<&'a str>,
    blueprints: BTreeSet<&'a str>,
    instances: HashMap<&'a str, String>,
    lines: Vec<usize>,
}

fn module_name(path: &Path) -> Option<String> {
    let mut path = path.with_extension("");
    if path.ends_with("__init__") {
        path.pop();
    }
    let text = path.to_str()?;
    (!text.contains('.') && text.len() <= 512).then(|| text.replace('/', "."))
}

fn dotted(expr: &Expr) -> Option<String> {
    let mut parts = Vec::new();
    let mut base = expr;
    while let Expr::Attribute(attr) = base {
        parts.push(attr.attr.as_str());
        base = &attr.value;
    }
    parts.push(base.as_name_expr()?.id.as_str());
    parts.reverse();
    Some(parts.join("."))
}

impl<'a> Names<'a> {
    fn resolve(&self, expr: &Expr) -> Option<String> {
        if expr.range().len().to_usize() > 512 {
            return None;
        }
        let name = dotted(expr)?;
        let head = name.split('.').next()?;
        match self.imports.get(head) {
            Some(path) if path.is_empty() => None,
            Some(path) if path.len() > 512 => None,
            Some(path) => Some(format!("{path}{}", &name[head.len()..])),
            None if matches!(
                head,
                "open" | "int" | "float" | "bool" | "str" | "eval" | "exec" | "compile"
            ) =>
            {
                Some(name)
            }
            None => None,
        }
    }

    fn bind(&mut self, local: &'a str, path: String) {
        self.blueprints.remove(local);
        self.routers.remove(local);
        self.instances.remove(local);
        self.imports
            .entry(local)
            .and_modify(|v| v.clear())
            .or_insert(path);
    }

    fn collect(path: &Path, src: &str, body: &'a [Stmt]) -> Option<Self> {
        let module = module_name(path)?;
        let mut names = Self {
            module,
            imports: HashMap::new(),
            routers: BTreeSet::new(),
            blueprints: BTreeSet::new(),
            instances: HashMap::new(),
            lines: vec![0],
        };
        for stmt in body {
            match stmt {
                Stmt::Import(i) => {
                    for alias in &i.names {
                        let name = alias.name.as_str();
                        let head = name.split('.').next()?;
                        if let Some(local) = &alias.asname {
                            names.bind(local.as_str(), name.to_owned());
                        } else {
                            names.bind(head, head.to_owned());
                        }
                    }
                }
                Stmt::ImportFrom(i) => {
                    if i.module.as_deref().is_some_and(|m| m.len() > 512) {
                        return None;
                    }
                    let mut package = path.parent()?;
                    for _ in 1..i.level {
                        package = package.parent()?;
                    }
                    if i.level > 0 && package.as_os_str().is_empty() {
                        return None;
                    }
                    let prefix = if i.level == 0 {
                        String::new()
                    } else {
                        package.to_str()?.replace('/', ".")
                    };
                    for alias in &i.names {
                        if alias.name.as_str() == "*" {
                            return None;
                        }
                        let local = alias.asname.as_ref().unwrap_or(&alias.name);
                        let target = [
                            prefix.as_str(),
                            i.module.as_deref().unwrap_or(""),
                            alias.name.as_str(),
                        ]
                        .into_iter()
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>()
                        .join(".");
                        names.bind(local.as_str(), target);
                    }
                }
                Stmt::FunctionDef(f) => {
                    names.bind(f.name.as_str(), format!("{}.{}", names.module, f.name))
                }
                Stmt::ClassDef(c) => {
                    names.bind(c.name.as_str(), format!("{}.{}", names.module, c.name))
                }
                Stmt::Assign(a) => {
                    for target in &a.targets {
                        if let Expr::Name(name) = target {
                            let local = name.id.as_str();
                            let fresh = !names.imports.contains_key(local);
                            names.bind(local, String::new());
                            if fresh
                                && let Expr::Call(call) = &*a.value
                                && let Some(target) = names.resolve(&call.func)
                            {
                                match target.as_str() {
                                    "fastapi.FastAPI" | "fastapi.APIRouter" => {
                                        names.routers.insert(local);
                                    }
                                    "flask.Blueprint" | "flask.Flask" => {
                                        names.blueprints.insert(local);
                                    }
                                    _ if call.arguments.is_empty() => {
                                        names.instances.insert(local, target);
                                    }
                                    _ => {}
                                }
                            }
                        } else {
                            return None;
                        }
                    }
                }
                Stmt::AnnAssign(a) => {
                    let name = a.target.as_name_expr()?.id.as_str();
                    names.bind(name, String::new());
                }
                Stmt::Expr(_) | Stmt::Pass(_) => {}
                _ => return None,
            }
        }
        names
            .lines
            .extend(src.match_indices('\n').map(|(i, _)| i + 1));
        Some(names)
    }

    fn routes(&self, value: &Expr, out: &mut Vec<(String, String)>) {
        let items = match value {
            Expr::List(l) => &l.elts,
            Expr::Tuple(t) => &t.elts,
            _ => return,
        };
        for item in items {
            let Expr::Call(call) = item else {
                continue;
            };
            if self.resolve(&call.func).as_deref() != Some("django.urls.path") {
                continue;
            }
            let Some(Expr::StringLiteral(route)) = call.arguments.find_argument_value("route", 0)
            else {
                continue;
            };
            let Some(view) = call
                .arguments
                .find_argument_value("view", 1)
                .and_then(|v| match v {
                    Expr::Call(c) if c.arguments.is_empty() => {
                        let attr = c.func.as_attribute_expr()?;
                        (attr.attr.as_str() == "as_view").then(|| self.resolve(&attr.value))?
                    }
                    _ => self.resolve(v),
                })
            else {
                continue;
            };
            for capture in route.value.to_str().split('<').skip(1).take(32) {
                if out.len() >= 1024 {
                    return;
                }
                let Some((field, _)) = capture.split_once('>') else {
                    continue;
                };
                let (kind, name) = field.split_once(':').unwrap_or(("str", field));
                if matches!(kind, "str" | "path" | "slug") && name.len() <= 256 {
                    out.push((view.clone(), name.to_owned()));
                }
            }
        }
    }

    fn parameter(&self, annotation: Option<&Expr>, default: Option<&Expr>) -> Parameter {
        let mut ty = annotation;
        let mut marker = default;
        if let Some(Expr::Subscript(s)) = annotation
            && matches!(
                self.resolve(&s.value).as_deref(),
                Some("typing.Annotated" | "typing_extensions.Annotated")
            )
            && let Expr::Tuple(t) = &*s.slice
        {
            ty = t.elts.first();
            marker = t.elts.get(1);
        }
        if let Some(Expr::Call(call)) = marker {
            match self.resolve(&call.func).as_deref() {
                Some("fastapi.Depends" | "fastapi.Security") => {
                    return call
                        .arguments
                        .find_argument_value("dependency", 0)
                        .and_then(|d| self.resolve(d))
                        .map_or(Parameter::Unknown, Parameter::Depends);
                }
                Some(
                    "fastapi.Query" | "fastapi.Path" | "fastapi.Header" | "fastapi.Cookie"
                    | "fastapi.Body" | "fastapi.Form",
                ) => {}
                _ => return Parameter::Unknown,
            }
        }
        match ty.and_then(|t| self.resolve(t)).as_deref() {
            Some(
                "int" | "float" | "bool" | "datetime.date" | "datetime.datetime" | "uuid.UUID",
            ) => Parameter::Typed,
            Some("str") => Parameter::Input,
            _ if ty.is_none() => Parameter::Input,
            Some(name) => Parameter::Model(name.to_owned()),
            _ => Parameter::Unknown,
        }
    }
}

fn sink(name: &str, call: &ExprCall) -> Option<&'static str> {
    let method = name.rsplit('.').next()?;
    let rule = policy(name, method)?;
    match rule {
        COMMAND
            if name.starts_with("subprocess.")
                && !matches!(method, "getoutput" | "getstatusoutput")
                && !matches!(call.arguments.find_keyword("shell").map(|k|&k.value),Some(Expr::BooleanLiteral(b)) if b.value) =>
        {
            None
        }
        COMMAND | CODE => Some(rule),
        SSRF if method != "request" => Some(rule),
        SQL if matches!(
            name,
            "sqlalchemy.text"
                | "sqlalchemy.sql.text"
                | "django.db.models.expressions.RawSQL"
                | "django.db.models.RawSQL"
                | "pandas.read_sql"
                | "pandas.read_sql_query"
        ) =>
        {
            Some(rule)
        }
        PATH if matches!(
            name,
            "open"
                | "io.open"
                | "codecs.open"
                | "flask.send_file"
                | "starlette.responses.FileResponse"
                | "fastapi.responses.FileResponse"
                | "os.remove"
                | "os.unlink"
                | "shutil.rmtree"
        ) =>
        {
            Some(rule)
        }
        TEMPLATE
            if matches!(
                name,
                "flask.render_template_string"
                    | "jinja2.Template"
                    | "django.template.Template"
                    | "mako.template.Template"
            ) =>
        {
            Some(rule)
        }
        RESPONSE
            if matches!(
                name,
                "django.http.HttpResponse" | "flask.Response" | "flask.make_response"
            ) =>
        {
            Some(rule)
        }
        REDIRECT
            if matches!(
                name,
                "django.shortcuts.redirect"
                    | "django.http.HttpResponseRedirect"
                    | "django.http.HttpResponsePermanentRedirect"
                    | "flask.redirect"
                    | "fastapi.responses.RedirectResponse"
                    | "starlette.responses.RedirectResponse"
            ) =>
        {
            Some(rule)
        }
        _ => None,
    }
}

struct Builder<'a> {
    names: &'a Names<'a>,
    vars: HashMap<&'a str, Origin>,
    function: Function,
    rest_request: Option<&'a str>,
    kwargs: Option<&'a str>,
}

impl<'a> Builder<'a> {
    fn build(
        names: &'a Names<'a>,
        f: &'a StmtFunctionDef,
        class: Option<&Class>,
    ) -> Option<Function> {
        let view = class.is_some_and(|c| c.view)
            && matches!(
                f.name.as_str(),
                "get" | "post" | "put" | "patch" | "delete" | "head" | "options"
            );
        if class.is_some() && f.parameters.args.first()?.parameter.name.as_str() != "self" {
            return None;
        }
        let mut endpoint = false;
        let mut flask = None;
        let mut rest = view;
        if let [decorator] = f.decorator_list.as_slice() {
            if class.is_some() {
                return None;
            }
            let call = decorator.expression.as_call_expr()?;
            if names.resolve(&call.func).as_deref() == Some("rest_framework.decorators.api_view") {
                rest = true;
            } else {
                let attr = call.func.as_attribute_expr()?;
                let router = attr.value.as_name_expr()?.id.as_str();
                let http = matches!(
                    attr.attr.as_str(),
                    "get" | "post" | "put" | "delete" | "patch"
                );
                if names.routers.contains(router)
                    && (http || matches!(attr.attr.as_str(), "api_route" | "websocket"))
                {
                    endpoint = true;
                } else if names.blueprints.contains(router)
                    && (http || attr.attr.as_str() == "route")
                {
                    flask = Some(
                        call.arguments
                            .find_argument_value("rule", 0)?
                            .as_string_literal_expr()?
                            .value
                            .to_str(),
                    );
                } else {
                    return None;
                }
            }
        } else if !f.decorator_list.is_empty() {
            return None;
        }
        if !view && (f.parameters.vararg.is_some() || f.parameters.kwarg.is_some()) {
            return None;
        }
        let mut builder = Self {
            names,
            rest_request: None,
            kwargs: f.parameters.kwarg.as_ref().map(|p| p.name.as_str()),
            vars: HashMap::new(),
            function: Function {
                endpoint: endpoint || flask.is_some(),
                view,
                positional: f.parameters.posonlyargs.len() + f.parameters.args.len(),
                ..Default::default()
            },
        };
        for (i, p) in f.parameters.iter_non_variadic_params().enumerate() {
            if i >= 32 {
                return None;
            }
            let name = p.parameter.name.as_str();
            builder.vars.insert(name, Origin::Param(i));
            if rest && i == usize::from(view) {
                builder.rest_request = Some(name);
            }
            let kind = if let Some(route) = flask {
                if route
                    .split('<')
                    .skip(1)
                    .filter_map(|s| s.split_once('>'))
                    .any(|(field, _)| {
                        let (kind, key) = field.split_once(':').unwrap_or(("string", field));
                        key == name && matches!(kind, "path" | "string")
                    })
                {
                    Parameter::Capture
                } else {
                    Parameter::Unknown
                }
            } else {
                names.parameter(p.annotation(), p.default())
            };
            builder.function.params.push((name.to_owned(), kind));
        }
        builder.body(&f.body);
        builder.function.cost = 1
            + builder.function.params.len()
            + builder
                .function
                .steps
                .iter()
                .map(|step| {
                    1 + match step {
                        Step::Call(_, args) | Step::Method(_, _, args) => args.len(),
                        Step::Build(parts) => parts.len(),
                        _ => 0,
                    }
                })
                .sum::<usize>();
        Some(builder.function)
    }

    fn step(&mut self, step: Step) -> Origin {
        let i = self.function.steps.len();
        self.function.steps.push(step);
        Origin::Step(i)
    }

    fn resolve(&self, expr: &Expr) -> Option<String> {
        let mut head = expr;
        while let Expr::Attribute(a) = head {
            head = &a.value;
        }
        if self.vars.contains_key(head.as_name_expr()?.id.as_str()) {
            return None;
        }
        self.names.resolve(expr)
    }

    fn capture(&mut self, receiver: &Expr, key: &Expr) -> Option<Origin> {
        if !self.function.view {
            return None;
        }
        let name = dotted(receiver)?;
        if name != "self.kwargs"
            && (Some(name.as_str()) != self.kwargs || self.vars.contains_key(name.as_str()))
        {
            return None;
        }
        let key = key.as_string_literal_expr()?.value.to_str();
        Some(self.step(Step::Capture(key.to_owned())))
    }

    fn value(&mut self, expr: &'a Expr) -> Origin {
        match expr {
            Expr::Name(n) => self.vars.get(n.id.as_str()).copied().unwrap_or_default(),
            Expr::Await(a) => self.value(&a.value),
            Expr::Attribute(a) => {
                if request_field(a.attr.as_str()) {
                    if let Some(name) = dotted(&a.value) {
                        if self.rest_request == Some(&name)
                            && matches!(self.vars.get(name.as_str()), Some(Origin::Param(_)))
                            || self.function.view && name == "self.request"
                        {
                            return Origin::Input;
                        }
                        if matches!(name.as_str(), "request" | "req" | "flask.request")
                            && matches!(self.vars.get(name.as_str()), None | Some(Origin::Param(_)))
                        {
                            return Origin::Request;
                        }
                    }
                    if self.resolve(&a.value).as_deref() == Some("flask.request") {
                        return Origin::Input;
                    }
                }
                let base = self.value(&a.value);
                self.step(Step::Field(base, a.attr.to_string()))
            }
            Expr::Subscript(s) => {
                if let Some(value) = self.capture(&s.value, &s.slice) {
                    value
                } else if s.value.is_attribute_expr() {
                    self.value(&s.value)
                } else {
                    Origin::Unknown
                }
            }
            Expr::BinOp(b) if matches!(b.op, Operator::Add | Operator::Mod | Operator::Div) => {
                let left = self.value(&b.left);
                let mut parts = vec![left];
                if let (Operator::Mod, Expr::Tuple(t)) = (b.op, &*b.right) {
                    parts.extend(t.elts.iter().map(|e| self.value(e)));
                } else {
                    parts.push(self.value(&b.right));
                }
                self.step(Step::Build(parts))
            }
            Expr::FString(s) => {
                let mut parts = Vec::new();
                for part in s.value.elements().filter_map(|e| e.as_interpolation()) {
                    parts.push(self.value(&part.expression));
                    if part.format_spec.is_some() {
                        parts.push(Origin::Unknown);
                    }
                }
                self.step(Step::Build(parts))
            }
            Expr::Call(call) => self.call(call).unwrap_or_default(),
            _ if expr.is_literal_expr() => Origin::Literal,
            _ => Origin::Unknown,
        }
    }

    fn report(&mut self, arg: &'a Expr, rule: &'static str) {
        let value = match arg {
            Expr::List(l) if rule == SQL => {
                let parts = l.elts.iter().map(|e| self.value(e)).collect();
                self.step(Step::Build(parts))
            }
            Expr::Dict(d) if rule == SQL => {
                let parts = d.items.iter().map(|item| self.value(&item.value)).collect();
                self.step(Step::Build(parts))
            }
            _ => self.value(arg),
        };
        let start = arg.start().to_usize();
        let line = self.names.lines.partition_point(|&p| p <= start);
        self.step(Step::Sink(
            value,
            Match {
                start,
                end: arg.end().to_usize(),
                line,
                column: start - self.names.lines[line - 1] + 1,
                rule,
            },
        ));
    }

    fn call(&mut self, call: &'a ExprCall) -> Option<Origin> {
        let args = &call.arguments;
        let name = self.resolve(&call.func);
        let mut method = None;
        if let Expr::Attribute(attr) = &*call.func {
            let member = attr.attr.as_str();
            let receiver = &*attr.value;
            if member == "get"
                && let Some(key) = args.find_positional(0)
                && let Some(value) = self.capture(receiver, key)
            {
                return Some(value);
            }
            if member == "get" && receiver.is_attribute_expr() {
                let value = self.value(receiver);
                if matches!(value, Origin::Input | Origin::Request) {
                    return Some(value);
                }
                method = Some((value, member));
            }
            if member == "format"
                && let Expr::StringLiteral(fmt) = receiver
            {
                let mut text = fmt.value.to_str();
                let mut index = 0;
                let mut parts = Vec::new();
                if args.len() > 32 {
                    return None;
                }
                let positional: Vec<_> = args.args.iter().map(|e| self.value(e)).collect();
                let named: HashMap<_, _> = args
                    .keywords
                    .iter()
                    .map(|kw| (kw.arg.as_deref(), self.value(&kw.value)))
                    .collect();
                while let Some((_, tail)) = text.split_once('{') {
                    if let Some(rest) = tail.strip_prefix('{') {
                        text = rest;
                        continue;
                    }
                    let (field, rest) = tail.split_once('}')?;
                    let key = field.split(['!', ':']).next()?;
                    if field.contains('{') || parts.len() >= 32 {
                        return None;
                    }
                    let value = if key.is_empty() {
                        index += 1;
                        positional.get(index - 1)
                    } else if let Ok(i) = key.parse::<usize>() {
                        positional.get(i)
                    } else {
                        named.get(&Some(key))
                    };
                    parts.push(value.copied().unwrap_or_default());
                    text = rest;
                }
                return Some(self.step(Step::Build(parts)));
            }
            let manager = matches!(receiver, Expr::Attribute(a) if a.attr.as_str() == "objects");
            if member == "extra" && manager {
                for key in ["where", "select"] {
                    if let Some(kw) = args.find_keyword(key) {
                        self.report(&kw.value, SQL);
                    }
                }
                return None;
            }
            if (member == "raw" && manager)
                || matches!(
                    member,
                    "execute" | "executemany" | "executescript" | "exec_driver_sql"
                ) && dotted(receiver).is_some_and(|s| super::super::sql_receiver(&s))
            {
                self.report(args.find_positional(0)?, SQL);
                return None;
            }
            if name.is_none() && method.is_none() {
                let base = if let Expr::Name(n) = receiver
                    && !self.vars.contains_key(n.id.as_str())
                    && let Some(class) = self.names.instances.get(n.id.as_str())
                {
                    self.step(Step::Call(class.clone(), vec![]))
                } else {
                    self.value(receiver)
                };
                method = Some((base, member));
            }
        }
        if let Some(name) = name.as_deref() {
            if let Some(rule) = sink(name, call) {
                let arg = if name.ends_with(".RawSQL") {
                    args.find_argument_value("sql", 0)
                } else {
                    args.find_positional(0)
                };
                self.report(arg?, rule);
                return None;
            }
            if matches!(
                name,
                "os.path.join" | "pathlib.Path" | "pathlib.PurePath" | "str"
            ) {
                if !args.keywords.is_empty() {
                    return None;
                }
                let parts = args.args.iter().map(|e| self.value(e)).collect();
                return Some(self.step(Step::Build(parts)));
            }
            if matches!(name, "int" | "float" | "bool" | "uuid.UUID") {
                self.value(args.find_positional(0)?);
                return Some(Origin::Number);
            }
            if matches!(
                name,
                "django.utils.html.escape" | "html.escape" | "markupsafe.escape"
            ) {
                let value = self.value(args.find_positional(0)?);
                return Some(self.step(Step::Check(value, Some(RESPONSE))));
            }
        }
        if args.len() > 32 || args.args.iter().any(Expr::is_starred_expr) {
            return None;
        }
        let mut actual = Vec::new();
        for arg in &args.args {
            actual.push((None, self.value(arg)));
        }
        for kw in &args.keywords {
            actual.push((Some(kw.arg.as_ref()?.to_string()), self.value(&kw.value)));
        }
        if name.is_none()
            && let Some((base, member)) = method
        {
            return Some(self.step(Step::Method(base, member.to_owned(), actual)));
        }
        Some(self.step(Step::Call(name.unwrap_or_default(), actual)))
    }

    fn guard(&self, test: &'a Expr) -> Option<(&'a str, bool, Option<&'static str>)> {
        let (expr, negated) = match test {
            Expr::UnaryOp(u) if u.op == UnaryOp::Not => (&*u.operand, true),
            _ => (test, false),
        };
        match expr {
            Expr::Compare(c) if matches!(&*c.ops, [CmpOp::In | CmpOp::NotIn]) => {
                let items = match &c.operands[1] {
                    Expr::Tuple(t) => &t.elts,
                    Expr::List(l) => &l.elts,
                    Expr::Set(s) => &s.elts,
                    _ => return None,
                };
                if items.is_empty() || !items.iter().all(Expr::is_literal_expr) {
                    return None;
                }
                Some((
                    c.operands[0].as_name_expr()?.id.as_str(),
                    negated ^ (c.ops[0] == CmpOp::NotIn),
                    None,
                ))
            }
            Expr::Call(c)
                if matches!(
                    self.resolve(&c.func).as_deref(),
                    Some(
                        "django.utils.http.url_has_allowed_host_and_scheme"
                            | "django.utils.http.is_safe_url"
                    )
                ) =>
            {
                let hosts = match c.arguments.find_argument_value("allowed_hosts", 1)? {
                    Expr::Set(set) => &set.elts,
                    Expr::List(list) => &list.elts,
                    Expr::Tuple(tuple) => &tuple.elts,
                    _ => return None,
                };
                if !hosts.iter().all(|host|host.is_string_literal_expr() || matches!(host,Expr::Call(call) if call.arguments.is_empty() && dotted(&call.func).as_deref()==Some("request.get_host"))) {
                    return None;
                }
                Some((
                    c.arguments
                        .find_argument_value("url", 0)?
                        .as_name_expr()?
                        .id
                        .as_str(),
                    negated,
                    Some(REDIRECT),
                ))
            }
            _ => None,
        }
    }

    fn body(&mut self, body: &'a [Stmt]) {
        for stmt in body {
            if self.vars.len() > 128 {
                return;
            }
            match stmt {
                Stmt::Assign(a) if let [Expr::Name(n)] = a.targets.as_slice() => {
                    let origin = self.value(&a.value);
                    self.vars.insert(n.id.as_str(), origin);
                }
                Stmt::Assign(a) if let [Expr::Attribute(attr)] = a.targets.as_slice() => {
                    let value = self.value(&a.value);
                    let base = self.value(&attr.value);
                    self.step(Step::Store(base, attr.attr.to_string(), value));
                }
                Stmt::Expr(e) => {
                    self.value(&e.value);
                }
                Stmt::Return(r) => {
                    self.function.result = r
                        .value
                        .as_deref()
                        .map(|e| self.value(e))
                        .unwrap_or(Origin::Literal);
                    return;
                }
                Stmt::If(branch) if branch.elif_else_clauses.is_empty() => {
                    let exits = match branch.body.as_slice() {
                        [Stmt::Raise(_)] => true,
                        [Stmt::Return(r)] => r.value.as_deref().is_none_or(Expr::is_literal_expr),
                        _ => false,
                    };
                    let guard = self.guard(&branch.test);
                    if let Some((name, true, rule)) = guard
                        && exits
                        && let Some(&value) = self.vars.get(name)
                    {
                        let checked = self.step(Step::Check(value, rule));
                        self.vars.insert(name, checked);
                    } else if exits || matches!(branch.body.as_slice(), [Stmt::Pass(_)]) {
                        continue;
                    } else {
                        let saved = self.vars.clone();
                        if let Some((name, false, rule)) = guard
                            && let Some(&value) = self.vars.get(name)
                        {
                            let checked = self.step(Step::Check(value, rule));
                            self.vars.insert(name, checked);
                        }
                        self.body(&branch.body);
                        self.function.result = Origin::Unknown;
                        if branch
                            .body
                            .iter()
                            .any(|s| !matches!(s, Stmt::Expr(_) | Stmt::Pass(_)))
                        {
                            return;
                        }
                        self.vars = saved;
                    }
                }
                Stmt::Pass(_) => {}
                _ => return,
            }
        }
    }
}

impl Module {
    pub(in crate::scanners::opengrep::python) fn collect(
        path: &Path,
        src: &str,
        parsed: &Parsed<ModModule>,
    ) -> Option<Self> {
        let body = parsed.suite();
        if !body
            .iter()
            .any(|s| matches!(s, Stmt::FunctionDef(_) | Stmt::ClassDef(_)))
            && !src.contains("urlpatterns")
        {
            return None;
        }
        if src.contains(":=")
            && parsed
                .tokens()
                .iter()
                .any(|t| t.kind() == TokenKind::ColonEqual)
        {
            return None;
        }
        let names = Names::collect(path, src, body)?;
        let mut module = Self::default();
        for stmt in body {
            match stmt {
                Stmt::Assign(a) if matches!(a.targets.as_slice(), [Expr::Name(n)] if n.id.as_str() == "urlpatterns") => {
                    names.routes(&a.value, &mut module.routes)
                }
                Stmt::FunctionDef(f) => {
                    let name = format!("{}.{}", names.module, f.name);
                    if names.imports.get(f.name.as_str()) == Some(&name)
                        && let Some(func) = Builder::build(&names, f, None)
                        && (!func.steps.is_empty() || !matches!(func.result, Origin::Unknown))
                    {
                        module.functions.push((name, func));
                    }
                }
                Stmt::ClassDef(c)
                    if c.decorator_list.is_empty()
                        && c.keywords().is_empty()
                        && c.name.len() <= 256 =>
                {
                    let name = format!("{}.{}", names.module, c.name);
                    if names.imports.get(c.name.as_str()) != Some(&name) {
                        continue;
                    }
                    let mut class = Class::default();
                    match c.bases() {
                        [] => {}
                        [base] => match names.resolve(base).as_deref() {
                            Some("pydantic.BaseModel" | "pydantic.v1.BaseModel") => {
                                class.model = true
                            }
                            Some(
                                "django.views.View"
                                | "django.views.generic.View"
                                | "django.views.generic.base.View"
                                | "rest_framework.views.APIView"
                                | "rest_framework.generics.GenericAPIView",
                            ) => class.view = true,
                            _ => continue,
                        },
                        _ => continue,
                    }
                    let simple = c
                        .body
                        .iter()
                        .all(|stmt| matches!(stmt,Stmt::AnnAssign(field) if field.value.is_none()));
                    for stmt in &c.body {
                        if class.model {
                            if let Stmt::AnnAssign(field) = stmt
                                && let Expr::Name(n) = &*field.target
                                && !n.id.starts_with('_')
                            {
                                match names.parameter(Some(&field.annotation), None) {
                                    Parameter::Input => {
                                        class.inputs.insert(n.id.to_string());
                                    }
                                    Parameter::Typed if simple => {
                                        class.validated.insert(n.id.to_string());
                                    }
                                    _ => {}
                                }
                            }
                        } else if let Stmt::FunctionDef(f) = stmt
                            && let Some(func) = Builder::build(&names, f, Some(&class))
                        {
                            module.functions.push((format!("{name}.{}", f.name), func));
                        }
                    }
                    module.classes.push((name, class));
                }
                _ => {}
            }
        }
        (!module.functions.is_empty() || !module.routes.is_empty() || !module.classes.is_empty())
            .then_some(module)
    }
}
