use super::super::{
    CODE, COMMAND, Match, PATH, REDIRECT, RESPONSE, SQL, SSRF, TEMPLATE, policy, request_field,
};
use super::{Function, Module, Origin, Parameter, Step};
use ruff_python_ast::{
    CmpOp, Expr, ExprCall, ModModule, Stmt, StmtFunctionDef, UnaryOp, token::TokenKind,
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
                Stmt::ClassDef(c) => names.bind(c.name.as_str(), String::new()),
                Stmt::Assign(a) => {
                    for target in &a.targets {
                        if let Expr::Name(name) = target {
                            names.routers.remove(name.id.as_str());
                            names.bind(name.id.as_str(), String::new());
                            if let Expr::Call(call) = &*a.value
                                && matches!(
                                    names.resolve(&call.func).as_deref(),
                                    Some("fastapi.FastAPI" | "fastapi.APIRouter")
                                )
                            {
                                names.routers.insert(name.id.as_str());
                            }
                        } else {
                            return None;
                        }
                    }
                }
                Stmt::AnnAssign(a) => {
                    let name = a.target.as_name_expr()?.id.as_str();
                    names.routers.remove(name);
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
                .and_then(|v| self.resolve(v))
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
            "sqlalchemy.text" | "django.db.models.expressions.RawSQL"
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
}

impl<'a> Builder<'a> {
    fn build(names: &'a Names<'a>, f: &'a StmtFunctionDef) -> Option<Function> {
        let endpoint = f.decorator_list.iter().any(|d| {
            let Expr::Call(call) = &d.expression else {
                return false;
            };
            let Expr::Attribute(attr) = &*call.func else {
                return false;
            };
            matches!(
                attr.attr.as_str(),
                "get" | "post" | "put" | "delete" | "patch" | "api_route" | "websocket"
            ) && attr
                .value
                .as_name_expr()
                .is_some_and(|n| names.routers.contains(n.id.as_str()))
        });
        if (!endpoint && !f.decorator_list.is_empty())
            || f.decorator_list.len() > 1
            || f.parameters.vararg.is_some()
            || f.parameters.kwarg.is_some()
        {
            return None;
        }
        let mut builder = Self {
            names,
            vars: HashMap::new(),
            function: Function {
                endpoint,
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
            builder.function.params.push((
                name.to_owned(),
                names.parameter(p.annotation(), p.default()),
            ));
        }
        builder.body(&f.body);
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

    fn value(&mut self, expr: &'a Expr) -> Origin {
        match expr {
            Expr::Name(n) => self.vars.get(n.id.as_str()).copied().unwrap_or_default(),
            Expr::Await(a) => self.value(&a.value),
            Expr::Attribute(a)
                if request_field(a.attr.as_str())
                    && matches!(
                        dotted(&a.value).as_deref(),
                        Some("request" | "req" | "flask.request")
                    )
                    && a.value.as_name_expr().is_none_or(|n| {
                        matches!(self.vars.get(n.id.as_str()), None | Some(Origin::Param(_)))
                    }) =>
            {
                Origin::Request
            }
            Expr::Subscript(s) if matches!(s.value.as_ref(), Expr::Attribute(_)) => {
                self.value(&s.value)
            }
            Expr::Call(call) => self.call(call).unwrap_or_default(),
            _ if expr.is_literal_expr() => Origin::Literal,
            _ => Origin::Unknown,
        }
    }

    fn call(&mut self, call: &'a ExprCall) -> Option<Origin> {
        if let Expr::Attribute(a) = &*call.func
            && a.attr.as_str() == "get"
            && matches!(&*a.value, Expr::Attribute(_))
            && matches!(self.value(&a.value), Origin::Request)
        {
            return Some(Origin::Request);
        }
        let name = self.resolve(&call.func)?;
        if let Some(first) = call.arguments.find_positional(0) {
            if let Some(rule) = sink(&name, call) {
                let value = self.value(first);
                let start = first.start().to_usize();
                let line = self.names.lines.partition_point(|&p| p <= start);
                self.step(Step::Sink(
                    value,
                    Match {
                        start,
                        end: first.end().to_usize(),
                        line,
                        column: start - self.names.lines[line - 1] + 1,
                        rule,
                    },
                ));
                return None;
            }
            if matches!(
                name.as_str(),
                "int"
                    | "float"
                    | "bool"
                    | "uuid.UUID"
                    | "django.utils.html.escape"
                    | "html.escape"
                    | "markupsafe.escape"
            ) {
                let value = self.value(first);
                return Some(self.step(Step::Check(
                    value,
                    name.ends_with(".escape").then_some(RESPONSE),
                )));
            }
        }
        if call.arguments.len() > 32 || call.arguments.args.iter().any(Expr::is_starred_expr) {
            return None;
        }
        let mut args = Vec::new();
        for arg in &call.arguments.args {
            args.push((None, self.value(arg)));
        }
        for kw in &call.arguments.keywords {
            args.push((Some(kw.arg.as_ref()?.to_string()), self.value(&kw.value)));
        }
        Some(self.step(Step::Call(name, args)))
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
        if !body.iter().any(Stmt::is_function_def_stmt) && !src.contains("urlpatterns") {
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
                        && let Some(func) = Builder::build(&names, f)
                        && (!func.steps.is_empty() || !matches!(func.result, Origin::Unknown))
                    {
                        module.functions.push((name, func));
                    }
                }
                _ => {}
            }
        }
        (!module.functions.is_empty() || !module.routes.is_empty()).then_some(module)
    }
}
