use super::{patterns::module, policy};
use ruff_python_ast::{
    Alias, Expr, ExprCall, Stmt,
    visitor::{self, Visitor},
};
use ruff_text_size::Ranged;
use std::{collections::HashMap, path::Path};

// Only a negative proof. A possible policy entry point, an unsupported
// construct or a failed parse must still run the original evaluator.
pub(super) fn irrelevant(
    path: &Path,
    src: &str,
    parsed: &ruff_python_parser::Parsed<ruff_python_ast::ModModule>,
) -> bool {
    if path.ends_with("settings.py")
        || path.parent().is_some_and(|p| p.ends_with("settings"))
        || src.contains("PROTOCOL_")
        || src.contains("_METHOD")
        || src.contains("CORS_")
    {
        return false;
    }

    let mut candidates = Candidates {
        src,
        found: false,
        calls: 0,
        depth: 0,
        direct: HashMap::new(),
    };
    candidates.visit_body(parsed.suite());
    if candidates.found || candidates.direct.is_empty() {
        return !candidates.found;
    }
    // Count the import and each verified bare call. Any other use, including
    // shadowing and aliases, needs the full binding and fallback checks.
    for token in parsed.tokens().iter() {
        if token.kind() == ruff_python_ast::token::TokenKind::Identifier
            && let Some(count) = candidates.direct.get_mut(&src[token.range()])
        {
            if *count == 0 {
                return false;
            }
            *count -= 1;
        }
    }
    candidates.direct.values().all(|n| *n == 0)
}

struct Candidates<'a> {
    src: &'a str,
    found: bool,
    calls: usize,
    depth: usize,
    direct: HashMap<&'a str, usize>,
}

impl Candidates<'_> {
    fn call(&mut self, call: &ExprCall) -> bool {
        if call.start() != call.func.start() {
            return true;
        }
        let name = &self.src[call.func.range()];
        let method = match &*call.func {
            Expr::Name(_) => {
                if let Some(count) = self.direct.get_mut(name) {
                    if self.src[call.arguments.range()].contains('#')
                        || call.arguments.args.iter().any(Expr::is_generator_expr)
                    {
                        return true;
                    }
                    *count += 1;
                }
                name
            }
            Expr::Attribute(a) => {
                let mut root = &*a.value;
                while let Expr::Attribute(inner) = root {
                    root = &inner.value;
                }
                if name.starts_with('(')
                    || matches!(root, Expr::Name(_) if module(&self.src[root.range()]))
                {
                    return true;
                }
                &self.src[a.attr.range()]
            }
            _ => return false,
        };
        policy(name, method).is_some()
            || matches!(
                method,
                "run" | "set_missing_host_key_policy" | "add_middleware" | "setFeature"
            )
            || method == "update" && name.contains("config")
    }
}

impl<'ast> Visitor<'ast> for Candidates<'_> {
    fn visit_alias(&mut self, alias: &'ast Alias) {
        let name = &self.src[alias.name.range()];
        self.found |= alias.asname.is_some()
            && (module(name)
                || name == "flask.request"
                || policy(name, name).is_some()
                || name.bytes().any(|b| b.is_ascii_whitespace()));
    }

    fn visit_body(&mut self, body: &'ast [Stmt]) {
        self.depth += 1;
        for stmt in body {
            if self.found {
                break;
            }
            self.visit_stmt(stmt);
        }
        self.depth -= 1;
    }

    fn visit_stmt(&mut self, stmt: &'ast Stmt) {
        if let Stmt::ImportFrom(f) = stmt {
            let name = f.module.as_ref().map_or("", |m| &self.src[m.range()]);
            self.found |= name.bytes().any(|b| b.is_ascii_whitespace())
                || f.level > 0
                    && !self.src[f.range()]
                        .trim_start_matches("from")
                        .trim_start()
                        .trim_start_matches('.')
                        .starts_with(name)
                || f.names.iter().any(|a| {
                    let imported = &self.src[a.name.range()];
                    if self.depth == 1
                        && f.level == 0
                        && a.asname.is_none()
                        && matches!(
                            (name, imported),
                            (
                                "django.urls",
                                "reverse" | "reverse_lazy" | "path" | "include" | "re_path"
                            ) | ("django.http", "Http404" | "JsonResponse")
                                | ("django.utils.html", "escape" | "format_html")
                        )
                    {
                        self.direct.insert(imported, 1).is_some()
                    } else {
                        imported == "*" && module(name) || super::relevant_import(name, imported)
                    }
                });
        }
        if !self.found {
            visitor::walk_stmt(self, stmt);
        }
    }

    fn visit_type_params(&mut self, _: &'ast ruff_python_ast::TypeParams) {
        self.found = true;
    }

    fn visit_annotation(&mut self, expr: &'ast Expr) {
        self.found |= self.src[expr.range()].contains('*');
        self.visit_expr(expr);
    }

    fn visit_expr(&mut self, expr: &'ast Expr) {
        if self.found {
            return;
        }
        self.found = match expr {
            Expr::Call(c) => {
                self.calls += 1;
                self.calls > 4096 || self.call(c)
            }
            Expr::Attribute(a) => matches!(&self.src[a.attr.range()], "secret_key" | "debug"),
            Expr::Subscript(s) => {
                matches!(&*s.value, Expr::Attribute(a) if &self.src[a.attr.range()] == "config")
                    || self.src[s.slice.range()].contains('*')
            }
            _ => false,
        };
        if !self.found {
            visitor::walk_expr(self, expr);
        }
    }
}

#[test]
fn only_screen_valid_files_without_policy_candidates() {
    use std::time::Instant;
    let irrelevant = |path: &Path, src: &str, deadline| {
        super::Trees::default()
            .parse(src, deadline)
            .parsed()
            .is_some_and(|p| irrelevant(path, src, p))
    };
    let path = Path::new("app.py");
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    assert!(irrelevant(
        path,
        "from django.db import models\nclass Café(models.Model):\n    name = models.TextField()\n",
        deadline
    ));
    assert!(irrelevant(
        path,
        "from django.urls import reverse\nreverse('home')",
        deadline
    ));
    assert!(!irrelevant(
        Path::new("settings/production.py"),
        "DEBUG = True",
        deadline
    ));
    for src in [
        "from django.urls import reverse\nreverse = other",
        "from django.urls import reverse as alias\nalias('home')",
        "from django.urls import reverse\nreverse(x for x in xs)",
        "from django.urls import reverse\nreverse(\n    'home', # name\n)",
        "from django.urls import reverse\nreverse('home')\nrequests.get(url)",
        "from pickle import loads\nloads(data)",
        "import numpy as np\nnp.load(data, allow_pickle=True)",
        "from logging import info as emit\nemit(token)",
        "from yaml import *",
        "from django.db.models import RawSQL",
        "from django.db.models import (\n    Q,\n    RawSQL,\n)",
        "x = f'{value:{requests.get(url)}}'",
        "def f(arg=ssl.PROTOCOL_TLSv1): pass",
        "app.config['SECRET_KEY'] = value",
        "app.config.update(SECRET_KEY=value)",
        "app.run(debug=True)",
        "app.secret_key = value",
        "CORS_ALLOW_CREDENTIALS = True",
        "x = items[*args]",
        "def f(x: tuple[*Ts]): pass",
        "def f(*args: *Ts): pass",
        "from . helpers import run_task",
        "def broken(: pass",
        "x = (",
        "(handler)(data)",
    ] {
        assert!(!irrelevant(path, src, deadline));
    }
}
