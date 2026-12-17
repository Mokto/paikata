use super::{patterns::module, policy};
use ruff_python_ast::{
    Alias, Expr, ExprCall, Stmt,
    visitor::{self, Visitor},
};
use ruff_text_size::Ranged;
use std::{path::Path, time::Instant};

// Only a negative proof. A possible policy entry point, an unsupported
// construct or a failed parse must still run the original evaluator.
pub(super) fn irrelevant(path: &Path, src: &str, deadline: Instant) -> bool {
    if path.ends_with("settings.py")
        || path.parent().is_some_and(|p| p.ends_with("settings"))
        || src.contains("PROTOCOL_")
        || src.contains("_METHOD")
        || src.contains("CORS_")
    {
        return false;
    }
    let Some(parsed) = crate::parsers::py::validated(src, deadline, super::relevant_import) else {
        return false;
    };
    let mut candidates = Candidates {
        src,
        found: false,
        calls: 0,
    };
    candidates.visit_body(parsed.suite());
    !candidates.found
}

struct Candidates<'a> {
    src: &'a str,
    found: bool,
    calls: usize,
}

impl Candidates<'_> {
    fn call(&self, call: &ExprCall) -> bool {
        if call.start() != call.func.start() {
            return true;
        }
        let name = &self.src[call.func.range()];
        let method = match &*call.func {
            Expr::Name(_) => name,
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
                    imported == "*" && module(name) || super::relevant_import(name, imported)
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
    let path = Path::new("app.py");
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    assert!(irrelevant(
        path,
        "from django.db import models\nclass Café(models.Model):\n    name = models.TextField()\n",
        deadline
    ));
    assert!(!irrelevant(
        Path::new("settings/production.py"),
        "DEBUG = True",
        deadline
    ));
    for src in [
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
