use super::{Call, File, Point, Usage, resolve};
use ruff_python_ast::{
    Expr, ExprContext, ModModule, Stmt,
    token::TokenKind,
    visitor::{self, Visitor},
};
use ruff_python_parser::Parsed;
use ruff_text_size::{Ranged, TextSize};
use std::collections::HashSet;

pub(in crate::parsers) fn ruff_usages<'a>(
    src: &'a str,
    parsed: &Parsed<ModModule>,
) -> Option<Vec<Usage<'a>>> {
    if src.contains('\0') {
        return None;
    }
    let mut file = File::default();
    let mut lines = vec![0];
    lines.extend(src.match_indices('\n').map(|(i, _)| i + 1));
    let point = |offset: TextSize| {
        let row = lines.partition_point(|&start| start <= offset.to_usize()) - 1;
        Point::new(row, offset.to_usize() - lines[row])
    };
    let mut calls = Calls {
        left: HashSet::new(),
        src,
        file: &mut file,
        point,
        exempt: HashSet::new(),
        supported: true,
    };
    for stmt in parsed.suite() {
        let (module, names) = match stmt {
            Stmt::Import(i) if !i.is_lazy => (None, &i.names),
            Stmt::ImportFrom(i) if !i.is_lazy => {
                let m = if i.level != 0 {
                    "."
                } else {
                    &src[i.module.as_ref()?.range()]
                };
                if m == "__future__" {
                    return None;
                }
                (Some(m), &i.names)
            }
            _ => {
                calls.visit_stmt(stmt);
                continue;
            }
        };
        for token in parsed.tokens().in_range(stmt.range()) {
            if token.kind() == TokenKind::Identifier {
                calls.exempt.insert(token.start());
            }
        }
        for alias in names {
            let name = &src[alias.name.range()];
            if name == "*" {
                calls.file.wildcard = true;
                continue;
            }
            let local = alias
                .asname
                .as_ref()
                .map_or_else(|| name.split('.').next().unwrap(), |n| &src[n.range()]);
            let package = module.unwrap_or(name);
            if package.starts_with('.') {
                calls.file.shadowed.insert(local);
                continue;
            }
            calls.file.imported(package, point(stmt.start()).row + 1);
            if module.is_none() && name.contains('.') && alias.asname.is_none() {
                calls.file.shadowed.insert(local);
                continue;
            }
            calls.file.bind(local, package, module.map(|_| name));
            calls
                .file
                .scopes
                .insert(local, point(stmt.end())..point(TextSize::of(src)));
        }
    }
    if !calls.supported {
        return None;
    }
    // Match the native resolver's file-wide shadowing rule, including names
    // outside expressions (e.g. parameters, exception aliases and patterns).
    for token in parsed.tokens().iter() {
        if token.kind() == TokenKind::Identifier && !calls.exempt.contains(&token.start()) {
            calls.file.shadowed.insert(&src[token.range()]);
        }
    }
    file.calls.sort_by_key(|call| call.at);
    resolve(file, "py").ok()
}

struct Calls<'a, 'f, F> {
    src: &'a str,
    file: &'f mut File<'a>,
    point: F,
    exempt: HashSet<TextSize>,
    left: HashSet<ruff_text_size::TextRange>,
    supported: bool,
}

impl<'ast, F: Fn(TextSize) -> Point> Visitor<'ast> for Calls<'_, '_, F> {
    fn visit_stmt(&mut self, stmt: &'ast Stmt) {
        match stmt {
            Stmt::Assign(a) => self.left.extend(a.targets.iter().map(Ranged::range)),
            Stmt::AnnAssign(a) => {
                self.left.insert(a.target.range());
            }
            Stmt::AugAssign(a) => {
                self.left.insert(a.target.range());
            }
            Stmt::For(f) => {
                self.left.insert(f.target.range());
            }
            _ => {}
        }
        if matches!(
            stmt,
            Stmt::Import(_) | Stmt::ImportFrom(_) | Stmt::TypeAlias(_) | Stmt::Match(_)
        ) {
            self.supported = false;
        } else if self.supported {
            visitor::walk_stmt(self, stmt);
        }
    }

    fn visit_expr(&mut self, expr: &'ast Expr) {
        if !self.supported {
            return;
        }
        match expr {
            Expr::BinOp(b) => {
                self.left.insert(b.left.range());
            }
            Expr::BoolOp(b) => {
                self.left.insert(b.values[0].range());
            }
            Expr::Attribute(a) if self.left.contains(&a.range()) => {
                // A grouped attribute is not the direct left child in concrete syntax.
                if self.src[a.end().to_usize()..]
                    .trim_start()
                    .starts_with([')', '#', '\\'])
                {
                    self.supported = false;
                }
            }
            Expr::Attribute(a) => {
                if a.ctx != ExprContext::Load || a.start() != a.value.start() {
                    self.supported = false;
                    return;
                }
                self.exempt.insert(a.attr.start());
                if a.value.is_name_expr() {
                    self.exempt.insert(a.value.start());
                }
            }
            Expr::Call(c) => {
                let mut base = &*c.func;
                while let Expr::Attribute(a) = base {
                    base = &a.value;
                }
                if let Expr::Name(name) = base {
                    let function = &self.src[c.func.range()];
                    if c.start() != name.start() {
                        self.supported = false;
                        return;
                    }
                    if function == "getattr"
                        && let Some(Expr::Name(arg)) = c.arguments.args.first()
                    {
                        if !self.src[c.arguments.start().to_usize() + 1..arg.start().to_usize()]
                            .trim()
                            .is_empty()
                        {
                            self.supported = false;
                            return;
                        }
                        self.exempt.insert(arg.start());
                    }
                    self.exempt.insert(name.start());
                    self.file.calls.push(Call {
                        name: &self.src[name.range()],
                        field: c.func.is_attribute_expr().then_some(function),
                        at: (self.point)(c.start()),
                        format_macro: None,
                    });
                }
            }
            _ => {}
        }
        visitor::walk_expr(self, expr);
    }
}

#[test]
fn ruff_and_tree_sitter_agree_on_usage_and_shadowing() {
    use crate::parsers::{parse, py::Trees};
    use std::time::{Duration, Instant};
    let trees = Trees::default();
    let deadline = Instant::now() + Duration::from_secs(5);
    for src in [
        "import requests as q\nq.get(url)\nq.auth and ok",
        "from yaml import full_load as read\nread(data)\ndef f(read): pass",
        "import yaml as y\ngetattr(y, name)\ny.full_load(data)",
        "import numpy as np\nnp.random.load(x)\n",
        "import requests\nrequests.get(url)\nrequests.get = local",
        "from package import café as q\r\nq(x)\r\n",
        "import pkg as q\nq.first() if q.test() else q.last()",
        "from . import a\nimport pkg as p\np.run()\n",
    ] {
        let doc = trees.parse(src, deadline);
        let rows = |items: Vec<Usage<'_>>| {
            items
                .into_iter()
                .map(|u| {
                    (
                        u.module.to_owned(),
                        u.call.map(str::to_owned),
                        u.line,
                        u.dot,
                    )
                })
                .collect::<Vec<_>>()
        };
        let got = ruff_usages(src, doc.parsed().unwrap()).unwrap();
        assert_eq!(rows(got), rows(parse(src, "py", deadline).unwrap()));
    }
    for src in [
        "import pkg as q\nq.load()\n(q.a) + 1",
        "import pkg as q\nq.load()\nmatch x:\n    case q.x: pass",
        "def f():\n    import pkg as q\n    q.load()",
    ] {
        let doc = trees.parse(src, deadline);
        assert!(ruff_usages(src, doc.parsed().unwrap()).is_none());
    }
}
