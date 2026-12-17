use crate::parsers::py::Trees;
use ruff_python_ast::{
    Alias, Expr, ExprContext, ModModule, Stmt,
    token::TokenKind,
    visitor::{self, Visitor},
};
use ruff_python_parser::Parsed;
use ruff_text_size::{Ranged, TextSize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::Path,
    time::Instant,
};

pub(super) fn candidate(rule: &str) -> bool {
    matches!(rule, "flask-debug-enabled" | "python-ssh-auto-add-host-key")
}

#[derive(Default)]
struct Receivers<'a> {
    imports: HashMap<&'a str, (TextSize, bool)>,
    loads: HashSet<TextSize>,
    runs: Vec<(&'a str, &'a Expr)>,
    unrelated: HashSet<(usize, usize)>,
}

impl<'a> Visitor<'a> for Receivers<'a> {
    fn visit_body(&mut self, body: &'a [Stmt]) {
        for pair in body.windows(2) {
            if let [Stmt::Assign(assign), Stmt::Expr(next)] = pair
                && let [Expr::Name(target)] = assign.targets.as_slice()
                && assign.value.is_literal_expr()
                && let Expr::Call(call) = &*next.value
                && let Expr::Attribute(attr) = &*call.func
                && matches!(attr.attr.as_str(), "run" | "set_missing_host_key_policy")
                && let Expr::Name(receiver) = &*attr.value
                && receiver.id == target.id
            {
                self.unrelated
                    .insert((call.start().to_usize(), call.end().to_usize()));
            }
        }
        visitor::walk_body(self, body);
    }

    fn visit_alias(&mut self, alias: &'a Alias) {
        if alias.name.as_str() == "*" {
            self.imports.clear();
        }
    }

    fn visit_expr(&mut self, expr: &'a Expr) {
        match expr {
            Expr::Name(name)
                if name.ctx == ExprContext::Load && self.imports.contains_key(name.id.as_str()) =>
            {
                self.loads.insert(name.start());
            }
            Expr::Attribute(attr)
                if attr.ctx != ExprContext::Load && attr.attr.as_str() == "run" =>
            {
                if let Expr::Name(name) = &*attr.value {
                    self.imports.remove(name.id.as_str());
                }
            }
            Expr::Call(call) if !self.imports.is_empty() => {
                let function = &*call.func;
                let receiver = match function {
                    Expr::Attribute(attr) if attr.attr.as_str() == "run" => &*attr.value,
                    _ => function,
                };
                if let Expr::Name(name) = receiver
                    && let Some(&(offset, direct)) = self.imports.get(name.id.as_str())
                    && offset < name.start()
                    && direct == function.is_name_expr()
                {
                    self.runs.push((name.id.as_str(), expr));
                }
            }
            _ => {}
        }
        visitor::walk_expr(self, expr);
    }
}

pub(super) fn unrelated(parsed: &Parsed<ModModule>, src: &str) -> HashSet<(usize, usize)> {
    let mut receivers = Receivers::default();
    for stmt in parsed.suite() {
        let (names, symbol) = match stmt {
            Stmt::Import(i) => (&i.names, "asyncio"),
            Stmt::ImportFrom(i) if i.level == 0 && i.module.as_deref() == Some("asyncio") => {
                (&i.names, "run")
            }
            _ => continue,
        };
        for alias in names {
            if alias.name.as_str() == symbol {
                let name = alias.asname.as_ref().unwrap_or(&alias.name);
                receivers
                    .imports
                    .insert(name.as_str(), (name.start(), symbol == "run"));
            }
        }
    }
    receivers.visit_body(parsed.suite());
    if !receivers.runs.is_empty() {
        // Parameters, pattern captures and exception aliases aren't all Store expressions.
        for token in parsed.tokens().iter() {
            if token.kind() != TokenKind::Identifier || receivers.loads.contains(&token.start()) {
                continue;
            }
            let name = &src[token.range()];
            if !name.is_ascii() {
                receivers.imports.clear();
                break;
            }
            if receivers
                .imports
                .get(name)
                .is_some_and(|(start, _)| *start != token.start())
            {
                receivers.imports.remove(name);
            }
        }
        for (name, call) in receivers.runs {
            if receivers.imports.contains_key(name) {
                receivers
                    .unrelated
                    .insert((call.start().to_usize(), call.end().to_usize()));
            }
        }
    }
    receivers.unrelated
}

pub(in crate::scanners::opengrep) fn refine(root: &Path, rows: &mut Vec<Value>, deadline: Instant) {
    let mut files = BTreeMap::<&str, Vec<usize>>::new();
    for (i, row) in rows.iter().enumerate() {
        if row["check_id"].as_str().is_some_and(candidate)
            && let Some(file) = row["path"].as_str()
        {
            files.entry(file).or_default().push(i);
        }
    }
    if files.is_empty() {
        return;
    }
    let mut keep = vec![true; rows.len()];
    for (file, indices) in files.into_iter().take(super::super::MAX_EXPLICIT_TARGETS) {
        if Instant::now() >= deadline {
            break;
        }
        let path = Path::new(file);
        if !path.starts_with(root) || !path.canonicalize().is_ok_and(|p| p == path) {
            continue;
        }
        let Ok(bytes) = crate::evidence(path, super::super::MAX_BYTES) else {
            continue;
        };
        let Ok(src) = std::str::from_utf8(&bytes) else {
            continue;
        };
        if src.contains('\0') {
            continue;
        }
        let doc = Trees::default().parse(src, deadline);
        let Some(parsed) = doc.parsed() else {
            continue;
        };
        let ranges = unrelated(parsed, src);
        for i in indices {
            if let (Some(start), Some(end)) = (
                rows[i]["start"]["offset"].as_u64(),
                rows[i]["end"]["offset"].as_u64(),
            ) {
                keep[i] = !ranges.contains(&(start as usize, end as usize));
            }
        }
    }
    let mut keep = keep.into_iter();
    rows.retain(|_| keep.next().unwrap());
}

#[test]
fn fallback_requires_exact_ranges_and_readable_contained_source() -> anyhow::Result<()> {
    use serde_json::json;
    use std::{fs, os::unix::fs::symlink, time::Duration};

    let dir = tempfile::tempdir()?;
    let root = dir.path().canonicalize()?;
    let path = root.join("app.py");
    let link = root.join("link.py");
    let src = "import asyncio\nasyncio.run(main(), debug=True)";
    fs::write(&path, src)?;
    symlink(&path, &link)?;
    let row = |file: &Path, end: usize| {
        json!({
            "path": file, "check_id": "flask-debug-enabled",
            "start": {"offset": 15}, "end": {"offset": end},
        })
    };
    let candidate = row(&path, src.len());
    let mut rows = vec![
        candidate.clone(),
        row(&link, src.len()),
        row(&path, src.len() - 1),
    ];
    let deadline = Instant::now() + Duration::from_secs(5);
    refine(&root, &mut rows, Instant::now());
    assert_eq!(rows.len(), 3);
    refine(&root, &mut rows, deadline);
    assert_eq!(rows, [row(&link, src.len()), row(&path, src.len() - 1)]);
    fs::write(&path, format!("{src}\nif ("))?;
    rows.push(candidate);
    refine(&root, &mut rows, deadline);
    assert_eq!(rows.len(), 3);
    Ok(())
}
