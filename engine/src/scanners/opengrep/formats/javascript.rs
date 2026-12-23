mod program;
mod screen;

use super::{
    matcher::{Kind, Node, Text, far},
    program::Program,
};
use crate::parsers;
pub(super) use screen::irrelevant;
use std::{collections::HashMap, time::Instant};
use tree_sitter as ts;

pub(super) fn parse(
    src: &str,
    ext: &str,
    deadline: Instant,
) -> Option<(Node, Option<usize>, Program)> {
    let (tree, error) = match parsers::repaired(src, ext, deadline) {
        Ok(tree) => (tree, src.find('\0')),
        Err(_) if let Some(tree) = repair(src, ext, deadline) => (tree, src.find('\0')),
        Err(_) => {
            let lang = match ext {
                "tsx" => tree_sitter_typescript::LANGUAGE_TSX,
                "ts" | "mts" | "cts" => tree_sitter_typescript::LANGUAGE_TYPESCRIPT,
                _ => tree_sitter_javascript::LANGUAGE,
            };
            let tree = super::tree(src, &lang.into(), deadline)?;
            let error = super::error(&tree).or(Some(0));
            (tree, error)
        }
    };
    let root = tree.root_node();
    let mut node = lower(root, src, false, 0)?;
    imports(&mut node, &mut HashMap::new(), &mut 250_000)?;
    constants(&mut node, &mut HashMap::new(), &mut 250_000)?;
    let program = program::build(root, src, deadline)?;
    Some((node, error, program))
}

fn repair(src: &str, ext: &str, deadline: Instant) -> Option<ts::Tree> {
    if ext == "ts"
        && let Some(tree) = screen::contextual(src, deadline)
    {
        return Some(tree);
    }
    let mut fixed = src.as_bytes().to_vec();
    let mut sites = Vec::new();
    if parsers::ts::EXTENSIONS.contains(&ext) {
        for (start, _) in src.match_indices("import(") {
            let Some(len) = parsers::import_call(&src[start..]) else {
                continue;
            };
            let before = src[..start].trim_end_matches([' ', '\t', '\r', '\n', '(']);
            if !before.ends_with(['<', ':', ',', '=', '|', '&']) && !before.ends_with("readonly") {
                continue;
            }
            if !src[start + len..].starts_with(['.', '[']) {
                continue;
            }
            fixed[start..start + len].fill(b'_');
            sites.push(start);
        }
    } else {
        for (start, _) in src.match_indices("import source ") {
            fixed[start + 7..start + 13].fill(b' ');
            sites.push(start);
        }
    }
    if sites.is_empty() {
        return None;
    }
    let fixed = std::str::from_utf8(&fixed).ok()?;
    let tree = parsers::repaired(fixed, ext, deadline).ok()?;
    for at in sites {
        let n = tree.root_node().descendant_for_byte_range(at, at + 1)?;
        let mut parent = n.parent();
        while let Some(p) = parent.filter(|p| p.kind() == "nested_identifier") {
            parent = p.parent();
        }
        if !matches!(n.kind(), "type_identifier" | "import")
            && !parent.is_some_and(|p| matches!(p.kind(), "nested_type_identifier" | "lookup_type"))
        {
            return None;
        }
    }
    Some(tree)
}

pub(super) fn pattern(text: &str) -> Option<Node> {
    let text = text
        .trim()
        .replace("`$LIT${", "`__PREFIX__${")
        .replace("<... ", "__DEEP__(")
        .replace(" ...>", ")")
        .replace("... return", "...; return")
        .replace("...", "__DOTS__");
    let src = if text.starts_with('{') {
        format!("({text})")
    } else {
        text
    };
    let ext = if src.starts_with('<') { "tsx" } else { "ts" };
    let tree = parsers::tree(&src, ext, far()).ok()?;
    let mut root = lower(tree.root_node(), &src, true, 0)?;
    if root.kids.len() != 1 {
        root.text = "run".into();
        return Some(root);
    }
    let mut node = root.kids.pop()?;
    if node.text == "js.statement" {
        node = node.kids.pop()?;
    }
    Some(node)
}

fn literal(text: &str, start: usize, end: usize) -> Node {
    let mut n = Node::new(Kind::Lit, text, start, end);
    n.kids
        .push(Node::new(Kind::Str, n.text.clone(), start + 1, end - 1));
    n
}

fn lower(n: ts::Node, src: &str, pat: bool, depth: usize) -> Option<Node> {
    if depth > 512 {
        return None;
    }
    let raw = src.get(n.byte_range())?;
    let at = |kind, text: &str| Node::new(kind, text, n.start_byte(), n.end_byte());
    let tag = n.kind();
    let meta = |s: &str| {
        pat && s
            .strip_prefix('$')
            .is_some_and(|s| s.starts_with(|c: char| c.is_ascii_uppercase()))
    };
    let id = |s: &str| {
        if pat && s == "__DOTS__" {
            at(Kind::Dots, "")
        } else {
            at(if meta(s) { Kind::Meta } else { Kind::Str }, s)
        }
    };
    match tag {
        "identifier" | "property_identifier" | "shorthand_property_identifier_pattern" if !pat => {
            return Some(at(Kind::Name(usize::MAX), raw));
        }
        "identifier"
        | "property_identifier"
        | "shorthand_property_identifier"
        | "shorthand_property_identifier_pattern"
        | "type_identifier"
        | "undefined"
        | "this"
        | "super"
        | "meta_property" => return Some(id(raw)),
        "template_string" if pat && raw == "`__DOTS__`" => {
            return Some(at(Kind::Other, "js.template"));
        }
        "string" | "template_string"
            if raw.len() >= 2 && (tag == "string" || !raw.contains("${")) =>
        {
            let text = raw.get(1..raw.len() - 1)?;
            let text = if pat && text == "__DOTS__" {
                "..."
            } else {
                text
            };
            if n.parent().is_some_and(|p| p.kind() == "pair")
                && n.next_sibling().is_some_and(|s| s.kind() == ":")
            {
                let mut key = id(text);
                key.start += 1;
                key.end -= 1;
                return Some(key);
            }
            return Some(literal(text, n.start_byte(), n.end_byte()));
        }
        "true" | "false" => return Some(at(Kind::Bool(tag == "true"), "")),
        "null" => return Some(at(Kind::Null, "")),
        "number" => return Some(at(raw.parse().map_or(Kind::Other, Kind::Num), raw)),
        "regex" => return Some(at(Kind::Other, raw)),
        "string_fragment" if pat && raw == "__PREFIX__" => {
            return Some(at(Kind::Other, "js.prefix"));
        }
        "string_fragment" if pat && raw == "__DOTS__" => return Some(at(Kind::Dots, "")),
        "string_fragment" | "escape_sequence" => return Some(at(Kind::Other, "js.prefix")),
        "interface_declaration"
        | "type_alias_declaration"
        | "type_arguments"
        | "type_parameters" => return Some(at(Kind::Other, "js.type")),
        _ => {}
    }
    let mut kids = Vec::new();
    for k in n.named_children(&mut n.walk()).filter(|k| {
        (!k.is_extra() || k.is_error())
            && !matches!(
                k.kind(),
                "optional_chain" | "type_arguments" | "type_parameters"
            )
    }) {
        let child = lower(k, src, pat, depth + 1)?;
        if matches!(tag, "program" | "statement_block")
            && child.kind == Kind::Other
            && child.text == "js.declarations"
        {
            kids.extend(child.kids)
        } else {
            kids.push(child)
        }
    }
    let (kind, text) = match tag {
        "program" | "statement_block" => (Kind::List, "block"),
        "expression_statement"
            if kids.len() == 1 && (kids[0].kind == Kind::Dots || kids[0].text == "js.assign") =>
        {
            return kids.pop();
        }
        "expression_statement" => (Kind::Other, "js.statement"),
        "template_string"
            if !pat
                && kids
                    .iter()
                    .all(|k| k.kind == Kind::Lit || k.text == "js.prefix") =>
        {
            return Some(literal(raw, n.start_byte(), n.end_byte()));
        }
        "parenthesized_expression" | "template_substitution" if !kids.is_empty() => {
            let mut k = kids.remove(0);
            k.start = n.start_byte();
            k.end = n.end_byte();
            return Some(k);
        }
        "as_expression" | "type_assertion" | "satisfies_expression" if !kids.is_empty() => {
            if tag == "type_assertion" {
                kids.reverse()
            }
            kids.truncate(1);
            (Kind::Other, "cast")
        }
        "instantiation_expression" | "jsx_expression" | "namespace_import" | "type_annotation" => {
            return Some(
                kids.into_iter()
                    .next()
                    .unwrap_or_else(|| at(Kind::Other, tag)),
            );
        }
        "augmented_assignment_expression" if kids.len() == 2 => {
            let mut bin = at(Kind::Other, "js.update");
            bin.kids.push(kids.pop()?);
            kids.push(bin);
            (Kind::Other, "js.assign")
        }
        "arguments" => (Kind::List, "args"),
        "object" | "object_pattern" => (Kind::Map, "object"),
        "array" => (Kind::List, "array"),
        "pair" if kids.len() == 2 => (Kind::Pair, ""),
        "member_expression" if kids.len() == 2 => (
            Kind::Other,
            if n.child_by_field_name("optional_chain").is_some() && kids[1].text != "postMessage" {
                "js.optional"
            } else {
                "dot"
            },
        ),
        "call_expression" if pat && kids.first().is_some_and(|k| k.text == "__DEEP__") => {
            kids = kids.pop()?.kids;
            (Kind::Deep, "")
        }
        "binary_expression" | "unary_expression" => (
            Kind::Other,
            n.child_by_field_name("operator").map_or(tag, |o| o.kind()),
        ),
        "lexical_declaration" | "variable_declaration" => {
            if let Some(first) = kids.first_mut()
                && first
                    .kids
                    .last()
                    .is_some_and(|k| matches!(&*k.text, "function_expression" | "arrow_function"))
            {
                first.start = n.start_byte()
            }
            if kids.len() == 1 {
                return kids.pop();
            }
            (Kind::Other, "js.declarations")
        }
        "variable_declarator" | "assignment_expression" => (Kind::Other, "js.assign"),
        "import_specifier" if kids.len() == 1 => return kids.pop(),
        "pair_pattern" if !pat && kids.len() == 2 => {
            let mut name = kids.remove(0);
            name.kids = kids;
            return Some(name);
        }
        "import_specifier" if kids.len() == 2 => {
            let mut alias = kids.remove(0);
            alias.kids = kids;
            return Some(alias);
        }
        "function_expression" if kids.len() == 2 => (Kind::Other, "arrow_function"),
        "arrow_function"
            if !pat && kids.len() == 2 && kids[1].text != "block" && kids[0].kids.len() == 1 =>
        {
            let mut body = at(Kind::List, "block");
            body.kids.push(kids.pop()?);
            if kids[0].text != "formal_parameters" {
                let mut params = at(Kind::Other, "formal_parameters");
                params.kids.push(kids.pop()?);
                kids.push(params)
            }
            kids.push(body);
            (Kind::Other, tag)
        }
        "decorator" if !pat && kids.len() == 1 && matches!(kids[0].kind, Kind::Name(_)) => {
            let mut call = at(Kind::Other, "call_expression");
            call.kids = kids;
            call.kids.push(at(Kind::List, "args"));
            kids = vec![call];
            (Kind::Other, tag)
        }
        "if_statement" => {
            for body in kids.iter_mut().skip(1) {
                if body.text != "block" {
                    let mut block = Node::new(Kind::List, "block", body.start, body.end);
                    std::mem::swap(body, &mut block);
                    body.kids.push(block);
                }
            }
            (Kind::Other, tag)
        }
        "required_parameter" | "optional_parameter" if kids.len() == 1 => return kids.pop(),
        "method_definition" | "function_declaration" => {
            kids.retain(|k| k.text != "accessibility_modifier" && k.text != "decorator");
            if let Some(params) = kids.iter().position(|k| k.text == "formal_parameters")
                && kids.last().is_some_and(|k| k.text == "block")
                && kids.len() > params + 2
            {
                kids.drain(params + 1..kids.len() - 1);
            }
            (Kind::Other, "js.function")
        }
        "arrow_function" if kids.len() == 2 && kids[0].text != "formal_parameters" => {
            let mut params = at(Kind::Other, "formal_parameters");
            params.kids.push(kids.remove(0));
            kids.insert(0, params);
            (Kind::Other, tag)
        }
        "jsx_element"
            if kids
                .first()
                .is_some_and(|k| k.text == "js.jsx" && k.kids.len() == 2) =>
        {
            let mut open = kids.remove(0);
            open.end = n.end_byte();
            open.kids[1].kids.extend(kids);
            return Some(open);
        }
        "jsx_self_closing_element" | "jsx_opening_element" => {
            let mut attrs = at(Kind::Map, "attributes");
            if !kids.is_empty() {
                attrs.kids = kids.split_off(1)
            }
            if pat {
                attrs.kids.push(at(Kind::Dots, ""))
            }
            kids.push(attrs);
            (Kind::Other, "js.jsx")
        }
        _ => (Kind::Other, tag),
    };
    let mut out = at(kind, text);
    out.kids = kids;
    Some(out)
}

fn imports(n: &mut Node, names: &mut HashMap<Text, Node>, left: &mut usize) -> Option<()> {
    if n.kind == Kind::Lit {
        return Some(());
    }
    if matches!(n.kind, Kind::Name(_)) {
        if let Some(full) = names.get(&n.text) {
            let mut entry = Node::new(Kind::Other, super::matcher::IMPORT, n.start, n.end);
            entry.kids.push(full.clone());
            if full.kind == Kind::Other
                && full.text == "dot"
                && matches!(
                    &*full.kids[0].text,
                    "child_process"
                        | "node:child_process"
                        | "vm"
                        | "node:vm"
                        | "fs"
                        | "node:fs"
                        | "fs-extra"
                        | "promises"
                        | "node-serialize"
                        | "cryo"
                        | "serialize-to-js"
                        | "funcster"
                )
            {
                n.text = full.kids[1].text.clone()
            }
            n.kids.push(entry);
        }
        return Some(());
    }
    if n.text == "import_statement"
        && let [clause, module] = &mut n.kids[..]
        && module.kind == Kind::Lit
    {
        let base = Node::new(Kind::Str, module.text.rsplit('/').next()?, 0, 0);
        for k in &mut clause.kids {
            if k.text == "named_imports" {
                for spec in &mut k.kids {
                    let local = spec.kids.pop().unwrap_or_else(|| spec.clone());
                    let mut full = Node::new(Kind::Other, "dot", 0, 0);
                    let mut receiver = base.clone();
                    if local.text == spec.text {
                        receiver.start = spec.start;
                        receiver.end = spec.end;
                    }
                    full.kids = vec![receiver, spec.clone()];
                    spec.kind = Kind::Name(usize::MAX);
                    names.insert(local.text, full);
                }
            } else if matches!(k.kind, Kind::Name(_)) {
                names.insert(k.text.clone(), base.clone());
            }
        }
        return Some(());
    }
    if n.text == "js.assign"
        && let [name, call] = &n.kids[..]
        && call.text == "call_expression"
        && let [require, args] = &call.kids[..]
        && require.text == "require"
        && let [module] = &args.kids[..]
        && module.kind == Kind::Lit
    {
        if name.kind == Kind::Map
            && matches!(
                &*module.text,
                "child_process"
                    | "node:child_process"
                    | "vm"
                    | "node:vm"
                    | "fs"
                    | "node:fs"
                    | "fs-extra"
                    | "fs/promises"
                    | "node:fs/promises"
            )
        {
            for spec in &name.kids {
                if let Some(local) = spec
                    .kids
                    .first()
                    .filter(|_| matches!(spec.kind, Kind::Name(_)))
                {
                    let mut full = Node::new(Kind::Other, "dot", 0, 0);
                    full.kids = vec![
                        Node::new(Kind::Str, module.text.clone(), 0, 0),
                        Node::new(Kind::Str, spec.text.clone(), 0, 0),
                    ];
                    names.insert(local.text.clone(), full);
                }
            }
        } else if matches!(name.kind, Kind::Name(_)) {
            names.insert(
                name.text.clone(),
                Node::new(Kind::Str, module.text.clone(), 0, 0),
            );
        }
    }
    if n.text == "block"
        && !names.is_empty()
        && n.kids
            .iter()
            .any(|k| k.text == "import_statement" || k.text == "js.assign")
    {
        *left = left.checked_sub(names.capacity())?;
        let mut inner = names.clone();
        for k in &mut n.kids {
            imports(k, &mut inner, left)?
        }
    } else {
        for (i, k) in n.kids.iter_mut().enumerate() {
            if n.kind == Kind::Pair && i == 0 || n.text == "dot" && i == 1 {
                continue;
            }
            imports(k, names, left)?
        }
    }
    Some(())
}

fn constants(n: &mut Node, vars: &mut HashMap<Text, Node>, left: &mut usize) -> Option<()> {
    if matches!(n.kind, Kind::Name(_)) {
        if let Some(value) = vars.get(&n.text) {
            let old = std::mem::replace(n, Node::new(Kind::Value, "", n.start, n.end));
            n.kids = vec![value.clone(), old];
        }
        return Some(());
    }
    if n.kind == Kind::Lit {
        return Some(());
    }
    if n.text == "js.assign"
        && let [name, value] = &mut n.kids[..]
        && matches!(name.kind, Kind::Name(_))
    {
        constants(value, vars, left)?;
        let literal = if value.kind == Kind::Value {
            &value.kids[0]
        } else {
            value
        };
        if matches!(
            literal.kind,
            Kind::Lit | Kind::Bool(_) | Kind::Num(_) | Kind::Null
        ) {
            vars.insert(name.text.clone(), literal.clone());
        } else {
            vars.remove(&name.text);
        }
        return Some(());
    }
    if n.text == "if_statement"
        && let [test, yes, rest @ ..] = &mut n.kids[..]
    {
        constants(test, vars, left)?;
        *left = left.checked_sub(vars.capacity())?;
        let mut other = vars.clone();
        constants(yes, vars, left)?;
        for k in rest {
            constants(k, &mut other, left)?
        }
        vars.retain(|name, v| {
            let Some(b) = other.get(name) else {
                return false;
            };
            if v.kind == Kind::Lit && b.kind == Kind::Lit && b.text != v.text {
                *v = Node::new(Kind::Lit, "\0mixed", 0, 0);
            }
            v.kind == b.kind && (v.text == b.text || v.text == "\0mixed")
        });
        return Some(());
    }
    if matches!(
        &*n.text,
        "js.function" | "arrow_function" | "function_expression" | "switch_statement"
    ) {
        *left = left.checked_sub(vars.capacity())?;
        let mut inner = vars.clone();
        for k in &mut n.kids {
            constants(k, &mut inner, left)?
        }
        if n.text == "switch_statement" {
            vars.retain(|name, v| {
                inner
                    .get(name)
                    .is_some_and(|b| b.kind == v.kind && b.text == v.text)
            });
        }
        return Some(());
    }
    for (i, k) in n.kids.iter_mut().enumerate() {
        if n.kind == Kind::Pair && i == 0 || n.text == "dot" && i == 1 {
            continue;
        }
        constants(k, vars, left)?
    }
    if n.text == "template_string"
        && n.kids
            .iter()
            .all(|k| k.text == "js.prefix" || k.kind == Kind::Value && k.kids[0].kind == Kind::Lit)
    {
        let original = std::mem::replace(n, Node::new(Kind::Value, "", n.start, n.end));
        n.kids = vec![Node::new(Kind::Lit, "\0template", n.start, n.end), original];
    }
    if n.text == "+"
        && let [a, b] = &n.kids[..]
    {
        let a = if a.kind == Kind::Value { &a.kids[0] } else { a };
        let b = if b.kind == Kind::Value { &b.kids[0] } else { b };
        if a.kind == Kind::Lit && b.kind == Kind::Lit && a.text.len() + b.text.len() < 4096 {
            *left = left.checked_sub(a.text.len() + b.text.len())?;
            let mut v = Node::new(
                Kind::Lit,
                format!("{}{}", &*a.text, &*b.text),
                n.start,
                n.end,
            );
            v.kids.push(Node::new(Kind::Str, v.text.clone(), 0, 0));
            let original = std::mem::replace(n, Node::new(Kind::Value, "", n.start, n.end));
            n.kids = vec![v, original];
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    fn hits(src: &str) -> BTreeSet<(&'static str, usize)> {
        super::super::found("file.ts", src)
            .0
            .into_iter()
            .filter(|(id, _, _)| {
                super::super::flows(super::super::Language::JavaScript)
                    .list
                    .iter()
                    .any(|f| f.id[..] == **id)
            })
            .map(|(rule, start, _)| {
                (
                    rule.strip_prefix("node-").unwrap_or(rule),
                    1 + src[..start].matches('\n').count(),
                )
            })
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
    fn module_writes_and_callback_initializers() {
        for (src, expected) in [
            (
                "let url;function send(){fetch(url)}function set(req){url=req.query.x;}",
                true,
            ),
            (
                "let url;function set(req){url=req.query.x;url='ok'}function send(){fetch(url)}",
                false,
            ),
            (
                "let url;function set(req){let url=req.query.x;}function send(){fetch(url)}",
                false,
            ),
            (
                "let url='';function set(req){url=req.query.x;}function send(){fetch(url)}",
                false,
            ),
            (
                "let url;function set(req){url=req.query.x;}app.get('/',(req,res)=>{fetch(url)})",
                false,
            ),
            (
                "let url;function set(req){url=req.query.x;}const send=()=>{fetch(url)}",
                true,
            ),
        ] {
            assert_eq!(hits(src).contains(&("ssrf", 1)), expected);
        }
        let src = "function f(x){return {v:'safe'}}\nconst app=server.get('/',(req,res)=>{const {v}=f(req.query.x);res.send(v)})\nfunction run(req,res){const {v}=f(req.query.x);res.send(v)}";
        assert_eq!(hits(src), BTreeSet::from([("reflected-xss", 2)]));
    }

    #[test]
    fn recovered_types_keep_original_locations() {
        for (file, prefix) in [
            (
                "app.ts",
                "type T = Pick<import('mod')['K'], import('mod').A.B>;",
            ),
            ("app.ts", "const using = new Map(); using.set(1,2);"),
            ("app.js", "import source wasm from './mod.wasm';"),
        ] {
            let src = format!("{prefix}\nnew Function(body);");
            let start = prefix.len() + 1;
            assert_eq!(
                super::super::found(file, &src),
                (vec![("js-dynamic-function", start, src.len() - 1)], None)
            );
        }
        let src = "type T = Pick<import('mod')['K'], >;\nnew Function(body);\nconst bad = ;";
        let (rows, error) = super::super::found("app.ts", src);
        assert!(error.is_some());
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, "js-dynamic-function");
    }

    #[test]
    fn decorated_parameters_are_sources() {
        let src = "import * as fs from 'fs';\nclass A {\n  a(@/* x */Body() name: string) {\n    return fs.readFileSync(name);\n  }\n  b(name: string) {\n    return fs.readFileSync(name);\n  }\n}\n";
        assert_eq!(hits(src), BTreeSet::from([("path-traversal", 4)]));
    }
}
