use super::matcher::{Kind, Node, far};
use super::program::Program;
use regex::Regex;
use std::{collections::HashMap, sync::LazyLock, time::Instant};
use tree_sitter as ts;

mod program;

pub(super) fn parse(src: &str, deadline: Instant) -> Option<(Node, Option<usize>, Program)> {
    if Instant::now() >= deadline {
        return None;
    }
    let language = crate::parsers::php::language();
    let mut tree = super::tree(src, &language, deadline)?;
    if tree.root_node().has_error()
        && let Some(fixed) = repair(src, &tree)
    {
        let retried = super::tree(&fixed, &language, deadline)?;
        if !retried.root_node().has_error() {
            tree = retried
        }
    }
    let mut root = Lower::new(src, false).node(tree.root_node(), 0)?;
    constants(&mut root, &mut HashMap::new(), &mut 250_000)?;
    let program = program::build(&root);
    (Instant::now() < deadline).then(|| (root, super::error(&tree), program))
}

// Tree-sitter treats a few contextual identifiers as keywords. Change only
// the grammar's input; lowering still reads names and ranges from the original.
fn repair(src: &str, tree: &ts::Tree) -> Option<String> {
    let mut fixed = src.as_bytes().to_vec();
    let mut cursor = tree.walk();
    'walk: loop {
        let n = cursor.node();
        if n.is_error() {
            let at = n.start_byte();
            let text = &src[at..n.end_byte()];
            let parent = n.parent().map(|p| p.kind());
            let change = match parent {
                Some("arguments") if text == "list:" => Some(at),
                Some("function_call_expression") if text == "\\string" => Some(at + 1),
                Some("member_access_expression") if text.starts_with("class\\") => Some(at),
                Some("program") if text.starts_with("function readonly(") => Some(at + 9),
                // A long block comment after the first line of a heredoc
                // can be tokenized as PHP outside the literal.
                Some("arguments") if text.starts_with("<<<") => n
                    .next_sibling()
                    .filter(|k| k.kind() == "comment" && src[k.byte_range()].starts_with("/*"))
                    .map(|k| k.start_byte()),
                _ => None,
            };
            if let Some(i) = change {
                fixed[i] = b'_'
            }
        }
        if n.has_error() && cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                break 'walk;
            }
        }
    }
    if fixed == src.as_bytes() {
        return None;
    }
    String::from_utf8(fixed).ok()
}

pub(super) fn pattern(text: &str) -> Option<Node> {
    static DOTS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\.\.\.(\s*[}\n]|$)").unwrap());
    let text = text.trim();
    let code = text.replace("<... ", "DEEP__(").replace(" ...>", ")");
    let code = DOTS
        .replace_all(&code, "DOTS__;$1")
        .replace("...", "DOTS__");
    let expr = !text.ends_with([';', '}']) && !text.ends_with("...");
    let src = format!("<?php {code}{}", if expr { ";" } else { "" });
    let tree = super::tree(&src, &crate::parsers::php::language(), far())?;
    if tree.root_node().has_error() {
        return None;
    }
    let mut root = Lower::new(&src, true).node(tree.root_node(), 0)?;
    if root.kids.len() > 1 {
        root.text = "run".into();
        return Some(root);
    }
    let mut n = root.kids.pop()?;
    if expr && n.text == "php.stmt" {
        return n.kids.pop();
    }
    Some(n)
}

pub(super) fn statement(n: &Node) -> Option<(usize, usize, &Node)> {
    if n.kind != Kind::Other {
        return None;
    }
    let value = n.kids.last()?;
    match &*n.text {
        "php.stmt" | "echo_statement" => Some((n.start, n.end, value)),
        "return_statement" => Some((n.start, value.end, value)),
        _ => None,
    }
}

fn literal(n: &Node) -> Option<&Node> {
    match n.kind {
        Kind::Value => n.kids.first(),
        Kind::Lit | Kind::Bool(_) | Kind::Num(_) => Some(n),
        _ => None,
    }
}

type Values = HashMap<super::matcher::Text, Node>;

fn constants(n: &mut Node, vars: &mut Values, left: &mut usize) -> Option<()> {
    let mut value = None;
    match (n.kind, &*n.text, &mut n.kids[..]) {
        (Kind::Name(_), _, _) => value = vars.get(&n.text).cloned(),
        (
            Kind::Other,
            "function_definition"
            | "method_declaration"
            | "anonymous_function"
            | "arrow_function"
            | "class_declaration"
            | "trait_declaration",
            kids,
        ) => {
            let mut local = HashMap::new();
            for k in kids {
                constants(k, &mut local, left)?
            }
        }
        (
            Kind::Other,
            "assignment_expression"
            | "static_variable_declaration"
            | "augmented_assignment_expression",
            [name, rhs],
        ) if matches!(name.kind, Kind::Name(_)) => {
            constants(rhs, vars, left)?;
            if n.text != "augmented_assignment_expression"
                && let Some(v) = literal(rhs)
            {
                vars.insert(name.text.clone(), v.clone());
            } else {
                vars.remove(&name.text);
            }
        }
        (Kind::Other, "if_php" | "conditional_expression", [test, arms @ ..]) => {
            constants(test, vars, left)?;
            for branch in arms {
                *left = left.checked_sub(vars.capacity())?;
                let mut other = vars.clone();
                constants(branch, &mut other, left)?;
                vars.retain(|name, v| {
                    other
                        .get(name)
                        .is_some_and(|k| k.kind == v.kind && k.text == v.text)
                });
            }
        }
        (Kind::Other, "php..", [a, b]) => {
            constants(a, vars, left)?;
            constants(b, vars, left)?;
            if let (Some(a), Some(b)) = (literal(a), literal(b))
                && a.kind == Kind::Lit
                && b.kind == Kind::Lit
                && a.text.len() + b.text.len() <= 4096
            {
                value = Some(Node::new(
                    Kind::Lit,
                    format!("{}{}", &*a.text, &*b.text),
                    n.start,
                    n.end,
                ));
            }
        }
        (_, _, kids) => {
            for k in kids {
                constants(k, vars, left)?
            }
        }
    }
    if let Some(mut v) = value {
        v.start = n.start;
        v.end = n.end;
        let old = std::mem::replace(n, Node::new(Kind::Value, "", n.start, n.end));
        n.kids = vec![v, old];
    }
    Some(())
}

struct Lower<'a> {
    src: &'a str,
    pattern: bool,
    aliases: HashMap<&'a str, &'a str>,
    left: usize,
}

impl<'a> Lower<'a> {
    fn new(src: &'a str, pattern: bool) -> Self {
        Self {
            src,
            pattern,
            aliases: HashMap::new(),
            left: 200_000,
        }
    }

    fn text(&self, n: ts::Node) -> &'a str {
        &self.src[n.byte_range()]
    }

    fn node(&mut self, n: ts::Node, depth: usize) -> Option<Node> {
        if depth > 512 {
            return None;
        }
        self.left = self.left.checked_sub(1)?;
        let raw = self.text(n);
        let at = |kind, text: &str| Node::new(kind, text, n.start_byte(), n.end_byte());
        let group = |kind, text: &str, kids: Vec<Node>| {
            let mut out = at(kind, text);
            out.kids = kids;
            Some(out)
        };
        let other = |tag: &str, kids| group(Kind::Other, tag, kids);
        let tag = n.kind();
        match tag {
            "variable_name" => {
                let meta = self.pattern
                    && raw
                        .strip_prefix('$')
                        .is_some_and(|s| s.starts_with(|c: char| c.is_ascii_uppercase()));
                return Some(at(
                    if meta {
                        Kind::Meta
                    } else {
                        Kind::Name(usize::MAX)
                    },
                    raw,
                ));
            }
            "name" | "qualified_name" | "relative_name" => {
                if self.pattern && raw == "DOTS__" {
                    return Some(at(Kind::Dots, ""));
                }
                let name = raw.trim_start_matches('\\');
                if let Some(full) = self.aliases.get(name) {
                    self.left = self.left.checked_sub(full.len() / 32)?;
                    return Some(at(Kind::Str, full));
                }
                return Some(at(Kind::Str, name));
            }
            "relative_scope" => return Some(at(Kind::Str, raw)),
            "boolean" => return Some(at(Kind::Bool(raw.eq_ignore_ascii_case("true")), "")),
            "integer" | "float" => {
                let v = raw.replace('_', "");
                let number =
                    if let Some(hex) = v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
                        u64::from_str_radix(hex, 16).ok().map(|v| v as f64)
                    } else {
                        v.parse().ok()
                    };
                return Some(at(number.map_or(Kind::Other, Kind::Num), raw));
            }
            "null" => return Some(at(Kind::Null, "")),
            "namespace_definition" => self.aliases.clear(),
            "namespace_use_clause" => {
                if let Some(alias) = n.child_by_field_name("alias")
                    && let Some(name) = n.named_child(0)
                {
                    self.aliases
                        .insert(self.text(alias), self.text(name).trim_start_matches('\\'));
                }
                return Some(at(Kind::Other, "php.import"));
            }
            "string" | "encapsed_string"
                if raw.len() >= 2
                    && raw.ends_with(['\'', '"'])
                    && (self.pattern
                        || n.named_children(&mut n.walk())
                            .all(|k| matches!(k.kind(), "string_content" | "escape_sequence"))) =>
            {
                let start = n.start_byte() + 1;
                let end = n.end_byte() - 1;
                let text = self.src.get(start..end)?;
                return group(
                    Kind::Lit,
                    text,
                    vec![Node::new(Kind::Str, text, start, end)],
                );
            }
            _ => {}
        }
        let mut kids = Vec::new();
        let mut short = false;
        for k in n.named_children(&mut n.walk()) {
            match k.kind() {
                "comment" | "text" => continue,
                "text_interpolation" | "php_tag" => {
                    short = self.text(k).ends_with("<?=");
                    continue;
                }
                _ => {}
            }
            let mut child = self.node(k, depth + 1)?;
            if short && child.text == "php.stmt" {
                child.text = "echo_statement".into();
                short = false;
            }
            kids.push(child);
        }
        match tag {
            "program" | "compound_statement" | "declaration_list" | "colon_block" => {
                group(Kind::List, "block", kids)
            }
            "argument" if n.child_by_field_name("name").is_some() => other("named", kids),
            "argument" | "parenthesized_expression" | "else_clause" | "by_ref"
                if !kids.is_empty() =>
            {
                kids.pop()
            }
            "expression_statement" if kids.len() == 1 => {
                if matches!(kids[0].kind, Kind::Dots | Kind::Meta) {
                    return kids.pop();
                }
                let mut stmt = at(Kind::Other, "php.stmt");
                if !raw.ends_with(';')
                    && let Some(next) = n.next_sibling()
                    && next.kind() == "text_interpolation"
                    && self.text(next).starts_with("?>")
                {
                    stmt.end = next.start_byte() + 2;
                }
                stmt.kids = kids;
                Some(stmt)
            }
            "arguments" => group(Kind::List, "args", kids),
            "function_call_expression" if !self.pattern && kids.len() == 2 => {
                let mut out = at(Kind::Other, tag);
                out.start = kids[0].start;
                out.kids = kids;
                Some(out)
            }
            "function_call_expression"
                if self.pattern && matches!(&kids[..],[f,_] if f.text=="DEEP__") =>
            {
                other("php.deep", vec![kids.pop()?.kids.pop()?]).map(|mut n| {
                    n.kind = Kind::Deep;
                    n
                })
            }
            "array_element_initializer" if kids.len() == 1 => kids.pop(),
            "array_creation_expression" => {
                let mut value = at(Kind::List, "php.array");
                if let Some(open) = n.children(&mut n.walk()).find(|k| k.kind() == "(") {
                    value.start = open.start_byte()
                }
                value.kids = kids;
                Some(value)
            }
            "echo_statement" if matches!(&kids[..],[e] if e.text=="sequence_expression") => {
                other("php.echo_many", kids)
            }
            "cast_expression" if kids.len() == 2 => {
                kids.swap(0, 1);
                other("cast", kids)
            }
            "binary_expression" | "unary_op_expression" => {
                let op = n
                    .child_by_field_name("operator")
                    .or_else(|| n.child(if tag == "binary_expression" { 1 } else { 0 }))?;
                match self.text(op) {
                    "&&" => other("and", kids),
                    "||" => other("or", kids),
                    op => other(&format!("php.{op}"), kids),
                }
            }
            "if_statement" | "else_if_clause" => {
                for arm in kids.iter_mut().skip(1) {
                    if arm.kind != Kind::List || arm.text != "block" {
                        let group = Node::new(Kind::List, "block", arm.start, arm.end);
                        let stmt = std::mem::replace(arm, group);
                        arm.kids.push(stmt);
                    }
                }
                other("if_php", kids)
            }
            "member_call_expression"
            | "scoped_call_expression"
            | "nullsafe_member_call_expression"
                if kids.len() == 3 =>
            {
                let mut out = at(Kind::Other, "member_call_expression");
                out.start = kids[0].start;
                out.kids = kids;
                Some(out)
            }
            "nullsafe_member_access_expression" => other("member_access_expression", kids),
            "cast_type" => Some(at(
                Kind::Str,
                match raw.to_ascii_lowercase().as_str() {
                    "int" | "integer" => "int",
                    "float" | "double" | "real" => "float",
                    _ => raw,
                },
            )),
            _ => other(tag, kids),
        }
    }
}
