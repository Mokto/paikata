//! Lowers Terraform to the shared tree.
use super::matcher::{Kind, Node};
use std::{collections::HashMap, time::Instant};
use tree_sitter as ts;

type Constants = HashMap<String, Option<Node>>;

/// The file as one body, and the offset of its first syntax error.
pub(super) fn parse(src: &str, pattern: bool, deadline: Instant) -> Option<(Node, Option<usize>)> {
    let owned;
    let src = if pattern {
        owned = src.replace("...", "DOTS = DOTS\n").replace('$', "META_");
        &owned
    } else {
        src
    };
    let tree = super::tree(src, &tree_sitter_hcl::LANGUAGE.into(), deadline)?;
    let error = super::error(&tree);
    let text = src;
    let src = src.as_bytes();
    let root = tree.root_node();
    let lower = Lower {
        src,
        pattern,
        constants: if pattern {
            HashMap::new()
        } else {
            constants(root, src)
        },
    };
    let mut out = Node::new(Kind::Map, "", root.start_byte(), root.end_byte());
    lower.body(root, &mut out);
    // The grammar can read everything after an error as one string. Read later resources alone.
    if error.is_some() {
        let mut at = 0;
        for line in text.split_inclusive('\n') {
            let start = at;
            at += line.len();
            if !line.starts_with("resource ") || out.kids.iter().any(|k| k.start == start) {
                continue;
            }
            let end = text[start..]
                .find("\n}")
                .map_or(text.len(), |i| start + i + 2);
            let blank = format!("{}{}", " ".repeat(start), &text[start..end]);
            let part = super::tree(&blank, &tree_sitter_hcl::LANGUAGE.into(), deadline)?;
            if !part.root_node().has_error() {
                lower.body(part.root_node(), &mut out);
            }
        }
    }
    Some((out, error))
}

fn kids(n: ts::Node) -> Vec<ts::Node> {
    let mut c = n.walk();
    n.named_children(&mut c)
        .filter(|k| k.kind() != "comment")
        .collect()
}
fn text<'a>(n: ts::Node, src: &'a [u8]) -> &'a str {
    n.utf8_text(src).unwrap_or("")
}

/// Top-level `variable` defaults and `locals` with one literal definition.
fn constants(root: ts::Node, src: &[u8]) -> Constants {
    let plain = Lower {
        src,
        pattern: false,
        constants: HashMap::new(),
    };
    let mut out = Constants::new();
    // A repeated variable has no value; the last local wins.
    let mut add = |name: String, v: Node| {
        let v = matches!(v.kind, Kind::Str | Kind::Bool(_) | Kind::Num(_)).then_some(v);
        let repeated = name.starts_with("var.") && out.contains_key(&name);
        out.insert(name, v.filter(|_| !repeated));
    };
    let blocks = kids(root)
        .into_iter()
        .flat_map(|b| if b.kind() == "body" { kids(b) } else { vec![b] });
    for b in blocks.filter(|b| b.kind() == "block") {
        let parts = kids(b);
        let body = parts.iter().find(|k| k.kind() == "body");
        let attrs = body
            .map(|b| kids(*b))
            .unwrap_or_default()
            .into_iter()
            .filter(|a| a.kind() == "attribute")
            .map(kids)
            .filter(|a| a.len() == 2);
        match text(parts[0], src) {
            "variable" if parts[1].kind() == "string_lit" => {
                for a in attrs {
                    if text(a[0], src) == "default" {
                        add(
                            format!("var.{}", text(parts[1], src).trim_matches('"')),
                            plain.value(a[1]),
                        )
                    }
                }
            }
            "locals" => {
                for a in attrs {
                    add(format!("local.{}", text(a[0], src)), plain.value(a[1]))
                }
            }
            _ => {}
        }
    }
    out
}

struct Lower<'a> {
    src: &'a [u8],
    pattern: bool,
    constants: Constants,
}

impl Lower<'_> {
    fn node(&self, kind: Kind, t: &str, n: ts::Node) -> Node {
        Node::new(kind, t, n.start_byte(), n.end_byte())
    }

    fn body(&self, n: ts::Node, out: &mut Node) {
        for k in kids(n) {
            match k.kind() {
                "body" | "ERROR" => self.body(k, out),
                "attribute" => {
                    let parts = kids(k);
                    let (Some(name), Some(value)) = (parts.first(), parts.last()) else {
                        continue;
                    };
                    let name = text(*name, self.src);
                    if self.pattern && name == "DOTS" {
                        out.kids.push(self.node(Kind::Dots, "", k));
                        continue;
                    }
                    // Opengrep matches the first of repeated attributes.
                    if out
                        .kids
                        .iter()
                        .any(|p| p.kind == Kind::Pair && p.kids[0].text == name)
                    {
                        continue;
                    }
                    let mut pair = self.node(Kind::Pair, "", k);
                    pair.kids = vec![self.node(Kind::Other, name, parts[0]), self.value(*value)];
                    out.kids.push(pair);
                }
                "block" => out.kids.push(self.block(k)),
                _ => {}
            }
        }
    }

    fn block(&self, n: ts::Node) -> Node {
        let mut out = self.node(Kind::Block, "", n);
        let mut body = self.node(Kind::Map, "", n);
        for (i, k) in kids(n).into_iter().enumerate() {
            match k.kind() {
                "identifier" => {
                    let t = text(k, self.src);
                    out.kids.push(match t.strip_prefix("META_") {
                        Some(m) if self.pattern => self.node(Kind::Meta, &format!("${m}"), k),
                        _ => self.node(if i == 0 { Kind::Other } else { Kind::Null }, t, k),
                    })
                }
                "string_lit" => {
                    out.kids
                        .push(self.node(Kind::Str, text(k, self.src).trim_matches('"'), k))
                }
                "body" => self.body(k, &mut body),
                _ => {}
            }
        }
        out.kids.push(body);
        out
    }

    fn value(&self, n: ts::Node) -> Node {
        let t = text(n, self.src);
        let other = || self.node(Kind::Other, t, n);
        if self.pattern
            && let Some(m) = t.strip_prefix("META_")
        {
            return self.node(Kind::Meta, &format!("${m}"), n);
        }
        let k = kids(n);
        match n.kind() {
            "bool_lit" => self.node(Kind::Bool(t == "true"), "", n),
            "numeric_lit" => t
                .parse()
                .map_or_else(|_| other(), |v| self.node(Kind::Num(v), "", n)),
            "string_lit" | "quoted_template" | "heredoc_template" => {
                let parts: Vec<_> = k
                    .iter()
                    .filter(|k| {
                        !k.kind().starts_with("quoted_template_")
                            && !k.kind().starts_with("heredoc_")
                    })
                    .collect();
                match parts[..] {
                    [p] if p.kind() == "template_interpolation" && kids(*p).len() == 3 => {
                        let v = self.value(kids(*p)[1]);
                        if v.kind == Kind::Str { v } else { other() }
                    }
                    [p] if p.kind() == "template_literal" => match text(*p, self.src).trim() {
                        "true" => self.node(Kind::Bool(true), "", n),
                        "false" => self.node(Kind::Bool(false), "", n),
                        s => self.node(Kind::Str, s, n),
                    },
                    _ => other(),
                }
            }
            "variable_expr" => other(),
            "expression" if k.len() == 2 && k[0].kind() == "variable_expr" => {
                match self.constants.get(t) {
                    Some(Some(v)) => v.clone(),
                    _ => other(),
                }
            }
            // Opengrep folds these operators on literals.
            "unary_operation" | "binary_operation" => {
                let bools: Vec<_> = k.iter().map(|k| self.value(*k).kind).collect();
                let op = |s: &str| {
                    let mut c = n.walk();
                    n.children(&mut c).any(|c| c.kind() == s)
                };
                match bools[..] {
                    [Kind::Bool(a)] if op("!") => self.node(Kind::Bool(!a), "", n),
                    [Kind::Bool(a), Kind::Bool(b)] if op("&&") => {
                        self.node(Kind::Bool(a && b), "", n)
                    }
                    [Kind::Bool(a), Kind::Bool(b)] if op("||") => {
                        self.node(Kind::Bool(a || b), "", n)
                    }
                    _ => other(),
                }
            }
            "operation" if k.len() == 1 => self.value(k[0]),
            _ if k.len() == 1
                && matches!(n.kind(), "expression" | "literal_value" | "template_expr") =>
            {
                self.value(k[0])
            }
            _ => other(),
        }
    }
}
