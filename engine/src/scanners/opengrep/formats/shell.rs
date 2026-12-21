//! Lowers shell scripts to the shared tree.
use super::matcher::{Kind, Node};
use std::{ops::Range, time::Instant};
use tree_sitter as ts;

/// The commands, pipelines and assignments of a script, and the offset of its first syntax error.
pub(super) fn parse(src: &str, pattern: bool, deadline: Instant) -> Option<(Node, Option<usize>)> {
    let owned;
    let src = if pattern {
        owned = src
            .replace("...", "DOTS")
            .replace('$', "META_")
            .replace("META_(", "$(");
        &owned
    } else {
        src
    };
    let language = tree_sitter_bash::LANGUAGE.into();
    // Two readings of the grammar lose commands: a line break as a space between two words, and a
    // redirect after an assignment as the start of a command. Edit the text, keeping every offset.
    let mut plain = src.to_owned();
    let mut tree = super::tree(&plain, &language, deadline)?;
    for _ in 0..64 {
        let mut edits = Vec::new();
        misread(tree.root_node(), plain.as_bytes(), &mut edits);
        if edits.is_empty() {
            break;
        }
        for (range, with) in edits {
            let len = range.len();
            plain.replace_range(range, &with.repeat(len));
        }
        tree = super::tree(&plain, &language, deadline)?;
    }
    let root = tree.root_node();
    let mut out = Node::new(Kind::Map, "", 0, src.len());
    Lower {
        src: src.as_bytes(),
        pattern,
    }
    .walk(root, &mut out);
    Some((out, super::error(&tree)))
}

fn misread(n: ts::Node, src: &[u8], out: &mut Vec<(Range<usize>, &'static str)>) {
    let mut c = n.walk();
    let k: Vec<_> = n.children(&mut c).collect();
    for w in k.windows(2).filter(|_| n.kind() == "command") {
        if w[0].kind() == "variable_assignment"
            && matches!(w[1].kind(), "file_redirect" | "herestring_redirect")
            && !w[1].has_error()
            && !src[w[1].byte_range()].contains(&b'(')
        {
            out.push((w[1].byte_range(), " "));
            continue;
        }
        // A heredoc's body ends its line.
        if w[0].kind() == "heredoc_redirect" {
            continue;
        }
        let gap = w[0].end_byte()..w[1].start_byte();
        if let Some(i) = src[gap.clone()].iter().position(|b| *b == b'\n') {
            let at = gap.start + i;
            if i == 0 || !matches!(src[at - 1], b'\\' | b'\r') {
                out.push((at..at + 1, ";"));
            }
        }
    }
    for k in k {
        misread(k, src, out)
    }
}

struct Lower<'a> {
    src: &'a [u8],
    pattern: bool,
}

fn kids(n: ts::Node) -> Vec<ts::Node> {
    let mut c = n.walk();
    n.named_children(&mut c)
        .filter(|k| k.kind() != "comment")
        .collect()
}

impl Lower<'_> {
    fn text(&self, n: ts::Node) -> &str {
        n.utf8_text(self.src).unwrap_or("")
    }

    /// Adds the commands, pipelines and assignments of a statement.
    fn walk(&self, n: ts::Node, out: &mut Node) {
        match n.kind() {
            "command" => {
                let k = kids(n);
                let words = k
                    .iter()
                    .any(|k| k.kind() == "command_name" && !k.byte_range().is_empty());
                match k[..] {
                    // An assignment with only redirects.
                    [a, ..] if !words => {
                        if k.iter()
                            .filter(|k| k.kind() == "variable_assignment")
                            .count()
                            == 1
                        {
                            self.walk(a, out)
                        }
                    }
                    [a, b, ..]
                        if a.kind() == "variable_assignment" && b.kind().ends_with("_redirect") =>
                    {
                        self.walk(a, out)
                    }
                    _ => out.kids.push(self.command(n)),
                }
            }
            // Opengrep reads only the later stages of pipelines in an `until` loop.
            "while_statement" if self.text(n).starts_with("until") => self.until(n, out),
            "pipeline" => {
                let (pipe, rest) = self.pipeline(n);
                out.kids.push(pipe);
                for k in rest {
                    self.walk(k, out)
                }
            }
            "variable_assignment"
                if self.src[n.byte_range()].windows(2).any(|w| w == b"+=")
                    && n.child(1).is_some_and(|c| c.kind() == "+=") =>
            {
                if let Some(v) = n.named_child(1) {
                    let v = self.word(v);
                    out.kids.extend(v.kids)
                }
            }
            "variable_assignment" => out.kids.push(self.assign(n)),
            // Opengrep doesn't read commands inside these.
            "test_command" | "expansion" | "array" | "arithmetic_expansion" => {}
            _ => {
                let mut assigned: Option<usize> = None;
                for k in kids(n) {
                    let from = out.kids.len();
                    // Opengrep reads `A=1 B=2; c` as one command.
                    let start = assigned.take();
                    self.walk(k, out);
                    if let Some(start) = start
                        && let Some(c) = out.kids.get_mut(from)
                        && c.kind != Kind::Pair
                    {
                        c.start = start
                    }
                    if k.kind() == "variable_assignments" {
                        assigned = Some(k.start_byte())
                    }
                }
            }
        }
    }

    fn until(&self, n: ts::Node, out: &mut Node) {
        for k in kids(n) {
            if k.kind() == "pipeline" {
                out.kids.extend(self.pipeline(k).0.kids.into_iter().skip(1))
            } else {
                self.until(k, out)
            }
        }
    }

    /// The stages, and the statements the grammar nests in the last one: it reads
    /// `a | b | c || d` as `a | (b | c || d)`.
    fn pipeline<'t>(&self, n: ts::Node<'t>) -> (Node, Vec<ts::Node<'t>>) {
        let mut rest = Vec::new();
        let mut out = Node::new(Kind::Pipe, "", n.start_byte(), n.end_byte());
        for k in kids(n) {
            match k.kind() {
                "pipeline" => {
                    let (p, r) = self.pipeline(k);
                    out.kids.extend(p.kids);
                    rest.extend(r)
                }
                "list" | "redirected_statement"
                    if kids(k).first().is_some_and(|k| k.kind() == "pipeline") =>
                {
                    let mut parts = kids(k).into_iter();
                    let (p, r) = self.pipeline(parts.next().unwrap());
                    out.kids.extend(p.kids);
                    rest.extend(r.into_iter().chain(parts));
                }
                "command" => {
                    let c = self.command(k);
                    out.kids.push(
                        if self.pattern && c.kids.len() == 1 && c.kids[0].kind == Kind::Dots {
                            c.kids[0].clone()
                        } else {
                            c
                        },
                    )
                }
                "redirected_statement"
                    if k.named_child(0).is_some_and(|c| c.kind() == "command") =>
                {
                    out.kids.push(self.command(k.named_child(0).unwrap()));
                }
                _ => {
                    let mut o = Node::new(Kind::Other, "", k.start_byte(), k.end_byte());
                    self.walk(k, &mut o);
                    out.kids.push(o)
                }
            }
        }
        out.end = out.kids.last().map_or(out.end, |k| k.end);
        (out, rest)
    }

    fn assign(&self, n: ts::Node) -> Node {
        let k = kids(n);
        // Opengrep ends a quoted value before its closing quote.
        let quoted = k.last().is_some_and(|v| v.kind() == "string");
        let mut out = Node::new(
            Kind::Pair,
            "",
            n.start_byte(),
            n.end_byte() - usize::from(quoted),
        );
        out.kids.push(self.word(k[0]));
        out.kids.push(k.get(1).map_or_else(
            || Node::new(Kind::Null, "", n.end_byte(), n.end_byte()),
            |v| self.word(*v),
        ));
        out
    }

    fn command(&self, n: ts::Node) -> Node {
        let mut out = Node::new(Kind::List, "", n.start_byte(), n.end_byte());
        for k in kids(n) {
            if k.kind() == "variable_assignment" || k.kind().ends_with("_redirect") {
                continue;
            }
            out.kids.push(self.word(if k.kind() == "command_name" {
                k.named_child(0).unwrap_or(k)
            } else {
                k
            }));
        }
        out.end = out.kids.last().map_or(out.end, |k| k.end);
        out
    }

    fn word(&self, n: ts::Node) -> Node {
        let t = self.text(n);
        let node = |kind, t: &str| Node::new(kind, t, n.start_byte(), n.end_byte());
        if self.pattern {
            if t == "DOTS" {
                return node(Kind::Dots, "");
            }
            if let Some(m) = t.strip_prefix("META_") {
                return node(Kind::Meta, &format!("${m}"));
            }
        }
        let inner = t
            .strip_prefix('"')
            .and_then(|t| t.strip_suffix('"'))
            .filter(|_| n.kind() == "string");
        let mut out = node(Kind::Str, inner.unwrap_or(t));
        if n.kind() == "expansion" {
            out.text = "${".into();
            return out;
        }
        let parts = kids(n);
        if parts
            .iter()
            .any(|k| matches!(k.kind(), "command_substitution" | "process_substitution"))
            || matches!(n.kind(), "command_substitution" | "process_substitution")
        {
            for k in parts {
                if n.kind() == "string" && k.kind() != "command_substitution" {
                    out.kids.push(Node::new(
                        Kind::Other,
                        self.text(k),
                        k.start_byte(),
                        k.end_byte(),
                    ))
                } else {
                    self.walk(k, &mut out)
                }
            }
            out.text = n.kind().into();
        }
        out
    }
}
