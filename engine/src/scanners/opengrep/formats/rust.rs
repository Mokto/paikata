use super::{
    matcher::{Kind, Language, Node},
    rules, search,
};
use std::{
    collections::{BTreeSet, HashMap},
    time::Instant,
};
use tree_sitter::Node as Syntax;

fn call(receiver: Node, method: &str, value: bool, start: usize, end: usize) -> Node {
    let mut node = Node::new(Kind::List, "rs.call", start, end);
    node.kids = vec![
        receiver,
        Node::new(Kind::Str, method, 0, 0),
        Node::new(Kind::Bool(value), "", 0, 0),
    ];
    node
}

pub(super) fn pattern(text: &str) -> Option<Node> {
    let (receiver, rest) = text.split_once('.')?;
    let (method, argument) = rest.strip_suffix(')')?.split_once('(')?;
    receiver.strip_prefix('$')?;
    Some(call(
        Node::new(Kind::Meta, receiver, 0, 0),
        method,
        argument.parse().ok()?,
        0,
        0,
    ))
}

pub(in crate::scanners::opengrep) fn ranges(
    root: Syntax,
    src: &str,
    path: &str,
    deadline: Instant,
) -> Option<BTreeSet<(usize, usize, &'static str)>> {
    if !src.contains("danger_accept_invalid_") {
        return Some(BTreeSet::new());
    }
    let mut lower = Lower {
        src,
        deadline,
        left: 500_000,
        calls: Vec::new(),
    };
    lower.visit(root, &mut HashMap::new(), 0)?;
    let rows = search(
        rules(Language::Rust),
        Language::Rust,
        path,
        src,
        &lower.calls,
    )?;
    (Instant::now() < deadline).then_some(rows)
}

#[derive(Clone, Copy, PartialEq)]
enum Value<'a> {
    Bool(bool),
    Import(&'a str),
}

type Bindings<'a> = HashMap<&'a str, Value<'a>>;

struct Lower<'a> {
    src: &'a str,
    deadline: Instant,
    left: usize,
    calls: Vec<Node>,
}

fn first(n: Syntax) -> Option<Syntax> {
    n.named_children(&mut n.walk()).find(|c| !c.is_extra())
}

impl<'a> Lower<'a> {
    fn text(&self, n: Syntax) -> &'a str {
        &self.src[n.byte_range()]
    }

    fn fork(&mut self, vars: &Bindings<'a>) -> Option<Bindings<'a>> {
        self.charge(vars)?;
        Some(vars.clone())
    }

    fn charge(&mut self, vars: &Bindings<'a>) -> Option<()> {
        if Instant::now() >= self.deadline {
            return None;
        }
        self.left = self.left.checked_sub(vars.capacity())?;
        for key in vars.keys() {
            self.left = self.left.checked_sub(key.len())?;
        }
        Some(())
    }

    fn boolean(&self, n: Syntax, vars: &Bindings<'a>, depth: usize) -> Option<bool> {
        if depth > 160 {
            return None;
        }
        let value = |c| self.boolean(c, vars, depth + 1);
        match n.kind() {
            "boolean_literal" => self.text(n).parse().ok(),
            "identifier" => match vars.get(self.text(n))? {
                Value::Bool(b) => Some(*b),
                _ => None,
            },
            "parenthesized_expression" | "type_cast_expression" => value(first(n)?),
            "unary_expression" if self.text(n).starts_with('!') => Some(!value(first(n)?)?),
            "binary_expression" => {
                let a = value(n.child_by_field_name("left")?)?;
                let b = value(n.child_by_field_name("right")?)?;
                match self.text(n.child_by_field_name("operator")?) {
                    "&&" => Some(a && b),
                    "||" => Some(a || b),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn assigned(&self, n: Syntax, vars: &Bindings<'a>, depth: usize) -> Option<bool> {
        if depth >= 160 {
            return None;
        }
        let value = |c| self.assigned(c, vars, depth + 1);
        match n.kind() {
            "block" => value(
                n.named_children(&mut n.walk())
                    .filter(|c| !c.is_extra())
                    .last()?,
            ),
            "expression_statement" | "else_clause" => value(first(n)?),
            "if_expression" => {
                let yes = value(n.child_by_field_name("consequence")?)?;
                (yes == value(n.child_by_field_name("alternative")?)?).then_some(yes)
            }
            _ => self.boolean(n, vars, depth),
        }
    }

    fn method(&self, n: Syntax, vars: &Bindings<'a>) -> Option<Node> {
        let mut f = n.child_by_field_name("function")?;
        while f.kind() == "parenthesized_expression" {
            f = first(f)?;
        }
        let (receiver, name) = match f.kind() {
            "field_expression" => (
                f.child_by_field_name("value")?,
                self.text(f.child_by_field_name("field")?),
            ),
            "scoped_identifier" => {
                let path = f.child_by_field_name("path")?;
                if path.kind() == "bracketed_type" {
                    return None;
                }
                (path, self.text(f.child_by_field_name("name")?))
            }
            "identifier" if let Some(Value::Import(name)) = vars.get(self.text(f)) => (f, *name),
            _ => return None,
        };
        if !name.starts_with("danger_accept_invalid_") {
            return None;
        }
        let args = n.child_by_field_name("arguments")?;
        let mut cursor = args.walk();
        let mut args = args.named_children(&mut cursor).filter(|c| !c.is_extra());
        let arg = args.next()?;
        if args.next().is_some() {
            return None;
        }
        let value = self.boolean(arg, vars, 0)?;
        let mut span = n;
        while let Some(p) = span
            .parent()
            .filter(|p| p.kind() == "parenthesized_expression")
        {
            span = p;
        }
        // The Rust 2015 repair parses try!(expr) as a call; the original span includes the parentheses.
        if let Some(args) = span.parent().filter(|p| p.kind() == "arguments")
            && let Some(f) = args
                .parent()
                .and_then(|p| p.child_by_field_name("function"))
            && self.text(f) == "try!"
        {
            span = args;
        }
        let base = Node::new(
            Kind::Other,
            "rs.receiver",
            receiver.start_byte(),
            receiver.end_byte(),
        );
        Some(call(base, name, value, span.start_byte(), span.end_byte()))
    }

    fn shadow(&mut self, p: Syntax, vars: &mut Bindings<'a>, depth: usize) -> Option<()> {
        self.left = self.left.checked_sub(1)?;
        if depth >= 160 {
            return None;
        }
        if p.kind() == "identifier" {
            vars.remove(self.text(p));
        }
        for c in p.named_children(&mut p.walk()) {
            self.shadow(c, vars, depth + 1)?;
        }
        Some(())
    }

    fn visit(&mut self, n: Syntax, vars: &mut Bindings<'a>, depth: usize) -> Option<()> {
        self.left = self.left.checked_sub(1)?;
        if depth >= 160 || self.left.is_multiple_of(256) && Instant::now() >= self.deadline {
            return None;
        }
        let next = depth + 1;
        let field = |key| n.child_by_field_name(key);
        match n.kind() {
            "function_item" | "closure_expression" | "mod_item" | "impl_item" => {
                let mut local = self.fork(vars)?;
                if let Some(params) = field("parameters") {
                    for p in params.named_children(&mut params.walk()) {
                        self.shadow(
                            p.child_by_field_name("pattern").unwrap_or(p),
                            &mut local,
                            next,
                        )?;
                    }
                }
                if let Some(body) = field("body") {
                    self.visit(body, &mut local, next)?;
                }
                return Some(());
            }
            "if_expression" | "while_expression" | "for_expression" => {
                if let Some(c) = field("condition").or_else(|| field("value")) {
                    self.visit(c, vars, next)?;
                }
                if let Some(p) = field("pattern") {
                    vars.remove(self.text(p));
                }
                let mut yes = self.fork(vars)?;
                let pattern = field("condition").and_then(|c| c.child_by_field_name("pattern"));
                if let Some(p) = pattern {
                    self.shadow(p, &mut yes, next)?;
                }
                if let Some(body) = field("consequence").or_else(|| field("body")) {
                    self.visit(body, &mut yes, next)?;
                }
                if let Some(other) = field("alternative") {
                    self.visit(other, vars, next)?;
                }
                if let Some(p) = pattern {
                    let mut outer = self.fork(vars)?;
                    self.shadow(p, &mut outer, next)?;
                    for (&k, &v) in vars.iter().filter(|(k, _)| !outer.contains_key(*k)) {
                        yes.insert(k, v);
                    }
                }
                vars.retain(|k, v| yes.get(k) == Some(v));
                return Some(());
            }
            "match_block" => {
                for arm in n.named_children(&mut n.walk()) {
                    if let Some(p) = arm.child_by_field_name("pattern") {
                        self.shadow(p, vars, next)?;
                    }
                }
                let mut joined: Option<Bindings<'a>> = None;
                for arm in n
                    .named_children(&mut n.walk())
                    .filter(|a| a.kind() == "match_arm")
                {
                    let mut branch = self.fork(vars)?;
                    self.visit(arm, &mut branch, next)?;
                    if let Some(known) = &mut joined {
                        self.charge(known)?;
                        known.retain(|k, v| branch.get(k) == Some(v));
                    } else {
                        joined = Some(branch);
                    }
                }
                if let Some(known) = joined {
                    *vars = known;
                }
                return Some(());
            }
            "identifier" | "scoped_identifier" | "use_as_clause"
                if n.parent()
                    .is_some_and(|p| matches!(p.kind(), "use_declaration" | "use_list")) =>
            {
                let path = field("path")
                    .filter(|_| n.kind() == "use_as_clause")
                    .unwrap_or(n);
                let name = path.child_by_field_name("name").unwrap_or(path);
                let alias = field("alias").unwrap_or(name);
                let name = self.text(name);
                if name.starts_with("danger_accept_invalid_") {
                    if name.len() > 1024 {
                        return None;
                    }
                    vars.insert(self.text(alias), Value::Import(name));
                } else {
                    vars.remove(self.text(alias));
                }
                return Some(());
            }
            "let_declaration"
            | "const_item"
            | "static_item"
            | "assignment_expression"
            | "compound_assignment_expr" => {
                let rhs = field("value").or_else(|| field("right"));
                if let Some(expr) = rhs {
                    self.visit(expr, vars, next)?;
                }
                if let Some(lhs) = field("pattern")
                    .or_else(|| field("name"))
                    .or_else(|| field("left"))
                {
                    if lhs.kind() != "identifier" {
                        if n.kind() == "let_declaration" {
                            self.shadow(lhs, vars, next)?;
                        } else {
                            self.visit(lhs, vars, next)?;
                        }
                        return Some(());
                    }
                    let name = self.text(lhs);
                    let local = n.kind() != "static_item"
                        || n.parent().is_some_and(|p| p.kind() == "block");
                    if local
                        && n.kind() != "compound_assignment_expr"
                        && let Some(value) = rhs.and_then(|expr| self.assigned(expr, vars, 0))
                    {
                        vars.insert(name, Value::Bool(value));
                    } else {
                        vars.remove(name);
                    }
                }
                return Some(());
            }
            "call_expression" if let Some(call) = self.method(n, vars) => {
                if self.calls.len() >= 4096 {
                    return None;
                }
                self.calls.push(call);
            }
            "token_tree" | "macro_definition" => return Some(()),
            _ => (),
        }
        for c in n.named_children(&mut n.walk()).filter(|c| !c.is_extra()) {
            self.visit(c, vars, next)?;
        }
        Some(())
    }
}

#[test]
fn an_import_cannot_amplify_a_long_method_name() {
    let source = format!(
        "use x::danger_accept_invalid_{} as y;fn f(){{y(true);}}",
        "z".repeat(4096)
    );
    let end = Instant::now() + std::time::Duration::from_secs(5);
    let tree = crate::parsers::rust::tree(&source, end).unwrap();
    assert!(ranges(tree.root_node(), &source, "lib.rs", end).is_none());
}

#[test]
fn computed_tls_flags_keep_the_call_ranges() {
    let src = r#"use client::danger_accept_invalid_certs as configure;
const SKIP: bool = !false;
fn f(x: Builder, test: bool) {
    let mut enabled = false;
    if test { enabled = SKIP; } else { enabled = true; }
    let π = (x.danger_accept_invalid_hostnames(enabled));
    configure(false || true);
    enabled = false;
    x.danger_accept_invalid_certs(enabled);
    let unknown = test || true;
    x.danger_accept_invalid_hostnames(unknown);
    m!(x.danger_accept_invalid_certs(true));
}
fn other(SKIP: bool) { x.danger_accept_invalid_certs(SKIP); }
"#;
    let (rows, error) = super::found("lib.rs", src);
    assert_eq!(error, None);
    let calls = rows
        .into_iter()
        .map(|(rule, start, end)| (rule, &src[start..end]))
        .collect::<Vec<_>>();
    assert_eq!(
        calls,
        [
            (
                "rust-reqwest-hostnames",
                "(x.danger_accept_invalid_hostnames(enabled))"
            ),
            ("rust-reqwest-certificates", "configure(false || true)"),
        ]
    );
}

#[test]
fn tls_calls_survive_independent_syntax_errors() {
    let src = "fn f(){ b.danger_accept_invalid_certs(!false); let x = ; }";
    let (rows, error) = super::found("lib.rs", src);
    assert_eq!(error, Some(1));
    assert_eq!(rows, [("rust-reqwest-certificates", 8, 45)]);
}
