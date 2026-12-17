use crate::scanners::providers::{Match, Provider, Tool};
use regex::Regex;
use ruby_prism::{self as prism, CallNode, Location, Node, NodeList, Visit};
use std::{
    collections::{HashMap, HashSet},
    path::Path,
    sync::LazyLock,
    time::Instant,
};
mod flow;
mod structural;
use flow::*;

pub const RULES: &[&str] = &[
    "ruby-openssl-peer",
    "rails-production-ssl",
    "ruby-sql-injection",
    "ruby-command-injection",
    "ruby-code-injection",
    "ruby-unsafe-reflection",
    "ruby-path-traversal",
    "ruby-ssrf",
    "ruby-open-redirect",
    "ruby-reflected-xss",
    "ruby-unsafe-html-safe",
    "ruby-template-injection",
    "ruby-unsafe-deserialization",
    "ruby-regex-injection",
    "rails-mass-assignment",
    "rails-csrf-disabled",
    "ruby-insecure-random",
    "ruby-weak-hash",
    "ruby-weak-cipher",
    "ruby-jwt-unverified",
    "ruby-hardcoded-secret",
    "ruby-cookie-insecure",
    "ruby-cors-any-origin-credentials",
    "rails-production-debug-errors",
    "sinatra-show-exceptions",
    "ruby-xml-external-entities",
];

pub(crate) struct Ruby;
impl Provider for Ruby {
    fn tool(&self) -> Tool {
        Tool::Opengrep
    }

    fn policies(&self) -> &'static [&'static str] {
        RULES
    }

    fn selects(&self, path: &Path) -> bool {
        path.extension().is_some_and(|ext| ext == "rb")
    }

    fn analyse(&self, path: &Path, src: &[u8], deadline: Instant) -> Option<Vec<Match>> {
        if src.len() > 128 * 1024 || src.contains(&0) || Instant::now() >= deadline {
            return None;
        }
        let s = std::str::from_utf8(src).ok()?;
        if s.lines().take(2).any(|l| {
            l.starts_with('#')
                && (l.contains("coding:") || l.contains("coding="))
                && !l.to_lowercase().contains("utf-8")
        }) {
            return None;
        }
        let mut depth = 0usize;
        let mut operators = 0;
        for b in src {
            match b {
                b'(' | b'[' | b'{' => {
                    depth += 1;
                    if depth > 256 {
                        return None;
                    }
                }
                b')' | b']' | b'}' => depth = depth.saturating_sub(1),
                b'!' | b'&' | b'|' | b'=' | b':' | b'<' | b'>' | b'?' | b'+' | b'*' | b'/'
                | b'-' => {
                    operators += 1;
                    if operators > 6144 {
                        return None;
                    }
                }
                _ => {}
            }
        }
        if src.starts_with(b"\xef\xbb\xbf") {
            return None;
        }
        let parsed = prism::parse(src);
        if parsed.errors().next().is_some() || Instant::now() >= deadline {
            return None;
        }
        let mut c = Check {
            path,
            deadline,
            unreachable: false,
            blocks: 0,
            assigned_constants: HashSet::new(),
            heredocs: vec![],
            stack: vec![],
            scopes: vec![Scope::default()],
            findings: vec![],
            values: HashMap::new(),
            nodes: 0,
            failed: false,
        };
        c.visit(&parsed.node());
        if c.failed || c.scope().uncertain() || Instant::now() >= deadline {
            return None;
        }
        c.findings.sort_unstable();
        c.findings.dedup();
        // Opengrep keeps only the outer focus for nested sinks of the same rule.
        let mut ends = HashMap::new();
        c.findings.retain(|m| {
            if !TAINT.contains(&m.rule) {
                return true;
            }
            let end = ends.entry(m.rule).or_insert(0);
            if *end >= m.end {
                return false;
            }
            *end = m.end;
            true
        });
        Some(c.findings)
    }
}

fn string(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap_or_default()
}

fn text<'a>(n: &Node<'a>) -> &'a str {
    string(n.location().as_slice())
}

fn method<'a>(n: &Node<'a>) -> &'a str {
    n.as_call_node().map_or("", |c| string(c.name().as_slice()))
}

fn receiver<'a>(call: &CallNode<'a>) -> &'a str {
    call.receiver().as_ref().map_or("", text)
}

fn arg<'a>(call: &CallNode<'a>) -> Option<Node<'a>> {
    call.arguments()?.arguments().first()
}

fn pairs<'a>(node: &Node<'a>) -> impl Iterator<Item = (Node<'a>, Node<'a>)> {
    node.as_keyword_hash_node()
        .map(|n| n.elements())
        .or_else(|| node.as_hash_node().map(|n| n.elements()))
        .into_iter()
        .flat_map(|l| l.iter())
        .filter_map(|el| el.as_assoc_node().map(|a| (a.key(), a.value())))
}

fn symbol<'a>(n: &Node<'a>) -> &'a str {
    n.as_symbol_node()
        .map_or("", |s| string(s.content_loc().as_slice()))
}

fn literal<'a>(n: &Node<'a>) -> Option<&'a str> {
    n.as_string_node()
        .map(|s| string(s.content_loc().as_slice()))
}

struct Call<'a> {
    name: &'a str,
    obj: &'a str,
    receiver: Option<Node<'a>>,
    args: Vec<Node<'a>>,
    loc: Location<'a>,
    block: Option<Node<'a>>,
    write: bool,
}

impl<'a> Call<'a> {
    fn new(n: CallNode<'a>) -> Self {
        let mut loc = n.location();
        if n.block().is_some_and(|b| b.as_block_node().is_some())
            && let Some(stop) = n
                .closing_loc()
                .or_else(|| n.arguments().map(|a| a.location()))
                .or_else(|| n.message_loc())
        {
            loc = loc.join(&stop).unwrap_or(loc);
        }
        let args = n
            .arguments()
            .map(|a| a.arguments().iter().collect())
            .unwrap_or_else(|| {
                n.block()
                    .filter(|b| b.as_block_argument_node().is_some())
                    .into_iter()
                    .collect()
            });
        Self {
            name: string(n.name().as_slice()),
            obj: receiver(&n),
            receiver: n.receiver(),
            args,
            loc,
            block: n.block(),
            write: n.is_attribute_write(),
        }
    }

    fn keyword(&self, key: &str) -> Option<Node<'a>> {
        let last = self.args.last()?;
        last.as_keyword_hash_node()?;
        pairs(last).find(|(k, _)| symbol(k) == key).map(|(_, v)| v)
    }

    fn first(&self) -> &'a str {
        self.args.first().map_or("", text)
    }

    fn parent_method(&self) -> &'a str {
        self.receiver.as_ref().map_or("", method)
    }
}

#[derive(Default)]
struct Scope<'a> {
    vars: HashMap<&'a str, u16>,
    strings: HashSet<&'a str>,
    constants: HashSet<&'a str>,
    escaped: HashSet<&'a str>,
    connections: HashSet<&'a str>,
    databases: HashSet<&'a str>,
    guards: bool,
    interrupted: bool,
    conditional: usize,
    uncertain: u16,
    sinks: u16,
    hits: u16,
}

impl Scope<'_> {
    fn uncertain(&self) -> bool {
        self.uncertain & self.sinks != 0
            || self.interrupted && self.hits & CODE != 0
            || self.guards && self.hits & (SQL | CMD | REFLECT | PATH | SSRF | REDIRECT) != 0
    }
}

struct Check<'a> {
    path: &'a Path,
    deadline: Instant,
    unreachable: bool,
    blocks: usize,
    assigned_constants: HashSet<&'a str>,
    heredocs: Vec<(usize, usize)>,
    stack: Vec<(Node<'a>, u16)>,
    scopes: Vec<Scope<'a>>,
    values: HashMap<(u32, u32), u16>,
    findings: Vec<Match>,
    nodes: usize,
    failed: bool,
}

fn boundary(n: &Node<'_>) -> bool {
    matches!(
        n,
        Node::DefNode { .. }
            | Node::ClassNode { .. }
            | Node::ModuleNode { .. }
            | Node::SingletonClassNode { .. }
    )
}

fn conditional(n: &Node<'_>) -> bool {
    matches!(
        n,
        Node::IfNode { .. }
            | Node::UnlessNode { .. }
            | Node::CaseNode { .. }
            | Node::WhileNode { .. }
            | Node::ForNode { .. }
            | Node::UntilNode { .. }
            | Node::RescueNode { .. }
            | Node::BlockNode { .. }
    )
}

impl<'a> Check<'a> {
    fn scope(&mut self) -> &mut Scope<'a> {
        self.scopes.last_mut().unwrap()
    }

    fn emit(&mut self, loc: &Location<'a>, rule: &'static str) {
        let start = loc.start() as usize;
        let mut end = loc.end() as usize;
        for &(from, to) in &self.heredocs {
            if from >= start && from < end {
                end = end.max(to);
            }
        }
        if start >= end || self.findings.len() > 10000 {
            self.failed = true;
            return;
        }
        self.findings.push(Match {
            start,
            end,
            rule,
            line: loc.start_line() as usize,
            column: loc.start_column() as usize + 1,
        });
    }

    fn bits(&self, n: &Node<'a>) -> u16 {
        let l = n.location();
        self.values
            .get(&(l.start(), l.end()))
            .copied()
            .unwrap_or_default()
    }

    fn fixed(&self, n: &Node<'a>) -> bool {
        if literal(n).is_some() || self.scopes.last().unwrap().strings.contains(text(n)) {
            return true;
        }
        if let Some(i) = n.as_if_node() {
            return i
                .statements()
                .and_then(|s| s.body().last())
                .is_some_and(|x| self.fixed(&x))
                && i.subsequent()
                    .and_then(|s| s.as_else_node())
                    .and_then(|e| e.statements())
                    .and_then(|s| s.body().last())
                    .is_some_and(|x| self.fixed(&x));
        }
        if let Some(c) = n.as_call_node()
            && c.name().as_slice() == b"+"
            && let (Some(a), Some(b)) = (c.receiver(), arg(&c))
        {
            return self.fixed(&a) && self.fixed(&b);
        }
        false
    }

    fn finish(&mut self, n: Node<'a>, mut v: u16) -> Option<()> {
        if self.failed {
            return None;
        }
        if let Some(g) = n.as_global_variable_write_node()
            && !g.name().as_slice().is_ascii()
        {
            return None;
        }
        self.nodes += 1;
        if self.nodes > 150000 || self.nodes.is_multiple_of(512) && Instant::now() >= self.deadline
        {
            return None;
        }
        if boundary(&n) {
            if self.scopes.pop()?.uncertain() {
                return None;
            }
            return Some(());
        }
        if conditional(&n) {
            self.scope().conditional -= 1;
        }
        if n.as_block_node().is_some() {
            return Some(());
        }
        if n.as_if_node().is_some()
            || n.as_unless_node().is_some()
            || n.as_rescue_modifier_node().is_some()
            || n.as_case_node().is_some()
        {
            if v != 0 {
                v |= POSSIBLE;
            }
            if let Some(a) = self
                .stack
                .iter()
                .rev()
                .take_while(|(p, _)| !boundary(p))
                .find_map(|(p, _)| p.as_local_variable_write_node())
            {
                self.scope().constants.insert(string(a.name().as_slice()));
            }
        }
        if matches!(
            n,
            Node::WhileNode { .. } | Node::UntilNode { .. } | Node::ForNode { .. }
        ) {
            self.scope().uncertain |= v;
        }
        if let Some(c) = n.as_call_node() {
            if c.name().as_slice() == b"/"
                && let (Some(op), Some(rhs)) = (c.message_loc(), arg(&c))
                && op.end_line() < rhs.location().start_line()
            {
                return None;
            }
            let c = Call::new(c);
            if !c.name.is_ascii()
                && c.name
                    .chars()
                    .any(|ch| !ch.is_alphanumeric() && !ch.is_ascii())
            {
                return None;
            }
            self.patterns(&c)?;
            v = self.call(&c, v);
        } else if let Some(a) = n.as_local_variable_write_node() {
            let name = string(a.name().as_slice());
            let val = a.value();
            if self.fixed(&val) && self.scope().conditional == 0 {
                self.scope().strings.insert(name);
            } else {
                self.scope().strings.remove(name);
            }
            if literal(&val).is_some()
                || self.scope().constants.contains(text(&val))
                || method(&val) == "+"
            {
                self.scope().constants.insert(name);
            }
            self.assign(name, val, v);
        } else if let Some(a) = n.as_instance_variable_write_node() {
            let name = string(a.name().as_slice());
            self.assign(name, a.value(), v);
        } else if matches!(
            n,
            Node::LocalVariableReadNode { .. }
                | Node::InstanceVariableReadNode { .. }
                | Node::ClassVariableReadNode { .. }
                | Node::GlobalVariableReadNode { .. }
        ) {
            v |= self.scope().vars.get(text(&n)).copied().unwrap_or_default();
            if text(&n) == "params" {
                v |= ALL;
            }
        } else if n.as_symbol_node().is_some() && symbol(&n) == "params" {
            v |= ALL;
        } else if n.as_symbol_node().is_some()
            && symbol(&n) == "skip_forgery_protection"
            && !self.path.ends_with("config/environments/test.rb")
        {
            let loc = self
                .stack
                .last()
                .and_then(|(p, _)| p.as_array_node())
                .filter(|a| a.location().as_slice().starts_with(b"%i"))
                .map_or_else(|| n.location(), |a| a.location());
            self.emit(&loc, "rails-csrf-disabled");
        } else if let Some(i) = n.as_interpolated_string_node() {
            if i.opening_loc()
                .is_some_and(|l| l.as_slice().starts_with(b"<<"))
            {
                let close = i.closing_loc()?;
                if self.heredocs.len() > 64 {
                    return None;
                }
                self.heredocs.push((
                    n.location().start() as usize,
                    close.start() as usize
                        + string(close.as_slice())
                            .trim_end_matches(['\n', '\r'])
                            .len(),
                ));
            }
            v = sanitize_string(&n, v | self.built(&n, i.parts()));
        } else if let Some(i) = n.as_interpolated_x_string_node() {
            v |= self.built(&n, i.parts());
            self.sink(&n, CMD, v);
        } else if n.as_x_string_node().is_some() {
            for (parent, _) in self.stack.iter().rev() {
                if let Some(i) = parent.as_interpolated_string_node() {
                    if self.built(parent, i.parts()) & BUILT != 0 {
                        self.sink(&n, CMD, BUILT);
                    }
                    break;
                }
                if boundary(parent) {
                    break;
                }
            }
        } else if let Some(i) = n.as_interpolated_regular_expression_node() {
            for p in interpolations(i.parts()) {
                self.sink(&p, REGEX, self.bits(&p));
            }
        } else if n.as_constant_path_node().is_some() {
            if matches!(
                text(&n),
                "Nokogiri::XML::ParseOptions::NOENT"
                    | "Nokogiri::XML::ParseOptions::DTDLOAD"
                    | "Nokogiri::XML::ParseOptions::DTDATTR"
                    | "LibXML::XML::Parser::Options::NOENT"
                    | "LibXML::XML::Parser::Options::DTDLOAD"
            ) {
                self.emit(&n.location(), "ruby-xml-external-entities");
            }
        } else if n.as_symbol_node().is_some()
            && !text(&n).contains(['"', '\''])
            && symbol(&n)
                .chars()
                .any(|ch| !ch.is_ascii() && !ch.is_alphanumeric())
        {
            return None;
        } else if let Some(a) = n.as_constant_write_node() {
            if literal(&a.value()).is_none() {
                self.assigned_constants.insert(string(a.name().as_slice()));
            }
            if self.fixed(&a.value()) {
                self.scope().constants.insert(string(a.name().as_slice()));
            }
            self.scope().uncertain |= v;
        } else if matches!(
            n,
            Node::MatchRequiredNode { .. }
                | Node::MatchPredicateNode { .. }
                | Node::MultiWriteNode { .. }
                | Node::LocalVariableOrWriteNode { .. }
                | Node::InstanceVariableOrWriteNode { .. }
                | Node::LocalVariableOperatorWriteNode { .. }
                | Node::GlobalVariableWriteNode { .. }
                | Node::ClassVariableWriteNode { .. }
                | Node::LocalVariableAndWriteNode { .. }
                | Node::InstanceVariableAndWriteNode { .. }
                | Node::InstanceVariableOperatorWriteNode { .. }
        ) {
            self.scope().uncertain |= v;
        }
        if n.as_array_node().is_some()
            && text(&n).starts_with("%W")
            && let Some(a) = n.as_array_node()
        {
            for el in a.elements().iter() {
                if let Some(i) = el.as_interpolated_string_node() {
                    for p in interpolations(i.parts()) {
                        v |= self.part(&p) & (BUILT | POSSIBLE)
                    }
                }
            }
        }
        if v != 0 {
            let l = n.location();
            self.values.insert((l.start(), l.end()), v);
            if let Some((_, bits)) = self.stack.last_mut() {
                *bits |= v;
            }
        }
        Some(())
    }

    fn assign(&mut self, name: &'a str, val: Node<'a>, v: u16) {
        let s = self.scope();
        s.escaped.remove(name);
        if let Some(c) = val.as_call_node() {
            match (receiver(&c), string(c.name().as_slice())) {
                ("Shellwords", _) | (_, "shellescape" | "shelljoin") => {
                    s.escaped.insert(name);
                }
                (obj, "connection") if !obj.is_empty() => {
                    s.connections.insert(name);
                }
                ("PG" | "Sequel", "connect")
                | ("PG::Connection" | "Mysql2::Client" | "SQLite3::Database", "new") => {
                    s.databases.insert(name);
                }
                _ => {}
            }
        }
        let old = s.vars.get(name).copied().unwrap_or_default();
        if s.conditional != 0 && old != v {
            s.vars.insert(name, old | v | POSSIBLE);
        } else if old != 0 || v != 0 {
            s.vars.insert(name, v);
        }
    }
}

impl<'a> Visit<'a> for Check<'a> {
    fn visit_branch_node_enter(&mut self, n: Node<'a>) {
        if self.stack.len() > 256 {
            self.failed = true;
        }
        if boundary(&n) {
            self.scopes.push(Scope::default());
        }
        if n.as_unless_node()
            .is_some_and(|u| matches!(text(&u.predicate()), "true" | "false" | "nil"))
        {
            self.scope().guards = true;
            self.scope().uncertain |= ALL;
        }
        if n.as_block_node().is_some() || n.as_embedded_statements_node().is_some() {
            self.blocks += 1;
            if self.blocks > 384 {
                self.failed = true;
            }
        }
        if let Some(b) = n.as_block_node() {
            for name in b.locals().iter() {
                let name = string(name.as_slice());
                if let Some(v) = self.scope().vars.get_mut(name) {
                    *v |= POSSIBLE;
                }
            }
        }
        if conditional(&n) {
            self.scope().conditional += 1;
        }
        self.stack.push((n, 0))
    }

    fn visit_branch_node_leave(&mut self) {
        let (n, v) = self.stack.pop().unwrap();
        if self.finish(n, v).is_none() {
            self.failed = true;
        }
    }

    fn visit_leaf_node_enter(&mut self, n: Node<'a>) {
        if self.finish(n, 0).is_none() {
            self.failed = true;
        }
    }

    fn visit_call_node(&mut self, n: &CallNode<'a>) {
        if !self.failed {
            prism::visit_call_node(self, n)
        }
    }

    fn visit_and_node(&mut self, n: &prism::AndNode<'a>) {
        if !self.failed {
            prism::visit_and_node(self, n)
        }
    }

    fn visit_or_node(&mut self, n: &prism::OrNode<'a>) {
        if !self.failed {
            prism::visit_or_node(self, n)
        }
    }

    fn visit_constant_path_node(&mut self, n: &prism::ConstantPathNode<'a>) {
        if !self.failed {
            prism::visit_constant_path_node(self, n)
        }
    }
    fn visit_rescue_modifier_node(&mut self, n: &prism::RescueModifierNode<'a>) {
        if !self.failed {
            prism::visit_rescue_modifier_node(self, n)
        }
    }

    // Prism visits chained rescue clauses directly, bypassing the generic depth hook.
    fn visit_rescue_node(&mut self, n: &prism::RescueNode<'a>) {
        self.blocks += 1;
        if self.blocks > 384 {
            self.failed = true;
        }
        if !self.failed {
            prism::visit_rescue_node(self, n)
        }
    }

    fn visit_statements_node(&mut self, n: &prism::StatementsNode<'a>) {
        let old = self.unreachable;
        for x in n.body().iter() {
            if self.failed {
                break;
            }
            self.visit(&x);
            if matches!(
                x,
                Node::ReturnNode { .. } | Node::BreakNode { .. } | Node::NextNode { .. }
            ) || matches!(method(&x), "raise" | "fail")
            {
                self.unreachable = true;
            }
            if self.scopes.len() > 1
                && !self.scope().vars.is_empty()
                && (x.as_call_node().is_some_and(|c| !c.is_attribute_write())
                    || x.as_local_variable_read_node().is_some())
            {
                self.scope().interrupted = true;
            }
        }
        self.unreachable = old;
    }

    fn visit_if_node(&mut self, n: &prism::IfNode<'a>) {
        let old = self.unreachable;
        self.unreachable |= matches!(text(&n.predicate()), "false" | "true" | "nil");
        if !self.failed {
            prism::visit_if_node(self, n)
        }
        self.unreachable = old;
    }
}

fn interpolations<'a>(parts: NodeList<'a>) -> impl Iterator<Item = Node<'a>> {
    parts
        .iter()
        .filter_map(|n| n.as_embedded_statements_node()?.statements()?.body().last())
}
