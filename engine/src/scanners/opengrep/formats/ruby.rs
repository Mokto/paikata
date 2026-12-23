//! Ruby syntax for the shared policy matcher.
use super::matcher::{Kind, Node, Text, far, like};
use super::program::Program;
use regex::Regex;
use ruby_prism::{self as prism, Location, Node as R, Visit};
use std::{collections::HashMap, sync::LazyLock, time::Instant};

mod program;

pub(super) fn parse(src: &str, deadline: Instant) -> Option<(Node, Option<usize>, Program)> {
    let (mut root, error) = lower(src, false, deadline)?;
    let guarded = guard(&root);
    constants(&mut root, &mut HashMap::new(), guarded, &mut 250_000)?;
    let program = program::build(&root);
    (Instant::now() < deadline).then_some((root, error, program))
}

fn literal(n: &Node) -> Option<Node> {
    match (n.kind, &*n.text, &n.kids[..]) {
        (Kind::Lit, _, _) => Some(n.clone()),
        (Kind::Value, _, [value, _]) => Some(value.clone()),
        (Kind::List, "block", [only]) | (Kind::Other, "rb.paren", [only]) => literal(only),
        (Kind::Other, "rb.call", [dot, args])
            if dot.text == "rb.dot"
                && dot.kids[1].text == "+"
                && args.kids.len() == 1
                && literal(&dot.kids[0]).is_some()
                && literal(&args.kids[0]).is_some() =>
        {
            Some(Node::new(Kind::Lit, "\0some", 0, 0))
        }
        (Kind::Other, "if_rb" | "if_unless", [_, a, b]) => {
            let (left, right) = (literal(a)?, literal(b)?);
            Some(if left.text == right.text {
                left
            } else {
                Node::new(Kind::Lit, "\0some", 0, 0)
            })
        }
        _ => None,
    }
}

fn guard(n: &Node) -> bool {
    match (n.kind, &*n.text, &n.kids[..]) {
        (Kind::Other, "rb.def" | "rb.class" | "rb.module", _) => false,
        (Kind::Other, "rb.dot", [_, method])
            if matches!(
                &*method.text,
                "include?" | "member?" | "key?" | "has_key?" | "in?"
            ) =>
        {
            true
        }
        _ => n.kids.iter().any(guard),
    }
}

fn constants(
    n: &mut Node,
    vars: &mut HashMap<Text, Node>,
    guarded: bool,
    budget: &mut usize,
) -> Option<()> {
    match (n.kind, &*n.text, &mut n.kids[..]) {
        (Kind::Other, "rb.def" | "rb.class" | "rb.module", [.., body]) => {
            return constants(body, &mut HashMap::new(), guard(body), budget);
        }
        (Kind::Other, "rb.assign" | "rb.update", [left, right])
            if matches!(left.kind, Kind::Name(_) | Kind::Str) && !left.text.starts_with('@') =>
        {
            constants(right, vars, guarded, budget)?;
            // Guarded scopes used Opengrep's constant folding. Elsewhere Prism's
            // split heredoc segments were not considered one literal.
            let fixed = literal(right).or_else(|| {
                (guarded
                    && right.text == "rb.interp"
                    && right.kids.iter().all(|k| k.kind == Kind::Lit))
                .then(|| Node::new(Kind::Lit, "\0some", 0, 0))
            });
            if let Some(value) = fixed
                && (n.text == "rb.assign" || vars.contains_key(&left.text))
            {
                vars.insert(
                    left.text.clone(),
                    if n.text == "rb.assign" {
                        value
                    } else {
                        Node::new(Kind::Lit, "\0some", 0, 0)
                    },
                );
            } else {
                vars.remove(&left.text);
            }
        }
        (Kind::Other, "rb.symbol", _) => {}
        (Kind::Other, "rb.interp", parts) => {
            for part in parts {
                constants(part, vars, guarded, budget)?;
                if part.kind == Kind::Other
                    && part.text != "rb.paren"
                    && let Some(lit) = literal(part)
                {
                    let old =
                        std::mem::replace(part, Node::new(Kind::Value, "", part.start, part.end));
                    part.kids = vec![lit, old];
                }
            }
        }
        (Kind::Other, "rb.dot", [obj, _]) => constants(obj, vars, guarded, budget)?,
        (Kind::Other, "if_rb" | "if_unless", [test, yes, other @ ..]) => {
            constants(test, vars, guarded, budget)?;
            *budget = budget.checked_sub(vars.capacity())?;
            let mut branch = vars.clone();
            constants(yes, &mut branch, guarded, budget)?;
            if let Some(no) = other.first_mut() {
                constants(no, vars, guarded, budget)?;
            }
            vars.retain(|name, value| {
                if let Some(other) = branch.get(name) {
                    if other.text != value.text {
                        *value = Node::new(Kind::Lit, "\0some", 0, 0);
                    }
                    true
                } else {
                    false
                }
            });
        }
        (Kind::Name(_) | Kind::Str, _, _) => {
            if let Some(lit) = vars.get(&n.text) {
                let old = std::mem::replace(n, Node::new(Kind::Value, "", n.start, n.end));
                n.kids = vec![lit.clone(), old];
            }
        }
        (_, _, kids) => {
            for k in kids {
                constants(k, vars, guarded, budget)?;
            }
        }
    }
    Some(())
}

pub(super) fn pattern(text: &str) -> Option<Node> {
    static META: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\$([A-Z][A-Z_0-9]*)").unwrap());
    let code = META.replace_all(text.trim(), "meta__$1");
    // Prism requires a keyword splat after a keyword argument.
    let code = if code.contains(": ") || code.contains(" => ") {
        static REST: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"(?m), \.\.\.([)}]|$)").unwrap());
        REST.replace_all(&code, ", **dots__$1").into_owned()
    } else {
        code.into_owned()
    };
    let code = code
        .replace("$...", "spread__")
        .replace("{...,", "{**dots__,")
        .replace(", ...}", ", **dots__}")
        .replace("#{...}", "#{dots__}")
        .replace("{...}", "{**dots__}")
        .replace("...", "dots__");
    let (mut root, error) = lower(&code, true, far())?;
    if error.is_some() {
        return None;
    }
    if root.kids.len() == 1 {
        root.kids.pop()
    } else {
        root.text = "run".into();
        Some(root)
    }
}

fn lower(src: &str, pattern: bool, deadline: Instant) -> Option<(Node, Option<usize>)> {
    static ENCODING: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)\b(?:en)?coding\s*[:=]\s*([a-z0-9_-]+)").unwrap());
    if Instant::now() >= deadline
        || src.contains('\0')
        || src
            .trim_start_matches('\u{feff}')
            .lines()
            .take(2)
            .any(|line| {
                line.trim_start().starts_with('#')
                    && ENCODING.captures(line).is_some_and(|c| {
                        !c[1].eq_ignore_ascii_case("utf-8") && !c[1].eq_ignore_ascii_case("utf8")
                    })
            })
    {
        return None;
    }
    let mut depth = 0usize;
    let mut operators = 0;
    for b in src.bytes() {
        match b {
            b'(' | b'[' | b'{' => {
                depth += 1;
                if depth > 256 {
                    return None;
                }
            }
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),

            b'!' | b'&' | b'|' | b'=' | b':' | b'<' | b'>' | b'?' | b'+' | b'*' | b'/' | b'-' => {
                operators += 1;
                if operators > 65536 {
                    return None;
                }
            }
            _ => {}
        }
    }
    let options = prism::Options::default().encoding_locked(true).build();
    let parsed = prism::parse_with_options(src.as_bytes(), &options);
    let error = parsed
        .errors()
        .next()
        .map(|e| e.location().start() as usize);
    let mut lower = Lower {
        src,
        pattern,
        deadline,
        nodes: 0,
        stack: Vec::new(),
        out: Vec::new(),
        failed: false,
        rescues: 0,
    };
    lower.visit(&parsed.node());
    if lower.failed || Instant::now() >= deadline {
        return None;
    }
    Some((lower.out.pop()?, error))
}

struct Lower<'a> {
    src: &'a str,
    pattern: bool,
    deadline: Instant,
    nodes: usize,
    stack: Vec<(R<'a>, usize)>,
    out: Vec<Node>,
    failed: bool,
    rescues: usize,
}

fn at(kind: Kind, text: &str, loc: &Location) -> Node {
    Node::new(kind, text, loc.start() as usize, loc.end() as usize)
}

fn group(kind: Kind, text: &str, loc: &Location, kids: Vec<Node>) -> Node {
    let mut n = at(kind, text, loc);
    n.end = kids.iter().map(|k| k.end).fold(n.end, usize::max);
    n.kids = kids;
    n
}

impl<'a> Lower<'a> {
    fn text(&self, loc: &Location) -> &'a str {
        &self.src[loc.start() as usize..loc.end() as usize]
    }

    fn word(&self, loc: &Location, text: &str) -> Node {
        if self.pattern {
            if text == "dots__" {
                return at(Kind::Dots, "", loc);
            }
            if let Some(name) = text.strip_prefix("spread__") {
                let mut n = at(Kind::Dots, "", loc);
                n.kids.push(at(Kind::Meta, &format!("$...{name}"), loc));
                return n;
            }
            if let Some(name) = text.strip_prefix("meta__") {
                return at(Kind::Meta, &format!("${name}"), loc);
            }
        }
        at(Kind::Str, text, loc)
    }

    fn call(&self, call: prism::CallNode, mut kids: Vec<Node>) -> Node {
        let loc = call.location();
        let message = call.message_loc().unwrap_or_else(|| call.location());
        let method = std::str::from_utf8(call.name().as_slice()).unwrap_or_default();
        let block = if call.block().is_some_and(|b| b.as_block_node().is_some()) {
            kids.pop()
        } else {
            None
        };
        let setter = call.is_attribute_write() && method != "[]=";
        let mut name = self.word(
            &message,
            if setter {
                method.trim_end_matches('=')
            } else {
                method
            },
        );
        if call.receiver().is_some() && !kids.is_empty() {
            let object = kids.remove(0);
            let mut dot = Node::new(
                Kind::Other,
                "rb.dot",
                loc.start() as usize,
                name.end.max(object.end),
            );
            dot.kids = vec![object, name];
            name = dot;
        }
        let mut args = Vec::new();
        for k in kids {
            if k.kind == Kind::List && k.text == "rb.keywords" {
                args.extend(k.kids);
            } else {
                args.push(k);
            }
        }
        if setter && let Some(value) = args.pop() {
            return group(Kind::Other, "rb.assign", &loc, vec![name, value]);
        }
        if !self.pattern
            && name.kind == Kind::Str
            && matches!(method, "require" | "require_relative")
            && let [arg] = &mut args[..]
            && arg.kind == Kind::Lit
            && let Some(content) = arg.kids.pop()
        {
            *arg = content;
        }
        let mut expr = if args.is_empty() && call.opening_loc().is_none() && block.is_none() {
            name
        } else {
            let args = group(
                Kind::List,
                "args",
                &call
                    .arguments()
                    .map_or_else(|| call.location(), |a| a.location()),
                args,
            );
            let mut call_node = group(Kind::Other, "rb.call", &loc, vec![name, args]);
            if call.closing_loc().is_none()
                && let Some(last) = call_node.kids[1].kids.last()
                && last.text == "keyword"
                && let Some(value) = last.kids.last()
                && value.text == "rb.lambda"
            {
                call_node.end = value.end;
            }
            call_node
        };
        if let Some(body) = block {
            if let Some(last) = call
                .closing_loc()
                .or_else(|| call.arguments().map(|a| a.location()))
                .or_else(|| call.message_loc())
            {
                expr.end = last.end() as usize;
            }
            group(Kind::Other, "rb.with", &loc, vec![expr, body])
        } else {
            expr
        }
    }

    fn node(&self, n: R<'a>, mut kids: Vec<Node>) -> Node {
        let loc = n.location();
        let raw = self.text(&loc);
        let other = |text, kids| group(Kind::Other, text, &loc, kids);
        if let Some(call) = n.as_call_node() {
            return self.call(call, kids);
        }
        if let Some(s) = n.as_string_node() {
            let content = s.content_loc();
            let value = self.text(&content);
            if self.pattern {
                if let Some(re) = value.strip_prefix("=~/").and_then(|v| v.strip_suffix('/')) {
                    return at(like(re), "", &loc);
                }
                if let Some(name) = value.strip_prefix("meta__") {
                    return at(Kind::Lit, &format!("${name}"), &loc);
                }
                if value == "dots__" {
                    return at(Kind::Lit, "...", &loc);
                }
            }
            let mut node = at(Kind::Lit, value, &loc);
            node.kids.push(at(
                Kind::Other,
                if value.is_empty() { "" } else { "rb.content" },
                &content,
            ));
            return node;
        }
        if let Some(s) = n.as_symbol_node() {
            let content = s.content_loc();
            let key = self.text(&content);
            if self.pattern && key.starts_with("meta__") {
                return self.word(&content, key);
            }
            return other("rb.symbol", vec![self.word(&content, key)]);
        }
        if let Some(pair) = n.as_assoc_node() {
            let rocket = pair.operator_loc().is_some_and(|op| self.text(&op) == "=>");
            if let Some(s) = pair.key().as_symbol_node()
                && !kids.is_empty()
            {
                let key = s.content_loc();
                kids[0] = self.word(&key, self.text(&key));
                if !self.pattern {
                    kids[0].kind = Kind::Other;
                    kids[0].text = format!("rb.key:{}", self.text(&key)).into();
                }
            }
            return other(
                if rocket && pair.key().as_symbol_node().is_none() {
                    "rb.rocket"
                } else {
                    "keyword"
                },
                kids,
            );
        }
        if let Some(def) = n.as_def_node() {
            let name = def.name_loc();
            let body = def
                .body()
                .and_then(|_| kids.pop())
                .unwrap_or_else(|| at(Kind::List, "block", &loc));
            let params = group(Kind::List, "rb.params", &loc, kids);
            return other(
                "rb.def",
                vec![self.word(&name, self.text(&name)), params, body],
            );
        }
        if let Some(block) = n.as_block_node() {
            let body = block
                .body()
                .and_then(|_| kids.pop())
                .unwrap_or_else(|| at(Kind::List, "block", &loc));
            let params = kids
                .pop()
                .unwrap_or_else(|| at(Kind::List, "rb.params", &loc));
            return other("rb.block", vec![params, body]);
        }
        let write = n
            .as_local_variable_write_node()
            .map(|a| a.name_loc())
            .or_else(|| n.as_instance_variable_write_node().map(|a| a.name_loc()))
            .or_else(|| n.as_constant_write_node().map(|a| a.name_loc()))
            .or_else(|| n.as_global_variable_write_node().map(|a| a.name_loc()))
            .or_else(|| n.as_class_variable_write_node().map(|a| a.name_loc()));
        let update = n
            .as_local_variable_operator_write_node()
            .map(|n| n.name_loc())
            .or_else(|| n.as_local_variable_or_write_node().map(|n| n.name_loc()))
            .or_else(|| n.as_local_variable_and_write_node().map(|n| n.name_loc()))
            .or_else(|| {
                n.as_instance_variable_operator_write_node()
                    .map(|n| n.name_loc())
            })
            .or_else(|| n.as_instance_variable_or_write_node().map(|n| n.name_loc()));
        if let Some(name) = update {
            kids.insert(0, at(Kind::Name(usize::MAX), self.text(&name), &name));
            return other("rb.update", kids);
        }
        if let Some(name) = write {
            let mut lhs = self.word(&name, self.text(&name));
            if !self.pattern && n.as_local_variable_write_node().is_some() {
                lhs.kind = Kind::Name(usize::MAX);
            }
            kids.insert(0, lhs);
            return other("rb.assign", kids);
        }
        match n {
            R::ProgramNode { .. } | R::StatementsNode { .. } | R::ElseNode { .. } => {
                kids.pop().unwrap_or_else(|| at(Kind::List, "block", &loc))
            }
            R::ParenthesesNode { .. } | R::EmbeddedStatementsNode { .. } => {
                if let Some(mut body) = kids.pop() {
                    if body.kids.len() == 1 {
                        let value = body.kids.pop().unwrap();
                        if n.as_parentheses_node().is_some() {
                            return other("rb.paren", vec![value]);
                        }
                        return value;
                    }
                    return body;
                }
                other("rb.empty", vec![])
            }
            R::TrueNode { .. } => at(Kind::Bool(true), "true", &loc),
            R::FalseNode { .. } => at(Kind::Bool(false), "false", &loc),
            R::NilNode { .. } => at(Kind::Null, "nil", &loc),
            R::KeywordHashNode { .. } => group(Kind::List, "rb.keywords", &loc, kids),
            R::HashNode { .. } => group(Kind::List, "rb.hash", &loc, kids),
            R::AssocSplatNode { .. } if self.pattern => at(Kind::Dots, "", &loc),
            R::SplatNode { .. } => other("rb.splat", kids),
            R::ArrayNode { .. } if raw.starts_with("%W") => {
                let mut parts = Vec::new();
                for k in kids {
                    if k.text == "rb.interp" {
                        parts.extend(k.kids)
                    } else {
                        parts.push(k)
                    }
                }
                other("rb.interp", parts)
            }
            R::ArrayNode { .. } => group(Kind::List, "rb.array", &loc, kids),
            R::BlockParametersNode { .. } => group(Kind::List, "rb.params", &loc, kids),
            R::LambdaNode { .. } => {
                let mut lambda = other("rb.lambda", kids);
                if let Some(last) = lambda.kids.last() {
                    lambda.end = last.end;
                }
                lambda
            }
            R::BeginNode { .. }
                if kids.len() == 3
                    && kids[1..].iter().all(|n| n.kids.is_empty())
                    && !matches!(&kids[0].kids[..], [value] if value.kind==Kind::Lit) =>
            {
                kids.remove(0)
            }
            R::BeginNode { .. } => other("rb.try", kids),
            R::CaseNode { .. } => {
                let mut node = other("rb.case", kids);
                if let Some(last) = node.kids.last() {
                    node.end = last.end.max(node.start)
                }
                node
            }
            R::WhenNode { .. } => other("rb.when", kids),
            R::IfNode { .. } | R::UnlessNode { .. } => {
                let mut unless = n.as_unless_node().is_some();
                if let Some(test) = kids.first_mut()
                    && test.kind == Kind::Other
                    && test.text == "rb.dot"
                    && test.kids[1].text == "!"
                {
                    *test = test.kids.remove(0);
                    unless = !unless;
                }
                let mut node = other(if unless { "if_unless" } else { "if_rb" }, kids);
                if let Some(last) = node.kids.iter().map(|k| k.end).max() {
                    node.end = last.max(node.start)
                }
                node
            }
            R::RescueModifierNode { .. } => other("rb.rescue_modifier", kids),
            R::AndNode { .. } => other("rb.and", kids),
            R::OrNode { .. } => other("rb.or", kids),
            R::ReturnNode { .. } => other("rb.return", kids),
            R::NextNode { .. } => other("rb.next", kids),
            R::BreakNode { .. } => other("rb.break", kids),
            R::WhileNode { .. } | R::UntilNode { .. } | R::ForNode { .. } => other("rb.loop", kids),
            R::ModuleNode { .. } => other("rb.module", kids),
            R::ClassNode { .. } | R::SingletonClassNode { .. } => other("rb.class", kids),
            R::InterpolatedStringNode { .. }
            | R::InterpolatedXStringNode { .. }
            | R::XStringNode { .. }
            | R::InterpolatedRegularExpressionNode { .. } => {
                let tag = match n {
                    R::InterpolatedStringNode { .. } => "rb.interp",
                    R::InterpolatedRegularExpressionNode { .. } => "rb.regexp",
                    _ => "rb.shell",
                };
                for part in &mut kids {
                    if part.kind == Kind::Lit && self.pattern && part.text == "..." {
                        part.kind = Kind::Dots;
                    } else if part.kind == Kind::Lit
                        && part.start > loc.start() as usize
                        && self.src.as_bytes().get(part.start - 1) != Some(&b'{')
                    {
                        part.text = format!("{}{}", super::matcher::SEGMENT, &*part.text).into();
                    }
                }
                if self.pattern && tag == "rb.shell" && kids.is_empty() {
                    kids.push(at(Kind::Dots, "", &loc));
                }
                let mut node = other(tag, kids);
                if n.as_interpolated_string_node()
                    .is_some_and(|s| s.opening_loc().is_none() && !raw.starts_with("<<"))
                {
                    // Outside methods Opengrep doesn't follow module bodies. Keep
                    // the component expressions Prism used to check independently.
                    if self.stack.iter().rev().find_map(|(p, _)| match p {
                        R::ModuleNode { .. } => Some(true),
                        R::DefNode { .. } | R::ClassNode { .. } | R::SingletonClassNode { .. } => {
                            Some(false)
                        }
                        _ => None,
                    }) == Some(true)
                    {
                        node.text = "rb.concat".into();
                        return node;
                    }
                    let mut joined = Vec::new();
                    let mut end = node.start;
                    let mut literal = false;
                    let first_end = node.kids.first().map_or(node.start, |k| k.end);
                    for part in node.kids {
                        if part.text == "rb.interp" {
                            literal = part.kids.last().is_some_and(|k| k.kind == Kind::Lit);
                            end = part.end.saturating_sub(usize::from(!joined.is_empty()));
                            joined.extend(part.kids);
                        } else {
                            if !literal {
                                end = part.end.saturating_sub(1);
                            } else if end > first_end {
                                end += part.text.len().saturating_sub(1);
                            }
                            literal = true;
                            joined.push(part);
                        }
                    }
                    node.end = end.clamp(first_end.min(node.end), node.end);
                    while !self.src.is_char_boundary(node.end) {
                        node.end -= 1;
                    }
                    node.kids = joined;
                }
                if let Some(s) = n.as_interpolated_string_node()
                    && let Some(close) = s.closing_loc()
                {
                    node.end = node.end.max(
                        close.start() as usize
                            + self.text(&close).trim_end_matches(['\n', '\r']).len(),
                    );
                }
                node
            }
            R::MultiWriteNode { .. } => other("rb.multi", kids),
            R::LocalVariableReadNode { .. } | R::LocalVariableTargetNode { .. }
                if !self.pattern =>
            {
                at(Kind::Name(usize::MAX), raw, &loc)
            }
            R::LocalVariableReadNode { .. } | R::ConstantPathNode { .. } => {
                self.word(&loc, raw.trim_start_matches("::"))
            }
            R::ConstantReadNode { .. }
            | R::RequiredParameterNode { .. }
            | R::InstanceVariableReadNode { .. }
            | R::ClassVariableReadNode { .. }
            | R::GlobalVariableReadNode { .. }
            | R::SelfNode { .. } => self.word(&loc, raw),
            _ if kids.is_empty() => at(Kind::Other, &format!("rb.literal:{raw}"), &loc),
            _ => other("rb.other", kids),
        }
    }

    fn enter(&mut self, n: R<'a>) {
        self.nodes += 1;
        self.failed |= self.stack.len() >= 256
            || self.nodes > 150_000
            || self.nodes.is_multiple_of(512) && Instant::now() >= self.deadline;
        self.stack.push((n, self.out.len()));
    }
    fn leave(&mut self) {
        let (node, start) = self.stack.pop().unwrap();
        if !self.failed {
            let kids = self.out.split_off(start);
            self.out.push(self.node(node, kids));
        }
    }
}

impl<'a> Visit<'a> for Lower<'a> {
    fn visit_branch_node_enter(&mut self, n: R<'a>) {
        self.enter(n)
    }
    fn visit_branch_node_leave(&mut self) {
        self.leave()
    }
    fn visit_leaf_node_enter(&mut self, n: R<'a>) {
        self.enter(n);
        self.leave()
    }
    fn visit_statements_node(&mut self, n: &prism::StatementsNode<'a>) {
        let start = self.out.len();
        for stmt in n.body().iter() {
            if self.failed {
                return;
            }
            self.visit(&stmt);
        }
        let kids = self.out.split_off(start);
        self.out
            .push(group(Kind::List, "block", &n.location(), kids));
    }
    fn visit_begin_node(&mut self, n: &prism::BeginNode<'a>) {
        if self.failed {
            return;
        }
        let block = |this: &mut Self, body: Option<prism::StatementsNode<'a>>| {
            if let Some(body) = body {
                this.visit_statements_node(&body)
            } else {
                this.out.push(at(Kind::List, "block", &n.location()))
            }
        };
        block(self, n.statements());
        let mut rescue = n.rescue_clause();
        while let Some(clause) = rescue {
            self.rescues += 1;
            self.failed |= self.rescues > 384;
            if self.failed {
                return;
            }
            let start = self.out.len();
            for exception in clause.exceptions().iter() {
                self.visit(&exception)
            }
            if let Some(reference) = clause.reference() {
                self.visit(&reference)
            }
            block(self, clause.statements());
            let kids = self.out.split_off(start);
            self.out
                .push(group(Kind::Other, "rb.rescue", &clause.location(), kids));
            rescue = clause.subsequent();
        }
        block(self, n.else_clause().and_then(|c| c.statements()));
        block(self, n.ensure_clause().and_then(|c| c.statements()));
    }
    fn visit_call_node(&mut self, n: &prism::CallNode<'a>) {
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
}
