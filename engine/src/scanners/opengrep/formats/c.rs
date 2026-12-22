//! Lowers C and C++ to the shared tree.
//!
//! Opengrep reads C as C++ with one parser and, when that fails, tries a second one that reads some
//! code differently. `recovered` marks the files where the second one succeeds.
use super::matcher::{Kind, Node};
use regex::Regex;
use std::{
    cell::Cell,
    collections::{HashMap, HashSet},
    sync::LazyLock,
    time::Instant,
};
use tree_sitter as ts;

/// Every function the policies name. One that wasn't read could hide a finding.
static NAMES: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\b(?:access|_?w?system|_?w?popen|execl[pe]?|[a-z]*printf|syslog|errx?|warnx?|gets|_getws",
        r"|l?strcpy|l?strcat|stpcpy|wcscpy|wcscat|[sf]?w?scanf|tmpnam|tmpnam_r|_?tempnam|_?mktemp",
        r"|_wtmpnam|_wtempnam|_wmktemp|open|fopen|freopen|creat|f?chmod(?:at)?|chown|unlink|rename",
        r"|truncate|rand|random|[dlm]rand48|MD[245]\w*|SHA1\w*|CC_(?:MD5|SHA1)|Crypt(?:CreateHash|DeriveKey|GenKey|ImportKey)|BCryptOpenAlgorithmProvider",
        r"|EVP_(?:md|sha1|get_|des|rc|bf|cast5|idea|seed)\w*|EVP_\w+_ecb|mbedtls_(?:ssl_conf_authmode|md5|sha1|des|arc4)\w*|DES_\w+",
        r"|RC4\w*|BF_set_key|SSL_\w*set_\w+|curl_easy_setopt|SSLv\w+|TLSv\w+|umask)",
        r"\s*\)?\s*\(|\bw?cin\s*>>",
    ))
    .unwrap()
});

/// The source's tree and the position of a policy's function that wasn't read, if there is one.
pub(super) fn parse(src: &str, deadline: Instant) -> Option<(Node, Option<usize>)> {
    let parsed = read(src, deadline)?;
    if parsed.1.is_some()
        && let Some(fixed) = super::super::platform_macros(src)
    {
        let repaired = read(&fixed, deadline)?;
        if repaired.1.is_none() {
            return Some(repaired);
        }
    }
    Some(parsed)
}

fn read(src: &str, deadline: Instant) -> Option<(Node, Option<usize>)> {
    let cpp = super::tree(src, &tree_sitter_cpp::LANGUAGE.into(), deadline)?;
    if !cpp.root_node().has_error() {
        return Some((lower(src, &cpp, false, false, deadline)?, None));
    }
    // C alone allows names such as `new`, and macros next to strings.
    let c = super::tree(src, &tree_sitter_c::LANGUAGE.into(), deadline)?;
    let mut errors = 0;
    let recovered = macros(cpp.root_node(), &mut errors) && errors > 0;
    let gap = |tree: &ts::Tree, recovered| {
        let unread = unread(src, tree, recovered, deadline)?;
        Some(unread.or_else(|| malformed(src, tree).then(|| super::error(tree)).flatten()))
    };
    let missed = gap(&cpp, recovered)?;
    if missed.is_some() && gap(&c, false)?.is_none() {
        return Some((lower(src, &c, false, false, deadline)?, None));
    }
    Some((lower(src, &cpp, false, recovered, deadline)?, missed))
}

pub(super) fn pattern(text: &str) -> Option<Node> {
    let text = text.trim();
    let mut code = text.replace("\"...\"", "\"ANY__\"");
    for (from, to) in [
        ("<... ", "DEEP__("),
        (" ...>", ")"),
        ("{ ... }", "{ DOTS__; }"),
    ] {
        code = code.replace(from, to);
    }
    let lines = code
        .lines()
        .map(|l| if l.trim() == "..." { "DOTS__;" } else { l });
    let code = lines.collect::<Vec<_>>().join("\n");
    let code = code.replace("...", "DOTS__").replace('$', "META__");
    let statement = text.ends_with([';', '}']) || text.contains('\n') || text.starts_with("if");
    let end = if statement { "" } else { ";" };
    let src = format!("void f() {{ {code}{end} }}");
    let deadline = super::matcher::far();
    let tree = super::tree(&src, &tree_sitter_cpp::LANGUAGE.into(), deadline)?;
    if tree.root_node().has_error() {
        return None;
    }
    let mut root = lower(&src, &tree, true, false, deadline)?;
    let mut block = root.kids[0].kids.pop()?;
    if block.kids.len() > 1 {
        block.text = "run".into();
        return Some(block);
    }
    let mut only = block.kids.pop()?;
    if !statement && only.text == "expression_statement" {
        only = only.kids.pop()?;
    }
    Some(only)
}

fn lower(
    src: &str,
    tree: &ts::Tree,
    pattern: bool,
    recovered: bool,
    deadline: Instant,
) -> Option<Node> {
    let root = tree.root_node();
    let mut names = Names {
        src,
        scopes: vec![HashMap::new()],
        ids: HashMap::new(),
        state: HashMap::new(),
        texts: HashMap::new(),
        strings: HashSet::new(),
        others: HashMap::new(),
        sets: Vec::new(),
        deadline,
        late: false,
    };
    if !pattern {
        names.visit(root);
        if names.late {
            return None;
        }
    }
    let mut out = Node::new(Kind::List, "block", root.start_byte(), root.end_byte());
    let lower = Lower {
        src,
        pattern,
        recovered,
        ids: names.ids,
        texts: names.texts,
        strings: names.strings,
        copied: Cell::new(0),
        deadline,
    };
    lower.list(root, &mut out);
    // A macro body may have been dropped past the deadline.
    (lower.copied.get() <= MAX_COPIED && Instant::now() < deadline).then_some(out)
}

/// Whether an error can't come from a macro: a stray literal, or unbalanced brackets.
fn malformed(src: &str, tree: &ts::Tree) -> bool {
    tree.root_node().has_error() && (literal(src, tree.root_node()) || !balanced(src))
}

fn literal(src: &str, n: ts::Node) -> bool {
    let mut kids = n.walk();
    if n.is_error() && n.child_count() > 0 {
        let number = |k: ts::Node| matches!(k.kind(), "number_literal" | "char_literal");
        let line = src[..n.start_byte()].rsplit('\n').next().unwrap_or("");
        if !line.trim_start().starts_with('#') && n.children(&mut kids).all(number) {
            return true;
        }
    }
    n.has_error() && n.children(&mut kids).any(|k| literal(src, k))
}

/// Counts brackets outside comments, literals, preprocessor lines and `#else` branches.
fn balanced(text: &str) -> bool {
    let src = text.as_bytes();
    let line = |mut i: usize| {
        while i < src.len() && !(src[i] == b'\n' && !src[..i].ends_with(b"\\")) {
            i += 1;
        }
        i
    };
    let (mut open, mut i, mut start) = ([0i64; 3], 0, true);
    // How many conditionals deep the scan is, and the one whose other branch it skips.
    let (mut depth, mut skip) = (0usize, None);
    while i < src.len() {
        let b = src[i];
        if start && b == b'#' {
            let end = line(i);
            let word = text[i + 1..end].trim_start();
            if word.starts_with("if") {
                depth += 1;
            } else if word.starts_with("el") {
                skip = skip.or(Some(depth));
            } else if word.starts_with("endif") {
                skip = skip.filter(|at| *at != depth);
                depth = depth.saturating_sub(1);
            }
            i = end;
            continue;
        }
        if src[i..].starts_with(b"//") {
            i = line(i);
            continue;
        }
        if src[i..].starts_with(b"/*") {
            let end = text[i + 2..].find("*/");
            i = end.map_or(src.len(), |end| i + end + 4);
            continue;
        }
        start = b == b'\n' || start && b.is_ascii_whitespace();
        if b == b'"' && src[..i].ends_with(b"R") {
            let raw = text[i + 1..].split_once('(');
            let end = raw.and_then(|(tag, body)| {
                let close = format!("){tag}\"");
                Some(tag.len() + 2 + body.find(&close)? + close.len())
            });
            i = end.map_or(src.len(), |end| i + end);
            continue;
        }
        // A quote after a digit separates digits: `1'000`.
        if b == b'"' || b == b'\'' && !(i > 0 && src[i - 1].is_ascii_digit()) {
            i += 1;
            while i < src.len() && src[i] != b && src[i] != b'\n' {
                i += 1 + usize::from(src[i] == b'\\');
            }
        }
        if skip.is_none() {
            match b {
                b'(' => open[0] += 1,
                b')' => open[0] -= 1,
                b'[' => open[1] += 1,
                b']' => open[1] -= 1,
                b'{' => open[2] += 1,
                b'}' => open[2] -= 1,
                _ => {}
            }
        }
        i += 1;
    }
    open == [0; 3]
}

#[test]
fn counts_only_code_brackets() {
    for src in [
        "#if A\nif (a) {\n#elif B\nif (b) {\n#if C\n(\n#endif\n#else\nif (c) {\n#endif\n}\n",
        "a(R\"x(}}) )x\"); // (\n/* { */ b('(', \"{\\\"[\", 1'000);\n",
        "#define X { \\\n  (\n f();\n",
    ] {
        assert!(balanced(src), "{src}");
    }
    assert!(!balanced("#if A\n{\n#else\n}\n#endif\n") && !balanced("f(a;\n"));
}

/// A policy's function in a part of the file that wasn't read. `None` past the deadline.
fn unread(src: &str, tree: &ts::Tree, recovered: bool, deadline: Instant) -> Option<Option<usize>> {
    for m in NAMES.find_iter(src) {
        if Instant::now() >= deadline {
            return None;
        }
        if lost(src, tree.root_node(), m.start(), recovered) {
            return Some(Some(m.start()));
        }
    }
    Some(None)
}

fn lost(src: &str, root: ts::Node, at: usize, recovered: bool) -> bool {
    let Some(mut n) = root.descendant_for_byte_range(at, at + 1) else {
        return true;
    };
    // These policies also look at the code around the call.
    let word = src[at..]
        .split(|c: char| !c.is_alphanumeric())
        .next()
        .unwrap_or("");
    let around = word == "access" || word.starts_with("rand") || word.ends_with("rand48");
    let mut read = false;
    loop {
        match n.kind() {
            "comment"
            | "string_literal"
            | "string_content"
            | "raw_string_literal"
            | "char_literal"
            | "system_lib_string"
            | "preproc_arg"
            | "preproc_def"
            | "preproc_function_def" => return false,
            // An error in the signature leaves the body as it is.
            "compound_statement"
                if around
                    && n.parent()
                        .is_some_and(|p| p.kind() == "function_definition") =>
            {
                return !read || n.has_error();
            }
            "ERROR" if !read || around => return true,
            "call_expression" if !read => {
                let callee = n.child_by_field_name("function");
                read = callee.is_some_and(|c| c.byte_range().contains(&at)) && !n.has_error();
                if read && !around {
                    return false;
                }
            }
            "binary_expression" if word.ends_with("cin") => return n.has_error(),
            // `Lower` turns these back into calls.
            "parameter_declaration" if recovered && !around && !read => return n.has_error(),
            // A declaration, unless a statement was read as one.
            "function_declarator" if !read => {
                let mut up = n.parent();
                while let Some(p) = up {
                    if matches!(p.kind(), "compound_statement" | "ERROR") {
                        return true;
                    }
                    up = p.parent();
                }
                return n.has_error();
            }
            _ => {}
        }
        let Some(up) = n.parent() else {
            return !read || around && n.has_error();
        };
        n = up;
    }
}

fn shift(n: &mut Node, from: usize, to: usize) {
    n.start = (n.start + to).saturating_sub(from);
    n.end = (n.end + to).saturating_sub(from);
    n.kids.iter_mut().for_each(|k| shift(k, from, to));
}

/// Whether every syntax error is a macro call standing on its own.
fn macros(n: ts::Node, errors: &mut usize) -> bool {
    if n.is_error() {
        *errors += 1;
        return n.named_child_count() == 1
            && n.named_child(0)
                .is_some_and(|k| k.kind() == "call_expression");
    }
    let mut c = n.walk();
    !n.has_error() || n.children(&mut c).all(|k| macros(k, errors))
}

/// How many bytes of strings the uses of a file's variables may repeat.
const MAX_COPIED: usize = 16 << 20;

/// The string a variable holds. Opengrep follows these through a function.
#[derive(Clone, Copy)]
enum Text<'t> {
    Literal(ts::Node<'t>),
    Some,
}

type State<'t> = HashMap<usize, Text<'t>>;

/// Which declaration each name refers to, by the name's position, and the string it holds there.
struct Names<'s, 't> {
    src: &'s str,
    scopes: Vec<HashMap<&'s str, usize>>,
    ids: HashMap<usize, usize>,
    state: State<'t>,
    texts: State<'t>,
    /// The variables declared with a string.
    strings: HashSet<usize>,
    /// Variables declared elsewhere, such as in a header.
    others: HashMap<&'s str, usize>,
    /// Every variable set so far, in order.
    sets: Vec<usize>,
    deadline: Instant,
    late: bool,
}

impl<'t> Names<'_, 't> {
    fn define(&mut self, n: ts::Node) {
        self.scopes
            .last_mut()
            .unwrap()
            .insert(&self.src[n.byte_range()], n.start_byte());
        self.ids.insert(n.start_byte(), n.start_byte());
    }

    /// The name a declarator introduces.
    fn declared(mut n: ts::Node<'t>) -> Option<ts::Node<'t>> {
        loop {
            n = match n.kind() {
                "identifier" | "field_identifier" => return Some(n),
                "reference_declarator" => n.named_child(0)?,
                _ => n.child_by_field_name("declarator")?,
            }
        }
    }

    fn set(&mut self, name: ts::Node<'t>, text: Option<Text<'t>>) {
        let next = usize::MAX - self.others.len();
        let id = match self.ids.get(&name.start_byte()) {
            Some(id) => *id,
            None if name.kind() == "identifier" => {
                let name = &self.src[name.byte_range()];
                *self.others.entry(name).or_insert(next)
            }
            None => return,
        };
        self.sets.push(id);
        match text {
            Some(text) => self.state.insert(id, text),
            None => self.state.remove(&id),
        };
    }

    /// The string an expression that was already visited evaluates to.
    fn text(&self, n: ts::Node<'t>) -> Option<Text<'t>> {
        match n.kind() {
            "string_literal" => {
                (self.src[n.byte_range()].starts_with('"')).then_some(Text::Literal(n))
            }
            "concatenated_string" => Some(Text::Literal(n)),
            "identifier" => self.texts.get(&n.start_byte()).copied(),
            "parenthesized_expression" => self.text(n.named_child(0)?),
            "cast_expression" => {
                self.text(n.child_by_field_name("value")?)?;
                Some(Text::Some)
            }
            "conditional_expression" => self.either(
                self.text(n.child_by_field_name("consequence")?)?,
                self.text(n.child_by_field_name("alternative")?)?,
            ),
            "assignment_expression" => self.text(n.child_by_field_name("right")?),
            _ => None,
        }
    }

    fn either(&self, a: Text<'t>, b: Text<'t>) -> Option<Text<'t>> {
        Some(match (a, b) {
            (Text::Literal(x), Text::Literal(y))
                if self.src[x.byte_range()] == self.src[y.byte_range()] =>
            {
                a
            }
            _ => Text::Some,
        })
    }

    /// What holds after either of two paths.
    fn join(&self, a: &State<'t>, b: &State<'t>) -> State<'t> {
        a.iter()
            .filter_map(|(id, x)| Some((*id, self.either(*x, *b.get(id)?)?)))
            .collect()
    }

    fn kids(&mut self, n: ts::Node<'t>) {
        let mut c = n.walk();
        for k in n.children(&mut c) {
            self.visit(k)
        }
    }

    /// Visits a branch and returns what holds after it, unless it leaves.
    fn branch(&mut self, n: ts::Node<'t>) -> Option<State<'t>> {
        self.scopes.push(HashMap::new());
        self.visit(n);
        self.scopes.pop();
        let leaves = |k: ts::Node| {
            matches!(
                k.kind(),
                "return_statement"
                    | "goto_statement"
                    | "break_statement"
                    | "continue_statement"
                    | "throw_statement"
            )
        };
        let mut c = n.walk();
        let left = leaves(n) || n.children(&mut c).any(leaves);
        (!left).then(|| self.state.clone())
    }

    fn visit(&mut self, n: ts::Node<'t>) {
        // Opengrep lets names out of every other block, loops included.
        let scope = matches!(
            n.kind(),
            "if_statement"
                | "lambda_expression"
                | "class_specifier"
                | "struct_specifier"
                | "namespace_definition"
        );
        // Branches copy the state.
        let copies = matches!(
            n.kind(),
            "if_statement" | "case_statement" | "do_statement" | "lambda_expression"
        );
        self.late |= copies && Instant::now() >= self.deadline;
        if self.late {
            return;
        }
        if scope {
            self.scopes.push(HashMap::new());
        }
        match n.kind() {
            "identifier" => {
                let name = &self.src[n.byte_range()];
                let id = match self.scopes.iter().rev().find_map(|s| s.get(name)) {
                    Some(id) => Some(*self.ids.entry(n.start_byte()).or_insert(*id)),
                    None => self.others.get(name).copied(),
                };
                if let Some(text) = id.and_then(|id| self.state.get(&id)) {
                    self.texts.insert(n.start_byte(), *text);
                }
            }
            "declaration"
            | "parameter_declaration"
            | "optional_parameter_declaration"
            | "field_declaration"
            | "for_range_loop" => {
                let mut c = n.walk();
                let vars: Vec<_> = n.children_by_field_name("declarator", &mut c).collect();
                // A prototype doesn't hide the function it declares.
                let prototype =
                    |v: &ts::Node| n.kind() == "declaration" && v.kind() == "function_declarator";
                for v in vars.iter().filter(|v| !prototype(v)) {
                    // The value still sees an earlier variable of the same name.
                    if let Some(value) = v.child_by_field_name("value") {
                        self.visit(value)
                    }
                    if let Some(name) = Self::declared(*v) {
                        self.define(name)
                    }
                }
                if n.kind() == "for_range_loop" {
                    self.state.clear();
                }
                let mut c = n.walk();
                for k in n.children(&mut c) {
                    let value = k.child_by_field_name("value");
                    if vars.contains(&k) && value.is_some() {
                        let mut c = k.walk();
                        for k in k.children(&mut c).filter(|k| Some(*k) != value) {
                            self.visit(k)
                        }
                    } else {
                        self.visit(k)
                    }
                }
                for v in vars {
                    if let Some(name) = Self::declared(v) {
                        let value = v.child_by_field_name("value");
                        let text = value.and_then(|v| self.text(v));
                        if text.is_some() {
                            self.strings.insert(name.start_byte());
                        }
                        self.set(name, text);
                    }
                }
                if n.kind() == "for_range_loop" {
                    self.state.clear();
                }
            }
            "assignment_expression" => {
                self.kids(n);
                let (left, right) = (
                    n.child_by_field_name("left"),
                    n.child_by_field_name("right"),
                );
                let plain = n
                    .child_by_field_name("operator")
                    .is_some_and(|o| o.kind() == "=");
                match left.map(|l| (l, l.kind())) {
                    Some((l, "identifier")) => {
                        let text = right.filter(|_| plain).and_then(|r| self.text(r));
                        self.set(l, text)
                    }
                    Some((l, "subscript_expression")) => {
                        if let Some(l) = l.child_by_field_name("argument") {
                            self.set(l, None)
                        }
                    }
                    _ => {}
                }
            }
            "update_expression" => {
                self.kids(n);
                if let Some(l) = n.child_by_field_name("argument") {
                    self.set(l, None)
                }
            }
            "function_definition" => {
                // A method hides a constant of its name; a plain function doesn't.
                if n.parent()
                    .is_some_and(|p| p.kind() == "field_declaration_list")
                    && let Some(name) = n.child_by_field_name("declarator").and_then(Self::declared)
                {
                    self.define(name)
                }
                self.scopes.push(HashMap::new());
                let outer = std::mem::take(&mut self.state);
                self.kids(n);
                self.state = outer;
                self.scopes.pop();
            }
            "if_statement" => {
                if let Some(c) = n.child_by_field_name("condition") {
                    self.visit(c)
                }
                let before = self.state.clone();
                let yes = n.child_by_field_name("consequence").map(|b| self.branch(b));
                self.state = before.clone();
                let no = match n.child_by_field_name("alternative") {
                    // An `else` holds its statement.
                    Some(b) => self.branch(b.named_child(0).unwrap_or(b)),
                    None => Some(before.clone()),
                };
                self.state = match (yes.flatten(), no) {
                    (Some(a), Some(b)) => self.join(&a, &b),
                    (Some(a), None) | (None, Some(a)) => a,
                    (None, None) => before,
                };
            }
            "while_statement" | "for_statement" => {
                let body = n.child_by_field_name("body");
                let mut c = n.walk();
                for k in n.children(&mut c) {
                    if Some(k) == body {
                        self.state.clear();
                    }
                    self.visit(k)
                }
                self.state.clear();
            }
            "do_statement" => {
                let mark = self.sets.len();
                self.kids(n);
                let sets: HashSet<_> = self.sets[mark..].iter().copied().collect();
                self.state.retain(|id, _| sets.contains(id));
            }
            "labeled_statement" => {
                self.state.clear();
                self.kids(n);
            }
            "switch_statement" => {
                if let Some(c) = n.child_by_field_name("condition") {
                    self.visit(c)
                }
                let before = self.state.clone();
                let mut after = None;
                let mut rest = true;
                if let Some(body) = n.child_by_field_name("body") {
                    let mut c = body.walk();
                    for k in body.children(&mut c) {
                        self.state = before.clone();
                        self.visit(k);
                        if k.kind() == "case_statement" {
                            rest &= k.child_by_field_name("value").is_some();
                            after = Some(match after {
                                Some(after) => self.join(&after, &self.state),
                                None => self.state.clone(),
                            });
                        }
                    }
                }
                self.state = match after {
                    Some(after) if rest => self.join(&before, &after),
                    Some(after) => after,
                    None => before,
                };
            }
            "lambda_expression" | "catch_clause" => {
                let before = self.state.clone();
                self.kids(n);
                self.state = before;
            }
            _ => self.kids(n),
        }
        if scope {
            self.scopes.pop();
        }
    }
}

struct Lower<'a, 't> {
    src: &'a str,
    pattern: bool,
    recovered: bool,
    ids: HashMap<usize, usize>,
    texts: State<'t>,
    strings: HashSet<usize>,
    copied: Cell<usize>,
    deadline: Instant,
}

impl Lower<'_, '_> {
    fn text(&self, n: ts::Node) -> &str {
        &self.src[n.byte_range()]
    }

    fn list(&self, n: ts::Node, out: &mut Node) {
        let mut c = n.walk();
        for k in n
            .named_children(&mut c)
            .filter(|k| !matches!(k.kind(), "comment" | "type_qualifier"))
        {
            self.push(k, out)
        }
    }

    /// Adds a node to a list, splitting declarations by variable.
    fn push(&self, n: ts::Node, out: &mut Node) {
        match n.kind() {
            "declaration" => {
                let mut c = n.walk();
                let vars: Vec<_> = n.children_by_field_name("declarator", &mut c).collect();
                let (mut quals, mut c) = (Vec::new(), n.walk());
                let mut k = n.walk();
                let constant = n
                    .named_children(&mut k)
                    .any(|k| k.kind() == "type_qualifier" && self.text(k) == "const");
                if constant {
                    quals.push(Node::new(Kind::Str, "const", 0, 0))
                }
                for k in n.named_children(&mut c) {
                    if vars.contains(&k)
                        || matches!(
                            k.kind(),
                            "comment" | "storage_class_specifier" | "type_qualifier"
                        )
                    {
                        continue;
                    }
                    quals.push(self.lower(k));
                }
                for v in vars {
                    let mut var = Node::new(Kind::Other, "var", n.start_byte(), n.end_byte());
                    let mut ty = Node::new(Kind::List, "type", n.start_byte(), n.start_byte());
                    ty.kids = quals.clone();
                    let mut d = v;
                    while let Some(k) = d.child_by_field_name("declarator") {
                        if d.kind() == "pointer_declarator" {
                            ty.kids.push(Node::new(Kind::Str, "*", 0, 0))
                        }
                        d = k
                    }
                    var.kids = vec![ty];
                    var.kids.push(self.lower(v));
                    out.kids.push(var);
                }
            }
            _ => out.kids.push(self.lower(n)),
        }
    }

    /// A branch's statements, with or without braces.
    fn body(&self, n: ts::Node) -> Node {
        if n.kind() == "compound_statement" {
            return self.lower(n);
        }
        let mut out = Node::new(Kind::List, "block", n.start_byte(), n.end_byte());
        self.push(n, &mut out);
        out
    }

    fn lower(&self, n: ts::Node) -> Node {
        let t = self.text(n);
        let node = |kind, t: &str| Node::new(kind, t, n.start_byte(), n.end_byte());
        if self.pattern {
            let bare = t.trim_end_matches(';').trim();
            if bare == "DOTS__" {
                return node(Kind::Dots, "");
            }
            if let Some(m) = t
                .strip_prefix("META__")
                .filter(|m| m.bytes().all(|b| b.is_ascii_uppercase() || b == b'_'))
            {
                return node(Kind::Meta, &format!("${m}"));
            }
            if let Some(_) = t.strip_prefix("DEEP__(")
                && n.kind() == "call_expression"
            {
                let mut out = node(Kind::Deep, "");
                out.kids.push(
                    self.lower(
                        n.child_by_field_name("arguments")
                            .unwrap()
                            .named_child(0)
                            .unwrap(),
                    ),
                );
                return out;
            }
        }
        match n.kind() {
            "parenthesized_expression" | "condition_clause" if n.named_child_count() == 1 => {
                self.lower(n.named_child(0).unwrap())
            }
            "if_statement" => {
                let mut out = node(Kind::Other, "if");
                if let Some(c) = n.child_by_field_name("condition") {
                    out.kids.push(self.lower(c))
                }
                if let Some(c) = n.child_by_field_name("consequence") {
                    out.kids.push(self.body(c))
                }
                if let Some(c) = n.child_by_field_name("alternative") {
                    out.kids.push(self.body(c.named_child(0).unwrap_or(c)))
                }
                out
            }
            // A string behind a cast or a condition is still a string.
            "cast_expression" | "conditional_expression"
                if n.parent().is_some_and(|p| {
                    p.kind() == "init_declarator"
                        && Names::declared(p)
                            .is_some_and(|d| self.strings.contains(&d.start_byte()))
                }) =>
            {
                node(Kind::Lit, "\0some")
            }
            // `(system)(x)` reads as a cast.
            "cast_expression"
                if n.child_by_field_name("value")
                    .is_some_and(|v| v.kind() == "parenthesized_expression")
                    && n.child_by_field_name("type")
                        .is_some_and(|t| t.named_child_count() == 1) =>
            {
                let (ty, value) = (
                    n.child_by_field_name("type"),
                    n.child_by_field_name("value"),
                );
                let mut out = node(Kind::Other, "call_expression");
                out.kids
                    .push(self.lower(ty.unwrap().named_child(0).unwrap()));
                out.start = out.kids[0].start;
                let mut args = Node::new(
                    Kind::List,
                    "args",
                    value.unwrap().start_byte(),
                    n.end_byte(),
                );
                args.kids.push(self.lower(value.unwrap()));
                out.kids.push(args);
                out
            }
            "case_statement" => {
                let mut out = node(Kind::List, "block");
                let value = n.child_by_field_name("value");
                let mut c = n.walk();
                for k in n.named_children(&mut c) {
                    if Some(k) != value && k.kind() != "comment" {
                        self.push(k, &mut out)
                    }
                }
                out
            }
            "return_statement" => {
                let mut out = node(Kind::Other, n.kind());
                if let Some(c) = n.named_child(0) {
                    out.kids.push(self.lower(c))
                }
                out
            }
            "pointer_declarator" if n.parent().is_some_and(|p| p.kind() == "init_declarator") => {
                self.lower(n.child_by_field_name("declarator").unwrap_or(n))
            }
            "compound_statement"
            | "declaration_list"
            | "translation_unit"
            | "field_declaration_list" => {
                let mut out = node(Kind::List, "block");
                self.list(n, &mut out);
                out
            }
            "argument_list" => {
                let mut out = node(Kind::List, "args");
                self.list(n, &mut out);
                out
            }
            // After a syntax error, Opengrep's second parser reads these as calls and skips `#if 0`.
            "parameter_declaration"
                if self.recovered
                    && n.child_by_field_name("declarator")
                        .is_some_and(|d| d.kind() == "abstract_function_declarator") =>
            {
                let d = n.child_by_field_name("declarator").unwrap();
                let mut out = node(Kind::Other, "call_expression");
                out.kids
                    .push(self.lower(n.child_by_field_name("type").unwrap()));
                let mut args = Node::new(Kind::List, "args", d.start_byte(), d.end_byte());
                let p = d.child_by_field_name("parameters").unwrap_or(d);
                let mut c = p.walk();
                for k in p.named_children(&mut c) {
                    args.kids.push(if k.named_child_count() == 1 {
                        self.lower(k.named_child(0).unwrap())
                    } else {
                        self.lower(k)
                    })
                }
                out.kids.push(args);
                out
            }
            "preproc_def" | "preproc_function_def"
                if self.recovered
                    && n.child_by_field_name("value")
                        .is_some_and(|v| self.text(v).contains('(')) =>
            {
                let v = n.child_by_field_name("value").unwrap();
                let mut out = node(Kind::Other, "macro");
                let code = format!("void f() {{{};}}", self.text(v));
                let tree = super::tree(&code, &tree_sitter_cpp::LANGUAGE.into(), self.deadline);
                if let Some(tree) = tree
                    && !tree.root_node().has_error()
                    && let Some(mut root) = lower(&code, &tree, false, false, self.deadline)
                {
                    shift(&mut root, 10, v.start_byte());
                    out.kids.push(root);
                }
                out
            }
            "preproc_if"
                if self.recovered
                    && n.child_by_field_name("condition")
                        .is_some_and(|c| self.text(c) == "0") =>
            {
                node(Kind::Other, "hidden")
            }
            "concatenated_string"
                if {
                    let mut c = n.walk();
                    n.named_children(&mut c).any(|k| k.kind() == "identifier")
                } && (self.recovered
                    || n.named_child(0).is_some_and(|k| k.kind() != "identifier")) =>
            {
                let start = t.find('"').unwrap_or(0) + 1;
                let end = t.rfind('"').unwrap_or(t.len()).max(start);
                let mut out = node(Kind::Lit, "\0mixed");
                out.kids.push(Node::new(
                    Kind::Str,
                    &t[start..end],
                    n.start_byte() + start,
                    n.start_byte() + end,
                ));
                out
            }
            "concatenated_string"
                if {
                    let mut c = n.walk();
                    n.named_children(&mut c).any(|k| k.kind() == "identifier")
                } =>
            {
                node(Kind::Str, t)
            }
            "string_literal" | "concatenated_string" | "raw_string_literal" => {
                let start = t.find('"').unwrap_or(0) + 1;
                let end = t.rfind('"').unwrap_or(t.len()).max(start);
                let inner = &t[start..end];
                let inner = if self.pattern {
                    match inner {
                        "ANY__" => "...".to_string(),
                        i => i.replace("META__", "$"),
                    }
                } else {
                    inner.to_string()
                };
                let mut out = node(Kind::Lit, &inner);
                out.kids.push(Node::new(
                    Kind::Str,
                    inner,
                    n.start_byte() + start,
                    n.start_byte() + end,
                ));
                out
            }
            // `f(void)` declares a function, however the code around it reads.
            "call_expression" if self.text(n).trim_end().ends_with("(void)") => {
                node(Kind::Other, "declaration")
            }
            "identifier"
                if (self.ids.contains_key(&n.start_byte())
                    || self.texts.contains_key(&n.start_byte()))
                    && !n.parent().is_some_and(|p| {
                        p.kind() == "call_expression"
                            && p.child_by_field_name("function") == Some(n)
                    }) =>
            {
                let id = self.ids.get(&n.start_byte());
                let mut out = node(Kind::Str, &id.map_or(t.into(), |id| format!("{t}#{id}")));
                match self.texts.get(&n.start_byte()) {
                    Some(Text::Literal(text)) => {
                        self.copied.set(self.copied.get() + text.byte_range().len());
                        if self.copied.get() > MAX_COPIED {
                            return out;
                        }
                        let mut text = self.lower(*text);
                        if let Some(inner) = text.kids.first() {
                            text.text = inner.text.clone();
                        }
                        out.kids.push(text);
                    }
                    Some(Text::Some) => out.kids.push(node(Kind::Lit, "\0some")),
                    None => {}
                }
                out
            }
            _ if n.named_child_count() == 0
                || matches!(n.kind(), "qualified_identifier" | "sized_type_specifier")
                    && !t.contains('<') =>
            {
                node(
                    Kind::Str,
                    t.split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ")
                        .trim_start_matches("::"),
                )
            }
            _ => {
                let mut out = node(Kind::Other, n.kind());
                let mut c = n.walk();
                for k in n.children(&mut c) {
                    if k.kind() == "comment" {
                        continue;
                    }
                    if k.is_named() {
                        self.push(k, &mut out)
                    } else if !matches!(
                        k.kind(),
                        "const" | "(" | ")" | ";" | "{" | "}" | "," | "if" | "return" | "[" | "]"
                    ) {
                        out.kids
                            .push(Node::new(Kind::Str, k.kind(), k.start_byte(), k.end_byte()))
                    }
                }
                // Opengrep's ranges skip the parentheses around the first operand.
                if matches!(
                    n.kind(),
                    "call_expression"
                        | "binary_expression"
                        | "assignment_expression"
                        | "field_expression"
                ) && let Some(k) = out.kids.first()
                {
                    out.start = k.start
                }
                out
            }
        }
    }
}
