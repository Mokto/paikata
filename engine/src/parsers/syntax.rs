use anyhow::{Context, Result, ensure};
use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;
use std::time::Instant;
use tree_sitter::{Node, ParseOptions, Parser, Point};

use super::{go, js, php, py, rust, ts};

pub(crate) struct Usage<'a> {
    pub module: &'a str,
    pub call: Option<&'a str>,
    pub line: usize,
    pub dot: bool,
}

struct Call<'a> {
    name: &'a str,
    field: Option<&'a str>,
    at: Point,
    format_macro: Option<&'a str>,
}

#[derive(Default)]
struct File<'a> {
    imports: Vec<Usage<'a>>,
    bindings: HashMap<&'a str, (&'a str, Option<&'a str>)>,
    shadowed: HashSet<&'a str>,
    calls: Vec<Call<'a>>,
    common: HashSet<&'a str>,
    scopes: HashMap<&'a str, std::ops::Range<Point>>,
    dot_imports: Vec<&'a str>,
    wildcard: bool,
    local_modules: HashSet<&'a str>,
}

fn literal(s: &str) -> Option<&str> {
    let quote = s.chars().next()?;
    let value = s.strip_prefix(quote)?.strip_suffix(quote)?;
    (matches!(quote, '\'' | '"' | '`') && !value.contains(['\\', quote]) && value.len() <= 512)
        .then_some(value)
}

fn require<'a>(n: Node, src: &'a str) -> Option<&'a str> {
    let declaration = n.parent()?;
    if declaration.parent()?.kind() != "program"
        || !matches!(declaration.child(0)?.kind(), "const" | "var")
    {
        return None;
    }
    let value = n.child_by_field_name("value")?;
    if value.kind() != "call_expression"
        || &src[value.child_by_field_name("function")?.byte_range()] != "require"
    {
        return None;
    }
    let args = value.child_by_field_name("arguments")?;
    let arg = args.named_child(0)?;
    if args.named_child_count() != 1 || arg.kind() != "string" {
        return None;
    }
    literal(&src[arg.byte_range()])
}

// Rust macro arguments are token trees, not call expressions.
fn format_call<'a>(node: Node, args: Node, src: &'a str) -> Option<Call<'a>> {
    if args.kind() != "token_tree"
        || node.prev_sibling()?.kind() != ","
        || !matches!(
            args.child(1)?.kind(),
            "string_literal" | "raw_string_literal"
        )
    {
        return None;
    }
    let mac = &src[args.parent()?.child_by_field_name("macro")?.byte_range()];
    if !matches!(
        mac,
        "println" | "print" | "eprintln" | "eprint" | "format" | "format_args"
    ) {
        return None;
    }
    let sep = node.next_sibling()?;
    let field = sep.next_sibling()?;
    let params = field.next_sibling()?;
    if sep.kind() != "::"
        || field.kind() != "identifier"
        || params.kind() != "token_tree"
        || params.child(0)?.kind() != "("
    {
        return None;
    }
    Some(Call {
        name: &src[node.byte_range()],
        field: Some(&src[field.byte_range()]),
        at: node.start_position(),
        format_macro: Some(mac),
    })
}

fn go_alias(path: &str) -> &str {
    let mut parts = path.rsplit('/');
    let last = parts.next().unwrap();
    if last
        .strip_prefix('v')
        .is_some_and(|s| s.parse::<u32>().is_ok())
    {
        parts.next().unwrap_or(last)
    } else {
        last
    }
}

impl<'a> File<'a> {
    fn imported(&mut self, module: &'a str, line: usize) {
        self.imports.push(Usage {
            module,
            call: None,
            line,
            dot: false,
        });
    }

    fn bind(&mut self, local: &'a str, module: &'a str, export: Option<&'a str>) {
        if self.bindings.insert(local, (module, export)).is_some() {
            self.shadowed.insert(local);
        }
    }

    fn import(&mut self, node: Node, src: &'a str) {
        let text = |n: Node| &src[n.byte_range()];
        let go = node.kind() == "import_spec";
        let Some(module) = node
            .child_by_field_name(if go { "path" } else { "source" })
            .and_then(|n| literal(text(n)))
        else {
            return;
        };
        let mut runtime = true;
        if go {
            let alias = node
                .child_by_field_name("name")
                .map(text)
                .unwrap_or_else(|| go_alias(module));
            match alias {
                "." => self.dot_imports.push(module),
                "_" => {}
                _ => self.bind(alias, module, None),
            }
        } else {
            for part in node.children(&mut node.walk()) {
                if part.kind() == "type" {
                    return;
                }
                if part.kind() != "import_clause" {
                    continue;
                }
                runtime = false;
                for binding in part.named_children(&mut part.walk()) {
                    match binding.kind() {
                        "identifier" => {
                            self.bind(text(binding), module, None);
                            runtime = true;
                        }
                        "namespace_import" => {
                            if let Some(local) = binding.named_child(0) {
                                self.bind(text(local), module, None);
                                runtime = true;
                            }
                        }
                        "named_imports" => {
                            for item in binding.named_children(&mut binding.walk()) {
                                if item.child(0).is_some_and(|n| n.kind() == "type") {
                                    continue;
                                }
                                if let Some(name) = item.child_by_field_name("name") {
                                    let alias = item.child_by_field_name("alias").unwrap_or(name);
                                    self.bind(text(alias), module, Some(text(name)));
                                    runtime = true;
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        if runtime {
            self.imported(module, node.start_position().row + 1);
        }
    }

    fn python_fallback(&mut self, node: Node, src: &'a str) -> Option<()> {
        let scope = node.parent()?;
        if scope.kind() != "module" && scope.parent()?.kind() != "function_definition" {
            return None;
        }
        let handler = node.named_child(1)?;
        if node.named_child_count() != 2
            || handler.kind() != "except_clause"
            || handler.child_count() != 4
            || !matches!(
                &src[handler.child_by_field_name("value")?.byte_range()],
                "ImportError" | "ModuleNotFoundError"
            )
        {
            return None;
        }
        let imports = |block: Node| {
            let mut branch = Self::default();
            for statement in block.named_children(&mut block.walk()) {
                match statement.kind() {
                    "import_from_statement" => branch.python_import(statement, src, true),
                    "comment" => (),
                    _ => return None,
                }
            }
            (!branch.wildcard && branch.shadowed.is_empty()).then_some(branch.bindings)
        };
        let primary = imports(node.child_by_field_name("body")?)?;
        let fallback = imports(handler.named_child(1)?)?;
        if primary.len() != fallback.len()
            || primary.iter().any(|(name, (module, _))| {
                !fallback
                    .get(name)
                    .is_some_and(|(other, _)| module.split('.').next() == other.split('.').next())
            })
        {
            return None;
        }
        for (local, binding) in primary {
            let (module, export) = if binding == fallback[local] {
                binding
            } else {
                // Both paths call this package, but no particular export is certain.
                (binding.0.split('.').next().unwrap(), Some(""))
            };
            self.bind(local, module, export);
            self.scopes
                .insert(local, node.end_position()..scope.end_position());
        }
        Some(())
    }

    fn python_import(&mut self, node: Node, src: &'a str, fallback: bool) {
        let text = |n: Node| &src[n.byte_range()];
        let from = node.child_by_field_name("module_name");
        let scope = node.parent().unwrap();
        let supported = fallback
            || scope.kind() == "module"
            || scope.parent().is_some_and(|owner| match owner.kind() {
                "function_definition" => true,
                "if_statement" | "elif_clause" | "else_clause" => {
                    !owner.child_by_field_name("condition").is_some_and(|n| {
                        matches!(text(n), "TYPE_CHECKING" | "typing.TYPE_CHECKING")
                    }) && !std::iter::successors(owner.parent(), Node::parent)
                        .take_while(|n| n.kind() != "function_definition")
                        .any(|n| n.kind() == "class_definition")
                }
                _ => false,
            });
        if node
            .named_children(&mut node.walk())
            .any(|n| n.kind() == "wildcard_import")
        {
            self.wildcard = true;
        }
        for item in node.children_by_field_name("name", &mut node.walk()) {
            let name = text(item.child_by_field_name("name").unwrap_or(item));
            let local = item
                .child_by_field_name("alias")
                .map(text)
                .unwrap_or_else(|| name.split('.').next().unwrap());
            let module = from.map(text).unwrap_or(name);
            if !supported || module.starts_with('.') {
                self.shadowed.insert(local);
                continue;
            }
            self.imported(module, node.start_position().row + 1);
            if from.is_none() && name.contains('.') && item.kind() != "aliased_import" {
                self.shadowed.insert(local);
                continue;
            }
            self.bind(local, module, from.map(|_| name));
            self.scopes
                .insert(local, node.end_position()..scope.end_position());
        }
    }

    fn rust_import(&mut self, node: Node, src: &'a str) {
        let Some(arg) = node
            .child_by_field_name("argument")
            .or_else(|| node.child_by_field_name("name"))
        else {
            return;
        };
        let text = |n: Node| &src[n.byte_range()];
        let scope = node.parent().unwrap();
        let mut bind = |item: Node, prefix: Option<&'a str>| {
            let path = text(
                item.child_by_field_name("path")
                    .filter(|_| item.kind() == "use_as_clause")
                    .unwrap_or(item),
            );
            let (module, export) = if let Some(prefix) = prefix {
                (prefix, Some(path))
            } else if let Some((module, symbol)) = path.split_once("::") {
                (module, Some(symbol))
            } else {
                (path, None)
            };
            let local = item
                .child_by_field_name("alias")
                .or_else(|| node.child_by_field_name("alias"))
                .map(text)
                .unwrap_or_else(|| path.rsplit("::").next().unwrap());
            if !matches!(scope.kind(), "source_file" | "block")
                || matches!(module, "self" | "super" | "crate")
                || module.contains("::")
            {
                self.shadowed.insert(local);
                return;
            }
            self.imported(module, node.start_position().row + 1);
            if scope.kind() == "block" {
                self.scopes
                    .insert(local, scope.start_position()..scope.end_position());
            }
            if export.is_some_and(|s| s.contains("::")) {
                self.shadowed.insert(local);
            } else {
                self.bind(local, module, export);
            }
        };
        match arg.kind() {
            "use_as_clause" | "identifier" | "scoped_identifier" => bind(arg, None),
            "scoped_use_list" => {
                if let (Some(path), Some(list)) = (
                    arg.child_by_field_name("path"),
                    arg.child_by_field_name("list"),
                ) {
                    for item in list.named_children(&mut list.walk()) {
                        bind(item, Some(text(path)));
                    }
                }
            }
            _ => self.wildcard = true,
        }
    }

    fn visit(
        &mut self,
        cursor: &mut tree_sitter::TreeCursor,
        parent: Option<Node>,
        grandparent: Option<Node>,
        src: &'a str,
        depth: usize,
    ) -> Result<()> {
        ensure!(depth < 192);
        let n = cursor.node();
        let text = |node: Node| &src[node.byte_range()];
        if n.kind() == "try_statement" && self.python_fallback(n, src).is_some() {
            return Ok(());
        }
        let mut call = |base, field| {
            self.calls.push(Call {
                name: text(base),
                field,
                at: n.start_position(),
                format_macro: None,
            })
        };
        match n.kind() {
            "import_from_statement" | "import_statement"
                if n.child_by_field_name("source").is_none() =>
            {
                self.python_import(n, src, false);
                return Ok(());
            }
            "type_spec" | "type_alias" | "type_parameter_declaration" => {
                if let Some(name) = n.child_by_field_name("name") {
                    self.shadowed.insert(text(name));
                }
            }
            "mod_item" => {
                if let Some(name) = n.child_by_field_name("name") {
                    self.local_modules.insert(text(name));
                }
            }
            "use_declaration" | "extern_crate_declaration" => {
                self.rust_import(n, src);
                return Ok(());
            }
            "import_spec" | "import_statement" => {
                self.import(n, src);
                return Ok(());
            }
            "variable_declarator" => {
                if let Some(module) = require(n, src)
                    && let Some(local) = n.child_by_field_name("name")
                {
                    let declaration = n.parent().unwrap();
                    let mut bind = |name, export| {
                        self.bind(name, module, export);
                        if declaration.kind() == "variable_declaration" {
                            let program = declaration.parent().unwrap();
                            self.scopes
                                .insert(name, n.end_position()..program.end_position());
                        }
                    };
                    match local.kind() {
                        "identifier" => bind(text(local), None),
                        "object_pattern" => {
                            for item in local.named_children(&mut local.walk()) {
                                match item.kind() {
                                    "shorthand_property_identifier_pattern" => {
                                        bind(text(item), Some(text(item)))
                                    }
                                    "pair_pattern" => {
                                        if let Some(key) = item
                                            .child_by_field_name("key")
                                            .filter(|k| k.kind() == "property_identifier")
                                            && let Some(value) = item
                                                .child_by_field_name("value")
                                                .filter(|v| v.kind() == "identifier")
                                        {
                                            bind(text(value), Some(text(key)));
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                        _ => return Ok(()),
                    }
                    self.common.insert(module);
                    self.imported(module, n.start_position().row + 1);
                    return Ok(());
                }
            }
            "call" => {
                if let Some(function) = n.child_by_field_name("function") {
                    let mut base = function;
                    while base.kind() == "attribute" {
                        base = base
                            .child_by_field_name("object")
                            .context("missing receiver")?;
                    }
                    if base.kind() == "identifier" {
                        let member = (function != base).then(|| text(function));
                        call(base, member);
                    }
                }
            }
            "call_expression" => {
                if let Some(f) = n.child_by_field_name("function") {
                    let f = if f.kind() == "generic_function" {
                        f.child_by_field_name("function")
                            .context("missing generic function")?
                    } else {
                        f
                    };
                    if f.kind() == "identifier" {
                        call(f, None);
                    } else if matches!(
                        f.kind(),
                        "member_expression" | "selector_expression" | "scoped_identifier"
                    ) && let Some(obj) = f
                        .child_by_field_name("object")
                        .or_else(|| f.child_by_field_name("operand"))
                        .or_else(|| f.child_by_field_name("path"))
                        .filter(|o| o.kind() == "identifier")
                        && let Some(field) = f
                            .child_by_field_name("property")
                            .or_else(|| f.child_by_field_name("field"))
                            .or_else(|| f.child_by_field_name("name"))
                    {
                        call(obj, Some(text(field)));
                    }
                }
            }
            // A second binding anywhere in the file makes the alias unsafe to resolve.
            "identifier" | "shorthand_property_identifier_pattern"
                if !parent.is_some_and(|p| {
                    (matches!(
                        p.kind(),
                        "member_expression"
                            | "selector_expression"
                            | "attribute"
                            | "scoped_identifier"
                    ) && !grandparent
                        .is_some_and(|parent| parent.child_by_field_name("left") == Some(p)))
                        || (p.kind() == "argument_list"
                            && p.named_child(0) == Some(n)
                            && grandparent.is_some_and(|call| {
                                call.kind() == "call"
                                    && call.child_by_field_name("function").map(text)
                                        == Some("getattr")
                            }))
                        || p.child_by_field_name("function") == Some(n)
                        || p.child_by_field_name("macro") == Some(n)
                }) =>
            {
                if let Some(call) = parent.and_then(|args| format_call(n, args, src)) {
                    self.calls.push(call);
                } else {
                    self.shadowed.insert(text(n));
                }
            }
            _ => {}
        }
        if n.named_child_count() == 0 || !cursor.goto_first_child() {
            return Ok(());
        }
        // Only the first named child can continue a left-nested operator spine.
        // Flatten its depth, but keep the real ancestors for shadowing checks.
        let flatten = matches!(
            n.kind(),
            "union_type" | "intersection_type" | "binary_expression"
        );
        let mut spine = Vec::new();
        let mut current = n;
        let mut first = true;
        loop {
            let child = cursor.node();
            if child.is_named() {
                if flatten && first && child.kind() == n.kind() && cursor.goto_first_child() {
                    spine.push(current);
                    current = child;
                    continue;
                }
                self.visit(
                    cursor,
                    Some(current),
                    spine.last().copied().or(parent),
                    src,
                    depth + 1,
                )?;
                first = false;
            }
            while !cursor.goto_next_sibling() {
                cursor.goto_parent();
                let Some(outer) = spine.pop() else {
                    return Ok(());
                };
                current = outer;
                first = false;
            }
        }
    }
}

pub(crate) fn tree(src: &str, ext: &str, deadline: Instant) -> Result<tree_sitter::Tree> {
    let mut tree = raw(src, ext, deadline)?;
    if ext == "rs" && tree.root_node().has_error() && src.contains("try!(") {
        tree = rust::retry_legacy_try(src, tree.root_node(), deadline)?;
    }
    ensure!(!tree.root_node().has_error() || (ext != "rs" && typed_tags(tree.root_node())));
    Ok(tree)
}

// tree-sitter-typescript 0.23 reads a tagged template with object type arguments
// (styled.div<{ a?: T }>`...`, common with styled-components) by inserting a missing `!`
// after the type arguments. The rest of the tree is right, so accept that insertion alone.
fn typed_tags(node: Node) -> bool {
    if node.is_missing() {
        let parent = node.parent();
        return node.kind() == "!"
            && parent.is_some_and(|p| {
                p.kind() == "non_null_expression"
                    && p.named_child(0)
                        .is_some_and(|n| n.kind() == "instantiation_expression")
            })
            && parent.and_then(|p| p.parent()).is_some_and(|call| {
                call.kind() == "call_expression"
                    && call
                        .child_by_field_name("arguments")
                        .is_some_and(|a| a.kind() == "template_string")
            });
    }
    !node.is_error()
        && node
            .children(&mut node.walk())
            .filter(|c| c.has_error())
            .all(typed_tags)
}

pub(super) fn raw(src: &str, ext: &str, deadline: Instant) -> Result<tree_sitter::Tree> {
    let language = match ext {
        "go" => go::language(),
        "py" => py::language(),
        "php" => php::language(),
        "rs" => rust::language(),
        "ts" | "tsx" | "cts" | "mts" => ts::language(ext),
        _ => js::language(),
    };
    parse_language(src, language, deadline)
}

pub(super) fn parse_language(
    src: &str,
    language: tree_sitter::Language,
    deadline: Instant,
) -> Result<tree_sitter::Tree> {
    let mut parser = Parser::new();
    parser.set_language(&language)?;
    let mut cancel = |_: &tree_sitter::ParseState| {
        if Instant::now() >= deadline {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    };
    let tree = parser
        .parse_with_options(
            &mut |offset, _| &src.as_bytes()[offset..],
            None,
            Some(ParseOptions::new().progress_callback(&mut cancel)),
        )
        .context("parse cancelled")?;
    Ok(tree)
}

// tree-sitter-go 0.25 accepts only a type in `new(...)`, but Go 1.26 also allows an expression,
// as in `new("x")`. Rename such a `new` to `n3w` in place, which keeps every byte offset.
pub(super) fn go_new(src: &str, deadline: Instant) -> Result<String> {
    let bytes = src.as_bytes();
    let mut out = bytes.to_vec();
    let mut from = 0;
    while let Some(at) = src[from..].find("new(") {
        let start = from + at;
        from = start + 4;
        if start > 0
            && (bytes[start - 1].is_ascii_alphanumeric() || b"_.".contains(&bytes[start - 1]))
        {
            continue;
        }
        let Some(end) = go_close(bytes, start + 3) else {
            continue;
        };
        let decl = format!("package p\nvar _ {}\n", &src[start + 4..end]);
        if raw(&decl, "go", deadline)?.root_node().has_error() {
            out[start + 1] = b'3';
        }
    }
    Ok(String::from_utf8(out)?)
}

/// The `)` matching the `(` at `open`, skipping strings, runes and comments.
fn go_close(bytes: &[u8], open: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = open;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            quote @ (b'"' | b'\'') => {
                i += 1;
                while i < bytes.len() && bytes[i] != quote {
                    if bytes[i] == b'\\' {
                        i += 1;
                    }
                    if bytes[i..].first() == Some(&b'\n') {
                        return None;
                    }
                    i += 1;
                }
            }
            b'`' => i += bytes[i + 1..].iter().position(|&b| b == b'`')? + 1,
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                i += bytes[i..].iter().position(|&b| b == b'\n')?;
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                i += bytes[i + 2..].windows(2).position(|w| w == b"*/")? + 3;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

// Both TypeScript parsers can miss automatic semicolons before generic overloads.
// Replace indentation, not source tokens, to preserve every byte offset and line.
pub(crate) fn overloads(src: &str, deadline: Instant) -> Result<(String, tree_sitter::Tree)> {
    ensure!(Instant::now() < deadline);
    let mut bytes = src.as_bytes().to_vec();
    let mut positions = Vec::new();
    let mut offset = 0;
    let mut previous = "";
    for line in src.split_inclusive('\n') {
        let trimmed = line.trim_start_matches([' ', '\t']);
        if trimmed.len() < line.len()
            && trimmed.starts_with('<')
            && !previous.ends_with(['{', ',', ';'])
        {
            let at = offset + line.len() - trimmed.len() - 1;
            ensure!(positions.len() < 128);
            bytes[at] = b';';
            positions.push(at);
        }
        // Doc comments often separate overloads; the code line before them decides.
        if !line.trim().is_empty() && !trimmed.starts_with(['*', '/']) {
            previous = line.trim_end();
        }
        offset += line.len();
    }
    ensure!(!positions.is_empty());
    let fixed = String::from_utf8(bytes)?;
    let parsed = tree(&fixed, "ts", deadline)?;
    for at in positions {
        let sep = parsed
            .root_node()
            .descendant_for_byte_range(at, at + 1)
            .context("missing separator")?;
        ensure!(
            sep.kind() == ";"
                && sep.parent().is_some_and(|p| p.kind() == "interface_body")
                && std::iter::successors(sep.prev_sibling(), |n| n.prev_sibling())
                    .find(|n| n.kind() != "comment")
                    .is_some_and(|n| n.kind() == "call_signature")
                && sep
                    .next_sibling()
                    .is_some_and(|n| n.kind() == "call_signature")
        );
    }
    Ok((fixed, parsed))
}

const RESERVED: &[&str] = &[
    "break",
    "case",
    "catch",
    "class",
    "const",
    "continue",
    "debugger",
    "default",
    "delete",
    "do",
    "else",
    "export",
    "extends",
    "false",
    "finally",
    "for",
    "function",
    "if",
    "import",
    "in",
    "instanceof",
    "new",
    "null",
    "return",
    "super",
    "switch",
    "this",
    "throw",
    "true",
    "try",
    "typeof",
    "var",
    "void",
    "while",
    "with",
];

// tree-sitter-javascript 0.25 rejects valid JSX attributes named by reserved words
// (`<div class="x">`, upstream issue 392), and both JSX grammars reject an `&` that starts
// no character reference (`href="/?a=1&b=2"`, `Terms & Conditions`). Where the first parse
// failed, capitalise such attribute names and replace such `&` with `_`, keeping every
// offset. Accept the result only if each edit lands in a JSX attribute name, string or text.
pub(super) fn jsx(src: &str, ext: &str, deadline: Instant) -> Result<tree_sitter::Tree> {
    let mut bytes = src.as_bytes().to_vec();
    let mut edits = Vec::new();
    // Error recovery can misread text after a rejected attribute, so repeat on the new errors.
    let parsed = loop {
        let parsed = raw(std::str::from_utf8(&bytes)?, ext, deadline)?;
        if !parsed.root_node().has_error() {
            break parsed;
        }
        let failed = |at: usize| {
            parsed
                .root_node()
                .descendant_for_byte_range(at, at + 1)
                .is_some_and(|n| {
                    std::iter::successors(Some(n), |n| n.parent()).any(|n| n.is_error())
                })
        };
        let before = edits.len();
        for at in 0..bytes.len() {
            let rest = &bytes[at..];
            if rest[0] == b'&' {
                let run = rest[1..]
                    .iter()
                    .take_while(|c| c.is_ascii_alphanumeric() || **c == b'#')
                    .count();
                let reference = run > 0 && rest.get(run + 1) == Some(&b';');
                let operator =
                    matches!(rest.get(1), Some(b'&' | b'=')) || (at > 0 && bytes[at - 1] == b'&');
                if !reference && !operator && failed(at) {
                    edits.push((at, 1));
                }
            } else if at > 0
                && bytes[at - 1].is_ascii_whitespace()
                && let Some(word) = RESERVED
                    .iter()
                    .find(|w| rest.starts_with(w.as_bytes()) && rest.get(w.len()) == Some(&b'='))
                && failed(at)
            {
                edits.push((at, word.len()));
            }
        }
        ensure!(edits.len() > before && edits.len() <= 4096);
        for &(at, _) in &edits[before..] {
            bytes[at] = if bytes[at] == b'&' {
                b'_'
            } else {
                bytes[at].to_ascii_uppercase()
            };
        }
    };
    ensure!(!edits.is_empty());
    let root = parsed.root_node();
    for (at, len) in edits {
        let node = root
            .descendant_for_byte_range(at, at + len)
            .context("missing edit")?;
        let attribute = node.kind() == "property_identifier"
            && node.byte_range() == (at..at + len)
            && node.parent().is_some_and(|p| p.kind() == "jsx_attribute");
        let text = std::iter::successors(Some(node), |n| n.parent())
            .take(3)
            .any(|n| matches!(n.kind(), "jsx_text" | "string" | "template_string"));
        ensure!(attribute || text);
    }
    Ok(parsed)
}

// tree-sitter-typescript 0.23 predates `export type * from "m"` (TypeScript 5.0). A type-only
// re-export has no runtime effect, so blank each such statement line, keeping every offset.
fn type_exports(src: &str) -> Option<String> {
    let mut out = String::with_capacity(src.len());
    let mut changed = false;
    for line in src.split_inclusive('\n') {
        let body = line.trim_end_matches(['\r', '\n']);
        let statement = body
            .trim()
            .strip_prefix("export type *")
            .map(|rest| {
                let rest = rest.trim_start();
                rest.strip_prefix("as ")
                    .and_then(|r| {
                        let r = r.trim_start();
                        let name = r
                            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
                            .unwrap_or(r.len());
                        (name > 0).then(|| &r[name..])
                    })
                    .unwrap_or(rest)
            })
            .and_then(|rest| rest.trim_start().strip_prefix("from"))
            .map(|rest| rest.trim().trim_end_matches(';').trim_end())
            .and_then(|m| {
                let quote = m.chars().next()?;
                let m = m.strip_prefix(['\'', '"'])?.strip_suffix(quote)?;
                Some(m)
            })
            .is_some_and(|m| !m.is_empty() && !m.contains(['\'', '"']));
        if statement {
            out.extend(std::iter::repeat_n(' ', body.len()));
            out.push_str(&line[body.len()..]);
            changed = true;
        } else {
            out.push_str(line);
        }
    }
    changed.then_some(out)
}

// tree-sitter-typescript 0.23 rejects `typeof import("m")` as the first type argument of a
// call (`importOriginal<typeof import("m")>()` in Vitest mocks) and an `import("m").T` type
// after `as` in TSX. A type has no runtime effect, so replace the import with an identifier of
// the same length, keeping every offset.
fn type_queries(src: &str) -> Option<String> {
    let mut out = src.as_bytes().to_vec();
    let mut changed = false;
    let keyword = |before: &str, word: &str| {
        before.strip_suffix(word).is_some_and(|b| {
            !b.ends_with(|c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '$' | '.'))
        })
    };
    for (at, _) in src.match_indices("import") {
        let before = src[..at].trim_end();
        if before.len() == at || !(keyword(before, "as") || keyword(before, "satisfies")) {
            continue;
        }
        if let Some(len) = import_call(&src[at..])
            && src[at + len..].starts_with('.')
        {
            out[at..at + len].fill(b'_');
            changed = true;
        }
    }
    for (at, _) in src.match_indices("typeof") {
        let rest = &src[at + 6..];
        if !src[..at].trim_end().ends_with('<') || !rest.starts_with([' ', '\t']) {
            continue;
        }
        let start = src.len() - rest.trim_start_matches([' ', '\t']).len();
        if let Some(len) = import_call(&src[start..]) {
            out[at..start + len].fill(b'_');
            changed = true;
        }
    }
    changed.then(|| String::from_utf8(out).ok()).flatten()
}

// tree-sitter-typescript 0.23 rejects variance annotations on type parameters
// (`<in out T>`, TypeScript 4.7). They have no runtime effect, so blank the keywords.
fn variance(src: &str) -> Option<String> {
    let bytes = src.as_bytes();
    let mut out = bytes.to_vec();
    let mut changed = false;
    let word = |at: usize| {
        let len = bytes[at..]
            .iter()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$'))
            .count();
        &src[at..at + len]
    };
    let mut at = 0;
    while at < bytes.len() {
        let w = if bytes[at].is_ascii() { word(at) } else { "" };
        if w.is_empty() {
            at += 1;
            continue;
        }
        let mut before = src[..at].trim_end();
        if let Some(rest) = before.strip_suffix("const")
            && !rest.ends_with(|c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '$'))
        {
            before = rest.trim_end();
        }
        loop {
            let line = before.rfind('\n').map_or(0, |i| i + 1);
            if let Some(comment) = before[line..].find("//") {
                before = before[..line + comment].trim_end();
            } else if before.ends_with("*/")
                && let Some(open) = before.rfind("/*")
            {
                before = before[..open].trim_end();
            } else {
                break;
            }
        }
        let opens = before.ends_with(['<', ',']);
        if opens && matches!(w, "in" | "out") {
            let mut end = at + w.len();
            if w == "in" {
                let gap = bytes[end..]
                    .iter()
                    .take_while(|b| b.is_ascii_whitespace())
                    .count();
                if gap > 0 && word(end + gap) == "out" {
                    end += gap + 3;
                }
            }
            let gap = bytes[end..]
                .iter()
                .take_while(|b| b.is_ascii_whitespace())
                .count();
            let name = word(end + gap);
            if gap > 0 && !name.is_empty() && !name.as_bytes()[0].is_ascii_digit() {
                out[at..end].fill(b' ');
                changed = true;
            }
            at = end;
            continue;
        }
        at += w.len();
    }
    changed.then(|| String::from_utf8(out).ok()).flatten()
}

/// The length of a leading `import("m")` with a single string literal argument.
pub(crate) fn import_call(src: &str) -> Option<usize> {
    let module = src
        .strip_prefix("import")?
        .trim_start_matches([' ', '\t'])
        .strip_prefix('(')?;
    let quote = module.chars().next().filter(|c| matches!(c, '"' | '\''))?;
    let len = module[1..].find([quote, '\n', '\\'])?;
    let tail = module[1 + len..].strip_prefix(quote)?.strip_prefix(')')?;
    Some(src.len() - tail.len())
}

fn type_only(src: &str) -> Option<String> {
    let exports = type_exports(src);
    let queries = type_queries(exports.as_deref().unwrap_or(src)).or(exports);
    variance(queries.as_deref().unwrap_or(src)).or(queries)
}

/// Parses JavaScript, TypeScript, Python, Go, Rust or PHP without syntax errors, repairing what
/// the grammars reject in valid code. Repairs keep every byte offset of `src`.
pub(crate) fn repaired(src: &str, ext: &str, deadline: Instant) -> Result<tree_sitter::Tree> {
    let repair = |src: &str| match ext {
        "ts" | "tsx" | "cts" | "mts" => ts::repair(src, ext, deadline),
        "js" | "jsx" | "mjs" | "cjs" => js::repair(src, ext, deadline),
        "go" => tree(&go::repair(src, deadline)?, ext, deadline),
        _ => tree(src, ext, deadline),
    };
    // Tree-sitter lexers read a NUL byte, which can only appear inside a string or comment, as
    // the end of input.
    let text = if src.contains('\0') {
        std::borrow::Cow::Owned(src.replace('\0', " "))
    } else {
        std::borrow::Cow::Borrowed(src)
    };
    let tree = match tree(&text, ext, deadline) {
        Err(_)
            if matches!(ext, "ts" | "tsx" | "cts" | "mts")
                && let Some(blank) = type_only(&text) =>
        {
            tree(&blank, ext, deadline).or_else(|_| repair(&blank))?
        }
        Err(error) if ext == "rs" => return Err(error),
        Err(_) => repair(&text)?,
        Ok(tree) => tree,
    };
    Ok(tree)
}

pub(crate) fn parse<'a>(src: &'a str, ext: &str, deadline: Instant) -> Result<Vec<Usage<'a>>> {
    let tree = repaired(src, ext, deadline)?;
    usages(src, ext, &tree)
}

pub(super) fn usages<'a>(
    src: &'a str,
    ext: &str,
    tree: &tree_sitter::Tree,
) -> Result<Vec<Usage<'a>>> {
    let mut file = File::default();
    file.visit(&mut tree.walk(), None, None, src, 0)?;
    resolve(file, ext)
}

mod python;
pub(super) use python::ruff_usages;

fn resolve<'a>(mut file: File<'a>, ext: &str) -> Result<Vec<Usage<'a>>> {
    for call in file.calls {
        let Call {
            name, field, at, ..
        } = call;
        if file.wildcard
            || call
                .format_macro
                .is_some_and(|m| file.shadowed.contains(m) || file.bindings.contains_key(m))
            || file.shadowed.contains(name)
            || file
                .scopes
                .get(name)
                .is_some_and(|scope| !scope.contains(&at))
        {
            continue;
        }
        let dot = ext == "go" && field.is_none();
        let (module, export) = match file.bindings.get(name) {
            Some(_) if dot => continue,
            Some(&binding) => binding,
            None if dot && file.dot_imports.len() == 1 && name.starts_with(char::is_uppercase) => {
                (file.dot_imports[0], Some(name))
            }
            None if ext == "rs" && field.is_some() => (name, None),
            None => continue,
        };
        let symbol = match (ext, field, export) {
            // Keep nested attributes qualified so they cannot match a top-level advisory symbol.
            ("py", Some(path), None) => path.split_once('.').context("missing attribute")?.1.trim(),
            ("py", Some(path), Some(_)) => path,
            (_, Some(_), Some(_)) | ("rs" | "py", None, None) => continue,
            _ => export.or(field).unwrap_or("default"),
        };
        file.imports.push(Usage {
            module,
            call: Some(symbol),
            line: at.row + 1,
            dot,
        });
    }
    if !file.local_modules.is_empty() {
        file.imports
            .retain(|u| !file.local_modules.contains(u.module));
    }
    if file.shadowed.contains("require") || file.bindings.contains_key("require") {
        file.imports.retain(|u| !file.common.contains(u.module));
    }
    Ok(file.imports)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn calls<'a>(ext: &str, src: &'a str) -> Vec<(&'a str, &'a str)> {
        parse(src, ext, Instant::now() + Duration::from_secs(5))
            .unwrap()
            .into_iter()
            .filter_map(|u| Some((u.module, u.call?)))
            .collect()
    }

    #[test]
    fn only_unambiguous_import_bindings_count() {
        for (ext, src) in [
            ("js", "import lib from 'example'; lib.render()"),
            (
                "jsx",
                "import * as lib from 'example'; const view = <div>{lib.render()}</div>",
            ),
            ("ts", "import {render as draw} from 'example'; draw()"),
            ("js", "const {render:draw} = require('example'); draw()"),
            ("cjs", "const {render} = require('example'); render()"),
            ("js", "var lib = require('example'); lib.render()"),
        ] {
            assert_eq!(calls(ext, src), [("example", "render")], "{src}");
        }
        for src in [
            "import lib from 'example'; function f(lib){lib.render()}",
            "import {render} from 'example'; const f = (render) => render()",
            "import lib from 'example'; lib.render = local; lib.render()",
            "import type {render} from 'example'; render()",
            "import {type T} from 'example'; T()",
            "import {other as lib} from 'example'; lib.render()",
            "const require = loader; const lib = require('example'); lib.render()",
            "const lib = require(dynamicName); lib.render()",
            "lib.render(); var lib = require('example')",
            "render(); var {render} = require('example')",
            "var lib = require('example'); lib = other; lib.render()",
            "var lib = require('example'); function f(lib){ lib.render() }",
            "function f(){ var lib = require('example'); } lib.render()",
            "const text = 'lib.render()'; // require('example')",
        ] {
            assert!(calls("ts", src).is_empty(), "{src}");
        }
    }

    #[test]
    fn generic_overloads_preserve_offsets_and_do_not_repair_other_syntax() {
        let deadline = Instant::now() + Duration::from_secs(5);
        let src = "interface Factory {\r\n  <T>(arg: T): Widget<T>\r\n  <T, P>(arg: T, props: P): Widget<T>\r\n}\r\n";
        let (fixed, _) = overloads(src, deadline).unwrap();
        assert_eq!(fixed, src.replace("  <T, P>", " ;<T, P>"));
        let usage = format!("{src}import lib from 'example'; lib.render()");
        assert_eq!(calls("ts", &usage), [("example", "render")]);
        for invalid in ["const broken = {", "const s = `x\n  <T>`", "a\n  <b>()"] {
            assert!(overloads(&format!("{src}{invalid}"), deadline).is_err());
        }
        let documented = "interface Glob {\n  /** first */\n  <T>(a: T): T\n  /**\n   * second\n   */\n  <\n    T,\n  >(a: T, b: T): T\n}\n";
        assert!(tree(documented, "ts", deadline).is_err());
        let (fixed, _) = overloads(documented, deadline).unwrap();
        assert_eq!(fixed, documented.replace("   */\n  <", "   */\n ;<"));
    }

    #[test]
    fn jsx_reserved_attributes_and_bare_ampersands_are_repaired_only_inside_jsx() {
        let deadline = Instant::now() + Duration::from_secs(5);
        let view = "import { template } from 'lodash';\nexport const v = () => <div class=\"a\"><label for=\"x\" />\n<a href=\"/?a=1&b=2\">x&y &amp; z</a></div>;\ntemplate(v);\n";
        for ext in ["jsx", "js", "tsx"] {
            if ext != "tsx" {
                assert!(tree(view, ext, deadline).is_err());
            }
            assert_eq!(calls(ext, view), [("lodash", "template")], "{ext}");
        }
        let mixed = "import { template } from 'lodash';\nconst u = `/?page=${p}&type_of=${t} <b class=\"x\">`;\nexport const v = <p class=\"a\">Terms & Conditions {a && b}</p>;\ntemplate(u);\n";
        for ext in ["jsx", "tsx"] {
            assert_eq!(calls(ext, mixed), [("lodash", "template")], "{ext}");
        }
        let types = "export type * from 'lodash';\r\nexport type * as T from \"./types\";\nimport { template } from 'lodash';\ntemplate(v);\n";
        assert!(tree(types, "ts", deadline).is_err());
        let usage = parse(types, "ts", deadline).unwrap();
        assert_eq!(
            usage.iter().map(|u| (u.module, u.line)).collect::<Vec<_>>(),
            [("lodash", 3), ("lodash", 4)]
        );
        for invalid in [
            "export type * from lodash;",
            "export type * from './x' broken;",
            "export type * as from './x';",
        ] {
            assert!(
                parse(&format!("{invalid}\nimport x from 'y';"), "ts", deadline).is_err(),
                "{invalid}"
            );
        }
        let styled = "import { template } from 'lodash';\nconst A = styled.div<{\n  a?: string;\n}>`\n  b: ${(p) => template(p.a)};\n`;\n";
        for ext in ["ts", "tsx"] {
            assert!(raw(styled, ext, deadline).unwrap().root_node().has_error());
            assert_eq!(calls(ext, styled), [("lodash", "template")], "{ext}");
            for broken in ["const v = a!;\nbroken(", "const A = s<{ a: T }>x;\n"] {
                assert!(parse(broken, ext, deadline).is_err(), "{broken}");
            }
        }
        let mock = "import { template } from 'lodash';\nvi.mock('./a', async (original) => {\n  const m = await original<typeof import('./a')>();\n  const n = await original<\n    typeof import(\"./b\").default\n  >();\n  return { ...m, f: template(n) };\n});\nexport type * from 'lodash';\n";
        for ext in ["ts", "tsx"] {
            assert!(tree(mock, ext, deadline).is_err());
            let usage = parse(mock, ext, deadline).unwrap();
            assert_eq!(
                usage
                    .iter()
                    .map(|u| (u.module, u.call, u.line))
                    .collect::<Vec<_>>(),
                [("lodash", None, 1), ("lodash", Some("template"), 7)],
                "{ext}"
            );
            for broken in [
                "const m = f<typeof import(x)>();\nbroken(",
                "const m = f<typeof import('a)>();",
                "const m = f<typeof import('a') >() broken;",
            ] {
                assert!(parse(broken, ext, deadline).is_err(), "{broken}");
            }
        }
        let code = "const v = x&require('lodash').template(); <div class=\"a\" />;";
        assert!(parse(code, "jsx", deadline).is_ok());
        for broken in [
            "const v = <div class=\"a\">{a &b c}</div>;",
            "const v = x\nclass=1; <div class=\"a\" />;",
            "const v = <div class=\"a\">;",
            "const v = <div>&b c</div>; broken(",
        ] {
            assert!(parse(broken, "jsx", deadline).is_err(), "{broken}");
        }
    }

    #[test]
    fn python_bindings_do_not_escape_or_resolve_through_shadowing() {
        for src in [
            "import yaml as y\ny.full_load(data)",
            "import yaml as y\ncls = getattr(y, name)\ny.full_load(data)",
            "from yaml import full_load as read\nread(data)",
            "def f():\n    from yaml import full_load\n    full_load(data)",
            "def f():\n    if ready:\n        import yaml as y\n        y.full_load(data)",
        ] {
            assert_eq!(calls("py", src), [("yaml", "full_load")]);
        }
        for src in [
            "import yaml\ndef f(yaml): yaml.full_load(data)",
            "import yaml\ngetattr(yaml, 'full_load')(data)",
            "import yaml\ngetattr(yaml, name)\nyaml = local\nyaml.full_load(data)",
            "import yaml\nsetattr(yaml, name, local)\nyaml.full_load(data)",
            "from .yaml import full_load\nfull_load(data)",
            "def f():\n    import yaml\nyaml.full_load(data)",
            "from yaml import full_load\nfull_load = local\nfull_load(data)",
            "from yaml import *\nfull_load(data)",
            "if TYPE_CHECKING:\n    import yaml\nyaml.full_load(data)",
            "if ready:\n    import yaml\nelse:\n    yaml.full_load(data)",
            "if ready: yaml.full_load(data); import yaml",
            "if typing.TYPE_CHECKING:\n    import yaml\n    yaml.full_load(data)",
            "class C:\n    if ready:\n        import yaml\n        def f(self): yaml.full_load(data)",
            "if ready:\n    import yaml\n    yaml = local\n    yaml.full_load(data)",
        ] {
            assert!(calls("py", src).is_empty(), "{src}");
        }
        assert_eq!(
            calls("py", "import numpy as np\nnp.random.load(x)"),
            [("numpy", "random.load")]
        );
    }

    #[test]
    fn python_fallback_requires_every_binding_to_agree() {
        let src = "try:\n    from numpy import load as read\nexcept ImportError:\n    from numpy import load as read\nread(data)";
        assert_eq!(calls("py", src), [("numpy", "load")]);
        for fallback in ["from numpy.compat import load", "from numpy import other"] {
            let changed = src.replacen("from numpy import load", fallback, 1);
            assert_eq!(calls("py", &changed), [("numpy", "")]);
        }
        for changed in [
            src.replacen("numpy", "other", 1),
            src.replace("except ImportError", "except Exception"),
            src.replace("except ImportError", "except ImportError as read"),
            src.replace("except ImportError", "    read = local\nexcept ImportError"),
            src.replace("read(data)", "read = local\nread(data)"),
            src.replacen("as read", "as other", 1),
            src.replace(
                "except ImportError",
                "except RuntimeError:\n    pass\nexcept ImportError",
            ),
        ] {
            assert!(calls("py", &changed).is_empty(), "{changed}");
        }
    }

    #[test]
    fn rust_crate_calls_require_unambiguous_paths() {
        for src in [
            "fn f(){ example::render(); }",
            "extern crate example; fn f(){ example::render(); }",
            "extern crate example as e; fn f(){ e::render(); }",
            "fn f(){ use example::render as draw; draw(); }",
            r#"fn f(){ println!("{}", example::render()); }"#,
            "fn f(){ example::render::<u32>(); }",
            "use example as e; fn f(){ e::render(); }",
            "use example::render as draw; fn f(){ draw(); }",
            "use example::{render, other}; fn f(){ render(); }",
        ] {
            assert_eq!(calls("rs", src), [("example", "render")]);
        }
        for src in [
            "mod example {} fn f(){ example::render(); }",
            "extern crate self as example; fn f(){ example::render(); }",
            "extern crate example as e; mod e {} fn f(){ e::render(); }",
            "fn f(){ extern crate example as e; } fn g(){ e::render(); }",
            "mod example {} use example::render; fn f(){ render(); }",
            "use crate::example; fn f(){ example::render(); }",
            "use example::render; fn f(render: fn()){ render(); }",
            "fn f(){ example.render(); }",
            "fn f(){ use example::render; } fn g(){ render(); }",
            "fn f(){ { use example::render; } render(); }",
            "fn f(){ use example::render; let render = || {}; render(); }",
            r#"fn f(){ custom!("{}", example::render()); }"#,
            r#"fn f(){ println!("example::render()"); }"#,
            r#"fn f(){ println!("{}", example::render); }"#,
            r#"fn f(){ println!("{}", example::render!()); }"#,
            r#"use other::println; fn f(){ println!("{}", example::render()); }"#,
            r#"macro_rules! println { ($($t:tt)*) => {} } fn f(){ println!("{}", example::render()); }"#,
            "fn f(){ let _ = \"example::render()\"; }",
        ] {
            assert!(calls("rs", src).is_empty(), "{src}");
        }
    }

    #[test]
    fn go_dot_import_requires_one_source_and_no_local_binding() {
        let src = "package app\nimport . \"example.test/lib\"\n";
        assert_eq!(
            calls("go", &format!("{src}func f() {{ Render() }}")),
            [("example.test/lib", "Render")]
        );
        for body in [
            "import . \"example.test/other\"\nfunc f() { Render() }",
            "func f(Render func()) { Render() }",
            "func f() { Render := func() {}; Render() }",
            "func f() { type Render int; _ = Render(1) }",
            "func Render() {}\nfunc f() { Render() }",
        ] {
            assert!(calls("go", &format!("{src}{body}")).is_empty(), "{body}");
        }
    }

    #[test]
    fn typescript_variance_annotations() {
        let src = "import { render } from 'lib'\n\
                   export interface Box<in out T = undefined> { v: T }\n\
                   type F<\n  const in out A extends string = '', // a\n  // ? scoped\n  const out B, /* c */ in C\n> = (a: A) => B\n\
                   const é = 1, out = 2, x = [é, out]\n\
                   for (const k in out) render(k)\n";
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        assert!(raw(src, "ts", deadline).unwrap().root_node().has_error());
        let blank = variance(src).unwrap();
        assert_eq!(blank.len(), src.len());
        assert_eq!(blank.matches(" in ").count(), 1, "{blank}");
        assert!(blank.contains("[é, out]"), "{blank}");
        assert_eq!(calls("ts", src), [("lib", "render")]);
        assert!(parse(&src.replace("{ v: T }", "{ v: T "), "ts", deadline).is_err());
    }

    #[test]
    fn long_unions_and_operator_chains() {
        let union = (0..400)
            .map(|i| format!("\"v{i}\""))
            .collect::<Vec<_>>()
            .join(" | ");
        let concat = (0..400)
            .map(|i| format!("'{i}'"))
            .collect::<Vec<_>>()
            .join(" + ");
        let src = format!(
            "import {{ render }} from 'lib'\ntype T = {union}\nconst s = {concat} + render(1)\n"
        );
        assert_eq!(calls("ts", &src), [("lib", "render")]);
        let chain = format!("import * as lib from 'pkg'; lib.start() + {concat} + lib.end()");
        assert_eq!(calls("ts", &chain), [("pkg", "start"), ("pkg", "end")]);
        assert!(calls("ts", &chain.replace("start()", "value")).is_empty());
        let nested = format!("{}1{}", "(".repeat(300), ")".repeat(300));
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        assert!(parse(&format!("const s = {nested}\n"), "ts", deadline).is_err());
    }

    #[test]
    fn nul_bytes_and_import_types_after_as() {
        let src = "import { render } from 'lib'\nconst k = `${a}\0${b}`\n\
                   const el = <A m={x as unknown as import('@t/x').M[]} />\n\
                   const y = z satisfies import(\"m\").T\nrender(k)\n";
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        assert!(raw(src, "tsx", deadline).unwrap().root_node().has_error());
        assert_eq!(calls("tsx", src), [("lib", "render")]);
        let lazy = "const m = await import('./m')\nconst n = cast as import('./n').N\n";
        assert_eq!(type_queries(lazy).unwrap().matches("import(").count(), 1);
        assert!(parse(&src.replace("/>", ">"), "tsx", deadline).is_err());
    }

    #[test]
    fn go_new_with_an_expression() {
        let src = "package app\nimport \"example.test/lib\"\n\
                   type T struct{ A *string; B *float64; C *[]byte; D *map[string]int }\n\
                   func f() T {\n\
                   \treturn T{A: new(\"a)\"), B: new(float64(1)), C: new([]byte), D: new(map[string]int)}\n\
                   }\n\
                   func g() *int { return new(lib.Render(`)`, ')', /* ) */ 1)) }\n";
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        assert!(raw(src, "go", deadline).unwrap().root_node().has_error());
        let repaired = go_new(src, deadline).unwrap();
        assert_eq!(repaired.len(), src.len());
        assert_eq!(repaired.matches("n3w(").count(), 3, "{repaired}");
        assert_eq!(calls("go", src), [("example.test/lib", "Render")]);
        assert!(parse(&src.replace("new([]byte)", "new([]byte"), "go", deadline).is_err());
    }

    #[test]
    fn go_major_version_and_shadowing() {
        let src = "package app\nimport \"example.test/lib/v2\"\nfunc f(){ lib.Render() }\n";
        assert_eq!(calls("go", src), [("example.test/lib/v2", "Render")]);
        assert!(calls("go", &src.replace("f()", "f(lib Local)")).is_empty());
        assert!(
            calls(
                "go",
                &src.replace("lib.Render()", "lib := local; lib.Render()")
            )
            .is_empty()
        );
    }
}
