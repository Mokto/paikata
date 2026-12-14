use anyhow::{Context, Result, ensure};
use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;
use std::time::Instant;
use tree_sitter::{Node, ParseOptions, Parser};

pub struct Usage<'a> {
    pub module: &'a str,
    pub call: Option<&'a str>,
    pub line: usize,
}

#[derive(Default)]
struct File<'a> {
    imports: Vec<Usage<'a>>,
    bindings: HashMap<&'a str, (&'a str, Option<&'a str>)>,
    shadowed: HashSet<&'a str>,
    calls: Vec<(&'a str, Option<&'a str>, usize)>,
    common: HashSet<&'a str>,
    python_scopes: HashMap<&'a str, std::ops::RangeInclusive<usize>>,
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
    if declaration.child(0)?.kind() != "const" || declaration.parent()?.kind() != "program" {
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
            if !matches!(alias, "." | "_") {
                self.bind(alias, module, None);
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
            self.imports.push(Usage {
                module,
                call: None,
                line: node.start_position().row + 1,
            });
        }
    }

    fn python_import(&mut self, node: Node, src: &'a str) {
        let text = |n: Node| &src[n.byte_range()];
        let from = node.child_by_field_name("module_name");
        let parent = node.parent().unwrap();
        let scope = match parent.kind() {
            "module" => Some(parent),
            "block" => parent
                .parent()
                .filter(|n| n.kind() == "function_definition"),
            _ => None,
        };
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
            let Some(scope) = scope.filter(|_| !module.starts_with('.')) else {
                self.shadowed.insert(local);
                continue;
            };
            let line = node.start_position().row + 1;
            self.imports.push(Usage {
                module,
                call: None,
                line,
            });
            if from.is_none() && name.contains('.') && item.kind() != "aliased_import" {
                self.shadowed.insert(local);
                continue;
            }
            self.bind(local, module, from.map(|_| name));
            self.python_scopes
                .insert(local, line..=scope.end_position().row + 1);
        }
    }

    fn rust_import(&mut self, node: Node, src: &'a str) {
        let Some(arg) = node.child_by_field_name("argument") else {
            return;
        };
        let text = |n: Node| &src[n.byte_range()];
        let top = node.parent().is_some_and(|p| p.kind() == "source_file");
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
                .map(text)
                .unwrap_or_else(|| path.rsplit("::").next().unwrap());
            if !top || matches!(module, "self" | "super" | "crate") || module.contains("::") {
                self.shadowed.insert(local);
                return;
            }
            self.imports.push(Usage {
                module,
                call: None,
                line: node.start_position().row + 1,
            });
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

    fn visit(&mut self, n: Node, src: &'a str, depth: usize) -> Result<()> {
        ensure!(depth < 192);
        let text = |node: Node| &src[node.byte_range()];
        let line = n.start_position().row + 1;
        match n.kind() {
            "import_from_statement" | "import_statement"
                if n.child_by_field_name("source").is_none() =>
            {
                self.python_import(n, src);
                return Ok(());
            }
            "mod_item" => {
                if let Some(name) = n.child_by_field_name("name") {
                    self.local_modules.insert(text(name));
                }
            }
            "use_declaration" => {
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
                    match local.kind() {
                        "identifier" => self.bind(text(local), module, None),
                        "object_pattern" => {
                            for item in local.named_children(&mut local.walk()) {
                                match item.kind() {
                                    "shorthand_property_identifier_pattern" => {
                                        self.bind(text(item), module, Some(text(item)))
                                    }
                                    "pair_pattern" => {
                                        if let Some(key) = item
                                            .child_by_field_name("key")
                                            .filter(|k| k.kind() == "property_identifier")
                                            && let Some(value) = item
                                                .child_by_field_name("value")
                                                .filter(|v| v.kind() == "identifier")
                                        {
                                            self.bind(text(value), module, Some(text(key)));
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                        _ => return Ok(()),
                    }
                    self.common.insert(module);
                    self.imports.push(Usage {
                        module,
                        call: None,
                        line,
                    });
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
                        self.calls.push((text(base), member, line));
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
                        self.calls.push((text(f), None, line));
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
                        self.calls.push((text(obj), Some(text(field)), line));
                    }
                }
            }
            // A second binding anywhere in the file makes the alias unsafe to resolve.
            "identifier" | "shorthand_property_identifier_pattern"
                if !n.parent().is_some_and(|p| {
                    (matches!(
                        p.kind(),
                        "member_expression"
                            | "selector_expression"
                            | "attribute"
                            | "scoped_identifier"
                    ) && !p
                        .parent()
                        .is_some_and(|parent| parent.child_by_field_name("left") == Some(p)))
                        || p.child_by_field_name("function") == Some(n)
                }) =>
            {
                self.shadowed.insert(text(n));
            }
            _ => {}
        }
        for child in n.named_children(&mut n.walk()) {
            self.visit(child, src, depth + 1)?;
        }
        Ok(())
    }
}

fn tree(src: &str, ext: &str, deadline: Instant) -> Result<tree_sitter::Tree> {
    let mut parser = Parser::new();
    let language = match ext {
        "go" => tree_sitter_go::LANGUAGE,
        "py" => tree_sitter_python::LANGUAGE,
        "rs" => tree_sitter_rust::LANGUAGE,
        "ts" | "cts" | "mts" => tree_sitter_typescript::LANGUAGE_TYPESCRIPT,
        "tsx" => tree_sitter_typescript::LANGUAGE_TSX,
        _ => tree_sitter_javascript::LANGUAGE,
    };
    parser.set_language(&language.into())?;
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
    ensure!(!tree.root_node().has_error());
    Ok(tree)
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
        if !line.trim().is_empty() {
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
                && sep
                    .prev_sibling()
                    .is_some_and(|n| n.kind() == "call_signature")
                && sep
                    .next_sibling()
                    .is_some_and(|n| n.kind() == "call_signature")
        );
    }
    Ok((fixed, parsed))
}

pub fn parse<'a>(src: &'a str, ext: &str, deadline: Instant) -> Result<Vec<Usage<'a>>> {
    let tree = match tree(src, ext, deadline) {
        Err(_) if ext == "ts" => overloads(src, deadline)?.1,
        result => result?,
    };
    let mut file = File::default();
    file.visit(tree.root_node(), src, 0)?;
    for (name, field, line) in file.calls {
        if ext == "go" && field.is_none() {
            continue;
        }
        if file.wildcard
            || file.shadowed.contains(name)
            || file
                .python_scopes
                .get(name)
                .is_some_and(|scope| !scope.contains(&line))
        {
            continue;
        }
        let (module, export) = match file.bindings.get(name) {
            Some(&binding) => binding,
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
            line,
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
    }

    #[test]
    fn python_bindings_do_not_escape_or_resolve_through_shadowing() {
        for src in [
            "import yaml as y\ny.full_load(data)",
            "from yaml import full_load as read\nread(data)",
            "def f():\n    from yaml import full_load\n    full_load(data)",
        ] {
            assert_eq!(calls("py", src), [("yaml", "full_load")]);
        }
        for src in [
            "import yaml\ndef f(yaml): yaml.full_load(data)",
            "from .yaml import full_load\nfull_load(data)",
            "def f():\n    import yaml\nyaml.full_load(data)",
            "from yaml import full_load\nfull_load = local\nfull_load(data)",
            "from yaml import *\nfull_load(data)",
            "if TYPE_CHECKING:\n    import yaml\nyaml.full_load(data)",
        ] {
            assert!(calls("py", src).is_empty(), "{src}");
        }
        assert_eq!(
            calls("py", "import numpy as np\nnp.random.load(x)"),
            [("numpy", "random.load")]
        );
    }

    #[test]
    fn rust_crate_calls_require_unambiguous_paths() {
        for src in [
            "fn f(){ example::render(); }",
            "fn f(){ example::render::<u32>(); }",
            "use example as e; fn f(){ e::render(); }",
            "use example::render as draw; fn f(){ draw(); }",
            "use example::{render, other}; fn f(){ render(); }",
        ] {
            assert_eq!(calls("rs", src), [("example", "render")]);
        }
        for src in [
            "mod example {} fn f(){ example::render(); }",
            "mod example {} use example::render; fn f(){ render(); }",
            "use crate::example; fn f(){ example::render(); }",
            "use example::render; fn f(render: fn()){ render(); }",
            "fn f(){ example.render(); }",
            "fn f(){ let _ = \"example::render()\"; }",
        ] {
            assert!(calls("rs", src).is_empty(), "{src}");
        }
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
