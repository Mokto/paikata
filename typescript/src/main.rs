use std::io::{self, Read};
use tree_sitter::{Language, Node, Parser};

unsafe extern "C" {
    fn tree_sitter_typescript() -> Language;
    fn tree_sitter_tsx() -> Language;
}

fn unrelated(node: Node, src: &str, offset: usize) -> bool {
    match node.kind() {
        "comment" => true,
        "unescaped_single_string_fragment"
        | "unescaped_double_string_fragment"
        | "template_chars" => {
            let fragment = &src[node.byte_range()];
            let start = offset - node.start_byte();
            fragment[..start].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
                || fragment[start + "Function".len()..]
                    .starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        }
        "identifier" if &src[node.byte_range()] != "Function" => true,
        "identifier" => {
            let parents = std::iter::successors(node.parent(), |n| n.parent()).map(|n| n.kind());
            node.parent().is_some_and(|n| n.kind() == "primary_type")
                || parents.take(4).eq([
                    "primary_expression",
                    "expression",
                    "arguments",
                    "call_expression",
                ])
        }
        _ => false,
    }
}

fn value_position(node: Node) -> bool {
    std::iter::successors(node.parent(), |n| n.parent()).all(|n| {
        matches!(
            n.kind(),
            "expression"
                | "primary_expression"
                | "as_expression"
                | "call_expression"
                | "parenthesized_expression"
                | "arguments"
                | "pair"
                | "object"
                | "initializer"
                | "variable_declarator"
                | "lexical_declaration"
                | "function_declaration"
                | "arrow_function"
                | "statement"
                | "statement_block"
                | "declaration"
                | "expression_statement"
                | "return_statement"
                | "if_statement"
                | "await_expression"
                | "ternary_expression"
                | "program"
        )
    })
}

fn constructors(src: &str, tsx: bool) -> Option<Vec<usize>> {
    if src.is_empty()
        || src.len() > 256 * 1024
        || src.contains(['\0', '\r'])
        || src.contains("\\u")
        || src.contains("\\x")
    {
        return None;
    }
    let mut parser = Parser::new();
    // These are the two generated C grammars compiled by build.rs, not the CLI's grammar.
    let language = unsafe {
        if tsx {
            tree_sitter_tsx()
        } else {
            tree_sitter_typescript()
        }
    };
    parser.set_language(&language).ok()?;
    parser.set_timeout_micros(100_000);
    let tree = parser.parse(src, None)?;
    let root = tree.root_node();
    if root.has_error() || root.kind() != "program" {
        return None;
    }
    let mut constructor = false;
    let mut direct = Vec::new();
    let mut cursor = tree.walk();
    // Tree-sitter 0.22's cursor.depth() walks the entire parent stack on each call.
    let mut depth = 0;
    'tree: loop {
        let node = cursor.node();
        let kind = node.kind();
        // Opengrep's AST conversion can fail even on a clean CST, e.g. <A,B>x.
        if depth > 128
            || node.is_missing()
            || kind == "type_assertion"
            || (kind == "jsx_expression"
                && !node
                    .named_children(&mut node.walk())
                    .any(|child| !child.is_extra()))
            || kind.starts_with("semgrep_")
            || kind.starts_with("flow_")
        {
            return None;
        }
        if kind == "new_expression" {
            constructor = true;
            let name = node.child_by_field_name("constructor")?;
            if name.kind() != "primary_expression"
                || !name
                    .named_child(0)
                    .is_some_and(|n| n.kind() == "identifier")
            {
                return None;
            }
            if &src[name.byte_range()] == "Function" {
                if direct.len() >= 128
                    || !src[node.byte_range()].starts_with("new Function(")
                    || !value_position(node)
                {
                    return None;
                }
                direct.push((name.start_byte(), node.start_position().row + 1));
            }
        }
        if cursor.goto_first_child() {
            depth += 1;
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                break 'tree;
            }
            depth -= 1;
        }
    }
    // Alias resolution can change the constructor name but cannot create a new expression.
    if constructor {
        for (offset, token) in src.match_indices("Function") {
            if direct
                .binary_search_by_key(&offset, |&(start, _)| start)
                .is_ok()
            {
                continue;
            }
            let node = root.descendant_for_byte_range(offset, offset + token.len())?;
            if !unrelated(node, src, offset) {
                return None;
            }
        }
    }
    Some(direct.into_iter().map(|(_, line)| line).collect())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut batch = Vec::new();
    io::stdin().take(16 * 1024 * 1024).read_to_end(&mut batch)?;
    let (jobs, inputs): (usize, Vec<(bool, String)>) = serde_json::from_slice(&batch)?;
    if !(1..=3).contains(&jobs) || inputs.is_empty() || inputs.len() > 192 {
        return Err("invalid batch".into());
    }
    let mut result = vec![None; inputs.len()];
    std::thread::scope(|scope| {
        let mut tasks = Vec::new();
        for start in 0..jobs {
            let files = inputs.iter().enumerate().skip(start).step_by(jobs);
            tasks.push(scope.spawn(move || {
                files
                    .map(|(i, (tsx, src))| (i, constructors(src, *tsx)))
                    .collect::<Vec<_>>()
            }));
        }
        for task in tasks {
            for (i, lines) in task.join().unwrap() {
                result[i] = lines;
            }
        }
    });
    serde_json::to_writer(io::stdout(), &result)?;
    Ok(())
}

#[test]
fn reports_only_verified_constructor_lines() {
    let calls = "function f() {\nreturn new Function(code)() as string;\n}\nnew Function(); new Function(x);";
    assert_eq!(constructors(calls, false), Some(vec![2, 4, 4]));
    assert_eq!(
        constructors("const name = 'makeFunction'; new Map();", false),
        Some(vec![])
    );
    assert_eq!(
        constructors("new Map(); const v = `FunctionName`;", true),
        Some(vec![])
    );
    assert_eq!(
        constructors("new Function();".repeat(129).as_str(), false),
        None
    );
    for suffix in [
        "const x = ;",
        "const F = Function; new F(x);",
        "new (Function)(x);",
        "new Function;",
        "new obj.Function(x);",
        "import { Function as F } from 'lib'; new F(x);",
        "const X = require('Function'); new X(x);",
        "class C { field = new Function(x); }",
    ] {
        assert_eq!(
            constructors(&format!("new Function(x); {suffix}"), false),
            None
        );
    }
}

#[test]
fn only_unrelated_occurrences_in_complete_trees() {
    let clear = |src: &str, tsx| constructors(src, tsx) == Some(vec![]);
    assert!(clear(
        "const f: Function = makeFunction(); check(Function);",
        false
    ));
    assert!(clear("const view = <div>{makeFunction()}</div>;", true));
    assert!(clear(
        "const name = 'Function'; const options = { type: Function };",
        false
    ));
    assert!(!clear("const v = <div role={}/>; // Function", true));
    let nested = |n| format!("{}makeFunction(){}", "(".repeat(n), ")".repeat(n));
    assert!(clear(&nested(8), false));
    assert!(!clear(&nested(129), false));
    for src in [
        "const f = ; // Function",
        "const f = <A, B>makeFunction();",
        "new /* gap */ Function(x)",
        "new\nFunction",
        "new (Function)(x)",
        "new loader.Function(x)",
        "new (choose(Function))(x)",
        "import { Function as F } from 'm'; new F(x)",
        "const F = Function; new F(x)",
        r"new F\u0075nction(x); // Function",
        "const name = 'Function'; new Builder();",
    ] {
        assert!(!clear(src, false));
    }
}
