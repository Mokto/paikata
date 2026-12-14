use std::io::{self, Read};
use tree_sitter::{Language, Node, Parser};

unsafe extern "C" {
    fn tree_sitter_typescript() -> Language;
    fn tree_sitter_tsx() -> Language;
}

fn unrelated(node: Node, src: &str) -> bool {
    match node.kind() {
        "comment" => true,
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

fn clear(src: &str, tsx: bool) -> bool {
    if src.is_empty()
        || src.len() > 256 * 1024
        || src.contains(['\0', '\r'])
        || src.contains("\\u")
        || src.contains("\\x")
    {
        return false;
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
    if parser.set_language(&language).is_err() {
        return false;
    }
    parser.set_timeout_micros(100_000);
    let Some(tree) = parser.parse(src, None) else {
        return false;
    };
    let root = tree.root_node();
    if root.has_error() || root.kind() != "program" {
        return false;
    }
    for (offset, token) in src.match_indices("Function") {
        let Some(node) = root.descendant_for_byte_range(offset, offset + token.len()) else {
            return false;
        };
        if !unrelated(node, src) {
            return false;
        }
    }
    let mut cursor = tree.walk();
    loop {
        let node = cursor.node();
        let kind = node.kind();
        // Opengrep's AST conversion can fail even on a clean CST, e.g. <A,B>x.
        if cursor.depth() > 128
            || node.is_missing()
            || kind == "type_assertion"
            || kind.starts_with("semgrep_")
            || kind.starts_with("flow_")
        {
            return false;
        }
        if kind == "new_expression" {
            let Some(name) = node.child_by_field_name("constructor") else {
                return false;
            };
            if &src[name.byte_range()] == "Function"
                || name.kind() != "primary_expression"
                || !name
                    .named_child(0)
                    .is_some_and(|n| n.kind() == "identifier")
            {
                return false;
            }
        }
        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return true;
            }
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (jobs, inputs): (usize, Vec<(bool, String)>) =
        serde_json::from_reader(io::stdin().take(8 * 1024 * 1024))?;
    if !(1..=3).contains(&jobs) || inputs.is_empty() || inputs.len() > 40 {
        return Err("invalid batch".into());
    }
    let mut result = vec![false; inputs.len()];
    std::thread::scope(|scope| {
        let mut tasks = Vec::new();
        for start in 0..jobs {
            let files = inputs.iter().enumerate().skip(start).step_by(jobs);
            tasks.push(scope.spawn(move || {
                files
                    .map(|(i, (tsx, src))| (i, clear(src, *tsx)))
                    .collect::<Vec<_>>()
            }));
        }
        for task in tasks {
            for (i, clear) in task.join().unwrap() {
                result[i] = clear;
            }
        }
    });
    serde_json::to_writer(io::stdout(), &result)?;
    Ok(())
}

#[test]
fn only_unrelated_occurrences_in_complete_trees() {
    assert!(clear(
        "const f: Function = makeFunction(); check(Function);",
        false
    ));
    assert!(clear("const view = <div>{makeFunction()}</div>;", true));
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
        "const name = 'Function';",
    ] {
        assert!(!clear(src, false));
    }
}
