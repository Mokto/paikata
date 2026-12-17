use crate::parsers::py::{Node, Trees};
use std::collections::BTreeMap;
use std::time::Instant;

const KEYS: &[&str] = &[
    "install_requires",
    "setup_requires",
    "tests_require",
    "extras_require",
];

/// Requirement strings passed literally to the one `setup()` call, read from the syntax tree.
/// A name is followed only when it is assigned once at module level and used once.
pub(super) fn requirements(src: &str, trees: &Trees, deadline: Instant) -> (Vec<String>, bool) {
    let failed = (Vec::new(), false);
    trees.enable();
    let doc = trees.parse(src, deadline);
    let Ok(syntax) = doc.syntax(src, deadline, trees) else {
        return failed;
    };
    let root = syntax.root();
    let text = |n: Node| &src[n.byte_range()];
    let mut uses = BTreeMap::<&str, usize>::new();
    let mut settings = BTreeMap::<&str, usize>::new();
    let mut calls = Vec::new();
    let mut stack = vec![root];
    let mut seen = 0;
    while let Some(node) = stack.pop() {
        seen += 1;
        if seen > 2_000_000 {
            return failed;
        }
        match node.kind() {
            "identifier"
                if !node.parent().is_some_and(|p| {
                    p.kind() == "keyword_argument" && p.child_by_field_name("name") == Some(node)
                }) =>
            {
                *uses.entry(text(node)).or_default() += 1;
                if setting(src, node) {
                    *settings.entry(text(node)).or_default() += 1;
                }
            }
            "call"
                if node.child_by_field_name("function").is_some_and(|f| {
                    matches!(
                        text(f),
                        "setup" | "setuptools.setup" | "distutils.core.setup"
                    )
                }) =>
            {
                calls.push(node)
            }
            _ => {}
        }
        stack.extend(node.children());
    }
    let mut assigned = BTreeMap::new();
    for statement in root.named_children() {
        if let Some(assignment) = statement.named_child(0)
            && statement.kind() == "expression_statement"
            && assignment.kind() == "assignment"
            && let (Some(left), Some(right)) = (
                assignment.child_by_field_name("left"),
                assignment.child_by_field_name("right"),
            )
            && left.kind() == "identifier"
        {
            assigned.insert(text(left), right);
        }
    }
    let resolve = |node| resolve(src, &uses, &assigned, node);
    let [call] = calls.as_slice() else {
        let mentioned = uses.contains_key("setup") || KEYS.iter().any(|key| src.contains(key));
        return if mentioned {
            failed
        } else {
            (Vec::new(), true)
        };
    };
    let Some(arguments) = call.child_by_field_name("arguments") else {
        return failed;
    };
    let mut out = (Vec::new(), true);
    let mut entries = Vec::new();
    for argument in arguments.named_children() {
        let complete = match argument.kind() {
            "keyword_argument" | "comment" => options(src, argument, &mut entries),
            // setup(**options): a module-level dict whose other uses only set unrelated keys.
            "dictionary_splat" => argument
                .named_child(0)
                .filter(|n| n.kind() == "identifier")
                .and_then(|n| {
                    let name = text(n);
                    let expected = 2 + settings.get(name).copied().unwrap_or(0);
                    (uses.get(name) == Some(&expected))
                        .then(|| assigned.get(name).copied())
                        .flatten()
                })
                .is_some_and(|dict| options(src, dict, &mut entries)),
            _ => false,
        };
        out.1 &= complete;
    }
    for (name, value) in entries {
        if !KEYS.contains(&name) {
            continue;
        }
        if name != "extras_require" {
            collect(src, resolve(value), &mut out);
            continue;
        }
        match resolve(value) {
            Some(extras) if extras.kind() == "dictionary" => {
                for pair in extras.named_children() {
                    match (pair.kind(), pair.child_by_field_name("value")) {
                        ("pair", Some(value)) => collect(src, resolve(value), &mut out),
                        ("comment", _) => {}
                        _ => out.1 = false,
                    }
                }
            }
            _ => out.1 = false,
        }
    }
    out
}

/// Keyword arguments, a `dict(...)` call or a dict literal with string keys.
fn options<'a, 't>(src: &'a str, node: Node<'t>, entries: &mut Vec<(&'a str, Node<'t>)>) -> bool {
    let entry = |item: Node<'t>| -> Option<(&'a str, Node<'t>)> {
        match item.kind() {
            "keyword_argument" => Some((
                &src[item.child_by_field_name("name")?.byte_range()],
                item.child_by_field_name("value")?,
            )),
            "pair" => Some((
                literal(src, item.child_by_field_name("key")?)?,
                item.child_by_field_name("value")?,
            )),
            _ => None,
        }
    };
    let items = match node.kind() {
        "keyword_argument" | "comment" => vec![node],
        "dictionary" => node.named_children().collect(),
        "call"
            if node
                .child_by_field_name("function")
                .is_some_and(|f| &src[f.byte_range()] == "dict") =>
        {
            let Some(arguments) = node.child_by_field_name("arguments") else {
                return false;
            };
            arguments.named_children().collect()
        }
        _ => return false,
    };
    items
        .into_iter()
        .all(|item| item.kind() == "comment" || entry(item).map(|e| entries.push(e)).is_some())
}

/// `name["key"] = ...` for a key that is not a dependency option.
fn setting(src: &str, node: Node) -> bool {
    node.parent().is_some_and(|subscript| {
        subscript.kind() == "subscript"
            && subscript.child_by_field_name("value") == Some(node)
            && subscript
                .child_by_field_name("subscript")
                .and_then(|key| literal(src, key))
                .is_some_and(|key| !KEYS.contains(&key))
            && subscript.parent().is_some_and(|assignment| {
                assignment.kind() == "assignment"
                    && assignment.child_by_field_name("left") == Some(subscript)
            })
    })
}

fn resolve<'t>(
    src: &str,
    uses: &BTreeMap<&str, usize>,
    assigned: &BTreeMap<&str, Node<'t>>,
    node: Node<'t>,
) -> Option<Node<'t>> {
    if node.kind() != "identifier" {
        return Some(node);
    }
    let name = &src[node.byte_range()];
    (uses.get(name) == Some(&2))
        .then(|| assigned.get(name).copied())
        .flatten()
}

fn collect(src: &str, node: Option<Node>, out: &mut (Vec<String>, bool)) {
    let Some(node) = node else {
        out.1 = false;
        return;
    };
    let mut push = |node: Node| match literal(src, node) {
        Some(s) => out.0.extend(s.lines().map(|l| l.trim().to_owned())),
        None => out.1 = false,
    };
    match node.kind() {
        "list" | "tuple" => {
            for item in node.named_children() {
                if item.kind() != "comment" {
                    push(item);
                }
            }
        }
        _ => push(node),
    }
}

fn literal<'a>(src: &'a str, node: Node) -> Option<&'a str> {
    if node.kind() != "string" {
        return None;
    }
    let mut content = None;
    for part in node.children() {
        let text = &src[part.byte_range()];
        match part.kind() {
            "string_start" if !text.contains(['f', 'F', 'b', 'B']) => {}
            "string_end" => {}
            "string_content" if content.is_none() && !text.contains('\\') => content = Some(text),
            _ => return None,
        }
    }
    Some(content.unwrap_or_default())
}

#[test]
fn setup_shares_the_ruff_document_with_sast_and_usage() {
    use crate::scanners::{opengrep::python::Python, providers::Provider};
    use std::{
        path::Path,
        sync::{Arc, Mutex},
    };

    let trees = Trees::default();
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    let src = "from setuptools import setup\nimport requests\nsetup(install_requires=['requests==2.19.1'])\nrequests.get('https://example.invalid')\n";
    assert_eq!(
        requirements(src, &trees, deadline),
        (vec!["requests==2.19.1".to_owned()], true)
    );
    let first = trees.parse(src, deadline);
    assert!(matches!(
        first.syntax(src, deadline, &trees),
        Ok(crate::parsers::py::Syntax::Ruff(_))
    ));
    let pending = Mutex::default();
    let matches = Python(Some((&trees, &pending)))
        .analyse(Path::new("setup.py"), src.as_bytes(), deadline)
        .unwrap();
    assert!(
        matches
            .iter()
            .any(|m| m.rule == "python-requests-timeout" && m.line == 4)
    );
    let usage = trees.usages(src, deadline).unwrap();
    assert!(
        usage
            .iter()
            .any(|u| u.module == "requests" && u.call == Some("get") && u.line == 4)
    );
    assert!(Arc::ptr_eq(&first, &trees.parse(src, deadline)));
}

#[test]
fn setup_requirements_are_literal_only() {
    let trees = Trees::default();
    let requirements = |src: &str| {
        requirements(
            src,
            &trees,
            Instant::now() + std::time::Duration::from_secs(5),
        )
    };
    let src = r#"
from setuptools import setup, find_packages
# setup(install_requires=["commented==1.0"])
TESTS = ["pytest==7.0.0", "coverage"]
install_requires = [
    "requests[socks]==2.21.0 ; python_version >= '3.8'",  # pinned
    'Django>=3.2',
]
setup(
    name="app",
    packages=find_packages(),
    install_requires=install_requires,
    tests_require=TESTS,
    extras_require={"yaml": ["PyYAML==5.3"], 'dev': ('black',)},
    setup_requires="""wheel==0.38.0
    setuptools-scm""",
)
"#;
    let (reqs, complete) = requirements(src);
    assert!(complete);
    assert_eq!(
        reqs,
        [
            "requests[socks]==2.21.0 ; python_version >= '3.8'",
            "Django>=3.2",
            "pytest==7.0.0",
            "coverage",
            "PyYAML==5.3",
            "black",
            "wheel==0.38.0",
            "setuptools-scm",
        ]
    );
    assert_eq!(
        requirements("import setuptools\nsetuptools.setup()\n"),
        (vec![], true)
    );
    for empty in ["kw = {}\nsetup(**kw)", "import sys\nsys.exit('use pip')\n"] {
        assert_eq!(requirements(empty), (vec![], true), "{empty}");
    }
    let splat = "opts = dict(name='x', install_requires=['a==1'])\nkw = {'tests_require': ['b==2']}\n\
                 if WINDOWS:\n    opts['console'] = ['bin/x']\nsetup(**opts, **kw)\n";
    assert_eq!(
        requirements(splat),
        (vec!["a==1".to_owned(), "b==2".to_owned()], true)
    );
    for dynamic in [
        "setup(install_requires=open('requirements.txt').read().splitlines())",
        "REQ = ['a==1']\nREQ.append('b==2')\nsetup(install_requires=REQ)",
        "REQ = ['a==1']\nREQ += ['b==2']\nsetup(install_requires=REQ)",
        "def deps(): return ['a==1']\nsetup(install_requires=deps())",
        "setup(install_requires=[f'a=={V}'])",
        "setup(install_requires=['a==' + V])",
        "if x:\n    setup(install_requires=['a==1'])\nelse:\n    setup(install_requires=['a==2'])",
        "setup(install_requires=['a==1'",
        "setup(extras_require={**BASE})",
        "opts = dict(install_requires=['a==1'])\nopts['install_requires'] = []\nsetup(**opts)",
        "opts = dict(install_requires=['a==1'])\nopts.update(x)\nsetup(**opts)",
        "def run():\n    kw = {}\n    setup(**kw)",
        "import sys\nsys.exit('use pip; install_requires lives in pyproject.toml')",
        r"setup(install_requires=['a==1\nb==2'])",
    ] {
        assert!(!requirements(dynamic).1, "{dynamic}");
    }
}
