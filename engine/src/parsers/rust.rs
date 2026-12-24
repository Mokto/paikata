use super::syntax;
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::Mutex, time::Instant};
use tree_sitter::Tree;

#[derive(Default)]
pub(crate) struct Trees(Mutex<Cache>);

#[derive(Default)]
struct Cache {
    // None records a complete syntax check without a retained Tree-sitter tree.
    files: HashMap<[u8; 32], Option<Tree>>,
    trees: usize,
    nodes: usize,
    bytes: usize,
}

impl Trees {
    pub(crate) fn save(&self, key: [u8; 32], bytes: usize, tree: Option<Tree>) {
        let mut cache = self.0.lock().unwrap();
        if cache.files.len() >= 4096 || cache.files.contains_key(&key) {
            return;
        }
        let tree = tree.filter(|tree| {
            let nodes = tree.root_node().descendant_count();
            if cache.nodes + nodes > 400_000 || cache.bytes + bytes > 2 << 20 || cache.trees >= 1024
            {
                return false;
            }
            cache.nodes += nodes;
            cache.bytes += bytes;
            cache.trees += 1;
            true
        });
        cache.files.insert(key, tree);
    }

    pub(crate) fn usages<'a>(
        &self,
        src: &'a str,
        deadline: Instant,
        relevant: impl FnOnce() -> bool,
    ) -> anyhow::Result<Vec<syntax::Usage<'a>>> {
        let key: [u8; 32] = Sha256::digest(src).into();
        let saved = self.0.lock().unwrap().files.remove(&key);
        match saved {
            Some(Some(tree)) => syntax::usages(src, "rs", &tree),
            Some(None) if !relevant() => Ok(vec![]),
            _ => syntax::parse(src, "rs", deadline),
        }
    }
}

#[test]
fn only_identical_bytes_share_a_tree_within_one_job() {
    let trees = Trees::default();
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    let src = "fn f(){ example::check(); }";
    let key = Sha256::digest(src).into();
    trees.save(
        key,
        src.len(),
        Some(syntax::tree(src, "rs", deadline).unwrap()),
    );
    assert!(trees.usages("fn broken(", deadline, || false).is_err());
    assert_eq!(trees.0.lock().unwrap().files.len(), 1);
    assert_eq!(
        trees.usages(src, deadline, || unreachable!()).unwrap()[0].call,
        Some("check")
    );
    assert!(trees.0.lock().unwrap().files.is_empty());
    trees.save(key, src.len(), None);
    assert!(trees.usages(src, deadline, || false).unwrap().is_empty());
    trees.save(key, src.len(), None);
    assert_eq!(
        trees.usages(src, deadline, || true).unwrap()[0].call,
        Some("check")
    );
}

pub(crate) fn tree(src: &str, deadline: Instant) -> anyhow::Result<Tree> {
    let tree = syntax::raw(src, "rs", deadline)?;
    if tree.root_node().has_error()
        && src.contains("try!(")
        && let Ok(fixed) = retry_legacy_try(src, tree.root_node(), deadline)
    {
        return Ok(fixed);
    }
    Ok(tree)
}

fn retry_legacy_try(src: &str, root: tree_sitter::Node, deadline: Instant) -> anyhow::Result<Tree> {
    use anyhow::ensure;
    ensure!(src.len() <= 1 << 20 && Instant::now() < deadline);
    let mut repaired = src.as_bytes().to_vec();
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        ensure!(Instant::now() < deadline && !node.is_missing());
        if node.is_error() {
            // Tree-sitter splits a Rust 2015 try!(expr) into ERROR "try!" and (expr).
            // Reparse as a call of equal width. Consumers still read the original bytes.
            ensure!(
                &src[node.byte_range()] == "try!"
                    && src.as_bytes().get(node.end_byte()) == Some(&b'(')
            );
            let next = node.next_named_sibling().and_then(|next| {
                if next.kind() == "expression_statement" {
                    next.named_child(0)
                } else {
                    Some(next)
                }
            });
            ensure!(next.is_some_and(
                |n| n.kind() == "parenthesized_expression" && n.start_byte() == node.end_byte()
            ));
            repaired[node.end_byte() - 1] = b'_';
        } else {
            for c in node.children(&mut node.walk()).filter(|c| c.has_error()) {
                ensure!(pending.len() < 4096);
                pending.push(c);
            }
        }
    }
    syntax::raw(std::str::from_utf8(&repaired)?, "rs", deadline)
}

#[test]
fn legacy_try_reparses_only_the_macro_prefix_and_keeps_call_offsets() {
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    let source = "fn f(){ let label=\"π try!(\";\n let x=try!(example::check()); }";
    assert!(
        syntax::raw(source, "rs", deadline)
            .unwrap()
            .root_node()
            .has_error()
    );
    let tree = syntax::tree(source, "rs", deadline).unwrap();
    let start = source.find("example::check").unwrap();
    let name = tree
        .root_node()
        .named_descendant_for_byte_range(start, start + 14)
        .unwrap();
    assert_eq!(&source[name.byte_range()], "example::check");
    let usage = syntax::usages(source, "rs", &tree).unwrap();
    assert!(usage.iter().any(|u| u.call == Some("check") && u.line == 2));
    for bad in [
        "fn f(){try!(x);let bad=;}",
        "fn f(){let x=try!(foo +);}",
        "fn f(){try!(bar(;}",
    ] {
        assert!(syntax::tree(bad, "rs", deadline).is_err());
    }
}

pub(super) fn language() -> tree_sitter::Language {
    tree_sitter_rust::LANGUAGE.into()
}
