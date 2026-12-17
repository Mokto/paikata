use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{Mutex, OnceLock},
    time::Instant,
};
use tree_sitter::Tree;

mod screen;
pub(crate) use screen::validated;

pub(super) fn language() -> tree_sitter::Language {
    tree_sitter_python::LANGUAGE.into()
}

#[derive(Default)]
pub(crate) struct Trees(OnceLock<Mutex<Pending>>);

#[derive(Default)]
struct Pending {
    trees: HashMap<[u8; 32], Tree>,
    nodes: usize,
}

impl Trees {
    pub(crate) fn usages<'a>(
        &self,
        src: &'a str,
        deadline: Instant,
    ) -> anyhow::Result<Vec<super::Usage<'a>>> {
        super::syntax::usages(src, "py", &self.parse(src, deadline)?)
    }

    pub(crate) fn enable(&self) {
        self.0.get_or_init(Default::default);
    }

    pub(crate) fn parse(&self, src: &str, deadline: Instant) -> anyhow::Result<Tree> {
        let parse = || super::tree(src, "py", deadline);
        // The second consumer takes ownership. Never share a tree across jobs or changed bytes.
        let Some(pending) = self.0.get() else {
            return parse();
        };
        let key: [u8; 32] = Sha256::digest(src).into();
        {
            let mut pending = pending.lock().unwrap();
            if let Some(tree) = pending.trees.remove(&key) {
                pending.nodes -= tree.root_node().descendant_count();
                return Ok(tree);
            }
        }
        let tree = parse()?;
        let nodes = tree.root_node().descendant_count();
        let mut pending = pending.lock().unwrap();
        if pending.nodes + nodes <= 150_000
            && pending.trees.len() < 1024
            && !pending.trees.contains_key(&key)
        {
            pending.trees.insert(key, tree.clone());
            pending.nodes += nodes;
        }
        Ok(tree)
    }
}

#[test]
fn shared_trees_are_bound_to_this_job_and_exact_input() {
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    let src = "import sample\nsample.run()\n";
    let trees = Trees::default();
    trees.enable();
    trees.parse(src, deadline).unwrap();
    assert_eq!(trees.0.get().unwrap().lock().unwrap().trees.len(), 1);
    let usages = trees.usages(src, deadline).unwrap();
    assert!(
        usages
            .iter()
            .any(|u| u.module == "sample" && u.call == Some("run"))
    );
    assert!(trees.0.get().unwrap().lock().unwrap().trees.is_empty());
    trees.usages(src, deadline).unwrap();
    assert!(
        trees
            .parse("import sample\nsample.run(\n", deadline)
            .is_err()
    );
    trees.parse(src, deadline).unwrap();
    assert!(trees.0.get().unwrap().lock().unwrap().trees.is_empty());
    assert!(Trees::default().0.get().is_none());
}
