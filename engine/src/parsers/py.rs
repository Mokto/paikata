use super::Usage;
use anyhow::{Result, ensure};
use ruff_python_ast::ModModule;
use ruff_python_parser::Parsed;
use ruff_text_size::TextRange;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, OnceLock},
    time::Instant,
};

mod index;
mod screen;
mod view;
pub(crate) use screen::validated_for;
use view::Index;
pub(crate) use view::Node;

pub(super) fn language() -> tree_sitter::Language {
    tree_sitter_python::LANGUAGE.into()
}

#[derive(Default)]
pub(crate) struct Trees(OnceLock<Mutex<Pending>>);

#[derive(Default)]
struct Pending {
    files: HashMap<[u8; 32], Arc<Document>>,
    evidence: HashMap<[u8; 32], Handoff>,
    bytes: usize,
    nodes: usize,
    records: usize,
}

impl Pending {
    fn document(&mut self, key: [u8; 32], bytes: usize) -> Arc<Document> {
        if let Some(doc) = self.files.get(&key) {
            return doc.clone();
        }
        if self.bytes + bytes > 1024 * 1024 || self.files.len() >= 1024 {
            return Arc::default();
        }
        self.bytes += bytes;
        self.files.entry(key).or_default().clone()
    }
}

enum Handoff {
    Rows(Vec<Evidence>),
    NeedsTreeSitter,
}

struct Evidence {
    module: TextRange,
    call: Option<TextRange>,
    line: usize,
}

impl Evidence {
    fn new(src: &str, usage: Usage<'_>) -> Option<Self> {
        let span = |s: &str| {
            let r = src.substr_range(s)?;
            Some(TextRange::new(
                r.start.try_into().ok()?,
                r.end.try_into().ok()?,
            ))
        };
        Some(Self {
            module: span(usage.module)?,
            call: match usage.call {
                Some("") => Some(TextRange::default()),
                Some(call) => Some(span(call)?),
                None => None,
            },
            line: usage.line,
        })
    }

    fn usage<'a>(&self, src: &'a str) -> Usage<'a> {
        Usage {
            module: &src[self.module],
            call: self.call.map(|r| &src[r]),
            line: self.line,
            dot: false,
        }
    }
}

#[derive(Default)]
pub(crate) struct Document {
    parsed: OnceLock<Option<Parsed<ModModule>>>,
    index: OnceLock<Option<Index>>,
    fallback: Mutex<Option<tree_sitter::Tree>>,
}

pub(crate) enum Syntax<'a> {
    Ruff(Node<'a>),
    Fallback(tree_sitter::Tree),
}

impl Syntax<'_> {
    pub(crate) fn root(&self) -> Node<'_> {
        match self {
            Self::Ruff(node) => *node,
            Self::Fallback(tree) => Node::fallback(tree.root_node()),
        }
    }
}

impl Document {
    fn initialize(&self, src: &str, deadline: Instant) {
        self.parsed.get_or_init(|| screen::validated(src, deadline));
    }

    pub(crate) fn parsed(&self) -> Option<&Parsed<ModModule>> {
        self.parsed.get()?.as_ref()
    }

    pub(crate) fn syntax(&self, src: &str, deadline: Instant, trees: &Trees) -> Result<Syntax<'_>> {
        ensure!(Instant::now() < deadline);
        if let Some(parsed) = self.parsed()
            && let Some(index) = self.index.get_or_init(|| Index::build(src, parsed))
        {
            ensure!(Instant::now() < deadline);
            return Ok(Syntax::Ruff(index.root()));
        }
        self.fallback(src, deadline, trees).map(Syntax::Fallback)
    }

    fn fallback(&self, src: &str, deadline: Instant, trees: &Trees) -> Result<tree_sitter::Tree> {
        let mut fallback = self.fallback.lock().unwrap();
        ensure!(Instant::now() < deadline);
        if let Some(tree) = fallback.as_ref() {
            return Ok(tree.clone());
        }
        let tree = super::tree(src, "py", deadline)?;
        if let Some(cache) = trees.0.get() {
            let mut pending = cache.lock().unwrap();
            let nodes = tree.root_node().descendant_count();
            if pending.nodes + nodes <= 150_000 {
                pending.nodes += nodes;
                *fallback = Some(tree.clone());
            }
        }
        Ok(tree)
    }
}

impl Trees {
    pub(crate) fn enable(&self) {
        self.0.get_or_init(Default::default);
    }

    pub(crate) fn parse(&self, src: &str, deadline: Instant) -> Arc<Document> {
        let doc = self
            .0
            .get()
            .map(|cache| {
                let key = Sha256::digest(src).into();
                cache.lock().unwrap().document(key, src.len())
            })
            .unwrap_or_default();
        doc.initialize(src, deadline);
        doc
    }

    pub(crate) fn analyse<T>(
        &self,
        src: &str,
        deadline: Instant,
        setup: bool,
        evaluate: impl FnOnce(&Document) -> T,
    ) -> T {
        if setup {
            self.enable();
        }
        let Some(cache) = self.0.get().filter(|_| !setup) else {
            return evaluate(&self.parse(src, deadline));
        };
        let key = Sha256::digest(src).into();
        let doc = cache.lock().unwrap().document(key, src.len());
        doc.initialize(src, deadline);
        let result = evaluate(&doc);
        if Instant::now() < deadline {
            Self::handoff(cache, key, src, &doc);
        }
        result
    }

    // SAST often finishes before the advisory scan. Keep only offsets into
    // identical bytes for reachability, not an AST for every file in the job.
    fn handoff(cache: &Mutex<Pending>, key: [u8; 32], src: &str, doc: &Document) {
        let fallback = doc.fallback.lock().unwrap();
        let usages = doc
            .parsed()
            .and_then(|parsed| super::syntax::ruff_usages(src, parsed))
            .or_else(|| super::syntax::usages(src, "py", fallback.as_ref()?).ok());
        let rows = usages.and_then(|items| {
            items
                .into_iter()
                .map(|u| Evidence::new(src, u))
                .collect::<Option<Vec<_>>>()
        });
        let count = rows.as_ref().map_or(0, Vec::len);
        let mut pending = cache.lock().unwrap();
        if pending.records + count > 150_000 || pending.evidence.len() >= 4096 {
            return;
        }
        if !pending.evidence.contains_key(&key) {
            pending.records += count;
            pending
                .evidence
                .insert(key, rows.map_or(Handoff::NeedsTreeSitter, Handoff::Rows));
        }
        if pending
            .files
            .get(&key)
            .is_some_and(|entry| std::ptr::eq(&**entry, doc))
        {
            pending.files.remove(&key);
            pending.bytes -= src.len();
            if let Some(tree) = fallback.as_ref() {
                pending.nodes -= tree.root_node().descendant_count();
            }
        }
    }

    pub(crate) fn usages<'a>(&self, src: &'a str, deadline: Instant) -> Result<Vec<Usage<'a>>> {
        ensure!(Instant::now() < deadline);
        let doc = {
            let cache = self.0.get_or_init(Default::default);
            let key = Sha256::digest(src).into();
            let mut pending = cache.lock().unwrap();
            match pending.evidence.get(&key) {
                Some(Handoff::Rows(rows)) => {
                    return Ok(rows.iter().map(|r| r.usage(src)).collect());
                }
                Some(Handoff::NeedsTreeSitter) => {
                    drop(pending);
                    return super::syntax::usages(src, "py", &super::tree(src, "py", deadline)?);
                }
                None => pending.document(key, src.len()),
            }
        };
        doc.initialize(src, deadline);
        ensure!(Instant::now() < deadline);
        if let Some(parsed) = doc.parsed()
            && let Some(usages) = super::syntax::ruff_usages(src, parsed)
        {
            return Ok(usages);
        }
        super::syntax::usages(src, "py", &doc.fallback(src, deadline, self)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn share_only_within_one_job_and_exact_bytes() {
        let deadline = Instant::now() + Duration::from_secs(5);
        let trees = Trees::default();
        trees.enable();
        let src = "import requests\nrequests.get(url)\n";
        let first = trees.parse(src, deadline);
        assert!(first.parsed().is_some());
        assert!(!Arc::ptr_eq(&first, &Trees::default().parse(src, deadline)));
        trees.analyse(src, deadline, false, |doc| {
            assert!(std::ptr::eq(doc, &*first));
            assert!(matches!(
                doc.syntax(src, deadline, &trees),
                Ok(Syntax::Ruff(_))
            ));
        });
        assert!(first.fallback.lock().unwrap().is_none());
        let cache = trees.0.get().unwrap();
        assert!(cache.lock().unwrap().files.is_empty());
        let usage = trees.usages(src, deadline).unwrap();
        assert_eq!(
            (usage[1].module, usage[1].call, usage[1].line),
            ("requests", Some("get"), 2)
        );
        assert!(cache.lock().unwrap().files.is_empty());
        assert!(trees.usages(src, Instant::now()).is_err());
        assert!(
            trees
                .usages("import requests\nrequests.get(url", deadline)
                .is_err()
        );
        let changed = trees
            .usages("import requests\nrequests.put(url)\n", deadline)
            .unwrap();
        assert_eq!(changed[1].call, Some("put"));
    }

    #[test]
    fn concurrent_consumers_share_parsing_and_defer_unsupported_syntax() {
        let deadline = Instant::now() + Duration::from_secs(5);
        let trees = Trees::default();
        trees.enable();
        let src = "try:\n    from yaml import safe_load\nexcept ImportError:\n    from yaml import safe_load\nsafe_load(data)";
        let a = std::thread::scope(|s| {
            let b = s.spawn(|| trees.parse(src, deadline));
            let a = trees.parse(src, deadline);
            assert!(Arc::ptr_eq(&a, &b.join().unwrap()));
            a
        });
        assert!(a.parsed().is_some());
        assert!(matches!(
            a.syntax(src, deadline, &trees),
            Ok(Syntax::Fallback(_))
        ));
        let before = trees.0.get().unwrap().lock().unwrap().nodes;
        assert!(before > 0);
        let usage = trees.usages(src, deadline).unwrap();
        assert_eq!(usage[0].call, Some("safe_load"));
        assert_eq!(trees.0.get().unwrap().lock().unwrap().nodes, before);
    }

    #[test]
    fn deferred_reachability_is_not_empty_evidence() {
        let deadline = Instant::now() + Duration::from_secs(5);
        let trees = Trees::default();
        trees.enable();
        let src = "def f():\n    import pkg\n    pkg.read()";
        trees.analyse(src, deadline, false, |_| ());
        let key: [u8; 32] = Sha256::digest(src).into();
        assert!(matches!(
            trees.0.get().unwrap().lock().unwrap().evidence.get(&key),
            Some(Handoff::NeedsTreeSitter)
        ));
        assert_eq!(trees.usages(src, deadline).unwrap()[1].call, Some("read"));
        let bad = "from broken import (";
        trees.analyse(bad, deadline, false, |_| ());
        assert!(trees.usages(bad, deadline).is_err());
    }

    #[test]
    fn bounded_operator_chains_are_safe_to_index() {
        let deadline = Instant::now() + Duration::from_secs(5);
        let trees = Trees::default();
        for src in [
            format!("{}x", "-".repeat(150)),
            format!("x{}", ".a".repeat(75)),
        ] {
            let doc = trees.parse(&src, deadline);
            assert!(matches!(
                doc.syntax(&src, deadline, &trees),
                Ok(Syntax::Ruff(_))
            ));
        }
    }
}
