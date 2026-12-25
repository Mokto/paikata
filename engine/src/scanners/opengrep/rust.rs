use super::formats::{self, Format};
use crate::{
    Context, Finding,
    parsers::{self, rust::Trees},
    scanners::providers::{self, Match, Provider, Tool},
    tool,
};
use anyhow::{Context as _, Result, ensure};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    path::{Path, PathBuf},
    sync::Mutex,
    time::Instant,
};

mod checks;
mod screen;

pub(crate) struct Checks<'a> {
    trees: Option<&'a Trees>,
    results: Mutex<Results>,
}

#[derive(Default)]
struct Results {
    files: BTreeMap<PathBuf, Vec<Finding>>,
    completed: HashMap<[u8; 32], (Vec<Match>, Vec<Finding>)>,
    cached_matches: usize,
    limited: Vec<PathBuf>,
}

impl Format<'_> {
    pub(super) fn rust(&self, path: &Path, src: &str, deadline: Instant) -> Option<Vec<Match>> {
        if Instant::now() >= deadline || src.contains('\0') || src.len() > super::MAX_BYTES as usize
        {
            return None;
        }
        let job = self
            .state
            .rust
            .map(|run| (run, <[u8; 32]>::from(Sha256::digest(src))));
        if let Some((run, key)) = job {
            let mut results = run.results.lock().ok()?;
            if let Some((matches, extra)) = results.completed.get(&key).cloned() {
                results.files.insert(path.to_owned(), extra);
                return Some(matches);
            }
        }
        let (matches, extra, tree) = if screen::clear(src, deadline) {
            (Vec::new(), Vec::new(), None)
        } else {
            let tree = parsers::rust::tree(src, deadline).ok()?;
            let error = formats::error(&tree);
            let ranges = formats::rust::ranges(tree.root_node(), src, path.to_str()?, deadline);
            if error.is_some() {
                let ranges = ranges?;
                // Only complete calls can be recovered. The other Rust checks need a valid tree.
                return (!ranges.is_empty()).then(|| self.matches(path, src, ranges, error));
            }
            let extra = checks::analyse(tree.root_node(), src, deadline);
            let Some(ranges) = ranges else {
                let (run, _) = job?;
                let mut results = run.results.lock().ok()?;
                results.files.insert(path.to_owned(), extra?);
                results.limited.push(path.to_owned());
                return Some(Vec::new());
            };
            let matches = self.matches(path, src, ranges, None);
            let Some(extra) = extra else {
                // Missing native checks are reported by finish. Never cache partial trees.
                return (!matches.is_empty()).then_some(matches);
            };
            (matches, extra, Some(tree))
        };
        if let Some((run, key)) = job {
            if let Some(trees) = run.trees {
                trees.save(key, src.len(), tree);
            }
            let mut results = run.results.lock().ok()?;
            if results.completed.len() < 4096
                && results.cached_matches + matches.len() + extra.len() <= 1024
                && !results.completed.contains_key(&key)
            {
                results.cached_matches += matches.len() + extra.len();
                results
                    .completed
                    .insert(key, (matches.clone(), extra.clone()));
            }
            results.files.insert(path.to_owned(), extra);
        }
        Some(matches)
    }
}

#[test]
fn only_complete_checks_are_reused_within_the_job() {
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    let checks = Checks::new(None);
    let state = formats::State {
        rust: Some(&checks),
        ..Default::default()
    };
    let provider = state.rust_provider();
    let src = b"fn f(){ md5::compute(data); b.danger_accept_invalid_certs(true); }";
    let first = provider
        .analyse(Path::new("one.rs"), src, deadline)
        .unwrap();
    assert_eq!(first.len(), 1);
    let second = Path::new("two.rs");
    assert_eq!(provider.analyse(second, src, deadline).unwrap(), first);
    assert!(
        provider
            .analyse(Path::new("expired.rs"), src, Instant::now())
            .is_none()
    );
    assert!(
        provider
            .analyse(Path::new("broken.rs"), b"fn broken(", deadline)
            .is_none()
    );
    assert_eq!(
        provider
            .analyse(
                Path::new("partial.rs"),
                b"fn f(){ b.danger_accept_invalid_certs(true); let x=; }",
                deadline
            )
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        state.errors.lock().unwrap().as_slice(),
        [(PathBuf::from("partial.rs"), 1)]
    );
    let results = checks.results.lock().unwrap();
    assert_eq!(results.completed.len(), 1);
    assert_eq!(results.cached_matches, 2);
    assert_eq!(results.files[second][0].rule_id, "rust-md5");
    assert!(!results.files.contains_key(Path::new("expired.rs")));
}

#[test]
fn tls_offsets_match_opengrep() {
    let path = Path::new("tls.rs");
    let state = formats::State::default();
    let provider = state.rust_provider();
    let deadline = Instant::now() + std::time::Duration::from_secs(10);
    let src = include_bytes!("../../../tests/rust/tls.rs");
    let mut matches = provider.analyse(path, src, deadline).unwrap();
    matches.sort_by_key(|m| (m.rule, m.start, m.end));
    let actual: Vec<_> = matches
        .iter()
        .map(|m| format!("tls.rs\t{}\t{}\t{}", m.rule, m.start, m.end))
        .collect();
    assert_eq!(
        actual,
        include_str!("../../../tests/rust/expected.tsv")
            .lines()
            .collect::<Vec<_>>()
    );
    assert!(provider.analyse(path, src, Instant::now()).is_none());
    assert!(
        provider
            .analyse(path, b"fn f(){ /*\0*/ }", deadline)
            .is_none()
    );
}

impl<'a> Checks<'a> {
    pub(super) fn new(trees: Option<&'a Trees>) -> Self {
        Self {
            trees,
            results: Mutex::default(),
        }
    }

    pub(super) fn finish(
        &self,
        ctx: &Context,
        data: &Value,
        native: bool,
        deadline: Instant,
        findings: &mut Vec<Finding>,
        status: &mut Value,
    ) -> Result<()> {
        let root = Path::new(&ctx.input);
        let state = formats::State {
            rust: Some(self),
            ..Default::default()
        };
        let provider = state.rust_provider();
        let mut paths = Vec::new();
        for path in data["paths"]["scanned"]
            .as_array()
            .context("missing scanned paths")?
            .iter()
            .filter_map(Value::as_str)
        {
            if !provider.selects(Path::new(path)) {
                continue;
            }
            let rel = PathBuf::from(ctx.file(path).context(crate::Reason::ExtractionFailed)?);
            ensure!(paths.len() < 200_000, crate::Reason::ResourceLimit);
            paths.push(rel);
        }
        // With custom ignores or uncertain discovery only Opengrep knows the selected files.
        if !native {
            let safe: Vec<_> = paths
                .iter()
                .filter(|p| {
                    let full = root.join(p);
                    Instant::now() < deadline && full.canonicalize().is_ok_and(|p| p == full)
                })
                .cloned()
                .collect();
            providers::analyse_targets(
                root,
                Tool::Opengrep,
                &[&provider],
                &safe,
                tool::parallelism(),
                deadline,
                &providers::Sources::default(),
            );
        }
        let mut results = self.results.lock().unwrap();
        let errors = status.as_array_mut().context("missing scan errors")?;
        if native {
            for path in results.limited.drain(..) {
                errors.push(
                    serde_json::json!({"path":root.join(path),"type":"Too many Rust matches"}),
                );
            }
        }
        let files = &mut results.files;
        for path in paths {
            let Some(mut rows) = files.remove(&path) else {
                errors.push(
                    serde_json::json!({"path": root.join(path), "type":"RustAnalysisFailed"}),
                );
                continue;
            };
            let mut ordinals = BTreeMap::new();
            for mut row in rows.drain(..) {
                let ordinal = ordinals.entry(row.rule_id.clone()).or_insert(0);
                *ordinal += 1;
                row.scope = ctx.scope("sast");
                row.file = path.to_str().map(str::to_owned);
                findings.push(row.identify(&ordinal.to_string()));
            }
        }
        Ok(())
    }
}
