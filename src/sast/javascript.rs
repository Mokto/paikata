//! Native analysis of the JavaScript and TypeScript taint policies in rules.yaml, with Opengrep's
//! results at a fraction of its CPU. Files it can't fully analyse are left to Opengrep.
mod taint;

pub(super) use taint::{Hit, RULES};

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Mutex, atomic::AtomicUsize, atomic::Ordering},
    time::Instant,
};

const EXTENSIONS: &[&str] = &["cjs", "js", "jsx", "mjs", "ts", "tsx", "cts", "mts"];
// Opengrep 2.1's built-in ignores. Files the walk misses are left to Opengrep, so this list only
// needs to avoid analysing files Opengrep skips.
const SKIPPED: &[&str] = &[
    ".git",
    ".svn",
    ".hg",
    "_darcs",
    "CVS",
    "build",
    "vendor",
    "dist",
    ".env",
    ".tox",
    "node_modules",
    ".npm",
    ".yarn",
    ".venv",
    "_opam",
    "_build",
    "_cargo",
    "test",
    "tests",
    "testsuite",
    ".semgrep",
    ".semgrep_logs",
];
const MAX_BYTES: u64 = 1_000_000;
const MAX_FILES: usize = 200_000;
const STACK: usize = 64 << 20;

#[derive(Default)]
pub(super) struct Analysis {
    /// Files analysed completely, relative to the root, and their matches.
    pub files: BTreeMap<PathBuf, Vec<Hit>>,
}

pub(super) fn scan(root: &Path, deadline: Instant) -> Analysis {
    let mut paths = Vec::new();
    if walk(root, root, &mut paths).is_err() || paths.len() > MAX_FILES {
        return Analysis::default();
    }
    let next = AtomicUsize::new(0);
    let files = Mutex::new(BTreeMap::new());
    std::thread::scope(|s| {
        for _ in 0..crate::tool::parallelism().clamp(1, 16).min(paths.len()) {
            let work = || {
                while let Some(rel) = paths.get(next.fetch_add(1, Ordering::Relaxed)) {
                    if Instant::now() >= deadline {
                        return;
                    }
                    if let Some(matches) = analyse(&root.join(rel), deadline) {
                        files.lock().unwrap().insert(rel.clone(), matches);
                    }
                }
            };
            // A failed spawn leaves its share to the other threads or to Opengrep.
            let _ = std::thread::Builder::new()
                .stack_size(STACK)
                .spawn_scoped(s, work);
        }
    });
    Analysis {
        files: files.into_inner().unwrap(),
    }
}

fn walk(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let ty = entry.file_type()?;
        if ty.is_dir() {
            if !SKIPPED.contains(&name) {
                walk(root, &entry.path(), out)?;
            }
        } else if ty.is_file()
            && !name.ends_with(".min.js")
            && name
                .rsplit_once('.')
                .is_some_and(|(_, ext)| EXTENSIONS.contains(&ext))
            && let Ok(rel) = entry.path().strip_prefix(root)
        {
            out.push(rel.to_owned());
        }
        if out.len() > MAX_FILES {
            return Ok(());
        }
    }
    Ok(())
}

/// The file's matches, or `None` if it was not analysed completely.
fn analyse(path: &Path, deadline: Instant) -> Option<Vec<Hit>> {
    let bytes = crate::evidence(path, MAX_BYTES).ok()?;
    let src = std::str::from_utf8(&bytes).ok()?;
    if !taint::relevant(src) {
        return Some(vec![]);
    }
    let ext = path.extension()?.to_str()?;
    let tree = crate::reachability::repaired(src, ext, deadline).ok()?;
    taint::analyze(tree.root_node(), src)
}

/// The JavaScript and TypeScript source extensions Opengrep scans.
pub(super) fn source(path: &str) -> bool {
    path.rsplit_once('.')
        .is_some_and(|(_, ext)| EXTENSIONS.contains(&ext))
}
