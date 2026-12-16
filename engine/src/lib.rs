//! Paikata's native analysis. A [`Provider`] answers some of a legacy tool's policies in Rust, one
//! file at a time, with the tool's own results. The tool keeps every other policy, and every file a
//! provider can't analyse completely, so a port can start with one policy and grow until the tool
//! is no longer needed. `examples/parity.rs` compares a provider with the tool on a source tree.
mod javascript;
pub mod syntax;

use std::{
    collections::BTreeMap,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Instant,
};

/// An external scanner whose policies providers take over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tool {
    Opengrep,
}

impl Tool {
    /// Whether the tool scans files under a directory with this name. Analysing files the tool
    /// never scans would only cost time, since callers keep matches for scanned files.
    fn enters(self, dir: &str) -> bool {
        match self {
            Tool::Opengrep => !OPENGREP_IGNORED.contains(&dir),
        }
    }

    fn reads(self, name: &str) -> bool {
        match self {
            Tool::Opengrep => !name.ends_with(".min.js"),
        }
    }

    /// The largest file the caller lets the tool scan.
    fn max_bytes(self) -> u64 {
        match self {
            Tool::Opengrep => 1_000_000,
        }
    }
}

/// Opengrep 2.1's built-in ignores.
const OPENGREP_IGNORED: &[&str] = &[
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

/// A policy match located as the tool reports it: byte offsets and the one-based line and column
/// of the start.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Match {
    pub start: usize,
    pub end: usize,
    pub rule: &'static str,
    pub line: usize,
    pub column: usize,
}

pub trait Provider: Sync {
    fn tool(&self) -> Tool;
    /// The tool's policy ids this provider answers.
    fn policies(&self) -> &'static [&'static str];
    /// Whether the provider answers for a file, by its path relative to the scanned root.
    fn selects(&self, path: &Path) -> bool;
    /// All matches of the provider's policies in a file, or `None` to leave the file to the tool.
    fn analyse(&self, path: &Path, src: &[u8], deadline: Instant) -> Option<Vec<Match>>;
}

pub const PROVIDERS: &[&dyn Provider] = &[&javascript::Taint];

pub fn providers(tool: Tool) -> impl Iterator<Item = &'static dyn Provider> {
    PROVIDERS.iter().copied().filter(move |p| p.tool() == tool)
}

/// The files a provider analysed completely, relative to the root, and their matches.
pub type Complete = BTreeMap<PathBuf, Vec<Match>>;

const MAX_FILES: usize = 200_000;
const STACK: usize = 64 << 20;

/// Runs providers of one tool over the files under `root` that the tool would scan, reading each
/// file once. Returns one map per provider, in order. A file missing from a provider's map is the
/// tool's to analyse, as is everything when the walk fails or exceeds its limit.
pub fn analyse(
    root: &Path,
    tool: Tool,
    providers: &[&dyn Provider],
    threads: usize,
    deadline: Instant,
) -> Vec<Complete> {
    assert!(providers.iter().all(|p| p.tool() == tool));
    let mut paths = Vec::new();
    let complete = || {
        providers
            .iter()
            .map(|_| Mutex::new(Complete::new()))
            .collect()
    };
    let results: Vec<Mutex<Complete>> = complete();
    if walk(root, root, tool, providers, &mut paths).is_err() || paths.len() > MAX_FILES {
        return results
            .into_iter()
            .map(|m| m.into_inner().unwrap())
            .collect();
    }
    let next = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..threads.clamp(1, 16).min(paths.len()) {
            let work = || {
                while let Some(rel) = paths.get(next.fetch_add(1, Ordering::Relaxed)) {
                    if Instant::now() >= deadline {
                        return;
                    }
                    let Some(src) = read(&root.join(rel), tool.max_bytes()) else {
                        continue;
                    };
                    for (provider, out) in providers.iter().zip(&results) {
                        if provider.selects(rel)
                            && let Some(matches) = provider.analyse(rel, &src, deadline)
                        {
                            out.lock().unwrap().insert(rel.clone(), matches);
                        }
                    }
                }
            };
            // A failed spawn leaves its share to the other threads or to the tool.
            let _ = std::thread::Builder::new()
                .stack_size(STACK)
                .spawn_scoped(s, work);
        }
    });
    results
        .into_iter()
        .map(|m| m.into_inner().unwrap())
        .collect()
}

fn walk(
    root: &Path,
    dir: &Path,
    tool: Tool,
    providers: &[&dyn Provider],
    out: &mut Vec<PathBuf>,
) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let ty = entry.file_type()?;
        if ty.is_dir() {
            if tool.enters(name) {
                walk(root, &entry.path(), tool, providers, out)?;
            }
        } else if ty.is_file()
            && tool.reads(name)
            && let Ok(rel) = entry.path().strip_prefix(root)
            && providers.iter().any(|p| p.selects(rel))
        {
            out.push(rel.to_owned());
        }
        if out.len() > MAX_FILES {
            return Ok(());
        }
    }
    Ok(())
}

/// Opens a regular file without following a symbolic link or blocking on a special file.
pub fn regular_file(path: &Path) -> anyhow::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    anyhow::ensure!(f.metadata()?.is_file(), "expected regular file");
    Ok(f)
}

fn read(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    regular_file(path)
        .ok()?
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 <= limit).then_some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analyses_only_files_the_tool_scans() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let route = "app.get('/', (req, res) => res.send(req.query.q));\n";
        for (path, src) in [
            ("app.js", route),
            ("empty.ts", ""),
            (
                "broken.ts",
                "app.get('/', (req, res) => { res.send(req.query.q)\n",
            ),
            ("app.min.js", route),
            ("node_modules/x/app.js", route),
            ("tests/app.js", route),
            ("app.py", route),
        ] {
            std::fs::create_dir_all(root.join(path).parent().unwrap()).unwrap();
            std::fs::write(root.join(path), src).unwrap();
        }
        std::os::unix::fs::symlink(root.join("app.js"), root.join("link.js")).unwrap();
        let providers: Vec<_> = providers(Tool::Opengrep).collect();
        let deadline = Instant::now() + std::time::Duration::from_secs(60);
        let [complete] = analyse(root, Tool::Opengrep, &providers, 2, deadline)
            .try_into()
            .unwrap();
        let files: Vec<_> = complete.keys().filter_map(|p| p.to_str()).collect();
        assert_eq!(files, ["app.js", "empty.ts"]);
        assert_eq!(complete[Path::new("app.js")][0].rule, "node-reflected-xss");
    }
}
