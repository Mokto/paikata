//! Native replacements for legacy tools. A [`Provider`] answers some of a legacy tool's policies in Rust, one
//! file at a time, with the tool's own results. The tool keeps every other policy, and every file a
//! provider can't analyse completely, so a port can start with one policy and grow until the tool
//! is no longer needed. `examples/parity.rs` compares a provider with the tool on a source tree.
use std::{
    collections::{BTreeMap, HashMap},
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Instant,
};

// Unlike individual source rules, a native inventory must account for the whole tree.
pub(crate) fn dependency_manifests(root: &Path, deadline: Instant) -> Option<Vec<PathBuf>> {
    use std::os::unix::fs::PermissionsExt;
    let mut dirs = vec![root.to_owned()];
    let mut files = Vec::new();
    let mut remaining = 100_000usize;
    let mut scripts = 512usize;
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir).ok()? {
            remaining = remaining.checked_sub(1)?;
            if Instant::now() >= deadline {
                return None;
            }
            let entry = entry.ok()?;
            let path = entry.path();
            let rel = path.strip_prefix(root).ok()?;
            let name = rel.file_name()?.to_str()?;
            let kind = entry.file_type().ok()?;
            if name.contains(".dist-info")
                || name.contains('\\')
                || name.chars().any(char::is_control)
            {
                return None;
            }
            if kind.is_dir() {
                if name == ".git" {
                    continue;
                }
                if rel.components().count() > 64
                    || matches!(
                        name,
                        "proc"
                            | "sys"
                            | "dev"
                            | "node_modules"
                            | "vendor"
                            | "site-packages"
                            | "dist-packages"
                    )
                {
                    return None;
                }
                dirs.push(path);
                continue;
            }
            if !kind.is_file() {
                return None;
            }
            if entry.metadata().ok()?.permissions().mode() & 0o111 != 0 {
                scripts = scripts.checked_sub(1)?;
                if path.canonicalize().ok()? != path {
                    return None;
                }
                let script = crate::evidence(&path, 16 << 10).ok()?;
                if !script.starts_with(b"#!") || !script.is_ascii() || script.contains(&0) {
                    return None;
                }
            }
            if matches!(
                name,
                ".gitignore"
                    | ".gitattributes"
                    | ".editorconfig"
                    | ".eslintrc"
                    | ".prettierignore"
                    | ".deployment"
                    | ".env.sample"
                    | "LICENSE"
                    | "PATENTS"
                    | "Makefile"
                    | "Dockerfile"
                    | "pre-commit"
                    | "changelog"
                    | "devcontainer.json"
                    | "settings.json"
                    | "launch.json"
                    | "tsconfig.json"
                    | "_typos.toml"
                    | "book.toml"
                    | "renovate.json5"
            ) || name.strip_prefix('v').is_some_and(|s| {
                s.split('.')
                    .take(2)
                    .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
                    .count()
                    == 2
                    && s.ends_with(|c: char| c.is_ascii_digit())
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
            }) {
                continue;
            } else if matches!(
                name,
                "requirements.txt"
                    | "pyproject.toml"
                    | "composer.json"
                    | "composer.lock"
                    | "poetry.lock"
                    | "uv.lock"
                    | "pubspec.lock"
                    | "pubspec.yaml"
                    | "Gemfile.lock"
                    | "Gemfile"
                    | "gradle.lockfile"
                    | "pom.xml"
                    | "packages.lock.json"
                    | "packages.config"
                    | "Directory.Packages.props"
                    | "Cargo.toml"
                    | "Cargo.lock"
                    | "go.mod"
                    | "go.sum"
                    | "package-lock.json"
                    | "pnpm-lock.yaml"
                    | "yarn.lock"
                    | "package.json"
            ) || super::osv::project(name)
            {
                if files.len() == 512 {
                    return None;
                }
                files.push(rel.to_owned());
            } else if !match rel.extension()?.to_str()? {
                "yaml" | "yml" => {
                    !name.to_ascii_lowercase().contains(".spdx.")
                        && !matches!(name, "environment.yml" | "environment.yaml")
                }
                "dart" | "sh" | "tmpl" | "cfg" | "s" | "deflate" | "asciinema" => true,
                "rb" | "rs" | "py" | "php" | "go" | "java" | "kt" | "ts" | "tsx" | "js" | "jsx"
                | "md" | "rst" | "mjs" | "cjs" | "mts" | "cts" | "css" | "scss" | "vue"
                | "svelte" | "png" | "ico" | "html" | "svg" | "c" | "cs" => {
                    crate::deps::unrelated(rel.to_str()?)
                }
                _ => false,
            } {
                return None;
            }
        }
    }
    files.sort_unstable_by(|a, b| a.as_os_str().cmp(b.as_os_str()));
    for file in &files {
        let has = |name: &str| {
            let path = file.with_file_name(name);
            files
                .binary_search_by(|p| p.as_os_str().cmp(path.as_os_str()))
                .is_ok()
        };
        match file.file_name()?.to_str()? {
            name if super::osv::project(name)
                && !has("packages.lock.json")
                && !has("packages.config") =>
            {
                return None;
            }
            "pubspec.yaml" if !has("pubspec.lock") => return None,
            "Gemfile" if !has("Gemfile.lock") => return None,
            "go.sum" if !has("go.mod") => return None,
            "composer.json" if !has("composer.lock") => return None,
            "pyproject.toml" if !has("poetry.lock") && !has("uv.lock") => return None,
            "poetry.lock" if has("uv.lock") => return None,
            "package.json"
                if !has("package-lock.json") && !has("pnpm-lock.yaml") && !has("yarn.lock") =>
            {
                return None;
            }
            "package-lock.json" if has("pnpm-lock.yaml") || has("yarn.lock") => return None,
            "pnpm-lock.yaml" if has("yarn.lock") => return None,
            _ => (),
        }
    }
    (!files.is_empty()).then_some(files)
}

/// An external scanner whose policies providers take over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tool {
    Opengrep,
}

impl Tool {
    fn enters(self, dir: &str) -> bool {
        match self {
            Tool::Opengrep => {
                !OPENGREP_IGNORED.contains(&dir) && self.reads(dir) && !dir.ends_with("_test.go")
            }
        }
    }

    fn reads(self, name: &str) -> bool {
        match self {
            Tool::Opengrep => {
                !name.ends_with(".min.js")
                    && !matches!(name, ".pnp.cjs" | ".pnp.js" | ".pnp.loader.mjs")
            }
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
    ".pnp.cjs",
    ".pnp.js",
    ".pnp.loader.mjs",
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

pub const PROVIDERS: &[&dyn Provider] = &[
    &crate::scanners::opengrep::javascript::JavaScript,
    &crate::scanners::opengrep::python::Python(None),
    &crate::scanners::opengrep::rust::Rust(None),
    &crate::scanners::opengrep::php::Php,
    &crate::scanners::opengrep::go::Go,
    &crate::scanners::opengrep::ruby::Ruby,
];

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
    let paths = targets(root, tool, providers, deadline).unwrap_or_default();
    analyse_targets(
        root,
        tool,
        providers,
        &paths,
        threads,
        deadline,
        &Sources::default(),
    )
}

pub(super) fn targets(
    root: &Path,
    tool: Tool,
    providers: &[&dyn Provider],
    deadline: Instant,
) -> Option<Vec<PathBuf>> {
    let mut paths = Vec::new();
    if !providers.is_empty() {
        walk(root, root, tool, providers, &mut paths, deadline).ok()?;
    }
    (paths.len() <= MAX_FILES).then_some(paths)
}

pub(super) fn analyse_targets(
    root: &Path,
    tool: Tool,
    providers: &[&dyn Provider],
    paths: &[PathBuf],
    threads: usize,
    deadline: Instant,
    sources: &Sources,
) -> Vec<Complete> {
    assert!(providers.iter().all(|p| p.tool() == tool));
    let results: Vec<_> = providers
        .iter()
        .map(|_| Mutex::new(Complete::new()))
        .collect();
    let next = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..threads.clamp(1, 16).min(paths.len()) {
            let work = || {
                while let Some(rel) = paths.get(next.fetch_add(1, Ordering::Relaxed)) {
                    if Instant::now() >= deadline {
                        return;
                    }
                    let Some(src) = sources.read(&root.join(rel), tool.max_bytes()) else {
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
    deadline: Instant,
) -> std::io::Result<()> {
    if Instant::now() >= deadline || dir.components().count() > 256 {
        return Err(std::io::ErrorKind::TimedOut.into());
    }
    for entry in std::fs::read_dir(dir)? {
        if Instant::now() >= deadline {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_str().ok_or(std::io::ErrorKind::InvalidData)?;
        let ty = entry.file_type()?;
        if ty.is_dir() {
            if tool.enters(name) {
                walk(root, &entry.path(), tool, providers, out, deadline)?;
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

#[derive(Clone, Default)]
pub(crate) struct Sources(Arc<Mutex<Pending>>);

#[derive(Default)]
struct Pending {
    bytes: usize,
    files: HashMap<PathBuf, Arc<Vec<u8>>>,
}

impl Sources {
    #[cfg(packaged_gitleaks)]
    pub(super) fn tree<'a>(
        &self,
        path: &Path,
        limit: u64,
        buf: &'a mut Vec<u8>,
        shared: &'a mut Option<Arc<Vec<u8>>>,
    ) -> Option<&'a [u8]> {
        if Arc::strong_count(&self.0) > 1 && providers(Tool::Opengrep).any(|p| p.selects(path)) {
            *shared = self.shared(path, limit);
            return shared.as_deref().map(Vec::as_slice);
        }
        read_into(path, limit, buf)?;
        Some(buf)
    }
    pub(super) fn read(&self, path: &Path, limit: u64) -> Option<Arc<Vec<u8>>> {
        if Arc::strong_count(&self.0) == 1 || !providers(Tool::Opengrep).any(|p| p.selects(path)) {
            return read(path, limit).map(Arc::new);
        }
        self.shared(path, limit)
    }
    fn shared(&self, path: &Path, limit: u64) -> Option<Arc<Vec<u8>>> {
        let mut pending = self.0.lock().unwrap();
        if let Some(src) = pending.files.remove(path) {
            pending.bytes -= src.capacity();
            return (src.len() as u64 <= limit).then_some(src);
        }
        // The two stages may race on a cold path. Never serialize disk I/O or wait for parsing.
        drop(pending);
        let src = Arc::new(read(path, limit)?);
        let mut pending = self.0.lock().unwrap();
        if pending.bytes + src.capacity() <= 16 << 20
            && pending.files.len() < 8192
            && !pending.files.contains_key(path)
        {
            pending.bytes += src.capacity();
            pending.files.insert(path.to_owned(), src.clone());
        }
        Some(src)
    }
}

fn read(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    read_into(path, limit, &mut buf)?;
    Some(buf)
}
fn read_into(path: &Path, limit: u64, bytes: &mut Vec<u8>) -> Option<()> {
    let (file, len) = crate::file_size(path).ok()?;
    if len > limit {
        return None;
    }
    bytes.clear();
    bytes.reserve(len as usize + 1);
    file.take(limit + 1).read_to_end(bytes).ok()?;
    (bytes.len() as u64 <= limit).then_some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_handoff_is_consumed_once_and_never_crosses_jobs() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["app.py", "app.ts"] {
            let path = dir.path().join(name);
            std::fs::write(&path, b"example").unwrap();
            let sast = Sources::default();
            let tree = sast.clone();
            let first = sast.read(&path, 100).unwrap();
            assert!(Arc::ptr_eq(&first, &tree.read(&path, 100).unwrap()));
            assert!(!Arc::ptr_eq(&first, &tree.read(&path, 100).unwrap()));
            assert!(sast.read(&path, 6).is_none());
            assert!(sast.read(&path, 100).is_some());
            std::fs::remove_file(&path).unwrap();
            assert!(Sources::default().read(&path, 100).is_none());
        }
    }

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
            ("app.py", "import os\n"),
            ("db.py", "cursor.execute(sql)\n"),
        ] {
            std::fs::create_dir_all(root.join(path).parent().unwrap()).unwrap();
            std::fs::write(root.join(path), src).unwrap();
        }
        std::os::unix::fs::symlink(root.join("app.js"), root.join("link.js")).unwrap();
        let providers: Vec<_> = providers(Tool::Opengrep).collect();
        let deadline = Instant::now() + std::time::Duration::from_secs(60);
        let results = analyse(root, Tool::Opengrep, &providers, 2, deadline);
        let [complete, python, ..] = results.as_slice() else {
            panic!("missing providers")
        };
        let files: Vec<_> = complete.keys().filter_map(|p| p.to_str()).collect();
        assert_eq!(files, ["app.js", "empty.ts"]);
        assert_eq!(python.keys().collect::<Vec<_>>(), [Path::new("app.py")]);
        assert_eq!(complete[Path::new("app.js")][0].rule, "node-reflected-xss");
    }

    #[test]
    fn oversized_and_non_utf8_files_stay_with_the_tool() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let big = format!("// {}\n", "x".repeat(Tool::Opengrep.max_bytes() as usize));
        std::fs::write(root.join("big.js"), big).unwrap();
        std::fs::write(root.join("latin1.js"), b"const s = '\xe9'; req.query;\n").unwrap();
        std::fs::write(root.join("ok.js"), "const s = 1;\n").unwrap();
        let providers: Vec<_> = providers(Tool::Opengrep).collect();
        let deadline = Instant::now() + std::time::Duration::from_secs(60);
        let results = analyse(root, Tool::Opengrep, &providers, 1, deadline);
        let complete = &results[0];
        assert_eq!(complete.keys().collect::<Vec<_>>(), [Path::new("ok.js")]);
    }

    /// Answers `x` for `.txt` files, and leaves files containing `skip` to the tool.
    struct Words(&'static str);

    impl Provider for Words {
        fn tool(&self) -> Tool {
            Tool::Opengrep
        }
        fn policies(&self) -> &'static [&'static str] {
            &["words"]
        }
        fn selects(&self, path: &Path) -> bool {
            path.extension().is_some_and(|e| e == "txt")
        }
        fn analyse(&self, _: &Path, src: &[u8], _: Instant) -> Option<Vec<Match>> {
            let src = std::str::from_utf8(src).ok()?;
            if src.contains("skip") {
                return None;
            }
            Some(
                src.match_indices(self.0)
                    .map(|(at, w)| Match {
                        start: at,
                        end: at + w.len(),
                        rule: "words",
                        line: src[..at].matches('\n').count() + 1,
                        column: at - src[..at].rfind('\n').map_or(0, |n| n + 1) + 1,
                    })
                    .collect(),
            )
        }
    }

    #[test]
    fn each_provider_completes_or_leaves_files_on_its_own() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir(root.join("sub")).unwrap();
        std::fs::write(root.join("a.txt"), "x y\nyy x\n").unwrap();
        std::fs::write(root.join("sub/b.txt"), "skip x\n").unwrap();
        std::fs::write(root.join("c.js"), "x\n").unwrap();
        let (x, y) = (Words("x"), Words("y"));
        let deadline = Instant::now() + std::time::Duration::from_secs(60);
        let both = analyse(root, Tool::Opengrep, &[&x, &y], 3, deadline);
        assert_eq!(both.len(), 2);
        let at = |c: &Complete| -> Vec<(String, usize, usize)> {
            c.iter()
                .flat_map(|(p, m)| {
                    m.iter()
                        .map(move |m| (p.display().to_string(), m.line, m.column))
                })
                .collect()
        };
        assert_eq!(
            at(&both[0]),
            [("a.txt".into(), 1, 1), ("a.txt".into(), 2, 4)]
        );
        assert_eq!(
            at(&both[1]),
            [
                ("a.txt".into(), 1, 3),
                ("a.txt".into(), 2, 1),
                ("a.txt".into(), 2, 2)
            ]
        );
        for c in &both {
            assert!(!c.contains_key(Path::new("sub/b.txt")) && !c.contains_key(Path::new("c.js")));
        }
        // No provider selects anything: nothing is read.
        assert!(analyse(root, Tool::Opengrep, &[], 3, deadline).is_empty());
    }
}
