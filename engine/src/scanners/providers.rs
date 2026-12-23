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
pub(crate) fn dependency_manifests(
    root: &Path,
    deadline: Instant,
) -> Result<(Vec<PathBuf>, bool), &'static str> {
    let mut dirs = vec![(root.to_owned(), false)];
    let mut files = Vec::new();
    let mut installed = false;
    let mut licensed = false;
    let mut share_osv = true;
    let mut remaining = 100_000usize;
    while let Some((dir, in_install)) = dirs.pop() {
        for entry in std::fs::read_dir(dir).map_err(|_| "unreadable")? {
            remaining = remaining.checked_sub(1).ok_or("limit")?;
            if Instant::now() >= deadline {
                return Err("limit");
            }
            let entry = entry.map_err(|_| "unreadable")?;
            let path = entry.path();
            let rel = path.strip_prefix(root).map_err(|_| "unreadable")?;
            let Some(name) = rel.file_name().and_then(|n| n.to_str()) else {
                return Err("unreadable");
            };
            let kind = entry.file_type().map_err(|_| "unreadable")?;
            if name.contains('\\') || name.chars().any(char::is_control) {
                return Err("unreadable");
            }
            if name.contains(".dist-info") {
                return Err("installed");
            }
            if kind.is_dir() {
                if name == ".git" {
                    if in_install {
                        return Err("installed");
                    }
                    continue;
                }
                if rel.components().count() > 64 {
                    return Err("limit");
                }
                if matches!(name, "site-packages" | "dist-packages") {
                    return Err("installed");
                }
                // Trivy skips these at the root; OSV-Scanner doesn't.
                if matches!(name, "proc" | "sys" | "dev") && rel == Path::new(name) {
                    share_osv = false;
                    continue;
                }
                let inside = in_install || matches!(name, "node_modules" | "vendor");
                installed |= inside;
                dirs.push((path, inside));
                continue;
            }
            // Neither reference tool follows a link or reads a special file.
            if !kind.is_file() {
                continue;
            }
            if in_install {
                // Trivy ignores these there, or reads them only for their licences.
                if matches!(
                    name,
                    "package.json"
                        | "package-lock.json"
                        | "pnpm-lock.yaml"
                        | "yarn.lock"
                        | "bun.lock"
                        | "composer.json"
                        | "composer.lock"
                ) {
                    return Err("installed");
                }
                let lower = name.to_ascii_lowercase();
                licensed |= [
                    "licens", "licenc", "unlicens", "unlicenc", "copying", "readme", "notice",
                ]
                .iter()
                .any(|prefix| lower.starts_with(prefix));
            }
            if matches!(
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
                    | "buildscript-gradle.lockfile"
                    | "pom.xml"
                    | "packages.lock.json"
                    | "packages.config"
                    | "Directory.Packages.props"
                    | "Cargo.toml"
                    | "Cargo.lock"
                    | "Package.resolved"
                    | "mix.lock"
                    | "Podfile.lock"
                    | "go.mod"
                    | "go.sum"
                    | "package-lock.json"
                    | "bun.lock"
                    | "pnpm-lock.yaml"
                    | "yarn.lock"
                    | "package.json"
            ) || super::osv::project(name)
            {
                if files.len() == 512 {
                    return Err("limit");
                }
                files.push(rel.to_owned());
            } else if read_by_reference(rel.to_str().ok_or("unreadable")?) {
                return Err("unsupported_file");
            } else if read_by_osv(name) {
                share_osv = false;
            }
        }
    }
    files.sort_unstable_by(|a, b| a.as_os_str().cmp(b.as_os_str()));
    let yarn = files.iter().any(|file| file.ends_with("yarn.lock"));
    // Go can classify a vendored README as a licence; Yarn also inspects installed licence files.
    if licensed && (yarn || files.iter().any(|file| file.ends_with("go.mod"))) {
        return Err("installed");
    }
    share_osv &= !installed;
    for file in &files {
        let has = |name: &str| {
            let path = file.with_file_name(name);
            files
                .binary_search_by(|p| p.as_os_str().cmp(path.as_os_str()))
                .is_ok()
        };
        let paired = match file.file_name().and_then(|n| n.to_str()) {
            Some(name) if super::osv::project(name) => {
                has("packages.lock.json") || has("packages.config")
            }
            Some("pubspec.yaml") => has("pubspec.lock"),
            Some("Gemfile") => has("Gemfile.lock"),
            Some("go.sum") => has("go.mod"),
            Some("composer.json") => has("composer.lock"),
            Some("pyproject.toml") => has("poetry.lock") || has("uv.lock"),
            Some("package.json") => {
                has("package-lock.json") || has("pnpm-lock.yaml") || has("yarn.lock")
            }
            _ => true,
        };
        if !paired {
            // Trivy reads other `package.json` files only for Yarn workspaces, which the reader rejects.
            if read_by_reference(file.to_str().ok_or("unreadable")?) {
                return Err("unpaired_manifest");
            }
            share_osv = false;
        }
        let conflict = match file.file_name().and_then(|n| n.to_str()) {
            Some("bun.lock") => {
                has("package-lock.json") || has("pnpm-lock.yaml") || has("yarn.lock")
            }
            Some("poetry.lock") => has("uv.lock"),
            Some("package-lock.json") => has("pnpm-lock.yaml") || has("yarn.lock"),
            Some("pnpm-lock.yaml") => has("yarn.lock"),
            _ => false,
        };
        if conflict {
            return Err("conflicting_locks");
        }
    }
    Ok((files, share_osv))
}

/// Whether `trivy fs --scanners vuln,license` reads a file that the native readers don't. A
/// superset of the pinned analyzers' `Required` checks. It also covers names that only OSV-Scanner
/// extracts and that nothing has compared separately. Executables are irrelevant because both
/// disable binary analysis here.
fn read_by_reference(rel: &str) -> bool {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    let lower = name.to_ascii_lowercase();
    let mut parts = rel.split('/');
    // OS package databases and release files, matched by exact paths from the scan root.
    matches!(parts.next(), Some("etc" | "usr" | "var" | "root"))
        || rel.starts_with("lib/apk/")
        || rel.split('/').next().is_some_and(|d| d.ends_with("-bottlerocket-linux-gnu"))
        // Yarn Berry caches and unplugged packages supply licences.
        || rel.split('/').any(|d| d == ".yarn")
        || name.starts_with(".pnp.")
        || rel.split('/').any(|d| d.ends_with(".egg-info"))
        || matches!(
            name,
            "conan.lock"
                | "Manifest.toml"
                | "Project.toml"
                | "Pipfile.lock"
                | "pdm.lock"
                | "environment.yml"
                | "environment.yaml"
                | "build.sbt.lock"
                | "package_config.json"
                | "METADATA"
                | "PKG-INFO"
        )
        || matches!(lower.as_str(), "bom.json" | "bom.xml")
        || [
            "gradle.lockfile",
            ".deps.json",
            "packages.props",
            ".pom",
            ".egg",
            ".rpm",
            ".cdx.json",
            ".cdx.xml",
            ".spdx",
        ]
        .iter()
        .any(|suffix| lower.ends_with(suffix))
        || lower.contains(".spdx.")
        || (lower.starts_with("pylock.") && lower.ends_with(".toml"))
}

/// Files OSV-Scanner extracts that no pinned Trivy analyzer requires. They leave Trivy's inventory
/// unchanged, but OSV must extract the tree itself.
fn read_by_osv(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        name,
        "npm-shrinkwrap.json"
            | "renv.lock"
            | "gems.locked"
            | "Directory.Build.props"
            | "cabal.project.freeze"
            | "stack.yaml.lock"
            | "osv-scanner-custom.json"
            | "verification-metadata.xml"
    ) || (lower.ends_with(".txt") && lower.contains("requirements"))
        || [".csproj", ".vbproj", ".fsproj"]
            .iter()
            .any(|s| lower.ends_with(s))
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
    /// The largest file the provider reads.
    fn max_bytes(&self) -> u64 {
        self.tool().max_bytes()
    }
    /// Whether the provider answers for a file, by its path relative to the scanned root.
    fn selects(&self, path: &Path) -> bool;
    /// All matches in a file, or `None` for incomplete analysis. Only some providers allow fallback.
    fn analyse(&self, path: &Path, src: &[u8], deadline: Instant) -> Option<Vec<Match>>;
}

const LANGUAGES: &[&dyn Provider] = &[
    &crate::scanners::opengrep::rust::Rust(None),
    &crate::scanners::opengrep::csharp::CSharp,
];

pub fn providers(tool: Tool) -> impl Iterator<Item = &'static dyn Provider> {
    let formats = crate::scanners::opengrep::formats::PROVIDERS.iter();
    LANGUAGES
        .iter()
        .copied()
        .chain(formats.map(|f| f as &dyn Provider))
        .filter(move |p| p.tool() == tool)
}

/// The files a provider analysed completely, relative to the root, and their matches.
pub type Complete = BTreeMap<PathBuf, Vec<Match>>;

const MAX_FILES: usize = 200_000;
pub(crate) const STACK: usize = 64 << 20;

/// Runs providers of one tool over the files under `root` that the tool would scan, reading each
/// file once. Returns one map per provider, in order. Missing files are unresolved, including
/// every file when the walk fails or exceeds its limit.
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
                    let selected = providers.iter().filter(|p| p.selects(rel));
                    let limit = selected.map(|p| p.max_bytes()).max().unwrap_or(0);
                    let Some(src) = sources.read(&root.join(rel), limit) else {
                        continue;
                    };
                    for (provider, out) in providers.iter().zip(&results) {
                        if provider.selects(rel)
                            && src.len() as u64 <= provider.max_bytes()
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
        let selects = |file| providers.iter().position(|p| p.selects(Path::new(file)));
        let complete = &results[selects("app.js").unwrap()];
        let python = &results[selects("app.py").unwrap()];
        let files: Vec<_> = complete.keys().filter_map(|p| p.to_str()).collect();
        assert_eq!(files, ["app.js", "broken.ts", "empty.ts"]);
        assert_eq!(
            complete[Path::new("broken.ts")][0].rule,
            "node-reflected-xss"
        );
        let files: Vec<_> = python.keys().filter_map(|p| p.to_str()).collect();
        assert_eq!(files, ["app.py", "db.py"]);
        assert_eq!(complete[Path::new("app.js")][0].rule, "node-reflected-xss");
    }

    #[test]
    fn javascript_reads_damaged_files_but_not_oversized_ones() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let big = format!("// {}\n", "x".repeat(Tool::Opengrep.max_bytes() as usize));
        std::fs::write(root.join("big.js"), big).unwrap();
        std::fs::write(root.join("latin1.js"), b"const s = '\xe9'; req.query;\n").unwrap();
        std::fs::write(root.join("ok.js"), "const s = 1;\n").unwrap();
        let providers: Vec<_> = providers(Tool::Opengrep).collect();
        let deadline = Instant::now() + std::time::Duration::from_secs(60);
        let results = analyse(root, Tool::Opengrep, &providers, 1, deadline);
        let js = providers
            .iter()
            .position(|p| p.selects(Path::new("ok.js")))
            .unwrap();
        assert_eq!(
            results[js].keys().collect::<Vec<_>>(),
            [Path::new("latin1.js"), Path::new("ok.js")]
        );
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
