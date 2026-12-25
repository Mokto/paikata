//! Selects the files to analyse the way Opengrep 2.1 does with `--no-git-ignore`: by extension, by the
//! shebang of an extensionless executable, and by `.semgrepignore`. Links are never followed.
use crate::{
    Reason,
    scanners::providers::{Provider, Tool, providers},
};
use std::{
    collections::BTreeMap,
    fs::DirEntry,
    io::{ErrorKind, Read},
    os::unix::{ffi::OsStrExt, fs::PermissionsExt},
    path::{Path, PathBuf},
    rc::Rc,
    time::Instant,
};

pub(super) const MAX_FILES: usize = 1_000_000;
const MAX_IGNORE_BYTES: u64 = 1 << 20;
const IGNORE: &str = ".semgrepignore";

/// Directories left out at any depth unless the root has an ignore file.
const DIRECTORIES: &[&str] = &[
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
];

#[derive(Default)]
pub(crate) struct Files {
    /// Selected files, relative to the root, in order.
    pub(crate) paths: Vec<PathBuf>,
    /// Extensionless executables among them, and the extension of the language they run.
    pub(crate) scripts: BTreeMap<PathBuf, &'static str>,
    /// Files and directories that couldn't be read.
    pub(crate) gaps: Vec<(PathBuf, Reason)>,
    /// Set when some files can't be named or the walk stopped early.
    pub(crate) failure: Option<Reason>,
}

pub(crate) fn select(root: &Path, deadline: Instant) -> Files {
    let providers: Vec<_> = providers(Tool::Opengrep).collect();
    select_for(root, &providers, deadline)
}

pub(crate) fn select_for(root: &Path, providers: &[&dyn Provider], deadline: Instant) -> Files {
    let mut files = Files::default();
    let mut defaults = true;
    let mut pending = vec![(PathBuf::new(), None::<Rc<Level>>)];
    while let Some((dir, mut level)) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(root.join(&dir))
            .and_then(|entries| entries.collect::<Result<Vec<_>, _>>())
        else {
            files.gaps.push((dir, Reason::ExtractionFailed));
            continue;
        };
        if entries.iter().any(|e| e.file_name() == IGNORE) {
            match rules(root, &dir) {
                Ok(Some(rules)) => {
                    defaults &= !dir.as_os_str().is_empty();
                    let depth = dir.components().count();
                    level = Some(Rc::new(Level {
                        depth,
                        rules,
                        parent: level,
                    }));
                }
                Ok(None) => {}
                Err(reason) => files.gaps.push((dir.join(IGNORE), reason)),
            }
        }
        for entry in entries {
            if Instant::now() >= deadline {
                files.failure = Some(Reason::Timeout);
                files.paths.sort_unstable();
                return files;
            }
            let rel = dir.join(entry.file_name());
            let Ok(ty) = entry.file_type() else {
                files.gaps.push((rel, Reason::ExtractionFailed));
                continue;
            };
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !(ty.is_dir() || ty.is_file())
                || matches!(&*name, ".git" | ".pnp.cjs" | ".pnp.js" | ".pnp.loader.mjs")
                || defaults && ignored_by_default(&name, ty.is_dir())
                || level.as_ref().is_some_and(|l| l.ignores(&rel, ty.is_dir()))
            {
                continue;
            }
            if ty.is_dir() {
                pending.push((rel, level.clone()));
                continue;
            }
            // Providers match names as text; a lossy copy keeps the extension.
            let known = Path::new(&*name);
            let script = if providers.iter().any(|p| p.selects(known)) {
                None
            } else {
                match script(&entry, &name) {
                    Ok(None) => continue,
                    Ok(script) => script,
                    Err(reason) => {
                        files.gaps.push((rel, reason));
                        continue;
                    }
                }
            };
            if rel.to_str().is_none() {
                files.failure = Some(Reason::ExtractionFailed);
                continue;
            }
            if files.paths.len() == MAX_FILES {
                files.failure = Some(Reason::ResourceLimit);
                files.paths.sort_unstable();
                return files;
            }
            if let Some(ext) = script {
                files.scripts.insert(rel.clone(), ext);
            }
            files.paths.push(rel);
        }
    }
    files.paths.sort_unstable();
    files
}

fn ignored_by_default(name: &str, dir: bool) -> bool {
    matches!(name, ".svn" | ".hg" | "_darcs" | "CVS")
        || name.ends_with(".min.js")
        || name.ends_with("_test.go")
        || dir && DIRECTORIES.contains(&name)
}

/// The extension of the language that an extensionless executable runs.
fn script(entry: &DirEntry, name: &str) -> Result<Option<&'static str>, Reason> {
    if name.trim_start_matches('.').contains('.') {
        return Ok(None);
    }
    let read = || -> anyhow::Result<Vec<u8>> {
        let mut prefix = Vec::new();
        if entry.metadata()?.permissions().mode() & 0o111 != 0 {
            let file = crate::regular_file(&entry.path())?;
            file.take(4096).read_to_end(&mut prefix)?;
        }
        Ok(prefix)
    };
    let prefix = read().map_err(|_| Reason::ExtractionFailed)?;
    let line = prefix.split(|b| *b == b'\n').next().unwrap_or_default();
    Ok(
        interpreter(&String::from_utf8_lossy(line)).and_then(|program| {
            Some(match program {
                "sh" | "bash" | "dash" | "ksh" => "sh",
                "python" | "python2" | "python3" => "py",
                "php" => "php",
                "ruby" => "rb",
                "node" | "nodejs" => "js",
                "ts-node" => "ts",
                _ => return None,
            })
        }),
    )
}

/// The program that a script names in its first line.
fn interpreter(line: &str) -> Option<&str> {
    let mut words = line.strip_prefix("#!")?.split_whitespace();
    let program = words.next()?.rsplit('/').next()?;
    if program != "env" {
        return Some(program);
    }
    words.find_map(|word| {
        let word = word.strip_prefix("-S").unwrap_or(word);
        (!word.is_empty() && !word.starts_with('-')).then_some(word)
    })
}

/// The ignore rules of one directory, after those of its parents.
struct Level {
    depth: usize,
    rules: Vec<Rule>,
    parent: Option<Rc<Level>>,
}

impl Level {
    /// Whether the last matching rule, from the deepest ignore file up, leaves a path out.
    fn ignores(&self, rel: &Path, dir: bool) -> bool {
        let segments: Vec<_> = rel.iter().map(OsStrExt::as_bytes).collect();
        let mut level = Some(self);
        while let Some(l) = level {
            let path = &segments[l.depth..];
            if let Some(rule) = l.rules.iter().rev().find(|r| r.matches(path, dir)) {
                return !rule.negated;
            }
            level = l.parent.as_deref();
        }
        false
    }
}

/// The rules of a directory's ignore file, or `None` when it isn't a file. A link is read only inside the
/// root; one that leaves it has no rules, so nothing it names is left out.
fn rules(root: &Path, dir: &Path) -> Result<Option<Vec<Rule>>, Reason> {
    let dir = root.join(dir);
    let src = match read(root, &dir.join(IGNORE))? {
        Source::Text(src) => src,
        Source::Outside => return Ok(Some(Vec::new())),
        Source::Missing => return Ok(None),
    };
    let mut rules = Vec::new();
    for line in lines(&src) {
        let Some(directive) = line.trim_ascii_start().strip_prefix(b":") else {
            rules.extend(Rule::parse(line));
            continue;
        };
        // Included files can't include others.
        if let Some(path) = directive.strip_prefix(b"include")
            && let Ok(path) = std::str::from_utf8(path.trim_ascii())
            && let Source::Text(src) = read(root, &dir.join(path))?
        {
            let lines = lines(&src).filter(|l| !l.trim_ascii_start().starts_with(b":"));
            rules.extend(lines.filter_map(Rule::parse));
        }
    }
    Ok(Some(rules))
}

enum Source {
    Text(Vec<u8>),
    Missing,
    Outside,
}

fn read(root: &Path, path: &Path) -> Result<Source, Reason> {
    let failed = |_| Reason::ExtractionFailed;
    let path = match path.canonicalize() {
        Ok(path) => path,
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return Ok(Source::Missing);
        }
        Err(_) => return Err(Reason::ExtractionFailed),
    };
    if !path.starts_with(root.canonicalize().map_err(failed)?) {
        return Ok(Source::Outside);
    }
    if !path.is_file() {
        return Ok(Source::Missing);
    }
    let file = crate::regular_file(&path).map_err(|_| Reason::ExtractionFailed)?;
    let mut src = Vec::new();
    file.take(MAX_IGNORE_BYTES + 1)
        .read_to_end(&mut src)
        .map_err(failed)?;
    if src.len() as u64 > MAX_IGNORE_BYTES {
        return Err(Reason::ResourceLimit);
    }
    Ok(Source::Text(src))
}

fn lines(src: &[u8]) -> impl Iterator<Item = &[u8]> {
    let src = src.strip_prefix(b"\xef\xbb\xbf").unwrap_or(src);
    src.split(|b| *b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
}

/// One gitignore pattern, matched byte by byte.
struct Rule {
    negated: bool,
    dir_only: bool,
    segments: Vec<Segment>,
}

enum Segment {
    /// `**`: any number of directories.
    Any,
    Name(Vec<Token>),
}

enum Token {
    Star,
    Byte,
    Literal(u8),
    Class(bool, Vec<(u8, u8)>),
}

impl Rule {
    fn parse(line: &[u8]) -> Option<Self> {
        if line.starts_with(b"#") {
            return None;
        }
        let mut line = line;
        while let Some(rest) = line.strip_suffix(b" ")
            && !rest.ends_with(b"\\")
        {
            line = rest;
        }
        let rest = line.strip_prefix(b"!");
        let negated = rest.is_some();
        line = rest.unwrap_or(line);
        let dir = line.strip_suffix(b"/");
        let dir_only = dir.is_some();
        line = dir.unwrap_or(line);
        if line.is_empty() {
            return None;
        }
        let mut names = vec![Vec::new()];
        while let Some((&byte, mut rest)) = line.split_first() {
            let token = match byte {
                b'/' => {
                    names.push(Vec::new());
                    line = rest;
                    continue;
                }
                b'*' => Token::Star,
                b'?' => Token::Byte,
                b'[' => class(&mut rest)?,
                b'\\' => {
                    let (&byte, after) = rest.split_first()?;
                    rest = after;
                    Token::Literal(byte)
                }
                _ => Token::Literal(byte),
            };
            names.last_mut()?.push(token);
            line = rest;
        }
        // A slash anywhere but at the end anchors a pattern to the ignore file's directory.
        let anchored = names.len() > 1;
        if anchored && names[0].is_empty() {
            names.remove(0);
        }
        let mut segments = Vec::new();
        if !anchored {
            segments.push(Segment::Any);
        }
        segments.extend(names.into_iter().map(|name| {
            if name.len() > 1 && name.iter().all(|t| matches!(t, Token::Star)) {
                Segment::Any
            } else {
                Segment::Name(name)
            }
        }));
        // `dir/**` is everything inside `dir`, not `dir` itself.
        if matches!(segments.last(), Some(Segment::Any)) {
            segments.push(Segment::Name(vec![Token::Star]));
        }
        Some(Self {
            negated,
            dir_only,
            segments,
        })
    }

    fn matches(&self, path: &[&[u8]], dir: bool) -> bool {
        (dir || !self.dir_only)
            && wildcard(
                &self.segments,
                path,
                |s| matches!(s, Segment::Any),
                |s, name| match s {
                    Segment::Any => false,
                    Segment::Name(tokens) => wildcard(
                        tokens,
                        name,
                        |t| matches!(t, Token::Star),
                        |t, byte| match t {
                            Token::Star => false,
                            Token::Byte => true,
                            Token::Literal(b) => b == byte,
                            Token::Class(negated, ranges) => {
                                ranges.iter().any(|(lo, hi)| (lo..=hi).contains(&byte)) != *negated
                            }
                        },
                    ),
                },
            )
    }
}

/// Matches a pattern whose `star` items stand for any run of items, in O(pattern × text).
fn wildcard<P, T>(
    pattern: &[P],
    text: &[T],
    star: impl Fn(&P) -> bool,
    matches: impl Fn(&P, &T) -> bool,
) -> bool {
    let (mut p, mut t, mut retry) = (0, 0, None);
    while t < text.len() {
        if pattern.get(p).is_some_and(&star) {
            p += 1;
            retry = Some((p, t));
        } else if pattern.get(p).is_some_and(|x| matches(x, &text[t])) {
            p += 1;
            t += 1;
        } else if let Some((after, from)) = &mut retry {
            *from += 1;
            (p, t) = (*after, *from);
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(star)
}

/// Parses the rest of a bracket expression. An invalid one makes its pattern match nothing.
fn class(rest: &mut &[u8]) -> Option<Token> {
    let mut next = || {
        let (&byte, after) = rest.split_first()?;
        *rest = after;
        Some((byte, after))
    };
    let (mut byte, mut after) = next()?;
    let negated = matches!(byte, b'!' | b'^');
    if negated {
        (byte, after) = next()?;
    }
    let mut ranges = Vec::new();
    loop {
        if byte == b'[' && matches!(after.first(), Some(b':' | b'=' | b'.')) {
            let end = after.windows(2).position(|w| w == b":]")?;
            ranges.extend(posix(after[..end].strip_prefix(b":")?)?);
            for _ in 0..end + 2 {
                next()?;
            }
        } else {
            if byte == b'\\' {
                (byte, after) = next()?;
            }
            let mut high = byte;
            if after.first() == Some(&b'-') && after.get(1).is_some_and(|b| *b != b']') {
                next()?;
                high = next()?.0;
                if high == b'\\' {
                    high = next()?.0;
                }
            }
            ranges.push((byte, high.max(byte)));
        }
        (byte, after) = next()?;
        if byte == b']' {
            return Some(Token::Class(negated, ranges));
        }
    }
}

fn posix(name: &[u8]) -> Option<&'static [(u8, u8)]> {
    Some(match name {
        b"alpha" => &[(b'a', b'z'), (b'A', b'Z')],
        b"digit" => &[(b'0', b'9')],
        b"alnum" => &[(b'a', b'z'), (b'A', b'Z'), (b'0', b'9')],
        b"upper" => &[(b'A', b'Z')],
        b"lower" => &[(b'a', b'z')],
        b"space" => &[(b'\t', b'\r'), (b' ', b' ')],
        b"blank" => &[(b'\t', b'\t'), (b' ', b' ')],
        b"punct" => &[(b'!', b'/'), (b':', b'@'), (b'[', b'`'), (b'{', b'~')],
        b"xdigit" => &[(b'0', b'9'), (b'a', b'f'), (b'A', b'F')],
        _ => return None,
    })
}

#[cfg(test)]
mod tests;
