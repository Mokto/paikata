use crate::{Context, scanners::providers::Sources, tool};
use std::{ffi::c_void, ptr::null_mut};
type Raw = *mut c_void;
unsafe extern "C" {
    fn hs_deserialize_database(data: *const u8, len: usize, db: *mut Raw) -> i32;
    fn hs_alloc_scratch(db: Raw, scratch: *mut Raw) -> i32;
    fn hs_free_database(db: Raw) -> i32;
    fn hs_free_scratch(scratch: Raw) -> i32;
    fn hs_scan(
        db: Raw,
        data: *const u8,
        size: u32,
        flags: u32,
        scratch: Raw,
        hit: extern "C" fn(u32, u64, u64, u32, Raw) -> i32,
        ctx: Raw,
    ) -> i32;
}
struct Hit(usize, usize);
impl Hit {
    fn end(&self) -> usize {
        self.1
    }
}
struct Scan {
    db: Raw,
    scratch: Raw,
    hits: Vec<Hit>,
}
impl Drop for Scan {
    fn drop(&mut self) {
        unsafe {
            hs_free_scratch(self.scratch);
            hs_free_database(self.db);
        }
    }
}
impl Scan {
    fn new() -> Option<Self> {
        let mut this = Self {
            db: null_mut(),
            scratch: null_mut(),
            hits: Vec::with_capacity(256),
        };
        let src = include_bytes!("../../../../keywords.hs");
        unsafe {
            if hs_deserialize_database(src.as_ptr(), src.len(), &mut this.db) != 0
                || hs_alloc_scratch(this.db, &mut this.scratch) != 0
            {
                return None;
            }
        }
        Some(this)
    }
    fn hits(&mut self, src: &[u8]) -> Option<&[Hit]> {
        extern "C" fn hit(id: u32, _: u64, end: u64, _: u32, ctx: Raw) -> i32 {
            let ctx = unsafe { &mut *ctx.cast::<Vec<Hit>>() };
            if ctx.len() >= 16385 {
                return 1;
            }
            ctx.push(Hit(id as usize, end as usize));
            0
        }
        self.hits.clear();
        let rc = unsafe {
            hs_scan(
                self.db,
                src.as_ptr(),
                src.len() as u32,
                0,
                self.scratch,
                hit,
                std::ptr::from_mut(&mut self.hits).cast(),
            )
        };
        (rc == 0).then_some(&self.hits)
    }
}

use regex::bytes::{Regex, RegexBuilder};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::OnceLock,
    time::{Duration, Instant},
};

const RULES: usize = 217;
const MAX_BYTES: u64 = 1_000_000;

#[derive(serde::Deserialize)]
struct Rule {
    id: String,
    #[serde(default)]
    keywords: Vec<String>,
    #[serde(default)]
    regex: String,
    #[serde(skip)]
    compiled: OnceLock<Option<Regex>>,
    #[serde(skip)]
    window: bool,
    #[serde(default)]
    allowlists: Vec<Allow>,
}
#[derive(serde::Deserialize)]
struct Allow {
    #[serde(default)]
    stopwords: Vec<String>,
}

#[derive(serde::Deserialize)]
struct Config {
    rules: Vec<Rule>,
    allowlist: Option<Allow>,
}

struct Matcher {
    rules: Vec<Rule>,
    ids: Vec<usize>,
    widths: Vec<usize>,
    yaml: Regex,
    generic: usize,
    stops: Vec<String>,
    exact: Regex,
}

fn compile(pattern: &str) -> Option<Regex> {
    RegexBuilder::new(pattern).unicode(false).build().ok()
}

impl Rule {
    fn candidate(&self, src: &[u8]) -> bool {
        self.compiled
            .get_or_init(|| compile(&self.regex.replace(r"[\w.-]{0,50}?", "")))
            .as_ref()
            .is_none_or(|re| re.is_match(src))
    }
}

fn assignment(tail: &[u8]) -> bool {
    for (n, &b) in tail.iter().take(24).enumerate() {
        match b {
            b'=' | b'>' | b':' | b'|' | b'?' | b',' => return tail.len() > n + 10,
            b'a'..=b'z'
            | b'A'..=b'Z'
            | b'0'..=b'9'
            | b'_'
            | b'.'
            | b'-'
            | b'\''
            | b'"'
            | b' '
            | b'\t'
            | b'\r'
            | b'\n'
            | 12 => {}
            _ => return false,
        }
    }
    false
}

impl Matcher {
    fn load() -> Option<Self> {
        let data = include_bytes!("../../../../default.json");
        let local = include_str!("../../../../gitleaks.toml");
        if format!("{:x}", Sha256::digest(data))
            != "7fa9399f425b8f56543f0dd147151a62b4cf8af23a005ace24dcbaaeb89e7cf6"
            || format!("{:x}", Sha256::digest(local))
                != "6a7dbc27aaf8f715639bc13724fb70fdbcd6820933045fed549af8026b4240f2"
        {
            return None;
        }
        let Config {
            mut rules,
            allowlist,
        } = serde_json::from_slice(data).ok()?;
        let local: Config = toml::from_str(local).ok()?;
        let yaml = compile(&local.rules.first()?.regex)?;
        if rules.len() != RULES {
            return None;
        }
        // With the pinned policy these matches end within 256 bytes of a mandatory literal.
        for r in &mut rules {
            r.window = match r.id.as_str() {
                "atlassian-api-token"
                | "authress-service-client-access-key"
                | "aws-access-token"
                | "vault-service-token"
                | "twilio-api-key"
                | "linkedin-client-id"
                | "linkedin-client-secret" => true,
                "yandex-access-token" => false,
                _ => {
                    r.keywords.len() == 1
                        && r.regex.starts_with(&format!(
                            r"(?i)[\w.-]{{0,50}}?(?:{})(?:[ \t\w.-]",
                            r.keywords[0]
                        ))
                }
            };
        }
        let mut ids = Vec::new();
        let mut keys = Vec::new();
        for (i, r) in rules.iter().enumerate() {
            if r.keywords.is_empty() && r.id != "pkcs12-file" {
                return None;
            }
            for k in &r.keywords {
                keys.push(k);
                ids.push(i);
            }
        }
        if keys.len() != 285 {
            return None;
        }
        let widths = keys.into_iter().map(|k| k.len()).collect();
        let generic = rules.iter().position(|r| r.id == "generic-api-key")?;
        let stops = rules[generic]
            .allowlists
            .iter()
            .chain(allowlist.iter())
            .flat_map(|a| &a.stopwords)
            .map(|w| w.to_ascii_lowercase())
            .collect();
        let exact = compile(&format!(
            r"(?i)\A(?:[ \t\w.-]{}",
            rules[generic].regex.split_once(r"(?:[ \t\w.-]")?.1
        ))?;
        Some(Self {
            rules,
            ids,
            widths,
            yaml,
            generic,
            stops,
            exact,
        })
    }

    fn generic_candidate(&self, tail: &[u8]) -> bool {
        if !assignment(tail) {
            return false;
        }
        let Some(c) = self.exact.captures(tail) else {
            return false;
        };
        let value = &c[1];
        if value
            .iter()
            .all(|c| c.is_ascii_alphabetic() || matches!(c, b'.' | b'-' | b'_'))
        {
            return false;
        }
        if value.len() > 256 {
            return true;
        }
        let mut freq = [0u16; 128];
        for &b in value {
            freq[b as usize] += 1;
        }
        let entropy = freq
            .into_iter()
            .filter(|n| *n != 0)
            .map(|n| {
                let p = f64::from(n) / value.len() as f64;
                -p * p.log2()
            })
            .sum::<f64>();
        if entropy < 3.499999 {
            return false;
        }
        let lower = std::str::from_utf8(value).unwrap().to_ascii_lowercase();
        !self.stops.iter().any(|w| lower.contains(w))
    }

    fn candidate(&self, vs: &mut Scan, path: &Path, mut src: &[u8]) -> bool {
        let (blocks, tail) = src.as_chunks::<32>();
        let special = blocks.iter().any(|v| {
            v.iter()
                .fold(0u8, |mask, &b| mask | (b & 128) | u8::from(b == 11))
                != 0
        });
        if (special || tail.iter().any(|b| *b == 11 || *b >= 128))
            && (src.contains(&11) || std::str::from_utf8(src).is_err())
        {
            return true;
        }
        let mut buffered = 0;
        while !src.is_empty() {
            let n = if buffered == 0 {
                src.len().min(100_000)
            } else {
                buffered
            };
            let mut end = n;
            let ws = |b: &u8| matches!(b, b' ' | b'\t' | b'\r' | b'\n');
            let blank = src[..n]
                .iter()
                .rev()
                .take_while(|b| ws(b))
                .filter(|&&b| b == b'\n')
                .take(2)
                .count()
                >= 2;
            if !blank {
                let mut lines = usize::from(src[n - 1] == b'\n');
                while end < src.len() && end - n < 25_000 && lines < 2 {
                    if src[end] == b'\n' {
                        lines += 1
                    } else if !ws(&src[end]) {
                        lines = 0
                    }
                    end += 1;
                }
            }
            if self.fragment(vs, path, &src[..end]) {
                return true;
            }
            buffered = ((end - n).next_multiple_of(4096) + n).min(src.len()) - end;
            src = &src[end..];
        }
        false
    }

    fn fragment(&self, vs: &mut Scan, path: &Path, src: &[u8]) -> bool {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            return true;
        };
        let ext = name.rsplit_once('.').map_or("", |(_, s)| s);
        if ext.eq_ignore_ascii_case("p12") || ext.eq_ignore_ascii_case("pfx") {
            return true;
        }
        let yaml = ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml");
        if yaml && self.yaml.is_match(src) {
            return true;
        }
        let mut seen = [false; RULES];
        let mut budget = 32;
        let Some(hits) = vs.hits(src) else {
            return true;
        };
        for m in hits {
            let Some(&i) = self.ids.get(m.0) else {
                return true;
            };
            let Some(start) = m.end().checked_sub(self.widths[m.0]) else {
                return true;
            };
            if m.end() > src.len() {
                return true;
            }
            if i == self.generic {
                if self.generic_candidate(&src[m.end()..]) {
                    return true;
                }
            } else if !seen[i] {
                match self.rules[i].id.as_str() {
                    "vault-service-token"
                        if src[start] != b's' && !src[start..].starts_with(b"hvs.")
                            || start > 0
                                && (src[start - 1].is_ascii_alphanumeric()
                                    || src[start - 1] == b'_') =>
                    {
                        continue;
                    }
                    "twilio-api-key" if &src[start..m.end()] != b"SK" => continue,
                    "jwt"
                        if start == 0
                            || src[start - 1] != b'.'
                            || &src[start..m.end()] != b"ey" =>
                    {
                        continue;
                    }
                    "aws-access-token"
                        if !src.get(start..start + 20).is_some_and(|s| {
                            s.iter()
                                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                        }) =>
                    {
                        continue;
                    }
                    _ => {}
                }
                let rule = &self.rules[i];
                if rule.window && budget > 0 {
                    budget -= 1;
                    if rule.candidate(&src[start.saturating_sub(1)..src.len().min(m.end() + 256)]) {
                        return true;
                    }
                    continue;
                }
                seen[i] = true;
                if match rule.id.as_str() {
                    "kubernetes-secret-yaml" => yaml && (!src.is_ascii() || rule.candidate(src)),
                    "freemius-secret-key" => ext.eq_ignore_ascii_case("php"),
                    "hashicorp-tf-password"
                        if !ext.eq_ignore_ascii_case("tf") && !ext.eq_ignore_ascii_case("hcl") =>
                    {
                        false
                    }
                    _ => rule.candidate(src),
                } {
                    return true;
                }
            }
        }
        false
    }
}

fn targets(root: &Path, end: Instant) -> Option<Vec<PathBuf>> {
    let mut pending = vec![root.to_owned()];
    let mut files = Vec::new();
    let mut first = 0;
    let mut entries = 0;
    let mut remaining = 16usize << 20;
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(dir).ok()? {
            entries += 1;
            if entries > 200_000 || Instant::now() >= end {
                return None;
            }
            let entry = entry.ok()?;
            let ty = entry.file_type().ok()?;
            if ty.is_symlink() {
                continue;
            }
            let path = entry.path();
            remaining = remaining.checked_sub(path.as_os_str().len() + 1)?;
            if ty.is_dir() {
                if !matches!(entry.file_name().to_str(), Some(".git" | "node_modules")) {
                    pending.push(path);
                }
            } else if !ty.is_file() {
                return None;
            } else if !matches!(
                entry.file_name().to_str(),
                Some(
                    "package-lock.json"
                        | "yarn.lock"
                        | "pnpm-lock.yaml"
                        | "npm-shrinkwrap.json"
                        | "poetry.lock"
                        | "Pipfile.lock"
                )
            ) {
                if path.extension().and_then(|e| e.to_str()).is_some_and(|s| {
                    matches!(
                        s.to_ascii_lowercase().as_str(),
                        "png"
                            | "jpg"
                            | "jpeg"
                            | "bmp"
                            | "gif"
                            | "svg"
                            | "woff"
                            | "woff2"
                            | "pdf"
                            | "ttf"
                            | "docx"
                            | "bin"
                            | "exe"
                            | "otf"
                    )
                }) {
                    continue;
                }
                let priority = matches!(
                    path.extension().and_then(|e| e.to_str()),
                    Some("yaml" | "yml" | "p12" | "pfx" | "pem" | "zip" | "wasm")
                ) || path
                    .file_name()
                    .and_then(|p| p.to_str())
                    .is_some_and(|s| s.starts_with(".env"));
                files.push(path);
                if priority {
                    let n = files.len();
                    files.swap(first, n - 1);
                    first += 1;
                }
            }
        }
    }
    Some(files)
}

pub(super) fn screen(
    ctx: &Context,
    sources: &Sources,
    send: impl Fn(&Path) -> Option<()> + Sync,
) -> Option<()> {
    let end = Instant::now() + Duration::from_secs(ctx.cli.timeout);
    let matcher = Matcher::load()?;
    let paths = targets(Path::new(&ctx.input), end)?;
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    let consumed = AtomicUsize::new(0);
    let next = AtomicUsize::new(0);
    let scan = || {
        let mut vs = Scan::new()?;
        let mut buf = Vec::new();
        while let Some(path) = paths.get(next.fetch_add(1, Relaxed)) {
            if Instant::now() >= end {
                return None;
            }
            let mut shared = None;
            let src = sources.tree(path, MAX_BYTES, &mut buf, &mut shared);
            let len = src.as_ref().map_or(MAX_BYTES as usize + 1, |b| b.len());
            if consumed.fetch_add(len, Relaxed) + len > 128 << 20 {
                return None;
            }
            if src.is_none_or(|b| matcher.candidate(&mut vs, path, b)) {
                send(path)?;
            }
        }
        Some(())
    };
    if paths.len() < 256 || tool::parallelism() < 2 {
        return scan();
    }
    std::thread::scope(|s| {
        let first = std::thread::Builder::new().spawn_scoped(s, scan).ok()?;
        scan()?;
        first.join().ok()?
    })
}

#[test]
fn keyword_database_reports_overlapping_ids_and_falls_back_on_overflow() {
    let mut scan = Scan::new().unwrap();
    let config: Config =
        serde_json::from_slice(include_bytes!("../../../../default.json")).unwrap();
    let keys: Vec<_> = config
        .rules
        .into_iter()
        .flat_map(|r| r.keywords)
        .map(|key| match key.as_str() {
            "ey" => (".ey".to_owned(), true),
            "sk" | "akia" | "a3t" | "asia" | "abia" | "acca" => (key.to_ascii_uppercase(), true),
            "s." | "hvs." => (key, true),
            _ => (key, false),
        })
        .chain(["İ", "K", "ſ"].map(|s| (s.to_owned(), true)))
        .collect();
    assert_eq!(keys.len(), 288);
    let mut data = String::new();
    for (i, (key, _)) in keys.iter().enumerate() {
        data.push_str(&" ".repeat(i % 23));
        data.push_str(key);
        data.push_str(&key.to_ascii_uppercase());
        data.push_str(&key.to_ascii_lowercase());
        for start in 0..96 {
            let mut probe = vec![b' '; start];
            probe.extend_from_slice(key.as_bytes());
            probe.extend_from_slice(&[b' '; 100]);
            assert!(
                scan.hits(&probe)
                    .unwrap()
                    .iter()
                    .any(|h| h.0 == i && h.1 == start + key.len()),
                "index {i} alignment {start}"
            );
        }
    }
    let mut expected = Vec::new();
    let data = data.as_bytes();
    for (i, (key, exact)) in keys.iter().enumerate() {
        for (start, w) in data.windows(key.len()).enumerate() {
            if w == key.as_bytes() || (!exact && w.eq_ignore_ascii_case(key.as_bytes())) {
                expected.push((i, start + w.len()))
            }
        }
    }
    let mut got: Vec<_> = scan
        .hits(data)
        .unwrap()
        .iter()
        .map(|h| (h.0, h.1))
        .collect();
    got.sort_unstable();
    assert_eq!(got, expected);
    let dense = b"apikey".repeat(9000);
    assert!(scan.hits(&dense).is_none());
    assert!(
        Matcher::load()
            .unwrap()
            .candidate(&mut scan, Path::new("a.txt"), &dense)
    );
    assert!(scan.hits(b"empty").unwrap().is_empty());
}

#[test]
fn bounded_windows_keep_later_candidates_and_uncertain_inputs() {
    let mut scan = Scan::new().unwrap();
    let matcher = Matcher::load().unwrap();
    let mut candidate = |s: &[u8]| matcher.candidate(&mut scan, Path::new("a.txt"), s);
    for pad in [0, 1, 7, 31, 32, 63, 64, 127, 255, 256, 257, 4096] {
        for mark in [
            b"\x0b".as_slice(),
            b"\xff",
            "İ".as_bytes(),
            "K".as_bytes(),
            "ſ".as_bytes(),
        ] {
            let mut src = vec![b'a'; pad];
            src.extend_from_slice(mark);
            assert!(candidate(&src));
            src.extend_from_slice(&[b' '; 128]);
            assert!(candidate(&src));
        }
    }
    assert!(!candidate(b"asana: too short"));
    for n in [0, 1, 31, 32, 33, 64] {
        let mut src = b"asana: none\n".repeat(n);
        src.extend_from_slice(&[b' '; 300]);
        src.extend_from_slice(b"asana");
        src.extend_from_slice(&[b'a'; 20]);
        src.extend_from_slice(b"\t\t\t:::= ");
        src.extend_from_slice(&[b'1'; 16]);
        assert!(candidate(&src));
    }
    assert!(matcher.rules.iter().filter(|r| r.window).count() > 60);
    assert!(
        matcher
            .rules
            .iter()
            .filter(|r| matches!(
                r.id.as_str(),
                "generic-api-key" | "jwt" | "yandex-access-token" | "curl-auth-header"
            ))
            .all(|r| !r.window)
    );
    let mut buf = Vec::new();
    let mut shared = None;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("text.txt");
    let sources = Sources::default();
    let other = sources.clone();
    std::fs::write(&path, vec![b'a'; 512]).unwrap();
    assert_eq!(
        sources
            .tree(&path, 512, &mut buf, &mut shared)
            .unwrap()
            .len(),
        512
    );
    assert!(shared.is_none());
    let ptr = buf.as_ptr();
    assert!(other.tree(&path, 511, &mut buf, &mut shared).is_none());
    std::fs::write(&path, b"x").unwrap();
    assert_eq!(
        sources.tree(&path, 512, &mut buf, &mut shared).unwrap(),
        b"x"
    );
    assert_eq!(ptr, buf.as_ptr());
}
