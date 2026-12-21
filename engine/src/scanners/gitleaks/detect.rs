//! Gitleaks 8.28.0 detection (MIT, see LICENSE) with its default decode and archive depths of 0.
//! Policy order, chunk boundaries and line numbers match upstream, including its quirks.
use crate::Reason;
use aho_corasick::AhoCorasick;
use anyhow::{Context as _, Result, ensure};
use regex::bytes::{Regex, RegexBuilder};
use serde::Deserialize;
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashSet},
    io::{BufRead, Read},
    path::Path,
    sync::{LazyLock, Mutex, OnceLock},
    time::Instant,
};

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Row {
    pub line: u64,
    pub file: String,
    pub rule: &'static str,
    pub commit: String,
}

#[derive(Deserialize)]
struct Policy {
    rules: Vec<Rule>,
    allowlist: Option<Allowlist>,
}

#[derive(Deserialize)]
#[serde(default, rename_all = "camelCase")]
#[derive(Default)]
struct Rule {
    id: String,
    regex: String,
    path: String,
    entropy: f64,
    secret_group: usize,
    keywords: Vec<String>,
    allowlists: Vec<Allowlist>,
    #[serde(skip)]
    compiled: OnceLock<Regex>,
    #[serde(skip)]
    path_pattern: OnceLock<Regex>,
    #[serde(skip)]
    literals: Vec<usize>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct Allowlist {
    condition: String,
    regex_target: String,
    regexes: Vec<String>,
    paths: Vec<String>,
    stopwords: Vec<String>,
    #[serde(skip)]
    regex: OnceLock<Regex>,
    #[serde(skip)]
    path: OnceLock<Regex>,
    #[serde(skip)]
    words: OnceLock<AhoCorasick>,
}

pub(super) struct Detector {
    rules: Vec<Rule>,
    global: Allowlist,
    keywords: AhoCorasick,
    count: usize,
}

pub(super) static DETECTOR: LazyLock<Detector> = LazyLock::new(Detector::load);

/// RE2 syntax and its ASCII Perl classes in the `regex` crate's Unicode mode.
fn translate(pattern: &str) -> String {
    const SPACE: &str = r"\t\n\f\r ";
    const WORD: &str = "0-9A-Za-z_";
    let mut out = String::with_capacity(pattern.len() * 2);
    let mut class = false;
    let mut rest = pattern;
    while let Some(c) = rest.chars().next() {
        rest = &rest[c.len_utf8()..];
        match c {
            '\\' => {
                let e = rest.chars().next().unwrap_or('\\');
                rest = &rest[e.len_utf8().min(rest.len())..];
                match e {
                    's' | 'w' | 'd' => {
                        let set = match e {
                            's' => SPACE,
                            'w' => WORD,
                            _ => "0-9",
                        };
                        if class {
                            out.push_str(set);
                        } else {
                            out.extend(["[", set, "]"]);
                        }
                    }
                    'S' => out.extend(["[^", SPACE, "]"]),
                    'W' => out.extend(["[^", WORD, "]"]),
                    'D' => out.push_str("[^0-9]"),
                    'b' | 'B' if !class => out.push_str(&format!(r"(?-u:\{e})")),
                    _ => {
                        out.push('\\');
                        out.push(e);
                    }
                }
            }
            '[' if !class => {
                class = true;
                out.push('[');
                if let Some(r) = rest.strip_prefix('^') {
                    out.push('^');
                    rest = r;
                }
                if let Some(r) = rest.strip_prefix(']') {
                    out.push_str(r"\]");
                    rest = r;
                }
            }
            ']' if class => {
                class = false;
                out.push(']');
            }
            '[' | '&' | '~' if class => {
                out.push('\\');
                out.push(c);
            }
            '{' if !class && !repetition(rest) => out.push_str(r"\{"),
            c => out.push(c),
        }
    }
    out
}

fn repetition(rest: &str) -> bool {
    let Some((range, _)) = rest.split_once('}') else {
        return false;
    };
    let (min, max) = range.split_once(',').unwrap_or((range, ""));
    !min.is_empty() && min.bytes().chain(max.bytes()).all(|b| b.is_ascii_digit())
}

fn compile(pattern: &str) -> Regex {
    RegexBuilder::new(&translate(pattern))
        .size_limit(64 << 20)
        .build()
        .expect("pinned expression")
}

/// Upstream joins expressions unwrapped, so an inline flag also covers the ones after it.
fn any(patterns: &[String]) -> Regex {
    compile(&format!("(?:{})", patterns.join("|")))
}

/// Go's lowercasing maps only these two other characters to ASCII.
fn fold(text: &[u8]) -> Cow<'_, [u8]> {
    let kelvin = "\u{212a}".as_bytes();
    let dotted = "\u{130}".as_bytes();
    if memchr::memmem::find(text, kelvin).is_none() && memchr::memmem::find(text, dotted).is_none()
    {
        return Cow::Borrowed(text);
    }
    let mut out = Vec::with_capacity(text.len());
    let mut rest = text;
    while let Some(&b) = rest.first() {
        if let Some(r) = rest.strip_prefix(kelvin) {
            out.push(b'k');
            rest = r;
        } else if let Some(r) = rest.strip_prefix(dotted) {
            out.push(b'i');
            rest = r;
        } else {
            out.push(b);
            rest = &rest[1..];
        }
    }
    Cow::Owned(out)
}

fn literals<'a>(words: impl IntoIterator<Item = &'a String>) -> AhoCorasick {
    AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .build(words)
        .expect("pinned literals")
}

impl Allowlist {
    fn all(&self) -> bool {
        matches!(self.condition.to_ascii_uppercase().as_str(), "AND" | "&&")
    }
    fn path(&self, path: &[u8]) -> bool {
        !self.paths.is_empty()
            && !path.is_empty()
            && self.path.get_or_init(|| any(&self.paths)).is_match(path)
    }
    /// Skips a path before its content is read.
    fn skips(&self, path: &[u8]) -> bool {
        self.path(path) && !(self.all() && self.regexes.len() + self.stopwords.len() > 0)
    }
    fn allows(&self, path: &[u8], secret: &[u8], matched: &[u8], line: &[u8]) -> bool {
        let target = match self.regex_target.as_str() {
            "match" => matched,
            "line" => line,
            _ => secret,
        };
        let regex = || {
            !target.is_empty()
                && self
                    .regex
                    .get_or_init(|| any(&self.regexes))
                    .is_match(target)
        };
        let word = || {
            self.words
                .get_or_init(|| literals(&self.stopwords))
                .is_match(&*fold(secret))
        };
        if self.all() {
            (self.paths.is_empty() || self.path(path))
                && (self.regexes.is_empty() || regex())
                && (self.stopwords.is_empty() || word())
        } else {
            !self.regexes.is_empty() && regex() || !self.stopwords.is_empty() && word()
        }
    }
}

fn entropy(secret: &[u8]) -> f64 {
    let mut counts = BTreeMap::new();
    for c in String::from_utf8_lossy(secret).chars() {
        *counts.entry(c).or_insert(0u32) += 1;
    }
    let scale = 1.0 / secret.len() as f64;
    -counts
        .into_values()
        .map(|n| f64::from(n) * scale)
        .map(|p| p * p.log2())
        .sum::<f64>()
}

/// The line offset of a match and the text upstream calls its line.
fn locate(newlines: &[usize], raw: &[u8], start: usize, end: usize) -> (usize, usize, usize) {
    let whole = [raw.len()];
    let lines = if newlines.is_empty() {
        &whole
    } else {
        newlines
    };
    let before = |k: usize| if k == 0 { 0 } else { lines[k - 1] };
    let first = lines.partition_point(|&n| n <= start);
    let (line, from, to) = if first < lines.len() {
        let last = lines.partition_point(|&n| n < end);
        let closes = last < lines.len() && before(last) < end;
        (
            first,
            before(first),
            lines[if closes { last } else { first }],
        )
    } else {
        // Upstream leaves the start at 0 for a match after the last newline.
        let tail = raw[end..].iter().position(|b| matches!(b, b'\n' | b'\r'));
        (lines.len(), 0, tail.map_or(raw.len(), |n| end + n))
    };
    (line, from, to.max(end))
}

struct Hit<'a> {
    rule: &'static str,
    line: u64,
    secret: &'a [u8],
}

impl Detector {
    fn load() -> Self {
        let mut policy: Policy =
            serde_json::from_str(include_str!("default.json")).expect("pinned policy");
        let local: Policy =
            toml::from_str(include_str!("../../../../gitleaks.toml")).expect("pinned policy");
        policy.rules.extend(local.rules);
        let mut words: Vec<String> = Vec::new();
        let mut ids = BTreeMap::new();
        for rule in &mut policy.rules {
            for key in &rule.keywords {
                let id = *ids.entry(key.to_ascii_lowercase()).or_insert_with(|| {
                    words.push(key.to_ascii_lowercase());
                    words.len() - 1
                });
                rule.literals.push(id);
            }
        }
        Self {
            keywords: literals(&words),
            count: words.len(),
            rules: policy.rules,
            global: policy.allowlist.unwrap_or_default(),
        }
    }

    fn fragment(
        &'static self,
        path: &[u8],
        commit: &str,
        raw: &[u8],
        start: u64,
        end: Instant,
        out: &mut Vec<Row>,
    ) -> Result<()> {
        if self.global.skips(path) {
            return Ok(());
        }
        let mut found = vec![false; self.count];
        let mut left = self.count;
        for m in self.keywords.find_overlapping_iter(&*fold(raw)) {
            let seen = &mut found[m.pattern().as_usize()];
            left -= usize::from(!*seen);
            *seen = true;
            if left == 0 {
                break;
            }
        }
        let mut newlines = None;
        let mut hits = Vec::new();
        for rule in &self.rules {
            if !rule.literals.is_empty() && !rule.literals.iter().any(|&k| found[k]) {
                continue;
            }
            ensure!(Instant::now() < end, Reason::Timeout);
            rule.matches(
                &self.global,
                path,
                raw,
                start,
                end,
                &mut newlines,
                &mut hits,
            )?;
        }
        let generic = |hit: &&Hit| hit.rule.contains("generic");
        let mut specific: BTreeMap<u64, Vec<&[u8]>> = BTreeMap::new();
        if hits.iter().any(|h| generic(&h)) {
            for hit in hits.iter().filter(|h| !generic(h)) {
                specific.entry(hit.line).or_default().push(hit.secret);
            }
        }
        for hit in &hits {
            // Another rule's finding on the line replaces a generic one it contains.
            if generic(&hit)
                && let Some(secrets) = specific.get(&hit.line)
            {
                ensure!(Instant::now() < end, Reason::Timeout);
                let find = memchr::memmem::Finder::new(hit.secret);
                if secrets.iter().any(|s| find.find(s).is_some()) {
                    continue;
                }
            }
            out.push(Row {
                line: hit.line,
                file: lossy(path),
                rule: hit.rule,
                commit: commit.into(),
            });
        }
        Ok(())
    }

    /// Scans a file in upstream's chunks. `root` bounds the parents checked for allowed paths.
    pub(super) fn file(
        &'static self,
        root: &Path,
        path: &Path,
        content: impl Read,
        end: Instant,
        out: &mut Vec<Row>,
    ) -> Result<()> {
        let bytes = |p: &Path| p.as_os_str().as_encoded_bytes().to_vec();
        if path
            .ancestors()
            .take_while(|p| p.starts_with(root))
            .any(|p| self.global.skips(&bytes(p)))
            || archive(path)
        {
            return Ok(());
        }
        let name = bytes(path);
        // The capacity is Go's bufio default: it decides how much lookahead becomes a chunk.
        let mut reader = std::io::BufReader::with_capacity(4096, content);
        let mut raw = Vec::new();
        let mut lines = 0;
        loop {
            ensure!(Instant::now() < end, Reason::Timeout);
            raw.resize(100_000, 0);
            let n = reader.read(&mut raw)?;
            raw.truncate(n);
            if n == 0 || lines == 0 && application(&raw) {
                return Ok(());
            }
            extend(&mut reader, &mut raw)?;
            self.fragment(&name, "", &raw, lines + 1, end, out)?;
            lines += memchr::memchr_iter(b'\n', &raw).count() as u64;
        }
    }

    /// Scans the added lines of `git log -p -U0` output.
    pub(super) fn patch(
        &'static self,
        reader: impl BufRead + Send,
        end: Instant,
        threads: usize,
    ) -> Result<Vec<Row>> {
        let hunks = Mutex::new(Hunks {
            reader,
            commit: String::new(),
            path: None,
            line: Vec::new(),
        });
        let work = || -> Result<Vec<Row>> {
            let mut rows = Vec::new();
            loop {
                let mut batch = Vec::new();
                let mut size = 0;
                {
                    let mut hunks = hunks.lock().unwrap();
                    while size < 256 << 10 {
                        ensure!(Instant::now() < end, Reason::Timeout);
                        let Some(hunk) = hunks.next()? else {
                            break;
                        };
                        size += hunk.raw.len() + 1;
                        batch.push(hunk);
                    }
                }
                if batch.is_empty() {
                    return Ok(rows);
                }
                for h in batch {
                    self.fragment(&h.path, &h.commit, &h.raw, h.line, end, &mut rows)?;
                }
            }
        };
        if threads < 2 {
            return work();
        }
        std::thread::scope(|s| {
            let workers: Vec<_> = (0..threads).map(|_| s.spawn(work)).collect();
            let mut rows = Vec::new();
            for worker in workers {
                rows.extend(worker.join().unwrap()?);
            }
            Ok(rows)
        })
    }
}

impl Rule {
    #[allow(clippy::too_many_arguments)]
    fn matches<'a>(
        &'static self,
        global: &Allowlist,
        path: &[u8],
        raw: &'a [u8],
        start: u64,
        end: Instant,
        newlines: &mut Option<Vec<usize>>,
        hits: &mut Vec<Hit<'a>>,
    ) -> Result<()> {
        if self.allowlists.iter().any(|a| a.skips(path))
            || !self.path.is_empty()
                && !self
                    .path_pattern
                    .get_or_init(|| compile(&self.path))
                    .is_match(path)
        {
            return Ok(());
        }
        if self.regex.is_empty() {
            hits.push(Hit {
                rule: &self.id,
                line: 0,
                secret: b"",
            });
            return Ok(());
        }
        let regex = self.compiled.get_or_init(|| compile(&self.regex));
        for m in regex.find_iter(raw) {
            ensure!(Instant::now() < end, Reason::Timeout);
            let mut matched = m.as_bytes();
            while let Some(rest) = matched.strip_prefix(b"\n") {
                matched = rest;
            }
            while let Some(rest) = matched.strip_suffix(b"\n") {
                matched = rest;
            }
            let newlines =
                newlines.get_or_insert_with(|| memchr::memchr_iter(b'\n', raw).collect());
            // Upstream keeps the start of a match whose leading newline it trims.
            let (line, from, to) = locate(newlines, raw, m.start(), m.start() + matched.len());
            let mut secret = matched;
            if let Some(groups) = regex.captures(matched) {
                let group = |i| groups.get(i).map_or(&b""[..], |g| g.as_bytes());
                if self.secret_group > 0 {
                    secret = group(self.secret_group);
                } else if let Some(s) = (1..groups.len()).map(group).find(|s| !s.is_empty()) {
                    secret = s;
                }
            }
            if self.entropy != 0.0 && (secret.is_empty() || entropy(secret) <= self.entropy) {
                continue;
            }
            let text = &raw[from..to];
            if std::iter::once(global)
                .chain(&self.allowlists)
                .any(|a| a.allows(path, secret, matched, text))
            {
                continue;
            }
            hits.push(Hit {
                rule: &self.id,
                line: start + line as u64,
                secret,
            });
        }
        Ok(())
    }
}

/// Grows a chunk to the next blank line, at most 25,000 bytes ahead.
fn extend(reader: &mut impl BufRead, raw: &mut Vec<u8>) -> Result<()> {
    let space = |b: &u8| matches!(b, b' ' | b'\t' | b'\r' | b'\n');
    let blank = raw
        .iter()
        .rev()
        .take_while(|b| space(b))
        .filter(|b| **b == b'\n')
        .take(2);
    if blank.count() == 2 {
        return Ok(());
    }
    let read = raw.len();
    let mut lines = 0;
    loop {
        match raw.last() {
            Some(b'\n') => lines += 1,
            Some(b) if space(b) => {}
            _ => lines = 0,
        }
        if lines == 2 || raw.len() - read >= 25_000 {
            return Ok(());
        }
        let Some(&b) = reader.fill_buf()?.first() else {
            return Ok(());
        };
        reader.consume(1);
        raw.push(b);
    }
}

/// Go's JSON encoder replaces each invalid byte.
fn lossy(path: &[u8]) -> String {
    path.utf8_chunks()
        .flat_map(|c| {
            c.valid()
                .chars()
                .chain(c.invalid().iter().map(|_| '\u{fffd}'))
        })
        .collect()
}

/// Names upstream takes for an archive, which it skips without an archive depth.
fn archive(path: &Path) -> bool {
    const ANYWHERE: [&str; 13] = [
        ".7z", ".br", ".bz2", ".gz", ".lz4", ".rar", ".sz", ".s2", ".tar", ".xz", ".zip", ".zz",
        ".zst",
    ];
    let name = lossy(path.file_name().unwrap_or_default().as_encoded_bytes()).to_lowercase();
    ANYWHERE.iter().any(|e| name.contains(e)) || name.ends_with(".lz") || name.ends_with(".mz")
}

/// Whether h2non/filetype 1.1.3 gives a first chunk an `application/` type.
fn application(b: &[u8]) -> bool {
    let at = |i: usize, magic: &[u8]| b.get(i..).is_some_and(|b| b.starts_with(magic));
    let one = |i: usize, magics: &[&[u8]]| magics.iter().any(|m| at(i, m));
    let n = b.len();
    let dex = |i: usize| at(i, b"dex\n") && at(i + 36, b"\x70");
    if at(0, b"\0asm\x01\0\0\0") || dex(0) || n > 100 && at(0, b"dey\n") && dex(40) {
        return true;
    }
    let heif = || {
        let size = b
            .first_chunk::<4>()
            .map_or(0, |s| u32::from_be_bytes(*s) as usize);
        n > 16
            && size <= n
            && (at(8, b"heic")
                || one(8, &[b"mif1", b"msf1"]) && (16..size).step_by(4).any(|i| at(i, b"heic")))
    };
    let matroska = || {
        let head = &b[..n.min(4096)];
        [&b"matroska"[..], b"webm"].iter().any(|name| {
            memchr::memmem::find(head, name).is_some_and(|i| i >= 3 && at(i - 3, b"\x42\x82"))
        })
    };
    const MP4: [&[u8]; 28] = [
        b"avc1", b"dash", b"iso2", b"iso3", b"iso4", b"iso5", b"iso6", b"isom", b"mmp4", b"mp41",
        b"mp42", b"mp4v", b"mp71", b"MSNV", b"NDAS", b"NDSC", b"NSDC", b"NDSH", b"NDSM", b"NDSP",
        b"NDSS", b"NDXC", b"NDXH", b"NDXM", b"NDXP", b"NDXS", b"F4V ", b"F4P ",
    ];
    let image = one(
        0,
        &[
            b"\xff\xd8\xff",
            b"\0\0\0\x0cjP  \x0d\x0a\x87\x0a\0",
            b"\x89PNG",
            b"GIF",
            b"BM",
            b"II\xbc",
            b"8BPS",
            b"\0\0\x01\0",
            b"AC10",
        ],
    ) || at(8, b"WEBP")
        || n > 10 && one(0, &[b"II*\0", b"MM\0*"])
        || at(4, b"ftyp") && heif();
    let video = at(4, b"ftyp") && (one(8, &MP4) || one(8, &[b"M4V", b"3gp"]))
        || at(0, b"\x1a\x45\xdf\xa3") && matroska()
        || n > 15 && (at(0, b"\0\0\0\x14ftyp") || one(4, &[b"moov", b"mdat"]) || at(12, b"mdat"))
        || at(0, b"RIFF") && at(8, b"AVI")
        || at(0, b"\x30\x26\xb2\x75\x8e\x66\xcf\x11\xa6\xd9")
        || at(0, b"\0\0\x01") && b.get(3).is_some_and(|b| (0xb0..=0xbf).contains(b))
        || at(0, b"FLV\x01");
    let audio = one(0, &[b"MThd", b"OggS", b"fLaC", b"\xff\xf1", b"\xff\xf9"])
        || n > 2 && one(0, &[b"ID3", b"\xff\xfb"])
        || at(4, b"ftypM4A")
        || n > 10 && at(0, b"M4A ")
        || at(0, b"RIFF") && at(8, b"WAVE")
        || n > 11 && at(0, b"#!AMR\n")
        || at(0, b"FORM") && at(8, b"AIFF");
    if image || video || audio {
        return false;
    }
    let ole = at(0, b"\xd0\xcf\x11\xe0")
        && (n <= 513 || one(512, &[b"\xec\xa5", b"\x09\x08", b"\xa0\x46"]));
    let zip = at(0, b"PK")
        && b.get(2..4)
            .is_some_and(|b| matches!(b[0], 3 | 5 | 7) && matches!(b[1], 4 | 6 | 8));
    ole || zip
        || one(
            0,
            &[
                b"wOFF\0\x01\0\0",
                b"wOF2\0\x01\0\0",
                b"\0\x01\0\0\0",
                b"OTTO\0",
                b"Rar!\x1a\x07\0",
                b"Rar!\x1a\x07\x01",
                b"\x1f\x8b\x08",
                b"BZh",
                b"7z\xbc\xaf\x27\x1c",
                b"\xfd7zXZ\0",
                b"%PDF",
                b"MZ",
                b"CWS",
                b"FWS",
                b"{\\rtf",
                b"%!",
                b"SQLi",
                b"NES\x1a",
                b"Cr24",
                b"MSCF",
                b"ISc(",
                b"!<arch>",
                b"\x1f\xa0",
                b"\x1f\x9d",
                b"LZIP",
                b"\xfe\xed\xfa\xcf",
                b"\xfe\xed\xfa\xce",
                b"\xbe\xba\xfe\xca",
                b"\xcf\xfa\xed\xfe",
                b"\xce\xfa\xed\xfe",
                b"\xca\xfe\xba\xbe",
            ],
        )
        || at(257, b"ustar")
        || at(34, b"LP") && one(8, &[b"\x02\0\x01", b"\x01\0\0", b"\x02\0\x02"])
        || n > 96 && at(0, b"\xed\xab\xee\xdb")
        || n > 52 && at(0, b"\x7fELF")
        || at(128, b"DICM")
        || at(32769, b"CD001")
        || zstd(b)
}

fn zstd(mut b: &[u8]) -> bool {
    loop {
        if b.starts_with(b"\x28\xb5\x2f\xfd") {
            return true;
        }
        // Skippable frames
        let Some((head, rest)) = b.split_first_chunk::<8>() else {
            return false;
        };
        let word = |i: usize| u32::from_le_bytes([head[i], head[i + 1], head[i + 2], head[i + 3]]);
        match rest.get(word(4) as usize..) {
            Some(next) if word(0) & 0xffff_fff0 == 0x184d_2a50 => b = next,
            _ => return false,
        }
    }
}

struct Hunk {
    commit: String,
    path: Vec<u8>,
    line: u64,
    raw: Vec<u8>,
}

/// Reads zero-context hunks of `git log -p`, whose counts delimit content from headers.
struct Hunks<R> {
    reader: R,
    commit: String,
    /// The new side of the current file, None for a deletion.
    path: Option<Vec<u8>>,
    line: Vec<u8>,
}

impl<R: BufRead> Hunks<R> {
    fn read(&mut self) -> Result<bool> {
        self.line.clear();
        Ok(self.reader.read_until(b'\n', &mut self.line)? > 0)
    }

    fn next(&mut self) -> Result<Option<Hunk>> {
        while self.read()? {
            let line = self.line.strip_suffix(b"\n").unwrap_or(&self.line);
            if let Some(id) = line.strip_prefix(b"commit ") {
                self.commit = lossy(id.get(..40).unwrap_or(id));
                self.path = None;
            } else if line.starts_with(b"diff --git ") {
                self.path = None;
            } else if let Some(name) = line.strip_prefix(b"+++ ") {
                self.path = new_name(name)?;
            } else if let Some(range) = line.strip_prefix(b"@@ -") {
                let (removed, _) = counts(range).context("invalid hunk")?;
                let added = memchr::memchr(b'+', range).and_then(|i| counts(&range[i + 1..]));
                let (added, start) = added.context("invalid hunk")?;
                let raw = self.content(removed, added)?;
                if let Some(path) = &self.path {
                    return Ok(Some(Hunk {
                        commit: self.commit.clone(),
                        path: path.clone(),
                        line: start,
                        raw,
                    }));
                }
            }
        }
        Ok(None)
    }

    fn content(&mut self, mut removed: u64, mut added: u64) -> Result<Vec<u8>> {
        let mut raw = Vec::new();
        let mut last = b' ';
        // A marker for a missing final newline is not counted.
        while removed + added > 0 || self.reader.fill_buf()?.first() == Some(&b'\\') {
            ensure!(self.read()?, "truncated hunk");
            let op = self.line[0];
            match op {
                b'-' => removed = removed.checked_sub(1).context("invalid hunk")?,
                b'+' => {
                    added = added.checked_sub(1).context("invalid hunk")?;
                    raw.extend_from_slice(&self.line[1..]);
                }
                b'\\' if last == b'+' && raw.last() == Some(&b'\n') => {
                    raw.pop();
                }
                b'\\' => {}
                _ => anyhow::bail!("invalid hunk"),
            }
            last = op;
        }
        Ok(raw)
    }
}

/// The count, 1 if omitted, and start of a `start[,count]` range.
fn counts(range: &[u8]) -> Option<(u64, u64)> {
    let end = range.iter().position(|b| *b == b' ')?;
    let range = std::str::from_utf8(&range[..end]).ok()?;
    let (start, count) = range.split_once(',').unwrap_or((range, "1"));
    Some((count.parse().ok()?, start.parse().ok()?))
}

/// The path after `b/` in a `+++` line, with Git's C-style quoting removed.
fn new_name(name: &[u8]) -> Result<Option<Vec<u8>>> {
    let mut path = Vec::new();
    if let Some(quoted) = name.strip_prefix(b"\"") {
        let mut bytes = quoted.iter().copied();
        loop {
            match bytes.next().context("invalid path")? {
                b'"' => break,
                b'\\' => path.push(match bytes.next().context("invalid path")? {
                    b'a' => 7,
                    b'b' => 8,
                    b't' => b'\t',
                    b'n' => b'\n',
                    b'v' => 11,
                    b'f' => 12,
                    b'r' => b'\r',
                    c @ (b'"' | b'\\') => c,
                    c @ b'0'..=b'3' => {
                        let mut digit = || {
                            bytes
                                .next()
                                .filter(|b| (b'0'..=b'7').contains(b))
                                .map(|b| b - b'0')
                                .context("invalid path")
                        };
                        (c - b'0') << 6 | digit()? << 3 | digit()?
                    }
                    _ => anyhow::bail!("invalid path"),
                }),
                b => path.push(b),
            }
        }
    } else {
        // Git ends a name with spaces with a tab.
        let end = memchr::memchr(b'\t', name).unwrap_or(name.len());
        path.extend_from_slice(&name[..end]);
    }
    if path == b"/dev/null" {
        return Ok(None);
    }
    let start = memchr::memchr(b'/', &path).context("invalid path")? + 1;
    Ok(Some(path.split_off(start)))
}

/// Fingerprints the repository's own `.gitleaksignore` excludes, which upstream always reads.
pub(super) fn ignored(root: &Path) -> HashSet<String> {
    let bytes = crate::evidence(&root.join(".gitleaksignore"), 4 << 20).unwrap_or_default();
    String::from_utf8_lossy(&bytes)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let mut parts: Vec<_> = line.split(':').map(str::to_owned).collect();
            if let n @ (3 | 4) = parts.len() {
                parts[n - 3] = parts[n - 3].replace('\\', "/");
            }
            parts.join(":")
        })
        .collect()
}

impl Row {
    pub(super) fn excluded(&self, ignored: &HashSet<String>) -> bool {
        let global = format!("{}:{}:{}", self.file, self.rule, self.line);
        ignored.contains(&global)
            || !self.commit.is_empty() && ignored.contains(&format!("{}:{global}", self.commit))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn end() -> Instant {
        Instant::now() + Duration::from_secs(60)
    }
    fn file(name: &str, text: &[u8]) -> Vec<(&'static str, u64)> {
        let mut rows = Vec::new();
        let path = Path::new("/r").join(name);
        DETECTOR
            .file(Path::new("/r"), &path, text, end(), &mut rows)
            .unwrap();
        rows.sort();
        rows.iter().map(|r| (r.rule, r.line)).collect()
    }
    const AWS: &str = "AKIAQ3EGRIP5TBCWH7KD";
    const PAT: &str = "ghp_a0aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z";

    #[test]
    fn the_pinned_policy_compiles_and_translates() {
        use sha2::{Digest, Sha256};
        for (text, digest) in [
            (
                include_str!("default.json"),
                "7fa9399f425b8f56543f0dd147151a62b4cf8af23a005ace24dcbaaeb89e7cf6",
            ),
            (
                include_str!("../../../../gitleaks.toml"),
                "6a7dbc27aaf8f715639bc13724fb70fdbcd6820933045fed549af8026b4240f2",
            ),
        ] {
            assert_eq!(format!("{:x}", Sha256::digest(text)), digest);
        }
        assert_eq!(DETECTOR.rules.len(), 218);
        for rule in &DETECTOR.rules {
            assert!(compile(&rule.regex).captures_len() > rule.secret_group);
            compile(&rule.path);
            for list in &rule.allowlists {
                any(&list.regexes);
                any(&list.paths);
            }
        }
        assert_eq!(
            translate(r"\s[^]\s[&]{2}{{\b\S]}"),
            r"[\t\n\f\r ][^\]\t\n\f\r \[\&]{2}\{\{(?-u:\b)[^\t\n\f\r ]]}"
        );
        // Go's \s has no vertical tab; its folding reaches the Kelvin sign and long s.
        assert!(!compile(r"\s").is_match(b"\x0b"));
        let folded = "\u{212a}\u{17f}\u{212a}\u{17f}";
        assert!(compile(r"(?i)^[k][s]\w\w$").is_match(folded.as_bytes()));
        assert!(!compile(r"^\w$").is_match("\u{212a}".as_bytes()));
    }

    #[test]
    fn files_follow_upstream_selection_and_lines() {
        let aws = format!("\n\nid = {AWS}\n");
        assert_eq!(file("a.txt", aws.as_bytes()), [("aws-access-token", 3)]);
        assert_eq!(file("a.txt", b"id = AKIAIOSFODNN7EXAMPLE\n"), []);
        assert_eq!(file("a.txt", b"id = AKIAAAAAAAAAAAAAAAAA\n"), []);
        // The specific rule replaces the generic one.
        let both = format!("api_key = \"{PAT}\"");
        assert_eq!(file("a.txt", both.as_bytes()), [("github-pat", 1)]);
        assert_eq!(file("node_modules/a.txt", aws.as_bytes()), []);
        assert_eq!(file("a.zip.txt", aws.as_bytes()), []);
        assert_eq!(file("a.lz.txt", aws.as_bytes()), [("aws-access-token", 3)]);
        assert_eq!(file("a.txt", format!("%PDF{aws}").as_bytes()), []);
        assert_eq!(
            file("a.txt", format!("GIF{aws}").as_bytes()),
            [("aws-access-token", 3)]
        );
        assert_eq!(file("a.p12", b"x"), [("pkcs12-file", 0)]);
        let yaml = b"password: Zq8vT3mK9pL2xR7w\n";
        assert!(file("a.yml", yaml).contains(&("k8s-inline-credential", 1)));
        assert!(!file("a.txt", yaml).contains(&("k8s-inline-credential", 1)));
        // A chunk ends 25,000 bytes after the read unless a blank line comes first.
        for (gap, found) in [(24_990, false), (25_010, true)] {
            let mut text = vec![b'x'; 100_000 + gap - 1];
            text.push(b' ');
            text.extend_from_slice(AWS.as_bytes());
            assert_eq!(!file("a.txt", &text).is_empty(), found, "{gap}");
        }
    }

    #[test]
    fn patches_delimit_hunks_by_their_counts() {
        let id = "0123456789012345678901234567890123456789";
        let patch = [
            &format!("commit {id}\nAuthor: a\n\n    +++ b/no\n    @@ -1 +1 @@\n\n"),
            r#"diff --git "a/\303\274 \\" "b/\303\274 \\""#,
            "\n--- /dev/null\n",
            r#"+++ "b/\303\274 \\""#,
            &format!("\n@@ -0,0 +5,2 @@ x\n+++ b/fake\n+{AWS}\n\\ No newline at end of file\n"),
            "diff --git a/gone b/gone\n--- a/gone\n+++ /dev/null\n",
            &format!("@@ -1 +0,0 @@\n-{AWS}\n"),
            "diff --git a/s p b/s p\n--- a/s p\t\n+++ b/s p\t\n",
            &format!("@@ -3 +9 @@\n-{AWS}\n+{AWS}\n"),
        ]
        .concat();
        let mut rows = DETECTOR.patch(patch.as_bytes(), end(), 2).unwrap();
        rows.sort();
        assert!(rows.iter().all(|r| r.commit == id));
        let rows: Vec<_> = rows.iter().map(|r| (&r.file[..], r.line)).collect();
        assert_eq!(rows, [("\u{fc} \\", 6), ("s p", 9)]);
        for bad in [
            "@@ -1 +1 @@\n-a\n",
            "@@ -1 +1 @@\n-a\n-b\n",
            "@@ -x @@\n",
            "+++ \"b/x\n",
        ] {
            assert!(DETECTOR.patch(bad.as_bytes(), end(), 1).is_err(), "{bad}");
        }
        let late = DETECTOR.patch(patch.as_bytes(), Instant::now(), 1);
        assert!(matches!(
            late.unwrap_err().downcast_ref(),
            Some(Reason::Timeout)
        ));
    }

    #[test]
    fn ignore_files_exclude_only_their_fingerprints() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(".gitleaksignore"),
            "# note\n a\\b:key:3 \nabc:c:key:4\n",
        )
        .unwrap();
        let ignored = ignored(dir.path());
        let excluded = |file: &str, line, commit: &str| {
            Row {
                line,
                file: file.into(),
                rule: "key",
                commit: commit.into(),
            }
            .excluded(&ignored)
        };
        assert!(excluded("a/b", 3, "") && excluded("a/b", 3, "abc"));
        assert!(excluded("c", 4, "abc") && !excluded("c", 4, ""));
        assert!(!excluded("a/b", 4, ""));
    }
}
