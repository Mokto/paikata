use super::detect::{DETECTOR, Row};
use crate::{Context, Reason, scanners::providers::Sources, tool};
use anyhow::{Context as _, Result, ensure};

pub(super) struct Hit(usize, usize);
impl Hit {
    fn end(&self) -> usize {
        self.1
    }
}
const HITS: usize = 16385;

#[cfg(packaged_literals)]
mod literals {
    use super::{HITS, Hit};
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
    pub struct Scan {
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
        pub fn new() -> Option<Self> {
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
        pub fn hits(&mut self, src: &[u8]) -> Option<&[Hit]> {
            extern "C" fn hit(id: u32, _: u64, end: u64, _: u32, ctx: Raw) -> i32 {
                let ctx = unsafe { &mut *ctx.cast::<Vec<Hit>>() };
                if ctx.len() >= HITS {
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
}
/// The same literals and hits as the image's database, for plain builds.
#[cfg(not(packaged_literals))]
mod literals {
    use super::{Config, HITS, Hit, words};
    use aho_corasick::AhoCorasick;
    use std::sync::LazyLock;
    static LITERALS: LazyLock<(AhoCorasick, Vec<(String, bool)>)> = LazyLock::new(|| {
        let config: Config = serde_json::from_str(include_str!("default.json")).unwrap();
        let words = words(&config);
        let literals = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(words.iter().map(|w| &w.0))
            .unwrap();
        (literals, words)
    });
    #[derive(Default)]
    pub struct Scan(Vec<Hit>);
    impl Scan {
        pub fn new() -> Option<Self> {
            Some(Self::default())
        }
        pub fn hits(&mut self, src: &[u8]) -> Option<&[Hit]> {
            let (literals, words) = &*LITERALS;
            self.0.clear();
            for m in literals.find_overlapping_iter(src) {
                let (word, exact) = &words[m.pattern().as_usize()];
                if *exact && src[m.range()] != *word.as_bytes() {
                    continue;
                }
                if self.0.len() >= HITS {
                    return None;
                }
                self.0.push(Hit(m.pattern().as_usize(), m.end()));
            }
            Some(&self.0)
        }
    }
}
pub(super) use literals::Scan;

/// Every keyword in rule order, then the letters that fold to ASCII, and whether case matters.
/// `scripts/secret-policy.py` compiles the same list.
#[cfg(any(test, not(packaged_literals)))]
fn words(config: &Config) -> Vec<(String, bool)> {
    config
        .rules
        .iter()
        .flat_map(|r| &r.keywords)
        .map(|key| match key.as_str() {
            "ey" => (".ey".to_owned(), true),
            "sk" | "akia" | "a3t" | "asia" | "abia" | "acca" => (key.to_ascii_uppercase(), true),
            "s." | "hvs." => (key.clone(), true),
            _ => (key.clone(), false),
        })
        .chain(["\u{130}", "\u{212a}", "\u{17f}"].map(|s| (s.to_owned(), true)))
        .collect()
}

use regex::bytes::{Regex, RegexBuilder};
use std::{
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::OnceLock,
    time::Instant,
};

const RULES: usize = 217;
const _: () = assert!(RULES <= 256, "history windows index rules with u8");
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
    #[serde(skip)]
    wide: OnceLock<Option<Regex>>,
    #[serde(default)]
    allowlists: Vec<Allow>,
}
#[derive(serde::Deserialize)]
struct Allow {
    #[serde(default)]
    stopwords: Vec<String>,
    #[serde(default)]
    paths: Vec<String>,
}

#[derive(serde::Deserialize)]
struct Config {
    rules: Vec<Rule>,
    allowlist: Option<Allow>,
}

pub(super) struct Matcher {
    rules: Vec<Rule>,
    ids: Vec<usize>,
    widths: Vec<usize>,
    yaml: Regex,
    generic: usize,
    stops: Vec<String>,
    exact: Regex,
    paths: Regex,
    /// History screen: trigger bit and special case of each rule, YAML keywords by keyword id.
    trigger: Vec<u16>,
    special: Vec<Special>,
    yaml_key: Vec<bool>,
}

#[derive(Clone, Copy, PartialEq)]
enum Special {
    None,
    Vault,
    Twilio,
    Jwt,
    Aws,
    Freemius,
    Terraform,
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
    pub(super) fn load() -> Option<Self> {
        let data = include_str!("default.json");
        let local = include_str!("../../../../gitleaks.toml");
        let Config {
            mut rules,
            allowlist,
        } = serde_json::from_str(data).ok()?;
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
        // ASCII classes and case folding match a subset of Go's Unicode patterns on valid UTF-8.
        let paths: Vec<String> = allowlist
            .iter()
            .flat_map(|a| &a.paths)
            .map(|p| format!("(?:{p})"))
            .collect();
        if paths.len() != 25 {
            return None;
        }
        let paths = compile(&paths.join("|"))?;
        let trigger = rules
            .iter()
            .map(|r| {
                TRIGGERS
                    .iter()
                    .position(|t| *t == r.id)
                    .map_or(0, |b| 1 << b)
            })
            .collect();
        let special = rules
            .iter()
            .map(|r| match r.id.as_str() {
                "vault-service-token" => Special::Vault,
                "twilio-api-key" => Special::Twilio,
                "jwt" => Special::Jwt,
                "aws-access-token" => Special::Aws,
                "freemius-secret-key" => Special::Freemius,
                "hashicorp-tf-password" => Special::Terraform,
                _ => Special::None,
            })
            .collect();
        let yaml_key = rules
            .iter()
            .flat_map(|r| &r.keywords)
            .map(|k| matches!(k.as_str(), "password" | "key" | "secret"))
            .collect();
        Some(Self {
            rules,
            ids,
            widths,
            yaml,
            generic,
            stops,
            exact,
            paths,
            trigger,
            special,
            yaml_key,
        })
    }

    fn generic_candidate(&self, tail: &[u8]) -> bool {
        if !assignment(tail) {
            return false;
        }
        // The lazy DFA rejects most tails before the slower capture search.
        if !self.exact.is_match(tail) {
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
                    if self.check(
                        i,
                        &src[start.saturating_sub(1)..src.len().min(m.end() + 256)],
                    ) {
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
                    _ => self.check(i, src),
                } {
                    return true;
                }
            }
        }
        false
    }
}

/// Counted lines of context around a changed byte or keyword. A line counts unless it holds only
/// separators: no windowed rule's match touches more than three counted lines, plus one line so
/// that assertions see the same neighbours as in any hunk.
pub(super) const R: usize = 4;
const SKIP: [bool; 256] = {
    let mut t = [false; 256];
    let s = b" \t\r\n\x0b\x0c'\"`=:|>?,;";
    let mut i = 0;
    while i < s.len() {
        t[s[i] as usize] = true;
        i += 1;
    }
    t
};
pub(super) fn blank(t: &[u8]) -> bool {
    t.iter().all(|&c| SKIP[c as usize])
}
pub(super) fn line_start(t: &[u8], i: usize) -> usize {
    memchr::memrchr(b'\n', &t[..i]).map_or(0, |p| p + 1)
}
pub(super) fn line_end(t: &[u8], i: usize) -> usize {
    memchr::memchr(b'\n', &t[i..]).map_or(t.len(), |p| i + p + 1)
}
/// Whole lines around [a, b) with R counted lines on each side, within `t`.
fn around(t: &[u8], a: usize, b: usize) -> (usize, usize) {
    let (mut s, mut n) = (line_start(t, a), 0);
    while n < R && s > 0 {
        let p = line_start(t, s - 1);
        n += usize::from(!blank(&t[p..s]));
        s = p;
    }
    let (mut e, mut n) = (line_end(t, b.max(1) - 1), 0);
    while n < R && e < t.len() {
        let q = line_end(t, e);
        n += usize::from(!blank(&t[e..q]));
        e = q;
    }
    (s, e)
}
/// Windows up to this size are checked once per rule, larger ones around each keyword.
const LOCAL: usize = 4096;

pub(super) const ANY: u8 = 1;
pub(super) const YAML: u8 = 2;
pub(super) const PHP: u8 = 4;
pub(super) const TF: u8 = 8;

/// Rules whose matches need not contain their keyword, or can span unbounded lines. A keyword
/// anywhere in a blob arms a check of the whole blob.
const TRIGGERS: [&str; 10] = [
    "facebook-access-token",
    "sidekiq-sensitive-url",
    "slack-config-access-token",
    "slack-webhook-url",
    "sourcegraph-access-token",
    "curl-auth-header",
    "curl-auth-user",
    "jwt-base64",
    "kubernetes-secret-yaml",
    "private-key",
];
/// The first five: their matches span at most two counted lines.
pub(super) const FLOATING: u16 = 0b11111;
/// Go's `.` matches a whole rune and these patterns continue after it; a rune-wide `.` keeps the
/// byte regex a superset on valid UTF-8. Invalid UTF-8 is flagged before any rule runs.
const RUNE: &str = r"(?:[\x00-\x09\x0b-\x7f]|[\xc0-\xff][\x80-\xbf]{1,3})";
const RUNE_DOTALL: &str = r"(?:[\x00-\x7f]|[\xc0-\xff][\x80-\xbf]{1,3})";
const WIDE: [(&str, &str); 5] = [
    ("mailchimp-api-key", "MailchimpSDK.initialize"),
    ("kubernetes-secret-yaml", "(?s:.)"),
    (
        "sidekiq-sensitive-url",
        "gems.contribsys.com|enterprise.contribsys.com",
    ),
    ("slack-config-access-token", "xoxe.xox"),
    ("slack-webhook-url", "hooks.slack.com/"),
];

fn widen(regex: &str, part: &str) -> Option<Regex> {
    let wide = if part == "(?s:.)" {
        RUNE_DOTALL.to_owned()
    } else {
        part.replace('.', RUNE)
    };
    let regex = regex.replace(r"[\w.-]{0,50}?", "");
    regex
        .contains(part)
        .then(|| compile(&regex.replace(part, &wide)))?
}

impl Matcher {
    /// Whether Gitleaks' global allowlist certainly skips this path.
    pub(super) fn allowed(&self, path: &[u8]) -> bool {
        std::str::from_utf8(path).is_ok() && self.paths.is_match(path)
    }

    fn check(&self, i: usize, src: &[u8]) -> bool {
        let rule = &self.rules[i];
        match WIDE.iter().find(|w| w.0 == rule.id) {
            Some(w) => rule
                .wide
                .get_or_init(|| widen(&rule.regex, w.1))
                .as_ref()
                .is_none_or(|re| re.is_match(src)),
            None => rule.candidate(src),
        }
    }

    /// Screens one whole-line window of a historical blob without knowing its path. Returns
    /// path-class flags and the triggers its keywords arm.
    /// `plain`: the window is valid UTF-8 without a vertical tab.
    pub(super) fn flags(&self, vs: &mut Scan, src: &[u8], plain: bool) -> (u8, u16) {
        let Some(hits) = vs.hits(src) else {
            return (ANY, 0);
        };
        // Without a keyword or marker no rule can apply: Go's lowercasing turns no other byte
        // into an ASCII keyword. Otherwise defer to the detector on VT and invalid UTF-8.
        if hits.is_empty() {
            return (0, 0);
        }
        let (blocks, tail) = src.as_chunks::<32>();
        let special = || {
            blocks.iter().any(|v| {
                v.iter()
                    .fold(0u8, |mask, &b| mask | (b & 128) | u8::from(b == 11))
                    != 0
            }) || tail.iter().any(|b| *b == 11 || *b >= 128)
        };
        if !plain
            && special()
            && (memchr::memchr(11, src).is_some() || simdutf8::basic::from_utf8(src).is_err())
        {
            return (ANY, 0);
        }
        let (mut flags, mut triggers) = (0, 0);
        let mut yaml_line = usize::MAX;
        // Per rule: the range still to check, and the number of checks so far.
        let mut covered = [(usize::MAX, 0usize, 0u8); RULES];
        let (mut open, mut opened) = ([0u8; RULES], 0);
        let check = |i: usize, (a, b): (usize, usize), flags: &mut u8| {
            let hit = self.check(i, &src[a..b]);
            if hit && self.special[i] == Special::Terraform {
                *flags |= TF;
            }
            hit && self.special[i] != Special::Terraform
        };
        for m in hits {
            let Some(&i) = self.ids.get(m.0) else {
                // İ lowercases to i + U+0307 for the keyword prefilter only. K and ſ also fold in (?i).
                if m.0 == self.ids.len() {
                    triggers |= FLOATING;
                    continue;
                }
                return (ANY, 0);
            };
            let Some(start) = m.end().checked_sub(self.widths[m.0]) else {
                return (ANY, 0);
            };
            if m.end() > src.len() {
                return (ANY, 0);
            }
            if self.trigger[i] != 0 {
                triggers |= self.trigger[i];
                continue;
            }
            if i == self.generic {
                // The YAML rule starts at the line of password, key or secret (multiline ^),
                // after only whitespace and an api or client prefix, and reaches at most two more
                // non-blank lines: keyword, colon, value.
                if self.yaml_key[m.0] && flags & YAML == 0 {
                    let line = line_start(src, start);
                    let lead = src[line..start].trim_ascii_start();
                    let lead = lead
                        .strip_suffix(b"_")
                        .or_else(|| lead.strip_suffix(b"-"))
                        .unwrap_or(lead);
                    if line != yaml_line
                        && (lead.is_empty()
                            || lead.eq_ignore_ascii_case(b"api")
                            || lead.eq_ignore_ascii_case(b"client"))
                    {
                        yaml_line = line;
                        let (mut end, mut n) = (start, 0);
                        while end < src.len() && n < 3 {
                            let next = line_end(src, end);
                            n += usize::from(
                                !src[end..next]
                                    .iter()
                                    .all(|c| c.is_ascii_whitespace() || *c == 11),
                            );
                            end = next;
                        }
                        if self.yaml.is_match(&src[line..end]) {
                            flags |= YAML;
                        }
                    }
                }
                if self.generic_candidate(&src[m.end()..]) {
                    return (ANY, 0);
                }
                continue;
            }
            match self.special[i] {
                Special::Vault
                    if src[start] != b's' && !src[start..].starts_with(b"hvs.")
                        || start > 0
                            && (src[start - 1].is_ascii_alphanumeric()
                                || src[start - 1] == b'_') =>
                {
                    continue;
                }
                Special::Twilio if &src[start..m.end()] != b"SK" => continue,
                Special::Jwt
                    if start == 0 || src[start - 1] != b'.' || &src[start..m.end()] != b"ey" =>
                {
                    continue;
                }
                Special::Aws
                    if !src.get(start..start + 20).is_some_and(|s| {
                        s.iter()
                            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                    }) =>
                {
                    continue;
                }
                Special::Freemius => {
                    flags |= PHP;
                    continue;
                }
                _ => {}
            }
            // Every remaining rule's match contains one of its keywords and spans at most three
            // counted lines (256 bytes after the keyword for window rules), so one check of the
            // overlapping ranges around its keywords covers it, as does one of the whole window.
            let c = &mut covered[i];
            if c.0 == 0 && c.1 == src.len() {
                continue;
            }
            let (a, b) = if src.len() <= LOCAL || c.2 >= 32 {
                (0, src.len())
            } else if self.rules[i].window {
                (start.saturating_sub(1), src.len().min(m.end() + 256))
            } else {
                around(src, start, m.end())
            };
            if c.0 == usize::MAX {
                open[opened] = i as u8;
                opened += 1;
            } else if a <= c.1 && c.0 <= b {
                (c.0, c.1) = (c.0.min(a), c.1.max(b));
                continue;
            } else if check(i, (c.0, c.1), &mut flags) {
                return (ANY, 0);
            }
            *c = (a, b, c.2 + 1);
        }
        for &i in &open[..opened] {
            let c = covered[i as usize];
            if check(i as usize, (c.0, c.1), &mut flags) {
                return (ANY, 0);
            }
        }
        (flags, triggers)
    }

    /// Checks armed triggers against a whole blob, or against the windows around its changes
    /// when the base already armed a floating trigger without matching.
    pub(super) fn resolve(&self, src: &[u8], triggers: u16, yaml: bool) -> u8 {
        let mut flags = 0;
        for (b, id) in TRIGGERS.iter().enumerate() {
            if triggers & (1 << b) == 0 || !yaml && *id == "kubernetes-secret-yaml" {
                continue;
            }
            let i = self.rules.iter().position(|r| r.id == *id).unwrap();
            if self.check(i, src) {
                if *id == "kubernetes-secret-yaml" {
                    flags |= YAML;
                } else {
                    return ANY;
                }
            }
        }
        flags
    }
}

fn targets(root: &Path, end: Instant) -> Result<Vec<PathBuf>> {
    let mut pending = vec![root.to_owned()];
    let mut files = Vec::new();
    let mut first = 0;
    while let Some(dir) = pending.pop() {
        let entries = match std::fs::read_dir(dir) {
            // Like upstream, an unreadable directory is skipped.
            Err(e) if e.kind() == ErrorKind::PermissionDenied => continue,
            entries => entries?,
        };
        for entry in entries {
            ensure!(Instant::now() < end, Reason::Timeout);
            let entry = entry?;
            let ty = entry.file_type()?;
            let path = entry.path();
            if ty.is_dir() {
                if !matches!(entry.file_name().to_str(), Some(".git" | "node_modules")) {
                    pending.push(path);
                }
            } else if ty.is_file()
                && !matches!(
                    entry.file_name().to_str(),
                    Some(
                        "package-lock.json"
                            | "yarn.lock"
                            | "pnpm-lock.yaml"
                            | "npm-shrinkwrap.json"
                            | "poetry.lock"
                            | "Pipfile.lock"
                    )
                )
            {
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
    Ok(files)
}

pub(super) fn scan(ctx: &Context, sources: &Sources, end: Instant) -> Result<Vec<Row>> {
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    let matcher = Matcher::load().context("invalid policy")?;
    let root = Path::new(&ctx.input);
    let paths = targets(root, end)?;
    let next = AtomicUsize::new(0);
    let scan = || {
        let mut vs = Scan::new().context("invalid literals")?;
        let mut buf = Vec::new();
        let mut rows = Vec::new();
        while let Some(path) = paths.get(next.fetch_add(1, Relaxed)) {
            ensure!(Instant::now() < end, Reason::Timeout);
            let mut shared = None;
            match sources.tree(path, MAX_BYTES, &mut buf, &mut shared) {
                Some(src) => {
                    if matcher.candidate(&mut vs, path, src) {
                        DETECTOR.file(root, path, src, end, &mut rows)?;
                    }
                }
                None => match crate::regular_file(path) {
                    Ok(file) => DETECTOR.file(root, path, file, end, &mut rows)?,
                    // Like upstream, an unreadable file is skipped.
                    Err(e)
                        if e.downcast_ref::<std::io::Error>()
                            .is_some_and(|e| e.kind() == ErrorKind::PermissionDenied) => {}
                    Err(e) => return Err(e),
                },
            }
        }
        Ok(rows)
    };
    if paths.len() < 256 || tool::parallelism() < 2 {
        return scan();
    }
    std::thread::scope(|s| {
        let first = std::thread::Builder::new().spawn_scoped(s, scan)?;
        let mut rows = scan()?;
        rows.extend(first.join().unwrap()?);
        Ok(rows)
    })
}

#[test]
fn keyword_database_reports_overlapping_ids_and_falls_back_on_overflow() {
    let mut scan = Scan::new().unwrap();
    let config: Config = serde_json::from_str(include_str!("default.json")).unwrap();
    let keys = words(&config);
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
    // Go's `.` matches the whole rune.
    let hook = format!(
        "hooks.slack.com\nhooks.slack\u{e9}com/services/{}\n",
        "A".repeat(44)
    );
    assert!(candidate(hook.as_bytes()));
    let mailchimp = format!(
        "MailchimpSDK\u{e9}initialize = \"{}-us12\"\n",
        "a".repeat(32)
    );
    assert!(candidate(mailchimp.as_bytes()));
    assert!(!candidate(b"MailchimpSDK initialize = none\n"));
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

#[test]
fn history_windows_flag_unicode_triggers_and_wide_rules() {
    let mut vs = Scan::new().unwrap();
    let m = Matcher::load().unwrap();
    assert!(WIDE.iter().all(|w| {
        m.rules
            .iter()
            .any(|r| r.id == w.0 && widen(&r.regex, w.1).is_some())
    }));
    assert!(TRIGGERS.iter().all(|t| m.rules.iter().any(|r| r.id == *t)));
    assert!(
        m.allowed(b"web/yarn.lock") && m.allowed(b"a/node_modules/x.js") && m.allowed(b"i.PNG")
    );
    assert!(!m.allowed(b"src/yarn.lock.js") && !m.allowed(b"web/\xffyarn.lock"));
    let mut flags = |s: &str| m.flags(&mut vs, s.as_bytes(), false);
    assert_eq!(flags("\u{212a}ey = 1").0, ANY);
    assert_eq!(flags("\u{17f}ecret = 1").0, ANY);
    assert_eq!(flags("İstanbul"), (0, FLOATING));
    assert_eq!(flags("x\x0by"), (0, 0));
    assert_eq!(flags("key\x0b= 1").0, ANY);
    assert_eq!(flags("see sourcegraph docs").1 & 1 << 4, 1 << 4);
    assert_eq!(flags("-----BEGIN RSA PRIVATE KEY-----").1, 1 << 9);
    assert_eq!(flags("api_key = \"Zq8vT3mK9pL2xR7wN4bY6cJ1\"").0, ANY);
    assert_eq!(flags("password:\n  \"aaaaaaaaaaaab\"\n"), (YAML | TF, 0));
    assert_eq!(flags("token = getToken()").0, 0);
    assert_eq!(m.flags(&mut vs, b"key \xff", false).0, ANY);
    let sg = 1 << 4;
    assert_eq!(
        m.resolve(
            b"sourcegraph\n0123456789abcdef0123456789abcdef01234567\n",
            sg,
            false
        ),
        ANY
    );
    assert_eq!(m.resolve(b"sourcegraph only\n", sg, false), 0);
    let hook = format!("hooks\u{130}slack\u{130}com/services/{}", "A".repeat(44));
    assert_eq!(m.resolve(hook.as_bytes(), 1 << 3, false), ANY);
    let k8s = b"kind: Secret\ndata:\n  password: c2VjcmV0c2VjcmV0\n";
    assert_eq!(m.resolve(k8s, 1 << 8, true), YAML);
    assert_eq!(m.resolve(k8s, 1 << 8, false), 0);
}
