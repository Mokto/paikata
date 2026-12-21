//! 10003 `RetireScanRule` (retire add-on 0.68.0) with the Retire.js repository it bundles
//! (retire/jsrepository.json, Apache-2.0, byte-identical to the add-on's resource).

use crate::web::jericho::Source;
use crate::web::message::uri::{java_cmp, java_trim, java_utf8};
use crate::web::pscan::alert::{CONFIDENCE_MEDIUM, RISK_HIGH, RISK_LOW, RISK_MEDIUM, string_hash};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::sync::OnceLock;

const REPOSITORY: &str = include_str!("retire/jsrepository.json");
const DONT_CHECK_NAME: &str = "dont check";
const VERSION_TOKEN: &str = "§§version§§";
const VERSION_SUB_PATTERN: &str = r"[0-9][0-9a-z._\-]+?";
const DOT: &str = r"[^\n\r\x{85}\x{2028}\x{2029}]";
const SPACE: &str = r"\t\n\x0B\x0C\r ";

#[derive(Deserialize)]
struct RawEntry {
    vulnerabilities: Option<Vec<RawVuln>>,
    extractors: Option<RawExtractors>,
}

#[derive(Deserialize)]
struct RawExtractors {
    uri: Option<Vec<Option<String>>>,
    filename: Option<Vec<Option<String>>>,
    filecontent: Option<Vec<Option<String>>>,
    hashes: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawVuln {
    below: Option<String>,
    at_or_above: Option<String>,
    severity: Option<String>,
    identifiers: Option<RawIdentifiers>,
    info: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct RawIdentifiers {
    #[serde(rename = "CVE")]
    cve: Option<Vec<String>>,
}

struct Vuln {
    below: Option<String>,
    at_or_above: Option<String>,
    risk: i32,
    /// `None`: no identifiers, a `NullPointerException` once the version is vulnerable.
    cves: Option<Vec<String>>,
    info: Vec<String>,
}

enum Pattern {
    Plain(Regex),
    /// jquery's `(.)\.fn=(\2)`: the gate is the pattern with `(\2)` as `(.)`.
    Backref(Regex),
    /// lodash's `(?<=[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2})` after the version: the gate lacks it.
    Lookbehind(Regex, Regex),
    Untranslated(String),
}

struct Entry {
    name: String,
    vulns: Vec<Vuln>,
    uri: Vec<Pattern>,
    filename: Vec<Pattern>,
    filecontent: Vec<Pattern>,
    hashes: Vec<(String, String)>,
}

struct Repo {
    entries: Vec<Entry>,
    dont_check: Option<usize>,
}

/// `VersionConverter.fixPattern`.
fn fix_pattern(p: &str) -> String {
    let mut good = p.replace(VERSION_TOKEN, VERSION_SUB_PATTERN);
    if good.contains('{') {
        good = good.replace("{}", r"\{\}");
    }
    if good.ends_with(&format!("{VERSION_SUB_PATTERN})")) {
        good.push_str(r"\s");
    }
    good
}

fn class_escape(e: char) -> Option<&'static str> {
    match e {
        's' => Some(SPACE),
        'd' => Some("0-9"),
        'w' => Some("a-zA-Z0-9_"),
        _ => None,
    }
}

/// A Java pattern (no flags) as a Rust regex with the same matches, or `None` for constructs
/// this translation does not cover (backreferences, lookaround, `$`, nested classes, ...).
fn translate(p: &str) -> Option<String> {
    let mut out = String::new();
    let mut it = p.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\\' => {
                let e = it.next()?;
                if let Some(set) = class_escape(e.to_ascii_lowercase()) {
                    let neg = if e.is_ascii_uppercase() { "^" } else { "" };
                    out.push_str(&format!("[{neg}{set}]"));
                } else if "ntrf".contains(e) {
                    out.push('\\');
                    out.push(e);
                } else if e.is_ascii_alphanumeric() || !e.is_ascii() {
                    return None;
                } else {
                    out.push_str(&regex::escape(&e.to_string()));
                }
            }
            '.' => out.push_str(DOT),
            '$' => return None,
            '(' if it.peek() == Some(&'?') => {
                it.next();
                if it.next()? != ':' {
                    return None;
                }
                out.push_str("(?:");
            }
            '[' => {
                out.push('[');
                if it.peek() == Some(&'^') {
                    it.next();
                    out.push('^');
                }
                if it.peek() == Some(&']') {
                    return None;
                }
                loop {
                    match it.next()? {
                        ']' => break,
                        '[' => return None,
                        '\\' => {
                            let e = it.next()?;
                            if let Some(set) = class_escape(e.to_ascii_lowercase()) {
                                if e.is_ascii_uppercase() {
                                    out.push_str(&format!("[^{set}]"));
                                } else {
                                    out.push_str(set);
                                }
                            } else if "ntrf".contains(e) {
                                out.push('\\');
                                out.push(e);
                            } else if e.is_ascii_alphanumeric() || !e.is_ascii() {
                                return None;
                            } else {
                                out.push('\\');
                                out.push(e);
                            }
                        }
                        c @ ('&' | '-' | '~') if it.peek() == Some(&c) => return None,
                        c => out.push(c),
                    }
                }
                out.push(']');
            }
            c => out.push(c),
        }
    }
    Some(out)
}

fn build(p: &str) -> Option<Regex> {
    RegexBuilder::new(p).size_limit(1 << 28).build().ok()
}

const BACKREF: &str = r"(.)\.fn=(\2)\.prototype=\{jquery:";
const LOOKBEHIND: &str = r"(?<=[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2})";

fn compile(java: &str) -> Pattern {
    let compiled = if java.ends_with(BACKREF) && java.matches(r"\2").count() == 1 {
        translate(&java.replace(r"(\2)", "(.)"))
            .and_then(|p| build(&p))
            .map(Pattern::Backref)
    } else if java.matches(LOOKBEHIND).count() == 1 && java.matches("(?").count() == 1 {
        translate(&java.replace(LOOKBEHIND, ""))
            .and_then(|p| build(&p))
            .zip(build(r"[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}$"))
            .map(|(gate, tail)| Pattern::Lookbehind(gate, tail))
    } else {
        translate(java).and_then(|p| build(&p)).map(Pattern::Plain)
    };
    compiled.unwrap_or_else(|| Pattern::Untranslated(java.to_owned()))
}

fn patterns(list: Option<Vec<Option<String>>>) -> Vec<Pattern> {
    list.into_iter()
        .flatten()
        .flatten()
        .map(|p| compile(&fix_pattern(&p)))
        .collect()
}

/// `Vulnerability.setSeverity` / `getRiskForSeverity`; no severity leaves the risk at 0.
fn risk(severity: Option<&str>) -> i32 {
    match severity.map(str::to_lowercase).as_deref() {
        None => 0,
        Some("critical" | "high") => RISK_HIGH,
        Some("low") => RISK_LOW,
        Some(_) => RISK_MEDIUM,
    }
}

fn load() -> Result<Repo, String> {
    let raw: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(REPOSITORY).map_err(|e| e.to_string())?;
    let mut entries = Vec::new();
    for (name, value) in raw {
        let raw: RawEntry = serde_json::from_value(value).map_err(|e| e.to_string())?;
        let ex = raw.extractors.ok_or("entry without extractors")?;
        let hashes = ex
            .hashes
            .unwrap_or_default()
            .into_iter()
            .map(|(k, v)| v.as_str().map(|v| (k, v.to_owned())))
            .collect::<Option<_>>()
            .ok_or("hash version is not a string")?;
        let vulns = raw
            .vulnerabilities
            .ok_or("entry without vulnerabilities")?
            .into_iter()
            .map(|v| Vuln {
                risk: risk(v.severity.as_deref()),
                below: v.below,
                at_or_above: v.at_or_above,
                cves: v.identifiers.map(|i| i.cve.unwrap_or_default()),
                info: v.info.unwrap_or_default(),
            })
            .collect();
        entries.push(Entry {
            name,
            vulns,
            uri: patterns(ex.uri),
            filename: patterns(ex.filename),
            filecontent: patterns(ex.filecontent),
            hashes,
        });
    }
    let dont_check = entries.iter().position(|e| e.name == DONT_CHECK_NAME);
    Ok(Repo {
        entries,
        dont_check,
    })
}

fn repo() -> Result<&'static Repo, RuleError> {
    static REPO: OnceLock<Result<Repo, String>> = OnceLock::new();
    REPO.get_or_init(load)
        .as_ref()
        .map_err(|e| RuleError::Unsupported(format!("Retire.js repository: {e}")))
}

fn exception(what: &str) -> RuleError {
    RuleError::Exception(what.to_owned())
}

fn is_dot(c: char) -> bool {
    !matches!(c, '\n' | '\r' | '\u{85}' | '\u{2028}' | '\u{2029}')
}

fn next_char(s: &str, at: usize) -> usize {
    at + s[at..].chars().next().map_or(1, char::len_utf8)
}

/// Java's backtracking match of `="(V)",.{50,300}(.)\.fn=(\2)\.prototype=\{jquery:` at `st`:
/// the version stops at the first char outside its class (which must start `",`), then the
/// greedy `.{50,300}` backs off one char at a time.
fn backref_at(s: &str, st: usize) -> Option<(usize, usize, usize, usize)> {
    let vs = st + s[st..].strip_prefix("=\"").map(|_| 2)?;
    let mut chars = s[vs..].char_indices();
    chars.next().filter(|(_, c)| c.is_ascii_digit())?;
    let in_class =
        |c: char| c.is_ascii_digit() || c.is_ascii_lowercase() || matches!(c, '.' | '_' | '-');
    let ve = chars
        .find(|(_, c)| !in_class(*c))
        .map_or(s.len(), |(i, _)| vs + i);
    if s[vs..ve].chars().count() < 2 || !s[ve..].starts_with("\",") {
        return None;
    }
    let mut ends = vec![ve + 2];
    for c in s[ve + 2..].chars().take(300) {
        if !is_dot(c) {
            break;
        }
        ends.push(ends[ends.len() - 1] + c.len_utf8());
    }
    for &p in ends.iter().skip(50).rev() {
        let Some(x) = s[p..].chars().next().filter(|c| is_dot(*c)) else {
            continue;
        };
        let q = p + x.len_utf8();
        let Some(r) = s[q..].strip_prefix(".fn=").map(|_| q + 4) else {
            continue;
        };
        let Some(t) = s[r..].strip_prefix(x).map(|_| r + x.len_utf8()) else {
            continue;
        };
        if s[t..].starts_with(".prototype={jquery:") {
            return Some((st, t + 19, vs, ve));
        }
    }
    None
}

/// `Pattern.compile(regex).matcher(input).find()`: group 0 and group 1 (`Err` where Java throws
/// for a pattern without a group).
#[allow(clippy::type_complexity)]
fn find<'a>(p: &Pattern, s: &'a str) -> Result<Option<(&'a str, Option<&'a str>)>, RuleError> {
    match p {
        Pattern::Untranslated(java) => Err(RuleError::Unsupported(format!(
            "Retire.js pattern not translated to Rust: {java}"
        ))),
        Pattern::Plain(re) => {
            let Some(c) = re.captures(s) else {
                return Ok(None);
            };
            if re.captures_len() < 2 {
                return Err(exception("IndexOutOfBoundsException: No group 1"));
            }
            Ok(Some((
                &s[c.get(0).map_or(0..0, |m| m.range())],
                c.get(1).map(|m| m.as_str()),
            )))
        }
        Pattern::Backref(gate) => {
            let mut from = 0;
            while let Some(m) = gate.find_at(s, from) {
                if let Some((a, b, vs, ve)) = backref_at(s, m.start()) {
                    return Ok(Some((&s[a..b], Some(&s[vs..ve]))));
                }
                from = next_char(s, m.start());
                if from > s.len() {
                    break;
                }
            }
            Ok(None)
        }
        Pattern::Lookbehind(gate, tail) => {
            let mut from = 0;
            while let Some(c) = gate.captures_at(s, from) {
                let all = c.get(0).map_or(0..0, |m| m.range());
                let version = c.get(1).map(|m| m.as_str());
                if version.is_some_and(|v| tail.is_match(v)) {
                    return Ok(Some((&s[all], version)));
                }
                from = next_char(s, all.start);
                if from > s.len() {
                    break;
                }
            }
            Ok(None)
        }
    }
}

/// `String.split` with a one-char class regex: trailing empty strings dropped.
fn java_split<'a>(s: &'a str, seps: &[char]) -> Vec<&'a str> {
    if !s.contains(seps) {
        return vec![s];
    }
    let mut parts: Vec<&str> = s.split(seps).collect();
    while parts.last() == Some(&"") {
        parts.pop();
    }
    parts
}

fn is_number(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn parse_int(s: &str) -> Result<i32, RuleError> {
    s.parse()
        .map_err(|_| exception("NumberFormatException in RetireUtil.isAtOrAbove"))
}

/// `RetireUtil.isAtOrAbove`.
fn is_at_or_above(version1: &str, version2: &str) -> Result<bool, RuleError> {
    let v1 = java_split(version1, &['.', '-']);
    let v2 = java_split(version2, &['.', '-']);
    for i in 0..v1.len().max(v2.len()) {
        let a = v1.get(i).copied().unwrap_or("0");
        let b = v2.get(i).copied().unwrap_or("0");
        let (an, bn) = (is_number(a), is_number(b));
        if an != bn {
            return Ok(an);
        }
        if !an {
            return Ok(java_cmp(a, b) == Ordering::Greater);
        }
        match parse_int(a)?.cmp(&parse_int(b)?) {
            Ordering::Less => return Ok(false),
            Ordering::Greater => return Ok(true),
            Ordering::Equal => {}
        }
    }
    Ok(true)
}

/// `Repo.isGoodCandidate`.
fn is_good_candidate(version: &str) -> bool {
    let parts = java_split(version, &['.', '_', '-']);
    if parts.len() == 1 {
        return false;
    }
    let sum = parts.iter().try_fold(0i32, |sum, p| {
        crate::web::message::uri::java_parse_int(p).map(|v| sum.wrapping_add(v))
    });
    sum.unwrap_or(9) != 0
}

/// Iteration order of a `new HashSet<String>()` filled by `add` in this order.
fn java_hash_set(items: Vec<&String>) -> Result<Vec<String>, RuleError> {
    let mut set: Vec<(&String, usize)> = Vec::new();
    let mut cap = 16usize;
    for s in items {
        if set.iter().any(|(x, _)| *x == s) {
            continue;
        }
        let h = string_hash(s) as u32;
        let h = (h ^ (h >> 16)) as usize;
        set.push((s, h));
        let bin = set
            .iter()
            .filter(|(_, x)| x & (cap - 1) == h & (cap - 1))
            .count();
        if bin > 8 {
            if cap >= 64 {
                return Err(RuleError::Unsupported(
                    "HashSet bin treeified: iteration order not modelled".into(),
                ));
            }
            cap *= 2;
        }
        if set.len() > cap * 3 / 4 {
            cap *= 2;
        }
    }
    set.sort_by_key(|(_, h)| h & (cap - 1));
    Ok(set.into_iter().map(|(s, _)| s.clone()).collect())
}

struct VulnData {
    risk: i32,
    cves: Vec<String>,
    info: Vec<String>,
}

/// `isVersionVulnerable`: `None` for `VulnerabilityData.EMPTY`.
fn vulnerable(vulns: &[Vuln], version: Option<&str>) -> Result<Option<VulnData>, RuleError> {
    let version = version.ok_or_else(|| exception("NullPointerException: null version"))?;
    if !is_good_candidate(version) {
        return Ok(None);
    }
    let (mut risk, mut cves, mut info) = (0, Vec::new(), Vec::new());
    for v in vulns {
        let below = v.below.as_deref().filter(|s| !s.is_empty());
        let above = v.at_or_above.as_deref().filter(|s| !s.is_empty());
        let hit = match (above, below) {
            (Some(a), Some(b)) => is_at_or_above(version, a)? && !is_at_or_above(version, b)?,
            (None, Some(b)) => !is_at_or_above(version, b)?,
            (Some(a), None) => is_at_or_above(version, a)?,
            (None, None) => false,
        };
        if hit {
            let ids = v
                .cves
                .as_ref()
                .ok_or_else(|| exception("NullPointerException: no identifiers"))?;
            cves.extend(ids);
            info.extend(&v.info);
            risk = risk.max(v.risk);
        }
    }
    if risk <= 0 {
        return Ok(None);
    }
    Ok(Some(VulnData {
        risk,
        cves: java_hash_set(cves)?,
        info: java_hash_set(info)?,
    }))
}

struct Found {
    library: String,
    version: String,
    data: Option<VulnData>,
    evidence: String,
    other: Option<String>,
}

fn scan(
    repo: &Repo,
    kind: fn(&Entry) -> &[Pattern],
    input: &str,
) -> Result<Option<Found>, RuleError> {
    for entry in &repo.entries {
        for p in kind(entry) {
            let Some((all, version)) = find(p, input)? else {
                continue;
            };
            if let Some(data) = vulnerable(&entry.vulns, version)? {
                return Ok(Some(Found {
                    library: entry.name.clone(),
                    version: version.unwrap_or_default().to_owned(),
                    data: Some(data),
                    evidence: all.to_owned(),
                    other: None,
                }));
            }
        }
    }
    Ok(None)
}

fn scan_hash(repo: &Repo, hash: &str) -> Result<Option<Found>, RuleError> {
    for entry in &repo.entries {
        for (key, version) in &entry.hashes {
            if hash.eq_ignore_ascii_case(key) {
                return Ok(Some(Found {
                    library: entry.name.clone(),
                    version: version.clone(),
                    data: vulnerable(&entry.vulns, Some(version))?,
                    evidence: String::new(),
                    other: Some(messages::format("retire.rule.otherinfo.hash", &[key])),
                }));
            }
        }
    }
    Ok(None)
}

/// `URI.getName()`: the last raw path segment, `URLCodec.decodeUrl` then UTF-8; `None` where
/// it throws (invalid escape) or there is no path.
fn file_name(raw_path: Option<&str>) -> Option<String> {
    let path = raw_path?;
    let name = &path[path.rfind('/').map_or(0, |i| i + 1)..];
    let ascii: Vec<u8> = name
        .chars()
        .map(|c| if c.is_ascii() { c as u8 } else { b'?' })
        .collect();
    let mut bytes = Vec::with_capacity(ascii.len());
    let mut i = 0;
    while i < ascii.len() {
        match ascii[i] {
            b'+' => bytes.push(b' '),
            b'%' => {
                let digit = |at: usize| ascii.get(at).and_then(|&b| (b as char).to_digit(16));
                bytes.push((digit(i + 1)? << 4 | digit(i + 2)?) as u8);
                i += 2;
            }
            b => bytes.push(b),
        }
        i += 1;
    }
    Some(java_utf8(&bytes))
}

fn sha1_hex(data: &[u8]) -> String {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&((data.len() as u64).wrapping_mul(8)).to_be_bytes());
    for block in msg.chunks(64) {
        let mut w = [0u32; 80];
        for (i, word) in block.chunks(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            (e, d, c, b, a) = (d, c, b.rotate_left(30), a, t);
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }
    h.iter().map(|x| format!("{x:08x}")).collect()
}

/// `Repo.scanJS(msg, source)`.
fn scan_js(repo: &Repo, msg: &HttpMessage, source: &Source) -> Result<Option<Found>, RuleError> {
    let uri = msg.request_header.uri().to_string();
    let file = file_name(msg.request_header.uri().escaped_path());
    let content = if msg.response_header.is_html() {
        let mut c = String::new();
        for script in source.all_elements_named("script") {
            c.push_str(&script.text());
            c.push('\n');
        }
        c
    } else {
        msg.response_body.to_string()?.to_owned()
    };
    if let Some(dc) = repo.dont_check.map(|i| &repo.entries[i]) {
        let mut inputs = vec![(&dc.uri, uri.as_str()), (&dc.filecontent, &content)];
        if let Some(f) = &file {
            inputs.push((&dc.filename, f));
        }
        for (pats, input) in inputs {
            for p in pats {
                if find_any(p, input)? {
                    return Ok(None);
                }
            }
        }
    } else {
        return Err(exception("NullPointerException: no 'dont check' entry"));
    }
    if let Some(r) = scan(repo, |e| &e.uri, &uri)? {
        return Ok(Some(r));
    }
    if let Some(f) = &file
        && let Some(r) = scan(repo, |e| &e.filename, f)?
    {
        return Ok(Some(r));
    }
    if let Some(r) = scan(repo, |e| &e.filecontent, &content)? {
        return Ok(Some(r));
    }
    scan_hash(repo, &sha1_hex(msg.response_body.bytes()))
}

/// `dontcheck`'s `find()`, which never reads a group.
fn find_any(p: &Pattern, s: &str) -> Result<bool, RuleError> {
    match p {
        Pattern::Plain(re) => Ok(re.is_match(s)),
        _ => Ok(find(p, s)?.is_some()),
    }
}

#[derive(Default)]
pub struct Retire;

impl PassiveScanRule for Retire {
    fn plugin_id(&self) -> i32 {
        10003
    }

    fn name(&self) -> String {
        messages::string("retire.rule.name")
    }

    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        Some(BTreeMap::from(
            ALERT_TAGS.map(|(k, v)| (k.to_owned(), v.to_owned())),
        ))
    }

    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
        source: &Source,
    ) -> Result<(), RuleError> {
        if !cx.is_page_200(msg) {
            return Ok(());
        }
        let repo = repo()?;
        if !msg.response_header.is_html() && !msg.response_header.is_java_script() {
            return Ok(());
        }
        let Some(found) = scan_js(repo, msg, source)? else {
            return Ok(());
        };
        let (risk, cves, info) = match &found.data {
            Some(d) => (d.risk, &d.cves[..], &d.info[..]),
            None => (RISK_MEDIUM, &[][..], &[][..]),
        };
        let mut other =
            messages::format("retire.rule.otherinfo", &[&found.library, &found.version]);
        for cve in cves {
            other.push_str(cve);
            other.push('\n');
        }
        if let Some(o) = found.other.as_deref().filter(|o| !o.is_empty()) {
            other.push_str(o);
            other.push('\n');
        }
        for i in info {
            other.push_str(i);
            other.push('\n');
        }
        let mut tags: BTreeMap<String, String> = cves
            .iter()
            .map(|c| (c.clone(), format!("https://nvd.nist.gov/vuln/detail/{c}")))
            .collect();
        tags.extend(self.alert_tags().unwrap_or_default());
        let alert = cx
            .new_alert()
            .set_risk(risk)
            .set_confidence(CONFIDENCE_MEDIUM)
            .set_name(messages::string("retire.alert.name"))
            .set_description(messages::string("retire.rule.desc"))
            .set_other_info(other)
            .set_tags(Some(tags))
            .set_reference(messages::string("retire.rule.references"))
            .set_solution(messages::string("retire.rule.soln"))
            .set_evidence(java_trim(&found.evidence))
            .set_cwe_id(1395);
        cx.raise(alert)
    }
}

const ALERT_TAGS: [(&str, &str); 6] = [
    (
        "OWASP_2025_A03",
        "https://owasp.org/Top10/2025/A03_2025-Software_Supply_Chain_Failures/",
    ),
    (
        "OWASP_2021_A06",
        "https://owasp.org/Top10/2021/A06_2021-Vulnerable_and_Outdated_Components/",
    ),
    (
        "OWASP_2017_A09",
        "https://owasp.org/www-project-top-ten/2017/A9_2017-Using_Components_with_Known_Vulnerabilities.html",
    ),
    ("POLICY_PENTEST", ""),
    ("POLICY_DEV_STD", ""),
    ("POLICY_QA_STD", ""),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_used_pattern_translates() {
        let repo = repo().unwrap_or_else(|_| panic!("repository loads"));
        let (mut plain, mut special) = (0, 0);
        for e in &repo.entries {
            for p in e.uri.iter().chain(&e.filename).chain(&e.filecontent) {
                match p {
                    Pattern::Plain(re) => {
                        assert!(re.captures_len() >= 2 || e.name == DONT_CHECK_NAME);
                        plain += 1;
                    }
                    Pattern::Backref(_) | Pattern::Lookbehind(..) => special += 1,
                    Pattern::Untranslated(p) => panic!("{}: untranslated {p}", e.name),
                }
            }
        }
        assert_eq!(special, 2);
        assert!(plain > 300, "{plain}");
    }

    #[test]
    fn special_patterns_match_like_java() {
        let repo = repo().unwrap_or_else(|_| panic!("repository loads"));
        let jq = &repo.entries.iter().find(|e| e.name == "jquery").unwrap();
        let p = jq
            .filecontent
            .iter()
            .find(|p| matches!(p, Pattern::Backref(_)))
            .unwrap();
        let pad = "x".repeat(60);
        let s = format!("a=\"1.2.3\",{pad}e.fn=e.prototype={{jquery:");
        let (all, v) = find(p, &s).ok().flatten().unwrap();
        assert_eq!((all, v), (&s[1..], Some("1.2.3")));
        let s = format!("a=\"1.2.3\",{pad}e.fn=t.prototype={{jquery:");
        assert!(find(p, &s).ok().flatten().is_none());
        assert_eq!(sha1_hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(sha1_hex(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert!(is_at_or_above("1.10.0", "1.9.9").unwrap());
        assert!(!is_at_or_above("1.2.0-beta", "1.2.0").unwrap());
        assert!(!is_good_candidate("0.0.0") && !is_good_candidate("abc"));
    }
}
