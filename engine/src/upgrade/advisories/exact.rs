//! Trivy 0.77.0 matches installed npm prereleases with go-npm-version (prereleases included),
//! RubyGems prereleases with go-gem-version, and Cargo, Pub, Hex and Swift versions with
//! go-version, whose parts the other two share (all Apache-2.0, see
//! engine/src/image/trivy.LICENSE).
//! These are ports of that behaviour. Input outside the grammar both accept returns None, so the
//! package stays on Trivy.

use super::Advisory;
use std::cmp::Ordering::{self, Equal, Greater, Less};

#[derive(Clone, Debug, PartialEq)]
enum Part {
    Num(u64),
    // go-version's String sorts after numbers and PreString before them.
    Str(String),
    Pre(String),
    Any,
}

impl Part {
    fn new(s: &str) -> Option<Self> {
        Some(match s {
            "" => return None,
            "*" | "x" | "X" => Part::Any,
            _ if s.bytes().all(|b| b.is_ascii_digit()) => Part::Num(digits(s)?),
            _ => Part::Str(s.into()),
        })
    }

    fn any(&self) -> bool {
        matches!(self, Part::Any)
    }

    fn null(&self) -> bool {
        matches!(self, Part::Num(0)) || matches!(self, Part::Str(s) | Part::Pre(s) if s.is_empty())
    }

    fn cmp(&self, other: &Self) -> Ordering {
        use Part::*;
        match (self, other) {
            _ if self == other => Equal,
            (Any, _) | (_, Any) => Equal,
            (Num(a), Num(b)) => a.cmp(b),
            (Num(_), Str(_)) | (Pre(_), Num(_)) => Less,
            (Num(_), Pre(_)) | (Str(_), Num(_)) => Greater,
            (Str(a) | Pre(a), Str(b) | Pre(b)) => a.as_bytes().cmp(b.as_bytes()),
        }
    }
}

// Go's strconv rejects values above u64; longer runs would take another branch there.
fn digits(s: &str) -> Option<u64> {
    (s.len() <= 18).then(|| s.parse().ok())?
}

/// `nil` keeps Go's distinction between a nil slice and an empty one: reflect.DeepEqual treats
/// them as different, which changes prerelease ordering after a bump.
#[derive(Clone, Debug, PartialEq)]
struct Parts {
    items: Vec<Part>,
    nil: bool,
}

impl Parts {
    fn any(&self) -> bool {
        self.items.iter().any(Part::any)
    }

    fn null(&self) -> bool {
        self.any() || self.items.is_empty()
    }

    fn cmp(&self, other: &Self) -> Ordering {
        if other.any() || self == other {
            return Equal;
        }
        for i in 0..self.items.len().max(other.items.len()) {
            let (Some(l), Some(r)) = (self.items.get(i), other.items.get(i)) else {
                return if i < self.items.len() { Greater } else { Less };
            };
            if l.any() || r.any() {
                return Equal;
            }
            let order = l.cmp(r);
            if order != Equal {
                return order;
            }
        }
        Equal
    }
}

fn prerelease(a: &Parts, b: &Parts) -> Ordering {
    if a == b || a.any() || b.any() {
        Equal
    } else if a.null() {
        Greater
    } else if b.null() {
        Less
    } else {
        a.cmp(b)
    }
}

#[derive(Clone, Debug)]
struct Semver {
    core: [Part; 3],
    pre: Parts,
}

impl Semver {
    fn cmp(&self, other: &Self) -> Ordering {
        for (a, b) in self.core.iter().zip(&other.core) {
            let order = a.cmp(b);
            if order != Equal || a.any() || b.any() {
                return order;
            }
        }
        prerelease(&self.pre, &other.pre)
    }

    fn is_pre(&self) -> bool {
        !self.pre.null()
    }

    fn bump(&self, level: usize) -> Option<Self> {
        let Part::Num(n) = self.core[level] else {
            return None;
        };
        let mut core = self.core.clone();
        core[level] = Part::Num(n.checked_add(1)?);
        for part in &mut core[level + 1..] {
            *part = Part::Num(0);
        }
        Some(Self {
            core,
            pre: Parts {
                items: Vec::new(),
                nil: false,
            },
        })
    }

    fn unbounded(&self) -> Self {
        let mut v = self.clone();
        v.core[0] = Part::Num(u64::MAX);
        v
    }

    fn tilde(&self) -> Option<Self> {
        if self.core[0].any() {
            Some(self.unbounded())
        } else if self.core[1].any() {
            self.bump(0)
        } else {
            self.bump(1)
        }
    }

    fn caret(&self) -> Option<Self> {
        match &self.core {
            [Part::Any, ..] => Some(self.unbounded()),
            [Part::Num(major), ..] if *major != 0 => self.bump(0),
            [_, Part::Any, _] => self.bump(0),
            [_, Part::Num(minor), _] if *minor != 0 => self.bump(1),
            [_, _, Part::Any] => self.bump(1),
            _ => self.bump(2),
        }
    }
}

fn identifiers(s: &str) -> Option<Vec<&str>> {
    let ids: Vec<_> = s.split('.').collect();
    ids.iter()
        .all(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        .then_some(ids)
}

fn installed_npm(s: &str) -> Option<Semver> {
    let (s, build) = s.split_once('+').unwrap_or((s, ""));
    if s.contains('+') || (!build.is_empty() && identifiers(build).is_none()) {
        return None;
    }
    let (core, pre) = s.split_once('-').unwrap_or((s, ""));
    let strict = |id: &str| id == "0" || !id.starts_with('0');
    let mut parts = core.split('.');
    let mut number = || {
        let id = parts.next()?;
        (!id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()) && strict(id))
            .then(|| digits(id))?
    };
    let core = [number()?, number()?, number()?];
    if parts.next().is_some() {
        return None;
    }
    let pre = if pre.is_empty() && !s.contains('-') {
        Parts {
            items: Vec::new(),
            nil: true,
        }
    } else {
        let mut items = Vec::new();
        for id in identifiers(pre)? {
            let numeric = id.bytes().all(|b| b.is_ascii_digit());
            if numeric && !strict(id) {
                return None;
            }
            match Part::new(id)? {
                Part::Any => return None,
                part => items.push(part),
            }
        }
        Parts { items, nil: false }
    };
    Some(Semver {
        core: core.map(Part::Num),
        pre,
    })
}

const SPACE: &[char] = &[' ', '\t', '\n', '\r', '\x0c'];

/// One `||` alternative as `(operator, version)` pairs: the strings Go's validation and
/// FindAllString agree on. Operators are tried longest first, as no shorter operator can be
/// followed by a version there.
fn comparators<'a>(
    group: &'a str,
    ops: &[&'a str],
    version: fn(&str) -> usize,
) -> Option<Vec<(&'a str, &'a str)>> {
    let mut rest = group.trim_start_matches(SPACE);
    let mut found = Vec::new();
    while !rest.is_empty() {
        let op = ops
            .iter()
            .copied()
            .find(|op| rest.starts_with(op))
            .unwrap_or("");
        let after = rest[op.len()..].trim_start_matches(SPACE);
        let len = version(after);
        if len == 0 {
            return None;
        }
        found.push((op, &after[..len]));
        rest = after[len..].trim_start_matches(SPACE);
        if let Some(next) = rest.strip_prefix(',') {
            rest = next.trim_start_matches(SPACE);
        }
    }
    (!found.is_empty()).then_some(found)
}

fn run(s: &str, allowed: fn(u8) -> bool) -> usize {
    s.bytes().take_while(|&b| allowed(b)).count()
}

fn npm_version(s: &str) -> usize {
    let number = |b: u8| b.is_ascii_digit() || b"xX*|".contains(&b);
    let ident = |b: u8| b.is_ascii_alphanumeric() || b == b'-';
    let mut at = run(s, number);
    if at == 0 {
        return 0;
    }
    for _ in 0..2 {
        if s[at..].starts_with('.') && run(&s[at + 1..], number) > 0 {
            at += 1 + run(&s[at + 1..], number);
        }
    }
    for sign in ['-', '+'] {
        if s[at..].starts_with(sign) && run(&s[at + 1..], ident) > 0 {
            at += 1 + run(&s[at + 1..], ident);
            while s[at..].starts_with('.') && run(&s[at + 1..], ident) > 0 {
                at += 1 + run(&s[at + 1..], ident);
            }
        }
    }
    at
}

fn npm_constraint(op: &str, raw: &str) -> Option<(&'static str, Semver)> {
    let op = match op {
        "" | "=" | "==" => "=",
        "=>" | ">=" => ">=",
        "=<" | "<=" => "<=",
        ">" => ">",
        "<" => "<",
        "~" => "~",
        "^" => "^",
        _ => return None,
    };
    let raw = raw.split_once('+').map_or(raw, |(v, _)| v);
    let (core, pre) = match raw.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (raw, None),
    };
    let mut parts = core.split('.');
    let mut core = [Part::Any, Part::Any, Part::Any];
    for slot in &mut core {
        if let Some(id) = parts.next() {
            // go-version reads a mixed run such as `1x` as a string.
            *slot = match Part::new(id)? {
                Part::Str(_) => return None,
                part => part,
            };
        }
    }
    let pre = match pre {
        None => Parts {
            items: Vec::new(),
            nil: true,
        },
        Some(pre) => Parts {
            items: pre.split('.').map(Part::new).collect::<Option<_>>()?,
            nil: false,
        },
    };
    Some((op, Semver { core, pre }))
}

fn npm(installed: &str, constraint: &str) -> Option<bool> {
    let v = installed_npm(installed)?;
    let mut groups = Vec::new();
    for group in constraint.split("||") {
        if group.contains('|') {
            return None;
        }
        let ops = [">=", "=>", "<=", "=<", "==", ">", "<", "=", "~", "^"];
        let mut parsed = Vec::new();
        for (op, raw) in comparators(group, &ops, npm_version)? {
            parsed.push(npm_constraint(op, raw)?);
        }
        groups.push(parsed);
    }
    let mut matched = false;
    for group in groups {
        let mut all = true;
        for (op, c) in group {
            // go-npm-version's preCheck, with prereleases included.
            if c.is_pre() && c.core.iter().any(Part::any) {
                all = false;
                continue;
            }
            let order = v.cmp(&c);
            all &= match op {
                "=" => order == Equal,
                ">" => order == Greater,
                "<" => order == Less,
                ">=" => order != Less,
                "<=" => order != Greater,
                "~" => order != Less && v.cmp(&c.tilde()?) == Less,
                "^" => order != Less && v.cmp(&c.caret()?) == Less,
                _ => return None,
            };
        }
        matched |= all;
    }
    Some(matched)
}

#[derive(Clone, Debug)]
struct Gem {
    text: String,
    numeric: Vec<Part>,
    strings: Vec<Part>,
}

fn gem_version(s: &str) -> usize {
    let mut at = run(s, |b| b.is_ascii_digit());
    if at == 0 {
        return 0;
    }
    while s[at..].starts_with('.') && run(&s[at + 1..], |b| b.is_ascii_alphanumeric()) > 0 {
        at += 1 + run(&s[at + 1..], |b| b.is_ascii_alphanumeric());
    }
    at
}

impl Gem {
    fn new(s: &str) -> Option<Self> {
        if s.is_empty() || gem_version(s) != s.len() {
            return None;
        }
        let mut numeric = Vec::new();
        let mut strings = Vec::new();
        let bytes = s.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let segment = if bytes[i].is_ascii_digit() {
                let len = run(&s[i..], |b| b.is_ascii_digit());
                let part = Part::Num(digits(&s[i..i + len])?);
                i += len;
                part
            } else if bytes[i].is_ascii_alphabetic() {
                // The segment pattern `[0-9]+|[a-zA-Z]` matches one letter at a time.
                i += 1;
                Part::Pre(s[i - 1..i].into())
            } else {
                i += 1;
                continue;
            };
            if strings.is_empty() && matches!(segment, Part::Num(_)) {
                numeric.push(segment);
            } else {
                strings.push(segment);
            }
        }
        Some(Self {
            text: s.into(),
            numeric,
            strings,
        })
    }

    fn canonical(&self) -> Vec<Part> {
        let trim = |parts: &[Part]| {
            let end = parts.iter().rposition(|p| !p.null()).map_or(0, |i| i + 1);
            parts[..end].to_vec()
        };
        let mut all = trim(&self.numeric);
        all.extend(trim(&self.strings));
        all
    }

    fn cmp(&self, other: &Self) -> Ordering {
        if self.text == other.text {
            return Equal;
        }
        let (a, b) = (self.canonical(), other.canonical());
        for i in 0..a.len().max(b.len()) {
            let zero = Part::Num(0);
            let order = a.get(i).unwrap_or(&zero).cmp(b.get(i).unwrap_or(&zero));
            if order != Equal {
                return order;
            }
        }
        Equal
    }

    fn release(&self) -> Self {
        let text = self
            .numeric
            .iter()
            .map(|p| match p {
                Part::Num(n) => n.to_string(),
                _ => unreachable!("numeric segments are numbers"),
            })
            .collect::<Vec<_>>()
            .join(".");
        Self {
            text,
            numeric: self.numeric.clone(),
            strings: Vec::new(),
        }
    }

    fn bump(&self) -> Option<Self> {
        let last = self.numeric.len().max(2);
        let mut numeric = self.numeric[..last - 1].to_vec();
        let Part::Num(n) = numeric[last - 2] else {
            return None;
        };
        numeric[last - 2] = Part::Num(n.checked_add(1)?);
        Some(
            Self {
                text: String::new(),
                numeric,
                strings: Vec::new(),
            }
            .release(),
        )
    }
}

fn gem(installed: &str, constraint: &str) -> Option<bool> {
    let v = Gem::new(installed)?;
    let mut groups = Vec::new();
    for group in constraint.split("||") {
        if group.contains(['|', '-']) {
            return None;
        }
        let ops = [">=", "=>", "<=", "=<", "==", "!=", "~>", ">", "<", "="];
        let mut parsed = Vec::new();
        for (op, raw) in comparators(group, &ops, gem_version)? {
            parsed.push((op, Gem::new(raw)?));
        }
        groups.push(parsed);
    }
    let mut matched = false;
    for group in groups {
        let mut all = true;
        for (op, c) in group {
            let order = v.cmp(&c);
            all &= match op {
                "" | "=" | "==" => order == Equal,
                "!=" => order != Equal,
                ">" => order == Greater,
                "<" => order == Less,
                ">=" | "=>" => order != Less,
                "<=" | "=<" => order != Greater,
                "~>" => order != Less && v.release().cmp(&c.bump()?) == Less,
                _ => return None,
            };
        }
        matched |= all;
    }
    Some(matched)
}

#[derive(Clone, Debug)]
struct Generic {
    segments: Vec<u64>,
    pre: Parts,
}

fn generic_version(s: &str) -> usize {
    let digit = |b: u8| b.is_ascii_digit();
    let ident = |b: u8| b.is_ascii_alphanumeric() || b == b'-';
    let mut at = usize::from(s.starts_with('v'));
    if run(&s[at..], digit) == 0 {
        return 0;
    }
    at += run(&s[at..], digit);
    while s[at..].starts_with('.') && run(&s[at + 1..], digit) > 0 {
        at += 1 + run(&s[at + 1..], digit);
    }
    let dash = usize::from(s[at..].starts_with('-'));
    let next = s[at + dash..].bytes().next();
    if next.is_some_and(|b| b.is_ascii_alphabetic() || dash == 1 && b.is_ascii_digit()) {
        at += dash + run(&s[at + dash..], ident);
        while s[at..].starts_with('.') && run(&s[at + 1..], ident) > 0 {
            at += 1 + run(&s[at + 1..], ident);
        }
    } else if dash == 1 {
        return 0;
    }
    if s[at..].starts_with('+') && run(&s[at + 1..], ident) > 0 {
        at += 1 + run(&s[at + 1..], ident);
        while s[at..].starts_with('.') && run(&s[at + 1..], ident) > 0 {
            at += 1 + run(&s[at + 1..], ident);
        }
    }
    // go-version also accepts `~` inside these identifiers.
    if s[at..].starts_with('~') { 0 } else { at }
}

impl Generic {
    fn new(s: &str) -> Option<Self> {
        if s.is_empty() || generic_version(s) != s.len() {
            return None;
        }
        let s = s.strip_prefix('v').unwrap_or(s);
        let s = s.split_once('+').map_or(s, |(version, _)| version);
        let end = s
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(s.len());
        let pre = &s[end..];
        let pre = pre.strip_prefix('-').unwrap_or(pre);
        let items = if pre.is_empty() {
            Vec::new()
        } else {
            pre.split('.').map(Part::new).collect::<Option<Vec<_>>>()?
        };
        if items.iter().any(Part::any) {
            return None;
        }
        Some(Self {
            segments: s[..end].split('.').map(digits).collect::<Option<_>>()?,
            pre: Parts {
                nil: items.is_empty(),
                items,
            },
        })
    }

    fn cmp(&self, other: &Self) -> Ordering {
        for i in 0..self.segments.len().max(other.segments.len()) {
            let part = |v: &Self| v.segments.get(i).copied().unwrap_or(0);
            let order = part(self).cmp(&part(other));
            if order != Equal {
                return order;
            }
        }
        prerelease(&self.pre, &other.pre)
    }

    fn bump(&self, at: usize, keep: bool) -> Option<Self> {
        let mut v = self.clone();
        v.segments[at] = v.segments[at].checked_add(1)?;
        v.segments[at + 1..].fill(0);
        if !keep {
            v.pre = Parts {
                items: Vec::new(),
                nil: false,
            };
        }
        Some(v)
    }

    fn pessimistic(&self) -> Option<Self> {
        match self.segments.len() {
            // go-version keeps the prerelease when it bumps the last segment here.
            1 => self.bump(0, true),
            n => self.bump(n - 2, false),
        }
    }

    fn tilde(&self) -> Option<Self> {
        match self.segments.len() {
            2 => self.bump(1, true),
            _ => self.pessimistic(),
        }
    }

    fn caret(&self) -> Option<Self> {
        let last = self.segments.len() - 1;
        self.bump(
            self.segments.iter().position(|&n| n != 0).unwrap_or(last),
            false,
        )
    }
}

fn generic(installed: &str, constraint: &str) -> Option<bool> {
    let v = Generic::new(installed)?;
    let mut groups = Vec::new();
    for group in constraint.split("||") {
        if group.contains('|') {
            return None;
        }
        let ops = [
            ">=", "=>", "<=", "=<", "==", "!=", "~>", ">", "<", "=", "~", "^",
        ];
        let mut parsed = Vec::new();
        for (op, raw) in comparators(group, &ops, generic_version)? {
            parsed.push((op, Generic::new(raw)?));
        }
        groups.push(parsed);
    }
    let mut matched = false;
    for group in groups {
        let mut all = true;
        for (op, c) in group {
            let order = v.cmp(&c);
            all &= match op {
                "" | "=" | "==" => order == Equal,
                "!=" => order != Equal,
                ">" => order == Greater,
                "<" => order == Less,
                ">=" | "=>" => order != Less,
                "<=" | "=<" => order != Greater,
                "~>" => order != Less && v.cmp(&c.pessimistic()?) == Less,
                "~" => order != Less && v.cmp(&c.tilde()?) == Less,
                "^" => order != Less && v.cmp(&c.caret()?) == Less,
                _ => return None,
            };
        }
        matched |= all;
    }
    Some(matched)
}

/// Trivy's match of a locked crate against a `Cargo.toml` requirement, with go-version's semver
/// package. Unlike the npm comparer it leaves out prereleases the requirement doesn't name.
pub(crate) fn cargo(installed: &str, constraint: &str) -> Option<bool> {
    let v = installed_npm(installed)?;
    let bare;
    let constraint = if Generic::new(constraint).is_some() {
        bare = format!("^{constraint}");
        &bare
    } else if constraint.starts_with('~') || constraint.contains(['=', '<', '>', '^', '*', ',']) {
        constraint
    } else {
        return None;
    };
    if constraint.contains('|') {
        return None;
    }
    let ops = [">=", "=>", "<=", "=<", "==", ">", "<", "=", "~", "^"];
    let mut all = true;
    for (op, raw) in comparators(constraint, &ops, npm_version)? {
        let (op, c) = npm_constraint(op, raw)?;
        let any = c.core.iter().any(Part::any);
        if (v.is_pre() && !c.is_pre()) || (c.is_pre() && any) {
            all = false;
            continue;
        }
        let order = v.cmp(&c);
        all &= match op {
            "=" => order == Equal,
            ">" => order == Greater,
            "<" => {
                let mut min = c.clone();
                for part in &mut min.core {
                    if part.any() {
                        *part = Part::Num(0);
                    }
                }
                v.cmp(&min) == Less
            }
            ">=" => order != Less,
            "<=" => order != Greater,
            "~" => order != Less && v.cmp(&c.tilde()?) == Less,
            "^" => order != Less && v.cmp(&c.caret()?) == Less,
            _ => return None,
        };
    }
    Some(all)
}

/// Trivy's `IsVulnerable` for an installed version, or None to leave it to Trivy.
pub(super) fn affects(eco: &str, installed: &str, adv: &Advisory) -> Option<bool> {
    let check = |ranges: &[&String]| {
        let joined = ranges
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(" || ");
        match eco {
            "npm" => npm(installed, &joined),
            "gem" => gem(installed, &joined),
            "cargo" | "pub" | "hex" | "swift" => generic(installed, &joined),
            _ => None,
        }
    };
    let mut matched = false;
    if !adv.vulnerable_versions.is_empty() {
        matched = check(&adv.vulnerable_versions.iter().collect::<Vec<_>>())?;
        if !matched {
            return Some(false);
        }
    }
    let secure: Vec<_> = adv
        .patched_versions
        .iter()
        .chain(&adv.unaffected_versions)
        .collect();
    if secure.is_empty() {
        return Some(matched);
    }
    Some(!check(&secure)?)
}

/// Whether these ports match `version`: npm, RubyGems and Pub prereleases outside Trivy's supplier
/// buckets, Cargo versions with a prerelease or build, and every Hex or Swift version they parse.
pub(in crate::upgrade) fn handled(eco: &str, version: &str) -> bool {
    match eco {
        // Seal Security publishes npm builds as `-spN` and RubyGems builds as `.0.1.spN`.
        "npm" => {
            installed_npm(version).is_some_and(|v| v.is_pre())
                && !version.rsplit_once("-sp").is_some_and(|(_, n)| {
                    n.split('p')
                        .all(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
                })
        }
        "gem" => {
            Gem::new(version).is_some_and(|v| !v.strings.is_empty()) && !version.contains(".sp")
        }
        "cargo" => version.contains(['-', '+']) && Generic::new(version).is_some(),
        "pub" => Generic::new(version).is_some_and(|v| !v.pre.null()),
        "hex" | "swift" => Generic::new(version).is_some(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prereleases_follow_the_go_comparers() {
        for (installed, constraint, expected) in [
            ("2.0.0-beta11", "<2.0.0", Some(true)),
            ("2.0.0-beta11", ">=2.0.0-beta.2", Some(true)),
            // go-npm-version bumps to 2.0.0 with an empty, non-nil prerelease, not node-semver's 2.0.0-0.
            ("2.0.0-beta11", "^1.2.3", Some(true)),
            ("1.3.0-rc.1", "~1.2.3", Some(true)),
            ("1.2.3-alpha", "1.2.x", Some(true)),
            ("1.2.3-alpha", "<1.2.3-beta", Some(true)),
            ("1.2.3-alpha.10", "<1.2.3-alpha.9", Some(false)),
            ("1.2.3-1", "<1.2.3-alpha", Some(true)),
            ("1.2.3-beta", ">= 1.0.0, < 1.2.3", Some(true)),
            ("1.2.3-beta", "~>1.2", None),
            ("1.2.3-beta", "1.2.3 - 2.0.0", None),
            ("1.2.3-beta", "<1.2.3.4", None),
            ("1.2.3-beta", "<v1.2.4", None),
            ("01.2.3-beta", "<2", None),
        ] {
            assert_eq!(
                npm(installed, constraint),
                expected,
                "{installed} {constraint}"
            );
        }
        for (installed, constraint, expected) in [
            ("5.2.0.beta2", "< 5.2.0", Some(true)),
            ("5.2.0.beta2", ">= 5.2.0.beta1, < 5.2.0.rc1", Some(true)),
            ("5.2.0.beta2", "~> 5.1.4", Some(false)),
            ("5.2.0.beta2", "~> 5.2.0.beta1", Some(true)),
            ("3.2.9.rc2", "~> 3.2.8", Some(true)),
            ("3.2.9.rc2", ">= 3.2.9", Some(false)),
            ("1.0.beta10", "< 1.0.beta2", Some(false)),
            ("1.0.0.a", "= 1.0.a", Some(true)),
            ("4.2.0.rc1", "!= 4.2.0.rc1", Some(false)),
            ("4.2.0.rc1", "> 4.2.0-1", None),
            ("4.2.0.rc1", "< 4.2.", None),
        ] {
            assert_eq!(
                gem(installed, constraint),
                expected,
                "{installed} {constraint}"
            );
        }
        for (installed, constraint, expected) in [
            ("1.1.3+spec-1.1.0", "<1.1.3", Some(false)),
            ("1.1.3+spec-1.1.0", "=1.1.3", Some(true)),
            ("0.1.0-rc.1", ">= 0.1.0", Some(false)),
            ("0.1.0-rc.1", "< 0.1.0", Some(true)),
            ("1.0.0-beta.3", "<1.0.0-beta.10", Some(true)),
            ("2.0.0-beta", "^1.2.3", Some(true)),
            ("2.0.0", "^1.2.3", Some(false)),
            ("0.0.4", "^0.0.3", Some(false)),
            ("1.2.9", "~> 1.2.3", Some(true)),
            ("1.9", "~> 1.2", Some(true)),
            ("1.3.0", "~ 1.2", Some(false)),
            ("5.0", ">= 4.9, < 5.0.0", Some(false)),
            ("1.0.0", ">= 0.9.0 < 0.9.5 || = v1.0", Some(true)),
            ("1.0.0", "< 2.0~a", None),
            ("1.0.0", "< 1.0.x", None),
            ("1.0.0", "< 1.0.0--a", None),
            ("1.0.0-x", "< 1.0.0", None),
        ] {
            assert_eq!(
                generic(installed, constraint),
                expected,
                "{installed} {constraint}"
            );
        }
        assert!(handled("cargo", "0.3.0+sdk-1.3.268.0") && !handled("cargo", "1.0.0"));
        assert!(handled("npm", "2.0.0-beta11") && !handled("npm", "2.0.0"));
        assert!(!handled("npm", "1.2.3-sp1") && !handled("npm", "1.2.3-sp2p1"));
        assert!(handled("npm", "1.2.3-spx"));
        assert!(handled("gem", "5.2.0.beta2") && !handled("gem", "5.2.0"));
        assert!(!handled("gem", "1.2.0.0.1.sp1"));
    }
}
