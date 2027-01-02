//! Trivy 0.77.0 matches installed versions with go-npm-version (prereleases included),
//! go-gem-version, go-pep440-version, go-mvn-version and, for every other ecosystem, go-version,
//! whose parts the first three share (all Apache-2.0, see engine/src/image/trivy.LICENSE).
//! These are ports of that behaviour. Input outside the ported grammar returns None, so the
//! package stays on Trivy.

use super::Advisory;
use regex::Regex;
use std::{
    cmp::Ordering::{self, Equal, Greater, Less},
    sync::LazyLock,
};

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

/// Whether every comparator of some `||` alternative passes `test`.
fn check(
    constraint: &str,
    ops: &[&str],
    version: fn(&str) -> usize,
    test: impl Fn(&str, &str) -> Option<bool>,
) -> Option<bool> {
    let mut matched = false;
    for group in constraint.split("||") {
        if group.contains('|') {
            return None;
        }
        let mut all = true;
        for (op, raw) in comparators(group, ops, version)? {
            all &= test(op, raw)?;
        }
        matched |= all;
    }
    Some(matched)
}

fn holds(op: &str, order: Ordering) -> Option<bool> {
    Some(match op {
        "" | "=" | "==" => order == Equal,
        "!=" => order != Equal,
        ">" => order == Greater,
        "<" => order == Less,
        ">=" | "=>" => order != Less,
        "<=" | "=<" => order != Greater,
        _ => return None,
    })
}

fn npm_version(s: &str) -> usize {
    let number = |b: u8| b.is_ascii_digit() || b"xX*|".contains(&b);
    let ident = |b: u8| b.is_ascii_alphanumeric() || b == b'-';
    let prefix = usize::from(s.starts_with('v'));
    let mut at = prefix + run(&s[prefix..], number);
    if at == prefix {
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
    let raw = raw.strip_prefix('v').unwrap_or(raw);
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

pub(crate) fn npm(installed: &str, constraint: &str) -> Option<bool> {
    let v = installed_npm(installed)?;
    let ops = [">=", "=>", "<=", "=<", "==", ">", "<", "=", "~", "^"];
    check(constraint, &ops, npm_version, |op, raw| {
        let (op, c) = npm_constraint(op, raw)?;
        // go-npm-version's preCheck, with prereleases included.
        if c.is_pre() && c.core.iter().any(Part::any) {
            return Some(false);
        }
        let order = v.cmp(&c);
        match op {
            "~" => Some(order != Less && v.cmp(&c.tilde()?) == Less),
            "^" => Some(order != Less && v.cmp(&c.caret()?) == Less),
            _ => holds(op, order),
        }
    })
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
    let ident = |b: u8| b.is_ascii_alphanumeric() || b == b'-';
    if s[at..].starts_with('-') && run(&s[at + 1..], ident) > 0 {
        at += 1 + run(&s[at + 1..], ident);
        while s[at..].starts_with('.') && run(&s[at + 1..], ident) > 0 {
            at += 1 + run(&s[at + 1..], ident);
        }
    }
    at
}

impl Gem {
    fn new(s: &str) -> Option<Self> {
        if s.is_empty() || gem_version(s) != s.len() {
            return None;
        }
        let s = &*s.replace('-', ".pre.");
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
    let ops = [">=", "=>", "<=", "=<", "==", "!=", "~>", ">", "<", "="];
    check(constraint, &ops, gem_version, |op, raw| {
        let c = Gem::new(raw)?;
        let order = v.cmp(&c);
        match op {
            "~>" => Some(order != Less && v.release().cmp(&c.bump()?) == Less),
            _ => holds(op, order),
        }
    })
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
    if next.is_some_and(|b| b.is_ascii_alphabetic() || dash == 1 && ident(b)) {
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
    let ops = [
        ">=", "=>", "<=", "=<", "==", "!=", "~>", ">", "<", "=", "~", "^",
    ];
    check(constraint, &ops, generic_version, |op, raw| {
        let c = Generic::new(raw)?;
        let order = v.cmp(&c);
        let upper = match op {
            "~>" => c.pessimistic()?,
            "~" => c.tilde()?,
            "^" => c.caret()?,
            _ => return holds(op, order),
        };
        Some(order != Less && v.cmp(&upper) == Less)
    })
}

/// Whether go-version can't parse an installed version, such as a branch name. Trivy then reports
/// no advisory for it.
fn malformed(version: &str) -> bool {
    static VERSION: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"^v?([0-9]+(\.[0-9]+)*)",
            r"(-([0-9]+[0-9A-Za-z\-~]*(\.[0-9A-Za-z\-~]+)*)|(-?([A-Za-z\-~]+[0-9A-Za-z\-~]*(\.[0-9A-Za-z\-~]+)*)))?",
            r"(\+([0-9A-Za-z\-~]+(\.[0-9A-Za-z\-~]+)*))?$",
        ))
        .unwrap()
    });
    !VERSION.is_match(version)
}

/// One item of a Maven version. A hyphen, or a change between letters and digits, nests the rest.
#[derive(Clone, Debug)]
enum Item {
    Num(u64),
    Str(String),
    List(Vec<Item>),
}

impl Item {
    fn new(text: &str, numeric: bool) -> Self {
        if numeric {
            // Go's Atoi returns the largest int for a longer run, and go-mvn-version keeps it.
            let max = i64::MAX as u64;
            return Item::Num(text.parse().unwrap_or(max).min(max));
        }
        Item::Str(
            match text {
                "ga" | "final" | "release" => "",
                "cr" => "rc",
                _ => text,
            }
            .into(),
        )
    }

    fn null(&self) -> bool {
        match self {
            Item::Num(n) => *n == 0,
            Item::Str(s) => s.is_empty(),
            Item::List(items) => items.is_empty(),
        }
    }

    /// go-mvn-version orders qualifiers by these keys as strings.
    fn qualifier(s: &str) -> String {
        ["alpha", "beta", "milestone", "rc", "snapshot", "", "sp"]
            .iter()
            .position(|q| *q == s)
            .map_or_else(|| format!("7-{s}"), |i| i.to_string())
    }

    fn cmp_absent(&self) -> Ordering {
        match self {
            Item::Num(n) => n.cmp(&0),
            Item::Str(s) => Self::qualifier(s).cmp(&Self::qualifier("")),
            Item::List(items) => items
                .iter()
                .map(Self::cmp_absent)
                .find(|order| *order != Equal)
                .unwrap_or(Equal),
        }
    }

    fn cmp(&self, other: &Self) -> Ordering {
        use Item::*;
        match (self, other) {
            (Num(a), Num(b)) => a.cmp(b),
            (Str(a), Str(b)) => Self::qualifier(a).cmp(&Self::qualifier(b)),
            (List(a), List(b)) => (0..a.len().max(b.len()))
                .map(|i| match (a.get(i), b.get(i)) {
                    (Some(a), Some(b)) => a.cmp(b),
                    (Some(a), None) => a.cmp_absent(),
                    (None, Some(b)) => b.cmp_absent().reverse(),
                    (None, None) => Equal,
                })
                .find(|order| *order != Equal)
                .unwrap_or(Equal),
            (Num(_), _) | (List(_), Str(_)) => Greater,
            (_, Num(_)) | (Str(_), List(_)) => Less,
        }
    }
}

fn maven_version(s: &str) -> usize {
    run(s, |b| b.is_ascii_alphanumeric() || b"-~_.+".contains(&b))
}

fn maven_items(version: &str) -> Option<Item> {
    if version.len() > 256 || maven_version(version) != version.len() {
        return None;
    }
    let text = version.to_ascii_lowercase();
    let mut lists = vec![Vec::new()];
    let (mut numeric, mut start) = (false, 0);
    for (i, c) in text.bytes().enumerate() {
        let digit = c.is_ascii_digit();
        if c == b'.' || c == b'-' {
            lists.last_mut()?.push(if i == start {
                Item::Num(0)
            } else {
                Item::new(&text[start..i], numeric)
            });
            start = i + 1;
            if c == b'-' {
                lists.push(Vec::new());
            }
            continue;
        }
        if digit != numeric && i > start {
            let word = &text[start..i];
            let word = match word {
                "a" if digit => "alpha",
                "b" if digit => "beta",
                "m" if digit => "milestone",
                _ => word,
            };
            lists.last_mut()?.push(Item::new(word, numeric));
            lists.push(Vec::new());
            start = i;
        }
        numeric = digit;
    }
    if start < text.len() {
        lists.last_mut()?.push(Item::new(&text[start..], numeric));
    } else if lists.len() > 1 {
        // go-mvn-version drops the last list when a separator ends the version.
        lists.pop();
    }
    let mut nested = None;
    for mut list in lists.into_iter().rev() {
        while list.last().is_some_and(Item::null) {
            list.pop();
        }
        list.extend(nested);
        nested = Some(Item::List(list));
    }
    nested
}

fn maven(installed: &str, constraint: &str) -> Option<bool> {
    let v = maven_items(installed)?;
    let ops = [">=", "=>", "<=", "=<", "==", "!=", ">", "<", "="];
    check(constraint, &ops, maven_version, |op, raw| {
        holds(op, v.cmp(&maven_items(raw)?))
    })
}

const PEP440: &str = concat!(
    r"v?(?:(?:(?P<epoch>[0-9]+)!)?(?P<release>[0-9]+(?:\.[0-9]+)*)",
    r"(?P<pre>[-_\.]?(?P<pre_l>(a|b|c|rc|alpha|beta|pre|preview))[-_\.]?(?P<pre_n>[0-9]+)?)?",
    r"(?P<post>(?:-(?P<post_n1>[0-9]+))|(?:[-_\.]?(?P<post_l>post|rev|r)[-_\.]?(?P<post_n2>[0-9]+)?))?",
    r"(?P<dev>[-_\.]?(?P<dev_l>dev)[-_\.]?(?P<dev_n>[0-9]+)?)?)",
    r"(?:\+(?P<local>[a-z0-9]+(?:[-_\.][a-z0-9]+)*))?",
);

/// Fields in comparison order. A missing pre-release sorts last, unless only a dev part follows.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Pep440 {
    epoch: u64,
    release: Vec<u64>,
    pre: (u8, &'static str, u64),
    post: Option<u64>,
    dev: (bool, u64),
    local: bool,
}

impl Pep440 {
    /// None for a version go-pep440-version rejects.
    fn new(s: &str) -> Option<Self> {
        static VERSION: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(&format!(r"(?i)^{PEP440}$")).unwrap());
        let found = VERSION.captures(s)?;
        let number = |name| {
            found
                .name(name)
                .map_or(Some(0), |m| m.as_str().parse().ok())
        };
        let mut release = Vec::new();
        for part in found["release"].split('.') {
            release.push(part.parse().ok()?);
        }
        while release.last() == Some(&0) {
            release.pop();
        }
        let post = found.name("post").is_some();
        let dev = found.name("dev").is_some();
        let letter = found
            .name("pre_l")
            .map(|m| match m.as_str().to_ascii_lowercase().as_str() {
                "a" | "alpha" => "a",
                "b" | "beta" => "b",
                _ => "rc",
            });
        Some(Self {
            epoch: number("epoch")?,
            release,
            pre: match letter {
                Some(letter) => (1, letter, number("pre_n")?),
                None => (if dev && !post { 0 } else { 2 }, "", 0),
            },
            post: match post {
                true => Some(number("post_n1")?.max(number("post_n2")?)),
                false => None,
            },
            dev: (!dev, number("dev_n")?),
            local: found.name("local").is_some(),
        })
    }
}

fn python(installed: &str, constraint: &str) -> Option<bool> {
    // Go tries `a` before `alpha`, so its search splits some versions its validation accepts.
    static TERM: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(&format!(
            r"(?i)(?P<op>[<>]=?|!=|={{0,2}})[\t\n\f\r ]*(?P<version>{PEP440})"
        ))
        .unwrap()
    });
    static VALID: LazyLock<Regex> = LazyLock::new(|| {
        let space = r"[\t\n\f\r ]*";
        Regex::new(&format!(
            "^({space}([<>]=?|!=|={{0,2}}){space}({}){space},?)*{space}$",
            PEP440
        ))
        .unwrap()
    });
    let v = Pep440::new(installed)?;
    // Wildcards, `~=` and `===` aren't ported.
    if v.local
        || !constraint.is_ascii()
        || constraint.contains(['*', '~'])
        || constraint.contains("===")
    {
        return None;
    }
    let mut matched = false;
    for group in constraint.split("||") {
        if group.trim().is_empty() {
            return None;
        }
        if !VALID.is_match(group) {
            return Some(false);
        }
        let mut all = true;
        for term in TERM.captures_iter(group) {
            let op = &term["op"];
            let Some(c) = Pep440::new(&term["version"]) else {
                return Some(false);
            };
            if c.local && !matches!(op, "" | "=" | "==" | "!=") {
                return Some(false);
            }
            let order = v.cmp(&c);
            all &= holds(op, order)?
                && !(op == ">"
                    && c.post.is_none()
                    && v.post.is_some()
                    && (v.epoch, &v.release) == (c.epoch, &c.release));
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
    if supplied(eco, installed) {
        return None;
    }
    let check = |ranges: &[&String]| {
        let joined = ranges
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(" || ");
        match eco {
            "npm" => npm(installed, &joined),
            // CocoaPods follows the RubyGems rules.
            "gem" | "cocoapods" => gem(installed, &joined),
            "maven" => maven(installed, &joined),
            "pypi" => python(installed, &joined),
            _ => generic(installed, &joined),
        }
    };
    let secure: Vec<_> = adv
        .patched_versions
        .iter()
        .chain(&adv.unaffected_versions)
        .collect();
    if matches!(eco, "composer" | "swift") && malformed(installed) {
        return Some(false);
    }
    let mut matched = false;
    if !adv.vulnerable_versions.is_empty() {
        matched = check(&adv.vulnerable_versions.iter().collect::<Vec<_>>())?;
        if !matched {
            return Some(false);
        }
    }
    if secure.is_empty() {
        return Some(matched);
    }
    Some(!check(&secure)?)
}

/// Whether Trivy could read a version's advisories from a supplier's bucket: Seal Security marks
/// its builds `-spN`, `+spN` or `.0.1.spN`, and Echo `+echo.N`.
fn supplied(eco: &str, version: &str) -> bool {
    match eco {
        "npm" | "golang" => {
            version.contains("+echo")
                || version
                    .trim_end_matches("+incompatible")
                    .rsplit_once("-sp")
                    .is_some_and(|(_, n)| {
                        n.split('p')
                            .all(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
                    })
        }
        "gem" | "cocoapods" => version.contains(".sp"),
        "maven" | "pypi" | "nuget" => version.contains('+'),
        _ => false,
    }
}

/// Whether an installed version has a form these ports read, beyond plain releases.
pub(in crate::upgrade) fn handled(eco: &str, version: &str) -> bool {
    let plain = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    };
    if version.is_empty() || version.len() > 64 {
        return false;
    }
    match eco {
        "npm" => plain(version) && installed_npm(version).is_some(),
        "gem" => !version.contains('-') && Gem::new(version).is_some() && !supplied(eco, version),
        "cocoapods" => Gem::new(version).is_some() && !supplied(eco, version),
        "maven" => plain(version),
        "pypi" => plain(version) && Pep440::new(version).is_some(),
        "golang" => {
            let ordinary = match version.strip_suffix("+dirty") {
                Some(base) => plain(base) && !supplied(eco, base),
                None => plain(version.trim_end_matches("+incompatible")),
            };
            ordinary && Generic::new(version).is_some()
        }
        "composer" | "swift" => {
            Generic::new(version).is_some() || plain(version) && malformed(version)
        }
        "nuget" => plain(version) && Generic::new(version).is_some(),
        "cargo" | "pub" | "hex" => Generic::new(version).is_some(),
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
            ("1.2.3-beta", "<v1.2.4", Some(true)),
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
            ("4.2.0.rc1", "> 4.2.0-1", Some(true)),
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
            ("1.0.0", "< 1.0.0--a", Some(false)),
            ("1.0.0-x", "< 1.0.0", None),
        ] {
            assert_eq!(
                generic(installed, constraint),
                expected,
                "{installed} {constraint}"
            );
        }
        for (eco, version, expected) in [
            ("cargo", "0.3.0+sdk-1.3.268.0", true),
            ("golang", "v29.3.0+incompatible", true),
            ("golang", "v0.13.4+dirty", true),
            ("golang", "v1.2.3-sp1+dirty", false),
            ("golang", "v1.2.3+echo.1+dirty", false),
            ("golang", "v1.2.3+echo.1", false),
            ("maven", "33.7.2-jre", true),
            ("maven", "9.4.48+sp1", false),
            ("pypi", "2.9.0.post0", true),
            ("pypi", "2.9.0+local", false),
            ("composer", "dev-latest", true),
            ("nuget", "dev-latest", false),
            ("gem", "1.2.0.0.1.sp1", false),
            ("gem", "1.2.0-java", false),
        ] {
            assert_eq!(handled(eco, version), expected, "{eco} {version}");
        }
        assert_eq!(generic("v0.13.4+dirty", "=0.13.4"), Some(true));
        assert_eq!(generic("v0.13.4+dirty", "<0.13.4"), Some(false));
        assert!(supplied("npm", "1.2.3-sp1") && supplied("npm", "1.2.3-sp2p1"));
        assert!(supplied("golang", "v2.0.0-sp1p1+incompatible") && !supplied("npm", "1.2.3-spx"));
    }

    // Verdicts printed by Trivy's own comparers.
    #[test]
    fn hyphenated_pods_follow_the_go_gem_comparer() {
        let ranges = [
            "< 1.0.0",
            ">= 1.0.0",
            ">= 0.9.0, < 1.0.0",
            "<= 1.0.0.beta8",
            "> 1.0.0.beta7, < 1.0.0",
            "< 2.1.0",
            ">= 2.1.0.a",
        ];
        // Verdicts printed by Trivy's own comparer.
        for (version, expected) in [
            ("1.0.0-beta8", "1010110"),
            ("1.0.0-beta.8", "1010110"),
            ("2.1.0-rc1", "0100011"),
            ("1.0-alpha", "1010110"),
            ("0.9.0-SNAPSHOT", "1001010"),
        ] {
            assert!(handled("cocoapods", version));
            let found: String = ranges
                .iter()
                .map(|r| if gem(version, r).unwrap() { '1' } else { '0' })
                .collect();
            assert_eq!(found, expected, "{version}");
        }
    }

    #[test]
    fn maven_and_python_follow_the_go_comparers() {
        for (installed, constraint, expected) in [
            ("33.7.2-jre", "<33.7.2", Some(false)),
            ("33.7.2-jre", "<33.7.3", Some(true)),
            ("1.0.0-beta01", "<1.0.0", Some(true)),
            ("1.0.0-beta01", "<1.0.0-alpha14", Some(false)),
            ("1.0.0-b2", "=1.0-beta-2", Some(true)),
            ("5.13.3.202401111512-r", ">=5.13.3", Some(true)),
            ("2.5.0.Final", "=2.5", Some(true)),
            ("4.6-14", ">=4.6, <4.7", Some(true)),
            ("1.0-SNAPSHOT", ">=1.0-rc1, <1.0", Some(true)),
            ("4.8.7.B", ">4.8.7", Some(true)),
            ("2.5", "[2.0,3.0)", None),
        ] {
            assert_eq!(
                maven(installed, constraint),
                expected,
                "{installed} {constraint}"
            );
        }
        for (installed, constraint, expected) in [
            ("2.9.0.post0", ">2.9.0", Some(false)),
            ("2.9.0.post0", "<=2.9.0", Some(false)),
            ("2.9.0.post0", ">=2.9, <2.9.1", Some(true)),
            ("1.0rc1", "<1.0", Some(true)),
            ("1.0.dev3", "<1.0a1", Some(true)),
            ("1.0rc1.dev2", ">=1.0rc1", Some(false)),
            ("1.0", "==1.0+local", Some(false)),
            // Go rejects both constraints, and Trivy then reports nothing.
            ("1.0", "<3.13.0RC1", Some(false)),
            ("1.0", "<2.0+local", Some(false)),
            // Its search reads this as `<2.0.0a` and `=0`.
            ("1.2", "<2.0.0alpha0", Some(false)),
            ("1.0", "==1.*", None),
            ("1.0", "~=1.0", None),
        ] {
            assert_eq!(
                python(installed, constraint),
                expected,
                "{installed} {constraint}"
            );
        }
        for version in ["dev-latest", "main", "3.x-dev"] {
            assert!(malformed(version), "{version}");
        }
        assert!(!malformed("1.2.3-dev") && !malformed("v2.0"));
    }
}
