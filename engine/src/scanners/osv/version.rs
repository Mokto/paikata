//! Version ordering per ecosystem, following OSV-Scalibr's `semantic` package.
use std::{borrow::Cow, cmp::Ordering, sync::LazyLock};

#[derive(Clone, Copy, PartialEq, Eq)]
struct Num<'a> {
    negative: bool,
    digits: &'a str,
}

impl<'a> Num<'a> {
    const ZERO: Num<'static> = Num {
        negative: false,
        digits: "",
    };

    fn text(self) -> &'a str {
        if self.digits.is_empty() {
            "0"
        } else {
            self.digits
        }
    }
}

impl Ord for Num<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        let size = (self.digits.len(), self.digits).cmp(&(other.digits.len(), other.digits));
        match (self.negative, other.negative) {
            (false, false) => size,
            (true, true) => size.reverse(),
            (a, b) => b.cmp(&a),
        }
    }
}

impl PartialOrd for Num<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn num(text: &str) -> Option<Num<'_>> {
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let digits = digits.trim_start_matches('0');
    Some(Num {
        negative: text.starts_with('-') && !digits.is_empty(),
        digits,
    })
}

fn numbers(a: &[Num], b: &[Num]) -> Ordering {
    let at = |parts: &[Num], i: usize| parts.get(i).map_or(Ordering::Equal, |n| n.cmp(&Num::ZERO));
    (0..a.len().max(b.len()))
        .map(|i| match (a.get(i), b.get(i)) {
            (Some(a), Some(b)) => a.cmp(b),
            _ => at(a, i).then(at(b, i).reverse()),
        })
        .find(|o| o.is_ne())
        .unwrap_or(Ordering::Equal)
}

/// Splits at any of `separators`, and wherever digits and other characters meet.
fn segments<'a>(text: &'a str, separators: &[char]) -> Vec<&'a str> {
    text.split(separators)
        .flat_map(|part| {
            let mut out = Vec::new();
            let mut start = 0;
            for (i, pair) in part.as_bytes().windows(2).enumerate() {
                if pair[0].is_ascii_digit() != pair[1].is_ascii_digit() {
                    out.push(&part[start..=i]);
                    start = i + 1;
                }
            }
            out.push(&part[start..]);
            out
        })
        .collect()
}

struct Token {
    prefix: u8,
    value: String,
    null: bool,
}

struct Python {
    legacy: String,
    epoch: String,
    release: Vec<String>,
    pre: Option<(u8, String)>,
    post: Option<String>,
    dev: Option<String>,
    local: Vec<String>,
}

enum Kind<'a> {
    Semver(Vec<Num<'a>>, Cow<'a, str>),
    Pub(Vec<Num<'a>>, Cow<'a, str>),
    Dotted(Vec<Num<'a>>),
    Gem(Vec<&'a str>),
    Packagist(Vec<&'a str>),
    Debian(Num<'a>, &'a str, &'a str),
    Maven(Vec<Token>),
    Python(Box<Python>),
}

pub(super) struct Version<'a>(Kind<'a>);

impl<'a> Version<'a> {
    /// `None` when the ecosystem has no ordering or doesn't accept the version.
    pub(super) fn parse(eco: &str, text: &'a str) -> Option<Self> {
        if !text.is_ascii() {
            return None;
        }
        Some(Self(match eco {
            "npm" | "crates.io" | "Go" | "Hex" | "SwiftURL" | "Julia" | "ConanCenter" => {
                let (parts, build) = semver(text, 3);
                Kind::Semver(parts, build)
            }
            "NuGet" => {
                let (parts, build) = semver(text, 4);
                Kind::Semver(parts, build.to_ascii_lowercase().into())
            }
            "Pub" => {
                let (parts, build) = semver(text, 3);
                Kind::Pub(parts, build)
            }
            "Hackage" => {
                let (parts, build) = semver(text, usize::MAX);
                if !build.is_empty() {
                    return None;
                }
                Kind::Dotted(parts)
            }
            "CRAN" if text.is_empty() => Kind::Dotted(Vec::new()),
            "CRAN" => Kind::Dotted(text.split(['.', '-']).map(num).collect::<Option<_>>()?),
            "RubyGems" => {
                let mut parts = segments(text, &['.']);
                let at = parts
                    .iter()
                    .position(|p| num(p).is_none())
                    .unwrap_or(parts.len());
                let mut build = parts.split_off(at);
                for list in [&mut parts, &mut build] {
                    while list.last() == Some(&"0") {
                        list.pop();
                    }
                }
                parts.append(&mut build);
                Kind::Gem(parts)
            }
            "Packagist" => {
                let text = text.strip_prefix('v').unwrap_or(text);
                let text = text.strip_prefix('V').unwrap_or(text);
                Kind::Packagist(segments(text, &['.', '-', '_', '+']))
            }
            "Debian" => {
                let text = text.trim_ascii();
                let (epoch, text) = match text.split_once(':') {
                    Some((epoch, rest)) => (num(epoch)?, rest),
                    None => (Num::ZERO, text),
                };
                let (upstream, revision) = text.rsplit_once('-').unwrap_or((text, "0"));
                Kind::Debian(epoch, upstream, revision)
            }
            // Scalibr has no order for opam, whose own is Debian's without an epoch or revision.
            "opam" => Kind::Debian(Num::ZERO, text, ""),
            "Maven" => Kind::Maven(maven(text)),
            "PyPI" => Kind::Python(Box::new(python(&text.to_ascii_lowercase()))),
            _ => return None,
        }))
    }

    /// Not an `Ord`: Maven's order isn't total. Both sides must be of one ecosystem.
    pub(super) fn compare(&self, other: &Self) -> Ordering {
        match (&self.0, &other.0) {
            (Kind::Semver(a, x), Kind::Semver(b, y)) => numbers(a, b).then_with(|| builds(x, y)),
            (Kind::Pub(a, x), Kind::Pub(b, y)) => {
                let metadata = |s: &str| s.split_once('+').map_or(String::new(), |s| s.1.into());
                numbers(a, b)
                    .then_with(|| builds(x, y))
                    .then_with(|| metadata(x).cmp(&metadata(y)))
            }
            (Kind::Dotted(a), Kind::Dotted(b)) => numbers(a, b).then_with(|| a.len().cmp(&b.len())),
            (Kind::Gem(a), Kind::Gem(b)) => (0..a.len().max(b.len()))
                .map(|i| {
                    let (a, b) = (a.get(i).unwrap_or(&"0"), b.get(i).unwrap_or(&"0"));
                    mixed(a, b, Ordering::Greater)
                })
                .find(|o| o.is_ne())
                .unwrap_or(Ordering::Equal),
            (Kind::Packagist(a), Kind::Packagist(b)) => packagist(a, b),
            (Kind::Debian(a, u, r), Kind::Debian(b, v, s)) => a
                .cmp(b)
                .then_with(|| debian(u, v))
                .then_with(|| debian(r, s)),
            (Kind::Maven(a), Kind::Maven(b)) => mavens(a, b),
            (Kind::Python(a), Kind::Python(b)) => a.compare(b),
            _ => Ordering::Equal,
        }
    }
}

fn semver(text: &str, width: usize) -> (Vec<Num<'_>>, Cow<'_, str>) {
    let text = text.strip_prefix('v').unwrap_or(text);
    let end = text
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(text.len());
    let mut parts: Vec<_> = text[..end].split('.').filter_map(num).collect();
    let mut build = Cow::Borrowed(&text[end..]);
    if parts.len() > width {
        for extra in parts.drain(width..) {
            let build = build.to_mut();
            build.push('.');
            build.push_str(extra.text());
        }
    }
    (parts, build)
}

/// Compares two segments, with `number` as the order of a number beside text.
fn mixed(a: &str, b: &str, number: Ordering) -> Ordering {
    match (num(a), num(b)) {
        (Some(a), Some(b)) => a.cmp(&b),
        (None, None) => a.cmp(b),
        (Some(_), None) => number,
        (None, Some(_)) => number.reverse(),
    }
}

fn builds(a: &str, b: &str) -> Ordering {
    let label = |s: &str| {
        let s = s.split('+').next().unwrap_or("");
        s.strip_prefix('-').unwrap_or(s).to_owned()
    };
    let (a, b) = (label(a), label(b));
    a.is_empty().cmp(&b.is_empty()).then_with(|| {
        a.split('.')
            .zip(b.split('.'))
            .map(|(a, b)| mixed(a, b, Ordering::Less))
            .find(|o| o.is_ne())
            .unwrap_or_else(|| a.split('.').count().cmp(&b.split('.').count()))
    })
}

fn packagist(a: &[&str], b: &[&str]) -> Ordering {
    let weight = |s: &str| {
        if s.starts_with("RC") {
            return 3;
        }
        ["dev", "a", "b", "rc", "#", "p"]
            .iter()
            .position(|p| s.starts_with(p))
            .unwrap_or(0)
    };
    let order = a.iter().zip(b).map(|(a, b)| match (num(a), num(b)) {
        (Some(a), Some(b)) => a.cmp(&b),
        (a_num, b_num) => {
            let a = if a_num.is_some() { "#" } else { a };
            let b = if b_num.is_some() { "#" } else { b };
            weight(a).cmp(&weight(b))
        }
    });
    if let Some(order) = order.into_iter().find(|o| o.is_ne()) {
        return order;
    }
    let rest = |longer: &[&str], len: usize| {
        if longer[len].parse::<i64>().is_ok() {
            Ordering::Greater
        } else {
            packagist(&longer[len..], &["#"])
        }
    };
    match a.len().cmp(&b.len()) {
        Ordering::Greater => rest(a, b.len()),
        Ordering::Less => rest(b, a.len()).reverse(),
        Ordering::Equal => Ordering::Equal,
    }
}

fn debian(mut a: &str, mut b: &str) -> Ordering {
    fn weight(c: Option<&u8>) -> u16 {
        match c {
            Some(b'~') => 1,
            None => 2,
            Some(c) if c.is_ascii_alphabetic() => (*c).into(),
            Some(c) => u16::from(*c) + 122,
        }
    }
    fn split(text: &str, digits: bool) -> (&str, &str) {
        let end = text
            .find(|c: char| c.is_ascii_digit() != digits)
            .unwrap_or(text.len());
        text.split_at(end)
    }
    while !a.is_empty() || !b.is_empty() {
        let ((x, rest_a), (y, rest_b)) = (split(a, false), split(b, false));
        for i in 0..x.len().max(y.len()) {
            let order = weight(x.as_bytes().get(i)).cmp(&weight(y.as_bytes().get(i)));
            if order.is_ne() {
                return order;
            }
        }
        let ((x, rest_a), (y, rest_b)) = (split(rest_a, true), split(rest_b, true));
        let order = num(x)
            .unwrap_or(Num::ZERO)
            .cmp(&num(y).unwrap_or(Num::ZERO));
        if order.is_ne() {
            return order;
        }
        (a, b) = (rest_a, rest_b);
    }
    Ordering::Equal
}

fn maven(text: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut prefix = 0;
    let mut start = 0;
    for end in 0..=text.len() {
        let next = text.as_bytes().get(end).copied().unwrap_or(b'.');
        if !matches!(next, b'-' | b'.') {
            continue;
        }
        let parts = segments(&text[start..end], &[]);
        for (i, part) in parts.iter().enumerate() {
            let value = part.to_ascii_lowercase();
            let value = match value.as_str() {
                "" => "0",
                "cr" => "rc",
                "ga" | "final" | "release" => "",
                "a" if i + 1 < parts.len() => "alpha",
                "b" if i + 1 < parts.len() => "beta",
                "m" if i + 1 < parts.len() => "milestone",
                value => num(value).map_or(value, Num::text),
            };
            tokens.push(Token {
                prefix: if i > 0 { b'-' } else { prefix },
                value: value.to_owned(),
                null: false,
            });
        }
        prefix = next;
        start = end + 1;
    }
    let mut at = tokens.len();
    while at > 1 {
        if matches!(tokens[at - 1].value.as_str(), "0" | "") {
            tokens.remove(at - 1);
            at -= 1;
            continue;
        }
        while at > 0 && tokens[at - 1].prefix != b'-' {
            at -= 1;
        }
        at = at.saturating_sub(1);
    }
    tokens
}

impl Token {
    /// The padding compared with a token the other version doesn't have.
    fn padding(&self) -> Self {
        Self {
            prefix: self.prefix,
            value: if self.prefix == b'.' && self.value != "sp" {
                "0".into()
            } else {
                "".into()
            },
            null: true,
        }
    }

    fn less(&self, other: &Self) -> bool {
        const KEYWORDS: [&str; 7] = ["alpha", "beta", "milestone", "rc", "snapshot", "", "sp"];
        let (a, b) = (num(&self.value), num(&other.value));
        if self.prefix != other.prefix {
            let rank = |prefix, number| match (prefix, number) {
                (b'-', true) => 2,
                (b'.', true) => 3,
                (b'-', false) => 1,
                _ => 0,
            };
            return rank(self.prefix, a.is_some()) < rank(other.prefix, b.is_some());
        }
        if let (Some(a), Some(b)) = (a, b) {
            return a < b;
        }
        if a.is_some() && !self.null {
            return false;
        }
        if b.is_some() && !other.null {
            return true;
        }
        let rank = |value: &str| KEYWORDS.iter().position(|k| *k == value).unwrap_or(7);
        match (rank(&self.value), rank(&other.value)) {
            (7, 7) => self.value < other.value,
            (a, b) => a < b,
        }
    }
}

fn mavens(a: &[Token], b: &[Token]) -> Ordering {
    let same = |a: &Token, b: &Token| a.prefix == b.prefix && a.value == b.value;
    if a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same(a, b)) {
        return Ordering::Equal;
    }
    for i in 0..a.len().max(b.len()) {
        let (pad_a, pad_b);
        let (left, right) = match (a.get(i), b.get(i)) {
            (Some(a), Some(b)) => (a, b),
            (Some(a), None) => {
                pad_b = a.padding();
                (a, &pad_b)
            }
            (None, Some(b)) => {
                pad_a = b.padding();
                (&pad_a, b)
            }
            (None, None) => break,
        };
        if !same(left, right) {
            return if left.less(right) {
                Ordering::Less
            } else {
                Ordering::Greater
            };
        }
    }
    Ordering::Greater
}

fn python(text: &str) -> Python {
    static VERSION: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(concat!(
            r"^[\t\n\f\r ]*v?(?:(?:(?P<epoch>[0-9]+)!)?(?P<release>[0-9]+(?:\.[0-9]+)*)",
            r"(?:[-_\.]?(?P<pre_l>a|b|c|rc|alpha|beta|pre|preview)[-_\.]?(?P<pre_n>[0-9]+)?)?",
            r"(?:(?:-(?P<post_n1>[0-9]+))|(?:[-_\.]?(?P<post_l>post|rev|r)[-_\.]?(?P<post_n2>[0-9]+)?))?",
            r"(?:[-_\.]?(?P<dev_l>dev)[-_\.]?(?P<dev_n>[0-9]+)?)?)",
            r"(?:\+(?P<local>[a-z0-9]+(?:[-_\.][a-z0-9]+)*))?[\t\n\f\r ]*$",
        ))
        .unwrap()
    });
    let Some(found) = VERSION.captures(text) else {
        return Python {
            legacy: legacy(text),
            epoch: String::new(),
            release: Vec::new(),
            pre: None,
            post: None,
            dev: None,
            local: Vec::new(),
        };
    };
    let get = |name| found.name(name).map(|m| m.as_str().to_owned());
    let number = |name| get(name).unwrap_or_else(|| "0".into());
    Python {
        legacy: String::new(),
        epoch: number("epoch"),
        release: number("release").split('.').map(str::to_owned).collect(),
        pre: get("pre_l").map(|l| {
            let rank = match l.as_str() {
                "a" | "alpha" => 1,
                "b" | "beta" => 2,
                _ => 3,
            };
            (rank, number("pre_n"))
        }),
        post: get("post_n1").or_else(|| get("post_l").map(|_| number("post_n2"))),
        dev: get("dev_l").map(|_| number("dev_n")),
        local: get("local")
            .unwrap_or_default()
            .split(['.', '_', '-'])
            .map(str::to_owned)
            .collect(),
    }
}

/// The sort key setuptools gave versions that don't follow PEP 440.
fn legacy(text: &str) -> String {
    static PARTS: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r"[0-9]+|[a-z]+|\.|-").unwrap());
    let mut parts: Vec<String> = Vec::new();
    for part in PARTS.find_iter(text).map(|m| m.as_str()).chain(["final"]) {
        let part = match part {
            "." => continue,
            "pre" | "preview" | "rc" => "*c".into(),
            "-" => "*final-".into(),
            "dev" => "*@".into(),
            part if part.starts_with(|c: char| c.is_ascii_digit()) => format!("{part:0>8}"),
            part => format!("*{part}"),
        };
        if part.starts_with('*') {
            if *part < *"*final" {
                while parts.last().is_some_and(|p| p == "*final-") {
                    parts.pop();
                }
            }
            while parts.last().is_some_and(|p| p == "00000000") {
                parts.pop();
            }
        }
        parts.push(part);
    }
    parts.concat()
}

impl Python {
    fn compare(&self, other: &Self) -> Ordering {
        fn number(text: &str) -> Num<'_> {
            num(text).unwrap_or(Num::ZERO)
        }
        fn release(v: &Python) -> Vec<Num<'_>> {
            v.release.iter().map(|n| number(n)).collect()
        }
        let option = |a: &Option<String>, b: &Option<String>, absent: Ordering| match (a, b) {
            (Some(a), Some(b)) => number(a).cmp(&number(b)),
            (None, None) => Ordering::Equal,
            (None, Some(_)) => absent,
            (Some(_), None) => absent.reverse(),
        };
        // A development release comes before the pre-releases of the same version.
        let pre = |v: &Self| match v.pre {
            Some((rank, _)) => rank,
            None if v.post.is_none() && v.dev.is_some() => 0,
            None => 4,
        };
        // An empty key belongs to a valid version, which follows every legacy one.
        let legacy = match (self.legacy.is_empty(), other.legacy.is_empty()) {
            (false, false) => self.legacy.cmp(&other.legacy),
            (a, b) => a.cmp(&b),
        };
        legacy
            .then_with(|| number(&self.epoch).cmp(&number(&other.epoch)))
            .then_with(|| numbers(&release(self), &release(other)))
            .then_with(|| pre(self).cmp(&pre(other)))
            .then_with(|| match (&self.pre, &other.pre) {
                (Some(a), Some(b)) => number(&a.1).cmp(&number(&b.1)),
                _ => Ordering::Equal,
            })
            .then_with(|| option(&self.post, &other.post, Ordering::Less))
            .then_with(|| option(&self.dev, &other.dev, Ordering::Greater))
            .then_with(|| {
                self.local
                    .iter()
                    .zip(&other.local)
                    .map(|(a, b)| mixed(a, b, Ordering::Greater))
                    .find(|o| o.is_ne())
                    .unwrap_or_else(|| self.local.len().cmp(&other.local.len()))
            })
    }
}

/// Checks lines such as `1.0 < 1.1`, returning how many there were.
#[cfg(test)]
fn check(eco: &str, table: &str) -> usize {
    let mut count = 0;
    for line in table.lines() {
        if line.is_empty() || line.starts_with("# ") || line.starts_with("// ") {
            continue;
        }
        let [a, order, b] = line.split(' ').collect::<Vec<_>>()[..] else {
            panic!("{line}")
        };
        let order = match order {
            "<" => Ordering::Less,
            "=" => Ordering::Equal,
            _ => Ordering::Greater,
        };
        let [x, y] = [a, b].map(|v| Version::parse(eco, v).unwrap());
        assert_eq!(x.compare(&y), order, "{eco}: {line}");
        assert_eq!(y.compare(&x), order.reverse(), "{eco}: {line}");
        assert!(x.compare(&x).is_eq() && y.compare(&y).is_eq(), "{line}");
        count += 1;
    }
    count
}

#[test]
fn orders_versions_like_each_registry() {
    let mut count = 0;
    for table in include_str!("versions.txt").split("## ").skip(1) {
        let (ecosystems, table) = table.split_once('\n').unwrap();
        for eco in ecosystems.split(", ") {
            count += check(eco, table);
        }
    }
    assert!(count > 600, "{count}");
    for (eco, bad) in [
        ("Hackage", "1.0-a"),
        ("CRAN", "1.x"),
        ("Debian", "a:1"),
        ("Alpine", "1"),
    ] {
        assert!(Version::parse(eco, bad).is_none());
    }
}

/// `OSV_VERSIONS` is OSV-Scalibr's `semantic/testdata`.
#[test]
#[ignore]
fn matches_the_reference_tables() {
    let dir = std::path::PathBuf::from(std::env::var_os("OSV_VERSIONS").unwrap());
    for (eco, name) in [
        ("CRAN", "cran"),
        ("Debian", "debian"),
        ("Maven", "maven"),
        ("Packagist", "packagist"),
        ("PyPI", "pypi"),
        ("RubyGems", "rubygems"),
    ] {
        let table = std::fs::read_to_string(dir.join(format!("{name}-versions-generated.txt")));
        println!("{eco} {}", check(eco, &table.unwrap()));
    }
}
