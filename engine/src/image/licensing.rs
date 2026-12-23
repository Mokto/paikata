//! Trivy v0.77.0 `pkg/licensing`: expression parsing, normalization,
//! CycloneDX spelling and categories. Inputs outside ASCII return `None`, because Go's Unicode
//! case and space rules would need porting too.
use super::licence_data as data;
use regex::Regex;
use std::{collections::HashMap, sync::LazyLock};

#[derive(Clone, Copy, PartialEq, PartialOrd)]
enum Op {
    Or,
    And,
    With,
}

#[derive(Clone)]
enum Expr {
    Simple {
        license: String,
        plus: bool,
    },
    Compound {
        left: Box<Expr>,
        op: Op,
        literal: String,
        right: Box<Expr>,
    },
}

fn simple(license: impl Into<String>, plus: bool) -> Expr {
    Expr::Simple {
        license: license.into(),
        plus,
    }
}

fn upper_set(items: &[&'static str]) -> HashMap<String, &'static str> {
    items.iter().map(|s| (s.to_ascii_lowercase(), *s)).collect()
}

static SPDX: LazyLock<HashMap<String, &'static str>> = LazyLock::new(|| upper_set(data::SPDX));
static EXCEPTIONS: LazyLock<HashMap<String, &'static str>> =
    LazyLock::new(|| upper_set(data::EXCEPTIONS));
static MAPPING: LazyLock<HashMap<&'static str, (&'static str, bool)>> =
    LazyLock::new(|| data::MAPPING.iter().map(|&(k, v, p)| (k, (v, p))).collect());
static CATEGORIES: LazyLock<Vec<(&'static str, HashMap<String, &'static str>)>> =
    LazyLock::new(|| {
        [
            ("forbidden", data::FORBIDDEN),
            ("restricted", data::RESTRICTED),
            ("reciprocal", data::RECIPROCAL),
            ("notice", data::NOTICE),
            ("unencumbered", data::UNENCUMBERED),
        ]
        .into_iter()
        .map(|(name, list)| (name, upper_set(list)))
        .collect()
    });

impl Expr {
    fn render(&self) -> String {
        match self {
            Expr::Simple { license, plus } => {
                if data::GNU.contains(&license.as_str()) {
                    format!("{license}{}", if *plus { "-or-later" } else { "-only" })
                } else if *plus {
                    format!("{license}+")
                } else {
                    license.clone()
                }
            }
            Expr::Compound {
                left,
                op,
                literal,
                right,
            } => {
                let wrap = |e: &Expr| match e {
                    Expr::Compound { op: inner, .. } if op > inner => format!("({})", e.render()),
                    _ => e.render(),
                };
                format!("{} {literal} {}", wrap(left), wrap(right))
            }
        }
    }

    fn is_spdx(&self) -> bool {
        match self {
            Expr::Simple { .. } => SPDX.contains_key(&self.render().to_ascii_lowercase()),
            Expr::Compound {
                left, op, right, ..
            } => {
                left.is_spdx()
                    && if *op == Op::With {
                        EXCEPTIONS.contains_key(&right.render().to_ascii_lowercase())
                    } else {
                        right.is_spdx()
                    }
            }
        }
    }
}

enum Token {
    Ident(String),
    Op(Op, String),
    Open,
    Close,
    Plus,
    Invalid,
}

fn space(c: u8) -> bool {
    matches!(c, b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r' | b' ')
}

/// `expression.NewLexer`: a `+` ends a word only before a space, a parenthesis or the end, and
/// the character after any other `+` is taken into the word unexamined.
fn lex(s: &str) -> Vec<Token> {
    let b = s.as_bytes();
    let mut tokens = Vec::new();
    let mut pos = 0;
    loop {
        while pos < b.len() && space(b[pos]) {
            pos += 1;
        }
        if pos == b.len() {
            return tokens;
        }
        match b[pos] {
            b'(' | b')' | b'+' => {
                tokens.push(match b[pos] {
                    b'(' => Token::Open,
                    b')' => Token::Close,
                    _ => Token::Plus,
                });
                pos += 1;
                continue;
            }
            _ => {}
        }
        let start = pos;
        let mut i = pos;
        let mut next = b.len();
        let mut end = b.len();
        while i < b.len() {
            match b[i] {
                b'(' | b')' => {
                    (end, next) = (i, i);
                    break;
                }
                b'+' if i + 1 >= b.len() => {
                    (end, next) = (i, i);
                    break;
                }
                b'+' if space(b[i + 1]) || matches!(b[i + 1], b'(' | b')') => {
                    (end, next) = (i, i);
                    break;
                }
                b'+' => i += 2,
                c if space(c) => {
                    (end, next) = (i, i + 1);
                    break;
                }
                _ => i += 1,
            }
        }
        let word = &s[start..end];
        tokens.push(match word.to_ascii_uppercase().as_str() {
            "OR" => Token::Op(Op::Or, word.into()),
            "AND" => Token::Op(Op::And, word.into()),
            "WITH" => Token::Op(Op::With, word.into()),
            "'+'" | "'('" | "')'" => Token::Invalid,
            _ => Token::Ident(word.into()),
        });
        pos = next;
    }
}

struct Parser {
    tokens: Vec<Token>,
    at: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.at)
    }

    fn compound(&mut self, min: u8, depth: usize) -> Option<Expr> {
        if depth > 64 {
            return None;
        }
        let mut left = self.primary(depth)?;
        while let Some(Token::Op(op, literal)) = self.peek() {
            let (op, literal) = (*op, literal.clone());
            let prec = op as u8 + 1;
            if prec < min {
                break;
            }
            self.at += 1;
            let right = self.compound(if op == Op::With { prec } else { prec + 1 }, depth + 1)?;
            left = Expr::Compound {
                left: Box::new(left),
                op,
                literal,
                right: Box::new(right),
            };
        }
        Some(left)
    }

    fn primary(&mut self, depth: usize) -> Option<Expr> {
        match self.peek()? {
            Token::Open => {
                self.at += 1;
                let inner = self.compound(0, depth + 1)?;
                matches!(self.peek(), Some(Token::Close)).then(|| self.at += 1)?;
                Some(inner)
            }
            Token::Ident(first) => {
                let mut name = first.clone();
                self.at += 1;
                while let Some(Token::Ident(next)) = self.peek() {
                    name = format!("{} {next}", simple(name, false).render());
                    self.at += 1;
                }
                if matches!(self.peek(), Some(Token::Plus)) {
                    self.at += 1;
                    return Some(simple(simple(name, false).render(), true));
                }
                Some(simple(name, false))
            }
            _ => None,
        }
    }
}

/// `Err` when Rust can't tell whether Go would parse it; `Ok(None)` for a syntax error.
fn parse(s: &str) -> Result<Option<Expr>, ()> {
    if !s.is_ascii()
        || s.len() > 4096
        || s.matches('(').count() > 32
        || s.matches(" ").count() > 512
    {
        return Err(());
    }
    let mut parser = Parser {
        tokens: lex(s),
        at: 0,
    };
    let expr = parser.compound(0, 0);
    Ok(expr.filter(|_| parser.at == parser.tokens.len()))
}

fn walk(expr: Expr, f: &impl Fn(Expr) -> Expr) -> Expr {
    match f(expr) {
        Expr::Compound {
            left,
            op,
            literal,
            right,
        } => Expr::Compound {
            left: Box::new(walk(*left, f)),
            op,
            literal: literal.to_ascii_uppercase(),
            right: Box::new(walk(*right, f)),
        },
        other => other,
    }
}

static VERSION_SUFFIX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"([A-UW-Z)])( LICENSE)?[\t\n\x0c\r ]*[,(-]?[\t\n\x0c\r ]*(V|V\.|VER|VER\.|VERSION|VERSION-|-)?[\t\n\x0c\r ]*([1-9](\.[0-9])*)[)]?$").unwrap()
});
static VERSION_ANYWHERE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i-u)([A-UW-Z)])( LICENSE)?[\t\n\x0c\r ]*[,(-]?[\t\n\x0c\r ]*(V|V\.|VER|VER\.|VERSION|VERSION-|-)?[\t\n\x0c\r ]*([1-9](\.[0-9])*)[)]?").unwrap()
});
static SPLIT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(,?[_ ]+(?:or|and)[_ ]+)|(,[ ]*)").unwrap());

fn fields(s: &str) -> impl Iterator<Item = &str> {
    s.split(|c: char| c.is_ascii() && space(c as u8))
        .filter(|f| !f.is_empty())
}

fn standardize(name: &str) -> (String, bool) {
    let mut name = fields(name)
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_uppercase();
    if name.starts_with("HTTP") {
        return (name, false);
    }
    name = name.replace("LICENCE", "LICENSE");
    let trim = |name: &mut String, suffix: &str| {
        if let Some(s) = name.strip_suffix(suffix) {
            *name = s.into();
        }
    };
    if let Some(s) = name.strip_prefix("THE ") {
        name = s.into();
    }
    for suffix in [" LICENSE", " LICENSED", "-LICENSE", "-LICENSED"] {
        trim(&mut name, suffix);
    }
    if name != "UNLICENSE" {
        trim(&mut name, "LICENSE");
    }
    if name != "UNLICENSED" {
        trim(&mut name, "LICENSED");
    }
    let mut plus = false;
    for suffix in ["+", "-OR-LATER", " OR LATER"] {
        if let Some(s) = name.strip_suffix(suffix) {
            name = s.into();
            plus = true;
        }
    }
    for suffix in ["-ONLY", " ONLY"] {
        trim(&mut name, suffix);
    }
    (
        VERSION_SUFFIX.replace_all(&name, "$1-$4").into_owned(),
        plus,
    )
}

/// `NormalizeLicenseExpression`
fn normalize_expression(expr: Expr) -> Expr {
    match expr {
        Expr::Simple { license, plus } => {
            let name = license.trim_matches(|c: char| c.is_ascii() && space(c as u8));
            let (key, suffix) = standardize(name);
            if let Some(&(found, found_plus)) = MAPPING.get(key.as_str()) {
                return simple(found, plus || found_plus || suffix);
            }
            if let Some(id) = SPDX.get(&key.to_ascii_lowercase()) {
                return simple(*id, plus || suffix);
            }
            simple(name, plus)
        }
        // Trivy compares the operator's spelling too, so a lowercase `with` isn't looked up here.
        Expr::Compound {
            op: Op::With,
            ref literal,
            ..
        } if literal == "WITH" => {
            let (key, suffix) = standardize(&expr.render());
            match MAPPING.get(key.as_str()) {
                Some(&(found, found_plus)) => simple(found, found_plus || suffix),
                None => expr,
            }
        }
        other => other,
    }
}

/// `expression.NormalizeForSPDX`
fn normalize_spdx(expr: Expr) -> Expr {
    match expr {
        Expr::Simple { license, plus } => {
            let license: String = license
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | ':') {
                        c
                    } else {
                        '-'
                    }
                })
                .collect();
            let license = SPDX
                .get(&license.to_ascii_lowercase())
                .map_or(license, |id| (*id).into());
            simple(license, plus)
        }
        Expr::Compound {
            left,
            op: Op::With,
            literal,
            right,
        } => {
            let right = match EXCEPTIONS.get(&right.render().to_ascii_lowercase()) {
                Some(id) => Box::new(simple(*id, false)),
                None => right,
            };
            Expr::Compound {
                left,
                op: Op::With,
                literal,
                right,
            }
        }
        other => other,
    }
}

/// `licensing.normalizeLicense`: the whole name as one simple expression.
pub(crate) fn normalize_name(name: &str) -> String {
    normalize_expression(simple(name, false)).render()
}

pub(crate) const TEXT: &str = "text://";

/// `licensing.SplitLicenses` followed by the dpkg analyzer's own trimming.
pub(super) fn dpkg_line(value: &str) -> Option<Vec<String>> {
    if !value.is_ascii() {
        return None;
    }
    let value = value.trim_matches(|c: char| space(c as u8));
    let mut s = value.split('(').next().unwrap_or_default();
    s = s
        .strip_prefix("The main library is licensed under ")
        .unwrap_or(s);
    s = s.strip_suffix(" license").unwrap_or(s);
    let s = s.trim_matches(|c: char| space(c as u8));
    Some(split(s))
}

pub(crate) fn split(s: &str) -> Vec<String> {
    if s.is_empty() {
        return vec![];
    }
    let lower = s.to_ascii_lowercase();
    if [
        "http://",
        "https://",
        "(c)",
        "as-is",
        ";",
        "hereby",
        "permission to use",
        "permission is",
        "use in source",
        "use, copy, modify",
        "using",
    ]
    .iter()
    .any(|k| lower.contains(k))
    {
        return vec![format!("{TEXT}{s}")];
    }
    let mut licenses: Vec<String> = Vec::new();
    for part in SPLIT.split(s) {
        let lower = part.to_ascii_lowercase();
        let first = lower.split(' ').next().unwrap_or_default();
        if let Some(last) = licenses.last_mut() {
            if first == "ver" || first == "version" {
                last.push_str(", ");
                last.push_str(part);
                continue;
            }
            if first == "later" {
                last.push_str(" or ");
                last.push_str(part);
                continue;
            }
            let exception = match first {
                "lesser" => Some("GNU Library or Lesser General Public License (LGPL)"),
                "distribution" => {
                    Some("Common Development and Distribution License 1.0 (CDDL-1.0)")
                }
                "disclaimer" => Some("Historical Permission Notice and Disclaimer (HPND)"),
                _ => None,
            };
            if let Some(lic) = exception {
                if lic == format!("{last} or {part}") || lic == format!("{last} and {part}") {
                    *last = lic.into();
                }
                continue;
            }
        }
        licenses.push(part.into());
    }
    licenses
}

/// `licensing.NormalizeLicenses` then `lo.Uniq`.
pub(crate) fn normalize_all(names: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for name in names {
        let n = normalize_name(name);
        if !n.is_empty() && !out.contains(&n) {
            out.push(n);
        }
    }
    out
}

/// `licensing.LaxSplitLicenses`, used for apk `L:` lines.
pub(super) fn lax_split(s: &str) -> Option<Vec<String>> {
    if !s.is_ascii() {
        return None;
    }
    let s = VERSION_ANYWHERE.replace_all(s, "$1-$4");
    let mut licenses: Vec<String> = Vec::new();
    let mut after_with = false;
    for field in fields(&s) {
        let field = field.trim_matches(['(', ')']);
        match field {
            "" | "AND" | "OR" => continue,
            "WITH" => {
                after_with = true;
                continue;
            }
            _ => {}
        }
        let normalized = normalize_name(field);
        match licenses.last_mut() {
            Some(last) if after_with => {
                last.push_str(" WITH ");
                last.push_str(&normalized);
                after_with = false;
            }
            _ => licenses.push(normalized),
        }
    }
    Some(licenses)
}

/// The CycloneDX licence choices Trivy's marshaler writes for these names.
pub(crate) fn cyclonedx(licenses: &[String]) -> Option<Vec<serde_json::Value>> {
    use serde_json::json;
    let mut exprs = Vec::new();
    for license in licenses.iter().filter(|l| !l.is_empty()) {
        if !license.is_ascii() {
            return None;
        }
        exprs.push(if let Some(text) = license.strip_prefix(TEXT) {
            simple(text, false)
        } else {
            let license = license
                .replace("-with-", " WITH ")
                .replace("-WITH-", " WITH ");
            match parse(&license).ok()? {
                Some(e) => walk(walk(e, &normalize_expression), &normalize_spdx),
                None => simple(license, false),
            }
        });
    }
    if exprs.iter().all(Expr::is_spdx) && exprs.iter().any(|e| matches!(e, Expr::Compound { .. })) {
        let joined: Vec<_> = exprs.iter().map(Expr::render).collect();
        return Some(vec![json!({"expression": joined.join(" AND ")})]);
    }
    Some(
        exprs
            .iter()
            .map(|e| match e {
                Expr::Simple { .. } if e.is_spdx() => json!({"license": {"id": e.render()}}),
                _ => json!({"license": {"name": e.render()}}),
            })
            .collect(),
    )
}

/// The names Trivy's CycloneDX decoder reads back from those choices.
pub(super) fn decoded(choices: &[serde_json::Value]) -> Vec<String> {
    choices
        .iter()
        .filter_map(|c| {
            let l = &c["license"];
            l["name"]
                .as_str()
                .or_else(|| l["id"].as_str())
                .or_else(|| c["expression"].as_str())
                .filter(|s| !s.is_empty())
                .map(String::from)
        })
        .collect()
}

fn severity(category: &str) -> u8 {
    match category {
        "forbidden" => 4,
        "restricted" => 3,
        "reciprocal" => 2,
        "notice" | "permissive" | "unencumbered" => 1,
        _ => 0,
    }
}

fn category(expr: &Expr) -> &'static str {
    let lookup = |names: &[String]| {
        CATEGORIES
            .iter()
            .find(|(_, set)| {
                names
                    .iter()
                    .any(|n| set.contains_key(&n.to_ascii_lowercase()))
            })
            .map_or("unknown", |(name, _)| name)
    };
    match expr {
        Expr::Simple { license, .. } => lookup(&[expr.render(), license.clone()]),
        Expr::Compound { op: Op::With, .. } => {
            let whole = simple(expr.render(), false);
            lookup(&[whole.render()])
        }
        Expr::Compound {
            left, op, right, ..
        } => {
            let (l, r) = (category(left), category(right));
            if l == "unknown" || r == "unknown" {
                return "unknown";
            }
            let replace = if *op == Op::And {
                severity(r) > severity(l)
            } else {
                severity(r) < severity(l)
            };
            if replace { r } else { l }
        }
    }
}

/// `licensing.Scanner.Scan` with the default categories: the category and severity label.
pub(super) fn scan(name: &str) -> Option<(&'static str, &'static str)> {
    let category = parse(name)
        .ok()?
        .map_or("unknown", |e| category(&walk(e, &normalize_expression)));
    let label = ["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"][severity(category) as usize];
    Some((category, label))
}

pub(crate) fn result(package: &str, name: &str) -> Option<serde_json::Value> {
    let (category, label) = scan(name)?;
    Some(serde_json::json!({"Name":name,"PkgName":package,"Severity":label,"Category":category}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expressions_follow_trivy() {
        let norm = |s: &str| walk(parse(s).unwrap().unwrap(), &normalize_expression).render();
        assert_eq!(norm("GPL-2.0+"), "GPL-2.0-or-later");
        assert_eq!(norm("gpl-2+ or mit"), "GPL-2.0-or-later OR MIT");
        assert_eq!(
            norm("(MIT or Apache-2.0) and BSD"),
            "(MIT OR Apache-2.0) AND BSD-3-Clause"
        );
        assert_eq!(norm("a+b c"), "a+b c");
        for (with, risk) in [("WITH", "restricted"), ("with", "unknown")] {
            let name = format!("MIT AND gpl 2 {with} classpath exception");
            assert_eq!(scan(&name).unwrap().0, risk);
        }
        for invalid in ["a+b(c)", "MIT OR", "MIT+ x", "'+'", "(MIT", "MIT)"] {
            assert!(parse(invalid).unwrap().is_none(), "{invalid}");
        }
        assert_eq!(scan("GPL-2.0-or-later"), Some(("restricted", "HIGH")));
        assert_eq!(scan("MIT OR GPL-3.0"), Some(("notice", "LOW")));
        assert_eq!(scan("public-domain"), Some(("unknown", "UNKNOWN")));
        assert_eq!(
            normalize_all(&["GPL-2+".into(), "GPL-2".into()]),
            ["GPL-2.0-or-later", "GPL-2.0-only"]
        );
        assert_eq!(
            lax_split("GPL-2.0-or-later AND (MIT OR BSD-2-Clause)").unwrap(),
            ["GPL-2.0-or-later", "MIT", "BSD-2-Clause"]
        );
    }
}
