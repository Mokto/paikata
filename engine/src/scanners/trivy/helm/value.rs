//! Go values as Helm templates see them, with Go's formatting. Reads and writes YAML as
//! sigs.k8s.io/yaml does, following go-yaml 2.4.4 (Apache-2.0 and MIT, see go-yaml.LICENSE).
use super::{Run, Stop};
use granit_parser::{Event, Parser};
use std::{cell::RefCell, collections::BTreeMap, fmt::Write, rc::Rc};

pub(super) type Map = Rc<RefCell<BTreeMap<String, V>>>;

#[derive(Clone, Copy)]
pub(super) enum Generated {
    Password,
    Ca,
    Certificate,
    Pem,
    Encoded,
    Quoted,
}

#[derive(Clone)]
pub(super) enum V {
    /// An untyped nil. Reading a field of it gives another one.
    None,
    /// A nil read from a map or list. Reading a field of it is an error.
    Null,
    Bool(bool),
    Int(i64),
    Int64(i64),
    Float(f64),
    Str(Rc<str>),
    List(Rc<Vec<V>>),
    Map(Map),
    /// Sprig's split returns map[string]string, not a mutable template dictionary.
    Split(Rc<BTreeMap<String, V>>),
    /// A list whose order differs between runs of Helm.
    Unordered(Rc<Vec<V>>),
    Generated(Generated),
    Files,
    Capabilities,
    KubeVersion,
    ApiVersions,
    /// Anything whose use isn't modelled.
    Opaque,
}

pub(super) fn map(entries: BTreeMap<String, V>) -> V {
    V::Map(Rc::new(RefCell::new(entries)))
}

pub(super) fn text(s: impl Into<Rc<str>>) -> V {
    V::Str(s.into())
}

impl V {
    pub(super) fn is_nil(&self) -> bool {
        matches!(self, V::None | V::Null)
    }

    pub(super) fn truth(&self) -> Run<bool> {
        Ok(match self {
            V::None | V::Null => false,
            V::Bool(b) => *b,
            V::Int(n) | V::Int64(n) => *n != 0,
            V::Float(f) => *f != 0.0,
            V::Str(s) => !s.is_empty(),
            V::List(l) => !l.is_empty(),
            V::Map(m) => !m.borrow().is_empty(),
            _ => return Err(Stop::Unsure),
        })
    }

    pub(super) fn kind(&self) -> Run<&'static str> {
        Ok(match self {
            V::None | V::Null => "invalid",
            V::Bool(_) => "bool",
            V::Int(_) => "int",
            V::Int64(_) => "int64",
            V::Float(_) => "float64",
            V::Str(_) => "string",
            V::List(_) => "slice",
            V::Map(_) => "map",
            _ => return Err(Stop::Unsure),
        })
    }

    /// As `%v` prints it.
    pub(super) fn show(&self) -> Run<String> {
        let mut out = String::new();
        self.write(&mut out, 0)?;
        Ok(out)
    }

    fn write(&self, out: &mut String, depth: usize) -> Run<()> {
        if depth > 32 || out.len() > 4 << 20 {
            return Err(Stop::Unsure);
        }
        match self {
            V::None | V::Null => out.push_str("<nil>"),
            V::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            V::Int(n) | V::Int64(n) => write!(out, "{n}").unwrap(),
            V::Float(f) => out.push_str(&float(*f)?),
            V::Str(s) => out.push_str(s),
            V::List(l) => {
                out.push('[');
                for (i, v) in l.iter().enumerate() {
                    if i > 0 {
                        out.push(' ');
                    }
                    v.write(out, depth + 1)?;
                }
                out.push(']');
            }
            V::Map(m) => {
                out.push_str("map[");
                for (i, (k, v)) in m.borrow().iter().enumerate() {
                    if i > 0 {
                        out.push(' ');
                    }
                    out.push_str(k);
                    out.push(':');
                    v.write(out, depth + 1)?;
                }
                out.push(']');
            }
            _ => return Err(Stop::Unsure),
        }
        Ok(())
    }

    pub(super) fn copy(&self, depth: usize) -> Run<V> {
        if depth > 32 {
            return Err(Stop::Unsure);
        }
        Ok(match self {
            V::List(l) => V::List(Rc::new(
                l.iter().map(|v| v.copy(depth + 1)).collect::<Run<_>>()?,
            )),
            V::Map(m) => map(m
                .borrow()
                .iter()
                .map(|(k, v)| Ok((k.clone(), v.copy(depth + 1)?)))
                .collect::<Run<_>>()?),
            v => v.clone(),
        })
    }

    /// Go's `reflect.DeepEqual`.
    pub(super) fn same(&self, other: &V, depth: usize) -> Run<bool> {
        if depth > 32 {
            return Err(Stop::Unsure);
        }
        Ok(match (self, other) {
            (V::None | V::Null, V::None | V::Null) => true,
            (V::Bool(a), V::Bool(b)) => a == b,
            (V::Int(a), V::Int(b)) | (V::Int64(a), V::Int64(b)) => a == b,
            (V::Float(a), V::Float(b)) => a == b,
            (V::Str(a), V::Str(b)) => a == b,
            // Two lists can hold the same elements and still have different Go types.
            (V::List(_), V::List(_)) | (V::Map(_), V::Map(_)) => return Err(Stop::Unsure),
            (a, b) => {
                a.kind()?;
                b.kind()?;
                false
            }
        })
    }
}

/// Go's shortest `%g`.
pub(super) fn float(f: f64) -> Run<String> {
    if !f.is_finite() || f == 0.0 && f.is_sign_negative() {
        return Err(Stop::Unsure);
    }
    let s = format!("{f:e}");
    let (digits, exp) = s.split_once('e').unwrap();
    let exp: i32 = exp.parse().unwrap();
    if f != 0.0 && !(-4..6).contains(&exp) {
        let sign = if exp < 0 { '-' } else { '+' };
        return Ok(format!("{digits}e{sign}{:02}", exp.abs()));
    }
    Ok(format!("{f}"))
}

/// What a plain YAML 1.1 scalar means to goyaml.v2, with every number a float as in JSON.
fn plain(s: &str) -> Run<V> {
    Ok(match s {
        "" | "~" | "null" | "Null" | "NULL" => V::Null,
        "y" | "Y" | "yes" | "Yes" | "YES" | "true" | "True" | "TRUE" | "on" | "On" | "ON" => {
            V::Bool(true)
        }
        "n" | "N" | "no" | "No" | "NO" | "false" | "False" | "FALSE" | "off" | "Off" | "OFF" => {
            V::Bool(false)
        }
        "<<" => return Err(Stop::Unsure),
        _ => match s.as_bytes()[0] {
            b'0'..=b'9' | b'+' | b'-' => return number(s),
            // `.5` is a number; `.inf` and `.nan` are too.
            b'.' if s.len() > 1
                && (s.as_bytes()[1].is_ascii_digit()
                    || matches!(s[1..].to_ascii_lowercase().as_str(), "inf" | "nan")) =>
            {
                return Err(Stop::Unsure);
            }
            _ => text(s),
        },
    })
}

fn number(s: &str) -> Run<V> {
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    let whole = |d: &str| {
        !d.is_empty()
            && d.bytes().all(|b| b.is_ascii_digit())
            && (d == "0" || !d.starts_with('0'))
            && d.len() <= 15
    };
    if whole(digits)
        || digits.split_once('.').is_some_and(|(a, b)| {
            whole(a) && !b.is_empty() && b.len() <= 15 && b.bytes().all(|b| b.is_ascii_digit())
        })
    {
        let n: f64 = s.parse().map_err(|_| Stop::Unsure)?;
        return if n == 0.0 && s.starts_with('-') {
            Err(Stop::Unsure)
        } else {
            Ok(V::Float(n))
        };
    }
    let bytes = s.as_bytes();
    // It could be a timestamp.
    if bytes.len() > 4 && bytes[4] == b'-' && bytes[..4].iter().all(u8::is_ascii_digit) {
        return Err(Stop::Unsure);
    }
    // `10Gi`, `3000:80` and `1.2.3` aren't numbers in any base. `1e3`, `0755`, `0xff` and `-_9`,
    // whose underscores Go ignores, could be.
    if !digits
        .trim_start_matches('_')
        .starts_with(|c: char| c.is_ascii_digit() || c == '.')
        || s.bytes()
            .any(|b| !(b.is_ascii_hexdigit() || b"xXoO+-._".contains(&b)))
        || s.matches('.').count() > 1
    {
        return Ok(text(s));
    }
    Err(Stop::Unsure)
}

/// Reads one YAML document the way sigs.k8s.io/yaml decodes it into `any`.
pub(super) fn read(source: &str) -> Run<V> {
    let tabs = source
        .lines()
        .any(|l| l[..l.len() - l.trim_start().len()].contains('\t'));
    if tabs
        || super::super::yaml::misread(source)
        || source.contains(['\r', '\0', '\u{feff}'])
        || source.contains("-\t")
        || source.contains("- \t")
        || source.lines().any(|l| l.starts_with("..."))
    {
        return Err(Stop::Unsure);
    }
    let options = granit_parser::options! {
        disallow_directives: true,
        flow_nesting_limit: 32,
        block_nesting_limit: 32,
        block_scalar_eof_without_line_feed: true,
    };
    let mut left = 100_000usize;
    let mut events = Parser::new_from_str_with_options(source, options).map(|e| {
        left = left.checked_sub(1).ok_or(Stop::Unsure)?;
        let (event, _) = e.map_err(|_| Stop::Unsure)?;
        if event.tag().is_some()
            || event.anchor_id().is_some()
            || matches!(event, Event::Alias { .. })
        {
            return Err(Stop::Unsure);
        }
        Ok(event)
    });
    let mut next = || events.next().unwrap_or(Err(Stop::Unsure));
    next()?;
    let value = match next()? {
        Event::StreamEnd { .. } => return Ok(V::Null),
        Event::DocumentStart { .. } => {
            let first = next()?;
            // Go ends a block scalar at the root where its text isn't indented.
            if matches!(&first, Event::Scalar { style, .. } if !style.is_plain()) {
                return Err(Stop::Unsure);
            }
            node(&mut next, first)?
        }
        _ => return Err(Stop::Unsure),
    };
    if !matches!(next()?, Event::DocumentEnd { .. }) || !matches!(next()?, Event::StreamEnd { .. })
    {
        return Err(Stop::Unsure);
    }
    Ok(value)
}

fn node<'a>(next: &mut impl FnMut() -> Run<Event<'a>>, event: Event<'a>) -> Run<V> {
    match event {
        Event::Scalar { value, style, .. } => {
            if style.is_plain() {
                plain(&value)
            } else {
                Ok(text(&*value))
            }
        }
        Event::SequenceStart { .. } => {
            let mut items = Vec::new();
            loop {
                match next()? {
                    Event::SequenceEnd { .. } => return Ok(V::List(Rc::new(items))),
                    e => items.push(node(next, e)?),
                }
            }
        }
        Event::MappingStart { .. } => {
            let mut entries = BTreeMap::new();
            loop {
                let key = match next()? {
                    Event::MappingEnd { .. } => return Ok(map(entries)),
                    Event::Scalar { value, style, .. } => match plain(&value) {
                        _ if !style.is_plain() => value.into_owned(),
                        Ok(V::Str(s)) => s.to_string(),
                        _ => return Err(Stop::Unsure),
                    },
                    _ => return Err(Stop::Unsure),
                };
                let first = next()?;
                let value = node(next, first)?;
                if entries.insert(key, value).is_some() {
                    return Err(Stop::Unsure);
                }
            }
        }
        _ => Err(Stop::Unsure),
    }
}

/// Whether goyaml.v2 puts one key before another: letters by code point, digit runs by value, other
/// characters first.
fn key_less(a: &[char], b: &[char]) -> bool {
    let digits = |s: &[char], from: usize| {
        let end = from + s[from..].iter().take_while(|c| c.is_ascii_digit()).count();
        let n = s[from..end].iter().fold(0i64, |n, c| {
            n.wrapping_mul(10)
                .wrapping_add(i64::from(*c as u32) - i64::from(b'0'))
        });
        (n, end)
    };
    for i in 0..a.len().min(b.len()) {
        if a[i] == b[i] {
            continue;
        }
        match (a[i].is_alphabetic(), b[i].is_alphabetic()) {
            (true, true) => return a[i] < b[i],
            (false, false) => {}
            (_, letter) => return letter,
        }
        let nonzero = (a[i] == '0' || b[i] == '0')
            && a[..i]
                .iter()
                .rev()
                .take_while(|c| c.is_ascii_digit())
                .any(|c| *c != '0');
        let ((mut an, ai), (mut bn, bi)) = (digits(a, i), digits(b, i));
        if nonzero {
            let grow = |n: i64, len: usize| n.wrapping_add(10i64.wrapping_pow(len as u32));
            (an, bn) = (grow(an, ai - i), grow(bn, bi - i));
        }
        if an != bn {
            return an < bn;
        }
        if ai != bi {
            return ai < bi;
        }
        return a[i] < b[i];
    }
    a.len() < b.len()
}

/// Sorts keys as goyaml.v2 does. Its comparison can contradict itself, such as for `9a`, `10` and
/// `2b`, and then the order depends on Go's random map order.
fn sorted(keys: Vec<&String>) -> Run<Vec<&String>> {
    if keys.len() > 512 {
        return Err(Stop::Unsure);
    }
    let keys: Vec<(Vec<char>, &String)> =
        keys.into_iter().map(|k| (k.chars().collect(), k)).collect();
    // The number of keys before each one gives its place, if every pair agrees.
    let places: Vec<usize> = keys
        .iter()
        .map(|(a, _)| keys.iter().filter(|(b, _)| key_less(b, a)).count())
        .collect();
    let mut order: Vec<usize> = (0..keys.len()).collect();
    order.sort_by_key(|i| places[*i]);
    if order.iter().enumerate().any(|(i, k)| places[*k] != i) {
        return Err(Stop::Unsure);
    }
    Ok(order.into_iter().map(|i| keys[i].1).collect())
}

/// `toYaml`, without its last line break.
pub(super) fn yaml(value: &V) -> Run<String> {
    let mut out = String::new();
    emit(value, None, false, &mut out, 0)?;
    if out.ends_with('\n') {
        out.pop();
    }
    Ok(out)
}

fn start_line(out: &mut String, indent: usize) {
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.extend(std::iter::repeat_n(' ', indent));
}

/// Writes a node. `indent` is that of the collection around it, and `in_map` whether that's a mapping.
fn emit(value: &V, indent: Option<usize>, in_map: bool, out: &mut String, depth: usize) -> Run<()> {
    if depth > 32 || out.len() > 4 << 20 {
        return Err(Stop::Unsure);
    }
    match value {
        V::List(l) if !l.is_empty() => {
            // A list in a mapping isn't indented.
            let own = match indent {
                None => 0,
                Some(n) if in_map => n,
                Some(n) => n + 2,
            };
            for (i, item) in l.iter().enumerate() {
                if i > 0 || in_map || indent.is_none() {
                    start_line(out, own);
                }
                out.push_str("- ");
                emit(item, Some(own), false, out, depth + 1)?;
            }
        }
        V::Map(m) if !m.borrow().is_empty() => {
            let own = indent.map_or(0, |n| n + 2);
            let entries = m.borrow();
            for (i, key) in sorted(entries.keys().collect())?.into_iter().enumerate() {
                if i > 0 || in_map || indent.is_none() {
                    start_line(out, own);
                }
                if key.contains('\n') || key.len() > 128 {
                    return Err(Stop::Unsure);
                }
                scalar(key, None, out)?;
                out.push(':');
                let value = &entries[key];
                let nested = match value {
                    V::List(l) => !l.is_empty(),
                    V::Map(m) => !m.borrow().is_empty(),
                    _ => false,
                };
                if !nested {
                    out.push(' ');
                }
                emit(value, Some(own), true, out, depth + 1)?;
            }
        }
        V::List(_) => out.push_str("[]"),
        V::Map(_) => out.push_str("{}"),
        V::None | V::Null => out.push_str("null"),
        V::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        V::Int(n) | V::Int64(n) => write!(out, "{n}").unwrap(),
        V::Float(f) => {
            // JSON writes whole numbers without an exponent, so they come back as integers.
            if f.fract() == 0.0 && f.abs() < 1e15 {
                write!(out, "{}", *f as i64).unwrap();
            } else {
                out.push_str(&float(*f)?);
            }
        }
        V::Str(s) => scalar(s, Some(indent.map_or(2, |n| n + 2)), out)?,
        _ => return Err(Stop::Unsure),
    }
    Ok(())
}

/// Writes a string as goyaml.v2 does. A key has no `indent` and never wraps.
fn scalar(s: &str, indent: Option<usize>, out: &mut String) -> Run<()> {
    static BASE60: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"^[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+(?:\.[0-9_]*)?$").unwrap()
    });
    // Go's idea of a printable character differs from Rust's outside letters and digits.
    if s.chars().any(|c| !c.is_ascii() && !c.is_alphanumeric()) {
        return Err(Stop::Unsure);
    }
    let special = s.chars().any(|c| c.is_ascii_control() && c != '\n') || s.contains(" \n");
    let chars: Vec<char> = s.chars().collect();
    if s.contains('\n') {
        let Some(indent) = indent else {
            return Err(Stop::Unsure);
        };
        if special || s.ends_with(' ') {
            return quoted(&chars, Some(indent), out);
        }
        out.push('|');
        if s.starts_with([' ', '\n']) {
            out.push('2');
        }
        if !s.ends_with('\n') {
            out.push('-');
        } else if s.ends_with("\n\n") || s == "\n" {
            out.push('+');
        }
        out.push('\n');
        for line in s.split_inclusive('\n') {
            if line != "\n" {
                out.extend(std::iter::repeat_n(' ', indent));
            }
            out.push_str(line);
        }
        return Ok(());
    }
    let string = matches!(plain(s)?, V::Str(_)) && !BASE60.is_match(s);
    if !string || special {
        return quoted(&chars, indent, out);
    }
    let blank = |i: usize| chars.get(i).is_none_or(|c| *c == ' ');
    let indicator = s.starts_with("---")
        || s.starts_with("...")
        || s.starts_with([
            '#', ',', '[', ']', '{', '}', '&', '*', '!', '|', '>', '\'', '"', '%', '@', '`',
        ])
        || matches!(chars[0], '?' | '-') && blank(1)
        || chars.iter().enumerate().any(|(i, c)| match c {
            ':' => blank(i + 1),
            '#' => i > 0 && chars[i - 1] == ' ',
            _ => false,
        });
    let quote = indicator || s.starts_with(' ') || s.ends_with(' ');
    if quote {
        out.push('\'');
    }
    let mut column = column(out);
    let mut spaces = false;
    for (i, c) in chars.iter().enumerate() {
        let ends = quote && (i == 0 || i + 1 == chars.len());
        if *c == ' '
            && !spaces
            && column > 80
            && !ends
            && chars.get(i + 1) != Some(&' ')
            && let Some(indent) = indent
        {
            out.push('\n');
            out.extend(std::iter::repeat_n(' ', indent));
            column = indent;
        } else {
            if quote && *c == '\'' {
                out.push('\'');
                column += 1;
            }
            out.push(*c);
            column += 1;
        }
        spaces = *c == ' ';
    }
    if quote {
        out.push('\'');
    }
    Ok(())
}

fn column(out: &str) -> usize {
    out[out.rfind('\n').map_or(0, |i| i + 1)..].chars().count()
}

fn quoted(chars: &[char], indent: Option<usize>, out: &mut String) -> Run<()> {
    out.push('"');
    let mut column = column(out);
    let mut spaces = false;
    for (i, c) in chars.iter().enumerate() {
        let escaped = match c {
            '"' => "\\\"",
            '\\' => "\\\\",
            '\n' => "\\n",
            '\t' => "\\t",
            '\r' => "\\r",
            c if c.is_ascii_control() => return Err(Stop::Unsure),
            ' ' if !spaces && column > 80 && i > 0 && i + 1 < chars.len() && indent.is_some() => {
                let indent = indent.unwrap_or_default();
                out.push('\n');
                out.extend(std::iter::repeat_n(' ', indent));
                column = indent;
                if chars[i + 1] == ' ' {
                    out.push('\\');
                    column += 1;
                }
                spaces = true;
                continue;
            }
            c => {
                out.push(*c);
                column += 1;
                spaces = *c == ' ';
                continue;
            }
        };
        out.push_str(escaped);
        column += escaped.len();
        spaces = false;
    }
    out.push('"');
    Ok(())
}

/// `toJson`.
pub(super) fn json(value: &V, depth: usize) -> Run<String> {
    fn string(s: &str) -> Run<String> {
        if s.chars()
            .any(|c| c.is_ascii_control() && !matches!(c, '\n' | '\t' | '\r'))
        {
            return Err(Stop::Unsure);
        }
        let quoted = serde_json::to_string(s).map_err(|_| Stop::Unsure)?;
        Ok(quoted
            .replace('<', "\\u003c")
            .replace('>', "\\u003e")
            .replace('&', "\\u0026")
            .replace('\u{2028}', "\\u2028")
            .replace('\u{2029}', "\\u2029"))
    }
    if depth > 32 {
        return Err(Stop::Unsure);
    }
    Ok(match value {
        V::None | V::Null => "null".into(),
        V::Bool(_) | V::Int(_) | V::Int64(_) => value.show()?,
        V::Float(f) if f.fract() == 0.0 && f.abs() < 1e15 => format!("{}", *f as i64),
        V::Float(f) if (1e-6..1e15).contains(&f.abs()) => format!("{f}"),
        V::Str(s) => string(s)?,
        V::List(l) => {
            let items = l
                .iter()
                .map(|v| json(v, depth + 1))
                .collect::<Run<Vec<_>>>()?;
            format!("[{}]", items.join(","))
        }
        V::Map(m) => {
            let items = m
                .borrow()
                .iter()
                .map(|(k, v)| Ok(format!("{}:{}", string(k)?, json(v, depth + 1)?)))
                .collect::<Run<Vec<_>>>()?;
            format!("{{{}}}", items.join(","))
        }
        _ => return Err(Stop::Unsure),
    })
}
