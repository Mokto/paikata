//! `Constant.messages` for passive rules: the English `Messages.properties` bundles of the add-ons
//! ZAP 2.17 ships (pscanrules 77, retire 0.68.0, authhelper 0.44.0, pscan 0.6.0, soap 32,
//! scripts 45.20.0), parsed as `PropertyResourceBundle` does (UTF-8, `Properties.load` syntax).
//! Oracle: tests/web/oracle/pscan-oracle.jsonl (`messages`, `format`).

use std::collections::HashMap;
use std::sync::LazyLock;

/// `(prefix, bundle)`: `I18N` looks a key up in the bundle registered for the text before its
/// first `.`, then in core's own messages, which are not bundled here.
const BUNDLES: [(&str, &str); 6] = [
    ("pscanrules", include_str!("messages/pscanrules.properties")),
    ("retire", include_str!("messages/retire.properties")),
    ("authhelper", include_str!("messages/authhelper.properties")),
    ("pscan", include_str!("messages/pscan.properties")),
    ("soap", include_str!("messages/soap.properties")),
    ("scripts", include_str!("messages/scripts.properties")),
];

static MESSAGES: LazyLock<HashMap<&'static str, HashMap<String, String>>> = LazyLock::new(|| {
    BUNDLES
        .iter()
        .map(|(prefix, text)| {
            let entries = load(text).expect("bundled properties are well-formed");
            (*prefix, entries.into_iter().collect())
        })
        .collect()
});

/// The add-on message for `key`; `None` where ZAP would fall back to core messages.
pub fn get(key: &str) -> Option<&'static str> {
    let (prefix, _) = key.split_once('.').filter(|(p, _)| !p.is_empty())?;
    MESSAGES.get(prefix)?.get(key).map(String::as_str)
}

/// `Constant.messages.getString(key)`: `!key!` when missing. Core messages are not bundled, so a
/// key only core holds is `!key!` here although ZAP finds it.
pub fn string(key: &str) -> String {
    get(key).map_or_else(|| format!("!{key}!"), str::to_owned)
}

/// `Constant.messages.getString(key, args...)` with `String` arguments (`MessageFormat`); panics
/// for a pattern with typed elements, which this port does not format.
pub fn format(key: &str, args: &[&str]) -> String {
    match get(key) {
        Some(pattern) => message_format(pattern, args)
            .unwrap_or_else(|| panic!("unsupported MessageFormat pattern for {key}")),
        None => format!("!{key}!"),
    }
}

fn is_ws(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\u{c}')
}

/// `Properties.load(Reader)`: logical lines, then key/value split and escapes. `None` for a
/// malformed `\uXXXX`.
pub fn load(text: &str) -> Option<Vec<(String, String)>> {
    let c: Vec<char> = text.chars().collect();
    let mut i = 0;
    let mut out = Vec::new();
    loop {
        while i < c.len() && (is_ws(c[i]) || c[i] == '\r' || c[i] == '\n') {
            i += 1;
        }
        if i >= c.len() {
            break;
        }
        if c[i] == '#' || c[i] == '!' {
            while i < c.len() && c[i] != '\r' && c[i] != '\n' {
                i += 1;
            }
            continue;
        }
        let mut line: Vec<char> = Vec::new();
        loop {
            let start = i;
            while i < c.len() && c[i] != '\r' && c[i] != '\n' {
                i += 1;
            }
            line.extend_from_slice(&c[start..i]);
            let at_eof = i >= c.len();
            if !at_eof {
                i += if c[i] == '\r' && c.get(i + 1) == Some(&'\n') {
                    2
                } else {
                    1
                };
            }
            let backslashes = line.iter().rev().take_while(|&&ch| ch == '\\').count();
            if backslashes % 2 == 0 {
                break;
            }
            line.pop();
            if at_eof {
                break;
            }
            while i < c.len() && is_ws(c[i]) {
                i += 1;
            }
        }
        out.push(split(&line)?);
    }
    Some(out)
}

fn split(line: &[char]) -> Option<(String, String)> {
    let (mut key_len, mut value_start, mut has_sep, mut backslash) = (0, line.len(), false, false);
    while key_len < line.len() {
        let ch = line[key_len];
        if (ch == '=' || ch == ':') && !backslash {
            value_start = key_len + 1;
            has_sep = true;
            break;
        } else if is_ws(ch) && !backslash {
            value_start = key_len + 1;
            break;
        }
        backslash = ch == '\\' && !backslash;
        key_len += 1;
    }
    while value_start < line.len() {
        let ch = line[value_start];
        if !is_ws(ch) {
            if !has_sep && (ch == '=' || ch == ':') {
                has_sep = true;
            } else {
                break;
            }
        }
        value_start += 1;
    }
    Some((
        convert(&line[..key_len])?,
        convert(&line[value_start.min(line.len())..])?,
    ))
}

/// `Properties.loadConvert`.
fn convert(s: &[char]) -> Option<String> {
    let mut units: Vec<u16> = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        let mut ch = s[i];
        i += 1;
        if ch == '\\' && i < s.len() {
            ch = s[i];
            i += 1;
            match ch {
                'u' => {
                    let hex: String = s.get(i..i + 4)?.iter().collect();
                    units.push(u16::from_str_radix(&hex, 16).ok()?);
                    i += 4;
                    continue;
                }
                't' => ch = '\t',
                'r' => ch = '\r',
                'n' => ch = '\n',
                'f' => ch = '\u{c}',
                _ => {}
            }
        }
        let mut buf = [0; 2];
        units.extend_from_slice(ch.encode_utf16(&mut buf));
    }
    Some(String::from_utf16_lossy(&units))
}

/// `MessageFormat.format(pattern, args)` for `String` arguments and untyped `{n}` elements;
/// `None` where Java throws or a typed element would need a `Format`.
pub fn message_format(pattern: &str, args: &[&str]) -> Option<String> {
    let mut out = String::new();
    let (mut arg, mut in_arg, mut in_quote, mut braces) = (String::new(), false, false, 0);
    let mut chars = pattern.chars().peekable();
    while let Some(ch) = chars.next() {
        if !in_arg {
            if ch == '\'' {
                if chars.peek() == Some(&'\'') {
                    chars.next();
                    out.push('\'');
                } else {
                    in_quote = !in_quote;
                }
            } else if ch == '{' && !in_quote {
                in_arg = true;
                arg.clear();
            } else {
                out.push(ch);
            }
            continue;
        }
        match ch {
            _ if in_quote => {
                if ch == '\'' {
                    in_quote = false;
                }
                arg.push(ch);
            }
            '{' => {
                braces += 1;
                arg.push(ch);
            }
            '}' if braces == 0 => {
                in_arg = false;
                // Only the index segment is supported: a ',' starts a format type.
                let index: usize = arg.parse::<i32>().ok()?.try_into().ok()?;
                match args.get(index) {
                    Some(a) => out.push_str(a),
                    None => out.push_str(&format!("{{{index}}}")),
                }
            }
            '}' => {
                braces -= 1;
                arg.push(ch);
            }
            '\'' => {
                in_quote = true;
                arg.push(ch);
            }
            _ => arg.push(ch),
        }
    }
    (!in_arg).then_some(out)
}
