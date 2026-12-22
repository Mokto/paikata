//! `AuthUtils.toJSON`: json-lib 2.4's `JSONObject.fromObject` / `JSONArray.fromObject` for the
//! inputs where json-lib's lenient tokenizer and its string-to-JSON coercions agree with plain JSON.
//! Anything else is `Unsupported` rather than guessed.

/// What the authhelper passive rules read from a parsed value: objects (keys in insertion order),
/// arrays and strings; numbers, booleans and `null` are `Other`.
#[derive(Debug, PartialEq)]
pub(crate) enum Json {
    Object(Vec<(String, Json)>),
    Array(Vec<Json>),
    Str(String),
    Other,
    /// A key that appeared more than once: json-lib accumulates its values into a `JSONArray`.
    Accumulated,
}

#[derive(Debug, PartialEq)]
pub(crate) enum JsonError {
    /// `JSONException`.
    Syntax,
    /// json-lib may accept this leniently, coerce a string or throw something else.
    Unsupported(&'static str),
}

use JsonError::{Syntax, Unsupported};

/// `JsonConfig`'s default excludes: json-lib drops these keys.
const EXCLUDED_KEYS: [&str; 3] = ["class", "declaringClass", "metaClass"];

/// Nesting beyond this is left to json-lib (whose recursion may overflow the stack).
const MAX_DEPTH: usize = 64;

/// `AuthUtils.toJSON(s)`.
pub(crate) fn to_json(s: &str) -> Result<Json, JsonError> {
    let units: Vec<u16> = s.encode_utf16().collect();
    let first = units.iter().position(|&u| u > 0x20).ok_or(Syntax)?;
    if units[first] != u16::from(b'{') && units[first] != u16::from(b'[') {
        return Err(Syntax);
    }
    // `new JSONTokener(s)`: `trim()`, then the first and last chars must pair up.
    let last = units.iter().rposition(|&u| u > 0x20).ok_or(Syntax)?;
    let text = &units[first..=last];
    let closing = if text[0] == u16::from(b'{') {
        b'}'
    } else {
        b']'
    };
    if text[text.len() - 1] != u16::from(closing) {
        return Err(Syntax);
    }
    let mut p = Parser { s: text, i: 0 };
    // json-lib stops after the first value: the rest is never read.
    p.value(0)
}

struct Parser<'a> {
    s: &'a [u16],
    i: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u16> {
        self.s.get(self.i).copied()
    }

    /// `nextClean()` without comments: json-lib skips every char up to U+0020.
    fn skip_ws(&mut self) -> Result<(), JsonError> {
        while let Some(c) = self.peek() {
            if c == 0 || c == u16::from(b'/') || c == u16::from(b'#') {
                return Err(Unsupported("comment syntax or NUL"));
            }
            if c > 0x20 {
                break;
            }
            self.i += 1;
        }
        Ok(())
    }

    fn value(&mut self, depth: usize) -> Result<Json, JsonError> {
        if depth > MAX_DEPTH {
            return Err(Unsupported("deep nesting"));
        }
        self.skip_ws()?;
        match self.peek().map(|c| c as u8) {
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => {
                self.i += 1;
                let s = self.string()?;
                plain_string(&s)?;
                Ok(Json::Str(s))
            }
            None => Err(Syntax),
            _ => self.literal(),
        }
    }

    fn object(&mut self, depth: usize) -> Result<Json, JsonError> {
        self.i += 1;
        let mut members: Vec<(String, Json)> = Vec::new();
        self.skip_ws()?;
        if self.peek() == Some(u16::from(b'}')) {
            self.i += 1;
            return Ok(Json::Object(members));
        }
        loop {
            self.skip_ws()?;
            if self.peek() != Some(u16::from(b'"')) {
                return Err(Unsupported("object key is not a double-quoted string"));
            }
            self.i += 1;
            let key = self.string()?;
            self.skip_ws()?;
            if self.peek() != Some(u16::from(b':')) {
                return Err(Unsupported("object key without ':'"));
            }
            self.i += 1;
            let value = self.value(depth + 1)?;
            if !EXCLUDED_KEYS.contains(&key.as_str()) {
                match members.iter_mut().find(|(k, _)| *k == key) {
                    // `accumulate`: the first position now holds a JSONArray.
                    Some(member) => member.1 = Json::Accumulated,
                    None => members.push((key, value)),
                }
            }
            self.skip_ws()?;
            match self.peek().map(|c| c as u8) {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(Json::Object(members));
                }
                _ => return Err(Unsupported("object member separator")),
            }
            self.skip_ws()?;
            if self.peek() == Some(u16::from(b'}')) {
                return Err(Unsupported("trailing comma"));
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Json, JsonError> {
        self.i += 1;
        let mut elements = Vec::new();
        self.skip_ws()?;
        if self.peek() == Some(u16::from(b']')) {
            self.i += 1;
            return Ok(Json::Array(elements));
        }
        loop {
            self.skip_ws()?;
            if matches!(self.peek().map(|c| c as u8), Some(b',' | b']')) {
                return Err(Unsupported("missing array element"));
            }
            elements.push(self.value(depth + 1)?);
            self.skip_ws()?;
            match self.peek().map(|c| c as u8) {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(Json::Array(elements));
                }
                _ => return Err(Unsupported("array element separator")),
            }
        }
    }

    /// `nextString('"')` after the opening quote.
    fn string(&mut self) -> Result<String, JsonError> {
        let mut out: Vec<u16> = Vec::new();
        loop {
            let c = self.peek().ok_or(Syntax)?;
            self.i += 1;
            match c {
                0 | 0x0A | 0x0D => return Err(Syntax),
                0x22 => break,
                0x5C => {
                    let e = self.peek().ok_or(Syntax)?;
                    self.i += 1;
                    match e as u8 {
                        _ if e > 0x7F => out.push(e),
                        b'b' => out.push(0x08),
                        b't' => out.push(0x09),
                        b'n' => out.push(0x0A),
                        b'f' => out.push(0x0C),
                        b'r' => out.push(0x0D),
                        b'u' => {
                            let hex = self.s.get(self.i..self.i + 4).ok_or(Syntax)?;
                            if self.i + 4 >= self.s.len() {
                                return Err(Syntax);
                            }
                            if !hex
                                .iter()
                                .all(|&h| (h as u8).is_ascii_hexdigit() && h < 0x80)
                            {
                                return Err(Unsupported("\\u escape without 4 hex digits"));
                            }
                            let unit = u16::from_str_radix(&String::from_utf16_lossy(hex), 16)
                                .map_err(|_| Unsupported("\\u escape"))?;
                            if (0xD800..0xE000).contains(&unit) {
                                return Err(Unsupported("surrogate escape"));
                            }
                            self.i += 4;
                            out.push(unit);
                        }
                        b'x' => return Err(Unsupported("\\x escape")),
                        _ => out.push(e),
                    }
                }
                c => out.push(c),
            }
        }
        // The source is a Rust string, so its surrogates come in pairs.
        Ok(String::from_utf16_lossy(&out))
    }

    /// An unquoted value: only JSON's `true`, `false`, `null` and numbers, which json-lib turns
    /// into a Boolean, JSONNull or Number.
    fn literal(&mut self) -> Result<Json, JsonError> {
        let start = self.i;
        while let Some(c) = self.peek() {
            if c <= 0x20 || matches!(c as u8, b',' | b']' | b'}') && c < 0x80 {
                break;
            }
            self.i += 1;
        }
        let token = String::from_utf16_lossy(&self.s[start..self.i]);
        if matches!(token.as_str(), "true" | "false" | "null") || is_json_number(&token) {
            Ok(Json::Other)
        } else {
            Err(Unsupported("unquoted value"))
        }
    }
}

/// A string json-lib keeps as the same string: not `mayBeJSON`, quoted or a function, which
/// `_fromJSONTokener` / `_processValue` re-parse, re-quote or turn into a `JSONFunction`.
fn plain_string(s: &str) -> Result<(), JsonError> {
    let quoted = |q: char| s.chars().count() >= 2 && s.starts_with(q) && s.ends_with(q);
    if s == "null"
        || (s.starts_with('[') && s.ends_with(']'))
        || (s.starts_with('{') && s.ends_with('}'))
        || quoted('"')
        || quoted('\'')
        || s.starts_with("function")
    {
        return Err(Unsupported("string json-lib coerces"));
    }
    Ok(())
}

/// RFC 8259 `number`, which `NumberUtils.createNumber` (or the octal `0`) always parses.
fn is_json_number(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = usize::from(b.first() == Some(&b'-'));
    let digits = |i: &mut usize| {
        let start = *i;
        while b.get(*i).is_some_and(u8::is_ascii_digit) {
            *i += 1;
        }
        *i - start
    };
    match b.get(i) {
        Some(b'0') => i += 1,
        Some(b'1'..=b'9') => {
            digits(&mut i);
        }
        _ => return false,
    }
    if b.get(i) == Some(&b'.') {
        i += 1;
        if digits(&mut i) == 0 {
            return false;
        }
    }
    if matches!(b.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(b.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        if digits(&mut i) == 0 {
            return false;
        }
    }
    i == b.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_lib_subset() {
        let obj = |m: Vec<(&str, Json)>| {
            Json::Object(m.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
        };
        let s = |v: &str| Json::Str(v.to_string());
        assert_eq!(
            to_json(" {\"b\":\"1\", \"a\" : {\"c\":\"x\\u0041\\q\"},\"n\":-1.5e3,\"t\":true}\t"),
            Ok(obj(vec![
                ("b", s("1")),
                ("a", obj(vec![("c", s("xAq"))])),
                ("n", Json::Other),
                ("t", Json::Other),
            ]))
        );
        assert_eq!(
            to_json("[{\"a\":\"1\",\"class\":\"x\",\"a\":\"2\"},\"s\"]"),
            Ok(Json::Array(vec![
                obj(vec![("a", Json::Accumulated)]),
                s("s")
            ]))
        );
        assert_eq!(to_json("{\"a\":\"1\""), Err(Syntax));
        assert_eq!(to_json("x{}"), Err(Syntax));
        assert_eq!(to_json("   "), Err(Syntax));
        assert_eq!(to_json("{\"a\":\"b\nc\"}"), Err(Syntax));
        for lenient in [
            "{a:\"1\"}",
            "{\"a\":\"[1]\"}",
            "{\"a\":\"null\"}",
            "{\"a\":1,}",
            "{\"a\":01}",
            "{\"a\":\"\\x41\"}",
            "{\"a\":\"\\uD800\"}",
            "{\"a\":1/**/}",
            "[1,,2]",
        ] {
            assert!(matches!(to_json(lenient), Err(Unsupported(_))), "{lenient}");
        }
    }
}
