//! The JavaScript lexer ZAP's pscanrules add-on generates with ANTLR 4.13.2 from grammars-v4's
//! `JavaScriptLexer.g4` (MIT) and `JavaScriptLexerBase.java`, ported by hand.
//!
//! ANTLR's lexer takes the longest match over all rules of the current mode, the earliest rule on
//! a tie, and ends a non-greedy `.*?` at the first terminator. Predicates and actions do not
//! depend on the input position, so they are evaluated against the state at the token's start.
//! Indices are code points, as in `CharStreams.fromString`. The grammar is total (`.` is
//! `UnexpectedCharacter`), so ANTLR's lexer error recovery never runs.
//! tests/web/rules/js-lexer/record.sh records the generated lexer's token streams for the replay
//! test below.

use std::cell::Cell;
use std::sync::LazyLock;

pub const EOF: i32 = -1;
pub const HASH_BANG_LINE: i32 = 1;
pub const MULTI_LINE_COMMENT: i32 = 2;
pub const SINGLE_LINE_COMMENT: i32 = 3;
const REGULAR_EXPRESSION_LITERAL: i32 = 4;
const CLOSE_BRACKET: i32 = 6;
const CLOSE_PAREN: i32 = 8;
const OPEN_BRACE: i32 = 9;
const TEMPLATE_CLOSE_BRACE: i32 = 10;
const CLOSE_BRACE: i32 = 11;
const PLUS_PLUS: i32 = 20;
const MINUS_MINUS: i32 = 21;
const NULL_LITERAL: i32 = 62;
const BOOLEAN_LITERAL: i32 = 63;
const DECIMAL_LITERAL: i32 = 64;
const HEX_INTEGER_LITERAL: i32 = 65;
const OCTAL_INTEGER_LITERAL: i32 = 66;
const OCTAL_INTEGER_LITERAL2: i32 = 67;
const BINARY_INTEGER_LITERAL: i32 = 68;
const BIG_HEX_INTEGER_LITERAL: i32 = 69;
const BIG_OCTAL_INTEGER_LITERAL: i32 = 70;
const BIG_BINARY_INTEGER_LITERAL: i32 = 71;
const BIG_DECIMAL_INTEGER_LITERAL: i32 = 72;
const THIS: i32 = 91;
const IDENTIFIER: i32 = 122;
const STRING_LITERAL: i32 = 123;
const BACK_TICK: i32 = 124;
const WHITE_SPACES: i32 = 125;
const LINE_TERMINATOR: i32 = 126;
pub const HTML_COMMENT: i32 = 127;
const CDATA_COMMENT: i32 = 128;
const UNEXPECTED_CHARACTER: i32 = 129;
const TEMPLATE_STRING_START_EXPRESSION: i32 = 130;
const TEMPLATE_STRING_ATOM: i32 = 131;

pub const DEFAULT_CHANNEL: u8 = 0;
pub const HIDDEN: u8 = 1;
const ERROR: u8 = 2;

/// Rules matching one fixed string, unpredicated, with their token types.
const LITERALS: &[(&str, i32)] = &[
    ("[", 5),
    ("]", 6),
    ("(", 7),
    (")", 8),
    (";", 12),
    (",", 13),
    ("=", 14),
    ("?", 15),
    ("?.", 16),
    (":", 17),
    ("...", 18),
    (".", 19),
    ("++", 20),
    ("--", 21),
    ("+", 22),
    ("-", 23),
    ("~", 24),
    ("!", 25),
    ("*", 26),
    ("/", 27),
    ("%", 28),
    ("**", 29),
    ("??", 30),
    ("#", 31),
    (">>", 32),
    ("<<", 33),
    (">>>", 34),
    ("<", 35),
    (">", 36),
    ("<=", 37),
    (">=", 38),
    ("==", 39),
    ("!=", 40),
    ("===", 41),
    ("!==", 42),
    ("&", 43),
    ("^", 44),
    ("|", 45),
    ("&&", 46),
    ("||", 47),
    ("*=", 48),
    ("/=", 49),
    ("%=", 50),
    ("+=", 51),
    ("-=", 52),
    ("<<=", 53),
    (">>=", 54),
    (">>>=", 55),
    ("&=", 56),
    ("^=", 57),
    ("|=", 58),
    ("**=", 59),
    ("??=", 60),
    ("=>", 61),
    ("null", 62),
    ("true", 63),
    ("false", 63),
    ("break", 73),
    ("do", 74),
    ("instanceof", 75),
    ("typeof", 76),
    ("case", 77),
    ("else", 78),
    ("new", 79),
    ("var", 80),
    ("catch", 81),
    ("finally", 82),
    ("return", 83),
    ("void", 84),
    ("continue", 85),
    ("for", 86),
    ("switch", 87),
    ("while", 88),
    ("debugger", 89),
    ("function", 90),
    ("this", 91),
    ("with", 92),
    ("default", 93),
    ("if", 94),
    ("throw", 95),
    ("delete", 96),
    ("in", 97),
    ("try", 98),
    ("as", 99),
    ("from", 100),
    ("of", 101),
    ("yield", 102),
    ("yield*", 103),
    ("class", 104),
    ("enum", 105),
    ("extends", 106),
    ("super", 107),
    ("const", 108),
    ("export", 109),
    ("import", 110),
    ("async", 111),
    ("await", 112),
];

/// `{this.IsStrictMode()}?` keywords; `let` is `NonStrictLet` (115) outside strict mode.
const STRICT_LITERALS: &[(&str, i32)] = &[
    ("implements", 113),
    ("let", 114),
    ("private", 116),
    ("public", 117),
    ("interface", 118),
    ("package", 119),
    ("protected", 120),
    ("static", 121),
];
const NON_STRICT_LET: i32 = 115;

/// `[\p{L}] | [$_]` and `[\p{Mn}] | [\p{Nd}] | [\p{Pc}] | '\u200C' | '\u200D'` as the generated
/// ATN defines them.
static SETS: LazyLock<[Vec<(u32, u32)>; 2]> = LazyLock::new(|| {
    let mut sets: [Vec<(u32, u32)>; 2] = [Vec::new(), Vec::new()];
    for line in include_str!("js_lexer/unicode-sets.txt").lines() {
        let mut f = line.split(' ');
        let i = match f.next() {
            Some("IdentifierStart") => 0,
            Some("IdentifierPart") => 1,
            _ => continue,
        };
        let mut hex = || u32::from_str_radix(f.next().expect("range"), 16).expect("hex");
        sets[i].push((hex(), hex()));
    }
    for s in &mut sets {
        s.sort_unstable();
    }
    sets
});

fn in_set(set: &[(u32, u32)], c: char) -> bool {
    let c = c as u32;
    let i = set.partition_point(|&(a, _)| a <= c);
    i > 0 && set[i - 1].1 >= c
}

fn is_line_terminator(c: char) -> bool {
    matches!(c, '\r' | '\n' | '\u{2028}' | '\u{2029}')
}

fn is_hex_digit(c: char) -> bool {
    c == '_' || c.is_ascii_hexdigit()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Token {
    pub kind: i32,
    /// Code point offsets; `end` is exclusive.
    pub start: usize,
    pub end: usize,
    pub channel: u8,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Default,
    Template,
}

struct Lexer<'a> {
    s: &'a [char],
    pos: usize,
    mode: Mode,
    modes: Vec<Mode>,
    last_token: Option<i32>,
    scope_strict_modes: Vec<bool>,
    use_strict_current: bool,
    current_depth: i32,
    template_depth_stack: Vec<i32>,
    found: [Cell<Option<Search>>; 3],
}

/// A terminator search: where it started and the terminator start it found.
type Search = (usize, Option<usize>);

/// The ends of `MultiLineComment`, `HtmlComment` and `CDataComment`.
const TERMINATORS: [&str; 3] = ["*/", "-->", "]]>"];

/// `Lexer.popMode()` on an empty stack throws `EmptyStackException`.
#[derive(Debug)]
pub struct EmptyModeStack;

/// Every token `JavaScriptLexer.nextToken()` returns for `text`, ending with `EOF`.
pub fn tokens(s: &[char]) -> Result<Vec<Token>, EmptyModeStack> {
    let mut lexer = Lexer {
        s,
        pos: 0,
        mode: Mode::Default,
        modes: Vec::new(),
        last_token: None,
        scope_strict_modes: Vec::new(),
        use_strict_current: false,
        current_depth: 0,
        template_depth_stack: Vec::new(),
        found: Default::default(),
    };
    let mut out = Vec::new();
    loop {
        let token = lexer.next_token()?;
        out.push(token);
        if token.kind == EOF {
            return Ok(out);
        }
    }
}

impl Lexer<'_> {
    fn at(&self, i: usize) -> Option<char> {
        self.s.get(i).copied()
    }

    fn starts_with(&self, i: usize, lit: &str) -> bool {
        (i..).zip(lit.chars()).all(|(j, c)| self.at(j) == Some(c))
    }

    /// Start of the first `TERMINATORS[t]` at or after `from`. Searches go forward with the
    /// input, so the last answer is reused while it still lies ahead: an unterminated `/*`
    /// repeated n times costs O(n), not O(n²).
    fn find(&self, from: usize, t: usize) -> Option<usize> {
        let term = TERMINATORS[t];
        let n = term.chars().count();
        if let Some((searched, found)) = self.found[t].get()
            && searched <= from
            && found.is_none_or(|f| f >= from)
        {
            return found.map(|f| f + n);
        }
        let found = (from..=self.s.len().saturating_sub(n)).find(|&i| self.starts_with(i, term));
        self.found[t].set(Some((from, found)));
        found.map(|f| f + n)
    }

    fn skip(&self, mut i: usize, f: impl Fn(char) -> bool) -> usize {
        while self.at(i).is_some_and(&f) {
            i += 1;
        }
        i
    }

    fn next_token(&mut self) -> Result<Token, EmptyModeStack> {
        let start = self.pos;
        let token = if start >= self.s.len() {
            Token {
                kind: EOF,
                start,
                end: start,
                channel: DEFAULT_CHANNEL,
            }
        } else {
            let (end, kind) = match self.mode {
                Mode::Default => self.match_default(start),
                Mode::Template => self.match_template(start),
            };
            self.pos = end;
            let channel = match kind {
                MULTI_LINE_COMMENT | SINGLE_LINE_COMMENT | WHITE_SPACES | LINE_TERMINATOR
                | HTML_COMMENT | CDATA_COMMENT => HIDDEN,
                UNEXPECTED_CHARACTER => ERROR,
                _ => DEFAULT_CHANNEL,
            };
            let token = Token {
                kind,
                start,
                end,
                channel,
            };
            self.action(token)?;
            token
        };
        if token.channel == DEFAULT_CHANNEL {
            self.last_token = Some(token.kind);
        }
        Ok(token)
    }

    fn pop_mode(&mut self) -> Result<(), EmptyModeStack> {
        self.mode = self.modes.pop().ok_or(EmptyModeStack)?;
        Ok(())
    }

    fn push_mode(&mut self, mode: Mode) {
        self.modes.push(self.mode);
        self.mode = mode;
    }

    fn action(&mut self, t: Token) -> Result<(), EmptyModeStack> {
        match (self.mode, t.kind) {
            (Mode::Default, OPEN_BRACE) => {
                self.current_depth += 1;
                self.use_strict_current = self.scope_strict_modes.last() == Some(&true);
                self.scope_strict_modes.push(self.use_strict_current);
            }
            (Mode::Default, TEMPLATE_CLOSE_BRACE) => {
                self.template_depth_stack.pop();
                self.current_depth -= 1;
                self.pop_mode()?;
            }
            (Mode::Default, CLOSE_BRACE) => {
                self.use_strict_current = self.scope_strict_modes.pop().unwrap_or(false);
                self.current_depth -= 1;
            }
            (Mode::Default, STRING_LITERAL) => {
                if matches!(self.last_token, None | Some(OPEN_BRACE)) {
                    let text: String = self.s[t.start..t.end].iter().collect();
                    if text == "\"use strict\"" || text == "'use strict'" {
                        self.scope_strict_modes.pop();
                        self.use_strict_current = true;
                        self.scope_strict_modes.push(true);
                    }
                }
            }
            (Mode::Default, BACK_TICK) => self.push_mode(Mode::Template),
            (Mode::Template, BACK_TICK) => self.pop_mode()?,
            (Mode::Template, TEMPLATE_STRING_START_EXPRESSION) => {
                self.current_depth += 1;
                self.template_depth_stack.push(self.current_depth);
                self.push_mode(Mode::Default);
            }
            _ => {}
        }
        Ok(())
    }

    fn match_template(&self, p: usize) -> (usize, i32) {
        match self.s[p] {
            '`' => (p + 1, BACK_TICK),
            '$' if self.at(p + 1) == Some('{') => (p + 2, TEMPLATE_STRING_START_EXPRESSION),
            _ => (p + 1, TEMPLATE_STRING_ATOM),
        }
    }

    /// The longest match in `DEFAULT_MODE`, the earliest rule (lowest type) on a tie.
    fn match_default(&self, p: usize) -> (usize, i32) {
        let mut best = (p + 1, UNEXPECTED_CHARACTER);
        let mut offer = |end: Option<usize>, kind: i32| {
            if let Some(end) = end
                && (end > best.0 || (end == best.0 && kind < best.1))
            {
                best = (end, kind);
            }
        };
        let c = self.s[p];
        for &(lit, kind) in LITERALS {
            if self.starts_with(p, lit) {
                offer(Some(p + lit.chars().count()), kind);
            }
        }
        for &(lit, kind) in STRICT_LITERALS {
            if self.starts_with(p, lit) {
                let n = lit.chars().count();
                if self.use_strict_current {
                    offer(Some(p + n), kind);
                } else if lit == "let" {
                    offer(Some(p + n), NON_STRICT_LET);
                }
            }
        }
        match c {
            '#' => {
                if self.last_token.is_none() && self.at(p + 1) == Some('!') {
                    offer(
                        Some(self.skip(p + 2, |c| !is_line_terminator(c))),
                        HASH_BANG_LINE,
                    );
                }
            }
            '/' => {
                match self.at(p + 1) {
                    Some('*') => offer(self.find(p + 2, 0), MULTI_LINE_COMMENT),
                    Some('/') => offer(
                        Some(self.skip(p + 2, |c| !is_line_terminator(c))),
                        SINGLE_LINE_COMMENT,
                    ),
                    _ => {}
                }
                offer(self.regex(p), REGULAR_EXPRESSION_LITERAL);
            }
            '{' => offer(Some(p + 1), OPEN_BRACE),
            '}' => {
                let in_template = self.template_depth_stack.last() == Some(&self.current_depth);
                if in_template {
                    offer(Some(p + 1), TEMPLATE_CLOSE_BRACE);
                }
                offer(Some(p + 1), CLOSE_BRACE);
            }
            '"' | '\'' => offer(self.string(p, c), STRING_LITERAL),
            '`' => offer(Some(p + 1), BACK_TICK),
            '\t' | '\u{b}' | '\u{c}' | ' ' | '\u{a0}' => offer(
                Some(self.skip(p, |c| {
                    matches!(c, '\t' | '\u{b}' | '\u{c}' | ' ' | '\u{a0}')
                })),
                WHITE_SPACES,
            ),
            '\r' | '\n' | '\u{2028}' | '\u{2029}' => offer(Some(p + 1), LINE_TERMINATOR),
            '<' => {
                if self.starts_with(p, "<!--") {
                    offer(self.find(p + 4, 1), HTML_COMMENT);
                }
                if self.starts_with(p, "<![CDATA[") {
                    offer(self.find(p + 9, 2), CDATA_COMMENT);
                }
            }
            '0'..='9' | '.' => self.numbers(p, &mut offer),
            _ => {}
        }
        if let Some(end) = self.identifier_start(p) {
            let mut i = end;
            while let Some(e) = self.identifier_part(i) {
                i = e;
            }
            offer(Some(i), IDENTIFIER);
        }
        best
    }

    fn numbers(&self, p: usize, offer: &mut impl FnMut(Option<usize>, i32)) {
        let digit = |i: usize| self.at(i).is_some_and(|c| c.is_ascii_digit());
        let digits_ = |c: char| c.is_ascii_digit() || c == '_';
        let exponent = |i: usize| -> Option<usize> {
            if !matches!(self.at(i), Some('e' | 'E')) {
                return None;
            }
            let j = if matches!(self.at(i + 1), Some('+' | '-')) {
                i + 2
            } else {
                i + 1
            };
            let k = self.skip(j, digits_);
            (k > j).then_some(k)
        };
        let fraction = |i: usize| -> Option<usize> {
            if self.at(i) != Some('.') || !digit(i + 1) {
                return None;
            }
            let j = self.skip(i + 2, digits_);
            Some(exponent(j).unwrap_or(j))
        };
        let decimal_integer = match self.s[p] {
            '0' => Some(p + 1),
            '1'..='9' => Some(self.skip(p + 1, digits_)),
            _ => None,
        };
        if let Some(i) = decimal_integer {
            offer(Some(exponent(i).unwrap_or(i)), DECIMAL_LITERAL);
            offer(fraction(i), DECIMAL_LITERAL);
            offer(
                (self.at(i) == Some('n')).then_some(i + 1),
                BIG_DECIMAL_INTEGER_LITERAL,
            );
        }
        offer(fraction(p), DECIMAL_LITERAL);
        if self.s[p] != '0' {
            return;
        }
        let radix = |letters: [char; 2], first: fn(char) -> bool, rest: fn(char) -> bool| {
            (self.at(p + 1).is_some_and(|c| letters.contains(&c))
                && self.at(p + 2).is_some_and(first))
            .then(|| self.skip(p + 3, rest))
        };
        let big = |end: Option<usize>| end.filter(|&e| self.at(e) == Some('n')).map(|e| e + 1);
        let hex = radix(['x', 'X'], |c| c.is_ascii_hexdigit(), is_hex_digit);
        offer(hex, HEX_INTEGER_LITERAL);
        offer(big(hex), BIG_HEX_INTEGER_LITERAL);
        let octal = radix(
            ['o', 'O'],
            |c| ('0'..='7').contains(&c),
            |c| c == '_' || ('0'..='7').contains(&c),
        );
        offer(octal, OCTAL_INTEGER_LITERAL2);
        offer(big(octal), BIG_OCTAL_INTEGER_LITERAL);
        let binary = radix(
            ['b', 'B'],
            |c| c == '0' || c == '1',
            |c| matches!(c, '_' | '0' | '1'),
        );
        offer(binary, BINARY_INTEGER_LITERAL);
        offer(big(binary), BIG_BINARY_INTEGER_LITERAL);
        if !self.use_strict_current {
            let end = self.skip(p + 1, |c| ('0'..='7').contains(&c));
            offer((end > p + 1).then_some(end), OCTAL_INTEGER_LITERAL);
        }
    }

    /// `UnicodeEscapeSequence` starting at the `u`.
    fn unicode_escape(&self, i: usize) -> Option<usize> {
        if self.at(i) != Some('u') {
            return None;
        }
        if self.at(i + 1) == Some('{') {
            let end = self.skip(i + 2, is_hex_digit);
            return (end >= i + 4 && self.at(end) == Some('}')).then_some(end + 1);
        }
        (i + 1..i + 5)
            .all(|j| self.at(j).is_some_and(is_hex_digit))
            .then_some(i + 5)
    }

    fn identifier_start(&self, i: usize) -> Option<usize> {
        let c = self.at(i)?;
        if c == '\\' {
            return self.unicode_escape(i + 1);
        }
        in_set(&SETS[0], c).then_some(i + 1)
    }

    fn identifier_part(&self, i: usize) -> Option<usize> {
        self.identifier_start(i)
            .or_else(|| self.at(i).filter(|&c| in_set(&SETS[1], c)).map(|_| i + 1))
    }

    /// `'"' DoubleStringCharacter* '"'` or the single-quoted form.
    fn string(&self, p: usize, quote: char) -> Option<usize> {
        let mut i = p + 1;
        loop {
            let c = self.at(i)?;
            if c == quote {
                return Some(i + 1);
            }
            match c {
                '\r' | '\n' => return None,
                '\\' => {
                    let d = self.at(i + 1)?;
                    i = match d {
                        _ if is_line_terminator(d) => self.skip(i + 1, is_line_terminator),
                        'x' => {
                            if !(self.at(i + 2).is_some_and(is_hex_digit)
                                && self.at(i + 3).is_some_and(is_hex_digit))
                            {
                                return None;
                            }
                            i + 4
                        }
                        'u' => {
                            if self.at(i + 2) == Some('{') {
                                let end = self.skip(i + 3, is_hex_digit);
                                if end == i + 3 || self.at(end) != Some('}') {
                                    return None;
                                }
                                end + 1
                            } else {
                                self.unicode_escape(i + 1)?
                            }
                        }
                        '1'..='9' => return None,
                        _ => i + 2,
                    };
                }
                _ => i += 1,
            }
        }
    }

    /// `RegularExpressionLiteral` when `IsRegexPossible()`.
    fn regex(&self, p: usize) -> Option<usize> {
        if matches!(
            self.last_token,
            Some(
                IDENTIFIER
                    | NULL_LITERAL
                    | BOOLEAN_LITERAL
                    | THIS
                    | CLOSE_BRACKET
                    | CLOSE_PAREN
                    | OCTAL_INTEGER_LITERAL
                    | DECIMAL_LITERAL
                    | HEX_INTEGER_LITERAL
                    | STRING_LITERAL
                    | PLUS_PLUS
                    | MINUS_MINUS
            )
        ) {
            return None;
        }
        let backslash = |i: usize| {
            self.at(i + 1)
                .filter(|&c| !is_line_terminator(c))
                .map(|_| i + 2)
        };
        let mut i = p + 1;
        let mut first = true;
        loop {
            let c = self.at(i)?;
            i = match c {
                '\\' => backslash(i)?,
                '[' => {
                    let mut j = i + 1;
                    loop {
                        let e = self.at(j)?;
                        j = match e {
                            ']' => break j + 1,
                            '\\' => backslash(j)?,
                            _ if is_line_terminator(e) => return None,
                            _ => j + 1,
                        };
                    }
                }
                '/' if !first => break,
                '/' | '*' if first => return None,
                _ if is_line_terminator(c) => return None,
                _ => i + 1,
            };
            first = false;
        }
        let mut end = i + 1;
        while let Some(e) = self.identifier_part(end) {
            end = e;
        }
        Some(end)
    }
}

/// The text of each comment token `checkJsComments` reads: `MultiLineComment`,
/// `SingleLineComment` and `HtmlComment` on the hidden channel.
pub fn comments(text: &str) -> Result<Vec<String>, EmptyModeStack> {
    let s: Vec<char> = text.chars().collect();
    Ok(tokens(&s)?
        .into_iter()
        .filter(|t| {
            t.channel == HIDDEN
                && matches!(
                    t.kind,
                    MULTI_LINE_COMMENT | SINGLE_LINE_COMMENT | HTML_COMMENT
                )
        })
        .map(|t| s[t.start..t.end].iter().collect())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/web/rules/js-lexer/");

    #[derive(Deserialize)]
    struct Row {
        i: usize,
        tokens: Vec<i64>,
    }

    /// Replays the generated lexer's recorded token streams (type, start, stop, channel).
    #[test]
    fn matches_antlr_token_streams() {
        let inputs: Vec<String> =
            serde_json::from_str(&std::fs::read_to_string(format!("{DIR}inputs.json")).unwrap())
                .unwrap();
        let rows = std::fs::read_to_string(format!("{DIR}tokens.jsonl")).unwrap();
        let (mut pass, mut fail) = (0, 0);
        for line in rows.lines() {
            let row: Row = serde_json::from_str(line).unwrap();
            let chars: Vec<char> = inputs[row.i].chars().collect();
            let got: Vec<i64> = tokens(&chars)
                .expect("mode stack")
                .iter()
                .flat_map(|t| {
                    [
                        i64::from(t.kind),
                        t.start as i64,
                        t.end as i64 - 1,
                        i64::from(t.channel),
                    ]
                })
                .collect();
            if got == row.tokens {
                pass += 1;
            } else {
                fail += 1;
                if fail <= 10 {
                    let at = got
                        .chunks(4)
                        .zip(row.tokens.chunks(4))
                        .position(|(a, b)| a != b)
                        .unwrap_or(0);
                    eprintln!(
                        "input {} {:?}: token {at}: got {:?} want {:?}",
                        row.i,
                        inputs[row.i],
                        got.chunks(4).nth(at),
                        row.tokens.chunks(4).nth(at)
                    );
                }
            }
        }
        eprintln!("js lexer: {pass} pass, {fail} fail");
        assert_eq!(fail, 0);
        assert_eq!(pass, inputs.len());
    }

    /// The named token types follow the generated lexer's vocabulary; the replay test checks the
    /// types of `LITERALS`.
    #[test]
    fn token_types_match_vocabulary() {
        let names: Vec<(i32, String)> = include_str!("js_lexer/unicode-sets.txt")
            .lines()
            .filter_map(|l| l.strip_prefix("type "))
            .map(|l| {
                let (n, name) = l.split_once(' ').unwrap();
                (n.parse().unwrap(), name.to_string())
            })
            .collect();
        let name = |t: i32| names.iter().find(|n| n.0 == t).unwrap().1.as_str();
        for (t, n) in [
            (HASH_BANG_LINE, "HashBangLine"),
            (MULTI_LINE_COMMENT, "MultiLineComment"),
            (SINGLE_LINE_COMMENT, "SingleLineComment"),
            (REGULAR_EXPRESSION_LITERAL, "RegularExpressionLiteral"),
            (CLOSE_BRACKET, "CloseBracket"),
            (CLOSE_PAREN, "CloseParen"),
            (OPEN_BRACE, "OpenBrace"),
            (TEMPLATE_CLOSE_BRACE, "TemplateCloseBrace"),
            (CLOSE_BRACE, "CloseBrace"),
            (PLUS_PLUS, "PlusPlus"),
            (MINUS_MINUS, "MinusMinus"),
            (NULL_LITERAL, "NullLiteral"),
            (BOOLEAN_LITERAL, "BooleanLiteral"),
            (DECIMAL_LITERAL, "DecimalLiteral"),
            (HEX_INTEGER_LITERAL, "HexIntegerLiteral"),
            (OCTAL_INTEGER_LITERAL, "OctalIntegerLiteral"),
            (OCTAL_INTEGER_LITERAL2, "OctalIntegerLiteral2"),
            (BINARY_INTEGER_LITERAL, "BinaryIntegerLiteral"),
            (BIG_HEX_INTEGER_LITERAL, "BigHexIntegerLiteral"),
            (BIG_OCTAL_INTEGER_LITERAL, "BigOctalIntegerLiteral"),
            (BIG_BINARY_INTEGER_LITERAL, "BigBinaryIntegerLiteral"),
            (BIG_DECIMAL_INTEGER_LITERAL, "BigDecimalIntegerLiteral"),
            (THIS, "This"),
            (NON_STRICT_LET, "NonStrictLet"),
            (IDENTIFIER, "Identifier"),
            (STRING_LITERAL, "StringLiteral"),
            (BACK_TICK, "BackTick"),
            (WHITE_SPACES, "WhiteSpaces"),
            (LINE_TERMINATOR, "LineTerminator"),
            (HTML_COMMENT, "HtmlComment"),
            (CDATA_COMMENT, "CDataComment"),
            (UNEXPECTED_CHARACTER, "UnexpectedCharacter"),
            (
                TEMPLATE_STRING_START_EXPRESSION,
                "TemplateStringStartExpression",
            ),
            (TEMPLATE_STRING_ATOM, "TemplateStringAtom"),
        ] {
            assert_eq!(name(t), n);
        }
    }
}
