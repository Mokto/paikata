//! Go's text/template syntax. Anything malformed or unusual is left to Trivy.
use super::{Run, Stop};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq)]
enum Token {
    Space,
    Word(String),
    Field(String),
    Var(String),
    Dot,
    Str(String),
    Int(i64),
    Float(f64),
    Pipe,
    Open,
    Close,
    Comma,
    Declare,
    Assign,
}

#[derive(Debug)]
pub(super) enum Expr {
    Dot,
    Nil,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Field(Vec<String>),
    Var(String, Vec<String>),
    Chain(Box<Pipe>, Vec<String>),
    Pipe(Box<Pipe>),
    Func(String),
}

#[derive(Debug, Default)]
pub(super) struct Pipe {
    pub names: Vec<String>,
    pub assign: bool,
    pub commands: Vec<Vec<Expr>>,
}

#[derive(Debug)]
pub(super) enum Node {
    Text(String),
    Action(Pipe),
    If(Pipe, Vec<Node>, Vec<Node>),
    With(Pipe, Vec<Node>, Vec<Node>),
    Range(Pipe, Vec<Node>, Vec<Node>),
    Template(String, Option<Pipe>),
    Break,
    Continue,
}

enum Piece {
    Text(String),
    Action(Vec<Token>),
}

/// Every function Helm 4.3.2 defines.
const FUNCTIONS: &str = "\
    abbrev abbrevboth add add1 add1f addf adler32sum ago all and any append atoi b32dec b32enc \
    b64dec b64enc base bcrypt biggest buildCustomCert call camelcase cat ceil chunk clean coalesce \
    compact concat contains date dateInZone dateModify date_in_zone date_modify decryptAES \
    deepCopy deepEqual default derivePassword dict dig dir div divf duration durationDays \
    durationHours durationMicroseconds durationMilliseconds durationMinutes durationNanoseconds \
    durationRound durationRoundTo durationSeconds durationTruncateTo durationWeeks empty \
    encryptAES eq ext fail first float64 floor fromJson fromJsonArray fromToml fromYaml \
    fromYamlArray ge genCA genCAWithKey genPrivateKey genSelfSignedCert genSelfSignedCertWithKey \
    genSignedCert genSignedCertWithKey get getHostByName gt has hasKey hasPrefix hasSuffix hello \
    html htmlDate htmlDateInZone htpasswd include indent index initial initials int int64 isAbs \
    join js kebabcase keys kindIs kindOf last le len list lookup lower lt max maxf merge \
    mergeOverwrite min minf mod mul mulf mustAppend mustChunk mustCompact mustDateModify \
    mustDeepCopy mustFirst mustFromJson mustHas mustInitial mustLast mustMerge mustMergeOverwrite \
    mustPrepend mustPush mustRegexFind mustRegexFindAll mustRegexMatch mustRegexReplaceAll \
    mustRegexReplaceAllLiteral mustRegexSplit mustRest mustReverse mustSlice mustToDate \
    mustToDuration mustToJson mustToPrettyJson mustToRawJson mustToToml mustToYaml mustUniq \
    mustWithout must_date_modify ne nindent nospace not now omit or osBase osClean osDir osExt \
    osIsAbs pick pluck plural prepend print printf println push quote randAlpha randAlphaNum \
    randAscii randBytes randInt randNumeric regexFind regexFindAll regexMatch regexQuoteMeta \
    regexReplaceAll regexReplaceAllLiteral regexSplit repeat replace required rest reverse round \
    semver semverCompare seq set sha1sum sha256sum sha512sum shuffle slice snakecase sortAlpha \
    split splitList splitn squote sub subf substr swapcase ternary title toDate toDecimal toJson \
    toPrettyJson toRawJson toString toStrings toToml toYaml toYamlPretty tpl trim trimAll \
    trimPrefix trimSuffix trimall trunc tuple typeIs typeIsLike typeOf uniq unixEpoch unset until \
    untilStep untitle upper urlJoin urlParse urlquery uuidv4 values without wrap wrapWith";

const SPACES: [char; 4] = [' ', '\t', '\r', '\n'];

fn quoted(s: &str) -> Run<(String, &str)> {
    let mut out = String::new();
    let mut chars = s.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Ok((out, &s[i + 1..])),
            '\n' => break,
            '\\' => out.push(match chars.next().ok_or(Stop::Unsure)?.1 {
                'n' => '\n',
                't' => '\t',
                'r' => '\r',
                '\\' => '\\',
                '"' => '"',
                _ => break,
            }),
            c => out.push(c),
        }
    }
    Err(Stop::Unsure)
}

fn identifier(s: &str) -> Run<(String, &str)> {
    let end = s
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(s.len());
    let rest = &s[end..];
    if rest.is_empty()
        || rest.starts_with(SPACES)
        || rest.starts_with(['.', ',', '|', ':', ')', '('])
        || rest.starts_with("}}")
    {
        Ok((s[..end].to_owned(), rest))
    } else {
        Err(Stop::Unsure)
    }
}

/// Reads one action up to its closing delimiter, and whether that trims the text after it.
fn action(mut s: &str) -> Run<(Vec<Token>, bool, &str)> {
    let mut tokens = Vec::new();
    let mut depth = 0usize;
    loop {
        let bare = s.trim_start_matches(SPACES);
        let spaced = bare.len() < s.len();
        for (close, trim) in [("}}", false), ("-}}", true)] {
            if let Some(rest) = bare.strip_prefix(close)
                && (!trim || spaced)
            {
                return if depth == 0 {
                    Ok((tokens, trim, rest))
                } else {
                    Err(Stop::Unsure)
                };
            }
        }
        if spaced {
            tokens.push(Token::Space);
            s = bare;
        }
        let first = s.chars().next().ok_or(Stop::Unsure)?;
        let rest = &s[first.len_utf8()..];
        let (token, rest) = match first {
            '"' => {
                let (text, rest) = quoted(rest)?;
                (Token::Str(text), rest)
            }
            '`' => {
                let (text, rest) = rest.split_once('`').ok_or(Stop::Unsure)?;
                if text.contains('\r') {
                    return Err(Stop::Unsure);
                }
                (Token::Str(text.to_owned()), rest)
            }
            '|' => (Token::Pipe, rest),
            ',' => (Token::Comma, rest),
            '=' => (Token::Assign, rest),
            ':' => (Token::Declare, rest.strip_prefix('=').ok_or(Stop::Unsure)?),
            '(' => {
                depth += 1;
                (Token::Open, rest)
            }
            ')' => {
                depth = depth.checked_sub(1).ok_or(Stop::Unsure)?;
                (Token::Close, rest)
            }
            '$' => {
                let (name, rest) = identifier(rest)?;
                (Token::Var(format!("${name}")), rest)
            }
            '.' if !rest.starts_with(|c: char| c.is_ascii_digit()) => {
                let (name, rest) = identifier(rest)?;
                if name.is_empty() {
                    (Token::Dot, rest)
                } else {
                    (Token::Field(name), rest)
                }
            }
            '0'..='9' | '-' => {
                let end = s[1..]
                    .find(|c: char| !(c.is_ascii_digit() || c == '.'))
                    .map_or(s.len(), |i| i + 1);
                let (number, rest) = s.split_at(end);
                let digits = number.strip_prefix('-').unwrap_or(number);
                let whole = digits.split('.').next().unwrap_or_default();
                if whole.is_empty()
                    || whole.len() > 1 && whole.starts_with('0')
                    || digits.ends_with('.')
                    || digits.len() > 15
                    || !(rest.starts_with(SPACES) || rest.starts_with([')', '|', '}']))
                {
                    return Err(Stop::Unsure);
                }
                let token = if digits.contains('.') {
                    Token::Float(number.parse().map_err(|_| Stop::Unsure)?)
                } else {
                    Token::Int(number.parse().map_err(|_| Stop::Unsure)?)
                };
                (token, rest)
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let (word, rest) = identifier(s)?;
                (Token::Word(word), rest)
            }
            _ => return Err(Stop::Unsure),
        };
        tokens.push(token);
        s = rest;
        if tokens.len() > 4096 || depth > 32 {
            return Err(Stop::Unsure);
        }
    }
}

fn pieces(mut s: &str) -> Run<Vec<Piece>> {
    let mut out = Vec::new();
    while let Some((before, rest)) = s.split_once("{{") {
        let trim = rest.starts_with('-') && rest[1..].starts_with(SPACES);
        let body = if trim { &rest[2..] } else { rest };
        let before = if trim {
            before.trim_end_matches(SPACES)
        } else {
            before
        };
        if !before.is_empty() {
            out.push(Piece::Text(before.to_owned()));
        }
        let (tail, trim) = if let Some(comment) = body.strip_prefix("/*") {
            let rest = comment.split_once("*/").ok_or(Stop::Unsure)?.1;
            if let Some(tail) = rest.strip_prefix("}}") {
                (tail, false)
            } else if rest.starts_with(SPACES) && rest[1..].starts_with("-}}") {
                (&rest[4..], true)
            } else {
                return Err(Stop::Unsure);
            }
        } else {
            let (tokens, trim, tail) = action(body)?;
            out.push(Piece::Action(tokens));
            (tail, trim)
        };
        s = if trim {
            tail.trim_start_matches(SPACES)
        } else {
            tail
        };
    }
    if !s.is_empty() {
        out.push(Piece::Text(s.to_owned()));
    }
    Ok(out)
}

struct Tokens<'a> {
    list: &'a [Token],
}

impl Tokens<'_> {
    fn peek(&self) -> Option<&Token> {
        self.list.first()
    }

    fn next(&mut self) -> Option<Token> {
        let (first, rest) = self.list.split_first()?;
        self.list = rest;
        Some(first.clone())
    }

    fn skip(&mut self) {
        while self.peek() == Some(&Token::Space) {
            self.list = &self.list[1..];
        }
    }

    fn fields(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        while let Some(Token::Field(name)) = self.peek() {
            out.push(name.clone());
            self.list = &self.list[1..];
        }
        out
    }

    fn pipe(&mut self, vars: &mut Vec<String>, nested: bool, range: bool) -> Run<Pipe> {
        let mut pipe = Pipe::default();
        self.skip();
        let head: Vec<&Token> = self
            .list
            .iter()
            .filter(|t| **t != Token::Space)
            .take(4)
            .collect();
        match head.as_slice() {
            [Token::Var(a), Token::Comma, Token::Var(b), Token::Declare] if range => {
                pipe.names = vec![a.clone(), b.clone()];
            }
            [Token::Var(a), Token::Declare, ..] => pipe.names = vec![a.clone()],
            [Token::Var(a), Token::Assign, ..] if !range => {
                pipe.names = vec![a.clone()];
                pipe.assign = true;
            }
            _ => {}
        }
        if !pipe.names.is_empty() {
            if nested || pipe.names.iter().any(|n| n == "$") {
                return Err(Stop::Unsure);
            }
            while !matches!(self.next(), Some(Token::Declare | Token::Assign)) {}
            vars.extend(pipe.names.iter().cloned());
        }
        loop {
            self.skip();
            pipe.commands.push(self.command(vars)?);
            self.skip();
            match self.peek() {
                Some(Token::Pipe) => {
                    self.next();
                }
                Some(Token::Close) if nested => {
                    self.next();
                    break;
                }
                None if !nested => break,
                _ => return Err(Stop::Unsure),
            }
        }
        // Go rejects a constant after the first stage.
        if pipe.commands[1..].iter().any(|c| {
            !matches!(
                c[0],
                Expr::Field(_) | Expr::Var(..) | Expr::Chain(..) | Expr::Func(_)
            )
        }) {
            return Err(Stop::Unsure);
        }
        Ok(pipe)
    }

    fn command(&mut self, vars: &mut Vec<String>) -> Run<Vec<Expr>> {
        let mut args = Vec::new();
        loop {
            args.push(match self.next().ok_or(Stop::Unsure)? {
                Token::Word(word) => match word.as_str() {
                    "true" => Expr::Bool(true),
                    "false" => Expr::Bool(false),
                    "nil" => Expr::Nil,
                    // Go looks functions up when it parses, even in branches that never run.
                    name if FUNCTIONS.split_ascii_whitespace().any(|f| f == name) => {
                        Expr::Func(word)
                    }
                    _ => return Err(Stop::Unsure),
                },
                Token::Dot => Expr::Dot,
                Token::Str(s) => Expr::Str(s),
                Token::Int(n) => Expr::Int(n),
                Token::Float(f) => Expr::Float(f),
                Token::Var(name) if vars.contains(&name) => Expr::Var(name, self.fields()),
                Token::Field(name) => {
                    let mut names = vec![name];
                    names.extend(self.fields());
                    Expr::Field(names)
                }
                Token::Open => {
                    let pipe = Box::new(self.pipe(vars, true, false)?);
                    let fields = self.fields();
                    if fields.is_empty() {
                        Expr::Pipe(pipe)
                    } else {
                        Expr::Chain(pipe, fields)
                    }
                }
                _ => return Err(Stop::Unsure),
            });
            match self.peek() {
                None | Some(Token::Pipe | Token::Close) => return Ok(args),
                Some(Token::Space) => {}
                Some(_) => return Err(Stop::Unsure),
            }
            self.skip();
            if matches!(self.peek(), None | Some(Token::Pipe | Token::Close)) {
                return Ok(args);
            }
        }
    }
}

pub(super) type Templates = BTreeMap<String, Vec<Node>>;

struct Builder<'a> {
    pieces: std::vec::IntoIter<Piece>,
    defined: &'a mut Templates,
    vars: Vec<String>,
    // How each block ended: `end`, or `else` with what follows it.
    otherwise: Option<Vec<Token>>,
}

impl Builder<'_> {
    fn nodes(&mut self, depth: usize, looping: bool) -> Run<Vec<Node>> {
        if depth > 32 {
            return Err(Stop::Unsure);
        }
        let mut out = Vec::new();
        while let Some(piece) = self.pieces.next() {
            let tokens = match piece {
                Piece::Text(text) => {
                    out.push(Node::Text(text));
                    continue;
                }
                Piece::Action(tokens) => tokens,
            };
            let mut tokens = Tokens { list: &tokens };
            tokens.skip();
            let word = match tokens.peek() {
                Some(Token::Word(word)) => word.clone(),
                _ => String::new(),
            };
            let keyword = |tokens: &mut Tokens| {
                tokens.next();
                tokens.skip();
            };
            match word.as_str() {
                "if" | "with" | "range" => {
                    keyword(&mut tokens);
                    out.push(self.block(&word, &mut tokens, depth, looping)?);
                }
                "end" | "else" => {
                    keyword(&mut tokens);
                    if depth == 0 || word == "end" && tokens.peek().is_some() {
                        return Err(Stop::Unsure);
                    }
                    self.otherwise = (word == "else").then(|| tokens.list.to_vec());
                    return Ok(out);
                }
                "define" => {
                    keyword(&mut tokens);
                    let Some(Token::Str(name)) = tokens.next() else {
                        return Err(Stop::Unsure);
                    };
                    tokens.skip();
                    if depth > 0 || tokens.peek().is_some() {
                        return Err(Stop::Unsure);
                    }
                    let outer = std::mem::replace(&mut self.vars, vec!["$".into()]);
                    let body = self.nodes(1, false)?;
                    self.vars = outer;
                    // Which of two definitions wins depends on the order Helm reads them in.
                    if self.otherwise.is_some() || self.defined.insert(name, body).is_some() {
                        return Err(Stop::Unsure);
                    }
                }
                "template" => {
                    keyword(&mut tokens);
                    let Some(Token::Str(name)) = tokens.next() else {
                        return Err(Stop::Unsure);
                    };
                    tokens.skip();
                    let pipe = match tokens.peek() {
                        None => None,
                        Some(_) => Some(tokens.pipe(&mut self.vars, false, false)?),
                    };
                    out.push(Node::Template(name, pipe));
                }
                "break" | "continue" if looping => {
                    keyword(&mut tokens);
                    if tokens.peek().is_some() {
                        return Err(Stop::Unsure);
                    }
                    out.push(if word == "break" {
                        Node::Break
                    } else {
                        Node::Continue
                    });
                }
                "block" | "break" | "continue" => return Err(Stop::Unsure),
                _ => out.push(Node::Action(tokens.pipe(&mut self.vars, false, false)?)),
            }
        }
        if depth == 0 {
            Ok(out)
        } else {
            Err(Stop::Unsure)
        }
    }

    fn block(&mut self, word: &str, tokens: &mut Tokens, depth: usize, looping: bool) -> Run<Node> {
        let mark = self.vars.len();
        let pipe = tokens.pipe(&mut self.vars, false, word == "range")?;
        let body = self.nodes(depth + 1, looping || word == "range")?;
        let mut other = Vec::new();
        if let Some(rest) = self.otherwise.take() {
            let mut rest = Tokens { list: &rest };
            match rest.next() {
                None => {
                    other = self.nodes(depth + 1, looping)?;
                    if self.otherwise.is_some() {
                        return Err(Stop::Unsure);
                    }
                }
                // `else if` shares the outer block's `end`.
                Some(Token::Word(next)) if next == word && word != "range" => {
                    other.push(self.block(word, &mut rest, depth + 1, looping)?);
                }
                _ => return Err(Stop::Unsure),
            }
        }
        self.vars.truncate(mark);
        Ok(match word {
            "if" => Node::If(pipe, body, other),
            "with" => Node::With(pipe, body, other),
            _ => Node::Range(pipe, body, other),
        })
    }
}

/// Parses a template, adding its named ones to `defined`.
pub(super) fn parse(source: &str, defined: &mut Templates) -> Run<Vec<Node>> {
    if source.contains(['\0', '\u{feff}']) {
        return Err(Stop::Unsure);
    }
    Builder {
        pieces: pieces(source)?.into_iter(),
        defined,
        vars: vec!["$".into()],
        otherwise: None,
    }
    .nodes(0, false)
}
