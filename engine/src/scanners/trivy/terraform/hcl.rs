//! HCL native syntax as `hclsyntax` v2.25 parses it, for the subset Trivy's evaluator can
//! resolve natively. `None` means "not proven identical": the caller leaves every Terraform
//! file to Trivy, which also reports syntax errors. Template directives, strip markers,
//! carriage returns inside strings and non-ASCII identifiers decline rather than parse.

use super::value::{NULL, Number, Value};

#[derive(Debug, Clone)]
pub(super) enum Expr {
    Lit(Value),
    Template(Vec<Expr>),
    Wrap(Box<Expr>),
    Scope(String, Vec<Step>),
    Rel(Box<Expr>, Vec<Step>),
    Index(Box<Expr>, Box<Expr>),
    Call(String, Vec<Expr>, bool),
    Tuple(Vec<Expr>),
    /// Key, whether the key was parenthesized, value.
    Object(Vec<(Expr, bool, Expr)>),
    Not(Box<Expr>),
    Neg(Box<Expr>),
    Binary(Op, Box<Expr>, Box<Expr>),
    Cond(Box<Expr>, Box<Expr>, Box<Expr>),
    Paren(Box<Expr>),
    /// `for` and splat expressions, with their parts: valid syntax that never evaluates natively.
    Other(Vec<Expr>),
}

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Step {
    Attr(String),
    Index(Value),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Op {
    Or,
    And,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
}

#[derive(Debug, Clone, Default)]
pub(super) struct Body {
    pub attrs: Vec<Attr>,
    pub blocks: Vec<Block>,
    pub start: u32,
    pub end: u32,
}

#[derive(Debug, Clone)]
pub(super) struct Attr {
    pub name: String,
    pub expr: Expr,
    pub start: u32,
    pub end: u32,
}

#[derive(Debug, Clone)]
pub(super) struct Block {
    pub kind: String,
    pub labels: Vec<String>,
    pub body: Body,
}

impl Body {
    pub fn attr(&self, name: &str) -> Option<&Attr> {
        self.attrs.iter().find(|a| a.name == name)
    }
}

impl Expr {
    /// `hcl.ExprAsKeyword`.
    pub fn keyword(&self) -> Option<&str> {
        match self {
            Expr::Scope(root, steps) if steps.is_empty() => Some(root),
            _ => None,
        }
    }

    /// Every traversal rooted in a variable, like `hcl.Expression.Variables`.
    pub fn variables<'a>(&'a self, out: &mut Vec<(&'a str, &'a [Step])>) {
        match self {
            Expr::Scope(root, steps) => out.push((root, steps)),
            Expr::Lit(_) => {}
            Expr::Template(parts)
            | Expr::Tuple(parts)
            | Expr::Call(_, parts, _)
            | Expr::Other(parts) => parts.iter().for_each(|p| p.variables(out)),
            Expr::Wrap(e) | Expr::Rel(e, _) | Expr::Not(e) | Expr::Neg(e) | Expr::Paren(e) => {
                e.variables(out)
            }
            Expr::Index(a, b) | Expr::Binary(_, a, b) => {
                a.variables(out);
                b.variables(out);
            }
            Expr::Cond(a, b, c) => {
                a.variables(out);
                b.variables(out);
                c.variables(out);
            }
            Expr::Object(items) => items.iter().for_each(|(k, _, v)| {
                // A bare keyword key is a literal name, not a reference.
                if k.keyword().is_none() {
                    k.variables(out);
                }
                v.variables(out);
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Ident(String),
    Num(String),
    Punct(&'static str),
    Newline,
    Eof,
    OQuote,
    CQuote,
    Lit(String),
    Interp,
    SeqEnd,
    OHeredoc(bool),
    CHeredoc,
}

struct Token {
    tok: Tok,
    line: u32,
}

const PUNCT: [&str; 26] = [
    "...", "==", "!=", "<=", ">=", "&&", "||", "=>", "::", "{", "}", "[", "]", "(", ")", ",", ".",
    "=", ":", "?", "!", "<", ">", "+", "-", "*",
];

fn lex(src: &str) -> Option<Vec<Token>> {
    enum Mode {
        Normal(Option<usize>),
        Quoted,
        Heredoc(String, bool),
    }
    let b = src.as_bytes();
    let (mut i, mut line) = (0usize, 1u32);
    let mut out = Vec::new();
    let mut modes = vec![Mode::Normal(None)];
    let push = |out: &mut Vec<Token>, tok, line| out.push(Token { tok, line });
    while let Some(mode) = modes.last_mut() {
        match mode {
            Mode::Normal(depth) => {
                let Some(&c) = b.get(i) else {
                    if depth.is_some() {
                        return None;
                    }
                    break;
                };
                match c {
                    b' ' | b'\t' => i += 1,
                    b'\r' if b.get(i + 1) == Some(&b'\n') => i += 1,
                    b'\n' => {
                        push(&mut out, Tok::Newline, line);
                        line += 1;
                        i += 1;
                    }
                    b'#' => {
                        let end = src[i..].find('\n').map_or(b.len(), |n| i + n);
                        i = end;
                    }
                    b'/' if b.get(i + 1) == Some(&b'/') => {
                        let end = src[i..].find('\n').map_or(b.len(), |n| i + n);
                        i = end;
                    }
                    b'/' if b.get(i + 1) == Some(&b'*') => {
                        let end = i + 2 + src[i + 2..].find("*/")?;
                        line += src[i..end].matches('\n').count() as u32;
                        i = end + 2;
                    }
                    b'/' => {
                        push(&mut out, Tok::Punct("/"), line);
                        i += 1;
                    }
                    b'%' => {
                        push(&mut out, Tok::Punct("%"), line);
                        i += 1;
                    }
                    b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                        let start = i;
                        while b
                            .get(i)
                            .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
                        {
                            i += 1;
                        }
                        if b.get(i).is_some_and(|c| !c.is_ascii()) {
                            return None;
                        }
                        push(&mut out, Tok::Ident(src[start..i].into()), line);
                    }
                    b'0'..=b'9' => {
                        let start = i;
                        let digits = |i: &mut usize| {
                            let s = *i;
                            while b.get(*i).is_some_and(u8::is_ascii_digit) {
                                *i += 1;
                            }
                            *i > s
                        };
                        digits(&mut i);
                        if b.get(i) == Some(&b'.') && b.get(i + 1).is_some_and(u8::is_ascii_digit) {
                            i += 1;
                            digits(&mut i);
                        }
                        if matches!(b.get(i), Some(b'e' | b'E')) {
                            let mut j = i + 1;
                            if matches!(b.get(j), Some(b'+' | b'-')) {
                                j += 1;
                            }
                            if b.get(j).is_some_and(u8::is_ascii_digit) {
                                i = j;
                                digits(&mut i);
                            }
                        }
                        if b.get(i)
                            .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
                        {
                            return None;
                        }
                        push(&mut out, Tok::Num(src[start..i].into()), line);
                    }
                    b'"' => {
                        push(&mut out, Tok::OQuote, line);
                        i += 1;
                        modes.push(Mode::Quoted);
                    }
                    b'<' if b.get(i + 1) == Some(&b'<') => {
                        let mut j = i + 2;
                        let flush = b.get(j) == Some(&b'-');
                        j += flush as usize;
                        let start = j;
                        if !b
                            .get(j)
                            .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
                        {
                            return None;
                        }
                        while b
                            .get(j)
                            .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
                        {
                            j += 1;
                        }
                        let marker = src[start..j].to_string();
                        if b.get(j) != Some(&b'\n') {
                            return None;
                        }
                        push(&mut out, Tok::OHeredoc(flush), line);
                        line += 1;
                        i = j + 1;
                        modes.push(Mode::Heredoc(marker, true));
                    }
                    b'{' => {
                        if let Some(d) = depth {
                            *d += 1;
                        }
                        push(&mut out, Tok::Punct("{"), line);
                        i += 1;
                    }
                    b'}' => {
                        match depth {
                            Some(0) => {
                                push(&mut out, Tok::SeqEnd, line);
                                modes.pop();
                            }
                            Some(d) => {
                                *d -= 1;
                                push(&mut out, Tok::Punct("}"), line);
                            }
                            None => push(&mut out, Tok::Punct("}"), line),
                        }
                        i += 1;
                    }
                    b'~' => return None,
                    _ => {
                        let p = PUNCT.iter().find(|p| src[i..].starts_with(**p))?;
                        push(&mut out, Tok::Punct(p), line);
                        i += p.len();
                    }
                }
            }
            Mode::Quoted => {
                let mut lit = String::new();
                loop {
                    let c = *b.get(i)?;
                    match c {
                        b'"' => {
                            if !lit.is_empty() {
                                push(&mut out, Tok::Lit(std::mem::take(&mut lit)), line);
                            }
                            push(&mut out, Tok::CQuote, line);
                            i += 1;
                            modes.pop();
                            break;
                        }
                        b'\n' | b'\r' => return None,
                        b'\\' => {
                            i += 1;
                            match *b.get(i)? {
                                b'n' => lit.push('\n'),
                                b'r' => lit.push('\r'),
                                b't' => lit.push('\t'),
                                b'"' => lit.push('"'),
                                b'\\' => lit.push('\\'),
                                e @ (b'u' | b'U') => {
                                    let n = if e == b'u' { 4 } else { 8 };
                                    let hex = src.get(i + 1..i + 1 + n)?;
                                    if !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
                                        return None;
                                    }
                                    lit.push(char::from_u32(u32::from_str_radix(hex, 16).ok()?)?);
                                    i += n;
                                }
                                _ => return None,
                            }
                            i += 1;
                        }
                        b'$' | b'%'
                            if src[i..].starts_with("$${") || src[i..].starts_with("%%{") =>
                        {
                            lit.push(c as char);
                            lit.push('{');
                            i += 3;
                        }
                        b'%' if b.get(i + 1) == Some(&b'{') => return None,
                        b'$' if b.get(i + 1) == Some(&b'{') => {
                            if b.get(i + 2) == Some(&b'~') {
                                return None;
                            }
                            if !lit.is_empty() {
                                push(&mut out, Tok::Lit(std::mem::take(&mut lit)), line);
                            }
                            push(&mut out, Tok::Interp, line);
                            i += 2;
                            modes.push(Mode::Normal(Some(0)));
                            break;
                        }
                        _ => {
                            let ch = src[i..].chars().next()?;
                            lit.push(ch);
                            i += ch.len_utf8();
                        }
                    }
                }
            }
            Mode::Heredoc(marker, line_start) => {
                if *line_start {
                    let rest = &src[i..];
                    let trimmed = rest.trim_start_matches([' ', '\t']);
                    if let Some(after) = trimmed.strip_prefix(marker.as_str())
                        && (after.is_empty() || after.starts_with('\n'))
                    {
                        push(&mut out, Tok::CHeredoc, line);
                        i += rest.len() - after.len();
                        modes.pop();
                        continue;
                    }
                }
                *line_start = false;
                let mut lit = String::new();
                loop {
                    let c = *b.get(i)?;
                    match c {
                        b'\n' => {
                            lit.push('\n');
                            i += 1;
                            push(&mut out, Tok::Lit(std::mem::take(&mut lit)), line);
                            line += 1;
                            *line_start = true;
                            break;
                        }
                        b'\r' => return None,
                        b'$' | b'%'
                            if src[i..].starts_with("$${") || src[i..].starts_with("%%{") =>
                        {
                            lit.push(c as char);
                            lit.push('{');
                            i += 3;
                        }
                        b'%' if b.get(i + 1) == Some(&b'{') => return None,
                        b'$' if b.get(i + 1) == Some(&b'{') => {
                            if b.get(i + 2) == Some(&b'~') {
                                return None;
                            }
                            if !lit.is_empty() {
                                push(&mut out, Tok::Lit(std::mem::take(&mut lit)), line);
                            }
                            push(&mut out, Tok::Interp, line);
                            i += 2;
                            modes.push(Mode::Normal(Some(0)));
                            break;
                        }
                        _ => {
                            let ch = src[i..].chars().next()?;
                            lit.push(ch);
                            i += ch.len_utf8();
                        }
                    }
                }
            }
        }
    }
    if modes.len() != 1 {
        return None;
    }
    push(&mut out, Tok::Eof, line);
    Some(out)
}

struct Parser {
    toks: Vec<Token>,
    pos: usize,
    newlines: Vec<bool>,
    last: u32,
}

/// Parse one file. Duplicate arguments and every syntax error return `None`.
pub(super) fn parse(src: &str) -> Option<Body> {
    if src.starts_with('\u{feff}') {
        return None;
    }
    let mut p = Parser {
        toks: lex(src)?,
        pos: 0,
        newlines: vec![true],
        last: 1,
    };
    let mut body = p.body(&Tok::Eof)?;
    body.start = 1;
    Some(body)
}

const BINARY: [&[(&str, Op)]; 6] = [
    &[("||", Op::Or)],
    &[("&&", Op::And)],
    &[("==", Op::Eq), ("!=", Op::Ne)],
    &[("<", Op::Lt), ("<=", Op::Le), (">", Op::Gt), (">=", Op::Ge)],
    &[("+", Op::Add), ("-", Op::Sub)],
    &[("*", Op::Mul), ("/", Op::Div), ("%", Op::Mod)],
];

impl Parser {
    fn index(&self) -> usize {
        let mut i = self.pos;
        if !self.newlines.last().copied().unwrap_or(true) {
            while self.toks[i].tok == Tok::Newline {
                i += 1;
            }
        }
        i
    }

    fn peek(&self) -> &Tok {
        &self.toks[self.index()].tok
    }

    fn read(&mut self) -> Tok {
        let i = self.index();
        let t = &self.toks[i];
        self.last = t.line;
        if t.tok != Tok::Eof {
            self.pos = i + 1;
        }
        t.tok.clone()
    }

    fn punct(&self, p: &str) -> bool {
        matches!(self.peek(), Tok::Punct(q) if *q == p)
    }

    fn expect(&mut self, p: &str) -> Option<()> {
        self.punct(p).then(|| self.read()).map(|_| ())
    }

    fn with<T>(&mut self, newlines: bool, f: impl FnOnce(&mut Self) -> Option<T>) -> Option<T> {
        self.newlines.push(newlines);
        let out = f(self);
        self.newlines.pop();
        out
    }

    fn body(&mut self, end: &Tok) -> Option<Body> {
        let mut body = Body {
            start: self.last,
            ..Default::default()
        };
        loop {
            match self.peek() {
                t if t == end => {
                    self.read();
                    body.end = self.last;
                    return Some(body);
                }
                Tok::Newline => {
                    self.read();
                }
                Tok::Ident(_) => {
                    let Tok::Ident(name) = self.read() else {
                        unreachable!()
                    };
                    let start = self.last;
                    if self.punct("=") {
                        let attr = self.attribute(name, start, false)?;
                        if body.attr(&attr.name).is_some() {
                            return None;
                        }
                        body.attrs.push(attr);
                    } else {
                        body.blocks.push(self.block(name)?);
                    }
                }
                _ => return None,
            }
        }
    }

    fn attribute(&mut self, name: String, start: u32, single: bool) -> Option<Attr> {
        self.read();
        let expr = self.expr()?;
        let end = self.last;
        if !single {
            match self.peek() {
                Tok::Newline => {
                    self.read();
                }
                Tok::Eof => {}
                _ => return None,
            }
        }
        Some(Attr {
            name,
            expr,
            start,
            end,
        })
    }

    fn block(&mut self, kind: String) -> Option<Block> {
        let mut labels = Vec::new();
        loop {
            match self.peek() {
                Tok::Punct("{") => break,
                Tok::Ident(_) => {
                    let Tok::Ident(label) = self.read() else {
                        unreachable!()
                    };
                    labels.push(label);
                }
                Tok::OQuote => {
                    self.read();
                    let mut label = String::new();
                    loop {
                        match self.read() {
                            Tok::Lit(s) => label.push_str(&s),
                            Tok::CQuote => break,
                            _ => return None,
                        }
                    }
                    labels.push(label);
                }
                _ => return None,
            }
        }
        self.read();
        let body = match self.peek() {
            Tok::Newline | Tok::Eof | Tok::Punct("}") => self.body(&Tok::Punct("}"))?,
            Tok::Ident(_) => {
                let Tok::Ident(name) = self.read() else {
                    unreachable!()
                };
                let start = self.last;
                if !self.punct("=") {
                    return None;
                }
                let attr = self.attribute(name, start, true)?;
                self.expect("}")?;
                Body {
                    start: attr.start,
                    end: attr.end,
                    attrs: vec![attr],
                    blocks: Vec::new(),
                }
            }
            _ => return None,
        };
        match self.peek() {
            Tok::Newline => {
                self.read();
            }
            Tok::Eof => {}
            _ => return None,
        }
        Some(Block { kind, labels, body })
    }

    fn expr(&mut self) -> Option<Expr> {
        let cond = self.binary(0)?;
        if !self.punct("?") {
            return Some(cond);
        }
        self.read();
        let t = self.expr()?;
        self.expect(":")?;
        let f = self.expr()?;
        Some(Expr::Cond(Box::new(cond), Box::new(t), Box::new(f)))
    }

    fn binary(&mut self, level: usize) -> Option<Expr> {
        if level == BINARY.len() {
            return self.traversals();
        }
        let mut lhs = self.binary(level + 1)?;
        while let Some(&(_, op)) = BINARY[level].iter().find(|(p, _)| self.punct(p)) {
            self.read();
            let rhs = self.binary(level + 1)?;
            lhs = Expr::Binary(op, Box::new(lhs), Box::new(rhs));
        }
        Some(lhs)
    }

    fn traversals(&mut self) -> Option<Expr> {
        let term = self.term()?;
        self.postfix(term)
    }

    fn postfix(&mut self, mut expr: Expr) -> Option<Expr> {
        fn relative(expr: Expr, step: Step) -> Expr {
            match expr {
                Expr::Scope(root, mut steps) => {
                    steps.push(step);
                    Expr::Scope(root, steps)
                }
                Expr::Rel(src, mut steps) => {
                    steps.push(step);
                    Expr::Rel(src, steps)
                }
                other => Expr::Rel(Box::new(other), vec![step]),
            }
        }
        loop {
            if self.punct(".") {
                self.read();
                match self.read() {
                    Tok::Ident(name) => expr = relative(expr, Step::Attr(name)),
                    Tok::Num(n) if !n.contains(['.', 'e', 'E']) => {
                        expr = relative(expr, Step::Index(Value::Number(Number::parse(&n)?)))
                    }
                    Tok::Punct("*") => {
                        while self.punct(".") {
                            self.read();
                            match self.read() {
                                Tok::Ident(_) => {}
                                Tok::Num(n) if !n.contains(['.', 'e', 'E']) => {}
                                _ => return None,
                            }
                        }
                        expr = Expr::Other(vec![expr]);
                    }
                    _ => return None,
                }
            } else if self.punct("[") {
                self.read();
                if self.punct("*") {
                    self.read();
                    self.expect("]")?;
                    let each = self.postfix(Expr::Other(Vec::new()))?;
                    expr = Expr::Other(vec![expr, each]);
                    continue;
                }
                let key = self.with(false, |p| {
                    let key = p.expr()?;
                    p.expect("]")?;
                    Some(key)
                })?;
                expr = match key {
                    Expr::Lit(v) => relative(expr, Step::Index(v)),
                    Expr::Template(parts)
                        if parts.len() == 1 && matches!(parts[0], Expr::Lit(_)) =>
                    {
                        let Some(Expr::Lit(v)) = parts.into_iter().next() else {
                            unreachable!()
                        };
                        relative(expr, Step::Index(v))
                    }
                    key => Expr::Index(Box::new(expr), Box::new(key)),
                };
            } else {
                return Some(expr);
            }
        }
    }

    fn term(&mut self) -> Option<Expr> {
        match self.read() {
            Tok::Punct("(") => self.with(false, |p| {
                let e = p.expr()?;
                p.expect(")")?;
                Some(Expr::Paren(Box::new(e)))
            }),
            Tok::Num(n) => Some(Expr::Lit(Value::Number(Number::parse(&n)?))),
            Tok::Ident(name) => match name.as_str() {
                "true" => Some(Expr::Lit(Value::Bool(true))),
                "false" => Some(Expr::Lit(Value::Bool(false))),
                "null" => Some(Expr::Lit(NULL)),
                _ if self.punct("(") => self.call(name),
                _ if self.punct("::") => None,
                _ => Some(Expr::Scope(name, Vec::new())),
            },
            Tok::OQuote => self.template(&Tok::CQuote, false),
            Tok::OHeredoc(flush) => self.template(&Tok::CHeredoc, flush),
            Tok::Punct("-") => Some(Expr::Neg(Box::new(self.traversals()?))),
            Tok::Punct("!") => Some(Expr::Not(Box::new(self.traversals()?))),
            Tok::Punct("[") => self.with(false, |p| {
                if matches!(p.peek(), Tok::Ident(k) if k == "for") {
                    return p.for_expr("]");
                }
                let mut items = Vec::new();
                loop {
                    if p.punct("]") {
                        p.read();
                        return Some(Expr::Tuple(items));
                    }
                    items.push(p.expr()?);
                    if p.punct("]") {
                        continue;
                    }
                    p.expect(",")?;
                }
            }),
            Tok::Punct("{") => {
                let is_for = self.with(false, |p| {
                    Some(matches!(p.peek(), Tok::Ident(k) if k == "for"))
                })?;
                if is_for {
                    return self.with(false, |p| p.for_expr("}"));
                }
                self.with(true, |p| {
                    let mut items = Vec::new();
                    loop {
                        match p.peek() {
                            Tok::Newline => {
                                p.read();
                                continue;
                            }
                            Tok::Punct("}") => {
                                p.read();
                                return Some(Expr::Object(items));
                            }
                            _ => {}
                        }
                        let forced = p.punct("(");
                        let key = p.expr()?;
                        if !p.punct("=") && !p.punct(":") {
                            return None;
                        }
                        p.read();
                        let value = p.expr()?;
                        items.push((key, forced, value));
                        match p.peek() {
                            Tok::Punct("}") => {}
                            Tok::Punct(",") | Tok::Newline => {
                                p.read();
                            }
                            _ => return None,
                        }
                    }
                })
            }
            _ => None,
        }
    }

    fn call(&mut self, name: String) -> Option<Expr> {
        self.read();
        self.with(false, |p| {
            let mut args = Vec::new();
            loop {
                if p.punct(")") {
                    p.read();
                    return Some(Expr::Call(name, args, false));
                }
                args.push(p.expr()?);
                match p.read() {
                    Tok::Punct(")") => return Some(Expr::Call(name, args, false)),
                    Tok::Punct("...") => {
                        p.expect(")")?;
                        return Some(Expr::Call(name, args, true));
                    }
                    Tok::Punct(",") => {}
                    _ => return None,
                }
            }
        })
    }

    fn for_expr(&mut self, close: &str) -> Option<Expr> {
        self.read();
        let Tok::Ident(_) = self.read() else {
            return None;
        };
        if self.punct(",") {
            self.read();
            let Tok::Ident(_) = self.read() else {
                return None;
            };
        }
        if !matches!(self.read(), Tok::Ident(k) if k == "in") {
            return None;
        }
        let mut parts = vec![self.expr()?];
        self.expect(":")?;
        parts.push(self.expr()?);
        if close == "}" {
            self.expect("=>")?;
            parts.push(self.expr()?);
            if self.punct("...") {
                self.read();
            }
        }
        if matches!(self.peek(), Tok::Ident(k) if k == "if") {
            self.read();
            parts.push(self.expr()?);
        }
        self.expect(close)?;
        Some(Expr::Other(parts))
    }

    fn template(&mut self, end: &Tok, flush: bool) -> Option<Expr> {
        enum Part {
            Lit(String, bool),
            Interp(Expr),
        }
        let mut parts = Vec::new();
        let mut line_start = true;
        loop {
            match &self.toks[self.pos].tok {
                t if t == end => {
                    self.read();
                    break;
                }
                Tok::Lit(s) => {
                    let s = s.clone();
                    self.read();
                    let next = s.ends_with('\n');
                    parts.push(Part::Lit(s, line_start));
                    line_start = next;
                }
                Tok::Interp => {
                    self.read();
                    let e = self.with(false, |p| {
                        let e = p.expr()?;
                        (p.read() == Tok::SeqEnd).then_some(e)
                    })?;
                    parts.push(Part::Interp(e));
                    line_start = false;
                }
                _ => return None,
            }
        }
        if flush {
            let mut min = usize::MAX;
            let mut start = true;
            for part in &parts {
                if start {
                    min = min.min(match part {
                        Part::Lit(s, _) => {
                            let trimmed = s.trim_start();
                            if !s[..s.len() - trimmed.len()].is_ascii() {
                                return None;
                            }
                            if trimmed.is_empty() && s.ends_with('\n') {
                                usize::MAX
                            } else {
                                s.len() - trimmed.len()
                            }
                        }
                        Part::Interp(_) => 0,
                    });
                }
                start = matches!(part, Part::Lit(s, _) if s.ends_with('\n'));
            }
            for part in &mut parts {
                if let Part::Lit(s, true) = part {
                    let trimmed = s.trim_start();
                    if !(trimmed.is_empty() && s.ends_with('\n')) {
                        let cut = min.min(s.len() - trimmed.len());
                        *s = s[cut..].to_string();
                    }
                }
            }
        }
        let passthru = parts.len() == 1 && matches!(parts[0], Part::Interp(_));
        let mut exprs: Vec<Expr> = Vec::new();
        for part in parts {
            match part {
                Part::Lit(s, _) => {
                    if let Some(Expr::Lit(Value::String(prev))) = exprs.last_mut() {
                        prev.push_str(&s);
                    } else {
                        exprs.push(Expr::Lit(Value::String(s)));
                    }
                }
                Part::Interp(e) => exprs.push(e),
            }
        }
        if passthru {
            return exprs.pop().map(|e| Expr::Wrap(Box::new(e)));
        }
        if exprs.is_empty() {
            exprs.push(Expr::Lit(Value::String(String::new())));
        }
        Some(Expr::Template(exprs))
    }
}

/// `reviewTerraform` for one file: valid syntax and no `versioning` argument on a Google
/// Storage bucket, which Trivy reports as a configuration issue.
pub(super) fn review(src: &str) -> Option<Body> {
    let body = parse(src)?;
    let invalid = body.blocks.iter().any(|b| {
        b.kind == "resource"
            && b.labels.len() == 2
            && b.labels[0] == "google_storage_bucket"
            && b.body.attr("versioning").is_some()
    });
    (!invalid).then_some(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore]
    fn parse_matches_hclsyntax() {
        let dir = std::path::PathBuf::from(std::env::var("PAIKATA_TF_DIR").unwrap());
        let oracle: std::collections::BTreeMap<String, bool> = serde_json::from_slice(
            &std::fs::read(std::env::var("PAIKATA_TF_PARSE").unwrap()).unwrap(),
        )
        .unwrap();
        let (mut same, mut stricter) = (0, Vec::new());
        for (path, ok) in &oracle {
            let text = std::fs::read(dir.join(path)).unwrap();
            let rust = std::str::from_utf8(&text).ok().and_then(review).is_some();
            match (rust, *ok) {
                (a, b) if a == b => same += 1,
                (false, true) => stricter.push(path.clone()),
                (true, false) => panic!("Rust accepts {path}, which hclsyntax rejects"),
                _ => unreachable!(),
            }
        }
        println!("same {same} stricter {}", stricter.len());
        for p in stricter.iter().take(40) {
            println!("  STRICTER {p}");
        }
    }

    #[test]
    fn hcl_bodies_ranges_and_expressions() {
        let src = "resource \"a\" \"b\" {\n  x = 1 # c\n  y = \"a${var.v}b\"\n  z = <<-EOF\n    one\n      two\n    EOF\n  inner { k = [1,\n 2] }\n}\nlocals {\n  m = { a = 1, \"b\": -2 }\n  w = \"${x}\"\n  i = a.b[0].c[\"k\"][d]\n}\n";
        let body = parse(src).unwrap();
        let r = &body.blocks[0];
        assert_eq!(
            (r.kind.as_str(), &r.labels[..]),
            ("resource", &["a".to_string(), "b".into()][..])
        );
        assert_eq!((r.body.start, r.body.end), (1, 10));
        let z = r.body.attr("z").unwrap();
        assert_eq!((z.start, z.end), (4, 7));
        let Expr::Template(parts) = &z.expr else {
            panic!()
        };
        assert!(matches!(&parts[0], Expr::Lit(Value::String(s)) if s == "one\n  two\n"));
        let inner = &r.body.blocks[0].body;
        assert_eq!((inner.start, inner.end), (8, 9));
        let locals = &body.blocks[1].body;
        assert!(matches!(locals.attr("w").unwrap().expr, Expr::Wrap(_)));
        let Expr::Index(coll, _) = &locals.attr("i").unwrap().expr else {
            panic!()
        };
        assert!(matches!(&**coll, Expr::Scope(root, steps) if root == "a" && steps.len() == 4));
        for bad in [
            "a = 1, b = 2\n",
            "a = 1\na = 2\n",
            "a = \"${x}%{if y}\"\n",
            "a = \"x\ny\"\n",
            "a {\n}x\n",
            "a = 1 b\n",
        ] {
            assert!(parse(bad).is_none(), "{bad}");
        }
        assert!(
            parse("a = [for x in y : x if x]\nb = c[*].d\nc = {for k, v in m : k => v...}\n")
                .is_some()
        );
    }
}
