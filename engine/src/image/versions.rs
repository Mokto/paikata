//! knqyf263/go-deb-version and go-apk-version as Trivy uses them, for ASCII input. `None` means
//! Rust can't be sure it matches Go, so the caller declines.
use std::cmp::Ordering;

#[derive(Clone, PartialEq)]
pub(super) struct Deb {
    pub epoch: u64,
    pub upstream: String,
    pub revision: String,
}

impl Deb {
    /// `Some(None)` for a version Go rejects.
    pub fn parse(raw: &str) -> Option<Option<Self>> {
        if !raw.is_ascii() || raw.len() > 256 {
            return None;
        }
        let ver = raw.trim_matches(|c: char| c.is_ascii_whitespace() || c == '\x0b');
        let (epoch, rest) = match ver.split_once(':') {
            Some((e, rest)) => {
                let digits = e.strip_prefix(['+', '-']).unwrap_or(e);
                if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                    return Some(None);
                }
                if digits.len() > 9 {
                    return None;
                }
                let n: u64 = digits.parse().ok()?;
                if e.starts_with('-') && n != 0 {
                    return Some(None);
                }
                (n, rest)
            }
            None => (0, ver),
        };
        let (upstream, revision) = match rest.rfind('-') {
            Some(i) => (&rest[..i], &rest[i + 1..]),
            None => (rest, ""),
        };
        let valid_upstream = upstream.as_bytes().first().is_some_and(u8::is_ascii_digit)
            && upstream
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-+~:_".contains(&b));
        let valid_revision = revision
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+.~_".contains(&b));
        if !valid_upstream || !valid_revision {
            return Some(None);
        }
        if upstream
            .split(|c: char| !c.is_ascii_digit())
            .any(|n| n.len() > 18)
            || revision
                .split(|c: char| !c.is_ascii_digit())
                .any(|n| n.len() > 18)
        {
            return None;
        }
        Some(Some(Self {
            epoch,
            upstream: upstream.into(),
            revision: revision.into(),
        }))
    }

    pub fn cmp(&self, other: &Self) -> Ordering {
        if self == other {
            return Ordering::Equal;
        }
        self.epoch
            .cmp(&other.epoch)
            .then_with(|| part(&self.upstream, &other.upstream))
            .then_with(|| part(&self.revision, &other.revision))
    }
}

fn order(c: u8) -> i64 {
    if c.is_ascii_alphabetic() {
        c as i64
    } else if c == b'~' {
        -1
    } else {
        c as i64 + 256
    }
}

fn part(a: &str, b: &str) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }
    let split = |s: &str| {
        let mut numbers: Vec<i64> = Vec::new();
        let mut strings: Vec<String> = Vec::new();
        if s.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            strings.push(String::new());
        }
        let bytes = s.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let digit = bytes[i].is_ascii_digit();
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() == digit {
                i += 1;
            }
            if digit {
                numbers.push(s[start..i].parse().unwrap_or(0));
            } else {
                strings.push(s[start..i].into());
            }
        }
        (numbers, strings)
    };
    let (n1, s1) = split(a);
    let (n2, s2) = split(b);
    let len = n1.len().max(n2.len()).max(s1.len()).max(s2.len());
    for i in 0..len {
        let (x, y) = (
            s1.get(i).map_or("", String::as_str),
            s2.get(i).map_or("", String::as_str),
        );
        if x != y {
            for j in 0..x.len().max(y.len()) {
                let p = x.as_bytes().get(j).map_or(0, |&c| order(c));
                let q = y.as_bytes().get(j).map_or(0, |&c| order(c));
                if p != q {
                    return p.cmp(&q);
                }
            }
        }
        let (p, q) = (*n1.get(i).unwrap_or(&0), *n2.get(i).unwrap_or(&0));
        if p != q {
            return p.cmp(&q);
        }
    }
    Ordering::Equal
}

#[derive(Clone, Copy, PartialEq, PartialOrd, Debug)]
enum Token {
    Invalid = -1,
    DigitOrZero = 0,
    Digit,
    Letter,
    Suffix,
    SuffixNo,
    RevisionNo,
    End,
}

/// go-apk-version's `bufio.Reader` cursor: an unread succeeds only right after a successful read.
struct Cursor<'a> {
    s: &'a [u8],
    at: usize,
    last: Option<usize>,
}

impl Cursor<'_> {
    fn read(&mut self) -> Option<u8> {
        let c = self.s.get(self.at).copied();
        self.last = c.map(|_| 1);
        if c.is_some() {
            self.at += 1;
        }
        c
    }
    fn unread(&mut self) {
        if let Some(n) = self.last.take() {
            self.at -= n;
        }
    }
    fn peek(&mut self, n: usize) -> &[u8] {
        self.last = None;
        &self.s[self.at..(self.at + n).min(self.s.len())]
    }
    fn discard(&mut self, n: usize) {
        self.last = None;
        self.at = (self.at + n).min(self.s.len());
    }
}

fn next_token(v: &mut Cursor, t: Token) -> Token {
    let c = v.read();
    let r = c.unwrap_or(0);
    let mut n = if c.is_none() {
        Token::End
    } else {
        Token::Invalid
    };
    if (t == Token::Digit || t == Token::DigitOrZero) && r.is_ascii_lowercase() {
        n = Token::Letter;
    } else if t == Token::Letter && r.is_ascii_digit() {
        n = Token::Digit;
    } else if t == Token::Suffix && r.is_ascii_digit() {
        n = Token::SuffixNo;
    } else {
        match r {
            b'.' => n = Token::DigitOrZero,
            b'_' => n = Token::Suffix,
            b'-' => {
                n = if v.read().is_none() {
                    Token::Invalid
                } else {
                    Token::RevisionNo
                };
            }
            _ => {}
        }
    }
    if matches!(
        n,
        Token::End | Token::Letter | Token::Digit | Token::SuffixNo
    ) {
        v.unread();
    }
    if n < t {
        return match (n, t) {
            (Token::DigitOrZero, Token::Digit)
            | (Token::Suffix, Token::SuffixNo)
            | (Token::Digit, Token::Letter) => n,
            _ => Token::Invalid,
        };
    }
    n
}

const PRE: [&[u8]; 4] = [b"alpha", b"beta", b"pre", b"rc"];
const POST: [&[u8]; 5] = [b"cvs", b"svn", b"git", b"hg", b"p"];

fn get_token(v: &mut Cursor, mut t: Token) -> Option<(i64, Token)> {
    let mut nt = Token::Invalid;
    let mut value: i64 = 0;
    let mut r = v.read().unwrap_or(0);
    match t {
        Token::DigitOrZero if r == b'0' => {
            loop {
                value -= 1;
                match v.read() {
                    None => break,
                    Some(b'0') => {}
                    Some(_) => {
                        v.unread();
                        break;
                    }
                }
            }
            nt = Token::Digit;
        }
        Token::DigitOrZero | Token::Digit | Token::SuffixNo | Token::RevisionNo => {
            let mut digits = 0;
            while r.is_ascii_digit() {
                digits += 1;
                if digits > 18 {
                    return None;
                }
                value = value * 10 + (r - b'0') as i64;
                match v.read() {
                    Some(c) => r = c,
                    None => break,
                }
            }
            v.unread();
        }
        Token::Letter => value = r as i64,
        Token::Suffix => {
            v.unread();
            let mut found = false;
            for (i, s) in PRE.iter().enumerate() {
                if v.peek(s.len()) == *s {
                    value = i as i64 - PRE.len() as i64;
                    v.discard(s.len());
                    found = true;
                    break;
                }
            }
            if !found {
                value = -1;
                for (i, s) in POST.iter().enumerate() {
                    if v.peek(s.len()) == *s {
                        value = i as i64;
                        v.discard(s.len());
                        break;
                    }
                }
                if value < 0 {
                    return Some((-1, Token::Invalid));
                }
            }
        }
        _ => return Some((-1, Token::Invalid)),
    }
    t = if v.peek(1).is_empty() {
        Token::End
    } else if nt != Token::Invalid {
        nt
    } else {
        next_token(v, t)
    };
    Some((value, t))
}

pub(super) fn apk_valid(s: &str) -> Option<bool> {
    if !s.is_ascii() {
        return None;
    }
    let mut v = Cursor {
        s: s.as_bytes(),
        at: 0,
        last: None,
    };
    let mut t = Token::Digit;
    while t != Token::End && t != Token::Invalid {
        t = get_token(&mut v, t)?.1;
    }
    Some(t == Token::End)
}

pub(super) fn apk_cmp(a: &str, b: &str) -> Option<Ordering> {
    if !a.is_ascii() || !b.is_ascii() {
        return None;
    }
    let mut v1 = Cursor {
        s: a.as_bytes(),
        at: 0,
        last: None,
    };
    let mut v2 = Cursor {
        s: b.as_bytes(),
        at: 0,
        last: None,
    };
    let (mut at, mut bt) = (Token::Digit, Token::Digit);
    let (mut av, mut bv) = (0, 0);
    while at == bt && at != Token::End && at != Token::Invalid && av == bv {
        (av, at) = get_token(&mut v1, at)?;
        (bv, bt) = get_token(&mut v2, bt)?;
    }
    if av != bv {
        return Some(av.cmp(&bv));
    }
    if at == bt {
        return Some(Ordering::Equal);
    }
    if at == Token::Suffix && get_token(&mut v1, at)?.0 < 0 {
        return Some(Ordering::Less);
    }
    if bt == Token::Suffix && get_token(&mut v2, bt)?.0 < 0 {
        return Some(Ordering::Greater);
    }
    Some(if at > bt {
        Ordering::Less
    } else if at < bt {
        Ordering::Greater
    } else {
        Ordering::Equal
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deb_and_apk_follow_go() {
        let deb = |s: &str| Deb::parse(s).unwrap().unwrap();
        for (a, b) in [
            ("1.0~rc1", "1.0"),
            ("1.0", "1.0-1"),
            ("2.0", "1:0.1"),
            ("2.38.1-5+deb12u2", "2.38.1-5+deb12u3"),
            ("1.2.3a", "1.2.3b"),
            ("1.0+b1", "1.0.1"),
        ] {
            assert_eq!(deb(a).cmp(&deb(b)), Ordering::Less, "{a} < {b}");
        }
        assert!(Deb::parse("a1").unwrap().is_none());
        for (a, b) in [
            ("1.2.3-r0", "1.2.3-r1"),
            ("1.2.3_rc1", "1.2.3"),
            ("1.2.3", "1.2.3_p1"),
            ("1.2", "1.10"),
            ("3.0.12-r0", "3.0.13-r0"),
            ("1.01", "1.1"),
        ] {
            assert_eq!(apk_cmp(a, b), Some(Ordering::Less), "{a} < {b}");
        }
        assert_eq!(apk_valid("1.2.3-r0"), Some(true));
        assert_eq!(apk_valid("1.2.3_foo"), Some(false));
        assert_eq!(apk_valid("1.2.3-"), Some(false));
    }
}
