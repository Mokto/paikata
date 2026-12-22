//! Lowers Dockerfiles to the shared tree. Only `FROM` and `ADD` have policies.
use super::matcher::{Kind, Node};

const OTHER: &[&str] = &[
    "RUN",
    "CMD",
    "LABEL",
    "EXPOSE",
    "ENV",
    "COPY",
    "ENTRYPOINT",
    "VOLUME",
    "USER",
    "WORKDIR",
    "ARG",
    "STOPSIGNAL",
    "HEALTHCHECK",
    "SHELL",
    "MAINTAINER",
];

/// The file's instructions, and the offset of the first invalid one.
pub(super) fn parse(src: &str, pattern: bool) -> Option<(Node, Option<usize>)> {
    let mut out = Node::new(Kind::Map, "", 0, src.len());
    let mut bad = None;
    let mut at = src.len() - src.strip_prefix('\u{feff}').unwrap_or(src).len();
    let escape = if src[at..]
        .lines()
        // Directives end at the first line that isn't one, even another comment.
        .take_while(|l| {
            l.starts_with('#') && l.contains('=') && l[1..].split_whitespace().count() < 4
        })
        .any(|l| l[1..].trim().to_ascii_lowercase().replace(' ', "") == "escape=`")
    {
        '`'
    } else {
        '\\'
    };
    while at < src.len() {
        let line = src[at..].split_inclusive('\n').next()?;
        let start = at + line.len() - line.trim_start().len();
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            at += line.len();
            continue;
        }
        let (tokens, end) = tokens(src, start, escape);
        at = heredocs(src, &src[start..end], end);
        let mut words = &tokens[..];
        while words
            .first()
            .is_some_and(|w| w.0.eq_ignore_ascii_case("ONBUILD"))
        {
            words = &words[1..]
        }
        let Some((name, words)) = words.split_first() else {
            continue;
        };
        let name = name.0.to_ascii_uppercase();
        if !matches!(&name[..], "FROM" | "ADD") {
            if !OTHER.contains(&&name[..]) || words.is_empty() {
                bad = bad.or(Some(start))
            }
            continue;
        }
        let comment = words.iter().position(|w| name == "FROM" && w.0 == "#");
        let words = &words[..comment.unwrap_or(words.len())];
        let end = words.last().map_or(end, |t| t.1 + t.0.len());
        let mut node = Node::new(Kind::List, &name[..], start, end);
        let mut flags = Node::new(Kind::Map, "", start, start);
        if pattern {
            flags.kids.push(Node::new(Kind::Dots, "", 0, 0))
        }
        for &(t, start) in words {
            let end = start + t.len();
            if t.starts_with("--") {
                let (key, value) = t.split_once('=').unwrap_or((t, ""));
                let mut pair = Node::new(Kind::Pair, "", start, end);
                pair.kids = vec![
                    Node::new(Kind::Str, key, start, end),
                    Node::new(
                        if pattern { Kind::Meta } else { Kind::Str },
                        value,
                        start,
                        end,
                    ),
                ];
                flags.kids.push(pair);
                continue;
            }
            node.kids.push(match t {
                "..." if pattern => Node::new(Kind::Dots, "", start, end),
                _ if pattern && t.starts_with('$') => Node::new(Kind::Meta, t, start, end),
                _ => Node::new(Kind::Str, t, start, end),
            });
        }
        node.kids.insert(0, flags);
        // Opengrep's text prefilter needs the keyword in capitals somewhere in the file.
        if src.contains(&name[..]) {
            out.kids.push(node)
        }
    }
    Some((out, bad))
}

/// The words of the instruction at `at` with their offsets, and the end of its last line.
fn tokens(src: &str, mut at: usize, escape: char) -> (Vec<(&str, usize)>, usize) {
    let mut out: Vec<(&str, usize)> = Vec::new();
    let (mut word, mut quote, mut array) = (None, None, false);
    let continued = |i: usize| {
        src[i..].starts_with(escape)
            && src[i + 1..]
                .trim_start_matches([' ', '\t', '\r'])
                .starts_with('\n')
    };
    while let Some(c) = src[at..].chars().next() {
        if continued(at) {
            if let Some(s) = word.take() {
                out.push((&src[s..at], s))
            }
            at += src[at..].find('\n').unwrap() + 1;
            // Comments and blank lines inside an instruction are skipped.
            while let Some(line) = src[at..]
                .split_inclusive('\n')
                .next()
                .filter(|l| l.trim().is_empty() || l.trim_start().starts_with('#'))
            {
                at += line.len()
            }
            continue;
        }
        // Opengrep reads an array over several lines.
        let open = array
            && (src[..at].trim_end().ends_with(['[', ','])
                || src[at..].trim_start().starts_with(']'));
        if c == '\n' && !open {
            break;
        }
        // Like Opengrep, only a JSON array keeps quoted spaces together.
        if quote == Some(c) {
            quote = None
        } else if array && quote.is_none() && c == '"' {
            quote = Some(c)
        } else if word.is_none() && c == '[' {
            array = true
        }
        if c.is_whitespace() && quote.is_none() && !array {
            if let Some(s) = word.take() {
                out.push((&src[s..at], s))
            }
        } else if word.is_none() && !c.is_whitespace() {
            word = Some(at)
        }
        if c == ']' && quote.is_none() {
            array = false
        }
        at += c.len_utf8();
        if c == escape
            && quote.is_some()
            && let Some(c) = src[at..].chars().next().filter(|c| *c != '\n')
        {
            at += c.len_utf8()
        }
    }
    if let Some(s) = word {
        out.push((src[s..at].trim_end(), s))
    }
    (out, at + usize::from(at < src.len()))
}

/// The offset after the heredocs that `line` opens.
fn heredocs(src: &str, line: &str, mut at: usize) -> usize {
    for part in line.split("<<").skip(1) {
        let name: String = part
            .trim_start_matches('-')
            .trim_start_matches(['"', '\''])
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        if name.is_empty() || name.starts_with(|c: char| c.is_ascii_digit()) {
            continue;
        }
        let mut end = at;
        for l in src[at..].split_inclusive('\n') {
            end += l.len();
            if l.trim() == name {
                at = end;
                break;
            }
        }
    }
    at
}
