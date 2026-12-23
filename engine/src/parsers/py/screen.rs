use ruff_python_ast::{ModModule, PythonVersion, token::TokenKind};
use ruff_python_parser::{Mode, ParseOptions, Parsed, lexer::lex, parse};
use std::time::Instant;

pub(crate) fn validated(src: &str, deadline: Instant) -> Option<Parsed<ModModule>> {
    validated_for(src, deadline, PythonVersion::default())
}

pub(crate) fn validated_for(
    src: &str,
    deadline: Instant,
    version: PythonVersion,
) -> Option<Parsed<ModModule>> {
    // Ruff accepts bare CR as a line break; Tree-sitter can report a parse error.
    if src.len() > 512 * 1024
        || src
            .match_indices('\r')
            .any(|(i, _)| src.as_bytes().get(i + 1) != Some(&b'\n'))
    {
        return None;
    }
    // Ruff's recursive parser has no progress callback. Bound the work before
    // entering it, including operator chains and AST destruction, not just brackets.
    let mut lexer = lex(src, Mode::Module);
    let mut indent = 0;
    let mut depth = 0;
    let mut length = 0;
    let mut brackets = [(0, 0); 32];
    let mut flat = true;
    for i in 0..80_000 {
        if i % 512 == 0 && Instant::now() >= deadline {
            return None;
        }
        let kind = lexer.next_token();
        length += 1;
        if length + 3 * indent > 160 {
            return None;
        }
        match kind {
            TokenKind::EndOfFile => {
                if Instant::now() >= deadline {
                    return None;
                }
                let options = ParseOptions::from(Mode::Module).with_target_version(version);
                let parsed = parse(src, options).ok()?.try_into_module()?;
                return parsed.has_no_syntax_errors().then_some(parsed);
            }
            TokenKind::Unknown | TokenKind::TStringStart => return None,
            TokenKind::Newline => {
                length = 0;
                flat = true;
            }
            TokenKind::Lambda | TokenKind::For => flat = false,
            TokenKind::Indent => {
                indent += 1;
                if indent > 32 {
                    return None;
                }
            }
            TokenKind::Dedent => indent -= 1,
            TokenKind::Lpar | TokenKind::Lbrace | TokenKind::Lsqb => {
                *brackets.get_mut(depth)? = (length, 0);
                depth += 1;
            }
            TokenKind::Rpar | TokenKind::Rbrace | TokenKind::Rsqb => {
                depth = depth.checked_sub(1)?;
                length = length.max(brackets[depth].1);
            }
            TokenKind::Comma if flat && depth > 0 => {
                // A suffix after the closing bracket extends the longest argument.
                let (prefix, longest) = &mut brackets[depth - 1];
                *longest = length.max(*longest);
                length = *prefix;
            }
            _ => {}
        }
    }
    None
}

#[test]
fn recursive_or_expired_parses_defer() {
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    assert!(validated("from lib import func", deadline).is_some());
    assert!(validated("s = 'from lib import func'", deadline).is_some());
    assert!(validated("x = 0", Instant::now()).is_none());
    assert!(validated("x = 0\r\ny = 1\r\n", deadline).is_some());
    let nested: String = (0..30)
        .map(|i| format!("{}if x:\n", " ".repeat(i)))
        .collect();
    for src in [
        format!("{}x{}", "(".repeat(500), ")".repeat(500)),
        format!("x{}", ".a".repeat(4096)),
        format!("{nested}{}{}x", " ".repeat(30), "-".repeat(145)),
        format!("f({}x, y){}", "-".repeat(140), ".a".repeat(60)),
        format!("({}x)", "lambda a,b: ".repeat(512)),
        "pass\n".repeat(50_000),
        " ".repeat(524_289),
    ] {
        assert!(validated(&src, deadline).is_none());
    }
}
