use anyhow::{Context, Result};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    io::{self, Read},
    path::Path,
    process::ExitCode,
    time::{Duration, Instant},
};
use walkdir::WalkDir;

const MAX_BYTES: u64 = 512 * 1024;

#[derive(Debug, PartialEq, Serialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
enum Issue {
    Syntax { line: usize, byte_column: usize },
    InvalidText,
    TooLarge,
    Unreadable,
    UnsafePath,
    Timeout,
    TraversalLimit,
    ParserFailed,
}

fn check(input: impl Read, deadline: Instant) -> Result<(), Issue> {
    let deadline = deadline.min(Instant::now() + Duration::from_secs(2));
    if Instant::now() >= deadline {
        return Err(Issue::Timeout);
    }
    let mut bytes = Vec::new();
    input
        .take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Issue::Unreadable)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(Issue::TooLarge);
    }
    let source = std::str::from_utf8(&bytes).map_err(|_| Issue::InvalidText)?;
    if bytes.contains(&0) {
        return Err(Issue::InvalidText);
    }
    if Instant::now() >= deadline {
        return Err(Issue::Timeout);
    }
    let tree = super::syntax::parse_language(source, tree_sitter_scala::LANGUAGE.into(), deadline);
    if Instant::now() >= deadline {
        return Err(Issue::Timeout);
    }
    let tree = tree.map_err(|_| Issue::ParserFailed)?;
    let mut node = tree.root_node();
    if !node.has_error() {
        return Ok(());
    }
    while !node.is_error() && !node.is_missing() {
        let mut cursor = node.walk();
        let Some(child) = node.children(&mut cursor).find(|child| child.has_error()) else {
            break;
        };
        node = child;
    }
    let at = node.start_position();
    Err(Issue::Syntax {
        line: at.row + 1,
        byte_column: at.column + 1,
    })
}

#[derive(Default, Serialize)]
struct Summary {
    accepted: usize,
    rejected: usize,
    unchecked: usize,
    diagnostics: BTreeMap<String, Issue>,
}

impl Summary {
    fn record(&mut self, path: &Path, result: Result<(), Issue>) {
        let Err(issue) = result else {
            self.accepted += 1;
            return;
        };
        if matches!(issue, Issue::Syntax { .. }) {
            self.rejected += 1;
        } else {
            self.unchecked += 1;
        }
        self.diagnostics
            .insert(path.to_string_lossy().into_owned(), issue);
        if self.diagnostics.len() > 100 {
            self.diagnostics.pop_last();
        }
    }

    fn walk(&mut self, root: &Path, deadline: Instant) {
        let root = root.components().as_path();
        let mut entries = WalkDir::new(root).follow_root_links(false).into_iter();
        for index in 0.. {
            let Some(entry) = entries.next() else { break };
            if index >= 100_000 {
                return self.record(Path::new("."), Err(Issue::TraversalLimit));
            }
            if Instant::now() >= deadline {
                return self.record(Path::new("."), Err(Issue::Timeout));
            }
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    let path = error
                        .path()
                        .and_then(|p| p.strip_prefix(root).ok())
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or(Path::new("."));
                    self.record(path, Err(Issue::Unreadable));
                    continue;
                }
            };
            let path = entry.path();
            let Ok(relative) = path.strip_prefix(root) else {
                return self.record(Path::new("."), Err(Issue::UnsafePath));
            };
            if entry.file_type().is_dir() {
                if entry.depth() >= 64 {
                    self.record(relative, Err(Issue::TraversalLimit));
                    entries.skip_current_dir();
                } else if entry.depth() > 0 && entry.file_name() == ".git" {
                    entries.skip_current_dir();
                }
                continue;
            }
            if entry.depth() != 0 && path.extension().is_none_or(|ext| ext != "scala") {
                continue;
            }
            let relative = if entry.depth() == 0 {
                Path::new(entry.file_name())
            } else {
                relative
            };
            let result = if !entry.file_type().is_file() {
                Err(Issue::UnsafePath)
            } else {
                crate::regular_file(path)
                    .map_err(|_| Issue::Unreadable)
                    .and_then(|file| check(file, deadline))
            };
            self.record(relative, result);
        }
    }
}

pub(crate) fn run(path: &Path, timeout: u64) -> Result<ExitCode> {
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(timeout))
        .context("invalid timeout")?;
    let mut summary = Summary::default();
    if path == Path::new("-") {
        summary.record(path, check(io::stdin().lock(), deadline));
    } else {
        summary.walk(path, deadline);
    }
    serde_json::to_writer(io::stdout().lock(), &summary)?;
    println!();
    Ok(
        if summary.unchecked > 0 || summary.accepted + summary.rejected == 0 {
            ExitCode::from(2)
        } else if summary.rejected > 0 {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(source: &[u8]) -> Result<(), Issue> {
        check(source, Instant::now() + Duration::from_secs(2))
    }

    #[test]
    fn scala_two_and_three() {
        parse(
            br#"package example
object Greetings {
  implicit class Greeting(val name: String) extends AnyVal {
    def message: String = s"Hello, $name!"
  }
}"#,
        )
        .unwrap();
        parse(
            b"enum Color:
  case Red, Green, Blue

extension (c: Color)
  def label: String = c.toString
",
        )
        .unwrap();
    }

    #[test]
    fn syntax_errors_do_not_echo_source() {
        let source = "object Example {\r\n  val label = \"é\"; val sentinel = )\r\n}\r\n";
        assert_eq!(
            parse(source.as_bytes()),
            Err(Issue::Syntax {
                line: 2,
                byte_column: 21
            })
        );
        assert_eq!(
            parse(b"object Example {\n  val x = 1\n"),
            Err(Issue::Syntax {
                line: 3,
                byte_column: 1
            })
        );
    }

    #[test]
    fn bounded_input_and_deadline() {
        assert_eq!(parse(b"object Ok {}\0invalid"), Err(Issue::InvalidText));
        assert_eq!(parse(b"// \xff"), Err(Issue::InvalidText));
        let spaces = vec![b' '; MAX_BYTES as usize + 1];
        parse(&spaces[1..]).unwrap();
        assert_eq!(parse(&spaces), Err(Issue::TooLarge));
        assert_eq!(
            check(&b"object Ok {}"[..], Instant::now()),
            Err(Issue::Timeout)
        );
    }
}
