use anyhow::{Result, bail, ensure};
use std::{io::Read, time::Instant};

const MAX_BYTES: u64 = 512 * 1024;

/// Checks one UTF-8 Scala source without compiling it. The deadline cannot interrupt blocking I/O.
pub fn check_scala_syntax(input: impl Read, deadline: Instant) -> Result<()> {
    ensure!(Instant::now() < deadline, "parse cancelled");
    let mut bytes = Vec::new();
    input.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_BYTES,
        "Scala input exceeds 512 KiB"
    );
    ensure!(!bytes.contains(&0), "NUL in Scala input");
    let source = std::str::from_utf8(&bytes)?;
    ensure!(Instant::now() < deadline, "parse cancelled");
    let tree = super::syntax::parse_language(source, tree_sitter_scala::LANGUAGE.into(), deadline)?;
    ensure!(Instant::now() < deadline, "parse cancelled");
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
    bail!(
        "Scala syntax error at line {}, byte column {}",
        at.row + 1,
        at.column + 1
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn check(source: &[u8]) -> Result<()> {
        check_scala_syntax(source, Instant::now() + Duration::from_secs(2))
    }

    #[test]
    fn scala_two_and_three() {
        check(
            br#"package example
object Greetings {
  implicit class Greeting(val name: String) extends AnyVal {
    def message: String = s"Hello, $name!"
  }
}"#,
        )
        .unwrap();
        check(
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
            check(source.as_bytes()).unwrap_err().to_string(),
            "Scala syntax error at line 2, byte column 21"
        );
        assert_eq!(
            check(b"object Example {\n  val x = 1\n")
                .unwrap_err()
                .to_string(),
            "Scala syntax error at line 3, byte column 1"
        );
    }

    #[test]
    fn bounded_input_and_deadline() {
        assert!(check(b"object Ok {}\0invalid").is_err());
        assert!(check(b"// \xff").is_err());
        let spaces = vec![b' '; MAX_BYTES as usize + 1];
        check(&spaces[1..]).unwrap();
        assert!(check(&spaces).is_err());
        assert!(check_scala_syntax(&b"object Ok {}"[..], Instant::now()).is_err());
    }
}
