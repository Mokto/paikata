use anyhow::{Result, ensure};
use std::collections::HashMap;
use std::time::Instant;
use tree_sitter::Node;

pub(super) fn language() -> tree_sitter::Language {
    tree_sitter_php::LANGUAGE_PHP.into()
}

pub(crate) fn program<'a>(
    arena: &'a mago_allocator::LocalArena,
    src: &[u8],
    deadline: Instant,
) -> Option<&'a mago_syntax::cst::Program<'a>> {
    use mago_database::file::FileId;
    use mago_syntax::{lexer::Lexer, token::TokenKind::*};
    use mago_syntax_core::input::Input;
    if src.len() > 256 * 1024 || src.contains(&0) || Instant::now() >= deadline {
        return None;
    }
    let id = FileId::new(b"source.php");
    let mut lexer = Lexer::new(
        Input::new(id, src),
        mago_syntax::settings::LexerSettings::default(),
    );
    let (mut depth, mut run) = (0usize, 0);
    // Mago's expression limit alone doesn't bound recursive statements or long member chains.
    let mut controls = 0;
    for i in 0..=72_000 {
        if i == 72_000 || i % 512 == 0 && Instant::now() >= deadline {
            return None;
        }
        let Some(token) = lexer.advance() else { break };
        let kind = token.ok()?.kind;
        if kind.is_trivia() || matches!(kind, Comma | LiteralInteger) {
            continue;
        }
        run += 1;
        match kind {
            ShortOpenTag | HaltCompiler => return None,
            If | For | Foreach | While | Do | Switch | Declare => controls += 1,
            LeftBrace | LeftBracket | LeftParenthesis | HashLeftBracket | DollarLeftBrace => {
                depth += 1
            }
            RightBrace | RightBracket | RightParenthesis => depth = depth.saturating_sub(1),
            Semicolon | CloseTag => run = 0,
            _ => {}
        }
        if depth > 64 || run > 768 || controls > 256 {
            return None;
        }
    }
    let program = mago_syntax::parser::parse_file_content(arena, id, src);
    (!program.has_errors() && Instant::now() < deadline).then_some(program)
}

/// A class or function name resolved by PHP's compile-time rules, lowercased.
pub struct Name {
    pub fqn: String,
    pub call: bool,
    pub line: usize,
}

#[derive(Clone, Default)]
struct Scope {
    namespace: String,
    classes: HashMap<String, String>,
    functions: HashMap<String, String>,
}

struct Walk<'a> {
    src: &'a str,
    scope: Scope,
    names: Vec<Name>,
}

pub fn names(src: &str, deadline: Instant) -> Result<Vec<Name>> {
    let tree = super::tree(src, "php", deadline)?;
    let mut walk = Walk {
        src,
        scope: Scope::default(),
        names: Vec::new(),
    };
    walk.visit(tree.root_node(), 0)?;
    Ok(walk.names)
}

fn join(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}\\{name}")
    }
}

impl<'a> Walk<'a> {
    fn text(&self, node: Node) -> &'a str {
        &self.src[node.byte_range()]
    }

    fn push(&mut self, fqn: Option<String>, call: bool, node: Node) {
        if let Some(fqn) = fqn {
            self.names.push(Name {
                fqn: fqn.to_ascii_lowercase(),
                call,
                line: node.start_position().row + 1,
            });
        }
    }

    fn class(&self, name: &str) -> Option<String> {
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c == '\\' || c == '_' || c.is_alphanumeric())
        {
            return None;
        }
        if let Some(full) = name.strip_prefix('\\') {
            return Some(full.to_owned());
        }
        let (first, rest) = name
            .split_once('\\')
            .map_or((name, None), |(f, r)| (f, Some(r)));
        let first = first.to_ascii_lowercase();
        if first == "namespace" {
            return rest.map(|rest| join(&self.scope.namespace, rest));
        }
        if rest.is_none() && matches!(first.as_str(), "self" | "static" | "parent") {
            return None;
        }
        Some(match (self.scope.classes.get(&first), rest) {
            (Some(import), Some(rest)) => join(import, rest),
            (Some(import), None) => import.clone(),
            (None, _) => join(&self.scope.namespace, name),
        })
    }

    // PHP falls back from the current namespace to a global function, so an unqualified call
    // without `use function` is not attributed.
    fn function(&self, name: &str) -> Option<String> {
        if name.contains('\\') {
            self.class(name)
        } else {
            self.scope
                .functions
                .get(&name.to_ascii_lowercase())
                .cloned()
        }
    }

    fn import(&mut self, declaration: Node) {
        let mut prefix = None;
        let mut clauses = Vec::new();
        let mut cursor = declaration.walk();
        for child in declaration.named_children(&mut cursor) {
            match child.kind() {
                "namespace_name" => prefix = Some(self.text(child).trim_start_matches('\\')),
                "namespace_use_clause" => clauses.push(child),
                "namespace_use_group" => {
                    let mut cursor = child.walk();
                    clauses.extend(
                        child
                            .named_children(&mut cursor)
                            .filter(|c| c.kind() == "namespace_use_clause"),
                    );
                }
                _ => {}
            }
        }
        let default = declaration.child_by_field_name("type").map(|t| t.kind());
        for clause in clauses {
            let kind = clause
                .child_by_field_name("type")
                .map(|t| t.kind())
                .or(default);
            let mut cursor = clause.walk();
            let Some(target) = clause
                .named_children(&mut cursor)
                .find(|c| matches!(c.kind(), "name" | "qualified_name"))
            else {
                continue;
            };
            let path = self.text(target).trim_start_matches('\\');
            let full = prefix.map_or_else(|| path.to_owned(), |p| join(p, path));
            let alias = clause
                .child_by_field_name("alias")
                .map_or_else(|| full.rsplit('\\').next().unwrap(), |a| self.text(a))
                .to_ascii_lowercase();
            match kind {
                Some("const") => continue,
                Some("function") => self.scope.functions.insert(alias, full.clone()),
                _ => self.scope.classes.insert(alias, full.clone()),
            };
            self.push(Some(full), false, clause);
        }
    }

    fn reference(&mut self, node: Node) {
        let Some(parent) = node.parent() else { return };
        let field = |name| parent.child_by_field_name(name) == Some(node);
        let text = self.text(node);
        let (fqn, call) = match parent.kind() {
            "object_creation_expression" => (self.class(text), true),
            "scoped_call_expression" if field("scope") => (self.class(text), true),
            "function_call_expression" if field("function") => (self.function(text), true),
            "class_constant_access_expression" | "scoped_property_access_expression"
                if parent.named_child(0) == Some(node) =>
            {
                (self.class(text), false)
            }
            "binary_expression"
                if field("right")
                    && parent
                        .child_by_field_name("operator")
                        .is_some_and(|o| o.kind() == "instanceof") =>
            {
                (self.class(text), false)
            }
            "named_type"
            | "base_clause"
            | "class_interface_clause"
            | "use_declaration"
            | "attribute" => (self.class(text), false),
            _ => return,
        };
        self.push(fqn, call, node);
    }

    fn visit(&mut self, node: Node, depth: usize) -> Result<()> {
        ensure!(depth < 192);
        match node.kind() {
            "namespace_definition" => {
                let namespace = node
                    .child_by_field_name("name")
                    .map_or("", |n| self.text(n))
                    .to_owned();
                let fresh = Scope {
                    namespace,
                    ..Scope::default()
                };
                if let Some(body) = node.child_by_field_name("body") {
                    let outer = std::mem::replace(&mut self.scope, fresh);
                    self.visit(body, depth + 1)?;
                    self.scope = outer;
                } else {
                    self.scope = fresh;
                }
                return Ok(());
            }
            "namespace_use_declaration" => {
                self.import(node);
                return Ok(());
            }
            "name" | "qualified_name" => {
                self.reference(node);
                return Ok(());
            }
            _ => {}
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.visit(child, depth + 1)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn resolved(src: &str) -> Vec<(String, bool, usize)> {
        names(src, Instant::now() + Duration::from_secs(5))
            .unwrap()
            .into_iter()
            .map(|n| (n.fqn, n.call, n.line))
            .collect()
    }

    #[test]
    fn php_names_follow_compile_time_resolution() {
        let src = r#"<?php
namespace App\Http;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\{Yaml\Yaml, Process as P};
use function GuzzleHttp\Psr7\str;
use const Foo\BAR;
class C extends \Monolog\Logger implements Psr\Log\LoggerInterface {
    public function f(REQUEST $r, self $s): void {
        $x = new Request();
        yaml::parse($s);
        STR($y);
        \GuzzleHttp\Psr7\parse_query($q);
        $o = new P\Sub();
        strlen(BAR);
        local();
        parent::f($r);
        $r->getHost();
        new $dynamic();
        $dynamic::make();
        echo 'Symfony\Component\Yaml\Yaml::parse()';
    }
}
?>
<p><?= Yaml::dump($a) ?></p>
"#;
        let call = |fqn: &str, line| (fqn.to_owned(), true, line);
        let seen = |fqn: &str, line| (fqn.to_owned(), false, line);
        assert_eq!(
            resolved(src),
            [
                seen("symfony\\component\\httpfoundation\\request", 3),
                seen("symfony\\component\\yaml\\yaml", 4),
                seen("symfony\\component\\process", 4),
                seen("guzzlehttp\\psr7\\str", 5),
                seen("monolog\\logger", 7),
                seen("app\\http\\psr\\log\\loggerinterface", 7),
                seen("symfony\\component\\httpfoundation\\request", 8),
                call("symfony\\component\\httpfoundation\\request", 9),
                call("symfony\\component\\yaml\\yaml", 10),
                call("guzzlehttp\\psr7\\str", 11),
                call("guzzlehttp\\psr7\\parse_query", 12),
                call("symfony\\component\\process\\sub", 13),
                call("symfony\\component\\yaml\\yaml", 24),
            ]
        );
    }

    #[test]
    fn php_imports_are_scoped_to_their_namespace() {
        let src =
            "<?php\nnamespace A { use Vendor\\Lib; Lib::run(); }\nnamespace B { Lib::run(); }\n";
        assert_eq!(
            resolved(src),
            [
                ("vendor\\lib".to_owned(), false, 2),
                ("vendor\\lib".to_owned(), true, 2),
                ("b\\lib".to_owned(), true, 3),
            ]
        );
        let src = "<?php\nnamespace A;\nuse Vendor\\Lib;\nnamespace B;\nLib::run();\n";
        assert_eq!(resolved(src).last().unwrap().0, "b\\lib");
        assert!(
            names(
                "<?php\nnew Foo(;\n",
                Instant::now() + Duration::from_secs(5)
            )
            .is_err()
        );
    }
}
