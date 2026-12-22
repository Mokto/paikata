use anyhow::Result;
use std::time::Instant;

pub(super) fn language() -> tree_sitter::Language {
    tree_sitter_go::LANGUAGE.into()
}

pub(crate) fn repair(src: &str, deadline: Instant) -> Result<String> {
    super::syntax::go_new(src, deadline)
}
