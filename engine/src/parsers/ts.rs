use anyhow::Result;
use std::time::Instant;

pub(crate) const EXTENSIONS: &[&str] = &["ts", "tsx", "cts", "mts"];

pub(super) fn language(ext: &str) -> tree_sitter::Language {
    if ext == "tsx" {
        tree_sitter_typescript::LANGUAGE_TSX.into()
    } else {
        tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()
    }
}

pub(super) fn repair(src: &str, ext: &str, deadline: Instant) -> Result<tree_sitter::Tree> {
    if ext == "tsx" {
        super::syntax::jsx(src, ext, deadline)
    } else {
        Ok(super::syntax::overloads(src, deadline)?.1)
    }
}
