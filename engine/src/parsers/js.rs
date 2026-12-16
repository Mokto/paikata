use anyhow::Result;
use std::time::Instant;

pub(crate) const EXTENSIONS: &[&str] = &["cjs", "js", "jsx", "mjs"];

pub(super) fn language() -> tree_sitter::Language {
    tree_sitter_javascript::LANGUAGE.into()
}

pub(super) fn repair(src: &str, ext: &str, deadline: Instant) -> Result<tree_sitter::Tree> {
    super::syntax::jsx(src, ext, deadline)
}
