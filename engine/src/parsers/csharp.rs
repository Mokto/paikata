use anyhow::{Context as _, Result};
use std::{ops::ControlFlow, time::Instant};
use tree_sitter::{ParseOptions, Parser};

pub(crate) fn parse(src: &str, deadline: Instant) -> Result<tree_sitter::Tree> {
    let mut parser = Parser::new();
    parser.set_language(&tree_sitter_c_sharp::LANGUAGE.into())?;
    let mut cancel = |_: &tree_sitter::ParseState| {
        if Instant::now() >= deadline {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    };
    parser
        .parse_with_options(
            &mut |offset, _| &src.as_bytes()[offset..],
            None,
            Some(ParseOptions::new().progress_callback(&mut cancel)),
        )
        .context("parse cancelled")
}
