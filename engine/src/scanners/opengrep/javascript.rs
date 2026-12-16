//! The JavaScript and TypeScript taint policies in rules.yaml, with Opengrep's results at a
//! fraction of its CPU.
mod taint;

use crate::scanners::providers::{Match, Tool};
use std::{path::Path, time::Instant};

pub(crate) struct Taint;

impl crate::scanners::providers::Provider for Taint {
    fn tool(&self) -> Tool {
        Tool::Opengrep
    }

    fn policies(&self) -> &'static [&'static str] {
        &taint::RULES
    }

    fn selects(&self, path: &Path) -> bool {
        path.extension().and_then(|e| e.to_str()).is_some_and(|e| {
            crate::parsers::js::EXTENSIONS.contains(&e)
                || crate::parsers::ts::EXTENSIONS.contains(&e)
        })
    }

    fn analyse(&self, path: &Path, src: &[u8], deadline: Instant) -> Option<Vec<Match>> {
        let src = std::str::from_utf8(src).ok()?;
        if !taint::relevant(src) {
            return Some(vec![]);
        }
        let ext = path.extension()?.to_str()?;
        let tree = crate::parsers::repaired(src, ext, deadline).ok()?;
        taint::analyze(tree.root_node(), src)
    }
}
