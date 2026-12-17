mod patterns;
mod screen;
mod taint;

use crate::scanners::providers::{Match, Provider, Tool};
use std::{
    io::Read,
    path::{Path, PathBuf},
    time::Instant,
};
use tree_sitter::Node;

pub(crate) struct JavaScript;

const MAX_MATCHES: usize = 4096;

pub(super) const RULES: &[&str] = &{
    let mut ids = [""; taint::RULES.len() + patterns::RULES.len()];
    let mut i = 0;
    while i < taint::RULES.len() {
        ids[i] = taint::RULES[i];
        i += 1;
    }
    while i < ids.len() {
        ids[i] = patterns::RULES[i - taint::RULES.len()];
        i += 1;
    }
    ids
};

fn extension(path: &Path) -> Option<&str> {
    let ext = path.file_name()?.to_str()?.rsplit_once('.')?.1;
    (crate::parsers::js::EXTENSIONS.contains(&ext) || crate::parsers::ts::EXTENSIONS.contains(&ext))
        .then_some(ext)
}

pub(super) fn extensionless(path: &Path) -> bool {
    let mut prefix = Vec::new();
    if crate::regular_file(path)
        .ok()
        .and_then(|f| f.take(256).read_to_end(&mut prefix).ok())
        .is_none()
    {
        return true;
    }
    let header = prefix.split(|b| *b == b'\n').next().unwrap_or_default();
    header.starts_with(b"#!")
        && !matches!(
            header,
            b"#!/bin/sh" | b"#!/bin/bash" | b"#!/usr/bin/env sh" | b"#!/usr/bin/env bash"
        )
}

pub(super) fn targets(
    root: &Path,
    paths: &[PathBuf],
    deadline: Instant,
) -> Option<Vec<serde_json::Value>> {
    let mut files = Vec::new();
    for rel in paths.iter().filter(|p| JavaScript.selects(p)) {
        if Instant::now() >= deadline {
            return None;
        }
        let path = root.join(rel);
        let metadata = path.symlink_metadata().ok()?;
        if !metadata.is_file() || metadata.len() > super::MAX_BYTES {
            return None;
        }
        if extension(rel) == Some("cjs") {
            let mut prefix = [0; 2];
            // Opengrep's .cjs selection can depend on the executable bit and shebang.
            if crate::regular_file(&path).ok()?.read(&mut prefix).ok()? == 2 && prefix == *b"#!" {
                return None;
            }
        }
        files.push(serde_json::Value::String(path.to_str()?.to_owned()));
    }
    Some(files)
}

fn finding(n: Node, rule: &'static str) -> Match {
    let point = n.start_position();
    Match {
        start: n.start_byte(),
        end: n.end_byte(),
        rule,
        line: point.row + 1,
        column: point.column + 1,
    }
}

impl Provider for JavaScript {
    fn tool(&self) -> Tool {
        Tool::Opengrep
    }

    fn policies(&self) -> &'static [&'static str] {
        RULES
    }

    fn selects(&self, path: &Path) -> bool {
        extension(path).is_some()
    }

    fn analyse(&self, path: &Path, src: &[u8], deadline: Instant) -> Option<Vec<Match>> {
        let src = std::str::from_utf8(src).ok()?;
        if src.contains('\0') || Instant::now() >= deadline {
            return None;
        }
        let ext = extension(path)?;
        if screen::irrelevant(src, ext, deadline) {
            return Some(Vec::new());
        }
        let tree = crate::parsers::tree(src, ext, deadline).ok()?;
        let root = tree.root_node();
        let (mut matches, flow) = patterns::analyze(root, src, deadline)?;
        if flow {
            matches.extend(taint::analyze(root, src, deadline)?);
        }
        if matches.len() > MAX_MATCHES {
            return None;
        }
        matches.sort_unstable();
        matches.dedup();
        Some(matches)
    }
}
