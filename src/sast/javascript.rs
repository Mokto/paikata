use super::{Context, Finding, RULES, Severity, finding};
use anyhow::{Context as _, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tree_sitter::Node;

pub(super) const MAX_FILES: usize = 128;

pub(super) fn scan(ctx: &Context, scripts: &[PathBuf]) -> Result<Vec<Finding>> {
    ensure!(scripts.len() <= MAX_FILES);
    ensure!(!std::env::vars_os().any(|(key, _)| {
        let key = key.as_encoded_bytes();
        key.starts_with(b"OPENGREP_") || key.starts_with(b"SEMGREP_")
    }));
    let mut messages = BTreeMap::new();
    let mut digest = Sha256::new();
    for rule in RULES
        .split("\n  - ")
        .filter(|r| r.contains("    languages: [javascript, typescript]\n"))
    {
        digest.update(rule);
        let mut lines = rule.lines();
        let id = lines
            .next()
            .and_then(|l| l.strip_prefix("id: "))
            .context("missing rule id")?;
        let message = lines
            .find_map(|l| l.strip_prefix("    message: "))
            .context("missing message")?;
        messages.insert(id, message);
    }
    // Any change to the six patterns or their options needs a new differential check.
    ensure!(
        format!("{:x}", digest.finalize())
            == "7b02dd376c6ceaef9be71843e261cb6d7ab605ef6b7e336ef7a6ca7c5b182299"
    );
    let root = Path::new(&ctx.input);
    ensure!(root.join(".git").symlink_metadata()?.is_dir());
    let deadline = Instant::now() + Duration::from_millis(100);
    let mut budget = 1024 * 1024;
    let mut findings = Vec::new();
    for file in scripts {
        ensure!(Instant::now() < deadline && file.canonicalize()? == *file);
        let relative = file.strip_prefix(root)?;
        let path = file.to_str().context("invalid path")?;
        let ext = file
            .extension()
            .and_then(|ext| ext.to_str())
            .context("invalid extension")?;
        ensure!(matches!(
            ext,
            "js" | "ts" | "mjs" | "cjs" | "mts" | "cts" | "tsx" | "jsx"
        ));
        let bytes = crate::evidence(file, budget.min(256 * 1024))?;
        budget -= bytes.len() as u64;
        let src = std::str::from_utf8(&bytes)?;
        ensure!(!src.contains('\0'));
        let tree = crate::reachability::tree(src, ext, deadline)?;
        // Opengrep 2.1 prefilters these rules before parsing, including substring matches.
        if ![
            "Function",
            "NODE_TLS_REJECT_UNAUTHORIZED",
            "minVersion",
            "rejectUnauthorized",
        ]
        .iter()
        .any(|token| src.contains(token))
        {
            continue;
        }
        ensure!(matches!(
            relative.parent().and_then(Path::to_str),
            Some("" | "src" | "lib" | "app")
        ));
        let name = relative
            .file_name()
            .context("missing filename")?
            .as_encoded_bytes();
        ensure!(
            name.iter()
                .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(c))
        );
        ensure!(!path.ends_with(".min.js") && !path.ends_with(".d.ts"));
        ensure!(src.is_ascii() && !src.contains(['\\', '\r']));
        let mut ordinals = BTreeMap::new();
        for statement in tree.root_node().named_children(&mut tree.walk()) {
            ensure!(Instant::now() < deadline);
            for id in check(statement, src).context("unsupported script")? {
                ensure!(findings.len() < 128);
                let ordinal = ordinals.entry(id).or_insert(0);
                *ordinal += 1;
                findings.push(finding(
                    ctx,
                    path,
                    id,
                    messages.get(id).context("unknown rule")?,
                    Severity::Medium,
                    Some(statement.start_position().row as u64 + 1),
                    *ordinal,
                ));
            }
        }
    }
    findings.sort_by(|a, b| a.file.cmp(&b.file));
    Ok(findings)
}

fn check(statement: Node, src: &str) -> Option<Vec<&'static str>> {
    let text = |node: Node| &src[node.byte_range()];
    let expr = match statement.kind() {
        "expression_statement" if statement.named_child_count() == 1 => statement.named_child(0)?,
        "lexical_declaration" if statement.named_child_count() == 1 => {
            let decl = statement.named_child(0)?;
            let name = decl.child_by_field_name("name")?;
            if name.kind() != "identifier"
                || matches!(text(name), "Function" | "https" | "tls" | "process")
                || decl.named_child_count() != 2
            {
                return None;
            }
            decl.child_by_field_name("value")?
        }
        _ => return None,
    };
    if expr.named_child_count() != 2
        || expr.start_position().row != statement.start_position().row
        || expr.end_position().row != expr.start_position().row
    {
        return None;
    }
    if expr.kind() == "assignment_expression"
        && text(expr.child_by_field_name("left")?) == "process.env.NODE_TLS_REJECT_UNAUTHORIZED"
    {
        return match text(expr.child_by_field_name("right")?) {
            "\"0\"" | "'0'" => Some(vec!["node-global-tls"]),
            "\"1\"" | "'1'" => Some(vec![]),
            _ => None,
        };
    }
    let callee = match expr.kind() {
        "new_expression" => text(expr.child_by_field_name("constructor")?),
        "call_expression" => text(expr.child_by_field_name("function")?),
        _ => return None,
    };
    let args = expr.child_by_field_name("arguments")?;
    if args.kind() != "arguments" || args.named_child_count() > 16 {
        return None;
    }
    let mut options = None;
    for arg in args.named_children(&mut args.walk()) {
        match arg.kind() {
            "object" if options.is_none() => options = Some(arg),
            "string" | "identifier" | "number" | "true" | "false" => (),
            _ => return None,
        }
    }
    if expr.kind() == "new_expression" && callee == "Function" && options.is_none() {
        return Some(vec!["js-dynamic-function"]);
    }
    let object = options?;
    if object.named_child_count() > 16 {
        return None;
    }
    let mut fields = BTreeMap::new();
    for pair in object.named_children(&mut object.walk()) {
        let key = pair.child_by_field_name("key")?;
        let value = pair.child_by_field_name("value")?;
        if key.kind() != "property_identifier"
            || !matches!(value.kind(), "true" | "false" | "string" | "number")
            || fields.insert(text(key), text(value)).is_some()
        {
            return None;
        }
    }
    let insecure = fields.get("rejectUnauthorized") == Some(&"false");
    let mut ids = Vec::new();
    match (expr.kind(), callee) {
        ("new_expression", "https.Agent") if args.named_child_count() == 1 => {
            if insecure {
                ids.push("node-https-agent-tls");
            }
            if matches!(
                fields.get("minVersion"),
                Some(&"\"TLSv1\"" | &"'TLSv1'" | &"\"TLSv1.1\"" | &"'TLSv1.1'")
            ) {
                ids.push("node-https-legacy-minimum");
            }
        }
        ("call_expression", "https.get" | "https.request") => {
            if insecure {
                ids.push("node-https-request-tls");
            }
        }
        ("call_expression", "tls.connect") => {
            if insecure {
                ids.push("node-tls-client");
            }
        }
        _ => return None,
    }
    Some(ids)
}
