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

pub(super) fn scan(
    ctx: &Context,
    scripts: &[(PathBuf, u64)],
) -> Result<(Vec<Finding>, Vec<String>, u64)> {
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
    let mut budget: u64 = 1024 * 1024;
    let mut findings = Vec::new();
    let mut excluded = Vec::new();
    let mut native_bytes = 0;
    for &(ref file, size) in scripts {
        ensure!(Instant::now() < deadline && size != u64::MAX);
        if size > 256 * 1024 {
            continue;
        }
        budget = budget.checked_sub(size).context("script budget exceeded")?;
        let Ok(mut matches) = analyze(root, file, size, deadline) else {
            continue;
        };
        ensure!(findings.len() + matches.len() <= 128);
        let path = file.to_str().context("invalid path")?;
        let relative = file.strip_prefix(root)?.to_str().context("invalid path")?;
        excluded.push(format!("/{relative}"));
        native_bytes += size;
        matches.sort_unstable();
        let mut ordinals = BTreeMap::new();
        for (_, line, id) in matches {
            let ordinal = ordinals.entry(id).or_insert(0);
            *ordinal += 1;
            findings.push(finding(
                ctx,
                path,
                id,
                messages.get(id).context("unknown rule")?,
                Severity::Medium,
                Some(line),
                *ordinal,
            ));
        }
    }
    ensure!(Instant::now() < deadline);
    findings.sort_by(|a, b| a.file.cmp(&b.file));
    excluded.sort_unstable();
    Ok((findings, excluded, native_bytes))
}

type Match = (usize, u64, &'static str);

fn analyze(root: &Path, file: &Path, size: u64, deadline: Instant) -> Result<Vec<Match>> {
    ensure!(Instant::now() < deadline && file.canonicalize()? == file);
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
    // Only literal root-anchored paths can safely become Opengrep exclusion patterns.
    let pattern = relative.as_os_str().as_encoded_bytes();
    ensure!(
        pattern.len() <= 512
            && pattern
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || b"-_./".contains(c))
    );
    let bytes = crate::evidence(file, size)?;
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
        return Ok(vec![]);
    }
    ensure!(matches!(
        relative.parent().and_then(Path::to_str),
        Some("" | "src" | "lib" | "app")
    ));
    ensure!(!path.ends_with(".min.js") && !path.ends_with(".d.ts"));
    ensure!(src.is_ascii() && !src.contains(['\\', '\r']));

    let mut matches = Vec::new();
    visit(tree.root_node(), src, 0, &mut matches).context("unsupported script")?;
    Ok(matches)
}

fn module(name: &str, source: &str) -> bool {
    matches!(name, "https" | "tls") && source.strip_prefix("node:").unwrap_or(source) == name
}

fn simple_type(node: Node) -> bool {
    node.kind() == "type_annotation"
        && node.named_child_count() == 1
        && node
            .named_child(0)
            .is_some_and(|ty| matches!(ty.kind(), "predefined_type" | "type_identifier"))
}

fn visit(expr: Node, src: &str, depth: usize, matches: &mut Vec<Match>) -> Option<()> {
    if depth > 32 || matches.len() >= 128 {
        return None;
    }
    let text = |node: Node| &src[node.byte_range()];
    let binding = |node: Node| {
        node.kind() == "identifier"
            && !matches!(
                text(node),
                "Function" | "https" | "tls" | "process" | "require"
            )
    };
    match expr.kind() {
        "program" | "statement_block" => {
            for child in expr.named_children(&mut expr.walk()) {
                visit(child, src, depth + 1, matches)?;
            }
            return Some(());
        }
        "import_statement" if depth == 1 && expr.named_child_count() == 2 => {
            let clause = expr.named_child(0)?;
            if clause.kind() != "import_clause" || clause.named_child_count() != 1 {
                return None;
            }
            let name = match clause.named_child(0)? {
                n if n.kind() == "identifier" => n,
                n if n.kind() == "namespace_import" => n.named_child(0)?,
                _ => return None,
            };
            let source = text(expr.child_by_field_name("source")?).trim_matches(['\'', '"']);
            return module(text(name), source).then_some(());
        }
        "export_statement" if expr.named_child_count() == 1 => {
            return visit(
                expr.child_by_field_name("declaration")?,
                src,
                depth + 1,
                matches,
            );
        }
        "expression_statement" | "return_statement" | "parenthesized_expression"
            if expr.named_child_count() == 1 =>
        {
            return visit(expr.named_child(0)?, src, depth + 1, matches);
        }
        "lexical_declaration" if expr.named_child_count() == 1 => {
            let decl = expr.named_child(0)?;
            let name = decl.child_by_field_name("name")?;
            if decl.named_child_count() != 2 {
                return None;
            }
            if let Some(source) = crate::reachability::require(decl, src) {
                return (decl.child_by_field_name("value")?.named_child_count() == 2
                    && module(text(name), source))
                .then_some(());
            }
            if !binding(name) {
                return None;
            }
            return visit(decl.child_by_field_name("value")?, src, depth + 1, matches);
        }
        "function_declaration" | "function_expression" | "arrow_function" => {
            if expr
                .child_by_field_name("name")
                .is_some_and(|n| !binding(n))
                || expr.child_by_field_name("type_parameters").is_some()
                || expr
                    .child_by_field_name("return_type")
                    .is_some_and(|n| !simple_type(n))
            {
                return None;
            }
            if let Some(param) = expr.child_by_field_name("parameter") {
                if !binding(param) {
                    return None;
                }
            } else {
                let params = expr.child_by_field_name("parameters")?;
                for param in params.named_children(&mut params.walk()) {
                    let ident = if param.kind() == "required_parameter" {
                        let ty = param.child_by_field_name("type");
                        if param.named_child_count() != 1 + usize::from(ty.is_some())
                            || ty.is_some_and(|n| !simple_type(n))
                        {
                            return None;
                        }
                        param.child_by_field_name("pattern")?
                    } else {
                        param
                    };
                    if !binding(ident) {
                        return None;
                    }
                }
            }
            return visit(expr.child_by_field_name("body")?, src, depth + 1, matches);
        }
        _ => (),
    }
    if expr.named_child_count() != 2 {
        return None;
    }
    let emit = |matches: &mut Vec<Match>, id| {
        matches.push((expr.start_byte(), expr.start_position().row as u64 + 1, id))
    };
    if expr.kind() == "assignment_expression"
        && text(expr.child_by_field_name("left")?) == "process.env.NODE_TLS_REJECT_UNAUTHORIZED"
    {
        return match text(expr.child_by_field_name("right")?) {
            "\"0\"" | "'0'" => {
                emit(matches, "node-global-tls");
                Some(())
            }
            "\"1\"" | "'1'" => Some(()),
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
            _ => visit(arg, src, depth + 1, matches)?,
        }
    }
    if expr.kind() == "new_expression" && callee == "Function" && options.is_none() {
        emit(matches, "js-dynamic-function");
        return Some(());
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
    match (expr.kind(), callee) {
        ("new_expression", "https.Agent") if args.named_child_count() == 1 => {
            if insecure {
                emit(matches, "node-https-agent-tls");
            }
            if matches!(
                fields.get("minVersion"),
                Some(&"\"TLSv1\"" | &"'TLSv1'" | &"\"TLSv1.1\"" | &"'TLSv1.1'")
            ) {
                emit(matches, "node-https-legacy-minimum");
            }
        }
        ("call_expression", "https.get" | "https.request") => {
            if insecure {
                emit(matches, "node-https-request-tls");
            }
        }
        ("call_expression", "tls.connect") => {
            if insecure {
                emit(matches, "node-tls-client");
            }
        }
        _ => return None,
    }
    Some(())
}
