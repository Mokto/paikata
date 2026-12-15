use super::{Context, Finding, RULES, Severity, finding};
use crate::tool;
use anyhow::{Context as _, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Seek,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tree_sitter::Node;

pub(super) const MAX_FILES: usize = 1024;
const MAX_EXCLUSIONS: usize = 128;
pub(super) const TS_LIMIT: usize = 192;
pub(super) const TS_EXCLUSIONS: usize = 64;
const TLS: [&str; 3] = [
    "NODE_TLS_REJECT_UNAUTHORIZED",
    "minVersion",
    "rejectUnauthorized",
];
const MAX_MATCHES: usize = 128;
const IGNORED_DIRS: &[&str] = &[
    "CVS",
    "_build",
    "_cargo",
    "_darcs",
    "_opam",
    "build",
    "vendor",
    "dist",
    "node_modules",
    "test",
    "tests",
    "testsuite",
];

fn policy() -> Result<BTreeMap<&'static str, &'static str>> {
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
    Ok(messages)
}

pub(super) fn scan(
    ctx: &Context,
    scripts: &BTreeMap<PathBuf, Option<u64>>,
    script_count: usize,
) -> Result<(Vec<Finding>, Vec<String>, u64)> {
    let messages = policy()?;
    let root = Path::new(&ctx.input);
    ensure!(root.join(".git").symlink_metadata()?.is_dir());
    let deadline = Instant::now() + Duration::from_millis(100);
    let mut candidates = Vec::new();
    let mut total = 0u64;
    for (file, size) in scripts {
        if Instant::now() >= deadline {
            break;
        }
        let size = size.unwrap_or_else(|| file.symlink_metadata().map_or(u64::MAX, |m| m.len()));
        total = total.saturating_add(size);
        candidates.push((size, file));
    }
    candidates.sort_unstable();

    // Each exclusion costs a match against the scan tree. Limit that cost when the
    // remaining scripts alone would still require parallel Opengrep jobs.
    let large = script_count > super::SERIAL_FILES + MAX_EXCLUSIONS;
    let limit = if large { 16 } else { MAX_EXCLUSIONS };
    let mut budget = 1024 * 1024;
    let mut mixed = script_count > candidates.len() || total > budget;
    let mut remaining_matches = MAX_MATCHES;
    let mut completed = Vec::new();
    for (size, file) in candidates {
        if Instant::now() >= deadline
            || size > 256 * 1024
            || size > budget
            || (mixed && completed.len() >= limit)
        {
            break;
        }
        budget -= size;
        let Ok(matches) = analyze(root, file, size, deadline, mixed && large) else {
            mixed = true;
            continue;
        };
        if Instant::now() >= deadline {
            break;
        }
        if matches.len() > remaining_matches {
            mixed = true;
            continue;
        }
        remaining_matches -= matches.len();
        completed.push((file, size, matches));
    }
    if completed.len() != script_count {
        completed.truncate(limit);
    }
    let mut findings = Vec::new();
    let mut excluded = Vec::new();
    let mut native_bytes = 0;
    for (file, size, mut matches) in completed {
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
    findings.sort_by(|a, b| a.file.cmp(&b.file));
    excluded.sort_unstable();
    Ok((findings, excluded, native_bytes))
}

type Match = (usize, u64, &'static str);

fn literal<'a>(root: &Path, file: &'a Path) -> Result<(&'a str, &'a Path, &'a str)> {
    ensure!(file.canonicalize()? == file);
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
    Ok((path, relative, ext))
}

pub(super) fn typescript(
    ctx: &Context,
    files: &BTreeSet<(u64, PathBuf)>,
    excluded: &[String],
) -> Result<(Vec<Finding>, Vec<String>)> {
    let messages = policy()?;
    let id = "js-dynamic-function";
    let message = messages.get(id).context("missing constructor rule")?;
    let root = Path::new(&ctx.input);
    ensure!(root.join(".git").symlink_metadata()?.is_dir());
    let mut budget = 8 * 1024 * 1024;
    let mut paths = Vec::new();
    let mut inputs = Vec::new();
    for (size, file) in files.iter().rev() {
        if *size > budget || paths.len() == TS_LIMIT - excluded.len() {
            break;
        }
        let Ok((path, relative, ext)) = literal(root, file) else {
            continue;
        };
        let name = format!("/{}", relative.display());
        if !matches!(ext, "ts" | "tsx")
            || path.ends_with(".d.ts")
            || (ext == "ts" && path.contains(".tsx"))
            || relative
                .iter()
                .any(|dir| dir.to_str().is_some_and(|s| IGNORED_DIRS.contains(&s)))
            || excluded.contains(&name)
        {
            continue;
        }
        budget -= size;
        let Ok(bytes) = crate::evidence(file, *size) else {
            continue;
        };
        let Ok(src) = String::from_utf8(bytes) else {
            continue;
        };
        // Only the dynamic constructor rule can pass Opengrep's prefilter here.
        if !src.contains("Function")
            || (src.contains("new Function")
                && relative
                    .parent()
                    .is_some_and(|dir| dir.as_os_str().as_encoded_bytes().contains(&b'.')))
            || TLS.iter().any(|token| src.contains(token))
        {
            continue;
        }
        paths.push((name, path));
        inputs.push((ext == "tsx", src));
    }
    if paths.is_empty() {
        return Ok(Default::default());
    }
    let mut input = tempfile::tempfile()?;
    tool::write_input(&mut input, &(tool::parallelism().min(3), &inputs))?;
    input.rewind()?;
    let result: Vec<Option<Vec<u64>>> =
        tool::json(tool::binary("paikata-typescript").stdin(input), 1, &[0])?;
    ensure!(result.len() == paths.len());
    let mut findings = Vec::new();
    let mut matched = Vec::new();
    let mut cleared = Vec::new();
    for (((name, path), (_, src)), lines) in paths.into_iter().zip(inputs).zip(result) {
        let Some(lines) = lines else { continue };
        if lines.is_empty() {
            cleared.push(name);
            continue;
        }
        if findings.len() + lines.len() > MAX_MATCHES
            || excluded.len() + matched.len() >= TS_EXCLUSIONS
        {
            continue;
        }
        let mut positions = src
            .lines()
            .enumerate()
            .flat_map(|(i, s)| s.match_indices("new Function(").map(move |_| i as u64 + 1));
        for (i, line) in lines.into_iter().enumerate() {
            ensure!(positions.any(|n| n == line));
            findings.push(finding(
                ctx,
                path,
                id,
                message,
                Severity::Medium,
                Some(line),
                i + 1,
            ));
        }
        matched.push(name);
    }
    // Directory fallback truncates the exclusion list, so all matches must come first.
    matched.extend(cleared);
    Ok((findings, matched))
}

fn analyze(
    root: &Path,
    file: &Path,
    size: u64,
    deadline: Instant,
    parsed_only: bool,
) -> Result<Vec<Match>> {
    ensure!(Instant::now() < deadline);
    let (path, relative, ext) = literal(root, file)?;
    let bytes = crate::evidence(file, size)?;
    let src = std::str::from_utf8(&bytes)?;
    ensure!(!src.contains('\0'));
    // Opengrep 2.1 prefilters these rules before parsing, including substring matches.
    let relevant = src.contains("Function") || TLS.iter().any(|token| src.contains(token));
    // Reserve scarce exclusions in large mixed scans for files Opengrep would parse.
    if !relevant {
        ensure!(!parsed_only);
        crate::reachability::tree(src, ext, deadline)?;
        return Ok(vec![]);
    }
    // Named imports always need Opengrep's alias resolution. A false alarm only falls back.
    ensure!(!src.contains("import {") && !src.contains("import{"));
    // --no-git-ignore still applies Opengrep's built-in directory exclusions.
    for dir in relative.parent().context("missing parent")? {
        let name = dir.to_str().context("invalid directory")?;
        ensure!(!name.starts_with('_') && !name.contains('.'));
        ensure!(!IGNORED_DIRS.contains(&name));
    }
    ensure!(!path.ends_with(".min.js") && !path.ends_with(".d.ts"));
    ensure!(src.is_ascii() && !src.contains(['\\', '\r']));

    let tree = crate::reachability::tree(src, ext, deadline)?;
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
    if depth > 32 || matches.len() >= MAX_MATCHES {
        return None;
    }
    let text = |node: Node| &src[node.byte_range()];
    // Tree-sitter can split `new\nFunction` into identifiers and accept bindings Opengrep rejects.
    let identifier =
        |node: Node| node.kind() == "identifier" && !matches!(text(node), "new" | "await" | "enum");
    let binding = |node: Node| {
        identifier(node)
            && !matches!(
                text(node),
                "Function" | "https" | "tls" | "process" | "require"
            )
    };
    match expr.kind() {
        "identifier" => return identifier(expr).then_some(()),
        "number" | "string" | "true" | "false" | "null" => return Some(()),
        "program" | "statement_block" | "ternary_expression" | "array" => {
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
            let ty = decl.child_by_field_name("type");
            if decl.named_child_count() != 2 + usize::from(ty.is_some())
                || ty.is_some_and(|n| !simple_type(n))
            {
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
                        let value = param.child_by_field_name("value");
                        if param.named_child_count()
                            != 1 + usize::from(ty.is_some()) + usize::from(value.is_some())
                            || ty.is_some_and(|n| !simple_type(n))
                        {
                            return None;
                        }
                        if let Some(value) = value {
                            visit(value, src, depth + 1, matches)?;
                        }
                        param.child_by_field_name("pattern")?
                    } else if param.kind() == "assignment_pattern" && param.named_child_count() == 2
                    {
                        visit(param.child_by_field_name("right")?, src, depth + 1, matches)?;
                        param.child_by_field_name("left")?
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
    let emit = |matches: &mut Vec<Match>, id| {
        matches.push((expr.start_byte(), expr.start_position().row as u64 + 1, id))
    };
    if expr.kind() == "new_expression"
        && expr.named_child_count() == 1
        && text(expr.child_by_field_name("constructor")?) == "Function"
    {
        emit(matches, "js-dynamic-function");
        return Some(());
    }
    if expr.named_child_count() != 2 {
        return None;
    }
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
            _ => visit(arg, src, depth + 1, matches)?,
        }
    }
    if expr.kind() == "new_expression" && callee == "Function" && options.is_none() {
        emit(matches, "js-dynamic-function");
        return Some(());
    }
    if expr.kind() == "call_expression"
        && options.is_none()
        && binding(expr.child_by_field_name("function")?)
    {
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
