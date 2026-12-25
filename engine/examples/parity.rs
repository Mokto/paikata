//! Compares the native providers with a legacy tool's report on the same tree, file by file.
//!
//! Usage: parity [--record <file>] <tool report> <tree> [<tree as the tool saw it>]
//!
//! The report is `opengrep scan --json` output with at least the providers' policies;
//! `tests/native-parity.sh` produces one with the scanner image. Both must select the same files. Files the tool reported errors for
//! and files a provider leaves to the tool are listed, not compared. Exits 1 on any difference.
//! `--record` writes the tool's matches in the compared files as the expectations of a corpus test
//! such as `engine/tests/javascript.rs`.
use engine::scanners::providers::{self, Match, Tool};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    process::ExitCode,
    time::{Duration, Instant},
};

type Key = (PathBuf, String, u64, u64);

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let record = (args.first().map(String::as_str) == Some("--record")).then(|| {
        args.remove(0);
        args.remove(0)
    });
    let [report, tree, seen @ ..] = args.as_slice() else {
        eprintln!(
            "usage: parity [--record <file>] <tool report> <tree> [<tree as the tool saw it>]"
        );
        return ExitCode::from(2);
    };
    let root = Path::new(tree);
    let seen = Path::new(seen.first().unwrap_or(tree));
    let report: Value =
        serde_json::from_slice(&std::fs::read(report).expect("report")).expect("report is JSON");
    let rel = |v: &Value| -> Option<PathBuf> {
        let p = Path::new(v.as_str()?);
        Some(p.strip_prefix(seen).unwrap_or(p).to_owned())
    };
    let scanned: BTreeSet<PathBuf> = report["paths"]["scanned"]
        .as_array()
        .expect("paths.scanned")
        .iter()
        .filter_map(rel)
        .collect();
    let errors: BTreeSet<PathBuf> = report["errors"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|e| rel(&e["path"]))
        .collect();

    let providers: Vec<_> = providers::providers(Tool::Opengrep).collect();
    let start = Instant::now();
    let deadline = start + Duration::from_secs(3600);
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    let analysis = providers::analyse(root, Tool::Opengrep, &providers, threads, deadline);
    let elapsed = start.elapsed();

    let mut native = BTreeSet::new();
    let mut files = BTreeSet::new();
    let mut left = BTreeSet::new();
    for (provider, complete) in providers.iter().zip(&analysis) {
        for path in scanned.iter().filter(|p| provider.selects(p)) {
            if errors.contains(path) {
                continue;
            }
            let Some(matches) = complete.get(path) else {
                left.insert(path.clone());
                continue;
            };
            native.extend(matches.iter().map(|m: &Match| {
                (
                    path.clone(),
                    m.rule.to_owned(),
                    m.start as u64,
                    m.end as u64,
                )
            }));
            files.insert(path.clone());
        }
    }
    let tool: BTreeSet<Key> = report["results"]
        .as_array()
        .expect("results")
        .iter()
        .filter_map(|r| {
            let path = rel(&r["path"])?;
            let rule = r["check_id"].as_str()?;
            let id = providers
                .iter()
                .flat_map(|p| p.policies())
                .find(|id| **id == rule)?;
            files.contains(&path).then(|| {
                (
                    path,
                    id.to_string(),
                    r["start"]["offset"].as_u64().unwrap_or_default(),
                    r["end"]["offset"].as_u64().unwrap_or_default(),
                )
            })
        })
        .collect();

    if let Some(record) = record {
        let rows: String = tool
            .iter()
            .map(|(path, rule, start, end)| format!("{}\t{rule}\t{start}\t{end}\n", path.display()))
            .collect();
        std::fs::write(record, rows).expect("record");
    }
    let mut counts: BTreeMap<&str, [usize; 3]> = providers
        .iter()
        .flat_map(|p| p.policies())
        .map(|id| (*id, [0; 3]))
        .collect();
    for (set, column) in [
        (&native & &tool, 0),
        (&native - &tool, 1),
        (&tool - &native, 2),
    ] {
        for (_, rule, _, _) in &set {
            counts.get_mut(rule.as_str()).expect("provider policy")[column] += 1;
        }
    }
    for (rule, [agree, native_only, tool_only]) in &counts {
        println!("{rule:28} agree {agree:5} native only {native_only:4} tool only {tool_only:4}");
    }
    let selected: BTreeSet<PathBuf> = providers::select(root, deadline)
        .expect("complete selection")
        .into_iter()
        .collect();
    let skipped: BTreeSet<PathBuf> = report["paths"]["skipped"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|s| s["reason"] != "semgrepignore_patterns_match")
        .filter_map(|s| rel(&s["path"]))
        .collect();
    let mut differences = 0;
    for path in selected
        .iter()
        .filter(|p| !scanned.contains(*p) && !skipped.contains(*p))
    {
        differences += 1;
        println!("SELECTED ONLY BY NATIVE {}", path.display());
    }
    for path in scanned.iter().filter(|p| !selected.contains(*p)) {
        let script = !path
            .to_string_lossy()
            .rsplit('/')
            .next()
            .is_some_and(|n| n.contains('.'));
        if script || providers.iter().any(|p| p.selects(path)) {
            differences += 1;
            println!("SELECTED ONLY BY TOOL   {}", path.display());
        }
    }
    for (label, set) in [
        ("NATIVE ONLY", &native - &tool),
        ("TOOL ONLY", &tool - &native),
    ] {
        for (path, rule, start, _) in &set {
            differences += 1;
            let src = std::fs::read(root.join(path)).unwrap_or_default();
            let start = (*start as usize).min(src.len());
            let line = src[..start].iter().filter(|b| **b == b'\n').count() + 1;
            println!("{label:11} {rule} {}:{line}", path.display());
        }
    }
    println!(
        "{} files compared in {:.2}s, {} left to the tool, {} with tool errors",
        files.len(),
        elapsed.as_secs_f64(),
        left.len(),
        errors.len(),
    );
    for path in &left {
        println!("LEFT        {}", path.display());
    }
    if differences == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
