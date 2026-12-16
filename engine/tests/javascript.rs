//! The JavaScript taint provider against Opengrep's results. `javascript/expected.tsv` holds
//! Opengrep's matches for the corpus under `javascript/`; refresh it, after checking the corpus
//! still agrees, with `RECORD=1 tests/native-parity.sh IMAGE engine/tests/javascript`.
use engine::scanners::providers::{self, Complete, Match, Tool};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const NATIVE: [&str; 10] = [
    "node-command-injection",
    "node-code-injection",
    "node-sql-injection",
    "node-nosql-injection",
    "node-path-traversal",
    "node-ssrf",
    "node-open-redirect",
    "node-reflected-xss",
    "dom-xss",
    "node-regex-injection",
];

fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/javascript")
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/sast")
}

fn analyse(root: &Path, threads: usize) -> Complete {
    let providers: Vec<_> = providers::providers(Tool::Opengrep).collect();
    let deadline = Instant::now() + Duration::from_secs(600);
    let [complete] = providers::analyse(root, Tool::Opengrep, &providers, threads, deadline)
        .try_into()
        .unwrap();
    complete
}

fn sources(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut dirs = vec![root.to_owned()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else if path
                .extension()
                .is_some_and(|e| matches!(e.to_str(), Some("js" | "ts" | "tsx" | "jsx" | "mjs")))
            {
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

#[test]
fn provider_answers_exactly_the_javascript_taint_policies() {
    let providers: Vec<_> = providers::providers(Tool::Opengrep).collect();
    let policies: BTreeSet<_> = providers
        .iter()
        .flat_map(|p| p.policies())
        .copied()
        .collect();
    assert_eq!(policies, BTreeSet::from(NATIVE));
}

#[test]
fn corpus_matches_recorded_opengrep_results() {
    let root = corpus();
    let complete = analyse(&root, 4);
    let files = sources(&root);
    assert!(files.len() > 200, "{}", files.len());
    let left: Vec<_> = files
        .iter()
        .map(|f| f.strip_prefix(&root).unwrap())
        .filter(|f| !complete.contains_key(*f))
        .collect();
    assert!(left.is_empty(), "left to Opengrep: {left:?}");
    let native: BTreeSet<String> = complete
        .iter()
        .flat_map(|(path, matches)| {
            matches
                .iter()
                .map(move |m| format!("{}\t{}\t{}\t{}", path.display(), m.rule, m.start, m.end))
        })
        .collect();
    let expected: BTreeSet<String> = std::fs::read_to_string(root.join("expected.tsv"))
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert!(expected.len() > 4000, "{}", expected.len());
    for rule in NATIVE {
        assert!(
            expected
                .iter()
                .any(|row| row.contains(&format!("\t{rule}\t"))),
            "no expected match for {rule}"
        );
    }
    let missing: Vec<_> = expected.difference(&native).collect();
    let extra: Vec<_> = native.difference(&expected).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "Opengrep only: {missing:#?}\nnative only: {extra:#?}"
    );
}

/// `ruleid` and `todook` lines of tests/sast for the native policies, as tests/sast.py reads them.
fn annotated(root: &Path) -> BTreeSet<(String, String, usize)> {
    let mut out = BTreeSet::new();
    for path in sources(root) {
        let rel = path
            .strip_prefix(root)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        if rel.starts_with("malformed/") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let mut pending = Vec::new();
        for (i, line) in text.lines().enumerate() {
            let mark = ["ruleid:", "ok:", "todoruleid:", "todook:"]
                .iter()
                .find_map(|k| line.find(&format!("// {k}")).map(|at| (k, at)));
            let rules = |at: usize, k: &str| -> Vec<(String, String)> {
                line[at + 3 + k.len()..]
                    .split(',')
                    .map(|r| (k.trim_end_matches(':').to_owned(), r.trim().to_owned()))
                    .filter(|(_, r)| !r.is_empty())
                    .collect()
            };
            match mark {
                Some((k, at)) if line[..at].trim_matches([' ', '\t', '{']).is_empty() => {
                    pending.extend(rules(at, k));
                }
                found => {
                    let mut marks = std::mem::take(&mut pending);
                    if let Some((k, at)) = found {
                        marks.extend(rules(at, k));
                    }
                    for (kind, rule) in marks {
                        if matches!(kind.as_str(), "ruleid" | "todook")
                            && NATIVE.contains(&rule.as_str())
                        {
                            out.insert((rel.clone(), rule, i + 1));
                        }
                    }
                }
            }
        }
    }
    out
}

#[test]
fn fixtures_match_their_annotations() {
    let root = fixtures();
    let expected = annotated(&root);
    assert!(expected.len() > 40, "{}", expected.len());
    let complete = analyse(&root, 4);
    let native: BTreeSet<_> = complete
        .iter()
        .flat_map(|(path, matches)| {
            matches
                .iter()
                .map(move |m| (path.to_str().unwrap().to_owned(), m.rule.to_owned(), m.line))
        })
        .collect();
    let missing: Vec<_> = expected.difference(&native).collect();
    let extra: Vec<_> = native.difference(&expected).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "annotated only: {missing:#?}\nnative only: {extra:#?}"
    );
}

#[test]
fn results_do_not_depend_on_threads() {
    let root = corpus();
    assert_eq!(analyse(&root, 1), analyse(&root, 8));
}

#[test]
fn matches_are_sorted_and_inside_the_file() {
    let root = corpus();
    for (path, matches) in analyse(&root, 4) {
        let len = std::fs::metadata(root.join(&path)).unwrap().len() as usize;
        assert!(matches.is_sorted(), "{}", path.display());
        for Match {
            start,
            end,
            line,
            column,
            ..
        } in matches
        {
            assert!(start < end && end <= len && line >= 1 && column >= 1);
        }
    }
}

#[test]
fn truncated_and_damaged_files_never_panic() {
    let provider = providers::providers(Tool::Opengrep).next().unwrap();
    let deadline = Instant::now() + Duration::from_secs(600);
    let mut files = sources(&corpus());
    files.extend(sources(&fixtures()));
    let mut analysed = 0;
    for path in files {
        let src = std::fs::read(&path).unwrap();
        let rel = Path::new(path.file_name().unwrap());
        let step = (src.len() / 12).max(1);
        for cut in (0..src.len()).step_by(step) {
            for damaged in [
                src[..cut].to_vec(),
                [&src[..cut], b"(){[`'\"".as_slice(), &src[cut..]].concat(),
            ] {
                if let Some(matches) = provider.analyse(rel, &damaged, deadline) {
                    assert!(matches.iter().all(|m| m.end <= damaged.len()));
                    analysed += 1;
                }
            }
        }
    }
    assert!(analysed > 500, "{analysed}");
}

#[test]
fn an_expired_deadline_leaves_every_file_to_the_tool() {
    let providers: Vec<_> = providers::providers(Tool::Opengrep).collect();
    let past = Instant::now();
    let analysis = providers::analyse(&corpus(), Tool::Opengrep, &providers, 4, past);
    assert!(analysis.iter().all(|c| c.is_empty()));
}
