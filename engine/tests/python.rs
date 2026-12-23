use engine::scanners::providers::{self, Tool};
use std::{
    collections::BTreeSet,
    fs,
    path::Path,
    time::{Duration, Instant},
};

#[test]
fn python_matches_recorded_opengrep_ranges() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/python");
    let python = providers::providers(Tool::Opengrep)
        .find(|p| p.selects(Path::new("app.py")))
        .unwrap();
    let mut actual = String::new();
    let mut covered = BTreeSet::new();
    for path in [
        "branches.py",
        "checks.py",
        "expressions.py",
        "flows.py",
        "panel.py",
        "queries.py",
        "requests_flow.py",
        "selection.py",
        "settings/production.py",
        "views.py",
    ] {
        let src = fs::read_to_string(root.join(path)).unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut matches = python
            .analyse(Path::new(path), src.as_bytes(), deadline)
            .unwrap();
        matches.sort_by_key(|m| (m.rule, m.start, m.end));
        for m in matches {
            covered.insert(m.rule);
            assert_eq!(m.line, src[..m.start].matches('\n').count() + 1);
            actual.push_str(&format!("{path}\t{}\t{}\t{}\n", m.rule, m.start, m.end));
        }
    }
    assert_eq!(covered, python.policies().iter().copied().collect());
    assert_eq!(actual, include_str!("python/expected.tsv"));
}
