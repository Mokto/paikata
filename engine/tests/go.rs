use engine::scanners::providers::{self, Tool};
use std::{
    collections::BTreeSet,
    fs,
    path::Path,
    time::{Duration, Instant},
};

#[test]
fn go_matches_recorded_opengrep_ranges_without_fallback() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/sast/go");
    let go = providers::providers(Tool::Opengrep)
        .find(|p| p.selects(Path::new("app.go")))
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut actual = BTreeSet::new();
    let mut rules = BTreeSet::new();
    for entry in fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|ext| ext != "go") {
            continue;
        }
        let name = path.file_name().unwrap().to_str().unwrap();
        assert!(go.selects(&path));
        let src = fs::read(&path).unwrap();
        let matches = go
            .analyse(&path, &src, deadline)
            .unwrap_or_else(|| panic!("unexpected fallback: {name}"));
        for m in matches {
            rules.insert(m.rule);
            let mut line = src[..m.start].split(|b| *b == b'\n');
            assert_eq!(m.line, line.clone().count());
            assert_eq!(m.column, line.next_back().unwrap().len() + 1);
            assert!(actual.insert(format!("{name}\t{}\t{}\t{}", m.rule, m.start, m.end)));
        }
        assert!(go.analyse(&path, &src, Instant::now()).is_none());
    }
    assert_eq!(rules, go.policies().iter().copied().collect());
    assert_eq!(
        actual,
        include_str!("go.tsv").lines().map(str::to_owned).collect()
    );
}
