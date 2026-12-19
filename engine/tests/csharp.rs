use engine::scanners::providers::{self, Tool};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

#[test]
fn csharp_matches_recorded_opengrep_ranges_without_fallback() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/sast/csharp");
    let csharp = providers::providers(Tool::Opengrep)
        .find(|p| p.selects(Path::new("Program.cs")))
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut actual = BTreeSet::new();
    let mut rules = BTreeSet::new();
    let mut dirs = vec![root.clone()];
    let mut files: Vec<PathBuf> = Vec::new();
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|ext| ext == "cs") {
                files.push(path);
            }
        }
    }
    assert!(files.len() >= 9);
    for path in files {
        let name = path
            .strip_prefix(&root)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert!(csharp.selects(&path));
        let src = fs::read(&path).unwrap();
        let matches = csharp
            .analyse(&path, &src, deadline)
            .unwrap_or_else(|| panic!("unexpected fallback: {name}"));
        for m in matches {
            rules.insert(m.rule);
            let mut line = src[..m.start].split(|b| *b == b'\n');
            assert_eq!(m.line, line.clone().count());
            assert_eq!(m.column, line.next_back().unwrap().len() + 1);
            assert!(actual.insert(format!("{name}\t{}\t{}\t{}", m.rule, m.start, m.end)));
        }
        assert!(csharp.analyse(&path, &src, Instant::now()).is_none());
    }
    assert_eq!(rules, csharp.policies().iter().copied().collect());
    assert_eq!(
        actual,
        include_str!("csharp.tsv")
            .lines()
            .map(str::to_owned)
            .collect()
    );
}

#[test]
fn csharp_leaves_unparsed_files_and_embedded_handlers_to_opengrep() {
    let csharp = providers::providers(Tool::Opengrep)
        .find(|p| p.selects(Path::new("Program.cs")))
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let broken = fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/sast/malformed/csharp/Broken.cs"),
    )
    .unwrap();
    assert!(
        csharp
            .analyse(Path::new("Broken.cs"), &broken, deadline)
            .is_none()
    );
    let handler = b"<%@ WebHandler Language=\"C#\" Class=\"H\" %>\nclass H { void M() { var md5 = MD5.Create(); } }\n";
    for name in ["H.ashx", "S.asmx"] {
        assert!(csharp.selects(Path::new(name)));
        assert!(csharp.analyse(Path::new(name), handler, deadline).is_none());
    }
    let clean = b"class C { void M() { var md5 = MD5.Create(); } }\n";
    let matches = csharp.analyse(Path::new("C.cs"), clean, deadline).unwrap();
    assert_eq!(
        matches.iter().map(|m| m.rule).collect::<Vec<_>>(),
        ["csharp-weak-hash"]
    );
}
