use super::*;
use std::{fs, os::unix::fs::symlink, time::Duration};

struct Tree(tempfile::TempDir);

impl Tree {
    fn new(files: &[(&str, &str)]) -> Self {
        let tree = Self(tempfile::tempdir().unwrap());
        for (path, src) in files {
            tree.write(path, src, 0o644);
        }
        tree
    }

    fn root(&self) -> PathBuf {
        self.0.path().canonicalize().unwrap()
    }

    fn write(&self, path: &str, src: &str, mode: u32) {
        let path = self.root().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, src).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn select(&self) -> Files {
        select(&self.root(), Instant::now() + Duration::from_secs(60))
    }

    fn paths(&self) -> Vec<String> {
        let files = self.select();
        assert!(files.gaps.is_empty() && files.failure.is_none());
        let paths = files.paths.iter().map(|p| p.to_str().unwrap().to_owned());
        let mut paths: Vec<_> = paths.collect();
        paths.sort_unstable();
        paths
    }
}

/// Each row holds an ignore file, the files beside it and those that Opengrep 2.1 scanned.
#[test]
fn ignore_patterns_match_recorded_opengrep_runs() {
    let rows: Vec<(String, Vec<String>, Vec<String>)> =
        serde_json::from_str(include_str!("../../../../tests/semgrepignore.json")).unwrap();
    assert!(rows.len() > 150);
    for (rules, mut files, mut expected) in rows {
        // By default macOS can't store two names that differ only in case.
        if cfg!(target_os = "macos") {
            files.retain(|f| f != "A.py");
            expected.retain(|f| f != "A.py");
        }
        let tree = Tree::new(&[(IGNORE, &rules)]);
        for file in &files {
            tree.write(file, "", 0o644);
        }
        assert_eq!(tree.paths(), expected, "{rules:?} {files:?}");
    }
}

#[test]
fn selects_languages_by_extension_and_shebang() {
    let tree = Tree::new(&[
        ("cli.cjs", "#!/usr/bin/env node\n"),
        ("tool.js", "#!/usr/bin/python3\n"),
        ("notes.txt", "#!/bin/sh\n"),
        ("plain", "#!/bin/sh\n"),
        ("a.C", ""),
        ("a.ipp", ""),
        ("upper.PY", ""),
        ("package.json", ""),
        ("other.json", ""),
    ]);
    for (name, line, ext) in [
        ("s01", "#!/bin/sh", Some("sh")),
        ("s02", "#! /bin/bash -e", Some("sh")),
        ("s03", "#!/usr/bin/env\t-S\tbash", Some("sh")),
        ("s04", "#!/usr/bin/env -Sbash", Some("sh")),
        ("s05", "#!/usr/bin/env node", Some("js")),
        ("s06", "#!/usr/bin/nodejs", Some("js")),
        ("s07", "#!/usr/bin/env ts-node", Some("ts")),
        ("s08", "#!/usr/bin/env -S python3 -u", Some("py")),
        ("s18", "#!/usr/bin/env -S uv run", None),
        ("s09", "#!/usr/bin/env ruby", Some("rb")),
        ("s10", "#!/usr/bin/php", Some("php")),
        (".hook", "#!/bin/sh", Some("sh")),
        ("s11", "#!/usr/bin/env deno", None),
        ("s12", "#!/usr/bin/python3.11", None),
        ("s13", "#!/usr/bin/perl", None),
        ("s14", "#!/usr/bin/env", None),
        ("s15", "#!", None),
        ("s16", "\u{feff}#!/bin/sh", None),
        ("s17", "\u{7f}ELF", None),
        ("a.b", "#!/bin/sh", None),
    ] {
        tree.write(name, &format!("{line}\n"), 0o755);
        let scripts = tree.select().scripts;
        assert_eq!(scripts.get(Path::new(name)).copied(), ext, "{line}");
    }
    let paths = tree.paths();
    let named: Vec<_> = paths
        .iter()
        .filter(|p| p.contains('.') && *p != ".hook")
        .collect();
    assert_eq!(
        named,
        ["a.C", "a.ipp", "cli.cjs", "package.json", "tool.js"]
    );
    assert!(!paths.contains(&"plain".into()));
}

#[test]
fn default_folders_apply_until_the_root_has_an_ignore_file() {
    let tree = Tree::new(&[
        ("app.py", ""),
        ("a_test.go", ""),
        ("app.min.js", ""),
        (".pnp.cjs", ""),
        (".git/a.py", ""),
        ("tests/a.py", ""),
        ("lib/build/a.py", ""),
        ("lib/.semgrepignore", "!build\nskip.py\n"),
        ("lib/skip.py", ""),
        ("lib/sub/skip.py", ""),
        ("lib/sub/keep.py", ""),
        (".opengrepignore", "app.py\n"),
    ]);
    tree.write("build", "#!/bin/sh\n", 0o755);
    tree.write("CVS", "#!/bin/sh\n", 0o755);
    assert_eq!(tree.paths(), ["app.py", "build", "lib/sub/keep.py"]);
    tree.write(IGNORE, "keep.py\n/lib/sub/\n", 0o644);
    tree.write("lib/.semgrepignore", "skip.py\n!sub\n", 0o644);
    assert_eq!(
        tree.paths(),
        [
            "CVS",
            "a_test.go",
            "app.min.js",
            "app.py",
            "build",
            "lib/build/a.py",
            "tests/a.py"
        ]
    );
}

#[test]
fn includes_and_links_stay_inside_the_root() {
    let outside = Tree::new(&[("rules", "a.py\n")]);
    let tree = Tree::new(&[
        ("a.py", ""),
        ("tests/a.py", ""),
        ("lib/a.py", ""),
        ("rules", "/a.py\n:include more\n"),
        ("more", "lib\n"),
        ("chain", ":include rules\n"),
    ]);
    let all = ["a.py", "lib/a.py", "tests/a.py"];
    let absolute = format!(":include {}/rules\n", outside.root().display());
    for (rules, expected) in [
        (":include rules\r\n", &all[1..]),
        ("  :include\t./rules \n!/a.py\n", &all[..]),
        (":include chain\n", &all[..]),
        (":include missing\n", &all[..]),
        (&absolute, &all[..]),
        (":other\nlib/\n", &["a.py", "tests/a.py"][..]),
    ] {
        tree.write(IGNORE, rules, 0o644);
        assert_eq!(tree.paths(), expected, "{rules:?}");
    }
    let ignore = tree.root().join(IGNORE);
    let link = |target: &Path| {
        fs::remove_file(&ignore).unwrap();
        symlink(target, &ignore).unwrap();
        tree.paths()
    };
    // Reached through a link, `rules` is the ignore file itself and may include another.
    assert_eq!(link(Path::new("rules")), all[2..]);
    assert_eq!(link(Path::new("missing")), all[..2]);
    assert_eq!(link(&outside.root().join("rules")), all);
}

#[test]
fn links_are_not_followed_and_unreadable_input_is_a_gap() {
    let tree = Tree::new(&[("a.py", ""), ("dir/b.py", ""), ("ok/c.py", "")]);
    let root = tree.root();
    symlink("a.py", root.join("link.py")).unwrap();
    symlink("dir", root.join("linked")).unwrap();
    symlink("missing.js", root.join("broken.js")).unwrap();
    assert_eq!(tree.paths(), ["a.py", "dir/b.py", "ok/c.py"]);

    tree.write(IGNORE, &"#".repeat(MAX_IGNORE_BYTES as usize + 1), 0o644);
    let files = tree.select();
    assert_eq!(files.gaps, [(PathBuf::from(IGNORE), Reason::ResourceLimit)]);
    assert_eq!(files.paths.len(), 3);
    fs::remove_file(root.join(IGNORE)).unwrap();

    fs::set_permissions(root.join("dir"), fs::Permissions::from_mode(0o000)).unwrap();
    let files = tree.select();
    fs::set_permissions(root.join("dir"), fs::Permissions::from_mode(0o755)).unwrap();
    if unsafe { libc::geteuid() } != 0 {
        assert_eq!(
            files.gaps,
            [(PathBuf::from("dir"), Reason::ExtractionFailed)]
        );
        assert_eq!(files.paths, [Path::new("a.py"), Path::new("ok/c.py")]);
    }
    assert_eq!(select(&root, Instant::now()).failure, Some(Reason::Timeout));
}

#[cfg(target_os = "linux")]
#[test]
fn a_selected_file_without_a_text_name_fails_the_scan() {
    use std::ffi::OsStr;
    let tree = Tree::new(&[("a.py", "")]);
    let name = |bytes| tree.root().join(OsStr::from_bytes(bytes));
    fs::write(name(b"\xff.txt"), "").unwrap();
    assert_eq!(tree.paths(), ["a.py"]);
    fs::write(name(b"\xff.py"), "").unwrap();
    let files = tree.select();
    assert_eq!(files.failure, Some(Reason::ExtractionFailed));
    assert_eq!(files.paths, [Path::new("a.py")]);
}
