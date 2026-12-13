use serde_json::Value;
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Stdio},
};

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

fn script(path: &Path, body: &str) {
    fs::write(path, format!("#!/bin/sh\nset -eu\n{body}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn hosted_job_limits_credentials_and_cleans_up() {
    let root = tempfile::tempdir().unwrap();
    let tmp = root.path().join("tmp");
    fs::create_dir(&tmp).unwrap();
    let git = root.path().join("git");
    let scanner = root.path().join("opengrep");
    script(
        &git,
        r#"
case " $* " in
    *" fetch "*)
        test -n "$PAIKATA_AUTH"
        case "$*" in
            *SENTINEL*) exit 1 ;;
            *"https://github.com/acme/demo.git 0123456789abcdef0123456789abcdef01234567") ;;
            *) exit 1 ;;
        esac
        echo SENTINEL >&2
        touch fetched
        ;;
    *" checkout "*)
        test -z "${PAIKATA_AUTH-}"
        test -f fetched
        touch ready
        ;;
    *" rev-parse "*) echo 0123456789abcdef0123456789abcdef01234567 ;;
esac
"#,
    );
    script(
        &scanner,
        r#"
test -z "${PAIKATA_AUTH-}"
for arg do last="$arg"; done
test -f "$last/ready"
echo '{"results":[],"errors":[]}'
"#,
    );
    let out = root.path().join("out");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_wip-sec"));
    cmd.env_clear()
        .env("TMPDIR", &tmp)
        .env("PATH", "/usr/bin:/bin")
        .env("GIT_BIN", &git)
        .env("OPENGREP_BIN", &scanner)
        .env("TRIVY_BIN", "/nonexistent")
        .env("OSV_SCANNER_BIN", "/nonexistent")
        .env("GITLEAKS_BIN", "/nonexistent")
        .args(["run", "acme/demo", SHA, "--token-stdin", "--out"])
        .arg(&out)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut run = || {
        let mut job = cmd.spawn().unwrap();
        job.stdin.take().unwrap().write_all(b"SENTINEL\n").unwrap();
        let output = job.wait_with_output().unwrap();
        assert!(!String::from_utf8_lossy(&output.stderr).contains("SENTINEL"));
        assert!(output.stdout.is_empty());
        assert!(tmp.read_dir().unwrap().next().is_none());
        output.status.success()
    };
    assert!(run());
    let data = fs::read_to_string(out.join("findings.json")).unwrap();
    assert!(!data.contains("SENTINEL"));
    let report: Value = serde_json::from_str(&data).unwrap();
    assert_eq!(
        report["source"],
        serde_json::json!({"repository":"acme/demo","commit":SHA})
    );
    let failed = report["failed_scopes"].as_array().unwrap();
    assert!(failed.contains(&Value::from("deps:acme/demo")));
    assert!(!failed.contains(&Value::from("sast:acme/demo")));
    assert!(!run());
    fs::remove_dir_all(&out).unwrap();
    script(&git, "echo wrong-revision");
    assert!(!run());
    assert!(!out.join("findings.json").exists());
}

#[test]
fn rejects_urls_revisions_and_offline_fetches() {
    for args in [
        vec!["run", "https://example.com/a/b", SHA, "--token-stdin"],
        vec!["run", "team/..", SHA, "--token-stdin"],
        vec!["run", "team/demo", "main", "--token-stdin"],
        vec!["run", "team/demo", SHA, "--token-stdin", "--offline"],
    ] {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out");
        let result = Command::new(env!("CARGO_BIN_EXE_wip-sec"))
            .args(args)
            .arg("--out")
            .arg(&out)
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert!(!out.exists());
    }
}
