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
    let scanner = root.path().join("trivy");
    script(
        &git,
        r#"
case " $* " in
    *" fetch "*)
        test -n "$PAIKATA_AUTH"
        printf '%s\n' "$*" "${GIT_SSL_CAINFO-}" > "$0.args"
        echo SENTINEL >&2
        touch fetched
        ;;
    *" checkout "*)
        test -z "${PAIKATA_AUTH-}${GIT_SSL_CAINFO-}"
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
if test -z "${PAIKATA_AUTH-}${GIT_SSL_CAINFO-}"; then echo clean; else echo leaked; fi >> "$0.seen"
exit 1
"#,
    );
    let out = root.path().join("out");
    let run = |args: &[&str]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_paikata"));
        cmd.env_clear()
            .env("TMPDIR", &tmp)
            .env("PATH", "/usr/bin:/bin")
            .env("GIT_BIN", &git)
            .env("TRIVY_BIN", &scanner)
            .env("OSV_SCANNER_BIN", "/nonexistent")
            .args(["run", "acme/demo", SHA, "--token-stdin", "--out"])
            .arg(&out)
            .current_dir(root.path())
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut job = cmd.spawn().unwrap();
        // A rejected job can exit before reading the token.
        match job.stdin.take().unwrap().write_all(b"SENTINEL\n") {
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
            result => result.unwrap(),
        }
        let output = job.wait_with_output().unwrap();
        assert!(!String::from_utf8_lossy(&output.stderr).contains("SENTINEL"));
        assert!(output.stdout.is_empty());
        assert!(tmp.read_dir().unwrap().next().is_none());
        output.status.success()
    };
    assert!(run(&[]));
    let seen = fs::read_to_string(root.path().join("trivy.seen")).unwrap();
    assert!(seen.contains("clean") && !seen.contains("leaked"));
    assert!(!out.join("metrics.prom").exists());
    let fetch_args = || fs::read_to_string(root.path().join("git.args")).unwrap();
    let fetch = fetch_args();
    assert!(fetch.contains(&format!("https://github.com/acme/demo.git {SHA}")));
    assert!(!fetch.contains("SENTINEL"));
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
    assert!(!run(&[]));
    fs::remove_dir_all(&out).unwrap();
    assert!(!run(&["--diff-base", "main"]));
    let base = "a".repeat(40);
    assert!(run(&["--diff-base", &base]));
    assert!(fetch_args().contains(&format!("{SHA} {base}")));
    fs::remove_dir_all(&out).unwrap();
    let ca = root.path().join("ca.pem");
    fs::write(&ca, "fixture").unwrap();
    for host in ["acme.ghe.com", "git.acme.internal"] {
        let custom_ca = host.ends_with(".internal");
        let upper = host.to_ascii_uppercase();
        let mut args = vec!["--github-host", &upper, "--metrics"];
        if custom_ca {
            args.extend(["--github-ca-cert", "ca.pem"]);
        }
        assert!(run(&args));
        let metrics = fs::read_to_string(out.join("metrics.prom")).unwrap();
        for secret in ["SENTINEL", "acme", SHA, host, root.path().to_str().unwrap()] {
            assert!(!metrics.contains(secret));
        }
        assert!(metrics.contains(r#"paikata_job_info{operation="run",status="partial"} 1"#));
        assert!(metrics.contains(r#"paikata_job_incomplete_scopes{scope="deps"} 1"#));
        for stage in ["checkout", "sast", "deps", "osv_source", "report"] {
            assert!(metrics.contains(&format!(
                "paikata_job_stage_duration_seconds{{stage=\"{stage}\"}} "
            )));
        }
        let fetch = fetch_args();
        assert!(fetch.contains(&format!("https://{host}/acme/demo.git {SHA}")));
        assert!(fetch.contains(&format!(
            "--config-env=http.https://{host}/.extraHeader=PAIKATA_AUTH"
        )));
        assert!(
            fetch.contains("http.sslVerify=true") && fetch.contains("http.followRedirects=false")
        );
        assert_eq!(
            fetch.contains(ca.canonicalize().unwrap().to_str().unwrap()),
            custom_ca
        );
        let report: Value =
            serde_json::from_slice(&fs::read(out.join("findings.json")).unwrap()).unwrap();
        assert_eq!(report["source"]["host"], host);
        assert!(
            report["failed_scopes"]
                .as_array()
                .unwrap()
                .contains(&Value::from(format!("deps:{host}/acme/demo")))
        );
        fs::remove_dir_all(&out).unwrap();
    }
    script(&git, "echo wrong-revision");
    assert!(!run(&[]));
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
        let result = Command::new(env!("CARGO_BIN_EXE_paikata"))
            .args(args)
            .arg("--out")
            .arg(&out)
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert!(!out.exists());
    }
}
