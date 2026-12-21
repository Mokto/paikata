use serde_json::Value;
use std::{fs, os::unix::fs::PermissionsExt, process::Command};

#[test]
fn scala_syntax_keeps_rejections_separate_from_unchecked_inputs() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let run = |path: &str, timeout: &str, code| {
        let output = Command::new(env!("CARGO_BIN_EXE_paikata"))
            .env_clear()
            .current_dir(root)
            .args(["scala-syntax", path, "--offline", "--timeout", timeout])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code));
        assert!(output.stderr.is_empty());
        assert!(!root.join("paikata-results").exists());
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    fs::create_dir(root.join("src")).unwrap();
    fs::create_dir(root.join(".git")).unwrap();
    fs::write(root.join(".git/ignored.scala"), "object {").unwrap();
    fs::write(root.join("build.sbt"), "not Scala {").unwrap();
    assert_eq!(run(".", "10", 2)["accepted"], 0);
    fs::write(root.join("src/App.scala"), "object App {}").unwrap();
    assert_eq!(run("src/App.scala", "10", 0)["accepted"], 1);
    fs::write(root.join("Bad.scala"), "object SecretSentinel {\n").unwrap();
    assert_eq!(
        run(".", "10", 1),
        serde_json::json!({
            "accepted": 1, "rejected": 1, "unchecked": 0,
            "diagnostics": {"Bad.scala": {"reason":"syntax", "line":2, "byte_column":1}}
        })
    );
    std::os::unix::fs::symlink("src/App.scala", root.join("link.scala")).unwrap();
    let mixed = run(".", "10", 2);
    assert_eq!(mixed["accepted"], 1);
    assert_eq!(mixed["rejected"], 1);
    assert_eq!(mixed["unchecked"], 1);
    assert_eq!(mixed["diagnostics"]["link.scala"]["reason"], "unsafe_path");
    assert_eq!(run("link.scala", "10", 2)["unchecked"], 1);
    std::os::unix::fs::symlink("src", root.join("linked-dir")).unwrap();
    assert_eq!(run("linked-dir/", "10", 2)["unchecked"], 1);
    assert_eq!(run(".", "0", 2)["diagnostics"]["."]["reason"], "timeout");
}

#[test]
fn no_lockfiles_is_not_a_scanner_failure() {
    let dir = tempfile::tempdir().unwrap();
    let stub = dir.path().join("osv-scanner");
    fs::write(
        &stub,
        r#"#!/bin/sh
case " $* " in
    *" --allow-no-lockfiles "*) echo '{"results":[]}' ;;
    *) exit 128 ;;
esac
exit "$STATUS"
"#,
    )
    .unwrap();
    fs::set_permissions(&stub, fs::Permissions::from_mode(0o700)).unwrap();
    for (status, incomplete) in [("0", false), ("127", true)] {
        let output = Command::new(env!("CARGO_BIN_EXE_paikata"))
            .env_clear()
            .env("PATH", dir.path())
            .env("STATUS", status)
            .args(["scan", "fixtures/web", "--offline", "--out"])
            .arg(dir.path())
            .output()
            .unwrap();
        assert!(output.status.success());
        let report: Value =
            serde_json::from_slice(&fs::read(dir.path().join("findings.json")).unwrap()).unwrap();
        assert_eq!(
            report["failed_scopes"]
                .as_array()
                .unwrap()
                .contains(&Value::from("malware:web")),
            incomplete
        );
    }
}

#[test]
fn diagnostics_are_classified_without_disclosing_subprocess_output() {
    let dir = tempfile::tempdir().unwrap();
    let stub = dir.path().join("osv-scanner");
    fs::write(&stub,r#"#!/bin/sh
echo "PRIVATE_SENTINEL: $CAUSE" >&2
echo '{"results":[{"source":{"path":"lock"},"packages":[{"package":{"ecosystem":"npm","name":"example","version":"1.0.0"},"vulnerabilities":[{"id":"MAL-2022-1153"}]}]}]}'
exit 1
"#).unwrap();
    fs::set_permissions(&stub, fs::Permissions::from_mode(0o700)).unwrap();
    for (cause, expected) in [
        (
            "could not load db for npm ecosystem",
            "missing_advisory_data",
        ),
        ("unsupported ecosystem", "unsupported_input"),
        ("failed to parse lockfile", "extraction_failed"),
        ("context deadline exceeded", "timeout"),
        ("no space left on device", "resource_limit"),
        ("unexpected failure", "internal_error"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_paikata"))
            .env_clear()
            .env("PATH", dir.path())
            .env("CAUSE", cause)
            .args([
                "scan",
                "fixtures/web",
                "--offline",
                "--target",
                "owner/repo",
                "--out",
            ])
            .arg(dir.path())
            .output()
            .unwrap();
        assert!(output.status.success());
        for bytes in [&output.stdout, &output.stderr] {
            assert!(!String::from_utf8_lossy(bytes).contains("PRIVATE_SENTINEL"));
        }
        let read = |file: &str| -> Value {
            let bytes = fs::read_to_string(dir.path().join(file)).unwrap();
            assert!(!bytes.contains("PRIVATE_SENTINEL") && !bytes.contains(cause));
            serde_json::from_str(&bytes).unwrap()
        };
        let report = read("findings.json");
        let sarif = read("findings.sarif");
        assert_eq!(
            report["diagnostics"],
            sarif["runs"][0]["properties"]["diagnostics"]
        );
        assert_eq!(report["findings"][0]["rule_id"], "MAL-2022-1153");
        for scope in ["malware:owner/repo", "deps:owner/repo"] {
            let diagnostics = report["diagnostics"].as_array().unwrap();
            assert!(
                diagnostics
                    .iter()
                    .any(|d| d["scope"] == scope && d["code"] == expected),
                "{diagnostics:?}"
            );
            assert_eq!(
                report["failed_scopes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|s| *s == scope)
                    .count(),
                1
            );
        }
    }
}

#[test]
fn incomplete_scopes_keep_matches_and_only_thresholds_fail_the_job() {
    let dir = tempfile::tempdir().unwrap();
    let stub = dir.path().join("opengrep");
    let mut partial: Value =
        serde_json::from_str(include_str!("../fixtures/json/sast.json")).unwrap();
    partial["errors"] = serde_json::json!([{"message":"SENSITIVE"}]);
    partial["results"] = serde_json::json!([]);
    // The workflow is matched natively; only Java runs the stub.
    let repo = dir.path().join("repo");
    let copied = Command::new("cp")
        .args(["-R", "fixtures/repo"])
        .arg(&repo)
        .status();
    assert!(copied.unwrap().success());
    fs::write(repo.join("Main.java"), "class Main {}").unwrap();
    fs::write(
        &stub,
        format!("#!/bin/sh\necho SENSITIVE >&2\nprintf '%s' '{partial}'\n"),
    )
    .unwrap();
    fs::set_permissions(&stub, fs::Permissions::from_mode(0o700)).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_paikata"));
    cmd.env_clear()
        .env("OPENGREP_BIN", &stub)
        .env("PATH", dir.path())
        .args(["scan", "repo", "--offline", "--target", "test", "--out"])
        .arg(dir.path())
        .current_dir(dir.path());
    let output = cmd.output().unwrap();
    assert!(output.status.success());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("SENSITIVE"));
    let data = fs::read_to_string(dir.path().join("findings.json")).unwrap();
    assert!(!data.contains("SENSITIVE"));
    let report: Value = serde_json::from_str(&data).unwrap();
    assert_eq!(report["findings"].as_array().unwrap().len(), 4);
    assert_eq!(
        report["failed_scopes"],
        serde_json::json!([
            "deps:test",
            "license:test",
            "secrets:test",
            "history:test",
            "sast:test",
            "iac:test",
            "sbom:test",
            "malware:test",
            "eol:test"
        ])
    );
    let sarif: Value =
        serde_json::from_slice(&fs::read(dir.path().join("findings.sarif")).unwrap()).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 4);
    assert_eq!(
        cmd.args(["--fail-on", "HIGH"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
}

#[test]
fn native_admission_keeps_valid_documents_with_incomplete_input() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pods.yaml");
    let run = |source: &str, minor: &str| {
        fs::write(&path, source).unwrap();
        Command::new(env!("CARGO_BIN_EXE_paikata"))
            .env_clear()
            .env("PATH", dir.path())
            .arg("psa")
            .arg(&path)
            .args([
                "--level",
                "restricted",
                "--minor",
                minor,
                "--target",
                "demo",
                "--out",
            ])
            .arg(dir.path())
            .output()
            .unwrap()
    };
    let report = || -> Value {
        serde_json::from_slice(&fs::read(dir.path().join("findings.json")).unwrap()).unwrap()
    };
    let pod = include_str!("../fixtures/cluster/pod.json");
    assert!(run(pod, "34").status.success());
    let complete = report();
    assert_eq!(complete["failed_scopes"], serde_json::json!([]));
    assert_eq!(complete["pod_security"]["workloads"], 1);
    assert!(
        complete["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["rule_id"] == "runAsUser")
    );
    for bad in [
        "kind: Pod\nspec: [",
        "apiVersion: v1\nkind: Pod\nspec: {containers: [{unknownField: true}]}",
        "apiVersion: v1\nkind: Pod\nspec: {containers: [{securityContext: {privileged: TRue}}]}",
        "apiVersion: v1\nkind: Pod\nspec: {containers: [{resources: {limits: {cpu: invalid}}}]}",
    ] {
        assert!(run(bad, "34").status.success());
        let failed = report();
        assert_eq!(
            failed["failed_scopes"],
            serde_json::json!(["psa-restricted-v1.34:demo"])
        );
        let checked = u64::from(bad.contains("unknownField"));
        assert_eq!(failed["pod_security"]["workloads"], checked);
        assert_eq!(
            failed["findings"].as_array().unwrap().len(),
            checked as usize * 4
        );

        assert!(run(&format!("{bad}\n---\n{pod}"), "34").status.success());
        let partial = report();
        assert_eq!(partial["failed_scopes"], failed["failed_scopes"]);
        assert_eq!(partial["pod_security"]["workloads"], checked + 1);
        assert!(
            partial["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["rule_id"] == "runAsUser"
                    && r["detail"].as_str().unwrap().starts_with("Document 2:"))
        );
    }
    assert!(!run(pod, "35").status.success());
}
