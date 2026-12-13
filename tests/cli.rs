use serde_json::Value;
use std::{fs, os::unix::fs::PermissionsExt, process::Command};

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
        let output = Command::new(env!("CARGO_BIN_EXE_wip-sec"))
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
fn incomplete_scopes_keep_matches_and_only_thresholds_fail_the_job() {
    let dir = tempfile::tempdir().unwrap();
    let stub = dir.path().join("opengrep");
    let mut partial: Value =
        serde_json::from_str(include_str!("../fixtures/json/sast.json")).unwrap();
    partial["errors"] = serde_json::json!([{"message":"SENSITIVE"}]);
    fs::write(
        &stub,
        format!("#!/bin/sh\necho SENSITIVE >&2\nprintf '%s' '{partial}'\n"),
    )
    .unwrap();
    fs::set_permissions(&stub, fs::Permissions::from_mode(0o700)).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_wip-sec"));
    cmd.env_clear()
        .env("OPENGREP_BIN", &stub)
        .env("PATH", dir.path())
        .args([
            "scan",
            "fixtures/repo",
            "--offline",
            "--target",
            "test",
            "--out",
        ])
        .arg(dir.path());
    let output = cmd.output().unwrap();
    assert!(output.status.success());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("SENSITIVE"));
    let data = fs::read_to_string(dir.path().join("findings.json")).unwrap();
    assert!(!data.contains("SENSITIVE"));
    let report: Value = serde_json::from_str(&data).unwrap();
    assert_eq!(report["findings"].as_array().unwrap().len(), 2);
    assert_eq!(
        report["failed_scopes"],
        serde_json::json!([
            "deps:test",
            "license:test",
            "secrets:test",
            "history:test",
            "sast:test",
            "malware:test",
            "iac:test",
            "sbom:test",
            "eol:test"
        ])
    );
    let sarif: Value =
        serde_json::from_slice(&fs::read(dir.path().join("findings.sarif")).unwrap()).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 2);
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
fn unavailable_policy_evaluator_is_not_a_pass() {
    let dir = tempfile::tempdir().unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_wip-sec"));
    cmd.env_clear()
        .env("PATH", dir.path())
        .args([
            "psa",
            "fixtures/cluster/pod.json",
            "--level",
            "baseline",
            "--target",
            "demo",
            "--out",
        ])
        .arg(dir.path());
    assert!(cmd.output().unwrap().status.success());
    let report: Value =
        serde_json::from_slice(&fs::read(dir.path().join("findings.json")).unwrap()).unwrap();
    assert_eq!(
        report["failed_scopes"],
        serde_json::json!(["psa-baseline-v1.34:demo"])
    );
    assert!(report.get("pod_security").is_none());
    assert!(
        !cmd.args(["--minor", "35"])
            .output()
            .unwrap()
            .status
            .success()
    );
}
