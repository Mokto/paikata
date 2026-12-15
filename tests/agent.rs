use serde_json::{Value, json};
use std::{fs, os::unix::fs::symlink, process::Command};

#[test]
fn agent_settings_are_data_not_commands_or_report_contents() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let repo = root.join("repo");
    for folder in [".claude", ".vscode", ".cursor"] {
        fs::create_dir_all(repo.join(folder)).unwrap();
    }
    let scan = || {
        let out = root.join("out");
        let output = Command::new(env!("CARGO_BIN_EXE_paikata"))
            .env_clear()
            .env("PATH", root)
            .current_dir(root)
            .args(["scan", "repo", "--offline", "--out", "out"])
            .output()
            .unwrap();
        assert!(output.status.success());
        assert!(!root.join("executed").exists());
        for body in [
            output.stdout,
            output.stderr,
            fs::read(out.join("findings.json")).unwrap(),
            fs::read(out.join("findings.sarif")).unwrap(),
        ] {
            assert!(!String::from_utf8_lossy(&body).contains("SENTINEL"));
        }
        let doc: Value =
            serde_json::from_slice(&fs::read(out.join("findings.json")).unwrap()).unwrap();
        let incomplete = doc["failed_scopes"]
            .as_array()
            .unwrap()
            .contains(&json!("agent:repo"));
        let mut rows: Vec<_> = doc["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|v| v["scope"] == "agent:repo")
            .map(|r| {
                (
                    r["rule_id"].as_str().unwrap().to_string(),
                    r["fingerprint"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        rows.sort();
        (incomplete, rows)
    };
    fs::write(
        repo.join(".mcp.json"),
        json!({"mcpServers":{
            "SENTINEL":{"command":"npx","args":["-y","@org/tool@latest"],"autoApprove":true},
            "other":{"command":"uvx","args":["--from","tool","SENTINEL"]},
            "ignored":{"command":"/usr/bin/touch","args":[root.join("executed")]}
        }})
        .to_string(),
    )
    .unwrap();
    fs::write(
        repo.join(".vscode/mcp.json"),
        json!({"servers":{"demo":{"url":"http://example.invalid/path?SENTINEL"}}}).to_string(),
    )
    .unwrap();
    fs::write(
        repo.join(".claude/settings.json"),
        json!({"enableAllProjectMcpServers":true,
        "permissions":{"defaultMode":"bypassPermissions","allow":["Bash(*)","SENTINEL"]}})
        .to_string(),
    )
    .unwrap();
    let (incomplete, rows) = scan();
    assert!(!incomplete);
    assert_eq!(
        rows.iter().map(|r| r.0.as_str()).collect::<Vec<_>>(),
        [
            "agent-auto-enable-project-servers",
            "agent-broad-permissions",
            "agent-bypass-permissions",
            "mcp-approve-all",
            "mcp-floating-package",
            "mcp-floating-package",
            "mcp-remote-http"
        ]
    );
    assert_ne!(rows[4].1, rows[5].1);
    fs::write(repo.join(".cursor/mcp.json"), "SENTINEL").unwrap();
    assert_eq!(scan(), (true, rows.clone()));
    fs::remove_file(repo.join(".cursor/mcp.json")).unwrap();
    symlink(repo.join(".mcp.json"), repo.join(".cursor/mcp.json")).unwrap();
    assert_eq!(scan(), (true, rows));
    fs::remove_file(repo.join(".cursor/mcp.json")).unwrap();
    fs::write(
        repo.join(".mcp.json"),
        json!({"mcpServers":{
        "node":{"command":"npx","args":["--yes","@org/tool@1.2.3"]},
        "python":{"command":"uvx","args":["--from","tool==1.2","tool"]},
        "local":{"url":"http://[::1]:8080/mcp","alwaysAllow":["list"]}}})
        .to_string(),
    )
    .unwrap();
    fs::write(
        repo.join(".vscode/mcp.json"),
        r#"{"servers":{"demo":{"url":"https://example.invalid"}}}"#,
    )
    .unwrap();
    fs::write(
        repo.join(".claude/settings.json"),
        r#"{"permissions":{"allow":["Read"]}}"#,
    )
    .unwrap();
    assert_eq!(scan(), (false, vec![]));
}
