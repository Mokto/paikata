use crate::{Analysis, Context, Finding, Severity};
use anyhow::{Context as _, Result, ensure};
use serde_json::Value;
use std::{
    fs,
    io::{ErrorKind, Read},
    path::Path,
};

pub struct Agent;

const CONFIGS: &[&str] = &[
    ".mcp.json",
    "mcp.json",
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    "claude_desktop_config.json",
    ".claude/settings.json",
    ".claude/settings.local.json",
];

fn read(root: &Path, file: &str) -> Result<Option<Value>> {
    let mut path = root.to_owned();
    for part in file.split('/') {
        path.push(part);
        match path.symlink_metadata() {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            meta => ensure!(!meta?.is_symlink(), "linked configuration"),
        }
    }
    ensure!(path.is_file(), "not a regular file");
    let mut bytes = Vec::new();
    const LIMIT: u64 = 1024 * 1024;
    fs::File::open(path)?
        .take(LIMIT + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= LIMIT as usize, "oversized configuration");
    Ok(Some(serde_json::from_slice(&bytes)?))
}

fn floating_package(command: &str, args: &[&str]) -> bool {
    let args = match (command, args) {
        ("npx" | "uvx", args) => args,
        ("pnpm" | "yarn", ["dlx", rest @ ..]) | ("npm", ["exec", rest @ ..]) => rest,
        _ => return false,
    };
    let Some(package) = args
        .iter()
        .copied()
        .find(|arg| !matches!(*arg, "-y" | "--yes" | "--" | "--from"))
    else {
        return false;
    };
    if package.starts_with(['-', '.', '/']) || package.contains(':') {
        return false;
    }
    if command == "uvx" {
        return !package
            .split_once("==")
            .or_else(|| package.rsplit_once('@'))
            .is_some_and(|(_, version)| {
                version.starts_with(|c: char| c.is_ascii_digit())
                    && version
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b".-+_".contains(&b))
            });
    }
    !package.rsplit_once('@').is_some_and(|(name, version)| {
        let mut parts = version.split(['-', '+']).next().unwrap().split('.');
        !name.is_empty()
            && (0..3).all(|_| {
                parts
                    .next()
                    .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
            })
            && parts.next().is_none()
    })
}

fn check_file(
    ctx: &Context,
    file: &str,
    config: &Value,
    findings: &mut Vec<Finding>,
) -> Result<()> {
    ensure!(config.is_object(), "invalid configuration");
    let mut flag = |key: &str, rule: &str, severity: Severity, detail: &str| {
        findings.push(
            Finding {
                scope: ctx.scope("agent"),
                tool: "paikata".into(),
                rule_id: rule.into(),
                severity,
                title: rule.replace('-', " "),
                detail: detail.into(),
                file: Some(file.into()),
                ..Default::default()
            }
            .identify(key),
        );
    };
    if file.starts_with(".claude/") {
        ensure!(
            config
                .get("enableAllProjectMcpServers")
                .is_none_or(Value::is_boolean),
            "invalid server policy"
        );
        if config["enableAllProjectMcpServers"] == true {
            flag(
                "",
                "agent-auto-enable-project-servers",
                Severity::Medium,
                "Approve project MCP servers individually.",
            );
        }
        let permissions = &config["permissions"];
        ensure!(
            permissions.is_null() || permissions.is_object(),
            "invalid permissions"
        );
        ensure!(
            permissions.get("defaultMode").is_none_or(Value::is_string),
            "invalid permission mode"
        );
        if permissions["defaultMode"] == "bypassPermissions" {
            flag(
                "",
                "agent-bypass-permissions",
                Severity::High,
                "Require approval for actions outside an explicit allowlist.",
            );
        }
        if let Some(allow) = permissions.get("allow") {
            let grants = allow.as_array().context("invalid permission list")?;
            ensure!(grants.iter().all(Value::is_string), "invalid grant");
            if grants
                .iter()
                .any(|g| matches!(g.as_str(), Some("*" | "Bash" | "Bash(*)" | "mcp__*")))
            {
                flag(
                    "",
                    "agent-broad-permissions",
                    Severity::Medium,
                    "Limit tool permissions to specific tasks and servers.",
                );
            }
        }
        return Ok(());
    }

    let servers = if file == ".vscode/mcp.json" {
        "servers"
    } else {
        "mcpServers"
    };
    let Some(section) = config.get(servers) else {
        ensure!(
            config.as_object().unwrap().is_empty() || file == "claude_desktop_config.json",
            "unsupported server configuration"
        );
        return Ok(());
    };
    let mut complete = true;
    for (key, server) in section.as_object().context("invalid server map")? {
        let command = server["command"].as_str().filter(|v| !v.trim().is_empty());
        let url = server
            .get("url")
            .or_else(|| server.get("serverUrl"))
            .and_then(Value::as_str)
            .filter(|v| !v.trim().is_empty());
        if command.is_none() && url.is_none() {
            complete = false;
            continue;
        }
        if let Some(url) = url {
            let url = url.trim().to_ascii_lowercase();
            if let Some(address) = url.strip_prefix("http://") {
                let host = address
                    .split(['/', '?', '#'])
                    .next()
                    .unwrap()
                    .rsplit('@')
                    .next()
                    .unwrap();
                let host = host
                    .rsplit_once(':')
                    .filter(|(_, port)| port.parse::<u16>().is_ok())
                    .map_or(host, |(host, _)| host);
                if !matches!(host, "localhost" | "127.0.0.1" | "[::1]") {
                    flag(
                        key,
                        "mcp-remote-http",
                        Severity::Medium,
                        "Use HTTPS for non-loopback MCP connections.",
                    );
                }
            }
        }
        let mut blanket = false;
        for field in ["alwaysAllow", "autoApprove"] {
            match server.get(field) {
                Some(Value::Bool(value)) => blanket |= value,
                Some(Value::Array(grants)) => {
                    complete &= grants.iter().all(Value::is_string);
                    blanket |= grants.iter().any(|grant| grant == "*");
                }
                None => (),
                _ => complete = false,
            }
        }
        if blanket {
            flag(
                key,
                "mcp-approve-all",
                Severity::High,
                "Require review or allow only named MCP tools.",
            );
        }
        if let Some(cmd) = command {
            let tokens = match server.get("args") {
                None => Some(Vec::new()),
                Some(value) => value
                    .as_array()
                    .and_then(|a| a.iter().map(Value::as_str).collect::<Option<Vec<_>>>()),
            };
            let Some(tokens) = tokens else {
                complete = false;
                continue;
            };
            if floating_package(cmd.rsplit(['/', '\\']).next().unwrap(), &tokens) {
                flag(
                    key,
                    "mcp-floating-package",
                    Severity::Low,
                    "Pin the MCP launcher package to an exact reviewed version.",
                );
            }
        }
    }
    ensure!(complete, "invalid MCP server");
    Ok(())
}

impl Analysis for Agent {
    fn name(&self) -> &'static str {
        "agent settings"
    }
    fn prefixes(&self) -> &'static [&'static str] {
        &["agent"]
    }
    fn run(&self, ctx: &Context, findings: &mut Vec<Finding>) -> Result<()> {
        let mut complete = true;
        for file in CONFIGS {
            match read(Path::new(&ctx.input), file) {
                Ok(Some(config)) => complete &= check_file(ctx, file, &config, findings).is_ok(),
                Ok(None) => (),
                Err(_) => complete = false,
            }
        }
        ensure!(complete, "incomplete agent settings");
        Ok(())
    }
}

#[test]
fn launcher_version_forms() {
    for (command, args, floating) in [
        ("npx", &["--yes", "@org/tool"][..], true),
        ("npm", &["exec", "--", "@org/tool@1.2.3-beta.1"], false),
        ("pnpm", &["dlx", "tool@^2.0.0"], true),
        ("yarn", &["dlx", "tool@next"], true),
        ("uvx", &["tool@latest"], true),
        ("uvx", &["--from", "tool==1.0rc1", "tool"], false),
        ("npx", &["./local"], false),
        ("node", &["index.js"], false),
    ] {
        assert_eq!(floating_package(command, args), floating);
    }
}
