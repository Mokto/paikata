use crate::scanners::trivy as iac;
use crate::{Context, Reason, Report, deps::trivy, report::required, tool};
use serde_json::Value;
use std::io::{Read, Seek};

mod native;

pub fn check(ctx: &Context, report: &mut Report) {
    if let Some(client) = native::Client::configured(ctx) {
        client.scan(ctx, report);
    } else if let Err(error) = collect(ctx, report) {
        fail_both(ctx, report, Reason::classify(&error));
    }
}

fn collect(ctx: &Context, report: &mut Report) -> anyhow::Result<()> {
    // Trivy 0.77 omits failed lists from JSON and exits zero. Quiet mode hides the only signal.
    let mut errors = tempfile::tempfile()?;
    let mut cmd = trivy(ctx, "k8s");
    cmd.stderr(errors.try_clone()?);
    cmd.args([
        "--kubeconfig",
        &ctx.input,
        "--scanners",
        "misconfig,rbac",
        "--skip-images",
        "--disable-node-collector",
        "--skip-check-update",
        "--report",
        "all",
        "--format",
        "json",
    ]);
    let data = tool::json(&mut cmd, ctx.cli.timeout, &[0])?;
    parse(ctx, &data, report);
    errors.rewind()?;
    let mut bytes = Vec::new();
    const LIMIT: u64 = 256 * 1024;
    errors.take(LIMIT + 1).read_to_end(&mut bytes)?;
    anyhow::ensure!(bytes.len() as u64 <= LIMIT, Reason::ResourceLimit);
    for line in std::str::from_utf8(&bytes)?.lines() {
        let Some((_, error)) = line.split_once("\tERROR\t") else {
            continue;
        };
        let Some(gvr) = error
            .strip_prefix("Unable to list resources\terror=\"failed listing resources for gvr: ")
            .and_then(|s| s.split_once(", Resource="))
            .map(|(group, _)| group)
        else {
            return Err(Reason::ExtractionFailed.into());
        };
        let category = if gvr.starts_with("rbac.authorization.k8s.io/") {
            "rbac"
        } else {
            "k8s"
        };
        report.fail(ctx.scope(category), Reason::ExtractionFailed);
    }
    Ok(())
}

fn fail_both(ctx: &Context, report: &mut Report, reason: Reason) {
    for category in ["k8s", "rbac"] {
        report.fail(ctx.scope(category), reason);
    }
}

fn category(kind: &str) -> &'static str {
    match kind {
        "Role" | "RoleBinding" | "ClusterRole" | "ClusterRoleBinding" => "rbac",
        _ => "k8s",
    }
}

fn parse(ctx: &Context, v: &Value, report: &mut Report) {
    let Some(resources) = v["Resources"].as_array() else {
        return fail_both(ctx, report, Reason::ExtractionFailed);
    };
    let mut findings = Vec::new();
    for item in resources {
        let Ok(kind) = required(item, "Kind") else {
            fail_both(ctx, report, Reason::ExtractionFailed);
            continue;
        };
        let category = category(kind);
        let mut fail = || report.fail(ctx.scope(category), Reason::ExtractionFailed);
        if item.get("Error").is_some_and(|e| e != "") {
            fail();
        }
        let (Ok(name), Some(rows)) = (required(item, "Name"), item["Results"].as_array()) else {
            fail();
            continue;
        };
        let namespace = match item.get("Namespace") {
            Some(Value::String(ns)) => ns.as_str(),
            None => "_",
            _ => {
                fail();
                continue;
            }
        };
        let target = format!("{namespace}/{kind}/{name}");
        for row in rows {
            if !row.is_object() {
                fail();
                continue;
            }
            match iac::checks(ctx, row, category, &target) {
                Ok(matches) => findings.extend(matches),
                Err(_) => fail(),
            }
        }
    }
    report.findings.extend(iac::distinct(findings));
}

#[test]
fn distinguishes_workloads_and_permissions() {
    let v = serde_json::from_str(include_str!("../../fixtures/json/cluster.json")).unwrap();
    let mut report = Report::new();
    parse(&crate::fixture(), &v, &mut report);
    assert!(report.failed_scopes.is_empty());
    let f = report.findings;
    assert_eq!(f[0].scope, "k8s:repo");
    assert_eq!(f[1].scope, "rbac:repo");
    assert!(f[1].title.contains("Role/fixture"));
}

#[test]
fn resource_errors_keep_other_results_and_fail_only_the_affected_scope() {
    let mut v: Value =
        serde_json::from_str(include_str!("../../fixtures/json/cluster.json")).unwrap();
    v["Resources"][1]["Error"] = "SENTINEL".into();
    let mut report = Report::new();
    parse(&crate::fixture(), &v, &mut report);
    assert_eq!(report.failed_scopes, ["rbac:repo"]);
    assert_eq!(report.findings.len(), 2);
    assert!(!serde_json::to_string(&report).unwrap().contains("SENTINEL"));

    v["Resources"][1] = serde_json::json!({"Kind":"Role","Error":"SENTINEL"});
    v["Resources"].as_array_mut().unwrap().reverse();
    let mut report = Report::new();
    parse(&crate::fixture(), &v, &mut report);
    assert_eq!(report.failed_scopes, ["rbac:repo"]);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].scope, "k8s:repo");
}
