use crate::scanners::trivy as iac;
use crate::{Analysis, Context, Finding, deps::trivy, report::required, tool};
use anyhow::{Context as _, Result};
use serde_json::Value;

pub struct Cluster;
impl Analysis for Cluster {
    fn name(&self) -> &'static str {
        "Kubernetes"
    }
    fn prefixes(&self) -> &'static [&'static str] {
        &["k8s", "rbac"]
    }
    fn run(&self, ctx: &Context, findings: &mut Vec<Finding>) -> Result<()> {
        let mut cmd = trivy(ctx, "k8s");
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
        findings.extend(parse(ctx, &tool::json(&mut cmd, ctx.cli.timeout, &[0])?)?);
        Ok(())
    }
}

fn parse(ctx: &Context, v: &Value) -> Result<Vec<Finding>> {
    let mut findings = Vec::new();
    for item in v["Resources"].as_array().context("missing resources")? {
        let kind = required(item, "Kind")?;
        let name = required(item, "Name")?;
        let namespace = item["Namespace"].as_str().unwrap_or("_");
        let target = format!("{namespace}/{kind}/{name}");
        let category = match kind {
            "Role" | "RoleBinding" | "ClusterRole" | "ClusterRoleBinding" => "rbac",
            _ => "k8s",
        };
        for row in item["Results"].as_array().context("missing checks")? {
            findings.extend(iac::checks(ctx, row, category, &target)?);
        }
    }
    Ok(iac::distinct(findings))
}

#[test]
fn distinguishes_workloads_and_permissions() {
    let v = serde_json::from_str(include_str!("../../fixtures/json/cluster.json")).unwrap();
    let f = parse(&crate::fixture(), &v).unwrap();
    assert_eq!(f[0].scope, "k8s:repo");
    assert_eq!(f[1].scope, "rbac:repo");
    assert!(f[1].title.contains("Role/fixture"));
}
