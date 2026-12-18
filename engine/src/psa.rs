use crate::scanners::trivy as iac;
use crate::{Context, Finding, Report, Severity, tool};
use serde::{Deserialize, Serialize};
use std::{
    path::Path,
    time::{Duration, Instant},
};

mod native;
mod policy;
pub(crate) use native::{nonroot_files, quantities};
pub(crate) use policy::{nonroot, sysctl};

#[derive(Serialize)]
pub struct Summary {
    level: String,
    version: String,
    workloads: usize,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Output {
    checked: usize,
    incomplete: bool,
    findings: Vec<Match>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Match {
    path: String,
    rule: String,
    resource: String,
    document: usize,
    item: usize,
}

pub fn check(ctx: &Context, level: &str, minor: u8, report: &mut Report) {
    let version = format!("v1.{minor}");
    let scope = ctx.scope(&format!("psa-{level}-{version}"));
    let mut result = Output::default();
    if std::env::var_os("PAIKATA_PSA_BIN").is_some() {
        let cmd = &mut tool::binary("paikata-psa");
        match tool::json(
            cmd.args([level, &version, &ctx.input]),
            ctx.cli.timeout,
            &[0],
        ) {
            Ok(full) => result = full,
            Err(error) => {
                report.fail(scope, crate::Reason::classify(&error));
                return;
            }
        }
    } else {
        let deadline = Instant::now() + Duration::from_secs(ctx.cli.timeout.min(600));
        if native::scan(
            ctx.input.as_ref(),
            level == "restricted",
            minor,
            deadline,
            &mut result,
        )
        .is_none()
        {
            report.fail(
                scope.clone(),
                if Instant::now() >= deadline {
                    crate::Reason::Timeout
                } else {
                    crate::Reason::ExtractionFailed
                },
            );
        }
    }
    // Match Go's lexical walk before numbering repeated occurrences.
    result
        .findings
        .sort_by(|a, b| Path::new(&a.path).cmp(Path::new(&b.path)));
    report.pod_security = Some(Summary {
        level: level.into(),
        version: version.clone(),
        workloads: result.checked,
    });
    let mut incomplete = result.incomplete || result.checked == 0;
    let mut findings = Vec::new();
    for row in result.findings {
        let Some(file) = ctx.file(&row.path) else {
            incomplete = true;
            continue;
        };
        if row.document == 0
            || row.rule.is_empty()
            || !row
                .rule
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || row.resource.len() != 64
            || !row.resource.bytes().all(|b| b.is_ascii_hexdigit())
        {
            incomplete = true;
            continue;
        }
        let mut location = format!("Document {}", row.document);
        if row.item > 0 {
            location.push_str(&format!(", list item {}", row.item));
        }
        let detail = format!(
            "{location}: review the Pod or workload template against the {level} Pod Security Standard. https://kubernetes.io/docs/concepts/security/pod-security-standards/#{level}"
        );
        findings.push(
            Finding {
                scope: scope.clone(),
                tool: "kubernetes-psa".into(),
                title: format!("Pod Security {level} {version}: {}", row.rule),
                detail,
                rule_id: row.rule,
                severity: Severity::Medium,
                file: Some(file),
                ..Default::default()
            }
            .identify(&row.resource),
        );
    }
    report.findings.extend(iac::distinct(findings));
    if incomplete && !report.failed_scopes.contains(&scope) {
        report.fail(scope, crate::Reason::ExtractionFailed);
    }
}
