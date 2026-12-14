use crate::{Context, Finding, Report, Severity};
use anyhow::{Context as _, Result, ensure};
use clap::ValueEnum;
use serde::Serialize;
use serde_json::Value;
use std::{collections::BTreeSet, path::Path};

#[derive(Clone, Copy, ValueEnum, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    AwsRds,
    AwsEbs,
    AzureStorage,
    AzureVault,
    GcpBucket,
    GcpSql,
}

#[derive(Serialize)]
pub struct Summary {
    kind: Kind,
    resources: usize,
    checks: usize,
}

impl Kind {
    fn scope(self, ctx: &Context) -> String {
        ctx.scope(&format!(
            "cloud-{}",
            self.to_possible_value().unwrap().get_name()
        ))
    }

    fn fields(self) -> (&'static str, &'static str) {
        match self {
            Self::AwsRds => ("DBInstances", "DBInstanceArn"),
            Self::AwsEbs => ("Volumes", "VolumeId"),
            Self::AzureStorage | Self::AzureVault => ("value", "id"),
            Self::GcpBucket | Self::GcpSql => ("items", "selfLink"),
        }
    }

    fn policies(self) -> &'static [(&'static str, &'static str, bool, &'static str)] {
        match self {
            Self::AwsRds => &[
                (
                    "aws-rds-encryption",
                    "/StorageEncrypted",
                    true,
                    "Plan a migration to encrypted RDS storage.",
                ),
                (
                    "aws-rds-deletion",
                    "/DeletionProtection",
                    true,
                    "Enable deletion protection for persistent standalone instances.",
                ),
            ],
            Self::AwsEbs => &[(
                "aws-ebs-encryption",
                "/Encrypted",
                true,
                "Migrate data to an encrypted volume and confirm backups are protected.",
            )],
            Self::AzureStorage => &[
                (
                    "azure-storage-https",
                    "/properties/supportsHttpsTrafficOnly",
                    true,
                    "Require secure transfer for the storage account.",
                ),
                (
                    "azure-storage-shared-key",
                    "/properties/allowSharedKeyAccess",
                    false,
                    "Migrate clients to Entra ID before disabling shared key authorization.",
                ),
                (
                    "azure-storage-blob-public",
                    "/properties/allowBlobPublicAccess",
                    false,
                    "Disable the account option for anonymous blob access unless intentionally publishing data.",
                ),
            ],
            Self::AzureVault => &[
                (
                    "azure-vault-purge",
                    "/properties/enablePurgeProtection",
                    true,
                    "Enable purge protection after reviewing the vault retention period.",
                ),
                (
                    "azure-vault-rbac",
                    "/properties/enableRbacAuthorization",
                    true,
                    "Assign least-privilege Azure roles before switching from vault access policies to RBAC.",
                ),
            ],
            Self::GcpBucket => &[
                (
                    "gcp-bucket-uniform",
                    "/iamConfiguration/uniformBucketLevelAccess/enabled",
                    true,
                    "Migrate object permissions to IAM and enable uniform bucket-level access.",
                ),
                (
                    "gcp-bucket-versioning",
                    "/versioning/enabled",
                    true,
                    "Review recovery requirements and enable object versioning with a retention policy.",
                ),
            ],
            Self::GcpSql => &[
                (
                    "gcp-sql-backups",
                    "/settings/backupConfiguration/enabled",
                    true,
                    "Enable automated backups for the primary instance and test restoration.",
                ),
                (
                    "gcp-sql-deletion",
                    "/settings/deletionProtectionEnabled",
                    true,
                    "Enable Cloud SQL deletion protection for persistent instances.",
                ),
            ],
        }
    }
}

pub fn check(ctx: &Context, kind: Kind, report: &mut Report) {
    let mut summary = Summary {
        kind,
        resources: 0,
        checks: 0,
    };
    if let Err(error) = evaluate(ctx, &mut summary, &mut report.findings) {
        report.fail(kind.scope(ctx), crate::Reason::classify(&error));
    }
    report.cloud = Some(summary);
}

fn evaluate(ctx: &Context, summary: &mut Summary, findings: &mut Vec<Finding>) -> Result<()> {
    let doc: Value =
        serde_json::from_slice(&crate::evidence(Path::new(&ctx.input), 32 * 1024 * 1024)?)?;
    let kind = summary.kind;
    let (list, key) = kind.fields();
    let rows = doc[list]
        .as_array()
        .context(crate::Reason::UnsupportedInput)?;
    let mut complete = !rows.is_empty()
        && ["NextToken", "Marker", "nextLink", "nextPageToken"]
            .iter()
            .all(|k| doc[*k].is_null());
    let mut ids = BTreeSet::new();
    for (index, row) in rows.iter().enumerate() {
        let Some(id) = row[key].as_str().filter(|s| !s.trim().is_empty()) else {
            complete = false;
            continue;
        };
        if !ids.insert(id) {
            complete = false;
            continue;
        }
        summary.resources += 1;
        for &(rule, field, expected, advice) in kind.policies() {
            if (rule == "aws-rds-deletion" && !row["DBClusterIdentifier"].is_null())
                || (rule == "gcp-sql-backups" && !row["masterInstanceName"].is_null())
            {
                complete = false;
                continue;
            }
            let Some(actual) = row.pointer(field).and_then(Value::as_bool) else {
                complete = false;
                continue;
            };
            summary.checks += 1;
            if actual != expected {
                findings.push(
                    Finding {
                        scope: kind.scope(ctx),
                        tool: "paikata".into(),
                        rule_id: rule.into(),
                        severity: Severity::Medium,
                        title: rule.replace('-', " "),
                        detail: format!("/{list}/{index}{field} is {actual}. {advice}"),
                        ..Default::default()
                    }
                    .identify(id),
                );
            }
        }
    }
    ensure!(complete, crate::Reason::ExtractionFailed);
    Ok(())
}
