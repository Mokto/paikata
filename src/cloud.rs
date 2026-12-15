use crate::{Context, Finding, Report, Severity};
use anyhow::{Context as _, Result, ensure};
use clap::ValueEnum;
use serde::Serialize;
use serde_json::Value;
use std::{borrow::Cow, collections::BTreeSet, path::Path};

#[derive(Clone, Copy, ValueEnum, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    AwsRds,
    AwsEbs,
    AzureStorage,
    AzureVault,
    GcpBucket,
    GcpSql,
    HetznerServer,
    HetznerVolume,
    HetznerLoadBalancer,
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
            Self::HetznerServer => ("servers", "id"),
            Self::HetznerVolume => ("volumes", "id"),
            Self::HetznerLoadBalancer => ("load_balancers", "id"),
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
                (
                    "aws-rds-public-endpoint",
                    "/PubliclyAccessible",
                    false,
                    "Prefer private connectivity and disable public accessibility. Check security groups and routing separately.",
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
                (
                    "azure-storage-public-network",
                    "/properties/publicNetworkAccess",
                    false,
                    "Use private endpoints or restrict the storage firewall to selected networks. Check data permissions separately.",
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
            Self::HetznerServer => &[
                (
                    "hetzner-server-deletion",
                    "/protection/delete",
                    true,
                    "Enable deletion protection for servers that must survive accidental removal.",
                ),
                (
                    "hetzner-server-rebuild",
                    "/protection/rebuild",
                    true,
                    "Enable rebuild protection to prevent accidental replacement of the server disk.",
                ),
            ],
            Self::HetznerVolume => &[(
                "hetzner-volume-deletion",
                "/protection/delete",
                true,
                "Enable deletion protection for persistent volumes and verify backups separately.",
            )],
            Self::HetznerLoadBalancer => &[(
                "hetzner-load-balancer-deletion",
                "/protection/delete",
                true,
                "Enable deletion protection for load balancers that serve production traffic.",
            )],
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
                (
                    "gcp-sql-public-ipv4",
                    "/settings/ipConfiguration/ipv4Enabled",
                    false,
                    "Migrate clients to private connectivity before disabling public IPv4. Review authorized networks and authentication separately.",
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

fn single_hetzner_page(page: &Value, count: usize) -> bool {
    page["page"] == 1
        && page["per_page"]
            .as_u64()
            .is_some_and(|n| (count as u64..=50).contains(&n))
        && page.get("previous_page") == Some(&Value::Null)
        && page.get("next_page") == Some(&Value::Null)
        && page.get("last_page").is_some_and(|n| n.is_null() || n == 1)
        && page
            .get("total_entries")
            .is_some_and(|n| n.is_null() || n == count)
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
    let hetzner = matches!(
        kind,
        Kind::HetznerServer | Kind::HetznerVolume | Kind::HetznerLoadBalancer
    );
    if hetzner {
        complete &= single_hetzner_page(&doc["meta"]["pagination"], rows.len());
    }
    let mut ids = BTreeSet::new();
    for (index, row) in rows.iter().enumerate() {
        let id = if hetzner {
            row[key]
                .as_u64()
                .filter(|n| (1..=9_007_199_254_740_991).contains(n))
                .map(|n| Cow::Owned(n.to_string()))
        } else {
            row[key]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .map(Cow::Borrowed)
        };
        let Some(id) = id else {
            complete = false;
            continue;
        };
        if !ids.insert(id.clone()) {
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
            let setting = row.pointer(field);
            let observed = if rule == "azure-storage-public-network" {
                match (
                    setting.and_then(Value::as_str),
                    row.pointer("/properties/networkAcls/defaultAction")
                        .and_then(Value::as_str),
                ) {
                    (Some("Disabled"), _) | (Some("Enabled"), Some("Deny")) => {
                        Some((false, "restricted"))
                    }
                    (Some("Enabled"), Some("Allow")) => {
                        Some((true, "Enabled and networkAcls.defaultAction is Allow"))
                    }
                    _ => None,
                }
            } else {
                setting
                    .and_then(Value::as_bool)
                    .map(|b| (b, if b { "true" } else { "false" }))
            };
            let Some((actual, value)) = observed else {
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
                        detail: format!("/{list}/{index}{field} is {value}. {advice}"),
                        ..Default::default()
                    }
                    .identify(&id),
                );
            }
        }
    }
    ensure!(complete, crate::Reason::ExtractionFailed);
    Ok(())
}
