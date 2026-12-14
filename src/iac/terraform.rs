use super::{Hit, Value, required};
use anyhow::{Result, bail, ensure};
use std::collections::BTreeSet;

pub(super) fn checks(resources: &[Value]) -> Result<Vec<Hit>> {
    let mut hits = Vec::new();
    let mut seen = BTreeSet::new();
    for block in resources {
        let kind = required(block, "kind")?;
        let name = required(block, "name")?;
        ensure!(!name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));
        let resource = format!("{kind}.{name}");
        ensure!(seen.insert(resource.clone()));
        let attrs = &block["attrs"];
        let allowed: &[&str] = match kind {
            "aws_ebs_volume" => &[
                "encrypted",
                "kms_key_id",
                "availability_zone",
                "size",
                "type",
                "final_snapshot",
            ],
            "aws_efs_file_system" => &[
                "encrypted",
                "kms_key_id",
                "creation_token",
                "performance_mode",
            ],
            "aws_kms_key" => &[
                "enable_key_rotation",
                "key_usage",
                "deletion_window_in_days",
                "is_enabled",
            ],
            "aws_sqs_queue" => &[
                "name",
                "kms_master_key_id",
                "sqs_managed_sse_enabled",
                "fifo_queue",
            ],
            _ => bail!("resource type"),
        };
        for (key, attr) in attrs
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("attributes"))?
        {
            ensure!(allowed.contains(&key.as_str()));
            let raw = required(attr, "value")?;
            match key.as_str() {
                "size" | "deletion_window_in_days" => {
                    raw.parse::<u32>()?;
                }
                "encrypted"
                | "enable_key_rotation"
                | "is_enabled"
                | "sqs_managed_sse_enabled"
                | "fifo_queue"
                | "final_snapshot" => {
                    raw.parse::<bool>()?;
                }
                _ => ensure!(raw.starts_with('"') && raw.ends_with('"')),
            }
        }
        let value = |key: &str| {
            attrs[key]["value"]
                .as_str()
                .unwrap_or_default()
                .trim_matches('"')
        };
        let mut check = |id, key: &str, fail| {
            if fail {
                let line = attrs[key]["line"]
                    .as_u64()
                    .or_else(|| block["line"].as_u64());
                hits.push((id, resource.clone(), line));
            }
        };
        match kind {
            "aws_ebs_volume" => {
                check(26, "encrypted", value("encrypted") != "true");
                check(27, "kms_key_id", value("kms_key_id").is_empty());
            }
            "aws_efs_file_system" => check(37, "encrypted", value("encrypted") != "true"),
            "aws_kms_key" => check(
                65,
                "enable_key_rotation",
                value("key_usage") != "SIGN_VERIFY" && value("enable_key_rotation") != "true",
            ),
            "aws_sqs_queue" => {
                let key = value("kms_master_key_id");
                check(
                    96,
                    "",
                    key.is_empty() && value("sqs_managed_sse_enabled") != "true",
                );
                check(135, "kms_master_key_id", key == "alias/aws/sqs");
            }
            _ => unreachable!(),
        }
    }
    Ok(hits)
}
