//! Docker and OCI inventories and their advisory checks.
mod archive;
mod detect;
mod encode;
mod go;
mod licence_data;
pub(crate) mod licensing;
mod node;
mod os;
mod python;
mod registry;
mod rpm;
mod saved;
mod versions;

use crate::Context;
pub(crate) use detect::Licenses;
pub(crate) use saved::check as check_saved;
use serde_json::Value;
use std::time::{Duration, Instant};

fn relative(path: &str) -> bool {
    !path.contains('\\')
        && !path.chars().any(char::is_control)
        && !path.split('/').any(|p| matches!(p, "" | "." | ".."))
}

pub(crate) fn oci_layout(ctx: &Context) -> Option<tempfile::TempDir> {
    let deadline = Instant::now() + Duration::from_secs(ctx.cli.timeout.min(600));
    archive::layout(ctx.input.as_ref(), deadline)
}

pub(crate) struct Native {
    pub bom: Value,
    /// Rows in the `RECHECK` template's shape, or None to recheck the inventory with Trivy.
    pub rows: Option<Value>,
}

pub(crate) fn check(ctx: &Context, sbom: &std::path::Path) -> Result<Native, &'static str> {
    if crate::upgrade::advisories::custom_settings() {
        return Err("settings");
    }
    if !ctx.cli.cached_databases() {
        return Err("online");
    }
    let deadline = Instant::now() + Duration::from_secs(ctx.cli.timeout.min(600));
    let mut image = ctx
        .cli
        .timed("image_read", || {
            archive::open(std::path::Path::new(&ctx.input))
        })
        .ok_or("archive")?;
    inventory(ctx, &mut image, Some(sbom), deadline)
}

pub(crate) fn remote(ctx: &Context) -> anyhow::Result<Option<Value>> {
    let deadline = Instant::now() + Duration::from_secs(ctx.cli.timeout.min(600));
    registry::pull(ctx, deadline)
}

fn inventory(
    ctx: &Context,
    image: &mut archive::Image,
    sbom: Option<&std::path::Path>,
    deadline: Instant,
) -> Result<Native, &'static str> {
    let inventory = ctx
        .cli
        .timed("image_packages", || os::inventory(image, deadline))
        .map_err(|r| {
            if Instant::now() >= deadline {
                "limit"
            } else {
                r
            }
        })?;
    if Instant::now() >= deadline {
        return Err("limit");
    }
    let (choices, names) = encode::licenses(&inventory).ok_or("license")?;
    let rows = sbom
        .filter(|_| inventory.os.family != "fedora")
        .and_then(|sbom| {
            ctx.cli.timed("image_match", || {
                detect::archive(ctx, &inventory, &names, sbom.to_str()?, deadline)
            })
        });
    let bom = encode::bom(image, &inventory, &choices, &ctx.input).ok_or("inventory")?;
    if Instant::now() >= deadline {
        return Err("limit");
    }
    Ok(Native { bom, rows })
}
