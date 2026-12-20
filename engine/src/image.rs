//! Native inventory and check of Docker and OCI archives of Debian, Ubuntu and Alpine images,
//! with an external SBOM recheck when language packages are present.
mod archive;
mod detect;
mod encode;
mod go;
mod licence_data;
mod licensing;
mod node;
mod os;
mod python;
mod saved;
mod versions;

use crate::Context;
pub(crate) use saved::{SavedLicenses, saved_licenses};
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
    /// Rows in the `RECHECK` template's shape.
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
    let inventory = ctx
        .cli
        .timed("image_packages", || os::inventory(&mut image, deadline))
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
    let rows = if inventory.libraries.is_empty() {
        let target = sbom.to_str().ok_or("inventory")?;
        let rows = ctx
            .cli
            .timed("image_match", || {
                detect::rows(&inventory, &names, target, ctx.cli.ignore_unfixed, deadline)
            })
            .ok_or("advisories")?;
        Some(rows)
    } else {
        None
    };
    let bom = encode::bom(&image, &inventory, &choices, &ctx.input).ok_or("inventory")?;
    if Instant::now() >= deadline {
        return Err("limit");
    }
    Ok(Native { bom, rows })
}
