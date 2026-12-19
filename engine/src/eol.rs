use crate::{Analysis, Context, Finding, Severity, tool};
use anyhow::{Context as _, Result, ensure};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use time::{Date, OffsetDateTime, macros::format_description};

pub struct Lifecycle<'a>(pub &'a Value);

fn runtimes(bom: &Value, saved: bool) -> BTreeMap<&'static str, BTreeSet<String>> {
    let root = &bom["metadata"]["component"];
    let components = bom["components"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|c| {
            // CycloneDX splits @types/node and other scoped npm packages into group and name.
            if c["group"]
                .as_str()
                .is_some_and(|group| group.starts_with('@'))
                && c["purl"]
                    .as_str()
                    .is_none_or(|url| url.starts_with("pkg:npm/"))
            {
                return None;
            }
            Some((c["name"].as_str()?, c["version"].as_str()?))
        });
    let tags = root["properties"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| p["name"] == "aquasecurity:trivy:RepoTag")
        .filter_map(|p| p["value"].as_str());
    let images = root["name"]
        .as_str()
        .into_iter()
        .chain(tags)
        .filter(|_| root["type"] == "container")
        .filter_map(|s| s.split('@').next()?.rsplit('/').next()?.split_once(':'));
    let mut products = BTreeMap::new();
    let mut record = |name: &str, version: &str| {
        let version = version.trim_start_matches('v');
        let (product, parts) = match name {
            "debian" => ("debian", 1),
            "ubuntu" => ("ubuntu", 2),
            "alpine" => ("alpine", 2),
            "node" | "nodejs" => ("nodejs", 1),
            "go" | "golang" => ("go", 2),
            "ruby" => ("ruby", 2),
            "php" => ("php", 2),
            "python" | "python3" => ("python", 2),
            s if s
                .strip_prefix("python3.")
                .is_some_and(|x| x.parse::<u8>().is_ok()) =>
            {
                ("python", 2)
            }
            _ => return,
        };
        let cycle = version
            .split(['-', '+', '~'])
            .next()
            .unwrap()
            .split('.')
            .take(parts)
            .collect::<Vec<_>>();
        if cycle.len() == parts && cycle.iter().all(|n| n.parse::<u16>().is_ok()) {
            products
                .entry(product)
                .or_insert_with(BTreeSet::new)
                .insert(cycle.join("."));
        }
    };
    if saved && let Some(packages) = crate::image::saved_components(bom) {
        for (name, version) in packages {
            record(&name, &version);
        }
    } else {
        for (name, version) in components {
            record(name, version);
        }
    }
    for (name, version) in images {
        record(name, version);
    }
    products
}

fn evaluate(
    ctx: &Context,
    product: &str,
    cycle: &str,
    data: &Value,
    today: Date,
) -> Result<Option<Finding>> {
    let release = data["result"]["releases"]
        .as_array()
        .context("missing releases")?
        .iter()
        .find(|r| r["name"] == cycle)
        .context("unrecognized cycle")?;
    let (severity, detail) = if let Some(date) = release["eolFrom"].as_str() {
        let end = Date::parse(date, format_description!("[year]-[month]-[day]"))?;
        let severity = match (end - today).whole_days() {
            ..=0 => Severity::High,
            1..=30 => Severity::Medium,
            31..=90 => Severity::Low,
            _ => return Ok(None),
        };
        (severity, format!("End of life: {date}"))
    } else if release["isEol"]
        .as_bool()
        .context("missing lifecycle status")?
    {
        (Severity::High, "Support has ended.".to_owned())
    } else {
        return Ok(None);
    };
    Ok(Some(
        Finding {
            scope: ctx.scope("eol"),
            tool: "endoflife.date".into(),
            rule_id: "end-of-life".into(),
            title: format!("{product} {cycle} support lifecycle"),
            severity,
            detail,
            package: Some(product.into()),
            installed_version: Some(cycle.into()),
            ..Default::default()
        }
        .identify(cycle),
    ))
}

impl Analysis for Lifecycle<'_> {
    fn name(&self) -> &'static str {
        "end of life"
    }
    fn prefixes(&self) -> &'static [&'static str] {
        &["eol"]
    }
    fn run(&self, ctx: &Context, findings: &mut Vec<Finding>) -> Result<()> {
        let mut problem = None;
        let saved =
            matches!(ctx.cli.command, crate::Mode::Deployed { .. }) || crate::sbom::existing(ctx);
        for (product, cycles) in runtimes(self.0, saved) {
            ensure!(!ctx.cli.offline, crate::Reason::OfflineLookupDisabled);
            let data = match tool::fetch(
                &format!("https://endoflife.date/api/v1/products/{product}/"),
                ctx.cli.timeout,
            ) {
                Ok(data) => data,
                Err(error) => {
                    problem.get_or_insert(crate::Reason::classify(&error));
                    continue;
                }
            };
            for cycle in cycles {
                match evaluate(
                    ctx,
                    product,
                    &cycle,
                    &data,
                    OffsetDateTime::now_utc().date(),
                ) {
                    Ok(result) => findings.extend(result),
                    Err(_) => {
                        problem.get_or_insert(crate::Reason::ExtractionFailed);
                    }
                }
            }
        }
        problem.map_or(Ok(()), |reason| Err(reason.into()))
    }
}

#[test]
fn scoped_npm_packages_are_not_runtimes() {
    let bom = serde_json::json!({"components":[
        {"group":"@types","name":"node","version":"22.1.0","purl":"pkg:npm/%40types/node@22.1.0"},
        {"group":"@humanfs","name":"node","version":"0.16.0"},
        {"name":"node","version":"20.1.0","purl":"pkg:npm/node@20.1.0"}
    ]});
    assert_eq!(
        runtimes(&bom, true)["nodejs"],
        BTreeSet::from(["20".to_owned()])
    );
}

#[test]
fn detects_image_os_and_runtime_and_escalates() {
    use time::macros::date;
    let bom = serde_json::from_str(include_str!("../../fixtures/json/image.cdx.json")).unwrap();
    let products = runtimes(&bom, true);
    let node = serde_json::json!({"metadata":{"component":{"type":"container","name":"registry:5000/node:18-alpine"}}});
    assert!(runtimes(&node, true)["nodejs"].contains("18"));
    assert!(products["debian"].contains("10") && products["python"].contains("3.7"));
    let data = serde_json::from_str(include_str!("../../fixtures/json/eol.json")).unwrap();
    let severity = |today| {
        evaluate(&crate::fixture(), "python", "3.7", &data, today)
            .unwrap()
            .map(|f| f.severity)
    };
    assert_eq!(severity(date!(2023 - 01 - 01)), None);
    assert_eq!(severity(date!(2023 - 05 - 01)), Some(Severity::Low));
    assert_eq!(severity(date!(2023 - 06 - 01)), Some(Severity::Medium));
    assert_eq!(severity(date!(2023 - 06 - 27)), Some(Severity::High));
}
