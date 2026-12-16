use crate::{Context, Finding, Report, report::required, tool};
use anyhow::{Context as _, Result, ensure};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

fn cve(f: &Finding) -> Option<&str> {
    f.ids.iter().map(String::as_str).find(|s| {
        s.strip_prefix("CVE-")
            .and_then(|v| v.split_once('-'))
            .is_some_and(|(year, id)| {
                year.len() == 4
                    && (4..=19).contains(&id.len())
                    && year.bytes().chain(id.bytes()).all(|b| b.is_ascii_digit())
            })
    })
}

fn kev(data: &Value) -> Result<BTreeSet<&str>> {
    let rows = data["vulnerabilities"]
        .as_array()
        .context("missing KEV catalog")?;
    ensure!(!rows.is_empty(), "empty KEV catalog");
    rows.iter().map(|r| required(r, "cveID")).collect()
}

fn epss(data: &Value) -> Result<BTreeMap<&str, f64>> {
    ensure!(data["status"] == "OK", "invalid FIRST response");
    data["data"]
        .as_array()
        .context("missing EPSS scores")?
        .iter()
        .map(|row| {
            let score = required(row, "epss")?.parse()?;
            ensure!((0.0..=1.0).contains(&score), "invalid probability");
            Ok((required(row, "cve")?, score))
        })
        .collect()
}

pub fn apply(ctx: &Context, report: &mut Report) {
    let ids: Vec<String> = report
        .findings
        .iter()
        .filter_map(cve)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(String::from)
        .collect();
    if ids.is_empty() {
        return;
    }
    let catalog = tool::fetch(
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        ctx.cli.timeout,
    );
    let known = catalog.as_ref().ok().and_then(|v| kev(v).ok());
    if known.is_none() {
        report.fail(
            ctx.scope("kev"),
            catalog
                .as_ref()
                .err()
                .map_or(crate::Reason::ExtractionFailed, crate::Reason::classify),
        );
    }
    let mut scores = BTreeMap::new();
    for batch in ids.chunks(50) {
        let url = format!("https://api.first.org/data/v1/epss?cve={}", batch.join(","));
        let response = tool::fetch(&url, ctx.cli.timeout);
        let Some(rows) = response.as_ref().ok().and_then(|v| epss(v).ok()) else {
            report.fail(
                ctx.scope("epss"),
                response
                    .as_ref()
                    .err()
                    .map_or(crate::Reason::ExtractionFailed, crate::Reason::classify),
            );
            break;
        };
        scores.extend(rows.into_iter().map(|(id, p)| (id.to_owned(), p)));
    }
    for f in &mut report.findings {
        if let Some(id) = cve(f) {
            let score = scores.get(id).copied();
            f.kev = known.as_ref().map(|set| set.contains(id));
            f.epss = score;
        }
    }
}

#[test]
fn joins_by_valid_cve_only() {
    let data = serde_json::from_str(include_str!("../../fixtures/json/kev.json")).unwrap();
    assert!(kev(&data).unwrap().contains("CVE-2026-140097"));
    let data = serde_json::from_str(include_str!("../../fixtures/json/epss.json")).unwrap();
    assert!(epss(&data).unwrap()["CVE-2019-10744"] > 0.0);
    let f = Finding {
        ids: vec!["CVE-2019-1234&private=value".into()],
        ..Default::default()
    };
    assert_eq!(cve(&f), None);
}
