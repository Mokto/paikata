use crate::{Analysis, Context, Finding, Severity, report::required, tool};
use anyhow::{Context as _, Result, ensure};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    path::Path,
    time::{Duration, Instant},
};

pub struct Sast;

impl Analysis for Sast {
    fn name(&self) -> &'static str {
        "static analysis"
    }
    fn prefixes(&self) -> &'static [&'static str] {
        &["sast"]
    }
    fn run(&self, ctx: &Context, findings: &mut Vec<Finding>) -> Result<()> {
        let rules = tempfile::Builder::new().suffix(".yaml").tempfile()?;
        std::fs::write(rules.path(), include_bytes!("../rules.yaml"))?;
        let mut data = scan(rules.path(), Path::new(&ctx.input), ctx.cli.timeout)?;
        let status = data.get_mut("errors").map(Value::take).unwrap_or_default();
        let mut recovered = BTreeSet::new();
        if let Some(errors) = status.as_array().filter(|errors| !errors.is_empty()) {
            let deadline = Instant::now() + Duration::from_secs(ctx.cli.timeout.min(600));
            let paths: BTreeSet<_> = errors.iter().filter_map(partial_ts).collect();
            for path in paths.into_iter().take(8) {
                if let Ok(matches) = retry(ctx, rules.path(), path, deadline) {
                    let rows = data["results"].as_array_mut().context("missing matches")?;
                    let previous: BTreeSet<_> = rows
                        .iter()
                        .filter(|r| r["path"] == path)
                        .map(location)
                        .collect();
                    let extra: Vec<_> = matches
                        .into_iter()
                        .filter(|r| !previous.contains(&location(r)))
                        .collect();
                    rows.extend(extra);
                    recovered.insert(path);
                }
            }
        }
        let complete = status.as_array().is_some_and(|errors| {
            errors
                .iter()
                .all(|e| partial_ts(e).is_some_and(|p| recovered.contains(p)))
        });
        findings.extend(parse(ctx, &data)?);
        ensure!(complete, crate::Reason::ExtractionFailed);
        Ok(())
    }
}

fn partial_ts(error: &Value) -> Option<&str> {
    let path = error["path"].as_str()?;
    (error["type"][0] == "PartialParsing" && path.ends_with(".ts")).then_some(path)
}

fn location(row: &Value) -> (Option<&str>, Option<u64>) {
    (row["check_id"].as_str(), row["start"]["offset"].as_u64())
}

fn retry(ctx: &Context, rules: &Path, path: &str, deadline: Instant) -> Result<Vec<Value>> {
    let source = Path::new(path);
    ensure!(source.starts_with(&ctx.input) && source.canonicalize()? == source);
    let bytes = crate::evidence(source, 1024 * 1024)?;
    let (fixed, _) = crate::reachability::overloads(std::str::from_utf8(&bytes)?, deadline)?;
    let copy = tempfile::Builder::new()
        .prefix("overloads")
        .suffix(".ts")
        .tempfile()?;
    std::fs::write(copy.path(), fixed)?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    ensure!(!remaining.is_zero());
    let mut report = scan(rules, copy.path(), remaining.as_secs().max(1))?;
    let name = copy.path().to_str().context("invalid temporary path")?;
    ensure!(
        report["errors"].as_array().is_some_and(Vec::is_empty)
            && report["paths"]["scanned"]
                .as_array()
                .is_some_and(|files| files.iter().any(|f| f == name))
    );
    parse(ctx, &report)?;
    let rows = report["results"]
        .as_array_mut()
        .context("missing retry results")?;
    for row in rows.iter_mut() {
        ensure!(row["path"] == name);
        row["path"] = path.into();
    }
    Ok(std::mem::take(rows))
}

fn scan(rules: &Path, input: &Path, timeout: u64) -> Result<Value> {
    let mut cmd = tool::binary("opengrep");
    cmd.env("OPENGREP_SEND_METRICS", "off")
        .env("SEMGREP_SEND_METRICS", "off")
        .args(["scan", "--config"])
        .arg(rules)
        .arg("--jobs")
        .arg(tool::parallelism().min(16).to_string())
        .args([
            "--no-rewrite-rule-ids",
            "--disable-nosem",
            "--no-git-ignore",
            "--quiet",
            "--json",
        ])
        .arg(input);
    tool::json(&mut cmd, timeout, &[0])
}

fn parse(ctx: &Context, v: &Value) -> Result<Vec<Finding>> {
    let mut ordinals = std::collections::BTreeMap::new();
    v["results"]
        .as_array()
        .context("missing matches")?
        .iter()
        .map(|m| {
            let id = required(m, "check_id")?;
            let file = required(m, "path")?;
            let extra = &m["extra"];
            let ordinal = ordinals.entry((file, id)).or_insert(0);
            *ordinal += 1;
            Ok(Finding {
                scope: ctx.scope("sast"),
                tool: "opengrep".into(),
                rule_id: id.into(),
                title: id.replace('-', " "),
                detail: required(extra, "message")?.into(),
                severity: Severity::parse(&extra["severity"]),
                file: ctx.file(file),
                line: m["start"]["line"].as_u64(),
                ..Default::default()
            }
            .identify(&ordinal.to_string()))
        })
        .collect()
}

#[test]
fn detects_both_interpolation_contexts() {
    let v = serde_json::from_str(include_str!("../fixtures/json/sast.json")).unwrap();
    let f = parse(&crate::fixture(), &v).unwrap();
    assert_eq!(f.len(), 2);
    assert_eq!(f[0].severity, Severity::High);
    assert_ne!(f[0].fingerprint, f[1].fingerprint);
}
