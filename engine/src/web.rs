use crate::{Analysis, Context, Finding, Severity, report::required, tool};
use anyhow::{Context as _, Result, ensure};
use serde_json::{Value, json};
use std::fs;

pub fn origin(url: &str) -> Result<String> {
    let (scheme, authority) = url
        .trim_end_matches('/')
        .split_once("://")
        .context("expected HTTP(S) origin")?;
    ensure!(matches!(scheme, "http" | "https"), "expected HTTP(S)");
    let host = if let Some((host, port)) = authority.split_once(':') {
        ensure!(port.parse::<u16>().is_ok_and(|p| p != 0), "invalid port");
        host
    } else {
        authority
    };
    ensure!(
        host.split('.').all(|label| !label.is_empty()
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')),
        "use a bare host without credentials, paths or query strings"
    );
    let authority = match (scheme, authority.rsplit_once(':')) {
        ("http", Some((host, "80"))) | ("https", Some((host, "443"))) => host,
        _ => authority,
    };
    Ok(format!("{scheme}://{}", authority.to_ascii_lowercase()))
}

pub struct Passive;
impl Analysis for Passive {
    fn name(&self) -> &'static str {
        "passive web baseline"
    }
    fn prefixes(&self) -> &'static [&'static str] {
        &["web"]
    }
    fn run(&self, ctx: &Context, findings: &mut Vec<Finding>) -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let plan = json!({
            "env":{"contexts":[{"name":"site","urls":[format!("{}/",ctx.input)]}],
                "parameters":{"failOnError":true,"failOnWarning":false}},
            "jobs":[
                {"type":"passiveScan-config","parameters":{"scanOnlyInScope":true}},
                {"type":"spider","parameters":{"context":"site","maxDuration":1,"maxDepth":3,
                    "maxChildren":15,"threadCount":1,"processForm":false,"postForm":false}},
                {"type":"passiveScan-wait","parameters":{"maxDuration":2}},
                {"type":"report","parameters":{"template":"traditional-json","reportDir":root,
                    "reportFile":"report.json","displayReport":false}}
            ]
        });
        let file = root.join("plan.yaml");
        fs::write(&file, serde_json::to_vec(&plan)?)?;
        let mut cmd = tool::binary("zap.sh");
        cmd.current_dir(root)
            .args([
                "-cmd",
                "-silent",
                "-notel",
                "-config",
                "callhome.tel.enabled=false",
                // ZAP 2.17 drops passive alerts nondeterministically with concurrent scan threads.
                "-config",
                "pscans.threads=1",
                "-dir",
            ])
            .arg(root.join("home"))
            .arg("-autorun")
            .arg(file);
        tool::run(&mut cmd, ctx.cli.timeout, &[0])?;
        findings.extend(parse(
            ctx,
            &serde_json::from_slice(&fs::read(root.join("report.json"))?)?,
        )?);
        Ok(())
    }
}

fn parse(ctx: &Context, v: &Value) -> Result<Vec<Finding>> {
    let site = v["site"]
        .as_array()
        .context("missing sites")?
        .iter()
        .find(|s| s["@name"] == ctx.input)
        .context("site not reached")?;
    site["alerts"]
        .as_array()
        .context("missing alerts")?
        .iter()
        .map(|alert| {
            let id = required(alert, "alertRef")?;
            ensure!(
                id.bytes().all(|b| b.is_ascii_digit() || b == b'-'),
                "unknown rule"
            );
            let severity = match required(alert, "riskcode")? {
                "3" => Severity::High,
                "2" => Severity::Medium,
                "1" => Severity::Low,
                _ => Severity::Unknown,
            };
            Ok(Finding {
                scope: ctx.scope("web"),
                tool: "zap".into(),
                severity,
                rule_id: id.into(),
                title: required(alert, "alert")?.into(),
                detail: format!("https://www.zaproxy.org/docs/alerts/{id}/"),
                ..Default::default()
            }
            .identify(""))
        })
        .collect()
}

#[test]
fn no_request_data_in_reports() {
    let mut ctx = crate::fixture();
    ctx.input = origin("http://127.0.0.1:8081/").unwrap();
    let mut v: Value = serde_json::from_str(include_str!("../../fixtures/json/web.json")).unwrap();
    v["site"][0]["alerts"][0]["instances"] =
        json!([{"uri":"/?token=SENTINEL","evidence":"Cookie: SENTINEL"}]);
    let f = parse(&ctx, &v).unwrap();
    assert_eq!(f[0].severity, Severity::Medium);
    assert!(!serde_json::to_string(&f).unwrap().contains("SENTINEL"));
    assert_eq!(
        origin("https://EXAMPLE.com:443/").unwrap(),
        "https://example.com"
    );
    assert!(origin("https://user:pass@example.com/").is_err());
    assert!(origin("https://example.com/?token=x").is_err());
    assert!(parse(&ctx, &json!({"site":[]})).is_err());
}
