use crate::{Analysis, Context, Finding, Reason, Severity, tool};
use anyhow::{Context as _, Result, ensure};
use serde::{Deserialize, Deserializer, de};
use serde_json::{json, value::RawValue};
use std::{fs, path::Path};

// ponytail: unused until the Rust scanner replaces ZAP; drop these allows at the switch-over.
#[allow(dead_code)]
mod client;
#[allow(dead_code)]
mod jericho;
#[allow(dead_code)]
mod message;
#[allow(dead_code)]
mod pscan;
#[allow(dead_code)]
mod rules;
#[allow(dead_code)]
mod spider;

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

pub struct Passive<'a>(pub Option<&'a Path>);
impl Analysis for Passive<'_> {
    fn name(&self) -> &'static str {
        "passive web baseline"
    }
    fn prefixes(&self) -> &'static [&'static str] {
        &["web"]
    }
    fn run(&self, ctx: &Context, findings: &mut Vec<Finding>) -> Result<()> {
        if let Some(path) = self.0 {
            return parse(ctx, &crate::evidence(path, 16 << 20)?, findings);
        }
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
        parse(ctx, &fs::read(root.join("report.json"))?, findings)
    }
}

struct Report<'a>(&'a str);

impl<'de> de::Visitor<'de> for Report<'_> {
    type Value = &'de RawValue;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a ZAP report")
    }

    fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut alerts = None;
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "site" if alerts.is_some() => return Err(de::Error::duplicate_field("site")),
                "site" => alerts = Some(map.next_value_seed(Sites(self.0))?),
                _ => {
                    map.next_value::<de::IgnoredAny>()?;
                }
            }
        }
        alerts.ok_or_else(|| de::Error::missing_field("site"))
    }

    fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        seq.next_element_seed(Sites(self.0))?
            .ok_or_else(|| de::Error::missing_field("site"))
    }
}

struct Sites<'a>(&'a str);

impl<'de> de::DeserializeSeed<'de> for Sites<'_> {
    type Value = &'de RawValue;

    fn deserialize<D: Deserializer<'de>>(self, input: D) -> Result<Self::Value, D::Error> {
        input.deserialize_seq(self)
    }
}

impl<'de> de::Visitor<'de> for Sites<'_> {
    type Value = &'de RawValue;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("an array of ZAP sites")
    }

    fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        #[derive(Deserialize)]
        struct Site<'a> {
            #[serde(borrow, rename = "@name")]
            name: std::borrow::Cow<'a, str>,
            #[serde(borrow)]
            alerts: Option<&'a RawValue>,
        }

        let mut selected = None;
        while let Some(site) = seq.next_element::<Site>()? {
            if site.name != self.0 {
                continue;
            }
            if selected.is_some() {
                return Err(de::Error::custom("ambiguous ZAP site"));
            }
            selected = Some(
                site.alerts
                    .ok_or_else(|| de::Error::missing_field("alerts"))?,
            );
        }
        selected.ok_or_else(|| de::Error::custom("missing ZAP site"))
    }
}

struct Alerts;

impl<'de> de::Visitor<'de> for Alerts {
    type Value = Option<Vec<&'de RawValue>>;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("an array of ZAP alerts")
    }

    fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut rows = Vec::new();
        while let Some(row) = seq.next_element()? {
            if rows.len() == 4096 {
                while seq.next_element::<de::IgnoredAny>()?.is_some() {}
                return Ok(None);
            }
            rows.push(row);
        }
        Ok(Some(rows))
    }
}

#[derive(Deserialize)]
struct Alert {
    #[serde(rename = "alertRef")]
    id: String,
    alert: String,
    riskcode: String,
}

fn parse(ctx: &Context, bytes: &[u8], findings: &mut Vec<Finding>) -> Result<()> {
    let mut input = serde_json::Deserializer::from_slice(bytes);
    let alerts = input.deserialize_struct("Report", &["site"], Report(&ctx.input))?;
    input.end()?;
    let alerts = serde_json::Deserializer::from_str(alerts.get())
        .deserialize_seq(Alerts)?
        .ok_or(Reason::ResourceLimit)?;
    let mut complete = true;
    for raw in alerts {
        let Ok(row) = serde_json::from_str::<Alert>(raw.get()) else {
            complete = false;
            continue;
        };
        let id = row.id;
        if id.len() > 64
            || !id
                .split('-')
                .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
            || row.alert.trim().is_empty()
            || row.alert.len() > 512
            || row.alert.contains(char::is_control)
        {
            complete = false;
            continue;
        }
        let severity = match row.riskcode.as_str() {
            "3" => Severity::High,
            "2" => Severity::Medium,
            "1" => Severity::Low,
            "0" => Severity::Unknown,
            _ => {
                complete = false;
                continue;
            }
        };
        findings.push(
            Finding {
                scope: ctx.scope("web"),
                tool: "zap".into(),
                severity,
                detail: format!("https://www.zaproxy.org/docs/alerts/{id}/"),
                rule_id: id,
                title: row.alert,
                ..Default::default()
            }
            .identify(""),
        );
    }
    ensure!(complete, Reason::ExtractionFailed);
    Ok(())
}

#[test]
fn validate_the_whole_report_before_emitting_alerts() {
    let mut ctx = crate::fixture();
    ctx.input = "https://example.org".into();
    let site = r#"{"@name":"https://example\u002eorg","alerts":[{"alertRef":"1","alert":"test","riskcode":"1"}]}"#;
    let other = r#"{"@name":"other"},"#.repeat(10_000);
    let mut findings = Vec::new();
    let valid = format!(r#"{{"site":[{other}{site}],"extra":true}}"#);
    parse(&ctx, valid.as_bytes(), &mut findings).unwrap();
    assert_eq!(findings.len(), 1);
    findings.clear();
    for invalid in [
        format!(r#"{{"site":[{site},{other}{site}]}}"#),
        format!(r#"{{"site":[{site},{{}}]}}"#),
        format!(r#"{{"site":[{site}],"site":[]}}"#),
        format!("{valid} null"),
    ] {
        let err = parse(&ctx, invalid.as_bytes(), &mut findings).unwrap_err();
        assert!(matches!(Reason::classify(&err), Reason::ExtractionFailed));
        assert!(findings.is_empty());
    }
}

#[test]
fn only_the_selected_site_has_an_alert_budget() {
    let mut ctx = crate::fixture();
    ctx.input = "https://example.org".into();
    let mut report = json!({"site": [
        {"@name": "https://other.invalid", "alerts": vec![0; 4097]},
        {"@name": ctx.input, "alerts": []}
    ]});
    let mut findings = Vec::new();
    parse(&ctx, &serde_json::to_vec(&report).unwrap(), &mut findings).unwrap();
    report["site"][1]["alerts"] = json!(vec![0; 4098]);
    let err = parse(&ctx, &serde_json::to_vec(&report).unwrap(), &mut findings).unwrap_err();
    assert!(matches!(Reason::classify(&err), Reason::ResourceLimit));
    assert!(findings.is_empty());
}

#[test]
fn no_request_data_in_reports() {
    let mut ctx = crate::fixture();
    ctx.input = origin("http://127.0.0.1:8081/").unwrap();
    let mut v: serde_json::Value =
        serde_json::from_str(include_str!("../../../fixtures/json/web.json")).unwrap();
    v["site"][0]["alerts"][0]["instances"] =
        json!([{"uri":"/?token=SENTINEL","evidence":"Cookie: SENTINEL"}]);
    let mut f = Vec::new();
    parse(&ctx, &serde_json::to_vec(&v).unwrap(), &mut f).unwrap();
    assert_eq!(f[0].severity, Severity::Medium);
    assert!(!serde_json::to_string(&f).unwrap().contains("SENTINEL"));
    assert_eq!(
        origin("https://EXAMPLE.com:443/").unwrap(),
        "https://example.com"
    );
    assert!(origin("https://user:pass@example.com/").is_err());
    assert!(origin("https://example.com/?token=x").is_err());
    assert!(parse(&ctx, br#"{"site":[]}"#, &mut f).is_err());
}
