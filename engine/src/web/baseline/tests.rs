//! Runs the baseline on every recorded site (tests/web/sites, served like tests/web/server.py)
//! and compares the request log and the rendered findings.json / findings.sarif with what the
//! ZAP 2.17 image produced for the same site (tests/web/expected, recorded by tests/web/record.py).

use crate::web::spider::tests::{ORIGIN, ROOT, Site, first_difference};
use crate::{Analysis, Context, Finding, Report};
use anyhow::Result;
use std::fs;
use std::path::PathBuf;

struct Baseline<'a>(std::cell::RefCell<&'a mut Site>);

impl Analysis for Baseline<'_> {
    fn name(&self) -> &'static str {
        "passive web baseline"
    }
    fn prefixes(&self) -> &'static [&'static str] {
        &["web"]
    }
    fn run(&self, ctx: &Context, findings: &mut Vec<Finding>) -> Result<()> {
        super::run(ctx, *self.0.borrow_mut(), findings)
    }
}

/// `paikata web <origin>` up to `report.write`, as `main` runs it.
fn render(site: &mut Site, out: &std::path::Path) {
    let mut ctx = crate::fixture();
    ctx.input = ORIGIN.into();
    ctx.target = ORIGIN.into();
    let mut report = Report::new();
    crate::check(&Baseline(std::cell::RefCell::new(site)), &ctx, &mut report);
    for finding in &mut report.findings {
        if finding.issue_id.is_empty() {
            finding.issue_id = finding.issue();
        }
        finding.remediate();
    }
    report.write(out).expect("write report");
}

#[test]
fn findings_match_zap() {
    let mut sites: Vec<String> = fs::read_dir(format!("{ROOT}/expected"))
        .expect("expected")
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| PathBuf::from(format!("{ROOT}/expected/{n}/findings.json")).is_file())
        .collect();
    sites.sort();
    let mut failures = Vec::new();
    for name in &sites {
        let mut site = Site {
            dir: PathBuf::from(format!("{ROOT}/sites/{name}")),
            log: Vec::new(),
        };
        let out = tempfile::tempdir().expect("tempdir");
        render(&mut site, out.path());
        let expected = format!("{ROOT}/expected/{name}");
        let mut diffs = Vec::new();
        if let Some(d) = first_difference(
            &PathBuf::from(format!("{expected}/requests.jsonl")),
            &site.log,
        ) {
            diffs.push(format!("requests {d}"));
        }
        for file in ["findings.json", "findings.sarif"] {
            let want = fs::read(format!("{expected}/{file}")).expect("expected file");
            let got = fs::read(out.path().join(file)).expect("rendered file");
            if want != got {
                diffs.push(format!(
                    "{file} differs:\n--- ZAP\n{}\n--- ours\n{}",
                    String::from_utf8_lossy(&want),
                    String::from_utf8_lossy(&got)
                ));
            }
        }
        if diffs.is_empty() {
            println!("{name}: ok");
        } else {
            println!("{name}: {}", diffs.join("\n"));
            failures.push(name.clone());
        }
    }
    println!(
        "{}/{} sites match ZAP",
        sites.len() - failures.len(),
        sites.len()
    );
    assert!(failures.is_empty(), "{failures:?}");
}
