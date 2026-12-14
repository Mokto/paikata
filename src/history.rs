use crate::{Analysis, Context, Finding, secrets};
use anyhow::{Result, ensure};
use std::path::Path;

pub struct History;
impl Analysis for History {
    fn name(&self) -> &'static str {
        "git history"
    }
    fn prefixes(&self) -> &'static [&'static str] {
        &["history"]
    }
    fn run(&self, ctx: &Context, findings: &mut Vec<Finding>) -> Result<()> {
        let git = Path::new(&ctx.input).join(".git");
        ensure!(git.exists(), crate::Reason::UnsupportedInput);
        findings.extend(secrets::scan(ctx, "git", "history")?);
        ensure!(
            !git.join("shallow").exists(),
            crate::Reason::UnsupportedInput
        );
        Ok(())
    }
}

#[test]
fn history_is_scoped_separately() {
    let v = serde_json::from_str(include_str!("../fixtures/json/git.json")).unwrap();
    let f = secrets::parse(&crate::fixture(), &v, "history").unwrap();
    assert_eq!(f[0].scope, "history:repo");
    assert_eq!(f[0].line, Some(2));
}
