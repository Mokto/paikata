use crate::{Analysis, Context, Finding, Severity, evidence, regular_file, tool};
use anyhow::{Result, ensure};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    io::{self, Read, Write},
    path::PathBuf,
    process::Stdio,
};

#[derive(clap::Args)]
pub struct Verify {
    /// Local artifact whose bytes must match a signed subject.
    pub artifact: PathBuf,
    /// Original in-toto Statement v1 JSON, not a DSSE envelope.
    #[arg(long)]
    statement: PathBuf,
    /// Detached binary OpenSSL SHA-256 signature over the exact statement bytes.
    #[arg(long)]
    signature: PathBuf,
    /// Trusted PEM public key supplied independently of the artifact.
    #[arg(long)]
    key: PathBuf,
    /// Exact expected SLSA builder ID.
    #[arg(long)]
    builder: String,
}

#[derive(Deserialize)]
struct Statement {
    #[serde(rename = "_type")]
    kind: String,
    #[serde(rename = "predicateType")]
    predicate_type: String,
    subject: Vec<Subject>,
    predicate: Predicate,
}
#[derive(Deserialize)]
struct Subject {
    digest: SubjectDigest,
}
#[derive(Deserialize)]
struct SubjectDigest {
    sha256: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Predicate {
    run_details: RunDetails,
    build_definition: BuildDefinition,
}
#[derive(Deserialize)]
struct RunDetails {
    builder: Builder,
}
#[derive(Deserialize)]
struct Builder {
    id: String,
}
#[derive(Deserialize)]
struct BuildDefinition {
    #[serde(rename = "buildType")]
    build_type: String,
}

impl Analysis for Verify {
    fn name(&self) -> &'static str {
        "signed provenance"
    }
    fn prefixes(&self) -> &'static [&'static str] {
        &["provenance"]
    }
    fn run(&self, ctx: &Context, findings: &mut Vec<Finding>) -> Result<()> {
        let mut reject = |rule: &str, detail: &str| {
            findings.push(
                Finding {
                    scope: ctx.scope("provenance"),
                    tool: "paikata".into(),
                    severity: Severity::High,
                    title: rule.replace('-', " "),
                    rule_id: rule.into(),
                    detail: detail.into(),
                    ..Default::default()
                }
                .identify(""),
            );
        };
        let data = evidence(&self.statement, 4 * 1024 * 1024)?;
        let mut key = tempfile::NamedTempFile::new()?;
        key.write_all(&evidence(&self.key, 64 * 1024)?)?;
        let mut sig = tempfile::NamedTempFile::new()?;
        sig.write_all(&evidence(&self.signature, 64 * 1024)?)?;
        let mut input = tempfile::tempfile()?;
        input.write_all(&data)?;
        io::Seek::rewind(&mut input)?;
        let (output, code) = tool::run_status(
            tool::binary("openssl")
                .args(["dgst", "-sha256", "-verify"])
                .arg(key.path())
                .arg("-signature")
                .arg(sig.path())
                .stdin(Stdio::from(input)),
            ctx.cli.timeout,
            &[0, 1],
        )?;
        let mut message = String::new();
        output.take(128).read_to_string(&mut message)?;
        if code != 0 {
            ensure!(
                message.trim().eq_ignore_ascii_case("Verification failure"),
                "verification unavailable"
            );
            reject(
                "provenance-signature",
                "Reject this statement and obtain a fresh signature from the trusted publisher.",
            );
            return Ok(());
        }
        ensure!(
            message.trim() == "Verified OK",
            "unexpected verification response"
        );
        let s: Statement = serde_json::from_slice(&data)?;
        ensure!(
            s.kind == "https://in-toto.io/Statement/v1"
                && s.predicate_type == "https://slsa.dev/provenance/v1"
                && !s.subject.is_empty()
                && s.subject.iter().all(|e| e.digest.sha256.len() == 64
                    && e.digest.sha256.bytes().all(|b| b.is_ascii_hexdigit()))
                && !s.predicate.build_definition.build_type.trim().is_empty()
                && !s.predicate.run_details.builder.id.trim().is_empty()
                && !self.builder.trim().is_empty(),
            "invalid statement"
        );
        if s.predicate.run_details.builder.id != self.builder {
            reject(
                "provenance-builder",
                "Require a statement from the expected builder before accepting this artifact.",
            );
        }
        let mut hash = Sha256::new();
        io::copy(&mut regular_file(&self.artifact)?, &mut hash)?;
        let actual = format!("{:x}", hash.finalize());
        if !s
            .subject
            .iter()
            .any(|e| e.digest.sha256.eq_ignore_ascii_case(&actual))
        {
            reject(
                "provenance-digest",
                "Reject these bytes. Obtain the artifact matching a signed SHA-256 subject.",
            );
        }
        Ok(())
    }
}
