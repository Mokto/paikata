use crate::{Analysis, Context, Finding, Severity, evidence, regular_file, tool};
use anyhow::{Result, ensure};
use aws_lc_rs::{
    encoding::AsDer,
    rsa::{PublicKey, RsaParameters},
    signature::{RSA_PKCS1_2048_8192_SHA256, VerificationAlgorithm},
};
use base64::{Engine, engine::general_purpose::STANDARD};
#[cfg(not(packaged_evp))]
use paikata_evp::verify as verify_evp;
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

fn rsa_key(pem: &[u8]) -> Option<PublicKey> {
    let mut lines = std::str::from_utf8(pem).ok()?.lines();
    if lines.next()? != "-----BEGIN PUBLIC KEY-----"
        || lines.next_back()? != "-----END PUBLIC KEY-----"
    {
        return None;
    }
    let der = STANDARD.decode(lines.collect::<String>()).ok()?;
    let key = PublicKey::from_der(&der).ok()?;
    // Only take over canonical RSA SPKI, never reinterpret a restricted RSA-PSS key.
    if key.as_der().ok()?.as_ref() != der {
        return None;
    }
    let bits = RsaParameters::public_modulus_len(key.as_ref()).ok()?;
    (2048..=8192).contains(&bits).then_some(key)
}

#[cfg(packaged_evp)]
fn verify_evp(data: &[u8], pem: &[u8], signature: &[u8]) -> Result<bool> {
    use libloading::os::unix::Library;
    type VerifyFn =
        unsafe extern "C" fn(*const u8, usize, *const u8, usize, *const u8, usize) -> i32;

    // The image builds this private ABI and installs it at a fixed, root-owned path.
    let status = unsafe {
        let lib = Library::open(Some("/usr/local/lib/paikata/evp.so"), libc::RTLD_NOW)?;
        let verify = lib.get::<VerifyFn>(b"paikata_evp_verify_v1")?;
        verify(
            data.as_ptr(),
            data.len(),
            pem.as_ptr(),
            pem.len(),
            signature.as_ptr(),
            signature.len(),
        )
    };
    match status {
        1 => Ok(true),
        0 => Ok(false),
        _ => anyhow::bail!("verification unavailable"),
    }
}

fn verify_signature(data: &[u8], pem: &[u8], signature: &[u8], timeout: u64) -> Result<bool> {
    if std::env::var_os("OPENSSL_BIN").is_none() {
        ensure!(!signature.is_empty(), "verification unavailable");
        if let Some(key) = rsa_key(pem) {
            return Ok(RSA_PKCS1_2048_8192_SHA256
                .verify_sig(key.as_ref(), data, signature)
                .is_ok());
        }
        return verify_evp(data, pem, signature);
    }
    let mut key = tempfile::NamedTempFile::new()?;
    key.write_all(pem)?;
    let mut sig = tempfile::NamedTempFile::new()?;
    sig.write_all(signature)?;
    let mut input = tempfile::tempfile()?;
    input.write_all(data)?;
    io::Seek::rewind(&mut input)?;
    let (output, code) = tool::run_status(
        tool::binary("openssl")
            .args(["dgst", "-sha256", "-verify"])
            .arg(key.path())
            .arg("-signature")
            .arg(sig.path())
            .stdin(Stdio::from(input)),
        timeout,
        &[0, 1],
    )?;
    let mut message = String::new();
    output.take(128).read_to_string(&mut message)?;
    match (code, message.trim()) {
        (0, "Verified OK") => Ok(true),
        (1, msg) if msg.eq_ignore_ascii_case("Verification failure") => Ok(false),
        _ => anyhow::bail!("verification unavailable"),
    }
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
        let key = evidence(&self.key, 64 * 1024)?;
        let sig = evidence(&self.signature, 64 * 1024)?;
        if !verify_signature(&data, &key, &sig, ctx.cli.timeout)? {
            reject(
                "provenance-signature",
                "Reject this statement and obtain a fresh signature from the trusted publisher.",
            );
            return Ok(());
        }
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
