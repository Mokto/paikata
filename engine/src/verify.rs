use crate::{Analysis, Context, Finding, Severity, evidence, regular_file, tool};
use anyhow::{Context as _, Result, ensure};
use aws_lc_sys as lc;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    ffi::CStr,
    io::{self, Read, Write},
    path::PathBuf,
    process::Stdio,
    ptr::null_mut,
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

struct Owned<T>(*mut T, unsafe extern "C" fn(*mut T));

impl<T> Owned<T> {
    fn new(ptr: *mut T, free: unsafe extern "C" fn(*mut T)) -> Option<Self> {
        (!ptr.is_null()).then_some(Self(ptr, free))
    }
}

impl<T> Drop for Owned<T> {
    fn drop(&mut self) {
        unsafe { (self.1)(self.0) }
    }
}

unsafe extern "C" fn free<T>(ptr: *mut T) {
    unsafe { lc::OPENSSL_free(ptr.cast()) }
}

/// Decodes the only PEM block of a public key file.
fn pem_key(pem: &[u8]) -> Option<Vec<u8>> {
    unsafe extern "C" fn free_bio(bio: *mut lc::BIO) {
        unsafe { lc::BIO_free(bio) };
    }
    let (mut name, mut header, mut data, mut len) = (null_mut(), null_mut(), null_mut(), 0);
    unsafe {
        let bio = lc::BIO_new_mem_buf(pem.as_ptr().cast(), pem.len().try_into().ok()?);
        let bio = Owned::new(bio, free_bio)?;
        if lc::PEM_read_bio(bio.0, &mut name, &mut header, &mut data, &mut len) != 1 {
            return None;
        }
        let name = Owned::new(name, free)?;
        let header = Owned::new(header, free)?;
        let data = Owned::new(data, free)?;
        let label = CStr::from_ptr(name.0).to_bytes();
        (matches!(label, b"PUBLIC KEY" | b"RSA PUBLIC KEY") && *header.0 == 0)
            .then(|| std::slice::from_raw_parts(data.0, len as usize).to_vec())
    }
}

/// Reads one PEM or DER public key, as SubjectPublicKeyInfo or PKCS#1.
fn public_key(key: &[u8]) -> Option<Owned<lc::EVP_PKEY>> {
    let key = key.strip_prefix(b"\xef\xbb\xbf").unwrap_or(key);
    let der = match memchr::memmem::find_iter(key, b"-----BEGIN ").count() {
        0 => key.to_vec(),
        1 => pem_key(key)?,
        _ => return None,
    };
    let len = der.len().try_into().ok()?;
    unsafe {
        let key = lc::d2i_PUBKEY(null_mut(), &mut der.as_ptr(), len);
        if let Some(key) = Owned::new(key, lc::EVP_PKEY_free) {
            return Some(key);
        }
        let rsa = lc::d2i_RSAPublicKey(null_mut(), &mut der.as_ptr(), len);
        let rsa = Owned::new(rsa, lc::RSA_free)?;
        let key = Owned::new(lc::EVP_PKEY_new(), lc::EVP_PKEY_free)?;
        (lc::EVP_PKEY_set1_RSA(key.0, rsa.0) == 1).then_some(key)
    }
}

/// Whether a SHA-256 signature matches, or `None` if the key or signature can't be read.
fn verify_native(data: &[u8], key: &[u8], signature: &[u8]) -> Option<bool> {
    let key = public_key(key)?;
    let (sig, sig_len) = (signature.as_ptr(), signature.len());
    unsafe {
        // DSA signatures have the same encoding as ECDSA's.
        if matches!(lc::EVP_PKEY_id(key.0), lc::EVP_PKEY_EC | lc::EVP_PKEY_DSA) {
            Owned::new(lc::ECDSA_SIG_from_bytes(sig, sig_len), lc::ECDSA_SIG_free)?;
        }
        let ctx = Owned::new(lc::EVP_MD_CTX_new(), lc::EVP_MD_CTX_free)?;
        let sha256 = lc::EVP_sha256();
        (lc::EVP_DigestVerifyInit(ctx.0, null_mut(), sha256, null_mut(), key.0) == 1)
            .then(|| lc::EVP_DigestVerify(ctx.0, sig, sig_len, data.as_ptr(), data.len()) == 1)
    }
}

fn verify_signature(data: &[u8], pem: &[u8], signature: &[u8], timeout: u64) -> Result<bool> {
    if std::env::var_os("OPENSSL_BIN").is_none() {
        ensure!(!signature.is_empty(), "verification unavailable");
        return verify_native(data, pem, signature).context("verification unavailable");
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
