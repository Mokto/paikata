use anyhow::Result;
use openssl::{hash::MessageDigest, pkey::PKey, sign::Verifier};

pub fn verify(data: &[u8], pem: &[u8], signature: &[u8]) -> Result<bool> {
    let key = match memchr::memmem::find_iter(pem, b"-----BEGIN ").count() {
        0 => PKey::public_key_from_der(pem)
            .or_else(|_| PKey::from_rsa(openssl::rsa::Rsa::public_key_from_der_pkcs1(pem)?))?,
        1 => PKey::public_key_from_pem_callback(pem, |_| Ok(0))?,
        _ => anyhow::bail!("expected one public key"),
    };
    let mut verifier = Verifier::new(MessageDigest::sha256(), &key)?;
    verifier.update(data)?;
    Ok(verifier.verify(signature)?)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn paikata_evp_verify_v1(
    data: *const u8,
    data_len: usize,
    pem: *const u8,
    pem_len: usize,
    signature: *const u8,
    signature_len: usize,
) -> i32 {
    // The caller borrows each slice for this call; no pointers cross back into the engine.
    let result = unsafe {
        verify(
            std::slice::from_raw_parts(data, data_len),
            std::slice::from_raw_parts(pem, pem_len),
            std::slice::from_raw_parts(signature, signature_len),
        )
    };
    result.map_or(-1, i32::from)
}
