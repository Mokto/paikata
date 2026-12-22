//! TLS as ZAP's `SslConnectionSocketFactory` sets it up for every initiator but
//! CHECK_FOR_UPDATES (network add-on 0.33.0, Apache-2.0): `LaxTrustManager` (any chain), a
//! hostname verifier accepting all names, TLSv1.2 and TLSv1.3 (`ConnectionOptions` default), no
//! ALPN (`HttpVersionPolicy.FORCE_HTTP_1`), the handshake bounded by the connection timeout. JSSE
//! sends SNI only for a host name holding a dot that is not an IP literal.

use super::Error;
use super::wire::Stream;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

/// One DER TLV: (tag, contents, rest).
fn tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, input) = input.split_first()?;
    let (&first, mut input) = input.split_first()?;
    let len = if first < 0x80 {
        usize::from(first)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || input.len() < count {
            return None;
        }
        let (bytes, rest) = input.split_at(count);
        input = rest;
        bytes.iter().fold(0, |len, &b| (len << 8) | usize::from(b))
    };
    (input.len() >= len).then(|| (tag, &input[..len], &input[len..]))
}

/// The subjectPublicKeyInfo algorithm identifier contents and key bits of an X.509 certificate
/// of any version (webpki, which rustls uses, rejects v1 certificates that JSSE accepts).
fn public_key(cert: &[u8]) -> Option<(&[u8], &[u8])> {
    let (_, cert, _) = tlv(cert)?;
    let (_, mut tbs, _) = tlv(cert)?;
    if tbs.first() == Some(&0xa0) {
        tbs = tlv(tbs)?.2;
    }
    for _ in 0..5 {
        tbs = tlv(tbs)?.2;
    }
    let (_, spki, _) = tlv(tbs)?;
    let (_, algorithm, rest) = tlv(spki)?;
    let (tag, bits, _) = tlv(rest)?;
    match bits.split_first() {
        Some((0, key)) if tag == 0x03 => Some((algorithm, key)),
        _ => None,
    }
}

/// `LaxTrustManager`: every chain is trusted, but the handshake signature is still checked
/// against the presented certificate's key, as JSSE does.
#[derive(Debug)]
struct Lax(Arc<CryptoProvider>);

impl Lax {
    fn verify(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let (algorithm, key) = public_key(cert).ok_or(rustls::Error::InvalidCertificate(
            rustls::CertificateError::BadEncoding,
        ))?;
        let algorithms = &self.0.signature_verification_algorithms;
        let candidates = algorithms
            .mapping
            .iter()
            .filter(|(scheme, _)| *scheme == dss.scheme)
            .flat_map(|(_, candidates)| candidates.iter())
            .filter(|candidate| candidate.public_key_alg_id().as_ref() == algorithm);
        for candidate in candidates {
            if candidate
                .verify_signature(key, message, dss.signature())
                .is_ok()
            {
                return Ok(HandshakeSignatureValid::assertion());
            }
        }
        Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::BadSignature,
        ))
    }
}

impl ServerCertVerifier for Lax {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verify(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verify(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

// ponytail: rustls offers only AEAD suites with (EC)DHE; JSSE enables every supported suite
// (`setEnabledCipherSuites(getSupportedCipherSuites())`), so a server accepting only RSA key
// exchange or CBC suites fails here and not in ZAP. Its ClientHello also differs from JSSE's.
fn config(sni: bool) -> Arc<ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .expect("TLS 1.2 and 1.3 are supported by aws-lc-rs")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Lax(provider)))
        .with_no_client_auth();
    config.alpn_protocols.clear();
    config.enable_sni = sni;
    Arc::new(config)
}

static WITH_SNI: LazyLock<Arc<ClientConfig>> = LazyLock::new(|| config(true));
static WITHOUT_SNI: LazyLock<Arc<ClientConfig>> = LazyLock::new(|| config(false));

/// JSSE's `Utilities.rawToSNIHostName`: a dotted name that is not an IP literal, without a
/// trailing dot.
fn sni_name(host: &str) -> Option<ServerName<'static>> {
    let host = host.strip_suffix('.').unwrap_or(host);
    if !host.contains('.') || host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    ServerName::try_from(host.to_string()).ok()
}

/// A TLS stream whose peer may close without `close_notify`, which JSSE reads as end of stream.
struct Tls(StreamOwned<ClientConnection, TcpStream>);

impl Read for Tls {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.0.read(buf) {
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(0),
            result => result,
        }
    }
}

impl Write for Tls {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl Stream for Tls {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.0.sock.set_read_timeout(timeout)
    }
}

/// `SSLConnectionSocketFactory.createLayeredSocket` with the lax factory: handshakes over `tcp`.
pub(super) fn connect(
    mut tcp: TcpStream,
    host: &str,
    timeout: Duration,
) -> Result<Box<dyn Stream>, Error> {
    let (config, name) = match sni_name(host) {
        Some(name) => (WITH_SNI.clone(), name),
        // The verifier ignores the name; without SNI none is sent.
        None => (
            WITHOUT_SNI.clone(),
            ServerName::try_from("paikata.invalid").expect("DNS name"),
        ),
    };
    let handshake_failed =
        |e: rustls::Error| Error::io_class("javax.net.ssl.SSLHandshakeException", &e.to_string());
    let mut conn = ClientConnection::new(config, name).map_err(handshake_failed)?;
    let bound = (!timeout.is_zero()).then_some(timeout);
    tcp.set_read_timeout(bound).map_err(Error::io)?;
    tcp.set_write_timeout(bound).map_err(Error::io)?;
    while conn.is_handshaking() {
        conn.complete_io(&mut tcp).map_err(|e| {
            match e
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<rustls::Error>())
            {
                Some(tls) => handshake_failed(tls.clone()),
                None if e.kind() == io::ErrorKind::UnexpectedEof => Error::io_class(
                    "javax.net.ssl.SSLHandshakeException",
                    "Remote host terminated the handshake",
                ),
                None => Error::io(e),
            }
        })?;
    }
    tcp.set_write_timeout(None).map_err(Error::io)?;
    Ok(Box::new(Tls(StreamOwned::new(conn, tcp))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sends_sni_like_jsse() {
        assert!(sni_name("example.com").is_some());
        assert!(sni_name("example.com.").is_some());
        assert!(sni_name("localhost").is_none());
        assert!(sni_name("127.0.0.1").is_none());
        assert!(sni_name("::1").is_none());
    }
}
