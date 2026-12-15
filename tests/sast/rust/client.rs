fn build(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    // ruleid: rust-reqwest-certificates
    let builder = builder.danger_accept_invalid_certs(true);
    // ok: rust-reqwest-certificates
    let builder = builder.danger_accept_invalid_certs(false);
    // ruleid: rust-reqwest-hostnames
    let builder = builder.danger_accept_invalid_hostnames(true);
    // ok: rust-reqwest-hostnames
    builder.danger_accept_invalid_hostnames(false)
}
