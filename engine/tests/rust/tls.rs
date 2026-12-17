async fn configure(b: Builder) {
    let b = b
        .danger_accept_invalid_certs(true)
        .danger_accept_invalid_hostnames(true);
    b.danger_accept_invalid_certs(false);
    b.danger_accept_invalid_hostnames(false);
    (b).danger_accept_invalid_certs(/* enabled */ true);
    let _π = build().await?.danger_accept_invalid_hostnames(true,);
}
