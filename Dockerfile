FROM ghcr.io/aquasecurity/trivy:0.74.0@sha256:62b1e65e8869bc4b4c6aa4fa2b21595256c7c2f6018a9d9ad61caf87187c1969 AS trivy
FROM ghcr.io/gitleaks/gitleaks:v8.28.0@sha256:cdbb7c955abce02001a9f6c9f602fb195b7fadc1e812065883f695d1eeaba854 AS gitleaks
FROM ghcr.io/google/osv-scanner:v2.6.0@sha256:afd838850ac1a0fcc15ff4a041dc9ba11123c3f0d2666217a5f0fcf9222b55fa AS osv
FROM ghcr.io/zaproxy/zaproxy:2.17.0@sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af AS zap

FROM zap AS opengrep
ARG TARGETARCH
RUN case "$TARGETARCH" in \
      amd64) arch=x86; sha=d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974 ;; \
      arm64) arch=aarch64; sha=3abfc87d66f208efd143a1b408d489af934cea7d9968ab1f37dca001f9886092 ;; \
      *) exit 1 ;; \
    esac && \
    curl -fsSL --retry 3 "https://github.com/opengrep/opengrep/releases/download/v2.1.0/opengrep_linux_$arch" -o /tmp/opengrep && \
    echo "$sha  /tmp/opengrep" | sha256sum -c - && chmod 755 /tmp/opengrep

FROM rust:1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock rules.yaml gitleaks.toml ./
COPY src ./src
RUN --mount=type=cache,target=/usr/local/cargo/registry --mount=type=cache,target=/build/target \
    cargo build --locked --release && cp target/release/wip-sec /wip-sec

FROM zap
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/
COPY --from=gitleaks /usr/bin/gitleaks /usr/local/bin/
COPY --from=osv /osv-scanner /usr/local/bin/
COPY --from=opengrep /tmp/opengrep /usr/local/bin/
COPY --from=build /wip-sec /usr/local/bin/
WORKDIR /home/zap
ENTRYPOINT ["/usr/local/bin/wip-sec"]
