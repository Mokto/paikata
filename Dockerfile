FROM ghcr.io/aquasecurity/trivy:0.74.0@sha256:62b1e65e8869bc4b4c6aa4fa2b21595256c7c2f6018a9d9ad61caf87187c1969 AS trivy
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

FROM golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34 AS go

FROM go AS gitleaks
# Link libre2.a: the runtime image has no libre2 shared library.
RUN apt-get update && apt-get install -y --no-install-recommends libre2-dev=20220601+dfsg-1+b1 && \
    rm /usr/lib/*/libre2.so
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go mod download -json github.com/zricethezav/gitleaks/v8@v8.28.0 > /tmp/module && \
    grep -Fq 'h1:XXeibrt4XbdrYm3FnzXR3uUPs9HbgGduroICjBl6PMw=' /tmp/module && \
    cd /go/pkg/mod/github.com/zricethezav/gitleaks/v8@v8.28.0 && \
    go build -mod=readonly -trimpath -tags gore2regex,re2_cgo \
      -ldflags="-s -w -X github.com/zricethezav/gitleaks/v8/cmd.Version=8.28.0" -o /gitleaks . && \
    cp LICENSE /gitleaks.LICENSE

FROM go AS osv
WORKDIR /build
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=https://proxy.golang.org
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go mod init paikata.local/osv-build && \
    go mod edit -require=github.com/google/osv-scanner/v2@v2.7.2-0.20261211012235-430e768dd0f0 \
                -require=github.com/google/osv-scalibr@v0.5.5-0.20261210212307-bc4926231716 && \
    go build -mod=mod -trimpath -ldflags="-s -w \
      -X github.com/google/osv-scanner/v2/internal/version.OSVVersion=2.7.2-dev.430e768dd0f0 \
      -X github.com/google/osv-scanner/v2/cmd/osv-scanner/internal/cmd.commit=430e768dd0f01b7e6be839b95a4299d7ecd07ebd" \
      -o /osv-scanner github.com/google/osv-scanner/v2/cmd/osv-scanner

FROM golang:1.26.10-bookworm@sha256:5de7c99eb78ca5e515a4c340235d0955ec5964a5071c492c15503d7c267da473 AS warm
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOEXPERIMENT=jsonv2
COPY trivy/main.go trivy/pods.go trivy/manifests.go /
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go mod download -json github.com/aquasecurity/trivy@v0.74.0 > /tmp/module && \
    grep -Fq 'h1:B2/h1Aehsq/zykg0jxpWUlOX7e3UXpbxjZZs/0vNlC4=' /tmp/module && \
    cd /go/pkg/mod/github.com/aquasecurity/trivy@v0.74.0 && \
    grep -Fq 'github.com/aquasecurity/trivy-checks v1.12.2-0.20251219190323-79d27547baf5' go.mod && \
    go build -mod=readonly -trimpath -ldflags="-s -w -X github.com/aquasecurity/trivy/pkg/version/app.ver=0.74.0" -o /paikata-trivy /main.go /pods.go /manifests.go

FROM osv AS psa
WORKDIR /psa
COPY psa/go.mod psa/go.sum psa/main.go ./
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go build -mod=readonly -trimpath -ldflags="-s -w" -o /paikata-psa .

FROM zap AS fast
LABEL org.opencontainers.image.source="https://github.com/Mokto/paikata" \
      org.opencontainers.image.licenses="MIT"
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/
COPY --from=gitleaks /gitleaks /usr/local/bin/
COPY --from=gitleaks /gitleaks.LICENSE /usr/share/doc/gitleaks/copyright
COPY --from=gitleaks /usr/share/doc/libre2-dev/copyright /usr/share/doc/libre2/copyright
COPY --from=opengrep /tmp/opengrep /usr/local/bin/
COPY --from=osv /osv-scanner /usr/local/bin/
COPY --from=psa /paikata-psa /usr/local/bin/
COPY --from=warm /paikata-trivy /usr/local/bin/
COPY --from=build /wip-sec /usr/local/bin/
WORKDIR /home/zap
ENTRYPOINT ["/usr/local/bin/wip-sec"]
