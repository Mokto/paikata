FROM ghcr.io/aquasecurity/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 AS trivy
FROM ghcr.io/zaproxy/zaproxy:2.17.0@sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af AS zap

FROM zap AS opengrep
ARG TARGETARCH
RUN case "$TARGETARCH" in \
      amd64) arch=x86; asset=791960319; sha=d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974 ;; \
      arm64) arch=aarch64; asset=791960327; sha=3abfc87d66f208efd143a1b408d489af934cea7d9968ab1f37dca001f9886092 ;; \
      *) exit 1 ;; \
    esac && \
    (curl --proto '=https' -fsSL --retry 3 --max-time 180 "https://github.com/opengrep/opengrep/releases/download/v2.1.0/opengrep_linux_$arch" -o /tmp/opengrep || \
     curl --proto '=https' -fsSL --retry 3 --max-time 180 -H 'Accept: application/octet-stream' \
        "https://api.github.com/repos/opengrep/opengrep/releases/assets/$asset" -o /tmp/opengrep) && \
    echo "$sha  /tmp/opengrep" | sha256sum -c - && chmod 755 /tmp/opengrep

FROM rust:1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc AS rust

FROM rust AS typescript
WORKDIR /parser
ADD --checksum=sha256:54a55c75eabfabddacb6109f2d134b38cac2e5a9959eae04e5cdd1e89db11eab https://codeload.github.com/opengrep/semgrep-typescript/tar.gz/cfac2d1dcf98346639e91191721f2a9fc25484ec sources/typescript.tar.gz
ADD --checksum=sha256:042eb8996a3b3d8a097534c1cddca2273c80a1e77a8523a9caa6d8aeee306bff https://codeload.github.com/opengrep/semgrep-tsx/tar.gz/a4d56c6ef31d5ee4b96a49dc19ffb03042befe6f sources/tsx.tar.gz
ADD --checksum=sha256:20c17d8b8c48a600800dfd14f95d5cb9ff47066a9641ddeab48dc54aec96e331 https://raw.githubusercontent.com/opengrep/opengrep/v2.1.0/LICENSE sources/LICENSE
ADD --checksum=sha256:5f9cf9fb6acb1972b35ae29119ce563bb60ec097656bc4b69b9bac2d04c7a147 https://raw.githubusercontent.com/tree-sitter/tree-sitter/v0.22.6/LICENSE sources/tree-sitter.LICENSE
COPY typescript/ ./
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    for lang in typescript tsx; do mkdir "$lang" && tar -xzf "sources/$lang.tar.gz" --strip-components=1 -C "$lang" || exit 1; done && \
    chmod 644 sources/* && \
    cargo test --locked --release && cargo build --locked --release

FROM rust AS cpansa
WORKDIR /db
ADD --checksum=sha256:966bec9cff9b2161014a7e845874789966756e62301267a9a3f3750a97019f1b https://cpan.metacpan.org/authors/id/B/BR/BRIANDFOY/CPANSA-DB-20261214.001.tar.gz /cpansa.tar.gz
RUN tar xzf /cpansa.tar.gz --strip-components=1 CPANSA-DB-20261214.001/cpan-security-advisory.json CPANSA-DB-20261214.001/LICENSE

FROM rust AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock rules.yaml gitleaks.toml ./
COPY src ./src
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked --mount=type=cache,target=/build/target \
    touch src/main.rs && cargo build --locked --release && cp target/release/wip-sec /wip-sec

FROM golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34 AS go

FROM go AS gitleaks
# Link libre2.a: the runtime image has no libre2 shared library.
RUN apt-get update && apt-get install -y --no-install-recommends libre2-dev=20220601+dfsg-1+b1 && \
    rm /usr/lib/*/libre2.so
COPY gitleaks.patch /
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go mod download -json github.com/zricethezav/gitleaks/v8@v8.28.0 > /tmp/module && \
    grep -Fq 'h1:XXeibrt4XbdrYm3FnzXR3uUPs9HbgGduroICjBl6PMw=' /tmp/module && \
    cp -R /go/pkg/mod/github.com/zricethezav/gitleaks/v8@v8.28.0 /gitleaks-src && \
    cd /gitleaks-src && git apply --directory=detect /gitleaks.patch && \
    go build -mod=readonly -trimpath -tags gore2regex,re2_cgo \
      -ldflags="-s -w -X github.com/zricethezav/gitleaks/v8/cmd.Version=8.28.0" -o /gitleaks . && \
    cp LICENSE /gitleaks.LICENSE

FROM go AS osv
WORKDIR /build
COPY osv.patch /
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=https://proxy.golang.org
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go mod init paikata.local/osv-build && \
    go mod edit -require=github.com/google/osv-scanner/v2@v2.7.2-0.20261211012235-430e768dd0f0 \
                -require=github.com/google/osv-scalibr@v0.5.5-0.20261210212307-bc4926231716 && \
    go mod download -json github.com/google/osv-scalibr > /tmp/module && \
    grep -Fq 'h1:JvInAGwG9EFXHO5NzWkP49YnYFqkqWIXec9G28VfPKg=' /tmp/module && \
    cp -R "$(go list -m -f '{{.Dir}}' github.com/google/osv-scalibr)" scalibr && \
    git apply --directory=scalibr /osv.patch && \
    go mod edit -replace=github.com/google/osv-scalibr=./scalibr && \
    go build -mod=mod -trimpath -ldflags="-s -w \
      -X github.com/google/osv-scanner/v2/internal/version.OSVVersion=2.7.2-dev.430e768dd0f0 \
      -X github.com/google/osv-scanner/v2/cmd/osv-scanner/internal/cmd.commit=430e768dd0f01b7e6be839b95a4299d7ecd07ebd" \
      -o /osv-scanner github.com/google/osv-scanner/v2/cmd/osv-scanner

FROM go AS warm
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
COPY trivy/main.go trivy/shared.go trivy/pods.go trivy/manifests.go trivy/terraform.go trivy/roots.patch trivy/references.patch trivy/iam.patch trivy/objects.patch /
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go mod download -json github.com/aquasecurity/trivy@v0.77.0 > /tmp/module && \
    grep -Fq 'h1:B3EW+sy125g++U1Qp6L4WUd1Yw4JKMM1KI7hQxH+oIA=' /tmp/module && \
    cd /go/pkg/mod/github.com/aquasecurity/trivy@v0.77.0 && \
    grep -Fq 'github.com/aquasecurity/trivy-checks v1.12.2-0.20261130103318-671ed08f30d4' go.mod && \
    cp -R . /tmp/trivy && cd /tmp/trivy && \
    git apply --directory=pkg/iac/terraform/context /objects.patch && \
    go test -mod=readonly ./pkg/iac/terraform/context && \
    git apply --directory=pkg/iac/scanners/terraform /roots.patch /references.patch /iam.patch && \
    go test -mod=readonly ./pkg/iac/scanners/terraform/parser -run 'ForEach|CountMetaArgument' && \
    parser=pkg/iac/scanners/terraform/parser/parser.go && \
    sed -i '/^func New(moduleFS fs.FS, moduleSource string, opts ...Option) /a\        opts = append(opts, OptionWithDownloads(false), OptionWithSkipCachedModules(true), OptionWithWorkingDirectoryPath("/.paikata"))' "$parser" && \
    grep -Fq 'OptionWithDownloads(false), OptionWithSkipCachedModules(true), OptionWithWorkingDirectoryPath("/.paikata")' "$parser" && \
    go build -mod=readonly -trimpath -ldflags="-s -w -X github.com/aquasecurity/trivy/pkg/version/app.ver=0.77.0" -o /paikata-trivy /main.go /shared.go /manifests.go && \
    /paikata-trivy metadata > /rules.json && \
    go build -mod=readonly -trimpath -ldflags="-s -w" -o /paikata-decode /pods.go /shared.go /terraform.go /manifests.go

FROM osv AS psa
WORKDIR /psa
COPY psa/go.mod psa/go.sum psa/main.go ./
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go build -mod=readonly -trimpath -ldflags="-s -w" -o /paikata-psa .

FROM zap AS headless
WORKDIR /zap
RUN mkdir -p /tmp/zap/plugin && \
    cp -R CHANGELOG.md README db lang lib license xml zap.sh zap-*.jar /tmp/zap/ && \
    cd plugin && printf '%s\n' *.zap | sort -Vr | awk -F- '!seen[$1]++' | xargs cp -t /tmp/zap/plugin/

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS fast
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl git openssl openjdk-17-jre-headless python3-yaml && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd -g 1000 zap && useradd -m -u 1000 -g zap zap
ENV HOME=/home/zap LANG=C.UTF-8 LC_ALL=C.UTF-8 PATH="/zap:${PATH}"
COPY --from=headless /tmp/zap/ /zap/
USER zap
LABEL org.opencontainers.image.source="https://github.com/Mokto/paikata" \
      org.opencontainers.image.licenses="MIT"
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/
COPY --from=gitleaks /gitleaks /usr/local/bin/
COPY --from=gitleaks /gitleaks.LICENSE /usr/share/doc/gitleaks/copyright
COPY --from=gitleaks /usr/share/doc/libre2-dev/copyright /usr/share/doc/libre2/copyright
COPY --from=opengrep /tmp/opengrep /usr/local/bin/
COPY --from=typescript /parser/target/release/paikata-typescript /usr/local/bin/
COPY --from=typescript /parser/sources/ /usr/share/doc/paikata-typescript/
COPY --from=osv /osv-scanner /usr/local/bin/
COPY --from=osv /build/scalibr/LICENSE /usr/share/doc/osv-scalibr/copyright
COPY --from=psa /paikata-psa /usr/local/bin/
COPY --from=warm /paikata-trivy /paikata-decode /usr/local/bin/
COPY --from=cpansa /db/ /usr/share/cpansa/
COPY --from=build /wip-sec /usr/local/bin/
WORKDIR /home/zap
ENTRYPOINT ["/usr/local/bin/wip-sec"]
