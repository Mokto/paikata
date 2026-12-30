FROM ghcr.io/aquasecurity/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 AS trivy

FROM rust:1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc AS rust

FROM rust AS cpansa
WORKDIR /db
ADD --checksum=sha256:966bec9cff9b2161014a7e845874789966756e62301267a9a3f3750a97019f1b https://cpan.metacpan.org/authors/id/B/BR/BRIANDFOY/CPANSA-DB-20261214.001.tar.gz /cpansa.tar.gz
RUN tar xzf /cpansa.tar.gz --strip-components=1 CPANSA-DB-20261214.001/cpan-security-advisory.json CPANSA-DB-20261214.001/LICENSE

FROM golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34 AS go

# Reference for tests/native-parity.sh; the scanner image doesn't contain it.
FROM go AS opengrep
ARG TARGETARCH
RUN case "$TARGETARCH" in \
      amd64) arch=x86; asset=791960319; sha=d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974 ;; \
      arm64) arch=aarch64; asset=791960327; sha=3abfc87d66f208efd143a1b408d489af934cea7d9968ab1f37dca001f9886092 ;; \
      *) exit 1 ;; \
    esac && \
    (curl --proto '=https' -fsSL --retry 3 --max-time 180 "https://github.com/opengrep/opengrep/releases/download/v2.1.0/opengrep_linux_$arch" -o /tmp/opengrep || \
     curl --proto '=https' -fsSL --retry 3 --max-time 180 -H 'Accept: application/octet-stream' \
        "https://api.github.com/repos/opengrep/opengrep/releases/assets/$asset" -o /tmp/opengrep) && \
    echo "$sha  /tmp/opengrep" | sha256sum -c - && install -m 755 /tmp/opengrep /usr/local/bin/
ENTRYPOINT ["opengrep"]

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS literals
ARG TARGETARCH
RUN case "$TARGETARCH" in \
      amd64) hs=libhyperscan-dev=5.4.0-2 ;; \
      arm64) hs=libvectorscan-dev=5.4.9-1 ;; \
      *) exit 1 ;; \
    esac && apt-get update && apt-get install -y --no-install-recommends python3 "$hs" && \
    cp /usr/lib/*/libhs_runtime.a / && cp "/usr/share/doc/${hs%%=*}/copyright" /hs.copyright
COPY engine/src/scanners/gitleaks/default.json scripts/secret-policy.py /
RUN python3 /secret-policy.py

FROM rust AS deps
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY engine/Cargo.toml ./engine/
RUN mkdir -p src/bin engine/src && echo 'fn main() {}' > src/bin/paikata.rs && touch engine/src/lib.rs && \
    cargo build --locked --release

FROM deps AS build
COPY --from=literals /keywords.hs /libhs_runtime.a ./
COPY rules.yaml gitleaks.toml ./
COPY src ./src
COPY engine ./engine
RUN touch src/bin/paikata.rs engine/src/lib.rs engine/build.rs && cargo build --locked --release && \
    mkdir /out && strip -o /out/paikata target/release/paikata

FROM go AS osv
WORKDIR /build
COPY osv.patch osv-output.patch /
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=https://proxy.golang.org
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go mod init paikata.local/osv-build && \
    go mod edit -require=github.com/google/osv-scanner/v2@v2.7.2-0.20261211012235-430e768dd0f0 \
                -require=github.com/google/osv-scalibr@v0.5.5-0.20261210212307-bc4926231716 && \
    go mod download -json github.com/google/osv-scanner/v2 > /tmp/module && \
    grep -Fq 'h1:bzVXjxiZ1Blt2l60QSMUO2P3m4tyUvfVtvHV2GTyHmQ=' /tmp/module && \
    cp -R "$(go list -m -f '{{.Dir}}' github.com/google/osv-scanner/v2)" scanner && \
    git apply --directory=scanner /osv-output.patch && \
    go mod edit -replace=github.com/google/osv-scanner/v2=./scanner && \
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
COPY trivy/main.go trivy/shared.go trivy/pods.go trivy/manifests.go trivy/terraform.go trivy/roots.patch trivy/references.patch trivy/iam.patch trivy/objects.patch trivy/dnssec.patch trivy/helm.patch trivy/main_test.go /
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go mod download -json github.com/aquasecurity/trivy@v0.77.0 > /tmp/module && \
    grep -Fq 'h1:B3EW+sy125g++U1Qp6L4WUd1Yw4JKMM1KI7hQxH+oIA=' /tmp/module && \
    cd /go/pkg/mod/github.com/aquasecurity/trivy@v0.77.0 && \
    grep -Fq 'github.com/aquasecurity/trivy-checks v1.12.2-0.20261130103318-671ed08f30d4' go.mod && \
    cp -R . /tmp/trivy && cd /tmp/trivy && \
    git apply /helm.patch && \
    git apply --directory=pkg/iac/terraform/context /objects.patch && \
    go test -mod=readonly ./pkg/iac/terraform/context && \
    git apply --directory=pkg/iac/adapters/terraform/google/dns /dnssec.patch && \
    go test -mod=readonly ./pkg/iac/adapters/terraform/google/dns && \
    git apply --directory=pkg/iac/scanners/terraform /roots.patch /references.patch /iam.patch && \
    go test -mod=readonly ./pkg/iac/scanners/terraform/parser -run 'ForEach|CountMetaArgument' && \
    parser=pkg/iac/scanners/terraform/parser/parser.go && \
    sed -i '/^func New(moduleFS fs.FS, moduleSource string, opts ...Option) /a\        opts = append(opts, OptionWithDownloads(false), OptionWithSkipCachedModules(true), OptionWithWorkingDirectoryPath("/.paikata"))' "$parser" && \
    grep -Fq 'OptionWithDownloads(false), OptionWithSkipCachedModules(true), OptionWithWorkingDirectoryPath("/.paikata")' "$parser" && \
    sed 's/^func main() {/func trivyMain() {/' cmd/trivy/main.go > /cli.go && \
    go test -mod=readonly /main.go /shared.go /manifests.go /cli.go /main_test.go && \
    go build -mod=readonly -trimpath -ldflags="-s -w -X github.com/aquasecurity/trivy/pkg/version/app.ver=0.77.0" -o /paikata-trivy /main.go /shared.go /manifests.go /cli.go && \
    /paikata-trivy metadata > /rules.json && \
    mkdir /bin-trivy && ln /paikata-trivy /bin-trivy/trivy && ln -s trivy /bin-trivy/paikata-trivy && \
    /bin-trivy/trivy --version | grep -Fx 'Version: 0.77.0'

# Go reference decoder for tests; the scanner image doesn't contain it.
FROM warm AS decode
WORKDIR /tmp/trivy
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go build -mod=readonly -trimpath -ldflags="-s -w" -o /paikata-decode /pods.go /shared.go /terraform.go /manifests.go

FROM go AS psa
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
WORKDIR /psa
COPY psa/go.mod psa/go.sum psa/main.go ./
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go build -mod=readonly -trimpath -ldflags="-s -w" -o /paikata-psa .

FROM scratch AS reference
COPY --from=psa /paikata-psa /
COPY --from=decode /paikata-decode /

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS debian-base

FROM debian-base AS python
RUN apt-get update && apt-get install -y --no-install-recommends python3-yaml openssl git && \
    rm /usr/lib/python3.11/sitecustomize.py && \
    mkdir -p /test-python/bin /test-python/lib/git-core && \
    cp /usr/bin/git /test-python/lib/git-core/ && \
    ln -s git /test-python/lib/git-core/git-upload-pack && \
    printf '%s\n' '#!/bin/sh' 'exec /test-python/lib/git-core/git --exec-path=/test-python/lib/git-core "$@"' > /test-python/bin/git && \
    mkdir /test-python/lib/native && cp /usr/lib/*-linux-gnu/libexpat.so.1 /usr/lib/*-linux-gnu/libsqlite3.so.0 \
        /usr/lib/*-linux-gnu/libssl.so.3 /usr/lib/*-linux-gnu/libcrypto.so.3 /usr/bin/openssl /test-python/lib/native/ && \
    mkdir /test-python/lib/ssl && cp /etc/ssl/openssl.cnf /test-python/lib/ssl/ && \
    ln -s /etc/ssl/certs/ca-certificates.crt /test-python/lib/ssl/cert.pem && \
    printf '%s\n' '#!/bin/sh' 'LD_LIBRARY_PATH=/test-python/lib/native exec /test-python/lib/native/openssl "$@"' > /test-python/bin/openssl && \
    printf '%s\n' '#!/bin/sh' 'LD_LIBRARY_PATH=/test-python/lib/native exec /test-python/bin/python3.11 "$@"' > /test-python/bin/python3 && \
    chmod +x /test-python/bin/git /test-python/bin/python3 /test-python/bin/openssl

FROM scratch AS test-python
COPY --from=python /test-python/ /
COPY --from=python /usr/bin/python3.11 /bin/python3.11
COPY --from=python /usr/lib/python3.11 /lib/python3.11
COPY --from=python /usr/lib/python3/dist-packages/yaml /lib/python3.11/yaml

# The ca-certificates package depends on OpenSSL, so only its files go into the image.
FROM debian-base AS certificates
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates

FROM debian-base AS fast
COPY --from=certificates /etc/ssl/certs/ /etc/ssl/certs/
COPY --from=certificates /usr/share/ca-certificates/ /usr/share/ca-certificates/
COPY --from=certificates /usr/share/doc/ca-certificates/copyright /usr/share/doc/ca-certificates/copyright
RUN groupadd -g 1000 zap && useradd -m -u 1000 -g zap zap
ENV HOME=/home/zap LANG=C.UTF-8 LC_ALL=C.UTF-8
USER zap
LABEL org.opencontainers.image.source="https://github.com/Mokto/paikata" \
      org.opencontainers.image.licenses="MIT"
COPY --from=literals /hs.copyright /usr/share/doc/hs/copyright
COPY engine/src/scanners/gitleaks/LICENSE /usr/share/doc/gitleaks/copyright
COPY --from=osv /osv-scanner /usr/local/bin/
COPY --from=osv /build/scanner/LICENSE /usr/share/doc/osv-scanner/copyright
COPY --from=osv /build/scalibr/LICENSE /usr/share/doc/osv-scalibr/copyright
COPY --from=warm /bin-trivy/ /usr/local/bin/
COPY --from=warm /tmp/trivy/LICENSE /tmp/trivy/NOTICE /usr/share/doc/trivy/
COPY engine/src/image/rpm/version.LICENSE /usr/share/doc/go-rpm-version/copyright
COPY --from=warm /rules.json /usr/share/paikata/trivy-rules.json
COPY --from=cpansa /db/ /usr/share/cpansa/
COPY --from=build /out/ /usr/local/bin/
COPY engine/src/scanners/trivy/terraform/squealer.LICENSE /usr/share/doc/squealer/copyright
COPY engine/src/scanners/trivy/helm/go-yaml.LICENSE /usr/share/doc/go-yaml/copyright
COPY engine/src/parsers/py/ruff.LICENSE /usr/share/doc/ruff/copyright
COPY engine/src/parsers/js/oxc.LICENSE /usr/share/doc/oxc/copyright
COPY engine/src/parsers/ruby.LICENSE /usr/share/doc/prism/copyright
COPY engine/src/parsers/php.LICENSE /usr/share/doc/tree-sitter-php/copyright
COPY engine/src/parsers/scala.LICENSE /usr/share/doc/tree-sitter-scala/copyright
COPY engine/src/scanners/opengrep/formats/bash.LICENSE /usr/share/doc/tree-sitter-bash/copyright
COPY engine/src/scanners/opengrep/formats/c.LICENSE /usr/share/doc/tree-sitter-c/copyright
COPY engine/src/scanners/opengrep/formats/cpp.LICENSE /usr/share/doc/tree-sitter-cpp/copyright
COPY engine/src/scanners/opengrep/formats/hcl.LICENSE /usr/share/doc/tree-sitter-hcl/copyright
COPY engine/src/scanners/opengrep/formats/java.LICENSE /usr/share/doc/tree-sitter-java/copyright
COPY engine/src/scanners/opengrep/formats/kotlin.LICENSE /usr/share/doc/tree-sitter-kotlin/copyright
COPY engine/src/scanners/opengrep/formats/go.LICENSE /usr/share/doc/tree-sitter-go/copyright
COPY engine/src/scanners/opengrep/formats/c-sharp.LICENSE /usr/share/doc/tree-sitter-c-sharp/copyright
COPY engine/src/scanners/opengrep/formats/javascript.LICENSE /usr/share/doc/tree-sitter-javascript/copyright
COPY engine/src/scanners/opengrep/formats/python.LICENSE /usr/share/doc/tree-sitter-python/copyright
COPY engine/src/scanners/opengrep/formats/rust.LICENSE /usr/share/doc/tree-sitter-rust/copyright
COPY engine/src/scanners/opengrep/formats/typescript.LICENSE /usr/share/doc/tree-sitter-typescript/copyright
COPY engine/src/scanners/opengrep/formats/tree-sitter.LICENSE /usr/share/doc/tree-sitter/copyright
COPY engine/src/scanners/opengrep/formats/icu.LICENSE /usr/share/doc/tree-sitter-icu/copyright
COPY engine/src/scanners/opengrep/formats/fancy-regex.LICENSE /usr/share/doc/fancy-regex/copyright
COPY engine/src/image/zstd.LICENSE /usr/share/doc/paikata-zstd/copyright
COPY engine/src/aws-lc.LICENSE /usr/share/doc/aws-lc/copyright
COPY engine/src/runner/gitoxide.LICENSE /usr/share/doc/paikata-gitoxide/copyright
WORKDIR /home/zap
ENTRYPOINT ["/usr/local/bin/paikata"]
