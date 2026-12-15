#!/usr/bin/env bash
set -euo pipefail

cargo metadata --locked --offline --no-deps --format-version 1 |
    jq -e --slurpfile config release-please-config.json --slurpfile manifest .release-please-manifest.json '
        .packages[0] as $crate |
        $config[0].packages["."] as $release |
        $release["release-type"] == "rust" and
        $release["package-name"] == $crate.name and
        $manifest[0]["."] == $crate.version and
        $config[0]["include-component-in-tag"] == false
    ' >/dev/null

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export IMAGE=ghcr.io/example/scanner GITHUB_REPOSITORY=example/scanner
export GITHUB_OUTPUT="$tmp/output" GITHUB_STEP_SUMMARY="$tmp/summary"
export GITHUB_SHA=0123456789012345678901234567890123456789
AMD64=sha256:$(printf 'a%.0s' {1..64})
ARM64=sha256:$(printf 'b%.0s' {1..64})
index=sha256:$(printf 'c%.0s' {1..64})
export AMD64 ARM64 index SIGNED_DIGEST=$index RUNNER_TEMP=$tmp
export GITHUB_REF_NAME=v1.2.3
export tmp

docker() {
    case "$3" in
        inspect)
            if [[ -f $tmp/${4##*:} ]]; then
                cat "$tmp/${4##*:}"
            else
                echo "ERROR: $4: ${error:-not found}" >&2
                return 1
            fi ;;
        create)
            echo "$*" >> "$tmp/writes"
            if [[ $4 == --metadata-file ]]; then
                jq -n --arg digest "$index" '{"containerimage.descriptor":{digest:$digest}}' > "$5"
            else
                echo "$index" > "$tmp/${5##*:}"
            fi ;;
        *) return 1 ;;
    esac
}
gh() {
    case "$1" in
        attestation) [[ $3 == "oci://$IMAGE@$index" && $* == *"--source-digest $GITHUB_SHA"* && -z ${unsigned:-} ]] ;;
        api) [[ $2 == "repos/$GITHUB_REPOSITORY/releases/latest" ]] && echo "${newest:-$GITHUB_REF_NAME}" ;;
        *) return 1 ;;
    esac
}
export -f docker gh

reject() {
    if bash scripts/publish.sh "$1" 2>/dev/null; then exit 1; fi
}

reject release
error=unauthorized reject index
bash scripts/publish.sh index
grep -Fq "$IMAGE@$AMD64 $IMAGE@$ARM64" "$tmp/writes"
grep -Fxq "digest=$index" "$GITHUB_OUTPUT"
: > "$tmp/writes"
unsigned=1 reject commit
[[ ! -s $tmp/writes ]]
bash scripts/publish.sh commit
grep -Fq "$IMAGE:sha-$GITHUB_SHA $IMAGE@$index" "$tmp/writes"
! grep -Fq "$IMAGE:latest" "$tmp/writes" || exit 1
: > "$tmp/writes"
bash scripts/publish.sh index
SIGNED_DIGEST=$AMD64 reject commit
GITHUB_REF_NAME=v01.2.3 reject release
echo "$ARM64" > "$tmp/1.2.3"
reject release
[[ ! -s $tmp/writes ]]
rm "$tmp/1.2.3"
bash scripts/publish.sh commit
newest=v1.2.4 bash scripts/publish.sh release
grep -Fq "$IMAGE:v1.2.3 -t $IMAGE:1.2.3 $IMAGE@$index" "$tmp/writes"
! grep -Fq "$IMAGE:latest" "$tmp/writes" || exit 1
bash scripts/publish.sh release
grep -Fq "$IMAGE:latest $IMAGE@$index" "$tmp/writes"
