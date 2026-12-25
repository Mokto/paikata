#!/usr/bin/env bash
# Compares the native providers in engine/ with Opengrep on each source tree, file by file.
# Usage: tests/native-parity.sh TREE...
# The Dockerfile's opengrep target supplies Opengrep; the providers come from this checkout. With RECORD=1,
# each TREE gets an expected.tsv of Opengrep's matches, for a corpus test like engine/tests/javascript.rs.
set -euo pipefail
[ $# -ge 1 ] || { echo "usage: $0 TREE..." >&2; exit 2; }
repo=$(cd "$(dirname "$0")/.." && pwd)
image=$(docker build -q --target opengrep "$repo")
cargo build -q --locked --release --manifest-path "$repo/Cargo.toml" -p paikata-engine --example parity
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
status=0
for tree in "$@"; do
    tree=$(cd "$tree" && pwd)
    docker run --rm --network none --read-only --tmpfs /tmp:rw,exec,size=2g --cap-drop ALL \
        --security-opt no-new-privileges -e OPENGREP_SEND_METRICS=off \
        -v "$repo/rules.yaml:/rules.yaml:ro" -v "$tree:/tree:ro" -w /tmp "$image" \
        scan --config /rules.yaml --jobs 4 --no-rewrite-rule-ids --disable-nosem --no-git-ignore \
        --verbose --json --exclude=.pnp.cjs --exclude=.pnp.js --exclude=.pnp.loader.mjs \
        --max-target-bytes=1000000 /tree > "$out/report.json" 2> /dev/null
    echo "== $tree"
    if [ -z "${RECORD:-}" ]; then
        "$repo/target/release/examples/parity" "$out/report.json" "$tree" /tree || status=1
    else
        "$repo/target/release/examples/parity" --record "$tree/expected.tsv" "$out/report.json" "$tree" /tree || status=1
    fi
done
exit $status
