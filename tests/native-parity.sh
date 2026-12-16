#!/usr/bin/env bash
# Compares the native providers in engine/ with Opengrep on each source tree, file by file.
# Usage: tests/native-parity.sh IMAGE TREE...
# IMAGE supplies Opengrep (any scanner image); the providers come from this checkout. With RECORD=1,
# each TREE gets an expected.tsv of Opengrep's matches, for a corpus test like engine/tests/javascript.rs.
set -euo pipefail
[ $# -ge 2 ] || { echo "usage: $0 IMAGE TREE..." >&2; exit 2; }
image=$1
shift
repo=$(cd "$(dirname "$0")/.." && pwd)
cargo build -q --locked --release --manifest-path "$repo/Cargo.toml" -p paikata-engine --example parity
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
status=0
for tree in "$@"; do
    tree=$(cd "$tree" && pwd)
    # The scanner's Opengrep arguments, with every policy.
    docker run --rm --network none --read-only --tmpfs /tmp:rw,exec,size=2g --cap-drop ALL \
        --security-opt no-new-privileges -e OPENGREP_SEND_METRICS=off \
        -v "$repo/rules.yaml:/rules.yaml:ro" -v "$tree:/tree:ro" -w /tmp --entrypoint opengrep "$image" \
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
