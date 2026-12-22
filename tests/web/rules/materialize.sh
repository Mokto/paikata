#!/bin/sh
# Rebuild tests/web/rules/upstream.jsonl, the messages the upstream rule unit tests scan.
# Usage (repository root): tests/web/rules/materialize.sh SRC
# SRC: the add-on sources extract.py reads (zap-extensions at the pscanrules/retire/authhelper
# versions the scanner image ships). Then run gen.py and oracle.sh.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
python3 "$here/extract.py" "$1" "$work/upstream.js"
cp "$here/materialize.js" "$work/"
docker run --rm --network none -v "$work:/u" --entrypoint sh "${ORACLE_IMAGE:-paikata-local:rust-site-reader}" \
  -c 'cd /tmp && zap.sh -cmd -silent -notel -dir /tmp/home -script /u/materialize.js 2>&1 | grep "^MATERIAL "' \
  | sed 's/^MATERIAL //' > "$here/upstream.jsonl"
wc -l "$here/upstream.jsonl"
