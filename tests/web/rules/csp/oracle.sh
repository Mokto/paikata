#!/bin/sh
# Records expected.jsonl: htmlunit-csp 5.6.0 (inside ZAP's pscanrules add-on) on every policy string
# of corpus.json. Usage (repository root): tests/web/rules/csp/oracle.sh. Never edit the output by hand.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=$(mktemp)
trap 'rm -f "$out"' EXIT
docker run --rm --network none -v "$here:/w:ro" --entrypoint sh \
  "${ORACLE_IMAGE:-paikata-local:rust-site-reader}" \
  -c 'cd /tmp && zap.sh -cmd -silent -notel -dir /tmp/home -script /w/oracle.js 2>&1 | grep "^ORACLE "' \
  | sed 's/^ORACLE //' > "$out"
python3 - "$out" "$here" <<'PY'
import json, sys
from pathlib import Path
lines, here = Path(sys.argv[1]).read_text(encoding="utf-8").split("\n")[:-1], Path(sys.argv[2])
corpus = json.loads((here / "corpus.json").read_text())
if len(lines) != len(corpus) or any(json.loads(l)["i"] != i for i, l in enumerate(lines)):
    sys.exit(f"oracle printed {len(lines)} answers for {len(corpus)} policies")
(here / "expected.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"expected.jsonl: {len(lines)} policies")
PY
