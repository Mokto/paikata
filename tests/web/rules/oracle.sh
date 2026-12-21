#!/bin/sh
# Record ZAP's answers for passive-rule case files: expected/<name>.jsonl for cases/<name>.json.
# Usage (repository root): tests/web/rules/oracle.sh [CASE_FILE...]   (default: every case file)
# CASE_FILE: cases/rule-10020.json, rule-10020.json or rule-10020. ~11 s startup + ~0.3 s/case.
# Each expected file starts with the oracle line ({"oracle": {zap, time, options}}), then one
# answer per case in case-file order. Never edit them by hand.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=$(mktemp)
trap 'rm -f "$out"' EXIT
docker run --rm --network none -e ORACLE_CASES="$*" -v "$here:/w:ro" --entrypoint sh \
  "${ORACLE_IMAGE:-paikata-local:rust-site-reader}" \
  -c 'cd /tmp && zap.sh -cmd -silent -notel -config pscans.threads=1 -dir /tmp/home -script /w/oracle.js 2>&1 | grep "^ORACLE "' \
  | sed 's/^ORACLE //' > "$out"
python3 - "$out" "$here" <<'PY'
import json, sys
from pathlib import Path
lines, here = Path(sys.argv[1]).read_text().splitlines(), Path(sys.argv[2])
files, fatal = {}, []
for line in lines:
    v = json.loads(line)
    files.setdefault(v["file"], []).append(line)
    if "fatal" in v:
        fatal.append(f'{v["file"]} {v.get("case", "")}: {v["fatal"]}')
if not files:
    sys.exit("oracle printed nothing")
(here / "expected").mkdir(exist_ok=True)
for name, rows in files.items():
    cases = json.loads((here / "cases" / f"{name}.json").read_text()) if (here / "cases" / f"{name}.json").exists() else []
    if len(rows) != len(cases) + 1:
        fatal.append(f"{name}: {len(rows) - 1} answers for {len(cases)} cases")
        continue
    (here / "expected" / f"{name}.jsonl").write_text("\n".join(rows) + "\n")
    alerts = sum(len(json.loads(r).get("alerts", [])) for r in rows)
    print(f"expected/{name}.jsonl: {len(cases)} cases, {alerts} alerts")
if fatal:
    sys.exit("oracle failures:\n" + "\n".join(fatal))
PY
