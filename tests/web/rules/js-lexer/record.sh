#!/bin/sh
# Record ZAP's JavaScriptLexer token streams: corpus.py -> inputs.json, oracle.js -> tokens.jsonl,
# and the lexer's Unicode identifier sets -> engine/src/web/rules/js_lexer/unicode-sets.txt.
# Usage (repository root): tests/web/rules/js-lexer/record.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
python3 "$here/corpus.py" > "$here/inputs.json"
out=$(mktemp)
trap 'rm -f "$out"' EXIT
docker run --rm --network none -v "$here:/w:ro" --entrypoint sh \
  "${ORACLE_IMAGE:-paikata-local:rust-site-reader}" \
  -c 'cd /tmp && zap.sh -cmd -silent -notel -dir /tmp/home -script /w/oracle.js 2>&1 | grep "^ORACLE "' \
  | sed 's/^ORACLE //' > "$out"
python3 - "$out" "$here" <<'PY'
import json, sys
from pathlib import Path
lines, here = Path(sys.argv[1]).read_text().splitlines(), Path(sys.argv[2])
meta = json.loads(lines[0])["meta"]
rows = [json.loads(l) for l in lines[1:]]
inputs = json.loads((here / "inputs.json").read_text())
if len(rows) != len(inputs):
    sys.exit(f"{len(rows)} token streams for {len(inputs)} inputs")
warm = [r["i"] for r in rows if "warm" in r]
if warm:
    print(f"warm DFA differs from cold for inputs {warm}")
(here / "tokens.jsonl").write_text("\n".join(json.dumps(r, separators=(",", ":")) for r in rows) + "\n")
# IdentifierStart's '\\' atom starts its escape alternative, not a one-character identifier start.
sets = {k: [iv for label in v if label != [[92, 92]] for iv in label] for k, v in meta["sets"].items()}
out = ["# JavaScriptLexer.g4 token types, then the code point ranges of the ATN set transitions of",
       "# IdentifierStart ([\\p{L}] | [$_]) and IdentifierPart ([\\p{Mn}] | [\\p{Nd}] | [\\p{Pc}] | ZWNJ | ZWJ)",
       "# in ANTLR 4.13.2's Unicode data. Written by tests/web/rules/js-lexer/record.sh."]
out += [f"type {i} {n}" for i, n in enumerate(meta["vocabulary"])]
for rule in ("IdentifierStart", "IdentifierPart"):
    out += [f"{rule} {a:x} {b:x}" for a, b in sorted(sets[rule])]
root = here.parents[3]
(root / "engine/src/web/rules/js_lexer/unicode-sets.txt").write_text("\n".join(out) + "\n")
print(f"tokens.jsonl: {len(rows)} inputs, {sum(len(r['tokens']) // 4 for r in rows)} tokens")
PY
