#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
image=$(docker build -q .)
docker run --rm -i --cap-drop ALL --security-opt=no-new-privileges \
    -v "$PWD/fixtures:/fixtures:ro" -v "$PWD/tests/findings.txt:/baseline:ro" \
    --entrypoint sh "$image" -es <<'SH'
cd "$(mktemp -d)"
cp -R /fixtures/repo checkout
cp /fixtures/malware/package-lock.json checkout/
git -C checkout init -q --template=
git -C checkout add .
git -C checkout -c user.name=Fixture -c user.email=fixture@example.invalid commit -qm fixture
commit=$(git -C checkout rev-parse HEAD)
git -C checkout bundle create ../source.bundle HEAD

wip-sec scan checkout --target fixture --out local
rm -rf checkout
wip-sec run acme/demo "$commit" --bundle source.bundle --target fixture --offline --out hosted
rm source.bundle
wip-sec sbom hosted/sbom.cdx.json --target fixture --offline --out recheck

python3 - <<'PY'
import json
from pathlib import Path


def results(directory):
    report = json.loads(Path(directory, "findings.json").read_text())
    assert not report["failed_scopes"], (directory, report["failed_scopes"])
    rows = report["findings"]
    by_id = {row["fingerprint"]: row for row in rows}
    assert len(by_id) == len(rows), f"{directory}: duplicate fingerprint"
    sarif = json.loads(Path(directory, "findings.sarif").read_text())
    ids = [r["partialFingerprints"]["wipSec/v1"] for r in sarif["runs"][0]["results"]]
    assert sorted(ids) == sorted(by_id), f"{directory}: SARIF mismatch"
    return by_id


def compare(expected, actual, operation):
    missing = expected.keys() - actual.keys()
    extra = actual.keys() - expected.keys()
    changed = {key for key in expected.keys() & actual.keys() if expected[key] != actual[key]}
    assert not (missing or extra or changed), (operation, missing, extra, changed)
    print(f"{operation}: {len(actual)} matching findings")


local = results("local")
expected = set()
for line in Path("/baseline").read_text().splitlines():
    scope, rule, _, _ = line.split()
    if scope.split(":")[0] in {"deps", "license", "malware", "secrets", "history", "sast", "iac"}:
        expected.add((scope, rule))
missing = expected - {(r["scope"], r["rule_id"]) for r in local.values()}
assert not missing, ("missing fixture checks", missing)
compare(local, results("hosted"), "scan -> run")
packages = {k: v for k, v in local.items() if v["scope"] in {"deps:fixture", "license:fixture", "eol:fixture"}}
compare(packages, results("recheck"), "run -> sbom")
PY
SH
