#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
image=${1:-$(docker build -q .)}
shard=${2:-all}
case $shard in all | parity | source | heldout | kubernetes) ;; *) echo "unknown shard: $shard" >&2; exit 2 ;; esac
reference=$(mktemp -d)
chmod 755 "$reference" # mktemp creates 0700; the image's non-root user must read the mounted helper
trap 'rm -rf "$reference"' EXIT
if [ "$shard" = all ] || [ "$shard" = kubernetes ]; then
    docker build --target reference --output "type=local,dest=$reference" .
fi
./tests/docker-test.sh -i -e SHARD="$shard" --cap-drop ALL --security-opt=no-new-privileges \
    -v "$reference:/reference:ro" \
    -v "$PWD/fixtures:/fixtures:ro" \
    -v "$PWD/engine/src/reachability/rustsec.json:/engine/src/reachability/rustsec.json:ro" \
    -v "$PWD/engine/src/scanners/perl.json:/engine/src/scanners/perl.json:ro" \
    -v "$PWD/tests:/tests:ro" -v "$PWD/rules.yaml:/rules.yaml:ro" -v "$PWD/docs:/docs:ro" \
    --entrypoint sh "$image" -es <<'SH'
want() { [ "$SHARD" = all ] || [ "$SHARD" = "$1" ]; }
for tool in curl git openssl python python3 javac jlink jimage jpackage rmiregistry; do
    if command -v "$tool"; then echo "unexpected $tool in runtime image" >&2; exit 1; fi
done
jre=/usr/lib/jvm/java-17-openjdk-$(dpkg --print-architecture)
for file in bin/jpackage bin/rmiregistry lib/ct.sym lib/libattach.so lib/libdt_socket.so \
    lib/libj2pcsc.so lib/libj2pkcs11.so lib/libjaas.so lib/libjdwp.so lib/libsaproc.so \
    lib/libmanagement_agent.so lib/libsctp.so lib/libsyslookup.so; do
    if [ -e "$jre/$file" ]; then echo "unexpected JDK file: $file" >&2; exit 1; fi
done
python3() { /test-python/bin/python3 "$@"; }
cd "$(mktemp -d)"
if want parity; then
    java -Xshare:off --validate-modules
    java -Xshare:off -Duser.language=fr -Duser.country=FR -XshowSettings:locale -version 2> locales
    grep -Fq 'français (France)' locales
    java --list-modules | cut -d@ -f1 | sort > modules
    sed -n 's/^MODULES="\(.*\)"$/\1/p' "$jre/release" | tr ' ' '\n' | sort | cmp - modules
    test "$(wc -l < modules)" -eq 25
    for module in java.compiler java.instrument java.management java.rmi java.sql.rowset \
        jdk.charsets jdk.crypto.ec jdk.localedata jdk.management jdk.net; do
        grep -Fxq "$module" modules
    done
    java -Xshare:off -Duser.language=en -XshowSettings:security:providers -version 2> providers
    for provider in SunEC SunJSSE SunJCE; do
        grep -Fq "Provider name: $provider" providers
    done
    java -Xshare:on -version
    java -XX:-UseCompressedOops -Xshare:on -version
    test /usr/local/bin/trivy -ef /usr/local/bin/paikata-trivy
    trivy --version | grep -Fx 'Version: 0.77.0'
    paikata-trivy metadata | cmp - /usr/share/paikata/trivy-rules.json
    python3 /tests/changes.py
fi
cp -R /fixtures/repo checkout
cp /fixtures/malware/package-lock.json checkout/
mkdir checkout/nested
cp /fixtures/transitive/package-lock.json checkout/nested/
fixture_git() { /test-python/bin/git -C checkout "$@"; }
fixture_git init -q --template=
fixture_git add .
fixture_git -c user.name=Fixture -c user.email=fixture@example.invalid commit -qm fixture
commit=$(fixture_git rev-parse HEAD)
fixture_git bundle create ../source.bundle HEAD

export OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY="$PWD/download"
paikata scan checkout --target fixture --out local
want parity && paikata sbom checkout --offline --target fixture --out inventory
rm -rf checkout
python3 /tests/ecosystems.py --warm
paikata prepare-osv-cache download offline
export OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY="$PWD/offline"
export TRIVY_CACHE_DIR="${TRIVY_CACHE_DIR:-$HOME/.cache/trivy}"
if want parity; then
paikata run acme/demo "$commit" --bundle source.bundle --target fixture --offline --out hosted
python3 /tests/bundles.py acme --repo demo "$commit" "$PWD/source.bundle" --repeat 2
rm source.bundle
python3 /tests/bundles.py acme --sbom demo "$PWD/hosted/sbom.cdx.json" --repeat 2
printf '%s\n' '#!/bin/sh' 'set -eu' \
    'test "$(wc -c < "$OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY/osv-scalibr/npm/all.zip")" -lt 1000000' \
    'test "$PAIKATA_OSV_OUTPUT" = advisories-v1' \
    'exec osv-scanner "$@"' > check-subset
chmod +x check-subset
OSV_SCANNER_BIN="$PWD/check-subset" paikata sbom hosted/sbom.cdx.json --target fixture --offline --out recheck
mkdir -p stale/osv-scalibr/npm
touch stale/osv-scalibr/paikata-v1
ln -s "$PWD/offline/osv-scalibr/npm/all.zip" stale/osv-scalibr/npm/all.zip
printf 'stale' > stale/osv-scalibr/npm/all.idx
OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY="$PWD/stale" paikata sbom hosted/sbom.cdx.json --target fixture --offline --out fallback
cmp recheck/findings.json fallback/findings.json
cmp recheck/findings.sarif fallback/findings.sarif
paikata sbom inventory/sbom.cdx.json --target fixture --offline --out standalone

python3 - <<'PY'
import json
from pathlib import Path
from zipfile import ZIP_STORED, ZipFile


def inventory(root):
    for path in sorted(root.glob("osv-scalibr/*/all.zip")):
        with ZipFile(path) as archive:
            for entry in archive.infolist():
                if root.name == "offline":
                    assert entry.compress_type == ZIP_STORED
                yield path.relative_to(root), entry.filename, entry.file_size, entry.CRC


for original, prepared in zip(inventory(Path("download")), inventory(Path("offline")), strict=True):
    assert original == prepared, (original, prepared)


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
for line in Path("/tests/findings.txt").read_text().splitlines():
    scope, rule, _, _ = line.split()
    if scope.split(":")[0] in {"deps", "license", "malware", "secrets", "history", "sast", "iac"}:
        expected.add((scope, rule))
actual = {(r["scope"], r["rule_id"]) for r in local.values()}
actual.update((r["scope"], alias) for r in local.values() for alias in r.get("ids", []) if alias.startswith("GHSA-"))
missing = expected - actual
assert not missing, ("missing fixture checks", missing)
compare(local, results("hosted"), "scan -> run")
for manifest, dependency in {
    "package-lock.json": {"kind": "direct", "path": ["lodash@4.17.10"]},
    "nested/package-lock.json": {"kind": "transitive", "path": ["@fixture/parent@1.0.0", "lodash@4.17.10"]},
}.items():
    rows = [r for r in local.values() if r.get("file") == manifest and r.get("package") == "lodash"]
    assert rows and all(r["dependency"] == dependency for r in rows), manifest
    if manifest.startswith("nested/"):
        assert any("@fixture/parent@1.0.0" in r["remediation"] for r in rows)
assert any(r["scope"] == "malware:fixture" and r["dependency"]["kind"] == "direct" for r in local.values())
packages = {k: v for k, v in local.items() if v["scope"] in {"deps:fixture", "license:fixture", "eol:fixture"}}
for row in packages.values():
    row.pop("reachability", None)
    if "upgrade" in row and (row.get("package") == "lodash" or row.get("file", "").endswith("Cargo.lock")):
        assert row["upgrade"].pop("manifest_compatibility") == "unknown"
compare(packages, results("recheck"), "run -> sbom")
assert not results("inventory")
compare(packages, results("standalone"), "directory inventory -> sbom")
PY
fi
if want parity; then
(
    unset GOMAXPROCS
    export PAIKATA_WORKER_CPUS=3 GITLEAKS_BIN="$PWD/history-probe" CALLS="$PWD/history-cpus"
    printf '%s\n' '#!/bin/sh' 'set -eu' \
        'if [ "${PAIKATA_HISTORY:-}" = 1 ]; then echo "$GOMAXPROCS $(stat -Lc %s /proc/self/fd/0)" >> "$CALLS"; fi' \
        'exec /usr/local/bin/gitleaks "$@"' > "$GITLEAKS_BIN"
    chmod +x "$GITLEAKS_BIN"
    mkdir checkout
    fixture_git init -q --template=
    echo fixture > checkout/README.md
    fixture_git add README.md
    fixture_git -c user.name=Fixture -c user.email=fixture@example.invalid commit -qm fixture
    paikata scan checkout --offline --out history-small
    GOMAXPROCS=2 paikata scan checkout --offline --out history-override
    cmp history-small/findings.json history-override/findings.json
    cmp history-small/findings.sarif history-override/findings.sarif
    read -r _ size < "$CALLS"
    for bytes in 65536 65537; do
        printf '%*sfixture\n' "$((bytes - size))" '' > checkout/README.md
        fixture_git -c user.name=Fixture -c user.email=fixture@example.invalid commit --amend -qam fixture
        paikata scan checkout --offline --out "history-$bytes"
    done
    python3 -c 'import json, sys; assert all(not json.load(open(p))["failed_scopes"] for p in sys.argv[1:])' \
        history-*/findings.json
    printf '1 %s\n2 %s\n1 65536\n3 65537\n' "$size" "$size" | cmp - "$CALLS"
)
FULL_OSV_CACHE="$PWD/download" python3 /tests/ecosystems.py --offline
python3 /tests/managers.py
python3 /tests/images.py
fi
if want source; then
python3 /tests/source_accuracy.py > source.json || { cat source.json; exit 1; }
python3 /tests/accuracy.py > accuracy.json || { cat accuracy.json; exit 1; }
python3 /tests/advisories.py > advisories.json || { cat advisories.json; exit 1; }
python3 /tests/repositories.py
python3 /tests/remediation.py
python3 /tests/usage/test_nightly.py
python3 /tests/usage/score.py > usage.json || { cat usage.json; exit 1; }
python3 - <<'PY'
import json
for file in ("accuracy.json", "source.json", "advisories.json"):
    with open(file) as src:
        result = json.load(src)
    if file != "advisories.json":
        result["scores"] = result["scores"]["all"]
    print(file, {k: v for k, v in result.items() if k != "disagreements"})
with open("usage.json") as src:
    for language, metrics in json.load(src)["scores"].items():
        print("usage", language, {k: v for k, v in metrics.items() if k not in ("controls", "upstream")})
PY
fi
if want source; then
python3 /tests/coverage.py --worker
python3 /tests/rust_panel.py
python3 /tests/rust_history.py
python3 /tests/sast.py --worker
python3 /tests/native_execution.py bash csharp go javascript perl rust
python3 /tests/native_execution.py --file-coverage
python3 /tests/worker.py
python3 /tests/evidence.py
python3 /tests/reachability.py
fi
if want heldout; then
python3 /tests/sast_heldout.py > heldout.json || { cat heldout.json; exit 1; }
python3 -c 'import json; d = json.load(open("heldout.json")); print("sast held-out", d["javascript"]["scores"], d["python"]["scores"], d["php"]["scores"], d["java"]["scores"], d["go"]["scores"], d["ruby"]["scores"], d["csharp"]["scores"], d["c"]["scores"])'
fi
if want kubernetes; then
if command -v paikata-psa || command -v paikata-decode; then exit 1; fi
PATH="/reference:$PATH" python3 /tests/kubernetes.py
python3 /tests/cluster.py
fi
SH

if [ "$shard" = all ] || [ "$shard" = parity ]; then
    web_imports() {
        ./tests/docker-test.sh -i --network none --read-only --cap-drop ALL --security-opt=no-new-privileges \
            --tmpfs /tmp:rw,noexec,nosuid,nodev -v "$PWD/fixtures/json/web.json:/report.json:ro" \
            "$@" "$image" - <<'PY'
import hashlib
import json
import os
import subprocess
from pathlib import Path

masked = 'NO_JVM' in os.environ
if masked:
    assert not Path('/usr/bin/java').exists() and not Path('/zap/zap.sh').exists()
origin = 'http://127.0.0.1:8081'
out = Path('/tmp/import')
for path, count, failed in [('/report.json', 2, []), ('/missing.json', 0, ['web:' + origin])]:
    subprocess.run(['/usr/local/bin/paikata', 'web', origin, '--zap-report', path, '--out', out],
                   env={'PATH': '/nonexistent'} if masked else None, check=True, timeout=15)
    data = (out / 'findings.json').read_bytes()
    sarif = (out / 'findings.sarif').read_bytes()
    report = json.loads(data)
    run = json.loads(sarif)['runs'][0]
    assert report['failed_scopes'] == run['properties']['failed_scopes'] == failed
    assert len(report['findings']) == len(run['results']) == count
    print(hashlib.sha256(data).hexdigest(), hashlib.sha256(sarif).hexdigest())
PY
    }
    web_imports > "$reference/imports"
    web_imports -e NO_JVM=1 --tmpfs /zap --tmpfs /usr/lib/jvm > "$reference/imports-no-jvm"
    cmp "$reference/imports" "$reference/imports-no-jvm"
    ./tests/docker-test.sh --network none --read-only --cap-drop ALL --security-opt=no-new-privileges \
        --tmpfs /tmp:rw,noexec,nosuid,nodev --tmpfs /usr/local/lib/paikata \
        -v "$PWD/tests:/tests:ro" "$image" /tests/evidence.py --missing-evp
    ./tests/docker-test.sh --network none --add-host endoflife.date:127.0.0.1 --cap-drop ALL --security-opt=no-new-privileges \
        -v "$PWD/fixtures:/fixtures:ro" -v "$PWD/tests:/tests:ro" "$image" /tests/feeds.py
    ./tests/docker-test.sh --network none --add-host git.example.org:127.0.0.1 --cap-drop ALL --security-opt=no-new-privileges \
        -v "$PWD/tests:/tests:ro" "$image" /tests/fetch.py
fi

if [ "$shard" = all ] || [ "$shard" = source ]; then
./tests/docker-test.sh -i --network none --hostname localhost --cap-drop ALL --security-opt=no-new-privileges \
    "$image" - <<'PY'
import json
import subprocess
import tempfile
from functools import partial
from http.server import HTTPServer, SimpleHTTPRequestHandler
from pathlib import Path
from threading import Thread

with tempfile.TemporaryDirectory() as root:
    Path(root, "index.html").write_text("<html><body>Fixture</body></html>")
    with HTTPServer(("127.0.0.1", 0), partial(SimpleHTTPRequestHandler, directory=root)) as site:
        Thread(target=site.serve_forever, daemon=True).start()
        subprocess.run(["paikata", "web", f"http://127.0.0.1:{site.server_port}", "--out", "/tmp/web"],
                       check=True, timeout=120)
        report = json.loads(Path("/tmp/web/findings.json").read_bytes())
        assert not report["failed_scopes"]
        rules = sorted(row["rule_id"] for row in report["findings"])
        assert rules == ["10020-1", "10021", "10036-2", "10038-1"], rules
PY
fi
