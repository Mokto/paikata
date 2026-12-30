"""Compare synthetic Cargo version boundaries and upgrade targets with RustSec metadata."""

import hashlib
import io
import os
import json
import re
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
from collections import Counter, defaultdict
from pathlib import Path
from urllib.request import urlopen

GIT = "/test-python/bin/git" if Path("/test-python/bin/git").is_file() else "git"


revision = "9af89d8dc6de67777f9d58b78106c8add835ea2b"
checksum = "7dc458cfadfe71196a4d2fcbf2d8461a7e24a9bc2f4735f4f2a6cc892f357bc7"
url = f"https://codeload.github.com/RustSec/advisory-db/tar.gz/{revision}"
with (Path(sys.argv[1]).open("rb") if len(sys.argv) > 1 else urlopen(url, timeout=30)) as src:
    data = src.read(8 * 1024 * 1024)
if hashlib.sha256(data).hexdigest() != checksum:
    sys.exit("Unexpected RustSec archive checksum")

bounds_by_id = {}
functions = []
cases = []
coordinates = set()
with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
    for member in archive:
        if not member.isfile() or not re.fullmatch(r"[^/]+/crates/[^/]+/RUSTSEC-\d+-\d+\.md", member.name):
            continue
        body = archive.extractfile(member).read().decode()
        doc = tomllib.loads(body.split("```toml", 1)[1].split("```", 1)[0])
        advisory = doc["advisory"]
        if "withdrawn" not in advisory and advisory.get("informational") not in ("notice", "unmaintained"):
            for path, bounds in doc.get("affected", {}).get("functions", {}).items():
                crate, _, symbol = path.partition("::")
                if crate == advisory["package"].replace("-", "_") and symbol.isidentifier() and bounds:
                    bounds_by_id.setdefault(advisory["id"], {})[path] = bounds
        versions = doc.get("versions", {})
        if "withdrawn" in advisory or "informational" in advisory or versions.get("unaffected"):
            continue
        fixes = versions.get("patched", [])
        if len(fixes) != 1 or not re.fullmatch(r">= *\d+\.\d+\.[1-9]\d*", fixes[0]):
            continue
        name = advisory["package"]
        fixed = fixes[0][2:].strip()
        prefix, patch = fixed.rsplit(".", 1)
        prior = f"{prefix}.{int(patch) - 1}"
        cases.append((name, prior, fixed, advisory["id"], set(advisory.get("aliases", []))))
        coordinates.update([(name, prior), (name, fixed)])
        for path, bounds in doc.get("affected", {}).get("functions", {}).items():
            crate, _, symbol = path.partition("::")
            if crate == name.replace("-", "_") and symbol.isidentifier() and len(bounds) == 1 and (
                    bounds[0].replace(" ", "") in {"<" + fixed, "<=" + prior}):
                functions.append((name, prior, advisory["id"], crate, symbol))


snapshot = Path(__file__).resolve().parents[1] / "engine/src/reachability/rustsec.json"
assert json.loads(snapshot.read_bytes()) == bounds_by_id, "Review RustSec function requirements"


def check_usage(repo):
    subprocess.run([GIT, "init", "-q", "--template=", repo], check=True)
    expected = {}
    ranges = [("rand", v, "RUSTSEC-2026-0097", "rand", symbol)
              for v, symbol in (("0.8.5", "thread_rng"), ("0.10.0", "rng"))]
    for i, (name, version, advisory, crate, symbol) in enumerate(functions + ranges):
        for match in (True, False):
            folder = repo / f"case{i}-{int(match)}"
            folder.mkdir()
            (folder / "Cargo.toml").write_text(
                f'[package]\nname = "fixture"\nversion = "1.0.0"\nedition = "2021"\n'
                f'[dependencies]\n{name} = "={version}"\n')
            (folder / "Cargo.lock").write_text(
                f'version = 3\n[[package]]\nname = "fixture"\nversion = "1.0.0"\ndependencies = ["{name}"]\n'
                f'[[package]]\nname = "{name}"\nversion = "{version}"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n')
            control = "unlisted_fixture_function"
            if advisory == "RUSTSEC-2026-0097":
                control = "rng" if symbol == "thread_rng" else "thread_rng"
            export = symbol if match else control
            (folder / "lib.rs").write_text(f'use {crate}::{export} as check;\nfn example() {{ check(); }}\n')
            evidence = dict(level="package_call", file=f"{folder.name}/lib.rs", line=2)
            if match:
                evidence.update(level="affected_call", symbol=symbol)
            expected[f"{folder.name}/Cargo.lock", advisory] = evidence
    subprocess.run([GIT, "add", "."], cwd=repo, check=True)
    subprocess.run([GIT, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                    "-c", "commit.gpgsign=false", "commit", "-qm", "RustSec fixtures"], cwd=repo, check=True)
    out = repo.parent / "calls"
    subprocess.run(["paikata", "scan", repo, "--offline", "--out", out], check=True)
    report = json.loads((out / "findings.json").read_text())
    assert not report["failed_scopes"], report["failed_scopes"]
    for row in report["findings"]:
        for advisory in row.get("ids", []):
            key = row.get("file"), advisory
            if key in expected:
                assert row["reachability"] == expected.pop(key), (key, row["reachability"])
    assert not expected, expected
    return len(functions) + len(ranges)

with tempfile.TemporaryDirectory() as working:
    root = Path(working)
    checked = check_usage(root / "usage")
    repo = root / "repo"
    repo.mkdir()
    lock = 'version = 3\n' + ''.join(
        f'\n[[package]]\nname = {json.dumps(name)}\nversion = "{version}"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
        for name, version in sorted(coordinates))
    (repo / "Cargo.lock").write_text(lock)
    subprocess.run(["paikata", "sbom", repo, "--offline", "--out", root / "inventory"], check=True)
    if json.loads((root / "inventory/findings.json").read_text())["failed_scopes"]:
        sys.exit("Incomplete benchmark inventory")
    inventory = root / "inventory/sbom.cdx.json"
    components = json.loads(inventory.read_text())["components"]
    if not coordinates <= {(c["name"], c.get("version")) for c in components}:
        sys.exit("Missing Cargo package in inventory")
    start = time.monotonic()
    subprocess.run(["paikata", "sbom", inventory, "--offline", "--out", root / "out"], check=True)
    elapsed = time.monotonic() - start
    report = json.loads((root / "out/findings.json").read_text())
    subprocess.run(["paikata", "sbom", inventory, "--offline", "--out", root / "partial"],
                   env={**os.environ, "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": str(root / "missing")}, check=True)
    partial = json.loads((root / "partial/findings.json").read_text())
    def trivy_fingerprints(data):
        return sorted(source["fingerprint"] for row in data["findings"]
                      for source in row.get("sources", [row]) if source["tool"] == "trivy")

    expected = trivy_fingerprints(report)
    if (partial["failed_scopes"] != [f"deps:{inventory.name}", f"remediation:{inventory.name}"]
            or any("upgrade" in f for f in partial["findings"])
            or trivy_fingerprints(partial) != expected
            or {d["code"] for d in partial["diagnostics"]} != {"missing_advisory_data"}):
        sys.exit("An unavailable OSV check must flag detection and withhold upgrades without dropping Trivy findings")

if report["failed_scopes"]:
    sys.exit(f"Incomplete advisory benchmark: {report['failed_scopes']}")
ids = defaultdict(set)
upgrades = {}
for row in report["findings"]:
    if not row["scope"].startswith("deps:"):
        continue
    key = row["package"], row["installed_version"]
    ids[key].update(row["ids"])
    target = row.get("upgrade", {}).get("version")
    if target != upgrades.setdefault(key, target):
        sys.exit("Conflicting recommendations for the same package version")


def number(version):
    return tuple(map(int, version.split(".")))


scores = Counter(below_boundary=0)
disagreements = []
thresholds = defaultdict(list)
for name, prior, fixed, advisory, aliases in cases:
    thresholds[name].append((number(fixed), advisory))
    for version, affected in [(prior, True), (fixed, False)]:
        flagged = bool(ids[name, version] & (aliases | {advisory}))
        outcome = ("TP" if flagged else "FN") if affected else ("FP" if flagged else "TN")
        scores[outcome] += 1
        if outcome.startswith("F"):
            disagreements.append(f"{outcome} {advisory}")

targets = {key: v for key, v in upgrades.items() if v}
for (name, installed), target in targets.items():
    if number(target) <= number(installed):
        sys.exit("Upgrade did not increase the installed version")
    for fixed, advisory in thresholds[name]:
        if number(target) < fixed:
            disagreements.append(f"below boundary {advisory}")
            scores["below_boundary"] += 1

db = Path(os.environ.get("TRIVY_CACHE_DIR", Path.home() / ".cache/trivy")) / "db/metadata.json"
updated = json.loads(db.read_text())["UpdatedAt"] if db.is_file() else None
tp = scores["TP"]
print(json.dumps(dict(revision=revision, function_pairs=checked, db_updated=updated, advisories=len(cases), coordinates=len(coordinates),
                      recheck_seconds=round(elapsed, 3), scores=scores,
                      precision=round(tp / (tp + scores["FP"]), 4) if tp + scores["FP"] else None,
                      recall=round(tp / len(cases), 4), flagged_coordinates=len(upgrades), proposed=len(targets),
                      disagreements=sorted(disagreements)), indent=2, sort_keys=True))
# GitHub advisories still flag these RustSec patch boundaries. Keep both feeds visible.
conflicts = {"FP RUSTSEC-2020-0111", "FP RUSTSEC-2021-0083", "FP RUSTSEC-2025-0015"}
if checked != 27 or len(cases) != 273 or set(disagreements) - conflicts or not targets or tp != len(cases):
    sys.exit("Review RustSec coverage or remediation regression")
