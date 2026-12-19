"""Run in the offline worker. Optionally compare a second scanner executable."""

import argparse
import hashlib
import json
import os
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

GIT = "/test-python/bin/git" if Path("/test-python/bin/git").is_file() else "git"


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--baseline")
parser.add_argument("--repeat", type=int, default=3)
parser.add_argument("--manifests", type=int, default=250)
parser.add_argument("--iac", action="store_true", help="include the Dockerfile fixture")
args = parser.parse_args()
if min(args.repeat, args.manifests) < 1:
    parser.error("counts must be positive")


def measure(command, path):
    expected = None
    for binary in filter(None, [args.baseline, "paikata"]):
        times = []
        rss = []
        out = root / Path(binary).name / command
        for _ in range(args.repeat):
            start = time.monotonic()
            with subprocess.Popen([binary, command, path, "--target", "fixture", "--offline",
                                   "--out", out], stderr=subprocess.DEVNULL) as child:
                _, status, usage = os.wait4(child.pid, 0)
                child.returncode = os.waitstatus_to_exitcode(status)
                if child.returncode:
                    raise SystemExit(f"{command} failed ({child.returncode})")
            times.append(round((time.monotonic() - start) * 1000))
            rss.append(usage.ru_maxrss)
            report = json.loads((out / "findings.json").read_bytes())
            assert not report["failed_scopes"], report["failed_scopes"]
            if command == "scan" and args.iac:
                assert any(f["scope"] == "iac:fixture" for f in report["findings"])
            digest = hashlib.sha256()
            for filename in ("findings.json", "findings.sarif"):
                digest.update((out / filename).read_bytes())
            expected = expected or digest.digest()
            assert digest.digest() == expected, f"{command}: report changed"
        print(Path(binary).name, command, path.name, len(report["findings"]), "findings,",
              statistics.median(times), "ms", times, "max RSS (Linux KiB)", max(rss), flush=True)
    return out


with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    repo = root / "repo"
    fixture = Path(__file__).resolve().parents[1] / "fixtures/transitive/package-lock.json"
    lock = fixture.read_bytes()
    for i in range(args.manifests):
        folder = repo / str(i)
        folder.mkdir(parents=True)
        (folder / "package-lock.json").write_bytes(lock)
    if args.iac:
        (repo / "Dockerfile").write_bytes((fixture.parents[1] / "repo/Dockerfile").read_bytes())
    subprocess.run([GIT, "init", "-q", "--template=", repo], check=True)
    subprocess.run([GIT, "add", "."], cwd=repo, check=True)
    subprocess.run([GIT, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                    "-c", "commit.gpgsign=false", "commit", "-qm", "fixture"], cwd=repo, check=True)
    inventory = measure("scan", repo) / "sbom.cdx.json"
    measure("sbom", inventory)
    components = [{"type": "library", "name": f"@fixture/module-{i}", "version": "1.0.0",
                   "purl": f"pkg:npm/%40fixture/module-{i}@1.0.0"} for i in range(5000)]
    clean = root / "unique.cdx.json"
    clean.write_text(json.dumps(dict(bomFormat="CycloneDX", specVersion="1.5", version=1,
                                     components=components)))
    measure("sbom", clean)
