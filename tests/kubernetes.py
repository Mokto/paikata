"""Evaluate the shared policy families in the Kubernetes Pod Security Admission test corpus."""

import hashlib
import io
import json
import re
import subprocess
import sys
import tarfile
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path
from urllib.request import urlopen


revision = "19952357ab51452af2381095446cfe15ad47d742"
url = f"https://codeload.github.com/kubernetes/pod-security-admission/tar.gz/{revision}"
checksum = "f35cc9098fc7e09d5767781764c888f4ab4f38cd2e8834e96e5544dbcb641e91"

checks = {
    "allowprivilegeescalation": {1},
    "apparmorprofile": {2},
    "capabilities_baseline": {22},
    "capabilities_restricted": {3, 4, 22},
    "hostnamespaces": {8, 9, 10},
    "hostpathvolumes": {23},
    "hostports": {24},
    "privileged": {17},
    "procmount": {27},
    "restrictedvolumes": {23, 28, "kube-pod-legacy-cephfs"},
    "runasnonroot": {12, "kube-pod-nonroot-override"},
    "runasuser": {105},
    "seccompprofile_baseline": {30, 104},
    "seccompprofile_restricted": {30, 104},
    "selinuxoptions": {25},
    "sysctls": {26},
    "windowshostprocess": {103},
}

if len(sys.argv) > 1:
    data = Path(sys.argv[1]).read_bytes()
else:
    with urlopen(url, timeout=30) as response:
        data = response.read(1024 * 1024)
if hashlib.sha256(data).hexdigest() != checksum:
    sys.exit("Unexpected Kubernetes fixture archive checksum")

cases = {}
with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
    for member in archive:
        match = re.fullmatch(r"[^/]+/test/testdata/(?:baseline|restricted)/v[0-9.]+/(pass|fail)/(\w+)\.yaml", member.name)
        if member.isfile() and match:
            verdict, stem = match.groups()
            family = stem.rstrip("0123456789")
            body = archive.extractfile(member).read()
            cases.setdefault((family, verdict, body), member.name.split("/test/testdata/")[1])

with tempfile.TemporaryDirectory() as working:
    root = Path(working)
    repo = root / "pods"
    subprocess.run(["git", "init", "-q", "--template=", repo], check=True)
    for (_, _, body), path in cases.items():
        dest = repo / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(body)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                    "commit", "-qm", "policy corpus"], cwd=repo, check=True)
    start = time.monotonic()
    subprocess.run(["wip-sec", "scan", repo, "--offline", "--out", root / "out"], check=True)
    elapsed = time.monotonic() - start
    report = json.loads((root / "out/findings.json").read_text())
    assert not report["failed_scopes"], report["failed_scopes"]

assert len({r["fingerprint"] for r in report["findings"]}) == len(report["findings"]), "duplicate fingerprint"
observed = defaultdict(set)
for finding in report["findings"]:
    if finding["scope"] == "iac:pods" and finding["rule_id"].startswith("KSV-"):
        observed[finding["file"]].add(int(finding["rule_id"][4:]))
    elif finding["scope"] == "sast:pods":
        observed[finding["file"]].add(finding["rule_id"])

scores = Counter()
disagreements = []
for (family, verdict, _), path in cases.items():
    if family not in checks:
        scores["unscored"] += 1
        continue
    flagged = bool(observed[path] & checks[family])
    outcome = ("TP" if flagged else "FN") if verdict == "fail" else ("FP" if flagged else "TN")
    scores[outcome] += 1
    if outcome.startswith("F"):
        disagreements.append(f"{outcome} {path}")
print(f"Kubernetes PSA: {len(cases)} distinct fixtures, {dict(scores)}, {elapsed:.2f}s")
print(*sorted(disagreements), sep="\n")
assert len(cases) == 370 and scores["unscored"] == 23
assert scores["TP"] == 273 and scores["TN"] >= 56, "Kubernetes policy regression"
