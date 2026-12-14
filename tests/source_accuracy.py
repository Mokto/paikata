"""Score original Python rules against Ruff's labelled Markdown tests, without importing fixture code."""

import ast
import hashlib
import io
import json
import re
import subprocess
import sys
import tarfile
import tempfile
import time
from collections import Counter
from pathlib import Path
from urllib.request import urlopen


revision = "bab77822f0922be81b6a7eb80601c5638b75a3aa"
checksum = "ce7bb2a99d2f67f4976cd982fc4519cbbd1b46c91fe2776f915496121b53c34b"
url = f"https://codeload.github.com/astral-sh/ruff/tar.gz/{revision}"
families = {
    "request-with-no-cert-validation": {"python-disabled-tls-check", "python-httpx-tls"},
    "request-without-timeout": {"python-requests-timeout", "python-httpx-timeout"},
    "ssl-insecure-version": {"python-legacy-tls-protocol", "python-openssl-legacy-method"},
    "ssl-with-bad-defaults": {"python-legacy-tls-default"},
    "ssl-with-no-version": {"python-implicit-tls-version"},
}


def fixtures(repo):
    with (Path(sys.argv[1]).open("rb") if len(sys.argv) > 1 else urlopen(url, timeout=60)) as src:
        data = src.read(32 * 1024 * 1024)
    if hashlib.sha256(data).hexdigest() != checksum:
        sys.exit("Unexpected Ruff archive checksum")
    cases = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for family in families:
            path = f"ruff-{revision}/crates/ruff_linter/resources/mdtest/flake8-bandit/{family}.md"
            body = archive.extractfile(path).read().decode()
            code = "\n".join(re.findall(r"^```py\n(.*?)^```$", body, re.M | re.S))
            (repo / f"{family}.py").write_text(code)
            tree = ast.parse(code)
            if family == "ssl-with-bad-defaults":
                lines = {n.lineno for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.args.defaults}
            else:
                lines = {n.lineno for n in ast.walk(tree) if isinstance(n, ast.Call)}
            positive = set()
            for i, line in enumerate(code.splitlines(), 1):
                prefix, _, comment = line.partition("#")
                if comment.lstrip().startswith(("snapshot:", "error:")):
                    assert family in comment
                    positive.add(i if prefix.strip() else i + 1)
            assert positive and positive < lines, family
            cases[family] = (lines, positive)
    return cases


def score(counts):
    tp, tn, fp, fn = (counts[k] for k in ("TP", "TN", "FP", "FN"))
    return dict(tp=tp, tn=tn, fp=fp, fn=fn, precision=round(tp / (tp + fp), 4) if tp + fp else None,
                recall=round(tp / (tp + fn), 4), f1=round(2 * tp / (2 * tp + fp + fn), 4))


with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    repo = root / "source"
    subprocess.run(["git", "init", "-q", "--template=", repo], check=True)
    cases = fixtures(repo)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                    "-c", "commit.gpgsign=false", "commit", "-qm", "external fixtures"], cwd=repo, check=True)
    start = time.monotonic()
    subprocess.run(["wip-sec", "scan", repo, "--offline", "--out", root / "out"], check=True)
    elapsed = time.monotonic() - start
    report = json.loads((root / "out/findings.json").read_bytes())
    if report["failed_scopes"]:
        sys.exit(f"Incomplete benchmark: {report['failed_scopes']}")

scores = {}
total = Counter()
disagreements = []
for family, (lines, positive) in cases.items():
    hits = Counter(f["line"] for f in report["findings"] if f["scope"] == "sast:source"
                   and f["file"] == family + ".py" and f["rule_id"] in families[family])
    assert hits.keys() <= lines and all(n == 1 for n in hits.values()), (family, hits)
    counts = Counter()
    for line in sorted(lines):
        outcome = ("TP" if line in hits else "FN") if line in positive else ("FP" if line in hits else "TN")
        counts[outcome] += 1
        if outcome.startswith("F"):
            disagreements.append(f"{outcome} {family}:{line}")
    total.update(counts)
    scores[family] = score(counts)
scores["all"] = score(total)
print(json.dumps(dict(revision=revision, cases=total.total(), seconds=round(elapsed, 3),
                      scores=scores, disagreements=disagreements), indent=2, sort_keys=True))
if total.total() != 116 or total["TP"] + total["FN"] != 56 or disagreements:
    sys.exit("Review source benchmark disagreements")
