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

GIT = "/test-python/bin/git" if Path("/test-python/bin/git").is_file() else "git"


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


packages = {
    "numpy": ("1.16.0", "GHSA-9fq2-x9r6-wfmf"),
    "requests": ("2.21.0", "PYSEC-2023-74"),
}


# Reviewed direct call lines in the pinned snippets, not Ruff diagnostic locations.
call_lines = {
    "flake8-async/blocking-http-call-in-async-function.md:1": {8, 9, 10},
    "flake8-async/blocking-http-call-in-async-function.md:2": {6},
    # Example 3 calls a parameter named requests, not the import.
    "flake8-import-conventions/unconventional-import-alias.md:24": {9},
    "flake8-type-checking/typing-only-third-party-import.md:3": {30, 51},
    **{f"numpy/numpy-deprecated-function.md:{i}": {5} for i in range(1, 11)},
    "numpy/numpy-deprecated-type-alias.md:6": {4},
    "numpy/numpy-legacy-random.md:1": {3},
    "numpy/numpy-legacy-random.md:2": {4, 6, 7},
    "numpy/numpy-legacy-random.md:3": {4, 6, 8},
    "numpy/numpy2-deprecation.md:2": {11},
    "numpy/numpy2-deprecation.md:3": {5},
    "numpy/numpy2-deprecation.md:4": {5, 8, 14},
    "numpy/numpy2-deprecation.md:6": {5},
    "numpy/numpy2-deprecation.md:8": {8},
    "numpy/numpy2-deprecation.md:10": {5, 8},
    "numpy/numpy2-deprecation.md:11": {9, 18, 19},
    "numpy/numpy2-deprecation.md:12": {5},
    "numpy/numpy2-deprecation.md:14": {5},
    "numpy/numpy2-deprecation.md:16": {5, 8, 17},
    "numpy/numpy2-deprecation.md:17": {5, 8, 11, 14, 17, 20},
    "numpy/numpy2-deprecation.md:18": {5, 8},
    "numpy/numpy2-deprecation.md:20": {5, 8, 13, 16},
    "pandas-vet/pandas-use-of-dot-stack.md:3": {3, 4},
    "pycodestyle/type-comparison.md:13": {5},
    "pylint/len-test.md:12": {5},
}


def usage_cases(archive):
    seen = set()
    for member in archive:
        if "/crates/ruff_linter/resources/mdtest/" not in member.name or not member.name.endswith(".md"):
            continue
        body = archive.extractfile(member).read().decode()
        for i, code in enumerate(re.findall(r"^```py\n(.*?)^```$", body, re.M | re.S), 1):
            if code in seen or Path(member.name).stem in families:
                continue
            for package in packages:
                if re.search(rf"\b(?:from|import)\s+{package}\b", code):
                    seen.add(code)
                    label = f"{member.name.split('/mdtest/')[1]}:{i}"
                    yield package, label, code, call_lines.get(label, set())


def usage_score(package, cases, report):
    labels = {f"usage/{i}/requirements.txt": (label, lines)
              for i, (name, label, _, lines) in enumerate(cases) if name == package}
    found = {}
    for row in report["findings"]:
        if row.get("file") not in labels or packages[package][1] not in row.get("ids", []):
            continue
        path = row["file"]
        assert path not in found, path
        found[path] = row["reachability"]
    assert labels and found.keys() == labels.keys(), f"Missing {package} fixture advisories"
    counts = Counter()
    errors = []
    for path, (label, lines) in labels.items():
        evidence = found[path]
        hit = evidence["level"] in ("package_call", "affected_call")
        if hit:
            assert evidence["file"] == path.replace("requirements.txt", "sample.py")
            assert evidence["line"] in lines or not lines, label
            assert evidence["level"] == "package_call", label
        outcome = ("TP" if hit else "FN") if lines else ("FP" if hit else "TN")
        counts[outcome] += 1
        if outcome.startswith("F"):
            errors.append(f"{outcome} {label}")
    return dict(cases=len(labels), scores=score(counts), disagreements=sorted(errors))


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
        usage = list(usage_cases(archive))
        for i, (package, _, snippet, _) in enumerate(usage):
            folder = repo / "usage" / str(i)
            folder.mkdir(parents=True)
            (folder / "requirements.txt").write_text(f"{package}=={packages[package][0]}\n")
            (folder / "sample.py").write_text(snippet)
    return cases, usage


def score(counts):
    tp, tn, fp, fn = (counts[k] for k in ("TP", "TN", "FP", "FN"))
    return dict(tp=tp, tn=tn, fp=fp, fn=fn, precision=round(tp / (tp + fp), 4) if tp + fp else None,
                recall=round(tp / (tp + fn), 4), f1=round(2 * tp / (2 * tp + fp + fn), 4))


with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    repo = root / "source"
    subprocess.run([GIT, "init", "-q", "--template=", repo], check=True)
    cases, usage = fixtures(repo)
    subprocess.run([GIT, "add", "."], cwd=repo, check=True)
    subprocess.run([GIT, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                    "-c", "commit.gpgsign=false", "commit", "-qm", "external fixtures"], cwd=repo, check=True)
    start = time.monotonic()
    subprocess.run(["paikata", "scan", repo, "--offline", "--out", root / "out"], check=True)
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
calls = {name: usage_score(name, usage, report) for name in packages}
print(json.dumps(dict(revision=revision, cases=total.total(), seconds=round(elapsed, 3), usage=calls,
                      scores=scores, disagreements=disagreements), indent=2, sort_keys=True))
if (calls["numpy"]["cases"], calls["requests"]["cases"]) != (78, 16) or any(
        result["disagreements"] for result in calls.values()):
    sys.exit("Review usage benchmark disagreements")
if total.total() != 116 or total["TP"] + total["FN"] != 56 or disagreements:
    sys.exit("Review source benchmark disagreements")
