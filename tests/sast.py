"""Annotated source-policy fixtures: exact rule, file, line, severity and CWE checks for every source rule.

Each fixture line may carry `ruleid: a, b` (expected on the next code line), `ok: a` (a contrasting safe
line), `todoruleid: a` (known false negative) or `todook: a` (known false positive). Unannotated lines
must produce no source findings. Never execute the fixtures.

    python3 tests/sast.py [--worker]          # in the scanner image
    python3 tests/sast.py --local [--worker]  # with paikata, opengrep and git on PATH; other scopes may fail
    python3 tests/sast.py --matrix            # print the measured coverage table only
    python3 tests/sast.py --static            # check annotations and the coverage table without scanning
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

import yaml

GIT = "/test-python/bin/git" if Path("/test-python/bin/git").is_file() else "git"

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "sast"
RULES = Path("/rules.yaml") if Path("/rules.yaml").exists() else HERE.parent / "rules.yaml"
NATIVE = HERE.parent / "engine/src/scanners/perl.json"
LEVELS = {"INFO": "LOW", "WARNING": "MEDIUM", "ERROR": "HIGH"}
NON_SOURCE = {"yaml", "json", "dockerfile", "terraform"}
ANNOTATION = re.compile(r"(?:#|//|/\*|<!--|--|;)\s*(ruleid|ok|todoruleid|todook):\s*([\w\-, ]+)")


def rules():
    found = yaml.safe_load(RULES.read_text())["rules"] + json.loads(NATIVE.read_text())["rules"]
    assert len(found) == len({r["id"] for r in found}), "duplicate rule ids"
    return {r["id"]: r for r in found}


def annotations():
    """Map (kind, rule) to Counter of (file, line); the annotated line is the next non-annotation line."""
    marks = defaultdict(Counter)
    for path in sorted(p for p in FIXTURES.rglob("*") if p.is_file() and p.parent != FIXTURES):
        rel = path.relative_to(FIXTURES).as_posix()
        if rel.startswith("malformed/"):
            continue
        lines = path.read_text().splitlines()
        pending = []
        for number, text in enumerate(lines, 1):
            found = ANNOTATION.search(text)
            if found and not text[: found.start()].strip(" \t{"):
                pending += [(found[1], rule.strip()) for rule in found[2].split(",") if rule.strip()]
                continue
            for kind, rule in pending:
                marks[kind, rule][rel, number] += 1
            pending = []
            if found:
                for rule in found[2].split(","):
                    marks[found[1], rule.strip()][rel, number] += 1
        assert not pending, f"{rel}: annotation at end of file"
    return marks


def matrix(policies, marks):
    rows = defaultdict(lambda: defaultdict(Counter))
    for rule_id, rule in policies.items():
        languages = rule["languages"]
        if set(languages) & NON_SOURCE:
            continue
        lang = "javascript/typescript" if "javascript" in languages else "/".join(languages)
        category = rule.get("metadata", {}).get("category", "uncategorized")
        cell = rows[lang][category]
        cell["rules"] += 1
        for kind in ("ruleid", "ok", "todoruleid", "todook"):
            cell[kind] += sum(marks.get((kind, rule_id), Counter()).values())
    out = ["| Language | Category | Rules | Positive cases | Safe controls | Known FN | Known FP |",
           "| --- | --- | ---: | ---: | ---: | ---: | ---: |"]
    for lang in sorted(rows):
        for category in sorted(rows[lang]):
            c = rows[lang][category]
            out.append(f"| {lang} | {category} | {c['rules']} | {c['ruleid']} | {c['ok']} "
                       f"| {c['todoruleid']} | {c['todook']} |")
    return "\n".join(out)


def check_inventory(policies, marks):
    for rule_id, rule in policies.items():
        if set(rule["languages"]) & NON_SOURCE or "metadata" not in rule:
            continue
        meta = rule["metadata"]
        assert re.fullmatch(r"CWE-\d+", meta.get("cwe", "")), (rule_id, "cwe")
        assert meta.get("category"), (rule_id, "category")
        assert marks.get(("ruleid", rule_id)), (rule_id, "needs a positive fixture")
        assert marks.get(("ok", rule_id)), (rule_id, "needs a contrasting safe fixture")
    unknown = {rule for _, rule in marks} - policies.keys()
    assert not unknown, ("annotations for unknown rules", unknown)


def git_repo(source, dest):
    shutil.copytree(source, dest, ignore=lambda d, names: ["malformed"] if Path(d) == FIXTURES else [])
    subprocess.run([GIT, "init", "-q", "--template=", dest], check=True)
    subprocess.run([GIT, "add", "."], cwd=dest, check=True)
    subprocess.run([GIT, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
                    "commit", "-qm", "fixtures"], cwd=dest, check=True)
    return subprocess.check_output([GIT, "rev-parse", "HEAD"], cwd=dest, text=True).strip()


def report(out):
    data = json.loads((out / "findings.json").read_text())
    failed = [s for s in data["failed_scopes"] if s.startswith("sast:")]
    run = json.loads((out / "findings.sarif").read_text())["runs"][0]
    assert data.get("configuration_issues") == run["properties"].get("configuration_issues")
    sarif = run["results"]
    assert len(sarif) == len(data["findings"])
    by_print = {r["partialFingerprints"]["wipSec/v1"]: r for r in sarif}
    for row in data["findings"]:
        result = by_print[row["fingerprint"]]
        assert result["ruleId"] == f"{row['tool']}/{row['rule_id']}"
        if row.get("file") and "line" in row:
            region = result["locations"][0]["physicalLocation"]
            assert region["region"]["startLine"] == row["line"], row
    return data, failed


def scan(args, out, local):
    proc = subprocess.run(["paikata", *args, "--target", "sast/fixtures", "--offline", "--out", out],
                          capture_output=True)
    assert local or proc.returncode == 0, proc.stderr.decode()[-2000:]
    return report(out)


def main():
    local = "--local" in sys.argv
    policies = rules()
    marks = annotations()
    check_inventory(policies, marks)
    table = matrix(policies, marks)
    if "--matrix" in sys.argv:
        print(table)
        return
    doc = (HERE.parent / "docs/sast-coverage.md").read_text()
    assert table in doc, "docs/sast-coverage.md measured table is stale; paste the output of --matrix"
    if "--static" in sys.argv:
        return

    root = Path(tempfile.mkdtemp())
    repo = root / "repo"
    revision = git_repo(FIXTURES, repo)
    data, failed = scan(["scan", repo], root / "local", local)
    assert not failed, failed
    assert not source_issues(data), source_issues(data)
    actual = Counter()
    for row in data["findings"]:
        if not row["scope"].startswith("sast:"):
            continue
        rule = policies[row["rule_id"]]
        assert row["severity"] == LEVELS[rule["severity"]], row
        cwe = rule.get("metadata", {}).get("cwe")
        assert row.get("ids", []) == ([cwe] if cwe else []), row
        assert row["remediation"] and "\n" not in row["detail"], row
        actual[row["rule_id"], row["file"], row["line"]] += 1
    expected = Counter()
    for kind in ("ruleid", "todook"):
        for (k, rule), places in marks.items():
            if k == kind:
                for (file, line), n in places.items():
                    expected[rule, file, line] += n
    for (k, rule), places in marks.items():
        if k in ("ok", "todoruleid"):
            for file, line in places:
                assert (rule, file, line) not in actual, (k, rule, file, line, "reported")
    missing, unexpected = expected - actual, actual - expected
    assert not (missing or unexpected), {"false negatives": sorted(missing), "false positives": sorted(unexpected)}

    if not local:
        bundle = root / "sast.bundle"
        subprocess.run([GIT, "bundle", "create", "-q", bundle, "HEAD"], cwd=repo, check=True)
        hosted, failed = scan(["run", "sast/fixtures", revision, "--bundle", bundle], root / "hosted", local)
        assert not failed and sast_rows(hosted) == sast_rows(data), "scan and run disagree"
        if "--worker" in sys.argv:
            request = dict(id="sast", repository="sast/fixtures", commit=revision)
            proc = subprocess.run(["paikata", "worker", "sast", "--bundles", root, "--out", root / "jobs"],
                                  input=json.dumps(request) + "\n", text=True, capture_output=True)
            assert proc.returncode == 0, proc.stderr[-2000:]
            assert [json.loads(line)["status"] for line in proc.stdout.splitlines()[1:]] == ["complete"]
            worker, failed = report(root / "jobs/sast")
            assert not failed and sast_rows(worker) == sast_rows(hosted), "run and worker disagree"

    malformed(root, local, policies)
    oversized(root)
    shutil.rmtree(root)
    print(table)
    totals = Counter()
    for (kind, _), places in marks.items():
        totals[kind] += sum(places.values())
    print(f"{len(actual)} exact source findings; {dict(totals)}")


def sast_rows(data):
    return sorted((r for r in data["findings"] if r["scope"].startswith("sast:")), key=lambda r: r["fingerprint"])


def source_issues(data):
    return [i for i in data.get("configuration_issues", [])
            if i["code"] in ("unparsed_source_file", "source_analysis_limit_reached")]


def malformed(root, local, policies):
    """Each malformed fixture marks sast incomplete, keeps valid findings elsewhere and leaks no source."""
    for case in sorted((FIXTURES / "malformed").iterdir()):
        repo = root / f"malformed-{case.name}"
        shutil.copytree(FIXTURES / "javascript", repo / "valid")
        git_repo(case, repo / "case")
        shutil.rmtree(repo / "case/.git")
        out = root / f"out-{case.name}"
        data, failed = scan(["scan", repo], out, True)
        assert [s for s in failed if s.startswith("sast:")], (case.name, "parse failure reported as clean")
        broken = [f"case/{path.name}" for path in case.iterdir()]
        assert [i["file"] for i in source_issues(data)] == broken, (case.name, source_issues(data))
        assert {i["code"] for i in source_issues(data)} == {"unparsed_source_file"}, case.name
        assert any(r["file"].startswith("valid/") for r in data["findings"] if r["scope"].startswith("sast:")), case
        for name in ("findings.json", "findings.sarif"):
            assert b"SENTINEL" not in (out / name).read_bytes(), (case.name, name)


def oversized(root):
    """Opengrep and the Perl analysis skip files over 1,000,000 bytes; those are gaps, path exclusions are not."""
    repo = root / "oversized"
    shutil.copytree(FIXTURES / "javascript", repo / "valid")
    flaw = "import os\nos.system(input())  # SENTINEL\n"
    pad = "# padding line\n" * 70_000
    for rel in ("big.py", "tests/big.py", "node_modules/x/big.py", "small/tests/flaw.py"):
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(flaw + (pad if "big" in rel else ""))
    (repo / "app.min.js").write_text("eval(location.hash) // SENTINEL\n" + "//x\n" * 300_000)
    (repo / "big.pl").write_text("system($ENV{QUERY_STRING}); # SENTINEL\n" + pad)
    packages = {f"node_modules/p{i}": {"version": "1.0.0", "resolved": f"https://registry.npmjs.org/p{i}/-/p{i}-1.0.0.tgz",
                                       "integrity": "sha512-" + "A" * 86 + "=="} for i in range(6000)}
    packages["node_modules/late"] = {"version": "1.0.0", "resolved": "https://example.com/late.tgz"}
    lock = json.dumps({"name": "x", "lockfileVersion": 3, "packages": packages}, indent=2)
    (repo / "package-lock.json").write_text(lock)
    (repo / "swagger.json").write_text(json.dumps({"paths": {f"/p{i}": {"get": {}} for i in range(60_000)}}))
    (repo / "data.yaml").write_text("items:\n" + "  - name: entry\n" * 70_000)
    (repo / ".pnp.cjs").write_text("eval(location.hash);\n" + "//" + "x" * 1_100_000 + "\n")
    (repo / "build").mkdir()
    (repo / "build/flaw.pl").write_text("system($ENV{QUERY_STRING});\n")
    (repo / "build/flaw.py").write_text(flaw)
    out = root / "out-oversized"
    data, failed = scan(["scan", repo], out, True)
    assert failed, "oversized files reported as clean"
    assert [(i["file"], i["code"]) for i in source_issues(data)] == [
        ("big.pl", "source_analysis_limit_reached"), ("big.py", "source_analysis_limit_reached")], source_issues(data)
    sast = [r["file"] for r in data["findings"] if r["scope"].startswith("sast:")]
    assert all(f.startswith("valid/") or f == "package-lock.json" for f in sast), sast
    assert any(f.startswith("valid/") for f in sast), sast
    line = lock.splitlines().index('    "node_modules/late": {') + 1
    assert [(r["rule_id"], r["line"]) for r in data["findings"]
            if r["scope"].startswith("sast:") and r["file"] == "package-lock.json"] == [
        ("npm-missing-integrity", line)]
    for name in ("findings.json", "findings.sarif"):
        assert b"SENTINEL" not in (out / name).read_bytes(), name


if __name__ == "__main__":
    main()
