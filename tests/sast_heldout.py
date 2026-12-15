"""Held-out source-policy scorecard on OWASP Juice Shop's labelled challenges (MIT). Never execute the code.

Juice Shop marks vulnerable lines with `vuln-code-snippet vuln-line <challenge>` and ships alternative
fixes per challenge: `<challenge>_<n>_correct.ts` removes the flaw, the other `<challenge>_<n>.ts` files keep
it. The rules were written without these files; see docs/sast-coverage.md for changes made after the first
run. Report the numbers; do not tune rules to this corpus.

    python3 tests/sast_heldout.py [archive.tar.gz] [--local]
"""

import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from urllib.request import urlopen

revision = "ab1f9935be5aaaaab0e9f9cfe5daf6f237764f23"  # v20.5.0
checksum = "c1f2169b5b639d0e3313f5095f9672ca2c4d481f574d04e7e4c8c9708865859c"
url = f"https://codeload.github.com/juice-shop/juice-shop/tar.gz/{revision}"
XSS = {"angular-trust-bypass", "dom-xss", "react-dangerous-html", "node-reflected-xss"}
FAMILIES = {
    "sql": ({"node-sql-injection"}, {"loginAdminChallenge", "loginBenderChallenge", "loginJimChallenge",
                                     "unionSqlInjectionChallenge", "dbSchemaChallenge"}),
    "nosql": ({"node-nosql-injection"}, {"noSqlReviewsChallenge", "noSqlOrdersChallenge", "noSqlCommandChallenge"}),
    "xss": (XSS, {"restfulXssChallenge", "localXssChallenge", "xssBonusChallenge"}),
    "redirect": ({"node-open-redirect"}, {"redirectChallenge", "redirectCryptoCurrencyChallenge"}),
}
MARK = re.compile(r"vuln-code-snippet vuln-line ([\w ]+)")
FIX = re.compile(r"^(\w+Challenge)_\d+(_correct)?\.ts$")


def main():
    local = "--local" in sys.argv
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    with (Path(args[0]).open("rb") if args else urlopen(url, timeout=120)) as src:
        data = src.read()
    if hashlib.sha256(data).hexdigest() != checksum:
        sys.exit("Unexpected Juice Shop archive checksum")
    root = Path(tempfile.mkdtemp())
    repo = root / "juice-shop"
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for member in archive.getmembers():
            parts = Path(member.name).parts[1:]
            if member.isfile() and parts and ".." not in parts:
                target = repo.joinpath(*parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(archive.extractfile(member).read())

    out = root / "out"
    proc = subprocess.run(["wip-sec", "scan", repo, "--target", "juice-shop", "--offline", "--out", out],
                          capture_output=True)
    assert local or proc.returncode == 0, proc.stderr.decode()[-2000:]
    report = json.loads((out / "findings.json").read_text())
    # Truncated code-fix snippets cannot parse, so the scope must not claim completeness.
    assert "sast:juice-shop" in report["failed_scopes"], "unparseable snippets reported as complete"
    found = defaultdict(set)
    for row in report["findings"]:
        if row["scope"] == "sast:juice-shop":
            found[row["file"]].add((row["rule_id"], row["line"]))

    rule_family = {rule: name for name, (rules, _) in FAMILIES.items() for rule in rules}
    challenge_family = {c: name for name, (_, challenges) in FAMILIES.items() for c in challenges}
    scores = {name: Counter() for name in FAMILIES}
    # Application code: one unit per labelled (challenge, file); a finding within the marked lines counts.
    units = defaultdict(list)
    for path in sorted(repo.rglob("*.ts")):
        rel = path.relative_to(repo).as_posix()
        if rel.startswith(("data/static/codefixes/", "test/")) or ".spec." in rel:
            continue
        for number, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
            for challenge in (MARK.search(line)[1].split() if MARK.search(line) else []):
                if challenge in challenge_family:
                    units[challenge_family[challenge], challenge, rel].append(number)
    for (family, challenge, rel), lines in sorted(units.items()):
        rules = FAMILIES[family][0]
        hit = any(r in rules and min(lines) - 3 <= n <= max(lines) + 3 for r, n in found[rel])
        scores[family]["app_detected" if hit else "app_missed"] += 1
    # Code-fix alternatives: wrong fixes stay vulnerable, correct fixes must stay quiet.
    unparsed = parse_failures(repo)
    for path in sorted((repo / "data/static/codefixes").glob("*.ts")):
        match = FIX.match(path.name)
        if not match or match[1] not in challenge_family:
            continue
        family = challenge_family[match[1]]
        rel = path.relative_to(repo).as_posix()
        if rel in unparsed:
            scores[family]["fix_unparsed"] += 1
            continue
        hit = any(r in FAMILIES[family][0] for r, _ in found[rel])
        kind = "correct" if match[2] else "wrong"
        scores[family][f"{kind}_fix_{'flagged' if hit else 'quiet'}"] += 1
    other = Counter(rule for rows in found.values() for rule, _ in rows if rule not in rule_family)
    print(json.dumps({"revision": revision, "scores": scores, "unlabelled_findings": other,
                      "unparsed_files": len(unparsed)}, indent=1, sort_keys=True))


def parse_failures(repo):
    rules = Path("/rules.yaml") if Path("/rules.yaml").exists() else Path(__file__).parent.parent / "rules.yaml"
    proc = subprocess.run([os.environ.get("OPENGREP_BIN", "opengrep"), "scan", "--config", rules, "--json", "--quiet", "--no-git-ignore",
                           "--disable-nosem", "--no-rewrite-rule-ids", repo], capture_output=True, text=True)
    errors = json.loads(proc.stdout)["errors"]
    return {Path(e["path"]).resolve().relative_to(repo.resolve()).as_posix() for e in errors if e.get("path")}


if __name__ == "__main__":
    main()
