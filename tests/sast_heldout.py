"""Held-out source-policy scorecards. Never execute the code.

JavaScript: OWASP Juice Shop's labelled challenges (MIT).

Juice Shop marks vulnerable lines with `vuln-code-snippet vuln-line <challenge>` and ships alternative
fixes per challenge: `<challenge>_<n>_correct.ts` removes the flaw, the other `<challenge>_<n>.ts` files keep
it. The rules were written without these files; see docs/sast-coverage.md for changes made after the first
run. Report the numbers; do not tune rules to this corpus.

Python: Ruff's flake8-bandit Markdown tests (MIT) for families whose intent matches a Paikata policy. Each call
is a candidate; lines Ruff marks with `snapshot:` or `error:` for that family are positives. Paikata reports
some families only with request data or string formatting, so a lower recall there is by design.

PHP: DVWA (GPL-3.0, downloaded for the test, not distributed) keeps each flaw in the low, medium and high
source of a module and removes it in impossible.php.

Java: OWASP Benchmark 1.2 (GPL-2.0, downloaded for the test) labels each test case with a category and
whether it is a real vulnerability.

Go: gosec's rule samples (Apache-2.0, downloaded for the test) give each code sample the number of issues one
gosec rule reports; samples with none are negatives.

Ruby: Brakeman's test applications (MIT up to revision e91b901b, before its licence change; downloaded for the
test) and the warnings its tests assert or rule out at a file and line. Only warnings in Ruby files whose intent
matches a Paikata policy count; view templates and version advisories are out of scope. A finding matches the
nearest warning within two lines. Brakeman follows data through models and views, so it is not ground truth either.

C# and C/C++: the Juliet C# 1.3 and C/C++ 1.3 test suites (NIST SARD, public domain; downloaded for the test). Each single-file test case
has Bad methods that contain the flaw and Good methods that do not. Multi-file variants test flow across classes
and files, which Paikata does not follow, so they are left out. Taint families are also scored on the cases whose
source is request data, because Paikata does not treat files, sockets, databases or the console as sources.
The C/C++ suite is scored the same way on single-file cases, by function name; its C policies are structural.

    python3 tests/sast_heldout.py [--juice-shop|--ruff|--dvwa|--benchmark|--gosec|--brakeman|--juliet|--juliet-c archive ...] [--local]
"""

import ast
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import zipfile
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from urllib.request import Request, urlopen

RUFF = ("bab77822f0922be81b6a7eb80601c5638b75a3aa",
        "ce7bb2a99d2f67f4976cd982fc4519cbbd1b46c91fe2776f915496121b53c34b")
PYTHON = {
    "unsafe-yaml-load": {"python-unsafe-yaml-load"},
    "suspicious-pickle-usage": {"python-pickle-deserialization"},
    "hashlib-insecure-hash-function": {"python-weak-hash"},
    "flask-debug-true": {"flask-debug-enabled"},
    "jinja2-autoescape-false": {"jinja2-autoescape-disabled"},
    "ssh-no-host-key-verification": {"python-ssh-auto-add-host-key"},
    "unsafe-markup-use": {"python-unsafe-markup"},
    "django-raw-sql": {"python-sql-injection"},
    "django-extra": {"python-sql-injection"},
}
DVWA = ("5c41a21910ff71d9aabfa356193c2fb9af035661",
        "7f29b1c16d72fe794d74a27c014aa8088dbb2e3dba07f7b3ddefaec8b94da248")
PHP = {
    "sqli": {"php-sql-injection"},
    "sqli_blind": {"php-sql-injection"},
    "exec": {"php-command-injection"},
    "fi": {"php-file-inclusion"},
    "xss_r": {"php-reflected-xss"},
    "open_redirect": {"php-open-redirect"},
}
BENCHMARK = ("6fa3c606634d3c3d7127c76782afcb5b01147713",
             "a609b66e375a1bf89550be66625e44b4daff88e8f34dc4feffadad723b014504")
JAVA = {
    "sqli": {"java-sql-injection"},
    "cmdi": {"java-command-injection"},
    "pathtraver": {"java-path-traversal"},
    "xss": {"java-reflected-xss"},
    "crypto": {"jvm-weak-cipher"},
    "hash": {"jvm-weak-hash"},
    "securecookie": {"jvm-cookie-insecure"},
}
GOSEC = ("6c70f4080af78ff259d58e42f1793c3db67900a3",
         "21ebccd2f82f6868cf23d2da3a62b2c7201cd11bc43e6283277cfd7820ae8261")
GO = {
    "G201": {"go-sql-injection"},
    "G202": {"go-sql-injection"},
    "G701": {"go-sql-injection"},
    "G702": {"go-command-injection"},
    "G703": {"go-path-traversal"},
    "G305": {"go-archive-path-traversal"},
    "G704": {"go-ssrf"},
    "G705": {"go-reflected-xss"},
    "G203": {"go-reflected-xss"},
    "G708": {"go-template-injection", "go-text-template-html"},
    "G710": {"go-open-redirect"},
    "G112": {"go-http-server-timeouts"},
    "G114": {"go-http-server-timeouts"},
    "G401": {"go-weak-hash"},
    "G405": {"go-weak-cipher"},
    "G402": {"go-disabled-tls-check", "go-legacy-tls-minimum"},
    "G404": {"go-math-rand-secret"},
    "G124": {"go-cookie-insecure"},
}
BRAKEMAN = ("e91b901b792e93b60bce6b02f63ba2b6ecbe5433",
            "925595b9e4aeadadf0a4398366b8d19403a17bf0ad74022449a2e0705e42c361")
RUBY = {
    "sql": ({"SQL Injection"}, r"^Possible SQL injection", {"ruby-sql-injection"}),
    "command": ({"Command Injection"}, r"", {"ruby-command-injection"}),
    "eval": ({"Dangerous Eval"}, r"", {"ruby-code-injection"}),
    "reflection": ({"Dangerous Send", "Remote Code Execution"}, r"^(User|Unsafe reflection)",
                   {"ruby-unsafe-reflection"}),
    "deserialization": ({"Remote Code Execution"}, r"^`(YAML|Marshal|CSV|JSON|Oj)\.\w+` called",
                        {"ruby-unsafe-deserialization"}),
    "file": ({"File Access", "Dynamic Render Path", "Remote Code Execution"},
             r"(used in file name|^Render path|^Passing query parameters to `?render)", {"ruby-path-traversal"}),
    "redirect": ({"Redirect"}, r"", {"ruby-open-redirect"}),
    "xss": ({"Cross-Site Scripting"}, r"^(Unescaped|Unsafe)",
            {"ruby-reflected-xss", "ruby-unsafe-html-safe", "ruby-template-injection"}),
    "regex": ({"Denial of Service"}, r"^Parameter value used in regular", {"ruby-regex-injection"}),
    "mass-assignment": ({"Mass Assignment"}, r"^Parameters should be whitelisted", {"rails-mass-assignment"}),
    "csrf": ({"Cross-Site Request Forgery"}, r"^Use whitelist", {"rails-csrf-disabled"}),
    "cookie": ({"Session Setting"}, r"^Session cookies? should be set", {"ruby-cookie-insecure"}),
    "secret": ({"Session Setting"}, r"^Session secret", {"ruby-hardcoded-secret"}),
    "weak-hash": ({"Weak Hash"}, r"^Weak hashing algorithm used:", {"ruby-weak-hash"}),
    "tls": ({"SSL Verification Bypass"}, r"", {"ruby-openssl-peer"}),
    "debug": ({"Information Disclosure"}, r"", {"rails-production-debug-errors"}),
}
JULIET = ("https://samate.nist.gov/SARD/downloads/test-suites/2020-08-01-juliet-test-suite-for-csharp-v1-3.zip",
          "2e6dbac4741fb020a0b1c2db69e98aed165987df2bd70bd51f7c8c5302c8e8f8")
CSHARP = {
    "sql": ({"CWE89"}, {"csharp-sql-injection"}),
    "command": ({"CWE78"}, {"csharp-command-injection"}),
    "path": ({"CWE23", "CWE36"}, {"csharp-path-traversal"}),
    "redirect": ({"CWE601"}, {"csharp-open-redirect"}),
    "xss": ({"CWE80", "CWE81", "CWE83"}, {"csharp-reflected-xss"}),
    "ldap": ({"CWE90"}, {"csharp-ldap-injection"}),
    "xpath": ({"CWE643"}, {"csharp-xpath-injection"}),
    "reflection": ({"CWE470"}, {"csharp-unsafe-reflection"}),
    "code": ({"CWE94"}, {"csharp-code-injection"}),
    "weak-cipher": ({"CWE327"}, {"csharp-weak-cipher"}),
    "weak-hash": ({"CWE328"}, {"csharp-weak-hash"}),
    "random": ({"CWE338"}, {"csharp-insecure-random"}),
    "secret": ({"CWE259", "CWE321"}, {"csharp-hardcoded-secret"}),
    "cookie": ({"CWE614"}, {"csharp-cookie-insecure"}),
}
TAINTED = {"sql", "command", "path", "redirect", "xss", "ldap", "xpath", "reflection", "code"}
REQUEST_SOURCE = re.compile(r"__(?:Web_)?(QueryString_Web|Params_Get_Web|Params_Post_Web|Get_Cookies_Web)_")
JULIET_CASE = re.compile(r"src/testcases/(CWE\d+)_[^/]+/(?:s\d+/)?([^/]+)_\d\d\.cs$")
METHOD = re.compile(r"^\s*(?:(?:public|private|protected|internal|static|override|virtual|async)\s+)+"
                    r"[\w<>\[\],. ]+?\s+(\w+)\s*\(")
JULIET_C = ("https://samate.nist.gov/SARD/downloads/test-suites/2017-10-01-juliet-test-suite-for-c-cplusplus-v1-3.zip",
            "ada9d7e1c323d283446df3f55bdee0d00bda1fed786785fe98764d58688f38eb")
C = {
    "command": ({"CWE78"}, {"c-command-injection"}),
    "format": ({"CWE134"}, {"c-format-string"}),
    "gets": ({"CWE242"}, {"c-gets"}),
    "unbounded-read": ({"CWE676"}, {"c-unbounded-copy"}),
    "weak-cipher": ({"CWE327"}, {"c-weak-cipher"}),
    "weak-hash": ({"CWE328"}, {"c-weak-hash"}),
    "random": ({"CWE338"}, {"c-insecure-random"}),
    "access-race": ({"CWE367"}, {"c-access-check-race"}),
    "temp-file": ({"CWE377"}, {"c-insecure-temp-file"}),
}
JULIET_C_CASE = re.compile(r"/testcases/(CWE\d+)_[^/]+/(?:s\d+/)?([^/]+)_\d\d\.(?:c|cpp)$")
FUNCTION = re.compile(r"^(?:static\s+)?[A-Za-z_][\w \t*]*?\b(\w+)\s*\([^;]*$")
ASSERTION = re.compile(r"assert_(no_)?warning\b(.*?)(?=\n\s*(?:end|assert_\w+)\b)", re.S)
GO_STRING = re.compile(r'\s*(?:`([^`]*)`|"((?:[^"\\\n]|\\.)*)")\s*')
GO_ERRORS = re.compile(r"\s*,\s*(?:Errors:\s*)?(\d+)\s*,")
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


def download(flag, address, digest):
    path = sys.argv[sys.argv.index(flag) + 1] if flag in sys.argv else None
    request = Request(address, headers={"User-Agent": "paikata-sast-heldout"})  # NIST SARD rejects urllib's default agent
    with (Path(path).open("rb") if path else urlopen(request, timeout=300)) as src:
        data = src.read()
    if hashlib.sha256(data).hexdigest() != digest:
        sys.exit(f"Unexpected archive checksum for {address}")
    return data


def scan(repo, target, local):
    out = repo.parent / f"{target}-out"
    proc = subprocess.run(["paikata", "scan", repo, "--target", target, "--offline", "--out", out],
                          capture_output=True)
    assert local or proc.returncode == 0, proc.stderr.decode()[-2000:]
    return json.loads((out / "findings.json").read_text())


def main():
    local = "--local" in sys.argv
    javascript = juice_shop(local)
    bandit = ruff_bandit(local)
    php = dvwa(local)
    java = owasp_benchmark(local)
    go = gosec_samples(local)
    ruby = brakeman_apps(local)
    csharp = juliet_csharp(local)
    c = juliet_c(local)
    print(json.dumps({"javascript": javascript, "python": bandit, "php": php, "java": java, "go": go,
                      "ruby": ruby, "csharp": csharp, "c": c}, indent=1, sort_keys=True))


def juliet_csharp(local):
    """Juliet marks the flaw in methods named Bad* and its absence in methods named Good*."""
    return juliet(local, "--juliet", JULIET, CSHARP, JULIET_CASE, METHOD,
                  lambda name: "bad" if name.startswith("bad") else "good" if name.startswith("good") else None)


def juliet_c(local):
    """Juliet C/C++ names flawed functions *_bad, bad* or *Bad*, and fixed ones good* or *_good*."""
    return juliet(local, "--juliet-c", JULIET_C, C, JULIET_C_CASE, FUNCTION,
                  lambda name: "bad" if re.search(r"(^|_)bad", name) else
                  "good" if re.search(r"(^|_)good", name) else None)


def juliet(local, flag, archive_source, families, case, function, kind_of):
    address, digest = archive_source
    data = download(flag, address, digest)
    repo = Path(tempfile.mkdtemp()) / "juliet"
    family_of = {cwe: family for family, (cwes, _) in families.items() for cwe in cwes}
    regions, cases = {}, defaultdict(set)
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        for name in archive.namelist():
            match = case.search(name)
            if not match or match[1] not in family_of:
                continue
            rel = Path(name).name
            text = archive.read(name).decode("utf-8", "replace")
            repo.mkdir(parents=True, exist_ok=True)
            (repo / rel).write_text(text)
            kinds, kind = [], None
            for line in text.splitlines():
                method = function.match(line)
                if method:
                    kind = kind_of(method[1].lower())
                kinds.append(kind)
            regions[rel] = (family_of[match[1]], kinds)
            cases[family_of[match[1]]].add(rel)
    report = scan(repo, "juliet", local)
    hits = defaultdict(set)
    for f in report["findings"]:
        if f["scope"] != "sast:juliet" or f["file"] not in regions:
            continue
        family, kinds = regions[f["file"]]
        kind = kinds[f["line"] - 1] if f["line"] <= len(kinds) else None
        if kind and f["rule_id"] in families[family][1]:
            hits[f["file"]].add(kind)
    scores, disagreements = defaultdict(Counter), []
    for family, files in sorted(cases.items()):
        for rel in sorted(files):
            groups = [family]
            if family in TAINTED and REQUEST_SOURCE.search(rel):
                groups.append(f"{family} (request)")
            for kind in ("bad", "good"):
                if kind not in regions[rel][1]:
                    continue
                hit = kind in hits[rel]
                outcome = ("TP" if hit else "FN") if kind == "bad" else ("FP" if hit else "TN")
                for group in groups:
                    scores[group][outcome] += 1
                if outcome.startswith("F"):
                    disagreements.append(f"{outcome} {family} {rel}")
    return {"scores": {k: dict(v) for k, v in sorted(scores.items())}, "disagreements": disagreements,
            "incomplete": "sast:juliet" in report["failed_scopes"]}


def brakeman_apps(local):
    """Brakeman's tests assert, or rule out, a warning type and message at a file and line of a test app."""
    revision, digest = BRAKEMAN
    data = download("--brakeman", f"https://codeload.github.com/presidentbeef/brakeman/tar.gz/{revision}", digest)
    repo = Path(tempfile.mkdtemp()) / "brakeman"
    tests, files = {}, defaultdict(list)
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for member in archive.getmembers():
            parts = Path(member.name).parts[1:]
            if not member.isfile() or len(parts) < 3 or parts[0] != "test":
                continue
            if parts[1] == "tests":
                tests[parts[2]] = archive.extractfile(member).read().decode()
            elif parts[1] == "apps" and member.name.endswith(".rb"):
                rel = "/".join(parts[3:])
                files[parts[2]].append(rel)
                target = repo / parts[2] / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(archive.extractfile(member).read())
    labels = defaultdict(set)
    for body in tests.values():
        app = re.search(r'run_scan\(?\s*"([^"]+)"', body)
        if not app or app[1] not in files:
            continue
        for match in ASSERTION.finditer(body):
            block = match[2]
            kind = re.search(r':warning_type\s*=>\s*"([^"]+)"', block)
            line = re.search(r":line\s*=>\s*(\d+)", block)
            message = re.search(r":message\s*=>\s*/((?:\\.|[^/\\])*)/", block)
            path = re.search(r':relative_path\s*=>\s*"([^"]+)"', block)
            pattern = re.search(r":file\s*=>\s*/((?:\\.|[^/\\])*)/", block)
            if not (kind and line and message):
                continue
            text = re.sub(r"\\(.)", r"\1", message[1]).lstrip("^")
            if path:
                rel = path[1]
            else:
                candidates = [f for f in files[app[1]] if pattern and re.search(pattern[1], f)]
                if len(candidates) != 1:
                    continue
                rel = candidates[0]
            if not rel.endswith(".rb"):
                continue
            for family, (types, regex, _) in RUBY.items():
                if kind[1] in types and re.search(regex, text):
                    labels[family, f"{app[1]}/{rel}", int(line[1])].add(not match[1])
    report = scan(repo, "brakeman", local)
    found = defaultdict(set)
    for f in report["findings"]:
        if f["scope"] == "sast:brakeman":
            found[f["file"], f["rule_id"]].add(f["line"])
    cases = {key: real.pop() for key, real in labels.items() if len(real) == 1}
    lines = defaultdict(list)
    for family, rel, line in cases:
        lines[family, rel].append(line)
    scores, disagreements, hits = {family: Counter() for family in RUBY}, [], set()
    for family, (_, _, rules) in RUBY.items():
        reported = {(rel, n) for (rel, rule), found_lines in found.items() if rule in rules for n in found_lines}
        for rel, n in reported:
            near = [line for line in lines[family, rel] if abs(line - n) <= 2]
            if near:
                hits.add((family, rel, min(near, key=lambda line: (abs(line - n), line))))
            else:
                scores[family]["unlabelled"] += 1
    for (family, rel, line), real in sorted(cases.items()):
        hit = (family, rel, line) in hits
        outcome = ("TP" if hit else "FN") if real else ("FP" if hit else "TN")
        scores[family][outcome] += 1
        if outcome.startswith("F"):
            disagreements.append(f"{outcome} {family} {rel}:{line}")
    return {"revision": revision, "scores": {k: dict(v) for k, v in scores.items()},
            "disagreements": disagreements, "incomplete": "sast:brakeman" in report["failed_scopes"]}


def gosec_samples(local):
    """Each gosec CodeSample lists source files and how many issues its rule reports."""
    revision, digest = GOSEC
    data = download("--gosec", f"https://codeload.github.com/securego/gosec/tar.gz/{revision}", digest)
    repo = Path(tempfile.mkdtemp()) / "gosec"
    labels = {}
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for rule in GO:
            body = archive.extractfile(f"gosec-{revision}/testutils/{rule.lower()}_samples.go").read().decode()
            samples = list(go_samples(body))
            assert samples, rule
            for n, (files, errors) in enumerate(samples):
                case = f"{rule}/{n}"
                for k, code in enumerate(files):
                    target = repo / case / f"sample{k}.go"
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(code)
                labels[case] = errors > 0
    report = scan(repo, "gosec", local)
    found = defaultdict(set)
    for f in report["findings"]:
        if f["scope"] == "sast:gosec":
            found[str(Path(f["file"]).parent)].update([f["rule_id"]])
    scores, disagreements = {rule: Counter() for rule in GO}, []
    for case, real in labels.items():
        rule = case.split("/")[0]
        hit = bool(found[case] & GO[rule])
        outcome = ("TP" if hit else "FN") if real else ("FP" if hit else "TN")
        scores[rule][outcome] += 1
        if outcome.startswith("F"):
            disagreements.append(f"{outcome} {case}")
    return {"revision": revision, "scores": {k: dict(v) for k, v in scores.items()},
            "disagreements": disagreements, "incomplete": "sast:gosec" in report["failed_scopes"]}


def go_samples(body):
    """Yield (files, errors) for each CodeSample literal: files are string literals joined with `+`."""
    pos = 0
    while (start := body.find("[]string{", pos)) >= 0:
        pos, files, parts = start + len("[]string{"), [], []
        while body[pos] != "}":
            m = GO_STRING.match(body, pos)
            parts.append(m[1] if m[1] is not None else json.loads(f'"{m[2]}"'))
            pos = m.end()
            if body[pos] in ",}":
                files.append("".join(parts))
                parts = []
                pos += body[pos] == ","
                pos = len(body[:pos]) + len(body[pos:]) - len(body[pos:].lstrip())
            else:
                assert body[pos] == "+", body[pos:pos + 20]
                pos += 1
        m = GO_ERRORS.match(body, pos + 1)
        yield files, int(m[1])
        pos = m.end()


def owasp_benchmark(local):
    """Each BenchmarkTest file is labelled with a category and whether it is a real vulnerability."""
    revision, digest = BENCHMARK
    data = download("--benchmark", f"https://codeload.github.com/OWASP-Benchmark/BenchmarkJava/tar.gz/{revision}",
                    digest)
    repo = Path(tempfile.mkdtemp()) / "benchmark"
    labels = {}
    prefix = "src/main/java/org/owasp/benchmark/testcode/"
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for member in archive.getmembers():
            rel = "/".join(Path(member.name).parts[1:])
            if member.isfile() and rel == "expectedresults-1.2.csv":
                for row in archive.extractfile(member).read().decode().splitlines()[1:]:
                    name, category, real, _ = row.split(",")
                    if category in JAVA:
                        labels[f"{prefix}{name}.java"] = (category, real == "true")
        for member in archive.getmembers():
            rel = "/".join(Path(member.name).parts[1:])
            if member.isfile() and rel in labels:
                target = repo / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(archive.extractfile(member).read())
    report = scan(repo, "benchmark", local)
    found = defaultdict(set)
    for f in report["findings"]:
        if f["scope"] == "sast:benchmark":
            found[f["file"]].add(f["rule_id"])
    scores = {category: Counter() for category in JAVA}
    for rel, (category, real) in labels.items():
        hit = bool(found[rel] & JAVA[category])
        scores[category][("TP" if hit else "FN") if real else ("FP" if hit else "TN")] += 1
    return {"revision": revision, "scores": {k: dict(v) for k, v in scores.items()},
            "incomplete": "sast:benchmark" in report["failed_scopes"]}


def dvwa(local):
    """DVWA's low, medium and high levels keep each flaw; `impossible.php` fixes it."""
    revision, digest = DVWA
    data = download("--dvwa", f"https://codeload.github.com/digininja/DVWA/tar.gz/{revision}", digest)
    repo = Path(tempfile.mkdtemp()) / "dvwa"
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for member in archive.getmembers():
            parts = Path(member.name).parts[1:]
            if (member.isfile() and len(parts) == 4 and parts[0] == "vulnerabilities"
                    and parts[1] in PHP and parts[2] == "source" and parts[3].endswith(".php")):
                target = repo.joinpath(*parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(archive.extractfile(member).read())
    report = scan(repo, "dvwa", local)
    scores, disagreements = {}, []
    for family, rules in PHP.items():
        counts = Counter()
        for level in ("low", "medium", "high", "impossible"):
            rel = f"vulnerabilities/{family}/source/{level}.php"
            if not (repo / rel).exists():
                continue
            hit = any(f["scope"] == "sast:dvwa" and f["file"] == rel and f["rule_id"] in rules
                      for f in report["findings"])
            outcome = ("FP" if hit else "TN") if level == "impossible" else ("TP" if hit else "FN")
            counts[outcome] += 1
            if outcome.startswith("F"):
                disagreements.append(f"{outcome} {family}/{level}")
        scores[family] = dict(counts)
    return {"revision": revision, "scores": scores, "disagreements": disagreements,
            "incomplete": "sast:dvwa" in report["failed_scopes"]}


def ruff_bandit(local):
    revision, digest = RUFF
    data = download("--ruff", f"https://codeload.github.com/astral-sh/ruff/tar.gz/{revision}", digest)
    repo = Path(tempfile.mkdtemp()) / "bandit"
    repo.mkdir()
    cases = {}
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for family in PYTHON:
            member = f"ruff-{revision}/crates/ruff_linter/resources/mdtest/flake8-bandit/{family}.md"
            body = archive.extractfile(member).read().decode()
            code = "\n".join(re.findall(r"^```py\n(.*?)^```$", body, re.M | re.S))
            (repo / f"{family}.py").write_text(code)
            lines = {n.lineno for n in ast.walk(ast.parse(code)) if isinstance(n, ast.Call)}
            positive = set()
            for i, line in enumerate(code.splitlines(), 1):
                prefix, _, comment = line.partition("#")
                if comment.lstrip().startswith(("snapshot:", "error:")) and family in comment:
                    positive.add(i if prefix.strip() else i + 1)
            cases[family] = (lines | positive, positive)
    report = scan(repo, "bandit", local)
    scores, disagreements = {}, []
    for family, (lines, positive) in cases.items():
        hits = {f["line"] for f in report["findings"] if f["scope"] == "sast:bandit"
                and f["file"] == family + ".py" and f["rule_id"] in PYTHON[family]}
        counts = Counter()
        for line in sorted(lines | hits):
            outcome = ("TP" if line in hits else "FN") if line in positive else ("FP" if line in hits else "TN")
            counts[outcome] += 1
            if outcome.startswith("F"):
                disagreements.append(f"{outcome} {family}:{line}")
        scores[family] = dict(counts)
    return {"revision": revision, "scores": scores, "disagreements": disagreements,
            "incomplete": "sast:bandit" in report["failed_scopes"]}


def juice_shop(local):
    data = download("--juice-shop", url, checksum)
    root = Path(tempfile.mkdtemp())
    repo = root / "juice-shop"
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for member in archive.getmembers():
            parts = Path(member.name).parts[1:]
            if member.isfile() and parts and ".." not in parts:
                target = repo.joinpath(*parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(archive.extractfile(member).read())

    report = scan(repo, "juice-shop", local)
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
    return {"revision": revision, "scores": scores, "unlabelled_findings": other, "unparsed_files": len(unparsed)}


def parse_failures(repo):
    rules = Path("/rules.yaml") if Path("/rules.yaml").exists() else Path(__file__).parent.parent / "rules.yaml"
    proc = subprocess.run([os.environ.get("OPENGREP_BIN", "opengrep"), "scan", "--config", rules, "--json", "--quiet", "--no-git-ignore",
                           "--disable-nosem", "--no-rewrite-rule-ids", repo], capture_output=True, text=True)
    errors = json.loads(proc.stdout)["errors"]
    return {Path(e["path"]).resolve().relative_to(repo.resolve()).as_posix() for e in errors if e.get("path")}


if __name__ == "__main__":
    main()
