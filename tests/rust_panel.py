"""Frozen synthetic Rust panels. Only scan the examples, never build them."""

import json
import subprocess
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

GIT = "/test-python/bin/git" if Path("/test-python/bin/git").is_file() else "git"


categories = {
    "old_calls": {"md5"}, "weak_hash": {"md5", "sha1"}, "archive_name": {"archive-path"}, "outbound_url": {"ssrf"},
    "session_key": {"weak-secret-randomness"}, "path": {"path-traversal"}, "logs": {"credential-log"},
    "jwt": {"jwt-expiration", "jwt-signature"}, "command": {"command-program", "shell-injection"},
    "tls": {"reqwest-certificates", "reqwest-hostnames"}, "sql": {"sql-injection"},
    "unsafe_init": {"uninitialized-vector", "assume-uninitialized"}, "temp_file": {"predictable-temp-file"},
    "null_slice": {"null-slice"}, "slice_length": {"unchecked-slice-length"},
}
for rule in ("path-traversal", "sql-injection", "ssrf", "command-program", "uninitialized-value",
             "uninitialized-vector"):
    categories[rule] = {rule}
for alias, category in {"reqwest": "outbound_url", "sqlx": "sql", "tokio_command": "command", "file_path": "path",
                        "secret_log": "logs", "random_secret": "session_key", "memory_init": "unsafe_init"}.items():
    categories[alias] = categories[category]


def scan(sources):
    with tempfile.TemporaryDirectory() as work:
        repo = Path(work) / "repo"
        repo.mkdir()
        for i, source in enumerate(sources):
            (repo / f"{i:02}.rs").write_bytes(source)
        for args in [["init", "-q", "--template="], ["add", "."],
                     ["-c", "user.name=Fixture", "-c", "user.email=test@example.invalid", "commit", "-qm", "fixture"]]:
            subprocess.run([GIT, *args], cwd=repo, check=True)
        out = Path(work) / "out"
        subprocess.run(["paikata", "scan", repo, "--offline", "--out", out], check=True)
        return json.loads((out / "findings.json").read_bytes())


def measure(panel, misses):
    cases = json.loads(Path(__file__).with_name(f"rust-{panel}.json").read_bytes())
    report = scan((case["src"] + "\n").encode() for case in cases)
    assert not report["failed_scopes"], report["failed_scopes"]
    found = defaultdict(list)
    for row in report["findings"]:
        if row["scope"].startswith("sast:"):
            found[row["file"]].append(row["rule_id"].removeprefix("rust-"))
    counts = Counter()
    disagreements = {}
    for i, case in enumerate(cases):
        rules = found[f"{i:02}.rs"]
        assert set(rules) <= categories[case["category"]], (panel, i, rules)
        outcome = ("tp" if rules else "fn") if case["positive"] else ("fp" if rules else "tn")
        counts[outcome] += 1
        if outcome.startswith("f"):
            disagreements[i] = outcome
    tp = counts["tp"]
    print(panel, dict(counts), "incomplete=0", "precision", tp / (tp + counts["fp"]), "recall", tp / (tp + counts["fn"]))
    assert disagreements == {i: "fn" for i in misses}, disagreements


if __name__ == "__main__":
    measure("blind", {0})
    measure("reserve", set())
    measure("validation", set())
    measure("bounds", {0, 3, 4, 7, 8, 11})
    measure("raw", {3, 5})
    measure("audit", {12, 14})
    measure("helpers", set())
    measure("templates", {18, 19})
    measure("syntax", set())
    measure("returns", set())
    measure("post", {19})
