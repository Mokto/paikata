#!/usr/bin/env python3
"""Check that the oracle's site cases reproduce the recorded baseline reports.

Usage: python3 tests/web/rules/check_sites.py
For every site-<name> case (expected/site-<name>.jsonl), the alert instances in the oracle's alert tree that keep their
message (all of them are in the site's context) must equal the instances of
tests/web/expected/<name>/zap.json. A mismatch means the corpus does not rebuild the history ZAP
scanned (or the scan timing differed), so the case is no evidence for that rule.
"""
import html, json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
bad = 0
for line in (l for f in sorted((HERE / "expected").glob("site-*.jsonl")) for l in f.read_text().splitlines()):
    case = json.loads(line)
    if not case.get("case", "").startswith("site-"):
        continue
    name = case["case"][5:]
    report = json.loads((HERE.parent / "expected" / name / "zap.json").read_text())
    want = sorted((a["pluginid"], a["alertRef"], html.unescape(i["uri"]), i["method"], html.unescape(i["param"]),
                   html.unescape(i["evidence"]))
                  for s in report["site"] for a in s["alerts"] for i in a["instances"])
    got = sorted((str(a["plugin"]), a["ref"], a["uri"], a["method"], a["param"], a["evidence"])
                 for a in case["alerts"] if a["has_message"])
    if got != want:
        bad += 1
        print(f"{case['case']}: oracle-only {sorted(set(got) - set(want))} report-only {sorted(set(want) - set(got))}")
print(f"{bad} site cases differ from the recorded reports")
sys.exit(bad > 0)
