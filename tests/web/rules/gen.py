#!/usr/bin/env python3
"""Write the passive-rule corpus: tests/web/rules/cases/{site-<site>,rule-<pluginId>}.json.

Usage (repository root): python3 tests/web/rules/gen.py

A case is the history one ZAP session holds when its passive scanner runs: an ordered list of
messages as `HistoryReference` stores them. Sources:
- site-<site>.json: one recorded whole-site baseline run, rebuilt from
  tests/web/expected/<site>/requests.jsonl and tests/web/sites/<site> exactly as tests/web/server.py
  answered and the spider stored them;
- rule-<pluginId>.json: the inputs of the upstream unit tests of that rule (upstream.jsonl, written
  by materialize.sh) that the oracle can reproduce, then the crafted inputs of crafted.py.
Unit tests left out, and why, go to skipped.txt. Expected answers come only from the oracle
(oracle.sh), never from the tests' assertions.
"""
import base64, json, sys
from pathlib import Path
from urllib.parse import quote

HERE = Path(__file__).resolve().parent
WEB = HERE.parent
sys.path.insert(0, str(HERE))

TYPE_SPIDER = 2
ORIGIN = "http://127.0.0.1:8081"
# The automation plan's context (`Passive::run`): urls [origin + "/"], include regex url + ".*".
SITE_CONTEXT = {"name": "site", "include": [ORIGIN + "/.*"]}


def body(data: bytes):
    """Bodies are JSON strings when valid UTF-8, else {"base64": ...}."""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return {"base64": base64.b64encode(data).decode()}


def message(request_header, response_header, response_body=b"", request_body=b"",
            kind=TYPE_SPIDER, tree="structure", from_target_host=True):
    return {"type": kind, "tree": tree, "from_target_host": from_target_host,
            "request_header": request_header, "request_body": body(request_body),
            "response_header": response_header, "response_body": body(response_body)}


def served(site: Path, method: str, target: str):
    """What tests/web/server.py sends, as ZAP's network add-on stores it (status line, then the
    header fields in order with `name: value`; it appends Content-Length when missing)."""
    path = site / (quote(target, safe="") + ".http")
    if not path.is_file():
        path = site / "404.http"
    raw = path.read_bytes() if path.is_file() else \
        b"HTTP/1.1 404 Not Found\nContent-Type: text/plain\nContent-Length: 9\n\nNot Found"
    head, _, data = raw.partition(b"\n\n")
    lines = head.decode("utf-8", "replace").split("\n")
    fields = [(n, v.lstrip()) for n, sep, v in (l.partition(":") for l in lines[1:]) if sep]
    if not any(n.lower() in ("content-length", "transfer-encoding") for n, _ in fields):
        fields.append(("Content-Length", str(len(data))))
    if method == "HEAD":
        data = b""
    return "".join(f"{l}\r\n" for l in [lines[0]] + [f"{n}: {v}" for n, v in fields]) + "\r\n", data


def site_case(name: str):
    site, log = WEB / "sites" / name, WEB / "expected" / name / "requests.jsonl"
    requests = [json.loads(l) for l in log.read_text().splitlines()]
    # The job's own request (non-empty user-agent) follows redirects: one history record with
    # the first request and the last response. Spider requests send an empty user-agent.
    job = 1
    while job < len(requests) and dict(requests[job]["headers"]).get("user-agent"):
        job += 1
    exchanges = [(requests[0], requests[job - 1], "job")] + [(r, r, "structure") for r in requests[job:]]
    messages = []
    for req, last, tree in exchanges:
        head = f"{req['method']} {ORIGIN}{req['target']} HTTP/1.1\r\n" + \
            "".join(f"{n}: {v}\r\n" for n, v in req["headers"]) + "\r\n"
        response_header, response_body = served(site, last["method"], last["target"])
        messages.append(message(head, response_header, response_body,
                                req["body"].encode("latin-1"), tree=tree))
    return {"name": f"site-{name}", "source": f"tests/web/sites/{name}", "rules": [],
            "contexts": [SITE_CONTEXT], "messages": messages}


# ---------------------------------------------------------------- unit test inputs

THRESHOLD_OK = {"MEDIUM", "DEFAULT"}
# Rule setters whose argument here equals the rule's default (an empty configuration or list).
DEFAULT_SETTERS = {"setCsrfIgnoreList", "setCSRFIgnoreAttName", "setCSRFIgnoreAttValue"}
# Environment the oracle reproduces as the test mocks it: no contexts (so no users and every
# technology), ZAP's standard parameter parsers, test-framework wiring, a static cache reset and
# default payload providers.
HARMLESS_NOTES = [r"(given|when)\(model\.getSession\(\)\)\.(willReturn|thenReturn)\(session\)",
                  r"(given|when)\(session\.getContextsForUrl\(anyString\(\)\)\)\.(willReturn|thenReturn)\("
                  r"(Collections\.emptyList\(\)|Arrays\.asList\(\))\)",
                  r"given\(passiveScanData\.getTechSet\(\)\)\.willReturn\(TechSet\.getAllTech\(\)\)",
                  r"given\(session\.get(Url|Form)ParamParser\(any\(\)\)\)\.willReturn\(spp\)",
                  r"given\(extensionLoader\.getExtension\(ExtensionAuthhelper\.class\)\)\.willReturn\(extAuth\)",
                  r"(model|extensionLoader) = mock\((Model|ExtensionLoader)\.class.*", r"mock\((Model|Session)\.class.*",
                  r"Model\.setSingletonForTesting\(model\)", r"Control\.initSingletonForTesting\(model, extensionLoader\)",
                  r"Constant\.messages = mock\(I18N\.class\)", r"ServerSideVersionScanRule\.clear\(\)",
                  r"\w+\.setPayloadProvider\(null\)"]
# passiveScanData's status predicates, as the real helper evaluates them without custom pages.
STATUS = {"isPage200": lambda c: c == 200, "isClientError": lambda c: 400 <= c < 500,
          "isServerError": lambda c: 500 <= c < 600, "isPage404": lambda c: c == 404,
          "isPage500": lambda c: c == 500}


# HttpRequestHeader / HttpResponseHeader start-line patterns (Matcher.find, CASE_INSENSITIVE, ASCII).
REQUEST_LINE = r"(\w+) +([^\r\n]+) +(HTTP/\d+(?:\.\d+)?)"
STATUS_LINE = r"(HTTP/\d+(?:\.\d+)?) +(\d{3}) *([^\x00-\x1f\r\n]*)"


def unstorable(messages):
    """Why ZAP cannot rebuild these messages from its history table (None when it can): the test
    built a header the network never yields, e.g. `new HttpRequestHeader()` + setURI (no method)
    or a response header never set (`HTTP/1.0 0`)."""
    import re
    for i, m in enumerate(messages):
        for kind, pattern, head in ("request", REQUEST_LINE, m["request_header"]),\
                ("response", STATUS_LINE, m["response_header"]):
            line = re.split(r"\r?\n", head, maxsplit=1)[0]
            if not re.search(pattern, line, re.I | re.A):
                return f"message {i}: {kind} line {line!r} is not one ZAP can store"
    return None


def status(message):
    line = message["response_header"].split("\r\n", 1)[0].split(" ")
    return int(line[1]) if len(line) > 1 and line[1].isdigit() else None


def skip_reason(run):
    """Why the oracle cannot reproduce the test's scenario (None when it can)."""
    import re
    for call in run["rule_calls"]:
        name, args = call[0], call[1:]
        if name == "setAlertThreshold":
            if args[0] not in THRESHOLD_OK:
                return f"threshold {args[0]}"
        elif name == "setConfig":
            if args != ["org.zaproxy.zap.utils.ZapXmlConfiguration@"]:
                return f"rule.setConfig({args[0]})"
        elif name in DEFAULT_SETTERS:
            if args != [""]:
                return f"rule.{name}({args[0]!r})"
        elif name not in ("setModel", "setHelper", "setPassiveScanActions"):
            return f"rule.{name}"
    for note in run["notes"]:
        m = re.fullmatch(r"given\(passiveScanData\.(\w+)\(any\(\)\)\)\.willReturn\((true|false)\)", note)
        if m and m.group(1) in STATUS:
            codes = [status(x) for x in run["messages"]]
            if all(c is not None and STATUS[m.group(1)](c) == (m.group(2) == "true") for c in codes):
                continue
            return f"mocked helper inconsistent with the message: {note}"
        if not any(re.fullmatch(h, note) for h in HARMLESS_NOTES):
            return f"mocked/configured environment: {note}"
    return None


def unit_cases():
    """Cases from upstream.jsonl (materialize.sh) grouped by plugin id, plus the skip report."""
    groups, report = {}, []
    rows = [json.loads(l) for l in (HERE / "upstream.jsonl").read_text().splitlines()]
    for r in rows:
        test = f"{r['class']}.{r['test']}" + (f"[{r['set']}]" if r["params"] or r["set"] else "")
        if not r["scans"]:
            continue
        if r["error"]:
            report.append((r["plugin"], test, "not in corpus: " + r["error"].split("\n")[0][:160]))
            continue
        if not r["messages"]:
            continue
        invalid = unstorable(r["messages"])
        if invalid:
            report.append((r["plugin"], test, "not in corpus: " + invalid))
            continue
        # A skipped test's scenario (threshold, configuration, mocks) is not reproduced, but its
        # messages are still inputs: the case keeps them, labelled, with ZAP's default answer.
        reason = skip_reason(r)
        if reason:
            report.append((r["plugin"], test, "input kept, scenario skipped: " + reason))
        messages = [dict(m, type=TYPE_SPIDER, tree="structure", from_target_host=True) for m in r["messages"]]
        source = f"{r['class']}.java {r['test']}" + (f" {r['params']}" if r["params"] else "")
        if reason:
            source += f" (input only; not the test's scenario: {reason})"
        groups.setdefault(r["plugin"], []).append(
            {"name": f"rule-{r['plugin']}-{test}", "source": source, "rules": [r["plugin"]],
             "contexts": [], "messages": messages})
    return groups, report


def write(path: Path, cases):
    path.write_text(json.dumps(cases, indent=1, ensure_ascii=False) + "\n")


def main():
    out = HERE / "cases"
    out.mkdir(exist_ok=True)
    for stale in out.glob("*.json"):
        stale.unlink()
    files = {}
    # Raw-wire sites (net-*, *.raw served by net-server.py) are left out: rebuilding the message
    # ZAP stored needs the HC5 parsing edge cases.
    for s in sorted(p.name for p in (WEB / "sites").iterdir() if any(p.glob("*.http"))):
        files[f"site-{s}"] = [site_case(s)]
    groups, report = unit_cases()
    import crafted
    for rule, cases in crafted.cases().items():
        groups.setdefault(rule, []).extend(cases)
    for rule, cases in groups.items():
        files[f"rule-{rule}"] = cases
    names = [c["name"] for cs in files.values() for c in cs]
    dup = {n for n in names if names.count(n) > 1}
    assert not dup, f"duplicate case names {sorted(dup)}"
    bad = [c["name"] for cs in files.values() for c in cs if unstorable(c["messages"])]
    assert not bad, f"messages ZAP cannot store: {bad}"
    for name, cases in files.items():
        write(out / f"{name}.json", cases)
    (HERE / "skipped.txt").write_text(
        "# Upstream unit tests whose scenario the corpus does not reproduce (written by gen.py).\n"
        "# 'not in corpus': the translation or ZAP failed to build its messages (mocks, test-only\n"
        "# classes, helpers called directly) or the test built a message ZAP cannot store from the\n"
        "# network (no request method, response header never set). 'input kept': the messages are a case, but the\n"
        "# threshold, configuration or mock the test relies on is not; ZAP's default answer applies.\n"
        + "".join(f"{p} {t}: {why}\n" for p, t, why in sorted(report, key=lambda x: (str(x[0]), x[1]))))
    print(f"{len(files)} case files, {len(names)} cases ({sum(len(c) for c in groups.values())} rule cases); "
          f"{len(report)} unit tests listed in skipped.txt")


if __name__ == "__main__":
    main()
