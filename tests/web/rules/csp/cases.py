#!/usr/bin/env python3
"""Writes ../cases/extra-10055.json: crafted rule-level cases for 10055 (ContentSecurityPolicy).

Usage (repository root): python3 tests/web/rules/csp/cases.py && tests/web/rules/oracle.sh cases/extra-10055.json
"""
import json
from pathlib import Path

R = 10055
H = "Content-Type: text/html"
B = "<html>x</html>"
B64 = "jzgBGA4UWFFmpOBq0JpdsySukE1FrEN5bUpoK8Z29fY="


def case(name, headers, body=B, status="200 OK"):
    host = f"{name}.b9-{R}.example"
    return {
        "name": f"extra-{R}-{name}",
        "source": f"crafted for rule {R}: {name}",
        "rules": [R],
        "contexts": [],
        "messages": [{
            "request_header": f"GET http://{host}/ HTTP/1.1\r\n\r\n",
            "request_body": "",
            "response_header": "HTTP/1.1 " + status + "\r\n" + "".join(h + "\r\n" for h in headers) + "\r\n",
            "response_body": body,
            "from_target_host": True,
            "type": 2,
            "tree": "structure",
        }],
    }


def csp(name, policy, *extra, body=B):
    return case(name, [H, f"Content-Security-Policy: {policy}", *extra], body)


def meta(content, equiv="Content-Security-Policy"):
    return f'<html><head><meta http-equiv="{equiv}" content="{content}"></head><body>x</body></html>'


STRICT = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "
          "frame-ancestors 'self'; form-action 'self'")

cases = [
    csp("strict", STRICT),
    csp("default-self", "default-src 'self'"),
    csp("wildcard-star", "default-src *"),
    csp("wildcard-connect", "connect-src *; default-src 'self'; form-action 'none'; frame-ancestors 'self'"),
    csp("nofallback-frame", "connect-src *; default-src 'self'; form-action 'none'"),
    csp("script-unsafe-inline", "default-src 'self'; script-src 'unsafe-inline'"),
    csp("style-unsafe-inline", "default-src 'self'; style-src 'unsafe-inline'; form-action 'none'; frame-ancestors 'none'"),
    csp("inline-nonce", "default-src 'self'; script-src 'unsafe-inline' 'nonce-abc'; style-src 'unsafe-inline' 'nonce-abc'"),
    csp("inline-strict-dynamic", "default-src 'self'; script-src 'unsafe-inline' 'strict-dynamic'; style-src 'unsafe-inline' 'strict-dynamic'"),
    csp("script-unsafe-hashes", f"default-src 'self'; script-src 'unsafe-hashes' 'sha256-{B64}'"),
    csp("style-unsafe-hashes", "default-src 'self'; style-src 'unsafe-hashes' 'sha256-xyz4zkCjuC3lZcD2UmnqDG0vurmq12W/XKM5Vd0+MlQ='"),
    csp("default-unsafe-hashes", f"default-src 'unsafe-hashes' 'sha256-{B64}'"),
    csp("unsafe-hashes-no-hash", "default-src 'self'; script-src 'unsafe-hashes'"),
    csp("script-unsafe-eval", "default-src 'self'; script-src 'unsafe-eval'"),
    csp("default-unsafe-eval", "default-src 'self' 'unsafe-eval'; frame-ancestors 'none'; form-action 'none'"),
    csp("script-src-elem-only", "script-src-elem 'unsafe-inline' *; style-src-elem 'unsafe-inline'"),
    csp("sandbox-scripts", "sandbox; script-src 'unsafe-inline' *; form-action *"),
    csp("sandbox-allow", "sandbox allow-scripts allow-forms; script-src 'unsafe-inline' *; form-action *"),
    csp("navigate-to", "default-src 'self'; frame-ancestors 'none'; navigate-to *"),
    csp("navigate-redirects", "default-src 'self'; frame-ancestors 'none'; navigate-to 'unsafe-allow-redirects' http:"),
    csp("schemes", "default-src https:; frame-ancestors http:; form-action ws:"),
    csp("hosts", "default-src *.owasp.org; frame-ancestors http://*.owasp.org:80; form-action *.owasp.org:443 'self'"),
    csp("host-paths", "default-src http://*.owasp.org/ https://*.owasp.org/x; img-src *.org:*"),
    csp("connect-ws", "default-src 'self'; connect-src ws: wss://*.owasp.org"),
    csp("worker-fallback", "default-src 'self'; child-src *; worker-src 'self'"),
    csp("errors", "default-src none; report-to csp-endpoint "),
    csp("errors-mixed", "default-src 'self' 'self' foo! 'nonce-$$'; script-src 'unsafe-redirect'; x-y z; report-uri /a /a; plugin-types a/b"),
    csp("info-only", "default-src 'self'; frame-ancestors 'none'; form-action 'none'; report-uri /r /r",),
    csp("dupe-directives", "Default-Src 'self'; default-src *; SCRIPT-SRC 'unsafe-inline'; script-src 'self'"),
    csp("trusted-types", "default-src 'self'; trusted-types * foo 'allow-duplicates'; require-trusted-types-for script"),
    csp("empty", ""),
    csp("only-semicolons", " ; ;; "),
    csp("only-commas", ",, ,"),
    csp("list-two", "default-src 'self', script-src 'unsafe-inline' 'unsafe-eval'"),
    csp("list-intersect", "script-src 'unsafe-inline', default-src 'self'"),
    csp("list-errors", "default-src x!, script-src 'unsafe-inline', y"),
    csp("list-1001", ",".join(["img-src *"] * 1001)),
    case("two-headers", [H, "Content-Security-Policy: default-src 'self'", "Content-Security-Policy: script-src 'unsafe-inline'"]),
    case("two-headers-hashes", [H, f"Content-Security-Policy: script-src 'unsafe-hashes' 'sha256-{B64}' 'sha256-abc'",
                                f"Content-Security-Policy: default-src 'unsafe-hashes' 'sha256-abc'"]),
    case("two-headers-hashes-disjoint", [H, f"Content-Security-Policy: script-src 'unsafe-hashes' 'sha256-{B64}'",
                                         "Content-Security-Policy: script-src 'unsafe-hashes' 'sha256-abc'"]),
    case("two-headers-eval", [H, "Content-Security-Policy: script-src 'unsafe-eval'", "Content-Security-Policy: img-src *"]),
    case("two-headers-eval-blocked", [H, "Content-Security-Policy: script-src 'unsafe-eval'", "Content-Security-Policy: default-src 'self'"]),
    case("two-headers-errors", [H, "Content-Security-Policy: default-src x!", "Content-Security-Policy: default-src x!"]),
    case("header-lower", [H, "content-security-policy: default-src *"]),
    case("header-upper", [H, "CONTENT-SECURITY-POLICY: script-src 'unsafe-inline'"]),
    case("report-only-first", [H, "Content-Security-Policy-Report-Only: default-src *", "content-security-policy: default-src *"]),
    case("report-only-alone", [H, "Content-Security-Policy-Report-Only: default-src *"]),
    case("xcsp", [H, "X-Content-Security-Policy: default-src 'self'"]),
    case("xcsp-with-csp", [H, "x-content-security-policy: default-src 'self'", f"Content-Security-Policy: {STRICT}"]),
    case("xwebkit", [H, "X-WebKit-CSP: default-src 'self'"]),
    case("xwebkit-with-csp", [H, f"Content-Security-Policy: {STRICT}", "X-WEBKIT-CSP: a", "X-WebKit-CSP: b"]),
    case("x-both", [H, "X-WebKit-CSP: b", "X-Content-Security-Policy: a", "X-Content-Security-Policy: c"]),
    case("x-empty", [H, "X-Content-Security-Policy:", "X-WebKit-CSP:"]),
    case("not-html", ["Content-Type: text/plain", "Content-Security-Policy: default-src *", "X-WebKit-CSP: a"]),
    case("no-ctype", ["Content-Security-Policy: default-src *"]),
    case("redirect", [H, "Content-Security-Policy: default-src *"], status="302 Found"),
    case("server-error", [H, "Content-Security-Policy: script-src 'unsafe-inline'"], status="500 Error"),
    csp("non-ascii", "default-src \u2018self\u2019 'unsafe-eval' 'unsafe-inline' www.example.net;"),
    csp("non-ascii-latin1", "default-src caf\u00e9.example"),
    csp("non-ascii-emoji", "default-src \U0001F600"),
    csp("non-ascii-control", "default-src 'self'\u0001\u007f \u00a0x"),
    case("non-ascii-then-valid", [H, "Content-Security-Policy: default-src \u00e9", "Content-Security-Policy: script-src 'unsafe-inline'"]),
    csp("sha-short", "script-src 'sha'"),
    csp("sha256-bare", "default-src *; script-src 'sha256'"),
    case("sha-after-xcsp", [H, "X-Content-Security-Policy: a", "Content-Security-Policy: script-src 'unsafe-inline'",
                            "Content-Security-Policy: style-src 'sha25'"]),
    case("sha-second-header", [H, "Content-Security-Policy: default-src x!", "Content-Security-Policy: script-src 'sha2'"]),
    csp("port-overflow", "img-src *.owasp.org:99999999999"),
    case("port-overflow-then-valid", [H, "Content-Security-Policy: default-src x!; img-src a:99999999999",
                                      "Content-Security-Policy: script-src 'unsafe-inline'"]),
    case("long-s-header", [H, "content-\u017fecurity-policy: default-src *"]),
    case("long-s-errors", [H, "content-\u017fecurity-policy: default-src x!"]),
    case("long-s-xcsp", [H, "x-content-\u017fecurity-policy: a"]),
    case("dotless-i-webkit", [H, "X-WebK\u0131t-CSP: a", f"Content-Security-Policy: {STRICT}"]),
    case("meta-only", [H], meta("default-src 'self'")),
    case("meta-wildcard", [H], meta("default-src *; script-src 'unsafe-inline' 'unsafe-eval'")),
    case("meta-bad-sandbox", [H], meta("default-src 'self'; sandbox")),
    case("meta-bad-frame-ancestors", [H], meta(
        "default-src 'self'; script-src 'self' storage.googleapis.com cdn.temasys.io cdn.tiny.cloud "
        "*.google-analytics.com; style-src 'self' *.googleapis.com; font-src 'self' data: *.googleapis.com "
        "fonts.gstatic.com; frame-ancestors 'none'; worker-src 'self'; form-action 'none'")),
    case("meta-bad-report-uri", [H], meta("default-src 'self'; report-uri /r", equiv="content-SECURITY-policy")),
    case("meta-sandbox-scripts", [H], meta("sandbox; script-src 'unsafe-inline' *; form-action *; frame-ancestors *")),
    case("meta-errors", [H], meta("default-src x! 'self' 'self'")),
    case("meta-comma", [H], meta("default-src 'self', script-src *")),
    case("meta-non-ascii", [H], meta("default-src \u2018self\u2019")),
    case("meta-non-ascii-entity", [H], meta("default-src &#8216;self&#8217;")),
    case("meta-non-ascii-header", [H, "Content-Security-Policy: default-src 'self'"], meta("img-src caf\u00e9")),
    case("meta-entities", [H], meta("default-src &apos;self&apos; &amp; *; frame-ancestors &#39;none&#39;")),
    case("meta-blank-content", [H], meta("   ")),
    case("meta-no-content", [H], '<meta http-equiv="Content-Security-Policy">'),
    case("meta-blank-equiv", [H], '<meta http-equiv=" " content="default-src *"><meta http-equiv="" content="x">'),
    case("meta-equiv-spaces", [H], meta("default-src *", equiv=" Content-Security-Policy ")),
    case("meta-report-only", [H], meta("default-src *", equiv="Content-Security-Policy-Report-Only")),
    case("meta-other-equiv", [H], '<meta http-equiv="refresh" content="0"><meta http-equiv="X-UA-Compatible" content="IE=edge">'),
    case("meta-unquoted", [H], "<meta http-equiv=content-security-policy content=default-src>"),
    case("meta-sha-short", [H, "X-WebKit-CSP: a"], meta("script-src 'sha'")),
    case("meta-two", [H], meta("default-src 'self'") + meta("script-src 'unsafe-inline'")),
    case("meta-and-header", [H, "Content-Security-Policy: script-src 'unsafe-inline'"], meta("default-src 'self'")),
    case("meta-and-header-empty", [H, "Content-Security-Policy: ;"], meta("script-src 'unsafe-inline'")),
    case("meta-and-two-headers", [H, "Content-Security-Policy: default-src *", "Content-Security-Policy: img-src *, font-src *"],
         meta("script-src 'unsafe-eval'")),
    case("meta-in-comment", [H], "<!-- " + meta("default-src *") + " -->"),
    case("meta-in-script", [H], "<script>var s = '" + meta("default-src *") + "';</script>"),
    case("meta-in-body", [H], "<html><body><p>" + meta("default-src *") + "</p></body></html>"),
    case("meta-not-html", ["Content-Type: application/json"], meta("default-src *")),
    case("meta-xhtml", ["Content-Type: application/xhtml+xml"], meta("default-src *")),
]

names = [c["name"] for c in cases]
assert len(names) == len(set(names)), "duplicate names"
out = Path(__file__).resolve().parent.parent / "cases" / f"extra-{R}.json"
out.write_text(json.dumps(cases, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
print(f"{out}: {len(cases)} cases")
