#!/usr/bin/env python3
"""Writes corpus.json: the policy strings oracle.js parses with htmlunit-csp 5.6.0 (ZAP 10055).

Usage (repository root): python3 tests/web/rules/csp/gen.py && tests/web/rules/csp/oracle.sh
Hand-written edge cases first, then seeded random mutations built from the same token pools.
"""
import json
import random
from pathlib import Path

HOST = "7963124546083337415.owasp.org"

FETCH = ["child-src", "connect-src", "default-src", "font-src", "frame-src", "img-src",
         "manifest-src", "media-src", "object-src", "prefetch-src", "script-src-attr", "script-src",
         "script-src-elem", "style-src-attr", "style-src", "style-src-elem", "worker-src"]
OTHER = ["base-uri", "block-all-mixed-content", "form-action", "frame-ancestors", "navigate-to",
         "plugin-types", "report-to", "referrer", "report-uri", "sandbox", "trusted-types",
         "require-trusted-types-for", "upgrade-insecure-requests"]
ODD_NAMES = ["Script-Src", "DEFAULT-SRC", "x-unknown", "foo", "script_src", "script-src!", "a.b",
             "'self'", "*", "-", "0", "img-src/", "frame-ancestors'", "SANDBOX", "Report-URI"]
KEYWORDS = ["'self'", "'none'", "'unsafe-inline'", "'unsafe-eval'", "'strict-dynamic'",
            "'unsafe-hashes'", "'report-sample'", "'unsafe-allow-redirects'", "'wasm-unsafe-eval'",
            "'unsafe-redirect'", "'unsafe-hashed-attributes'", "'SELF'", "'Unsafe-Inline'",
            "'UNSAFE-EVAL'", "'NONE'", "'Unsafe-Hashes'", "'foo'", "''", "'", "'self", "self'"]
UNQUOTED = ["self", "none", "unsafe-inline", "unsafe-eval", "unsafe-redirect", "strict-dynamic",
            "unsafe-hashes", "report-sample", "unsafe-allow-redirects", "wasm-unsafe-eval", "Self",
            "NONE"]
B64 = "jzgBGA4UWFFmpOBq0JpdsySukE1FrEN5bUpoK8Z29fY="
NONCES = ["'nonce-abc'", "'nonce-abc=='", "'NONCE-Abc'", "'nonce-'", "'nonce-$$$'", "'nonce-$a$'",
          "'nonce-abc", "nonce-abc", "'nonce-a b'", "'nonce-ab=c'", "'nonce-_-'", "'nonce-'''"]
HASHES = [f"'sha256-{B64}'", f"'SHA256-{B64}'", f"'sha384-{B64}'", f"'sha512-{B64}'",
          "'sha256-abc'", "'sha256-ab_c-'", "'sha256-'", "'sha256'", "'sha'", "'sha2'", "'sha25'",
          "'sha1-abc'", "'sha256xabc'", "'sha256-!!!'", "'sha256-!a!'", f"'sha256-{B64}",
          "'sha384-" + "A" * 64 + "'", "'sha512-" + "B" * 88 + "'", "'sha512-" + "B" * 87 + "'",
          "'sha256-xyz4zkCjuC3lZcD2UmnqDG0vurmq12W/XKM5Vd0+MlQ='"]
SCHEMES = ["http:", "https:", "HTTP:", "ws:", "wss:", "data:", "blob:", "ftp:", "a+b.c-d:", "1http:",
           "http", "javascript:", "mediastream:", "filesystem:", "http::", "x:"]
HOSTS = ["*", "*.owasp.org", "*.org", "*.OWASP.org", HOST, HOST.upper(), "example.com",
         "http://*.owasp.org", "https://*.owasp.org", "HTTPS://*.owasp.org", "ws://*.owasp.org",
         "wss://*.owasp.org", "ftp://*.owasp.org", "http://" + HOST, "https://" + HOST + ":443",
         "http://" + HOST + ":80", "http://" + HOST + ":080", "http://" + HOST + ":8080",
         "*.owasp.org:*", "*.owasp.org:443", "*.owasp.org:80", "https://*.owasp.org:80",
         "*.owasp.org/", "*.owasp.org/path", "*.owasp.org/path/", "*.owasp.org/%zz/",
         "*.owasp.org?q", "*.owasp.org#f", "*.owasp.org/a?b#c", "http://*", "https://*", "*:*",
         "*:80", "*.owasp.org:99999999999", "*.owasp.org:2147483647", "*.owasp.org:2147483648",
         "*rg", "**.org", "*.", ".owasp.org", "owasp..org", "a_b.com", "127.0.0.1", "[::1]",
         "localhost:3000", "http://", "://x", "x://y", "example.com:", "example.com:abc",
         "example.com/a b", "example.com/(x)", "example.com/a;b", "*.owasp.org/@:!",
         "data:image/png", "*.owasp.org:0", "http://*.owasp.org:*/x/"]
SANDBOX = ["allow-downloads", "allow-forms", "allow-modals", "allow-orientation-lock",
           "allow-pointer-lock", "allow-popups", "allow-popups-to-escape-sandbox",
           "allow-presentation", "allow-same-origin", "allow-scripts",
           "allow-storage-access-by-user-activation", "allow-top-navigation",
           "allow-top-navigation-by-user-activation", "ALLOW-SCRIPTS", "'allow-scripts'",
           "allow-foo"]
TT = ["'none'", "'allow-duplicates'", "*", "policy1", "my-policy#=_/@.%", "'foo'", "bad!name",
      "'ALLOW-DUPLICATES'", "Policy1", "'none"]
RTT = ["'script'", "'SCRIPT'", "script", "'foo'", "'script"]
MEDIA = ["application/pdf", "Application/PDF", "*/*", "text/*", "application", "a/b/c",
         "app{x}/y~z", "/x", "x/"]
REPORT = ["endpoint", "a!#$%&'*+-.^_`|~9", "a,b", "a/b", "/csp", "https://r.example/x", "x y"]
WS = [" ", "\t", "\n", "\r", "\f", "\r\n", "  \t "]
NON_WS = ["\u000b", "\u00a0", "\u2003", "\u0085", "\u3000"]
NON_ASCII = ["\u2018self\u2019", "\u00e9", "caf\u00e9.com", "\u00a0", "\U0001F600", "\uff07self\uff07",
             "\u0000", "\u007f"]

VALUES = KEYWORDS + UNQUOTED + NONCES + HASHES + SCHEMES + HOSTS


def hand():
    c = ["", " ", ";", ";;", ",", ",,", " , ", "; ;", "\t\n\r\f ", "\u000b",
         "default-src 'self'", "default-src", "default-src ;", "script-src 'unsafe-inline'",
         "style-src 'unsafe-inline'", "script-src 'unsafe-eval'", "default-src 'unsafe-eval'",
         "default-src 'self'; script-src 'unsafe-eval'",
         f"default-src 'self'; script-src 'unsafe-hashes' 'sha256-{B64}'",
         "default-src 'self'; style-src 'unsafe-hashes' 'sha256-xyz4zkCjuC3lZcD2UmnqDG0vurmq12W/XKM5Vd0+MlQ='",
         "default-src none; report-to csp-endpoint ",
         "connect-src *; default-src 'self'; form-action 'none'; frame-ancestors 'self'",
         "connect-src *; default-src 'self'; form-action 'none'",
         "\"default-src \u2018self\u2019 'unsafe-eval' 'unsafe-inline' www.example.net;\"",
         "default-src 'self'; script-src 'self' storage.googleapis.com cdn.temasys.io cdn.tiny.cloud "
         "*.google-analytics.com; style-src 'self' *.googleapis.com; font-src 'self' data: "
         "*.googleapis.com fonts.gstatic.com; frame-ancestors 'none'; worker-src 'self'; form-action 'none'",
         "default-src 'none'; script-src 'self'; connect-src 'self'; img-src 'self'; style-src 'self'; "
         "frame-ancestors 'self'; form-action 'self'",
         "default-src 'self' 'none'", "default-src 'none' 'self'", "frame-ancestors 'none' 'self'",
         "frame-ancestors", "frame-ancestors 'self' 'self' * * http: http:",
         "frame-ancestors 'unsafe-inline' 'nonce-abc' 'sha256-abc' self foo!",
         "script-src 'self' 'self' * * 'unsafe-inline' 'unsafe-inline'",
         "script-src 'strict-dynamic' 'unsafe-inline'", "script-src 'nonce-abc' 'unsafe-inline'",
         f"script-src 'sha256-{B64}' 'unsafe-inline'", "script-src-elem 'unsafe-inline'",
         "script-src-attr 'unsafe-inline'", "style-src-elem 'unsafe-inline'",
         "sandbox", "sandbox allow-scripts", "sandbox allow-forms", "sandbox allow-scripts allow-forms",
         "sandbox; script-src 'unsafe-inline'", "sandbox allow-scripts; script-src 'unsafe-inline'",
         "block-all-mixed-content", "block-all-mixed-content x", "block-all-mixed-content; block-all-mixed-content x",
         "upgrade-insecure-requests", "upgrade-insecure-requests 1", "upgrade-insecure-requests; Upgrade-Insecure-Requests",
         "report-to", "report-to a b", "report-to a/b", "report-to a; report-to b", "report-to a b; report-to c",
         "report-to x/; report-to y", "referrer no-referrer; referrer x", "report-uri", "report-uri /a /a /b",
         "report-uri /a; report-uri /b", "plugin-types", "plugin-types application/pdf application/PDF */* x",
         "plugin-types a; plugin-types b", "trusted-types", "trusted-types 'none' foo",
         "trusted-types * * foo foo 'allow-duplicates' 'allow-duplicates' 'none' 'none' 'x' b!",
         "trusted-types 'allow-duplicates'", "trusted-types *", "trusted-types a; trusted-types b",
         "require-trusted-types-for", "require-trusted-types-for 'script' 'script' script 'x'",
         "require-trusted-types-for a; require-trusted-types-for 'script'",
         "navigate-to 'none'", "navigate-to *", "navigate-to 'unsafe-allow-redirects' *",
         "navigate-to 'unsafe-allow-redirects'", "navigate-to http:; form-action 'none'",
         "form-action *; form-action 'none'", "base-uri 'self'; base-uri *", "prefetch-src *",
         "prefetch-src 'self'; prefetch-src x", "Script-Src x; SCRIPT-SRC y", "x-unknown a b",
         "foo_bar x", "foo! x", "'self'", "*", "default-src 'self', script-src 'unsafe-inline'",
         "script-src 'unsafe-inline', script-src 'self'", "a,b,c", ",default-src *,,", "default-src *,",
         "default-src x;;; ;script-src y", ";;;img-src *", "default-src\t'self'\fhttp:\r\n*.x.com",
         "default-src\u000b'self'", "default-src\u00a0'self'", "default-src 'self'\u0085",
         "script-src 'sha'", "script-src 'sha256'", "script-src x 'sha2'; img-src y",
         "default-src *; script-src 'sha256'", "img-src *.owasp.org:99999999999",
         "img-src x; img-src *.owasp.org:99999999999", "worker-src *; child-src 'none'",
         "child-src *; default-src 'none'", "frame-src *; child-src 'none'", "script-src *; default-src 'none'",
         "connect-src ws:", "connect-src wss://*.owasp.org", "connect-src http:", "img-src https:",
         "img-src http://*.owasp.org:443", "img-src *.owasp.org:80", "img-src *.owasp.org:443",
         "img-src " + HOST, "img-src http://" + HOST + "/", "img-src http://" + HOST + "/x",
         "img-src *.owasp.org/", "img-src *.owasp.org/x", "img-src *.org:*",
         "object-src data:", "media-src blob:", "manifest-src 'self'", "font-src *",
         "default-src 'self' http: https: data: blob: 'unsafe-inline'",
         "default-src * 'unsafe-inline' 'unsafe-eval'; script-src 'unsafe-hashes' 'sha256-abc' 'sha256-abc'",
         "style-src 'unsafe-hashes'", "style-src 'unsafe-hashes' 'sha256-x' 'SHA256-x' 'sha384-x'",
         "script-src 'NONCE-abc' 'nonce-abc' 'nonce-ABC'", "img-src http: HTTP: http:",
         "img-src *.owasp.org *.OWASP.ORG http://*.owasp.org:80 http://*.owasp.org",
         "img-src example.com:443 https://example.com https://example.com:443",
         "default-src 'self' " + " ".join(["h%d.example.com" % i for i in range(300)]),
         ";".join(["img-src x%d" % i for i in range(200)]),
         ",".join(["script-src 'unsafe-inline'"] * 50)]
    for v in VALUES + SANDBOX + TT + RTT + MEDIA + REPORT:
        for d in ["script-src", "frame-ancestors"]:
            c.append(f"{d} {v}")
    for v in SANDBOX:
        c.append(f"sandbox {v} {v}")
    for v in TT:
        c.append(f"trusted-types {v}")
    for v in RTT:
        c.append(f"require-trusted-types-for {v}")
    for v in MEDIA:
        c.append(f"plugin-types {v}")
    for v in REPORT:
        c.append(f"report-to {v}")
        c.append(f"report-uri {v}")
    for d in FETCH + OTHER + ODD_NAMES:
        c += [d, f"{d} *", f"{d} 'self'", f"{d} 'none'", f"{d} 'unsafe-inline' 'unsafe-eval'",
              f"{d} x; {d} y"]
    for w in WS + NON_WS:
        c += [f"default-src{w}'self'", f"{w}script-src 'none'{w}", f"img-src x{w};{w}img-src y"]
    for n in NON_ASCII:
        c += [f"default-src {n}", f"{n}", f"script-src 'self', {n}"]
    return c


def mutations(n):
    r = random.Random(10055)
    names = FETCH + OTHER + ODD_NAMES
    pools = VALUES + SANDBOX + TT + RTT + MEDIA + REPORT
    out = []
    for _ in range(n):
        policies = []
        for _ in range(r.choice([1, 1, 1, 2, 3])):
            dirs = []
            for _ in range(r.randint(0, 5)):
                name = r.choice(names)
                if r.random() < 0.1:
                    name = name.upper()
                vals = [r.choice(pools) for _ in range(r.randint(0, 4))]
                sep = r.choice([" ", " ", " ", "\t", "  "])
                dirs.append(sep.join([name] + vals))
            policies.append(r.choice([";", "; ", " ;", ";;"]).join(dirs))
        s = r.choice([",", ", "]).join(policies)
        if r.random() < 0.05:
            i = r.randint(0, len(s))
            s = s[:i] + r.choice(NON_WS + ["'", "*", ";", ","]) + s[i:]
        out.append(s)
    return out


def main():
    corpus = list(dict.fromkeys(hand() + mutations(4000)))
    path = Path(__file__).with_name("corpus.json")
    path.write_text(json.dumps(corpus, indent=0, ensure_ascii=False) + "\n")
    print(f"{path}: {len(corpus)} policies")


if __name__ == "__main__":
    main()
