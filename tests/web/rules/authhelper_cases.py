"""Crafted cases for authhelper rules 10112 and 10113: writes cases/extra-10112.json and
cases/extra-10113.json (run from anywhere, then oracle.sh on both files)."""
import json
from pathlib import Path

CASES = Path(__file__).resolve().parent / "cases"
JSON_CT = "Content-Type: application/json"
HTML_CT = "Content-Type: text/html"


def msg(host, path="/", req=(), res=(), body="", method="GET", req_body="", status="200 OK", kind=2):
    url = f"https://{host}{path}"
    head = lambda first, lines: first + "\r\n" + "".join(h + "\r\n" for h in lines) + "\r\n"
    return {"request_header": head(f"{method} {url} HTTP/1.1", [f"Host: {host}", *req]),
            "request_body": req_body, "response_header": head(f"HTTP/1.1 {status}", res),
            "response_body": body, "from_target_host": True, "type": kind, "tree": "structure"}


def build(rule, specs):
    cases = []
    for name, messages, contexts in specs:
        host = f"{name}.b10-{rule}.example"
        cases.append({"name": f"extra-{rule}-{name}", "source": f"crafted for rule {rule}: {name}",
                      "rules": [rule], "contexts": [{"name": c, "include": [f"https://{host}.*"]} for c in contexts],
                      "messages": [m(host) for m in messages]})
    (CASES / f"extra-{rule}.json").write_text(json.dumps(cases, indent=1, ensure_ascii=False) + "\n")


def one(**kw):
    return [lambda h: msg(h, **kw)]


many_cookies = [f"Set-Cookie: c{i:02d}{'xyz'[i % 3]}=value-{i:04d}-abc" for i in range(15)]
s10112 = [
    ("auth-bearer", one(res=["Authorization: Bearer abc.def"]), ()),
    ("auth-bearer-colon", one(res=["Authorization: bearer: tok"]), ()),
    ("auth-basic", one(res=["Authorization: Basic dXNlcjpwYXNz"]), ()),
    ("auth-leading-space", one(res=["Authorization:  Bearer x"]), ()),
    ("auth-multi", one(res=["Authorization: one", "X-CSRF-Token: c1", "authorization: two",
                            "x-csrf-token: c2"]), ()),
    ("csrf-empty", one(res=["X-CSRF-Token:"]), ()),
    ("cookie-lengths", one(res=["Set-Cookie: JSESSIONID=0123456789", "Set-Cookie: short=123456789",
                                "Set-Cookie: acc=\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9",
                                "Set-Cookie: quoted=\"012345678\"; Path=/"]), ()),
    ("cookie-attrs", one(res=["Set-Cookie: sid=abcdefghijkl; Path=/; HttpOnly; Secure",
                              "Set-Cookie: sid=abcdefghijkz; Path=/x"]), ()),
    ("cookie-many", one(res=many_cookies), ()),
    ("mixed-sources", one(res=["Set-Cookie: session=abcdefghijklmnop", "Authorization: a b",
                               "X-CSRF-Token: zz", JSON_CT],
                          body='{"token":"t1","accessToken":"a1"}'), ()),
    ("json-keys", one(res=[JSON_CT], body=json.dumps({
        "access_token": "x", "token": "t1", "accessToken": "a", "TOKEN": "up",
        "data": {"token": "n1", "AccessToken": "n2", "mytoken": "no", "deep": {"token": "d"}},
        "list": [{"token": "l0"}, "s", [{"token": "nested"}]], "tokens": ["x"],
        "num": {"token": 5}, "flag": {"token": True}, "nul": {"token": None}})), ()),
    ("json-array", one(res=[JSON_CT], body='[{"token":"a"},{"token":"b"},"c"]'), ()),
    ("json-no-match", one(res=[JSON_CT], body='{"a":"1","tok":"2"}'), ()),
    ("json-quoted", one(res=[JSON_CT], body='"abcdef"'), ()),
    ("json-quoted-blank", one(res=[JSON_CT], body='"  "'), ()),
    ("json-quote-only", one(res=[JSON_CT], body='"'), ()),
    ("json-quote-open", one(res=[JSON_CT], body='"abc'), ()),
    ("json-leading-space", one(res=[JSON_CT], body=' "abc"'), ()),
    ("json-blank", one(res=[JSON_CT, "Set-Cookie: s=0123456789ab"], body=" \n "), ()),
    ("json-syntax", one(res=[JSON_CT, "Authorization: Bearer q"], body='{"token":"x"'), ()),
    ("json-html-ct", one(res=[HTML_CT], body='{"token":"x"}'), ()),
    ("json-charset", one(res=["Content-Type: application/vnd.api+json; charset=utf-8"],
                         body='{"data":{"accesstoken":"\u00e9t\u00e9"}}'), ()),
    ("json-same-path", one(res=[JSON_CT], body='{"a.token":"1","a":{"token":"2"}}'), ()),
    ("image-path", one(path="/logo.png", res=["Set-Cookie: s=0123456789ab"]), ()),
    ("image-ct", one(res=["Content-Type: image/png", "Set-Cookie: s=0123456789ab"]), ()),
    ("css-path", one(path="/site.css", res=["Authorization: x"]), ()),
    ("js-ct", one(res=["Content-Type: application/javascript", "Authorization: x"]), ()),
    ("font-path", one(path="/f.woff2", res=["Authorization: x"]), ()),
    ("non-200", one(status="302 Found", res=["Location: /", "Set-Cookie: s=0123456789ab"]), ()),
    ("type-proxied", one(kind=1, res=["Authorization: x"]), ()),
    ("type-ajax", one(kind=10, res=["Authorization: x"]), ()),
    ("type-user", one(kind=15, res=["Authorization: x"]), ()),
    ("type-auth-no-token", one(kind=11, res=[HTML_CT]), ()),
    ("type-other", one(kind=3, res=["Authorization: x"]), ()),
    ("known-cookie", [lambda h: msg(h, res=["Set-Cookie: sid=abcdefghijkl"]),
                      lambda h: msg(h, path="/next", req=["Cookie: sid=abcdefghijkl; short=1"])], ()),
    ("known-substring", [lambda h: msg(h, res=["Authorization: Bearer abcdefghij"]),
                         lambda h: msg(h, path="/api", req=["Authorization: Bearer abcdefghij",
                                                            "X-Auth-Extra: pre-abcdefghij-post"])], ("ctx",)),
    ("known-empty", [lambda h: msg(h, res=["X-CSRF-Token:"]),
                     lambda h: msg(h, path="/n", req=["Cookie: anything=0123456789xyz", "Authorization: q"],
                                   res=["Set-Cookie: anything=0123456789xyz"])], ()),
    ("same-message", one(req=["Cookie: sid=zyxwvutsrqpo"], res=["Set-Cookie: sid=zyxwvutsrqpo"]), ()),
    ("repeat-alert", [lambda h: msg(h, res=["Set-Cookie: sid=abcdefghijkl"]),
                      lambda h: msg(h, res=["Set-Cookie: sid=abcdefghijkl"])], ()),
    ("context", one(res=["Set-Cookie: sid=abcdefghijkl"]), ("ctx",)),
]


def page(path="/app", req=(), res=(), body="<p>y</p>", **kw):
    return lambda h: msg(h, path=path, req=req, res=[HTML_CT, *res], body=body, **kw)


def fillers(n):
    return [page(f"/f{i}") for i in range(n)]


# HIGH confidence: a request token not seen in a scanned response, found in another history record.
s10112 += [
    ("src-url", [page("/login?sid=abcdefghijkl"), page(req=["Cookie: SESS=abcdefghijkl"])], ()),
    ("src-later", [page(req=["Cookie: SESS=zyxwvutsrqpo"]), page("/later", res=["X-Token: zyxwvutsrqpo"])], ()),
    ("src-header", [page("/start", res=["X-Session: hdrvalue12345"]), page(req=["Cookie: S=hdrvalue12345"])], ()),
    ("src-cookie-302", [page("/go", status="302 Found", res=["Location: /app", "Set-Cookie: sid=cookie302abc"]),
                        page(req=["Cookie: sid=cookie302abc"])], ()),
    ("src-cookie-image", [lambda h: msg(h, path="/logo.png", res=["Set-Cookie: img=imagecookie12"]),
                          page(req=["Cookie: img=imagecookie12"])], ()),
    ("src-json-key", [lambda h: msg(h, path="/api", res=[JSON_CT], body='{"session":{"key":"jsonvalue1234"}}'),
                      page(req=["Cookie: K=jsonvalue1234"])], ()),
    ("src-json-escaped", [page(req=["Cookie: T=abc/def/ghijk"]),
                          lambda h: msg(h, path="/api", res=[JSON_CT], body='{"data":{"token":"abc\\/def\\/ghijk"}}')], ()),
    ("src-json-escaped-first", [lambda h: msg(h, path="/api", res=[JSON_CT], body='{"sid":"abc\\/def\\/xyzzy"}'),
                                page(req=["Cookie: T=abc/def/xyzzy"])], ()),
    ("src-urlencoded", [page("/start?k=a+b+c+d+e+f"), page(req=["X-Auth: a b c d e f"])], ()),
    ("src-none-in-body-only", [page("/start", body="<p>qwertyuiopas</p>"), page(req=["Cookie: S=qwertyuiopas"])], ()),
    ("src-newest-first", [page("/a?x=mnbvcxzlkjhg"), page("/b?y=mnbvcxzlkjhg"), page(req=["Cookie: S=mnbvcxzlkjhg"])], ()),
    ("src-newest-first-folders", [page("/d1/d2/a?x=newestfold12"), page("/e1/b?y=newestfold12"),
                                  page("/e1/e2/app", req=["Cookie: S=newestfold12"])], ()),
    ("src-bearer", [page("/cb?access=bearertok12345"), page(req=["Authorization: Bearer bearertok12345"])], ()),
    ("src-bearer-colon", [page("/cb?access=colontok1234"), page(req=["Authorization: bearer: colontok1234"])], ()),
    ("src-window-inside", [page("/s?w=windowtoken01"), *fillers(198), page(req=["Cookie: S=windowtoken01"])], ()),
    ("src-window-outside", [page("/s?w=windowtoken02"), *fillers(199), page(req=["Cookie: S=windowtoken02"])], ()),
]

s10113 = [
    ("basic-challenge", one(status="401 Unauthorized", res=["WWW-Authenticate: Basic realm=x"]), ("ctx",)),
    ("digest-challenge", one(status="401 Unauthorized", res=["WWW-Authenticate: Digest realm=x"]), ("ctx",)),
    ("session-cookie", one(req=["Cookie: sid=abcdefghijkl"], res=["Set-Cookie: sid=abcdefghijkl", JSON_CT],
                           body='{"user":"admin"}'), ("ctx",)),
    ("session-post", one(method="POST", req=["Cookie: sid=abcdefghijkl"],
                         res=["Set-Cookie: sid=abcdefghijkl"]), ("ctx", "ctx2")),
    ("session-put", one(method="PUT", req=["Cookie: sid=abcdefghijkl"], res=["Set-Cookie: sid=abcdefghijkl"]),
     ("ctx",)),
    ("logout", one(path="/logout", req=["Cookie: sid=abcdefghijkl"], res=["Set-Cookie: sid=abcdefghijkl"]),
     ("ctx",)),
    ("login", one(path="/login", req=["Cookie: sid=abcdefghijkl"], res=["Set-Cookie: sid=abcdefghijkl"]),
     ("ctx",)),
    ("no-context", one(req=["Cookie: sid=abcdefghijkl"], res=["Set-Cookie: sid=abcdefghijkl"]), ()),
    ("type-auth", one(kind=11, req=["Cookie: sid=abcdefghijkl"], res=[HTML_CT]), ("ctx",)),
]

build(10112, s10112)
build(10113, s10113)
