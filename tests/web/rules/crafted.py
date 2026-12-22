"""Crafted inputs for branches of the upstream rule sources that the unit tests leave out or that
the oracle cannot reproduce from them (imported by gen.py). Only inputs are written here; ZAP's
answers come from the oracle."""
import base64

from gen import message

GROUPS = {}
SRC = "pscanrules/addOns/pscanrules/src/main/java/org/zaproxy/zap/extension/pscanrules/"
AUTH = "authhelper/addOns/authhelper/src/main/java/org/zaproxy/addon/authhelper/"


def case(rule, name, *messages, source, contexts=()):
    GROUPS.setdefault(rule, []).append({
        "name": f"rule-{rule}-crafted-{name}", "source": source, "rules": [rule],
        "contexts": list(contexts), "messages": list(messages)})


def http(req, res, body="", req_body=b""):
    """A message from request and response head lines (CRLF-joined, blank line added). Bodies:
    str (UTF-8) or bytes."""
    head = lambda lines: "".join(line + "\r\n" for line in lines) + "\r\n"
    enc = lambda b: b.encode("utf-8") if isinstance(b, str) else b
    return message(head(req), head(res), enc(body), enc(req_body))


def get(url, *headers):
    return [f"GET {url} HTTP/1.1", "Host: " + url.split("/")[2]] + list(headers)


def ok(*headers, status="200 OK"):
    return [f"HTTP/1.1 {status}"] + list(headers)


HTML = "Content-Type: text/html; charset=UTF-8"


def header_rules():
    """Response header rules: absent, one, several, empty and differently cased headers."""
    url = "https://www.example.com/"
    variants = {
        10039: ("XBackendServerInformationLeakScanRule", "X-Backend-Server", ["dev.server.example", "b2"]),
        10061: ("XAspNetVersionScanRule", "X-AspNet-Version", ["4.0.30319", "2.0.50727"]),
        10052: ("XChromeLoggerDataInfoLeakScanRule", "X-ChromeLogger-Data", ["eyJ2ZXJzaW9uIjoiMS4wIn0=", "e30="]),
        10056: ("XDebugTokenScanRule", "X-Debug-Token", ["5b8a1f", "abcdef"]),
        10037: ("XPoweredByHeaderInfoLeakScanRule", "X-Powered-By", ["PHP/7.4.3", "ASP.NET"]),
        10036: ("ServerHeaderInfoLeakScanRule", "Server", ["Apache/2.4.41 (Ubuntu)", "nginx"]),
    }
    for rule, (cls, name, values) in variants.items():
        source = SRC + cls + ".java"
        case(rule, "absent", http(get(url), ok(HTML), "<html></html>"), source=source)
        case(rule, "one", http(get(url), ok(HTML, f"{name}: {values[0]}"), "<html></html>"), source=source)
        case(rule, "two", http(get(url), ok(HTML, f"{name}: {values[0]}", f"{name}: {values[1]}"),
                               "<html></html>"), source=source)
        case(rule, "lowercase", http(get(url), ok(HTML, f"{name.lower()}: {values[1]}"), "<html></html>"),
             source=source)
        case(rule, "empty", http(get(url), ok(HTML, f"{name}: "), "<html></html>"), source=source)
        case(rule, "error-status", http(get(url), ok(HTML, f"{name}: {values[0]}", status="500 Internal Server Error"),
                                        "<html></html>"), source=source)
    source = SRC + "XAspNetVersionScanRule.java"
    case(10061, "mvc", http(get(url), ok(HTML, "X-AspNetMvc-Version: 5.2"), "<html></html>"), source=source)
    case(10061, "both", http(get(url), ok(HTML, "X-AspNetMvc-Version: 5.2", "X-AspNet-Version: 4.0.30319"),
                             "<html></html>"), source=source)
    source = SRC + "XChromeLoggerDataInfoLeakScanRule.java"
    case(10052, "chromephp", http(get(url), ok(HTML, "X-ChromePhp-Data: e30=", "X-ChromeLogger-Data: e30="),
                                  "<html></html>"), source=source)
    source = SRC + "XDebugTokenScanRule.java"
    case(10056, "link", http(get(url), ok(HTML, "X-Debug-Token-Link: https://www.example.com/_profiler/5b8a1f",
                                          "X-Debug-Token: 5b8a1f"), "<html></html>"), source=source)
    source = SRC + "ServerHeaderInfoLeakScanRule.java"
    for i, v in enumerate(["Apache", "Apache/2", "Microsoft-IIS/10.0", "cloudflare", "Jetty(9.4.z-SNAPSHOT)",
                           "gws", "openresty/1.19.3.1"]):
        case(10036, f"server-{i}", http(get(url), ok(HTML, f"Server: {v}"), "<html></html>"), source=source)
    source = SRC + "ContentTypeMissingScanRule.java"
    for i, (headers, body) in enumerate([
            ([], "<html></html>"), ([], ""), (["Content-Type: "], "x"), (["Content-Type: text/plain"], "x"),
            (["Content-Type: text/plain", "Content-Type: "], "x"), (["content-type: "], "x")]):
        case(10019, f"variant-{i}", http(get(url), ok(*headers), body), source=source)


def jso():
    source = SRC + "JsoScanRule.java"
    obj = bytes.fromhex("aced0005737200") + b"java.lang.Object"
    b64 = base64.b64encode(obj).decode()
    url = "https://www.example.com/app"
    inputs = {
        "query-base64": http(get(f"{url}?a=1&data={b64.replace('=', '%3D')}"), ok(HTML), "<html></html>"),
        "query-uri": http(get(f"{url}?data=%C2%AC%C3%AD%00%05sr"), ok(HTML), "<html></html>"),
        "query-no-value": http(get(f"{url}?rO0AB&x="), ok(HTML), "<html></html>"),
        "request-header": http(get(url, f"X-Data: {b64}"), ok(HTML), "<html></html>"),
        "request-cookie": http(get(url, f"Cookie: a=1; session={b64}"), ok(HTML), "<html></html>"),
        "request-body-bytes": http(["POST https://www.example.com/app HTTP/1.1", "Host: www.example.com",
                                    "Content-Type: application/x-java-serialized-object"],
                                   ok(HTML), "<html></html>", req_body=obj),
        "request-body-base64": http(["POST https://www.example.com/app HTTP/1.1", "Host: www.example.com",
                                     "Content-Type: text/plain"], ok(HTML), "<html></html>", req_body=b64.encode()),
        "response-header": http(get(url), ok(HTML, f"X-Custom-Info: {b64}"), "<html></html>"),
        "response-set-cookie": http(get(url), ok(HTML, f"Set-Cookie: s={b64}; Path=/"), "<html></html>"),
        "response-set-cookie-uri": http(get(url), ok(HTML, "Set-Cookie: s=%C2%AC%C3%AD%00%05; Path=/"), "<html></html>"),
        "response-body-bytes": http(get(url), ok("Content-Type: application/octet-stream"), obj),
        "response-body-base64": http(get(url), ok("Content-Type: text/plain"), b64),
        "response-body-short": http(get(url), ok("Content-Type: application/octet-stream"), bytes.fromhex("aced")),
        "response-body-not-start": http(get(url), ok("Content-Type: text/plain"), "x" + b64),
        "nothing": http(get(url), ok(HTML), "<html>rO0A</html>"),
    }
    for name, m in inputs.items():
        case(90002, name, m, source=source)


def csrf():
    """Forms with ZAP's default anti-CSRF token names (AntiCsrfParam), unlike the unit tests' mock."""
    source = SRC + "CsrfCountermeasuresScanRule.java"
    url = "http://example.com/"
    page = lambda forms: f"<html><head></head><body>{forms}</body></html>"
    bodies = {
        "post-no-token": page('<form method="POST" action="/x"><input name="user"><input id="pass" name="p"></form>'),
        "post-anticsrf": page('<form method="post"><input type="hidden" name="anticsrf" value="1"></form>'),
        "post-token-by-id": page('<form method="post"><input id="csrf_token"><input name="b"></form>'),
        "post-token-case": page('<form method="post"><input name="CSRFTOKEN"></form>'),
        "post-django": page('<form method="post"><input name="csrfmiddlewaretoken"></form>'),
        "get-form": page('<form method="GET"><input name="q"></form>'),
        "no-method": page('<form><input name="q"></form>'),
        "two-forms": page('<form method="post" id="f1"><input name="a"></form>'
                          '<form method="post" name="f2"><input name="_token"></form>'
                          '<form method="post"><input name="z"><input name="A"><input name="a"></form>'),
        "no-inputs": page('<form method="post"></form>'),
        "no-parent": '<form method="post"><input name="a"></form>',
        "nested-elements": page('<div><form method="put"><select name="s"></select><input name="b" id="B"></form></div>'),
        "no-form": page("<p>hello</p>"),
    }
    for name, body in bodies.items():
        case(10202, name, http(get(url), ok(HTML), body), source=source)
    case(10202, "not-html", http(get(url), ok("Content-Type: text/plain"), bodies["post-no-token"]), source=source)
    case(10202, "no-content-type", http(get(url), ok(), bodies["post-no-token"]), source=source)


def wsdl():
    source = ("zap-extensions soap-v32 addOns/soap/src/main/java/org/zaproxy/zap/extension/soap/"
              "WSDLFilePassiveScanRule.java")
    xml = '<?xml version="1.0"?><definitions xmlns="http://schemas.xmlsoap.org/wsdl/"></definitions>'
    inputs = [
        ("query", "https://www.example.com/service?wsdl", ["Content-Type: text/xml"], xml),
        ("query-upper", "https://www.example.com/service?WSDL", ["Content-Type: text/xml; charset=utf-8"], xml),
        ("extension", "https://www.example.com/service.wsdl", ["Content-Type: application/xml"], xml),
        ("media-type", "https://www.example.com/service", ["Content-Type: application/wsdl+xml"], xml),
        ("media-type-padded", "https://www.example.com/service", ["Content-Type:  application/wsdl+xml "], xml),
        ("html", "https://www.example.com/service?wsdl", [HTML], xml),
        ("empty", "https://www.example.com/service?wsdl", ["Content-Type: text/xml"], ""),
        ("binary", "https://www.example.com/service.wsdl", ["Content-Type: application/octet-stream"], xml),
        ("plain", "https://www.example.com/a.txt", ["Content-Type: text/plain"], xml),
        ("no-content-type", "https://www.example.com/service.wsdl", [], xml),
    ]
    for name, url, headers, body in inputs:
        case(90030, name, http(get(url), ok(*headers), body), source=source)
    case(90030, "not-found", http(get("https://www.example.com/x.wsdl"),
                                  ok("Content-Type: text/xml", status="404 Not Found"), xml), source=source)
    case(90030, "server-error", http(get("https://www.example.com/x.wsdl"),
                                     ok("Content-Type: text/xml", status="500 Internal Server Error"), xml),
         source=source)


def server_side_version():
    """20020: the response headers of the unit tests that call getVersions directly, as messages
    (the shipped PHP vulnerability data; the tests use their own files)."""
    source = SRC + "ServerSideVersionScanRule.java"
    for i, headers in enumerate([
            ["X-Powered-By: PHP/7.4.3"], ["Server: Apache/2.4.41 (Ubuntu) PHP/8.1.2"],
            ["Server: Apache/2.4.41 PHP/7.4.3", "X-Powered-By: PHP/7.4.3", "X-Powered-By: PHP/8.1.0"],
            ["X-Powered-By: PHP/5.2.17"], ["X-Powered-By: PHP"], ["X-Powered-By: php/5.6.40-0+deb8u12"],
            ["Server: nginx"], ["X-Powered-By: PHP/8.3.0RC1"], ["X-Powered-By: PHP/7"]]):
        case(20020, f"headers-{i}", http(get("https://www.example.com/"), ok(HTML, *headers), "<html></html>"),
             source=source)
    case(20020, "same-version-twice", http(get("https://www.example.com/a"), ok(HTML, "X-Powered-By: PHP/5.2.17"), "x"),
         http(get("https://www.example.com/b"), ok(HTML, "X-Powered-By: PHP/5.2.17"), "x"), source=source)


def no_ops():
    url = "https://www.example.com/"
    for rule, source in ((10116, SRC + "ZapVersionScanRule.java"),
                         (50001, "zap core ScriptsPassiveScanner.java"),
                         (50003, "zap core StatsPassiveScanner.java")):
        case(rule, "plain", http(get(url), ok(HTML), "<html></html>"),
             http(get(url + "x", "User-Agent: ZAP/2.17.0"), ok(HTML, "Server: ZAP"), "<html>ZAP 2.17.0</html>"),
             source=source)


def auth():
    """Authentication, session and verification detection across messages of one site, in a
    context (the rules keep per-context state in AuthUtils between messages)."""
    ctx = [{"name": "site", "include": ["https://www.example.com/.*"]}]
    login_form = ('<html><body><form method="post" action="/login"><input name="username">'
                  '<input type="password" name="password"></form></body></html>')
    login = http(["POST https://www.example.com/login HTTP/1.1", "Host: www.example.com",
                  "Content-Type: application/x-www-form-urlencoded"],
                 ok("Set-Cookie: SESSIONID=abc123def456; Path=/; HttpOnly", "Location: /home",
                    status="302 Found"), "", req_body=b"username=alice&password=secret")
    home = http(get("https://www.example.com/home", "Cookie: SESSIONID=abc123def456"), ok(HTML),
                "<html><body>Welcome alice <a href=/logout>Logout</a></body></html>")
    profile = http(get("https://www.example.com/api/profile", "Cookie: SESSIONID=abc123def456"),
                   ok("Content-Type: application/json"), '{"user":"alice","email":"alice@example.com"}')
    json_login = http(["POST https://www.example.com/api/login HTTP/1.1", "Host: www.example.com",
                       "Content-Type: application/json"],
                      ok("Content-Type: application/json"), '{"token":"eyJhbGciOiJIUzI1NiJ9.e30.sig"}',
                      req_body=b'{"email":"alice@example.com","password":"secret"}')
    bearer = http(get("https://www.example.com/api/me", "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.e30.sig"),
                  ok("Content-Type: application/json"), '{"user":"alice"}')
    basic = http(get("https://www.example.com/admin", "Authorization: Basic YWxpY2U6c2VjcmV0"),
                 ok(HTML), "<html>admin alice</html>")
    form = http(get("https://www.example.com/login"), ok(HTML), login_form)
    for rule, cls in ((10111, "AuthenticationDetectionScanRule"), (10112, "SessionDetectionScanRule"),
                      (10113, "VerificationDetectionScanRule")):
        source = AUTH + cls + ".java"
        case(rule, "form-login-flow", form, login, home, profile, source=source, contexts=ctx)
        case(rule, "json-login-flow", json_login, bearer, bearer, source=source, contexts=ctx)
        case(rule, "basic-auth", basic, basic, source=source, contexts=ctx)
        case(rule, "form-login-flow-no-context", form, login, home, profile, source=source)


def cases():
    for f in (header_rules, jso, csrf, wsdl, server_side_version, no_ops, auth):
        f()
    return GROUPS
