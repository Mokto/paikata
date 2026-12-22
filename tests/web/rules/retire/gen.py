#!/usr/bin/env python3
"""Write cases/extra-10003.json: crafted inputs for 10003 (Retire.js). Run from anywhere."""
import base64
import json
from pathlib import Path

here = Path(__file__).resolve().parent
JS = "application/javascript"
HTML = "text/html; charset=UTF-8"
cases = []


def msg(url, body, ctype=JS, status="200 OK", method="GET"):
    head = f"HTTP/1.1 {status}\r\n"
    if ctype is not None:
        head += f"Content-Type: {ctype}\r\n"
    return {
        "request_header": f"{method} {url} HTTP/1.1\r\n\r\n",
        "request_body": "",
        "response_header": head + "\r\n",
        "response_body": body,
        "from_target_host": True,
        "type": 2,
        "tree": "structure",
    }


def case(name, *messages):
    n = len(cases)
    host = f"r{n}.example"
    out = []
    for m in messages:
        m = dict(m)
        m["request_header"] = m["request_header"].replace("HOST", host)
        out.append(m)
    cases.append({
        "name": f"extra-10003-{name}",
        "source": "crafted for rule 10003 (tests/web/rules/retire/gen.py)",
        "rules": [10003],
        "contexts": [],
        "messages": out,
    })


pad = "x" * 60
# URI extractors
case("uri-jquery-vuln", msg("http://HOST/ajax/libs/jquery/1.8.1/jquery.min.js", "x"))
case("uri-jquery-fixed", msg("http://HOST/ajax/libs/jquery/3.7.1/jquery.min.js", "x"))
case("uri-jquery-boundary-below", msg("http://HOST/lib/1.12.0/jquery.js", "x"))
case("uri-angular", msg("http://HOST/ajax/libs/angularjs/1.2.0/angular.min.js", "x"))
case("uri-angular-rc", msg("http://HOST/ajax/libs/angularjs/1.5.0-rc2/angular.js", "x"))
case("uri-angular-beta", msg("http://HOST/ajax/libs/angularjs/1.5.0-beta.1/angular.js", "x"))
case("uri-bootstrap", msg("http://HOST/bootstrap/3.3.7/js/bootstrap.min.js", "x"))
case("uri-bootstrap-fixed", msg("http://HOST/bootstrap/3.4.1/js/bootstrap.min.js", "x"))
case("uri-lodash", msg("http://HOST/lodash.js/4.17.4/lodash.min.js", "x"))
case("uri-moment", msg("http://HOST/ajax/libs/moment.js/2.18.1/moment.min.js", "x"))
case("uri-vue", msg("http://HOST/npm/vue@2.5.0/dist/vue.js", "x"))
case("uri-dojo", msg("http://HOST/ajax/libs/dojo/1.1.1/dojo/dojo.js", "x"))
case("uri-knockout", msg("http://HOST/knockout/3.4.2/knockout-min.js", "x"))
case("uri-underscore", msg("http://HOST/underscore.js/1.8.3/underscore-min.js", "x"))
case("uri-cache-buster", msg("http://HOST/7a06f256/jquery.js", "x"))
case("uri-all-zero", msg("http://HOST/0.0.0/jquery.js", "x"))
case("uri-html-ct", msg("http://HOST/1.6.0/jquery.js", "<p>x</p>", ctype="text/html"))
# filename extractors
case("filename-jquery", msg("http://HOST/js/jquery-1.4.2.js", "x"))
case("filename-jquery-min", msg("http://HOST/js/jquery-1.9.1.min.js?v=3", "x"))
case("filename-escaped", msg("http://HOST/js/jquery%2D1.4.2.js", "x"))
case("filename-bad-escape", msg("http://HOST/js/jquery-1.4.2%zz.js", "x"))
case("filename-dojo", msg("http://HOST/js/dojo-1.4.2.js", "x"))
case("filename-handlebars", msg("http://HOST/js/handlebars-3.0.0.min.js", "x"))
case("filename-backbone", msg("http://HOST/js/backbone-0.3.3.js", "x"))
case("filename-backbone-fixed", msg("http://HOST/js/backbone-0.5.0.js", "x"))
case("filename-moment", msg("http://HOST/js/moment.2.10.6.js", "x"))
case("filename-plus", msg("http://HOST/js/jquery-1.4.2+a.js", "x"))
# file content extractors
case("content-jquery-banner", msg("http://HOST/app.js", "/*! jQuery v1.11.0 | (c) 2005, 2014 jQuery Foundation */\n"))
case("content-jquery-fixed", msg("http://HOST/app.js", "/*! jQuery v3.7.1 | (c) OpenJS Foundation */\n"))
case("content-jquery-prerelease", msg("http://HOST/app.js", "/*! jQuery v1.9.0b1 | x */\n"))
case("content-jquery-overflow", msg("http://HOST/app.js", "/*! jQuery v99999999999.1 | x */\n"))
case("content-jquery-letters", msg("http://HOST/app.js", "/*! jQuery v1.x.2 | x */\n"))
case("content-jquery-backref", msg("http://HOST/app.js", f'var e="1.12.4",{pad}e.fn=e.prototype={{jquery:e'))
case("content-jquery-backref-mismatch", msg("http://HOST/app.js", f'var e="1.12.4",{pad}e.fn=t.prototype={{jquery:e'))
case("content-jquery-backref-short", msg("http://HOST/app.js", f'var e="1.12.4",{"x" * 20}e.fn=e.prototype={{jquery:e'))
case("content-jquery-backref-newline", msg("http://HOST/app.js", f'var e="1.12.4",{"x" * 40}\r{"x" * 40}e.fn=e.prototype={{jquery:e'))
case("content-jquery-backref-two", msg("http://HOST/app.js", f'a="1.12.4",{pad}e.fn=e.prototype={{jquery:a="2.1.0",{pad}t.fn=t.prototype={{jquery:'))
case("content-angular", msg("http://HOST/a.js", "/**\n * @license AngularJS v1.5.8\n * (c) 2010-2016 Google, Inc.\n */"))
case("content-angular-errors", msg("http://HOST/a.js", 'x="http://errors.angularjs.org/1.4.9/"'))
case("content-bootstrap", msg("http://HOST/b.js", "/*!\n * Bootstrap v3.3.7 (http://getbootstrap.com)\n */"))
case("content-bootstrap-boundary", msg("http://HOST/b.js", "/*! Bootstrap v3.4.0 */"))
case("content-lodash-banner", msg("http://HOST/l.js", "/**\n * @license\n * Lodash 4.17.4 <https://lodash.com/>\n */"))
case("content-lodash-lookbehind", msg("http://HOST/l.js", 'var VERSION="4.17.4";var HASH_UNDEFINED="__lodash_hash_undefined__";'))
case("content-lodash-lookbehind-fail", msg("http://HOST/l.js", 'var VERSION="4.17.4a";var HASH_UNDEFINED="__lodash_hash_undefined__";'))
case("content-lodash-lookbehind-retry", msg("http://HOST/l.js", 'a="4.17.4a";b="3.10.1";c="__lodash_hash_undefined__";'))
case("content-lodash-lookbehind-long", msg("http://HOST/l.js", 'a="4.17.100";c="__lodash_hash_undefined__";'))
case("content-moment", msg("http://HOST/m.js", "//! moment.js\n//! version : 2.10.6\n"))
case("content-vue", msg("http://HOST/v.js", "/*!\n * Vue.js v2.5.16\n * (c) 2014-2018 Evan You\n */"))
case("content-vue-fixed", msg("http://HOST/v.js", "/*!\n * Vue.js v3.4.0\n */"))
case("content-react", msg("http://HOST/r.js", "/** @license React v16.0.0\n * react.production.min.js\n */"))
case("content-handlebars", msg("http://HOST/h.js", 'Handlebars.VERSION = "4.0.5";'))
case("content-jquery-ui", msg("http://HOST/u.js", "/*! jQuery UI - v1.10.4 - 2014-01-17\n*/"))
case("content-underscore", msg("http://HOST/u.js", "//     Underscore.js 1.8.3\n//     http://underscorejs.org\n"))
case("content-dompurify", msg("http://HOST/d.js", "/*! @license DOMPurify 2.0.0 | x */"))
case("content-dompurify-lazy", msg("http://HOST/d.js", 'DOMPurify=e(),' + "y" * 20 + '.version="2.0.1",z.version="2.0.2"'))
case("content-handlebars-license", msg("http://HOST/h.js", "/**!\n\n @license\n handlebars v4.0.11\n"))
case("content-ckeditor", msg("http://HOST/ck.js", 'window.CKEDITOR=function(){var a={timestamp:"G87E",version:"4.5.3 (Standard)"'))
case("content-pendo", msg("http://HOST/p.js", "// Pendo Agent Wrapper\n//   Environment: production\n// Agent Version:   2.15.17\n"))
case("content-unicode", msg("http://HOST/x.js", "\u00e9\U0001F600/*! jQuery v1.11.0 \u00e9 */"))
case("content-text-javascript", msg("http://HOST/t", "/*! jQuery v1.11.0 */", ctype="text/javascript"))
case("content-x-javascript", msg("http://HOST/t", "/*! jQuery v1.11.0 */", ctype="application/x-javascript"))
case("content-ecmascript", msg("http://HOST/t", "/*! jQuery v1.11.0 */", ctype="application/ecmascript"))
# HTML pages: only <script> elements are scanned
case("html-inline-script", msg("http://HOST/", "<html><head><script>/*! jQuery v1.7.2 */ var a;</script></head><body>x</body></html>", ctype=HTML))
case("html-outside-script", msg("http://HOST/", "<html><body><p>/*! jQuery v1.7.2 */</p></body></html>", ctype=HTML))
case("html-script-src", msg("http://HOST/", '<html><head><script src="/js/jquery-1.4.2.js"></script></head></html>', ctype=HTML))
case("html-multiple-libraries", msg("http://HOST/", "<html><script>/*! Bootstrap v3.3.7 */</script><script>/*! jQuery v1.7.2 */</script>"
                                    "<script>/*!\n * Vue.js v2.5.16\n */</script></html>", ctype=HTML))
case("html-uri-wins", msg("http://HOST/lib/1.8.1/jquery.js", "<script>/*! Bootstrap v3.3.7 */</script>", ctype="text/html"))
case("html-unclosed-script", msg("http://HOST/", "<html><script>/*! jQuery v1.7.2 */", ctype=HTML))
case("html-script-comment", msg("http://HOST/", "<!-- <script>/*! jQuery v1.7.2 */</script> -->", ctype=HTML))
# messages not considered
case("ct-css", msg("http://HOST/s.css", "/*! jQuery v1.7.2 */", ctype="text/css"))
case("ct-json", msg("http://HOST/s.json", "/*! jQuery v1.7.2 */", ctype="application/json"))
case("ct-plain", msg("http://HOST/s.js", "/*! jQuery v1.7.2 */", ctype="text/plain"))
case("ct-none", msg("http://HOST/jquery-1.4.2.js", "/*! jQuery v1.7.2 */", ctype=None))
case("status-404", msg("http://HOST/jquery-1.4.2.js", "/*! jQuery v1.7.2 */", status="404 Not Found"))
case("status-304", msg("http://HOST/jquery-1.4.2.js", "", status="304 Not Modified"))
case("status-201", msg("http://HOST/jquery-1.4.2.js", "/*! jQuery v1.7.2 */", status="201 Created"))
case("post", msg("http://HOST/jquery-1.4.2.js", "/*! jQuery v1.7.2 */", method="POST"))
# don't-check entries
case("dontcheck-ga", msg("https://www.google-analytics.com/ga.js", "/*! jQuery v1.7.2 */"))
case("dontcheck-plusone", msg("https://apis.google.com/js/plusone.js", "/*! jQuery v1.7.2 */"))
case("dontcheck-cxense-http", msg("http://cdn.cxense.com/cx.js", "/*! jQuery v1.7.2 */"))
# hash extractor (Dojo 1.1.1 from ajax.googleapis.com, sha1 72a6a9fb...)
dojo = base64.b64encode((here / "dojo-1.1.1.js").read_bytes()).decode()
case("hash-dojo", msg("http://HOST/static/lib.js", {"base64": dojo}))
case("hash-no-match", msg("http://HOST/static/lib.js", "var a = 1;"))
# repeated and multiple messages
case("repeat-same", msg("http://HOST/js/jquery-1.4.2.js", "x"), msg("http://HOST/js/jquery-1.4.2.js", "x"))
case("repeat-libraries", msg("http://HOST/a/jquery-1.4.2.js", "x"), msg("http://HOST/b/1.2.0/angular.js", "x"),
     msg("http://HOST/c.js", "/*! Bootstrap v3.3.7 */"), msg("http://HOST/d.js", "/*! jQuery v3.7.1 */"),
     msg("http://HOST/", "<script>/*! jQuery v1.7.2 */</script>", ctype=HTML))

(here.parent / "cases" / "extra-10003.json").write_text(json.dumps(cases, indent=1) + "\n")
print(len(cases), "cases")
