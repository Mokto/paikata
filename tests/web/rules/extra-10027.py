"""Crafted inputs for rule 10027 (suspicious comments): writes cases/extra-10027.json. Only inputs
are written here; record ZAP's answers with `tests/web/rules/oracle.sh cases/extra-10027.json`.
Usage (repository root): python3 tests/web/rules/extra-10027.py"""
import base64
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent / "cases"
R = 10027
HTML = "Content-Type: text/html; charset=UTF-8"
JS = "Content-Type: application/javascript"
cases = []


def case(name, body, headers=(HTML,), status="200 OK", path="/"):
    host = f"{name}.b6-{R}.example"
    req = f"GET http://{host}{path} HTTP/1.1\r\nHost: {host}\r\n\r\n"
    resp = f"HTTP/1.1 {status}\r\n" + "".join(h + "\r\n" for h in headers) + "\r\n"
    cases.append({
        "name": f"extra-{R}-{name}", "source": f"crafted for rule {R}: {name}", "rules": [R], "contexts": [],
        "messages": [{"request_header": req, "request_body": "", "response_header": resp,
                      "response_body": body if isinstance(body, str) else
                      {"base64": base64.b64encode(body).decode()}, "from_target_host": True, "type": 2, "tree": "structure"}],
    })


# HTML comments
case("html-todo", "<html><body><!-- TODO: remove --><p>x</p></body></html>")
case("html-none", "<html><body><!-- nothing here --><p>TODO outside comment</p></body></html>")
case("html-case", "<html><!-- todo lower --><!-- ToDo mixed --><!-- fIxMe --></html>")
case("html-count", "<html>" + "".join(f"<!-- TODO item {i} -->" for i in range(5)) + "</html>")
case("html-count-1000", "<html>" + "<!-- TODO -->" * 1001 + "</html>")
case("html-many-patterns", "<html><!-- FIXME a --><!-- BUG b --><!-- BUGS c --><!-- XXX d --><!-- QUERY e -->"
     "<!-- DB f --><!-- ADMIN g --><!-- ADMINISTRATOR h --><!-- USER i --><!-- USERNAME j --><!-- SELECT k -->"
     "<!-- WHERE l --><!-- FROM m --><!-- LATER n --><!-- DEBUG o --><!-- TODO p --></html>")
case("html-first-pattern-only", "<html><!-- SELECT name FROM users WHERE admin --></html>")
case("html-boundaries", "<html><!-- TODOs --><!-- _TODO --><!-- TODO_ --><!-- TODO1 --><!-- xTODO --></html>")
case("html-boundaries-ok", "<html><!-- (TODO) --><!-- TODO. --><!--TODO--><!-- a-TODO-b --></html>")
case("html-unicode-boundaries", "<html><!-- TODO\u00e9 --><!-- \u00e9TODO --><!-- TODO\u0301 --><!-- \u0301TODO -->"
     "<!-- TODO\u0663 --><!-- \u2160TODO --><!-- \uff34\uff2f\uff24\uff2f --><!-- TOD\u212a --></html>")
case("html-nsm-boundary", "<html><!-- -\u0301TODO --><!-- x\u0301\u0301TODO --></html>")
case("html-kelvin", "<html><!-- \u212aEY --><!-- ADM\u0130N --><!-- USER\u017f --></html>")
case("html-bugs", "<html><!-- BUGS only --></html>")
case("html-long", "<html><!-- " + "a" * 150 + " TODO " + "b" * 150 + " --></html>")
case("html-context-start", "<html><!-- TODO at start of a fairly long comment text --></html>")
case("html-context-end", "<html><!-- a fairly long comment text that ends in TODO --></html>")
case("html-non-ascii", "<html><!-- r\u00e9sum\u00e9 caf\u00e9 \u4e2d\u6587 TODO \u00fcber \U0001f600 ok --></html>")
case("html-in-div", "<html><body><div><span><!-- FIXME nested --></span></div></body></html>")
case("html-in-script", "<html><head><script><!-- TODO hidden in script --></script></head></html>")
case("html-in-script-js", "<html><script>\n<!--\n// TODO inside\nvar a = 1;\n//-->\n</script></html>")
case("html-in-style", "<html><style>/* TODO css */ p { color: red } <!-- FIXME --></style></html>")
case("html-conditional", "<html><!--[if IE]><p>TODO</p><![endif]--></html>")
case("html-unterminated", "<html><body><p>x</p><!-- TODO never closed</body></html>")
case("html-in-textarea", "<html><textarea><!-- TODO in textarea --></textarea><title><!-- XXX title --></title></html>")
case("html-in-attr", "<html><a title='<!-- TODO -->' href=x>y</a></html>")
case("html-comment-before-script", "<html><!-- DEBUG <script> --><script>// LATER\n</script></html>")
case("html-script-uppercase", "<HTML><SCRIPT>/* FIXME upper */</SCRIPT><Script type=x>// TODO mixed\n</Script></HTML>")
case("html-no-html-tag", "plain text <!-- ADMIN --> // TODO not a script")
case("html-server-tags", "<html><% // TODO asp %><?php // FIXME php ?><!-- USER --></html>")
case("html-404", "<html><!-- TODO --></html>", status="404 Not Found")
case("html-500", "<html><!-- DEBUG info --></html>", status="500 Internal Server Error")
case("html-xml", "<?xml version='1.0'?><root><!-- TODO xml --><script>// FIXME</script></root>", headers=("Content-Type: application/xml",))
case("html-json", '{"a": "<!-- TODO -->", "b": "// FIXME"}', headers=("Content-Type: application/json",))
case("html-text-plain", "// TODO\n/* FIXME */\n<!-- XXX -->", headers=("Content-Type: text/plain",))
case("not-text", "<!-- TODO -->", headers=("Content-Type: image/png",))
case("no-content-type", "<html><!-- TODO --></html>", headers=())
case("empty-body", "", headers=(HTML,))
case("font-type", "<!-- TODO --> // FIXME", headers=("Content-Type: font/woff2",))
case("font-path", "<html><!-- TODO --></html>", path="/a/font.woff")
case("font-path-upper", "<html><!-- TODO --></html>", path="/a/FONT.TTF?x=1")
# Script elements in HTML
case("script-basic", "<html><script>var a = 1; // TODO fix\n/* FIXME later */</script></html>")
case("script-strings", "<html><script>var s = '// TODO not a comment'; var t = \"/* FIXME */\"; var u = `// XXX`;</script></html>")
case("script-regex", "<html><script>var r = /\\/\\/ TODO/; var d = a / b; // DEBUG real\n</script></html>")
case("script-division-vs-regex", "<html><script>x = a / 2 // TODO one\n/ 3; y = (b) /* FIXME two */ / 4;</script></html>")
case("script-multiple", "<html><script>// TODO a\n</script><p>x</p><script>// TODO b\n</script><script src=x.js>/* TODO c */</script></html>")
case("script-unclosed", "<html><script>// TODO in unclosed script\nvar a;")
case("script-nested-tag-text", "<html><script>document.write('<script>// not\\n</scr' + 'ipt>'); // ADMIN real\n</script></html>")
case("script-unterminated-block", "<html><script>/* FIXME unterminated\nvar a = 1; // TODO after\n</script></html>")
case("script-template", "<html><script>var t = `a ${ /* TODO inside expr */ b } // XXX not`;\n// LATER</script></html>")
case("script-html-comment", "<html><script><!-- TODO html comment in js --> var a;</script></html>")
case("script-cdata", "<html><script>//<![CDATA[\nvar a; <![CDATA[ TODO cdata ]]>\n//]]></script></html>")
case("script-hashbang", "<html><script>#!/usr/bin/env node TODO\n// FIXME</script></html>")
case("script-no-candidate", "<html><script>var a = '<!-- TODO -->'; </script></html>")
case("script-no-candidate-html", "<html><script><!-- TODO only html comment --></script></html>")
case("script-strict", "<html><script>'use strict'; var x = 07 // TODO strict\n; let y = 1; /* FIXME */</script></html>")
case("script-unexpected", "<html><script>@decorator // TODO\n\u00b7 /* DEBUG */</script></html>")
case("script-string-escape", "<html><script>var s = '\\1'; // TODO hidden by bad escape '\n var t = 1;</script></html>")
case("script-in-comment", "<html><!-- <script>// TODO</script> --></html>")
case("script-same-comment-twice", "<html><script>// TODO\n// TODO\n/* TODO */</script><!-- TODO --></html>")
# JavaScript responses
case("js-basic", "// TODO top\nfunction f() { /* FIXME */ return 1; }\n", headers=(JS,))
case("js-text-javascript", "/* XXX */ var a = 1;", headers=("Content-Type: text/javascript",))
case("js-path", "<html><!-- TODO html comment in js file --></html>\n// FIXME\n", headers=(HTML,), path="/app.js")
case("js-path-jsx", "<!-- TODO -->", headers=(HTML,), path="/App.JSX")
case("js-path-query", "// TODO", headers=("Content-Type: text/plain",), path="/x.js?v=1")
case("js-no-candidate", "var a = 1; <!-- TODO -->", headers=(JS,))
case("js-strings", "var a = '// TODO'; var b = \"/* FIXME */\"; var c = `<!-- XXX -->`; // DEBUG ok\n", headers=(JS,))
case("js-regex", "var re = /[/*]TODO/g, x = 1 /* FIXME */; var y = a/b/c; // LATER\n", headers=(JS,))
case("js-html-comment", "<!-- TODO legacy -->\nvar a = 1;\n--> FIXME not a comment\n", headers=(JS,))
case("js-unterminated", "var a = 1; /* never closed // TODO hidden\n", headers=(JS,))
case("js-unterminated-string", "var s = 'oops\n// TODO after bad string\n", headers=(JS,))
case("js-template-nesting", "const s = `${`${ /* TODO deep */ 1 }`}`; // FIXME after\n`// XXX inside`", headers=(JS,))
case("js-template-unclosed", "const s = `abc // TODO inside unclosed template\n", headers=(JS,))
case("js-line-separators", "// TODO a\u2028FIXME b\u2029/* XXX */", headers=(JS,))
case("js-crlf", "// TODO a\r\n// FIXME b\r/* DEBUG */", headers=(JS,))
case("js-sql", "/* SELECT * FROM users WHERE id = 1 */\n// query the DB as ADMIN USER\n", headers=(JS,))
case("js-unicode", "var \u00e9t\u00e9 = 1; // TODO \u00e9t\u00e9 \U0001d49c\nvar \U0001d49c = 2; /* FIXME \U0001f600 */", headers=(JS,))
case("js-minified", "!function(e){var t=1/2/3;return e/*TODO*/?t:/x/g}(this);//# FIXME sourceMappingURL=a.map", headers=(JS,))
case("js-count", "".join(f"// TODO {i}\n" for i in range(7)) + "/* FIXME */", headers=(JS,))
case("js-escape-ident", "var \\u0061b = 1; \\u{61} // TODO\n", headers=(JS,))
case("js-empty-comment", "///**/<!---->", headers=(JS,))
case("js-long", "// " + "x " * 100 + "TODO " + "y " * 100 + "\n", headers=(JS,))
case("js-not-text", "// TODO", headers=("Content-Type: application/octet-stream",))
case("js-404", "// TODO", headers=(JS,), status="404 Not Found")
case("js-latin1", "// TODO caf\u00e9", headers=("Content-Type: application/javascript; charset=ISO-8859-1",))
case("realistic-page", """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Shop</title>
  <!-- TODO: move styles to CDN -->
  <style>body { margin: 0 } /* FIXME: dark mode */</style>
  <script src="/static/app.js"></script>
  <script>
    'use strict';
    window.config = { api: '/api/v1', debug: false }; // DEBUG flag, set via env LATER
    function login(user, pass) {
      // XXX: validate on the server too
      return fetch(config.api + '/login', { method: 'POST', body: JSON.stringify({ user, pass }) });
    }
    var re = /^[a-z0-9._%+-]+@[a-z0-9.-]+\\.[a-z]{2,}$/i; /* email check */
  </script>
</head>
<body>
  <!-- admin panel link removed -->
  <div id="app"><!-- user: guest --></div>
  <script>
    <!--
    document.write('<p>legacy</p>'); // BUG in old IE
    //-->
  </script>
  <!-- SELECT id FROM products -->
</body>
</html>
""")

# HashMap order: 12 distinct patterns stay in 16 bins, the 13th resizes to 32.
WORDS = ["TODO", "FIXME", "BUG", "BUGS", "XXX", "QUERY", "DB", "ADMIN", "ADMINISTRATOR", "USER", "USERNAME",
         "SELECT", "WHERE", "FROM", "LATER", "DEBUG"]
for n in (11, 12, 13, 14):
    case(f"patterns-{n}", "<html>" + "".join(f"<!-- {w} -->" for w in WORDS[:n]) + "</html>")
    case(f"patterns-{n}-reversed", "<html>" + "".join(f"<!-- {w} -->" for w in reversed(WORDS[-n:])) + "</html>")
case("patterns-js-and-html-order", "<html><!-- USER x --><script>// DEBUG\n/* TODO */ // USER y\n</script>"
     "<!-- TODO z --></html>")
# truncateString at 128 UTF-16 units and evidence context of 20 units
for n in (127, 128, 129):
    case(f"truncate-{n}", "<html>" + "<!-- TODO " + "a" * (n - len("<!-- TODO  -->")) + " -->" + "</html>")
case("truncate-js-128", "// TODO " + "b" * 120, headers=(JS,))
case("truncate-js-129", "// TODO " + "b" * 121, headers=(JS,))
case("truncate-bmp", "<html><!-- TODO " + "\u00e9\u4e2d" * 70 + " --></html>")
case("truncate-emoji-whole", "<html><!-- TODO " + "x" * 109 + "\U0001f600" + "y" * 20 + " --></html>")
case("evidence-emoji-whole", "<html><!-- \U0001f600" + "x" * 18 + "TODO" + "y" * 18 + "\U0001f600 --></html>")
case("evidence-exact-20", "<html><!--" + "x" * 10 + " TODO " + "y" * 30 + "--></html>")
case("messageformat-chars", "<html><!-- TODO {0} it's '' {1,number} $1 \\ --></html>")
case("messageformat-chars-count", "<html><!-- TODO '{0}' --><!-- TODO it''s --></html>")
case("control-chars", "<html><!-- TODO\ttab\r\nline\x01ctl\x7f --></html>")
case("count-1000-js", "".join("// TODO\n" for _ in range(1000)), headers=(JS,))
case("count-999-js", "".join("// TODO\n" for _ in range(999)), headers=(JS,))
case("count-5000", "<html>" + "<!-- FIXME -->" * 5000 + "<script>" + "/* FIXME */" * 300 + "</script></html>")
# HTML comment shapes
case("html-comment-shapes", "<html><!--->TODO a--><!---->TODO b<!-- -- TODO c -- --><!--TODO d--!><p>x</p></html>")
case("html-bogus-comments", "<html><!TODO bogus><?TODO pi?></TODO><!-- ok --></html>")
case("html-comment-in-uppercase-script", "<html><SCRIPT><!-- TODO --></SCRIPT><Script>// FIXME\n</Script></html>")
case("html-comment-in-noscript", "<html><noscript><!-- TODO noscript --></noscript><template><!-- FIXME tpl -->"
     "<script>// XXX in template\n</script></template></html>")
case("html-comment-in-svg", "<html><svg><script>// TODO svg script\n</script><!-- FIXME svg --></svg></html>")
case("html-comment-deep", "<html><body><table><tr><td><ul><li><b><!-- DEBUG deep --></b></li></ul></td></tr></table>"
     "</body></html>")
case("html-comment-after-script-end", "<html><script>var a;</script><!-- TODO after --></html>")
case("html-comment-unclosed-script", "<html><script>var a; <!-- TODO inside unclosed script")
case("html-comment-script-in-head-body", "<html><head><script>// QUERY\n</script></head><body><script>/* DB */"
     "</script><!-- WHERE --></body></html>")
# Script elements
case("script-src-and-content", "<html><script src='a.js'>// TODO with src\n</script><script src=b.js></script>"
     "<script src=c.js /><!-- FIXME --></html>")
case("script-empty", "<html><script></script><script> </script><!-- TODO --></html>")
case("script-self-closing", "<html><script/>// TODO not script content\n<script>// FIXME\n</script></html>")
case("script-type-template", "<html><script type='text/template'><!-- TODO --> // FIXME tpl\n</script>"
     "<script type='application/ld+json'>{\"a\": \"/* XXX */\"}</script></html>")
case("script-attrs-uppercase", "<html><SCRIPT TYPE=\"text/javascript\" SRC=\"x.js\">/* DEBUG */</SCRIPT></html>")
case("script-many", "<html>" + "".join(f"<script>// TODO {i}\n</script>" for i in range(50)) + "</html>")
case("script-inside-attr-text", "<html><div title=\"<script>// TODO</script>\">x</div><script>// LATER\n</script></html>")
case("script-end-tag-in-string", "<html><script>var s = '</script>'; // TODO after\n</script></html>")
case("script-nested-in-comment-and-real", "<html><!-- <script> --><script>// FIXME\n</script></html>")
case("script-in-textarea", "<html><textarea><script>// TODO</script></textarea></html>")
case("script-in-title", "<html><title><script>// TODO</script></title></html>")
# Content types and paths
for ct in ("application/x-javascript", "application/ecmascript", "text/ecmascript", "text/x-javascript",
           "application/xhtml+xml", "text/css", "image/svg+xml", "application/json; charset=utf-8",
           "text/javascript; charset=UTF-8", "TEXT/JAVASCRIPT", "text/html;charset=ISO-8859-1",
           "multipart/form-data", "application/octet-stream; text"):
    slug = "".join(ch if ch.isalnum() else "-" for ch in ct.lower())
    case(f"ct-{slug}", "<html><!-- TODO html --><script>// FIXME\n</script></html>\n/* XXX */ // DEBUG\n",
         headers=(f"Content-Type: {ct}",))
case("css-comment", "p { color: red } /* TODO css */", headers=("Content-Type: text/css",))
case("svg-script", "<svg xmlns='http://www.w3.org/2000/svg'><!-- TODO --><script>// FIXME\n</script></svg>",
     headers=("Content-Type: image/svg+xml",))
case("js-path-mjs", "// TODO", headers=("Content-Type: text/plain",), path="/a.mjs")
case("js-path-json", "// TODO <!-- FIXME -->", headers=("Content-Type: text/plain",), path="/a.json")
case("js-path-fragment-like", "// TODO", headers=("Content-Type: text/plain",), path="/a.js/b")
case("js-empty", "", headers=(JS,))
case("js-whitespace", " \n\t ", headers=(JS,))
case("html-whitespace", " \n ", headers=(HTML,))
case("font-woff", "/* TODO */", headers=("Content-Type: application/font-woff",))
case("font-otf-path", "/* TODO */", headers=(JS,), path="/f.otf")
case("font-eot-path", "<!-- TODO -->", headers=(HTML,), path="/f.eot?x")
# Charsets and undecodable bytes
case("js-invalid-utf8", b"// TODO \xff\xfe caf\xe9\n/* FIXME \xc3 */", headers=(JS,))
case("html-invalid-utf8", b"<html><!-- TODO \xff caf\xe9 --><script>// FIXME \xc3\x28\n</script></html>")
case("js-utf16", "// TODO utf16\n".encode("utf-16-le"), headers=("Content-Type: application/javascript; charset=UTF-16LE",))
case("html-latin1", "<html><!-- TODO caf\u00e9 --></html>".encode("latin-1"),
     headers=("Content-Type: text/html; charset=ISO-8859-1",))
case("js-bom", "\ufeff// TODO bom\n", headers=(JS,))
case("html-bom", "\ufeff<html><!-- TODO bom --></html>")
# Word boundaries in JS comments
case("js-boundaries", "// $TODO\n// TODO$\n// TODO's\n// @TODO\n// #FIXME\n// FIXME:\n// 2TODO\n// TODO2\n",
     headers=(JS,))
case("js-boundaries-unicode", "// \u00e9TODO\n// TODO\u00e9\n// \u0661TODO\n// TODO\u200d\n// \u00b7TODO\n"
     "// TODO\u0300\n// TOD\u00d8\n", headers=(JS,))
# Lexer edges reaching comment detection
case("js-regex-class-slash", "var r = /[/]// TODO? not comment/; // FIXME real\n", headers=(JS,))
case("js-regex-after-keyword", "return /* XXX */ /a\\/b/.test(s) // DEBUG\n", headers=(JS,))
case("js-division-after-paren", "x = (a) / b // TODO\n/ c /* FIXME */", headers=(JS,))
case("js-html-close-at-start", "--> TODO at line start\n  --> FIXME indented\nx --> XXX not\n", headers=(JS,))
case("js-cdata", "<![CDATA[ TODO ]]> // FIXME\n", headers=(JS,))
case("js-nested-template-braces", "`${ {a: `${ {b: 1} }`} }` /* TODO */ } // FIXME\n", headers=(JS,))
case("js-unbalanced-close", "}}} // TODO\n` ${ } ` // FIXME\n", headers=(JS,))
case("js-private-field", "class A { #x = 1; // TODO\n }", headers=(JS,))
case("js-numbers", "var a = 0x1F/2/3, b = 1e3//TODO\n, c = .5/* FIXME */", headers=(JS,))
case("js-only-slashes", "//", headers=(JS,))
case("js-star-slash-only", "/*", headers=(JS,))
# Large inputs
big_js = "".join(f"function f{i}(a) {{ return a / {i} + `t${{a}}`; }} // TODO {i}\n/* note {i} */\n"
                 for i in range(1500))
case("large-js", big_js, headers=(JS,))
big_html = "<html><body>" + "".join(f"<div><p>para {i}</p><!-- c{i} --></div>" for i in range(1500)) + \
    "<script>" + big_js[:40000] + "</script><!-- DEBUG end --></body></html>"
case("large-html", big_html)

names = [c["name"] for c in cases]
assert len(names) == len(set(names))
(ROOT / f"extra-{R}.json").write_text(json.dumps(cases, indent=1, ensure_ascii=False) + "\n")
print(len(cases), "cases")
