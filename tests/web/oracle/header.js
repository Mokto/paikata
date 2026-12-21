// Regenerate header.jsonl from the repo root: docker run --rm --network none -v "$PWD/tests/web/oracle:/w" --entrypoint sh <image with ZAP 2.17 zap.sh> -c 'cd /tmp && zap.sh -cmd -silent -notel -dir /tmp/home -script /w/header.js 2>&1 | grep "^ORACLE " | sed "s/^ORACLE //"' > tests/web/oracle/header.jsonl
var URI = Java.type('org.apache.commons.httpclient.URI');
var Resp = Java.type('org.parosproxy.paros.network.HttpResponseHeader');
var Req = Java.type('org.parosproxy.paros.network.HttpRequestHeader');
var HttpCookie = Java.type('java.net.HttpCookie');
var JSystem = Java.type('java.lang.System');
var Character = Java.type('java.lang.Character');
function esc(str){ var r = ""; for (var i = 0; i < str.length; i++) { var c = str.charCodeAt(i); r += c > 126 ? "\\u" + ("0000" + c.toString(16)).slice(-4) : str.charAt(i); } return r; }
function out(k, v){ print("ORACLE " + esc(JSON.stringify([k, v]))); }
function exc(e){ try { return "EXC:" + e.getClass().getSimpleName(); } catch (x) { return "EXC:" + String(e); } }
function t(f){ try { return f(); } catch (e) { return exc(e); } }
function s(x){ return x == null ? null : String(x); }
function du(u){ return [s(u.toString()), s(u.getScheme()), t(function(){ return s(u.getHost()); }), u.getPort(), t(function(){ return s(u.getPath()); }), s(u.getEscapedPath()), t(function(){ return s(u.getQuery()); }), s(u.getEscapedQuery()), t(function(){ return s(u.getFragment()); }), s(u.getEscapedFragment()), t(function(){ return s(u.getPathQuery()); }), s(u.getEscapedPathQuery()), s(u.getEscapedAuthority())]; }
function dc(l){ var r = []; for (var i = 0; i < l.size(); i++) { var c = l.get(i); r.push([s(c.getName()), s(c.getValue()), s(c.getDomain()), s(c.getPath()), c.getVersion(), Number(c.getMaxAge()), c.isHttpOnly(), c.getSecure(), s(c.getPortlist()), c.getDiscard(), s(c.getComment()), s(c.toString())]); } return r; }
var HttpStatusCode = Java.type('org.parosproxy.paros.network.HttpStatusCode');
var responses = [
  "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n",
  "HTTP/1.1 200 OK\nA: 1\nB:2\n\n",
  "HTTP/1.1 200 OK\r\n  X-Foo  :   bar  \r\n\r\n",
  "HTTP/1.1 200 OK\r\nX: a\r\n folded\r\n\r\n",
  "HTTP/1.1 200 OK\r\nX: a\r\n\tb: c\r\n\r\n",
  "HTTP/1.1 200 OK\r\nNoColon\r\n\r\n",
  "HTTP/1.1 200 OK\r\n\r\nX: after blank\r\n",
  "http/1.1 200 ok\r\n\r\n",
  "HTTP/1.1 200\r\n\r\n",
  "HTTP/1.1 200 \r\n\r\n",
  "HTTP/1.1  200  OK  \r\n\r\n",
  "HTTP/1.1 2000 OK\r\n\r\n",
  "HTTP/1.1 20 OK\r\n\r\n",
  "junk HTTP/1.1 404 Not\u0001Found\r\n\r\n",
  "HTTP/1.1 200 OK\rX: y\r\n\r\n",
  "HTTP/1.1 200 OK\r\nSet-Cookie: a=1\r\nset-cookie: b=2\r\nSET-COOKIE: c=3\r\n\r\n",
  "HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n",
  "HTTP/1.1 304 Not Modified\r\nContent-Length: 12\r\n\r\n",
  "HTTP/1.1 404 NF\r\nContent-Length: -3\r\n\r\n",
  "HTTP/1.1 404 NF\r\n\r\n",
  "HTTP/1.1 201 C\r\n\r\n",
  "HTTP/1.1 101 S\r\nContent-Length: 5\r\n\r\n",
  "HTTP/1.1 999 X\r\nContent-Length: 5\r\n\r\n",
  "HTTP/1.1 200 OK\r\nContent-Length: +7\r\nContent-Length: x\r\n\r\n",
  "HTTP/1.1 200 OK\r\nContent-Length: \u0661\u0662\r\n\r\n",
  "HTTP/1.1 200 OK\r\nContent-Length: 99999999999\r\n\r\n",
  "HTTP/1.1 200 OK\r\ncontent-length: 3\r\nContent-Length: 4\r\n\r\n",
  "", "\r\n", "\r\n\r\n", "\n", "\r\nHTTP/1.1 200 OK\r\n\r\n", "HTTP/1.1 200 OK",
  "HTTP/2 200\r\n\r\n", "HTTP/1.1.1 200 OK\r\n\r\n", "HTTP/ 200 OK\r\n\r\n", "HTTP/1.1 OK\r\n\r\n",
  "HTTP/1.1 200 OK\r\n: novalue\r\nX:\r\n\r\n",
  "HTTP/1.1 200 OK\r\nX: a:b:c\r\n\r\n",
  "HTTP/1.1 200 OK\r\nContent-Type: text/html;charset='iso-8859-1'\r\n\r\n",
  "HTTP/1.1 200 OK\r\nContent-Type: text/html; CHARSET = \"UTF-8\"\r\n\r\n",
  "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=\r\n\r\n",
  "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=\"\"\r\n\r\n",
  "HTTP/1.1 200 OK\r\nContent-Type: application/json;charset=utf-8;x\r\n\r\n",
  "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=''utf''\r\n\r\n",
  "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=';x\r\n\r\n",
  "HTTP/1.1 200 OK\r\nContent-Type: text/plain; xcharset=a; charset=b\r\n\r\n",
  "HTTP/1.1 200 OK\r\nContent-Type: TEXT/JAVASCRIPT\r\n\r\n",
  "HTTP/1.1 200 OK\r\nContent-Type: image/svg+xml\r\n\r\n",
  "HTTP/1.1 200 OK\r\nContent-Type: application/xhtml+xml\r\n\r\n",
  "HTTP/1.1 200 OK\r\nContent-Type: text/css\r\n\r\n",
  "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n",
  "HTTP/1.1 200 OK\r\ncontent-type: a/b\r\nContent-Type: text/html\r\n\r\n",
  "HTTP/1.1 200 OK\r\nX: \u00a0v\u00a0\r\n\r\n",
  "HTTP/1.1 200 OK\r\nX:\u0001v\u0001\r\n\r\n",
  "HTTP/1.1 200 OK\r\n\r\n\r\n",
  "HTTP/1.1 200 OK\r\nX: 1\r\r\n\r\n",
  "HTTP/1.1 200 OK\r\n\nX: 1\r\n",
  "HTTP/1.1 200 OK\u0000extra\r\n\r\n",
  "HTTP/1.1 200 O\u007fK\r\n\r\n",
  "HTTP/1.1 200 \u00e9t\u00e9\r\nX-\u00df: \u00e9\r\n\r\n",
  "HTTP/1.1 200 OK\r\nstra\u00dfe: 1\r\nSTRASSE: 2\r\n\r\n",
  "  HTTP/1.1 200 OK\r\n\r\n",
  "HTTP/1.1 200 OK\r\nX: a\r\nx: b\r\nY:c\r\n\r\nZ: after\r\n\r\n",
  "HTTP/1.1 200 OK\r\nX: a\r\n\u0001\r\n\r\n",
  "HTTP/1.1 200 OK\r\n\u0001: v\r\n\r\n"
];
var requests = [
  "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
  "GET http://example.com/ HTTP/1.1\r\n\r\n",
  "GET / HTTP/1.1\r\n\r\n",
  "GET /a b HTTP/1.1\r\nHost: h\r\n\r\n",
  "GET /a   HTTP/1.1\r\nHost: h\r\n\r\n",
  "get /x?y=<z> HTTP/1.0\r\nHost: h:8080\r\n\r\n",
  "GET /%zz HTTP/1.1\r\nHost: h\r\n\r\n",
  "GET /%+1 HTTP/1.1\r\nHost: h\r\n\r\n",
  "GET /%-a HTTP/1.1\r\nHost: h\r\n\r\n",
  "GET /%4 HTTP/1.1\r\nHost: h\r\n\r\n",
  "GET /a% HTTP/1.1\r\nHost: h\r\n\r\n",
  "GET /%41%2f HTTP/1.1\r\nHost: h\r\n\r\n",
  "GET http://%\u0661\u0662@h/ HTTP/1.1\r\n\r\n",
  "GET http://%\uff21\uff42@h/ HTTP/1.1\r\n\r\n",
  "GET /\u00e9 HTTP/1.1\r\nHost: h\r\n\r\n",
  "GET https://h/ HTTP/1.1\r\n\r\n",
  "GET http://h:8443/x HTTP/1.1\r\n\r\n",
  "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
  "CONNECT example.com HTTP/1.1\r\n\r\n",
  "CONNECT [::1]:443 HTTP/1.1\r\n\r\n",
  "CONNECT h: 443 HTTP/1.1\r\n\r\n",
  "CONNECT h:abc HTTP/1.1\r\n\r\n",
  "CONNECT :1:2 HTTP/1.1\r\n\r\n",
  "CONNECT h%41:5 HTTP/1.1\r\n\r\n",
  "CONNECT h%zz:5 HTTP/1.1\r\n\r\n",
  "connect h:5 HTTP/1.1\r\n\r\n",
  "CONNECT example.com:443 HTTP/1.1\\r\\nHost: example.com:443\\r\\n\\r\\n",
  "GET /a#frag HTTP/1.1\r\nHost: h\r\n\r\n",
  "GET /a|b\\c^d`e{f}[g] HTTP/1.1\r\nHost: h\r\n\r\n",
  "1 GET / HTTP/1.1\r\nHost: h\r\n\r\n",
  "GET / HTTP/1.1 HTTP/1.0\r\nHost: h\r\n\r\n",
  "GET / HTTP/1.1 trailing\r\nHost: h\r\n\r\n",
  "GET /\r\n\r\n",
  "GET / HTTP/1.1\r\nHost: Ex.Com:81\r\n\r\n",
  "GET / HTTP/1.1\r\nHost: h:abc\r\n\r\n",
  "GET / HTTP/1.1\r\nHost: h p\r\n\r\n",
  "GET / HTTP/1.1\r\nHost: \r\n\r\n",
  "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
  "GET * HTTP/1.1\r\nHost: h\r\n\r\n",
  "OPTIONS * HTTP/1.1\r\n\r\n",
  "GET //x/y HTTP/1.1\r\nHost: h\r\n\r\n",
  "GET http://h/a?b c HTTP/1.1\r\n\r\n",
  "GET ftp://h/ HTTP/1.1\r\n\r\n",
  "GET http://u@h/ HTTP/1.1\r\n\r\n",
  "GET http://h/%7e HTTP/1.1\r\n\r\n",
  "GET /\"q\" HTTP/1.1\r\nHost: h\r\n\r\n",
  "GET x HTTP/1.1\r\nHost: h\r\n\r\n",
  "GET http:/x HTTP/1.1\r\n\r\n",
  "GET HTTP://H/ HTTP/1.1\r\n\r\n",
  "GET http://h:-1/ HTTP/1.1\r\n\r\n",
  "GET http://h:0/ HTTP/1.1\r\n\r\n",
  "GET /image.PNG HTTP/1.1\r\nHost: h\r\n\r\n",
  "GET /a.css?x=.png HTTP/1.1\r\nHost: h\r\n\r\n",
  "GET /a%2Ecss HTTP/1.1\r\nHost: h\r\n\r\n",
  "GET /a.svg HTTP/1.1\r\nHost: h\r\n\r\n",
  "GET / HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\n",
  "GET / HTTP/1.1\r\nHost: h\r\nContent-Length: -5\r\n\r\n",
  "GET / HTTP/1.1\r\nHost: h\r\nContent-Length: x\r\n\r\n",
  "GET / http/1.1\r\nHost: h\r\n\r\n",
  "POST /p HTTP/2\nHost: h\nCookie: a=1\n\n",
  "GET / HTTP/1.1\r\nCookie: b=2; a=1; ; c; =d; a=1;e=\"q\"\r\nCookie: cookie: x=1\r\nCookie: $v=1; a b=2; \u00e9=3; f=\r\nCookie: ;\r\nCookie: COOKIE:\r\nCookie:  g = h ; ;\r\nHost: h\r\n\r\n",
  "GET / HTTP/1.1\r\nCookie: \u00e9=1; Z=1; a=2; a=1; _=1; A=0\r\nHost: h\r\n\r\n",
  "GET http://[::1]:8080/ HTTP/1.1\r\n\r\n",
  "GET http://h\u00e9/ HTTP/1.1\r\n\r\n",
  "GET /a?\u00e9 HTTP/1.1\r\nHost: h\r\n\r\n"
];
var LOOKUPS = ["x", "X", "content-length", "Content-Type", "I", "\u0131", "STRASSE", "stra\u00dfe", "X-SS", "x-\u00df", "", "set-cookie"];
function dresp(h){ var hs = h.getHeaders(); var fl = []; for (var i = 0; i < hs.size(); i++) fl.push([s(hs.get(i).getName()), s(hs.get(i).getValue())]);
  return [h.getStatusCode(), s(h.getReasonPhrase()), s(h.getVersion()), s(h.getPrimeHeader()), s(h.toString()), s(h.getHeadersAsString()), fl, h.getContentLength(), s(h.getCharset()), s(h.getNormalisedContentTypeValue()),
    [h.isHtml(), h.isText(), h.isXml(), h.isJavaScript(), h.isCss(), h.isJson(), h.isImage(), h.hasContentType(), h.hasContentType("html", "css"), h.hasContentType("")],
    LOOKUPS.map(function(n){ var v = h.getHeaders(n); return [s(h.getHeader(n)), h.getHeaderValues(n).size(), v == null ? null : v.size()]; })]; }
function dreq(h){ return [s(h.getMethod()), h.getURI() == null ? null : s(h.getURI().toString()), t(function(){ return s(h.getHostName()); }), h.getHostPort(), h.isSecure(), s(h.getVersion()), t(function(){ return s(h.getPrimeHeader()); }), t(function(){ return s(h.toString()); }), s(h.getHeadersAsString()), h.getContentLength(), h.isImage(), h.isCss(), dc(h.getHttpCookies()), s(h.getHeader("host"))]; }
function resp(r){ out("resp:" + r, t(function(){ return dresp(new Resp(r)); })); }
function req(r){ [false, true].forEach(function(sec){ out("req:" + sec + ":" + r, t(function(){ return dreq(new Req(r, sec)); })); }); }

responses.forEach(resp);
var statusLines = ["HTTP/1.1 200 OK", "HTTP/1.0 404 Not Found", "HTTP/2 204", "HTTP/2.0 301 Moved", "HTTP/10.25 500 X", "HtTp/1.1 200 OK", "HTTP/1.1 200 OK OK", "HTTP/1.1\t200 OK", "HTTP/1.1 200\tOK", "HTTP/1.1 200OK", "HTTP/1.1 200 O\tK", "HTTP/1.1 \u0662\u0660\u0660 OK", "HTTP/\u0661.1 200 OK", "HTTP/1.1 0200 OK", "HTTP/1.1 000 X", "HTTP/1.1 099 X", "HTTP/1.1 100 Continue", "HTTP/1.1 199 X", "HTTP/1.1 204 N", "HTTP/1.1 205 R", "HTTP/1.1 206 P", "HTTP/1.1 299 X", "HTTP/1.1 300 M", "HTTP/1.1 302 F", "HTTP/1.1 399 X", "HTTP/1.1 400 B", "HTTP/1.1 500 E", "HTTP/1.1 600 X", "prefixHTTP/1.1 200 OK", "HTTP/1.1 200 OK\u0085x", "HTTP/1.1 200 \u2028x", "HTTP/1.1 200 a\u001fb", "HTTP/1.1 200 a\u007fb", "xHTTP/1.1 20 HTTP/1.1 201 Y", "HTTP/1.1  ", "HTTP/1. 200", "HTTP/1.1 -20 X", "HTTP/1.1 +20 X", "ICY 200 OK", "HTTP/1.1 200 OK\u00a0", "HTTP/1.1 200 \ud83d\ude00", "HTTP/1.1 200 OK HTTP/1.0 404 NF", "HTTP/1.1\u00a0200 OK", "HTTP/1.1 200\u00a0OK", " HTTP/1.1 200 OK ", "HTTP/1.1 200 :x", "X: y", "HTTP/1.1: 200 OK", "HTTP/1.1 2 0 0", "HTTP/01.01 200 OK", "HTTP/1.1 999", "HTTP/1.1 1000"];
statusLines.forEach(function(l){ resp(l + "\r\nContent-Length: 10\r\n\r\n"); resp(l + "\r\n\r\n"); resp(l); });
var contentTypes = ["text/html", "TEXT/HTML; Charset=ISO-8859-1", "application/xhtml+xml; charset=\"utf-8\"", "application/json", "application/problem+json", "text/javascript; charset=utf-8", "application/x-javascript", "application/ecmascript", "text/css", "image/png", "image/svg+xml", "IMAGE/GIF", "application/xml", "text/xml", "application/octet-stream", "multipart/form-data; boundary=x", "", "   ", ";charset=utf-8", "charset=utf-8", "text/html;charset=utf-8;charset=latin1", "text/html; charset = utf-8", "text/html; charset =  'x' ", "text/html; charset=\"a b\"", "text/html; charset=a\tb", "text/html; charset=\"utf-8", "text/html; charset=utf-8\"", "text/html; charset='utf-8'", "text/html; charset=''", "text/html; charset=\"'x'\"", "text/html; foocharset=bar", "text/html; CHARSET=\u0130", "text/html; char\u017fet=x", "TEXT/\u0130MAGE", "A\u03a3", "\u03a3A \u03a3", "text/html\u212a", "text/\u0130tml", "text/html; charset=\u00e9\u00e8", "text/html; charset=\"\"x", "text/html; charset= ;x", "text/html; charset=\u000bx", "text/html; charset=\u00a0x", "text/plain;charset=\"UTF-8\";foo", "image", "css", "json", "XML", "javascript", "html", "texthtml", "x/css+json+xml+javascript"];
contentTypes.forEach(function(ct){ resp("HTTP/1.1 200 OK\r\nContent-Type: " + ct + "\r\n\r\n"); });
resp("HTTP/1.1 200 OK\r\nContent-Type: text/css\r\ncontent-type: text/html; charset=a\r\n\r\n");
resp("HTTP/1.1 200 OK\r\nCONTENT-TYPE: image/png\r\nContent-Type: text/html; charset=a\r\n\r\n");
var lines = ["X: a", "X:a", "X :a", " X: a", "\tX: a", "X: a ", "X:\ta\t", "X: a\u0000", "X: \u0000a", "X: a\u00a0", "\u00a0X: a", "X: a: b", "X::", "X:", ":", "::", " : ", "x: 1", "X-\u00df: 1", "\u00df: 1", "STRASSE: 2", "stra\u00dfe: 1", "X\u0130: 1", "\u0131: 1", "i: 1", "Content-Length: 0", "content-length: 007", "Content-Length:  -0", "Content-Length: 2147483647", "Content-Length: 2147483648", "Content-Length: -2147483648", "Content-Length: -2147483649", "Content-Length: 1 2", "Content-Length: \uff11\uff12", "Content-Length: 1\u0000", "Content-Length : 5", "Content-Length\t: 5", "Content-Lengt: 5", "CONTENT-LENGTH: 6", "Content-Length: +", "Content-Length: -", "Content-Length: 0x10", "Content-Length: 1e3", "Content-Length: \u0967\u0966", "NoColon", "  ", "\t", "\u0000", "X: a\rb", "X: a\nb", "X: a\r\n b", "Set-Cookie: a=1", "set-cookie:", "X: \ud83d\ude00", "\ud83d\ude00: x", "X\u0000: v", "X: v\u001f", "\u001fX: v"];
lines.forEach(function(l){ resp("HTTP/1.1 200 OK\r\n" + l + "\r\nX: z\r\n\r\n"); resp("HTTP/1.1 404 NF\r\n" + l + "\r\n\r\n"); });
var eols = ["\n", "\r\n", "\r", "\r\r\n", "\n\r", "\n\n", "\r\n\r\n"];
eols.forEach(function(a){ eols.forEach(function(b){ eols.forEach(function(c){ resp("HTTP/1.1 200 OK" + a + "A: 1" + b + "B: 2" + c); }); }); });

requests.forEach(req);
var methods = ["GET", "get", "M-SEARCH", "_X", "GET1", "G\u00c9T", "OPTIONS", "PRI", "\u0661", "G\u0000ET", "POST"];
var uris = ["/", "/a?b=c", "/a#f", "http://h/", "https://h/", "http://h:8080/x", "HTTPS://H:443/", "http://h:0/", "http://h:/", "//h/p", "*", "h:80", "a b", "/a  b", "%", "/%", "/%%", "/%2", "/%2g", "/%g2", "/%+f", "/%-f", "/%f+", "/%\u0661\u0662", "/%\uff41\uff42", "/%\uff21\uff27", "/%\ud83d\ude00", "/%\u00e9", "/<>\"#{}|\\^[]`", "/\u00e9", "http://\u00e9/", "http://u:p@h/", "http://[::1]/", "http://[::1]:8443/", "/?\u00e9#\u00e9", "http://h/a/../b", "ftp://h/", "mailto:x@y", "javascript:alert(1)", "http:/h", "http:h", "/a?b c", "/a\tb", "/a.PNG", "/a.png/", "/a.jpeg?x", "/.css", "/x.Css", "/a%2Ecss", "/a.c%73s", "/a+b.gif", "/a%20b.svg", "http://h", "https://h:8443", "HTTP://h/x.tif", "http://h:-5/", "http://h:65536/", "http://h:+1/", "http://h:\u0661/", "http://h/%zz", "http://h?x", "http://h#x", "http://h%41/", "http://h_x/", "http://h.-/"];
methods.forEach(function(m){ ["/", "http://h/x", "https://h:1/", "/a b"].forEach(function(u){ req(m + " " + u + " HTTP/1.1\r\nHost: h\r\n\r\n"); }); });
uris.forEach(function(u){ req("GET " + u + " HTTP/1.1\r\nHost: Ex.com\r\n\r\n"); req("GET " + u + " HTTP/1.0\r\n\r\n"); });
var hosts = ["h", "H:81", "h:", "h:abc", "[::1]:8080", "h p", "", "a\u00e9", "h:443", "h/x", "h?q", "h#f", "u@h", "h:-1", "%41", "h:80:90", "\ud83d\ude00"];
hosts.forEach(function(host){ ["/", "/p?q", "*", "x"].forEach(function(u){ req("GET " + u + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n"); }); });
var versions = ["HTTP/1.1", "HTTP/1.0", "http/2", "HTTP/2.0", "HTTP/11", "HTTP/1.1.1", "HTTP/ 1.1", "HTTP/1.1 x", "HTTP/1", "HTTP/1.", "HTTP/\u0661", "HTTPS/1.1", "  HTTP/1.1", "HTTP/1.1\t"];
versions.forEach(function(v){ req("GET / " + v + "\r\nHost: h\r\n\r\n"); req("GET /a " + v + " " + v + "\r\nHost: h\r\n\r\n"); });
var targets = ["h:443", "h", "[::1]:443", "::1", "h:", "h:abc", "h: 443", "h:443 ", "\ud83d\ude00:5", "\ud83d\ude00\ud83d\ude00:5", "\u00e9:5", "h%20:5", "a:b:c", "[::1]", "h:-1", "h:0", "h:99999", "h:+5", "h:\u0661", "http://h:443", "u@h:5", " h:5", "h :5", ":5", "a:", "ab:5", "\u00e9\u00e9:5", "h:5/x", "h:2147483648", "[::1:5", "h\u0000:5"];
targets.forEach(function(x){ req("CONNECT " + x + " HTTP/1.1\r\n\r\n"); req("CONNECT " + x + " HTTP/1.1\r\nHost: other:1\r\n\r\n"); });
var bodies = ["Content-Length: 5", "Content-Length: -5", "Content-Length: 0", "Content-Length: -1", "content-length: 2147483647", "Content-Length: x", "Content-Length: 1\r\nContent-Length: 2"];
bodies.forEach(function(b){ req("POST / HTTP/1.1\r\nHost: h\r\n" + b + "\r\n\r\n"); });
eols.forEach(function(a){ eols.forEach(function(b){ req("GET /p HTTP/1.1" + a + "Host: h" + b + "Cookie: a=1" + a); }); });

[-1, 0, 1, 99, 100, 101, 150, 199, 200, 204, 299, 300, 304, 399, 400, 404, 499, 500, 503, 599, 600, 999, 1000, 2147483647, -2147483648].forEach(function(code){
  out("status:" + code, [HttpStatusCode.isInformational(code), HttpStatusCode.isSuccess(code), HttpStatusCode.isRedirection(code), HttpStatusCode.isClientError(code), HttpStatusCode.isServerError(code)]);
});
