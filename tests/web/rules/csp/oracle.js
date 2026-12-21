// htmlunit-csp 5.6.0 oracle for the 10055 parser port, run inside ZAP by oracle.sh. For every
// string of corpus.json it parses it as the rule does (header: parseSerializedCSPList; meta:
// parseSerializedCSP(s, consumer, true)) and prints the errors in consumer order, the exception,
// and per policy the queries ContentSecurityPolicyScanRule makes.
var Policy = Java.type('org.htmlunit.csp.Policy');
var FetchDirectiveKind = Java.type('org.htmlunit.csp.FetchDirectiveKind');
var URI = Java.type('org.htmlunit.csp.url.URI');
var Optional = Java.type('java.util.Optional');
var Files = Java.type('java.nio.file.Files');
var Paths = Java.type('java.nio.file.Paths');
var StandardCharsets = Java.type('java.nio.charset.StandardCharsets');

var E = Optional.empty();
var FALSE = Optional.of(false);
var HTTP = Optional.of(URI.parseURI("http://7963124546083337415.owasp.org").get());
var HTTPS = Optional.of(URI.parseURI("https://7963124546083337415.owasp.org").get());

function bit(b) { return b ? "1" : "0"; }

// The 12 wildcard checks in getAllowedWildcardSources order, each for http then https, then
// allowsInlineScript and allowsInlineStyle.
function queries(p) {
  var q = "";
  var checks = [
    function (u) { return p.allowsExternalScript(E, E, u, E, E); },
    function (u) { return p.allowsExternalStyle(E, u, E); },
    function (u) { return p.allowsImage(u, E); },
    function (u) { return p.allowsConnection(u, E); },
    function (u) { return p.allowsFrame(u, E); },
    function (u) { return p.allowsFrameAncestor(u, E); },
    function (u) { return p.allowsFont(u, E); },
    function (u) { return p.allowsMedia(u, E); },
    function (u) { return p.allowsObject(u, E); },
    function (u) { return p.allowsApplicationManifest(u, E); },
    function (u) { return p.allowsWorker(u, E); },
    function (u) { return p.allowsFormAction(u, FALSE, E, E); }
  ];
  checks.forEach(function (c) { q += bit(c(HTTP)) + bit(c(HTTPS)); });
  return q + bit(p.allowsInlineScript(E, E, E)) + bit(p.allowsInlineStyle(E, E));
}

function governing(p, kind) {
  var d = p.getGoverningDirectiveForEffectiveDirective(kind);
  if (!d.isPresent()) return null;
  d = d.get();
  var hashes = [];
  d.getHashes().forEach(function (h) { hashes.push(String(h.toString())); });
  return { e: d.unsafeEval(), h: d.unsafeHashes(), x: hashes };
}

function summary(p) {
  return {
    s: String(p.toString()),
    q: queries(p),
    gs: governing(p, FetchDirectiveKind.ScriptSrc),
    gt: governing(p, FetchDirectiveKind.StyleSrc),
    m: bit(p.sandbox().isPresent()) + bit(p.frameAncestors().isPresent()) + bit(p.reportUri().isPresent())
  };
}

function exc(e) {
  var j = e.getClass ? e : (e.javaException || null);
  if (j === null) throw e;
  return String(j.getClass().getName()) + ": " + String(j.getMessage());
}

var corpus = JSON.parse(String(Files.readString(Paths.get("/w/corpus.json"), StandardCharsets.UTF_8)));
for (var i = 0; i < corpus.length; i++) {
  var s = corpus[i];
  var list = { e: [], x: null, p: [] };
  try {
    var parsed = Policy.parseSerializedCSPList(s, function (sev, msg, pi, di, vi) {
      list.e.push([String(sev.name()), String(msg), pi, di, vi]);
    });
    parsed.getPolicies().forEach(function (p) { list.p.push(summary(p)); });
  } catch (e) {
    list.x = exc(e);
  }
  var meta = { e: [], x: null, p: null };
  try {
    var mp = Policy.parseSerializedCSP(s, function (sev, msg, di, vi) {
      meta.e.push([String(sev.name()), String(msg), di, vi]);
    }, true);
    meta.p = summary(mp);
  } catch (e) {
    meta.x = exc(e);
  }
  print("ORACLE " + JSON.stringify({ i: i, list: list, meta: meta }));
}
