// Oracle for the Rust pscan framework (engine/src/web/pscan): runs ZAP 2.17's own Alert,
// ExtensionAlert.alertFound, AlertTreeModel, ExtensionReports traditional-json report, AntiCSRF
// token-name matching, SessionStructure host/node names and Constant.messages, offline.
// Run with engine/src/web/pscan/messages/*.properties copied to <dir>/pscan-messages/:
//   docker run --rm --network none -v <dir>:/w --entrypoint sh <zap 2.17 image> -c \
//     'cd /tmp && zap.sh -cmd -silent -notel -dir /tmp/home -script /w/pscan-oracle.js 2>&1 | grep ORACLE'
// and strip the "ORACLE " prefix into tests/web/oracle/pscan-oracle.jsonl.
function out(v) { print("ORACLE " + JSON.stringify(v)); }
function t(f) { try { return f(); } catch (e) { return "EXC:" + String(e); } }
var Control = Java.type('org.parosproxy.paros.control.Control');
var Model = Java.type('org.parosproxy.paros.model.Model');
var HttpMessage = Java.type('org.parosproxy.paros.network.HttpMessage');
var URI = Java.type('org.apache.commons.httpclient.URI');
var Alert = Java.type('org.parosproxy.paros.core.scanner.Alert');
var HistoryReference = Java.type('org.parosproxy.paros.model.HistoryReference');
var SessionStructure = Java.type('org.zaproxy.zap.model.SessionStructure');
var ReportData = Java.type('org.zaproxy.addon.reports.ReportData');
var ExtensionReports = Java.type('org.zaproxy.addon.reports.ExtensionReports');
var ArrayList = Java.type('java.util.ArrayList');
var HashMap = Java.type('java.util.HashMap');
var Files = Java.type('java.nio.file.Files');
var Paths = Java.type('java.nio.file.Paths');
var JString = Java.type('java.lang.String');
var loader = Control.getSingleton().getExtensionLoader();
var extAlert = loader.getExtension("ExtensionAlert");
var extReports = loader.getExtension("ExtensionReports");
var extAcsrf = loader.getExtension("ExtensionAntiCSRF");
var session = Model.getSingleton().getSession();

function message(url, method) {
  var msg = new HttpMessage(new URI(url, true));
  if (method) msg.getRequestHeader().setMethod(method);
  msg.setResponseHeader("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n");
  return msg;
}

function tags(o) {
  if (o === undefined || o === null) return null;
  var m = new HashMap();
  for (var k in o) m.put(k, o[k]);
  return m;
}

// Fields as PluginPassiveScanner.newAlert() leaves them, then the case's setters.
function build(a, msg) {
  var b = Alert.builder().setPluginId(a.p).setName(a.n).setMessage(msg).setTags(tags(a.tags));
  if (a.r !== undefined) b.setRisk(a.r);
  if (a.c !== undefined) b.setConfidence(a.c);
  if (a.uri !== undefined) b.setUri(a.uri);
  if (a.param !== undefined) b.setParam(a.param);
  if (a.attack !== undefined) b.setAttack(a.attack);
  if (a.ev !== undefined) b.setEvidence(a.ev);
  if (a.oi !== undefined) b.setOtherInfo(a.oi);
  if (a.iv !== undefined) b.setInputVector(a.iv);
  if (a.ref !== undefined) b.setAlertRef(a.ref);
  if (a.cwe !== undefined) b.setCweId(a.cwe);
  return b.build();
}

// --- report cases: alerts raised in order through alertFound, then the report job's filter,
// --- getAlertsForSite and the traditional-json template.
var cases = [
  {name: "order", site: "http://order.example", ctx: "http://order.example/",
   msgs: [["http://order.example/", "GET"], ["http://order.example/a?x=1", "POST"], ["http://order.example/b", "GET"]],
   alerts: [
     {m: 0, p: 10020, n: "Missing Anti-clickjacking Header", r: 2, c: 2, ref: "10020-1"},
     {m: 0, p: 10038, n: "Content Security Policy (CSP) Header Not Set", r: 2, c: 3, ref: "10038-1"},
     {m: 1, p: 10021, n: "X-Content-Type-Options Header Missing", r: 1, c: 2},
     {m: 2, p: 10036, n: "abc", r: 1, c: 2},
     {m: 2, p: 10037, n: "ABC", r: 1, c: 2},
     {m: 2, p: 10035, n: "Abc", r: 1, c: 2},
     {m: 0, p: 10027, n: "Information Disclosure - Suspicious Comments", r: 0, c: 1},
     {m: 0, p: 10109, n: "Modern Web Application", r: 0, c: 2},
     {m: 1, p: 10109, n: "Modern Web Application", r: 0, c: 2},
     {m: 2, p: 10096, n: "\u00c9t\u00e9 \u00fcber", r: 0, c: 2},
     {m: 2, p: 10096, n: "Zulu", r: 0, c: 0},
     {m: 2, p: 10096, n: "Zulu", r: 3, c: 2},
     {m: 1, p: 10055, n: "CSP: Wildcard Directive", r: 2, c: 3, ref: "10055-4"},
     {m: 1, p: 10055, n: "CSP: Wildcard Directive", r: 2, c: 3, ref: "10055-5"}
   ]},
  {name: "dedup", site: "http://dedup.example", ctx: "http://dedup.example/",
   msgs: [["http://dedup.example/p", "GET"], ["http://dedup.example/q", "GET"]],
   alerts: [
     {m: 0, p: 10010, n: "Cookie No HttpOnly Flag", r: 1, c: 2, param: "sid", ev: "Set-Cookie: sid"},
     {m: 0, p: 10010, n: "Cookie No HttpOnly Flag", r: 1, c: 2, param: "SID", ev: "Set-Cookie: sid"},
     {m: 0, p: 10010, n: "Cookie No HttpOnly Flag", r: 1, c: 2, param: "sid", ev: "Set-Cookie: sid", oi: "other"},
     {m: 0, p: 10010, n: "Cookie No HttpOnly Flag", r: 1, c: 2, param: "sid", ev: "Set-Cookie: SID"},
     {m: 1, p: 10010, n: "Cookie No HttpOnly Flag", r: 1, c: 2, param: "sid", ev: "Set-Cookie: sid"},
     {m: 1, p: 10010, n: "cookie no httponly flag", r: 1, c: 2, param: "sid", ev: "Set-Cookie: sid"}
   ]},
  // Instances whose URI belongs to another site, or falls outside the context.
  {name: "sites", site: "http://site.example", ctx: "http://site.example/app/",
   msgs: [["http://site.example/app/x", "GET"], ["http://other.example/y", "GET"], ["http://site.example/z", "GET"]],
   alerts: [
     {m: 1, p: 10020, n: "Elsewhere first", r: 2, c: 2},
     {m: 0, p: 10020, n: "Elsewhere first", r: 2, c: 2},
     {m: 2, p: 10021, n: "Out of context only", r: 1, c: 2},
     {m: 1, p: 10022, n: "Other site only", r: 1, c: 2},
     {m: 1, p: 10023, n: "URI moved into site", r: 1, c: 2, uri: "http://site.example/app/moved"},
     {m: 0, p: 10024, n: "URI moved out of site", r: 1, c: 2, uri: "http://other.example/app/moved"},
     {m: 0, p: 10025, n: "Bad risk", r: 4, c: 2},
     {m: 0, p: 10026, n: "Bad confidence", r: 1, c: 5}
   ]},
  // SYSTEMIC alerts count per (message host, alertRef); over the limit they never enter the tree.
  {name: "systemic", site: "http://sys2.example", ctx: "http://sys2.example/",
   msgs: [["http://sys.example/1", "GET"], ["http://sys.example/2", "GET"], ["http://sys2.example/3", "GET"]],
   alerts: [
     {m: 0, p: 10098, n: "Systemic", r: 1, c: 2, tags: {SYSTEMIC: ""}, param: "a"},
     {m: 0, p: 10098, n: "Systemic", r: 1, c: 2, tags: {SYSTEMIC: ""}, param: "b"},
     {m: 0, p: 10098, n: "Systemic", r: 1, c: 2, tags: {SYSTEMIC: ""}, param: "c"},
     {m: 1, p: 10098, n: "Systemic", r: 1, c: 2, tags: {SYSTEMIC: ""}, param: "d"},
     {m: 1, p: 10098, n: "Systemic", r: 1, c: 2, tags: {SYSTEMIC: ""}, param: "e"},
     {m: 1, p: 10098, n: "Systemic", r: 1, c: 2, tags: {SYSTEMIC: ""}, param: "f", uri: "http://sys2.example/over"},
     {m: 2, p: 10098, n: "Systemic", r: 1, c: 2, tags: {SYSTEMIC: ""}, param: "g"},
     {m: 1, p: 10099, n: "Systemic dup", r: 1, c: 2, tags: {SYSTEMIC: ""}, uri: "http://sys2.example/dup"},
     {m: 1, p: 10099, n: "Systemic dup", r: 1, c: 2, tags: {SYSTEMIC: ""}, uri: "http://sys2.example/dup"}
   ]},
  // Names the report escapes or Paikata's parser rejects.
  {name: "names", site: "https://names.example:8443", ctx: "https://names.example:8443/",
   msgs: [["https://names.example:8443/", "GET"]],
   alerts: [
     {m: 0, p: 10001, n: "Quote \" and backslash \\ and slash /", r: 1, c: 2},
     {m: 0, p: 10002, n: "Bell \u0007 and nul \u0000", r: 1, c: 2},
     {m: 0, p: 10003, n: "Tab\tinside", r: 1, c: 2},
     {m: 0, p: 10004, n: "C1 \u0085 next line", r: 1, c: 2},
     {m: 0, p: 10005, n: "Emoji \ud83d\ude00 and \uffff", r: 1, c: 2},
     {m: 0, p: 10006, n: "   ", r: 1, c: 2},
     {m: 0, p: 10007, n: "", r: 1, c: 2},
     {m: 0, p: 10008, n: "x".repeat(513), r: 1, c: 2},
     {m: 0, p: 10009, n: "\u00e9".repeat(300), r: 1, c: 2},
     {m: 0, p: 10011, n: "Bad ref", r: 1, c: 2, ref: "10011-x"},
     {m: 0, p: 10012, n: "DEL \u007f", r: 1, c: 2},
     {m: 0, p: 10013, n: "Info", r: 0, c: 2, ev: "Evidence \u0001 \"x\" \u00e9", oi: "line\nbreak", param: "p\u0002"}
   ]},
  {name: "empty", site: "http://empty.example", ctx: "http://empty.example/", msgs: [["http://empty.example/", "GET"]], alerts: []},
  {name: "absent", site: "http://absent.example", ctx: "http://absent.example/", msgs: [], alerts: []}
];

cases.forEach(function (cs) {
  extAlert.deleteAllAlerts();
  var msgs = cs.msgs.map(function (m) {
    var msg = message(m[0], m[1]);
    new HistoryReference(session, HistoryReference.TYPE_SPIDER, msg);
    return msg;
  });
  var raised = cs.alerts.map(function (a) {
    return t(function () {
      var alert = build(a, msgs[a.m]);
      alert.setSource(Alert.Source.PASSIVE);
      extAlert.alertFound(alert, msgs[a.m].getHistoryRef());
      return [alert.getAlertId(), String(alert.getNodeName())];
    });
  });
  var rd = new ReportData("traditional-json");
  rd.setIncludeAllRisks(true);
  rd.setIncludeAllConfidences(true);
  var c = session.getNewContext("ctx-" + cs.name);
  c.addIncludeInContextRegex(cs.ctx + ".*");
  var contexts = new ArrayList();
  contexts.add(c);
  rd.setContexts(contexts);
  var sites = ExtensionReports.getSites();
  rd.setSites(sites);
  var template = extReports.getTemplateByConfigName("traditional-json");
  rd.setSections(template.getSections());
  rd.setAlertTreeRootNode(extReports.getFilteredAlertTree(rd));
  var file = "/tmp/pscan-oracle-" + cs.name + ".json";
  var report = t(function () {
    extReports.generateReport(rd, template, file, false);
    return String(new JString(Files.readAllBytes(Paths.get(file)), "UTF-8"));
  });
  var siteList = [];
  for (var i = 0; i < sites.size(); i++) siteList.push(String(sites.get(i)));
  out({kind: "report", case: cs, raised: raised,
       nodeNames: msgs.map(function (m) { return t(function () { return String(SessionStructure.getNodeName(Model.getSingleton(), m)); }); }),
       sites: siteList, report: report});
});

// --- Alert.compareTo / equals / hashCode on alerts built directly.
var specs = [
  {p: 1, n: "a", r: 1, c: 2},
  {p: 1, n: "a", r: 2, c: 2},
  {p: 1, n: "a", r: 1, c: 3},
  {p: 2, n: "a", r: 1, c: 2},
  {p: 1, n: "a", r: 1, c: 2, ref: "1-2"},
  {p: 1, n: "a", r: 1, c: 2, ref: "1-10"},
  {p: 1, n: "A", r: 1, c: 2},
  {p: 1, n: "b", r: 1, c: 2},
  {p: 1, n: "\u017f", r: 1, c: 2},
  {p: 1, n: "S", r: 1, c: 2},
  {p: 1, n: "\u0131", r: 1, c: 2},
  {p: 1, n: "I", r: 1, c: 2},
  {p: 1, n: "a", r: 1, c: 2, method: "post"},
  {p: 1, n: "a", r: 1, c: 2, method: "POST"},
  {p: 1, n: "a", r: 1, c: 2, url: "http://x.example/b"},
  {p: 1, n: "a", r: 1, c: 2, node: "http://x.example/b"},
  {p: 1, n: "a", r: 1, c: 2, node: "http://x.example/a"},
  {p: 1, n: "a", r: 1, c: 2, node: " "},
  {p: 1, n: "a", r: 1, c: 2, node: ""},
  {p: 1, n: "a", r: 1, c: 2, param: "P"},
  {p: 1, n: "a", r: 1, c: 2, param: "p"},
  {p: 1, n: "a", r: 1, c: 2, ev: "E"},
  {p: 1, n: "a", r: 1, c: 2, ev: "e"},
  {p: 1, n: "a", r: 1, c: 2, iv: "v"},
  {p: 1, n: "a", r: 1, c: 2, attack: "x"},
  {p: 1, n: "a", r: 1, c: 2, oi: "O"},
  {p: 1, n: "a", r: 1, c: 2, oi: "o"},
  {p: 1, n: "\ud801\udc00", r: 1, c: 2},
  {p: 1, n: "\ud801\udc28", r: 1, c: 2},
  {p: 1, n: "\uff21", r: 1, c: 2},
  {p: 1, n: "\uff41", r: 1, c: 2}
];
var built = specs.map(function (s, i) {
  var msg = message(s.url || "http://x.example/a", s.method || "GET");
  var a = new Alert(s.p, s.r, s.c, s.n);
  a.setMessage(msg);
  a.setUri(msg.getRequestHeader().getURI().toString());
  if (s.ref) a.setAlertRef(s.ref);
  if (s.param) a.setParam(s.param);
  if (s.ev) a.setEvidence(s.ev);
  if (s.iv) a.setInputVector(s.iv);
  if (s.attack) a.setAttack(s.attack);
  if (s.oi) a.setOtherInfo(s.oi);
  if (s.node !== undefined) a.setNodeName(s.node);
  a.setAlertId(i + 1);
  return a;
});
var cmp = [], eq = [];
built.forEach(function (a) {
  cmp.push(built.map(function (b) { return Math.sign(a.compareTo(b)); }));
  eq.push(built.map(function (b) { return a.equals(b) ? 1 : 0; }));
});
out({kind: "compare", specs: specs, cmp: cmp, eq: eq, hash: built.map(function (a) { return a.hashCode(); })});

// --- Alert.Builder defaults and the alert reference check.
var bmsg = message("http://b.example/x?y=1", "PUT");
out({kind: "builder", values: [
  t(function () { var a = Alert.builder().setPluginId(10020).setName("n").setMessage(bmsg).build();
    return [a.getAlertRef(), a.getUri(), a.getMethod(), a.getRisk(), a.getConfidence(), a.getCweId(), a.getWascId(), String(a.getTags())]; }),
  t(function () { var a = Alert.builder().setPluginId(10020).setName("n").setMessage(bmsg).setCweId(1021).setUri("http://other/").build();
    return [a.getAlertRef(), a.getUri(), a.getMethod(), String(a.getTags())]; }),
  t(function () { return Alert.builder().setPluginId(10020).setMessage(bmsg).setAlertRef("10021").build().getAlertRef(); }),
  t(function () { return Alert.builder().setPluginId(10020).setMessage(bmsg).setAlertRef("100201").build().getAlertRef(); }),
  t(function () { return Alert.builder().setPluginId(10020).setMessage(bmsg).setAlertRef("").build().getAlertRef(); }),
  t(function () { return Alert.builder().setPluginId(10020).setMessage(bmsg).setAlertRef("10020" + "x".repeat(251)).build().getAlertRef(); }),
  t(function () { return Alert.builder().setPluginId(10020).setMessage(bmsg).setAlertRef("10020" + "x".repeat(250)).build().getAlertRef().length; })
]});

// --- SessionStructure.getHostName.
var hosts = ["http://h.example/", "https://h.example/", "http://h.example:80/", "https://h.example:443/",
  "http://h.example:443/", "https://h.example:80/", "http://h.example:8080/a", "http://H.Example/", "HTTP://h.example/",
  "http://[::1]:8080/", "http://127.0.0.1/"];
out({kind: "host", values: hosts.map(function (u) {
  return [u, t(function () { return String(SessionStructure.getHostName(new URI(u, true))); })]; })});

// --- ExtensionAntiCSRF token names, as CsrfCountermeasuresScanRule reads them.
var probes = ["csrf_token", "CSRF_TOKEN", "my_csrf_token_x", "csrf", "XCSRFX", "token", "_token", "x_TOKEN",
  "anti", "\u017ftoken", "_to\u212aen", "csr\u0066", "authenticity_token", "", "\u0130d_csrf", "CSRFToken1"];
out({kind: "anticsrf", names: t(function () { return String(extAcsrf.getAntiCsrfTokenNames()); }),
  probes: probes.map(function (p) { return [p, extAcsrf.isAntiCsrfToken(p)]; })});

// --- Constant.messages for every key of the bundled Messages.properties copies in /w/pscan-messages.
var Constant = Java.type('org.parosproxy.paros.Constant');
var Properties = Java.type('java.util.Properties');
var InputStreamReader = Java.type('java.io.InputStreamReader');
var FileInputStream = Java.type('java.io.FileInputStream');
var Collections = Java.type('java.util.Collections');
["pscanrules", "retire", "authhelper", "pscan", "soap", "scripts"].forEach(function (b) {
  var props = new Properties();
  var r = new InputStreamReader(new FileInputStream("/w/pscan-messages/" + b + ".properties"), "UTF-8");
  props.load(r);
  r.close();
  var keys = new ArrayList(props.stringPropertyNames());
  Collections.sort(keys);
  var rows = [];
  for (var i = 0; i < keys.size(); i++) {
    var k = keys.get(i);
    var file = props.getProperty(k);
    var zap = Constant.messages.containsKey(k) ? Constant.messages.getString(k) : null;
    var row = [String(k), new JString(file).hashCode(), zap === null ? null : (zap == file ? 1 : new JString(zap).hashCode())];
    // getString(key, params) runs MessageFormat even without placeholders ('' and quotes).
    if (file.indexOf("{") >= 0 || file.indexOf("'") >= 0) {
      row.push(t(function () { return new JString(Constant.messages.getString(k, "A0", "A1", "A2", "A3", "A4")).hashCode(); }));
    }
    rows.push(row);
  }
  out({kind: "messages", bundle: b, keys: rows});
});
out({kind: "format", values: [
  t(function () { return String(Constant.messages.getString("pscanrules.noanticsrftokens.alert.extrainfo", "A", "B")); }),
  t(function () { return String(Constant.messages.getString("no.such.key")); }),
  t(function () { return String(Constant.messages.getString("no.such.key", "x")); })
]});
