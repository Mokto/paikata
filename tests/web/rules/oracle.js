// ZAP oracle for the passive rule ports: feeds the cases of cases/*.json (ORACLE_CASES: the case
// file names to run, space separated, default all) through ZAP 2.17's real passive scanner
// (ExtensionPassiveScan2's PassiveScanController -> PassiveScanTask, ExtensionAlert) and prints the
// alert tree per case, tagged with its case file. Run it with oracle.sh, which writes
// expected/<case file>.jsonl.
// Each case runs in a new session (fresh history DB, site tree, contexts, alert tree; session
// listeners such as authhelper's AuthUtils.clean() run). Messages are written to the history as the
// spider does (new HistoryReference, then the site tree), all before the controller picks them up.
function out(v) { print("ORACLE " + JSON.stringify(v)); }
var Control = Java.type('org.parosproxy.paros.control.Control');
var Model = Java.type('org.parosproxy.paros.model.Model');
var Constant = Java.type('org.parosproxy.paros.Constant');
var HttpMessage = Java.type('org.parosproxy.paros.network.HttpMessage');
var HistoryReference = Java.type('org.parosproxy.paros.model.HistoryReference');
var SessionStructure = Java.type('org.zaproxy.zap.model.SessionStructure');
var Files = Java.type('java.nio.file.Files');
var Paths = Java.type('java.nio.file.Paths');
var JString = Java.type('java.lang.String');
var Base64 = Java.type('java.util.Base64');
var Thread = Java.type('java.lang.Thread');
var System = Java.type('java.lang.System');
var StandardCharsets = Java.type('java.nio.charset.StandardCharsets');
var control = Control.getSingleton();
var loader = control.getExtensionLoader();
var extPscan = loader.getExtension("ExtensionPassiveScan2");
var extReports = loader.getExtension("ExtensionReports");
var model = Model.getSingleton();
var LOG = Paths.get(Constant.getZapHome(), "zap.log");

function bytes(b) {
  return typeof b === 'string' ? new JString(b).getBytes(StandardCharsets.UTF_8) : Base64.getDecoder().decode(b.base64);
}
function str(v) { return v === null || v === undefined ? null : String(v); }

function controllers() {
  var r = [];
  var it = Thread.getAllStackTraces().keySet().iterator();
  while (it.hasNext()) { var t = it.next(); if (t.getName() == "ZAP-PassiveScanController") r.push(t); }
  return r;
}

// A new session, returning once the new controller thread has read the (empty) history's last id,
// so that every message added afterwards is scanned.
function newSession() {
  var old = controllers();
  control.newSession();
  for (var i = 0; i < 2000; i++) {
    var fresh = controllers().filter(function (t) { return old.indexOf(t) < 0; });
    if (fresh.length == 1 && String(fresh[0].getState()) == "TIMED_WAITING") return fresh[0];
    Thread.sleep(5);
  }
  throw "no passive scan controller";
}

function logSize() { return Files.exists(LOG) ? Files.size(LOG) : 0; }
function logSince(offset) {
  if (!Files.exists(LOG)) return "";
  var all = Files.readAllBytes(LOG);
  return new JString(all, offset, all.length - offset, StandardCharsets.UTF_8);
}

function tags(map) {
  var o = {};
  if (map === null) return o;
  var it = map.entrySet().iterator();
  while (it.hasNext()) { var e = it.next(); o[String(e.getKey())] = String(e.getValue()); }
  return o;
}

function runCase(file, c) {
  var thread = newSession();
  var session = model.getSession();
  (c.contexts || []).forEach(function (cx) {
    var context = session.getNewContext(cx.name);
    cx.include.forEach(function (re) { context.addIncludeInContextRegex(re); });
    context.setInScope(true);
    session.saveContext(context);
  });
  var logStart = logSize();
  var ids = [], msgs = [];
  c.messages.forEach(function (m) {
    var msg = new HttpMessage(m.request_header, bytes(m.request_body), m.response_header, bytes(m.response_body));
    msg.setResponseFromTargetHost(m.from_target_host);
    var ref = new HistoryReference(session, m.type, msg);
    if (m.tree == "job") session.getSiteTree().addPath(ref);
    else if (m.tree == "structure") SessionStructure.addPath(model, ref, msg, true);
    ids.push(ref.getHistoryId());
    msgs.push(ref);
  });
  // Done once the controller sleeps (not between taking a record and submitting its task) with
  // nothing left; it is only woken while sleeping, so no interrupt lands on database I/O.
  for (var i = 0, idle = 0; i < 60000 && idle < 3; i++) {
    if (String(thread.getState()) == "TIMED_WAITING") {
      if (extPscan.getRecordsToScan() == 0) idle++; else { idle = 0; thread.interrupt(); }
    }
    Thread.sleep(2);
  }
  var result = {"file": file, "case": c.name, "messages": [], "alerts": [], "errors": []};
  msgs.forEach(function (ref, i) {
    var stored = ref.getHttpMessage(), m = c.messages[i], r = {"id": ids[i]};
    r.node = str(SessionStructure.getNodeName(model, stored));
    var rh = String(stored.getRequestHeader().toString()), sh = String(stored.getResponseHeader().toString());
    if (rh != m.request_header) r.request_header = rh;
    if (sh != m.response_header) r.response_header = sh;
    if (stored.isResponseFromTargetHost() != m.from_target_host) r.from_target_host = stored.isResponseFromTargetHost();
    result.messages.push(r);
  });
  var root = extReports.getRootAlertNode();
  for (var g = 0; g < root.getChildCount(); g++) {
    var group = root.getChildAt(g);
    for (var l = 0; l < group.getChildCount(); l++) {
      var a = group.getChildAt(l).getUserObject();
      var href = a.getHistoryRef();
      var hid = href !== null ? href.getHistoryId() : a.getSourceHistoryId();
      result.alerts.push({
        "msg": ids.indexOf(hid), "plugin": a.getPluginId(), "ref": str(a.getAlertRef()), "name": str(a.getName()),
        "risk": a.getRisk(), "confidence": a.getConfidence(), "uri": str(a.getUri()), "method": str(a.getMethod()),
        "param": str(a.getParam()), "attack": str(a.getAttack()), "evidence": str(a.getEvidence()),
        "other": str(a.getOtherInfo()), "input_vector": str(a.getInputVector()), "cwe": a.getCweId(),
        "wasc": a.getWascId(), "description": str(a.getDescription()), "solution": str(a.getSolution()),
        "reference": str(a.getReference()), "tags": tags(a.getTags()), "has_message": href !== null});
    }
  }
  String(logSince(logStart)).split("\n").forEach(function (line) {
    if (line.indexOf(" ERROR ") >= 0 || line.indexOf(" WARN ") >= 0) {
      var rid = /on record (\d+)/.exec(line);
      result.errors.push({"msg": rid ? ids.indexOf(Number(rid[1])) : null, "line": line.replace(/^.*? (ERROR|WARN) /, "$1 ")});
    }
  });
  if (extPscan.getRecordsToScan() != 0) result.errors.push({"msg": null, "line": "TIMEOUT records to scan " + extPscan.getRecordsToScan()});
  out(result);
}

var header = {"oracle": {"zap": String(Constant.PROGRAM_VERSION), "time": System.currentTimeMillis(),
                "options": [extPscan.getModel().getOptionsParam().getParamSet(Java.type('org.zaproxy.addon.pscan.internal.PassiveScannerOptions').class).getPassiveScanThreads()]}};
var dir = Paths.get("/w/cases");
var selected = (System.getenv("ORACLE_CASES") || "").split(/\s+/).filter(function (f) { return f; })
  .map(function (f) { return f.replace(/^.*\//, "").replace(/\.json$/, ""); });
var files = [];
var it = Files.list(dir).iterator();
while (it.hasNext()) {
  var name = String(it.next().getFileName());
  if (!name.endsWith(".json")) continue;
  name = name.replace(/\.json$/, "");
  if (!selected.length || selected.indexOf(name) >= 0) files.push(name);
}
files.sort();
selected.forEach(function (f) { if (files.indexOf(f) < 0) out({"file": f, "fatal": "no case file"}); });
files.forEach(function (file) {
  out({"file": file, "oracle": header.oracle});
  JSON.parse(String(Files.readString(dir.resolve(file + ".json")))).forEach(function (c) {
    try { runCase(file, c); } catch (e) { out({"file": file, "case": c.name, "fatal": String(e)}); }
  });
});
