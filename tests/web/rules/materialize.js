// Runs the upstream unit tests translated by extract.py (UPSTREAM, default /u/upstream.js) inside
// ZAP, so that the messages they build come from ZAP's real HttpMessage classes, and prints one
// `MATERIAL {...}` line per test invocation (parameter set): the messages passed to
// scanHttpResponseReceive / scanHttpRequestSend, in order, plus what the test configured on the
// rule (`rule_calls`), mocked or changed in the environment (`notes`) and any error. gen.py turns
// them into cases/rule-<pluginId>.json and decides which tests to skip. Run via materialize.sh.
var Files = Java.type('java.nio.file.Files');
var Paths = Java.type('java.nio.file.Paths');
var JString = Java.type('java.lang.String');
var Base64 = Java.type('java.util.Base64');
var System = Java.type('java.lang.System');
var Throwable = Java.type('java.lang.Throwable');
var StandardCharsets = Java.type('java.nio.charset.StandardCharsets');

// JUnit is not on ZAP's class path: method sources' Arguments.of(...) become {args: [...]}.
function argumentsOf() { return {"__args": Array.prototype.slice.call(arguments)}; }
var TYPES = {"org.junit.jupiter.params.provider.Arguments": {"of": argumentsOf, "arguments": argumentsOf}};
function J(name) {
  if (name in TYPES) return TYPES[name];
  var parts = name.split(".");
  // Nested classes: a.b.Outer.Inner is a.b.Outer$Inner.
  for (var i = parts.length; i >= 1; i--) {
    var candidate = parts.slice(0, i).join(".") + parts.slice(i).map(function (p) { return "$" + p; }).join("");
    try { return (TYPES[name] = Java.type(candidate)); } catch (e) { /* next candidate */ }
  }
  throw "no class " + name;
}
// Host classes do not expose inherited static fields (HttpResponseHeader.CONTENT_TYPE is
// HttpHeader's), so look them up along the superclasses.
function __static(type, key) {
  var v = type[key];
  if (v !== undefined || !type["class"]) return v;
  for (var c = type["class"].getSuperclass(); v === undefined && c !== null; c = c.getSuperclass()) {
    v = Java.type(c.getName())[key];
  }
  return v;
}

var run = null;
function __s(x) {
  if (x === undefined || x === null) throw "null receiver";
  return typeof x === 'string' ? new JString(x) : x;
}
function __isJava(e) { return e instanceof Throwable; }
function __iter(x) {
  if (Array.isArray(x)) return x;
  if (typeof x === 'string') return x.split("");
  if (Java.isJavaObject(x) && x.getClass().isArray()) return Java.from(x);
  var out = [], it = x.iterator();
  while (it.hasNext()) out.push(it.next());
  return out;
}
function arrayType(t) {
  var simple = { "String": "java.lang.String", "Object": "java.lang.Object" };
  return (simple[t] || t) + "[]";
}
function __newArray(t, n) { return new (Java.type(arrayType(t)))(n); }
function __arrayOf(t, items) { return Java.to(items, arrayType(t.replace(/\.$/, ""))); }
function __note(text) { run.notes.push(text); return undefined; }
function __rule(name, args) {
  var values;
  try { values = args().map(function (v) { return v === null || v === undefined ? null : String(v); }); }
  catch (e) { values = ["<" + e + ">"]; }
  run.rule_calls.push([name].concat(values));
}
function body(b) {
  var bytes = b.getBytes();
  var s = new JString(bytes, StandardCharsets.UTF_8);
  return java.util.Arrays.equals(s.getBytes(StandardCharsets.UTF_8), bytes) ? String(s) : {"base64": String(Base64.getEncoder().encodeToString(bytes))};
}
function __scan(msg) {
  run.messages.push({
    "request_header": String(msg.getRequestHeader().toString()), "request_body": body(msg.getRequestBody()),
    "response_header": String(msg.getResponseHeader().toString()), "response_body": body(msg.getResponseBody()),
    "from_target_host": msg.isResponseFromTargetHost()});
}

function invocations(self, test) {
  var out = [];
  test.sets.forEach(function (set) {
    if (set.unsupported) { out.push({"error": "unsupported parameters: " + set.unsupported}); return; }
    if (set.args) { out.push({"args": set.args(self)}); return; }
    if (set.enumType !== undefined) {
      if (set.enumType === null) { out.push({"error": "unknown enum"}); return; }
      Java.from(set.enumType.values()).forEach(function (v) {
        if (!set.names || set.names.indexOf(String(v.name())) >= 0) out.push({"args": [v]});
      });
      return;
    }
    var values = self["$$" + set.provider]();
    if (values.toArray) values = values.toArray();
    __iter(values).forEach(function (v) {
      out.push({"args": v && v.__args ? v.__args : [v]});
    });
  });
  return out;
}

function show(v) {
  if (v === null || v === undefined) return null;
  if (Java.isJavaObject(v) && v.getClass().isArray()) return JSON.stringify(Java.from(v).map(show));
  // Object.toString() identity hashes differ between runs.
  return String(v).replace(/@[0-9a-f]+$/, "@");
}

(0, eval)(String(Files.readString(Paths.get(System.getenv("UPSTREAM") || "/u/upstream.js"))));
Object.keys(TESTS).forEach(function (cls) {
  var spec = TESTS[cls];
  spec.tests.forEach(function (test) {
    var calls;
    try { calls = invocations(spec.make(), test); }
    catch (e) { calls = [{"error": "parameters: " + e}]; }
    calls.forEach(function (call, index) {
      run = {"class": cls, "plugin": spec.plugin, "test": test.name, "set": index, "params": [],
             "scans": test.scans, "notes": spec.notes.slice(), "rule_calls": [], "messages": [], "error": call.error || null};
      if (!call.error) {
        try {
          run.params = call.args.map(show);
          var self = spec.make();
          // A failing @BeforeEach (mocked environment) is noted; the test may not need it.
          spec.before.forEach(function (m) {
            try { self["$$" + m](); } catch (e) { run.notes.push("@BeforeEach " + m + " failed: " + e); }
          });
          self["$$" + test.name].apply(null, call.args);
        } catch (e) {
          run.error = String(e);
        }
      }
      print("MATERIAL " + JSON.stringify(run));
    });
  });
});
