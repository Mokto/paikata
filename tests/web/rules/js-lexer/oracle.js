// Token streams of ZAP 2.17's generated JavaScriptLexer (pscanrules, ANTLR 4.13.2) for inputs.json.
// Run with record.sh. Prints "ORACLE " lines: a meta line (vocabulary, the ATN's Unicode sets of
// IdentifierStart/IdentifierPart), then one line per input with flat [type, start, stop, channel]
// quadruples including EOF. Every input is lexed twice: with a cleared (cold) DFA cache and with
// the cache left warm from the previous inputs, as ZAP's static cache is; differences are reported.
function out(v) { print("ORACLE " + JSON.stringify(v)); }
var L = Java.type('org.zaproxy.zap.extension.pscanrules.antlr.JavaScriptLexer');
var CharStreams = Java.type('org.antlr.v4.runtime.CharStreams');
var Files = Java.type('java.nio.file.Files');
var Paths = Java.type('java.nio.file.Paths');
var JString = Java.type('java.lang.String');
var StandardCharsets = Java.type('java.nio.charset.StandardCharsets');

var vocab = [];
for (var t = 0; t <= L.VOCABULARY.getMaxTokenType(); t++) vocab.push(String(L.VOCABULARY.getSymbolicName(t)));
var ruleNames = Java.from(L.ruleNames).map(String);
var sets = {};
var states = L._ATN.states;
for (var i = 0; i < states.size(); i++) {
  var s = states.get(i);
  if (s === null) continue;
  var rule = ruleNames[s.ruleIndex];
  if (rule != "IdentifierStart" && rule != "IdentifierPart") continue;
  for (var j = 0; j < s.getNumberOfTransitions(); j++) {
    var label = s.transition(j).label();
    if (label === null) continue;
    var iv = [];
    var it = label.getIntervals().iterator();
    while (it.hasNext()) { var x = it.next(); iv.push([x.a, x.b]); }
    (sets[rule] = sets[rule] || []).push(iv);
  }
}
out({"meta": {"vocabulary": vocab, "channels": Java.from(L.channelNames).map(String), "modes": Java.from(L.modeNames).map(String), "sets": sets}});

function lex(text) {
  var lexer = new L(CharStreams.fromString(text));
  var r = [];
  for (;;) {
    var tok = lexer.nextToken();
    r.push(tok.getType(), tok.getStartIndex(), tok.getStopIndex(), tok.getChannel());
    if (tok.getType() == -1) return r;
  }
}

var inputs = JSON.parse(new JString(Files.readAllBytes(Paths.get("/w/inputs.json")), StandardCharsets.UTF_8));
var warm = inputs.map(function (text) { return lex(text); });
var interp = new L(CharStreams.fromString("")).getInterpreter();
inputs.forEach(function (text, n) {
  interp.clearDFA();
  var cold = lex(text);
  var line = {"i": n, "tokens": cold};
  if (JSON.stringify(cold) != JSON.stringify(warm[n])) line.warm = warm[n];
  out(line);
});
