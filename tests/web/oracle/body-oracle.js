// Regenerate ZAP's answers ("zap") in tests/web/oracle/body-*.jsonl: docker run --rm --network none -v "$PWD/tests/web/oracle:/w" --entrypoint sh paikata-local:rust-site-reader -c 'cd /tmp && zap.sh -cmd -silent -notel -dir /tmp/home -script /w/body-oracle.js 2>&1 | grep ORACLE'
var Files = Java.type('java.nio.file.Files');
var Paths = Java.type('java.nio.file.Paths');
var UTF8 = Java.type('java.nio.charset.StandardCharsets').UTF_8;
var JString = Java.type('java.lang.String');
var Charset = Java.type('java.nio.charset.Charset');
var MessageDigest = Java.type('java.security.MessageDigest');
var Base64 = Java.type('java.util.Base64');
var HttpMessage = Java.type('org.parosproxy.paros.network.HttpMessage');
var B = Java.type('byte[]');
var Gz = Java.type('org.zaproxy.zap.network.HttpEncodingGzip').getSingleton();
var Df = Java.type('org.zaproxy.zap.network.HttpEncodingDeflate').getSingleton();

function unhex(h) { var b = new B(h.length / 2); for (var i = 0; i < b.length; i++) b[i] = (parseInt(h.substr(2 * i, 2), 16) << 24) >> 24; return b; }
function hex(b) { var r = []; for (var i = 0; i < b.length; i++) r.push(((b[i] & 0xff) + 0x100).toString(16).slice(1)); return r.join(''); }
// A Java string as its UTF-16 code units, so unpaired surrogates survive.
function codes(s) { var r = []; for (var i = 0; i < s.length; i++) r.push(s.charCodeAt(i).toString(16)); return r.join(' '); }
function encs(l) { var r = []; for (var i = 0; i < l.size(); i++) r.push(l.get(i).getClass().getSimpleName()); return r.join(','); }

var answer = {
  'body-charset-names.jsonl': function (o) {
    try { return String(Charset.forName(o.name).name()); } catch (e) { return String(e.getClass().getSimpleName()); }
  },
  'body-charset.jsonl': function (o) { return codes(new JString(unhex(o.hex), Charset.forName(o.charset))); },
  'body-coding.jsonl': function (o) {
    var b = Base64.getDecoder().decode(o.base64);
    try {
      var d = o.coding == 'gzip' ? Gz.decode(b) : Df.decode(b);
      return { length: d.length, sha256: hex(MessageDigest.getInstance('SHA-256').digest(d)) };
    } catch (e) { return null; }
  },
  'body-message.jsonl': function (o) {
    var hdr = '';
    if (o.contentType !== null) hdr += 'Content-Type: ' + o.contentType + '\r\n';
    if (o.contentEncoding !== null) hdr += 'Content-Encoding: ' + o.contentEncoding + '\r\n';
    var m = new HttpMessage(), h, body;
    if (o.request) {
      m.setRequestHeader('POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\n' + hdr + '\r\n');
      m.setRequestBody(unhex(o.hex)); h = m.getRequestHeader(); body = m.getRequestBody();
    } else {
      m.setResponseHeader('HTTP/1.1 200 OK\r\n' + hdr + '\r\n');
      m.setResponseBody(unhex(o.hex)); h = m.getResponseHeader(); body = m.getResponseBody();
    }
    var cs = h.getCharset(), before = String(body.getCharset()), s = body.toString();
    return {
      headerCharset: cs === null ? null : String(cs), json: h.hasContentType('application/json'),
      codings: encs(body.getContentEncodings()), before: before, after: String(body.getCharset()),
      errors: body.hasContentEncodingErrors(), length: body.length(), content: hex(body.getContent()), units: codes(s)
    };
  }
};

function write(name, lines) {
  Files.write(Paths.get('/w/' + name), new JString(lines.join('\n') + '\n').getBytes(UTF8));
  print('ORACLE ' + name + ' ' + lines.length);
}

Object.keys(answer).forEach(function (name) {
  var lines = Files.readAllLines(Paths.get('/w/' + name), UTF8), out = [];
  for (var i = 0; i < lines.size(); i++) {
    var o = JSON.parse(String(lines.get(i)));
    o.zap = answer[name](o);
    out.push(JSON.stringify(o));
  }
  write(name, out);
});

// Every JDK charset with its decoder and the decoding of bytes 00..ff.
var all = new B(256), tables = [];
for (var i = 0; i < 256; i++) all[i] = (i << 24) >> 24;
var it = Charset.availableCharsets().values().iterator();
while (it.hasNext()) {
  var c = it.next();
  tables.push(JSON.stringify({ charset: String(c.name()), zap: { decoder: String(c.newDecoder().getClass().getName()), units: codes(new JString(all, c)) } }));
}
write('body-charset-tables.jsonl', tables);
