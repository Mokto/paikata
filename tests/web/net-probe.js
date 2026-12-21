// Send every scenario in /site/scenarios.json with ZAP's HttpSender and print what ZAP holds.
// Run by tests/web/net-record.sh inside the scanner image while net-server.py serves /site.
var HttpSender = Java.type('org.parosproxy.paros.network.HttpSender');
var HttpMessage = Java.type('org.parosproxy.paros.network.HttpMessage');
var HttpRequestHeader = Java.type('org.parosproxy.paros.network.HttpRequestHeader');
var HttpRequestConfig = Java.type('org.zaproxy.zap.network.HttpRequestConfig');
var URI = Java.type('org.apache.commons.httpclient.URI');
var Files = Java.type('java.nio.file.Files');
var Paths = Java.type('java.nio.file.Paths');
var JString = Java.type('java.lang.String');

var origin = 'http://127.0.0.1:8082';
var scenarios = JSON.parse(new JString(Files.readAllBytes(Paths.get('/site/scenarios.json')), 'UTF-8'));
// The spider's sender (Spider.java) and the AF spider job's UrlRequester sender.
var spider = new HttpSender(HttpSender.SPIDER_INITIATOR);
spider.setUseGlobalState(false);
spider.setFollowRedirect(false);
var requestor = new HttpSender(HttpSender.SPIDER_INITIATOR);

function hex(bytes) {
    var out = [];
    for (var i = 0; i < bytes.length; i++) {
        out.push(((bytes[i] & 0xff) + 0x100).toString(16).substring(1));
    }
    return out.join('');
}

scenarios.forEach(function (s) {
    var result = { name: s.name };
    try {
        var uri = s.uri.indexOf('://') >= 0 ? s.uri : origin + s.uri;
        var msg = new HttpMessage(new HttpRequestHeader(s.method || 'GET', new URI(uri, true), s.version || 'HTTP/1.1'));
        (s.set || []).forEach(function (h) { msg.getRequestHeader().setHeader(h[0], h[1]); });
        (s.add || []).forEach(function (h) { msg.getRequestHeader().addHeader(h[0], h[1]); });
        if (s.body !== undefined) {
            msg.setRequestBody(s.body);
        }
        result.request = String(msg.getRequestHeader().toString());
        if (s.sleep) {
            java.lang.Thread.sleep(s.sleep * 1000);
        }
        var builder = HttpRequestConfig.builder().setFollowRedirects(s.sender === 'requestor');
        if (s.timeout) {
            builder.setSoTimeout(s.timeout * 1000);
        }
        try {
            (s.sender === 'requestor' ? requestor : spider).sendAndReceive(msg, builder.build());
        } catch (e) {
            var error = [];
            for (var c = e; c != null; c = c.getCause()) {
                error.push(String(c.getClass().getName()) + ': ' + String(c.getMessage()));
                if (c.getCause() === c) break;
            }
            result.error = error;
        }
        result.sent = String(msg.getRequestHeader().toString());
        result.response = String(msg.getResponseHeader().toString());
        result.body = hex(msg.getResponseBody().getBytes());
        result.fromTarget = msg.isResponseFromTargetHost();
    } catch (e) {
        result.probeError = String(e);
    }
    print('ORACLE ' + JSON.stringify(result));
});
