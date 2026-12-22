"""Serve a recorded web fixture and log every request.

Each response is `<site>/<quoted request target>.http`: a status line, headers, a blank
line and the body, with LF line endings in the head. Unknown targets get `404.http` or a
plain 404. Usage: server.py SITE_DIR PORT LOG
"""
import http.server, json, sys
from pathlib import Path
from urllib.parse import quote

site, port, log = Path(sys.argv[1]), int(sys.argv[2]), open(sys.argv[3], "a", buffering=1)


def response(target):
    path = site / (quote(target, safe="") + ".http")
    if not path.is_file():
        path = site / "404.http"
    if not path.is_file():
        return b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 9\r\n\r\nNot Found"
    head, _, body = path.read_bytes().partition(b"\n\n")
    lines = head.split(b"\n")
    if not any(l.lower().startswith((b"content-length:", b"transfer-encoding:")) for l in lines):
        lines.append(b"Content-Length: %d" % len(body))
    return b"\r\n".join(lines) + b"\r\n\r\n" + body


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def handle_one_request(self):
        self.raw_requestline = self.rfile.readline(65537)
        if not self.raw_requestline or not self.parse_request():
            self.close_connection = True
            return
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        log.write(json.dumps({"method": self.command, "target": self.path,
                              "headers": list(self.headers.items()),
                              "body": body.decode("latin-1")}) + "\n")
        data = response(self.path)
        if self.command == "HEAD":
            data = data.partition(b"\r\n\r\n")[0] + b"\r\n\r\n"
        self.wfile.write(data)
        self.wfile.flush()
        if self.headers.get("Connection", "").lower() == "close":
            self.close_connection = True


http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
