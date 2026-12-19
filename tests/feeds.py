"""Run in the network-disabled parity container with endoflife.date on loopback."""

import json
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread


class Feed(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        requests.append((self.path, self.client_address))
        data = feeds[self.path]
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


assert socket.gethostbyname("endoflife.date") == "127.0.0.1"
with tempfile.TemporaryDirectory() as work, ThreadingHTTPServer(("127.0.0.1", 443), Feed) as site:
    root = Path(work)
    env = dict(PATH=os.environ["PATH"], HOME=work, FIXTURES="/fixtures/json")
    for binary in ("trivy", "osv-scanner", "curl"):
        path = root / binary
        shutil.copyfile("/tests/replay.sh", path)
        path.chmod(0o700)
    env.update(TRIVY_BIN=str(root / "trivy"), OSV_SCANNER_BIN=str(root / "osv-scanner"))
    subprocess.run([shutil.which("openssl") or "/test-python/bin/openssl", "req", "-x509",
                    "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-nodes", "-days", "1", "-subj", "/CN=fixture", "-addext", "subjectAltName=DNS:endoflife.date",
                    "-addext", "basicConstraints=critical,CA:FALSE", "-keyout", "key", "-out", "cert"],
                   cwd=root, capture_output=True, check=True, timeout=10)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(root / "cert", root / "key")
    site.socket = tls.wrap_socket(site.socket, server_side=True)
    feeds = {
        "/api/v1/products/python/": Path("/fixtures/json/eol.json").read_bytes(),
        "/api/v1/products/debian/": b'{"result":{"releases":[{"name":"10","eolFrom":"2024-06-30"}]}}',
    }
    requests = []
    Thread(target=site.serve_forever, daemon=True).start()

    def run(name, *args, **settings):
        out = root / name
        subprocess.run(["paikata", "sbom", "/fixtures/json/image.cdx.json", "--target", "fixture", "--out", out, *args],
                       cwd=root, env=env | settings, check=True, timeout=30)
        return (out / "findings.json").read_bytes(), (out / "findings.sarif").read_bytes()

    reference = run("reference", CURL_BIN=str(root / "curl"))
    assert not json.loads(reference[0])["failed_scopes"]
    assert json.loads(run("untrusted")[0])["failed_scopes"] == ["eol:fixture"]
    offline, _ = run("offline", "--offline", CURL_CA_BUNDLE=str(root / "cert"))
    assert json.loads(offline)["failed_scopes"] == ["eol:fixture"]
    assert not requests
    (root / "cert.pem").symlink_to("cert")
    for setting, bundle in [("CURL_CA_BUNDLE", "cert"), ("SSL_CERT_FILE", "cert.pem")]:
        requests.clear()
        assert run(setting, **{setting: str(root / bundle)}) == reference
        assert sorted(path for path, _ in requests) == sorted(feeds)
        assert len({peer for _, peer in requests}) == 1, "expected one TLS connection for both feed requests"
    site.shutdown()
