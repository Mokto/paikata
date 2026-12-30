"""Run in the network-disabled parity container with endoflife.date and the OSV archives on loopback."""

import base64
import io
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
from zipfile import ZipFile


class Feed(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        requests.append((self.path, self.client_address))
        data = feeds[self.path]
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("x-goog-hash", "md5=AAAAAAAAAAAAAAAAAAAAAA==")
        self.send_header("x-goog-hash", f"crc32c={checksum(data)}")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data if not cut else data[:-1] + b"!")

    do_HEAD = do_GET


def checksum(data):
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = crc >> 1 ^ 0x82F63B78 * (crc & 1)
    return base64.b64encode((crc ^ 0xFFFFFFFF).to_bytes(4, "big")).decode()


OSV = "osv-vulnerabilities.storage.googleapis.com"
cut = False
for host in ("endoflife.date", OSV):
    assert socket.gethostbyname(host) == "127.0.0.1"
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
                    "-nodes", "-days", "1", "-subj", "/CN=fixture", "-addext", f"subjectAltName=DNS:endoflife.date,DNS:{OSV}",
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

    # Paikata downloads advisory archives itself: once per scan, and only when they have changed.
    calls = root / "calls"
    (root / "bin").mkdir()
    probe = root / "bin/osv-scanner"
    probe.write_text('#!/bin/sh\necho "$@" >> "$CALLS"\nexit 2\n')
    probe.chmod(0o700)
    archive = "/npm/all.zip"

    def publish(fixed):
        data = io.BytesIO()
        with ZipFile(data, "w") as out:
            out.writestr("OSV-1.json", json.dumps(dict(
                schema_version="1.7.3", id="OSV-1", modified="2025-01-01T00:00:00Z",
                affected=[dict(package=dict(name="demo", ecosystem="npm"), ranges=[
                    dict(type="SEMVER", events=[dict(introduced="0"), dict(fixed=fixed)])])])))
        feeds[archive] = data.getvalue()

    def check(cache="cache", *args):
        requests.clear()
        calls.unlink(missing_ok=True)
        out = root / "osv-report"
        subprocess.run(["paikata", "sbom", root / "npm.cdx.json", "--target", "fixture", "--out", out, *args],
                       cwd=root, check=True, timeout=30, env={
                           **{k: v for k, v in env.items() if k != "OSV_SCANNER_BIN"},
                           "PATH": f"{root}/bin:{env['PATH']}", "CALLS": str(calls), "TRIVY_BIN": "/bin/false",
                           "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": str(root / cache),
                           "CURL_CA_BUNDLE": str(root / "cert")})
        rows = json.loads((out / "findings.json").read_bytes())["findings"]
        return ([(f["rule_id"], f["fixed_version"]) for f in rows if f["tool"] == "osv-scanner"],
                len([path for path, _ in requests if path == archive]), calls.exists())

    (root / "npm.cdx.json").write_text(json.dumps(dict(
        bomFormat="CycloneDX", specVersion="1.5", version=1, components=[
            {"type": "library", "name": "demo", "version": "1.0.0", "purl": "pkg:npm/demo@1.0.0"}])))
    publish("1.0.1")
    assert check() == ([("OSV-1", "1.0.1")], 1, False)
    assert check() == ([("OSV-1", "1.0.1")], 1, False), "an unchanged archive is only checked"
    publish("1.0.2")
    assert check() == ([("OSV-1", "1.0.2")], 2, False), "a changed archive is replaced"
    assert check("cache", "--offline") == ([("OSV-1", "1.0.2")], 0, False)
    cut = True
    assert check("damaged") == ([], 1, True), "a damaged download is never matched or kept"
    assert not [path for path in (root / "damaged").rglob("*") if path.is_file()]
    site.shutdown()
