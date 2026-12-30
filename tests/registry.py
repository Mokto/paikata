"""Compare native remote inventories with pinned Trivy on a loopback HTTPS registry."""

import base64
import gzip
import hashlib
import json
import os
import shutil
import ssl
import subprocess
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import parse_qs, unquote, urlsplit

from images import ALPINE, archive, bom


CREDENTIALS = dict(TRIVY_USERNAME='fixture', TRIVY_PASSWORD='synthetic')
STATIC = dict(TRIVY_REGISTRY_TOKEN='static-fixture')
BASIC = 'Basic ' + base64.b64encode(b'fixture:synthetic').decode()
PREFIX = '/v2/team/demo/'


def fixture(path, *, repeated=False, docker=False):
    blobs = archive(path, [ALPINE], oci=True)
    objects = {}

    def read(desc):
        return blobs['blobs/' + desc['digest'].replace(':', '/')]

    def add(kind, value):
        media = f'application/vnd.oci.image.{kind}.v1+json'
        if docker:
            media = {'config': 'application/vnd.docker.container.image.v1+json',
                     'manifest': 'application/vnd.docker.distribution.manifest.v2+json',
                     'index': 'application/vnd.docker.distribution.manifest.list.v2+json'}[kind]
        if kind != 'config':
            value['mediaType'] = media
        data = json.dumps(value).encode()
        desc = dict(mediaType=media, size=len(data), digest='sha256:' + hashlib.sha256(data).hexdigest())
        objects[('blobs/' if kind == 'config' else 'manifests/') + desc['digest']] = desc, data
        return desc

    original, = json.loads(blobs['index.json'])['manifests']
    image = json.loads(read(original))
    layer, = image['layers']
    raw = read(layer)
    if docker:
        raw = gzip.compress(raw)
        layer.update(size=len(raw), digest='sha256:' + hashlib.sha256(raw).hexdigest(),
                     mediaType='application/vnd.docker.image.rootfs.diff.tar.gzip')
    objects['blobs/' + layer['digest']] = layer, raw
    cfg = {**json.loads(read(image['config'])), 'architecture': 'amd64'}
    if repeated:
        image['layers'] *= 2
        cfg['rootfs']['diff_ids'] *= 2
    config = add('config', cfg)
    manifest = add('manifest', dict(image, config=config))
    platforms = [dict(os='linux', architecture='arm64'), dict(os='windows', architecture='amd64')]
    others = [dict(manifest, platform=p, digest='sha256:' + str(i) * 64) for i, p in enumerate(platforms)]
    selected = dict(manifest, platform=dict(os='linux', architecture='amd64'))
    index = add('index', dict(schemaVersion=2, manifests=[*others, selected]))
    objects['manifests/tag'] = objects['manifests/' + index['digest']]
    return objects, index['digest'], manifest['digest'], config['digest'], layer['digest']


class Registry(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        url = urlsplit(self.path)
        path = unquote(url.path)
        auth = self.headers.get_all('Authorization', [])
        seen.add('request')
        if path == '/download':
            if auth:
                seen.add('invalid')
                return self.send_error(403)
            seen.add('redirect')
            desc, data = objects['blobs/' + layer]
            return self.reply(data, desc['mediaType'], desc['digest'])
        if path == '/token':
            query = parse_qs(url.query, keep_blank_values=True)
            if (static or auth != [BASIC] or query.get('scope') != ['repository:team/demo:pull']
                    or query.get('service') != ['fixture']):
                seen.add('invalid')
                return self.send_error(403)
            seen.add('exchange')
            return self.reply(b'{"token":"issued-fixture"}')
        if not auth:
            self.send_response(401)
            self.send_header('WWW-Authenticate', challenge)
            self.end_headers()
            return
        if auth != [BASIC if challenge.startswith('Basic') else ('Bearer static-fixture' if static else 'Bearer issued-fixture')]:
            seen.add('invalid')
            return self.send_error(403)
        if path == '/v2/':
            return self.reply(b'{}')
        key = path.removeprefix(PREFIX)
        if not path.startswith(PREFIX) or key not in objects:
            seen.add('invalid')
            return self.send_error(404)
        seen.add(key)
        if key == 'blobs/' + layer and redirect:
            self.send_response(307)
            self.send_header('Location', redirect)
            self.end_headers()
            return
        desc, data = objects[key]
        self.reply(data, desc['mediaType'], desc['digest'])

    do_HEAD = do_GET

    def reply(self, body, kind='application/json', digest=None):
        self.send_response(200)
        self.send_header('Content-Type', kind)
        self.send_header('Content-Length', str(len(body)))
        if digest:
            self.send_header('Docker-Content-Digest', digest)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)


def inventory(path):
    root = json.loads(path.read_bytes())['metadata']['component']
    return root['purl'], root['bom-ref'], bom(path)


with tempfile.TemporaryDirectory() as work, ThreadingHTTPServer(('127.0.0.1', 0), Registry) as site:
    tmp = Path(work)
    host = f'127.0.0.1:{site.server_port}'
    subprocess.run([shutil.which('openssl') or '/test-python/bin/openssl', 'req', '-x509', '-newkey', 'ec',
                    '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1', '-subj', '/CN=fixture',
                    '-addext', 'subjectAltName=IP:127.0.0.1', '-addext', 'basicConstraints=critical,CA:FALSE',
                    '-keyout', 'key', '-out', 'cert.pem'], cwd=tmp, capture_output=True, check=True, timeout=10)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(tmp / 'cert.pem', tmp / 'key')
    site.socket = tls.wrap_socket(site.socket, server_side=True)
    seen = set()
    challenge = f'Bearer realm="https://{host}/token",service="fixture"'
    redirect = None
    Thread(target=site.serve_forever, daemon=True).start()

    env = dict(HOME=work, PATH=os.environ['PATH'], SSL_CERT_FILE=str(tmp / 'cert.pem'),
               TRIVY_CACHE_DIR=os.environ['TRIVY_CACHE_DIR'])
    for tool in ('trivy', 'osv-scanner', 'curl'):
        shim = tmp / tool
        shim.write_text('''#!/bin/sh
case "${0##*/}:$1" in
    trivy:image)
        printf '%s\\n' "$@" >> "$0.args"
        case " $* " in *' --input '*) exec /usr/local/bin/trivy "$@" --skip-db-update --skip-java-db-update ;; esac
        exit 1 ;;
    trivy:sbom) echo '[]' ;;
    osv-scanner:scan) echo '{"results":[]}' ;;
    *) exit 1 ;;
esac
''')
        shim.chmod(0o700)
    native = dict(env, PATH=f"{tmp}:{env['PATH']}", CURL_BIN=str(tmp / 'curl'))
    args = tmp / 'trivy.args'
    out = tmp / 'out'
    actual, expected = out / 'sbom.cdx.json', tmp / 'reference.json'
    repo = f'{host}/team/demo'

    def run(command, settings, check=False, fallback=False):
        seen.clear()
        result = subprocess.run(command, env=settings, cwd=tmp, capture_output=True, timeout=60, check=check)
        assert 'invalid' not in seen and args.exists() == fallback, 'invalid registry request or Trivy image fallback'
        assert ('exchange' in seen) == (not static and challenge.startswith('Bearer'))
        if not check:
            output = result.stdout + result.stderr + b''.join(p.read_bytes() for p in out.glob('*') if p.is_file())
            assert not any(token in output for token in [b'synthetic', b'issued-fixture', b'static-fixture', BASIC.encode()])

    for kind in ['tag', 'index', 'manifest', 'docker', 'repeated']:
        objects, index, manifest, config, layer = fixture(tmp / 'image.tar', repeated=kind == 'repeated', docker=kind == 'docker')
        suffix = {'index': '@' + index, 'manifest': '@' + manifest}.get(kind, ':tag')
        static = kind == 'index'
        auth = STATIC if static else CREDENTIALS
        ref = repo + suffix
        scan = ['paikata', 'image', ref, '--out', out]
        remote = dict(auth, TRIVY_IMAGE_SRC='remote')
        required = {'manifests/' + suffix[1:], 'manifests/' + manifest, 'blobs/' + config, 'blobs/' + layer}
        run(['trivy', 'image', '--image-src', 'remote', '--cache-backend', 'memory', '--format', 'cyclonedx',
             '--offline-scan', '--skip-db-update', '--skip-java-db-update', '--skip-version-check', '--quiet',
             '--disable-telemetry', '--skip-check-update', '--output', expected, ref], env | remote, check=True)
        assert required <= seen
        run(scan, native | remote, fallback=kind == 'repeated')
        assert required <= seen and inventory(actual) == inventory(expected), kind
        if kind == 'repeated':
            argv = args.read_text().splitlines()
            assert '--input' in argv and ref not in argv and not Path(argv[argv.index('--input') + 1]).exists()
            args.unlink()
            break
        corrupt = {'tag': 'manifests/' + manifest, 'index': 'blobs/' + config,
                   'manifest': 'manifests/' + manifest, 'docker': 'blobs/' + layer}[kind]
        desc, data = objects[corrupt]
        objects[corrupt] = desc, data[:-1] + bytes([data[-1] ^ 1]) if kind == 'docker' else data.replace(b'": ', b'" :', 1)
        run(scan, native | remote)
        assert corrupt in seen and not actual.exists(), suffix
        assert any(s.startswith('sbom:') for s in json.loads((out / 'findings.json').read_bytes())['failed_scopes'])
        objects[corrupt] = desc, data

    objects, index, manifest, config, layer = fixture(tmp / 'image.tar')
    challenge = 'Basic realm="fixture"'
    redirect = '/download'
    run(scan, native | CREDENTIALS)
    assert 'redirect' in seen and actual.exists()
    redirect = f'http://{host}/download'
    run(scan, native | CREDENTIALS)
    assert 'redirect' not in seen and not actual.exists()
    for realm in [f'http://{host}/token', f'https://localhost:{site.server_port}/token']:
        challenge = f'Bearer realm="{realm}",service="fixture"'
        seen.clear()
        subprocess.run(scan, env=native | CREDENTIALS, cwd=tmp, capture_output=True, timeout=30)
        assert seen == {'request'} and not actual.exists() and not args.exists()
    for settings in [dict(SSL_CERT_FILE=''), dict(DOCKER_HOST='unix:///missing')]:
        seen.clear()
        subprocess.run(scan, env=native | settings, cwd=tmp, capture_output=True, timeout=30)
        assert not seen and not actual.exists()
        assert args.exists() == ('DOCKER_HOST' in settings)
        args.unlink(missing_ok=True)
    seen.clear()
    subprocess.run(['paikata', 'image', repo + ':tag', '--offline', '--out', out],
                   env=native, cwd=tmp, capture_output=True, timeout=30)
    argv = args.read_text().splitlines()
    assert not seen and argv.count('--image-src') == 1 and argv[argv.index('--image-src') + 1] == 'docker'
    site.shutdown()
