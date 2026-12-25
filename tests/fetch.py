"""Run /test-python/bin/python3 /tests/fetch.py with --network none --add-host git.example.org:127.0.0.1."""

import base64
import json
import os
import socket
import ssl
import subprocess
import tempfile
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread


HOST = 'git.example.org'
REPO = 'acme/demo'
REFS = f'/{REPO}.git/info/refs?service=git-upload-pack'
RPC = f'/{REPO}.git/git-upload-pack'
TOKEN = b'fixture-fetch-sentinel'
BASIC = base64.b64encode(b'x-access-token:' + TOKEN)
AUTH = 'Basic ' + BASIC.decode()
MIME = 'application/x-git-upload-pack-'


def pkt(data):
    return f'{len(data) + 4:04x}'.encode() + data


class Enterprise(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, data, kind):
        requests.append((self.command, self.path))
        assert self.headers['Host'] == HOST
        assert self.headers.get_all('Authorization') == [AUTH]
        assert not any(key in self.headers for key in ('Git-Protocol', 'Cookie', 'Proxy-Authorization'))
        redirect = mode == 'redirect-' + self.command
        if mode == 'timeout':
            time.sleep(0.65)
        self.send_response(307 if redirect else 200)
        if redirect:
            self.send_header('Location', f'https://{HOST}/redirected')
        self.send_header('Set-Cookie', 'fixture=bad; Path=/; Secure')
        self.send_header('Content-Type', MIME + kind)
        self.send_header('Content-Length', str(len(data)))
        try:
            self.end_headers()
            self.wfile.write(data)
        except (ssl.SSLEOFError, ConnectionError):
            if mode != 'timeout':
                raise

    def do_GET(self):
        info = refs
        if mode == 'raw':
            info = info.replace(b'side-band-64k', b'other-feature')
        elif mode == 'format':
            info = info.replace(b'object-format=sha1', b'object-format=sha2')
        elif mode == 'v2':
            info = pkt(b'version 2\n') + b'0000'
        self.reply(pkt(b'# service=git-upload-pack\n') + b'0000' + info, 'advertisement')

    def do_POST(self):
        assert self.headers['Content-Type'] == MIME + 'request'
        length = int(self.headers['Content-Length'])
        assert 0 < length < 1024
        body = self.rfile.read(length)
        wants.append(body)
        if mode == 'wrong':
            body = body.replace(head.encode(), base.encode())
        data = git('upload-pack', '--stateless-rpc', '.', data=body)
        if mode == 'error':
            data = data[:-4] + pkt(b'\x03' + TOKEN + BASIC) + b'0000'
        elif mode == 'oversized':
            data = pkt(b'NAK\n') + b'ffff' + data
        elif mode == 'truncated':
            data = data[:-4]
        elif mode == 'bad-pack':
            data = data.replace(b'PACK', b'FAIL', 1)
        self.reply(data, 'result' if mode != 'mime' else 'unexpected')


assert {name for _, name in socket.if_nameindex()} == {'lo'}
assert socket.gethostbyname_ex(HOST)[2] == ['127.0.0.1']
with tempfile.TemporaryDirectory() as work, HTTPServer(('127.0.0.1', 443), Enterprise) as site:
    root = Path(work)
    repo = root / 'repo'
    repo.mkdir()
    scratch = root / 'scratch'
    scratch.mkdir()

    def git(*args, data=b''):
        return subprocess.run(['/test-python/bin/git', '-c', 'user.name=Fixture', '-c',
                               'user.email=test@example.invalid', *args], cwd=repo, input=data,
                              env=dict(PATH='/test-python/bin:/usr/bin:/bin', HOME=work, GIT_CONFIG_NOSYSTEM='1'),
                              capture_output=True, check=True, timeout=10).stdout

    def commit(name, text):
        (repo / name).write_text(text)
        git('add', '.')
        git('commit', '-qm', 'fixture')
        return git('rev-parse', 'HEAD').decode().strip()

    git('init', '-q', '--template=', '-b', 'main')
    ancestor = commit('.semgrepignore', '\n')
    git('checkout', '-qb', 'pr')
    head = commit('fixture.rs', 'fn main() { md5::compute(data); }\n')
    git('checkout', '-q', 'main')
    base = commit('README.md', 'other branch\n')
    refs = git('upload-pack', '--stateless-rpc', '--advertise-refs', '.')
    assert b'side-band-64k' in refs and b'object-format=sha1' in refs

    def openssl(*args):
        subprocess.run(['/test-python/bin/openssl', *args], cwd=root, capture_output=True, check=True, timeout=10)

    key = ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes']
    openssl('req', '-x509', *key, '-subj', '/CN=Fixture CA', '-days', '1', '-keyout', 'ca.key',
            '-addext', 'basicConstraints=critical,CA:TRUE', '-out', 'ca.pem')
    openssl('req', '-new', *key, '-subj', '/CN=fixture', '-keyout', 'key', '-out', 'csr')
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)

    def certificate(name):
        (root / 'ext').write_text(f'subjectAltName=DNS:{name}\nbasicConstraints=critical,CA:FALSE\n')
        openssl('x509', '-req', '-in', 'csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-set_serial', '1',
                '-days', '1', '-extfile', 'ext', '-out', 'cert')
        tls.load_cert_chain(root / 'cert', root / 'key')

    certificate('other.example.org')
    site.socket = tls.wrap_socket(site.socket, server_side=True)
    Thread(target=site.serve_forever, daemon=True).start()
    (root / '.netrc').write_text(f'machine {HOST} login ignored password ignored\n')
    (root / '.netrc').chmod(0o600)
    marker = root / 'scanned'
    scanner = root / 'trivy'
    scanner.write_text(f'''#!/test-python/bin/python3
import os, sys
from pathlib import Path
seen = repr((sys.argv, dict(os.environ))).encode() + sys.stdin.buffer.read()
clean = not any(s in seen for s in ({TOKEN!r}, {BASIC!r}, b'ca.pem', b'PAIKATA_AUTH', b'GIT_SSL_CAINFO'))
with open({str(marker)!r}, 'a') as marks:
    marks.write('ok\\n' if clean else 'failed\\n')
sys.exit(1)
''')
    scanner.chmod(0o700)
    env = dict(PATH='/usr/local/bin', HOME=work, TMPDIR=str(scratch), TRIVY_BIN=str(scanner),
               OSV_SCANNER_BIN='/missing',
               HTTPS_PROXY='http://127.0.0.1:1', GIT_SSL_NO_VERIFY='true')
    requests, wants = [], []

    def run(case, flag=None, extra=None, success=False):
        global mode
        mode = case
        requests.clear()
        wants.clear()
        marker.unlink(missing_ok=True)
        out = root / case
        args = ['paikata', 'run', REPO, head, '--github-host', HOST, '--token-stdin', '--out', out]
        settings = env.copy()
        if case == 'untrusted':
            settings.update(SSL_CERT_FILE=str(root / 'ca.pem'), CURL_CA_BUNDLE=str(root / 'ca.pem'))
        else:
            args.extend(['--github-ca-cert', root / 'ca.pem'])
        if flag:
            args.extend([flag, extra])
        if case == 'timeout':
            args.extend(['--timeout', '1'])
        result = subprocess.run(args, cwd=root, input=TOKEN + b'\n', env=settings, capture_output=True, timeout=30)
        assert (result.returncode == 0) == success, case
        assert not any(scratch.iterdir()), case
        for data in [result.stdout, result.stderr, *(p.read_bytes() for p in out.glob('*') if p.is_file())]:
            assert TOKEN not in data and BASIC not in data, case
        expected = [] if case in ('untrusted', 'hostname') else [('GET', REFS)]
        if expected and case not in ('redirect-GET', 'format', 'v2'):
            expected.append(('POST', RPC))
        assert requests == expected, case
        report = out / 'findings.json'
        if not success:
            assert not marker.exists() and not report.exists(), case
            return
        # No changed path needs an external scanner in the pull request case.
        assert marker.exists() == (case != 'diff'), case
        assert case == 'diff' or set(marker.read_text().split()) == {'ok'}, case
        assert len(wants) == 1
        lines = wants[0].splitlines()
        assert lines[0][4:].split()[:2] == [b'want', head.encode()]
        assert set(lines[0][4:].split()[2:]) <= {b'ofs-delta', b'no-progress', b'side-band-64k'}
        assert (b'side-band-64k' in lines[0]) == (case != 'raw')
        assert lines[1:] == ([pkt(b'want ' + extra.encode() + b'\n')[:-1]] if extra else []) + [b'00000009done']
        data = json.loads(report.read_bytes())
        assert data['source'] == dict(host=HOST, repository=REPO, commit=head)
        assert [(r['file'], r['rule_id']) for r in data['findings']] == [('fixture.rs', 'rust-md5')], case
        return data

    run('hostname')
    certificate(HOST)
    run('untrusted')
    run('raw', success=True)
    diff = run('diff', '--diff-base', base, success=True)
    assert diff['changes']['base'] == base and diff['changes']['merge_base'] == ancestor
    assert run('history', '--history-base', ancestor, success=True)['history'] == {'base': ancestor}
    for case in ('redirect-GET', 'redirect-POST', 'wrong', 'format', 'v2', 'mime', 'error', 'oversized',
                 'truncated', 'bad-pack', 'timeout'):
        run(case)
    site.shutdown()
