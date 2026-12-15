"""Run inside the scanner image with no network or advisory databases."""

import json
import os
import subprocess
import tempfile
from pathlib import Path


with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    repo = root / 'repo'
    repo.mkdir()
    bundles = root / 'bundles'
    bundles.mkdir()
    for key in ('TRIVY_CACHE_DIR', 'OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY'):
        (root / key).mkdir()
        os.environ[key] = str(root / key)

    def git(*args):
        return subprocess.check_output(['git', *args], cwd=repo, text=True).strip()

    def commit():
        git('add', '.')
        git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', 'commit', '-qm', 'fixture')
        return git('rev-parse', 'HEAD')

    git('init', '-q', '--template=')
    secret = 'AKIA' + 'B2D3F4G5H6J7K2LM'
    rust = 'fn main() { client.danger_accept_invalid_certs(true); }\n'
    (repo / 'old.rs').write_text(rust + '// ' + secret + '\n')
    (repo / 'Dockerfile').write_text('FROM scratch\nUSER root\n')
    path = repo / 'src/one file.rs'
    path.parent.mkdir()
    path.write_text('fn main() {}\n')
    ancestor = commit()
    git('checkout', '-qb', 'base')
    (repo / 'README.md').write_text('unrelated')
    base = commit()
    git('checkout', '-qb', 'pr', ancestor)
    (repo / 'removed.txt').write_text(secret + '\n')
    commit()
    (repo / 'removed.txt').unlink()
    path.write_text(rust)
    head = commit()
    (repo / 'Dockerfile').write_text('FROM scratch\nUSER 1000\n')
    mixed = commit()
    bundle = bundles / 'pr.bundle'
    git('bundle', 'create', bundle, '--branches')

    def run(name, sha, *args, **env):
        dest = root / name
        subprocess.run(['paikata', 'run', 'acme/repo', sha, '--offline', '--bundle', bundle,
                        '--out', dest, *args], check=True, env={**os.environ, **env})
        return json.loads((dest / 'findings.json').read_bytes())

    changes = {'base': base, 'merge_base': ancestor, 'files': 1}
    result = run('pr', head, '--diff-base', base)
    assert result['changes'] == changes and not result['failed_scopes'], result['failed_scopes']
    assert [(r['scope'], r['file']) for r in result['findings']] == [
        ('history:acme/repo', 'removed.txt'), ('sast:acme/repo', 'src/one file.rs')]
    assert not (root / 'pr/sbom.cdx.json').exists()
    sarif = json.loads((root / 'pr/findings.sarif').read_bytes())
    assert sarif['runs'][0]['properties']['changes'] == changes
    assert secret not in json.dumps([result, sarif])
    partial = run('partial', head, '--diff-base', base, OPENGREP_BIN='/missing')
    assert partial['changes'] == changes and partial['failed_scopes'] == ['sast:acme/repo']
    assert partial['findings'] == result['findings'][:1]
    for name, sha, args in [('full', head, []), ('mixed', mixed, ['--diff-base', base]),
                            ('missing', head, ['--diff-base', 'a' * 40])]:
        full = run(name, sha, *args)
        assert 'changes' not in full
        assert any(r.get('file') == 'old.rs' and r['scope'] == 'sast:acme/repo' for r in full['findings'])

    request = dict(id='pr', repository='acme/repo', commit=head, diff_base=base)
    replies = subprocess.check_output(['paikata', 'worker', 'acme', '--bundles', bundles, '--metrics',
                                       '--out', root / 'reports'], input=json.dumps(request) + '\n', text=True)
    assert list(map(json.loads, replies.splitlines())) == [{'ready': True}, {'id': 'pr', 'status': 'changes'}]
    assert json.loads((root / 'reports/pr/findings.json').read_bytes()) == result
    assert 'paikata_worker_jobs_total{status="changes"} 1' in (root / 'reports/worker.prom').read_text()
