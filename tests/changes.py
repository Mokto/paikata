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
    branches = {}
    for name, change in [
        ('docs', lambda: (repo / 'docs').mkdir() or (repo / 'docs/notes.md').write_text(secret + '\n')),
        ('mixed', lambda: (repo / 'Dockerfile').write_text('FROM scratch\nUSER 1000\n')),
        ('deleted', lambda: (repo / 'Dockerfile').unlink()),
        ('manifest', lambda: (repo / 'package.json').write_text('{"name":"x","version":"1.0.0"}\n')),
        ('link', lambda: (repo / 'link').symlink_to('old.rs')),
        ('ignored', lambda: (repo / '.semgrepignore').write_text('generated/\n')),
    ]:
        git('checkout', '-qb', name, head)
        change()
        branches[name] = commit()
    bundle = bundles / 'pr.bundle'
    git('bundle', 'create', bundle, '--branches')

    def run(name, sha, *args, **env):
        dest = root / name
        subprocess.run(['paikata', 'run', 'acme/repo', sha, '--offline', '--bundle', bundle,
                        '--out', dest, *args], check=True, env={**os.environ, **env})
        return json.loads((dest / 'findings.json').read_bytes())

    def located(report):
        return [(r['scope'].split(':')[0], r.get('file')) for r in report['findings']]

    changes = {'base': base, 'merge_base': ancestor, 'files': 1, 'full': []}
    result = run('pr', head, '--diff-base', base)
    assert result['changes'] == changes and not result['failed_scopes'], result['failed_scopes']
    assert located(result) == [('history', 'removed.txt'), ('sast', 'src/one file.rs')]
    assert not (root / 'pr/sbom.cdx.json').exists()
    sarif = json.loads((root / 'pr/findings.sarif').read_bytes())
    assert sarif['runs'][0]['properties']['changes'] == changes
    assert secret not in json.dumps([result, sarif])
    partial = run('partial', head, '--diff-base', base, OPENGREP_BIN='/missing')
    assert partial['changes'] == changes and partial['failed_scopes'] == ['sast:acme/repo']
    assert partial['findings'] == result['findings'][:1]

    # Each change runs its own checks: secrets and source policies on changed files, and only the
    # whole-repository checks those paths can affect.
    selected = {
        'docs': (2, []),
        'mixed': (2, ['iac']),
        'deleted': (1, ['iac']),
        'manifest': (2, ['deps', 'license', 'malware', 'sbom', 'remediation', 'eol']),
    }
    reports = {}
    for name, (files, full) in selected.items():
        report = reports[name] = run(name, branches[name], '--diff-base', base)
        assert report['changes'] == {**changes, 'files': files, 'full': full}, (name, report['changes'])
        assert ('sast', 'old.rs') not in located(report), name
        assert all(s.split(':')[0] in full for s in report['failed_scopes']), report['failed_scopes']
        assert 'deps' in full or not (root / name / 'sbom.cdx.json').exists(), name
        assert secret not in (root / name / 'findings.json').read_text()
    assert {('secrets', 'docs/notes.md'), ('history', 'docs/notes.md')} <= set(located(reports['docs']))
    assert ('iac', 'Dockerfile') in located(reports['mixed'])
    ignored = run('ignored', branches['ignored'], '--diff-base', base)
    assert ignored['changes']['full'][0] == 'sast' and ('sast', 'old.rs') in located(ignored)
    for name, sha, args in [('full', head, []), ('link', branches['link'], ['--diff-base', base]),
                            ('missing', head, ['--diff-base', 'a' * 40])]:
        full = run(name, sha, *args)
        assert 'changes' not in full
        assert ('sast', 'old.rs') in located(full)

    request = dict(id='pr', repository='acme/repo', commit=head, diff_base=base)
    replies = subprocess.check_output(['paikata', 'worker', 'acme', '--bundles', bundles, '--metrics',
                                       '--out', root / 'reports'], input=json.dumps(request) + '\n', text=True)
    assert list(map(json.loads, replies.splitlines())) == [{'ready': True}, {'id': 'pr', 'status': 'changes'}]
    assert json.loads((root / 'reports/pr/findings.json').read_bytes()) == result
    assert 'paikata_worker_jobs_total{status="changes"} 1' in (root / 'reports/worker.prom').read_text()
