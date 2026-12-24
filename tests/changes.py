"""Run inside the scanner image with no network or advisory databases."""

import json
import os
import subprocess
import tempfile
from pathlib import Path

GIT = '/test-python/bin/git' if Path('/test-python/bin/git').is_file() else 'git'


with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    repo = root / 'repo'
    repo.mkdir()
    bundles = root / 'bundles'
    bundles.mkdir()
    for key in ('TRIVY_CACHE_DIR', 'OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY'):
        (root / key).mkdir()
        os.environ[key] = str(root / key)

    def git(*args, cwd=repo):
        return subprocess.check_output([GIT, *args], cwd=cwd, text=True).strip()

    def commit():
        git('add', '.')
        git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', 'commit', '-qm', 'fixture')
        return git('rev-parse', 'HEAD')

    git('init', '-q', '--template=')
    secret = 'AKIA' + 'B2D3F4G5H6J7K2LM'
    (repo / 'early.txt').write_text('early\n')
    commit()
    rust = 'fn main() { client.danger_accept_invalid_certs(true); }\n'
    (repo / 'old.rs').write_text(rust + '// ' + secret + '\n')
    (repo / 'Dockerfile').write_text('FROM scratch\nUSER root\n')
    path = repo / 'src/one file.rs'
    path.parent.mkdir()
    path.write_text('fn main() {}\n')
    ancestor = commit()
    git('checkout', '-qb', 'base')
    (repo / 'README.md').write_text('unrelated')
    commit()
    (repo / 'CHANGELOG.md').write_text('unrelated')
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
        ('computed', lambda: path.write_text('fn main() { let yes = true; client.danger_accept_invalid_certs(yes); }\n')),
        ('broken', lambda: path.write_text('fn main(\n')),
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

    def run(name, sha, *args, source=bundle, **env):
        dest = root / name
        subprocess.run(['paikata', 'run', 'acme/repo', sha, '--offline', '--bundle', source,
                        '--out', dest, *args], check=True, env={**os.environ, **env})
        return json.loads((dest / 'findings.json').read_bytes())

    def located(report):
        return [(r['scope'].split(':')[0], r.get('file')) for r in report['findings']]

    docs = run('docs-native', base, '--diff-base', ancestor, PATH='/usr/local/bin')
    assert docs['changes']['files'] == 2 and not docs['failed_scopes']
    assert run('docs-reference', base, '--diff-base', ancestor, GIT_BIN=GIT) == docs
    for file in ('findings.json', 'findings.sarif'):
        assert (root / 'docs-native' / file).read_bytes() == (root / 'docs-reference' / file).read_bytes()

    changes = {'base': base, 'merge_base': ancestor, 'files': 1, 'full': []}
    result = run('pr', head, '--diff-base', base)
    assert result['changes'] == changes and not result['failed_scopes'], result['failed_scopes']
    assert located(result) == [('history', 'removed.txt'), ('sast', 'src/one file.rs')]
    assert run('pr-reference', head, '--diff-base', base, GIT_BIN=GIT) == result
    for file in ('findings.json', 'findings.sarif'):
        assert (root / 'pr' / file).read_bytes() == (root / 'pr-reference' / file).read_bytes()
    assert not (root / 'pr/sbom.cdx.json').exists()
    sarif = json.loads((root / 'pr/findings.sarif').read_bytes())
    assert sarif['runs'][0]['properties']['changes'] == changes
    assert secret not in json.dumps([result, sarif])
    assert run('native', head, '--diff-base', base, OPENGREP_BIN='/missing') == result
    computed = run('computed', branches['computed'], '--diff-base', base, OPENGREP_BIN='/missing')
    assert computed['changes'] == changes and not computed['failed_scopes']
    assert located(computed) == located(result)
    assert computed['findings'][1]['rule_id'] == 'rust-reqwest-certificates'
    partial = run('partial', branches['broken'], '--diff-base', base, OPENGREP_BIN='/missing')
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
        assert 'changes' not in full and 'history:acme/repo' not in full['failed_scopes']
        assert ('sast', 'old.rs') in located(full)
        # A resolved merge base keeps history on the pull request's commits.
        assert (('history', 'old.rs') in located(full)) == (name != 'link'), name
        assert ('history', 'removed.txt') in located(full), name

    # A shallow fetch reaching the merge base from both tips gives the same report as full history.
    shallow = root / 'shallow.git'
    git('init', '-q', '--bare', '--template=', shallow, cwd=root)
    git('fetch', '-q', '--depth=3', f'file://{repo}', 'pr:refs/heads/pr', 'base:refs/heads/base', cwd=shallow)
    assert (shallow / 'shallow').read_text().split() == [ancestor]
    git('bundle', 'create', root / 'unmarked.bundle', '--branches', cwd=shallow)
    git('update-ref', f'refs/shallow/{ancestor}', ancestor, cwd=shallow)
    git('bundle', 'create', root / 'shallow.bundle', '--all', cwd=shallow)
    assert run('shallow', head, '--diff-base', base, source=root / 'shallow.bundle') == result
    # Without the boundary refs, or without a base, the history is incomplete rather than clean.
    for name, args in [('unmarked', ['--diff-base', base]), ('shallow-full', [])]:
        source = root / ('unmarked.bundle' if name == 'unmarked' else 'shallow.bundle')
        report = run(name, head, *args, source=source)
        assert 'changes' not in report and 'history:acme/repo' in report['failed_scopes'], name
        if name == 'shallow-full':
            assert ('history', 'removed.txt') in located(report), name

    # A repeat scan checks history only for commits added since one an earlier scan covered, including a
    # branch merged in that forked before it, and still scans the whole tree.
    def leaks(report):
        return {(r['file'], r['fingerprint']) for r in report['findings'] if r['scope'].startswith('history:')}

    def tree(report):
        return [(r['scope'], r.get('file')) for r in report['findings'] if not r['scope'].startswith('history:')]

    git('checkout', '-qb', 'trunk', ancestor)
    (repo / 'added.txt').write_text(secret.replace('B2D3', 'C3E4') + '\n')
    commit()
    (repo / 'added.txt').unlink()
    second = commit()
    git('checkout', '-qb', 'side', ancestor)
    (repo / 'side.txt').write_text(secret.replace('B2D3', 'D4F5') + '\n')
    commit()
    (repo / 'side.txt').write_text('clean\n')
    commit()
    git('checkout', '-q', 'trunk')
    git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', 'merge', '-q', '--no-ff', '-m', 'merge', 'side')
    tip = git('rev-parse', 'HEAD')
    git('checkout', '-qb', 'rewritten', second)
    (repo / 'other.txt').write_text('other\n')
    rewritten = commit()
    ranges = root / 'ranges.bundle'
    git('bundle', 'create', ranges, 'trunk', 'rewritten')
    everything = run('range-full', tip, source=ranges)
    earlier = run('range-earlier', second, source=ranges)
    assert 'history' not in everything and 'history:acme/repo' not in everything['failed_scopes']
    assert {f for f, _ in leaks(everything)} == {'old.rs', 'added.txt', 'side.txt'}
    assert {f for f, _ in leaks(earlier)} == {'old.rs', 'added.txt'}
    ranged = run('range', tip, '--history-base', second, source=ranges)
    assert ranged['history'] == {'base': second} and 'history:acme/repo' not in ranged['failed_scopes']
    assert {f for f, _ in leaks(ranged)} == {'side.txt'}
    assert leaks(earlier) | leaks(ranged) == leaks(everything)
    assert tree(ranged) == tree(everything) and tree(ranged), (tree(ranged), tree(everything))
    sarif = json.loads((root / 'range/findings.sarif').read_bytes())
    assert sarif['runs'][0]['properties']['history'] == {'base': second}
    assert secret not in json.dumps([ranged, sarif]) and (root / 'range/sbom.cdx.json').exists()
    assert leaks(run('range-empty', tip, '--history-base', tip, source=ranges)) == set()
    # A force push leaves the old tip unrelated, an unknown commit has no history to compare and a shallow
    # boundary among the new commits hides some: each takes the same history as a full scan, never a range.
    assert leaks(run('rewritten-full', rewritten, source=ranges)) == leaks(earlier)
    for name, base_sha in [('forced', tip), ('unknown', 'a' * 40)]:
        report = run('range-' + name, rewritten, '--history-base', base_sha, source=ranges)
        assert 'history' not in report and 'history:acme/repo' not in report['failed_scopes'], name
        assert leaks(report) == leaks(earlier), name
    gap = root / 'range-gap.git'
    git('init', '-q', '--bare', '--template=', gap, cwd=root)
    git('fetch', '-q', '--depth=2', f'file://{repo}', 'trunk:refs/heads/trunk', cwd=gap)
    for boundary in (gap / 'shallow').read_text().split():
        git('update-ref', 'refs/shallow/' + boundary, boundary, cwd=gap)
    git('bundle', 'create', root / 'range-gap.bundle', '--all', cwd=gap)
    report = run('range-gap', tip, '--history-base', second, source=root / 'range-gap.bundle')
    assert 'history' not in report and 'history:acme/repo' in report['failed_scopes']
    conflict = subprocess.run(['paikata', 'run', 'acme/repo', tip, '--offline', '--bundle', ranges, '--out',
                               root / 'range-conflict', '--history-base', second, '--diff-base', base],
                              capture_output=True)
    assert conflict.returncode != 0

    request = dict(id='pr', repository='acme/repo', commit=head, diff_base=base)
    replies = subprocess.check_output(['paikata', 'worker', 'acme', '--bundles', bundles, '--metrics',
                                       '--out', root / 'reports'], input=json.dumps(request) + '\n', text=True)
    assert list(map(json.loads, replies.splitlines())) == [{'ready': True}, {'id': 'pr', 'status': 'changes'}]
    assert json.loads((root / 'reports/pr/findings.json').read_bytes()) == result
    assert 'paikata_job_info{operation="run",status="changes"} 1' in (root / 'reports/pr/metrics.prom').read_text()
    assert 'paikata_worker_jobs_total{status="changes"} 1' in (root / 'reports/worker.prom').read_text()
    (root / 'ranges.bundle').rename(bundles / 'range.bundle')
    jobs = [dict(id='range', repository='acme/repo', commit=tip, history_base=second),
            dict(id='both', repository='acme/repo', commit=tip, history_base=second, diff_base=base)]
    replies = subprocess.check_output(['paikata', 'worker', 'acme', '--bundles', bundles, '--out', root / 'range-reports'],
                                      input=''.join(json.dumps(job) + '\n' for job in jobs), text=True)
    assert list(map(json.loads, replies.splitlines())) == [
        {'ready': True}, {'id': 'range', 'status': 'partial'}, {'id': 'both', 'status': 'failed'}], replies
    assert json.loads((root / 'range-reports/range/findings.json').read_bytes())['history'] == {'base': second}
    assert not list((root / 'range-reports').rglob('*.prom'))
