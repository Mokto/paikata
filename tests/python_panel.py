"""Compare offline Python snapshots. See tests/python-panel.md for the frozen inputs."""

import argparse
import json
from pathlib import Path
import re
import resource
import subprocess
import sys
import tarfile
import tempfile
import time


def snapshot(tree, repo, revision):
    tree.mkdir()
    with tempfile.TemporaryFile() as archive:
        subprocess.run(['curl', '--fail', '--silent', '--show-error', '--max-filesize', '134217728',
                        '--max-time', '120', f'https://codeload.github.com/{repo}/tar.gz/{revision}'],
                       stdout=archive, check=True, timeout=130)
        archive.seek(0)
        size = 0
        with tarfile.open(fileobj=archive, mode='r|gz') as tar:
            for i, member in enumerate(tar):
                size += member.size
                if i > 100000 or size > 512 * 1024**2:
                    raise ValueError('archive limit')
                if not member.isfile() or not member.name.endswith(('.py', '.pyi')):
                    continue
                prefix, _, name = member.name.partition('/')
                if (not prefix.endswith('-' + revision) or '..' in name.split('/')
                        or name.startswith('/') or '\\' in name or member.size > 16 * 1024**2):
                    raise ValueError('invalid member')
                path = tree / name
                path.parent.mkdir(parents=True, exist_ok=True)
                with path.open('xb') as f:
                    f.write(tar.extractfile(member).read())
    if not any(tree.rglob('*.py')):
        raise ValueError('empty snapshot')


def measure():
    start = time.monotonic()
    subprocess.run(['paikata', 'scan', '/tree', '--offline', '--target', 'panel', '--out', '/out'],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=240)
    wall = time.monotonic() - start
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    print(json.dumps(dict(wall=wall, cpu=usage.ru_utime + usage.ru_stime,
                          peak=int(Path('/sys/fs/cgroup/memory.peak').read_text()))))


def container(tree):
    return ['docker', 'run', '--rm', '--network', 'none', '--read-only', '--cpus', '2',
            '--memory', '2g', '--memory-swap', '2g', '--cap-drop', 'ALL',
            '--security-opt=no-new-privileges', '--tmpfs', '/tmp:rw,exec,size=1200m',
            '-v', f'{tree}:/tree:ro', '-w', '/tmp']


def scan(tree, out, image, volume):
    out.mkdir()
    cmd = container(tree) + [
        '-v', f'{volume}:/data:ro', '-e', 'TRIVY_CACHE_DIR=/data',
        '-e', 'OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/data/osv', '-e', 'PAIKATA_WORKER_CPUS=2',
        '-v', f'{out}:/out:rw', '-v', f'{Path(__file__).resolve()}:/measure.py:ro',
        '--entrypoint', 'python3', image, '-I', '/measure.py', 'measure']
    (out / 'metrics.json').write_bytes(subprocess.check_output(cmd, timeout=270))


def reference(tree, out, image):
    cmd = container(tree) + [
        '-v', f'{Path("rules.yaml").resolve()}:/rules.yaml:ro', '-e', 'OPENGREP_SEND_METRICS=off',
        '-e', 'OCAMLRUNPARAM=s=4000000', '--entrypoint', 'opengrep', image, 'scan',
        '--config', '/rules.yaml', '--jobs', '2', '--no-rewrite-rule-ids', '--disable-nosem',
        '--no-git-ignore', '--verbose', '--json', '--max-target-bytes=1000000', '/tree']
    data = json.loads(subprocess.check_output(cmd, stderr=subprocess.DEVNULL, timeout=240))
    if not data['paths']['scanned'] or any(not e.get('path') for e in data['errors']):
        raise RuntimeError('missing targets or unscoped reference error')
    clean = dict(paths=dict(scanned=data['paths']['scanned']),
                 errors=[dict(path=e['path']) for e in data['errors']],
                 results=[dict(path=r['path'], check_id=r['check_id'],
                               start=dict(offset=r['start']['offset']), end=dict(offset=r['end']['offset']))
                          for r in data['results']])
    out.write_text(json.dumps(clean, sort_keys=True))


def compare(tree, result):
    proc = subprocess.run(['target/release/examples/parity', result / 'ranges.json', tree, '/tree'],
                          stdout=subprocess.PIPE, timeout=180, check=False)
    lines = proc.stdout.decode().splitlines()
    summary = next(line for line in lines if ' files compared in ' in line)
    native, fallback, errors = map(int, re.findall(r'(\d+) (?:files compared|left to|with tool)', summary))
    differences = sum(line.startswith(('NATIVE ONLY', 'TOOL ONLY')) for line in lines)
    if proc.returncode != int(bool(differences)):
        raise RuntimeError('provider comparison failed')
    reports = [name for name in ('findings.json', 'findings.sarif') if
               (result / 'legacy' / name).read_bytes() != (result / 'candidate' / name).read_bytes()]
    stats = dict(native=native, fallback=fallback, errors=errors, differences=differences, reports=reports)
    for name in ('legacy', 'candidate'):
        folder = result / name
        report = json.loads((folder / 'findings.json').read_bytes())
        stats[name] = dict(json.loads((folder / 'metrics.json').read_bytes()),
                           hits=len(report['findings']), failures=report['failed_scopes'])
    return stats


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('panel', choices=['first', 'reserve'])
    parser.add_argument('work', type=Path)
    parser.add_argument('volume')
    parser.add_argument('legacy')
    parser.add_argument('candidate')
    args = parser.parse_args()
    work = args.work.resolve()
    work.mkdir(mode=0o700)
    images = subprocess.check_output(['docker', 'image', 'inspect', args.legacy, args.candidate,
                                      '--format', '{{.Id}}'], text=True).splitlines()
    legacy, candidate = images
    print('legacy', legacy, 'candidate', candidate, flush=True)
    subprocess.run(['cargo', 'build', '--locked', '--release', '-p', 'paikata-engine', '--example', 'parity'], check=True)
    rows = [line.split() for line in Path(__file__).with_name('python-panel.txt').read_text().splitlines()]
    panel = [(repo, rev) for group, repo, rev in rows if group == args.panel]
    if not panel or len({repo.lower() for _, repo, _ in rows}) != len(rows):
        raise ValueError('empty or overlapping panel')
    for repo, revision in panel:
        if not re.fullmatch(r'[\w.-]+/[\w.-]+', repo) or not re.fullmatch('[a-f0-9]{40}', revision):
            raise ValueError('invalid pin')
        result = work / revision
        result.mkdir()
        tree = result / 'tree'
        snapshot(tree, repo, revision)
        reference(tree, result / 'ranges.json', legacy)
        scan(tree, result / 'legacy', legacy, args.volume)
        print(repo, 'reference ready', flush=True)
    failed = False
    for repo, revision in panel:
        result = work / revision
        tree = result / 'tree'
        scan(tree, result / 'candidate', candidate, args.volume)
        stats = compare(tree, result)
        print(repo, json.dumps(stats), flush=True)
        failed |= bool(stats['reports'] or stats['differences'])
    return int(failed)


if __name__ == '__main__':
    if sys.argv[1:] == ['measure']:
        measure()
    else:
        raise SystemExit(main())
