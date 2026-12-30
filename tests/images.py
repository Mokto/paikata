#!/usr/bin/env python3
"""Native image archive checks against forced Trivy, on synthetic Docker and OCI archives.

Run inside the scanner image with prewarmed databases and a writable TRIVY_CACHE_DIR.
"""
import hashlib
import io
import json
import os
import shutil
import sqlite3
import struct
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path


def tar(files):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as t:
        for name, (data, mode) in sorted(files.items()):
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), mode, 0
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def archive(path, layers, labels=None, *, oci=False, zstd=False, nested=False):
    blobs, diff_ids, descriptors = {}, [], []

    def add(data, kind):
        digest = hashlib.sha256(data).hexdigest()
        blobs['blobs/sha256/' + digest] = data
        return {'digest': 'sha256:' + digest, 'size': len(data), 'mediaType': 'application/vnd.oci.image.' + kind}

    for files in layers:
        files = {k: (v.encode() if isinstance(v, str) else v, 0o644) if not isinstance(v, tuple) else v
                 for k, v in files.items()}
        raw = tar(files)
        diff_ids.append("sha256:" + hashlib.sha256(raw).hexdigest())
        if zstd:
            # One single-segment Zstandard frame containing a final raw block (RFC 8878).
            size = (len(raw) - 256).to_bytes(2, 'little')
            block = (len(raw) << 3 | 1).to_bytes(3, 'little')
            raw = b'\x28\xb5\x2f\xfd\x60' + size + block + raw
        descriptors.append(add(raw, 'layer.v1.tar+zstd' if zstd else 'layer.v1.tar'))
    config = json.dumps({"architecture": "arm64", "os": "linux",
                         "config": {"Labels": labels or {}},
                         "rootfs": {"type": "layers", "diff_ids": diff_ids}}).encode()
    layer_names = list(blobs)
    cfg = add(config, 'config.v1+json')
    manifest = json.dumps({'schemaVersion': 2, 'config': cfg, 'layers': descriptors}).encode()
    desc = add(manifest, 'manifest.v1+json')
    desc['annotations'] = {'org.opencontainers.image.ref.name': 'not-a-repo-tag:1'}
    if nested:
        desc = add(json.dumps({'schemaVersion': 2, 'manifests': [desc]}).encode(), 'index.v1+json')
    blobs['index.json'] = json.dumps({'schemaVersion': 2, 'manifests': [desc]}).encode()
    blobs['oci-layout'] = b'{"imageLayoutVersion":"1.0.0"}'
    if not oci:
        blobs['manifest.json'] = json.dumps([{'Config': 'blobs/' + cfg['digest'].replace(':', '/'),
                                             'RepoTags': ['fixture:1'], 'Layers': layer_names}]).encode()
    Path(path).write_bytes(tar({k: (v, 0o444) for k, v in blobs.items()}))
    return blobs


def go_binary(version='v1.2.3', dependency='v1.0.0', *, machine=183, extra='', go='go1.24.6'):
    def string(data):
        n = len(data)
        return (bytes([n]) if n < 128 else bytes([n % 128 + 128, n >> 7])) + data

    module = ('path\texample.org/tool/cmd\n'
              f'mod\texample.org/tool\t{version}\t\n'
              f'dep\texample.org/lib\t{dependency}\th1:' + 'A' * 43 + '=\n' + extra).encode()
    record = (b'\xff Go buildinf:\x08\x02' + bytes(16) + string(go.encode()) +
              string(bytes.fromhex('3077af0c9274080241e1c107e6d618e6') + module +
                     bytes.fromhex('f932433186182072008242104116d8f2')))
    names = b'\0.go.buildinfo\0.shstrtab\0'
    offset = 4096
    header = struct.pack('<16sHHIQQQIHHHHHH', b'\x7fELF\x02\x01\x01', 2, machine, 1, 0, 64, 120,
                         0, 64, 56, 1, 64, 3, 2)
    segment = struct.pack('<IIQQQQQQ', 1, 6, offset, offset, offset, len(record), len(record), 4096)
    info = struct.pack('<IIQQQQIIQQ', 1, 1, 3, offset, offset, len(record), 0, 0, 16, 0)
    strings = struct.pack('<IIQQQQIIQQ', 15, 3, 0, 0, offset + len(record), len(names), 0, 0, 1, 0)
    return (header + segment + bytes(64) + info + strings).ljust(offset, b'\0') + record + names


def rpm_header(name, vendor, dependency=None, *, epoch=2):
    body, tags = bytearray(), []

    def field(tag, kind, value, count=1):
        if kind == 4:
            body.extend(bytes(-len(body) % 4))
            value = struct.pack('>I', value)
        elif isinstance(value, str):
            value = value.encode() + b'\0'
        tags.append(struct.pack('>IIII', tag, kind, len(body), count))
        body.extend(value)

    field(1000, 6, name)
    field(1001, 6, '1.2')
    field(1002, 6, '3')
    field(1003, 4, epoch)
    field(1011, 6, vendor)
    field(1014, 6, 'MIT OR Apache-2.0')
    field(1022, 6, 'aarch64')
    field(1044, 6, 'source-name-1.2-3.src.rpm')
    field(1047, 8, name)
    if dependency:
        field(1049, 8, dependency)
        field(1116, 4, 0)
        field(1117, 8, 'demo.egg-info')
        field(1118, 8, '/lib/')
    field(5000, 7, bytes(5000), 5000)
    tags.insert(0, struct.pack('>IIII', 63, 7, len(body), 16))
    body.extend(struct.pack('>IIiI', 63, 7, -16 * len(tags), 16))
    field(261, 7, bytes(range(16)), 16)
    field(1008, 4, 1)
    return struct.pack('>II', len(tags), len(body)) + b''.join(tags) + body


def rpm_layer(vendor='Fedora Project', *, truncated=False):
    db = sqlite3.connect(':memory:')
    try:
        db.execute('PRAGMA page_size=4096')
        db.execute("CREATE TABLE 'Packages' (hnum INTEGER PRIMARY KEY AUTOINCREMENT,blob BLOB NOT NULL)")
        if vendor in ('Rocky Enterprise Software Foundation', 'AlmaLinux'):
            distro, label = ('almalinux', 'AlmaLinux') if vendor == 'AlmaLinux' else ('rocky', 'Rocky Linux')
            db.executemany('INSERT INTO Packages(blob) VALUES (?)', [
                (rpm_header('curl', vendor, epoch=0),), (rpm_header('openssl-libs', vendor),)])
            db.commit()
            return {'usr/lib/sysimage/rpm/rpmdb.sqlite': db.serialize(),
                    f'etc/{distro}-release': f'{label} release 9.9 (Fixture)\n',
                    'etc/os-release': f'ID={distro}\nVERSION_ID="9.9"\n'}
        db.executemany('INSERT INTO Packages(blob) VALUES (?)', [
            (rpm_header('lib++', vendor),), (rpm_header('app', vendor, 'lib++'),)])
        db.commit()
        data = db.serialize()
        return {'usr/lib/sysimage/rpm/rpmdb.sqlite': data[:-4096] if truncated else data,
                'usr/lib/fedora-release': 'Fedora release 43 (Forty Three)\n',
                'usr/lib/os-release': 'ID=fedora\nVERSION_ID=43\n',
                'lib/demo.egg-info': 'Name: demo\nVersion: 1.0\n'}
    finally:
        db.close()


def dpkg(*packages):
    return "".join(f"Package: {name}\nStatus: install ok installed\nVersion: {version}\n"
                   f"Architecture: arm64\nMaintainer: Fixture <fixture@example.invalid>\n{extra}"
                   f"Description: synthetic\n continued\n\n" for name, version, extra in packages)


DEBIAN = {
    "etc/debian_version": "12.4\n",
    "var/lib/dpkg/status": dpkg(("apt", "2.6.1", "Depends: libc6 (>= 2.34), gpgv | gpgv2\n"),
                                ("libc6", "2.36-9+deb12u3", "Source: glibc\n"),
                                ("bsdutils", "1:2.38.1-5+b1", "Source: util-linux (2.38.1-5)\n")),
    "var/lib/dpkg/available": "Package: apt\nVersion: 2.6.1\nSHA256: " + "ab" * 32 + "\n\n",
    "var/lib/dpkg/info/apt.md5sums": "d41d8cd98f00b204e9800998ecf8427e  usr/bin/apt\n",
    "usr/share/doc/apt/copyright": "Format: x\n\nFiles: *\nLicense: GPL-2+\n\nLicense: BSD-3-clause or MIT\n",
    "usr/share/doc/libc6/copyright": "see /usr/share/common-licenses/LGPL-2.1\n",
}
UPPER = {
    "usr/share/doc/libc6/.wh.copyright": "",
    "var/lib/dpkg/status": DEBIAN["var/lib/dpkg/status"] + dpkg(("tzdata", "2024a-0+deb12u1", "")),
    "usr/bin/tool": (b"\x7fELF plain", 0o755),
}
UBUNTU = {
    "etc/debian_version": "bookworm/sid\n",
    "etc/lsb-release": "DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE=22.04\n",
    "etc/os-release": 'ID=ubuntu\nVERSION_ID="22.04"\n',
    "var/lib/dpkg/status": dpkg(("openssl", "3.0.2-0ubuntu1", "Depends: libssl3\n"),
                                ("libssl3", "3.0.2-0ubuntu1", "Source: openssl\n")),
}
ALPINE = {
    "etc/alpine-release": "3.19.1\n",
    "etc/os-release": 'ID=alpine\nVERSION_ID=3.19.1\n',
    "lib/apk/db/installed": "C:Q1" + "A" * 27 + "=\nP:libcrypto3\nV:3.1.4-r1\nA:aarch64\no:openssl\nm:Fixture <f@example.invalid>\n"
                            "L:Apache-2.0\nD:so:libc.musl-aarch64.so.1\np:so:libcrypto.so.3=3\n\n"
                            "P:musl\nV:1.2.4_git20230717-r4\nA:aarch64\no:musl\nL:MIT\np:so:libc.musl-aarch64.so.1=1\n\n",
}
CASES = {
    'rpm': ([rpm_layer()], True),
    'rocky': ([rpm_layer('Rocky Enterprise Software Foundation')], True),
    'alma': ([rpm_layer('AlmaLinux')], True),
    'rpm-third-party': ([rpm_layer('Example')], False),
    'rpm-truncated': ([rpm_layer(truncated=True)], False),
    'rpm-unowned': ([rpm_layer(), {'lib/demo.egg-info': 'Name: demo\nVersion: 1.1\n'}], False),
    'rpm-wal': ([{**rpm_layer(), 'usr/lib/sysimage/rpm/rpmdb.sqlite-wal': 'uncommitted'}], False),
    "debian": ([DEBIAN, UPPER], True),
    "ubuntu": ([UBUNTU], True),
    "alpine": ([ALPINE], True),
    "node": ([DEBIAN, {
        "usr/lib/node_modules/@scope/x/package.json": '{"name":"@scope/x","version":"1.0.0","license":"MIT"}',
        "usr/lib/node_modules/y/package.json": '{"name":"y","version":"2.0.0"}',
    }], True),
    "node-layers": ([ALPINE, {
        "app/package.json": '{"name":"app","version":"1.0.0","license":"ISC"}',
        "app/lib/package.json": '{"name":"removed","version":"2.0.0"}',
        "app/old/package.json": '{"name":"old","version":"3.0.0"}',
        "opt/package.json": '{"name":"other","version":"1.0.0"}',
    }, {
        "app/package.json": '{"name":"app","version":"1.0.0","license":"MIT","dependencies":{"missing":"^1"}}',
        "app/lib/.wh..wh..opq": "",
        "app/.wh.old": "",
        "app/dist/package.json": '{"type":"module"}',
        "opt/package.json": '{"name":"other","version":"2.0.0","license":"MIT OR ISC"}',
        "opt/dup/package.json": '{"name":"app","version":"1.0.0","license":"Apache-2.0"}',
    }], True),
    "python": ([ALPINE, {
        "lib/demo_pkg-1.0.dist-info/METADATA": "Name: Demo_Pkg\nVersion: 1.0\nLicense: ISC\n",
        "lib/removed-2.dist-info/METADATA": "Name: removed\nVersion: 2\n",
        "app/package.json": '{"name":"app","version":"1.0.0"}',
    }, {
        "lib/.wh.removed-2.dist-info": "",
        "lib/demo_pkg-1.0.dist-info/METADATA": (
            "Name: Demo_Pkg\r\nVersion: 1.0\r\nLicense-Expression: MIT OR ISC\r\n"
            "Classifier: License :: OSI Approved :: BSD License\r\nLicense: ISC\r\n"
            "Requires-Dist: not-installed\r\n\r\nName: body\r\n"),
        "lib/demo_pkg-1.0.dist-info/RECORD": "ignored",
        "lib/pip/_vendor/distlib/t32.exe": b"MZ plain",
        "opt/demo_pkg-1.0.dist-info/METADATA": (
            "Name: Demo_Pkg\nVersion: 1.0\nLicense: ISC\nLicense-File: COPYING\n"
            "Classifier: License :: OSI Approved :: MIT License\n"),
    }], True),
    "python-launcher": ([ALPINE, {
        "lib/pkg-1.dist-info/METADATA": "Name: pkg\nVersion: 1\n",
        "lib/pip/_vendor/distlib/t32.exe": b"MZ rdep-v0",
    }], False),
    "python-file": ([DEBIAN, {
        "lib/pkg-1.dist-info/METADATA": "Name: pkg\nVersion: 1\nLicense-File: COPYING\n",
        "lib/pkg-1.dist-info/COPYING": "unknown",
    }], False),
    "node-ambiguous": ([DEBIAN, {
        "app/package.json": '{"name":"app","version":"1.0.0","Version":"2.0.0"}',
    }], False),
    "gobinary": ([DEBIAN, {"usr/bin/app": (b"\x7fELF\xff Go buildinf:", 0o755)}], False),
    "go": ([ALPINE, {"bin/app": (go_binary().replace(b"/lib", b"/Lib"), 0o755)}], True),
    "go-layers": ([DEBIAN, {
        "bin/a": (go_binary(), 0o755), "bin/b": (go_binary(machine=62), 0o755),
        "bin/old": (go_binary(), 0o755),
    }, {
        "bin/a": (go_binary('v1.2.4'), 0o755), "bin/.wh.old": "",
        "app/package.json": '{"name":"app","version":"1.0.0"}',
    }], True),
    "libraries": ([DEBIAN, {
        "srv/a/package.json": '{"name":"lodash","version":"4.17.0","license":"MIT"}',
        "opt/b/package.json": '{"name":"lodash","version":"4.17.0","license":"ISC"}',
        "opt/c/package.json": '{"name":"@babel/traverse","version":"7.9.0"}',
        "opt/d/package.json": '{"name":"lodash","version":"99.0.0"}',
        "lib/Jinja2-2.0.dist-info/METADATA": "Name: Jinja2\nVersion: 2.0\nLicense: BSD\n",
        "bin/z": (go_binary(extra='dep\tgolang.org/x/net\tv0.1.0\t\n'), 0o755),
        "bin/a": (go_binary(go='go1.20.1'), 0o755),
    }], True),
    "root-io": ([{**DEBIAN, "var/lib/dpkg/status": dpkg(
        ("apt", "2.6.1.root.io.1", ""), ("openssl", "3.0.9-1", ""))}], True),
    "root-io-alpine": ([{**ALPINE, "lib/apk/db/installed":
                         ALPINE["lib/apk/db/installed"].replace("3.1.4-r1", "3.1.4-r10071")}], True),
    "seal": ([{**DEBIAN, "var/lib/dpkg/status": dpkg(
        ("apt", "2.6.1", ""), ("seal-openssl", "3.0.9-1", "Source: openssl\n"))}], True),
    "go-devel": ([ALPINE, {"bin/app": (go_binary('(devel)'), 0o755)}], False),
    "go-unmapped": ([ALPINE, {"bin/app": (go_binary().replace(b".go.buildinfo", b".xx.buildinfo"), 0o755)}], False),
}


# Trivy still checks these inventories: it has no Fedora driver and reads supplier builds from other feeds.
RECHECKED = {'rpm', 'root-io', 'root-io-alpine', 'seal'}


def bom(path):
    b = json.loads(Path(path).read_text())
    key = {}
    for c in b['components']:
        ident = c.get('purl') or f"{c['type']}:{c['name']}"
        if ident.startswith(('pkg:npm/', 'pkg:pypi/')):
            ident += ':' + next(p['value'] for p in c['properties'] if p['name'] == 'aquasecurity:trivy:FilePath')
        key[c['bom-ref']] = ident
    edges = {d['ref']: d.get('dependsOn', []) for d in b['dependencies']}
    for c in b['components']:
        if c['type'] == 'application' and any(p['value'] == 'gobinary' for p in c.get('properties', [])):
            for main in edges[c['bom-ref']]:
                for ref in [main, *edges[main]]:
                    key[ref] += ':' + c['name']
    assert len(key) == len(b['components'])
    key[b["metadata"]["component"]["bom-ref"]] = "root"
    comps = sorted(({**c, "bom-ref": key[c["bom-ref"]],
                     "properties": sorted((p["name"], p["value"]) for p in c.get("properties", []))}
                    for c in b["components"]), key=lambda c: c["bom-ref"])
    root = sorted((p["name"], p["value"]) for p in b["metadata"]["component"]["properties"])
    deps = sorted((key[d["ref"]], sorted(key[x] for x in d.get("dependsOn", []))) for d in b["dependencies"])
    return comps, root, deps, b['metadata']['component']['name']


def scan(archive_path, out, forced, matched=False):
    env = dict(os.environ)
    if matched:
        blocked = out.parent / 'trivy'
        blocked.write_text('#!/bin/sh\nexit 1\n')
        blocked.chmod(0o755)
        env['PATH'] = f"{blocked.parent}:{env['PATH']}"
    if forced:
        # Trivy caches by uncompressed diff ID, even when recompression changes the blob digest.
        env.update(TRIVY_BIN="/usr/local/bin/trivy", TRIVY_CACHE_BACKEND="memory")
    shutil.rmtree(out, ignore_errors=True)
    subprocess.run(["paikata", "image", "--archive", str(archive_path), "--offline", "--metrics",
                    "--out", str(out)], env=env, check=False, capture_output=True, timeout=600)
    metrics = (out / "metrics.prom").read_text()
    return 'check="image"' not in metrics


def saved_licenses(tmp, inventory, native, *, matched=False):
    wrapper = tmp / 'trivy'
    wrapper.write_text('''#!/bin/sh
if [ "$1" = sbom ] && [ ! -f "$0.args" ]; then
    prev=''
    for arg in "$@"; do
        if [ "$prev" = --scanners ]; then echo "$arg" > "$0.args"; break; fi
        prev=$arg
    done
fi
exec /usr/local/bin/trivy "$@"
''')
    wrapper.chmod(0o755)
    results = []
    for forced in (False, True):
        env = dict(os.environ, PATH=f"{tmp}:{os.environ['PATH']}")
        if forced:
            env['TRIVY_BIN'] = str(wrapper)
        out = inventory.parent / f'recheck-{forced}'
        args = tmp / 'trivy.args'
        args.unlink(missing_ok=True)
        subprocess.run(['paikata', 'sbom', str(inventory), '--offline', '--out', str(out)],
                       env=env, check=True, capture_output=True, timeout=120)
        if matched and not forced:
            assert not args.exists()
        else:
            assert args.read_text().strip() == ('vuln,license' if forced or not native else 'vuln')
        results.append([(out / f'findings.{ext}').read_bytes() for ext in ('json', 'sarif')])
    assert results[0] == results[1]
    licenses = [f for f in json.loads(results[0][0])['findings'] if f['scope'].startswith('license:')]
    assert licenses
    return licenses


def saved_python_and_go(tmp, inventory):
    def props(**fields):
        return [{'name': f'aquasecurity:trivy:{k}', 'value': v} for k, v in fields.items()]

    def check(components, edges, matched):
        data = json.loads(inventory.read_bytes())
        root = data['metadata']['component']['bom-ref']
        next(d for d in data['dependencies'] if d['ref'] == root)['dependsOn'].append(components[0]['bom-ref'])
        data['components'].extend(components)
        data['dependencies'].extend({'ref': k, 'dependsOn': v} for k, v in edges.items())
        path = inventory.parent / 'mixed.json'
        path.write_text(json.dumps(data))
        return saved_licenses(tmp, path, matched, matched=matched)

    digest = 'ab' * 20
    purl = 'pkg:pypi/example-lib@1.2'
    python = {'type': 'library', 'bom-ref': purl, 'name': 'Example_Lib', 'version': '1.2', 'purl': purl,
              'hashes': [{'alg': 'SHA-1', 'content': digest}], 'licenses': [{'expression': 'MIT OR ISC'}],
              'properties': props(PkgType='python-pkg', LayerDiffID='layer', SourcedDigest=f'file-content:sha1:{digest}',
                                  FilePath='lib/site-packages/example_lib-1.2.dist-info/METADATA')}
    rows = check([python], {purl: []}, True)
    assert [(r['package'], r['rule_id']) for r in rows if r['file'] == 'Python'] == [('Example_Lib', 'license/MIT OR ISC')]
    python['properties'][-1]['value'] = 'lib/site-packages/example_lib-1.3.dist-info/METADATA'
    check([python], {purl: []}, False)

    app = '11111111-2222-4333-8444-555555555555'
    go = [{'type': 'application', 'bom-ref': app, 'name': 'bin/tool',
           'properties': props(Class='lang-pkgs', Type='gobinary')}]
    for name in ('example.org/tool', 'example.org/dependency'):
        pkg = f'{name}@v1.0.0'
        url = f'pkg:golang/{pkg}'
        go.append({'type': 'library', 'bom-ref': url, 'name': name, 'version': 'v1.0.0', 'purl': url,
                   'properties': props(PkgType='gobinary', PkgID=pkg, LayerDiffID='layer'),
                   'licenses': [{'license': {'id': 'MIT'}}]})
    main, dep = (c['bom-ref'] for c in go[1:])
    edges = {app: [main], main: [dep], dep: []}
    rows = check(go, edges, True)
    assert [r['package'] for r in rows if r['file'] == 'bin/tool'] == ['example.org/dependency', 'example.org/tool']
    edges[dep].append(main)
    check(go, edges, False)


def reject_invalid_oci(tmp):
    path = tmp / 'invalid.tar'
    blobs = archive(path, [ALPINE], oci=True, zstd=True)
    index = json.loads(blobs['index.json'])
    desc, = index['manifests']
    ambiguous = [desc, desc]
    wrong_size = [{**desc, 'size': desc['size'] + 1}]
    unsafe = [{**desc, 'digest': 'sha256:../index.json'}]
    invalid = [{**blobs, 'index.json': json.dumps({**index, 'manifests': m}).encode()}
               for m in (ambiguous, wrong_size, unsafe)]
    for name in blobs:
        if name.startswith('blobs/'):
            invalid.append({**blobs, name: blobs[name][:-1] + b'!'})
    for i, bad in enumerate(invalid):
        path.write_bytes(tar({k: (v, 0o444) for k, v in bad.items()}))
        out = tmp / f'invalid-{i}'
        assert not scan(path, out, False)
        assert not (out / 'sbom.cdx.json').exists()
        assert any(s.startswith('sbom:') for s in json.loads((out / 'findings.json').read_text())['failed_scopes'])


def main():
    failed = []
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        reject_invalid_oci(tmp)
        cases = {k: (k, {}) for k in CASES}
        cases.update({
            'docker-zstd': ('debian', dict(zstd=True)),
            'oci': ('ubuntu', dict(oci=True)),
            'oci-zstd': ('debian', dict(oci=True, zstd=True)),
            'oci-nested': ('alpine', dict(oci=True, nested=True)),
            'oci-mixed': ('node', dict(oci=True, zstd=True)),
            'oci-python': ('python', dict(oci=True, zstd=True)),
            'oci-python-file': ('python-file', dict(oci=True)),
            'oci-rpm': ('rpm', dict(oci=True, zstd=True)),
            'oci-go': ('go', dict(oci=True, zstd=True)),
            'oci-go-layers': ('go-layers', dict(oci=True)),
            'oci-go-devel': ('go-devel', dict(oci=True)),
        })
        for name, (case, options) in cases.items():
            layers, native = CASES[case]
            path = tmp / f"{name}.tar"
            archive(path, layers, {"maintainer": "fixture"}, **options)
            matched = native and case not in RECHECKED
            ran = scan(path, tmp / f"{name}-native", False, matched)
            scan(path, tmp / f"{name}-trivy", True)
            a, b = tmp / f"{name}-native", tmp / f"{name}-trivy"
            report = json.loads((a / "findings.json").read_text())
            if case in ('rpm-unowned', 'rpm-third-party'):
                version = '1.1' if case == 'rpm-unowned' else '1.0'
                assert f'pkg:pypi/demo@{version}' in [c.get('purl') for c in bom(a / 'sbom.cdx.json')[0]]
            if case == 'rpm':
                components, _, edges, _ = bom(a / 'sbom.cdx.json')
                libs = {c['name']: c for c in components if c['type'] == 'library'}
                assert set(libs) == {'lib++', 'app'}
                assert dict(edges)[libs['app']['purl']] == [libs['lib++']['purl']]
                assert libs['app']['version'] == '2:1.2-3'
                assert libs['app']['licenses'] == [{'expression': 'MIT OR Apache-2.0'}]
            if case in ('go', 'go-layers'):
                components = bom(a / 'sbom.cdx.json')[0]
                apps = sorted(c['name'] for c in components if c['type'] == 'application')
                assert apps == (['bin/app'] if case == 'go' else ['bin/a', 'bin/b'])
                urls = [c.get('purl') for c in components]
                assert urls.count('pkg:golang/stdlib@v1.24.6') == len(apps)
                assert urls.count('pkg:golang/example.org/lib@v1.0.0') == len(apps)
            if case == 'python':
                components = bom(a / 'sbom.cdx.json')[0]
                urls = sorted(c['purl'] for c in components if c.get('purl', '').startswith(('pkg:pypi/', 'pkg:npm/')))
                assert urls == ['pkg:npm/app@1.0.0', 'pkg:pypi/demo-pkg@1.0', 'pkg:pypi/demo-pkg@1.0']
            if name == 'node-layers':
                components = bom(a / 'sbom.cdx.json')[0]
                assert sorted((c['name'], c['version']) for c in components if c.get('purl', '').startswith('pkg:npm/')) == [
                    ('app', '1.0.0'), ('app', '1.0.0'), ('other', '2.0.0')]
            if name in ('rocky', 'alma'):
                vulns = [f for f in report['findings'] if f['scope'].startswith('image:')]
                assert vulns and {f['package'] for f in vulns} == {'curl'}
                assert all(f['installed_version'] == '1.2-3' and f['fixed_version'] for f in vulns)
            if name == 'libraries':
                vulns = {(f['package'], f.get('file')) for f in report['findings'] if f['scope'].startswith('image:')}
                assert {('lodash', 'opt/b/package.json'), ('lodash', 'srv/a/package.json'),
                        ('@babel/traverse', 'opt/c/package.json'), ('golang.org/x/net', 'bin/z'),
                        ('Jinja2', 'lib/Jinja2-2.0.dist-info/METADATA'),
                        ('stdlib', 'bin/a'), ('stdlib', 'bin/z')} <= vulns
                assert not any(file == 'opt/d/package.json' for _, file in vulns)
            if name in ('rocky', 'alma', 'go', 'libraries', 'root-io', 'seal'):
                saved_licenses(tmp, a / 'sbom.cdx.json', True, matched=matched)
                saved_licenses(tmp, b / 'sbom.cdx.json', True, matched=matched)
            if name in ('debian', 'alpine', 'node', 'rpm'):
                licenses = saved_licenses(tmp, a / 'sbom.cdx.json', True, matched=matched)
                compact = b / 'compact.json'
                data = json.loads((b / 'sbom.cdx.json').read_bytes())
                compact.write_text(json.dumps(data, ensure_ascii=False, separators=(',', ':')) + '\n')
                saved_licenses(tmp, compact, True, matched=matched)
                if name == 'rpm':
                    assert {f['package'] for f in licenses} == {'app', 'lib++'}
                    app = next(c for c in data['components'] if c['name'] == 'app')
                    epoch = next(p for p in app['properties'] if p['name'].endswith(':SrcEpoch'))
                    epoch['value'] = '1'
                    compact.write_text(json.dumps(data))
                    saved_licenses(tmp, compact, False)
                if name == 'debian':
                    saved_python_and_go(tmp, a / 'sbom.cdx.json')
                if name == 'node':
                    packages = [(f['package'], f['rule_id']) for f in licenses if f['file'] == 'Node.js']
                    assert packages == [('@scope/x', 'license/MIT')]
                    node = next(c for c in data['components'] if c.get('group') == '@scope')
                    node['purl'] = 'pkg:npm/%40scope/x@2.0.0'
                    compact.write_text(json.dumps(data))
                    saved_licenses(tmp, compact, False)
            checks = {
                "native path": ran == native,
                "json": (a / "findings.json").read_bytes() == (b / "findings.json").read_bytes(),
                "sarif": (a / "findings.sarif").read_bytes() == (b / "findings.sarif").read_bytes(),
                "inventory": bom(a / "sbom.cdx.json") == bom(b / "sbom.cdx.json"),
                "identity": json.loads((a / 'sbom.cdx.json').read_text())['metadata']['component']['name'] == str(path),
                "findings": not native or any(f["scope"].startswith("license:" if case in RECHECKED else "image:")
                                              for f in report["findings"]),
                "complete": not any(s.split(":")[0] in ("image", "license", "sbom") for s in report["failed_scopes"]),
            }
            bad = [k for k, ok in checks.items() if not ok]
            print(name, "ok" if not bad else f"FAIL {bad}", len(report["findings"]), "findings")
            failed += [f"{name}: {k}" for k in bad]
    assert not failed, failed


if __name__ == "__main__":
    sys.exit(main())
