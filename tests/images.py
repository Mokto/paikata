#!/usr/bin/env python3
"""Native image archive checks against forced Trivy, on synthetic Docker and OCI archives.

Run inside the scanner image with prewarmed databases and a writable TRIVY_CACHE_DIR.
"""
import gzip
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
import zipfile
from pathlib import Path


def tar(files, extra=()):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as t:
        for name, (data, mode) in sorted(files.items()) + list(extra):
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), mode, 0
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def archive(path, layers, labels=None, *, oci=False, zstd=False, nested=False, repeat_empty=False):
    blobs, diff_ids, descriptors = {}, [], []

    def add(data, kind):
        digest = hashlib.sha256(data).hexdigest()
        blobs['blobs/sha256/' + digest] = data
        return {'digest': 'sha256:' + digest, 'size': len(data), 'mediaType': 'application/vnd.oci.image.' + kind}

    if repeat_empty:
        layers = [*layers, {}, {}]
    for files in layers:
        files = {k: (v.encode() if isinstance(v, str) else v, 0o644) if not isinstance(v, tuple) else v
                 for k, v in files.items()}
        raw = tar(files) if files else bytes(1024)
        diff_ids.append("sha256:" + hashlib.sha256(raw).hexdigest())
        if repeat_empty:
            raw = gzip.compress(raw, mtime=0)
        if zstd:
            # One single-segment Zstandard frame containing a final raw block (RFC 8878).
            size = (len(raw) - 256).to_bytes(2, 'little')
            block = (len(raw) << 3 | 1).to_bytes(3, 'little')
            raw = b'\x28\xb5\x2f\xfd\x60' + size + block + raw
        codec = '+zstd' if zstd else '+gzip' if repeat_empty else ''
        descriptors.append(add(raw, 'layer.v1.tar' + codec))
    config = json.dumps({"architecture": "arm64", "os": "linux",
                         "config": {"Labels": labels or {}},
                         "rootfs": {"type": "layers", "diff_ids": diff_ids}}).encode()
    layer_names = ['blobs/' + d['digest'].replace(':', '/') for d in descriptors]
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
    extra = [(layer_names[-1], (blobs[layer_names[-1]], 0o444))] if repeat_empty else []
    Path(path).write_bytes(tar({k: (v, 0o444) for k, v in blobs.items()}, extra))
    return blobs


def go_binary(version='v1.2.3', dependency='v1.0.0', *, machine=183, extra='', go='go1.24.6', kind=2,
              text=None, layout='', symbol=None, symbol_offset=0, note=False, literal=False):
    def string(data):
        n = len(data)
        return (bytes([n]) if n < 128 else bytes([n % 128 + 128, n >> 7])) + data

    module = ('path\texample.org/tool/cmd\n'
              f'mod\texample.org/tool\t{version}\t\n'
              f'dep\texample.org/lib\t{dependency}\th1:' + 'A' * 43 + '=\n' + extra).encode()
    if text is not None:
        module = text.encode()
    record = (b'\xff Go buildinf:\x08\x02' + bytes(16) + string(go.encode()) +
              string(bytes.fromhex('3077af0c9274080241e1c107e6d618e6') + module +
                     bytes.fromhex('f932433186182072008242104116d8f2')))
    names = b'\0.go.buildinfo\0.shstrtab\0.symtab\0.strtab\0.rodata\0'
    # Internal Go linkers put the section table first, and older ones the names before the record.
    # Other linkers put both last.
    value = b'v9.8.7'
    text_at, early, offset = 8192, 12288, 16384
    after = offset + len(record)
    symbols = b'\0' + (symbol or 'main.other').encode() + b'\0'
    symtab = bytes(24) + struct.pack('<IBBHQQ', 1, 1, 0, 5, text_at + symbol_offset, len(value))
    parts = {offset: record, text_at: value}
    if symbol:
        parts[after] = symtab
        parts[after + len(symtab)] = symbols
        after += len(symtab) + len(symbols)
    at = early if layout == 'early' else after + (3 << 20 if layout == 'late' else 0)
    parts[at] = names
    table = at + len(names) if layout in ('late', 'end') else 120
    link = (after - len(symbols) - len(symtab), after - len(symbols)) if symbol else (0, 0)
    section = lambda name, kind, addr, at, size, link=0, info=0, entry=0, flags=0: struct.pack(
        '<IIQQQQIIQQ', name, kind, flags, addr, at, size, link, info, 1, entry)
    sections = (bytes(64) + section(1, 1, offset, offset, len(record)) + section(15, 3, 0, at, len(names)) +
                (section(25, 2, 0, link[0], len(symtab), 4, 1, 24) + section(33, 3, 0, link[1], len(symbols))
                 if symbol else section(41, 1, 0, text_at, 32, flags=0x800) * 2) +
                section(41, 1, text_at, text_at, len(value)))
    parts[table] = sections
    header = struct.pack('<16sHHIQQQIHHHHHH', b'\x7fELF\x02\x01\x01', kind, machine, 1, 0, 64, table,
                         0, 64, 56, 1, 64, 6, 2)
    parts[0] = header + struct.pack('<IIQQQQQQ', 1, 6, offset, offset, offset, len(record), len(record), 4096)
    if note:
        parts[2048] = struct.pack('<III', 4, 4, 4) + b'Go\0\0test'
    if literal:
        parts[4095] = b'\xff Go buildinf:'
    data = bytearray(max(k + len(v) for k, v in parts.items()))
    for k, v in parts.items():
        data[k:k + len(v)] = v
    return bytes(data)


def go_module(version, *lines):
    return f'path\texample.org/tool\n\nmod\texample.org/tool\t{version}\t\n' + ''.join(f'{l}\n' for l in lines)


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
PIP_BOM = 'lib/site-packages/pip/_vendor/bom.cdx.json'
PIP = {'bom-ref': 'bom-ref:pip', 'name': 'pip', 'type': 'library'}
VENDORED = {'Jinja2': '2.0', 'requests': '2.19.1'}
REFS = [f'pkg:pypi/{n}@{v}' for n, v in VENDORED.items()]
VENDOR_BOM = {
    '$schema': 'http://cyclonedx.org/schema/bom-1.4.schema.json', 'bomFormat': 'CycloneDX',
    'specVersion': '1.4', 'version': 1,
    'metadata': {'component': PIP, 'tools': [{'name': 'vendoring', 'version': '1.4.0'}]},
    'components': [PIP, *[{'bom-ref': r, 'name': n, 'purl': r, 'type': 'library', 'version': v}
                          for r, (n, v) in zip(REFS, VENDORED.items())]],
    'dependencies': [{'ref': 'bom-ref:pip', 'dependsOn': REFS}, *[{'ref': r} for r in REFS]],
}
EGG = 'lib/demo.egg-info/PKG-INFO'
WHEEL = 'lib/Jinja2-2.0.dist-info/METADATA'
OWNED = {EGG: 'Name: demo\nVersion: 1.1\n', 'lib/demo.egg-info/requires.txt': 'demo',
         WHEEL: 'Name: Jinja2\nVersion: 2.0\nLicense: MIT\n'}
SUMS = ''.join(f'{"0" * 32}  {p}\n' for p in OWNED)


EGG_PATH = 'lib/Jinja2-2.0-py3.7.egg'
EGG_INFO = 'EGG-INFO/PKG-INFO'
EGG_BYTES = b'Name: Jinja2\nVersion: 2.0\nLicense: MIT\n\nbody\n'
GEMSPEC = 'Gem::Specification.new do |s|\n  s.name = "rack"\n  s.version = "2.0.0"\n  s.license = "MIT"\nend\n'


def zipped_egg(extra=()):
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w', compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr(EGG_INFO, EGG_BYTES)
        z.writestr('EGG-INFO/zip-safe', '')
        for path, data in extra:
            z.writestr(path, data)
    return out.getvalue()


CASES = {
    'rpm': ([rpm_layer()], True),
    'rocky': ([rpm_layer('Rocky Enterprise Software Foundation')], True),
    'alma': ([rpm_layer('AlmaLinux')], True),
    'rpm-third-party': ([rpm_layer('Example')], False),
    'rpm-truncated': ([rpm_layer(truncated=True)], False),
    'rpm-unowned': ([rpm_layer(), {'lib/demo.egg-info': 'Name: demo\nVersion: 1.1\n'}], False),
    'rpm-wal': ([{**rpm_layer(), 'usr/lib/sysimage/rpm/rpmdb.sqlite-wal': 'uncommitted'}], False),
    "debian": ([DEBIAN, UPPER], True),
    "debian-split": ([{
        "etc/debian_version": "12.4\n",
        "var/lib/dpkg/status.d/first": dpkg(("apt", "2.6.1", "Depends: libc6\n")),
        "var/lib/dpkg/status.d/apt.md5sums": "ab" * 16 + "  " + WHEEL + "\n",
        WHEEL: "Name: Jinja2\nVersion: 2.0\n",
        "usr/share/doc/apt/copyright": DEBIAN["usr/share/doc/apt/copyright"],
        "var/lib/dpkg/status.d/obsolete": dpkg(("obsolete", "1.0", "")),
    }, {
        "var/lib/dpkg/status.d/.wh.obsolete": "",
        "var/lib/dpkg/status.d/libc6": dpkg(("libc6", "2.36-9+deb12u3", "Source: glibc\n")),
    }], True),
    "debian-mixed": ([DEBIAN, {"var/lib/dpkg/status.d/extra": dpkg(("extra", "1", ""))}], False),
    "ubuntu": ([UBUNTU], True),
    "alpine": ([ALPINE], True),
    "alpine-virtual": ([{**ALPINE, "lib/apk/db/installed": ALPINE["lib/apk/db/installed"] +
                         "P:devtools\nV:20230823.115957\nA:noarch\nD:musl\n\nP:openssl\nV:3.1.0-r0\nA:noarch\n\n"}], True),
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
    'python-dpkg': ([{**DEBIAN, **OWNED, 'var/lib/dpkg/info/libc6:arm64.md5sums': SUMS}], True),
    'python-apk': ([{**ALPINE, 'lib/apk/db/installed': ALPINE['lib/apk/db/installed'].rstrip() +
                    '\nF:lib/demo.egg-info\nR:PKG-INFO\nR:requires.txt\nF:lib/Jinja2-2.0.dist-info\nR:METADATA\n',
                    **OWNED}], True),
    'python-wheel-owner': ([{**DEBIAN, WHEEL: OWNED[WHEEL], 'var/lib/dpkg/info/apt.md5sums': SUMS}], True),
    'python-wheel-upper': ([{**DEBIAN, 'var/lib/dpkg/info/apt.md5sums': SUMS}, {WHEEL: OWNED[WHEEL]}], True),
    'python-unowned': ([{**DEBIAN, 'var/lib/dpkg/info/apt.md5sums': SUMS}, OWNED], False),
    'python-third-party': ([{**DEBIAN, **OWNED, 'var/lib/dpkg/info/apt.md5sums': SUMS,
                             'var/lib/dpkg/status': DEBIAN['var/lib/dpkg/status'].replace('Fixture <fixture@example.invalid>', 'GitHub')}], False),
    'pip-bom': ([ALPINE, {PIP_BOM: json.dumps(VENDOR_BOM, sort_keys=True)}], True),
    'pip-installed': ([ALPINE, {PIP_BOM: json.dumps(VENDOR_BOM, sort_keys=True), WHEEL: OWNED[WHEEL]}], True),
    'eggs': ([ALPINE, {EGG_PATH: zipped_egg(), f'opt/{EGG_PATH}/{EGG_INFO}': EGG_BYTES,
                       f'opt/{EGG_PATH}/EGG-INFO/zip-safe': ''}], True),
    'egg-ambiguous': ([ALPINE, {EGG_PATH: zipped_egg([('other.egg-info', 'Name: other\nVersion: 1\n')])}], False),
    'egg-mismatch': ([ALPINE, {'lib/other-1.0-py3.7.egg': zipped_egg()}], False),
    'wheel-post': ([DEBIAN, {
        'lib/Jinja2-2.0.post1.dist-info/METADATA': 'Name: Jinja2\nVersion: 2.0.post1\nLicense: long\n text\nClassifier: License :: MIT License\n',
        'lib/Jinja2-2.0.post1.dist-info/sboms/audit.cdx.json': json.dumps(VENDOR_BOM, sort_keys=True),
        'lib/rust/Cargo.toml': '[dependencies]\nexample = "1.0"\n',
    }], True),
    'wheel-folded': ([ALPINE, {WHEEL: 'Name: Jinja2\nVersion: 2.0\nLicense: MIT\n OR ISC\n'}], False),
    'wheel-beta': ([DEBIAN, {
        'lib/Jinja2-2.0b1.dist-info/METADATA': 'Name: Jinja2\nVersion: 2.0b1\nLicense: MIT\n terms\n \x0c\nClassifier: License :: ISC\n',
        'lib/requests-2.0rc0.dist-info/METADATA': 'Name: requests\nVersion: 2.0rc0\nLicense: MIT\n',
        'lib/rack.gemspec': GEMSPEC,
    }], True),
    'gem-installed': ([ALPINE, {'lib/specifications/default/rack.gemspec': GEMSPEC}], False),
    'gem-backup': ([ALPINE, {'lib/specifications/rack.gemspec.bak': GEMSPEC}], False),
    'cargo-lock': ([DEBIAN, {'lib/rust/Cargo.toml': '[package]\nname="app"\nversion="1.0.0"\n',
                             'lib/rust/Cargo.lock': 'version = 3\n[[package]]\nname = "app"\nversion = "1.0.0"\n'}], False),
    'pip-nested': ([ALPINE, {PIP_BOM: json.dumps({**VENDOR_BOM, 'dependencies': [
        VENDOR_BOM['dependencies'][0], {'ref': REFS[0], 'dependsOn': [REFS[1]]}, {'ref': REFS[1]}]})}], False),
    "python-launcher": ([ALPINE, {
        "lib/pkg-1.dist-info/METADATA": "Name: pkg\nVersion: 1\n",
        "lib/pip/_vendor/distlib/t32.exe": b"MZ rdep-v0",
    }], False),
    "python-file": ([DEBIAN, {
        "lib/pkg-1.dist-info/METADATA": "Name: pkg\nVersion: 1\nLicense-File: COPYING\n",
        "lib/pkg-1.dist-info/COPYING": "unknown",
    }], False),
    "python-moved-licence": ([DEBIAN, {
        "lib/pkg-1.dist-info/METADATA": "Name: pkg\nVersion: 1\nLicense-File: LICENSE\n",
        "lib/pkg-1.dist-info/licenses/LICENSE": "MIT License",
        "lib/Jinja2-2.0.dist-info/METADATA": (b"Name: Jinja2\nVersion: 2.0\nLicense: BSD\n", 0o755),
    }], True),
    "node-shapes": ([DEBIAN, {
        "a/package.json": '{"name":"JSONStream","version":"1.3.5","license":"(MIT OR Apache-2.0)","main":1,"main":2}',
        "b/package.json": (b'{"name":"lodash","version":"4.17.0","license":{"type":"MIT","url":"x"}}', 0o755),
        "c/package.json": '{"name":"lodash","version":"4.0.0-rc.1","license":[{"type":"MIT"},{"type":"ISC"}]}',
        "d/package.json": '{"name":"@Scope/Pkg","version":"1.0.0-beta.2","license":["MIT"]}',
        "e/package.json": '{"name":"x","version":"1.0.0","dependencies":["y"]}',
        "f/package.json": '{"name":"not valid","version":"1.0.0"}',
        "g/package.json": '{"typings":"../typings.d.ts"}',
        "h/package.json": '{"name":"h","version":"1.0.0","workspaces":{"packages":["a"]},"license":7}',
        "i/package.json": '{"name":"i","version":"","private":true}',
        "package.json": '{"name":"root","version":"1.0.0"}',
    }], True),
    "node-build": ([DEBIAN, {"package.json": '{"name":"@Scope/Pkg","version":"1.0.0-beta.2+build.5"}'}], True),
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
    "go-shapes": ([DEBIAN, {
        "bin/early": (go_binary(layout='early', symbol='main.version.str'), 0o755),
        "bin/late": (go_binary('(devel)', layout='late', kind=3), 0o755),
        "bin/end": (go_binary(layout='end'), 0o755),
        "bin/plain": (go_binary(text=''), 0o755),
        "bin/tests": (go_binary(text='path\tcommand-line-arguments\ndep\tgolang.org/x/net\tv0.1.0\t\n'
                                     'dep\texample.org/tool\t(devel)\t\n'), 0o755),
        "bin/devel": (go_binary('(devel)', symbol='main.build.str', go='go1.20.1 X:boringcrypto'), 0o755),
        "bin/linked": (go_binary(text=go_module(
            '(devel)', 'dep\tgolang.org/x/net\tv0.7.0', '=>\tgit.sr.ht/~demo/net\tv0.1.0\t',
            'dep\tgithub.com/docker/docker\tv20.10.21+incompatible\t',
            'build\t-ldflags="-s -w -X \\"main.Version=1.21.11\\" -extldflags \'-static -Wl,-z\'"')), 0o755),
        "bin/pseudo": (go_binary(text=go_module(
            'v0.0.0-20240101000000-abcdefabcdef', 'build\t-ldflags="-X example.org/tool/internal.Version=v2.0.0"')), 0o755),
        "bin/unlinked": (go_binary(text=go_module(
            'v0.0.0-20240101000000-abcdefabcdef', 'build\t-ldflags="-X main.a=1 -X main.version=dev"')), 0o755),
    }], True),
    "go-symbol": ([ALPINE, {
        "bin/app": (go_binary('(devel)', symbol='main.version.str'), 0o755),
        "bin/end": (go_binary('(devel)', layout='end', symbol='example.org/tool.Ver.str'), 0o755),
        "bin/trimmed": (go_binary('(devel)', layout='end', symbol='main.other.str'), 0o755),
    }], True),
    "go-only": ([{"etc/ssl/certs/ca-certificates.crt": ""}, {"bin/app": (go_binary(), 0o755)}], True),
    "go-repository": ([{"etc/apk/repositories": "https://example.invalid/alpine/v3.19/main\n",
                        "bin/app": (go_binary(), 0o755)}], False),
    "go-linker": ([ALPINE, {
        "bin/link": (go_binary(literal=True), 0o755),
        "bin/ext": (go_binary('(devel)', layout='late', note=True, symbol='main.version.str'), 0o755),
    }], True),
    "go-dirty": ([ALPINE, {
        "bin/app": (go_binary(text='path\tgolang.org/x/net/tool\nmod\tgolang.org/x/net\tv0.1.0+dirty\t\n'), 0o755),
    }], True),
    "go-bad-symbol": ([ALPINE, {
        "bin/app": (go_binary('(devel)', symbol='main.version.str', symbol_offset=1), 0o755),
    }], False),
    "go-streamed-symbol": ([ALPINE, {
        "bin/app": (go_binary('(devel)', layout='late', symbol='main.version.str'), 0o755),
    }], False),
    "go-local": ([ALPINE, {"bin/app": (go_binary(text=go_module(
        'v1.0.0', 'dep\texample.org/api\tv1.0.0', '=>\t./api\t(devel)\t',
        'dep\texample.org/push\tv1.0.0', '=>\t../pkg/push\t(devel)\t')), 0o755)}], True),
    "go-unmapped": ([ALPINE, {"bin/app": (go_binary().replace(b".go.buildinfo", b".xx.buildinfo"), 0o755)}], False),
}


# Trivy still checks these inventories: it has no Fedora driver, reads supplier builds from other feeds
# and compares npm build metadata.
RECHECKED = {'rpm', 'node-build', 'root-io', 'root-io-alpine', 'seal'}


def bom(path):
    b = json.loads(Path(path).read_text())
    key = {}
    for c in b['components']:
        ident = c.get('purl') or f"{c['type']}:{c['name']}"
        if ident.startswith(('pkg:npm/', 'pkg:pypi/')):
            ident += ':' + next((p['value'] for p in c['properties'] if p['name'] == 'aquasecurity:trivy:FilePath'), '')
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


def saved_licenses(tmp, inventory, native, *, matched=False, expect_licenses=True):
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
    assert bool(licenses) == expect_licenses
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

    vendor = {'type': 'library', 'bom-ref': REFS[0], 'name': 'Jinja2', 'version': '2.0',
              'purl': 'pkg:pypi/jinja2@2.0', 'properties': props(PkgType='python-pkg', PkgID='Jinja2@2.0', LayerDiffID='layer')}
    check([vendor], {REFS[0]: []}, True)
    check([vendor], {REFS[0]: [REFS[0]]}, False)
    vendor['properties'][1]['value'] = 'another@2.0'
    check([vendor], {REFS[0]: []}, False)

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
    local = '11111111-2222-4333-8444-666666666666'
    leaf = {'type': 'library', 'bom-ref': local, 'name': './api',
            'properties': props(PkgType='gobinary', PkgID='./api', LayerDiffID='layer')}
    graph = {**edges, main: [dep, local], local: []}
    assert check([*go, leaf], graph, True) == rows
    for extra in ({'version': 'v1.0.0'}, {'licenses': [{'license': {'id': 'MIT'}}]}):
        check([*go, {**leaf, **extra}], graph, False)
    check([*go, leaf], {**graph, dep: [local]}, False)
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
            'docker-empty-layers': ('go-local', dict(repeat_empty=True)),
            'oci': ('ubuntu', dict(oci=True)),
            'oci-zstd': ('debian', dict(oci=True, zstd=True)),
            'oci-nested': ('alpine', dict(oci=True, nested=True)),
            'oci-mixed': ('node', dict(oci=True, zstd=True)),
            'oci-python': ('python', dict(oci=True, zstd=True)),
            'oci-python-file': ('python-file', dict(oci=True)),
            'oci-pip-bom': ('pip-bom', dict(oci=True, zstd=True)),
            'oci-eggs': ('eggs', dict(oci=True, zstd=True)),
            'oci-rpm': ('rpm', dict(oci=True, zstd=True)),
            'oci-go': ('go', dict(oci=True, zstd=True)),
            'oci-go-layers': ('go-layers', dict(oci=True)),
            'oci-go-shapes': ('go-shapes', dict(oci=True)),
            'oci-go-symbol': ('go-symbol', dict(oci=True)),
            'oci-go-linker': ('go-linker', dict(oci=True)),
            'oci-go-only': ('go-only', dict(oci=True)),
            'oci-debian-split': ('debian-split', dict(oci=True)),
            'oci-go-local': ('go-local', dict(oci=True, zstd=True)),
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
            if case in ('python-dpkg', 'python-apk', 'python-third-party', 'python-unowned', 'pip-bom',
                        'python-wheel-owner', 'python-wheel-upper'):
                comps = json.loads((a / 'sbom.cdx.json').read_text())['components']
                py = [c for c in comps if c.get('purl', '').startswith('pkg:pypi/')]
                if case == 'pip-bom':
                    assert sorted(c['bom-ref'] for c in py) == REFS
                    assert all('hashes' not in c and not any(p['name'].endswith(':FilePath') for p in c['properties']) for c in py)
                    assert any(f.get('package') == 'Jinja2' for f in report['findings'])
                elif case == 'python-wheel-upper':
                    assert [c['name'] for c in py] == ['Jinja2']
                else:
                    assert sorted(c['name'] for c in py) == ([] if native else ['Jinja2', 'demo'])
            if case in ('gem-installed', 'gem-backup'):
                assert any(c.get('purl') == 'pkg:gem/rack@2.0.0' for c in bom(a / 'sbom.cdx.json')[0])
            if case in ('eggs', 'pip-installed', 'wheel-post', 'wheel-beta'):
                comps = json.loads((a / 'sbom.cdx.json').read_text())['components']
                libs = [c for c in comps if c.get('purl', '').startswith('pkg:pypi/')]
                jinja = [c for c in libs if c['name'] == 'Jinja2']
                paths = {p['value'] for c in jinja for p in c['properties'] if p['name'].endswith(':FilePath')}
                if case == 'eggs':
                    assert paths == {EGG_PATH, f'opt/{EGG_PATH}/{EGG_INFO}'}
                    assert len(jinja) == 2 and all(c['hashes'][0]['content'] == hashlib.sha1(EGG_BYTES).hexdigest() for c in jinja)
                elif case == 'pip-installed':
                    assert len(jinja) == 2 and paths == {WHEEL} and REFS[0] in {c['bom-ref'] for c in jinja}
                elif case == 'wheel-beta':
                    assert len(libs) == 2 and jinja[0]['version'] == '2.0b1' and 'licenses' not in jinja[0]
                    assert not any(c['name'] == 'rack' for c in comps)
                    assert any(f.get('package') == 'Jinja2' and f.get('installed_version') == '2.0b1'
                               for f in report['findings'] if f['scope'].startswith('image:'))
                else:
                    assert len(libs) == 1 and jinja[0]['version'] == '2.0.post1'
                    assert jinja[0]['licenses'] == [{'license': {'id': 'MIT'}}]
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
            if name == 'docker-empty-layers':
                archive_bytes = bytearray(path.read_bytes())
                with tarfile.open(path) as outer:
                    duplicate = outer.getmembers()[-1]
                archive_bytes[duplicate.offset_data + 4] ^= 1
                conflict = tmp / 'conflicting.tar'
                conflict.write_bytes(archive_bytes)
                assert not scan(conflict, tmp / 'conflicting', False)
            if case == 'debian-split':
                components, _, edges, _ = bom(a / 'sbom.cdx.json')
                libs = {c['name']: c for c in components if c['type'] == 'library'}
                assert set(libs) == {'apt', 'libc6'} and libs['apt']['licenses']
                assert not dict(edges)[libs['apt']['purl']]
            if case == 'go-only':
                components, _, edges, _ = bom(a / 'sbom.cdx.json')
                assert not any(c['type'] == 'operating-system' for c in components)
                assert dict(edges)['root'] == ['application:bin/app']
                assert not report['failed_scopes']
            if case == 'go-dirty':
                assert any(f.get('package') == 'golang.org/x/net' and f.get('installed_version') == 'v0.1.0+dirty'
                           for f in report['findings'] if f['scope'].startswith('image:'))
            if case == 'go-linker':
                versions = {c['bom-ref'].split(':')[-1]: c.get('version') for c in bom(a / 'sbom.cdx.json')[0]
                            if c['name'] == 'example.org/tool'}
                assert versions == {'bin/link': 'v1.2.3', 'bin/ext': 'v9.8.7'}
            if name == 'go-symbol':
                versions = {c['bom-ref'].split(':')[-1]: c.get('version') for c in bom(a / 'sbom.cdx.json')[0]
                            if c['name'] == 'example.org/tool'}
                assert versions == {'bin/app': 'v9.8.7', 'bin/end': 'v9.8.7', 'bin/trimmed': None}
            if name == 'go-local':
                local = [c for c in bom(a / 'sbom.cdx.json')[0] if c['type'] == 'library' and 'purl' not in c]
                assert {c['name'] for c in local} == {'./api', '../pkg/push'}
                assert all('version' not in c for c in local)
            if name == 'go-shapes':
                versions = {c['name']: c.get('version') for c in bom(a / 'sbom.cdx.json')[0]
                            if c['bom-ref'].endswith((':bin/linked', ':bin/late'))}
                assert versions['example.org/tool'] in (None, '1.21.11')
                assert versions['git.sr.ht/~demo/net'] == 'v0.1.0'
            if name == 'alpine-virtual':
                vulns = [f for f in report['findings'] if f['scope'].startswith('image:') and f['package'] == 'openssl']
                assert vulns and {f['installed_version'] for f in vulns} == {'3.1.0-r0'}
            if name in ('rocky', 'alma', 'alpine-virtual', 'go', 'go-shapes', 'node-shapes', 'node-build', 'python-moved-licence',
                        'libraries', 'root-io', 'seal', 'go-local', 'go-symbol', 'pip-bom', 'eggs', 'pip-installed',
                        'wheel-post', 'wheel-beta', 'go-linker', 'go-dirty', 'go-only', 'debian-split'):
                for source in (a, b):
                    saved_licenses(tmp, source / 'sbom.cdx.json', True, matched=matched, expect_licenses=case != 'go-only')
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
