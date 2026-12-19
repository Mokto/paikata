#!/usr/bin/env python3
"""Native image archive checks against forced Trivy, on synthetic `docker save` archives.

Run inside the scanner image with prewarmed databases and a writable TRIVY_CACHE_DIR.
"""
import hashlib
import io
import json
import os
import shutil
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


def archive(path, layers, labels=None):
    blobs, diff_ids = {}, []
    for i, files in enumerate(layers):
        files = {k: (v.encode() if isinstance(v, str) else v, 0o644) if not isinstance(v, tuple) else v
                 for k, v in files.items()}
        raw = tar(files)
        diff_ids.append("sha256:" + hashlib.sha256(raw).hexdigest())
        blob = raw
        blobs["blobs/sha256/" + hashlib.sha256(blob).hexdigest()] = blob
    config = json.dumps({"architecture": "arm64", "os": "linux",
                         "config": {"Labels": labels or {}},
                         "rootfs": {"type": "layers", "diff_ids": diff_ids}}).encode()
    cfg = "blobs/sha256/" + hashlib.sha256(config).hexdigest()
    manifest = json.dumps([{"Config": cfg, "RepoTags": ["fixture:1"], "Layers": list(blobs)}]).encode()
    Path(path).write_bytes(tar({cfg: (config, 0o444), "manifest.json": (manifest, 0o644),
                                **{k: (v, 0o444) for k, v in blobs.items()}}))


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
    "debian": ([DEBIAN, UPPER], True),
    "ubuntu": ([UBUNTU], True),
    "alpine": ([ALPINE], True),
    "node": ([DEBIAN, {"usr/lib/node_modules/x/package.json": '{"name":"x","version":"1.0.0"}'}], False),
    "gobinary": ([DEBIAN, {"usr/bin/app": (b"\x7fELF\xff Go buildinf:", 0o755)}], False),
}


def bom(path):
    b = json.loads(Path(path).read_text())
    key = {c["bom-ref"]: c.get("purl") or f"{c['type']}:{c['name']}" for c in b["components"]}
    key[b["metadata"]["component"]["bom-ref"]] = "root"
    comps = sorted(({**c, "bom-ref": key[c["bom-ref"]],
                     "properties": sorted((p["name"], p["value"]) for p in c.get("properties", []))}
                    for c in b["components"]), key=lambda c: c["bom-ref"])
    root = sorted((p["name"], p["value"]) for p in b["metadata"]["component"]["properties"])
    deps = sorted((key[d["ref"]], sorted(key[x] for x in d.get("dependsOn", []))) for d in b["dependencies"])
    return comps, root, deps


def scan(archive_path, out, forced):
    env = dict(os.environ)
    if forced:
        env["TRIVY_BIN"] = "/usr/local/bin/trivy"
    shutil.rmtree(out, ignore_errors=True)
    subprocess.run(["paikata", "image", "--archive", str(archive_path), "--offline", "--metrics",
                    "--out", str(out)], env=env, check=False, capture_output=True, timeout=600)
    metrics = (out / "metrics.prom").read_text()
    return 'check="image"' not in metrics


def main():
    failed = []
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        for name, (layers, native) in CASES.items():
            path = tmp / f"{name}.tar"
            archive(path, layers, {"maintainer": "fixture"})
            ran = scan(path, tmp / f"{name}-native", False)
            scan(path, tmp / f"{name}-trivy", True)
            a, b = tmp / f"{name}-native", tmp / f"{name}-trivy"
            report = json.loads((a / "findings.json").read_text())
            checks = {
                "native path": ran == native,
                "json": (a / "findings.json").read_bytes() == (b / "findings.json").read_bytes(),
                "sarif": (a / "findings.sarif").read_bytes() == (b / "findings.sarif").read_bytes(),
                "inventory": bom(a / "sbom.cdx.json") == bom(b / "sbom.cdx.json"),
                "findings": not native or any(f["scope"].startswith("image:") for f in report["findings"]),
                "complete": not any(s.split(":")[0] in ("image", "license", "sbom") for s in report["failed_scopes"]),
            }
            bad = [k for k, ok in checks.items() if not ok]
            print(name, "ok" if not bad else f"FAIL {bad}", len(report["findings"]), "findings")
            failed += [f"{name}: {k}" for k in bad]
    assert not failed, failed


if __name__ == "__main__":
    sys.exit(main())
