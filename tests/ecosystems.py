"""Exercise package metadata only. Never fetch, install or execute fixture packages."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


cases = [
    ("npm", "lodash", "4.17.10", "GHSA-29mw-wpgm-hmr9"),
    ("cargo", "nostr", "0.44.6", "RUSTSEC-2026-0225"),
    ("golang", "github.com/golang-jwt/jwt/v4", "v4.0.0", "GO-2024-3250"),
    ("pypi", "requests", "2.21.0", "PYSEC-2023-74"),
    ("gem", "rack", "2.0.5", "GHSA-22f2-v57c-j9cx"),
    ("composer", "symfony/http-foundation", "4.4.0", "GHSA-3rg7-wf37-54rm"),
    ("nuget", "Newtonsoft.Json", "12.0.1", "GHSA-5crp-9r3c-p9vr"),
    ("maven", "org.apache.logging.log4j:log4j-core", "2.14.1", "GHSA-3pxv-7cmr-fjr4"),
    ("hex", "plug", "1.3.0", "GHSA-2q6v-32mr-8p8x"),
    ("pub", "http", "0.12.0", "GHSA-4rgh-jx4f-qfcq"),
    ("hackage", "aeson", "1.5.0", "HSEC-2023-0001"),
    ("cran", "readxl", "0.1.0", "RSEC-2023-0"),
    ("julia", "HTTP", "1.0.0", "JLSEC-2025-1"),
    ("opam", "cohttp", "2.0.0", "OSEC-2026-16"),
    ("swift", "github.com/swift-server/swift-prometheus", "2.0.0-alpha.1", "GHSA-x768-cvr2-345r"),
]


boundaries = [
    ("golang", "golang.org/x/crypto", "v0.30.0", "v0.31.0", "GO-2024-3321"),
    ("npm", "validator", "13.11.0", "13.15.20", "GHSA-9965-vmph-33xx"),
    ("npm", "jsonwebtoken", "8.5.1", "9.0.0", "GHSA-qwph-4952-7xr6"),
    ("pypi", "pillow", "9.5.0", "10.0.0", "GHSA-8ghj-p4vj-mr35"),
    ("pypi", "pyyaml", "5.2", "5.4", "GHSA-8q59-q68h-6hv4"),
    ("cargo", "time", "0.1.44", "0.2.23", "RUSTSEC-2020-0071"),
]


def inventory(cases):
    components = []
    for kind, name, version, _ in cases:
        purl = f"pkg:{kind}/{name.replace(':', '/')}@{version}"
        comp = {"type": "library", "bom-ref": purl, "purl": purl, "name": name, "version": version}
        if kind == "maven":
            comp["group"], comp["name"] = name.split(":")
        components.append(comp)
    return dict(bomFormat="CycloneDX", specVersion="1.5", version=1, components=components)


manifests = {
    "Cargo.lock": '''version = 3

[[package]]
name = "nostr"
version = "0.44.6"
source = "registry+https://github.com/rust-lang/crates.io-index"
''',
    "go.mod": '''module example.invalid/test

go 1.22

require github.com/golang-jwt/jwt/v4 v4.0.0
''',
    "requirements.txt": "requests==2.21.0\n",
    "gradle.lockfile": "org.apache.logging.log4j:log4j-core:2.14.1=compileClasspath\n",
    "Gemfile.lock": '''GEM
  remote: https://rubygems.org/
  specs:
    rack (2.0.5)

PLATFORMS
  ruby

DEPENDENCIES
  rack
''',
    "packages.config": '<?xml version="1.0"?><packages><package id="Newtonsoft.Json" version="12.0.1" targetFramework="net45" /></packages>',
    "composer.lock": '{"packages":[{"name":"symfony/http-foundation","version":"4.4.0"}],"packages-dev":[]}',
    "pubspec.lock": '''packages:
  http:
    dependency: "direct main"
    description:
      name: http
      url: "https://pub.dev"
    source: hosted
    version: "0.12.0"
''',
    "mix.lock": '''%{
  "plug": {:hex, :plug, "1.3.0", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", [:mix], [], "hexpm", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
}
''',
    "renv.lock": '{"Packages":{"readxl":{"Package":"readxl","Version":"0.1.0","Source":"Repository","Repository":"CRAN"}}}',
    "cabal.project.freeze": "constraints: any.aeson ==1.5.0\n",
    "Manifest.toml": '''manifest_format = "2.0"

[[deps.HTTP]]
version = "1.0.0"
''',
    ".opam-switch/install": "cohttp.2.0.0\n",
    "Package.resolved": '{"pins":[{"identity":"swift-prometheus","kind":"remoteSourceControl","location":"https://github.com/swift-server/swift-prometheus.git","state":{"revision":"0123456789abcdef0123456789abcdef01234567","version":"2.0.0-alpha.1"}}],"version":2}',
    "package-lock.json": '{"name":"fixture","lockfileVersion":3,"packages":{"":{"dependencies":{"lodash":"4.17.10"}},"node_modules/lodash":{"version":"4.17.10"}}}',
}


for suite, version in (("10.13", "3.7.3-2"), ("12", "3.7.3-2"), ("10", "3.7.3-2+deb10u7")):
    purl = f"pkg:deb/debian/python3.7@{version}?arch=arm64&distro=debian-{suite}"
    manifests[f"debian-{suite}.cdx.json"] = json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "components": [{"type": "library", "name": "python3.7", "version": version, "purl": purl}],
    })


def check_boundaries(root):
    path = root / "pairs.cdx.json"
    pairs = [(kind, name, version, rule) for kind, name, affected, fixed, rule in boundaries
             for version in (affected, fixed)]
    path.write_text(json.dumps(inventory(pairs)))
    out = root / "pairs"
    subprocess.run(["paikata", "sbom", path, "--target", "pairs", "--out", out, *sys.argv[1:]], check=True)
    report = json.loads((out / "findings.json").read_bytes())
    assert not report["failed_scopes"], report["failed_scopes"]
    for kind, name, affected, _, rule in boundaries:
        matches = [f["installed_version"] for f in report["findings"] if f["scope"] == "deps:pairs"
                   and f["package"] == name and rule in f["ids"]]
        assert matches == [affected], (kind, rule, matches)
    print(f"{len(boundaries)} known affected versions matched and their fixed controls did not")


def commit(repo):
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                    "-c", "commit.gpgsign=false", "commit", "-qm", "language fixtures"], cwd=repo, check=True)


def check_cargo_supplements(root):
    repo = root / "cargo"
    subprocess.run(["git", "init", "-q", "--template=", repo], check=True)
    for name in ("a", "b"):
        folder = repo / name
        folder.mkdir()
        (folder / "Cargo.toml").write_text(
            '[package]\nname = "demo"\nversion = "1.0.0"\n[dev-dependencies]\nremove_dir_all = "0.5.3"\n')
        (folder / "Cargo.lock").write_text(
            'version = 3\n[[package]]\nname = "demo"\nversion = "1.0.0"\n'
            'dependencies = ["remove_dir_all", "local_only", "private_crate"]\n'
            '[[package]]\nname = "remove_dir_all"\nversion = "0.5.3"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            '[[package]]\nname = "local_only"\nversion = "1.0.0"\n'
            '[[package]]\nname = "private_crate"\nversion = "1.0.0"\n'
            'source = "registry+https://example.invalid/crates.io-index"\n')
    commit(repo)
    for mode in ("scan", "sbom"):
        out = root / f"cargo-{mode}"
        subprocess.run(["paikata", mode, repo, "--offline", "--target", "cargo", "--out", out], check=True)
        report = json.loads((out / "findings.json").read_bytes())
        assert not report["failed_scopes"]
        path = out / "sbom.cdx.json"
        urls = [c.get("purl") for c in json.loads(path.read_bytes())["components"]]
        assert urls.count("pkg:cargo/remove_dir_all@0.5.3") == 1
        assert not {"pkg:cargo/local_only@1.0.0", "pkg:cargo/private_crate@1.0.0"}.intersection(urls)
        if mode == "scan":
            expected = [f for f in report["findings"] if f["scope"] == "deps:cargo"]
            for row in expected:
                row.pop("reachability", None)
            assert [f["file"] for f in expected if "RUSTSEC-2023-0018" in f["ids"]] == [
                "a/Cargo.lock", "b/Cargo.lock"]
    for missing in (False, True):
        env = {**os.environ, "OSV_SCANNER_BIN": str(root / "absent")} if missing else os.environ
        out = root / "cargo-recheck"
        subprocess.run(["paikata", "sbom", path, "--offline", "--target", "cargo", "--out", out],
                       check=True, env=env)
        report = json.loads((out / "findings.json").read_bytes())
        if missing:
            assert "deps:cargo" in report["failed_scopes"]
            assert any(f["tool"] == "trivy" and "GHSA-mc8h-8q98-g5hr" in f["ids"] for f in report["findings"])
        else:
            assert not report["failed_scopes"]
            assert report["findings"] == expected


def run(command, path, out, **env):
    subprocess.run(["paikata", command, path, "--target", "languages", "--out", out, *sys.argv[1:]],
                   env={**os.environ, **env}, check=True)
    report = json.loads((out / "findings.json").read_text())
    assert not report["failed_scopes"], report["failed_scopes"]
    rows = [f for f in report["findings"] if f["scope"] == "deps:languages"]
    if command == "sbom" and path.is_dir():
        assert not rows
        return
    for kind, name, _, rule in cases:
        found = [f for f in rows if rule in f["ids"] and f["package"].lower() == name.lower()]
        assert len(found) == 1, (kind, rule, len(found))
        if path.name != "languages.cdx.json":
            assert found[0]["file"] in manifests
    if path.name != "languages.cdx.json":
        matches = [f for f in rows if "DLA-3175-1" in f["ids"]]
        assert len(matches) == 1 and matches[0]["file"] == "debian-10.13.cdx.json"
        assert matches[0]["fixed_version"] == "3.7.3-2+deb10u4" and "upgrade" not in matches[0]
    indexed = {f["fingerprint"]: f for f in rows}
    assert len(indexed) == len(rows)
    return indexed


with tempfile.TemporaryDirectory() as working:
    root = Path(working)
    path = root / "languages.cdx.json"
    path.write_text(json.dumps(inventory(cases)))
    repo = root / "source"
    subprocess.run(["git", "init", "-q", "--template=", repo], check=True)
    for name, body in manifests.items():
        dest = repo / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(body)
    if sys.argv[1:] == ["--warm"]:
        result = subprocess.run(["osv-scanner", "scan", "source", "--offline", "--download-offline-databases",
                                 "--config", "/dev/null", "--no-resolve", "--recursive", "--x-plugins",
                                 "julia/manifesttoml,ocaml/opam,erlang/rebarlock", "--format", "json", repo],
                                stdout=subprocess.DEVNULL)
        sys.exit(0 if result.returncode in (0, 1) else result.returncode)
    check_boundaries(root)
    check_cargo_supplements(root)
    run("sbom", path, root / "external")
    commit(repo)
    local = run("scan", repo, root / "local")
    if full := os.environ.get("FULL_OSV_CACHE"):
        baseline = run("scan", repo, root / "full", OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=full)
        assert baseline == local, "Indexed and full OSV findings differ"
    run("sbom", repo, root / "inventory", OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=str(root / "empty"))
    shutil.rmtree(repo)
    advised = set()
    for key, row in local.items():
        row.pop("reachability", None)
        if "upgrade" in row and (row.get("package") == "lodash" or row.get("file", "").endswith("Cargo.lock")):
            assert row["upgrade"]["manifest_compatibility"] == "unknown"
        if "upgrade" in row:
            compatibility = row["upgrade"].pop("manifest_compatibility", "unknown")
            if row["upgrade"].pop("blocking_parents", None) is not None or compatibility != "unknown":
                advised.add(key)
                row.pop("remediation")
    assert {local[key]["package"] for key in advised} == {"rack"}, advised
    for source in ("local", "inventory"):
        checked = run("sbom", root / source / "sbom.cdx.json", root / "recheck")
        for key in advised:
            checked[key].pop("remediation")
        assert checked == local, f"Source-free {source} findings changed"
    print(f"{len(cases)} application ecosystems plus embedded Debian SBOMs; {len(local)} matching source and rechecked findings")

    python = root / "python"
    python.mkdir()
    requirements = python / "requirements.txt"
    requirements.write_text("demo_unpinned\nDemo.Unpinned # PRIVATE_SENTINEL\nFlask==2.2.2\n")
    for source, scope in [(python, "sbom"), (root / "sbom/sbom.cdx.json", "deps")]:
        out = root / scope
        subprocess.run(["paikata", "sbom", source, "--offline", "--target", "python", "--out", out], check=True)
        report = json.loads((out / "findings.json").read_bytes())
        sarif, = json.loads((out / "findings.sarif").read_bytes())["runs"]
        assert report["failed_scopes"] == sarif["properties"]["failed_scopes"] == [scope + ":python"]
        assert report["diagnostics"] == sarif["properties"]["diagnostics"]
        assert [d["code"] for d in report["diagnostics"]] == ["unresolved_python_version"]
        if scope == "sbom":
            bom = json.loads((out / "sbom.cdx.json").read_bytes())
            assert [c for c in bom["components"] if c.get("name") == "demo-unpinned"] == [
                dict(type="library", name="demo-unpinned", purl="pkg:pypi/demo-unpinned")]
        else:
            assert any("GHSA-m2qf-hxjv-5gpq" in f["ids"] for f in report["findings"])
        assert all(b"PRIVATE_SENTINEL" not in p.read_bytes() for p in out.iterdir())

    missing = root / "missing"
    subprocess.run(["paikata", "sbom", path, "--offline", "--target", "missing", "--out", missing],
                   check=True, env={**os.environ, "TRIVY_CACHE_DIR": str(root / "empty-trivy")})
    partial = json.loads((missing / "findings.json").read_text())
    assert {"deps:missing", "license:missing"} <= {
        d["scope"] for d in partial["diagnostics"] if d["code"] == "missing_advisory_data"
    }, partial["diagnostics"]
    assert any(f["tool"] == "osv-scanner" for f in partial["findings"])

    debian = root / "debian"
    subprocess.run(["git", "init", "-q", "--template=", debian], check=True)
    (debian / "go.mod").write_text(manifests["go.mod"])
    embedded = debian / "image.cdx.json"
    valid = manifests["debian-10.13.cdx.json"]
    embedded.write_text(valid)
    commit(debian)
    cache = "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"
    snapshot = Path(os.environ[cache])
    subset = root / "go-only" / "osv-scalibr"
    shutil.copytree(snapshot / "osv-scalibr/Go", subset / "Go")
    (subset / "paikata-v1").touch()

    def coverage(mode, source, out, feeds, reason=None):
        subprocess.run(["paikata", mode, source, "--offline", "--target", "debian", "--out", out],
                       check=True, env={**os.environ, cache: str(feeds)})
        report = json.loads((out / "findings.json").read_bytes())
        sarif, = json.loads((out / "findings.sarif").read_bytes())["runs"]
        scopes = []
        if reason:
            scopes = ["malware:debian", "deps:debian"] if mode == "scan" else ["deps:debian"]
        assert report["failed_scopes"] == sarif["properties"]["failed_scopes"] == scopes
        assert report["diagnostics"] == sarif["properties"]["diagnostics"]
        assert [(d["scope"], d["code"]) for d in report["diagnostics"]] == [(s, reason) for s in scopes]
        assert [f["fingerprint"] for f in report["findings"]] == [
            r["partialFingerprints"]["wipSec/v1"] for r in sarif["results"]
        ]
        if not reason:
            assert any("DLA-3175-1" in f.get("ids", []) for f in report["findings"])
        return [f for f in report["findings"] if f.get("file") == "go.mod"]

    for mode, source in [("scan", debian), ("sbom", root / "partial-scan/sbom.cdx.json")]:
        matches = coverage(mode, source, root / f"complete-{mode}", snapshot)
        retained = coverage(mode, source, root / f"partial-{mode}", subset.parent, "missing_advisory_data")
        assert any("GO-2024-3250" in f.get("ids", []) for f in matches) and retained == matches
    for reason, body in [("extraction_failed", "{"), ("unsupported_input", valid.replace("10.13", "99"))]:
        embedded.write_text(body)
        coverage("scan", debian, root / reason, snapshot, reason)

    env = {**os.environ, cache: str(root / "empty")}
    conan = root / "cpp"
    conan.mkdir()
    (conan / "conan.lock").write_text('{"version":"0.5","requires":["openssl/1.1.1"]}')
    for mode, source in [("scan", conan), ("sbom", root / "scan/sbom.cdx.json")]:
        subprocess.run(["paikata", mode, source, "--offline", "--target", "cpp", "--out", root / mode],
                       check=True, env=env)
        partial = json.loads((root / mode / "findings.json").read_text())
        assert "deps:cpp" in partial["failed_scopes"]
        assert any(f["tool"] == "trivy" and f["rule_id"] == "CVE-2023-3446" for f in partial["findings"])
    print("C/C++ Conan: Trivy match preserved with unavailable OSV snapshot")
