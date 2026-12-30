"""Exercise package metadata only. Never fetch, install or execute fixture packages."""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from zipfile import ZipFile

GIT = "/test-python/bin/git" if Path("/test-python/bin/git").is_file() else "git"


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


def check_osv_upgrades(root):
    names = ["fixture-follow", "fixture-unfixed", "fixture-malware"]
    path = root / "upgrades.cdx.json"
    stamp = "2025-01-01T00:00:00Z"
    snapshot = root / "raw/osv-scalibr/npm"
    snapshot.mkdir(parents=True)
    with ZipFile(snapshot / "all.zip", "w") as archive:
        def advisory(rule, packages, ecosystem="npm", **fields):
            affected = [dict(package=dict(name=name, ecosystem=ecosystem), **packages[name]) for name in packages]
            record = dict(schema_version="1.7.3", id=rule, modified=stamp, affected=affected, **fields)
            archive.writestr(rule + ".json", json.dumps(record))

        def interval(start, end):
            return dict(ranges=[dict(type="SEMVER", events=[dict(introduced=start), dict(fixed=end)])])

        advisory("OSV-1", {n: interval("0", "1.0.1") for n in names}, aliases=["CVE-2025-12345"],
                 severity=[dict(type="CVSS_V3", score="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N")])
        advisory("OSV-5", {names[0]: dict(versions=["1.0.0"])}, aliases=["CVE-2025-12346"],
                 severity=[dict(type="CVSS_V4", score="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H")])
        advisory("GHSA-bridge", {names[0]: dict(versions=["1.0.0"])}, aliases=["CVE-2025-12346", "CVE-2025-12345"])
        advisory("OSV-2", {names[0]: interval("1.0.1", "1.0.2")})
        advisory("OSV-6", {"fixture-pre": interval("1.0.0-rc.1", "1.0.0")})
        advisory("OSV-7", {"fixture-notice": dict(versions=["1.0.0"],
                                                   database_specific=dict(informational="unmaintained"))})
        advisory("OSV-3", {names[0]: dict(versions=["1.0.2"])}, withdrawn=stamp)
        advisory("OSV-4", {names[1]: dict(versions=["v1.0.1"])})
        advisory("MAL-2025-12345", {names[2]: dict(versions=["1.0.1"])})
    nuget = snapshot.with_name("NuGet")
    nuget.mkdir()
    with ZipFile(nuget / "all.zip", "w") as archive:
        advisory("OSV-8", {"Fixture.Library": interval("1.0.0-Preview.1", "1.0.1")}, "NuGet")
        advisory("OSV-9", {"Fixturé.Library": interval("0", "1.0.2")}, "NuGet")
    cache = root / "indexed"
    subprocess.run(["paikata", "prepare-osv-cache", root / "raw", cache], check=True)
    probe = root / "osv-scanner"
    probe.write_text('#!/bin/sh\necho checked >> "$CALLS"\nexec /usr/local/bin/osv-scanner "$@"\n')
    probe.chmod(0o700)
    reports = []
    calls = root / "osv-calls"
    env = {**os.environ, "PATH": f"{root}:{os.environ['PATH']}", "CALLS": str(calls),
           "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": str(cache)}
    cases = [("npm", name, "1.0.0", None) for name in [*names, "fixture-notice"]]
    cases.append(("nuget", "fixture.library", "1.0.0", None))
    path.write_text(json.dumps(inventory(cases)))
    for native in (True, False):
        out = root / f"upgrades-{native}"
        subprocess.run(["paikata", "sbom", path, "--target", "upgrades", "--offline", "--ignore-unfixed", "--out", out],
                       check=True, env=env if native else {**env, "OSV_SCANNER_BIN": str(probe)}, timeout=90)
        rows = json.loads((out / "findings.json").read_bytes())
        assert not rows["failed_scopes"]
        assert {f["package"]: f.get("upgrade", {}).get("version") for f in rows["findings"]} == {
            names[0]: "1.0.2", names[1]: None, names[2]: None, "fixture.library": "1.0.1"}
        first, = [f for f in rows["findings"] if f["package"] == names[0]]
        assert first["severity"] == "CRITICAL"
        assert first["ids"] == ["OSV-1", "OSV-5", "GHSA-bridge", "CVE-2025-12345", "CVE-2025-12346"]
        if native:
            assert not calls.exists()
        else:
            assert len(calls.read_text().splitlines()) > 1
        reports.append([(out / name).read_bytes() for name in ("findings.json", "findings.sarif")])
    assert reports[0] == reports[1]
    path.write_text(json.dumps(inventory([("npm", "fixture-pre", "1.0.0-rc.1", None),
                                          ("npm", "fixture-pre", "1.0.0", None),
                                          ("pypi", "missing-archive", "1.0.0", None)])))
    probe.write_text("#!/bin/sh\nexit 2\n")
    out = root / "mixed-failure"
    subprocess.run(["paikata", "sbom", path, "--target", "mixed", "--offline", "--out", out],
                   check=True, env=env, timeout=90)
    partial = json.loads((out / "findings.json").read_bytes())
    assert "deps:mixed" in partial["failed_scopes"]
    assert [(f["rule_id"], f["installed_version"]) for f in partial["findings"]] == [("OSV-6", "1.0.0-rc.1")]
    probe.unlink()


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
    subprocess.run([GIT, "add", "."], cwd=repo, check=True)
    subprocess.run([GIT, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                    "-c", "commit.gpgsign=false", "commit", "-qm", "language fixtures"], cwd=repo, check=True)


def normalized_inventory(folder, fallback, flat_prefixes=("pkg:cargo/", "pkg:pypi/")):
    bom = json.loads((folder / "sbom.cdx.json").read_bytes())
    del bom["serialNumber"], bom["metadata"]["timestamp"]
    tool, = bom["metadata"].pop("tools")["components"]
    assert tool["name"] == ("trivy" if fallback else "paikata")
    refs = {bom["metadata"]["component"]["bom-ref"]: "root"}
    by_ref = {item["bom-ref"]: item for item in bom["components"] if "bom-ref" in item}
    flat = [item for item in bom["components"] if "bom-ref" not in item]
    assert all(c["type"] == "library" and c["purl"].startswith(flat_prefixes) for c in flat)
    edges = {d["ref"]: d.get("dependsOn", []) for d in bom["dependencies"]}
    for component in bom["components"]:
        if component["type"] != "application":
            continue
        app = "manifest:" + component["name"]
        refs[component["bom-ref"]] = app
        todo = list(edges[component["bom-ref"]])
        while todo:
            child = todo.pop()
            key = app + ":" + by_ref[child]["purl"]
            if component["name"].endswith(("pnpm-lock.yaml", "pom.xml")):
                key += ":" + next(p["value"] for p in by_ref[child]["properties"]
                                  if p["name"] == "aquasecurity:trivy:PkgID")
            if child in refs:
                assert refs[child] == key
                continue
            refs[child] = key
            todo.extend(edges.get(child, []))
    assert len(set(refs.values())) == len(refs) == len(by_ref) + 1 == len(bom["components"]) - len(flat) + 1
    for item in [bom["metadata"]["component"], *by_ref.values()]:
        item["bom-ref"] = refs.get(item["bom-ref"], item["bom-ref"])
    for edge in bom["dependencies"]:
        edge["ref"] = refs.get(edge["ref"], edge["ref"])
        edge["dependsOn"] = sorted(refs.get(v, v) for v in edge.get("dependsOn", []))
    bom["components"].sort(key=lambda c: c.get("bom-ref", ""))
    bom["dependencies"].sort(key=lambda edge: edge["ref"])
    return bom


def check_trivy_conversion(root, probe):
    repo = root / "conversion"
    subprocess.run([GIT, "init", "-q", "--template=", repo], check=True)
    (repo / "node_modules").mkdir()
    (repo / "node_modules/README").write_text("installed tree\n")
    (repo / "requirements.txt").write_text("demo_pkg==1.0.0\n")
    for sub in ("one", "two"):
        (repo / sub).mkdir()
        (repo / sub / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
            "": {"dependencies": {"@fixture/parent": "1.0.0"}},
            "node_modules/@fixture/parent": {"version": "1.0.0", "dependencies": {"child": "2.0.0"}},
            "node_modules/child": {"version": "2.0.0", "license": "MIT"}}}))
    (repo / "go.mod").write_text("module example.org/demo\n\ngo 1.22\nrequire (\n"
                                 " example.org/Dep v1.0.0\n example.org/other v0.2.0 // indirect\n)\n")
    (repo / "go.sum").write_text("example.org/Dep v1.0.0 h1:" + "A" * 43 + "=\n")
    (repo / "one/go.mod").write_text("module example.org/empty\n\ngo 1.22\n")
    (repo / "Cargo.lock").write_text(manifests["Cargo.lock"])
    (repo / "gradle.lockfile").write_text(manifests["gradle.lockfile"])
    commit(repo)
    for mode in ("scan", "sbom", "mixed"):
        if mode == "mixed":
            lock = repo / "two/package-lock.json"
            lock.write_text(lock.read_text().replace('"MIT"', '"Licen\\u00e7a pr\\u00f3pria"'))
            commit(repo)
        outputs = []
        for forced in (False, True):
            out = root / f"conversion-{mode}-{forced}"
            markers = root / (out.name + "-markers")
            markers.mkdir()
            env = {**os.environ, "PATH": f"{root}:{os.environ['PATH']}", "MARKERS": str(markers)}
            if forced:
                env["TRIVY_BIN"] = str(probe)
            subprocess.run(["paikata", "scan" if mode == "scan" else "sbom", repo, "--offline", "--out", out],
                           env=env, check=True, timeout=90)
            converted = forced or mode == "mixed"
            assert (markers / "fs").exists()
            assert (markers / "convert").exists() == converted, (mode, forced)
            report = (out / "findings.json").read_bytes()
            assert not json.loads(report)["failed_scopes"]
            bom = normalized_inventory(out, converted)
            assert sum(c.get("purl") == "pkg:npm/child@2.0.0" for c in bom["components"]) == 2
            assert any(c.get("purl") == "pkg:pypi/demo-pkg@1.0.0" for c in bom["components"])
            dep, = (c for c in bom["components"] if c.get("purl") == "pkg:golang/example.org/dep@v1.0.0")
            assert dep["name"] == "example.org/Dep" and dep["hashes"] == [{"alg": "SHA-256", "content": "0" * 64}]
            assert any(c.get("purl") == "pkg:golang/example.org/empty" for c in bom["components"])
            recheck = None
            if mode == "scan":
                saved = root / (out.name + "-recheck")
                subprocess.run(["paikata", "sbom", out / "sbom.cdx.json", "--offline", "--target", "conversion",
                                "--out", saved], check=True, timeout=90)
                recheck = (saved / "findings.json").read_bytes(), (saved / "findings.sarif").read_bytes()
                assert not json.loads(recheck[0])["failed_scopes"]
            outputs.append((bom, report, (out / "findings.sarif").read_bytes(), recheck))
        assert outputs[0] == outputs[1], mode


def check_empty_graph(root, probe, name):
    repo = root / name
    subprocess.run([GIT, "init", "-q", "--template=", repo], check=True)
    (repo / "README.md").write_text("fixture\n")
    if name == "root-only":
        (repo / "go.mod").write_text("module example.org/demo\n\ngo 1.22\n")
    commit(repo)
    for command, missing in [("scan", False), ("sbom", False), ("scan", True)]:
        outputs = []
        for forced in (False, True):
            out = root / f"{name}-{command}-{missing}-{forced}"
            markers = root / (out.name + "-markers")
            markers.mkdir()
            env = {**os.environ, "PATH": f"{root}:{os.environ['PATH']}", "MARKERS": str(markers)}
            if forced:
                env["TRIVY_BIN"] = str(probe)
            if missing:
                env["TRIVY_CACHE_DIR"] = str(root / "absent-trivy")

            def run(mode, source, dest):
                subprocess.run(["paikata", mode, source, "--offline", "--target", name, "--out", dest],
                               env=env, check=True, timeout=90)
                report = (dest / "findings.json").read_bytes()
                assert json.loads(report)["failed_scopes"] == ([f"deps:{name}", f"license:{name}"] if missing else [])
                return report, (dest / "findings.sarif").read_bytes()

            result = run(command, repo, out)
            assert (markers / "fs").exists() == (forced or missing)
            assert (markers / "convert").exists() == (forced and not missing)
            bom = normalized_inventory(out, forced or missing)
            recheck = None
            if name == "plain":
                assert bom["components"] == [] and bom["dependencies"] == [{"ref": "root", "dependsOn": []}]
            else:
                assert sorted(c["type"] for c in bom["components"]) == ["application", "library"]
                if command == "scan":
                    recheck = run("sbom", out / "sbom.cdx.json", root / (out.name + "-recheck"))
                    assert (markers / "recheck").exists() == (forced or missing)
            outputs.append((bom, result, recheck))
        assert outputs[0] == outputs[1], (command, missing)


def check_recheck_gaps(root):
    """OSV's flat components and manifest gaps must stay separate from the application graph."""
    shims = root / "gaps-bin"
    shims.mkdir()
    (shims / "trivy").write_text('#!/bin/sh\necho "$1" >> "$CALLS"\nexec /usr/local/bin/trivy "$@"\n')
    (shims / "trivy").chmod(0o700)
    (shims / "osv-scanner").write_text(
        '#!/bin/sh\ncase " $* " in *" --recursive "*) echo extract >> "$CALLS";; esac\n'
        'exec /usr/local/bin/osv-scanner "$@"\n')
    (shims / "osv-scanner").chmod(0o700)
    for name, files in [
        ("gaps", {"api/requirements.txt": "flask==2.2.2\ngunicorn\n"}),
        ("unpaired", {
            "Gemfile": 'source "https://rubygems.org"\ngem "rack", "2.0.5"\n',
            "pubspec.yaml": "name: example\n",
            "pyproject.toml": '[project]\nname="demo"\nversion="1.0"\ndependencies=["requests==2.21.0"]\n',
            "composer.json": '{"require":{"symfony/http-foundation":"4.4.0"}}',
            "go.sum": "example.org/dep v1.0.0 h1:" + "A" * 43 + "=\n",
        }),
        ("gaps-only", {}),
        ("inert-installed", {"node_modules/demo/index.js": "", "vendor/demo/.keep": ""}),
        ("pnpm-workspace", {
            "pnpm-lock.yaml": """---
lockfileVersion: '9.0'
importers:
  .:
    configDependencies: {}
    packageManagerDependencies:
      pnpm:
        specifier: 11.0.0
        version: 11.0.0
packages:
  pnpm@11.0.0: {}
snapshots:
  pnpm@11.0.0: {}
---
lockfileVersion: '9.0'
importers:
  .:
    devDependencies:
      wrapper:
        specifier: ^1
        version: 1.0.0(lodash@4.17.10)
  packages/app:
    dependencies:
      wrapper:
        specifier: ^1
        version: 1.0.0(lodash@4.17.21)
      local:
        specifier: workspace:*
        version: link:../local
  packages/local: {}
packages:
  wrapper@1.0.0: {}
  lodash@4.17.10: {}
  lodash@4.17.21: {}
snapshots:
  wrapper@1.0.0(lodash@4.17.10):
    dependencies:
      lodash: 4.17.10
  wrapper@1.0.0(lodash@4.17.21):
    dependencies:
      lodash: 4.17.21
  lodash@4.17.10: {}
  lodash@4.17.21: {}
""",
        }),
        ("pods", {
            "ios/Podfile.lock": 'PODS:\n  - CGRPCZlib (1.0.0)\n  - Demo/Core (1.0.0-beta8):\n    - CGRPCZlib (~> 1.0)\n'
                                '    - "Kit/NSData+zlib (~> 8.1)"\n    - Missing\n  - "Kit/NSData+zlib (8.1.0)"\n\n'
                                'DEPENDENCIES:\n  - Demo/Core (from `../demo`)\n\nEXTERNAL SOURCES:\n  Demo:\n    :path: "../demo"\n\n'
                                'COCOAPODS: 1.16.2\n',
            "cs/Lib.csproj": "<Project><ItemGroup><PackageReference Include=\"Serilog\" /></ItemGroup></Project>\n",
            "py/requirements.txt": "jinja2==2.4.1\nrequests >= 2, < 3  # any\n",
            "npm/package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {
                "": {"name": "root", "workspaces": ["tool"]},
                "node_modules/minimist": {"version": "1.2.8"},
                "node_modules/tool": {"resolved": "tool", "link": True},
                "tool": {"license": "MIT", "dependencies": {"minimist": "1"}}}}),
        }),
        ("maven", {
            "pom.xml": "<project><parent><groupId>org.remote</groupId><artifactId>base</artifactId><version>1</version></parent>\n"
                       "<artifactId>app</artifactId>\n<dependencies>\n<dependency><groupId>org.remote</groupId>"
                       "<artifactId>managed</artifactId></dependency>\n<dependency><groupId>com.google.guava</groupId>"
                       "<artifactId>guava</artifactId><version>19.0</version></dependency>\n</dependencies></project>\n",
        }),
        ("bun-deno", {
            "src/dev/demo.ts": "",
            "bun.lock": json.dumps({"lockfileVersion": 1,
                "workspaces": {"": {"dependencies": {"@demo/parent": "1.0.0"}}},
                "packages": {"@demo/parent": ["@demo/parent@1.0.0", "", {"dependencies": {"lodash": "4.17.10"}}, "sha512-AAAA"],
                             "lodash": ["lodash@4.17.10", "", {}, "sha512-BBBB"]}}),
            "deno.lock": json.dumps({"version": "4", "npm": {"minimist@1.2.0": {}, "@demo/flat@1.2.3": {}}}),
        }),
    ]:
        repo = root / name
        files["web/package.json"] = json.dumps(
            {"name": "web", "version": "1.0.0", "dependencies": {"vite": "^5.0.0", "@types/node": "^20.0.0"}})
        for path, text in files.items():
            (repo / path).parent.mkdir(parents=True, exist_ok=True)
            (repo / path).write_text(text)
        subprocess.run([GIT, "init", "-q", "--template=", repo], check=True)
        commit(repo)
        for mode in ("sbom", "scan"):
            outputs = []
            for forced in (False, True):
                out = root / f"{name}-{mode}{'-ref' if forced else ''}"
                trace = root / f"{out.name}.calls"
                env = {**os.environ, "PATH": f"{shims}:{os.environ['PATH']}", "CALLS": str(trace)}
                if forced:
                    env["TRIVY_BIN"] = str(shims / "trivy")
                subprocess.run(["paikata", mode, repo, "--offline", "--target", name, "--out", out],
                               env=env, check=True, timeout=120)
                calls = trace.read_text().splitlines() if trace.exists() else []
                assert "extract" not in calls and ("fs" in calls) == forced, (name, calls)
                if name == "bun-deno" and not forced:
                    assert "sbom" not in calls, calls
                bom = normalized_inventory(out, forced, ("pkg:pypi/", "pkg:npm/", "pkg:gem/", "pkg:composer/", "pkg:maven/"))
                outputs.append((bom, (out / "findings.json").read_bytes(), (out / "findings.sarif").read_bytes()))
            assert outputs[0] == outputs[1], (name, mode)
            if name == "pods" and mode == "scan":
                assert {"CGRPCZlib", "jinja2"} <= {f.get("package") for f in json.loads(outputs[0][1])["findings"]}
        saved = root / f"{name}-sbom" / "sbom.cdx.json"
        bom = json.loads(saved.read_bytes())
        assert {"name": "paikata:manifest:incomplete", "value": "unresolved_dependency"} in bom["metadata"]["properties"]
        flat = {c["purl"] for c in bom["components"] if "bom-ref" not in c}
        expected = {"pkg:npm/vite", "pkg:npm/%40types/node"}
        if "api/requirements.txt" in files:
            expected.add("pkg:pypi/gunicorn")
        if "Gemfile" in files:
            expected.update({"pkg:pypi/requests@2.21.0", "pkg:gem/rack@2.0.5", "pkg:composer/symfony/http-foundation@4.4.0"})
        if "pnpm-lock.yaml" in files:
            assert sum(c.get("purl") == "pkg:npm/wrapper@1.0.0" for c in bom["components"]) == 2
            assert not any(c.get("name") == "pnpm" and "bom-ref" in c for c in bom["components"])
        if "ios/Podfile.lock" in files:
            expected.add("pkg:pypi/requests")
            assert any(c.get("purl") == "pkg:cocoapods/Kit@8.1.0#NSData%2Bzlib" for c in bom["components"])
        if name == "maven":
            assert any(c.get("purl") == "pkg:maven/org.remote/managed" for c in bom["components"])
        if "deno.lock" in files:
            expected.update({"pkg:npm/minimist@1.2.0", "pkg:npm/%40demo/flat@1.2.3"})
        assert flat == expected, flat
        reports = []
        for forced in (False, True):
            out = root / f"{name}-recheck-{forced}"
            calls = root / f"{name}-{forced}.calls"
            env = {**os.environ, "PATH": f"{shims}:{os.environ['PATH']}", "CALLS": str(calls)}
            if forced:
                env["TRIVY_BIN"] = "/usr/local/bin/trivy"
            subprocess.run(["paikata", "sbom", saved, "--offline", "--target", name, "--metrics", "--out", out],
                           env=env, timeout=120)
            if not forced:
                assert not calls.exists(), calls.read_text()
                assert "reference_fallbacks{" not in (out / "metrics.prom").read_text()
            reports.append([(out / f).read_bytes() for f in ("findings.json", "findings.sarif")])
        assert reports[0] == reports[1], f"native {name} recheck differs from Trivy's"
        report = json.loads(reports[0][0])
        assert report["failed_scopes"] == [f"deps:{name}"], "manifest gaps must stay incomplete"
        if "bun.lock" in files:
            assert any(r.get("file") == "bun.lock" and r.get("package") == "lodash"
                       and r["dependency"].get("path") == ["@demo/parent@1.0.0", "lodash@4.17.10"]
                       for r in report["findings"])
            assert any(r.get("file") == "deno.lock" and r.get("package") == "minimist"
                       and r["dependency"] == {"kind": "unknown"} for r in report["findings"])


def check_saved_gem_prereleases(root, probe):
    repo = root / "saved-gems"
    repo.mkdir()
    (repo / "Gemfile.lock").write_text(
        "GEM\n  remote: https://rubygems.org/\n  specs:\n    demo (5.2.0.beta2)\n      rack\n    rack (2.2.3)\n"
        "\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  demo\n")
    subprocess.run([GIT, "init", "-q", "--template=", repo], check=True)
    commit(repo)
    for mode in ("sbom", "scan"):
        outputs = []
        for forced in (False, True):
            out = root / f"saved-gems-{mode}-{forced}"
            markers = root / (out.name + "-markers")
            markers.mkdir()
            env = {**os.environ, "PATH": f"{root}:{os.environ['PATH']}", "MARKERS": str(markers)}
            if forced:
                env["TRIVY_BIN"] = str(probe)
            subprocess.run(["paikata", mode, repo, "--offline", "--out", out], env=env, check=True, timeout=90)
            assert (markers / "fs").exists() == forced
            outputs.append((normalized_inventory(out, forced), (out / "findings.json").read_bytes(),
                            (out / "findings.sarif").read_bytes()))
        assert outputs[0] == outputs[1], mode
    saved = root / "saved-gems-sbom-False/sbom.cdx.json"
    bom = json.loads(saved.read_bytes())
    gem = next(c for c in bom["components"] if c.get("purl") == "pkg:gem/demo@5.2.0.beta2")
    for label in ("plain", "licensed"):
        if label == "licensed":
            gem["licenses"] = [{"license": {"id": "MIT"}}]
            saved.write_text(json.dumps(bom, indent=2))
        reports = []
        for forced in (False, True):
            dest = root / f"gem-{label}-{forced}"
            markers = root / f"markers-{label}-{forced}"
            markers.mkdir()
            env = {**os.environ, "PATH": f"{root}:{os.environ['PATH']}", "MARKERS": str(markers)}
            if forced:
                env["TRIVY_BIN"] = str(probe)
            subprocess.run(["paikata", "sbom", saved, "--offline", "--target", "gems", "--out", dest],
                           check=True, env=env, timeout=90)
            # A licensed gem in a saved inventory still goes to Trivy.
            if forced or label == "licensed":
                assert (markers / "recheck").read_text().strip() == "vuln,license"
            else:
                assert not (markers / "recheck").exists()
            reports.append([(dest / f).read_bytes() for f in ("findings.json", "findings.sarif")])
        assert reports[0] == reports[1]
        report = json.loads(reports[0][0])
        assert not report["failed_scopes"] and report["findings"]
        assert any(f["rule_id"] == "license/MIT" for f in report["findings"]) == (label == "licensed")


def check_non_ascii_license(root):
    """A licence name outside ASCII still needs Trivy."""
    repo = root / "non-ascii-license"
    repo.mkdir()
    (repo / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"a": "1"}},
        "node_modules/a": {"version": "1.0.0", "license": "Licença própria"}}}))
    subprocess.run([GIT, "init", "-q", "--template=", repo], check=True)
    commit(repo)
    out = root / "non-ascii-license-out"
    subprocess.run(["paikata", "sbom", repo, "--offline", "--metrics", "--out", out], check=True, timeout=120)
    assert 'paikata_job_reference_fallbacks{check="packages",reason="license"} 1' in (
        out / "metrics.prom").read_text().splitlines()


def check_package_budget(root):
    """Package records past the tree budget use Trivy, and the metric says why."""
    for total, native in ((50_000, True), (50_002, False)):
        repo = root / f"budget-{total}"
        for half in ("a", "b"):
            names = [f"p{half}{i}" for i in range(total // 2)]
            (repo / half).mkdir(parents=True)
            (repo / half / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
                "": {"dependencies": {n: "1" for n in names}},
                **{f"node_modules/{n}": {"version": "1.0.0"} for n in names}}}))
        subprocess.run([GIT, "init", "-q", "--template=", repo], check=True)
        commit(repo)
        out = root / f"budget-{total}-out"
        subprocess.run(["paikata", "sbom", repo, "--offline", "--metrics", "--out", out], check=True, timeout=300)
        reasons = re.findall(r'paikata_job_reference_fallbacks\{check="packages",reason="([a-z_]+)"\}',
                             (out / "metrics.prom").read_text())
        bom = json.loads((out / "sbom.cdx.json").read_bytes())
        assert reasons == ([] if native else ["limit"]), (total, reasons)
        assert bom["metadata"]["tools"]["components"][0]["name"] == ("paikata" if native else "trivy")
        assert sum(c["type"] == "library" for c in bom["components"]) == total


def check_npm_copies(root):
    repo = root / "copies"
    subprocess.run([GIT, "init", "-q", "--template=", repo], check=True)
    packages = {"": {"dependencies": {"a": "1.0.0", "z": "1.0.0"}}}
    for parent, version in [("a", "4.17.21"), ("z", "4.17.10")]:
        base = f"node_modules/{parent}"
        packages[base] = {"version": "1.0.0", "dependencies": {"middle": "1.0.0"}}
        packages[f"{base}/node_modules/middle"] = {"version": "1.0.0", "dependencies": {"lodash": "^4"}}
        packages[f"{base}/node_modules/lodash"] = {"version": version}
    (repo / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": packages}))
    commit(repo)
    out = root / "copies-out"
    for mode, source in [("scan", repo), ("sbom", out / "sbom.cdx.json")]:
        folder = out if mode == "scan" else root / "copies-saved"
        subprocess.run(["paikata", mode, source, "--offline", "--out", folder], check=True)
        report = json.loads((folder / "findings.json").read_bytes())
        assert not report["failed_scopes"], report["failed_scopes"]
        rows = [r for r in report["findings"] if r.get("package") == "lodash" and r.get("installed_version") == "4.17.10"]
        assert rows and all(r["dependency"]["path"] == ["z@1.0.0", "middle@1.0.0", "lodash@4.17.10"]
                            and "Update z@1.0.0" in r["remediation"] for r in rows)


def check_uppercase_npm(root):
    """Trivy lowercases npm names for its database, while OSV matches the advisory's spelling."""
    repo = root / "uppercase"
    repo.mkdir()
    (repo / "package.json").write_text(json.dumps({"dependencies": {"Haraka": "2", "OpenClaw": "2026"}}))
    (repo / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"Haraka": "2", "OpenClaw": "2026"}},
        "node_modules/Haraka": {"version": "2.8.8", "dependencies": {"lodash": "4"}},
        "node_modules/OpenClaw": {"version": "2026.3.1"},
        "node_modules/lodash": {"version": "4.17.10"}}}, indent=2))
    subprocess.run([GIT, "init", "-q", "--template=", repo], check=True)
    commit(repo)
    full_osv = root / "uppercase-osv"
    full_osv.write_text('#!/bin/sh\nunset PAIKATA_OSV_OUTPUT\nexec osv-scanner "$@"\n')
    full_osv.chmod(0o700)
    pattern = r'paikata_job_reference_fallbacks\{check="([a-z]+)",reason="([a-z_]+)"\}'
    for mode in ("scan", "sbom"):
        outputs = []
        for forced in (False, True):
            out = root / f"uppercase-{mode}-{forced}"
            env = {**os.environ}
            if forced:
                env.update(TRIVY_BIN="/usr/local/bin/trivy", OSV_SCANNER_BIN=str(full_osv))
            subprocess.run(["paikata", mode, repo, "--offline", "--metrics", "--out", out],
                           env=env, check=True, timeout=120)
            reasons = re.findall(pattern, (out / "metrics.prom").read_text())
            assert forced or not [r for r in reasons if r[0] == "packages"], reasons
            report = json.loads((out / "findings.json").read_bytes())
            assert not report["failed_scopes"]
            if mode == "scan":
                assert {r["package"] for r in report["findings"] if r["scope"].startswith("deps:")} >= {
                    "Haraka", "OpenClaw", "lodash"}
            outputs.append((normalized_inventory(out, forced), (out / "findings.json").read_bytes(),
                            (out / "findings.sarif").read_bytes()))
        assert outputs[0] == outputs[1], f"native {mode} differs from Trivy"
    # A saved inventory names the package after its lowercase package URL, so a recheck reports
    # Trivy's `haraka` beside OSV's `Haraka`, natively as with Trivy.
    rechecks = []
    for forced in (False, True):
        out = root / f"uppercase-recheck-{forced}"
        env = {**os.environ, **({"TRIVY_BIN": "/usr/local/bin/trivy"} if forced else {})}
        subprocess.run(["paikata", "sbom", root / "uppercase-scan-False" / "sbom.cdx.json", "--target", "uppercase",
                        "--offline", "--metrics", "--out", out], env=env, check=True, timeout=120)
        reasons = re.findall(pattern, (out / "metrics.prom").read_text())
        assert forced or not reasons, reasons
        report = json.loads((out / "findings.json").read_bytes())
        assert {"haraka", "Haraka"} <= {r["package"] for r in report["findings"]}
        rechecks.append([(out / f).read_bytes() for f in ("findings.json", "findings.sarif")])
    assert rechecks[0] == rechecks[1], "native uppercase recheck differs from Trivy's"


def check_unpinned_requirement(root, extras=False):
    """An unpinned requirement leaves the same gap as with the reference tools."""
    repo = root / "unpinned"
    repo.mkdir()
    flask = "Flask[async,dotenv]" if extras else "Flask"
    (repo / "requirements.txt").write_text(f"{flask}==2.2.2\ngunicorn\nWerkzeug==2.2.2\n")
    subprocess.run([GIT, "init", "-q", "--template=", repo], check=True)
    commit(repo)
    shims = root / "unpinned-bin"
    shims.mkdir()
    for tool in ("trivy", "osv-scanner"):
        (shims / tool).write_text(f'#!/bin/sh\necho "$1 $*" >> "$CALLS"\nexec /usr/local/bin/{tool} "$@"\n')
        (shims / tool).chmod(0o700)
    full_osv = root / "unpinned-osv"
    full_osv.write_text('#!/bin/sh\nunset PAIKATA_OSV_OUTPUT\nexec /usr/local/bin/osv-scanner "$@"\n')
    full_osv.chmod(0o700)
    for mode in ("scan", "sbom"):
        outputs = []
        for forced in (False, True):
            out = root / f"unpinned-{mode}-{forced}"
            calls = root / f"unpinned-{mode}-{forced}.calls"
            env = {**os.environ, "PATH": f"{shims}:{os.environ['PATH']}", "CALLS": str(calls)}
            if forced:
                env.update(TRIVY_BIN="/usr/local/bin/trivy", OSV_SCANNER_BIN=str(full_osv))
            subprocess.run(["paikata", mode, repo, "--offline", "--out", out], env=env, timeout=120)
            report = json.loads((out / "findings.json").read_bytes())
            assert set(report["failed_scopes"]) == (
                {"deps:unpinned", "malware:unpinned"} if mode == "scan" else {"sbom:unpinned"}), report["failed_scopes"]
            assert {d["code"] for d in report["diagnostics"]} == {"unresolved_python_version"}
            if not forced:
                used = calls.read_text() if calls.exists() else ""
                assert "fs " not in used and "--recursive" not in used, used
            bom = json.loads((out / "sbom.cdx.json").read_bytes())
            assert {"type": "library", "name": "gunicorn", "purl": "pkg:pypi/gunicorn"} in bom["components"]
            outputs.append((normalized_inventory(out, forced), (out / "findings.json").read_bytes(),
                            (out / "findings.sarif").read_bytes()))
        assert outputs[0] == outputs[1], f"native {mode} differs from the reference tools"


def check_native_source(root, probe):
    repo = root / "pins"
    subprocess.run([GIT, "init", "-q", "--template=", repo], check=True)
    for file in ("requirements.txt", "go.mod", "gradle.lockfile", "package-lock.json"):
        (repo / file).write_text(manifests[file])
    (repo / "main.py").write_text("import requests\n")
    (repo / ".gitignore").write_text("node_modules/\n")
    (repo / "index.mjs").write_text("export default 1;\n")
    (repo / "go.mod").write_text(manifests["go.mod"].replace("1.22", "1.22.1"))
    checksum = "h1:" + "A" * 43 + "="
    (repo / "go.sum").write_text(f"github.com/golang-jwt/jwt/v4 v4.0.0 {checksum}\n"
                                 f"github.com/golang-jwt/jwt/v4 v4.0.0/go.mod {checksum}\n")
    (repo / "gradle.lockfile").write_text(manifests["gradle.lockfile"] + "empty=testCompileClasspath\n")
    (repo / "package.json").write_text(json.dumps({"name": "fixture", "version": "1.0.0",
                                               "dependencies": {"lodash": "4.17.10"}}))
    for folder in ("classic", "berry", "pnpm"):
        (repo / folder).mkdir()
        (repo / folder / "package.json").write_text(json.dumps({
            "name": folder, "version": "1.0.0", "dependencies": {"wrapper": "^1.0.0"},
            "devDependencies": {"lodash": "^4.0.0"}}))
    (repo / "classic/yarn.lock").write_text('''# yarn lockfile v1

lodash@^4.0.0, lodash@^4.17.0:
  version "4.17.10"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.10.tgz"

wrapper@^1.0.0:
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/wrapper/-/wrapper-1.0.0.tgz"
  dependencies:
    lodash "^4.17.0"
''')
    (repo / "berry/yarn.lock").write_text('''__metadata:
  version: 8

"lodash@npm:^4.0.0":
  version: 4.17.10
  resolution: "lodash@npm:4.17.10"

"wrapper@npm:^1.0.0":
  version: 1.0.0
  resolution: "wrapper@npm:1.0.0"
  dependencies:
    lodash: "npm:^4.0.0"
''')
    (repo / "berry4").mkdir()
    (repo / "berry4/package.json").write_text(json.dumps({
        "name": "berry4", "version": "1.0.0", "browserslist": ["defaults"],
        "license": "Business Source License 1.1",
        "resolutions": {"minimist@npm:1.2.0": "1.2.5"},
        "dependencies": {"wrapper": "^1.0.0"}, "devDependencies": {"lodash": "^4.17.0"}}))
    # Yarn 4: a built-in patch, a pattern left behind by `resolutions` and fields Trivy ignores.
    (repo / "berry4/yarn.lock").write_text('''__metadata:
  version: 10
  cacheKey: 10c0

"berry4@workspace:.":
  version: 0.0.0-use.local
  resolution: "berry4@workspace:."
  languageName: unknown
  linkType: soft

"lodash@npm:^4.0.0, lodash@npm:^4.17.0":
  version: 4.17.10
  resolution: "lodash@npm:4.17.10"
  dependencies:
    minimist: "npm:1.2.0"
  languageName: node
  linkType: hard

"minimist@npm:1.2.5":
  version: 1.2.5
  resolution: "minimist@npm:1.2.5"
  languageName: node
  linkType: hard

"resolve@npm:^1.0.0":
  version: 1.0.0
  resolution: "resolve@npm:1.0.0"
  bin:
    resolve: bin/resolve
  languageName: node
  linkType: hard

"resolve@patch:resolve@npm%3A^1.0.0#optional!builtin<compat/resolve>":
  version: 1.0.0
  resolution: "resolve@patch:resolve@npm%3A1.0.0#optional!builtin<compat/resolve>::version=1.0.0&hash=c3c19d"
  bin:
    resolve: bin/resolve
  languageName: node
  linkType: hard

"wrapper@npm:^1.0.0":
  version: 1.0.0
  resolution: "wrapper@npm:1.0.0"
  dependencies:
    lodash: "npm:^4.0.0"
    minimist: "npm:1.2.0"
    resolve: "npm:^1.0.0"
  peerDependencies:
    react: "^18 || ^19"
  peerDependenciesMeta:
    react:
      optional: true
  conditions: os=linux
  languageName: node
  linkType: hard
''')
    (repo / "pnpm/pnpm-lock.yaml").write_text("""lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      wrapper:
        specifier: ^1.0.0
        version: 1.0.0(lodash@4.17.10)
    devDependencies:
      lodash:
        specifier: ^4.0.0
        version: 4.17.10
packages:
  wrapper@1.0.0:
    peerDependencies:
      lodash: ^4.0.0
  lodash@4.17.10:
    resolution: {integrity: sha512-AAAA}
snapshots:
  wrapper@1.0.0(lodash@4.17.10):
    dependencies:
      lodash: 4.17.10
  lodash@4.17.10: {}
""")
    dotnet = repo / "dotnet"
    dotnet.mkdir()
    lock = dotnet / "packages.lock.json"
    packages = {"Parent": {"type": "Direct", "resolved": "1.0.0", "dependencies": {"Newtonsoft.Json": "12.0.1"}},
                "Newtonsoft.Json": {"type": "Transitive", "resolved": "12.0.1"},
                "Local": {"type": "Project"}}
    lock.write_text(json.dumps({"version": 1, "dependencies": {"net8.0": packages, "net9.0": packages}}, indent=2))
    (dotnet / "App.csproj").write_text(
        '<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="[12.0.1]" /></ItemGroup></Project>')
    (dotnet / "packages.config").write_text(
        '<packages><package id="Example" version="1.0.0" />'
        '<package id="System.Text.Json" version="6.0.0" developmentDependency="true" /></packages>')
    (dotnet / "Directory.Packages.props").write_text(
        '<Project><ItemGroup><PackageVersion Include="Newtonsoft.Json" Version="12.0.1" /></ItemGroup></Project>')
    (repo / "pubspec.yaml").write_text("name: demo\ndev_dependencies:\n  http: ^0.12.0\n")
    (repo / "pubspec.lock").write_text(manifests["pubspec.lock"].replace("direct main", "direct dev") +
        '  flutter:\n    dependency: "direct main"\n    description: flutter\n    source: sdk\n    version: "0.0.0"\n')
    (repo / "main.dart").write_text("void main() {}\n")
    (repo / "Gemfile").write_text("source 'https://rubygems.org'\ngem 'parent'\n")
    (repo / "Gemfile.lock").write_text(
        "GEM\n  remote: https://rubygems.org/\n  specs:\n    parent (1.0.0)\n      rack (~> 2.0)\n"
        "    rack (2.0.5)\n    rack (2.0.5-x86_64-linux)\n\nDEPENDENCIES\n  parent\n")
    pom = repo / "pom.xml"
    pom.write_text('''<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>example</groupId><artifactId>app</artifactId><version>1.0</version>
  <properties><log.version>2.14.1</log.version></properties>
  <dependencyManagement><dependencies>
    <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId>
      <version>${log.version}</version></dependency>
  </dependencies></dependencyManagement>
  <dependencies>
    <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId></dependency>
    <dependency><groupId>commons-collections</groupId><artifactId>commons-collections</artifactId>
      <version>3.2.1</version><scope>test</scope></dependency>
  </dependencies>
</project>''')
    php = repo / "php"
    php.mkdir()
    (php / "app.php").write_text("<?php\nuse Symfony\\Component\\HttpFoundation\\Request;\n")
    (php / "composer.json").write_text(json.dumps({
        "require": {"demo/client": "^1"}, "require-dev": {"phpunit/phpunit": "^7"}}))
    composer = php / "composer.lock"
    composer.write_text(json.dumps({
        "packages": [
            {"name": "demo/client", "version": "1.0.0", "license": "MIT or Apache-2.0",
             "require": {"php": "^7", "ext-json": "*", "symfony/http-foundation": "^4"}},
            {"name": "symfony/http-foundation", "version": "v4.4.0", "license": ["MIT"],
             "dist": {"type": "zip", "reference": "a" * 40}}],
        "packages-dev": [{"name": "phpunit/phpunit", "version": "7.5.0"}]}, indent=4))
    for folder in ("poetry", "virtual", "editable"):
        project = repo / folder
        project.mkdir()
        (project / "pyproject.toml").write_text('[project]\nname="app"\nversion="1.0"\ndependencies=["Requests>=2"]\n')
        if folder == "poetry":
            (project / "poetry.lock").write_text('''[[package]]
name = "requests"
version = "2.31.0"
[package.dependencies]
idna = ">=2.5,<4"
[[package]]
name = "idna"
version = "3.4"
[metadata]
lock-version = "2.1"
''')
        else:
            (project / "uv.lock").write_text(f'''version = 1
[[package]]
name = "app"
version = "1.0"
source = {{ {folder} = "." }}
dependencies = [{{ name = "requests" }}]
[[package]]
name = "requests"
version = "2.31.0"
source = {{ registry = "https://pypi.org/simple" }}
dependencies = [{{ name = "idna" }}]
[[package]]
name = "idna"
version = "3.4"
source = {{ registry = "https://pypi.org/simple" }}
''')
    (repo / "sub").mkdir()
    (repo / "sub/requirements.txt").write_text("# pins\nPyYAML==5.3\nrequests==2.21.0\n")
    (repo / "sub/go.mod").write_text("module example.org/empty\n\ngo 1.22\n")
    (repo / "LICENSE").write_text("Fixture\n")
    (repo / "build.sh").write_text("#!/bin/sh\nexit 1\n")
    (repo / "build.sh").chmod(0o755)
    legacy = repo / "legacy"
    legacy.mkdir()
    (legacy / "package-lock.json").write_text(json.dumps({"lockfileVersion": 1, "dependencies": {
        "parent": {"version": "1.0.0", "requires": {"lodash": "4.17.10"},
                   "dependencies": {"lodash": {"version": "4.17.10"}}},
        "lodash": {"version": "4.17.21"}}}, indent=2))
    (legacy / "go.mod").write_text("module example.org/legacy\nrequire (\n"
                                   "gopkg.in/yaml.v3 v3.0.1\n"
                                   "golang.org/x/crypto v0.25.0 // indirect; test\n"
                                   "example.org/dep v0.0.0-20240101010101-012345abcdef\n)\ngo 1.22\n")
    (repo / "sub/package-lock.json").write_text(json.dumps({"lockfileVersion": 2,
        "dependencies": {"parent": {"version": "1.0.0"}}, "packages": {
        "": {"dependencies": {"parent": "1.0.0", "lodash": "4.17.10"}, "devDependencies": {"shared": "1"}},
        "node_modules/parent": {"version": "1.0.0", "license": "(MIT OR GPL-2.0+)", "engines": {"node": ">=18"},
                                "optionalDependencies": {"@demo/child": "1.0.0"}},
        "node_modules/parent/node_modules/@demo/child": {
            "version": "1.0.0", "license": {"type": "GPL-3.0"}, "optional": True, "os": ["linux"],
            "dependencies": {"lodash": "4.17.9", "shared": "1"}, "peerDependencies": {"parent": "1", "extra": "2"},
            "peerDependenciesMeta": {"extra": {"optional": True}}},
        "node_modules/parent/node_modules/lodash": {"version": "4.17.9", "license": "Apache-2.0"},
        "node_modules/parent/node_modules/shared": {"version": "1.0.0", "license": [{"type": "MIT"}, {"type": "ISC"}]},
        "node_modules/shared": {"version": "1.0.0", "dev": True, "license": [{"type": "MIT"}, {"type": "ISC"}]},
        "node_modules/private": {"version": "1.0.0", "license": "UNLICENSED"},
        "node_modules/lodash": {"version": "4.17.10", "license": "Apache-2.0"}}}, indent=2))
    commit(repo)
    full_osv = root / "full-osv"
    full_osv.write_text('#!/bin/sh\nunset PAIKATA_OSV_OUTPUT\nexec osv-scanner "$@"\n')
    full_osv.chmod(0o700)
    for i, args in enumerate([("scan",), ("scan", "--ignore-unfixed"), ("sbom",)]):
        outputs = []
        for fallback in (False, True):
            out = root / f"pins-{i}-{fallback}"
            markers = root / (out.name + "-markers")
            markers.mkdir()
            env = {**os.environ, "PATH": f"{root}:{os.environ['PATH']}", "MARKERS": str(markers)}
            if fallback:
                env["TRIVY_BIN"] = str(probe)
                env["OSV_SCANNER_BIN"] = str(full_osv)
            subprocess.run(["paikata", *args, repo, "--offline", "--out", out], env=env, check=True, timeout=90)
            assert (markers / "fs").exists() == fallback, (i, fallback)
            assert (markers / "convert").exists() == fallback, (i, fallback)
            report = json.loads((out / "findings.json").read_bytes())
            assert not report["failed_scopes"]
            if args[0] == "scan":
                assert {r["rule_id"] for r in report["findings"] if r["scope"].startswith("license:")} == {
                    "license/MIT", "license/ISC", "license/Apache-2.0", "license/GPL-3.0-only",
                    "license/(MIT OR GPL-2.0+)", "license/UNLICENSED", "license/Business Source License 1.1"}
                nuget = {f["file"]: f for f in report["findings"]
                         if f.get("file", "").startswith("dotnet/") and f["scope"].startswith("deps:")}
                assert nuget["dotnet/packages.lock.json"]["dependency"] == {
                    "kind": "transitive", "path": ["Parent@1.0.0", "Newtonsoft.Json@12.0.1"]}
                assert nuget["dotnet/App.csproj"]["dependency"] == {"kind": "unknown", "declared": True}
                assert nuget["dotnet/Directory.Packages.props"]["dependency"] == {"kind": "unknown"}
                assert nuget["dotnet/packages.config"]["package"] == "system.text.json"
                assert nuget["dotnet/packages.config"]["dependency"] == {"kind": "unknown"}
                pub = [f for f in report["findings"] if f.get("file") == "pubspec.lock" and f.get("package") == "http"]
                assert pub and all(f["dependency"]["kind"] == "direct" for f in pub)
                gems = [f for f in report["findings"] if f.get("file") == "Gemfile.lock" and f.get("package") == "rack"]
                assert gems and all(f["dependency"] == {
                    "kind": "transitive", "path": ["parent@1.0.0", "rack@2.0.5"]} for f in gems)
                maven = [f for f in report["findings"] if f.get("file") == "pom.xml" and f["scope"].startswith("deps:")]
                assert {f["package"] for f in maven} == {"org.apache.logging.log4j:log4j-core",
                                                         "commons-collections:commons-collections"}
                assert all(f["dependency"]["kind"] == "direct" for f in maven if f["package"].endswith(":log4j-core"))
                assert all(f["dependency"] == {"kind": "unknown"} for f in maven
                           if f["package"].startswith("commons-collections:"))
                for folder, kind in [("classic", "transitive"), ("berry", "transitive"), ("pnpm", "direct")]:
                    assert {r["dependency"]["kind"] for r in report["findings"]
                            if r.get("file", "").startswith(folder + "/") and r.get("package") == "lodash"
                            and r["scope"].startswith("deps:")} == {kind}
                assert {(r["package"], r["installed_version"], r["dependency"]["kind"]) for r in report["findings"]
                        if r.get("file") == "php/composer.lock" and r["scope"].startswith("deps:")} == {
                            ("symfony/http-foundation", "v4.4.0", "transitive"), ("phpunit/phpunit", "7.5.0", "direct")}
                for file in ("poetry/poetry.lock", "virtual/uv.lock", "editable/uv.lock"):
                    assert {(r["package"], r["dependency"]["kind"]) for r in report["findings"]
                            if r.get("file") == file and r["scope"].startswith("deps:")} == {
                                ("requests", "direct"), ("idna", "transitive")}
                paths = {(r["installed_version"], r["dependency"]["kind"], tuple(r["dependency"]["path"]))
                         for r in report["findings"] if r.get("file") == "sub/package-lock.json"
                         and r.get("package") == "lodash" and r["scope"].startswith("deps:")}
                assert paths == {("4.17.10", "direct", ("lodash@4.17.10",)),
                                 ("4.17.9", "transitive", ("parent@1.0.0", "@demo/child@1.0.0", "lodash@4.17.9"))}
                berry4 = {(r["package"], r["dependency"]["kind"]) for r in report["findings"]
                          if r.get("file") == "berry4/yarn.lock" and r["scope"].startswith("deps:")}
                # The dev dependency `lodash` is also reached from production, so it stays, as transitive.
                assert berry4 == {("lodash", "transitive"), ("minimist", "unknown")}, berry4
            bom = normalized_inventory(out, fallback)
            omitted = "manifest:berry4/yarn.lock:pkg:npm/lodash@4.17.10"
            children = {ref for row in bom["dependencies"] for ref in row["dependsOn"]}
            assert children - {row["ref"] for row in bom["dependencies"]} == {omitted}
            outputs.append((bom, (out / "findings.json").read_bytes(), (out / "findings.sarif").read_bytes()))
        assert outputs[0] == outputs[1], f"native {args} differs from Trivy"
    installed = repo / "node_modules"
    installed.mkdir()
    (installed / "README").write_text("external extraction\n")
    markers = root / "pins-external-markers"
    markers.mkdir()
    out = root / "pins-external"
    subprocess.run(["paikata", "sbom", repo, "--offline", "--out", out], check=True, timeout=90,
                   env={**os.environ, "PATH": f"{root}:{os.environ['PATH']}", "MARKERS": str(markers)})
    assert (markers / "fs").exists() and not (markers / "convert").exists()
    assert normalized_inventory(out, False) == normalized_inventory(root / "pins-2-True", True)
    shutil.rmtree(installed)
    rechecks = []
    for generated_by_trivy in (False, True):
        source = root / f"pins-0-{generated_by_trivy}" / "sbom.cdx.json"
        for mode in ("native", "forced"):
            out = root / f"pins-recheck-{generated_by_trivy}-{mode}"
            markers = root / (out.name + "-markers")
            markers.mkdir()
            env = {**os.environ, "PATH": f"{root}:{os.environ['PATH']}", "MARKERS": str(markers)}
            if mode == "forced":
                env["TRIVY_BIN"] = str(probe)
                env["OSV_SCANNER_BIN"] = str(full_osv)
            else:
                env["PAIKATA_TRIVY_BIN"] = "/bin/false"
            subprocess.run(["paikata", "sbom", source, "--target", "pins", "--offline", "--out", out],
                           check=True, timeout=90, env=env)
            assert (markers / "recheck").exists() == (mode != "native")
            report = json.loads((out / "findings.json").read_bytes())
            assert not report["failed_scopes"] and report["findings"]
            assert any(row["rule_id"] == "license/MIT OR GPL-2.0-or-later" for row in report["findings"])
            assert any(row["rule_id"] == "license/Business-Source-License-1.1" for row in report["findings"])
            assert any(row.get("file") == "berry4/yarn.lock" and row.get("package") == "lodash"
                       and row["dependency"].get("path") == ["wrapper@1.0.0", "lodash@4.17.10"]
                       for row in report["findings"])
            assert all("reachability" not in row for row in report["findings"])
            rechecks.append([(out / name).read_bytes() for name in ("findings.json", "findings.sarif")])
    assert all(r == rechecks[0] for r in rechecks), "rechecking native and Trivy inventories differed"

    (repo / "buildscript-gradle.lockfile").write_text(manifests["gradle.lockfile"])
    (repo / "sub/requirements.txt").write_bytes(b"# pins\r\nPyYAML == 5.3\r\nrequests==2.21.0\r\n")
    test_lock = repo / "sub/gradle.lockfile"
    test_lock.write_text(manifests["gradle.lockfile"].replace("compileClasspath", "testRuntimeClasspath"))
    lock = repo / "package-lock.json"
    data = json.loads(lock.read_bytes())
    lodash = data["packages"]["node_modules/lodash"]
    lodash["resolved"] = "https://registry.npmjs.org/lodash/-/lodash-4.17.10.tgz"
    lock.write_text(json.dumps(data))
    commit(repo)
    extractor = root / "osv-scanner"
    extractor.write_text("""#!/bin/sh
case " $* " in *" --recursive "*) touch "$MARKERS/extract";; esac
exec /usr/local/bin/osv-scanner "$@"
""")
    extractor.chmod(0o700)
    for mode in ("scan", "sbom"):
        outputs = []
        for forced in (False, True):
            out = root / f"locked-{mode}-{forced}"
            markers = root / (out.name + "-markers")
            markers.mkdir()
            env = {**os.environ, "PATH": f"{root}:{os.environ['PATH']}", "MARKERS": str(markers)}
            if forced:
                env["OSV_SCANNER_BIN"] = str(full_osv)
            subprocess.run(["paikata", mode, repo, "--offline", "--out", out], env=env, check=True, timeout=90)
            assert (markers / "extract").exists() == forced
            assert not (markers / "fs").exists()
            report = json.loads((out / "findings.json").read_bytes())
            assert not report["failed_scopes"]
            if mode == "scan":
                files = {f.get("file") for f in report["findings"] if f["scope"].startswith("deps:")}
                assert {"go.mod", "legacy/go.mod", "package-lock.json", "sub/package-lock.json",
                        "legacy/package-lock.json", "requirements.txt", "sub/requirements.txt",
                        "gradle.lockfile", "sub/gradle.lockfile", "buildscript-gradle.lockfile",
                        "classic/yarn.lock", "berry/yarn.lock",
                        "berry4/yarn.lock", "pnpm/pnpm-lock.yaml", "poetry/poetry.lock", "virtual/uv.lock", "editable/uv.lock",
                        "php/composer.lock", "pom.xml", "Gemfile.lock", "pubspec.lock"} <= files
            outputs.append((normalized_inventory(out, False), (out / "findings.json").read_bytes(),
                            (out / "findings.sarif").read_bytes()))
        assert outputs[0] == outputs[1], mode

    lodash["resolved"] = "git+https://example.invalid/repo.git#" + "a" * 40
    lock.write_text(json.dumps(data))
    out = root / "git-lock"
    markers = root / "git-markers"
    markers.mkdir()
    subprocess.run(["paikata", "scan", repo, "--offline", "--out", out], check=True, timeout=90,
                   env={**os.environ, "PATH": f"{root}:{os.environ['PATH']}", "MARKERS": str(markers)})
    assert not (markers / "extract").exists() and not (markers / "fs").exists()
    report = json.loads((out / "findings.json").read_bytes())
    assert {"deps:pins", "malware:pins"} <= set(report["failed_scopes"])
    assert any(f.get("file") == "go.mod" for f in report["findings"])

    del lodash["resolved"]
    lock.write_text(json.dumps(data))
    for path, body in [(test_lock, "org.Example:MyLib:1.0=test\n"),
                       (repo / "requirements.txt", "my__pkg==1.0\n")]:
        previous = path.read_bytes()
        path.write_text(body)
        subprocess.run(["paikata", "sbom", repo, "--offline", "--out", root / (path.name + "-fallback")],
                       check=True, timeout=90,
                       env={**os.environ, "PATH": f"{root}:{os.environ['PATH']}", "MARKERS": str(markers)})
        assert not (markers / "extract").exists() and not (markers / "fs").exists()
        path.write_bytes(previous)

    for name in ("Gemfile.lock", "pubspec.lock"):
        manifest = repo / name
        previous = manifest.read_bytes()
        manifest.write_text("invalid lockfile\n")
        out = root / ("broken-" + name)
        subprocess.run(["paikata", "scan", repo, "--offline", "--out", out], check=True, timeout=90,
                       env={**os.environ, "PATH": f"{root}:{os.environ['PATH']}", "MARKERS": str(markers)})
        assert not (markers / "extract").exists() and (markers / "fs").exists()
        report = json.loads((out / "findings.json").read_bytes())
        assert {"deps:pins", "malware:pins"} <= set(report["failed_scopes"])
        assert any(f.get("file") == "go.mod" for f in report["findings"])
        manifest.write_bytes(previous)
        (markers / "fs").unlink()
    poetry = repo / "poetry/poetry.lock"
    previous = poetry.read_text()
    poetry.write_text(previous.replace('name = "requests"', 'name = "requests"\noptional ='))
    out = root / "invalid-poetry"
    subprocess.run(["paikata", "scan", repo, "--offline", "--out", out], check=True, timeout=90,
                   env={**os.environ, "PATH": f"{root}:{os.environ['PATH']}", "MARKERS": str(markers)})
    assert not (markers / "extract").exists() and (markers / "fs").exists()
    report = json.loads((out / "findings.json").read_bytes())
    assert {"deps:pins", "malware:pins"} <= set(report["failed_scopes"])
    assert any(f.get("file") == "virtual/uv.lock" for f in report["findings"])
    poetry.write_text(previous)
    (markers / "fs").unlink()
    project = dotnet / "App.csproj"
    previous = project.read_text()
    project.write_text(previous.replace("Newtonsoft.Json", "Other").replace("[12.0.1]", "$(Version)"))
    out = root / "unresolved-project"
    subprocess.run(["paikata", "scan", repo, "--offline", "--out", out], check=True, timeout=90,
                   env={**os.environ, "PATH": f"{root}:{os.environ['PATH']}", "MARKERS": str(markers)})
    assert not (markers / "extract").exists() and not (markers / "fs").exists()
    report = json.loads((out / "findings.json").read_bytes())
    assert {"deps:pins", "malware:pins"} <= set(report["failed_scopes"])
    assert any(f.get("file") == "dotnet/packages.lock.json" for f in report["findings"])
    project.write_text(previous)
    previous = pom.read_text()
    pom.write_text(previous.replace("<version>${log.version}</version>", ""))
    out = root / "unresolved-pom"
    subprocess.run(["paikata", "scan", repo, "--offline", "--out", out], check=True, timeout=90,
                   env={**os.environ, "PATH": f"{root}:{os.environ['PATH']}", "MARKERS": str(markers)})
    assert not (markers / "extract").exists() and not (markers / "fs").exists()
    report = json.loads((out / "findings.json").read_bytes())
    assert {"deps:pins", "malware:pins"} <= set(report["failed_scopes"])
    assert any(f.get("file") == "gradle.lockfile" for f in report["findings"])
    pom.write_text(previous)
    previous = composer.read_text()
    composer.write_text(previous.replace('"' + 'a' * 40 + '"', '42'))
    out = root / "invalid-composer"
    subprocess.run(["paikata", "scan", repo, "--offline", "--out", out], check=True, timeout=90,
                   env={**os.environ, "PATH": f"{root}:{os.environ['PATH']}", "MARKERS": str(markers)})
    assert not (markers / "extract").exists() and (markers / "fs").exists()
    report = json.loads((out / "findings.json").read_bytes())
    assert {"deps:pins", "malware:pins"} <= set(report["failed_scopes"])
    assert any(f.get("file") == "php/composer.lock" for f in report["findings"])
    composer.write_text(previous)
    (markers / "fs").unlink()
    extractor.unlink()

    lodash["license"] = "Licença própria"
    lock.write_text(json.dumps(data))
    out = root / "license-fallback"
    subprocess.run(["paikata", "scan", repo, "--offline", "--out", out], check=True, timeout=90,
                   env={**os.environ, "PATH": f"{root}:{os.environ['PATH']}", "MARKERS": str(markers)})
    assert (markers / "fs").exists()
    report = json.loads((out / "findings.json").read_bytes())
    assert not report["failed_scopes"]
    assert any(f["rule_id"] == "license/" + lodash["license"] for f in report["findings"])


def check_native_cargo(root):
    repo = root / "workspace"
    subprocess.run([GIT, "init", "-q", "--template=", repo], check=True)
    (repo / "member").mkdir()
    (repo / "member/Cargo.toml").write_text(
        '[package]\nname = "local"\nversion = "1.0.0"\n[dev-dependencies]\nremove_dir_all = "0.5"\n')
    (repo / "Cargo.toml").write_text(
        '[package]\nname = "Demo"\nversion = "1.0.0"\n[workspace]\nmembers = ["member"]\n'
        '[dependencies]\ncrossbeam-channel = {version = "0.5", features = ["std"]}\n')
    source = 'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
    lock = ('version = 4\n\n[[package]]\nname = "Demo"\nversion = "1.0.0"\ndependencies = ["crossbeam-channel"]\n'
            '\n[[package]]\nname = "local"\nversion = "1.0.0"\ndependencies = ["remove_dir_all"]\n'
            '\n[[package]]\nname = "crossbeam-channel"\nversion = "0.5.12"\n' + source +
            'dependencies = ["shared 1.0.0", "indirect"]\n\n[[package]]\nname = "shared"\nversion = "1.0.0"\n' + source +
            '\n[[package]]\nname = "indirect"\nversion = "1.0.0"\n' + source +
            '\n[[package]]\nname = "shared"\nversion = "2.0.0"\n' + source +
            '\n[[package]]\nname = "remove_dir_all"\nversion = "0.5.3"\n' + source + 'dependencies = ["shared 2.0.0"]\n')
    (repo / "Cargo.lock").write_text(lock)
    commit(repo)
    guards = root / "guards"
    guards.mkdir()
    for name in ("trivy", "osv-scanner"):
        tool = guards / name
        tool.write_text('#!/bin/sh\ntouch "$MARKER"\nexit 2\n')
        tool.chmod(0o700)
    marker = guards / "called"
    for mode in ("scan", "sbom", "recheck"):
        outputs = []
        for forced in (False, True):
            out = root / f"workspace-{mode}-{forced}"
            env = {**os.environ, "MARKER": str(marker), "PATH": f"{guards}:{os.environ['PATH']}"}
            if forced:
                env.update(TRIVY_BIN="/usr/local/bin/trivy", OSV_SCANNER_BIN="/usr/local/bin/osv-scanner")
            path = root / "workspace-scan-True/sbom.cdx.json" if mode == "recheck" else repo
            subprocess.run(["paikata", "scan" if mode == "scan" else "sbom", path, "--target", "workspace",
                            "--offline", "--out", out], env=env, check=True, timeout=90)
            report = json.loads((out / "findings.json").read_bytes())
            assert not report["failed_scopes"] and not marker.exists(), (mode, forced)
            if mode != "sbom":
                found = {(r.get("package"), r.get("dependency", {}).get("kind")) for r in report["findings"]}
                assert {("crossbeam-channel", "direct"), ("remove_dir_all", "unknown")} <= found
            bom = None if mode == "recheck" else normalized_inventory(out, forced)
            outputs.append((bom, (out / "findings.json").read_bytes(), (out / "findings.sarif").read_bytes()))
        assert outputs[0] == outputs[1], mode
    bom = json.loads((root / "workspace-scan-False/sbom.cdx.json").read_bytes())
    bom["metadata"]["properties"][0]["value"] = bom["metadata"]["properties"][0]["value"].replace(
        "Cargo.lock", "other/Cargo.lock")
    path = root / "changed.cdx.json"
    path.write_text(json.dumps(bom, indent=2, sort_keys=True))
    # Trivy ignores OSV's properties, so naming another lock changes only where OSV reports a crate.
    outputs = []
    for forced in (False, True):
        out = root / f"changed-{forced}"
        env = {**os.environ, "MARKER": str(marker), "PATH": f"{guards}:{os.environ['PATH']}"}
        if forced:
            env.update(TRIVY_BIN="/usr/local/bin/trivy", OSV_SCANNER_BIN="/usr/local/bin/osv-scanner")
        subprocess.run(["paikata", "sbom", path, "--target", "workspace", "--offline", "--out", out],
                       env=env, check=True, timeout=90)
        outputs.append([(out / name).read_bytes() for name in ("findings.json", "findings.sarif")])
    assert outputs[0] == outputs[1] and not marker.exists()


def check_native_locks(root):
    registry = 'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
    files = {
        "rust/Cargo.toml": '[workspace]\nmembers = ["crates/*"]\n[workspace.package]\nversion = "1.0.0"\n'
                           '[workspace.dependencies]\nchannel = { package = "crossbeam-channel", version = "0.5" }\n',
        "rust/crates/app/Cargo.toml": '[package]\nname = "app"\nversion.workspace = true\n'
                                      '[dependencies]\nchannel.workspace = true\nlib = { path = "../lib" }\n'
                                      '[dev-dependencies]\nremove_dir_all = "0.5"\n',
        "rust/crates/lib/Cargo.toml": '[package]\nname = "lib"\nversion = "1.0.0"\n'
                                      "[target.'cfg(unix)'.dependencies]\ntoml_writer = \"1\"\n",
        "rust/Cargo.lock": 'version = 4\n\n[[package]]\nname = "app"\nversion = "1.0.0"\n'
                           'dependencies = ["crossbeam-channel", "lib", "remove_dir_all"]\n'
                           '\n[[package]]\nname = "crossbeam-channel"\nversion = "0.5.12"\n' + registry +
                           '\n[[package]]\nname = "lib"\nversion = "1.0.0"\ndependencies = ["toml_writer"]\n'
                           '\n[[package]]\nname = "remove_dir_all"\nversion = "0.5.3"\n' + registry +
                           '\n[[package]]\nname = "toml_writer"\nversion = "1.1.2+spec-1.1.0"\n' + registry,
        "swift/Package.resolved": json.dumps({"originHash": "a", "pins": [{
            "identity": "sparkle", "kind": "remoteSourceControl",
            "location": "https://github.com/sparkle-project/Sparkle",
            "state": {"revision": "0" * 40, "version": "2.6.4"}}], "version": 3}, indent=2),
        "elixir/mix.lock": '%{\n  "phoenix": {:hex, :phoenix, "1.8.4", "' + "a" * 64 + '", [:mix], [], "hexpm", "'
                           + "b" * 64 + '"},\n  "icons": {:git, "https://github.com/example/icons.git", "'
                           + "0" * 40 + '", [tag: "v1"]},\n}\n',
        "dart/pubspec.lock": 'packages:\n  fork:\n    dependency: "direct main"\n    description:\n      path: "."\n'
                             '      ref: main\n      resolved-ref: "' + "1" * 40 + '"\n'
                             '      url: "https://github.com/example/fork.git"\n    source: git\n'
                             '    version: "1.0.0-beta.3"\n',
        "android/gradle/libs.versions.toml": '[versions]\nlog4j = "2.14.1"\nguava = "29.0-jre"\n[libraries]\n'
                                             'log4j = { module = "org.apache.logging.log4j:log4j-core", '
                                             'version.ref = "log4j" }\n'
                                             'guava = { module = "com.google.guava:guava", version.ref = "guava" }\n',
        "dotnet/App.csproj": '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup>'
                             '<PackageReference Include="SixLabors.ImageSharp" Version="3.1.3-beta1" />'
                             '</ItemGroup></Project>\n',
        "dotnet/packages.config": '<packages><package id="Serilog" version="2.12.0" /></packages>\n',
        "go/go.mod": "module example.org/app\n\ngo 1.22\n\nrequire github.com/docker/docker v20.10.0+incompatible\n",
        "python/requirements-dev.txt": "jinja2==2.4.1\n",
        "python/requirements.txt": "urllib3==1.26.0.post1\n",
    }
    compare_locks(root / "locks", files, {
        "crossbeam-channel", "github.com/sparkle-project/Sparkle", "phoenix", "jinja2", "urllib3", "sixlabors.imagesharp",
        "org.apache.logging.log4j:log4j-core", "com.google.guava:guava", "github.com/docker/docker"})
    compare_locks(root / "forms", {
        "tools/go.mod": "// Tools.\nmodule tools\n\ngo 1.23\n\ntoolchain go1.23.2\n\ntool golang.org/x/text/cmd/gotext\n\n"
                        "require (\n\tgolang.org/x/text v0.21.0\n\texample.org/fork v1.0.0\n\texample.org/local v1.0.0\n)\n\n"
                        "replace example.org/fork => golang.org/x/net v0.1.0\n\nreplace example.org/local => ../local\n",
        # Before Go 1.17, only go.sum lists every indirect module.
        "legacy/go.mod": "module legacy\n\ngo 1.16\n\nrequire golang.org/x/text v0.21.0\n",
        "legacy/go.sum": "golang.org/x/crypto v0.1.0 h1:" + "A" * 43 + "=\ngolang.org/x/crypto v0.2.0/go.mod h1:" + "A" * 43 + "=\n",
        "ruby/Gemfile.lock": "GIT\n  remote: https://github.com/example/own.git\n  revision: " + "0" * 40 + "\n  specs:\n"
                             "    own (0.1.0)\n      rack (>= 2)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.0.5)\n\n"
                             "PLATFORMS\n  ruby\n\nDEPENDENCIES\n  own!\n\nBUNDLED WITH\n  4.0.12\n",
        "npm/package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {
            "": {"name": "root", "workspaces": ["packages/*"]},
            "node_modules/minimist": {"version": "1.2.0"},
            "node_modules/tool": {"resolved": "tool", "link": True},
            "node_modules/web": {"resolved": "packages/web", "link": True},
            "packages/web": {"version": "1.0.0", "dependencies": {"minimist": "1", "tool": "*"}},
            "tool": {"version": "0.1.0", "license": "MIT"}}}, indent=2),
        # Neither tool reads these for packages.
        "web/vendor/site.scss": "a { color: red }\n",
        "web/node_modules/demo/index.d.ts": "export {}\n",
    }, {"golang.org/x/net", "golang.org/x/crypto", "rack", "minimist"})

    def dependency(name, version="", scope=""):
        group, artifact = name.split(":")
        return (f"<dependency>\n<groupId>{group}</groupId><artifactId>{artifact}</artifactId>"
                + (f"<version>{version}</version>" if version else "") + (f"<scope>{scope}</scope>" if scope else "") + "</dependency>\n")

    def module(name, body, path=""):
        return (f"<project>\n<parent><groupId>app</groupId><artifactId>root</artifactId><version>1.0</version>{path}</parent>\n"
                f"<artifactId>{name}</artifactId>\n<dependencies>\n{body}</dependencies></project>\n")

    compare_locks(root / "maven", {
        "pom.xml": "<project>\n<groupId>app</groupId><artifactId>root</artifactId><version>1.0</version><packaging>pom</packaging>\n"
                   "<licenses><license><name>MIT</name></license></licenses>\n"
                   "<modules><module>core</module><module>tools/web</module><module>missing</module></modules>\n"
                   "<properties><log4j.version>2.14.1</log4j.version><log>${log4j.version}</log></properties>\n"
                   "<dependencyManagement><dependencies>\n" + dependency("org.apache.logging.log4j:log4j-core", "${log}")
                   + "</dependencies></dependencyManagement>\n<dependencies>\n" + dependency("com.google.guava:guava", "20.0")
                   + "</dependencies>\n<build><plugins/></build></project>\n",
        "core/pom.xml": module("core", dependency("org.apache.logging.log4j:log4j-core")),
        "tools/web/pom.xml": module("web", dependency("${project.groupId}:core", "${project.version}")
                                    + dependency("com.google.guava:guava", "19.0") + dependency("junit:junit", "4.12", "test"),
                                    "<relativePath>../../pom.xml</relativePath>"),
        # Trivy marks the Maven Invoker plugin's test projects as development packages, which Paikata includes.
        "core/src/it/demo/pom.xml": "<project><groupId>it</groupId><artifactId>demo</artifactId><version>1</version><dependencies>"
                                    + dependency("commons-collections:commons-collections", "3.2.1") + "</dependencies></project>",
    }, {"org.apache.logging.log4j:log4j-core", "com.google.guava:guava", "commons-collections:commons-collections"})


def compare_locks(root, files, expected):
    repo = root / "repo"
    subprocess.run([GIT, "init", "-q", "--template=", repo], check=True)
    for name, body in files.items():
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(body)
    (repo / "latest").symlink_to("missing/requirements.txt")
    (repo / "table.bin.gz").write_bytes(b"\x1f\x8bnot a chart")
    commit(repo)
    guard = root / "guard"
    guard.mkdir()
    (guard / "trivy").write_text('#!/bin/sh\ntouch "$MARKER"\nexit 2\n')
    (guard / "trivy").chmod(0o700)
    marker = guard / "called"
    for mode in ("scan", "sbom", "recheck"):
        outputs = []
        for forced in (False, True):
            out = root / f"locks-{mode}-{forced}"
            env = {**os.environ, "MARKER": str(marker), "PATH": f"{guard}:{os.environ['PATH']}"}
            if forced:
                env["TRIVY_BIN"] = "/usr/local/bin/trivy"
            path = root / f"locks-scan-{forced}/sbom.cdx.json" if mode == "recheck" else repo
            subprocess.run(["paikata", "scan" if mode == "scan" else "sbom", path, "--target", "locks",
                            "--offline", "--out", out], env=env, check=True, timeout=90)
            report = json.loads((out / "findings.json").read_bytes())
            assert not report["failed_scopes"] and not marker.exists(), (mode, forced)
            if mode != "sbom":
                # OSV-Scanner reports these too, which would hide a missing native match.
                matched = {f["package"] for f in report["findings"]
                           for source in f.get("sources") or [f] if source["tool"] == "trivy"}
                assert expected <= matched, matched
            bom = None if mode == "recheck" else normalized_inventory(
                out, forced, ("pkg:cargo/", "pkg:pypi/", "pkg:maven/", "pkg:nuget/"))
            outputs.append((bom, report))
        assert outputs[0] == outputs[1], mode


def check_cargo_supplements(root):
    repo = root / "cargo"
    subprocess.run([GIT, "init", "-q", "--template=", repo], check=True)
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
    subprocess.run([GIT, "init", "-q", "--template=", repo], check=True)
    for name, body in manifests.items():
        dest = repo / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(body)
    if sys.argv[1:] == ["--warm"]:
        # An online scan downloads every archive it needs without OSV-Scanner.
        calls = root / "osv-calls"
        probe = root / "osv-scanner"
        probe.write_text('#!/bin/sh\necho "$@" >> "$CALLS"\nexit 2\n')
        probe.chmod(0o700)
        subprocess.run(["paikata", "scan", repo, "--target", "warm", "--out", root / "warm"], check=True,
                       env={**os.environ, "PATH": f"{root}:{os.environ['PATH']}", "CALLS": str(calls)}, timeout=900)
        failed = json.loads((root / "warm/findings.json").read_bytes())["failed_scopes"]
        assert not calls.exists() and not {"deps:warm", "malware:warm"} & set(failed), failed
        sys.exit()
    check_boundaries(root)
    check_osv_upgrades(root)
    check_cargo_supplements(root)
    probe = root / "trivy"
    probe.write_text('''#!/bin/sh
set -eu
if [ "$1" = fs ] || [ "$1" = convert ]; then touch "$MARKERS/$1"; fi
if [ "$1" = sbom ]; then
    case " $* " in *" --list-all-pkgs=false "*)
        prev=
        for arg in "$@"; do
            if [ "$prev" = --scanners ]; then echo "$arg" > "$MARKERS/recheck"; break; fi
            prev=$arg
        done ;;
    esac
    case " $* " in *" --list-all-pkgs=true "*)
        for last do :; done
        for name in npm/lodash pypi/requests golang/github.com/golang-jwt/jwt/v4 maven/org.apache.logging.log4j/log4j-core; do
            if grep -Fq "pkg:$name@" "$last"; then touch "$MARKERS/${name%%/*}"; fi
        done ;;
    esac
fi
exec /usr/local/bin/trivy "$@"
''')
    probe.chmod(0o700)
    check_trivy_conversion(root, probe)
    check_empty_graph(root, probe, "plain")
    check_empty_graph(root, probe, "root-only")
    check_native_source(root, probe)
    check_uppercase_npm(root)
    check_npm_copies(root)
    check_unpinned_requirement(root)
    with tempfile.TemporaryDirectory() as extra_root:
        check_unpinned_requirement(Path(extra_root), extras=True)
    check_package_budget(root)
    check_recheck_gaps(root)
    check_saved_gem_prereleases(root, probe)
    check_non_ascii_license(root)
    check_native_cargo(root)
    check_native_locks(root)
    for mode in ("external", "fallback"):
        markers = root / (mode + "-markers")
        markers.mkdir()
        env = {"PATH": f"{root}:{os.environ['PATH']}", "MARKERS": str(markers)}
        if mode == "fallback":
            env["TRIVY_BIN"] = str(probe)
        run("sbom", path, root / mode, **env)
        seen = {p.name for p in markers.iterdir()}
        assert seen == ({"recheck"} if mode == "external" else {"recheck", "npm", "pypi", "golang", "maven"}), seen
    for name in ("findings.json", "findings.sarif"):
        assert (root / "external" / name).read_bytes() == (root / "fallback" / name).read_bytes()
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
    subprocess.run([GIT, "init", "-q", "--template=", debian], check=True)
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
