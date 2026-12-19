"""Offline package-manager controls. Never run a fixture's package manager or project code."""

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

GIT = "/test-python/bin/git" if Path("/test-python/bin/git").is_file() else "git"


manifests = {
    'yarn/yarn.lock': '''# yarn lockfile v1

lodash@4.17.10:
  version "4.17.10"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.10.tgz"
''',
    'pnpm/pnpm-lock.yaml': """lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      lodash:
        specifier: 4.17.10
        version: 4.17.10
packages:
  lodash@4.17.10:
    resolution: {integrity: sha512-AAAA}
snapshots:
  lodash@4.17.10: {}
""",
    'bun/bun.lock': '{"lockfileVersion":1,"workspaces":{"":{"dependencies":{"lodash":"4.17.10"}}},"packages":{"lodash":["lodash@4.17.10","",{},"sha512-AAAA"]}}',
    'nuget/obj/project.assets.json': '{"version":3,"libraries":{"Newtonsoft.Json/12.0.1":{"type":"package"}},"targets":{"net6.0":{"Newtonsoft.Json/12.0.1":{"type":"package"}}}}',
    'paket/paket.lock': 'NUGET\n  remote: https://api.nuget.org/v3/index.json\n    Newtonsoft.Json (12.0.1)\n',
    'gradle/gradle/libs.versions.toml': '[versions]\nlog4j="2.14.1"\n[libraries]\nlogging={module="org.apache.logging.log4j:log4j-core",version.ref="log4j"}\n',
    'go/vendor/modules.txt': '# github.com/golang-jwt/jwt/v4 v4.0.0\n## explicit; go 1.17\ngithub.com/golang-jwt/jwt/v4\n',
    'php/vendor/composer/installed.json': '{"packages":[{"name":"symfony/http-foundation","version":"4.4.0","version_normalized":"4.4.0.0"}]}',
    'groovy/build.gradle': "dependencies {\n    api 'org.apache.logging.log4j:log4j-core:2.14.1'\n}\n",
    'kotlin/build.gradle.kts': 'dependencies {\n    implementation("org.apache.logging.log4j:log4j-core:2.14.1")\n}\n',
    'poetry-pin/pyproject.toml': '[tool.poetry.dependencies]\npython="^3.11"\nrequests="2.21.0"\n',
    'python2/Pipfile': '[packages]\nrequests="==2.21.0"\n',
    'ruby/Gemfile': "source 'https://rubygems.org'\ngem 'rack', '2.0.5'\n",
    'rust/Cargo.toml': '[package]\nname="app"\nversion="0.1.0"\n[dependencies]\nnostr="=0.44.6"\n',
    'php2/composer.json': '{"require":{"symfony/http-foundation":"4.4.0"}}',
    'java/pom.xml': '<project><modelVersion>4.0.0</modelVersion><groupId>app</groupId><artifactId>app</artifactId><version>1.0</version><dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency></dependencies></project>',
    'deno/deno.lock': '{"version":"4","npm":{"lodash@4.17.10":{"integrity":"sha512-AAAA"}}}',
    'pnptest/.pnp.data.json': '{"packageRegistryData":[["lodash",[["npm:4.17.10",{"packageLocation":"./lodash/"}]]]]}',
    'peers/package.json': '{"peerDependencies":{"lodash":"4.17.10"}}',
    'deno-pin/deno.json': '{"imports":{"utils":"npm:lodash@4.17.10"}}',
    'build/pyproject.toml': '[build-system]\nrequires=["requests==2.21.0"]\n',
    'node/package.json': '{"dependencies":{"lodash":"4.17.10"}}',
    'pypin/pyproject.toml': '[project]\ndependencies=["requests==2.21.0"]\n',
    'dotnet/packages.lock.json': '{"version":1,"dependencies":{"net6.0":{"Newtonsoft.Json":{"type":"Direct","requested":"[12.0.1, )","resolved":"12.0.1"}}}}',
    'npm/npm-shrinkwrap.json': '{"name":"fixture","lockfileVersion":3,"packages":{"":{"dependencies":{"lodash":"4.17.10"}},"node_modules/lodash":{"version":"4.17.10"}}}',
    'yarn2/yarn.lock': '''__metadata:
  version: 8

"lodash@npm:4.17.10":
  version: 4.17.10
  resolution: "lodash@npm:4.17.10"
  languageName: node
  linkType: hard
''',
    'pipenv/Pipfile.lock': '{"_meta":{"pipfile-spec":6},"default":{"requests":{"version":"==2.21.0"}},"develop":{}}',
    'pylock/pylock.toml': 'lock-version = "1.0"\ncreated-by = "demo"\n[[packages]]\nname = "requests"\nversion = "2.21.0"\n',
    'uv/uv.lock': 'version = 1\nrevision = 1\n[[package]]\nname = "requests"\nversion = "2.21.0"\nsource = { registry = "https://pypi.org/simple" }\n',
    'poetry/poetry.lock': '[[package]]\nname = "requests"\nversion = "2.21.0"\n[metadata]\nlock-version="2.0"\n',
    'pdm/pdm.lock': '[metadata]\nlock_version = "4.5.0"\n[[package]]\nname = "requests"\nversion = "2.21.0"\n',
    'gradle2/gradle.lockfile': 'org.apache.logging.log4j:log4j-core:2.14.1=compileClasspath\n',
    'cs/Project.csproj': '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="12.0.1"/></ItemGroup></Project>',
    'central/Directory.Packages.props': '<Project><PropertyGroup><ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally></PropertyGroup><ItemGroup><PackageVersion Include="Newtonsoft.Json" Version="12.0.1"/></ItemGroup></Project>',
    'js/missing/package.json': '{"dependencies":{"left":"npm:lodash@4.17.10","@types/node":"18.0.0"}}',
    'r/renv.lock': '{"R":{"Version":"4.3.0"},"Packages":{"commonmark":{"Package":"commonmark","Version":"1.8.0",'
                   '"Source":"Repository","Repository":"CRAN"}}}',
    'stack/stack.yaml.lock': 'packages:\n- completed:\n    hackage: aeson-2.0.3.0@sha256:aaaa,1\n    pantry-tree:\n'
                             '      sha256: aaaa\n      size: 1\n  original:\n    hackage: aeson-2.0.3.0\nsnapshots: []\n',
    'cabal/cabal.project.freeze': 'active-repositories: hackage.haskell.org:merge\nconstraints: any.aeson ==2.0.3.0\n',
    'julia/Manifest.toml': 'julia_version = "1.9.0"\nmanifest_format = "2.0"\n[[deps.HTTP]]\n'
                           'uuid = "cd3eb016-35fb-5094-929b-558a96fad6f3"\nversion = "1.5.0"\n',
    'erlang/rebar.lock': '{"1.2.0",\n[{<<"cowboy">>,{pkg,<<"cowboy">>,<<"2.8.0">>},0}]}.\n',
    'pip-dev/requirements-dev.txt': 'requests==2.21.0\n',
    'django/requirements/base.txt': '# shared\n-r ../requirements-dev.txt\n--index-url https://pypi.org/simple\n'
                                    'Requests[socks]==2.21.0 ; python_version >= "3.8" \\\n    --hash=sha256:aaaa  # pinned\n',
    'pip-in/requirements.in': 'requests==2.21.0\n',
    'bazel/maven_install.json': '{"__RESOLVED_ARTIFACTS_HASH":1,"artifacts":{"org.apache.logging.log4j:log4j-core":'
                                '{"shasums":{"jar":"aa"},"version":"2.14.1"}},"version":"2"}',
    'bazel1/maven_install.json': '{"dependency_tree":{"dependencies":[{"coord":"org.apache.logging.log4j:log4j-core:2.14.1"}],'
                                 '"version":"0.1.0"}}',
    'clojure/deps.edn': '{:paths ["src"]\n :deps {org.apache.logging.log4j/log4j-core {:mvn/version "2.14.1"}\n'
                        '        #_old/lib #_{:mvn/version "0.1"}}}\n',
    'lein/project.clj': '(defproject app "0.1.0"\n  :dependencies [[org.apache.logging.log4j/log4j-core "2.14.1"]])\n',
    'setuppy/setup.py': 'from setuptools import setup\n# setup(install_requires=["ignored==1.0"])\n'
                        'REQUIRES = ["requests[socks]==2.21.0 ; python_version >= \'3\'"]\n'
                        'setup(name="app", install_requires=REQUIRES)\n',
    'pyextra/pyproject.toml': '[project]\ndependencies=["Requests[socks]==2.21.0 ; python_version >= \'3\'"]\n',
    'pixi/pixi.lock': 'version: 6\nenvironments: {}\npackages:\n'
                      '- pypi: https://files.pythonhosted.org/packages/f9/requests-2.21.0-py2.py3-none-any.whl\n'
                      '  name: requests\n  version: 2.21.0\n  requires_dist:\n  - idna\n',
    'condalock/conda-lock.yml': 'version: 1\nmetadata:\n  platforms:\n  - linux-64\npackage:\n- name: requests\n'
                                '  version: 2.21.0\n  manager: pip\n  platform: linux-64\n  dependencies: {}\n'
                                '  url: https://files.pythonhosted.org/packages/aa/requests-2.21.0-py2.py3-none-any.whl\n'
                                '  hash:\n    sha256: aa\n  category: main\n  optional: false\n',
    'gleam/manifest.toml': 'packages = [\n  { name = "cowboy", version = "2.8.0", build_tools = ["rebar3"], requirements = [], '
                           'otp_app = "cowboy", source = "hex", outer_checksum = "AA" },\n]\n\n[requirements]\n'
                           'cowboy = { version = ">= 2.0.0 and < 3.0.0" }\n',
    'scala/build.sbt': 'scalaVersion := "2.13.12"\nlibraryDependencies ++= Seq(\n'
                       '  "org.apache.logging.log4j" % "log4j-core" % "2.14.1" % Runtime\n)\n',
}


def write(files):
    for name, body in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body)


def scan(out, *args, failed=()):
    result = subprocess.run(["paikata", *args, "--offline", "--target", "acme/demo", "--out", out],
                            capture_output=True, check=True, timeout=90)
    folder = Path(out)
    assert b"PRIVATE_SENTINEL" not in result.stderr + result.stdout + b"".join(p.read_bytes() for p in folder.iterdir())
    report = json.loads((folder / "findings.json").read_bytes())
    sarif, = json.loads((folder / "findings.sarif").read_bytes())["runs"]
    assert report["failed_scopes"] == sarif["properties"]["failed_scopes"] == [
        scope + ":acme/demo" for scope in failed], report["diagnostics"]
    assert report["diagnostics"] == sarif["properties"]["diagnostics"]
    skipped = report.get("skipped_scopes", [])
    assert skipped == sarif["properties"].get("skipped_scopes", []) and set(skipped) <= set(report["failed_scopes"])
    for row, item in zip(report["findings"], sarif["results"], strict=True):
        assert item["properties"].get("dependency") == row.get("dependency")
    return report


ISSUES = {"unsupported_input": "unsupported_dependency_file", "unresolved_dependency": "unlocked_dependencies",
          "extraction_failed": "unreadable_dependency_file"}


def issues(report):
    return {(i["file"], i["code"]) for i in report.get("configuration_issues", [])}


def dependencies(report):
    rows = {}
    for row in report["findings"]:
        if row["scope"] != "deps:acme/demo":
            continue
        row = dict(row)
        row.pop("reachability", None)
        if "upgrade" in row:
            row["upgrade"] = dict(row["upgrade"])
            row["upgrade"].pop("manifest_compatibility", None)
            row["upgrade"].pop("blocking_parents", None)
            row.pop("remediation")  # its range advice is source-only
        assert row["fingerprint"] not in rows
        rows[row["fingerprint"]] = row
    return rows


def commit(folder):
    for args in (["add", "."], ["-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                                "commit", "-qm", "dependencies"]):
        subprocess.run([GIT, *args], cwd=folder, check=True)


def inventory(out):
    bom = json.loads((Path(out) / "sbom.cdx.json").read_bytes())
    return {c["purl"] for c in bom["components"] if "purl" in c}


with tempfile.TemporaryDirectory() as work:
    os.chdir(work)
    repo = Path("repo")
    subprocess.run([GIT, "init", "-q", "--template=", repo], check=True)
    write({"node/package.json": manifests["node/package.json"]})
    commit(repo)
    single = dependencies(scan("single", "scan", repo))
    assert sum("GHSA-29mw-wpgm-hmr9" in f["ids"] for f in single.values()) == 1
    assert all(f["file"] == "node/package.json" and f["dependency"]["declared"] for f in single.values())
    assert dependencies(scan("single-recheck", "sbom", "single/sbom.cdx.json")) == single
    write({"npm/package-lock.json": manifests["npm/npm-shrinkwrap.json"]})
    commit(repo)
    same = dependencies(scan("both", "scan", repo))
    assert {k: v for k, v in same.items() if v["file"] == "node/package.json"} == single
    assert same == dependencies(scan("both-check", "sbom", "both/sbom.cdx.json"))
    (repo / "npm/package-lock.json").unlink()
    write({"only/pdm.lock": manifests["pdm/pdm.lock"],
           "only/Project.csproj": manifests["cs/Project.csproj"],
           "only/npm-shrinkwrap.json": manifests["npm/npm-shrinkwrap.json"]})
    commit(repo)
    isolated = dependencies(scan("supplement", "scan", repo))
    assert {"pkg:pypi/requests@2.21.0", "pkg:nuget/newtonsoft.json@12.0.1", "pkg:npm/lodash@4.17.10"} <= inventory("supplement")
    assert dependencies(scan("supplement-check", "sbom", "supplement/sbom.cdx.json")) == isolated
    assert {k: v for k, v in isolated.items() if v["file"] == "node/package.json"} == single
    for path in (repo / "only").iterdir():
        path.unlink()

    write({"node/package.json": '{"dependencies":{"lodash":"4.17.21"}}'})
    commit(repo)
    fixed = dependencies(scan("fixed", "scan", repo))
    assert "pkg:npm/lodash@4.17.21" in inventory("fixed")
    assert not any("GHSA-29mw-wpgm-hmr9" in f["ids"] for f in fixed.values())

    write({"node/package.json": '{"dependencies":{"lodash":"^4.17.10"}}'})
    commit(repo)
    unresolved = scan("range", "scan", repo, failed=("malware", "deps"))
    assert not dependencies(unresolved)
    assert {d["code"] for d in unresolved["diagnostics"]} == {"unresolved_dependency"}
    assert issues(unresolved) == {("node/package.json", "unlocked_dependencies")}
    assert inventory("range") == {"pkg:npm/lodash"}
    # A directory inventory names the file behind its gap, as a scan does.
    assert issues(scan("range-inventory", "sbom", repo, failed=("sbom",))) == {("node/package.json", "unlocked_dependencies")}
    assert not dependencies(scan("range-check", "sbom", "range/sbom.cdx.json", failed=("deps",)))
    (repo / "node/package.json").unlink()
    # OSV-Scanner exits 127 on an unreadable lockfile. Only that file is the gap, and in test data none.
    write({"py/pyproject.toml": '[tool.poetry]\nname = "x"\nversion = "0.1.0"\n', "py/poetry.lock": "Not a lockfile\n"})
    commit(repo)
    for mode, failed in (("scan", ("malware", "deps")), ("sbom", ("sbom",))):
        broken = scan(f"broken-{mode}", mode, repo, failed=failed)
        assert {d["code"] for d in broken["diagnostics"]} == {"extraction_failed"}, broken["diagnostics"]
        assert issues(broken) == {("py/poetry.lock", "unreadable_dependency_file")}, issues(broken)
    (repo / "tests").mkdir()
    (repo / "py").rename(repo / "tests/fixtures")
    commit(repo)
    for mode in ("scan", "sbom"):
        assert not issues(scan(f"broken-fixture-{mode}", mode, repo))
    shutil.rmtree(repo / "tests")
    write({"git/package.json": '{"dependencies":{"lodash":"github:acme/PRIVATE_SENTINEL","ms":"2.1.3"}}',
           "git/package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"lodash": "github:acme/PRIVATE_SENTINEL", "ms": "2.1.3"}},
        "node_modules/ms": {"version": "2.1.3", "resolved": "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz"},
        "node_modules/lodash": {"version": "4.17.10", "resolved":
                                 "git+ssh://git@github.com/acme/PRIVATE_SENTINEL.git#" + "0" * 40}}})})
    commit(repo)
    git = scan("git", "scan", repo, failed=("malware", "deps"))
    assert "unsupported_input" in {d["code"] for d in git["diagnostics"]}
    assert issues(git) == {("git/package-lock.json", "unsupported_dependency_file")}
    git_check = scan("git-check", "sbom", "git/sbom.cdx.json", failed=("deps",))
    assert {d["code"] for d in git_check["diagnostics"]} == {"unsupported_input"}, (git_check["diagnostics"], inventory("git"), git["diagnostics"])
    for path in (repo / "git").iterdir():
        path.unlink()
    write(manifests)
    write({"deno/deno.json": '{"imports":{"utils":"npm:lodash@^4"}}',
           "empty/package-lock.json": '{"lockfileVersion":3,"packages":{"":{"name":"fixture"}}}',
           "config/setup.cfg": "[tool:pytest]\naddopts=-q\n",
           "pnpm/package.json": '{"dependencies":{"lodash":"^4.0.0"}}',
           "gleam/gleam.toml": 'name = "app"\nversion = "1.0.0"\n[dependencies]\ncowboy = ">= 2.0.0 and < 3.0.0"\n',
           "pixi/pixi.toml": '[dependencies]\npython = ">=3.11"\n',
           "pipenv/Pipfile": '[packages]\nrequests="*"\n',
           "gradle2/build.gradle.kts": 'dependencies { implementation("org.apache.logging.log4j:log4j-core:2.+") }'})
    commit(repo)
    local = scan("local", "scan", repo)
    rows = dependencies(local)
    assert set(manifests) == {row["file"] for row in rows.values()}, set(manifests) ^ {r["file"] for r in rows.values()}
    controls = {
        "lodash": "GHSA-29mw-wpgm-hmr9",
        "requests": "PYSEC-2023-74",
        "nostr": "RUSTSEC-2026-0225",
        "github.com/golang-jwt/jwt/v4": "GO-2024-3250",
        "rack": "GHSA-22f2-v57c-j9cx",
        "symfony/http-foundation": "GHSA-3rg7-wf37-54rm",
        "newtonsoft.json": "GHSA-5crp-9r3c-p9vr",
        "org.apache.logging.log4j:log4j-core": "GHSA-3pxv-7cmr-fjr4",
        "commonmark": "RSEC-2023-8",
        "aeson": "HSEC-2026-0007",
        "http": "JLSEC-2025-1",
        "cowboy": "EEF-CVE-2026-8466",
    }
    for path in manifests:
        hits = [f for f in rows.values() if f["file"] == path]
        assert len({f["issue_id"] for f in hits}) == len(hits), path
        assert sum(controls.get(f["package"].lower()) in f["ids"] for f in hits) == 1, path
    scan("inventory", "sbom", repo)
    assert inventory("local") == inventory("inventory")
    assert "pkg:npm/%40types/node@18.0.0" in inventory("local")
    assert all(f["dependency"].get("declared") for f in rows.values() if f["file"] in ("setuppy/setup.py", "pyextra/pyproject.toml"))
    assert {"pkg:cran/commonmark@1.8.0", "pkg:hackage/aeson@2.0.3.0", "pkg:julia/HTTP@1.5.0",
            "pkg:hex/cowboy@2.8.0"} <= inventory("local"), inventory("local")
    for mode in ("local", "inventory"):
        checked = scan("check-" + mode, "sbom", mode + "/sbom.cdx.json")
        assert not any("reachability" in f for f in checked["findings"])
        assert dependencies(checked) == rows
    print(f"Package managers: {len(manifests)} distinct inputs retained across source and inventory checks")

    write({
        "perl/cpanfile": "requires 'Try::Tiny';\n",
        "perl/cpanfile.snapshot": "# carton snapshot format: version 1.0\nDISTRIBUTIONS\n"
                                  "  Try-Tiny-0.31\n    pathname: E/ET/ETHER/Try-Tiny-0.31.tar.gz\n"
                                  "    provides:\n      Try::Tiny 0.31\n"
                                  "  HTTP-Tiny-0.082\n    pathname: D/DA/DAGOLDEN/HTTP-Tiny-0.082.tar.gz\n",
        "vcpkg_installed/vcpkg/status": "Package: openssl\nVersion: 1.1.1#2\nArchitecture: x64-linux\n"
                                        "Status: install ok installed\n",
        "fish_plugins": "jorgebucaran/fisher@4.4.5\n",
        "ranges/package.json": '{"dependencies":{"lodash":"^4.17.10","secret":"file:PRIVATE_SENTINEL"}}',
        "dynamic/Cargo.toml": '[dependencies]\nnostr="0.44.6"\n',
        "dynamic/Gemfile": "gem 'rack', '~> 2.0'\n",
        "dynamic/build.gradle": "dependencies { implementation files('PRIVATE_SENTINEL') }",
        "broken/composer.json": "{",
        "duplicate/package.json": '{"dependencies":{"lodash":"4.17.10","lodash":"99.0.0"}}',
        "duplicate/deno.lock": '{"version":"4","npm":{},"npm":{"lodash@4.17.10":{}}}',
        "wildcard/composer.json": '{"require":{"symfony/http-foundation":"4.x"}}',
        "sum/go.sum": "example.invalid/mod v1.2.3 h1:AAAA\n",
        "cpp/vcpkg.json": '{"dependencies":["fmt",{"name":"boost","version>=":"1.83.0"}]}',
        "broken/Gemfile.lock": "not a lockfile",
        "broken/poetry.lock": "not toml [",
        "orphan/package-lock.json": '{"lockfileVersion":3,"packages":{"":{"dependencies":{"lodash":"4.17.10"}}}}',
        "dynamic/setup.py": 'from setuptools import setup\nsetup(install_requires=open("PRIVATE_SENTINEL").read().split())\n',
        "dynamic/setup.cfg": "[options]\ninstall_requires = requests>=2\n",
        "dynamic/Brewfile": 'brew "fixture"',
        "dynamic/deno.json": '{"imports":{"module":"jsr:@fixture/name@1"}}',
        "range-only/Pipfile": '[packages]\nrequests=">=2"\n',
    })
    commit(repo)
    partial = ("malware", "deps")
    mixed = scan("mixed", "scan", repo, failed=partial)
    assert {d["code"] for d in mixed["diagnostics"]} == {"unresolved_dependency", "unsupported_input", "extraction_failed"}
    unreadable = {"broken/Gemfile.lock", "broken/composer.json", "broken/poetry.lock", "duplicate/deno.lock", "duplicate/package.json"}
    unsupported = {"cpp/vcpkg.json", "fish_plugins", "vcpkg_installed/vcpkg/status"}
    unlocked = {"dynamic/Brewfile", "dynamic/Cargo.toml", "dynamic/Gemfile", "dynamic/build.gradle", "dynamic/deno.json",
                "dynamic/setup.cfg", "dynamic/setup.py", "orphan/package-lock.json", "range-only/Pipfile",
                "ranges/package.json", "sum/go.sum", "wildcard/composer.json"}
    assert issues(mixed) == ({(f, "unreadable_dependency_file") for f in unreadable}
                             | {(f, "unsupported_dependency_file") for f in unsupported}
                             | {(f, "unlocked_dependencies") for f in unlocked}), sorted(issues(mixed))
    combined = dependencies(mixed)
    perl_hits = {k: v for k, v in combined.items() if v["tool"] == "cpansa"}
    assert sum("CVE-2023-31486" in f["ids"] for f in perl_hits.values()) == 1
    assert all(f["file"] == "perl/cpanfile.snapshot" and f["package"] == "HTTP-Tiny" for f in perl_hits.values())
    assert combined == rows | perl_hits
    assert "pkg:npm/lodash@99.0.0" not in inventory("mixed")
    assert inventory("mixed") - inventory("local") == {
        "pkg:npm/lodash", "pkg:vcpkg/fmt", "pkg:vcpkg/boost",
        "pkg:cpan/Try-Tiny@0.31", "pkg:cpan/HTTP-Tiny@0.082", "pkg:github/jorgebucaran/fisher@4.4.5",
        "pkg:vcpkg/openssl@1.1.1?port_version=2&triplet=x64-linux"}
    scan("partial", "sbom", repo, failed=("sbom",))
    for mode in ("mixed", "partial"):
        checked = scan("check-" + mode, "sbom", mode + "/sbom.cdx.json", failed=("deps",))
        assert dependencies(checked) == combined
    rev = subprocess.check_output([GIT, "rev-parse", "HEAD"], cwd=repo, text=True).strip()
    bundle = Path.cwd() / "source.bundle"
    subprocess.run([GIT, "bundle", "create", bundle, "HEAD"], cwd=repo, check=True)
    hosted = scan("hosted", "run", "acme/demo", rev, "--bundle", bundle, failed=partial)
    assert hosted["findings"] == mixed["findings"]
    request = dict(id="source", repository="acme/demo", commit=rev)
    worker = subprocess.run(["paikata", "worker", "acme", "--bundles", str(Path.cwd()), "--out", "jobs"],
                            input=json.dumps(request) + "\n", text=True, capture_output=True, check=True, timeout=120)
    assert json.loads(worker.stdout.splitlines()[-1])["status"] == "partial"
    for filename in ["findings.json", "findings.sarif"]:
        assert (Path("hosted") / filename).read_bytes() == (Path("jobs/source") / filename).read_bytes()
    print("Package managers: mixed partial coverage, redaction, hosted and worker equivalence")

    perl = Path("perl-only")
    subprocess.run([GIT, "init", "-q", "--template=", perl], check=True)
    (perl / "cpanfile.snapshot").write_bytes((repo / "perl/cpanfile.snapshot").read_bytes())
    commit(perl)
    carton = scan("carton", "scan", perl, failed=("malware",))
    assert {d["code"] for d in carton["diagnostics"]} == {"unsupported_input"}
    assert inventory("carton") == {"pkg:cpan/Try-Tiny@0.31", "pkg:cpan/HTTP-Tiny@0.082"}
    assert dependencies(carton) == dependencies(scan("carton-check", "sbom", "carton/sbom.cdx.json"))
    assert [r["fixed_version"] for r in dependencies(carton).values() if "CVE-2023-31486" in r["ids"]] == ["0.083"]
    snapshot = perl / "cpanfile.snapshot"
    snapshot.write_text(snapshot.read_text().replace("0.082", "0.083"))
    commit(perl)
    fixed = dependencies(scan("perl-fixed", "scan", perl, failed=("malware",)))
    assert not any("CVE-2023-31486" in f["ids"] for f in fixed.values())
    assert any("CVE-2026-7010" in f["ids"] for f in fixed.values())
    snapshot.write_text("invalid snapshot")
    commit(perl)
    bad = scan("broken-perl", "scan", perl, failed=partial)
    assert {d["code"] for d in bad["diagnostics"]} == {"extraction_failed"}
    print("CPANSA: affected, fixed, independent advisory, malformed and source-free controls")

    def case(name, files, failed=("malware",)):
        for path in sorted(perl.rglob("*"), reverse=True):
            if ".git" not in path.parts:
                path.unlink() if path.is_file() else path.rmdir()
        for path, body in files.items():
            (perl / path).parent.mkdir(parents=True, exist_ok=True)
            (perl / path).write_text(body)
        commit(perl)
        report = scan(name, "scan", perl, failed=failed)
        recheck = scan(name + "-check", "sbom", name + "/sbom.cdx.json", failed=tuple(s for s in failed if s != "malware"))
        assert dependencies(recheck) == dependencies(report)
        return report

    def hits(report, cve="CVE-2023-31486"):
        return [(f["file"], f["package"], f["installed_version"], f["dependency"].get("declared", False))
                for f in report["findings"] if f["tool"] == "cpansa" and cve in f["ids"]]

    pinned = case("cpanfile-pin", {"cpanfile": "requires 'perl', '5.010';\nrequires 'HTTP::Tiny', '== 0.082';\n"
                                                    "requires 'Fixture::Unlisted', '1.0';\n"
                                                    "on test => sub {\n    requires 'Test::More';\n};\n"})
    assert {d["code"] for d in pinned["diagnostics"]} == {"unsupported_input"}
    assert hits(pinned) == [("cpanfile", "HTTP-Tiny", "0.082", True)]
    assert "pkg:cpan/HTTP-Tiny@0.082" in inventory("cpanfile-pin")
    assert not hits(case("cpanfile-fixed", {"cpanfile": "requires 'HTTP::Tiny', '== 0.083';\n"}))
    ranged = case("cpanfile-range", {"cpanfile": "requires 'HTTP::Tiny', '0.08';\n"}, failed=partial)
    assert {d["code"] for d in ranged["diagnostics"]} == {"unsupported_input", "unresolved_dependency"}
    assert not hits(ranged) and "pkg:cpan/HTTP-Tiny" in inventory("cpanfile-range")
    nested = case("cpanfile-module", {"cpanfile": "requires 'Plack::Loader::Delayed', '== 1.0030';\n"}, failed=partial)
    assert {d["code"] for d in nested["diagnostics"]} == {"unsupported_input"}
    assert not [f for f in nested["findings"] if f["tool"] == "cpansa"] and "pkg:cpan/Plack" in inventory("cpanfile-module")
    dynamic = case("cpanfile-git", {"cpanfile": "requires 'Fixture::Unlisted', git => 'PRIVATE_SENTINEL';\n"}, failed=partial)
    assert {d["code"] for d in dynamic["diagnostics"]} == {"unsupported_input", "unresolved_dependency"}
    meta = "local/lib/perl5/x86_64-linux/.meta/HTTP-Tiny-0.082/install.json"
    installed = '{"name":"HTTP::Tiny","version":"0.082","dist":"HTTP-Tiny-0.082"}'
    local = case("carton-local", {"cpanfile": "requires 'HTTP::Tiny', '0.08';\n", meta: installed})
    assert hits(local) == [(meta, "HTTP-Tiny", "0.082", False)]
    locked = case("carton-locked", {meta: installed, "cpanfile.snapshot": (repo / "perl/cpanfile.snapshot").read_text()
                                         .replace("0.082", "0.083")})
    assert not hits(locked) and hits(locked, "CVE-2026-7010") == [("cpanfile.snapshot", "HTTP-Tiny", "0.083", False)]
    broken = case("carton-broken", {meta: '{"dist":"PRIVATE_SENTINEL"}'}, failed=partial)
    assert {d["code"] for d in broken["diagnostics"]} == {"extraction_failed"}
    print("CPANSA: cpanfile pins, ranges, non-main modules, unparsed sources and installed Carton trees")

    gemfile_lock = ("GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.0.5)\n\nPLATFORMS\n  ruby\n\n"
                    "DEPENDENCIES\n  rack (= 2.0.5)\n\nBUNDLED WITH\n   2.4.0\n")
    path_lock = gemfile_lock.replace("GEM\n", "PATH\n  remote: gems/native\n  specs:\n    native (0.1.0)\n"
                                                "      rack (>= 2)\n\nGEM\n", 1)
    gaps = {
        "unsupported_input": ["Cartfile.resolved", "shard.lock", "flake.lock", "MODULE.bazel.lock", "build.zig.zon",
                              "Gopkg.lock", "glide.lock",
                              "app.opam", "app.opam.locked", "app-1.0-1.rockspec"],
        "unresolved_dependency": ["Podfile", "deps.edn", "project.clj", "app.gemspec", "app.nimble", "gleam.toml",
                                  "pixi.toml", "ivy.xml", "app.cabal"],
    }
    for code, names in gaps.items():
        for n, filename in enumerate(names):
            report = case(f"gap-{code}-{n}", {filename: "PRIVATE_SENTINEL\n"}, failed=partial)
            assert {d["code"] for d in report["diagnostics"]} == {code}, filename
            assert issues(report) == {(filename, ISSUES[code])}, (filename, issues(report))
            # Nothing else was checked, so the scopes failed rather than skipped a file.
            assert "skipped_scopes" not in report, filename
    cabal = "cabal-version: 2.4\nname: app\nversion: 0.1\nlibrary\n  build-depends: base, aeson >= 1.5\n"
    freeze = "constraints: any.aeson ==1.5.0.0,\n             any.base ==4.14.0.0\n"
    frozen = case("cabal-frozen", {"pkg/app.cabal": cabal, "cabal.project": "packages: pkg\n",
                                   "cabal.project.freeze": freeze}, failed=())
    assert not frozen["diagnostics"] and not issues(frozen)
    assert any(f.get("package") == "aeson" for f in frozen["findings"])
    for name, files in {"cabal-index-state-only": {"app.cabal": cabal, "cabal.project.freeze": "index-state: hackage.haskell.org 2026-01-01T00:00:00Z\n"},
                        "cabal-stack-snapshot": {"app.cabal": cabal, "stack.yaml": "resolver: lts-22.0\n",
                                                 "stack.yaml.lock": manifests["stack/stack.yaml.lock"]},
                        "cabal-sibling-freeze": {"a/app.cabal": cabal, "b/cabal.project.freeze": freeze}}.items():
        report = case(name, files, failed=partial)
        gap = next(f for f in files if f.endswith(".cabal"))
        assert (gap, "unlocked_dependencies") in issues(report), (name, issues(report))
    for filename, declared, empty, lock in [
        ("mix.exs", 'defp deps, do: [{:plug, "~> 1.0"}]\n', "defp deps, do: []\n", ("mix.lock", '%{\n  "plug": {:hex, :plug, "1.0.0", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", [:mix], [], "hexpm", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},\n}\n')),
        ("apps/web/mix.exs", 'defp deps, do: [{:plug, "~> 1.0"}]\n', "defp deps, do: []\n", ("mix.lock", '%{\n  "plug": {:hex, :plug, "1.0.0", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", [:mix], [], "hexpm", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},\n}\n')),
        ("rebar.config", '{deps, [{cowboy, "2.8.0"}]}.\n', "{deps, []}.\n", ("rebar.lock", manifests["erlang/rebar.lock"])),
        ("Package.swift", '.package(url: "https://github.com/vapor/vapor.git", from: "4.0.0")\n', "let package = Package(name: \"x\")\n",
         ("Package.resolved", '{"pins":[{"identity":"vapor","kind":"remoteSourceControl","location":"https://github.com/vapor/vapor.git","state":{"revision":"aa","version":"4.0.0"}}],"version":2}')),
        ("pubspec.yaml", "name: x\ndependencies:\n  flutter:\n    sdk: flutter\n  http: ^0.13.0\n",
         "name: x\nenvironment:\n  sdk: '>=3.0.0 <4.0.0'\ndependencies:\n  flutter:\n    sdk: flutter\n", ("pubspec.lock", "packages:\n  http:\n    dependency: \"direct main\"\n    description:\n      name: http\n      url: \"https://pub.dev\"\n    source: hosted\n    version: \"0.13.0\"\nsdks:\n  dart: \">=3.0.0 <4.0.0\"\n")),
        ("Project.toml", '[deps]\nHTTP = "cd3eb016-35fb-5094-929b-558a96fad6f3"\n', 'name = "X"\n[compat]\njulia = "1"\n',
         ("Manifest.toml", manifests["julia/Manifest.toml"])),
        ("shard.yml", "name: x\ndependencies:\n  kemal:\n    github: kemalcr/kemal\n", "name: x\nversion: 0.1.0\n",
         ("shard.lock", "version: 2.0\nshards:\n  kemal:\n    git: https://github.com/kemalcr/kemal.git\n    version: 1.0.0\n")),
        ("build.sc", 'def ivyDeps = Agg(ivy"com.fasterxml.jackson.core:jackson-databind:2.9.8")\n', "object x extends ScalaModule\n", None),
        ("bower.json", '{"dependencies":{"jquery":"1.8.0"}}', '{"name":"x","dependencies":{}}', None),
    ]:
        code = "unsupported_input" if filename == "bower.json" else "unresolved_dependency"
        report = case(f"bare-{filename}", {filename: declared}, failed=partial)
        assert {d["code"] for d in report["diagnostics"]} == {code}, (filename, report["diagnostics"])
        assert issues(report) == {(filename, ISSUES[code])}, (filename, issues(report))
        assert not case(f"bare-empty-{filename}", {filename: empty}, failed=())["diagnostics"], filename
        if lock:
            locked = case(f"bare-locked-{filename}", {filename: declared, lock[0]: lock[1]},
                          failed=partial if lock[0] == "shard.lock" else ())
            assert all(f != filename for f, _ in issues(locked)), (filename, issues(locked))
    sha = "0123456789abcdef0123456789abcdef01234567"
    hex_git = ('%{\n  "plug": {:hex, :plug, "1.0.0", "' + "a" * 64 + '", [:mix], [], "hexpm", "' + "a" * 64 + '"},\n'
               '  "finch": {:git, "https://github.com/acme/finch.git", "' + sha + '", [ref: "' + sha + '"]},\n}\n')
    swift_git = json.dumps({"version": 2, "pins": [
        {"identity": "vapor", "kind": "remoteSourceControl", "location": "https://github.com/vapor/vapor.git",
         "state": {"revision": sha, "version": "4.0.0"}},
        {"identity": "term", "kind": "remoteSourceControl", "location": "https://github.com/acme/Term.git",
         "state": {"branch": "main", "revision": sha}}]})
    for name, lock, files, purl in [("hex-git", "mix.lock", {"mix.lock": hex_git}, "pkg:hex/plug@1.0.0"),
                                    ("swift-git", "Package.resolved", {"Package.resolved": swift_git},
                                     "pkg:swift/github.com/vapor/vapor@4.0.0")]:
        pinned = case(name, files, failed=())
        assert not pinned["diagnostics"] and not issues(pinned), (name, pinned["diagnostics"])
        assert purl in inventory(name), (name, inventory(name))
        unpinned = case(name + "-unpinned", {lock: files[lock].replace(sha, "main")}, failed=partial)
        assert issues(unpinned) == {(lock, "unlocked_dependencies")}, (name, issues(unpinned))
    pom = manifests["java/pom.xml"].replace("<version>2.14.1</version>", "")
    fixtures = case("fixture-gaps", {"tests/Fixtures/repo/composer.json": '{"require":{"symfony/http-foundation":"^4.4"}}',
                                     "its/src/test/resources/mng/pom.xml": pom,
                                     "pkg/testdata/package-lock.json": manifests["npm/npm-shrinkwrap.json"],
                                     "packages/create-app/template-react/package.json": '{"dependencies":{"lodash":"^4.17.10"}}'},
                    failed=())
    assert not fixtures["diagnostics"] and not issues(fixtures), (fixtures["diagnostics"], issues(fixtures))
    assert any(f.get("package") == "lodash" and f["file"] == "pkg/testdata/package-lock.json"
               for f in fixtures["findings"]), "fixture lockfiles are still checked"
    report = case("fixture-control", {"tests/Fixture-app/composer.json": '{"require":{"symfony/http-foundation":"^4.4"}}',
                                      "its/src/test/java/pom.xml": pom,
                                      "packages/app/template-react/package.json": '{"dependencies":{"lodash":"^4.17.10"}}'},
                    failed=partial)
    assert issues(report) == {("tests/Fixture-app/composer.json", "unlocked_dependencies"),
                              ("its/src/test/java/pom.xml", "unlocked_dependencies"),
                              ("packages/app/template-react/package.json", "unlocked_dependencies")}, issues(report)
    # Every gap is a named file next to a checked lockfile, so the scopes only skipped files.
    lock = {"package-lock.json": manifests["npm/npm-shrinkwrap.json"]}
    skipped = case("skipped-files", {**lock, "app/composer.json": '{"require":{"symfony/http-foundation":"^4.4"}}'},
                   failed=partial)
    assert sorted(skipped["skipped_scopes"]) == ["deps:acme/demo", "malware:acme/demo"], skipped["diagnostics"]
    assert issues(skipped) == {("app/composer.json", "unlocked_dependencies")}
    broken = "<project><dependencies>&</dependencies></project>\n"
    test_data = case("malformed-fixture", {**lock, "its/src/test/resources/mng/pom.xml": broken}, failed=())
    assert not test_data["diagnostics"] and not issues(test_data), test_data["diagnostics"]
    malformed = case("malformed-manifest", {**lock, "mng/pom.xml": broken}, failed=partial)
    assert sorted(malformed["skipped_scopes"]) == ["deps:acme/demo", "malware:acme/demo"]
    assert issues(malformed) == {("mng/pom.xml", "unreadable_dependency_file")}, issues(malformed)
    ui = "name: ui\ndependencies:\n  http: ^0.13.0\n"
    app_lock = ('packages:\n  http:\n    dependency: transitive\n    description:\n      name: http\n'
                '      url: "https://pub.dev"\n    source: hosted\n    version: "0.13.0"\n'
                '  ui:\n    dependency: "direct main"\n    description:\n      path: "../packages/ui"\n'
                '      relative: true\n    source: path\n    version: "0.0.1"\n'
                '  tools:\n    dependency: "direct main"\n    description:\n      path: "../packages/tools"\n'
                '      ref: main\n      resolved-ref: "0123456789abcdef0123456789abcdef01234567"\n'
                '      url: "https://github.com/acme/tools.git"\n    source: git\n    version: "0.0.1"\n'
                'sdks:\n  dart: ">=3.0.0 <4.0.0"\n')
    pub = case("pub-path-packages", {"app/pubspec.yaml": "name: app\ndependencies:\n  ui:\n    path: ../packages/ui\n",
                                     "app/pubspec.lock": app_lock, "packages/ui/pubspec.yaml": ui,
                                     "packages/tools/pubspec.yaml": ui, "packages/other/pubspec.yaml": ui}, failed=partial)
    assert {i for i in issues(pub) if i[0].endswith("pubspec.yaml")} == {
        ("packages/tools/pubspec.yaml", "unlocked_dependencies"), ("packages/other/pubspec.yaml", "unlocked_dependencies")}, \
        issues(pub)
    r_package = "Package: app\nVersion: 1.0\nImports: commonmark (>= 1.8)\n"
    assert {d["code"] for d in case("gap-description", {"DESCRIPTION": r_package}, failed=partial)["diagnostics"]} == {
        "unresolved_dependency"}
    managed = ("<project><modelVersion>4.0.0</modelVersion><parent><groupId>org.springframework.boot</groupId>"
               "<artifactId>spring-boot-starter-parent</artifactId><version>3.5.0</version></parent>"
               "<groupId>a</groupId><artifactId>b</artifactId><version>1</version><dependencies><dependency>"
               "<groupId>com.h2database</groupId><artifactId>h2</artifactId></dependency></dependencies></project>")
    parent = case("maven-managed-version", {"pom.xml": managed}, failed=partial)
    assert {d["code"] for d in parent["diagnostics"]} == {"unresolved_dependency"}
    assert issues(parent) == {("pom.xml", "unlocked_dependencies")}
    print("Yarn aliases: transitive npm: aliases are scanned and inventoried as the installed package")
    berry = ('__metadata:\n  version: 8\n  cacheKey: 10c0\n\n'
             '"app@workspace:.":\n  version: 0.0.0-use.local\n  resolution: "app@workspace:."\n  dependencies:\n'
             '    wrapper: "npm:1.0.0"\n  languageName: unknown\n  linkType: soft\n\n'
             '"old-lodash@npm:lodash@4.17.10":\n  version: 4.17.10\n  resolution: "lodash@npm:4.17.10"\n'
             '  checksum: 10c0/aa\n  languageName: node\n  linkType: hard\n\n'
             '"wrapper@npm:1.0.0":\n  version: 1.0.0\n  resolution: "wrapper@npm:1.0.0"\n  dependencies:\n'
             '    old-lodash: "npm:lodash@4.17.10"\n  checksum: 10c0/bb\n  languageName: node\n  linkType: hard\n')
    classic = ('# yarn lockfile v1\n\n\n"legacy@npm:minimist@1.2.0":\n  version "1.2.0"\n'
               '  resolved "https://registry.yarnpkg.com/minimist/-/minimist-1.2.0.tgz#aa"\n\n'
               'wrapper@1.0.0:\n  version "1.0.0"\n  resolved "https://registry.yarnpkg.com/wrapper/-/wrapper-1.0.0.tgz#bb"\n'
               '  dependencies:\n    legacy "npm:minimist@1.2.0"\n')
    manifest = '{"name":"app","dependencies":{"wrapper":"1.0.0"}}'
    aliased = case("yarn-alias", {"berry/package.json": manifest, "berry/yarn.lock": berry,
                                  "classic/package.json": manifest, "classic/yarn.lock": classic}, failed=())
    seen = {(f["file"], f["package"], f["installed_version"], f["dependency"]["kind"], f["tool"])
            for f in dependencies(aliased).values()}
    print(sorted(seen), sorted(p for p in inventory("yarn-alias") if "wrapper" not in p))
    assert {row[:4] for row in seen} == {("berry/yarn.lock", "lodash", "4.17.10", "transitive"),
                                         ("classic/yarn.lock", "minimist", "1.2.0", "transitive")}, seen
    assert {row[4] for row in seen} == {"trivy"}, seen
    names = inventory("yarn-alias")
    assert {"pkg:npm/lodash@4.17.10", "pkg:npm/minimist@1.2.0", "pkg:npm/wrapper@1.0.0"} <= names, names
    assert not any("old-lodash" in p or "legacy" in p for p in names), names
    unpinned = case("unpinned-requirements", {"requirements.txt": "demo_unpinned\nflask==2.2.2\n"}, failed=partial)
    assert {d["code"] for d in unpinned["diagnostics"]} == {"unresolved_python_version"}
    assert issues(unpinned) == {("requirements.txt", "unlocked_dependencies")}
    ranged = case("gap-requirements-in", {"requirements.in": "requests>=2\n"}, failed=partial)
    assert {d["code"] for d in ranged["diagnostics"]} == {"unresolved_dependency"}
    conda = case("conda-inventory", {"env/linux.conda-lock.yml": manifests["condalock/conda-lock.yml"] + (
        "- name: _openmp_mutex\n  version: '4.5'\n  manager: conda\n  platform: linux-64\n"
        "  url: https://conda.anaconda.org/conda-forge/linux-64/_openmp_mutex-4.5-2_gnu.tar.bz2\n"
        "- name: openssl\n  version: 3.0.0\n  manager: conda\n  platform: linux-64\n"
        "  url: https://conda.anaconda.org/conda-forge/linux-64/openssl-3.0.0-h7f98852_2.tar.bz2\n"
        "- name: __glibc\n  version: '2.28'\n  manager: conda\n  url: file:///tmp/PRIVATE_SENTINEL/__glibc-2.28-0.tar.bz2\n")},
                 failed=partial)
    assert {d["code"] for d in conda["diagnostics"]} == {"unsupported_input"}
    assert any("PYSEC-2023-74" in f["ids"] and f["file"] == "env/linux.conda-lock.yml" for f in dependencies(conda).values())
    assert {"pkg:conda/openssl@3.0.0", "pkg:conda/_openmp_mutex@4.5", "pkg:pypi/requests@2.21.0"} <= inventory("conda-inventory")
    assert not any("glibc" in p for p in inventory("conda-inventory"))
    env = case("conda-environment", {
        "environment.yml": "name: app\nchannels:\n  - conda-forge\ndependencies:\n  - numpy=1.26\n  - pip\n"
                           "  - pip:\n    - requests==2.21.0  # pinned\n    - -e .\n    - -r requirements-dev.txt\n",
        "setup.py": "from setuptools import setup\nsetup(name='app')\n",
        "ml/environment.yaml": "dependencies:\n- pip:\n  - flask>=2\n",
        "bad/environment.yml": "dependencies: &x\n  - pip:\n    - requests==2.21.0\n"}, failed=partial)
    assert any("PYSEC-2023-74" in f["ids"] and f["file"] == "environment.yml" for f in dependencies(env).values())
    assert "pkg:pypi/requests@2.21.0" in inventory("conda-environment")
    assert issues(env) == {("environment.yml", "unsupported_dependency_file"),
                           ("ml/environment.yaml", "unlocked_dependencies"),
                           ("bad/environment.yml", "unreadable_dependency_file"),
                           ("bad/environment.yml", "unsupported_dependency_file")}, issues(env)
    pixi_git = manifests["pixi/pixi.lock"] + "- pypi: git+https://example.invalid/PRIVATE_SENTINEL#abc\n  name: mike\n  version: 2.2.0\n"
    for name, files, code in [
        ("gap-pixi-git", {"pixi.lock": pixi_git}, "unresolved_dependency"),
        ("gap-pixi-anchor", {"pixi.lock": "version: 6\npackages: &x []\n"}, "extraction_failed"),
        ("gap-pixi-version", {"pixi.lock": "version: 3\npackages: []\n"}, "extraction_failed"),
        ("gap-gleam-git", {"gleam.toml": 'name = "app"\n', "manifest.toml":
                           'packages = [{ name = "x", version = "1.0.0", source = "git", repo = "https://x", commit = "a" }]\n'},
         "unresolved_dependency"),
        ("gap-deps-git", {"deps.edn": '{:deps {io.github.acme/lib {:git/sha "PRIVATE_SENTINEL"}}}'}, "unresolved_dependency"),
        ("gap-lein-unquote", {"project.clj": '(defproject app "1" :dependencies [[ring ~version]])'}, "unresolved_dependency"),
        ("gap-sbt-project", {"build.sbt": 'libraryDependencies += "a" % "b" % "1.0"\n',
                             "project/Dependencies.scala": "object Dependencies"}, "unresolved_dependency"),
        ("gap-sbt-variable", {"build.sbt": 'val v = "1.0"\nlibraryDependencies += "a" % "b" % v\n'}, "unresolved_dependency"),
        ("gap-maven-install", {"maven_install.json": '{"artifacts":{"a:b":{"shasums":{}}}}'}, "extraction_failed"),
    ]:
        report = case(name, files, failed=partial)
        assert {d["code"] for d in report["diagnostics"]} == {code}, name
        assert issues(report) == {(next(f for f in files if f not in ("gleam.toml", "project/Dependencies.scala")),
                                   ISSUES[code])}, name
    assert not case("sbt-without-dependencies", {"build.sbt": 'name := "app"\n'}, failed=())["diagnostics"]
    unrelated = case("unrelated-manifest", {"manifest.toml": manifests["gleam/manifest.toml"]}, failed=())
    assert not unrelated["diagnostics"] and not dependencies(unrelated)
    editable = case("gap-requirements-dir", {"requirements/prod.txt": "-e git+https://example.invalid/PRIVATE_SENTINEL\n"},
                    failed=partial)
    assert {d["code"] for d in editable["diagnostics"]} == {"unresolved_dependency"}
    local_editable = case("requirements-local-projects", {
        "requirements/base.txt": "-e .\n-e ./core[extra]\n--editable=./cli\n./tools\nrequests==2.21.0\n"}, failed=())
    assert not local_editable["diagnostics"] and not issues(local_editable)
    assert any(f.get("package") == "requests" for f in local_editable["findings"])
    for n, line in enumerate(["-e ../outside", "-e /opt/app", "-e ./dist/app.tar.gz", "../sibling"]):
        report = case(f"requirements-outside-project-{n}", {"requirements/base.txt": line + "\n"}, failed=partial)
        assert issues(report) == {("requirements/base.txt", "unlocked_dependencies")}, (line, issues(report))
    for name, files in {
        "locked-gemspec": {"app.gemspec": "PRIVATE_SENTINEL", "Gemfile.lock": gemfile_lock},
        "locked-description": {"DESCRIPTION": r_package, "renv.lock": manifests["r/renv.lock"]},
        "compiled-requirements": {"requirements.in": "requests>=2\n", "requirements.txt": "requests==2.21.0\n"},
        "prose-description": {"DESCRIPTION": "A short description of this project.\n"},
        "path-gemspec": {"Gemfile.lock": path_lock, "gems/native/native.gemspec": "PRIVATE_SENTINEL"},
        "monorepo-gemspec": {"Gemfile.lock": path_lock.replace("gems/native", "."), "native/native.gemspec": "PRIVATE_SENTINEL"},
        "bundler-cache": {"Gemfile.lock": gemfile_lock, "vendor/cache/lib-0123456789ab/Gemfile": "gem 'rack'\n",
                          "vendor/cache/lib-0123456789ab/lib.gemspec": "PRIVATE_SENTINEL"},
        "workspace-reference": {"plugin/package.json": '{"dependencies":{"app":"workspace:*"}}'},
    }.items():
        report = case(name, files, failed=())
        assert not report["diagnostics"], name
    for name, files, unlocked in [
        ("unlisted-gemspec", {"Gemfile.lock": path_lock, "gems/other/other.gemspec": "PRIVATE_SENTINEL"},
         "gems/other/other.gemspec"),
        ("unnamed-gemspec", {"Gemfile.lock": path_lock.replace("gems/native", "."), "other/other.gemspec": "PRIVATE_SENTINEL"},
         "other/other.gemspec"),
        ("deep-gemspec", {"Gemfile.lock": path_lock.replace("gems/native", "."), "a/b/native/native.gemspec": "PRIVATE_SENTINEL"},
         "a/b/native/native.gemspec"),
        ("escaping-gemspec", {"app/Gemfile.lock": path_lock.replace("gems/native", "../gems/native"),
                              "gems/native/native.gemspec": "PRIVATE_SENTINEL"}, "gems/native/native.gemspec"),
        ("unlocked-cache", {"vendor/cache/lib-0123456789ab/Gemfile": "gem 'rack'\n"},
         "vendor/cache/lib-0123456789ab/Gemfile"),
        ("workspace-and-registry", {"plugin/package.json": '{"dependencies":{"app":"workspace:*","lodash":"^4"}}'},
         "plugin/package.json"),
    ]:
        report = case(name, files, failed=partial)
        assert issues(report) == {(unlocked, "unlocked_dependencies")}, (name, issues(report))
    bundler = case("gems-locked", {"gems.rb": "gem 'rack', '2.0.5'\n", "gems.locked": gemfile_lock,
                                   "app.gemspec": "PRIVATE_SENTINEL"}, failed=())
    assert not bundler["diagnostics"] and not issues(bundler)
    assert {(f["file"], f["package"]) for f in dependencies(bundler).values()} == {("gems.locked", "rack")}
    assert "pkg:gem/rack@2.0.5" in inventory("gems-locked")
    report = case("gems-rb-unlocked", {"gems.rb": "gem 'rack', '~> 2.0'\n"}, failed=partial)
    assert issues(report) == {("gems.rb", "unlocked_dependencies")}, issues(report)
    frozen = "requests==2.21.0\nDjango==6.1.4\npsycopg[c,pool]==3.3.9\n"
    base = case("frozen-base-requirements", {"base_requirements.txt": "requests\nDjango==6.1.*\npsycopg[c,pool]\n",
                                             "requirements.txt": frozen}, failed=())
    assert not base["diagnostics"] and not issues(base)
    assert {f["file"] for f in dependencies(base).values()} == {"requirements.txt"}
    for name, files, unlocked in [
        ("unfrozen-base-requirements", {"base_requirements.txt": "requests\nflask\n", "requirements.txt": frozen},
         "base_requirements.txt"),
        ("distant-base-requirements", {"deploy/base_requirements.txt": "requests\n", "requirements.txt": frozen},
         "deploy/base_requirements.txt"),
        ("unpinned-requirements", {"requirements.txt": "requests\n", "base_requirements.txt": "requests==2.21.0\n"},
         "requirements.txt"),
    ]:
        report = case(name, files, failed=partial)
        assert issues(report) == {(unlocked, "unlocked_dependencies")}, (name, issues(report))
    deno_lock = ('{"version":"5","npm":{"lodash@4.17.10_@types+node@24.3.0":{"integrity":"sha512-AAAA"},'
                 '"left_pad@1.0.0":{"integrity":"sha512-BBBB"}}}')
    deno = case("deno-workspace", {
        "deno.json": '{"workspace":["./packages/*","./www/"],"imports":{"a":"npm:lodash@^4"}}',
        "deno.lock": deno_lock,
        "packages/app/deno.json": '{"imports":{"utils":"npm:lodash@^4"}}',
        "www/deno.json": '{"imports":{"pad":"npm:left_pad@^1"}}',
        "packages/app/tests/e2e/deno.json": '{"imports":{"utils":"npm:lodash@^4"}}',
    }, failed=partial)
    assert issues(deno) == {("packages/app/tests/e2e/deno.json", "unlocked_dependencies")}, issues(deno)
    assert {(f["file"], f["package"], f["installed_version"]) for f in dependencies(deno).values()} == {
        ("deno.lock", "lodash", "4.17.10")}
    assert {"pkg:npm/lodash@4.17.10", "pkg:npm/left_pad@1.0.0"} <= inventory("deno-workspace"), inventory("deno-workspace")
    members = case("deno-workspace-members", {"deno.json": '{"workspace":{"members":["www"]}}', "deno.lock": deno_lock,
                                              "www/deno.json": '{"imports":{"pad":"npm:left_pad@^1"}}'}, failed=())
    assert not members["diagnostics"] and not issues(members)
    report = case("deno-unlisted-member", {"deno.json": '{"workspace":["./www"]}', "deno.lock": deno_lock,
                                           "api/deno.json": '{"imports":{"pad":"npm:left_pad@^1"}}'}, failed=partial)
    assert issues(report) == {("api/deno.json", "unlocked_dependencies")}, issues(report)
    flutter_root = ("allprojects {\n    repositories {\n        google()\n    }\n}\nsubprojects {\n"
                    "    project.evaluationDependsOn(':app')\n}\n")
    assert not case("gradle-without-dependencies", {"android/build.gradle": flutter_root}, failed=())["diagnostics"]
    for name, body in [("gradle-apply-from", flutter_root + "apply from: 'deps.gradle'\n"),
                       ("gradle-apply-url", flutter_root + "apply from: 'https://example.com/deps.gradle'\n"),
                       ("gradle-dependencies-call", flutter_root + "project.dependencies.add('api', 'a:b:1.0')\n"),
                       ("gradle-platform", "dependencies {\n    implementation platform('a:bom:1.0')\n}\n")]:
        report = case(name, {"android/build.gradle": body}, failed=partial)
        assert issues(report) == {("android/build.gradle", "unlocked_dependencies")}, (name, issues(report))
    # Plugins, plugin checks and buildscript classpath entries are build tools, not shipped libraries.
    flutter_app = ("plugins {\n    id 'com.android.application'\n    id 'dev.flutter.flutter-gradle-plugin'\n}\n"
                   "subprojects {\n    afterEvaluate { project ->\n"
                   "        if (project.plugins.hasPlugin('com.android.library')) {}\n    }\n}\n"
                   "android {\n    dependenciesInfo {\n        includeInApk = false\n    }\n}\n"
                   "apply from: \"$flutterRoot/packages/flutter_tools/gradle/flutter.gradle\"\n"
                   "apply from: '../cargokit/plugin.gradle'\n")
    builder = ("buildscript {\n    dependencies {\n        classpath 'com.android.tools.build:gradle:7.3.0'\n"
               "        classpath \"org.jetbrains.kotlin:kotlin-gradle-plugin:$kotlin_version\"\n    }\n}\n"
               "allprojects {\n    dependencies {\n        implementation project(':core')\n"
               "        debugImplementation 'org.apache.logging.log4j:log4j-core:2.14.1'\n    }\n}\n")
    tools = case("gradle-build-tools", {"app/build.gradle": flutter_app, "lib/build.gradle": builder,
                                        "cargokit/plugin.gradle": "apply plugin: CargoKitPlugin\n"}, failed=())
    assert not tools["diagnostics"] and not issues(tools), issues(tools)
    assert {(f["file"], f["package"]) for f in dependencies(tools).values()} >= {
        ("lib/build.gradle", "org.apache.logging.log4j:log4j-core")}
    assert "pkg:maven/com.android.tools.build/gradle@7.3.0" in inventory("gradle-build-tools")

    # Versions managed by a remote parent or an imported BOM come from the snapshot's POM mirror.
    mirror = Path(os.environ["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"], "maven")

    def pom(body):
        return f"<project><modelVersion>4.0.0</modelVersion>{body}</project>\n"

    def managed(*deps):
        rows = "".join(f"<dependency><groupId>{g}</groupId><artifactId>{a}</artifactId><version>{v}</version>{extra}"
                       "</dependency>" for g, a, v, extra in deps)
        return f"<dependencyManagement><dependencies>{rows}</dependencies></dependencyManagement>"

    def uses(*names):
        rows = "".join(f"<dependency><groupId>{n.split(':')[0]}</groupId><artifactId>{n.split(':')[1]}</artifactId>"
                       "</dependency>" for n in names)
        return f"<dependencies>{rows}</dependencies>"

    databind, log4j = "com.fasterxml.jackson.core:jackson-databind", "org.apache.logging.log4j:log4j-core"
    bom = "<type>pom</type><scope>import</scope>"
    remote = {
        "org/acme/acme-parent/3/acme-parent-3.pom": pom(
            "<groupId>org.acme</groupId><artifactId>acme-parent</artifactId><version>3</version>"
            "<properties><databind.version>2.9.8</databind.version></properties>"
            + managed(("com.fasterxml.jackson.core", "jackson-databind", "${databind.version}", ""))),
        "org/acme/acme-bom/1/acme-bom-1.pom": pom(
            "<groupId>org.acme</groupId><artifactId>acme-bom</artifactId><version>1</version>"
            + managed(("org.apache.logging.log4j", "log4j-core", "2.14.1", ""))),
    }
    for path, body in remote.items():
        (mirror / path).parent.mkdir(parents=True, exist_ok=True)
        (mirror / path).write_text(body)
    root = pom("<parent><groupId>org.acme</groupId><artifactId>acme-parent</artifactId><version>3</version>"
               "<relativePath/></parent><artifactId>app</artifactId><version>1.0</version>"
               "<properties><bom.version>1</bom.version></properties>"
               + managed(("org.acme", "acme-bom", "${bom.version}", bom)) + uses(databind))
    module = pom("<parent><groupId>org.acme</groupId><artifactId>app</artifactId><version>1.0</version></parent>"
                 "<artifactId>core</artifactId>" + uses(log4j))
    resolved = case("maven-remote-managed", {"pom.xml": root, "core/pom.xml": module}, failed=())
    assert not resolved["diagnostics"] and not issues(resolved), issues(resolved)
    found = {(f["file"], f["package"], f["installed_version"]) for f in dependencies(resolved).values()}
    # Pinned-version controls: the same releases declared explicitly give the same findings.
    pin = lambda n, v: uses(n).replace("</artifactId></dependency>", f"</artifactId><version>{v}</version></dependency>")
    pinned = case("maven-pinned", {"pom.xml": pom("<groupId>org.acme</groupId><artifactId>app</artifactId>"
                                                  "<version>1.0</version>" + pin(databind, "2.9.8")),
                                   "core/pom.xml": pom("<groupId>org.acme</groupId><artifactId>core</artifactId>"
                                                       "<version>1.0</version>" + pin(log4j, "2.14.1"))}, failed=())
    assert found == {(f["file"], f["package"], f["installed_version"]) for f in dependencies(pinned).values()}
    assert {("pom.xml", databind, "2.9.8"), ("core/pom.xml", log4j, "2.14.1")} <= found, found
    # A BOM that isn't mirrored leaves the module's versions unresolved, with the file named.
    missing = case("maven-unmirrored-bom", {"pom.xml": root.replace("<bom.version>1<", "<bom.version>2<"),
                                            "core/pom.xml": module}, failed=partial)
    assert issues(missing) == {("core/pom.xml", "unlocked_dependencies")}, issues(missing)
    assert ("pom.xml", databind, "2.9.8") in {(f["file"], f["package"], f["installed_version"])
                                              for f in dependencies(missing).values()}
    shutil.rmtree(mirror)
    local = case("npm-local-paths", {"test/app/package.json": '{"dependencies":{"a":"../..","b":"file:../lib",'
                                                              '"c":"link:./vendor/c","d":"file:packages/d"}}'}, failed=())
    assert not local["diagnostics"] and not issues(local)
    for n, spec in enumerate(["../../..", "file:../lib.tgz", "file:/opt/lib", "link:~/lib", "file:../../../lib"]):
        report = case(f"npm-external-path-{n}", {"test/app/package.json": json.dumps({"dependencies": {"a": spec}})},
                      failed=partial)
        assert issues(report) == {("test/app/package.json", "unlocked_dependencies")}, (spec, issues(report))
    npm_app = '{"dependencies":{"lodash":"^4"}}'
    binary = case("bun-binary-lock", {"package.json": npm_app, "bun.lockb": "#!/usr/bin/env bun\nbun-lockfile-format-v0\n"},
                  failed=partial)
    assert issues(binary) == {("bun.lockb", "unsupported_dependency_file"), ("package.json", "unlocked_dependencies")}, \
        issues(binary)
    text = case("bun-text-lock", {"package.json": npm_app, "bun.lockb": "#!/usr/bin/env bun\n",
                                  "bun.lock": manifests["bun/bun.lock"]}, failed=())
    assert not text["diagnostics"] and not issues(text)
    pods = case("podfile-lock", {"Podfile.lock": "PODS:\n  - AFNetworking (2.5.1)\n\nDEPENDENCIES:\n"
                                                 "  - AFNetworking (= 2.5.1)\n\nCOCOAPODS: 1.11.3\n"}, failed=("deps",))
    assert {d["code"] for d in pods["diagnostics"]} == {"unsupported_input"}
    assert issues(pods) == {("Podfile.lock", "unsupported_dependency_file")}, issues(pods)
    netty = ("<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId><artifactId>b</artifactId><version>1</version>"
             "<dependencies><dependency><groupId>io.netty</groupId><artifactId>netty-codec-http</artifactId>"
             "<version>4.1.86.Final</version></dependency></dependencies></project>")
    shapes = case("upgrade-version-shapes", {
        "Gemfile.lock": gemfile_lock.replace("rack (2.0.5)", "actionpack (8.0.2)").replace("rack (= 2.0.5)", "actionpack (= 8.0.2)"),
        "requirements.txt": "pyyaml==5.3\n", "pom.xml": netty}, failed=())
    targets = {(f["package"], f["installed_version"], f.get("upgrade", {}).get("version")) for f in dependencies(shapes).values()}
    assert {t[:2] for t in targets} == {("actionpack", "8.0.2"), ("pyyaml", "5.3"),
                                        ("io.netty:netty-codec-http", "4.1.86.Final")}, targets
    for package, installed, target in targets:
        assert target and target.split(".")[0] == installed.split(".")[0], targets
        assert target.endswith(".Final") == installed.endswith(".Final"), targets
    cargo_lock = ('version = 3\n[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = ["regex"]\n'
                  '[[package]]\nname = "regex"\nversion = "1.5.4"\n'
                  'source = "registry+https://github.com/rust-lang/crates.io-index"\n')
    for requirement, expected, advice in [("1.5", "in_range", "The declared range accepts"),
                                          ("=1.5.4", "manifest_change_required", "Change the declared range")]:
        report = case(f"cargo-range-{expected}", {
            "Cargo.lock": cargo_lock,
            "Cargo.toml": f'[workspace]\nmembers = ["crates/*"]\n[workspace.dependencies]\nregex = "{requirement}"\n',
            "crates/app/Cargo.toml": '[package]\nname = "app"\nversion = "0.1.0"\n[dependencies]\nregex = { workspace = true }\n',
        }, failed=())
        rows = [f for f in report["findings"] if f.get("package") == "regex" and "upgrade" in f]
        assert rows and all(f["upgrade"]["manifest_compatibility"] == expected and f["remediation"].startswith(advice)
                            for f in rows), rows
    member = '[package]\nname = "app"\nversion = "0.1.0"\n[dependencies]\nregex = "1"\n'
    for name, workspace in [("excluded", 'members = ["crates/*"]\nexclude = ["crates/app"]'),
                            ("partial-glob", 'members = ["crates/a*"]')]:
        report = case(f"cargo-member-{name}", {"Cargo.lock": cargo_lock, "Cargo.toml": f"[workspace]\n{workspace}\n",
                                                "crates/app/Cargo.toml": member}, failed=partial)
        assert {d["code"] for d in report["diagnostics"]} == {"unresolved_dependency"}, name
    path_lock = (cargo_lock.replace('dependencies = ["regex"]\n', 'dependencies = ["ev", "regex"]\n', 1)
                 + '[[package]]\nname = "ev"\nversion = "0.6.0"\ndependencies = ["regex"]\n')
    vendored = '[package]\nname = "ev"\nversion = "0.6.0"\n[dependencies]\nregex = "1"\n'
    referencing = member + 'ev = { version = "0.6.0", path = "../../vendor/ev" }\n'
    for name, app, ev, failed in [("referenced", referencing, vendored, ()),
                                  ("other-version", referencing, vendored.replace("0.6.0", "0.7.0"), partial),
                                  ("unreferenced", member, vendored, partial)]:
        report = case(f"cargo-path-{name}", {"Cargo.lock": path_lock, "Cargo.toml": '[workspace]\nmembers = ["crates/app"]\n',
                                             "crates/app/Cargo.toml": app, "vendor/ev/Cargo.toml": ev}, failed=failed)
        assert issues(report) == ({("vendor/ev/Cargo.toml", "unlocked_dependencies")} if failed else set()), name
    bundle = ("GIT\n  remote: https://example.invalid/PRIVATE_SENTINEL.git\n  revision: abc\n  specs:\n    forked (0.1.0)\n"
              "      rack (>= 2.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    actionpack (8.0.2)\n"
              "      rack (>= 2.2.4)\n    pinned (1.0.0)\n      rack (= 2.2.4)\n    rack (2.2.4)\n"
              "    rails-html-sanitizer (1.4.3)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  actionpack (~> 8.0)\n  forked!\n"
              "  pinned\n  rails-html-sanitizer (= 1.4.3)\n\nBUNDLED WITH\n   2.6.2\n")
    report = case("gem-ranges", {"Gemfile.lock": bundle}, failed=())
    advice = {f["package"]: (f["dependency"]["kind"], f["upgrade"].get("manifest_compatibility"),
                             f["upgrade"].get("blocking_parents"), f["remediation"].split(".")[0])
              for f in report["findings"] if f["scope"] == "deps:acme/demo" and "upgrade" in f}
    assert advice == {
        "actionpack": ("direct", "in_range", [], "The declared range accepts this candidate"),
        "rails-html-sanitizer": ("direct", "manifest_change_required", [], "Change the declared range to allow this candidate and refresh the lockfile"),
        "rack": ("transitive", "unknown", ["pinned@1.0.0"], "Blocked by pinned@1"),
    }, advice
    def py_package(name, version, deps=""):
        return f'[[package]]\nname = "{name}"\nversion = "{version}"\n\n[package.dependencies]\n{deps}\n'
    poetry = "".join([py_package("requests", "2.31.0", 'urllib3 = ">=1.21.1,<3"\nidna = ">=2.5,<3.7"'),
                      py_package("urllib3", "2.0.6"), py_package("idna", "3.4"), py_package("jinja2", "3.1.2")])
    pyproject = '[tool.poetry.dependencies]\npython = "^3.9"\nrequests = "^2.31"\nJinja2 = "3.1.2"\n'
    uv = ('version = 1\n\n[[package]]\nname = "app"\nversion = "0.1.0"\nsource = { virtual = "." }\n'
          'dependencies = [{ name = "jinja2" }, { name = "requests" }]\n\n[package.metadata]\n'
          'requires-dist = [{ name = "jinja2", specifier = "==3.1.2" }, { name = "requests", specifier = ">=2.31,<3" }]\n'
          + "".join(f'\n[[package]]\nname = "{n}"\nversion = "{v}"\nsource = {{ registry = "https://pypi.org/simple" }}\n{d}'
                    for n, v, d in [("requests", "2.31.0", 'dependencies = [{ name = "idna" }, { name = "urllib3" }]\n'),
                                    ("urllib3", "2.0.6", ""), ("idna", "3.4", ""), ("jinja2", "3.1.2", "")]))
    def direct(parents):
        return {"requests": ("direct", "in_range", parents, "The declared range accepts this candidate"),
                "jinja2": ("direct", "manifest_change_required", parents,
                           "Change the declared range to allow this candidate and refresh the lockfile")}
    for name, files, transitive in [
        ("poetry", {"pyproject.toml": pyproject, "poetry.lock": poetry},
         {"urllib3": ("transitive", "unknown", [], "All locked parent ranges accept this candidate"),
          "idna": ("transitive", "unknown", ["requests@2.31.0"], "Blocked by requests@2")}),
        ("uv", {"pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\n', "uv.lock": uv},
         {"urllib3": ("transitive", "unknown", None, "Update requests@2"),
          "idna": ("transitive", "unknown", None, "Update requests@2")}),
    ]:
        report = case(f"pypi-ranges-{name}", files, failed=())
        advice = {f["package"].lower(): (f["dependency"]["kind"], f["upgrade"].get("manifest_compatibility"),
                                         f["upgrade"].get("blocking_parents"), f["remediation"].split(".")[0])
                  for f in report["findings"] if f["scope"] == "deps:acme/demo" and "upgrade" in f}
        assert advice == direct([] if name == "poetry" else None) | transitive, (name, advice)
    npm_member = json.dumps({"name": "a", "version": "1.0.0", "dependencies": {"lodash": "^4.17.0"}})
    npm_lock = json.dumps({"name": "root", "lockfileVersion": 3, "packages": {
        "": {"name": "root", "workspaces": ["packages/*", "tools/cli/"]},
        "packages/a": {"name": "a", "version": "1.0.0", "dependencies": {"lodash": "^4.17.0"}},
        "node_modules/a": {"resolved": "packages/a", "link": True},
        "node_modules/lodash": {"version": "4.17.20"}}})
    bun_lock = ('{\n  "lockfileVersion": 1,\n  "workspaces": {\n    "": { "name": "root" },\n'
                '    "packages/a": { "name": "a", "dependencies": { "lodash": "^4.17.0" } },\n  },\n'
                '  "packages": {\n    "a": ["a@workspace:packages/a"],\n'
                '    "lodash": ["lodash@4.17.20", "", {}, "sha512-x"],\n  }\n}\n')
    pnpm_lock = ("lockfileVersion: '9.0'\n\nimporters:\n\n  .: {}\n\n  packages/a:\n    dependencies:\n"
                 "      lodash:\n        specifier: ^4.17.0\n        version: 4.17.20\n\npackages:\n\n"
                 "  lodash@4.17.20:\n    resolution: {integrity: sha512-x}\n\nsnapshots:\n\n  lodash@4.17.20: {}\n")
    uv_root = '[project]\nname = "root"\nversion = "0.1.0"\n[tool.uv.workspace]\nmembers = ["backend"]\n'
    uv_member = '[project]\nname = "backend"\nversion = "0.1.0"\ndependencies = ["requests>=2.31,<3"]\n'
    uv_ws = uv.replace('{ virtual = "." }', '{ editable = "backend" }').replace('name = "app"', 'name = "backend"')
    for name, files, gap in [
        ("npm", {"package-lock.json": npm_lock, "packages/a/package.json": npm_member, "tools/cli/package.json": npm_member}, None),
        ("bun", {"bun.lock": bun_lock, "packages/a/package.json": npm_member}, None),
        ("pnpm", {"pnpm-lock.yaml": pnpm_lock, "pnpm-workspace.yaml": "packages:\n  - 'packages/**'\n",
                  "packages/a/package.json": npm_member}, None),
        ("pnpm-unlisted", {"pnpm-lock.yaml": pnpm_lock, "pnpm-workspace.yaml": "packages:\n  - 'packages/**'\n",
                           "packages/b/package.json": npm_member}, "packages/b"),
        ("npm-negated", {"package-lock.json": npm_lock.replace('"tools/cli/"', '"!packages/a"'), "packages/a/package.json": npm_member}, "packages/a"),
        ("npm-unlisted", {"package-lock.json": npm_lock, "other/package.json": npm_member}, "other"),
        ("uv", {"pyproject.toml": uv_root, "uv.lock": uv_ws, "backend/pyproject.toml": uv_member}, None),
        ("uv-unlisted", {"pyproject.toml": uv_root.replace("backend", "api"), "uv.lock": uv_ws, "backend/pyproject.toml": uv_member}, "backend"),
    ]:
        root_manifest = {"package.json": json.dumps({"name": "root", "workspaces": ["packages/*", "tools/cli/"]})}
        if name.startswith("pnpm"):
            root_manifest = {"package.json": json.dumps({"name": "root"})}
        elif name == "npm-negated":
            root_manifest = {"package.json": json.dumps({"name": "root", "workspaces": {"packages": ["packages/*", "!packages/a"]}})}
        files = (root_manifest if "pyproject.toml" not in files else {}) | files
        report = case(f"workspace-member-{name}", files, failed=partial if gap else ())
        codes = {d["code"] for d in report["diagnostics"]}
        assert codes == ({"unresolved_dependency"} if gap else set()), (name, codes)
        assert any(f.get("package") in ("lodash", "requests") for f in report["findings"]), name
    print("Workspace members: npm, bun, pnpm and uv members locked by the root lockfile, with negated and unlisted controls")
    nuget_lock = json.dumps({"version": 1, "dependencies": {"net8.0": {
        "Newtonsoft.Json": {"type": "Direct", "requested": "[12.0.1, 12.0.1]", "resolved": "12.0.1", "contentHash": "x"},
        "core": {"type": "Project", "dependencies": {"Newtonsoft.Json": "[12.0.1, )"}}}}})
    csproj = '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="{}"/>' \
             '<ProjectReference Include="../Core/Core.csproj"/></ItemGroup></Project>'
    core = '<Project Sdk="Microsoft.NET.Sdk"></Project>'
    nuget = case("nuget-project-references", {"Api/packages.lock.json": nuget_lock, "Api/Api.csproj": csproj.format("[12.0.1]"),
                                              "Core/Core.csproj": core}, failed=())
    assert {(f["file"], f["installed_version"]) for f in nuget["findings"] if f.get("package", "").lower() == "newtonsoft.json"} \
        == {("Api/packages.lock.json", "12.0.1"), ("Api/Api.csproj", "12.0.1")}, nuget["findings"]
    variable = case("nuget-variable-locked", {"Api/packages.lock.json": nuget_lock, "Api/Api.csproj": csproj.format("$(JsonVersion)"),
                                              "Core/Core.csproj": core}, failed=())
    assert any(f["file"] == "Api/packages.lock.json" for f in variable["findings"] if f["scope"].startswith("deps"))
    for name, files in [("range", {"Api/Api.csproj": csproj.format("[12.0.1, 13.0.0]"), "Core/Core.csproj": core}),
                        ("variable-unlocked", {"Api/packages.lock.json": nuget_lock.replace("Newtonsoft.Json", "Other.Package"),
                                               "Api/Api.csproj": csproj.format("$(JsonVersion)"), "Core/Core.csproj": core}),
                        ("versioned-project", {"Api/packages.lock.json": nuget_lock.replace('"Project"', '"Projekt"'),
                                               "Api/Api.csproj": csproj.format("12.0.1"), "Core/Core.csproj": core})]:
        control = case(f"nuget-{name}", files, failed=partial)
        assert issues(control) and all(f.startswith("Api/") for f, _ in issues(control)), (name, issues(control))
    print("NuGet: lockfile project references and lock-resolved project file versions; [x] is exact; ranges stay gaps")
    uv_dynamic = ('version = 1\nrevision = 3\nrequires-python = ">=3.11"\n\n[manifest]\nmembers = ["backend", "root"]\n\n'
                  '[[package]]\nname = "root"\nsource = { editable = "." }\ndependencies = [{ name = "backend" }]\n\n'
                  '[[package]]\nname = "backend"\nsource = { editable = "backend" }\ndependencies = [{ name = "requests" }]\n\n'
                  '[[package]]\nname = "requests"\nversion = "2.21.0"\nsource = { registry = "https://pypi.org/simple" }\n')
    dynamic_files = {"pyproject.toml": uv_root.replace('version = "0.1.0"', 'dynamic = ["version"]'),
                     "backend/pyproject.toml": uv_member.replace('version = "0.1.0"', 'dynamic = ["version"]')}
    dynamic = case("uv-dynamic-members", dynamic_files | {"uv.lock": uv_dynamic}, failed=())
    assert inventory("uv-dynamic-members") == {"pkg:pypi/requests@2.21.0"}, inventory("uv-dynamic-members")
    assert any(f.get("package") == "requests" and f["file"] == "uv.lock" for f in dynamic["findings"])
    for name, lock in [("outside", uv_dynamic.replace('editable = "backend"', 'editable = "../backend"')),
                       ("registry", uv_dynamic.replace('{ editable = "backend" }', '{ registry = "https://pypi.org/simple" }'))]:
        control = case(f"uv-versionless-{name}", dynamic_files | {"uv.lock": lock}, failed=partial)
        assert issues(control) == {("uv.lock", "unlocked_dependencies")}, (name, issues(control))
    print("uv: dynamic-version workspace members are project code; versionless outside or registry packages stay gaps")
    alias_lock = ("lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      old-lodash:\n"
                  "        specifier: npm:lodash@4.17.10\n        version: lodash@4.17.10\n      wrapper:\n"
                  "        specifier: 1.0.0\n        version: 1.0.0\n\npackages:\n\n"
                  "  lodash@4.17.10:\n    resolution: {integrity: sha512-AAAA}\n\n"
                  "  lodash@4.17.11:\n    resolution: {integrity: sha512-BBBB}\n\n"
                  "  wrapper@1.0.0:\n    resolution: {integrity: sha512-CCCC}\n\nsnapshots:\n\n"
                  "  lodash@4.17.10: {}\n\n  lodash@4.17.11: {}\n\n"
                  "  wrapper@1.0.0:\n    dependencies:\n      inner-lodash: lodash@4.17.11\n")
    alias_app = json.dumps({"name": "app", "dependencies": {"wrapper": "1.0.0", "old-lodash": "npm:lodash@4.17.10"}})
    aliased = case("pnpm-aliases", {"package.json": alias_app, "pnpm-lock.yaml": alias_lock}, failed=())
    kinds = {(f["installed_version"], f["dependency"]["kind"], tuple(f["dependency"].get("path", [])))
             for f in aliased["findings"] if f.get("package") == "lodash"}
    assert kinds == {("4.17.10", "direct", ("lodash@4.17.10",)),
                     ("4.17.11", "transitive", ("wrapper@1.0.0", "lodash@4.17.11"))}, kinds
    print("pnpm aliases: direct alias and aliased snapshot dependency keep their kind and path")
    tarball = "https://codeload.github.com/acme/widget/tar.gz/779219540f66cecaa159da32b3b8936697ba10a7"
    git_lock = ("lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      lodash:\n"
                "        specifier: 4.17.10\n        version: 4.17.10\n      widget:\n"
                "        specifier: github:acme/widget#779219540f66cecaa159da32b3b8936697ba10a7\n"
                f"        version: {tarball}\n\npackages:\n\n"
                "  lodash@4.17.10:\n    resolution: {integrity: sha512-AAAA}\n\n"
                f"  widget@{tarball}:\n    resolution: {{gitHosted: true, integrity: sha512-BBBB, tarball: {tarball}}}\n"
                f"    version: 1.0.9\n\nsnapshots:\n\n  lodash@4.17.10: {{}}\n\n  widget@{tarball}: {{}}\n")
    git_app = json.dumps({"dependencies": {"lodash": "4.17.10", "widget": "github:acme/widget#779219540f66cecaa159da32b3b8936697ba10a7"}})
    git_dep = case("pnpm-git-dependency", {"package.json": git_app, "pnpm-lock.yaml": git_lock}, failed=partial)
    assert {d["code"] for d in git_dep["diagnostics"]} == {"unsupported_input"}, git_dep["diagnostics"]
    assert issues(git_dep) == {("pnpm-lock.yaml", "unsupported_dependency_file")}, issues(git_dep)
    assert any(f.get("package") == "lodash" for f in git_dep["findings"])
    print("Git dependencies: a Git-sourced pnpm package is a named gap, not missing advisory data")
    def bun_path_lock(spec, nested="1.7.21"):
        return ('{\n  "lockfileVersion": 1,\n  "workspaces": {\n    "": {\n      "name": "assets",\n'
                f'      "dependencies": {{ "lodash": "4.17.20", "phoenix": "{spec}" }},\n    }},\n  }},\n'
                '  "packages": {\n    "lodash": ["lodash@4.17.20", "", {}, "sha512-x"],\n\n'
                f'    "phoenix": ["phoenix@{spec}", {{}}],\n\n'
                f'    "lodash/phoenix": ["phoenix@{nested}", "", {{}}, "sha512-y"],\n  }}\n}}\n')
    for spec, gap in [("file:../deps/phoenix", None), ("link:../deps/phoenix", None),
                      ("file:../../phoenix", "unlocked_dependencies"), ("file:../phoenix.tgz", "unlocked_dependencies"),
                      ("link:../../phoenix", "unsupported_dependency_file")]:
        files = {"assets/package.json": json.dumps({"dependencies": {"lodash": "4.17.20", "phoenix": spec}}),
                 "assets/bun.lock": bun_path_lock(spec)}
        report = case("bun-path-" + spec.replace("/", "_"), files, failed=partial if gap else ())
        found = issues(report)
        assert found == ({("assets/bun.lock", gap)} if gap else set()), (spec, found)
        assert any(f.get("package") == "lodash" for f in report["findings"]), spec
    git = case("bun-path-and-git", {"assets/package.json": json.dumps({"dependencies": {"phoenix": "file:../deps/phoenix"}}),
                                    "assets/bun.lock": bun_path_lock("file:../deps/phoenix", "github:acme/phoenix#0123abc")},
               failed=partial)
    assert issues(git) == {("assets/bun.lock", "unlocked_dependencies"), ("assets/bun.lock", "unsupported_dependency_file")}, \
        issues(git)
    print("Bun path dependencies: in-repository file: and link: entries, with outside, tarball and Git controls")
    print("Upgrade candidates: four-part RubyGems, two-part PyPI and Maven .Final versions, Cargo workspace, Bundler, Poetry and uv ranges, with recheck parity")
    print("Coverage gaps: unread lockfiles and unlocked declarations, with locked and unrelated controls")

    unsafe = Path("unsafe")
    unsafe.mkdir()
    (unsafe / "package.json").symlink_to("../repo/node/package.json")
    (unsafe / "composer.json").write_bytes(b" " * (1024 * 1024 + 1))
    limited = scan("limited", "sbom", unsafe, failed=("sbom",))
    assert {d["code"] for d in limited["diagnostics"]} == {"resource_limit"}
    assert not inventory("limited")
