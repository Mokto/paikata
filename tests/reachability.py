"""Synthetic package-use controls with real scanners. No fixture is executed."""

import json
import os
import subprocess
import tempfile
from pathlib import Path

GIT = "/test-python/bin/git" if Path("/test-python/bin/git").is_file() else "git"


def recovered(data):
    return sorted(r["line"] for r in data["findings"]
                  if r["rule_id"] == "js-dynamic-function" and r["file"] == "app/overloads.ts")


def scan(out, *args, **env):
    subprocess.run(["paikata", "scan", repo, "--offline", "--target", "acme/demo", "--out", out, *args],
                   env={**os.environ, **env}, check=True)
    return json.loads((out / "findings.json").read_text())


with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    repo = root / "repo"
    subprocess.run([GIT, "init", "-q", "--template=", repo], check=True)
    for project in ("app", "unused", "other"):
        base = repo / project
        base.mkdir()
        (base / "go.mod").write_text(f"""module example.invalid/{project}

go 1.22

require github.com/golang-jwt/jwt/v4 v4.0.0
""")
        deps = {"lodash": "^4.17.10" if project == "app" else "4.17.10", "validator": "13.6.0"}
        if project != "unused":
            (base / "package.json").write_text(json.dumps({"dependencies": deps}))
        (base / "package-lock.json").write_text(json.dumps({
            "name": project, "lockfileVersion": 3,
            "packages": {"": {"dependencies": deps},
                         "node_modules/lodash": {"version": "4.17.10"},
                         "node_modules/validator": {"version": "13.6.0"}},
        }))
        (base / "requirements.txt").write_text("PyYAML==5.3.1\nnumpy==1.16.0\npillow==9.5.0\n")
        (base / "Cargo.toml").write_text(f'[package]\nname = "{project}"\nversion = "1.0.0"\n'
                                        '[dependencies]\nammonia = "=2.0.0"\n')
        (base / "Cargo.lock").write_text(
            f'version = 3\n[[package]]\nname = "{project}"\nversion = "1.0.0"\ndependencies = ["ammonia"]\n'
            '[[package]]\nname = "ammonia"\nversion = "2.0.0"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n')

    (repo / "app/main.py").write_text("from yaml import full_load as read\nif enabled:\n"
                                      "    import numpy as np\n    np.load(data)\nread('PRIVATE_SENTINEL')\n")
    (repo / "other/main.py").write_text("import yaml\ngetattr(yaml, name)\nyaml.safe_load(data)\nimport numpy\n")
    (repo / "app/font.py").write_text("from PIL.ImageFont import truetype as load\nload(path, 12)\n")
    (repo / "other/font.py").write_text("import PIL.Image as other\nother.truetype(path, 12)\n")
    (repo / "unused/yaml.py").write_text("def full_load(data): return data\n")
    (repo / "unused/main.py").write_text("import yaml\nyaml.full_load(data)\n")
    (repo / "app/Cargo.toml").write_text(
        '[workspace]\nmembers = ["members/*"]\nexclude = ["members/aaa"]\n'
        '[workspace.dependencies]\nfilter-html = { package = "ammonia", version = "=2.0.0" }\n')
    for member in ("app", "aaa"):
        base = repo / "app/members" / member
        base.mkdir(parents=True)
        (base / "Cargo.toml").write_text(
            f'[package]\nname = "{member}"\nversion = "1.0.0"\n' +
            ('[features]\nhtml = ["dep:filter-html"]\n[target.\'cfg(unix)\'.dependencies]\n'
             'filter-html = { workspace = true, optional = true }\n' if member == "app" else ""))
        (base / "lib.rs").write_text('fn f(){ use filter_html::clean as tidy;\n tidy("PRIVATE_SENTINEL"); }\n')
    (repo / "other/lib.rs").write_text('extern crate ammonia;\nfn f(){ println!("{}", ammonia::is_html("fixture")); }\n')
    (repo / "unused/lib.rs").write_text('mod ammonia {}\nfn f(){ ammonia::clean("fixture"); }\n')
    (repo / "app/more.js").write_text('import merge from "lodash/merge.js";\n'
                                      'import { defaultsDeep, omit } from "lodash";\n'
                                      'import { isURL as check } from "validator";\n'
                                      'merge(a, b);\n defaultsDeep(a, b);\n omit(a, keys);\n check(url);\n')

    (repo / "other/length.js").write_text('import { isLength as valid } from "validator";\nvalid(input);\n')
    for folder, alternate in (("same", "load"), ("mixed", "safe_load")):
        base = repo / folder
        base.mkdir()
        (base / "requirements.txt").write_text("PyYAML==3.13\n")
        (base / "main.py").write_text("try:\n    from yaml import load as read\nexcept ImportError:\n"
                                      f"    from yaml import {alternate} as read\nread(data)\n")

    web = repo / "web"
    (web / "src").mkdir(parents=True)
    (web / "composer.json").write_text(json.dumps({
        "require": {"symfony/http-foundation": "^5.4", "guzzlehttp/psr7": "1.6.0", "acme/pinned": "1.0.0"},
        "require-dev": {"twig/twig": "1.38.0"}}))
    (web / "composer.lock").write_text(json.dumps({"packages": [
        {"name": "symfony/http-foundation", "version": "v5.4.45", "require": {"symfony/mime": "^4.4|^5.0"},
         "autoload": {"psr-4": {"Symfony\\Component\\HttpFoundation\\": ""}}},
        {"name": "symfony/mime", "version": "v5.4.45", "autoload": {"psr-4": {"Symfony\\Component\\Mime\\": ""}}},
        {"name": "acme/pinned", "version": "1.0.0", "require": {"symfony/mime": "5.4.45", "php": ">=8.1"}},
        {"name": "guzzlehttp/psr7", "version": "1.6.0",
         "autoload": {"psr-4": {"GuzzleHttp\\Psr7\\": "src/"}, "files": ["src/functions_include.php"]}},
    ], "packages-dev": [{"name": "twig/twig", "version": "v1.38.0",
                         "autoload": {"psr-0": {"Twig_": "lib/"}, "psr-4": {"Twig\\": "src/"}}}]}))
    (web / "src/Controller.php").write_text("""<?php
namespace App;
use Symfony\\Component\\HttpFoundation\\Request;
use GuzzleHttp\\Psr7;
final class Controller {
    public function show(Psr7\\Uri $uri): string {
        $request = Request::createFromGlobals();
        return 'PRIVATE_SENTINEL new \\Twig_Environment()';
    }
}
""")
    for folder in ("vendor/twig", "legacy"):
        (web / folder).mkdir(parents=True)
        (web / folder / "boot.php").write_text("<?php\n$twig = new \\Twig_Environment();\n")
    (web / "legacy/composer.json").write_text('{"name":"acme/legacy"}')

    nested = repo / "app/nested"
    nested.mkdir()
    lock = json.loads(Path("/fixtures/transitive/package-lock.json").read_bytes())
    packages = lock["packages"]
    parent = packages["node_modules/@fixture/parent"]["dependencies"]
    parent.update({"alias": "npm:fixture-lib@1.0.0", "plugin": "1.0.0"})
    packages["node_modules/@fixture/parent/node_modules/plugin"] = {
        "version": "1.0.0", "peerDependencies": {"lodash": "4.17.10"},
        "peerDependenciesMeta": {"lodash": {"optional": True}},
    }
    packages["node_modules/alias"] = {"name": "fixture-lib", "version": "1.0.0"}
    packages["node_modules/tool"] = {"version": "1.0.0", "workspaces": ["packages/*"]}
    packages[""]["devDependencies"] = {"tool": "1.0.0"}
    packages[""]["dependencies"]["lodash"] = "^4.17.21"
    packages["node_modules/@fixture/parent/node_modules/lodash"] = packages["node_modules/lodash"]
    packages["node_modules/lodash"] = {"version": "4.17.21"}
    (nested / "package-lock.json").write_text(json.dumps(lock))
    (nested / "package.json").write_text(json.dumps({
        **packages[""], "overrides": {"alias": "npm:fixture-lib@1"},
    }))
    (nested / "index.js").write_text('const lib = require("lodash"); lib.template();')
    (repo / "app/main.go").write_text('''package app
import . "github.com/golang-jwt/jwt/v4"
func use() { Parse("PRIVATE_SENTINEL", nil) }
''')
    (repo / "app/view.tsx").write_text('''import { template as render } from "lodash";
export const view = () => <div>{render("PRIVATE_SENTINEL")}</div>;
''')
    (repo / "app/preact.jsx").write_text('''export const Link = () => (
  <a class="brand" href="/?utm_source=demo&utm_medium=referral">Home &amp; Terms & more</a>
);
''')
    (repo / "app/types.ts").write_text('export type * from "lodash";\nexport type * as Types from "./overloads";\n')
    overloads = repo / "app/overloads.ts"
    source = """new Function(first)
export interface Select {
  <T extends object, K extends keyof T>(value: T, keys: K[]): [Pick<T, K>, Omit<T, K>]

  <T extends object, K extends Filter<keyof T>>(value: T, keys: K): [T, T]
}
new Function(second)
"""
    overloads.write_text(source)
    (repo / "z-last.js").write_text("export const compile = (code) => new Function(code);\n")
    second = repo / "other/overloads.ts"
    second.write_text("\n" + source)
    (repo / "other/lib.cjs").write_text('var lib = require("lodash"); lib.zip();')
    (repo / "other/dot.go").write_text('''package other
import . "github.com/golang-jwt/jwt/v4"
func test() { Other() }
''')
    (repo / "other/lib.go").write_text('''package other
import "github.com/golang-jwt/jwt/v4"
func use(jwt client) { jwt.Parse() }
''')
    (repo / "unused/lib.ts").write_text('''import type { Template } from "lodash";
// import { template } from "lodash";
const s = 'require("lodash").template()';
''')
    big = "/* " + "x" * (1 << 20) + " */\n"
    (repo / "unused/.pnp.cjs").write_text(big)
    (repo / "unused/.yarn/releases").mkdir(parents=True)
    (repo / "unused/.yarn/releases/yarn-4.1.0.cjs").write_text(big)
    for folder in ("node_modules", "vendor", ".yarn", "child"):
        tree = repo / "unused" / folder
        tree.mkdir(exist_ok=True)
        (tree / "child.js").write_text('import _ from "lodash"; _.template();')
        if folder == "child":
            (tree / "package.json").write_text('{"name":"child"}')
            (tree / "pyproject.toml").write_text('[project]\nname = "child"\n')
            (tree / "child.py").write_text("import numpy\nnumpy.load(data)\n")
    subprocess.run([GIT, "add", "."], cwd=repo, check=True)
    subprocess.run([GIT, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                    "-c", "commit.gpgsign=false", "commit", "-qm", "static imports"], cwd=repo, check=True)
    out = root / "source"
    probe = root / "probe"
    probe.write_text("""#!/bin/sh
set -eu
ts=0
py=0
repair=0
for arg do
    case "$arg" in */repaired*.ts) repair=$((repair+1));; *.ts) ts=$((ts+1));; *.py) py=$((py+1));; esac
done
echo "$ts:$py:$repair" >> "$COUNTS"
if [ "$repair" -gt 1 ] && [ "$OMIT" = 1 ]; then
    printf '{"results":[],"errors":[],"paths":{"scanned":["%s"]}}' "$arg"
    exit 0
fi
exec opengrep "$@"
""")
    probe.chmod(0o700)
    counts = root / "counts"
    report = scan(out, "--metrics", OPENGREP_BIN=str(probe), COUNTS=str(counts), OMIT="0")
    assert not counts.exists()
    # A CJS shebang leaves JS/TS discovery and batched repair to Opengrep.
    cli = repo / "cli.cjs"
    cli.write_text("#!/usr/bin/env node\n")
    reference = root / "reference"
    external = scan(reference, OPENGREP_BIN=str(probe), COUNTS=str(counts), OMIT="0")
    assert counts.read_text().splitlines() == ["0:0:0", "0:0:2"], counts.read_text()
    assert not external["failed_scopes"]
    # Opengrep appends the two repaired matches; native analysis keeps them in file order.
    repaired = [i for i, r in enumerate(report["findings"]) if r["rule_id"] == "js-dynamic-function"
                and (r["file"], r["line"]) in {("app/overloads.ts", 7), ("other/overloads.ts", 8)}]
    assert len(repaired) == 2
    last = max(i for i, r in enumerate(report["findings"]) if r["scope"] == "sast:acme/demo")
    counts.unlink()
    fallback = root / "fallback"
    scan(fallback, OPENGREP_BIN=str(probe), COUNTS=str(counts), OMIT="1")
    assert counts.read_text().splitlines() == ["0:0:0", "0:0:2", "0:0:1", "0:0:1"], counts.read_text()
    for name in ("findings.json", "findings.sarif"):
        assert (fallback / name).read_bytes() == (reference / name).read_bytes()
        native = json.loads((out / name).read_bytes())
        rows = native["findings"] if name == "findings.json" else native["runs"][0]["results"]
        first, second_match = repaired
        rows.insert(last, rows.pop(second_match))
        rows.insert(last - 1, rows.pop(first))
        assert native == json.loads((reference / name).read_bytes())
    cli.unlink()
    assert not report["failed_scopes"], report["failed_scopes"]
    assert overloads.read_text() == source
    assert recovered(report) == [1, 7]
    assert second.read_text() == "\n" + source
    assert sorted(r["line"] for r in report["findings"]
                  if r["rule_id"] == "js-dynamic-function" and r["file"] == "other/overloads.ts") == [2, 8]
    assert 'stage="reachability"' in (out / "metrics.prom").read_text()
    sarif = json.loads((out / "findings.sarif").read_text())["runs"][0]["results"]
    props = {r["partialFingerprints"]["wipSec/v1"]: r["properties"] for r in sarif}
    for path in out.iterdir():
        assert b"PRIVATE_SENTINEL" not in path.read_bytes()

    occurrences = [r for r in report["findings"] if r.get("file") in {
        "app/package-lock.json", "unused/package-lock.json", "other/package-lock.json"
    } and "CVE-2019-10744" in r.get("ids", [])]
    assert len(occurrences) == len({r["fingerprint"] for r in occurrences}) == 3
    assert len({r["issue_id"] for r in occurrences}) == 1
    for row in occurrences:
        assert {s["tool"] for s in row["sources"]} == {"trivy", "osv-scanner"}
        assert row["sources"] == props[row["fingerprint"]]["sources"]
        assert row["dependency"]["kind"] == "direct" and row["remediation"]
    cases = {}
    nested_versions = set()
    for row in report["findings"]:
        if row["scope"] != "deps:acme/demo":
            continue
        if row.get("package") == "lodash" and "upgrade" in row:
            expected = {"app/package-lock.json": "in_range", "other/package-lock.json": "manifest_change_required"}
            assert row["upgrade"] == props[row["fingerprint"]]["upgrade"]
            is_nested = row["file"] == "app/nested/package-lock.json"
            if is_nested:
                nested_versions.add(row["installed_version"])
            if is_nested and row["installed_version"] == "4.17.10":
                assert row["dependency"]["kind"] == "transitive"
                assert row["upgrade"]["blocking_parents"] == ["@fixture/parent@1.0.0", "plugin@1.0.0"]
                assert "Blocked by @fixture/parent@1.0.0, plugin@1.0.0" in row["remediation"]
            else:
                if is_nested:
                    assert row["dependency"]["kind"] == "direct"
                    expected[row["file"]] = "in_range"
                assert row["upgrade"].get("blocking_parents") == ([] if row["file"] in expected else None)
            assert row["upgrade"]["manifest_compatibility"] == expected.get(row["file"], "unknown")
        evidence = row["reachability"]
        assert evidence == props[row["fingerprint"]]["reachability"]
        for advisory in row["ids"]:
            cases[row["file"], advisory] = evidence
    assert nested_versions == {"4.17.10", "4.17.21"}
    php = {}
    for row in report["findings"]:
        if row.get("file") == "web/composer.lock":
            php.setdefault(row["package"], []).append(row["reachability"])
    assert set(php) == {"symfony/http-foundation", "symfony/mime", "guzzlehttp/psr7", "twig/twig"}, set(php)
    assert all(e == {"level": "unknown"} for e in php["symfony/mime"])
    upgrades = {}
    for row in report["findings"]:
        if row.get("file") == "web/composer.lock" and "upgrade" in row:
            assert row["upgrade"] == props[row["fingerprint"]]["upgrade"]
            upgrades.setdefault(row["package"], set()).add((json.dumps(row["upgrade"]), row["remediation"]))
    assert set(upgrades) == {"symfony/http-foundation", "symfony/mime"}, upgrades
    (direct, advice), = upgrades["symfony/http-foundation"]
    assert json.loads(direct)["manifest_compatibility"] == "in_range" and json.loads(direct)["version"].startswith("5.4.")
    assert advice.startswith("The declared range accepts this candidate.")
    (transitive, advice), = upgrades["symfony/mime"]
    assert json.loads(transitive)["blocking_parents"] == ["acme/pinned@1.0.0"], transitive
    assert advice.startswith("Blocked by acme/pinned@1.0.0.")
    assert all(e == dict(level="package_call", file="web/src/Controller.php", line=7)
               for e in php["symfony/http-foundation"])
    assert all(e == dict(level="imported", file="web/src/Controller.php", line=4) for e in php["guzzlehttp/psr7"])
    assert all(e == {"level": "unknown"} for e in php["twig/twig"])
    go, js = "GO-2024-3250", "GHSA-35jh-r3h4-6jhm"
    assert cases["app/go.mod", go] == dict(level="affected_call", symbol="Parse", file="app/main.go", line=3)
    assert cases["app/go.mod", "GO-2025-3553"]["level"] == "package_call"
    assert cases["app/package-lock.json", js] == dict(level="affected_call", symbol="template", file="app/view.tsx", line=2)
    assert cases["app/package-lock.json", "GHSA-29mw-wpgm-hmr9"]["level"] == "package_call"
    assert cases["other/package-lock.json", js]["level"] == "package_call"
    assert cases["app/nested/package-lock.json", js] == {"level": "unknown"}
    assert cases["other/go.mod", go]["level"] == "imported"
    assert cases["unused/package-lock.json", js] == cases["unused/go.mod", go] == {"level": "unknown"}

    for advisory, symbol, line in [
        ("GHSA-4xc9-xhrj-v574", "merge", 4), ("GHSA-jf85-cpcp-j695", "defaultsDeep", 5),
        ("GHSA-xxjr-mmjv-4gpg", "omit", 6), ("GHSA-9965-vmph-33xx", "isURL", 7),
    ]:
        assert cases["app/package-lock.json", advisory] == dict(
            level="affected_call", symbol=symbol, file="app/more.js", line=line)
    for manifest, advisory, symbol, source, line, other in [
        ("requirements.txt", "GHSA-8q59-q68h-6hv4", "full_load", "main.py", 5, "package_call"),
        ("requirements.txt", "GHSA-9fq2-x9r6-wfmf", "load", "main.py", 4, "imported"),
        ("requirements.txt", "GHSA-8ghj-p4vj-mr35", "truetype", "font.py", 2, "package_call"),
        ("Cargo.lock", "RUSTSEC-2019-0001", "clean", "members/app/lib.rs", 2, "package_call"),
    ]:
        assert cases["app/" + manifest, advisory] == dict(
            level="affected_call", symbol=symbol, file="app/" + source, line=line)
        assert cases["other/" + manifest, advisory]["level"] == other
        assert cases["unused/" + manifest, advisory] == {"level": "unknown"}
    assert cases["app/Cargo.lock", "RUSTSEC-2021-0074"]["level"] == "package_call"
    assert cases["other/package-lock.json", "GHSA-vghf-hv5q-vc2g"] == dict(
        level="affected_call", symbol="isLength", file="other/length.js", line=2)
    assert cases["app/package-lock.json", "GHSA-vghf-hv5q-vc2g"]["level"] == "package_call"
    assert cases["same/requirements.txt", "GHSA-rprw-h62v-c2w7"] == dict(
        level="affected_call", symbol="load", file="same/main.py", line=5)
    assert cases["mixed/requirements.txt", "GHSA-rprw-h62v-c2w7"] == dict(
        level="package_call", file="mixed/main.py", line=5)

    sha = subprocess.check_output([GIT, "rev-parse", "HEAD"], cwd=repo, text=True).strip()
    subprocess.run([GIT, "bundle", "create", root / "demo.bundle", "HEAD"], cwd=repo, check=True)
    subprocess.run(["paikata", "run", "acme/demo", sha, "--bundle", root / "demo.bundle",
                    "--offline", "--out", root / "hosted"], check=True)
    request = dict(id="demo", repository="acme/demo", commit=sha)
    worker = subprocess.run(["paikata", "worker", "acme", "--bundles", root, "--out", root / "jobs"],
                            input=json.dumps(request) + "\n", text=True, capture_output=True, check=True)
    assert json.loads(worker.stdout.splitlines()[1]) == {"id": "demo", "status": "complete"}
    for folder in (root / "hosted", root / "jobs/demo"):
        assert (folder / "findings.sarif").read_bytes() == (out / "findings.sarif").read_bytes()
        assert json.loads((folder / "findings.json").read_bytes())["findings"] == report["findings"]

    subprocess.run(["paikata", "sbom", out / "sbom.cdx.json", "--offline", "--target", "acme/demo",
                    "--out", root / "recheck"], check=True)
    recheck = json.loads((root / "recheck/findings.json").read_text())
    assert not recheck["failed_scopes"] and recheck["findings"]
    source_only = {"manifest_compatibility", "blocking_parents"}
    assert all("reachability" not in row and source_only.isdisjoint(row.get("upgrade", {}))
               for row in recheck["findings"])
    (repo / "app/incomplete.js").write_text("import {")
    (repo / "app/incomplete.ts").write_text("const bad = ;\nnew Function(first);\n")
    (repo / "app/incomplete.py").write_text("def f(:\n    pass\n")
    (repo / "app/incomplete.rs").write_text("fn broken( {")
    (repo / "web/src/incomplete.php").write_text("<?php\nnew Broken(;\n")
    (repo / "unused/external.ts").symlink_to(repo / "app/view.tsx")
    partial = scan(root / "partial")
    assert "reachability:acme/demo" in partial["failed_scopes"]
    assert "sast:acme/demo" in partial["failed_scopes"]
    assert {d["code"] for d in partial["diagnostics"]} == {"extraction_failed"}
    assert recovered(partial) == [1, 7]
    named = {(i["file"], i["code"]) for i in partial["configuration_issues"]}
    assert {(f, "unparsed_source_file") for f in ("app/incomplete.js", "app/incomplete.ts", "app/incomplete.py",
            "app/incomplete.rs", "web/src/incomplete.php", "unused/external.ts")} <= named, named
    assert len(named) == len(partial["configuration_issues"]), partial["configuration_issues"]
    assert any(r.get("reachability", {}).get("symbol") == "Parse" for r in partial["findings"])
    assert any(r.get("file") == "web/composer.lock" and r["reachability"]["level"] == "package_call"
               for r in partial["findings"])
    assert all(r["reachability"]["level"] == "unknown" for r in partial["findings"]
               if r.get("file") == "unused/package-lock.json" and "reachability" in r)
    for name in ("incomplete.js", "incomplete.ts", "incomplete.py", "incomplete.rs"):
        (repo / "app" / name).unlink()
    (repo / "web/src/incomplete.php").unlink()
    (repo / "unused/external.ts").unlink()
    data = repo / "app/data.py"
    data.write_text("TABLE = (\n" + "    ('AD-ALV', 'Andorra la Vella'),\n" * 40000 + ")\n")
    assert data.stat().st_size > 1 << 20
    assert "reachability:acme/demo" not in scan(root / "oversized-data")["failed_scopes"]
    with data.open("a") as f:
        f.write("import yaml\n")
    oversized = scan(root / "oversized-code")
    assert "reachability:acme/demo" in oversized["failed_scopes"]
    assert {d["code"] for d in oversized["diagnostics"] if d["scope"].startswith("reachability")} == {"resource_limit"}
    assert {"file": "app/data.py", "code": "source_analysis_limit_reached"} in oversized["configuration_issues"]
    data.unlink()
    print("Reachability: source/worker parity, advisory-specific calls, import-only, unknown and partial controls")
