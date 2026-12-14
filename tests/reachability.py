"""Synthetic package-use controls with real scanners. No fixture is executed."""

import json
import subprocess
import tempfile
from pathlib import Path


def recovered(data):
    return sorted(r["line"] for r in data["findings"]
                  if r["rule_id"] == "js-dynamic-function" and r["file"] == "app/overloads.ts")


def scan(out, *args):
    subprocess.run(["wip-sec", "scan", repo, "--offline", "--target", "acme/demo", "--out", out, *args],
                   check=True)
    return json.loads((out / "findings.json").read_text())


with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    repo = root / "repo"
    subprocess.run(["git", "init", "-q", "--template=", repo], check=True)
    for project in ("app", "unused", "other"):
        base = repo / project
        base.mkdir()
        (base / "go.mod").write_text(f"""module example.invalid/{project}

go 1.22

require github.com/golang-jwt/jwt/v4 v4.0.0
""")
        (base / "package-lock.json").write_text(json.dumps({
            "name": project, "lockfileVersion": 3,
            "packages": {"": {"dependencies": {"lodash": "4.17.10"}},
                         "node_modules/lodash": {"version": "4.17.10"}},
        }))

    nested = repo / "app/nested"
    nested.mkdir()
    (nested / "package-lock.json").write_bytes(Path("/fixtures/transitive/package-lock.json").read_bytes())
    (nested / "index.js").write_text('const lib = require("lodash"); lib.template();')
    (repo / "app/main.go").write_text('''package app
import token "github.com/golang-jwt/jwt/v4"
func use() { token.Parse("PRIVATE_SENTINEL", nil) }
''')
    (repo / "app/view.tsx").write_text('''import { template as render } from "lodash";
export const view = () => <div>{render("PRIVATE_SENTINEL")}</div>;
''')
    overloads = repo / "app/overloads.ts"
    source = """new Function(first)
export interface Select {
  <T extends object, K extends keyof T>(value: T, keys: K[]): [Pick<T, K>, Omit<T, K>]

  <T extends object, K extends Filter<keyof T>>(value: T, keys: K): [T, T]
}
new Function(second)
"""
    overloads.write_text(source)
    (repo / "other/lib.cjs").write_text('const lib = require("lodash"); lib.zip();')
    (repo / "other/lib.go").write_text('''package other
import "github.com/golang-jwt/jwt/v4"
func use(jwt client) { jwt.Parse() }
''')
    (repo / "unused/lib.ts").write_text('''import type { Template } from "lodash";
// import { template } from "lodash";
const s = 'require("lodash").template()';
''')
    for folder in ("node_modules", "vendor", "child"):
        tree = repo / "unused" / folder
        tree.mkdir()
        (tree / "child.js").write_text('import _ from "lodash"; _.template();')
        if folder == "child":
            (tree / "package.json").write_text('{"name":"child"}')
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                    "-c", "commit.gpgsign=false", "commit", "-qm", "static imports"], cwd=repo, check=True)
    plain = scan(root / "plain")
    out = root / "source"
    report = scan(out, "--reachability", "--metrics")
    assert not report["failed_scopes"], report["failed_scopes"]
    assert overloads.read_text() == source
    assert recovered(report) == [1, 7]
    assert 'stage="reachability"' in (out / "metrics.prom").read_text()
    sarif = json.loads((out / "findings.sarif").read_text())["runs"][0]["results"]
    props = {r["partialFingerprints"]["wipSec/v1"]: r["properties"] for r in sarif}
    for path in out.iterdir():
        assert b"PRIVATE_SENTINEL" not in path.read_bytes()

    cases = {}
    for row in report["findings"]:
        if row["scope"] != "deps:acme/demo":
            continue
        evidence = row.pop("reachability")
        assert evidence == props[row["fingerprint"]]["reachability"]
        for advisory in row["ids"]:
            cases[row["file"], advisory] = evidence
    assert plain == report, "opt-in evidence changed another finding field"
    go, js = "GO-2024-3250", "GHSA-35jh-r3h4-6jhm"
    assert cases["app/go.mod", go] == dict(level="affected_call", symbol="Parse", file="app/main.go", line=3)
    assert cases["app/go.mod", "GO-2025-3553"]["level"] == "package_call"
    assert cases["app/package-lock.json", js] == dict(level="affected_call", symbol="template", file="app/view.tsx", line=2)
    assert cases["app/package-lock.json", "GHSA-29mw-wpgm-hmr9"]["level"] == "package_call"
    assert cases["other/package-lock.json", js]["level"] == "package_call"
    assert cases["app/nested/package-lock.json", js] == {"level": "unknown"}
    assert cases["other/go.mod", go]["level"] == "imported"
    assert cases["unused/package-lock.json", js] == cases["unused/go.mod", go] == {"level": "unknown"}

    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
    subprocess.run(["git", "bundle", "create", root / "demo.bundle", "HEAD"], cwd=repo, check=True)
    request = dict(id="demo", repository="acme/demo", commit=sha)
    worker = subprocess.run(["wip-sec", "worker", "acme", "--bundles", root, "--out", root / "jobs",
                             "--reachability"], input=json.dumps(request) + "\n", text=True, capture_output=True, check=True)
    assert json.loads(worker.stdout.splitlines()[1]) == {"id": "demo", "status": "complete"}
    assert (root / "jobs/demo/findings.sarif").read_bytes() == (out / "findings.sarif").read_bytes()

    unsupported = subprocess.run(["wip-sec", "sbom", out / "sbom.cdx.json", "--reachability", "--offline",
                                  "--out", root / "recheck"], capture_output=True)
    assert unsupported.returncode and b"--reachability requires" in unsupported.stderr
    (repo / "app/incomplete.js").write_text("import {")
    (repo / "app/incomplete.ts").write_text(source + "const broken = {")
    (repo / "unused/external.ts").symlink_to(repo / "app/view.tsx")
    partial = scan(root / "partial", "--reachability")
    assert "reachability:acme/demo" in partial["failed_scopes"]
    assert "sast:acme/demo" in partial["failed_scopes"]
    assert recovered(partial) == [1, 7]
    assert any(r.get("reachability", {}).get("symbol") == "Parse" for r in partial["findings"])
    assert all(r["reachability"]["level"] == "unknown" for r in partial["findings"]
               if r.get("file") == "unused/package-lock.json" and "reachability" in r)
    print("Reachability: source/worker parity, advisory-specific calls, import-only, unknown and partial controls")
