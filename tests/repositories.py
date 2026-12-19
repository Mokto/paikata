"""Offline whole-tree inventory and advisory controls for frozen teaching examples."""

import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from collections import Counter
from pathlib import Path
from urllib.parse import unquote
from urllib.request import urlopen

GIT = "/test-python/bin/git" if Path("/test-python/bin/git").is_file() else "git"


snapshots = {
    "express": ("npm", 552, "Azure-Samples/js-e2e-express-server",
                 "4d9352bb22130faa3f0321a80c504e8453386138",
                 "36806647a509d4e2a9dbf26438be3d0f47fc4bd7040bc88a34800da00862ac8d"),
    "flask22": ("pypi", 2, "Azure-Samples/msdocs-python-flask-webapp-quickstart",
                 "223b3cf48eb78f055f670202ead044e98ab0360a",
                 "771e98539610c72e9ced74c375ee529278b5fe95f33b53fbe415457728d1297b"),
    "flask31": ("pypi", 1, "Azure-Samples/msdocs-python-flask-webapp-quickstart",
                 "5bfb67bffda1a5083e33fec45861de6b55f74e57",
                 "9f1525a7c4f5df31914402d5d4b0166bdaece809c5b2ae056285122fa84c45fe"),
    "book24": ("cargo", 103, "rust-cli/book",
                "c3948a1d7b25d627611c5520bf7024038bfbe122",
                "512d4ad8ec54cdae8f361e29e1d20f5768924081f271bd0cb8946e8f01b93392"),
    "book25": ("cargo", 111, "rust-cli/book",
                "c5bebbdde5bba39bd55e87c830a9e1e64f6a7951",
                "86db568d506b9fc9d7d156d2736823b3aa9ccbc884ad245b22fa6b77ca46cc89"),
    "examples": ("golang", 111, "golang/example",
                  "e8420e48cb0ab72c0dc1ac230329e313ed218851",
                  "9313442c2dfe3eabc3dc39c9340f1ced5f3a01559e23f601eed9f136ba509264"),
}

controls = {
    "express": [
        ("package-lock.json", "express", "4.19.2", "GHSA-rv95-896h-c2vc", False),
        ("package-lock.json", "express", "4.19.2", "GHSA-qw6h-vgh9-j6wx", True),
        ("package-lock.json", "braces", "3.0.2", "GHSA-grv7-fg5c-xmjg", True),
        ("package-lock.json", "semver", "6.3.1", "GHSA-c2qf-rxjj-qqgw", False),
        ("package-lock.json", "semver", "7.6.0", "GHSA-c2qf-rxjj-qqgw", False),
    ],
    "flask22": [("requirements.txt", "flask", "2.2.2", "GHSA-m2qf-hxjv-5gpq", True)],
    "flask31": [("requirements.txt", "flask", "3.1.0", "GHSA-m2qf-hxjv-5gpq", False)],
    "book24": [("Cargo.lock", "crossbeam-channel", "0.5.12", "RUSTSEC-2025-0024", True)],
    "book25": [("Cargo.lock", "crossbeam-channel", "0.5.15", "RUSTSEC-2025-0024", False)],
    "examples": [
        (f"ragserver/{project}/go.mod", "golang.org/x/net", version, rule, affected)
        for project, version in (("ragserver", "0.28.0"), ("ragserver-langchaingo", "0.28.0"),
                                 ("ragserver-genkit", "0.27.0"))
        for rule, affected in (("GO-2024-2687", False), ("GO-2025-3503", True))
    ],
}


def declared(repo, ecosystem):
    if ecosystem == "npm":
        entries = json.loads((repo / "package-lock.json").read_bytes())["packages"]
        return {("package-lock.json", path.split("node_modules/")[-1], data["version"])
                for path, data in entries.items() if path}
    if ecosystem == "cargo":
        with (repo / "Cargo.lock").open("rb") as stream:
            return {("Cargo.lock", p["name"], p["version"]) for p in tomllib.load(stream)["package"]
                    if p.get("source", "").startswith("registry+")}
    if ecosystem == "pypi":
        pins = (repo / "requirements.txt").read_text()
        return {("requirements.txt", name.lower(), version)
                for name, version in re.findall(r"^([\w.-]+)==([\d.]+)$", pins, re.M)}
    assert ecosystem == "golang"
    return {(str(path.relative_to(repo)), name, version) for path in repo.rglob("go.mod")
            for name, version in re.findall(r"^(?:require |\t)(\S+) v(\S+)", path.read_text(), re.M)}


def unpack(repo, key, project, revision, digest, cache):
    url = f"https://codeload.github.com/{project}/tar.gz/{revision}"
    with ((cache / f"{key}.tgz").open("rb") if cache else urlopen(url, timeout=60)) as stream:
        data = stream.read(4 << 20)
    if hashlib.sha256(data).hexdigest() != digest:
        sys.exit(f"{key}: unexpected repository checksum")
    prefix = f"{project.split('/')[1]}-{revision}"
    remaining = 10 << 20
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for member in archive:
            path = Path(member.name).relative_to(prefix)
            if set(path.parts) & {"..", ".git", ".gitattributes", ".gitmodules"}:
                sys.exit(f"{key}: unsafe archive path")
            if member.isdir():
                continue
            remaining -= member.size
            if not member.isfile() or member.size > 1 << 20 or remaining < 0:
                sys.exit(f"{key}: unexpected archive member")
            dest = repo / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            with dest.open("xb") as f:
                f.write(archive.extractfile(member).read())


def coordinate(kind, name, version):
    if kind == "pypi":
        name = name.lower().replace("_", "-").replace(".", "-")
    if kind == "golang":
        version = version.removeprefix("v")
    return kind, name, version


def inventory(bom):
    packages, urls = set(), set()
    for component in bom["components"]:
        if component["type"] != "library" or not component.get("version"):
            continue
        kind, tail = component["purl"].removeprefix("pkg:").split("/", 1)
        name, version = tail.split("?")[0].rsplit("@", 1)
        urls.add(coordinate(kind, unquote(name), unquote(version)))
        full_name = "/".join(filter(None, (component.get("group"), component["name"])))
        packages.add(coordinate(kind, full_name, component["version"]))
    extra = set()
    kinds = {"npm": "npm", "crates.io": "cargo", "PyPI": "pypi", "Go": "golang"}
    for prop in bom["metadata"].get("properties", []):
        if prop["name"] == "paikata:osv:package":
            pkg, _ = json.loads(prop["value"])
            extra.add(coordinate(kinds[pkg["ecosystem"]], pkg["name"], pkg["version"]))
    return urls, packages, packages | extra


def scan(mode, path, out):
    subprocess.run(["paikata", mode, path, "--target", "sample", "--offline", "--out", out],
                   check=True, timeout=180, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return json.loads((out / "findings.json").read_bytes())


def score(report, labels, kind, partial):
    counts = Counter(tp=0, fp=0, tn=0, fn=0, unscored=0, partial_hits=0, duplicates=0)
    for manifest, name, version, advisory, positive in labels:
        hits = sum(row["scope"] == "deps:sample" and advisory in row["ids"]
                   and row.get("file") == manifest
                   and coordinate(kind, row["package"], row["installed_version"]) == (kind, name, version)
                   for row in report["findings"])
        counts["duplicates"] += max(0, hits - 1)
        if partial:
            counts["unscored"] += 1
            counts["partial_hits"] += hits
        elif positive:
            counts["tp" if hits else "fn"] += 1
        else:
            counts["fp" if hits else "tn"] += 1
    return counts


def measure(key, cache, root):
    kind, count, project, revision, digest = snapshots[key]
    repo = root / "repo"
    unpack(repo, key, project, revision, digest, cache)
    entries = declared(repo, kind)
    expected = {(kind, name, version) for _, name, version in entries}
    assert len(expected) == count and all(c[:3] in entries for c in controls[key])
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1")
    for args in (["init", "-q", "--template="], ["add", "-f", "."],
                 ["-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                  "commit", "-qm", "snapshot"]):
        subprocess.run([GIT, *args], cwd=repo, check=True, timeout=15, stderr=subprocess.DEVNULL, env=env)
    source = scan("scan", repo, root / "source")
    path = root / "source/sbom.cdx.json"
    bom = json.loads(path.read_bytes())
    if kind == "pypi":
        unresolved = [c for c in bom["components"] if c.get("purl") == "pkg:pypi/gunicorn"]
        assert unresolved == [dict(type="library", name="gunicorn", purl="pkg:pypi/gunicorn")]
    urls, standard, found = inventory(bom)
    local = {("cargo", name, "0.1.0") for name in ("CLAiR", "CLAiR-testing")} if kind == "cargo" else set()
    recheck = scan("sbom", path, root / "recheck")
    if kind == "cargo":
        assert urls == expected | local
        assert len([c for c in bom["components"] if c["type"] == "library"]) == len(urls)
        def portable(report):
            rows = []
            for row in report["findings"]:
                if row["scope"] == "deps:sample":
                    row = {k: v for k, v in row.items() if k != "reachability"}
                    if "upgrade" in row:
                        row["upgrade"] = {k: v for k, v in row["upgrade"].items() if k != "manifest_compatibility"}
                        row.pop("remediation")
                    rows.append(row)
            return rows
        assert portable(source) == portable(recheck)
    assert not any("reachability" in row for row in recheck["findings"])
    failures = sorted(source["failed_scopes"])
    partial = bool(failures or expected - found)
    return dict(expected=count, purl=len(urls & expected), components=len(standard & expected),
                missing_components=len(expected - standard),
                supplemented=len((found - standard) & expected), local=len(found & local),
                missing=len(expected - found), unexpected=len(found - expected - local),
                failed_scopes=failures, reasons=sorted({d["code"] for d in source["diagnostics"]}),
                recheck_failed_scopes=recheck["failed_scopes"],
                recheck_reasons=sorted({d["code"] for d in recheck["diagnostics"]}),
                source=score(source, controls[key], kind, partial),
                recheck=score(recheck, controls[key], kind, partial or bool(recheck["failed_scopes"])))


if __name__ == "__main__":
    cache = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    results = {}
    for key in snapshots:
        with tempfile.TemporaryDirectory() as work:
            results[key] = measure(key, cache, Path(work))
    print(json.dumps(results, sort_keys=True))
    for key, row in results.items():
        failures = ["deps:sample", "malware:sample"] if key in ("flask22", "flask31") else []
        recheck_failures = ["deps:sample"] if failures else []
        reasons = ["unresolved_python_version"] if failures else []
        if (row["failed_scopes"] != failures or row["reasons"] != reasons
                or row["recheck_failed_scopes"] != recheck_failures or row["recheck_reasons"] != reasons):
            sys.exit(f"{key}: review coverage change")
        if row["missing"] or row["unexpected"] or row["missing_components"]:
            sys.exit(f"{key}: review inventory discrepancy")
        for mode in ("source", "recheck"):
            counts = row[mode]
            if counts["fp"] or counts["fn"] or counts["duplicates"] or counts["partial_hits"] != int(key == "flask22"):
                sys.exit(f"{key}: review {mode} advisory discrepancy")
