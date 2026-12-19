"""Score frozen static usage labels with the ordinary offline scanner. Never run sample code."""

import hashlib
import io
import json
import subprocess
import sys
import tarfile
import tempfile
from collections import Counter
from pathlib import Path
from urllib.request import urlopen

GIT = "/test-python/bin/git" if Path("/test-python/bin/git").is_file() else "git"


here = Path(__file__).parent
corpus_sha = "8348e0e3825a47136d0345becd03fd4ae08b58b6b0411beeb7f922575585924e"
evaluation_sha = "b258ad23c7bf93cfe8ab3a492c5ae161b11b4fb035b9e3b3460c104b03e3cade"
evaluation2_sha = "695d26f21d69a260bcd9a4105a4cd2453dcafdba4ce42631e9e0112347f9c361"
upstream_sha = "b82fe98c4c1e91774d4553f7d20ce94ad2fc9f70197fbf0ecbf818a3119c276a"
reserve_sha = "b94e4197140417469c5ea518357710418a735a04fb6d831382fe7806049527c1"
levels = ("unknown", "imported", "package_call", "affected_call")


def verified(data, expected):
    if hashlib.sha256(data).hexdigest() != expected:
        sys.exit("Unexpected usage corpus checksum")
    return data


def sources(archives, wanted, cache):
    files = {}
    for key, (repository, revision, digest, license_id, notice) in archives.items():
        url = f"https://codeload.github.com/{repository}/tar.gz/{revision}"
        with ((cache / f"{key}.tar.gz").open("rb") if cache else urlopen(url, timeout=60)) as stream:
            data = verified(stream.read(16 << 20), digest)
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            root = f"{repository.split('/')[1]}-{revision}/"
            assert license_id in {"MIT", "BSD-3-Clause"} and archive.getmember(root + notice).isfile()
            for name in wanted:
                if name.startswith(key + "/"):
                    member = archive.getmember(root + name.split("/", 1)[1])
                    assert member.isfile() and 0 < member.size <= 1 << 20
                    files[name] = archive.extractfile(member).read()
    assert files.keys() == wanted
    return files


def manifest(folder, language, package, version):
    if language == "go":
        path = folder / "go.mod"
        path.write_text(f"module example.invalid/{folder.name}\n\ngo 1.22\n\nrequire {package} v{version}\n")
    elif language == "npm":
        path = folder / "package-lock.json"
        project = {"name": folder.name, "dependencies": {package: version}}
        (folder / "package.json").write_text(json.dumps(project))
        path.write_text(json.dumps({"name": folder.name, "lockfileVersion": 3,
                                    "packages": {"": project, f"node_modules/{package}": {"version": version}}}))
    elif language == "python":
        path = folder / "requirements.txt"
        path.write_text(f"{package}=={version}\n")
    else:
        assert language == "rust"
        path = folder / "Cargo.lock"
        project = f'name = "{folder.name}"\nversion = "1.0.0"\n'
        (folder / "Cargo.toml").write_text(f'[package]\n{project}edition = "2021"\n[dependencies]\n{package} = "={version}"\n')
        path.write_text(f'version = 3\n[[package]]\n{project}dependencies = ["{package}"]\n'
                        f'[[package]]\nname = "{package}"\nversion = "{version}"\n'
                        'source = "registry+https://github.com/rust-lang/crates.io-index"\n')
    return path


def scan(language, suite, files):
    cases = suite["cases"]
    with tempfile.TemporaryDirectory() as work:
        repo, out = Path(work) / "repo", Path(work) / "out"
        subprocess.run([GIT, "init", "-q", "--template=", repo], check=True)
        folders = {name: repo / f"case{i}" for i, name in enumerate(cases)}
        expected = {}
        for name, case in cases.items():
            folder = folders[name]
            if "parent" in case:
                folder = folders[case["parent"]] / folder.name
            folder.mkdir(parents=True, exist_ok=True)
            version = case.get("version", suite["version"])
            lock = manifest(folder, language, suite["package"], version)
            source = folder / {"go": "sample.go", "npm": "sample.js", "python": "sample.py", "rust": "lib.rs"}[language]
            body = files[name] if name in files else (case["source"] + "\n").encode()
            source.write_bytes(body)
            lines = case.get("imports", []) + call_lines(case)
            assert all(1 <= line <= len(body.splitlines()) for line in lines), name
            expected[name] = (lock.relative_to(repo).as_posix(), version, source.relative_to(repo).as_posix())
        subprocess.run([GIT, "add", "."], cwd=repo, check=True)
        subprocess.run([GIT, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                        "-c", "commit.gpgsign=false", "commit", "-qm", "usage benchmark"], cwd=repo, check=True)
        result = subprocess.run(["paikata", "scan", repo, "--offline", "--target", "usage", "--out", out])
        if result.returncode or not (out / "findings.json").is_file():
            return {}, ["scan_failed"]
        report = json.loads((out / "findings.json").read_bytes())
    if report["failed_scopes"]:
        return {}, report["failed_scopes"]
    rows = [r for r in report["findings"] if r["scope"] == "deps:usage" and suite["advisory"] in r.get("ids", [])
            and r.get("package") == suite["package"]]
    observed = {}
    for name, (lock, version, source) in expected.items():
        installed = "v" + version if language == "go" else version
        matches = [r for r in rows if r.get("file") == lock and r.get("installed_version") == installed]
        if len(matches) == 1:
            evidence = matches[0].get("reachability")
            if isinstance(evidence, dict) and evidence.get("level") in levels:
                observed[name] = evidence, source
    return observed, []


def call_lines(case):
    return case.get("calls", []) + [line for lines in case.get("listed", {}).values() for line in lines]


def located(case, evidence, source):
    level = evidence["level"]
    if level == "unknown":
        return evidence == {"level": "unknown"}
    if evidence.get("file") != source:
        return False
    if level == "affected_call":
        lines = case.get("listed", {}).get(evidence.get("symbol"), [])
    else:
        lines = call_lines(case) if level == "package_call" else case.get("imports", [])
    return type(evidence.get("line")) is int and evidence["line"] in lines


def matrix(cases, observed, listed):
    counts = Counter(tp=0, fp=0, tn=0, fn=0, unknown_positive=0, unknown_negative=0)
    for name, case in cases.items():
        if name not in observed:
            continue
        truth = bool(case.get("listed") if listed else call_lines(case))
        level = observed[name]
        if level == "unknown":
            counts["unknown_positive" if truth else "unknown_negative"] += 1
        elif level == "affected_call" or (not listed and level == "package_call"):
            counts["tp" if truth else "fp"] += 1
        else:
            counts["fn" if truth else "tn"] += 1
    tp = counts["tp"]
    predicted = tp + counts["fp"]
    positives = tp + counts["fn"] + counts["unknown_positive"]
    return dict(counts, precision=round(tp / predicted, 4) if predicted else None,
                recall=round(tp / positives, 4) if positives else None)


def score(cases, observed):
    return dict(n=len(cases), incomplete=len(cases.keys() - observed.keys()),
                unknown=sum(observed.get(name) == "unknown" for name in cases),
                package_call=matrix(cases, observed, False), affected_call=matrix(cases, observed, True))


def measure(cache):
    reserve = json.loads(verified((here / "reserve.json").read_bytes(), reserve_sha))
    evaluation = json.loads(verified((here / "evaluation.json").read_bytes(), evaluation_sha))
    evaluation2 = json.loads(verified((here / "evaluation2.json").read_bytes(), evaluation2_sha))
    upstream = json.loads(verified((here / "upstream.json").read_bytes(), upstream_sha))
    for group in (reserve, evaluation, evaluation2):
        archives = group.pop("archives")
        assert not archives and sum(len(s["cases"]) for s in group.values()) == 20
    corpus = json.loads(verified((here / "corpus.json").read_bytes(), corpus_sha))
    archives = corpus.pop("archives")
    for split, group in (("evaluation", evaluation), ("evaluation2", evaluation2)):
        corpus.update({f"{language}/{split}": suite for language, suite in group.items()})
    assert len({s["package"] for s in corpus.values()}) == 12
    fresh = upstream.pop("archives")
    assert archives.keys().isdisjoint(fresh)
    assert {a[0] for a in archives.values()}.isdisjoint(a[0] for a in fresh.values())
    corpus.update({f"{language}/upstream": suite for language, suite in upstream.items()})
    held_packages = {s["package"] for s in reserve.values()}
    assert len(held_packages) == 4 and held_packages.isdisjoint(s["package"] for s in corpus.values())
    wanted = {name for suite in corpus.values() for name, case in suite["cases"].items() if "source" not in case}
    files = sources(archives | fresh, wanted, cache)
    bodies = list(files.values()) + [(c["source"] + "\n").encode() for suite in corpus.values()
                                     for c in suite["cases"].values() if "source" in c]
    held = [(case["source"] + "\n").encode() for suite in reserve.values() for case in suite["cases"].values()]
    assert len(bodies) == 103 and len(files) == 31 and len(held) == 20
    assert len({body.strip() for body in bodies + held}) == len(bodies) + len(held)
    scores, results, errors, incomplete = {}, {}, [], {}
    for language, suite in corpus.items():
        cases = suite["cases"]
        observed, failed = scan(language.split("/")[0], suite, files)
        predictions = {name: evidence["level"] for name, (evidence, _) in observed.items()}
        scores[language] = score(cases, predictions)
        for group, upstream in (("upstream", True), ("controls", False)):
            scores[language][group] = score({k: v for k, v in cases.items() if (k in files) == upstream}, predictions)
        if failed or cases.keys() != observed.keys():
            incomplete[language] = dict(failed_scopes=failed, cases=sorted(cases.keys() - observed.keys()))
        for name, (evidence, source) in observed.items():
            key = f"{language}/{name}"
            if not located(cases[name], evidence, source):
                errors.append(key)
            results[key] = [evidence[k] for k in ("level", "line", "symbol") if k in evidence]
    return corpus, dict(corpus=corpus_sha, evaluation=evaluation_sha, evaluation2=evaluation2_sha,
                        upstream=upstream_sha, scores=scores, incomplete=incomplete,
                        location_errors=errors, evidence=results)


def main():
    _, result = measure(Path(sys.argv[1]) if len(sys.argv) > 1 else None)
    print(json.dumps(result, indent=2, sort_keys=True))
    if result["incomplete"] or result["location_errors"]:
        sys.exit("Incomplete usage benchmark or incorrect evidence locations")
    results = result["evidence"]
    baseline = json.loads((here / "baseline.json").read_bytes())
    changed = [key for key in results.keys() | baseline.keys() if results.get(key) != baseline.get(key)]
    if changed:
        sys.exit(f"Review changed usage evidence: {sorted(changed)}")


if __name__ == "__main__":
    main()
