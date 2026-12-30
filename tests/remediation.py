"""Score frozen npm manifest pairs without installing packages or executing project code."""

import csv
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from urllib.request import urlopen
from zipfile import ZipFile

GIT = "/test-python/bin/git" if Path("/test-python/bin/git").is_file() else "git"


pairs = {
    "library": ("mdn/express-locallibrary-tutorial", "a95e1e0d989f7bb61d2b49316a45e54d43150042",
                "4ea58b36dbf8963fbb6be5158cf0d7ed3e6ba0b679f503c6ff92e4035d3f2986",
                "98d8fef0e83a98364952283a8cd3f0456c048457e9b5aea2bedf0c78c04b1f54"),
    "getting-started": ("heroku/node-js-getting-started", "bf257f0c228dabe5c3ea340d4553a767a540e615",
                        "a7986ad5cac1dd4eef83bdacfdd25cd1193e1d6c4bdc123984d77f81354466d0",
                        "5683ac317030e9a63229afb198adfdb4bfd903c321ce1def35f5285d1e4394cf"),
    "desktop": ("electron/electron-quick-start", "e142c370b73e9f293114fd4e3c8b9bba4cca7c56",
                "dbb470a839abaf4d0d41f32c4d57dd880aad955181d3d3871cab3a65fcca0177",
                "f1689fb589944a40db4f07a448a2f378f94287678961658b5601d9543f0477f9"),
}
first_holdout = {
    "vscode": ("microsoft/vscode-extension-samples/f4e09a3b7bce2604b93be118f9e006ef808e1ae9/helloworld-sample",
               "d6b004cb1847f03f30f18be125ca928efb9002423296a0f21a9f4f592743d058",
               "3b3aedc544126d3aa609dd4ad4499f15ffa8ca4a2cb6865ac4ffc0c5f3201176"),
    "octokit": ("octokit/rest.js/bc41b700870420f814d3ea4db7f1390c360ceaf2",
                "959515ef66b92047fd2102e9d416060b7e2226188e42419e5e12d684ca5783f4",
                "a73c35cb24227783f2ad2f76fc5b76e612a073051a4623d4b01e6146aac7d968"),
}
second_holdout = {
    "setup-node": ("actions/setup-node/1c7b2db92075f828bee89d7e19d33a911d15e7b3",
                   "de4c942736bbce7a29956341b9ae9e3bd735a826a15134d9d9470af65c0c53b6",
                   "135bdc632e3edac7138f26b626937c214a084600b369cbd139707fedc104b9fe"),
    "mocha": ("mochajs/mocha/43c3157c6ef4f2d4bfecf3ad3a42479fd64187b8",
              "e15bbc518323bfcc1707d9fc5f615b0bc52678d841fd4aca5d3a7ae5c522fb49",
              "c71b19a6d808eadfc8448b86d7911071ef37f9fec079c889b066a2ca04859303"),
}
third_holdout = {
    "rollup": ("rollup/rollup/0fbd796d4efcb32ab55dba4560cb5751a64cbe2e",
               "87ce8617472d57ecc8c2721380a378dfe765e94cc5a43d5b9f2bf2dcc2b6c2b1",
               "eb233cdefa1f43922ea6ccbd63919778d7621597d301a90bdc7ba39378247bf6"),
    "nyc": ("istanbuljs/nyc/41f4476f9f1010367d62c9e7841e14cfe4a2801a",
            "42675aaf2d855bd763551fe6dac8f68f5b8bb405730708b6ae5d05416c61dbd4",
            "40f0e1fa84e63e3e45dc18b1bf612be745fb6ce2b11d2c4751925128ddfd74c1"),
}
fourth_holdout = {
    "cache": ("actions/cache/5868a9c4a9ad6586e6f5d43cb1250d1ae7937d61",
              "a080351ad7af241195c61e3c601d5aedcd572e193c8cdd1dee125fcadc76868c",
              "7b9fb1de926d807597f65c1126bc85e73c91881e1e528531359f84cfaec481c0"),
    "axios": ("axios/axios/08b84b52d5835d0c7b81049c365c3d271ade8bff",
              "9fd0ac0720bf857a6807b44ab6b17a4a422cf3e7b03f506010926329a187fe3b",
              "1ee0116e38ee0b10fe23bfd27848aaac988039e868ed1a425435e7b9a028e843"),
}
fifth_holdout = {
    "marked": ("markedjs/marked/763f72903f032bca64bb5c3c0633276aa924df70",
               "7753ffa4dbb7274fee788d1ad90adc6b14a3382a25f7fcd4ec196ec365985995",
               "5d03f793a69240731db4234713fe87f73eb9ca88f8bfe73f0343c46dbecad79a"),
    "jasmine": ("jasmine/jasmine/ae3292604d32a1fa2ac1a255bfc2d76a06c3cd79",
                "17ca734c34b604a938261c35ea22b979cb774baaca1b144f7e0cd73a8dedb0d8",
                "86dd0574d23077c185855f135509598db87c2e7e8311d200c6828097ae265f30"),
}
holdouts = (first_holdout, second_holdout, third_holdout, fourth_holdout, fifth_holdout)
incomplete = {"jasmine": ["deps:sample", "malware:sample"]}
blockers = {
    "body-parser": ["express@4.19.2"],
    "on-headers": ["compression@1.7.4", "morgan@1.10.0"],
    "path-to-regexp": ["express@4.19.2"],
    "qs": ["body-parser@1.20.2", "express@4.19.2"],
    "serve-static": ["express@4.19.2"],
    "validator": ["express-validator@7.1.0"],
}
controls = {
    "caret": ("^4.19.2", "in_range"),
    "exact": ("4.19.2", "manifest_change_required"),
    "tilde": ("~4.19.2", "manifest_change_required"),
    "wildcard": ("4.x", "in_range"),
    "hyphen": ("4.19.2 - 4", "unknown"),
}


def single(folder, name, version, declaration=None):
    folder.mkdir()
    root = {"name": "fixture", "version": "1.0.0", "dependencies": {name: declaration or version}}
    url = f"https://registry.npmjs.org/{name}/-/{name.split('/')[-1]}-{version}.tgz"
    packages = {"": root, f"node_modules/{name}": {"version": version, "resolved": url}}
    (folder / "package-lock.json").write_text(json.dumps(dict(lockfileVersion=3, packages=packages)))
    if declaration:
        (folder / "package.json").write_text(json.dumps(root))


def copy_pair(repo, cache, key, path, *digests):
    folder = repo / key
    folder.mkdir()
    for name, digest in zip(("package.json", "package-lock.json"), digests, strict=True):
        url = f"https://raw.githubusercontent.com/{path}/{name}"
        with ((cache / key / name).open("rb") if cache else urlopen(url, timeout=30)) as stream:
            data = stream.read(2 * 1024 * 1024)
        if hashlib.sha256(data).hexdigest() != digest:
            sys.exit(f"{key}: unexpected {name} checksum")
        (folder / name).write_bytes(data)
    return folder


def prepare(repo, cache):
    direct = {}
    for key, (project, revision, *digests) in pairs.items():
        folder = copy_pair(repo, cache, key, f"{project}/{revision}", *digests)
        manifest = json.loads((folder / "package.json").read_bytes())
        packages = json.loads((folder / "package-lock.json").read_bytes())["packages"]
        for section in ("dependencies", "devDependencies"):
            for name, spec in manifest.get(section, {}).items():
                assert packages[""][section][name] == spec
                installed = packages[f"node_modules/{name}"]["version"]
                direct[key, name, installed] = spec
    for key, (spec, _) in controls.items():
        single(repo / key, "express", "4.19.2", spec)
    return direct


def scan(mode, path, out, failed=()):
    subprocess.run(["paikata", mode, path, "--offline", "--target", "sample", "--out", out],
                   check=True, timeout=180, capture_output=True)
    report = json.loads((out / "findings.json").read_bytes())
    assert sorted(report["failed_scopes"]) == sorted(failed), report["failed_scopes"]
    sarif, = json.loads((out / "findings.sarif").read_bytes())["runs"]
    rows = {}
    for row, result in zip(report["findings"], sarif["results"], strict=True):
        if row["scope"] == "deps:sample":
            assert row["fingerprint"] == result["partialFingerprints"]["wipSec/v1"]
            assert row.get("upgrade") == result["properties"].get("upgrade")
            assert row["fingerprint"] not in rows
            rows[row["fingerprint"]] = row
    return rows


def native(command, codes):
    p = subprocess.run(command, timeout=120, capture_output=True)
    if p.returncode not in codes or p.stderr:
        sys.exit(f"{command[0]}: incomplete independent check")
    return json.loads(p.stdout)


def order(version):
    """A key that sorts npm versions."""
    release, _, pre = version.split("+")[0].partition("-")
    parts = [(0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split(".")]
    return tuple(map(int, release.split("."))), not pre, parts


def advisories(requested):
    """The advisories for npm releases, read from OSV's archive without Paikata's matcher."""
    hits = {release: set() for release in requested}
    names = {name for name, _ in requested}
    quoted = [json.dumps(name).encode() for name in names]
    archive = Path(os.environ["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"], "osv-scalibr/npm/all.zip")
    with ZipFile(archive) as records:
        for entry in records.namelist():
            data = records.read(entry)
            if not any(name in data for name in quoted):
                continue
            record = json.loads(data)
            if record.get("withdrawn"):
                continue
            for affected in record["affected"]:
                name = affected["package"]["name"]
                if affected["package"]["ecosystem"] != "npm" or name not in names:
                    continue
                for release in hits:
                    if release[0] != name:
                        continue
                    hit = release[1] in affected.get("versions", [])
                    for span in affected.get("ranges", []):
                        if span["type"] != "SEMVER":
                            continue
                        inside = False
                        for event in span["events"]:
                            (kind, bound), = event.items()
                            at = bound == "0" or order(release[1]) >= order(bound)
                            if kind == "introduced":
                                inside |= at
                            elif kind == "fixed":
                                inside &= not at
                            elif kind == "last_affected":
                                inside &= not at or release[1] == bound
                        hit |= inside
                    if hit:
                        hits[release].update([record["id"], *record.get("aliases", [])])
    return hits


def verify(folder, proposals, installed):
    folder.mkdir()
    targets = {(name, target) for (name, _), target in proposals.items()}
    requested = set(proposals) | targets
    for i, (name, version) in enumerate(sorted(requested)):
        single(folder / str(i), name, version)
    trivy = native(["trivy", "fs", "--quiet", "--disable-telemetry", "--skip-version-check", "--ignorefile",
                    "/dev/null", "--offline-scan", "--skip-db-update", "--skip-java-db-update", "--scanners",
                    "vuln", "--format", "json", "--list-all-pkgs=true", folder], [0])
    trivy_hits, osv_hits = {}, advisories(requested)
    for row in trivy["Results"]:
        assert row["Type"] == "npm"
        pkg, = row["Packages"]
        key = pkg["Name"], pkg["Version"]
        assert key not in trivy_hits
        trivy_hits[key] = {v["VulnerabilityID"] for v in row.get("Vulnerabilities", [])}
    for hits in (trivy_hits, osv_hits):
        assert hits.keys() == requested and any(hits.values()), "Missing native inventory or positive control"
        assert not any(hits[key] for key in targets), "Candidate still has advisory matches"
    for key in proposals:
        assert installed[key] <= trivy_hits[key] | osv_hits[key], "Installed advisory not reproduced"
    return sorted(f"{name}@{version}" for name, version in targets)


def number(version):
    assert re.fullmatch(r"\d+\.\d+\.\d+", version)
    return tuple(map(int, version.split(".")))


def observe(root, failed=()):
    repo = root / "repo"
    subprocess.run([GIT, "init", "-q", "--template=", repo], check=True)
    subprocess.run([GIT, "add", "."], cwd=repo, check=True)
    subprocess.run([GIT, "-c", "user.name=Fixture", "-c", "user.email=test@example.invalid",
                    "-c", "commit.gpgsign=false", "commit", "-qm", "snapshot"], cwd=repo, check=True)
    source = scan("scan", repo, root / "source", failed)
    recheck = scan("sbom", root / "source/sbom.cdx.json", root / "check",
                   [s for s in failed if not s.startswith("malware:")])
    assert source.keys() == recheck.keys()
    groups = defaultdict(list)
    installed = defaultdict(set)
    for fingerprint, row in source.items():
        pair, file = row["file"].split("/")
        assert file == "package-lock.json"
        key = row["package"], row["installed_version"]
        groups[pair, *key].append(row)
        installed[key].add(row["rule_id"])
        saved = recheck[fingerprint]
        comparable = dict(row)
        comparable.pop("reachability", None)
        if "upgrade" in row:
            comparable["upgrade"] = dict(row["upgrade"])
            parents = comparable["upgrade"].pop("blocking_parents", None)
            compatibility = comparable["upgrade"].pop("manifest_compatibility")
            kind = row["dependency"]["kind"]
            if parents is not None and kind == "transitive":
                assert compatibility == "unknown"
                if parents:
                    assert "Blocked by " + ", ".join(parents) in row["remediation"]
                else:
                    assert row["remediation"].startswith("All locked parent ranges accept")
                assert saved["remediation"].startswith(("Update ", "Check which direct dependencies"))
            elif parents is not None or compatibility != "unknown":
                assert kind == "direct"
                if parents and compatibility != "unknown":
                    assert f"but {', '.join(parents)} also use this installation" in row["remediation"]
                assert saved["remediation"].startswith("Check the declared range")
            if parents is not None or compatibility != "unknown":
                assert comparable["remediation"].split(" Candidate: ", 1)[1] == saved["remediation"].split(" Candidate: ", 1)[1]
                comparable["remediation"] = saved["remediation"]
        assert comparable == saved, "Source-free finding changed"
    return groups, installed


def parent_cases(root, cache, holdout):
    repo = root / "repo"
    repo.mkdir(parents=True)
    for key, files in holdout.items():
        copy_pair(repo, cache, key, *files)
    groups, _ = observe(root, sorted({s for key in holdout for s in incomplete.get(key, [])}))
    cases = []
    for (key, name, version), rows in sorted(groups.items()):
        upgrade = rows[0].get("upgrade")
        assert all(row.get("upgrade") == upgrade for row in rows)
        cases.append(dict(pair=key, name=name, installed=version, upgrade=upgrade))
    assert {case["pair"] for case in cases} == holdout.keys()
    return cases


def score(root, cache):
    repo = root / "repo"
    repo.mkdir()
    direct = prepare(repo, cache)
    groups, installed = observe(root)
    with Path(__file__).with_suffix(".tsv").open() as stream:
        reviewed = {(r["pair"], r["package"], r["installed"], r["target"]): r["parents_accept"]
                    for r in csv.DictReader(stream, delimiter="\t")}
    counts = defaultdict(Counter)
    advice = {}
    for group, rows in groups.items():
        pair, name, version = group
        section = "synthetic" if pair in controls else "direct" if group in direct else "transitive"
        counts[section]["affected"] += 1
        upgrade = rows[0].get("upgrade")
        assert all(r.get("upgrade") == upgrade for r in rows)
        key = name, version
        target = upgrade["version"] if upgrade else None
        assert advice.setdefault(key, target) == target, "Inconsistent target across lockfiles"
        if not upgrade:
            counts[section]["withheld"] += 1
            continue
        assert upgrade["advisories"] == len(installed[key])
        old, new = number(version), number(target)
        assert new > old and new[0] == old[0] and (old[0] or new[1] == old[1] != 0)
        expected = "unknown"
        if section == "synthetic":
            expected = controls[pair][1]
        elif section == "direct":
            assert old[0] and direct[group].startswith(("^", "~"))
            edit = direct[group].startswith("~") and old[1] != new[1]
            expected = "manifest_change_required" if edit else "in_range"
        assert upgrade["manifest_compatibility"] == expected, f"{pair}: review compatibility"
        fits = reviewed.get((*group, target))
        parents = upgrade.get("blocking_parents")
        if section == "synthetic":
            assert parents == (None if expected == "unknown" else []), f"{pair}: review blocking parents"
        elif fits is not None:
            assert parents == ([] if fits == "yes" else blockers[name]), f"{pair}: review blocking parents"
        if section != "transitive":
            counts[section][expected] += 1
        counts[section]["unknown" if parents is None else "blocked" if parents else "accepted"] += 1
        if section != "synthetic":
            counts[section][{None: "unreviewed", "yes": "fits_parents", "no": "blocked_by_parent"}[fits]] += 1
    for pair in ["library", "getting-started", *controls]:
        rows = groups[pair, "express", "4.19.2"]
        assert any("GHSA-qw6h-vgh9-j6wx" in r["ids"] for r in rows)
        assert number(rows[0]["upgrade"]["version"]) >= (4, 20, 0)
    rows = groups["library", "mongoose", "8.4.1"]
    assert any("GHSA-m7xq-9374-9rvx" in r["ids"] for r in rows)
    if "upgrade" in rows[0]:
        assert number(rows[0]["upgrade"]["version"]) >= (8, 8, 3)
    rows = groups["desktop", "electron", "30.0.9"]
    assert any("GHSA-vmqv-hx8q-j7mg" in r["ids"] for r in rows) and "upgrade" not in rows[0]
    proposals = {key: target for key, target in advice.items() if target}
    targets = verify(root / "verify", proposals, installed)
    return dict(counts=counts, proposed_coordinates=len(proposals), verified_targets=targets)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        if sys.argv[1:2] == ["--fetch-parents"]:
            for holdout in holdouts:
                for key, files in holdout.items():
                    copy_pair(Path(sys.argv[2]), None, key, *files)
        elif sys.argv[1:2] == ["--parents"]:
            cache = Path(sys.argv[2])
            cases = []
            for index, holdout in enumerate(holdouts):
                cases.extend(parent_cases(Path(work) / str(index), cache, holdout))
            print(json.dumps(cases, sort_keys=True))
        else:
            print(json.dumps(score(Path(work), Path(sys.argv[1]) if len(sys.argv) > 1 else None), sort_keys=True))
