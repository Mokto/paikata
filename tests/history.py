"""Synthetic, self-contained Git histories for the offline bundle benchmark."""

import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

GIT = "/test-python/bin/git" if Path("/test-python/bin/git").is_file() else "git"


def generate(out):
    lock = Path("/fixtures/transitive/package-lock.json").read_bytes()
    with tempfile.TemporaryDirectory() as repo:
        def git(*args):
            return subprocess.check_output([GIT, "-C", repo, *args], text=True).strip()

        git("init", "-q", "--template=", "-b", "main")
        with subprocess.Popen([GIT, "-C", repo, "fast-import", "--quiet"], stdin=subprocess.PIPE) as importer:
            write = importer.stdin.write

            def put(name, data):
                write(f"M 100644 inline {name}\ndata {len(data)}\n".encode() + data + b"\n")

            for revision in range(1001):
                write(f"commit refs/heads/main\ncommitter Fixture <fixture@example.invalid> "
                      f"{1700000000 + revision} +0000\ndata 4\ntest\n".encode())
                endpoint = revision in (0, 1000)
                if endpoint:
                    write(b"deleteall\n")
                    for package in range(64):
                        put(f"p{package}/package-lock.json", lock)
                elif revision == 1:
                    put("previous.yaml", b"password: DummyA9JhxT4PmN1cYwQ\n")
                for i in range(8192 if endpoint else 16):
                    n = i if endpoint else (revision * 16 + i) % 8192
                    seed = f"{n}:{0 if endpoint else revision}".encode()
                    data = hashlib.shake_256(seed).hexdigest(2048)
                    put(f"p{n // 128}/m{n}.js", f"export const id = {n};\n// {data}\n".encode())
                write(b"\n")
            importer.stdin.close()
            if importer.wait():
                raise SystemExit("fixture import failed")

        git("branch", "snapshot", "main~1000")
        tree = git("rev-parse", "main^{tree}")
        if git("rev-parse", "snapshot^{tree}") != tree:
            raise SystemExit("tip trees differ")
        for branch in ("snapshot", "main"):
            bundle = out / (branch + ".bundle")
            git("-c", "pack.threads=1", "bundle", "create", bundle, branch)
            (out / (branch + ".sha")).write_text(git("rev-parse", branch) + "\n")
            with bundle.open("rb") as stream:
                print(branch, git("rev-list", "--count", branch), tree, bundle.stat().st_size,
                      hashlib.file_digest(stream, "sha256").hexdigest())


def check(directory, bundle, commit, folder, hashes):
    branch = bundle.stem
    report = json.loads((folder / "findings.json").read_bytes())
    sarif = json.loads((folder / "findings.sarif").read_bytes())
    if branch not in ("snapshot", "main") or report["source"].pop("commit") != commit:
        raise RuntimeError("unexpected history fixture revision")
    run, = sarif["runs"]
    expected = [("k8s-inline-credential", "previous.yaml", 1)] if branch == "main" else []
    for container, key in ((report, "findings"), (run, "results")):
        history = []
        other = []
        for row in container[key]:
            props = row if key == "findings" else row["properties"]
            if not props["scope"].startswith("history:"):
                other.append(row)
            elif key == "findings":
                history.append((row["rule_id"], row["file"], row["line"]))
            else:
                location = row["locations"][0]["physicalLocation"]
                history.append((row["ruleId"].removeprefix("gitleaks/"), location["artifactLocation"]["uri"],
                                location["region"]["startLine"]))
        if history != expected:
            raise RuntimeError("unexpected history-only difference")
        container[key] = other
    tree = hashlib.sha256(json.dumps([report, sarif]).encode()).hexdigest()
    for name, value in ((branch, "".join(hashes)), ("tree", tree)):
        path = directory / name
        if path.exists():
            if path.read_text() != value:
                raise RuntimeError(f"{name} parity failed across containers")
        else:
            with path.open("x") as stream:
                stream.write(value)


if __name__ == "__main__":
    generate(Path(sys.argv[1]).resolve())
