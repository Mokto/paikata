"""Exercise the bundle worker inside the offline Linux scanner image."""

import argparse
import json
import os
import shutil
import signal
import statistics
import subprocess
import tempfile
import time
from pathlib import Path


def bundle(name, source):
    tree = root / name
    tree.mkdir()
    if source:
        shutil.copytree("/fixtures/repo", tree, dirs_exist_ok=True)
    else:
        (tree / "Dockerfile").write_text("FROM scratch\nUSER 1000\n")
    (tree / "alias").symlink_to("Dockerfile")
    subprocess.run(["git", "init", "-q", "--template=", tree], check=True)
    subprocess.run(["git", "add", "."], cwd=tree, check=True)
    subprocess.run(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                    "-c", "commit.gpgsign=false", "commit", "-qm", "fixture"], cwd=tree, check=True)
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=tree, text=True).strip()
    subprocess.run(["git", "bundle", "create", bundles / f"{name}.bundle", "HEAD"], cwd=tree, check=True)
    shutil.rmtree(tree)
    return dict(id=name, repository=f"acme/{name}", commit=sha)


def submit(request, status, expected_id=True):
    proc.stdin.write(json.dumps(request) + "\n")
    proc.stdin.flush()
    reply = json.loads(proc.stdout.readline())
    assert reply == {"id": request["id"] if expected_id else None, "status": status}, reply


def helper():
    children = Path(f"/proc/{proc.pid}/task/{proc.pid}/children").read_text().split()
    assert len(children) == 1, children
    pid = int(children[0])
    assert Path(f"/proc/{pid}/comm").read_text().strip() == "paikata-trivy"
    return pid


def compare(expected, actual):
    for filename in ["findings.json", "findings.sarif"]:
        assert (expected / filename).read_bytes() == (actual / filename).read_bytes(), filename


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--repeat", type=int, default=1)
args = parser.parse_args()
assert args.repeat > 0
with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    bundles = root / "bundles"
    bundles.mkdir()
    reports = root / "reports"
    scratch = root / "scratch"
    scratch.mkdir()
    first, second = bundle("first", True), bundle("second", False)
    cold = []
    for req in [first] * args.repeat + [second]:
        if (root / req["id"]).exists():
            shutil.rmtree(root / req["id"])
        start = time.monotonic()
        subprocess.run(["wip-sec", "run", req["repository"], req["commit"], "--bundle",
                        bundles / (req["id"] + ".bundle"), "--offline", "--out", root / req["id"]],
                       check=True, stderr=subprocess.DEVNULL)
        if req == first:
            cold.append(time.monotonic() - start)
    for req in (first, second):
        report = json.loads((root / req["id"] / "findings.json").read_bytes())
        assert not report["failed_scopes"]
        assert any(f["scope"].startswith("iac:") for f in report["findings"])
    start = time.monotonic()
    proc = subprocess.Popen(["wip-sec", "worker", "acme", "--bundles", bundles, "--out", reports,
                             "--timeout", "3", "--max-jobs", str(args.repeat + 11)],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, env={**os.environ, "TMPDIR": str(scratch)})
    try:
        assert json.loads(proc.stdout.readline()) == {"ready": True}
        startup = time.monotonic() - start
        pid = helper()
        submit(first, "complete")
        compare(root / "first", reports / "first")
        submit(second, "complete")
        compare(root / "second", reports / "second")
        submit(first, "failed")
        compare(root / "first", reports / "first")
        submit(dict(first, id="../first"), "failed", False)
        submit(dict(first, token="SENTINEL"), "failed", False)
        os.link(bundles / "first.bundle", bundles / "other.bundle")
        submit(dict(first, id="other", repository="other/first"), "failed")
        assert not (reports / "other").exists()
        (bundles / "link.bundle").symlink_to(bundles / "first.bundle")
        submit(dict(first, id="link"), "failed")
        warm = []
        for i in range(args.repeat):
            name = f"repeat-{i}"
            os.link(bundles / "first.bundle", bundles / (name + ".bundle"))
            start = time.monotonic()
            submit(dict(first, id=name), "complete")
            warm.append(time.monotonic() - start)
            compare(root / "first", reports / name)
            assert helper() == pid
            assert not any(p.is_file() for p in scratch.rglob("*")), "worker retained job files"
        print(f"Worker: {startup:.3f}s startup, {statistics.median(cold):.3f}s one-shot, "
              f"{statistics.median(warm):.3f}s warm ({args.repeat} runs)", flush=True)
        (bundles / "invalid.bundle").write_bytes(b"not a git bundle")
        submit(dict(first, id="invalid"), "failed")
        assert not (reports / "invalid").exists()
        os.link(bundles / "second.bundle", bundles / "after.bundle")
        submit(dict(second, id="after"), "complete")
        compare(root / "second", reports / "after")
        os.kill(helper(), signal.SIGSTOP)
        for name in ("stalled", "recovered"):
            os.link(bundles / "first.bundle", bundles / (name + ".bundle"))
        submit(dict(first, id="stalled"), "partial")
        partial = json.loads((reports / "stalled/findings.json").read_bytes())
        assert partial["failed_scopes"] == ["iac:acme/first"] and partial["findings"]
        submit(dict(first, id="recovered"), "complete")
        compare(root / "first", reports / "recovered")
        assert proc.wait(timeout=10) == 0
        assert not proc.stderr.read() and not proc.stdout.read()
        assert not list(scratch.iterdir())
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
