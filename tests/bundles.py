"""Measure authorized Git bundles in a fresh offline Linux worker container."""

import argparse
import hashlib
import json
import math
import os
import shutil
import statistics
import subprocess
import tempfile
import time
from pathlib import Path


def cpu_seconds():
    fields = dict(line.split() for line in (cgroup / "cpu.stat").read_text().splitlines())
    return int(fields["usage_usec"]) / 1e6


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def describe(values):
    return {"median": round(statistics.median(values), 4),
            "p95": round(sorted(values)[math.ceil(len(values) * 0.95) - 1], 4)}


def measure(mode, root, requests):
    output = root / mode
    worker = None
    startup = 0
    elapsed = []
    statuses = []
    before = cpu_seconds()
    if mode == "warm":
        start = time.monotonic()
        worker = subprocess.Popen(
            ["wip-sec", "worker", args.owner, "--bundles", root / "bundles", "--out", output,
             "--max-jobs", str(len(requests))],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, stderr=subprocess.DEVNULL)
    try:
        if worker:
            if json.loads(worker.stdout.readline()) != {"ready": True}:
                raise RuntimeError("worker unavailable")
            startup = time.monotonic() - start
        for req in requests:
            start = time.monotonic()
            if worker:
                worker.stdin.write(json.dumps(req) + "\n")
                worker.stdin.flush()
                reply = json.loads(worker.stdout.readline())
                if reply.get("id") != req["id"] or reply.get("status") not in ("complete", "partial"):
                    raise RuntimeError("worker job failed")
                statuses.append(reply["status"])
            else:
                result = subprocess.run(
                    ["wip-sec", "run", req["repository"], req["commit"], "--bundle",
                     root / "bundles" / (req["id"] + ".bundle"), "--offline", "--out", output / req["id"]],
                    stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
                if result.returncode:
                    raise RuntimeError("one-shot job failed")
            elapsed.append(time.monotonic() - start)
        if worker and worker.wait(timeout=30):
            raise RuntimeError("worker failed to retire")
    finally:
        if worker and worker.poll() is None:
            worker.kill()
            worker.wait()
    cpu = cpu_seconds() - before
    incomplete = 0
    for i, req in enumerate(requests):
        folder = output / req["id"]
        current = tuple(digest(folder / name) for name in ("findings.json", "findings.sarif"))
        key = (req["repository"], req["commit"])
        if expected.setdefault(key, current) != current:
            raise RuntimeError(f"report parity failed in {mode} job {i}")
        partial = bool(json.loads((folder / "findings.json").read_bytes())["failed_scopes"])
        if worker and partial != (statuses[i] == "partial"):
            raise RuntimeError("worker status differs from report")
        incomplete += partial
        shutil.rmtree(folder)
    return dict(jobs=len(requests), partial=incomplete, seconds=describe(elapsed),
                startup_seconds=round(startup, 4), jobs_per_second=round(len(elapsed) / sum(elapsed), 3),
                cpu_seconds=round(cpu, 4))


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("owner")
parser.add_argument("--repo", nargs=3, metavar=("NAME", "COMMIT", "BUNDLE"), action="append", required=True)
parser.add_argument("--repeat", type=int, default=10)
parser.add_argument("--mode", choices=["both", "cold", "warm"], default="both")
args = parser.parse_args()
if not 1 <= args.repeat * len(args.repo) <= 100:
    parser.error("use 1 to 100 jobs per mode")
cgroup = Path("/sys/fs/cgroup")
expected = {}
with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    bundles = root / "bundles"
    bundles.mkdir()
    requests = []
    for i, (name, commit, file) in enumerate(args.repo * args.repeat):
        path = Path(file)
        if path.is_symlink() or not path.is_file():
            parser.error("expected a regular bundle")
        dest = bundles / f"{i}.bundle"
        if i < len(args.repo):
            shutil.copyfile(path, dest)
        else:
            os.link(bundles / f"{i % len(args.repo)}.bundle", dest)
        requests.append(dict(id=str(i), repository=f"{args.owner}/{name}", commit=commit))
    modes = ["cold", "warm"] if args.mode == "both" else [args.mode]
    result = {mode: measure(mode, root, requests) for mode in modes}
    result["cgroup_peak_bytes"] = int((cgroup / "memory.peak").read_text())
    result["cgroup_oom_kill"] = int(dict(line.split() for line in (cgroup / "memory.events").read_text().splitlines())["oom_kill"])
    print(json.dumps(result, indent=2))
    if result["cgroup_oom_kill"] or any(result[mode]["partial"] for mode in modes):
        raise SystemExit("OOM or incomplete analysis; not a clean benchmark")
