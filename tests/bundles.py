"""Measure authorized Git bundles in a fresh offline Linux worker container."""

import argparse
import hashlib
import json
import math
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path


def cpu_seconds():
    fields = dict(line.split() for line in (cgroup / "cpu.stat").read_text().splitlines())
    return int(fields["usage_usec"]) / 1e6


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def describe(values):
    ordered = sorted(values)
    return {"median": round(statistics.median(ordered), 4),
            "p95": round(ordered[math.ceil(len(ordered) * 0.95) - 1], 4),
            "p99": round(ordered[math.ceil(len(ordered) * 0.99) - 1], 4)}


def resident(pid):
    proc = Path("/proc") / str(pid)
    rss = next(line for line in (proc / "status").read_text().splitlines() if line.startswith("VmRSS:"))
    return int(rss.split()[1]) * 1024, len(list((proc / "fd").iterdir()))


def idle(worker, scratch):
    children = Path(f"/proc/{worker.pid}/task/{worker.pid}/children").read_text().split()
    if len(children) != 1 or (Path("/proc") / children[0] / "comm").read_text().strip() != "paikata-trivy":
        raise RuntimeError("unexpected worker children")
    if any(p.is_file() or p.is_symlink() or p.parent.name == "jobs" for p in scratch.rglob("*")):
        raise RuntimeError("worker retained scratch data")
    rss, fds = resident(worker.pid)
    helper_rss, helper_fds = resident(children[0])
    memory = dict(line.split() for line in (cgroup / "memory.stat").read_text().splitlines())
    return children[0], dict(worker_rss=rss, helper_rss=helper_rss, worker_fds=fds, helper_fds=helper_fds,
                             cgroup_anon=int(memory["anon"]), cgroup_file=int(memory["file"]))


def measure(mode, root, requests):
    output = root / mode
    worker = None
    startup = 0
    elapsed = []
    stages = defaultdict(list)
    incomplete = 0
    failures = Counter()
    cpu = []
    windows = []
    samples = []
    scratch = root / "scratch"
    scratch.mkdir(exist_ok=True)
    env = {**os.environ, "TMPDIR": str(scratch)}
    flags = ["--metrics"] + (["--reachability"] if args.reachability else [])
    begin = time.monotonic()
    if mode == "warm":
        worker = subprocess.Popen(
            ["wip-sec", "worker", args.owner, "--bundles", root / "bundles", "--out", output,
             "--max-jobs", str(len(requests)), *flags], env=env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, stderr=subprocess.DEVNULL)
    try:
        if worker:
            if json.loads(worker.stdout.readline()) != {"ready": True}:
                raise RuntimeError("worker unavailable")
            startup = time.monotonic() - begin
            helper, _ = idle(worker, scratch)
        for i, req in enumerate(requests, 1):
            folder = output / req["id"]
            before = cpu_seconds()
            start = time.monotonic()
            if worker:
                worker.stdin.write(json.dumps(req) + "\n")
                worker.stdin.flush()
                reply = json.loads(worker.stdout.readline())
                if reply.get("id") != req["id"] or reply.get("status") not in ("complete", "partial"):
                    raise RuntimeError(f"worker job {i} failed")
            else:
                result = subprocess.run(
                    ["wip-sec", "run", req["repository"], req["commit"], "--bundle",
                     root / "bundles" / (req["id"] + ".bundle"), "--offline", "--out", folder, *flags],
                    env=env, stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
                if result.returncode:
                    raise RuntimeError(f"one-shot job {i} failed")
            elapsed.append(time.monotonic() - start)
            cpu.append(cpu_seconds() - before)
            current = tuple(digest(folder / name) for name in ("findings.json", "findings.sarif"))
            key = (req["repository"], req["commit"])
            if expected.setdefault(key, current) != current:
                raise RuntimeError(f"report parity failed in {mode} job {i}")
            partial = bool(json.loads((folder / "findings.json").read_bytes())["failed_scopes"])
            if worker and partial != (reply["status"] == "partial"):
                raise RuntimeError("worker status differs from report")
            incomplete += partial
            for line in (folder / "metrics.prom").read_text().splitlines():
                if line.startswith('paikata_job_stage_duration_seconds{stage="'):
                    stages[line.split('"')[1]].append(float(line.split()[-1]))
                elif line.startswith('paikata_job_incomplete_scopes{scope="'):
                    failures[line.split('"')[1]] += int(line.split()[-1])
            shutil.rmtree(folder)
            if worker and i < len(requests):
                pid, snapshot = idle(worker, scratch)
                if pid != helper:
                    raise RuntimeError(f"helper replaced after job {i}")
                samples.append(snapshot)
            if len(requests) >= 100 and (i % 100 == 0 or i == len(requests)):
                start_index = (i - 1) // 100 * 100
                window = dict(jobs=i, partial=incomplete, seconds=describe(elapsed[start_index:]),
                              cpu_seconds=round(sum(cpu[start_index:]), 4))
                if samples:
                    window["idle_median"] = {k: statistics.median(s[k] for s in samples) for k in samples[0]}
                    window["idle_max"] = {k: max(s[k] for s in samples) for k in samples[0]}
                    samples.clear()
                windows.append(window)
                print(mode, json.dumps(window), file=sys.stderr, flush=True)
        if worker and worker.wait(timeout=30):
            raise RuntimeError("worker failed to retire")
        if any(scratch.iterdir()):
            raise RuntimeError("scratch not empty after retirement")
    finally:
        if worker and worker.poll() is None:
            worker.kill()
            worker.wait()
    return dict(jobs=len(requests), partial=incomplete, seconds=describe(elapsed),
                startup_seconds=round(startup, 4), jobs_per_second=round(len(elapsed) / sum(elapsed), 4),
                wall_seconds=round(time.monotonic() - begin, 4), cpu_seconds=round(sum(cpu), 4),
                stage_median_seconds={k: round(statistics.median(v), 4) for k, v in stages.items()},
                incomplete_scopes=failures, windows=windows)


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("owner")
parser.add_argument("--repo", nargs=3, metavar=("NAME", "COMMIT", "BUNDLE"), action="append", required=True)
parser.add_argument("--repeat", type=int, default=10)
parser.add_argument("--mode", choices=["both", "cold", "warm"], default="both")
parser.add_argument("--reachability", action="store_true")
args = parser.parse_args()
if not 1 <= args.repeat * len(args.repo) <= 10000:
    parser.error("use 1 to 10000 jobs per mode")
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
