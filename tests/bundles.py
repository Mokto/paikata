"""Measure authorized Git bundles or saved SBOMs in a fresh offline Linux worker container."""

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
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event


def counters(name):
    return {k: int(v) for k, v in (line.split() for line in (cgroup / name).read_text().splitlines())}


def sample_memory(stop):
    peaks = {"anon": 0, "file": 0}
    while True:
        memory = counters("memory.stat")
        for key in peaks:
            peaks[key] = max(peaks[key], memory[key])
        if stop.wait(0.05):
            return peaks


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def describe(values):
    if not values:
        return None
    ordered = sorted(values)
    return {"median": round(statistics.median(ordered), 4),
            "p95": round(ordered[math.ceil(len(ordered) * 0.95) - 1], 4),
            "p99": round(ordered[math.ceil(len(ordered) * 0.99) - 1], 4)}


def resident(pid):
    proc = Path("/proc") / str(pid)
    rss = next(line for line in (proc / "status").read_text().splitlines() if line.startswith("VmRSS:"))
    return int(rss.split()[1]) * 1024, len(list((proc / "fd").iterdir()))


def idle(worker, scratch, expect_helper):
    children = Path(f"/proc/{worker.pid}/task/{worker.pid}/children").read_text().split()
    if len(children) != int(expect_helper):
        raise RuntimeError("unexpected worker children")
    if children and (Path("/proc") / children[0] / "comm").read_text().strip() != "paikata-trivy":
        raise RuntimeError("unexpected worker helper")
    if any(p.is_file() or p.is_symlink() or p.parent.name == "jobs" for p in scratch.rglob("*")):
        raise RuntimeError("worker retained scratch data")
    rss, fds = resident(worker.pid)
    pid = children[0] if children else None
    helper_rss, helper_fds = resident(pid) if pid else (0, 0)
    memory = counters("memory.stat")
    return pid, dict(worker_rss=rss, helper_rss=helper_rss, worker_fds=fds, helper_fds=helper_fds,
                     cgroup_anon=memory["anon"], cgroup_file=memory["file"])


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
    start_index = 0
    samples = []
    scratch = root / "scratch"
    scratch.mkdir(exist_ok=True)
    env = {**os.environ, "TMPDIR": str(scratch)}
    begin = time.monotonic()
    if mode == "warm":
        worker = subprocess.Popen(
            ["paikata", "worker", args.owner, "--bundles", root / "bundles", "--out", output,
             "--max-jobs", str(len(requests)), "--metrics"], env=env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, stderr=subprocess.DEVNULL)
    try:
        if worker:
            if json.loads(worker.stdout.readline()) != {"ready": True}:
                raise RuntimeError("worker unavailable")
            startup = time.monotonic() - begin
            helper, _ = idle(worker, scratch, False)
        for i, req in enumerate(requests, 1):
            folder = output / req["id"]
            before = counters("cpu.stat")["usage_usec"]
            start = time.monotonic()
            if worker:
                worker.stdin.write(json.dumps(req) + "\n")
                worker.stdin.flush()
                reply = json.loads(worker.stdout.readline())
                if reply.get("id") != req["id"] or reply.get("status") not in ("complete", "partial"):
                    raise RuntimeError(f"worker job {i} failed")
            else:
                if args.sbom:
                    command = ["sbom", root / "bundles" / (req["id"] + ".cdx.json"), "--target", req["repository"]]
                else:
                    command = ["run", req["repository"], req["commit"], "--bundle",
                               root / "bundles" / (req["id"] + ".bundle")]
                result = subprocess.run(
                    ["paikata", *command, "--offline", "--out", folder, "--metrics"],
                    env=env, stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
                if result.returncode:
                    raise RuntimeError(f"one-shot job {i} failed")
            duration = time.monotonic() - start
            used = (counters("cpu.stat")["usage_usec"] - before) / 1e6
            current = tuple(digest(folder / name) for name in ("findings.json", "findings.sarif"))
            key = (req["repository"], req["sbom_sha256" if args.sbom else "commit"])
            if expected.setdefault(key, current) != current:
                raise RuntimeError(f"report parity failed in {mode} job {i}")
            failed = json.loads((folder / "findings.json").read_bytes())["failed_scopes"]
            partial = bool(failed)
            if worker and partial != (reply["status"] == "partial"):
                raise RuntimeError("worker status differs from report")
            incomplete += partial
            if not partial:
                elapsed.append(duration)
                cpu.append(used)
                if args.history_check and i == 1:
                    from history import check
                    check(args.history_check, Path(args.repo[0][2]), req["commit"], folder, current)
            needs_helper = False
            for line in (folder / "metrics.prom").read_text().splitlines():
                if line.startswith('paikata_job_reference_fallbacks{check="config",') and 'reason="review"' not in line:
                    needs_helper = True
                if not partial and line.startswith('paikata_job_stage_duration_seconds{stage="'):
                    stages[line.split('"')[1]].append(float(line.split()[-1]))
                elif line.startswith('paikata_job_incomplete_scopes{scope="'):
                    failures[line.split('"')[1]] += int(line.split()[-1])
            shutil.rmtree(folder)
            if worker and i < len(requests):
                restart = any(s.startswith("iac:") for s in failed)
                pid, snapshot = idle(worker, scratch, not restart and (helper is not None or needs_helper))
                if not restart and helper is not None and pid != helper:
                    raise RuntimeError(f"helper replaced after job {i}")
                helper = pid
                samples.append(snapshot)
            if not worker and any(scratch.iterdir()):
                raise RuntimeError("one-shot retained scratch data")
            if i % 100 == 0 or i == len(requests):
                window = dict(jobs=i, partial=incomplete, seconds=describe(elapsed[start_index:]),
                              cpu_seconds=round(sum(cpu[start_index:]), 4))
                if samples:
                    window.update(idle_samples=len(samples), idle_first=samples[0], idle_last=samples[-1])
                    window["idle_median"] = {k: statistics.median(s[k] for s in samples) for k in samples[0]}
                    window["idle_max"] = {k: max(s[k] for s in samples) for k in samples[0]}
                    samples.clear()
                windows.append(window)
                start_index = len(elapsed)
                if len(requests) >= 100:
                    print(mode, json.dumps(window), file=sys.stderr, flush=True)
        if worker and worker.wait(timeout=30):
            raise RuntimeError("worker failed to retire")
        if any(scratch.iterdir()):
            raise RuntimeError("scratch not empty after retirement")
    finally:
        if worker and worker.poll() is None:
            worker.kill()
            worker.wait()
    if args.history_check and any(len(stages[k]) != len(requests) for k in ("checkout", "history")):
        raise RuntimeError("missing complete checkout or history timings")
    return dict(jobs=len(requests), partial=incomplete, seconds=describe(elapsed),
                startup_seconds=round(startup, 4), jobs_per_second=round(len(elapsed) / sum(elapsed), 4) if elapsed else None,
                job_cpu_seconds=describe(cpu), stage_seconds={k: describe(v) for k, v in stages.items()},
                wall_seconds=round(time.monotonic() - begin, 4), cpu_seconds=round(sum(cpu), 4),
                stage_median_seconds={k: round(statistics.median(v), 4) for k, v in stages.items()},
                incomplete_scopes=failures, windows=windows)


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("owner")
inputs = parser.add_mutually_exclusive_group(required=True)
inputs.add_argument("--repo", nargs=3, metavar=("NAME", "COMMIT", "BUNDLE"), action="append")
inputs.add_argument("--sbom", nargs=2, metavar=("NAME", "INVENTORY"), action="append")
parser.add_argument("--repeat", type=int, default=10)
parser.add_argument("--mode", choices=["both", "cold", "warm"], default="both")
parser.add_argument("--history-check", type=Path, help="private parity directory for tests/history.py only")
args = parser.parse_args()
if args.history_check and (args.sbom or len(args.repo) != 1):
    parser.error("use one synthetic history fixture at a time")
jobs = args.sbom or args.repo
if not 1 <= args.repeat * len(jobs) <= 10000:
    parser.error("use 1 to 10000 jobs per mode")
cgroup = Path("/sys/fs/cgroup")
expected = {}
with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    bundles = root / "bundles"
    bundles.mkdir()
    requests = []
    suffix = ".cdx.json" if args.sbom else ".bundle"
    for i, job in enumerate(jobs * args.repeat):
        dest = bundles / f"{i}{suffix}"
        if i < len(jobs):
            path = Path(job[-1])
            if path.is_symlink() or not path.is_file():
                parser.error("expected a regular input file")
            shutil.copyfile(path, dest)
            req = dict(repository=f"{args.owner}/{job[0]}")
            if args.sbom:
                req["sbom_sha256"] = digest(dest)
            else:
                req["commit"] = job[1]
        else:
            index = i % len(jobs)
            os.link(bundles / f"{index}{suffix}", dest)
            req = requests[index]
        requests.append(dict(req, id=str(i)))
    modes = ["cold", "warm"] if args.mode == "both" else [args.mode]
    stop = Event()
    with ThreadPoolExecutor(max_workers=1) as pool:
        peaks = pool.submit(sample_memory, stop)
        try:
            result = {mode: measure(mode, root, requests) for mode in modes}
        finally:
            stop.set()
        result["cgroup_sampled_max_bytes"] = peaks.result()
    result["cgroup_peak_bytes"] = int((cgroup / "memory.peak").read_text())
    events = counters("memory.events")
    result["cgroup_oom"] = events["oom"]
    result["cgroup_oom_kill"] = events["oom_kill"]
    print(json.dumps(result, indent=2))
    if result["cgroup_oom"] or result["cgroup_oom_kill"] or any(result[mode]["partial"] for mode in modes):
        raise SystemExit("OOM or incomplete analysis; not a clean benchmark")
