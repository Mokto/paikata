"""Check native execution on the packaged language fixtures in an offline Linux scanner image."""

import argparse
import ctypes
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from sast import FIXTURES, git_repo

LANGUAGES = ("csharp", "go", "javascript", "perl", "php", "python", "ruby", "rust")


def watch_opengrep():
    # Observe the real executable, including worker children, without changing its behaviour.
    binary = shutil.which(os.environ.get("OPENGREP_BIN", "opengrep"))
    if not binary:
        raise SystemExit("Opengrep must be installed to verify native execution")
    libc = ctypes.CDLL(None)
    fd = libc.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
    in_open = 0x20
    if fd < 0 or libc.inotify_add_watch(fd, os.fsencode(binary), in_open) < 0:
        raise SystemExit("cannot monitor Opengrep opens")
    events = os.fdopen(fd, "rb", buffering=0)
    with open(binary, "rb"):
        if not events.read(4096):
            raise SystemExit("Opengrep monitor failed its positive control")
    return events


def execute(binary, root, revision, dest, mode):
    request = None
    if mode == "worker":
        command = ["worker", "fixture", "--bundles", root, "--max-jobs", "1"]
        request = json.dumps(dict(id="job", repository="fixture/repo", commit=revision)) + "\n"
    elif mode == "run":
        command = ["run", "fixture/repo", revision, "--bundle", root / "job.bundle", "--offline"]
    else:
        command = ["scan", root / "repo", "--target", "fixture/repo", "--offline"]
    proc = subprocess.run([binary, *command, "--out", dest], input=request, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=120)
    if proc.returncode:
        raise SystemExit(f"{mode} failed ({proc.returncode})")
    if request:
        replies = [json.loads(line) for line in proc.stdout.splitlines()]
        if replies != [{"ready": True}, {"id": "job", "status": "complete"}]:
            raise SystemExit("worker did not complete the fixture job")
        dest /= "job"
    raw = (dest / "findings.json").read_bytes()
    sarif = (dest / "findings.sarif").read_bytes()
    report = json.loads(raw)
    if report["failed_scopes"] or report.get("skipped_scopes") or report.get("configuration_issues"):
        raise SystemExit(f"{mode}: incomplete fixture coverage")
    if mode != "scan" and report.pop("source") != {"repository": "fixture/repo", "commit": revision}:
        raise SystemExit(f"{mode}: wrong revision")
    return raw, sarif, report


def check(language, baseline, events, root):
    repo = root / "repo"
    revision = git_repo(FIXTURES / language, repo)
    subprocess.run(["git", "bundle", "create", "-q", root / "job.bundle", "HEAD"], cwd=repo, check=True, timeout=30)
    opened = []
    results = {}
    for mode in ("scan", "run", "worker"):
        if baseline:
            reference = execute(baseline, root, revision, root / ("before-" + mode), mode)
            events.read(4096)
        results[mode] = execute("paikata", root, revision, root / mode, mode)
        if events.read(4096):
            opened.append(mode)
        if baseline and results[mode][:2] != reference[:2]:
            raise SystemExit(f"{language} {mode}: JSON or SARIF differs from baseline")
    if results["scan"][1:] != results["run"][1:]:
        raise SystemExit(f"{language}: local and hosted reports differ")
    if results["run"] != results["worker"]:
        raise SystemExit(f"{language}: bundle and worker bytes differ")
    print(f"{language}: reports agree; Opengrep opened by: {', '.join(opened) or 'none'}", flush=True)
    return not opened


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", help="trusted reference binary for byte-for-byte comparison in each mode")
    parser.add_argument("languages", nargs="*", help=", ".join(LANGUAGES) + " (default: all)")
    args = parser.parse_args()
    if set(args.languages) - set(LANGUAGES):
        parser.error("unknown fixture language")
    native = True
    with watch_opengrep() as events:
        for language in args.languages or LANGUAGES:
            with tempfile.TemporaryDirectory() as work:
                native &= check(language, args.baseline, events, Path(work))
    if not native:
        raise SystemExit("native execution required: Opengrep was opened")
