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
FILE_LIMITS = {"php": (4, 2), "python": (6, 8), "ruby": (16, 3)}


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


def check(language, baseline, events, root, source):
    repo = root / "repo"
    revision = git_repo(source, repo)
    subprocess.run(["git", "bundle", "create", "-q", root / "job.bundle", "HEAD"], cwd=repo, check=True, timeout=30)
    opened = []
    results = {}
    for mode in ("scan", "run", "worker"):
        if baseline:
            reference = execute(baseline, root, revision, root / ("before-" + mode), mode)
            reference_opened = events.read(4096)
        results[mode] = execute("paikata", root, revision, root / mode, mode)
        if events.read(4096):
            if baseline and not reference_opened:
                raise SystemExit(f"{language} {mode}: new Opengrep dependency")
            opened.append(mode)
        if baseline and results[mode][:2] != reference[:2]:
            raise SystemExit(f"{language} {mode}: JSON or SARIF differs from baseline")
    if results["scan"][1:] != results["run"][1:]:
        raise SystemExit(f"{language}: local and hosted reports differ")
    if results["run"] != results["worker"]:
        raise SystemExit(f"{language}: bundle and worker bytes differ")
    return opened


def check_files(language, baseline, events):
    fixtures = FIXTURES / language
    native = external = 0
    for path in sorted(fixtures.rglob("*")):
        if path.is_symlink():
            raise SystemExit(f"{language}: unexpected fixture symlink")
        if not path.is_file():
            continue
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            source = root / "input"
            dest = source / path.relative_to(fixtures)
            dest.parent.mkdir(parents=True)
            shutil.copy2(path, dest)
            if check(language, baseline, events, root, source):
                external += 1
            else:
                native += 1
    print(f"{language}: isolated files, {native} native in all modes, {external} opened Opengrep", flush=True)
    minimum, maximum = FILE_LIMITS[language]
    if native < minimum or external > maximum:
        raise SystemExit(f"{language}: isolated native execution regressed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", help="trusted reference binary for byte-for-byte comparison in each mode")
    parser.add_argument("--file-coverage", action="store_true",
                        help="check isolated PHP, Python and Ruby files against their routing limits")
    parser.add_argument("languages", nargs="*", help=", ".join(LANGUAGES) + " (default: all)")
    args = parser.parse_args()
    available = FILE_LIMITS if args.file_coverage else LANGUAGES
    if set(args.languages) - set(available):
        parser.error("unknown fixture language for this check")
    native = True
    with watch_opengrep() as events:
        for language in args.languages or available:
            if args.file_coverage:
                check_files(language, args.baseline, events)
                continue
            with tempfile.TemporaryDirectory() as work:
                opened = check(language, args.baseline, events, Path(work), FIXTURES / language)
                print(f"{language}: reports agree; Opengrep opened by: {', '.join(opened) or 'none'}", flush=True)
                native &= not opened
    if not native:
        raise SystemExit("native execution required: Opengrep was opened")
