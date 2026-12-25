"""Check that scan, run and worker agree on each language fixture in an offline Linux scanner image."""

import argparse
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from sast import FIXTURES, GIT, git_repo

MIN_FILES = {
    "bash": 2,
    "c": 2,
    "csharp": 9,
    "go": 10,
    "javascript": 19,
    "perl": 5,
    "php": 6,
    "python": 14,
    "ruby": 19,
    "rust": 1,
}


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


def check(language, baseline, root, source):
    repo = root / "repo"
    revision = git_repo(source, repo)
    subprocess.run([GIT, "bundle", "create", "-q", root / "job.bundle", "HEAD"], cwd=repo, check=True, timeout=30)
    results = {}
    for mode in ("scan", "run", "worker"):
        if baseline:
            reference = execute(baseline, root, revision, root / ("before-" + mode), mode)
        results[mode] = execute("paikata", root, revision, root / mode, mode)
        if baseline and results[mode][:2] != reference[:2]:
            raise SystemExit(f"{language} {mode}: JSON or SARIF differs from baseline")
    if results["scan"][1:] != results["run"][1:]:
        raise SystemExit(f"{language}: local and hosted reports differ")
    if results["run"] != results["worker"]:
        raise SystemExit(f"{language}: bundle and worker bytes differ")


def check_files(language, baseline):
    fixtures = FIXTURES / language
    files = []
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
            check(language, baseline, root, source)
            files.append(path)
    print(f"{language}: {len(files)} isolated files agree in all modes", flush=True)
    if len(files) < MIN_FILES[language]:
        raise SystemExit(f"{language}: missing fixture files")
    return files


def check_mixed(files, baseline):
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        source = root / "input"
        for path in files:
            dest = source / path.relative_to(FIXTURES)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, dest)
        check("mixed", baseline, root, source)
        print(f"mixed: {len(files)} files agree together in all modes", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", help="trusted reference binary for byte-for-byte comparison in each mode")
    parser.add_argument("--file-coverage", action="store_true",
                        help="check each fixture file alone, then all of them together")
    parser.add_argument("languages", nargs="*", help=", ".join(MIN_FILES) + " (default: all)")
    args = parser.parse_args()
    if set(args.languages) - MIN_FILES.keys():
        parser.error("unknown fixture language for this check")
    languages = args.languages or MIN_FILES
    if args.file_coverage:
        files = []
        for language in languages:
            files.extend(check_files(language, args.baseline))
        check_mixed(files, args.baseline)
        raise SystemExit(0)
    for language in languages:
        with tempfile.TemporaryDirectory() as work:
            check(language, args.baseline, Path(work), FIXTURES / language)
        print(f"{language}: reports agree", flush=True)
