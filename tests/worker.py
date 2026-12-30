"""Exercise the bundle worker inside the offline Linux scanner image."""

import argparse
import ctypes
import hashlib
import json
import os
import re
import select
import shutil
import signal
import statistics
import subprocess
import tempfile
import time
import zipfile
from collections import Counter
from pathlib import Path

GIT = "/test-python/bin/git" if Path("/test-python/bin/git").is_file() else "git"


def check_config_reads():
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        (root / "Dockerfile").write_text("FROM scratch\nUSER root\n")
        libc = ctypes.CDLL(None)
        fd = libc.inotify_init()
        assert fd >= 0
        try:
            in_open = 0x20
            native = root / "native.yaml"
            for name in ("example.ts", "example.exe", "Cargo.lock", native.name):
                source = root / name
                source.write_text("fixture\n")
                assert libc.inotify_add_watch(fd, os.fsencode(source), in_open) >= 0
            request = {"root": work, "skip": [str(native)]}
            chart = root / "Chart.yaml"
            chart.write_text("apiVersion: v2\nname: broken\nversion: 1.0.0\n")
            (root / "templates").mkdir()
            (root / "templates/fail.yaml").write_text('{{ fail "SENTINEL-HELM" }}')
            clean = {"root": work, "skip": [str(native), str(chart)]}
            requests = "".join(json.dumps(r) + "\n" for r in (request, clean))
            lines = subprocess.check_output(["paikata-trivy"], input=requests, text=True)
            ready, report, second = map(json.loads, lines.splitlines())
            assert ready == "ready" and "SENTINEL-HELM" not in lines
            assert report["SkippedCharts"] == ["Chart.yaml"] and "SkippedCharts" not in second
            assert any(r["Target"] == "Dockerfile" and r.get("Misconfigurations") for r in report["Results"])
            assert not select.select([fd], [], [], 0)[0], "config helper opened a skipped file"
        finally:
            os.close(fd)


def bundle(name):
    tree = root / name
    tree.mkdir()
    if name == "plain":
        (tree / "README.md").write_text("fixture\n")
    elif name == "first":
        shutil.copytree("/fixtures/repo", tree, dirs_exist_ok=True)
        (tree / "alias").symlink_to("Dockerfile")
        (tree / "independent").mkdir()
        (tree / "independent/main.tf").write_text('resource "aws_efs_file_system" "logs" { encrypted = false }\n')
        (tree / "bucket.tf").write_text('resource "aws_s3_bucket" "logs" { bucket = basename(path.cwd) }\n')
    else:
        (tree / "Dockerfile").write_text("FROM scratch\nUSER 1000\n")
        (tree / "main.tf").write_text('resource "aws_efs_file_system" "demo" { encrypted = false }\n')
        (tree / "native.yaml").write_text("apiVersion: v1\nkind: Pod\nmetadata: {name: demo}\n"
                                          "spec: {containers: [{name: app, image: 'example:1'}]}\n")
        shutil.copytree("/fixtures/terraform", tree / "modules")
        shutil.copytree("/fixtures/terraform-registry", tree / "registry")
        for directory in ("fallback", "another"):
            (tree / directory).mkdir()
            (tree / directory / "main.tf").write_text('data "aws_ami" "image" { name_regex = basename(path.cwd) }\n')
        (tree / "fallback/policy.tf").write_text(
            'resource "aws_iam_policy" "access" {\n'
            '  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = ["s3:Get*", "s3:Put*"], Resource = "*" }] })\n'
            '}\n')
    subprocess.run([GIT, "init", "-q", "--template=", tree], check=True)
    commit = [GIT, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
              "-c", "commit.gpgsign=false", "commit", "-qm", "fixture"]
    if name == "second":
        previous = tree / "previous.yaml"
        previous.write_text(f"password: {deleted}\nkey: {access}\n")
        subprocess.run([GIT, "add", previous.name], cwd=tree, check=True)
        subprocess.run(commit, cwd=tree, check=True)
        previous.unlink()
        (tree / "value.txt").write_text(f'KEY = "{dummy}"\n')
        # Split the first value across Gitleaks' 100,000-byte read; the blank line ends its lookahead.
        (tree / "current.yaml").write_text(
            "# café" + "." * 99_974 + f"\nclient_secret: {dummy}\npassword: {dummy}\n\nkey: {access}\n"
        )
    subprocess.run([GIT, "add", "."], cwd=tree, check=True)
    subprocess.run(commit, cwd=tree, check=True)
    sha = subprocess.check_output([GIT, "rev-parse", "HEAD"], cwd=tree, text=True).strip()
    subprocess.run([GIT, "bundle", "create", bundles / f"{name}.bundle", "HEAD"], cwd=tree, check=True)
    if name == "second":
        subprocess.run(["paikata", "scan", tree, "--target", f"acme/{name}", "--offline", "--out", root / "local"], check=True)
    shutil.rmtree(tree)
    return dict(id=name, repository=f"acme/{name}", commit=sha)


def submit(request, status, expected_id=True, *, process=None):
    process = process or proc
    process.stdin.write(json.dumps(request) + "\n")
    process.stdin.flush()
    reply = json.loads(process.stdout.readline())
    assert reply == {"id": request["id"] if expected_id else None, "status": status}, reply


def samples(path):
    data = path.read_text()
    assert all(value not in data for value in ("acme", first["commit"], "SENTINEL", str(root), "Dockerfile"))
    rows = [line.split() for line in data.splitlines() if not line.startswith("#")]
    values = {key: float(value) for key, value in rows}
    assert len(values) == len(rows)
    return values


def children(worker):
    return Path(f"/proc/{worker.pid}/task/{worker.pid}/children").read_text().split()


def helper():
    child, = children(proc)
    pid = int(child)
    assert Path(f"/proc/{pid}/comm").read_text().strip() == "paikata-trivy"
    return pid


def compare(expected, actual):
    for filename in ["findings.json", "findings.sarif"]:
        assert (expected / filename).read_bytes() == (actual / filename).read_bytes(), filename


def recheck(inventory):
    inputs = root / "inventories"
    inputs.mkdir()
    raw = inventory.read_bytes()
    for name in ("before", "after", "missing", "wrong", "mixed", "owner"):
        (inputs / f"{name}.cdx.json").write_bytes(raw)
    large = json.loads(raw)
    for component in large["components"]:
        component["description"] = "Synthetic description. " * 256
    (inputs / "large.cdx.json").write_bytes(json.dumps(large).encode() + b" " * (16 << 20))
    (inputs / "link.cdx.json").symlink_to(inputs / "before.cdx.json")
    (inputs / "invalid.cdx.json").write_bytes(b"{}")
    advisory = "GHSA-2222-3333-4444"
    for name in ("before", "missing", "after", "large"):
        source = inputs / f"{name}.cdx.json"
        req = dict(repository="acme/first", sbom_sha256=hashlib.sha256(source.read_bytes()).hexdigest())
        cache = root / ("cache-" + name)
        npm = cache / "osv-scalibr/npm"
        npm.mkdir(parents=True)
        if name != "missing":
            record = dict(id=advisory, modified="2025-01-01T00:00:00Z", summary="Synthetic advisory",
                          affected=[dict(package=dict(name="unrelated", ecosystem="npm"), versions=["4.17.10"]),
                                    dict(package=dict(name="lodash", ecosystem="npm"), versions=["0.0.1"]),
                                    dict(package=dict(name="lodash", ecosystem="npm"),
                                         versions=["4.17.10" if name == "after" else "0.0.2"])])
            with zipfile.ZipFile(npm / "all.zip", "w") as archive:
                archive.writestr(advisory + ".json", json.dumps(record))
        env = {**os.environ, "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": str(cache), "TMPDIR": str(scratch)}
        out = root / ("result-" + name)
        target = "git.example.org/acme/first"
        subprocess.run(["paikata", "sbom", source, "--offline", "--target", target, "--metrics",
                        "--out", root / "standalone"], env=env, check=True, stderr=subprocess.DEVNULL)
        if name == "before":
            child = root / "child"
            completion = subprocess.check_output(
                ["paikata", "sbom", source, "--offline", "--target", target, "--metrics", "--out", child,
                 "--worker-sha256", req["sbom_sha256"]], env=env, stderr=subprocess.DEVNULL)
            assert json.loads(completion)["metrics"]
            compare(root / "standalone", child)
            assert not (child / "metrics.prom").exists(), "child published a premature job snapshot"
        with subprocess.Popen(["paikata", "worker", "acme", "--github-host", "git.example.org",
                               "--bundles", inputs, "--metrics", "--out", out], env=env,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as worker:
            assert json.loads(worker.stdout.readline()) == {"ready": True}
            mappings = Path(f"/proc/{worker.pid}/maps").read_text()
            assert not any(lib in mappings for lib in ("/libssl.so", "/libcrypto.so"))
            assert not children(worker)
            if name == "after":
                for case in (dict(req, id="wrong", sbom_sha256="0" * 64),
                             dict(req, id="mixed", commit=first["commit"]),
                             dict(req, id="owner", repository="other/first"),
                             dict(req, id="link"), dict(req, id="absent"),
                             dict(req, id="invalid", sbom_sha256=hashlib.sha256(b"{}").hexdigest())):
                    submit(case, "failed", process=worker)
                    assert not (out / case["id"]).exists()
            status = "partial" if name == "missing" else "complete"
            submit(dict(req, id=name), status, process=worker)
            assert not children(worker)
            worker.stdin.close()
            assert worker.wait(timeout=10) == 0
        compare(root / "standalone", out / name)
        doc = json.loads((out / name / "findings.json").read_bytes())
        assert not doc.get("source") and not (out / name / "sbom.cdx.json").exists()
        assert ("deps:" + target in doc["failed_scopes"]) == (name == "missing")
        rows = doc["findings"]
        assert rows and all("reachability" not in row and "manifest_compatibility" not in row.get("upgrade", {})
                            and row["scope"].endswith(":" + target) for row in rows)
        assert any(advisory in f.get("ids", []) or f["rule_id"] == advisory for f in rows) == (name == "after")
        snapshot = samples(out / name / "metrics.prom")
        assert snapshot[f'paikata_job_info{{operation="sbom",status="{status}"}}'] == 1
        for job in (snapshot, samples(root / "standalone/metrics.prom")):
            assert job["paikata_job_report_findings"] == len(rows)
            assert job["paikata_job_duration_seconds"] > 0
            assert 0 < job["paikata_job_anonymous_memory_peak_bytes"] <= job["paikata_job_memory_peak_bytes"]
        totals = samples(out / "worker.prom")
        assert totals["paikata_worker_memory_peak_bytes"] == snapshot["paikata_job_memory_peak_bytes"]
        assert totals["paikata_worker_anonymous_memory_peak_bytes"] == snapshot["paikata_job_anonymous_memory_peak_bytes"]
        assert totals[f'paikata_worker_jobs_total{{status="{status}"}}'] == 1
        if name == "after":
            assert totals['paikata_worker_jobs_total{status="failed"}'] == 6
        assert not list(scratch.iterdir())


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--repeat", type=int, default=1)
args = parser.parse_args()
assert args.repeat > 0
check_config_reads()
with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    bundles = root / "bundles"
    bundles.mkdir()
    reports = root / "reports"
    scratch = root / "scratch"
    scratch.mkdir()
    dummy = "DummyA9JhxT4PmN1cYwQ"
    deleted = "DeletedB7GzxL5TnW2qKp"
    access = "AKIA" + "B2D3F4G5H6J7K2LM"
    plain, first, second = bundle("plain"), bundle("first"), bundle("second")
    cold = []
    for req in [first] * args.repeat + [second, plain]:
        if (root / req["id"]).exists():
            shutil.rmtree(root / req["id"])
        start = time.monotonic()
        subprocess.run(["paikata", "run", req["repository"], req["commit"], "--bundle",
                        bundles / (req["id"] + ".bundle"), "--offline", "--out", root / req["id"]],
                       check=True, stderr=subprocess.DEVNULL)
        if req == first:
            cold.append(time.monotonic() - start)
    for req in (first, second):
        report = json.loads((root / req["id"] / "findings.json").read_bytes())
        assert not report["failed_scopes"]
        assert any(f["scope"].startswith("iac:") for f in report["findings"])
    recheck(root / "first/sbom.cdx.json")
    start = time.monotonic()
    proc = subprocess.Popen(["paikata", "worker", "acme", "--metrics", "--bundles", bundles, "--out", reports,
                             "--timeout", "3", "--max-jobs", str(args.repeat + 13)],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, env={**os.environ, "TMPDIR": str(scratch)})
    try:
        assert json.loads(proc.stdout.readline()) == {"ready": True}
        startup = time.monotonic() - start
        assert samples(reports / "worker.prom")["paikata_worker_job_duration_seconds_count"] == 0
        assert not children(proc)
        (bundles / "link.bundle").symlink_to(bundles / "first.bundle")
        submit(dict(first, id="link"), "failed")
        assert not children(proc)
        libc = ctypes.CDLL(None)
        fd = libc.inotify_init()
        assert fd >= 0
        try:
            assert libc.inotify_add_watch(fd, b"/usr/local/bin/trivy", 0x20) >= 0
            submit(plain, "complete")
            assert not select.select([fd], [], [], 0)[0], "Trivy opened for a manifest-free bundle"
        finally:
            os.close(fd)
        assert not children(proc)
        compare(root / "plain", reports / "plain")
        start = time.monotonic()
        submit(first, "complete")
        first_job = time.monotonic() - start
        pid = helper()
        compare(root / "first", reports / "first")
        order = ["secrets", "history", "sast", "iac"]
        complete = json.loads((reports / "first/findings.json").read_bytes())["findings"]
        scopes = [r["scope"].split(":")[0] for r in complete]
        assert list(dict.fromkeys(s for s in scopes if s in order)) == order
        fd = os.pidfd_open(pid)
        try:
            os.kill(pid, signal.SIGKILL)
            assert select.select([fd], [], [], 5)[0]
        finally:
            os.close(fd)
        submit(second, "complete")
        assert helper() != pid
        pid = helper()
        compare(root / "second", reports / "second")
        local = root / "local"
        hosted = reports / "second"
        assert (local / "findings.sarif").read_bytes() == (hosted / "findings.sarif").read_bytes()
        doc = json.loads((hosted / "findings.json").read_bytes())
        assert doc.pop("source") == {"repository": second["repository"], "commit": second["commit"]}
        assert doc == json.loads((local / "findings.json").read_bytes())
        for filename in ("findings.json", "findings.sarif"):
            data = (reports / "second" / filename).read_bytes()
            assert all(value.encode() not in data for value in (dummy, deleted, access))
            assert b"SYNTHETIC-DEMO" not in data
        rows = json.loads((reports / "second/findings.json").read_bytes())["findings"]
        assert sum(r["file"] == "Dockerfile" and r["rule_id"] == "DS-0026" for r in rows) == 1
        policies = {r["rule_id"] for r in rows if r["scope"].startswith("iac:") and r["file"].startswith("modules/fail/")}
        assert len(policies) == 320, len(policies)
        assert [r["line"] for r in rows if r["file"] == "registry/storage.tofu" and r["rule_id"] == "GCP-0078"] == [5]
        assert Counter(r["rule_id"] for r in rows if r["file"].startswith("modules/expressions/shared/")) == {
            "AWS-0026": 2, "AWS-0027": 2, "AWS-0037": 1, "AWS-0107": 2}
        assert [(r["file"], r["line"]) for r in rows if r["rule_id"] == "AWS-0346"] == [
            ("fallback/policy.tf", 2), ("modules/fail/services.tf", 113), ("modules/fail/services.tf", 122)]
        assert [r["file"] for r in rows if r["rule_id"] == "AWS-0344"] == [
            "another/main.tf", "fallback/main.tf", "modules/defaults/services.tf", "modules/fail/services.tf"]
        assert sum(r["file"] == "main.tf" and r["rule_id"] == "AWS-0037" for r in rows) == 1
        assert sum(r["file"] == "native.yaml" and r["rule_id"] == "KSV-0001" for r in rows) == 1
        assert sorted((r["scope"].split(":")[0], r["file"], r["line"]) for r in rows
                      if r["rule_id"] == "aws-access-token") == [
            ("history", "current.yaml", 5), ("history", "previous.yaml", 2), ("secrets", "current.yaml", 5)
        ]
        assert sorted((r["scope"].split(":")[0], r["rule_id"], r["line"]) for r in rows
                      if r["file"] == "value.txt") == [
            ("history", "generic-api-key", 1), ("secrets", "generic-api-key", 1)
        ]
        credentials = [r for r in rows if r["rule_id"] == "k8s-inline-credential"]
        assert len({r["fingerprint"] for r in credentials}) == len(credentials)
        assert sorted((r["scope"].split(":")[0], r["file"], r["line"]) for r in credentials) == [
            ("history", "current.yaml", 2), ("history", "current.yaml", 3), ("history", "previous.yaml", 1),
            ("secrets", "current.yaml", 2), ("secrets", "current.yaml", 3)
        ]
        submit(first, "failed")
        compare(root / "first", reports / "first")
        submit(dict(first, id="../first"), "failed", False)
        submit(dict(first, token="SENTINEL"), "failed", False)
        os.link(bundles / "first.bundle", bundles / "other.bundle")
        submit(dict(first, id="other", repository="other/first"), "failed")
        assert not (reports / "other").exists()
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
        print(f"Worker: {startup:.3f}s startup, {first_job:.3f}s first helper job, {statistics.median(cold):.3f}s one-shot, "
              f"{statistics.median(warm):.3f}s warm ({args.repeat} runs)", flush=True)
        (bundles / "invalid.bundle").write_bytes(b"not a git bundle")
        submit(dict(first, id="invalid"), "failed")
        assert not (reports / "invalid").exists()
        assert not children(proc)
        os.link(bundles / "second.bundle", bundles / "after.bundle")
        submit(dict(second, id="after"), "complete")
        compare(root / "second", reports / "after")
        pid = helper()
        os.link(bundles / "plain.bundle", bundles / "again.bundle")
        submit(dict(plain, id="again"), "complete")
        compare(root / "plain", reports / "again")
        assert helper() == pid
        os.kill(pid, signal.SIGSTOP)
        for name in ("stalled", "recovered"):
            os.link(bundles / "first.bundle", bundles / (name + ".bundle"))
        submit(dict(first, id="stalled"), "partial")
        assert not children(proc)
        partial = json.loads((reports / "stalled/findings.json").read_bytes())
        assert partial["failed_scopes"] == ["iac:acme/first"]
        assert any(r["rule_id"] == "AWS-0320" and r["file"] == "bucket.tf" for r in complete)
        assert any(r["rule_id"] == "AWS-0037" and r["file"] == "independent/main.tf" for r in partial["findings"])
        assert any(r["rule_id"] == "DS-0002" for r in partial["findings"])
        assert partial["findings"] == [
            r for r in complete if not (r["scope"] == "iac:acme/first" and r["file"] == "bucket.tf")]
        submit(dict(first, id="recovered"), "complete")
        compare(root / "first", reports / "recovered")
        assert proc.wait(timeout=10) == 0
        totals = samples(reports / "worker.prom")
        for status, count in [("complete", args.repeat + 6), ("partial", 1), ("failed", 6)]:
            assert totals[f'paikata_worker_jobs_total{{status="{status}"}}'] == count
        assert totals["paikata_worker_job_duration_seconds_count"] == args.repeat + 13
        buckets = [v for k, v in totals.items() if k.startswith("paikata_worker_job_duration_seconds_bucket")]
        assert buckets == sorted(buckets) and buckets[-1] == args.repeat + 13
        assert totals['paikata_worker_incomplete_scopes_total{scope="iac"}'] == 1
        accumulated = Counter()
        peaks = []
        snapshots = list(reports.glob("*/metrics.prom"))
        assert len(snapshots) == args.repeat + 7
        for snapshot in snapshots:
            metrics = samples(snapshot)
            data = json.loads((snapshot.parent / "findings.json").read_bytes())
            assert metrics["paikata_job_report_findings"] == len(data["findings"])
            status = "partial" if data["failed_scopes"] else "complete"
            assert metrics[f'paikata_job_info{{operation="run",status="{status}"}}'] == 1
            expected = Counter()
            for f in data["findings"]:
                scope = f["scope"].split(":")[0]
                severity = f["severity"].lower()
                expected[f'paikata_job_findings{{scope="{scope}",severity="{severity}"}}'] += 1
            assert expected == {k: v for k, v in metrics.items() if k.startswith("paikata_job_findings{")}
            accumulated.update(expected)
            fallbacks = {k: v for k, v in metrics.items() if k.startswith("paikata_job_reference_fallbacks{")}
            assert all(re.fullmatch(r'paikata_job_reference_fallbacks\{check="[a-z]+",reason="[a-z_]+"\}', k)
                       for k in fallbacks), fallbacks
            accumulated.update(fallbacks)
            inventory = json.loads((snapshot.parent / "sbom.cdx.json").read_bytes())
            assert metrics["paikata_job_sbom_components"] == len(inventory.get("components", []))
            assert metrics["paikata_job_duration_seconds"] > 0
            assert metrics['paikata_job_stage_duration_seconds{stage="iac"}'] > 0
            assert metrics['paikata_job_stage_duration_seconds{stage="native_screen"}'] > 0
            assert metrics["paikata_job_memory_peak_bytes"] > 0
            assert 0 < metrics["paikata_job_anonymous_memory_peak_bytes"] <= metrics["paikata_job_memory_peak_bytes"]
            peaks.append(metrics)
        assert totals["paikata_worker_memory_peak_bytes"] == max(m["paikata_job_memory_peak_bytes"] for m in peaks)
        assert totals["paikata_worker_anonymous_memory_peak_bytes"] == max(m["paikata_job_anonymous_memory_peak_bytes"] for m in peaks)
        for key, count in accumulated.items():
            key = key.replace("job_findings", "worker_findings_total")
            assert totals[key.replace("job_reference_fallbacks", "worker_reference_fallbacks_total")] == count
        assert not proc.stderr.read() and not proc.stdout.read()
        assert not list(scratch.iterdir())
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
