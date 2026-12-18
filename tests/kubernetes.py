"""Evaluate the shared policy families in the Kubernetes Pod Security Admission test corpus."""

import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path
from textwrap import indent
from urllib.request import urlopen


revision = "19952357ab51452af2381095446cfe15ad47d742"
url = f"https://codeload.github.com/kubernetes/pod-security-admission/tar.gz/{revision}"
checksum = "f35cc9098fc7e09d5767781764c888f4ab4f38cd2e8834e96e5544dbcb641e91"

checks = {
    "allowprivilegeescalation": {1},
    "apparmorprofile": {2},
    "capabilities_baseline": {22},
    "capabilities_restricted": {3, 4, 22},
    "hostnamespaces": {8, 9, 10},
    "hostpathvolumes": {23},
    "hostports": {24},
    "privileged": {17},
    "procmount": {27},
    "restrictedvolumes": {23, 28, "kube-pod-legacy-cephfs"},
    "runasnonroot": {12, "kube-pod-nonroot-override"},
    "runasuser": {105},
    "seccompprofile_baseline": {30, 104},
    "seccompprofile_restricted": {30, 104},
    "selinuxoptions": {25},
    "sysctls": {26},
    "windowshostprocess": {103},
}

if len(sys.argv) > 1:
    data = Path(sys.argv[1]).read_bytes()
else:
    with urlopen(url, timeout=30) as response:
        data = response.read(1024 * 1024)
if hashlib.sha256(data).hexdigest() != checksum:
    sys.exit("Unexpected Kubernetes fixture archive checksum")

cases = {}
profiles = defaultdict(dict)
with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
    for member in archive:
        match = re.fullmatch(r"[^/]+/test/testdata/(?:baseline|restricted)/v[0-9.]+/(pass|fail)/(\w+)\.yaml", member.name)
        if member.isfile() and match:
            verdict, stem = match.groups()
            family = stem.rstrip("0123456789")
            body = archive.extractfile(member).read()
            path = member.name.split("/test/testdata/")[1]
            cases.setdefault((family, verdict, body), path)
            level, version, relative = path.split("/", 2)
            profiles[level, version][relative] = body


def evaluate(directory, out, level, version):
    cmd = ["paikata", "psa", directory, "--offline", "--level", level, "--minor", version[3:],
           "--target", "fixtures", "--out", out]
    result = subprocess.run(cmd, check=True, capture_output=True)
    report = json.loads((out / "findings.json").read_text())
    sarif = json.loads((out / "findings.sarif").read_text())["runs"][0]
    assert report["pod_security"] == sarif["properties"]["pod_security"]
    assert report["failed_scopes"] == sarif["properties"]["failed_scopes"]
    assert len(report["findings"]) == len(sarif["results"])
    assert len({r["fingerprint"] for r in report["findings"]}) == len(report["findings"])
    assert all(r["scope"] == f"psa-{level}-{version}:fixtures" for r in report["findings"])
    for content in [result.stdout, result.stderr, (out / "findings.json").read_bytes(),
                    (out / "findings.sarif").read_bytes()]:
        assert b"SENTINEL" not in content
    return report


with tempfile.TemporaryDirectory() as working:
    root = Path(working)
    out = root / "out"
    totals = Counter()
    start = time.monotonic()
    for (level, version), examples in profiles.items():
        directory = root / level / version
        for path, body in examples.items():
            dest = directory / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(body)
        result = evaluate(directory, out, level, version)
        assert not result["failed_scopes"], (level, version, result["failed_scopes"])
        assert result["pod_security"] == {"level": level, "version": version, "workloads": len(examples)}
        flagged = {r["file"] for r in result["findings"]}
        expected = {path for path in examples if path.startswith("fail/")}
        assert flagged == expected, (level, version, flagged ^ expected)
        totals.update(path.split("/")[0] for path in examples)
    assert totals == {"fail": 3156, "pass": 937}
    print(f"Official PSA: {len(profiles)} profile/version combinations, {dict(totals)}, "
          f"{time.monotonic() - start:.2f}s")

    manifest = root / "workloads.yaml"
    manifest.write_text("""apiVersion: apps/v1
kind: Deployment
metadata:
  name: SENTINEL
spec:
  template:
    spec:
      containers:
      - name: SENTINEL
        image: fixture:1
---
kind: broken
spec: [
---
apiVersion: v1
kind: PodList
items:
- metadata:
    name: SENTINEL
  spec:
    containers:
    - name: SENTINEL
      image: fixture:1
""")
    partial = evaluate(manifest, out, "restricted", "v1.34")
    assert partial["failed_scopes"] == ["psa-restricted-v1.34:fixtures"]
    assert partial["pod_security"]["workloads"] == 2
    assert {r["detail"].split(":")[0] for r in partial["findings"]} == {"Document 1", "Document 3, list item 1"}
    workload = {"metadata": {"name": "SENTINEL"}, "spec": {"containers": [
        {"name": "fixture", "image": "example:1", "env": [{"name": "DEMO", "value": "SENTINEL"}]}
    ]}}
    objects = []
    for version, kinds in {
        "v1": ["ReplicationController", "DeploymentConfig"],
        "apps.openshift.io/v1": ["DeploymentConfig"],
        "apps/v1": ["Deployment", "DaemonSet", "StatefulSet", "ReplicaSet"],
        "batch/v1": ["CronJob", "Job"],
    }.items():
        for kind in kinds:
            spec = {"template": workload}
            if kind == "CronJob":
                spec = {"jobTemplate": {"spec": spec}}
            objects.append({"kind": kind, "apiVersion": version, "spec": spec})
    manifest.write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": objects}))
    baseline = evaluate(manifest, out, "baseline", "v1.34")
    assert baseline["pod_security"]["workloads"] == len(objects)
    assert not baseline["failed_scopes"] and not baseline["findings"]
    restricted = evaluate(manifest, out, "restricted", "v1.34")
    assert not restricted["failed_scopes"]
    assert sum(row["rule_id"] == "runAsNonRoot" for row in restricted["findings"]) == len(objects)

    manifest.write_text("apiVersion: v1\nkind: ConfigMap\n")
    empty = evaluate(manifest, out, "baseline", "v1.34")
    assert not empty["findings"] and empty["failed_scopes"] == ["psa-baseline-v1.34:fixtures"]


def compare_iac(root, repo, *, partial=None, mixed=False):
    trivy = root / "paikata-trivy"
    on_config = f'printf "%s\\n" "$@" > "{root}/config-args"' if mixed else 'exit 2'
    trivy.write_text(f"""#!/bin/sh
if [ "$1" = config ]; then {on_config}; fi
if [ "$1" = manifests ]; then echo manifests >> "{root}/calls"; fi
exec "{shutil.which("paikata-trivy")}" "$@"
""")
    trivy.chmod(0o700)
    cmd = ["paikata", "scan", repo, "--offline", "--out"]
    start = time.monotonic()
    subprocess.run([*cmd, root / "out"], check=True,
                   env={**os.environ, "PATH": f"{root}:{os.environ['PATH']}"})
    elapsed = time.monotonic() - start
    report = json.loads((root / "out/findings.json").read_bytes())
    if partial is not None:
        assert "iac:pods" in report["failed_scopes"]
        assert [r for r in report["findings"] if r["scope"] == "iac:pods"] == partial
        return
    assert not report["failed_scopes"], report["failed_scopes"]
    subprocess.run([*cmd, root / "reference"], check=True,
                   env={**os.environ, "TRIVY_NO_PROGRESS": "true"})
    for name in ("findings.json", "findings.sarif"):
        assert (root / "out" / name).read_bytes() == (root / "reference" / name).read_bytes(), name
    return report, elapsed


with tempfile.TemporaryDirectory() as working:
    root = Path(working)
    repo = root / "pods"
    shutil.copytree(Path(__file__).resolve().parents[1] / "fixtures/terraform", repo)
    subprocess.run(["git", "init", "-q", "--template=", repo], check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                    "commit", "-qm", "policy controls"], cwd=repo, check=True)
    native, _ = compare_iac(root, repo)
    assert len({r["rule_id"] for r in native["findings"]
                if r["scope"] == "iac:pods" and r["file"].startswith("fail/")}) == 320
    expressions = [r for r in native["findings"]
                   if r["scope"] == "iac:pods" and r["file"].startswith("expressions/")]
    linked = [r for r in expressions if r["file"].startswith("expressions/linked/")]
    assert {r["rule_id"] for r in linked} >= {"AWS-0104", "AWS-0107", "AZU-0048", "GCP-0001"}
    assert not any(r["rule_id"] == "AZU-0068" for r in linked)
    assert [r["file"] for r in linked if r["rule_id"] == "AWS-0037"] == [
        "expressions/linked/main.tf", "expressions/linked/storage/main.tf"]
    services = Counter(r["rule_id"] for r in native["findings"]
                       if r["scope"] == "iac:pods" and r["file"] == "fail/services.tf")
    assert len(services) == 34 and services["AWS-0345"] == services["AWS-0346"] == 2
    assert [(r["file"], r["line"]) for r in native["findings"] if r["rule_id"] == "AWS-0346"] == [
        ("fail/services.tf", 113), ("fail/services.tf", 122)]
    for name in ("findings.json", "findings.sarif"):
        assert b"SYNTHETIC-DEMO" not in (root / "out" / name).read_bytes()
    permissions = Counter(r["rule_id"] for r in expressions if r["file"].startswith("expressions/permissions/"))
    assert permissions == {"AWS-0036": 2, "AWS-0097": 1, "AWS-0342": 1, "AWS-0345": 2}, permissions
    decoded = subprocess.run(["paikata-decode", repo / "fail"], input=b'["aws.tf","services.tf"]',
                             capture_output=True, check=True, timeout=5)
    assert b"SYNTHETIC-DEMO" not in decoded.stdout
    iam = json.loads(decoded.stdout)["terraform"][0]["states"][0]["aws"]["iam"]
    policy = json.loads(iam["policies"][0]["document"]["value"])
    assert policy["Statement"][2]["Resource"] == ["*"]
    shared = Counter((r["file"].split("/")[-2], r["rule_id"]) for r in expressions
                     if r["file"].startswith("expressions/shared/"))
    assert shared == {("storage", "AWS-0037"): 1, ("network", "AWS-0107"): 2,
                      ("first", "AWS-0026"): 1, ("first", "AWS-0027"): 1,
                      ("second", "AWS-0026"): 1, ("second", "AWS-0027"): 1}, shared
    iteration = Counter(r["rule_id"] for r in expressions if r["file"].startswith("expressions/iteration/"))
    assert iteration == {"AWS-0026": 1, "AWS-0027": 2, "AWS-0037": 1, "AWS-0107": 1}, iteration
    assert any(r["file"] == "expressions/azure/main.tf" and r["rule_id"] == "AZU-0075" for r in expressions)
    for case in ["fail", "pass", "defaults"]:
        shutil.rmtree(repo / case)
    (repo / "LICENSE").write_text("Fixture")
    compare_iac(root, repo)
    cycle = repo / "cycle.tf"
    cycle.write_text('module "loop" { source = "./" }\n')
    decoded = subprocess.run(["paikata-decode", repo], input=b'["cycle.tf"]',
                             capture_output=True, check=True, timeout=5)
    assert json.loads(decoded.stdout)["terraform"] is None
    cycle.unlink()
    fanout = repo / "fanout.tf"
    fanout.write_text("".join(f'module "copy{i}" {{\n  source = "./expressions/shared/storage"\n'
                              '  enabled = false\n}\n' for i in range(1500)))
    decoded = subprocess.run(["paikata-decode", repo],
                             input=b'["fanout.tf","expressions/shared/storage/main.tf"]',
                             capture_output=True, check=True, timeout=5)
    assert json.loads(decoded.stdout)["terraform_fallback"] == {"limit": 2}
    fanout.unlink()
    native_files = {p for p in (repo / "expressions").rglob("*") if p.is_file()}
    unrelated = {p for p in native_files if "linked" not in p.parts}
    outside_shared = {p for p in native_files if "shared" not in p.parts or "network" in p.parts}
    for name, body, expected in [
        ("extra.tf", 'resource "aws_api_gateway_stage" "example" { stage_name = basename(path.cwd) }', native_files),
        ("extra.tofu", 'resource "aws_efs_file_system" "other" { encrypted = var.unknown }', native_files),
        ("extra.tf", 'output "absent" { value = aws_instance.missing.public_dns }', native_files),
        ("extra.tf", 'resource "aws_security_group" "many" {\n  count = 33\n'
                     '  dynamic "ingress" {\n    for_each = [22, 443]\n    content { from_port = ingress.value }\n  }\n}',
                     native_files),
        ("expressions/shared/storage/other.tf", 'output "unknown" { value = aws_efs_file_system.copies.arn }',
         outside_shared),
        ("expressions/shared/second/other.tf", 'resource "aws_security_group" "other" {\n'
            '  egress { cidr_blocks = ["0.0.0.0/1", "128.0.0.0/1"] }\n}', outside_shared),
        ("extra.tf", 'module "remote" { source = "https://example.invalid/module.zip" }', native_files),
        ("extra.tfvars", "encrypted = var.unknown", native_files),
        ("extra.tf", 'module "missing" { source = "./absent" }', set()),
        ("extra.tf", 'module "escape" { source = "../outside" }', set()),
        ("extra.tf", 'module "again" { source = "./expressions/linked/storage" }', unrelated),
        ("extra.tf", 'resource "aws_efs_file_system" "other" { encrypted = file("absent") }', set()),
        ("extra.tf", 'module "unknown" { source = var.directory }', set()),
        ("extra.tf", 'data "external" "ignored" { program = ["false"] }', native_files),
        ("extra.tf", 'data "aws_iam_policy_document" "base" { source_policy_documents = [] }', native_files),
        ("extra.tf", 'resource "aws_emr_security_configuration" "bad" { configuration = "not-json" }', native_files),
        ("extra.tf", 'resource "aws_efs_file_system" "other" { count = var.missing }', native_files),
        ("extra.tf", 'resource "aws_efs_file_system" "other" { count = 65 }', native_files),
        ("extra.tf", 'resource "aws_security_group" "other" {\n dynamic "ingress" { for_each = var.missing }\n}', native_files),
        ("extra.tf", 'resource "aws_efs_file_system" "other" { encrypted = data.aws_caller_identity.me.account_id }\n'
                     'data "aws_caller_identity" "me" {}', native_files),
        ("expressions/linked/storage/other.tf", 'data "aws_ami" "image" { name_regex = basename(path.cwd) }', unrelated),
        ("expressions/linked/storage/other.tf", '#trivy:ignore:AVD-AWS-0037\n'
            'resource "aws_efs_file_system" "ignored" { encrypted = false }', unrelated),
        ("expressions/linked/storage/other.tf", 'resource "aws_security_group" "other" {\n'
            '  egress { cidr_blocks = ["0.0.0.0/1", "128.0.0.0/1"] }\n}', unrelated),
    ]:
        (repo / name).write_text(body + "\n")
        (root / "config-args").unlink(missing_ok=True)
        compare_iac(root, repo, mixed=True)
        assert not (root / "calls").exists()
        args = (root / "config-args").read_text().splitlines()
        skipped = {Path(p) for flag, p in zip(args, args[1:]) if flag == "--skip-files"}
        assert skipped == expected, (body, skipped ^ expected)
        if name == "extra.tf" and "https://" in body:
            subprocess.run(["paikata-trivy", "config", "--skip-check-update", "--disable-telemetry",
                            "--quiet", "--format", "json", repo], stdout=subprocess.DEVNULL,
                           check=True, timeout=15, env={**os.environ, "TMPDIR": str(root)})
            assert not (root / ".aqua").exists()
        (repo / name).unlink()
    decoded = subprocess.run(["paikata-decode", repo / "expressions/iteration"],
                             input=b'["inputs.tf", "main.tf"]', capture_output=True, check=True, timeout=5,
                             env={**os.environ, "TF_VAR_create": "false"})
    assert json.loads(decoded.stdout)["terraform"] is None
    (repo / "broken.tfvars").write_text("enabled = [\n")
    compare_iac(root, repo, mixed=True, partial=expressions)
    assert (root / "calls").read_text().splitlines() == ["manifests"]
    report = json.loads((root / "out/findings.json").read_bytes())
    assert any(issue["file"] == "broken.tfvars" and issue["code"] == "invalid_terraform_syntax"
               for issue in report["configuration_issues"])


with tempfile.TemporaryDirectory() as working:
    root = Path(working)
    repo = root / "pods"
    shutil.copytree(Path(__file__).resolve().parents[1] / "fixtures/terraform-registry", repo)
    subprocess.run(["git", "init", "-q", "--template=", repo], check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                    "commit", "-qm", "registry controls"], cwd=repo, check=True)
    native, _ = compare_iac(root, repo)
    rows = [r for r in native["findings"] if r["scope"] == "iac:pods"]
    assert [(r["file"], r["line"]) for r in rows if r["rule_id"] == "GCP-0078"] == [("storage.tofu", 5)]
    composer = repo / "composer.json"
    lock = repo / "composer.lock"
    lock.write_text('{"packages":[{"name":"demo/lib","version":"1.0.0"}],"packages-dev":[]}')
    composer.write_text('{"require":{"demo/lib":"^1"},"require-dev":{}}')
    compare_iac(root, repo)
    assert not (root / "calls").exists()
    composer.write_text(json.dumps({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "demo"},
                                    "spec": {"containers": [{"name": "app", "image": "example:1"}]}}))
    mixed, _ = compare_iac(root, repo, mixed=True)
    assert (root / "config-args").exists()
    assert any(r["file"] == "composer.json" for r in mixed["findings"] if r["scope"] == "iac:pods")
    composer.unlink()
    lock.unlink()
    for body in [
        'resource "google_storage_bucket" "consumer" { name = module.archive.name }',
        'locals { nested = { project = var.project } }',
        'module "missing" { source = "example/archive/google" }',
        'output "missing" { value = module.missing.name }',
        'module "other" {\n source = "example/archive/google"\n version = "bad-version"\n}',
    ]:
        (repo / "other.tf").write_text(body + "\n")
        (root / "config-args").unlink(missing_ok=True)
        compare_iac(root, repo, mixed=True)
        assert "--skip-files" not in (root / "config-args").read_text()
    (repo / "other.tf").unlink()
    (repo / "metadata.yaml").write_text("apiVersion: example.org/v1\nkind: BlueprintMetadata\n")
    metadata = repo / "metadata.json"
    metadata.write_text("{}")
    compare_iac(root, repo, mixed=True)
    assert not (root / "calls").exists()
    assert "--skip-files" in (root / "config-args").read_text()
    for kind in ("Pod", "DeploymentConfig"):
        spec = {"hostUsers": False, "containers": [{"name": "app", "image": "example:1"}]}
        if kind == "DeploymentConfig":
            spec = {"template": {"spec": spec}}
        metadata.write_text(json.dumps({"apiVersion": "v1", "kind": kind, "metadata": {"name": "demo"}, "spec": spec}))
        compare_iac(root, repo, mixed=True)
        assert (root / "calls").read_text().splitlines() == ["manifests"]
        (root / "calls").unlink()
    metadata.write_text('{"apiVersion":"v1","kind":"Pod","spec":')
    compare_iac(root, repo, mixed=True, partial=rows)
    assert (root / "calls").read_text().splitlines() == ["manifests"]
    report = json.loads((root / "out/findings.json").read_bytes())
    assert any(issue["code"] == "invalid_kubernetes_syntax" for issue in report["configuration_issues"])
    # An oversized YAML file is a review gap only if it could be a Kubernetes manifest.
    metadata.write_text("{}")
    cassette = repo / "cassette.yml"
    cassette.write_text("interactions:\n- body: " + "x" * (17 << 20) + "\n")
    compare_iac(root, repo, mixed=True)
    with cassette.open("a") as f:
        f.write("- note: apiVersion and kind\n")
    compare_iac(root, repo, mixed=True, partial=rows)
    cassette.unlink()
    # Recorded YAML beyond the review budget is read but not reviewed unless it has the markers.
    cassettes = [repo / f"cassettes/{n}.yaml" for n in range(9)]
    cassettes[0].parent.mkdir()
    for path in cassettes:
        path.write_text("interactions:\n- body: " + "x" * (15 << 20) + "\n")
    compare_iac(root, repo, mixed=True)
    for path in cassettes:
        with path.open("a") as f:
            f.write("- note: apiVersion and kind\n")
    compare_iac(root, repo, mixed=True, partial=rows)
    shutil.rmtree(cassettes[0].parent)


for group in ("fail", "pass"):
    with tempfile.TemporaryDirectory() as working:
        root = Path(working)
        repo = root / "pods"
        shutil.copytree(Path(__file__).resolve().parents[1] / "fixtures/iac" / group, repo)
        subprocess.run(["git", "init", "-q", "--template=", repo], check=True)
        subprocess.run(["git", "add", "."], cwd=repo, check=True)
        subprocess.run(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                        "commit", "-qm", "policy controls"], cwd=repo, check=True)
        report, _ = compare_iac(root, repo)
        rows = [r for r in report["findings"] if r["scope"] == "iac:pods"]
        assert len({r["rule_id"] for r in rows}) == (33 if group == "fail" else 0)
        if group == "fail":
            (repo / "variable.tf").write_text('variable "enabled" { default = false }\n')
            (repo / "main.tf").write_text('resource "aws_efs_file_system" "demo" { encrypted = var.enabled }\n')
            native, _ = compare_iac(root, repo)
            assert any(r["rule_id"] == "AWS-0037" for r in native["findings"])
            (repo / "main.tf").write_text('resource "aws_efs_file_system" "demo" { encrypted = !var.enabled }\n')
            native, _ = compare_iac(root, repo)
            assert not any(r["rule_id"] == "AWS-0037" for r in native["findings"])
            (repo / "main.tf").write_text('resource "aws_efs_file_system" "demo" { encrypted = try(var.enabled, true) }\n')
            (repo / "Dockerfile").write_text("ARG BASE=alpine\nFROM $BASE\nUSER root\n")
            (repo / "other.Dockerfile").write_text("FROM scratch\nRUN apk add update\n")
            (repo / "arg.Dockerfile").write_text("FROM scratch\nARG DEMO_SECRET=one=two\n")
            compare_iac(root, repo, partial=[r for r in rows if r["file"] == "duplicate.Dockerfile"])
            fallback, _ = compare_iac(root, repo, mixed=True)
            assert any(r["rule_id"] == "AWS-0037" for r in fallback["findings"])
            assert not any(p.endswith(".tf") for p in (root / "config-args").read_text().splitlines())
            (repo / "variable.tf").unlink()
            (repo / "main.tf").unlink()
            (root / "calls").unlink(missing_ok=True)
            for path in repo.glob("*.Dockerfile"):
                path.unlink()
            decoder = root / "paikata-decode"
            decoder.write_text('#!/bin/sh\necho decode >> "' + str(root / "calls") + '"\nexit 2\n')
            decoder.chmod(0o700)
            docker_only, _ = compare_iac(root, repo, mixed=True)
            assert any(r["rule_id"] == "DS-0002" for r in docker_only["findings"])
            assert not (root / "calls").exists()
            decoder.unlink()
            for name, body in [("package.json", "{}"), ("extra.tfvars", "encrypted = true")]:
                (repo / name).write_text(body)
                compare_iac(root, repo, mixed=True)
                assert (root / "calls").read_text().splitlines() == ["manifests"]
                (root / "calls").unlink()
                (repo / name).unlink()


with tempfile.TemporaryDirectory() as working:
    root = Path(working)
    repo = root / "pods"
    subprocess.run(["git", "init", "-q", "--template=", repo], check=True)
    for (_, _, body), path in cases.items():
        dest = repo / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(body)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                    "commit", "-qm", "policy corpus"], cwd=repo, check=True)
    report, elapsed = compare_iac(root, repo)
    for path in cases.values():
        (repo / path).unlink()
    pod = repo / "pod.yaml"
    pod.write_text("""apiVersion: v1
kind: Pod
metadata: {name: demo, namespace: sandbox}
spec:
  automountServiceAccountToken: true
  hostAliases: []
  securityContext: {fsGroup: 0}
  containers:
  - name: first
    image: localhost:5000/example:1
    ports: [{containerPort: 80, hostPort: 8080}]
    securityContext:
      capabilities: {add: [SYS_MODULE, SYS_ADMIN, NET_RAW], drop: [ALL]}
  - name: second
    image: example.azurecr.io/example:latest
    securityContext:
      capabilities: {add: [SYS_MODULE, NET_RAW]}
  volumes:
  - name: socket
    hostPath: {path: /var/run/docker.sock}
  - name: etc
    hostPath: {path: /etc}
""")
    extra, _ = compare_iac(root, repo)
    counts = Counter(r["rule_id"] for r in extra["findings"])
    assert counts["KSV-0120"] == 4 and counts["KSV-0024"] == 2
    pod.write_text(pod.read_text().replace("  hostAliases: []", "  hostUsers: false"))
    isolated, _ = compare_iac(root, repo)
    ids = Counter(r["rule_id"] for r in isolated["findings"])
    assert counts["KSV-0020"] == 2 and ids["KSV-0020"] == 0 and ids["KSV-0012"] == 2
    template = """metadata:
  annotations:
    container.apparmor.security.beta.kubernetes.io/first: unconfined
spec:
  hostPID: true
  hostAliases: []
  automountServiceAccountToken: true
  securityContext:
    sysctls: [{name: kernel.example, value: '1'}]
  containers:
  - name: first
    image: example:1
    ports: [{containerPort: 80}]
  initContainers:
  - name: init
    image: example:latest
    securityContext: {capabilities: {drop: []}}
  volumes:
  - name: etc
    hostPath: {path: /etc}
"""
    for version, kinds in {
        "v1": ["ReplicationController"],
        "apps/v1": ["Deployment", "DaemonSet", "StatefulSet", "ReplicaSet"],
        "batch/v1": ["Job", "CronJob"],
    }.items():
        for kind in kinds:
            spec = "spec:\n  template:\n" + indent(template, "    ")
            if kind == "CronJob":
                spec = "spec:\n  jobTemplate:\n" + indent(spec, "    ")
            (repo / f"{kind}.yaml").write_text(
                f"apiVersion: {version}\nkind: {kind}\nmetadata: {{name: demo}}\n" + spec)
    service = "apiVersion: v1\nkind: Service\nmetadata: {name: demo}\nspec:\n  ports: [{port: 80}]\n"
    external = service + "  externalName: example.invalid\n"
    (repo / "services.yml").write_text("---\n".join([
        service, service + "  externalIPs: [192.0.2.1]\n", external, external.replace("demo", "other")]))
    prefix = "---\n" + pod.read_text() + "---\n" + service + "---\n"
    mixed = prefix + (repo / "Deployment.yaml").read_text()
    (repo / "mixed.yaml").write_bytes(mixed.replace("\n", "\r\n").encode())
    (repo / "legacy.yaml").write_text((repo / "DaemonSet.yaml").read_text().replace("apps/v1", "extensions/v1beta1"))
    resources = []
    for version, kinds in {
        "v1": ["Endpoints", "Namespace", "PersistentVolume", "PersistentVolumeClaim", "ServiceAccount"],
        "storage.k8s.io/v1": ["StorageClass"], "storage.k8s.io/v1beta1": ["StorageClass"],
        "autoscaling/v2": ["HorizontalPodAutoscaler"], "networking.k8s.io/v1": ["Ingress"],
        "policy/v1": ["PodDisruptionBudget"], "policy/v1beta1": ["PodDisruptionBudget"],
    }.items():
        for kind in kinds:
            resources.append(f"apiVersion: {version}\nkind: {kind}\nmetadata: {{name: demo, namespace: kube-system}}\n")
            if kind not in {"Endpoints", "ServiceAccount", "StorageClass", "Namespace"}:
                resources[-1] += "spec: {}\n"
    (repo / "resources.yaml").write_text("---\n".join(resources))
    system = pod.read_text().replace("sandbox", "kube-system")
    core = system.replace("name: demo,", "name: core, labels: {tier: control-plane, component: etcd},").replace(
        "spec:\n", "spec:\n  priorityClassName: system-node-critical\n")
    (repo / "system.yaml").write_text("---\n".join([system, system, core]))
    (repo / "secret.yaml").write_text("apiVersion: v1\nkind: Secret\n"
                                      "metadata: {name: demo, annotations: {copy: SENTINEL}}\n"
                                      "stringData: {demo: SENTINEL}\n")
    decoded = subprocess.run(["paikata-decode", repo], input=b'["secret.yaml"]', capture_output=True, check=True)
    assert b"SENTINEL" not in decoded.stdout + decoded.stderr
    rbac = "apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata: {name: demo}\nrules:\n"
    role = rbac + """- {apiGroups: [''], resources: [secrets, nodes/proxy], verbs: [get]}
- {apiGroups: ['*'], resources: ['*'], verbs: ['*']}
- {apiGroups: ['apps'], resources: [deployments], verbs: [list, watch]}
- {apiGroups: ['policy'], resources: [podsecuritypolicies], verbs: [use]}
"""
    binding = """apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: sample}
subjects: [{kind: Group, name: team}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: edit}
"""
    config = "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: demo}\ndata:\n"
    (repo / "rbac.yaml").write_text("---\n".join([
        role, role.replace("kind: Role", "kind: ClusterRole"), binding,
        binding.replace("RoleBinding", "ClusterRoleBinding").replace("edit", "view"),
        config + "  config.yaml: |\n    metrics: <<.GroupBy>>\n"]))
    monitor = "apiVersion: monitoring.coreos.com/v1\nkind: ServiceMonitor\nmetadata: {name: demo, namespace: kube-system}\n"
    (repo / "extensions.yml").write_text("---\n".join([
        monitor + "spec: {endpoints: [{port: metrics}]}\n",
        monitor.replace("ServiceMonitor", "PrometheusRule") + "spec: {groups: []}\n",
        "apiVersion: apiregistration.k8s.io/v1\nkind: APIService\nmetadata: {name: demo}\nspec: {version: v1}\n",
        "apiVersion: policy/v1beta1\nkind: PodSecurityPolicy\nmetadata: {name: demo}\nspec: {privileged: true}\n",
        "apiVersion: admissionregistration.k8s.io/v1alpha1\nkind: InitializerConfiguration\n"
        "metadata: {name: demo}\ninitializers: [{name: example.invalid}]\n"]))
    legacy = """apiVersion: v1
kind: Pod
metadata: {name: 'pod-{{suffix}}'}
spec:
  containers: [{name: app, image: 'example:1', command: ['echo', '{{message}}']}]
  volumes:
  - {name: disk, fc: {lun: legacy}}
  - {name: block, rbd: {imageformat: old}}
  - {name: data, storageos: {pool: test}}
  - {name: storage, scaleIO: {legacyOption: test}}
"""
    (repo / "storage.yaml").write_text(legacy + "---\napiVersion: v1\nkind: PersistentVolume\n"
                                       "metadata: {name: demo}\nspec: {storageos: {secretName: ref}}\n")
    workloads, _ = compare_iac(root, repo)
    rows = [r for r in workloads["findings"] if r["scope"] == "iac:pods"]
    services = [r for r in rows if r["rule_id"] == "KSV-0108"]
    assert len(services) == 2 and all("line" not in r for r in services)
    assert Counter(r["file"] for r in rows if r["rule_id"] == "KSV-0037") == {
        "resources.yaml": 6, "system.yaml": 2, "extensions.yml": 2}
    assert Counter(r["rule_id"] for r in rows if r["file"] == "rbac.yaml") == {
        "KSV-0041": 1, "KSV-0044": 2, "KSV-0046": 1, "KSV-0047": 2,
        "KSV-0111": 1, "KSV-0112": 1, "KSV-0113": 1}
    assert any(r["file"] == "storage.yaml" and r["rule_id"] == "KSV-0028" for r in rows)
    assert sum(r["rule_id"] == "KSV-0119" and r["file"] == "system.yaml" for r in rows) == 4
    assert sum(r["rule_id"] == "KSV-0004" and r["file"] == "Deployment.yaml" for r in rows) == 2
    assert [r["line"] for r in rows if r["file"] == "mixed.yaml" and r["rule_id"] == "KSV-0010"] == [
        len(prefix.splitlines()) + 4]
    assert {r["file"] for r in rows if r["rule_id"] == "KSV-0010"} == {
        "ReplicationController.yaml", "Deployment.yaml", "DaemonSet.yaml", "StatefulSet.yaml",
        "ReplicaSet.yaml", "Job.yaml", "CronJob.yaml", "mixed.yaml", "legacy.yaml"}
    chart = repo / "templates" / "app.yaml"
    chart.parent.mkdir(exist_ok=True)
    chart.write_text(legacy)
    compare_iac(root, repo, partial=rows)
    chart.unlink()
    other = repo / "other.yaml"
    for body in ["kind: [", service + "---\nkind: [", service + "---\n" + pod.read_text().replace("v1", "v2"),
                 "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: example}\n",
                 config + "  password: SENTINEL\n", config + "  settings: 'token=SENTINEL'\n",
                 monitor + "spec: {containers: []}\n", monitor + "spec: {endpoints: invalid}\n",
                 monitor.replace("/v1", "/v2") + "spec: {}\n",
                 rbac + "- {apiGroups: [''], resources: [pods], verbs: [create]}\n",
                 binding.replace("team", "system:anonymous"), legacy.replace("'pod-{{suffix}}'", "{{suffix}}"),
                 legacy.replace("fc: {lun: legacy}", "fc: invalid"), legacy.replace("volumes:", "unknownField:"),
                 (repo / "Deployment.yaml").read_text().replace("containers:", "unknownField:"),
                 "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata: {name: demo}\nspec: {ingressClassName: nginx}\n",
                 "apiVersion: v1\nkind: Secret\nmetadata: {name: demo}\nspec: {containers: []}\n",
                 pod.read_text().replace("fsGroup: 0", "fsGroup: 0, fsGroup: 1"),
                 pod.read_text().replace("fsGroup: 0", "runAsNonRoot: yes")]:
        other.write_text(body)
        compare_iac(root, repo, partial=rows)

    other.write_text(external + "---\n" + binding.replace("team", "system:anonymous"))
    (repo / "Dockerfile").write_text("FROM scratch\nUSER root\n")
    (repo / "main.tf").write_text('resource "aws_s3_bucket" "example" {}\n')
    (repo / "*.yaml").write_text(external)
    chart = repo / "chart" / "templates" / "pod.yaml"
    chart.parent.mkdir(parents=True)
    (chart.parent.parent / "Chart.yaml").write_text("apiVersion: v2\nname: demo\nversion: 1.0.0\n")
    chart.write_text(pod.read_text())
    mixed, _ = compare_iac(root, repo, mixed=True)
    args = (root / "config-args").read_text().splitlines()
    skipped = {Path(args[i+1]).relative_to(repo).as_posix() for i, arg in enumerate(args) if arg == "--skip-files"}
    assert {"pod.yaml", "secret.yaml", "mixed.yaml", "Dockerfile", "main.tf"} <= skipped
    assert not skipped.intersection({"other.yaml", "*.yaml", "chart/templates/pod.yaml", "chart/Chart.yaml"})
    targets = {r["file"] for r in mixed["findings"] if r["scope"] == "iac:pods"}
    assert {"pod.yaml", "other.yaml", "Dockerfile", "main.tf", "*.yaml"} <= targets

assert len({r["fingerprint"] for r in report["findings"]}) == len(report["findings"]), "duplicate fingerprint"
observed = defaultdict(set)
for finding in report["findings"]:
    if finding["scope"] == "iac:pods" and finding["rule_id"].startswith("KSV-"):
        observed[finding["file"]].add(int(finding["rule_id"][4:]))
    elif finding["scope"] == "sast:pods":
        observed[finding["file"]].add(finding["rule_id"])

scores = Counter()
disagreements = []
for (family, verdict, _), path in cases.items():
    if family not in checks:
        scores["unscored"] += 1
        continue
    flagged = bool(observed[path] & checks[family])
    outcome = ("TP" if flagged else "FN") if verdict == "fail" else ("FP" if flagged else "TN")
    scores[outcome] += 1
    if outcome.startswith("F"):
        disagreements.append(f"{outcome} {path}")
print(f"General scan vs. PSA: {len(cases)} distinct fixtures, {dict(scores)}, {elapsed:.2f}s")
print(*sorted(disagreements), sep="\n")
assert len(cases) == 370 and scores["unscored"] == 23
assert scores["TP"] == 273 and scores["TN"] >= 56, "Kubernetes policy regression"
