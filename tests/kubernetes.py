"""Evaluate the shared policy families in the Kubernetes Pod Security Admission test corpus."""

import gzip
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

GIT = "/test-python/bin/git" if Path("/test-python/bin/git").is_file() else "git"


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
    cmd = [shutil.which("paikata"), "psa", directory, "--offline", "--level", level, "--minor", version[3:],
           "--target", "fixtures", "--out", out]
    env = os.environ.copy()
    env.pop("PAIKATA_PSA_BIN", None)
    env["PATH"] = "/no-helper"
    result = subprocess.run(cmd, env=env, check=True, capture_output=True)
    reference = out.parent / "reference"
    subprocess.run([*cmd[:-1], reference], check=True, capture_output=True,
                   env=dict(os.environ, PAIKATA_PSA_BIN=shutil.which("paikata-psa")))
    for name in ("findings.json", "findings.sarif"):
        assert (out / name).read_bytes() == (reference / name).read_bytes(), (level, version, name)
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

    pod = {"apiVersion": "v1", "kind": "Pod", **workload}
    pod["spec"]["ephemeralContainers"] = [
        {"name": "debug", "securityContext": {"privileged": True, "runAsUser": 0}}]
    manifest.write_text("---\n" + json.dumps(pod) + "\n---\n" + json.dumps(
        {"kind": "PodList", "metadata": {"continue": "SENTINEL"}, "items": [pod, pod]}))
    repeated = evaluate(manifest, out, "restricted", "v1.34")
    assert repeated["failed_scopes"] == ["psa-restricted-v1.34:fixtures"]
    assert repeated["pod_security"]["workloads"] == 3
    assert Counter(row["rule_id"] for row in repeated["findings"]) == {
        "privileged": 3, "allowPrivilegeEscalation": 3, "capabilities_restricted": 3,
        "runAsNonRoot": 3, "runAsUser": 3, "seccompProfile_restricted": 3,
    }

    pod["spec"]["containers"][0]["securityContext"] = {"unknown": "SENTINEL"}
    manifest.write_text(json.dumps(pod))
    unknown = evaluate(manifest, out, "baseline", "v1.34")
    assert unknown["failed_scopes"] == ["psa-baseline-v1.34:fixtures"]
    assert [r["rule_id"] for r in unknown["findings"]] == ["privileged"]

    manifest.write_text("""apiVersion: v1
kind: Pod
metadata: {name: SENTINEL}
spec:
  containers:
  - name: first
    securityContext: &shared {privileged: true}
  - name: second
    securityContext: *shared
""")
    anchored = evaluate(manifest, out, "baseline", "v1.34")
    assert not anchored["failed_scopes"] and [r["rule_id"] for r in anchored["findings"]] == ["privileged"]

    # Each document matches the Go decoder: YAML 1.1 octal, integral floats, merge keys,
    # case-insensitive envelope keys, null annotations and numeric quantities.
    manifest.write_text("---\n".join([
        "apiVersion: v1\nkind: Pod\nmetadata: {name: a}\nspec:\n  securityContext: {runAsUser: 00}\n"
        "  containers: [{name: a, ports: [{containerPort: 80, hostPort: 0123}]}]\n",
        "apiVersion: v1\nkind: Pod\nmetadata: {name: b}\nspec:\n  securityContext: {runAsUser: 1e3}\n"
        "  containers: [{name: a, resources: {limits: {cpu: 1, memory: 1e9}, requests: {cpu: '+.5'}}}]\n",
        "apiVersion: v1\nkind: Pod\nmetadata: {name: c}\nspec:\n  securityContext: &s {runAsUser: 0}\n"
        "  containers:\n  - name: a\n    securityContext:\n      <<: *s\n      privileged: true\n",
        "apiVersion: apps/v1\nKind: Deployment\nMetadata: {Name: d}\nSpec:\n  Template:\n"
        "    Metadata: {annotations: {container.apparmor.security.beta.kubernetes.io/a: null}}\n"
        "    spec: {hostPID: true, containers: [{name: a}]}\n",
    ]))
    lenient = evaluate(manifest, out, "restricted", "v1.34")
    assert not lenient["failed_scopes"] and lenient["pod_security"]["workloads"] == 4
    by_document = Counter((r["detail"].split(":")[0], r["rule_id"]) for r in lenient["findings"])
    assert by_document["Document 1", "runAsUser"] == by_document["Document 1", "hostPorts"] == 1
    assert not by_document["Document 2", "runAsUser"]
    assert by_document["Document 3", "privileged"] == by_document["Document 3", "runAsUser"] == 1
    assert by_document["Document 4", "hostNamespaces"] == 1 and not by_document["Document 4", "appArmorProfile"]

    # Go keeps these as strings or rejects them; native decoding must not claim coverage.
    for value in ("tRue", "08", "-\tname: a"):
        body = "apiVersion: v1\nkind: Pod\nmetadata: {name: e}\nspec:\n  containers:\n  - name: a\n    image: %s\n" % value
        if value.startswith("-"):
            body = "apiVersion: v1\nkind: Pod\nmetadata: {name: e}\nspec:\n  containers:\n  " + value + "\n"
        manifest.write_text(body)
        subprocess.run([shutil.which("paikata"), "psa", manifest, "--offline", "--target", "fixtures", "--out", out],
                       check=True, capture_output=True, env={**os.environ, "PATH": "/no-helper"})
        assert json.loads((out / "findings.json").read_text())["failed_scopes"] == ["psa-restricted-v1.34:fixtures"]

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
                   env={**os.environ, "TRIVY_NO_PROGRESS": "true", "PAIKATA_PSA_BIN": shutil.which("paikata-psa")})
    for name in ("findings.json", "findings.sarif"):
        assert (root / "out" / name).read_bytes() == (root / "reference" / name).read_bytes(), name
    return report, elapsed


def forced(root, repo, out):
    """Report bytes when the decoder fails, so Trivy scans every configuration file."""
    stub = root / "no-decode"
    stub.write_text("#!/bin/sh\nexit 2\n")
    stub.chmod(0o700)
    subprocess.run(["paikata", "scan", repo, "--offline", "--out", root / "forced"], check=True,
                   env={**os.environ, "PAIKATA_DECODE_BIN": str(stub)})
    for name in ("findings.json", "findings.sarif"):
        assert (root / "forced" / name).read_bytes() == (root / out / name).read_bytes(), name


with tempfile.TemporaryDirectory() as working:
    root = Path(working)
    repo = root / "pods"
    shutil.copytree(Path(__file__).resolve().parents[1] / "fixtures/terraform", repo)
    subprocess.run([GIT, "init", "-q", "--template=", repo], check=True)
    subprocess.run([GIT, "add", "."], cwd=repo, check=True)
    subprocess.run([GIT, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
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
    native_files = {p for p in (repo / "expressions").rglob("*") if p.is_file()}

    def skipped_files():
        args = (root / "config-args").read_text().splitlines()
        return {Path(p) for flag, p in zip(args, args[1:]) if flag == "--skip-files"}

    # A self-referencing module stays with Trivy; independent configurations remain native.
    cycle = repo / "cycle.tf"
    cycle.write_text('module "loop" { source = "./" }\n')
    compare_iac(root, repo, mixed=True)
    assert skipped_files() == native_files
    cycle.unlink()
    # Exhausting the shared expansion budget sends every Terraform file to Trivy.
    fanout = repo / "fanout.tf"
    fanout.write_text("".join(f'module "copy{i}" {{\n  source = "./expressions/shared/storage"\n'
                              '  enabled = false\n}\n' for i in range(1500)))
    start = time.monotonic()
    compare_iac(root, repo, mixed=True)
    assert time.monotonic() - start < 60
    assert not (root / "config-args").exists() or not skipped_files()
    fanout.unlink()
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
    # Inherited TF_VAR_* values could override defaults, so Terraform goes to Trivy.
    os.environ["TF_VAR_create"] = "false"
    (root / "config-args").unlink(missing_ok=True)
    compare_iac(root, repo, mixed=True)
    del os.environ["TF_VAR_create"]
    assert not (root / "config-args").exists() or not skipped_files()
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
    subprocess.run([GIT, "init", "-q", "--template=", repo], check=True)
    subprocess.run([GIT, "add", "."], cwd=repo, check=True)
    subprocess.run([GIT, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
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
    # Rust decodes the Pod alongside Terraform, so Trivy config doesn't run.
    assert not (root / "config-args").exists()
    assert any(r["file"] == "composer.json" for r in mixed["findings"] if r["scope"] == "iac:pods")
    composer.unlink()
    lock.unlink()
    nuget = repo / "packages.lock.json"
    nuget.write_text('{"version":1,"dependencies":{"net8.0":{"Example":{"type":"Direct","resolved":"1.0.0"}}}}')
    compare_iac(root, repo)
    nuget.write_text(json.dumps({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "demo"},
                                "spec": {"containers": [{"name": "app", "image": "example:1"}]}}))
    mixed, _ = compare_iac(root, repo, mixed=True)
    assert any(r["file"] == "packages.lock.json" for r in mixed["findings"] if r["scope"] == "iac:pods")
    nuget.unlink()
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
    # Neither file is a Kubernetes, CloudFormation, ARM or plan document, so Trivy's checks ignore both.
    (repo / "metadata.yaml").write_text("apiVersion: example.org/v1\nkind: BlueprintMetadata\n")
    metadata = repo / "metadata.json"
    metadata.write_text("{}")
    compare_iac(root, repo)
    assert not (root / "calls").exists()
    for kind in ("Pod", "DeploymentConfig"):
        spec = {"hostUsers": False, "containers": [{"name": "app", "image": "example:1"}]}
        if kind == "DeploymentConfig":
            spec = {"template": {"spec": spec}}
        metadata.write_text(json.dumps({"apiVersion": "v1", "kind": kind, "metadata": {"name": "demo"}, "spec": spec}))
        compare_iac(root, repo, mixed=True)
        # Rust decodes the Pod; the legacy DeploymentConfig keeps the diagnostic pass.
        calls = root / "calls"
        assert (calls.read_text().splitlines() if calls.exists() else []) == (["manifests"] if kind != "Pod" else [])
        calls.unlink(missing_ok=True)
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


# Workflow YAML, extensionless files and other JSON don't need the configuration scan unless Trivy's
# built-in checks read them or an Ansible playbook could pull them into a project.
with tempfile.TemporaryDirectory() as working:
    root = Path(working)
    repo = root / "pods"
    (repo / ".github/workflows").mkdir(parents=True)
    (repo / ".github/workflows/ci.yml").write_text(
        "on: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo apiVersion kind\n")
    (repo / ".github/ISSUE_TEMPLATE").mkdir()
    (repo / ".github/ISSUE_TEMPLATE/Bug Report.yml").write_text("name: Bug\nbody: []\n")
    (repo / "LICENSE").write_text("MIT\n")
    (repo / "hosts").write_text("[web]\nexample.org\n")
    (repo / "tsconfig.json").write_text('{"compilerOptions": {"strict": true}}')
    (repo / "secrets.yml").write_text("production:\n  key: <%= ENV['KEY'] %>\n")
    (repo / "Dockerfile").write_text("FROM alpine:3.20\nUSER app\nHEALTHCHECK CMD true\n")
    # Trivy reads neither as a Dockerfile: one fails its parser, the other has another name.
    (repo / "Dockerfile.dockerignore").write_text("**/.git\n")
    (repo / "dockerfile_test.go").write_text("package main\n")
    (repo / "infra").mkdir()
    (repo / "infra/main.parameters.json").write_text(json.dumps({
        "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
        "contentVersion": "1.0.0.0", "parameters": {"location": {"value": "${AZURE_LOCATION}"}}}))
    (repo / ".oxlintrc.json").write_text('{"$schema": "./schema.json", // local\n "rules": {}}')
    (repo / "launchSettings.json").write_text('{"$schema": "https://json.schemastore.org/a.json"}', encoding="utf-8-sig")
    (repo / "cache.yaml").write_text("listeners:\n  - !<org.demo.Listener> {}\n")
    (repo / "broken.tar.gz").write_text("broken\n")
    # Trivy's only Ansible checks read `s3_bucket` tasks, and no play here reaches the one in `unused`.
    (repo / "app/roles/web/tasks").mkdir(parents=True)
    (repo / "app/roles/web/tasks/main.yml").write_text("- command: ls\n")
    (repo / "app/roles/Admin.java").write_text("class Admin {}\n")
    (repo / "app/inventory").write_text("[web]\nexample.org\n")
    (repo / "app/site.yml").write_text(
        "- hosts: all\n  tasks: [{ping: }, {include_tasks: '{{ undefined }}.yml'}]\n  roles: [web]\n"
        "- import_playbook: deploy.yml\n")
    (repo / "app/deploy.yml").write_text("- hosts: all\n  tasks: [{import_tasks: roles/web/tasks/other.yml}]\n")
    (repo / "app/roles/web/tasks/other.yml").write_text("- include_role: {name: db, tasks_from: setup}\n")
    (repo / "app/ansible.cfg").write_text("[defaults]\n# Local hosts\ninventory = inventory\n")
    for name, body in [("web/meta/main.yml", "dependencies: [{role: db}]\n"), ("db/tasks/setup.yml", "- command: ls\n"),
                       ("unused/tasks/main.yml", "- s3_bucket: {name: demo}\n")]:
        (repo / "app/roles" / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / "app/roles" / name).write_text(body)
    subprocess.run([GIT, "init", "-q", "--template=", repo], check=True)
    subprocess.run([GIT, "add", "."], cwd=repo, check=True)
    subprocess.run([GIT, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                    "commit", "-qm", "inert inputs"], cwd=repo, check=True)
    compare_iac(root, repo)
    assert not (root / "calls").exists()
    for name, body in [
        ("site.yml", "- hosts: all\n  tasks:\n    - amazon.aws.s3_bucket: {name: demo}\n"),
        ("app/roles/db/tasks/main.yml", "- s3_bucket: {name: demo}\n"),
        ("template.yaml", "Resources:\n  Bucket:\n    Type: AWS::S3::Bucket\n"),
        ("template.json", '{"Resources": {"Bucket": {"Type": "AWS::S3::Bucket"}}}'),
        ("azuredeploy.json", json.dumps({
            "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
            "resources": [{"type": "Microsoft.Storage/storageAccounts", "name": "demo",
                           "properties": {"supportsHttpsTrafficOnly": False}}]})),
        ("plan.json", '{"format_version": "1.2", "terraform_version": "1.9.0"}'),
    ]:
        (root / "config-args").unlink(missing_ok=True)
        (repo / name).write_text(body)
        compare_iac(root, repo, mixed=True)
        # Rust adapts supported CloudFormation templates; the rest need Trivy.
        assert (root / "config-args").exists() != name.startswith("template."), name
        (repo / name).unlink()
    # Test cycles in Rust: isolating them here triggers repeated Trivy stack overflows.
    for name, body in [
        ("app/empty.yml", "- hosts: all\n  tasks:\n  -\n"),
        ("app/ansible.cfg", "[defaults]\ninventory\n"),
    ]:
        path = repo / name
        path.write_text(body)
        subprocess.run(["paikata", "scan", repo, "--offline", "--out", root / "out"], check=True)
        gap = json.loads((root / "out/findings.json").read_bytes())
        assert any(s.startswith("iac:") for s in gap["failed_scopes"]), name
        forced(root, repo, "out")
        path.unlink()


for group in ("fail", "pass"):
    with tempfile.TemporaryDirectory() as working:
        root = Path(working)
        repo = root / "pods"
        shutil.copytree(Path(__file__).resolve().parents[1] / "fixtures/iac" / group, repo)
        subprocess.run([GIT, "init", "-q", "--template=", repo], check=True)
        subprocess.run([GIT, "add", "."], cwd=repo, check=True)
        subprocess.run([GIT, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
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
            # Variable base images, shell words and ARG defaults are evaluated natively.
            (repo / "Dockerfile").write_text("ARG BASE=alpine\nFROM $BASE\nUSER root\n")
            (repo / "other.Dockerfile").write_text(
                "FROM scratch AS build\nRUN apk add update && export A=1 && echo \"$A\" > /dev/null 2>&1\n"
                "COPY --chown=a:b --from=build /a /b\nWORKDIR $HOME\n")
            (repo / "arg.Dockerfile").write_text("FROM scratch\nARG DEMO_SECRET=one=two\nENV A=1 GITHUB_TOKEN=2\n")
            fallback, _ = compare_iac(root, repo, mixed=True)
            assert any(r["rule_id"] == "AWS-0037" for r in fallback["findings"])
            args = (root / "config-args").read_text().splitlines()
            skipped = {Path(p).name for flag, p in zip(args, args[1:]) if flag == "--skip-files"}
            assert {"Dockerfile", "other.Dockerfile", "arg.Dockerfile", "duplicate.Dockerfile"} <= skipped
            assert not any(p.endswith(".tf") for p in args)
            forced(root, repo, "out")
            found = {(r["file"], r["rule_id"]) for r in fallback["findings"]}
            assert {("Dockerfile", "DS-0001"), ("other.Dockerfile", "DS-0006"), ("other.Dockerfile", "DS-0017"),
                    ("other.Dockerfile", "DS-0025"), ("arg.Dockerfile", "DS-0031")} <= found
            assert ("other.Dockerfile", "DS-0009") not in found
            # A Dockerfile left for Trivy joins its batch, so every Dockerfile goes with it.
            (repo / "function.Dockerfile").write_text("FROM scratch\nRUN f() { apk add curl; }; f\n")
            compare_iac(root, repo, partial=[])
            compare_iac(root, repo, mixed=True)
            assert "--skip-files" not in (root / "config-args").read_text().splitlines()
            forced(root, repo, "out")
            # Conflicting global ARG defaults make Trivy's DS001 fail for every Dockerfile.
            (repo / "function.Dockerfile").write_text("ARG A=1\nARG A=2\nFROM alpine\n")
            conflict, _ = compare_iac(root, repo, mixed=True)
            assert not any(r["rule_id"] == "DS-0001" for r in conflict["findings"])
            forced(root, repo, "out")
            (repo / "variable.tf").unlink()
            (repo / "main.tf").unlink()
            (root / "calls").unlink(missing_ok=True)
            for path in repo.glob("*.Dockerfile"):
                path.unlink()
            # Trivy joins a plain heredoc's lines with `;`, so a blank line makes its shell parser fail
            # and hides the update without an install. It doesn't read the input of another shell.
            for body, found in [
                ("RUN <<EOF\napt-get update\nEOF\n", True),
                ("RUN <<EOF\napt-get update\n\nid\nEOF\n", False),
                ("RUN <<-'EOF' bash\n\tset -e\n\n\tif id; then\n\t  apt-get update\n\tfi\n\tEOF\n", False),
                ("RUN <<EOF\n#!/bin/sh\napt-get update\nEOF\n", False),
                ("RUN cat <<EOF > /a && apt-get update\n$HOME\nEOF\n", True),
                ("COPY --chown=\"$UID:0\" <<A <<B /etc/\na\nA\nb\nB\nRUN apt-get update\n", True),
            ]:
                (repo / "Dockerfile").write_text(f"FROM scratch\n{body}", encoding="utf-8-sig")
                docker_only, _ = compare_iac(root, repo)
                assert ("DS-0017" in {r["rule_id"] for r in docker_only["findings"]}) == found, body
                forced(root, repo, "out")
            # Trivy crashes on a lint directive after the first instruction, which stays a gap.
            (repo / "Dockerfile").write_text("FROM scratch\n# check=skip=all\nRUN id\n")
            compare_iac(root, repo, mixed=True, partial=[])
            # Trivy still reads a custom escape directive.
            (repo / "Dockerfile").write_text("# escape=`\nFROM scratch\n")
            (root / "calls").unlink(missing_ok=True)
            # The manifest review ignores package metadata without both Kubernetes markers.
            for name, body, review in [("package.json", "{}", []),
                                       ("package.json", '{"description": "apiVersion kind"}', ["manifests"]),
                                       ("extra.tfvars", "encrypted = true", ["manifests"])]:
                (repo / name).write_text(body)
                compare_iac(root, repo, mixed=True)
                calls = root / "calls"
                assert (calls.read_text().splitlines() if calls.exists() else []) == review, name
                calls.unlink(missing_ok=True)
                (repo / name).unlink()


with tempfile.TemporaryDirectory() as working:
    root = Path(working)
    repo = root / "pods"
    subprocess.run([GIT, "init", "-q", "--template=", repo], check=True)
    for name, expression in [("native", ".Values.name"), ("fallback", 'now | date "app-2006"')]:
        chart = repo / name
        (chart / "templates").mkdir(parents=True)
        (chart / "Chart.yaml").write_text(f"apiVersion: v2\nname: {name}\nversion: 1.0.0\n")
        (chart / "values.yaml").write_text("name: demo\n")
        (chart / "templates/_helpers.tpl").write_text('{{ define "example" }}demo{{ end }}\n')
        (chart / "templates/pod.yaml").write_text("""apiVersion: v1
kind: Pod
metadata: {name: {{ EXPRESSION }}}
spec:
  containers:
  - name: app
    image: app:1
""".replace("EXPRESSION", expression))
    templates = repo / "native/templates"
    (templates / "deployment.yaml").write_text('''{{- $u := urlParse "https://demo:443/api" -}}
{{- $parts := split ":" $u.host -}}
{{- if and (eq $parts._0 $u.hostname) (semverCompare "^1.31.0" .Capabilities.KubeVersion.Version) }}
apiVersion: apps/v1
kind: Deployment
metadata: {name: {{ $parts._0 }}, annotations: null}
spec:
  template:
    spec:
      volumes:
      initContainers:
      containers:
      - name: app
        image: {{ last (fromYamlArray "[app:1, app:2]") }}
        command:
        args:
        volumeMounts:
        env:
        envFrom:
{{- end }}
''')
    crd = repo / "large.yaml"
    crd.write_text("apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\n"
                   "metadata: {name: widgets.example.org, namespace: kube-system}\n"
                   "spec:\n  description: " + "x" * (1 << 20) + "\n")
    (templates / "secret.yaml").write_text('''{{- $ca := genCA "example" 365 -}}
{{- $cert := genSignedCert "app" nil (list "app.local") 30 $ca -}}
apiVersion: v1
kind: Secret
metadata: {name: demo}
data:
  password: {{ randAlphaNum 20 | b64enc | quote }}
  tls.crt: {{ $cert.Cert | b64enc }}
  tls.key: {{ $cert.Key | b64enc }}
''')
    (templates / "webhook.yaml").write_text('''{{- $ca := genCA "webhook" 365 -}}
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata: {name: webhook}
webhooks:
  - clientConfig:
      caBundle: {{ $ca.Cert | b64enc }}
''')
    subprocess.run([GIT, "add", "."], cwd=repo, check=True)
    subprocess.run([GIT, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                    "commit", "-qm", "independent charts"], cwd=repo, check=True)
    mixed, _ = compare_iac(root, repo, mixed=True)
    args = (root / "config-args").read_text().splitlines()
    skipped = [Path(p) for flag, p in zip(args, args[1:]) if flag == "--skip-files"]
    assert skipped == sorted([crd, *(p for p in (repo / "native").rglob("*") if p.is_file())]), skipped
    assert not (root / "calls").exists()
    assert any(r["file"] == "large.yaml" and r["rule_id"] == "KSV-0037" for r in mixed["findings"])
    assert [r["file"] for r in mixed["findings"] if r["scope"] == "iac:pods" and r["rule_id"] == "KSV-0012"] == [
        "fallback/templates/pod.yaml", "native/templates/deployment.yaml", "native/templates/pod.yaml"]

    for name in ("unavailable", "rejected", "empty"):
        chart = repo / name
        (chart / "templates").mkdir(parents=True)
        header = f"apiVersion: v2\nname: {name}\nversion: 1.0.0\n"
        if name == "unavailable":
            header += "dependencies:\n- name: missing\n  version: 1.0.0\n  repository: file://missing\n"
        (chart / "Chart.yaml").write_text(header)
    (repo / "rejected/templates/fail.yaml").write_text('{{ include "missing" . }}\n')
    (repo / "fallback/templates/fail.yaml").write_text('{{ if now }}{{ fail "SENTINEL-HELM" }}{{ end }}\n')
    args = root / "config-args"
    args.unlink()
    subprocess.run(["paikata", "scan", repo, "--offline", "--out", root / "gaps"], check=True,
                   env={**os.environ, "PATH": f"{root}:{os.environ['PATH']}"})
    skipped = args.read_text().splitlines()
    assert str(repo / "rejected/Chart.yaml") in skipped
    assert str(repo / "fallback/Chart.yaml") not in skipped
    forced(root, repo, "gaps")
    gaps = json.loads((root / "gaps/findings.json").read_bytes())
    assert gaps["failed_scopes"] == gaps["skipped_scopes"] == ["iac:pods"]
    assert gaps["configuration_issues"] == [
        {"file": f"{name}/Chart.yaml", "code": "skipped_helm_chart"}
        for name in ("fallback", "rejected", "unavailable")]
    assert any(r["rule_id"] == "KSV-0012" and r["file"] == "native/templates/pod.yaml" for r in gaps["findings"])
    for name in ("findings.json", "findings.sarif"):
        assert b"SENTINEL-HELM" not in (root / "gaps" / name).read_bytes()

    (repo / "proc").mkdir()
    shutil.copyfile(repo / "unavailable/Chart.yaml", repo / "proc/Chart.yaml")
    for name in ("packaged", "empty", "unrelated"):
        with tarfile.open(repo / f"{name}.tgz", "w:gz") as archive:
            archive.add(repo / "rejected/Chart.yaml", f"{name}/{'README' if name == 'unrelated' else 'Chart.yaml'}")
            archive.add(repo / "rejected/templates/fail.yaml", f"{name}/templates/fail.yaml")
    with tarfile.open(repo / "damaged.tgz", "w:gz", format=tarfile.USTAR_FORMAT) as archive:
        archive.add(repo / "rejected/Chart.yaml", "damaged/Chart.yaml")
    with gzip.open(repo / "damaged.tgz", "rb") as archive:
        first = archive.read(1024)
    (repo / "damaged.tgz").write_bytes(gzip.compress(first + b"incomplete header"))
    (repo / "broken.yaml").write_text("apiVersion: v1\nkind: Pod\nmetadata: [\n")
    subprocess.run(["paikata", "scan", repo, "--offline", "--out", root / "archives"], check=True)
    forced(root, repo, "archives")
    issues = json.loads((root / "archives/findings.json").read_bytes())["configuration_issues"]
    assert {"file": "broken.yaml", "code": "invalid_kubernetes_syntax"} in issues
    assert [i["file"] for i in issues if i["code"] == "skipped_helm_chart"] == [
        "damaged.tgz", "fallback/Chart.yaml", "packaged.tgz", "rejected/Chart.yaml", "unavailable/Chart.yaml"]


with tempfile.TemporaryDirectory() as working:
    root = Path(working)
    repo = root / "pods"
    subprocess.run([GIT, "init", "-q", "--template=", repo], check=True)
    for (_, _, body), path in cases.items():
        dest = repo / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(body)
    subprocess.run([GIT, "add", "."], cwd=repo, check=True)
    subprocess.run([GIT, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                    "commit", "-qm", "policy corpus"], cwd=repo, check=True)
    for tool in ("paikata-decode", "paikata-psa"):
        wrapper = root / tool
        wrapper.write_text(f'#!/bin/sh\necho {tool} >> "{root}/calls"\nexit 2\n')
        wrapper.chmod(0o700)
    report, elapsed = compare_iac(root, repo)
    assert not (root / "calls").exists()
    for path in cases.values():
        (repo / path).unlink()
    workload = """apiVersion: v1
kind: Pod
metadata: {name: demo}
spec:
  hostUsers: false
  securityContext: {runAsUser: 123}
  containers:
  - name: app
    image: 'example:1'
    securityContext:
      privileged: true
  initContainers:
  - {name: init, image: 'example:2'}
  ephemeralContainers:
  - {name: debug, image: 'example:3'}
"""
    (repo / "private.yaml").write_text(workload)
    (repo / "multi.yml").write_bytes(("---\n" + workload + "---\n" + workload.replace(
        "debug, image:", "debug, securityContext: {runAsUser: 0}, image:").replace(
        "hostUsers: false", "hostUsers: true")).replace("\n", "\r\n").encode())
    (repo / "mixed.yaml").write_text(workload + """---
apiVersion: v1
kind: ConfigMap
metadata: {name: settings}
data: {password: SENTINEL}
""")
    (repo / "role.yaml").write_text("""apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: sample}
rules:
- apiGroups: ['']
  resources: [pods]
  verbs: [create]
""")
    (repo / "override.yaml").write_text(workload.replace("privileged: true", "runAsUser: 0"))
    # Numeric quantities, LimitRange items, extension kinds and legacy plugin options decode natively.
    (repo / "decoded.yaml").write_text("""apiVersion: v1
kind: Pod
metadata: {name: numbers, namespace: kube-system}
spec:
  securityContext: {runAsUser: 2.0e4}
  containers:
  - name: app
    image: 'example:1'
    resources: {limits: {cpu: 0.5, memory: 1e9}, requests: {cpu: '.5'}}
  volumes:
  - {name: disk, fc: {lun: 0}}
---
apiVersion: v1
kind: LimitRange
metadata: {name: small}
spec: {limits: [{type: Container, max: {cpu: 2}, default: {memory: 512Mi}}]}
---
apiVersion: monitoring.coreos.com/v1
kind: ServiceMonitor
metadata: {name: metrics, namespace: kube-system}
spec: {selector: {matchLabels: {app: demo}}, endpoints: [{port: metrics}]}
""")
    panel, _ = compare_iac(root, repo)
    assert not (root / "calls").exists()
    assert b"SENTINEL" not in (root / "out/findings.json").read_bytes() + (root / "out/findings.sarif").read_bytes()
    panel_counts = Counter((r["file"], r["rule_id"]) for r in panel["findings"] if r["scope"] == "iac:pods")
    assert panel_counts["private.yaml", "KSV-0012"] == panel_counts["private.yaml", "KSV-0020"] == 0
    assert panel_counts["multi.yml", "KSV-0012"] == 4 and panel_counts["multi.yml", "KSV-0020"] == 2
    assert panel_counts["mixed.yaml", "KSV-0012"] == panel_counts["override.yaml", "KSV-0012"] == 2
    assert panel_counts["role.yaml", "KSV-0048"] == 1
    assert panel_counts["decoded.yaml", "KSV-0028"] == 1 and not panel_counts["decoded.yaml", "KSV-0020"]
    assert panel_counts["decoded.yaml", "KSV-0037"] == 2 and panel_counts["decoded.yaml", "KSV-0039"] == 1
    assert [r["line"] for r in panel["findings"] if r["rule_id"] == "KSV-0017" and r["file"] == "multi.yml"] == [9, 25]

    partial = [r for r in panel["findings"] if r["scope"] == "iac:pods"]
    other = repo / "ambiguous.yaml"
    # Trivy's policies see an octal number's digits as decimal, and its parser lets a flow collection
    # close under its key. A tab in the indentation is a syntax error, so that manifest stays a gap.
    for user, high in [("012000", True), ("07777", False)]:
        other.write_text(workload.replace("  hostUsers: false\n", "")
                         .replace("{runAsUser: 123}", "{\n    runAsUser: " + user + "\n  }"))
        octal, _ = compare_iac(root, repo)
        assert any(r["file"] == other.name and r["rule_id"] == "KSV-0020" for r in octal["findings"]) != high
        assert not (root / "calls").exists()
    other.write_text(workload.replace("  securityContext: {runAsUser: 123}", "\t\n  securityContext: {runAsUser: 123}"))
    compare_iac(root, repo, mixed=True, partial=partial)
    (root / "calls").unlink()
    for extra in ["  securityContext: &ctx {runAsUser: 123}", "  securityContext: {runAsUser: 0x7B}",
                  "  securityContext: {runAsNonRoot: yes}", "  securityContext: {runAsUser: 123, runAsUser: 0}",
                  "  securityContext: {unknown: 1}", "  securityContext: {runAsUser: !!int 123}"]:
        other.write_text(workload.replace("  securityContext: {runAsUser: 123}", extra))
        compare_iac(root, repo, partial=partial)
        # Rust declines the file and classifies it without the Go decoder, so Trivy reads it.
        assert (root / "calls").read_text().splitlines() == ["manifests"]
        (root / "calls").unlink()
    for path in repo.glob("*.y*ml"):
        path.unlink()

    app = {"name": "app", "image": "example:1", "securityContext": {"privileged": True}}
    spec = {"hostUsers": False, "securityContext": {"runAsUser": 123}, "containers": [app]}
    obj = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "demo", "namespace": "kube-system"},
           "spec": spec}
    pretty = json.dumps(obj, indent=2).replace(": {", ":\n  {")
    (repo / "private.json").write_bytes(pretty.replace("\n", "\r\n").encode())
    (repo / "override.json").write_text(pretty.replace("123", "0"))
    second = dict(app, name="second", ports=[{"containerPort": 8080, "hostPort": 8080}])
    (repo / "compact.json").write_text(json.dumps(dict(obj, spec={"containers": [app, second]}), separators=(",", ":")))
    grant = {"apiGroups": [""], "resources": ["pods"], "verbs": ["create"]}
    role = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": {"name": "demo"},
            "rules": [grant, dict(grant, verbs=["patch"])]}
    (repo / "compact-role.json").write_text(json.dumps(role))
    (repo / "pretty-role.json").write_text(json.dumps(role, indent=2))
    decoded, _ = compare_iac(root, repo)
    assert not (root / "calls").exists()
    json_rows = [r for r in decoded["findings"] if r["scope"] == "iac:pods"]
    located = Counter((r["file"], r["rule_id"], r.get("line")) for r in json_rows)
    assert located["private.json", "KSV-0037", 10] == located["private.json", "KSV-0017", 17] == 1
    assert not any(r["file"] == "private.json" and r["rule_id"] in {"KSV-0012", "KSV-0020"} for r in json_rows)
    assert located["override.json", "KSV-0012", 17] == 1
    assert located["compact.json", "KSV-0017", 1] == 2 and located["compact.json", "KSV-0030", 1] == 1
    assert located["compact.json", "KSV-0024", 1] == 1
    assert located["compact-role.json", "KSV-0048", 1] == 1
    assert sum(r["file"] == "pretty-role.json" and r["rule_id"] == "KSV-0048" for r in json_rows) == 2

    other = repo / "other.json"
    # Trivy's detectors ignore empty and invalid JSON, so no configuration scan runs. The review
    # still reads invalid JSON with both markers and reports its syntax, which leaves IaC incomplete.
    other.write_text("{}")
    compare_iac(root, repo)
    assert not (root / "calls").exists()
    other.write_text(pretty[:-1])
    (root / "config-args").unlink(missing_ok=True)
    compare_iac(root, repo, partial=json_rows, mixed=True)
    assert (root / "calls").read_text().splitlines() == ["manifests"]
    assert not (root / "config-args").exists()
    (root / "calls").unlink()
    for body in [pretty.replace('"kind":', '"kind": "Service", "kind":'),
                 pretty.replace("123", "-1"), pretty.replace("123", "0123")]:
        other.write_text(body)
        compare_iac(root, repo, partial=json_rows)
        # Rust declines and classifies the JSON without the Go decoder, so Trivy reads it.
        assert (root / "calls").read_text().splitlines() == ["manifests"]
        (root / "calls").unlink()
    other.unlink()

    (repo / "flow.yaml").write_text(pretty)
    template = {"template": {"spec": spec}}
    for api, kind, body in [("apps/v1beta2", "Deployment", template), ("extensions/v1beta1", "DaemonSet", template),
                            ("batch/v1beta1", "CronJob", {"jobTemplate": {"spec": template}})]:
        (repo / f"{kind}.json").write_text(json.dumps(dict(obj, kind=kind, apiVersion=api, spec=body)))
    beta, _ = compare_iac(root, repo)
    assert not (root / "calls").exists()
    beta_counts = Counter((r["file"], r["rule_id"]) for r in beta["findings"] if r["scope"] == "iac:pods")
    for kind in ("Deployment", "DaemonSet", "CronJob"):
        assert beta_counts[f"{kind}.json", "KSV-0012"] == 1
        assert beta_counts[f"{kind}.json", "KSV-0020"] == int(kind != "CronJob")
    for tool in ("paikata-decode", "paikata-psa"):
        (root / tool).unlink()
    for path in [*repo.glob("*.json"), repo / "flow.yaml"]:
        path.unlink()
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
    (repo / "config.yaml").write_text("---\n".join([
        config + "  password: SENTINEL\n",
        config + "  password: SENTINEL-OTHER\n",
        config + "  app.conf: |\n    token=${REF:-${ALT:-SENTINEL}}\n    phone: SENTINEL\n",
        config + "  server: 'endpoint: ${HOST}/?password=SENTINEL'\n",
        config + "  address: 'SENTINEL@example.invalid'\n",
        config + "  value: 'SENTINEL'\n"]))
    (repo / "references.yaml").write_text(config + """  settings: |
    password=${REF}
    token=${REF:-${OTHER}}
    secret=$(reference)
    pass={{ value }}
    passwd=${ENV:+on}
    pword=${ENV:?missing}
    next: 8080
---
apiVersion: v1
kind: ConfigMap
metadata: {name: empty}
---
apiVersion: v1
data: null
kind: ConfigMap
metadata: {name: unset}
""")
    grants = """- {apiGroups: ['rbac.authorization.k8s.io'], resources: [rolebindings, clusterrolebindings], verbs: [create]}
- {apiGroups: ['rbac.authorization.k8s.io'], resources: [clusterroles], resourceNames: ['*'], verbs: [bind]}
- {apiGroups: ['*'], resources: [pods/attach], verbs: [create]}
- {apiGroups: ['*'], resources: [pods], verbs: [get]}
"""
    (repo / "pairs.yaml").write_text(rbac + grants)
    (repo / "reversed.yaml").write_text(rbac + "".join(reversed(grants.splitlines(True))))
    (repo / "writes.yaml").write_text(rbac + """- {apiGroups: [''], resources: [pods/log], verbs: [deletecollection]}
- {apiGroups: ['*'], resources: [groups], verbs: [impersonate]}
- {apiGroups: ['*'], resources: [pods, jobs, pods/exec, services, endpoints], verbs: ['*']}
- {apiGroups: [''], resources: [configmaps], resourceNames: [aws-auth], verbs: [patch]}
- {apiGroups: ['*'], resources: [rolebindings], verbs: [get, patch, escalate]}
- {apiGroups: ['admissionregistration.k8s.io'], resources: [mutatingwebhookconfigurations], verbs: [update]}
""")
    (repo / "read.yaml").write_text(rbac.replace("kind: Role", "kind: ClusterRole") + """- {apiGroups: [''], resources: [pods, pods/exec, pods/log, services, configmaps], verbs: [get, watch]}
- {apiGroups: [''], resources: [mutatingwebhookconfigurations], verbs: [create]}
- {nonResourceURLs: ['/healthz'], verbs: [get]}
""")
    (repo / "subjects.yaml").write_text("---\n".join(
        binding.replace("team", "system:" + subject).replace("edit", "view")
        for subject in ("anonymous", "unauthenticated", "authenticated", "masters")))
    (repo / "limits.yaml").write_text("""apiVersion: v1
kind: ResourceQuota
metadata: {name: small}
spec: {hard: {pods: '10'}}
---
apiVersion: v1
kind: LimitRange
metadata: {name: small}
spec: {limits: [{type: Container, max: {cpu: '2'}}]}
---
apiVersion: v1
kind: ResourceQuota
metadata: {name: complete}
spec: {hard: {requests.cpu: '2', requests.memory: 2Gi, limits.cpu: '4', limits.memory: 4Gi}}
---
apiVersion: v1
kind: LimitRange
metadata: {name: complete}
spec:
  limits:
  - {type: Container, max: {cpu: '4'}, min: {cpu: '1'}, default: {cpu: '2'}, defaultRequest: {cpu: '1'}}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: default-deny}
spec: {podSelector: {}, policyTypes: [Ingress]}
""")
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
    ingress = """apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: edge
  annotations:
    nginx.ingress.kubernetes.io/auth-url: 'https://example.invalid/<SENTINEL>'
    nginx.ingress.kubernetes.io/mirror-host: 'CN=SENTINEL;test'
    nginx.ingress.kubernetes.io/mirror-target: 'https://example.invalid/path'
    nginx.ingress.kubernetes.io/auth-tls-match-cn: 'CN=SENTINEL'
    unrelated: 'CN=SENTINEL;test'
spec: {ingressClassName: Nginx}
"""
    (repo / "ingress.yaml").write_text(ingress + "---\n" + ingress.replace("Nginx", "other"))
    legacy_apis = [("networking.k8s.io/v1beta1", ingress), ("extensions/v1beta1", ingress), ("v1", ingress)]
    for version, kinds in [
        ("apps/v1beta1", ["Deployment", "StatefulSet"]),
        ("apps/v1beta2", ["Deployment", "DaemonSet", "ReplicaSet", "StatefulSet"]),
        ("extensions/v1beta1", ["Deployment", "ReplicaSet"]), ("batch/v1beta1", ["CronJob"]),
    ]:
        legacy_apis.extend((version, (repo / f"{kind}.yaml").read_text()) for kind in kinds)
    (repo / "versions.yaml").write_text("---\n".join(
        f"apiVersion: {version}\n" + body.split("\n", 1)[1] for version, body in legacy_apis))
    inherited = """apiVersion: v1
kind: Pod
metadata: {name: legacy, labels: {app: helm}}
spec:
  securityContext: {runAsUser: 0, windowsOptions: {hostProcess: true}}
  containers:
  - {name: first, image: 'example.dkr.ecr.us-east-1.amazonaws.com/tiller:1'}
  - {name: second, image: 'example.dkr.ecr.cn-north-1.amazonaws.com.cn/x:2'}
  initContainers:
  - name: init
    image: 'unlisted.amazonaws.com/example:3'
    securityContext: {runAsUser: 23, windowsOptions: {hostProcess: false}}
  ephemeralContainers:
  - {name: extra, image: 'example:1', securityContext: {privileged: true}}
"""
    (repo / "inherited.yaml").write_text(inherited + "---\n" + inherited.replace("legacy", "copy"))
    components = {
        "kube-apiserver": [
            "--anonymous-auth=false", "--authorization-mode=Node,RBAC",
            "--enable-admission-plugins=NodeRestriction,EventRateLimit,AlwaysPullImages",
            "--kubelet-client-certificate=fixture", "--kubelet-client-key=fixture",
            "--kubelet-certificate-authority=fixture", "--profiling=false",
            "--audit-log-path=fixture", "--audit-log-maxage=10", "--audit-log-maxbackup=4",
            "--audit-log-maxsize=12", "--service-account-key-file=fixture",
            "--etcd-certfile=fixture", "--etcd-keyfile=fixture", "--etcd-cafile=fixture",
            "--tls-cert-file=fixture", "--tls-private-key-file=fixture",
            "--client-ca-file=fixture", "--encryption-provider-config=fixture"],
        "kube-controller-manager": [
            "--terminated-pod-gc-threshold=5", "--profiling=false", "--use-service-account-credentials=true",
            "--service-account-private-key-file=fixture", "--root-ca-file=fixture",
            "--feature-gates=RotateKubeletServerCertificate=true", "--bind-address=127.0.0.1"],
        "kube-scheduler": ["--profiling=false", "--bind-address=127.0.0.1"],
        "etcd": ["--cert-file=fixture", "--key-file=fixture", "--client-cert-auth=true",
                 "--peer-cert-file=fixture", "--peer-key-file=fixture", "--peer-client-cert-auth=true"],
    }
    unsafe = {
        "kube-apiserver": [
            "--token-auth-file=fixture", "--kubelet-https=false", "--authorization-mode=AlwaysAllow",
            "--enable-admission-plugins=AlwaysAdmit,DenyServiceExternalIPs",
            "--disable-admission-plugins=ServiceAccount,NamespaceLifecycle",
            "--secure-port=0", "--service-account-lookup=false"],
        "etcd": ["--auto-tls=true", "--peer-auto-tls=true"],
    }
    for path, flags in [("components", unsafe), ("configured", components)]:
        docs = []
        for name in components:
            command = ["/bin/" + name, *flags.get(name, [])]
            docs.append(f"apiVersion: v1\nkind: Pod\nmetadata: {{name: {name}}}\nspec:\n  containers:\n"
                        f"  - name: app\n    image: 'fixture:1'\n    command: {json.dumps(command)}\n")
        (repo / f"{path}.yaml").write_text("---\n".join(docs))
    workloads, _ = compare_iac(root, repo)
    rows = [r for r in workloads["findings"] if r["scope"] == "iac:pods"]
    for directory in ("out", "reference"):
        for ext in ("json", "sarif"):
            assert b"SENTINEL" not in (root / directory / f"findings.{ext}").read_bytes()
    assert [(r["rule_id"], r["line"]) for r in rows if r["file"] == "ingress.yaml"] == [("KCV-0093", 3)] * 2
    assert {int(r["rule_id"][4:]) for r in rows
            if r["file"] == "components.yaml" and r["rule_id"].startswith("KCV-")} == (
                set(range(1, 48)) - {13, 23, 31, 32})
    assert not any(r["file"] == "configured.yaml" and r["rule_id"].startswith("KCV-") for r in rows)
    versions = Counter(r["rule_id"] for r in rows if r["file"] == "versions.yaml")
    assert versions["KCV-0093"] == 6 and versions["KSV-0010"] == 9
    inherited_rows = [r for r in rows if r["file"] == "inherited.yaml"]
    inherited_counts = Counter(r["rule_id"] for r in inherited_rows)
    assert inherited_counts["KSV-0102"] == 8 and inherited_counts["KSV-0103"] == 4
    assert inherited_counts["KSV-0125"] == 2 and not inherited_counts["KSV-0017"]
    assert [r.get("line") for r in inherited_rows if r["rule_id"] == "KSV-0105"] == [None, 5, 20]
    configs = [r for r in rows if r["file"] == "config.yaml"]
    assert all("line" not in r for r in configs)
    assert Counter(r["rule_id"] for r in configs) == {"KSV-0109": 3, "KSV-01010": 4}
    assert not any(r["file"] == "references.yaml" for r in rows)
    services = [r for r in rows if r["rule_id"] == "KSV-0108"]
    assert len(services) == 2 and all("line" not in r for r in services)
    assert Counter(r["file"] for r in rows if r["rule_id"] == "KSV-0037") == {
        "resources.yaml": 6, "system.yaml": 2, "extensions.yml": 2}
    assert Counter(r["rule_id"] for r in rows if r["file"] == "rbac.yaml") == {
        "KSV-0041": 1, "KSV-0044": 2, "KSV-0046": 1, "KSV-0047": 2,
        "KSV-0111": 1, "KSV-0112": 1, "KSV-0113": 1}
    for name, ids in {"pairs": [51, 52, 54], "reversed": [], "read": [],
                      "writes": [42, 43, 45, 48, 49, 50, 53, 55, 56, 114, 115],
                      "subjects": [122, 122, 123], "limits": [39, 40]}.items():
        assert sorted(r["rule_id"] for r in rows if r["file"] == name + ".yaml") == [
            f"KSV-{i:04}" for i in ids], name
    assert any(r["file"] == "storage.yaml" and r["rule_id"] == "KSV-0028" for r in rows)
    assert sum(r["rule_id"] == "KSV-0119" and r["file"] == "system.yaml" for r in rows) == 4
    assert sum(r["rule_id"] == "KSV-0004" and r["file"] == "Deployment.yaml" for r in rows) == 2
    assert [r["line"] for r in rows if r["file"] == "mixed.yaml" and r["rule_id"] == "KSV-0010"] == [
        len(prefix.splitlines()) + 4]
    assert {r["file"] for r in rows if r["rule_id"] == "KSV-0010"} == {
        "ReplicationController.yaml", "Deployment.yaml", "DaemonSet.yaml", "StatefulSet.yaml",
        "ReplicaSet.yaml", "Job.yaml", "CronJob.yaml", "mixed.yaml", "legacy.yaml", "versions.yaml"}
    chart = repo / "templates" / "app.yaml"
    chart.parent.mkdir(exist_ok=True)
    chart.write_text(legacy)
    compare_iac(root, repo, partial=rows)
    chart.unlink()
    other = repo / "other.yaml"
    # Trivy's detectors can't parse this, so no check reads it, and it can't be a playbook.
    other.write_text("kind: [")
    subprocess.run(["paikata", "scan", repo, "--offline", "--out", root / "inert"], check=True,
                   env={**os.environ, "PATH": f"{root}:{os.environ['PATH']}"})
    inert = json.loads((root / "inert/findings.json").read_bytes())
    assert "iac:pods" not in inert["failed_scopes"]
    assert [r for r in inert["findings"] if r["scope"] == "iac:pods"] == rows
    for body in [service + "---\nkind: [", service + "---\n" + pod.read_text().replace("v1", "v2"),
                 config + "  settings: [invalid]\n", config + "  data: null\n",
                 monitor + "spec: {containers: []}\n", monitor.replace("namespace: kube-system", "annotations: 1"),
                 rbac + "- {apiGroups: [''], resources: [pods], verbs: create}\n",
                 binding.replace("subjects:", "unknown:"), legacy.replace("'pod-{{suffix}}'", "{{suffix}}"),
                 legacy.replace("fc: {lun: legacy}", "fc: invalid"), legacy.replace("volumes:", "unknownField:"),
                 (repo / "Deployment.yaml").read_text().replace("containers:", "unknownField:"),
                 ingress.replace("ingressClassName: Nginx", "ingressClassName: [nginx]"),
                 ingress.replace("networking.k8s.io/v1", "v1").replace("ingressClassName:", "unknown:"),
                 "apiVersion: v1\nkind: Secret\nmetadata: {name: demo}\nspec: {containers: []}\n",
                 pod.read_text().replace("fsGroup: 0", "fsGroup: 0, fsGroup: 1"),
                 pod.read_text().replace("fsGroup: 0", "runAsNonRoot: yes")]:
        other.write_text(body)
        compare_iac(root, repo, partial=rows)
    # No check names this kind, so its schema doesn't matter.
    for body in [monitor + "spec: {endpoints: invalid}\n", monitor.replace("/v1", "/v2") + "spec: {}\n",
                 monitor.replace(" kube-system", "") + "spec: {data: [null]}\n",
                 "apiVersion: example.com/v1\nkind: Widget\nmetadata: {generateName: demo-}\nspec: {size: null}\n"]:
        other.write_text(body)
        other_kind, _ = compare_iac(root, repo)
        found = [r for r in other_kind["findings"] if r["scope"] == "iac:pods"]
        assert [r for r in found if r["file"] != "other.yaml"] == rows
        assert [r["rule_id"] for r in found if r["file"] == "other.yaml"] == ["KSV-0037"] * body.count("kube-system"), body

    other.write_text(external + "---\napiVersion: v1\nkind: Pod\nmetadata: {name: inline}\n"
                     "spec: {containers: [{name: one, image: 'fixture:1'}, {name: two, image: 'fixture:2'}]}\n")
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
    assert {"pod.yaml", "secret.yaml", "mixed.yaml", "Dockerfile", "main.tf",
            "chart/templates/pod.yaml", "chart/Chart.yaml"} <= skipped
    assert not skipped.intersection({"other.yaml", "*.yaml"})
    targets = {r["file"] for r in mixed["findings"] if r["scope"] == "iac:pods"}
    assert {"pod.yaml", "other.yaml", "Dockerfile", "main.tf", "*.yaml", "chart/templates/pod.yaml"} <= targets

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
