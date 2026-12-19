"""Score independent, labelled Checkov fixtures without running Checkov or building any images."""

import ast
import hashlib
import io
import json
import re
import resource
import subprocess
import sys
import tarfile
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path
from urllib.request import urlopen

GIT = "/test-python/bin/git" if Path("/test-python/bin/git").is_file() else "git"


revision = "cff67cf32c09a4d481a096b2b8e0d3ac8ef04f50"
checksum = "b2a7eed49cd10626d33bdc16e5175045c12c8db5d5a1b25b71273eb29431c96b"
url = f"https://codeload.github.com/bridgecrewio/checkov/tar.gz/{revision}"
checks = {
    "dockerfile": {
        "AddExists": [5, "docker-remote-http-add"], "AliasIsUnique": [12], "ExposePort22": [4],
        "HealthcheckExists": [26], "MaintainerExists": [22], "ReferenceLatestTag": [1],
        "RootUser": [2], "UpdateNotAlone": [17], "UserExists": [2], "WorkdirIsAbsolute": [9],
    },
    "kubernetes": {
        "AllowPrivilegeEscalation": [1], "AllowedCapabilities": [22],
        "AllowedCapabilitiesSysAdmin": [5], "DefaultNamespace": [110],
        "DockerSocketVolume": [6], "DropCapabilities": [3, 4], "HostPort": [24],
        "ImageTagFixed": [13], "PrivilegedContainers": [17], "RbacControlWebhooks": [114],
        "ReadOnlyFilesystem": [14], "Requests_Limits": [11, 15, 16, 18],
        "RootContainers": [12, 105, "kube-pod-nonroot-override"],
        "RootContainersHighUID": [20], "Seccomp": [30, 104], "ServiceAccountTokens": [36],
        "ShareHost": [8, 9, 10], "WildcardRoles": [44, 45, 46, 112, "kube-rbac-wildcard"],
    },
    "terraform": {
        "aws/EBSDefaultEncryption": ["terraform-aws-ebs-default-encryption"],
        "aws/RDSInstanceDeletionProtection": ["terraform-aws-rds-deletion"],
        "aws/ECRImmutableTags": ["AWS-0031"],
        "aws/EFSEncryptionEnabled": ["AWS-0037"],
        "aws/KMSRotation": ["AWS-0065"],
        "aws/LBDeletionProtection": ["terraform-aws-load-balancer-deletion", "terraform-aws-load-balancer-default"],
        "azure/AKSLocalAdminDisabled": ["terraform-azure-aks-local-accounts", "terraform-azure-aks-local-default"],
        "azure/StorageAccountsUseReplication": ["AZU-0058"],
        "gcp/BigQueryTableDeletionProtection": ["terraform-gcp-database-deletion"],
        "gcp/CloudStorageVersioningEnabled": ["GCP-0078"],
    },
}


def terraform_fixtures(archive, repo, cases, skipped):
    base = f"checkov-{revision}/tests/terraform/checks/resource"
    for family in checks["terraform"]:
        cloud, check = family.split("/")
        test = check.replace("CloudStorage", "GoogleStorage")
        raw = archive.extractfile(f"{base}/{cloud}/test_{test}.py").read()
        labels = {n.targets[0].id: ast.literal_eval(n.value) for n in ast.walk(ast.parse(raw))
                  if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Name)
                  and n.targets[0].id in ("passing_resources", "failing_resources")}
        passing, failing = labels["passing_resources"], labels["failing_resources"]
        assert passing and failing and not passing & failing
        body = archive.extractfile(f"{base}/{cloud}/example_{check}/main.tf").read().decode()
        # These pinned examples contain standalone resources with unindented closing braces.
        seen = set()
        for block in re.finditer(r'^resource "(\w+)" "(\w+)" \{.*?^\}', body, re.M | re.S):
            name = ".".join(block.groups())
            if name not in passing | failing:
                skipped["terraform_unlabelled"] += 1
                continue
            assert name not in seen
            seen.add(name)
            path = f"{len(cases)}/main.tf"
            (repo / path).parent.mkdir()
            (repo / path).write_text(block[0] + "\n")
            cases[path] = ("terraform", family, name, name in failing)
        assert seen == passing | failing, family


def fixtures(repo):
    with (Path(sys.argv[1]).open("rb") if len(sys.argv) > 1 else urlopen(url, timeout=60)) as src:
        data = src.read(40 * 1024 * 1024)
    if hashlib.sha256(data).hexdigest() != checksum:
        sys.exit("Unexpected Checkov archive checksum")
    cases = {}
    seen = set()
    skipped = Counter()
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for member in archive:
            match = re.fullmatch(r"[^/]+/tests/(dockerfile|kubernetes)/checks/example_(\w+)/(.+)", member.name)
            if not match or not member.isfile():
                continue
            suite, family, name = match.groups()
            docker = suite == "dockerfile"
            if not (re.fullmatch(r"\w+/Dockerfile(?:\.simple)?", name) if docker else re.fullmatch(r"[^/]+\.ya?ml", name)):
                continue
            if family not in checks[suite]:
                skipped["unmapped"] += 1
                continue
            lower = name.lower()
            positive = "fail" in lower
            negative = ("success" if docker else "pass") in lower
            if positive == negative or "malformed" in lower:
                skipped["mixed_unlabelled_or_malformed"] += 1
                continue
            body = archive.extractfile(member).read()
            if (suite, family, name) == ("dockerfile", "UpdateNotAlone", "failure/Dockerfile"):
                # The pinned fixture ends with a stray editor marker, not a Docker instruction.
                body, marker, tail = body.rpartition(b"\n~")
                assert marker and not tail.strip()
                body += b"\n"
            key = (suite, family, body)
            if key in seen:
                skipped["duplicate"] += 1
                continue
            seen.add(key)
            file = "Dockerfile" if docker else "manifest.yaml"
            path = f"{len(cases)}/{file}"
            (repo / path).parent.mkdir()
            (repo / path).write_bytes(body)
            cases[path] = (suite, family, name, positive)
        terraform_fixtures(archive, repo, cases, skipped)
    return cases, skipped


def metrics(scores):
    tp, tn, fp, fn = (scores[x] for x in ("TP", "TN", "FP", "FN"))

    def ratio(a, b):
        return round(a / b, 4) if b else None

    return dict(tp=tp, tn=tn, fp=fp, fn=fn, precision=ratio(tp, tp + fp),
                recall=ratio(tp, tp + fn), f1=ratio(2 * tp, 2 * tp + fp + fn))


with tempfile.TemporaryDirectory() as working:
    root = Path(working)
    repo = root / "corpus"
    subprocess.run([GIT, "init", "-q", "--template=", repo], check=True)
    cases, skipped = fixtures(repo)
    subprocess.run([GIT, "add", "."], cwd=repo, check=True)
    subprocess.run([GIT, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                    "-c", "commit.gpgsign=false", "commit", "-qm", "external fixtures"], cwd=repo, check=True)
    start = time.monotonic()
    subprocess.run(["paikata", "scan", repo, "--offline", "--out", root / "out"], check=True)
    elapsed = time.monotonic() - start
    rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    report = json.loads((root / "out/findings.json").read_text())

if report["failed_scopes"]:
    sys.exit(f"Incomplete benchmark: {report['failed_scopes']}")
observed = defaultdict(set)
for finding in report["findings"]:
    if finding["scope"] in {"iac:corpus", "sast:corpus"}:
        observed[finding["file"]].add(finding["rule_id"])

scores = defaultdict(Counter)
disagreements = []
for path, (suite, family, name, positive) in cases.items():
    prefix = "DS" if suite == "dockerfile" else "KSV"
    ids = {f"{prefix}-{k:04d}" if isinstance(k, int) else k for k in checks[suite][family]}
    flagged = bool(observed[path] & ids)
    outcome = ("TP" if flagged else "FN") if positive else ("FP" if flagged else "TN")
    if suite != "terraform":
        scores["dockerfile+kubernetes"][outcome] += 1
    for group in ("all", suite, f"{suite}/{family}"):
        scores[group][outcome] += 1
    if outcome.startswith("F"):
        disagreements.append(f"{outcome} {suite}/{family}/{name}")

print(json.dumps(dict(revision=revision, cases=len(cases), skipped=skipped, seconds=round(elapsed, 3),
                      max_child_rss_kib=rss // 1024 if sys.platform == "darwin" else rss,
                      scores={k: metrics(v) for k, v in scores.items()},
                      disagreements=sorted(disagreements)), indent=2, sort_keys=True))

baseline = set(Path(__file__).with_name("accuracy-baseline.txt").read_text().splitlines())
regressions = set(disagreements) - baseline
if len(cases) != 139 or scores["dockerfile+kubernetes"].total() != 102 or regressions:
    sys.exit(f"Review changes to the scored cases or new disagreements: {sorted(regressions)}")
