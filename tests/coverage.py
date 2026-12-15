"""Paired static policy fixtures. Run inside the scanner image; never execute the samples."""

import json
import os
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

import yaml


def sample(rule, path, flagged, control):
    for group, body in (("flagged", flagged), ("control", control)):
        file = tree / group / rule / path
        file.parent.mkdir(parents=True, exist_ok=True)
        assert not file.exists(), file
        file.write_text(body + "\n")
        if group == "flagged":
            expected[rule, file.relative_to(tree).as_posix()] += 1


def terraform(rule, resource, setting, flagged, control):
    def block(value):
        return f'resource "{resource}" "sample" {{\n  {setting.replace("@", value)}\n}}'

    sample(rule, f"{resource}.tf", block(flagged), block(control))


scratch = tempfile.TemporaryDirectory()
root = Path(scratch.name)
tree = root / "repo"
expected = Counter()
workflow = ".github/workflows/check.yml"

sample("actions-shell-event", workflow,
       'run: echo "${{ github.event.issue.title }}"', 'run: echo "$TITLE"')
sample("actions-script-event", workflow,
       'script: console.log("${{ github.head_ref }}")', 'script: console.log(context.ref)')
sample("actions-shell-event", "action.yaml", 'run: echo "${{ github.head_ref }}"', 'run: echo "$REF"')
sample("actions-script-event", "action.yml", 'script: use("${{ github.head_ref }}")', 'script: use(context.ref)')
sample("actions-write-all", workflow, "permissions: write-all", "permissions: read-all")
sha = "a" * 40
digest = "sha256:" + "b" * 64
for file, action in [(workflow, "owner/repo/.github/workflows/release.yml"), ("action.yaml", "actions/checkout")]:
    sample("actions-mutable-ref", file, f'uses: "{action}@v4"', f'uses: "{action}@{sha}"')
sample("actions-mutable-container", workflow, "uses: docker://example/app:1",
       "uses: docker://example/app@" + digest)
sample("actions-workflow-write", workflow,
       "permissions:\n  contents: write\n  issues: read\njobs:\n  build: {}",
       "permissions:\n  contents: read\njobs:\n  publish:\n    permissions:\n      contents: write")
sample("docker-mutable-base", "Dockerfile", "FROM registry.example:5000/app:v2 AS build\nFROM build",
       f"FROM registry.example:5000/app:v2@{digest} AS build\nFROM build")
sample("docker-mutable-base", "prod.Dockerfile", "FROM alpine:3.18", f"FROM alpine:3.18@{digest}")
sample("docker-remote-add-checksum", "Dockerfile", "FROM scratch\nADD https://example.invalid/a /data",
       f"FROM scratch\nADD --checksum={digest} https://example.invalid/a /data")
entry = {"version": "1.2.3", "resolved": "https://registry.npmjs.org/demo/-/demo-1.2.3.tgz"}


def lock(package):
    return json.dumps({"name": "fixture", "lockfileVersion": 3, "packages": {"node_modules/demo": package}})


for section, version in (("dependencies", "*"), ("devDependencies", "latest")):
    sample("npm-floating-dependency", f"{section}/package.json",
           json.dumps({section: {"demo": version, "other": "1.0.0"}}),
           json.dumps({section: {"demo": "1.2.3"}, "peerDependencies": {"host": "*"}}))
    for group in ("flagged", "control"):
        folder = tree / group / "npm-floating-dependency" / section
        manifest = json.loads((folder / "package.json").read_bytes())
        packages = {"": manifest, "node_modules/demo": {"version": "1.2.3"}}
        if group == "flagged":
            packages["node_modules/other"] = {"version": "1.0.0"}
        (folder / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": packages}))
sample("npm-missing-integrity", "package-lock.json", lock(entry), lock(dict(entry, integrity="sha512-" + "A" * 86 + "==")))
step = f"steps:\n  - uses: actions/checkout@{sha}\n    with:\n      fetch-depth: 0\n      persist-credentials: "
sample("actions-checkout-credentials", workflow, step + "true", step + "false")

sample("python-disabled-tls-check", "client.py",
       "requests.get(url, verify=False, timeout=5)", "requests.get(url, verify=True, timeout=5)")
sample("python-disabled-tls-check", "alias.py",
       "import requests as rq\nrq.get(url, verify=False, timeout=1)",
       "import requests as rq\nrq.get(url, verify=True, timeout=1)")
sample("python-httpx-tls", "client.py",
       "httpx.AsyncClient(verify=False)", "httpx.AsyncClient(verify=context)")
sample("python-requests-timeout", "missing.py", "requests.get(url)", "requests.get(url, timeout=deadline)")
sample("python-requests-timeout", "post.py", "requests.post(url, timeout=None)", "requests.post(url, **options)")
sample("python-httpx-timeout", "client.py", "httpx.AsyncClient(timeout=None)", "httpx.AsyncClient()")
sample("python-httpx-timeout", "request.py", "httpx.get(url, timeout=None)", "httpx.get(url)")
sample("python-legacy-tls-protocol", "context.py",
       "ssl.SSLContext(ssl.PROTOCOL_TLSv1_1)", "ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)")
sample("python-legacy-tls-default", "version.py",
       "def connect(ctx, version=ssl.PROTOCOL_TLSv1): pass", "def connect(ctx, version=None): pass")
sample("python-openssl-legacy-method", "openssl.py",
       "OpenSSL.SSL.Context(OpenSSL.SSL.TLSv1_METHOD)", "OpenSSL.SSL.Context(OpenSSL.SSL.TLS_CLIENT_METHOD)")
sample("python-implicit-tls-version", "context.py",
       "ssl.wrap_socket(sock)", "ssl.wrap_socket(sock, ssl_version=ssl.PROTOCOL_TLSv1_2)")
sample("django-production-hsts", "settings/production.py", "SECURE_HSTS_SECONDS = 0", "SECURE_HSTS_SECONDS = 600")
sample("django-production-redirect", "settings/production.py", "SECURE_SSL_REDIRECT = False", "SECURE_SSL_REDIRECT = True")
sample("dotnet-cookie-httponly", "Options.cs", "options.Cookie.HttpOnly = false;", "options.Cookie.HttpOnly = true;")
sample("go-legacy-tls-minimum", "minimum.go",
       "package example\nvar c = tls.Config{MinVersion: tls.VersionTLS11}",
       "package example\nvar c = tls.Config{MinVersion: tls.VersionTLS12}")
sample("docker-remote-http-add", "Dockerfile",
       "FROM scratch\nADD http://example.invalid/a /data", "FROM scratch\nADD local.tar /data")
sample("python-unverified-context", "client.py",
       "ssl._create_unverified_context()", "ssl.create_default_context()")
sample("python-urllib3-tls", "client.py",
       "urllib3.PoolManager(cert_reqs=ssl.CERT_NONE)", "urllib3.PoolManager(cert_reqs=ssl.CERT_REQUIRED)")
sample("python-urllib3-tls", "pool.py",
       'urllib3.PoolManager(cert_reqs="CERT_NONE")', 'urllib3.PoolManager(cert_reqs="CERT_REQUIRED")')
sample("django-session-cookie-secure", "settings.py",
       "SESSION_COOKIE_SECURE = False", "SESSION_COOKIE_SECURE = True")
sample("django-session-cookie-httponly", "settings.py",
       "SESSION_COOKIE_HTTPONLY = False", "SESSION_COOKIE_HTTPONLY = True")
sample("django-csrf-cookie-secure", "settings/production.py",
       "CSRF_COOKIE_SECURE = False", "CSRF_COOKIE_SECURE = True")
sample("django-production-debug", "settings/production.py", "DEBUG = True", "DEBUG = False")
sample("flask-session-cookie-secure", "app.py",
       'app.config["SESSION_COOKIE_SECURE"] = False', 'app.config["SESSION_COOKIE_SECURE"] = True')
sample("flask-session-cookie-httponly", "app.py",
       'app.config["SESSION_COOKIE_HTTPONLY"] = False', 'app.config["SESSION_COOKIE_HTTPONLY"] = True')
sample("go-disabled-tls-check", "client.go",
       "package example\nvar c = tls.Config{InsecureSkipVerify: true}",
       "package example\nvar c = tls.Config{InsecureSkipVerify: false}")

for ext in ("js", "ts"):
    sample("node-https-legacy-minimum", f"agent.{ext}",
           'new https.Agent({minVersion: "TLSv1.1"})', 'new https.Agent({minVersion: "TLSv1.2"})')
    sample("node-https-request-tls", f"get.{ext}",
           "https.get(url, {rejectUnauthorized: false}, cb)", "https.get(url, {rejectUnauthorized: true}, cb)")
    sample("js-dynamic-function", f"code.{ext}", "new Function(body)", "new Formatter(body)")
    sample("node-global-tls", f"client.{ext}",
           'process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0"', 'process.env.NODE_TLS_REJECT_UNAUTHORIZED = "1"')
    sample("node-https-agent-tls", f"agent.{ext}",
           "new https.Agent({keepAlive: true, rejectUnauthorized: false})",
           "new https.Agent({keepAlive: true, rejectUnauthorized: true})")
    sample("node-tls-client", f"socket.{ext}",
           "tls.connect(443, {rejectUnauthorized: false})", "tls.connect(443, {rejectUnauthorized: true})")

sample("rust-reqwest-certificates", "client.rs",
       "fn main() { builder.danger_accept_invalid_certs(true); }",
       "fn main() { builder.danger_accept_invalid_certs(false); }")
sample("rust-reqwest-hostnames", "client.rs",
       "fn main() { builder.danger_accept_invalid_hostnames(true); }",
       "fn main() { builder.danger_accept_invalid_hostnames(false); }")
sample("ruby-openssl-peer", "client.rb",
       "http.verify_mode = OpenSSL::SSL::VERIFY_NONE", "http.verify_mode = OpenSSL::SSL::VERIFY_PEER")
sample("rails-production-ssl", "config/environments/production.rb",
       "config.force_ssl = false", "config.force_ssl = true")
for value in ("0", "false"):
    sample("php-curl-peer", f"peer-{value}.php",
           f"<?php curl_setopt($client, CURLOPT_SSL_VERIFYPEER, {value});",
           "<?php curl_setopt($client, CURLOPT_SSL_VERIFYPEER, true);")
    sample("php-curl-host", f"host-{value}.php",
           f"<?php curl_setopt($client, CURLOPT_SSL_VERIFYHOST, {value});",
           "<?php curl_setopt($client, CURLOPT_SSL_VERIFYHOST, 2);")
sample("dotnet-cookie-secure", "Cookies.cs",
       "options.Cookie.SecurePolicy = CookieSecurePolicy.None;",
       "options.Cookie.SecurePolicy = CookieSecurePolicy.Always;")
sample("dotnet-https-metadata", "Settings.cs",
       "options.RequireHttpsMetadata = false;", "options.RequireHttpsMetadata = true;")
sample("java-android-webview-debug", "View.java",
       "class View { void init() { android.webkit.WebView.setWebContentsDebuggingEnabled(true); } }",
       "class View { void init() { android.webkit.WebView.setWebContentsDebuggingEnabled(false); } }")
sample("java-android-webview-mixed-content", "View.java",
       "class View { void init() { view.setMixedContentMode(android.webkit.WebSettings.MIXED_CONTENT_ALWAYS_ALLOW); } }",
       "class View { void init() { view.setMixedContentMode(android.webkit.WebSettings.MIXED_CONTENT_NEVER_ALLOW); } }")

for db in ("aws_db_instance", "aws_rds_cluster"):
    terraform("terraform-aws-rds-final-snapshot", db, "deletion_protection = true\n  skip_final_snapshot = @", "true", "false")
terraform("terraform-aws-s3-force-destroy", "aws_s3_bucket", "force_destroy = @", "true", "false")
terraform("terraform-aws-ecr-force-delete", "aws_ecr_repository", "force_delete = @", "true", "false")
terraform("terraform-aws-dynamodb-deletion", "aws_dynamodb_table", "deletion_protection_enabled = @", "false", "true")
terraform("terraform-azure-blob-versioning", "azurerm_storage_account",
          "blob_properties {\n    versioning_enabled = @\n  }", "false", "true")
terraform("terraform-azure-registry-admin", "azurerm_container_registry", "admin_enabled = @", "true", "false")
terraform("terraform-azure-sql-encryption", "azurerm_mssql_database",
          "transparent_data_encryption_enabled = @", "false", "true")
terraform("terraform-gcp-bucket-force-destroy", "google_storage_bucket", "force_destroy = @", "true", "false")
for db in ("google_sql_database_instance", "google_bigquery_table"):
    terraform("terraform-gcp-database-deletion", db, "deletion_protection = @", "false", "true")
terraform("terraform-gcp-cluster-deletion", "google_container_cluster", "deletion_protection = @", "false", "true")
terraform("terraform-gcp-project-deletion", "google_project", 'deletion_policy = "@"', "DELETE", "PREVENT")

terraform("terraform-aws-backup-vault-removal", "aws_backup_vault", "force_destroy = @", "true", "false")
terraform("terraform-aws-ebs-default-encryption", "aws_ebs_encryption_by_default", "enabled = @", "false", "true")
for db in ("aws_db_instance", "aws_rds_cluster"):
    terraform("terraform-aws-rds-deletion", db, "@", "deletion_protection = false", "deletion_protection = true")
    sample("terraform-aws-rds-deletion", f"{db}-default.tf",
           f'resource "{db}" "db" {{ identifier = "primary" }}',
           f'resource "{db}" "db" {{ deletion_protection = var.protect }}')
terraform("terraform-aws-ebs-final-snapshot", "aws_ebs_volume", "final_snapshot = @", "false", "true")
for lb in ("aws_lb", "aws_alb"):
    terraform("terraform-aws-load-balancer-deletion", lb, "enable_deletion_protection = @", "false", "true")
    terraform("terraform-aws-load-balancer-default", lb, "@", 'name = "web"', "enable_deletion_protection = var.protect")
terraform("terraform-azure-storage-shared-key", "azurerm_storage_account", "shared_access_key_enabled = @", "true", "false")
terraform("terraform-azure-postgres-regional-backup", "azurerm_postgresql_flexible_server",
          "geo_redundant_backup_enabled = @", "false", "true")
terraform("terraform-azure-aks-local-default", "azurerm_kubernetes_cluster", "@",
          'name = "prod"', "local_account_disabled = var.disable")
terraform("terraform-azure-aks-local-accounts", "azurerm_kubernetes_cluster", "local_account_disabled = @", "false", "true")
terraform("terraform-gcp-dataset-removal", "google_bigquery_dataset", "delete_contents_on_destroy = @", "true", "false")
terraform("terraform-gcp-instance-deletion", "google_compute_instance", "deletion_protection = @", "false", "true")
terraform("terraform-gcp-cloud-run-deletion", "google_cloud_run_v2_service", "deletion_protection = @", "false", "true")


def resource(rule, version, kind, field, flagged, control):
    header = f"apiVersion: {version}\nkind: {kind}\nmetadata:\n  name: sample\n"
    sample(rule, kind + ".yaml", header + field + flagged, header + field + control)


for kind in ("Deployment", "DaemonSet", "StatefulSet"):
    resource("kube-no-rollout-history", "apps/v1", kind, "spec:\n  revisionHistoryLimit: ", "0", "3")
for action, key in (("scale-down", "whenScaled"), ("removal", "whenDeleted")):
    resource(f"kube-stateful-{action}-storage", "apps/v1", "StatefulSet",
             f"spec:\n  persistentVolumeClaimRetentionPolicy:\n    {key}: ", "Delete", "Retain")
resource("kube-disruption-budget-empty", "policy/v1", "PodDisruptionBudget", "spec:\n  minAvailable: ", "0", "1")
sample("kube-disruption-budget-empty", "percent.yaml",
       'kind: PodDisruptionBudget\nspec:\n  maxUnavailable: "100%"',
       'kind: PodDisruptionBudget\nspec:\n  maxUnavailable: "20%"')
resource("kube-cronjob-no-failure-history", "batch/v1", "CronJob", "spec:\n  failedJobsHistoryLimit: ", "0", "2")
resource("kube-configmap-mutable-version", "v1", "ConfigMap", "immutable: ", "false", "true")

for field in ("containers", "initContainers", "ephemeralContainers"):
    spec = f"""kind: Pod
spec:
  {field}:
    - name: main
      image: example:1
      securityContext:
        runAsNonRoot: VALUE
  securityContext:
    runAsNonRoot: true"""
    sample("kube-pod-nonroot-override", field + ".yaml", spec.replace("VALUE", "false"), spec.replace("VALUE", "true"))
volume = "kind: Pod\nspec:\n  volumes:\n    - name: data\n      "
sample("kube-pod-legacy-cephfs", "pod.yaml", volume + "cephfs: {}", volume + "persistentVolumeClaim: {claimName: data}")

for field, kind in [("apiGroups", "Role"), ("resources", "ClusterRole"), ("verbs", "Role")]:
    role = f"""kind: {kind}
apiVersion: rbac.authorization.k8s.io/v1
metadata:
  name: example
rules:
  - apiGroups: ["apps"]
    resources: ["deployments"]
    verbs: ["get", "list"]"""
    key = next(line for line in role.splitlines() if field + ":" in line)
    sample("kube-rbac-wildcard", field + ".yaml", role.replace(key, key[:-1] + ', "*"]'), role)

rules = yaml.safe_load(Path("/rules.yaml").read_text())["rules"]
assert Counter(r["id"] for r in rules) == Counter(set(rule for rule, _ in expected)), "missing or duplicate rules"
levels = {"INFO": "LOW", "WARNING": "MEDIUM", "ERROR": "HIGH"}
severities = {r["id"]: levels[r["severity"]] for r in rules}
sast_count = len(expected)

contexts = {
    "settings/development.py": "DEBUG = True",
    "config/environments/test.rb": "config.force_ssl = false",
    "action.yml": "uses: ./local/action",
    "Dockerfile": "FROM scratch AS base\nFROM base",
    "package-lock.json": lock(dict(entry, resolved="file:../workspace/demo")),
    "config.yaml": 'permissions: write-all\nrun: echo "${{ github.event.issue.title }}"\nscript: "${{ github.head_ref }}"',
    "other.py": "requests.fixture(url, verify=False)\nhttpx.fake(verify=False)\nrequests.Session()",
    "settings/local.py": "SECURE_HSTS_SECONDS = 0\nSECURE_SSL_REDIRECT = False",
    "rbac.yaml": 'kind: Example\napiVersion: rbac.authorization.k8s.io/v1\nrules:\n  - verbs: ["*"]',
    "protected.tf": 'resource "google_bigquery_table" "sample" {\n  dataset_id = "demo"\n  table_id = "events"\n}',
    "other.js": "client.get(url, {rejectUnauthorized: false})",
    ".github/workflows/other.yaml": step.replace("actions/checkout", "example/other") + "true",
}
for filename, body in contexts.items():
    file = tree / "control" / filename
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(body + "\n")

terraform("AWS-0031", "aws_ecr_repository", 'image_tag_mutability = "@"', "MUTABLE", "IMMUTABLE")
terraform("AWS-0034", "aws_ecs_cluster",
          'setting {\n    name = "containerInsights"\n    value = "@"\n  }', "disabled", "enabled")
terraform("AWS-0037", "aws_efs_file_system", "encrypted = @", "false", "true")
terraform("AWS-0065", "aws_kms_key", "enable_key_rotation = @", "false", "true")
terraform("AZU-0016", "azurerm_key_vault",
          "soft_delete_retention_days = 7\n  purge_protection_enabled = @", "false", "true")
terraform("AZU-0058", "azurerm_storage_account", 'account_replication_type = "@"', "LRS", "GRS")
terraform("AZU-0061", "azurerm_storage_account", "infrastructure_encryption_enabled = @", "false", "true")
terraform("GCP-0024", "google_sql_database_instance",
          "settings {\n    backup_configuration {\n      enabled = @\n    }\n  }", "false", "true")
terraform("GCP-0041", "google_compute_instance",
          "shielded_instance_config {\n    enable_vtpm = @\n  }", "false", "true")
terraform("GCP-0078", "google_storage_bucket", "versioning {\n    enabled = @\n  }", "false", "true")

bucket = '''resource "google_storage_bucket" "bad" {
  versioning = { enabled = true }
}'''
disabled = '''resource "google_storage_bucket" "disabled" {
  versioning {
    enabled = false
  }
}'''
sample("GCP-0078", "mixed.tf", bucket + "\n" + disabled, bucket)
(tree / "empty.yaml").write_text("apiVersion: v1\nkind: Pod\nmetadata: {name: demo}\nspec:\n  containers:\n")

sample("DS-0002", "Dockerfile", "FROM scratch\nUSER root", "FROM scratch\nUSER 1000")
stack = """AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Storage:
    Type: AWS::EFS::FileSystem
    Properties:
      Encrypted: """
sample("AWS-0037", "stack.yaml", stack + "false", stack + "true")

pod = """apiVersion: v1
kind: Pod
metadata:
  name: fixture
spec:
  containers:
    - name: job
      image: example:1
      securityContext:
        allowPrivilegeEscalation: """
sample("KSV-0001", "pod.yaml", pod + "true", pod + "false")
deployment = """apiVersion: VERSION
kind: DeploymentConfig
metadata: {name: demo}
spec:
  template:
    spec:
      containers:
      - name: job
        image: example:1
"""
for version in ("v1", "apps.openshift.io/v1"):
    workload = deployment.replace("VERSION", version)
    sample("KSV-0001", version + "/dc.yaml", workload,
           workload + "        securityContext: {allowPrivilegeEscalation: false}")
    sample("KSV-0020", version + "/dc.yaml", workload,
           workload.replace("containers:", "hostUsers: false\n      containers:"))
uid = """apiVersion: v1
kind: Pod
metadata: {name: demo}
spec:
  securityContext: {runAsUser: 1001}
  containers:
    - name: job
      image: example:1
"""
sample("KSV-0001", "omitted.yaml", uid, uid + "      securityContext: {allowPrivilegeEscalation: false}")
caps = uid + "      securityContext:\n        capabilities: "
sample("KSV-0003", "drop.yaml", caps + "{drop: [NET_RAW]}", caps + "{drop: [ALL]}")
sample("KSV-0005", "add.yaml", caps + "{add: [SYS_ADMIN]}", caps + "{add: [NET_BIND_SERVICE]}")
sample("KSV-0020", "boundary.yaml", uid.replace("1001", "10000"), uid.replace("1001", "10001"))
private = uid.replace("securityContext: {runAsUser: 1001}", "hostUsers: false")
sample("KSV-0020", "private.yaml", private.replace("false", "true"), private)
sample("KSV-0020", "mixed.yaml", uid + "---\n" + private, private + "---\n" + private)
sample("KSV-0012", "private.yaml", private, private + "      securityContext: {runAsNonRoot: true}")
profile = uid.replace("runAsUser: 1001", "runAsUser: 1001, seccompProfile: {type: RuntimeDefault}")
for rule, legacy in (("KSV-0030", "docker/default"), ("KSV-0104", "runtime/default")):
    annotation = "annotations: {seccomp.security.alpha.kubernetes.io/pod: " + legacy + "}"
    sample(rule, "seccomp.yaml", uid.replace("name: demo", "name: demo, " + annotation), profile)
sample("KSV-0012", "inherited.yaml", uid.replace("runAsUser: 1001", "runAsUser: 0"), uid)
sample("KSV-0012", "overridden.yaml", uid + "      securityContext: {runAsUser: 0}",
       uid + "      securityContext: {runAsUser: 1002}")
template = pod + "{{ .Values.escalation }}"
sample("KSV-0001", "chart/templates/pod.yaml", template, template)
for group, value in (("flagged", "true"), ("control", "false")):
    chart = tree / group / "KSV-0001/chart"
    (chart / "Chart.yaml").write_text("apiVersion: v2\nname: example\nversion: 0.1.0\n")
    (chart / "values.yaml").write_text(f"escalation: {value}\n")

with tempfile.TemporaryDirectory() as work:
    inputs = Path(work)
    unsafe = uid.replace("runAsUser: 1001", "runAsUser: 0")
    manifests = {
        "positive.yaml": uid,
        "mixed.yaml": uid + "---\n" + unsafe,
        "init.yaml": uid + "  initContainers:\n    - name: init\n      securityContext: {runAsUser: 0}",
        "debug.yaml": uid + "  ephemeralContainers:\n    - name: debug\n      securityContext: {runAsUser: 0}",
        "unknown.yaml": uid + "---\nkind: Unknown",
        "invalid.yaml": uid + "---\n[",
        "duplicate.yaml": uid + "  containers: []",
        "missing.yaml": uid.replace("runAsUser: 1001", ""),
    }
    for path, body in manifests.items():
        (inputs / path).write_text(body)
    (inputs / "link.yaml").symlink_to("positive.yaml")
    safe = subprocess.check_output(["paikata-psa", "nonroot", inputs], text=True,
                                   input=json.dumps([*manifests, "link.yaml", "../positive.yaml"]))
    assert json.loads(safe) == ["positive.yaml"], safe

agent_configs = {
    ".mcp.json": {"mcpServers": {"tool": {"command": "npx", "args": ["-y", "@example/mcp@latest"]}}},
    ".cursor/mcp.json": {"mcpServers": {"test": {"command": "uvx", "args": ["test==1.2.3"], "alwaysAllow": ["*"]}}},
    ".vscode/mcp.json": {"servers": {"test": {"url": "http://example.invalid"}}},
    ".claude/settings.json": {"enableAllProjectMcpServers": True,
                             "permissions": {"defaultMode": "bypassPermissions", "allow": ["Bash"]}},
}
for filename, config in agent_configs.items():
    path = tree / filename
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(config))

subprocess.run(["git", "init", "-q", "--template=", tree], check=True)
subprocess.run(["git", "add", "."], cwd=tree, check=True)
subprocess.run(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                "commit", "-qm", "policy samples"], cwd=tree, check=True)

def scan(name, *args):
    out = root / name
    start = time.monotonic()
    subprocess.run(["wip-sec", *args, "--target", "acme/policy", "--offline", "--out", out], check=True)
    elapsed = time.monotonic() - start
    report = json.loads((out / "findings.json").read_text())
    assert not report["failed_scopes"], report["failed_scopes"]
    issues = report["configuration_issues"]
    assert issues == json.loads((out / "findings.sarif").read_text())["runs"][0]["properties"]["configuration_issues"]
    assert [i for i in issues if i["file"].endswith(("mixed.tf", "empty.yaml"))] == [
        {"file": "control/GCP-0078/mixed.tf", "line": 1, "code": "terraform_versioning_block_required"},
        {"file": "empty.yaml", "line": 1, "code": "kubernetes_containers_required"},
        {"file": "flagged/GCP-0078/mixed.tf", "line": 1, "code": "terraform_versioning_block_required"},
    ]
    assert [(r["file"], r["line"]) for r in report["findings"]
            if r["rule_id"] == "GCP-0078" and r["file"].endswith("mixed.tf")] == [("flagged/GCP-0078/mixed.tf", 6)]
    print(f"{name}: {len(report['findings'])} findings in {elapsed:.2f}s")
    return sorted(report["findings"], key=lambda row: row["fingerprint"])


local = scan("local", "scan", tree)
assert Counter(row["rule_id"] for row in local if row["scope"] == "agent:acme/policy") == Counter([
    "mcp-floating-package", "mcp-approve-all", "mcp-remote-http",
    "agent-auto-enable-project-servers", "agent-bypass-permissions", "agent-broad-permissions",
])
actual = Counter()
for row in local:
    rule = row["rule_id"]
    path = row.get("file", "")
    if row["scope"] == "sast:acme/policy":
        assert row["severity"] == severities[rule], (rule, path)
        assert row.get("line", 0) > 0, (rule, path)
        actual[rule, path] += 1
    elif row["scope"] == "iac:acme/policy" and f"/{rule}/" in path:
        actual[rule, path] += 1
assert actual == expected, {"missing": expected - actual, "unexpected": actual - expected}
print(f"{len(rules)} original rules: {sast_count} pairs + {len(contexts)} context controls; "
      f"Trivy: {len(expected) - sast_count} targeted pairs")

revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=tree, text=True).strip()
bundle = root / "source.bundle"
subprocess.run(["git", "bundle", "create", bundle, "HEAD"], cwd=tree, check=True)
hosted = scan("hosted", "run", "acme/policy", revision, "--bundle", bundle)
assert local == hosted, "static policy findings differ between scan and run"

if "--worker" in sys.argv:
    request = dict(id="source", repository="acme/policy", commit=revision)
    result = subprocess.run(["wip-sec", "worker", "acme", "--bundles", root, "--out", root / "jobs"],
                            input=json.dumps(request) + "\n", text=True, capture_output=True, check=True)
    assert list(map(json.loads, result.stdout.splitlines())) == [
        {"ready": True}, {"id": "source", "status": "complete"}]
    for filename in ["findings.json", "findings.sarif"]:
        assert (root / "hosted" / filename).read_bytes() == (root / "jobs/source" / filename).read_bytes()
    print(f"worker: {len(hosted)} identical hosted findings")

(tree / "bad.yaml").write_text("apiVersion: v1\nkind: Pod\nspec: [SENTINEL\n")
(tree / "bad.tf").write_text('resource "google_storage_bucket" "SENTINEL" {\n')
out = root / "partial"
result = subprocess.run(["wip-sec", "scan", tree, "--offline", "--out", out], capture_output=True, check=True)
report = json.loads((out / "findings.json").read_bytes())
assert "iac:repo" in report["failed_scopes"]
assert any(f["rule_id"] == "KSV-0001" for f in report["findings"])
assert {(i["file"], i["code"]) for i in report["configuration_issues"] if i["file"].startswith("bad.")} == {
    ("bad.tf", "invalid_terraform_syntax"), ("bad.yaml", "invalid_kubernetes_syntax")}
for data in (result.stdout, result.stderr, (out / "findings.json").read_bytes(), (out / "findings.sarif").read_bytes()):
    assert b"SENTINEL" not in data


def fixture_repo(name):
    tiny = root / name / "tiny"
    tiny.mkdir(parents=True)
    (tiny / "README.md").write_text("Example\n")
    subprocess.run(["git", "init", "-q", "--template=", tiny], check=True)
    subprocess.run(["git", "add", "."], cwd=tiny, check=True)
    subprocess.run(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                    "commit", "-qm", "tiny"], cwd=tiny, check=True)
    return tiny


tiny = fixture_repo("selection")
probe = root / "opengrep"
probe.write_text(f"""#!/bin/sh
set -eu
cp "$3" "{root}/selected.yaml"
if [ ! -f "{root}/args" ]; then printf '%s\\n' "$@" > "{root}/args"; fi
if [ "$FULL" = 1 ]; then
    test -z "$OCAMLRUNPARAM"
    shift 5
    exec opengrep scan --config /rules.yaml --jobs 3 "$@"
fi
exec /usr/local/bin/opengrep "$@"
""")
probe.chmod(0o700)


def compare_rules(languages, failed=False, excluded=(), jobs=1, targets=None):
    selected = root / "selected.yaml"
    for mode in ("selected", "full"):
        selected.unlink(missing_ok=True)
        (root / "args").unlink(missing_ok=True)
        env = ({"PATH": f"{root}:{os.environ['PATH']}"} if mode == "selected"
               else {"OPENGREP_BIN": str(probe), "OCAMLRUNPARAM": ""})
        subprocess.run(["wip-sec", "scan", tiny, "--offline", "--out", root / mode], check=True,
                       env={**os.environ, **env, "PAIKATA_WORKER_CPUS": "3", "FULL": str(int(mode == "full"))})
        if mode == "selected":
            if languages:
                args = (root / "args").read_text().splitlines()
                assert args[args.index("--jobs") + 1] == str(jobs)
                assert [args[i + 1] for i, arg in enumerate(args) if arg == "--exclude"] == sorted(excluded)
                if targets is None:
                    assert "--force-exclude" not in args and args[-1] == str(tiny)
                else:
                    assert args[args.index("--project-root"):] == [
                        "--project-root", str(tiny), "--force-exclude", *map(str, sorted(targets))]
                assert yaml.safe_load(selected.read_text())["rules"] == [
                    rule for rule in rules if languages.intersection(rule["languages"])]
            else:
                assert not selected.exists()
        elif languages is not None:
            assert selected.exists()
    report = json.loads((root / "selected/findings.json").read_bytes())
    assert report["failed_scopes"] == (["sast:tiny"] if failed else [])
    for name in ("findings.json", "findings.sarif"):
        assert (root / "selected" / name).read_bytes() == (root / "full" / name).read_bytes()
    return {r["rule_id"] for r in report["findings"] if r["scope"] == "sast:tiny"}


compare_rules(None)
(tiny / "Dockerfile").write_text("FROM alpine:3.18\n")
(tiny / "main.tf").write_text('resource "aws_efs_file_system" "demo" { encrypted = false }\n')
assert "docker-mutable-base" in compare_rules({"dockerfile", "terraform"})
script = tiny / "script"
script.write_text("#!/usr/bin/env python3\nimport requests\nrequests.get(url)\n")
script.chmod(0o755)
all_languages = {lang for rule in rules for lang in rule["languages"]}
assert "python-requests-timeout" in compare_rules(all_languages, jobs=3)

script.unlink()
(tiny / "Dockerfile").unlink()
(tiny / "main.tf").unlink()
js_rules = {rule["id"] for rule in rules if "javascript" in rule["languages"]}
for group in ("flagged", "control"):
    for rule in js_rules:
        for path in (tree / group / rule).iterdir():
            (tiny / f"{group}-{rule}-{path.name}").write_bytes(path.read_bytes())
(tiny / "src").mkdir()
(tiny / "src/repeat.ts").write_text(
    'new Function(first); new Function(second)\n\n'
    'const agent = new https.Agent({minVersion: "TLSv1", rejectUnauthorized: false})\n')
(tiny / "src/http.js").write_text("""import https from 'node:https';
const tls = require('tls');
export function fetch(url) {
  return https.get(url, {rejectUnauthorized:false}, () => {
    tls.connect(443, {rejectUnauthorized:false});
    new Function(new Function(source));
  });
}
""")
(tiny / "nested.ts").write_text("""import * as https from 'https';
export const open = (url: string) => https.request(
  url, {rejectUnauthorized:false}, cb
);
const agent = new https.Agent({minVersion: "TLSv1.2", rejectUnauthorized:true});
""")
assert compare_rules(set()) == js_rules
(tiny / "Dockerfile").write_text("FROM alpine:3.18\n")
assert compare_rules({"dockerfile"}) == js_rules | {"docker-mutable-base"}
(tiny / "Dockerfile").unlink()
(tiny / "padding.ts").write_text("const data = '" + "x" * 40000 + "';\n")
(tiny / "other/src").mkdir(parents=True)
(tiny / "other/src/repeat.ts").write_text("new Function(unrelated); log.info(done);\n")
(tiny / "a[1].js").write_text("new Function(brackets)\n")
extra = tiny / "extra.ts"
targets = [extra, tiny / "other/src/repeat.ts", tiny / "a[1].js"]
extra.write_text("new Function(first); const opts = {rejectUnauthorized: false}; https.get(url, opts)\n")
compare_rules({"javascript"}, targets=targets)
alias = "import * as h from 'https'; h.get(url, {rejectUnauthorized: false})\n"
extra.write_text(alias)
compare_rules({"javascript"}, targets=targets)
extra.write_text(alias + "x(y,z);\n" * 4200)
compare_rules({"javascript"}, targets=targets, jobs=3)
extra.write_text("const build = ({x} = opts) => new Function(x)\n")
(tiny / "Dockerfile").write_text("FROM alpine:3.18\n")
assert compare_rules({"javascript", "dockerfile"}, targets=targets + [tiny / "Dockerfile"]) == js_rules | {"docker-mutable-base"}
(tiny / "Dockerfile").unlink()
extra.write_text("const broken = ;\nnew Function(first)\n")
assert compare_rules({"javascript"}, failed=True, targets=targets) == js_rules
extra.write_text("const FunctionFoo = ;\n")
assert compare_rules({"javascript"}, failed=True, targets=targets) == js_rules
extra.unlink()
(tiny / ".semgrepignore").write_text("*.js\n")
compare_rules(all_languages, jobs=3)

tiny = fixture_repo("nested")
api = tiny / "packages" / "web-ui" / "src" / "api"
api.mkdir(parents=True)
(api / "make.ts").write_text("""export function make(src: string = code): Function {
  const result: Function = ready ? wrap(new Function(src)) : new Function;
  return result;
}
const load = (fn: Function = new Function(body)) => [fn, new Function(next)];
""")
(api / "fetch.js").write_text("""import https from 'node:https';
export function fetch(url, cb = () => new Function(body)) {
  return ok ? https.get(url, {rejectUnauthorized:false}, cb) : null;
}
""")
(api / "safe.ts").write_text("""const build: Function = ready ? makeFunction(code) : fallback;
const fetch = (url: string = address) => https.get(url, {rejectUnauthorized:true}, done);
""")
nested_rules = {"js-dynamic-function", "node-https-request-tls"}
assert compare_rules(set()) == nested_rules
native = ["/" + p.relative_to(tiny).as_posix() for p in api.iterdir()]
for folder in ("test", "tests", "testsuite", "vendor", "build", "dist", "node_modules",
               "CVS", "_build", ".hidden", "a[1]", "another/packages/web-ui"):
    other = tiny / "packages" / folder / "src" / "api"
    other.mkdir(parents=True)
    (other / "make.ts").write_text(alias if folder.startswith("another/") else "new Function(other);\n")
(api / "split.ts").write_text("const make = ready ? fallback : new\nFunction;\n")
(api / "named.ts").write_text("import { get as fetch } from 'https';\nfetch(url, {rejectUnauthorized:false});\n")
(api / "literal.js").write_text("new Function('import { example }');\n")
(api / "skip.min.js").write_text("new Function(ignored);\n")
(api / "lookalike.d.ts").write_text("new Function(other);\n")
(api / "uncertain.ts").write_text("new Function(first); const f = wrap(new Function(second), ...args);\n")
assert compare_rules({"javascript"}, excluded=native) == nested_rules
(api / "reserved.js").write_text("new Function(await);\n")
(api / "binding.js").write_text("const enum = new Function(src);\n")
assert compare_rules({"javascript"}, excluded=native, failed=True) == nested_rules
(api / "broken.ts").write_text("import{ helper } from 'example';\nconst FunctionFoo = ;\nnew Function(last);\n")
assert compare_rules({"javascript"}, excluded=native, failed=True) == nested_rules
(api / ".opengrepignore").write_text("make.ts\n")
compare_rules(all_languages, failed=True, jobs=3)

tiny = fixture_repo("typescript")
module = "import { makeFunction } from './tools';\n"


def large_ts(path, source, size=16384):
    (tiny / path).write_text((module + source + "\n").ljust(size))


large_ts("view.tsx", "export const View = () => <div>{makeFunction()}</div>;")
large_ts("index.ts", "const f: Function = makeFunction(); check(Function); new Map<string, number>();")
large_ts("short.ts", "makeFunction();", 2047)
large_ts("options.ts", "const options = { type: Function, name: 'Function' };", 8192)
(tiny / "tests").mkdir()
large_ts("tests/ignored.ts", "new Function(ignored);")
large_ts("strings.ts", "const key = 'makeFunction'; new Map();")
large_ts("quoted.ts", "const key = 'Function'; new Map();")
large_ts("mixed.ts", "new Function(direct); new /* gap */ Function(other);")
large_ts("direct.ts", "const x = new Function(first)();\nnew Function(a); new Function(b);")
large_ts("direct.tsx", "exported(() => { const options = { build: new Function(src)() }; });")
large_ts("big.ts", "makeFunction();", 256 * 1024 + 1)
large_ts("meta[0].ts", "makeFunction();")
large_ts("alias.ts", "import { Function as Build } from 'lib'; new Build(body);")
large_ts("factory.ts", "new (makeFunction())(body);")
large_ts("client.ts", "https.get(url, {rejectUnauthorized:false});")
(tiny / "nested").mkdir()
large_ts("nested/index.ts", "new\nFunction(first); new /* comment */ Function(second);")
checked = ["/index.ts", "/view.tsx", "/options.ts", "/strings.ts", "/direct.ts", "/direct.tsx"]
assert compare_rules({"javascript"}, excluded=checked, jobs=3) == nested_rules
assert [f["line"] for f in json.loads((root / "selected/findings.json").read_bytes())["findings"]
        if f.get("file") == "direct.ts" and f["rule_id"] == "js-dynamic-function"] == [2, 3, 3]
(tiny / "link.ts").symlink_to("index.ts")
(tiny / "missing.ts").symlink_to("absent.ts")
assert compare_rules(all_languages, excluded=checked, jobs=3) == nested_rules
for i in range(16):
    large_ts(f"clear{i}.ts", "makeFunction();", 2048)
(tiny / "tests/skip.ts").write_text("new Function(ignored);")
(tiny / "skip.min.js").write_text("new Function(ignored);")
(tiny / "too big.ts").write_text("new Function(ignored);" + " " * 1_000_000)
(tiny / "script").write_text("#!/usr/bin/env python3\nimport requests\nrequests.get(url)\n")
(tiny / "script").chmod(0o755)
large_ts("overloads.ts", """export interface Select {
  <T extends object, K extends keyof T>(value: T, keys: K[]): [Pick<T, K>, Omit<T, K>]

  <T extends object, K extends Filter<keyof T>>(value: T, keys: K): [T, T]
}
new  Function(after);""")
targets = [p for p in tiny.rglob("*") if p.is_file() and not p.is_symlink()
           and ".git" not in p.parts and p.name != "README.md" and not p.name.startswith("clear")
           and "/" + p.relative_to(tiny).as_posix() not in checked]
expected = nested_rules | {"python-requests-timeout"}
assert compare_rules(all_languages, targets=targets, jobs=3) == expected
assert [f["line"] for f in json.loads((root / "selected/findings.json").read_bytes())["findings"]
        if f.get("file") == "overloads.ts" and f["rule_id"] == "js-dynamic-function"] == [7]
targets.append(tiny / "bad.tsx")
large_ts("bad.tsx", "const view = <div role={/* empty */}/>;")
assert compare_rules(all_languages, targets=targets, failed=True, jobs=3) == expected
large_ts("bad.tsx", "const x = <div>;")
assert compare_rules(all_languages, targets=targets, failed=True, jobs=3) == expected
parser = root / "paikata-typescript"
parser.write_text("""#!/usr/bin/env python3
import json, sys
print(json.dumps([[0]] * len(json.load(sys.stdin)[1])))
""")
parser.chmod(0o700)
assert compare_rules(all_languages, failed=True, jobs=3) == expected
parser.unlink()
(tiny / ".semgrepignore").write_text("bad.tsx\n")
assert compare_rules(all_languages, jobs=3) == expected

for count, size in [(193, 2048), (33, 256 * 1024)]:
    tiny = fixture_repo(f"typescript-limits-{size}")
    for i in range(count):
        large_ts(f"case{i:03}.ts", "makeFunction();", size)
    assert not compare_rules({"javascript"}, targets=[tiny / "case000.ts"], jobs=3)

tiny = fixture_repo("constructor-exclusions")
for i in range(64):
    large_ts(f"clear{i:02}.ts", "makeFunction();", 4096)
large_ts("match.ts", "new Function(body);", 2048)
kept = ["/match.ts", *[f"/clear{i:02}.ts" for i in range(1, 64)]]
assert compare_rules({"javascript"}, excluded=kept, jobs=3) == {"js-dynamic-function"}

tiny = fixture_repo("budgets")
scripts = [tiny / f"case{i:04}.ts" for i in range(1025)]
for path in scripts[:129]:
    path.write_text("https.get(url, {rejectUnauthorized:true});\n")
scripts[0].write_text("new Function(first);\n")
scripts[128].write_text("new Function(first); new Function(second); new Function(third);\n")
dynamic = {"js-dynamic-function"}
assert compare_rules(set()) == dynamic
scripts[129].write_text("const FunctionFoo = ;\nnew Function(last);\n" + " " * 100)
assert compare_rules({"javascript"}, failed=True, targets=scripts[128:130]) == dynamic
for path in scripts[129:-1]:
    path.write_text("https.get(url, {rejectUnauthorized:true});\n")
scripts[1].write_text("const idle = true;\n")
scripts[-1].write_text("process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';\n")
parsed = [scripts[0], *scripts[2:17]]
assert compare_rules({"javascript"}, targets=set(scripts) - set(parsed), jobs=3) == (
    dynamic | {"node-global-tls"})

tiny = fixture_repo("matches")
(tiny / "a.js").write_text("new Function(first);\n")
(tiny / "b.js").write_text("new Function(repeated);\n" * 128)
assert compare_rules({"javascript"}, excluded=["/a.js"]) == dynamic

tiny = fixture_repo("bytes")
for i in range(5):
    (tiny / f"large{i}.js").write_text("new Function(value);\n" + " " * 220000)
assert compare_rules({"javascript"}, excluded=[f"/large{i}.js" for i in range(4)]) == dynamic
