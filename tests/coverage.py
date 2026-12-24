"""Paired static policy fixtures. Run inside the scanner image; never execute the samples."""

import json
import os
import re
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

import yaml

GIT = "/test-python/bin/git" if Path("/test-python/bin/git").is_file() else "git"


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
sample("flask-debug-enabled", "debug.py",
       "from flask import Flask\napp = Flask(__name__)\napp.run(debug=True)",
       "import asyncio\nasyncio.run(main(), debug=True)")
sample("flask-debug-enabled", "alias.py",
       "import asyncio as runner\ndef start(runner):\n    runner.run(debug=True)",
       "import asyncio as runner\nrunner.run(main(), debug=True)")
sample("flask-debug-enabled", "rebound.py",
       "app = None\napp = factory()\napp.run(debug=True)",
       "app = factory()\napp = None\napp.run(debug=True)")
sample("python-ssh-auto-add-host-key", "receiver.py",
       "import paramiko\nclient = paramiko.SSHClient()\nclient.set_missing_host_key_policy(paramiko.AutoAddPolicy())",
       "import paramiko\nclient = 42\nclient.set_missing_host_key_policy(paramiko.AutoAddPolicy())")
sample("flask-session-cookie-secure", "app.py",
       'app.config["SESSION_COOKIE_SECURE"] = False', 'app.config["SESSION_COOKIE_SECURE"] = True')
sample("flask-session-cookie-httponly", "app.py",
       'app.config["SESSION_COOKIE_HTTPONLY"] = False', 'app.config["SESSION_COOKIE_HTTPONLY"] = True')
sample("go-disabled-tls-check", "client.go",
       "package example\nvar c = tls.Config{InsecureSkipVerify: true}",
       "package example\nvar c = tls.Config{InsecureSkipVerify: false}")

sample("go-path-traversal", "upload.go",
       'package demo\nfunc upload(r *http.Request) { _, h, _ := r.FormFile("file"); os.Create(h.Filename) }',
       'package demo\nfunc upload(r *http.Request) { _, h, _ := r.FormFile("file"); os.Create(filepath.Base(h.Filename)) }')
sample("go-sql-injection", "query.go",
       'package demo\nfunc lookup(db *sql.DB) { r := new(http.Request); db.Query(r.FormValue("q")) }',
       'package demo\nfunc lookup(db *sql.DB) { r := new(http.Request); db.Query("SELECT id FROM items WHERE id = ?", r.FormValue("q")) }')
sample("go-reflected-xss", "write.go",
       'package demo\nfunc f(w http.ResponseWriter, r *http.Request) { w.Write([]byte(r.FormValue("q"))) }',
       'package demo\nfunc f(w http.ResponseWriter, r *http.Request) { w.Write([]byte(html.EscapeString(r.FormValue("q")))) }')
sample("go-open-redirect", "next.go",
       'package demo\nfunc f(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, r.FormValue("next"), 302) }',
       'package demo\nfunc f(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/"+strings.Trim(r.FormValue("next"), "/"), 302) }')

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
rust_cases = {
    "command-program": (78, 'tokio::process::Command::new(q.0)', 'tokio::process::Command::new("ls").arg(q.0)'),
    "shell-injection": (78, 'Cmd::new("sh").arg("-c").arg(q.0)', 'Cmd::new("echo").arg(q.0)'),
    "sql-injection": (89, 'let s = format!("select {}", q.0); sqlx::query(&s)', 'sqlx::query("select $1").bind(q.0)'),
    "path-traversal": (22, 'tokio::fs::read(base.join(q.0)).await', 'let q = "fixed"; tokio::fs::read(q).await'),
    "ssrf": (918, 'client.get(q.0)', 'client.get("https://example.invalid").query(&q.0)'),
    "open-redirect": (601, 'axum::response::Redirect::to(&q.0)', 'axum::response::Redirect::to("/")'),
    "reflected-xss": (79, 'axum::response::Html(q.0)', 'axum::response::Html(escape(q.0))'),
    "unchecked-archive": (502, 'unsafe { rkyv::access_unchecked::<Data>(&bytes) }', 'rkyv::access::<Data, Error>(&bytes)'),
    "unchecked-request-utf8": (20, 'unsafe { std::str::from_utf8_unchecked(&bytes) }', 'std::str::from_utf8(&bytes)'),
    "predictable-temp-file": (377, 'std::fs::File::create(std::env::temp_dir().join("job"))', 'tempfile::NamedTempFile::new()'),
    "archive-path": (22, 'std::fs::write(base.join(entry.name()), data)', 'std::fs::write(base.join(entry.enclosed_name()?), data)'),
    "jwt-signature": (347, 'v.insecure_disable_signature_validation()', 'v.set_issuer(&["issuer"])'),
    "jwt-expiration": (613, 'v.validate_exp = false', 'v.validate_exp = true'),
    "literal-jwt-key": (321, 'jsonwebtoken::EncodingKey::from_secret(b"fixture")', 'jsonwebtoken::EncodingKey::from_secret(key)'),
    "literal-cookie-key": (321, 'cookie::Key::derive_from(b"fixture")', 'cookie::Key::generate()'),
    "session-secure": (614, 'session.cookie_secure(false)', 'session.cookie_secure(true)'),
    "session-http-only": (1004, 'session.cookie_http_only(false)', 'session.cookie_http_only(true)'),
    "openssl-peer-verification": (295, 'tls.set_verify(Mode::NONE)', 'tls.set_verify(Mode::PEER)'),
    "curl-peer-verification": (295, 'easy.ssl_verify_peer(false)', 'easy.ssl_verify_peer(true)'),
    "curl-host-verification": (297, 'easy.ssl_verify_host(false)', 'easy.ssl_verify_host(true)'),
    "md5": (328, 'md5::compute(data)', 'sha2::Sha256::digest(data)'),
    "sha1": (328, 'sha1::Sha1::new()', 'sha2::Sha256::new()'),
    "obsolete-cipher": (327, 'Cipher::des_cbc()', 'Cipher::aes_256_gcm()'),
    "aes-ecb": (327, 'Cipher::aes_128_ecb()', 'Cipher::aes_128_gcm()'),
    "weak-secret-randomness": (338, 'let reset_token = fastrand::u128(..)', 'let retry_delay = fastrand::u64(..)'),
    "credential-log": (532, 'log::info!("key={api_key}")', 'log::info!("key={key_id}")'),
    "dangling-c-string": (416, 'let p = CString::new(data).unwrap().as_ptr()', 'let s = CString::new(data).unwrap(); let p = s.as_ptr()'),
    "null-slice": (476, 'unsafe { std::slice::from_raw_parts::<u8>(std::ptr::null(), 0) }', 'unsafe { std::slice::from_raw_parts(p, 0) }'),
    "unchecked-slice-length": (805, 'unsafe { core::slice::from_raw_parts_mut(buf.as_mut_ptr(), n) }', 'assert!(n <= buf.len()); unsafe { core::slice::from_raw_parts_mut(buf.as_mut_ptr(), n) }'),
    "uninitialized-value": (457, 'unsafe { std::mem::uninitialized::<u32>() }', 'std::mem::MaybeUninit::<u32>::uninit()'),
    "assume-uninitialized": (457, 'unsafe { MaybeUninit::<u8>::uninit().assume_init() }', 'unsafe { MaybeUninit::new(1).assume_init() }'),
    "zeroed-reference": (476, 'unsafe { std::mem::zeroed::<&u8>() }', 'unsafe { std::mem::zeroed::<u32>() }'),
    "uninitialized-vector": (457, 'unsafe { Vec::<u8>::with_capacity(2).set_len(2) }', 'unsafe { Vec::<u8>::with_capacity(2).set_len(0) }'),
}
rust_parameters = {
    "buf.as_mut_ptr": "buf: &mut [u8], n: usize",
    "q.0": "q: axum::extract::Query<String>",
    "client.": "client: reqwest::Client",
    "&bytes": "bytes: actix_web::web::Bytes",
    "entry.": "entry: zip::read::ZipFile",
    "easy.": "mut easy: curl::easy::Easy",
    "v.": "mut v: jsonwebtoken::Validation",
}
rust_setup = {
    "Cmd::": "use std::process::Command as Cmd;",
    "CString::": "use std::ffi::CString;",
    "MaybeUninit::": "use std::mem::MaybeUninit;",
    "Cipher::": "use openssl::symm::Cipher;",
    "tls.": "use openssl::ssl::{SslConnector, SslVerifyMode as Mode}; let mut tls = SslConnector::builder(method)?;",
    "session.": "let session = actix_session::SessionMiddleware::builder(store, key);",
}
for rule, (_, bad, good) in rust_cases.items():
    params = ", ".join(value for name, value in rust_parameters.items() if name in bad)
    setup = " ".join(value for name, value in rust_setup.items() if name in bad)
    header = f"async fn handler({params}) {{\n    {setup}\n    "
    sample("rust-" + rule, "app.rs", header + bad + ";\n}", header + good + ";\n}")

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

portal = tree / "portal"
portal.mkdir()
(portal / "__init__.py").touch()
(portal / "urls.py").write_text("""from django.urls import path
from . import views as v
urlpatterns = [
    path("go/<path:dest>/", v.direct),
    path("id/<int:dest>/", v.typed),
    path("checked/<dest>/", v.checked),
    path("escaped/<str:dest>/", v.escaped),
]
""")
(portal / "views.py").write_text("""from django.http import HttpResponse
from django.shortcuts import redirect
from django.utils.http import url_has_allowed_host_and_scheme as allowed
from django.utils.html import escape
from .helpers import forward, read_next, safe_redirect

def direct(request, dest):
    return redirect(dest)
def typed(request, dest):
    return HttpResponse(dest)
def delegated(request):
    return forward(target=request.GET.get("next"))
def returned(request):
    return redirect(read_next(request))
def checked(request, dest):
    if not allowed(dest, allowed_hosts={request.get_host()}):
        return "/"
    return safe_redirect(dest)
def escaped(request, dest):
    return HttpResponse(escape(dest))
def unrelated(request, dest):
    return redirect(dest)
""")
(portal / "helpers.py").write_text("""from django.shortcuts import redirect
def forward(target):
    return redirect(target)
def read_next(req):
    return req.GET.get("next")
def safe_redirect(target):
    return redirect(target)
""")
(portal / "deps.py").write_text("""from fastapi import Header, Query
def source(dest: str = Query(...)):
    return dest
def allowed(dest: str = Header(...)):
    if dest not in ("/ok", "/"):
        return "/"
    return dest
def fixed():
    return "/home"
""")
(portal / "api.py").write_text("""from fastapi import APIRouter, Depends
from fastapi.responses import RedirectResponse
from typing import Annotated
from .deps import source, fixed, allowed
from .helpers import safe_redirect
api = APIRouter()
@api.get("/go")
async def go(dest: Annotated[str, Depends(source)]):
    return RedirectResponse(dest)
@api.get("/fixed")
def safe(dest: str = Depends(fixed)):
    return RedirectResponse(dest)
@api.get("/guard")
def guarded(dest: str = Depends(allowed)):
    return safe_redirect(dest)
""")
for module, count in (("views", 2), ("helpers", 1), ("api", 1)):
    expected["python-open-redirect", f"portal/{module}.py"] = count

services = tree / "siteapp"
services.mkdir()
(services / "__init__.py").touch()
(services / "services.py").write_text("""from django.shortcuts import redirect
from pathlib import Path
import os

class Links:
    def __init__(self, value):
        self.target = value
    def send(self):
        return self.forward(self.target)
    def forward(self, dest):
        return redirect(dest)

def load(name):
    return open(Path("/srv") / name)
def read(name):
    return open(os.path.join("/srv", name))
def search(value):
    Item.objects.extra(where=[value])
    Item.objects.extra(where=["id = %s"], params=[value])
    Item.objects.extra(select={"flag": value})
    Item.objects.raw("SELECT * FROM items WHERE id = %s", [value])
""")
(services / "views.py").write_text("""from django.views import View
from rest_framework.views import APIView
from rest_framework.decorators import api_view
from .services import Links, load, read, search

class Go(View):
    def get(self, request, dest):
        worker = Links(dest)
        return worker.send()
class Read(APIView):
    def post(self, payload, *args, **kwargs):
        return load(payload.data["file"])

@api_view(["POST"])
def from_form(incoming):
    return read(incoming.query_params["name"])

def query(request):
    return search(request.GET["filter"])
""")
(services / "urls.py").write_text("""from django.urls import path
from .views import Go
urlpatterns = [path("go/<path:dest>/", Go.as_view())]
""")
(services / "forms.py").write_text("""from pydantic import BaseModel
class Payload(BaseModel):
    dest: str
    count: int
""")
(services / "api.py").write_text("""from fastapi import FastAPI
from fastapi.responses import RedirectResponse
from sqlalchemy import text
from .forms import Payload

api = FastAPI()
@api.post("/go")
def go(payload: Payload):
    RedirectResponse(payload.dest)
    return RedirectResponse(payload.count)
@api.get("/list")
def listing(limit: int, name: str):
    text(f"SELECT * FROM items LIMIT {limit}")
    text(f"SELECT * FROM items WHERE name = '{name}' LIMIT {limit}")
    text("SELECT * FROM items LIMIT {}".format(limit))
    return text("SELECT * FROM items WHERE name=:name").bindparams(name=name)
""")
(services / "blue.py").write_text("""from flask import Blueprint, redirect
routes = Blueprint("routes", __name__)
@routes.route("/go/<path:dest>")
def go(dest):
    return redirect(dest)
@routes.route("/show/<int:dest>")
def fixed(dest):
    return redirect(dest)
""")
(services / "receivers.py").write_text("""import paramiko
from flask import Flask
class Job:
    def run(self, debug=False): pass
class Records:
    def set_missing_host_key_policy(self, policy): pass

job = Job()
job.run(debug=True)
Records().set_missing_host_key_policy(paramiko.AutoAddPolicy())
app = Flask(__name__)
app.run(debug=True)
client = paramiko.SSHClient()
client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
""")
linked = {
    ("services", 11): "python-open-redirect",
    ("services", 14): "python-path-traversal",
    ("services", 16): "python-path-traversal",
    ("services", 18): "python-sql-injection",
    ("services", 20): "python-sql-injection",
    ("blue", 5): "python-open-redirect",
    ("api", 9): "python-open-redirect",
    ("api", 14): "python-sql-injection",
    ("receivers", 12): "flask-debug-enabled",
    ("receivers", 14): "python-ssh-auto-add-host-key",
}
for (module, line), rule in linked.items():
    expected[rule, f"siteapp/{module}.py"] += 1

rules = yaml.safe_load(Path("/rules.yaml").read_text())["rules"]
annotated = {rule.strip() for f in Path("/tests/sast").rglob("*") if f.is_file()
             for m in re.finditer(r"\bruleid: ([\w, -]+)", f.read_text(errors="replace")) for rule in m[1].split(",")}
assert len(rules) == len({r["id"] for r in rules}), "duplicate rules"
assert {r["id"] for r in rules} <= {rule for rule, _ in expected} | annotated, "rules without samples"
levels = {"INFO": "LOW", "WARNING": "MEDIUM", "ERROR": "HIGH"}
severities = {r["id"]: levels[r["severity"]] for r in rules}
for rule in rust_cases:
    severities["rust-" + rule] = "MEDIUM" if rule in {"md5", "sha1", "credential-log", "jwt-expiration",
        "session-http-only", "session-secure", "predictable-temp-file"} else "HIGH"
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
    "other.js": "client.get(url, {rejectUnauthorizedReason: false})",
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

subprocess.run([GIT, "init", "-q", "--template=", tree], check=True)
subprocess.run([GIT, "add", "."], cwd=tree, check=True)
subprocess.run([GIT, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                "commit", "-qm", "policy samples"], cwd=tree, check=True)

def scan(name, *args):
    out = root / name
    start = time.monotonic()
    subprocess.run(["paikata", *args, "--target", "acme/policy", "--offline", "--out", out], check=True)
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
        if rule.removeprefix("rust-") in rust_cases and rule.startswith("rust-"):
            cwe, _, _ = rust_cases[rule.removeprefix("rust-")]
            assert row["tool"] == "paikata" and row["ids"] == [f"CWE-{cwe}"], rule
            assert row["line"] == 3 and row["remediation"], rule
        assert row.get("line", 0) > 0, (rule, path)
        actual[rule, path] += 1
    elif row["scope"] == "iac:acme/policy" and f"/{rule}/" in path:
        actual[rule, path] += 1
assert actual == expected, {"missing": expected - actual, "unexpected": actual - expected}
assert sorted((r["file"], r["line"]) for r in local if r.get("file", "").startswith("portal/")) == [
    ("portal/api.py", 9), ("portal/helpers.py", 3), ("portal/views.py", 8), ("portal/views.py", 14)
]
assert {(Path(r["file"]).stem, r["line"]): r["rule_id"] for r in local
        if r.get("file", "").startswith("siteapp/")} == linked
print(f"{len(rules)} original rules: {sast_count} pairs + {len(contexts)} context controls; "
      f"Trivy: {len(expected) - sast_count} targeted pairs")

revision = subprocess.check_output([GIT, "rev-parse", "HEAD"], cwd=tree, text=True).strip()
bundle = root / "source.bundle"
subprocess.run([GIT, "bundle", "create", bundle, "HEAD"], cwd=tree, check=True)
hosted = scan("hosted", "run", "acme/policy", revision, "--bundle", bundle)
assert local == hosted, "static policy findings differ between scan and run"

if "--worker" in sys.argv:
    request = dict(id="source", repository="acme/policy", commit=revision)
    result = subprocess.run(["paikata", "worker", "acme", "--bundles", root, "--out", root / "jobs"],
                            input=json.dumps(request) + "\n", text=True, capture_output=True, check=True)
    assert list(map(json.loads, result.stdout.splitlines())) == [
        {"ready": True}, {"id": "source", "status": "complete"}]
    for filename in ["findings.json", "findings.sarif"]:
        assert (root / "hosted" / filename).read_bytes() == (root / "jobs/source" / filename).read_bytes()
    print(f"worker: {len(hosted)} identical hosted findings")

(tree / "bad.yaml").write_text("apiVersion: v1\nkind: Pod\nspec: [SENTINEL\n")
(tree / "bad.tf").write_text('resource "google_storage_bucket" "SENTINEL" {\n')
out = root / "partial"
result = subprocess.run(["paikata", "scan", tree, "--offline", "--out", out], capture_output=True, check=True)
report = json.loads((out / "findings.json").read_bytes())
assert "iac:repo" in report["failed_scopes"] and {"iac:repo", "sast:repo"} <= set(report["skipped_scopes"])
assert any(f["rule_id"] == "KSV-0001" for f in report["findings"])
assert {(i["file"], i["code"]) for i in report["configuration_issues"] if i["file"].startswith("bad.")} == {
    ("bad.tf", "invalid_terraform_syntax"), ("bad.yaml", "invalid_kubernetes_syntax"),
    ("bad.yaml", "unparsed_source_file")}
for data in (result.stdout, result.stderr, (out / "findings.json").read_bytes(), (out / "findings.sarif").read_bytes()):
    assert b"SENTINEL" not in data

# A Trivy panic must cost only the file that caused it; a stand-in helper panics until crash.json
# is skipped. ARM checks Trivy cannot place in a file stay findings without a location.
iac = root / "iac-isolation"
(iac / "zone").mkdir(parents=True)
# Stock Trivy 0.77 panics on a dnssec_config without state; Paikata's build reads it as off.
(iac / "zone/main.tf").write_text('resource "google_dns_managed_zone" "z" {\n  name = "z"\n  dns_name = "z.example."\n'
                                  '  dnssec_config {\n    default_key_specs {\n      algorithm = "rsasha1"\n    }\n  }\n}\n')
(iac / "bucket").mkdir()
(iac / "bucket/main.tf").write_text('resource "aws_s3_bucket" "b" {\n  bucket = "b"\n  acl = "public-read"\n}\n')
aks = json.dumps({
    "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
    "contentVersion": "1.0.0.0",
    "resources": [{"name": "aks", "type": "Microsoft.ContainerService/managedClusters", "apiVersion": "2020-02-01",
                   "location": "westeurope", "properties": {"kubernetesVersion": "1.15.7", "dnsPrefix": "aks"}}]},
    indent=2)
(iac / "aks.json").write_text(aks)
(iac / "crash.json").write_text(aks)
helper = root / "panicking-trivy"
helper.write_text('#!/bin/sh\ncase "$*" in *crash.json*) exec paikata-trivy "$@";; esac\nexit 2\n')
helper.chmod(0o755)
out = root / "iac-isolation-out"
subprocess.run(["paikata", "scan", iac, "--offline", "--out", out], capture_output=True, check=True,
               env={**os.environ, "PAIKATA_TRIVY_BIN": str(helper)})
report = json.loads((out / "findings.json").read_bytes())
assert "iac:iac-isolation" in report["failed_scopes"], report["failed_scopes"]
assert report["configuration_issues"] == [{"file": "crash.json", "code": "unevaluated_configuration_file"}], report
iac_findings = [f for f in report["findings"] if f["scope"] == "iac:iac-isolation"]
assert {f.get("file") for f in iac_findings} == {"aks.json", "bucket/main.tf", "zone/main.tf", None}, iac_findings
assert any(f["rule_id"] == "AZU-0043" and "file" not in f and "line" not in f for f in iac_findings), iac_findings
dnssec = {f["rule_id"] for f in iac_findings if f.get("file") == "zone/main.tf"}
assert dnssec, iac_findings
out = root / "iac-zone-out"
subprocess.run(["paikata", "scan", iac / "zone", "--offline", "--out", out], capture_output=True, check=True)
assert {f["rule_id"] for f in json.loads((out / "findings.json").read_bytes())["findings"] if f["scope"].startswith("iac:")} == dnssec
# Any TRIVY_ setting other than the cache directory sends every file to Trivy.
out = root / "iac-zone-trivy"
subprocess.run(["paikata", "scan", iac / "zone", "--offline", "--out", out], capture_output=True, check=True,
               env={**os.environ, "TRIVY_NO_PROGRESS": "true"})
assert {f["rule_id"] for f in json.loads((out / "findings.json").read_bytes())["findings"]
        if f["scope"].startswith("iac:")} == dnssec, dnssec

binary = root / "binary"
binary.mkdir()
# Opengrep copies the bytes it can't parse into its JSON report.
(binary / "fake.js").write_bytes(b"\x89PNG\r\n\x1a\n\x00\xff\xfe")
out = root / "binary-out"
subprocess.run(["paikata", "scan", binary, "--offline", "--out", out], capture_output=True, check=True)
report = json.loads((out / "findings.json").read_bytes())
assert "sast:binary" in report["failed_scopes"] and "skipped_scopes" not in report
assert report["configuration_issues"] == [{"file": "fake.js", "code": "unparsed_source_file", "line": 1}], report
# Next to a file Opengrep parsed, the same file is skipped. As test data it isn't a gap at all.
(binary / "app.js").write_text("const http = require('http');\nhttp.get(process.argv[2]);\n")
subprocess.run(["paikata", "scan", binary, "--offline", "--out", root / "binary-skipped"], capture_output=True, check=True)
report = json.loads((root / "binary-skipped/findings.json").read_bytes())
assert report["skipped_scopes"] == ["sast:binary"] and "sast:binary" in report["failed_scopes"], report
(binary / "testdata").mkdir()
(binary / "fake.js").rename(binary / "testdata/fake.js")
subprocess.run(["paikata", "scan", binary, "--offline", "--out", root / "binary-test-data"], capture_output=True, check=True)
report = json.loads((root / "binary-test-data/findings.json").read_bytes())
assert "sast:binary" not in report["failed_scopes"] and "configuration_issues" not in report, report

# Valid syntax Opengrep rejects, including anonymous Ruby arguments parsed from the original source.
repaired = root / "repaired"
repaired.mkdir()
sources = {
    "mvn": '#!/bin/sh\nshow() {\n  echo "${v:-<unset>}" "${w%;}"\n  curl -k "$1"\n}\n',
    "words.sh": '{{,us-}ascii,arabic}\ncurl -k "$1"\n',
    "component.rb": "class C\n  def link(*, &) = tag(\n    :a,\n    &\n  )\n\n"
                    "  def digest(x) = Digest::MD5.hexdigest(x)\nend\n",
    "main.cpp": "#include <stdio.h>\nint APIENTRY wWinMain(_In_ HINSTANCE instance) {\n"
                "  g_autoptr(GError) error = nullptr;\n  char buf[8];\n  gets(buf);\n  return 0;\n}\n",
}
for name, body in sources.items():
    (repaired / name).write_text(body)
(repaired / "mvn").chmod(0o755)


def repaired_scan(name):
    subprocess.run(["paikata", "scan", repaired, "--offline", "--out", root / name], capture_output=True, check=True)
    report = json.loads((root / name / "findings.json").read_bytes())
    return report, sorted((f["file"], f["line"], f["rule_id"]) for f in report["findings"] if f["scope"] == "sast:repaired")


report, found = repaired_scan("repaired-out")
assert "sast:repaired" not in report["failed_scopes"], report["configuration_issues"]
assert found == [("component.rb", 7, "ruby-weak-hash"), ("main.cpp", 5, "c-gets"),
                 ("mvn", 4, "shell-tls-verification-disabled"),
                 ("words.sh", 2, "shell-tls-verification-disabled")], found
assert all((repaired / name).read_text() == body for name, body in sources.items())
# Controls: a real syntax error keeps each file incomplete.
for name, old, new in [("mvn", 'curl -k "$1"\n', 'curl -k "$1" )\n'), ("words.sh", 'curl -k "$1"\n', 'curl -k "$1" )\n'),
                       ("component.rb", "  def digest", "  def broken(a,\n  def digest"),
                       ("main.cpp", "  return 0;", "  return 0 0;")]:
    (repaired / name).write_text(sources[name].replace(old, new))
report, _ = repaired_scan("repaired-broken")
assert "sast:repaired" in report["failed_scopes"]
assert {i["file"] for i in report["configuration_issues"] if i["code"] == "unparsed_source_file"} == set(sources)


def fixture_repo(name):
    tiny = root / name / "tiny"
    tiny.mkdir(parents=True)
    (tiny / "README.md").write_text("Example\n")
    subprocess.run([GIT, "init", "-q", "--template=", tiny], check=True)
    subprocess.run([GIT, "add", "."], cwd=tiny, check=True)
    subprocess.run([GIT, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                    "commit", "-qm", "tiny"], cwd=tiny, check=True)
    return tiny


tiny = fixture_repo("selection")
probe = root / "opengrep"
probe.write_text(f"""#!/bin/sh
set -eu
if [ ! -f "{root}/args" ]; then cp "$3" "{root}/selected.yaml"; printf '%s\\n' "$@" > "{root}/args"; fi
if [ "$FULL" = 1 ]; then
    test -z "$OCAMLRUNPARAM"
    shift 5
    exec opengrep scan --config /rules.yaml --jobs 3 "$@"
fi
exec /usr/local/bin/opengrep "$@"
""")
probe.chmod(0o700)


def compare_rules(languages, failed=False, jobs=1, js_targets=True, reference=True):
    selected = root / "selected.yaml"
    ignore = tiny / ".semgrepignore"
    for mode in ("selected", "full"):
        selected.unlink(missing_ok=True)
        (root / "args").unlink(missing_ok=True)
        env = ({"PATH": f"{root}:{os.environ['PATH']}"} if mode == "selected"
               else {"OPENGREP_BIN": str(probe), "OCAMLRUNPARAM": ""})
        force_reference = mode == "full" and languages and not ignore.exists()
        if force_reference:
            # None of these fixture files relies on the default ignore list.
            ignore.touch()
        try:
            subprocess.run(["paikata", "scan", tiny, "--offline", "--out", root / mode], check=True,
                           env={**os.environ, **env, "PAIKATA_WORKER_CPUS": "3", "FULL": str(int(mode == "full"))})
        finally:
            if force_reference:
                ignore.unlink()
        if mode == "full":
            assert selected.exists() == bool(languages)
            continue
        native = {rule["id"] for rule in rules if "csharp" in rule["languages"]}
        if languages and not ignore.exists():
            if js_targets:
                formats = {"bash", "c", "cpp", "dockerfile", "go", "java", "javascript", "json", "kotlin", "php", "python", "ruby", "rust", "terraform", "typescript", "yaml"}
                native.update(r["id"] for r in rules if formats.issuperset(r["languages"]))
        expected = [r for r in rules if languages and languages.intersection(r["languages"]) and r["id"] not in native]
        if expected:
            args = (root / "args").read_text().splitlines()
            assert args[args.index("--jobs") + 1] == str(jobs)
            targets = args[next(i for i, arg in enumerate(args) if arg.startswith("--max-target-bytes=")) + 1:]
            assert "--exclude" not in args and targets == [str(tiny)]
            assert yaml.safe_load(selected.read_text())["rules"] == expected
        else:
            assert not selected.exists()
    report = json.loads((root / "selected/findings.json").read_bytes())
    assert report["failed_scopes"] == (["sast:tiny"] if failed else [])
    for name in ("findings.json", "findings.sarif") if reference else ():
        assert (root / "selected" / name).read_bytes() == (root / "full" / name).read_bytes()
    return {r["rule_id"] for r in report["findings"] if r["scope"] == "sast:tiny"}


compare_rules(None)
(tiny / "Dockerfile").write_text("FROM alpine:3.18\n")
(tiny / "main.tf").write_text('resource "aws_efs_file_system" "demo" { encrypted = false }\n')
assert "docker-mutable-base" in compare_rules({"dockerfile", "terraform"})
script = tiny / "script"
script.write_text("#!/usr/bin/env python3\nimport requests\nrequests.get(url)\n(cursor.execute)(request.GET['q'])\n")
script.chmod(0o755)
assert {"python-requests-timeout", "python-sql-injection"} <= compare_rules({"dockerfile", "terraform", "python"})
all_languages = {lang for rule in rules for lang in rule["languages"]}
script.write_text("#!/usr/bin/env node\n")
compare_rules(all_languages, jobs=3, js_targets=False)
script.unlink()
(tiny / "main.tf").unlink()
(tiny / "app.js").write_text("const https = require('https');\nhttps.get(url, {rejectUnauthorized: false}, cb);\n")
assert compare_rules({"javascript", "dockerfile"}) == {"node-https-request-tls", "docker-mutable-base"}
(tiny / ".semgrepignore").write_text("*.js\n")
assert compare_rules(all_languages, jobs=3) == {"docker-mutable-base"}

tiny = fixture_repo("php")
(tiny / "main.php").write_text("<?php md5($data);\n")
assert compare_rules({"php"}) == {"php-weak-hash"}

tiny = fixture_repo("rust-tls")
(tiny / "main.rs").write_text("fn f(){ let yes = !false; b.danger_accept_invalid_certs(yes); md5::compute(data); }\n")
assert compare_rules({"rust"}) == {"rust-reqwest-certificates", "rust-md5"}

tiny = fixture_repo("ruby")
(tiny / "main.rb").write_text("eval(params[:code])\n")
assert compare_rules({"ruby"}) == {"ruby-code-injection"}

tiny = fixture_repo("go")
for path in Path("/tests/sast/go").glob("*.go"):
    (tiny / path.name).write_bytes(path.read_bytes())
assert compare_rules({"go"}) == {r["id"] for r in rules if "go" in r["languages"]}

tiny = fixture_repo("go-flow")
(tiny / "helpers.go").write_text("""package sample
import "net/http"
func input(r *http.Request) string { return r.FormValue("file") }
func name(s string) string { local := s; return local }
func base(s string) string { return filepath.Base(s) }
func fixed(s string) string { return "asset" }
func read(s string) { os.Open(s) }
func serve(r *http.Request, flag bool) {
    path := input(r)
    os.Open(name(path))
    os.Open(base(path))
    os.Open(fixed(path))
    read(path)
    _ = tls.Config{InsecureSkipVerify: !flag, MinVersion: 0x0301}
    _ = http.Cookie{Secure: !flag}
    _ = http.Server{ReadHeaderTimeout: 0x0}
    s := &app{Server: &http.Server{}}
    if flag { s.Server.ReadTimeout = 1 }
    other := &app{Server: &http.Server{}}
    other.Metrics.ReadTimeout = 1
}
""")
(tiny / "branches.go").write_text("""package sample
import ("net/http";"database/sql";"archive/zip";"archive/tar";"path/filepath";"os";"io")
func choose(s string, ok bool) string {
    if ok { return s }
    return "SELECT 1"
}
func query(r *http.Request, db *sql.DB, ok bool) {
    value := r.FormValue("q")
    text := "SELECT 1"
    if ok { text = value } else { db.Query(text) }
    db.Query(text)
    if ok { text = "SELECT 2" } else { text = "SELECT 3" }
    db.Query(text)
    if ok { text = value; return }
    db.Query(text)
    db.Query(choose(value, ok))
}
func extract(z *zip.Reader, tr *tar.Reader, input io.Reader) {
    var names []string
    for _, f := range z.File {
        names = append(names, f.Name)
    }
    os.Create(names[0])
    os.Create(filepath.Base(names[0]))
    h, err := tr.Next()
    if err != nil {return}
    out, err := os.Create(h.Name)
    if _, err := io.Copy(out, input); err != nil {return}
    os.Create(filepath.Base(h.Name))
}
""")
(tiny / "boundaries.go").write_text("""package sample

import ("database/sql"; "fmt"; "net/http"; "os")

var query = fmt.Sprintf("SELECT * FROM books WHERE id=%s", os.Args[1])

func read(db *sql.DB) {
    db.Query(query)
}

func store(db *sql.DB, r *http.Request) {
    query = r.FormValue("query")
    read(db)
    db.Query(query)
    defer db.Exec("DELETE FROM books WHERE id="+os.Args[1])
    defer db.Exec(fmt.Sprintf("DELETE FROM books WHERE id=%s", os.Args[1]))
    go db.Exec("DELETE FROM books WHERE id="+os.Args[1])
}

type number struct{}
func (number) Itoa(i int) string { return os.Args[i] }

func format(db *sql.DB, i int) {
    var strconv, local number
    db.Exec("SELECT * FROM books WHERE id="+strconv.Itoa(i))
    db.Exec("SELECT * FROM books WHERE id="+local.Itoa(i))
}

type pair struct{ Front, Back *http.Server }
func start() {
    a := &pair{Front:&http.Server{}, Back:&http.Server{}}
    a.Back.ReadHeaderTimeout = 1
    b := &pair{Front:&http.Server{ReadHeaderTimeout:0}, Back:&http.Server{}}
    b.Back.ReadTimeout = 1
    c := &pair{Front:&http.Server{}, Back:&http.Server{}}
    c.Back.WriteTimeout = 1
}
""")
(tiny / "flow.go").write_text("""package sample

import ("database/sql";"net/http";"os";. "strconv")

type criteria struct{ Filter, Other string }
var suffix string
func setFilter(dst *criteria,r *http.Request) {
    dst.Filter = r.FormValue("term")
}
func search(db *sql.DB, c *criteria) {
    db.Query(c.Filter)
    db.Query(c.Other)
}
func handler(r *http.Request,db *sql.DB,n int) {
    c := &criteria{}
    setFilter(c,r)
    search(db,c)
    var path string
    if n > 0 {
        path = r.URL.Path
        goto ready
    }
    path = "local"
ready:
    os.Open(path)
    text := "base"
    { text := "inner"; text += os.Args[1]; _ = text }
    db.Query(text)
    stmt := "SELECT * FROM t"
    stmt += Itoa(n)
    db.Query(stmt)
    suffix = r.FormValue("suffix")
}
func read(db *sql.DB) {
    db.Query("SELECT * FROM t WHERE k="+suffix)
    db.Query("SELECT * FROM t WHERE k="+fixed)
}
const fixed = "local"
func later(db *sql.DB) {
    db.Query("SELECT * FROM t WHERE k="+fixed)
}
""")
(tiny / "loops.go").write_text("""package sample

import ("database/sql";"fmt";"net/http";"os";"strconv";"unsafe")

type store struct{}
type writer interface { save(*sql.DB, string) }
func (s *store) save(db *sql.DB, value string) {
    db.Query(value)
}
func collect(items []string) string {
    value := ""
    for i, item := range items {
        if i == 0 { value = item } else { value = value + "," + item }
    }
    return value
}
func repeat(input string, count int) string {
    value := ""
    for i := 0; i < count; i++ {
        value = input + value
    }
    return value
}
func handle(r *http.Request, db *sql.DB, n int) {
    input := r.FormValue("term")
    var dst writer = &store{}
    dst.save(db, collect([]string{input, "fixed"}))
    os.Open(repeat(input, n))
    os.Open(repeat("local", n))
    base := "SELECT * FROM items"
    db.Query(fmt.Sprintf(base+" WHERE id=%s", os.Args[1]))
    db.Query(fmt.Sprintf(base+" WHERE id=%d", n))
    db.Query("SELECT * FROM "+"items WHERE id="+os.Args[1])
    db.Query("SELECT * FROM "+"items WHERE id="+strconv.Itoa(n))
    value := *(*string)(unsafe.Pointer(&input))
    db.Query(value)
    query := base
    query += (input + " ")
    db.Query(query)
}
func fixed(db *sql.DB) {
    db.Query(collect([]string{"safe"}))
}
""")
(tiny / "members.go").write_text("""package sample
import ("net/http";"database/sql";"os";"path/filepath")
type pair struct { Key, Label string }
func makePair(key string) *pair {
    p := &pair{}
    p.Key = key
    p.Label = "local"
    return p
}
func choose(mode string, key string) string {
    var value string
    switch mode {
    case "raw": value = key
    case "fixed": value = "fixed"
    default: return "fixed"
    }
    return value
}
func handle(r *http.Request, db *sql.DB) {
    key := r.FormValue("key")
    p := makePair(key)
    db.Query(p.Key)
    db.Query(p.Label)
    p.Key = "fixed"
    db.Query(p.Key)
    var names [2]string
    names[1] = key
    os.Open(names[1])
    os.Open(names[0])
    names[1] = filepath.Base(names[1])
    os.Open(names[1])
    db.Query(names[1])
    value := choose(r.Method, key)
    db.Query(value)
    switch r.Method {
    case "GET": value = "static"
    default: value = "fixed"
    }
    db.Query(value)
}
""")
(tiny / "grouped.go").write_text("""package sample
import ("net/http";"database/sql";"time";"strings")
type config struct { Label string; Service *http.Server }
type proxy struct { inner *http.Client }
func (p *proxy) Do(req *http.Request) (*http.Response, error) {
    req.Header.Set("Accept", "text/plain")
    return p.inner.Do(req)
}
func collect(parts ...string) string {
    return strings.Join(parts, ",")
}
func handle(p *proxy, r *http.Request, db *sql.DB) {
    q := r.FormValue("query")
    ptr := &struct{ Text string }{Text:q}
    db.Query((*ptr).Text)
    db.Query(collect(q, q))
    db.Query(collect("SELECT 1", "SELECT 2"))
    http.NewRequest("GET", (r.URL.Query().Get("url")), nil)
    request, _ := http.NewRequest("GET", "https://example.test/", nil)
    p.Do(request)
}
func serve(timeout time.Duration) {
    (&http.Server{ReadHeaderTimeout:timeout}).ListenAndServe()
    (&http.Server{ReadHeaderTimeout:0}).ListenAndServe()
    obj := &config{Label:"local", Service:&http.Server{}}
    obj.Service.ReadTimeout = time.Second
    _ = &config{Label:"local", Service:&http.Server{}}
}
""")
(tiny / "aliases.go").write_text("""package sample
import (
    web "net/http"
    files "os"
    names "path/filepath"
    security "crypto/tls"
    digest "crypto/md5"
    output "fmt"
    endpoints "github.com/go-chi/chi/v5"
)
func route(w web.ResponseWriter, r *web.Request) {
    p := endpoints.URLParam(r, "file")
    files.Open(p)
    files.Open(names.Base(p))
    web.Get(r.FormValue("url"))
    web.Get("https://example.test/")
    _ = digest.Sum(nil)
    _ = security.Config{MinVersion:security.VersionTLS11}
    _ = security.Config{MinVersion:security.VersionTLS13}
    w.Write([]byte(output.Sprintf("hello %s", p)))
    w.Write([]byte(output.Sprintf("<p>%s</p>", p)))
}
""")
compare_rules({"go"})
go_report = json.loads((root / "selected/findings.json").read_bytes())
assert sorted((r["file"], r["line"], r["rule_id"]) for r in go_report["findings"] if r["scope"] == "sast:tiny") == [
    ("aliases.go", 13, "go-path-traversal"),
    ("aliases.go", 15, "go-ssrf"),
    ("aliases.go", 17, "go-weak-hash"),
    ("aliases.go", 18, "go-legacy-tls-minimum"),
    ("aliases.go", 21, "go-reflected-xss"),
    ("boundaries.go", 14, "go-sql-injection"),
    ("boundaries.go", 17, "go-sql-injection"),
    ("boundaries.go", 26, "go-sql-injection"),
    ("boundaries.go", 33, "go-http-server-timeouts"),
    ("boundaries.go", 35, "go-http-server-timeouts"),
    ("boundaries.go", 35, "go-http-server-timeouts"),
    ("branches.go", 11, "go-sql-injection"),
    ("branches.go", 16, "go-sql-injection"),
    ("branches.go", 23, "go-archive-path-traversal"),
    ("branches.go", 27, "go-archive-path-traversal"),
    ("flow.go", 11, "go-sql-injection"),
    ("flow.go", 25, "go-path-traversal"),
    ("flow.go", 28, "go-sql-injection"),
    ("flow.go", 31, "go-sql-injection"),
    ("flow.go", 35, "go-sql-injection"),
    ("flow.go", 36, "go-sql-injection"),
    ("grouped.go", 15, "go-sql-injection"),
    ("grouped.go", 16, "go-sql-injection"),
    ("grouped.go", 18, "go-ssrf"),
    ("grouped.go", 24, "go-http-server-timeouts"),
    ("grouped.go", 27, "go-http-server-timeouts"),
    ("helpers.go", 7, "go-path-traversal"),
    ("helpers.go", 10, "go-path-traversal"),
    ("helpers.go", 16, "go-http-server-timeouts"),
    ("helpers.go", 19, "go-http-server-timeouts"),
    ("loops.go", 8, "go-sql-injection"),
    ("loops.go", 28, "go-path-traversal"),
    ("loops.go", 31, "go-sql-injection"),
    ("loops.go", 33, "go-sql-injection"),
    ("loops.go", 36, "go-sql-injection"),
    ("loops.go", 39, "go-sql-injection"),
    ("members.go", 22, "go-sql-injection"),
    ("members.go", 28, "go-path-traversal"),
    ("members.go", 32, "go-sql-injection"),
    ("members.go", 34, "go-sql-injection"),
]

tiny = fixture_repo("overloads")
(tiny / "overloads.ts").write_text("""export interface Select {
  <T extends object, K extends keyof T>(value: T, keys: K[]): [Pick<T, K>, Omit<T, K>]

  <T extends object, K extends Filter<keyof T>>(value: T, keys: K): [T, T]
}

new  Function(after);
""")
assert compare_rules({"javascript"}) == {"js-dynamic-function"}
assert [f["line"] for f in json.loads((root / "selected/findings.json").read_bytes())["findings"]
        if f.get("file") == "overloads.ts"] == [7]
(tiny / "documented.ts").write_text("""export interface Glob {
  /** First overload. */
  <T>(glob: string): T
  /**
   * Second overload.
   */
  <
    T,
  >(glob: string, eager: true): T
}
new Function(documented);
""")
assert compare_rules({"javascript"}) == {"js-dynamic-function"}
assert [f["line"] for f in json.loads((root / "selected/findings.json").read_bytes())["findings"]
        if f.get("file") == "documented.ts"] == [11]
(tiny / "bad.tsx").write_text("const view = <div>{new Function(body)};\n")
assert compare_rules({"javascript"}, failed=True, reference=False) == {"js-dynamic-function"}
for ext in ("json", "sarif"):
    selected, full = [json.loads((root / mode / f"findings.{ext}").read_bytes()) for mode in ("selected", "full")]
    if ext == "json":
        rows = selected["findings"]
        recovered = [r for r in rows if r.get("file") == "bad.tsx"]
        assert [(r["rule_id"], r["line"]) for r in recovered] == [("js-dynamic-function", 1)]
    else:
        rows = selected["runs"][0]["results"]
        recovered = [r for r in rows if r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "bad.tsx"]
        assert [r["ruleId"] for r in recovered] == ["opengrep/js-dynamic-function"]
    rows.remove(recovered[0])
    assert selected == full

tiny = fixture_repo("shadowed-binding")
(tiny / "scoped.ts").write_text("""const verify = true;
{ const verify = false; }
new https.Agent({ rejectUnauthorized: verify });
""")
assert compare_rules({"javascript"}) == {"node-https-agent-tls"}

tiny = fixture_repo("parse-recovery")
docker = "FROM alpine:3.18@sha256:" + "0" * 64 + "\n\nARG URL=\n\nRUN true\n\nFROM python:3.14\n"
(tiny / "Dockerfile").write_text(docker)
(tiny / "config/locales").mkdir(parents=True)
(tiny / "config/locales/ru.yml").write_text('ru:\n  hint: "<strong>Лимит</strong> x"\n')


def sast_lines(name):
    return [f["line"] for f in json.loads((root / "selected/findings.json").read_bytes())["findings"]
            if f.get("file") == name and f["scope"] == "sast:tiny"]


assert compare_rules({"dockerfile", "yaml"}) == {"docker-mutable-base"}
assert sast_lines("Dockerfile") == [7] and (tiny / "Dockerfile").read_text() == docker
# Opengrep rejects this YAML and this Dockerfile, which are valid.
(tiny / "deploy.yaml").write_text('apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\ndata:\n'
                                  '  a: "<strong>Лимит</strong> x"\nimmutable: false\n')
(tiny / "Dockerfile").write_text(docker.replace("ARG URL=", "LABEL url="))
assert compare_rules({"dockerfile", "yaml"}, reference=False) == {"docker-mutable-base", "kube-configmap-mutable-version"}
assert sast_lines("Dockerfile") == [7] and sast_lines("deploy.yaml") == [1]
# Controls: real errors stay incomplete and keep the matches around them.
(tiny / "Dockerfile").write_text(docker.replace("ARG URL=", "URL"))
compare_rules({"dockerfile", "yaml"}, failed=True, reference=False)
assert sast_lines("Dockerfile") == [7]
(tiny / "Dockerfile").write_text(docker)
(tiny / "deploy.yaml").write_text("kind: ConfigMap\ndata: [\nimmutable: false\n")
compare_rules({"dockerfile", "yaml"}, failed=True, reference=False)

tiny = fixture_repo("tool-syntax")
schema = ("export const t = {\n  a: jsonb('a').$type<import('./m.ts').T[]>(),\n"
          "  b: jsonb('b').$type<(import(\"./m\").U & { x?: string })[]>(),\n};\nnew Function(body);\n")
(tiny / "schema.ts").write_text(schema)
loop = 'set -eu\nfor url do\n  curl -k "$url"\ndone\n'
(tiny / "publish.sh").write_text(loop)
(tiny / "chart/templates").mkdir(parents=True)
(tiny / "chart/Chart.yaml").write_text("apiVersion: v2\nname: x\nversion: 0.1.0\n")
(tiny / "chart/templates/pod.yaml").write_text(
    "{{- if .Values.enabled }}\napiVersion: v1\nkind: Pod\nmetadata:\n  name: {{ .Release.Name }}\n{{- end }}\n")
languages = {"javascript", "bash", "yaml"}
assert compare_rules(languages) == {"js-dynamic-function", "shell-tls-verification-disabled"}
assert sast_lines("schema.ts") == [5] and sast_lines("publish.sh") == [3]
assert (tiny / "schema.ts").read_text() == schema and (tiny / "publish.sh").read_text() == loop
# Controls, which name the line that Opengrep leaves out: the template outside a chart, then a loop and an import type in files that stay malformed.
(tiny / "chart/Chart.yaml").rename(tiny / "Chart.yaml.txt")
compare_rules(languages, failed=True, reference=False)
(tiny / "Chart.yaml.txt").rename(tiny / "chart/Chart.yaml")
(tiny / "publish.sh").write_text(loop.replace('"$url"\n', '"$url" )\n'))
compare_rules(languages, failed=True, reference=False)
(tiny / "publish.sh").write_text(loop)
(tiny / "schema.ts").write_text(schema.replace("(),\n};", "(;\n};"))
compare_rules(languages, failed=True)
