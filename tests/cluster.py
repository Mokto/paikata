"""Exercise the two Kubernetes commands with a loopback API and a local image SBOM."""

import base64
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path


def scan(name, *args, env=None):
    out = root / name
    start = time.monotonic()
    result = subprocess.run([shutil.which("paikata"), *args, "--offline", "--out", out],
                            check=True, capture_output=True, env=env)
    for data in (result.stdout, result.stderr, (out / "findings.json").read_bytes(),
                 (out / "findings.sarif").read_bytes()):
        assert b"SENTINEL" not in data
    report = json.loads((out / "findings.json").read_text())
    print(f"{name}: {len(report['findings'])} findings in {time.monotonic() - start:.2f}s")
    return report


scratch = tempfile.TemporaryDirectory()
root = Path(scratch.name)


def scan_cluster(*options, compare=False, config="/fixtures/cluster/config"):
    name = "-".join(("cluster", *options))
    server_env = os.environ.copy()
    if "tls" in options or "mtls" in options:
        server_env["TLS_DIR"] = str(root)
    server = subprocess.Popen([sys.executable, "mock.py", *options], cwd="/fixtures/cluster",
                              stderr=subprocess.DEVNULL, env=server_env)
    try:
        for _ in range(50):
            assert server.poll() is None
            try:
                with socket.create_connection(("127.0.0.1", 8080), timeout=0.1):
                    break
            except ConnectionRefusedError:
                time.sleep(0.1)
        else:
            sys.exit("mock Kubernetes API did not start")
        args = ["cluster", "--kubeconfig", config, "--target", "demo"]
        native = {"PATH": "/no-scanners", "TRIVY_CACHE_DIR": str(root)}
        if "mixed" in options and "unavailable" not in options:
            native["PAIKATA_TRIVY_BIN"] = shutil.which("paikata-trivy")
        report = scan(name, *args, env=native)
        if compare:
            scan("reference", *args, env=dict(os.environ, TRIVY_BIN=shutil.which("trivy")))
            for ext in ("json", "sarif"):
                path = f"findings.{ext}"
                assert (root / name / path).read_bytes() == (root / "reference" / path).read_bytes(), (name, ext)
        return report
    finally:
        server.terminate()
        server.wait(timeout=5)


cluster = scan_cluster(compare=True)
assert not cluster["failed_scopes"]
rows = cluster["findings"]
assert len({r["fingerprint"] for r in rows}) == len(rows)
for scope, kinds in {
    "k8s:demo": {"Pod", "DaemonSet", "Deployment", "StatefulSet", "ReplicaSet", "Job", "CronJob"},
    "rbac:demo": {"Role", "ClusterRole"},
}.items():
    assert {r["title"].split("/")[1] for r in rows if r["scope"] == scope} == kinds

for resource, kind, scope in [("roles", "Role", "rbac"), ("deployments", "Deployment", "k8s")]:
    partial = scan_cluster(resource, compare=True)
    assert partial["failed_scopes"] == [f"{scope}:demo"], partial["failed_scopes"]
    expected = [r for r in rows if r["title"].split("/")[1] != kind]
    assert sorted(partial["findings"], key=lambda r: r["fingerprint"]) == sorted(
        expected, key=lambda r: r["fingerprint"])

bindings = scan_cluster("bindings", compare=True)
assert not bindings["failed_scopes"]
assert {r["title"].split("/")[1] for r in bindings["findings"] if r["rule_id"] == "KSV-0111"} == {
    "RoleBinding", "ClusterRoleBinding"}
writer = scan_cluster("writer", compare=True)
assert not writer["failed_scopes"] and len(writer["findings"]) == len(rows) + 1
assert any(r["rule_id"] == "KSV-0048" for r in writer["findings"])
for options, expected in [((), {"KSV-0039", "KSV-0040", "KSV-0122", "KSV-0123"}),
                          (("gke",), {"KSV-0039", "KSV-0040", "KSV-0122", "KSV-0123",
                                     "KSV-0026", "KSV-01011"})]:
    controls = scan_cluster("bindings", "controls", "system", *options, compare=True)
    assert not controls["failed_scopes"]
    added = [r for r in controls["findings"] if r not in bindings["findings"]]
    assert len(added) == len(expected) and {r["rule_id"] for r in added} == expected
assert scan_cluster("paged") == cluster
assert scan_cluster("owned", compare=True)["findings"] == [r for r in rows if "/Pod/" not in r["title"]]
for option, scope in [("cycle", "k8s"), ("malformed", "rbac"), ("invalid", "rbac")]:
    partial = scan_cluster(option)
    assert partial["failed_scopes"] == [f"{scope}:demo"] and partial["findings"] == rows
for option in ("version", "future"):
    unknown = scan_cluster(option)
    assert set(unknown["failed_scopes"]) == {"k8s:demo", "rbac:demo"} and unknown["findings"] == rows
assert scan_cluster("redirect")["failed_scopes"] == ["rbac:demo"]
settings = scan_cluster("settings", compare=True)
assert not settings["failed_scopes"]
assert [(r["rule_id"], r["title"].split(":")[0]) for r in settings["findings"] if r not in rows] == [
    ("KSV-01010", "default/ConfigMap/settings"), ("KSV-0109", "default/ConfigMap/settings")]
workloads = scan_cluster("workloads", compare=True)
assert not workloads["failed_scopes"]
extra = Counter(r["rule_id"] for r in workloads["findings"] if r not in rows)
assert extra["KCV-0093"] == 2 and extra["KSV-0102"] == 3 and extra["KSV-0125"] == 1
assert extra["KSV-0103"] == extra["KSV-0105"] == 2 and not extra["KSV-0017"]

components = scan_cluster("components", compare=True)
assert not components["failed_scopes"]
assert Counter(r["title"].split("/")[2].split(":")[0] for r in components["findings"]
               if r["rule_id"].startswith("KCV-")) == {
    "kube-apiserver": 19, "kube-scheduler": 2, "kube-controller-manager": 7, "etcd": 4}

mixed = scan_cluster("mixed", compare=True)
assert not mixed["failed_scopes"] and len(mixed["findings"]) > len(rows)
missing = scan_cluster("mixed", "unavailable")
assert missing["failed_scopes"] == ["k8s:demo"] and missing["findings"] == rows


def certificate():
    cert, key = root / "cert.pem", root / "key.pem"
    subprocess.run([shutil.which("openssl") or "/test-python/bin/openssl", "req", "-x509",
                    "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-nodes", "-days", "1", "-subj", "/CN=fixture", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-addext", "basicConstraints=critical,CA:FALSE", "-keyout", key, "-out", cert],
                   check=True, capture_output=True)
    return base64.b64encode(cert.read_bytes()).decode(), base64.b64encode(key.read_bytes()).decode()


ca, key = certificate()
config = root / "tls.json"
for mode, user in [("mtls", {"client-certificate-data": ca, "client-key-data": key}),
                   ("tls", {"token": "SENTINEL"})]:
    config.write_text(json.dumps({
        "kind": "Config", "apiVersion": "v1", "current-context": "fixture",
        "contexts": [{"name": "inactive", "context": {"cluster": "fixture", "user": "inactive"}},
                     {"name": "fixture", "context": {"cluster": "fixture", "user": "fixture",
                                                     "namespace": "other"}}],
        "clusters": [{"name": "fixture", "cluster": {"server": "https://127.0.0.1:8080",
                                                     "certificate-authority-data": ca}}],
        "users": [{"name": "inactive", "user": {"token": "SENTINEL-UNUSED"}},
                  {"name": "fixture", "user": user}],
    }))
    assert scan_cluster(mode, config=config) == cluster

certificate()
untrusted = scan_cluster("tls", config=config)
assert not untrusted["findings"] and set(untrusted["failed_scopes"]) == {"k8s:demo", "rbac:demo"}

bom = Path("/fixtures/json/image.cdx.json")
properties = json.loads(bom.read_text())["metadata"]["component"]["properties"]
digest = next(p["value"] for p in properties if p["name"] == "aquasecurity:trivy:ImageID")
pod = json.loads(Path("/fixtures/cluster/pod.json").read_text())
pod["status"] = {"containerStatuses": [{"name": "fixture", "imageID": f"containerd://{digest}"}]}
pods = root / "pods.json"
pods.write_text(json.dumps({"kind": "PodList", "items": [pod]}))
deployed = scan("deployed", "deployed", pods, "--sbom", bom, "--target", "demo")
key = f"demo/{digest}"
direct = scan("direct", "sbom", bom, "--target", key)
assert deployed.pop("deployments") == {key: ["default/fixture/fixture"]}
assert deployed == direct
assert deployed["failed_scopes"] == [f"eol:{key}"]
assert [d["code"] for d in deployed["diagnostics"]] == ["offline_lookup_disabled"]
assert any(f["scope"] == f"image:{key}" for f in deployed["findings"])
