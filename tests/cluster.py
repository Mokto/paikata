"""Exercise the two Kubernetes commands with a loopback API and a local image SBOM."""

import json
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def scan(name, *args):
    out = root / name
    start = time.monotonic()
    subprocess.run(["paikata", *args, "--offline", "--out", out], check=True)
    report = json.loads((out / "findings.json").read_text())
    print(f"{name}: {len(report['findings'])} findings in {time.monotonic() - start:.2f}s")
    return report


scratch = tempfile.TemporaryDirectory()
root = Path(scratch.name)
server = subprocess.Popen([sys.executable, "mock.py"], cwd="/fixtures/cluster", stderr=subprocess.DEVNULL)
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
    cluster = scan("cluster", "cluster", "--kubeconfig", "/fixtures/cluster/config", "--target", "demo")
finally:
    server.terminate()
    server.wait(timeout=5)

assert not cluster["failed_scopes"]
rows = cluster["findings"]
assert len({r["fingerprint"] for r in rows}) == len(rows)
for scope, kinds in {
    "k8s:demo": {"Pod", "DaemonSet", "Deployment", "StatefulSet", "ReplicaSet", "Job", "CronJob"},
    "rbac:demo": {"Role", "ClusterRole"},
}.items():
    assert {r["title"].split("/")[1] for r in rows if r["scope"] == scope} == kinds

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
