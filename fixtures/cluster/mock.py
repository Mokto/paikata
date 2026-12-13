import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlsplit


groups = {
    "v1": "Namespace Pod Service ResourceQuota LimitRange ConfigMap Secret ServiceAccount Node PersistentVolume PersistentVolumeClaim ReplicationController",
    "rbac.authorization.k8s.io/v1": "Role RoleBinding ClusterRole ClusterRoleBinding",
    "apps/v1": "Deployment StatefulSet DaemonSet ReplicaSet",
    "batch/v1": "Job CronJob",
    "networking.k8s.io/v1": "Ingress NetworkPolicy",
    "policy/v1": "PodDisruptionBudget",
    "apiextensions.k8s.io/v1": "CustomResourceDefinition",
    "admissionregistration.k8s.io/v1": "ValidatingWebhookConfiguration MutatingWebhookConfiguration",
}


workloads = {kind.lower() + "s": (version, kind)
             for version in ("apps/v1", "batch/v1") for kind in groups[version].split()}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = urlsplit(self.path).path
        resource = path.split("/")[-1]
        rows = []
        if resource == "namespaces":
            rows = [{"kind": "Namespace", "metadata": {"name": "default"}}]
        if resource in ("roles", "pods"):
            rows = [json.loads(Path(resource[:-1] + ".json").read_text())]
        if resource == "clusterroles":
            role = json.loads(Path("role.json").read_text())
            role["kind"] = "ClusterRole"
            del role["metadata"]["namespace"]
            rows = [role]
        if resource in workloads:
            version, kind = workloads[resource]
            pod = json.loads(Path("pod.json").read_text())
            spec = {"template": {"spec": pod["spec"]}}
            if kind == "CronJob":
                spec = {"schedule": "0 0 * * *", "jobTemplate": {"spec": spec}}
            rows = [{"kind": kind, "apiVersion": version, "metadata": pod["metadata"], "spec": spec}]
        data = {"apiVersion": "v1", "kind": "List", "items": rows}
        if path == "/api":
            data = {"kind": "APIVersions", "versions": ["v1"]}
        if path == "/apis":
            data = {"kind": "APIGroupList", "groups": []}
            for gv in groups:
                if "/" in gv:
                    version = {"groupVersion": gv, "version": "v1"}
                    data["groups"].append({"name": gv.split("/")[0], "versions": [version], "preferredVersion": version})
        gv = path.removeprefix("/api/").removeprefix("/apis/")
        if gv in groups:
            data = {"kind": "APIResourceList", "groupVersion": gv, "resources": []}
            for kind in groups[gv].split():
                plural = {"Ingress": "ingresses", "NetworkPolicy": "networkpolicies"}.get(kind, kind.lower() + "s")
                data["resources"].append({"name": plural, "kind": kind, "namespaced": kind in ("Role", "Pod") or plural in workloads, "verbs": ["get", "list"]})
        if resource == "version":
            data = {"major": "1", "minor": "34", "gitVersion": "v1.34.0"}
        body = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


HTTPServer(("127.0.0.1", 8080), Handler).serve_forever()
