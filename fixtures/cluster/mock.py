import json
import os
import ssl
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit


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
        if "tls" in sys.argv and self.headers.get("Authorization") != "Bearer SENTINEL":
            self.send_error(401)
            return
        if "redirect" in sys.argv and resource == "redirected":
            resource = "roles"
        elif "redirect" in sys.argv and resource == "roles":
            self.send_response(307)
            self.send_header("Location", "/redirected")
            self.end_headers()
            return
        if resource in sys.argv[1:]:
            self.send_error(403, "SENTINEL")
            return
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
        if resource in ("rolebindings", "clusterrolebindings") and "bindings" in sys.argv:
            metadata = {"name": "binding"}
            if resource == "rolebindings":
                metadata["namespace"] = "default"
            rows.append({"kind": "RoleBinding" if resource == "rolebindings" else "ClusterRoleBinding",
                         "apiVersion": "rbac.authorization.k8s.io/v1", "metadata": metadata,
                         "subjects": [{"kind": "User", "name": "fixture"}],
                         "roleRef": {"kind": "ClusterRole", "name": "admin",
                                     "apiGroup": "rbac.authorization.k8s.io"}})
            if "system" in sys.argv:
                rows[0]["subjects"] = [{"kind": "Group", "name": f"system:{name}"}
                                       for name in ("unauthenticated", "authenticated", "masters")]
        if resource == "pods" and "mixed" in sys.argv:
            rows.append({"kind": "Pod", "apiVersion": "v1",
                         "metadata": {"name": "wide", "namespace": "other"},
                         "spec": {"containers": [{"name": f"app{i}", "image": "fixture:1"} for i in range(65)]}})
        if resource == "pods" and "components" in sys.argv:
            for name in ("kube-apiserver", "kube-scheduler", "kube-controller-manager", "etcd"):
                rows.append({"kind": "Pod", "apiVersion": "v1",
                             "metadata": {"name": name, "namespace": "kube-system"},
                             "spec": {"containers": [{"name": "app", "image": "fixture:1",
                                                      "command": ["/usr/local/bin/" + name]}]}})
        if resource == "pods" and "workloads" in sys.argv:
            rows.append({"kind": "Pod", "apiVersion": "v1",
                         "metadata": {"name": "legacy", "namespace": "other", "labels": {"app": "helm"}},
                         "spec": {"securityContext": {"runAsUser": 0, "windowsOptions": {"hostProcess": True}},
                                  "containers": [{"name": "one", "image": "example.dkr.ecr.us-east-1.amazonaws.com/x:1"},
                                                 {"name": "two", "image": "other.amazonaws.com/x:1"}],
                                  "ephemeralContainers": [{"name": "extra", "image": "debug:1",
                                                           "securityContext": {"privileged": True}}]}})
        if resource == "ingresses" and "workloads" in sys.argv:
            rows.append({"kind": "Ingress", "apiVersion": "networking.k8s.io/v1",
                         "metadata": {"name": "edge", "namespace": "default", "annotations": {
                             "nginx.ingress.kubernetes.io/auth-url": "https://example.invalid/<SENTINEL>",
                             "nginx.ingress.kubernetes.io/mirror-host": "CN=fixture;SENTINEL"}},
                         "spec": {"ingressClassName": "nginx"}})
        if resource == "configmaps" and "settings" in sys.argv:
            rows.append({"kind": "ConfigMap", "apiVersion": "v1",
                         "metadata": {"name": "settings", "namespace": "default"},
                         "data": {"password": "SENTINEL"}})
            rows.append({"kind": "ConfigMap", "apiVersion": "v1",
                         "metadata": {"name": "references", "namespace": "default"},
                         "data": {"app.conf": "password=${REF}\ntoken={{ reference }}"}})
        if resource == "roles" and "writer" in sys.argv:
            role = json.loads(Path("role.json").read_text())
            role["metadata"]["name"] = "writer"
            role["rules"] = [{"apiGroups": [""], "resources": ["pods"], "verbs": ["create"]}]
            rows.append(role)
        if "controls" in sys.argv:
            metadata = {"name": "controls", "namespace": "default"}
            if resource == "nodes":
                rows.append({"apiVersion": "v1", "kind": "Node", "metadata": {"name": "worker"},
                             "status": {"conditions": [{"type": "Ready", "status": "True"}]}})
            if resource == "limitranges":
                rows.append({"apiVersion": "v1", "kind": "LimitRange", "metadata": metadata,
                             "spec": {"limits": [{"type": "Container", "max": {"cpu": "4"}}]}})
            if resource == "resourcequotas":
                rows.append({"apiVersion": "v1", "kind": "ResourceQuota", "metadata": metadata,
                             "spec": {"hard": {"pods": "10"}}})
            if resource == "networkpolicies":
                rows.append({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
                             "metadata": metadata, "spec": {"podSelector": {}}})
            if resource == "pods":
                rows[0]["spec"]["securityContext"] = {"sysctls": [
                    {"name": "net.ipv4.tcp_rmem", "value": "4096 131072 6291456"}]}
        if resource == "roles" and "invalid" in sys.argv:
            rows.append({**rows[0], "metadata": {"name": "invalid", "namespace": "default"},
                         "rules": [{"resources": ["pods"], "verbs": "create"}]})
        if resource == "pods" and "owned" in sys.argv:
            rows[0]["metadata"]["ownerReferences"] = [{"kind": "ReplicaSet", "name": "parent"}]
        data = {"apiVersion": "v1", "kind": "List", "items": rows}
        if resource == "roles" and "malformed" in sys.argv:
            rows.insert(0, {"kind": "Pod"})
        if resource == "pods" and ("paged" in sys.argv or "cycle" in sys.argv):
            token = "opaque+/?&="
            query = parse_qs(urlsplit(self.path).query)
            if "continue" not in query:
                data = {"apiVersion": "v1", "kind": "PodList", "items": [], "metadata": {"continue": token}}
            elif query["continue"] == [token]:
                data["kind"] = "PodList"
                del rows[0]["kind"], rows[0]["apiVersion"]
                if "cycle" in sys.argv:
                    data["metadata"] = {"continue": token}
            else:
                self.send_error(400)
                return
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
            if "future" in sys.argv:
                data.update(major="2", gitVersion="v2.0.0")
            if "gke" in sys.argv:
                data.update(minor="32", gitVersion="v1.32.0-gke.12345")
        body = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


server = HTTPServer(("127.0.0.1", 8080), Handler)
if "TLS_DIR" in os.environ:
    root = Path(os.environ["TLS_DIR"])
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(root / "cert.pem", root / "key.pem")
    if "mtls" in sys.argv:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(root / "cert.pem")
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
server.serve_forever()
