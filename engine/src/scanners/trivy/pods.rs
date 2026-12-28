use super::{Hit, Value, list, required};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::collections::BTreeSet;

pub(super) fn checks(
    docs: &[Value],
    rules: &Value,
    source: bool,
    version: Option<&semver::Version>,
) -> Result<Vec<Hit>> {
    let mut hits = Vec::new();
    let mut unlocated = BTreeSet::new();
    let mut maps = BTreeSet::new();
    for doc in docs {
        // Trivy's checks match a List itself, which has no spec, not its items.
        if doc["kind"] == "List" && doc["apiVersion"] == "v1" {
            continue;
        }
        if doc["kind"] == "ConfigMap" && doc["apiVersion"] == "v1" {
            let meta = &doc["metadata"];
            let name = required(meta, "name")?;
            let namespace = namespace(meta, source)?;
            for (id, keys) in super::configmap::checks(doc, source)? {
                if !keys.is_empty() && maps.insert((namespace, name, id, keys)) {
                    hits.push(("KSV", id, None));
                }
            }
        } else {
            evaluate(doc, rules, &mut hits, &mut unlocated, source, version)?;
        }
        ensure!(hits.len() + unlocated.len() <= 250_000);
    }
    hits.extend(unlocated.into_iter().map(|(id, ..)| ("KSV", id, None)));
    Ok(hits)
}

fn line(v: &Value) -> Option<u64> {
    let meta = &v["__defsec_metadata"];
    meta.as_u64().or_else(|| meta["startline"].as_u64())
}

/// An empty YAML namespace reaches the checks as null, which isn't the default one.
fn namespace(meta: &Value, source: bool) -> Result<&str> {
    Ok(match meta.get("namespace") {
        None => "default",
        Some(Value::Null) if source => "\0",
        Some(name) => name.as_str().context("namespace")?,
    })
}

/// Whether a check names this kind, in any case. Trivy also matches its selectors that way.
fn ruled(kind: &str) -> bool {
    matches!(
        kind.to_ascii_lowercase().as_str(),
        "" | "clusterrole"
            | "clusterrolebinding"
            | "configmap"
            | "cronjob"
            | "daemonset"
            | "deployment"
            | "deploymentconfig"
            | "ingress"
            | "job"
            | "k8sallowedrepos"
            | "limitrange"
            | "networkpolicy"
            | "nodeinfo"
            | "pod"
            | "replicaset"
            | "replicationcontroller"
            | "resourcequota"
            | "role"
            | "rolebinding"
            | "service"
            | "statefulset"
    ) || !kind.is_ascii()
}

/// Whether Trivy can report nothing about a manifest except its use of `kube-system`, whatever
/// its fields hold. The other checks that don't name a kind read `spec.containers`,
/// `spec.initContainers` or the service account token.
pub(super) fn unread(doc: &Value) -> bool {
    let Some(map) = doc.as_object() else {
        return false;
    };
    let (meta, spec) = (&doc["metadata"], &doc["spec"]);
    !ruled(doc["kind"].as_str().unwrap_or_default())
        && head(map)
        && meta.is_object()
        && (meta["namespace"].is_null() || meta["namespace"].is_string())
        && ![
            "containers",
            "initContainers",
            "automountServiceAccountToken",
        ]
        .iter()
        .any(|key| present(spec, key))
        && (spec.is_object() || !present(doc, "spec") || meta["namespace"] != "kube-system")
        && map.iter().all(|(key, value)| {
            // These keys could make it an admission review, or a CloudFormation, ARM or
            // Terraform file. Trivy also compares strings under cloud providers' names to kinds.
            key.is_ascii()
                && !["$schema", "resources", "review", "terraform_version"]
                    .iter()
                    .any(|other| key.eq_ignore_ascii_case(other))
                && (key == "kind" || !value.as_str().is_some_and(ruled))
        })
}

/// Whether Helm can read the fields it decodes from every manifest. It skips a chart otherwise,
/// and matches their names in any case.
fn head(doc: &serde_json::Map<String, Value>) -> bool {
    let exact = |map: &serde_json::Map<String, Value>, names: &[&str]| {
        map.keys().all(|key| {
            key.is_ascii()
                && names
                    .iter()
                    .all(|name| key == name || !key.eq_ignore_ascii_case(name))
        })
    };
    exact(doc, &["apiVersion", "kind", "metadata"])
        && doc.get("kind").is_some_and(Value::is_string)
        && doc
            .get("metadata")
            .and_then(Value::as_object)
            .is_some_and(|meta| {
                exact(meta, &["name", "annotations"])
                    && meta
                        .get("name")
                        .is_none_or(|v| v.is_null() || v.is_string())
                    && meta.get("annotations").is_none_or(|v| {
                        v.is_null()
                            || v.as_object()
                                .is_some_and(|map| map.values().all(Value::is_string))
                    })
            })
}

fn single_line(doc: &Value) -> bool {
    line(doc).is_some_and(|n| doc["__defsec_metadata"]["endline"] == n)
}

fn present(v: &Value, key: &str) -> bool {
    v.get(key).is_some()
}

fn empty(v: &Value) -> bool {
    v.as_object()
        .is_none_or(|m| m.keys().all(|k| k == "__defsec_metadata"))
}

const INHERITED: [&str; 6] = [
    "runAsGroup",
    "runAsNonRoot",
    "runAsUser",
    "seLinuxOptions",
    "seccompProfile",
    "windowsOptions",
];

fn role(
    doc: &Value,
    cluster: bool,
    source: bool,
    mut check: impl FnMut(u16, &Value, bool),
) -> Result<()> {
    let rules = list(doc, "rules")?;
    ensure!(rules.len() <= 8192);
    let compact = source && single_line(doc);
    let mut locations = BTreeSet::new();
    let (mut binds_role, mut binds_cluster, mut reads_pods) = (false, false, false);
    // Trivy 0.77 pairs a grant only with later rules. A reverse pass avoids quadratic joins.
    for rule in rules.iter().rev() {
        if source {
            ensure!(compact || line(rule).is_some_and(|n| locations.insert(n)));
        } else {
            k8s_openapi::api::rbac::v1::PolicyRule::deserialize(rule)?;
        }
        let verbs = list(rule, "verbs")?;
        let resources = list(rule, "resources")?;
        let groups = list(rule, "apiGroups")?;
        let names = list(rule, "resourceNames")?;
        ensure!(!verbs.is_empty());
        ensure!(resources.is_empty() || !groups.is_empty());
        if resources.is_empty() {
            ensure!(!list(rule, "nonResourceURLs")?.is_empty());
            continue;
        }
        let grants = |verb: &str| verbs.iter().any(|v| v == verb);
        let covers = |name: &str| resources.iter().any(|r| r == name);
        let group = |name: &str| groups.iter().any(|g| g == name);
        let rbac = group("rbac.authorization.k8s.io");
        let all = group("*");
        let workload = resources.iter().any(|r| {
            matches!(
                r.as_str(),
                Some(
                    "pods"
                        | "jobs"
                        | "cronjobs"
                        | "deployments"
                        | "daemonsets"
                        | "replicasets"
                        | "statefulsets"
                        | "replicationcontrollers"
                )
            )
        });
        let deletes = grants("delete") || grants("deletecollection") || grants("*");
        let manages = deletes || grants("create") || grants("update") || grants("impersonate");
        let writes = manages || grants("patch");
        let reads = grants("get") || grants("list");
        let local_role = covers("roles") || covers("rolebindings");
        let secrets = covers("secrets");

        check(
            if cluster { 41 } else { 113 },
            rule,
            secrets && (writes || reads || grants("watch")),
        );
        check(42, rule, deletes && covers("pods/log"));
        check(43, rule, all && grants("impersonate") && covers("groups"));
        check(44, rule, all && grants("*") && covers("*"));
        check(
            45,
            rule,
            grants("*")
                && (workload
                    || local_role
                    || secrets
                    || covers("clusterroles")
                    || covers("clusterrolebindings")
                    || covers("users")
                    || covers("groups")),
        );
        check(
            if cluster { 46 } else { 112 },
            rule,
            covers("*") && (manages || reads),
        );
        check(
            47,
            rule,
            covers("nodes/proxy") && (grants("get") || grants("create")),
        );
        check(48, rule, writes && workload);
        check(49, rule, writes && covers("configmaps"));
        check(
            50,
            rule,
            (all || rbac)
                && local_role
                && (grants("*") || grants("escalate") || grants("bind") || grants("impersonate")),
        );
        check(
            51,
            rule,
            binds_role && rbac && grants("create") && covers("rolebindings"),
        );
        check(
            52,
            rule,
            binds_cluster && rbac && grants("create") && covers("clusterrolebindings"),
        );
        check(53, rule, writes && covers("pods/exec"));
        check(
            54,
            rule,
            reads_pods && all && grants("create") && covers("pods/attach"),
        );
        check(
            55,
            rule,
            all && grants("get") && grants("patch") && covers("rolebindings"),
        );
        check(
            56,
            rule,
            writes
                && resources.iter().any(|r| {
                    matches!(
                        r.as_str(),
                        Some(
                            "endpoints"
                                | "endpointslices"
                                | "ingresses"
                                | "networkpolicies"
                                | "services"
                        )
                    )
                }),
        );
        check(
            114,
            rule,
            writes
                && (all || group("admissionregistration.k8s.io"))
                && (covers("validatingwebhookconfigurations")
                    || covers("mutatingwebhookconfigurations")),
        );
        check(
            115,
            rule,
            writes && covers("configmaps") && names.iter().any(|n| n == "aws-auth"),
        );

        if grants("bind") && names.iter().any(|n| n == "*") {
            binds_role |= rbac && (covers("roles") || covers("clusterroles"));
            binds_cluster |= covers("clusterroles");
        }
        reads_pods |= all && grants("get") && covers("pods");
    }
    Ok(())
}

pub(super) fn source_context(doc: &Value, private: &mut BTreeSet<u64>) -> Option<bool> {
    let spec = match doc["kind"].as_str()? {
        "Pod" => &doc["spec"],
        "CronJob" => &doc["spec"]["jobTemplate"]["spec"]["template"]["spec"],
        "ReplicationController"
        | "Deployment"
        | "StatefulSet"
        | "DaemonSet"
        | "ReplicaSet"
        | "Job" => &doc["spec"]["template"]["spec"],
        _ => return Some(false),
    };
    // The pinned manifest reviewer recognizes beta CronJobs; the non-root helper does not.
    let api = doc["apiVersion"].as_str()?;
    if !matches!(api, "v1" | "apps/v1" | "batch/v1" | "batch/v1beta1") {
        return Some(false);
    }
    if spec["hostUsers"] == false {
        for key in ["containers", "initContainers"] {
            for c in list(spec, key).ok()? {
                private.insert(line(c)?);
            }
        }
    }
    Some(api != "batch/v1beta1" && crate::psa::nonroot(spec))
}

fn tiller(meta: &Value) -> bool {
    meta["name"].as_str().is_some_and(|s| s.contains("tiller"))
        || meta["labels"]["app"] == "helm"
        || meta["labels"]["name"] == "tiller"
}

fn evaluate<'a>(
    doc: &'a Value,
    rules: &Value,
    hits: &mut Vec<Hit>,
    unlocated: &mut BTreeSet<(u16, &'a str, &'a str, &'a str, &'a str)>,
    source: bool,
    version: Option<&semver::Version>,
) -> Result<()> {
    let meta = &doc["metadata"];
    let outer = &doc["spec"];
    let namespace = namespace(meta, source)?;
    let kind = required(doc, "kind")?;
    let unread = source && !ruled(kind);
    if unread && namespace != "kube-system" {
        return Ok(());
    }
    let resource = required(meta, "name")?;
    // Trivy collapses identical messages without a source range within each file.
    let mut unlocated = |id, container: &'a str, failed| {
        if failed && id == 105 {
            // Inherited UID with no container context has one fixed, unlocated message per file.
            unlocated.insert((id, "", "", "", ""));
        } else if failed {
            unlocated.insert((id, kind, namespace, resource, container));
        }
    };
    let compact = source && single_line(doc);
    let mut reported = BTreeSet::new();
    let mut check = |id, cause: &Value, failed: bool| {
        if !failed {
            return;
        }
        // On one line Trivy merges fixed messages, not messages naming a container.
        // 106 and 118 each have separate container and nested/Pod messages.
        if compact
            && (matches!(kind, "Role" | "ClusterRole")
                || matches!(id, 27 | 30 | 103 | 105 | 106 | 118))
        {
            let container = matches!(id, 106 | 118) && present(cause, "name");
            if !reported.insert((id, container)) {
                return;
            }
        }
        hits.push(("KSV", id, line(cause)))
    };
    let labels = &meta["labels"];
    let core = labels["tier"] == "control-plane"
        && outer["priorityClassName"] == "system-node-critical"
        && matches!(
            labels["component"].as_str(),
            Some("kube-apiserver" | "etcd" | "kube-controller-manager" | "kube-scheduler")
        );
    check(
        37,
        outer,
        namespace == "kube-system" && outer.is_object() && !core,
    );
    if unread {
        return Ok(());
    }
    let pod = match (required(doc, "apiVersion")?, kind) {
        // These strictly decoded kinds have no further applicable checks in Trivy 0.77.
        (
            "v1",
            "Endpoints"
            | "Namespace"
            | "PersistentVolume"
            | "PersistentVolumeClaim"
            | "Secret"
            | "ServiceAccount",
        )
        | ("storage.k8s.io/v1" | "storage.k8s.io/v1beta1", "StorageClass")
        | ("storage.k8s.io/v1", "CSIDriver")
        | (
            "autoscaling/v1" | "autoscaling/v2" | "autoscaling/v2beta2",
            "HorizontalPodAutoscaler",
        )
        | ("networking.k8s.io/v1" | "networking.k8s.io/v1beta1", "IngressClass")
        | (
            "admissionregistration.k8s.io/v1" | "admissionregistration.k8s.io/v1beta1",
            "ValidatingWebhookConfiguration" | "MutatingWebhookConfiguration",
        )
        | ("policy/v1" | "policy/v1beta1", "PodDisruptionBudget") => return Ok(()),
        (
            "networking.k8s.io/v1" | "networking.k8s.io/v1beta1" | "extensions/v1beta1" | "v1",
            "Ingress",
        ) => {
            return super::kcv::ingress(doc, |id| hits.push(("KCV", id, line(meta))));
        }
        ("admissionregistration.k8s.io/v1alpha1", "InitializerConfiguration")
            if !list(doc, "initializers")?.is_empty() =>
        {
            return Ok(());
        }
        ("monitoring.coreos.com/v1", "ServiceMonitor" | "PrometheusRule")
        | ("apiregistration.k8s.io/v1", "APIService")
        | ("policy/v1beta1", "PodSecurityPolicy") => {
            ensure!(outer.is_object());
            return Ok(());
        }
        ("v1", "Node") if !source => return Ok(()),
        ("v1", "ResourceQuota") => {
            ensure!(outer.is_object());
            let hard = outer.get("hard").unwrap_or(outer);
            ensure!(hard.is_object());
            check(
                40,
                hard,
                ![
                    "requests.cpu",
                    "requests.memory",
                    "limits.cpu",
                    "limits.memory",
                ]
                .iter()
                .all(|key| present(&outer["hard"], key)),
            );
            return Ok(());
        }
        ("v1", "LimitRange") => {
            ensure!(outer.is_object());
            let complete = list(outer, "limits")?.iter().any(|entry| {
                ["type", "min", "max", "default", "defaultRequest"]
                    .iter()
                    .all(|key| present(entry, key))
            });
            check(39, outer, !complete);
            return Ok(());
        }
        ("networking.k8s.io/v1", "NetworkPolicy") if outer["podSelector"].is_object() => {
            return Ok(());
        }
        ("rbac.authorization.k8s.io/v1", "RoleBinding" | "ClusterRoleBinding") => {
            if !source {
                k8s_openapi::api::rbac::v1::RoleRef::deserialize(&doc["roleRef"])?;
            }
            let mut anonymous = false;
            let mut masters = false;
            let mut authenticated = false;
            for subject in list(doc, "subjects")? {
                if !source {
                    k8s_openapi::api::rbac::v1::Subject::deserialize(subject)?;
                }
                match required(subject, "name")? {
                    "system:anonymous" | "system:unauthenticated" => anonymous = true,
                    "system:masters" => masters = true,
                    "system:authenticated" => authenticated = true,
                    _ => {}
                }
            }
            // The pinned subject checks match RoleBinding but not the canonical ClusterRoleBinding spelling.
            if kind == "RoleBinding" {
                check(
                    1011,
                    meta,
                    authenticated && version.is_some_and(|v| v.to_string().contains("-gke")),
                );
                check(122, meta, anonymous);
                check(123, meta, masters);
            }
            check(
                111,
                meta,
                matches!(
                    required(&doc["roleRef"], "name")?,
                    "cluster-admin" | "admin" | "edit"
                ),
            );
            return Ok(());
        }
        ("rbac.authorization.k8s.io/v1", "Role" | "ClusterRole") => {
            return role(doc, kind == "ClusterRole", source, check);
        }
        ("v1", "Service") => {
            ensure!(!source || line(outer).is_some());
            unlocated(
                108,
                "",
                present(outer, "externalName") || !list(outer, "externalIPs")?.is_empty(),
            );
            return Ok(());
        }
        ("v1", "Pod") => doc,
        ("v1", "ReplicationController")
        | ("apps/v1" | "apps/v1beta2", "Deployment" | "DaemonSet" | "ReplicaSet" | "StatefulSet")
        | ("apps/v1beta1", "Deployment" | "StatefulSet")
        | ("extensions/v1beta1", "DaemonSet" | "Deployment" | "ReplicaSet")
        | ("batch/v1", "Job") => &outer["template"],
        ("batch/v1" | "batch/v1beta1", "CronJob") => &outer["jobTemplate"]["spec"]["template"],
        _ => anyhow::bail!("unsupported manifest"),
    };
    ensure!(!source || line(outer).is_some());
    let tiller_workload = tiller(meta);
    check(
        102,
        pod,
        tiller(&pod["metadata"]) && pod["metadata"]["name"].is_string(),
    );
    let annotations = &pod["metadata"]["annotations"];
    let spec = &pod["spec"];
    if !source {
        k8s_openapi::api::core::v1::PodSpec::deserialize(spec)?;
    }
    let security = &spec["securityContext"];
    let containers = list(spec, "containers")?;
    let init = list(spec, "initContainers")?;
    // Trivy 0.77 checks regular and init containers only. PSA also checks ephemeral containers.
    ensure!(!containers.is_empty() && containers.len() + init.len() <= 64);
    let mut inherited_host_process = false;
    let mut names = BTreeSet::new();
    let mut locations = BTreeSet::new();
    let mut host_ports = 0;
    let mut modules = Vec::new();
    let mut privileged_port = false;
    let mut token_mount = false;
    let mut selinux_types = BTreeSet::new();
    let mut selinux_identity = false;
    let mut selinux = |options: &Value| {
        if let Some(t) = options["type"].as_str()
            && !matches!(t, "container_t" | "container_init_t" | "container_kvm_t")
        {
            selinux_types.insert(t.to_owned());
        }
        selinux_identity |= present(options, "role") || present(options, "user");
    };
    selinux(&security["seLinuxOptions"]);
    ensure!(annotations.as_object().is_none_or(|a| {
        a.iter()
            .all(|(k, v)| k == "__defsec_metadata" || v.is_string())
    }));
    let legacy = annotations.get("seccomp.security.alpha.kubernetes.io/pod");
    check(
        30,
        annotations,
        legacy.is_some_and(|v| v != "runtime/default"),
    );
    let inherited = INHERITED.iter().any(|key| present(security, key));
    for c in containers.iter().chain(init) {
        let name = required(c, "name")?;
        let image = required(c, "image")?;
        ensure!(
            names.insert(name)
                && (!source || compact || line(c).is_some_and(|n| locations.insert(n)))
        );
        let registry = image.split_once('/').map(|(r, _)| r);
        let trusted = match registry {
            None => true,
            Some(r) if r.ends_with(".amazonaws.com") || r.ends_with(".amazonaws.com.cn") => {
                let suffixes = list(rules, "ecr_registries")?;
                ensure!(!suffixes.is_empty());
                suffixes
                    .iter()
                    .any(|s| s.as_str().is_some_and(|suffix| r.ends_with(suffix)))
            }
            Some(r) => r.ends_with("azurecr.io") || r.ends_with("gcr.io"),
        };
        let tag = image.rsplit('/').next().and_then(|s| s.rsplit_once(':'));
        let sc = &c["securityContext"];
        let effective = |key: &str| sc.get(key).unwrap_or(&security[key]);
        let nested = |key: &str, field: &str| sc[key].get(field).unwrap_or(&security[key][field]);
        let caps = &sc["capabilities"];
        let add = list(caps, "add")?;
        let drop = list(caps, "drop")?;
        let drop_all = drop
            .iter()
            .any(|v| v.as_str().is_some_and(|s| s.eq_ignore_ascii_case("ALL")));
        let resources = &c["resources"];
        let apparmor = annotations.get(format!(
            "container.apparmor.security.beta.kubernetes.io/{name}"
        ));
        let seccomp = nested("seccompProfile", "type").as_str();
        let profile = seccomp
            .or_else(|| {
                annotations[format!("container.seccomp.security.alpha.kubernetes.io/{name}")]
                    .as_str()
            })
            .unwrap_or_default();
        let uid = effective("runAsUser").as_i64();
        let gid = effective("runAsGroup").as_i64();
        let windows = &sc["windowsOptions"];
        selinux(&sc["seLinuxOptions"]);

        check(1, c, sc["allowPrivilegeEscalation"] != false);
        check(2, c, apparmor.is_some_and(|a| a != "runtime/default"));
        check(3, c, !drop_all);
        check(4, c, drop.is_empty());
        check(5, c, add.iter().any(|v| v == "SYS_ADMIN"));
        check(11, c, !present(&resources["limits"], "cpu"));
        check(
            12,
            c,
            security["runAsNonRoot"] != true && sc["runAsNonRoot"] != true,
        );
        check(
            13,
            c,
            !image.contains('@') && tag.is_none_or(|(_, t)| t == "latest"),
        );
        check(14, c, sc["readOnlyRootFilesystem"] != true);
        check(15, c, !present(&resources["requests"], "cpu"));
        check(16, c, !present(&resources["requests"], "memory"));
        check(17, c, sc["privileged"] == true);
        check(18, c, !present(&resources["limits"], "memory"));
        check(20, c, uid.is_none_or(|n| n <= 10000));
        check(21, c, gid.is_none_or(|n| n <= 10000));
        check(22, c, !add.is_empty());
        check(27, c, present(sc, "procMount"));
        check(
            30,
            c,
            legacy.is_none() && !matches!(seccomp, Some("RuntimeDefault" | "Localhost")),
        );
        check(102, c, tiller_workload || image.contains("tiller"));
        if windows.is_null() {
            inherited_host_process = true;
        } else {
            check(
                103,
                windows,
                nested("windowsOptions", "hostProcess") == true,
            );
        }
        check(
            104,
            c,
            profile.is_empty() || profile.eq_ignore_ascii_case("unconfined"),
        );
        if sc.is_null() {
            unlocated(105, "", uid == Some(0));
        } else {
            check(105, sc, uid == Some(0));
        }
        check(106, c, !drop_all);
        check(
            106,
            caps,
            drop_all && add.iter().any(|v| v != "NET_BIND_SERVICE"),
        );
        check(118, c, !inherited && empty(sc));
        unlocated(119, name, add.iter().any(|v| v == "NET_RAW"));
        if add.iter().any(|v| v == "SYS_MODULE") {
            modules.push(c);
        }
        check(125, c, !trusted);

        let ports = list(c, "ports")?;
        privileged_port |= ports
            .iter()
            .any(|p| p["containerPort"].as_i64().is_some_and(|n| n < 1024));
        host_ports += usize::from(ports.iter().any(|p| present(p, "hostPort")));
        token_mount |= list(c, "volumeMounts")?
            .iter()
            .any(|m| m["mountPath"] == "/var/run/secrets/kubernetes.io/serviceaccount");
    }

    let volumes = list(spec, "volumes")?;
    let non_core = volumes.iter().any(|v| {
        present(v, "name")
            && [
                "gcePersistentDisk",
                "awsElasticBlockStore",
                "gitRepo",
                "nfs",
                "iscsi",
                "glusterfs",
                "rbd",
                "flexVolume",
                "cinder",
                "cephFS",
                "flocker",
                "fc",
                "azureFile",
                "vsphereVolume",
                "quobyte",
                "azureDisk",
                "portworxVolume",
                "scaleIO",
                "storageos",
            ]
            .iter()
            .any(|key| present(v, key))
    });
    // A vendor prerelease such as 1.32.0-gke.1 precedes the 1.32.0 sysctl threshold.
    let minor = version.map_or(34, |v| {
        let prerelease = v.patch == 0 && !v.pre.is_empty();
        v.minor.saturating_sub(u64::from(prerelease)).min(34) as u8
    });
    let unsafe_sysctl = list(security, "sysctls")?.iter().any(|s| {
        s["name"]
            .as_str()
            .is_some_and(|name| !crate::psa::sysctl(name, minor))
    });
    check(
        6,
        outer,
        volumes
            .iter()
            .any(|v| v["hostPath"]["path"] == "/var/run/docker.sock"),
    );
    check(7, spec, present(spec, "hostAliases"));
    check(8, outer, spec["hostIPC"] == true);
    check(9, outer, spec["hostNetwork"] == true);
    check(10, outer, spec["hostPID"] == true);
    check(23, outer, volumes.iter().any(|v| present(v, "hostPath")));
    // Trivy pairs each offending name with every container for KSV-0024,
    // and each offending container with every offender for KSV-0120.
    // On a single line each offending name has only one distinct location.
    let locations = if compact {
        1
    } else {
        containers.len() + init.len()
    };
    for _ in &modules {
        for c in modules.iter().take(locations) {
            check(120, c, true);
        }
    }
    for _ in 0..host_ports {
        for c in containers.iter().chain(init).take(locations) {
            check(24, c, true);
        }
    }
    for _ in 0..selinux_types.len() + usize::from(selinux_identity) {
        check(25, outer, true);
    }
    check(26, pod, unsafe_sysctl);
    check(28, outer, non_core);
    check(
        36,
        outer,
        outer["automountServiceAccountToken"]
            .as_bool()
            .unwrap_or(token_mount),
    );
    check(
        103,
        outer,
        outer["securityContext"]["windowsOptions"]["hostProcess"] == true,
    );
    check(
        103,
        &security["windowsOptions"],
        inherited_host_process && security["windowsOptions"]["hostProcess"] == true,
    );
    check(105, security, security["runAsUser"] == 0);
    check(110, meta, namespace == "default");
    unlocated(
        116,
        "",
        security["runAsGroup"] == 0
            || security["fsGroup"] == 0
            || list(security, "supplementalGroups")?.iter().any(|v| v == 0),
    );
    unlocated(117, "", privileged_port);
    check(118, spec, empty(security));
    check(
        121,
        outer,
        volumes.iter().any(|v| {
            matches!(
                v["hostPath"]["path"].as_str(),
                Some(
                    "/" | "/boot"
                        | "/dev"
                        | "/etc"
                        | "/lib"
                        | "/proc"
                        | "/sys"
                        | "/usr"
                        | "/var/lib/docker"
                )
            )
        }),
    );
    let mut controls = BTreeSet::new();
    for c in containers.iter().chain(init) {
        super::kcv::container(c, |id| {
            if !compact || controls.insert(id) {
                hits.push(("KCV", id, line(c)));
            }
        })?;
    }
    Ok(())
}
