use super::{Context, Finding, Value, finding, list, required, tool};
use anyhow::{Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    io::Seek,
};

#[derive(serde::Deserialize)]
struct Decoded {
    files: Vec<Option<Vec<Value>>>,
    rules: Value,
    private: BTreeMap<String, BTreeSet<u64>>,
}

pub(super) fn scan(ctx: &Context, paths: Vec<String>) -> Result<(Vec<Finding>, Vec<String>)> {
    ensure!(
        !env::vars_os()
            .any(|(key, _)| key.as_encoded_bytes().starts_with(b"TRIVY_")
                && key != "TRIVY_CACHE_DIR")
    );

    let mut input = tempfile::tempfile()?;
    tool::write_input(&mut input, &paths)?;
    input.rewind()?;
    let mut cmd = tool::binary("paikata-trivy");
    crate::deps::tune_trivy(&mut cmd);
    cmd.args(["pods", &ctx.input]).stdin(input);
    let data: Decoded = tool::json(&mut cmd, ctx.cli.timeout, &[0])?;
    ensure!(data.files.len() == paths.len());
    let mut findings = Vec::new();
    let mut handled = Vec::new();
    'files: for (docs, path) in data.files.iter().zip(paths) {
        let Some(docs) = docs else { continue };
        ensure!(!docs.is_empty());
        let mut hits = Vec::new();
        let mut unlocated = BTreeSet::new();
        for doc in docs {
            if evaluate(doc, &mut hits, &mut unlocated).is_err() {
                continue 'files;
            }
            ensure!(findings.len() + hits.len() + unlocated.len() <= 250_000);
        }
        hits.extend(unlocated.into_iter().map(|(id, ..)| (id, None)));
        hits.sort_unstable();
        for (id, line) in hits {
            let rule = &data.rules[format!("KSV-{id:04}")];
            findings.push(finding(ctx, rule, "iac", &path, "", line)?);
        }
        handled.push(path);
    }
    let mut findings = super::finish(ctx, findings);
    super::filter_private(&mut findings, &data.private);
    Ok((findings, handled))
}

fn line(v: &Value) -> Option<u64> {
    v["__defsec_metadata"]["startline"].as_u64()
}

fn present(v: &Value, key: &str) -> bool {
    v.get(key).is_some()
}

fn empty(v: &Value) -> bool {
    v.as_object()
        .is_none_or(|m| m.keys().all(|k| k == "__defsec_metadata"))
}

// Reject possible matches for both ConfigMap policies, including identifiers in free text.
fn plain_config(text: &str) -> bool {
    if !text.is_ascii() || text.bytes().any(|b| b.is_ascii_digit() || b == b'@') {
        return false;
    }
    let lower = text.to_ascii_lowercase();
    ![
        "pass", "pword", "secret", "key", "pswrd", "token", "pwd", "username", "email", "phone",
        "iban",
    ]
    .iter()
    .any(|word| lower.contains(word))
        && !text
            .split(['\n', ':'])
            .any(|s| s.len() >= 3 && s.bytes().all(|b| b.is_ascii_uppercase() || b == b'<'))
}

const INHERITED: [&str; 6] = [
    "runAsGroup",
    "runAsNonRoot",
    "runAsUser",
    "seLinuxOptions",
    "seccompProfile",
    "windowsOptions",
];

fn evaluate<'a>(
    doc: &'a Value,
    hits: &mut Vec<(u16, Option<u64>)>,
    unlocated: &mut BTreeSet<(u16, &'a str, &'a str, &'a str, &'a str)>,
) -> Result<()> {
    let meta = &doc["metadata"];
    let outer = &doc["spec"];
    let namespace = meta["namespace"].as_str().unwrap_or("default");
    ensure!(meta.get("namespace").is_none_or(Value::is_string));
    let resource = required(meta, "name")?;
    let kind = required(doc, "kind")?;
    // Trivy collapses identical messages without a source range within each file.
    let mut unlocated = |id, container: &'a str, failed| {
        if failed {
            unlocated.insert((id, kind, namespace, resource, container));
        }
    };
    let mut check = |id, cause: &Value, failed: bool| {
        if failed {
            hits.push((id, line(cause)))
        }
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
        | ("autoscaling/v2", "HorizontalPodAutoscaler")
        | ("policy/v1" | "policy/v1beta1", "PodDisruptionBudget") => return Ok(()),
        ("networking.k8s.io/v1", "Ingress") if !present(outer, "ingressClassName") => return Ok(()),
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
        ("v1", "ConfigMap") => {
            ensure!(doc["data"].as_object().is_some_and(|data| {
                data.iter().all(|(k, v)| {
                    k == "__defsec_metadata"
                        || (plain_config(k) && v.as_str().is_some_and(plain_config))
                })
            }));
            return Ok(());
        }
        ("rbac.authorization.k8s.io/v1", "RoleBinding" | "ClusterRoleBinding") => {
            for subject in list(doc, "subjects")? {
                ensure!(!required(subject, "name")?.starts_with("system:"));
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
            let cluster = kind == "ClusterRole";
            let mut locations = BTreeSet::new();
            for rule in list(doc, "rules")? {
                let resources = list(rule, "resources")?;
                let verbs = list(rule, "verbs")?;
                ensure!(!resources.is_empty() && !verbs.is_empty());
                ensure!(line(rule).is_some_and(|n| locations.insert(n)));
                let grants = |verb: &str| verbs.iter().any(|v| v == verb);
                let covers = |resource: &str| resources.iter().any(|r| r == resource);
                if resources.iter().all(|r| r == "*") {
                    check(
                        44,
                        rule,
                        grants("*") && list(rule, "apiGroups")?.iter().any(|g| g == "*"),
                    );
                } else {
                    ensure!(
                        verbs
                            .iter()
                            .all(|v| matches!(v.as_str(), Some("get" | "list" | "watch" | "use")))
                    );
                    check(
                        if cluster { 41 } else { 113 },
                        rule,
                        covers("secrets") && verbs.iter().any(|v| v != "use"),
                    );
                    check(47, rule, covers("nodes/proxy") && grants("get"));
                }
                let broad = [
                    "create",
                    "update",
                    "delete",
                    "deletecollection",
                    "impersonate",
                    "*",
                    "list",
                    "get",
                ];
                check(
                    if cluster { 46 } else { 112 },
                    rule,
                    covers("*") && broad.into_iter().any(grants),
                );
            }
            return Ok(());
        }
        ("v1", "Service") => {
            ensure!(line(outer).is_some());
            unlocated(
                108,
                "",
                present(outer, "externalName") || !list(outer, "externalIPs")?.is_empty(),
            );
            return Ok(());
        }
        ("v1", "Pod") => doc,
        ("v1", "ReplicationController")
        | ("apps/v1", "Deployment" | "DaemonSet" | "ReplicaSet" | "StatefulSet")
        | ("extensions/v1beta1", "DaemonSet")
        | ("batch/v1", "Job") => &outer["template"],
        ("batch/v1", "CronJob") => &outer["jobTemplate"]["spec"]["template"],
        _ => anyhow::bail!("unsupported manifest"),
    };
    ensure!(line(outer).is_some());
    for m in [meta, &pod["metadata"]] {
        ensure!(
            !m["name"].as_str().is_some_and(|s| s.contains("tiller"))
                && m["labels"]["app"] != "helm"
                && m["labels"]["name"] != "tiller"
        );
    }
    let annotations = &pod["metadata"]["annotations"];
    let spec = &pod["spec"];
    let security = &spec["securityContext"];
    let containers = list(spec, "containers")?;
    let init = list(spec, "initContainers")?;
    ensure!(
        !containers.is_empty()
            && containers.len() + init.len() <= 64
            && list(spec, "ephemeralContainers")?.is_empty()
    );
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
                && line(c).is_some_and(|n| locations.insert(n))
                && !image.contains("tiller")
        );
        ensure!(!matches!(
            c["command"][0].as_str().and_then(|s| s.rsplit('/').next()),
            Some("kube-apiserver" | "kube-controller-manager" | "kube-scheduler" | "etcd")
        ));
        let registry = image.split_once('/').map(|(r, _)| r);
        ensure!(
            !registry
                .is_some_and(|r| r.ends_with(".amazonaws.com") || r.ends_with(".amazonaws.com.cn"))
        );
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
        let windows = effective("windowsOptions");
        ensure!(uid != Some(0) || line(sc).is_some());
        ensure!(security["windowsOptions"]["hostProcess"] != true || present(sc, "windowsOptions"));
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
        check(
            103,
            windows,
            nested("windowsOptions", "hostProcess") == true,
        );
        check(
            104,
            c,
            profile.is_empty() || profile.eq_ignore_ascii_case("unconfined"),
        );
        check(105, sc, uid == Some(0));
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
        check(
            125,
            c,
            registry.is_some_and(|r| !r.ends_with("azurecr.io") && !r.ends_with("gcr.io")),
        );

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
    let unsafe_sysctl = list(security, "sysctls")?.iter().any(|s| {
        s["name"].as_str().is_some_and(|name| {
            !matches!(
                name,
                "kernel.shm_rmid_forced"
                    | "net.ipv4.ip_local_port_range"
                    | "net.ipv4.ip_unprivileged_port_start"
                    | "net.ipv4.tcp_syncookies"
                    | "net.ipv4.ping_group_range"
                    | "net.ipv4.ip_local_reserved_ports"
                    | "net.ipv4.tcp_keepalive_time"
                    | "net.ipv4.tcp_fin_timeout"
                    | "net.ipv4.tcp_keepalive_intvl"
                    | "net.ipv4.tcp_keepalive_probes"
                    | "net.ipv4.tcp_rmem"
                    | "net.ipv4.tcp_wmem"
            )
        })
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
    for _ in &modules {
        for c in &modules {
            check(120, c, true);
        }
    }
    for _ in 0..host_ports {
        for c in containers.iter().chain(init) {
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
    Ok(())
}
