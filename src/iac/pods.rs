use super::{Context, Finding, Value, finding, list, required, tool};
use anyhow::{Result, ensure};
use std::{collections::BTreeSet, env, io::Seek};

pub(super) fn scan(ctx: &Context, paths: Vec<String>) -> Result<Vec<Finding>> {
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
    let data: Value = tool::json(&mut cmd, ctx.cli.timeout, &[0])?;
    let pods = list(&data, "pods")?;
    ensure!(pods.len() == paths.len());
    let mut findings = Vec::new();
    for (pod, path) in pods.iter().zip(paths) {
        let mut hits = evaluate(pod)?;
        hits.sort_unstable();
        ensure!(findings.len() + hits.len() <= 250_000);
        for (id, line) in hits {
            let rule = &data["rules"][format!("KSV-{id:04}")];
            findings.push(finding(ctx, rule, "iac", &path, "", line)?);
        }
    }
    Ok(findings)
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

const INHERITED: [&str; 6] = [
    "runAsGroup",
    "runAsNonRoot",
    "runAsUser",
    "seLinuxOptions",
    "seccompProfile",
    "windowsOptions",
];

fn evaluate(pod: &Value) -> Result<Vec<(u16, Option<u64>)>> {
    let meta = &pod["metadata"];
    let labels = &meta["labels"];
    let annotations = &meta["annotations"];
    let spec = &pod["spec"];
    let security = &spec["securityContext"];
    let namespace = meta["namespace"].as_str().unwrap_or("default");
    ensure!(pod["kind"] == "Pod" && pod["apiVersion"] == "v1" && line(spec).is_some());
    ensure!(
        !required(meta, "name")?.contains("tiller")
            && labels["app"] != "helm"
            && labels["name"] != "tiller"
            && namespace != "kube-system"
    );

    let containers = list(spec, "containers")?;
    let init = list(spec, "initContainers")?;
    ensure!(!containers.is_empty() && containers.len() + init.len() <= 64);
    let mut hits = Vec::new();
    let mut check = |id, cause: &Value, failed: bool| {
        if failed {
            hits.push((id, line(cause)))
        }
    };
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
    ensure!(meta.get("namespace").is_none_or(Value::is_string));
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
        let drop_all = list(caps, "drop")?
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
        check(4, c, !present(caps, "drop"));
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
        check(
            20,
            c,
            spec["hostUsers"] != false && uid.is_none_or(|n| n <= 10000),
        );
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
        check(119, &Value::Null, add.iter().any(|v| v == "NET_RAW"));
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
        spec,
        volumes
            .iter()
            .any(|v| v["hostPath"]["path"] == "/var/run/docker.sock"),
    );
    check(7, spec, present(spec, "hostAliases"));
    check(8, spec, spec["hostIPC"] == true);
    check(9, spec, spec["hostNetwork"] == true);
    check(10, spec, spec["hostPID"] == true);
    check(23, spec, volumes.iter().any(|v| present(v, "hostPath")));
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
        check(25, spec, true);
    }
    check(26, pod, unsafe_sysctl);
    check(28, spec, non_core);
    check(
        36,
        spec,
        spec["automountServiceAccountToken"]
            .as_bool()
            .unwrap_or(token_mount),
    );
    check(103, spec, security["windowsOptions"]["hostProcess"] == true);
    check(105, security, security["runAsUser"] == 0);
    check(110, meta, namespace == "default");
    check(
        116,
        &Value::Null,
        security["runAsGroup"] == 0
            || security["fsGroup"] == 0
            || list(security, "supplementalGroups")?.iter().any(|v| v == 0),
    );
    check(117, &Value::Null, privileged_port);
    check(118, spec, empty(security));
    check(
        121,
        spec,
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
    Ok(hits)
}
