use serde_json::Value;
use std::collections::BTreeSet;

fn entries(value: &Value) -> &[Value] {
    value.as_array().map(Vec::as_slice).unwrap_or_default()
}

pub(crate) fn nonroot(spec: &Value) -> bool {
    let defaults = &spec["securityContext"];
    !entries(&spec["containers"]).is_empty()
        && ["containers", "initContainers", "ephemeralContainers"]
            .into_iter()
            .flat_map(|key| entries(&spec[key]))
            .all(|c| {
                let effective = |key: &str| {
                    c["securityContext"]
                        .get(key)
                        .filter(|v| !v.is_null())
                        .unwrap_or(&defaults[key])
                };
                match effective("runAsUser").as_i64() {
                    Some(uid) => uid > 0,
                    None => effective("runAsNonRoot") == true,
                }
            })
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or_default()
}

fn profile(profile: &Value) -> bool {
    profile.is_null() || matches!(text(&profile["type"]), "Localhost" | "RuntimeDefault")
}

pub(crate) fn sysctl(name: &str, minor: u8) -> bool {
    match name {
        "kernel.shm_rmid_forced"
        | "net.ipv4.ip_local_port_range"
        | "net.ipv4.tcp_syncookies"
        | "net.ipv4.ping_group_range"
        | "net.ipv4.ip_unprivileged_port_start" => true,
        "net.ipv4.ip_local_reserved_ports" => minor >= 27,
        "net.ipv4.tcp_keepalive_time"
        | "net.ipv4.tcp_keepalive_intvl"
        | "net.ipv4.tcp_keepalive_probes"
        | "net.ipv4.tcp_fin_timeout" => minor >= 29,
        "net.ipv4.tcp_rmem" | "net.ipv4.tcp_wmem" => minor >= 32,
        _ => false,
    }
}

fn baseline_capability(cap: &Value) -> bool {
    matches!(
        text(cap),
        "AUDIT_WRITE"
            | "CHOWN"
            | "DAC_OVERRIDE"
            | "FOWNER"
            | "FSETID"
            | "KILL"
            | "MKNOD"
            | "NET_BIND_SERVICE"
            | "SETFCAP"
            | "SETGID"
            | "SETPCAP"
            | "SETUID"
            | "SYS_CHROOT"
    )
}

fn host(action: &Value) -> bool {
    ["httpGet", "tcpSocket"]
        .iter()
        .any(|key| !text(&action[key]["host"]).is_empty())
}

fn legacy_seccomp(value: &Value) -> bool {
    let Some(s) = value.as_str() else { return true };
    matches!(s, "runtime/default" | "docker/default") || s.starts_with("localhost/")
}

pub(super) fn evaluate(pod: &Value, restricted: bool, minor: u8) -> BTreeSet<(bool, &'static str)> {
    let spec = &pod["spec"];
    let annotations = &pod["metadata"]["annotations"];
    let defaults = &spec["securityContext"];
    let windows = minor >= 25 && spec["os"]["name"] == "windows";
    let mut ids = BTreeSet::new();
    let mut flag = |id, violation| {
        if violation {
            // The admission registry orders baseline checks before restricted checks.
            let restricted_only = matches!(
                id,
                "allowPrivilegeEscalation"
                    | "capabilities_restricted"
                    | "restrictedVolumes"
                    | "runAsNonRoot"
                    | "runAsUser"
                    | "seccompProfile_restricted"
            );
            ids.insert((restricted_only, id));
        }
    };
    flag(
        "hostNamespaces",
        ["hostPID", "hostIPC", "hostNetwork"]
            .iter()
            .any(|key| spec[key] == true),
    );
    flag(
        "sysctls",
        entries(&defaults["sysctls"])
            .iter()
            .any(|v| !sysctl(text(&v["name"]), minor)),
    );
    for volume in entries(&spec["volumes"]) {
        if restricted {
            let sources = volume
                .as_object()
                .into_iter()
                .flatten()
                .filter(|(k, v)| *k != "name" && !v.is_null());
            // Admission defaults a volume with no source to emptyDir.
            let mut specified = false;
            let mut allowed = false;
            for (key, _) in sources {
                specified = true;
                allowed |= matches!(
                    key.as_str(),
                    "configMap"
                        | "csi"
                        | "downwardAPI"
                        | "emptyDir"
                        | "ephemeral"
                        | "image"
                        | "persistentVolumeClaim"
                        | "projected"
                        | "secret"
                );
            }
            flag("restrictedVolumes", specified && !allowed);
        } else {
            flag("hostPathVolumes", !volume["hostPath"].is_null());
        }
    }
    for (key, value) in annotations.as_object().into_iter().flatten() {
        let v = text(value);
        flag(
            "appArmorProfile",
            key.starts_with("container.apparmor.security.beta.kubernetes.io/")
                && !matches!(v, "" | "runtime/default")
                && !v.starts_with("localhost/"),
        );
    }
    if minor < 19 {
        flag(
            "seccompProfile_baseline",
            !legacy_seccomp(&annotations["seccomp.security.alpha.kubernetes.io/pod"]),
        );
    }
    let containers = ["containers", "initContainers", "ephemeralContainers"]
        .into_iter()
        .flat_map(|key| entries(&spec[key]));
    for sc in std::iter::once(defaults).chain(containers.clone().map(|c| &c["securityContext"])) {
        flag(
            "windowsHostProcess",
            sc["windowsOptions"]["hostProcess"] == true,
        );
        flag("appArmorProfile", !profile(&sc["appArmorProfile"]));
        let se = &sc["seLinuxOptions"];
        let valid_type = matches!(
            text(&se["type"]),
            "" | "container_t" | "container_init_t" | "container_kvm_t"
        ) || (minor >= 31 && se["type"] == "container_engine_t");
        flag(
            "seLinuxOptions",
            !valid_type || !text(&se["user"]).is_empty() || !text(&se["role"]).is_empty(),
        );
        if restricted {
            flag("runAsNonRoot", sc["runAsNonRoot"] == false);
            flag("runAsUser", minor >= 23 && sc["runAsUser"] == 0);
        }
        if minor >= 19 && !profile(&sc["seccompProfile"]) {
            if restricted {
                flag("seccompProfile_restricted", !windows);
            } else {
                flag("seccompProfile_baseline", true);
            }
        }
    }
    for container in containers {
        let sc = &container["securityContext"];
        flag("privileged", sc["privileged"] == true);
        flag(
            "procMount",
            !sc["procMount"].is_null() && sc["procMount"] != "Default",
        );
        flag(
            "hostPorts",
            entries(&container["ports"])
                .iter()
                .any(|p| p["hostPort"].as_i64().unwrap_or_default() != 0),
        );
        if minor >= 34 {
            let lifecycle = &container["lifecycle"];
            flag(
                "hostProbesAndHostLifecycle",
                host(&lifecycle["postStart"])
                    || host(&lifecycle["preStop"])
                    || ["livenessProbe", "readinessProbe", "startupProbe"]
                        .iter()
                        .any(|k| host(&container[k])),
            );
        }
        if minor < 19 && !annotations.is_null() {
            let key = format!(
                "container.seccomp.security.alpha.kubernetes.io/{}",
                text(&container["name"])
            );
            flag(
                "seccompProfile_baseline",
                !legacy_seccomp(&annotations[key]),
            );
        }
        let caps = &sc["capabilities"];
        let add = entries(&caps["add"]);
        if restricted && minor >= 22 {
            flag(
                "capabilities_restricted",
                !windows
                    && (!entries(&caps["drop"]).iter().any(|cap| cap == "ALL")
                        || add.iter().any(|cap| cap != "NET_BIND_SERVICE")),
            );
        } else {
            flag(
                "capabilities_baseline",
                !add.iter().all(baseline_capability),
            );
        }
        if restricted {
            flag(
                "runAsNonRoot",
                defaults["runAsNonRoot"] != true && sc["runAsNonRoot"] != true,
            );
            flag(
                "allowPrivilegeEscalation",
                minor >= 8 && !windows && sc["allowPrivilegeEscalation"] != false,
            );
            flag(
                "seccompProfile_restricted",
                minor >= 19
                    && !windows
                    && defaults["seccompProfile"].is_null()
                    && sc["seccompProfile"].is_null(),
            );
        }
    }
    ids
}
