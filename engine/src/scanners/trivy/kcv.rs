use super::{Value, list};
use anyhow::{Context, Result};
use regex::Regex;
use std::sync::LazyLock;

pub(super) fn ingress(doc: &Value, mut flag: impl FnMut(u16)) -> Result<()> {
    let Some(class) = doc["spec"].get("ingressClassName") else {
        return Ok(());
    };
    if !class
        .as_str()
        .context("invalid ingress class")?
        .eq_ignore_ascii_case("nginx")
    {
        return Ok(());
    }
    static SUSPICIOUS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"https?://[^ \t\x0c]*[\r\n<>"{}|^`\\]|CN=.*[\r\n#{};|]"#).unwrap()
    });
    let annotations = &doc["metadata"]["annotations"];
    for key in [
        "nginx.ingress.kubernetes.io/auth-url",
        "nginx.ingress.kubernetes.io/auth-tls-match-cn",
        "nginx.ingress.kubernetes.io/mirror-target",
        "nginx.ingress.kubernetes.io/mirror-host",
    ] {
        if let Some(value) = annotations.get(key)
            && SUSPICIOUS.is_match(value.as_str().context("invalid ingress annotation")?)
        {
            flag(93);
        }
    }
    Ok(())
}

fn has(words: &[Value], text: &str) -> bool {
    words
        .iter()
        .any(|w| w.as_str().is_some_and(|s| s.contains(text)))
}

fn option<'a>(word: &'a Value, prefix: &str) -> Option<&'a str> {
    let text = word.as_str()?;
    text.match_indices(prefix).find_map(|(i, _)| {
        text[i + prefix.len()..]
            .split([' ', '\t', '\r', '\n', '\x0c'])
            .next()
            .filter(|s| !s.is_empty())
    })
}

pub(super) fn container(c: &Value, mut flag: impl FnMut(u16)) -> Result<()> {
    let command = list(c, "command")?;
    let args = list(c, "args")?;
    if command.is_empty() && args.is_empty() {
        return Ok(());
    }
    let program = command
        .first()
        .and_then(Value::as_str)
        .filter(|s| !s.contains('\n'))
        .and_then(|s| s.rsplit('/').next())
        .unwrap_or_default();
    let mut check = |id, failed| {
        if failed {
            flag(id)
        }
    };
    let either = |text| has(command, text) || has(args, text);
    let pair = |cert, key| {
        [command, args]
            .iter()
            .any(|words| has(words, cert) && has(words, key))
    };
    let includes = |prefix, name: &str| {
        command
            .iter()
            .chain(args)
            .any(|word| option(word, prefix).is_some_and(|value| value.contains(name)))
    };
    const ENABLE: &str = "--enable-admission-plugins=";
    const DISABLE: &str = "--disable-admission-plugins=";
    const MODE: &str = "--authorization-mode=";

    // KCV-0003 and the explicit plugin branch of KCV-0012 also apply to non-API-server commands.
    check(3, includes(ENABLE, "DenyServiceExternalIPs"));
    check(
        12,
        (program == "kube-apiserver" && !has(command, "--enable-admission-plugins"))
            || command
                .iter()
                .any(|s| option(s, ENABLE).is_some_and(|v| !v.contains("AlwaysPullImages"))),
    );
    match program {
        "kube-apiserver" => {
            check(1, !either("--anonymous-auth=false"));
            check(2, either("--token-auth-file"));
            check(4, has(command, "--kubelet-https=false"));
            check(
                5,
                !pair("--kubelet-client-certificate", "--kubelet-client-key"),
            );
            check(6, !either("--kubelet-certificate-authority"));
            check(
                7,
                command
                    .iter()
                    .any(|s| option(s, MODE).is_some_and(|v| v.contains("AlwaysAllow"))),
            );
            check(8, !includes(MODE, "Node"));
            check(9, !includes(MODE, "RBAC"));
            check(10, !includes(ENABLE, "EventRateLimit"));
            check(11, includes(ENABLE, "AlwaysAdmit"));
            check(14, includes(DISABLE, "ServiceAccount"));
            check(15, includes(DISABLE, "NamespaceLifecycle"));
            check(16, !includes(ENABLE, "NodeRestriction"));
            check(17, either("--secure-port=0"));
            check(18, !either("--profiling=false"));
            check(19, !either("--audit-log-path"));
            check(20, !either("--audit-log-maxage"));
            check(21, !either("--audit-log-maxbackup"));
            check(22, !either("--audit-log-maxsize"));
            check(24, either("--service-account-lookup=false"));
            check(25, !either("--service-account-key-file"));
            // Trivy 0.77 requires both flags in command, but only the certificate in args.
            check(
                26,
                !has(args, "--etcd-certfile")
                    && !(has(command, "--etcd-certfile") && has(command, "--etcd-keyfile")),
            );
            check(27, !pair("--tls-cert-file", "--tls-private-key-file"));
            check(28, !either("--client-ca-file"));
            check(29, !either("--etcd-cafile"));
            check(30, !either("--encryption-provider-config"));
        }
        "kube-controller-manager" | "kube-scheduler" => {
            static BIND: LazyLock<Regex> =
                LazyLock::new(|| Regex::new("--bind-address=127.0.0.1").unwrap());
            let local = command
                .iter()
                .chain(args)
                .any(|w| w.as_str().is_some_and(|s| BIND.is_match(s)));
            if program == "kube-scheduler" {
                check(40, !either("--profiling=false"));
                check(41, !local);
            } else {
                check(33, !either("--terminated-pod-gc-threshold"));
                check(34, !either("--profiling=false"));
                check(35, !either("--use-service-account-credentials=true"));
                check(36, !either("--service-account-private-key-file"));
                check(37, !either("--root-ca-file"));
                check(38, !either("RotateKubeletServerCertificate=true"));
                check(39, !local);
            }
        }
        "etcd" => {
            check(42, !pair("--cert-file", "--key-file"));
            check(43, !either("--client-cert-auth=true"));
            check(44, either("--auto-tls=true"));
            check(45, !pair("--peer-cert-file", "--peer-key-file"));
            check(46, !has(command, "--peer-client-cert-auth=true"));
            check(47, either("--peer-auto-tls=true"));
        }
        _ => {}
    }
    Ok(())
}
