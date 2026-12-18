use super::{Context, Decoded, Value};
use granit_parser::{Event, Parser, Span};
use k8s_openapi::api::{apps, autoscaling, batch, core, networking, policy, rbac, storage};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::Path,
    sync::LazyLock,
    time::{Duration, Instant},
};

pub(super) fn decode(ctx: &Context, paths: &[String]) -> Option<Decoded> {
    let manifest = |p: &str| p.ends_with(".yaml") || p.ends_with(".yml") || p.ends_with(".json");
    if std::env::var_os("PAIKATA_DECODE_BIN").is_some() {
        return None;
    }
    let mut data = Decoded {
        rules: super::policies()?,
        ..Default::default()
    };
    let deadline = Instant::now() + Duration::from_secs(ctx.cli.timeout.min(600));
    let mut bytes = 8 << 20;
    let mut events = 250_000;
    let mut documents: usize = 8192;
    let mut pending = Vec::new();
    let mut terraform = BTreeMap::new();
    let mut terraform_inputs = 0;
    let verify = std::env::var_os("PAIKATA_PSA_BIN").is_none();
    for (index, path) in paths.iter().enumerate() {
        let read = |bytes: &mut u64| -> Option<String> {
            let file = Path::new(&ctx.input).join(path);
            if file.canonicalize().ok()? != file {
                return None;
            }
            let (file, size) = crate::file_size(&file).ok()?;
            if size > (*bytes).min(1 << 20) {
                return None;
            }
            *bytes -= size;
            let mut input = Vec::with_capacity(size as usize);
            if file.take(size + 1).read_to_end(&mut input).ok()? as u64 != size {
                return None;
            }
            String::from_utf8(input).ok()
        };
        data.inert.push(false);
        if super::terraform_input(path) {
            terraform_inputs += 1;
            if let Some(text) = read(&mut bytes) {
                terraform.insert(path.clone(), text);
            }
            data.files.push(None);
            continue;
        }
        let docs = (|| {
            if bytes == 0 || documents == 0 || events == 0 || Instant::now() >= deadline {
                return None;
            }
            let text = read(&mut bytes)?;
            if !manifest(path) {
                let commands = super::docker::parse(path, &text)?;
                documents = documents.checked_sub(commands.len())?;
                return Some(commands);
            }
            if path.ends_with(".json") && !text.trim_start().starts_with('{')
                || path.split('/').any(|p| p == "templates") && text.contains("{{")
            {
                return None;
            }
            let (docs, safe, private) = parse(&text, &mut events, &mut documents)?;
            if verify {
                data.nonroot.insert(path.clone(), safe);
            }
            if !private.is_empty() {
                data.private.insert(path.clone(), private);
            }
            Some(docs)
        })();
        if docs.is_none() {
            pending.push(index);
        }
        data.files.push(docs);
    }
    // Every Terraform input must be read and pass review; otherwise Trivy scans all of them.
    if terraform_inputs > 0
        && terraform.len() == terraform_inputs
        && Instant::now() < deadline
        && let Some((configs, fallback)) = super::terraform::decode(terraform, documents)
    {
        data.reviewed_manifests = terraform_inputs;
        data.terraform = Some(configs);
        #[cfg(test)]
        {
            data.terraform_fallback = fallback;
        }
        #[cfg(not(test))]
        let _ = fallback;
    }
    // Reviewed Terraform inputs count on both sides, so only declined manifests decide.
    data.declined =
        Some(pending.iter().filter(|&&i| manifest(&paths[i])).count() + data.reviewed_manifests);
    if pending.is_empty() {
        return Some(data);
    }
    // The Go decoder also shows which declined files Trivy's checks ignore and whether one could be
    // an Ansible playbook. Without it they stay unhandled, so Trivy reads them.
    let names: Vec<_> = pending.iter().map(|&i| paths[i].clone()).collect();
    let Ok(other) = super::decode(ctx, &names) else {
        return Some(data);
    };
    for (&index, (docs, quiet)) in pending.iter().zip(other.files.into_iter().zip(other.inert)) {
        data.files[index] = docs;
        data.inert[index] = quiet;
    }
    data.ansible = other.ansible;
    data.reviewed_manifests += other.reviewed_manifests;
    data.private.extend(other.private);
    Some(data)
}

fn scalar(value: Cow<'_, str>, plain: bool) -> Option<Value> {
    if plain {
        let s = value.as_ref();
        match s {
            "true" | "True" | "TRUE" => return Some(Value::Bool(true)),
            "false" | "False" | "FALSE" => return Some(Value::Bool(false)),
            "" | "null" | "Null" | "NULL" | "~" => return Some(Value::Null),
            _ => {}
        }
        if ["y", "n", "yes", "no", "on", "off"]
            .iter()
            .any(|k| s.eq_ignore_ascii_case(k))
        {
            return None;
        }
        if matches!(s.as_bytes().first(), Some(b'+' | b'-' | b'.' | b'0'..=b'9')) {
            if let Ok(n) = s.parse::<i64>() {
                let digits = s.trim_start_matches(['+', '-']);
                return (digits == "0" || !digits.starts_with('0')).then(|| n.into());
            }
            // Both of Trivy's YAML resolvers (decoding and strict validation) read these as
            // floats. Rego compares numbers by value, so an integral float is an integer.
            static FLOAT: LazyLock<regex::Regex> = LazyLock::new(|| {
                regex::Regex::new(r"^[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?$")
                    .unwrap()
            });
            if FLOAT.is_match(s) {
                let f = s.parse::<f64>().ok().filter(|f| f.is_finite())?;
                return if f.fract() == 0.0 && f.abs() < 9.2e18 {
                    Some((f as i64).into())
                } else {
                    serde_json::Number::from_f64(f).map(Value::Number)
                };
            }
            static AMBIGUOUS: LazyLock<regex::Regex> = LazyLock::new(|| {
                regex::Regex::new(concat!(
                    r"(?i)^[+-]?(?:0[xob][0-9a-f_]+$|\.(?:inf|nan)$|[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}",
                    r"|[0-9_]*\.?[0-9_]+(?:e[+-]?[0-9]+)?$|[0-9_]+\.(?:e[+-]?[0-9]+)?$)"
                ))
                .unwrap()
            });
            if AMBIGUOUS.is_match(s) {
                return None;
            }
        }
    }
    Some(Value::String(value.into_owned()))
}

type Token<'a> = (Event<'a>, Span);

fn node<'a>(
    tokens: &mut impl Iterator<Item = Token<'a>>,
    (event, span): Token<'a>,
    lines: &mut Vec<usize>,
    key: Option<usize>,
    depth: usize,
    json: bool,
) -> Option<Value> {
    if depth > 64 {
        return None;
    }
    match event {
        Event::Scalar { value, style, .. } => scalar(value, style.is_plain()),
        Event::SequenceStart { .. } => {
            let mut array = Vec::new();
            loop {
                let next = tokens.next()?;
                if matches!(next.0, Event::SequenceEnd { .. }) {
                    return Some(Value::Array(array));
                }
                let item = node(tokens, next, lines, None, depth + 1, json)?;
                if item.is_null() {
                    return None;
                }
                array.push(item);
            }
        }
        Event::MappingStart { .. } => {
            // Trivy locates JSON at the opening brace, YAML at the parent key or sequence item.
            lines.push(key.unwrap_or(span.start.line()));
            let mut map = serde_json::Map::new();
            loop {
                let (event, span) = tokens.next()?;
                if matches!(event, Event::MappingEnd { .. }) {
                    return Some(Value::Object(map));
                }
                let Event::Scalar { value, style, .. } = event else {
                    return None;
                };
                let Value::String(name) = scalar(value, style.is_plain())? else {
                    return None;
                };
                if matches!(name.as_str(), "<<" | "__defsec_metadata") || map.contains_key(&name) {
                    return None;
                }
                let next = tokens.next()?;
                let key = (!json).then_some(span.start.line());
                let child = node(tokens, next, lines, key, depth + 1, json)?;
                if child.is_null()
                    && !matches!(
                        name.as_str(),
                        "sources" | "secretRef" | "creationTimestamp" | "deletionTimestamp"
                    )
                    && !(depth == 0 && name == "data")
                {
                    return None;
                }
                map.insert(name, child);
            }
        }
        _ => None,
    }
}

// serde_json's preserve_order keeps this walk in parser order after strict schema validation.
fn locate(value: &mut Value, lines: &mut impl Iterator<Item = usize>) -> Option<()> {
    match value {
        Value::Array(values) => {
            for value in values {
                locate(value, lines)?;
            }
        }
        Value::Object(map) => {
            let line = lines.next()?;
            for value in map.values_mut() {
                locate(value, lines)?;
            }
            map.insert("__defsec_metadata".into(), Value::from(line));
        }
        _ => {}
    }
    Some(())
}

fn strict<T: serde::de::DeserializeOwned>(doc: &Value) -> Option<()> {
    let mut unknown = false;
    let _: T = serde_ignored::deserialize(doc, |_| unknown = true).ok()?;
    (!unknown).then_some(())
}

fn validate(doc: &mut Value) -> Option<()> {
    if !doc.get_mut("spec").is_none_or(crate::psa::quantities) {
        return None;
    }
    // Trivy accepts any object for these plugin options, which changed across releases.
    let plugins: &[&str] = match doc["kind"].as_str()? {
        "Pod" => &["fc", "rbd", "scaleIO", "storageos"],
        "PersistentVolume" => &["storageos"],
        _ => &[],
    };
    let mut options = Vec::new();
    if doc["kind"] == "Pod" {
        match doc.get_mut("spec").and_then(|spec| spec.get_mut("volumes")) {
            Some(Value::Array(volumes)) => options.extend(volumes.iter_mut()),
            Some(_) => return None,
            None => {}
        }
    } else if !plugins.is_empty()
        && let Some(spec) = doc.get_mut("spec")
    {
        options.push(spec);
    }
    for map in options.into_iter().filter_map(Value::as_object_mut) {
        for key in plugins {
            if map.remove(*key).is_some_and(|v| !v.is_object()) {
                return None;
            }
        }
    }
    // Only validate the shared schema. Keep the original API for policy and suppression decisions.
    let stable = match (doc["apiVersion"].as_str()?, doc["kind"].as_str()?) {
        ("apps/v1beta1", "Deployment" | "StatefulSet")
        | ("apps/v1beta2", "Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet")
        | ("extensions/v1beta1", "Deployment" | "DaemonSet" | "ReplicaSet") => "apps/v1",
        ("batch/v1beta1", "CronJob") => "batch/v1",
        ("policy/v1beta1", "PodDisruptionBudget") => "policy/v1",
        ("storage.k8s.io/v1beta1", "StorageClass") => "storage.k8s.io/v1",
        ("v1", "Ingress") => "networking.k8s.io/v1",
        ("extensions/v1beta1" | "networking.k8s.io/v1beta1", "Ingress")
            if doc["spec"].get("defaultBackend").is_none()
                && doc["spec"].get("rules").is_none() =>
        {
            "networking.k8s.io/v1"
        }
        _ => return schema(doc),
    };
    let original = std::mem::replace(&mut doc["apiVersion"], stable.into());
    schema(doc)?;
    doc["apiVersion"] = original;
    Some(())
}

fn schema(doc: &Value) -> Option<()> {
    match doc["kind"].as_str()? {
        "Pod" => strict::<core::v1::Pod>(doc),
        "Deployment" => strict::<apps::v1::Deployment>(doc),
        "DaemonSet" => strict::<apps::v1::DaemonSet>(doc),
        "StatefulSet" => strict::<apps::v1::StatefulSet>(doc),
        "ReplicaSet" => strict::<apps::v1::ReplicaSet>(doc),
        "ReplicationController" => strict::<core::v1::ReplicationController>(doc),
        "Job" => strict::<batch::v1::Job>(doc),
        "CronJob" => strict::<batch::v1::CronJob>(doc),
        "Service" => strict::<core::v1::Service>(doc),
        "Endpoints" => strict::<core::v1::Endpoints>(doc),
        "PersistentVolume" => strict::<core::v1::PersistentVolume>(doc),
        "PersistentVolumeClaim" => strict::<core::v1::PersistentVolumeClaim>(doc),
        "StorageClass" => strict::<storage::v1::StorageClass>(doc),
        "HorizontalPodAutoscaler" => strict::<autoscaling::v2::HorizontalPodAutoscaler>(doc),
        "PodDisruptionBudget" => strict::<policy::v1::PodDisruptionBudget>(doc),
        "ConfigMap" => strict::<core::v1::ConfigMap>(doc),
        "Secret" => strict::<core::v1::Secret>(doc),
        "ServiceAccount" => strict::<core::v1::ServiceAccount>(doc),
        "Namespace" => strict::<core::v1::Namespace>(doc),
        "LimitRange" => strict::<core::v1::LimitRange>(doc),
        "ResourceQuota" => strict::<core::v1::ResourceQuota>(doc),
        "NetworkPolicy" => strict::<networking::v1::NetworkPolicy>(doc),
        "Ingress" => strict::<networking::v1::Ingress>(doc),
        "Role" => strict::<rbac::v1::Role>(doc),
        "RoleBinding" => strict::<rbac::v1::RoleBinding>(doc),
        "ClusterRole" => strict::<rbac::v1::ClusterRole>(doc),
        "ClusterRoleBinding" => strict::<rbac::v1::ClusterRoleBinding>(doc),
        "ServiceMonitor" => extension(
            doc,
            "spec",
            &[
                ("selector", Map),
                ("namespaceSelector", Map),
                ("endpoints", Maps),
            ],
        ),
        "PrometheusRule" => extension(doc, "spec", &[("groups", Maps)]),
        "APIService" => extension(
            doc,
            "spec",
            &[
                ("service", Map),
                ("group", Str),
                ("version", Str),
                ("insecureSkipTLSVerify", Bool),
                ("groupPriorityMinimum", Int),
                ("versionPriority", Int),
            ],
        ),
        "PodSecurityPolicy" => extension(
            doc,
            "spec",
            &[
                ("fsGroup", Map),
                ("runAsUser", Map),
                ("seLinux", Map),
                ("supplementalGroups", Map),
                ("privileged", Bool),
                ("hostPID", Bool),
                ("hostIPC", Bool),
                ("hostNetwork", Bool),
                ("volumes", Strs),
                ("allowedCapabilities", Strs),
                ("hostPorts", Maps),
            ],
        ),
        "InitializerConfiguration" => extension(doc, "initializers", &[]),
        _ => None,
    }
}

#[derive(Clone, Copy)]
enum Field {
    Map,
    Maps,
    Str,
    Strs,
    Bool,
    Int,
}
use Field::*;

// Mirrors the small strict structs that pods.go decodes these extension kinds into.
fn extension(doc: &Value, body: &str, fields: &[(&str, Field)]) -> Option<()> {
    let map = doc.as_object()?;
    if !map
        .keys()
        .all(|k| matches!(k.as_str(), "apiVersion" | "kind" | "metadata") || k == body)
    {
        return None;
    }
    strict::<k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta>(&doc["metadata"])?;
    let value = &doc[body];
    if body == "initializers" {
        return (value.is_null() || value.as_array()?.iter().all(Value::is_object)).then_some(());
    }
    let spec = match value {
        Value::Null => return Some(()),
        value => value.as_object()?,
    };
    let valid = |kind: Field, v: &Value| match kind {
        Map => v.is_object(),
        Maps => v.as_array().is_some_and(|a| a.iter().all(Value::is_object)),
        Str => v.is_string(),
        Strs => v.as_array().is_some_and(|a| a.iter().all(Value::is_string)),
        Bool => v.is_boolean(),
        Int => v.as_i64().is_some_and(|n| i32::try_from(n).is_ok()),
    };
    spec.iter()
        .all(|(k, v)| {
            fields
                .iter()
                .any(|(name, kind)| k == name && valid(*kind, v))
        })
        .then_some(())
}

fn parse(
    text: &str,
    events: &mut usize,
    documents: &mut usize,
) -> Option<(Vec<Value>, bool, BTreeSet<u64>)> {
    let json = text.trim_start().starts_with('{');
    if text.contains("__defsec_metadata")
        || text.contains(['\u{85}', '\u{2028}', '\u{2029}', '\u{feff}'])
        || text.split('\r').skip(1).any(|s| !s.starts_with('\n'))
    {
        return None;
    }
    if json {
        // Trivy selects its JSON parser by content, even for .yaml. YAML flow syntax is broader.
        if !text.contains("apiVersion") || !text.contains("kind") {
            return None;
        }
        serde_json::from_str::<serde::de::IgnoredAny>(text).ok()?;
    }
    let options = granit_parser::options! {
        disallow_directives: true,
        strict_indentation: true,
        flow_nesting_limit: 64,
        block_nesting_limit: 64,
        block_scalar_eof_without_line_feed: true,
    };
    let mut tokens = Parser::new_from_str_with_options(text, options).map_while(|r| {
        *events = events.checked_sub(1)?;
        let (event, span) = r.ok()?;
        if event.anchor_id().is_some() || event.tag().is_some() {
            return None;
        }
        // Trivy unmarshals JSON numbers as uint64, unlike YAML integers and floats.
        if json
            && let Some((value, style)) = event.scalar()
            && style.is_plain()
            && value.starts_with(|c: char| c == '-' || c.is_ascii_digit())
            && value.contains(['-', '.', 'e', 'E'])
        {
            return None;
        }
        Some((event, span))
    });
    if !matches!(tokens.next()?.0, Event::StreamStart { .. }) {
        return None;
    }
    let mut docs = Vec::new();
    let mut safe = true;
    let mut private = BTreeSet::new();
    let mut lines = Vec::new();
    loop {
        let (event, span) = tokens.next()?;
        if matches!(event, Event::StreamEnd { .. }) {
            break;
        }
        let Event::DocumentStart { explicit, .. } = event else {
            return None;
        };
        if explicit {
            let rest = text.get(span.start.byte_offset()?..)?;
            if !rest.starts_with("---\n") && !rest.starts_with("---\r\n") {
                return None;
            }
        }
        *documents = documents.checked_sub(1)?;
        let first = tokens.next()?;
        let mut doc = node(&mut tokens, first, &mut lines, None, 0, json)?;
        if !matches!(tokens.next()?.0, Event::DocumentEnd { .. })
            || !doc["metadata"]["name"].is_string()
            || !doc["apiVersion"].is_string()
        {
            return None;
        }
        // Validate a copy: Trivy evaluates the numbers as written.
        validate(&mut doc.clone())?;
        if doc.get("data").is_some_and(Value::is_null) && doc["kind"] != "ConfigMap" {
            return None;
        }
        if doc["kind"] == "Secret" {
            doc.as_object_mut()?
                .retain(|k, _| matches!(k.as_str(), "apiVersion" | "kind" | "metadata"));
            doc["metadata"]
                .as_object_mut()?
                .retain(|k, _| matches!(k.as_str(), "name" | "namespace"));
            lines.clear();
        } else {
            locate(&mut doc, &mut lines.drain(..))?;
            if json {
                let start = doc["__defsec_metadata"].as_u64()?;
                doc["__defsec_metadata"] = serde_json::json!({"startline":start, "endline":text.trim_end().lines().count()});
            }
        }
        safe &= super::pods::source_context(&doc, &mut private)?;
        docs.push(doc);
    }
    (!docs.is_empty()).then_some((docs, safe, private))
}

#[test]
fn json_syntax_and_schema() {
    let source = r#"{"apiVersion":"apps/v1beta2","kind":"Deployment","metadata":{"name":"demo"},"spec":
{"template":{"spec":{"containers":[{"name":"app","image":"app:1"}]}}}}"#;
    let decode = |text: &str| parse(text, &mut 1000, &mut 1);
    let (docs, safe, _) = decode(source).unwrap();
    assert!(!safe);
    assert_eq!(docs[0]["apiVersion"], "apps/v1beta2");
    assert_eq!(docs[0]["spec"]["__defsec_metadata"], 2);
    assert!(decode(&source.replace("apps/v1beta2", "custom/v1beta2")).is_none());
    for name in [
        r#"'name'"#,
        r#""name":"first","na\u006de""#,
        r#""__defsec_metadata""#,
    ] {
        assert!(decode(&source.replace(r#""name""#, name)).is_none());
    }
    assert!(decode(&source.replace(r#""template":"#, r#""rollbackTo":{},"template":"#)).is_none());
    assert!(decode(&format!("{source}{{}}")).is_none());
    let flags = source.replace(
        r#""containers""#,
        r#""hostNetwork":true,"hostPID":false,"containers""#,
    );
    assert_eq!(
        decode(&flags).unwrap().0[0]["spec"]["template"]["spec"]["hostNetwork"],
        true
    );
    assert!(decode(&flags.replace("true", "1.5")).is_none());
}

#[test]
fn yaml_positions_and_fallback() {
    let source = "apiVersion: v1\nkind: Pod\nmetadata: {name: demo, labels: {version: 1.2.3}}\nspec:\n  containers:\n  - name: first\n    image: 'example:1'\n    securityContext:\n      runAsUser: 42\n";
    let decode = |text: &str| parse(text, &mut 1000, &mut 2);
    let (docs, safe, _) =
        decode(&format!("---\n{source}---\n{source}").replace('\n', "\r\n")).unwrap();
    assert!(safe);
    let container = &docs[1]["spec"]["containers"][0];
    assert_eq!(container["__defsec_metadata"], 17);
    assert_eq!(container["securityContext"]["__defsec_metadata"], 19);
    assert!(parse(source, &mut 8, &mut 1).is_none());
    assert!(parse(source, &mut 1000, &mut 0).is_none());
    for value in [
        "042",
        "!!int 42",
        "&uid 42",
        "*uid",
        "42\n      runAsUser: 0",
        "42\n      extra: true",
    ] {
        assert!(decode(&source.replace("42", value)).is_none());
    }
    assert!(decode(&source.replace("securityContext:", "__defsec_metadata:")).is_none());
    assert!(
        decode(&source.replace("42", &format!("{}{}", "[".repeat(80), "]".repeat(80)))).is_none()
    );
    assert!(decode(&format!("{source}---\nkind: [")).is_none());
}

#[test]
fn numbers_extensions_and_plugin_options() {
    let pod = "apiVersion: v1\nkind: Pod\nmetadata: {name: demo}\nspec:\n  securityContext: {runAsUser: 2.0e4}\n  containers:\n  - name: app\n    resources: {limits: {cpu: 0.5}}\n  volumes:\n  - {name: disk, fc: {lun: 0}}\n";
    let decode = |text: &str| parse(text, &mut 1000, &mut 2);
    let (docs, ..) = decode(pod).unwrap();
    assert_eq!(docs[0]["spec"]["securityContext"]["runAsUser"], 20000);
    assert_eq!(
        docs[0]["spec"]["containers"][0]["resources"]["limits"]["cpu"],
        0.5
    );
    assert!(docs[0]["spec"]["volumes"][0]["fc"].is_object());
    for (from, to) in [
        ("cpu: 0.5", "cpu: lots"),
        ("2.0e4", "0.5"),
        ("name: demo}", "name: demo, labels: {v: 1.10}}"),
        ("fc: {lun: 0}", "fc: legacy"),
        (
            "kind: Pod\nmetadata: {name: demo}\nspec:",
            "kind: Pod\nmetadata: {name: demo}\nspec:\n  unknown: 1",
        ),
    ] {
        assert!(decode(&pod.replace(from, to)).is_none(), "{to}");
    }
    let template = "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: demo}\nspec:\n  selector: {}\n  template:\n    spec:\n      containers: [{name: app}]\n      volumes: [{name: disk, scaleIO: {legacyOption: test}}]\n";
    assert!(decode(template).is_none());
    let monitor = "apiVersion: monitoring.coreos.com/v1\nkind: ServiceMonitor\nmetadata: {name: demo}\nspec: {endpoints: [{port: web}]}\n";
    assert!(decode(monitor).is_some());
    assert!(decode(&monitor.replace("endpoints", "jobLabel")).is_none());
    assert!(decode(&monitor.replace("[{port: web}]", "web")).is_none());
    assert!(decode(r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"a"},"spec":{"containers":[{"name":"a","resources":{"limits":{"cpu":0.5}}}]}}"#).is_none());
}

#[test]
fn validation_does_not_add_fields() {
    let class = "apiVersion: storage.k8s.io/v1\nkind: StorageClass\nmetadata: {name: demo}\nprovisioner: example.invalid/disk\n";
    let (docs, ..) = parse(class, &mut 1000, &mut 1).unwrap();
    assert!(docs[0].get("spec").is_none());
}
