use super::{Match, Output, policy};
use k8s_openapi::{api::core::v1::PodSpec, apimachinery::pkg::apis::meta::v1::ObjectMeta};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, io::Read, path::Path, sync::LazyLock, time::Instant};

pub(super) fn scan(
    root: &Path,
    restricted: bool,
    minor: u8,
    deadline: Instant,
    output: &mut Output,
) -> Option<()> {
    let mut complete = true;
    let mut budget = Budget::new(deadline);
    let entries = walkdir::WalkDir::new(root)
        .follow_root_links(false)
        .into_iter()
        .filter_entry(|e| !e.file_type().is_dir() || e.file_name() != ".git");
    for (n, entry) in entries.enumerate() {
        let Ok(entry) = entry else {
            complete = false;
            continue;
        };
        if n >= 100_000 || entry.depth() > 128 || Instant::now() >= deadline {
            return None;
        }
        if entry.file_type().is_dir() {
            continue;
        }
        if entry.file_type().is_symlink() {
            output.incomplete = true;
            continue;
        }
        let path = entry.path();
        let relative = if path == root {
            path.file_name()?.to_str()?
        } else {
            if !entry
                .file_name()
                .to_str()?
                .rsplit_once('.')
                .is_some_and(|(_, ext)| {
                    ["yaml", "yml", "json"]
                        .iter()
                        .any(|e| ext.eq_ignore_ascii_case(e))
                })
            {
                continue;
            }
            path.strip_prefix(root).ok()?.to_str()?
        };
        complete &= budget
            .file(path, relative, Some((restricted, minor)), output)
            .is_some();
    }
    (complete && Instant::now() < deadline).then_some(())
}

pub(crate) fn nonroot_files(
    root: &Path,
    paths: &BTreeSet<&str>,
    deadline: Instant,
) -> BTreeSet<String> {
    let mut budget = Budget::new(deadline);
    let mut safe = BTreeSet::new();
    for &relative in paths {
        let path = root.join(relative);
        let mut output = Output::default();
        if !Path::new(relative).is_absolute()
            && path.starts_with(root)
            && budget.file(&path, relative, None, &mut output).is_some()
            && !output.incomplete
            && output.checked > 0
        {
            safe.insert(relative.to_owned());
        }
    }
    safe
}

struct Budget {
    bytes: u64,
    documents: usize,
    deadline: Instant,
}

impl Budget {
    fn new(deadline: Instant) -> Self {
        Self {
            bytes: 128 << 20,
            documents: 32_768,
            deadline,
        }
    }

    fn file(
        &mut self,
        path: &Path,
        relative: &str,
        admission: Option<(bool, u8)>,
        output: &mut Output,
    ) -> Option<()> {
        if Instant::now() >= self.deadline
            || relative.len() > 1024
            || path.canonicalize().ok()? != path
        {
            return None;
        }
        let (file, len) = crate::file_size(path).ok()?;
        if len > 16 << 20 {
            return None;
        }
        self.bytes = self.bytes.checked_sub(len)?;
        let mut text = String::new();
        file.take(len + 1).read_to_string(&mut text).ok()?;
        if text.len() as u64 != len {
            return None;
        }
        let mut start = 0;
        let mut number = 1;
        let mut offset = 0;
        for line in text.split_inclusive('\n').chain(["---"]) {
            if let Some(after) = line.strip_prefix("---") {
                if !after.trim().is_empty() && !after.trim_start().starts_with('#') {
                    return None;
                }
                if offset > start {
                    self.documents = self.documents.checked_sub(1)?;
                    if Instant::now() >= self.deadline {
                        return None;
                    }
                    let mut check = Document {
                        path: relative,
                        number,
                        admission,
                        output,
                    };
                    if !decode(&text[start..offset])
                        .is_some_and(|doc| doc.is_null() || check.object(&doc, 0, false).is_some())
                    {
                        output.incomplete = true;
                    }
                    number += 1;
                    start = offset + line.len();
                }
            }
            offset += line.len();
        }
        Some(())
    }
}

#[test]
fn nonroot_requires_a_complete_file() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let uid = "apiVersion: v1\nkind: Pod\nspec:\n  securityContext: {runAsUser: 1001}\n  containers: [{name: app}]\n";
    let mut paths = BTreeSet::from(["../positive.yaml", "link.yaml"]);
    for (name, body) in [
        ("positive.yaml", uid.to_owned()),
        (
            "mixed.yaml",
            format!("{uid}---\n{}", uid.replace("1001", "0")),
        ),
        (
            "init.yaml",
            format!("{uid}  initContainers: [{{name: init, securityContext: {{runAsUser: 0}}}}]"),
        ),
        (
            "debug.yaml",
            format!(
                "{uid}  ephemeralContainers: [{{name: debug, securityContext: {{runAsUser: 0}}}}]"
            ),
        ),
        ("unknown.yaml", format!("{uid}---\nkind: Unknown")),
        ("field.yaml", format!("{uid}  unknown: true")),
        ("invalid.yaml", format!("{uid}---\n[")),
        ("duplicate.yaml", format!("{uid}  containers: []")),
        ("missing.yaml", uid.replace("runAsUser: 1001", "")),
    ] {
        std::fs::write(root.join(name), body).unwrap();
        paths.insert(name);
    }
    std::os::unix::fs::symlink("positive.yaml", root.join("link.yaml")).unwrap();
    let safe = nonroot_files(
        &root,
        &paths,
        Instant::now() + std::time::Duration::from_secs(5),
    );
    assert_eq!(safe, BTreeSet::from(["positive.yaml".to_owned()]));
}

fn decode(text: &str) -> Option<Value> {
    // The Go helper's YAML 1.1 resolver turns these into numbers; serde-saphyr keeps strings.
    static INVALID_OCTAL: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"(?:^|[\s\[\{,:-])[+-]?0[0-9]*[89][0-9]*(?:$|[\s\]\},#])").unwrap()
    });
    if INVALID_OCTAL.is_match(text) || tab_separator(text) {
        return None;
    }
    // serde-saphyr resolves these words case-insensitively; Go accepts only
    // lowercase, capitalized or uppercase spellings and keeps the rest as strings.
    static MIXED: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"(?i-u)(?:^|[\s\[\{,:])(true|false|yes|no|off|on|null)\b").unwrap()
    });
    for capture in MIXED.captures_iter(text) {
        let word = capture[1].as_bytes();
        if !(word[1..].iter().all(u8::is_ascii_lowercase)
            || word.iter().all(u8::is_ascii_uppercase))
        {
            return None;
        }
    }
    let mut options = serde_saphyr::Options::default();
    options.with_snippet = false;
    options.merge_keys = serde_saphyr::MergeKeyPolicy::Merge;
    options.legacy_octal_numbers = true;
    options.reject_unsupported_tags = true;
    options.reject_tagged_field_names = true;
    let mut budget = serde_saphyr::Budget::default();
    budget.max_depth = 64;
    budget.flow_nesting_limit = 64;
    budget.max_nodes = 100_000;
    budget.max_aliases = 64;
    budget.max_anchors = 64;
    budget.max_recorded_anchor_bytes = 64 << 10;
    budget.max_inclusion_depth = 0;
    options.alias_limits.max_total_replayed_events = 512;
    options.alias_limits.max_alias_expansions_per_anchor = 16;
    options.budget = Some(budget);
    serde_saphyr::from_str_with_options(text, options).ok()
}

// Go's YAML parser rejects a tab after a block indicator; granit accepts it.
fn tab_separator(text: &str) -> bool {
    static TAB: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r"(?m)^ *(?:[-?] +)*[-?]\t").unwrap());
    TAB.is_match(text)
}

// Go decodes the workload envelope with encoding/json: keys match case-insensitively,
// the last non-null match wins and unrelated keys are ignored. PodSpec stays strict.
fn fold(value: &Value, fields: &[&str]) -> Option<Value> {
    let map = match value {
        Value::Object(map) => map,
        Value::Null => return Some(Value::Null),
        _ => return None,
    };
    let mut out = serde_json::Map::new();
    for (key, v) in map {
        if !key.is_ascii() {
            return None;
        }
        match fields.iter().find(|f| key.eq_ignore_ascii_case(f)) {
            Some(_) if v.is_null() => {}
            Some(field) => {
                out.insert((*field).to_owned(), v.clone());
            }
            None if !out.contains_key(key) => {
                out.insert(key.clone(), v.clone());
            }
            None => {}
        }
    }
    Some(Value::Object(out))
}

const OBJECT_META: [&str; 15] = [
    "name",
    "generateName",
    "namespace",
    "selfLink",
    "uid",
    "resourceVersion",
    "generation",
    "creationTimestamp",
    "deletionTimestamp",
    "deletionGracePeriodSeconds",
    "labels",
    "annotations",
    "ownerReferences",
    "finalizers",
    "managedFields",
];

// Match Go's JSON decoding of the YAML-converted PodSpec: null leaves a field unset
// and an integral float fits an integer.
fn normalize(value: &mut Value) -> bool {
    match value {
        Value::Object(map) => {
            map.retain(|_, v| !v.is_null());
            map.values_mut().all(normalize)
        }
        Value::Array(values) => values.iter_mut().all(normalize),
        Value::Number(n) => {
            if let Some(f) = n.as_f64().filter(|_| n.is_f64())
                && f.fract() == 0.0
                && f.abs() < 9.2e18
            {
                *value = (f as i64).into();
            }
            true
        }
        _ => true,
    }
}

fn quantity(value: &mut Value) -> bool {
    static GO: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(
            r"^[+-]?[0-9]*(?:\.[0-9]*)?(?:[numkMGTPE]|[KMGTPE]i|[eE][+-]?[0-9]{1,18})?$",
        )
        .unwrap()
    });
    match value {
        Value::Number(n) => {
            *value = n.to_string().into();
            true
        }
        Value::String(s) => !s.trim().is_empty() && GO.is_match(s.trim()),
        _ => false,
    }
}

// The generated OpenAPI type accepts any string for a quantity, but no number. Go
// accepts a JSON number or a string in its quantity grammar. Numbers become strings.
pub(crate) fn quantities(value: &mut Value) -> bool {
    match value {
        Value::Object(map) => map.iter_mut().all(|(k, v)| match (k.as_str(), v) {
            (
                "limits"
                | "requests"
                | "overhead"
                | "hard"
                | "used"
                | "capacity"
                | "max"
                | "min"
                | "default"
                | "defaultRequest"
                | "maxLimitRequestRatio",
                Value::Object(m),
            ) => m.values_mut().all(quantity),
            ("sizeLimit" | "divisor", v) => quantity(v),
            (_, v) => quantities(v),
        }),
        Value::Array(values) => values.iter_mut().all(quantities),
        _ => true,
    }
}

struct Document<'a> {
    path: &'a str,
    number: usize,
    admission: Option<(bool, u8)>,
    output: &'a mut Output,
}

fn field<'a>(object: &'a Value, key: &str) -> Option<&'a str> {
    match &object[key] {
        Value::Null => Some(""),
        value => value.as_str(),
    }
}

impl Document<'_> {
    fn object(&mut self, obj: &Value, item: usize, pod_list: bool) -> Option<()> {
        let obj = &fold(obj, &["kind", "apiVersion", "metadata", "items", "spec"])?;
        let mut kind = field(obj, "kind")?;
        let mut version = field(obj, "apiVersion")?;
        if pod_list {
            if !matches!(kind, "" | "Pod") {
                return None;
            }
            kind = "Pod";
            if version.is_empty() {
                version = "v1";
            }
        }
        let meta = &fold(&obj["metadata"], &["name", "namespace", "continue"])?;
        let name = field(meta, "name")?;
        let namespace = field(meta, "namespace")?;
        let more = field(meta, "continue")?;
        if !obj["items"].is_null() && !obj["items"].is_array() {
            return None;
        }
        let expected = match kind {
            "List" | "PodList" if item == 0 => {
                self.output.incomplete |= !more.is_empty();
                let mut complete = true;
                for (n, entry) in obj["items"].as_array()?.iter().enumerate() {
                    complete &= self.object(entry, n + 1, kind == "PodList").is_some();
                }
                return complete.then_some(());
            }
            "" | "List" | "PodList" => return None,
            "Pod" | "ReplicationController" => "v1",
            "Deployment" | "DaemonSet" | "ReplicaSet" | "StatefulSet" => "apps/v1",
            "Job" | "CronJob" => "batch/v1",
            "DeploymentConfig" if version == "v1" => "v1",
            "DeploymentConfig" => "apps.openshift.io/v1",
            _ => return self.admission.map(|_| ()),
        };
        if version != expected {
            return None;
        }
        let mut pod = match kind {
            "Pod" => obj.clone(),
            _ => {
                let spec = fold(&obj["spec"], &["template", "jobTemplate"])?;
                if kind == "CronJob" {
                    let job = fold(&spec["jobTemplate"], &["spec"])?;
                    fold(&job["spec"], &["template"])?["template"].clone()
                } else {
                    spec["template"].clone()
                }
            }
        };
        pod = fold(&pod, &["metadata", "spec"])?;
        if pod.is_null() {
            return None;
        }
        pod["metadata"] = fold(&pod["metadata"], &OBJECT_META)?;
        for key in ["annotations", "labels"] {
            // Go stores a null map value as the empty string.
            if let Some(map) = pod["metadata"].get_mut(key).and_then(Value::as_object_mut) {
                for v in map.values_mut().filter(|v| v.is_null()) {
                    *v = Value::from("");
                }
            }
        }
        if !normalize(&mut pod["spec"]) || !quantities(&mut pod["spec"]) {
            return None;
        }
        if !pod["metadata"].is_null() {
            ObjectMeta::deserialize(&pod["metadata"]).ok()?;
        }
        let pod = &pod;
        let mut unknown = false;
        let spec: PodSpec = serde_ignored::deserialize(&pod["spec"], |_| unknown = true).ok()?;
        if spec.containers.is_empty()
            || self.output.checked >= 32_768
            || self.output.findings.len() > 100_000
        {
            return None;
        }
        self.output.checked += 1;
        self.output.incomplete |= unknown;
        let Some((restricted, minor)) = self.admission else {
            return policy::nonroot(&pod["spec"]).then_some(());
        };
        // Unknown fields invalidate coverage, but recognized PodSpec fields can still violate policy.
        let normalized;
        let pod = if unknown {
            normalized = serde_json::json!({"metadata":pod["metadata"], "spec":spec});
            &normalized
        } else {
            pod
        };
        let ids = policy::evaluate(pod, restricted, minor);
        if !ids.is_empty() {
            let resource = format!(
                "{:x}",
                Sha256::digest(format!("{kind}\0{namespace}\0{name}"))
            );
            self.output
                .findings
                .extend(ids.into_iter().map(|(_, rule)| Match {
                    path: self.path.into(),
                    rule: rule.into(),
                    resource: resource.clone(),
                    document: self.number,
                    item,
                }));
        }
        Some(())
    }
}
