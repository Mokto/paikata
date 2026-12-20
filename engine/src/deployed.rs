use crate::{Context, Report, sbom};
use anyhow::{Context as _, Result, ensure};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

fn digest(value: &str) -> Option<&str> {
    let value = match value.split_once("://") {
        Some(("docker-pullable" | "docker" | "containerd" | "cri-o", rest)) => rest,
        Some(_) => return None,
        None => value,
    };
    let id = match value.split_once('@') {
        Some((reference, id))
            if !reference.is_empty()
                && reference
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"./:_-".contains(&b)) =>
        {
            id
        }
        Some(_) => return None,
        None => value,
    };
    let hash = id.strip_prefix("sha256:")?;
    (hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
    .then_some(id)
}

fn identities(path: &Path) -> Result<BTreeSet<String>> {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Header {
        bom_format: String,
        #[serde(rename = "specVersion")]
        _spec_version: String,
        metadata: Value,
        #[serde(rename = "components")]
        _components: Vec<serde::de::IgnoredAny>,
    }
    let metadata = if path.metadata()?.len() <= 16 << 20 {
        let bytes = crate::evidence(path, 16 << 20)?;
        let header: Header = serde_json::from_slice(&bytes)?;
        ensure!(header.bom_format == "CycloneDX", "invalid inventory");
        header.metadata
    } else {
        sbom::read_metadata(path)?
    };
    let root = &metadata["component"];
    ensure!(root["type"] == "container", "expected container SBOM");
    let ids: BTreeSet<_> = root["properties"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| {
            matches!(
                p["name"].as_str(),
                Some(
                    "aquasecurity:trivy:RepoDigest"
                        | "aquasecurity:trivy:ImageID"
                        | "aquasecurity:trivy:Reference"
                )
            )
        })
        .filter_map(|p| p["value"].as_str())
        .chain(root["name"].as_str().filter(|s| s.contains('@')))
        .filter_map(digest)
        .map(str::to_owned)
        .collect();
    ensure!(!ids.is_empty(), "missing image digest");
    Ok(ids)
}

fn name(field: &Value) -> Option<&str> {
    field.as_str().filter(|s| {
        !s.is_empty()
            && s.len() <= 253
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'))
    })
}

#[derive(serde::Deserialize, Default)]
#[serde(from = "Value")]
struct Pod {
    implicit_kind: bool,
    complete: bool,
    containers: Vec<(String, String)>,
}

impl From<Value> for Pod {
    fn from(pod: Value) -> Self {
        let (Some(ns), Some(pod_name)) = (
            name(&pod["metadata"]["namespace"]),
            name(&pod["metadata"]["name"]),
        ) else {
            return Self::default();
        };
        let implicit_kind = pod["kind"].is_null();
        if !implicit_kind && pod["kind"] != "Pod" {
            return Self::default();
        }
        let mut result = Self {
            implicit_kind,
            complete: true,
            containers: Vec::new(),
        };
        for (spec, status) in [
            ("containers", "containerStatuses"),
            ("initContainers", "initContainerStatuses"),
            ("ephemeralContainers", "ephemeralContainerStatuses"),
        ] {
            let containers = &pod["spec"][spec];
            let states = &pod["status"][status];
            if containers.is_null() && states.is_null() && spec != "containers" {
                continue;
            }
            let mut pending = BTreeSet::new();
            for c in containers.as_array().into_iter().flatten() {
                if !name(&c["name"]).is_some_and(|n| pending.insert(n)) {
                    result.complete = false;
                }
            }
            if (spec == "containers" && pending.is_empty())
                || !containers.is_array()
                || (!states.is_null() && !states.is_array())
            {
                result.complete = false;
            }
            for state in states.as_array().into_iter().flatten() {
                let (Some(container), Some(id)) = (
                    name(&state["name"]),
                    state["imageID"].as_str().and_then(digest),
                ) else {
                    result.complete = false;
                    continue;
                };
                if !pending.remove(container) {
                    result.complete = false;
                    continue;
                }
                result
                    .containers
                    .push((id.to_owned(), format!("{ns}/{pod_name}/{container}")));
            }
            result.complete &= pending.is_empty();
        }
        result
    }
}

fn inventory(ctx: &Context, report: &mut Report) -> Result<bool> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PodList {
        #[serde(default, rename = "apiVersion")]
        _api_version: Value,
        kind: Value,
        #[serde(default)]
        metadata: Value,
        items: Vec<Pod>,
    }

    let bytes = fs::read(&ctx.input)?;
    let invalid = |_| anyhow::anyhow!("invalid PodList JSON");
    let (kind, metadata, items) = match serde_json::from_slice::<PodList>(&bytes) {
        // Serde also accepts positional arrays for structs, but only objects are PodLists.
        Ok(list) if bytes.trim_ascii_start().starts_with(b"{") => {
            (list.kind, list.metadata, Some(list.items))
        }
        Err(error) if !error.is_data() => return Err(invalid(error)),
        // Preserve last-wins duplicate fields and validate unknown fields, including strings.
        _ => {
            let mut list: Value = serde_json::from_slice(&bytes).map_err(invalid)?;
            ensure!(list.is_object(), "expected a PodList");
            let items = list
                .get_mut("items")
                .and_then(Value::as_array_mut)
                .map(|items| items.drain(..).map(Pod::from).collect());
            (list["kind"].take(), list["metadata"].take(), items)
        }
    };
    drop(bytes);
    ensure!(
        matches!(kind.as_str(), Some("PodList" | "List")),
        "expected a PodList"
    );
    let mut complete = metadata["continue"].is_null() || metadata["continue"] == "";
    for pod in items.context("missing PodList items")? {
        if pod.implicit_kind && kind == "List" {
            complete = false;
            continue;
        }
        complete &= pod.complete;
        for (id, container) in pod.containers {
            report
                .deployments
                .entry(format!("{}/{id}", ctx.target))
                .or_default()
                .insert(container);
        }
    }
    Ok(complete)
}

pub fn recheck(ctx: &Context, paths: &[PathBuf], report: &mut Report) -> Result<()> {
    let mut complete = inventory(ctx, report)?;
    let mut index = BTreeMap::new();
    for path in paths {
        let Some(file) = path.canonicalize().ok().filter(|p| p.is_file()) else {
            complete = false;
            continue;
        };
        let Ok(ids) = identities(&file) else {
            complete = false;
            continue;
        };
        for id in ids {
            let entry = index
                .entry(format!("{}/{id}", ctx.target))
                .or_insert(Some(file.clone()));
            if entry.as_ref() != Some(&file) {
                *entry = None;
            }
        }
    }
    for target in report.deployments.keys().cloned().collect::<Vec<_>>() {
        let Some(input) = index
            .get(&target)
            .and_then(Option::as_ref)
            .and_then(|p| p.to_str())
        else {
            complete = false;
            for scope in ["image", "license", "eol"] {
                report.fail(format!("{scope}:{target}"), crate::Reason::ExtractionFailed);
            }
            continue;
        };
        let image = Context {
            rust: Default::default(),
            python: Default::default(),
            cli: ctx.cli,
            target,
            input: input.into(),
        };
        let start = report.findings.len();
        sbom::analyze(&image, report, start, None)?;
    }
    if !complete {
        report.fail(ctx.scope("deployed"), crate::Reason::ExtractionFailed);
    }
    Ok(())
}

#[test]
fn pod_projection_preserves_list_kinds_and_partial_results() -> Result<()> {
    let file = tempfile::NamedTempFile::new()?;
    let ctx = Context {
        input: file.path().to_str().unwrap().into(),
        ..crate::fixture()
    };
    let read = |bytes: &[u8]| {
        fs::write(file.path(), bytes)?;
        let mut report = Report::new();
        inventory(&ctx, &mut report).map(|complete| (complete, report.deployments))
    };
    let id = format!("sha256:{}", "a".repeat(64));
    let mut pod = serde_json::json!({
        "metadata":{"namespace":"default","name":"first"},
        "spec":{"containers":[{"name":"app"}]},
        "status":{"containerStatuses":[{"name":"app","imageID":id}]}
    });
    let mut list = serde_json::json!({"items":[pod],"kind":"PodList"});
    let (complete, deployments) = read(&serde_json::to_vec(&list)?)?;
    assert!(complete);
    assert_eq!(
        deployments[&format!("repo/{id}")],
        BTreeSet::from(["default/first/app".into()])
    );
    list["kind"] = "List".into();
    assert_eq!(read(&serde_json::to_vec(&list)?)?, (false, BTreeMap::new()));
    pod["kind"] = "Pod".into();
    list["items"].as_array_mut().unwrap().push(pod);
    assert_eq!(read(&serde_json::to_vec(&list)?)?, (false, deployments));
    assert!(read(br#"[null,"PodList",null,[]]"#).is_err());
    assert!(read(br#"{"kind":"PodList","items":[],"other":"\uD800"}"#).is_err());
    assert!(read(br#"{"kind":"List","items":null,"items":[]}"#)?.0);
    Ok(())
}

#[test]
fn large_inventory_index_keeps_full_document_validation() -> Result<()> {
    let file = tempfile::NamedTempFile::new()?;
    let id = format!("sha256:{}", "a".repeat(64));
    let mut bytes = format!(
        r#"{{"bomFormat":"CycloneDX","specVersion":"1.7","metadata":null,"metadata":{{"component":{{"type":"container","name":"example@{id}"}}}},"components":"#
    ).into_bytes();
    bytes.resize(16 << 20, b' ');
    let mut read = |tail: &[u8]| {
        bytes.truncate(16 << 20);
        bytes.extend_from_slice(tail);
        fs::write(file.path(), &bytes)?;
        identities(file.path())
    };
    let expected = BTreeSet::from([id]);
    assert_eq!(read(br#"[{}],"dependencies":[]}"#)?, expected);
    assert_eq!(
        read(br#"null,"components":[],"dependencies":null}"#)?,
        expected
    );
    assert!(read(b"{}}").is_err());
    assert!(read(b"[]}{}").is_err());
    Ok(())
}

#[test]
fn only_image_ids_and_pinned_references_identify_a_container() {
    let id = format!("sha256:{}", "a".repeat(64));
    let other = format!("sha256:{}", "b".repeat(64));
    let doc = serde_json::json!({
        "bomFormat":"CycloneDX","specVersion":"1.7","components":[],
        "metadata":{"component":{"type":"container","name":"example:latest",
            "properties":[
                {"name":"aquasecurity:trivy:RepoDigest","value":format!("registry.invalid:5000/example@{id}")},
                {"name":"aquasecurity:trivy:DiffID","value":other}
            ]}}
    });
    let file = tempfile::NamedTempFile::new().unwrap();
    fs::write(file.path(), doc.to_string()).unwrap();
    assert_eq!(
        identities(file.path()).unwrap(),
        BTreeSet::from([id.clone()])
    );
    let mut invalid = doc;
    for value in [serde_json::json!({}), Value::Null] {
        invalid["components"] = value;
        fs::write(file.path(), invalid.to_string()).unwrap();
        assert!(identities(file.path()).is_err());
    }
    for invalid in [
        "@sha256:bad",
        "example:latest",
        &format!("https://example.invalid@{id}"),
        &format!("@{id}"),
        &format!("example@{id}x"),
    ] {
        assert_eq!(digest(invalid), None);
    }
}
