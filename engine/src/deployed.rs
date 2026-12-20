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

fn inventory(ctx: &Context, report: &mut Report) -> Result<bool> {
    let pods: Value = serde_json::from_slice(&fs::read(&ctx.input)?)
        .map_err(|_| anyhow::anyhow!("invalid PodList JSON"))?;
    ensure!(
        matches!(pods["kind"].as_str(), Some("PodList" | "List")),
        "expected a PodList"
    );
    let mut complete = pods["metadata"]["continue"].is_null() || pods["metadata"]["continue"] == "";
    for pod in pods["items"].as_array().context("missing PodList items")? {
        let (Some(ns), Some(pod_name)) = (
            name(&pod["metadata"]["namespace"]),
            name(&pod["metadata"]["name"]),
        ) else {
            complete = false;
            continue;
        };
        if (pods["kind"] == "List" || !pod["kind"].is_null()) && pod["kind"] != "Pod" {
            complete = false;
            continue;
        }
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
                    complete = false;
                }
            }
            if (spec == "containers" && pending.is_empty())
                || !containers.is_array()
                || (!states.is_null() && !states.is_array())
            {
                complete = false;
            }
            for state in states.as_array().into_iter().flatten() {
                let (Some(container), Some(id)) = (
                    name(&state["name"]),
                    state["imageID"].as_str().and_then(digest),
                ) else {
                    complete = false;
                    continue;
                };
                if !pending.remove(container) {
                    complete = false;
                    continue;
                }
                report
                    .deployments
                    .entry(format!("{}/{id}", ctx.target))
                    .or_default()
                    .insert(format!("{ns}/{pod_name}/{container}"));
            }
            complete &= pending.is_empty();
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
        sbom::analyze(&image, report, start, Default::default())?;
    }
    if !complete {
        report.fail(ctx.scope("deployed"), crate::Reason::ExtractionFailed);
    }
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
