use super::{Package, native};
use crate::scanners::osv;
use serde_json::Value;
use std::collections::BTreeMap;

/// Whether a pod name, or `pod/subspec`, needs no escaping in a package URL.
pub(super) fn valid_name(name: &str) -> bool {
    name.len() <= 512
        && name
            .split('/')
            .all(|part| native::plain(&part.replace('+', "")))
}

pub(super) fn parse(text: &str, limit: usize) -> Option<Vec<Package>> {
    if text.lines().count() > 100_000 || text.bytes().any(|b| b != b'\n' && b.is_ascii_control()) {
        return None;
    }
    let data = osv::yaml(text)?;
    let pods = match data.as_object()?.get("PODS") {
        None | Some(Value::Null) => return Some(vec![]),
        Some(pods) => pods.as_array()?,
    };
    if pods.len() > limit {
        return None;
    }
    let mut versions = BTreeMap::new();
    let mut graph = Vec::new();
    let mut edges = 100_000usize;
    for pod in pods {
        let (pod, children) = match pod {
            Value::String(pod) => (pod, &[][..]),
            Value::Object(fields) if fields.len() == 1 => {
                let (pod, children) = fields.iter().next()?;
                (pod, children.as_array()?.as_slice())
            }
            _ => return None,
        };
        let (name, version) = pod.strip_suffix(')')?.split_once(" (")?;
        let children = children
            .iter()
            .map(|child| child.as_str()?.split_whitespace().next())
            .collect::<Option<Vec<_>>>()?;
        edges = edges.checked_sub(children.len())?;
        if !valid_name(name) || versions.insert(name, version).is_some() {
            return None;
        }
        graph.push((name, version, children));
    }
    graph
        .into_iter()
        .map(|(name, version, children)| {
            let deps = children
                .into_iter()
                .map(|child| match versions.get(child) {
                    Some(version) => format!("{child}@{version}"),
                    None => child.to_owned(),
                })
                .collect();
            native::package("cocoapods", name, version, None, deps)
        })
        .collect()
}

#[test]
fn pods_keep_subspecs_and_resolved_edges() {
    let lock = r#"PODS:
  - Alamofire (5.4.0)
  - Demo/Core (1.2.0):
    - Alamofire (~> 5.4)
    - "Kit/NSData+zlib (~> 8.1)"
    - Missing
  - "Kit/NSData+zlib (8.1.0)"

DEPENDENCIES:
  - Demo/Core (from `../demo`)

EXTERNAL SOURCES:
  Demo:
    :path: "../demo"

COCOAPODS: 1.16.2
"#;
    let packages = parse(lock, 3).unwrap();
    assert_eq!(packages.len(), 3);
    assert_eq!(packages[1].id.as_deref(), Some("Demo/Core@1.2.0"));
    assert_eq!(
        packages[1].metadata["DependsOn"],
        serde_json::json!(["Alamofire@5.4.0", "Kit/NSData+zlib@8.1.0", "Missing"])
    );
    assert_eq!(
        packages[1].metadata["Identifier"]["PURL"],
        "pkg:cocoapods/Demo@1.2.0#Core"
    );
    assert_eq!(
        packages[2].metadata["Identifier"]["PURL"],
        "pkg:cocoapods/Kit@8.1.0#NSData%2Bzlib"
    );
    assert!(parse("PODFILE CHECKSUM: 00\n", 1).unwrap().is_empty());
    for bad in [
        lock.replace("Alamofire (5.4.0)", "Alamofire"),
        lock.replace("Alamofire (5.4.0)", "Demo/Core (5.4.0)"),
        lock.replace("Alamofire (5.4.0)", "Ala mofire (5.4.0)"),
        lock.replace("    - Missing", "    - Missing: x"),
    ] {
        assert!(parse(&bad, 3).is_none(), "{bad}");
    }
    assert!(parse(lock, 2).is_none());
}
