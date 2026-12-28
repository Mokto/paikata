use crate::{Finding, deps::Relationships};
use serde::{Deserialize, Deserializer, Serialize, de};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

pub(crate) fn unique<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, T>, D::Error> {
    struct Map<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> de::Visitor<'de> for Map<T> {
        type Value = BTreeMap<String, T>;

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("unique package entries")
        }

        fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut entries = BTreeMap::new();
            while let Some((key, value)) = map.next_entry()? {
                if entries.len() >= 100_000 || entries.insert(key, value).is_some() {
                    return Err(de::Error::custom("too many or duplicate package entries"));
                }
            }
            Ok(entries)
        }
    }
    deserializer.deserialize_map(Map(std::marker::PhantomData))
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Direct,
    Transitive,
    #[default]
    Unknown,
}

#[derive(Clone, Default, Serialize)]
pub struct Dependency {
    pub kind: Kind,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub declared: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub path: Vec<String>,
}

pub fn store(bom: &mut Value, labels: &Relationships) {
    for app in bom["components"].as_array_mut().into_iter().flatten() {
        if app["type"] != "application" {
            continue;
        }
        let Some(rows) = app["name"].as_str().and_then(|name| labels.get(name)) else {
            continue;
        };
        if let Some(props) = app["properties"].as_array_mut() {
            for (relation, id) in rows {
                props.push(json!({"name":format!("paikata:dependency:{relation}"),"value":id}));
            }
        }
    }
}

fn properties(v: &Value) -> impl Iterator<Item = (&str, &str)> {
    v["properties"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| Some((p["name"].as_str()?, p["value"].as_str()?)))
}

struct Node<'a> {
    id: &'a str,
    name: String,
    version: &'a str,
}

fn node(v: &Value) -> Option<Node<'_>> {
    let name = v["name"].as_str()?;
    let group = v["group"].as_str().unwrap_or_default();
    let version = v["version"].as_str().unwrap_or_default();
    let id = properties(v)
        .find(|(k, _)| *k == "aquasecurity:trivy:PkgID")
        .map_or("", |(_, id)| id);
    let name = if group.is_empty() {
        name.to_owned()
    } else if v["purl"]
        .as_str()
        .is_some_and(|p| p.starts_with("pkg:maven/"))
    {
        format!("{group}:{name}")
    } else {
        format!("{group}/{name}")
    };
    if name.is_empty()
        || name.len() > 512
        || version.len() > 128
        || name.contains("//")
        || name.trim_start_matches('@').contains('@')
        || name.starts_with('/')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"@./_:+-".contains(&b))
        || !version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:+~-".contains(&b))
    {
        return None;
    }
    Some(Node { id, name, version })
}

#[cfg_attr(test, derive(Serialize))]
pub struct Link {
    #[cfg_attr(test, serde(rename = "ref"))]
    parent: String,
    #[cfg_attr(test, serde(rename = "dependsOn"))]
    children: Box<[String]>,
}

impl<'de> Deserialize<'de> for Link {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        let mut row = Value::deserialize(input)?;
        let Some(Value::String(parent)) = row.get_mut("ref").map(Value::take) else {
            return Err(de::Error::custom("expected dependency reference"));
        };
        let children = match row.get_mut("dependsOn").map(Value::take) {
            None | Some(Value::Null) => Box::default(),
            Some(Value::Array(values)) => values
                .into_iter()
                .filter_map(|v| match v {
                    Value::String(s) => Some(s),
                    _ => None,
                })
                .collect(),
            _ => return Err(de::Error::custom("expected dependency array")),
        };
        Ok(Self { parent, children })
    }
}

pub enum Children<'a> {
    Json(&'a [Value]),
    Saved(&'a [String]),
}

impl<'a> Children<'a> {
    pub fn iter(&self) -> impl Iterator<Item = &'a str> {
        let (json, saved): (&[Value], &[String]) = match self {
            Self::Json(rows) => (rows, &[]),
            Self::Saved(rows) => (&[], rows),
        };
        json.iter()
            .filter_map(Value::as_str)
            .chain(saved.iter().map(String::as_str))
    }
}

pub fn links<'a>(
    rows: &'a [Value],
    saved: &'a [Link],
) -> impl Iterator<Item = (&'a str, anyhow::Result<Children<'a>>)> {
    rows.iter()
        .filter_map(|row| {
            Some((
                row["ref"].as_str()?,
                crate::deps::list(row, "dependsOn").map(Children::Json),
            ))
        })
        .chain(
            saved
                .iter()
                .map(|link| (link.parent.as_str(), Ok(Children::Saved(&link.children)))),
        )
}

pub fn apply(bom: &Value, saved: &[Link], findings: &mut [Finding]) {
    let mut groups = HashMap::<_, Vec<_>>::new();
    for finding in findings {
        if finding.dependency.is_some()
            && let (Some(file), Some(package)) = (&finding.file, &finding.package)
        {
            groups.entry(file.as_str()).or_default().push((
                package.as_str(),
                finding.installed_version.as_deref(),
                &mut finding.dependency,
            ));
        }
    }
    if groups.is_empty() {
        return;
    }
    let mut nodes = HashMap::new();
    let mut apps = HashMap::new();
    let mut refs = HashSet::new();
    for v in bom["components"].as_array().into_iter().flatten() {
        let Some(key) = v["bom-ref"].as_str() else {
            continue;
        };
        if !refs.insert(key) {
            return;
        }
        if v["type"] == "application" {
            if let Some(name) = v["name"].as_str() {
                apps.entry(name)
                    .and_modify(|app| *app = None)
                    .or_insert(Some(v));
            }
        } else if v["type"] == "library"
            && let Some(n) = node(v)
        {
            nodes.insert(key, n);
        }
    }
    let mut graph = HashMap::new();
    let rows = bom["dependencies"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    for (key, edges) in links(rows, saved) {
        let mut children: Vec<_> = edges
            .unwrap_or(Children::Json(&[]))
            .iter()
            .filter(|k| nodes.contains_key(k))
            .collect();
        children.sort_unstable_by_key(|k| (&nodes[k].name, nodes[k].version));
        if graph.insert(key, children).is_some() {
            return;
        }
    }
    let root = &bom["metadata"]["component"];
    for (file, rows) in groups {
        let app = match apps.get(file) {
            Some(Some(app)) => *app,
            None if apps.is_empty() && root["type"] == "application" => root,
            _ => continue,
        };
        let Some(start) = app["bom-ref"].as_str() else {
            continue;
        };
        let mut labels = HashMap::new();
        let mut format = None;
        let mut routes = HashMap::new();
        let mut ambiguous = HashSet::new();
        for (key, value) in properties(app) {
            if key == "paikata:dependency:npm-path" {
                if value.len() <= 32 * 1024
                    && let Ok(route) = serde_json::from_str::<Vec<String>>(value)
                    && let Some(id) = route.last()
                {
                    routes
                        .entry(id.clone())
                        .and_modify(|v: &mut Vec<String>| v.clear())
                        .or_insert(route);
                }
            } else if key == "paikata:dependency:npm-ambiguous" {
                ambiguous.insert(value);
            } else if let Some(relation) = key.strip_prefix("paikata:dependency:") {
                labels
                    .entry(value)
                    .and_modify(|old| {
                        if *old != relation {
                            *old = "unknown"
                        }
                    })
                    .or_insert(relation);
            } else if key == "aquasecurity:trivy:Type" {
                format = Some(value);
            }
        }
        // Some Trivy formats flatten all packages under the application, including indirect ones.
        let trust_edges = labels.is_empty()
            && (format.is_none()
                || matches!(format, Some("npm" | "pnpm"))
                    && graph.get(start).is_some_and(|roots| {
                        roots
                            .iter()
                            .any(|id| graph.get(id).is_some_and(|children| !children.is_empty()))
                    }));
        let mut candidates = HashMap::new();
        let mut parents = HashMap::new();
        let mut queue = VecDeque::from([start]);
        let mut seen = HashSet::from([start]);
        while let Some(parent) = queue.pop_front() {
            for &key in graph.get(parent).into_iter().flatten() {
                if seen.insert(key) {
                    queue.push_back(key);
                    let n = &nodes[key];
                    for version in [Some(n.version), None] {
                        candidates
                            .entry((n.name.as_str(), version))
                            .and_modify(|v| *v = None)
                            .or_insert(Some(key));
                    }
                }
            }
        }
        let mut by_id = HashMap::new();
        if format == Some("npm") && !routes.is_empty() {
            for &key in &seen {
                if let Some(n) = nodes.get(key) {
                    by_id
                        .entry(n.id)
                        .and_modify(|v| *v = None)
                        .or_insert(Some(key));
                }
            }
        }
        let mut direct = if trust_edges {
            graph.get(start).cloned().unwrap_or_default()
        } else {
            seen.into_iter()
                .filter(|&key| key != start && labels.get(nodes[key].id) == Some(&"direct"))
                .collect()
        };
        direct.sort_unstable_by_key(|k| (&nodes[k].name, nodes[k].version));
        for key in direct {
            parents.insert(key, None);
            queue.push_back(key);
        }
        while let Some(parent) = queue.pop_front() {
            for &key in graph.get(parent).into_iter().flatten() {
                if let std::collections::hash_map::Entry::Vacant(slot) = parents.entry(key) {
                    slot.insert(Some(parent));
                    queue.push_back(key);
                }
            }
        }
        for (package, version, out) in rows {
            let Some(&Some(key)) = candidates.get(&(package, version)) else {
                continue;
            };
            if matches!(labels.get(nodes[key].id), Some(&"unknown" | &"root")) {
                continue;
            }
            let kind = match parents.get(key) {
                Some(None) => Kind::Direct,
                Some(Some(_)) => Kind::Transitive,
                None if labels.get(nodes[key].id) == Some(&"indirect") => Kind::Transitive,
                None => continue,
            };
            let mut path = Vec::new();
            let mut cursor = Some(key);
            while let Some(k) = cursor {
                let n = &nodes[k];
                if path.len() == 64
                    || n.version.is_empty()
                    || !parents.contains_key(k)
                    || format == Some("npm") && k != key && ambiguous.contains(n.id)
                {
                    path.clear();
                    break;
                }
                path.push(format!("{}@{}", n.name, n.version));
                cursor = parents[k];
            }
            path.reverse();
            if format == Some("npm")
                && kind == Kind::Transitive
                && let Some(route) = routes.get(nodes[key].id)
            {
                path.clear();
                let mut previous = None;
                for id in route.iter().take(64) {
                    let Some(&Some(k)) = by_id.get(id.as_str()) else {
                        break;
                    };
                    let n = &nodes[k];
                    if n.version.is_empty()
                        || !match previous {
                            None => parents.get(k) == Some(&None),
                            Some(parent) => graph.get(parent).is_some_and(|v| v.contains(&k)),
                        }
                    {
                        break;
                    }
                    path.push(format!("{}@{}", n.name, n.version));
                    previous = Some(k);
                }
                if previous != Some(key) || path.len() != route.len() {
                    path.clear();
                }
            }
            *out = Some(Dependency {
                kind,
                path,
                declared: out.as_ref().is_some_and(|d| d.declared),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(version: Option<&str>) -> Finding {
        Finding {
            scope: "deps:test".into(),
            package: Some("leaf".into()),
            file: Some("manifest".into()),
            installed_version: version.map(str::to_owned),
            dependency: Some(Dependency::default()),
            ..Default::default()
        }
        .identify("1.0")
    }

    fn component(name: &str, version: &str) -> Value {
        json!({"bom-ref":name,"name":name,"type":"library","version":version,
               "properties":[{"name":"aquasecurity:trivy:PkgID","value":format!("{name}@{version}")}]})
    }

    #[test]
    fn stable_shortest_path_survives_cycles_and_direct_wins() {
        let mut bom = json!({
            "metadata":{"component":{"type":"application","bom-ref":"root"}},
            "components":[component("z","1"),component("a","2"),component("leaf","1.0")],
            "dependencies":[{"ref":"root","dependsOn":["z","a"]},
                {"ref":"z","dependsOn":["leaf"]},{"ref":"a","dependsOn":["leaf"]},
                {"ref":"leaf","dependsOn":["a"]}]
        });
        let id = finding(Some("1.0")).fingerprint;
        let mut compact = bom.clone();
        let edges: Vec<Link> = serde_json::from_value(compact["dependencies"].take()).unwrap();
        for (inventory, saved) in [(&bom, &[][..]), (&compact, edges.as_slice())] {
            let mut rows = [finding(Some("1.0"))];
            apply(inventory, saved, &mut rows);
            let dep = rows[0].dependency.as_ref().unwrap();
            assert_eq!(dep.kind, Kind::Transitive);
            assert_eq!(dep.path, ["a@2", "leaf@1.0"]);
            rows[0].remediate();
            assert!(rows[0].remediation.contains("a@2"));
            assert!(rows[0].remediation.contains("No fixed version"));
        }
        bom["dependencies"][0]["dependsOn"] = json!(["leaf", "a", "z"]);
        let mut rows = [finding(Some("1.0"))];
        apply(&bom, &[], &mut rows);
        assert_eq!(rows[0].fingerprint, id);
        assert_eq!(rows[0].dependency.as_ref().unwrap().kind, Kind::Direct);
    }

    #[test]
    fn duplicate_npm_copies_keep_their_own_children_on_recheck() {
        let lock = br#"{"lockfileVersion":3,"packages":{
            "":{"dependencies":{"a":"1","z":"1"}},
            "node_modules/a":{"version":"1","dependencies":{"mid":"1"}},
            "node_modules/a/node_modules/mid":{"version":"1","dependencies":{"leaf":"2"}},
            "node_modules/a/node_modules/leaf":{"version":"2"},
            "node_modules/z":{"version":"1","dependencies":{"mid":"1"}},
            "node_modules/z/node_modules/mid":{"version":"1","dependencies":{"leaf":"1"}},
            "node_modules/leaf":{"version":"1.0"}
        }}"#;
        let mut bom = json!({
            "components":[{"type":"application","name":"manifest","bom-ref":"root",
                "properties":[{"name":"aquasecurity:trivy:Type","value":"npm"}]},
                component("a","1"),component("z","1"),component("mid","1"),component("leaf","1.0")],
            "dependencies":[{"ref":"root","dependsOn":["a","z"]},
                {"ref":"a","dependsOn":["mid"]},{"ref":"z","dependsOn":["mid"]},
                {"ref":"mid","dependsOn":["leaf"]}]
        });
        let direct = std::collections::BTreeSet::from(["a@1", "z@1"]);
        let mut labels: Vec<_> = direct
            .iter()
            .map(|id| ("direct".into(), id.to_string()))
            .collect();
        labels.extend(
            crate::upgrade::npm_routes(lock, &direct)
                .unwrap()
                .into_iter()
                .map(|v| ("npm-path".into(), v)),
        );
        store(
            &mut bom,
            &Relationships::from([("manifest".into(), labels)]),
        );
        let mut compact = bom.clone();
        let edges: Vec<Link> = serde_json::from_value(compact["dependencies"].take()).unwrap();
        for (inventory, saved) in [(&bom, &[][..]), (&compact, edges.as_slice())] {
            let mut rows = [finding(Some("1.0"))];
            apply(inventory, saved, &mut rows);
            assert_eq!(
                rows[0].dependency.as_ref().unwrap().path,
                ["z@1", "mid@1", "leaf@1.0"]
            );
            rows[0].remediate();
            assert!(rows[0].remediation.contains("Update z@1"));
        }
        bom["dependencies"][2]["dependsOn"] = json!([]);
        let mut rows = [finding(Some("1.0"))];
        apply(&bom, &[], &mut rows);
        assert!(rows[0].dependency.as_ref().unwrap().path.is_empty());
    }

    #[test]
    fn flat_inventory_is_not_proof_of_a_direct_dependency() {
        let mut bom = json!({
            "components":[{"type":"application","name":"manifest","bom-ref":"root",
                "properties":[{"name":"aquasecurity:trivy:Type","value":"gomod"}]},component("leaf","1.0")],
            "dependencies":[{"ref":"root","dependsOn":["leaf"]}]
        });
        let mut rows = [finding(Some("1.0"))];
        apply(&bom, &[], &mut rows);
        assert_eq!(rows[0].dependency.as_ref().unwrap().kind, Kind::Unknown);
        store(
            &mut bom,
            &Relationships::from([(
                "manifest".into(),
                vec![("indirect".into(), "leaf@1.0".into())],
            )]),
        );
        apply(&bom, &[], &mut rows);
        let dep = rows[0].dependency.as_ref().unwrap();
        assert_eq!(dep.kind, Kind::Transitive);
        assert!(dep.path.is_empty());
    }

    #[test]
    fn ambiguous_unversioned_matches_and_untrusted_paths_stay_unknown() {
        let mut second = component("leaf", "2");
        second["bom-ref"] = "other".into();
        let bom = json!({
            "metadata":{"component":{"type":"application","bom-ref":"root"}},
            "components":[component("leaf","1.0"),second,component("https://SENTINEL","1")],
            "dependencies":[{"ref":"root","dependsOn":["other","https://SENTINEL"]},
                {"ref":"https://SENTINEL","dependsOn":["leaf"]}]
        });
        let mut rows = [finding(Some("1.0")), finding(Some("2")), finding(Some("3"))];
        apply(&bom, &[], &mut rows);
        assert_eq!(rows[0].dependency.as_ref().unwrap().kind, Kind::Unknown);
        assert_eq!(rows[1].dependency.as_ref().unwrap().kind, Kind::Direct);
        assert_eq!(rows[2].dependency.as_ref().unwrap().kind, Kind::Unknown);
        assert!(!serde_json::to_string(&rows).unwrap().contains("SENTINEL"));
        let mut bom = bom;
        bom["dependencies"][0]["dependsOn"] = json!(["other", "leaf"]);
        let mut rows = [finding(None)];
        apply(&bom, &[], &mut rows);
        assert_eq!(rows[0].dependency.as_ref().unwrap().kind, Kind::Unknown);
    }
}
