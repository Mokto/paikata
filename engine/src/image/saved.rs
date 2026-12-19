use super::{
    encode, licensing,
    os::{Inventory, Os, Package},
    versions,
};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

fn text<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key)?
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 4096)
}

fn properties(component: &Value) -> Option<HashMap<&str, &str>> {
    let mut fields = HashMap::new();
    for p in component["properties"].as_array()? {
        let key = text(p, "name")?.strip_prefix("aquasecurity:trivy:")?;
        if p.as_object()?.len() != 2 || fields.insert(key, text(p, "value")?).is_some() {
            return None;
        }
    }
    Some(fields)
}

fn package(c: &Value, inventory: &Inventory) -> Option<Package> {
    let mut props = properties(c)?;
    let name = text(c, "name")?;
    let version = text(c, "version")?;
    let id = props.remove("PkgID")?;
    let url = text(c, "purl")?;
    if c["type"] != "library"
        || text(c, "bom-ref")? != url
        || id != format!("{name}@{version}")
        || props.remove("PkgType")? != inventory.os.family
        || c.as_object()?.keys().any(|key| {
            !matches!(
                key.as_str(),
                "type"
                    | "bom-ref"
                    | "name"
                    | "version"
                    | "purl"
                    | "properties"
                    | "supplier"
                    | "hashes"
                    | "licenses"
            )
        })
    {
        return None;
    }
    let mut pkg = Package {
        id: id.into(),
        name: name.into(),
        arch: url
            .split_once('?')?
            .1
            .split('&')
            .find_map(|s| s.strip_prefix("arch="))
            .unwrap_or_default()
            .into(),
        src_name: props.remove("SrcName")?.into(),
        src_version: props.remove("SrcVersion")?.into(),
        src_release: props.remove("SrcRelease").unwrap_or_default().into(),
        src_epoch: props.remove("SrcEpoch").unwrap_or("0").parse().ok()?,
        layer_digest: props.remove("LayerDigest").unwrap_or_default().into(),
        layer_diff_id: props.remove("LayerDiffID")?.into(),
        ..Default::default()
    };
    if inventory.os.family == "alpine" {
        pkg.version = version.into();
    } else {
        let v = versions::Deb::parse(version)??;
        pkg.version = v.upstream;
        pkg.epoch = v.epoch;
        pkg.release = v.revision;
        pkg.third_party = Some(match props.remove("RepositoryClass")? {
            "official" => false,
            "third-party" => true,
            _ => return None,
        });
    }
    if pkg.full_version() != version || encode::purl(inventory, &pkg) != url {
        return None;
    }
    if let Some(supplier) = c.get("supplier") {
        if supplier.as_object()?.len() != 1 {
            return None;
        }
        pkg.maintainer = text(supplier, "name")?.into();
    }
    if let Some(hashes) = c.get("hashes") {
        let [hash] = hashes.as_array()?.as_slice() else {
            return None;
        };
        let (alg, prefix, source) = match (inventory.os.family.as_str(), text(hash, "alg")?) {
            ("alpine", "SHA-1") => ("SHA-1", "sha1", "apk-installed-db"),
            ("alpine", "MD5") => ("MD5", "md5", "apk-installed-db"),
            ("debian" | "ubuntu", "SHA-256") => ("SHA-256", "sha256", "dpkg-available-sha256"),
            _ => return None,
        };
        let value = text(hash, "content")?;
        if hash.as_object()?.len() != 2
            || props.remove("SourcedDigest")? != format!("{source}:{prefix}:{value}")
        {
            return None;
        }
        pkg.digest = Some((alg, value.into(), source));
    }
    pkg.licenses = choices(c)?;
    props.is_empty().then_some(pkg)
}

fn choices(c: &Value) -> Option<Vec<String>> {
    let mut names = Vec::new();
    if let Some(licenses) = c.get("licenses") {
        let choices = licenses.as_array()?;
        for choice in choices {
            if choice.as_object()?.len() != 1 {
                return None;
            }
            let license = &choice["license"];
            let value = if let Some(expr) = text(choice, "expression") {
                (!expr.starts_with(licensing::TEXT)).then(|| expr.to_owned())?
            } else if license.as_object()?.len() != 1 {
                return None;
            } else if let Some(name) = text(license, "name") {
                (!name.starts_with(licensing::TEXT))
                    .then(|| format!("{}{name}", licensing::TEXT))?
            } else {
                text(license, "id")
                    .filter(|s| !s.starts_with(licensing::TEXT))?
                    .into()
            };
            names.push(value);
        }
    }
    Some(names)
}

struct Node<'a> {
    name: &'a str,
    version: &'a str,
    path: &'a str,
    licenses: Vec<String>,
}

fn node(c: &Value) -> Option<Node<'_>> {
    let props = properties(c)?;
    let (name, version) = props.get("PkgID")?.rsplit_once('@')?;
    let path = *props.get("FilePath")?;
    let url = text(c, "purl")?;
    let id = text(c, "bom-ref")?;
    let [hash] = c["hashes"].as_array()?.as_slice() else {
        return None;
    };
    let digest = text(hash, "content")?;
    let (group, base) = name
        .split_once('/')
        .map_or((None, name), |(g, n)| (Some(g), n));
    if c["type"] != "library"
        || c.as_object()?.len()
            != 7 + usize::from(group.is_some()) + usize::from(c.get("licenses").is_some())
        || !crate::deps::valid_node_name(name)
        || c.get("group").and_then(Value::as_str) != group
        || text(c, "name")? != base
        || text(c, "version")? != version
        || !version.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        || semver::Version::parse(version).is_err()
        || url != format!("pkg:npm/{}@{version}", name.replace('@', "%40"))
        || (id != url && !uuid_ref(id))
        || props.len() != 5 + usize::from(props.contains_key("LayerDigest"))
        || props.get("PkgType")? != &"node-pkg"
        || !props.contains_key("LayerDiffID")
        || !path.ends_with("/package.json")
        || path.contains('\\')
        || path.chars().any(char::is_control)
        || path.split('/').any(|p| matches!(p, "" | "." | ".."))
        || hash.as_object()?.len() != 2
        || hash["alg"] != "SHA-1"
        || digest.len() != 40
        || !digest.bytes().all(|b| b.is_ascii_hexdigit())
        || *props.get("SourcedDigest")? != format!("file-content:sha1:{digest}")
    {
        return None;
    }
    Some(Node {
        name,
        version,
        path,
        licenses: choices(c)?,
    })
}

fn uuid_ref(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            14 => b == b'4',
            19 => b"89ab".contains(&b),
            _ => b.is_ascii_hexdigit() && !b.is_ascii_uppercase(),
        })
}

fn decode(bom: &Value) -> Option<(Inventory, Vec<Node<'_>>)> {
    let root = &bom["metadata"]["component"];
    if root["type"] != "container" || bom["specVersion"] != "1.7" || bom["bomFormat"] != "CycloneDX"
    {
        return None;
    }
    let components = bom["components"].as_array()?;
    if !(2..=50_001).contains(&components.len()) {
        return None;
    }
    let os = components
        .iter()
        .find(|c| c["type"] == "operating-system")?;
    let family = text(os, "name")?;
    let fields = properties(os)?;
    if os.as_object()?.len() != 5
        || fields.len() != 2
        || !matches!(family, "debian" | "ubuntu" | "alpine")
        || fields.get("Type")? != &family
        || fields.get("Class")? != &"os-pkgs"
    {
        return None;
    }
    let mut sizes = root["properties"]
        .as_array()?
        .iter()
        .filter(|p| p["name"] == "aquasecurity:trivy:Size");
    let mut inventory = Inventory {
        size: text(sizes.next()?, "value")?.parse().ok()?,
        os: Os {
            family: family.into(),
            name: text(os, "version")?.into(),
        },
        packages: Vec::new(),
    };
    let root_ref = text(root, "bom-ref")?;
    let os_ref = text(os, "bom-ref")?;
    if sizes.next().is_some() || root_ref == os_ref {
        return None;
    }
    let mut edges = HashMap::new();
    let mut remaining = 100_000usize;
    let links = bom["dependencies"].as_array()?;
    if links.len() != components.len() + 1 {
        return None;
    }
    for row in links {
        let children = row["dependsOn"].as_array()?;
        remaining = remaining.checked_sub(children.len())?;
        if row.as_object()?.len() != 2 || edges.insert(text(row, "ref")?, children).is_some() {
            return None;
        }
    }
    let mut direct = HashSet::new();
    for child in edges.remove(root_ref)? {
        if !direct.insert(child.as_str()?) {
            return None;
        }
    }
    if !direct.remove(os_ref) {
        return None;
    }
    inventory
        .packages
        .reserve((components.len() - 1).checked_sub(direct.len())?);
    let mut nodes = Vec::with_capacity(direct.len());
    let mut paths = HashSet::new();
    let top = edges.remove(os_ref)?;
    let mut ids = HashMap::new();
    let mut unique = HashSet::new();
    let mut id_bytes = 16usize << 20;
    for c in components {
        if c["type"] == "operating-system" {
            if text(c, "bom-ref")? != os_ref {
                return None;
            }
            continue;
        }
        let id = text(c, "bom-ref")?;
        if direct.remove(id) {
            let pkg = node(c)?;
            if !edges.remove(id)?.is_empty() || !paths.insert(pkg.path) {
                return None;
            }
            nodes.push(pkg);
            continue;
        }
        let pkg = package(c, &inventory)?;
        if ids.insert(id, inventory.packages.len()).is_some() || !unique.insert(pkg.id.clone()) {
            return None;
        }
        inventory.packages.push(pkg);
    }
    if !direct.is_empty()
        || ids.is_empty()
        || ids.len() + nodes.len() + 1 != components.len()
        || ids.contains_key(root_ref)
        || ids.contains_key(os_ref)
    {
        return None;
    }
    let mut roots = vec![true; ids.len()];
    for (&key, &i) in &ids {
        let mut seen = HashSet::new();
        for child in edges.remove(key)? {
            let j = *ids.get(child.as_str()?)?;
            if !seen.insert(j) {
                return None;
            }
            roots[j] = false;
            id_bytes = id_bytes.checked_sub(inventory.packages[j].id.len())?;
            let id = inventory.packages[j].id.clone();
            inventory.packages[i].depends_on.push(id);
        }
    }
    for child in top {
        let i = *ids.get(child.as_str()?)?;
        if !std::mem::take(&mut roots[i]) {
            return None;
        }
    }
    (edges.is_empty() && !roots.contains(&true)).then_some((inventory, nodes))
}

#[derive(Debug, Default, PartialEq)]
pub(crate) struct SavedLicenses {
    pub os: Vec<Value>,
    pub node: Vec<Value>,
}

pub(crate) fn saved_licenses(bom: &Value, bytes: &[u8]) -> Option<SavedLicenses> {
    let meta = &bom["metadata"];
    let root = &meta["component"];
    if bom.as_object()?.len() != 9
        || bom["version"] != 1
        || !bom["$schema"].is_string()
        || !bom["serialNumber"].is_string()
        || !bom["vulnerabilities"].as_array()?.is_empty()
        || meta.as_object()?.len() != 3
        || !meta["timestamp"].is_string()
        || !meta["tools"]["components"].is_array()
        || root.as_object()?.len() != 4
        || text(root, "name").is_none()
        || !crate::deps::same_json_tokens(bom, bytes)
    {
        return None;
    }
    let (inventory, mut nodes) = decode(bom)?;
    let mut packages = inventory.packages;
    packages.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    if packages.windows(2).any(|p| p[0].name == p[1].name) {
        return None;
    }
    // Trivy compares version strings lexically, then breaks equal package IDs by install path.
    nodes.sort_unstable_by_key(|pkg| (pkg.name, pkg.version, pkg.path));
    let mut results = SavedLicenses::default();
    let mut remaining = 1usize << 20;
    let mut entries = 16_384usize;
    let mut classify = |rows: &mut Vec<Value>, package: &str, licenses: &[String]| {
        let mut seen = HashSet::new();
        for license in licenses {
            let name = license.strip_prefix(licensing::TEXT).unwrap_or(license);
            if name.trim().is_empty() || !seen.insert(name) {
                return None;
            }
            entries = entries.checked_sub(1)?;
            remaining = remaining.checked_sub(name.len() + package.len())?;
            rows.push(licensing::result(package, name)?);
        }
        Some(())
    };
    for pkg in packages {
        if !pkg
            .name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+._-".contains(&b))
        {
            return None;
        }
        classify(&mut results.os, &pkg.name, &pkg.licenses)?;
    }
    for pkg in nodes {
        classify(&mut results.node, pkg.name, &pkg.licenses)?;
    }
    Some(results)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn round_trip(bom: &Value) {
        let (inv, nodes) = decode(bom).unwrap();
        assert!(nodes.is_empty());
        let root = &bom["metadata"]["component"];
        let components = bom["components"].as_array().unwrap();
        let os = components
            .iter()
            .find(|c| c["type"] == "operating-system")
            .unwrap();
        let (licenses, _) = encode::licenses(&inv).unwrap();
        let (mut output, mut graph) = encode::graph(
            &inv,
            &licenses,
            text(root, "bom-ref").unwrap(),
            text(os, "bom-ref").unwrap(),
            &mut std::io::empty(),
        )
        .unwrap();
        let mut original = components.clone();
        let mut edges = bom["dependencies"].as_array().unwrap().clone();
        for list in [&mut original, &mut output] {
            list.sort_by(|a, b| a["bom-ref"].as_str().cmp(&b["bom-ref"].as_str()));
            for c in list {
                c["properties"]
                    .as_array_mut()
                    .unwrap()
                    .sort_by_cached_key(Value::to_string);
            }
        }
        for list in [&mut edges, &mut graph] {
            list.sort_by(|a, b| a["ref"].as_str().cmp(&b["ref"].as_str()));
            for e in list {
                e["dependsOn"]
                    .as_array_mut()
                    .unwrap()
                    .sort_by(|a, b| a.as_str().cmp(&b.as_str()));
            }
        }
        assert_eq!(original.len(), output.len());
        for (i, (a, b)) in original.iter().zip(output).enumerate() {
            assert!(
                a == &b,
                "component {i} changed: {:?}",
                a.as_object()
                    .unwrap()
                    .keys()
                    .filter(|k| a[*k] != b[*k])
                    .collect::<Vec<_>>()
            );
        }
        assert!(edges == graph, "graph changed");
    }

    fn os_bom() -> Value {
        let mut inv = Inventory {
            os: Os {
                family: "ubuntu".into(),
                name: "24.04".into(),
            },
            size: 1024,
            packages: vec![Package {
                id: "libfoo@1:2.0-3".into(),
                name: "libfoo".into(),
                version: "2.0".into(),
                release: "3".into(),
                epoch: 1,
                src_name: "foo".into(),
                src_version: "1.9".into(),
                src_release: "4".into(),
                src_epoch: 2,
                layer_diff_id: "layer".into(),
                layer_digest: "blob".into(),
                arch: "amd64".into(),
                third_party: Some(false),
                digest: Some(("SHA-256", "ab".repeat(32), "dpkg-available-sha256")),
                licenses: vec!["MIT".into(), "text://Example terms".into()],
                ..Default::default()
            }],
        };
        let mut parent = inv.packages[0].clone();
        parent.name = "foo".into();
        parent.licenses = vec!["MIT OR Apache-2.0".into()];
        parent.id = "foo@1:2.0-3".into();
        parent.depends_on.push(inv.packages[0].id.clone());
        inv.packages.push(parent);
        let (choices, _) = encode::licenses(&inv).unwrap();
        let (components, edges) =
            encode::graph(&inv, &choices, "root", "os", &mut std::io::empty()).unwrap();
        let mut b = json!({"bomFormat":"CycloneDX", "specVersion":"1.7", "metadata":{"component":{
            "type":"container", "bom-ref":"root", "properties":[crate::deps::property("Size", "1024")] }},
            "components":components, "dependencies":edges});
        b["version"] = json!(1);
        b["vulnerabilities"] = json!([]);
        b["serialNumber"] = json!("urn:uuid:11111111-2222-4333-8444-555555555555");
        b["$schema"] = json!("http://cyclonedx.org/schema/bom-1.7.schema.json");
        b["metadata"]["timestamp"] = json!("2026-01-01T00:00:00Z");
        b["metadata"]["tools"] = json!({"components":[]});
        b["metadata"]["component"]["name"] = json!("fixture");
        b
    }

    fn licenses(bom: &Value) -> Option<SavedLicenses> {
        saved_licenses(bom, &serde_json::to_vec_pretty(bom).unwrap())
    }

    #[test]
    fn node_installs_keep_lexical_version_and_path_order() {
        let mut b = os_bom();
        let digest = "ab".repeat(20);
        for (i, (version, path, license)) in [
            ("2.0.0", "z", "MIT"),
            ("2.0.0", "a", "ISC"),
            ("10.0.0", "b", "Apache-2.0"),
        ]
        .into_iter()
        .enumerate()
        {
            let id = format!("11111111-2222-4333-8444-{i:012}");
            let component = json!({
                "type":"library", "bom-ref":id, "group":"@demo", "name":"x", "version":version,
                "purl":format!("pkg:npm/%40demo/x@{version}"),
                "hashes":[{"alg":"SHA-1","content":digest}], "licenses":[{"license":{"id":license}}],
                "properties":[crate::deps::property("PkgType","node-pkg"),
                    crate::deps::property("PkgID",&format!("@demo/x@{version}")),
                    crate::deps::property("FilePath",&format!("{path}/package.json")),
                    crate::deps::property("LayerDiffID","layer"),
                    crate::deps::property("SourcedDigest",&format!("file-content:sha1:{digest}"))]
            });
            b["components"].as_array_mut().unwrap().push(component);
            let edges = b["dependencies"].as_array_mut().unwrap();
            let root = edges.iter_mut().find(|e| e["ref"] == "root").unwrap();
            root["dependsOn"].as_array_mut().unwrap().push(json!(id));
            edges.push(json!({"ref":id,"dependsOn":[]}));
        }
        let rows = licenses(&b).unwrap();
        assert_eq!(rows.os, licenses(&os_bom()).unwrap().os);
        assert!(rows.node.iter().all(|l| l["PkgName"] == "@demo/x"));
        assert_eq!(
            rows.node
                .iter()
                .map(|l| l["Name"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["Apache-2.0", "ISC", "MIT"]
        );
        b["components"].as_array_mut().unwrap().reverse();
        assert_eq!(licenses(&b).unwrap(), rows);
        for (pointer, value) in [
            ("/components/0/group", json!("@other")),
            ("/components/0/properties/0/value", json!("python-pkg")),
            ("/components/0/properties/2/value", json!("a/package.json")),
            ("/components/0/hashes/0/content", json!("cd".repeat(20))),
            (
                "/components/0/licenses/0/license",
                json!({"id":"MIT","name":"ISC"}),
            ),
        ] {
            let mut bad = b.clone();
            *bad.pointer_mut(pointer).unwrap() = value;
            assert!(licenses(&bad).is_none(), "{pointer}");
        }
        b["dependencies"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap()["dependsOn"] = json!(["os"]);
        assert!(licenses(&b).is_none());
    }

    #[test]
    fn preserves_package_identity_and_declines_ambiguous_graphs() {
        let mut b = os_bom();
        let rows = licenses(&b).unwrap();
        assert_eq!(rows.os.len(), 3);
        assert!(rows.node.is_empty());
        assert!(
            rows.os
                .iter()
                .any(|r| r["Name"] == "Example terms" && r["Category"] == "unknown")
        );
        assert!(
            rows.os
                .iter()
                .any(|r| r["Name"] == "MIT OR Apache-2.0" && r["Severity"] == "LOW")
        );
        let compact = serde_json::to_string(&b).unwrap();
        let spaced = format!(" \n{}\t\r\n", compact.replace("\":", "\" \t: \r\n"));
        for input in [&compact, &spaced] {
            let parsed = serde_json::from_str(input).unwrap();
            assert_eq!(saved_licenses(&parsed, input.as_bytes()).unwrap(), rows);
        }
        let duplicate = compact.replacen(r#""id":"MIT""#, r#""id":"ISC", "id":"MIT""#, 1);
        let parsed = serde_json::from_str(&duplicate).unwrap();
        assert_eq!(parsed, b);
        assert!(saved_licenses(&parsed, duplicate.as_bytes()).is_none());
        let mut bad = b.clone();
        bad["metadata"]["component"]["licenses"] = json!([{"license":{"id":"MIT"}}]);
        assert!(licenses(&bad).is_none());
        round_trip(&b);
        b["components"].as_array_mut().unwrap().reverse();
        b["dependencies"].as_array_mut().unwrap().reverse();
        round_trip(&b);
        for key in ["components", "dependencies"] {
            let mut bad = b.clone();
            bad[key].as_array_mut().unwrap().push(b[key][0].clone());
            assert!(decode(&bad).is_none());
        }
        assert_eq!(licenses(&b).unwrap(), rows);
        for choices in [
            json!([{"license":{"id":"MIT"}},{"license":{"id":"MIT"}}]),
            json!([{"license":{"name":"licence privée"}}]),
            json!([{"license":{"id":"text://MIT"}}]),
            json!([{"license":{"name":"text://MIT"}}]),
            json!([{"expression":"text://MIT"}]),
            json!([{"license":{"name":"Example", "id":"MIT"}}]),
        ] {
            let mut bad = b.clone();
            bad["components"][0]["licenses"] = choices;
            assert!(licenses(&bad).is_none());
        }
        let mut bad = b.clone();
        bad["components"][0]["type"] = json!("application");
        assert!(decode(&bad).is_none());
        let mut bad = b.clone();
        bad["components"][0]["version"] = json!("2.0");
        assert!(decode(&bad).is_none());
        b["dependencies"][0]["dependsOn"] = json!(["missing"]);
        assert!(decode(&b).is_none());
    }

    #[test]
    #[ignore = "requires a directory of saved OS image inventories"]
    fn saved_image_panel() {
        let dir = std::env::var("PAIKATA_IMAGE_INVENTORIES").unwrap();
        let reference: Option<Value> = std::env::var_os("PAIKATA_IMAGE_LICENSES").map(|file| {
            serde_json::from_slice(&crate::evidence(std::path::Path::new(&file), 16 << 20).unwrap())
                .unwrap()
        });
        let mut n = 0;
        for file in std::fs::read_dir(dir).unwrap() {
            let file = file.unwrap();
            let bytes = crate::evidence(&file.path(), 16 << 20).unwrap();
            let bom = serde_json::from_slice(&bytes).unwrap();
            round_trip(&bom);
            if let Some(expected) = &reference {
                let actual = saved_licenses(&bom, &bytes)
                    .unwrap()
                    .os
                    .into_iter()
                    .map(|row| {
                        ["PkgName", "Name", "Category", "Severity"]
                            .map(|key| row[key].as_str().unwrap().to_owned())
                    })
                    .collect::<Vec<_>>();
                assert!(
                    expected[file.file_name().to_str().unwrap()] == json!(actual),
                    "licence rows changed for inventory {n}"
                );
            }
            n += 1;
        }
        assert!(n > 0);
        eprintln!("{n} inventories round-tripped");
        if let Some(dir) = std::env::var_os("PAIKATA_MIXED_INVENTORIES") {
            let mut accepted = 0;
            let mut declined = 0;
            for file in std::fs::read_dir(dir).unwrap() {
                let file = file.unwrap();
                let bytes = crate::evidence(&file.path(), 16 << 20).unwrap();
                let bom = serde_json::from_slice(&bytes).unwrap();
                let expected = reference
                    .as_ref()
                    .and_then(|r| r.get(file.file_name().to_str().unwrap()));
                let Some(rows) = saved_licenses(&bom, &bytes) else {
                    assert!(expected.is_none());
                    declined += 1;
                    continue;
                };
                assert!(!rows.node.is_empty());
                if let Some(expected) = expected {
                    let mut actual = Vec::new();
                    for (target, group) in [("OS Packages", rows.os), ("Node.js", rows.node)] {
                        for row in group {
                            actual.push(json!([
                                target,
                                row["PkgName"],
                                row["Name"],
                                row["Category"],
                                row["Severity"]
                            ]));
                        }
                    }
                    assert!(expected == &json!(actual), "mixed licence rows changed");
                }
                accepted += 1;
            }
            assert!(accepted + declined > 0);
            eprintln!("{accepted} mixed inventories accepted, {declined} declined");
        }
    }
}
