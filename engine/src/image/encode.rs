//! The CycloneDX inventory `trivy image --format cyclonedx` writes for an OS image, from
//! `pkg/sbom/io/encode.go` and `pkg/sbom/cyclonedx/marshal.go`.
use super::{
    archive::Image,
    licensing,
    os::{Inventory, Package, format_version, library_type},
};
use crate::deps::{property, uuid};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

fn escape(s: &str, out: &mut String) {
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~:".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
}

/// `purl.New` for OS packages, rendered by packageurl-go.
pub(super) fn purl(inventory: &Inventory, pkg: &Package) -> String {
    let os = &inventory.os;
    let alpine = os.family == "alpine";
    let (kind, name) = if alpine {
        ("apk", pkg.name.to_lowercase())
    } else if super::rpm::family(&os.family) {
        ("rpm", pkg.name.clone())
    } else {
        ("deb", pkg.name.clone())
    };
    let mut qualifiers = Vec::new();
    if !pkg.arch.is_empty() {
        qualifiers.push(("arch", pkg.arch.clone()));
    }
    if pkg.epoch != 0 {
        qualifiers.push(("epoch", pkg.epoch.to_string()));
    }
    qualifiers.push((
        "distro",
        if alpine {
            os.name.clone()
        } else {
            format!("{}-{}", os.family, os.name)
        },
    ));
    qualifiers.sort_by_key(|q| q.0);
    let mut out = format!("pkg:{kind}/");
    escape(&os.family.to_lowercase(), &mut out);
    out.push('/');
    escape(&name, &mut out);
    let version = format_version(0, &pkg.version, &pkg.release);
    if !version.is_empty() {
        out.push('@');
        escape(&version, &mut out);
    }
    out.push('?');
    for (i, (k, v)) in qualifiers.iter().enumerate() {
        if i > 0 {
            out.push('&');
        }
        escape(k, &mut out);
        out.push('=');
        escape(v, &mut out);
    }
    out
}

fn properties(mut props: Vec<(String, String)>) -> Value {
    props.retain(|(_, v)| !v.is_empty());
    props.sort();
    Value::Array(props.iter().map(|(k, v)| property(k, v)).collect())
}

pub(super) fn bom(
    image: &Image,
    inventory: &Inventory,
    licenses: &[Vec<Value>],
    name: &str,
) -> Option<Value> {
    let mut random = std::io::BufReader::new(std::fs::File::open("/dev/urandom").ok()?);
    let root = uuid(&mut random)?;
    let os_ref = uuid(&mut random)?;
    let mut root_props = vec![
        ("SchemaVersion".to_string(), "2".to_string()),
        ("ImageID".into(), image.id.clone()),
        ("Size".into(), inventory.size.to_string()),
    ];
    if let Some(labels) = image.config["config"]["Labels"].as_object() {
        for (k, v) in labels {
            root_props.push((format!("Labels:{k}"), v.as_str()?.to_owned()));
        }
    }
    for id in &image.diff_ids {
        root_props.push(("DiffID".into(), id.clone()));
    }
    for tag in &image.tags {
        root_props.push(("RepoTag".into(), tag.clone()));
    }
    if let Some(tag) = image.tags.first() {
        root_props.push(("Reference".into(), tag.clone()));
    }
    let (components, edges) = graph(inventory, licenses, &root, &os_ref, &mut random)?;
    let now = time::OffsetDateTime::now_utc();
    let timestamp = format!(
        "{}T{:02}:{:02}:{:02}+00:00",
        now.date(),
        now.hour(),
        now.minute(),
        now.second()
    );
    Some(json!({
        "$schema":"http://cyclonedx.org/schema/bom-1.7.schema.json",
        "bomFormat":"CycloneDX","specVersion":"1.7","version":1,
        "serialNumber":format!("urn:uuid:{}",uuid(&mut random)?),
        "metadata":{"timestamp":timestamp,
            "tools":{"components":[{"type":"application","name":"paikata","version":env!("CARGO_PKG_VERSION")}]},
            "component":{"type":"container","bom-ref":root,"name":name,"properties":properties(root_props)}},
        "components":components,
        "dependencies":edges,
        "vulnerabilities":[],
    }))
}

pub(super) fn remote(
    bom: &mut Value,
    repository: &str,
    digest: &str,
    tag: Option<&str>,
    arch: &str,
) -> anyhow::Result<()> {
    use crate::Reason::ExtractionFailed;
    let name = repository.rsplit('/').next().ok_or(ExtractionFailed)?;
    let hash = digest.split_once('@').ok_or(ExtractionFailed)?.1;
    let mut purl = format!("pkg:oci/{name}@{hash}?");
    if !arch.is_empty() {
        purl.push_str("arch=");
        escape(arch, &mut purl);
        purl.push('&');
    }
    purl.push_str("repository_url=");
    escape(repository, &mut purl);
    let root = &mut bom["metadata"]["component"];
    let props = root["properties"].as_array_mut().ok_or(ExtractionFailed)?;
    props.push(property("RepoDigest", digest));
    props.push(property("Reference", tag.unwrap_or(digest)));
    if let Some(tag) = tag {
        props.push(property("RepoTag", tag));
    }
    props.sort_by(|a, b| {
        (a["name"].as_str(), a["value"].as_str()).cmp(&(b["name"].as_str(), b["value"].as_str()))
    });
    root["purl"] = Value::String(purl.clone());
    let old = root["bom-ref"].take();
    root["bom-ref"] = Value::String(purl.clone());
    let edges = bom["dependencies"].as_array_mut().ok_or(ExtractionFailed)?;
    let row = edges
        .iter_mut()
        .find(|r| r["ref"] == old)
        .ok_or(ExtractionFailed)?;
    row["ref"] = Value::String(purl);
    Ok(())
}

pub(super) fn library_purl(kind: &str, name: &str, version: &str) -> String {
    let mut url = match kind {
        "python-pkg" => return super::python::purl(name, version),
        "node-pkg" => format!("pkg:npm/{}", name.replace('@', "%40")),
        _ => format!("pkg:golang/{}", name.to_ascii_lowercase()),
    };
    if !version.is_empty() {
        url.push('@');
        escape(version, &mut url);
    }
    url
}

pub(super) fn graph(
    inventory: &Inventory,
    licenses: &[Vec<Value>],
    root: &str,
    os_ref: &str,
    random: &mut impl std::io::Read,
) -> Option<(Vec<Value>, Vec<Value>)> {
    let mut packages: Vec<_> = inventory
        .packages
        .iter()
        .map(|pkg| {
            (
                pkg,
                None,
                inventory.os.family.as_str(),
                purl(inventory, pkg),
            )
        })
        .collect();
    for (path, group) in &inventory.libraries {
        let kind = library_type(path);
        for pkg in group {
            let url = library_purl(kind, &pkg.name, &pkg.version);
            packages.push((pkg, Some(path), kind, url));
        }
    }
    if packages.len() != licenses.len() {
        return None;
    }
    let mut counts = BTreeMap::new();
    for (_, _, _, url) in &packages {
        *counts.entry(url.as_str()).or_insert(0) += 1;
    }
    let mut components = Vec::new();
    let mut by_id: BTreeMap<&str, String> = BTreeMap::new();
    let mut refs = Vec::new();
    let mut edges = Vec::new();
    let mut direct = Vec::new();
    let mut binaries: BTreeMap<&str, (bool, Vec<String>)> = BTreeMap::new();
    let mut bundled_urls = BTreeSet::new();
    for (&(pkg, path, kind, ref url), choices) in packages.iter().zip(licenses) {
        let local = kind == "gobinary" && super::go::local(&pkg.name).is_some();
        let bundled = path.is_some_and(|p| super::python::bundled(p));
        let id = if bundled {
            if !bundled_urls.insert(url.as_str()) {
                return None;
            }
            super::python::bundled_ref(&pkg.name, &pkg.version)?
        } else if !local && counts[url.as_str()] == 1 {
            url.clone()
        } else {
            uuid(random)?
        };
        let mut props = vec![
            ("PkgID".to_string(), pkg.id.clone()),
            ("PkgType".into(), kind.to_owned()),
            ("SrcName".into(), pkg.src_name.clone()),
            ("SrcVersion".into(), pkg.src_version.clone()),
            ("SrcRelease".into(), pkg.src_release.clone()),
            ("LayerDigest".into(), pkg.layer_digest.clone()),
            ("LayerDiffID".into(), pkg.layer_diff_id.clone()),
        ];
        if pkg.src_epoch != 0 {
            props.push(("SrcEpoch".into(), pkg.src_epoch.to_string()));
        }
        if let Some(third) = pkg.third_party {
            props.push((
                "RepositoryClass".into(),
                if third { "third-party" } else { "official" }.into(),
            ));
        }
        let mut c = json!({"type":"library","bom-ref":id,"name":pkg.name,"version":pkg.full_version(),"purl":url});
        if local {
            c.as_object_mut()?.remove("purl");
        }
        if pkg.version.is_empty() {
            c.as_object_mut()?.remove("version");
        }
        if let Some(path) = path.filter(|_| kind != "gobinary" && !bundled) {
            props.push(("FilePath".into(), path.clone()));
            if let Some((group, name)) = pkg.name.split_once('/') {
                c["group"] = json!(group);
                c["name"] = json!(name);
            }
        }
        if let Some((alg, value, source)) = &pkg.digest {
            let prefix = match *alg {
                "SHA-256" => "sha256",
                "SHA-1" => "sha1",
                _ => "md5",
            };
            c["hashes"] = json!([{"alg":alg,"content":value}]);
            props.push(("SourcedDigest".into(), format!("{source}:{prefix}:{value}")));
        }
        if !pkg.maintainer.is_empty() {
            c["supplier"] = json!({"name":pkg.maintainer});
        }
        if !choices.is_empty() {
            c["licenses"] = Value::Array(choices.clone());
        }
        c["properties"] = properties(props);
        components.push(c);
        if kind == "gobinary" {
            // A record without a main module starts with `stdlib`.
            let (_, modules) = binaries
                .entry(path?)
                .or_insert((pkg.name != "stdlib", Vec::new()));
            modules.push(id);
        } else if path.is_some() {
            edges.push(json!({"ref":id,"dependsOn":[]}));
            direct.push(id);
        } else {
            by_id.insert(&pkg.id, id.clone());
            refs.push(id);
        }
    }
    for (path, (rooted, mut modules)) in binaries {
        let app = uuid(random)?;
        let (main, deps) = modules.split_at_mut(usize::from(rooted));
        deps.sort();
        components.push(json!({"type":"application","bom-ref":app,"name":path,
            "properties":properties(vec![("Class".into(),"lang-pkgs".into()),("Type".into(),"gobinary".into())])}));
        match main {
            [main] => {
                edges.push(json!({"ref":app,"dependsOn":[main]}));
                edges.push(json!({"ref":main,"dependsOn":deps}));
            }
            _ => edges.push(json!({"ref":app,"dependsOn":deps})),
        }
        for id in deps {
            edges.push(json!({"ref":id,"dependsOn":[]}));
        }
        direct.push(app);
    }
    let children: BTreeSet<&str> = inventory
        .packages
        .iter()
        .flat_map(|p| p.depends_on.iter().map(String::as_str))
        .collect();
    let mut top = Vec::new();
    for (pkg, id) in inventory.packages.iter().zip(&refs) {
        if !children.contains(pkg.id.as_str()) {
            top.push(id.clone());
        }
        let mut deps: Vec<String> = pkg
            .depends_on
            .iter()
            .filter_map(|d| by_id.get(d.as_str()).cloned())
            .collect();
        deps.sort();
        deps.dedup();
        if !deps.is_empty() || pkg.depends_on.is_empty() {
            edges.push(json!({"ref":id,"dependsOn":deps}));
        }
    }
    if !inventory.os.family.is_empty() {
        top.sort();
        direct.push(os_ref.to_owned());
        edges.push(json!({"ref":os_ref,"dependsOn":top}));
        components.push(
            json!({"type":"operating-system","bom-ref":os_ref,"name":inventory.os.family,
            "version":inventory.os.name,"properties":properties(vec![
                ("Class".into(),"os-pkgs".into()),("Type".into(),inventory.os.family.clone())])}),
        );
    }
    direct.sort();
    edges.push(json!({"ref":root,"dependsOn":direct}));
    components.sort_by(|a, b| a["bom-ref"].as_str().cmp(&b["bom-ref"].as_str()));
    edges.sort_by(|a, b| a["ref"].as_str().cmp(&b["ref"].as_str()));
    Some((components, edges))
}

/// CycloneDX licence choices per package, and the names `trivy sbom` reads back from them.
type Licences = (Vec<Vec<Value>>, Vec<Vec<String>>);

pub(super) fn licenses(inventory: &Inventory) -> Option<Licences> {
    let mut choices = Vec::new();
    let mut names = Vec::new();
    for pkg in inventory
        .packages
        .iter()
        .chain(inventory.libraries.values().flatten())
    {
        let c = licensing::cyclonedx(&pkg.licenses)?;
        names.push(licensing::decoded(&c));
        choices.push(c);
    }
    Some((choices, names))
}
