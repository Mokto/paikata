use super::{
    detect::{self, Applications, Library, Licenses},
    encode, licensing,
    os::{Inventory, Os, Package},
    relative, rpm, versions,
};
use serde_json::Value;
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap, HashSet},
};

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

fn rpm_version(pkg: &mut Package, version: &str, epoch: Option<&str>) -> Option<()> {
    let key = pkg.name == "gpg-pubkey";
    if pkg.third_party != Some(key) || (pkg.arch == "None") != key {
        return None;
    }
    if key {
        if !pkg.src_name.is_empty()
            || !pkg.src_release.is_empty()
            || pkg.src_epoch != 0
            || pkg.digest.is_some()
            || !pkg.maintainer.is_empty()
        {
            return None;
        }
    } else if pkg.src_name.is_empty()
        || pkg.src_release.is_empty()
        || pkg.digest.is_none()
        || !rpm::official(&pkg.maintainer)
        || pkg.src_epoch > i32::MAX as u64
    {
        return None;
    }
    // The component includes the epoch, the RPM ID omits it, and the URL carries it as a qualifier.
    let version = match epoch {
        Some(e) => version.strip_prefix(e)?.strip_prefix(':')?,
        None => version,
    };
    let (upstream, release) = version.split_once('-')?;
    let arch = if key { "" } else { &pkg.arch };
    if release.contains('-') || pkg.id != rpm::package_id(&pkg.name, upstream, release, arch)? {
        return None;
    }
    pkg.epoch = pkg.src_epoch;
    pkg.version = upstream.into();
    pkg.release = release.into();
    Some(())
}

fn package(c: &Value, inventory: &Inventory) -> Option<Package> {
    let mut props = properties(c)?;
    let name = text(c, "name")?;
    let version = text(c, "version")?;
    let id = props.remove("PkgID")?;
    let url = text(c, "purl")?;
    let is_rpm = rpm::family(&inventory.os.family);
    if c["type"] != "library"
        || text(c, "bom-ref")? != url
        || (!is_rpm && id != format!("{name}@{version}"))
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
    let (src_name, src_version) = match (props.remove("SrcName"), props.remove("SrcVersion")) {
        (Some(n), Some(v)) => (n, v),
        (None, None) if is_rpm && name == "gpg-pubkey" => ("", ""),
        (None, None)
            if inventory.os.family == "alpine"
                && c.get("licenses").is_none()
                && !props.contains_key("SrcRelease")
                && !props.contains_key("SrcEpoch") =>
        {
            ("", "")
        }
        _ => return None,
    };
    let epoch = props.remove("SrcEpoch");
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
        src_name: src_name.into(),
        src_version: src_version.into(),
        src_release: props.remove("SrcRelease").unwrap_or_default().into(),
        src_epoch: epoch.unwrap_or("0").parse().ok()?,
        layer_digest: props.remove("LayerDigest").unwrap_or_default().into(),
        layer_diff_id: props.remove("LayerDiffID")?.into(),
        ..Default::default()
    };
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
            (_, "MD5") if is_rpm => ("MD5", "md5", "rpm-sigmd5"),
            ("debian" | "ubuntu", "SHA-256") => ("SHA-256", "sha256", "dpkg-available-sha256"),
            _ => return None,
        };
        let value = text(hash, "content")?;
        if hash.as_object()?.len() != 2
            || (is_rpm && (value.len() != 32 || !value.bytes().all(|b| b.is_ascii_hexdigit())))
            || props.remove("SourcedDigest")? != format!("{source}:{prefix}:{value}")
        {
            return None;
        }
        pkg.digest = Some((alg, value.into(), source));
    }
    if inventory.os.family == "alpine" {
        if pkg.src_name.is_empty() && pkg.arch != "noarch" {
            return None;
        }
        pkg.version = version.into();
    } else {
        pkg.third_party = Some(match props.remove("RepositoryClass")? {
            "official" => false,
            "third-party" => true,
            _ => return None,
        });
        if is_rpm {
            rpm_version(&mut pkg, version, epoch)?;
        } else {
            let v = versions::Deb::parse(version)??;
            pkg.version = v.upstream;
            pkg.epoch = v.epoch;
            pkg.release = v.revision;
        }
    }
    if !props.is_empty() || pkg.full_version() != version || encode::purl(inventory, &pkg) != url {
        return None;
    }
    pkg.licenses = choices(c)?;
    (!is_rpm || pkg.licenses.len() == 1).then_some(pkg)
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

fn library_hash(c: &Value, source: &str, alg: &str, prefix: &str, len: usize) -> Option<()> {
    let [hash] = c["hashes"].as_array()?.as_slice() else {
        return None;
    };
    let digest = text(hash, "content")?;
    (hash.as_object()?.len() == 2
        && hash["alg"] == alg
        && digest.len() == len
        && digest.bytes().all(|b| b.is_ascii_hexdigit())
        && source == format!("{prefix}:{digest}"))
    .then_some(())
}

fn installed(c: &Value) -> Option<((&'static str, &'static str), Library<'_>)> {
    let mut props = properties(c)?;
    let url = text(c, "purl")?;
    let id = text(c, "bom-ref")?;
    let base = text(c, "name")?;
    let version = text(c, "version")?;
    let Some(path) = props.remove("FilePath") else {
        if c["type"] != "library"
            || c.as_object()?.len() != 6
            || props.remove("PkgType")? != "python-pkg"
            || props.remove("PkgID")? != format!("{base}@{version}")
            || id != super::python::bundled_ref(base, version)?
            || url != super::python::purl(base, version)
        {
            return None;
        }
        props.remove("LayerDiffID")?;
        props.remove("LayerDigest");
        return props.is_empty().then_some((
            ("python-pkg", "Python"),
            Library {
                name: Cow::Borrowed(base),
                version,
                path: "",
                licenses: Vec::new(),
            },
        ));
    };
    if c["type"] != "library" || (id != url && !uuid_ref(id)) || !relative(path) {
        return None;
    }
    let (app, name, group) = match props.remove("PkgType")? {
        "node-pkg" => {
            let (original, v) = props.remove("PkgID")?.rsplit_once('@')?;
            let name = original.to_ascii_lowercase();
            let (group, pkg) = name
                .split_once('/')
                .map_or((None, name.as_str()), |(g, n)| (Some(g), n));
            if !super::node::valid_name(&name)
                || pkg != base
                || v != version
                || !super::node::valid_version(version)
                || path.rsplit('/').next() != Some("package.json")
                || url != encode::library_purl("node-pkg", &name, version)
            {
                return None;
            }
            let group = group.map(String::from);
            (("node-pkg", "Node.js"), Cow::Owned(name), group)
        }
        "python-pkg" => {
            if !super::python::matches(path, base, version)
                || url != super::python::purl(base, version)
            {
                return None;
            }
            (("python-pkg", "Python"), Cow::Borrowed(base), None)
        }
        _ => return None,
    };
    library_hash(
        c,
        props.remove("SourcedDigest")?,
        "SHA-1",
        "file-content:sha1",
        40,
    )?;
    props.remove("LayerDiffID")?;
    props.remove("LayerDigest");
    if !props.is_empty()
        || c.get("group").and_then(Value::as_str) != group.as_deref()
        || c.as_object()?.len()
            != 7 + usize::from(group.is_some()) + usize::from(c.get("licenses").is_some())
    {
        return None;
    }
    Some((
        app,
        Library {
            name,
            version,
            path,
            licenses: choices(c)?,
        },
    ))
}

fn go_module(c: &Value) -> Option<Library<'_>> {
    let mut props = properties(c)?;
    let name = text(c, "name")?;
    let version = match c.get("version") {
        Some(_) => text(c, "version")?,
        None => "",
    };
    let id = text(c, "bom-ref")?;
    let local = super::go::local(name).is_some();
    if c["type"] != "library"
        || props.remove("PkgType")? != "gobinary"
        || !super::go::valid(name, version)
        || props.remove("PkgID")? != super::go::id(name, version)
    {
        return None;
    }
    if local {
        if !uuid_ref(id) || c.as_object()?.len() != 4 {
            return None;
        }
    } else {
        let url = text(c, "purl")?;
        if url != encode::library_purl("gobinary", name, version) || (id != url && !uuid_ref(id)) {
            return None;
        }
    }
    let hashed = c.get("hashes").is_some();
    if hashed {
        library_hash(
            c,
            props.remove("SourcedDigest")?,
            "SHA-256",
            "go-module-h1:sha256",
            64,
        )?;
    }
    props.remove("LayerDiffID")?;
    props.remove("LayerDigest");
    if !props.is_empty()
        || c.as_object()?.len()
            != 4 + usize::from(!local)
                + usize::from(!version.is_empty())
                + usize::from(hashed)
                + usize::from(c.get("licenses").is_some())
    {
        return None;
    }
    Some(Library {
        name: Cow::Borrowed(name),
        version,
        path: "",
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

fn decode(bom: &Value) -> Option<(Inventory, Applications<'_>)> {
    let root = &bom["metadata"]["component"];
    if root["type"] != "container" || bom["specVersion"] != "1.7" || bom["bomFormat"] != "CycloneDX"
    {
        return None;
    }
    let components = bom["components"].as_array()?;
    if !(2..=50_001).contains(&components.len()) {
        return None;
    }
    let mut os = Os::default();
    let mut os_ref = None;
    if let Some(c) = components.iter().find(|c| c["type"] == "operating-system") {
        let family = text(c, "name")?;
        let fields = properties(c)?;
        if c.as_object()?.len() != 5
            || fields.len() != 2
            || !(matches!(family, "debian" | "ubuntu" | "alpine") || rpm::family(family))
            || fields.get("Type")? != &family
            || fields.get("Class")? != &"os-pkgs"
        {
            return None;
        }
        os_ref = Some(text(c, "bom-ref")?);
        os = Os {
            family: family.into(),
            name: text(c, "version")?.into(),
        };
    }
    let mut sizes = root["properties"]
        .as_array()?
        .iter()
        .filter(|p| p["name"] == "aquasecurity:trivy:Size");
    let mut inventory = Inventory {
        size: text(sizes.next()?, "value")?.parse().ok()?,
        os,
        packages: Vec::new(),
        libraries: BTreeMap::new(),
    };
    let root_ref = text(root, "bom-ref")?;
    if sizes.next().is_some() || Some(root_ref) == os_ref {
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
    let top = if let Some(id) = os_ref {
        if !direct.remove(id) {
            return None;
        }
        inventory
            .packages
            .reserve((components.len() - 1).checked_sub(direct.len())?);
        edges.remove(id)?.as_slice()
    } else {
        &[]
    };
    let direct_count = direct.len();
    let mut apps = Applications::new();
    let mut binaries = BTreeMap::new();
    let mut modules = HashMap::new();
    let mut paths = HashSet::new();
    let mut python_refs = HashSet::new();
    let mut ids = HashMap::new();
    let mut unique = HashSet::new();
    let mut id_bytes = 16usize << 20;
    for c in components {
        if c["type"] == "operating-system" {
            if Some(text(c, "bom-ref")?) != os_ref {
                return None;
            }
            continue;
        }
        let id = text(c, "bom-ref")?;
        if direct.remove(id) {
            if c["type"] == "application" {
                let props = properties(c)?;
                let path = text(c, "name")?;
                let roots = edges.remove(id)?;
                if !uuid_ref(id)
                    || c.as_object()?.len() != 4
                    || props.len() != 2
                    || props.get("Class")? != &"lang-pkgs"
                    || props.get("Type")? != &"gobinary"
                    || !relative(path)
                    || roots.is_empty()
                    || binaries.insert(path, roots).is_some()
                {
                    return None;
                }
            } else {
                os_ref?;
                let (app, pkg) = installed(c)?;
                let bundled = pkg.path.is_empty();
                if !edges.remove(id)?.is_empty() || (!bundled && !paths.insert(pkg.path)) {
                    return None;
                }
                if app.0 == "python-pkg"
                    && (bundled || !uuid_ref(id))
                    && !python_refs.insert(text(c, "purl")?)
                {
                    return None;
                }
                apps.entry(app).or_default().push(pkg);
            }
            continue;
        }
        if c.get("purl").is_none() || text(c, "purl")?.starts_with("pkg:golang/") {
            if modules.insert(id, go_module(c)?).is_some() {
                return None;
            }
            continue;
        }
        os_ref?;
        let pkg = package(c, &inventory)?;
        if ids.insert(id, inventory.packages.len()).is_some() || !unique.insert(pkg.id.clone()) {
            return None;
        }
        inventory.packages.push(pkg);
    }
    if !direct.is_empty()
        || (os_ref.is_some() && ids.is_empty())
        || ids.len() + direct_count + modules.len() + usize::from(os_ref.is_some())
            != components.len()
        || ids.contains_key(root_ref)
        || os_ref.is_some_and(|id| ids.contains_key(id))
    {
        return None;
    }
    for (path, roots) in binaries {
        let mut stack = roots
            .iter()
            .rev()
            .map(Value::as_str)
            .collect::<Option<Vec<_>>>()?;
        let mut libs = Vec::new();
        while let Some(id) = stack.pop() {
            let module = modules.remove(id)?;
            let children = edges.remove(id)?;
            if super::go::local(&module.name).is_some() && !children.is_empty() {
                return None;
            }
            libs.push(module);
            for child in children.iter().rev() {
                stack.push(child.as_str()?);
            }
        }
        apps.insert(("gobinary", path), libs);
    }
    if !modules.is_empty() {
        return None;
    }
    // The combined Trivy check sorts each application's packages before collecting licences.
    detect::sort(&mut apps);
    for libs in apps.values() {
        if libs.windows(2).any(|p| {
            p[0].path == p[1].path && p[0].name == p[1].name && p[0].version == p[1].version
        }) {
            return None;
        }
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
    (edges.is_empty() && !roots.contains(&true)).then_some((inventory, apps))
}

pub(crate) fn check(
    ctx: &crate::Context,
    bom: &Value,
    bytes: &[u8],
    rows: &mut Option<Value>,
) -> Option<Licenses> {
    let (licenses, inventory, apps) = validated(bom, bytes)?;
    if matchable(&bom["metadata"], &inventory).is_some() {
        let deadline =
            std::time::Instant::now() + std::time::Duration::from_secs(ctx.cli.timeout.min(600));
        *rows = ctx.cli.timed("image_match", || {
            let path = std::path::Path::new(&ctx.input).canonicalize().ok()?;
            detect::rows(ctx, &inventory, &apps, &licenses, path.to_str()?, deadline)
        });
    }
    Some(licenses)
}

// Licence-only rechecks still let Trivy parse the envelope. Full rechecks must validate it here.
fn matchable(meta: &Value, inventory: &Inventory) -> Option<()> {
    let os = &inventory.os;
    if os.family == "fedora"
        || os.name.len() > 32
        || (!os.family.is_empty()
            && !os
                .name
                .split('.')
                .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())))
        || inventory.size > i64::MAX as u64
        || meta["tools"].as_object()?.len() != 1
    {
        return None;
    }
    for tool in meta["tools"]["components"].as_array()? {
        if tool["type"] != "application" {
            return None;
        }
        for (k, v) in tool.as_object()? {
            match k.as_str() {
                "type" | "name" | "group" | "version" if v.is_string() => (),
                "manufacturer" if v.as_object()?.len() == 1 && v["name"].is_string() => (),
                _ => return None,
            }
        }
    }
    for p in meta["component"]["properties"].as_array()? {
        if p.as_object()?.len() != 2
            || !p["value"].is_string()
            || !p["name"].as_str()?.starts_with("aquasecurity:trivy:")
        {
            return None;
        }
    }
    Some(())
}

fn validated<'a>(bom: &'a Value, bytes: &[u8]) -> Option<(Licenses, Inventory, Applications<'a>)> {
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
    let (mut inventory, apps) = decode(bom)?;
    inventory
        .packages
        .sort_unstable_by(|a, b| a.name.cmp(&b.name));
    if inventory
        .packages
        .windows(2)
        .any(|p| p[0].name == p[1].name)
    {
        return None;
    }
    let mut results = Licenses::default();
    let mut remaining = 1usize << 20;
    let mut entries = 16_384usize;
    let mut target_bytes = 1usize << 20;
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
    for pkg in &inventory.packages {
        if !pkg
            .name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+._-".contains(&b))
        {
            return None;
        }
        classify(&mut results.os, &pkg.name, &pkg.licenses)?;
    }
    for (&(_, target), libs) in &apps {
        let mut rows = Vec::new();
        for pkg in libs {
            classify(&mut rows, &pkg.name, &pkg.licenses)?;
        }
        if !rows.is_empty() {
            target_bytes = target_bytes.checked_sub(rows.len().checked_mul(target.len())?)?;
            results.applications.push((target.to_owned(), rows));
        }
    }
    Some((results, inventory, apps))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn round_trip(bom: &Value) {
        let (inv, apps) = decode(bom).unwrap();
        assert!(apps.is_empty());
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
            libraries: BTreeMap::new(),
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
        inventory_bom(&inv)
    }

    fn inventory_bom(inv: &Inventory) -> Value {
        let (choices, _) = encode::licenses(inv).unwrap();
        let (components, edges) =
            encode::graph(inv, &choices, "root", "os", &mut std::io::empty()).unwrap();
        let mut b = json!({"bomFormat":"CycloneDX", "specVersion":"1.7", "metadata":{"component":{
            "type":"container", "bom-ref":"root", "properties":[crate::deps::property("Size", &inv.size.to_string())] }},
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

    fn saved_licenses(bom: &Value, bytes: &[u8]) -> Option<Licenses> {
        Some(validated(bom, bytes)?.0)
    }

    fn licenses(bom: &Value) -> Option<Licenses> {
        saved_licenses(bom, &serde_json::to_vec_pretty(bom).unwrap())
    }

    #[test]
    fn rpm_epoch_arch_and_signing_key_must_round_trip() {
        let key = Package {
            id: "gpg-pubkey@b86b3716-61e69f29.".into(),
            name: "gpg-pubkey".into(),
            version: "b86b3716".into(),
            release: "61e69f29".into(),
            arch: "None".into(),
            licenses: vec!["pubkey".into()],
            third_party: Some(true),
            layer_diff_id: "layer".into(),
            ..Default::default()
        };
        let lib = Package {
            id: "lib++@1.2-3.aarch64".into(),
            name: "lib++".into(),
            version: "1.2".into(),
            release: "3".into(),
            epoch: 2,
            arch: "aarch64".into(),
            src_name: "lib".into(),
            src_version: "1.2".into(),
            src_release: "3".into(),
            src_epoch: 2,
            digest: Some(("MD5", "ab".repeat(16), "rpm-sigmd5")),
            maintainer: "AlmaLinux".into(),
            third_party: Some(false),
            licenses: vec!["MIT".into()],
            layer_diff_id: "layer".into(),
            ..Default::default()
        };
        let mut inv = Inventory {
            os: Os {
                family: "alma".into(),
                name: "9.9".into(),
            },
            size: 1024,
            libraries: BTreeMap::new(),
            packages: vec![lib, key],
        };
        let mut b = inventory_bom(&inv);
        b["components"].as_array_mut().unwrap().reverse();
        round_trip(&b);
        let rows = licenses(&b).unwrap().os;
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["Name"], "pubkey");
        assert_eq!(rows[1]["PkgName"], "lib++");
        let matched = |b: &Value| {
            let (_, inv, _) = validated(b, &serde_json::to_vec(b).unwrap()).unwrap();
            matchable(&b["metadata"], &inv).is_some()
        };
        assert!(matched(&b));
        let props = &mut b["metadata"]["component"]["properties"];
        props
            .as_array_mut()
            .unwrap()
            .push(json!({"name":"Size","value":"invalid"}));
        assert!(!matched(&b));
        inv.size = i64::MAX as u64 + 1;
        assert!(!matched(&inventory_bom(&inv)));
        inv.size = 1024;
        let mut reject = |i: usize, change: fn(&mut Package)| {
            let original = inv.packages[i].clone();
            change(&mut inv.packages[i]);
            assert!(licenses(&inventory_bom(&inv)).is_none());
            inv.packages[i] = original;
        };
        reject(0, |p| p.src_epoch = 1);
        reject(0, |p| p.id = "lib++@2:1.2-3.aarch64".into());
        reject(0, |p| p.digest = None);
        reject(0, |p| p.maintainer = "Other".into());
        reject(0, |p| p.licenses.clear());
        reject(1, |p| p.arch = "noarch".into());
        reject(1, |p| p.third_party = Some(false));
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
        let [(target, node)] = rows.applications.as_slice() else {
            panic!("one application");
        };
        assert_eq!(target, "Node.js");
        assert!(node.iter().all(|l| l["PkgName"] == "@demo/x"));
        assert_eq!(
            node.iter()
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
    fn go_binaries_require_distinct_paths_and_module_ownership() {
        check_go_graph(os_bom());
        let mut scratch = os_bom();
        scratch["components"] = json!([]);
        scratch["dependencies"] = json!([{"ref":"root","dependsOn":[]}]);
        check_go_graph(scratch);
    }

    fn check_go_graph(mut b: Value) {
        use crate::deps::property;
        for (i, path) in ["bin/z", "bin/a"].into_iter().enumerate() {
            let app = format!("11111111-2222-4333-8444-{i:012}");
            let name = format!("example.org/tool{i}");
            let pkg = format!("{name}@v1.0.0");
            let url = format!("pkg:golang/{pkg}");
            b["components"].as_array_mut().unwrap().extend([
                json!({"type":"application", "bom-ref":app, "name":path,
                    "properties":[property("Class","lang-pkgs"), property("Type","gobinary")]}),
                json!({"type":"library", "bom-ref":url, "purl":url, "name":name, "version":"v1.0.0",
                    "licenses":[{"license":{"id":"MIT"}}], "properties":[property("PkgID",&pkg),
                    property("PkgType","gobinary"),property("LayerDiffID","layer")]}),
            ]);
            let edges = b["dependencies"].as_array_mut().unwrap();
            let root = edges.iter_mut().find(|e| e["ref"] == "root").unwrap();
            root["dependsOn"].as_array_mut().unwrap().push(json!(app));
            edges.push(json!({"ref":app,"dependsOn":[url]}));
            edges.push(json!({"ref":url,"dependsOn":[]}));
        }
        let rows = licenses(&b).unwrap().applications;
        assert_eq!(rows[0].0, "bin/a");
        assert_eq!(rows[0].1[0]["PkgName"], "example.org/tool1");
        assert_eq!(rows[1].1[0]["PkgName"], "example.org/tool0");
        let mut duplicate = b.clone();
        let apps = duplicate["components"].as_array_mut().unwrap();
        apps.iter_mut().find(|c| c["name"] == "bin/a").unwrap()["name"] = json!("bin/z");
        assert!(licenses(&duplicate).is_none());
        b["dependencies"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap()["dependsOn"] = json!(["pkg:golang/example.org/tool0@v1.0.0"]);
        assert!(licenses(&b).is_none());
    }

    #[test]
    fn preserves_package_identity_and_declines_ambiguous_graphs() {
        let mut b = os_bom();
        let rows = licenses(&b).unwrap();
        assert_eq!(rows.os.len(), 3);
        assert!(rows.applications.is_empty());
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
                if let Some(expected) = expected {
                    let mut actual = Vec::new();
                    for (target, group) in std::iter::once(("OS Packages".to_owned(), rows.os))
                        .chain(rows.applications)
                    {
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
