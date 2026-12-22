use super::{Package, Row, Source, license, native, take_findings};
use crate::{
    Context, Finding,
    scanners::osv,
    upgrade::{self, advisories},
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{BufReader, Read},
    time::{Duration, Instant},
};

pub(crate) fn uuid(random: &mut impl Read) -> Option<String> {
    let mut bytes = [0; 16];
    random.read_exact(&mut bytes).ok()?;
    bytes[6] = (bytes[6] & 15) | 64;
    bytes[8] = (bytes[8] & 63) | 128;
    let s = format!("{:032x}", u128::from_be_bytes(bytes));
    Some(format!(
        "{}-{}-{}-{}-{}",
        &s[..8],
        &s[8..12],
        &s[12..16],
        &s[16..20],
        &s[20..]
    ))
}

pub(crate) fn property(name: &str, value: &str) -> Value {
    json!({"name":format!("aquasecurity:trivy:{name}"), "value":value})
}

/// The root Trivy adds for a Cargo workspace without a package. Inventories leave it out: it has
/// no name, and it loses the lockfile path on recheck.
fn nameless(pkg: &Package) -> bool {
    !pkg.metadata.contains_key("Name")
}

fn library(kind: &str, pkg: &Package, purl: &str, id: &str) -> Option<Value> {
    let data = &pkg.metadata;
    let name = data.get("Name")?.as_str()?;
    let lower = (kind == "npm").then(|| name.to_ascii_lowercase());
    let name = lower.as_deref().unwrap_or(name);
    let mut c = json!({"type":"library", "bom-ref":id, "purl":purl, "name":name});
    let split = match kind {
        "gradle" | "pom" => Some(name.split_once(':')?),
        "npm" | "yarn" | "pnpm" | "bun" => name.split_once('/'),
        _ => None,
    };
    if let Some((group, artifact)) = split {
        c["group"] = json!(group);
        c["name"] = json!(artifact);
    }
    if let Some(version) = data.get("Version") {
        c["version"] = version.clone();
    }
    if let Some(licenses) = data.get("Licenses") {
        c["licenses"] = Value::Array(
            license::choices(licenses)?
                .into_iter()
                .map(|license| license.choice)
                .collect(),
        );
    }
    let mut props = Vec::new();
    if let Some(id) = &pkg.id {
        props.push(property("PkgID", id));
    }
    props.push(property("PkgType", kind));
    if let Some(digests) = data.get("Digests") {
        let digest = digests[0]["Digest"].as_str()?;
        c["hashes"] = json!([{"alg":"SHA-256","content":digest.strip_prefix("sha256:")?}]);
        props.push(property("SourcedDigest", &format!("go-module-h1:{digest}")));
    }
    c["properties"] = Value::Array(props);
    Some(c)
}

fn read_library(c: &Value, kind: &str, target: &str) -> Option<Package> {
    let name = c["name"].as_str()?;
    if name.len() > 512 {
        return None;
    }
    let name = match (kind, c.get("group")) {
        ("gomod", None) if name.contains(['/', '.']) && name.split('/').all(native::plain) => {
            name.into()
        }
        ("composer", None) => name.into(),
        ("swift", None) if name.contains('/') && name.split('/').all(native::plain) => name.into(),
        ("gradle" | "pom", Some(group))
            if native::plain(group.as_str()?) && native::plain(name) =>
        {
            format!("{}:{name}", group.as_str()?)
        }
        ("npm" | "pnpm" | "yarn" | "bun", Some(group))
            if native::plain(group.as_str()?.strip_prefix('@')?) && native::plain(name) =>
        {
            format!("{}/{name}", group.as_str()?)
        }
        (
            "npm" | "yarn" | "pnpm" | "bun" | "pip" | "poetry" | "uv" | "cargo" | "nuget"
            | "packages-props" | "bundler" | "pub" | "hex",
            None,
        ) if native::plain(name) => name.into(),
        _ => return None,
    };
    if kind == "bun" && !super::node::valid_name(&name) {
        return None;
    }
    let (version, relation) = match c.get("version") {
        None if kind == "gomod" => ("", Some("root")),
        Some(v) if v.as_str()?.len() <= 64 => (v.as_str()?, None),
        _ => return None,
    };
    let mut pkg = match kind {
        "poetry" | "uv" => super::python::package(&name, version, relation, vec![])?,
        "bundler" => native::gem(&name, version, None, vec![])?.0,
        _ => native::package(upgrade::ecosystem(kind)?, &name, version, relation, vec![])?,
    };
    if kind == "nuget" && target.ends_with("packages.config") {
        pkg.id = None;
    }
    // Trivy writes an uppercase npm name lowercased, keeps its case in the ID and matches the
    // lowercase name on recheck.
    if kind == "npm" {
        let id = c["properties"][0]["value"].as_str()?;
        if id != pkg.id.as_deref()? && id.eq_ignore_ascii_case(pkg.id.as_deref()?) {
            pkg.id = Some(id.into());
        }
    }
    if kind == "pom" {
        let id = c["properties"][0]["value"].as_str()?;
        let (gav, suffix) = id.rsplit_once("::")?;
        if gav != pkg.id.as_deref()?
            || suffix.len() != 8
            || !suffix.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return None;
        }
        pkg.id = Some(id.into());
    }
    if kind == "pnpm" {
        let id = c["properties"][0]["value"].as_str()?;
        if id.contains('(') {
            if super::node::peer_base(id, true)? != pkg.id.as_deref()? {
                return None;
            }
            pkg.id = Some(id.to_owned());
        }
    }
    if matches!(kind, "npm" | "yarn" | "composer" | "pom")
        && let Some(licenses) = c.get("licenses")
    {
        let mut names = Vec::new();
        for choice in licenses.as_array()? {
            let name = choice["license"]["id"]
                .as_str()
                .or_else(|| choice["license"]["name"].as_str())
                .or_else(|| choice["expression"].as_str())?;
            if names.len() == 4 || names.contains(&name) {
                return None;
            }
            names.push(name);
        }
        pkg.metadata.insert("Licenses".into(), json!(names));
    }
    if kind == "gomod"
        && let Some(hashes) = c.get("hashes")
    {
        let hash = hashes[0]["content"].as_str()?;
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        pkg.metadata.insert(
            "Digests".into(),
            json!([{"Digest":format!("sha256:{hash}")}]),
        );
    }
    // Re-encode to check the PURL, version, properties and any extra evidence together.
    let expected = library(
        kind,
        &pkg,
        pkg.metadata["Identifier"]["PURL"].as_str()?,
        c["bom-ref"].as_str()?,
    )?;
    (expected == *c).then_some(pkg)
}

fn root_ref(bom: &Value) -> Option<&str> {
    let meta = &bom["metadata"];
    let root = &meta["component"];
    let [tool] = meta["tools"]["components"].as_array()?.as_slice() else {
        return None;
    };
    let mut expected = json!({"type":"application","name":tool["name"].as_str()?,"version":tool["version"].as_str()?});
    if let Some(group) = tool.get("group") {
        expected["group"] = json!(group.as_str()?);
    }
    if let Some(maker) = tool.get("manufacturer") {
        expected["manufacturer"] = json!({"name":maker["name"].as_str()?});
    }
    if meta.as_object()?.len() != 3 + usize::from(meta.get("properties").is_some())
        || !meta["timestamp"].is_string()
        || meta["tools"].as_object()?.len() != 1
        || *tool != expected
        || root.as_object()?.len() != 4
        || root["type"] != "application"
        || !root["name"].is_string()
        || root["properties"] != json!([property("SchemaVersion", "2")])
    {
        return None;
    }
    root["bom-ref"].as_str()
}

fn manifest_kind(target: &str) -> Option<&'static str> {
    Some(match target.rsplit('/').next()? {
        "package-lock.json" => "npm",
        "pnpm-lock.yaml" => "pnpm",
        "yarn.lock" => "yarn",
        "bun.lock" => "bun",
        "gradle.lockfile" => "gradle",
        "pom.xml" => "pom",
        "packages.lock.json" | "packages.config" => "nuget",
        "Directory.Packages.props" => "packages-props",
        "go.mod" => "gomod",
        "pubspec.lock" => "pub",
        "Gemfile.lock" => "bundler",
        "Cargo.lock" => "cargo",
        "requirements.txt" => "pip",
        "poetry.lock" => "poetry",
        "composer.lock" => "composer",
        "uv.lock" => "uv",
        "Package.resolved" => "swift",
        "mix.lock" => "hex",
        _ => return None,
    })
}

fn manifest(c: &Value) -> Option<(&str, &'static str)> {
    let target = c["name"].as_str()?;
    let kind = manifest_kind(target)?;
    let props = c["properties"].as_array()?;
    if c["type"] != "application"
        || c.as_object()?.len() != 4
        || target.len() > 1024
        || target.contains('\\')
        || target.chars().any(char::is_control)
        || target.split('/').any(|p| matches!(p, "" | "." | ".."))
        || props.first()? != &property("Class", "lang-pkgs")
        || props.get(1)? != &property("Type", kind)
        || props[2..].iter().any(|p| {
            !p["name"]
                .as_str()
                .is_some_and(|s| s.starts_with("paikata:dependency:"))
                || !p["value"].is_string()
                || p.as_object().is_none_or(|o| o.len() != 2)
        })
    {
        return None;
    }
    Some((target, kind))
}

pub(crate) struct Saved(Vec<Row>);

#[derive(Default)]
struct Exact<'a> {
    input: &'a [u8],
    ignore_layout: bool,
    quoted: bool,
    escaped: bool,
}

impl std::io::Write for Exact<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if !self.ignore_layout {
            self.input = self
                .input
                .strip_prefix(buf)
                .ok_or(std::io::ErrorKind::InvalidData)?;
            return Ok(buf.len());
        }
        for &byte in buf {
            if !self.quoted {
                self.input = self.input.trim_ascii_start();
            }
            self.input = self
                .input
                .strip_prefix(&[byte])
                .ok_or(std::io::ErrorKind::InvalidData)?;
            if self.escaped {
                self.escaped = false;
            } else if byte == b'\\' {
                self.escaped = true;
            } else if byte == b'"' {
                self.quoted = !self.quoted;
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// Value collapses duplicate JSON keys. Compare the parsed document with the original input.
fn exact_json(bom: &Value, input: &[u8]) -> bool {
    let mut exact = Exact {
        input,
        ..Default::default()
    };
    serde_json::to_writer_pretty(&mut exact, bom).is_ok() && exact.input.is_empty()
}

pub(crate) fn same_json_tokens(bom: &Value, input: &[u8]) -> bool {
    let mut exact = Exact {
        input,
        ignore_layout: true,
        ..Default::default()
    };
    serde_json::to_writer(&mut exact, bom).is_ok() && exact.input.trim_ascii_start().is_empty()
}

impl Saved {
    /// The error names the part of the inventory that needs Trivy, for the fallback metric.
    pub(crate) fn decode(bom: &Value, bytes: &[u8]) -> Result<Self, &'static str> {
        let mut part = "inventory";
        Self::read(bom, bytes, &mut part).ok_or(part)
    }

    fn read(bom: &Value, bytes: &[u8], part: &mut &'static str) -> Option<Self> {
        if bom["specVersion"] != "1.7"
            || bom["version"] != 1
            || bom["bomFormat"] != "CycloneDX"
            || bom["vulnerabilities"] != json!([])
            || bom.as_object()?.len() != 9
            || !bom["$schema"].is_string()
            || !bom["serialNumber"].is_string()
        {
            return None;
        }
        let root_id = root_ref(bom)?;
        let components = bom["components"].as_array()?;
        let links = bom["dependencies"].as_array()?;
        let properties = match bom["metadata"].get("properties") {
            None => &[][..],
            Some(p) if !p.as_array()?.is_empty() => p.as_array()?.as_slice(),
            _ => return None,
        };
        // Trivy reads only the metadata component. OSV's lookup reports the manifest gaps.
        let properties: Vec<_> = properties
            .iter()
            .filter(|p| {
                p["name"] != osv::GAP
                    || !(p["value"].is_string() && p.as_object().is_some_and(|o| o.len() == 2))
            })
            .collect();
        let flat_count = components
            .iter()
            .rev()
            .take_while(|c| c.get("bom-ref").is_none())
            .count();
        let (components, flat) = components.split_at(components.len() - flat_count);
        if components.len() + flat.len() > 50_512 || links.len() > components.len() + 1 {
            return None;
        }
        *part = "supplemental";
        // Trivy skips a package without a version, and these carry no licence: unresolved ranges
        // and unpinned requirements that OSV's lookup reports as gaps.
        let (unversioned, flat): (Vec<_>, Vec<_>) =
            flat.iter().partition(|c| c.get("version").is_none());
        for c in &unversioned {
            let name = c["name"].as_str()?;
            let mut expected = json!({"type":"library","name":name});
            let purl = match (c["purl"].as_str()?.split_once('/')?.0, c.get("group")) {
                ("pkg:pypi", None) => format!("pkg:pypi/{name}"),
                ("pkg:npm", None) => format!("pkg:npm/{name}"),
                ("pkg:npm", Some(group)) => {
                    let scope = group.as_str()?.strip_prefix('@')?;
                    if !native::plain(scope) {
                        return None;
                    }
                    expected["group"] = group.clone();
                    format!("pkg:npm/%40{scope}/{name}")
                }
                _ => return None,
            };
            expected["purl"] = json!(purl);
            if **c != expected || !native::plain(name) {
                return None;
            }
        }
        *part = "graph";
        let mut edges = BTreeMap::new();
        let mut budget = 100_000usize;
        for link in links {
            let id = link["ref"].as_str()?;
            let children = link["dependsOn"].as_array()?;
            budget = budget.checked_sub(children.len())?;
            if link.as_object()?.len() != 2
                || id.is_empty()
                || id.len() > 1024
                || edges.insert(id, children).is_some()
            {
                return None;
            }
        }
        let mut remaining = BTreeMap::new();
        for c in components {
            let id = c["bom-ref"].as_str()?;
            if id.is_empty()
                || id.len() > 1024
                || id == root_id
                || remaining.insert(id, c).is_some()
            {
                return None;
            }
        }
        let apps = edges.remove(root_id)?;
        if apps.len() > 512 {
            return None;
        }
        let row = |target: &str, kind: &str, packages| Row {
            target: target.into(),
            package_type: Some(kind.into()),
            class: Some("lang-pkgs".into()),
            packages: Some(packages),
            vulnerabilities: None,
            licenses: None,
        };
        let mut rows = BTreeMap::new();
        let mut libraries = 50_000usize.checked_sub(unversioned.len())?;
        for app in apps {
            let id = app.as_str()?;
            let c = remaining.remove(id)?;
            *part = "manifest";
            let (target, kind) = manifest(c)?;
            *part = "graph";
            let mut queue: Vec<_> = edges.remove(id)?.iter().collect();
            let mut seen = BTreeSet::new();
            let mut packages = BTreeMap::new();
            while let Some(child) = queue.pop() {
                let key = child.as_str()?;
                if !seen.insert(key) {
                    continue;
                }
                // A reference reached from two manifests has no unambiguous owner.
                libraries = libraries.checked_sub(1)?;
                let library = remaining.remove(key)?;
                *part = "package";
                let pkg = read_library(library, kind, target)?;
                *part = "graph";
                let coordinate = (
                    pkg.metadata.get("Name")?.as_str()?.to_owned(),
                    pkg.metadata
                        .get("Version")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    // Trivy checks each pnpm peer set of a package as its own package.
                    if kind == "pnpm" { pkg.id.clone() } else { None },
                );
                if packages.insert(coordinate, pkg).is_some() {
                    return None;
                }
                // Trivy omits the row when none of a package's dependency keys resolve.
                if let Some(children) = edges.remove(key) {
                    queue.extend(children);
                } else if !matches!(kind, "npm" | "yarn") {
                    return None;
                }
            }
            if packages.is_empty()
                || rows.contains_key(target)
                || (!packages.keys().any(|(_, v, _)| !v.is_empty())
                    && (kind != "gomod" || packages.len() != 1))
            {
                return None;
            }
            rows.insert(target, row(target, kind, packages.into_values().collect()));
        }
        *part = "supplemental";
        let mut flat_results = Vec::new();
        let (crates, flat): (Vec<&Value>, Vec<&Value>) = flat.into_iter().partition(|c| {
            c["purl"]
                .as_str()
                .is_some_and(|url| url.starts_with("pkg:cargo/"))
        });
        {
            let mut unlisted = BTreeSet::new();
            let mut extra = BTreeSet::new();
            for prop in properties {
                libraries = libraries.checked_sub(1)?;
                let (pkg, target) = osv::source_property(prop)?;
                let owner = match pkg.ecosystem.as_str() {
                    // A crate the lock lists but Trivy leaves out, such as a dev dependency.
                    "crates.io" => {
                        unlisted.insert(pkg);
                        rows.get(target.as_str())?.package_type.as_deref()? == "cargo"
                    }
                    // Trivy groups these by language. OSV's lookup restores the file.
                    "npm" | "Maven" | "PyPI" | "Packagist"
                        if osv::unlisted(&target) && !rows.contains_key(target.as_str()) =>
                    {
                        extra.insert(pkg);
                        true
                    }
                    "Maven" => rows.get(target.as_str())?.package_type.as_deref()? == "pom",
                    // OSV's spelling of a name Trivy lowercases, or a platform package the lock
                    // lists but Trivy leaves out.
                    "npm" => matches!(
                        rows.get(target.as_str())?.package_type.as_deref()?,
                        "npm" | "yarn" | "pnpm"
                    ),
                    "NuGet" if osv::project(&target) => {
                        let path = std::path::Path::new(&target);
                        ["packages.lock.json", "packages.config"]
                            .iter()
                            .any(|name| {
                                path.with_file_name(name)
                                    .to_str()
                                    .is_some_and(|p| rows.contains_key(p))
                            })
                    }
                    "NuGet" => {
                        target.ends_with("packages.config") && rows.contains_key(target.as_str())
                    }
                    _ => false,
                };
                if !owner {
                    return None;
                }
            }
            if extra.len() != flat.len() || unlisted.len() != crates.len() {
                return None;
            }
            let shipped = |urls: &BTreeSet<&str>| {
                components
                    .iter()
                    .any(|c| c["purl"].as_str().is_some_and(|url| urls.contains(url)))
            };
            if !crates.is_empty() {
                let mut packages = Vec::with_capacity(crates.len());
                let mut urls = BTreeSet::new();
                for (key, c) in unlisted.into_iter().zip(crates) {
                    let pkg = native::package("cargo", &key.name, &key.version, None, vec![])?;
                    if *c
                        != json!({"type":"library","name":key.name,"version":key.version,"purl":pkg.metadata["Identifier"]["PURL"]})
                    {
                        return None;
                    }
                    urls.insert(c["purl"].as_str()?);
                    packages.push(pkg);
                }
                if shipped(&urls) {
                    return None;
                }
                // Trivy checks unreferenced crates as a separate flat result, without a manifest target.
                rows.insert("", row("", "cargo", packages));
            }
            if !flat.is_empty() {
                let mut urls = BTreeSet::new();
                for (key, c) in extra.iter().zip(&flat) {
                    let mut expected = osv::component(key).ok()?;
                    if c.get("properties").is_some() {
                        expected["properties"] = json!([osv::declared()]);
                    }
                    if expected != **c {
                        return None;
                    }
                    urls.insert(c["purl"].as_str()?);
                }
                if shipped(&urls) {
                    return None;
                }
                let packages = extra
                    .iter()
                    .map(|key| (key.kind().unwrap_or_default(), &*key.name, &*key.version));
                for row in super::flat_rows(packages)? {
                    for pkg in row.packages.iter().flatten() {
                        if !urls.contains(pkg.metadata["Identifier"]["PURL"].as_str()?) {
                            return None;
                        }
                    }
                    flat_results.push(row);
                }
            }
        }
        *part = "graph";
        if !remaining.is_empty() || !edges.is_empty() {
            return None;
        }
        *part = "inventory";
        if !exact_json(bom, bytes) {
            return None;
        }
        flat_results.extend(rows.into_values());
        Some(Self(flat_results))
    }

    pub(crate) fn bundler_without_license_evidence(&self) -> bool {
        !self.0.is_empty()
            && self.0.iter().all(|row| {
                row.package_type.as_deref() == Some("bundler")
                    && row.packages.as_ref().is_some_and(|packages| {
                        packages
                            .iter()
                            .all(|p| !p.metadata.contains_key("Licenses"))
                    })
            })
    }

    pub(crate) fn check(mut self, ctx: &Context) -> Option<(Vec<Finding>, advisories::Snapshot)> {
        if self.0.is_empty() {
            return Some((Vec::new(), advisories::Snapshot::new()));
        }
        let deadline = Instant::now() + Duration::from_secs(ctx.cli.timeout.min(600));
        let snapshot = native::detect(ctx, &mut self.0, deadline)?;
        let findings = take_findings(ctx, &mut self.0, "deps", true).ok()?;
        Some((findings, snapshot))
    }
}

fn trivy_url<'a>(kind: &str, pkg: &'a Package) -> Option<&'a str> {
    let data = &pkg.metadata;
    let name = data.get("Name")?.as_str()?;
    let version = match data.get("Version") {
        None if kind == "gomod" && pkg.relationship.as_deref() == Some("root") => "",
        Some(Value::String(v))
            if v.len() <= 64
                && (native::plain(v)
                    || matches!(kind, "cargo" | "pub")
                        && v.split_once('+').is_some_and(|(v, build)| {
                            native::plain(v) && native::plain(build)
                        })) =>
        {
            v.as_str()
        }
        _ => return None,
    };
    let identifier = data.get("Identifier")?.as_object()?;
    let url = identifier.get("PURL")?.as_str()?;
    let fields = [
        "Name",
        "Version",
        "Identifier",
        "AnalyzedBy",
        "Dev",
        "Locations",
        "Indirect",
        "DependsOn",
        "Licenses",
        "Digests",
    ];
    let analyzer = match kind {
        "gradle" => "gradle-lockfile",
        "pub" => "pubspec-lock",
        "hex" => "mix-lock",
        _ => kind,
    };
    if data.get("AnalyzedBy")?.as_str()? != analyzer
        || data.keys().any(|k| !fields.contains(&k.as_str()))
        || data.get("Dev").is_some_and(|v| !v.is_boolean())
        || identifier
            .keys()
            .any(|k| !matches!(k.as_str(), "PURL" | "UID"))
    {
        return None;
    }
    if let Some(digests) = data.get("Digests") {
        let [entry] = digests.as_array()?.as_slice() else {
            return None;
        };
        let hash = entry["Digest"].as_str()?.strip_prefix("sha256:")?;
        if kind != "gomod"
            || version.is_empty()
            || entry.as_object()?.len() != 2
            || entry["Source"] != "go-module-h1"
            || hash.len() != 64
            || !hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return None;
        }
    }
    let id = pkg.id.as_deref().unwrap_or_default();
    let relation = pkg.relationship.as_deref();
    if !matches!(
        relation,
        None | Some("direct" | "indirect" | "root" | "workspace")
    ) {
        return None;
    }
    let eco = upgrade::ecosystem(kind)?;
    match kind {
        "gomod" if native::module_name(name) && !data.contains_key("Licenses") => match relation? {
            "root" if version.is_empty() && id == name => {}
            "direct" | "indirect"
                if version.starts_with('v')
                    && id.rsplit_once('@')? == (name, version)
                    && !data.contains_key("DependsOn") => {}
            _ => return None,
        },
        "npm" | "pnpm" | "yarn" | "bun" => {
            let base = if kind == "pnpm" && id.contains('(') {
                super::node::peer_base(id, true)?
            } else {
                id
            };
            let lower = (kind == "npm").then(|| name.to_ascii_lowercase());
            if !super::node::valid_name(lower.as_deref().unwrap_or(name))
                || (matches!(kind, "npm" | "pnpm")
                    && matches!(relation, Some("root" | "workspace")))
                || base.rsplit_once('@')? != (name, version)
            {
                return None;
            }
        }
        "pip" | "nuget"
            if pkg.id.is_none()
                && native::plain(name)
                && relation.is_none()
                && !data.contains_key("DependsOn")
                && !data.contains_key("Licenses") => {}
        "pom" | "gradle" => {
            let (group, artifact) = name.split_once(':')?;
            let gav = if kind == "pom" {
                let (gav, suffix) = id.rsplit_once("::")?;
                if suffix.len() != 8 || !suffix.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return None;
                }
                gav
            } else {
                id
            };
            if !native::plain(group)
                || !native::plain(artifact)
                || gav.rsplit_once(':')? != (name, version)
            {
                return None;
            }
        }
        "composer"
            if name.split_once('/').is_some_and(|(vendor, package)| {
                native::plain(vendor) && native::plain(package)
            }) && id.rsplit_once('@')? == (name, version) => {}
        "cargo" | "poetry" | "uv" | "nuget" | "packages-props" | "bundler" | "pub" | "hex"
            if native::plain(name) && id.rsplit_once('@')? == (name, version) => {}
        "swift"
            if name.contains('/')
                && name.split('/').all(native::plain)
                && id.rsplit_once('@')? == (name, version) => {}
        _ => return None,
    }
    (url == native::package_url(eco, name, version)).then_some(url)
}

fn trivy_packages(rows: &[Row]) -> Option<()> {
    let mut targets = BTreeSet::new();
    let mut remaining = native::PACKAGES;
    let mut edges = 100_000usize;
    for row in rows {
        if row.class.as_deref() == Some("license") && row.packages.is_none() {
            continue;
        }
        let kind = row.package_type.as_deref()?;
        let packages = row.packages.as_ref()?;
        let file = row.target.rsplit('/').next()?;
        let expected = match file {
            "buildscript-gradle.lockfile" => "gradle",
            _ => manifest_kind(file)?,
        };
        if row.class.as_deref() != Some("lang-pkgs")
            || expected != kind
            || packages.is_empty()
            || !targets.insert(&row.target)
            || targets.len() > 512
        {
            return None;
        }
        remaining = remaining.checked_sub(packages.len())?;
        let mut uids = BTreeSet::new();
        let mut urls = BTreeSet::new();
        for pkg in packages {
            // Trivy resolves edges by UID and package ID, not PURL. Peer sets can share one PURL.
            let uid = pkg.metadata["Identifier"]["UID"].as_str()?;
            let url = if kind == "cargo" && nameless(pkg) {
                if pkg.relationship.as_deref() != Some("root")
                    || pkg.metadata.contains_key("Version")
                    || pkg.metadata["Identifier"].as_object()?.len() != 1
                {
                    return None;
                }
                ""
            } else {
                trivy_url(kind, pkg)?
            };
            if uid.is_empty() || !uids.insert(uid) || (kind != "pnpm" && !urls.insert(url)) {
                return None;
            }
            if let Some(deps) = pkg.metadata.get("DependsOn") {
                edges = edges.checked_sub(deps.as_array()?.len())?;
            }
        }
    }
    Some(())
}

impl Source {
    pub(crate) fn cyclonedx(&self) -> Option<Value> {
        let rows = self.inventory.results.as_deref().unwrap_or_default();
        if !self.native {
            let meta = &self.inventory.metadata;
            if advisories::custom_settings()
                || !matches!(
                    meta.get("ArtifactType")?.as_str()?,
                    "filesystem" | "repository"
                )
                || meta.get("Trivy")?["Version"] != native::TRIVY_VERSION
                || !meta.get("ArtifactName")?.is_string()
                || (rows.is_empty() && !meta.get("ReportID")?.is_string())
            {
                return None;
            }
            if let Some(metadata) = meta.get("Metadata")
                && metadata.as_object()?.keys().any(|key| {
                    !matches!(
                        key.as_str(),
                        "RepoURL"
                            | "Branch"
                            | "Tags"
                            | "Commit"
                            | "CommitMsg"
                            | "Author"
                            | "Committer"
                    )
                })
            {
                return None;
            }
            trivy_packages(rows)?;
        }
        fn purl(pkg: &Package) -> Option<&str> {
            pkg.metadata.get("Identifier")?.get("PURL")?.as_str()
        }
        let mut counts = BTreeMap::new();
        for pkg in rows
            .iter()
            .filter_map(|row| row.packages.as_ref())
            .flatten()
            .filter(|pkg| !nameless(pkg))
        {
            *counts.entry(purl(pkg)?).or_insert(0) += 1;
        }
        let mut random = BufReader::new(File::open("/dev/urandom").ok()?);
        let root = uuid(&mut random)?;
        let mut manifests = Vec::new();
        let mut components = Vec::new();
        let mut edges = Vec::new();
        for row in rows {
            let Some(packages) = &row.packages else {
                continue;
            };
            let kind = row.package_type.as_deref()?;
            let packages: Vec<_> = packages.iter().filter(|pkg| !nameless(pkg)).collect();
            let app = uuid(&mut random)?;
            let mut ids = BTreeMap::new();
            let mut children = BTreeSet::new();
            let mut refs = Vec::with_capacity(packages.len());
            for pkg in &packages {
                let url = purl(pkg)?;
                let id = if counts[url] == 1 {
                    url.to_owned()
                } else {
                    uuid(&mut random)?
                };
                components.push(library(kind, pkg, url, &id)?);
                if let Some(key) = pkg.id.as_deref()
                    && ids.insert(key, id.clone()).is_some()
                {
                    return None;
                }
                if let Some(deps) = pkg.metadata.get("DependsOn") {
                    for dep in deps.as_array()? {
                        children.insert(dep.as_str()?);
                    }
                }
                refs.push(id);
            }
            if !self.native
                && !matches!(kind, "npm" | "yarn")
                && children.iter().any(|key| !ids.contains_key(key))
            {
                return None;
            }
            if !self.native && kind == "gomod" {
                let mut roots = packages
                    .iter()
                    .filter(|p| p.relationship.as_deref() == Some("root"));
                let root = roots.next()?;
                let declared = root
                    .metadata
                    .get("DependsOn")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len);
                if roots.next().is_some()
                    || children.contains(root.id.as_deref()?)
                    || declared != children.len()
                    || children.len() + 1 != packages.len()
                {
                    return None;
                }
            }
            let has_root = packages
                .iter()
                .any(|p| p.relationship.as_deref() == Some("root"));
            let mut top = Vec::new();
            for (pkg, id) in packages.iter().zip(refs) {
                let direct = pkg.relationship.as_deref() == Some("direct");
                let attached = if direct && !self.native {
                    !has_root
                } else {
                    (direct
                        && matches!(
                            kind,
                            "npm" | "pnpm" | "bun" | "poetry" | "composer" | "nuget" | "bundler"
                        ))
                        || (direct && kind == "cargo" && !has_root)
                        || !pkg.id.as_deref().is_some_and(|k| children.contains(k))
                };
                if attached {
                    top.push(id.clone());
                }
                // Trivy drops a key naming no package in the file, such as an npm alias folder, and
                // leaves a package whose every key was dropped out of the graph.
                let declared = match pkg.metadata.get("DependsOn") {
                    Some(values) => values.as_array()?.as_slice(),
                    None => &[],
                };
                let mut deps = Vec::new();
                for dep in declared {
                    deps.extend(ids.get(dep.as_str()?));
                }
                if declared.is_empty() || !deps.is_empty() {
                    deps.sort_unstable();
                    edges.push(json!({"ref":id,"dependsOn":deps}));
                }
            }
            if top.is_empty() {
                return None;
            }
            top.sort_unstable();
            edges.push(json!({"ref":app,"dependsOn":top}));
            components.push(json!({"type":"application","bom-ref":app,"name":row.target,
                "properties":[property("Class","lang-pkgs"),property("Type",kind)]}));
            manifests.push(app);
        }
        manifests.sort_unstable();
        edges.push(json!({"ref":root,"dependsOn":manifests}));
        components.sort_unstable_by(|a, b| a["bom-ref"].as_str().cmp(&b["bom-ref"].as_str()));
        edges.sort_unstable_by(|a, b| a["ref"].as_str().cmp(&b["ref"].as_str()));
        let now = time::OffsetDateTime::now_utc();
        let timestamp = format!(
            "{}T{:02}:{:02}:{:02}+00:00",
            now.date(),
            now.hour(),
            now.minute(),
            now.second()
        );
        let mut bom = json!({
            "$schema":"http://cyclonedx.org/schema/bom-1.7.schema.json",
            "bomFormat":"CycloneDX","specVersion":"1.7","version":1,
            "serialNumber":format!("urn:uuid:{}",uuid(&mut random)?),
            "metadata":{"timestamp":timestamp,
                "tools":{"components":[{"type":"application","name":"paikata","version":env!("CARGO_PKG_VERSION")}]},
                "component":{"type":"application","bom-ref":root,"name":self.inventory.metadata.get("ArtifactName")?,
                "properties":[property("SchemaVersion","2")]}}
        });
        bom["components"] = Value::Array(components);
        bom["dependencies"] = Value::Array(edges);
        bom["vulnerabilities"] = json!([]);
        Some(bom)
    }
}

#[test]
fn trivy_conversion_requires_supported_package_evidence() {
    let pkg = json!({"ID":"a@1.2.3", "Name":"a", "Version":"1.2.3", "AnalyzedBy":"npm",
        "Relationship":"direct", "Identifier":{"PURL":"pkg:npm/a@1.2.3","UID":"one"}});
    let accepts = |packages: Value| {
        let row = serde_json::from_value(json!({"Target":"package-lock.json", "Class":"lang-pkgs",
            "Type":"npm", "Packages":packages}))
        .unwrap();
        trivy_packages(&[row]).is_some()
    };
    assert!(accepts(json!([pkg])));
    assert!(!accepts(json!([pkg, pkg])));
    for (field, value) in [
        ("FilePath", json!("extra")),
        ("Relationship", json!("root")),
        ("Identifier", json!({"PURL":"pkg:npm/b@1.2.3"})),
        ("ID", json!("a@2.0.0")),
    ] {
        let mut other = pkg.clone();
        other[field] = value;
        assert!(!accepts(json!([other])), "{field}");
    }
}

#[test]
fn trivy_conversion_distinguishes_pnpm_peer_sets_by_uid() {
    let package = |uid: &str, peer: &str| {
        json!({
            "Name":"demo", "Version":"1.0.0", "AnalyzedBy":"pnpm", "Relationship":"direct",
            "ID":format!("demo@1.0.0({peer})"), "Identifier":{"PURL":"pkg:npm/demo@1.0.0","UID":uid}
        })
    };
    let accepts = |other: Value| {
        let row = serde_json::from_value(json!({
            "Target":"pnpm-lock.yaml", "Class":"lang-pkgs", "Type":"pnpm",
            "Packages":[package("one", "peer@1.0.0"), other]
        }))
        .unwrap();
        trivy_packages(&[row]).is_some()
    };
    assert!(accepts(package("two", "peer@2.0.0")));
    assert!(!accepts(package("one", "peer@2.0.0")));
    assert!(!accepts(package("two", "bad suffix")));
}

#[test]
fn trivy_module_conversion_requires_one_supported_checksum() {
    let mut pkg = native::package(
        "golang",
        "example.org/lib",
        "v1.0.0",
        Some("direct"),
        vec![],
    )
    .unwrap();
    pkg.metadata.insert("AnalyzedBy".into(), json!("gomod"));
    let digest = json!({"Source":"go-module-h1", "Digest":format!("sha256:{}", "0".repeat(64))});
    pkg.metadata.insert("Digests".into(), json!([digest]));
    assert!(trivy_url("gomod", &pkg).is_some());
    for invalid in [
        json!([digest, digest]),
        json!([{"Source":"other", "Digest":digest["Digest"]}]),
        json!([{"Source":"go-module-h1", "Digest":"sha256:00"}]),
    ] {
        pkg.metadata.insert("Digests".into(), invalid);
        assert!(trivy_url("gomod", &pkg).is_none());
    }
}

#[test]
fn image_layout_preserves_json_string_bytes_and_escapes() {
    let input = br#" { "a" : [ " \"quoted\" ", "x  y", "a\\", "z" ] } "#;
    let bom: Value = serde_json::from_slice(input).unwrap();
    assert!(same_json_tokens(&bom, input));
    assert!(!same_json_tokens(
        &bom,
        br#"{"a":[" \"quoted\" ","x y","a\\","z"]}"#
    ));
    assert!(!same_json_tokens(
        &bom,
        br#"{"a":[" \"quoted\" ","x  y","a\\","\u007a"]}"#
    ));
    assert!(!exact_json(&bom, input));
}

#[test]
fn saved_inventory_requires_consistent_coordinates_and_one_owner_per_reference() {
    let rows = ["package-lock.json", "sub/package-lock.json"].map(|target| Row {
        target: target.into(),
        package_type: Some("npm".into()),
        class: Some("lang-pkgs".into()),
        packages: Some(vec![
            native::package("npm", "@demo/shared", "1.2.3", Some("direct"), vec![]).unwrap(),
        ]),
        licenses: None,
        vulnerabilities: None,
    });
    let source = Source {
        native: true,
        labels: Default::default(),
        snapshot: None,
        inventory: super::TrivyReport {
            schema_version: 2,
            results: Some(rows.into()),
            metadata: BTreeMap::from([("ArtifactName".into(), json!("fixture"))]),
        },
    };
    let mut bom = source.cyclonedx().unwrap();
    bom["metadata"]["tools"]["components"][0]["name"] = json!("another writer");
    let decode = |b: &Value| Saved::decode(b, &serde_json::to_vec_pretty(b).unwrap()).ok();
    assert_eq!(decode(&bom).unwrap().0.len(), 2);
    let part = |edit: &dyn Fn(&mut Value)| {
        let mut bom = bom.clone();
        edit(&mut bom);
        Saved::decode(&bom, &serde_json::to_vec_pretty(&bom).unwrap()).err()
    };
    let first = |kind: &str| {
        let components = bom["components"].as_array().unwrap();
        components.iter().position(|c| c["type"] == kind).unwrap()
    };
    let (lock, library) = (first("application"), first("library"));
    assert_eq!(part(&|b| b["version"] = json!(2)), Some("inventory"));
    assert_eq!(
        part(&|b| b["components"][lock]["properties"] = json!([])),
        Some("manifest")
    );
    assert_eq!(
        part(&|b| b["components"][library]["version"] = json!("1.2.4")),
        Some("package")
    );
    assert_eq!(
        part(&|b| {
            let id = b["components"][lock]["bom-ref"].clone();
            let links = b["dependencies"].as_array_mut().unwrap();
            links.retain(|link| link["ref"] != id);
        }),
        Some("graph")
    );
    assert_eq!(
        part(&|b| {
            let flat = json!({"type":"library","name":"a","version":"1","purl":"pkg:golang/a@1"});
            b["components"].as_array_mut().unwrap().push(flat);
        }),
        Some("supplemental")
    );
    let duplicate =
        serde_json::to_string_pretty(&bom)
            .unwrap()
            .replacen('{', "{\"components\":[],", 1);
    assert!(Saved::decode(&bom, duplicate.as_bytes()).is_err());
    let index = bom["components"]
        .as_array()
        .unwrap()
        .iter()
        .position(|c| c["type"] == "library")
        .unwrap();
    for (field, value) in [
        ("purl", json!("pkg:npm/%40demo/shared@1.2.4")),
        ("version", json!("1.2.4")),
        ("properties", json!([])),
        (
            "licenses",
            json!([{"license":{"id":"MIT","name":"GPL-3.0-only"}}]),
        ),
        ("licenses", json!([{"license":{"id":"MIT OR ISC"}}])),
        ("licenses", json!([{"expression":"(MIT OR ISC)"}])),
        (
            "licenses",
            json!([{"expression":"MIT OR ISC"},{"license":{"id":"ISC"}}]),
        ),
        ("components", json!([{"type":"library"}])),
    ] {
        let mut bad = bom.clone();
        bad["components"][index][field] = value;
        assert!(decode(&bad).is_none(), "{field}");
    }
    let apps: Vec<_> = bom["dependencies"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
        .filter(|(_, row)| row["dependsOn"].as_array().unwrap().len() == 1)
        .map(|(i, _)| i)
        .collect();
    let other = bom["dependencies"][apps[1]]["dependsOn"][0].clone();
    for edge in [json!(["missing"]), json!([]), json!([other])] {
        let mut bad = bom.clone();
        bad["dependencies"][apps[0]]["dependsOn"] = edge;
        assert!(decode(&bad).is_none());
    }
    bom["dependencies"][0]["ref"] = bom["dependencies"][1]["ref"].clone();
    assert!(decode(&bom).is_none());
}

#[test]
fn dangling_dependency_keys_are_dropped_as_trivy_does() {
    let deps = |d: &[&str]| d.iter().map(|s| s.to_string()).collect();
    let packages = vec![
        native::package(
            "npm",
            "cliui",
            "8.0.2",
            Some("direct"),
            deps(&["wrap-ansi-cjs@7.0.0", "wrap-ansi@7.0.0"]),
        )
        .unwrap(),
        native::package("npm", "wrap-ansi", "7.0.0", Some("indirect"), vec![]).unwrap(),
        native::package(
            "npm",
            "only-alias",
            "1.0.0",
            Some("direct"),
            deps(&["strip-ansi-cjs@6.0.1"]),
        )
        .unwrap(),
    ];
    let source = Source {
        native: true,
        labels: Default::default(),
        snapshot: None,
        inventory: super::TrivyReport {
            schema_version: 2,
            results: Some(vec![Row {
                target: "package-lock.json".into(),
                package_type: Some("npm".into()),
                class: Some("lang-pkgs".into()),
                packages: Some(packages),
                licenses: None,
                vulnerabilities: None,
            }]),
            metadata: BTreeMap::from([("ArtifactName".into(), json!("fixture"))]),
        },
    };
    let bom = source.cyclonedx().unwrap();
    let edges: BTreeMap<_, _> = bom["dependencies"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| (e["ref"].as_str().unwrap(), e["dependsOn"].clone()))
        .collect();
    assert_eq!(
        edges["pkg:npm/cliui@8.0.2"],
        json!(["pkg:npm/wrap-ansi@7.0.0"])
    );
    assert_eq!(edges["pkg:npm/wrap-ansi@7.0.0"], json!([]));
    assert!(!edges.contains_key("pkg:npm/only-alias@1.0.0"));
    let decode = |b: &Value| Saved::decode(b, &serde_json::to_vec_pretty(b).unwrap()).ok();
    let saved = decode(&bom).unwrap();
    let packages = saved.0[0].packages.as_ref().unwrap();
    assert_eq!(packages.len(), 3);
    assert!(
        packages
            .iter()
            .any(|p| p.id.as_deref() == Some("only-alias@1.0.0"))
    );

    let mut bad = bom.clone();
    bad["dependencies"]
        .as_array_mut()
        .unwrap()
        .push(json!({"ref":"unknown", "dependsOn":[]}));
    assert!(decode(&bad).is_none());
    for (id, children) in edges {
        if children != json!([]) {
            let mut bad = bom.clone();
            bad["dependencies"]
                .as_array_mut()
                .unwrap()
                .retain(|d| d["ref"] != id);
            assert!(decode(&bad).is_none());
        }
    }
}

#[test]
fn unversioned_components_and_manifest_gaps_are_left_to_osv() {
    let row = Row {
        target: "package-lock.json".into(),
        package_type: Some("npm".into()),
        class: Some("lang-pkgs".into()),
        packages: Some(vec![
            native::package("npm", "a", "1.0.0", Some("direct"), vec![]).unwrap(),
        ]),
        licenses: None,
        vulnerabilities: None,
    };
    let source = |rows: Vec<Row>| Source {
        native: true,
        labels: Default::default(),
        snapshot: None,
        inventory: super::TrivyReport {
            schema_version: 2,
            results: Some(rows),
            metadata: BTreeMap::from([("ArtifactName".into(), json!("fixture"))]),
        },
    };
    let decode = |b: &Value| {
        Saved::decode(b, &serde_json::to_vec_pretty(b).unwrap())
            .ok()
            .map(|saved| saved.0.len())
    };
    let gap = json!({"name":osv::GAP,"value":"unresolved_dependency"});
    let unversioned = [
        json!({"type":"library","name":"vite","purl":"pkg:npm/vite"}),
        json!({"type":"library","group":"@types","name":"node","purl":"pkg:npm/%40types/node"}),
        json!({"type":"library","name":"gunicorn","purl":"pkg:pypi/gunicorn"}),
    ];
    let mut bom = source(vec![row]).cyclonedx().unwrap();
    bom["metadata"]["properties"] = json!([gap]);
    bom["components"]
        .as_array_mut()
        .unwrap()
        .extend(unversioned.clone());
    assert_eq!(decode(&bom), Some(1));
    let mut empty = source(vec![]).cyclonedx().unwrap();
    empty["metadata"]["properties"] = json!([gap]);
    assert_eq!(decode(&empty), Some(0));
    let last = bom["components"].as_array().unwrap().len() - 1;
    for (field, value) in [
        ("version", json!("1.0.0")),
        ("purl", json!("pkg:pypi/other")),
        ("purl", json!("pkg:gem/gunicorn")),
        ("licenses", json!([{"license":{"id":"MIT"}}])),
    ] {
        let mut bad = bom.clone();
        bad["components"][last][field] = value;
        assert!(decode(&bad).is_none(), "{field}");
    }
    let mut bad = bom.clone();
    bad["components"][last - 1]["group"] = json!("types");
    assert!(decode(&bad).is_none());
    bom["metadata"]["properties"] = json!([{"name":osv::GAP,"value":1}]);
    assert!(decode(&bom).is_none());
}

#[test]
fn saved_gem_prereleases_preserve_identity_without_becoming_stable_releases() {
    let read = |version: &str| {
        let c = json!({
            "type":"library", "bom-ref":"gem", "name":"demo", "version":version,
            "purl":format!("pkg:gem/demo@{version}"),
            "properties":[property("PkgID", &format!("demo@{version}")), property("PkgType", "bundler")]
        });
        read_library(&c, "bundler", "Gemfile.lock")
    };
    for version in ["2.0.0.alpha", "5.2.0.beta2", "3.2.9.rc2"] {
        let pkg = read(version).unwrap();
        assert_eq!(pkg.metadata["Version"], version);
        assert_eq!(pkg.id.unwrap(), format!("demo@{version}"));
        let checked = native::package("gem", "demo", version, None, vec![]).unwrap();
        assert_eq!(checked.metadata["Version"], version);
    }
    for version in [
        "5.2.beta2",
        "5.2.0.beta2.1",
        "5.2.0.rcx",
        "5.2.0.dev",
        "5.2.0-rc2",
    ] {
        assert!(read(version).is_none(), "{version}");
    }
}

#[test]
fn flat_components_require_a_matching_file_trivy_does_not_read() {
    let mut bom = Source {
        native: true,
        labels: Default::default(),
        snapshot: None,
        inventory: super::TrivyReport {
            schema_version: 2,
            results: Some(vec![]),
            metadata: BTreeMap::from([("ArtifactName".into(), json!("fixture"))]),
        },
    }
    .cyclonedx()
    .unwrap();
    let decode = |b: &Value| Saved::decode(b, &serde_json::to_vec_pretty(b).unwrap()).ok();
    let key = osv::Package::new("npm", "@demo/flat", "1.2.3").unwrap();
    let prop = |file: &str| json!({"name":osv::EXTRA,"value":json!([key,file]).to_string()});
    bom["components"] = json!([osv::component(&key).unwrap()]);
    assert!(decode(&bom).is_none());
    bom["metadata"]["properties"] = json!([prop("app/deno.lock")]);
    let saved = decode(&bom).unwrap();
    let row = &saved.0[0];
    assert_eq!(row.target, "Node.js");
    assert_eq!(row.package_type.as_deref(), Some("node-pkg"));
    assert_eq!(
        row.packages.as_ref().unwrap()[0].id.as_deref(),
        Some("@demo/flat@1.2.3")
    );
    for path in [
        "../deno.lock",
        "/deno.lock",
        "bun.lock",
        "package-lock.json",
    ] {
        let mut bad = bom.clone();
        bad["metadata"]["properties"][0] = prop(path);
        assert!(decode(&bad).is_none(), "{path}");
    }
    let mut bad = bom.clone();
    bad["components"][0]["version"] = json!("1.2.4");
    assert!(decode(&bad).is_none());
    // One flat component can come from several files.
    bom["metadata"]["properties"] = json!([prop("app/deno.lock"), prop("deno.lock")]);
    assert_eq!(
        decode(&bom).unwrap().0[0].packages.as_ref().unwrap().len(),
        1
    );
    let java = osv::Package::new("maven", "org.demo:lib", "1.2.3").unwrap();
    bom["components"]
        .as_array_mut()
        .unwrap()
        .insert(0, osv::component(&java).unwrap());
    assert!(decode(&bom).is_none());
    bom["metadata"]["properties"].as_array_mut().unwrap().push(
        json!({"name":osv::EXTRA,"value":json!([java,"gradle/libs.versions.toml"]).to_string()}),
    );
    bom["components"][0]["properties"] = json!([{"name":"other","value":"true"}]);
    assert!(decode(&bom).is_none());
    bom["components"][0]["properties"] = json!([osv::declared()]);
    let saved = decode(&bom).unwrap();
    let targets: Vec<_> = saved.0.iter().map(|row| row.target.as_str()).collect();
    assert_eq!(targets, ["Java", "Node.js"]);
}

#[test]
fn rechecks_keep_trivy_ids_for_uppercase_names_and_peer_sets() {
    let row = |kind: &str, packages: Vec<Package>| Row {
        target: if kind == "npm" {
            "package-lock.json"
        } else {
            "pnpm-lock.yaml"
        }
        .into(),
        package_type: Some(kind.into()),
        class: Some("lang-pkgs".into()),
        packages: Some(packages),
        licenses: None,
        vulnerabilities: None,
    };
    let saved = |rows: Vec<Row>| {
        let bom = Source {
            native: true,
            labels: Default::default(),
            snapshot: None,
            inventory: super::TrivyReport {
                schema_version: 2,
                results: Some(rows),
                metadata: BTreeMap::from([("ArtifactName".into(), json!("fixture"))]),
            },
        }
        .cyclonedx()
        .unwrap();
        Saved::decode(&bom, &serde_json::to_vec_pretty(&bom).unwrap()).ok()
    };
    let pkg = |name: &str, version: &str, id: &str| {
        let mut pkg = native::package("npm", name, version, Some("direct"), vec![]).unwrap();
        pkg.id = Some(id.into());
        pkg
    };
    let upper = saved(vec![row(
        "npm",
        vec![pkg("JSONStream", "1.3.5", "JSONStream@1.3.5")],
    )])
    .unwrap();
    let read = &upper.0[0].packages.as_ref().unwrap()[0];
    assert_eq!(read.metadata["Name"], "jsonstream");
    assert_eq!(read.id.as_deref(), Some("JSONStream@1.3.5"));
    let peers = [
        "fdir@6.5.0(picomatch@4.0.4)",
        "fdir@6.5.0(picomatch@4.0.7)",
        "plugin@1.0.0(vue@packages+vue)",
    ];
    let packages = |ids: &[&str]| {
        ids.iter()
            .map(|id| {
                let (name, version) = id.split_once('(').unwrap().0.split_once('@').unwrap();
                pkg(name, version, id)
            })
            .collect()
    };
    let read = saved(vec![row("pnpm", packages(&peers))]).unwrap();
    let ids: Vec<_> = read.0[0]
        .packages
        .as_ref()
        .unwrap()
        .iter()
        .map(|p| p.id.clone().unwrap())
        .collect();
    assert_eq!(ids, peers);
    assert!(saved(vec![row("pnpm", packages(&["plugin@1.0.0(vue@..+vue)"]))]).is_none());
    assert!(
        saved(vec![row(
            "npm",
            vec![pkg("a", "1.0.0", "a@1.0.0"), pkg("a", "1.0.0", "A@1.0.0")]
        )])
        .is_none()
    );
}
