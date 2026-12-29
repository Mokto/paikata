use super::{
    Found, Input, Rows, Text, decode, json,
    jvm::{children, document, value},
    leading_json,
    node::yaml,
    text,
};
use roxmltree::Node;
use serde::Deserialize;
use std::collections::BTreeMap;

/// A package URL as an OSV ecosystem and a coordinate. The ecosystem is empty when OSV has none.
fn purl(url: &str) -> Option<Found> {
    let rest = url.trim().strip_prefix("pkg:")?.trim_start_matches('/');
    let rest = rest.split('#').next()?;
    let (rest, qualifiers) = rest.split_once('?').unwrap_or((rest, ""));
    let (kind, path) = rest.split_once('/')?;
    let path = path.trim_matches('/');
    let (path, version) = match path.rsplit_once('@') {
        Some((path, version)) if !version.contains('/') && !path.is_empty() => (path, version),
        _ => (path, ""),
    };
    let (namespace, name) = path.rsplit_once('/').unwrap_or(("", path));
    let (namespace, mut name) = (decode(namespace)?, decode(name)?);
    let version = decode(version)?;
    let kind = kind.to_ascii_lowercase();
    let mut pairs = qualifiers
        .split('&')
        .filter_map(|pair| pair.split_once('='));
    let distro = pairs.find(|(key, _)| key.eq_ignore_ascii_case("distro"));
    let distro = distro.map_or(Some(String::new()), |(_, value)| decode(value))?;
    let ecosystem = match kind.as_str() {
        "pypi" => "PyPI",
        "maven" => "Maven",
        "npm" => "npm",
        "golang" => "Go",
        "opam" => "opam",
        "conan" => "ConanCenter",
        "cran" => "CRAN",
        "gem" => "RubyGems",
        "nuget" => "NuGet",
        "hackage" => "Hackage",
        "hex" => "Hex",
        "composer" => "Packagist",
        "cargo" => "crates.io",
        "julia" => "Julia",
        "pub" => "Pub",
        "swift" => "SwiftURL",
        "github" => "GitHub Actions",
        "deb" => {
            let debian = namespace.eq_ignore_ascii_case("debian")
                || !namespace.eq_ignore_ascii_case("ubuntu")
                    && distro.to_ascii_lowercase().starts_with("debian");
            let release = distro.rsplit('-').next().unwrap_or("").to_ascii_lowercase();
            let release = match release.as_str() {
                "wheezy" => "7",
                "jessie" => "8",
                "stretch" => "9",
                "buster" => "10",
                "bullseye" => "11",
                "bookworm" => "12",
                "trixie" => "13",
                "forky" => "14",
                other => other,
            };
            let ecosystem = match (debian, release) {
                (false, _) => String::new(),
                (true, "") => "Debian".into(),
                (true, release) => format!("Debian:{release}"),
            };
            return Some(Found::new(&ecosystem, name, version));
        }
        _ => "",
    };
    if !namespace.is_empty() {
        let separator = if ecosystem == "Maven" { ':' } else { '/' };
        name = format!("{namespace}{separator}{name}");
    }
    Some(Found::new(ecosystem, name, version))
}

#[derive(Deserialize)]
struct Component {
    name: Text,
    version: Text,
    cpe: Text,
    purl: Text,
    components: Option<Vec<Component>>,
}

fn components(all: Vec<Component>, rows: &mut Vec<Found>) {
    for component in all {
        let found = component
            .purl
            .filter(|p| !p.is_empty())
            .and_then(|p| purl(&p));
        let cpe = component.cpe.is_some_and(|cpe| !cpe.is_empty());
        if let Some(mut found) = found.or_else(|| cpe.then(Found::default)) {
            if found.name.is_empty() {
                found.name = text(component.name);
            }
            if let Some(version) = component.version.filter(|v| !v.is_empty()) {
                found.version = version;
            }
            if found.ecosystem == "RubyGems" {
                let end = found.version.find('-').unwrap_or(found.version.len());
                found.version.truncate(end);
            }
            rows.push(found);
        }
        components(component.components.unwrap_or_default(), rows);
    }
}

#[derive(Deserialize)]
struct Bom {
    components: Option<Vec<Component>>,
}

impl Bom {
    fn from_xml(node: Node) -> Self {
        let component = |node| {
            let text = |name| Some(value(node, name));
            Component {
                name: text("name"),
                version: text("version"),
                cpe: text("cpe"),
                purl: text("purl"),
                components: Self::from_xml(node).components,
            }
        };
        let all = children(node, "components").flat_map(|n| children(n, "component"));
        Self {
            components: Some(all.map(component).collect()),
        }
    }
}

pub(super) fn cyclonedx(input: &Input) -> Option<Rows> {
    let bom = if input.name().to_ascii_lowercase().ends_with(".xml") {
        let doc = document(&input.text)?;
        let doc = doc.parse()?;
        (doc.root_element().tag_name().name() == "bom").then_some(())?;
        Bom::from_xml(doc.root_element())
    } else {
        leading_json(&input.text)?
    };
    let mut rows = Vec::new();
    components(bom.components.unwrap_or_default(), &mut rows);
    Some(rows.into())
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Document {
    spdx_version: String,
    packages: Option<Vec<SpdxPackage>>,
    relationships: Option<Vec<Relationship>>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SpdxPackage {
    #[serde(rename = "SPDXID")]
    id: Text,
    name: Text,
    version_info: Text,
    external_refs: Option<Vec<Reference>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Reference {
    reference_type: Text,
    reference_locator: Text,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Relationship {
    spdx_element_id: Text,
    related_spdx_element: Text,
    relationship_type: Text,
}

/// Reads SPDX's `Tag: value` format.
fn tagged(text: &str) -> Option<Document> {
    let mut document = Document::default();
    let (mut packages, mut relationships) = (Vec::<SpdxPackage>::new(), Vec::new());
    // Files and snippets have identifiers too.
    let mut package = false;
    let mut block = false;
    for line in text.lines() {
        if block {
            block = !line.contains("</text>");
            continue;
        }
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (tag, value) = line.split_once(':')?;
        let value = value.trim();
        block = value.contains("<text>") && !value.contains("</text>");
        let mut words = value.split_whitespace().map(str::to_owned);
        match (tag, packages.last_mut()) {
            ("SPDXVersion", _) => document.spdx_version = value.into(),
            ("PackageName", _) => {
                package = true;
                packages.push(SpdxPackage {
                    name: Some(value.into()),
                    ..Default::default()
                });
            }
            ("FileName" | "SnippetSPDXID" | "LicenseID", _) => package = false,
            ("Relationship", _) => relationships.push(Relationship {
                spdx_element_id: words.next(),
                relationship_type: words.next(),
                related_spdx_element: words.next(),
            }),
            ("SPDXID", Some(pkg)) if package => pkg.id = Some(value.into()),
            ("PackageVersion", Some(pkg)) if package => pkg.version_info = Some(value.into()),
            ("ExternalRef", Some(pkg)) if package => {
                pkg.external_refs.get_or_insert_default().push(Reference {
                    reference_type: words.nth(1),
                    reference_locator: words.next(),
                });
            }
            _ => {}
        }
    }
    (document.packages, document.relationships) = (Some(packages), Some(relationships));
    Some(document)
}

pub(super) fn spdx(input: &Input) -> Option<Rows> {
    let name = input.name().to_ascii_lowercase();
    let document: Document = if name.ends_with(".json") || input.text.starts_with('{') {
        json(&input.text)?
    } else if name.ends_with(".yml") {
        yaml(&input.text)?.into_iter().next()?
    } else if name.ends_with(".spdx") {
        tagged(&input.text)?
    } else {
        // RDF is a gap.
        return None;
    };
    document.spdx_version.starts_with("SPDX-2.").then_some(())?;
    // A package with neither a package URL nor a CPE is a stub, which its counterpart replaces.
    let mut rows = BTreeMap::<String, (Found, bool)>::new();
    let id = |id: Text| text(id).trim().trim_start_matches("SPDXRef-").to_owned();
    for pkg in document.packages.unwrap_or_default() {
        let references = pkg.external_refs.unwrap_or_default();
        let (mut found, mut stub) = (Found::default(), true);
        let any = !references.is_empty();
        for reference in references {
            let locator = text(reference.reference_locator);
            let kind = text(reference.reference_type);
            match kind.rsplit('/').next() {
                Some("cpe23Type") => {
                    stub = false;
                    if found.name.is_empty() {
                        found.name = locator;
                    }
                }
                Some("purl") => {
                    if let Some(package) = purl(&locator) {
                        (found, stub) = (package, false);
                    }
                }
                _ => {}
            }
        }
        let id = id(pkg.id);
        if !any || id.is_empty() {
            continue;
        }
        if found.name.is_empty() {
            found.name = text(pkg.name);
        }
        if found.version.is_empty() {
            found.version = text(pkg.version_info);
        }
        rows.insert(id, (found, stub));
    }
    for relationship in document.relationships.unwrap_or_default() {
        let from = id(relationship.spdx_element_id);
        let to = id(relationship.related_spdx_element);
        let (child, parent) = match text(relationship.relationship_type).trim() {
            "DESCENDANT_OF" | "DESCENDENT_OF" => (from, to),
            "ANCESTOR_OF" => (to, from),
            _ => continue,
        };
        if child != parent && rows.contains_key(&child) && rows.contains_key(&parent) {
            if rows[&child].1 {
                rows.remove(&child);
            } else if rows[&parent].1 {
                rows.remove(&parent);
            }
        }
    }
    let rows = rows.into_values().map(|(found, _)| found);
    Some(rows.collect::<Vec<_>>().into())
}

/// OSV-Scanner's own list of packages.
pub(super) fn osv_scanner(input: &Input) -> Option<Rows> {
    #[derive(Deserialize)]
    struct List {
        results: Option<Vec<Source>>,
    }
    #[derive(Deserialize)]
    struct Source {
        packages: Option<Vec<Entry>>,
    }
    #[derive(Deserialize)]
    struct Entry {
        package: Listed,
    }
    #[derive(Deserialize)]
    struct Listed {
        ecosystem: Text,
        name: Text,
        version: Text,
        commit: Text,
    }
    let list: List = leading_json(&input.text)?;
    let sources = list.results.unwrap_or_default().into_iter();
    let packages = sources.flat_map(|source| source.packages.unwrap_or_default());
    let rows = packages.map(|Entry { package: pkg }| Found {
        commit: text(pkg.commit),
        ..Found::new(&text(pkg.ecosystem), text(pkg.name), text(pkg.version))
    });
    Some(rows.collect::<Vec<_>>().into())
}
