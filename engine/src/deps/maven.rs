use super::{Package, license, native};
use roxmltree::{Document, Node, ParsingOptions};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

fn fnv(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf29ce484222325u64, |h, &b| {
        h.wrapping_mul(0x100000001b3) ^ u64::from(b)
    })
}

// Trivy disambiguates identical GAVs in different POMs with hashstructure v2
// over {gav, path}. The path is absolute, even when the report target is relative.
fn field(key: &str, value: &str) -> u64 {
    let mut pair = [0; 16];
    pair[..8].copy_from_slice(&fnv(key.as_bytes()).to_le_bytes());
    pair[8..].copy_from_slice(&fnv(value.as_bytes()).to_le_bytes());
    fnv(&pair)
}

type Fields<'a> = BTreeMap<&'a str, Node<'a, 'a>>;

fn fields<'a>(node: Node<'a, 'a>, allowed: &[&str]) -> Option<Fields<'a>> {
    let mut fields = Fields::new();
    for child in node.children().filter(Node::is_element) {
        let key = child.tag_name().name();
        if !allowed.contains(&key) || fields.insert(key, child).is_some() {
            return None;
        }
    }
    Some(fields)
}

fn value<'a>(node: Node<'a, 'a>) -> Option<&'a str> {
    (node.children().count() == 1)
        .then(|| node.text())
        .flatten()
}

fn name(fields: &Fields) -> Option<String> {
    let group = value(*fields.get("groupId")?)?;
    let artifact = value(*fields.get("artifactId")?)?;
    if !native::plain(group)
        || !native::plain(artifact)
        || group.bytes().any(|b| b.is_ascii_uppercase())
    {
        return None;
    }
    Some(format!("{group}:{artifact}"))
}

type OsvOnly = Vec<(String, String)>;

pub(super) fn parse(text: &str, path: &str, limit: usize) -> Option<(Vec<Package>, OsvOnly)> {
    if limit == 0
        || text.len() > 1 << 20
        || text.matches('=').count() > 128
        || text.contains("<!DOCTYPE")
        || text.contains("<![CDATA[")
    {
        return None;
    }
    if let Some(decl) = text.trim_start_matches('\u{feff}').strip_prefix("<?xml") {
        let decl = decl.split_once("?>")?.0;
        if decl.contains("encoding") && !decl.to_ascii_lowercase().contains("encoding=\"utf-8\"") {
            return None;
        }
    }
    let doc = Document::parse_with_options(
        text,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 100_000,
        },
    )
    .ok()?;
    let root = doc.root_element();
    if !root.has_tag_name("project")
        || root.attributes().any(|a| a.name() != "schemaLocation")
        || root.descendants().skip(1).any(|n| {
            n.is_pi()
                || n.attributes().len() != 0
                || (n.is_element() && n.tag_name().namespace() != root.tag_name().namespace())
        })
    {
        return None;
    }
    let project = fields(
        root,
        &[
            "modelVersion",
            "groupId",
            "artifactId",
            "version",
            "name",
            "description",
            "developers",
            "url",
            "packaging",
            "properties",
            "licenses",
            "dependencyManagement",
            "dependencies",
        ],
    )?;
    let mut seen = BTreeSet::new();
    let mut props = BTreeMap::new();
    let coordinate = if project.contains_key("groupId")
        || project.contains_key("artifactId")
        || project.contains_key("version")
    {
        let name = name(&project)?;
        let version = value(*project.get("version")?)?;
        props.insert("project.version", version);
        seen.insert(name.clone());
        Some((name, version))
    } else {
        None
    };
    if let Some(node) = project.get("properties") {
        for p in node.children().filter(Node::is_element) {
            let key = p.tag_name().name();
            let val = value(p)?;
            if !native::plain(key)
                || key.starts_with("env.")
                || key.starts_with("project.")
                || key.starts_with("pom.")
                || matches!(key, "version" | "groupId" | "artifactId")
                || !native::plain(val)
                || props.insert(key, val).is_some()
            {
                return None;
            }
        }
    }
    let path_hash = field("path", path);
    let package = |name: &str, version: &str, role: &str, children| {
        let mut pkg = native::package("maven", name, version, Some(role), children)?;
        let id = pkg.id.as_mut()?;
        let hash = fnv(&(field("gav", id) ^ path_hash).to_le_bytes());
        id.push_str("::");
        id.push_str(format!("{hash:x}").get(..8)?);
        Some(pkg)
    };
    let management = match project.get("dependencyManagement") {
        Some(m) => Some(*fields(*m, &["dependencies"])?.get("dependencies")?),
        None => None,
    };
    let mut managed = BTreeMap::new();
    let mut packages = Vec::new();
    let mut extra = Vec::new();
    let mut children = Vec::new();
    let mut lines = text.match_indices('\n').map(|(i, _)| i).peekable();
    let mut line = 1;
    let mut line_at = |offset| {
        while lines.next_if(|i| *i < offset).is_some() {
            line += 1;
        }
        line
    };
    for (definitions, list) in [
        (true, management),
        (false, project.get("dependencies").copied()),
    ] {
        let Some(list) = list else { continue };
        for dep in list.children().filter(Node::is_element) {
            if !dep.has_tag_name("dependency") {
                return None;
            }
            let f = fields(
                dep,
                &[
                    "groupId",
                    "artifactId",
                    "version",
                    "scope",
                    "optional",
                    "type",
                ],
            )?;
            let name = name(&f)?;
            let version = match f.get("version") {
                Some(n) => {
                    let raw = value(*n)?;
                    if let Some(key) = raw.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
                        *props.get(key)?
                    } else {
                        raw
                    }
                }
                None => *managed.get(&name)?,
            };
            if definitions {
                if f.len() != 3
                    || managed.len() >= 10_000
                    || !native::plain(version)
                    || managed.insert(name, version).is_some()
                {
                    return None;
                }
                continue;
            }
            if seen.len() >= limit
                || !seen.insert(name.clone())
                || f.get("type").is_some_and(|n| value(*n) != Some("jar"))
            {
                return None;
            }
            let scope = match f.get("scope") {
                Some(n) => value(*n)?,
                None => "compile",
            };
            let optional = match f.get("optional") {
                Some(n) => value(*n)?.parse::<bool>().ok()?,
                None => false,
            };
            let mut pkg = package(&name, version, "direct", vec![])?;
            if optional || !matches!(scope, "compile" | "runtime") {
                if !matches!(
                    scope,
                    "compile" | "runtime" | "test" | "provided" | "system"
                ) {
                    return None;
                }
                extra.push((name, version.to_owned()));
                continue;
            }
            let span = dep.range();
            let start = line_at(span.start + text[span.clone()].find('>')?);
            let end = line_at(span.end);
            pkg.metadata.insert(
                "Locations".into(),
                json!([{"StartLine":start,"EndLine":end}]),
            );
            children.push(pkg.id.clone()?);
            packages.push(pkg);
        }
    }
    children.sort_unstable();
    let Some((root_name, root_version)) = coordinate else {
        if packages.is_empty() || project.contains_key("licenses") {
            return None;
        }
        native::sort(&mut packages);
        return Some((packages, extra));
    };
    let mut app = package(&root_name, root_version, "root", children)?;
    if let Some(list) = project.get("licenses") {
        let mut names = Vec::new();
        for item in list.children().filter(Node::is_element) {
            if !item.has_tag_name("license") || names.len() == 4 {
                return None;
            }
            let f = fields(item, &["name", "url", "distribution", "comments"])?;
            let raw = value(*f.get("name")?)?.trim();
            if raw.is_empty() || raw.len() > 1024 {
                return None;
            }
            let name = license::normalize(raw);
            if names.contains(&name) {
                return None;
            }
            names.push(name);
        }
        if !names.is_empty() {
            app.metadata.insert("Licenses".into(), json!(names));
        }
    }
    packages.push(app);
    native::sort(&mut packages);
    Some((packages, extra))
}

#[test]
fn managed_versions_keep_the_declaration_lines_and_the_two_inventories() {
    let xml = r#"<project>
<groupId>app</groupId><artifactId>demo</artifactId><version>1.0</version>
<properties><rev>2.14.1</rev></properties>
<dependencyManagement><dependencies>
<dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>${rev}</version></dependency>
</dependencies></dependencyManagement>
<dependencies>
<dependency>
<groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId>
</dependency>
<dependency><groupId>test</groupId><artifactId>runner</artifactId><scope>test</scope><version>1.2</version></dependency>
</dependencies></project>"#;
    let path = "/repo/pom.xml";
    let (packages, extra) = parse(xml, path, 3).unwrap();
    assert_eq!(packages.len(), 2);
    assert_eq!(packages[0].id.as_deref(), Some("app:demo:1.0::8a2448e7"));
    assert_eq!(packages[0].metadata["DependsOn"], json!([packages[1].id]));
    assert_eq!(packages[1].metadata["Version"], "2.14.1");
    assert_eq!(
        packages[1].metadata["Locations"],
        json!([{"StartLine":8,"EndLine":10}])
    );
    assert_eq!(extra, [("test:runner".into(), "1.2".into())]);
    assert!(parse(xml, path, 2).is_none());
    for bad in [
        xml.replace("<rev>", "<rev>1</rev><rev>"),
        xml.replace("${rev}", "${env.VERSION}"),
        xml.replace("2.14.1", "[2.14.1,3)"),
        xml.replace("<dependencies>", "<dependencies><dependency/>"),
        xml.replace("<project>", "<project><parent/>"),
        format!("<!DOCTYPE project>{xml}"),
    ] {
        assert!(parse(&bad, path, 3).is_none());
    }
}
