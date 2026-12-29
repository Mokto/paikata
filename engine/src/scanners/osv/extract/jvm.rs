use super::{Found, Input, Rows, join};
use regex::Regex;
use roxmltree::{Document, Node, ParsingOptions};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::LazyLock,
};

pub(super) fn gradle(input: &Input) -> Option<Rows> {
    let rows = input.text.lines().map(str::trim).filter_map(|line| {
        if line.starts_with('#') || line.starts_with("empty=") {
            return None;
        }
        let (group, rest) = line.split_once(':')?;
        let (artifact, rest) = rest.split_once(':')?;
        let version = rest.split_once('=')?.0;
        Some(Found::new("Maven", format!("{group}:{artifact}"), version))
    });
    Some(rows.collect::<Vec<_>>().into())
}

/// XML made acceptable to a strict parser. Go's, which OSV-Scanner uses, ignores namespaces and
/// document types, and these files' coordinates need neither.
pub(super) struct Xml<'a>(Cow<'a, str>);

pub(super) fn document(text: &str) -> Option<Xml<'_>> {
    static PREFIX: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"([<\s/])([A-Za-z_][\w.-]*):([A-Za-z_][\w.-]*)"#).unwrap());
    static ENTITY: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"&([A-Za-z][A-Za-z0-9]*);").unwrap());
    if text.contains("<!DOCTYPE") {
        return None;
    }
    let mut text = Cow::Borrowed(text);
    let standard = |name: &str| matches!(name, "amp" | "lt" | "gt" | "quot" | "apos");
    if ENTITY.captures_iter(&text).any(|m| !standard(&m[1])) {
        let clean = ENTITY.replace_all(&text, |m: &regex::Captures| {
            if standard(&m[1]) {
                m[0].to_owned()
            } else {
                "?".to_owned()
            }
        });
        text = Cow::Owned(clean.into_owned());
    }
    let options = ParsingOptions::default();
    if let Err(roxmltree::Error::UnknownNamespace(..)) =
        Document::parse_with_options(&text, options)
    {
        text = Cow::Owned(PREFIX.replace_all(&text, "${1}${2}_${3}").into_owned());
    }
    Some(Xml(text))
}

impl Xml<'_> {
    pub(super) fn parse(&self) -> Option<Document<'_>> {
        let options = ParsingOptions {
            allow_dtd: false,
            nodes_limit: 5_000_000,
        };
        Document::parse_with_options(&self.0, options).ok()
    }
}

pub(super) fn children<'a, 'i>(
    node: Node<'a, 'i>,
    name: &'a str,
) -> impl Iterator<Item = Node<'a, 'i>> {
    node.children().filter(move |n| n.tag_name().name() == name)
}

pub(super) fn verification(input: &Input) -> Option<Rows> {
    let doc = document(&input.text)?;
    let doc = doc.parse()?;
    let groups = children(doc.root_element(), "components");
    let rows = groups.flat_map(|g| children(g, "component")).map(|c| {
        let at = |name| c.attribute(name).unwrap_or("");
        Found::new(
            "Maven",
            format!("{}:{}", at("group"), at("name")),
            at("version"),
        )
    });
    Some(rows.collect::<Vec<_>>().into())
}

type Properties = BTreeMap<String, String>;

#[derive(Clone, Default)]
struct Dependency {
    group: String,
    artifact: String,
    version: String,
    kind: String,
    classifier: String,
    scope: String,
    optional: String,
}

#[derive(Clone, Default, PartialEq, PartialOrd, Eq, Ord)]
struct Key {
    group: String,
    artifact: String,
    version: String,
}

#[derive(Default)]
struct Pom {
    key: Key,
    parent: Key,
    relative: String,
    packaging: String,
    properties: Properties,
    managed: Vec<Dependency>,
    dependencies: Vec<Dependency>,
    /// Properties, managed and direct dependencies of the profiles active by default.
    defaults: Vec<(Properties, Vec<Dependency>, Vec<Dependency>)>,
}

pub(super) fn value(node: Node, name: &str) -> String {
    let found = children(node, name).last();
    found.map_or_else(String::new, content)
}

fn content(node: Node) -> String {
    let parts = node
        .children()
        .filter(Node::is_text)
        .filter_map(|n| n.text());
    parts.collect::<String>().trim().to_owned()
}

fn key(node: Node) -> Key {
    Key {
        group: value(node, "groupId"),
        artifact: value(node, "artifactId"),
        version: value(node, "version"),
    }
}

/// Go's decoder rejects a POM whose flag is neither a boolean nor a property.
fn flag(node: Node, name: &str) -> Option<String> {
    let text = value(node, name);
    if text.contains("${") && text.contains('}') {
        return Some(text);
    }
    let text = text.to_ascii_lowercase();
    matches!(&*text, "" | "true" | "false").then_some(text)
}

fn dependencies(node: Node) -> Option<Vec<Dependency>> {
    let lists = children(node, "dependencies");
    lists
        .flat_map(|list| children(list, "dependency"))
        .map(|node| {
            let Key {
                group,
                artifact,
                version,
            } = key(node);
            Some(Dependency {
                group,
                artifact,
                version,
                kind: value(node, "type"),
                classifier: value(node, "classifier"),
                scope: value(node, "scope"),
                optional: flag(node, "optional")?,
            })
        })
        .collect()
}

fn managed(node: Node) -> Option<Vec<Dependency>> {
    let lists = children(node, "dependencyManagement").map(dependencies);
    Some(lists.collect::<Option<Vec<_>>>()?.concat())
}

fn properties(node: Node) -> Properties {
    let all = children(node, "properties").flat_map(|n| n.children());
    all.filter(Node::is_element)
        .map(|n| (n.tag_name().name().to_owned(), content(n)))
        .collect()
}

fn pom(text: &str) -> Option<Pom> {
    let doc = document(text)?;
    let doc = doc.parse()?;
    let root = doc.root_element();
    let parent = children(root, "parent").last();
    let mut defaults = Vec::new();
    for profile in children(root, "profiles").flat_map(|n| children(n, "profile")) {
        let mut active = false;
        for activation in children(profile, "activation") {
            active = flag(activation, "activeByDefault")? == "true";
        }
        let parts = (
            properties(profile),
            managed(profile)?,
            dependencies(profile)?,
        );
        if active {
            defaults.push(parts);
        }
    }
    Some(Pom {
        key: key(root),
        parent: parent.map(key).unwrap_or_default(),
        relative: parent.map_or_else(String::new, |n| value(n, "relativePath")),
        packaging: value(root, "packaging"),
        properties: properties(root),
        managed: managed(root)?,
        dependencies: dependencies(root)?,
        defaults,
    })
}

/// Fills in `${name}` references. `Err` keeps what could be resolved.
fn interpolate(raw: &str, values: &Properties) -> Result<String, String> {
    fn resolve<'a>(
        mut rest: &'a str,
        values: &'a Properties,
        open: &mut Vec<&'a str>,
        steps: &mut usize,
    ) -> Option<(String, bool)> {
        let (mut out, mut complete) = (String::new(), true);
        while let Some(start) = rest.find("${")
            && let Some(end) = rest[start..].find('}')
        {
            let name = &rest[start + 2..start + end];
            out.push_str(&rest[..start]);
            if open.contains(&name) {
                rest = &rest[start..];
                complete = false;
                break;
            }
            *steps += 1;
            if *steps > 128 || out.len() > 64 << 10 {
                return None;
            }
            if let Some(value) = values.get(name) {
                open.push(name);
                let (value, resolved) = resolve(value, values, open, steps)?;
                open.pop();
                complete &= resolved;
                out.push_str(&value);
            } else {
                out.push_str(&rest[start..=start + end]);
                complete = false;
            }
            rest = &rest[start + end + 1..];
        }
        out.push_str(rest);
        Some((out, complete))
    }
    match resolve(raw, values, &mut Vec::new(), &mut 0) {
        Some((out, true)) => Ok(out),
        Some((out, false)) => Err(out),
        None => Err(raw.to_owned()),
    }
}

impl Pom {
    fn values(&self) -> Properties {
        let mut values = self.properties.clone();
        for (name, value) in [
            ("groupId", &self.key.group),
            ("version", &self.key.version),
            ("parent.groupId", &self.parent.group),
            ("parent.version", &self.parent.version),
        ] {
            if !value.is_empty() {
                values.entry(name.into()).or_insert_with(|| value.clone());
                values.insert(format!("pom.{name}"), value.clone());
                values.insert(format!("project.{name}"), value.clone());
            }
        }
        values
    }

    /// Resolves properties. A dependency that needs an unknown one is dropped.
    fn interpolate(&mut self) {
        let values = self.values();
        let keep = |dep: &mut Dependency| {
            let named = !dep.group.is_empty() && !dep.artifact.is_empty();
            let mut complete = named;
            for field in [
                &mut dep.group,
                &mut dep.artifact,
                &mut dep.version,
                &mut dep.scope,
                &mut dep.kind,
                &mut dep.classifier,
                &mut dep.optional,
            ] {
                match interpolate(field, &values) {
                    Ok(value) => *field = value,
                    Err(_) => complete = false,
                }
            }
            complete
        };
        self.dependencies.retain_mut(keep);
        self.managed.retain_mut(keep);
    }

    fn merge_defaults(&mut self) {
        for (properties, managed, dependencies) in &self.defaults {
            self.properties.extend(properties.clone());
            self.managed.extend(managed.iter().cloned());
            self.dependencies.extend(dependencies.iter().cloned());
        }
    }

    fn merge_parent(&mut self, parent: Pom) {
        for (own, inherited) in [
            (&mut self.key.group, parent.key.group),
            (&mut self.key.version, parent.key.version),
        ] {
            if own.is_empty() {
                *own = inherited;
            }
        }
        for (name, value) in parent.properties {
            self.properties.entry(name).or_insert(value);
        }
        self.managed.extend(parent.managed);
        self.dependencies.extend(parent.dependencies);
    }
}

fn parent_path(input: &Input, from: &Path, relative: &str) -> Option<PathBuf> {
    let relative = if relative.is_empty() {
        "../pom.xml"
    } else {
        relative
    };
    let path = join(from, relative)?;
    let full = input.root.join(&path);
    if full.is_file() {
        return Some(path);
    }
    let path = path.join("pom.xml");
    input.root.join(&path).is_file().then_some(path)
}

pub(super) fn maven(input: &Input) -> Option<Rows> {
    let mut project = pom(&input.text)?;
    project.interpolate();
    let mut next = (project.parent.clone(), project.relative.clone());
    let mut at = input.path.to_owned();
    let mut visited = BTreeSet::new();
    for _ in 1..100 {
        let (key, relative) = next;
        if key.group.is_empty() || key.artifact.is_empty() || key.version.is_empty() {
            break;
        }
        // A cycle of parents.
        visited.insert(key.clone()).then_some(())?;
        let mut parent = None;
        if let Some(path) = parent_path(input, &at, &relative) {
            let found = pom(&input.read(&path)?)?;
            let or = |own: &String, inherited: &String| {
                if own.is_empty() {
                    inherited.clone()
                } else {
                    own.clone()
                }
            };
            let own = Key {
                group: or(&found.key.group, &found.parent.group),
                artifact: found.key.artifact.clone(),
                version: or(&found.key.version, &found.parent.version),
            };
            if own == key && found.packaging == "pom" {
                at = path;
                parent = Some(found);
            }
        }
        project.merge_defaults();
        // Only a registry has the other parents.
        let Some(parent) = parent else { break };
        next = (parent.parent.clone(), parent.relative.clone());
        project.merge_parent(parent);
    }
    project.interpolate();
    let id = |dep: &Dependency| {
        let kind = if dep.kind.is_empty() {
            "jar"
        } else {
            &dep.kind
        };
        [&dep.group, &dep.artifact, kind, &dep.classifier].map(str::to_owned)
    };
    let mut managed = BTreeMap::new();
    for dep in &project.managed {
        if dep.scope != "import" && !dep.version.is_empty() {
            managed.entry(id(dep)).or_insert(&dep.version);
        }
    }
    let mut order = Vec::new();
    let mut declared = BTreeMap::<_, String>::new();
    for dep in &project.dependencies {
        let id = id(dep);
        let version = declared.entry(id.clone()).or_insert_with(|| {
            order.push(id);
            String::new()
        });
        if version.is_empty() {
            version.clone_from(&dep.version);
        }
    }
    let mut rows = BTreeMap::new();
    for id in order {
        let mut version = declared[&id].as_str();
        if version.is_empty() {
            version = managed.get(&id).map_or("", |v| v.as_str());
        }
        // The lower bound of a range.
        let version = version.strip_prefix(['[', '(']).unwrap_or(version);
        let version = version.split([',', ')', ']']).next().unwrap_or("");
        let name = format!("{}:{}", id[0], id[1]);
        rows.insert(name.clone(), Found::new("Maven", name, version));
    }
    Some(rows.into_values().collect::<Vec<_>>().into())
}
