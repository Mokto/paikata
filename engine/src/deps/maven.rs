use super::{Package, license, native};
use roxmltree::Node;
use serde_json::json;
use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    path::{Component, Path, PathBuf},
    rc::Rc,
};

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

type Properties = BTreeMap<Rc<str>, Rc<str>>;

#[derive(Default, Clone)]
struct Dependency {
    group: String,
    artifact: String,
    version: String,
    scope: String,
    optional: bool,
    lines: (usize, usize),
}

impl Dependency {
    fn name(&self) -> String {
        format!("{}:{}", self.group, self.artifact)
    }
}

#[derive(Default, Clone)]
struct Parent {
    group: String,
    artifact: String,
    version: String,
    path: String,
}

#[derive(Default, Clone)]
struct Pom {
    parent: Parent,
    group: String,
    artifact: String,
    version: String,
    licenses: Vec<String>,
    modules: Vec<String>,
    properties: Properties,
    managed: Vec<Rc<Dependency>>,
    dependencies: Vec<Rc<Dependency>>,
    /// Whether the file has only elements OSV-Scanner reads the same way.
    simple: bool,
}

/// Coordinates only OSV-Scanner reports: the other scopes and optional dependencies. None when it
/// may read the file differently.
type OsvOnly = Option<Vec<(String, String)>>;

/// A POM's own coordinates and dependencies, once its parents are merged.
struct Project {
    name: Option<String>,
    version: String,
    licenses: Vec<String>,
    modules: Vec<String>,
    dependencies: Vec<Dependency>,
    extra: OsvOnly,
}

pub(super) type Read<'a> = dyn FnMut(&Path) -> Option<String> + 'a;

/// Reads the POMs of one tree as Trivy does offline without a local Maven repository: parents and
/// modules come from the tree, and imported or remote POMs are never found.
pub(super) struct Reader {
    root: PathBuf,
    parsed: BTreeMap<PathBuf, Rc<Pom>>,
    merged: BTreeMap<PathBuf, Rc<Pom>>,
    projects: BTreeMap<PathBuf, Rc<Project>>,
    work: Cell<usize>,
}

fn children<'a>(node: Node<'a, 'a>) -> impl Iterator<Item = Node<'a, 'a>> {
    node.children().filter(Node::is_element)
}

fn text(node: Node) -> String {
    node.children()
        .filter(Node::is_text)
        .filter_map(|n| n.text())
        .collect()
}

/// The named child elements, or None when one is repeated.
fn fields<'a>(node: Node<'a, 'a>, names: &[&str]) -> Option<BTreeMap<&'a str, Node<'a, 'a>>> {
    let mut fields = BTreeMap::new();
    for child in children(node) {
        let key = child.tag_name().name();
        if names.contains(&key) && fields.insert(key, child).is_some() {
            return None;
        }
    }
    Some(fields)
}

/// Whether every child is one of these and holds one piece of text.
fn only(node: Node, names: &[&str]) -> bool {
    children(node).all(|n| {
        names.contains(&n.tag_name().name()) && n.children().count() == 1 && n.text().is_some()
    })
}

fn parse(source: &str) -> Option<Pom> {
    let equals = source.matches('=').count();
    if equals > 4096 {
        return None;
    }
    let doc = native::xml(source)?;
    let root = doc.root_element();
    if !root.has_tag_name("project") {
        return None;
    }
    let mut simple = equals <= 128
        && !source.contains("<![CDATA[")
        && root.attributes().all(|a| a.name() == "schemaLocation")
        && !root.descendants().skip(1).any(|n| {
            n.is_pi()
                || n.attributes().len() != 0
                || (n.is_element() && n.tag_name().namespace() != root.tag_name().namespace())
        });
    let known = [
        "parent",
        "groupId",
        "artifactId",
        "version",
        "licenses",
        "modules",
        "properties",
        "dependencyManagement",
        "dependencies",
    ];
    let project = fields(root, &known)?;
    simple &= children(root).all(|n| {
        let name = n.tag_name().name();
        !matches!(name, "parent" | "modules")
            && (!matches!(name, "groupId" | "artifactId" | "version") || n.children().count() == 1)
            && (known.contains(&name)
                || matches!(
                    name,
                    "modelVersion" | "name" | "description" | "developers" | "url" | "packaging"
                ))
    });
    let get = |fields: &BTreeMap<&str, Node>, key: &str| {
        fields.get(key).map(|n| text(*n)).unwrap_or_default()
    };
    let mut pom = Pom {
        group: get(&project, "groupId"),
        artifact: get(&project, "artifactId"),
        version: get(&project, "version"),
        ..Pom::default()
    };
    if let Some(node) = project.get("parent") {
        let f = fields(*node, &["groupId", "artifactId", "version", "relativePath"])?;
        pom.parent = Parent {
            group: get(&f, "groupId"),
            artifact: get(&f, "artifactId"),
            version: get(&f, "version"),
            path: get(&f, "relativePath"),
        };
    }
    for item in project
        .get("licenses")
        .into_iter()
        .flat_map(|n| children(*n))
    {
        if item.tag_name().name() != "license" {
            continue;
        }
        let f = fields(item, &["name", "url"])?;
        let name = get(&f, "name").trim().to_owned();
        if name.is_empty() {
            // Trivy maps some URLs to a licence.
            if !get(&f, "url").trim().is_empty() {
                return None;
            }
            continue;
        }
        pom.licenses.push(name);
    }
    for item in project
        .get("modules")
        .into_iter()
        .flat_map(|n| children(*n))
    {
        if item.tag_name().name() == "module" {
            pom.modules.push(text(item));
        }
    }
    for item in project
        .get("properties")
        .into_iter()
        .flat_map(|n| children(*n))
    {
        let (key, value) = (item.tag_name().name(), text(item));
        simple &= item.children().count() == 1
            && native::plain(key)
            && !["env.", "project.", "pom."]
                .iter()
                .any(|p| key.starts_with(p))
            && !matches!(key, "version" | "groupId" | "artifactId")
            && native::plain(&value);
        simple &= pom.properties.insert(key.into(), value.into()).is_none();
    }
    let mut lines = source.match_indices('\n').map(|(i, _)| i).peekable();
    let mut line = 1;
    let mut line_at = |offset| {
        while lines.next_if(|i| *i < offset).is_some() {
            line += 1;
        }
        line
    };
    let management = match project.get("dependencyManagement") {
        Some(node) => {
            simple &= children(*node).count() == 1;
            fields(*node, &["dependencies"])?.remove("dependencies")
        }
        None => None,
    };
    let mut lists = [
        (true, management),
        (false, project.get("dependencies").copied()),
    ];
    lists.sort_by_key(|(_, node)| node.map(|n| n.range().start));
    for (managed, list) in lists {
        for item in list.into_iter().flat_map(children) {
            if item.tag_name().name() != "dependency" || item.attributes().len() != 0 {
                return None;
            }
            let f = fields(
                item,
                &["groupId", "artifactId", "version", "scope", "optional"],
            )?;
            let names: &[&str] = if managed {
                &["groupId", "artifactId", "version"]
            } else {
                &[
                    "groupId",
                    "artifactId",
                    "version",
                    "scope",
                    "optional",
                    "type",
                ]
            };
            simple &= only(item, names)
                && children(item).all(|n| n.tag_name().name() != "type" || text(n) == "jar");
            let optional = match get(&f, "optional").trim() {
                "" | "0" | "f" | "F" | "false" | "FALSE" | "False" => false,
                "1" | "t" | "T" | "true" | "TRUE" | "True" => true,
                _ => return None,
            };
            let span = item.range();
            let start = line_at(span.start + source[span.clone()].find('>')?);
            let dep = Rc::new(Dependency {
                group: get(&f, "groupId"),
                artifact: get(&f, "artifactId"),
                version: get(&f, "version"),
                scope: get(&f, "scope"),
                optional,
                lines: (start, line_at(span.end)),
            });
            if managed {
                pom.managed.push(dep);
            } else {
                pom.dependencies.push(dep);
            }
        }
    }
    pom.simple = simple;
    Some(pom)
}

/// The version Trivy keeps from a requirement, and whether it is a hard one.
fn requirement(version: &str) -> (&str, bool) {
    let hard = version.starts_with('[') && version.ends_with(']');
    let version = if hard {
        version.trim_matches(['[', ']'])
    } else {
        version
    };
    if version.contains([',', '(', ')', '[', ']']) {
        ("", hard)
    } else {
        (version, hard)
    }
}

/// The `${name}` references Trivy's pattern `\${(\S+?)}` finds, in order.
fn references(value: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let mut rest = value;
    while let Some(start) = rest.find("${") {
        let tail = &rest[start + 2..];
        let end = tail
            .char_indices()
            .skip(1)
            .find(|(_, c)| matches!(c, '}' | ' ' | '\t' | '\n' | '\r' | '\x0c'));
        let blank = tail.starts_with([' ', '\t', '\n', '\r', '\x0c']);
        match end {
            Some((end, '}')) if !blank => {
                found.push(&tail[..end]);
                rest = &tail[end + 1..];
            }
            _ => rest = tail,
        }
    }
    found
}

impl Reader {
    pub(super) fn new(root: &Path) -> Self {
        Self {
            root: root.into(),
            parsed: BTreeMap::new(),
            merged: BTreeMap::new(),
            projects: BTreeMap::new(),
            work: Cell::new(4_000_000),
        }
    }

    fn spend(&self, work: usize) -> Option<()> {
        self.work.set(self.work.get().checked_sub(work)?);
        Some(())
    }

    /// Expands properties like Trivy's `evaluateVariable`, which returns nothing for a loop.
    fn expand(
        &self,
        value: &str,
        props: &Properties,
        seen: &[Rc<str>],
        depth: usize,
    ) -> Option<String> {
        self.spend(1)?;
        if depth > 64 {
            return None;
        }
        let mut seen = seen.to_vec();
        let mut out = value.to_owned();
        for key in references(value) {
            // Trivy would read its own environment.
            if key.starts_with("env.") {
                return None;
            }
            let mut new = String::new();
            if let Some(value) = props.get(key) {
                if seen.contains(value) {
                    return Some(String::new());
                }
                seen.push(value.clone());
                new = self.expand(value, props, &seen, depth + 1)?;
                seen.clear();
            }
            out = out.replace(&format!("${{{key}}}"), &new);
            if out.len() > 4096 {
                return None;
            }
        }
        // Expanding the result again must not change it.
        (!out.contains("${")).then(|| out.trim().to_owned())
    }

    /// The POM a relative path leads to, with its path. The inner None is a missing file.
    fn open(
        &mut self,
        from: &Path,
        relative: &str,
        read: &mut Read,
    ) -> Option<Option<(PathBuf, Rc<Pom>)>> {
        let mut path = from.parent()?.to_path_buf();
        for part in Path::new(relative).components() {
            match part {
                Component::ParentDir => {
                    path.pop();
                }
                Component::Normal(name) => path.push(name),
                _ => {}
            }
        }
        for _ in 0..2 {
            if self.parsed.contains_key(&path) {
                break;
            }
            match path.symlink_metadata() {
                Ok(meta) if path.starts_with(&self.root) && meta.is_dir() => path.push("pom.xml"),
                Ok(meta) if path.starts_with(&self.root) && meta.is_file() => break,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                    ) =>
                {
                    return Some(None);
                }
                _ => return None,
            }
        }
        let pom = self.load(&path, read)?;
        Some(Some((path, pom)))
    }

    fn load(&mut self, path: &Path, read: &mut Read) -> Option<Rc<Pom>> {
        if let Some(pom) = self.parsed.get(path) {
            return Some(pom.clone());
        }
        let pom = Rc::new(parse(&read(path)?)?);
        self.parsed.insert(path.into(), pom.clone());
        Some(pom)
    }

    /// A POM's coordinates once its own and inherited properties are expanded.
    fn coordinates(&self, pom: &Pom) -> Option<[String; 3]> {
        let expand = |s| self.expand(s, &pom.properties, &[], 0);
        let version = expand(&pom.version)?;
        Some([
            expand(&pom.group)?,
            expand(&pom.artifact)?,
            requirement(&version).0.into(),
        ])
    }

    fn parent(
        &mut self,
        path: &Path,
        parent: &Parent,
        depth: usize,
        read: &mut Read,
    ) -> Option<Rc<Pom>> {
        let none = Properties::new();
        let expand = |s: &str| self.expand(s, &none, &[], 0);
        let (group, artifact, version) = (
            expand(&parent.group)?,
            expand(&parent.artifact)?,
            expand(&parent.version)?,
        );
        let property = parent.version.starts_with("${") && parent.version.ends_with('}');
        if (group.is_empty() || artifact.is_empty()) && !property {
            return Some(Rc::default());
        }
        for relative in [parent.path.as_str(), "../pom.xml"] {
            if relative.is_empty() {
                continue;
            }
            let Some((path, pom)) = self.open(path, relative, read)? else {
                continue;
            };
            if self.expand(&pom.artifact, &pom.properties, &[], 0)? != artifact {
                continue;
            }
            let pom = self.merge(&path, depth + 1, read)?;
            let found = self.coordinates(&pom)?;
            if found[0] == group || found[1] == artifact || found[2] == requirement(&version).0 {
                return Some(pom);
            }
        }
        Some(Rc::default())
    }

    /// The POM with everything it inherits.
    fn merge(&mut self, path: &Path, depth: usize, read: &mut Read) -> Option<Rc<Pom>> {
        // Trivy never returns when parents form a loop.
        if depth > 32 {
            return None;
        }
        if let Some(pom) = self.merged.get(path) {
            return Some(pom.clone());
        }
        let mut pom = (*self.load(path, read)?).clone();
        let parent = self.parent(path, &pom.parent, depth, read)?;
        let mut properties = self.properties(&parent)?;
        properties.append(&mut pom.properties);
        pom.properties = properties;
        let [group, artifact, version] = self.coordinates(&pom)?;
        let [parent_group, _, parent_version] = self.coordinates(&parent)?;
        pom.group = if group.is_empty() {
            parent_group
        } else {
            group
        };
        pom.artifact = artifact;
        pom.version = if version.is_empty() {
            parent_version
        } else {
            version
        };
        if pom.licenses.is_empty() {
            pom.licenses.clone_from(&parent.licenses);
        }
        for (own, inherited) in [
            (&mut pom.managed, &parent.managed),
            (&mut pom.dependencies, &parent.dependencies),
        ] {
            self.spend(own.len() + inherited.len())?;
            let mut names = BTreeSet::new();
            // Trivy keeps lines only for what a file declares itself.
            own.extend(inherited.iter().map(|dep| {
                Rc::new(Dependency {
                    lines: (0, 0),
                    ..(**dep).clone()
                })
            }));
            own.retain(|dep| names.insert(dep.name()));
        }
        let pom = Rc::new(pom);
        self.merged.insert(path.into(), pom.clone());
        Some(pom)
    }

    /// Every property a POM offers its children and its own dependencies.
    fn properties(&self, pom: &Pom) -> Option<Properties> {
        self.spend(pom.properties.len())?;
        let mut own: Properties = [
            ("parent.groupId", &pom.parent.group),
            ("parent.artifactId", &pom.parent.artifact),
            ("parent.version", &pom.parent.version),
            ("parent.relativePath", &pom.parent.path),
            ("groupId", &pom.group),
            ("artifactId", &pom.artifact),
            ("version", &pom.version),
        ]
        .into_iter()
        .map(|(k, v)| (k.into(), v.as_str().into()))
        .collect();
        for (key, value) in &pom.properties {
            if own.get(key).is_none_or(|v| v.is_empty()) {
                own.insert(key.clone(), value.clone());
            }
        }
        own.insert("groupId".into(), pom.group.as_str().into());
        own.insert("version".into(), pom.version.as_str().into());
        let mut all = pom.properties.clone();
        for (key, value) in own {
            if !key.starts_with("project.") {
                all.insert(format!("project.{key}").into(), value.clone());
                all.insert(key, value);
            }
        }
        Some(all)
    }

    fn project(&mut self, path: &Path, read: &mut Read) -> Option<Rc<Project>> {
        if let Some(project) = self.projects.get(path) {
            return Some(project.clone());
        }
        let raw = self.load(path, read)?;
        let pom = self.merge(path, 0, read)?;
        let props = self.properties(&pom)?;
        let expand = |s: &str| self.expand(s, &props, &[], 0);
        let resolve = |dep: &Dependency| {
            Some(Dependency {
                group: expand(&dep.group)?,
                artifact: expand(&dep.artifact)?,
                version: expand(&dep.version)?,
                scope: expand(&dep.scope)?,
                ..*dep
            })
        };
        let mut managed = BTreeMap::new();
        if !pom.dependencies.is_empty() {
            // An imported POM is never found.
            for dep in pom.managed.iter().filter(|d| d.scope != "import") {
                let dep = resolve(dep)?;
                managed.entry(dep.name()).or_insert(dep);
            }
        }
        let [group, artifact, version] = self.coordinates(&pom)?;
        let mut extra = simple(&raw).then(Vec::new);
        let mut dependencies = Vec::new();
        for dep in &pom.dependencies {
            let mut dep = resolve(dep)?;
            if let Some(managed) = managed.get(&dep.name()) {
                if dep.version.is_empty() {
                    dep.version.clone_from(&managed.version);
                }
                if dep.scope.is_empty() {
                    dep.scope.clone_from(&managed.scope);
                }
                dep.optional |= managed.optional;
            }
            let known = !dep.version.is_empty()
                && native::package("maven", &dep.name(), &dep.version, None, vec![]).is_some()
                && matches!(
                    dep.scope.as_str(),
                    "" | "compile" | "runtime" | "test" | "provided" | "system"
                );
            if !known {
                extra = None;
            }
            if dep.optional || !matches!(dep.scope.as_str(), "" | "compile" | "runtime") {
                if let Some(extra) = &mut extra {
                    extra.push((dep.name(), dep.version));
                }
            } else {
                dependencies.push(dep);
            }
        }
        let project = Rc::new(Project {
            name: (!group.is_empty() && !artifact.is_empty())
                .then(|| format!("{group}:{artifact}")),
            version,
            licenses: pom.licenses.clone(),
            modules: pom.modules.clone(),
            dependencies,
            extra,
        });
        self.projects.insert(path.into(), project.clone());
        Some(project)
    }

    /// The packages of a POM and its modules.
    pub(super) fn packages(
        &mut self,
        path: &Path,
        limit: usize,
        read: &mut Read,
    ) -> Option<(Vec<Package>, OsvOnly)> {
        let extra = self.project(path, read)?.extra.clone();
        let mut packages = Vec::new();
        let mut modules = BTreeMap::new();
        self.collect(path, path, limit, &mut modules, &mut packages, read)?;
        native::sort(&mut packages);
        Some((packages, extra))
    }

    fn collect(
        &mut self,
        top: &Path,
        path: &Path,
        limit: usize,
        modules: &mut BTreeMap<PathBuf, String>,
        packages: &mut Vec<Package>,
        read: &mut Read,
    ) -> Option<()> {
        if modules.len() > 1000 {
            return None;
        }
        let project = self.project(path, read)?;
        let location = path.to_str()?;
        for relative in &project.modules {
            let Some((module, _)) = self.open(path, relative, read)? else {
                continue;
            };
            if module == top {
                return None;
            }
            if modules.contains_key(&module) {
                continue;
            }
            let child = self.project(&module, read)?;
            let id = identify(child.name.as_ref()?, &child.version, module.to_str()?)?;
            modules.insert(module.clone(), id);
            self.collect(top, &module, limit, modules, packages, read)?;
        }
        self.spend(project.dependencies.len())?;
        let mut chosen: BTreeMap<String, (&str, bool, (usize, usize))> = BTreeMap::new();
        for dep in &project.dependencies {
            // Trivy leaves out a dependency without a name.
            if dep.group.is_empty() || dep.artifact.is_empty() {
                project.name.as_ref()?;
                continue;
            }
            let name = dep.name();
            let (version, hard) = requirement(&dep.version);
            if project.name.as_ref() == Some(&name) {
                if hard {
                    return None;
                }
                continue;
            }
            // Only the first declaration counts, unless a later one is a hard requirement.
            chosen
                .entry(name)
                .and_modify(|(old, was, _)| {
                    if hard && !*was {
                        (*old, *was) = (version, hard);
                    }
                })
                .or_insert((version, hard, dep.lines));
        }
        if packages.len() + chosen.len() >= limit {
            return None;
        }
        if let Some(name) = &project.name {
            let mut edges = Vec::new();
            for dep in &project.dependencies {
                let name = dep.name();
                let version = if project.name.as_ref() == Some(&name) {
                    project.version.as_str()
                } else {
                    chosen.get(&name).map_or("", |d| d.0)
                };
                if !version.is_empty() {
                    edges.push(identify(&name, version, location)?);
                }
            }
            let role = if path == top {
                edges.extend(modules.values().cloned());
                "root"
            } else {
                "workspace"
            };
            edges.sort_unstable();
            let mut app = package(name, &project.version, role, edges, location)?;
            let mut names = Vec::new();
            for raw in &project.licenses {
                let name = license::normalize(raw);
                if raw.len() > 1024 || names.len() == 4 || names.contains(&name) {
                    return None;
                }
                names.push(name);
            }
            if !names.is_empty() {
                app.metadata.insert("Licenses".into(), json!(names));
            }
            packages.push(app);
        }
        for (name, (version, _, (start, end))) in chosen {
            let mut pkg = package(&name, version, "direct", vec![], location)?;
            if path == top && start != 0 {
                pkg.metadata.insert(
                    "Locations".into(),
                    json!([{"StartLine":start,"EndLine":end}]),
                );
            }
            packages.push(pkg);
        }
        Some(())
    }
}

fn identify(name: &str, version: &str, path: &str) -> Option<String> {
    let mut id = name.to_owned();
    if !version.is_empty() {
        id.push(':');
        id.push_str(version);
    }
    let hash = fnv(&(field("gav", &id) ^ field("path", path)).to_le_bytes());
    id.push_str("::");
    id.push_str(format!("{hash:x}").get(..8)?);
    Some(id)
}

fn package(
    name: &str,
    version: &str,
    role: &str,
    edges: Vec<String>,
    path: &str,
) -> Option<Package> {
    let (group, artifact) = name.split_once(':')?;
    if !native::plain(group)
        || !native::plain(artifact)
        || group.bytes().any(|b| b.is_ascii_uppercase())
    {
        return None;
    }
    let mut pkg = if version.is_empty() {
        native::package_metadata("maven", name, version, Some(role), edges)
    } else {
        native::package("maven", name, version, Some(role), edges)?
    };
    pkg.id = Some(identify(name, version, path)?);
    Some(pkg)
}

/// Whether OSV-Scanner reads the same packages from a file without a parent.
fn simple(pom: &Pom) -> bool {
    let coordinates = [&pom.group, &pom.artifact, &pom.version];
    let named = coordinates.iter().all(|v| native::plain(v));
    let own = format!("{}:{}", pom.group, pom.artifact);
    let version = |raw: &str| match raw.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
        Some(key) => pom.properties.contains_key(key) || (named && key == "project.version"),
        None => native::plain(raw),
    };
    let distinct = |list: &[Rc<Dependency>]| {
        let mut names = BTreeSet::new();
        list.iter().all(|d| {
            native::plain(&d.group) && native::plain(&d.artifact) && names.insert(d.name())
        })
    };
    pom.simple
        && (named || coordinates.iter().all(|v| v.is_empty()))
        && distinct(&pom.managed)
        && distinct(&pom.dependencies)
        && pom.managed.iter().all(|d| version(&d.version))
        && pom
            .dependencies
            .iter()
            .all(|d| d.name() != own && (d.version.is_empty() || version(&d.version)))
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
    let parse = |xml: &str, limit| {
        let mut read = |_: &Path| Some(xml.to_owned());
        Reader::new(Path::new("/repo")).packages(Path::new(path), limit, &mut read)
    };
    let (packages, extra) = parse(xml, 3).unwrap();
    assert_eq!(packages.len(), 2);
    assert_eq!(packages[0].id.as_deref(), Some("app:demo:1.0::8a2448e7"));
    assert_eq!(packages[0].metadata["DependsOn"], json!([packages[1].id]));
    assert_eq!(packages[1].metadata["Version"], "2.14.1");
    assert_eq!(
        packages[1].metadata["Locations"],
        json!([{"StartLine":8,"EndLine":10}])
    );
    assert_eq!(extra.unwrap(), [("test:runner".into(), "1.2".into())]);
    assert!(parse(xml, 1).is_none());
    for bad in [
        xml.replace("${rev}", "${env.VERSION}"),
        format!("<!DOCTYPE project>{xml}"),
    ] {
        assert!(parse(&bad, 3).is_none());
    }
}

#[test]
fn parents_modules_and_versions_follow_trivy() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let write = |name: &str, body: &str| {
        let path = root.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, format!("<project>{body}</project>")).unwrap();
    };
    let packages = |name: &str| {
        let mut read = |p: &Path| std::fs::read_to_string(p).ok();
        let (packages, extra) = Reader::new(&root).packages(&root.join(name), 100, &mut read)?;
        assert!(extra.is_none());
        let mut rows: Vec<_> = packages
            .iter()
            .map(|p| {
                let id = p.id.as_deref().unwrap().split("::").next().unwrap();
                let edges = p.metadata.get("DependsOn").and_then(|d| d.as_array());
                format!(
                    "{} {id} {} {}",
                    p.relationship.as_deref().unwrap(),
                    edges.map_or(0, Vec::len),
                    p.metadata.contains_key("Locations")
                )
            })
            .collect();
        // IDs hash the path, which orders equal versions.
        rows.sort();
        Some(rows)
    };
    let dep = |name: &str, rest: &str| {
        format!(
            "<dependency><groupId>g</groupId><artifactId>{name}</artifactId>{rest}</dependency>"
        )
    };
    let parent = "<parent><groupId>app</groupId><artifactId>root</artifactId></parent>";
    write(
        "pom.xml",
        &format!(
            "<groupId>app</groupId><artifactId>root</artifactId><version>1</version>
<modules><module>core</module><module>gone</module></modules>
<properties><a>${{b}}</a><b>2</b></properties>
<dependencyManagement><dependencies>{}{}</dependencies></dependencyManagement>
<dependencies>{}</dependencies>",
            dep("managed", "<version>${a}</version>"),
            dep("bom", "<version>1</version><scope>import</scope>"),
            dep("shared", "<version>3</version>")
        ),
    );
    write(
        "core/pom.xml",
        &format!(
            "{parent}<artifactId>core</artifactId><dependencies>{}{}{}{}{}</dependencies>",
            dep("managed", ""),
            dep("bom", ""),
            dep("range", "<version>[1,2)</version>"),
            dep("hard", "<version>1</version>"),
            dep("hard", "<version>[4]</version><optional>TRUE</optional>"),
        ),
    );
    assert_eq!(
        packages("core/pom.xml").unwrap(),
        [
            "direct g:bom 0 true",
            "direct g:hard:1 0 true",
            "direct g:managed:2 0 true",
            "direct g:range 0 true",
            "direct g:shared:3 0 false",
            "root app:core:1 3 false",
        ]
    );
    assert_eq!(
        packages("pom.xml").unwrap(),
        [
            "direct g:bom 0 false",
            "direct g:hard:1 0 false",
            "direct g:managed:2 0 false",
            "direct g:range 0 false",
            "direct g:shared:3 0 false",
            "direct g:shared:3 0 true",
            "root app:root:1 2 false",
            "workspace app:core:1 3 false",
        ]
    );
    // Trivy never returns from a parent loop.
    write(
        "loop/pom.xml",
        "<parent><groupId>x</groupId><artifactId>y</artifactId><relativePath>pom.xml</relativePath></parent><artifactId>y</artifactId>",
    );
    assert!(packages("loop/pom.xml").is_none());
    // It follows links, which could leave the tree.
    std::os::unix::fs::symlink(root.join("core"), root.join("gone")).unwrap();
    assert!(packages("pom.xml").is_none());
}

#[test]
fn properties_expand_like_trivy() {
    let reader = Reader::new(Path::new("/"));
    let props = [
        ("a", "1"),
        ("b", "${a}-${a}"),
        ("loop", "x${loop}"),
        ("spaced", " 2 "),
    ]
    .map(|(k, v)| (k.into(), v.into()))
    .into();
    let expand = |s| reader.expand(s, &props, &[], 0);
    for (raw, value) in [
        ("${a}", "1"),
        ("v${b}.${a}", "v1-1.1"),
        ("${missing}", ""),
        ("${loop}", ""),
        (" ${spaced}", "2"),
    ] {
        assert_eq!(expand(raw).as_deref(), Some(value), "{raw}");
    }
    assert!(expand("${env.HOME}").is_none());
    assert!(expand("${a").is_none());
    assert_eq!(requirement("[1.0]"), ("1.0", true));
    assert_eq!(requirement("[1.0,2.0)"), ("", false));
}
