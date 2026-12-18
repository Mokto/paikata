//! Dependency versions that a `pom.xml` inherits from remote parent POMs and imported BOMs.
//! Scans never fetch them: they read the mirror of [`CURATED`] parents and BOMs that
//! `paikata maven-mirror` adds to the advisory snapshot, under `maven/` in the OSV cache.

use anyhow::{Context as _, Result, bail, ensure};
use roxmltree::Node;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;

/// Common parent POMs and BOMs. Their own parents and imported BOMs are mirrored too.
pub const CURATED: &[&str] = &[
    "com.amazonaws:aws-java-sdk-bom",
    "com.fasterxml.jackson:jackson-bom",
    "com.google.cloud:libraries-bom",
    "com.google.guava:guava-bom",
    "com.google.protobuf:protobuf-bom",
    "com.squareup.okhttp3:okhttp-bom",
    "io.grpc:grpc-bom",
    "io.micrometer:micrometer-bom",
    "io.netty:netty-bom",
    "io.opentelemetry:opentelemetry-bom",
    "io.projectreactor:reactor-bom",
    "io.quarkus:quarkus-bom",
    "io.vertx:vertx-dependencies",
    "jakarta.platform:jakarta.jakartaee-bom",
    "org.apache:apache",
    "org.apache.commons:commons-parent",
    "org.apache.logging.log4j:log4j-bom",
    "org.apache.maven:maven-parent",
    "org.codehaus.mojo:mojo-parent",
    "org.eclipse.jetty:jetty-bom",
    "org.glassfish.jersey:jersey-bom",
    "org.jboss:jboss-parent",
    "org.jetbrains.kotlin:kotlin-bom",
    "org.jetbrains.kotlinx:kotlinx-coroutines-bom",
    "org.junit:junit-bom",
    "org.mockito:mockito-bom",
    "org.slf4j:slf4j-bom",
    "org.sonatype.oss:oss-parent",
    "org.springframework:spring-framework-bom",
    "org.springframework.boot:spring-boot-dependencies",
    "org.springframework.boot:spring-boot-starter-parent",
    "org.springframework.cloud:spring-cloud-dependencies",
    "org.springframework.security:spring-security-bom",
    "org.testcontainers:testcontainers-bom",
];

/// Releases mirrored per curated artifact, newest first.
const RELEASES: usize = 100;
const CENTRAL: &str = "https://repo.maven.apache.org/maven2/";

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Gav {
    group: String,
    artifact: String,
    version: String,
}

impl Gav {
    fn new(group: &str, artifact: &str, version: &str) -> Option<Self> {
        let part = |s: &str| {
            !s.is_empty()
                && s.len() <= 256
                && !s.starts_with('.')
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        };
        (part(group) && part(artifact) && part(version)).then(|| Self {
            group: group.into(),
            artifact: artifact.into(),
            version: version.into(),
        })
    }

    fn path(&self) -> String {
        let Self {
            group,
            artifact,
            version,
        } = self;
        format!(
            "{}/{artifact}/{version}/{artifact}-{version}.pom",
            group.replace('.', "/")
        )
    }
}

impl std::fmt::Display for Gav {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}:{}:{}", self.group, self.artifact, self.version)
    }
}

#[derive(Debug)]
struct Dep {
    group: String,
    artifact: String,
    version: Option<String>,
    scope: Option<String>,
    kind: Option<String>,
    classifier: Option<String>,
}

#[derive(Debug)]
struct Model {
    group: Option<String>,
    artifact: String,
    version: Option<String>,
    /// The parent and its `relativePath`: `None` for the default `../pom.xml`.
    parent: Option<(Dep, Option<String>)>,
    properties: Vec<(String, String)>,
    managed: Vec<Dep>,
    dependencies: Vec<Dep>,
}

fn child<'a>(node: Node<'a, 'a>, tag: &str) -> Option<Node<'a, 'a>> {
    node.children().find(|n| n.has_tag_name(tag))
}

fn text(node: Node, tag: &str) -> Option<String> {
    child(node, tag).map(|n| n.text().unwrap_or("").trim().to_owned())
}

fn deps(node: Option<Node>) -> Vec<Dep> {
    let Some(list) = node.and_then(|n| child(n, "dependencies")) else {
        return Vec::new();
    };
    list.children()
        .filter(|n| n.has_tag_name("dependency"))
        .filter_map(|d| {
            Some(Dep {
                group: text(d, "groupId")?,
                artifact: text(d, "artifactId")?,
                version: text(d, "version"),
                scope: text(d, "scope"),
                kind: text(d, "type"),
                classifier: text(d, "classifier"),
            })
        })
        .collect()
}

fn parse(xml: &str) -> Option<Model> {
    if xml.len() > 4 << 20 || xml.contains("<!DOCTYPE") {
        return None;
    }
    let doc = roxmltree::Document::parse_with_options(
        xml,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 400_000,
        },
    )
    .ok()?;
    let root = doc.root_element();
    if !root.has_tag_name("project") {
        return None;
    }
    let parent = child(root, "parent").and_then(|p| {
        let dep = Dep {
            group: text(p, "groupId")?,
            artifact: text(p, "artifactId")?,
            version: Some(text(p, "version")?),
            scope: None,
            kind: None,
            classifier: None,
        };
        Some((dep, text(p, "relativePath")))
    });
    if child(root, "parent").is_some() && parent.is_none() {
        return None;
    }
    let properties = child(root, "properties")
        .map(|p| {
            p.children()
                .filter(Node::is_element)
                .map(|n| {
                    let value = n.text().unwrap_or("").trim().to_owned();
                    (n.tag_name().name().to_owned(), value)
                })
                .collect()
        })
        .unwrap_or_default();
    Some(Model {
        group: text(root, "groupId"),
        artifact: text(root, "artifactId")?,
        version: text(root, "version"),
        parent,
        properties,
        managed: deps(child(root, "dependencyManagement")),
        dependencies: deps(Some(root)),
    })
}

fn interpolate(value: &str, props: &BTreeMap<String, String>) -> Option<String> {
    let mut out = value.to_owned();
    for _ in 0..16 {
        let Some(start) = out.find("${") else {
            return Some(out);
        };
        let end = start + out[start..].find('}')?;
        let value = props.get(&out[start + 2..end])?.clone();
        out.replace_range(start..=end, &value);
    }
    None
}

/// An exact version, not a range or an unresolved expression.
fn exact(version: &str) -> bool {
    Gav::new("g", "a", version).is_some() && version.as_bytes()[0].is_ascii_digit()
}

/// Where the remote POMs come from: the snapshot's mirror, or Maven Central while mirroring.
trait Remote {
    fn pom(&mut self, gav: &Gav) -> Result<Option<String>>;
}

struct Mirror(PathBuf);

impl Remote for Mirror {
    fn pom(&mut self, gav: &Gav) -> Result<Option<String>> {
        match crate::evidence(&self.0.join(gav.path()), 4 << 20) {
            Ok(bytes) => Ok(Some(String::from_utf8(bytes)?)),
            Err(e)
                if e.downcast_ref::<std::io::Error>().map(|e| e.kind())
                    == Some(std::io::ErrorKind::NotFound) =>
            {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }
}

#[derive(Default)]
struct Effective {
    managed: BTreeMap<String, String>,
    dependencies: BTreeMap<String, Option<String>>,
}

/// A POM in the checkout or a remote coordinate.
#[derive(Clone)]
enum Location {
    Local(PathBuf),
    Remote(Gav),
}

struct Resolver<R> {
    root: PathBuf,
    remote: R,
    models: BTreeMap<Gav, Option<Rc<Model>>>,
    boms: BTreeMap<Gav, Option<Rc<Effective>>>,
    missing: BTreeSet<Gav>,
}

impl<R: Remote> Resolver<R> {
    fn new(root: PathBuf, remote: R) -> Self {
        Self {
            root,
            remote,
            models: BTreeMap::new(),
            boms: BTreeMap::new(),
            missing: BTreeSet::new(),
        }
    }

    fn remote_model(&mut self, gav: &Gav) -> Result<Option<Rc<Model>>> {
        if let Some(model) = self.models.get(gav) {
            return Ok(model.clone());
        }
        let model = self
            .remote
            .pom(gav)?
            .and_then(|xml| parse(&xml))
            .map(Rc::new);
        if model.is_none() {
            self.missing.insert(gav.clone());
        }
        self.models.insert(gav.clone(), model.clone());
        Ok(model)
    }

    /// The checkout's parent POM at `relative` from `pom`, if it is the declared parent.
    fn local_parent(
        &self,
        pom: &Path,
        relative: Option<&str>,
        parent: &Gav,
    ) -> Option<(PathBuf, Rc<Model>)> {
        let relative = relative.unwrap_or("../pom.xml");
        if relative.is_empty() {
            return None;
        }
        let mut path = pom.parent()?.to_path_buf();
        for part in Path::new(relative).components() {
            match part {
                Component::Normal(p) => path.push(p),
                Component::ParentDir if path.pop() => {}
                Component::CurDir => {}
                _ => return None,
            }
        }
        if !path.starts_with(&self.root) {
            return None;
        }
        if path.is_dir() {
            path.push("pom.xml");
        }
        let model = parse(std::str::from_utf8(&crate::evidence(&path, 4 << 20).ok()?).ok()?)?;
        let group = model
            .group
            .as_deref()
            .or(model.parent.as_ref().map(|p| p.0.group.as_str()));
        let version = model
            .version
            .as_deref()
            .or(model.parent.as_ref().and_then(|p| p.0.version.as_deref()));
        (group == Some(&parent.group)
            && model.artifact == parent.artifact
            && version == Some(&parent.version))
        .then(|| (path, Rc::new(model)))
    }

    /// Follows Maven's model building for the parts that select versions: inheritance, then
    /// interpolation, then imported BOMs, where explicit entries and earlier imports win.
    fn effective(&mut self, start: Location, depth: usize) -> Result<Option<Effective>> {
        ensure!(depth < 8, "BOM imports nested too deeply");
        let first = match &start {
            Location::Local(path) => {
                let bytes = crate::evidence(path, 4 << 20)?;
                Rc::new(parse(std::str::from_utf8(&bytes)?).context("unreadable POM")?)
            }
            Location::Remote(gav) => match self.remote_model(gav)? {
                Some(model) => model,
                None => return Ok(None),
            },
        };
        let mut chain = vec![first];
        let mut at = start;
        while let Some((parent, relative)) = &chain.last().unwrap().parent {
            ensure!(chain.len() < 16, "parent chain too long");
            let Some(gav) = Gav::new(
                &parent.group,
                &parent.artifact,
                parent.version.as_deref().unwrap_or(""),
            ) else {
                return Ok(None);
            };
            let local = match &at {
                Location::Local(path) => self.local_parent(path, relative.as_deref(), &gav),
                Location::Remote(_) => None,
            };
            let model = match local {
                Some((path, model)) => {
                    at = Location::Local(path);
                    model
                }
                None => {
                    at = Location::Remote(gav.clone());
                    match self.remote_model(&gav)? {
                        Some(model) => model,
                        None => return Ok(None),
                    }
                }
            };
            chain.push(model);
        }
        let mut props = BTreeMap::new();
        for model in chain.iter().rev() {
            props.extend(model.properties.iter().cloned());
        }
        let own = &chain[0];
        let parent = own.parent.as_ref().map(|p| &p.0);
        let builtins = [
            (
                "project.groupId",
                own.group.as_ref().or(parent.map(|p| &p.group)),
            ),
            ("project.artifactId", Some(&own.artifact)),
            (
                "project.version",
                own.version
                    .as_ref()
                    .or(parent.and_then(|p| p.version.as_ref())),
            ),
            ("project.parent.groupId", parent.map(|p| &p.group)),
            (
                "project.parent.version",
                parent.and_then(|p| p.version.as_ref()),
            ),
        ];
        for (key, value) in builtins {
            if let Some(value) = value {
                props.insert(key.to_owned(), value.clone());
                props.insert(key.replacen("project.", "pom.", 1), value.clone());
            }
        }
        // An unresolvable version is empty, so it still shadows the entries it overrides.
        let resolve = |dep: &Dep| {
            let group = interpolate(&dep.group, &props)?;
            let artifact = interpolate(&dep.artifact, &props)?;
            let version = dep
                .version
                .as_ref()
                .map(|v| interpolate(v, &props).unwrap_or_default());
            Some((group, artifact, version))
        };
        let mut result = Effective::default();
        let mut imports = Vec::new();
        let mut seen = BTreeSet::new();
        for dep in chain.iter().flat_map(|m| &m.managed) {
            let Some((group, artifact, version)) = resolve(dep) else {
                continue;
            };
            let kind = dep.kind.as_deref().unwrap_or("jar");
            if !seen.insert((
                group.clone(),
                artifact.clone(),
                kind,
                dep.classifier.clone(),
            )) {
                continue;
            }
            if dep.scope.as_deref() == Some("import") && kind == "pom" {
                imports.push(version.and_then(|v| Gav::new(&group, &artifact, &v)));
            } else if kind == "jar" && dep.classifier.is_none() {
                let version = version.filter(|v| exact(v)).unwrap_or_default();
                result
                    .managed
                    .entry(format!("{group}:{artifact}"))
                    .or_insert(version);
            }
        }
        for dep in chain.iter().flat_map(|m| &m.dependencies) {
            if let Some((group, artifact, version)) = resolve(dep) {
                result
                    .dependencies
                    .entry(format!("{group}:{artifact}"))
                    .or_insert(version);
            }
        }
        for gav in imports {
            let bom = match gav {
                Some(gav) => self.bom(gav, depth)?,
                None => None,
            };
            // Versions from later imports yield to this missing one, so they aren't known.
            let Some(bom) = bom else {
                break;
            };
            for (name, version) in &bom.managed {
                result
                    .managed
                    .entry(name.clone())
                    .or_insert_with(|| version.clone());
            }
        }
        Ok(Some(result))
    }

    fn bom(&mut self, gav: Gav, depth: usize) -> Result<Option<Rc<Effective>>> {
        if let Some(bom) = self.boms.get(&gav) {
            return Ok(bom.clone());
        }
        let bom = self
            .effective(Location::Remote(gav.clone()), depth + 1)?
            .map(Rc::new);
        self.boms.insert(gav, bom.clone());
        Ok(bom)
    }
}

/// Fills in versionless Maven dependencies of `pom.xml` files from the snapshot's mirror.
pub struct Poms {
    resolver: Option<Resolver<Mirror>>,
    files: BTreeMap<String, Option<Effective>>,
}

impl Poms {
    pub fn new(input: &str) -> Self {
        let resolver = std::env::var_os(super::index::CACHE)
            .map(|cache| Path::new(&cache).join("maven"))
            .filter(|mirror| mirror.is_dir())
            .map(|mirror| Resolver::new(PathBuf::from(input), Mirror(mirror)));
        Self {
            resolver,
            files: BTreeMap::new(),
        }
    }

    /// The version of `name` that `file`, relative to the checkout, selects, if every POM
    /// that could set it was available.
    pub fn version(&mut self, file: &str, name: &str) -> Option<String> {
        let resolver = self.resolver.as_mut()?;
        let effective = self.files.entry(file.to_owned()).or_insert_with(|| {
            let path = resolver.root.join(file);
            resolver.effective(Location::Local(path), 0).ok().flatten()
        });
        let effective = effective.as_ref()?;
        if let Some(Some(version)) = effective.dependencies.get(name) {
            return exact(version).then(|| version.clone());
        }
        effective.managed.get(name).filter(|v| exact(v)).cloned()
    }
}

/// The releases of a curated artifact, from its `maven-metadata.xml`.
fn releases(xml: &str) -> Vec<String> {
    let Ok(doc) = roxmltree::Document::parse(xml) else {
        return Vec::new();
    };
    let mut versions: Vec<String> = doc
        .descendants()
        .filter(|n| {
            n.has_tag_name("version") && n.parent().is_some_and(|p| p.has_tag_name("versions"))
        })
        .filter_map(|n| n.text())
        .map(str::trim)
        .filter(|v| {
            let core = [".Final", ".RELEASE", ".GA", "-jre", "-android"]
                .iter()
                .find_map(|s| v.strip_suffix(s))
                .unwrap_or(v);
            core.starts_with(|c: char| c.is_ascii_digit())
                && core.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        })
        .map(str::to_owned)
        .collect();
    versions.reverse();
    versions.truncate(RELEASES);
    versions
}

struct Central {
    dest: PathBuf,
    previous: Option<PathBuf>,
    agent: ureq::Agent,
    fetched: usize,
    errors: usize,
}

impl Central {
    fn get(&mut self, path: &str) -> Result<Option<String>> {
        let url = format!("{CENTRAL}{path}");
        for attempt in 0..3 {
            match self.agent.get(&url).call() {
                Ok(mut response) => {
                    self.fetched += 1;
                    return Ok(Some(
                        response
                            .body_mut()
                            .with_config()
                            .limit(4 << 20)
                            .read_to_string()?,
                    ));
                }
                Err(ureq::Error::StatusCode(404)) => return Ok(None),
                Err(e) if attempt == 2 => {
                    eprintln!("Maven Central: {path}: {e}");
                    self.errors += 1;
                    ensure!(self.errors <= 50, "too many Maven Central errors");
                }
                Err(_) => std::thread::sleep(std::time::Duration::from_secs(2 << attempt)),
            }
        }
        Ok(None)
    }
}

impl Remote for Central {
    fn pom(&mut self, gav: &Gav) -> Result<Option<String>> {
        let rel = gav.path();
        let dest = self.dest.join(&rel);
        if let Ok(xml) = std::fs::read_to_string(&dest) {
            return Ok(Some(xml));
        }
        let old = self
            .previous
            .as_ref()
            .map(|p| p.join(&rel))
            .filter(|p| p.is_file());
        let xml = match &old {
            Some(old) => std::fs::read_to_string(old)?,
            None => match self.get(&rel)? {
                Some(xml) => xml,
                None => return Ok(None),
            },
        };
        if parse(&xml).is_none() {
            return Ok(None);
        }
        std::fs::create_dir_all(dest.parent().unwrap())?;
        match &old {
            Some(old) if std::fs::hard_link(old, &dest).is_ok() => {}
            _ => {
                let tmp = dest.with_extension("tmp");
                std::fs::write(&tmp, &xml)?;
                std::fs::rename(&tmp, &dest)?;
            }
        }
        Ok(Some(xml))
    }
}

/// Mirrors recent releases of every curated parent and BOM, with the parents and BOMs they
/// need, into `dest`. POMs already in `previous`, an earlier mirror, are reused, not fetched.
pub fn mirror(dest: &Path, previous: Option<&Path>) -> Result<()> {
    ensure!(!dest.exists(), "{} already exists", dest.display());
    let stage = dest.with_extension("partial");
    if stage.exists() {
        std::fs::remove_dir_all(&stage)?;
    }
    std::fs::create_dir_all(&stage)?;
    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(60)))
        .https_only(true)
        .build()
        .new_agent();
    let mut central = Central {
        dest: stage.clone(),
        previous: previous.map(Path::to_path_buf).filter(|p| p.is_dir()),
        agent,
        fetched: 0,
        errors: 0,
    };
    let mut targets = Vec::new();
    for name in CURATED {
        let (group, artifact) = name.split_once(':').unwrap();
        let metadata = format!("{}/{artifact}/maven-metadata.xml", group.replace('.', "/"));
        let Some(xml) = central.get(&metadata)? else {
            bail!("no Maven metadata for {name}");
        };
        let versions = releases(&xml);
        ensure!(!versions.is_empty(), "no releases of {name}");
        targets.extend(versions.iter().filter_map(|v| Gav::new(group, artifact, v)));
    }
    let mut resolver = Resolver::new(stage.clone(), central);
    for gav in &targets {
        if let Err(error) = resolver.bom(gav.clone(), 0) {
            eprintln!("Maven mirror: {gav}: {error:#}");
        }
    }
    ensure!(
        resolver.remote.errors <= 50,
        "too many Maven Central errors"
    );
    let poms = walkdir::WalkDir::new(&stage)
        .into_iter()
        .filter(|e| e.as_ref().is_ok_and(|e| e.file_type().is_file()))
        .count();
    eprintln!(
        "Maven mirror: {} curated releases, {poms} POMs, {} fetched, {} not on Maven Central",
        targets.len(),
        resolver.remote.fetched,
        resolver.missing.len()
    );
    std::fs::rename(&stage, dest)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed(BTreeMap<String, &'static str>);

    impl Remote for Fixed {
        fn pom(&mut self, gav: &Gav) -> Result<Option<String>> {
            Ok(self.0.get(&gav.to_string()).map(|s| s.to_string()))
        }
    }

    fn pom(body: &str) -> String {
        format!("<project><modelVersion>4.0.0</modelVersion>{body}</project>")
    }

    #[test]
    fn remote_parents_and_imported_boms() {
        let root = tempfile::tempdir().unwrap();
        let parent = pom(
            "<groupId>org.acme</groupId><artifactId>parent</artifactId><version>7</version>\
            <properties><io.version>2.6</io.version></properties>\
            <dependencyManagement><dependencies>\
            <dependency><groupId>commons-io</groupId><artifactId>commons-io</artifactId><version>${io.version}</version></dependency>\
            <dependency><groupId>a</groupId><artifactId>x</artifactId><version>${project.version}</version></dependency>\
            </dependencies></dependencyManagement>",
        );
        let bom = |v: &str| {
            pom(&format!(
                "<groupId>org.junit</groupId><artifactId>junit-bom</artifactId><version>{v}</version>\
            <dependencyManagement><dependencies>\
            <dependency><groupId>org.junit.jupiter</groupId><artifactId>junit-jupiter-api</artifactId><version>{v}</version></dependency>\
            <dependency><groupId>commons-io</groupId><artifactId>commons-io</artifactId><version>9</version></dependency>\
            </dependencies></dependencyManagement>"
            ))
        };
        let remote = Fixed(BTreeMap::from([
            (
                "org.acme:parent:7".into(),
                Box::leak(parent.into_boxed_str()) as &str,
            ),
            (
                "org.junit:junit-bom:5.9.1".into(),
                Box::leak(bom("5.9.1").into_boxed_str()),
            ),
        ]));
        std::fs::write(root.path().join("pom.xml"), pom("<parent><groupId>org.acme</groupId><artifactId>parent</artifactId>\
            <version>7</version><relativePath/></parent><artifactId>root</artifactId><version>1.0</version>\
            <properties><junit>5.9.1</junit></properties><dependencyManagement><dependencies>\
            <dependency><groupId>org.junit</groupId><artifactId>junit-bom</artifactId><version>${junit}</version>\
            <type>pom</type><scope>import</scope></dependency>\
            <dependency><groupId>org.missing</groupId><artifactId>other-bom</artifactId><version>1</version>\
            <type>pom</type><scope>import</scope></dependency>\
            </dependencies></dependencyManagement>")).unwrap();
        std::fs::create_dir(root.path().join("core")).unwrap();
        std::fs::write(root.path().join("core/pom.xml"), pom("<parent><groupId>org.acme</groupId><artifactId>root</artifactId>\
            <version>1.0</version></parent><artifactId>core</artifactId><dependencies>\
            <dependency><groupId>commons-io</groupId><artifactId>commons-io</artifactId></dependency>\
            </dependencies>")).unwrap();
        let mut resolver = Resolver::new(root.path().into(), remote);
        let core = resolver
            .effective(Location::Local(root.path().join("core/pom.xml")), 0)
            .unwrap()
            .unwrap();
        // The parent's explicit entry wins over the BOM's.
        assert_eq!(core.managed["commons-io:commons-io"], "2.6");
        assert_eq!(core.managed["org.junit.jupiter:junit-jupiter-api"], "5.9.1");
        // `${project.version}` in the remote parent is the child's version.
        assert_eq!(core.managed["a:x"], "1.0");
        assert_eq!(
            resolver.missing,
            BTreeSet::from([Gav::new("org.missing", "other-bom", "1").unwrap()])
        );
    }

    #[test]
    fn release_versions() {
        let xml = "<metadata><versioning><versions><version>1.0</version><version>2.0.0.RELEASE</version>\
            <version>2.1.0-M1</version><version>2.1.0.RC1</version><version>33.0.0-jre</version>\
            <version>3.0-SNAPSHOT</version></versions></versioning></metadata>";
        assert_eq!(releases(xml), ["33.0.0-jre", "2.0.0.RELEASE", "1.0"]);
    }
}
