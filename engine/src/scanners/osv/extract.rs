//! Lists the packages in a source tree as the pinned OSV-Scanner does: the same files, chosen by
//! name anywhere in the tree, and the same coordinates.
mod dotnet;
mod jvm;
mod node;
mod other;
mod python;
mod sbom;

use super::{Entry, Output, Package, Source};
use crate::Reason;
use regex::Regex;
use serde::de::DeserializeOwned;
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::LazyLock,
    time::Instant,
};

const FILE: u64 = 64 << 20;

/// One package as a file declares it.
#[derive(Clone, Debug, Default, PartialEq)]
struct Found {
    ecosystem: String,
    name: String,
    version: String,
    commit: String,
    /// Project code or a replacement, which no advisory can match.
    local: bool,
    /// The file that declares it, when it isn't the one being read.
    file: Option<PathBuf>,
    crates_io: bool,
}

impl Found {
    fn new(ecosystem: &str, name: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            ecosystem: ecosystem.into(),
            name: name.into(),
            version: version.into(),
            ..Default::default()
        }
    }

    /// A package pinned to a commit. npm ones have no registry release to match.
    fn commit(mut self, commit: impl Into<String>) -> Self {
        self.commit = commit.into();
        if self.ecosystem == "npm" && !self.commit.is_empty() {
            self.ecosystem = "GIT".into();
        }
        self
    }
}

/// The packages read from a file. An `incomplete` file had others that couldn't be read.
#[derive(Default)]
struct Rows {
    packages: Vec<Found>,
    incomplete: bool,
}

impl From<Vec<Found>> for Rows {
    fn from(packages: Vec<Found>) -> Self {
        Self {
            packages,
            incomplete: false,
        }
    }
}

struct Input<'a> {
    root: &'a Path,
    /// Relative to the root.
    path: &'a Path,
    text: String,
}

impl Input<'_> {
    fn name(&self) -> &str {
        self.path.file_name().and_then(|n| n.to_str()).unwrap_or("")
    }

    fn read(&self, rel: &Path) -> Option<String> {
        read(self.root, rel)
    }
}

type Reader = fn(&Input) -> Option<Rows>;

/// Reads a file inside the root, without following links out of it.
fn read(root: &Path, rel: &Path) -> Option<String> {
    let path = root.join(rel);
    if path.canonicalize().ok()? != root.canonicalize().ok()?.join(rel) {
        return None;
    }
    if path.metadata().is_ok_and(|m| m.is_file() && m.len() == 0) {
        return Some(String::new());
    }
    let bytes = crate::evidence(&path, FILE).ok()?;
    match String::from_utf8(bytes) {
        Ok(text) => Some(text),
        // Old POMs declare a Latin encoding. Coordinates are ASCII either way.
        Err(e) => {
            let bytes = e.into_bytes();
            let head = String::from_utf8_lossy(&bytes[..bytes.len().min(200)]).to_ascii_lowercase();
            (head.contains("iso-8859-1") || head.contains("windows-1252"))
                .then(|| bytes.into_iter().map(char::from).collect())
        }
    }
}

/// Joins a reference in `file` to its folder. `None` when it leaves the root.
fn join(file: &Path, to: &str) -> Option<PathBuf> {
    let mut out: Vec<_> = file.parent()?.components().collect();
    for part in Path::new(to).components() {
        match part {
            std::path::Component::ParentDir => {
                out.pop()?;
            }
            std::path::Component::CurDir => {}
            std::path::Component::Normal(_) => out.push(part),
            _ => return None,
        }
    }
    Some(out.iter().collect())
}

/// Chooses the reader for a file.
fn reader(path: &Path, name: &str) -> Option<Reader> {
    let lower = name.to_ascii_lowercase();
    let installed = path.components().any(|c| c.as_os_str() == "node_modules");
    let within = |dir: &str| {
        path.parent()
            .and_then(Path::file_name)
            .is_some_and(|d| d == dir)
    };
    Some(match name {
        "package-lock.json" | "npm-shrinkwrap.json" if !installed => node::npm,
        "pnpm-lock.yaml" if !installed => node::pnpm,
        "yarn.lock" if !installed => node::yarn,
        "bun.lock" if !installed => node::bun,
        ".pnp.cjs" | ".pnp.data.json" if !installed => node::pnp,
        "Pipfile.lock" => python::pipfile,
        "pdm.lock" => python::pdm,
        "poetry.lock" => python::poetry,
        "uv.lock" => python::uv,
        "Gemfile.lock" | "gems.locked" => other::bundler,
        "composer.lock" => other::composer,
        "installed.json" if within("composer") => other::composer_installed,
        "go.mod" => other::go,
        "modules.txt" if within("vendor") => other::go_vendor,
        "Cargo.lock" => other::cargo,
        "Package.resolved" => other::swift,
        "pubspec.lock" => other::pubspec,
        "package_config.json" => other::dart,
        "mix.lock" => other::mix,
        "rebar.lock" => other::rebar,
        "renv.lock" => other::renv,
        "cabal.project.freeze" => other::cabal,
        "stack.yaml.lock" => other::stack,
        "conan.lock" => other::conan,
        "Manifest.toml" => other::julia,
        "install" if within(".opam-switch") => other::opam,
        "gradle.lockfile" | "buildscript-gradle.lockfile" => jvm::gradle,
        "verification-metadata.xml" if within("gradle") => jvm::verification,
        "pom.xml" => jvm::maven,
        "packages.lock.json" => dotnet::lock,
        "packages.config" => dotnet::config,
        "Directory.Packages.props" | "Directory.Build.props" => dotnet::project,
        "paket.lock" => dotnet::paket,
        "project.assets.json" => dotnet::assets,
        "osv-scanner-custom.json" => sbom::osv_scanner,
        _ if name == "pylock.toml" || name.starts_with("pylock.") && name.ends_with(".toml") => {
            python::pylock
        }
        _ if name.ends_with(".txt") && name.contains("requirements") => python::requirements,
        _ if name.ends_with(".pom") => jvm::maven,
        _ if name.ends_with(".deps.json") => dotnet::deps,
        _ if [".csproj", ".vbproj", ".fsproj"]
            .iter()
            .any(|e| name.ends_with(e)) =>
        {
            dotnet::project
        }
        _ if ["bom.json", "bom.xml"].contains(&&*lower) => sbom::cyclonedx,
        _ if lower.ends_with(".cdx.json") || lower.ends_with(".cdx.xml") => sbom::cyclonedx,
        _ if lower.ends_with(".spdx") || lower.contains(".spdx.") => {
            match lower.rsplit('.').next() {
                Some("json" | "spdx" | "yml" | "rdf" | "xml") => sbom::spdx,
                _ => return None,
            }
        }
        _ => return None,
    })
}

/// Every package in the tree, the files and folders that couldn't be read completely, and any other
/// reason that the list is incomplete.
pub(super) fn source(
    root: &Path,
    deadline: Instant,
) -> (Output, BTreeSet<String>, BTreeSet<Reason>) {
    let mut unread = BTreeSet::new();
    let mut problems = BTreeSet::new();
    // The package databases of an installed system aren't read.
    if root.canonicalize().is_ok_and(|root| root == Path::new("/")) {
        problems.insert(Reason::UnsupportedInput);
    }
    let mut files = Vec::new();
    let mut dirs = vec![root.to_owned()];
    while let Some(dir) = dirs.pop() {
        if Instant::now() >= deadline {
            problems.insert(Reason::Timeout);
            break;
        }
        let mut list = || -> std::io::Result<()> {
            for entry in std::fs::read_dir(&dir)? {
                let entry = entry?;
                let kind = entry.file_type()?;
                let path = entry.path();
                if kind.is_dir() {
                    dirs.push(path);
                } else if kind.is_file()
                    && let Some(name) = entry.file_name().to_str()
                    && let Ok(rel) = path.strip_prefix(root)
                    && let Some(read) = reader(rel, name)
                {
                    files.push((rel.to_owned(), read));
                }
            }
            Ok(())
        };
        if list().is_err() {
            match dir.strip_prefix(root).ok().and_then(Path::to_str) {
                Some(dir) if !dir.is_empty() => unread.insert(dir.to_owned()),
                _ => problems.insert(Reason::ExtractionFailed),
            };
        }
    }
    files.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let mut sources = BTreeMap::<String, Vec<Entry>>::new();
    for (path, reader) in files {
        if Instant::now() >= deadline {
            problems.insert(Reason::Timeout);
            break;
        }
        let Some(name) = path.to_str() else {
            problems.insert(Reason::ExtractionFailed);
            continue;
        };
        let rows = read(root, &path).and_then(|text| {
            let path = &path;
            reader(&Input { root, path, text })
        });
        let rows = rows.unwrap_or(Rows {
            packages: Vec::new(),
            incomplete: true,
        });
        if rows.incomplete {
            unread.insert(name.to_owned());
        }
        for found in rows.packages {
            let file = found.file.as_ref().map_or(Some(name), |file| file.to_str());
            match file {
                Some(file) => sources
                    .entry(file.to_owned())
                    .or_default()
                    .push(found.into()),
                None => {
                    problems.insert(Reason::ExtractionFailed);
                }
            }
        }
    }
    let results = sources
        .into_iter()
        .map(|(path, packages)| Source { path, packages })
        .collect();
    (Output { results }, unread, problems)
}

impl From<Found> for Entry {
    fn from(found: Found) -> Self {
        static PYPI: LazyLock<Regex> = LazyLock::new(|| Regex::new("[-_.]+").unwrap());
        let Found {
            ecosystem,
            mut name,
            version,
            commit,
            local,
            crates_io,
            ..
        } = found;
        if ecosystem == "PyPI" {
            name = PYPI.replace_all(&name, "-").to_lowercase();
        }
        // OSV-Scanner prepends a mixed-case Maven group in lower case.
        if ecosystem == "Maven"
            && let Some((group, _)) = name.split_once(':')
            && group.to_lowercase() != group
        {
            name = format!("{}:{name}", group.to_lowercase());
        }
        Self {
            // OSV-Scanner doesn't look up a package pinned to a short commit.
            pending: !local && !(1..40).contains(&commit.len()),
            key: Package {
                ecosystem,
                name,
                version,
            },
            commit: (!commit.is_empty()).then_some(commit),
            crates_io,
        }
    }
}

/// Reads a whole JSON document.
fn json<T: DeserializeOwned>(text: &str) -> Option<T> {
    serde_json::from_str(text).ok()
}

/// Reads the first JSON value and ignores the rest, as Go's stream decoder does.
fn leading_json<T: DeserializeOwned>(text: &str) -> Option<T> {
    let mut values = serde_json::Deserializer::from_str(text).into_iter();
    values.next()?.ok()
}

/// A missing, null or present string.
type Text = Option<String>;

fn text(value: Text) -> String {
    value.unwrap_or_default()
}

/// Decodes percent escapes.
fn decode(text: &str) -> Option<String> {
    let mut out = Vec::new();
    let mut bytes = text.bytes();
    while let Some(b) = bytes.next() {
        out.push(if b == b'%' {
            let digit = |b: Option<u8>| char::from(b?).to_digit(16);
            let (high, low) = (digit(bytes.next())?, digit(bytes.next())?);
            u8::try_from(high * 16 + low).ok()?
        } else {
            b
        });
    }
    String::from_utf8(out).ok()
}

/// The commit in a dependency's Git address, as OSV-Scanner finds it.
fn commit(resolution: &str) -> String {
    static FORMS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
        [
            r"(?:^|.+@)(?:git(?:\+(?:ssh|https))?|ssh)://.+#([0-9A-Za-z_]+)$",
            r"(?:^|.+@)https://.+\.git#([0-9A-Za-z_]+)$",
            r"https://codeload\.github\.com(?:/[0-9A-Za-z_.-]+)+/tar\.gz/([0-9A-Za-z_]+)",
            r"https://gitlab\.com(?:/[0-9A-Za-z_.-]+)+/-/archive/([0-9A-Za-z_]+)",
            r"(?:^|.+@)(?:(?:git(?:\+(?:ssh|https|http))?|ssh)://.+|https?://.+\.git)[#&]commit[:=]([0-9A-Za-z_]+)$",
            r"(?:^|.+@)https?://(?:[^/@]+@)?(?:github\.com|gitlab\.com|bitbucket\.org)/.+[#&]commit[:=]([0-9A-Za-z_]+)$",
            r"^(?:github|gitlab|bitbucket):.+#([0-9A-Za-z_]+)$",
        ]
        .iter()
        .map(|form| Regex::new(form).unwrap())
        .collect()
    });
    if let Some(found) = FORMS.iter().find_map(|form| form.captures(resolution)) {
        return found[1].to_owned();
    }
    let Some((_, rest)) = resolution.split_once("://") else {
        return String::new();
    };
    let (rest, fragment) = rest.split_once('#').unwrap_or((rest, ""));
    let (rest, query) = rest.split_once('?').unwrap_or((rest, ""));
    let host = rest.split('/').next().unwrap_or("");
    let host = host.rsplit('@').next().unwrap_or("");
    if !matches!(host, "bitbucket.org" | "github.com" | "gitlab.com") {
        return String::new();
    }
    if query.is_empty() {
        return fragment.to_owned();
    }
    let mut pairs = query.split('&').filter_map(|pair| pair.split_once('='));
    pairs
        .find(|(key, _)| *key == "ref")
        .map_or_else(String::new, |(_, value)| value.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packages(files: &[(&str, &str)]) -> (Vec<String>, Vec<String>) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        for (path, text) in files {
            std::fs::create_dir_all(root.join(path).parent().unwrap()).unwrap();
            std::fs::write(root.join(path), text).unwrap();
        }
        let deadline = Instant::now() + std::time::Duration::from_secs(60);
        let (output, unread, problems) = source(&root, deadline);
        assert!(problems.is_empty(), "{problems:?}");
        let mut rows = Vec::new();
        for source in output.results {
            let path = source.path;
            for entry in source.packages {
                let Package {
                    ecosystem,
                    name,
                    version,
                } = entry.key;
                let pending = if entry.pending { "" } else { " local" };
                rows.push(format!("{path} {ecosystem} {name} {version}{pending}"));
            }
        }
        rows.sort();
        (rows, unread.into_iter().collect())
    }

    #[test]
    fn unlisted_folders_and_lost_time_are_reported() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let lock = r#"{"packages":{"node_modules/a":{"version":"1.0.0"}}}"#;
        std::fs::write(dir.path().join("package-lock.json"), lock).unwrap();
        let closed = dir.path().join("closed");
        std::fs::create_dir(&closed).unwrap();
        let mode = |mode| std::fs::set_permissions(&closed, PermissionsExt::from_mode(mode));
        mode(0o000).unwrap();
        // Root lists every folder.
        let listed = std::fs::read_dir(&closed).is_ok();
        let now = Instant::now();
        let (output, unread, problems) =
            source(dir.path(), now + std::time::Duration::from_secs(60));
        mode(0o700).unwrap();
        assert_eq!(output.results.len(), 1);
        assert!(listed || unread == BTreeSet::from(["closed".to_owned()]));
        assert!(problems.is_empty());
        assert_eq!(source(dir.path(), now).2, BTreeSet::from([Reason::Timeout]));
    }

    #[test]
    fn one_unreadable_file_leaves_the_others_checked() {
        let lock = r#"{"packages":{"node_modules/a":{"version":"1.0.0"}}}"#;
        let (rows, unread) = packages(&[
            ("package-lock.json", lock),
            ("broken/package-lock.json", "{"),
            ("node_modules/b/package-lock.json", lock),
            ("replaced/package-lock.json", "{"),
            ("replaced/npm-shrinkwrap.json", lock),
            ("requirements.txt", ""),
            ("sbom.spdx.rdf", "<rdf/>"),
        ]);
        assert_eq!(
            rows,
            [
                "package-lock.json npm a 1.0.0",
                "replaced/npm-shrinkwrap.json npm a 1.0.0"
            ]
        );
        assert_eq!(unread, ["broken/package-lock.json", "sbom.spdx.rdf"]);
    }

    #[test]
    fn npm_locks_keep_real_names_and_exclude_project_code() {
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let git =
            format!(r#""version":"1.0.0","resolved":"git+ssh://git@github.com/o/g.git#{sha}""#);
        let lock = format!(
            r#"{{"packages":{{"":{{}},"packages/own":{{"version":"1.0.0"}},
            "node_modules/own":{{"link":true}},"node_modules/g":{{{git}}},
            "node_modules/alias":{{"name":"@s/real","version":"2.0.0"}}}}}}"#
        );
        let old = r#"{"dependencies":{"x":{"version":"npm:y@3.0.0","dependencies":{"z":{"version":"file:../z"}}}}}"#;
        let yarn = "__metadata:\n  version: 8\n\n\"app@workspace:.\":\n  version: 0.0.0\n\n\
                    \"node-gyp@npm:latest\":\n  version: 11.0.0\n\n\"a@npm:@s/b@^1\":\n  version: 1.2.0\n\n\
                    \"c@npm:d\":\n  version: 3.0.0\n  resolution: \"d@npm:3.0.0\"\n";
        let classic = "\"my-7e@npm:7e\":\n  version \"1.0.0\"\n  \
                       resolved \"https://registry.yarnpkg.com/7e/-/7e-1.0.0.tgz#0123\"\n\n\
                       \"f@npm:1.0.0\":\n  version \"1.0.0\"\n\n\
                       \"g@npm:@s/h\":\n  version \"1.0.0\"\n";
        let pnpm = "lockfileVersion: '9.0'\npackages:\n  '@s/p@1.0.0':\n    resolution: {integrity: x}\n  \
                    q@file:q: {}\n";
        let bun = r#"{"packages":{"a":["a@1.0.0", "", {}], // latest
            "g":["g@github:o/g#abc1234"],},}"#;
        let (rows, unread) = packages(&[
            ("package-lock.json", &lock),
            ("old/package-lock.json", old),
            ("yarn.lock", yarn),
            ("classic/yarn.lock", classic),
            ("pnpm-lock.yaml", pnpm),
            ("bun.lock", bun),
        ]);
        assert!(unread.is_empty(), "{unread:?}");
        assert_eq!(
            rows,
            [
                "bun.lock GIT g  local",
                "bun.lock npm a 1.0.0",
                "classic/yarn.lock npm 7e 1.0.0",
                "classic/yarn.lock npm @s/h 1.0.0",
                "classic/yarn.lock npm f 1.0.0",
                "old/package-lock.json npm y 3.0.0",
                "old/package-lock.json npm z  local",
                "package-lock.json GIT g 1.0.0",
                "package-lock.json npm @s/real 2.0.0",
                "package-lock.json npm own 1.0.0 local",
                "pnpm-lock.yaml npm @s/p 1.0.0",
                "yarn.lock npm @s/b 1.2.0",
                "yarn.lock npm d 3.0.0",
                "yarn.lock npm node-gyp 11.0.0",
            ]
        );
    }

    #[test]
    fn requirements_follow_includes_inside_the_tree_only() {
        let main = "Flask==1.0 # pin\nDjango>=2,<3\nrequests[socks] >= 2.0 ; python_version > '3'\n\
                    cont==\\\n1.5\n${PIN}==1\n-r base.in\n-r ../../../etc/passwd\n--index-url x\n./local\n";
        let (rows, _) = packages(&[
            ("api/requirements.txt", main),
            ("api/base.in", "my_pkg===3.0\n-r requirements.txt\n"),
            (
                "uv.lock",
                "version = 1\n[[package]]\nname = \"app\"\nversion = \"0\"\nsource = { virtual = \".\" }\n\
                 [[package]]\nname = \"b\"\nversion = \"1.0\"\n",
            ),
        ]);
        assert_eq!(
            rows,
            [
                "api/requirements.txt PyPI cont 1.5",
                "api/requirements.txt PyPI django ",
                "api/requirements.txt PyPI flask 1.0",
                "api/requirements.txt PyPI my-pkg 3.0",
                "api/requirements.txt PyPI requests 2.0",
                "uv.lock PyPI b 1.0",
            ]
        );
    }

    #[test]
    fn go_modules_apply_replacements_and_read_old_sums() {
        let module = "module m\n\ngo 1.22\n\nrequire (\n\ta.org/x v1.0.0\n\tb.org/y/v2 v2.1.0 // indirect\n\
                      \tc.org/z v0.1.0\n)\nreplace a.org/x => d.org/w v1.2.0\nreplace c.org/z => ../z\n";
        let (rows, unread) = packages(&[
            ("go.mod", module),
            ("old/go.mod", "module o\ngo 1.16\nrequire a.org/x v1.0.0\n"),
            (
                "old/go.sum",
                "a.org/x v1.0.0 h1:a\nb.org/t v1.1.0 h1:b\nb.org/t v1.1.0/go.mod h1:c\n",
            ),
            ("bad/go.mod", "module b\nrequire b.org/y/v2 v1.0.0\n"),
        ]);
        assert_eq!(unread, ["bad/go.mod"]);
        assert_eq!(
            rows,
            [
                "go.mod Go b.org/y/v2 2.1.0",
                "go.mod Go c.org/z 0.1.0 local",
                "go.mod Go d.org/w 1.2.0",
                "old/go.mod Go a.org/x 1.0.0",
                "old/go.sum Go b.org/t 1.1.0",
            ]
        );
    }

    #[test]
    fn poms_inherit_from_local_parents() {
        let parent = "<project><groupId>g</groupId><artifactId>p</artifactId><version>1</version>\
            <packaging>pom</packaging><properties><v>2.0</v></properties><dependencyManagement><dependencies>\
            <dependency><groupId>a</groupId><artifactId>b</artifactId><version>${v}</version></dependency>\
            </dependencies></dependencyManagement></project>";
        let child = "<project xsi:x=\"1\"><parent><groupId>g</groupId><artifactId>p</artifactId><version>1</version></parent>\
            <artifactId>c</artifactId><dependencies>\
            <dependency><groupId>a</groupId><artifactId>b</artifactId></dependency>\
            <dependency><groupId>a</groupId><artifactId>r</artifactId><version>[1.5,2)</version></dependency>\
            <dependency><groupId>a</groupId><artifactId>n</artifactId></dependency>\
            <dependency><groupId>${project.groupId}</groupId><artifactId>s</artifactId><version>${project.version}</version></dependency>\
            </dependencies></project>";
        let (rows, unread) = packages(&[("pom.xml", parent), ("c/pom.xml", child)]);
        assert!(unread.is_empty(), "{unread:?}");
        assert_eq!(
            rows,
            [
                "c/pom.xml Maven a:b 2.0",
                "c/pom.xml Maven a:n ",
                "c/pom.xml Maven a:r 1.5",
            ]
        );
    }

    #[test]
    fn inventories_read_nested_components_and_distributions() {
        let bom = r#"{"components":[{"name":"l","purl":"pkg:deb/debian/libc6@2.36?arch=a&distro=debian-bookworm",
            "components":[{"name":"b","purl":"pkg:npm/%40s/b@1.0.0"}]},{"name":"none"},{"name":"c","cpe":"cpe:/a"}]}"#;
        let xml = "<bom xmlns=\"http://cyclonedx.org/schema/bom/1.5\"><components><component><name>x</name>\
                   <version>1.0</version><purl>pkg:maven/g/x@1.0</purl></component></components></bom>";
        let spdx = "SPDXVersion: SPDX-2.2\nPackageName: t\nSPDXID: SPDXRef-t\nPackageVersion: 1\n\
                    ExternalRef: PACKAGE-MANAGER purl pkg:cargo/t@1.1.0\nPackageName: bare\nSPDXID: SPDXRef-b\n";
        let (rows, unread) = packages(&[("a.cdx.json", bom), ("bom.xml", xml), ("a.spdx", spdx)]);
        assert!(unread.is_empty(), "{unread:?}");
        assert_eq!(
            rows,
            [
                "a.cdx.json  c ",
                "a.cdx.json Debian:12 libc6 2.36",
                "a.cdx.json npm @s/b 1.0.0",
                "a.spdx crates.io t 1.1.0",
                "bom.xml Maven g:x 1.0",
            ]
        );
    }

    /// Compares every package with OSV-Scanner's own list of a tree mounted at `/repo`.
    #[test]
    #[ignore = "requires OSV_TREES with the trees and OSV_REFERENCE with <tree>/osv.json and osv.err"]
    fn matches_the_reference_inventory() {
        let dir = |name: &str| PathBuf::from(std::env::var_os(name).unwrap());
        let (trees, reference) = (dir("OSV_TREES"), dir("OSV_REFERENCE"));
        // Only the commit matters for Git: no advisory lists a repository.
        let row = |path: &str, key: &Package, commit: &str, crates_io: bool| {
            let name = if key.ecosystem == "GIT" {
                ""
            } else {
                &key.name
            };
            let Package {
                ecosystem, version, ..
            } = key;
            format!("{path} {ecosystem} {name} {version} {commit} {crates_io}")
        };
        let mut different = 0;
        for tree in std::fs::read_dir(&trees).unwrap() {
            let name = tree.unwrap().file_name().into_string().unwrap();
            let saved = reference.join(&name);
            let Ok(json) = std::fs::read_to_string(saved.join("osv.json")) else {
                continue;
            };
            let json = json.replace("\"/repo/", "\"");
            let json: serde_json::Value = serde_json::from_str(&json).unwrap();
            let mut expected = BTreeSet::new();
            for source in json["results"].as_array().unwrap() {
                for entry in source["packages"].as_array().unwrap() {
                    let package = &entry["package"];
                    let groups = entry["dependency_groups"].as_array();
                    expected.insert(row(
                        source["source"]["path"].as_str().unwrap(),
                        &serde_json::from_value(package.clone()).unwrap(),
                        package["commit"].as_str().unwrap_or_default(),
                        groups.is_some_and(|g| g.contains(&"paikata:crates.io".into())),
                    ));
                }
            }
            let errors = std::fs::read_to_string(saved.join("osv.err")).unwrap();
            let start = Instant::now();
            let deadline = start + std::time::Duration::from_secs(600);
            let (output, unread, problems) = source(&trees.join(&name), deadline);
            assert!(problems.is_empty(), "{name}: {problems:?}");
            let mut actual = BTreeSet::new();
            for source in &output.results {
                for entry in &source.packages {
                    let commit = entry.commit.as_deref().unwrap_or_default();
                    actual.insert(row(&source.path, &entry.key, commit, entry.crates_io));
                }
            }
            let time = start.elapsed().as_millis();
            let lost: Vec<_> = expected.difference(&actual).collect();
            let extra: Vec<_> = actual.difference(&expected).collect();
            let failed = errors.matches("repo/").count();
            println!(
                "{name}: {} packages, {} lost, {} extra, {} unread ({failed} expected), {time} ms",
                actual.len(),
                lost.len(),
                extra.len(),
                unread.len()
            );
            for row in lost.iter().take(40) {
                println!("  lost  {row}");
            }
            for row in extra.iter().take(40) {
                println!("  extra {row}");
            }
            for file in &unread {
                if !errors.contains(file.as_str()) {
                    println!("  unread only here {file}");
                }
            }
            different += usize::from(!lost.is_empty() || !extra.is_empty());
        }
        assert_eq!(different, 0);
    }
}
