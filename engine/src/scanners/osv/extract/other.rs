use super::{
    Found, Input, Rows, Text, commit, json, leading_json,
    node::{Scalar, scalar, yaml},
    text,
};
use regex::Regex;
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::LazyLock,
};

macro_rules! regex {
    ($name:ident, $form:expr) => {
        static $name: LazyLock<Regex> = LazyLock::new(|| Regex::new($form).unwrap());
    };
}

pub(super) fn bundler(input: &Input) -> Option<Rows> {
    regex!(SPEC, r"^(.*?)(?: \(([^-]*)(?:-(.*))?\))?(!)?$");
    let mut rows = Vec::new();
    let (mut section, mut revision, mut first) = ("", "", 0);
    for line in input.text.lines().filter(|line| !line.is_empty()) {
        let indent = line.len() - line.trim_start_matches(' ').len();
        if indent == 0 {
            (section, revision, first) = (line, "", rows.len());
        } else if section.is_empty() {
            if indent == 4 || line.starts_with("  revision: ") {
                return None;
            }
        } else if let Some(sha) = line.strip_prefix("  revision: ") {
            revision = sha;
            let specs: &mut [Found] = &mut rows[first..];
            specs.iter_mut().for_each(|spec| spec.commit = sha.into());
        } else if indent == 4
            && matches!(section, "GIT" | "GEM" | "PATH" | "PLUGIN SOURCE")
            && let Some(spec) = SPEC.captures(&line[4..])
            && let Some(version) = spec.get(2).filter(|v| !v.is_empty())
            && !spec[1].is_empty()
        {
            rows.push(Found::new("RubyGems", &spec[1], version.as_str()).commit(revision));
        }
    }
    Some(rows.into())
}

#[derive(Deserialize)]
struct ComposerPackage {
    name: Text,
    version: Text,
    dist: Option<ComposerDist>,
}

#[derive(Deserialize)]
struct ComposerDist {
    reference: Text,
}

impl From<ComposerPackage> for Found {
    fn from(pkg: ComposerPackage) -> Self {
        let commit = text(pkg.dist.and_then(|dist| dist.reference));
        let commit = if commit.contains('.') { "" } else { &commit };
        Found::new("Packagist", text(pkg.name), text(pkg.version)).commit(commit)
    }
}

pub(super) fn composer(input: &Input) -> Option<Rows> {
    #[derive(Deserialize)]
    struct Lock {
        packages: Option<Vec<ComposerPackage>>,
        #[serde(rename = "packages-dev")]
        dev: Option<Vec<ComposerPackage>>,
    }
    let lock: Lock = json(&input.text)?;
    let packages = [lock.packages, lock.dev].into_iter().flatten().flatten();
    Some(packages.map(Found::from).collect::<Vec<_>>().into())
}

pub(super) fn composer_installed(input: &Input) -> Option<Rows> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Installed {
        List(Vec<ComposerPackage>),
        Object { packages: Vec<ComposerPackage> },
    }
    let packages = match json(&input.text)? {
        Installed::List(packages) | Installed::Object { packages } => packages,
    };
    let rows = packages.into_iter().map(Found::from);
    Some(rows.collect::<Vec<_>>().into())
}

/// Splits a `go.mod` line into words, without its comment.
fn words(line: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut rest = line.trim();
    while !rest.is_empty() && !rest.starts_with("//") {
        let quote = rest.chars().next().filter(|c| matches!(c, '"' | '`'));
        let (word, len) = if let Some(quote) = quote {
            let end = rest[1..].find(quote)?;
            (&rest[1..=end], end + 2)
        } else {
            let end = rest.find(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | ','));
            let end = end.unwrap_or(rest.len()).max(1);
            let end = rest[..end].find("//").unwrap_or(end);
            (&rest[..end], end)
        };
        out.push(word.to_owned());
        rest = rest[len..].trim_start();
    }
    Some(out)
}

/// Whether Go accepts a module version, which has to agree with the path's major version.
fn go_release(path: &str, version: &str) -> bool {
    let Some(parsed) = version
        .strip_prefix('v')
        .and_then(|v| semver::Version::parse(v).ok())
    else {
        return false;
    };
    if path.starts_with("gopkg.in/") {
        let major = path.rsplit_once(".v").map_or("", |(_, major)| major);
        return major.trim_end_matches("-unstable") == parsed.major.to_string()
            || version.starts_with("v0.0.0-");
    }
    let suffix = path.rsplit_once("/v").map_or("", |(_, major)| major);
    match suffix.parse::<u64>() {
        Ok(major) if major >= 2 && !suffix.starts_with('0') => parsed.major == major,
        _ => parsed.major < 2 || parsed.build.as_str() == "incompatible",
    }
}

pub(super) fn go(input: &Input) -> Option<Rows> {
    regex!(
        GO,
        r"^([1-9][0-9]*)\.(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))?([a-z]+[0-9]+)?$"
    );
    let local = |path: &str| {
        matches!(path, "." | "..") || ["./", "../", "/"].iter().any(|p| path.starts_with(p))
    };
    let mut rows = BTreeMap::<(String, String), Found>::new();
    let mut replaced = Vec::new();
    let mut toolchain = None;
    let mut language = None;
    let mut block = String::new();
    for line in input.text.lines() {
        let mut words = words(line)?;
        if words.is_empty() {
            continue;
        }
        if words[0] == ")" && !block.is_empty() {
            block.clear();
            continue;
        }
        if block.is_empty() && words.len() == 2 && words[1] == "(" {
            block = words.swap_remove(0);
            continue;
        }
        if !block.is_empty() {
            words.insert(0, block.clone());
        }
        let words: Vec<_> = words.iter().map(String::as_str).collect();
        match words[..] {
            ["require", path, version] => {
                go_release(path, version).then_some(())?;
                let version = version.trim_start_matches('v');
                let found = Found::new("Go", path, version);
                rows.insert((path.into(), version.into()), found);
            }
            ["replace", old, "=>", ref new @ ..] => {
                replaced.push((old.to_owned(), None, new.join("\n")));
            }
            ["replace", old, version, "=>", ref new @ ..] => {
                let version = version.trim_start_matches('v').to_owned();
                replaced.push((old.to_owned(), Some(version), new.join("\n")));
            }
            ["go", version] if language.is_none() => {
                GO.is_match(version).then_some(())?;
                language = Some(version.to_owned());
            }
            ["toolchain", name] => toolchain = Some(name.to_owned()),
            [
                "module" | "exclude" | "retract" | "godebug" | "tool" | "ignore",
                _,
                ..,
            ] => {}
            _ => return None,
        }
    }
    if !block.is_empty() {
        return None;
    }
    for (old, version, new) in replaced {
        let (to, release) = match new.split('\n').collect::<Vec<_>>()[..] {
            [to] if local(to) => (to, ""),
            [to, release] if !local(to) && go_release(to, release) => (to, release),
            _ => return None,
        };
        let targets = rows.iter_mut().filter(|((name, at), pkg)| {
            // A module that an earlier line replaced answers to its new name.
            version
                .as_ref()
                .map_or(pkg.name == old, |version| *name == old && at == version)
        });
        for (_, pkg) in targets {
            if release.is_empty() {
                pkg.local = true;
            } else {
                pkg.name = to.to_owned();
                pkg.version = release.trim_start_matches('v').to_owned();
            }
        }
    }
    let mut unique = BTreeMap::new();
    for pkg in rows.into_values() {
        unique.insert((pkg.name.clone(), pkg.version.clone()), pkg);
    }
    let release = toolchain.or(language);
    let release = release.as_deref().map(|name| {
        let name = name.split('-').next().unwrap_or("");
        let name = name.strip_prefix("go").unwrap_or(name);
        let mut parts = name.split(|c: char| !c.is_ascii_digit());
        let mut part = || {
            parts
                .next()
                .and_then(|n| n.parse::<u32>().ok())
                .unwrap_or(0)
        };
        (part(), part())
    });
    // Before Go 1.17, `go.mod` leaves out indirect modules.
    let sum = input.path.with_extension("sum");
    if release.is_some_and(|release| release < (1, 17))
        && let Some(modules) = input.read(&sum).and_then(|text| go_sum(&text))
    {
        for (name, version) in modules {
            unique
                .entry((name, version))
                .or_insert_with_key(|(name, version)| Found {
                    file: Some(sum.clone()),
                    ..Found::new("Go", name, version)
                });
        }
    }
    Some(unique.into_values().collect::<Vec<_>>().into())
}

fn go_sum(text: &str) -> Option<BTreeSet<(String, String)>> {
    let mut out = BTreeSet::new();
    for line in text.lines().filter(|line| !line.is_empty()) {
        let words: Vec<_> = line.split_whitespace().collect();
        let [name, version, _] = words[..] else {
            return None;
        };
        if !version.contains("/go.mod") {
            let version = version.strip_prefix('v').unwrap_or(version);
            out.insert((name.into(), version.into()));
        }
    }
    Some(out)
}

pub(super) fn go_vendor(input: &Input) -> Option<Rows> {
    fn module(words: &[&str]) -> Option<(String, String)> {
        let [name, version] = *words else { return None };
        let version = version
            .strip_prefix('v')
            .filter(|_| go_release(name, version))?;
        Some((name.into(), version.into()))
    }
    let mut rows = BTreeSet::new();
    let mut pending = None;
    for line in input.text.lines().map(str::trim) {
        if let Some(header) = line.strip_prefix("# ") {
            let words: Vec<_> = header.split_whitespace().collect();
            pending = match words.iter().position(|word| *word == "=>") {
                None => module(&words),
                Some(at) => module(&words[at + 1..]).or_else(|| match words[at + 1..] {
                    [path] if path.starts_with(['.', '/']) => module(&words[..at]),
                    _ => None,
                }),
            };
        } else if !line.is_empty() && !line.starts_with('#') {
            rows.extend(pending.take());
        }
    }
    let rows = rows.into_iter().map(|(n, v)| Found::new("Go", n, v));
    Some(rows.collect::<Vec<_>>().into())
}

pub(super) fn cargo(input: &Input) -> Option<Rows> {
    #[derive(Deserialize)]
    struct Lock {
        #[serde(default)]
        package: Vec<Crate>,
    }
    #[derive(Deserialize)]
    struct Crate {
        name: Text,
        version: Text,
        source: Text,
    }
    let lock: Lock = toml::from_str(&input.text).ok()?;
    let rows = lock.package.into_iter().map(|pkg| {
        let source = text(pkg.source);
        Found {
            crates_io: source == "registry+https://github.com/rust-lang/crates.io-index",
            ..Found::new("crates.io", text(pkg.name), text(pkg.version)).commit(commit(&source))
        }
    });
    Some(rows.collect::<Vec<_>>().into())
}

pub(super) fn swift(input: &Input) -> Option<Rows> {
    #[derive(Deserialize)]
    struct Lock {
        pins: Option<Vec<Pin>>,
    }
    #[derive(Deserialize)]
    struct Pin {
        identity: Text,
        location: Text,
        state: Option<State>,
    }
    #[derive(Deserialize)]
    struct State {
        version: Text,
    }
    let lock: Lock = leading_json(&input.text)?;
    let rows = lock.pins.unwrap_or_default().into_iter().map(|pin| {
        let location = text(pin.location);
        let name = location.strip_prefix("https://").unwrap_or(&location);
        let name = name.strip_prefix("http://").unwrap_or(name);
        let name = name.strip_suffix(".git").unwrap_or(name);
        let name = if name.is_empty() {
            text(pin.identity)
        } else {
            name.into()
        };
        Found::new("SwiftURL", name, text(pin.state.and_then(|s| s.version)))
    });
    Some(rows.collect::<Vec<_>>().into())
}

pub(super) fn pubspec(input: &Input) -> Option<Rows> {
    #[derive(Deserialize)]
    struct Lock {
        packages: Option<BTreeMap<String, Pub>>,
    }
    #[derive(Deserialize)]
    struct Pub {
        version: Option<Scalar>,
        description: Option<Value>,
    }
    let lock = yaml::<Lock>(&input.text)?.into_iter().next();
    let packages = lock.and_then(|lock| lock.packages).unwrap_or_default();
    let rows = packages.into_iter().map(|(name, pkg)| {
        let commit = pkg
            .description
            .as_ref()
            .and_then(|d| d["resolved-ref"].as_str());
        Found::new("Pub", name, scalar(pkg.version)).commit(commit.unwrap_or(""))
    });
    Some(rows.collect::<Vec<_>>().into())
}

pub(super) fn dart(input: &Input) -> Option<Rows> {
    regex!(VERSION, r"^.*?-([0-9]+\.[0-9]+\.[0-9]+.*)$");
    #[derive(Deserialize)]
    struct Config {
        packages: Option<Vec<Package>>,
    }
    #[derive(Deserialize)]
    struct Package {
        name: Text,
        #[serde(rename = "rootUri")]
        root: Text,
    }
    let config: Config = leading_json(&input.text)?;
    let packages = config.packages.unwrap_or_default().into_iter();
    let rows = packages.filter_map(|pkg| {
        let name = pkg.name.filter(|name| !name.is_empty())?;
        let root = text(pkg.root);
        let folder = Path::new(&root).file_name().and_then(|n| n.to_str());
        let version = VERSION.captures(folder.unwrap_or(""));
        let version = version.map_or_else(String::new, |v| v[1].to_owned());
        Some(Found::new("Pub", name, version))
    });
    Some(rows.collect::<Vec<_>>().into())
}

pub(super) fn mix(input: &Input) -> Option<Rows> {
    regex!(GIT, r#"^ +"([^"]+)": \{:git, +"([^,]+)", +"([^,]+)",.+$"#);
    regex!(
        HEX,
        r#"^ +"([^"]+)": \{([^,]+), +([^,]+), +"([^,]+)", +"([^,]+)",.+$"#
    );
    let rows = input.text.lines().filter_map(|line| {
        if let Some(found) = GIT.captures(line) {
            return Some(Found::new("Hex", &found[1], "").commit(&found[3]));
        }
        let found = HEX.captures(line)?;
        Some(Found::new("Hex", &found[1], &found[4]).commit(&found[5]))
    });
    Some(rows.collect::<Vec<_>>().into())
}

pub(super) fn rebar(input: &Input) -> Option<Rows> {
    regex!(
        PKG,
        r#"\{<<"[^"]+">>\s*,\s*\{pkg\s*,\s*<<"([^"]+)">>\s*,\s*<<"([^"]+)">>\s*\}"#
    );
    regex!(
        GIT,
        r#"\{<<"([^"]+)">>\s*,\s*\{git(?:_subdir)?\s*,\s*"([^"]+)"\s*,\s*\{ref\s*,\s*"([^"]+)"\s*\}"#
    );
    let mut code = String::new();
    for line in input.text.lines() {
        let (mut quote, mut escaped) = (None, false);
        for c in line.chars() {
            match quote {
                _ if escaped => escaped = false,
                Some(_) if c == '\\' => escaped = true,
                Some(open) if c == open => quote = None,
                Some(_) => {}
                None if matches!(c, '"' | '\'') => quote = Some(c),
                None if c == '%' => break,
                None => {}
            }
            code.push(c);
        }
        code.push('\n');
    }
    let hex = PKG
        .captures_iter(&code)
        .map(|m| Found::new("Hex", &m[1], &m[2]));
    let git = GIT
        .captures_iter(&code)
        .map(|m| Found::new("GIT", &m[1], "").commit(&m[3]));
    Some(hex.chain(git).collect::<Vec<_>>().into())
}

pub(super) fn renv(input: &Input) -> Option<Rows> {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Lock {
        packages: Option<BTreeMap<String, Library>>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Library {
        package: Text,
        version: Text,
        repository: Text,
    }
    let lock: Lock = leading_json(&input.text)?;
    let packages = lock.packages.unwrap_or_default().into_values();
    let rows = packages
        .filter(|pkg| pkg.repository.as_deref() == Some("CRAN"))
        .map(|pkg| Found::new("CRAN", text(pkg.package), text(pkg.version)));
    Some(rows.collect::<Vec<_>>().into())
}

pub(super) fn cabal(input: &Input) -> Option<Rows> {
    regex!(PIN, r"any\.(\S+) ==(\S+)");
    let lines = input.text.lines().filter(|line| !line.starts_with("--"));
    let rows = lines.filter_map(|line| {
        let pin = PIN.captures(line)?;
        let version = pin[2].strip_suffix(',').unwrap_or(&pin[2]);
        Some(Found::new("Hackage", &pin[1], version))
    });
    Some(rows.collect::<Vec<_>>().into())
}

pub(super) fn stack(input: &Input) -> Option<Rows> {
    regex!(PIN, r"hackage:\s*([a-zA-Z0-9\-]+)-([0-9.]+)@");
    let rows = input.text.lines().filter_map(|line| {
        let pin = PIN.captures(line)?;
        Some(Found::new("Hackage", &pin[1], &pin[2]))
    });
    Some(rows.collect::<Vec<_>>().into())
}

pub(super) fn conan(input: &Input) -> Option<Rows> {
    #[derive(Deserialize)]
    struct Lock {
        graph_lock: Option<Graph>,
        requires: Option<Vec<String>>,
        build_requires: Option<Vec<String>>,
        python_requires: Option<Vec<String>>,
    }
    #[derive(Deserialize)]
    struct Graph {
        nodes: Option<BTreeMap<String, Node>>,
    }
    #[derive(Deserialize)]
    struct Node {
        pref: Text,
        r#ref: Text,
        path: Text,
    }
    let lock: Lock = leading_json(&input.text)?;
    let references: Vec<_> = match lock.graph_lock.and_then(|graph| graph.nodes) {
        Some(nodes) => nodes
            .into_values()
            .filter(|node| node.path.as_deref().unwrap_or("").is_empty())
            .filter_map(|node| node.pref.filter(|pref| !pref.is_empty()).or(node.r#ref))
            .collect(),
        None => [lock.requires, lock.build_requires, lock.python_requires]
            .into_iter()
            .flatten()
            .flatten()
            .collect(),
    };
    let rows = references.iter().filter_map(|reference| {
        let recipe = reference.split(['%', ':', '#', '@']).next()?;
        let (name, version) = recipe
            .split_once('/')
            .filter(|(name, _)| !name.is_empty())?;
        Some(Found::new("ConanCenter", name, version))
    });
    Some(rows.collect::<Vec<_>>().into())
}

pub(super) fn julia(input: &Input) -> Option<Rows> {
    let manifest: toml::Table = toml::from_str(&input.text).ok()?;
    let Some(deps) = manifest.get("deps").and_then(toml::Value::as_table) else {
        return Some(Rows::default());
    };
    let rows = deps.iter().filter_map(|(name, entries)| {
        let entry = entries.as_array()?.first()?;
        let field = |key: &str| entry.get(key).and_then(toml::Value::as_str).unwrap_or("");
        let version = field("version");
        (!version.is_empty())
            .then(|| Found::new("Julia", name, version).commit(field("git-tree-sha1")))
    });
    Some(rows.collect::<Vec<_>>().into())
}

pub(super) fn opam(input: &Input) -> Option<Rows> {
    let mut rows = Vec::new();
    for line in input.text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, version) = line.split_whitespace().next()?.split_once('.')?;
        if name.is_empty() || version.is_empty() {
            return None;
        }
        rows.push(Found::new("opam", name, version));
    }
    Some(rows.into())
}
