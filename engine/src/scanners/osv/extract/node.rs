use super::{Found, Input, Rows, Text, commit, decode, json, leading_json, text};
use regex::Regex;
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::LazyLock,
};

#[derive(Deserialize)]
struct NpmLock {
    dependencies: Option<BTreeMap<String, NpmDependency>>,
    packages: Option<BTreeMap<String, NpmPackage>>,
}

#[derive(Deserialize)]
struct NpmDependency {
    version: Text,
    resolved: Text,
    dependencies: Option<BTreeMap<String, NpmDependency>>,
}

#[derive(Deserialize)]
struct NpmPackage {
    name: Text,
    version: Text,
    resolved: Text,
    link: Option<bool>,
}

fn local(version: &str) -> bool {
    version.starts_with("file:") || version.starts_with("link:")
}

/// Whether npm resolved a package from a folder or an archive instead of a server.
fn local_source(resolved: &str, commit: &str) -> bool {
    let lower = resolved.to_ascii_lowercase();
    let http = ["http://", "https://"].iter().any(|scheme| {
        lower
            .strip_prefix(scheme)
            .is_some_and(|rest| !rest.is_empty() && !rest.starts_with('/'))
    });
    let git = [
        "git+",
        "git://",
        "git@",
        "ssh://",
        "github:",
        "gitlab:",
        "bitbucket:",
    ];
    !(http
        || resolved.is_empty()
        || !commit.is_empty()
        || git.iter().any(|prefix| lower.starts_with(prefix))
        || lower.ends_with(".git")
        || lower.contains(".git#"))
}

/// Installations of one release count once, as local only when every one of them is.
fn add(rows: &mut BTreeMap<String, Found>, key: String, mut found: Found) {
    found.local &= rows.get(&key).is_none_or(|old| old.local);
    rows.insert(key, found);
}

fn dependencies(all: BTreeMap<String, NpmDependency>, rows: &mut BTreeMap<String, Found>) {
    for (mut name, dep) in all {
        if let Some(nested) = dep.dependencies {
            dependencies(nested, rows);
        }
        let (version, resolved) = (text(dep.version), text(dep.resolved));
        let mut release = version.as_str();
        if let Some(alias) = version.strip_prefix("npm:")
            && let Some((real, at)) = alias.rsplit_once('@')
        {
            (name, release) = (real.to_owned(), at);
        }
        let mut sha = String::new();
        if local(&version) {
            release = "";
        } else {
            sha = commit(&version);
            if sha.is_empty() {
                sha = commit(&resolved);
            }
            if !sha.is_empty() {
                release = "";
            }
        }
        let key = format!("{name}@{}", if sha.is_empty() { &version } else { &sha });
        let mut found = Found::new("npm", name, release);
        found.local = local(&version) || local_source(&resolved, &sha);
        add(rows, key, found.commit(sha));
    }
}

pub(super) fn npm(input: &Input) -> Option<Rows> {
    if input.name() == "package-lock.json"
        && input
            .root
            .join(input.path.with_file_name("npm-shrinkwrap.json"))
            .is_file()
    {
        return Some(Rows::default());
    }
    let lock: NpmLock = json(&input.text)?;
    let mut rows = BTreeMap::new();
    let Some(packages) = lock.packages else {
        dependencies(lock.dependencies.unwrap_or_default(), &mut rows);
        return Some(rows.into_values().collect::<Vec<_>>().into());
    };
    for (path, pkg) in packages {
        if path.is_empty() || pkg.link == Some(true) {
            continue;
        }
        let (version, resolved) = (text(pkg.version), text(pkg.resolved));
        let name = pkg.name.filter(|n| !n.is_empty()).unwrap_or_else(|| {
            let mut parts = path.rsplit('/');
            let last = parts.next().unwrap_or_default();
            match parts.next() {
                Some(scope) if scope.starts_with('@') => format!("{scope}/{last}"),
                _ => last.to_owned(),
            }
        });
        let mut sha = commit(&resolved);
        if sha.is_empty() {
            sha = commit(&version);
        }
        let key = format!("{name}@{}", if sha.is_empty() { &version } else { &sha });
        let mut found = Found::new("npm", name, &*version);
        found.local = local(&version)
            || resolved.is_empty() && !path.split('/').any(|dir| dir == "node_modules")
            || local_source(&resolved, &sha);
        add(&mut rows, key, found.commit(sha));
    }
    Some(rows.into_values().collect::<Vec<_>>().into())
}

#[derive(Deserialize)]
struct PnpmLock {
    #[serde(rename = "lockfileVersion")]
    version: Option<Scalar>,
    packages: Option<BTreeMap<String, Option<PnpmPackage>>>,
}

#[derive(Default, Deserialize)]
struct PnpmPackage {
    resolution: Option<PnpmResolution>,
    name: Option<Scalar>,
    version: Option<Scalar>,
}

#[derive(Deserialize)]
struct PnpmResolution {
    tarball: Option<Scalar>,
    commit: Option<Scalar>,
}

/// A YAML scalar as written, whatever type it would resolve to.
#[derive(Deserialize)]
pub(super) struct Scalar(pub String);

pub(super) fn scalar(value: Option<Scalar>) -> String {
    value.map(|s| s.0).unwrap_or_default()
}

pub(super) fn yaml<T: serde::de::DeserializeOwned>(text: &str) -> Option<Vec<T>> {
    let mut budget = serde_saphyr::Budget::default();
    budget.max_events = 20_000_000;
    budget.max_nodes = 10_000_000;
    budget.max_total_scalar_bytes = 128 << 20;
    budget.max_reader_input_bytes = None;
    let mut options = serde_saphyr::Options::default();
    options.budget = Some(budget);
    serde_saphyr::from_multiple_with_options(text, options).ok()
}

/// The name and version in a `packages` key, empty for a local package.
fn pnpm_key(key: &str, lockfile: f64) -> Option<(String, String)> {
    static AT: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^(.+)@([0-9A-Za-z_.-]+)(?:\(|$)").unwrap());
    let none = Some(Default::default());
    if key.starts_with("file:") {
        return none;
    }
    if lockfile >= 9.0 {
        let key = key.trim_matches('\'');
        let at = key
            .char_indices()
            .skip(1)
            .find(|(_, c)| *c == '@')
            .map_or(key.len(), |(i, _)| i);
        let version = key[at..].trim_start_matches('@');
        if version.starts_with("file:") {
            return none;
        }
        return Some((key[..at].to_owned(), version.to_owned()));
    }
    let (_, path) = key.split_once('/')?;
    let mut parts = path.split('/');
    let mut name = parts.next()?.to_owned();
    if name.starts_with('@')
        && let Some(rest) = parts.next()
    {
        name = format!("{name}/{rest}");
    }
    let mut version = parts.next().unwrap_or("").to_owned();
    if version.is_empty()
        && let Some(found) = AT.captures(&name)
    {
        (name, version) = (found[1].to_owned(), found[2].to_owned());
    }
    if !version.starts_with(|c: char| c.is_ascii_digit()) {
        return none;
    }
    let version = version.split('_').next().unwrap_or("").to_owned();
    Some((name, version))
}

pub(super) fn pnpm(input: &Input) -> Option<Rows> {
    static TARBALL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"^https://codeload\.github\.com(?:/[0-9A-Za-z_.-]+){2}/tar\.gz/([0-9A-Za-z_]+)$",
        )
        .unwrap()
    });
    let mut rows = Rows::default();
    for lock in yaml::<PnpmLock>(&input.text)? {
        let Ok(lockfile) = scalar(lock.version).parse() else {
            rows.incomplete = true;
            break;
        };
        for (key, pkg) in lock.packages.unwrap_or_default() {
            let Some((mut name, mut version)) = pnpm_key(&key, lockfile) else {
                rows.incomplete = true;
                continue;
            };
            let pkg = pkg.unwrap_or_default();
            if let Some(given) = pkg.name.filter(|n| !n.0.is_empty()) {
                name = given.0;
            }
            if let Some(given) = pkg.version.filter(|v| !v.0.is_empty()) {
                version = given.0;
            }
            if name.is_empty() || version.is_empty() {
                continue;
            }
            let mut sha = String::new();
            if let Some(resolution) = pkg.resolution {
                let tarball = scalar(resolution.tarball);
                let archive = TARBALL.captures(&tarball).map(|m| m[1].to_owned());
                sha = archive.unwrap_or_else(|| scalar(resolution.commit));
            }
            rows.packages
                .push(Found::new("npm", name, version).commit(sha));
        }
    }
    Some(rows)
}

/// The package a `yarn.lock` block installs, from its first pattern and resolution.
fn yarn_name<'a>(header: &'a str, resolution: &'a str) -> &'a str {
    let split = |text: &'a str| {
        let mut signs = text.char_indices().skip(1).filter(|(_, c)| *c == '@');
        let at = signs.next().map_or(text.len(), |(i, _)| i);
        (&text[..at], text[at..].trim_start_matches('@'))
    };
    let pattern = header.strip_prefix('"').unwrap_or(header);
    let pattern = pattern.strip_suffix(':').unwrap_or(pattern);
    let (name, range) = split(pattern.split(',').next().unwrap_or(""));
    let Some(alias) = range
        .trim_end_matches('"')
        .strip_prefix("npm:")
        .filter(|range| range.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '@'))
    else {
        return name;
    };
    let (real, version) = split(alias);
    if !version.is_empty() || real.starts_with('@') {
        return real;
    }
    // `a@npm:b` installs `b`, but `a@npm:latest` installs `a`. Only the resolution tells.
    let archive = resolution.replace("%2f", "/").replace("%2F", "/");
    if archive.contains(&format!("/{real}/")) || split(resolution).0 == real {
        real
    } else {
        name
    }
}

pub(super) fn yarn(input: &Input) -> Option<Rows> {
    static VERSION: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"^ {2}"?version"?:? "?([0-9A-Za-z_.+-]+)"?$"#).unwrap());
    static RESOLUTION: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"^ {2}"?(?:resolution:|resolved)"? "([^ '"]+)"$"#).unwrap());
    let mut blocks = Vec::<(&str, Vec<&str>)>::new();
    for line in input.text.lines() {
        if line.trim().is_empty() || line.trim().starts_with('#') {
            continue;
        }
        if line.starts_with(' ') {
            blocks.last_mut()?.1.push(line);
        } else {
            blocks.push((line, Vec::new()));
        }
    }
    let mut rows = Vec::new();
    for (header, props) in blocks {
        if header == "__metadata:"
            || header.ends_with("@workspace:.\":")
            || header.trim_end_matches(':').contains("@patch:")
        {
            continue;
        }
        let first = |form: &Regex| {
            let found = props.iter().find_map(|line| form.captures(line));
            found.map_or_else(String::new, |found| found[1].to_owned())
        };
        let resolution = first(&RESOLUTION);
        let name = yarn_name(header, &resolution);
        rows.push(Found::new("npm", name, first(&VERSION)).commit(commit(&resolution)));
    }
    Some(rows.into())
}

/// Blanks comments and trailing commas.
fn jsonc(text: &str) -> Option<String> {
    let mut bytes = text.as_bytes().to_vec();
    let (mut i, mut comma) = (0, None);
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                i += 1;
                while *bytes.get(i)? != b'"' {
                    i += if bytes[i] == b'\\' { 2 } else { 1 };
                }
                comma = None;
            }
            b'/' if matches!(bytes.get(i + 1), Some(b'/' | b'*')) => {
                let line = bytes[i + 1] == b'/';
                let end = if line { "\n" } else { "*/" };
                let len = memchr::memmem::find(&bytes[i + 2..], end.as_bytes());
                let stop = match len {
                    Some(len) => i + 2 + len + if line { 0 } else { 2 },
                    None => bytes.len(),
                };
                bytes[i..stop].fill(b' ');
                i = stop;
                continue;
            }
            b',' => comma = Some(i),
            b'}' | b']' => {
                if let Some(at) = comma.take() {
                    bytes[at] = b' ';
                }
            }
            b if b.is_ascii_whitespace() => {}
            _ => comma = None,
        }
        i += 1;
    }
    String::from_utf8(bytes).ok()
}

pub(super) fn bun(input: &Input) -> Option<Rows> {
    #[derive(Deserialize)]
    struct Lock {
        packages: Option<BTreeMap<String, Vec<Value>>>,
    }
    let lock: Lock = json(&jsonc(&input.text)?)?;
    let mut rows = Rows::default();
    for pkg in lock.packages.unwrap_or_default().into_values() {
        let Some(id) = pkg.first().and_then(Value::as_str) else {
            rows.incomplete = true;
            continue;
        };
        let at = id
            .char_indices()
            .skip(1)
            .find(|(_, c)| *c == '@')
            .map_or(id.len(), |(i, _)| i);
        let (name, mut version) = (&id[..at], id[at..].trim_start_matches('@'));
        let mut sha = "";
        if ["file:", "/", "../", "./", "http://", "https://"]
            .iter()
            .any(|prefix| version.starts_with(prefix))
        {
            version = "";
        } else if let Some((release, rest)) = version
            .split_once('#')
            .filter(|(_, rest)| !rest.is_empty())
            .or_else(|| version.split('#').next()?.split_once('@'))
        {
            (version, sha) = (if rest.is_empty() { release } else { "" }, rest);
        } else {
            version = version.trim_end_matches('#');
        }
        rows.packages
            .push(Found::new("npm", name, version).commit(sha));
    }
    Some(rows)
}

/// The npm release behind a Plug'n'Play reference, through virtual and patched packages.
fn pnp_version(reference: &str) -> Option<String> {
    let mut reference = reference.to_owned();
    for _ in 0..=16 {
        if let Some(version) = reference.strip_prefix("npm:") {
            return (!version.is_empty()).then(|| version.to_owned());
        }
        reference = if reference.starts_with("virtual:") {
            reference.split_once('#')?.1.to_owned()
        } else {
            let locator = reference.strip_prefix("patch:")?.split('#').next()?;
            let encoded = locator.rsplit_once('@')?.1;
            decode(encoded)?
        };
    }
    None
}

/// The JSON string assigned to `RAW_RUNTIME_STATE`, or `Some(None)` without one.
#[allow(clippy::option_option)]
fn pnp_inline(text: &str) -> Option<Option<String>> {
    const PARSE: &str = "hydrateRuntimeState(JSON.parse(";
    let rest = if let Some(at) = text.find("const RAW_RUNTIME_STATE") {
        text[at..].split_once('=')?.1
    } else {
        // Without inline data it's in `.pnp.data.json`.
        match text.split_once(PARSE).map(|(_, rest)| rest.trim_start()) {
            Some(rest) if rest.starts_with(['\'', '"']) => rest,
            _ => return Some(None),
        }
    };
    let rest = rest.trim_start();
    let quote = rest.chars().next().filter(|c| matches!(c, '\'' | '"'))?;
    let mut chars = rest[1..].chars().peekable();
    let mut out = String::new();
    loop {
        match chars.next()? {
            c if c == quote => return Some(Some(out)),
            '\\' => match chars.next()? {
                '\n' => {}
                '\r' => {
                    chars.next_if_eq(&'\n');
                }
                c => out.push(c),
            },
            c => out.push(c),
        }
    }
}

pub(super) fn pnp(input: &Input) -> Option<Rows> {
    #[derive(Deserialize)]
    struct Data {
        #[serde(rename = "packageRegistryData")]
        registry: Vec<(Text, Vec<(Text, Value)>)>,
    }
    let inline;
    let data = if input.name() == ".pnp.cjs" {
        match pnp_inline(&input.text)? {
            Some(data) => {
                inline = data;
                &inline
            }
            None => return Some(Rows::default()),
        }
    } else {
        &input.text
    };
    let data: Data = leading_json(data)?;
    let mut seen = BTreeSet::new();
    for (name, references) in data.registry {
        let Some(name) = name else { continue };
        if name.is_empty() {
            return None;
        }
        let versions = references.into_iter().filter_map(|(r, _)| pnp_version(&r?));
        seen.extend(versions.map(|version| (name.clone(), version)));
    }
    let rows = seen.into_iter().map(|(n, v)| Found::new("npm", n, v));
    Some(rows.collect::<Vec<_>>().into())
}
