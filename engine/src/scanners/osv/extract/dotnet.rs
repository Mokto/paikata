use super::{Found, Input, Rows, Text, jvm::document, leading_json, text};
use regex::Regex;
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::LazyLock,
};

type Table<T> = Option<BTreeMap<String, T>>;

pub(super) fn lock(input: &Input) -> Option<Rows> {
    #[derive(Deserialize)]
    struct Lock {
        dependencies: Table<Table<Resolved>>,
    }
    #[derive(Deserialize)]
    struct Resolved {
        resolved: Text,
    }
    let lock: Lock = leading_json(&input.text)?;
    let targets = lock.dependencies.unwrap_or_default().into_values();
    let rows = targets
        .flat_map(Option::unwrap_or_default)
        .map(|(name, pkg)| Found::new("NuGet", name, text(pkg.resolved)));
    Some(rows.collect::<Vec<_>>().into())
}

fn attribute<'a>(node: roxmltree::Node<'a, '_>, name: &str) -> &'a str {
    let found = node.attributes().find(|a| a.name() == name);
    found.map_or("", |a| a.value())
}

pub(super) fn config(input: &Input) -> Option<Rows> {
    let doc = document(&input.text)?;
    let doc = doc.parse()?;
    let root = doc.root_element();
    (root.tag_name().name() == "packages").then_some(())?;
    let packages = root.children().filter(|n| n.tag_name().name() == "package");
    let rows = packages.filter_map(|pkg| {
        let (name, version) = (attribute(pkg, "id"), attribute(pkg, "version"));
        (!name.is_empty() && !version.is_empty()).then(|| Found::new("NuGet", name, version))
    });
    Some(rows.collect::<Vec<_>>().into())
}

pub(super) fn project(input: &Input) -> Option<Rows> {
    let doc = document(&input.text)?;
    let doc = doc.parse()?;
    let root = doc.root_element();
    (root.tag_name().name() == "Project").then_some(())?;
    let groups = root
        .children()
        .filter(|n| n.tag_name().name() == "ItemGroup");
    let references = groups
        .flat_map(|group| group.children())
        .filter(|n| n.tag_name().name() == "PackageReference");
    let rows = references.filter_map(|pkg| {
        let (name, version) = (attribute(pkg, "Include"), attribute(pkg, "Version"));
        (!name.is_empty() && !version.is_empty()).then(|| Found::new("NuGet", name, version))
    });
    Some(rows.collect::<Vec<_>>().into())
}

/// Splits a `Name/1.2.3` library key.
fn library(key: &str) -> Option<(String, String)> {
    let (name, version) = key.split_once('/')?;
    let plain = !name.is_empty() && !version.is_empty() && !version.contains('/');
    plain.then(|| (name.into(), version.into()))
}

pub(super) fn deps(input: &Input) -> Option<Rows> {
    #[derive(Deserialize)]
    struct Deps {
        libraries: Table<Value>,
    }
    // OSV-Scanner passes over a file that isn't a JSON object.
    if super::json::<serde_json::Map<String, Value>>(&input.text).is_none() {
        return Some(Rows::default());
    }
    let libraries = super::json::<Deps>(&input.text)?.libraries;
    let libraries = libraries.filter(|libraries| !libraries.is_empty())?;
    let rows = libraries.keys().filter_map(|key| library(key));
    let rows = rows.map(|(name, version)| Found::new("NuGet", name, version));
    Some(rows.collect::<Vec<_>>().into())
}

pub(super) fn assets(input: &Input) -> Option<Rows> {
    #[derive(Deserialize)]
    struct Assets {
        targets: Table<Table<Target>>,
        libraries: Table<Target>,
    }
    #[derive(Deserialize)]
    struct Target {
        r#type: Text,
        dependencies: Table<Text>,
    }
    let assets: Assets = leading_json(&input.text)?;
    let mut rows = BTreeSet::new();
    let targets = assets.targets.unwrap_or_default().into_values();
    let installed = targets.flat_map(Option::unwrap_or_default);
    for (key, pkg) in installed.chain(assets.libraries.unwrap_or_default()) {
        if pkg.r#type.as_deref() == Some("package") {
            rows.extend(library(&key));
        }
        for (name, version) in pkg.dependencies.unwrap_or_default() {
            rows.extend(
                version
                    .filter(|v| !v.is_empty())
                    .map(|version| (name, version)),
            );
        }
    }
    let rows = rows.into_iter().map(|(n, v)| Found::new("NuGet", n, v));
    Some(rows.collect::<Vec<_>>().into())
}

pub(super) fn paket(input: &Input) -> Option<Rows> {
    static PACKAGE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^    ([^\s(]+)\s*\(([^)]+)\)").unwrap());
    let mut rows = Vec::new();
    let (mut section, mut remote) = ("", "");
    for line in input.text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !line.starts_with([' ', '\t']) {
            (section, remote) = (trimmed, "");
        } else if let Some(address) = trimmed.strip_prefix("remote:") {
            remote = address.split_whitespace().next().unwrap_or("");
        } else if let Some(found) = PACKAGE.captures(line) {
            let (_, [name, version]) = found.extract();
            let version = version.trim();
            if version.is_empty() || version.contains(['>', '<', '=', '~']) {
                continue;
            }
            match section {
                "NUGET" => rows.push(Found::new("NuGet", name, version)),
                "GITHUB" => {
                    let repo = if remote.is_empty() { name } else { remote };
                    let sha = version.len() == 40 && version.bytes().all(|b| b.is_ascii_hexdigit());
                    let (release, sha) = if repo != name || sha {
                        ("", version)
                    } else {
                        (version, "")
                    };
                    rows.push(Found::new("GitHub Actions", repo, release).commit(sha));
                }
                _ => {}
            }
        }
    }
    Some(rows.into())
}
