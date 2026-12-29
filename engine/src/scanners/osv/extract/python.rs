use super::{Found, Input, Rows, Text, join, json, text};
use regex::Regex;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::{Path, PathBuf},
    sync::LazyLock,
};

macro_rules! regex {
    ($name:ident, $form:expr) => {
        static $name: LazyLock<Regex> = LazyLock::new(|| Regex::new($form).unwrap());
    };
}

regex!(COMMENT, r"(^|[\t\n\f\r ]+)#.*$");
regex!(
    OPTIONS,
    r"(?:[\t\n\f\r ]+|^)(?:--hash|--global-option|--config-settings|-C).*"
);
regex!(EXTRAS, r"\[[^\[\]]*\]");
regex!(VARIABLE, r"\$\{[A-Z0-9_]+\}");
regex!(RANGE, r"\*|<[^=]|,|!=");
regex!(NAME, r"^(?i-u:[A-Z0-9]|[A-Z0-9][A-Z0-9._-]*[A-Z0-9])$");

/// A requirement's name and the lowest version it allows, empty for any other range.
fn requirement(line: &str) -> Option<(String, String)> {
    let name = |s: &str| NAME.is_match(s.trim()).then(|| s.trim().to_owned());
    if RANGE.is_match(line) {
        let mut rest = line;
        for sep in ["===", "==", ">=", "<=", "~=", "!=", "<"] {
            rest = rest.split(sep).next()?;
        }
        return Some((name(rest)?, String::new()));
    }
    let mut seps = ["===", "==", ">=", "<=", "~="].iter();
    let Some((left, version)) = seps.find_map(|sep| line.split_once(sep)) else {
        return Some((name(line)?, String::new()));
    };
    let version = version.trim();
    (!version.is_empty()).then_some((name(left)?, version.to_owned()))
}

/// The requirements in one file, and the files it includes.
fn requirements_in(text: &str) -> (Vec<(String, String)>, Vec<String>) {
    let (mut rows, mut includes) = (Vec::new(), Vec::new());
    let mut lines = text.lines();
    while let Some(first) = lines.next() {
        let mut line = String::new();
        let mut part = COMMENT.replace(first, "");
        loop {
            if VARIABLE.is_match(&part) {
                line.clear();
                break;
            }
            let Some(start) = part.strip_suffix('\\') else {
                line.push_str(&part);
                break;
            };
            line.push_str(start);
            let Some(next) = lines.next() else { break };
            part = COMMENT.replace(next, "");
        }
        let line = OPTIONS.replace(&line, "");
        let line = line.trim().split(';').next().unwrap_or("");
        let line = EXTRAS.replace_all(line, "");
        if let Some(file) = line.strip_prefix("-r") {
            includes.push(file.trim().trim_matches(['\'', '"']).to_owned());
        } else if !line.starts_with('-') {
            rows.extend(requirement(&line));
        }
    }
    (rows, includes)
}

pub(super) fn requirements(input: &Input) -> Option<Rows> {
    let mut rows = Vec::new();
    let mut seen = BTreeSet::from([input.path.to_owned()]);
    let mut queue = VecDeque::<(PathBuf, PathBuf)>::new();
    let mut read = |text: &str, path: &Path, at: &Path, queue: &mut VecDeque<_>| {
        let (found, includes) = requirements_in(text);
        rows.extend(found.into_iter().map(|(name, version)| Found {
            file: Some(at.to_owned()),
            ..Found::new("PyPI", name, version)
        }));
        let includes = includes.iter().filter_map(|to| join(path, to));
        queue.extend(includes.map(|to| (to, path.to_owned())));
    };
    read(&input.text, input.path, input.path, &mut queue);
    // An included file's packages belong to the file that includes it.
    while let Some((path, from)) = queue.pop_front() {
        if !seen.contains(&path)
            && let Some(text) = input.read(&path)
        {
            read(&text, &path, &from, &mut queue);
            seen.insert(path);
        }
    }
    Some(rows.into())
}

pub(super) fn pipfile(input: &Input) -> Option<Rows> {
    #[derive(Deserialize)]
    struct Entry {
        version: Text,
    }
    #[derive(Deserialize)]
    struct Lock {
        default: Option<BTreeMap<String, Entry>>,
        develop: Option<BTreeMap<String, Entry>>,
    }
    if input.text.trim().is_empty() {
        return Some(Rows::default());
    }
    let lock: Lock = json(&input.text)?;
    let entries = [lock.default, lock.develop].into_iter().flatten().flatten();
    let rows = entries.filter_map(|(name, entry)| {
        let version = entry.version?;
        let version = version.strip_prefix("==").filter(|v| !v.is_empty())?;
        Some(Found::new("PyPI", name, version))
    });
    Some(rows.collect::<Vec<_>>().into())
}

#[derive(Deserialize)]
struct Locked {
    name: Text,
    version: Text,
    revision: Text,
    source: Option<toml::Value>,
    vcs: Option<toml::Value>,
    directory: Option<toml::Value>,
}

fn field<'a>(table: &'a Option<toml::Value>, key: &str) -> &'a str {
    let value = table.as_ref().and_then(|t| t.get(key));
    value.and_then(toml::Value::as_str).unwrap_or("")
}

/// Reads the package tables of a TOML lock. `pin` gives the commit, or `None` to skip the package.
fn locked(text_: &str, pin: impl Fn(&Locked) -> Option<String>) -> Option<Rows> {
    #[derive(Deserialize)]
    struct Lock {
        #[serde(default, alias = "packages")]
        package: Vec<Locked>,
    }
    let lock: Lock = toml::from_str(text_).ok()?;
    let rows = lock.package.into_iter().filter_map(|pkg| {
        let commit = pin(&pkg)?;
        Some(Found::new("PyPI", text(pkg.name), text(pkg.version)).commit(commit))
    });
    Some(rows.collect::<Vec<_>>().into())
}

pub(super) fn pdm(input: &Input) -> Option<Rows> {
    locked(&input.text, |pkg| Some(text(pkg.revision.clone())))
}

pub(super) fn poetry(input: &Input) -> Option<Rows> {
    locked(&input.text, |pkg| {
        Some(field(&pkg.source, "resolved_reference").to_owned())
    })
}

pub(super) fn pylock(input: &Input) -> Option<Rows> {
    locked(&input.text, |pkg| {
        let project =
            pkg.version.as_deref().unwrap_or("").is_empty() && field(&pkg.directory, "path") == ".";
        (!project).then(|| field(&pkg.vcs, "commit-id").to_owned())
    })
}

pub(super) fn uv(input: &Input) -> Option<Rows> {
    locked(&input.text, |pkg| {
        let git = field(&pkg.source, "git");
        let commit = git.split_once('#').map_or("", |(_, commit)| commit);
        (field(&pkg.source, "virtual") != ".").then(|| commit.to_owned())
    })
}
