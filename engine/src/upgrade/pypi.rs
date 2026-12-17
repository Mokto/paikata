use super::{
    Compatibility, LockRows,
    gem::{compare, parts},
};
use crate::{Context, Finding, dependency::Kind};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};
use toml::{Table, Value};

/// PEP 503 name normalization.
pub(crate) fn normalize(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        if matches!(c, '-' | '_' | '.') {
            if !out.ends_with('-') {
                out.push('-');
            }
        } else {
            out.push(c.to_ascii_lowercase());
        }
    }
    out
}

fn bump(bound: &[u64], index: usize) -> Vec<u64> {
    let mut upper = bound[..=index].to_vec();
    upper[index] += 1;
    upper
}

fn term(operator: &str, raw: &str, version: &[u64]) -> Option<bool> {
    if raw == "*" && matches!(operator, "" | "==" | "=") {
        return Some(true);
    }
    if let Some(prefix) = raw.strip_suffix(".*") {
        let prefix = parts(prefix)?;
        let head = (0..prefix.len()).map(|i| *version.get(i).unwrap_or(&0));
        let matched = head.eq(prefix.iter().copied());
        return match operator {
            "" | "==" | "=" => Some(matched),
            "!=" => Some(!matched),
            _ => None,
        };
    }
    let bound = parts(raw.strip_prefix('v').unwrap_or(raw))?;
    let order = compare(version, &bound);
    let below = |upper: Vec<u64>| order.is_ge() && compare(version, &upper).is_lt();
    Some(match operator {
        // Poetry caret: the first non-zero segment, or the last given one, may not change.
        "^" => below(bump(
            &bound,
            bound
                .iter()
                .position(|&n| n != 0)
                .unwrap_or(bound.len() - 1),
        )),
        // Poetry tilde: the minor version may not change, or the major when only it is given.
        "~" => below(bump(&bound, usize::from(bound.len() > 1))),
        "~=" if bound.len() > 1 => below(bump(&bound, bound.len() - 2)),
        "" | "==" | "=" => order.is_eq(),
        "!=" => order.is_ne(),
        ">=" => order.is_ge(),
        "<=" => order.is_le(),
        ">" => order.is_gt(),
        "<" => order.is_lt(),
        _ => return None,
    })
}

/// Whether a PEP 440 specifier set or Poetry constraint accepts a release.
/// None for prereleases, epochs, local versions, arbitrary equality or malformed input.
fn accepts(constraint: &str, version: &[u64]) -> Option<bool> {
    if matches!(constraint.trim(), "" | "*") {
        return Some(true);
    }
    let mut any = false;
    for alternative in constraint.replace("||", "|").split('|') {
        let mut rest = alternative.trim();
        if rest.is_empty() {
            return None;
        }
        let mut allowed = true;
        while !rest.is_empty() {
            let operator = ["===", "==", "!=", "~=", "<=", ">=", "<", ">", "^", "~", "="]
                .into_iter()
                .find(|op| rest.starts_with(op))
                .unwrap_or("");
            if operator == "===" {
                return None;
            }
            let tail = rest[operator.len()..].trim_start();
            let end = tail
                .find(|c: char| c.is_whitespace() || c == ',')
                .unwrap_or(tail.len());
            allowed &= term(operator, &tail[..end], version)?;
            rest = tail[end..].trim_start_matches(|c: char| c.is_whitespace() || c == ',');
        }
        any |= allowed;
    }
    Some(any)
}

// A Poetry lock edge uses PEP 440, not the broader manifest syntax accepted by accepts().
pub(crate) fn locked(range: &str, version: &str) -> Option<bool> {
    if range.len() > 1024 {
        return None;
    }
    for term in range.split(',') {
        let term = term.trim();
        let op = ["==", "!=", "~=", "<=", ">=", "<", ">", "="]
            .into_iter()
            .find(|op| term.starts_with(op))
            .unwrap_or("");
        let bound = term[op.len()..].trim_start();
        if bound == "*" && op.is_empty() && range == "*" {
            continue;
        }
        let numeric = if matches!(op, "==" | "!=") {
            bound.strip_suffix(".*").unwrap_or(bound)
        } else {
            bound
        };
        parts(numeric)?;
    }
    accepts(range, &parts(version)?)
}

/// A PEP 508 requirement as (normalized name, specifier); the specifier is None for a URL.
fn pep508(line: &str) -> Option<(String, Option<&str>)> {
    let line = line.split(';').next()?.trim();
    let end = line
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
        .unwrap_or(line.len());
    let (name, mut rest) = line.split_at(end);
    if name.is_empty() {
        return None;
    }
    rest = rest.trim_start();
    if rest.starts_with('[') {
        rest = rest.split_once(']')?.1.trim_start();
    }
    if rest.starts_with('@') {
        return Some((normalize(name), None));
    }
    let spec = rest
        .strip_prefix('(')
        .and_then(|r| r.strip_suffix(')'))
        .unwrap_or(rest);
    Some((normalize(name), Some(spec)))
}

type Declarations = BTreeMap<String, Vec<Option<String>>>;

/// A Poetry dependency value; None for git, path, URL or alternative-source declarations.
fn poetry_constraints(value: &Value) -> Vec<Option<String>> {
    let one = |v: &Value| match v {
        Value::String(s) => Some(s.clone()),
        Value::Table(t)
            if t.keys().all(|k| {
                matches!(
                    k.as_str(),
                    "version"
                        | "markers"
                        | "optional"
                        | "extras"
                        | "python"
                        | "platform"
                        | "allow-prereleases"
                )
            }) =>
        {
            t.get("version")?.as_str().map(str::to_owned)
        }
        _ => None,
    };
    match value {
        Value::Array(items) if !items.is_empty() => items.iter().map(one).collect(),
        v => vec![one(v)],
    }
}

fn pyproject(manifest: &Table) -> Declarations {
    let mut declared = Declarations::new();
    let mut pep = |items: Option<&Value>| {
        for item in items.and_then(Value::as_array).into_iter().flatten() {
            if let Some((name, spec)) = item.as_str().and_then(pep508) {
                declared
                    .entry(name)
                    .or_default()
                    .push(spec.map(str::to_owned));
            }
        }
    };
    let project = manifest.get("project");
    pep(project.and_then(|p| p.get("dependencies")));
    let groups = [
        project.and_then(|p| p.get("optional-dependencies")),
        manifest.get("dependency-groups"),
    ];
    for group in groups.into_iter().flatten().filter_map(Value::as_table) {
        group.values().for_each(|items| pep(Some(items)));
    }
    let poetry = manifest.get("tool").and_then(|t| t.get("poetry"));
    let tables = ["dependencies", "dev-dependencies"]
        .into_iter()
        .filter_map(|key| poetry?.get(key))
        .chain(
            poetry
                .and_then(|p| p.get("group"))
                .and_then(Value::as_table)
                .into_iter()
                .flat_map(|groups| groups.values())
                .filter_map(|group| group.get("dependencies")),
        );
    for table in tables.filter_map(Value::as_table) {
        for (name, value) in table.iter().filter(|(name, _)| *name != "python") {
            declared
                .entry(normalize(name))
                .or_default()
                .extend(poetry_constraints(value));
        }
    }
    declared
}

#[derive(Default)]
struct Lock {
    versions: BTreeMap<String, BTreeSet<String>>,
    /// Packages that don't come from a package index.
    sourced: BTreeSet<String>,
    /// Locked parents with their version and requirement; None when the requirement is not a range.
    parents: BTreeMap<String, Vec<(String, String, Option<String>)>>,
    /// Requirements of the project and its local packages; only uv.lock records them.
    declared: Declarations,
    /// Names whose requirements an override replaces.
    overridden: BTreeSet<String>,
}

/// A uv requirement table; None when it points at a git, path, URL or named index source.
fn uv_requirement(t: &Table) -> Option<(String, Option<String>)> {
    let name = normalize(t.get("name")?.as_str()?);
    let plain = t
        .keys()
        .all(|k| matches!(k.as_str(), "name" | "specifier" | "marker" | "extras"));
    let spec = t.get("specifier").map_or(Some(""), Value::as_str);
    Some((name, spec.filter(|_| plain).map(str::to_owned)))
}

fn parse_lock(src: &str, uv: bool) -> Option<Lock> {
    let doc: Table = toml::from_str(src).ok()?;
    let mut lock = Lock::default();
    let declare = |lock: &mut Lock, items: &Value| -> Option<()> {
        for item in items.as_array()? {
            let (name, spec) = uv_requirement(item.as_table()?)?;
            lock.declared.entry(name).or_default().push(spec);
        }
        Some(())
    };
    for package in doc.get("package")?.as_array()? {
        let package = package.as_table()?;
        let name = normalize(package.get("name")?.as_str()?);
        let source = package.get("source").map(|s| s.as_table());
        let indexed = match (uv, source) {
            (true, Some(Some(s))) => s.contains_key("registry"),
            (false, None) => true,
            (false, Some(Some(s))) => s.get("type").and_then(Value::as_str) == Some("legacy"),
            _ => false,
        };
        if let Some(metadata) = package.get("metadata").filter(|_| uv && !indexed) {
            if let Some(items) = metadata.get("requires-dist") {
                declare(&mut lock, items)?;
            }
            for items in metadata
                .get("requires-dev")
                .and_then(Value::as_table)
                .into_iter()
                .flat_map(|t| t.values())
            {
                declare(&mut lock, items)?;
            }
        }
        if !indexed {
            lock.sourced.insert(name.clone());
        }
        let Some(version) = package.get("version").and_then(Value::as_str) else {
            if indexed {
                return None;
            }
            continue;
        };
        lock.versions
            .entry(name.clone())
            .or_default()
            .insert(version.to_owned());
        if uv {
            continue;
        }
        for (child, value) in package
            .get("dependencies")
            .and_then(Value::as_table)
            .into_iter()
            .flatten()
        {
            for requirement in poetry_constraints(value) {
                lock.parents.entry(normalize(child)).or_default().push((
                    name.clone(),
                    version.to_owned(),
                    requirement,
                ));
            }
        }
    }
    if let Some(manifest) = doc.get("manifest") {
        if let Some(items) = manifest.get("constraints") {
            declare(&mut lock, items)?;
        }
        for items in manifest
            .get("dependency-groups")
            .and_then(Value::as_table)
            .into_iter()
            .flat_map(|t| t.values())
        {
            declare(&mut lock, items)?;
        }
        for item in manifest
            .get("overrides")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            lock.overridden
                .insert(normalize(item.get("name")?.as_str()?));
        }
    }
    (!lock.versions.is_empty()).then_some(lock)
}

/// Whether every requirement accepts `from`; then whether every one accepts `to`.
fn all_accept(requirements: &[Option<String>], from: &[u64], to: &[u64]) -> Option<bool> {
    let mut candidate = true;
    for requirement in requirements {
        let requirement = requirement.as_deref()?;
        if !accepts(requirement, from)? {
            return None;
        }
        candidate &= accepts(requirement, to)?;
    }
    Some(candidate)
}

fn blockers(lock: &Lock, name: &str, from: &[u64], to: &[u64]) -> Option<Vec<String>> {
    let mut blocked = BTreeSet::new();
    for (parent, version, requirement) in lock.parents.get(name)? {
        if !all_accept(std::slice::from_ref(requirement), from, to)? {
            blocked.insert(format!("{parent}@{version}"));
        }
    }
    (blocked.len() <= 8).then(|| blocked.into_iter().collect())
}

fn check_lock(path: &Path, rows: LockRows, remaining: &mut u64) {
    let uv = path.ends_with("uv.lock");
    let Some(src) = super::text(path, 16 * 1024 * 1024, remaining) else {
        return;
    };
    let Some(mut lock) = parse_lock(&src, uv) else {
        return;
    };
    if !uv {
        let manifest = path.with_file_name("pyproject.toml");
        let Some(manifest) = super::text(&manifest, 1024 * 1024, remaining)
            .and_then(|s| toml::from_str::<Table>(&s).ok())
        else {
            return;
        };
        lock.declared = pyproject(&manifest);
    }
    for (kind, name, installed, upgrade) in rows {
        let name = normalize(name);
        let (Some(from), Some(to)) = (parts(installed), parts(&upgrade.version)) else {
            continue;
        };
        if lock.sourced.contains(&name)
            || lock.overridden.contains(&name)
            || lock.versions.get(&name) != Some(&BTreeSet::from([installed.to_owned()]))
        {
            continue;
        }
        match (kind, lock.declared.get(&name)) {
            (Kind::Direct, Some(requirements)) => {
                if let Some(candidate) = all_accept(requirements, &from, &to) {
                    upgrade.manifest_compatibility = Some(if candidate {
                        Compatibility::InRange
                    } else {
                        Compatibility::ManifestChangeRequired
                    });
                    if !uv {
                        upgrade.blocking_parents = if lock.parents.contains_key(&name) {
                            blockers(&lock, &name, &from, &to)
                        } else {
                            Some(vec![])
                        };
                    }
                }
            }
            (Kind::Transitive, None) if !uv => {
                upgrade.blocking_parents = blockers(&lock, &name, &from, &to)
            }
            _ => {}
        }
    }
}

pub fn check_manifests(ctx: &Context, rows: &mut [Finding]) {
    super::lockfiles(ctx, rows, "pypi", &["poetry.lock", "uv.lock"], check_lock);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upgrade::Upgrade;

    #[test]
    fn pep440_and_poetry_constraints() {
        let v = |s| parts(s).unwrap();
        for (constraint, yes, no) in [
            (">=1.21.1,<3", &["1.21.1", "2.9"][..], &["3", "1.21.0"][..]),
            (">= 1.2, < 1.5", &["1.4.9"], &["1.5.0"]),
            (">=1.2 <1.5", &["1.2"], &["1.5"]),
            ("~=1.4.5", &["1.4.9"], &["1.5", "1.4.4"]),
            ("~=2.2", &["2.9"], &["3.0"]),
            ("==1.2.*", &["1.2", "1.2.9"], &["1.3"]),
            ("!=1.2.*", &["1.3"], &["1.2.1"]),
            ("1.2.*", &["1.2.0"], &["1.20"]),
            ("==1.0", &["1.0.0"], &["1.0.1"]),
            ("3.1.2", &["3.1.2"], &["3.1.6"]),
            ("^1.2.3", &["1.9"], &["2.0", "1.2.2"]),
            ("^0.2.3", &["0.2.9"], &["0.3.0"]),
            ("^0.0.3", &["0.0.3"], &["0.0.4"]),
            ("^0.0", &["0.0.9"], &["0.1"]),
            ("^0", &["0.9"], &["1.0"]),
            ("~1.2.3", &["1.2.9"], &["1.3.0"]),
            ("~1", &["1.9"], &["2.0"]),
            ("<2 || >=3.1", &["1.9", "3.1"], &["2.5"]),
            ("^1.0|^3.0", &["3.2"], &["2.0"]),
            ("*", &["0.1"], &[]),
            ("", &["0.1"], &[]),
            ("v1.0", &["1.0"], &["1.1"]),
        ] {
            for y in yes {
                assert_eq!(accepts(constraint, &v(y)), Some(true), "{constraint} {y}");
            }
            for n in no {
                assert_eq!(accepts(constraint, &v(n)), Some(false), "{constraint} {n}");
            }
        }
        for unknown in [
            ">=2.0b1",
            "===1.0",
            "~=1",
            "1!2.0",
            ">=1.0+local",
            "1.0 ||",
            ">=1.*",
            ">=1,,<x",
        ] {
            assert_eq!(accepts(unknown, &v("1.0")), None, "{unknown}");
        }
        assert_eq!(
            pep508("Requests[socks] (>=2.31, <3) ; python_version<'4'"),
            Some(("requests".into(), Some(">=2.31, <3")))
        );
        assert_eq!(
            pep508("zope.interface>=5"),
            Some(("zope-interface".into(), Some(">=5")))
        );
        assert_eq!(
            pep508("pkg @ https://example.invalid/pkg.whl"),
            Some(("pkg".into(), None))
        );
        assert_eq!(pep508("plain"), Some(("plain".into(), Some(""))));
    }

    fn checked(
        files: &[(&str, &str)],
        lock: &str,
        rows: &[(Kind, &str, &str, &str)],
    ) -> Vec<(Option<Compatibility>, Option<Vec<String>>)> {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path().canonicalize().unwrap();
        for (name, body) in files {
            std::fs::write(dir.join(name), body).unwrap();
        }
        let mut upgrades: Vec<_> = rows
            .iter()
            .map(|&(_, _, _, to)| Upgrade {
                version: to.into(),
                advisories: 1,
                manifest_compatibility: None,
                blocking_parents: None,
            })
            .collect();
        let group = rows
            .iter()
            .zip(&mut upgrades)
            .map(|(&(kind, name, from, _), u)| (kind, name, from, u))
            .collect();
        check_lock(&dir.join(lock), group, &mut (1 << 30));
        upgrades
            .into_iter()
            .map(|u| (u.manifest_compatibility, u.blocking_parents))
            .collect()
    }

    const PYPROJECT: &str = r#"
[project]
name = "app"
dependencies = ["requests>=2.31,<3", "Jinja2==3.1.2 ; python_version >= '3.8'"]
[project.optional-dependencies]
docs = ["sphinx~=7.1.0"]
[dependency-groups]
dev = ["pytest>=7", {include-group = "docs"}]
[tool.poetry.dependencies]
python = "^3.9"
flask = "^2.2"
pinned = [{version = "<1.1", python = "<3.12"}, {version = "^1.0", python = ">=3.12"}]
forked = {git = "https://example.invalid/forked.git"}
[tool.poetry.group.lint.dependencies]
black = {version = "~23.1", extras = ["d"]}
"#;

    fn package(name: &str, version: &str, deps: &str, extra: &str) -> String {
        format!(
            "[[package]]\nname = \"{name}\"\nversion = \"{version}\"\n{extra}\n[package.dependencies]\n{deps}\n"
        )
    }

    fn poetry_lock() -> String {
        [
            package(
                "requests",
                "2.31.0",
                "urllib3 = \">=1.21.1,<3\"\nidna = \">=2.5,<4\"",
                "",
            ),
            package("urllib3", "2.0.6", "", ""),
            package("idna", "3.4", "", ""),
            package("jinja2", "3.1.2", "MarkupSafe = \">=2.0\"", ""),
            package("markupsafe", "2.1.3", "", ""),
            package(
                "flask",
                "2.2.5",
                "Werkzeug = {version = \">=2.2.2,<2.3\", markers = \"x\"}\nJinja2 = \">=3.0\"",
                "",
            ),
            package("werkzeug", "2.2.3", "markupsafe = \">=2.1.1\"", ""),
            package("pinned", "1.0.0", "", ""),
            package("black", "23.1.0", "", ""),
            package("sphinx", "7.1.2", "", ""),
            package("pytest", "7.4.0", "", ""),
            package(
                "forked",
                "0.1.0",
                "idna = \"3.4\"",
                "[package.source]\ntype = \"git\"\nurl = \"https://example.invalid/forked.git\"",
            ),
        ]
        .concat()
            + "[metadata]\nlock-version = \"2.0\"\n"
    }

    #[test]
    fn poetry_lock_and_pyproject_explain_candidates() {
        use Compatibility::*;
        let names = |v: &[&str]| Some(v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        let lock = poetry_lock();
        let files = [
            ("pyproject.toml", PYPROJECT),
            ("poetry.lock", lock.as_str()),
        ];
        assert_eq!(
            checked(
                &files,
                "poetry.lock",
                &[
                    (Kind::Direct, "requests", "2.31.0", "2.33.0"),
                    (Kind::Direct, "jinja2", "3.1.2", "3.1.6"),
                    (Kind::Direct, "Flask", "2.2.5", "2.3.2"),
                    (Kind::Direct, "black", "23.1.0", "24.3.0"),
                    (Kind::Direct, "sphinx", "7.1.2", "7.1.3"),
                    (Kind::Direct, "pytest", "7.4.0", "8.0"),
                    (Kind::Direct, "pinned", "1.0.0", "1.0.1"),
                    (Kind::Direct, "forked", "0.1.0", "0.1.1"),
                    (Kind::Transitive, "urllib3", "2.0.6", "2.8.0"),
                    (Kind::Transitive, "werkzeug", "2.2.3", "2.2.3.1"),
                    (Kind::Transitive, "werkzeug", "2.2.3", "2.3.8"),
                    (Kind::Transitive, "markupsafe", "2.1.3", "2.1.5"),
                    (Kind::Transitive, "idna", "3.4", "3.7"),
                ]
            ),
            [
                (Some(InRange), names(&[])),
                (Some(ManifestChangeRequired), names(&[])),
                (Some(InRange), names(&[])),
                (Some(ManifestChangeRequired), names(&[])),
                (Some(InRange), names(&[])),
                (Some(InRange), names(&[])),
                (Some(InRange), names(&[])),
                (None, None),
                (None, names(&[])),
                (None, names(&[])),
                (None, names(&["flask@2.2.5"])),
                (None, names(&[])),
                (None, names(&["forked@0.1.0"])),
            ]
        );
        let direct = PYPROJECT.replace("flask = \"^2.2\"", "flask = \"^2.2\"\nwerkzeug = \"^2.2\"");
        assert_eq!(
            checked(
                &[("pyproject.toml", &direct), ("poetry.lock", lock.as_str())],
                "poetry.lock",
                &[(Kind::Direct, "werkzeug", "2.2.3", "2.3.8")]
            ),
            [(Some(InRange), names(&["flask@2.2.5"]))]
        );
        // Every alternative of a multi-constraint declaration counts.
        assert_eq!(
            checked(
                &files,
                "poetry.lock",
                &[(Kind::Direct, "pinned", "1.0.0", "1.1.0")]
            ),
            [(Some(ManifestChangeRequired), names(&[]))]
        );
        for (from, to) in [
            ("urllib3 = \">=1.21.1,<3\"", "urllib3 = \">=2.1\""),
            ("urllib3 = \">=1.21.1,<3\"", "urllib3 = {path = \"../u\"}"),
            (
                "name = \"idna\"\nversion = \"3.4\"",
                "name = \"urllib3\"\nversion = \"2.0.7\"",
            ),
            ("urllib3 = \">=1.21.1,<3\"", "urllib3 = \">=1.21.1rc1\""),
        ] {
            let lock = lock.replacen(from, to, 1);
            let files = [
                ("pyproject.toml", PYPROJECT),
                ("poetry.lock", lock.as_str()),
            ];
            assert_eq!(
                checked(
                    &files,
                    "poetry.lock",
                    &[(Kind::Transitive, "urllib3", "2.0.6", "2.8.0")]
                ),
                [(None, None)],
                "{to}"
            );
        }
        let direct = [(Kind::Direct, "requests", "2.31.0", "2.33.0")];
        let stale = PYPROJECT.replace("requests>=2.31", "requests>=2.32");
        for pyproject in ["", "[project\n", stale.as_str()] {
            let files = [
                ("pyproject.toml", pyproject),
                ("poetry.lock", lock.as_str()),
            ];
            assert_eq!(
                checked(&files, "poetry.lock", &direct),
                [(None, None)],
                "{pyproject}"
            );
        }
        assert_eq!(
            checked(&[("poetry.lock", &lock)], "poetry.lock", &direct),
            [(None, None)]
        );
        let registry =
            PYPROJECT.replace("{git = \"https://example.invalid/forked.git\"}", "\"^0.1\"");
        let files = [
            ("pyproject.toml", registry.as_str()),
            ("poetry.lock", lock.as_str()),
        ];
        let forked = [(Kind::Direct, "forked", "0.1.0", "0.1.1")];
        assert_eq!(checked(&files, "poetry.lock", &forked), [(None, None)]);
    }

    const UV_LOCK: &str = r#"version = 1
requires-python = ">=3.9"

[manifest]
overrides = [{ name = "idna", specifier = ">=3" }]

[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }
dependencies = [{ name = "jinja2" }, { name = "requests" }]

[package.metadata]
requires-dist = [
    { name = "jinja2", specifier = "==3.1.2" },
    { name = "requests", extras = ["socks"], marker = "python_version >= '3.9'", specifier = ">=2.31,<3" },
    { name = "forked", git = "https://example.invalid/forked.git" },
    { name = "idna", specifier = ">=3" },
]

[package.metadata.requires-dev]
dev = [{ name = "pytest" }]

[[package]]
name = "lib"
source = { editable = "lib" }

[package.metadata]
requires-dist = [{ name = "requests", specifier = ">=2.30" }]

[[package]]
name = "requests"
version = "2.31.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "idna" }, { name = "urllib3" }]

[[package]]
name = "urllib3"
version = "2.0.6"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "idna"
version = "3.4"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "jinja2"
version = "3.1.2"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "pytest"
version = "7.4.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "forked"
version = "0.1.0"
source = { git = "https://example.invalid/forked.git#abc" }
"#;

    #[test]
    fn uv_lock_records_direct_requirements_only() {
        use Compatibility::*;
        let rows = [
            (Kind::Direct, "requests", "2.31.0", "2.33.0"),
            (Kind::Direct, "jinja2", "3.1.2", "3.1.6"),
            (Kind::Direct, "pytest", "7.4.0", "8.0"),
            (Kind::Direct, "forked", "0.1.0", "0.1.1"),
            (Kind::Direct, "idna", "3.4", "3.7"),
            (Kind::Transitive, "urllib3", "2.0.6", "2.8.0"),
        ];
        assert_eq!(
            checked(&[("uv.lock", UV_LOCK)], "uv.lock", &rows),
            [
                (Some(InRange), None),
                (Some(ManifestChangeRequired), None),
                (Some(InRange), None),
                (None, None),
                (None, None),
                (None, None),
            ]
        );
        let stale = UV_LOCK.replace("\">=2.30\"", "\">=2.32\"");
        assert_eq!(
            checked(&[("uv.lock", &stale)], "uv.lock", &rows[..1]),
            [(None, None)]
        );
        let index = UV_LOCK.replace(
            "{ name = \"jinja2\", specifier",
            "{ name = \"jinja2\", index = \"https://example.invalid\", specifier",
        );
        assert_eq!(
            checked(&[("uv.lock", &index)], "uv.lock", &rows[1..2]),
            [(None, None)]
        );
        let forked = UV_LOCK.replace("version = \"2.31.0\"", "version = \"2.31.0\"\n\n[[package]]\nname = \"requests\"\nversion = \"2.32.0\"\nsource = { registry = \"https://pypi.org/simple\" }");
        assert_eq!(
            checked(&[("uv.lock", &forked)], "uv.lock", &rows[..1]),
            [(None, None)]
        );
    }
}
