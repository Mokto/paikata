use super::{Compatibility, Release, Upgrade};
use crate::{Context, Finding, dependency::Kind, evidence};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    time::{Duration, Instant},
};

type Links = BTreeMap<String, String>;

#[derive(Deserialize)]
struct Manifest {
    #[serde(default)]
    require: Links,
    #[serde(default, rename = "require-dev")]
    require_dev: Links,
    #[serde(default)]
    replace: Links,
    #[serde(default)]
    provide: Links,
    #[serde(default)]
    conflict: Links,
}

#[derive(Deserialize)]
struct Package {
    name: String,
    version: String,
    #[serde(default)]
    require: Links,
    #[serde(default)]
    replace: Links,
    #[serde(default)]
    provide: Links,
    #[serde(default)]
    conflict: Links,
}

#[derive(Deserialize)]
struct Alias {
    package: String,
}

#[derive(Deserialize)]
struct Lock {
    packages: Vec<Package>,
    #[serde(default, rename = "packages-dev")]
    packages_dev: Vec<Package>,
    #[serde(default)]
    aliases: Vec<Alias>,
}

fn version(raw: &str) -> Option<[u64; 3]> {
    Release::parse_version(raw.strip_prefix('v').unwrap_or(raw))
}

/// Parts of a Composer version, with how many were given before an optional trailing wildcard.
fn parts(raw: &str) -> Option<([u64; 3], usize, bool)> {
    let raw = raw.strip_prefix('v').unwrap_or(raw);
    let mut out = [0; 3];
    let mut given = 0;
    let mut wildcard = false;
    for (i, part) in raw.split('.').enumerate() {
        if i == 3 || wildcard {
            return None;
        }
        if matches!(part, "*" | "x" | "X") {
            wildcard = true;
            continue;
        }
        out[i] = version(&format!("{part}.0.0"))?[0];
        given += 1;
    }
    Some((out, given, wildcard))
}

/// Whether a Composer constraint accepts a stable release. Stability flags, branches, aliases,
/// hyphen ranges, prerelease suffixes and four-part versions are unknown.
fn accepts(constraint: &str, candidate: [u64; 3]) -> Option<bool> {
    if constraint.contains(['@', '#']) || constraint.contains(" - ") || constraint.contains(" as ")
    {
        return None;
    }
    let mut matched = false;
    for branch in constraint.replace("||", "|").split('|') {
        let mut terms = branch
            .split(|c: char| c == ',' || c.is_ascii_whitespace())
            .filter(|t| !t.is_empty());
        let mut allowed = true;
        let mut any = false;
        while let Some(term) = terms.next() {
            any = true;
            let raw = term.trim_start_matches(['^', '~', '=', '!', '<', '>']);
            let operator = &term[..term.len() - raw.len()];
            let raw = if raw.is_empty() { terms.next()? } else { raw };
            let (lower, given, wildcard) = parts(raw)?;
            if given == 0 {
                allowed &= matches!(operator, "" | "=" | "==" | ">=").then_some(true)?;
                continue;
            }
            let mut upper = lower;
            let bump = match operator {
                "" | "=" | "==" if wildcard => given - 1,
                "~" if !wildcard => given.saturating_sub(2),
                "^" if !wildcard => lower[..given]
                    .iter()
                    .position(|&n| n != 0)
                    .unwrap_or(given - 1),
                _ if wildcard => return None,
                _ => 0,
            };
            upper[bump] += 1;
            upper[bump + 1..].fill(0);
            allowed &= match operator {
                "" | "=" | "==" if !wildcard => candidate == lower,
                "!=" | "<>" => candidate != lower,
                "<" => candidate < lower,
                "<=" => candidate <= lower,
                ">" => candidate > lower,
                ">=" => candidate >= lower,
                "" | "=" | "==" | "~" | "^" => candidate >= lower && candidate < upper,
                _ => return None,
            };
        }
        if !any {
            return None;
        }
        matched |= allowed;
    }
    Some(matched)
}

/// Locked packages whose conflict rules exclude the candidate; none when a rule is unclear,
/// already matches the locked version or comes from the root manifest.
fn conflicts<'a>(
    manifest: &Manifest,
    installed: impl Iterator<Item = &'a Package>,
    name: &str,
    from: [u64; 3],
    to: [u64; 3],
) -> Option<BTreeSet<String>> {
    let mut blocked = BTreeSet::new();
    let rules = installed
        .filter_map(|p| Some((Some(p), p.conflict.get(name)?)))
        .chain(manifest.conflict.get(name).map(|c| (None, c)));
    for (package, rule) in rules {
        if accepts(rule, from)? {
            return None;
        }
        if accepts(rule, to)? {
            let package = package?;
            blocked.insert(format!("{}@{}", package.name, package.version));
        }
    }
    Some(blocked)
}

/// Locked packages whose requirement or conflict excludes the candidate; none when any
/// evidence is unclear.
fn blockers<'a>(
    manifest: &Manifest,
    installed: impl Iterator<Item = &'a Package> + Clone,
    unsafe_names: &BTreeSet<&str>,
    name: &str,
    from: [u64; 3],
    to: [u64; 3],
) -> Option<Vec<String>> {
    let mut blocked = conflicts(manifest, installed.clone(), name, from, to)?;
    let mut parents = 0;
    for parent in installed {
        let Some(range) = parent.require.get(name) else {
            continue;
        };
        parents += 1;
        if unsafe_names.contains(parent.name.as_str()) || !accepts(range, from)? {
            return None;
        }
        if !accepts(range, to)? {
            blocked.insert(format!("{}@{}", parent.name, parent.version));
        }
    }
    (parents > 0 && blocked.len() <= 8).then(|| blocked.into_iter().collect())
}

fn platform(name: &str) -> bool {
    !name.contains('/')
}

fn check_directory(
    dir: &Path,
    rows: Vec<(Kind, &str, &str, &mut Upgrade)>,
    remaining: &mut u64,
) -> Option<()> {
    if dir.canonicalize().ok()? != dir {
        return None;
    }
    let mut read = |file: &str, limit: u64| {
        let limit = limit.min(*remaining);
        let bytes = evidence(&dir.join(file), limit).ok();
        *remaining -= bytes.as_ref().map_or(limit, |b| b.len() as u64);
        bytes
    };
    let manifest: Manifest = serde_json::from_slice(&read("composer.json", 1024 * 1024)?).ok()?;
    let lock: Lock = serde_json::from_slice(&read("composer.lock", 16 * 1024 * 1024)?).ok()?;
    let installed = lock.packages.iter().chain(&lock.packages_dev);
    // Replacements, virtual packages and aliases can change what an update selects.
    let mut unsafe_names = BTreeSet::new();
    let mut versions = BTreeMap::<&str, Vec<&str>>::new();
    for links in [&manifest.replace, &manifest.provide] {
        unsafe_names.extend(links.keys().map(String::as_str));
    }
    for package in installed.clone() {
        versions
            .entry(&package.name)
            .or_default()
            .push(&package.version);
        for links in [&package.replace, &package.provide] {
            unsafe_names.extend(links.keys().map(String::as_str));
        }
    }
    unsafe_names.extend(lock.aliases.iter().map(|a| a.package.as_str()));
    for (kind, name, current, upgrade) in rows {
        let (Some(from), Some(to)) = (version(current), version(&upgrade.version)) else {
            continue;
        };
        if unsafe_names.contains(name)
            || versions.get(name).map(Vec::as_slice) != Some(&[current][..])
        {
            continue;
        }
        let declared = [&manifest.require, &manifest.require_dev]
            .into_iter()
            .filter_map(|links| links.get(name))
            .collect::<Vec<_>>();
        match (kind, declared.as_slice()) {
            (Kind::Direct, [range]) => {
                if accepts(range, from) != Some(true) {
                    continue;
                }
                let unblocked = || {
                    conflicts(&manifest, installed.clone(), name, from, to)
                        .is_some_and(|b| b.is_empty())
                };
                upgrade.manifest_compatibility = Some(match accepts(range, to) {
                    Some(true) if unblocked() => Compatibility::InRange,
                    Some(true) => Compatibility::Unknown,
                    Some(false) => Compatibility::ManifestChangeRequired,
                    None => Compatibility::Unknown,
                });
            }
            (Kind::Transitive, []) => {
                upgrade.blocking_parents =
                    blockers(&manifest, installed.clone(), &unsafe_names, name, from, to);
            }
            _ => {}
        }
    }
    Some(())
}

pub fn check_manifests(ctx: &Context, rows: &mut [Finding]) {
    let mut dirs = BTreeMap::<_, Vec<_>>::new();
    for row in rows {
        let (Some("composer"), Some(upgrade)) = (row.ecosystem, &mut row.upgrade) else {
            continue;
        };
        upgrade.manifest_compatibility = Some(Compatibility::Unknown);
        let (Some(file), Some(name), Some(installed)) =
            (&row.file, &row.package, &row.installed_version)
        else {
            continue;
        };
        let file = Path::new(file);
        if let Some(kind @ (Kind::Direct | Kind::Transitive)) =
            row.dependency.as_ref().map(|d| d.kind)
            && file.ends_with("composer.lock")
            && file
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_)))
            && !platform(name)
        {
            dirs.entry(file.parent().unwrap()).or_default().push((
                kind,
                name.as_str(),
                installed.as_str(),
                upgrade,
            ));
        }
    }
    if dirs.is_empty() {
        return;
    }
    let Ok(root) = Path::new(&ctx.input).canonicalize() else {
        return;
    };
    let deadline = Instant::now() + Duration::from_secs(ctx.cli.timeout.min(600));
    let mut remaining = 128 * 1024 * 1024;
    for (dir, group) in dirs.into_iter().take(10_000) {
        if remaining == 0 || Instant::now() >= deadline {
            break;
        }
        check_directory(&root.join(dir), group, &mut remaining);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn composer_constraints_accept_only_what_composer_would() {
        let v = |s| version(s).unwrap();
        for (constraint, yes, no) in [
            ("^1.2.3", &["1.2.3", "1.9.0"][..], &["1.2.2", "2.0.0"][..]),
            ("^0.3", &["0.3.0", "0.3.9"], &["0.4.0", "0.2.9"]),
            ("^0.0.3", &["0.0.3"], &["0.0.4"]),
            ("~1.2", &["1.2.0", "1.9.9"], &["2.0.0", "1.1.9"]),
            ("~1.2.3", &["1.2.3", "1.2.9"], &["1.3.0"]),
            ("~1", &["1.0.0", "1.9.0"], &["2.0.0"]),
            ("1.2.*", &["1.2.0", "1.2.9"], &["1.3.0", "1.1.0"]),
            ("v2.*", &["2.5.1"], &["3.0.0"]),
            ("*", &["0.0.1", "9.0.0"], &[]),
            ("1.2", &["1.2.0"], &["1.2.1"]),
            ("v5.4.45", &["5.4.45"], &["5.4.46"]),
            (">=1.0 <1.1 || >=1.2", &["1.0.5", "1.2.0"], &["1.1.0"]),
            (">=2.0,<2.5", &["2.4.9"], &["2.5.0"]),
            ("^5.4|^6.0", &["5.4.1", "6.4.0"], &["7.0.0"]),
            (">= 4.21.0", &["4.21.0"], &["4.20.9"]),
            (
                "~2.0,>=2.0.5 != 2.0.7",
                &["2.0.5", "2.9.0"],
                &["2.0.4", "2.0.7"],
            ),
            (">1.0", &["1.0.1"], &["1.0.0"]),
            ("<=1.2", &["1.2.0"], &["1.2.1"]),
        ] {
            for y in yes {
                assert_eq!(accepts(constraint, v(y)), Some(true), "{constraint} {y}");
            }
            for n in no {
                assert_eq!(accepts(constraint, v(n)), Some(false), "{constraint} {n}");
            }
        }
        for unknown in [
            "^1.0@beta",
            "dev-main",
            "dev-main as 1.0.0",
            "1.0 - 2.0",
            "1.0.0.1",
            "^1.0-RC1",
            "~1.2.*",
            ">=1.*",
            "",
            "^1 ||",
            "1.0#abc",
            "latest",
        ] {
            assert_eq!(accepts(unknown, v("1.0.0")), None, "{unknown}");
        }
    }

    fn checked(
        manifest: serde_json::Value,
        lock: serde_json::Value,
        rows: &[(Kind, &str, &str)],
    ) -> Vec<(Option<Compatibility>, Option<Vec<String>>)> {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path().canonicalize().unwrap();
        std::fs::write(dir.join("composer.json"), manifest.to_string()).unwrap();
        std::fs::write(dir.join("composer.lock"), lock.to_string()).unwrap();
        let mut upgrades: Vec<_> = rows
            .iter()
            .map(|_| Upgrade {
                version: "5.4.57".into(),
                advisories: 1,
                manifest_compatibility: Some(Compatibility::Unknown),
                blocking_parents: None,
            })
            .collect();
        let group = rows
            .iter()
            .zip(&mut upgrades)
            .map(|(&(kind, name, current), upgrade)| (kind, name, current, upgrade))
            .collect();
        check_directory(&dir, group, &mut (1 << 30));
        upgrades
            .into_iter()
            .map(|u| (u.manifest_compatibility, u.blocking_parents))
            .collect()
    }

    #[test]
    fn composer_lock_ranges_explain_direct_and_transitive_candidates() {
        let package = |name: &str, version: &str, require: serde_json::Value| json!({"name": name, "version": version, "require": require});
        let lock = json!({
            "packages": [
                package("symfony/http-foundation", "v5.4.45", json!({"php": ">=7.2"})),
                package("symfony/mime", "v5.4.45", json!({})),
                package("acme/narrow", "1.0.0", json!({"symfony/mime": "~5.4.40,<5.4.50"})),
                package("acme/wide", "2.0.0", json!({"symfony/mime": "^5.4|^6.0", "php": "*"})),
            ],
            "packages-dev": [package("acme/tool", "v1.0.0", json!({"symfony/mime": ">=5.4"}))]
        });
        let rows = [
            (Kind::Direct, "symfony/http-foundation", "v5.4.45"),
            (Kind::Transitive, "symfony/mime", "v5.4.45"),
        ];
        let manifest = |range: &str| json!({"require": {"symfony/http-foundation": range, "acme/narrow": "1.0.0"}});
        let unknown = (Some(Compatibility::Unknown), None);
        assert_eq!(
            checked(manifest("^5.4"), lock.clone(), &rows),
            [
                (Some(Compatibility::InRange), None),
                (
                    Some(Compatibility::Unknown),
                    Some(vec!["acme/narrow@1.0.0".to_owned()])
                ),
            ]
        );
        assert_eq!(
            checked(manifest("5.4.45"), lock.clone(), &rows[..1]),
            [(Some(Compatibility::ManifestChangeRequired), None)]
        );
        for unclear in ["^5.4@stable", "^6.0", "5.4.44"] {
            assert_eq!(
                checked(manifest(unclear), lock.clone(), &rows[..1]),
                std::slice::from_ref(&unknown),
                "{unclear}"
            );
        }
        let edits: [fn(&mut serde_json::Value); 4] = [
            |l| l["packages"][3]["replace"] = json!({"symfony/mime": "self.version"}),
            |l| l["aliases"] = json!([{"package": "symfony/mime", "version": "9999999-dev"}]),
            |l| l["packages"][2]["require"]["symfony/mime"] = json!("^6.0"),
            |l| l["packages"][1]["version"] = json!("v5.4.44"),
        ];
        for edit in edits {
            let mut changed = lock.clone();
            edit(&mut changed);
            assert_eq!(
                checked(manifest("^5.4"), changed, &rows[1..]),
                std::slice::from_ref(&unknown)
            );
        }
        assert_eq!(
            checked(
                json!({"require": {"symfony/http-foundation": "^5.4"}, "conflict": {"symfony/mime": ">5.4.50"}}),
                lock.clone(),
                &rows
            ),
            [(Some(Compatibility::InRange), None), unknown.clone()]
        );
        assert_eq!(
            checked(
                json!({"require": {"symfony/http-foundation": "^5.4"}, "require-dev": {"symfony/http-foundation": "*"}}),
                lock,
                &rows[..1]
            ),
            [unknown]
        );
    }
}
