use super::{Compatibility, Upgrade};
use crate::{Context, Finding, dependency::Kind, evidence};
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    path::{Component, Path},
    time::{Duration, Instant},
};

fn parts(raw: &str) -> Option<Vec<u64>> {
    let parts = raw
        .split('.')
        .map(|s| {
            (!s.is_empty() && s.len() < 16 && s.bytes().all(|b| b.is_ascii_digit()))
                .then(|| s.parse().ok())?
        })
        .collect::<Option<Vec<_>>>()?;
    (parts.len() <= 8).then_some(parts)
}

/// Gem::Version order for release versions: missing segments count as zero.
fn compare(a: &[u64], b: &[u64]) -> Ordering {
    (0..a.len().max(b.len()))
        .map(|i| a.get(i).unwrap_or(&0).cmp(b.get(i).unwrap_or(&0)))
        .find(|o| o.is_ne())
        .unwrap_or(Ordering::Equal)
}

/// Whether a Gem::Requirement accepts a release; none for prereleases or unknown operators.
fn accepts(requirement: &str, version: &[u64]) -> Option<bool> {
    if requirement.is_empty() {
        return Some(true);
    }
    let mut allowed = true;
    for term in requirement.split(',') {
        let term = term.trim();
        let (operator, raw) = ["~>", ">=", "<=", "!=", ">", "<", "="]
            .into_iter()
            .find_map(|op| Some((op, term.strip_prefix(op)?)))
            .unwrap_or(("=", term));
        let bound = parts(raw.trim())?;
        let order = compare(version, &bound);
        allowed &= match operator {
            "~>" => {
                let mut upper = bound.clone();
                if upper.len() > 1 {
                    upper.pop();
                }
                *upper.last_mut()? += 1;
                order.is_ge() && compare(version, &upper).is_lt()
            }
            ">=" => order.is_ge(),
            "<=" => order.is_le(),
            "!=" => order.is_ne(),
            ">" => order.is_gt(),
            "<" => order.is_lt(),
            _ => order.is_eq(),
        };
    }
    Some(allowed)
}

#[derive(Default)]
struct Lock<'a> {
    /// Locked versions with the platform suffix removed.
    versions: BTreeMap<&'a str, BTreeSet<&'a str>>,
    /// Every locked gem that depends on a name, with its version and requirement.
    parents: BTreeMap<&'a str, Vec<(&'a str, &'a str, &'a str)>>,
    /// DEPENDENCIES entries; `None` for a git, path or plugin source.
    declared: BTreeMap<&'a str, Option<&'a str>>,
    /// Gems that come from a git, path or plugin source.
    sourced: BTreeSet<&'a str>,
}

/// `name` or `name (requirement)`.
fn entry(line: &str) -> Option<(&str, &str)> {
    match line.split_once(" (") {
        Some((name, rest)) => Some((name, rest.strip_suffix(')')?)),
        None => (!line.contains([' ', '(', ')'])).then_some((line, "")),
    }
}

fn parse(src: &str) -> Option<Lock<'_>> {
    let mut lock = Lock::default();
    let mut section = "";
    let mut spec = None;
    for line in src.lines() {
        if !line.starts_with(' ') {
            section = line.trim_end();
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        let line = line.trim();
        match (section, indent) {
            ("GEM" | "GIT" | "PATH" | "PLUGIN SOURCE", 4) => {
                let (name, version) = entry(line)?;
                let version = version.split_once('-').map_or(version, |(v, _)| v);
                lock.versions.entry(name).or_default().insert(version);
                if section != "GEM" {
                    lock.sourced.insert(name);
                }
                spec = Some((name, version));
            }
            ("GEM" | "GIT" | "PATH" | "PLUGIN SOURCE", 6) => {
                let (name, requirement) = entry(line)?;
                let (parent, version) = spec?;
                lock.parents
                    .entry(name)
                    .or_default()
                    .push((parent, version, requirement));
            }
            ("DEPENDENCIES", 2) => {
                let (line, bang) = line.strip_suffix('!').map_or((line, false), |l| (l, true));
                let (name, requirement) = entry(line)?;
                lock.declared.insert(name, (!bang).then_some(requirement));
            }
            _ => {}
        }
    }
    (!lock.versions.is_empty()).then_some(lock)
}

fn blockers(lock: &Lock, name: &str, from: &[u64], to: &[u64]) -> Option<Vec<String>> {
    let parents = lock.parents.get(name)?;
    let mut blocked = BTreeSet::new();
    for &(parent, version, requirement) in parents {
        if !accepts(requirement, from)? {
            return None;
        }
        if !accepts(requirement, to)? {
            blocked.insert(format!("{parent}@{version}"));
        }
    }
    (blocked.len() <= 8).then(|| blocked.into_iter().collect())
}

fn check_lock(path: &Path, rows: Vec<(Kind, &str, &str, &mut Upgrade)>, remaining: &mut u64) {
    let limit = (*remaining).min(16 * 1024 * 1024);
    let bytes = evidence(path, limit).ok();
    *remaining -= bytes.as_ref().map_or(limit, |b| b.len() as u64);
    let Some(lock) = bytes
        .as_deref()
        .and_then(|b| std::str::from_utf8(b).ok())
        .and_then(parse)
    else {
        return;
    };
    for (kind, name, installed, upgrade) in rows {
        let (Some(from), Some(to)) = (parts(installed), parts(&upgrade.version)) else {
            continue;
        };
        if lock.sourced.contains(name)
            || lock.versions.get(name) != Some(&BTreeSet::from([installed]))
        {
            continue;
        }
        match (kind, lock.declared.get(name)) {
            (Kind::Direct, Some(Some(requirement))) => {
                if accepts(requirement, &from) != Some(true) {
                    continue;
                }
                upgrade.manifest_compatibility = Some(match accepts(requirement, &to) {
                    Some(true) => Compatibility::InRange,
                    Some(false) => Compatibility::ManifestChangeRequired,
                    None => Compatibility::Unknown,
                });
            }
            (Kind::Transitive, None) => {
                upgrade.blocking_parents = blockers(&lock, name, &from, &to)
            }
            _ => {}
        }
    }
}

pub fn check_manifests(ctx: &Context, rows: &mut [Finding]) {
    let mut locks = BTreeMap::<_, Vec<_>>::new();
    for row in rows {
        let (Some("gem"), Some(upgrade)) = (row.ecosystem, &mut row.upgrade) else {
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
            && file.ends_with("Gemfile.lock")
            && file.components().all(|c| matches!(c, Component::Normal(_)))
        {
            locks
                .entry(file)
                .or_default()
                .push((kind, name.as_str(), installed.as_str(), upgrade));
        }
    }
    if locks.is_empty() {
        return;
    }
    let Ok(root) = Path::new(&ctx.input).canonicalize() else {
        return;
    };
    let deadline = Instant::now() + Duration::from_secs(ctx.cli.timeout.min(600));
    let mut remaining = 128 * 1024 * 1024;
    for (file, group) in locks.into_iter().take(10_000) {
        if remaining == 0 || Instant::now() >= deadline {
            break;
        }
        let path = root.join(file);
        if path.parent().and_then(|p| p.canonicalize().ok()).as_deref() == path.parent() {
            check_lock(&path, group, &mut remaining);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gem_requirements_follow_rubygems_semantics() {
        let v = |s| parts(s).unwrap();
        for (requirement, yes, no) in [
            ("~> 2.0", &["2.0", "2.9.9"][..], &["3.0", "1.9"][..]),
            ("~> 2.0.1", &["2.0.1", "2.0.9"], &["2.1.0", "2.0.0"]),
            ("~> 2", &["2.0", "2.5"], &["3.0"]),
            ("~> 7.0.4.1", &["7.0.4.1", "7.0.4.9"], &["7.0.5", "7.0.4"]),
            (">= 1.2, < 3", &["1.2", "2.9"], &["3.0.0", "1.1.9"]),
            ("= 1.0", &["1.0.0"], &["1.0.1"]),
            ("1.0", &["1.0"], &["1.1"]),
            ("!= 2.0.1", &["2.0.2"], &["2.0.1.0"]),
            ("> 1.0, <= 1.5", &["1.5"], &["1.0", "1.5.1"]),
            ("", &["0.1"], &[]),
        ] {
            for y in yes {
                assert_eq!(accepts(requirement, &v(y)), Some(true), "{requirement} {y}");
            }
            for n in no {
                assert_eq!(
                    accepts(requirement, &v(n)),
                    Some(false),
                    "{requirement} {n}"
                );
            }
        }
        for unknown in ["~> 1.0.beta", "=~ 1", ">= 1.0.0.pre", " ", "~>", ">= 1,"] {
            assert_eq!(accepts(unknown, &v("1.0")), None, "{unknown}");
        }
    }

    const LOCK: &str = "GIT
  remote: https://example.invalid/forked.git
  revision: abc
  specs:
    forked (0.1.0)
      rack (>= 2.0)

GEM
  remote: https://rubygems.org/
  specs:
    actionpack (8.0.2)
      rack (>= 2.2.4)
      rails-html-sanitizer (~> 1.6.0)
    nokogiri (1.18.3-x86_64-linux)
    nokogiri (1.18.3-arm64-darwin)
    pinned (1.0.0)
      rack (= 2.2.4)
    rack (2.2.4)
    rails-html-sanitizer (1.6.0)
      nokogiri (~> 1.14)

PLATFORMS
  ruby

DEPENDENCIES
  actionpack (~> 8.0)
  forked!
  nokogiri (= 1.18.3)
  pinned

CHECKSUMS
  rack (2.2.4) sha256=aa

BUNDLED WITH
   2.6.2
";

    fn checked(
        lock: &str,
        rows: &[(Kind, &str, &str, &str)],
    ) -> Vec<(Option<Compatibility>, Option<Vec<String>>)> {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path().canonicalize().unwrap();
        std::fs::write(dir.join("Gemfile.lock"), lock).unwrap();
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
        check_lock(&dir.join("Gemfile.lock"), group, &mut (1 << 30));
        upgrades
            .into_iter()
            .map(|u| (u.manifest_compatibility, u.blocking_parents))
            .collect()
    }

    #[test]
    fn gemfile_lock_requirements_explain_direct_and_transitive_candidates() {
        use Compatibility::*;
        let names = |v: &[&str]| Some(v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(
            checked(
                LOCK,
                &[
                    (Kind::Direct, "actionpack", "8.0.2", "8.0.5.2"),
                    (Kind::Direct, "nokogiri", "1.18.3", "1.18.9"),
                    (Kind::Transitive, "rails-html-sanitizer", "1.6.0", "1.6.2"),
                    (Kind::Transitive, "rails-html-sanitizer", "1.6.0", "1.7.2"),
                    (Kind::Direct, "pinned", "1.0.0", "1.0.1"),
                    (Kind::Direct, "forked", "0.1.0", "0.1.1"),
                ]
            ),
            [
                (Some(InRange), None),
                (Some(ManifestChangeRequired), None),
                (None, names(&[])),
                (None, names(&["actionpack@8.0.2"])),
                (Some(InRange), None),
                (None, None),
            ]
        );
        assert_eq!(
            checked(LOCK, &[(Kind::Transitive, "rack", "2.2.4", "2.2.26")]),
            [(None, names(&["pinned@1.0.0"]))]
        );
        for (from, to) in [
            ("rack (= 2.2.4)", "rack (~> 2.1.0)"),
            ("rack (2.2.4)\n", "rack (2.2.4)\n    rack (2.2.5)\n"),
            ("rack (2.2.4)\n", "rack (2.2.4.pre)\n"),
            ("    pinned (1.0.0)\n", "    pinned 1.0.0\n"),
        ] {
            let lock = LOCK.replacen(from, to, 1);
            assert_eq!(
                checked(&lock, &[(Kind::Transitive, "rack", "2.2.4", "2.2.26")]),
                [(None, None)],
                "{to}"
            );
        }
        let git = LOCK.replace("  forked!\n", "").replace(
            "      rack (= 2.2.4)\n",
            "      rack (= 2.2.4)\n      forked (~> 0.1)\n",
        );
        assert_eq!(
            checked(&git, &[(Kind::Transitive, "forked", "0.1.0", "0.1.1")]),
            [(None, None)]
        );
        assert_eq!(
            checked(
                &LOCK.replace("  nokogiri (= 1.18.3)\n", ""),
                &[(Kind::Direct, "nokogiri", "1.18.3", "1.18.9")]
            ),
            [(None, None)]
        );
        assert_eq!(
            checked(
                &LOCK.replace("(= 1.18.3)", "(= 1.18.2)"),
                &[(Kind::Direct, "nokogiri", "1.18.3", "1.18.9")]
            ),
            [(None, None)]
        );
    }
}
