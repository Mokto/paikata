use super::{Alert, Matches, Package, Purpose, Severity, index, list};
use crate::upgrade::Release;
use anyhow::{Result, ensure};
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Instant,
};

fn score(scores: &[Value]) -> Option<Severity> {
    let mut max = Severity::Unknown;
    for s in scores {
        let raw = s["score"].as_str()?;
        if raw.len() > 512 {
            return None;
        }
        match (s["type"].as_str()?, raw.split('/').next()?) {
            ("CVSS_V3", "CVSS:3.0" | "CVSS:3.1") => (),
            ("CVSS_V4", "CVSS:4.0") => {
                const ORDER: &str = "AV AC AT PR UI VC VI VA SC SI SA E CR IR AR MAV MAC MAT MPR MUI MVC MVI MVA MSC MSI MSA S AU R V RE U";
                let mut order = ORDER.split_ascii_whitespace();
                for metric in raw.split('/').skip(1) {
                    let (key, _) = metric.split_once(':')?;
                    if !order.any(|k| k == key) {
                        return None;
                    }
                }
            }
            _ => return None,
        }
        let vector = raw.parse::<polycvss::Vector>().ok()?;
        max = max.max(super::severity(Some(vector.base_score().into())));
    }
    Some(max)
}

fn leader(parents: &mut [usize], mut i: usize) -> usize {
    while parents[i] != i {
        parents[i] = parents[parents[i]];
        i = parents[i];
    }
    i
}

fn group(rows: &mut Vec<Alert>) {
    if rows.is_empty() {
        return;
    }
    fn rank(id: &str) -> (u8, &str) {
        let priority = match id.split('-').next() {
            Some("DSA") => 0,
            Some("CVE") => 1,
            Some("GHSA") => 3,
            _ => 2,
        };
        (priority, id)
    }
    rows.sort_unstable_by(|a, b| rank(&a.ids[0]).cmp(&rank(&b.ids[0])));
    let mut parents: Vec<_> = (0..rows.len()).collect();
    let mut refs = BTreeMap::new();
    for (i, row) in rows.iter().enumerate() {
        for id in &row.ids {
            if let Some(other) = refs.insert(id, i) {
                let a = leader(&mut parents, i);
                let b = leader(&mut parents, other);
                parents[a.max(b)] = a.min(b);
            }
        }
    }
    let mut groups = BTreeMap::<_, (Alert, BTreeSet<String>)>::new();
    for (i, row) in rows.drain(..).enumerate() {
        let (alert, aliases) = groups.entry(leader(&mut parents, i)).or_default();
        let mut ids = row.ids.into_iter();
        alert.ids.push(ids.next().unwrap());
        aliases.extend(ids);
        alert.fixes.extend(row.fixes);
        alert.severity = alert.severity.max(row.severity);
        for (path, names) in row.symbols {
            alert.symbols.entry(path).or_default().extend(names);
        }
    }
    for (mut alert, mut aliases) in groups.into_values() {
        super::sort_ids(&mut alert.ids);
        for id in &alert.ids {
            aliases.remove(id);
        }
        alert.ids.extend(aliases);
        rows.push(alert);
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Phase {
    Beginning,
    Semver(semver::Prerelease),
    Pre(u8, u64),
    Gem(String, [u64; 2]),
    Stable,
    PubBuild(String),
    Post(u64),
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Bound([u64; 4], Phase);

fn bound(eco: &str, text: &str) -> Option<Bound> {
    if text.len() > 128 {
        return None;
    }
    if matches!(eco, "npm" | "Go" | "crates.io" | "NuGet" | "Pub") {
        let raw = text.strip_prefix('v').unwrap_or(text);
        let raw = if let Some((number, build)) = raw.split_once('+') {
            if build.is_empty() || semver::BuildMetadata::new(build).is_err() {
                return None;
            }
            if eco == "Pub" {
                // Scalibr orders Pub build identifiers lexically after the plain release.
                return Some(Bound(
                    Release::numeric_parts(number, 3..=3)?,
                    Phase::PubBuild(build.into()),
                ));
            }
            number
        } else {
            raw
        };
        let (base, phase) = if let Some((base, pre)) = raw.split_once('-') {
            if pre.is_empty() || pre.split('.').any(|part| part.starts_with('-')) {
                return None;
            }
            let lower = (eco == "NuGet").then(|| pre.to_ascii_lowercase());
            let pre = lower.as_deref().unwrap_or(pre);
            (base, Phase::Semver(semver::Prerelease::new(pre).ok()?))
        } else {
            (raw, Phase::Stable)
        };
        let width = if eco == "NuGet" { 4 } else { 3 };
        return Some(Bound(Release::numeric_parts(base, 1..=width)?, phase));
    }
    let text = if eco == "Packagist" {
        text.strip_prefix(['v', 'V']).unwrap_or(text)
    } else {
        text
    };
    let end = text
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(text.len());
    let number = text[..end].strip_suffix('.').unwrap_or(&text[..end]);
    let mut parts = Release::numeric_parts(number, 1..=4)?;
    if eco == "Packagist" {
        // Packagist orders 1.2 before 1.2.0. Reserve zero for absent segments.
        for n in parts.iter_mut().take(number.split('.').count()) {
            *n = n.checked_add(1)?;
        }
    }
    let suffix = &text[number.len()..];
    if suffix.is_empty() || (eco == "Maven" && matches!(suffix, ".Final" | ".RELEASE" | ".GA")) {
        return Some(Bound(parts, Phase::Stable));
    }
    if eco == "RubyGems" {
        let suffix = suffix.strip_prefix('.').unwrap_or(suffix);
        let at = suffix
            .find(|c: char| c == '.' || c.is_ascii_digit())
            .unwrap_or(suffix.len());
        let (label, rest) = suffix.split_at(at);
        let word = label.strip_prefix('-').unwrap_or(label);
        if word.is_empty() || !word.bytes().all(|b| b.is_ascii_alphabetic()) {
            return None;
        }
        let mut serial = [0; 2];
        if !rest.is_empty() {
            let digits = rest.strip_prefix('.').unwrap_or(rest);
            serial.copy_from_slice(&Release::numeric_parts(digits, 1..=2)?[..2]);
        }
        return Some(Bound(parts, Phase::Gem(label.into(), serial)));
    }
    if eco == "Maven"
        && let Some(build) = suffix.strip_prefix(".v")
        && !build.is_empty()
        && build.bytes().all(|b| b.is_ascii_hexdigit() || b == b'_')
    {
        return Some(Bound(parts, Phase::Post(0)));
    }
    let (label, digits) = suffix.split_at(
        suffix
            .find(|c: char| c.is_ascii_digit())
            .unwrap_or(suffix.len()),
    );
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u64 = if digits.is_empty() {
        0
    } else {
        digits.parse().ok()?
    };
    let phase = match eco {
        "Packagist" => {
            let label = label.strip_prefix('-').unwrap_or(label);
            let label = if digits.is_empty() {
                label
            } else {
                label.strip_suffix('.').unwrap_or(label)
            };
            let rank = match label {
                // Scalibr gives unrecognized uppercase labels the same weight as dev.
                "ALPHA" | "BETA" | "dev" => 0,
                "alpha" | "a" => 1,
                "beta" | "b" => 2,
                "rc" | "RC" => 3,
                _ => return None,
            };
            Phase::Pre(
                rank,
                if digits.is_empty() {
                    0
                } else {
                    n.checked_add(1)?
                },
            )
        }
        "PyPI" if label == "-" && !digits.is_empty() => Phase::Post(n),
        "PyPI" => {
            let kind = label.strip_prefix(['.', '-', '_']).unwrap_or(label);
            let kind = kind.strip_suffix(['.', '-']).unwrap_or(kind);
            match kind {
                "dev" => Phase::Pre(0, n),
                "a" | "alpha" => Phase::Pre(1, n),
                "b" | "beta" => Phase::Pre(2, n),
                "rc" | "c" => Phase::Pre(3, n),
                "post" => Phase::Post(n),
                _ => return None,
            }
        }
        "Maven" => {
            let label = label.to_ascii_lowercase();
            let kind = label.strip_prefix(['.', '-']).unwrap_or(&label);
            let numbered = !digits.is_empty();
            if matches!(label.as_str(), "a" | "b" | "-incubating") && !numbered
                || numbered
                    && matches!(
                        label.as_str(),
                        "-java" | ".jre" | ".sr" | ".sec" | "pre" | "-m-"
                    )
                || label == "-ga" && n > 0
            {
                Phase::Post(n)
            } else {
                let rank = match kind.strip_suffix(['-', '.']).unwrap_or(kind) {
                    "alpha" => 1,
                    "beta" => 2,
                    "milestone" => 3,
                    "rc" | "cr" => 4,
                    "snapshot" => 5,
                    _ if numbered => match kind {
                        "a" => 1,
                        "b" => 2,
                        "m" => 3,
                        _ => return None,
                    },
                    _ => return None,
                };
                // A hyphen (including an implicit digit-to-letter transition) trims
                // preceding zero tokens. A dot keeps them, so 9.0.0M1 < 9.0.0.M1.
                let trimmed = number
                    .rsplit_once('.')
                    .is_some_and(|(_, last)| last.bytes().all(|b| b == b'0'));
                let later = trimmed == label.starts_with('.');
                Phase::Pre(rank + if later { 5 } else { 0 }, n)
            }
        }
        _ => return None,
    };
    Some(Bound(parts, phase))
}

fn events<'a>(range: &'a Value, eco: &str) -> Option<Vec<(Bound, &'a str)>> {
    if !matches!(range["type"].as_str()?, "ECOSYSTEM" | "SEMVER") {
        return None;
    }
    let events = range["events"].as_array()?;
    if events.is_empty() || events.len() > 512 {
        return None;
    }
    let mut sorted = Vec::with_capacity(events.len());
    let mut bases = BTreeMap::new();
    let mut qualifiers = BTreeMap::new();
    for event in events {
        let fields = event.as_object()?;
        if fields.len() != 1 {
            return None;
        }
        let (kind, raw) = fields.iter().next()?;
        let text = raw.as_str()?;
        let at = if kind == "introduced" && text == "0" {
            Bound([0; 4], Phase::Beginning)
        } else {
            bound(eco, text)?
        };
        if eco == "Maven" && matches!(at.1, Phase::Pre(..) | Phase::Post(_)) {
            let stem = text.trim_end_matches(|c: char| c.is_ascii_digit());
            let base = text
                .split(|c: char| !c.is_ascii_digit() && c != '.')
                .next()?
                .trim_end_matches('.');
            let family = match at.1 {
                Phase::Pre(r, _) => r,
                _ => 0,
            };
            // Maven's null padding means pre- and post-release qualifiers can
            // reverse order relative to each other even when stable comparisons agree.
            let shape = (base, family == 0);
            if bases
                .insert(at.0, shape)
                .is_some_and(|prior| prior != shape)
                || (family == 0 || text.ends_with(|c: char| c.is_ascii_digit()))
                    && qualifiers
                        .insert((at.0, family), stem)
                        .is_some_and(|prior| prior != stem)
            {
                return None;
            }
        }
        sorted.push((at, kind.as_str()));
    }
    sorted.sort_unstable();
    // Scalibr sorts events by version. Ties can depend on the source order.
    if sorted.windows(2).any(|p| p[0].0 == p[1].0) {
        return None;
    }
    Some(sorted)
}

#[derive(Deserialize)]
struct Record {
    schema_version: String,
    modified: String,
    published: Option<String>,
    #[serde(flatten)]
    other: BTreeMap<String, serde::de::IgnoredAny>,
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
    withdrawn: Option<String>,
    #[serde(default)]
    database_specific: Value,
    #[serde(default)]
    severity: Vec<Value>,
    #[serde(default)]
    upstream: Vec<String>,
    affected: Vec<Value>,
}

fn name(eco: &str, name: &str) -> String {
    if eco == "crates.io" {
        name.to_ascii_lowercase().replace('_', "-")
    } else if eco == "NuGet" {
        name.to_ascii_lowercase()
    } else {
        name.to_owned()
    }
}

// Scalibr accepts registry-qualified advisories for an unqualified Packagist
// query. Fix attribution still requires the exact ecosystem in fixes_for.
fn ecosystem_matches(eco: &str, affected: &str) -> bool {
    eco == affected || (eco == "Packagist" && affected.starts_with("Packagist:"))
}

fn apply(
    record: &Record,
    eco: &str,
    target: &str,
    versions: &[(&Package, Bound)],
    found: &mut Matches,
    purpose: Purpose,
    remaining: &mut usize,
) -> Option<()> {
    let mut matched = vec![false; versions.len()];
    for a in &record.affected {
        let p = &a["package"];
        if !ecosystem_matches(eco, p["ecosystem"].as_str()?)
            || name(eco, p["name"].as_str()?) != target
        {
            continue;
        }
        let listed = list(a, "versions").ok()?;
        let ranges = list(a, "ranges").ok()?;
        if listed.is_empty() && ranges.is_empty() {
            return None;
        }
        if !listed.is_empty() {
            let mut tags = BTreeSet::new();
            for text in listed {
                let text = text.as_str()?;
                tags.insert(text.strip_prefix('v').unwrap_or(text));
            }
            for ((pkg, _), hit) in versions.iter().zip(&mut matched) {
                *hit |= tags.contains(pkg.version.strip_prefix('v').unwrap_or(&pkg.version));
            }
        }
        for range in ranges {
            if range["type"] == "GIT" {
                continue;
            }
            let events = events(range, eco)?;
            for ((_, version), hit) in versions.iter().zip(&mut matched) {
                let mut affected = false;
                for (at, kind) in &events {
                    match *kind {
                        "introduced" => affected |= version >= at,
                        "fixed" => affected &= version < at,
                        "last_affected" => affected &= version <= at,
                        _ => return None,
                    }
                }
                *hit |= affected;
            }
        }
    }
    if !matched.contains(&true) || super::informational(&record.affected) {
        return Some(());
    }
    let severity = if purpose == Purpose::Upgrade {
        Severity::Unknown
    } else {
        if !record.upstream.is_empty() {
            return None;
        }
        score(&record.severity)?.max(Severity::parse(&record.database_specific["severity"]))
    };
    for ((pkg, _), hit) in versions.iter().zip(matched) {
        if !hit {
            continue;
        }
        let mut alert = Alert {
            severity,
            ..Default::default()
        };
        *remaining = remaining.checked_sub(192)?;
        for id in std::iter::once(&record.id).chain(&record.aliases) {
            *remaining = remaining.checked_sub(id.len() + 64)?;
            alert.ids.push(id.clone());
        }
        for a in &record.affected {
            super::fixes_for(a, pkg, &mut alert.fixes).ok()?;
        }
        for fix in &alert.fixes {
            *remaining = remaining.checked_sub(fix.len() + 64)?;
        }
        if purpose == Purpose::Source && matches!(eco, "Go" | "crates.io") {
            crate::reachability::symbols(
                &mut alert.symbols,
                &record.affected,
                eco,
                &pkg.name,
                &record.id,
                &pkg.version,
            );
            for (path, names) in &alert.symbols {
                *remaining = remaining.checked_sub(path.len() + 64)?;
                for name in names {
                    *remaining = remaining.checked_sub(name.len() + 64)?;
                }
            }
        }
        found.get_mut(*pkg)?.push(alert);
    }
    Some(())
}

pub(super) fn lookup(
    root: &std::path::Path,
    keys: &BTreeSet<Package>,
    purpose: Purpose,
    deadline: Instant,
) -> Option<Matches> {
    if keys.len() > 50_000
        || std::env::var_os("OSV_SCANNER_BIN").is_some()
        || !root.is_absolute()
        || !root.symlink_metadata().ok()?.is_dir()
        || !root.join("paikata-v1").symlink_metadata().ok()?.is_file()
    {
        return None;
    }
    let mut found = Matches::new();
    let mut budget = 128usize << 20;
    let mut work = 512usize << 20;
    let mut remaining = 32usize << 20;
    for eco in [
        "npm",
        "crates.io",
        "Go",
        "PyPI",
        "Maven",
        "Packagist",
        "NuGet",
        "RubyGems",
        "Pub",
    ] {
        let mut batches = BTreeMap::<String, Vec<_>>::new();
        for pkg in keys.iter().filter(|k| k.ecosystem == eco && k.valid()) {
            if (eco == "Go" && matches!(pkg.name.as_str(), "go" | "stdlib"))
                || (eco == "PyPI" && pkg.name.contains("--"))
            {
                continue;
            }
            let Some(version) = bound(eco, &pkg.version).filter(|b| {
                matches!(b.1, Phase::Stable | Phase::PubBuild(_))
                    || (matches!(eco, "Go" | "npm") && matches!(b.1, Phase::Semver(_)))
            }) else {
                continue;
            };
            batches
                .entry(name(eco, &pkg.name))
                .or_default()
                .push((pkg, version));
            found.insert(pkg.clone(), Vec::new());
        }
        if batches.is_empty()
            || Instant::now() >= deadline
            || !root.join(eco).symlink_metadata().is_ok_and(|m| m.is_dir())
        {
            found.retain(|p, _| p.ecosystem != eco);
            continue;
        }
        let names = batches
            .keys()
            .map(|s| index::key(s))
            .chain([[0; 8]])
            .collect();
        let mut seen = BTreeSet::new();
        let mut notices = BTreeSet::new();
        let ok = index::records(&root.join(eco), names, |_, data| -> Result<()> {
            ensure!(
                data.len() <= budget && Instant::now() < deadline,
                "OSV read limit"
            );
            budget -= data.len();
            let record: Record = serde_json::from_slice(data)?;
            ensure!(
                semver::Version::parse(&record.schema_version).is_ok_and(|v| v.major == 1)
                    && record.other.keys().all(|k| matches!(
                        k.as_str(),
                        "summary" | "details" | "related" | "credits" | "references"
                    ))
                    && !record.affected.is_empty()
                    && !record.id.is_empty()
                    && !record.id.starts_with("USN-")
                    && record.aliases.iter().all(|id| !id.is_empty())
                    && seen.insert(record.id.clone()),
                "unsupported OSV record"
            );
            for stamp in std::iter::once(&record.modified)
                .chain(&record.published)
                .chain(&record.withdrawn)
            {
                time::OffsetDateTime::parse(stamp, &time::format_description::well_known::Rfc3339)?;
            }
            if record.withdrawn.is_some() {
                return Ok(());
            }
            let mut selected = BTreeSet::new();
            for a in &record.affected {
                ensure!(
                    a.as_object().is_some_and(|o| o.keys().all(|k| matches!(
                        k.as_str(),
                        "package"
                            | "ranges"
                            | "versions"
                            | "database_specific"
                            | "ecosystem_specific"
                            | "severity"
                    ))),
                    "unsupported affected record"
                );
                let p = &a["package"];
                if p.is_null()
                    && !list(a, "ranges")?.is_empty()
                    && list(a, "ranges")?.iter().all(|r| r["type"] == "GIT")
                {
                    continue;
                }
                let Some((kind, package)) = p["ecosystem"].as_str().zip(p["name"].as_str()) else {
                    anyhow::bail!("missing OSV package")
                };
                // The catch-all index includes non-ASCII names. Only İ and K can
                // lowercase to ASCII under Go's simple Unicode mapping.
                if eco == "NuGet"
                    && package
                        .chars()
                        .any(|c| !c.is_ascii() && !matches!(c, 'İ' | 'K'))
                {
                    continue;
                }
                ensure!(
                    package.is_ascii() && !package.is_empty(),
                    "unsupported OSV package"
                );
                if ecosystem_matches(eco, kind) {
                    selected.insert(name(eco, package));
                } else {
                    ensure!(kind.split(':').next() != Some(eco), "ambiguous ecosystem");
                }
            }
            for target in selected {
                let Some(versions) = batches.get(&target) else {
                    continue;
                };
                let cost = data.len().saturating_mul(versions.len());
                ensure!(
                    cost <= work && Instant::now() < deadline,
                    "OSV comparison limit"
                );
                work -= cost;
                if super::informational(&record.affected) {
                    notices.insert(target.clone());
                }
                if apply(
                    &record,
                    eco,
                    &target,
                    versions,
                    &mut found,
                    purpose,
                    &mut remaining,
                )
                .is_none()
                {
                    for (pkg, _) in versions {
                        found.remove(*pkg);
                    }
                    batches.remove(&target);
                }
            }
            Ok(())
        });
        if !matches!(ok, Ok(true)) || Instant::now() >= deadline {
            found.retain(|p, _| p.ecosystem != eco);
        } else {
            // OSV groups before discarding notices. Their aliases can bridge ordinary advisories.
            for target in notices {
                if let Some(versions) = batches.get(&target)
                    && versions.iter().any(|(p, _)| !found[*p].is_empty())
                {
                    for (pkg, _) in versions {
                        found.remove(*pkg);
                    }
                }
            }
        }
    }
    if purpose != Purpose::Upgrade {
        for alerts in found.values_mut() {
            group(alerts);
        }
    }
    (Instant::now() < deadline).then_some(found)
}

#[test]
fn verify_all_versions_and_withhold_ambiguous_intervals() {
    use serde_json::json;
    let packages = ["1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.4.0", "1.5.0"]
        .map(|v| Package::new("npm", "demo", v).unwrap());
    let versions = packages
        .iter()
        .map(|p| (p, bound("npm", &p.version).unwrap()))
        .collect::<Vec<_>>();
    let mut found: Matches = packages.iter().map(|p| (p.clone(), Vec::new())).collect();
    let mut record: Record = serde_json::from_value(json!({
        "schema_version":"1.9.0","modified":"2025-01-01T00:00:00Z","id":"OSV-1","aliases":["CVE-1"],
        "affected":[{"package":{"ecosystem":"npm","name":"demo"},"versions":["v1.3.0"],
            "ranges":[{"type":"SEMVER","events":[{"introduced":"1.4.0"},{"introduced":"0"},{"last_affected":"1.0.0"},{"fixed":"1.5.0"}]}]}]
    })).unwrap();
    let mut budget = 4096;
    apply(
        &record,
        "npm",
        "demo",
        &versions,
        &mut found,
        Purpose::Inventory,
        &mut budget,
    )
    .unwrap();
    for (i, pkg) in packages.iter().enumerate() {
        let row = &found[pkg];
        if matches!(i, 0 | 3 | 4) {
            assert_eq!(row[0].ids, ["OSV-1", "CVE-1"]);
            assert_eq!(row[0].fixes, BTreeSet::from(["1.5.0".into()]));
        } else {
            assert!(row.is_empty());
        }
    }
    record.affected[0]["ranges"][0]["events"] = json!([{"introduced":"1.0.0"},{"fixed":"1.0.0"}]);
    assert!(
        apply(
            &record,
            "npm",
            "demo",
            &versions,
            &mut found,
            Purpose::Upgrade,
            &mut budget
        )
        .is_none()
    );
    for (eco, before, stable) in [
        ("NuGet", "1.0.0.1-preview.2", "1.0.0.1"),
        ("NuGet", "1.0.0-RC.2", "1.0.0-rc.11"),
        ("Pub", "0.3.5", "0.3.5+1"),
        ("Pub", "0.3.5+10", "0.3.5+2"),
        ("RubyGems", "5.0.0.beta1", "5.0.0.beta1.1"),
        ("RubyGems", "3.0.0.beta1", "3.0.0.rc2"),
        ("RubyGems", "7.0.4", "7.0.4.1"),
        ("Maven", "9.0.0-M1", "9.0.0"),
        ("PyPI", "4.1rc1", "4.1"),
        ("Packagist", "v1.2", "1.2.0"),
        ("Packagist", "1.2.0-BETA2", "1.2.0-alpha1"),
        ("Packagist", "1.2.0-beta", "1.2.0-beta.0"),
        ("Packagist", "1.2.0-RC1", "v1.2.0"),
        ("Packagist", "1.2.0", "1.2.0.0"),
        ("Go", "1.0.0-rc.2", "1.0.0+incompatible"),
    ] {
        assert!(bound(eco, before).unwrap() < bound(eco, stable).unwrap());
    }
    assert!(bound("PyPI", "1.0-NA").is_none());
}

#[test]
fn packagist_matches_registry_suffixes_without_inventing_fixes() {
    let record:Record=serde_json::from_value(serde_json::json!({
        "schema_version":"1.9.0","modified":"2025-01-01T00:00:00Z","id":"OSV-1",
        "affected":[{"package":{"ecosystem":"Packagist:https://packages.drupal.org/8","name":"drupal/demo"},
        "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.2.0"}]}]}]
    })).unwrap();
    let pkg = Package::new("composer", "drupal/demo", "v1.1.0").unwrap();
    let versions = [(&pkg, bound("Packagist", &pkg.version).unwrap())];
    let mut found = Matches::from([(pkg.clone(), vec![])]);
    let mut budget = 4096;
    apply(
        &record,
        "Packagist",
        &pkg.name,
        &versions,
        &mut found,
        Purpose::Source,
        &mut budget,
    )
    .unwrap();
    assert_eq!(found[&pkg][0].ids, ["OSV-1"]);
    assert!(found[&pkg][0].fixes.is_empty());
}

#[test]
fn maven_qualifier_order_requires_compatible_bounds() {
    let interval = |a: &str, b: &str| {
        let range = serde_json::json!({"type":"ECOSYSTEM","events":[{"fixed":b},{"introduced":a}]});
        events(&range, "Maven").map(|v| v[0].1 == "introduced")
    };
    assert_eq!(interval("9.0.0M1", "9.0.0.M3"), Some(true));
    assert_eq!(interval("1.00.M1", "1.00M3"), Some(false));
    assert_eq!(interval("3.0.0-alpha1", "3.0.0-beta3"), Some(true));
    assert_eq!(interval("4.0.0-beta", "4.0.0-beta.2"), Some(true));
    assert_eq!(interval("1-a0", "1.SEC0"), None);
    assert_eq!(interval("1.0-GA1", "1.0.a0"), None);
    assert_eq!(interval("1.2-incubating", "1.2.SEC1"), None);
}

#[test]
fn source_symbols_do_not_leak_into_inventory_results() {
    let pkg = Package::new("golang", "example.org/pkg", "v1.0.0").unwrap();
    let versions = [(&pkg, bound("Go", &pkg.version).unwrap())];
    let mut record: Record = serde_json::from_value(serde_json::json!({
        "schema_version":"1.9.0","modified":"2025-01-01T00:00:00Z","id":"GO-1",
        "affected":[{"package":{"ecosystem":"Go","name":"example.org/pkg"},"versions":["1.0.0"],
            "ecosystem_specific":{"imports":[{"path":"example.org/pkg","symbols":["Read"]}]}}]
    }))
    .unwrap();
    let lookup = |record: &Record, purpose| {
        let mut found = Matches::from([(pkg.clone(), Vec::new())]);
        let mut budget = 4096;
        apply(
            record,
            "Go",
            &pkg.name,
            &versions,
            &mut found,
            purpose,
            &mut budget,
        )?;
        found.remove(&pkg)?.pop()
    };
    let source = lookup(&record, Purpose::Source).unwrap();
    assert!(source.symbols["example.org/pkg"].contains("Read"));
    assert!(
        lookup(&record, Purpose::Inventory)
            .unwrap()
            .symbols
            .is_empty()
    );
    record
        .severity
        .push(serde_json::json!({"type":"CVSS_V4","score":"CVSS:4.0/AC:L/AV:N"}));
    assert!(lookup(&record, Purpose::Inventory).is_none());
}
