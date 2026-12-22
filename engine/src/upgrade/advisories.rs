mod bolt;
pub(crate) mod exact;
use super::{Checked, Release};
use serde::Deserialize;
use serde_json::value::RawValue;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    time::Instant,
};

pub(crate) type Records = BTreeMap<String, Box<RawValue>>;
pub(crate) type Snapshot = BTreeMap<String, Records>;

pub(crate) fn size(records: &Records) -> usize {
    records
        .iter()
        .map(|(id, value)| id.len() + value.get().len() + 32)
        .sum()
}

pub(crate) fn key(release: &Release) -> Option<String> {
    let name = &release.name;
    if name.len() > 512
        || release.version.iter().any(|&v| v > i32::MAX as u64)
        || name.split('/').any(|s| matches!(s, "" | "." | ".."))
    {
        return None;
    }
    let lower = name.to_ascii_lowercase();
    let plain = |s: &str| !s.is_empty() && !s.contains(['/', ':', '@']);
    match release.eco {
        "npm"
            if !lower.starts_with("@seal-security/")
                && (plain(name)
                    || name
                        .strip_prefix('@')?
                        .split_once('/')
                        .is_some_and(|(scope, package)| plain(scope) && plain(package))) =>
        {
            Some(format!("npm::{lower}"))
        }
        "composer"
            if *name == lower
                && name
                    .split_once('/')
                    .is_some_and(|(vendor, package)| plain(vendor) && plain(package)) =>
        {
            Some(format!("composer::{name}"))
        }
        "cargo"
            if name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)) =>
        {
            Some(format!("cargo::{lower}"))
        }
        "golang" if !name.starts_with("sealsecurity.io/") && !name.contains([':', '@']) => {
            Some(format!("go::{name}"))
        }
        "nuget" if plain(name) => Some(format!("nuget::{lower}")),
        "pub" if plain(name) => Some(format!("pub::{lower}")),
        "hex" if plain(name) => Some(format!("erlang::{lower}")),
        // Trivy strips these from Swift names before the lookup.
        "swift" if !name.contains([':', '@']) && !name.ends_with(".git") => {
            Some(format!("swift::{name}"))
        }
        // Trivy reads `seal-` gems from Seal Security's bucket.
        "gem" if plain(name) && !lower.starts_with("seal-") => Some(format!("rubygems::{lower}")),
        "pypi" if plain(name) => {
            let normalized = lower.replace('_', "-");
            (!normalized.starts_with("seal-")).then(|| format!("pip::{normalized}"))
        }
        "maven"
            if !lower.starts_with("seal.sp")
                && name
                    .split_once(':')
                    .is_some_and(|(group, artifact)| plain(group) && plain(artifact)) =>
        {
            Some(format!("maven::{lower}"))
        }
        _ => None,
    }
}

pub(crate) fn custom_settings() -> bool {
    std::env::vars_os()
        .any(|(k, _)| k.as_encoded_bytes().starts_with(b"TRIVY_") && k != "TRIVY_CACHE_DIR")
}

#[derive(Clone, Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub(crate) struct Detail {
    pub source: String,
    pub title: String,
    pub severity: String,
    pub vendor_severity: Option<BTreeMap<String, usize>>,
}

impl Detail {
    pub(crate) fn size(&self) -> usize {
        self.title.len()
            + self.source.len()
            + 128
            + self
                .vendor_severity
                .as_ref()
                .map_or(0, |v| v.keys().map(|k| k.len() + 64).sum())
    }
}

#[derive(Default)]
pub(crate) struct Lookup {
    pub rows: Snapshot,
    pub details: BTreeMap<String, BTreeMap<String, Detail>>,
}

fn cache() -> Option<PathBuf> {
    let env = |name| {
        std::env::var_os(name)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
    };
    if let Some(dir) = env("TRIVY_CACHE_DIR") {
        return Some(dir);
    }
    let base = if cfg!(target_os = "macos") {
        env("HOME")?.join("Library/Caches")
    } else {
        env("XDG_CACHE_HOME").or_else(|| Some(env("HOME")?.join(".cache")))?
    };
    Some(base.join("trivy"))
}

fn open(deadline: Instant) -> Option<bolt::Database> {
    let dir = cache()?.join("db");
    if !dir.is_absolute() || !dir.symlink_metadata().ok()?.is_dir() {
        return None;
    }
    let meta: serde_json::Value =
        serde_json::from_slice(&crate::evidence(&dir.join("metadata.json"), 4096).ok()?).ok()?;
    if meta["Version"] != 2 {
        return None;
    }
    for field in ["UpdatedAt", "NextUpdate", "DownloadedAt"] {
        time::OffsetDateTime::parse(
            meta[field].as_str()?,
            &time::format_description::well_known::Rfc3339,
        )
        .ok()?;
    }
    let file = crate::regular_file(&dir.join("trivy.db")).ok()?;
    bolt::Database::open(file, deadline)
}

/// Advisories of one OS bucket, such as `debian 12`, as `db.GetAdvisories` reads them.
pub(crate) struct OsAdvisories {
    /// `DataSource.ID` for the bucket, empty when the bucket has none.
    pub source: String,
    /// Source package name to vulnerability ID and raw advisory.
    pub rows: BTreeMap<String, Records>,
    /// Vulnerability details. A missing ID has no record, as `GetVulnerability` fails.
    pub details: BTreeMap<String, Detail>,
}

pub(crate) fn os_advisories(
    bucket: &str,
    names: &BTreeSet<String>,
    deadline: Instant,
) -> Option<OsAdvisories> {
    if custom_settings() || names.len() > 50_000 {
        return None;
    }
    let mut db = open(deadline)?;
    let mut root = BTreeMap::new();
    db.visit(&db.root(), true, None, |key, value| {
        if key.len() > 512 || value.len() != 16 || root.len() >= 4096 {
            return None;
        }
        root.insert(key.to_owned(), value.to_vec());
        Some(())
    })?;
    let mut source = String::new();
    db.visit(
        root.get("data-source")?,
        false,
        Some(&[bucket]),
        |_, value| {
            let item: serde_json::Value = serde_json::from_slice(value).ok()?;
            source = item["BaseID"]
                .as_str()
                .filter(|s| !s.is_empty())
                .or_else(|| item["ID"].as_str())?
                .to_owned();
            Some(())
        },
    )?;
    let mut out = OsAdvisories {
        source,
        rows: BTreeMap::new(),
        details: BTreeMap::new(),
    };
    let Some(header) = root.get(bucket) else {
        return Some(out);
    };
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut selected = Vec::new();
    db.visit(header, true, Some(&names), |name, value| {
        if selected.len() >= names.len() || value.len() > 1040 {
            return None;
        }
        selected.push((name.to_owned(), value.to_vec()));
        Some(())
    })?;
    let mut remaining = 64usize << 20;
    let mut ids = BTreeSet::new();
    for (name, child) in selected {
        let records = out.rows.entry(name).or_default();
        db.visit(&child, false, None, |id, value| {
            remaining = remaining.checked_sub(id.len() + value.len() + 32)?;
            if id.is_empty() || id.len() > 512 || !value.starts_with(b"{") {
                return None;
            }
            records.insert(id.to_owned(), serde_json::from_slice(value).ok()?);
            ids.insert(id.to_owned());
            Some(())
        })?;
    }
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    db.visit(
        root.get("vulnerability")?,
        false,
        Some(&ids),
        |id, value| {
            if let Ok(detail) = serde_json::from_slice::<Detail>(value) {
                remaining = remaining.checked_sub(detail.size() + id.len())?;
                out.details.insert(id.to_owned(), detail);
            }
            Some(())
        },
    )?;
    Some(out)
}

pub(crate) fn empty(deadline: Instant) -> Option<Lookup> {
    lookup(&mut open(deadline)?, &BTreeSet::new(), true)
}

pub(crate) fn load<'a>(
    requested: impl IntoIterator<Item = &'a Release>,
    deadline: Instant,
    details: bool,
) -> Option<Lookup> {
    let keys: BTreeSet<_> = requested.into_iter().filter_map(key).collect();
    if custom_settings() || keys.is_empty() || keys.len() > 50_000 {
        return None;
    }
    let mut db = open(deadline)?;
    lookup(&mut db, &keys, details)
}

const PREFIXES: [&str; 11] = [
    "go::",
    "npm::",
    "pip::",
    "maven::",
    "cargo::",
    "composer::",
    "nuget::",
    "rubygems::",
    "pub::",
    "erlang::",
    "swift::",
];

fn lookup(db: &mut bolt::Database, keys: &BTreeSet<String>, details: bool) -> Option<Lookup> {
    // A key that no bucket is read for would look like a package without advisories.
    if keys
        .iter()
        .any(|key| !PREFIXES.iter().any(|prefix| key.starts_with(prefix)))
    {
        return None;
    }
    let mut root = BTreeMap::new();
    db.visit(&db.root(), true, None, |key, value| {
        if key.len() > 512 || value.len() != 16 || root.len() >= 4096 {
            return None;
        }
        root.insert(key.to_owned(), value.to_vec());
        Some(())
    })?;
    let mut sources = BTreeMap::new();
    if details {
        db.visit(root.get("data-source")?, false, None, |key, value| {
            let item: serde_json::Value = serde_json::from_slice(value).ok()?;
            let source = item["BaseID"]
                .as_str()
                .filter(|s| !s.is_empty())
                .or_else(|| item["ID"].as_str())?;
            if key.len() > 512 || sources.len() >= 4096 || source.len() > 128 {
                return None;
            }
            sources.insert(key.to_owned(), source.to_owned());
            Some(())
        })?;
    }
    let mut out = Lookup::default();
    let mut remaining = 16usize << 20;
    let mut ids = BTreeSet::new();
    for prefix in PREFIXES {
        let names: Vec<_> = keys.iter().filter_map(|k| k.strip_prefix(prefix)).collect();
        if names.is_empty() {
            continue;
        }
        let mut found = false;
        for (bucket, header) in root.iter().filter(|(k, _)| k.starts_with(prefix)) {
            found = true;
            let mut selected = Vec::new();
            db.visit(header, true, Some(&names), |name, value| {
                if selected.len() >= names.len() || value.len() > 1040 {
                    return None;
                }
                selected.push((format!("{prefix}{name}"), value.to_vec()));
                Some(())
            })?;
            for (key, child) in selected {
                let records = out.rows.entry(key.clone()).or_default();
                let info = out.details.entry(key).or_default();
                db.visit(&child, false, None, |id, value| {
                    remaining = remaining.checked_sub(id.len() + value.len() + 32)?;
                    if id.len() > 512 || !value.starts_with(b"{") {
                        return None;
                    }
                    let raw: Box<RawValue> = serde_json::from_slice(value).ok()?;
                    // Trivy resolves duplicate advisory IDs in byte-sorted bucket order, last source wins.
                    records.insert(id.to_owned(), raw);
                    if details {
                        let source = sources.get(bucket)?;
                        if source.is_empty() {
                            return None;
                        }
                        ids.insert(id.to_owned());
                        info.insert(
                            id.to_owned(),
                            Detail {
                                source: source.clone(),
                                ..Detail::default()
                            },
                        );
                    }
                    Some(())
                })?;
            }
        }
        if !found {
            return None;
        }
    }
    if details {
        let mut metadata = BTreeMap::new();
        let mut budget = 64usize << 20;
        let ids: Vec<_> = ids.iter().map(String::as_str).collect();
        db.visit(
            root.get("vulnerability")?,
            false,
            Some(&ids),
            |id, value| {
                budget = budget.checked_sub(value.len())?;
                metadata.insert(id.to_owned(), serde_json::from_slice::<Detail>(value).ok()?);
                Some(())
            },
        )?;
        for entries in out.details.values_mut() {
            for (id, detail) in entries {
                let vuln = metadata.get(id)?;
                remaining = remaining.checked_sub(vuln.size() + id.len() + detail.source.len())?;
                *detail = Detail {
                    source: std::mem::take(&mut detail.source),
                    ..vuln.clone()
                };
            }
        }
    }
    for key in keys {
        out.rows.entry(key.clone()).or_default();
        if details {
            out.details.entry(key.clone()).or_default();
        }
    }
    Some(out)
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(crate) struct Advisory {
    #[serde(default)]
    vulnerable_versions: Vec<String>,
    #[serde(default)]
    patched_versions: Vec<String>,
    #[serde(default)]
    unaffected_versions: Vec<String>,
    #[serde(rename = "VendorIDs", default)]
    pub(crate) vendor_ids: Option<Vec<serde_json::Value>>,
    #[serde(rename = "OSes")]
    oses: Option<Vec<String>>,
    arches: Option<Vec<String>>,
}

fn compare(release: &Release, raw: &str) -> Option<std::cmp::Ordering> {
    use std::{
        cmp::Ordering::{Equal, Greater, Less},
        sync::LazyLock,
    };
    static GEM_PRE: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"^[.-][a-zA-Z][a-zA-Z0-9]*(?:\.[a-zA-Z0-9]+)*$").unwrap()
    });
    static PYTHON: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(
            r"^(?:[.-]?(?:a|b|c|rc)(?:[.-]?[0-9]{1,9})?(?:\.dev[0-9]{1,9})?|\.dev[0-9]{1,9})$",
        )
        .unwrap()
    });
    static MAVEN_PRE: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(
            r"(?i)^[.-]?(?:[abm][0-9]+|(?:milestone|rc|cr|alpha|beta|snapshot)(?:[.-]?[0-9]+)?)$",
        )
        .unwrap()
    });
    // A letter abbreviation is a Maven prerelease only immediately before digits.
    // For example, 1-m1 sorts below 1 but 1-m-1 sorts above it.
    static MAVEN_AFTER: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"(?i)^(?:\.v[a-f0-9_]+|[.-](?:sr|sec|jre|java|sp)[0-9]+|-ga[1-9][0-9]*|-incubating|[ab]|pre[0-9]+|-m-[0-9]+)$").unwrap()
    });
    let (version, tie) = match release.eco {
        "npm" | "golang" | "cargo" | "composer" | "nuget" | "pub" => {
            let raw = raw.strip_prefix('v').unwrap_or(raw);
            let raw = if release.eco == "pub"
                && let Some((version, build)) = raw.split_once('+')
            {
                if build.is_empty() || semver::BuildMetadata::new(build).is_err() {
                    return None;
                }
                version
            } else {
                raw
            };
            let (number, pre) = raw
                .split_once('-')
                .map_or((raw, None), |(n, p)| (n, Some(p)));
            // npm compares the specified prefix; Trivy's generic comparator pads with zeros.
            if release.eco == "npm" && pre.is_none() {
                let prefix = number.strip_suffix(".x").unwrap_or(number);
                let width = prefix.split('.').count();
                if width < 3 {
                    let parts = Release::numeric_parts(prefix, 1..=2)?;
                    return Some(release.version[..width].cmp(&parts[..width]));
                }
            }
            let width = if release.eco == "nuget" { 4 } else { 3 };
            let parts = Release::numeric_parts(number, 1..=width)?;
            let tie = match pre {
                None => Equal,
                Some(p)
                    if number.matches('.').count() == 2
                        && semver::Prerelease::new(p).is_ok()
                        && !p.is_empty() =>
                {
                    Greater
                }
                _ => return None,
            };
            if release.eco == "golang"
                && let Some((_, installed)) = release.text.split_once('-')
                && parts == release.version
            {
                return match pre {
                    None => Some(Less),
                    Some(s) if s == installed => Some(Equal),
                    _ => None,
                };
            }
            (parts, tie)
        }
        "pypi" | "maven" | "gem" => {
            let at = raw
                .find(|c: char| !c.is_ascii_digit() && c != '.')
                .unwrap_or(raw.len());
            let number = raw[..at].strip_suffix('.').unwrap_or(&raw[..at]);
            let tie = match (release.eco, &raw[number.len()..]) {
                (_, "") | ("maven", ".Final" | ".RELEASE" | ".GA") => Equal,
                ("gem", s) if GEM_PRE.is_match(s) => Greater,
                ("pypi", s) if PYTHON.is_match(s) => Greater,
                ("pypi", s)
                    if s.strip_prefix(".post")
                        .or_else(|| s.strip_prefix('-'))
                        .is_some_and(|n| n.parse::<u32>().is_ok() && !n.starts_with('+')) =>
                {
                    Less
                }
                ("maven", s) if MAVEN_PRE.is_match(s) => Greater,
                ("maven", s) if MAVEN_AFTER.is_match(s) => Less,
                _ => return None,
            };
            (Release::numeric_parts(number, 1..=4)?, tie)
        }
        _ => return None,
    };
    if version.iter().any(|&v| v > i32::MAX as u64) {
        return None;
    }
    Some(release.version.cmp(&version).then(tie))
}

fn matches(release: &Release, range: &str) -> Option<bool> {
    let npm;
    let range = if release.eco == "npm"
        && range.starts_with('>')
        && !range.contains(',')
        && range.contains(" <")
    {
        npm = range.replace(" <", ",<");
        &npm
    } else {
        range
    };
    let mut matched = true;
    for term in range.split(',') {
        if !term.is_ascii() || term.len() > 256 {
            return None;
        }
        let term = term.trim();
        let op = [">=", "<=", "==", "!=", "=", ">", "<"]
            .into_iter()
            .find(|op| term.starts_with(op))
            .unwrap_or("");
        let raw = term[op.len()..].trim_start();
        if release.eco == "npm"
            && let Some(bound) = raw.strip_prefix(['^', '~'])
            && op.is_empty()
        {
            let v = semver::Version::parse(bound).ok()?;
            if !v.build.is_empty() {
                return None;
            }
            let [major, minor, patch, _] = release.version;
            matched &= major == v.major
                && (minor, patch) >= (v.minor, v.patch)
                && if raw.starts_with('~') {
                    minor == v.minor
                } else {
                    major != 0 || (minor == v.minor && (minor != 0 || patch == v.patch))
                };
            continue;
        }
        if release.eco == "gem"
            && op.is_empty()
            && let Some(bound) = raw.strip_prefix("~>")
        {
            let bound = bound.trim_start();
            compare(release, bound)?;
            // For a stable installation, ~> 3.1.0.rc6 has the same bounds as ~> 3.1.0.
            let number = bound
                .split(|c: char| !c.is_ascii_digit() && c != '.')
                .next()?
                .trim_end_matches('.');
            matched &= super::gem::accepts(&format!("~> {number}"), &release.version)?;
            continue;
        }
        let order = compare(release, raw)?;
        matched &= match op {
            "" | "=" | "==" => order.is_eq(),
            "!=" if release.eco != "npm" => order.is_ne(),
            "<" => order.is_lt(),
            ">" => order.is_gt(),
            "<=" => order.is_le(),
            ">=" => order.is_ge(),
            _ => return None,
        };
    }
    Some(matched)
}

impl Advisory {
    pub(crate) fn fixed_version(&self) -> Option<String> {
        let mut versions: Vec<&str> = if self.patched_versions.is_empty() {
            self.vulnerable_versions
                .iter()
                .flat_map(|v| v.split(','))
                .filter_map(|s| s.trim().strip_prefix('<'))
                .filter(|s| !s.starts_with('='))
                .map(str::trim)
                .collect()
        } else {
            self.patched_versions.iter().map(String::as_str).collect()
        };
        let mut seen = BTreeSet::new();
        versions.retain(|v| seen.insert(*v));
        let fixed = versions.join(", ");
        (!fixed.is_empty()).then_some(fixed)
    }

    pub(crate) fn affects(&self, release: &Release) -> Option<bool> {
        // Trivy's Go module detector checks the full advisory, not the scanner host's OS or architecture.
        if (release.eco != "golang" && (self.oses.is_some() || self.arches.is_some()))
            || release.suffix == "-SNAPSHOT"
        {
            return None;
        }
        let exact = exact::handled(release.eco, &release.text);
        if release.eco == "npm" && release.text.contains('-') && !exact {
            return None;
        }
        let vulnerable = &self.vulnerable_versions;
        let patched = &self.patched_versions;
        if vulnerable.iter().chain(patched).any(String::is_empty) {
            return Some(true);
        }
        if vulnerable.is_empty() && patched.is_empty() && self.unaffected_versions.is_empty() {
            return None;
        }
        if exact {
            return exact::affects(release.eco, &release.text, self);
        }
        let mut affected = vulnerable.is_empty();
        for range in vulnerable {
            affected |= matches(release, range)?;
        }
        for range in patched.iter().chain(&self.unaffected_versions) {
            affected &= !matches(release, range)?;
        }
        Some(affected)
    }
}

fn check(release: &Release, records: &Records) -> Option<Checked> {
    let mut result = Checked::default();
    for (id, raw) in records {
        let advisory: Advisory = serde_json::from_str(raw.get()).ok()?;
        if id.is_empty() {
            return None;
        }
        if !advisory.affects(release)? {
            continue;
        }
        result.ids.insert(id.clone());
        if let Some(fixes) = advisory.fixed_version() {
            result.fixes.extend(release.candidates(&fixes));
        }
    }
    Some(result)
}

pub(super) fn verify(rows: &Snapshot, requested: &BTreeSet<Release>) -> BTreeMap<Release, Checked> {
    // A single package's advisory list can be reused by thousands of candidates.
    let mut remaining = 32usize << 20;
    requested
        .iter()
        .filter_map(|release| {
            let raw = rows.get(&key(release)?)?;
            remaining = remaining.checked_sub(size(raw))?;
            Some((release.clone(), check(release, raw)?))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds_use_the_ecosystem_and_ambiguous_ranges_go_to_trivy() {
        for (eco, version, range, expected) in [
            ("golang", "v1.2.3", ">1.2.3-rc.1, <=1.2.3", Some(true)),
            ("npm", "1.2.3", "<1.2.3-beta.1", Some(false)),
            ("npm", "1.2.3", "<1.3", Some(true)),
            ("npm", "1.2.3", "1.2.x", Some(true)),
            ("npm", "1.2.3", ">1.2", Some(false)),
            ("npm", "0.3.0", "^0.2.1", Some(false)),
            ("npm", "1.2.3", "^1.2.3-beta.1", Some(true)),
            ("npm", "2026.5.1", "<2026.05.1", Some(false)),
            ("golang", "v1.2.3", ">1.2", Some(true)),
            ("cargo", "1.2.3", ">1.2, <1.3.0-rc.1", Some(true)),
            ("nuget", "4.4.0", ">4.4, <4.5", Some(false)),
            ("nuget", "4.4.0", "<4.4.0.1", Some(true)),
            ("pub", "0.3.5", "<0.3.5+1", Some(false)),
            ("gem", "7.0.4.1", "~> 7.0.4, >= 7.0.4.1", Some(true)),
            ("gem", "7.1.0", "~> 7.0.4", Some(false)),
            ("gem", "3.2.0", "~> 3.1.0.rc6", Some(false)),
            ("gem", "3.0", ">= 3.0.0.beta1", Some(true)),
            ("composer", "v4.4.0", ">4.4, <4.5", Some(false)),
            ("composer", "4.4.0", ">=4.4, <4.4.1", Some(true)),
            ("golang", "v17.6.0", ">17.06.0-ce", Some(true)),
            ("pypi", "2.6.11", "<2.6.11-1", Some(true)),
            ("pypi", "2.6.11", "<2.6.11-1.1", None),
            ("pypi", "1.2", ">1.2rc1, <1.2.post1", Some(true)),
            ("pypi", "1.2.0.1", "<=1.2", Some(false)),
            ("pypi", "1.2", "<2.0.0alpha0", None),
            ("pypi", "4.38", "<=5.0.0-beta.2", None),
            ("pypi", "3.13", "<3.13.0RC1", None),
            ("pypi", "1.2", ">1.2-rc", Some(true)),
            ("npm", "1.6.8", "~1.6.5", Some(true)),
            ("npm", "1.7.0", "~1.6.5", Some(false)),
            (
                "maven",
                "2.5.0.Final",
                ">2.5.0-M1, <=2.5.RELEASE",
                Some(true),
            ),
            ("maven", "2.5", ">=2.5-m-1", Some(false)),
            ("maven", "2.5", "<2.5.0.v20260419", Some(true)),
            ("maven", "2.5.1", "<2.5.0.SR023", Some(false)),
            ("maven", "2.5", "<2.5-ga1", Some(true)),
            ("maven", "2.5", "<2.5-ga0", None),
            ("maven", "2.5", "[2.0,3.0)", None),
        ] {
            let release = Release::new(eco, "fixture", version).unwrap();
            assert_eq!(matches(&release, range), expected, "{eco} {range}");
        }
    }

    #[test]
    fn installed_prereleases_are_not_stable_upgrades() {
        let version = "1.2.3-0.20240101010101-012345abcdef";
        let build = Release::installed("pub", "archive", "3.3.7+1").unwrap();
        assert_eq!(matches(&build, "<3.3.8"), Some(true));
        assert!(Release::new("pub", "archive", "3.3.7+1").is_none());
        let go = Release::installed("golang", "example.org/lib", version).unwrap();
        assert!(Release::new("golang", "example.org/lib", version).is_none());
        let adv: Advisory = serde_json::from_str(
            r#"{"VulnerableVersions":["<1.2.3"],"OSes":["windows"],"Arches":["arm64"]}"#,
        )
        .unwrap();
        assert_eq!(adv.affects(&go), Some(true));
        assert_eq!(matches(&go, ">=1.2.3-rc.1"), None);
        assert_eq!(matches(&go, version), Some(true));
        let npm = Release::installed("npm", "demo", "1.2.3-rc.1").unwrap();
        let adv: Advisory = serde_json::from_str(r#"{"VulnerableVersions":["<1.2.3"]}"#).unwrap();
        assert_eq!(adv.affects(&npm), Some(true));
        // Seal Security's npm builds use another bucket.
        let sealed = Release::installed("npm", "demo", "1.2.3-sp1").unwrap();
        assert_eq!(adv.affects(&sealed), None);
        let gem = Release::installed("gem", "rails", "5.2.0.beta2").unwrap();
        assert_eq!(adv.affects(&gem), Some(false));
        let adv: Advisory = serde_json::from_str(r#"{"VulnerableVersions":["< 5.2.0"]}"#).unwrap();
        assert_eq!(adv.affects(&gem), Some(true));
        assert!(key(&Release::installed("gem", "seal-rack", "2.0.5").unwrap()).is_none());
        let snapshot = Release::installed("maven", "org.example:app", "1.2.3-SNAPSHOT").unwrap();
        assert_eq!(snapshot.number(), "1.2.3-SNAPSHOT");
        assert!(Release::new("maven", "org.example:app", "1.2.3-SNAPSHOT").is_none());
        assert_eq!(adv.affects(&snapshot), None);
    }

    #[test]
    fn incomplete_package_evidence_is_not_a_clean_result() {
        let db = serde_json::from_str(
            r#"{
            "go::example.org/Lib":{"g":{"PatchedVersions":[">=1.2.4"]}},
            "pip::my-pkg":{"p":{"VulnerableVersions":["<2.0"],"UnaffectedVersions":["1.2.3"]}},
            "npm::unknown":{"n":{"VulnerableVersions":["<2.0.0", "bad"]}},
            "npm::future":{"x":{"VulnerableVersions":["<2.0.0"], "NewField":true}},
            "pip::seal-lib":{}, "npm::known":{}
        }"#,
        )
        .unwrap();
        let r = |eco, name| Release::new(eco, name, "1.2.3").unwrap();
        let go = r("golang", "example.org/Lib");
        let python = r("pypi", "My_Pkg");
        let clean = r("npm", "known");
        let requested = BTreeSet::from([
            go.clone(),
            python.clone(),
            clean.clone(),
            r("npm", "unknown"),
            r("npm", "future"),
            r("npm", "absent"),
            r("pypi", "seal-lib"),
            r("gem", "known"),
        ]);
        let checked = verify(&db, &requested);
        assert_eq!(checked.len(), 3);
        assert_eq!(checked[&python], Checked::default());
        assert_eq!(checked[&clean], Checked::default());
        assert_eq!(checked[&go].ids, BTreeSet::from(["g".to_owned()]));
        assert_eq!(
            checked[&go].fixes,
            BTreeSet::from([Release::new("golang", &go.name, "1.2.4").unwrap()])
        );
    }
}
