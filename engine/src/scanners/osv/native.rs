use super::{Alert, Matches, Package, Purpose, Severity, index, list, version::Version};
use anyhow::{Result, ensure};
use serde::Deserialize;
use serde_json::Value;
use std::{
    borrow::Cow,
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    time::Instant,
};

/// The highest base score. One unreadable score leaves the whole list unknown.
fn score(scores: &[Value]) -> Severity {
    let rate = |s: &Value| {
        let raw = s["score"].as_str().filter(|raw| raw.len() <= 512)?;
        match (s["type"].as_str()?, raw.split('/').next()?) {
            ("CVSS_V2", _) | ("CVSS_V3", "CVSS:3.0" | "CVSS:3.1") => (),
            ("CVSS_V4", _) => {
                const ORDER: &str = "AV AC AT PR UI VC VI VA SC SI SA E CR IR AR MAV MAC MAT MPR MUI MVC MVI MVA MSC MSI MSA S AU R V RE U";
                let mut order = ORDER.split_ascii_whitespace();
                for metric in raw.split('/').skip(1) {
                    let (key, _) = metric.split_once(':')?;
                    if !order.any(|k| k == key) {
                        return None;
                    }
                }
            }
            _ => return Some(Severity::Unknown),
        }
        let vector = raw.parse::<polycvss::Vector>().ok()?;
        Some(super::severity(Some(vector.base_score().into())))
    };
    let rated: Option<Vec<_>> = scores.iter().map(rate).collect();
    rated.into_iter().flatten().max().unwrap_or_default()
}

fn leader(parents: &mut [usize], mut i: usize) -> usize {
    while parents[i] != i {
        parents[i] = parents[parents[i]];
        i = parents[i];
    }
    i
}

/// One advisory matching a package. A notice isn't reported, but its aliases can join others.
struct Row {
    alert: Alert,
    notice: bool,
    upstream: usize,
}

fn group(mut rows: Vec<Row>) -> Vec<Alert> {
    fn rank(id: &str) -> (u8, &str) {
        let priority = match id.split('-').next() {
            Some("DSA" | "USN") => 0,
            Some("CVE") => 1,
            Some("GHSA") => 3,
            _ => 2,
        };
        (priority, id)
    }
    rows.sort_by(|a, b| {
        (b.upstream.cmp(&a.upstream))
            .then_with(|| rank(&a.alert.ids[0]).cmp(&rank(&b.alert.ids[0])))
    });
    let mut parents: Vec<_> = (0..rows.len()).collect();
    let mut refs = BTreeMap::new();
    for (i, row) in rows.iter().enumerate() {
        for id in &row.alert.ids {
            if let Some(other) = refs.insert(id, i) {
                let a = leader(&mut parents, i);
                let b = leader(&mut parents, other);
                parents[a.max(b)] = a.min(b);
            }
        }
    }
    let mut groups = BTreeMap::<_, (Alert, BTreeSet<String>)>::new();
    for (i, row) in rows.into_iter().enumerate() {
        let (alert, aliases) = groups.entry(leader(&mut parents, i)).or_default();
        alert.severity = alert.severity.max(row.alert.severity);
        if !row.notice {
            alert.ids.push(row.alert.ids[0].clone());
        }
        aliases.extend(row.alert.ids);
        alert.fixes.extend(row.alert.fixes);
        for (path, names) in row.alert.symbols {
            alert.symbols.entry(path).or_default().extend(names);
        }
    }
    let mut out = Vec::new();
    for (mut alert, mut aliases) in groups.into_values() {
        if alert.ids.is_empty() {
            continue;
        }
        super::sort_ids(&mut alert.ids);
        aliases.retain(|id| !id.is_empty() && !alert.ids.contains(id));
        alert.ids.extend(aliases);
        out.push(alert);
    }
    out
}

/// A package version to match, as OSV names it.
struct Query<'a> {
    pkg: &'a Package,
    name: String,
    text: Cow<'a, str>,
}

impl<'a> Query<'a> {
    fn new(pkg: &'a Package) -> Self {
        let (eco, _) = base(&pkg.ecosystem);
        let mut query = Self {
            pkg,
            name: name(eco, &pkg.name),
            text: Cow::Borrowed(&pkg.version),
        };
        if eco == "PyPI" {
            while query.name.contains("--") {
                query.name = query.name.replace("--", "-");
            }
        }
        if eco == "Go" && matches!(pkg.name.as_str(), "go" | "stdlib") {
            query.name = "stdlib".into();
            // `1.21` in go.mod means any patch release.
            if pkg.version.split('.').count() == 2 {
                query.text = format!("{}.99", pkg.version).into();
            }
        }
        query
    }
}

struct Candidate<'a> {
    pkg: &'a Package,
    text: &'a str,
    version: Option<Version<'a>>,
}

struct Event<'a> {
    kind: &'a str,
    text: &'a str,
    version: Version<'a>,
}

/// Scalibr sorts events by version, and its short sorts are insertion sorts. Copying that matters
/// where events tie, or where Maven versions have no consistent order.
fn events<'a>(range: &'a Value, eco: &str) -> Option<Vec<Event<'a>>> {
    let mut sorted: Vec<Event> = Vec::new();
    let start = |e: &Event| e.kind == "introduced" && e.text == "0";
    let order = |a: &Event, b: &Event| {
        if start(a) {
            Ordering::Less
        } else if start(b) {
            Ordering::Greater
        } else {
            a.version.compare(&b.version)
        }
    };
    let events = range["events"].as_array()?;
    if events.len() > 512 {
        return None;
    }
    for event in events {
        let fields = event.as_object().filter(|f| f.len() == 1)?;
        let (kind, text) = fields.iter().next()?;
        let text = text.as_str()?;
        if !matches!(
            kind.as_str(),
            "introduced" | "fixed" | "last_affected" | "limit"
        ) {
            return None;
        }
        sorted.push(Event {
            kind,
            text,
            version: Version::parse(eco, text)?,
        });
        for i in (1..sorted.len()).rev() {
            if order(&sorted[i], &sorted[i - 1]).is_ge() {
                break;
            }
            sorted.swap(i, i - 1);
        }
    }
    Some(sorted)
}

/// Which candidates are affected. `None` when their versions or the advisory's can't be ordered.
fn affected(entries: &[Value], target: &str, candidates: &[Candidate]) -> Option<Vec<bool>> {
    let mut matched = vec![false; candidates.len()];
    for entry in entries {
        let package = &entry["package"];
        let (Some(kind), Some(package)) = (package["ecosystem"].as_str(), package["name"].as_str())
        else {
            continue;
        };
        let (eco, suffix) = base(kind);
        if name(kind, package) != target {
            continue;
        }
        let same: Vec<_> = candidates
            .iter()
            .enumerate()
            .filter(|(_, c)| {
                let (other, part) = base(&c.pkg.ecosystem);
                eco == other && (suffix.is_empty() || part.is_empty() || suffix == part)
            })
            .collect();
        if same.is_empty() {
            continue;
        }
        let tags: BTreeSet<_> = list(entry, "versions")
            .ok()?
            .iter()
            .filter_map(Value::as_str)
            .map(|v| v.strip_prefix('v').unwrap_or(v))
            .collect();
        for (i, c) in &same {
            matched[*i] |= tags.contains(c.text.strip_prefix('v').unwrap_or(c.text));
        }
        for range in list(entry, "ranges").ok()? {
            if !matches!(range["type"].as_str()?, "ECOSYSTEM" | "SEMVER") {
                continue;
            }
            let events = events(range, eco)?;
            for (i, c) in &same {
                let version = c.version.as_ref()?;
                let mut inside = false;
                for event in &events {
                    let order = version.compare(&event.version);
                    match (inside, event.kind) {
                        (true, "fixed") => inside = order.is_lt(),
                        (true, "last_affected") => {
                            inside = event.text == c.pkg.version || order.is_le();
                        }
                        (false, "introduced") => inside = event.text == "0" || order.is_ge(),
                        _ => (),
                    }
                }
                matched[*i] |= inside;
            }
        }
    }
    Some(matched)
}

fn base(eco: &str) -> (&str, &str) {
    eco.split_once(':').unwrap_or((eco, ""))
}

#[derive(Deserialize)]
struct Record {
    schema_version: String,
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

fn apply(
    record: &Record,
    target: &str,
    candidates: &[Candidate],
    found: &mut BTreeMap<Package, Vec<Row>>,
    purpose: Purpose,
    remaining: &mut usize,
) -> Option<()> {
    let matched = affected(&record.affected, target, candidates)?;
    let notice = super::informational(&record.affected);
    if !matched.contains(&true) || notice && purpose == Purpose::Upgrade {
        return Some(());
    }
    let mut severity = Severity::Unknown;
    if purpose != Purpose::Upgrade {
        severity = score(&record.severity);
        if !notice {
            severity = severity.max(Severity::parse(&record.database_specific["severity"]));
        }
    }
    for (Candidate { pkg, .. }, hit) in candidates.iter().zip(matched) {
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
        if !notice {
            for a in &record.affected {
                super::fixes_for(a, pkg, &mut alert.fixes).ok()?;
            }
            if purpose == Purpose::Source && matches!(pkg.ecosystem.as_str(), "Go" | "crates.io") {
                crate::reachability::symbols(
                    &mut alert.symbols,
                    &record.affected,
                    &pkg.ecosystem,
                    &pkg.name,
                    &record.id,
                    &pkg.version,
                );
            }
        }
        for fix in &alert.fixes {
            *remaining = remaining.checked_sub(fix.len() + 64)?;
        }
        for (path, names) in &alert.symbols {
            *remaining = remaining.checked_sub(path.len() + 64)?;
            for name in names {
                *remaining = remaining.checked_sub(name.len() + 64)?;
            }
        }
        found.get_mut(*pkg)?.push(Row {
            alert,
            notice,
            upstream: record.upstream.len(),
        });
    }
    Some(())
}

pub(super) fn lookup(
    cli: &crate::Cli,
    keys: &BTreeSet<Package>,
    purpose: Purpose,
    deadline: Instant,
) -> Option<Matches> {
    if keys.len() > 50_000 || std::env::var_os("OSV_SCANNER_BIN").is_some() {
        return None;
    }
    let snapshot = cli.cached_databases().then(index::root).flatten();
    let mut found = BTreeMap::new();
    let mut budget = 128usize << 20;
    let mut work = 512usize << 20;
    let mut remaining = 32usize << 20;
    let queries: Vec<_> = keys.iter().filter(|k| k.valid()).map(Query::new).collect();
    let ecosystems: BTreeSet<_> = queries.iter().map(|q| base(&q.pkg.ecosystem).0).collect();
    for eco in ecosystems {
        let ours = |p: &Package| base(&p.ecosystem).0 == eco;
        if Instant::now() >= deadline {
            continue;
        }
        let mut batches = BTreeMap::<&str, Vec<_>>::new();
        for query in queries.iter().filter(|q| ours(q.pkg)) {
            batches.entry(&query.name).or_default().push(Candidate {
                pkg: query.pkg,
                text: &query.text,
                version: Version::parse(eco, &query.text),
            });
            found.insert(query.pkg.clone(), Vec::new());
        }
        let names = batches
            .keys()
            .map(|s| index::key(s))
            .chain([[0; 8]])
            .collect();
        let mut seen = BTreeSet::new();
        let mut visit = |data: &[u8]| -> Result<()> {
            ensure!(
                data.len() <= budget && Instant::now() < deadline,
                "OSV read limit"
            );
            budget -= data.len();
            let record: Record = serde_json::from_slice(data)?;
            ensure!(
                semver::Version::parse(&record.schema_version).is_ok_and(|v| v.major == 1)
                    && !record.affected.is_empty()
                    && !record.id.is_empty()
                    && seen.insert(record.id.clone()),
                "unsupported OSV record"
            );
            if record.withdrawn.is_some() {
                return Ok(());
            }
            let mut selected = BTreeSet::new();
            for a in record.affected.iter().filter(|a| !a["package"].is_null()) {
                let p = &a["package"];
                let Some((kind, package)) = p["ecosystem"].as_str().zip(p["name"].as_str()) else {
                    anyhow::bail!("missing OSV package")
                };
                if base(kind).0 == eco {
                    selected.insert(name(kind, package));
                }
            }
            for target in selected {
                let Some(versions) = batches.get(target.as_str()) else {
                    continue;
                };
                let cost = data.len().saturating_mul(versions.len());
                ensure!(
                    cost <= work && Instant::now() < deadline,
                    "OSV comparison limit"
                );
                work -= cost;
                if apply(
                    &record,
                    &target,
                    versions,
                    &mut found,
                    purpose,
                    &mut remaining,
                )
                .is_none()
                {
                    for candidate in versions {
                        found.remove(candidate.pkg);
                    }
                    batches.remove(target.as_str());
                }
            }
            Ok(())
        };
        let mut ok = match &snapshot {
            Some(root) => index::records(&root.join(eco), &names, |_, data| visit(data)),
            None => Ok(false),
        };
        if matches!(ok, Ok(false))
            && let Some(archive) = cli.osv.open(cli, eco, deadline)
        {
            ok = archive.records(&names, &mut visit);
        }
        if !matches!(ok, Ok(true)) || Instant::now() >= deadline {
            found.retain(|p, _| !ours(p));
        }
    }
    let found = found.into_iter().map(|(pkg, rows)| {
        let alerts = match purpose {
            Purpose::Upgrade => rows.into_iter().map(|r| r.alert).collect(),
            _ => group(rows),
        };
        (pkg, alerts)
    });
    let found = found.collect();
    (Instant::now() < deadline).then_some(found)
}

#[cfg(test)]
fn find(records: &[Value], packages: &[Package], purpose: Purpose) -> Vec<Vec<Alert>> {
    let queries: Vec<_> = packages.iter().map(Query::new).collect();
    let mut found: BTreeMap<_, _> = packages.iter().map(|p| (p.clone(), Vec::new())).collect();
    for record in records {
        let mut record = record.clone();
        record["schema_version"] = "1.7.3".into();
        let record: Record = serde_json::from_value(record).unwrap();
        for query in &queries {
            let candidate = Candidate {
                pkg: query.pkg,
                text: &query.text,
                version: Version::parse(base(&query.pkg.ecosystem).0, &query.text),
            };
            let (row, mut budget) = ([candidate], 1 << 20);
            apply(&record, &query.name, &row, &mut found, purpose, &mut budget).unwrap();
        }
    }
    packages
        .iter()
        .map(|p| group(found.remove(p).unwrap()))
        .collect()
}

#[test]
fn ranges_versions_and_registry_suffixes_match() {
    use serde_json::json;
    let packages = |kind, name, versions: &[&str]| -> Vec<_> {
        versions
            .iter()
            .map(|v| Package::new(kind, name, v).unwrap())
            .collect()
    };
    let advisory = |eco: &str, name: &str, events: Value| {
        json!({"id":"OSV-1","aliases":["CVE-1"],
        "affected":[{"package":{"ecosystem":eco,"name":name},"versions":["v1.3.0"],
            "ranges":[{"type":"ECOSYSTEM","events":events}]}]})
    };
    for (kind, eco, name, target, events, versions, expected) in [
        (
            "npm",
            "npm",
            "demo",
            "demo",
            json!([{"introduced":"1.4.0"},{"introduced":"0"},{"last_affected":"1.0.0"},{"fixed":"1.5.0"}]),
            &["1.0.0", "1.1.0", "1.3.0", "1.4.0", "1.5.0", "1.5.0-rc.1"][..],
            "101101",
        ),
        // A registry suffix matches a package that names no registry.
        (
            "composer",
            "Packagist:https://packages.drupal.org/8",
            "drupal/demo",
            "drupal/demo",
            json!([{"introduced":"0"},{"fixed":"1.2.0"}]),
            &["v1.1.0", "1.2.0"],
            "10",
        ),
        // A `go` line without a patch release stands for the newest one.
        (
            "golang",
            "Go",
            "stdlib",
            "go",
            json!([{"introduced":"0"},{"fixed":"1.21.5"}]),
            &["1.21", "1.21.4"],
            "01",
        ),
        (
            "pypi",
            "PyPI",
            "a-b",
            "a..b",
            json!([{"introduced":"0"},{"fixed":"2.0"}]),
            &["2.0.dev1", "2.0.post1"],
            "10",
        ),
    ] {
        let found = find(
            &[advisory(eco, name, events)],
            &packages(kind, target, versions),
            Purpose::Inventory,
        );
        let hits: String = found
            .iter()
            .map(|a| if a.is_empty() { '0' } else { '1' })
            .collect();
        assert_eq!(hits, expected, "{eco}");
    }
    let debian = |suite: &str| Package {
        ecosystem: format!("Debian:{suite}"),
        name: "demo".into(),
        version: "1.0-1".into(),
    };
    let row = advisory(
        "Debian:12",
        "demo",
        json!([{"introduced":"0"},{"fixed":"1.0-1+deb12u1"}]),
    );
    let found = find(&[row], &[debian("12"), debian("13")], Purpose::Inventory);
    assert!(found[0].len() == 1 && found[1].is_empty());
}

#[test]
fn notices_join_advisories_without_being_reported() {
    use serde_json::json;
    let entry = |extra: Value| {
        let mut entry = json!({"package":{"ecosystem":"crates.io","name":"demo"},
            "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"2.0.0"}]}]});
        entry["database_specific"] = extra;
        json!([entry])
    };
    let notice = json!({"informational":"unmaintained"});
    let rows = [
        json!({"id":"GHSA-1","aliases":["CVE-1"],"affected":entry(json!({})),
            "database_specific":{"severity":"LOW"}}),
        json!({"id":"RUSTSEC-1","aliases":["CVE-1","CVE-2"],"affected":entry(notice.clone())}),
        json!({"id":"GHSA-2","aliases":["CVE-2"],"affected":entry(json!({})),
            "severity":[{"type":"CVSS_V2","score":"AV:N/AC:L/Au:N/C:C/I:C/A:C"}]}),
        json!({"id":"RUSTSEC-2","affected":entry(notice)}),
        json!({"id":"JLSEC-1","upstream":["CVE-9"],"affected":entry(json!({}))}),
    ];
    let pkg = [Package::new("cargo", "demo", "1.0.0").unwrap()];
    let found = find(&rows, &pkg, Purpose::Source).remove(0);
    assert_eq!(found.len(), 2);
    assert_eq!(found[0].ids, ["JLSEC-1"]);
    assert_eq!(
        found[1].ids,
        ["GHSA-1", "GHSA-2", "CVE-1", "CVE-2", "RUSTSEC-1"]
    );
    assert_eq!(found[1].severity, Severity::Critical);
    assert_eq!(found[1].fixes, BTreeSet::from(["2.0.0".into()]));
}

#[test]
fn source_symbols_do_not_leak_into_inventory_results() {
    let pkg = [Package::new("golang", "example.org/pkg", "v1.0.0").unwrap()];
    let record = serde_json::json!({"id":"GO-1",
        "affected":[{"package":{"ecosystem":"Go","name":"example.org/pkg"},"versions":["1.0.0"],
            "ecosystem_specific":{"imports":[{"path":"example.org/pkg","symbols":["Read"]}]}}]});
    let lookup = |purpose| {
        find(std::slice::from_ref(&record), &pkg, purpose)
            .remove(0)
            .remove(0)
    };
    assert!(lookup(Purpose::Source).symbols["example.org/pkg"].contains("Read"));
    assert!(lookup(Purpose::Inventory).symbols.is_empty());
}

#[test]
fn one_unreadable_score_hides_the_others() {
    use serde_json::json;
    let v3 = json!({"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"});
    let bad = json!({"type":"CVSS_V4","score":"CVSS:4.0/AC:L/AV:N"});
    assert_eq!(score(std::slice::from_ref(&v3)), Severity::Critical);
    assert_eq!(score(&[v3, bad]), Severity::Unknown);
}

/// `OSV_AFFECTED` holds `ECOSYSTEM.jsonl` files with the versions OSV-Scalibr matched for each
/// advisory in the `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY` snapshot, and `OSV_SCORES` the scores.
#[test]
#[ignore]
fn matches_the_reference_advisories() {
    use std::io::{BufRead, BufReader};
    #[derive(Deserialize)]
    struct Line {
        file: String,
        eco: String,
        name: String,
        results: BTreeMap<String, u8>,
    }
    let mut wrong = 0;
    let scores = std::fs::read_to_string(std::env::var_os("OSV_SCORES").unwrap()).unwrap();
    for line in scores.lines() {
        let (expected, vectors) = line.split_once('\t').unwrap();
        let expected = super::severity(expected.parse().ok());
        let actual = score(&serde_json::from_str::<Vec<Value>>(vectors).unwrap());
        if actual != expected {
            wrong += 1;
            println!("score {actual:?} not {expected:?}: {vectors}");
        }
    }
    let root = index::root().unwrap();
    let dir = std::path::PathBuf::from(std::env::var_os("OSV_AFFECTED").unwrap());
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "jsonl") {
            continue;
        }
        let eco = path.file_stem().unwrap().to_str().unwrap();
        let archive = std::fs::File::open(root.join(eco).join("all.zip")).unwrap();
        let mut archive = zip::ZipArchive::new(BufReader::new(archive)).unwrap();
        let (mut checked, mut unordered, mut crashed, mut bad) = (0, 0, 0, 0);
        for line in BufReader::new(std::fs::File::open(&path).unwrap()).lines() {
            let line: Line = serde_json::from_str(&line.unwrap()).unwrap();
            let record: Record =
                serde_json::from_reader(archive.by_name(&line.file).unwrap()).unwrap();
            for (version, expected) in &line.results {
                let pkg = Package {
                    ecosystem: line.eco.clone(),
                    name: line.name.clone(),
                    version: version.clone(),
                };
                let query = Query::new(&pkg);
                let candidate = Candidate {
                    pkg: &pkg,
                    text: &query.text,
                    version: Version::parse(eco, &query.text),
                };
                let actual = affected(&record.affected, &query.name, &[candidate]);
                checked += 1;
                match actual {
                    _ if *expected == 2 => crashed += 1,
                    None => unordered += 1,
                    Some(hit) if hit[0] == (*expected == 1) => (),
                    Some(hit) => {
                        bad += 1;
                        if bad < 15 {
                            println!("{eco} {} {} {version}: {hit:?}", line.file, line.name);
                        }
                    }
                }
            }
        }
        println!("{eco}: {checked} checked, {bad} wrong, {unordered} unordered, {crashed} crashed");
        wrong += bad;
    }
    assert_eq!(wrong, 0);
}
