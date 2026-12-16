use super::{
    Context, Finding, Reason, Scan, Severity, list, manifests, manifests::identifier, required,
};
use anyhow::{Context as _, Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub(super) type Packages = BTreeMap<(String, String), BTreeSet<String>>;
pub(super) type Modules = BTreeMap<(String, Option<String>), BTreeSet<String>>;
const FILE: &str = "paikata:cpan:manifest";
const DB: &str = "/usr/share/cpansa/cpan-security-advisory.json";

pub(super) fn component(name: &str, version: &str, paths: &BTreeSet<String>) -> Value {
    let properties: Vec<_> = paths
        .iter()
        .map(|p| json!({"name":FILE,"value":p}))
        .collect();
    json!({"type":"library","name":name,"version":version,"purl":format!("pkg:cpan/{name}@{version}"),"properties":properties})
}

pub(super) fn read(ctx: &Context, item: &Value, packages: &mut Packages) -> Result<()> {
    let name = required(item, "name")?;
    let Some(version) = item["version"].as_str().filter(|v| !v.is_empty()) else {
        ensure!(
            identifier(name) && item["purl"] == format!("pkg:cpan/{name}"),
            Reason::ExtractionFailed
        );
        return Ok(());
    };
    ensure!(
        identifier(name)
            && identifier(version)
            && item["purl"] == format!("pkg:cpan/{name}@{version}"),
        Reason::UnsupportedInput
    );
    ensure!(packages.len() < 16384, Reason::ResourceLimit);
    let paths = packages.entry((name.into(), version.into())).or_default();
    for prop in list(item, "properties")? {
        if prop["name"] == FILE {
            let path = ctx
                .file(required(prop, "value")?)
                .context(Reason::ExtractionFailed)?;
            ensure!(
                path.len() <= 4096 && paths.len() < 8192,
                Reason::ResourceLimit
            );
            paths.insert(path);
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct Database {
    dists: BTreeMap<String, Distribution>,
    module2dist: BTreeMap<String, String>,
}
#[derive(Deserialize)]
struct Distribution {
    advisories: Vec<Advisory>,
    main_module: Option<String>,
}

fn load() -> Result<Database> {
    let data = crate::evidence(DB.as_ref(), 8 << 20).context(Reason::MissingAdvisoryData)?;
    ensure!(
        format!("{:x}", Sha256::digest(&data))
            == "1f2d066b7e7364eb86d1797062956a188fd9d8caab8b41400fade49505a9fa63",
        Reason::MissingAdvisoryData
    );
    Ok(serde_json::from_slice(&data)?)
}

const PHASES: [&str; 7] = [
    "requires",
    "recommends",
    "suggests",
    "test_requires",
    "build_requires",
    "configure_requires",
    "author_requires",
];

fn tokens(statement: &str) -> Option<Vec<&str>> {
    let mut out = Vec::new();
    let mut rest = statement.trim_start();
    while !rest.is_empty() {
        let end = if let Some(q) = rest.strip_prefix(['\'', '"']).map(|_| &rest[..1]) {
            let close = rest[1..].find(q)? + 2;
            let body = &rest[1..close - 1];
            if body.contains('\\') || (q == "\"" && body.contains(['$', '@'])) {
                return None;
            }
            close
        } else if rest.starts_with("=>") {
            out.push(",");
            rest = rest[2..].trim_start();
            continue;
        } else if rest.starts_with(',') {
            1
        } else {
            let n = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || "_:.".contains(c)))
                .unwrap_or(rest.len());
            if n == 0 {
                return None;
            }
            n
        };
        out.push(&rest[..end]);
        rest = rest[end..].trim_start();
    }
    Some(out)
}

/// Requirements from a cpanfile with `== version` pins; false when any statement is not understood.
pub(super) fn cpanfile(src: &str) -> (Vec<(String, Option<String>)>, bool) {
    let mut statements = vec![String::new()];
    let (mut quote, mut comment) = (None, false);
    for c in src.chars() {
        if comment {
            comment = c != '\n';
            continue;
        }
        let current = statements.last_mut().unwrap();
        match (quote, c) {
            (Some(q), _) => {
                if c == q {
                    quote = None;
                }
                current.push(c);
            }
            (None, '#') => comment = true,
            (None, ';' | '{' | '}') => statements.push(String::new()),
            (None, '\'' | '"') => {
                quote = Some(c);
                current.push(c);
            }
            (None, _) => current.push(c),
        }
    }
    let mut complete = quote.is_none();
    let mut found = Vec::new();
    for statement in &statements {
        let Some(t) = tokens(statement) else {
            complete = false;
            continue;
        };
        let args: Vec<_> = t
            .get(1..)
            .unwrap_or_default()
            .split(|s| *s == ",")
            .collect();
        match t.first().copied() {
            None | Some("conflicts") => {}
            Some("use") if matches!(t[1..], ["strict" | "warnings" | "utf8"]) => {}
            Some("on") if t.len() == 4 && t[2] == "," && t[3] == "sub" => {}
            Some("feature") if t.last() == Some(&"sub") => {}
            Some(phase) if PHASES.contains(&phase) => {
                let module = match args.first() {
                    Some([name]) => manifests::quoted(name).filter(|m| {
                        !m.is_empty()
                            && m.split("::").all(|p| {
                                !p.is_empty()
                                    && p.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                            })
                    }),
                    _ => None,
                };
                let Some(module) = module else {
                    complete = false;
                    continue;
                };
                if module == "perl" {
                    continue;
                }
                let version = match args.get(1..).unwrap_or_default() {
                    [] => None,
                    [[raw]] => {
                        let raw = manifests::quoted(raw).unwrap_or(raw).trim();
                        raw.strip_prefix("==").map(|v| v.trim().to_owned())
                    }
                    _ => {
                        complete = false;
                        None
                    }
                };
                found.push((module.to_owned(), version));
            }
            Some(_) => complete = false,
        }
    }
    (found, complete)
}

/// Maps cpanfile modules to CPANSA distributions. Only a distribution's main module shares its version.
pub(super) fn resolve(scan: &mut Scan) {
    let modules = std::mem::take(&mut scan.cpan_modules);
    if modules.is_empty() {
        return;
    }
    let db = load().map_err(|e| {
        scan.gaps.insert(Reason::classify(&e));
    });
    for ((module, version), paths) in modules {
        let dist = db.as_ref().ok().and_then(|db| {
            let name = db.module2dist.get(&module)?;
            Some((
                name,
                db.dists.get(name)?.main_module.as_deref() == Some(&module),
            ))
        });
        match (dist, version) {
            (Some((name, true)), Some(version)) => {
                scan.cpan
                    .entry((name.clone(), version))
                    .or_default()
                    .extend(paths);
            }
            (Some((name, _)), version) => {
                scan.gaps.insert(if version.is_some() {
                    Reason::UnsupportedInput
                } else {
                    Reason::UnresolvedDependency
                });
                let purl = format!("pkg:cpan/{name}");
                scan.inventory_only
                    .entry(purl.clone())
                    .or_insert_with(|| json!({"type":"library","name":name,"purl":purl}));
            }
            // ponytail: module2dist lists modules of current releases only; a module dropped from an
            // affected distribution is treated as unaffected. Upgrade path: index all historical releases.
            (None, version) => {
                let mut item = json!({"type":"library","name":module});
                if let Some(version) = &version {
                    item["version"] = json!(version);
                }
                scan.inventory_only
                    .entry(format!(
                        "cpan-module:{module}@{}",
                        version.unwrap_or_default()
                    ))
                    .or_insert(item);
            }
        }
    }
}
#[derive(Deserialize)]
struct Advisory {
    id: String,
    cves: Vec<String>,
    severity: Option<String>,
    affected_versions: Vec<String>,
    fixed_versions: Vec<String>,
}

// Perl decimals use three-digit fractional groups: 1.2 == v1.200.0, not v1.2.0.
fn version(raw: &str) -> Option<Vec<u32>> {
    let dotted = raw.starts_with('v') || raw.matches('.').count() > 1;
    let raw = raw.strip_prefix('v').unwrap_or(raw);
    let joined;
    let raw = if let Some((base, suffix)) = raw.split_once('_') {
        if !base.contains('.')
            || base.ends_with('.')
            || suffix.is_empty()
            || !suffix.bytes().all(|c| c.is_ascii_digit())
        {
            return None;
        }
        joined = format!("{base}{suffix}");
        &joined
    } else {
        raw
    };
    if raw
        .split('.')
        .any(|p| p.is_empty() || !p.bytes().all(|c| c.is_ascii_digit()))
    {
        return None;
    }
    let mut parts = if dotted {
        raw.split('.')
            .map(str::parse)
            .collect::<Result<Vec<_>, _>>()
            .ok()?
    } else {
        let (major, decimal) = raw.split_once('.').unwrap_or((raw, ""));
        let mut parts = vec![major.parse().ok()?];
        for chunk in decimal.as_bytes().chunks(3) {
            let part: u32 = std::str::from_utf8(chunk).ok()?.parse().ok()?;
            parts.push(part * [0, 100, 10, 1][chunk.len()]);
        }
        parts
    };
    while parts.last() == Some(&0) {
        parts.pop();
    }
    Some(parts)
}

fn affected(installed: &[u32], range: &str) -> Option<bool> {
    if range.contains(",==") {
        return None;
    }
    for bound in range.split(',') {
        let (op, raw) = bound.split_at(bound.find(|c: char| c.is_ascii_digit() || c == 'v')?);
        let limit = version(raw)?;
        let matches = match op {
            "<" => installed < limit.as_slice(),
            "<=" => installed <= limit.as_slice(),
            ">" => installed > limit.as_slice(),
            ">=" => installed >= limit.as_slice(),
            "==" => installed == limit.as_slice(),
            "!=" => installed != limit.as_slice(),
            _ => return None,
        };
        if !matches {
            return Some(false);
        }
    }
    Some(true)
}

pub(super) fn check(
    ctx: &Context,
    kind: &str,
    packages: &Packages,
    rows: &mut Vec<Finding>,
) -> Result<()> {
    let db = load()?;
    let mut complete = true;
    let mut budget = 100_000;
    let start = rows.len();
    for ((name, release), paths) in packages {
        let Some(installed) = version(release) else {
            complete = false;
            continue;
        };
        let Some(dist) = db.dists.get(name) else {
            continue;
        };
        let mut seen = BTreeSet::new();
        for advisory in &dist.advisories {
            ensure!(budget > 0, Reason::ResourceLimit);
            budget -= 1;
            if !advisory.affected_versions.iter().any(|range| {
                affected(&installed, range).unwrap_or_else(|| {
                    complete = false;
                    false
                })
            }) {
                continue;
            }
            let fixed_version = match advisory.fixed_versions.as_slice() {
                [only] => only
                    .strip_prefix(">=")
                    .filter(|v| version(v).is_some_and(|fixed| fixed > installed)),
                _ => None,
            };
            if ctx.cli.ignore_unfixed && fixed_version.is_none() {
                continue;
            }
            if !seen.insert(&advisory.id) {
                continue;
            }
            let mut ids = vec![advisory.id.clone()];
            ids.extend(advisory.cves.iter().cloned());
            let severity = match advisory.severity.as_deref() {
                Some("critical") => Severity::Critical,
                Some("high") => Severity::High,
                Some("medium" | "moderate") => Severity::Medium,
                Some("low" | "minor") => Severity::Low,
                _ => Severity::Unknown,
            };
            for file in paths
                .iter()
                .cloned()
                .map(Some)
                .chain(paths.is_empty().then_some(None))
            {
                ensure!(rows.len() - start < 16384, Reason::ResourceLimit);
                rows.push(
                    Finding {
                        scope: ctx.scope(kind),
                        tool: "cpansa".into(),
                        severity,
                        rule_id: advisory.id.clone(),
                        ids: ids.clone(),
                        package: Some(name.clone()),
                        installed_version: Some(release.clone()),
                        fixed_version: fixed_version.map(str::to_owned),
                        package_type: Some("CPAN".into()),
                        ecosystem: Some("cpan"),
                        dependency: Some(crate::dependency::Dependency {
                            declared: file.as_deref().is_some_and(manifests::declared),
                            ..Default::default()
                        }),
                        title: format!("{} in {name} {release}", advisory.id),
                        detail: format!("https://metacpan.org/dist/{name}"),
                        file,
                        ..Default::default()
                    }
                    .identify(&format!("CPAN:{release}")),
                );
            }
        }
    }
    ensure!(complete, Reason::UnsupportedInput);
    Ok(())
}

#[test]
fn perl_decimal_and_dotted_versions_have_distinct_bounds() {
    assert_eq!(version("1.2"), version("v1.200.0"));
    assert_eq!(version("1.001002003"), version("v1.1.2.3"));
    let v = version("0.082").unwrap();
    assert_eq!(affected(&v, ">=0.08,<0.083"), Some(true));
    assert_eq!(affected(&v, "<0.082"), Some(false));
    assert_eq!(version("1.023_004"), version("v1.23.4"));
    assert_eq!(affected(&v, "<0.08_03"), Some(false));
    assert_eq!(affected(&v, "<0.08_beta3"), None);
    assert_eq!(affected(&v, "==0.082,==0.083"), None);
    assert_eq!(version("1..2"), None);
}

#[test]
fn cpanfile_reads_exact_pins_and_flags_unparsed_statements() {
    let src = r#"# comment with 'quote; and { brace
use strict; use warnings;
requires 'perl', '5.010';
requires 'HTTP::Tiny', '== 0.082';
requires "JSON::PP" => "==4.16"; # trailing
requires 'Plack', '1.0';
conflicts 'Moose', '< 0.8';
on 'test' => sub {
    requires 'Test::More', '>= 0.96, < 2.0';
    test_requires 'Test2::V0';
};
feature 'sqlite', 'SQLite support' => sub {
    recommends 'DBD::SQLite', '== 1.74';
};
"#;
    let pin = |m: &str, v: Option<&str>| (m.to_owned(), v.map(str::to_owned));
    assert_eq!(
        cpanfile(src),
        (
            vec![
                pin("HTTP::Tiny", Some("0.082")),
                pin("JSON::PP", Some("4.16")),
                pin("Plack", None),
                pin("Test::More", None),
                pin("Test2::V0", None),
                pin("DBD::SQLite", Some("1.74")),
            ],
            true
        )
    );
    for unparsed in [
        "requires 'Foo', git => 'https://example.invalid/foo.git';",
        "if ($^O eq 'MSWin32') { requires 'Win32'; }",
        "requires('Foo', '1.0');",
        "requires 'Foo', '== 1.0",
        "requires \"$name\", '== 1.0';",
        "requires 'Foo::', '1.0';",
        "do 'other.cpanfile';",
        "use lib 'inc';",
        "requires 'A', '1.0',\nrequires 'B', '2.0';",
    ] {
        assert!(!cpanfile(unparsed).1, "{unparsed}");
    }
}
