mod syntax;
pub(crate) use syntax::overloads;

use crate::{Analysis, Context, Finding, dependency::Kind, evidence};
use anyhow::{Result, ensure};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

pub struct Usage;

#[derive(Default, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
enum Level {
    #[default]
    Unknown,
    Imported,
    PackageCall,
    AffectedCall,
}

#[derive(Default, Serialize)]
pub struct Evidence {
    #[serde(skip)]
    symbols: Symbols,
    level: Level,
    #[serde(skip_serializing_if = "Option::is_none")]
    file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    symbol: Option<String>,
}

pub type Symbols = BTreeMap<String, BTreeSet<String>>;

impl Finding {
    pub fn add_symbols(&mut self, symbols: &Symbols) {
        for (path, names) in symbols {
            self.reachability
                .get_or_insert_default()
                .symbols
                .entry(path.clone())
                .or_default()
                .extend(names.iter().cloned());
        }
    }
}

pub fn go_symbols(out: &mut Symbols, affected: &[serde_json::Value], package: &str) {
    let mut entries = affected
        .iter()
        .filter(|a| a["package"]["ecosystem"] == "Go" && a["package"]["name"] == package);
    let Some(entry) = entries.next() else { return };
    // OSV matched the advisory, not a particular affected block with its own version range.
    if entries.next().is_some() {
        return;
    }
    for import in entry["ecosystem_specific"]["imports"]
        .as_array()
        .into_iter()
        .flatten()
    {
        if let (Some(path), Some(names)) = (import["path"].as_str(), import["symbols"].as_array()) {
            out.entry(path.into()).or_default().extend(
                names
                    .iter()
                    .filter_map(|s| s.as_str())
                    .filter(|s| !s.contains('.'))
                    .map(str::to_owned),
            );
        }
    }
}

fn npm_symbol(package: &str, symbol: &str, ids: &[String]) -> bool {
    ids.iter().any(|id| {
        matches!(
            (package, id.as_str(), symbol),
            ("lodash" | "lodash-es", "GHSA-35jh-r3h4-6jhm", "template")
                | (
                    "lodash" | "lodash-es",
                    "GHSA-29mw-wpgm-hmr9",
                    "toNumber" | "trim" | "trimEnd"
                )
                | (
                    "lodash" | "lodash-es",
                    "GHSA-p6mc-m468-83gw",
                    "setWith" | "updateWith" | "zipObjectDeep"
                )
                | (
                    "jsonwebtoken",
                    "GHSA-qwph-4952-7xr6" | "GHSA-27h2-hvpr-p74q",
                    "verify"
                )
        )
    })
}

type Packages = BTreeMap<String, Vec<usize>>;

fn record(rows: &mut [Finding], packages: &Packages, file: &Path, usage: syntax::Usage, go: bool) {
    let path = usage.module;
    if path.split('/').any(|p| matches!(p, "" | "." | "..")) {
        return;
    }
    let mut name = path;
    loop {
        if let Some(indices) = packages.get(name) {
            for &i in indices {
                let row = &mut rows[i];
                let current = row.reachability.as_mut().unwrap();
                let affected = usage.call.filter(|&symbol| {
                    if go {
                        current
                            .symbols
                            .get(path)
                            .is_some_and(|s| s.contains(symbol))
                    } else {
                        path == name && npm_symbol(name, symbol, &row.ids)
                    }
                });
                let level = match (affected, usage.call) {
                    (Some(_), _) => Level::AffectedCall,
                    (_, Some(_)) => Level::PackageCall,
                    _ => Level::Imported,
                };
                if level > current.level {
                    current.level = level;
                    current.file = Some(file.to_string_lossy().into_owned());
                    current.line = Some(usage.line);
                    current.symbol = affected.map(str::to_owned);
                }
            }
            return;
        }
        let Some((parent, _)) = name.rsplit_once('/') else {
            return;
        };
        name = parent;
    }
}

impl Analysis for Usage {
    fn name(&self) -> &'static str {
        "dependency reachability"
    }
    fn prefixes(&self) -> &'static [&'static str] {
        &["reachability"]
    }
    fn run(&self, ctx: &Context, rows: &mut Vec<Finding>) -> Result<()> {
        let mut manifests = BTreeMap::<PathBuf, Packages>::new();
        let scope = ctx.scope("deps");
        for (i, row) in rows.iter_mut().enumerate() {
            if row.scope != scope || !matches!(row.ecosystem, Some("golang" | "npm")) {
                continue;
            }
            row.reachability.get_or_insert_default();
            if row
                .dependency
                .as_ref()
                .is_some_and(|d| d.kind == Kind::Direct)
                && let (Some(file), Some(name)) = (&row.file, &row.package)
            {
                manifests
                    .entry(file.into())
                    .or_default()
                    .entry(name.clone())
                    .or_default()
                    .push(i);
            }
        }
        for packages in manifests.values_mut() {
            packages.retain(|_, indices| {
                let version = &rows[indices[0]].installed_version;
                version.is_some()
                    && indices
                        .iter()
                        .all(|&i| &rows[i].installed_version == version)
            });
        }
        if manifests.is_empty() {
            return Ok(());
        }
        let deadline = Instant::now() + Duration::from_secs(ctx.cli.timeout.min(600));
        let root = Path::new(&ctx.input);
        let mut pending = vec![(PathBuf::new(), None, None)];
        let mut entries_left = 250_000;
        let mut complete = true;
        let mut remaining = 128 * 1024 * 1024;
        while let Some((dir, mut go, mut js)) = pending.pop() {
            ensure!(Instant::now() < deadline);
            let mut entries = fs::read_dir(root.join(&dir))?
                .take(entries_left + 1)
                .collect::<std::io::Result<Vec<_>>>()?;
            ensure!(entries.len() <= entries_left);
            entries_left -= entries.len();
            entries.sort_by_cached_key(|e| e.file_name());
            let has = |name: &str| entries.iter().any(|e| e.file_name() == name);
            if has("go.mod") {
                go = manifests.get(&dir.join("go.mod"));
            }
            let mut locks = [
                "package-lock.json",
                "npm-shrinkwrap.json",
                "yarn.lock",
                "pnpm-lock.yaml",
                "bun.lock",
                "bun.lockb",
            ]
            .into_iter()
            .filter(|name| has(name));
            if let Some(lock) = locks.next() {
                js = if locks.next().is_none() {
                    manifests.get(&dir.join(lock))
                } else {
                    None
                };
            } else if has("package.json") {
                js = None;
            }
            for entry in entries {
                let name = entry.file_name();
                let kind = entry.file_type()?;
                if kind.is_dir() {
                    if !matches!(name.to_str(), Some(".git" | "node_modules" | "vendor")) {
                        pending.push((dir.join(name), go, js));
                    }
                    continue;
                }
                let file = dir.join(name);
                let Some(ext) = file.extension().and_then(|e| e.to_str()) else {
                    continue;
                };
                let Some(packages) = (match ext {
                    "go" => go,
                    "js" | "jsx" | "ts" | "tsx" | "cjs" | "mjs" | "cts" | "mts" => js,
                    _ => None,
                }) else {
                    continue;
                };
                if !kind.is_file() || file.to_str().is_none() {
                    complete = false;
                    continue;
                }
                ensure!(Instant::now() < deadline);
                let size = entry.metadata()?.len();
                if size == 0 {
                    continue;
                }
                if size > 1024 * 1024 {
                    complete = false;
                    continue;
                }
                ensure!(size <= remaining);
                remaining -= size;
                let mut parsed = || -> Result<()> {
                    let bytes = evidence(&entry.path(), 1024 * 1024)?;
                    for usage in syntax::parse(std::str::from_utf8(&bytes)?, ext, deadline)? {
                        record(rows, packages, &file, usage, ext == "go");
                    }
                    Ok(())
                };
                if parsed().is_err() {
                    complete = false;
                }
            }
        }
        ensure!(complete);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn affected_symbols_are_package_and_advisory_specific() {
        let block = json!({
            "package":{"name":"example.com/lib","ecosystem":"Go"},
            "ecosystem_specific":{"imports":[{"path":"example.com/lib/sub","symbols":["Parse","Parser.Parse"]}]}
        });
        let mut symbols = Symbols::new();
        go_symbols(&mut symbols, std::slice::from_ref(&block), "other");
        go_symbols(
            &mut symbols,
            &[block.clone(), block.clone()],
            "example.com/lib",
        );
        assert!(symbols.is_empty());
        go_symbols(&mut symbols, &[block], "example.com/lib");
        assert_eq!(
            symbols["example.com/lib/sub"],
            BTreeSet::from(["Parse".into()])
        );
        let ids = ["GHSA-qwph-4952-7xr6".to_owned()];
        assert!(npm_symbol("jsonwebtoken", "verify", &ids));
        assert!(!npm_symbol("unrelated", "verify", &ids));
        assert!(!npm_symbol("jsonwebtoken", "sign", &ids));
    }
}
