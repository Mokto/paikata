use super::{Context, Package, Reason, Scan};
use anyhow::{Context as _, Result, bail, ensure};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

pub(crate) const GAP: &str = "paikata:manifest:incomplete";

fn filename(file: &str) -> &str {
    file.rsplit('/').next().unwrap()
}

pub(crate) fn project(file: &str) -> bool {
    file.ends_with(".csproj") || file.ends_with(".fsproj") || file.ends_with(".vbproj")
}

// Lockfiles that OSV-Scanner reads and the pinned Trivy does not.
pub(super) fn osv_only(file: &str) -> bool {
    let name = filename(file);
    project(file)
        || matches!(
            name,
            "npm-shrinkwrap.json"
                | "gems.locked"
                | "pdm.lock"
                | "renv.lock"
                | "stack.yaml.lock"
                | "cabal.project.freeze"
                | "Manifest.toml"
                | "rebar.lock"
        )
        || (name.ends_with(".txt") && name.contains("requirements") && name != "requirements.txt")
}

// pip requirement files that neither scanner reads.
fn pip(file: &str) -> bool {
    let name = filename(file);
    (name.ends_with(".txt")
        && !name.contains("requirements")
        && Path::new(file)
            .parent()
            .is_some_and(|dir| dir.ends_with("requirements")))
        || (name.starts_with("requirements") && name.ends_with(".in"))
}

// Recognized dependency inputs without a reader or advisory feed in this scanner.
// The pinned OSV matcher cannot order opam versions and aborts on them.
fn unsupported(name: &str) -> bool {
    matches!(
        name,
        "Cartfile.resolved"
            | "shard.lock"
            | "flake.lock"
            | "MODULE.bazel.lock"
            | "build.zig.zon"
            | "Gopkg.lock"
            | "glide.lock"
    ) || name.ends_with(".opam")
        || name.ends_with(".opam.locked")
        || name.ends_with(".rockspec")
}

// Declarations that need a lockfile or build tool to select versions.
fn unlocked(name: &str) -> bool {
    matches!(
        name,
        "Podfile" | "DESCRIPTION" | "gleam.toml" | "pixi.toml" | "ivy.xml"
    ) || name.ends_with(".gemspec")
        || name.ends_with(".nimble")
        || name.ends_with(".cabal")
}

// Declarations Paikata doesn't read, which need a lockfile when they declare a dependency.
// Bower has no lockfile or advisory source.
fn bare(name: &str) -> bool {
    matches!(
        name,
        "mix.exs"
            | "rebar.config"
            | "Package.swift"
            | "pubspec.yaml"
            | "Project.toml"
            | "shard.yml"
            | "build.sc"
            | "build.mill"
            | "bower.json"
    )
}

/// Whether a `bare` declaration names any dependency. ponytail: lexical, so a marker inside a
/// comment or string counts too, which only errs towards reporting the file.
fn declares(name: &str, src: &str) -> bool {
    // Entries under one of `sections`, a top-level YAML or TOML key, that `entry` accepts.
    let listed = |sections: &[&str], toml: bool, entry: &dyn Fn(&str, Option<&str>) -> bool| {
        let lines: Vec<&str> = src.lines().filter(|l| !l.trim().is_empty()).collect();
        let mut inside = false;
        for (i, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with('#') {
                continue;
            }
            let top = if toml {
                trimmed.starts_with('[')
            } else {
                !line.starts_with([' ', '\t'])
            };
            if top {
                let key = trimmed
                    .trim_matches(['[', ']'])
                    .trim_end_matches(':')
                    .trim();
                inside = sections.contains(&key);
            } else if inside && entry(trimmed, lines.get(i + 1).map(|l| l.trim())) {
                return true;
            }
        }
        false
    };
    match name {
        "mix.exs" => src.contains("{:"),
        "rebar.config" => src.split("{deps,").skip(1).any(|rest| {
            rest.trim_start()
                .strip_prefix('[')
                .is_some_and(|list| !list.trim_start().starts_with(']'))
        }),
        "Package.swift" => src.contains(".package("),
        // A Flutter SDK dependency (`flutter:` then `sdk: flutter`) comes with the toolchain.
        "pubspec.yaml" => listed(
            &["dependencies", "dev_dependencies", "dependency_overrides"],
            false,
            &|line, next| {
                line.split_once(':').is_some_and(|(_, value)| {
                    !value.trim().is_empty() || next.is_none_or(|n| !n.starts_with("sdk:"))
                }) && !line.starts_with("sdk:")
            },
        ),
        "Project.toml" => listed(&["deps", "weakdeps", "extras"], true, &|line, _| {
            line.contains('=')
        }),
        "shard.yml" => listed(
            &["dependencies", "development_dependencies"],
            false,
            &|_, _| true,
        ),
        "build.sc" | "build.mill" => src.contains("ivy\"") || src.contains("mvn\""),
        "bower.json" => serde_json::from_str::<Value>(src).map_or(true, |data| {
            ["dependencies", "devDependencies"].iter().any(|key| {
                data[key].as_object().is_none_or(|deps| !deps.is_empty()) && !data[key].is_null()
            })
        }),
        _ => true,
    }
}

pub(super) fn declared(file: &str) -> bool {
    project(file) || declaration(file)
}

fn declaration(file: &str) -> bool {
    matches!(
        filename(file),
        "package.json"
            | "composer.json"
            | "Cargo.toml"
            | "Pipfile"
            | "pyproject.toml"
            | "setup.py"
            | "Gemfile"
            | "gems.rb"
            | "libs.versions.toml"
            | "build.gradle"
            | "build.gradle.kts"
            | "deno.json"
            | "cpanfile"
            | "build.sbt"
            | "deps.edn"
            | "project.clj"
    )
}

fn conda_lock(name: &str) -> bool {
    name == "conda-lock.yml" || name.ends_with(".conda-lock.yml")
}

fn local_root(file: &str) -> Option<&Path> {
    if filename(file) != "install.json" {
        return None;
    }
    Path::new(file.split_once("/lib/perl5/")?.0).parent()
}

pub(super) fn extra(file: &str) -> bool {
    declaration(file)
        || osv_only(file)
        || pip(file)
        || matches!(
            filename(file),
            "deno.lock"
                | "paket.lock"
                | "project.assets.json"
                | ".pnp.data.json"
                | ".pnp.cjs"
                | "maven_install.json"
                | "pixi.lock"
                | "manifest.toml"
                | "environment.yml"
                | "environment.yaml"
        )
        || conda_lock(filename(file))
        || Path::new(file).ends_with("vendor/modules.txt")
        || Path::new(file).ends_with("composer/installed.json")
}

pub(crate) fn component(pkg: &Package) -> Result<Value> {
    let kind = pkg.kind().context(Reason::UnsupportedInput)?;
    let path = pkg.name.replace('@', "%40").replace(':', "/");
    let version = pkg.version.replace('+', "%2B");
    let prefix = if kind == "golang" { "v" } else { "" };
    let purl = format!("pkg:{kind}/{path}@{prefix}{version}");
    let mut library = json!({"type":"library","name":pkg.name,"version":format!("{prefix}{}",pkg.version),"purl":purl});
    if let Some((group, name)) = pkg
        .name
        .rsplit_once(if kind == "maven" { ':' } else { '/' })
    {
        library["group"] = json!(group);
        library["name"] = json!(name);
    }
    Ok(library)
}

/// The package a versioned `component` was written from.
pub(crate) fn flat_package(c: &Value) -> Option<Package> {
    let kind = c["purl"].as_str()?.strip_prefix("pkg:")?.split_once('/')?.0;
    let name = c["name"].as_str()?;
    let name = match c.get("group") {
        Some(group) => {
            let separator = if kind == "maven" { ':' } else { '/' };
            format!("{}{separator}{name}", group.as_str()?)
        }
        None => name.into(),
    };
    Package::new(kind, &name, c["version"].as_str()?)
}

pub(super) fn collect(ctx: &Context, scan: &mut Scan) {
    if let Err(e) = discover(ctx, scan) {
        scan.unnamed(Reason::classify(&e));
    }
    super::cpan::resolve(scan);
}

fn discover(ctx: &Context, scan: &mut Scan) -> Result<()> {
    let root = Path::new(&ctx.input);
    let deadline = Instant::now() + Duration::from_secs(ctx.cli.timeout.min(60));
    let mut dirs = vec![root.to_owned()];
    let mut files = BTreeSet::new();
    let mut entries = 0;
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(&dir).context(Reason::ExtractionFailed)? {
            entries += 1;
            ensure!(
                entries <= 500_000 && Instant::now() < deadline,
                Reason::ResourceLimit
            );
            let entry = entry.context(Reason::ExtractionFailed)?;
            let ty = entry.file_type().context(Reason::ExtractionFailed)?;
            let name = entry.file_name();
            let name = name.to_str().unwrap_or_default();
            if ty.is_dir() {
                // Bundler's package cache holds third-party gem sources locked by the Gemfile.lock beside it.
                let gem_cache = name == "cache"
                    && dir.ends_with("vendor")
                    && dir.parent().is_some_and(|p| {
                        p.join("Gemfile.lock")
                            .symlink_metadata()
                            .is_ok_and(|m| m.is_file())
                    });
                if !matches!(name, ".git" | "node_modules" | ".venv") && !gem_cache {
                    ensure!(
                        dirs.len() < 32768 && dir.components().count() < 128,
                        Reason::ResourceLimit
                    );
                    dirs.push(entry.path());
                }
            } else if declaration(name)
                || matches!(
                    name,
                    "deno.lock"
                        | "deno.jsonc"
                        | "setup.py"
                        | "setup.cfg"
                        | "package-lock.json"
                        | "npm-shrinkwrap.json"
                        | "Brewfile"
                        | "cpanfile.snapshot"
                        | "cpanfile"
                        | "vcpkg.json"
                        | "fish_plugins"
                        | "bun.lockb"
                        | "go.sum"
                        | "Gemfile.lock"
                        | "gems.locked"
                        | "paket.dependencies"
                        | "Makefile.PL"
                        | "Build.PL"
                        | "conanfile.txt"
                        | "conanfile.py"
                        | "environment.yml"
                        | "environment.yaml"
                )
                || bare(name)
                || (name == "status" && dir.ends_with("vcpkg"))
                || matches!(name, "maven_install.json" | "pixi.lock" | "manifest.toml")
                || conda_lock(name)
                || unsupported(name)
                || unlocked(name)
                || pip(dir.join(name).to_str().unwrap_or_default())
                || (name == "install.json" && dir.parent().is_some_and(|p| p.ends_with(".meta")))
            {
                if !ty.is_file() {
                    scan.unnamed(Reason::UnsupportedInput);
                    continue;
                }
                let file = entry.path();
                let file = file
                    .strip_prefix(root)?
                    .to_str()
                    .context(Reason::UnsupportedInput)?;
                ensure!(
                    files.len() < 8192 && file.len() <= 4096,
                    Reason::ResourceLimit
                );
                files.insert(file.to_owned());
            }
        }
    }
    let extracted: BTreeSet<_> = scan
        .files
        .values()
        .flatten()
        .map(std::path::PathBuf::from)
        .collect();
    let installed: BTreeSet<_> = files.iter().filter_map(|f| local_root(f)).collect();
    let snapshot = |dir: &Path| files.contains(dir.join("cpanfile.snapshot").to_str().unwrap());
    let present = |dir: &Path, name: &str| {
        root.join(dir)
            .join(name)
            .symlink_metadata()
            .is_ok_and(|m| m.is_file())
    };
    let mut remaining = 32 * 1024 * 1024;
    let gem_paths = gem_paths(root, &files, &extracted, &present, &mut remaining);
    let cargo_paths = cargo_paths(root, &files, &extracted, &mut remaining);
    let pub_paths = pub_paths(root, &files, &extracted, &mut remaining);
    let mut pnpm_budget: u64 = 64 * 1024 * 1024;
    let mut packages = 0;
    let mut selected = Vec::new();
    for file in &files {
        let dir = Path::new(file).parent().unwrap();
        let locks: &[&str] = match filename(file) {
            "package.json" => &[
                "package-lock.json",
                "npm-shrinkwrap.json",
                "yarn.lock",
                "pnpm-lock.yaml",
                "bun.lock",
                ".pnp.cjs",
                ".pnp.data.json",
            ],
            "composer.json" => &["composer.lock", "vendor/composer/installed.json"],
            "Cargo.toml" if cargo_paths.contains(file) => continue,
            "Cargo.toml" => &["Cargo.lock"],
            "Gemfile" => &["Gemfile.lock"],
            "gems.rb" => &["gems.locked"],
            "Gemfile.lock" | "gems.locked" | "package-lock.json" | "npm-shrinkwrap.json"
                if extracted.contains(Path::new(file)) =>
            {
                continue;
            }
            "deno.json" | "deno.jsonc"
                if files.contains(dir.join("deno.lock").to_str().unwrap()) =>
            {
                selected.push((file, true));
                continue;
            }
            "go.sum" => &["go.mod", "vendor/modules.txt"],
            "paket.dependencies" => &["paket.lock"],
            "Pipfile" => &["Pipfile.lock"],
            "pyproject.toml" | "setup.py" | "setup.cfg" => {
                &["uv.lock", "pdm.lock", "poetry.lock", "pylock.toml"]
            }
            "build.gradle" | "build.gradle.kts" => &["gradle.lockfile"],
            "conanfile.txt" | "conanfile.py" => &["conan.lock"],
            "cpanfile" | "Makefile.PL" | "Build.PL"
                if snapshot(dir) || installed.contains(&dir) =>
            {
                continue;
            }
            "install.json" if local_root(file).is_some_and(&snapshot) => continue,
            "Podfile" if present(dir, "Podfile.lock") => continue,
            // Bun reads the text `bun.lock` over a leftover binary `bun.lockb`.
            "bun.lockb" if present(dir, "bun.lock") => continue,
            "gleam.toml" if present(dir, "manifest.toml") => continue,
            "manifest.toml" if !present(dir, "gleam.toml") => continue,
            "pixi.toml" if present(dir, "pixi.lock") => continue,
            "rebar.config" if present(dir, "rebar.lock") => continue,
            "Package.swift" if present(dir, "Package.resolved") => continue,
            "shard.yml" if present(dir, "shard.lock") => continue,
            // Umbrella apps and Dart or Julia workspaces share the root's lockfile.
            "mix.exs" if dir.ancestors().any(|a| present(a, "mix.lock")) => continue,
            "pubspec.yaml"
                if dir.ancestors().any(|a| present(a, "pubspec.lock"))
                    || pub_paths.contains(dir) =>
            {
                continue;
            }
            "Project.toml"
                if dir
                    .ancestors()
                    .any(|a| present(a, "Manifest.toml") || present(a, "JuliaManifest.toml")) =>
            {
                continue;
            }
            // A Cabal freeze pins every package of the project it sits in. A Stack lock only pins
            // `extra-deps`, not the resolver snapshot, so it does not lock a package.
            name if name.ends_with(".cabal")
                && dir
                    .ancestors()
                    .any(|a| extracted.contains(a.join("cabal.project.freeze").as_path())) =>
            {
                continue;
            }
            "build.sbt" => {
                if fs::read_dir(root.join(dir).join("project")).is_ok_and(|entries| {
                    entries.take(1024).flatten().any(|e| {
                        e.file_name()
                            .to_str()
                            .is_some_and(|n| n.ends_with(".scala"))
                    })
                }) {
                    scan.gap(file, Reason::UnresolvedDependency);
                }
                &[]
            }
            "DESCRIPTION" if present(dir, "renv.lock") => continue,
            name if name.ends_with(".gemspec")
                && (present(dir, "Gemfile.lock")
                    || present(dir, "gems.locked")
                    || gem_paths.contains(dir)) =>
            {
                continue;
            }
            name if name
                .strip_suffix(".in")
                .is_some_and(|stem| present(dir, &format!("{stem}.txt"))) =>
            {
                continue;
            }
            "vcpkg.json"
                if files.contains(dir.join("vcpkg_installed/vcpkg/status").to_str().unwrap()) =>
            {
                continue;
            }
            _ => &[],
        };
        let locked = locks
            .iter()
            .any(|lock| extracted.contains(dir.join(lock).as_path()));
        if !locked
            || matches!(
                filename(file),
                "Cargo.toml" | "package.json" | "pyproject.toml"
            )
        {
            selected.push((file, locked));
        }
    }
    let uv: BTreeSet<_> = extracted
        .iter()
        .filter(|f| f.ends_with("uv.lock"))
        .filter_map(|f| f.parent().map(Path::to_path_buf))
        .collect();
    selected.sort_by_key(|(_, locked)| !locked);
    let mut members = BTreeSet::new();
    for (file, locked) in selected {
        if !locked && members.contains(Path::new(file)) {
            continue;
        }
        ensure!(
            Instant::now() < deadline && remaining > 0,
            Reason::ResourceLimit
        );
        if filename(file) == "bun.lockb" {
            scan.gap(file, Reason::UnsupportedInput);
            continue;
        }
        let path = root.join(file);
        let limit = if matches!(
            filename(file),
            "deno.lock" | "cpanfile.snapshot" | "status" | "pixi.lock"
        ) || conda_lock(filename(file))
        {
            8 << 20
        } else {
            1 << 20
        };
        let size = path
            .symlink_metadata()
            .context(Reason::ExtractionFailed)?
            .len();
        if size > limit || size > remaining {
            scan.gap(file, Reason::ResourceLimit);
            continue;
        }
        remaining -= size;
        let pnpm = if locked && filename(file) == "package.json" {
            let (members, read) = pnpm_importers(
                &path.with_file_name("pnpm-lock.yaml"),
                pnpm_budget.min(16 << 20),
            );
            pnpm_budget -= read;
            members
        } else {
            Vec::new()
        };
        let result = crate::evidence(&path, size).and_then(|b| {
            let src = std::str::from_utf8(&b)?;
            if locked {
                let dir = Path::new(file).parent().unwrap();
                let list = |v: &Value| {
                    v.as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                };
                let (mut include, mut exclude) = (Vec::new(), Vec::new());
                match filename(file) {
                    "Cargo.toml" => {
                        let cargo: Value = toml::from_str(src).context(Reason::ExtractionFailed)?;
                        include = list(&cargo["workspace"]["members"]);
                        exclude = list(&cargo["workspace"]["exclude"]);
                    }
                    "package.json" => {
                        let Ok(npm) = serde_json::from_str::<Value>(src) else {
                            return Ok(());
                        };
                        let globs = &npm["workspaces"];
                        let globs = if globs.is_array() {
                            globs
                        } else {
                            &globs["packages"]
                        };
                        for glob in list(globs).into_iter().chain(pnpm) {
                            match glob.strip_prefix('!') {
                                Some(negated) => exclude.push(negated.to_owned()),
                                None => include.push(glob),
                            }
                        }
                    }
                    "deno.json" | "deno.jsonc" => {
                        let Ok(deno) = serde_json::from_str::<Value>(src) else {
                            return Ok(());
                        };
                        let globs = &deno["workspace"];
                        include = list(if globs.is_array() {
                            globs
                        } else {
                            &globs["members"]
                        });
                    }
                    "pyproject.toml" if uv.contains(dir) => {
                        let Ok(project) = toml::from_str::<Value>(src) else {
                            return Ok(());
                        };
                        let workspace = &project["tool"]["uv"]["workspace"];
                        include = list(&workspace["members"]);
                        exclude = list(&workspace["exclude"]);
                    }
                    _ => {}
                }
                let paths = |globs: Vec<String>| {
                    globs
                        .iter()
                        .map(|p| p.trim_end_matches('/').trim_start_matches("./"))
                        .filter(|p| {
                            !Path::new(p).is_absolute() && !p.split('/').any(|part| part == "..")
                        })
                        .map(|p| dir.join(p))
                        .collect::<BTreeSet<_>>()
                };
                let exclude = paths(exclude);
                let name = filename(file);
                for member in paths(include) {
                    ensure!(members.len() < 8192, Reason::ResourceLimit);
                    // Package managers also expand other glob shapes; those members stay unresolved.
                    if member.file_name().is_some_and(|n| n == "*") {
                        let parent = member.parent().unwrap();
                        members.extend(
                            files
                                .iter()
                                .map(Path::new)
                                .filter(|f| {
                                    filename(f.to_str().unwrap()) == name
                                        && f.parent().is_some_and(|m| {
                                            m.parent() == Some(parent) && !exclude.contains(m)
                                        })
                                })
                                .map(Path::to_path_buf),
                        );
                    } else if !exclude.contains(&member) {
                        let member = member.join(name);
                        if member.to_str().is_some_and(|p| files.contains(p)) {
                            members.insert(member);
                        }
                    }
                }
                return Ok(());
            }
            Manifest {
                root,
                file,
                scan,
                packages: &mut packages,
            }
            .read(src, &ctx.python, deadline)
        });
        if let Err(e) = result {
            scan.gap(file, Reason::classify(&e));
        }
    }
    Ok(())
}

/// Directories that an extracted Gemfile.lock lists as `PATH` gem sources; their gemspec
/// dependencies are locked there. Only read when a gemspec has no Gemfile.lock beside it.
fn gem_paths(
    root: &Path,
    files: &BTreeSet<String>,
    extracted: &BTreeSet<std::path::PathBuf>,
    present: &dyn Fn(&Path, &str) -> bool,
    remaining: &mut u64,
) -> BTreeSet<std::path::PathBuf> {
    let mut paths = BTreeSet::new();
    if !files.iter().any(|f| {
        f.ends_with(".gemspec") && !present(Path::new(f).parent().unwrap(), "Gemfile.lock")
    }) {
        return paths;
    }
    for lock in extracted.iter().filter(|f| f.ends_with("Gemfile.lock")) {
        let Ok(bytes) = crate::evidence(&root.join(lock), (*remaining).min(8 << 20)) else {
            continue;
        };
        *remaining -= bytes.len() as u64;
        let Ok(text) = std::str::from_utf8(&bytes) else {
            continue;
        };
        let mut section = "";
        let mut remote = None;
        let mut specs = Vec::new();
        for line in text.lines().chain([""]) {
            if !line.starts_with(' ') {
                section = line.trim_end();
                if let Some(dir) = remote.take() {
                    path_gems(files, dir, &std::mem::take(&mut specs), &mut paths);
                }
            } else if section == "PATH"
                && let Some(path) = line.strip_prefix("  remote: ")
                && !Path::new(path).is_absolute()
                && !path.split('/').any(|part| part == "..")
            {
                let dir: PathBuf = lock
                    .parent()
                    .unwrap()
                    .join(path)
                    .components()
                    .filter(|c| c != &std::path::Component::CurDir)
                    .collect();
                paths.insert(dir.clone());
                remote = Some(dir);
            } else if section == "PATH"
                && let Some(spec) = line.strip_prefix("    ")
                && !spec.starts_with(' ')
            {
                specs.extend(spec.split(' ').next().map(str::to_owned));
            }
        }
    }
    paths
}

/// Bundler loads a path source's gemspecs from its directory and up to two levels below.
fn path_gems(
    files: &BTreeSet<String>,
    remote: PathBuf,
    specs: &[String],
    paths: &mut BTreeSet<PathBuf>,
) {
    for file in files {
        let gemspec = Path::new(file);
        if let Some(name) = filename(file).strip_suffix(".gemspec")
            && specs.iter().any(|spec| spec == name)
            && let Ok(below) = gemspec.parent().unwrap().strip_prefix(&remote)
            && below.components().count() <= 2
        {
            paths.insert(gemspec.parent().unwrap().to_path_buf());
        }
    }
}

/// Directories of local packages that an extracted `pubspec.lock` installs with `source: path`,
/// such as a Flutter app's `../packages/ui`. That lockfile pins their dependencies too.
fn pub_paths(
    root: &Path,
    files: &BTreeSet<String>,
    extracted: &BTreeSet<std::path::PathBuf>,
    remaining: &mut u64,
) -> BTreeSet<std::path::PathBuf> {
    let mut dirs = BTreeSet::new();
    if !files.iter().any(|f| filename(f) == "pubspec.yaml") {
        return dirs;
    }
    for lock in extracted
        .iter()
        .filter(|p| p.file_name().is_some_and(|n| n == "pubspec.lock"))
    {
        let Ok(bytes) = crate::evidence(&root.join(lock), (*remaining).min(8 << 20)) else {
            continue;
        };
        *remaining -= bytes.len() as u64;
        let Ok(text) = std::str::from_utf8(&bytes) else {
            continue;
        };
        let mut path = None;
        for line in text.lines() {
            let indent = line.len() - line.trim_start().len();
            match (indent, line.trim()) {
                (6, entry) if entry.starts_with("path: ") => {
                    path = Some(entry["path: ".len()..].trim_matches('"'));
                }
                (4, "source: path") => {
                    let Some(relative) = path.take().filter(|p| !Path::new(p).is_absolute()) else {
                        continue;
                    };
                    let mut target = lock.parent().unwrap().to_path_buf();
                    let inside = Path::new(relative).components().all(|part| match part {
                        std::path::Component::ParentDir => target.pop(),
                        std::path::Component::Normal(name) => {
                            target.push(name);
                            true
                        }
                        std::path::Component::CurDir => true,
                        _ => false,
                    });
                    if inside {
                        dirs.insert(target);
                    }
                }
                _ => (),
            }
        }
    }
    dirs
}

/// Cargo.toml files without a Cargo.lock beside them that another Cargo.toml names as a
/// `path` dependency and whose package, by name and version, the nearest enclosing extracted
/// Cargo.lock records as a local package (no `source`).
fn cargo_paths(
    root: &Path,
    files: &BTreeSet<String>,
    extracted: &BTreeSet<std::path::PathBuf>,
    remaining: &mut u64,
) -> BTreeSet<String> {
    let lock_of = |file: &str| {
        let dir = Path::new(file).parent().unwrap();
        if extracted.contains(&dir.join("Cargo.lock")) {
            return None;
        }
        dir.ancestors()
            .skip(1)
            .map(|a| a.join("Cargo.lock"))
            .find(|l| extracted.contains(l))
    };
    let manifests: Vec<_> = files
        .iter()
        .filter(|f| filename(f) == "Cargo.toml")
        .collect();
    if !manifests.iter().any(|f| lock_of(f).is_some()) {
        return BTreeSet::new();
    }
    let read = |path: &Path, remaining: &mut u64| -> Option<Value> {
        let bytes = crate::evidence(&root.join(path), (*remaining).min(8 << 20)).ok()?;
        *remaining -= bytes.len() as u64;
        toml::from_str(std::str::from_utf8(&bytes).ok()?).ok()
    };
    let mut parsed = BTreeMap::new();
    let mut referenced = BTreeSet::new();
    for file in &manifests {
        let Some(manifest) = read(Path::new(file), remaining) else {
            continue;
        };
        let dir = Path::new(file).parent().unwrap();
        let mut tables = vec![&manifest["workspace"]["dependencies"]];
        for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
            tables.push(&manifest[section]);
            if let Some(targets) = manifest.get("target").and_then(Value::as_object) {
                tables.extend(targets.values().map(|t| &t[section]));
            }
        }
        for spec in tables
            .into_iter()
            .filter_map(Value::as_object)
            .flat_map(|t| t.values())
        {
            if let Some(path) = spec["path"].as_str()
                && !Path::new(path).is_absolute()
            {
                let mut target = dir.to_path_buf();
                for part in Path::new(path).components() {
                    match part {
                        std::path::Component::ParentDir => {
                            target.pop();
                        }
                        std::path::Component::Normal(name) => target.push(name),
                        _ => {}
                    }
                }
                referenced.insert(target);
            }
        }
        parsed.insert(file.as_str(), manifest);
    }
    let mut locks = BTreeMap::<std::path::PathBuf, BTreeSet<(String, String)>>::new();
    let mut covered = BTreeSet::new();
    for file in manifests {
        let (Some(lock), Some(manifest)) = (lock_of(file), parsed.get(file.as_str())) else {
            continue;
        };
        let package = &manifest["package"];
        let (Some(name), Some(version)) = (package["name"].as_str(), package["version"].as_str())
        else {
            continue;
        };
        if !referenced.contains(Path::new(file).parent().unwrap()) {
            continue;
        }
        let local = locks.entry(lock.clone()).or_insert_with(|| {
            let packages = read(&lock, remaining)
                .and_then(|l| l.get("package").and_then(Value::as_array).cloned())
                .unwrap_or_default();
            packages
                .iter()
                .filter(|p| p.get("source").is_none())
                .filter_map(|p| {
                    Some((
                        p["name"].as_str()?.to_owned(),
                        p["version"].as_str()?.to_owned(),
                    ))
                })
                .collect()
        });
        if local.contains(&(name.to_owned(), version.to_owned())) {
            covered.insert(file.clone());
        }
    }
    covered
}

/// Workspace member paths from the `importers` sections of a pnpm-lock.yaml, and the bytes read.
/// A truncated read yields fewer members, which then stay unresolved.
fn pnpm_importers(path: &Path, limit: u64) -> (Vec<String>, u64) {
    use std::io::{BufRead, BufReader, Read};
    let Ok(file) = crate::regular_file(path) else {
        return (Vec::new(), 0);
    };
    let mut reader = BufReader::new(file.take(limit));
    let (mut read, mut inside, mut members, mut line) = (0, false, Vec::new(), String::new());
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(n) => read += n as u64,
        }
        let l = line.trim_end();
        if !l.is_empty() && !l.starts_with(' ') {
            // pnpm 10 can prepend a separate YAML document for its own toolchain.
            inside = l == "importers:";
            continue;
        }
        if inside
            && let Some(key) = l.strip_prefix("  ").filter(|k| !k.starts_with(' '))
            && let Some(key) = key.strip_suffix(": {}").or_else(|| key.strip_suffix(':'))
        {
            members.push(quoted(key).unwrap_or(key).to_owned());
        }
    }
    (members, read)
}

struct Manifest<'a> {
    root: &'a Path,
    file: &'a str,
    scan: &'a mut Scan,
    packages: &'a mut usize,
}

/// An npm `file:`, `link:` or path specifier for a directory inside the repository, which is
/// project code with its own manifest. Tarballs and paths that leave the repository are not.
pub(super) fn local(manifest: &str, spec: &str) -> bool {
    let prefixed = spec
        .strip_prefix("file:")
        .or_else(|| spec.strip_prefix("link:"));
    let path = prefixed.unwrap_or(spec);
    let relative = path.starts_with("./") || path.starts_with("../") || matches!(path, "." | "..");
    if !(relative || prefixed.is_some_and(|p| !p.is_empty() && !p.starts_with(['/', '~', '\\'])))
        || path.contains(':')
        || path.ends_with(".tgz")
        || path.ends_with(".tar.gz")
        || path.ends_with(".tar")
    {
        return false;
    }
    let mut depth = Path::new(manifest).components().count() as isize - 1;
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => depth -= 1,
            _ => depth += 1,
        }
        if depth < 0 {
            return false;
        }
    }
    true
}

/// Whether `word` appears in `line` as a whole identifier, such as `dependencies` but not
/// `dependenciesInfo`.
fn mentions(line: &str, word: &str) -> bool {
    let ident = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
    line.match_indices(word).any(|(i, _)| {
        !ident(line[..i].chars().next_back()) && !ident(line[i + word.len()..].chars().next())
    })
}

/// A dependency line: `Some(Some(pin))` for a literal coordinate, `Some(None)` for a project
/// module or a build tool that isn't literal, and `None` when it can't be resolved.
fn gradle_declaration(line: &str, groovy: bool) -> Option<Option<(&str, &str)>> {
    let (config, arg) = line.split_once(['(', ' '])?;
    let tool = config == "classpath";
    // Variant configurations such as `debugImplementation` or `androidTestApi` count too.
    let base = ["Implementation", "Api", "RuntimeOnly", "CompileOnly"]
        .iter()
        .find_map(|suffix| config.strip_suffix(suffix))
        .is_some_and(|prefix| prefix.bytes().all(|b| b.is_ascii_alphanumeric()));
    let lower = config.starts_with(|c: char| c.is_ascii_lowercase());
    if !tool
        && !(lower && base)
        && !["implementation", "api", "runtimeOnly", "compileOnly"].contains(&config)
    {
        return None;
    }
    let arg = if line.as_bytes()[config.len()] == b'(' {
        arg.strip_suffix(')')?
    } else if groovy {
        arg
    } else {
        return None;
    }
    .trim();
    if let Some(path) = arg
        .strip_prefix("project(")
        .and_then(|p| p.strip_suffix(')'))
        && quoted(path).is_some_and(|p| p.starts_with(':'))
    {
        return Some(None);
    }
    let coordinate = quoted(arg).and_then(|s| s.rsplit_once(':'));
    match coordinate {
        Some(_) if tool && arg.contains('$') => Some(None),
        Some(pin) => Some(Some(pin)),
        None if tool => Some(None),
        None => None,
    }
}

pub(super) fn quoted(s: &str) -> Option<&str> {
    s.strip_prefix('\'')
        .and_then(|v| v.strip_suffix('\''))
        .or_else(|| s.strip_prefix('"')?.strip_suffix('"'))
}

pub(super) fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

impl Manifest<'_> {
    fn unresolved(&mut self) {
        self.scan.gap(self.file, Reason::UnresolvedDependency);
    }

    fn reserve(&mut self) -> Result<()> {
        *self.packages += 1;
        ensure!(*self.packages <= 16384, Reason::ResourceLimit);
        Ok(())
    }

    fn pin(&mut self, kind: &str, name: &str, version: &str) -> Result<()> {
        self.reserve()?;
        let ok = match kind {
            "composer" => name
                .split_once('/')
                .is_some_and(|(a, b)| identifier(a) && identifier(b)),
            "maven" => name
                .split_once(':')
                .is_some_and(|(a, b)| identifier(a) && identifier(b)),
            "npm" if name.starts_with('@') => name[1..]
                .split_once('/')
                .is_some_and(|(a, b)| identifier(a) && identifier(b)),
            _ => identifier(name),
        };
        if !ok || version.len() > 128 {
            self.unresolved();
            return Ok(());
        }
        let exact = match kind {
            "npm" | "cargo" => semver::Version::parse(version).is_ok(),
            _ => {
                version.as_bytes().first().is_some_and(u8::is_ascii_digit)
                    && identifier(version)
                    && version
                        .split('.')
                        .all(|part| !part.is_empty() && !part.eq_ignore_ascii_case("x"))
            }
        };
        let pkg = Package::new(kind, name, version).context(Reason::UnsupportedInput)?;
        if !exact || !pkg.valid() {
            self.unresolved();
            if kind == "npm" && (version == "latest" || semver::VersionReq::parse(version).is_ok())
            {
                self.versionless("npm", name);
            }
            return Ok(());
        }
        self.scan.supplemental.insert(pkg.clone());
        self.scan
            .files
            .entry(pkg)
            .or_default()
            .insert(self.file.to_owned());
        Ok(())
    }

    fn versionless(&mut self, kind: &str, name: &str) {
        let purl = format!("pkg:{kind}/{}", name.replace('@', "%40"));
        self.scan
            .inventory_only
            .entry(purl.clone())
            .or_insert_with(|| {
                let mut item = json!({"type":"library","name":name,"purl":purl});
                if let Some((group, name)) = name.split_once('/') {
                    item["group"] = json!(group);
                    item["name"] = json!(name);
                }
                item
            });
    }

    fn read(
        &mut self,
        src: &str,
        trees: &crate::parsers::py::Trees,
        deadline: Instant,
    ) -> Result<()> {
        match filename(self.file) {
            "cpanfile.snapshot" => return self.carton(src),
            name if matches!(name, "pixi.lock" | "manifest.toml") || conda_lock(name) => {
                use super::lockfiles;
                let lock = if name == "manifest.toml" {
                    let data: Value = toml::from_str(src).context(Reason::ExtractionFailed)?;
                    lockfiles::gleam(&data)
                } else {
                    let data = lockfiles::yaml(src).context(Reason::ExtractionFailed)?;
                    if name == "pixi.lock" {
                        lockfiles::pixi(&data)
                    } else {
                        lockfiles::conda_lock(&data)
                    }
                };
                let lock = lock.context(Reason::ExtractionFailed)?;
                if !lock.complete {
                    self.unresolved();
                }
                for (name, version) in lock.pypi {
                    self.pin("pypi", &name, &version)?;
                }
                for (name, version) in lock.hex {
                    self.pin("hex", &name, &version)?;
                }
                for (name, version) in lock.conda {
                    if identifier(name.trim_start_matches('_')) && identifier(&version) {
                        let purl = format!("pkg:conda/{}@{version}", name.to_ascii_lowercase());
                        self.inventory(purl, &name, &version)?;
                    } else {
                        self.unresolved();
                    }
                }
                return Ok(());
            }
            // Trivy lists every entry as a conda package, the `pip:` ones included; only those
            // have an advisory source.
            "environment.yml" | "environment.yaml" => {
                let data = super::lockfiles::yaml(src).context(Reason::ExtractionFailed)?;
                for item in data["dependencies"].as_array().into_iter().flatten() {
                    let Some(map) = item.as_object() else {
                        continue;
                    };
                    for (manager, entries) in map {
                        match entries.as_array() {
                            Some(entries) if manager == "pip" => {
                                for entry in entries {
                                    match entry.as_str() {
                                        Some(line) => self.requirement(line)?,
                                        None => self.unresolved(),
                                    }
                                }
                            }
                            _ => self.unresolved(),
                        }
                    }
                }
                return Ok(());
            }
            "maven_install.json" => {
                let data: Value = serde_json::from_str(src).context(Reason::ExtractionFailed)?;
                for (name, version) in
                    super::jvm::maven_install(&data).context(Reason::ExtractionFailed)?
                {
                    self.pin("maven", &name, &version)?;
                }
                return Ok(());
            }
            name @ ("deps.edn" | "project.clj" | "build.sbt") => {
                let (pins, complete) = match name {
                    "deps.edn" => super::jvm::deps_edn(src),
                    "project.clj" => super::jvm::project_clj(src),
                    _ => super::jvm::sbt(src),
                };
                if !complete {
                    self.unresolved();
                }
                for (name, version) in pins {
                    self.pin("maven", &name, &version)?;
                }
                return Ok(());
            }
            "install.json" => {
                let data: Value = serde_json::from_str(src).context(Reason::ExtractionFailed)?;
                let dist = data["dist"].as_str().context(Reason::ExtractionFailed)?;
                ensure!(self.release(dist)?, Reason::ExtractionFailed);
                return Ok(());
            }
            "cpanfile" => {
                let (requirements, complete) = super::cpan::cpanfile(src);
                if !complete {
                    self.unresolved();
                }
                for (module, version) in requirements {
                    self.reserve()?;
                    self.scan.perl = true;
                    self.scan
                        .cpan_modules
                        .entry((module, version))
                        .or_default()
                        .insert(self.file.into());
                }
                return Ok(());
            }
            "status" => return self.vcpkg(src),
            "fish_plugins" => return self.fisher(src),
            "Gemfile" | "gems.rb" => return self.gemfile(src),
            "build.gradle" | "build.gradle.kts" => return self.gradle_build(src, 0),
            "Gemfile.lock" | "gems.locked" => {
                let mut lines = src.lines();
                ensure!(
                    lines.any(|s| s == "DEPENDENCIES") && lines.next().is_none_or(str::is_empty),
                    Reason::ExtractionFailed
                );
                return Ok(());
            }
            "setup.cfg" => {
                if src
                    .lines()
                    .map(|line| line.trim().to_ascii_lowercase())
                    .any(|line| {
                        line.starts_with("[options.extras_require]")
                            || line.split_once('=').is_some_and(|(key, _)| {
                                matches!(
                                    key.trim(),
                                    "install_requires" | "setup_requires" | "tests_require"
                                )
                            })
                    })
                {
                    self.unresolved();
                }
                return Ok(());
            }
            "DESCRIPTION" => {
                if src
                    .lines()
                    .next()
                    .is_some_and(|l| l.starts_with("Package:"))
                    && src.lines().any(|l| {
                        ["Depends:", "Imports:", "LinkingTo:"]
                            .iter()
                            .any(|key| l.starts_with(key))
                    })
                {
                    self.unresolved();
                }
                return Ok(());
            }
            name if bare(name) => {
                if declares(name, src) {
                    return Err(if name == "bower.json" {
                        Reason::UnsupportedInput
                    } else {
                        Reason::UnresolvedDependency
                    }
                    .into());
                }
                return Ok(());
            }
            name if unsupported(name) => return Err(Reason::UnsupportedInput.into()),
            name if unlocked(name) => return Err(Reason::UnresolvedDependency.into()),
            _ if pip(self.file) => return self.requirements(src),
            "setup.py" => {
                let (requirements, complete) = super::setup_py::requirements(src, trees, deadline);
                if !complete {
                    self.unresolved();
                }
                for line in requirements {
                    self.requirement(&line)?;
                }
                return Ok(());
            }
            "Brewfile" | "deno.jsonc" | "Makefile.PL" | "Build.PL" | "conanfile.txt"
            | "conanfile.py" | "go.sum" | "paket.dependencies" => {
                return Err(Reason::UnresolvedDependency.into());
            }
            _ => (),
        }
        let data: Value = if self.file.ends_with(".toml") || filename(self.file) == "Pipfile" {
            toml::from_str(src).context(Reason::ExtractionFailed)?
        } else {
            let data: Value = serde_json::from_str(src)?;
            let raw = crate::dependency::unique::<_, &serde_json::value::RawValue>(
                &mut serde_json::Deserializer::from_str(src),
            )?;
            for section in [
                "dependencies",
                "devDependencies",
                "optionalDependencies",
                "peerDependencies",
                "imports",
                "require",
                "require-dev",
                "npm",
            ] {
                if let Some(value) = raw.get(section)
                    && data[section].is_object()
                {
                    crate::dependency::unique::<_, serde::de::IgnoredAny>(
                        &mut serde_json::Deserializer::from_str(value.get()),
                    )?;
                }
            }
            data
        };
        ensure!(data.is_object(), Reason::ExtractionFailed);
        match filename(self.file) {
            "package.json" => self.sections(
                &data,
                "npm",
                &[
                    "dependencies",
                    "devDependencies",
                    "optionalDependencies",
                    "peerDependencies",
                ],
            ),
            "package-lock.json" | "npm-shrinkwrap.json" => {
                ensure!(
                    matches!(data["lockfileVersion"].as_u64(), Some(1..=3)),
                    Reason::UnsupportedInput
                );
                if let Some(packages) = data.get("packages") {
                    let packages = packages.as_object().context(Reason::ExtractionFailed)?;
                    if packages.keys().any(|key| !key.is_empty())
                        || packages.get("").is_some_and(|root| {
                            [
                                "dependencies",
                                "devDependencies",
                                "optionalDependencies",
                                "peerDependencies",
                            ]
                            .iter()
                            .any(|key| {
                                root.get(key).is_some_and(|deps| {
                                    deps.as_object().is_none_or(|map| !map.is_empty())
                                })
                            })
                        })
                    {
                        self.unresolved();
                    }
                }
                if data
                    .get("dependencies")
                    .is_some_and(|d| d.as_object().is_none_or(|m| !m.is_empty()))
                {
                    self.unresolved();
                }
                Ok(())
            }
            "deno.json" => {
                if data.get("scopes").is_some() || data.get("importMap").is_some() {
                    self.unresolved();
                }
                if let Some(imports) = data.get("imports") {
                    for spec in imports
                        .as_object()
                        .context(Reason::ExtractionFailed)?
                        .values()
                    {
                        if let Some((name, version)) = spec
                            .as_str()
                            .and_then(|s| s.strip_prefix("npm:")?.rsplit_once('@'))
                        {
                            self.pin("npm", name, version)?;
                        } else {
                            self.unresolved();
                        }
                    }
                }
                Ok(())
            }
            "composer.json" => self.sections(&data, "composer", &["require", "require-dev"]),
            "Pipfile" => self.sections(&data, "pypi", &["packages", "dev-packages"]),
            "Cargo.toml" => {
                ensure!(
                    data.get("patch").is_none() && data.get("replace").is_none(),
                    Reason::UnresolvedDependency
                );
                let sections = ["dependencies", "dev-dependencies", "build-dependencies"];
                self.sections(&data, "cargo", &sections)?;
                if let Some(targets) = data.get("target") {
                    for target in targets
                        .as_object()
                        .context(Reason::ExtractionFailed)?
                        .values()
                    {
                        self.sections(target, "cargo", &sections)?;
                    }
                }
                Ok(())
            }
            "vcpkg.json" => {
                self.scan.gap(self.file, Reason::UnsupportedInput);
                for dep in data["dependencies"].as_array().into_iter().flatten() {
                    self.reserve()?;
                    if let Some(name) = dep
                        .as_str()
                        .or_else(|| dep["name"].as_str())
                        .filter(|n| identifier(n))
                    {
                        self.versionless("vcpkg", name);
                    }
                }
                Ok(())
            }
            "pyproject.toml" => self.python(&data),
            "libs.versions.toml" => self.gradle(&data),
            "deno.lock" => {
                let packages = match data["version"].as_str() {
                    Some("3") => &data["packages"],
                    Some("4" | "5") => &data,
                    _ => return Err(Reason::UnsupportedInput.into()),
                };
                if [packages.get("jsr"), data.get("remote")]
                    .into_iter()
                    .flatten()
                    .any(|v| v.as_object().is_none_or(|m| !m.is_empty()))
                {
                    self.scan.gap(self.file, Reason::UnsupportedInput);
                }
                for (key, entry) in packages["npm"]
                    .as_object()
                    .context(Reason::ExtractionFailed)?
                {
                    // Deno appends resolved peers to the key: `name@version_peer@version`.
                    let parsed = key.get(1..).and_then(|k| k.find('@')).map(|i| {
                        let (name, version) = key.split_at(i + 1);
                        (name, version[1..].split('_').next().unwrap_or_default())
                    });
                    if let Some((name, version)) = parsed
                        && entry.is_object()
                    {
                        self.pin("npm", name, version)?;
                    } else {
                        self.unresolved();
                    }
                }
                Ok(())
            }
            _ => Err(Reason::UnsupportedInput.into()),
        }
    }

    fn sections(&mut self, data: &Value, kind: &str, sections: &[&str]) -> Result<()> {
        for &section in sections {
            let Some(deps) = data.get(section) else {
                continue;
            };
            let Some(deps) = deps.as_object() else {
                self.unresolved();
                continue;
            };
            for (name, spec) in deps {
                let mut name = name.as_str();
                let mut version = spec.as_str().unwrap_or_default();
                match kind {
                    "composer"
                        if matches!(
                            name,
                            "php"
                                | "hhvm"
                                | "composer"
                                | "composer-plugin-api"
                                | "composer-runtime-api"
                        ) || name.starts_with("ext-")
                            || name.starts_with("lib-") =>
                    {
                        continue;
                    }
                    // A workspace reference names project code, which its own manifest covers.
                    "npm" if version.starts_with("workspace:") => continue,
                    "npm" if local(self.file, version) => continue,
                    "npm" | "composer" => {
                        if kind == "npm"
                            && let Some(alias) = version.strip_prefix("npm:")
                        {
                            (name, version) = alias.rsplit_once('@').unwrap_or_default();
                        }
                        version = version.strip_prefix('=').unwrap_or(version).trim();
                        version = version.strip_prefix('v').unwrap_or(version);
                    }
                    "poetry" if name == "python" => continue,
                    "cargo" | "pypi" | "poetry" => {
                        if spec.is_object() {
                            if [
                                "path",
                                "git",
                                "registry",
                                "index",
                                "url",
                                "file",
                                "workspace",
                                "source",
                            ]
                            .iter()
                            .any(|k| spec.get(k).is_some())
                            {
                                self.unresolved();
                                continue;
                            }
                            name = spec["package"].as_str().unwrap_or(name);
                            version = spec["version"].as_str().unwrap_or_default();
                        }
                        version = match kind {
                            "cargo" => version.strip_prefix('=').unwrap_or_default(),
                            "poetry" => version.strip_prefix("==").unwrap_or(version),
                            _ => version.strip_prefix("==").unwrap_or_default(),
                        }
                        .trim();
                    }
                    _ => (),
                }
                self.pin(if kind == "poetry" { "pypi" } else { kind }, name, version)?;
            }
        }
        Ok(())
    }

    fn python(&mut self, data: &Value) -> Result<()> {
        let project = &data["project"];
        if project["dynamic"].as_array().is_some_and(|fields| {
            fields
                .iter()
                .any(|s| s == "dependencies" || s == "optional-dependencies")
        }) {
            self.unresolved();
        }
        let poetry = &data["tool"]["poetry"];
        self.sections(poetry, "poetry", &["dependencies", "dev-dependencies"])?;
        if let Some(groups) = poetry.get("group") {
            for group in groups
                .as_object()
                .context(Reason::ExtractionFailed)?
                .values()
            {
                self.sections(group, "poetry", &["dependencies"])?;
            }
        }
        let mut groups = Vec::new();
        groups.extend(project.get("dependencies"));
        groups.extend(data["build-system"].get("requires"));
        for obj in [
            project.get("optional-dependencies"),
            data.get("dependency-groups"),
        ]
        .into_iter()
        .flatten()
        {
            groups.extend(obj.as_object().context(Reason::ExtractionFailed)?.values());
        }
        for group in groups {
            for req in group.as_array().context(Reason::ExtractionFailed)? {
                match req.as_str() {
                    Some(req) if !req.trim_start().starts_with('-') => self.requirement(req)?,
                    _ => self.unresolved(),
                }
            }
        }
        Ok(())
    }

    fn gradle_build(&mut self, src: &str, depth: usize) -> Result<()> {
        // Plugins, `buildscript` classpath entries and the Flutter SDK script are build tools,
        // not libraries the project ships, so only `dependencies` blocks declare packages.
        // ponytail: lexical and line-based, so a block opened mid-line or a comment that
        // mentions `dependencies` leaves the file unresolved.
        let mut lines = src
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with("//"));
        let mut pins = Vec::new();
        while let Some(line) = lines.next() {
            if line != "dependencies {" {
                ensure!(
                    !mentions(line, "dependencies"),
                    Reason::UnresolvedDependency
                );
                if let Some(from) = line.strip_prefix("apply from:") {
                    let from = quoted(from.trim()).context(Reason::UnresolvedDependency)?;
                    if !from.contains("/packages/flutter_tools/gradle/") {
                        // A script in the repository is read with the same rules.
                        let inside =
                            !from.starts_with('/') && local(self.file, &format!("./{from}"));
                        ensure!(depth < 4 && inside, Reason::UnresolvedDependency);
                        let script = Path::new(self.file).parent().unwrap().join(from);
                        let bytes = crate::evidence(&self.root.join(script), 1 << 20)
                            .context(Reason::UnresolvedDependency)?;
                        self.gradle_build(std::str::from_utf8(&bytes)?, depth + 1)?;
                    }
                }
                continue;
            }
            loop {
                let line = lines.next().context(Reason::ExtractionFailed)?;
                if line == "}" {
                    break;
                }
                match gradle_declaration(line, self.file.ends_with(".gradle")) {
                    Some(Some(pin)) => pins.push(pin),
                    Some(None) => {}
                    None => bail!(Reason::UnresolvedDependency),
                }
            }
        }
        for (module, version) in pins {
            self.pin("maven", module, version)?;
        }
        Ok(())
    }

    fn gradle(&mut self, data: &Value) -> Result<()> {
        if data.get("plugins").is_some() {
            self.unresolved();
        }
        let Some(libraries) = data.get("libraries") else {
            return Ok(());
        };
        for spec in libraries
            .as_object()
            .context(Reason::ExtractionFailed)?
            .values()
        {
            if let Some((name, version)) = spec.as_str().and_then(|s| s.rsplit_once(':')) {
                self.pin("maven", name, version)?;
            } else {
                let module = match (spec["group"].as_str(), spec["name"].as_str()) {
                    (Some(g), Some(n)) => format!("{g}:{n}"),
                    _ => spec["module"].as_str().unwrap_or_default().into(),
                };
                let version = &spec["version"];
                let version = version
                    .as_str()
                    .or_else(|| data["versions"][version["ref"].as_str()?].as_str())
                    .unwrap_or_default();
                self.pin("maven", &module, version)?;
            }
        }
        Ok(())
    }

    fn gemfile(&mut self, src: &str) -> Result<()> {
        let mut pins = Vec::new();
        for line in src.lines().map(str::trim) {
            if line.is_empty()
                || line.starts_with('#')
                || matches!(
                    line,
                    "source 'https://rubygems.org'" | "source \"https://rubygems.org\""
                )
            {
                continue;
            }
            if let Some((name, version)) = line.strip_prefix("gem ").and_then(|s| s.split_once(','))
                && let (Some(name), Some(version)) = (quoted(name.trim()), quoted(version.trim()))
            {
                pins.push((name, version));
            } else {
                return Err(Reason::UnresolvedDependency.into());
            }
        }
        for (name, version) in pins {
            self.pin("gem", name, version)?;
        }
        Ok(())
    }

    fn requirements(&mut self, src: &str) -> Result<()> {
        for line in src.replace("\\\n", " ").lines() {
            self.requirement(line)?;
        }
        Ok(())
    }

    fn requirement(&mut self, line: &str) -> Result<()> {
        {
            let line = line
                .split_once(" #")
                .map_or(line, |(l, _)| l)
                .split_once(" --hash")
                .map_or(line, |(l, _)| l)
                .trim();
            if line.is_empty() || line.starts_with('#') {
                return Ok(());
            }
            // A local project, usually `-e .`, is project code with its own manifest. pip resolves
            // the path from the working directory, so it must stay inside from the root too.
            let target = line
                .strip_prefix("--editable")
                .or_else(|| line.strip_prefix("-e"))
                .map_or(line, |rest| rest.trim_start_matches([' ', '=']));
            let path = target.split(['[', '#']).next().unwrap_or_default().trim();
            if local(self.file, path) && local("requirements.txt", path) {
                return Ok(());
            }
            let option = line.split([' ', '=']).next().unwrap_or_default();
            if matches!(
                option,
                "-r" | "--requirement"
                    | "-c"
                    | "--constraint"
                    | "--hash"
                    | "-i"
                    | "--index-url"
                    | "--extra-index-url"
                    | "--trusted-host"
                    | "--prefer-binary"
                    | "--only-binary"
                    | "--no-binary"
                    | "--pre"
            ) {
                return Ok(());
            }
            let requirement = line.split_once(';').map_or(line, |(r, _)| r).trim();
            match requirement.split_once("==") {
                Some((name, version)) if !line.starts_with('-') => {
                    let name = name.split_once('[').map_or(name, |(n, _)| n).trim();
                    self.pin("pypi", name, version.trim())?;
                }
                _ => self.unresolved(),
            }
        }
        Ok(())
    }

    fn inventory(&mut self, purl: String, name: &str, version: &str) -> Result<()> {
        self.reserve()?;
        self.scan.gap(self.file, Reason::UnsupportedInput);
        self.scan
            .inventory_only
            .entry(purl.clone())
            .or_insert_with(|| json!({"type":"library","name":name,"version":version,"purl":purl}));
        Ok(())
    }

    fn carton(&mut self, src: &str) -> Result<()> {
        let mut lines = src.lines();
        ensure!(
            lines.next() == Some("# carton snapshot format: version 1.0")
                && lines.next() == Some("DISTRIBUTIONS"),
            Reason::ExtractionFailed
        );
        let mut seen = false;
        for line in lines {
            if line.is_empty() || line.starts_with("    ") {
                continue;
            }
            if line
                .strip_prefix("  ")
                .map(|s| self.release(s))
                .transpose()?
                == Some(true)
            {
                seen = true;
            } else {
                self.unresolved();
            }
        }
        ensure!(seen, Reason::ExtractionFailed);
        Ok(())
    }

    fn release(&mut self, dist: &str) -> Result<bool> {
        let Some((name, version)) = dist.rsplit_once('-').filter(|(name, version)| {
            identifier(name)
                && identifier(version)
                && version
                    .trim_start_matches('v')
                    .starts_with(|c: char| c.is_ascii_digit())
        }) else {
            return Ok(false);
        };
        self.reserve()?;
        self.scan.perl = true;
        self.scan
            .cpan
            .entry((name.into(), version.into()))
            .or_default()
            .insert(self.file.into());
        Ok(true)
    }

    fn vcpkg(&mut self, src: &str) -> Result<()> {
        let mut seen = false;
        for block in src
            .replace("\r\n", "\n")
            .split("\n\n")
            .filter(|s| !s.trim().is_empty())
        {
            let field = |key| block.lines().find_map(|s| s.strip_prefix(key));
            if field("Feature: ").is_some() {
                continue;
            }
            let name = field("Package: ").unwrap_or_default();
            let version = field("Version: ").unwrap_or_default();
            let (version, port) = version
                .split_once('#')
                .unwrap_or((version, field("Port-Version: ").unwrap_or("0")));
            let triplet = field("Architecture: ").unwrap_or_default();
            if field("Status: ") == Some("install ok installed")
                && identifier(name)
                && identifier(version)
                && identifier(triplet)
                && port.bytes().all(|c| c.is_ascii_digit())
                && port.parse::<u32>().is_ok()
            {
                self.inventory(
                    format!("pkg:vcpkg/{name}@{version}?port_version={port}&triplet={triplet}"),
                    name,
                    version,
                )?;
                seen = true;
            } else {
                self.unresolved();
            }
        }
        ensure!(seen, Reason::ExtractionFailed);
        Ok(())
    }

    fn fisher(&mut self, src: &str) -> Result<()> {
        for line in src
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
        {
            if let Some((repo, version)) = line.split_once('@')
                && let Some((owner, name)) = repo.split_once('/')
                && identifier(owner)
                && identifier(name)
                && semver::Version::parse(version.strip_prefix('v').unwrap_or(version)).is_ok()
            {
                self.inventory(
                    format!("pkg:github/{}@{version}", repo.to_ascii_lowercase()),
                    repo,
                    version,
                )?;
            } else {
                self.unresolved();
            }
        }
        Ok(())
    }
}

#[test]
fn pnpm_importers_span_documents_and_stop_at_the_limit() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pnpm-lock.yaml");
    let lock = "---\nlockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    configDependencies: {}\n\npackages: {}\n\
                ---\nlockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    devDependencies:\n      a:\n        \
                specifier: ^1\n        version: 1.0.0\n\n  'examples/.test/app': {}\n\n  packages/b:\n    \
                dependencies: {}\n\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: x}\n";
    std::fs::write(&path, lock).unwrap();
    let (members, read) = pnpm_importers(&path, 1 << 20);
    assert_eq!(members, [".", ".", "examples/.test/app", "packages/b"]);
    assert_eq!(read, lock.len() as u64);
    let cut = lock.find("  packages/b").unwrap() as u64;
    assert_eq!(
        pnpm_importers(&path, cut).0,
        [".", ".", "examples/.test/app"]
    );
}

#[test]
fn gradle_lines() {
    let pin = |m, v| Some(Some((m, v)));
    assert_eq!(gradle_declaration("api 'a:b:1.0'", true), pin("a:b", "1.0"));
    assert_eq!(
        gradle_declaration("debugImplementation(\"a:b:1.0\")", false),
        pin("a:b", "1.0")
    );
    assert_eq!(
        gradle_declaration("classpath 'com.android.tools.build:gradle:7.3.0'", true),
        pin("com.android.tools.build:gradle", "7.3.0")
    );
    assert_eq!(
        gradle_declaration(
            "classpath \"org.jetbrains.kotlin:kotlin-gradle-plugin:$kotlin\"",
            true
        ),
        Some(None)
    );
    assert_eq!(
        gradle_declaration("implementation project(':core')", true),
        Some(None)
    );
    assert_eq!(
        gradle_declaration("implementation(project(\":core\"))", false),
        Some(None)
    );
    assert_eq!(gradle_declaration("api 'a:b:1.0'", false), None);
    assert_eq!(
        gradle_declaration("implementation files('x.jar')", true),
        None
    );
    assert_eq!(
        gradle_declaration("implementation platform('a:bom:1')", true),
        None
    );
    assert_eq!(gradle_declaration("Implementation 'a:b:1'", true), None);
    assert!(mentions("project.dependencies.add(x)", "dependencies"));
    assert!(!mentions("dependenciesInfo {", "dependencies"));
}
