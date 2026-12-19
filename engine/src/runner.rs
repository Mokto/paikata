mod bundle;
mod fetch;

use crate::{Cli, tool};
use anyhow::{Context as _, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use clap::Args;
use serde::Serialize;
use std::{
    env, fs,
    io::{self, BufRead, Read},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};
use tempfile::TempDir;

#[derive(Args, Clone, Serialize)]
pub struct Source {
    /// Trusted GitHub HTTPS hostname, without a scheme, port or path.
    #[arg(long = "github-host", default_value = "github.com", value_parser = github_host)]
    #[serde(skip_serializing_if = "is_github_com")]
    pub host: String,
    /// GitHub owner/repository, not a URL.
    pub repository: String,
    /// Full commit SHA, not a mutable branch or tag.
    pub commit: String,
}

#[derive(Args)]
pub struct Job {
    #[command(flatten)]
    pub source: Source,
    /// Select checks from the changes since the merge base with this full commit SHA.
    #[arg(long)]
    pub diff_base: Option<String>,
    /// Scan Git history only for commits added since this full commit SHA, which an earlier scan covered.
    /// The whole tree is still scanned. History covers every commit when the SHA is not an ancestor of
    /// the scanned commit or a shallow boundary lies among the added commits.
    #[arg(long, conflicts_with = "diff_base")]
    pub history_base: Option<String>,
    /// Read a repository-scoped GitHub installation token from stdin.
    #[arg(long, required_unless_present="bundle", conflicts_with_all=["bundle","offline"])]
    token_stdin: bool,
    /// PEM CA bundle for the GitHub fetch only.
    #[arg(long, requires = "token_stdin", value_name = "FILE")]
    github_ca_cert: Option<PathBuf>,
    /// Use a self-contained Git bundle supplied by the platform instead of contacting GitHub.
    #[arg(long)]
    bundle: Option<PathBuf>,
    #[arg(long, hide = true, requires = "bundle")]
    pub warm_config: bool,
}

pub(crate) fn git(dir: &Path) -> Command {
    let mut cmd = tool::binary("git");
    cmd.current_dir(dir)
        .env_clear()
        .env("PATH", env::var_os("PATH").unwrap_or_default())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ALLOW_PROTOCOL", "https")
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.symlinks=false",
        ]);
    cmd
}

fn is_github_com(host: &str) -> bool {
    host == "github.com"
}

pub fn github_host(value: &str) -> Result<String, &'static str> {
    let host = value.to_ascii_lowercase();
    let valid = host.len() <= 253
        && host.contains('.')
        && !host.ends_with(".localhost")
        && host
            .rsplit('.')
            .next()
            .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_alphabetic()))
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if !valid {
        return Err("expected a fully qualified GitHub DNS hostname");
    }
    Ok(host)
}

#[test]
fn rejects_ambiguous_github_hosts() {
    for value in [
        "",
        "https://git.example",
        "git.example:443",
        "git.example/org",
        "git.example@other.example",
        "git.example?x",
        "git.example#x",
        "git.example.",
        "git..example",
        "-git.example",
        "git-.example",
        "*.ghe.com",
        "127.0.0.1",
        "[::1]",
        "localhost",
        "git.localhost",
        "git.example\n",
    ] {
        assert!(github_host(value).is_err(), "{value:?}");
    }
}

pub fn target(host: &str, repository: &str) -> String {
    if is_github_com(host) {
        repository.to_owned()
    } else {
        format!("{host}/{repository}")
    }
}

pub fn valid_owner(owner: &str) -> bool {
    !owner.is_empty()
        && owner.len() <= 39
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

pub fn valid_commit(commit: &str) -> bool {
    commit.len() == 40 && commit.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn valid_repository(name: &str) -> bool {
    name.split_once('/').is_some_and(|(owner, repo)| {
        valid_owner(owner)
            && !matches!(repo, "" | "." | "..")
            && repo.len() <= 100
            && repo
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    })
}

#[derive(Serialize)]
pub struct Changes {
    pub base: String,
    pub merge_base: String,
    pub files: usize,
    pub full: Vec<&'static str>,
}

pub struct Diff {
    /// Added or modified regular files at their original paths.
    pub tree: TempDir,
    /// Empty files at removed paths, for name-based discovery.
    pub removed: TempDir,
    /// Each changed path and whether it was or is executable.
    pub paths: Vec<(String, bool)>,
    pub custom_ignore: bool,
    pub changes: Changes,
}

/// Resolves the unique merge base. In a shallow checkout no boundary may lie above it, so every commit
/// that either side added since the merge base is present and the result matches the full history.
pub fn merge_base(root: &Path, base: &str, timeout: u64) -> Result<String> {
    let start = Instant::now();
    let repo = gix::open_opts(root, gix::open::Options::isolated())?;
    let head = repo.head_id()?.detach();
    let base = gix::ObjectId::from_hex(base.as_bytes())?;
    let boundary = repo.shallow_commits()?;
    let timeout = Duration::from_secs(timeout);
    // Children precede parents: the first intersection on each path is a merge base.
    const HEAD: u8 = 1;
    const BASE: u8 = 2;
    const BELOW_MERGE: u8 = 4;
    let mut sides = std::collections::HashMap::from([(head, HEAD)]);
    *sides.entry(base).or_default() |= BASE;
    let mut common = None;
    for info in repo
        .rev_walk([head, base])
        .sorting(gix::revision::walk::Sorting::TopoOrder)
        .selected(|_| start.elapsed() < timeout)?
    {
        ensure!(start.elapsed() < timeout, crate::Reason::Timeout);
        let info = info?;
        let mut flags = sides.remove(&info.id).context("invalid history")?;
        if flags == HEAD | BASE {
            ensure!(common.replace(info.id).is_none(), "ambiguous merge base");
            flags = BELOW_MERGE;
        }
        ensure!(
            flags & BELOW_MERGE != 0
                || boundary
                    .as_ref()
                    .is_none_or(|b| b.binary_search(&info.id).is_err()),
            "shallow history"
        );
        for parent in info.parent_ids {
            *sides.entry(parent).or_default() |= flags;
        }
    }
    ensure!(start.elapsed() < timeout, crate::Reason::Timeout);
    ensure!(sides.is_empty(), "missing history");
    Ok(common.context("missing merge base")?.to_string())
}

/// The base itself when every commit reachable from HEAD but not from it is present, so history since it
/// is complete. A merged branch forked before the base counts, because only reachability decides.
pub fn history_base(root: &Path, base: &str, timeout: u64) -> Result<String> {
    ensure!(valid_commit(base), "expected full base SHA");
    ensure!(
        merge_base(root, base, timeout)? == base,
        "base is not an ancestor"
    );
    Ok(base.to_owned())
}

pub fn changes(root: &Path, base: &str, merge_base: &str, timeout: u64) -> Result<Diff> {
    use gix::object::tree::diff::Change;
    use std::ops::ControlFlow;

    let start = Instant::now();
    let repo = gix::open_opts(root, gix::open::Options::isolated())?;
    let old = repo
        .find_commit(gix::ObjectId::from_hex(merge_base.as_bytes())?)?
        .tree()?;
    let head = repo.head_tree()?;
    let mut rows = Vec::new();
    let timeout = Duration::from_secs(timeout);
    let mut bytes = 0;
    let mut complete = true;
    old.changes()?
        .options(|o| {
            o.track_path().track_rewrites(None);
        })
        .for_each_to_obtain_tree(&head, |change| {
            if start.elapsed() >= timeout {
                return Ok(ControlFlow::Break(()));
            }
            let mode = change.entry_mode();
            let previous = match change {
                Change::Modification {
                    previous_entry_mode,
                    ..
                } => previous_entry_mode,
                _ => mode,
            };
            let name = change.location();
            if mode.is_tree() && previous.is_tree() {
                return Ok(ControlFlow::Continue(()));
            }
            // Preserve git diff --raw -z's 1 MiB budget, including disambiguated object IDs.
            let old_len = match change {
                Change::Modification { previous_id, .. } => previous_id.shorten()?.hex_len(),
                _ => 7,
            };
            bytes += name.len() + 20 + old_len + change.id().shorten()?.hex_len();
            if !mode.is_blob() || !previous.is_blob() || bytes > 1 << 20 {
                complete = false;
                return Ok(ControlFlow::Break(()));
            }
            rows.push((
                name.to_vec(),
                mode.is_executable() || previous.is_executable(),
                matches!(change, Change::Deletion { .. }),
            ));
            Ok(ControlFlow::Continue(()))
        })?;
    ensure!(start.elapsed() < timeout, crate::Reason::Timeout);
    ensure!(complete, "unsupported diff");
    rows.sort_unstable();
    let tree = tempfile::tempdir()?;
    let removed = tempfile::tempdir()?;
    let mut paths = Vec::new();
    let mut files = 0;
    for (name, executable, deleted) in rows {
        ensure!(start.elapsed() < timeout, crate::Reason::Timeout);
        let name = String::from_utf8(name)?;
        let path = Path::new(&name);
        ensure!(
            path.components()
                .all(|c| matches!(c, std::path::Component::Normal(_))),
            "invalid path"
        );
        let dest = if deleted { removed.path() } else { tree.path() }.join(path);
        fs::create_dir_all(dest.parent().unwrap())?;
        if deleted {
            fs::File::create(dest)?;
        } else {
            files += 1;
            ensure!(files <= 1024, "large diff");
            fs::hard_link(root.join(path), dest)?;
        }
        paths.push((name, executable));
    }
    let index = repo.open_index()?;
    let custom_ignore = index.entries().iter().any(|entry| {
        let path: &[u8] = entry.path(&index);
        matches!(
            path.rsplit(|&b| b == b'/').next(),
            Some(b".semgrepignore" | b".opengrepignore")
        )
    });
    ensure!(start.elapsed() < timeout, crate::Reason::Timeout);
    Ok(Diff {
        tree,
        removed,
        paths,
        custom_ignore,
        changes: Changes {
            base: base.to_owned(),
            merge_base: merge_base.to_owned(),
            files,
            full: Vec::new(),
        },
    })
}

impl Job {
    pub(crate) fn native_checkout(&self) -> bool {
        env::var_os("GIT_BIN").is_none()
    }

    pub fn checkout(&self, cli: &Cli) -> Result<TempDir> {
        let Source {
            host,
            repository,
            commit,
        } = &self.source;
        ensure!(valid_repository(repository), "expected owner/repository");
        ensure!(valid_commit(commit), "expected full commit SHA");
        ensure!(
            self.diff_base.as_deref().is_none_or(valid_commit),
            "expected full base SHA"
        );
        ensure!(
            self.history_base.as_deref().is_none_or(valid_commit),
            "expected full history base SHA"
        );
        fs::create_dir_all(&cli.out)?;
        ensure!(
            fs::read_dir(&cli.out)?.next().is_none(),
            "run requires a fresh output directory"
        );

        let work = tempfile::Builder::new()
            .prefix("paikata-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let dir = work.path();
        let mut line = String::new();
        if self.bundle.is_none() {
            ensure!(
                self.token_stdin && !cli.offline,
                "expected bundle or GitHub token"
            );
            io::stdin().lock().take(4097).read_line(&mut line)?;
            let token = line.trim_end();
            ensure!(
                line.len() <= 4096
                    && !token.is_empty()
                    && token.bytes().all(|b| b.is_ascii_graphic()),
                "invalid GitHub token"
            );
        }
        let token = line.trim_end();
        if self.native_checkout() {
            let input = match &self.bundle {
                Some(path) => bundle::Input::Bundle(path),
                None => bundle::Input::Fetch(
                    fetch::pack(self, token, cli.timeout)?,
                    self.diff_base.as_deref().or(self.history_base.as_deref()),
                ),
            };
            bundle::checkout(dir, input, commit, cli.timeout)?;
            return Ok(work);
        }
        tool::run(
            git(dir).args(["init", "--quiet", "--template="]),
            cli.timeout,
            &[0],
        )
        .context("git init failed")?;
        if let Some(path) = &self.bundle {
            ensure!(path.is_file(), "expected a Git bundle");
            let path = path.canonicalize()?;
            let mut heads = String::new();
            tool::run(
                git(dir).args(["bundle", "unbundle"]).arg(&path),
                cli.timeout,
                &[0],
            )
            .context("bundle import failed")?
            .read_to_string(&mut heads)?;
            // A bundle made from a shallow fetch names each boundary commit, whose parents it omits.
            let shallow: String = heads
                .lines()
                .filter_map(|line| line.split_once(" refs/shallow/"))
                .filter(|(commit, name)| commit == name && valid_commit(commit))
                .map(|(commit, _)| format!("{commit}\n"))
                .collect();
            if !shallow.is_empty() {
                fs::write(dir.join(".git/shallow"), shallow)?;
            }
        } else {
            let mut fetch = git(dir);
            if let Some(cert) = &self.github_ca_cert {
                ensure!(cert.is_file(), "expected a GitHub CA file");
                fetch.env("GIT_SSL_CAINFO", cert.canonicalize()?);
            }
            let auth = STANDARD.encode(format!("x-access-token:{token}"));
            fetch
                .env("PAIKATA_AUTH", format!("Authorization: Basic {auth}"))
                .arg(format!(
                    "--config-env=http.https://{host}/.extraHeader=PAIKATA_AUTH"
                ))
                .args([
                    "-c",
                    "http.sslVerify=true",
                    "-c",
                    "http.followRedirects=false",
                    "-c",
                    "fetch.fsckObjects=true",
                    "fetch",
                    "--quiet",
                    "--no-tags",
                    "--no-recurse-submodules",
                    "--no-write-fetch-head",
                ])
                .arg(format!("https://{host}/{repository}.git"))
                .arg(commit);
            if let Some(base) = self.diff_base.as_ref().or(self.history_base.as_ref()) {
                fetch.arg(base);
            }
            tool::run(&mut fetch, cli.timeout, &[0]).context("GitHub fetch failed")?;
        }
        tool::run(
            git(dir).args([
                "checkout",
                "--quiet",
                "--detach",
                "--no-recurse-submodules",
                commit,
            ]),
            cli.timeout,
            &[0],
        )
        .context("commit checkout failed")?;
        let mut head = String::new();
        tool::run(
            git(dir).args(["rev-parse", "--verify", "HEAD"]),
            cli.timeout,
            &[0],
        )?
        .read_to_string(&mut head)?;
        ensure!(
            head.trim().eq_ignore_ascii_case(commit),
            "unexpected checkout revision"
        );
        Ok(work)
    }
}

#[test]
fn shallow_boundary_inside_the_pull_request_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let (src, dst) = (dir.path().join("src"), dir.path().join("dst"));
    let run = |cwd: &Path, args: &[&str]| {
        let out = Command::new("git")
            .current_dir(cwd)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["-c", "user.name=a", "-c", "user.email=a@example.invalid"])
            .args(["-c", "protocol.file.allow=always"])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}");
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    fs::create_dir_all(&src).unwrap();
    let commit = |name: &str| {
        fs::write(src.join(name), name).unwrap();
        run(&src, &["add", name]);
        run(&src, &["commit", "-qm", name]);
        run(&src, &["rev-parse", "HEAD"])
    };
    run(&src, &["init", "-q", "-b", "main"]);
    commit("root");
    // A side branch the pull request merges, three commits deep.
    run(&src, &["checkout", "-qb", "side"]);
    for name in ["x1", "x2", "x3"] {
        commit(name);
    }
    run(&src, &["checkout", "-q", "main"]);
    let ancestor = commit("ancestor");
    let base = commit("base");
    run(&src, &["checkout", "-qb", "pr", &ancestor]);
    commit("change");
    run(&src, &["merge", "-q", "--no-edit", "side"]);
    let url = format!("file://{}", src.display());
    run(dir.path(), &["init", "-q", "dst"]);
    let fetch = |depth: &str| {
        run(
            &dst,
            &[
                "fetch",
                "-q",
                depth,
                &url,
                "pr:refs/heads/pr",
                "main:refs/heads/main",
            ],
        );
        run(&dst, &["checkout", "-q", "--detach", "pr"]);
        merge_base(&dst, &base, 30)
    };
    // The merge base is found, but x1 sits below the boundary at x2.
    assert_eq!(
        fetch("--depth=3").unwrap_err().to_string(),
        "shallow history"
    );
    assert_eq!(fetch("--deepen=2").unwrap(), ancestor);
    let merge = |a: &str, b: &str| {
        run(
            &src,
            &[
                "commit-tree",
                "HEAD^{tree}",
                "-p",
                a,
                "-p",
                b,
                "-m",
                "merge",
            ],
        )
    };
    let left = merge("pr", "main");
    let right = merge("main", "pr");
    run(&src, &["checkout", "-q", "--detach", &left]);
    assert_eq!(
        run(&src, &["merge-base", "--all", &right, "HEAD"])
            .lines()
            .count(),
        2
    );
    assert_eq!(
        merge_base(&src, &right, 30).unwrap_err().to_string(),
        "ambiguous merge base"
    );
}
