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
};
use tempfile::TempDir;

#[derive(Args, Clone, Serialize)]
pub struct Source {
    /// GitHub owner/repository, not a URL.
    pub repository: String,
    /// Full commit SHA, not a mutable branch or tag.
    pub commit: String,
}

#[derive(Args)]
pub struct Job {
    #[command(flatten)]
    pub source: Source,
    /// Read a repository-scoped GitHub installation token from stdin.
    #[arg(long, required_unless_present="bundle", conflicts_with_all=["bundle","offline"])]
    token_stdin: bool,
    /// Use a self-contained Git bundle supplied by the platform instead of contacting GitHub.
    #[arg(long)]
    bundle: Option<PathBuf>,
}

fn git(dir: &Path) -> Command {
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

fn valid_repository(name: &str) -> bool {
    name.split_once('/').is_some_and(|(owner, repo)| {
        !owner.is_empty()
            && owner.len() <= 39
            && owner
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !matches!(repo, "" | "." | "..")
            && repo.len() <= 100
            && repo
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    })
}

impl Job {
    pub fn checkout(&self, cli: &Cli) -> Result<TempDir> {
        let Source { repository, commit } = &self.source;
        ensure!(valid_repository(repository), "expected owner/repository");
        ensure!(
            commit.len() == 40 && commit.bytes().all(|b| b.is_ascii_hexdigit()),
            "expected full commit SHA"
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
        tool::run(
            git(dir).args(["init", "--quiet", "--template="]),
            cli.timeout,
            &[0],
        )
        .context("git init failed")?;
        if let Some(path) = &self.bundle {
            ensure!(path.is_file(), "expected a Git bundle");
            tool::run(
                git(dir)
                    .args(["bundle", "unbundle"])
                    .arg(path.canonicalize()?),
                cli.timeout,
                &[0],
            )
            .context("bundle import failed")?;
        } else {
            ensure!(
                self.token_stdin && !cli.offline,
                "expected bundle or GitHub token"
            );
            let mut line = String::new();
            io::stdin().lock().take(4097).read_line(&mut line)?;
            let token = line.trim_end();
            ensure!(
                line.len() <= 4096
                    && !token.is_empty()
                    && token.bytes().all(|b| b.is_ascii_graphic()),
                "invalid GitHub token"
            );
            let auth = STANDARD.encode(format!("x-access-token:{token}"));
            let mut fetch = git(dir);
            fetch
                .env("PAIKATA_AUTH", format!("Authorization: Basic {auth}"))
                .args([
                    "--config-env=http.extraHeader=PAIKATA_AUTH",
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
                .arg(format!("https://github.com/{repository}.git"))
                .arg(commit);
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
