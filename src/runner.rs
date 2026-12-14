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
    /// Trusted GitHub HTTPS hostname, without a scheme, port or path.
    #[arg(long = "github-host", default_value = "github.com", value_parser = github_host)]
    #[serde(skip_serializing_if = "is_github_com")]
    host: String,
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
    /// PEM CA bundle for the GitHub fetch only.
    #[arg(long, requires = "token_stdin", value_name = "FILE")]
    github_ca_cert: Option<PathBuf>,
    /// Use a self-contained Git bundle supplied by the platform instead of contacting GitHub.
    #[arg(long)]
    bundle: Option<PathBuf>,
    #[arg(long, hide = true, requires = "bundle")]
    pub warm_config: bool,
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

impl Source {
    pub fn target(&self) -> String {
        if is_github_com(&self.host) {
            self.repository.clone()
        } else {
            format!("{}/{}", self.host, self.repository)
        }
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

impl Job {
    pub fn checkout(&self, cli: &Cli) -> Result<TempDir> {
        let Source {
            host,
            repository,
            commit,
        } = &self.source;
        ensure!(valid_repository(repository), "expected owner/repository");
        ensure!(valid_commit(commit), "expected full commit SHA");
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
            let mut fetch = git(dir);
            if let Some(cert) = &self.github_ca_cert {
                ensure!(cert.is_file(), "expected a GitHub CA file");
                fetch.env("GIT_SSL_CAINFO", cert.canonicalize()?);
            }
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
