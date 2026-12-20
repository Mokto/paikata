#[cfg(target_os = "linux")]
mod sandbox;

use crate::{Cli, Context, metrics, runner};
use anyhow::{Context as _, Result, ensure};
use clap::Args;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    env, fs,
    io::{self, BufRead, BufReader, Read, Write},
    os::{
        fd::{AsFd, OwnedFd},
        unix::net::UnixStream,
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitCode, Stdio},
    time::{Duration, Instant},
};

#[derive(Args)]
pub struct Worker {
    /// Trusted GitHub owner. Never mix tenants on one worker.
    owner: String,
    #[arg(long, default_value = "github.com", value_parser = runner::github_host)]
    github_host: String,
    /// Read-only directory of platform-supplied <id>.bundle and <id>.cdx.json files.
    #[arg(long)]
    bundles: PathBuf,
    /// Retire after this many requests, including failures.
    #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u32).range(1..))]
    max_jobs: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    id: String,
    repository: String,
    commit: Option<String>,
    diff_base: Option<String>,
    history_base: Option<String>,
    sbom_sha256: Option<String>,
}

#[derive(serde::Serialize, Deserialize)]
pub struct Completion {
    pub partial: bool,
    pub changes: bool,
    pub restart: bool,
    pub metrics: Option<metrics::Stats>,
    pub metrics_error: bool,
}

#[derive(Debug)]
pub(crate) struct Staged {
    pub file: tempfile::NamedTempFile,
    pub json_len: usize,
}

fn json_whitespace(bytes: &[u8]) -> bool {
    let other = |&b: &u8| !matches!(b, b' ' | b'\t' | b'\r' | b'\n');
    let (blocks, tail) = bytes.as_chunks::<64>();
    blocks
        .iter()
        .all(|block| block.iter().fold(0u8, |bad, b| bad | u8::from(other(b))) == 0)
        && !tail.iter().any(other)
}

pub(crate) fn stage_inventory(path: &Path, digest: &str) -> Result<Staged> {
    use sha2::{Digest, Sha256};
    let (source, size) = crate::file_size(path)?;
    ensure!(size > 0, crate::Reason::ExtractionFailed);
    ensure!(size <= 128 << 20, crate::Reason::ResourceLimit);
    let mut input = BufReader::with_capacity(256 << 10, source.take(size + 1));
    let mut file = tempfile::Builder::new().suffix(".cdx.json").tempfile()?;
    let mut hash = Sha256::new();
    let mut copied = 0;
    let mut json_len = 0;
    loop {
        let bytes = match input.fill_buf() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Ok([]) => break,
            result => result?,
        };
        let n = bytes.len();
        file.write_all(bytes)?;
        hash.update(bytes);
        copied += n;
        // Only the parser can skip trailing JSON whitespace. Exact comparisons need every byte.
        if !json_whitespace(bytes) {
            json_len = copied;
        }
        input.consume(n);
    }
    ensure!(
        copied as u64 == size && format!("{:x}", hash.finalize()) == digest,
        "inventory digest mismatch"
    );
    Ok(Staged { file, json_len })
}

#[test]
fn only_json_whitespace_can_be_skipped() {
    for i in [0, 63, 64, 128] {
        let mut bytes = [b' '; 129];
        for b in 0..=255 {
            bytes[i] = b;
            assert_eq!(json_whitespace(&bytes), matches!(b, 9 | 10 | 13 | 32));
        }
    }
}

#[test]
fn inventory_staging_verifies_the_private_copy() -> Result<()> {
    use sha2::{Digest, Sha256};
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("inventory");
    let mut bytes = vec![b' '; (512 << 10) + 1];
    bytes[..2].copy_from_slice(b"{}");
    let boundary = 256 << 10;
    bytes[boundary..boundary + 3].copy_from_slice(b"\t\r\n");
    let digest = format!("{:x}", Sha256::digest(&bytes));
    fs::write(&path, &bytes)?;
    let copy = stage_inventory(&path, &digest)?;
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&path, &link)?;
    assert!(stage_inventory(&link, &digest).is_err());
    fs::write(&path, b"{}")?;
    assert_eq!(fs::read(copy.file.path())?, bytes);
    assert!(copy.json_len < bytes.len());
    assert_eq!(bytes[..copy.json_len].trim_ascii_end(), b"{}");
    assert!(stage_inventory(&path, &digest).is_err());
    let file = fs::File::create(&path)?;
    for (size, reason) in [
        (0, crate::Reason::ExtractionFailed),
        ((128 << 20) + 1, crate::Reason::ResourceLimit),
    ] {
        file.set_len(size)?;
        let error = stage_inventory(&path, &digest).unwrap_err();
        assert_eq!(crate::Reason::classify(&error), reason);
    }
    Ok(())
}

struct Trivy {
    child: Child,
    socket: UnixStream,
    _scratch: tempfile::TempDir,
}

struct Engine {
    helper: Option<Trivy>,
    work: tempfile::TempDir,
    caches: [PathBuf; 2],
}

impl Drop for Trivy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn line(reader: &mut impl BufRead, max: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(max + 1).read_until(b'\n', &mut bytes)?;
    ensure!(
        bytes.is_empty() || bytes.pop() == Some(b'\n'),
        "invalid worker frame"
    );
    Ok(bytes)
}

const TRIVY_CACHE: &str = "TRIVY_CACHE_DIR";
const OSV_CACHE: &str = "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY";

fn prepare(cmd: &mut Command, work: &Path, read: &[&Path], write: &[&Path]) -> Result<()> {
    cmd.current_dir(work)
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("TMPDIR", work)
        .env("HOME", work);
    // Landlock hides the cgroup CPU quota from the job and its scanners.
    let cpus = crate::tool::parallelism().to_string();
    cmd.env("PAIKATA_WORKER_CPUS", &cpus)
        .env("GOMAXPROCS", cpus);
    for key in ["GOGC", "GOMEMLIMIT", "GOMAXPROCS"] {
        if let Some(value) = env::var_os(key) {
            cmd.env(key, value);
        }
    }
    #[cfg(target_os = "linux")]
    return sandbox::restrict(cmd, read, write);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (read, write);
        anyhow::bail!("worker requires Linux Landlock")
    }
}

impl Engine {
    fn new(bundles: &Path, out: &Path) -> Result<Self> {
        let work = tempfile::tempdir()?;
        let jobs = work.path().join("jobs");
        fs::create_dir(&jobs)?;
        let cache = |key| -> Result<PathBuf> {
            let path =
                PathBuf::from(env::var_os(key).context("worker needs prewarmed scanner caches")?)
                    .canonicalize()?;
            ensure!(
                path.is_dir()
                    && ![bundles, out, work.path()]
                        .iter()
                        .any(|p| p.starts_with(&path) || path.starts_with(p)),
                "keep job data separate from scanner caches"
            );
            Ok(path)
        };
        let caches = [cache(TRIVY_CACHE)?, cache(OSV_CACHE)?];
        // Landlock is enforced in pre_exec, not when constructing the ruleset.
        let mut probe = Command::new(env::current_exe()?);
        probe
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        prepare(&mut probe, work.path(), &[&caches[0], &caches[1]], &[&jobs])?;
        ensure!(probe.status()?.success(), "worker sandbox unavailable");
        Ok(Self {
            helper: None,
            work,
            caches,
        })
    }

    fn completion(
        &mut self,
        mut cmd: Command,
        bundle: bool,
        timeout: u64,
    ) -> Result<Option<Completion>> {
        if let Some(helper) = &mut self.helper
            && helper.child.try_wait()?.is_some()
        {
            self.helper = None;
        }
        let mut pending = None;
        if bundle {
            let socket = if let Some(helper) = &self.helper {
                &helper.socket
            } else {
                &pending.insert(UnixStream::pair()?).0
            };
            cmd.stdin(OwnedFd::from(socket.try_clone()?));
        }
        let (control, child) = UnixStream::pair()?;
        let mut job = cmd.stdout(OwnedFd::from(child)).spawn()?;
        drop(cmd);
        let response = (|| -> Result<Completion> {
            let mut reader = BufReader::new(control);
            while bundle && reader.fill_buf()?.starts_with(b"?") {
                reader.consume(1);
                if let Some((socket, peer)) = pending.take() {
                    self.helper = Some(Trivy::start(timeout, self, socket, peer)?);
                }
                reader.get_mut().write_all(b"+")?;
            }
            Ok(serde_json::from_reader(reader)?)
        })();
        let status = job.wait()?;
        Ok(response.ok().filter(|_| status.success()))
    }
}

impl Trivy {
    fn start(timeout: u64, engine: &Engine, socket: UnixStream, peer: UnixStream) -> Result<Self> {
        let scratch = tempfile::tempdir_in(engine.work.path())?;
        let jobs = engine.work.path().join("jobs");
        socket.set_read_timeout(Some(Duration::from_secs(timeout)))?;
        socket.set_write_timeout(Some(Duration::from_secs(timeout)))?;
        let mut cmd = Command::new("/usr/local/bin/paikata-trivy");
        prepare(
            &mut cmd,
            scratch.path(),
            &[&jobs, &engine.caches[0]],
            &[scratch.path()],
        )?;
        cmd.env(TRIVY_CACHE, &engine.caches[0]);
        crate::deps::tune_go(&mut cmd);
        let child = cmd
            .stdin(OwnedFd::from(peer.try_clone()?))
            .stderr(Stdio::null())
            .stdout(OwnedFd::from(peer))
            .spawn()?;
        drop(cmd);
        let helper = Self {
            child,
            socket,
            _scratch: scratch,
        };
        ensure!(
            line(&mut BufReader::new(&helper.socket), 64)? == br#""ready""#,
            "Trivy initialization failed"
        );
        Ok(helper)
    }
}

pub fn config(ctx: &Context, skip: &[String]) -> Result<Value> {
    // Wait on the control channel until the parent has consumed the helper's readiness frame.
    let mut control = UnixStream::from(io::stdout().as_fd().try_clone_to_owned()?);
    control.write_all(b"?")?;
    let mut ack = [0];
    control.read_exact(&mut ack)?;
    ensure!(ack == *b"+", "configuration helper unavailable");
    let mut socket = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
    writeln!(socket, "{}", json!({"root": ctx.input, "skip": skip}))?;
    let data = line(&mut BufReader::new(socket), 64 * 1024 * 1024)?;
    Ok(serde_json::from_slice(&data)?)
}

impl Worker {
    fn run(
        &self,
        cli: &Cli,
        engine: &mut Engine,
        req: &Request,
        inputs: &Path,
        dest: &Path,
        totals: &mut metrics::Worker,
    ) -> Result<(&'static str, bool)> {
        let mut cmd = Command::new(env::current_exe()?);
        let input = match (&req.commit, &req.sbom_sha256) {
            (Some(commit), None) if runner::valid_commit(commit) => {
                let bundle = inputs.join(format!("{}.bundle", req.id));
                cmd.args([
                    "run",
                    &req.repository,
                    commit,
                    "--github-host",
                    &self.github_host,
                    "--warm-config",
                    "--bundle",
                ])
                .arg(&bundle);
                if let Some(base) = &req.diff_base {
                    if !runner::valid_commit(base) {
                        return Ok(("failed", false));
                    }
                    cmd.arg("--diff-base").arg(base);
                }
                if let Some(base) = &req.history_base {
                    if req.diff_base.is_some() || !runner::valid_commit(base) {
                        return Ok(("failed", false));
                    }
                    cmd.arg("--history-base").arg(base);
                }
                bundle
            }
            (None, Some(digest))
                if req.diff_base.is_none()
                    && req.history_base.is_none()
                    && digest.len() == 64
                    && digest.bytes().all(|b| b.is_ascii_hexdigit()) =>
            {
                let inventory = inputs.join(format!("{}.cdx.json", req.id));
                cmd.stdin(Stdio::null())
                    .arg("sbom")
                    .arg(&inventory)
                    .arg("--target")
                    .arg(runner::target(&self.github_host, &req.repository))
                    .arg("--worker-sha256")
                    .arg(digest.to_ascii_lowercase());
                inventory
            }
            _ => return Ok(("failed", false)),
        };
        if !req
            .repository
            .split_once('/')
            .is_some_and(|(owner, _)| owner == self.owner)
            || !runner::valid_repository(&req.repository)
            || !input.symlink_metadata().is_ok_and(|m| m.is_file())
            || fs::create_dir(dest).is_err()
        {
            return Ok(("failed", false));
        }
        let work = tempfile::tempdir_in(engine.work.path().join("jobs"))?;
        let [trivy, osv] = &engine.caches;
        prepare(
            &mut cmd,
            work.path(),
            &[&input, trivy, osv],
            &[work.path(), dest],
        )?;
        cmd.env(TRIVY_CACHE, trivy)
            .env(OSV_CACHE, osv)
            .stderr(Stdio::null())
            .arg("--offline")
            .arg("--out")
            .arg(dest)
            .arg("--timeout")
            .arg(cli.timeout.to_string());
        if cli.ignore_unfixed {
            cmd.arg("--ignore-unfixed");
        }
        if cli.metrics {
            cmd.arg("--metrics");
        }
        let monitor = cli.metrics.then(metrics::Monitor::start).flatten();
        let result = engine.completion(cmd, req.commit.is_some(), cli.timeout)?;
        let memory = monitor.map(metrics::Monitor::stop);
        work.close()?;
        let Some(done) = result else {
            fs::remove_dir_all(dest)?;
            return Ok(("failed", req.commit.is_some()));
        };
        if done.metrics_error {
            eprintln!("could not write job metrics");
        }
        if let Some(mut stats) = done.metrics {
            if let Some(memory) = memory {
                stats.memory = Some(memory);
                if !done.metrics_error
                    && metrics::write_job_memory(&dest.join("metrics.prom"), memory).is_err()
                {
                    eprintln!("could not write job memory metrics");
                }
            }
            totals.add(stats);
        }
        Ok((
            if done.partial {
                "partial"
            } else if done.changes {
                "changes"
            } else {
                "complete"
            },
            done.restart,
        ))
    }

    pub fn serve(&self, cli: &Cli) -> Result<ExitCode> {
        ensure!(runner::valid_owner(&self.owner), "invalid owner");
        ensure!(
            cli.timeout > 0 && cli.target.is_none() && cli.fail_on.is_none() && !cli.enrich,
            "invalid worker options"
        );
        let bundles = self.bundles.canonicalize()?;
        ensure!(bundles.is_dir(), "expected bundle directory");
        fs::create_dir_all(&cli.out)?;
        let out = cli.out.canonicalize()?;
        ensure!(
            !bundles.starts_with("/usr")
                && !out.starts_with("/usr")
                && !env::temp_dir().canonicalize()?.starts_with("/usr"),
            "keep worker data outside /usr"
        );
        let mut engine = Engine::new(&bundles, &out)?;
        let mut totals = metrics::Worker::default();
        if cli.metrics {
            totals.publish(&out)?;
        }
        let mut input = io::stdin().lock();
        let mut output = io::stdout().lock();
        writeln!(output, "{{\"ready\":true}}")?;
        output.flush()?;
        for _ in 0..self.max_jobs {
            if input.fill_buf()?.is_empty() {
                break;
            }
            let bytes = line(&mut input, 4096)?;
            let start_job = Instant::now();
            let request = serde_json::from_slice::<Request>(&bytes).ok().filter(|r| {
                (1..=96).contains(&r.id.len())
                    && r.id
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
            });
            let (status, restart) = if let Some(req) = &request {
                self.run(
                    cli,
                    &mut engine,
                    req,
                    &bundles,
                    &out.join(&req.id),
                    &mut totals,
                )?
            } else {
                ("failed", false)
            };
            if restart {
                engine.helper = None;
            }
            if cli.metrics {
                totals.observe(status, start_job.elapsed());
                if totals.publish(&out).is_err() {
                    eprintln!("could not update worker metrics");
                }
            }
            writeln!(
                output,
                "{}",
                json!({"id":request.map(|r|r.id),"status":status})
            )?;
            output.flush()?;
        }
        Ok(ExitCode::SUCCESS)
    }
}
