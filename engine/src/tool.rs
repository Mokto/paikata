use crate::Reason;
use anyhow::{Result, bail, ensure};
use serde_json::Value;
use std::{
    env,
    io::{BufReader, BufWriter, Read, Seek, Write},
    os::unix::process::CommandExt,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

pub fn parallelism() -> usize {
    env::var("PAIKATA_WORKER_CPUS")
        .ok()
        .and_then(|n| n.parse().ok())
        .or_else(|| std::thread::available_parallelism().ok())
        .unwrap_or(std::num::NonZeroUsize::MIN)
        .get()
}

pub fn binary(name: &str) -> Command {
    let var = format!(
        "{}_BIN",
        name.trim_end_matches(".sh")
            .to_uppercase()
            .replace('-', "_")
    );
    let mut cmd = Command::new(env::var_os(var).unwrap_or_else(|| name.into()));
    cmd.stdin(Stdio::null()).stderr(Stdio::null());
    cmd
}

#[cfg(target_os = "linux")]
fn wait_for_exit(pid: u32, timeout: Duration) {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let Ok(ms) = i32::try_from(timeout.as_millis()) else {
        return;
    };
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        return;
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    let mut event = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // try_wait below also handles interrupted polls and kernels without pidfds.
    unsafe { libc::poll(&mut event, 1, ms) };
}

pub fn run(cmd: &mut Command, seconds: u64, codes: &[i32]) -> Result<std::fs::File> {
    Ok(run_status(cmd, seconds, codes)?.0)
}

pub fn run_status(cmd: &mut Command, seconds: u64, codes: &[i32]) -> Result<(std::fs::File, i32)> {
    let mut output = tempfile::tempfile()?;
    let mut child = cmd
        .process_group(0)
        .stdout(output.try_clone()?)
        .spawn()
        .map_err(|error| {
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
            ) {
                anyhow::Error::new(Reason::ToolUnavailable)
            } else {
                error.into()
            }
        })?;
    let start = Instant::now();
    let timeout = Duration::from_secs(seconds);
    #[cfg(target_os = "linux")]
    wait_for_exit(child.id(), timeout);
    let mut delay = Duration::from_millis(1);
    loop {
        if let Some(status) = child.try_wait()? {
            let code = status
                .code()
                .ok_or_else(|| anyhow::anyhow!("scanner terminated"))?;
            ensure!(codes.contains(&code), "scanner failed");
            output.rewind()?;
            return Ok((output, code));
        }
        let remaining = timeout.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            // Kill the wrapper and its descendants (notably Java and git) before reaping the leader.
            unsafe {
                libc::kill(-(child.id() as i32), libc::SIGKILL);
            }
            child.wait()?;
            bail!(Reason::Timeout)
        }
        std::thread::sleep(delay.min(remaining));
        delay = (delay * 2).min(Duration::from_millis(50));
    }
}

pub fn write_input(file: impl Write, data: &impl serde::Serialize) -> Result<()> {
    let mut writer = BufWriter::new(file);
    serde_json::to_writer(&mut writer, data)?;
    writer.flush()?;
    Ok(())
}

pub fn diagnose(mut errors: std::fs::File) -> Result<Option<Reason>> {
    if errors.metadata()?.len() == 0 {
        return Ok(None);
    }
    errors.rewind()?;
    let mut bytes = Vec::new();
    errors.take(64 * 1024).read_to_end(&mut bytes)?;
    Ok(diagnose_text(&String::from_utf8_lossy(&bytes)))
}

pub fn diagnose_text(text: &str) -> Option<Reason> {
    let text = text.to_ascii_lowercase();
    // OSV publishes no offline database for Git commits. The caller reports each Git-sourced
    // package as a gap, so the missing database alone is not missing advisory data.
    let text: String = text
        .lines()
        .filter(|line| !line.contains("could not load db for git ecosystem"))
        .flat_map(|line| [line, "\n"])
        .collect();
    if text.trim().is_empty() {
        return None;
    }
    let mentions = |markers: &[&str]| markers.iter().any(|marker| text.contains(marker));
    Some(if mentions(&["context deadline exceeded", "timed out"]) {
        Reason::Timeout
    } else if mentions(&[
        "out of memory",
        "no space left on device",
        "too many open files",
        "cannot allocate memory",
    ]) {
        Reason::ResourceLimit
    } else if mentions(&[
        "could not load db for",
        "no offline version of the osv database",
        "unable to fetch osv database",
        "failed to download vulnerability db",
        "cannot skip downloading db",
        "--skip-db-update cannot be specified on the first run",
        "--skip-java-db-update cannot be specified on the first run",
        "failed to initialize vulnerability db",
        "failed to open db",
    ]) {
        Reason::MissingAdvisoryData
    } else if mentions(&[
        "unsupported ecosystem",
        "unsupported format",
        "unsupported input",
    ]) {
        Reason::UnsupportedInput
    } else if mentions(&[
        "extractor",
        "failed to extract",
        "failed to parse",
        "error parsing",
        "failed to decode",
    ]) {
        Reason::ExtractionFailed
    } else {
        Reason::InternalError
    })
}

pub fn json<T: serde::de::DeserializeOwned>(
    cmd: &mut Command,
    seconds: u64,
    codes: &[i32],
) -> Result<T> {
    Ok(json_status(cmd, seconds, codes)?.0)
}

pub fn advisory_json<T: serde::de::DeserializeOwned>(cmd: &mut Command, seconds: u64) -> Result<T> {
    let errors = tempfile::tempfile()?;
    cmd.stderr(errors.try_clone()?);
    match json_status(cmd, seconds, &[0]) {
        Ok((data, _)) => Ok(data),
        Err(error) if Reason::classify(&error) == Reason::InternalError => {
            Err(diagnose(errors)?.unwrap_or(Reason::InternalError).into())
        }
        Err(error) => Err(error),
    }
}

pub fn json_status<T: serde::de::DeserializeOwned>(
    cmd: &mut Command,
    seconds: u64,
    codes: &[i32],
) -> Result<(T, i32)> {
    let dir = tempfile::tempdir()?;
    let (mut output, code) = run_status(cmd.current_dir(dir.path()), seconds, codes)?;
    let len = output.metadata()?.len();
    let value = if len <= 16 * 1024 * 1024 {
        let mut bytes = Vec::with_capacity(len as usize);
        output.read_to_end(&mut bytes)?;
        serde_json::from_slice(&bytes)?
    } else {
        serde_json::from_reader(BufReader::new(output))?
    };
    Ok((value, code))
}

const FETCH_LIMIT: u64 = 16 << 20;

pub(crate) fn tls_config(bundle: Option<&std::path::Path>) -> Result<ureq::tls::TlsConfig> {
    use ureq::tls::{PemItem, TlsConfig, parse_pem};

    for system in ["/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/cert.pem"] {
        let path = bundle.unwrap_or_else(|| std::path::Path::new(system));
        if bundle.is_none() && !path.try_exists()? {
            continue;
        }
        let pem = crate::evidence(&path.canonicalize()?, 4 << 20)?;
        let mut roots = Vec::new();
        for item in parse_pem(&pem) {
            let PemItem::Certificate(cert) = item? else {
                bail!("invalid CA bundle")
            };
            roots.push(cert);
        }
        ensure!(!roots.is_empty(), Reason::ToolUnavailable);
        return Ok(TlsConfig::builder().root_certs(roots.into()).build());
    }
    Ok(TlsConfig::default())
}

pub(crate) fn feed_agent(seconds: u64) -> Result<ureq::Agent> {
    // ureq also considers HTTP_PROXY for HTTPS, unlike curl.
    let proxy = ["https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"]
        .iter()
        .any(|k| env::var_os(k).is_some_and(|v| !v.is_empty()))
        .then(|| ureq::Proxy::try_from_env().ok_or(Reason::InternalError))
        .transpose()?;
    let bundle = env::var_os("CURL_CA_BUNDLE").or_else(|| env::var_os("SSL_CERT_FILE"));
    Ok(ureq::Agent::config_builder()
        .proxy(proxy)
        .https_only(true)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(seconds)))
        .tls_config(tls_config(bundle.as_deref().map(std::path::Path::new))?)
        .build()
        .new_agent())
}

fn http_error(error: ureq::Error) -> Reason {
    match error {
        ureq::Error::Timeout(_) => Reason::Timeout,
        ureq::Error::BodyExceedsLimit(_) => Reason::ResourceLimit,
        _ => Reason::InternalError,
    }
}

fn response_json(mut response: ureq::http::Response<ureq::Body>) -> Result<Value> {
    ensure!(response.status() == 200, Reason::InternalError);
    let reader = response
        .body_mut()
        .with_config()
        .limit(FETCH_LIMIT)
        .reader();
    serde_json::from_reader(BufReader::new(reader)).map_err(|error| {
        if error.is_io() {
            http_error(std::io::Error::from(error).into()).into()
        } else {
            Reason::ExtractionFailed.into()
        }
    })
}

pub fn fetch(url: &str, cli: &crate::Cli) -> Result<Value> {
    ensure!(cli.timeout > 0, Reason::Timeout);
    ensure!(url.starts_with("https://"), Reason::UnsupportedInput);
    let seconds = cli.timeout.min(45);
    if env::var_os("CURL_BIN").is_some() {
        let dir = tempfile::tempdir()?;
        let output = run(
            binary("curl")
                .args([
                    "-qfsS",
                    "--proto",
                    "=https",
                    "--max-filesize",
                    &FETCH_LIMIT.to_string(),
                    url,
                ])
                .current_dir(dir.path()),
            seconds,
            &[0],
        )?;
        ensure!(
            output.metadata()?.len() <= FETCH_LIMIT,
            Reason::ResourceLimit
        );
        return Ok(serde_json::from_reader(BufReader::new(output))?);
    }
    let agent = cli
        .feeds
        .get_or_init(|| feed_agent(seconds).map_err(|e| Reason::classify(&e)))
        .as_ref()
        .map_err(|e| *e)?;
    response_json(agent.get(url).call().map_err(http_error)?)
}

#[test]
fn fetch_rejects_plaintext_and_zero_timeout() {
    use clap::Parser;
    let agent = feed_agent(1).unwrap();
    assert!(agent.config().https_only());
    assert_eq!(agent.config().max_redirects(), 0);
    let mut cli = crate::Cli::parse_from(["paikata", "scan", "."]);
    for (url, seconds, reason) in [
        ("http://example.invalid", 1, Reason::UnsupportedInput),
        ("https://example.invalid", 0, Reason::Timeout),
    ] {
        cli.timeout = seconds;
        assert_eq!(Reason::classify(&fetch(url, &cli).unwrap_err()), reason);
    }
}

#[test]
fn json_responses_are_bounded_and_require_success() {
    use ureq::{Body, http::Response};
    let read = |status, body| response_json(Response::builder().status(status).body(body).unwrap());
    for status in [206, 302, 404] {
        assert!(read(status, Body::builder().data(b"{}")).is_err());
    }
    let invalid = read(200, Body::builder().data(b"not-json")).unwrap_err();
    assert_eq!(Reason::classify(&invalid), Reason::ExtractionFailed);
    let padded = |size: u64| {
        Body::builder().reader(b"{}".as_slice().chain(std::io::repeat(b' ').take(size - 2)))
    };
    assert_eq!(
        read(200, padded(FETCH_LIMIT)).unwrap(),
        serde_json::json!({})
    );
    let error = read(200, padded(FETCH_LIMIT + 1)).unwrap_err();
    assert_eq!(Reason::classify(&error), Reason::ResourceLimit);
}

#[test]
fn rejects_timeout_and_bad_status() {
    let timeout = run(Command::new("sleep").arg("3"), 0, &[0]).unwrap_err();
    assert_eq!(Reason::classify(&timeout), Reason::Timeout);
    assert!(run(&mut Command::new("false"), 1, &[0]).is_err());
}
