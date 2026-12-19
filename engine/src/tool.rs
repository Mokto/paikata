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

const FEED_LIMIT: u64 = 16 * 1024 * 1024;

pub fn fetch(url: &str, cli: &crate::Cli) -> Result<Value> {
    let seconds = cli.timeout.min(45);
    if env::var_os("CURL_BIN").is_some() {
        return json(
            binary("curl").args([
                "-qfsS",
                "--proto",
                "=https",
                "--max-filesize",
                &FEED_LIMIT.to_string(),
                url,
            ]),
            seconds,
            &[0],
        );
    }
    let agent = cli
        .feeds
        .get_or_init(|| feed_agent(seconds).map_err(|e| Reason::classify(&e)))
        .as_ref()
        .map_err(|e| *e)?;
    feed_json(agent.get(url).call())
}

fn feed_agent(seconds: u64) -> Result<ureq::Agent> {
    use ureq::tls::{PemItem, TlsConfig, parse_pem};

    // ureq also considers HTTP_PROXY for HTTPS, unlike curl.
    let proxy = ["https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"]
        .iter()
        .any(|k| env::var_os(k).is_some_and(|v| !v.is_empty()))
        .then(|| ureq::Proxy::try_from_env().ok_or(Reason::InternalError))
        .transpose()?;
    let mut config = ureq::Agent::config_builder()
        .proxy(proxy)
        .https_only(true)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(seconds)));
    if let Some(path) = env::var_os("CURL_CA_BUNDLE").or_else(|| env::var_os("SSL_CERT_FILE")) {
        let pem = crate::evidence(path.as_ref(), 4 * 1024 * 1024)?;
        let mut roots = Vec::new();
        for item in parse_pem(&pem) {
            let PemItem::Certificate(cert) = item? else {
                bail!("invalid CA bundle")
            };
            roots.push(cert);
        }
        ensure!(!roots.is_empty(), "empty CA bundle");
        config = config.tls_config(TlsConfig::builder().root_certs(roots.into()).build());
    }
    Ok(config.build().new_agent())
}

fn feed_json(response: Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Result<Value> {
    let reason = |error| match error {
        ureq::Error::Timeout(_) => Reason::Timeout,
        ureq::Error::BodyExceedsLimit(_) => Reason::ResourceLimit,
        _ => Reason::InternalError,
    };
    let mut response = response.map_err(reason)?;
    ensure!(response.status().is_success(), "feed request failed");
    let bytes = response
        .body_mut()
        .with_config()
        .limit(FEED_LIMIT)
        .read_to_vec()
        .map_err(reason)?;
    Ok(serde_json::from_slice(&bytes)?)
}

#[test]
fn feed_requires_success_and_bounded_json() {
    let read = |status, body| {
        feed_json(Ok(ureq::http::Response::builder()
            .status(status)
            .body(body)
            .unwrap()))
    };
    assert_eq!(
        read(200u16, ureq::Body::builder().data("[1]")).unwrap(),
        serde_json::json!([1])
    );
    assert!(read(302, ureq::Body::builder().data("[1]")).is_err());
    assert!(read(200, ureq::Body::builder().data("[")).is_err());
    let body = ureq::Body::builder().reader(std::io::repeat(b' ').take(FEED_LIMIT + 1));
    assert_eq!(
        Reason::classify(&read(200, body).unwrap_err()),
        Reason::ResourceLimit
    );
}

#[test]
fn rejects_timeout_and_bad_status() {
    let timeout = run(Command::new("sleep").arg("3"), 0, &[0]).unwrap_err();
    assert_eq!(Reason::classify(&timeout), Reason::Timeout);
    assert!(run(&mut Command::new("false"), 1, &[0]).is_err());
}
