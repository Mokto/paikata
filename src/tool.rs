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
    let mut child = cmd.process_group(0).stdout(output.try_clone()?).spawn()?;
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
            bail!("scanner timed out")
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

pub fn json<T: serde::de::DeserializeOwned>(
    cmd: &mut Command,
    seconds: u64,
    codes: &[i32],
) -> Result<T> {
    Ok(json_status(cmd, seconds, codes)?.0)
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

pub fn fetch(url: &str, seconds: u64) -> Result<Value> {
    json(
        binary("curl").args([
            "-qfsS",
            "--proto",
            "=https",
            "--max-filesize",
            "16777216",
            url,
        ]),
        seconds.min(45),
        &[0],
    )
}

#[test]
fn rejects_timeout_and_bad_status() {
    assert!(run(Command::new("sleep").arg("3"), 0, &[0]).is_err());
    assert!(run(&mut Command::new("false"), 1, &[0]).is_err());
}
