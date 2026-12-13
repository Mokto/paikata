use anyhow::{Result, bail, ensure};
use serde_json::Value;
use std::{
    env,
    io::{BufReader, Seek},
    os::unix::process::CommandExt,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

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

pub fn run(cmd: &mut Command, seconds: u64, codes: &[i32]) -> Result<std::fs::File> {
    let mut output = tempfile::tempfile()?;
    let mut child = cmd.process_group(0).stdout(output.try_clone()?).spawn()?;
    let start = Instant::now();
    let timeout = Duration::from_secs(seconds);
    let mut delay = Duration::from_millis(1);
    loop {
        if let Some(status) = child.try_wait()? {
            ensure!(
                status.code().is_some_and(|s| codes.contains(&s)),
                "scanner failed"
            );
            output.rewind()?;
            return Ok(output);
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

pub fn json(cmd: &mut Command, seconds: u64, codes: &[i32]) -> Result<Value> {
    let dir = tempfile::tempdir()?;
    let output = run(cmd.current_dir(dir.path()), seconds, codes)?;
    Ok(serde_json::from_reader(BufReader::new(output))?)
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
