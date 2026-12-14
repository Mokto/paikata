use anyhow::{Context, Result};
use landlock::{
    ABI, Access, AccessFs, CompatLevel, Compatible, PathBeneath, PathFd, Ruleset, RulesetAttr,
    RulesetCreatedAttr,
};
use std::{
    io,
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::process::CommandExt,
    },
    path::Path,
    process::Command,
};

pub fn restrict(cmd: &mut Command, read: &[&Path], write: &[&Path]) -> Result<()> {
    let all = AccessFs::from_all(ABI::V3);
    let mut rules = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(all)?
        .create()?;
    rules = rules
        .add_rule(PathBeneath::new(
            PathFd::new("/usr")?,
            AccessFs::from_read(ABI::V3),
        ))?
        .add_rule(PathBeneath::new(
            PathFd::new("/dev/null")?,
            AccessFs::ReadFile | AccessFs::WriteFile,
        ))?
        .add_rule(PathBeneath::new(
            PathFd::new("/dev/urandom")?,
            AccessFs::ReadFile,
        ))?;
    for path in read {
        let mut access = landlock::BitFlags::from(AccessFs::ReadFile);
        if path.is_dir() {
            access |= AccessFs::ReadDir;
        }
        rules = rules.add_rule(PathBeneath::new(PathFd::new(path)?, access))?;
    }
    let writable = AccessFs::ReadDir
        | AccessFs::ReadFile
        | AccessFs::WriteFile
        | AccessFs::MakeDir
        | AccessFs::MakeReg
        | AccessFs::RemoveDir
        | AccessFs::RemoveFile
        | AccessFs::Truncate
        | AccessFs::Refer;
    for path in write {
        rules = rules.add_rule(PathBeneath::new(PathFd::new(path)?, writable))?;
    }
    let fd = Option::<OwnedFd>::from(rules).context("Landlock unavailable")?;
    // Only async-signal-safe syscalls are allowed between fork and exec.
    unsafe {
        cmd.pre_exec(move || {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                || libc::syscall(libc::SYS_landlock_restrict_self, fd.as_raw_fd(), 0) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(())
}

#[test]
fn allows_only_this_jobs_data() {
    let dir = tempfile::tempdir().unwrap();
    let bundle = dir.path().join("input");
    let other = dir.path().join("other");
    let out = dir.path().join("output");
    std::fs::write(&bundle, "fixture").unwrap();
    std::fs::write(&other, "unrelated").unwrap();
    std::fs::create_dir(&out).unwrap();
    let mut cmd = Command::new("/usr/bin/sh");
    cmd.arg("-c")
        .arg(r#"cat input > output/copy && ! cat other && ! cat /dev/null > input"#)
        .current_dir(dir.path());
    restrict(&mut cmd, &[&bundle], &[&out]).unwrap();
    assert!(cmd.output().unwrap().status.success());
    assert_eq!(std::fs::read(out.join("copy")).unwrap(), b"fixture");
}
