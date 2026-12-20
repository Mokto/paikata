use super::valid_commit;
use anyhow::{Result, ensure};
use gix::{index, progress::Discard};
use std::{
    cell::Cell,
    fs,
    io::{BufRead, BufReader, Read},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

pub(super) const MAX_BYTES: u64 = 8 << 30;
const MAX_OBJECT: usize = 256 << 20;

pub(super) enum Input<'a> {
    Bundle(&'a Path),
    Fetch(fs::File, Option<&'a str>),
}

fn header(input: &mut impl BufRead, stop: &AtomicBool) -> Result<String> {
    let mut input = input.take(16 << 20);
    let mut line = Vec::new();
    input.read_until(b'\n', &mut line)?;
    let v3 = line == b"# v3 git bundle\n";
    ensure!(v3 || line == b"# v2 git bundle\n", "unknown bundle version");
    let mut shallow = String::new();
    let mut refs = false;
    loop {
        ensure!(!stop.load(Ordering::Relaxed), crate::Reason::Timeout);
        line.clear();
        input.read_until(b'\n', &mut line)?;
        if line == b"\n" && refs {
            return Ok(shallow);
        }
        if v3 && !refs && line == b"@object-format=sha1\n" {
            continue;
        }
        let (id, name) = line
            .split_at_checked(40)
            .ok_or_else(|| anyhow::anyhow!("invalid bundle"))?;
        let id = std::str::from_utf8(id)?;
        ensure!(
            valid_commit(id) && name.starts_with(b" ") && name.ends_with(b"\n") && name.len() > 2,
            "expected self-contained bundle"
        );
        refs = true;
        if name[1..name.len() - 1].strip_prefix(b"refs/shallow/") == Some(id.as_bytes()) {
            shallow.push_str(id);
            shallow.push('\n');
        }
    }
}

// A small pack can reference the same subtree repeatedly. Bound expanded tree data, not just pack size.
struct Trees<'a> {
    repo: &'a gix::Repository,
    remaining: Cell<usize>,
    interrupted: &'a AtomicBool,
}

impl gix::objs::Find for Trees<'_> {
    fn try_find<'a>(
        &self,
        id: &gix::oid,
        buffer: &'a mut Vec<u8>,
    ) -> gix::Result<Option<gix::objs::Data<'a>>> {
        if self.interrupted.load(Ordering::Relaxed) {
            return Ok(None);
        }
        let obj = self.repo.try_find(id, buffer)?;
        if let Some(tree) = &obj {
            let Some(left) = self.remaining.get().checked_sub(tree.data.len()) else {
                return Ok(None);
            };
            self.remaining.set(left);
        }
        Ok(obj)
    }
}

fn verify_paths(state: &index::State, stop: &AtomicBool) -> Result<()> {
    state.verify_entries()?;
    for pair in state.entries().windows(2) {
        ensure!(!stop.load(Ordering::Relaxed), crate::Reason::Timeout);
        let path = pair[0].path(state);
        if pair[1].path(state).starts_with(path) {
            // In the verified sort order, `a.txt` can sit between `a` and `a/b`.
            let mut prefix = path.to_vec();
            prefix.push(b'/');
            ensure!(
                state.prefixed_entries(prefix.as_slice().into()).is_none(),
                "file/directory conflict"
            );
        }
    }
    Ok(())
}

fn unpack(dir: &Path, source: Input<'_>, commit: &str, stop: &AtomicBool) -> Result<()> {
    let (file, limit, fetched) = match source {
        Input::Bundle(path) => {
            let (file, size) = crate::file_size(path)?;
            ensure!(size <= MAX_BYTES, "bundle too large");
            (file, size, None)
        }
        Input::Fetch(file, base) => (file, MAX_BYTES, Some(base)),
    };
    let mut input = BufReader::with_capacity(limit.min(256 << 10) as usize, file.take(limit));
    let shallow = if fetched.is_none() {
        header(&mut input, stop)?
    } else {
        String::new()
    };
    let repo = gix::ThreadSafeRepository::init_opts(
        dir,
        gix::create::Kind::WithWorktree,
        Default::default(),
        gix::open::Options::isolated().config_overrides(["core.symlinks=false"]),
    )?
    .to_thread_local();
    let git = repo.git_dir();
    let threads = Some(crate::tool::parallelism().min(2));
    let pack = gix_pack::Bundle::write_to_directory(
        &mut input,
        Some(&git.join("objects/pack")),
        &mut Discard,
        stop,
        None::<gix::objs::find::Never>,
        repo.object_hash(),
        gix_pack::bundle::write::Options {
            alloc_limit_bytes: Some(MAX_OBJECT),
            thread_limit: threads,
            ..Default::default()
        },
    )?;
    let id = gix::ObjectId::from_hex(commit.as_bytes())?;
    if let Some(base) = fetched {
        let mut received = pack
            .to_bundle()
            .ok_or_else(|| anyhow::anyhow!("missing index"))??;
        received.pack = received.pack.with_alloc_limit_bytes(Some(MAX_OBJECT));
        received.verify_integrity(
            &mut Discard,
            stop,
            gix_pack::index::verify::integrity::Options {
                verify_mode: gix_pack::index::verify::Mode::HashCrc32Decode,
                thread_limit: threads,
                ..Default::default()
            },
        )?;
        let base = base
            .map(|sha| gix::ObjectId::from_hex(sha.as_bytes()))
            .transpose()?;
        super::fetch::connected(&repo, std::iter::once(id).chain(base), stop)?;
    }
    if let Some(keep) = pack.keep_path {
        fs::remove_file(keep)?;
    }
    if !shallow.is_empty() {
        fs::write(git.join("shallow"), shallow)?;
    }
    let tree = repo.find_commit(id)?.tree_id()?;
    let mut options =
        repo.checkout_options(gix::worktree::stack::state::attributes::Source::IdMapping)?;
    options.thread_limit = threads;
    options.destination_is_initially_empty = true;
    options.fs.symlink = false;
    let trees = Trees {
        repo: &repo,
        remaining: Cell::new(32 << 20),
        interrupted: stop,
    };
    let state = index::State::from_tree(&tree, trees, options.validate)?;
    verify_paths(&state, stop)?;
    // gix-worktree-state 0.38 counts files before it writes the deferred symlinks.
    let mut links = 0;
    let mut remaining = MAX_BYTES;
    for entry in state.entries() {
        ensure!(!stop.load(Ordering::Relaxed), crate::Reason::Timeout);
        if entry.mode != index::entry::Mode::COMMIT {
            remaining = remaining
                .checked_sub(repo.find_header(entry.id)?.size())
                .ok_or(crate::Reason::ResourceLimit)?;
        }
        links += usize::from(entry.mode == index::entry::Mode::SYMLINK);
    }
    let mut index = index::File::from_state(state, repo.index_path());
    let out = gix::worktree::state::checkout(
        &mut index,
        dir,
        repo.objects.clone().into_arc()?,
        &Discard,
        &Discard,
        stop,
        options,
    )?;
    ensure!(
        out.errors.is_empty()
            && out.collisions.is_empty()
            && out.delayed_paths_unprocessed.is_empty()
            && out.delayed_paths_unknown.is_empty()
            && out.bytes_written <= MAX_BYTES
            && out.files_updated + links == index.entries().len()
            && !stop.load(Ordering::Relaxed),
        "incomplete checkout"
    );
    index.write(Default::default(), Default::default())?;
    fs::write(git.join("HEAD"), format!("{id}\n"))?;
    ensure!(
        repo.head_id()?.detach() == id,
        "unexpected checkout revision"
    );
    Ok(())
}

pub(super) fn checkout(dir: &Path, source: Input<'_>, commit: &str, timeout: u64) -> Result<()> {
    let start = Instant::now();
    let timeout = Duration::from_secs(timeout);
    ensure!(!timeout.is_zero(), crate::Reason::Timeout);
    let stop = AtomicBool::new(false);
    let result = std::thread::scope(|scope| {
        let (done, wait) = std::sync::mpsc::channel::<()>();
        let flag = &stop;
        scope.spawn(move || {
            if wait.recv_timeout(timeout.saturating_sub(start.elapsed()))
                == Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            {
                flag.store(true, Ordering::Relaxed);
            }
        });
        let result = unpack(dir, source, commit, &stop);
        drop(done);
        result
    });
    ensure!(start.elapsed() < timeout, crate::Reason::Timeout);
    result.map_err(|_| anyhow::anyhow!("bundle checkout failed"))
}

#[test]
fn file_conflicts_need_not_be_adjacent() -> Result<()> {
    let hash = gix::hash::Kind::Sha1;
    let mut state = index::State::new(hash);
    let stop = AtomicBool::new(false);
    for path in ["a", "a.txt", "a/b"] {
        verify_paths(&state, &stop)?;
        state.dangerously_push_entry(
            Default::default(),
            gix::ObjectId::null(hash),
            index::entry::Flags::empty(),
            index::entry::Mode::FILE,
            path.into(),
        );
    }
    assert!(verify_paths(&state, &stop).is_err());
    Ok(())
}

#[test]
fn detached_checkout_checks_objects_and_materializes_links_as_text() -> Result<()> {
    use std::{
        os::unix::fs::{PermissionsExt, symlink},
        process::Command,
    };
    let src = tempfile::tempdir()?;
    let git = |args: &[&str]| {
        let output = Command::new("git")
            .current_dir(src.path())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{args:?}");
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    };
    git(&["init", "-q", "--template=", "--object-format=sha1"]);
    fs::create_dir(src.path().join("sub"))?;
    let file = src.path().join("sub/file");
    fs::write(&file, b"first")?;
    fs::set_permissions(&file, fs::Permissions::from_mode(0o755))?;
    symlink("../outside", src.path().join("link"))?;
    for i in 0..256 {
        fs::write(src.path().join(format!("sub/file.{i}")), i.to_string())?;
    }
    git(&["add", "."]);
    git(&["commit", "-qm", "first"]);
    let first = git(&["rev-parse", "HEAD"]);
    fs::write(file, b"other")?;
    git(&["commit", "-qam", "second"]);
    let path = src.path().join("job.bundle");
    for version in ["--version=2", "--version=3"] {
        git(&["bundle", "create", version, "job.bundle", "HEAD"]);
        let dst = tempfile::tempdir()?;
        unpack(
            dst.path(),
            Input::Bundle(&path),
            &first,
            &AtomicBool::new(false),
        )?;
        assert_eq!(
            fs::read_to_string(dst.path().join(".git/HEAD"))?.trim(),
            first
        );
        assert_eq!(fs::read(dst.path().join("link"))?, b"../outside");
        let file = dst.path().join("sub/file");
        assert_eq!(fs::read(&file)?, b"first");
        for i in 0..256 {
            assert_eq!(
                fs::read(dst.path().join(format!("sub/file.{i}")))?,
                i.to_string().as_bytes()
            );
        }
        assert_ne!(file.metadata()?.permissions().mode() & 0o111, 0);
    }
    let dst = tempfile::tempdir()?;
    let error = checkout(dst.path(), Input::Bundle(&path), &first, 0).unwrap_err();
    assert!(matches!(error.downcast_ref(), Some(crate::Reason::Timeout)));
    assert!(dst.path().read_dir()?.next().is_none());
    let reject = |id: &str| {
        checkout(
            tempfile::tempdir().unwrap().path(),
            Input::Bundle(&path),
            id,
            10,
        )
        .is_err()
    };
    assert!(reject(&"a".repeat(40)));
    let mut bytes = fs::read(&path)?;
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&path, bytes)?;
    assert!(reject(&first));
    Ok(())
}
