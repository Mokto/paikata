use anyhow::{Result, ensure};
use gix::{
    ObjectId, Repository,
    bstr::ByteSlice,
    diff::blob::{
        self,
        unified_diff::{ConsumeBinaryHunk, ContextSize},
    },
    object::tree::diff::ChangeDetached as Change,
    worktree::stack::state::attributes::Source,
};
use std::{collections::BTreeSet, io::Write, ops::ControlFlow, time::Instant};

/// Git's C-style quoting of `prefix + path` in a `diff --git` header, with core.quotePath set.
pub(crate) fn quote(prefix: &str, p: &[u8]) -> Vec<u8> {
    let mut o = Vec::new();
    if !p
        .iter()
        .any(|&b| !(0x20..0x7f).contains(&b) || b == b'"' || b == b'\\')
    {
        o.extend_from_slice(prefix.as_bytes());
        o.extend_from_slice(p);
        return o;
    }
    o.push(b'"');
    o.extend_from_slice(prefix.as_bytes());
    for &b in p {
        match b {
            7 => o.extend_from_slice(b"\\a"),
            8 => o.extend_from_slice(b"\\b"),
            b'\t' => o.extend_from_slice(b"\\t"),
            b'\n' => o.extend_from_slice(b"\\n"),
            11 => o.extend_from_slice(b"\\v"),
            12 => o.extend_from_slice(b"\\f"),
            b'\r' => o.extend_from_slice(b"\\r"),
            b'"' | b'\\' => o.extend_from_slice(&[b'\\', b]),
            b if !(0x20..0x7f).contains(&b) => o.extend_from_slice(format!("\\{b:03o}").as_bytes()),
            b => o.push(b),
        }
    }
    o.push(b'"');
    o
}

pub(crate) fn attributes(repo: &Repository) -> Result<gix::AttributeStack<'_>> {
    let index = repo.index_or_empty()?;
    Ok(repo.attributes_only(&index, Source::WorktreeThenIdMapping)?)
}

pub(crate) fn diff_attribute(
    attrs: &mut gix::AttributeStack<'_>,
    path: &[u8],
) -> Result<Option<bool>> {
    let mut matched = attrs.selected_attribute_matches(["diff"]);
    attrs
        .at_entry(path.as_bstr(), None)?
        .matching_attributes(&mut matched);
    Ok(matched.iter_selected().next().and_then(|m| {
        let state = m.assignment.state;
        (!state.is_unspecified()).then_some(!state.is_unset())
    }))
}

pub(crate) struct Log<'a> {
    repo: &'a Repository,
    cache: blob::Platform,
    attrs: gix::AttributeStack<'a>,
    end: Instant,
    ranged: bool,
    shallow: Option<gix::shallow::Commits>,
    remaining: u64,
}

impl<'a> Log<'a> {
    pub(crate) fn new(repo: &'a Repository, end: Instant, ranged: bool) -> Result<Self> {
        // Never install repository-defined filter or textconv commands.
        let cache = blob::Platform::new(
            blob::platform::Options {
                algorithm: Some(blob::Algorithm::Myers),
                ..Default::default()
            },
            blob::Pipeline::new(
                Default::default(),
                gix::filter::plumbing::Pipeline::new(
                    Default::default(),
                    repo.object_hash(),
                    Default::default(),
                ),
                Vec::new(),
                Default::default(),
            ),
            blob::pipeline::Mode::ToGit,
            attributes(repo)?.detach(),
        );
        Ok(Self {
            repo,
            cache,
            attrs: attributes(repo)?,
            end,
            ranged,
            shallow: repo.shallow_commits()?,
            remaining: 8 << 30,
        })
    }

    pub(crate) fn commit(
        &mut self,
        id: ObjectId,
        paths: Option<&BTreeSet<&[u8]>>,
        out: &mut impl Write,
    ) -> Result<()> {
        ensure!(Instant::now() < self.end, crate::Reason::Timeout);
        let commit = self.repo.find_commit(id)?;
        let mut parents = commit.parent_ids();
        let boundary = self
            .shallow
            .as_ref()
            .is_some_and(|ids| ids.binary_search(&id).is_ok());
        let old = match parents.next().filter(|_| !boundary) {
            Some(_) if parents.next().is_some() => return Ok(()),
            Some(parent) => self.repo.find_commit(parent)?.tree()?,
            None => self.repo.empty_tree(),
        };
        let new = commit.tree()?;
        let mut changes = Vec::new();
        old.changes()?
            .for_each_to_obtain_tree_with_cache(&new, &mut self.cache, |change| {
                if Instant::now() >= self.end {
                    return Ok(ControlFlow::Break(()));
                }
                if change.entry_mode().is_blob_or_symlink()
                    && paths.is_none_or(|paths| paths.contains(change.location().as_bytes()))
                {
                    changes.push(change.detach());
                }
                Ok(ControlFlow::Continue(()))
            })?;
        self.cache.clear_resource_cache();
        ensure!(Instant::now() < self.end, crate::Reason::Timeout);
        changes.sort_unstable_by(|a, b| a.location().cmp(b.location()));
        let mut first = true;
        for change in changes {
            ensure!(Instant::now() < self.end, crate::Reason::Timeout);
            let name = change.location().as_bytes();
            let (before, after) = match &change {
                Change::Deletion { .. } => continue,
                Change::Addition { id, .. } => (None, *id),
                Change::Modification {
                    previous_id,
                    previous_entry_mode,
                    entry_mode,
                    id,
                    ..
                } if previous_entry_mode.is_blob() == entry_mode.is_blob() => {
                    (Some(*previous_id), *id)
                }
                Change::Modification { id, .. } if self.ranged => (None, *id),
                Change::Modification { .. } => continue,
                Change::Rewrite { source_id, id, .. } => (Some(*source_id), *id),
            };
            if before == Some(after) {
                continue;
            }
            let attr = diff_attribute(&mut self.attrs, name)?;
            if attr == Some(false) {
                continue;
            }
            let read = |id| -> Result<_> {
                ensure!(
                    self.repo.find_header(id)?.size() <= 256 << 20,
                    crate::Reason::ResourceLimit
                );
                Ok(self.repo.find_blob(id)?)
            };
            let old = before.map(read).transpose()?;
            let new = read(after)?;
            let old = old.as_ref().map_or(&[][..], |v| v.data.as_slice());
            let new = new.data.as_slice();
            if attr.is_none()
                && [old, new]
                    .iter()
                    .any(|b| b[..b.len().min(8000)].contains(&0))
            {
                continue;
            }
            let input = blob::InternedInput::new(old, new);
            let diff = blob::diff_with_slider_heuristics(blob::Algorithm::Myers, &input);
            let patch = blob::UnifiedDiff::new(
                &diff,
                &input,
                ConsumeBinaryHunk::new(Vec::new(), "\n"),
                ContextSize::symmetrical(0),
            )
            .consume()?;
            if patch.is_empty() {
                continue;
            }
            if first {
                writeln!(out, "commit {id}\n")?;
                first = false;
            }
            let a = quote("a/", name);
            let b = quote("b/", name);
            for part in [
                b"diff --git ".as_slice(),
                &a,
                b" ",
                &b,
                b"\n--- ",
                &a,
                b"\n+++ ",
                &b,
                b"\n",
                &patch,
            ] {
                self.remaining = self
                    .remaining
                    .checked_sub(part.len() as u64)
                    .ok_or(crate::Reason::ResourceLimit)?;
                out.write_all(part)?;
            }
        }
        Ok(())
    }
}

pub(crate) fn full(
    input: &str,
    base: Option<&str>,
    end: Instant,
    out: &mut impl Write,
) -> Result<()> {
    let repo = super::open(input)?;
    let mut log = Log::new(&repo, end, base.is_some())?;
    let mut out = std::io::BufWriter::new(out);
    for info in super::revisions(&repo, base)? {
        log.commit(info?.id, None, &mut out)?;
    }
    out.flush()?;
    Ok(())
}
