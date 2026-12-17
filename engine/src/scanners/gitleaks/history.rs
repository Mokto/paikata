//! Git history secrets without `git log -p` over every commit.
//!
//! Each blob in the pack is resolved once along its delta chain. Whole objects are screened in
//! full. A delta inherits its base's flags and is screened only around bytes that did not come
//! from one contiguous copy of the base, with enough context for any windowed rule. A native
//! tree diff, equivalent to `git log --raw --no-renames`, maps flagged blobs to the commits that
//! add them. Gitleaks then verifies exactly those file sections of `git log -p`, so it alone
//! produces findings, with the same commits, paths, lines and fingerprints.
use super::native::{ANY, FLOATING, Matcher, PHP, R, Scan, TF, YAML, blank, line_end};
use super::pack::{self, Pack};
use crate::{Context, Finding, Reason, tool};
use anyhow::{Result, bail};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io::{Read, Seek, Write},
    path::Path,
    process::Command,
    sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering::Relaxed},
    time::{Duration, Instant},
};

const PIECE: usize = 64 << 10;
/// Bytes of base objects one traversal may hold; deeper subtrees are verified unscreened.
const BUDGET: usize = 256 << 20;
const LARGE: usize = 64 << 20;
const KNOWN: u32 = 1 << 31;
const BINARY: u32 = 1 << 30;

type Oid = [u8; 20];

fn hex(h: &[u8]) -> Option<Oid> {
    let nibble = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    if h.len() != 40 {
        return None;
    }
    let mut o = [0; 20];
    for (b, pair) in o.iter_mut().zip(h.as_chunks::<2>().0) {
        *b = nibble(pair[0])? << 4 | nibble(pair[1])?;
    }
    Some(o)
}
fn to_hex(o: &Oid) -> String {
    o.iter().map(|b| format!("{b:02x}")).collect()
}

/// Start of the line ending just before `s`, not below `floor`, which is a line start.
fn prev_line(t: &[u8], floor: usize, s: usize) -> usize {
    memchr::memrchr(b'\n', &t[floor..s - 1]).map_or(floor, |p| floor + p + 1)
}

/// Merged whole-line spans covering every range with R counted lines of context on each side.
fn spans(t: &[u8], ranges: &[(usize, usize)], out: &mut Vec<(usize, usize)>) {
    out.clear();
    let len = t.len();
    if len == 0 {
        return;
    }
    let (mut first_prev, mut end_prev) = (0, 0);
    let mut cur: Option<(usize, usize)> = None;
    let mut after: Vec<(usize, bool)> = Vec::new();
    for &(a, b) in ranges {
        let a = a.min(len - 1);
        let b = b.clamp(a + 1, len);
        let start = if a < end_prev {
            first_prev
        } else {
            memchr::memrchr(b'\n', &t[end_prev..a]).map_or(end_prev, |p| end_prev + p + 1)
        };
        let (last, end) = if b - 1 < end_prev {
            (first_prev, end_prev)
        } else {
            let from = start.max(end_prev);
            (
                memchr::memrchr(b'\n', &t[from..b - 1]).map_or(from, |p| from + p + 1),
                line_end(t, b - 1),
            )
        };
        (first_prev, end_prev) = (last, end);
        let floor = cur.map_or(0, |c| c.1);
        let (mut s, mut n) = (start.max(floor), 0);
        while n < R && s > floor {
            let p = prev_line(t, floor, s);
            n += usize::from(!blank(&t[p..s]));
            s = p;
        }
        let (mut e, mut n) = match cur {
            Some(c) if s <= c.1 && end <= c.1 => {
                let k = after.partition_point(|x| x.0 <= end);
                after.drain(..k);
                (c.1, after.iter().filter(|x| x.1).count())
            }
            Some(c) if s <= c.1 => {
                after.clear();
                (end, 0)
            }
            _ => {
                out.extend(cur);
                cur = Some((s, end));
                after.clear();
                (end, 0)
            }
        };
        while n < R && e < len {
            let q = line_end(t, e);
            let counted = !blank(&t[e..q]);
            after.push((q, counted));
            n += usize::from(counted);
            e = q;
        }
        cur.as_mut().unwrap().1 = e;
    }
    out.extend(cur);
}

/// Screens spans in whole-line pieces of about PIECE bytes, each with R counted lines of overlap.
/// `plain`: the whole blob is valid UTF-8 without a vertical tab, so every whole-line piece is.
fn screen(
    m: &Matcher,
    vs: &mut Scan,
    t: &[u8],
    spans: &[(usize, usize)],
    plain: bool,
) -> (u8, u16) {
    let (mut flags, mut triggers) = (0, 0);
    for &(s, e) in spans {
        let mut pos = s;
        while pos < e {
            let end = if e - pos > 2 * PIECE {
                line_end(t, pos + PIECE).min(e)
            } else {
                e
            };
            let (mut a, mut n) = (pos, 0);
            while n < R && a > s {
                let p = prev_line(t, s, a);
                n += usize::from(!blank(&t[p..a]));
                a = p;
            }
            let (mut z, mut n) = (end, 0);
            while n < R && z < e {
                let q = line_end(t, z).min(e);
                n += usize::from(!blank(&t[z..q]));
                z = q;
            }
            let (f, tr) = m.flags(vs, &t[a..z], plain);
            flags |= f;
            triggers |= tr;
            if flags & ANY != 0 {
                return (ANY, 0);
            }
            pos = end;
        }
    }
    (flags, triggers)
}

/// Resolves armed triggers: whole blob for new or unbounded ones, changed windows for floating
/// ones the base already carried without a match.
fn finish(
    m: &Matcher,
    t: &[u8],
    mut flags: u8,
    new: u16,
    old: u16,
    sp: &[(usize, usize)],
    yaml: bool,
) -> u32 {
    let triggers = new | old;
    if flags & ANY == 0 && triggers != 0 {
        let whole = new | (old & !FLOATING);
        if whole != 0 {
            flags |= m.resolve(t, whole, yaml);
        }
        let windowed = old & FLOATING & !whole;
        for &(a, b) in sp {
            if windowed == 0 || flags & ANY != 0 {
                break;
            }
            flags |= m.resolve(&t[a..b], windowed, yaml);
        }
    }
    let binary = if memchr::memchr(0, &t[..t.len().min(8000)]).is_some() {
        BINARY
    } else {
        0
    };
    KNOWN | binary | flags as u32 | (triggers as u32) << 8
}

/// An entry and every delta built on it.
fn subtree(p: &Pack, e: usize) -> impl Iterator<Item = usize> + '_ {
    let mut stack = vec![e];
    std::iter::from_fn(move || {
        let x = stack.pop()?;
        stack.extend(p.kids(x).iter().map(|&c| c as usize));
        Some(x)
    })
}

/// Screens every needed blob. Unknown results (0) are verified unscreened.
fn traverse(
    p: &Pack,
    m: &Matcher,
    needed: &[bool],
    yaml: &[bool],
    rank: &HashMap<usize, usize>,
    end: Instant,
    notify: &(dyn Fn(usize, u32) + Sync),
) -> Option<Vec<AtomicU32>> {
    let res: Vec<AtomicU32> = (0..p.n).map(|_| AtomicU32::new(0)).collect();
    // Whether an entry or any delta built on it is needed.
    let mut wanted = needed.to_vec();
    for e in (0..p.n).filter(|&e| needed[e]) {
        let mut b = p.entries[e].base;
        while b != pack::NONE && !wanted[b as usize] {
            wanted[b as usize] = true;
            b = p.entries[b as usize].base;
        }
    }
    let mut first: HashMap<usize, usize> = HashMap::new();
    for (&e, &r) in rank {
        let mut b = e;
        while p.entries[b].base != pack::NONE {
            b = p.entries[b].base as usize;
        }
        let v = first.entry(b).or_default();
        *v = r.max(*v);
    }
    let mut roots: Vec<usize> = (0..p.n)
        .filter(|&e| p.root(e) && p.entries[e].kind == pack::BLOB && wanted[e])
        .collect();
    roots.sort_by_key(|r| std::cmp::Reverse(first.get(r)));
    let next = AtomicUsize::new(0);
    let late = AtomicBool::new(false);
    let mark = |e: usize, v: u32| {
        subtree(p, e).for_each(|x| {
            res[x].store(v, Relaxed);
            notify(x, v);
        })
    };
    let work = || {
        let Some(mut vs) = Scan::new() else {
            return;
        };
        let (mut delta, mut dirty, mut sp) = (Vec::new(), Vec::new(), Vec::new());
        while let Some(&root) = roots.get(next.fetch_add(1, Relaxed)) {
            if late.load(Relaxed) || Instant::now() >= end {
                late.store(true, Relaxed);
                return;
            }
            let mut data = Vec::new();
            if p.entries[root].size > LARGE || p.inflate(root, &mut data).is_none() {
                continue;
            }
            spans(&data, &[(0, data.len())], &mut sp);
            let plain =
                simdutf8::basic::from_utf8(&data).is_ok() && memchr::memchr(11, &data).is_none();
            let (f, tr) = screen(m, &mut vs, &data, &sp, plain);
            let r = finish(m, &data, f, tr, 0, &sp, yaml[root]);
            res[root].store(r, Relaxed);
            notify(root, r);
            let mut held = data.len();
            let mut stack = vec![(root, data, r, 0, plain)];
            while let Some(top) = stack.last_mut() {
                let kids = p.kids(top.0);
                if top.3 == kids.len() {
                    held -= top.1.len();
                    stack.pop();
                    continue;
                }
                let c = kids[top.3] as usize;
                top.3 += 1;
                if !wanted[c] {
                    continue;
                }
                let inherited = top.2 & !BINARY;
                if inherited & ANY as u32 != 0 {
                    mark(c, inherited);
                    continue;
                }
                let mut out = Vec::new();
                let mut plain = top.4;
                if p.entries[c].size > LARGE
                    || held + p.entries[c].size > BUDGET
                    || p.inflate(c, &mut delta).is_none()
                    || pack::apply(&top.1, &delta, &mut out, &mut dirty, &mut plain).is_none()
                {
                    continue;
                }
                // Mostly rewritten, or edited every few lines so that the windows would cover
                // nearly all of it: screen it whole.
                if dirty.len() * 128 > out.len()
                    || dirty.iter().map(|d| d.1 - d.0).sum::<usize>() * 2 > out.len()
                {
                    dirty.clear();
                    dirty.push((0, out.len()));
                }
                let (mut f, old) = ((inherited & 0xff) as u8, (inherited >> 8) as u16);
                spans(&out, &dirty, &mut sp);
                let (x, y) = screen(m, &mut vs, &out, &sp, plain);
                f |= x;
                let r = finish(m, &out, f, y & !old, old, &sp, yaml[c]);
                res[c].store(r, Relaxed);
                notify(c, r);
                held += out.len();
                stack.push((c, out, r, 0, plain));
            }
        }
    };
    if tool::parallelism() > 1 {
        std::thread::scope(|s| {
            s.spawn(work);
            work();
        });
    } else {
        work();
    }
    (!late.load(Relaxed)).then_some(res)
}

struct Change {
    commit: u32,
    status: u8,
    old: Oid,
    new: Oid,
    mode: u32,
    path: Vec<u8>,
}

struct Entry<'a> {
    mode: u32,
    name: &'a [u8],
    oid: Oid,
}
const DIR: u32 = 0o040000;
const GITLINK: u32 = 0o160000;
/// The tree entry at `i` and the offset of the next one.
fn entry(t: &[u8], i: usize) -> Option<(Entry<'_>, usize)> {
    let (mut mode, mut sp) = (0, i);
    while let Some(&d @ b'0'..=b'7') = t.get(sp) {
        mode = mode << 3 | u32::from(d - b'0');
        sp += 1;
    }
    if sp == i || sp - i > 7 || t.get(sp) != Some(&b' ') {
        return None;
    }
    let nul = sp + memchr::memchr(0, &t[sp..])?;
    // Canonical modes, as git uses when comparing entries.
    let mode = match mode & 0o170000 {
        0o040000 => DIR,
        0o120000 => 0o120000,
        0o160000 => GITLINK,
        0o100000 => 0o100000 | if mode & 0o100 != 0 { 0o755 } else { 0o644 },
        _ => return None,
    };
    let entry = Entry {
        mode,
        name: &t[sp + 1..nul],
        oid: t.get(nul + 1..nul + 21)?.try_into().unwrap(),
    };
    Some((entry, nul + 21))
}

/// Length of the common prefix of two byte strings.
fn common(a: &[u8], b: &[u8]) -> usize {
    let n = a.len().min(b.len());
    let word = |t: &[u8], k: usize| u128::from_ne_bytes(t[k..k + 16].try_into().unwrap());
    let mut k = 0;
    while k + 16 <= n && word(a, k) == word(b, k) {
        k += 16;
    }
    k + a[k..n]
        .iter()
        .zip(&b[k..n])
        .take_while(|(x, y)| x == y)
        .count()
}

/// Git's tree order: a directory sorts as if its name ended with '/'.
fn order(a: &Entry, b: &Entry) -> std::cmp::Ordering {
    let n = a.name.len().min(b.name.len());
    a.name[..n].cmp(&b.name[..n]).then_with(|| {
        let x = a
            .name
            .get(n)
            .copied()
            .unwrap_or(if a.mode == DIR { b'/' } else { 0 });
        let y = b
            .name
            .get(n)
            .copied()
            .unwrap_or(if b.mode == DIR { b'/' } else { 0 });
        x.cmp(&y)
    })
}

/// Commits, trees and tags of the pack by object position.
fn objects(p: &Pack) -> Option<Vec<Vec<u8>>> {
    let roots: Vec<usize> = (0..p.n)
        .filter(|&e| {
            p.root(e) && matches!(p.entries[e].kind, pack::COMMIT | pack::TREE | pack::TAG)
        })
        .collect();
    let next = AtomicUsize::new(0);
    let work = || -> Option<Vec<(u32, Vec<u8>)>> {
        let mut got = Vec::new();
        let (mut buf, mut dirty) = (Vec::new(), Vec::new());
        while let Some(&r) = roots.get(next.fetch_add(1, Relaxed)) {
            let mut d = Vec::new();
            p.inflate(r, &mut d)?;
            let mut st = vec![(r, d)];
            while let Some((e, d)) = st.pop() {
                for &c in p.kids(e) {
                    let mut out = Vec::new();
                    p.inflate(c as usize, &mut buf)?;
                    pack::apply(&d, &buf, &mut out, &mut dirty, &mut false)?;
                    st.push((c as usize, out));
                }
                got.push((p.pos[e], d));
            }
        }
        Some(got)
    };
    let (a, b) = std::thread::scope(|s| {
        let a = s.spawn(work);
        let b = work();
        (a.join().ok().flatten(), b)
    });
    let mut data = vec![Vec::new(); p.n];
    for (k, d) in a?.into_iter().chain(b?) {
        data[k as usize] = d;
    }
    Some(data)
}

/// The native `git log --raw --no-renames` walk.
struct Walk<'a> {
    p: &'a Pack,
    data: &'a [Vec<u8>],
    /// Trees by object position whose every entry is known to be well formed.
    valid: &'a [AtomicBool],
    shallow: &'a BTreeSet<Oid>,
    out: Vec<Change>,
    missing: bool,
}

impl<'a> Walk<'a> {
    fn object(&self, oid: &Oid, kind: u8) -> Option<&'a [u8]> {
        let k = self.p.find(oid)?;
        let e = self.p.entry_of[k] as usize;
        (self.p.entries[e].kind == kind).then(|| &self.data[k][..])
    }

    fn commit(&self, oid: &Oid) -> Option<(Oid, Vec<Oid>)> {
        let c = self.object(oid, pack::COMMIT)?;
        let mut lines = c.split(|&b| b == b'\n');
        let tree = hex(lines.next()?.strip_prefix(b"tree ")?)?;
        let mut parents = Vec::new();
        if !self.shallow.contains(oid) {
            for l in lines.take_while(|l| l.starts_with(b"parent ")) {
                parents.push(hex(&l[7..])?);
            }
        }
        Some((tree, parents))
    }

    /// Peels tags; None for a missing object or a tag of a tree or blob.
    fn peel(&self, mut oid: Oid) -> Option<Oid> {
        loop {
            if self.object(&oid, pack::COMMIT).is_some() {
                return Some(oid);
            }
            let tag = self.object(&oid, pack::TAG)?;
            oid = hex(tag
                .split(|&b| b == b'\n')
                .next()?
                .strip_prefix(b"object ")?)?;
        }
    }

    /// Commits reachable from `tips` but not from `hide`.
    fn commits(&self, tips: &[Oid], hide: &[Oid]) -> Option<Vec<(Oid, Oid, Vec<Oid>)>> {
        let mut seen: HashMap<Oid, bool> = HashMap::new();
        let mut walk =
            |starts: &[Oid], keep: bool, out: &mut Vec<(Oid, Oid, Vec<Oid>)>| -> Option<()> {
                let mut st = starts
                    .iter()
                    .map(|&t| self.peel(t))
                    .collect::<Option<Vec<_>>>()?;
                while let Some(c) = st.pop() {
                    if seen.insert(c, keep).is_some() {
                        continue;
                    }
                    let (tree, parents) = self.commit(&c)?;
                    st.extend(parents.iter().copied());
                    if keep {
                        out.push((c, tree, parents));
                    }
                }
                Some(())
            };
        walk(hide, false, &mut Vec::new())?;
        let mut out = Vec::new();
        walk(tips, true, &mut out)?;
        Some(out)
    }

    /// A tree and its object position; the empty tree has none.
    fn tree(&mut self, oid: Option<&Oid>) -> Option<(Option<usize>, &'a [u8])> {
        let Some(oid) = oid else {
            return Some((None, &[]));
        };
        let k = self
            .p
            .find(oid)
            .filter(|&k| self.p.entries[self.p.entry_of[k] as usize].kind == pack::TREE);
        self.missing |= k.is_none();
        k.map(|k| (Some(k), &self.data[k][..]))
    }

    fn check(&mut self, e: &Entry) {
        if e.mode != GITLINK && e.mode != DIR && self.p.find(&e.oid).is_none() {
            self.missing = true;
        }
    }

    /// Like `git diff-tree -r --no-renames`. Merges only have their new objects checked. Git
    /// reads every entry of both trees; here the old tree's entries in a common prefix are read
    /// once, and an identical tail is skipped once the old tree is known to be well formed.
    fn diff(
        &mut self,
        commit: u32,
        path: &mut Vec<u8>,
        a: Option<&Oid>,
        b: Option<&Oid>,
        emit: bool,
    ) {
        let (Some((ka, ta)), Some((kb, tb))) = (self.tree(a), self.tree(b)) else {
            return;
        };
        let known = ka.is_none_or(|k| self.valid[k].load(Relaxed));
        let same = common(ta, tb);
        let mut i = 0;
        while i < ta.len() {
            let Some((_, n)) = entry(ta, i) else {
                self.missing = true;
                return;
            };
            if n > same {
                break;
            }
            i = n;
        }
        let mut j = i;
        let (mut x, mut y) = (None, None);
        loop {
            if known
                && x.is_none()
                && y.is_none()
                && ta.len() - i == tb.len() - j
                && ta[i..] == tb[j..]
            {
                break;
            }
            for (t, k, e) in [(ta, &mut i, &mut x), (tb, &mut j, &mut y)] {
                if e.is_none() && *k < t.len() {
                    let Some((parsed, next)) = entry(t, *k) else {
                        self.missing = true;
                        return;
                    };
                    (*e, *k) = (Some(parsed), next);
                }
            }
            let ord = match (&x, &y) {
                (Some(p), Some(q)) => order(p, q),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => break,
            };
            let (old, new) = match ord {
                std::cmp::Ordering::Equal => (x.take(), y.take()),
                std::cmp::Ordering::Less => (x.take(), None),
                std::cmp::Ordering::Greater => (None, y.take()),
            };
            if let (Some(p), Some(q)) = (&old, &new)
                && p.oid == q.oid
                && p.mode == q.mode
            {
                continue;
            }
            let len = path.len();
            let e = new.as_ref().or(old.as_ref()).unwrap();
            path.extend_from_slice(e.name);
            if e.mode == DIR {
                path.push(b'/');
                let (o, n) = (old.as_ref().map(|p| p.oid), new.as_ref().map(|q| q.oid));
                self.diff(commit, path, o.as_ref(), n.as_ref(), emit);
            } else {
                if let Some(q) = &new {
                    self.check(q);
                }
                let status = match (&old, &new) {
                    (Some(p), Some(q)) if (p.mode ^ q.mode) & 0o170000 != 0 => b'T',
                    (Some(_), Some(_)) => b'M',
                    (None, _) => b'A',
                    _ => b'D',
                };
                if emit {
                    self.out.push(Change {
                        commit,
                        status,
                        old: old.as_ref().map_or([0; 20], |p| p.oid),
                        new: new.as_ref().map_or([0; 20], |q| q.oid),
                        mode: new.as_ref().or(old.as_ref()).map_or(0, |e| e.mode),
                        path: path.clone(),
                    });
                }
            }
            path.truncate(len);
        }
        for k in [ka, kb].into_iter().flatten() {
            self.valid[k].store(true, Relaxed);
        }
    }

    /// Diffs a range of commits against their first parents, oldest first, so that a parent's
    /// tree is usually known to be well formed before its children are diffed.
    fn run(&mut self, commits: &[(Oid, Oid, Vec<Oid>)], range: std::ops::Range<usize>) {
        let mut path = Vec::new();
        for k in range.rev() {
            let (_, tree, parents) = &commits[k];
            let base = match parents.first() {
                None => None,
                Some(p) => match self.commit(p) {
                    Some((t, _)) => Some(t),
                    None => {
                        self.missing = true;
                        continue;
                    }
                },
            };
            self.diff(
                k as u32,
                &mut path,
                base.as_ref(),
                Some(tree),
                parents.len() <= 1,
            );
        }
    }
}

/// Git's C-style quoting of `prefix + path` in a `diff --git` header, with core.quotePath set.
fn quote(prefix: &str, p: &[u8]) -> Vec<u8> {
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

/// A history scan on one pack with no other object source, or None to use the full Gitleaks scan.
pub(super) fn scan(ctx: &Context, base: Option<&str>) -> Option<Result<Vec<Finding>>> {
    let start = Instant::now();
    let end = start + Duration::from_secs(ctx.cli.timeout);
    let git_dir = Path::new(&ctx.input).join(".git");
    let objects = git_dir.join("objects");
    let shallow = std::fs::read_to_string(git_dir.join("shallow")).ok();
    if !git_dir.is_dir()
        || git_dir.join("info/grafts").exists()
        || git_dir.join("worktrees").exists()
        || objects.join("info/alternates").exists()
        || shallow.is_some() && base.is_none()
    {
        return None;
    }
    let mut pack = None;
    for entry in std::fs::read_dir(&objects).ok()? {
        let entry = entry.ok()?;
        let name = entry.file_name();
        let name = name.to_str()?;
        if name.len() == 2 && name.bytes().all(|b| b.is_ascii_hexdigit()) {
            if std::fs::read_dir(entry.path()).ok()?.next().is_some() {
                return None;
            }
        } else if !matches!(name, "pack" | "info") {
            return None;
        }
    }
    for entry in std::fs::read_dir(objects.join("pack")).ok()? {
        let path = entry.ok()?.path();
        if path.extension().is_some_and(|e| e == "pack") && pack.replace(path).is_some() {
            return None;
        }
    }
    let p = Pack::open(&pack?)?;
    let shallow = shallow
        .iter()
        .flat_map(|s| s.lines())
        .map(|l| hex(l.as_bytes()))
        .collect::<Option<BTreeSet<_>>>()?;
    run(ctx, base, &p, shallow, end).transpose()
}

fn git(ctx: &Context) -> Command {
    let mut cmd = tool::binary("git");
    cmd.current_dir(&ctx.input)
        .env("GIT_CONFIG_COUNT", "1")
        .env("GIT_CONFIG_KEY_0", "safe.directory")
        .env("GIT_CONFIG_VALUE_0", &ctx.input);
    cmd
}

fn remaining(end: Instant) -> Result<u64> {
    let left = end.saturating_duration_since(Instant::now()).as_secs();
    if left == 0 {
        bail!(Reason::Timeout)
    }
    Ok(left)
}

fn output(
    ctx: &Context,
    end: Instant,
    args: &[&str],
    input: Option<&[u8]>,
    codes: &[i32],
) -> Result<Vec<u8>> {
    let mut cmd = git(ctx);
    cmd.args(args);
    if let Some(input) = input {
        let mut f = tempfile::tempfile()?;
        f.write_all(input)?;
        f.rewind()?;
        cmd.stdin(f);
    }
    let mut out = Vec::new();
    tool::run(&mut cmd, remaining(end)?, codes)?.read_to_end(&mut out)?;
    Ok(out)
}

/// Ok(None): fall back to the full scan, which also reports missing objects.
fn run(
    ctx: &Context,
    base: Option<&str>,
    p: &Pack,
    shallow: BTreeSet<Oid>,
    end: Instant,
) -> Result<Option<Vec<Finding>>> {
    let (git, data) = std::thread::scope(|s| {
        let git = s.spawn(|| -> Result<_> {
            let config = &["config", "--get-regexp", r"^(diff|log|color)\."];
            let refs = &["for-each-ref", "--format=%(objectname) %(refname)"];
            let head = &["rev-parse", "--verify", "--quiet", "HEAD"];
            let config = output(ctx, end, config, None, &[0, 1])?;
            let matcher = Matcher::load();
            Ok((
                config,
                output(ctx, end, refs, None, &[0])?,
                output(ctx, end, head, None, &[0, 1])?,
                matcher,
            ))
        });
        let data = objects(p);
        (git.join().unwrap(), data)
    });
    let (config, refs, head, matcher) = git?;
    // Rename pairing, prefixes and section headers below assume Git's default diff output.
    if !config.is_empty() {
        return Ok(None);
    }
    let head: Vec<Oid> = head.split(|&b| b == b'\n').filter_map(hex).collect();
    let mut tips = head.clone();
    for line in refs.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
        if line
            .get(41..)
            .is_none_or(|r| r.starts_with(b"refs/replace/"))
        {
            return Ok(None);
        }
        tips.push(hex(&line[..40]).ok_or_else(|| anyhow::anyhow!("unexpected ref"))?);
    }
    let hide: Vec<Oid> = match base {
        Some(b) => {
            tips = head;
            vec![hex(b.as_bytes()).ok_or_else(|| anyhow::anyhow!("unexpected base"))?]
        }
        None => Vec::new(),
    };
    let (Some(matcher), Some(data)) = (matcher, data) else {
        return Ok(None);
    };
    let valid: Vec<AtomicBool> = (0..p.n).map(|_| AtomicBool::new(false)).collect();
    let walk = || Walk {
        p,
        data: &data,
        valid: &valid,
        shallow: &shallow,
        out: Vec::new(),
        missing: false,
    };
    let Some(commits) = walk().commits(&tips, &hide) else {
        return Ok(None);
    };
    let half = commits.len() / 2;
    let (a, b) = std::thread::scope(|s| {
        let a = s.spawn(|| {
            let mut w = walk();
            w.run(&commits, half..commits.len());
            w
        });
        let mut b = walk();
        b.run(&commits, 0..half);
        (a.join().unwrap(), b)
    });
    if a.missing || b.missing {
        return Ok(None);
    }
    let changes: Vec<Change> = a
        .out
        .into_iter()
        .chain(b.out)
        .filter(|c| commits[c.commit as usize].2.len() <= 1)
        .collect();
    drop(data);
    remaining(end)?;

    // Gitleaks runs `git log -p -U0 --full-history --all --diff-filter=tuxdb`, or
    // `git log -p -U0 <base>..HEAD`, which also shows type changes as new files.
    let scanned: &[u8] = if base.is_none() { b"AM" } else { b"AMT" };
    let mut seen: HashMap<&[u8], bool> = HashMap::new();
    let skip: Vec<bool> = changes
        .iter()
        .map(|c| {
            *seen
                .entry(&c.path)
                .or_insert_with(|| matcher.allowed(&c.path))
        })
        .collect();
    let ext = |path: &[u8], exts: &[&str]| {
        let name = path.rsplit(|&b| b == b'/').next().unwrap_or_default();
        name.contains(&b'.')
            && exts.iter().any(|e| {
                name.rsplit(|&b| b == b'.')
                    .next()
                    .unwrap_or_default()
                    .eq_ignore_ascii_case(e.as_bytes())
            })
    };
    let scanned: Vec<&Change> = changes
        .iter()
        .zip(&skip)
        .filter(|(c, skip)| scanned.contains(&c.status) && !**skip)
        .map(|(c, _)| c)
        .collect();
    // The pack entry of each scanned blob.
    let entry: Vec<Option<usize>> = scanned
        .iter()
        .map(|c| p.find(&c.new).map(|k| p.entry_of[k] as usize))
        .collect();
    let mut needed = vec![false; p.n];
    let mut yaml = vec![false; p.n];
    for (c, e) in scanned.iter().zip(&entry) {
        if let Some(e) = *e {
            needed[e] = true;
            yaml[e] |= ext(&c.path, &["yaml", "yml"]);
        }
    }
    let renames = Renames::new(p, &changes);
    let mut watch: HashMap<usize, Vec<&Change>> = HashMap::new();
    for (&c, e) in scanned.iter().zip(&entry) {
        if let Some(e) = *e
            && !renames.exact(c)
        {
            watch.entry(e).or_default().push(c);
        }
    }
    let hit = |c: &Change, r: u32| {
        let f = (r & 0xff) as u8;
        r & KNOWN == 0
            || ext(&c.path, &["p12", "pfx"])
            || f & ANY != 0
            || f & YAML != 0 && ext(&c.path, &["yaml", "yml"])
            || f & PHP != 0 && ext(&c.path, &["php"])
            || f & TF != 0 && ext(&c.path, &["tf", "hcl"])
    };
    // Screen first the blobs that would put the costliest rename detection in verification.
    let mut rank: HashMap<usize, usize> = HashMap::new();
    for (c, e) in scanned.iter().zip(&entry) {
        if let (b'T' | b'A', Some(e), Some(cost)) = (c.status, *e, renames.cost(c.commit)) {
            let r = rank.entry(e).or_default();
            *r = cost.max(*r);
        }
    }
    let (changes, scanned, commits) = (&changes, &scanned, &commits);
    std::thread::scope(|s| {
        // Gitleaks starts at the first certain candidate, and the `git log` of a commit that
        // needs rename detection as soon as it is known to be verified, while the screen runs.
        let (tx, rx) = std::sync::mpsc::channel::<Option<u32>>();
        let launcher = s.spawn(move || -> Result<_> {
            let (mut started, mut early) = (None, Early::default());
            while let Ok(first) = rx.recv() {
                if started.is_none() {
                    started = Some(gitleaks(s, ctx, end)?);
                }
                let batch: BTreeSet<u32> = first
                    .into_iter()
                    .chain(rx.try_iter().flatten())
                    .filter(|k| !early.launched.contains(k))
                    .collect();
                if batch.is_empty() {
                    continue;
                }
                // Every candidate path of these commits, which the filter narrows afterwards.
                let paths = changes
                    .iter()
                    .filter(|c| c.status != b'M')
                    .chain(scanned.iter().copied())
                    .filter(|c| batch.contains(&c.commit))
                    .map(|c| &c.path[..])
                    .collect();
                early
                    .logs
                    .push(log(ctx, base, end, commits, batch.iter().copied(), paths)?);
                early.launched.extend(batch);
            }
            Ok((early, started))
        });
        let res = {
            let opened: Vec<AtomicBool> = commits.iter().map(|_| AtomicBool::new(false)).collect();
            let any = AtomicBool::new(false);
            let tx = tx;
            let notify = |e: usize, r: u32| {
                for &c in watch.get(&e).into_iter().flatten() {
                    if r & BINARY != 0 || !hit(c, r) {
                        continue;
                    }
                    if renames.wide(c) {
                        if !opened[c.commit as usize].swap(true, Relaxed) {
                            let _ = tx.send(Some(c.commit));
                        }
                    } else if !any.swap(true, Relaxed) {
                        let _ = tx.send(None);
                    }
                }
            };
            traverse(p, &matcher, &needed, &yaml, &rank, end, &notify)
        };
        let early = launcher.join().unwrap();
        let res = res.ok_or(Reason::Timeout)?;
        let (early, started) = early?;

        let mut candidates: Vec<&Change> = Vec::new();
        let mut binary: Vec<&Change> = Vec::new();
        for (&c, e) in scanned.iter().zip(&entry) {
            let r = e.map_or(0, |e| res[e].load(Relaxed));
            if hit(c, r) && r & BINARY != 0 {
                binary.push(c);
            } else if hit(c, r) {
                candidates.push(c);
            }
        }
        // Git skips binary blobs unless an attribute forces a text diff.
        if !binary.is_empty() {
            let input: Vec<u8> = binary
                .iter()
                .flat_map(|c| c.path.iter().copied().chain([0]))
                .collect();
            let out = output(
                ctx,
                end,
                &["check-attr", "--stdin", "-z", "diff"],
                Some(&input),
                &[0],
            )?;
            let values: Vec<&[u8]> = out.split(|&b| b == 0).skip(2).step_by(3).collect();
            if values.len() < binary.len() {
                bail!("unexpected attributes");
            }
            candidates.extend(
                binary
                    .iter()
                    .zip(values)
                    .filter(|(_, v)| !matches!(*v, b"unspecified" | b"unset"))
                    .map(|(c, _)| *c),
            );
        }
        candidates.retain(|c| !renames.exact(c));
        let gitleaks = match started {
            Some(g) => g,
            None if candidates.is_empty() => return Ok(Some(Vec::new())),
            None => gitleaks(s, ctx, end)?,
        };
        verify(
            ctx,
            base,
            end,
            commits,
            changes,
            &candidates,
            &renames,
            early,
            gitleaks,
        )
        .map(Some)
    })
}

type Gitleaks<'s> = (
    std::thread::ScopedJoinHandle<'s, Result<Vec<Finding>>>,
    std::io::PipeWriter,
);

/// Gitleaks reading `git log -p` sections from a pipe; it reports findings in its own order,
/// which the report sorts.
fn gitleaks<'s>(
    s: &'s std::thread::Scope<'s, '_>,
    ctx: &'s Context,
    end: Instant,
) -> Result<Gitleaks<'s>> {
    let (reader, writer) = std::io::pipe()?;
    let handle = s.spawn(move || {
        super::run(
            ctx,
            "git",
            "history",
            None,
            super::Input::History(std::fs::File::from(std::os::fd::OwnedFd::from(reader))),
            remaining(end)?,
        )
    });
    Ok((handle, writer))
}

/// `git log` output of commits launched while the screen ran.
#[derive(Default)]
struct Early {
    logs: Vec<Vec<u8>>,
    launched: BTreeSet<u32>,
}

type Source = (Oid, std::sync::OnceLock<Option<usize>>, bool);

/// What Git's rename detection may pair within each commit.
struct Renames<'a> {
    p: &'a Pack,
    /// Deleted regular files, with their size once needed, and type changes by commit.
    deleted: HashMap<u32, Vec<Source>>,
    /// Deleted and added regular files by commit and blob.
    identical: HashMap<(u32, Oid), (usize, usize)>,
    added: HashMap<u32, usize>,
}

impl<'a> Renames<'a> {
    fn new(p: &'a Pack, changes: &[Change]) -> Self {
        let mut this = Self {
            p,
            deleted: HashMap::new(),
            identical: HashMap::new(),
            added: HashMap::new(),
        };
        for c in changes {
            match c.status {
                b'D' | b'T' => {
                    let file = c.status == b'D' && regular(c);
                    this.deleted.entry(c.commit).or_default().push((
                        c.old,
                        std::sync::OnceLock::new(),
                        file,
                    ));
                    if file {
                        this.identical.entry((c.commit, c.old)).or_default().0 += 1;
                    }
                }
                b'A' => {
                    *this.added.entry(c.commit).or_default() += 1;
                    if regular(c) {
                        this.identical.entry((c.commit, c.new)).or_default().1 += 1;
                    }
                }
                _ => {}
            }
        }
        this
    }

    /// Rename detection dominates a wide commit, roughly in proportion to added times deleted
    /// paths; None if the commit deletes nothing.
    fn cost(&self, commit: u32) -> Option<usize> {
        let deleted = self.deleted.get(&commit)?.len();
        Some((self.added.get(&commit).copied().unwrap_or(0) + 1) * (deleted + 1))
    }

    fn size(&self, oid: &Oid) -> Option<usize> {
        self.p
            .find(oid)
            .and_then(|k| self.p.object_size(self.p.entry_of[k] as usize))
    }

    /// Git pairs each added file with an unused identical deleted one first
    /// (find_exact_renames), so with at least as many identical deletions as additions, the
    /// section has no added lines.
    fn exact(&self, c: &Change) -> bool {
        c.status == b'A'
            && regular(c)
            && self
                .identical
                .get(&(c.commit, c.new))
                .is_some_and(|(d, a)| d >= a)
    }

    /// Whether the section may differ under a pathspec of candidates: an added file rename
    /// detection may pair, a type change, or a path Git cannot take on standard input.
    /// Otherwise only a regular file can pair inexactly, and estimate_similarity at the default
    /// 50% skips pairs where the smaller file is less than half the larger.
    fn wide(&self, c: &Change) -> bool {
        if c.path.contains(&b'\n') || c.status == b'T' {
            return true;
        }
        let Some(sources) = self.deleted.get(&c.commit).filter(|_| c.status == b'A') else {
            return false;
        };
        let added = regular(c).then(|| self.size(&c.new)).flatten();
        sources.iter().any(|(oid, s, file)| {
            *oid == c.new
                || *file
                    && match (s.get_or_init(|| self.size(oid)), added) {
                        (Some(s), Some(a)) => 2 * s.min(&a) >= *s.max(&a),
                        _ => regular(c),
                    }
        })
    }
}

fn regular(c: &Change) -> bool {
    c.mode & 0o170000 == 0o100000
}

fn log(
    ctx: &Context,
    base: Option<&str>,
    end: Instant,
    commits: &[(Oid, Oid, Vec<Oid>)],
    list: impl IntoIterator<Item = u32>,
    paths: BTreeSet<&[u8]>,
) -> Result<Vec<u8>> {
    let mut input = Vec::new();
    for k in list {
        input.extend_from_slice(to_hex(&commits[k as usize].0).as_bytes());
        input.push(b'\n');
    }
    if input.is_empty() {
        return Ok(Vec::new());
    }
    input.extend_from_slice(b"--\n");
    for p in paths.into_iter().filter(|p| !p.contains(&b'\n')) {
        input.extend_from_slice(b":(literal)");
        input.extend_from_slice(p);
        input.push(b'\n');
    }
    let mut args = vec![
        "-c",
        "core.quotePath=true",
        "log",
        "-p",
        "-U0",
        "--no-walk=unsorted",
        "--stdin",
    ];
    if base.is_none() {
        args.push("--diff-filter=tuxdb");
    }
    output(ctx, end, &args, Some(&input), &[0])
}

/// Runs Gitleaks on the `git log -p` sections of the candidate files only. Rename detection
/// pairs only added, deleted and type-changed entries, so a modified file, or an added file in
/// a commit that deletes nothing, keeps its exact section under a pathspec of candidates. Other
/// added files are shown with every added, deleted and type-changed path of their commit.
#[allow(clippy::too_many_arguments)]
fn verify(
    ctx: &Context,
    base: Option<&str>,
    end: Instant,
    commits: &[(Oid, Oid, Vec<Oid>)],
    changes: &[Change],
    candidates: &[&Change],
    renames: &Renames,
    early: Early,
    (gitleaks, mut writer): Gitleaks,
) -> Result<Vec<Finding>> {
    let mut wide: BTreeSet<u32> = BTreeSet::new();
    let mut narrow: BTreeMap<u32, BTreeSet<&[u8]>> = BTreeMap::new();
    for c in candidates {
        if renames.wide(c) {
            wide.insert(c.commit);
        } else {
            narrow.entry(c.commit).or_default().insert(&c.path);
        }
    }
    narrow.retain(|k, _| !wide.contains(k));
    // Spread the remaining wide commits over parallel processes, costliest first.
    let cost = |k: &u32| renames.cost(*k).unwrap_or(1);
    let mut order: Vec<u32> = wide.difference(&early.launched).copied().collect();
    order.sort_by_key(|k| std::cmp::Reverse(cost(k)));
    let mut batches: Vec<(usize, Vec<u32>)> =
        vec![(0, Vec::new()); tool::parallelism().clamp(1, order.len().max(1))];
    for k in order {
        let b = batches.iter_mut().min_by_key(|b| b.0).unwrap();
        b.0 += cost(&k);
        b.1.push(k);
    }
    let paths = |batch: &[u32]| -> BTreeSet<&[u8]> {
        changes
            .iter()
            .filter(|c| batch.contains(&c.commit) && c.status != b'M')
            .chain(
                candidates
                    .iter()
                    .copied()
                    .filter(|c| batch.contains(&c.commit)),
            )
            .map(|c| &c.path[..])
            .collect()
    };
    // Keep the candidates' sections: `diff --git a/P b/P` under a narrow pathspec, and any
    // section ending in `b/P` among the exact sections of a wide commit, which may be a rename.
    let mut keep: HashMap<String, (bool, BTreeSet<Vec<u8>>)> = HashMap::new();
    for c in candidates {
        let exact = !wide.contains(&c.commit);
        let mut header = if exact {
            let mut h = b"diff --git ".to_vec();
            h.extend(quote("a/", &c.path));
            h
        } else {
            Vec::new()
        };
        header.push(b' ');
        header.extend(quote("b/", &c.path));
        keep.entry(to_hex(&commits[c.commit as usize].0))
            .or_insert((exact, BTreeSet::new()))
            .1
            .insert(header);
    }
    let filter = |out: Vec<u8>| {
        let (mut commit, mut on) = (String::new(), true);
        let mut stream = Vec::new();
        for line in out.split_inclusive(|&b| b == b'\n') {
            if let Some(c) = line.strip_prefix(b"commit ") {
                commit = String::from_utf8_lossy(c.get(..40).unwrap_or_default()).into_owned();
                on = true;
            } else if line.starts_with(b"diff --git ") {
                let header = line.strip_suffix(b"\n").unwrap_or(line);
                on = keep.get(&commit).is_some_and(|(exact, h)| {
                    if *exact {
                        h.contains(header)
                    } else {
                        h.iter().any(|h| header.ends_with(h))
                    }
                });
            }
            if on {
                stream.extend_from_slice(line);
            }
        }
        stream
    };
    let narrow: Vec<_> = narrow.into_iter().collect();
    let wrote = std::thread::scope(|s| {
        let (done, ready) = std::sync::mpsc::channel();
        for (_, batch) in &batches {
            let done = done.clone();
            s.spawn(move || done.send(log(ctx, base, end, commits, batch.clone(), paths(batch))));
        }
        for part in narrow.chunks(narrow.len().div_ceil(tool::parallelism()).max(1)) {
            let done = done.clone();
            s.spawn(move || {
                done.send(log(
                    ctx,
                    base,
                    end,
                    commits,
                    part.iter().map(|(k, _)| *k),
                    part.iter().flat_map(|(_, p)| p.iter().copied()).collect(),
                ))
            });
        }
        drop(done);
        early
            .logs
            .into_iter()
            .map(Ok)
            .chain(ready)
            .try_for_each(|out| Ok::<_, anyhow::Error>(writer.write_all(&filter(out?))?))
    });
    drop(writer);
    let found = gitleaks.join().unwrap()?;
    wrote.map(|()| found)
}

#[test]
fn unread_tree_tails_are_still_checked() {
    use std::{io::Write, process::Command};
    let dir = tempfile::tempdir().unwrap();
    let git = |args: &[&str], input: Option<&[u8]>| {
        let mut child = Command::new("git")
            .current_dir(dir.path())
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.unwrap_or_default())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{args:?}");
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    let tree = |entries: &[(&str, &str, &str)]| {
        let mut t = Vec::new();
        for (mode, name, id) in entries {
            t.extend_from_slice(format!("{mode} {name}\0").as_bytes());
            t.extend(hex(id.as_bytes()).unwrap());
        }
        git(
            &["hash-object", "--literally", "-t", "tree", "-w", "--stdin"],
            Some(&t),
        )
    };
    git(&["init", "-q"], None);
    let blob = |text: &str| git(&["hash-object", "-w", "--stdin"], Some(text.as_bytes()));
    // Git reads mode 150000 as a submodule; the native walk rejects it.
    let odd = "1234567890123456789012345678901234567890";
    let sub = |text: &str| tree(&[("100644", "a.txt", &blob(text)), ("150000", "z", odd)]);
    let root =
        |sub: &str, top: &str| tree(&[("100644", "b.txt", &blob(top)), ("40000", "sub", sub)]);
    let first = git(&["commit-tree", &root(&sub("1\n"), "1\n"), "-m", "1"], None);
    let second = git(
        &[
            "commit-tree",
            &root(&sub("1\n"), "2\n"),
            "-p",
            &first,
            "-m",
            "2",
        ],
        None,
    );
    let third = git(
        &[
            "commit-tree",
            &root(&sub("2\n"), "2\n"),
            "-p",
            &second,
            "-m",
            "3",
        ],
        None,
    );
    git(&["update-ref", "refs/heads/main", &third], None);
    git(&["symbolic-ref", "HEAD", "refs/heads/main"], None);
    git(&["repack", "-adq"], None);
    let ctx = Context {
        input: dir.path().to_str().unwrap().into(),
        ..crate::fixture()
    };
    // The third commit changes `sub`, whose tail the range never read before.
    assert!(scan(&ctx, Some(&first)).is_none());
    assert!(scan(&ctx, None).is_none());
}

/// Compares the native path with the full Gitleaks scan on one repository, record by record:
/// `PAIKATA_HISTORY_PARITY=<checkout>[:<base>] cargo test --release history_parity -- --ignored`.
#[test]
#[ignore]
fn history_parity() {
    let spec = std::env::var("PAIKATA_HISTORY_PARITY").unwrap();
    let (input, base) = spec
        .split_once(':')
        .map_or((&spec[..], None), |(i, b)| (i, Some(b)));
    let ctx = Context {
        input: input.into(),
        ..crate::fixture()
    };
    let records = |f: Vec<Finding>| {
        let mut v: Vec<String> = f
            .iter()
            .map(|f| serde_json::to_string(f).unwrap())
            .collect();
        v.sort();
        v
    };
    let t = Instant::now();
    let native = scan(&ctx, base).expect("native path available").unwrap();
    let native_time = t.elapsed();
    let t = Instant::now();
    let full = super::scan(&ctx, "git", "history", base).unwrap();
    let full_time = t.elapsed();
    eprintln!(
        "history parity: {} findings; native {native_time:?}, full Gitleaks {full_time:?}",
        full.len()
    );
    assert_eq!(records(native), records(full));
}

#[test]
fn unusual_layouts_use_the_full_scan() {
    use std::process::Command;
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().to_str().unwrap();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(input)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}");
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    git(&["init", "-q"]);
    for n in 0..3 {
        std::fs::write(
            dir.path().join("a.txt"),
            format!("token = \"ghp_{n}aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z\"\n"),
        )
        .unwrap();
        git(&["add", "-A"]);
        git(&["commit", "-qm", &n.to_string()]);
    }
    // An exact rename adds no lines; of two identical copies of one deleted file, one is new.
    git(&["mv", "a.txt", "b.txt"]);
    git(&["commit", "-qm", "rename"]);
    std::fs::copy(dir.path().join("b.txt"), dir.path().join("c.txt")).unwrap();
    git(&["mv", "b.txt", "d.txt"]);
    git(&["add", "-A"]);
    git(&["commit", "-qm", "copy"]);
    let ctx = Context {
        input: input.into(),
        ..crate::fixture()
    };
    let records = |f: Vec<Finding>| {
        let mut v: Vec<String> = f
            .iter()
            .map(|f| serde_json::to_string(f).unwrap())
            .collect();
        v.sort();
        v
    };
    // Loose objects
    assert!(scan(&ctx, None).is_none());
    git(&["repack", "-adq"]);
    git(&["prune-packed"]);
    let found = records(scan(&ctx, None).unwrap().unwrap());
    assert_eq!(found.len(), 4);
    assert_eq!(
        found,
        records(super::scan(&ctx, "git", "history", None).unwrap())
    );
    let first = git(&["rev-list", "--max-parents=0", "HEAD"]);
    assert_eq!(
        records(scan(&ctx, Some(&first)).unwrap().unwrap()),
        records(super::scan(&ctx, "git", "history", Some(&first)).unwrap())
    );
    // An exhausted budget is a timeout, never a clean result.
    use clap::Parser;
    let late = Context {
        cli: Box::leak(Box::new(crate::Cli::parse_from([
            "paikata",
            "--timeout",
            "0",
            "scan",
            input,
        ]))),
        ..Context {
            input: input.into(),
            ..crate::fixture()
        }
    };
    let Some(Err(error)) = scan(&late, None) else {
        panic!("expected a timeout")
    };
    assert!(matches!(error.downcast_ref(), Some(Reason::Timeout)));
    // Non-default diff output, such as copy detection, is left to the full scan.
    git(&["config", "diff.renames", "copies"]);
    assert!(scan(&ctx, None).is_none());
    git(&["config", "--unset", "diff.renames"]);
    // A full scan of a shallow history is unsupported; a range above the boundary is native.
    std::fs::write(dir.path().join(".git/shallow"), format!("{first}\n")).unwrap();
    assert!(scan(&ctx, None).is_none());
    assert!(scan(&ctx, Some(&first)).is_some());
    std::fs::remove_file(dir.path().join(".git/shallow")).unwrap();
    // Replacement refs change what git log shows.
    git(&["replace", &first, &git(&["rev-parse", "HEAD"])]);
    assert!(scan(&ctx, None).is_none());
}
