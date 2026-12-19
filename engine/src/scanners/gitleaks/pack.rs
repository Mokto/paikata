//! Read-only access to one Git pack: each delta tree is resolved from its base once.
use std::{fs::File, os::fd::AsRawFd, path::Path};

struct Map {
    ptr: *mut libc::c_void,
    len: usize,
}
// The mapping is private and read-only.
unsafe impl Send for Map {}
unsafe impl Sync for Map {}
impl Map {
    fn open(path: &Path) -> Option<Self> {
        let file = File::open(path).ok()?;
        let len = usize::try_from(file.metadata().ok()?.len()).ok()?;
        if len == 0 {
            return None;
        }
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        (ptr != libc::MAP_FAILED).then_some(Self { ptr, len })
    }
    fn bytes(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr.cast(), self.len) }
    }
}
impl Drop for Map {
    fn drop(&mut self) {
        unsafe { libc::munmap(self.ptr, self.len) };
    }
}

pub const COMMIT: u8 = 1;
pub const TREE: u8 = 2;
pub const BLOB: u8 = 3;
pub const TAG: u8 = 4;
const OFS_DELTA: u8 = 6;
const REF_DELTA: u8 = 7;
pub const NONE: u32 = u32::MAX;

pub struct Entry {
    /// Object type; a delta takes its base's type.
    pub kind: u8,
    delta: bool,
    pub size: usize,
    data: usize,
    end: usize,
    /// Entry index of the delta base.
    pub base: u32,
}

pub struct Pack {
    pack: Map,
    idx: Map,
    pub n: usize,
    /// In pack offset order.
    pub entries: Vec<Entry>,
    /// Object ID position of each entry, and the reverse.
    pub pos: Vec<u32>,
    pub entry_of: Vec<u32>,
    child_start: Vec<u32>,
    children: Vec<u32>,
}

fn be32(b: &[u8], i: usize) -> u32 {
    u32::from_be_bytes(b[i..i + 4].try_into().unwrap())
}

impl Pack {
    pub fn oid(&self, pos: usize) -> &[u8] {
        &self.idx.bytes()[1032 + pos * 20..1052 + pos * 20]
    }

    pub fn find(&self, oid: &[u8; 20]) -> Option<usize> {
        let i = self.idx.bytes();
        let first = oid[0] as usize;
        let (mut lo, mut hi) = (
            if first == 0 {
                0
            } else {
                be32(i, 4 + 4 * first) as usize
            },
            be32(i, 8 + 4 * first) as usize,
        );
        while lo < hi {
            let mid = (lo + hi) / 2;
            match self.oid(mid).cmp(oid) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Some(mid),
            }
        }
        None
    }

    /// Parses a version 2 index and every entry header. Returns None for anything unexpected.
    pub fn open(path: &Path) -> Option<Self> {
        let idx = Map::open(&path.with_extension("idx"))?;
        let pack = Map::open(path)?;
        let (i, p) = (idx.bytes(), pack.bytes());
        if i.len() < 1032 || &i[..8] != b"\xfftOc\0\0\0\x02" || p.len() < 32 || &p[..4] != b"PACK" {
            return None;
        }
        let n = be32(i, 1028) as usize;
        if !matches!(be32(p, 4), 2 | 3) || be32(p, 8) as usize != n || i.len() < 1032 + n * 28 + 40
        {
            return None;
        }
        let offsets = 1032 + n * 24;
        let large = offsets + n * 4;
        let mut by_offset = Vec::with_capacity(n);
        for k in 0..n {
            let o = be32(i, offsets + 4 * k);
            let o = if o & 0x8000_0000 == 0 {
                o as usize
            } else {
                let j = large + 8 * (o & 0x7fff_ffff) as usize;
                usize::try_from(u64::from_be_bytes(i.get(j..j + 8)?.try_into().unwrap())).ok()?
            };
            by_offset.push((o, k as u32));
        }
        by_offset.sort_unstable();
        let trailer = p.len() - 20;
        let mut entries = Vec::with_capacity(n);
        let mut refs = Vec::new();
        for (e, &(offset, _)) in by_offset.iter().enumerate() {
            let end = by_offset.get(e + 1).map_or(trailer, |x| x.0);
            if offset < 12 || offset >= end || end > trailer {
                return None;
            }
            let mut j = offset;
            let mut c = p[j];
            j += 1;
            let kind = (c >> 4) & 7;
            let mut size = (c & 15) as usize;
            let mut shift = 4;
            while c & 0x80 != 0 {
                c = *p.get(j)?;
                j += 1;
                if shift > 56 {
                    return None;
                }
                size |= ((c & 0x7f) as usize) << shift;
                shift += 7;
            }
            let mut base = NONE;
            match kind {
                OFS_DELTA => {
                    let mut c = *p.get(j)?;
                    j += 1;
                    let mut rel = (c & 0x7f) as usize;
                    while c & 0x80 != 0 {
                        c = *p.get(j)?;
                        j += 1;
                        rel = rel.checked_add(1)?.checked_shl(7)? | (c & 0x7f) as usize;
                    }
                    let b = offset.checked_sub(rel)?;
                    base = by_offset.binary_search_by_key(&b, |x| x.0).ok()? as u32;
                }
                REF_DELTA => {
                    refs.push((e, j));
                    j += 20;
                }
                COMMIT | TREE | BLOB | TAG => {}
                _ => return None,
            }
            if j >= end {
                return None;
            }
            entries.push(Entry {
                kind,
                delta: matches!(kind, OFS_DELTA | REF_DELTA),
                size,
                data: j,
                end,
                base,
            });
        }
        let pos: Vec<u32> = by_offset.iter().map(|x| x.1).collect();
        let mut entry_of = vec![NONE; n];
        for (e, &k) in pos.iter().enumerate() {
            entry_of[k as usize] = e as u32;
        }
        let mut this = Self {
            pack,
            idx,
            n,
            entries,
            pos,
            entry_of,
            child_start: Vec::new(),
            children: Vec::new(),
        };
        for (e, j) in refs {
            let oid: [u8; 20] = this.pack.bytes()[j..j + 20].try_into().unwrap();
            // A thin pack's external base is unresolved; its subtree stays unknown.
            if let Some(k) = this.find(&oid) {
                this.entries[e].base = this.entry_of[k];
            }
        }
        // Delta types follow their base, and a cycle would never reach a base.
        let mut kind = vec![0u8; n];
        for e in 0..n {
            let mut x = e;
            let mut steps = 0;
            while this.entries[x].base != NONE && kind[x] == 0 {
                x = this.entries[x].base as usize;
                steps += 1;
                if steps > n {
                    return None;
                }
            }
            let k = if kind[x] != 0 {
                kind[x]
            } else {
                this.entries[x].kind
            };
            let mut y = e;
            while kind[y] == 0 && y != x {
                kind[y] = k;
                y = this.entries[y].base as usize;
            }
            kind[x] = k;
        }
        for (e, k) in kind.into_iter().enumerate() {
            this.entries[e].kind = k;
        }
        let mut start = vec![0u32; n + 1];
        for e in &this.entries {
            if e.base != NONE {
                start[e.base as usize + 1] += 1;
            }
        }
        for k in 0..n {
            start[k + 1] += start[k];
        }
        let mut fill = start.clone();
        let mut children = vec![0u32; start[n] as usize];
        for (k, e) in this.entries.iter().enumerate() {
            if e.base != NONE {
                children[fill[e.base as usize] as usize] = k as u32;
                fill[e.base as usize] += 1;
            }
        }
        this.child_start = start;
        this.children = children;
        Some(this)
    }

    pub fn kids(&self, e: usize) -> &[u32] {
        &self.children[self.child_start[e] as usize..self.child_start[e + 1] as usize]
    }

    /// Whether the entry stores a whole object. A delta whose base is missing is never reached.
    pub fn root(&self, e: usize) -> bool {
        !self.entries[e].delta
    }

    pub fn inflate(&self, e: usize, out: &mut Vec<u8>) -> Option<()> {
        thread_local!(static Z: std::cell::RefCell<flate2::Decompress> =
            std::cell::RefCell::new(flate2::Decompress::new(true)));
        let en = &self.entries[e];
        let data = &self.pack.bytes()[en.data..en.end];
        // DEFLATE expands at most 1032:1; a larger declared size is corrupt, not worth zeroing.
        if en.size > data.len().saturating_mul(1032) + 64 {
            return None;
        }
        out.clear();
        out.try_reserve_exact(en.size).ok()?;
        out.resize(en.size, 0);
        Z.with_borrow_mut(|z| {
            z.reset(true);
            let status = z
                .decompress(data, out, flate2::FlushDecompress::Finish)
                .ok()?;
            (status == flate2::Status::StreamEnd
                && z.total_in() == data.len() as u64
                && z.total_out() == en.size as u64)
                .then_some(())
        })
    }
}

impl Pack {
    /// Size of the object an entry stores; a delta records it after its base size.
    pub fn object_size(&self, e: usize) -> Option<usize> {
        let en = &self.entries[e];
        if !en.delta {
            return Some(en.size);
        }
        let mut head = Vec::new();
        self.inflate(e, &mut head)?;
        let mut i = 0;
        varint(&head, &mut i)?;
        varint(&head, &mut i)
    }
}

fn varint(d: &[u8], i: &mut usize) -> Option<usize> {
    let mut v = 0usize;
    let mut s = 0;
    loop {
        let c = *d.get(*i)?;
        *i += 1;
        v |= ((c & 0x7f) as usize).checked_shl(s)?;
        s += 7;
        if c & 0x80 == 0 {
            return Some(v);
        }
        if s > 63 {
            return None;
        }
    }
}

/// Appends a target range, merging with the previous one when they touch.
fn push(dirty: &mut Vec<(usize, usize)>, a: usize, b: usize) {
    match dirty.last_mut() {
        Some(l) if a <= l.1 => l.1 = l.1.max(b),
        _ => dirty.push((a, b)),
    }
}

/// Applies a Git delta. `dirty` receives sorted target ranges whose bytes, or whose neighbouring
/// byte, did not come from the same contiguous copy of the base. `plain` says whether the base is
/// valid UTF-8 without a vertical tab, and then whether the target is: each copy starts and ends
/// on a character boundary and each insert is plain by itself.
pub fn apply(
    base: &[u8],
    delta: &[u8],
    out: &mut Vec<u8>,
    dirty: &mut Vec<(usize, usize)>,
    plain: &mut bool,
) -> Option<()> {
    let boundary = |o: usize| base.get(o).is_none_or(|&b| (b as i8) >= -0x40);
    let mut i = 0;
    if varint(delta, &mut i)? != base.len() {
        return None;
    }
    let size = varint(delta, &mut i)?;
    out.clear();
    out.try_reserve_exact(size).ok()?;
    dirty.clear();
    let mut src_end = usize::MAX;
    while i < delta.len() {
        let op = delta[i];
        i += 1;
        let t = out.len();
        if op & 0x80 != 0 {
            let (mut off, mut len) = (0usize, 0usize);
            for k in 0..4 {
                if op & (1 << k) != 0 {
                    off |= (*delta.get(i)? as usize) << (8 * k);
                    i += 1;
                }
            }
            for k in 0..3 {
                if op & (0x10 << k) != 0 {
                    len |= (*delta.get(i)? as usize) << (8 * k);
                    i += 1;
                }
            }
            if len == 0 {
                len = 0x10000;
            }
            out.extend_from_slice(base.get(off..off.checked_add(len)?)?);
            *plain &= boundary(off) && boundary(off + len);
            if off != src_end && !(t == 0 && off == 0) {
                push(dirty, t.saturating_sub(1), t + 1);
            }
            src_end = off + len;
        } else if op != 0 {
            let insert = delta.get(i..i + op as usize)?;
            *plain = *plain
                && simdutf8::basic::from_utf8(insert).is_ok()
                && memchr::memchr(11, insert).is_none();
            out.extend_from_slice(insert);
            i += op as usize;
            push(dirty, t.saturating_sub(1), t + op as usize + 1);
            src_end = usize::MAX;
        } else {
            return None;
        }
        if out.len() > size {
            return None;
        }
    }
    if out.len() != size {
        return None;
    }
    if src_end != base.len() && size > 0 {
        push(dirty, size - 1, size);
    }
    Some(())
}

#[test]
fn delta_ranges_cover_inserts_and_copy_seams() {
    let base = b"abc\ndef\n";
    let (mut out, mut dirty) = (Vec::new(), Vec::new());
    // copy(0, 4) + insert "X\n" + copy(4, 4)
    apply(
        base,
        &[8, 10, 0x90, 4, 2, b'X', b'\n', 0x91, 4, 4],
        &mut out,
        &mut dirty,
        &mut false,
    )
    .unwrap();
    assert_eq!(
        (&out[..], &dirty[..]),
        (&b"abc\nX\ndef\n"[..], &[(3, 7)][..])
    );
    // one contiguous copy, even when split, is clean
    apply(
        base,
        &[8, 8, 0x90, 3, 0x91, 3, 5],
        &mut out,
        &mut dirty,
        &mut false,
    )
    .unwrap();
    assert!(dirty.is_empty());
    // copying from the middle changes the context at the start
    apply(base, &[8, 4, 0x91, 4, 4], &mut out, &mut dirty, &mut false).unwrap();
    assert_eq!(dirty, [(0, 1)]);
    // truncation changes the context at the end
    apply(base, &[8, 4, 0x90, 4], &mut out, &mut dirty, &mut false).unwrap();
    assert_eq!(dirty, [(3, 4)]);
    assert!(apply(base, &[9, 4, 0x90, 4], &mut out, &mut dirty, &mut false).is_none());
    assert!(apply(base, &[8, 4, 0x90, 9], &mut out, &mut dirty, &mut false).is_none());
    assert!(apply(base, &[8, 4, 0], &mut out, &mut dirty, &mut false).is_none());
    let base = "é\nab".as_bytes();
    let mut plain = true;
    apply(
        base,
        &[5, 6, 0x91, 2, 3, 3, 0xc3, 0xa9, b'x'],
        &mut out,
        &mut dirty,
        &mut plain,
    )
    .unwrap();
    assert!(plain && std::str::from_utf8(&out).is_ok());
    // A copy that splits é, then an insert that is not valid by itself.
    apply(base, &[5, 2, 0x91, 1, 2], &mut out, &mut dirty, &mut plain).unwrap();
    assert!(!plain);
    plain = true;
    apply(base, &[5, 1, 1, 0xa9], &mut out, &mut dirty, &mut plain).unwrap();
    assert!(!plain);
    plain = true;
    apply(base, &[5, 1, 1, 11], &mut out, &mut dirty, &mut plain).unwrap();
    assert!(!plain);
    // Random copies and inserts over multibyte text: known plain implies plain.
    let base = "aé€😀\nb".repeat(8).into_bytes();
    let mut seed = 7u64;
    let mut next = |n: usize| {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (seed >> 33) as usize % n
    };
    let mut kept = 0;
    for _ in 0..2000 {
        let (mut ops, mut size) = (Vec::new(), 0);
        for _ in 0..1 + next(5) {
            if next(3) == 0 {
                ops.extend([1, [0xc3, 0xa9, b'x', 0x80, 0xf0, 11][next(6)]]);
                size += 1;
            } else {
                let off = next(base.len());
                let len = (1 + next(6)).min(base.len() - off);
                ops.extend([0x91, off as u8, len as u8]);
                size += len;
            }
        }
        let mut delta = vec![base.len() as u8, size as u8];
        delta.extend(ops);
        let mut plain = true;
        apply(&base, &delta, &mut out, &mut dirty, &mut plain).unwrap();
        assert!(
            !plain || std::str::from_utf8(&out).is_ok() && !out.contains(&11),
            "{delta:?}"
        );
        kept += usize::from(plain);
    }
    assert!(kept > 0);
}

#[test]
fn every_object_matches_git() {
    use std::process::Command;
    let dir = tempfile::tempdir().unwrap();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(dir.path())
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}");
        out.stdout
    };
    git(&["init", "-q"]);
    std::fs::write(dir.path().join("empty"), []).unwrap();
    let mut text = String::new();
    for n in 0..60 {
        let at = text.floor_char_boundary(text.len() * (n % 5) / 5);
        let at = text[..at].rfind('\n').map_or(0, |p| p + 1);
        text.insert_str(at, &format!("línea {n} ✓\n"));
        std::fs::write(dir.path().join("a.txt"), &text).unwrap();
        std::fs::write(dir.path().join(format!("b{}.txt", n % 3)), text.repeat(2)).unwrap();
        git(&["add", "-A"]);
        git(&["commit", "-qm", &n.to_string()]);
    }
    git(&["repack", "-adfq", "--depth=20", "--window=50"]);
    let pack = std::fs::read_dir(dir.path().join(".git/objects/pack"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|e| e == "pack"))
        .unwrap();
    let mut p = Pack::open(&pack).unwrap();
    assert!(p.entries.iter().any(|e| e.base != NONE));
    let end = p.entries[0].end;
    for wrong in [end - 1, end + 1] {
        p.entries[0].end = wrong;
        assert!(p.inflate(0, &mut Vec::new()).is_none());
    }
    p.entries[0].end = end;
    let all = git(&["cat-file", "--batch-all-objects", "--batch", "--unordered"]);
    let mut objects = std::collections::HashMap::new();
    let mut rest = &all[..];
    while !rest.is_empty() {
        let nl = rest.iter().position(|&b| b == b'\n').unwrap();
        let header = std::str::from_utf8(&rest[..nl]).unwrap().to_owned();
        let size: usize = header.split(' ').nth(2).unwrap().parse().unwrap();
        objects.insert(
            header[..40].to_owned(),
            rest[nl + 1..nl + 1 + size].to_vec(),
        );
        rest = &rest[nl + 2 + size..];
    }
    let mut seen = 0;
    let (mut buf, mut dirty) = (Vec::new(), Vec::new());
    let mut stack: Vec<(usize, Vec<u8>, bool)> = (0..p.n)
        .filter(|&e| p.root(e))
        .map(|e| {
            let mut d = Vec::new();
            p.inflate(e, &mut d).unwrap();
            let plain = std::str::from_utf8(&d).is_ok() && !d.contains(&11);
            (e, d, plain)
        })
        .collect();
    let (mut kept, mut lost) = (0, 0);
    while let Some((e, d, plain)) = stack.pop() {
        let hex: String = p
            .oid(p.pos[e] as usize)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(objects[&hex], d, "{hex}");
        seen += 1;
        for &c in p.kids(e) {
            let mut out = Vec::new();
            p.inflate(c as usize, &mut buf).unwrap();
            let mut valid = plain;
            apply(&d, &buf, &mut out, &mut dirty, &mut valid).unwrap();
            assert!(!valid || std::str::from_utf8(&out).is_ok());
            kept += usize::from(valid);
            lost += usize::from(plain && !valid && std::str::from_utf8(&out).is_ok());
            stack.push((c as usize, out, valid));
        }
    }
    assert_eq!(seen, objects.len());
    // Deltas of valid text mostly stay known valid; a few split a character at a copy seam.
    assert!(kept > 0, "{kept} {lost}");
}
