use std::{fs::File, os::unix::fs::FileExt, time::Instant};

const PAGE: usize = 4096;

fn word(data: &[u8], offset: usize) -> Option<usize> {
    Some(u32::from_le_bytes(data.get(offset..offset + 4)?.try_into().ok()?) as usize)
}

fn long(data: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        data.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

// bbolt v2 alternates two checksummed meta pages. Never use an older transaction
// to answer a negative lookup when the newer page is unreadable.
fn meta(header: &[u8], id: u64) -> Option<(u64, u64, u64)> {
    let tx = long(header, 64)?;
    let checksum = header
        .get(16..72)?
        .iter()
        .fold(0xcbf29ce484222325u64, |h, b| {
            (h ^ u64::from(*b)).wrapping_mul(0x100000001b3)
        });
    if long(header, 0)? != id
        || long(header, 8)? != 4
        || word(header, 16)? != 0xed0cdaed
        || word(header, 20)? != 2
        || long(header, 24)? != PAGE as u64
        || tx % 2 != id
        || checksum != long(header, 72)?
    {
        return None;
    }
    Some((tx, long(header, 32)?, long(header, 56)?))
}

pub(super) struct Database {
    file: File,
    root: u64,
    end: u64,
    deadline: Instant,
    remaining: usize,
}

impl Database {
    pub(super) fn open(file: File, deadline: Instant) -> Option<Self> {
        file.try_lock_shared().ok()?;
        let mut headers = [0; PAGE * 2];
        file.read_exact_at(&mut headers, 0).ok()?;
        let a = meta(&headers, 0)?;
        let b = meta(&headers[PAGE..], 1)?;
        let (_, root, end) = a.max(b);
        if a.0.abs_diff(b.0) != 1 || end > file.metadata().ok()?.len() / PAGE as u64 {
            return None;
        }
        Some(Self {
            file,
            root,
            end,
            deadline,
            remaining: 128 << 20,
        })
    }

    pub(super) fn root(&self) -> [u8; 16] {
        let mut header = [0; 16];
        header[..8].copy_from_slice(&self.root.to_le_bytes());
        header
    }

    pub(super) fn visit(
        &mut self,
        bucket: &[u8],
        buckets: bool,
        keys: Option<&[&str]>,
        mut visit: impl FnMut(&str, &[u8]) -> Option<()>,
    ) -> Option<()> {
        let id = long(bucket, 0)?;
        let inline = bucket.get(16..)?;
        if id == 0 {
            if buckets || inline.len() > PAGE / 4 || long(inline, 0)? != 0 || word(inline, 12)? != 0
            {
                return None;
            }
            return self.walk(inline, buckets, keys, ("", None), 0, &mut visit);
        }
        if !inline.is_empty() {
            return None;
        }
        let page = self.page(id)?;
        self.walk(&page, buckets, keys, ("", None), 0, &mut visit)
    }

    fn page(&mut self, id: u64) -> Option<Vec<u8>> {
        if id < 2 || id >= self.end || Instant::now() >= self.deadline {
            return None;
        }
        let offset = id * PAGE as u64;
        let mut buf = vec![0; PAGE];
        self.file.read_exact_at(&mut buf, offset).ok()?;
        let pages = word(&buf, 12)?.checked_add(1)?;
        if long(&buf, 0)? != id || pages > 1024 || id + pages as u64 > self.end {
            return None;
        }
        self.remaining = self.remaining.checked_sub(pages * PAGE)?;
        if pages > 1 {
            buf.resize(pages * PAGE, 0);
            self.file
                .read_exact_at(&mut buf[PAGE..], offset + PAGE as u64)
                .ok()?;
        }
        Some(buf)
    }

    fn walk(
        &mut self,
        page: &[u8],
        buckets: bool,
        keys: Option<&[&str]>,
        (lower, upper): (&str, Option<&str>),
        depth: u8,
        visit: &mut impl FnMut(&str, &[u8]) -> Option<()>,
    ) -> Option<()> {
        if depth > 12 || Instant::now() >= self.deadline {
            return None;
        }
        let header = word(page, 8)?;
        let count = header >> 16;
        let branch = match header & 0xffff {
            1 if long(page, 0)? != 0 => true,
            2 => false,
            _ => return None,
        };
        let mut next = 16 + count * 16;
        if count == 0 || next > page.len() {
            return None;
        }
        let mut previous = "";
        let mut children = Vec::new();
        for at in (16..next).step_by(16) {
            let field = if branch { at } else { at + 4 };
            // Offsets are relative to the element, not the page.
            if word(page, field)?.checked_add(at)? != next {
                return None;
            }
            let end = next.checked_add(word(page, field + 4)?)?;
            let key = std::str::from_utf8(page.get(next..end)?).ok()?;
            if key <= previous
                || (at == 16 && !lower.is_empty() && key != lower)
                || upper.is_some_and(|end| key >= end)
            {
                return None;
            }
            next = end;
            if branch {
                let child = long(page, at + 8)?;
                if child < 2 || child >= self.end {
                    return None;
                }
                children.push((key, child));
            } else {
                if word(page, at)? != usize::from(buckets) {
                    return None;
                }
                next = end.checked_add(word(page, at + 12)?)?;
                let value = page.get(end..next)?;
                if keys.is_none_or(|k| k.binary_search(&key).is_ok()) {
                    visit(key, value)?;
                }
            }
            previous = key;
        }
        // Each branch key is the first key of its subtree. Batch the sorted
        // requests so each selected page is read once, including negative lookups.
        let mut pending = keys;
        for (i, &(first, id)) in children.iter().enumerate() {
            let end = children.get(i + 1).map(|p| p.0).or(upper);
            let mut selected = pending;
            if let (Some(names), Some(last)) = (pending, end) {
                let (left, right) = names.split_at(names.partition_point(|s| *s < last));
                selected = Some(left);
                pending = Some(right);
            }
            if selected.is_none_or(|names| !names.is_empty()) {
                let child = self.page(id)?;
                self.walk(&child, buckets, selected, (first, end), depth + 1, visit)?;
            }
        }
        Some(())
    }
}

#[test]
fn branch_boundaries_overflow_and_corruption() {
    use std::{io::Write, time::Duration};

    let mut bytes = vec![0u8; PAGE * 6];
    for id in 0..2 {
        let header = &mut bytes[id * PAGE..][..80];
        header[0] = id as u8;
        header[8] = 4;
        header[16..20].copy_from_slice(&0xed0cdaedu32.to_le_bytes());
        header[20] = 2;
        header[24..28].copy_from_slice(&(PAGE as u32).to_le_bytes());
        header[32] = 2;
        header[56] = 6;
        header[64] = id as u8;
        let digest = header[16..72].iter().fold(0xcbf29ce484222325u64, |h, b| {
            (h ^ u64::from(*b)).wrapping_mul(0x100000001b3)
        });
        header[72..80].copy_from_slice(&digest.to_le_bytes());
    }
    let root = &mut bytes[2 * PAGE..];
    root[0] = 2;
    root[8] = 1;
    root[10] = 2;
    root[16] = 32;
    root[20] = 1;
    root[24] = 3;
    root[32] = 17;
    root[36] = 1;
    root[40] = 4;
    root[48..50].copy_from_slice(b"az");
    for (id, key) in [(3, b'a'), (4, b'z')] {
        let leaf = &mut bytes[id * PAGE..];
        leaf[0] = id as u8;
        leaf[8] = 2;
        leaf[10] = 1;
        leaf[12] = (id == 4) as u8;
        leaf[20] = 16;
        leaf[24] = 1;
        let size = if id == 4 { PAGE } else { 1 };
        leaf[28..32].copy_from_slice(&(size as u32).to_le_bytes());
        leaf[32] = key;
    }
    let read = |data: &[u8]| {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(data).unwrap();
        let mut db = Database::open(file, Instant::now() + Duration::from_secs(1))?;
        let mut found = Vec::new();
        db.visit(
            &db.root(),
            false,
            Some(&["!", "a", "b", "z", "~"]),
            |key, value| {
                found.push((key.to_owned(), value.len()));
                Some(())
            },
        )?;
        Some(found)
    };
    assert_eq!(
        read(&bytes),
        Some(vec![("a".into(), 1), ("z".into(), PAGE)])
    );
    for at in [
        PAGE + 72,
        2 * PAGE + 49,
        3 * PAGE + 20,
        4 * PAGE + 12,
        4 * PAGE + 32,
    ] {
        let mut bad = bytes.clone();
        bad[at] ^= 1;
        assert!(read(&bad).is_none(), "corrupt byte {at}");
    }
    assert!(read(&bytes[..bytes.len() - 1]).is_none());
}
