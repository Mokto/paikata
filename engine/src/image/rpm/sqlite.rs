//! Read only the two rowid tables needed from a closed RPM SQLite database.
//! https://sqlite.org/fileformat2.html#b_tree_pages
use std::{collections::HashSet, time::Instant};

const PAGE: usize = 4096;

fn short(data: &[u8]) -> Option<usize> {
    Some(u16::from_be_bytes(data.first_chunk().copied()?) as usize)
}

pub(super) fn word(data: &[u8]) -> Option<usize> {
    Some(u32::from_be_bytes(data.first_chunk().copied()?) as usize)
}

fn varint(data: &mut &[u8]) -> Option<usize> {
    let mut value = 0;
    for _ in 0..4 {
        let b = *data.split_off_first()?;
        value = (value << 7) | usize::from(b & 127);
        if b < 128 {
            return Some(value);
        }
    }
    None
}

struct Database<'a> {
    pages: &'a [[u8; PAGE]],
    seen: HashSet<usize>,
    deadline: Instant,
}

impl<'a> Database<'a> {
    fn page(&mut self, number: usize) -> Option<&'a [u8; PAGE]> {
        if Instant::now() >= self.deadline || !self.seen.insert(number) {
            return None;
        }
        self.pages.get(number.checked_sub(1)?)
    }

    fn table(&mut self, root: usize, mut row: impl FnMut(&[u8]) -> Option<()>) -> Option<()> {
        let mut pending = vec![(root, 0)];
        let mut previous = 0;
        let mut record = Vec::new();
        while let Some((number, depth)) = pending.pop() {
            let page = self.page(number)?;
            let header = if number == 1 { 100 } else { 0 };
            let interior = match page[header] {
                5 if depth < 3 => true,
                13 => false,
                _ => return None,
            };
            let count = short(&page[header + 3..])?;
            let start = short(&page[header + 5..])?;
            let pointers = header + if interior { 12 } else { 8 };
            if count == 0 || start < pointers + 2 * count || start >= PAGE {
                return None;
            }
            let offsets = page[pointers..pointers + 2 * count].as_chunks::<2>().0;
            if interior {
                if pending.len() + count + 1 > self.pages.len() {
                    return None;
                }
                pending.push((word(&page[header + 8..])?, depth + 1));
                for offset in offsets.iter().rev() {
                    let at = short(offset)?;
                    if at < start || at > PAGE - 5 {
                        return None;
                    }
                    pending.push((word(&page[at..])?, depth + 1));
                }
                continue;
            }
            let mut used = [false; PAGE];
            for offset in offsets {
                let at = short(offset)?;
                if at < start {
                    return None;
                }
                let mut cell = page.get(at..)?;
                let size = varint(&mut cell)?;
                let key = varint(&mut cell)?;
                if key <= previous || size > 2 << 20 {
                    return None;
                }
                previous = key;
                let local = if size <= PAGE - 35 {
                    size
                } else {
                    // SQLite reserves four bytes on each overflow page for its successor.
                    const MIN: usize = (PAGE - 12) * 32 / 255 - 23;
                    let n = MIN + (size - MIN) % (PAGE - 4);
                    if n > PAGE - 35 { MIN } else { n }
                };
                let bytes = cell.split_off(..local)?;
                let mut next = if local == size {
                    0
                } else {
                    word(cell.split_off(..4)?)?
                };
                let occupied = &mut used[at..PAGE - cell.len()];
                if occupied.contains(&true) {
                    return None;
                }
                occupied.fill(true);
                record.clear();
                record.extend_from_slice(bytes);
                while record.len() < size {
                    let overflow = self.page(next)?;
                    next = word(overflow)?;
                    let n = (size - record.len()).min(PAGE - 4);
                    record.extend_from_slice(&overflow[4..4 + n]);
                }
                if next != 0 {
                    return None;
                }
                row(&record)?;
            }
        }
        Some(())
    }
}

fn text<'a>(header: &mut &[u8], data: &mut &'a [u8]) -> Option<&'a str> {
    let code = varint(header)?;
    if code % 2 == 0 {
        return None;
    }
    std::str::from_utf8(data.split_off(..code.checked_sub(13)? / 2)?).ok()
}

fn schema(kind: &str, name: &str, table: &str, sql: &str) -> bool {
    if kind == "index" {
        return !table.eq_ignore_ascii_case("Packages")
            && ["key", "hnum"]
                .iter()
                .any(|column| sql == format!("CREATE INDEX '{name}' ON '{table}'({column} ASC)"));
    }
    if kind != "table" || name != table {
        return false;
    }
    match name {
        "Packages" => {
            sql == "CREATE TABLE 'Packages' (hnum INTEGER PRIMARY KEY AUTOINCREMENT,blob BLOB NOT NULL)"
        }
        "sqlite_sequence" => sql == "CREATE TABLE sqlite_sequence(name,seq)",
        "sqlite_stat1" => sql == "CREATE TABLE sqlite_stat1(tbl,idx,stat)",
        _ => {
            const COLUMNS: &str = "NOT NULL, hnum INTEGER NOT NULL, idx INTEGER NOT NULL, FOREIGN KEY (hnum) REFERENCES 'Packages'(hnum)";
            !name.to_ascii_lowercase().starts_with("sqlite_")
                && ["TEXT", "BLOB"]
                    .iter()
                    .any(|ty| sql == format!("CREATE TABLE '{name}' (key '{ty}' {COLUMNS})"))
        }
    }
}

pub(super) fn packages(
    bytes: &[u8],
    deadline: Instant,
    mut visit: impl FnMut(&[u8]) -> Option<()>,
) -> Option<()> {
    let (pages, rest) = bytes.as_chunks::<PAGE>();
    let first = pages.first()?;
    if !rest.is_empty()
        || !first.starts_with(b"SQLite format 3\0\x10\0")
        || !matches!(&first[18..20], [1, 1] | [2, 2])
        || first[20..24] != [0, 64, 32, 32]
        || word(&first[28..])? != pages.len()
        || word(&first[44..])? != 4
        || word(&first[56..])? != 1
        || first[24..28] != first[92..96]
    {
        return None;
    }
    let mut db = Database {
        pages,
        seen: HashSet::new(),
        deadline,
    };
    let mut root = None;
    let mut tables = HashSet::new();
    let mut roots = HashSet::new();
    let mut names = HashSet::new();
    db.table(1, |mut data| {
        let len = varint(&mut data)?;
        let mut header = data.split_off(..len.checked_sub(1)?)?;
        let kind = text(&mut header, &mut data)?;
        let name = text(&mut header, &mut data)?;
        let table = text(&mut header, &mut data)?;
        if name.is_empty()
            || name.len() > 128
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || names.len() >= 128
            || !names.insert(name.to_ascii_lowercase())
            || table.len() > 128
        {
            return None;
        }
        let page = match varint(&mut header)? {
            1 => usize::from(*data.split_off_first()?),
            2 => short(data.split_off(..2)?)?,
            _ => return None,
        };
        let sql = text(&mut header, &mut data)?;
        if !data.is_empty()
            || !header.is_empty()
            || !(2..=pages.len()).contains(&page)
            || !roots.insert(page)
            || !schema(kind, name, table, sql)
        {
            return None;
        }
        if kind == "index" && !tables.contains(table) {
            return None;
        }
        if kind == "table" {
            tables.insert(name.to_owned());
        }
        if name == "Packages" {
            root = Some(page);
        }
        Some(())
    })?;
    let root = root?;
    roots.remove(&root);
    if !db.seen.is_disjoint(&roots) {
        return None;
    }
    db.seen.extend(roots);
    db.table(root, |mut data| {
        let len = varint(&mut data)?;
        let mut header = data.split_off(..len.checked_sub(1)?)?;
        if varint(&mut header)? != 0
            || varint(&mut header)? != 12 + data.len() * 2
            || !header.is_empty()
        {
            return None;
        }
        visit(data)
    })
}

#[test]
fn rejects_cycles_and_late_reads() {
    let mut pages = [[0; PAGE]; 2];
    let page = &mut pages[1];
    page[..14].copy_from_slice(&[5, 0, 0, 0, 1, 15, 251, 0, 0, 0, 0, 1, 15, 251]);
    page[PAGE - 5..].copy_from_slice(&[0, 0, 0, 2, 1]);
    let mut db = Database {
        pages: &pages,
        seen: HashSet::new(),
        deadline: Instant::now() + std::time::Duration::from_secs(1),
    };
    assert!(db.table(2, |_| panic!("unexpected row")).is_none());
    assert_eq!(db.seen.len(), 1);
    db.deadline = Instant::now();
    assert!(db.page(1).is_none());
}
