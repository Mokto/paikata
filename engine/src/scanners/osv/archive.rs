//! Advisory archives as OSV publishes them, downloaded online and searched without an index file.

use super::index::{self, CACHE, ENTRY_LIMIT};
use crate::{Cli, tool};
use anyhow::{Context as _, Result, ensure};
use base64::Engine as _;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
    time::Instant,
};
use zip::ZipArchive;

const HOST: &str = "https://osv-vulnerabilities.storage.googleapis.com";
const LIMIT: u64 = 8 << 30;

/// The archives opened by this process, by ecosystem. `None` when one isn't usable.
#[derive(Default)]
pub(crate) struct Archives(Mutex<BTreeMap<String, Option<Arc<Archive>>>>);

impl Archives {
    pub(super) fn open(&self, cli: &Cli, eco: &str, deadline: Instant) -> Option<Arc<Archive>> {
        let mut known = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let load = || {
            let path = directory()?.join(eco).join("all.zip");
            if !cli.cached_databases() {
                refresh(&path, &format!("{HOST}/{eco}/all.zip"), deadline).ok()?;
            }
            // The operator's cache may link to an archive kept elsewhere.
            let path = path.canonicalize().ok()?;
            Archive::read(&path, deadline).ok().map(Arc::new)
        };
        known.entry(eco.to_owned()).or_insert_with(load).clone()
    }
}

/// OSV-Scanner's own cache directory, so that existing caches stay usable.
fn directory() -> Option<PathBuf> {
    let var = |key| std::env::var_os(key).filter(|v| !v.is_empty());
    let home = |dir| Some(PathBuf::from(var("HOME")?).join(dir));
    let base = match var(CACHE) {
        Some(dir) => dir.into(),
        None if cfg!(target_os = "macos") => home("Library/Caches")?,
        None => var("XDG_CACHE_HOME").map_or_else(|| home(".cache"), |dir| Some(dir.into()))?,
    };
    Some(base.join("osv-scalibr"))
}

fn refresh(path: &Path, url: &str, deadline: Instant) -> Result<()> {
    let left = deadline.saturating_duration_since(Instant::now()).as_secs();
    let agent = tool::feed_agent(left.max(1))?;
    if path.is_file() {
        let current = checksum(agent.head(url).call()?.headers())?;
        if copy(&mut File::open(path)?, &mut std::io::sink())? == current {
            return Ok(());
        }
    }
    let mut response = agent.get(url).call()?;
    let expected = checksum(response.headers())?;
    let dir = path.parent().context("no cache directory")?;
    std::fs::create_dir_all(dir)?;
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    let mut body = response.body_mut().as_reader();
    ensure!(
        copy(&mut body, &mut file)? == expected,
        "damaged OSV download"
    );
    file.persist(path)?;
    Ok(())
}

fn checksum(headers: &ureq::http::HeaderMap) -> Result<u32> {
    let mut hashes = headers.get_all("x-goog-hash").iter();
    let value = hashes
        .find_map(|v| {
            v.to_str()
                .ok()?
                .split(',')
                .find_map(|v| v.trim().strip_prefix("crc32c="))
        })
        .context("missing OSV checksum")?;
    let bytes = base64::engine::general_purpose::STANDARD.decode(value)?;
    Ok(u32::from_be_bytes(bytes.as_slice().try_into()?))
}

/// Copies everything and returns its CRC-32C.
fn copy(from: &mut impl Read, to: &mut impl Write) -> Result<u32> {
    const TABLES: [[u32; 256]; 8] = {
        let mut tables = [[0; 256]; 8];
        let mut i = 0;
        while i < 8 * 256 {
            let (table, byte) = (i / 256, i % 256);
            tables[table][byte] = if table == 0 {
                let (mut crc, mut bit) = (byte as u32, 0);
                while bit < 8 {
                    crc = (crc >> 1) ^ (0x82F6_3B78 * (crc & 1));
                    bit += 1;
                }
                crc
            } else {
                let last = tables[table - 1][byte];
                (last >> 8) ^ tables[0][(last & 255) as usize]
            };
            i += 1;
        }
        tables
    };
    let mut buffer = vec![0; 1 << 18];
    let (mut crc, mut total) = (!0u32, 0);
    loop {
        let size = from.read(&mut buffer)?;
        if size == 0 {
            return Ok(!crc);
        }
        total += size as u64;
        ensure!(total <= LIMIT, "OSV archive too large");
        to.write_all(&buffer[..size])?;
        let (words, rest) = buffer[..size].as_chunks::<8>();
        for word in words {
            let word = u64::from_le_bytes(*word) ^ u64::from(crc);
            crc = (0..8).fold(0, |crc, i| {
                crc ^ TABLES[7 - i][(word >> (8 * i)) as usize & 255]
            });
        }
        for byte in rest {
            crc = (crc >> 8) ^ TABLES[0][(crc as u8 ^ byte) as usize];
        }
    }
}

/// A reader with its own position, so that threads can share one open file.
#[derive(Clone)]
struct Shared {
    file: Arc<File>,
    size: u64,
    at: u64,
}

impl Read for Shared {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let size = self.file.read_at(buffer, self.at)?;
        self.at += size as u64;
        Ok(size)
    }
}

impl Seek for Shared {
    fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
        let at = match to {
            SeekFrom::Start(at) => Some(at),
            SeekFrom::End(by) => self.size.checked_add_signed(by),
            SeekFrom::Current(by) => self.at.checked_add_signed(by),
        };
        self.at = at.ok_or(std::io::ErrorKind::InvalidInput)?;
        Ok(self.at)
    }
}

pub(super) struct Archive {
    zip: ZipArchive<Shared>,
    /// Package name keys and the entries that mention them.
    rows: Vec<([u8; 8], usize)>,
}

impl Archive {
    fn read(path: &Path, deadline: Instant) -> Result<Self> {
        let (file, size) = crate::file_size(path)?;
        ensure!(size <= LIMIT, "OSV archive too large");
        let file = Arc::new(file);
        let zip = ZipArchive::new(Shared { file, size, at: 0 })?;
        ensure!(zip.len() <= 1_000_000, "too many OSV entries");
        let workers = tool::parallelism().clamp(1, 8);
        let rows = std::thread::scope(|scope| {
            let part = |worker| {
                let mut zip = zip.clone();
                move || -> Result<Vec<_>> {
                    let (mut rows, mut data) = (Vec::new(), Vec::new());
                    for i in (worker..zip.len()).step_by(workers) {
                        ensure!(Instant::now() < deadline, "OSV read limit");
                        if entry(&mut zip, i, &mut data)? {
                            // A record nobody can read is offered to every lookup, which rejects it.
                            let keys = index::keys(&data);
                            let keys = keys.unwrap_or_else(|_| BTreeSet::from([[0; 8]]));
                            rows.extend(keys.into_iter().map(|key| (key, i)));
                        }
                    }
                    Ok(rows)
                }
            };
            let parts: Vec<_> = (0..workers).map(|i| scope.spawn(part(i))).collect();
            let mut rows = Vec::new();
            for part in parts {
                rows.extend(
                    part.join()
                        .map_err(|_| anyhow::anyhow!("OSV reader failed"))??,
                );
            }
            anyhow::Ok(rows)
        });
        let mut rows = rows?;
        ensure!(!rows.is_empty(), "no OSV records");
        rows.sort_unstable();
        Ok(Self { zip, rows })
    }

    /// Visits every record that may mention one of the names, in archive order.
    pub(super) fn records(
        &self,
        names: &BTreeSet<[u8; 8]>,
        visit: &mut impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<bool> {
        let mut selected = BTreeSet::new();
        for name in names {
            let start = self.rows.partition_point(|row| row.0 < *name);
            let rows = self.rows[start..].iter();
            selected.extend(rows.take_while(|row| row.0 == *name).map(|row| row.1));
        }
        let (mut zip, mut data) = (self.zip.clone(), Vec::new());
        for i in selected {
            entry(&mut zip, i, &mut data)?;
            visit(&data)?;
        }
        Ok(true)
    }
}

/// Reads one entry. False for files other than advisories.
fn entry(zip: &mut ZipArchive<Shared>, i: usize, data: &mut Vec<u8>) -> Result<bool> {
    let entry = zip.by_index(i)?;
    if !entry.name()?.ends_with(".json") {
        return Ok(false);
    }
    ensure!(entry.size() <= ENTRY_LIMIT, "OSV entry too large");
    data.clear();
    entry.take(ENTRY_LIMIT + 1).read_to_end(data)?;
    ensure!(data.len() as u64 <= ENTRY_LIMIT, "OSV entry too large");
    Ok(true)
}

#[test]
fn checksums_follow_the_published_format() {
    let sum = |data: &[u8]| copy(&mut { data }, &mut std::io::sink()).unwrap();
    assert_eq!(sum(b"123456789"), 0xE306_9283);
    assert_eq!(sum(&[0; 32]), 0x8A91_36AA);
    let mut headers = ureq::http::HeaderMap::new();
    assert!(checksum(&headers).is_err());
    headers.append(
        "x-goog-hash",
        "md5=1VbSTT55j28E6vDEs7mRfw==".parse().unwrap(),
    );
    headers.append("x-goog-hash", "crc32c=4waSgw==".parse().unwrap());
    assert_eq!(checksum(&headers).unwrap(), 0xE306_9283);
}

#[test]
fn archives_without_an_index_are_searched_in_order() -> Result<()> {
    use zip::write::SimpleFileOptions;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("all.zip");
    let later = Instant::now() + std::time::Duration::from_secs(60);
    let mut zip = zip::ZipWriter::new(File::create(&path)?);
    let record = |name| format!(r#"{{"affected":[{{"package":{{"name":"{name}"}}}}]}}"#);
    let rows = [record("One_a"), record("two"), "{".into(), record("one-A")];
    for (i, row) in rows.iter().enumerate() {
        // Descending names prove that the archive's own order is kept.
        zip.start_file(format!("{}.json", 9 - i), SimpleFileOptions::default())?;
        zip.write_all(row.as_bytes())?;
    }
    zip.start_file("README", SimpleFileOptions::default())?;
    zip.finish()?;
    let archive = Archive::read(&path, later)?;
    let mut seen = Vec::new();
    let names = BTreeSet::from([index::key("one-a"), [0; 8]]);
    archive.records(&names, &mut |data| {
        seen.push(String::from_utf8(data.to_vec())?);
        Ok(())
    })?;
    assert_eq!(seen, [&rows[0], &rows[2], &rows[3]].map(String::as_str));
    assert!(Archive::read(&path, Instant::now()).is_err());
    std::fs::write(&path, "<html>")?;
    assert!(Archive::read(&path, later).is_err());
    Ok(())
}
