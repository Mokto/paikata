use super::Package;
use crate::upgrade::Release;
use anyhow::{Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};
use zip::{CompressionMethod, ZipArchive, ZipWriter, write::SimpleFileOptions};

pub const CACHE: &str = "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY";

pub(super) const ENTRY_LIMIT: u64 = 16 << 20;
const INDEX_LIMIT: u64 = 64 << 20;

fn stored() -> SimpleFileOptions {
    SimpleFileOptions::default().compression_method(CompressionMethod::Stored)
}

pub(crate) fn prepare(source: &Path, dest: &Path) -> Result<()> {
    ensure!(
        !dest.try_exists()? && !dest.is_symlink(),
        "destination already exists"
    );
    let input = source.join("osv-scalibr");
    ensure!(
        input.symlink_metadata()?.is_dir(),
        "expected an OSV cache directory"
    );
    let entries = fs::read_dir(input)?
        .take(257)
        .collect::<std::io::Result<Vec<_>>>()?;
    ensure!(
        (1..=256).contains(&entries.len()),
        "invalid ecosystem count"
    );
    let stage = tempfile::tempdir_in(dest.parent().unwrap_or(Path::new(".")))?;
    let output = stage.path().join("osv-scalibr");
    fs::create_dir(&output)?;
    for entry in entries {
        ensure!(
            entry.file_type()?.is_dir(),
            "expected an ecosystem directory"
        );
        let target = output.join(entry.file_name());
        fs::create_dir(&target)?;
        repack(&entry.path().join("all.zip"), &target)?;
    }
    File::create(output.join("paikata-v1"))?;
    fs::rename(stage.path(), dest)?;
    Ok(())
}

/// The keys of every package name an advisory mentions. Zero stands for a name without one.
pub(super) fn keys(advisory: &[u8]) -> Result<BTreeSet<[u8; 8]>> {
    #[derive(serde::Deserialize)]
    struct Record {
        #[serde(default)]
        affected: Vec<Affected>,
    }
    #[derive(serde::Deserialize)]
    struct Affected {
        package: Option<PackageName>,
    }
    #[derive(serde::Deserialize)]
    struct PackageName {
        name: Option<String>,
    }
    let record: Record = serde_json::from_slice(advisory)?;
    let names = record.affected.into_iter().map(|affected| {
        let name = affected.package.and_then(|p| p.name).unwrap_or_default();
        if name.is_empty() || !name.is_ascii() {
            [0; 8]
        } else {
            key(&name)
        }
    });
    Ok(names.collect())
}

fn repack(source: &Path, target: &Path) -> Result<()> {
    let (input, size) = crate::file_size(source)?;
    ensure!(size <= 8 << 30, "OSV archive too large");
    let mut archive = ZipArchive::new(BufReader::new(input))?;
    ensure!(archive.len() <= 1_000_000, "too many OSV entries");
    let file = File::create(target.join("all.zip"))?;
    let mut out = ZipWriter::new(BufWriter::new(&file));
    let mut rows = Vec::new();
    let mut data = Vec::new();
    let mut found = false;
    let mut total = 0;
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        ensure!(
            entry.enclosed_name().is_some() && !entry.is_symlink(),
            "unsafe ZIP entry"
        );
        ensure!(entry.size() <= ENTRY_LIMIT, "OSV entry too large");
        total += entry.size();
        ensure!(total <= 8 << 30, "expanded OSV archive too large");
        data.clear();
        entry
            .by_ref()
            .take(ENTRY_LIMIT + 1)
            .read_to_end(&mut data)?;
        ensure!(
            data.len() as u64 == entry.size(),
            "incorrect ZIP entry size"
        );
        let name = entry.name()?;
        out.start_file(&name, stored())?;
        out.flush()?;
        let offset = (&file).stream_position()?;
        out.write_all(&data)?;
        if !name.ends_with(".json") {
            continue;
        }
        found = true;
        let keys = keys(&data)?;
        ensure!(
            rows.len() + keys.len() <= INDEX_LIMIT as usize / 32,
            "OSV index too large"
        );
        let mut row = [0; 32];
        row[8..16].copy_from_slice(&offset.to_le_bytes());
        row[16..20].copy_from_slice(&(data.len() as u32).to_le_bytes());
        row[20..].copy_from_slice(&Sha256::digest(&data)[..12]);
        for key in keys {
            row[..8].copy_from_slice(&key);
            rows.push(row);
        }
    }
    ensure!(found, "no OSV records");
    rows.sort_unstable();
    let index = rows.as_flattened();
    fs::write(target.join("all.idx"), index)?;
    out.set_comment(format!("paikata-v1:{:x}", Sha256::digest(index)))?;
    out.finish()?.flush()?;
    Ok(())
}

pub fn root() -> Option<PathBuf> {
    let dir = PathBuf::from(std::env::var_os(CACHE)?).join("osv-scalibr");
    dir.join("paikata-v1").is_file().then_some(dir)
}

pub fn select<'a>(
    root: &Path,
    packages: impl Iterator<Item = &'a Package>,
) -> Result<Option<tempfile::TempDir>> {
    let mut keys = BTreeMap::<_, BTreeSet<[u8; 8]>>::new();
    for pkg in packages {
        if !pkg.valid() {
            return Ok(None);
        }
        let archive = if pkg.debian().is_some() {
            "Debian"
        } else {
            &pkg.ecosystem
        };
        let names = keys.entry(archive).or_default();
        names.insert(key(&pkg.name));
        if pkg.ecosystem == "Go" && pkg.name == "go" {
            names.insert(key("stdlib"));
        }
    }
    let dir = tempfile::tempdir()?;
    for (eco, mut names) in keys {
        names.insert([0; 8]);
        let out = dir.path().join("osv-scalibr").join(eco);
        fs::create_dir_all(&out)?;
        if !subset(&root.join(eco), &out, names)? {
            return Ok(None);
        }
    }
    Ok(Some(dir))
}

// Broader than OSV's name equivalence: collisions only add candidates to the real matcher.
pub(super) fn key(name: &str) -> [u8; 8] {
    let normalized = name.to_ascii_lowercase().replace(['-', '_', '.'], "");
    Sha256::digest(normalized)[..8].try_into().unwrap()
}

pub(super) fn records(
    src: &Path,
    names: &BTreeSet<[u8; 8]>,
    mut visit: impl FnMut(u64, &[u8]) -> Result<()>,
) -> Result<bool> {
    let Ok(index) = crate::evidence(&src.join("all.idx"), INDEX_LIMIT) else {
        return Ok(false);
    };
    let (rows, tail) = index.as_chunks::<32>();
    if !tail.is_empty() {
        return Ok(false);
    }
    let mut archive = crate::regular_file(&src.join("all.zip"))?;
    let comment = format!("paikata-v1:{:x}", Sha256::digest(&index));
    let mut actual = vec![0; comment.len()];
    if archive
        .seek(SeekFrom::End(-(comment.len() as i64)))
        .is_err()
        || archive.read_exact(&mut actual).is_err()
        || actual != comment.as_bytes()
    {
        return Ok(false);
    }

    let mut selected = BTreeMap::new();
    for name in names {
        let start = rows.partition_point(|r| r[..8] < name[..]);
        for row in rows[start..].iter().take_while(|r| r[..8] == name[..]) {
            let length = u32::from_le_bytes(row[16..20].try_into().unwrap());
            if u64::from(length) > ENTRY_LIMIT {
                return Ok(false);
            }
            let offset = u64::from_le_bytes(row[8..16].try_into().unwrap());
            selected.insert(offset, row);
        }
    }
    let mut data = Vec::new();
    for (offset, row) in selected {
        let length = u32::from_le_bytes(row[16..20].try_into().unwrap());
        archive.seek(SeekFrom::Start(offset))?;
        data.resize(length as usize, 0);
        archive.read_exact(&mut data)?;
        ensure!(
            Sha256::digest(&data)[..12] == row[20..],
            "damaged OSV entry"
        );
        visit(offset, &data)?;
    }
    Ok(true)
}

fn subset(src: &Path, dest: &Path, names: BTreeSet<[u8; 8]>) -> Result<bool> {
    let file = File::create(dest.join("all.zip"))?;
    let mut out = ZipWriter::new_stream(BufWriter::new(file));
    let usable = records(src, &names, |offset, data| {
        out.start_file(format!("{offset}.json"), stored())?;
        out.write_all(data)?;
        Ok(())
    })?;
    out.finish()?.flush()?;
    Ok(usable)
}

// Hints affect batching only. Never suppress a finding or approve a release from this matcher.
pub(crate) fn forecast(batch: &BTreeSet<Release>) -> BTreeSet<Release> {
    let Some(root) = root() else {
        return BTreeSet::new();
    };
    let mut hints = BTreeSet::new();
    for (kind, eco) in [("npm", "npm"), ("cargo", "crates.io")] {
        let mut versions = BTreeMap::<_, Vec<_>>::new();
        for release in batch.iter().filter(|r| r.eco == kind) {
            versions
                .entry(release.name.as_str())
                .or_default()
                .push(release);
        }
        if versions.is_empty() {
            continue;
        }
        let names = versions.keys().map(|name| key(name)).collect();
        let ok = records(&root.join(eco), &names, |_, data| {
            let advisory: serde_json::Value = serde_json::from_slice(data)?;
            for a in super::list(&advisory, "affected")? {
                if a["package"]["ecosystem"] != eco {
                    continue;
                }
                let Some(releases) = a["package"]["name"].as_str().and_then(|n| versions.get(n))
                else {
                    continue;
                };
                for range in super::list(a, "ranges")? {
                    for release in releases {
                        if let Some(next) = release.affected_fix(range)
                            && !batch.contains(&next)
                        {
                            hints.insert(next);
                            ensure!(batch.len() + hints.len() <= 10_000, "prediction limit");
                        }
                    }
                }
            }
            Ok(())
        });
        if !matches!(ok, Ok(true)) {
            return BTreeSet::new();
        }
    }
    hints
}

#[test]
fn snapshot_publishes_only_complete_archives_and_never_replaces_one() -> Result<()> {
    let root = tempfile::tempdir()?;
    let src = root.path().join("osv-scalibr/test");
    let dest = root.path().join("snapshot");
    fs::create_dir_all(&src)?;
    let write = |data: &[u8]| -> Result<()> {
        let mut zip = ZipWriter::new(File::create(src.join("all.zip"))?);
        zip.start_file("metadata", stored())?;
        zip.write_all(&[b'x'; 8193])?;
        zip.start_file(
            "entry.json",
            stored().compression_method(CompressionMethod::Deflated),
        )?;
        zip.write_all(data)?;
        zip.finish()?;
        Ok(())
    };
    write(b"{")?;
    assert!(prepare(root.path(), &dest).is_err());
    assert_eq!(fs::read_dir(root.path())?.count(), 1);
    let data = br#"{"affected":[{"package":{"name":"one"}},{"package":{"name":"ONE"}},{}]}"#;
    write(data)?;
    prepare(root.path(), &dest)?;
    assert!(dest.join("osv-scalibr/paikata-v1").is_file());
    assert!(prepare(root.path(), &dest).is_err());
    let snapshot = dest.join("osv-scalibr/test");
    let mut archive = ZipArchive::new(File::open(snapshot.join("all.zip"))?)?;
    let mut metadata = Vec::new();
    archive.by_name("metadata")?.read_to_end(&mut metadata)?;
    assert_eq!(metadata, [b'x'; 8193]);
    let offset = archive.by_name("entry.json")?.data_start().unwrap();
    let index = fs::read(snapshot.join("all.idx"))?;
    assert_eq!(index.len(), 64);
    for row in index.as_chunks::<32>().0 {
        assert_eq!(row[8..16], offset.to_le_bytes());
    }
    for name in [key("one"), [0; 8]] {
        let mut count = 0;
        assert!(records(&snapshot, &BTreeSet::from([name]), |_, bytes| {
            assert_eq!(bytes, data);
            count += 1;
            Ok(())
        })?);
        assert_eq!(count, 1);
    }
    Ok(())
}

#[test]
fn shared_entries_are_selected_once_in_archive_order_and_verified() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("crates.io");
    fs::create_dir(&src).unwrap();
    let mut index = Vec::new();
    let mut data = Vec::new();
    for (names, payload) in [
        (&["some_crate", "other"][..], "first"),
        (&["unused"], "second"),
        (&["other"], "third"),
    ] {
        for name in names {
            let mut row = key(name).to_vec();
            row.extend((data.len() as u64).to_le_bytes());
            row.extend((payload.len() as u32).to_le_bytes());
            row.extend(&Sha256::digest(payload)[..12]);
            index.push(row);
        }
        data.extend_from_slice(payload.as_bytes());
    }
    index.sort();
    let index = index.concat();
    data.extend(format!("paikata-v1:{:x}", Sha256::digest(&index)).as_bytes());
    fs::write(src.join("all.idx"), index).unwrap();
    fs::write(src.join("all.zip"), &data).unwrap();
    let packages =
        ["Some-Crate", "other"].map(|name| Package::new("cargo", name, "1.0.0").unwrap());
    let selected = select(dir.path(), packages.iter()).unwrap().unwrap();
    let mut zip = zip::ZipArchive::new(
        File::open(selected.path().join("osv-scalibr/crates.io/all.zip")).unwrap(),
    )
    .unwrap();
    assert_eq!(zip.len(), 2);
    let mut text = String::new();
    for i in 0..zip.len() {
        zip.by_index(i).unwrap().read_to_string(&mut text).unwrap();
    }
    assert_eq!(text, "firstthird");
    data[0] ^= 1;
    fs::write(src.join("all.zip"), data).unwrap();
    assert!(select(dir.path(), packages.iter()).is_err());
}
