//! Docker and OCI image archives as `trivy image --input` reads them through
//! go-containerregistry, and layer tars as Trivy's `walker.LayerTar` walks them.
pub(super) mod oci;

use crate::Hashed;
pub(crate) use oci::layout;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::File,
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom},
    time::Instant,
};

const BLOCK: usize = 512;
const WHOLE: u64 = 192 << 20;
const BUFFER: usize = 256 << 10;

pub(super) struct Header {
    pub name: String,
    pub kind: u8,
    pub mode: u64,
    pub size: u64,
}

fn number(field: &[u8]) -> Option<u64> {
    if field.first().is_some_and(|b| b & 0x80 != 0) {
        if field[0] & 0x40 != 0 {
            return None;
        }
        let mut n: u64 = (field[0] & 0x3f) as u64;
        for &b in &field[1..] {
            n = n.checked_mul(256)?.checked_add(b as u64)?;
        }
        return Some(n);
    }
    let text = std::str::from_utf8(field).ok()?;
    let text = text.trim_matches(|c| c == ' ' || c == '\0');
    if text.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(text, 8).ok()
}

fn cstr(field: &[u8]) -> Option<String> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8(field[..end].to_vec()).ok()
}

fn checksum(block: &[u8]) -> Option<()> {
    let want = number(&block[148..156])?;
    let unsigned: u64 = block
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            if (148..156).contains(&i) {
                32
            } else {
                b as u64
            }
        })
        .sum();
    let signed: i64 = block
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            if (148..156).contains(&i) {
                32
            } else {
                b as i8 as i64
            }
        })
        .sum();
    (want == unsigned || want as i64 == signed).then_some(())
}

fn pax(data: &[u8], name: &mut Option<String>, size: &mut Option<u64>) -> Option<()> {
    let mut rest = data;
    while !rest.is_empty() {
        let space = rest.iter().position(|&b| b == b' ')?;
        let len: usize = std::str::from_utf8(&rest[..space]).ok()?.parse().ok()?;
        let record = rest.get(space + 1..len)?;
        let record = record.strip_suffix(b"\n")?;
        let eq = record.iter().position(|&b| b == b'=')?;
        let (key, value) = (&record[..eq], &record[eq + 1..]);
        match key {
            b"path" => *name = Some(String::from_utf8(value.to_vec()).ok()?),
            b"size" => *size = Some(std::str::from_utf8(value).ok()?.parse().ok()?),
            b"linkpath" | b"mtime" | b"atime" | b"ctime" | b"uid" | b"gid" | b"uname"
            | b"gname" => {}
            k if k.starts_with(b"SCHILY.xattr.") || k.starts_with(b"LIBARCHIVE.xattr.") => {}
            k if k.starts_with(b"GNU.sparse") => return None,
            _ => {}
        }
        rest = &rest[len..];
    }
    Some(())
}

/// Reads one block, or returns `Some(false)` at a clean end of stream.
fn block(r: &mut dyn Read, buf: &mut [u8; BLOCK]) -> Option<bool> {
    let mut filled = 0;
    while filled < BLOCK {
        match r.read(&mut buf[filled..]) {
            Ok(0) if filled == 0 => return Some(false),
            Ok(0) => return None,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    Some(true)
}

fn skip(r: &mut dyn BufRead, mut n: u64) -> Option<()> {
    while n > 0 {
        let available = match r.fill_buf() {
            Ok([]) => return None,
            Ok(buf) => buf.len(),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        };
        let consumed = n.min(available as u64);
        r.consume(consumed as usize);
        n -= consumed;
    }
    Some(())
}

/// Visits headers and contents of a tar stream like Go's `archive/tar`: PAX and GNU long names
/// apply to the next entry, and header-only types carry no data.
pub(super) fn walk(
    r: &mut dyn BufRead,
    mut visit: impl FnMut(&Header, &mut dyn BufRead) -> Option<()>,
) -> Option<()> {
    let mut buf = [0u8; BLOCK];
    let mut long: Option<String> = None;
    let mut pax_name: Option<String> = None;
    let mut pax_size: Option<u64> = None;
    loop {
        if !block(r, &mut buf)? {
            return Some(());
        }
        if buf.iter().all(|&b| b == 0) {
            return (!block(r, &mut buf)? || buf.iter().all(|&b| b == 0)).then_some(());
        }
        checksum(&buf)?;
        let kind = buf[156];
        let mut size = number(&buf[124..136])?;
        if let Some(s) = pax_size
            .take()
            .filter(|_| !matches!(kind, b'x' | b'g' | b'L' | b'K'))
        {
            size = s;
        }
        let header_only = matches!(kind, b'1' | b'2' | b'3' | b'4' | b'5' | b'6');
        let len = if header_only { 0 } else { size };
        let padding = len.checked_next_multiple_of(BLOCK as u64)? - len;
        match kind {
            b'x' | b'L' => {
                if len > 1 << 20 {
                    return None;
                }
                let mut data = vec![0; len as usize];
                r.read_exact(&mut data).ok()?;
                skip(r, padding)?;
                if kind == b'x' {
                    pax(&data, &mut pax_name, &mut pax_size)?;
                } else {
                    long = Some(cstr(&data)?);
                }
                continue;
            }
            b'S' => return None,
            _ => {}
        }
        let mut name = cstr(&buf[0..100])?;
        if &buf[257..263] == b"ustar\0" {
            let prefix = cstr(&buf[345..500])?;
            if !prefix.is_empty() {
                name = format!("{prefix}/{name}");
            }
        }
        if let Some(n) = long.take() {
            name = n;
        }
        if let Some(n) = pax_name.take() {
            name = n;
        }
        let kind = match kind {
            b'\0' if name.ends_with('/') => b'5',
            b'\0' => b'0',
            k => k,
        };
        let header = Header {
            name,
            kind,
            mode: number(&buf[100..108])?,
            size: len,
        };
        let mut data = r.take(len);
        if !matches!(kind, b'K' | b'g') {
            visit(&header, &mut data)?;
        }
        let rest = data.limit();
        skip(r, rest + padding)?;
    }
}

/// Go's `path.Clean` followed by trimming leading slashes, as `walker.LayerTar` names files.
pub(super) fn clean(name: &str) -> String {
    let rooted = name.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in name.split('/') {
        match part {
            "" | "." => {}
            ".." if parts.last().is_some_and(|p| *p != "..") => {
                parts.pop();
            }
            ".." if rooted => {}
            p => parts.push(p),
        }
    }
    let joined = parts.join("/");
    if joined.is_empty() && !rooted {
        ".".into()
    } else {
        joined
    }
}

pub(super) struct Image {
    pub id: String,
    pub config: serde_json::Value,
    pub tags: Vec<String>,
    pub diff_ids: Vec<String>,
    blobs: Vec<Blob>,
    source: Source,
}

enum Source {
    Archive(Outer),
    Registry(std::path::PathBuf, Vec<u64>),
}

struct Blob {
    name: String,
    encoding: Option<Encoding>,
}

#[derive(Clone, Copy, PartialEq)]
enum Encoding {
    Tar,
    Gzip,
    Zstd,
}

impl Encoding {
    fn detect(magic: [u8; 4]) -> Self {
        match magic {
            [0x28, 0xb5, 0x2f, 0xfd] => Self::Zstd,
            [0x1f, 0x8b, ..] => Self::Gzip,
            _ => Self::Tar,
        }
    }
}

struct Outer {
    file: File,
    entries: HashMap<String, (u64, u64)>,
}

impl Outer {
    fn open(path: &std::path::Path) -> Option<Self> {
        let (mut file, total) = crate::file_size(path).ok()?;
        let mut entries = HashMap::new();
        let mut at = 0u64;
        let mut long: Option<String> = None;
        let mut pax_name = None;
        let mut pax_size = None;
        let mut block = [0u8; BLOCK];
        let mut headers = 4096usize;
        let mut metadata = 8usize << 20;
        let mut safe_layout = true;
        while at < total {
            headers = headers.checked_sub(1)?;
            file.seek(SeekFrom::Start(at)).ok()?;
            file.read_exact(&mut block).ok()?;
            if block.iter().all(|&b| b == 0) {
                break;
            }
            checksum(&block)?;
            let kind = block[156];
            let mut size = number(&block[124..136])?;
            if let Some(s) = pax_size.take().filter(|_| !matches!(kind, b'x' | b'L')) {
                size = s;
            }
            let data_at = at + BLOCK as u64;
            let header_only = matches!(kind, b'1' | b'2' | b'3' | b'4' | b'5' | b'6');
            let len = if header_only { 0 } else { size };
            at = data_at.checked_add(len.checked_next_multiple_of(BLOCK as u64)?)?;
            if at > total {
                return None;
            }
            let mut small = |file: &mut File| -> Option<Vec<u8>> {
                if len > 1 << 20 {
                    return None;
                }
                metadata = metadata.checked_sub(len as usize)?;
                let mut data = vec![0; len as usize];
                file.read_exact(&mut data).ok()?;
                Some(data)
            };
            match kind {
                b'x' => {
                    pax(&small(&mut file)?, &mut pax_name, &mut pax_size)?;
                    continue;
                }
                b'L' => {
                    long = Some(cstr(&small(&mut file)?)?);
                    continue;
                }
                b'0' | b'\0' | b'7' => {}
                _ => {
                    safe_layout &= kind == b'5';
                    long = None;
                    pax_name = None;
                    continue;
                }
            }
            let mut name = cstr(&block[0..100])?;
            if &block[257..263] == b"ustar\0" {
                let prefix = cstr(&block[345..500])?;
                if !prefix.is_empty() {
                    name = format!("{prefix}/{name}");
                }
            }
            if let Some(n) = long.take().or(pax_name.take()) {
                name = n;
            }
            safe_layout &= !name.starts_with('/') && !name.split('/').any(|part| part == "..");
            if let Some((previous, len)) = entries.insert(clean(&name), (data_at, size)) {
                if len != size || size > 1024 || kind != b'0' {
                    return None;
                }
                let bytes = small(&mut file)?;
                file.seek(SeekFrom::Start(previous)).ok()?;
                if bytes != small(&mut file)? || !empty_layer(&name, &bytes) {
                    return None;
                }
                safe_layout = false;
            }
        }
        (safe_layout || entries.contains_key("manifest.json")).then_some(Self { file, entries })
    }

    fn read(&mut self, name: &str, limit: u64) -> Option<Vec<u8>> {
        let &(at, size) = self.entries.get(&clean(name))?;
        if size > limit {
            return None;
        }
        self.file.seek(SeekFrom::Start(at)).ok()?;
        let mut data = vec![0; size as usize];
        self.file.read_exact(&mut data).ok()?;
        Some(data)
    }
}

pub(super) fn sha256(data: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(data))
}

fn empty_layer(name: &str, bytes: &[u8]) -> bool {
    oci::matches(name, &sha256(bytes))
        && gunzip_one(bytes, 2 * BLOCK).is_some_and(|tar| tar == [0; 2 * BLOCK])
}

fn docker(outer: &mut Outer) -> Option<(Vec<u8>, Vec<Blob>, Vec<String>)> {
    let manifest: serde_json::Value =
        serde_json::from_slice(&outer.read("manifest.json", 1 << 20)?).ok()?;
    let [entry] = manifest.as_array()?.as_slice() else {
        return None;
    };
    let config_bytes = outer.read(entry["Config"].as_str()?, 8 << 20)?;
    let blobs: Vec<Blob> = entry["Layers"]
        .as_array()?
        .iter()
        .map(|v| {
            Some(Blob {
                name: clean(v.as_str()?),
                encoding: None,
            })
        })
        .collect::<Option<_>>()?;
    if blobs.len() > 256 {
        return None;
    }
    // go-containerregistry selects the compressed or plain Docker reader from the first layer.
    if blobs.len() > 1 {
        let mut plain = None;
        for blob in &blobs {
            let &(at, size) = outer.entries.get(&blob.name)?;
            outer.file.seek(SeekFrom::Start(at)).ok()?;
            let mut magic = [0; 4];
            (&mut outer.file).take(size).read_exact(&mut magic).ok()?;
            let raw = Encoding::detect(magic) == Encoding::Tar;
            if plain.replace(raw).is_some_and(|first| first != raw) {
                return None;
            }
        }
    }
    let tags: Vec<String> = match entry.get("RepoTags") {
        None | Some(serde_json::Value::Null) => vec![],
        Some(v) => v
            .as_array()?
            .iter()
            .map(|t| t.as_str().map(String::from))
            .collect::<Option<_>>()?,
    };
    if tags.iter().any(|t| {
        t.is_empty()
            || !t
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-/:@".contains(&b))
    }) {
        return None;
    }
    Some((config_bytes, blobs, tags))
}

pub(super) fn open(path: &std::path::Path) -> Option<Image> {
    let mut outer = Outer::open(path)?;
    let (id, config, blobs, tags) = if outer.entries.contains_key("manifest.json") {
        let (bytes, blobs, tags) = docker(&mut outer)?;
        (
            sha256(&bytes),
            serde_json::from_slice(&bytes).ok()?,
            blobs,
            tags,
        )
    } else {
        let layout = oci::parse(&mut outer)?;
        (layout.id, layout.config, layout.layers, Vec::new())
    };
    image(id, config, blobs, tags, Source::Archive(outer))
}

fn image(
    id: String,
    config: serde_json::Value,
    blobs: Vec<Blob>,
    tags: Vec<String>,
    mut source: Source,
) -> Option<Image> {
    let diff_ids: Vec<String> = config["rootfs"]["diff_ids"]
        .as_array()?
        .iter()
        .map(|v| v.as_str().map(String::from))
        .collect::<Option<_>>()?;
    if blobs.len() != diff_ids.len() || blobs.is_empty() || blobs.len() > 256 {
        return None;
    }
    let mut seen = HashMap::new();
    for (id, blob) in diff_ids.iter().zip(&blobs) {
        if let Some(previous) = seen.insert(id, &blob.name) {
            let Source::Archive(outer) = &mut source else {
                return None;
            };
            if blob.encoding.is_some()
                || previous != &blob.name
                || id != &sha256(&[0; 2 * BLOCK])
                || !empty_layer(&blob.name, &outer.read(&blob.name, 1024)?)
            {
                return None;
            }
        }
    }
    Some(Image {
        id,
        config,
        tags,
        diff_ids,
        blobs,
        source,
    })
}

impl Image {
    pub(super) fn read_order(&self) -> Vec<usize> {
        let mut order: Vec<_> = (1..self.blobs.len()).rev().collect();
        order.sort_by_key(|&i| match &self.source {
            Source::Archive(outer) => outer
                .entries
                .get(&self.blobs[i].name)
                .map(|&(_, size)| size),
            Source::Registry(_, sizes) => sizes.get(i).copied(),
        });
        order.push(0);
        order
    }

    pub(super) fn layer<R>(
        &mut self,
        index: usize,
        remaining: u64,
        deadline: Instant,
        visit: impl FnOnce(&mut dyn BufRead) -> Option<R>,
    ) -> Result<(String, u64, R), &'static str> {
        let layer = self.blobs.get(index).ok_or("archive")?;
        let mut blob;
        let (file, at, size) = match &mut self.source {
            Source::Archive(outer) => {
                let &(at, size) = outer.entries.get(&layer.name).ok_or("archive")?;
                (&mut outer.file, at, size)
            }
            Source::Registry(root, sizes) => {
                blob = crate::regular_file(&root.join(&layer.name)).map_err(|_| "archive")?;
                (&mut blob, 0, sizes[index])
            }
        };
        let checked = |digest: String, total, result| {
            if layer.encoding.is_some() && !oci::matches(&layer.name, &digest) {
                return Err("archive");
            }
            Ok((digest, total, result))
        };
        if Instant::now() >= deadline {
            return Err("limit");
        }
        file.seek(SeekFrom::Start(at)).map_err(|_| "archive")?;
        let mut magic = [0u8; 4];
        file.take(size)
            .read_exact(&mut magic)
            .map_err(|_| "archive")?;
        let encoding = Encoding::detect(magic);
        if layer.encoding.is_some_and(|expected| expected != encoding) {
            return Err("archive");
        }
        if encoding == Encoding::Gzip
            && let Some((blob, tar)) = Self::whole(file, at, size, remaining)
        {
            let result = visit(&mut tar.as_slice()).ok_or("inventory")?;
            return checked(sha256(&blob), tar.len() as u64, result);
        }
        file.seek(SeekFrom::Start(at)).map_err(|_| "archive")?;
        let mut source = file.take(size);
        let input = Timed(&mut source, deadline);
        if encoding == Encoding::Tar && size > remaining {
            return Err("limit");
        }
        if encoding == Encoding::Tar && layer.encoding.is_none() {
            let mut input = BufReader::with_capacity(BUFFER, input);
            let result = visit(&mut input).ok_or("inventory")?;
            io::copy(&mut input, &mut io::sink()).map_err(|_| "archive")?;
            return (source.limit() == 0)
                .then_some((String::new(), size, result))
                .ok_or("archive");
        }
        let mut hashed = Hashed(input, Sha256::new());
        let buffered = BufReader::with_capacity(BUFFER, &mut hashed);
        let decoder: Box<dyn Read + '_> = match encoding {
            Encoding::Tar => Box::new(buffered),
            Encoding::Gzip => Box::new(flate2::bufread::MultiGzDecoder::new(buffered)),
            Encoding::Zstd => {
                let mut zstd = zstd_native::Decoder::with_buffer(buffered);
                zstd.set_window_log_max(26);
                Box::new(zstd)
            }
        };
        let mut bounded = Timed(decoder, deadline).take(remaining + 1);
        let mut tar = BufReader::with_capacity(BUFFER, &mut bounded);
        let result = visit(&mut tar);
        if result.is_some() {
            io::copy(&mut tar, &mut io::sink()).map_err(|_| "archive")?;
        }
        if bounded.limit() == 0 {
            return Err("limit");
        }
        let result = result.ok_or("inventory")?;
        let total = remaining + 1 - bounded.limit();
        drop(bounded);
        let digest = format!("sha256:{:x}", hashed.1.finalize());
        if source.limit() != 0 {
            return Err("archive");
        }
        checked(digest, total, result)
    }

    fn whole(file: &mut File, at: u64, size: u64, remaining: u64) -> Option<(Vec<u8>, Vec<u8>)> {
        if !(20..=WHOLE).contains(&size) {
            return None;
        }
        let mut tail = [0u8; 4];
        file.seek(SeekFrom::Start(at + size - 4)).ok()?;
        file.read_exact(&mut tail).ok()?;
        let unpacked = u64::from(u32::from_le_bytes(tail));
        if unpacked > remaining.min(WHOLE - size) || (size >= 16 << 20 && size * 4 >= unpacked * 3)
        {
            return None;
        }
        let mut blob = vec![0; size as usize];
        file.seek(SeekFrom::Start(at)).ok()?;
        file.read_exact(&mut blob).ok()?;
        let data = gunzip_one(&blob, unpacked as usize)?;
        Some((blob, data))
    }
}

fn gunzip_one(blob: &[u8], size: usize) -> Option<Vec<u8>> {
    let mut decoder = flate2::Decompress::new_gzip(15);
    let mut out = Vec::with_capacity(size);
    let status = decoder
        .decompress_vec(blob, &mut out, flate2::FlushDecompress::Finish)
        .ok()?;
    (status == flate2::Status::StreamEnd
        && decoder.total_in() == blob.len() as u64
        && out.len() == size)
        .then_some(out)
}

struct Timed<R>(R, Instant);

impl<R: Read> Read for Timed<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if Instant::now() >= self.1 {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.0.read(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn expired_stream_stops_even_when_draining_padding() {
        let mut reader = BufReader::new(Timed(io::repeat(0), Instant::now()));
        assert!(skip(&mut reader, 512).is_none());
    }

    #[test]
    fn skips_only_available_bytes_across_buffers() {
        let mut reader = BufReader::with_capacity(3, &b"0123456789"[..]);
        skip(&mut reader, 7).unwrap();
        assert_eq!(reader.fill_buf().unwrap()[0], b'7');
        assert!(skip(&mut reader, 4).is_none());
    }

    #[test]
    fn large_stored_gzip_bypasses_whole_layer_buffers() {
        let size = 16 << 20;
        let mut file = tempfile::tempfile().unwrap();
        let mut gzip = flate2::write::GzEncoder::new(&mut file, flate2::Compression::none());
        io::copy(&mut io::repeat(0).take(size), &mut gzip).unwrap();
        let compressed = gzip.finish().unwrap().stream_position().unwrap();
        assert!(Image::whole(&mut file, 0, compressed, size).is_none());
    }

    #[test]
    fn whole_gzip_requires_exact_size_checksum_and_one_member() {
        let mut blob = gzip(b"abc");
        assert_eq!(gunzip_one(&blob, 3).unwrap(), b"abc");
        assert!(gunzip_one(&blob, 2).is_none());
        assert!(gunzip_one(&blob, 4).is_none());
        assert!(gunzip_one(&blob[..blob.len() - 1], 3).is_none());
        assert!(gunzip_one(&[blob.as_slice(), &gzip(b"")].concat(), 3).is_none());
        let crc = blob.len() - 8;
        blob[crc] ^= 1;
        assert!(gunzip_one(&blob, 3).is_none());
    }

    #[test]
    fn whole_and_streamed_layers_agree() {
        let tar: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        // Equal halves give both members the same length trailer, which a decompressor that
        // stops after one member would accept.
        let (a, b) = tar.split_at(150_000);
        let single = gzip(&tar);
        let multi = [gzip(a), gzip(b)].concat();
        let zstd = zstd_native::compress(&tar, 1).unwrap();
        let frames = [
            zstd_native::compress(a, 1).unwrap(),
            zstd_native::compress(b, 1).unwrap(),
        ]
        .concat();
        let blobs = [&single, &multi, &tar, &zstd, &frames];
        let mut file = tempfile::tempfile().unwrap();
        let mut entries = HashMap::new();
        let mut at = 0;
        for (i, blob) in blobs.iter().enumerate() {
            file.write_all(blob).unwrap();
            entries.insert(format!("{i}"), (at, blob.len() as u64));
            at += blob.len() as u64;
        }
        let mut image = Image {
            id: String::new(),
            config: serde_json::Value::Null,
            tags: Vec::new(),
            diff_ids: vec![String::new(); blobs.len()],
            blobs: (0..blobs.len())
                .map(|i| Blob {
                    name: i.to_string(),
                    encoding: None,
                })
                .collect(),
            source: Source::Archive(Outer { file, entries }),
        };
        let deadline = Instant::now() + std::time::Duration::from_secs(30);
        let budget = tar.len() as u64;
        let Source::Archive(outer) = &mut image.source else {
            unreachable!()
        };
        let file = &mut outer.file;
        assert!(Image::whole(file, 0, single.len() as u64, budget).is_some());
        assert!(Image::whole(file, single.len() as u64, multi.len() as u64, budget).is_none());
        let read = |r: &mut dyn BufRead| {
            let mut head = vec![0; 1000];
            r.read_exact(&mut head).ok()?;
            Some(head)
        };
        let want = (tar.len() as u64, tar[..1000].to_vec());
        for (i, digest) in [
            sha256(&single),
            sha256(&multi),
            String::new(),
            sha256(&zstd),
            sha256(&frames),
        ]
        .into_iter()
        .enumerate()
        {
            let (d, total, head) = image.layer(i, budget, deadline, read).unwrap();
            assert_eq!((d, (total, head)), (digest, want.clone()), "layer {i}");
            assert_eq!(
                image.layer(i, budget - 1, deadline, read).unwrap_err(),
                "limit"
            );
            assert_eq!(
                image.layer(i, budget, Instant::now(), read).unwrap_err(),
                "limit"
            );
        }
        let Source::Archive(outer) = &mut image.source else {
            unreachable!()
        };
        outer.entries.get_mut("4").unwrap().1 -= 1;
        assert!(image.layer(4, budget, deadline, read).is_err());

        // Produced by libzstd with a checksum and no declared content size.
        let mut frame = *b"\x28\xb5\x2f\xfd\x04\x58\x39\x00\x00archive\xed\x1d\xd8\x25";
        let mut decode = |bytes: &[u8]| {
            let Source::Archive(outer) = &mut image.source else {
                unreachable!()
            };
            outer.file.rewind().unwrap();
            outer.file.write_all(bytes).unwrap();
            outer.entries.insert("3".into(), (0, bytes.len() as u64));
            image.layer(3, budget, deadline, |_| Some(()))
        };
        assert_eq!(decode(&frame), Ok((sha256(&frame), 7, ())));
        frame[5] = (26 - 10) << 3;
        assert!(decode(&frame).is_ok());
        frame[5] = (27 - 10) << 3;
        assert!(decode(&frame).is_err());
        frame[5] = 0x58;
        frame[19] ^= 1;
        assert!(decode(&frame).is_err());
    }
}
