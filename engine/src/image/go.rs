use super::os::Package;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::{collections::HashSet, io::Read};

pub(super) const MAGIC: &[u8] = b"\xff Go buildinf:";

fn u16_at(data: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?) as usize)
}

fn u64_at(data: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(data.get(at..at + 8)?.try_into().ok()?))
}

// Go reads the named section through its virtual address, not the section's file offset.
fn section<'a>(head: &[u8], offset: usize, tail: &'a [u8]) -> Option<&'a [u8]> {
    if !head.starts_with(b"\x7fELF\x02\x01\x01")
        || u16_at(head, 16)? != 2
        || !matches!(u16_at(head, 18)?, 62 | 183)
        || head.get(20..24)? != [1, 0, 0, 0]
        || u16_at(head, 52)? != 64
        || u16_at(head, 54)? != 56
        || u16_at(head, 58)? != 64
        || u16_at(head, 62)? == 0
    {
        return None;
    }
    let programs = head
        .get(usize::try_from(u64_at(head, 32)?).ok()?..)?
        .as_chunks::<56>()
        .0
        .get(..u16_at(head, 56)?)?;
    let sections = head
        .get(usize::try_from(u64_at(head, 40)?).ok()?..)?
        .as_chunks::<64>()
        .0
        .get(..u16_at(head, 60)?)?;
    let strings = sections.get(u16_at(head, 62)?)?;
    if strings[4..8] != [3, 0, 0, 0] || u64_at(strings, 8)? != 0 {
        return None;
    }
    let start = usize::try_from(u64_at(strings, 24)?)
        .ok()?
        .checked_sub(offset)?;
    let names = tail
        .get(start..)?
        .get(..usize::try_from(u64_at(strings, 32)?).ok()?)?;
    let mut found = None;
    let file_size = (offset + tail.len()) as u64;
    if names.first()? != &0 || names.last()? != &0 || names.len() > 65536 {
        return None;
    }
    for s in sections {
        let index = u32::from_le_bytes(s[..4].try_into().ok()?) as usize;
        let name = names.get(index..)?;
        let end = u64_at(s, 24)?.checked_add(u64_at(s, 32)?)?;
        if name.is_empty()
            || u64_at(s, 8)? & 0x800 != 0
            || end > i64::MAX as u64
            || (s[4..8] != [8, 0, 0, 0] && end > file_size)
        {
            return None;
        }
        if name.starts_with(b".go.buildinfo\0") && found.replace(s).is_some() {
            return None;
        }
    }
    let s = found?;
    let addr = u64_at(s, 16)?;
    let size = u64_at(s, 32)?;
    if s[4..8] != [1, 0, 0, 0]
        || u64_at(s, 24)? != offset as u64
        || addr == 0
        || addr % 16 != 0
        || !(32..=1 << 20).contains(&size)
    {
        return None;
    }
    let mut mapped = false;
    for p in programs {
        if u64_at(p, 8)?.checked_add(u64_at(p, 32)?)? > file_size {
            return None;
        }
        let base = u64_at(p, 16)?;
        let end = base.checked_add(u64_at(p, 32)?)?;
        if (base..end).contains(&addr) {
            if mapped
                || p[..4] != [1, 0, 0, 0]
                || u64_at(p, 8)?.checked_add(addr - base)? != offset as u64
                || end - addr < size
            {
                return None;
            }
            mapped = true;
        }
    }
    mapped.then_some(())?;
    tail.get(..size as usize)
}

fn string<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let mut len = 0;
    for shift in [0, 7, 14] {
        let b = input.split_off_first()?;
        len |= usize::from(b & 127) << shift;
        if b & 128 == 0 {
            return input.split_off(..len);
        }
    }
    None
}

pub(super) fn valid(name: &str, version: &str) -> bool {
    super::relative(name)
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-/".contains(&b))
        && !version.contains('+')
        && version
            .strip_prefix('v')
            .is_some_and(|v| semver::Version::parse(v).is_ok())
}

fn module(name: &str, version: &str, sum: &str) -> Option<Package> {
    if name.len() > 512 || version.len() > 128 || !valid(name, version) {
        return None;
    }
    let mut pkg = Package {
        id: format!("{name}@{version}"),
        name: name.into(),
        version: version.into(),
        ..Default::default()
    };
    if !sum.is_empty() {
        let bytes: [u8; 32] = STANDARD
            .decode(sum.strip_prefix("h1:")?)
            .ok()?
            .try_into()
            .ok()?;
        let hex = format!("{:x}", sha2::digest::Output::<sha2::Sha256>::from(bytes));
        pkg.digest = Some(("SHA-256", hex, "go-module-h1"));
    }
    Some(pkg)
}

fn modules(record: &[u8], budget: &mut usize) -> Option<Vec<Package>> {
    if record.get(14..16)? != [8, 2] {
        return None;
    }
    let mut data = record.get(32..)?;
    let go = std::str::from_utf8(string(&mut data)?)
        .ok()?
        .strip_prefix("go")?;
    let blob = string(&mut data)?;
    *budget = budget.checked_sub(record.len() + 2048)?;
    let text = std::str::from_utf8(blob.get(16..blob.len().checked_sub(16)?)?).ok()?;
    if !text.is_ascii() || !text.ends_with('\n') || text.contains('\r') {
        return None;
    }
    let mut lines = text.lines();
    lines.next()?.strip_prefix("path\t")?;
    let mut fields = lines.next()?.strip_prefix("mod\t")?.split('\t');
    let (name, version) = (fields.next()?, fields.next()?);
    // Trivy may take the main version from linker flags or symbols for pseudo and devel builds.
    if name.eq_ignore_ascii_case("stdlib") || version.contains('-') || go.contains('-') {
        return None;
    }
    let main = module(name, version, fields.next().unwrap_or_default())?;
    if fields.next().is_some() {
        return None;
    }
    let mut packages = vec![main, module("stdlib", &format!("v{go}"), "")?];
    let mut seen = HashSet::from([name.to_ascii_lowercase(), "stdlib".into()]);
    for line in lines {
        if let Some(setting) = line.strip_prefix("build\t") {
            let (key, _) = setting.split_once('=')?;
            if key.is_empty() || setting.contains([' ', '\t', '"', '`']) {
                return None;
            }
            continue;
        }
        *budget = budget.checked_sub(1024)?;
        let mut fields = line.strip_prefix("dep\t")?.split('\t');
        let name = fields.next()?;
        let pkg = module(name, fields.next()?, fields.next().unwrap_or_default())?;
        if fields.next().is_some() || !seen.insert(name.to_ascii_lowercase()) {
            return None;
        }
        packages.push(pkg);
    }
    Some(packages)
}

pub(super) fn read(
    head: &[u8],
    offset: usize,
    input: impl Read,
    budget: &mut usize,
) -> Option<Vec<Package>> {
    const LIMIT: usize = 8 << 20;
    let mut tail = Vec::new();
    input.take(LIMIT as u64 + 1).read_to_end(&mut tail).ok()?;
    if tail.len() > LIMIT || !tail.starts_with(MAGIC) || super::os::binary_with_packages(&tail[1..])
    {
        return None;
    }
    let record = section(head, offset, &tail)?;
    modules(record, budget)
}

#[test]
fn inline_records_require_a_versioned_main_and_charge_every_module() {
    let text =
        b"path\texample.org/cmd\nmod\texample.org/app\tv1.2.3\t\ndep\texample.org/lib\tv1.0.0\n";
    let mut record = MAGIC.to_vec();
    record.extend([8, 2]);
    record.extend([0; 16]);
    record.extend(b"\x08go1.24.6");
    record.push((text.len() + 32) as u8);
    record.extend([0; 16]);
    record.extend(text);
    record.extend([0; 16]);
    let mut budget = record.len() + 3 * 1024;
    for end in 0..record.len() {
        assert!(modules(&record[..end], &mut budget.clone()).is_none());
    }
    assert!(modules(&record, &mut (budget - 1)).is_none());
    let packages = modules(&record, &mut budget).unwrap();
    assert_eq!(budget, 0);
    assert_eq!(
        packages.iter().map(|p| p.id.as_str()).collect::<Vec<_>>(),
        [
            "example.org/app@v1.2.3",
            "stdlib@v1.24.6",
            "example.org/lib@v1.0.0"
        ]
    );
}
