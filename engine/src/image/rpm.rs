//! Installed RPM v4 headers from the SQLite Packages table. No SQL or package scripts run.
mod sqlite;
mod version;

use super::os::{Os, Package};
use sqlite::word;
use std::{
    collections::{HashMap, HashSet},
    time::Instant,
};

#[derive(serde::Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Advisory<'a> {
    #[serde(default)]
    fixed_version: &'a str,
    #[serde(default, borrow)]
    entries: Vec<Entry<'a>>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Entry<'a> {
    fixed_version: &'a str,
    arches: Vec<&'a str>,
    #[serde(rename = "VendorIDs")]
    _vendor_ids: Option<Vec<&'a str>>,
}

pub(super) fn fixed(
    raw: &str,
    family: &str,
    arch: &str,
    installed: &str,
) -> Option<Option<String>> {
    let advisory: Advisory = serde_json::from_str(raw).ok()?;
    let installed = version::Version::parse(installed);
    let affected = |fixed: &str| {
        let version = version::Version::parse(fixed);
        installed
            .cmp(&version)
            .is_lt()
            .then(|| version.normalized())
    };
    if advisory.entries.is_empty() {
        return (!advisory.fixed_version.is_empty()).then(|| affected(advisory.fixed_version));
    }
    if family != "rocky"
        || advisory
            .entries
            .iter()
            .any(|entry| entry.fixed_version.is_empty())
    {
        return None;
    }
    // Trivy's result filter resolves duplicate fixes lexically, not in RPM order.
    Some(
        advisory
            .entries
            .iter()
            .filter(|entry| entry.arches.contains(&arch))
            .filter_map(|entry| affected(entry.fixed_version))
            .max(),
    )
}

pub(super) fn family(name: &str) -> bool {
    matches!(name, "fedora" | "rocky" | "alma")
}

pub(super) fn package_id(name: &str, version: &str, release: &str, arch: &str) -> Option<String> {
    if arch.is_empty() != (name == "gpg-pubkey")
        || [name, version, release, arch].iter().any(|s| {
            s.len() > 128
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._+~-".contains(&b))
        })
        || name.is_empty()
        || version.is_empty()
        || release.is_empty()
    {
        return None;
    }
    Some(format!("{name}@{version}-{release}.{arch}"))
}

pub(super) fn official(vendor: &str) -> bool {
    matches!(
        vendor,
        "Fedora Project" | "Rocky Enterprise Software Foundation" | "AlmaLinux"
    )
}

pub(super) fn release(path: &str, data: &[u8]) -> Option<Os> {
    let (family, prefix) = match path {
        "etc/rocky-release" => ("rocky", "Rocky Linux release "),
        "etc/almalinux-release" => ("alma", "AlmaLinux release "),
        "etc/fedora-release" | "usr/lib/fedora-release" => ("fedora", "Fedora release "),
        _ => return None,
    };
    let name = std::str::from_utf8(data)
        .ok()?
        .trim_end()
        .strip_prefix(prefix)?
        .split_once(" (")?
        .0;
    if name.len() > 32
        || name
            .split('.')
            .any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    Some(Os {
        family: family.into(),
        name: name.into(),
    })
}

fn fields(blob: &[u8]) -> Option<HashMap<usize, &[u8]>> {
    let count = word(blob)?;
    if !(2..=256).contains(&count) {
        return None;
    }
    let (index, data) = blob.get(8..)?.split_at_checked(count * 16)?;
    let index = index.as_chunks::<16>().0;
    let entry = |e: &[u8]| {
        Some((
            word(e)?,
            word(e.get(4..)?)?,
            word(e.get(8..)?)?,
            word(e.get(12..)?)?,
        ))
    };
    let (63, 7, trailer, 16) = entry(&index[0])? else {
        return None;
    };
    let (63, 7, negative, 16) = entry(data.get(trailer..)?)? else {
        return None;
    };
    // The immutable region's trailer stores its index length as a negative byte count.
    // go-rpmdb reads appended entries only when at least two follow that region.
    let bytes = usize::try_from((negative as i32).checked_neg()?).ok()?;
    let split = bytes / 16;
    if word(&blob[4..])? != data.len()
        || !bytes.is_multiple_of(16)
        || !(2..count - 1).contains(&split)
    {
        return None;
    }
    let mut fields = HashMap::new();
    let mut end = 0usize;
    for (i, e) in index.iter().enumerate().skip(1) {
        if i == split {
            if end != trailer {
                return None;
            }
            end += 16;
        }
        let (tag, kind, start, n) = entry(e)?;
        let width = match kind {
            1 | 2 | 6..=9 => 1,
            3 => 2,
            4 => 4,
            5 => 8,
            _ => return None,
        };
        if tag < 100
            || tag > i32::MAX as usize
            || n == 0
            || n > data.len()
            || start != end.next_multiple_of(width)
        {
            return None;
        }
        end = start;
        if matches!(kind, 6 | 8 | 9) {
            if kind == 6 && n != 1 {
                return None;
            }
            for _ in 0..n {
                end += memchr::memchr(0, data.get(end..)?)? + 1;
            }
        } else {
            end += width * n;
        }
        let value = data.get(start..end)?;
        let valid = match tag {
            259 => kind == 7 && n >= 32,
            261 => kind == 7 && n == 16,
            1000..=1002 | 1011 | 1014 | 1022 | 1044 => kind == 6,
            1003 | 1008 | 1009 | 5011 => kind == 4 && n == 1,
            1004 => matches!(kind, 6 | 9),
            1028 | 1037 | 1116 => kind == 4,
            1030 => kind == 3,
            1035 | 1039 | 1040 | 1047 | 1049 | 1117 | 1118 => kind == 8,
            5096 => false,
            _ => true,
        };
        if !valid || fields.insert(tag, value).is_some() {
            return None;
        }
    }
    (end == data.len()).then_some(fields)
}

fn strings(bytes: &[u8]) -> Option<impl Iterator<Item = &str>> {
    Some(std::str::from_utf8(bytes).ok()?.split_terminator('\0'))
}

fn ownership(
    tags: &HashMap<usize, &[u8]>,
    pending: &mut HashSet<String>,
    budget: &mut usize,
) -> Option<()> {
    let (Some(indexes), Some(bases), Some(dirs)) =
        (tags.get(&1116), tags.get(&1117), tags.get(&1118))
    else {
        return (1116..=1118).all(|t| !tags.contains_key(&t)).then_some(());
    };
    let mut names = strings(bases)?;
    let indexes = indexes.as_chunks::<4>().0;
    if indexes.len() > 65536 {
        return None;
    }
    let dirs: Vec<_> = strings(dirs)?.take(indexes.len() + 1).collect();
    if dirs.len() > indexes.len()
        || dirs.iter().any(|d| {
            *d != "/"
                && (!d.starts_with('/')
                    || !d.ends_with('/')
                    || !super::relative(&d[1..d.len() - 1]))
        })
    {
        return None;
    }
    for index in indexes {
        let dir = dirs.get(word(index)?)?.strip_prefix('/')?;
        let base = names.next()?;
        *budget = budget.checked_sub(dir.len() + base.len() + 1)?;
        if dir.len() + base.len() > 4096
            || (base.is_empty() && !dir.is_empty())
            || base.contains('/')
            || matches!(base, "." | "..")
        {
            return None;
        }
        if !pending.is_empty() {
            pending.remove(&format!("{dir}{base}"));
        }
    }
    names.next().is_none().then_some(())
}

pub(super) fn packages(
    bytes: &[u8],
    pending: &mut HashSet<String>,
    deadline: Instant,
) -> Option<Vec<Package>> {
    let mut packages = Vec::new();
    let mut provides = HashMap::new();
    let mut seen = HashSet::new();
    let mut budget = 4usize << 20;
    let mut paths = 16usize << 20;
    sqlite::packages(bytes, deadline, |blob| {
        if Instant::now() >= deadline || packages.len() >= 2048 {
            return None;
        }
        let tags = fields(blob)?;
        let text = |tag| std::str::from_utf8(tags.get(&tag)?.strip_suffix(&[0])?).ok();
        let name = text(1000)?;
        let version = text(1001)?;
        let release = text(1002)?;
        let arch = if tags.contains_key(&1022) {
            text(1022)?
        } else {
            ""
        };
        let key = name == "gpg-pubkey";
        let id = package_id(name, version, release, arch)?;
        if !seen.insert(id.clone()) {
            return None;
        }
        let epoch = if let Some(value) = tags.get(&1003) {
            let epoch = word(value)?;
            if epoch > i32::MAX as usize {
                return None;
            }
            epoch as u64
        } else {
            0
        };
        let license = text(1014)?;
        if license.len() > 4096
            || license.starts_with(super::licensing::TEXT)
            || license.starts_with("file://")
            || license == "(none)"
        {
            return None;
        }
        let mut pkg = Package {
            id,
            name: name.into(),
            version: version.into(),
            release: release.into(),
            epoch,
            src_epoch: epoch,
            arch: if key { "None" } else { arch }.into(),
            licenses: vec![license.into()],
            third_party: Some(key),
            ..Default::default()
        };
        if key {
            if tags.contains_key(&1011)
                || tags.contains_key(&261)
                || text(1044)? != "(none)"
                || release.contains("amzn")
            {
                return None;
            }
        } else {
            let vendor = text(1011)?;
            if !official(vendor) {
                return None;
            }
            pkg.maintainer = vendor.into();
            let (nv, rel) = text(1044)?.strip_suffix(".src.rpm")?.rsplit_once('-')?;
            let (source, ver) = nv.rsplit_once('-')?;
            if [source, ver, rel]
                .iter()
                .any(|v| v.is_empty() || v.len() > 128 || !v.is_ascii())
            {
                return None;
            }
            pkg.src_name = source.into();
            pkg.src_version = ver.into();
            pkg.src_release = rel.into();
            let md5 = u128::from_be_bytes((*tags.get(&261)?).try_into().ok()?);
            pkg.digest = Some(("MD5", format!("{md5:032x}"), "rpm-sigmd5"));
            ownership(&tags, pending, &mut paths)?;
        }
        for tag in [1047, 1049] {
            let Some(values) = tags.get(&tag) else {
                continue;
            };
            for value in strings(values)? {
                budget = budget.checked_sub(value.len() + 64)?;
                if value.is_empty() || value.len() > 4096 {
                    return None;
                }
                if tag == 1047 {
                    provides.insert(value.to_owned(), packages.len());
                } else {
                    pkg.depends_on.push(value.into());
                }
            }
        }
        packages.push(pkg);
        Some(())
    })?;
    let ids: Vec<_> = packages.iter().map(|pkg| pkg.id.clone()).collect();
    for (i, pkg) in packages.iter_mut().enumerate() {
        let deps: std::collections::BTreeSet<_> = pkg
            .depends_on
            .iter()
            .filter_map(|s| provides.get(s))
            .filter(|&&j| j != i)
            .map(|&j| &ids[j])
            .collect();
        for id in &deps {
            budget = budget.checked_sub(id.len())?;
        }
        pkg.depends_on = deps.into_iter().cloned().collect();
    }
    (!packages.is_empty()).then_some(packages)
}

#[test]
fn rocky_filters_before_selecting_the_fix() {
    let row = r#"{"FixedVersion":"5","Entries":[
        {"Arches":["x86_64"],"FixedVersion":"4"},
        {"Arches":["aarch64"],"FixedVersion":"0:3-2"},
        {"Arches":["aarch64"],"FixedVersion":"3-11"}]}"#;
    let check = |arch, installed| fixed(row, "rocky", arch, installed).unwrap();
    assert_eq!(check("aarch64", "3-1").as_deref(), Some("3-2"));
    assert_eq!(check("aarch64", "3-2").as_deref(), Some("3-11"));
    assert_eq!(check("x86_64", "3-2").as_deref(), Some("4"));
    assert_eq!(check("aarch64", "3-11"), None);
    assert_eq!(check("noarch", "1"), None);
    assert_eq!(check("x86_64", "1:1"), None);
    assert!(fixed(row, "alma", "aarch64", "1").is_none());
    assert!(fixed("{}", "rocky", "x86_64", "1").is_none());
    assert!(
        fixed(
            r#"{"FixedVersion":"2","Other":true}"#,
            "alma",
            "x86_64",
            "1"
        )
        .is_none()
    );
    for family in ["alma", "rocky"] {
        assert_eq!(
            fixed(r#"{"FixedVersion":"1:2-3"}"#, family, "noarch", "9")
                .unwrap()
                .as_deref(),
            Some("1:2-3")
        );
    }
}

#[test]
fn rejects_partial_headers_and_unresolved_file_indexes() {
    let mut blob = [0; 40];
    blob[3] = 2;
    for n in 0..=blob.len() {
        assert!(fields(&blob[..n]).is_none());
    }
    let mut pending = HashSet::from([
        "lib/app.egg-info".to_owned(),
        "lib/app.egg-info/other".to_owned(),
    ]);
    let mut tags = HashMap::from([
        (1116, &b"\0\0\0\x01"[..]),
        (1117, b"app.egg-info\0"),
        (1118, b"/lib/\0"),
    ]);
    let mut budget = 32;
    assert!(ownership(&tags, &mut pending, &mut budget).is_none());
    tags.insert(1116, b"\0\0\0\0");
    assert!(ownership(&tags, &mut pending, &mut 1).is_none());
    ownership(&tags, &mut pending, &mut budget).unwrap();
    assert_eq!(
        pending,
        HashSet::from(["lib/app.egg-info/other".to_owned()])
    );
}
