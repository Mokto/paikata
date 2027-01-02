//! OS and installed language packages, merged as in `applier.ApplyLayers`.
//! Any file another enabled analyzer could read declines the image, so Trivy keeps it.
use super::{archive, go, licensing, python, rpm, versions};
use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use regex::Regex;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io::Read,
    sync::LazyLock,
    time::Instant,
};

/// Bytes read from one package database, release or copyright file.
const FILE: u64 = 64 << 20;

#[derive(Clone, Default, PartialEq)]
pub(super) struct Os {
    pub family: String,
    pub name: String,
}

impl Os {
    /// `types.OS.Merge` for the families handled here.
    fn merge(&mut self, new: Os) {
        if new.family.is_empty() && new.name.is_empty() {
            return;
        }
        if self.family == "debian" && !new.family.is_empty() {
            *self = new;
            return;
        }
        if self.family.is_empty() {
            self.family = new.family.clone();
        }
        if self.name.is_empty()
            || (self.family == new.family && new.name.starts_with(&format!("{}.", self.name)))
        {
            self.name = new.name;
        }
    }
}

#[derive(Clone, Default)]
pub(super) struct Package {
    pub id: String,
    pub name: String,
    pub version: String,
    pub epoch: u64,
    pub release: String,
    pub src_name: String,
    pub src_version: String,
    pub src_epoch: u64,
    pub src_release: String,
    pub arch: String,
    pub maintainer: String,
    pub licenses: Vec<String>,
    pub depends_on: Vec<String>,
    /// CycloneDX algorithm, hex value and Trivy's digest source.
    pub digest: Option<(&'static str, String, &'static str)>,
    pub third_party: Option<bool>,
    pub layer_digest: String,
    pub layer_diff_id: String,
}

impl Package {
    pub fn full_version(&self) -> String {
        format_version(self.epoch, &self.version, &self.release)
    }
    pub fn full_src_version(&self) -> String {
        format_version(self.src_epoch, &self.src_version, &self.src_release)
    }
}

pub(super) fn format_version(epoch: u64, version: &str, release: &str) -> String {
    let mut v = version.to_string();
    if !release.is_empty() {
        v = format!("{v}-{release}");
    }
    if epoch != 0 {
        v = format!("{epoch}:{v}");
    }
    v
}

#[derive(Default)]
struct LayerResult {
    digest: String,
    diff_id: String,
    opaque: Vec<String>,
    whiteouts: Vec<String>,
    other_files: bool,
    os: Os,
    /// File path and packages, as `PackageInfo`.
    packages: Vec<(String, Vec<Package>)>,
    libraries: BTreeMap<String, Vec<Package>>,
    /// Copyright file path, package directory name and licences.
    licenses: Vec<(String, String, Vec<String>)>,
}

fn first_line(data: &[u8]) -> Option<Option<String>> {
    if data.is_empty() {
        return Some(None);
    }
    let line = data.split(|&b| b == b'\n').next()?;
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line.len() > 65536 {
        return None;
    }
    Some(Some(String::from_utf8(line.to_vec()).ok()?))
}

fn lines(data: &[u8]) -> Option<Vec<&str>> {
    let text = std::str::from_utf8(data).ok()?;
    let mut out: Vec<&str> = text.split('\n').collect();
    if out.last() == Some(&"") {
        out.pop();
    }
    for line in &mut out {
        *line = line.strip_suffix('\r').unwrap_or(line);
        if line.len() > 65536 {
            return None;
        }
    }
    Some(out)
}

fn os_release(data: &[u8]) -> Option<Option<Os>> {
    let (mut id, mut version) = ("", "");
    for line in lines(data)? {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim().trim_matches(['"', '\'']);
        match key.trim() {
            "ID" => id = value,
            "VERSION_ID" => version = value,
            _ => {}
        }
    }
    let family = match id {
        "alpine" | "ubuntu" | "fedora" | "rocky" => id,
        "almalinux" => "alma",
        "activestate"
        | "rhel"
        | "centos"
        | "ol"
        | "bottlerocket"
        | "opensuse-tumbleweed"
        | "opensuse-leap"
        | "opensuse"
        | "sles"
        | "sle-micro"
        | "sl-micro"
        | "sle-micro-rancher"
        | "photon"
        | "wolfi"
        | "chainguard"
        | "azurelinux"
        | "mariner"
        | "echo"
        | "minimos"
        | "coreos" => return None,
        _ => return Some(None),
    };
    if version.is_empty() {
        return Some(None);
    }
    Some(Some(Os {
        family: family.into(),
        name: version.into(),
    }))
}

/// A path another enabled Trivy analyzer requires, or another OS's release file.
fn foreign(path: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    let lower = path.to_ascii_lowercase();
    let ext = base.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
    matches!(
        base,
        "installed.json"
            | "Cargo.lock"
            | "packages.config"
            | "packages.lock.json"
            | "Manifest.toml"
            | "JuliaManifest.toml"
            | "Project.toml"
            | "JuliaProject.toml"
    ) || (path.contains("egg-info") && !path.contains(".egg-info"))
        || (path.ends_with("EGG-INFO/PKG-INFO") && !path.ends_with(".egg/EGG-INFO/PKG-INFO"))
        || path.contains("conda-meta/")
        || (path.contains(".gemspec") && path.split('/').any(|p| p == "specifications"))
        || path.ends_with(".deps.json")
        || lower.ends_with("packages.props")
        || matches!(ext.as_deref(), Some("jar" | "war" | "ear" | "par"))
        || (!path.contains(".dist-info/sboms/")
            && !python::bundled(path)
            && [".spdx", ".spdx.json", ".cdx", ".cdx.json"]
                .iter()
                .any(|s| path.ends_with(s)))
        || path.starts_with("root/buildinfo/")
        || path.starts_with("usr/share/buildinfo/")
        || path.contains("rapidfort")
        || path.contains("bottlerocket")
        || path.starts_with("usr/share/rpm")
        || path == "var/lib/ubuntu-advantage/status.json"
        || matches!(
            path,
            "etc/redhat-release"
                | "etc/centos-release"
                | "etc/oracle-release"
                | "etc/system-release"
                | "usr/lib/system-release"
        )
}

/// Go and Rust binaries that Trivy's binary analyzers would read.
pub(super) fn binary_with_packages(data: &[u8]) -> bool {
    memchr::memmem::find(data, go::MAGIC).is_some() || rust_binary(data)
}

fn rust_binary(data: &[u8]) -> bool {
    memchr::memmem::find(data, b"dep-v0").is_some()
        || memchr::memmem::find(data, b"rust-deps-v0").is_some()
}

/// `textproto.Reader.ReadMIMEHeader` for one dpkg paragraph. `None` declines; `Some(None)` is
/// a paragraph Go rejects and skips.
fn mime(paragraph: &str) -> Option<Option<HashMap<String, String>>> {
    let mut fields = HashMap::new();
    if paragraph.starts_with([' ', '\t']) {
        return Some(None);
    }
    let mut lines = paragraph.split('\n').peekable();
    while let Some(line) = lines.next() {
        if line.is_empty() {
            break;
        }
        let Some((key, value)) = line.split_once(':') else {
            return Some(None);
        };
        if key.is_empty()
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        {
            return Some(None);
        }
        let mut value = value.trim_matches([' ', '\t']).to_string();
        while let Some(next) = lines.peek() {
            let rest = next.trim_start_matches([' ', '\t']);
            if rest.len() == next.len() {
                break;
            }
            value.push(' ');
            value.push_str(rest.trim_matches([' ', '\t']));
            lines.next();
        }
        if value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Some(None);
        }
        fields.entry(key.to_ascii_lowercase()).or_insert(value);
    }
    Some(Some(fields))
}

fn paragraphs(text: &str) -> Option<Vec<&str>> {
    let mut out = Vec::new();
    for p in text.split("\n\n") {
        if p.len() + 2 > 128 * 1024 {
            return None;
        }
        out.push(p);
    }
    if out.last() == Some(&"") {
        out.pop();
    }
    Some(out)
}

const THIRD_PARTY: &[&str] = &[
    "support@docker.com",
    "@nvidia.com",
    "Google Cloud CLI Authors",
    "sapmachine@sap.com",
    "@hashicorp.com",
    "@microsoft.com",
    "@mongodb.com",
    "developers@lists.mariadb.org",
    "dev@couchdb.apache.org",
    "info@elastic.co",
    "nginx-packaging@f5.com",
    "@konghq.com",
    "@cloudflare.com",
    "support@influxdb.com",
    "support@gitlab.com",
    "contact@grafana.com",
    "@datadoghq.com",
    "@nodesource.com",
    "info@tailscale.com",
    "@openrobotics.org",
    "@osrfoundation.org",
];

static SOURCE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([^\t\n\x0c\r ]*)( \((.*)\))?").unwrap());

fn dpkg(status: &[u8], available: Option<&[u8]>) -> Option<Vec<Package>> {
    let status = std::str::from_utf8(status).ok()?;
    if status.contains('\r') {
        return None;
    }
    let mut digests = HashMap::new();
    if let Some(available) = available {
        let text = std::str::from_utf8(available).ok()?;
        if text.contains('\r') {
            return None;
        }
        for p in paragraphs(text)? {
            let Some(h) = mime(p)? else { continue };
            let get = |k: &str| h.get(k).map_or("", String::as_str);
            let (name, version, sum) = (get("package"), get("version"), get("sha256"));
            if !name.is_empty() && !sum.is_empty() {
                digests.insert(format!("{name}@{version}"), sum.to_string());
            }
        }
    }
    let mut pkgs: BTreeMap<String, Package> = BTreeMap::new();
    let mut ids: HashMap<String, String> = HashMap::new();
    for p in paragraphs(status)? {
        let Some(h) = mime(p)? else { continue };
        let get = |k: &str| h.get(k).cloned().unwrap_or_default();
        if get("status")
            .split_ascii_whitespace()
            .any(|s| s == "deinstall" || s == "purge")
        {
            continue;
        }
        let (name, raw) = (get("package"), get("version"));
        if name.is_empty() || raw.is_empty() {
            continue;
        }
        let mut depends: Vec<String> = Vec::new();
        for dep in get("depends").split(',') {
            for d in dep.split('|') {
                let d = d.split('(').next().unwrap_or_default().trim().to_string();
                if !depends.contains(&d) {
                    depends.push(d);
                }
            }
        }
        let (mut src_name, mut src_version) = (String::new(), String::new());
        let source = get("source");
        if !source.is_empty() {
            let c = SOURCE.captures(&source)?;
            src_name = c.get(1).map_or("", |m| m.as_str()).trim().into();
            src_version = c.get(3).map_or("", |m| m.as_str()).trim().into();
        }
        if src_name.is_empty() {
            src_name = name.clone();
        }
        if src_version.is_empty() {
            src_version = raw.clone();
        }
        let Some(v) = versions::Deb::parse(&raw)? else {
            continue;
        };
        let Some(s) = versions::Deb::parse(&src_version)? else {
            continue;
        };
        let id = format!("{name}@{raw}");
        let maintainer = get("maintainer");
        let third = THIRD_PARTY.iter().any(|p| maintainer.contains(p))
            || matches!(maintainer.as_str(), "GitHub" | "HashiCorp");
        let pkg = Package {
            digest: digests
                .get(&id)
                .map(|d| ("SHA-256", d.clone(), "dpkg-available-sha256")),
            id: id.clone(),
            name: name.clone(),
            version: v.upstream,
            epoch: v.epoch,
            release: v.revision,
            src_name,
            src_version: s.upstream,
            src_epoch: s.epoch,
            src_release: s.revision,
            arch: get("architecture"),
            maintainer,
            depends_on: depends,
            third_party: Some(third),
            ..Default::default()
        };
        ids.insert(name, id.clone());
        pkgs.insert(id, pkg);
    }
    let mut out: Vec<Package> = pkgs.into_values().collect();
    for pkg in &mut out {
        let mut deps: Vec<String> = pkg
            .depends_on
            .iter()
            .filter_map(|d| ids.get(d).cloned())
            .collect();
        deps.sort();
        pkg.depends_on = deps;
    }
    Some(out)
}

fn dpkg_python_files(data: &[u8], budget: &mut usize) -> Option<Vec<String>> {
    let mut files = Vec::new();
    for line in data.split_inclusive(|&b| b == b'\n') {
        if line.len() > 65536 || (line.len() == 65536 && !line.ends_with(b"\n")) {
            return None;
        }
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let start = memchr::memmem::find(line, b"  ")? + 2;
        let path = &line[start..];
        if let Ok(path) = std::str::from_utf8(path)
            && (path.contains(".egg-info")
                || path.ends_with(".dist-info/METADATA")
                || path.ends_with(".egg")
                || path.ends_with(".egg/EGG-INFO/PKG-INFO")
                || python::bundled(path))
        {
            *budget = budget.checked_sub(path.len() + 32)?;
            files.push(path.into());
        }
    }
    Some(files)
}

fn apk(data: &[u8], mut owned: impl FnMut(&str)) -> Option<Vec<Package>> {
    use base64::Engine;
    let mut pkgs: Vec<Package> = Vec::new();
    let mut pkg = Package::default();
    let mut version = String::new();
    let mut provides: HashMap<String, String> = HashMap::new();
    let trim = |s: &str| -> String {
        match s.find(['<', '>', '=', '~']) {
            Some(i) => s[..i].into(),
            None => s.into(),
        }
    };
    let flush = |pkg: &mut Package, pkgs: &mut Vec<Package>| {
        if !pkg.name.is_empty() && !pkg.version.is_empty() {
            pkgs.push(std::mem::take(pkg));
        } else {
            *pkg = Package::default();
        }
    };
    let mut directory = None;
    for line in lines(data)? {
        if line.len() >= 65536 {
            return None;
        }
        if line.len() < 2 {
            flush(&mut pkg, &mut pkgs);
            directory = None;
            continue;
        }
        let value = line.get(2..)?;
        match line.get(..2)? {
            "P:" => pkg.name = value.into(),
            "V:" => {
                version = value.into();
                if !versions::apk_valid(value)? {
                    return None;
                }
                pkg.version = value.into();
            }
            "o:" => {
                pkg.src_name = value.into();
                pkg.src_version = version.clone();
            }
            "L:" => pkg.licenses = licensing::lax_split(value)?,
            "F:" => directory = Some(value),
            "R:" => {
                let dir = directory?;
                if value.contains('/') || matches!(value, "" | "." | "..") {
                    return None;
                }
                if matches!(value, "METADATA" | "bom.cdx.json" | "PKG-INFO")
                    || value.ends_with(".egg")
                    || value.ends_with(".egg-info")
                    || dir.ends_with(".egg-info")
                {
                    if pkg.id.is_empty() || dir.len() + value.len() > 4096 {
                        return None;
                    }
                    if dir.is_empty() {
                        owned(value);
                    } else {
                        owned(&archive::clean(&format!("{dir}/{value}")));
                    }
                }
            }
            "p:" => {
                for p in value.split_ascii_whitespace() {
                    provides.insert(trim(p), pkg.id.clone());
                }
            }
            "D:" => {
                pkg.depends_on = value
                    .split_ascii_whitespace()
                    .filter(|d| !d.starts_with('!'))
                    .map(trim)
                    .collect()
            }
            "A:" => pkg.arch = value.into(),
            "m:" => pkg.maintainer = value.into(),
            "C:" if pkg.digest.is_none() => {
                let (alg, encoded) = match value.strip_prefix("Q1") {
                    Some(rest) => ("SHA-1", rest),
                    None => ("MD5", value),
                };
                if let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(encoded) {
                    let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
                    pkg.digest = Some((alg, hex, "apk-installed-db"));
                }
            }
            _ => {}
        }
        if !pkg.name.is_empty() && !pkg.version.is_empty() {
            pkg.id = format!("{}@{}", pkg.name, pkg.version);
            provides.insert(pkg.name.clone(), pkg.id.clone());
        }
    }
    flush(&mut pkg, &mut pkgs);
    let mut seen = std::collections::HashSet::new();
    pkgs.retain(|p| seen.insert(p.name.clone()));
    for p in &mut pkgs {
        let mut deps: Vec<String> = p
            .depends_on
            .iter()
            .filter_map(|d| provides.get(d).cloned())
            .collect();
        deps.sort();
        deps.dedup();
        p.depends_on = deps;
    }
    Some(pkgs)
}

static COMMON: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"/?usr/share/common-licenses/([0-9A-Za-z_.+-]+[0-9A-Za-z+])").unwrap()
});

fn copyright(data: &[u8]) -> Option<Vec<String>> {
    let mut found = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        let end = memchr::memchr(b'\n', rest).unwrap_or(rest.len());
        let line = &rest[..end];
        rest = rest.get(end + 1..).unwrap_or_default();
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.len() > 65536 {
            return None;
        }
        if let Some(value) = line.strip_prefix(b"License:") {
            found.extend(licensing::dpkg_line(std::str::from_utf8(value).ok()?)?);
        } else if memchr::memmem::find(line, b"/usr/share/common-licenses/").is_some() {
            let line = std::str::from_utf8(line).ok()?;
            if let Some(c) = COMMON.captures(line) {
                found.push(c[1].to_string());
            }
        }
    }
    if found.iter().any(|l| !l.is_ascii()) {
        return None;
    }
    Some(licensing::normalize_all(&found))
}

fn binary_stream(
    r: &mut dyn std::io::BufRead,
    size: u64,
    window: &mut [u8],
    budget: &mut usize,
) -> Option<Vec<Package>> {
    let data = r.fill_buf().ok()?;
    let mut saw_magic = false;
    if data.len() as u64 == size {
        let marker = go::inline(data, &mut saw_magic);
        if rust_binary(&data[..marker.unwrap_or(data.len())]) {
            return None;
        }
        return match marker {
            Some(offset) => go::buffered(data, offset as u64, budget),
            None => (!saw_magic).then(Vec::new),
        };
    }
    let mut head = [0; 4096];
    let (mut kept, mut total) = (0, 0usize);
    let mut retain = 0..0;
    let mut before = Vec::new();
    loop {
        let n = r.read(&mut window[kept..]).ok()?;
        if n == 0 {
            return (!saw_magic).then(Vec::new);
        }
        let end = kept + n;
        if total < head.len() {
            let count = n.min(head.len() - total);
            head[total..total + count].copy_from_slice(&window[kept..kept + count]);
            if let Some(range) = go::retain(&head[..total + count], size)
                && retain != range
            {
                before
                    .try_reserve_exact((range.end - range.start) as usize)
                    .ok()?;
                if range.start == 0 {
                    before.extend_from_slice(&head[..total]);
                }
                retain = range;
            }
        }
        let want = retain.start + before.len() as u64;
        let (at, last) = (total as u64, (total + n) as u64);
        if (at..last).contains(&want) && want < retain.end {
            let end = retain.end.min(last);
            before.extend_from_slice(
                &window[kept + (want - at) as usize..kept + (end - at) as usize],
            );
        }
        if rust_binary(&window[..end]) {
            return None;
        }
        if let Some(i) = go::inline(&window[..end], &mut saw_magic) {
            let offset = total - kept + i;
            return go::read(
                head.get(..offset.min(head.len()))?,
                offset as u64,
                (retain.start, before),
                window[i..end].chain(r),
                size,
                budget,
            );
        }
        total += n;
        kept = end.min(16);
        window.copy_within(end - kept..end, 0);
    }
}

fn manifest(
    data: &mut dyn Read,
    path: &str,
    remaining: &mut usize,
) -> Option<Option<(Package, Option<String>)>> {
    if path.len() > 4096 || path.contains('\\') || path.chars().any(char::is_control) {
        return None;
    }
    *remaining = remaining.checked_sub(path.len() + 1024)?;
    let limit = (*remaining).min(1 << 20);
    let mut bytes = Vec::new();
    data.take(limit as u64 + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() > limit {
        return None;
    }
    *remaining -= bytes.len();
    if path.ends_with(".egg") {
        bytes = python::egg_metadata(&bytes, remaining)?;
    }
    let parsed = if library_type(path) == "python-pkg" {
        python::metadata(path, &bytes)
    } else {
        super::node::manifest(&bytes)?.map(|pkg| (pkg, None))
    };
    let Some((mut pkg, file)) = parsed else {
        return Some(None);
    };
    let hash = digest(&SHA1_FOR_LEGACY_USE_ONLY, &bytes);
    let hex = hash.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    pkg.digest = Some(("SHA-1", hex, "file-content"));
    Some(Some((pkg, file)))
}

fn analyze(
    r: &mut dyn std::io::BufRead,
    deadline: Instant,
    manifest_budget: &mut usize,
) -> Option<LayerResult> {
    let mut result = LayerResult::default();
    let mut window = Vec::new();
    let (mut database, mut release) = (None, None);
    let mut require_owner = HashSet::new();
    let mut md5sums = HashMap::new();
    let mut fragments = BTreeMap::new();
    let (mut wheel_files, mut licence_files) = (HashSet::new(), Vec::new());
    let (mut status, mut available, mut installed) = (None, None, None);
    archive::walk(r, |header, data| {
        if Instant::now() >= deadline {
            return None;
        }
        let path = archive::clean(&header.name);
        let (dir, file) = match path.rfind('/') {
            Some(i) => (&path[..=i], &path[i + 1..]),
            None => ("", path.as_str()),
        };
        if file == ".wh..wh..opq" {
            let dir = dir.trim_end_matches('/');
            if dir.is_empty() {
                return None;
            }
            result.opaque.push(dir.into());
            return Some(());
        }
        if let Some(name) = file.strip_prefix(".wh.") {
            if matches!(name, "" | "." | "..") {
                return None;
            }
            result.whiteouts.push(format!("{dir}{name}"));
            return Some(());
        }
        let egg = header.kind != b'5'
            && (file.ends_with(".egg") || path.ends_with(".egg/EGG-INFO/PKG-INFO"));
        let python = egg || (file == "METADATA" && path.contains(".dist-info"));
        let metadata = file == "package.json" || python;
        // Trivy skips links, even to a manifest.
        if !matches!(header.kind, b'0' | b'5' | b'7') {
            return Some(());
        }
        if metadata
            && (header.kind != b'0'
                || (egg && header.mode & 0o111 != 0)
                || header.name.split('/').any(|p| p == ".."))
        {
            return None;
        }
        if let Some(i) = path.find(".dist-info/") {
            let end = i + ".dist-info/".len();
            let name = path[end..].split('/').next().unwrap_or_default();
            let entry = &path[..end + name.len()];
            if !wheel_files.contains(entry) {
                *manifest_budget = manifest_budget.checked_sub(entry.len())?;
                wheel_files.insert(entry.to_owned());
            }
        }
        let rpm_dir = matches!(dir, "var/lib/rpm/" | "usr/lib/sysimage/rpm/");
        let rpm_database = rpm_dir && file == "rpmdb.sqlite";
        let rpm_release = matches!(
            path.as_str(),
            "etc/rocky-release"
                | "etc/almalinux-release"
                | "etc/fedora-release"
                | "usr/lib/fedora-release"
        );
        if rpm_dir && !rpm_database && header.kind != b'5' {
            match file {
                ".rpm.lock" | "rpmdb.sqlite-shm" => (),
                "rpmdb.sqlite-wal" if data.read(&mut [0]).ok()? == 0 => (),
                _ => return None,
            }
        }
        let fragment = dir == "var/lib/dpkg/status.d/";
        if foreign(&path)
            || (path.starts_with("var/lib/dpkg/status.d")
                && !(path == "var/lib/dpkg/status.d" && header.kind == b'5')
                && (!fragment
                    || metadata
                    || header.kind != b'0'
                    || header.name.split('/').any(|p| p == "..")))
        {
            return None;
        }
        // Without an OS, even repository metadata can change Trivy's choice of feed.
        if header.kind != b'5'
            && path != "etc/ssl/certs/ca-certificates.crt"
            && !(header.mode & 0o111 != 0
                && matches!(dir, "" | "bin/" | "usr/bin/" | "usr/local/bin/"))
        {
            result.other_files = true;
        }
        if python::bundled(&path) {
            if header.kind != b'0'
                || header.mode & 0o111 != 0
                || header.size > 65536
                || path.len() > 4096
                || !super::relative(&path)
                || header.name.split('/').any(|p| p == "..")
                || path.contains(".dist-info/")
                || path.contains(".egg-info/")
            {
                return None;
            }
            *manifest_budget = manifest_budget.checked_sub(path.len() + header.size as usize)?;
            let mut bytes = vec![0; header.size as usize];
            data.read_exact(&mut bytes).ok()?;
            let packages = python::vendored(&bytes, manifest_budget)?;
            return result
                .libraries
                .insert(path, packages)
                .is_none()
                .then_some(());
        }
        if path.contains(".egg-info") && header.kind != b'5' {
            if header.kind != b'0'
                || header.mode & 0o111 != 0
                || path.len() > 4096
                || header.name.split('/').any(|p| p == "..")
                || !(file.ends_with(".egg-info")
                    || (dir.ends_with(".egg-info/")
                        && matches!(
                            file,
                            "PKG-INFO"
                                | "METADATA"
                                | "SOURCES.txt"
                                | "dependency_links.txt"
                                | "top_level.txt"
                                | "entry_points.txt"
                                | "requires.txt"
                                | "not-zip-safe"
                                | "zip-safe"
                        )))
            {
                return None;
            }
            *manifest_budget = manifest_budget.checked_sub(path.len() + 1024)?;
            if !require_owner.insert(path) {
                return None;
            }
            return Some(());
        }
        if header.kind == b'5' {
            return Some(());
        }
        let executable = header.mode & 0o111 != 0 || file.ends_with(".exe");
        if rpm_database || rpm_release {
            if header.kind != b'0' || executable || header.name.split('/').any(|p| p == "..") {
                return None;
            }
            let mut bytes = Vec::new();
            let limit = if rpm_database { *manifest_budget } else { 4096 };
            data.take(limit as u64 + 1).read_to_end(&mut bytes).ok()?;
            if bytes.len() > limit {
                return None;
            }
            *manifest_budget = manifest_budget.checked_sub(bytes.len())?;
            if rpm_database {
                database.replace((path, bytes)).is_none().then_some(())?;
            } else {
                release
                    .replace(rpm::release(&path, &bytes)?)
                    .is_none()
                    .then_some(())?;
            }
            return Some(());
        }
        if metadata {
            let parsed = manifest(data, &path, manifest_budget)?;
            if python
                && parsed.is_none()
                && (!path.ends_with(".dist-info/METADATA") || !require_owner.insert(path.clone()))
            {
                return None;
            }
            let packages = parsed.into_iter().map(|(pkg, file)| {
                licence_files.extend(file);
                pkg
            });
            let packages = packages.collect();
            return result
                .libraries
                .insert(path, packages)
                .is_none()
                .then_some(());
        }
        let wanted = matches!(
            path.as_str(),
            "etc/debian_version"
                | "etc/alpine-release"
                | "etc/lsb-release"
                | "etc/os-release"
                | "usr/lib/os-release"
                | "var/lib/dpkg/status"
                | "var/lib/dpkg/available"
                | "lib/apk/db/installed"
                | "usr/lib/apk/db/installed"
        ) || fragment
            || (dir == "var/lib/dpkg/info/" && file.ends_with(".md5sums"))
            || (path.starts_with("usr/share/doc/") && file == "copyright");
        if !wanted {
            if executable {
                window.resize(1 << 18, 0);
                let modules = binary_stream(data, header.size, &mut window, manifest_budget)?;
                if !modules.is_empty() {
                    if header.kind != b'0'
                        || path.len() > 4096
                        || !super::relative(&path)
                        || header.name.split('/').any(|p| p == "..")
                    {
                        return None;
                    }
                    *manifest_budget = manifest_budget.checked_sub(path.len())?;
                    result
                        .libraries
                        .insert(path, modules)
                        .is_none()
                        .then_some(())?;
                }
            }
            return Some(());
        }
        if header.kind != b'0' {
            return None;
        }
        let mut bytes = Vec::new();
        data.take(FILE + 1).read_to_end(&mut bytes).ok()?;
        if bytes.len() as u64 > FILE || (executable && binary_with_packages(&bytes)) {
            return None;
        }
        let data = bytes.as_slice();
        match path.as_str() {
            "etc/debian_version" => {
                if let Some(name) = first_line(data)? {
                    result.os.merge(Os {
                        family: "debian".into(),
                        name,
                    });
                }
            }
            "etc/alpine-release" => {
                if let Some(name) = first_line(data)? {
                    result.os.merge(Os {
                        family: "alpine".into(),
                        name,
                    });
                }
            }
            "etc/lsb-release" => {
                let mut ubuntu = false;
                for line in lines(data)? {
                    if line == "DISTRIB_ID=Ubuntu" {
                        ubuntu = true;
                    } else if ubuntu && let Some(v) = line.strip_prefix("DISTRIB_RELEASE=") {
                        result.os.merge(Os {
                            family: "ubuntu".into(),
                            name: v.trim().into(),
                        });
                        break;
                    }
                }
            }
            "etc/os-release" | "usr/lib/os-release" => {
                if rpm::family(&result.os.family) {
                    return None;
                }
                if let Some(os) = os_release(data)? {
                    if rpm::family(&os.family) && !result.os.family.is_empty() {
                        return None;
                    }
                    result.os.merge(os);
                }
            }
            "var/lib/dpkg/status" => status.replace(bytes).is_none().then_some(())?,
            _ if (fragment || dir == "var/lib/dpkg/info/") && file.ends_with(".md5sums") => {
                *manifest_budget = manifest_budget.checked_sub(file.len() + 64)?;
                let name = file.strip_suffix(".md5sums")?;
                let paths = dpkg_python_files(data, manifest_budget)?;
                md5sums
                    .insert(name.to_owned(), paths)
                    .is_none()
                    .then_some(())?;
            }
            _ if fragment => {
                *manifest_budget = manifest_budget.checked_sub(path.len() + bytes.len() + 4096)?;
                let packages = dpkg(data, None)?;
                if packages.len() != 1 || fragments.insert(path, packages).is_some() {
                    return None;
                }
            }
            "var/lib/dpkg/available" => available = Some(bytes),
            "lib/apk/db/installed" | "usr/lib/apk/db/installed" => {
                installed.replace((path, bytes)).is_none().then_some(())?
            }
            p if p.starts_with("usr/share/doc/") && file == "copyright" => {
                if let Some(name) = p["usr/share/doc/".len()..].strip_suffix("/copyright")
                    && !name.is_empty()
                    && !name.contains('/')
                {
                    let found = copyright(data)?;
                    if !found.is_empty() {
                        result.licenses.push((p.into(), name.into(), found));
                    }
                }
            }
            _ => {}
        }
        Some(())
    })?;
    // Without the declared file beside it, Trivy reports no licence for the package.
    if licence_files.iter().any(|f| wheel_files.contains(f)) {
        return None;
    }
    // Trivy filters language metadata against files installed in this layer only.
    let mut owned = |path: &str| {
        require_owner.remove(path);
        result.libraries.remove(path);
    };
    if !fragments.is_empty() && (status.is_some() || available.is_some()) {
        return None;
    }
    if let Some(status) = status {
        result.packages.push((
            "var/lib/dpkg/status".into(),
            dpkg(&status, available.as_deref())?,
        ));
    }
    result.packages.extend(fragments);
    for (_, packages) in &result.packages {
        for pkg in packages {
            if md5sums.is_empty() || pkg.third_party != Some(false) {
                continue;
            }
            let name = if md5sums.contains_key(&pkg.name) {
                &pkg.name
            } else {
                &format!("{}:{}", pkg.name, pkg.arch)
            };
            if let Some(files) = md5sums.get_mut(name) {
                for file in files.drain(..) {
                    owned(&file);
                }
            }
        }
    }
    if let Some((path, data)) = installed {
        result.packages.push((path, apk(&data, owned)?));
    }
    if let Some((path, bytes)) = database {
        if result.os != release? || !result.packages.is_empty() || !result.licenses.is_empty() {
            return None;
        }
        let mut pending = require_owner.clone();
        pending.extend(result.libraries.keys().cloned());
        let packages = rpm::packages(&bytes, &mut pending, deadline)?;
        if !pending.is_disjoint(&require_owner) {
            return None;
        }
        result.libraries.retain(|p, _| pending.contains(p));
        result.packages.push((path, packages));
    } else if release.is_some() || !require_owner.is_empty() || rpm::family(&result.os.family) {
        return None;
    }
    Some(result)
}

pub(super) struct Inventory {
    pub os: Os,
    pub packages: Vec<Package>,
    pub libraries: BTreeMap<String, Vec<Package>>,
    pub size: u64,
}

/// Trivy's package type for the libraries one path contributed.
pub(super) fn library_type(path: &str) -> &'static str {
    match path.rsplit('/').next() {
        Some("METADATA" | "bom.cdx.json") => "python-pkg",
        _ if path.ends_with(".egg") || path.ends_with(".egg/EGG-INFO/PKG-INFO") => "python-pkg",
        Some("package.json") => "node-pkg",
        _ => "gobinary",
    }
}

fn whiteout<T>(files: &mut BTreeMap<String, T>, path: &str) {
    if files.is_empty() {
        return;
    }
    files.remove(path);
    let prefix = format!("{path}/");
    while let Some((key, _)) = files.range(prefix.clone()..).next() {
        if !key.starts_with(&prefix) {
            break;
        }
        files.remove(&key.clone());
    }
}

/// Reads every layer and merges them like `applier.ApplyLayers`.
pub(super) fn inventory(
    image: &mut archive::Image,
    deadline: Instant,
) -> Result<Inventory, &'static str> {
    const EXPANDED: u64 = 2 << 30;
    let mut layers = Vec::new();
    layers.resize_with(image.diff_ids.len(), LayerResult::default);
    let mut size = 0u64;
    let mut manifest_budget = 16 << 20;
    // Small upper layers can rule out the native path before a large inflation. Keep the
    // base last for reading, but apply whiteouts and determine origins in manifest order.
    for index in image.read_order() {
        let (digest, total, mut result) = image.layer(index, EXPANDED - size, deadline, |r| {
            analyze(r, deadline, &mut manifest_budget)
        })?;
        if (!result.libraries.is_empty() || rpm::family(&result.os.family))
            && image.diff_ids[index].len() > 128
        {
            return Err("inventory");
        }
        result.digest = digest;
        result.diff_id = image.diff_ids[index].clone();
        size += total;
        layers[index] = result;
    }
    merge(layers, size).ok_or("inventory")
}

fn merge(layers: Vec<LayerResult>, size: u64) -> Option<Inventory> {
    let mut os = Os::default();
    let mut infos: BTreeMap<String, Vec<Package>> = BTreeMap::new();
    let mut licenses: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
    let mut libraries: BTreeMap<String, Vec<Package>> = BTreeMap::new();
    let mut origins = HashMap::new();
    let mut package_origins = HashMap::new();
    for layer in &layers {
        for path in layer.opaque.iter().chain(&layer.whiteouts) {
            whiteout(&mut infos, path);
            whiteout(&mut licenses, path);
            whiteout(&mut libraries, path);
        }
        for (path, packages) in &layer.libraries {
            if packages.is_empty() {
                continue;
            }
            let mut installed = packages.clone();
            for (pkg, original) in installed.iter_mut().zip(packages) {
                // A reinstall keeps its first matching layer but takes the latest file's metadata.
                let origin = origins
                    .entry((path, &original.name, &original.version))
                    .or_insert(layer);
                pkg.layer_digest = origin.digest.clone();
                pkg.layer_diff_id = origin.diff_id.clone();
            }
            libraries.insert(path.clone(), installed);
        }
        os.merge(layer.os.clone());
        for (path, pkgs) in &layer.packages {
            for pkg in pkgs {
                package_origins
                    .entry((&pkg.name, &pkg.version, &pkg.release))
                    .or_insert(layer);
            }
            infos.insert(path.clone(), pkgs.clone());
        }
        for (path, name, found) in &layer.licenses {
            licenses.insert(path.clone(), (name.clone(), found.clone()));
        }
    }
    if os.family.is_empty()
        && os.name.is_empty()
        && infos.is_empty()
        && licenses.is_empty()
        && !libraries.is_empty()
        && libraries.keys().all(|p| library_type(p) == "gobinary")
        && layers.iter().all(|l| !l.other_files)
    {
        return Some(Inventory {
            os,
            packages: Vec::new(),
            libraries,
            size,
        });
    }
    let split = infos
        .keys()
        .any(|k| k.starts_with("var/lib/dpkg/status.d/"));
    let expected = match os.family.as_str() {
        "alpine" => "apk",
        "debian" | "ubuntu" => "dpkg",
        f if rpm::family(f) => {
            if !licenses.is_empty()
                || layers.iter().filter(|l| !l.os.family.is_empty()).count() != 1
            {
                return None;
            }
            "rpmdb.sqlite"
        }
        _ => return None,
    };
    if split {
        if expected != "dpkg"
            || infos
                .keys()
                .any(|k| !k.starts_with("var/lib/dpkg/status.d/"))
        {
            return None;
        }
    } else if infos.len() != 1 || infos.keys().any(|k| !k.contains(expected)) {
        return None;
    }
    let by_name: HashMap<&String, &Vec<String>> = licenses.values().map(|(n, l)| (n, l)).collect();
    let mut packages: Vec<Package> = infos.into_values().flatten().collect();
    if split {
        let mut names = HashSet::new();
        if !packages.iter().all(|p| names.insert(&p.name)) {
            return None;
        }
    } else {
        let mut seen = HashSet::new();
        packages.retain(|p| seen.insert(p.id.clone()));
    }
    for pkg in &mut packages {
        let origin = package_origins.get(&(&pkg.name, &pkg.version, &pkg.release))?;
        pkg.layer_digest = origin.digest.clone();
        pkg.layer_diff_id = origin.diff_id.clone();
        if let Some(found) = by_name.get(&pkg.name) {
            pkg.licenses = (*found).clone();
        }
    }
    // The order `trivy sbom` gives packages it decodes: name, then the purl version.
    packages.sort_by_cached_key(|p| {
        (
            p.name.clone(),
            format_version(0, &p.version, &p.release),
            p.id.clone(),
        )
    });
    Some(Inventory {
        os,
        packages,
        libraries,
        size,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tar(files: &[(&str, &[u8], u64)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, data, mode) in files {
            let mut h = [0u8; 512];
            h[..name.len()].copy_from_slice(name.as_bytes());
            h[100..107].copy_from_slice(format!("{mode:07o}").as_bytes());
            h[124..135].copy_from_slice(format!("{:011o}", data.len()).as_bytes());
            h[156] = b'0';
            h[257..263].copy_from_slice(b"ustar\0");
            h[148..156].copy_from_slice(b"        ");
            let sum: u32 = h.iter().map(|&b| b as u32).sum();
            h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
            out.extend_from_slice(&h);
            out.extend_from_slice(data);
            out.resize(out.len().div_ceil(512) * 512, 0);
        }
        out.resize(out.len() + 1024, 0);
        out
    }

    fn layer(files: &[(&str, &[u8], u64)]) -> Option<LayerResult> {
        let deadline = Instant::now() + std::time::Duration::from_secs(60);
        analyze(
            &mut std::io::Cursor::new(tar(files)),
            deadline,
            &mut (16 << 20),
        )
    }

    #[test]
    fn installed_node_manifests_require_unambiguous_metadata_and_a_shared_budget() {
        let path = "app/node_modules/x/package.json";
        let manifest = br#"{"name":"x","version":"1.0.0","dependencies":{"not-installed":"^2"}}"#;
        let file = (path, &manifest[..], 0o644);
        let parsed = layer(&[file]).unwrap();
        let pkg = &parsed.libraries[path][0];
        assert_eq!(pkg.id, "x@1.0.0");
        assert!(pkg.depends_on.is_empty());
        assert!(layer(&[file, file]).is_none());
        assert!(layer(&[file, ("app/.wh..", b"", 0o644)]).is_none());
        for data in [
            r#"{"name":"x","name":"y","version":"1.0.0"}"#,
            r#"{"name":"x","VERSION":"2.0.0","version":"1.0.0"}"#,
            r#"{"name":"x","version":"1.0.0"}{}"#,
        ] {
            assert!(layer(&[(path, data.as_bytes(), 0o644)]).is_none());
        }
        let mut budget = 1024 + path.len() + manifest.len();
        let deadline = Instant::now() + std::time::Duration::from_secs(60);
        let bytes = tar(&[file]);
        assert!(analyze(&mut bytes.as_slice(), deadline, &mut budget).is_some());
        assert!(analyze(&mut bytes.as_slice(), deadline, &mut budget).is_none());
    }

    #[test]
    fn outer_archive_requires_unique_complete_entries() {
        let manifest = br#"[{"Config":"config","Layers":["layer"]}]"#;
        let config = br#"{"rootfs":{"diff_ids":["sha256:0"]}}"#;
        let mut files = vec![
            ("manifest.json", &manifest[..], 0o644),
            ("config", &config[..], 0o644),
            ("layer", &[0u8; 1024][..], 0o644),
        ];
        let file = tempfile::NamedTempFile::new().unwrap();
        let valid = tar(&files);
        std::fs::write(file.path(), &valid).unwrap();
        assert!(archive::open(file.path()).is_some());
        std::fs::write(file.path(), &valid[..valid.len() - 1536]).unwrap();
        assert!(archive::open(file.path()).is_none());
        files.push(("./layer", b"extra", 0o644));
        std::fs::write(file.path(), tar(&files)).unwrap();
        assert!(archive::open(file.path()).is_none());
    }

    #[test]
    fn reading_small_upper_layers_first_preserves_manifest_order() {
        let manifest = br#"[{"Config":"config","Layers":["base","small","large"]}]"#;
        let config = br#"{"rootfs":{"diff_ids":["base","small","large"]}}"#;
        let base = tar(&[("etc/debian_version", b"12.4\n", 0o644)]);
        let status = "var/lib/dpkg/status";
        let small = tar(&[(
            status,
            b"Package: apt\nStatus: install ok installed\nVersion: 1\n\n",
            0o644,
        )]);
        let large = tar(&[
            (
                status,
                b"Package: apt\nStatus: install ok installed\nVersion: 2\n\n",
                0o644,
            ),
            ("padding", &[0; 4096], 0o644),
        ]);
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            file.path(),
            tar(&[
                ("manifest.json", manifest, 0o644),
                ("config", config, 0o644),
                ("base", &base, 0o644),
                ("small", &small, 0o644),
                ("large", &large, 0o644),
            ]),
        )
        .unwrap();
        let mut image = archive::open(file.path()).unwrap();
        assert_eq!(image.read_order(), [1, 2, 0]);
        let result = inventory(
            &mut image,
            Instant::now() + std::time::Duration::from_secs(30),
        )
        .unwrap();
        assert_eq!(result.packages[0].version, "2");
        assert_eq!(result.packages[0].layer_diff_id, "large");
    }

    #[test]
    fn dpkg_fragments_merge_by_path_without_sharing_package_names() {
        let entry = b"Package: demo\nVersion: 1.0\nArchitecture: arm64\n\n";
        let first = ("var/lib/dpkg/status.d/a", &entry[..], 0o644);
        let second = ("var/lib/dpkg/status.d/ab", &entry[..], 0o644);
        let base = || {
            let mut l = layer(&[("etc/debian_version", b"12.4\n", 0o644), first]).unwrap();
            l.digest = "original".into();
            l
        };
        assert!(layer(&[first, first]).is_none());
        assert!(merge(vec![base(), layer(&[second]).unwrap()], 0).is_none());
        let upper = layer(&[("var/lib/dpkg/status.d/.wh.a", b"", 0o644), second]).unwrap();
        let result = merge(vec![base(), upper], 0).unwrap();
        assert_eq!(result.packages.len(), 1);
        assert_eq!(result.packages[0].layer_digest, "original");
    }

    #[test]
    fn dpkg_ownership_uses_the_installed_package_and_prefers_its_unqualified_list() {
        let egg = ("lib/x.egg-info", &b"Name: x\nVersion: 1\n"[..], 0o644);
        let status = (
            "var/lib/dpkg/status",
            &b"Package: x\nVersion: 1\nArchitecture: arm64\n"[..],
            0o644,
        );
        let sums = (
            "var/lib/dpkg/info/x:arm64.md5sums",
            &b"abc  lib/x.egg-info\r\n"[..],
            0o644,
        );
        let plain = ("var/lib/dpkg/info/x.md5sums", &b"abc  lib/x\n"[..], 0o644);
        assert!(layer(&[sums, status, egg]).is_some());
        assert!(layer(&[egg, sums]).is_none());
        assert!(layer(&[egg, status, sums, plain]).is_none());
        assert!(layer(&[status, sums, egg, sums]).is_none());
        assert!(layer(&[status, egg, (sums.0, b"abc  /lib/x.egg-info\n", 0o644)]).is_none());
        assert!(dpkg_python_files(sums.1, &mut 1).is_none());
    }

    #[test]
    fn layers_follow_trivy_analyzers_and_decline_other_readers() {
        assert!(!foreign("pre_commit/resources/template.gemspec"));
        assert!(foreign("gems/specifications/default/lib.gemspec"));
        assert!(foreign("gems/specifications/lib.gemspec.bak"));
        let status = b"Package: apt\nStatus: install ok installed\nVersion: 1:2.6.1-1\nSource: apt (2.6.0)\nDepends: libc6 (>= 2), gpgv | x\nMaintainer: A <a@example.invalid>\n\nPackage: libc6\nStatus: deinstall ok config-files\nVersion: 2.36\n\nPackage: gpgv\nStatus: install ok installed\nVersion: 2.2\nMaintainer: support@docker.com\n";
        let copyright = b"License: GPL-2+\n\nLicense: BSD-3-clause or MIT\n";
        let result = layer(&[
            ("./etc/debian_version", b"12.4\n", 0o644),
            ("var/lib/dpkg/status", status, 0o644),
            ("usr/share/doc/apt/copyright", copyright, 0o644),
            ("usr/share/doc/copyright", copyright, 0o644),
            ("usr/share/doc/libc6/.wh.copyright", b"", 0o644),
            ("usr/bin/tool", b"\x7fELF", 0o755),
        ])
        .unwrap();
        assert!(
            result.os
                == Os {
                    family: "debian".into(),
                    name: "12.4".into()
                }
        );
        assert_eq!(result.whiteouts, ["usr/share/doc/libc6/copyright"]);
        let pkgs = &result.packages[0].1;
        let apt = pkgs.iter().find(|p| p.name == "apt").unwrap();
        assert_eq!(
            (
                apt.id.as_str(),
                apt.epoch,
                apt.version.as_str(),
                apt.release.as_str()
            ),
            ("apt@1:2.6.1-1", 1, "2.6.1", "1")
        );
        assert_eq!(
            (apt.src_version.as_str(), apt.depends_on.as_slice()),
            ("2.6.0", ["gpgv@2.2".to_string()].as_slice())
        );
        assert_eq!(pkgs.len(), 2);
        assert_eq!(
            pkgs.iter().find(|p| p.name == "gpgv").unwrap().third_party,
            Some(true)
        );
        assert_eq!(
            result.licenses[0].2,
            ["GPL-2.0-or-later", "BSD-3-Clause", "MIT"]
        );
        for foreign in [
            ("usr/bin/app", &b"\xff Go buildinf:"[..], 0o755),
            ("app.exe", b"\xff Go buildinf:", 0o644),
            ("app.exe", b".dep-v0", 0o644),
            ("app.exe", b"rdep-v0", 0o644),
            ("app.exe", b".rust-deps-v0", 0o644),
            (
                "usr/lib/python3/dist-packages/x.dist-info/METADATA",
                b"",
                0o644,
            ),
            ("var/lib/dpkg/info/apt.md5sums", b"no separator\n", 0o644),
            ("etc/os-release", b"ID=wolfi\nVERSION_ID=1\n", 0o644),
        ] {
            assert!(layer(&[foreign]).is_none(), "{}", foreign.0);
        }
        assert!(layer(&[("usr/bin/app", go::MAGIC, 0o644)]).is_some());
        for split in 1..go::MAGIC.len() {
            let (start, end) = go::MAGIC.split_at(split);
            let mut input = start.chain(end);
            let mut budget = usize::MAX;
            let size = go::MAGIC.len() as u64;
            assert!(binary_stream(&mut input, size, &mut [0; 32], &mut budget).is_none());
        }
    }
}
