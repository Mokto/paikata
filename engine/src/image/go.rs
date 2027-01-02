use super::os::Package;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use regex::Regex;
use std::{
    collections::{BTreeMap, HashSet},
    io::Read,
    ops::Range,
    sync::LazyLock,
};

pub(super) const MAGIC: &[u8] = b"\xff Go buildinf:";
const RECORD: u64 = 1 << 20;
const NAMES: u64 = 64 << 10;

fn u16_at(data: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?) as usize)
}

fn u64_at(data: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(data.get(at..at + 8)?.try_into().ok()?))
}

/// Pieces of an executable read in one forward pass, by file offset.
struct Pieces(Vec<(u64, Vec<u8>)>);

impl Pieces {
    fn get(&self, start: u64, len: u64) -> Option<&[u8]> {
        self.0.iter().find_map(|(at, data)| {
            let start = usize::try_from(start.checked_sub(*at)?).ok()?;
            data.get(start..start.checked_add(usize::try_from(len).ok()?)?)
        })
    }
}

/// The rest of an executable, from the build record on.
struct Tail<R> {
    input: R,
    at: u64,
}

impl<R: Read> Tail<R> {
    fn skip(&mut self, to: u64) -> Option<()> {
        let gap = to.checked_sub(self.at)?;
        let skipped =
            std::io::copy(&mut self.input.by_ref().take(gap), &mut std::io::sink()).ok()?;
        self.at = to;
        (skipped == gap).then_some(())
    }

    fn piece(&mut self, range: Range<u64>) -> Option<(u64, Vec<u8>)> {
        self.skip(range.start)?;
        let len = usize::try_from(range.end.checked_sub(range.start)?).ok()?;
        let mut data = vec![0; len];
        self.input.read_exact(&mut data).ok()?;
        self.at = range.end;
        Some((range.start, data))
    }

    /// Whether a string table can name a version variable that Trivy would read.
    fn names_version(&mut self, range: Range<u64>) -> Option<bool> {
        self.skip(range.start)?;
        let mut left = range.end.checked_sub(range.start)?;
        let mut window = Vec::new();
        while left > 0 {
            let size = left.min(1 << 16);
            let (_, chunk) = self.piece(self.at..self.at + size)?;
            window.extend(chunk.iter().map(u8::to_ascii_lowercase));
            if [&b".version.str\0"[..], b".ver.str\0"]
                .iter()
                .any(|n| memchr::memmem::find(&window, n).is_some())
            {
                return Some(true);
            }
            window.drain(..window.len().saturating_sub(16));
            left -= size;
        }
        Some(false)
    }
}

type Section = [u8; 64];

fn kind(s: &Section) -> u32 {
    u32::from_le_bytes([s[4], s[5], s[6], s[7]])
}

fn compressed(s: &Section) -> Option<bool> {
    Some(u64_at(s, 8)? & 0x800 != 0)
}

fn span(s: &Section) -> Option<Range<u64>> {
    let start = u64_at(s, 24)?;
    Some(start..start.checked_add(u64_at(s, 32)?)?)
}

fn table(head: &[u8]) -> Option<Range<u64>> {
    let start = u64_at(head, 40)?;
    Some(start..start.checked_add(u16_at(head, 60)? as u64 * 64)?)
}

fn sections(data: &[u8]) -> Vec<Section> {
    data.as_chunks::<64>().0.to_vec()
}

// The linker embeds the magic string itself. Only an inline record is a
// candidate, and record() still has to verify its section and mapped address.
pub(super) fn inline(data: &[u8], saw_magic: &mut bool) -> Option<usize> {
    memchr::memmem::find_iter(data, MAGIC).find(|&at| {
        *saw_magic = true;
        data[at + MAGIC.len()..].starts_with(&[8, 2])
    })
}

pub(super) fn retain(head: &[u8], size: u64) -> Option<Range<u64>> {
    if !head.starts_with(b"\x7fELF\x02\x01\x01") {
        return None;
    }
    let table = table(head)?;
    // External linkers can put version strings before the code, their symbols
    // and section names at the end. A Go note is a buffering hint, not evidence.
    if table.end == size
        && table.start >= 4096
        && memchr::memmem::find(head, b"\x04\0\0\0Go\0\0").is_some()
    {
        return Some(0..table.start.min(64 << 20));
    }
    let data = head.get(usize::try_from(table.start).ok()?..usize::try_from(table.end).ok()?)?;
    let names = span(sections(data).get(u16_at(head, 62)?)?)?;
    (names.end - names.start <= NAMES).then_some(names)
}

/// Checks that Go would find its build record at this offset, and returns it.
// Go reads the named section through its virtual address, not the section's file offset.
fn record<'a>(
    head: &[u8],
    sections: &[Section],
    offset: u64,
    size: u64,
    get: impl Fn(u64, u64) -> Option<&'a [u8]>,
) -> Option<&'a [u8]> {
    if !head.starts_with(b"\x7fELF\x02\x01\x01")
        || !matches!(u16_at(head, 16)?, 2 | 3)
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
    let strings = sections.get(u16_at(head, 62)?)?;
    let range = span(strings)?;
    if kind(strings) != 3 || compressed(strings)? || range.end - range.start > NAMES {
        return None;
    }
    let names = get(range.start, range.end - range.start)?;
    if names.first()? != &0 || names.last()? != &0 {
        return None;
    }
    let mut found = None;
    for s in sections {
        let index = u32::from_le_bytes(s[..4].try_into().ok()?) as usize;
        let name = names.get(index..)?;
        let end = span(s)?.end;
        // Go only reads the header of a compressed section here.
        if name.is_empty()
            || (compressed(s)? && (kind(s) == 8 || u64_at(s, 32)? < 24))
            || end > i64::MAX as u64
            || (kind(s) != 8 && end > size)
            || name.starts_with(b".dep-v0\0")
            || name.starts_with(b".rust-deps-v0\0")
        {
            return None;
        }
        if name.starts_with(b".go.buildinfo\0") && found.replace(s).is_some() {
            return None;
        }
    }
    let s = found?;
    let addr = u64_at(s, 16)?;
    let len = u64_at(s, 32)?;
    if kind(s) != 1
        || compressed(s)?
        || u64_at(s, 24)? != offset
        || addr == 0
        || addr % 16 != 0
        || !(32..=RECORD).contains(&len)
    {
        return None;
    }
    let mut mapped = false;
    for p in programs {
        let start = u64_at(p, 8)?;
        if start.checked_add(u64_at(p, 32)?)? > size {
            return None;
        }
        let base = u64_at(p, 16)?;
        let end = base.checked_add(u64_at(p, 32)?)?;
        // Go uses the first segment that holds the address.
        if !mapped && (base..end).contains(&addr) {
            if start.checked_add(addr - base)? != offset || end - addr < len {
                return None;
            }
            mapped = true;
        }
    }
    mapped.then_some(())?;
    get(offset, len)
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

fn semver(version: &str) -> bool {
    static VALID: LazyLock<Regex> = LazyLock::new(|| {
        let id = r"(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)";
        let n = r"(?:0|[1-9][0-9]*)";
        Regex::new(&format!(
            r"\Av{n}(?:\.{n}(?:\.{n}(?:-{id}(?:\.{id})*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?)?)?\z"
        ))
        .unwrap()
    });
    VALID.is_match(version)
}

fn pseudo(version: &str) -> bool {
    static PSEUDO: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\Av[0-9]+\.(0\.0-|[0-9]+\.[0-9]+-([^+]*\.)?0\.)[0-9]{14}-[A-Za-z0-9]+(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?\z").unwrap()
    });
    version.matches('-').count() >= 2 && semver(version) && PSEUDO.is_match(version)
}

pub(super) fn local(name: &str) -> Option<&str> {
    name.strip_prefix("./").or_else(|| name.strip_prefix("../"))
}

/// A main module's version can be empty or miss its `v` when it comes from linker flags.
pub(super) fn valid(name: &str, version: &str) -> bool {
    let path = local(name);
    (path.is_none() || version.is_empty())
        && super::relative(path.unwrap_or(name))
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-/~".contains(&b))
        && (version.is_empty() || semver(version) || semver(&format!("v{version}")))
}

pub(super) fn id(name: &str, version: &str) -> String {
    match version {
        "" => name.into(),
        v if v.starts_with('v') => format!("{name}@{v}"),
        v => format!("{name}@v{v}"),
    }
}

fn module(name: &str, version: &str, sum: &str) -> Option<Package> {
    if name.len() > 512 || version.len() > 128 || !valid(name, version) {
        return None;
    }
    let mut pkg = Package {
        id: id(name, version),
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

/// `strconv.Unquote` for the escapes Go writes in build settings.
fn unquote(raw: &str) -> Option<String> {
    let quote = match raw.as_bytes().first() {
        Some(b'"') => '"',
        Some(b'`') => '`',
        _ => return (!raw.contains([' ', '\t', '"', '`'])).then(|| raw.into()),
    };
    let inner = raw.strip_prefix(quote)?.strip_suffix(quote)?;
    if quote == '`' {
        return (!inner.contains('`')).then(|| inner.into());
    }
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        out.push(match c {
            '"' => return None,
            '\\' => match chars.next()? {
                c @ ('"' | '\\') => c,
                't' => '\t',
                'n' => '\n',
                _ => return None,
            },
            c => c,
        });
    }
    Some(out)
}

/// `shellwords.Parse` for flags without escapes, expansions or separators.
fn words(line: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let (mut word, mut quoted, mut open) = (String::new(), false, None);
    for c in line.chars() {
        match (c, open) {
            ('\\' | '`' | '$' | '(' | ')', _) => return None,
            (c, Some(q)) if c == q => open = None,
            (c, Some(_)) => word.push(c),
            ('"' | '\'', None) => {
                open = Some(c);
                quoted = true;
            }
            (' ' | '\t' | '\r' | '\n', None) => {
                if quoted || !word.is_empty() {
                    out.push(std::mem::take(&mut word));
                }
                quoted = false;
            }
            (';' | '&' | '|' | '<' | '>', None) => return None,
            (c, None) => word.push(c),
        }
    }
    if open.is_some() {
        return None;
    }
    if quoted || !word.is_empty() {
        out.push(word);
    }
    Some(out)
}

/// The `-X` assignments pflag finds, which reads `-extldflags` as a run of one-letter flags.
fn assignments(words: Vec<String>) -> Option<Vec<String>> {
    let mut found = Vec::new();
    let mut words = words.into_iter().peekable();
    while let Some(word) = words.next() {
        if !word.is_ascii() || word.starts_with("--") {
            return None;
        }
        let Some(mut flags) = word.strip_prefix('-').filter(|f| !f.is_empty()) else {
            continue;
        };
        while !flags.is_empty() {
            if flags.starts_with("test.") {
                break;
            }
            let value = flags.get(1..)?.strip_prefix('=').filter(|v| !v.is_empty());
            let last = flags.len() == 1;
            match (flags.as_bytes()[0], value) {
                (b'X', Some(value)) => {
                    found.push(value.into());
                    break;
                }
                (b'X', None) if !last => {
                    found.push(flags[1..].into());
                    break;
                }
                (b'X', None) => found.push(words.next()?),
                (b'h', Some(_)) => return None,
                (b'h', None) => (),
                (_, Some(_)) => break,
                // An unknown flag takes the next word as its value unless that is a flag too.
                (_, None) if last => {
                    words.next_if(|w| !w.starts_with('-'));
                }
                _ => (),
            }
            flags = &flags[1..];
        }
    }
    Some(found)
}

/// `Parser.ParseLDFlags`: the version variable of the first matching kind, if it is the only one.
fn linked_version(module: &str, ldflags: &str) -> Option<String> {
    let mut values = BTreeMap::new();
    for assignment in assignments(words(ldflags)?)? {
        if let Some((key, value)) = assignment.split_once('=') {
            let quotes = ['\'', '"'];
            values.insert(
                key.trim_start_matches(quotes).to_owned(),
                value.trim_end_matches(quotes).to_owned(),
            );
        }
    }
    let commands = format!("{module}/cmd/");
    let mut kinds: [Vec<String>; 3] = Default::default();
    for (key, value) in values {
        let lower = key.to_ascii_lowercase();
        if !(lower.ends_with(".version") || lower.ends_with(".ver"))
            || !(semver(&value) || semver(&format!("v{value}")))
        {
            continue;
        }
        let base = lower.rsplit('/').next()?.split('.').next()?;
        let kind = if key.starts_with(&commands) {
            0
        } else if matches!(base, "main" | "common" | "version" | "cmd") {
            1
        } else {
            2
        };
        kinds[kind].push(value);
    }
    let first = kinds.into_iter().find(|k| !k.is_empty());
    Some(match first.as_deref() {
        Some([version]) => version.clone(),
        _ => String::new(),
    })
}

struct Modules {
    /// The main module first if the record names one, then `stdlib`.
    packages: Vec<Package>,
    /// Trivy would look for the main version in the symbol table.
    symbols: bool,
}

/// `debug.ParseBuildInfo` and `Parser.Parse`. `None` declines.
fn modules(record: &[u8], budget: &mut usize) -> Option<Modules> {
    if record.get(14..16)? != [8, 2] {
        return None;
    }
    let mut data = record.get(32..)?;
    let go = std::str::from_utf8(string(&mut data)?)
        .ok()?
        .strip_prefix("go")?;
    let go = go.split(' ').next()?.split("-X:").next()?;
    let blob = string(&mut data)?;
    *budget = budget.checked_sub(record.len() + 2048)?;
    let text = if blob.len() >= 33 && blob[blob.len() - 17] == b'\n' {
        std::str::from_utf8(&blob[16..blob.len() - 16]).ok()?
    } else {
        ""
    };
    if !text.is_ascii() || text.contains('\r') || go.is_empty() {
        return None;
    }
    let mut main = None;
    let mut deps: Vec<[&str; 3]> = Vec::new();
    let mut ldflags = None;
    let mut replaceable = false;
    for line in text.lines() {
        let Some((key, value)) = line.split_once('\t') else {
            continue;
        };
        let fields: Vec<_> = value.split('\t').collect();
        let entry = match *fields.as_slice() {
            [name, version] => Some([name, version, ""]),
            [name, version, sum] => Some([name, version, sum]),
            _ => None,
        };
        match key {
            "path" => (),
            "mod" => main.replace(entry?).is_none().then_some(())?,
            "dep" => {
                *budget = budget.checked_sub(1024)?;
                let dep = entry?;
                if dep[0].is_empty() {
                    return None;
                }
                deps.push(dep);
            }
            "=>" if replaceable && fields.len() == 3 => *deps.last_mut()? = entry?,
            "build" => {
                let (key, value) = value.split_once('=')?;
                if key.is_empty() || key.contains([' ', '\t', '"', '`']) {
                    return None;
                }
                let value = unquote(value)?;
                if key == "-ldflags" {
                    ldflags.get_or_insert(value);
                }
            }
            "=>" => return None,
            // Go ignores other lines, and real records contain empty ones.
            _ => continue,
        }
        replaceable = key == "dep";
    }
    let mut packages = Vec::new();
    let mut symbols = false;
    let known = |version| if version == "(devel)" { "" } else { version };
    if let Some([name, version, sum]) = main {
        let mut version = known(version).to_owned();
        if version.is_empty() || pseudo(&version) {
            let linked = linked_version(name, ldflags.as_deref().unwrap_or_default())?;
            if linked.is_empty() {
                symbols = true;
            } else {
                version = linked;
            }
        }
        if local(name).is_some() {
            return None;
        }
        packages.push(module(name, &version, sum)?);
    }
    packages.push(module("stdlib", &format!("v{go}"), "").filter(|p| semver(&p.version))?);
    for [name, version, sum] in deps {
        if local(name).is_some() && !sum.is_empty() {
            return None;
        }
        let version = known(version);
        let pkg = module(name, version, sum)?;
        if !version.is_empty() && !semver(version) {
            return None;
        }
        packages.push(pkg);
    }
    let mut seen = HashSet::new();
    packages
        .iter()
        .all(|p| seen.insert(p.name.to_ascii_lowercase()))
        .then_some(Modules { packages, symbols })
}

fn symbols(sections: &[Section]) -> Option<Option<Range<u64>>> {
    let Some(s) = sections.iter().find(|s| kind(s) == 2) else {
        return Some(None);
    };
    let link = u32::from_le_bytes(s[40..44].try_into().ok()?) as usize;
    let strings = sections.get(link)?;
    if link == 0 || kind(strings) != 3 || compressed(s)? || compressed(strings)? {
        return None;
    }
    Some(Some(span(strings)?))
}

pub(super) fn buffered(data: &[u8], offset: u64, budget: &mut usize) -> Option<Vec<Package>> {
    inspect(data, offset, data.len() as u64, budget, |at, len| {
        data.get(usize::try_from(at).ok()?..)?
            .get(..usize::try_from(len).ok()?)
    })
}

fn inspect<'a>(
    head: &[u8],
    offset: u64,
    size: u64,
    budget: &mut usize,
    get: impl Fn(u64, u64) -> Option<&'a [u8]>,
) -> Option<Vec<Package>> {
    let slice = |r: Range<u64>| get(r.start, r.end - r.start);
    let sections = sections(slice(table(head)?)?);
    let mut found = modules(record(head, &sections, offset, size, &get)?, budget)?;
    if found.symbols
        && let Some(strings) = symbols(&sections)?
    {
        let strings = slice(strings)?;
        let symtab = sections.iter().find(|s| kind(s) == 2)?;
        let table = slice(span(symtab)?)?;
        let (entries, rest) = table.as_chunks::<24>();
        if !rest.is_empty() || entries.len() > 1 << 20 {
            return None;
        }
        // Names can overlap or repeat. Bound the total bytes searched, not just the table size.
        let mut remaining = strings.len().saturating_mul(4).min(64 << 20);
        let mut version = None;
        for entry in entries.get(1..)? {
            let size = u64_at(entry, 16)?;
            if size == 0 {
                continue;
            }
            let at = u32::from_le_bytes(entry[..4].try_into().ok()?) as usize;
            let name = strings.get(at..)?;
            let len = memchr::memchr(0, &name[..name.len().min(remaining)])?;
            remaining -= len + 1;
            let Some(key) = name[..len].strip_suffix(b".str") else {
                continue;
            };
            if !key.is_ascii() {
                return None;
            }
            let Some((_, suffix)) = std::str::from_utf8(key).ok()?.rsplit_once('.') else {
                continue;
            };
            if !suffix.eq_ignore_ascii_case("version") && !suffix.eq_ignore_ascii_case("ver") {
                continue;
            }
            let section = sections.get(u16_at(entry, 6)?)?;
            if kind(section) != 1 || compressed(section)? || size > 128 {
                return None;
            }
            let pos = u64_at(entry, 8)?.checked_sub(u64_at(section, 16)?)?;
            let bytes = slice(span(section)?)?
                .get(usize::try_from(pos).ok()?..)?
                .get(..size as usize)?;
            let value = std::str::from_utf8(bytes).ok()?.trim_end_matches('\0');
            if (semver(value) || semver(&format!("v{value}"))) && version.replace(value).is_some() {
                return None;
            }
        }
        if let Some(value) = version {
            let main = found.packages.first_mut()?;
            main.version = value.to_owned();
            main.id = id(&main.name, value);
        }
    }
    Some(found.packages)
}

/// Reads from the inline record on. `before` holds an earlier range selected by `retain`.
pub(super) fn read(
    head: &[u8],
    offset: u64,
    before: (u64, Vec<u8>),
    input: impl Read,
    size: u64,
    budget: &mut usize,
) -> Option<Vec<Package>> {
    let mut tail = Tail { input, at: offset };
    let prefix = before.0 == 0 && !before.1.is_empty();
    let mut pieces = Pieces(vec![(0, head.to_vec()), before]);
    let table = table(head)?;
    let len = table.end - table.start;
    if table.end > size || len == 0 {
        return None;
    }
    if let Some(data) = pieces.get(table.start, len) {
        let sections = sections(data);
        let info = sections
            .iter()
            .find(|s| kind(s) == 1 && u64_at(*s, 24) == Some(offset))?;
        let info = span(info)?;
        if info.end - info.start > RECORD {
            return None;
        }
        pieces.0.push(tail.piece(info.clone())?);
        let found = modules(pieces.get(offset, info.end - offset)?, budget)?;
        let names = span(sections.get(u16_at(head, 62)?)?)?;
        let missing = pieces.get(names.start, names.end - names.start).is_none();
        if missing && names.end - names.start > NAMES {
            return None;
        }
        let table = if found.symbols {
            symbols(&sections)?
        } else {
            None
        };
        let first = missing && table.as_ref().is_none_or(|t| names.start < t.start);
        if first {
            pieces.0.push(tail.piece(names.clone())?);
        }
        if let Some(table) = table
            && tail.names_version(table)?
        {
            return None;
        }
        if missing && !first {
            pieces.0.push(tail.piece(names)?);
        }
        record(head, &sections, offset, size, |at, len| pieces.get(at, len))?;
        return Some(found.packages);
    }
    if prefix && table.start >= offset && table.end - offset <= 32 << 20 {
        pieces.0.push(tail.piece(offset..table.end)?);
        return inspect(head, offset, size, budget, |at, len| pieces.get(at, len));
    }
    // External linkers put the section table last, with its names just before it.
    let end = offset.checked_add(RECORD)?.min(table.end);
    let last = table.start.saturating_sub(NAMES);
    if last <= end {
        pieces.0.push(tail.piece(offset..table.end)?);
    } else {
        pieces.0.push(tail.piece(offset..end)?);
        pieces.0.push(tail.piece(last..table.end)?);
    }
    let sections = sections(pieces.get(table.start, len)?);
    let found = modules(
        record(head, &sections, offset, size, |at, len| pieces.get(at, len))?,
        budget,
    )?;
    if found.symbols && symbols(&sections)?.is_some() {
        return None;
    }
    Some(found.packages)
}

#[cfg(test)]
fn encoded(go: &str, text: &str) -> Vec<u8> {
    let mut record = MAGIC.to_vec();
    record.extend([8, 2]);
    record.extend([0; 16]);
    record.push(go.len() as u8);
    record.extend(go.as_bytes());
    let len = if text.is_empty() { 0 } else { text.len() + 32 };
    record.extend([(len & 127) as u8 | 128, (len >> 7) as u8]);
    if len > 0 {
        record.extend([0; 16]);
        record.extend(text.as_bytes());
        record.extend([0; 16]);
    }
    record
}

#[test]
fn inline_records_charge_every_module_and_reject_truncation() {
    let text =
        "path\texample.org/cmd\nmod\texample.org/app\tv1.2.3\t\ndep\texample.org/lib\tv1.0.0\n";
    let record = encoded("go1.24.6", text);
    let mut budget = record.len() + 3 * 1024;
    for end in 0..record.len() {
        assert!(modules(&record[..end], &mut budget.clone()).is_none());
    }
    assert!(modules(&record, &mut (budget - 1)).is_none());
    let found = modules(&record, &mut budget).unwrap();
    assert_eq!(budget, 0);
    assert!(!found.symbols);
    assert_eq!(
        found
            .packages
            .iter()
            .map(|p| p.id.as_str())
            .collect::<Vec<_>>(),
        [
            "example.org/app@v1.2.3",
            "stdlib@v1.24.6",
            "example.org/lib@v1.0.0"
        ]
    );
}

#[test]
fn records_follow_trivys_module_versions() {
    let parse = |go: &str, text: &str| modules(&encoded(go, text), &mut (1 << 20));
    let ids = |go: &str, text: &str| -> (Vec<String>, bool) {
        let found = parse(go, text).unwrap();
        (
            found.packages.into_iter().map(|p| p.id).collect(),
            found.symbols,
        )
    };
    assert_eq!(
        ids("go1.20.1 X:foo", ""),
        (vec!["stdlib@v1.20.1".into()], false)
    );
    assert_eq!(
        ids("go1.26.0-X:foo", "path\tcommand-line-arguments\n").0,
        ["stdlib@v1.26.0"]
    );
    let replaced = "path\tx\n\nother\ty\ndep\ta.org/a\tv1.0.0\n=>\tb.org/~b\tv2.0.0+incompatible\t\ndep\tc.org/c\t(devel)\t\n";
    assert_eq!(
        ids("go1.20", replaced).0,
        ["stdlib@v1.20", "b.org/~b@v2.0.0+incompatible", "c.org/c"]
    );
    let devel = |settings: &str| {
        let (ids, symbols) = ids(
            "go1.20.1",
            &format!("path\tx\nmod\ta.org/a\t(devel)\t\n{settings}"),
        );
        (ids[0].clone(), symbols)
    };
    assert_eq!(devel(""), ("a.org/a".into(), true));
    assert_eq!(
        devel("build\t-ldflags=\"-s -w -X \\\"main.Version=1.2.3\\\"\"\n"),
        ("a.org/a@v1.2.3".into(), false)
    );
    for path in ["./a", "../pkg/a"] {
        let record = format!("dep\ta.org/a\tv1.0.0\n=>\t{path}\t(devel)\t\n");
        assert_eq!(ids("go1.20", &record).0, ["stdlib@v1.20", path]);
    }
    for bad in [
        "dep\t\tDevel\n=>\t./a\t(devel)\t\n",
        "dep\ta.org/a\tv1.0.0\n=>\t./a\tv1.0.0\t\n",
        "dep\ta.org/a\tv1.0.0\n=>\t./a/../b\t(devel)\t\n",
        "mod\t./a\t(devel)\t\n",
        "dep\ta.org/a\tv1.0.0\ndep\ta.org/A\tv1.0.1\n",
        "=>\tb.org/b\tv1.0.0\t\n",
        "mod\ta.org/a\tv1.0.0\t\n=>\tb.org/b\tv1.0.0\t\n",
        "build\t-ldflags=a b\n",
    ] {
        assert!(parse("go1.20.1", bad).is_none(), "{bad}");
    }
    assert!(parse("devel go1.20", "").is_none());
}

#[test]
fn linker_flags_follow_trivys_priority() {
    let module = "a.org/a";
    for (flags, version) in [
        ("-X main.version=v1.0.0", "v1.0.0"),
        ("-X=main.Ver=1.0", "1.0"),
        ("-Xmain.version=v1.0.0", "v1.0.0"),
        (
            "-X a.org/a/cmd/x.version=v2.0.0 -X main.version=v1.0.0",
            "v2.0.0",
        ),
        (
            "-X a.org/a/internal.Version=v3.0.0 -X main.version=v1.0.0",
            "v1.0.0",
        ),
        ("-X a.org/a/internal.Version=v3.0.0", "v3.0.0"),
        ("-X main.version=v1.0.0 -X main.version=v1.1.0", "v1.1.0"),
        ("-X main.version=v1.0.0 -X cmd.version=v1.1.0", ""),
        ("-X main.version=latest", ""),
        ("-X main.date=x", ""),
        (
            "-s -w -linkmode=external -extldflags '-static -Wl,-z' -X main.version=v1.0.0",
            "v1.0.0",
        ),
        ("-extldflags -static -X 'main.version=v1.0.0'", "v1.0.0"),
        ("-buildid= -X main.version=v1.0.0", "v1.0.0"),
        ("", ""),
    ] {
        assert_eq!(linked_version(module, flags).unwrap(), version, "{flags}");
    }
    for declined in [
        "-X 'main.version=v1",
        "-X",
        "--X main.version=v1",
        "a; b",
        "-X main.x=$(y)",
    ] {
        assert!(linked_version(module, declined).is_none(), "{declined}");
    }
    for (version, expected) in [
        ("v0.0.0-20240101000000-abcdefabcdef", true),
        ("v1.2.4-0.20240101000000-abcdefabcdef+dirty", true),
        ("v1.2.3-rc.1", false),
        ("v1.2.3", false),
    ] {
        assert_eq!(pseudo(version), expected, "{version}");
    }
}
