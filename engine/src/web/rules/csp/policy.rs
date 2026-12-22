//! The parts of htmlunit-csp 5.6.0 (`org.htmlunit.csp`, Apache-2.0, a fork of Shape Security's
//! Salvation 2) that ZAP's 10055 reaches: `Policy.parseSerializedCSP(List)` with their error
//! consumers, every directive and value parser, and the `allows*` / governing-directive queries.
//! Error messages, their order and indexes are the library's; Java exceptions thrown on the way
//! (`IllegalArgumentException`, `NumberFormatException`, `StringIndexOutOfBoundsException`) are
//! returned as [`JavaException`].

use regex::Regex;
use std::sync::LazyLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Severity {
    Info,
    Warning,
    Error,
}

impl Severity {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Severity::Info => "Info",
            Severity::Warning => "Warning",
            Severity::Error => "Error",
        }
    }
}

/// A Java exception the library throws, or input whose Java behaviour this port does not model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum JavaException {
    IllegalArgument(String),
    NumberFormat(String),
    StringIndexOutOfBounds(String),
    Unsupported(&'static str),
}

impl JavaException {
    /// `instanceof IllegalArgumentException`.
    pub(crate) fn is_illegal_argument(&self) -> bool {
        matches!(self, Self::IllegalArgument(_) | Self::NumberFormat(_))
    }

    pub(crate) fn class(&self) -> &'static str {
        match self {
            Self::IllegalArgument(_) => "java.lang.IllegalArgumentException",
            Self::NumberFormat(_) => "java.lang.NumberFormatException",
            Self::StringIndexOutOfBounds(_) => "java.lang.StringIndexOutOfBoundsException",
            Self::Unsupported(_) => "unsupported",
        }
    }

    pub(crate) fn message(&self) -> &str {
        match self {
            Self::IllegalArgument(m) | Self::NumberFormat(m) | Self::StringIndexOutOfBounds(m) => m,
            Self::Unsupported(m) => m,
        }
    }
}

type Result<T> = std::result::Result<T, JavaException>;

/// `DirectiveErrorConsumer`: (severity, message, value index).
type Errors<'a> = dyn FnMut(Severity, String, i32) + 'a;

const EMPTY_PORT: i32 = -1;
const WILDCARD_PORT: i32 = -200;

fn is_ascii_whitespace(c: u8) -> bool {
    matches!(c, b' ' | b'\n' | b'\r' | b'\t' | b'\x0c')
}

/// `Policy.enforceAscii`.
fn enforce_ascii(s: &str) -> Result<()> {
    if s.is_ascii() {
        Ok(())
    } else {
        Err(JavaException::IllegalArgument(format!(
            "string is not ascii: \"{s}\""
        )))
    }
}

/// `String.split(c)` for a single literal char: trailing empty strings removed unless nothing
/// matched.
fn java_split(s: &str, c: char) -> Vec<&str> {
    let mut parts: Vec<&str> = s.split(c).collect();
    if parts.len() > 1 {
        while parts.last() == Some(&"") {
            parts.pop();
        }
    }
    parts
}

/// `String.substring(begin, end)` on an ASCII string.
fn substring(s: &str, begin: usize, end: usize) -> Result<&str> {
    if begin > end || end > s.len() {
        return Err(JavaException::StringIndexOutOfBounds(format!(
            "begin {begin}, end {end}, length {}",
            s.len()
        )));
    }
    Ok(&s[begin..end])
}

/// `Utils.trimAsciiWhitespace`.
fn trim_ascii_whitespace(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_ascii() && is_ascii_whitespace(c as u8))
}

/// `Utils.splitOnAsciiWhitespace`.
fn split_on_ascii_whitespace(s: &str) -> Vec<String> {
    s.split(|c: char| c.is_ascii() && is_ascii_whitespace(c as u8))
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect()
}

/// `Utils.IS_BASE64_VALUE` (`find()`: any base64 character anywhere).
fn is_base64_value(s: &str) -> bool {
    s.bytes()
        .any(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_'))
}

fn all_nonempty(s: &str, ok: impl Fn(u8) -> bool) -> bool {
    !s.is_empty() && s.bytes().all(ok)
}

/// `Constants.DIRECTIVE_NAME_PATTERN`.
fn is_directive_name(s: &str) -> bool {
    all_nonempty(s, |b| b.is_ascii_alphanumeric() || b == b'-')
}

fn is_rfc7230_token(s: &str) -> bool {
    all_nonempty(s, |b| {
        b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
    })
}

fn is_media_type_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%^&*-_+{}|'.`~".contains(&b)
}

/// `URI.defaultPortForProtocol`.
fn default_port_for_protocol(scheme: &str) -> i32 {
    match scheme {
        "ftp" => 21,
        "gopher" => 70,
        "http" | "ws" => 80,
        "https" | "wss" => 443,
        _ => EMPTY_PORT,
    }
}

static HOST_SOURCE: LazyLock<Regex> = LazyLock::new(|| {
    let pchar = r"(?:[a-zA-Z0-9\-._~]|%[a-fA-F0-9]{2}|[!$\&'()*+,;=]|[:@])";
    Regex::new(&format!(
        r"^(?P<scheme>[a-zA-Z][a-zA-Z0-9+\-.]*://)?(?P<host>\*|(?:\*\.)?[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*)(?P<port>:(?:[0-9]+|\*))?(?P<path>(?:/{pchar}*)+)?(?:\?[^#]*)?(?:#.*)?$"
    ))
    .expect("host-source pattern")
});

const IPV4: &str =
    r"(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)";

static IPV4_ADDRESS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!("^{IPV4}$")).expect("ipv4 pattern"));

static IPV6_LOOPBACK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new("^[0:]+:1$").expect("ipv6 loopback pattern"));

static IPV6_ADDRESS: LazyLock<Regex> = LazyLock::new(|| {
    let h = "[0-9A-Fa-f]{1,4}";
    let v6 = format!(
        "(?:(?:(?:{h}:){{6}}|::(?:{h}:){{5}}|(?:{h})?::(?:{h}:){{4}}|(?:(?:{h}:){{0,1}}{h})?::(?:{h}:){{3}}|(?:(?:{h}:){{0,2}}{h})?::(?:{h}:){{2}}|(?:(?:{h}:){{0,3}}{h})?::{h}:|(?:(?:{h}:){{0,4}}{h})?::)(?:{h}:{h}|{IPV4})|(?:(?:{h}:){{0,5}}{h})?::{h}|(?:(?:{h}:){{0,6}}{h})?::)"
    );
    Regex::new(&format!(r"^(?:\[{v6}\]|{v6})$")).expect("ipv6 pattern")
});

/// `value.Host`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Host {
    scheme: Option<String>,
    host: String,
    port: i32,
    path: Option<String>,
}

impl Host {
    fn parse(value: &str) -> Result<Option<Host>> {
        let Some(m) = HOST_SOURCE.captures(value) else {
            return Ok(None);
        };
        let scheme = m
            .name("scheme")
            .map(|s| s.as_str()[..s.as_str().len() - 3].to_ascii_lowercase());
        let port = match m.name("port").map(|p| p.as_str()) {
            None => EMPTY_PORT,
            Some(":*") => WILDCARD_PORT,
            Some(p) => p[1..].parse::<i32>().map_err(|_| {
                JavaException::NumberFormat(format!("For input string: \"{}\"", &p[1..]))
            })?,
        };
        Ok(Some(Host {
            scheme,
            host: m["host"].to_ascii_lowercase(),
            port,
            path: m.name("path").map(|p| p.as_str().to_string()),
        }))
    }
}

impl std::fmt::Display for Host {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let default = self.port == EMPTY_PORT
            || self
                .scheme
                .as_deref()
                .is_some_and(|s| self.port == default_port_for_protocol(s));
        if let Some(s) = &self.scheme {
            write!(f, "{s}://")?;
        }
        f.write_str(&self.host)?;
        if !default {
            if self.port == WILDCARD_PORT {
                f.write_str(":*")?;
            } else {
                write!(f, ":{}", self.port)?;
            }
        }
        f.write_str(self.path.as_deref().unwrap_or(""))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Algorithm {
    Sha256,
    Sha384,
    Sha512,
}

impl Algorithm {
    fn name(self) -> &'static str {
        match self {
            Algorithm::Sha256 => "sha256",
            Algorithm::Sha384 => "sha384",
            Algorithm::Sha512 => "sha512",
        }
    }

    fn length(self) -> usize {
        match self {
            Algorithm::Sha256 => 44,
            Algorithm::Sha384 => 64,
            Algorithm::Sha512 => 88,
        }
    }
}

/// `value.Hash` (record equality: algorithm and case-sensitive value).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CspHash {
    algorithm: Algorithm,
    value: String,
}

impl CspHash {
    /// `Hash.parseHash`, including its `substring` exceptions on short `'sha...'` tokens.
    fn parse(value: &str) -> Result<Option<CspHash>> {
        let lower = value.to_ascii_lowercase();
        if lower.starts_with("'sha") && lower.ends_with('\'') {
            let algorithm = match substring(&lower, 4, 7)? {
                "256" => Algorithm::Sha256,
                "384" => Algorithm::Sha384,
                "512" => Algorithm::Sha512,
                _ => return Ok(None),
            };
            let hash = substring(value, 8, value.len() - 1)?;
            if is_base64_value(hash) {
                return Ok(Some(CspHash {
                    algorithm,
                    value: hash.to_string(),
                }));
            }
        }
        Ok(None)
    }
}

impl std::fmt::Display for CspHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "'{}-{}'", self.algorithm.name(), self.value)
    }
}

/// `Nonce.parseNonce`.
fn parse_nonce(value: &str) -> Result<Option<String>> {
    let lower = value.to_ascii_lowercase();
    if lower.starts_with("'nonce-") && lower.ends_with('\'') {
        let nonce = substring(value, 7, value.len() - 1)?;
        if is_base64_value(nonce) {
            return Ok(Some(nonce.to_string()));
        }
    }
    Ok(None)
}

/// `Scheme.parseScheme`: the lowercased scheme without its `:`.
fn parse_scheme(value: &str) -> Option<String> {
    let b = value.as_bytes();
    let ok = b.len() >= 2
        && b[0].is_ascii_alphabetic()
        && b[b.len() - 1] == b':'
        && b[1..b.len() - 1]
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'));
    ok.then(|| value[..value.len() - 1].to_ascii_lowercase())
}

const UNQUOTED_KEYWORDS: [&str; 10] = [
    "self",
    "unsafe-inline",
    "unsafe-eval",
    "unsafe-redirect",
    "none",
    "strict-dynamic",
    "unsafe-hashes",
    "report-sample",
    "unsafe-allow-redirects",
    "wasm-unsafe-eval",
];

/// `HostSourceDirective`.
#[derive(Debug, Default)]
pub(crate) struct HostSourceList {
    schemes: Vec<String>,
    hosts: Vec<Host>,
    star: bool,
    self_: bool,
    none: bool,
}

impl HostSourceList {
    /// `addHostOrSchemeDuringConstruction`.
    fn add_host_or_scheme(
        &mut self,
        token: &str,
        lower: &str,
        kind: &str,
        index: i32,
        errors: &mut Errors,
    ) -> Result<()> {
        match lower {
            "'none'" => self.none = true,
            "*" => {
                if self.star {
                    errors(Severity::Warning, format!("Duplicate {kind} *"), index);
                } else {
                    self.star = true;
                }
            }
            "'self'" => {
                if self.self_ {
                    errors(Severity::Warning, format!("Duplicate {kind} 'self'"), index);
                } else {
                    self.self_ = true;
                }
            }
            _ => {
                if let Some(scheme) = parse_scheme(token) {
                    if self.schemes.contains(&scheme) {
                        errors(
                            Severity::Warning,
                            format!("Duplicate scheme {scheme}:"),
                            index,
                        );
                    } else {
                        self.schemes.push(scheme);
                    }
                    return Ok(());
                }
                if UNQUOTED_KEYWORDS.contains(&token) {
                    errors(
                        Severity::Warning,
                        format!(
                            "This host name is unusual, and likely meant to be a keyword that is missing the required quotes: '{token}'."
                        ),
                        index,
                    );
                }
                match Host::parse(token)? {
                    Some(host) if self.hosts.contains(&host) => {
                        errors(Severity::Warning, format!("Duplicate host {host}"), index)
                    }
                    Some(host) => self.hosts.push(host),
                    None => errors(
                        Severity::Error,
                        format!("Unrecognized {kind} {token}"),
                        index,
                    ),
                }
            }
        }
        Ok(())
    }

    /// `FrameAncestorsDirective`.
    fn frame_ancestors(values: &[String], errors: &mut Errors) -> Result<Self> {
        let mut d = Self::default();
        for (index, token) in values.iter().enumerate() {
            let lower = token.to_ascii_lowercase();
            d.add_host_or_scheme(token, &lower, "ancestor-source", index as i32, errors)?;
        }
        if d.none && values.len() > 1 {
            errors(
                Severity::Error,
                "'none' must not be combined with any other ancestor-source".into(),
                values.len() as i32,
            );
        }
        if values.is_empty() {
            errors(
                Severity::Error,
                "Ancestor-source lists cannot be empty (use 'none' instead)".into(),
                -1,
            );
        }
        Ok(d)
    }
}

/// `SourceExpressionDirective`.
#[derive(Debug, Default)]
pub(crate) struct SourceList {
    hs: HostSourceList,
    unsafe_inline: bool,
    unsafe_eval: bool,
    strict_dynamic: bool,
    unsafe_hashes: bool,
    report_sample: bool,
    unsafe_allow_redirects: bool,
    unsafe_wasm: bool,
    nonces: Vec<String>,
    hashes: Vec<CspHash>,
}

impl SourceList {
    fn new(values: &[String], errors: &mut Errors) -> Result<Self> {
        let mut d = Self::default();
        for (index, token) in values.iter().enumerate() {
            let index = index as i32;
            let lower = token.to_ascii_lowercase();
            let flag = match lower.as_str() {
                "'unsafe-inline'" => Some(&mut d.unsafe_inline),
                "'unsafe-eval'" => Some(&mut d.unsafe_eval),
                "'strict-dynamic'" => Some(&mut d.strict_dynamic),
                "'unsafe-hashes'" => Some(&mut d.unsafe_hashes),
                "'wasm-unsafe-eval'" => Some(&mut d.unsafe_wasm),
                "'report-sample'" => Some(&mut d.report_sample),
                "'unsafe-allow-redirects'" => Some(&mut d.unsafe_allow_redirects),
                _ => None,
            };
            if let Some(flag) = flag {
                if *flag {
                    errors(
                        Severity::Warning,
                        format!("Duplicate source-expression {lower}"),
                        index,
                    );
                } else {
                    *flag = true;
                }
                continue;
            }
            match lower.as_str() {
                "'unsafe-redirect'" => errors(
                    Severity::Error,
                    "'unsafe-redirect' has been removed from CSP as of version 2.0".into(),
                    index,
                ),
                "'unsafe-hashed-attributes'" => errors(
                    Severity::Error,
                    "'unsafe-hashed-attributes' was renamed to 'unsafe-hashes' in June 2018".into(),
                    index,
                ),
                _ if lower.starts_with("'nonce-") => match parse_nonce(token)? {
                    Some(n) if d.nonces.contains(&n) => errors(
                        Severity::Warning,
                        format!("Duplicate nonce 'nonce-{n}'"),
                        index,
                    ),
                    Some(n) => d.nonces.push(n),
                    None => errors(
                        Severity::Error,
                        format!("Unrecognised nonce {token}"),
                        index,
                    ),
                },
                _ if lower.starts_with("'sha") => match CspHash::parse(token)? {
                    Some(h) => d.add_hash(h, index, errors),
                    None => errors(
                        Severity::Error,
                        "'sha...' source-expression uses an unrecognized algorithm or does not match the base64-value grammar (or is missing its trailing \"'\")".into(),
                        index,
                    ),
                },
                _ => d
                    .hs
                    .add_host_or_scheme(token, &lower, "source-expression", index, errors)?,
            }
        }
        if d.hs.none && values.len() > 1 {
            errors(
                Severity::Error,
                "'none' must not be combined with any other source-expression".into(),
                1,
            );
        }
        if values.is_empty() {
            errors(
                Severity::Error,
                "Source-expression lists cannot be empty (use 'none' instead)".into(),
                -1,
            );
        }
        Ok(d)
    }

    fn add_hash(&mut self, hash: CspHash, index: i32, errors: &mut Errors) {
        if self.hashes.contains(&hash) {
            errors(Severity::Warning, format!("Duplicate hash {hash}"), index);
            return;
        }
        let (alg, len) = (hash.algorithm, hash.value.len());
        if len != alg.length() {
            errors(
                Severity::Warning,
                format!(
                    "Wrong length for {}: expected {}, got {len}",
                    alg.name(),
                    alg.length()
                ),
                index,
            );
        }
        if hash.value.contains('_') || hash.value.contains('-') {
            errors(
                Severity::Warning,
                "'_' and '-' in hashes can never match actual elements".into(),
                index,
            );
        }
        self.hashes.push(hash);
    }

    pub(crate) fn unsafe_eval(&self) -> bool {
        self.unsafe_eval
    }

    pub(crate) fn unsafe_hashes(&self) -> bool {
        self.unsafe_hashes
    }

    pub(crate) fn hashes(&self) -> &[CspHash] {
        &self.hashes
    }
}

const SANDBOX_KEYWORDS: [&str; 13] = [
    "allow-downloads",
    "allow-forms",
    "allow-modals",
    "allow-orientation-lock",
    "allow-pointer-lock",
    "allow-popups",
    "allow-popups-to-escape-sandbox",
    "allow-presentation",
    "allow-same-origin",
    "allow-scripts",
    "allow-storage-access-by-user-activation",
    "allow-top-navigation",
    "allow-top-navigation-by-user-activation",
];

/// `SandboxDirective`: which keywords are present.
#[derive(Debug)]
struct Sandbox([bool; 13]);

impl Sandbox {
    fn new(values: &[String], errors: &mut Errors) -> Self {
        let mut seen = [false; 13];
        for (index, token) in values.iter().enumerate() {
            let lower = token.to_ascii_lowercase();
            match SANDBOX_KEYWORDS.iter().position(|k| *k == lower) {
                Some(k) if seen[k] => errors(
                    Severity::Warning,
                    format!("Duplicate sandbox keyword {lower}"),
                    index as i32,
                ),
                Some(k) => seen[k] = true,
                None if token.starts_with('\'') => errors(
                    Severity::Error,
                    format!(
                        "Unrecognized sandbox keyword {token} - note that sandbox keywords do not have \"'\"s"
                    ),
                    index as i32,
                ),
                None => errors(
                    Severity::Error,
                    format!("Unrecognized sandbox keyword {token}"),
                    index as i32,
                ),
            }
        }
        Sandbox(seen)
    }

    fn allows(&self, keyword: &str) -> bool {
        SANDBOX_KEYWORDS
            .iter()
            .position(|k| *k == keyword)
            .is_some_and(|k| self.0[k])
    }
}

/// `PluginTypesDirective` (errors only).
fn plugin_types(values: &[String], errors: &mut Errors) {
    let mut types: Vec<(String, String)> = Vec::new();
    for (index, token) in values.iter().enumerate() {
        let index = index as i32;
        let parsed = token.split_once('/').filter(|(t, s)| {
            all_nonempty(t, is_media_type_char) && all_nonempty(s, is_media_type_char)
        });
        let Some((t, s)) = parsed else {
            errors(
                Severity::Error,
                format!("Expecting media-type but found \"{token}\""),
                index,
            );
            continue;
        };
        let ty = (t.to_ascii_lowercase(), s.to_ascii_lowercase());
        if types.contains(&ty) {
            errors(
                Severity::Warning,
                format!("Duplicate media type {}/{}", ty.0, ty.1),
                index,
            );
            continue;
        }
        if ty.0 == "*" || ty.1 == "*" {
            errors(
                Severity::Warning,
                "Media types can only be matched literally. Make sure using `*` is not an oversight."
                    .into(),
                index,
            );
        }
        types.push(ty);
    }
}

/// `ReportUriDirective` (errors only).
fn report_uri(values: &[String], errors: &mut Errors) {
    for (index, uri) in values.iter().enumerate() {
        if values[..index].contains(uri) {
            errors(
                Severity::Info,
                "Duplicate report-to URI; are you sure you intend to get multiple copies of each report?"
                    .into(),
                index as i32,
            );
        }
    }
    if values.is_empty() {
        errors(
            Severity::Error,
            "The report-uri value requires at least one value".into(),
            -1,
        );
    }
}

/// `TrustedTypesDirective` (errors only).
fn trusted_types(values: &[String], errors: &mut Errors) {
    let (mut none, mut allow_duplicates, mut star) = (false, false, false);
    let mut names: Vec<&str> = Vec::new();
    for (index, token) in values.iter().enumerate() {
        let index = index as i32;
        match token.to_ascii_lowercase().as_str() {
            "'none'" => {
                if none {
                    errors(Severity::Warning, "Duplicate keyword 'none'".into(), index);
                }
                none = true;
            }
            "'allow-duplicates'" => {
                if allow_duplicates {
                    errors(
                        Severity::Warning,
                        "Duplicate keyword 'allow-duplicates'".into(),
                        index,
                    );
                }
                allow_duplicates = true;
            }
            "*" => {
                if star {
                    errors(Severity::Warning, "Duplicate wildcard *".into(), index);
                } else {
                    star = true;
                    errors(
                        Severity::Warning,
                        "Wildcard policy names (*) permit any policy name, which may reduce security"
                            .into(),
                        index,
                    );
                }
            }
            _ if token.starts_with('\'') && token.ends_with('\'') => errors(
                Severity::Error,
                format!("Unrecognized trusted-types keyword {token}"),
                index,
            ),
            _ if all_nonempty(token, |b| {
                b.is_ascii_alphanumeric() || b"-#=_/@.%".contains(&b)
            }) =>
            {
                if names.contains(&token.as_str()) {
                    errors(
                        Severity::Warning,
                        format!("Duplicate policy name {token}"),
                        index,
                    );
                } else {
                    names.push(token);
                }
            }
            _ => errors(
                Severity::Error,
                format!("Invalid trusted-types policy name {token}"),
                index,
            ),
        }
    }
    if values.is_empty() {
        errors(
            Severity::Warning,
            "Empty trusted-types directive allows all policy names (use '*' or 'none' to be explicit)"
                .into(),
            -1,
        );
    }
    if none && (star || allow_duplicates || !names.is_empty()) {
        errors(
            Severity::Error,
            "'none' must not be combined with any other trusted-types expression".into(),
            -1,
        );
    }
    if star && !names.is_empty() {
        errors(
            Severity::Warning,
            "Wildcard (*) permits any policy name, making specific policy names redundant".into(),
            -1,
        );
    }
    if star && allow_duplicates {
        errors(
            Severity::Warning,
            "'allow-duplicates' is redundant when wildcard (*) is present".into(),
            -1,
        );
    }
    if allow_duplicates && !star && names.is_empty() {
        errors(
            Severity::Warning,
            "'allow-duplicates' has no effect without policy names or wildcard".into(),
            -1,
        );
    }
}

/// `RequireTrustedTypesForDirective` (errors only).
fn require_trusted_types_for(values: &[String], errors: &mut Errors) {
    if values.is_empty() {
        errors(
            Severity::Error,
            "The require-trusted-types-for directive requires a value".into(),
            -1,
        );
        return;
    }
    let mut script = false;
    for (index, token) in values.iter().enumerate() {
        let index = index as i32;
        if token.eq_ignore_ascii_case("'script'") {
            if script {
                errors(
                    Severity::Warning,
                    "Duplicate keyword 'script'".into(),
                    index,
                );
            }
            script = true;
        } else if token.starts_with('\'') && token.ends_with('\'') {
            errors(
                Severity::Error,
                format!("Unrecognized require-trusted-types-for keyword {token}"),
                index,
            );
        } else {
            errors(
                Severity::Error,
                format!(
                    "Unrecognized require-trusted-types-for value {token} - keywords must be wrapped in single quotes"
                ),
                index,
            );
        }
    }
}

/// `FetchDirectiveKind`, in declaration order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FetchDirectiveKind {
    ChildSrc,
    ConnectSrc,
    DefaultSrc,
    FontSrc,
    FrameSrc,
    ImgSrc,
    ManifestSrc,
    MediaSrc,
    ObjectSrc,
    PrefetchSrc,
    ScriptSrcAttr,
    ScriptSrc,
    ScriptSrcElem,
    StyleSrcAttr,
    StyleSrc,
    StyleSrcElem,
    WorkerSrc,
}

use FetchDirectiveKind as K;

const FETCH_NAMES: [(&str, FetchDirectiveKind); 17] = [
    ("child-src", K::ChildSrc),
    ("connect-src", K::ConnectSrc),
    ("default-src", K::DefaultSrc),
    ("font-src", K::FontSrc),
    ("frame-src", K::FrameSrc),
    ("img-src", K::ImgSrc),
    ("manifest-src", K::ManifestSrc),
    ("media-src", K::MediaSrc),
    ("object-src", K::ObjectSrc),
    ("prefetch-src", K::PrefetchSrc),
    ("script-src-attr", K::ScriptSrcAttr),
    ("script-src", K::ScriptSrc),
    ("script-src-elem", K::ScriptSrcElem),
    ("style-src-attr", K::StyleSrcAttr),
    ("style-src", K::StyleSrc),
    ("style-src-elem", K::StyleSrcElem),
    ("worker-src", K::WorkerSrc),
];

impl FetchDirectiveKind {
    /// `getFetchDirectiveFallbackList` (Java throws for default-src and child-src; never asked).
    fn fallback(self) -> &'static [FetchDirectiveKind] {
        match self {
            K::ScriptSrc => &[K::ScriptSrc, K::DefaultSrc],
            K::ScriptSrcElem => &[K::ScriptSrcElem, K::ScriptSrc, K::DefaultSrc],
            K::ScriptSrcAttr => &[K::ScriptSrcAttr, K::ScriptSrc, K::DefaultSrc],
            K::StyleSrc => &[K::StyleSrc, K::DefaultSrc],
            K::StyleSrcElem => &[K::StyleSrcElem, K::StyleSrc, K::DefaultSrc],
            K::StyleSrcAttr => &[K::StyleSrcAttr, K::StyleSrc, K::DefaultSrc],
            K::WorkerSrc => &[K::WorkerSrc, K::ChildSrc, K::ScriptSrc, K::DefaultSrc],
            K::ConnectSrc => &[K::ConnectSrc, K::DefaultSrc],
            K::ManifestSrc => &[K::ManifestSrc, K::DefaultSrc],
            K::PrefetchSrc => &[K::PrefetchSrc, K::DefaultSrc],
            K::ObjectSrc => &[K::ObjectSrc, K::DefaultSrc],
            K::FrameSrc => &[K::FrameSrc, K::ChildSrc, K::DefaultSrc],
            K::MediaSrc => &[K::MediaSrc, K::DefaultSrc],
            K::FontSrc => &[K::FontSrc, K::DefaultSrc],
            K::ImgSrc => &[K::ImgSrc, K::DefaultSrc],
            K::DefaultSrc | K::ChildSrc => &[],
        }
    }
}

/// `url.URI` (scheme and host lowercased).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Url {
    scheme: String,
    host: String,
    port: i32,
    path: String,
}

impl Url {
    /// `URI.parseURI(url).get()` for a URL the caller knows parses (scheme://host, no port).
    pub(crate) fn new(scheme: &str, host: &str) -> Self {
        let scheme = scheme.to_ascii_lowercase();
        Url {
            port: default_port_for_protocol(&scheme),
            scheme,
            host: host.to_ascii_lowercase(),
            path: String::new(),
        }
    }
}

/// `Policy`: what the rule's queries read, plus the directive list for `toString`.
#[derive(Debug, Default)]
pub(crate) struct Policy {
    directives: Vec<(String, Vec<String>)>,
    block_all_mixed_content: bool,
    base_uri: bool,
    form_action: Option<SourceList>,
    frame_ancestors: Option<HostSourceList>,
    navigate_to: Option<SourceList>,
    plugin_types: bool,
    trusted_types: bool,
    require_trusted_types_for: bool,
    report_to: bool,
    report_uri: bool,
    sandbox: Option<Sandbox>,
    upgrade_insecure_requests: bool,
    fetch: Vec<(FetchDirectiveKind, SourceList)>,
    delivered_via_meta: bool,
}

/// `Policy.parseSerializedCSPList`; `errors` gets (severity, message, policy, directive, value).
pub(crate) fn parse_serialized_csp_list(
    serialized: &str,
    errors: &mut dyn FnMut(Severity, String, i32, i32, i32),
) -> Result<Vec<Policy>> {
    enforce_ascii(serialized)?;
    let mut policies = Vec::new();
    for (index, token) in java_split(serialized, ',').into_iter().enumerate() {
        let policy = parse_serialized_csp(
            token,
            &mut |s, m, d, v| errors(s, m, index as i32, d, v),
            false,
        )?;
        if !policy.directives.is_empty() {
            policies.push(policy);
        }
    }
    Ok(policies)
}

/// `Policy.parseSerializedCSP(serialized, consumer, deliveredViaMeta)`; `errors` gets
/// (severity, message, directive, value).
pub(crate) fn parse_serialized_csp(
    serialized: &str,
    errors: &mut dyn FnMut(Severity, String, i32, i32),
    delivered_via_meta: bool,
) -> Result<Policy> {
    enforce_ascii(serialized)?;
    if serialized.contains(',') {
        return Err(JavaException::IllegalArgument(
            "Serialized CSPs cannot contain commas - you may have wanted parseSerializedCSPList"
                .into(),
        ));
    }
    let mut policy = Policy {
        delivered_via_meta,
        ..Policy::default()
    };
    for (index, token) in java_split(serialized, ';').into_iter().enumerate() {
        let trimmed = trim_ascii_whitespace(token);
        if trimmed.is_empty() {
            continue;
        }
        let name_len = trimmed
            .bytes()
            .position(is_ascii_whitespace)
            .unwrap_or(trimmed.len());
        let (name, rest) = trimmed.split_at(name_len);
        let values = split_on_ascii_whitespace(rest);
        policy.add(name, values, &mut |s, m, v| errors(s, m, index as i32, v))?;
    }
    Ok(policy)
}

fn set_once<T>(slot: &mut Option<T>, value: T) -> bool {
    if slot.is_some() {
        return true;
    }
    *slot = Some(value);
    false
}

fn flag_once(flag: &mut bool) -> bool {
    std::mem::replace(flag, true)
}

impl Policy {
    /// `Policy.add` during parsing.
    fn add(&mut self, name: &str, values: Vec<String>, errors: &mut Errors) -> Result<()> {
        let lower = name.to_ascii_lowercase();
        let was_dupe = match lower.as_str() {
            "base-uri" => {
                SourceList::new(&values, errors)?;
                flag_once(&mut self.base_uri)
            }
            "block-all-mixed-content" => {
                let dupe = self.block_all_mixed_content;
                if !dupe && !values.is_empty() {
                    errors(
                        Severity::Error,
                        "The block-all-mixed-content directive does not support values".into(),
                        0,
                    );
                }
                self.block_all_mixed_content = true;
                dupe
            }
            "form-action" => {
                let d = SourceList::new(&values, errors)?;
                set_once(&mut self.form_action, d)
            }
            "frame-ancestors" => {
                if self.delivered_via_meta {
                    errors(
                        Severity::Warning,
                        "The frame-ancestors directive is ignored when delivered via a meta element"
                            .into(),
                        -1,
                    );
                }
                let d = HostSourceList::frame_ancestors(&values, errors)?;
                set_once(&mut self.frame_ancestors, d)
            }
            "navigate-to" => {
                let d = SourceList::new(&values, errors)?;
                set_once(&mut self.navigate_to, d)
            }
            "plugin-types" => {
                errors(
                    Severity::Warning,
                    "The plugin-types directive has been deprecated".into(),
                    -1,
                );
                plugin_types(&values, errors);
                flag_once(&mut self.plugin_types)
            }
            "report-to" => {
                if self.report_to {
                    true
                } else {
                    match values.as_slice() {
                        [] => errors(
                            Severity::Error,
                            "The report-to directive requires a value".into(),
                            -1,
                        ),
                        [token] if is_rfc7230_token(token) => self.report_to = true,
                        [token] => errors(
                            Severity::Error,
                            format!("Expecting RFC 7230 token but found \"{token}\""),
                            0,
                        ),
                        _ => errors(
                            Severity::Error,
                            format!(
                                "The report-to directive requires exactly one value (found {})",
                                values.len()
                            ),
                            1,
                        ),
                    }
                    false
                }
            }
            "referrer" => {
                errors(
                    Severity::Warning,
                    "The referrer directive has been deprecated in favor of the Referrer-Policy header"
                        .into(),
                    -1,
                );
                false
            }
            "report-uri" => {
                errors(
                    Severity::Warning,
                    "The report-uri directive has been deprecated in favor of the new report-to directive"
                        .into(),
                    -1,
                );
                if self.delivered_via_meta {
                    errors(
                        Severity::Warning,
                        "The report-uri directive is ignored when delivered via a meta element"
                            .into(),
                        -1,
                    );
                }
                report_uri(&values, errors);
                flag_once(&mut self.report_uri)
            }
            "sandbox" => {
                if self.delivered_via_meta {
                    errors(
                        Severity::Warning,
                        "The sandbox directive is ignored when delivered via a meta element".into(),
                        -1,
                    );
                }
                let d = Sandbox::new(&values, errors);
                set_once(&mut self.sandbox, d)
            }
            "trusted-types" => {
                trusted_types(&values, errors);
                flag_once(&mut self.trusted_types)
            }
            "require-trusted-types-for" => {
                require_trusted_types_for(&values, errors);
                flag_once(&mut self.require_trusted_types_for)
            }
            "upgrade-insecure-requests" => {
                let dupe = self.upgrade_insecure_requests;
                if !dupe && !values.is_empty() {
                    errors(
                        Severity::Error,
                        "The upgrade-insecure-requests directive does not support values".into(),
                        0,
                    );
                }
                self.upgrade_insecure_requests = true;
                dupe
            }
            _ if !is_directive_name(name) => {
                errors(
                    Severity::Error,
                    format!(
                        "Directive name {name} contains characters outside the range ALPHA / DIGIT / \"-\""
                    ),
                    -1,
                );
                false
            }
            _ => match FETCH_NAMES.iter().find(|(n, _)| *n == lower) {
                Some(&(_, kind)) => {
                    if kind == K::PrefetchSrc {
                        errors(
                            Severity::Warning,
                            "The prefetch-src directive has been deprecated".into(),
                            -1,
                        );
                    }
                    let d = SourceList::new(&values, errors)?;
                    if self.fetch.iter().any(|(k, _)| *k == kind) {
                        true
                    } else {
                        self.fetch.push((kind, d));
                        false
                    }
                }
                None => {
                    errors(
                        Severity::Warning,
                        format!("Unrecognized directive {lower}"),
                        -1,
                    );
                    false
                }
            },
        };
        let stored = if lower == "referrer" {
            Vec::new()
        } else {
            values
        };
        self.directives.push((name.to_string(), stored));
        if was_dupe {
            errors(
                Severity::Warning,
                format!("Duplicate directive {lower}"),
                -1,
            );
        }
        Ok(())
    }

    /// `Policy.toString`.
    pub(crate) fn serialize(&self) -> String {
        self.directives
            .iter()
            .map(|(name, values)| {
                std::iter::once(name.as_str())
                    .chain(values.iter().map(String::as_str))
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect::<Vec<_>>()
            .join("; ")
    }

    pub(crate) fn has_sandbox(&self) -> bool {
        self.sandbox.is_some()
    }

    pub(crate) fn has_frame_ancestors(&self) -> bool {
        self.frame_ancestors.is_some()
    }

    pub(crate) fn has_report_uri(&self) -> bool {
        self.report_uri
    }

    fn fetch_directive(&self, kind: FetchDirectiveKind) -> Option<&SourceList> {
        self.fetch.iter().find(|(k, _)| *k == kind).map(|(_, d)| d)
    }

    /// `getGoverningDirectiveForEffectiveDirective`.
    pub(crate) fn governing(&self, kind: FetchDirectiveKind) -> Option<&SourceList> {
        kind.fallback()
            .iter()
            .find_map(|&k| self.fetch_directive(k))
    }

    fn sandbox_blocks(&self, keyword: &str) -> bool {
        !self.delivered_via_meta && self.sandbox.as_ref().is_some_and(|s| !s.allows(keyword))
    }

    /// `allowsExternalScript(empty, empty, Optional.of(url), empty, origin)`.
    pub(crate) fn allows_external_script(&self, url: &Url, origin: Option<&Url>) -> Result<bool> {
        if self.sandbox_blocks("allow-scripts") {
            return Ok(false);
        }
        let Some(d) = self.governing(K::ScriptSrcElem) else {
            return Ok(true);
        };
        if d.strict_dynamic {
            return Ok(false);
        }
        does_url_match(url, &d.hs, origin)
    }

    /// `allowsExternalStyle(empty, Optional.of(url), origin)`.
    pub(crate) fn allows_external_style(&self, url: &Url, origin: Option<&Url>) -> Result<bool> {
        match self.governing(K::StyleSrcElem) {
            None => Ok(true),
            Some(d) => does_url_match(url, &d.hs, origin),
        }
    }

    /// `allowsImage`, `allowsFrame`, `allowsFont`, ... with `Optional.of(url)`.
    pub(crate) fn allows_fetch(
        &self,
        kind: FetchDirectiveKind,
        url: &Url,
        origin: Option<&Url>,
    ) -> Result<bool> {
        match self.governing(kind) {
            None => Ok(true),
            Some(d) => {
                let mut url = url.clone();
                if kind == K::ConnectSrc {
                    match url.scheme.as_str() {
                        "ws" => url.scheme = "http".into(),
                        "wss" => url.scheme = "https".into(),
                        _ => {}
                    }
                }
                does_url_match(&url, &d.hs, origin)
            }
        }
    }

    /// `allowsFrameAncestor(Optional.of(url), origin)`.
    pub(crate) fn allows_frame_ancestor(&self, url: &Url, origin: Option<&Url>) -> Result<bool> {
        match (&self.frame_ancestors, self.delivered_via_meta) {
            (Some(d), false) => does_url_match(url, d, origin),
            _ => Ok(true),
        }
    }

    /// `allowsFormAction(Optional.of(url), Optional.of(false), empty, origin)`.
    pub(crate) fn allows_form_action(&self, url: &Url, origin: Option<&Url>) -> Result<bool> {
        if self.sandbox_blocks("allow-forms") {
            return Ok(false);
        }
        if let Some(d) = &self.form_action {
            return does_url_match(url, &d.hs, origin);
        }
        // allowsNavigation(to, Optional.of(false), ...): with or without 'unsafe-allow-redirects'
        // only `to` is checked.
        match &self.navigate_to {
            None => Ok(true),
            Some(d) => does_url_match(url, &d.hs, origin),
        }
    }

    /// `allowsInlineScript(empty, empty, empty)`.
    pub(crate) fn allows_unsafe_inline_script(&self) -> bool {
        if self.sandbox_blocks("allow-scripts") {
            return false;
        }
        self.governing(K::ScriptSrcElem).is_none_or(|d| {
            d.nonces.is_empty() && d.hashes.is_empty() && !d.strict_dynamic && d.unsafe_inline
        })
    }

    /// `allowsInlineStyle(empty, empty)`.
    pub(crate) fn allows_unsafe_inline_style(&self) -> bool {
        self.governing(K::StyleSrcElem)
            .is_none_or(|d| d.nonces.is_empty() && d.hashes.is_empty() && d.unsafe_inline)
    }
}

/// `schemePartMatches`.
fn scheme_part_matches(a: &str, b: &str) -> bool {
    a == b
        || a == "http" && b == "https"
        || a == "ws" && matches!(b, "wss" | "http" | "https")
        || a == "wss" && b == "https"
}

/// `hostPartMatches`.
fn host_part_matches(a: &str, b: &str) -> bool {
    if let Some(rest) = a.strip_prefix('*') {
        return b.to_ascii_lowercase().ends_with(&rest.to_ascii_lowercase());
    }
    if !a.eq_ignore_ascii_case(b) {
        return false;
    }
    !((IPV4_ADDRESS.is_match(a) && a != "127.0.0.1")
        || IPV6_ADDRESS.is_match(a)
        || IPV6_LOOPBACK.is_match(a))
}

/// `portPartMatches`.
fn port_part_matches(a: i32, port_b: i32, scheme_b: &str) -> bool {
    if a == EMPTY_PORT {
        return port_b == default_port_for_protocol(scheme_b);
    }
    a == WILDCARD_PORT
        || a == port_b
        || port_b == EMPTY_PORT && a == default_port_for_protocol(scheme_b)
}

/// `pathPartMatches`.
fn path_part_matches(a: Option<&str>, b: &str) -> Result<bool> {
    let a = a.unwrap_or("");
    if a.is_empty() || a == "/" && b.is_empty() {
        return Ok(true);
    }
    let exact = !a.ends_with('/');
    let mut list_a: Vec<&str> = a.split('/').collect();
    let list_b: Vec<&str> = b.split('/').collect();
    if list_a.len() > list_b.len() || exact && list_a.len() != list_b.len() {
        return Ok(false);
    }
    if !exact {
        list_a.pop();
    }
    for (x, y) in list_a.iter().zip(&list_b) {
        // ponytail: Utils.decodeString (URLDecoder) is not ported; the rule's URLs have an empty
        // path, so a source path never gets here. Port URLDecoder.decode if other URLs are queried.
        if [x, y].iter().any(|s| s.contains(['%', '+'])) {
            return Err(JavaException::Unsupported(
                "URLDecoder.decode of a CSP path segment",
            ));
        }
        if x != y {
            return Ok(false);
        }
    }
    Ok(true)
}

/// `Policy.doesUrlMatchSourceListInOrigin` for a `URI` (host and port set).
fn does_url_match(url: &Url, list: &HostSourceList, origin: Option<&Url>) -> Result<bool> {
    let scheme = url.scheme.as_str();
    if list.star
        && (matches!(scheme, "ftp" | "http" | "https")
            || origin.is_some_and(|o| o.scheme == scheme))
    {
        return Ok(true);
    }
    if list.schemes.iter().any(|s| scheme_part_matches(s, scheme)) {
        return Ok(true);
    }
    for e in &list.hosts {
        let scheme_ok = match &e.scheme {
            Some(s) => scheme_part_matches(s, scheme),
            None => origin.is_some_and(|o| scheme_part_matches(&o.scheme, scheme)),
        };
        if scheme_ok
            && host_part_matches(&e.host, &url.host)
            && port_part_matches(e.port, url.port, scheme)
            && path_part_matches(e.path.as_deref(), &url.path)?
        {
            return Ok(true);
        }
    }
    if list.self_
        && let Some(o) = origin
    {
        let os = o.scheme.as_str();
        if o.host == url.host
            && (o.port == url.port
                || o.port == default_port_for_protocol(os)
                    && url.port == default_port_for_protocol(scheme))
            && (scheme == "https"
                || scheme == "wss"
                || os == "http" && (scheme == "http" || scheme == "ws"))
        {
            return Ok(true);
        }
    }
    Ok(false)
}
