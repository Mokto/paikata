//! Shared matching for policies compiled from `rules.yaml`.
use super::{MAX_BYTES, MAX_DATA_BYTES, RULES, policies, python::project::Project};
use crate::parsers::py::Trees;
use crate::scanners::providers::{Match, Provider, Tool};
use matcher::{Flows, Language, Rule, search};
use regex::{Captures, Regex};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    ops::ControlFlow,
    path::{Path, PathBuf},
    sync::{LazyLock, Mutex},
    time::Instant,
};

mod c;
mod docker;
mod go;
mod hcl;
mod javascript;
mod jvm;
mod matcher;
mod php;
mod program;
mod python;
mod ruby;
pub(super) mod rust;
mod shell;
mod taint;

pub(super) const BASH: &[&str] = &[
    "shell-tls-verification-disabled",
    "shell-download-piped-to-shell",
    "shell-eval-injection",
    "shell-world-writable-permissions",
    "shell-ssh-host-key-disabled",
    "shell-insecure-temp-file",
];
pub(super) const C: &[&str] = &[
    "c-command-injection",
    "c-format-string",
    "c-gets",
    "c-unbounded-copy",
    "c-insecure-temp-file",
    "c-access-check-race",
    "c-insecure-random",
    "c-weak-hash",
    "c-weak-cipher",
    "c-tls-verification-disabled",
    "c-legacy-tls",
    "c-world-writable-permissions",
];
pub(super) const DOCKER: &[&str] = &[
    "docker-mutable-base",
    "docker-remote-add-checksum",
    "docker-remote-http-add",
];
pub(super) const GO: &[&str] = &[
    "go-disabled-tls-check",
    "go-legacy-tls-minimum",
    "go-sql-injection",
    "go-command-injection",
    "go-path-traversal",
    "go-archive-path-traversal",
    "go-ssrf",
    "go-open-redirect",
    "go-reflected-xss",
    "go-template-injection",
    "go-text-template-html",
    "go-math-rand-secret",
    "go-http-server-timeouts",
    "go-gin-debug-mode",
    "go-weak-hash",
    "go-weak-cipher",
    "go-jwt-none-algorithm",
    "go-hardcoded-jwt-secret",
    "go-cookie-insecure",
    "go-cors-any-origin-credentials",
    "go-world-writable-permissions",
];
pub(super) const JAVASCRIPT: &[&str] = &[
    "node-command-injection",
    "node-code-injection",
    "node-sql-injection",
    "node-nosql-injection",
    "node-path-traversal",
    "node-ssrf",
    "node-open-redirect",
    "node-reflected-xss",
    "dom-xss",
    "node-regex-injection",
    "js-dynamic-function",
    "node-https-legacy-minimum",
    "node-https-request-tls",
    "node-global-tls",
    "node-https-agent-tls",
    "node-tls-client",
    "react-dangerous-html",
    "angular-trust-bypass",
    "node-unsafe-deserialization",
    "node-xml-external-entities",
    "node-weak-hash",
    "node-password-fast-hash",
    "node-weak-cipher",
    "node-insecure-random",
    "jwt-none-algorithm",
    "jwt-ignore-expiration",
    "jwt-hardcoded-secret",
    "express-session-hardcoded-secret",
    "node-cookie-insecure",
    "express-cors-any-origin-credentials",
    "helmet-protection-disabled",
    "node-tls-options-unverified",
    "node-sensitive-logging",
    "frontend-env-secret",
    "postmessage-any-origin",
    "electron-insecure-webpreferences",
];

const JVM: [&str; 8] = [
    "jvm-weak-hash",
    "jvm-weak-cipher",
    "jvm-trust-all-certificates",
    "spring-csrf-disabled",
    "spring-cors-any-origin-credentials",
    "jvm-cookie-insecure",
    "jvm-hardcoded-jwt-secret",
    "jvm-jwt-none-algorithm",
];
pub(super) const JAVA: &[&str] = &[
    "java-android-webview-debug",
    "java-android-webview-mixed-content",
    "java-unsafe-deserialization",
    "java-xml-external-entities",
    "java-sql-injection",
    "java-command-injection",
    "java-path-traversal",
    "java-ssrf",
    "java-open-redirect",
    "java-reflected-xss",
    JVM[0],
    JVM[1],
    JVM[2],
    JVM[3],
    JVM[4],
    JVM[5],
    JVM[6],
    JVM[7],
];
pub(super) const KOTLIN: &[&str] = &[
    "kotlin-unsafe-deserialization",
    "kotlin-xml-external-entities",
    "kotlin-spring-csrf-disabled",
    "kotlin-trust-all-certificates",
    "kotlin-cookie-insecure",
    "kotlin-android-webview-debug",
    "kotlin-android-webview-mixed-content",
    "kotlin-sql-injection",
    "kotlin-command-injection",
    "kotlin-path-traversal",
    "kotlin-ssrf",
    "kotlin-open-redirect",
    "kotlin-reflected-xss",
    JVM[0],
    JVM[1],
    JVM[2],
    JVM[3],
    JVM[4],
    JVM[5],
    JVM[6],
    JVM[7],
];
pub(super) const JSON: &[&str] = &["npm-floating-dependency", "npm-missing-integrity"];
pub(super) const PHP: &[&str] = &[
    "php-curl-peer",
    "php-curl-host",
    "php-command-injection",
    "php-code-injection",
    "php-file-inclusion",
    "php-sql-injection",
    "php-path-traversal",
    "php-ssrf",
    "php-reflected-xss",
    "php-open-redirect",
    "php-unsafe-deserialization",
    "php-extract-request",
    "php-xml-external-entities",
    "php-weak-hash",
    "php-password-fast-hash",
    "php-weak-cipher",
    "php-insecure-random",
    "php-tls-verification-disabled",
    "php-display-errors",
    "php-cookie-insecure",
];

pub(super) const PYTHON: &[&str] = &[
    "python-disabled-tls-check",
    "python-httpx-tls",
    "python-requests-timeout",
    "python-httpx-timeout",
    "python-legacy-tls-protocol",
    "python-openssl-legacy-method",
    "python-legacy-tls-default",
    "python-implicit-tls-version",
    "django-production-redirect",
    "django-production-hsts",
    "python-unverified-context",
    "python-urllib3-tls",
    "django-session-cookie-secure",
    "django-session-cookie-httponly",
    "django-csrf-cookie-secure",
    "django-production-debug",
    "flask-session-cookie-secure",
    "flask-session-cookie-httponly",
    "python-command-injection",
    "python-code-injection",
    "python-sql-injection",
    "python-path-traversal",
    "python-ssrf",
    "python-open-redirect",
    "python-template-injection",
    "python-reflected-xss",
    "python-unsafe-markup",
    "jinja2-autoescape-disabled",
    "python-pickle-deserialization",
    "python-unsafe-yaml-load",
    "python-torch-unsafe-load",
    "python-xml-external-entities",
    "python-weak-hash",
    "python-password-fast-hash",
    "python-weak-cipher",
    "python-insecure-random",
    "python-jwt-unverified",
    "python-jwt-hardcoded-secret",
    "flask-hardcoded-secret-key",
    "django-hardcoded-secret-key",
    "flask-debug-enabled",
    "python-cors-any-origin-credentials",
    "python-ssh-auto-add-host-key",
    "python-insecure-temp-file",
    "python-sensitive-logging",
];
pub(super) const RUBY: &[&str] = &[
    "ruby-openssl-peer",
    "rails-production-ssl",
    "ruby-sql-injection",
    "ruby-command-injection",
    "ruby-code-injection",
    "ruby-unsafe-reflection",
    "ruby-path-traversal",
    "ruby-ssrf",
    "ruby-open-redirect",
    "ruby-reflected-xss",
    "ruby-unsafe-html-safe",
    "ruby-template-injection",
    "ruby-unsafe-deserialization",
    "ruby-regex-injection",
    "rails-mass-assignment",
    "rails-csrf-disabled",
    "ruby-insecure-random",
    "ruby-weak-hash",
    "ruby-weak-cipher",
    "ruby-jwt-unverified",
    "ruby-hardcoded-secret",
    "ruby-cookie-insecure",
    "ruby-cors-any-origin-credentials",
    "rails-production-debug-errors",
    "sinatra-show-exceptions",
    "ruby-xml-external-entities",
];
pub(super) const TERRAFORM: &[&str] = &[
    "terraform-aws-rds-final-snapshot",
    "terraform-aws-ebs-default-encryption",
    "terraform-aws-rds-deletion",
    "terraform-aws-s3-force-destroy",
    "terraform-aws-dynamodb-deletion",
    "terraform-aws-ecr-force-delete",
    "terraform-azure-blob-versioning",
    "terraform-azure-registry-admin",
    "terraform-azure-sql-encryption",
    "terraform-gcp-bucket-force-destroy",
    "terraform-gcp-database-deletion",
    "terraform-gcp-cluster-deletion",
    "terraform-gcp-project-deletion",
    "terraform-aws-backup-vault-removal",
    "terraform-aws-ebs-final-snapshot",
    "terraform-aws-load-balancer-deletion",
    "terraform-aws-load-balancer-default",
    "terraform-azure-storage-shared-key",
    "terraform-azure-postgres-regional-backup",
    "terraform-azure-aks-local-accounts",
    "terraform-azure-aks-local-default",
    "terraform-gcp-dataset-removal",
    "terraform-gcp-instance-deletion",
    "terraform-gcp-cloud-run-deletion",
];
pub(super) const RUST: &[&str] = &["rust-reqwest-certificates", "rust-reqwest-hostnames"];

pub(super) const YAML: &[&str] = &[
    "actions-shell-event",
    "actions-script-event",
    "actions-mutable-ref",
    "actions-mutable-container",
    "actions-workflow-write",
    "actions-write-all",
    "actions-checkout-credentials",
    "kube-no-rollout-history",
    "kube-stateful-scale-down-storage",
    "kube-stateful-removal-storage",
    "kube-disruption-budget-empty",
    "kube-cronjob-no-failure-history",
    "kube-configmap-mutable-version",
    "kube-pod-nonroot-override",
    "kube-rbac-wildcard",
    "kube-pod-legacy-cephfs",
];

static STATE: LazyLock<State<'static>> = LazyLock::new(State::default);
pub(crate) static PROVIDERS: LazyLock<[Format<'static>; 14]> = LazyLock::new(|| formats(&STATE));

/// What one scan knows about its files beyond their paths.
#[derive(Default)]
pub(super) struct State<'a> {
    /// Extensionless executables, relative to the root, and the extension of the language they run.
    pub(super) scripts: BTreeMap<PathBuf, &'static str>,
    /// The parsed Python files of the job, and what links them.
    pub(super) trees: Option<&'a Trees>,
    pub(super) project: Mutex<Project>,
    pub(super) rust: Option<&'a super::rust::Checks<'a>>,
    /// Files with a syntax error, and its line.
    pub(super) errors: Mutex<Vec<(PathBuf, usize)>>,
}

pub(crate) struct Format<'a> {
    language: Language,
    pub(super) state: &'a State<'a>,
}

pub(super) fn formats<'a>(state: &'a State<'a>) -> [Format<'a>; 14] {
    use Language::*;
    [
        Bash, C, Docker, Go, Java, JavaScript, Json, Kotlin, Php, Python, Ruby, Rust, Terraform,
        Yaml,
    ]
    .map(|language| Format { language, state })
}

impl State<'_> {
    pub(super) fn rust_provider(&self) -> Format<'_> {
        Format {
            language: Language::Rust,
            state: self,
        }
    }
}

fn rules(language: Language) -> &'static [Rule] {
    use Language::*;
    static ALL: [LazyLock<Vec<Rule>>; 14] = [
        LazyLock::new(|| load(BASH, Bash)),
        LazyLock::new(|| load(self::C, Language::C)),
        LazyLock::new(|| load(DOCKER, Docker)),
        LazyLock::new(|| load(GO, Go)),
        LazyLock::new(|| load(JAVA, Java)),
        LazyLock::new(|| load(JAVASCRIPT, JavaScript)),
        LazyLock::new(|| load(JSON, Json)),
        LazyLock::new(|| load(KOTLIN, Kotlin)),
        LazyLock::new(|| load(PHP, Php)),
        LazyLock::new(|| load(PYTHON, Python)),
        LazyLock::new(|| load(RUBY, Ruby)),
        LazyLock::new(|| load(RUST, Rust)),
        LazyLock::new(|| load(TERRAFORM, Terraform)),
        LazyLock::new(|| load(YAML, Yaml)),
    ];
    &ALL[language as usize]
}

fn flows(language: Language) -> &'static Flows {
    static GO: LazyLock<Flows> = LazyLock::new(|| load(self::GO, Language::Go));
    static JAVASCRIPT: LazyLock<Flows> =
        LazyLock::new(|| load(self::JAVASCRIPT, Language::JavaScript));
    static JAVA: LazyLock<Flows> = LazyLock::new(|| load(self::JAVA, Language::Java));
    static KOTLIN: LazyLock<Flows> = LazyLock::new(|| load(self::KOTLIN, Language::Kotlin));
    static PHP: LazyLock<Flows> = LazyLock::new(|| load(self::PHP, Language::Php));
    static RUBY: LazyLock<Flows> = LazyLock::new(|| load(self::RUBY, Language::Ruby));
    static PYTHON: LazyLock<Flows> = LazyLock::new(|| load(self::PYTHON, Language::Python));
    fn load(ids: &'static [&'static str], language: Language) -> Flows {
        let text = policies(RULES, |id| ids.contains(&id));
        matcher::flows(&text, language).expect("embedded policies compile")
    }
    match language {
        Language::Go => &GO,
        Language::Java => &JAVA,
        Language::JavaScript => &JAVASCRIPT,
        Language::Php => &PHP,
        Language::Python => &PYTHON,
        Language::Ruby => &RUBY,
        _ => &KOTLIN,
    }
}

/// The sinks that untrusted values reach.
fn follow(
    language: Language,
    src: &str,
    root: &matcher::Node,
    program: &program::Program,
    deadline: Instant,
) -> Option<Vec<(usize, usize, &'static str)>> {
    let flows = flows(language);
    let marks = matcher::marks(flows, language, src, root)?;
    if marks.sinks.is_empty() {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    for (start, end, mask) in taint::run(program, &marks, deadline)? {
        for flow in &flows.list {
            if mask & flow.mask != 0 {
                out.push((start, end, &flow.id[..]))
            }
        }
    }
    Some(out)
}

fn load(ids: &'static [&'static str], language: Language) -> Vec<Rule> {
    let text = policies(RULES, |id| ids.contains(&id));
    matcher::rules(&text, language).expect("embedded policies compile")
}

impl Provider for Format<'_> {
    fn tool(&self) -> Tool {
        Tool::Opengrep
    }

    fn policies(&self) -> &'static [&'static str] {
        match self.language {
            Language::Bash => BASH,
            Language::C => C,
            Language::Docker => DOCKER,
            Language::Go => GO,
            Language::Java => JAVA,
            Language::JavaScript => JAVASCRIPT,
            Language::Json => JSON,
            Language::Kotlin => KOTLIN,
            Language::Php => PHP,
            Language::Python => PYTHON,
            Language::Ruby => RUBY,
            Language::Rust => RUST,
            Language::Terraform => TERRAFORM,
            Language::Yaml => YAML,
        }
    }

    fn selects(&self, path: &Path) -> bool {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let ext = self.extension(path);
        match self.language {
            Language::Bash => matches!(ext, "sh" | "bash"),
            Language::C => matches!(
                ext,
                "c" | "h"
                    | "C"
                    | "cc"
                    | "cpp"
                    | "cxx"
                    | "c++"
                    | "hh"
                    | "hpp"
                    | "hxx"
                    | "inl"
                    | "ipp"
            ),
            Language::Docker => {
                matches!(name, "Dockerfile" | "dockerfile")
                    || matches!(ext, "Dockerfile" | "dockerfile")
            }
            Language::Go => ext == "go",
            Language::Java => ext == "java",
            Language::JavaScript => {
                crate::parsers::js::EXTENSIONS.contains(&ext)
                    || crate::parsers::ts::EXTENSIONS.contains(&ext)
            }
            Language::Kotlin => matches!(ext, "kt" | "kts" | "ktm"),
            // Both policies name their files.
            Language::Json => matches!(
                name,
                "package.json" | "package-lock.json" | "npm-shrinkwrap.json"
            ),
            Language::Php => matches!(ext, "php" | "phtml" | "tpl"),
            Language::Python => matches!(ext, "py" | "pyi"),
            Language::Ruby => ext == "rb",
            Language::Rust => ext == "rs",
            Language::Terraform => matches!(ext, "tf" | "tfvars" | "hcl"),
            Language::Yaml => matches!(ext, "yml" | "yaml"),
        }
    }

    fn max_bytes(&self) -> u64 {
        match self.language {
            Language::Json | Language::Yaml => MAX_DATA_BYTES,
            _ => MAX_BYTES,
        }
    }

    fn analyse(&self, path: &Path, src: &[u8], deadline: Instant) -> Option<Vec<Match>> {
        let invalid = if self.language == Language::JavaScript {
            std::str::from_utf8(src).err().map(|e| e.valid_up_to())
        } else {
            None
        };
        // In PHP an identifier can contain any non-ASCII byte.
        let src = match self.language {
            Language::Php => decoded(src, '_'),
            Language::Ruby | Language::Rust => Cow::Borrowed(std::str::from_utf8(src).ok()?),
            _ => text(src),
        };
        let rel = path.to_str()?;
        let mut followed = Vec::new();
        let (roots, mut error) = match self.language {
            Language::Yaml => match matcher::yaml(&src, false) {
                Ok(roots) => (roots, None),
                Err(at) => (Vec::new(), Some(at)),
            },
            Language::Json => match matcher::json(&src) {
                Ok(root) => (vec![root], None),
                Err(at) => (Vec::new(), Some(at)),
            },
            Language::C => one(c::parse(&src, deadline)?),
            Language::Rust => return self.rust(path, &src, deadline),
            // Most files don't name anything that a policy is about.
            Language::Python
                if !matcher::relevant(
                    rules(Language::Python),
                    flows(Language::Python),
                    self.language,
                    &src,
                ) =>
            {
                (Vec::new(), None)
            }
            Language::Go
            | Language::Java
            | Language::JavaScript
            | Language::Kotlin
            | Language::Php
            | Language::Python
            | Language::Ruby => {
                let (root, error, program) = match self.language {
                    Language::Go => go::parse(&src, deadline)?,
                    Language::JavaScript => {
                        let ext = self.extension(path);
                        if invalid.is_none()
                            && !src.contains('\0')
                            && javascript::irrelevant(&src, ext, deadline)
                        {
                            return Some(Vec::new());
                        }
                        let (root, error, program) = javascript::parse(&src, ext, deadline)?;
                        (root, invalid.into_iter().chain(error).min(), program)
                    }
                    Language::Php => php::parse(&src, deadline)?,
                    Language::Python => python::parse(&src, deadline)?,
                    Language::Ruby => ruby::parse(&src, deadline)?,
                    _ => jvm::parse(&src, self.language, deadline)?,
                };
                followed = follow(self.language, &src, &root, &program, deadline)?;
                (vec![root], error)
            }
            Language::Docker => one(docker::parse(&src, false)?),
            Language::Bash => one(script(&src, deadline)?),
            Language::Terraform => {
                let mut parsed = hcl::parse(&src, false, deadline)?;
                // Like Opengrep, accept a file that ends before its last block does.
                if parsed.1.is_some() {
                    let closed = hcl::parse(&format!("{src}}}"), false, deadline)?;
                    if closed.1.is_none() {
                        parsed = closed;
                    }
                }
                // Every policy reads a `resource`; without one an error hides nothing.
                one((parsed.0, parsed.1.filter(|_| src.contains("resource"))))
            }
        };
        let mut found = search(rules(self.language), self.language, rel, &src, &roots)?;
        if self.language == Language::JavaScript {
            // The old structural provider located expressions without their template delimiters.
            found = found
                .into_iter()
                .map(|(start, end, rule)| {
                    let text = &src[start..end];
                    if text.starts_with("${") && text.ends_with('}') {
                        (start + 2, end - 1, rule)
                    } else {
                        (start, end, rule)
                    }
                })
                .collect();
        }
        found.extend(followed);
        if self.language == Language::Python {
            let valid = self.state.trees.is_some_and(|trees| {
                super::python::link(trees, &self.state.project, path, &src, deadline, &mut found)
            });
            if roots.is_empty() && !valid {
                error = self::error(&python::syntax(&src, deadline)?);
            }
        }
        Some(self.matches(path, &src, found, error))
    }
}

impl Format<'_> {
    fn extension<'p>(&self, path: &'p Path) -> &'p str {
        if let Some(ext) = self.state.scripts.get(path) {
            return ext;
        }
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        name.rsplit_once('.').map_or("", |(_, ext)| ext)
    }

    pub(super) fn matches(
        &self,
        path: &Path,
        src: &str,
        found: BTreeSet<(usize, usize, &str)>,
        error: Option<usize>,
    ) -> Vec<Match> {
        if found.is_empty() && error.is_none() {
            return Vec::new();
        }
        let lines: Vec<_> = memchr::memchr_iter(b'\n', src.as_bytes()).collect();
        let position = |at: usize| {
            let line = lines.partition_point(|end| *end < at);
            let start = line.checked_sub(1).map_or(0, |i| lines[i] + 1);
            let column = if matches!(
                self.language,
                Language::Php | Language::JavaScript | Language::Rust
            ) {
                at - start
            } else {
                src[start..at].chars().count()
            };
            (line + 1, column + 1)
        };
        if let Some(at) = error {
            let mut at = at.min(src.len());
            while !src.is_char_boundary(at) {
                at -= 1;
            }
            let line = position(at).0;
            let mut errors = self.state.errors.lock().unwrap();
            errors.push((path.to_owned(), line));
        }
        found
            .into_iter()
            .map(|(start, end, id)| {
                let (line, column) = position(start);
                let end = end.min(src.len());
                let rule = self.policies().iter().find(|p| **p == id).unwrap();
                Match {
                    start,
                    end,
                    rule,
                    line,
                    column,
                }
            })
            .collect()
    }
}

/// Parses a script, repairing valid syntax that the grammar rejects. Repairs keep every offset.
fn script(src: &str, deadline: Instant) -> Option<(matcher::Node, Option<usize>)> {
    static COMMENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[ \t]`#[^`\n]*`").unwrap());
    static CASE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?m)^[ \t]*[^\s()$`][^$`\n]*"\*"[^$`\n]*\)[ \t]*$"#).unwrap()
    });
    static NESTED: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\$\(\(([^()]*)\)[^()]+\)").unwrap());
    // The grammar reads past the backquote that ends an inline comment.
    let src = COMMENT.replace_all(src, |m: &Captures| " ".repeat(m[0].len()));
    let src = &src[..];
    let parsed = shell::parse(src, false, deadline)?;
    if parsed.1.is_none() {
        return Some(parsed);
    }
    // Two joined strings in a `case` pattern, which runs nothing.
    let case = |src: &str| {
        let word = |m: &Captures| {
            let text = m[0].trim_end();
            let start = text.len() - text.trim_start().len();
            let word = "x".repeat(text.len() - start - 1);
            format!("{}{word}{}", &text[..start], &m[0][text.len() - 1..])
        };
        CASE.is_match(src)
            .then(|| CASE.replace_all(src, word).into_owned())
    };
    // `$((a) b)` runs a subshell; it isn't arithmetic.
    let nested = |src: &str| {
        let open = |m: &Captures| {
            let inner = &m[1];
            let rest = &m[0][inner.len() + 4..];
            format!("$( {inner};{rest}")
        };
        NESTED
            .is_match(src)
            .then(|| NESTED.replace_all(src, open).into_owned())
    };
    type Fix<'a> = &'a dyn Fn(&str) -> Option<String>;
    let fixes: [Fix; 5] = [
        &super::implicit_for,
        &super::brace_words,
        &super::expansion_operands,
        &case,
        &nested,
    ];
    let fixed = fixes.iter().fold(None, |done: Option<String>, fix| {
        fix(done.as_deref().unwrap_or(src)).or(done)
    });
    let repaired = match fixed {
        Some(fixed) => Some(shell::parse(&fixed, false, deadline)?),
        None => None,
    };
    Some(repaired.filter(|r| r.1.is_none()).unwrap_or(parsed))
}

fn one((root, error): (matcher::Node, Option<usize>)) -> (Vec<matcher::Node>, Option<usize>) {
    (vec![root], error)
}

/// The source with each byte that isn't UTF-8 replaced, which keeps every offset.
fn text(src: &[u8]) -> Cow<'_, str> {
    decoded(src, '?')
}

fn decoded(src: &[u8], replacement: char) -> Cow<'_, str> {
    if let Ok(src) = std::str::from_utf8(src) {
        return Cow::Borrowed(src);
    }
    let mut out = String::with_capacity(src.len());
    for chunk in src.utf8_chunks() {
        out.push_str(chunk.valid());
        out.extend(chunk.invalid().iter().map(|_| replacement));
    }
    Cow::Owned(out)
}

/// A syntax tree shallow enough to walk recursively, or `None` past the deadline.
fn tree(
    src: &str,
    language: &tree_sitter::Language,
    deadline: Instant,
) -> Option<tree_sitter::Tree> {
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(language).ok()?;
    let mut cancel = |_: &tree_sitter::ParseState| {
        if Instant::now() >= deadline {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    };
    let tree = parser.parse_with_options(
        &mut |offset, _| &src.as_bytes()[offset..],
        None,
        Some(tree_sitter::ParseOptions::new().progress_callback(&mut cancel)),
    )?;
    let mut cursor = tree.walk();
    let mut depth = 0;
    loop {
        if cursor.goto_first_child() {
            depth += 1;
            if depth > 2000 {
                return None;
            }
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                drop(cursor);
                return Some(tree);
            }
            depth -= 1;
        }
    }
}

/// The offset of the first text the grammar couldn't read. Like Opengrep, input that only ends too
/// early is not an error.
pub(super) fn error(tree: &tree_sitter::Tree) -> Option<usize> {
    let mut n = tree.root_node();
    if !n.has_error() {
        return None;
    }
    while !n.is_error() {
        let mut cursor = n.walk();
        let Some(next) = n
            .children(&mut cursor)
            .find(|k| k.has_error() || k.is_missing())
        else {
            break;
        };
        n = next;
    }
    Some(n.start_byte())
}

#[cfg(test)]
fn found(name: &str, src: &str) -> (Vec<(&'static str, usize, usize)>, Option<usize>) {
    let state = State {
        scripts: [("script".into(), "sh")].into(),
        ..Default::default()
    };
    let formats = formats(&state);
    let path = Path::new(name);
    let format = formats.iter().find(|f| f.selects(path)).unwrap();
    let end = Instant::now() + std::time::Duration::from_secs(30);
    let rows = format.analyse(path, src.as_bytes(), end).unwrap();
    let error = state.errors.lock().unwrap().first().map(|e| e.1);
    let rows = rows.into_iter().map(|m| (m.rule, m.start, m.end));
    (rows.collect(), error)
}

/// Opengrep's own answers for awkward input, one file per line of `formats.tsv`: the name, the
/// source and its matches. `!` marks a file it couldn't parse.
#[test]
fn formats_match_recorded_opengrep_results() {
    let mut files = 0;
    for line in include_str!("formats.tsv").lines() {
        let [name, src, want] = line.split('\t').collect::<Vec<_>>()[..] else {
            panic!("{line}");
        };
        let src: String = serde_json::from_str(src).unwrap();
        let (rows, error) = found(name, &src);
        let rows: Vec<_> = rows
            .iter()
            .map(|(r, a, b)| format!("{r}:{a}:{b}"))
            .collect();
        let (failed, want) = want.strip_prefix('!').map_or((false, want), |w| (true, w));
        assert_eq!(rows.join(" "), want, "{name}: {src}");
        assert!(failed || error.is_none(), "{name}: {src}");
        files += 1;
    }
    assert!(files > 11400);
}

/// Opengrep misses these, or reads the lines after them as part of the same instruction.
#[test]
fn reads_files_opengrep_misreads() {
    let kube = "kube-configmap-mutable-version";
    let bom = "\u{feff}kind: ConfigMap\nimmutable: false\n";
    assert_eq!(found("a.yaml", bom), (vec![(kube, 3, 35)], None));
    let piped = "a <<EOF | curl x | sh\nb\nEOF\n";
    let rule = "shell-download-piped-to-shell";
    assert_eq!(found("a.sh", piped), (vec![(rule, 8, 21)], None));
    let add = "ADD [\"https://e/a\",\"/a\"]\nADD https://e/a /a\n";
    let rule = "docker-remote-add-checksum";
    assert_eq!(found("Dockerfile", add), (vec![(rule, 25, 43)], None));
    let rule = "docker-remote-http-add";
    for src in [
        "# x\n# escape = `\nENV A \\\nb\nADD http://e/a /a\n",
        "# escape=`\nENV A `\nb\nADD http://e/a /a\n",
        "CMD [\n  \"a\",\n  \"b\"\n]\nADD http://e/a /a\n",
    ] {
        let at = src.find("ADD").unwrap();
        let want = (vec![(rule, at, at + 17)], None);
        assert_eq!(found("Dockerfile", src), want, "{src}");
    }
    // A later resource survives a syntax error, which still leaves the file incomplete.
    let late = "x = = 1\nresource \"aws_s3_bucket\" \"a\" {\n  force_destroy = true\n}\n";
    let open = "resource \"aws_s3_bucket\" \"a\" {\n  force_destroy = true\n";
    let rule = "terraform-aws-s3-force-destroy";
    assert_eq!(found("a.tf", open), (vec![(rule, 0, 54)], None));
    let refs =
        format!("{open}}}\nlocals {{ refs = [rb.call, rb.dot, rb.def, rb.block, rb.symbol] }}\n");
    assert_eq!(found("a.tf", &refs), (vec![(rule, 0, 55)], None));
    assert_eq!(found("a.hcl", "a = = 1\n"), (vec![], None));
    let (rows, error) = found("a.tf", late);
    assert_eq!(rows, [("terraform-aws-s3-force-destroy", 8, 63)]);
    assert_eq!(error, Some(1));
}

#[test]
fn joined_lines_and_hostile_input_stay_complete() {
    // The grammar joins the lines after a pipeline of three commands when a list follows.
    let src = "a | b | c\ncurl -k x\nd && e\n";
    let rule = "shell-tls-verification-disabled";
    assert_eq!(found("a.sh", src), (vec![(rule, 10, 19)], None));
    let src = "a=$(b) 2>/dev/null; curl -k x\na=1 > b\ncurl -k x\n";
    assert_eq!(
        found("a.sh", src),
        (vec![(rule, 20, 29), (rule, 38, 47)], None)
    );
    for (src, at) in [
        ("for url do\n  curl -k x\ndone\n", 13),
        ("echo \"${v:-<unset>}\" \"${w%;}\"\ncurl -k x\n", 30),
        ("{{,us-}ascii,arabic}\ncurl -k x\n", 21),
        (
            "case $a in\n *\"b (c) \"*\" d.\")\n  curl -k x;;\nesac\n",
            31,
        ),
        ("a $((b -p $* >/dev/null) 2>&1) | c\ncurl -k x\n", 35),
        ("a \\\n  b `# it's c` \\\n  c\ncurl -k x\n", 25),
    ] {
        assert_eq!(
            found("a.sh", src),
            (vec![(rule, at, at + 9)], None),
            "{src}"
        );
        let broken = src.replace("k x", "k x )");
        assert!(found("a.sh", &broken).1.is_some(), "{broken}");
    }
    assert_eq!(found("script", "curl -k x\n").0, [(rule, 0, 9)]);
    assert_eq!(text(b"a\xe9\xffb"), "a??b");

    let state = State::default();
    let formats = formats(&state);
    let run = |name: &str, src: &str| {
        let format = formats.iter().find(|f| f.selects(Path::new(name))).unwrap();
        let end = Instant::now() + std::time::Duration::from_secs(5);
        format.analyse(Path::new(name), src.as_bytes(), end)
    };
    // Repeated keys multiply the ways to match, and deep nesting the stack.
    let pod = "kind: Pod\nspec: {securityContext: {runAsNonRoot: true}, volumes: [a]}\n";
    assert!(run("a.yaml", &pod.repeat(6000)).is_none());
    assert!(
        run(
            "a.sh",
            &format!("{}a{}", "$(".repeat(100_000), ")".repeat(100_000))
        )
        .is_none()
    );
    // Uses of a variable repeat the string it holds, and branches copy every variable.
    let long = format!(
        "void f() {{ char *a = \"{}\"; {} }}",
        "x".repeat(400_000),
        "g(a);".repeat(90_000)
    );
    assert!(run("a.c", &long).is_none());
    let nested = format!(
        "void f() {{ {}x{}; }}",
        "(".repeat(200_000),
        ")".repeat(200_000)
    );
    assert!(run("a.c", &nested).is_none());
    let vars: String = (0..15_000).map(|i| format!("char *v{i} = \"\";")).collect();
    let start = Instant::now();
    run(
        "a.c",
        &format!("void f() {{ {vars} {} }}", "if (z) { g(); }".repeat(25_000)),
    );
    assert!(start.elapsed().as_secs() < 20);
}

#[test]
fn hostile_jvm_input_stays_bounded() {
    let check = || {
        let state = State::default();
        let formats = formats(&state);
        let run = |name: &str, src: &str| {
            let format = formats.iter().find(|f| f.selects(Path::new(name))).unwrap();
            let start = Instant::now();
            let end = start + std::time::Duration::from_secs(5);
            let found = format.analyse(Path::new(name), src.as_bytes(), end);
            assert!(start.elapsed().as_secs() < 20);
            found
        };
        let nest = |open: &str, close: &str, n| format!("{}x{}", open.repeat(n), close.repeat(n));
        let java = |body: &str| format!("class A {{ void f() {{ {body} }} }}");
        assert!(run("a.java", &java(&nest("g(() -> ", ");", 50_000))).is_none());
        assert!(run("a.kt", &nest("g { ", "}", 50_000)).is_none());
        // As deep as a file may go.
        for (open, close, n) in [("g(", ")", 900), ("(", ")", 1900), ("g(() -> ", ")", 600)] {
            run("a.java", &java(&format!("a = {};", nest(open, close, n))));
        }
        for (open, close, n) in [("g(", ")", 450), ("g { ", " }", 300), ("a + (", ")", 900)] {
            run("a.kt", &nest(open, close, n));
        }
        let vars: String = (0..12_000)
            .map(|i| format!("String v{i} = \"\";"))
            .collect();
        let loops = "while (z) { v1 = v2; }".repeat(25_000);
        let nested = format!("{}g(v1);{}", "for (;;) { ".repeat(300), "}".repeat(300));
        for body in [
            format!("{vars}{loops}"),
            format!("{vars}{nested}"),
            format!(
                "String a = \"{}\"; {}",
                "x".repeat(90),
                "g(a);".repeat(150_000)
            ),
            format!("String a = \"a\"{};", " + \"b\"".repeat(1900)),
            format!("{} {{ }}", "if (z) { g(); } else ".repeat(1800)),
        ] {
            run("a.java", &java(&body));
        }
        // Untrusted values through calls, lambdas and loops that multiply the ways to follow them.
        let source = "String x = request.getParameter(\"a\");";
        let calls = |i: usize| -> String {
            let call = |j| format!("s{j} = f{j}(s{i}, x); r.exec(s{j});");
            (0..40).filter(|j| *j != i).map(call).collect()
        };
        let all: String = (0..40)
            .map(|i| {
                format!(
                    "String f{i}(String a, String b) {{ {source} {} }}",
                    calls(i)
                )
            })
            .collect();
        run("a.java", &format!("class A {{ {all} }}"));
        for (open, close, n) in [
            ("x.map(y -> { r.exec(x); x += y; ", "});", 200),
            ("try { x = g(x); ", "} catch (E e) { r.exec(x); }", 300),
            ("for (;;) { x += y; y = x; ", "}", 300),
            ("if (al.contains(x)) { r.exec(x); ", "}", 300),
        ] {
            let body = format!("{source}{}{}", open.repeat(n), close.repeat(n));
            run("a.java", &java(&body));
        }
        for body in [
            "x = x + y; r.exec(x);".repeat(10_000),
            format!("r.exec(x{});", ".append(x)".repeat(900)),
            format!("r.exec(x{});", " + x".repeat(1900)),
            (0..4_000)
                .map(|i| format!("String v{i} = x; r.exec(v{i});"))
                .collect(),
            // Values that hold themselves double in size.
            (0..4_000)
                .map(|i| format!("x.a{i}.b = x; if (z) {{ r.exec(x.a{i}); }}"))
                .collect(),
            "x.a = y; y.b = x;".repeat(2_000),
            format!(
                "{vars}{}",
                "if (z) { v1 = x; } else { v2 = x; }".repeat(5_000)
            ),
            format!(
                "{vars}{}{}",
                "try { v1 = g(x);".repeat(300),
                "} catch (E e) { v2 = x; }".repeat(300)
            ),
        ] {
            run("a.java", &java(&format!("{source}{body}")));
        }
        let twice = "X g(X a) { X b = new X(); b.c = a; b.d = a; return b; }";
        let body = format!("{source}{}", "x = g(x);".repeat(500));
        run(
            "a.java",
            &format!("class A {{ {twice} void f() {{ {body} }} }}"),
        );
    };
    // Half of what a scan gives its threads.
    std::thread::Builder::new()
        .stack_size(crate::scanners::providers::STACK / 2)
        .spawn(check)
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn reads_valid_syntax_the_jvm_grammars_reject() {
    let rule = "jvm-weak-hash";
    let hash = "MessageDigest.getInstance(\"MD5\")";
    for (name, src) in [
        (
            "a.java",
            "class A {\n  void f(@N String @N ... a) { # ; }\n}\n",
        ),
        (
            "a.kt",
            "val a = when {\n  b -> 1\n  else if c -> # \n  else -> 2\n}\n",
        ),
        (
            "a.kt",
            "class A(private inline val a: () -> B) {\n  val b = #\n}\n",
        ),
    ] {
        let at = src.find('#').unwrap();
        let src = src.replace('#', hash);
        let want = (vec![(rule, at, at + hash.len())], None);
        assert_eq!(found(name, &src), want, "{src}");
    }
    for (name, src) in [
        ("a.java", "class A {\n  void f() { g(; }\n}\n"),
        ("a.kt", "fun f() {\n  g(\n"),
    ] {
        assert!(found(name, src).1.is_some(), "{src}");
    }
}

/// Opengrep leaves these C files incomplete, though it reads every call that a policy names.
#[test]
fn c_errors_are_gaps_only_around_policy_calls() {
    let rule = "c-gets";
    for (src, error) in [
        ("EXPORT int f(char *b) {\n  gets(b);\n}\n", None),
        ("int WINAPI f(_In_ int i) {\n  gets(b);\n}\n", None),
    ] {
        let at = src.find("gets").unwrap();
        assert_eq!(
            found("a.c", src),
            (vec![(rule, at, at + 7)], error),
            "{src}"
        );
    }
    for src in [
        "void f(void) {\n  gets(b;\n}\n",
        "void f(void) {\n  gets(b);\n  return 0 0;\n}\n",
        "static int a[] = { 1, 2\n\nvoid f(void)\n{\n    gets(b);\n}\n",
        "void f(void) {\n  M(gets(b))\n  int x;\n}\n",
        "EXPORT(\nvoid f(void) { if (access(p, 1) { open(p, 1); } }\n",
    ] {
        assert!(found("a.c", src).1.is_some(), "{src}");
    }
}

#[test]
fn hostile_go_input_stays_bounded() {
    let check = || {
        let state = State::default();
        let formats = formats(&state);
        let format = formats.iter().find(|f| f.selects(Path::new("a.go")));
        let run = |body: &str| {
            let start = Instant::now();
            let end = start + std::time::Duration::from_secs(5);
            let source = "x := r.FormValue(\"a\")";
            let src = format!("package a\nfunc f(r *http.Request) {{\n{source}\n{body}\n}}\n");
            let found = format
                .unwrap()
                .analyse(Path::new("a.go"), src.as_bytes(), end);
            assert!(start.elapsed().as_secs() < 20);
            found
        };
        let nest = |open: &str, close: &str, n| format!("{}{}", open.repeat(n), close.repeat(n));
        assert!(run(&nest("g(", ")", 50_000)).is_none());
        for (open, close, n) in [
            ("g(func() { x = g(x); exec.Command(x); ", "})", 200),
            (
                "func() { x = g(x) }(); func(y string) { exec.Command(y); ",
                "}(x)",
                200,
            ),
            ("for { x += y; y = x; ", "}", 300),
            ("if slices.Contains(l, x) { exec.Command(x); ", "}", 300),
            ("switch { case z: x = y; y = g(x); ", "}", 300),
            ("a: for { x += y; goto a; ", "}", 200),
        ] {
            run(&nest(open, close, n));
        }
        run(&format!("x = {}", nest("(", ")", 900)));
        run(&format!("x = a{}", " + x".repeat(1900)));
        run(&format!("x = \"a\"{}", " + \"b\"".repeat(1900)));
        let vars: String = (0..6_000).map(|i| format!("v{i} := x\n")).collect();
        for body in [
            "x = x + y; exec.Command(x)\n".repeat(10_000),
            "x, y = y, x\n".repeat(10_000),
            "json.Unmarshal(x, &y); json.Unmarshal(y, &x)\n".repeat(5_000),
            "s.WriteString(x); exec.Command(s)\n".repeat(5_000),
            "x.a = y; y.b = x\n".repeat(2_000),
            "if !slices.Contains(l, x) { return }\n".repeat(2_000),
            "goto a; a: x = g(x)\n".repeat(2_000),
            format!(
                "{vars}{}",
                "if z { v1 = x } else { v2 = x }\n".repeat(5_000)
            ),
            "x = T{a: x, b: []string{x}}\n".repeat(5_000),
        ] {
            run(&body);
        }
        let calls = |i: usize| -> String {
            let call = |j| format!("s{j} := f{j}(s{i}, x); exec.Command(s{j})\n");
            (0..40).filter(|j| *j != i).map(call).collect()
        };
        let all: String = (0..40)
            .map(|i| {
                format!(
                    "}}\nfunc f{i}(a, b string) string {{\n{}\nreturn a",
                    calls(i)
                )
            })
            .collect();
        run(&all);
    };
    std::thread::scope(|s| {
        let builder = std::thread::Builder::new().stack_size(crate::scanners::providers::STACK);
        builder.spawn_scoped(s, check).unwrap();
    });
}

#[test]
fn python_screen_and_type_defaults_preserve_parse_errors() {
    let rule = "python-weak-hash";
    // A type parameter with a default, which the grammar doesn't know.
    let src = "import hashlib\nclass A[T: B[str] = B[str]](C):\n    hashlib.md5(x)\n";
    let at = src.find("hashlib.md5").unwrap();
    assert_eq!(found("a.py", src), (vec![(rule, at, at + 14)], None));
    assert!(found("a.py", "def f(\n    g(1)\n").1.is_some());
    let bad = src.replace("= B[str]", "=");
    assert!(found("a.py", &bad).1.is_some());
    assert!(
        found("a.py", "import hashlib\ndef f(\n    hashlib.md5(x)\n")
            .1
            .is_some()
    );
    // The words can come from a module, a wildcard or an alias.
    for src in [
        "from hashlib import md5 as h\nh(x)\n",
        "from hashlib import *\nmd5(x)\n",
        "import hashlib as h\nh.md5(x)\n",
    ] {
        assert_eq!(found("a.py", src).0.len(), 1, "{src}");
    }
}

#[test]
fn php_recovers_contextual_keywords_at_original_offsets() {
    let heredoc = format!(
        "<?php foo(<<<TXT\n    <?php\n\n    /**\n{}     */\n    $i;\n\n    TXT); md5($x);",
        "     * A line of documentation inside a heredoc.\n".repeat(32)
    );
    for src in [
        "<?php function readonly($x){md5($x);}",
        "<?php report(list: md5($x));",
        r"<?php return Validation\string(md5($x));",
        r#"<?php echo "$x->class\n$x"; md5($x);"#,
        &heredoc,
    ] {
        let start = src.find("md5(").unwrap();
        assert_eq!(
            found("a.php", src),
            (vec![("php-weak-hash", start, start + 7)], None)
        );
        let broken = format!("{src}\nfunction unfinished(");
        assert!(found("a.php", &broken).1.is_some());
    }
    assert_eq!(
        found("a.php", "<?php md5($x);\0"),
        (vec![("php-weak-hash", 6, 13)], Some(1))
    );
}

#[test]
fn ruby_partial_trees_keep_findings_and_parse_errors() {
    assert_eq!(
        found("input.rb", "eval(params[:q]); def broken("),
        (vec![("ruby-code-injection", 5, 15)], Some(1))
    );
    for src in ["foo(:☠)", "a.b /\n c.d"] {
        assert_eq!(found("input.rb", src), (vec![], None));
    }
}

#[test]
fn hostile_python_input_stays_bounded() {
    let check = || {
        let state = State::default();
        let formats = formats(&state);
        let format = formats.iter().find(|f| f.selects(Path::new("a.py")));
        let run = |name: &str, body: &str| {
            let start = Instant::now();
            let end = start + std::time::Duration::from_secs(5);
            let source = "from flask import request\nx = request.args\n";
            let src = format!("{source}{body}\n");
            let found = format
                .unwrap()
                .analyse(Path::new("a.py"), src.as_bytes(), end);
            println!("{name}: {:?} {}", start.elapsed(), found.is_some());
            assert!(start.elapsed().as_secs() < 20, "{name}");
            found
        };
        let nest = |open: &str, close: &str, n| format!("{}{}", open.repeat(n), close.repeat(n));
        assert!(run("calls", &nest("eval(", ")", 50_000)).is_none());
        let deep = |line: &str, n: usize| -> String {
            (0..n)
                .map(|i| format!("{}{line}\n", " ".repeat(i)))
                .collect()
        };
        let end = |body: String, n: usize| format!("{body}{}eval(x)", " ".repeat(n));
        for (name, line, n) in [
            ("def", "def f(y): eval(x); x = g(x)\n", 0),
            ("defs", "def f(y):", 90),
            ("for", "for y in x:", 90),
            ("while", "while x:", 90),
            ("if", "if x in l:", 90),
            ("try", "try:", 0),
        ] {
            if n == 0 {
                run(name, &line.repeat(2_000));
            } else {
                run(name, &end(deep(line, n), n));
            }
        }
        // Each level sets, calls and catches.
        let levels = |open: &str, close: &str, n: usize| {
            let pad = |i: usize| " ".repeat(i);
            let down: String = (0..n)
                .map(|i| format!("{0}{open}\n{0} x = g(x); eval(x)\n", pad(i)))
                .collect();
            let up: String = (0..n)
                .rev()
                .filter(|_| !close.is_empty())
                .map(|i| format!("{0}{close}\n{0} x = g(y)\n", pad(i)))
                .collect();
            format!("{down}{up}")
        };
        run("nested def", &levels("def f(x):", "", 90));
        run("nested for", &levels("for y in x:", "", 90));
        run("nested if", &levels("if x in l:", "else:", 90));
        run("nested try", &levels("try:", "except E:", 90));
        run("nested with", &levels("with x as y:", "", 90));
        run(
            "lambdas",
            &format!("x = {}x{}", "(lambda x: g(".repeat(90), "))(x)".repeat(90)),
        );
        run(
            "lists",
            &format!("x = {}x{}", "[y for y in ".repeat(90), "]".repeat(90)),
        );
        run(
            "dicts",
            &format!("x = {}x{}", "{\"a\": ".repeat(90), "}".repeat(90)),
        );
        run("parentheses", &format!("x = {}", nest("(", ")", 190)));
        run("sum", &format!("x = a{}", " + x".repeat(1900)));
        run("strings", &format!("x = \"a\"{}", " + \"b\"".repeat(1900)));
        run("percent", &format!("x = \"a\"{}", " % x".repeat(1900)));
        run("and", &format!("x = a{}", " and x".repeat(1900)));
        run("dots", &format!("x = [*a{}]", ".b".repeat(1900)));
        run(
            "keywords",
            &format!("jwt.encode({}key=\"k\")", "key=x, ".repeat(3_000)),
        );
        let vars: String = (0..6_000).map(|i| format!("v{i} = x\n")).collect();
        for (name, body) in [
            ("assign", "x = x + y; eval(x)\n".repeat(10_000)),
            ("swap", "x, y = y, x\n".repeat(10_000)),
            (
                "append",
                "x.append(y); y.append(x); eval(x)\n".repeat(5_000),
            ),
            ("parts", "x.a = y; y.b = x\n".repeat(2_000)),
            ("guards", "if x not in l: raise E\n".repeat(2_000)),
            (
                "branches",
                format!("{vars}{}", "if z: v1 = x\nelse: v2 = x\n".repeat(5_000)),
            ),
            ("records", "x = {\"a\": x, \"b\": [x]}\n".repeat(5_000)),
            (
                "imports",
                (0..60)
                    .map(|i| format!("from a{i} import *\n"))
                    .collect::<String>()
                    + &"y = b.c(x)\n".repeat(3_000),
            ),
            (
                "aliases",
                "import a as b\n".repeat(3_000) + &"b.c(x)\n".repeat(3_000),
            ),
            (
                "throws",
                format!("try:\n{}except E: eval(x)\n", " v = g(x)\n".repeat(5_000)),
            ),
            ("loops", "for y in x: x = [y for y in x]\n".repeat(3_000)),
        ] {
            run(name, &body);
        }
        let many = |receiver: &str, define: &str, pad: &str| -> String {
            let calls = |i: usize| -> String {
                let call = |j| format!("{pad}    s{j} = {receiver}f{j}(s{i}, x); eval(s{j})\n");
                (0..40).filter(|j| *j != i).map(call).collect()
            };
            let one = |i| {
                format!(
                    "{pad}def f{i}({define}a, b):\n{}{pad}    return a\n",
                    calls(i)
                )
            };
            (0..40).map(one).collect()
        };
        run("functions", &many("", "", ""));
        run(
            "methods",
            &format!("class T:\n{}", many("self.", "self, ", " ")),
        );
        let inside = "self.a.b.f(x); self.c = self.a; self.a[x] = self.c\n        ".repeat(50);
        run(
            "fields",
            &format!("class T:\n    def f(self, x):\n        {inside}eval(self.a)"),
        );
    };
    std::thread::scope(|s| {
        let builder = std::thread::Builder::new().stack_size(crate::scanners::providers::STACK);
        builder.spawn_scoped(s, check).unwrap();
    });
}
