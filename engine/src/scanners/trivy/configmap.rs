use anyhow::{Context, Result, ensure};
use regex::{Regex, RegexSet};
use serde_json::Value;
use std::{collections::BTreeSet, sync::LazyLock};

static SECRET_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new("(?i)pass|pword|secret|aws_access_key_id|pswrd|token|pwd").unwrap()
});
static ASSIGNMENTS: LazyLock<RegexSet> = LazyLock::new(|| {
    RegexSet::new(
        [
            "pass",
            "password",
            "passwd",
            "passwrd",
            "passphrase",
            "secret",
            "clientsecret",
            "appsecret",
            "secretkey",
            "pword",
            "pswrd",
            "pwd",
            "token",
            "aws_access_key_id",
        ]
        .map(|word| format!("(?i){word}$")),
    )
    .unwrap()
});
static DEFAULT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:\$\{[a-zA-Z_][a-zA-Z_0-9]*(?::?[-=]|:))+([^}]*)\}").unwrap());
static PERSONAL_KEY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new("(?i)username|email|key|phone|iban").unwrap());
static PERSONAL_FIELD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:username|email|key|phone|iban)[ \t\r\x0c]*[:=]").unwrap());
static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?-u:[\w.-]@(?:(?:[a-zA-Z0-9-]+\.)+|\[(?:[0-9]{1,3}\.){3})(?:[a-zA-Z]{2}|[0-9]))")
        .unwrap()
});
static IDENTIFIER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Z0-9<]{3,20}$|[A-Z]{2}[- ]?[0-9]{2}[- ]?(?:[A-Z0-9]{3,5}[- ]?){2}[A-Z0-9]")
        .unwrap()
});
static SENSITIVE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i:sha1|md5)|[^.](?-u:\b[A-Z]{2}[0-9]{2}(?: ?[0-9]{4}){4} ?[0-9]{0,2}\b)")
        .unwrap()
});

fn literal(value: &str) -> bool {
    let value = value.trim_start();
    let reference = value.strip_prefix('"').unwrap_or(value);
    if !["${", "$(", "{{"]
        .iter()
        .any(|prefix| reference.starts_with(prefix))
    {
        return !value.is_empty();
    }
    DEFAULT.captures(reference).is_some_and(|captures| {
        let default = captures[1].trim_matches([' ', '\'', '"']);
        !default.is_empty() && !default.starts_with(['-', '+', '?', '=', '$'])
    })
}

fn secret_assignment(line: &str) -> Option<&str> {
    let key = line.split_once([':', '='])?.0;
    if key.is_empty() || !SECRET_KEY.is_match(line) {
        return None;
    }
    // Trivy checks the first assignment per spelling, not just the first delimiter in a URL.
    let mut seen = 0u16;
    let mut start = 0;
    for (offset, _) in line.match_indices([':', '=']) {
        let field = line[start..offset].trim_end_matches([' ', '\t', '\r', '\x0c']);
        start = offset + 1;
        let previous = seen;
        for index in ASSIGNMENTS.matches(field) {
            seen |= 1 << index;
        }
        if seen != previous && literal(&line[start..]) {
            return Some(key.trim());
        }
    }
    None
}

pub(super) fn checks(doc: &Value, source: bool) -> Result<[(u16, BTreeSet<&str>); 2]> {
    let mut secrets = BTreeSet::new();
    let mut sensitive = BTreeSet::new();
    if let Some(data) = doc.get("data").filter(|data| !data.is_null()) {
        let data = data.as_object().context("invalid ConfigMap data")?;
        for (key, value) in data {
            if source && key == "__defsec_metadata" {
                continue;
            }
            let key = key.as_str();
            let value = value.as_str().context("invalid ConfigMap value")?;
            if SECRET_KEY.is_match(key) {
                secrets.insert(key);
            }
            if PERSONAL_KEY.is_match(key) || SENSITIVE.is_match(key) || EMAIL.is_match(key) {
                sensitive.insert(key);
            }
            for (index, line) in value.split('\n').enumerate() {
                if let Some(name) = secret_assignment(line) {
                    secrets.insert(name);
                }
                if let Some((name, _)) = line.split_once(':').or_else(|| line.split_once('='))
                    && (PERSONAL_FIELD.is_match(line)
                        || EMAIL.is_match(line)
                        || SENSITIVE.is_match(line))
                {
                    sensitive.insert(name);
                }
                // The pinned policy uses the line index as the colon-separated field index too.
                if let Some(field) = line.split(':').nth(index)
                    && (EMAIL.is_match(field) || IDENTIFIER.is_match(field))
                {
                    sensitive.insert(key);
                }
                ensure!(secrets.len() + sensitive.len() <= 8192);
            }
        }
    }
    Ok([(109, secrets), (1010, sensitive)])
}
