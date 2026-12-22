//! authhelper add-on 0.44.0 (Apache-2.0): the `AuthUtils` / commonlib pieces its passive rules
//! share, plus the Java library behaviour they rely on.

pub(super) mod json;

use super::cache_control::{is_css, is_image};
use super::debug_errors::{is_font, is_java_script};
use crate::web::pscan::scan::{
    DEFAULT_HISTORY_TYPES, HttpMessage, TYPE_AUTHENTICATION, TYPE_PROXIED, TYPE_SPIDER,
    TYPE_SPIDER_AJAX, TYPE_ZAP_USER,
};

#[allow(clippy::duplicate_mod)]
#[path = "../../jericho/chars.rs"]
mod chars;

/// `ExtensionAuthhelper.HISTORY_TYPES_SET`.
pub(super) const HISTORY_TYPES: [i32; 5] = [
    TYPE_PROXIED,
    TYPE_ZAP_USER,
    TYPE_SPIDER,
    TYPE_SPIDER_AJAX,
    TYPE_AUTHENTICATION,
];

/// `HISTORY_TYPES_SET` plus the types `AntiCsrfDetectScanner` registers tokens for.
pub(super) fn applies_with_anti_csrf(history_type: i32) -> bool {
    HISTORY_TYPES.contains(&history_type) || DEFAULT_HISTORY_TYPES.contains(&history_type)
}

/// commonlib 1.44 `AuthConstants`.
pub(super) const LOGIN_INDICATORS: [&str; 5] =
    ["login", "signin", "sign-in", "inloggen", "accueil"];
pub(super) const REGISTRATION_INDICATORS: [&str; 3] = ["register", "signup", "sign-up"];

/// `AuthUtils.isRelevantToAuth`.
pub(super) fn is_relevant_to_auth(msg: &HttpMessage) -> bool {
    !(is_image(msg) || is_font(msg) || is_css(msg) || is_java_script(msg))
}

/// `String.regionMatches(true, ...)` per UTF-16 unit (JDK 17 `StringUTF16.regionMatchesCI`).
fn unit_eq_ci(a: u16, b: u16) -> bool {
    let (ua, ub) = (chars::to_upper(a), chars::to_upper(b));
    a == b || ua == ub || chars::to_lower(ua) == chars::to_lower(ub)
}

/// `Strings.CI.endsWith(s, suffix)`.
pub(super) fn ends_with_ignore_case(s: &str, suffix: &str) -> bool {
    let (s, suffix): (Vec<u16>, Vec<u16>) =
        (s.encode_utf16().collect(), suffix.encode_utf16().collect());
    s.len() >= suffix.len()
        && s[s.len() - suffix.len()..]
            .iter()
            .zip(&suffix)
            .all(|(&a, &b)| unit_eq_ci(a, b))
}

/// `URLEncoder.encode(s, UTF-8)` for a string without lone surrogates.
pub(super) fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-' | b'*' | b'_' => {
                out.push(char::from(b))
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// The iteration order of `new HashSet<>(map.keySet())` for a `HashMap<String, _>` filled by
/// `put` without removals: `keys` in first-insertion order. `None` when a bucket could have been
/// treeified (9 or more keys in one bucket), whose order this does not model.
pub(super) fn hash_set_order<'a>(keys: &[&'a str]) -> Option<Vec<&'a str>> {
    // `new HashMap<>(max((int) (n / .75f) + 1, 16))`: a power of two at least that big. Keys that
    // share one of its buckets shared a bucket of the (smaller or equal) source table too, where
    // they kept their insertion order through resizes.
    let capacity = ((keys.len() as f32 / 0.75) as usize + 1)
        .max(16)
        .next_power_of_two();
    let hashes: Vec<i32> = keys
        .iter()
        .map(|k| crate::web::pscan::alert::string_hash(k))
        .collect();
    let order = table_order(&hashes, capacity)?;
    Some(order.into_iter().map(|i| keys[i]).collect())
}

/// The iteration order of a default-constructed `HashMap` / `HashSet` filled by `put` / `add`
/// without removals, as indexes into `hashes` (the `hashCode`s of its distinct keys in
/// first-insertion order). `None` when a bucket could have been treeified, or resized early
/// instead (9 or more keys in one bucket), whose order this does not model.
pub(super) fn hash_map_order(hashes: &[i32]) -> Option<Vec<usize>> {
    // Doubles from 16 buckets whenever the size passes 3/4 of the table.
    let mut capacity = 16;
    while hashes.len() > capacity / 4 * 3 {
        capacity *= 2;
    }
    table_order(hashes, capacity)
}

fn table_order(hashes: &[i32], capacity: usize) -> Option<Vec<usize>> {
    let spread: Vec<usize> = hashes
        .iter()
        .map(|&h| {
            let h = h as u32;
            (h ^ (h >> 16)) as usize
        })
        .collect();
    // Every table either map had was 16..=capacity buckets wide.
    let mut width = 16;
    while width <= capacity {
        let mut counts = std::collections::HashMap::new();
        for h in &spread {
            *counts.entry(h & (width - 1)).or_insert(0) += 1;
        }
        // ponytail: treeified bins are left unsupported; model `TreeNode` order if they occur.
        if counts.values().any(|&c| c >= 9) {
            return None;
        }
        width *= 2;
    }
    let mut ordered: Vec<(usize, usize)> = spread
        .iter()
        .enumerate()
        .map(|(i, h)| (h & (capacity - 1), i))
        .collect();
    ordered.sort_unstable();
    Some(ordered.into_iter().map(|(_, i)| i).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn java_helpers() {
        assert_eq!(url_encode("a b+é~*"), "a+b%2B%C3%A9%7E*");
        assert!(ends_with_ignore_case("x?WSDL", "?wsdl"));
        assert!(ends_with_ignore_case("x?w\u{17f}dl", "?wsdl"));
        assert!(!ends_with_ignore_case("wsdl", "?wsdl"));
        // ZAP 2.17's JVM: `new HashSet<>(map.keySet())` after `put`s in this order.
        assert_eq!(
            hash_set_order(&["b", "a", "BB", "Aa"]),
            Some(vec!["BB", "Aa", "a", "b"])
        );
        let keys = [
            "tok%2Bx",
            "zz",
            "abc123def456",
            "Q",
            "q",
            "p",
            "x+y",
            "%C3%A9",
        ];
        assert_eq!(
            hash_set_order(&keys),
            Some(vec![
                "zz",
                "p",
                "tok%2Bx",
                "Q",
                "q",
                "%C3%A9",
                "abc123def456",
                "x+y"
            ])
        );
    }
}
