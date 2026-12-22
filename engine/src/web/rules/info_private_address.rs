//! 2 `InfoPrivateAddressDisclosureScanRule`.

use super::params::{is_boundary, is_digit, tag};
use crate::web::jericho::Source;
use crate::web::pscan::alert::{CONFIDENCE_MEDIUM, RISK_LOW, eq_ignore_case};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{
    AlertThreshold, HttpMessage, PassiveScanRule, RuleError, ScanContext,
};
use std::collections::BTreeMap;

const PREFIX: &str = "pscanrules.infoprivateaddressdisclosure.";

#[derive(Default)]
pub struct InfoPrivateAddressDisclosure;

impl PassiveScanRule for InfoPrivateAddressDisclosure {
    fn plugin_id(&self) -> i32 {
        2
    }
    fn name(&self) -> String {
        messages::string(&format!("{PREFIX}name"))
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        tag::map(&[
            tag::OWASP_2025_A01,
            tag::OWASP_2021_A01,
            tag::OWASP_2017_A03,
            tag::PENTEST,
            tag::QA_STD,
        ])
    }
    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
        _source: &Source,
    ) -> Result<(), RuleError> {
        if !msg.response_header.is_text() {
            return Ok(());
        }
        let host = msg.request_header.host_name();
        let body: Vec<u16> = msg.response_body.to_string()?.encode_utf16().collect();
        let mut found = String::new();
        let mut first = None;
        let mut from = 0;
        while let Some((start, group1_end, end)) = find(&body, from) {
            from = end;
            let group1 = String::from_utf16_lossy(&body[start..group1_end]);
            if cx.alert_threshold() != AlertThreshold::Low
                && host.is_some_and(|h| eq_ignore_case(&group1, h))
            {
                continue;
            }
            let group = String::from_utf16_lossy(&body[start..end]);
            found.push_str(&group);
            found.push('\n');
            first.get_or_insert(group);
        }
        if found.is_empty() {
            return Ok(());
        }
        cx.raise(
            cx.new_alert()
                .set_risk(RISK_LOW)
                .set_confidence(CONFIDENCE_MEDIUM)
                .set_description(messages::string(&format!("{PREFIX}desc")))
                .set_other_info(found)
                .set_solution(messages::string(&format!("{PREFIX}soln")))
                .set_reference(messages::string(&format!("{PREFIX}refs")))
                .set_evidence(first.unwrap_or_default())
                .set_cwe_id(497)
                .set_wasc_id(13),
        )
    }
}

/// One element of `patternPrivateIP`'s alternatives.
#[derive(Clone, Copy)]
enum P {
    Lit(&'static str),
    /// `(25[0-5]|2[0-4]\d|[01]?\d{1,2})`
    Octet,
    /// `(3[01]|2\d|1[6-9])`
    Second172,
    /// `(?<!\d\.)`
    NotAfterDottedNumber,
    /// `\b`
    Boundary,
    /// `(?!<sep>\d)`
    NotBefore(u16),
}

use P::{Boundary as B, Lit, NotAfterDottedNumber as NB, NotBefore, Octet as O, Second172};
const DOT: P = NotBefore(b'.' as u16);
const DASH: P = NotBefore(b'-' as u16);

/// The six alternatives of group 1, in order.
const ALTERNATIVES: [&[P]; 6] = [
    &[NB, B, Lit("10."), O, Lit("."), O, Lit("."), O, B, DOT],
    &[
        NB,
        B,
        Lit("172."),
        Second172,
        Lit("."),
        O,
        Lit("."),
        O,
        B,
        DOT,
    ],
    &[NB, B, Lit("192.168."), O, Lit("."), O, B, DOT],
    &[B, Lit("ip-10-"), O, Lit("-"), O, Lit("-"), O, B, DOT],
    &[
        B,
        Lit("ip-172-"),
        Second172,
        Lit("-"),
        O,
        Lit("-"),
        O,
        B,
        DASH,
    ],
    &[B, Lit("ip-192-168-"), O, Lit("-"), O, B, DASH],
];

fn digit_at(t: &[u16], i: usize) -> bool {
    t.get(i).is_some_and(|&u| is_digit(u))
}

fn unit_at(t: &[u16], i: usize, c: u8) -> bool {
    t.get(i) == Some(&u16::from(c))
}

fn in_range(t: &[u16], i: usize, lo: u8, hi: u8) -> bool {
    t.get(i)
        .is_some_and(|&u| (u16::from(lo)..=u16::from(hi)).contains(&u))
}

/// The ends `REGULAR_IP_OCTET` can match at `p`, in backtracking order.
fn octet_ends(t: &[u16], p: usize) -> Vec<usize> {
    let mut ends = Vec::new();
    if unit_at(t, p, b'2') && unit_at(t, p + 1, b'5') && in_range(t, p + 2, b'0', b'5') {
        ends.push(p + 3);
    }
    if unit_at(t, p, b'2') && in_range(t, p + 1, b'0', b'4') && digit_at(t, p + 2) {
        ends.push(p + 3);
    }
    if in_range(t, p, b'0', b'1') && digit_at(t, p + 1) {
        if digit_at(t, p + 2) {
            ends.push(p + 3);
        }
        ends.push(p + 2);
    }
    if digit_at(t, p) {
        if digit_at(t, p + 1) {
            ends.push(p + 2);
        }
        ends.push(p + 1);
    }
    ends
}

/// Backtracking match of `prog` at `p`: the end of the first successful path.
fn run(t: &[u16], p: usize, prog: &[P]) -> Option<usize> {
    let Some((&first, rest)) = prog.split_first() else {
        return Some(p);
    };
    match first {
        Lit(s) => {
            let s: Vec<u16> = s.encode_utf16().collect();
            (t.get(p..p + s.len()) == Some(&s[..]))
                .then(|| run(t, p + s.len(), rest))
                .flatten()
        }
        O => octet_ends(t, p).into_iter().find_map(|e| run(t, e, rest)),
        Second172 => {
            let ok = (unit_at(t, p, b'3') && in_range(t, p + 1, b'0', b'1'))
                || (unit_at(t, p, b'2') && digit_at(t, p + 1))
                || (unit_at(t, p, b'1') && in_range(t, p + 1, b'6', b'9'));
            ok.then(|| run(t, p + 2, rest)).flatten()
        }
        NB => {
            let after = p >= 2 && is_digit(t[p - 2]) && t[p - 1] == u16::from(b'.');
            (!after).then(|| run(t, p, rest)).flatten()
        }
        B => is_boundary(t, p).then(|| run(t, p, rest)).flatten(),
        NotBefore(sep) => {
            let before = t.get(p) == Some(&sep) && digit_at(t, p + 1);
            (!before).then(|| run(t, p, rest)).flatten()
        }
    }
}

/// The ends the optional port group `(:(0|[1-9]\d{0,3}|[1-5]\d{4}|6[0-4]\d{3}|65(...))\b)?`
/// can match at `p` (after the colon), in backtracking order.
fn port_ends(t: &[u16], p: usize) -> Vec<usize> {
    let mut ends = Vec::new();
    if unit_at(t, p, b'0') {
        ends.push(p + 1);
    }
    if in_range(t, p, b'1', b'9') {
        let more = (1..=3).take_while(|&k| digit_at(t, p + k)).count();
        ends.extend((0..=more).rev().map(|k| p + 1 + k));
    }
    if in_range(t, p, b'1', b'5') && (1..=4).all(|k| digit_at(t, p + k)) {
        ends.push(p + 5);
    }
    if unit_at(t, p, b'6') && in_range(t, p + 1, b'0', b'4') && (2..=4).all(|k| digit_at(t, p + k))
    {
        ends.push(p + 5);
    }
    if unit_at(t, p, b'6') && unit_at(t, p + 1, b'5') {
        let q = p + 2;
        let ok = (in_range(t, q, b'0', b'4') && digit_at(t, q + 1) && digit_at(t, q + 2))
            || (unit_at(t, q, b'5') && in_range(t, q + 1, b'0', b'2') && digit_at(t, q + 2))
            || (unit_at(t, q, b'5') && unit_at(t, q + 1, b'3') && in_range(t, q + 2, b'0', b'5'));
        if ok {
            ends.push(p + 5);
        }
    }
    ends
}

/// `Matcher.find()` from `from`: (start, end of group 1, end).
fn find(t: &[u16], from: usize) -> Option<(usize, usize, usize)> {
    (from..t.len()).find_map(|s| {
        let g1 = ALTERNATIVES.iter().find_map(|alt| run(t, s, alt))?;
        let end = if unit_at(t, g1, b':') {
            port_ends(t, g1 + 1)
                .into_iter()
                .find(|&e| is_boundary(t, e))
                .unwrap_or(g1)
        } else {
            g1
        };
        Some((s, g1, end))
    })
}
