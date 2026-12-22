//! 10096 `TimestampDisclosureScanRule`.

use super::debug_errors::{
    OWASP_2017_A03, OWASP_2021_A01, OWASP_2025_A01, POLICY_PENTEST, is_font, is_java_script,
    java_word_boundary, tags,
};
use crate::web::jericho::Source;
use crate::web::pscan::alert::{CONFIDENCE_LOW, RISK_LOW, eq_ignore_case};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{
    AlertThreshold, HttpMessage, PassiveScanRule, RuleError, ScanContext,
};
use std::collections::BTreeMap;
use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};

const PREFIX: &str = "pscanrules.timestampdisclosure.";

pub(super) const SYSTEMIC: (&str, &str) = (
    "SYSTEMIC",
    "https://www.zaproxy.org/docs/desktop/addons/common-library/alerttags/#systemic",
);

const RESPONSE_HEADERS_TO_IGNORE: [&str; 11] = [
    "Keep-Alive",
    "Cache-Control",
    "ETag",
    "Age",
    "Strict-Transport-Security",
    "Report-To",
    "NEL",
    "Expect-CT",
    "RateLimit-Reset",
    "X-RateLimit-Reset",
    "X-Rate-Limit-Reset",
];

/// Days since 1970-01-01 of a proleptic Gregorian date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

fn is_leap(y: i64) -> bool {
    y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)
}

/// `ZonedDateTime.plusYears(years)` in UTC on epoch seconds (Feb 29 clamps to Feb 28).
fn plus_years(secs: i64, years: i64) -> i64 {
    let (days, tod) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (y, m, d) = civil_from_days(days);
    let y = y + years;
    let d = if m == 2 && d == 29 && !is_leap(y) {
        28
    } else {
        d
    };
    days_from_civil(y, m, d) * 86_400 + tod
}

/// `new SimpleDateFormat("yyyy-MM-dd HH:mm:ss").format(date)` in UTC, for years 1000-9999.
fn format_date(secs: i64) -> String {
    let (days, tod) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}",
        tod / 3600,
        tod / 60 % 60,
        tod % 60
    )
}

/// `RANGE_START` and `RANGE_STOP` in epoch milliseconds, fixed when the rule class loads.
static RANGE: LazyLock<(i64, i64)> = LazyLock::new(|| {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after 1970");
    let secs = i64::try_from(now.as_secs()).expect("epoch seconds");
    let millis = i64::from(now.subsec_millis());
    let start = plus_years(secs, -10) * 1000 + millis;
    let stop = plus_years(secs, 10).min(2_147_483_647) * 1000;
    (start, stop)
});

/// Matches of `\b(?:1\d|2[0-2])\d{8}\b(?!%)` in `s`, as `Matcher.find()` returns them.
fn unix_timestamps(s: &str) -> Vec<String> {
    let u: Vec<u16> = s.encode_utf16().collect();
    let digit = |i: usize| u.get(i).is_some_and(|c| (0x30..=0x39).contains(c));
    let mut found = Vec::new();
    let mut i = 0;
    while i + 10 <= u.len() {
        let matched = java_word_boundary(&u, i)
            && (0..10).all(|k| digit(i + k))
            && (u[i] == u16::from(b'1')
                || (u[i] == u16::from(b'2') && u[i + 1] <= u16::from(b'2')))
            && java_word_boundary(&u, i + 10)
            && u.get(i + 10) != Some(&u16::from(b'%'));
        if matched {
            found.push(String::from_utf16_lossy(&u[i..i + 10]));
            i += 10;
        } else {
            i += 1;
        }
    }
    found
}

#[derive(Default)]
pub struct TimestampDisclosure;

impl PassiveScanRule for TimestampDisclosure {
    fn plugin_id(&self) -> i32 {
        10096
    }
    fn name(&self) -> String {
        messages::string(&format!("{PREFIX}name"))
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        tags(&[
            OWASP_2025_A01,
            OWASP_2021_A01,
            OWASP_2017_A03,
            SYSTEMIC,
            POLICY_PENTEST,
        ])
    }
    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
        _source: &Source,
    ) -> Result<(), RuleError> {
        let threshold = cx.alert_threshold();
        if is_font(msg) || (threshold == AlertThreshold::High && is_java_script(msg)) {
            return Ok(());
        }
        if threshold == AlertThreshold::High {
            return Err(RuleError::Unsupported("10096 at HIGH threshold".into()));
        }
        let mut parts: Vec<(String, String)> = msg
            .response_header
            .headers()
            .into_iter()
            .filter(|h| {
                !RESPONSE_HEADERS_TO_IGNORE
                    .iter()
                    .any(|i| eq_ignore_case(i, &h.name))
            })
            .map(|h| (h.name, h.value))
            .collect();
        parts.push((String::new(), msg.response_body.to_string()?.to_string()));
        let (start, stop) = *RANGE;
        let type_ = "Unix";
        for (name, value) in &parts {
            for evidence in unix_timestamps(value) {
                let Ok(secs) = evidence.parse::<i32>() else {
                    continue;
                };
                let millis = i64::from(secs) * 1000;
                if threshold != AlertThreshold::Low && (start > millis || stop < millis) {
                    continue;
                }
                let other = messages::format(
                    &format!("{PREFIX}extrainfo"),
                    &[&evidence, &format_date(i64::from(secs))],
                );
                let alert = cx
                    .new_alert()
                    .set_name(format!("{} - {type_}", self.name()))
                    .set_risk(RISK_LOW)
                    .set_confidence(CONFIDENCE_LOW)
                    .set_description(format!(
                        "{} - {type_}",
                        messages::string(&format!("{PREFIX}desc"))
                    ))
                    .set_param(name.clone())
                    .set_other_info(other)
                    .set_solution(messages::string(&format!("{PREFIX}soln")))
                    .set_reference(messages::string(&format!("{PREFIX}refs")))
                    .set_evidence(evidence)
                    .set_cwe_id(497)
                    .set_wasc_id(13);
                cx.raise(alert)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_match_java() {
        assert_eq!(format_date(1_704_114_087), "2024-01-01 13:01:27");
        assert_eq!(format_date(2_147_483_647), "2038-01-19 03:14:07");
        let feb29 = days_from_civil(2024, 2, 29) * 86_400 + 5;
        assert_eq!(format_date(plus_years(feb29, -10)), "2014-02-28 00:00:05");
        assert_eq!(format_date(plus_years(feb29, 4)), "2028-02-29 00:00:05");
        assert_eq!(
            unix_timestamps("a 1704114087 _1704114087 1704114087% 2299999999"),
            ["1704114087", "2299999999"]
        );
    }
}
