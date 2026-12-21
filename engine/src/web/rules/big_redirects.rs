//! 10044 `BigRedirectsScanRule`.

use super::cookie_http_only::{tag, tag_map};
use crate::web::jericho::Source;
use crate::web::message::header::status;
use crate::web::pscan::alert::{CONFIDENCE_MEDIUM, RISK_LOW};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use std::collections::BTreeMap;

/// A number as `MessageFormat` prints it in ZAP's English locale: `NumberFormat` grouping.
pub(super) fn format_number(n: i64) -> String {
    let digits = n.unsigned_abs().to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    if n < 0 { format!("-{out}") } else { out }
}

fn count_href(body: &str) -> usize {
    body.as_bytes()
        .windows(4)
        .filter(|w| w.eq_ignore_ascii_case(b"href"))
        .count()
}

#[derive(Default)]
pub struct BigRedirects;

impl PassiveScanRule for BigRedirects {
    fn plugin_id(&self) -> i32 {
        10044
    }
    fn name(&self) -> String {
        messages::string("pscanrules.bigredirects.name")
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        tag_map(&[
            tag::OWASP_2025_A06_INSECURE_DESIGN,
            tag::OWASP_2021_A04_INSECURE_DESIGN,
            tag::OWASP_2017_A03_DATA_EXPOSED,
            tag::WSTG_V42_INFO_05_CONTENT_LEAK,
            tag::POLICY_PENTEST,
        ])
    }
    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
        _source: &Source,
    ) -> Result<(), RuleError> {
        let code = msg.response_header.status_code();
        if !status::is_redirection(code) || code == status::NOT_MODIFIED {
            return Ok(());
        }
        let Some(location) = msg.response_header.header("location") else {
            return Ok(());
        };
        let location_length = location.encode_utf16().count() as i64;
        if location_length == 0 {
            return Ok(());
        }
        let predicted = location_length + 300;
        let body_length = msg.response_body.length() as i64;
        let base = cx
            .new_alert()
            .set_risk(RISK_LOW)
            .set_confidence(CONFIDENCE_MEDIUM)
            .set_solution(messages::string("pscanrules.bigredirects.soln"))
            .set_cwe_id(201)
            .set_wasc_id(13);
        if body_length > predicted {
            return cx.raise(
                base.set_alert_ref("10044-1")
                    .set_description(messages::string("pscanrules.bigredirects.desc"))
                    .set_other_info(messages::format(
                        "pscanrules.bigredirects.extrainfo",
                        &[
                            &format_number(location_length),
                            location,
                            &format_number(predicted),
                            &format_number(body_length),
                        ],
                    )),
            );
        }
        // "href" has no self-overlap, so overlapping windows count the same as Matcher.results().
        let hrefs = count_href(msg.response_body.to_string()?);
        if hrefs > 1 {
            cx.raise(
                base.set_alert_ref("10044-2")
                    .set_name(messages::string("pscanrules.bigredirects.multi.name"))
                    .set_description(messages::string("pscanrules.bigredirects.multi.desc"))
                    .set_other_info(messages::format(
                        "pscanrules.bigredirects.multi.extrainfo",
                        &[&format_number(hrefs as i64)],
                    )),
            )?;
        }
        Ok(())
    }
}
