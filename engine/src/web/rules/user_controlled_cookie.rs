//! 10029 `UserControlledCookieScanRule`.

use super::params::{HtmlParameter, form_and_url_params, java_len, split, tag, url_decode_named};
use crate::web::jericho::Source;
use crate::web::pscan::alert::{CONFIDENCE_LOW, RISK_INFO, eq_ignore_case};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use std::collections::BTreeMap;

const PREFIX: &str = "pscanrules.usercontrolledcookie.";

fn text(key: &str) -> String {
    messages::string(&format!("{PREFIX}{key}"))
}

#[derive(Default)]
pub struct UserControlledCookie;

/// `decodeCookie`: the response charset, else ISO-8859-1 (which always exists).
fn decode_cookie(cookie: &str, charset: Option<&str>) -> Result<String, RuleError> {
    if let Some(charset) = charset
        && let Some(decoded) = url_decode_named(cookie, charset)?
    {
        return Ok(decoded);
    }
    Ok(url_decode_named(cookie, "ISO-8859-1")?.unwrap_or_default())
}

fn extra_info(msg: &HttpMessage, param: &HtmlParameter, cookie: &str) -> String {
    let method = msg.request_header.method();
    let intro = if eq_ignore_case("GET", method) {
        text("extrainfo.get")
    } else if eq_ignore_case("POST", method) {
        text("extrainfo.post")
    } else {
        String::new()
    };
    messages::format(
        &format!("{PREFIX}extrainfo"),
        &[
            &intro,
            &msg.request_header.uri().to_string(),
            cookie,
            &param.name,
            &param.value,
        ],
    )
}

impl PassiveScanRule for UserControlledCookie {
    fn plugin_id(&self) -> i32 {
        10029
    }
    fn name(&self) -> String {
        text("name")
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        tag::map(&[
            tag::OWASP_2025_A05,
            tag::OWASP_2021_A03,
            tag::OWASP_2017_A01,
            tag::SYSTEMIC,
            tag::PENTEST,
            tag::DEV_STD,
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
        let cookies = msg.response_header.header_values("set-cookie");
        if cookies.is_empty() {
            return Ok(());
        }
        let params = form_and_url_params(msg)?;
        if params.is_empty() {
            return Ok(());
        }
        let charset = msg.response_header.charset();
        for cookie in cookies {
            let cookie = decode_cookie(cookie, charset.as_deref())?;
            for part in split(&cookie, &[';', '=', '|']) {
                if cookie.is_empty() {
                    continue;
                }
                for param in &params {
                    if java_len(&param.value) > 1 && param.value == part {
                        cx.raise(
                            cx.new_alert()
                                .set_risk(RISK_INFO)
                                .set_confidence(CONFIDENCE_LOW)
                                .set_description(text("desc"))
                                .set_param(&param.name)
                                .set_other_info(extra_info(msg, param, &cookie))
                                .set_solution(text("soln"))
                                .set_reference(text("refs"))
                                .set_cwe_id(565)
                                .set_wasc_id(20),
                        )?;
                    }
                }
            }
        }
        Ok(())
    }
}
