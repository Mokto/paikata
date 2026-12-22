//! 3 `InfoSessionIdUrlScanRule`.

use super::params::{at_ascii_ci, is_space, is_word_char, lower, tag, url_params};
use crate::web::jericho::Source;
use crate::web::pscan::alert::{
    AlertBuilder, CONFIDENCE_HIGH, CONFIDENCE_MEDIUM, RISK_LOW, RISK_MEDIUM, compare_ignore_case,
};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use std::collections::BTreeMap;

const PREFIX: &str = "pscanrules.infosessionidurl.";
const SESSION_TOKEN_MIN_LENGTH: usize = 8;

/// `HttpSessionsParam.getDefaultTokensEnabled()` with ZAP's default configuration.
const DEFAULT_TOKENS: [&str; 11] = [
    "asp.net_sessionid",
    "aspsessionid",
    "siteserver",
    "cfid",
    "cftoken",
    "jsessionid",
    "phpsessid",
    "sessid",
    "sid",
    "viewstate",
    "zenid",
];

fn text(key: &str) -> String {
    messages::string(&format!("{PREFIX}{key}"))
}

#[derive(Default)]
pub struct InfoSessionIdUrl;

impl InfoSessionIdUrl {
    #[allow(clippy::too_many_arguments)]
    fn alert(
        cx: &ScanContext,
        name: String,
        desc: String,
        soln: String,
        confidence: i32,
        evidence: &str,
        param: &str,
        alert_ref: &str,
    ) -> AlertBuilder {
        cx.new_alert()
            .set_name(name)
            .set_risk(RISK_MEDIUM)
            .set_confidence(confidence)
            .set_description(desc)
            .set_solution(soln)
            .set_reference(text("refs"))
            .set_param(param)
            .set_evidence(evidence)
            .set_cwe_id(598)
            .set_wasc_id(13)
            .set_alert_ref(format!("3{alert_ref}"))
    }

    /// `checkSessionIDExposureTo3rdParty`.
    fn check_exposure(cx: &mut ScanContext, msg: &HttpMessage) -> Result<(), RuleError> {
        let body: Vec<u16> = msg.response_body.to_string()?.encode_utf16().collect();
        let Ok(host) = msg.request_header.uri().host() else {
            return Ok(());
        };
        for pattern in [Pattern::Src, Pattern::Href, Pattern::Dom] {
            let Some(link_host) = find_ext_link(&body, pattern) else {
                continue;
            };
            let Some(host) = &host else {
                return Err(RuleError::Exception(
                    "NullPointerException: URI host".into(),
                ));
            };
            if compare_ignore_case(host, &link_host) != 0 {
                let risk = if msg.request_header.is_secure() {
                    RISK_MEDIUM
                } else {
                    RISK_LOW
                };
                let alert = Self::alert(
                    cx,
                    text("referrer.alert"),
                    text("referrer.desc"),
                    text("referrer.soln"),
                    CONFIDENCE_MEDIUM,
                    &link_host,
                    "",
                    "-3",
                )
                .set_risk(risk);
                return cx.raise(alert);
            }
        }
        Ok(())
    }
}

impl PassiveScanRule for InfoSessionIdUrl {
    fn plugin_id(&self) -> i32 {
        3
    }
    fn name(&self) -> String {
        text("name")
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        tag::map(&[
            tag::OWASP_2025_A01,
            tag::OWASP_2021_A01,
            tag::OWASP_2017_A03,
            tag::WSTG_V42_SESS_04,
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
        let mut found = false;
        for param in url_params(msg) {
            if DEFAULT_TOKENS.contains(&lower(&param.name).as_str())
                && param.value.encode_utf16().count() > SESSION_TOKEN_MIN_LENGTH
            {
                let alert = Self::alert(
                    cx,
                    self.name(),
                    text("desc"),
                    text("soln"),
                    CONFIDENCE_HIGH,
                    &param.value,
                    &param.name,
                    "-1",
                );
                cx.raise(alert)?;
                found = true;
            }
        }
        let uri = msg.request_header.uri();
        if !found
            && uri.escaped_path().is_some()
            && let Ok(Some(path)) = uri.path()
            && let Some(evidence) = find_path_session_id(&path)
        {
            let alert = Self::alert(
                cx,
                self.name(),
                text("desc"),
                text("soln"),
                CONFIDENCE_HIGH,
                &evidence,
                "",
                "-2",
            );
            cx.raise(alert)?;
            found = true;
        }
        if found {
            Self::check_exposure(cx, msg)?;
        }
        Ok(())
    }
}

/// `PATHSESSIONIDPATTERN` (`jsessionid=[\dA-Z]{8,}`, ASCII case-insensitive) `find()`.
fn find_path_session_id(path: &str) -> Option<String> {
    let t: Vec<u16> = path.encode_utf16().collect();
    let alnum = |u: &u16| *u < 0x80 && (*u as u8).is_ascii_alphanumeric();
    (0..t.len()).find_map(|s| {
        if !at_ascii_ci(&t, s, "jsessionid=") {
            return None;
        }
        let start = s + "jsessionid=".len();
        let run = t[start..].iter().take_while(|u| alnum(u)).count();
        (run >= SESSION_TOKEN_MIN_LENGTH).then(|| String::from_utf16_lossy(&t[s..start + run]))
    })
}

#[derive(Clone, Copy)]
enum Pattern {
    /// `src\s*=\s*["']?https?://([\w\.\-_]+)`
    Src,
    /// `href\s*=\s*["']?https?://([\w\.\-_]+)`
    Href,
    /// `[=\(]\s*["']https?://([\w\.\-_]+)`
    Dom,
}

/// Group 1 of the first `EXT_LINK_PATTERNS` match (case-insensitive, ASCII only).
fn find_ext_link(t: &[u16], pattern: Pattern) -> Option<String> {
    let skip_space = |mut p: usize| {
        while t.get(p).is_some_and(|&u| is_space(u)) {
            p += 1;
        }
        p
    };
    let is_quote = |p: usize| matches!(t.get(p), Some(&0x22 | &0x27));
    (0..t.len()).find_map(|s| {
        let mut p = match pattern {
            Pattern::Src if at_ascii_ci(t, s, "src") => skip_space(s + 3),
            Pattern::Href if at_ascii_ci(t, s, "href") => skip_space(s + 4),
            Pattern::Dom if matches!(t[s], 0x3D | 0x28) => {
                let p = skip_space(s + 1);
                if !is_quote(p) {
                    return None;
                }
                p + 1
            }
            _ => return None,
        };
        if !matches!(pattern, Pattern::Dom) {
            if t.get(p) != Some(&0x3D) {
                return None;
            }
            p = skip_space(p + 1);
            if is_quote(p) {
                p += 1;
            }
        }
        if !at_ascii_ci(t, p, "http") {
            return None;
        }
        p += 4;
        if at_ascii_ci(t, p, "s") {
            p += 1;
        }
        if !at_ascii_ci(t, p, "://") {
            return None;
        }
        p += 3;
        let run = t[p..]
            .iter()
            .take_while(|&&u| is_word_char(u) || u == 0x2E || u == 0x2D)
            .count();
        (run > 0).then(|| String::from_utf16_lossy(&t[p..p + run]))
    })
}
