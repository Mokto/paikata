//! 90011 `CharsetMismatchScanRule`.

use super::application_error::{OWASP_2017_A06, OWASP_2021_A05, OWASP_2025_A02};
use super::debug_errors::{POLICY_PENTEST, POLICY_QA_STD, tags};
use super::timestamp_disclosure::SYSTEMIC;
use crate::web::jericho::{Source, TagType};
use crate::web::pscan::alert::{CONFIDENCE_LOW, RISK_INFO, eq_ignore_case};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use std::collections::BTreeMap;

const PREFIX: &str = "pscanrules.charsetmismatch.";

fn s(key: &str) -> String {
    messages::string(&format!("{PREFIX}{key}"))
}

fn java_trim(v: &str) -> &str {
    v.trim_matches(|c| c <= ' ')
}

/// `Character.isWhitespace`.
pub(super) fn java_whitespace(c: char) -> bool {
    matches!(
        c,
        '\t'..='\r'
            | '\u{1c}'..='\u{20}'
            | '\u{1680}'
            | '\u{2000}'..='\u{2006}'
            | '\u{2008}'..='\u{200a}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{205f}'
            | '\u{3000}'
    )
}

fn is_blank(v: Option<&str>) -> bool {
    v.is_none_or(|v| v.chars().all(java_whitespace))
}

/// `Source.isXML()`. Jericho looks only at the tag at 0 and the first DOCTYPE; the port lists
/// every XML declaration and DOCTYPE, which differs only in the Jericho cache it fills.
fn source_is_xml(source: &Source) -> bool {
    if source
        .all_start_tags_of_type(TagType::XmlDeclaration)
        .first()
        .is_some_and(|t| t.begin() == 0)
    {
        return true;
    }
    source
        .all_start_tags_of_type(TagType::DoctypeDeclaration)
        .first()
        .is_some_and(|t| {
            source
                .substring(t.begin(), t.end())
                .to_ascii_lowercase()
                .contains("xhtml")
        })
}

fn body_content_charset(content_type: &str) -> Option<String> {
    let content_type = java_trim(content_type);
    content_type
        .find("charset=")
        .map(|i| content_type[i + 8..].to_owned())
}

#[derive(Default)]
pub struct CharsetMismatch;

impl CharsetMismatch {
    fn alert(
        cx: &mut ScanContext,
        first: &str,
        second: &str,
        name: &str,
        info: &str,
        alert_ref: &str,
    ) -> Result<(), RuleError> {
        let a = cx
            .new_alert()
            .set_name(s(name))
            .set_risk(RISK_INFO)
            .set_confidence(CONFIDENCE_LOW)
            .set_description(s("desc"))
            .set_other_info(messages::format(
                &format!("{PREFIX}{info}"),
                &[first, second],
            ))
            .set_solution(s("soln"))
            .set_reference(s("refs"))
            .set_cwe_id(436)
            .set_wasc_id(15)
            .set_alert_ref(format!("90011{alert_ref}"));
        cx.raise(a)
    }
}

impl PassiveScanRule for CharsetMismatch {
    fn plugin_id(&self) -> i32 {
        90011
    }
    fn name(&self) -> String {
        s("name")
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        tags(&[
            OWASP_2025_A02,
            OWASP_2021_A05,
            OWASP_2017_A06,
            SYSTEMIC,
            POLICY_PENTEST,
            POLICY_QA_STD,
        ])
    }
    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
        source: &Source,
    ) -> Result<(), RuleError> {
        if msg.response_body.length() == 0 {
            return Ok(());
        }
        let Some(header_charset) = msg.response_header.charset() else {
            return Ok(());
        };
        let header_charset = java_trim(&header_charset);
        let is_html = msg
            .response_header
            .header("Content-Type")
            .is_some_and(|ct| {
                ct.contains("text/html")
                    || ct.contains("application/xhtml+xml")
                    || ct.contains("application/xhtml")
            });
        if is_html {
            let mut body_charset: Option<String> = Some(String::new());
            let mut meta_charset: Option<String> = Some(String::new());
            for meta in source.all_elements_named("meta") {
                let http_equiv = meta.attribute_value("http-equiv");
                let content = meta.attribute_value("content");
                if is_blank(meta_charset.as_deref()) {
                    meta_charset = meta.attribute_value("charset");
                }
                if let (Some(http_equiv), Some(content)) = (http_equiv, content)
                    && eq_ignore_case(&http_equiv, "content-type")
                {
                    body_charset = body_content_charset(&content);
                }
            }
            let body_charset = body_charset.filter(|v| !v.is_empty());
            let meta_charset = meta_charset.filter(|v| !v.is_empty());
            if let Some(body) = &body_charset
                && !eq_ignore_case(body, header_charset)
            {
                Self::alert(
                    cx,
                    header_charset,
                    body,
                    "name.header_metacontentype_mismatch",
                    "extrainfo.html.header_metacontentype_mismatch",
                    "-1",
                )?;
            }
            if let Some(meta) = &meta_charset
                && !eq_ignore_case(meta, header_charset)
            {
                Self::alert(
                    cx,
                    header_charset,
                    meta,
                    "name.header_metacharset_mismatch",
                    "extrainfo.html.header_metacharset_mismatch",
                    "-2",
                )?;
            }
        } else if (source_is_xml(source) || msg.response_header.is_xml())
            && let Some(decl) = source
                .all_start_tags_of_type(TagType::XmlDeclaration)
                .first()
        {
            let encoding = decl.attribute_value("encoding");
            if !encoding
                .as_deref()
                .is_some_and(|e| eq_ignore_case(header_charset, e))
            {
                Self::alert(
                    cx,
                    header_charset,
                    encoding.as_deref().unwrap_or("null"),
                    "name",
                    "extrainfo.xml",
                    "-4",
                )?;
            }
        }
        Ok(())
    }
}
