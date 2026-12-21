//! 10030 `UserControlledCharsetScanRule`.

use super::params::{HtmlParameter, form_and_url_params, tag};
use crate::web::jericho::{Source, TagType};
use crate::web::message::uri::java_trim;
use crate::web::pscan::alert::{CONFIDENCE_LOW, RISK_INFO, eq_ignore_case};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use std::collections::BTreeMap;

const PREFIX: &str = "pscanrules.usercontrolledcharset.";

fn text(key: &str) -> String {
    messages::string(&format!("{PREFIX}{key}"))
}

#[derive(Default)]
pub struct UserControlledCharset;

fn is_response_html(msg: &HttpMessage) -> bool {
    msg.response_header
        .header("content-type")
        .is_some_and(|ct| {
            ct.contains("text/html")
                || ct.contains("application/xhtml+xml")
                || ct.contains("application/xhtml")
        })
}

/// Jericho `Source.isXML()`: `getTagAt(0)` is an XML declaration, or the first DOCTYPE
/// declaration's parse text (ASCII-lowercased) has "xhtml" starting inside it.
/// ponytail: `getTagAt(0)` is not public in the Jericho port; the first XML declaration starting
/// at 0 is the same answer (getNextTag(0, XML_DECLARATION) makes the same getTagAt(0) call), but
/// it leaves more tags in the lazy-parse cache. Expose `Source::tag_at` to make it literal.
pub(super) fn is_xml(source: &Source) -> bool {
    if source
        .all_start_tags_of_type(TagType::XmlDeclaration)
        .first()
        .is_some_and(|t| t.begin() == 0)
    {
        return true;
    }
    let Some(doctype) = source
        .all_start_tags_of_type(TagType::DoctypeDeclaration)
        .into_iter()
        .next()
    else {
        return false;
    };
    let (begin, end) = (doctype.begin(), doctype.end());
    let len = source.len();
    if begin >= end || len < 5 {
        return false;
    }
    let parse: Vec<u16> = source
        .substring(begin, (end + 4).min(len))
        .encode_utf16()
        .map(|c| {
            if (0x41..=0x5A).contains(&c) {
                c ^ 0x20
            } else {
                c
            }
        })
        .collect();
    let needle: Vec<u16> = "xhtml".encode_utf16().collect();
    let last = (end.min(len - 4)).saturating_sub(begin);
    (0..last).any(|i| parse[i..].starts_with(&needle))
}

/// `getBodyContentCharset`.
fn body_content_charset(content_type: &str) -> Option<String> {
    let content_type = java_trim(content_type);
    content_type
        .find("charset=")
        .map(|i| content_type[i + 8..].to_string())
}

impl UserControlledCharset {
    fn raise(
        cx: &mut ScanContext,
        tag: &str,
        attr: &str,
        param: &HtmlParameter,
        charset: &str,
    ) -> Result<(), RuleError> {
        let other = messages::format(
            &format!("{PREFIX}extrainfo"),
            &[tag, attr, &param.name, &param.value, charset],
        );
        cx.raise(
            cx.new_alert()
                .set_risk(RISK_INFO)
                .set_confidence(CONFIDENCE_LOW)
                .set_description(text("desc"))
                .set_param(&param.name)
                .set_other_info(other)
                .set_solution(text("soln"))
                .set_cwe_id(20)
                .set_wasc_id(20),
        )
    }

    fn check_meta(
        cx: &mut ScanContext,
        source: &Source,
        params: &[HtmlParameter],
    ) -> Result<(), RuleError> {
        for meta in source.all_elements_named("meta") {
            let http_equiv = meta.attribute_value("http-equiv");
            let content = meta.attribute_value("content");
            let (Some(http_equiv), Some(content)) = (http_equiv, content) else {
                continue;
            };
            if !eq_ignore_case(&http_equiv, "content-type") {
                continue;
            }
            let Some(charset) = body_content_charset(&content) else {
                continue;
            };
            for param in params {
                if eq_ignore_case(&charset, &param.value) {
                    Self::raise(cx, "META", "Content-Type", param, &charset)?;
                }
            }
        }
        Ok(())
    }

    fn check_xml(
        cx: &mut ScanContext,
        source: &Source,
        params: &[HtmlParameter],
    ) -> Result<(), RuleError> {
        let Some(decl) = source
            .all_start_tags_of_type(TagType::XmlDeclaration)
            .into_iter()
            .next()
        else {
            return Ok(());
        };
        let Some(encoding) = decl.attribute_value("encoding").filter(|e| !e.is_empty()) else {
            return Ok(());
        };
        for param in params {
            if eq_ignore_case(&encoding, &param.value) {
                Self::raise(cx, "\\?xml", "encoding", param, &encoding)?;
            }
        }
        Ok(())
    }
}

impl PassiveScanRule for UserControlledCharset {
    fn plugin_id(&self) -> i32 {
        10030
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
        ])
    }
    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
        source: &Source,
    ) -> Result<(), RuleError> {
        if !cx.is_page_200(msg) {
            return Ok(());
        }
        let params = form_and_url_params(msg)?;
        if params.is_empty() {
            return Ok(());
        }
        if is_response_html(msg) {
            Self::check_meta(cx, source, &params)?;
        } else if is_xml(source) {
            Self::check_xml(cx, source, &params)?;
        } else {
            return Ok(());
        }
        if let Some(charset) = msg.response_header.charset().filter(|c| !c.is_empty()) {
            for param in &params {
                if eq_ignore_case(&charset, &param.value) {
                    Self::raise(cx, "Content-Type HTTP header", "charset", param, &charset)?;
                }
            }
        }
        Ok(())
    }
}
