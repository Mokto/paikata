//! 10057 `UsernameIdorScanRule`.

use super::params::tag;
use crate::web::jericho::Source;
use crate::web::pscan::alert::{CONFIDENCE_HIGH, RISK_INFO};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use std::collections::BTreeMap;

const PREFIX: &str = "pscanrules.usernameidor.";

fn text(key: &str) -> String {
    messages::string(&format!("{PREFIX}{key}"))
}

/// `DEFAULT_USERNAMES` with their `DigestUtils.*Hex` digests (UTF-8), in the iteration order of
/// the rule's 16-bucket `HashMap` (SHA256, SHA1, SHA384, MD2, SHA512, MD5).
const DEFAULT_USERS: [(&str, [(&str, &str); 6]); 2] = [
    (
        "Admin",
        [
            (
                "SHA256",
                "c1c224b03cd9bc7b6a86d77f5dace40191766c485cd55dc48caf9ac873335d6f",
            ),
            ("SHA1", "4e7afebcfbae000b22c7c85e5560f89a2a0280b4"),
            (
                "SHA384",
                "cb25ed2781626b3ab0c1de865e7cc7e6db8908f6d6046d96a284c8f95e1edee6da77588358648e0508a7725f1a777778",
            ),
            ("MD2", "7bf4bda0e6b908b916362161be15a92f"),
            (
                "SHA512",
                "887375daec62a9f02d32a63c9e14c7641a9a8a42e4fa8f6590eb928d9744b57bb5057a1d227e4d40ef911ac030590bbce2bfdb78103ff0b79094cee8425601f5",
            ),
            ("MD5", "e3afed0047b08059d0fada10f400c1e5"),
        ],
    ),
    (
        "admin",
        [
            (
                "SHA256",
                "8c6976e5b5410415bde908bd4dee15dfb167a9c873fc4bb8a81f6f2ab448a918",
            ),
            ("SHA1", "d033e22ae348aeb5660fc2140aec35850c4da997"),
            (
                "SHA384",
                "9ca694a90285c034432c9550421b7b9dbd5c0f4b6673f05f6dbce58052ba20e4248041956ee8c9a2ec9f10290cdc0782",
            ),
            ("MD2", "3e3e6b0e5c1c68644fc5ce3cf060211d"),
            (
                "SHA512",
                "c7ad44cbad762a5da0a452f9e854fdc1e0e7a52a38015f23f3eab1d80b931dd472634dfac71cd34ebc35d16ab7fb8a90c81f975113d6c7538dc69dd8de9077ec",
            ),
            ("MD5", "21232f297a57a5a743894a0e4a801fc3"),
        ],
    ),
];

/// `Pattern.compile(hash, CASE_INSENSITIVE).matcher(contents).find()`: ASCII folding only.
fn find_ascii_ci<'a>(contents: &'a str, hex: &str) -> Option<&'a str> {
    let (hay, needle) = (contents.as_bytes(), hex.as_bytes());
    hay.windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
        .map(|i| &contents[i..i + needle.len()])
}

#[derive(Default)]
pub struct UsernameIdor;

impl PassiveScanRule for UsernameIdor {
    fn plugin_id(&self) -> i32 {
        10057
    }
    fn name(&self) -> String {
        text("name")
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        tag::map(&[
            tag::OWASP_2025_A01,
            tag::OWASP_2021_A01,
            tag::OWASP_2017_A05,
            tag::WSTG_V42_ATHZ_04,
            tag::PENTEST,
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
        if !cx.users().is_empty() {
            return Err(RuleError::Unsupported(
                "10057: digests of configured users are not computed".into(),
            ));
        }
        let response = format!("{}{}", msg.response_header, msg.response_body.to_string()?);
        for (username, hashes) in DEFAULT_USERS {
            for (kind, hash) in hashes {
                let Some(evidence) = find_ascii_ci(&response, hash) else {
                    continue;
                };
                cx.raise(
                    cx.new_alert()
                        .set_risk(RISK_INFO)
                        .set_confidence(CONFIDENCE_HIGH)
                        .set_description(messages::format(&format!("{PREFIX}desc"), &[username]))
                        .set_other_info(messages::format(
                            &format!("{PREFIX}otherinfo"),
                            &[kind, evidence],
                        ))
                        .set_solution(text("soln"))
                        .set_reference(text("refs"))
                        .set_evidence(evidence)
                        .set_cwe_id(284)
                        .set_wasc_id(2),
                )?;
            }
        }
        Ok(())
    }
}
