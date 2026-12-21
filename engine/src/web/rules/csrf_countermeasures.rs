//! 10202 `CsrfCountermeasuresScanRule`.

use super::params::tag;
use crate::web::jericho::Source;
use crate::web::pscan::alert::{CONFIDENCE_LOW, RISK_MEDIUM, compare_ignore_case, eq_ignore_case};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{
    HttpMessage, PassiveScanRule, RuleError, ScanContext, anti_csrf_token_names_string,
    is_anti_csrf_token,
};
use std::collections::BTreeMap;

const PREFIX: &str = "pscanrules.noanticsrftokens.";

const WSTG_V42_SESS_05: tag::Tag = (
    "WSTG-v42-SESS-05",
    "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/06-Session_Management_Testing/05-Testing_for_Cross_Site_Request_Forgery",
);

const VULN_DESC: &str = r#"A cross-site request forgery is an attack that involves forcing a victim to send an HTTP request to a target destination without their knowledge or intent in order to perform an action as the victim. The underlying cause is application functionality using predictable URL/form actions in a repeatable way. The nature of the attack is that CSRF exploits the trust that a web site has for a user. By contrast, cross-site scripting (XSS) exploits the trust that a user has for a web site. Like XSS, CSRF attacks are not necessarily cross-site, but they can be. Cross-site request forgery is also known as CSRF, XSRF, one-click attack, session riding, confused deputy, and sea surf.

CSRF attacks are effective in a number of situations, including:
    * The victim has an active session on the target site.
    * The victim is authenticated via HTTP auth on the target site.
    * The victim is on the same local network as the target site.

CSRF has primarily been used to perform an action against a target site using the victim's privileges, but recent techniques have been discovered to disclose information by gaining access to the response. The risk of information disclosure is dramatically increased when the target site is vulnerable to XSS, because XSS can be used as a platform for CSRF, allowing the attack to operate within the bounds of the same-origin policy."#;
const VULN_SOLUTION: &str = r#"Phase: Architecture and Design
Use a vetted library or framework that does not allow this weakness to occur or provides constructs that make this weakness easier to avoid.
For example, use anti-CSRF packages such as the OWASP CSRFGuard.

Phase: Implementation
Ensure that your application is free of cross-site scripting issues, because most CSRF defenses can be bypassed using attacker-controlled script.

Phase: Architecture and Design
Generate a unique nonce for each form, place the nonce into the form, and verify the nonce upon receipt of the form. Be sure that the nonce is not predictable (CWE-330).
Note that this can be bypassed using XSS.

Identify especially dangerous operations. When the user performs a dangerous operation, send a separate confirmation request to ensure that the user intended to perform that operation.
Note that this can be bypassed using XSS.

Use the ESAPI Session Management control.
This control includes a component for CSRF.

Do not use the GET method for any request that triggers a state change.

Phase: Implementation
Check the HTTP Referer header to see if the request originated from an expected page. This could break legitimate functionality, because users or proxies may have disabled sending the Referer for privacy reasons."#;
const VULN_REFERENCE: &str = r#"https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html
https://cwe.mitre.org/data/definitions/352.html"#;

fn text(key: &str) -> String {
    messages::string(&format!("{PREFIX}{key}"))
}

#[derive(Default)]
pub struct CsrfCountermeasures;

impl PassiveScanRule for CsrfCountermeasures {
    fn plugin_id(&self) -> i32 {
        10202
    }
    fn name(&self) -> String {
        text("name")
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        tag::map(&[
            tag::OWASP_2025_A01,
            tag::OWASP_2021_A01,
            tag::OWASP_2017_A05,
            WSTG_V42_SESS_05,
            tag::SYSTEMIC,
            tag::PENTEST,
            tag::DEV_STD,
            tag::QA_STD,
        ])
    }
    /// The rule-config ignore list, attribute name and value are empty (ZAP's defaults), and the
    /// in-scope check only applies at HIGH threshold.
    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
        source: &Source,
    ) -> Result<(), RuleError> {
        if !msg.response_header.is_html() {
            return Ok(());
        }
        source.full_sequential_parse();
        let parent = |form: &crate::web::jericho::Element| {
            form.parent()
                .map_err(|_| RuleError::Exception("IllegalStateException: getParentElement".into()))
        };
        for (index, form) in source.all_elements_named("form").into_iter().enumerate() {
            // Evaluated for the debug log call even when debug logging is off.
            parent(&form)?;
            let method = form.attribute_value("method");
            if eq_ignore_case("GET", method.as_deref().unwrap_or("GET")) {
                continue;
            }
            if parent(&form)?.is_none() {
                continue;
            }
            form.attribute_value("id");
            form.attribute_value("name");
            let mut names: Vec<String> = Vec::new();
            let mut add = |name: String| {
                if let Err(i) = names.binary_search_by(|n| compare_ignore_case(n, &name).cmp(&0)) {
                    names.insert(i, name);
                }
            };
            let mut found = false;
            for input in form.all_elements_named("input") {
                let id = input.attribute_value("ID");
                if let Some(id) = &id {
                    add(id.clone());
                    found |= is_anti_csrf_token(id);
                }
                if let Some(name) = input.attribute_value("NAME") {
                    if id.is_none() {
                        add(name.clone());
                    }
                    found |= is_anti_csrf_token(&name);
                }
            }
            if found {
                continue;
            }
            let evidence = form.start_tag().text();
            let form_details = format!("[Form {}: \"{}\" ]", index + 1, names.join("\" \""));
            let other = messages::format(
                &format!("{PREFIX}alert.extrainfo"),
                &[&anti_csrf_token_names_string(), &form_details],
            );
            cx.raise(
                cx.new_alert()
                    .set_risk(RISK_MEDIUM)
                    .set_confidence(CONFIDENCE_LOW)
                    .set_description(format!("{}\n{VULN_DESC}", text("desc")))
                    .set_other_info(other)
                    .set_solution(VULN_SOLUTION)
                    .set_reference(VULN_REFERENCE)
                    .set_evidence(evidence)
                    .set_cwe_id(352)
                    .set_wasc_id(9),
            )?;
        }
        Ok(())
    }
}
