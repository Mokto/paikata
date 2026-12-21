//! 10111 `AuthenticationDetectionScanRule` (authhelper 0.44.0), with the anti-CSRF tokens core's
//! `AntiCsrfDetectScanner` registers, which the alert lists.

use super::authhelper::json::{Json, JsonError, to_json};
use super::authhelper::{
    HISTORY_TYPES, LOGIN_INDICATORS, REGISTRATION_INDICATORS, applies_with_anti_csrf,
    hash_set_order, is_relevant_to_auth, url_encode,
};
use super::params::{HtmlParameter, ParamType, form_params, lower, url_params};
use crate::web::jericho::Source;
use crate::web::message::uri::java_cmp;
use crate::web::pscan::alert::{CONFIDENCE_HIGH, CONFIDENCE_LOW, RISK_INFO, eq_ignore_case};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{
    DEFAULT_HISTORY_TYPES, HttpMessage, PassiveScanRule, RuleError, ScanContext,
    TYPE_AUTHENTICATION, is_anti_csrf_token,
};

const USER_PARAMS: [&str; 5] = ["user", "email", "acc", "account", "u"];
const USER_ELEMENTS: [&str; 4] = ["user", "email", "acc", "login"];
const PASSWORD_PARAMS: [&str; 3] = ["password", "pwd", "p"];
const PASSWORD_ELEMENTS: [&str; 2] = ["pass", "pwd"];

/// `ExtensionAntiCSRF.valueToToken` for this scan: URL-encoded value and token name, in
/// first-insertion order (a later token with the same value replaces the name in place).
#[derive(Default)]
struct AntiCsrfTokens(Vec<(String, Token)>);

struct Token {
    name: String,
    /// The value or name had a lone surrogate (from a character reference) that Rust strings
    /// replace, so its encoding or text may differ from Java's.
    lossy: bool,
}

impl AntiCsrfTokens {
    /// `AntiCsrfDetectScanner.scanHttpResponseReceive`: `getTokensFromResponse` then
    /// `registerAntiCsrfToken`. The scanner ran first on the message's `Source`, so a fresh
    /// parse of the same text sees the same elements.
    fn register(&mut self, body: &str) {
        if !body
            .as_bytes()
            .windows(5)
            .any(|w| w.eq_ignore_ascii_case(b"<form"))
        {
            return;
        }
        let source = Source::new(body);
        for form in source.all_elements_named("form") {
            for input in form.all_elements_named("input") {
                let Some(value) = input.attribute_value("VALUE") else {
                    continue;
                };
                let name = match input.attribute_value("ID") {
                    Some(id) if is_anti_csrf_token(&id) => id,
                    _ => match input.attribute_value("NAME") {
                        Some(name) if is_anti_csrf_token(&name) => name,
                        _ => continue,
                    },
                };
                let lossy = value.contains('\u{FFFD}') || name.contains('\u{FFFD}');
                let token = Token { name, lossy };
                let key = url_encode(&value);
                match self.0.iter_mut().find(|(k, _)| *k == key) {
                    Some(entry) => entry.1 = token,
                    None => self.0.push((key, token)),
                }
            }
        }
    }

    /// `ExtensionAntiCSRF.getTokens(msg)`: tokens whose encoded value is in the request body,
    /// in `HashSet` order.
    fn in_body(&self, body: &str) -> Result<Vec<&Token>, RuleError> {
        let found: Vec<&(String, Token)> = self
            .0
            .iter()
            .filter(|(k, _)| body.contains(k.as_str()))
            .collect();
        if found.iter().any(|(_, t)| t.lossy) {
            return Err(RuleError::Unsupported(
                "anti-CSRF token with a lone surrogate".into(),
            ));
        }
        if found.len() < 2 {
            return Ok(found.into_iter().map(|(_, t)| t).collect());
        }
        let keys: Vec<&str> = self.0.iter().map(|(k, _)| k.as_str()).collect();
        let order = hash_set_order(&keys).ok_or_else(|| {
            RuleError::Unsupported("anti-CSRF token order in a treeified HashMap bin".into())
        })?;
        Ok(order
            .into_iter()
            .filter_map(|k| found.iter().find(|(f, _)| f == k).map(|(_, t)| t))
            .collect())
    }
}

fn compare(a: &HtmlParameter, b: &HtmlParameter) -> std::cmp::Ordering {
    a.kind
        .cmp(&b.kind)
        .then_with(|| java_cmp(&a.name, &b.name))
        .then_with(|| java_cmp(&a.value, &b.value))
}

/// `extractJsonStrings`: string members of objects reached through objects and arrays.
fn extract_json_strings(json: &Json, parent: &str, params: &mut Vec<HtmlParameter>) {
    let key = |k: &str| {
        if parent.is_empty() {
            k.to_string()
        } else {
            format!("{parent}.{k}")
        }
    };
    match json {
        Json::Object(members) => {
            for (k, v) in members {
                match v {
                    Json::Object(_) => extract_json_strings(v, &key(k), params),
                    Json::Str(s) => {
                        let p = HtmlParameter {
                            kind: ParamType::Form,
                            name: key(k),
                            value: s.clone(),
                        };
                        if let Err(i) = params.binary_search_by(|q| compare(q, &p)) {
                            params.insert(i, p);
                        }
                    }
                    _ => {}
                }
            }
        }
        Json::Array(elements) => {
            for (i, v) in elements.iter().enumerate() {
                extract_json_strings(v, &format!("{parent}[{i}]"), params);
            }
        }
        _ => {}
    }
}

/// `getMatchingParam`: an exact name first, then a name containing an element.
fn matching_param<'a>(
    params: &'a [HtmlParameter],
    full_names: &[&str],
    elements: &[&str],
) -> Option<&'a HtmlParameter> {
    params
        .iter()
        .find(|p| full_names.iter().any(|n| eq_ignore_case(&p.name, n)))
        .or_else(|| {
            params
                .iter()
                .find(|p| elements.iter().any(|e| lower(&p.name).contains(e)))
        })
}

#[derive(Default)]
pub struct AuthenticationDetection;

impl PassiveScanRule for AuthenticationDetection {
    fn plugin_id(&self) -> i32 {
        10111
    }

    fn name(&self) -> String {
        messages::string("authhelper.auth-detect.name")
    }

    /// The rule's own types, plus those the anti-CSRF registry is filled from.
    fn applies_to_history_type(&self, history_type: i32) -> bool {
        applies_with_anti_csrf(history_type)
    }

    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
        _source: &Source,
    ) -> Result<(), RuleError> {
        let kind = msg.history.map_or(-1, |h| h.kind);
        if DEFAULT_HISTORY_TYPES.contains(&kind) {
            let body = msg.response_body.to_string()?;
            cx.state::<AntiCsrfTokens>().register(body);
        }
        if !HISTORY_TYPES.contains(&kind) || !is_relevant_to_auth(msg) {
            return Ok(());
        }
        let params = if msg.request_header.method() == "POST" {
            let mut params = form_params(msg)?;
            if params.is_empty() {
                let post = msg.request_body.to_string()?;
                if msg.request_header.has_content_type(&["json"]) && !post.is_empty() {
                    match to_json(post) {
                        Ok(json) => extract_json_strings(&json, "", &mut params),
                        Err(JsonError::Syntax) => {}
                        Err(JsonError::Unsupported(why)) => {
                            return Err(RuleError::Unsupported(format!("json-lib: {why}")));
                        }
                    }
                }
            }
            params
        } else {
            url_params(msg)
        };
        let user = matching_param(&params, &USER_PARAMS, &USER_ELEMENTS);
        let password = matching_param(&params, &PASSWORD_PARAMS, &PASSWORD_ELEMENTS);
        let (Some(user), Some(password)) = (user, password) else {
            return Ok(());
        };
        let url = lower(&msg.request_header.uri().to_string());
        if REGISTRATION_INDICATORS.iter().any(|i| url.contains(i)) {
            return Ok(());
        }
        let confidence = if LOGIN_INDICATORS.iter().any(|i| url.contains(i)) {
            CONFIDENCE_HIGH
        } else {
            CONFIDENCE_LOW
        };
        let mut other = format!(
            "userParam={}\nuserValue={}\npasswordParam={}",
            user.name, user.value, password.name
        );
        if let Some(referer) = msg
            .request_header
            .header("Referer")
            .filter(|r| !r.is_empty())
        {
            other.push_str("\nreferer=");
            other.push_str(referer);
        }
        let request_body = msg.request_body.to_string()?;
        for token in cx.state::<AntiCsrfTokens>().in_body(request_body)? {
            other.push_str("\ncsrfToken=");
            other.push_str(&token.name);
        }
        if kind == TYPE_AUTHENTICATION {
            // ZAP stores such an alert against a new history record (oracle: msg -1), which
            // pscan/store.rs does not model. The plan configures no authentication.
            return Err(RuleError::Unsupported(
                "alert on an authentication history record".into(),
            ));
        }
        // `registerAuthRequest` only changes contexts whose authentication method is
        // auto-detect; the plan's contexts keep the default manual method.
        let alert = cx
            .new_alert()
            .set_risk(RISK_INFO)
            .set_confidence(confidence)
            .set_param(user.name.clone())
            .set_evidence(password.name.clone())
            .set_description(messages::string("authhelper.auth-detect.desc"))
            .set_solution(messages::string("authhelper.auth-detect.soln"))
            .set_reference(
                "https://www.zaproxy.org/docs/desktop/addons/authentication-helper/auth-req-id/",
            )
            .set_other_info(other);
        cx.raise(alert)
    }
}
