//! 10112 `SessionDetectionScanRule` (authhelper 0.44.0) with the `AuthUtils` session token
//! helpers it uses.
//!
//! Scan contexts keep ZAP's cookie-based session management, so the rule's context update
//! (`isBetterAutoDetectSessionMagagement`) never applies and is left out.

use super::authhelper::json::{Json, JsonError, to_json};
use super::authhelper::{HISTORY_TYPES, hash_map_order, is_relevant_to_auth};
use super::cookie_http_only::java_whitespace;
use super::params::lower;
use crate::web::jericho::Source;
use crate::web::pscan::alert::{CONFIDENCE_MEDIUM, RISK_INFO, eq_ignore_case, string_hash};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{
    HttpMessage, PassiveScanRule, RuleError, ScanContext, TYPE_AUTHENTICATION,
};

const HEADER_SOURCE: &str = "header";
const COOKIE_SOURCE: &str = "cookie";
const JSON_SOURCE: &str = "json";
/// `AuthUtils.HEADERS`.
const HEADERS: [&str; 2] = ["authorization", "X-CSRF-Token"];
const JSON_IDS: [&str; 2] = ["accesstoken", "token"];
const MIN_SESSION_COOKIE_LENGTH: usize = 10;
const MAX_LENGTH_RESPONSE_BODY: usize = 2_000_000;

#[derive(Clone, PartialEq)]
struct SessionToken {
    source: &'static str,
    key: String,
    value: String,
}

impl SessionToken {
    fn new(source: &'static str, key: &str, value: &str) -> Self {
        let mut stripped = value;
        if source == HEADER_SOURCE
            && eq_ignore_case(key, "Authorization")
            && let Some(space) = value.find(' ')
            && space > 0
            && lower(value).starts_with("bearer")
        {
            stripped = &value[space + 1..];
        }
        Self {
            source,
            key: key.to_string(),
            value: stripped.to_string(),
        }
    }

    fn token(&self) -> String {
        format!("{}:{}", self.source, self.key)
    }

    /// `Objects.hash(key, source, value)`.
    fn hash(&self) -> i32 {
        [&self.key, self.source, &self.value]
            .iter()
            .fold(1i32, |h, s| h.wrapping_mul(31).wrapping_add(string_hash(s)))
    }
}

fn unsupported_order() -> RuleError {
    RuleError::Unsupported("session token order in a treeified HashMap bin".into())
}

/// A `HashMap<String, SessionToken>` filled by `put`: keys in first-insertion order.
#[derive(Default)]
struct TokenMap(Vec<(String, SessionToken)>);

impl TokenMap {
    fn put(&mut self, key: String, token: SessionToken) {
        match self.0.iter_mut().find(|(k, _)| *k == key) {
            Some(entry) => entry.1 = token,
            None => self.0.push((key, token)),
        }
    }

    /// `AuthUtils.addToMap`.
    fn add(&mut self, token: SessionToken) {
        self.put(token.token(), token);
    }

    /// The entries in `HashMap` iteration order.
    fn entries(&self) -> Result<Vec<&(String, SessionToken)>, RuleError> {
        let hashes: Vec<i32> = self.0.iter().map(|(k, _)| string_hash(k)).collect();
        let order = hash_map_order(&hashes).ok_or_else(unsupported_order)?;
        Ok(order.into_iter().map(|i| &self.0[i]).collect())
    }

    fn values(&self) -> Result<Vec<SessionToken>, RuleError> {
        Ok(self.entries()?.into_iter().map(|e| e.1.clone()).collect())
    }
}

/// `AuthUtils.knownTokenMap`: tokens seen in responses, by value, for this scan.
#[derive(Default)]
struct KnownTokens(TokenMap);

impl KnownTokens {
    /// `AuthUtils.containsSessionToken`: the first known token (in map order) whose value is in
    /// `value`.
    fn find_in(&self, value: &str) -> Result<Option<SessionToken>, RuleError> {
        let matching = self
            .0
            .0
            .iter()
            .filter(|(k, _)| value.contains(k.as_str()))
            .count();
        if matching < 2 {
            return Ok(self
                .0
                .0
                .iter()
                .find(|(k, _)| value.contains(k.as_str()))
                .map(|e| e.1.clone()));
        }
        Ok(self
            .0
            .entries()?
            .into_iter()
            .find(|(k, _)| value.contains(k.as_str()))
            .map(|e| e.1.clone()))
    }
}

fn java_len(s: &str) -> usize {
    s.encode_utf16().count()
}

fn is_blank(s: &str) -> bool {
    s.chars().all(java_whitespace)
}

/// `AuthUtils.extractJsonString`: a body that starts with a quote is one token.
fn extract_json_string(map: &mut TokenMap, response: &str) -> bool {
    if !response.starts_with('"') {
        return false;
    }
    // `JSONUtils.stripQuotes`
    let value = if java_len(response) >= 2 && response.ends_with('"') {
        &response[1..response.len() - 1]
    } else {
        response
    };
    if !is_blank(value) {
        map.add(SessionToken::new(JSON_SOURCE, "", value));
    }
    true
}

/// `AuthUtils.extractJsonTokens`: every string, keyed by its dotted / indexed path.
fn extract_json_tokens(json: &Json, parent: &str, tokens: &mut TokenMap) -> Result<(), RuleError> {
    match json {
        Json::Object(members) => {
            for (k, v) in members {
                let key = if parent.is_empty() {
                    k.clone()
                } else {
                    format!("{parent}.{k}")
                };
                extract_json_tokens(v, &key, tokens)?;
            }
        }
        Json::Array(elements) => {
            for (i, v) in elements.iter().enumerate() {
                extract_json_tokens(v, &format!("{parent}[{i}]"), tokens)?;
            }
        }
        Json::Str(s) => tokens.add(SessionToken::new(JSON_SOURCE, parent, s)),
        Json::Other => {}
        Json::Accumulated => {
            return Err(RuleError::Unsupported(
                "json-lib: duplicate key accumulated into an array".into(),
            ));
        }
    }
    Ok(())
}

/// `AuthUtils.addResponseBodyTokens` for a JSON body that is not blank or a quoted string.
fn response_body_tokens(
    msg: &HttpMessage,
    data: &str,
    tokens: &mut TokenMap,
) -> Result<(), RuleError> {
    if msg.response_body.length() > MAX_LENGTH_RESPONSE_BODY {
        return Ok(());
    }
    match to_json(data) {
        Ok(json) => extract_json_tokens(&json, "", tokens),
        Err(JsonError::Syntax) => Ok(()),
        Err(JsonError::Unsupported(why)) => Err(RuleError::Unsupported(format!("json-lib: {why}"))),
    }
}

/// `AuthUtils.getResponseSessionTokens(msg).values()`.
fn response_tokens(msg: &HttpMessage) -> Result<Vec<SessionToken>, RuleError> {
    let mut map = TokenMap::default();
    for h in HEADERS {
        for v in msg.response_header.header_values(h) {
            map.add(SessionToken::new(HEADER_SOURCE, h, v));
        }
    }
    for cookie in msg.response_header.http_cookies(None) {
        if java_len(&cookie.value) >= MIN_SESSION_COOKIE_LENGTH {
            map.add(SessionToken::new(
                COOKIE_SOURCE,
                &cookie.name,
                &cookie.value,
            ));
        }
    }
    if msg.response_header.is_json() {
        let data = msg.response_body.to_string()?;
        if !is_blank(data) && !extract_json_string(&mut map, data) {
            let mut tokens = TokenMap::default();
            response_body_tokens(msg, data, &mut tokens)?;
            for token in tokens.values()? {
                let key = lower(&token.key);
                if JSON_IDS
                    .iter()
                    .any(|id| key == *id || key.ends_with(&format!(".{id}")))
                {
                    map.add(token);
                }
            }
        }
    }
    map.values()
}

/// `AuthUtils.getRequestSessionTokens(msg)`, in `HashSet` order.
fn request_tokens(msg: &HttpMessage) -> Result<Vec<SessionToken>, RuleError> {
    let mut set: Vec<SessionToken> = Vec::new();
    let mut add = |t: SessionToken| {
        if !set.contains(&t) {
            set.push(t);
        }
    };
    for h in msg.request_header.headers() {
        if lower(&h.name).contains("auth") {
            add(SessionToken::new(HEADER_SOURCE, &h.name, &h.value));
        }
    }
    for cookie in msg.request_header.http_cookies() {
        if java_len(&cookie.value) >= MIN_SESSION_COOKIE_LENGTH {
            add(SessionToken::new(
                COOKIE_SOURCE,
                &cookie.name,
                &cookie.value,
            ));
        }
    }
    let hashes: Vec<i32> = set.iter().map(SessionToken::hash).collect();
    let order = hash_map_order(&hashes).ok_or_else(unsupported_order)?;
    Ok(order.into_iter().map(|i| set[i].clone()).collect())
}

#[derive(Default)]
pub struct SessionDetection;

impl SessionDetection {
    /// `processSessionMgmtDetailsTokens` for this message's response tokens.
    fn process(
        cx: &mut ScanContext,
        msg: &HttpMessage,
        tokens: Vec<SessionToken>,
    ) -> Result<(), RuleError> {
        if msg.history.map(|h| h.kind) == Some(TYPE_AUTHENTICATION) {
            // ZAP stores an alert on this temporary type against a new history record, which
            // pscan/store.rs does not model.
            return Err(RuleError::Unsupported(
                "alert on an authentication history record".into(),
            ));
        }
        let first = &tokens[0];
        let other: Vec<String> = tokens.iter().map(SessionToken::token).collect();
        let alert = cx
            .new_alert()
            .set_risk(RISK_INFO)
            .set_confidence(CONFIDENCE_MEDIUM)
            .set_param(first.key.clone())
            .set_evidence(first.key.clone())
            .set_description(messages::string("authhelper.session-detect.desc"))
            .set_solution(messages::string("authhelper.session-detect.soln"))
            .set_reference(
                "https://www.zaproxy.org/docs/desktop/addons/authentication-helper/session-mgmt-id/",
            )
            .set_other_info(other.join("\n"));
        cx.raise(alert)?;
        let known = cx.state::<KnownTokens>();
        for t in tokens {
            known.0.put(t.value.clone(), t);
        }
        Ok(())
    }
}

impl PassiveScanRule for SessionDetection {
    fn plugin_id(&self) -> i32 {
        10112
    }

    fn name(&self) -> String {
        messages::string("authhelper.session-detect.name")
    }

    fn applies_to_history_type(&self, history_type: i32) -> bool {
        HISTORY_TYPES.contains(&history_type)
    }

    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
        _source: &Source,
    ) -> Result<(), RuleError> {
        if !is_relevant_to_auth(msg) {
            return Ok(());
        }
        let tokens = response_tokens(msg)?;
        if !tokens.is_empty() {
            Self::process(cx, msg, tokens)?;
        }
        for token in request_tokens(msg)? {
            if cx.state::<KnownTokens>().find_in(&token.value)?.is_none() {
                // `AuthUtils.findSessionTokenSource` searches the session's history records,
                // including ones not yet scanned, which rules cannot read.
                return Err(RuleError::Unsupported(
                    "session token source search needs the history records".into(),
                ));
            }
        }
        Ok(())
    }
}
