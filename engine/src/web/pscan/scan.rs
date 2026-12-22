//! `PassiveScanTask` over one history record with the scanners `PassiveScannersManager`
//! returns, `PluginPassiveScanner`'s rule contract and the `PassiveScanData` helper.

use super::alert::{AlertBuilder, AlertMessage};
use super::store::{AlertStore, ContextUrl};
use crate::web::jericho::Source;
use crate::web::message::body::{HttpBody, Unsupported};
use crate::web::message::header::{HttpRequestHeader, HttpResponseHeader, status};
use crate::web::message::uri::Uri;
use crate::web::spider::{Href, SiteTree};
use std::any::{Any, TypeId};
use std::collections::{BTreeMap, HashMap, HashSet};

pub const TYPE_PROXIED: i32 = 1;
pub const TYPE_SPIDER: i32 = 2;
pub const TYPE_SPIDER_AJAX: i32 = 10;
pub const TYPE_AUTHENTICATION: i32 = 11;
pub const TYPE_ZAP_USER: i32 = 15;
pub const TYPE_CLIENT_SPIDER: i32 = 24;

/// `PluginPassiveScanner.getDefaultHistoryTypes()`.
pub const DEFAULT_HISTORY_TYPES: [i32; 5] = [
    TYPE_PROXIED,
    TYPE_ZAP_USER,
    TYPE_SPIDER,
    TYPE_SPIDER_AJAX,
    TYPE_CLIENT_SPIDER,
];

/// Plugin ids in `PassiveScannersManager.getScanners()` order for the add-ons the ZAP 2.17
/// image ships (oracle: tests/web/oracle/pscan-scanners.jsonl). Before them run
/// `AntiCsrfDetectScanner`, the params add-on's `ParamScanner` and the regex auto-tag scanners.
pub const RULE_ORDER: [i32; 62] = [
    10003, 10111, 10112, 10113, 10020, 90022, 10044, 10015, 90011, 10038, 10055, 10019, 10010,
    90033, 10054, 10011, 10098, 10017, 10202, 10033, 10097, 10034, 10009, 2, 3, 10023, 10024,
    10025, 10027, 10105, 10041, 10042, 90001, 90002, 10108, 10040, 10109, 10062, 10115, 10050,
    10036, 20020, 10035, 90003, 10096, 10030, 10029, 10031, 10043, 10028, 10057, 10032, 10061,
    10039, 10052, 10021, 10056, 10037, 10116, 50001, 90030, 50003,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct History {
    pub id: i32,
    pub kind: i32,
}

/// The parts of ZAP's `HttpMessage` passive scanning reads.
pub struct HttpMessage {
    pub request_header: HttpRequestHeader,
    pub request_body: HttpBody,
    pub response_header: HttpResponseHeader,
    pub response_body: HttpBody,
    /// `isResponseFromTargetHost()`, persisted with the history record.
    pub response_from_target_host: bool,
    /// The message's (non-temporary) `HistoryReference`.
    pub history: Option<History>,
    /// `SessionStructure.getNodeName(model, msg)` (site tree naming); `None` if it threw.
    pub node_name: Option<String>,
}

/// What rules read of the session besides the scanned message: the history records (ZAP's
/// HISTORY table) and the Sites tree built from them.
#[derive(Default)]
pub struct Session {
    /// Non-temporary records in id order.
    records: Vec<HttpMessage>,
    last_id: i32,
    sites: SiteTree,
    /// The Sites tree cannot be told after a record whose leaf name is unknown.
    sites_unknown: bool,
    /// Set while records are scanned concurrently with their writing: the id of the record being
    /// scanned. The session then holds every record of the run, so a lookup whose answer depends
    /// on when ZAP's scanner got to the record is unsupported.
    concurrent: Option<i32>,
}

/// A Sites tree node's history reference.
pub enum SiteRef<'a> {
    Record(&'a HttpMessage),
    /// A host or folder node's `TYPE_TEMPORARY` record: a GET with an empty response that is not
    /// from the target host.
    Temporary,
}

impl Session {
    /// `new HistoryReference(session, kind, msg)` (the next history id, which it returns and sets
    /// on `msg`), then, if `in_tree`, `SiteMap.addPath(ref, msg)`, whose new host and folder
    /// nodes write `TYPE_TEMPORARY` records with the following ids.
    pub fn add(&mut self, mut msg: HttpMessage, kind: i32, in_tree: bool) -> i32 {
        self.last_id += 1;
        let id = self.last_id;
        msg.history = Some(History { id, kind });
        if in_tree && !self.sites_unknown {
            let header = &msg.request_header;
            self.sites_unknown = self
                .sites
                .add_path(
                    header.uri(),
                    header.method(),
                    msg.node_name.as_deref(),
                    msg.response_header.status_code(),
                    id,
                    &mut self.last_id,
                )
                .is_err();
        }
        self.records.push(msg);
        id
    }

    /// The record with this id; `None` for temporary or unknown ids.
    pub fn history(&self, id: i32) -> Option<&HttpMessage> {
        let i = self
            .records
            .binary_search_by_key(&id, |m| m.history.map_or(0, |h| h.id))
            .ok()?;
        Some(&self.records[i])
    }

    /// `TableHistory.lastIndex()`: the last id written, temporary records included. `None` once
    /// a Sites tree insertion could not be followed, since the ids it took are then unknown.
    pub fn last_id(&self) -> Option<i32> {
        (!self.sites_unknown).then_some(self.last_id)
    }

    /// Non-temporary records with ids in `first..=last`, newest first.
    pub fn records_desc(&self, first: i32, last: i32) -> impl Iterator<Item = &HttpMessage> {
        self.records
            .iter()
            .rev()
            .filter(move |m| m.history.is_some_and(|h| (first..=last).contains(&h.id)))
    }

    /// Marks the session as holding the whole run and `id` as the record being scanned, which
    /// ZAP's passive scanner reads at some point between its writing and the end of the run.
    pub fn set_scanning(&mut self, id: i32) {
        self.concurrent = Some(id);
    }

    /// The record being scanned, when records are scanned concurrently with their writing.
    pub fn scanning(&self) -> Option<i32> {
        self.concurrent
    }

    /// The top-level Sites tree node names (`ExtensionReports.getSites()`).
    pub fn sites(&self) -> Vec<&str> {
        self.sites.roots()
    }

    /// `SiteMap.findNode(uri).getHistoryReference()`; `Ok(None)` when there is no node.
    pub fn find_node(&self, uri: &Uri) -> Result<Option<SiteRef<'_>>, RuleError> {
        let unknown = || RuleError::Unsupported("Sites tree node with an unknown name".into());
        if self.sites_unknown {
            return Err(unknown());
        }
        let node = self.sites.find_node(uri).map_err(|_| unknown())?;
        // The tree only grows and a node's reference only moves to newer records, so a node
        // whose reference predates the scanned record answers the same whenever ZAP looked.
        if let (Some(scanning), Some(Href::Record(id, _) | Href::Temporary(id))) =
            (self.concurrent, node)
            && id >= scanning
        {
            return Err(RuleError::Unsupported(
                "Sites tree node written while ZAP scanned concurrently".into(),
            ));
        }
        Ok(match node {
            None => None,
            Some(Href::Record(id, _)) => self.history(id).map(SiteRef::Record),
            Some(Href::Temporary(_) | Href::None) => Some(SiteRef::Temporary),
        })
    }
}

/// A Java exception escaping a rule, or something this port cannot reproduce.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuleError {
    /// ZAP logs it and carries on with the next rule; alerts already raised stay.
    Exception(String),
    /// The port cannot tell what ZAP would do: the scan is incomplete.
    Unsupported(String),
}

impl From<Unsupported> for RuleError {
    fn from(e: Unsupported) -> Self {
        Self::Unsupported(format!("{e:?}"))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlertThreshold {
    Off,
    Default,
    Low,
    Medium,
    High,
}

/// A `PluginPassiveScanner`. ZAP scans every message with a fresh copy, so state kept in `self`
/// lasts for one message; anything shared must live elsewhere, as Java statics do.
pub trait PassiveScanRule {
    fn plugin_id(&self) -> i32;
    /// `getName()`, the default alert name.
    fn name(&self) -> String;
    /// `getAlertTags()`, the default alert tags (`null` is `None`).
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        None
    }
    fn applies_to_history_type(&self, history_type: i32) -> bool {
        DEFAULT_HISTORY_TYPES.contains(&history_type)
    }
    fn scan_http_request_send(
        &mut self,
        _cx: &mut ScanContext,
        _msg: &HttpMessage,
        _id: i32,
    ) -> Result<(), RuleError> {
        Ok(())
    }
    fn scan_http_response_receive(
        &mut self,
        _cx: &mut ScanContext,
        _msg: &HttpMessage,
        _id: i32,
        _source: &Source,
    ) -> Result<(), RuleError> {
        Ok(())
    }
}

pub type RuleFactory = fn() -> Box<dyn PassiveScanRule>;

/// What a rule reaches through `newAlert()`, `getHelper()` and `getAlertThreshold()`.
pub struct ScanContext<'a> {
    message: AlertMessage,
    plugin_id: i32,
    name: String,
    tags: Option<BTreeMap<String, String>>,
    store: &'a mut AlertStore,
    limits: &'a mut Limits,
    contexts: &'a [ContextUrl],
    state: &'a mut HashMap<TypeId, Box<dyn Any>>,
    session: &'a Session,
}

impl<'a> ScanContext<'a> {
    /// `newAlert()`.
    pub fn new_alert(&self) -> AlertBuilder {
        AlertBuilder::new(
            self.plugin_id,
            self.name.clone(),
            self.tags.clone(),
            self.message.clone(),
        )
    }

    /// `AlertBuilder.raise()`: `PassiveScanTaskHelper.raiseAlert(scanned history ref, build())`.
    pub fn raise(&mut self, alert: AlertBuilder) -> Result<(), RuleError> {
        let alert = alert.build()?;
        let plugin = alert.plugin_id;
        self.store.alert_found(alert, self.message.history_id);
        self.limits.count(plugin);
        Ok(())
    }

    /// Thresholds are never configured here.
    pub fn alert_threshold(&self) -> AlertThreshold {
        AlertThreshold::Medium
    }

    // `PassiveScanData`: the plan's context has no custom pages, so every check reduces to
    // the status code whether or not the message is in a context.
    pub fn is_page_200(&self, msg: &HttpMessage) -> bool {
        msg.response_header.status_code() == status::OK
    }
    pub fn is_page_404(&self, msg: &HttpMessage) -> bool {
        msg.response_header.status_code() == status::NOT_FOUND
    }
    pub fn is_page_500(&self, msg: &HttpMessage) -> bool {
        msg.response_header.status_code() == status::INTERNAL_SERVER_ERROR
    }
    pub fn is_page_other(&self, _msg: &HttpMessage) -> bool {
        false
    }
    pub fn is_page_auth_issue(&self, msg: &HttpMessage) -> bool {
        matches!(
            msg.response_header.status_code(),
            status::UNAUTHORIZED | status::FORBIDDEN
        )
    }
    pub fn is_success(&self, msg: &HttpMessage) -> bool {
        status::is_success(msg.response_header.status_code())
    }
    pub fn is_client_error(&self, msg: &HttpMessage) -> bool {
        status::is_client_error(msg.response_header.status_code())
    }
    pub fn is_server_error(&self, msg: &HttpMessage) -> bool {
        status::is_server_error(msg.response_header.status_code())
    }
    /// `getUsers()`: the plan defines no users.
    pub fn users(&self) -> &'static [String] {
        &[]
    }
    /// `Model.getSession().getContextsForUrl(url)`: the plan's contexts have no excludes.
    pub fn contexts_for_url(&self, url: &str) -> Vec<&ContextUrl> {
        self.contexts
            .iter()
            .filter(|c| c.is_included(url))
            .collect()
    }
    /// State a ZAP rule keeps in static fields that its session listener clears: one per scan.
    pub fn state<T: Default + 'static>(&mut self) -> &mut T {
        self.state
            .entry(TypeId::of::<T>())
            .or_insert_with(|| Box::new(T::default()))
            .downcast_mut()
            .expect("state is keyed by its type")
    }
    /// The session's history records and Sites tree as the scan finds them.
    pub fn session(&self) -> &'a Session {
        self.session
    }
    /// `getTechSet().includes(tech)`: every technology is included.
    pub fn tech_includes(&self, _tech: &str) -> bool {
        true
    }
}

/// `PassiveScannerOptions` as the passiveScan-config job leaves them.
#[derive(Clone, Copy, Debug, Default)]
pub struct Options {
    pub max_alerts_per_rule: i32,
    pub max_body_size: i32,
}

/// The passive scanner: rules in ZAP's order plus the state `PassiveScanTaskHelper` keeps
/// across messages.
pub struct PassiveScan {
    rules: Vec<(i32, RuleFactory)>,
    limits: Limits,
    contexts: Vec<ContextUrl>,
    state: HashMap<TypeId, Box<dyn Any>>,
}

struct Limits {
    options: Options,
    ids: Vec<i32>,
    disabled: HashSet<i32>,
    alert_counts: HashMap<i32, i32>,
}

impl Limits {
    /// `PassiveScanTaskHelper.raiseAlert`'s `maxAlertsPerRule` bookkeeping.
    fn count(&mut self, plugin: i32) {
        if self.options.max_alerts_per_rule <= 0 {
            return;
        }
        let count = self.alert_counts.entry(plugin).or_default();
        let before = *count;
        *count += 1;
        if before > self.options.max_alerts_per_rule && self.ids.contains(&plugin) {
            self.disabled.insert(plugin);
        }
    }

    fn fits(&self, body: &HttpBody) -> bool {
        self.options.max_body_size <= 0
            || i64::try_from(body.length()).unwrap_or(i64::MAX)
                < i64::from(self.options.max_body_size)
    }
}

/// What ZAP only logs while scanning one message.
#[derive(Debug, Default)]
pub struct Outcome {
    /// `(plugin id, exception)` for rules that threw.
    pub exceptions: Vec<(i32, String)>,
}

impl PassiveScan {
    /// Orders `factories` as ZAP does; `Err` names a plugin id ZAP 2.17 does not ship.
    pub fn new(factories: &[RuleFactory], options: Options) -> Result<Self, i32> {
        let mut rules = Vec::new();
        for &f in factories {
            let id = f().plugin_id();
            let pos = RULE_ORDER.iter().position(|&o| o == id).ok_or(id)?;
            rules.push((pos, id, f));
        }
        rules.sort_by_key(|r| r.0);
        let rules: Vec<_> = rules.into_iter().map(|(_, id, f)| (id, f)).collect();
        Ok(Self {
            limits: Limits {
                options,
                ids: rules.iter().map(|r| r.0).collect(),
                disabled: HashSet::new(),
                alert_counts: HashMap::new(),
            },
            rules,
            contexts: Vec::new(),
            state: HashMap::new(),
        })
    }

    /// The session's contexts, which some rules consult.
    pub fn with_contexts(mut self, contexts: Vec<ContextUrl>) -> Self {
        self.contexts = contexts;
        self
    }

    /// Plugin ids ZAP runs that have no port yet.
    pub fn missing(&self) -> Vec<i32> {
        RULE_ORDER
            .iter()
            .copied()
            .filter(|id| !self.rules.iter().any(|r| r.0 == *id))
            .collect()
    }

    /// `PassiveScanTask.run()` for an in-scope history record (`msg.history` must be set).
    /// The caller decides scope (`scanOnlyInScope`) and feeds records in history id order;
    /// `session` holds the records written so far, which rules may read.
    pub fn scan(
        &mut self,
        msg: &HttpMessage,
        session: &Session,
        store: &mut AlertStore,
    ) -> Result<Outcome, RuleError> {
        let history = msg
            .history
            .ok_or_else(|| RuleError::Unsupported("message without history reference".into()))?;
        let source = Source::new(msg.response_body.to_string()?);
        let mut outcome = Outcome::default();
        let (fits_request, fits_response) = (
            self.limits.fits(&msg.request_body),
            self.limits.fits(&msg.response_body),
        );
        if msg.response_from_target_host && fits_response {
            anti_csrf_detect(&source);
        }
        let message = AlertMessage::of(msg);
        for i in 0..self.rules.len() {
            let (id, factory) = self.rules[i];
            let mut rule = factory();
            if self.limits.disabled.contains(&id) || !rule.applies_to_history_type(history.kind) {
                continue;
            }
            let mut cx = ScanContext {
                message: message.clone(),
                plugin_id: id,
                name: rule.name(),
                tags: rule.alert_tags(),
                store,
                limits: &mut self.limits,
                contexts: &self.contexts,
                state: &mut self.state,
                session,
            };
            let mut result = Ok(());
            if fits_request {
                result = rule.scan_http_request_send(&mut cx, msg, history.id);
            }
            if result.is_ok() && msg.response_from_target_host && fits_response {
                result = rule.scan_http_response_receive(&mut cx, msg, history.id, &source);
            }
            match result {
                Ok(()) => {}
                Err(RuleError::Exception(e)) => outcome.exceptions.push((id, e)),
                Err(e) => return Err(e),
            }
        }
        Ok(outcome)
    }
}

/// `AntiCsrfDetectScanner.scanHttpResponseReceive`'s reads of the shared `Source`
/// (`ExtensionAntiCSRF.getTokensFromResponse`), which later rules' parses depend on. The tokens it
/// registers are only read by active scanning, so they are not kept.
fn anti_csrf_detect(source: &Source) {
    for form in source.all_elements_named("form") {
        form.all_elements_named("input");
    }
}

/// `AntiCsrfParam`'s default token names, in the order `getAntiCsrfTokenNames()` returns them
/// (oracle: `anticsrf` in tests/web/oracle/pscan-oracle.jsonl).
pub const ANTI_CSRF_TOKEN_NAMES: [&str; 15] = [
    "anticsrf",
    "CSRFToken",
    "__RequestVerificationToken",
    "csrfmiddlewaretoken",
    "authenticity_token",
    "OWASP_CSRFTOKEN",
    "anoncsrf",
    "csrf_token",
    "_csrf",
    "_csrfSecret",
    "__csrf_magic",
    "CSRF",
    "_token",
    "_csrf_token",
    "_csrfToken",
];

/// `ExtensionAntiCSRF.isAntiCsrfToken(name)` with partial matching on, as by default:
/// `Strings.CI.contains(name, token) || token.equalsIgnoreCase(name)`; the second is implied by
/// the first for these ASCII tokens.
pub fn is_anti_csrf_token(name: &str) -> bool {
    let name: Vec<u16> = name.encode_utf16().collect();
    ANTI_CSRF_TOKEN_NAMES.iter().any(|token| {
        let token: Vec<u16> = token.encode_utf16().collect();
        name.windows(token.len())
            .any(|w| w.iter().zip(&token).all(|(&a, &b)| unit_eq_ci(a, b)))
    })
}

/// `String.regionMatches(true, ...)` for one UTF-16 unit against an ASCII token unit: a
/// surrogate never case-maps to ASCII, so per-unit BMP mapping is exact here.
fn unit_eq_ci(a: u16, b: u16) -> bool {
    use super::chars::{to_lower, to_upper};
    let (ua, ub) = (to_upper(a), to_upper(b));
    a == b || ua == ub || to_lower(ua) == to_lower(ub)
}

/// `List.toString()` of the token names, which rule 10202 puts in its other info.
pub fn anti_csrf_token_names_string() -> String {
    format!("[{}]", ANTI_CSRF_TOKEN_NAMES.join(", "))
}
