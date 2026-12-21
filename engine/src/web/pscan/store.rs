//! What ZAP does with a raised alert (`ExtensionAlert.alertFound`, `AlertTreeModel`,
//! `HistoryReference.addAlert`) and how the automation report job turns the alert tree into the
//! traditional-json `site[].alerts[]` rows (`ExtensionReports.getFilteredAlertTree`,
//! `ReportHelper.getAlertsForSite`).

use super::alert::{Alert, CONFIDENCE_FALSE_POSITIVE};
use crate::{Context, Finding, Reason, Severity};
use anyhow::{Result, ensure};
use std::cmp::Ordering;
use std::collections::HashMap;

/// `AlertParam` default `systemicLimit`.
pub const SYSTEMIC_LIMIT: u32 = 5;

struct Stored {
    alert: Alert,
    /// `alert.getMessage() != null` once the alert is in the tree: false when the history
    /// reference's alert set already held an `equals` alert, so `setHistoryRef` never ran.
    has_message: bool,
}

struct Group {
    risk: i32,
    name: String,
    leaves: Vec<Stored>,
}

/// `ExtensionAlert`'s alert tree and the per-history-reference alert sets.
pub struct AlertStore {
    groups: Vec<Group>,
    next_alert_id: i32,
    history_alerts: HashMap<i32, Vec<Alert>>,
    systemic: HashMap<(String, String), u32>,
    systemic_limit: u32,
}

impl Default for AlertStore {
    fn default() -> Self {
        Self::new(SYSTEMIC_LIMIT)
    }
}

/// `Collections.binarySearch` (`indexedBinarySearch`), comparing `compare(mid, key)`.
fn binary_search<T>(list: &[T], mut cmp: impl FnMut(&T) -> Ordering) -> Result<usize, usize> {
    let (mut low, mut high) = (0isize, list.len() as isize - 1);
    while low <= high {
        let mid = ((low + high) as usize) >> 1;
        match cmp(&list[mid]) {
            Ordering::Less => low = mid as isize + 1,
            Ordering::Greater => high = mid as isize - 1,
            Ordering::Equal => return Ok(mid),
        }
    }
    Err(low as usize)
}

fn group_risk(alert: &Alert) -> i32 {
    if alert.confidence == CONFIDENCE_FALSE_POSITIVE {
        -1
    } else {
        alert.risk
    }
}

impl AlertStore {
    pub fn new(systemic_limit: u32) -> Self {
        Self {
            groups: Vec::new(),
            next_alert_id: 1,
            history_alerts: HashMap::new(),
            systemic: HashMap::new(),
            systemic_limit,
        }
    }

    /// `ExtensionAlert.alertFound(alert, ref)`: `history_id` is the raising message's history
    /// reference, used when the alert's own message has none.
    pub fn alert_found(&mut self, mut alert: Alert, history_id: Option<i32>) {
        if alert.uri.is_empty() {
            return;
        }
        let history = alert.message.history_id.or(history_id);
        alert.node_name = alert.message.node_name.clone();
        alert.alert_id = self.next_alert_id;
        self.next_alert_id += 1;
        let Some(alert) = self.add_to_tree(alert) else {
            return;
        };
        // A missing reference gets a fresh one that `alertFound` itself sets on the alert.
        let has_message = match history {
            None => true,
            Some(id) => {
                let set = self.history_alerts.entry(id).or_default();
                let hash = alert.java_hash();
                let present = set
                    .iter()
                    .any(|e| e.java_hash() == hash && alert.java_equals(e));
                if !present {
                    set.push(alert.clone());
                }
                !present
            }
        };
        let (g, l) = self.locate(&alert);
        self.groups[g].leaves[l].has_message = has_message;
    }

    fn locate(&self, alert: &Alert) -> (usize, usize) {
        for (g, group) in self.groups.iter().enumerate() {
            if let Some(l) = group
                .leaves
                .iter()
                .position(|s| s.alert.alert_id == alert.alert_id)
            {
                return (g, l);
            }
        }
        unreachable!("alert was just inserted")
    }

    /// `AlertTreeModel.addPathEventHandler`: `None` when the leaf is a duplicate or over the
    /// systemic limit (the group stays, possibly empty).
    fn add_to_tree(&mut self, alert: Alert) -> Option<Alert> {
        let risk = group_risk(&alert);
        let g = match binary_search(&self.groups, |mid| {
            risk.cmp(&mid.risk)
                .then_with(|| crate::web::message::uri::java_cmp(&mid.name, &alert.name))
        }) {
            Ok(g) => g,
            Err(g) => {
                self.groups.insert(
                    g,
                    Group {
                        risk,
                        name: alert.name.clone(),
                        leaves: Vec::new(),
                    },
                );
                g
            }
        };
        let Err(l) = binary_search(&self.groups[g].leaves, |mid| mid.alert.compare_to(&alert))
        else {
            return None;
        };
        if self.over_systemic_limit(&alert) {
            return None;
        }
        self.groups[g].leaves.insert(
            l,
            Stored {
                alert: alert.clone(),
                has_message: false,
            },
        );
        Some(alert)
    }

    /// `ExtensionAlert.isOverSystemicLimit`.
    fn over_systemic_limit(&mut self, alert: &Alert) -> bool {
        if !alert.is_systemic() {
            return false;
        }
        let Some(host) = &alert.message.host else {
            return false;
        };
        let count = self
            .systemic
            .entry((host.clone(), alert.alert_ref.clone()))
            .or_default();
        *count += 1;
        self.systemic_limit > 0 && *count > self.systemic_limit
    }

    /// The alert tree: groups (risk descending, then name) with their instances in order.
    pub fn tree(&self) -> impl Iterator<Item = (i32, &str, impl Iterator<Item = &Alert>)> {
        self.groups
            .iter()
            .map(|g| (g.risk, g.name.as_str(), g.leaves.iter().map(|s| &s.alert)))
    }

    /// The report job's `ReportHelper.getAlertsForSite(filteredTree, site)`: the first included
    /// instance of each group whose URI starts with `site`. `contexts` are the plan's contexts,
    /// `sites` the top-level site tree nodes (`ExtensionReports.getSites()`); all risks and
    /// confidences are included.
    pub fn alerts_for_site<'a>(
        &'a self,
        contexts: &[ContextUrl],
        sites: &[&str],
        site: &str,
    ) -> Vec<&'a Alert> {
        let included = |s: &Stored| {
            let uri = &s.alert.uri;
            s.has_message
                && !uri.is_empty()
                && (contexts.is_empty() || contexts.iter().any(|c| c.is_included(uri)))
                && (sites.is_empty() || sites.iter().any(|site| uri.starts_with(site)))
                && (0..=4).contains(&s.alert.confidence)
                && ((0..=3).contains(&s.alert.risk) || s.alert.risk == -1)
        };
        self.groups
            .iter()
            .filter_map(|g| {
                g.leaves
                    .iter()
                    .filter(|s| included(s))
                    .find(|s| s.alert.uri.starts_with(site))
                    .map(|s| &s.alert)
            })
            .collect()
    }
}

/// A context URL from an automation plan (`ContextWrapper` adds the include regex `url + ".*"`,
/// compiled `CASE_INSENSITIVE`, unquoted). Only URLs whose regex meaning is plain (letters,
/// digits, `:/-_~` and `.` as any character) are accepted.
#[derive(Clone, Debug)]
pub struct ContextUrl(String);

impl ContextUrl {
    pub fn new(url: &str) -> Option<Self> {
        url.chars()
            .all(|c| c.is_ascii_alphanumeric() || ":/-_~.".contains(c))
            .then(|| Self(url.into()))
    }

    /// `Context.isIncluded(url)`: the URL up to its first `?` (past index 0) fully matches.
    pub fn is_included(&self, url: &str) -> bool {
        let url = match url.find('?') {
            Some(i) if i > 0 => &url[..i],
            _ => url,
        };
        let terminator = |c: char| matches!(c, '\n' | '\r' | '\u{85}' | '\u{2028}' | '\u{2029}');
        let mut chars = url.chars();
        for p in self.0.chars() {
            match chars.next() {
                Some(c) if p == '.' && !terminator(c) => {}
                Some(c) if p != '.' && c.eq_ignore_ascii_case(&p) => {}
                _ => return false,
            }
        }
        !chars.any(terminator)
    }
}

/// `Session.isInScope(url)` for a session whose in-scope contexts are `contexts` (no excludes).
/// ZAP checks the history reference's site node name (`getHierarchicNodeName(false)`) when it
/// has one, else the request URI.
pub fn in_scope(contexts: &[ContextUrl], url: &str) -> bool {
    contexts.iter().any(|c| c.is_included(url))
}

/// `XMLStringUtil.escapeControlChrs`.
pub fn escape_control_chrs(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '\0'..='\u{8}' | '\u{b}' | '\u{c}' | '\u{e}'..='\u{1f}' | '\u{fffe}' | '\u{ffff}')
        {
            out.push_str(&format!("\\x{:04x}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

/// The findings `web::parse` reads from the traditional-json report the automation report job
/// writes for `ctx.input`: one `site` entry per `sites` (`ExtensionReports.getSites()`, the site
/// tree's top-level nodes) listing [`AlertStore::alerts_for_site`], checked as `parse` checks it.
/// Like `parse`, valid alerts stay in `findings` when an invalid one fails the scan.
pub(crate) fn findings(
    ctx: &Context,
    store: &AlertStore,
    contexts: &[ContextUrl],
    sites: &[&str],
    findings: &mut Vec<Finding>,
) -> Result<()> {
    let mut selected = None;
    for site in sites {
        let rows = store.alerts_for_site(contexts, sites, site);
        // The template writes `alertRef` unescaped, so one that is not a JSON string body makes
        // the whole report unreadable. ponytail: a reference that smuggles JSON syntax (`", "x`)
        // fails here although ZAP's report would parse; rules only use constant references.
        let refs = rows
            .iter()
            .map(|a| serde_json::from_str::<String>(&format!("\"{}\"", a.alert_ref)))
            .collect::<Result<Vec<_>, _>>()?;
        // `@name` and `alert` are `legacyEscapeText`: control characters become `\xNNNN`, and
        // `escapeJava` round-trips through JSON.
        if escape_control_chrs(site) == ctx.input {
            ensure!(selected.is_none(), Reason::ExtractionFailed);
            selected = Some(
                refs.into_iter()
                    .zip(rows)
                    .map(|(id, a)| (id, escape_control_chrs(&a.name), a.risk.to_string()))
                    .collect::<Vec<_>>(),
            );
        }
    }
    let rows = selected.ok_or(Reason::ExtractionFailed)?;
    ensure!(rows.len() <= 4096, Reason::ResourceLimit);
    let mut complete = true;
    for (id, name, riskcode) in rows {
        match finding(ctx, id, name, &riskcode) {
            Some(f) => findings.push(f),
            None => complete = false,
        }
    }
    ensure!(complete, Reason::ExtractionFailed);
    Ok(())
}

/// `web::parse`'s check and conversion of one report alert (`alertRef`, `alert`, `riskcode`);
/// `None` marks the scan incomplete.
pub(crate) fn finding(ctx: &Context, id: String, title: String, riskcode: &str) -> Option<Finding> {
    if id.len() > 64
        || !id
            .split('-')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        || title.trim().is_empty()
        || title.len() > 512
        || title.contains(char::is_control)
    {
        return None;
    }
    let severity = match riskcode {
        "3" => Severity::High,
        "2" => Severity::Medium,
        "1" => Severity::Low,
        "0" => Severity::Unknown,
        _ => return None,
    };
    Some(
        Finding {
            scope: ctx.scope("web"),
            tool: "zap".into(),
            severity,
            detail: format!("https://www.zaproxy.org/docs/alerts/{id}/"),
            rule_id: id,
            title,
            ..Default::default()
        }
        .identify(""),
    )
}
