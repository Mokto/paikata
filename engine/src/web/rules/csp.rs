//! 10055 `ContentSecurityPolicyScanRule`, with the htmlunit-csp 5.6.0 parser it uses in
//! [`policy`].

mod policy;
#[cfg(test)]
mod tests;

use crate::web::jericho::Source;
use crate::web::pscan::alert::{
    AlertBuilder, CONFIDENCE_HIGH, RISK_INFO, RISK_LOW, RISK_MEDIUM, eq_ignore_case,
};
use crate::web::pscan::messages;
use crate::web::pscan::scan::{
    AlertThreshold, HttpMessage, PassiveScanRule, RuleError, ScanContext,
};
use policy::{FetchDirectiveKind as K, JavaException, Policy, Severity, Url};
use std::collections::BTreeMap;
use std::sync::LazyLock;

const PREFIX: &str = "pscanrules.csp.";
const CSP: &str = "content-security-policy";
const RAND_FQDN: &str = "7963124546083337415.owasp.org";

static URLS: LazyLock<[Url; 2]> =
    LazyLock::new(|| [Url::new("http", RAND_FQDN), Url::new("https", RAND_FQDN)]);

/// The `allows*` query behind one wildcard check.
#[derive(Clone, Copy)]
enum Query {
    ExternalScript,
    ExternalStyle,
    Fetch(K),
    FrameAncestor,
    FormAction,
}

/// `getAllowedWildcardSources`, in order.
const WILDCARD_CHECKS: [(&str, Query); 12] = [
    ("script-src", Query::ExternalScript),
    ("style-src", Query::ExternalStyle),
    ("img-src", Query::Fetch(K::ImgSrc)),
    ("connect-src", Query::Fetch(K::ConnectSrc)),
    ("frame-src", Query::Fetch(K::FrameSrc)),
    ("frame-ancestors", Query::FrameAncestor),
    ("font-src", Query::Fetch(K::FontSrc)),
    ("media-src", Query::Fetch(K::MediaSrc)),
    ("object-src", Query::Fetch(K::ObjectSrc)),
    ("manifest-src", Query::Fetch(K::ManifestSrc)),
    ("worker-src", Query::Fetch(K::WorkerSrc)),
    ("form-action", Query::FormAction),
];

/// The query with the URL as source and an empty origin, as `checkPolicy` passes them.
fn allows(p: &Policy, q: Query, url: &Url) -> Result<bool, JavaException> {
    match q {
        Query::ExternalScript => p.allows_external_script(url, None),
        Query::ExternalStyle => p.allows_external_style(url, None),
        Query::Fetch(kind) => p.allows_fetch(kind, url, None),
        Query::FrameAncestor => p.allows_frame_ancestor(url, None),
        Query::FormAction => p.allows_form_action(url, None),
    }
}

fn msg(key: &str) -> String {
    messages::string(&format!("{PREFIX}{key}"))
}

fn java_whitespace(c: char) -> bool {
    super::charset_mismatch::java_whitespace(c)
}

/// `StringUtils.isBlank`.
fn is_blank(s: Option<&str>) -> bool {
    s.is_none_or(|s| s.chars().all(java_whitespace))
}

/// `appendMultiPolicyInfo`.
fn append_multi_policy_info(other: String, multi: &str) -> String {
    if is_blank(Some(multi)) {
        other
    } else if is_blank(Some(&other)) {
        multi.to_string()
    } else {
        format!("{other}\n{multi}")
    }
}

/// `getHeaderField(msg, header).get(0)`: the start of the first line of the response header's
/// `toString()` that begins (ASCII case-insensitively) with `header`; Java's `get(0)` throws when
/// none does.
fn header_field(msg: &HttpMessage, header: &str) -> Option<String> {
    msg.response_header
        .to_string()
        .split("\r\n")
        .find(|line| {
            line.as_bytes()
                .get(..header.len())
                .is_some_and(|b| b.eq_ignore_ascii_case(header.as_bytes()))
        })
        .map(|line| line[..header.len()].to_string())
}

fn first_header_field(msg: &HttpMessage, header: &str) -> Result<String, RuleError> {
    header_field(msg, header).ok_or_else(|| {
        RuleError::Exception(
            "java.lang.IndexOutOfBoundsException: Index 0 out of bounds for length 0".into(),
        )
    })
}

/// `getNonasciiCharacters`: code points outside 32..127, each cast to a Java `char`.
fn non_ascii_characters(csp: &str) -> Result<String, RuleError> {
    csp.chars()
        .filter(|c| !(32..127).contains(&(*c as u32)))
        .map(|c| {
            char::from_u32(c as u32 & 0xffff).ok_or_else(|| {
                RuleError::Unsupported(
                    "CSP malformed alert: (char) of a supplementary code point is a lone surrogate"
                        .into(),
                )
            })
        })
        .collect()
}

/// `Integer` formatted by `MessageFormat` (grouping separators).
fn java_int(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, d) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(d);
    }
    out
}

#[derive(Default)]
pub struct ContentSecurityPolicy;

impl ContentSecurityPolicy {
    /// `getBuilder(name, alertRef, param, evidence, risk)`.
    fn builder(
        &self,
        cx: &ScanContext,
        name_key: &str,
        alert_ref: &str,
        param: &str,
        evidence: &str,
        risk: i32,
    ) -> AlertBuilder {
        cx.new_alert()
            .set_name(format!("{}: {}", self.name(), msg(name_key)))
            .set_confidence(CONFIDENCE_HIGH)
            .set_description(msg("desc"))
            .set_solution(msg("soln"))
            .set_reference(msg("refs"))
            .set_cwe_id(693)
            .set_wasc_id(15)
            .set_alert_ref(format!("10055-{alert_ref}"))
            .set_risk(risk)
            .set_param(param)
            .set_evidence(evidence)
    }

    /// `checkXcsp` / `checkXWebkitCsp`.
    fn check_legacy_header(
        &self,
        cx: &mut ScanContext,
        msg_: &HttpMessage,
        header: &str,
        key: &str,
        alert_ref: &str,
        csp_found: bool,
    ) -> Result<(), RuleError> {
        let Some(first) = msg_.response_header.header_values(header).first() else {
            return Ok(());
        };
        let risk = if csp_found { RISK_INFO } else { RISK_LOW };
        let param = first_header_field(msg_, header)?;
        let alert = self
            .builder(cx, &format!("{key}.name"), alert_ref, &param, first, risk)
            .set_other_info(msg(&format!("{key}.otherinfo")));
        cx.raise(alert)
    }

    /// `handleParseException` (only an `IllegalArgumentException` is caught by the rule).
    fn handle_parse_exception(
        &self,
        cx: &mut ScanContext,
        msg_: &HttpMessage,
        e: JavaException,
        csp: &str,
    ) -> Result<(), RuleError> {
        if let JavaException::Unsupported(m) = e {
            return Err(RuleError::Unsupported(m.into()));
        }
        if !e.is_illegal_argument() {
            return Err(RuleError::Exception(format!(
                "{}: {}",
                e.class(),
                e.message()
            )));
        }
        if e.message().contains("not ascii") {
            let param = header_field(msg_, CSP).unwrap_or_else(|| CSP.to_string());
            let bad = non_ascii_characters(csp)?;
            let alert = self
                .builder(cx, "malformed.name", "9", &param, csp, RISK_MEDIUM)
                .set_other_info(messages::format(
                    &format!("{PREFIX}malformed.otherinfo"),
                    &[&bad],
                ));
            cx.raise(alert)?;
        }
        Ok(())
    }

    /// `checkObservedErrors`.
    fn check_observed_errors(
        &self,
        cx: &mut ScanContext,
        msg_: &HttpMessage,
        errors: &[(Severity, String)],
        csp: &str,
        is_meta: bool,
    ) -> Result<(), RuleError> {
        let mut notices = String::new();
        for (severity, key) in [
            (Severity::Error, "notices.errors"),
            (Severity::Warning, "notices.warnings"),
            (Severity::Info, "notices.infoitems"),
        ] {
            let list: Vec<&String> = errors
                .iter()
                .filter(|(s, _)| *s == severity)
                .map(|(_, m)| m)
                .collect();
            if !list.is_empty() {
                notices.push_str(&msg(key));
                notices.push('\n');
                for m in list {
                    notices.push_str(m);
                    notices.push('\n');
                }
            }
        }
        if notices.is_empty() {
            return Ok(());
        }
        let risk = if notices.contains(&msg("notices.errors"))
            || notices.contains(&msg("notices.warnings"))
        {
            RISK_LOW
        } else {
            RISK_INFO
        };
        let param = if is_meta {
            CSP.to_string()
        } else {
            first_header_field(msg_, CSP)?
        };
        let alert = self
            .builder(cx, "notices.name", "3", &param, csp, risk)
            .set_other_info(notices);
        cx.raise(alert)
    }

    /// `checkEffectivePolicies`.
    fn check_effective_policies(
        &self,
        cx: &mut ScanContext,
        msg_: &HttpMessage,
        policies: &[Policy],
        texts: &[&str],
        header_contributed: bool,
    ) -> Result<(), RuleError> {
        let evidence = texts[0];
        let param = if header_contributed {
            first_header_field(msg_, CSP)?
        } else {
            String::new()
        };
        let multi = if policies.len() <= 1 {
            String::new()
        } else {
            messages::format(
                &format!("{PREFIX}multipolicy.otherinfo"),
                &[&java_int(policies.len()), &texts.join("\n")],
            )
        };
        let all_allow = |q: Query, url: &Url| -> Result<bool, JavaException> {
            for p in policies {
                if !allows(p, q, url)? {
                    return Ok(false);
                }
            }
            Ok(true)
        };
        let mut wildcard = Vec::new();
        for (name, q) in WILDCARD_CHECKS {
            if all_allow(q, &URLS[0]).map_err(unsupported)?
                || all_allow(q, &URLS[1]).map_err(unsupported)?
            {
                wildcard.push(name);
            }
        }
        self.check_wildcard_sources(cx, wildcard, &param, evidence, &multi)?;

        let simple = |cx: &ScanContext, key: &str, alert_ref: &str| {
            self.builder(
                cx,
                &format!("{key}.name"),
                alert_ref,
                &param,
                evidence,
                RISK_MEDIUM,
            )
            .set_other_info(append_multi_policy_info(
                msg(&format!("{key}.otherinfo")),
                &multi,
            ))
        };
        if policies.iter().all(Policy::allows_unsafe_inline_script) {
            let alert = simple(cx, "scriptsrc.unsafe", "5");
            cx.raise(alert)?;
        }
        if policies.iter().all(Policy::allows_unsafe_inline_style) {
            let alert = simple(cx, "stylesrc.unsafe", "6");
            cx.raise(alert)?;
        }
        if unsafe_hashes_effectively_allowed(policies, K::ScriptSrc) {
            let alert = simple(cx, "scriptsrc.unsafe.hashes", "7")
                .set_reference(msg("scriptsrc.unsafe.hashes.refs"));
            cx.raise(alert)?;
        }
        if unsafe_hashes_effectively_allowed(policies, K::StyleSrc) {
            let alert = simple(cx, "stylesrc.unsafe.hashes", "8")
                .set_reference(msg("stylesrc.unsafe.hashes.refs"));
            cx.raise(alert)?;
        }
        let governing: Vec<_> = policies.iter().map(|p| p.governing(K::ScriptSrc)).collect();
        if governing.iter().any(|d| d.is_some_and(|d| d.unsafe_eval()))
            && governing.iter().all(|d| d.is_none_or(|d| d.unsafe_eval()))
        {
            let alert = simple(cx, "scriptsrc.unsafe.eval", "10");
            cx.raise(alert)?;
        }
        Ok(())
    }

    /// `checkWildcardSources`.
    fn check_wildcard_sources(
        &self,
        cx: &mut ScanContext,
        mut sources: Vec<&str>,
        param: &str,
        evidence: &str,
        multi: &str,
    ) -> Result<(), RuleError> {
        if sources.is_empty() {
            return Ok(());
        }
        let no_fallback = ["form-action", "frame-ancestors"];
        let mut without_fallback: Vec<&str> = Vec::new();
        for s in &sources {
            if no_fallback.contains(s) && !without_fallback.contains(s) {
                without_fallback.push(s);
            }
        }
        sources.retain(|s| !no_fallback.contains(s));
        if !without_fallback.is_empty() {
            let alert = self
                .builder(cx, "nofallback.name", "13", param, evidence, RISK_MEDIUM)
                .set_description(msg("nofallback.desc"))
                .set_other_info(append_multi_policy_info(
                    messages::format(
                        &format!("{PREFIX}nofallback.otherinfo"),
                        &[&without_fallback.join(", ")],
                    ),
                    multi,
                ));
            cx.raise(alert)?;
        }
        if !sources.is_empty() {
            let alert = self
                .builder(cx, "wildcard.name", "4", param, evidence, RISK_MEDIUM)
                .set_other_info(append_multi_policy_info(
                    messages::format(
                        &format!("{PREFIX}wildcard.otherinfo"),
                        &[&sources.join(", ")],
                    ),
                    multi,
                ));
            cx.raise(alert)?;
        }
        Ok(())
    }
}

fn unsupported(e: JavaException) -> RuleError {
    RuleError::Unsupported(format!("CSP query: {}", e.message()))
}

/// `isUnsafeHashesEffectivelyAllowed`.
fn unsafe_hashes_effectively_allowed(policies: &[Policy], kind: K) -> bool {
    let mut common: Option<Vec<&policy::CspHash>> = None;
    for p in policies {
        let Some(d) = p.governing(kind) else {
            continue;
        };
        if !d.unsafe_hashes() || d.hashes().is_empty() {
            return false;
        }
        let set = common.get_or_insert_with(|| d.hashes().iter().collect());
        set.retain(|h| d.hashes().contains(h));
        if set.is_empty() {
            return false;
        }
    }
    common.is_some()
}

impl PassiveScanRule for ContentSecurityPolicy {
    fn plugin_id(&self) -> i32 {
        10055
    }

    fn name(&self) -> String {
        msg("name")
    }

    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        Some(BTreeMap::from(
            [
                (
                    "OWASP_2025_A02",
                    "https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/",
                ),
                (
                    "OWASP_2021_A05",
                    "https://owasp.org/Top10/2021/A05_2021-Security_Misconfiguration/",
                ),
                (
                    "OWASP_2017_A06",
                    "https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration.html",
                ),
                (
                    "SYSTEMIC",
                    "https://www.zaproxy.org/docs/desktop/addons/common-library/alerttags/#systemic",
                ),
                ("POLICY_PENTEST", ""),
                ("POLICY_DEV_STD", ""),
                ("POLICY_QA_STD", ""),
            ]
            .map(|(k, v)| (k.to_string(), v.to_string())),
        ))
    }

    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        msg_: &HttpMessage,
        _id: i32,
        source: &Source,
    ) -> Result<(), RuleError> {
        let header = &msg_.response_header;
        if !header.is_html() && cx.alert_threshold() != AlertThreshold::Low {
            return Ok(());
        }
        let csp_options = header.header_values(CSP);
        let csp_found = !csp_options.is_empty();
        self.check_legacy_header(
            cx,
            msg_,
            "X-Content-Security-Policy",
            "xcsp",
            "1",
            csp_found,
        )?;
        self.check_legacy_header(cx, msg_, "X-WebKit-CSP", "xwkcsp", "2", csp_found)?;

        let mut enforced: Vec<Policy> = Vec::new();
        let mut texts: Vec<&str> = Vec::new();
        let mut header_contributed = false;
        for csp in csp_options {
            let mut observed = Vec::new();
            let parsed =
                policy::parse_serialized_csp_list(csp, &mut |s, m, _, _, _| observed.push((s, m)));
            let policies = match parsed {
                Ok(p) => p,
                Err(e) => {
                    self.handle_parse_exception(cx, msg_, e, csp)?;
                    continue;
                }
            };
            if !observed.is_empty() {
                self.check_observed_errors(cx, msg_, &observed, csp, false)?;
            }
            if !policies.is_empty() {
                enforced.extend(policies);
                texts.push(csp);
                header_contributed = true;
            }
        }

        let metas: Vec<_> = source
            .all_elements_named("meta")
            .into_iter()
            .filter(|e| !is_blank(e.attribute_value("http-equiv").as_deref()))
            .collect();
        let mut meta_texts: Vec<String> = Vec::new();
        let mut meta_policies: Vec<Policy> = Vec::new();
        for element in metas {
            let field = element.attribute_value("http-equiv").unwrap_or_default();
            let content = element.attribute_value("content");
            let content = match content {
                Some(c) if eq_ignore_case(CSP, &field) && !is_blank(Some(&c)) => c,
                _ => continue,
            };
            let mut observed = Vec::new();
            let parsed = policy::parse_serialized_csp(
                &content,
                &mut |s, m, _, _| observed.push((s, m)),
                true,
            );
            let p = match parsed {
                Ok(p) => p,
                Err(e) => {
                    self.handle_parse_exception(cx, msg_, e, &content)?;
                    continue;
                }
            };
            self.check_observed_errors(cx, msg_, &observed, &content, true)?;
            if p.has_sandbox() || p.has_frame_ancestors() || p.has_report_uri() {
                let alert = self
                    .builder(
                        cx,
                        "meta.bad.directive.name",
                        "11",
                        &field,
                        &content,
                        RISK_MEDIUM,
                    )
                    .set_description(msg("meta.bad.directive.desc"));
                cx.raise(alert)?;
            }
            meta_policies.push(p);
            meta_texts.push(content);
        }
        enforced.extend(meta_policies);
        texts.extend(meta_texts.iter().map(String::as_str));
        if !enforced.is_empty() {
            self.check_effective_policies(cx, msg_, &enforced, &texts, header_contributed)?;
        }
        Ok(())
    }
}
