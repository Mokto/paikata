//! Ports of the ZAP 2.17 passive scan rules the baseline runs (Apache-2.0).
//!
//! Each rule is checked against ZAP itself: `tests` replays every case of tests/web/rules/cases
//! through [`PassiveScan`](super::pscan::scan::PassiveScan) with the rules of [`all`] and compares
//! their alerts with tests/web/rules/expected/<file>.jsonl, which tests/web/rules/oracle.sh records.

mod anti_clickjacking;
mod application_error;
mod authentication_detection;
mod authhelper;
mod big_redirects;
mod binlist;
mod cache_control;
mod charset_mismatch;
mod content_type_missing;
mod cookie_http_only;
mod cookie_loosely_scoped;
mod cookie_same_site;
mod cookie_secure_flag;
mod cross_domain_misconfiguration;
mod cross_domain_script_inclusion;
mod csp;
mod csp_missing;
mod csrf_countermeasures;
mod debug_errors;
mod directory_browsing;
mod hash_disclosure;
mod heartbleed;
mod in_page_banner_info_leak;
mod info_private_address;
mod info_session_id_url;
mod information_disclosure_in_url;
mod information_disclosure_referrer;
mod insecure_authentication;
mod insecure_form_load;
mod insecure_form_post;
mod insecure_jsf_view_state;
mod js_lexer;
mod jso;
mod link_target;
mod mixed_content;
mod modern_app_detection;
mod noop;
mod params;
mod pii;
mod polyfill_cdn_script;
mod retire;
mod retrieved_from_cache;
mod server_header;
mod server_side_version;
#[allow(dead_code)]
// 10112 stays out of all() until rules can read the session history (`AuthUtils.findSessionTokenSource`).
mod session_detection;
mod strict_transport_security;
#[allow(dead_code)] // 90003 stays out of all() until ScanContext exposes the Sites tree.
mod sub_resource_integrity;
mod suspicious_comments;
#[cfg(test)]
mod tests;
mod timestamp_disclosure;
mod user_controlled_charset;
mod user_controlled_cookie;
mod user_controlled_html_attributes;
mod user_controlled_javascript_event;
mod user_controlled_open_redirect;
mod username_idor;
mod verification_detection;
mod viewstate;
mod wsdl_file;
mod x_asp_net_version;
mod x_backend_server;
mod x_chrome_logger_data;
mod x_content_type_options;
mod x_debug_token;
mod x_powered_by;

use super::pscan::scan::{PassiveScanRule, RuleFactory};

fn rule<R: PassiveScanRule + Default + 'static>() -> Box<dyn PassiveScanRule> {
    Box::new(R::default())
}

/// Every ported rule, in any order (`PassiveScan::new` orders them as ZAP does).
pub(crate) fn all() -> Vec<RuleFactory> {
    vec![
        rule::<server_side_version::ServerSideVersion>,
        rule::<anti_clickjacking::AntiClickjacking>,
        rule::<csp_missing::CspMissing>,
        rule::<noop::ZapVersion>,
        rule::<noop::ScriptsPassive>,
        rule::<noop::Stats>,
        rule::<content_type_missing::ContentTypeMissing>,
        rule::<x_asp_net_version::XAspNetVersion>,
        rule::<x_debug_token::XDebugToken>,
        rule::<x_chrome_logger_data::XChromeLoggerData>,
        rule::<x_backend_server::XBackendServer>,
        rule::<server_header::ServerHeader>,
        rule::<strict_transport_security::StrictTransportSecurity>,
        rule::<x_content_type_options::XContentTypeOptions>,
        rule::<x_powered_by::XPoweredBy>,
        rule::<debug_errors::DebugErrors>,
        rule::<application_error::ApplicationError>,
        rule::<timestamp_disclosure::TimestampDisclosure>,
        rule::<hash_disclosure::HashDisclosure>,
        rule::<insecure_jsf_view_state::InsecureJsfViewState>,
        rule::<jso::Jso>,
        rule::<charset_mismatch::CharsetMismatch>,
        rule::<heartbleed::HeartBleed>,
        rule::<info_private_address::InfoPrivateAddressDisclosure>,
        rule::<info_session_id_url::InfoSessionIdUrl>,
        rule::<information_disclosure_in_url::InformationDisclosureInUrl>,
        rule::<information_disclosure_referrer::InformationDisclosureReferrer>,
        rule::<user_controlled_cookie::UserControlledCookie>,
        rule::<user_controlled_charset::UserControlledCharset>,
        rule::<user_controlled_html_attributes::UserControlledHtmlAttributes>,
        rule::<user_controlled_javascript_event::UserControlledJavascriptEvent>,
        rule::<cross_domain_script_inclusion::CrossDomainScriptInclusion>,
        rule::<in_page_banner_info_leak::InPageBannerInfoLeak>,
        rule::<username_idor::UsernameIdor>,
        rule::<cookie_http_only::CookieHttpOnly>,
        rule::<cookie_secure_flag::CookieSecureFlag>,
        rule::<cookie_same_site::CookieSameSite>,
        rule::<cookie_loosely_scoped::CookieLooselyScoped>,
        rule::<cache_control::CacheControl>,
        rule::<retrieved_from_cache::RetrievedFromCache>,
        rule::<cross_domain_misconfiguration::CrossDomainMisconfiguration>,
        rule::<insecure_authentication::InsecureAuthentication>,
        rule::<big_redirects::BigRedirects>,
        rule::<user_controlled_open_redirect::UserControlledOpenRedirect>,
        rule::<link_target::LinkTarget>,
        rule::<pii::Pii>,
        rule::<csrf_countermeasures::CsrfCountermeasures>,
        rule::<viewstate::Viewstate10032>,
        rule::<mixed_content::MixedContent>,
        rule::<insecure_form_load::InsecureFormLoad>,
        rule::<insecure_form_post::InsecureFormPost>,
        rule::<modern_app_detection::ModernAppDetection>,
        rule::<polyfill_cdn_script::PolyfillCdnScript>,
        rule::<directory_browsing::DirectoryBrowsing>,
        rule::<suspicious_comments::SuspiciousComments>,
        rule::<csp::ContentSecurityPolicy>,
        rule::<wsdl_file::WsdlFile>,
        rule::<authentication_detection::AuthenticationDetection>,
        rule::<verification_detection::VerificationDetection>,
        rule::<retire::Retire>,
    ]
}
