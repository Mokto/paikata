//! Ports of the ZAP 2.17 passive scan rules the baseline runs (Apache-2.0).
//!
//! Each rule is checked against ZAP itself: `tests` replays every case of tests/web/rules/cases
//! through [`PassiveScan`](super::pscan::scan::PassiveScan) with the rules of [`all`] and compares
//! their alerts with tests/web/rules/expected/<file>.jsonl, which tests/web/rules/oracle.sh records.

mod anti_clickjacking;
mod application_error;
mod charset_mismatch;
mod content_type_missing;
mod csp_missing;
mod debug_errors;
mod hash_disclosure;
mod heartbleed;
mod insecure_jsf_view_state;
mod jso;
mod noop;
mod pii;
mod server_header;
mod strict_transport_security;
#[cfg(test)]
mod tests;
mod timestamp_disclosure;
mod viewstate;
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
    ]
}
