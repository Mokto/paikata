//! 10042 `InsecureFormPostScanRule`.

use super::insecure_form_load::{alert_tags, scan};
use crate::web::jericho::Source;
use crate::web::pscan::messages;
use crate::web::pscan::scan::{HttpMessage, PassiveScanRule, RuleError, ScanContext};
use std::collections::BTreeMap;

const PREFIX: &str = "pscanrules.insecureformpost.";

#[derive(Default)]
pub struct InsecureFormPost;

impl PassiveScanRule for InsecureFormPost {
    fn plugin_id(&self) -> i32 {
        10042
    }
    fn name(&self) -> String {
        messages::string(&format!("{PREFIX}name"))
    }
    fn alert_tags(&self) -> Option<BTreeMap<String, String>> {
        alert_tags()
    }
    fn scan_http_response_receive(
        &mut self,
        cx: &mut ScanContext,
        msg: &HttpMessage,
        _id: i32,
        source: &Source,
    ) -> Result<(), RuleError> {
        scan(cx, msg, source, PREFIX, true, "http://")
    }
}
