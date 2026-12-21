//! 10113 `VerificationDetectionScanRule` (authhelper 0.44.0).
//!
//! The rule only acts on a context whose `AuthUtils.getVerificationDetailsForContext` is set.
//! That map is filled by `SessionDetectionScanRule` for contexts with auto-detect session
//! management and by `VerificationDetectionProcessor`, which only this rule starts once the map
//! is set. Scan contexts are URL patterns that keep ZAP's defaults (cookie-based session
//! management, manual authentication, no users), so the map stays empty and nothing this rule
//! reads before that check can throw: it never raises or fails.

use super::authhelper::HISTORY_TYPES;
use crate::web::pscan::messages;
use crate::web::pscan::scan::PassiveScanRule;

#[derive(Default)]
pub struct VerificationDetection;

impl PassiveScanRule for VerificationDetection {
    fn plugin_id(&self) -> i32 {
        10113
    }

    fn name(&self) -> String {
        messages::string("authhelper.verification-detect.name")
    }

    fn applies_to_history_type(&self, history_type: i32) -> bool {
        HISTORY_TYPES.contains(&history_type)
    }
}
