//! Rules that never raise an alert in the baseline (ZAP runs `-silent`, without user scripts).

use crate::web::pscan::messages;
use crate::web::pscan::scan::PassiveScanRule;

/// 10116 `ZapVersionScanRule`: in `-silent` mode there is never check-for-updates information,
/// so `scanHttpRequestSend` returns before reading or recording anything.
#[derive(Default)]
pub struct ZapVersion;

impl PassiveScanRule for ZapVersion {
    fn plugin_id(&self) -> i32 {
        10116
    }
    fn name(&self) -> String {
        messages::string("pscanrules.zapversion.name")
    }
}

/// 50001 `ScriptsPassiveScanner`: runs the enabled passive scripts, of which there are none.
#[derive(Default)]
pub struct ScriptsPassive;

impl PassiveScanRule for ScriptsPassive {
    fn plugin_id(&self) -> i32 {
        50001
    }
    fn name(&self) -> String {
        messages::string("scripts.scanRules.pscan.name")
    }
    fn applies_to_history_type(&self, _history_type: i32) -> bool {
        true
    }
}

/// 50003 `StatsPassiveScanner`: only counts statistics.
#[derive(Default)]
pub struct Stats;

impl PassiveScanRule for Stats {
    fn plugin_id(&self) -> i32 {
        50003
    }
    fn name(&self) -> String {
        messages::string("pscan.stats.passivescanner.title")
    }
    fn applies_to_history_type(&self, _history_type: i32) -> bool {
        true
    }
}
