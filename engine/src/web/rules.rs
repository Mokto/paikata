//! Ports of the ZAP 2.17 passive scan rules the baseline runs (Apache-2.0).
//!
//! Each rule is checked against ZAP itself: `tests` replays every case of tests/web/rules/cases
//! through [`PassiveScan`](super::pscan::scan::PassiveScan) with the rules of [`all`] and compares
//! their alerts with tests/web/rules/expected/<file>.jsonl, which tests/web/rules/oracle.sh records.

mod noop;
#[cfg(test)]
mod tests;

use super::pscan::scan::{PassiveScanRule, RuleFactory};

fn rule<R: PassiveScanRule + Default + 'static>() -> Box<dyn PassiveScanRule> {
    Box::new(R::default())
}

/// Every ported rule, in any order (`PassiveScan::new` orders them as ZAP does).
pub(crate) fn all() -> Vec<RuleFactory> {
    vec![
        rule::<noop::ZapVersion>,
        rule::<noop::ScriptsPassive>,
        rule::<noop::Stats>,
    ]
}
