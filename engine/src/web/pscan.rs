//! Port of ZAP 2.17 pscan behaviour (Apache-2.0): the passive scan task (pscan add-on 0.6),
//! alerts as core models them, and the alert tree the reports add-on 0.46 writes out.

pub mod alert;
// ponytail: reuses the Jericho port's Java 17 `Character` case tables by path; switch to a
// `pub(crate)` re-export from `jericho` when that module can change.
#[allow(clippy::duplicate_mod)]
#[path = "jericho/chars.rs"]
mod chars;
pub mod messages;
pub mod scan;
pub mod store;
#[cfg(test)]
mod tests;
