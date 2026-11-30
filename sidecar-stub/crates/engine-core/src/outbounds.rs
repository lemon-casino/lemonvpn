//! Per-outbound counters behind `GET /api/v1/runtime/outbounds`.
//!
//! The engine attributes a tunnel to the outbound the routing decision named.
//! A group therefore carries its members' traffic, and the member rows keep the
//! connections they carried without counting the same bytes twice, so the sum
//! of the rows stays equal to the runtime totals.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use crate::config;
use crate::json;
use crate::state;

#[derive(Default)]
pub struct Counters {
    active: AtomicU64,
    total: AtomicU64,
    upload: AtomicU64,
    download: AtomicU64,
    errors: AtomicU64,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Totals {
    active: u64,
    total: u64,
    upload: u64,
    download: u64,
    errors: u64,
}

impl Totals {
    fn add(&mut self, counters: &Counters) {
        self.active += counters.active.load(Ordering::Relaxed);
        self.total = self.total.saturating_add(counters.total.load(Ordering::Relaxed));
        self.upload = self.upload.saturating_add(counters.upload.load(Ordering::Relaxed));
        self.download = self.download.saturating_add(counters.download.load(Ordering::Relaxed));
        self.errors = self.errors.saturating_add(counters.errors.load(Ordering::Relaxed));
    }
}

type Key = (String, &'static str);

#[derive(Default)]
struct Registry {
    entries: BTreeMap<Key, Arc<Counters>>,
    configured: BTreeSet<Key>,
    retired: Totals,
}

impl Registry {
    fn entry(&mut self, name: &str, kind: &'static str) -> Arc<Counters> {
        Arc::clone(self.entries.entry((name.to_owned(), kind)).or_default())
    }

    fn retire_unused(&mut self) {
        let retired = &mut self.retired;
        let configured = &self.configured;
        self.entries.retain(|key, counters| {
            if configured.contains(key) || Arc::strong_count(counters) != 1 {
                return true;
            }
            retired.add(counters);
            false
        });
    }
}

static OUTBOUNDS: OnceLock<Mutex<Registry>> = OnceLock::new();

fn registry() -> MutexGuard<'static, Registry> {
    OUTBOUNDS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub(crate) fn catalog_changed(seed: &[Key]) {
    let mut registry = registry();
    registry.configured = seed.iter().cloned().collect();
    registry.retire_unused();
}

/// A cheap byte counter for the tunnel's two directions.
#[derive(Clone)]
pub struct Handle(Arc<Counters>);

impl Handle {
    pub fn upload(&self, bytes: u64) {
        self.0.upload.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn download(&self, bytes: u64) {
        self.0.download.fetch_add(bytes, Ordering::Relaxed);
    }
}

/// One open tunnel's attribution; dropping it closes the active count.
pub struct Meter {
    handle: Handle,
}

impl Meter {
    pub fn open(decision: &config::Decision) -> Meter {
        let mut registry = registry();
        let counters = registry.entry(&decision.outbound, kind_of(decision));
        counters.active.fetch_add(1, Ordering::Relaxed);
        counters.total.fetch_add(1, Ordering::Relaxed);
        Meter {
            handle: Handle(counters),
        }
    }

    pub fn handle(&self) -> Handle {
        self.handle.clone()
    }
}

impl Drop for Meter {
    fn drop(&mut self) {
        self.handle.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A dial that failed before a tunnel existed. A policy block is not an error.
pub fn record_error(decision: &config::Decision) {
    if decision.blocked() {
        return;
    }
    registry().entry(&decision.outbound, kind_of(decision))
        .errors
        .fetch_add(1, Ordering::Relaxed);
}

fn kind_of(decision: &config::Decision) -> &'static str {
    if decision.outbound == "direct" || decision.outbound == "block" {
        "builtin"
    } else if decision
        .chain
        .last()
        .is_some_and(|leaf| leaf == &decision.outbound)
    {
        "node"
    } else {
        "group"
    }
}

/// Every outbound the configuration names appears, with zeros when unused.
pub fn snapshot(seed: &[Key]) -> String {
    let configured: BTreeSet<_> = seed.iter().collect();
    let (rows, retired) = {
        let mut registry = registry();
        registry.retire_unused();
        let rows = configured.iter().map(|&key| {
            let mut totals = Totals::default();
            if let Some(counters) = registry.entries.get(key) {
                totals.add(counters);
            }
            (key, totals)
        }).collect::<Vec<_>>();
        let mut retired = registry.retired;
        for (key, counters) in &registry.entries {
            if !configured.contains(key) {
                retired.add(counters);
            }
        }
        (rows, retired)
    };
    let retired_key = (retired_name(seed), "builtin");
    let rows = rows.into_iter()
        .chain((retired != Totals::default()).then_some((&retired_key, retired)))
        .map(|((name, kind), counters)| {
            format!(
                concat!(
                    r#"{{"name":"{}","kind":"{}","active_connections":{},"#,
                    r#""total_connections":"{}","upload_bytes":"{}","download_bytes":"{}","errors":"{}"}}"#
                ),
                json::escape(name),
                kind,
                counters.active,
                counters.total,
                counters.upload,
                counters.download,
                counters.errors,
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    format!(
        r#"{{"observed_at":"{}","counter_since":"{}","outbounds":[{rows}]}}"#,
        state::iso8601(std::time::SystemTime::now()),
        state::iso8601(state::started()),
    )
}

fn retired_name(seed: &[Key]) -> String {
    let names: BTreeSet<_> = seed.iter().map(|(name, _)| name.as_str()).collect();
    let label = "已移除出站";
    if !names.contains(label) {
        return label.to_owned();
    }
    (2..)
        .map(|index| format!("{label} #{index}"))
        .find(|candidate| !names.contains(candidate.as_str()))
        .expect("finite outbound names")
}

#[cfg(test)]
mod tests {
    use super::snapshot;

    #[test]
    fn regression_removed_outbound_totals_do_not_transfer_to_a_reused_name() {
        let mut registry = super::Registry::default();
        let current = ("reused".to_owned(), "group");
        registry.configured.insert(current.clone());
        let previous = registry.entry("reused", "node");
        previous.download.store(42, super::Ordering::Relaxed);
        let new = registry.entry(&current.0, current.1);
        assert_eq!(new.download.load(super::Ordering::Relaxed), 0);
        registry.retire_unused();
        assert_eq!(registry.retired.download, 0);
        drop(previous);
        registry.retire_unused();
        assert_eq!(registry.retired.download, 42);
        assert_eq!(registry.entries.len(), 1);
    }

    #[test]
    fn reports_seeded_outbounds_with_their_counters() {
        let body = snapshot(&[("direct".to_owned(), "builtin")]);
        assert!(body.contains(r#""name":"direct""#));
        assert!(body.contains(r#""kind":"builtin""#));
        assert!(body.contains(r#""upload_bytes":""#));
        assert!(body.contains(r#""active_connections":"#));
    }
}
