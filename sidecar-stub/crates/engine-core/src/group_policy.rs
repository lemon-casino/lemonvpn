//! Stateful group policies. Reading the API never advances a routing cursor.
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::config::{self, Group, Node, Policy};
use crate::runtime::Shutdown;
use ring::rand::{SecureRandom, SystemRandom};

const CHECK_INTERVAL: Duration = Duration::from_secs(60);
const HEALTH_TTL: Duration = Duration::from_secs(180);
const BASE_FAILURE_COOLDOWN: Duration = Duration::from_secs(15);
const MAX_FAILURE_COOLDOWN: Duration = Duration::from_secs(300);
const MIDSTREAM_COOLDOWN: Duration = Duration::from_secs(30);
const FAILURE_COALESCE_WINDOW: Duration = Duration::from_secs(5);
const SINGLE_TARGET_WINDOW: Duration = Duration::from_secs(60);
const RECENT_TRAFFIC_GRACE: Duration = Duration::from_secs(30);
const PENALTY_HALF_LIFE_SECS: f64 = 120.0;
const MAX_NODE_PENALTY_MS: f64 = 4000.0;
const MAX_HOST_PENALTY_MS: f64 = 600.0;
const HOST_PENALTY_SHARE: f64 = 0.25;
const NODE_PENALIZED_THRESHOLD_MS: f64 = 100.0;
const HOST_PENALIZED_THRESHOLD_MS: f64 = 250.0;
const UI_NODE_DEGRADED_THRESHOLD_MS: f64 = 50.0;
const UI_HOST_DEGRADED_THRESHOLD_MS: f64 = 200.0;
const MIDSTREAM_RESET_PENALTY_MS: f64 = 600.0;
const WRITE_STALL_PENALTY_MS: f64 = 1200.0;
const HYSTERESIS_MIN_DELTA_MS: f64 = 25.0;
const HYSTERESIS_MIN_RATIO: f64 = 0.15;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DegradationKind {
    MidstreamReset,
    WriteStall,
}

impl DegradationKind {
    fn label(self) -> &'static str {
        match self {
            Self::MidstreamReset => "midstream_reset",
            Self::WriteStall => "write_stall",
        }
    }

    fn penalty_ms(self) -> f64 {
        match self {
            Self::MidstreamReset => MIDSTREAM_RESET_PENALTY_MS,
            Self::WriteStall => WRITE_STALL_PENALTY_MS,
        }
    }
}

fn decay(value: f64, updated: Option<Instant>, now: Instant) -> f64 {
    let Some(at) = updated else {
        return 0.0;
    };
    if value <= 0.1 {
        return 0.0;
    }
    let elapsed = now.saturating_duration_since(at).as_secs_f64();
    let decayed = value * 0.5_f64.powf(elapsed / PENALTY_HALF_LIFE_SECS);
    if decayed < 1.0 { 0.0 } else { decayed }
}

fn backoff_duration(base: Duration, streak: u32) -> Duration {
    let shift = streak.saturating_sub(1).min(5);
    let multiplier = 1u32 << shift;
    base.saturating_mul(multiplier).min(MAX_FAILURE_COOLDOWN)
}

fn shared_host_key(node: &Node) -> Option<String> {
    let host = node.host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
    if host.is_empty() || host == "localhost" {
        return None;
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        if ip.is_loopback() {
            return None;
        }
    }
    Some(host)
}

#[derive(Default)]
struct HostHealth {
    penalty_ms: f64,
    penalty_updated: Option<Instant>,
    degradations: u32,
}

impl HostHealth {
    fn current_penalty(&self, now: Instant) -> f64 {
        decay(self.penalty_ms, self.penalty_updated, now)
    }

    fn add_penalty(&mut self, amount: f64, now: Instant) {
        let current = self.current_penalty(now);
        self.penalty_ms = (current + amount).min(MAX_HOST_PENALTY_MS);
        self.penalty_updated = Some(now);
        self.degradations = self.degradations.saturating_add(1);
    }

    fn on_healthy_member_success(&mut self, now: Instant) {
        let current = self.current_penalty(now);
        if current <= 0.0 {
            self.penalty_ms = 0.0;
            return;
        }
        let next = current * 0.7;
        self.penalty_ms = if next < 1.0 { 0.0 } else { next };
        self.penalty_updated = Some(now);
    }
}

#[derive(Default)]
struct Health {
    checks: VecDeque<(bool, Option<f64>)>,
    dials: VecDeque<bool>,
    moving: Option<f64>,
    dial_delay: Option<f64>,
    last_check: Option<(Instant, bool)>,
    last_success: Option<Instant>,
    last_failure: Option<Instant>,
    last_penalty_tick: Option<Instant>,
    consecutive_failures: u32,
    cooldown_until: Option<Instant>,
    penalty_ms: f64,
    penalty_updated: Option<Instant>,
    degradations: u32,
    last_degradation: Option<&'static str>,
    recent_failed_targets: VecDeque<(String, Instant)>,
}

#[derive(Clone, Copy)]
struct Quality {
    available: bool,
    recoverable: bool,
    penalized: bool,
    confirmed_healthy: bool,
    moving: f64,
    average: f64,
    latest: f64,
    score: f64,
}

impl Health {
    fn current_penalty(&self, now: Instant) -> f64 {
        decay(self.penalty_ms, self.penalty_updated, now)
    }

    fn in_cooldown(&self, now: Instant) -> bool {
        self.cooldown_until.is_some_and(|until| now < until)
    }

    /// Coalesce concurrent failures bursting within a few seconds into one
    /// strike so a batch of simultaneous client retries cannot immediately
    /// max out exponential backoff and penalty scores.
    fn within_coalesce_window(&self, now: Instant) -> bool {
        self.last_penalty_tick
            .is_some_and(|at| now.saturating_duration_since(at) < FAILURE_COALESCE_WINDOW)
    }

    /// Distinguish a single blocked/non-existent destination (e.g. a geo-blocked
    /// IP checker or invalid search-domain query) from a genuinely broken relay:
    /// if the node had recent successful traffic and only 1 distinct destination
    /// host returned `NoResponse` within the window, do not penalize the node.
    fn is_isolated_target_failure(&mut self, target_host: Option<&str>, now: Instant) -> bool {
        let Some(raw) = target_host else {
            return false;
        };
        let normalized = raw.trim().trim_matches(['[', ']']).to_ascii_lowercase();
        if normalized.is_empty() {
            return false;
        }
        while let Some((_, at)) = self.recent_failed_targets.front() {
            if now.saturating_duration_since(*at) > SINGLE_TARGET_WINDOW {
                self.recent_failed_targets.pop_front();
            } else {
                break;
            }
        }
        self.recent_failed_targets.push_back((normalized, now));
        while self.recent_failed_targets.len() > 16 {
            self.recent_failed_targets.pop_front();
        }
        let distinct: HashSet<&str> = self
            .recent_failed_targets
            .iter()
            .map(|(host, _)| host.as_str())
            .collect();
        let active_healthy = self
            .last_success
            .is_some_and(|ok| now.saturating_duration_since(ok) <= RECENT_TRAFFIC_GRACE);
        distinct.len() < 2 && active_healthy
    }

    fn add_penalty(&mut self, amount: f64, reason: &'static str, now: Instant) -> bool {
        if self.within_coalesce_window(now) {
            self.last_degradation = Some(reason);
            return false;
        }
        let current = self.current_penalty(now);
        self.penalty_ms = (current + amount).min(MAX_NODE_PENALTY_MS);
        self.penalty_updated = Some(now);
        self.last_penalty_tick = Some(now);
        self.degradations = self.degradations.saturating_add(1);
        self.last_degradation = Some(reason);
        true
    }

    fn record_failure(&mut self, base_cooldown: Duration, now: Instant) -> bool {
        self.last_failure = Some(now);
        if self.within_coalesce_window(now) {
            return false;
        }
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let until = now + backoff_duration(base_cooldown, self.consecutive_failures);
        self.cooldown_until = Some(self.cooldown_until.map_or(until, |prev| prev.max(until)));
        true
    }

    fn record_success(&mut self, now: Instant) {
        self.last_success = Some(now);
        // Never let a single concurrent connection wipe out an active failure
        // backoff; only decay the failure streak once the cooldown has elapsed.
        if !self.in_cooldown(now) {
            self.consecutive_failures = self.consecutive_failures.saturating_sub(1);
            if self.consecutive_failures == 0 {
                self.cooldown_until = None;
            }
        }
    }

    fn quality(&self, now: Instant, network: &str, host_penalty_ms: f64) -> Quality {
        let failed_check = self.last_check.is_some_and(|(at, good)| {
            !good
                && now.saturating_duration_since(at) < HEALTH_TTL
                && self.last_success.is_none_or(|ok| ok < at)
        });
        let failed_dial = self.in_cooldown(now);
        let samples: Vec<f64> = self
            .checks
            .iter()
            .filter_map(|(ok, delay)| ok.then_some(*delay).flatten())
            .collect();
        let average = if samples.is_empty() {
            None
        } else {
            Some(samples.iter().sum::<f64>() / samples.len() as f64)
        };
        let jitter = average.map_or(0.0, |avg| {
            samples
                .iter()
                .map(|sample| (sample - avg).abs())
                .sum::<f64>()
                / samples.len() as f64
        });
        let total = self.checks.len() + self.dials.len();
        let good = self.checks.iter().filter(|(ok, _)| *ok).count()
            + self.dials.iter().filter(|ok| **ok).count();
        let reliability = (good + 1) as f64 / (total + 2) as f64;
        let delay = self.moving.or(self.dial_delay).unwrap_or(1000.0);
        let node_penalty = self.current_penalty(now);
        let runtime_penalty = node_penalty + host_penalty_ms;
        // A DNS-only UDP benchmark failure can belong to the resolver, rather than the entire tunnel.
        // Penalize its ranking while keeping a usable relay available for actual UDP traffic.
        let udp_penalty = if network == "udp" && failed_check {
            5000.0
        } else {
            0.0
        };
        let total_penalty = runtime_penalty + udp_penalty;
        let available = (!failed_check || network == "udp") && !failed_dial;
        let penalized = node_penalty >= NODE_PENALIZED_THRESHOLD_MS
            || host_penalty_ms >= HOST_PENALIZED_THRESHOLD_MS
            || failed_dial;
        let last_issue = match (self.last_failure, self.last_penalty_tick) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let recent_good_check = self.last_check.is_some_and(|(at, good)| {
            good
                && now.saturating_duration_since(at) < HEALTH_TTL
                && last_issue.is_none_or(|issue| at >= issue)
        });
        let recent_good_success = self.last_success.is_some_and(|at| {
            now.saturating_duration_since(at) < HEALTH_TTL
                && last_issue.is_none_or(|issue| at >= issue)
        });
        let confirmed_healthy =
            available && !penalized && (recent_good_check || recent_good_success);
        Quality {
            available,
            recoverable: !failed_dial,
            penalized,
            confirmed_healthy,
            moving: self.moving.or(self.dial_delay).unwrap_or(1e12) + total_penalty,
            average: average.or(self.dial_delay).unwrap_or(1e12) + total_penalty,
            latest: samples.last().copied().or(self.dial_delay).unwrap_or(1e12) + total_penalty,
            score: delay / reliability.powi(2)
                + jitter
                + total_penalty
                + if total == 0 { 2000.0 } else { 0.0 },
        }
    }
}

#[derive(Default)]
struct Cursor {
    signature: String,
    next: usize,
    last: Option<String>,
}

#[derive(Default)]
struct State {
    health: HashMap<String, Health>,
    hosts: HashMap<(String, String), HostHealth>,
    cursors: HashMap<(String, String), Cursor>,
    checks: HashMap<String, Instant>,
    chains: HashMap<String, ChainHealth>,
}
struct ChainHealth {
    nodes: Vec<String>,
    network: String,
    successes: u64,
    failures: u64,
    consecutive_failures: u32,
    last_success: Option<Instant>,
    last_failure: Option<Instant>,
    last_failure_tick: Option<Instant>,
    retry: Instant,
    touched: Instant,
    degradations: u32,
    last_degradation: Option<&'static str>,
    recent_failed_targets: VecDeque<(String, Instant)>,
    probe_ok: Option<bool>,
    probe_latency_ms: Option<u32>,
    probe_at: Option<Instant>,
    probe_error: Option<String>,
}

impl ChainHealth {
    fn new(nodes: &[Node], network: &str, now: Instant) -> Self {
        Self {
            nodes: nodes.iter().map(|n| n.name.clone()).collect(),
            network: network.into(),
            successes: 0,
            failures: 0,
            consecutive_failures: 0,
            last_success: None,
            last_failure: None,
            last_failure_tick: None,
            retry: now,
            touched: now,
            degradations: 0,
            last_degradation: None,
            recent_failed_targets: VecDeque::new(),
            probe_ok: None,
            probe_latency_ms: None,
            probe_at: None,
            probe_error: None,
        }
    }

    fn in_backoff(&self, now: Instant) -> bool {
        self.last_failure
            .is_some_and(|failure| self.last_success.is_none_or(|success| success < failure))
            && now < self.retry
    }

    fn within_coalesce_window(&self, now: Instant) -> bool {
        self.last_failure_tick
            .is_some_and(|at| now.saturating_duration_since(at) < FAILURE_COALESCE_WINDOW)
    }

    fn is_isolated_target_failure(&mut self, target_host: Option<&str>, now: Instant) -> bool {
        let Some(raw) = target_host else {
            return false;
        };
        let normalized = raw.trim().trim_matches(['[', ']']).to_ascii_lowercase();
        if normalized.is_empty() {
            return false;
        }
        while let Some((_, at)) = self.recent_failed_targets.front() {
            if now.saturating_duration_since(*at) > SINGLE_TARGET_WINDOW {
                self.recent_failed_targets.pop_front();
            } else {
                break;
            }
        }
        self.recent_failed_targets.push_back((normalized, now));
        while self.recent_failed_targets.len() > 16 {
            self.recent_failed_targets.pop_front();
        }
        let distinct: HashSet<&str> = self
            .recent_failed_targets
            .iter()
            .map(|(host, _)| host.as_str())
            .collect();
        let active_healthy = self
            .last_success
            .is_some_and(|ok| now.saturating_duration_since(ok) <= RECENT_TRAFFIC_GRACE);
        distinct.len() < 2 && active_healthy
    }

    fn record_coalesced_failure(&mut self, base: Duration, now: Instant) {
        self.failures += 1;
        self.last_failure = Some(now);
        if self.within_coalesce_window(now) {
            return;
        }
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.last_failure_tick = Some(now);
        let until = now + backoff_duration(base, self.consecutive_failures);
        self.retry = self.retry.max(until);
    }

    fn record_success(&mut self, now: Instant) {
        self.successes += 1;
        self.consecutive_failures = 0;
        self.last_success = Some(now);
        self.retry = now;
    }
}

fn chain_key(nodes: &[Node], network: &str) -> String {
    crate::sha256::hex(
        format!(
            "{network}:{:?}",
            nodes.iter().map(identity).collect::<Vec<_>>()
        )
        .as_bytes(),
    )
}

fn ensure_chain_entry<'a>(
    state: &'a mut State,
    nodes: &[Node],
    network: &str,
    now: Instant,
) -> &'a mut ChainHealth {
    state
        .chains
        .retain(|_, v| v.touched.elapsed() < Duration::from_secs(3600));
    let key = chain_key(nodes, network);
    if state.chains.len() >= 512 && !state.chains.contains_key(&key) {
        if let Some(oldest) = state
            .chains
            .iter()
            .min_by_key(|(_, v)| v.touched)
            .map(|(k, _)| k.clone())
        {
            state.chains.remove(&oldest);
        }
    }
    let health = state
        .chains
        .entry(key)
        .or_insert_with(|| ChainHealth::new(nodes, network, now));
    health.touched = now;
    health
}

pub(crate) fn chain_result(nodes: &[Node], network: &str, good: bool) {
    chain_result_for_target(nodes, network, None, good);
}

pub(crate) fn chain_dial_failure(nodes: &[Node], network: &str, target_host: Option<&str>) {
    if target_host.is_some_and(|host| is_ipv6_only_target(host) || is_non_public_target(host)) {
        return;
    }
    let mut state = state();
    let now = Instant::now();
    let health = ensure_chain_entry(&mut state, nodes, network, now);
    health.last_degradation = Some("dial_failed");
    health.record_coalesced_failure(BASE_FAILURE_COOLDOWN, now);
}

pub(crate) fn chain_result_for_target(
    nodes: &[Node],
    network: &str,
    target_host: Option<&str>,
    good: bool,
) {
    if !good
        && target_host.is_some_and(|host| is_ipv6_only_target(host) || is_non_public_target(host))
    {
        return;
    }
    let mut state = state();
    let now = Instant::now();
    let health = ensure_chain_entry(&mut state, nodes, network, now);
    if good {
        health.record_success(now);
    } else if !health.is_isolated_target_failure(target_host, now) {
        health.last_degradation = Some("relay_failed");
        health.record_coalesced_failure(BASE_FAILURE_COOLDOWN, now);
    }
}

pub(crate) fn chain_degraded(nodes: &[Node], kind: DegradationKind) {
    let mut state = state();
    let now = Instant::now();
    let health = ensure_chain_entry(&mut state, nodes, "tcp", now);
    health.last_degradation = Some(kind.label());
    if health.within_coalesce_window(now) {
        return;
    }
    health.degradations = health.degradations.saturating_add(1);
    health.last_failure_tick = Some(now);
    if matches!(kind, DegradationKind::WriteStall) || health.degradations >= 2 {
        health.failures += 1;
        health.last_failure = Some(now);
        health.consecutive_failures = health.consecutive_failures.saturating_add(1);
        let until = now + backoff_duration(MIDSTREAM_COOLDOWN, health.consecutive_failures);
        health.retry = health.retry.max(until);
    }
}

pub(crate) fn chain_probe_result(
    nodes: &[Node],
    network: &str,
    good: bool,
    latency_ms: Option<u32>,
    error: Option<&str>,
) {
    let mut state = state();
    let now = Instant::now();
    let health = ensure_chain_entry(&mut state, nodes, network, now);
    health.probe_ok = Some(good);
    health.probe_latency_ms = latency_ms;
    health.probe_at = Some(now);
    health.probe_error = error.map(str::to_owned);
    if good {
        health.record_success(now);
    } else {
        health.last_degradation = Some("probe_failed");
        health.record_coalesced_failure(BASE_FAILURE_COOLDOWN, now);
    }
}

pub(crate) fn is_chain_in_backoff(nodes: &[Node], network: &str) -> bool {
    let state = state();
    let Some(health) = state.chains.get(&chain_key(nodes, network)) else {
        return false;
    };
    health.in_backoff(Instant::now())
}

pub(crate) fn chain_ready(nodes: &[Node], network: &str, reserve: bool) -> bool {
    let mut state = state();
    let Some(health) = state.chains.get_mut(&chain_key(nodes, network)) else {
        return true;
    };
    let now = Instant::now();
    if health
        .last_failure
        .is_some_and(|failure| health.last_success.is_none_or(|success| success < failure))
    {
        if now < health.retry {
            return false;
        }
        if reserve {
            health.retry = now + BASE_FAILURE_COOLDOWN;
        }
    }
    true
}

pub(crate) fn chain_health_snapshot(nodes: &[Node], network: &str) -> serde_json::Value {
    let state = state();
    let now = Instant::now();
    let Some(v) = state.chains.get(&chain_key(nodes, network)) else {
        return serde_json::Value::Null;
    };
    let retry_after_ms = if v.in_backoff(now) {
        v.retry.saturating_duration_since(now).as_millis() as u64
    } else {
        0
    };
    let probe_state = v.probe_ok.map(|ok| if ok { "healthy" } else { "unavailable" });
    let probe_age_ms = v
        .probe_at
        .map(|at| now.saturating_duration_since(at).as_millis() as u64);
    serde_json::json!({
        "retry_after_ms": retry_after_ms,
        "consecutive_failures": v.consecutive_failures,
        "successes": v.successes,
        "failures": v.failures,
        "degradations": v.degradations,
        "last_degradation": v.last_degradation,
        "probe_state": probe_state,
        "probe_latency_ms": v.probe_latency_ms,
        "probe_error": v.probe_error,
        "probe_age_ms": probe_age_ms,
    })
}

pub(crate) fn chain_statistics() -> serde_json::Value {
    let state = state();
    let now = Instant::now();
    serde_json::json!({
        "scope": "whole chain; failing hop unknown",
        "chains": state.chains.values().map(|v| serde_json::json!({
            "nodes": v.nodes,
            "network": v.network,
            "successes": v.successes,
            "failures": v.failures,
            "consecutive_failures": v.consecutive_failures,
            "degradations": v.degradations,
            "last_degradation": v.last_degradation,
            "probe_latency_ms": v.probe_latency_ms,
            "retry_after_ms": if v.in_backoff(now) { v.retry.saturating_duration_since(now).as_millis() as u64 } else { 0 },
        })).collect::<Vec<_>>()
    })
}

static STATE: OnceLock<Mutex<State>> = OnceLock::new();
fn state() -> MutexGuard<'static, State> {
    STATE
        .get_or_init(|| Mutex::new(State::default()))
        .lock()
        .unwrap_or_else(|error| error.into_inner())
}

// Include the endpoint and credentials so replacing a node never inherits another node's health.
fn identity(node: &Node) -> String {
    crate::sha256::hex(
        format!(
            "{:?}",
            (
                &node.name,
                &node.protocol,
                &node.host,
                node.port,
                &node.username,
                &node.password,
                &node.link
            )
        )
        .as_bytes(),
    )
}
fn key(node: &Node, network: &str) -> String {
    format!("{}/{network}", identity(node))
}

fn record_host_penalty(state: &mut State, node: &Node, network: &str, amount: f64, now: Instant) {
    let Some(host) = shared_host_key(node) else {
        return;
    };
    let host_key = (host, network.to_owned());
    if state.hosts.len() >= 512 && !state.hosts.contains_key(&host_key) {
        state.hosts.retain(|_, entry| entry.current_penalty(now) >= 1.0);
        if state.hosts.len() >= 512 {
            if let Some(oldest) = state
                .hosts
                .iter()
                .min_by_key(|(_, entry)| entry.penalty_updated)
                .map(|(k, _)| k.clone())
            {
                state.hosts.remove(&oldest);
            }
        }
    }
    state.hosts.entry(host_key).or_default().add_penalty(amount, now);
}

fn host_penalty(state: &State, node: &Node, network: &str, now: Instant) -> f64 {
    shared_host_key(node)
        .and_then(|host| state.hosts.get(&(host, network.to_owned())))
        .map_or(0.0, |entry| entry.current_penalty(now))
}

fn decay_host_penalty_if_member_healthy(
    state: &mut State,
    node: &Node,
    network: &str,
    member_clean: bool,
    now: Instant,
) {
    if !member_clean {
        return;
    }
    let Some(host) = shared_host_key(node) else {
        return;
    };
    if let Some(entry) = state.hosts.get_mut(&(host, network.to_owned())) {
        entry.on_healthy_member_success(now);
    }
}

pub(crate) fn probe_result(node: &Node, network: &str, good: bool, delay: Option<u32>) {
    config::sync_chain_selections();
    let mut state = state();
    let now = Instant::now();
    let mut member_clean = false;
    {
        let health = state.health.entry(key(node, network)).or_default();
        let delay = delay.map(|delay| delay as f64);
        health.last_check = Some((now, good));
        health.checks.push_back((good, delay));
        while health.checks.len() > 10 {
            health.checks.pop_front();
        }
        if good {
            if let Some(delay) = delay {
                health.moving = Some(
                    health
                        .moving
                        .map_or(delay, |previous| previous * 0.7 + delay * 0.3),
                );
            }
            health.record_success(now);
            member_clean = !health.in_cooldown(now)
                && health.current_penalty(now) < NODE_PENALIZED_THRESHOLD_MS;
        }
    }
    if good {
        decay_host_penalty_if_member_healthy(&mut state, node, network, member_clean, now);
    }
    drop(state);
    config::sync_chain_selections();
}

pub(crate) fn dial_result(node: &Node, network: &str, good: bool, delay: Duration) {
    config::sync_chain_selections();
    let mut state = state();
    let now = Instant::now();
    let health = state.health.entry(key(node, network)).or_default();
    health.dials.push_back(good);
    while health.dials.len() > 32 {
        health.dials.pop_front();
    }
    if good {
        health.record_success(now);
        let delay = delay.as_secs_f64() * 1000.0;
        health.dial_delay = Some(
            health
                .dial_delay
                .map_or(delay, |previous| previous * 0.7 + delay * 0.3),
        );
    } else {
        health.record_failure(BASE_FAILURE_COOLDOWN, now);
        if health.add_penalty(MIDSTREAM_RESET_PENALTY_MS, "dial_failed", now) {
            record_host_penalty(
                &mut state,
                node,
                network,
                MIDSTREAM_RESET_PENALTY_MS * HOST_PENALTY_SHARE,
                now,
            );
        }
    }
    drop(state);
    config::sync_chain_selections();
}

/// A compatibility core acknowledges SOCKS before dialing the remote node.
/// Only returned payload proves that relay usable; never rank its loopback
/// handshake latency as the node's latency.
pub(crate) fn relay_result(node: &Node, good: bool) {
    relay_result_for_target(node, None, good);
}

pub(crate) fn is_ipv6_only_target(target_host: &str) -> bool {
    let trimmed = target_host.trim().trim_matches(['[', ']']).trim_end_matches('.');
    if trimmed.parse::<std::net::Ipv6Addr>().is_ok() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.split('.').any(|label| {
        matches!(
            label,
            "ipv6" | "dns6" | "ds6" | "v6" | "ipv6only" | "test-ipv6" | "ipv6-test"
        )
    })
}

fn is_subscription_banner_node(node: &Node) -> bool {
    if node.provider.is_none() {
        return false;
    }
    let host_trimmed = node.host.trim().trim_matches(['[', ']']);
    if matches!(host_trimmed, "0.0.0.0" | "::")
        || (node.port <= 1 && matches!(host_trimmed, "127.0.0.1" | "::1" | "localhost"))
    {
        return true;
    }
    let name = node.name.trim();
    const BANNER_KEYWORDS: &[&str] = &[
        "剩余流量",
        "套餐到期",
        "距离下次重置",
        "流量重置",
        "到期时间",
        "过期时间",
        "官网：",
        "官网:",
        "最新官网",
        "订阅地址",
        "网址：",
        "网址:",
    ];
    BANNER_KEYWORDS.iter().any(|kw| name.contains(kw))
}

pub(crate) fn is_non_public_target(target_host: &str) -> bool {
    let trimmed = target_host.trim().trim_matches(['[', ']']).trim_end_matches('.');
    trimmed
        .parse::<std::net::IpAddr>()
        .is_ok_and(crate::config::is_non_public_ip)
}

pub(crate) fn relay_result_for_target(node: &Node, target_host: Option<&str>, good: bool) {
    relay_result_for_network(node, "tcp", target_host, good);
}

pub(crate) fn relay_result_for_network(
    node: &Node,
    network: &str,
    target_host: Option<&str>,
    good: bool,
) {
    let network = if network == "udp" { "udp" } else { "tcp" };
    if !good
        && target_host.is_some_and(|host| is_ipv6_only_target(host) || is_non_public_target(host))
    {
        // An IPv4-only proxy node failing on an explicit IPv6-only probe target,
        // or a remote public proxy failing to reach a private RFC1918/loopback LAN IP,
        // must not degrade or penalize the node's health score.
        return;
    }
    let mut state = state();
    let now = Instant::now();
    let mut member_clean = false;
    let mut should_penalize_host = false;
    {
        let health = state.health.entry(key(node, network)).or_default();
        if good {
            health.dials.push_back(true);
            while health.dials.len() > 32 {
                health.dials.pop_front();
            }
            health.record_success(now);
            member_clean = !health.in_cooldown(now)
                && health.current_penalty(now) < NODE_PENALIZED_THRESHOLD_MS;
        } else if !health.is_isolated_target_failure(target_host, now) {
            health.dials.push_back(false);
            while health.dials.len() > 32 {
                health.dials.pop_front();
            }
            health.record_failure(BASE_FAILURE_COOLDOWN, now);
            if health.add_penalty(MIDSTREAM_RESET_PENALTY_MS, "relay_failed", now) {
                should_penalize_host = true;
            }
        }
    }
    if good {
        decay_host_penalty_if_member_healthy(&mut state, node, network, member_clean, now);
    } else if should_penalize_host {
        record_host_penalty(
            &mut state,
            node,
            network,
            MIDSTREAM_RESET_PENALTY_MS * HOST_PENALTY_SHARE,
            now,
        );
    }
    // The policy worker observes this on its next tick. Do not retire a chain
    // from its own first-payload read or while its relay state is locked.
}

/// Passive runtime signal for an established flow that stalled under upload
/// backpressure or was dropped midstream by the upstream relay.
pub(crate) fn relay_degraded(node: &Node, kind: DegradationKind) {
    relay_degraded_at(node, kind, Instant::now());
}

fn relay_degraded_at(node: &Node, kind: DegradationKind, now: Instant) {
    let mut state = state();
    let penalty = kind.penalty_ms();
    let health = state.health.entry(key(node, "tcp")).or_default();
    let struck = health.add_penalty(penalty, kind.label(), now);
    if matches!(kind, DegradationKind::MidstreamReset) && struck {
        health.dials.push_back(false);
        while health.dials.len() > 32 {
            health.dials.pop_front();
        }
        // Repeated midstream resets across distinct windows put the node into
        // a short exponential cooldown so retries immediately move elsewhere.
        if health.degradations >= 2 {
            health.last_failure = Some(now);
            health.consecutive_failures = health.consecutive_failures.saturating_add(1);
            let until = now + backoff_duration(MIDSTREAM_COOLDOWN, health.consecutive_failures);
            health.cooldown_until = Some(health.cooldown_until.map_or(until, |prev| prev.max(until)));
        }
    }
    if struck {
        record_host_penalty(&mut state, node, "tcp", penalty * HOST_PENALTY_SHARE, now);
    }
}

fn metric_cost(policy: Policy, quality: Quality) -> f64 {
    match policy {
        Policy::Average10 => quality.average,
        Policy::LastDelay => quality.latest,
        Policy::Score => quality.score,
        _ => quality.moving,
    }
}

fn should_switch_with_hysteresis(current: Quality, best: Quality, policy: Policy) -> bool {
    if current.penalized || !current.available {
        return true;
    }
    let current_cost = metric_cost(policy, current);
    let best_cost = metric_cost(policy, best);
    if !current_cost.is_finite() || current_cost >= 1e11 {
        return best_cost < current_cost;
    }
    let delta = current_cost - best_cost;
    delta >= HYSTERESIS_MIN_DELTA_MS && best_cost <= current_cost * (1.0 - HYSTERESIS_MIN_RATIO)
}

fn active_pool(candidates: &[(&Node, Quality)]) -> Vec<usize> {
    let healthy: Vec<usize> = candidates
        .iter()
        .enumerate()
        .filter_map(|(idx, (_, quality))| (!quality.penalized).then_some(idx))
        .collect();
    if healthy.is_empty() {
        (0..candidates.len()).collect()
    } else {
        healthy
    }
}

pub(crate) fn select(
    group: &Group,
    nodes: &[Node],
    network: &str,
    advance: bool,
) -> Option<String> {
    select_excluding(group, nodes, network, advance, &HashSet::new())
}

pub(crate) fn select_excluding(
    group: &Group,
    nodes: &[Node],
    network: &str,
    advance: bool,
    excluded: &HashSet<String>,
) -> Option<String> {
    let mut state = state();
    let now = Instant::now();
    let mut candidates: Vec<(&Node, Quality)> = group
        .members
        .iter()
        .filter(|name| !excluded.contains(name.as_str()))
        .filter_map(|name| {
            let node = nodes.iter().find(|node| &node.name == name)?;
            let hp = host_penalty(&state, node, network, now);
            let health = state.health.get(&key(node, network));
            let quality = health.map_or_else(
                || Health::default().quality(now, network, hp),
                |health| health.quality(now, network, hp),
            );
            quality.recoverable.then_some((node, quality))
        })
        .collect();
    // Prefer positive/unknown health as before. If every benchmark failed,
    // allow an actual connection to recover a member instead of leaving the
    // group empty. Actual dial failures still observe exponential cooldown.
    if candidates.iter().any(|(_, quality)| quality.available) {
        candidates.retain(|(_, quality)| quality.available);
    }
    if candidates
        .iter()
        .any(|(node, _)| !is_subscription_banner_node(node))
    {
        candidates.retain(|(node, _)| !is_subscription_banner_node(node));
    }
    if candidates.is_empty() {
        return None;
    }
    let pool = active_pool(&candidates);
    let cursor = state
        .cursors
        .entry((group.name.clone(), network.to_owned()))
        .or_default();
    let signature = format!("{:?}:{:?}", group.policy, group.members);
    if cursor.signature != signature {
        *cursor = Cursor {
            signature,
            ..Cursor::default()
        };
    }
    let held_index = cursor
        .last
        .as_ref()
        .and_then(|last| candidates.iter().position(|(node, _)| &node.name == last));
    let index = match group.policy {
        Policy::Fallback => match held_index {
            Some(current_idx) if !candidates[current_idx].1.penalized => candidates
                .iter()
                .enumerate()
                .take(current_idx)
                .find(|(_, (_, quality))| quality.confirmed_healthy)
                .map(|(idx, _)| idx)
                .unwrap_or(current_idx),
            _ => pool[0],
        },
        Policy::RoundRobin => {
            if !advance {
                held_index
                    .filter(|idx| pool.contains(idx))
                    .unwrap_or(pool[cursor.next % pool.len()])
            } else {
                pool[cursor.next % pool.len()]
            }
        }
        Policy::Random => {
            if !advance {
                held_index
                    .filter(|idx| pool.contains(idx))
                    .unwrap_or(pool[0])
            } else {
                let mut bytes = [0u8; 8];
                if SystemRandom::new().fill(&mut bytes).is_ok() {
                    pool[(u64::from_le_bytes(bytes) % pool.len() as u64) as usize]
                } else {
                    pool[cursor.next % pool.len()]
                }
            }
        }
        policy => {
            let best_index = candidates
                .iter()
                .enumerate()
                .min_by(|(_, (_, left)), (_, (_, right))| {
                    metric_cost(policy, *left).total_cmp(&metric_cost(policy, *right))
                })
                .map(|(index, _)| index)?;
            match held_index {
                Some(current_idx)
                    if current_idx != best_index
                        && !should_switch_with_hysteresis(
                            candidates[current_idx].1,
                            candidates[best_index].1,
                            policy,
                        ) =>
                {
                    current_idx
                }
                _ => best_index,
            }
        }
    };
    let name = candidates[index].0.name.clone();
    if advance && excluded.is_empty() {
        cursor.next = match group.policy {
            Policy::RoundRobin => cursor.next.wrapping_add(1),
            _ => (index + 1) % candidates.len(),
        };
        cursor.last = Some(name.clone());
    }
    Some(name)
}

pub(crate) fn group_runtime_diagnostics(
    group: &Group,
    nodes: &[Node],
    network: &str,
) -> serde_json::Value {
    let state = state();
    let now = Instant::now();
    let mut degraded = Vec::new();
    for name in &group.members {
        let Some(node) = nodes.iter().find(|n| &n.name == name) else {
            continue;
        };
        let hp = host_penalty(&state, node, network, now);
        let health = state.health.get(&key(node, network));
        let node_penalty = health.map_or(0.0, |h| h.current_penalty(now));
        let cooldown_ms = health
            .and_then(|h| h.cooldown_until)
            .map_or(0, |until| until.saturating_duration_since(now).as_millis());
        let consecutive_failures = health.map_or(0, |h| h.consecutive_failures);
        let degradations = health.map_or(0, |h| h.degradations);
        let node_degraded = node_penalty >= UI_NODE_DEGRADED_THRESHOLD_MS || cooldown_ms > 0;
        let reason = if node_degraded {
            health.and_then(|h| h.last_degradation)
        } else {
            None
        };
        if node_degraded || hp >= UI_HOST_DEGRADED_THRESHOLD_MS {
            degraded.push(serde_json::json!({
                "member_id": format!("node-{name}"),
                "penalty_ms": if node_degraded { node_penalty.round() as u64 } else { 0 },
                "host_penalty_ms": hp.round() as u64,
                "cooldown_remaining_ms": cooldown_ms as u64,
                "consecutive_failures": if node_degraded { consecutive_failures } else { 0 },
                "degradations": if node_degraded { degradations } else { 0 },
                "reason": reason,
            }));
        }
    }
    let held = state
        .cursors
        .get(&(group.name.clone(), network.to_owned()))
        .and_then(|cursor| cursor.last.as_ref())
        .map(|name| format!("node-{name}"));
    serde_json::json!({
        "held_member_id": held,
        "degraded_members": degraded,
    })
}

/// Checks run only for automatic groups, with bounded adaptive concurrency.
/// This is part of the installed engine's lifecycle; building never starts it.
pub(crate) fn start(shutdown: Shutdown) -> JoinHandle<()> {
    thread::spawn(move || {
        loop {
            if shutdown.wait(Duration::from_secs(1)) {
                break;
            }
            config::refresh();
            config::sync_chain_selections();
            let (nodes, priorities, all_nodes, groups) = config::with_current(|config| {
                let mut priorities: HashMap<String, usize> = HashMap::new();
                for group in config.groups.iter().filter(|group| group.policy.automatic()) {
                    for (idx, member) in group.members.iter().enumerate() {
                        priorities
                            .entry(member.clone())
                            .and_modify(|rank| *rank = (*rank).min(idx))
                            .or_insert(idx);
                    }
                }
                (
                    config
                        .nodes
                        .iter()
                        .filter(|node| priorities.contains_key(&node.name))
                        .cloned()
                        .collect::<Vec<_>>(),
                    priorities,
                    config.nodes.iter().map(identity).collect::<HashSet<_>>(),
                    config
                        .groups
                        .iter()
                        .map(|group| group.name.clone())
                        .collect::<HashSet<_>>(),
                )
            });
            let jobs = {
                let mut state = state();
                let now = Instant::now();
                state.health.retain(|key, _| {
                    key.split_once('/')
                        .is_some_and(|(id, _)| all_nodes.contains(id))
                });
                state.hosts.retain(|_, entry| entry.current_penalty(now) >= 1.0);
                state.cursors.retain(|(name, _), _| groups.contains(name));
                let wanted: HashSet<String> = nodes.iter().map(identity).collect();
                state.checks.retain(|key, _| wanted.contains(key));
                let active_held: HashSet<&str> = state
                    .cursors
                    .values()
                    .filter_map(|cursor| cursor.last.as_deref())
                    .collect();
                let mut pending: Vec<_> = nodes
                    .into_iter()
                    .filter_map(|node| {
                        let key = identity(&node);
                        let last = state.checks.get(&key).copied();
                        if last.is_some_and(|at| now.duration_since(at) < CHECK_INTERVAL) {
                            return None;
                        }
                        let rank = if active_held.contains(node.name.as_str()) {
                            0
                        } else {
                            priorities
                                .get(&node.name)
                                .copied()
                                .unwrap_or(usize::MAX)
                                .saturating_add(1)
                        };
                        Some((last, rank, key, node))
                    })
                    .collect();
                // Unchecked nodes go first (prioritizing held and leading group members),
                // then the oldest check, so large groups cannot starve.
                pending.sort_by_key(|(last, rank, _, _)| (*last, *rank));
                let concurrency = (pending.len() / 12).clamp(2, 6);
                pending
                    .into_iter()
                    .take(concurrency)
                    .map(|(_, _, key, node)| {
                        state.checks.insert(key, now);
                        node
                    })
                    .collect::<Vec<_>>()
            };
            let tasks: Vec<_> = jobs
                .into_iter()
                .map(|node| thread::spawn(move || crate::probes::check_policy_node(&node)))
                .collect();
            for task in tasks {
                let _ = task.join();
            }
            config::sync_chain_selections();
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_node(name: &str, host: &str, port: u16) -> Node {
        Node {
            name: name.to_owned(),
            protocol: "vmess".to_owned(),
            host: host.to_owned(),
            port,
            username: None,
            password: None,
            link: None,
            provider: None,
            subscription_tag: None,
        }
    }

    fn test_group(name: &str, policy: Policy, members: &[&str]) -> Group {
        Group {
            name: name.to_owned(),
            policy,
            default: None,
            final_outbound: None,
            dialer: None,
            landing: None,
            members: members.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    #[test]
    fn write_stall_penalizes_low_latency_node_and_shared_entry_host() {
        let hk09 = test_node("gp-stall-hk09", "203.0.113.10", 15026);
        let hk08 = test_node("gp-stall-hk08", "203.0.113.10", 15019);
        let jp04 = test_node("gp-stall-jp04", "198.51.100.20", 48208);
        let nodes = vec![hk09.clone(), hk08.clone(), jp04.clone()];
        let group = test_group(
            "gp-stall-group",
            Policy::MovingAverage,
            &["gp-stall-hk09", "gp-stall-hk08", "gp-stall-jp04"],
        );

        probe_result(&hk09, "tcp", true, Some(45));
        probe_result(&hk08, "tcp", true, Some(50));
        probe_result(&jp04, "tcp", true, Some(65));

        assert_eq!(
            select(&group, &nodes, "tcp", true).as_deref(),
            Some("gp-stall-hk09")
        );

        // Once hk09 stalls under upload backpressure, both hk09 (+1200ms) and
        // its shared ingress neighbor hk08 (+300ms) lose to jp04 (65ms).
        relay_degraded(&hk09, DegradationKind::WriteStall);
        assert_eq!(
            select(&group, &nodes, "tcp", true).as_deref(),
            Some("gp-stall-jp04")
        );

        let diag = group_runtime_diagnostics(&group, &nodes, "tcp");
        let degraded = diag["degraded_members"].as_array().expect("degraded_members");
        assert!(degraded.iter().any(|entry| {
            entry["member_id"] == "node-gp-stall-hk09"
                && entry["reason"] == "write_stall"
                && entry["penalty_ms"].as_u64().unwrap_or(0) >= 1100
        }));
        assert!(degraded.iter().any(|entry| {
            entry["member_id"] == "node-gp-stall-hk08"
                && entry["host_penalty_ms"].as_u64().unwrap_or(0) >= 250
        }));

        // TCP shared-host penalties must not spill over into UDP diagnostics.
        let udp_diag = group_runtime_diagnostics(&group, &nodes, "udp");
        assert!(
            udp_diag["degraded_members"].as_array().unwrap().is_empty(),
            "tcp host penalty must not leak into udp"
        );
    }

    #[test]
    fn midstream_reset_penalizes_coalesces_bursts_and_enters_cooldown_on_repeat() {
        let bad = test_node("gp-reset-bad", "203.0.113.30", 10001);
        let good = test_node("gp-reset-good", "198.51.100.31", 10002);
        let nodes = vec![bad.clone(), good.clone()];
        let group = test_group(
            "gp-reset-group",
            Policy::MovingAverage,
            &["gp-reset-bad", "gp-reset-good"],
        );

        probe_result(&bad, "tcp", true, Some(40));
        probe_result(&good, "tcp", true, Some(80));
        assert_eq!(
            select(&group, &nodes, "tcp", true).as_deref(),
            Some("gp-reset-bad")
        );

        let t0 = Instant::now();
        // A burst of 10 simultaneous failures within 1 second counts as 1 strike.
        for _ in 0..10 {
            relay_degraded_at(&bad, DegradationKind::MidstreamReset, t0);
        }
        assert_eq!(
            select(&group, &nodes, "tcp", true).as_deref(),
            Some("gp-reset-good")
        );
        let diag_after_burst = group_runtime_diagnostics(&group, &nodes, "tcp");
        let row_burst = diag_after_burst["degraded_members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["member_id"] == "node-gp-reset-bad")
            .expect("bad node diagnostics");
        assert_eq!(row_burst["degradations"], 1);
        assert_eq!(row_burst["cooldown_remaining_ms"], 0);

        // A second distinct failure after the coalesce window enters cooldown.
        relay_degraded_at(
            &bad,
            DegradationKind::MidstreamReset,
            t0 + FAILURE_COALESCE_WINDOW + Duration::from_secs(1),
        );
        let diag = group_runtime_diagnostics(&group, &nodes, "tcp");
        let row = diag["degraded_members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["member_id"] == "node-gp-reset-bad")
            .expect("bad node diagnostics");
        assert_eq!(row["reason"], "midstream_reset");
        assert_eq!(row["degradations"], 2);
        assert!(row["cooldown_remaining_ms"].as_u64().unwrap_or(0) > 0);
    }

    #[test]
    fn exponential_backoff_grows_and_survives_concurrent_success() {
        assert_eq!(backoff_duration(Duration::from_secs(15), 1), Duration::from_secs(15));
        assert_eq!(backoff_duration(Duration::from_secs(15), 2), Duration::from_secs(30));
        assert_eq!(backoff_duration(Duration::from_secs(15), 3), Duration::from_secs(60));
        assert_eq!(backoff_duration(Duration::from_secs(15), 5), Duration::from_secs(240));
        assert_eq!(backoff_duration(Duration::from_secs(15), 6), Duration::from_secs(300));

        let flaky = test_node("gp-backoff-flaky", "203.0.113.40", 10001);
        let backup = test_node("gp-backoff-backup", "198.51.100.41", 10002);
        let nodes = vec![flaky.clone(), backup.clone()];
        let group = test_group(
            "gp-backoff-group",
            Policy::MovingAverage,
            &["gp-backoff-flaky", "gp-backoff-backup"],
        );

        probe_result(&flaky, "tcp", true, Some(30));
        probe_result(&backup, "tcp", true, Some(90));
        relay_result(&flaky, false);

        // A concurrent connection returning 1 handshake byte must not clear
        // the active failure cooldown.
        relay_result(&flaky, true);
        assert_eq!(
            select(&group, &nodes, "tcp", true).as_deref(),
            Some("gp-backoff-backup")
        );
    }

    #[test]
    fn hysteresis_prevents_minor_jitter_flapping_but_switches_on_large_gain() {
        let a = test_node("gp-hyst-a", "198.51.100.50", 10001);
        let b = test_node("gp-hyst-b", "198.51.100.51", 10002);
        let nodes = vec![a.clone(), b.clone()];
        let group = test_group(
            "gp-hyst-group",
            Policy::MovingAverage,
            &["gp-hyst-a", "gp-hyst-b"],
        );

        probe_result(&a, "tcp", true, Some(60));
        probe_result(&b, "tcp", true, Some(70));
        assert_eq!(select(&group, &nodes, "tcp", true).as_deref(), Some("gp-hyst-a"));

        // Slight 8ms improvement should stay on `a` instead of flapping IPs.
        probe_result(&b, "tcp", true, Some(52));
        probe_result(&b, "tcp", true, Some(52));
        probe_result(&b, "tcp", true, Some(52));
        probe_result(&b, "tcp", true, Some(52));
        assert_eq!(select(&group, &nodes, "tcp", false).as_deref(), Some("gp-hyst-a"));

        // Substantial improvement (>25ms and >15%) switches cleanly to `b`.
        for _ in 0..10 {
            probe_result(&b, "tcp", true, Some(20));
        }
        assert_eq!(select(&group, &nodes, "tcp", true).as_deref(), Some("gp-hyst-b"));
    }

    #[test]
    fn penalty_decays_exponentially_over_half_life() {
        let now = Instant::now();
        let half_life_ago = now - Duration::from_secs(120);
        let decayed = decay(1000.0, Some(half_life_ago), now);
        assert!((decayed - 500.0).abs() < 5.0, "expected ~500, got {decayed}");
        let long_ago = now - Duration::from_secs(3600);
        assert_eq!(decay(1000.0, Some(long_ago), now), 0.0);
    }

    #[test]
    fn fallback_switches_away_from_stalled_primary_and_fails_back_when_healed() {
        let primary = test_node("gp-fb-primary", "203.0.113.60", 10001);
        let backup1 = test_node("gp-fb-backup1", "198.51.100.61", 10002);
        let backup2 = test_node("gp-fb-backup2", "192.0.2.62", 10003);
        let nodes = vec![primary.clone(), backup1.clone(), backup2.clone()];
        let group = test_group(
            "gp-fb-group",
            Policy::Fallback,
            &["gp-fb-primary", "gp-fb-backup1", "gp-fb-backup2"],
        );

        probe_result(&primary, "tcp", true, Some(50));
        probe_result(&backup1, "tcp", true, Some(60));
        probe_result(&backup2, "tcp", true, Some(70));
        assert_eq!(
            select(&group, &nodes, "tcp", true).as_deref(),
            Some("gp-fb-primary")
        );

        // A write stall on primary immediately fails over to backup1 even without hard cooldown.
        relay_degraded(&primary, DegradationKind::WriteStall);
        assert_eq!(
            select(&group, &nodes, "tcp", true).as_deref(),
            Some("gp-fb-backup1")
        );

        // Even if a fresh probe arrives while primary is still penalized, stay on backup1.
        probe_result(&primary, "tcp", true, Some(45));
        assert_eq!(
            select(&group, &nodes, "tcp", true).as_deref(),
            Some("gp-fb-backup1")
        );

        // Once primary's penalty has decayed to zero and a fresh healthy check confirms recovery,
        // fallback cleanly fails back to primary.
        {
            let mut st = state();
            let old = Instant::now() - Duration::from_secs(3600);
            let h = st.health.get_mut(&key(&primary, "tcp")).unwrap();
            h.penalty_updated = Some(old);
            h.last_penalty_tick = Some(old);
            if let Some(host) = shared_host_key(&primary) {
                if let Some(entry) = st.hosts.get_mut(&(host, "tcp".to_owned())) {
                    entry.penalty_updated = Some(old);
                }
            }
        }
        probe_result(&primary, "tcp", true, Some(40));
        assert_eq!(
            select(&group, &nodes, "tcp", true).as_deref(),
            Some("gp-fb-primary")
        );
    }

    #[test]
    fn round_robin_skips_penalized_nodes_and_rotates_evenly() {
        let a = test_node("gp-rr-a", "203.0.113.70", 10001);
        let b = test_node("gp-rr-b", "198.51.100.71", 10002);
        let c = test_node("gp-rr-c", "192.0.2.72", 10003);
        let nodes = vec![a.clone(), b.clone(), c.clone()];
        let group = test_group(
            "gp-rr-group",
            Policy::RoundRobin,
            &["gp-rr-a", "gp-rr-b", "gp-rr-c"],
        );

        probe_result(&a, "tcp", true, Some(40));
        probe_result(&b, "tcp", true, Some(45));
        probe_result(&c, "tcp", true, Some(50));

        // Penalize `a`: rotation must alternate evenly between `b` and `c` without sticking on `b`.
        relay_degraded(&a, DegradationKind::WriteStall);
        let picks: Vec<String> = (0..4)
            .map(|_| select(&group, &nodes, "tcp", true).unwrap())
            .collect();
        assert_eq!(picks, vec!["gp-rr-b", "gp-rr-c", "gp-rr-b", "gp-rr-c"]);
        // Non-advancing read stays on the last healthy choice.
        assert_eq!(
            select(&group, &nodes, "tcp", false).as_deref(),
            Some("gp-rr-c")
        );

        // If all nodes become penalized, round-robin gracefully falls back to rotating all of them.
        relay_degraded(&b, DegradationKind::WriteStall);
        relay_degraded(&c, DegradationKind::WriteStall);
        let degraded_picks: HashSet<String> = (0..3)
            .map(|_| select(&group, &nodes, "tcp", true).unwrap())
            .collect();
        assert_eq!(degraded_picks.len(), 3);
    }

    #[test]
    fn random_skips_penalized_nodes_and_participates_in_automatic_probing() {
        assert!(Policy::Random.automatic());
        assert!(!Policy::Selector.automatic());
        assert!(!Policy::Fixed(0).automatic());
        assert_eq!(config::parse_policy("Fixed(2)"), Some(Policy::Fixed(2)));

        let bad = test_node("gp-rand-bad", "203.0.113.80", 10001);
        let good1 = test_node("gp-rand-good1", "198.51.100.81", 10002);
        let good2 = test_node("gp-rand-good2", "192.0.2.82", 10003);
        let nodes = vec![bad.clone(), good1.clone(), good2.clone()];
        let group = test_group(
            "gp-rand-group",
            Policy::Random,
            &["gp-rand-bad", "gp-rand-good1", "gp-rand-good2"],
        );

        probe_result(&bad, "tcp", true, Some(30));
        probe_result(&good1, "tcp", true, Some(60));
        probe_result(&good2, "tcp", true, Some(70));
        relay_degraded(&bad, DegradationKind::WriteStall);

        for _ in 0..24 {
            let picked = select(&group, &nodes, "tcp", true).unwrap();
            assert_ne!(picked, "gp-rand-bad", "penalized node must be skipped by random");
        }
    }

    #[test]
    fn single_target_no_response_does_not_penalize_active_healthy_node_until_second_target_fails() {
        let primary = test_node("gp-single-primary", "203.0.113.90", 10001);
        let sibling = test_node("gp-single-sibling", "203.0.113.90", 10002);
        let backup = test_node("gp-single-backup", "198.51.100.91", 10003);
        let nodes = vec![primary.clone(), sibling.clone(), backup.clone()];
        let group = test_group(
            "gp-single-group",
            Policy::MovingAverage,
            &["gp-single-primary", "gp-single-sibling", "gp-single-backup"],
        );

        probe_result(&primary, "tcp", true, Some(40));
        probe_result(&sibling, "tcp", true, Some(45));
        probe_result(&backup, "tcp", true, Some(90));
        relay_result_for_target(&primary, Some("github.com"), true);

        // Repeated failures to the exact same blocked target (e.g. myip.ipip.net)
        // must not penalize an active healthy node or its siblings.
        for _ in 0..5 {
            relay_result_for_target(&primary, Some("myip.ipip.net"), false);
        }
        assert_eq!(
            select(&group, &nodes, "tcp", true).as_deref(),
            Some("gp-single-primary")
        );
        let diag = group_runtime_diagnostics(&group, &nodes, "tcp");
        assert!(
            diag["degraded_members"].as_array().unwrap().is_empty(),
            "single blocked destination must not mark node or siblings degraded"
        );

        // Once a second distinct target also fails within the window, penalize the node,
        // while keeping minor host penalty (150ms < 200ms) from falsely flagging siblings.
        relay_result_for_target(&primary, Some("google.com"), false);
        assert_ne!(
            select(&group, &nodes, "tcp", true).as_deref(),
            Some("gp-single-primary")
        );
        let diag2 = group_runtime_diagnostics(&group, &nodes, "tcp");
        let degraded = diag2["degraded_members"].as_array().unwrap();
        assert!(degraded.iter().any(|e| e["member_id"] == "node-gp-single-primary"));
        assert!(
            !degraded.iter().any(|e| e["member_id"] == "node-gp-single-sibling"),
            "minor 150ms shared-host penalty must not flag healthy sibling as degraded"
        );
    }

    #[test]
    fn ipv6_only_targets_and_banner_pseudo_nodes_do_not_corrupt_auto_policy_selection() {
        let mut banner_quota = test_node("剩余流量：4766.08 GB", "198.51.100.10", 30854);
        banner_quota.provider = Some("kc.abc8848.com".into());
        let mut banner_exp = test_node("套餐到期：长期有效", "198.51.100.10", 30854);
        banner_exp.provider = Some("kc.abc8848.com".into());
        let mut real_us = test_node("🇺🇸USA-美国1", "198.51.100.11", 48003);
        real_us.provider = Some("kc.abc8848.com".into());

        let nodes = vec![banner_quota.clone(), banner_exp.clone(), real_us.clone()];
        let group = test_group(
            "gp-kc-us",
            Policy::MovingAverage,
            &["剩余流量：4766.08 GB", "套餐到期：长期有效", "🇺🇸USA-美国1"],
        );

        probe_result(&banner_quota, "tcp", true, Some(120));
        probe_result(&banner_exp, "tcp", true, Some(140));
        probe_result(&real_us, "tcp", true, Some(650));

        // Banner nodes must yield automatic selection to real proxy nodes even when lower latency.
        assert_eq!(
            select(&group, &nodes, "tcp", true).as_deref(),
            Some("🇺🇸USA-美国1")
        );

        // Multiple distinct IPv6-only targets failing on an IPv4-only proxy server must not degrade it.
        for target in [
            "ipv6.msftconnecttest.com",
            "ipv6.msftncsi.com",
            "ipv6.ping0.cc",
            "19a3bd79aa.dns6.browserleaks.net",
            "36bc515acc.dns6.browserleaks.net",
            "v6.ident.me",
            "2001:4860:4860::8888",
        ] {
            relay_result_for_target(&real_us, Some(target), false);
        }
        let diag = group_runtime_diagnostics(&group, &nodes, "tcp");
        assert!(
            diag["degraded_members"].as_array().unwrap().is_empty(),
            "IPv6-only target failures must not mark IPv4 proxy node degraded: {diag}"
        );
    }

    #[test]
    fn infrastructure_doh_timeout_uses_relay_semantics_and_never_cross_pollutes_tcp_from_udp() {
        let active = test_node("gp-doh-active", "cdst-test-a.example.com", 443);
        let dead = test_node("gp-doh-dead", "cdst-test-b.example.com", 443);
        let nodes = vec![active.clone(), dead.clone()];
        let group = test_group(
            "gp-doh-group",
            Policy::MovingAverage,
            &["gp-doh-active", "gp-doh-dead"],
        );
        probe_result(&active, "tcp", true, Some(120));
        probe_result(&dead, "tcp", true, Some(130));
        relay_result_for_target(&active, Some("www.google.com"), true);

        let make_decision = |n: &Node| config::Decision {
            epoch: crate::connections::route_epoch_for(&[], "tcp"),
            answer_ips: std::sync::Arc::default(),
            process: None,
            outbound: "gp-doh-group".into(),
            chain: vec![],
            dependencies: vec![],
            target: config::Target::Node(Box::new(n.clone())),
            lan_override: None,
            rule_id: "infrastructure".into(),
            generation: String::new(),
            expression: String::new(),
        };
        let timeout_err = std::io::Error::new(std::io::ErrorKind::TimedOut, "DoH read timed out");

        // Single isolated DoH timeout on an actively working node must not mark it dial_failed.
        config::infrastructure_failure_for(
            &make_decision(&active),
            Some("cloudflare-dns.com"),
            "tcp",
            &timeout_err,
        );
        let diag_active = group_runtime_diagnostics(&group, &nodes, "tcp");
        assert!(
            diag_active["degraded_members"].as_array().unwrap().is_empty(),
            "isolated DoH timeout must not degrade active node: {diag_active}"
        );

        // A UDP DNS timeout must never penalize TCP policy health.
        config::infrastructure_failure_for(
            &make_decision(&active),
            Some("1.1.1.1"),
            "udp",
            &timeout_err,
        );
        let diag_tcp_after_udp = group_runtime_diagnostics(&group, &nodes, "tcp");
        assert!(
            diag_tcp_after_udp["degraded_members"].as_array().unwrap().is_empty(),
            "UDP DNS failure must not leak into TCP health: {diag_tcp_after_udp}"
        );

        // When a genuinely blackholed node fails across distinct targets (e.g. DoH + HTTPS),
        // it records `relay_failed` rather than false `dial_failed`.
        config::infrastructure_failure_for(
            &make_decision(&dead),
            Some("cloudflare-dns.com"),
            "tcp",
            &timeout_err,
        );
        config::infrastructure_failure_for(
            &make_decision(&dead),
            Some("raw.githubusercontent.com"),
            "tcp",
            &timeout_err,
        );
        let diag_dead = group_runtime_diagnostics(&group, &nodes, "tcp");
        let row = diag_dead["degraded_members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["member_id"] == "node-gp-doh-dead")
            .expect("dead node should be degraded as relay_failed");
        assert_eq!(row["reason"], "relay_failed");
    }

    #[test]
    fn private_lan_targets_are_ignored_and_shared_host_siblings_clear_stale_reasons() {
        let n1 = test_node("gp-lan-1", "shared-cfip.example.com", 443);
        let n2 = test_node("gp-lan-2", "shared-cfip.example.com", 443);
        let nodes = vec![n1.clone(), n2.clone()];
        let group = test_group("gp-lan-group", Policy::MovingAverage, &["gp-lan-1", "gp-lan-2"]);
        probe_result(&n1, "tcp", true, Some(100));
        probe_result(&n2, "tcp", true, Some(110));

        // Private LAN targets like 192.168.0.6 must never penalize a public proxy node.
        for target in ["192.168.0.6", "10.0.0.1", "127.0.0.1", "172.16.5.4"] {
            relay_result_for_target(&n1, Some(target), false);
        }
        assert!(
            group_runtime_diagnostics(&group, &nodes, "tcp")["degraded_members"]
                .as_array()
                .unwrap()
                .is_empty()
        );

        // Simulate n2 having an old decayed dial_failed (0ms remaining), then n1 stalling
        // so shared-cfip.example.com gets +300ms host penalty. n2 must NOT resurrect `dial_failed`,
        // and healthy traffic on n2 should decay the shared host penalty.
        {
            let mut st = state();
            let old = Instant::now() - Duration::from_secs(3600);
            let h2 = st.health.entry(key(&n2, "tcp")).or_default();
            h2.penalty_ms = 600.0;
            h2.penalty_updated = Some(old);
            h2.last_penalty_tick = Some(old);
            h2.last_degradation = Some("dial_failed");
        }
        relay_degraded(&n1, DegradationKind::WriteStall);
        let diag = group_runtime_diagnostics(&group, &nodes, "tcp");
        let row2 = diag["degraded_members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["member_id"] == "node-gp-lan-2")
            .expect("n2 has shared host penalty");
        assert_eq!(row2["penalty_ms"], 0);
        assert!(row2["reason"].is_null(), "stale dial_failed must not reappear on healthy sibling");

        // Healthy sibling traffic decays shared host penalty below the 200ms UI threshold.
        relay_result_for_target(&n2, Some("github.com"), true);
        relay_result_for_target(&n2, Some("github.com"), true);
        let diag_after = group_runtime_diagnostics(&group, &nodes, "tcp");
        assert!(
            !diag_after["degraded_members"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["member_id"] == "node-gp-lan-2"),
            "healthy sibling traffic should heal shared host penalty: {diag_after}"
        );
    }

    #[test]
    fn local_network_outage_errors_are_detected_without_matching_remote_timeouts() {
        let offline1 = std::io::Error::new(
            std::io::ErrorKind::NetworkUnreachable,
            "network unreachable",
        );
        let offline2 = std::io::Error::new(
            std::io::ErrorKind::NotConnected,
            "域名“cdst.lemon.vin”引导解析失败：NotConnected",
        );
        let offline3 = std::io::Error::new(
            std::io::ErrorKind::NotConnected,
            "没有对应地址族的可用出口",
        );
        let remote_timeout = std::io::Error::new(std::io::ErrorKind::TimedOut, "proxy dial timed out");
        assert!(crate::proxy::is_local_network_transient(&offline1));
        assert!(crate::proxy::is_local_network_transient(&offline2));
        assert!(crate::proxy::is_local_network_transient(&offline3));
        assert!(!crate::proxy::is_local_network_transient(&remote_timeout));
    }

    #[test]
    fn chain_failure_burst_coalesces_isolated_targets_and_probe_clears_backoff() {
        let a = Node {
            name: "chain-test-front".into(),
            protocol: "vless".into(),
            host: "198.51.100.21".into(),
            port: 443,
            username: None,
            password: None,
            link: None,
            provider: None,
            subscription_tag: None,
        };
        let b = Node {
            name: "chain-test-exit".into(),
            protocol: "trojan".into(),
            host: "198.51.100.22".into(),
            port: 443,
            username: None,
            password: None,
            link: None,
            provider: None,
            subscription_tag: None,
        };
        let pair = vec![a, b];

        // 1. Burst of 6 concurrent dial failures within 5s must coalesce into 1 strike (<= 15s, NOT 300s).
        for _ in 0..6 {
            chain_dial_failure(&pair, "tcp", Some("example.com"));
        }
        assert!(is_chain_in_backoff(&pair, "tcp"));
        let snap = chain_health_snapshot(&pair, "tcp");
        assert_eq!(snap["consecutive_failures"], 1);
        assert_eq!(snap["failures"], 6);
        assert!(snap["retry_after_ms"].as_u64().unwrap() <= 16_000);

        // 2. End-to-end probe success clears backoff and records measured latency.
        chain_probe_result(&pair, "tcp", true, Some(142), None);
        assert!(!is_chain_in_backoff(&pair, "tcp"));
        let snap_ok = chain_health_snapshot(&pair, "tcp");
        assert_eq!(snap_ok["retry_after_ms"], 0);
        assert_eq!(snap_ok["probe_state"], "healthy");
        assert_eq!(snap_ok["probe_latency_ms"], 142);

        // 3. Isolated single-target NoResponse on an otherwise healthy chain must not arm backoff.
        chain_result_for_target(&pair, "tcp", Some("blocked.single.example"), false);
        assert!(!is_chain_in_backoff(&pair, "tcp"));

        // 4. WriteStall on a chain immediately arms midstream backoff for failover.
        // Push last_failure_tick outside the coalesce window first.
        {
            let mut st = state();
            if let Some(entry) = st.chains.get_mut(&chain_key(&pair, "tcp")) {
                entry.last_failure_tick = Some(Instant::now() - Duration::from_secs(10));
            }
        }
        chain_degraded(&pair, DegradationKind::WriteStall);
        assert!(is_chain_in_backoff(&pair, "tcp"));
        let snap_stall = chain_health_snapshot(&pair, "tcp");
        assert_eq!(snap_stall["last_degradation"], "write_stall");
        assert!(snap_stall["degradations"].as_u64().unwrap() >= 1);
    }
}
