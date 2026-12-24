//! Bounded flow history behind `GET /api/v1/flows`.
//!
//! A flow is recorded when the inbound has made a routing decision, before the
//! upstream dial, and is closed when the tunnel ends. The routing labels are the
//! ones the datapath actually used; fields the userspace datapath cannot see
//! (process name, kernel verdict, trace steps) stay null or disabled.

use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use crate::config::{Decision, Target};
use crate::connections::{target_address, Counters};
use crate::json;
use crate::state;

pub const MAX_FLOWS: usize = 1024;
pub const RETENTION: Duration = Duration::from_secs(1800);
pub const MAX_HTTP_HEADERS_BYTES: usize = 8 * 1024;
pub const MAX_HTTP_BODY_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, Default)]
pub struct HttpPreview {
    pub request_url: Option<String>,
    pub request_version: Option<String>,
    pub request_headers: Vec<(String, String)>,
    pub request_headers_truncated: bool,
    pub request_body_preview: Option<String>,
    pub request_body_omitted: bool,
    pub request_body_truncated: bool,
    pub request_body_binary: bool,
    pub request_body_incomplete: bool,
    pub request_decode_failed: bool,
    pub status_code: Option<u16>,
    pub status_line: Option<String>,
    pub response_headers: Vec<(String, String)>,
    pub response_headers_truncated: bool,
    pub content_type: Option<String>,
    pub content_encoding: Option<String>,
    pub decompressed: bool,
    pub mitm_decrypted: bool,
    pub response_body_bytes: usize,
    pub response_body_preview: Option<String>,
    pub response_body_omitted: bool,
    pub response_body_truncated: bool,
    pub response_body_binary: bool,
    pub response_body_incomplete: bool,
    pub response_decode_failed: bool,
}

mod preview;
pub(crate) use preview::HttpCapture;
pub use preview::HttpTap as HttpRequestTap;
pub use preview::HttpTap as HttpResponseTap;

// Old observers may outlive a clear or an off/on cycle. Both boundaries
// invalidate their permission to publish snapshots, even when finalized.
static CLEAR_EPOCH: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy)]
struct Recording {
    epoch: u64,
    clear_epoch: u64,
}

impl Recording {
    fn current() -> Self {
        Self {
            epoch: crate::control::flow_recording_epoch(),
            clear_epoch: CLEAR_EPOCH.load(Ordering::Acquire),
        }
    }

    fn active(self) -> bool {
        crate::control::recording_active("record_flows")
            && self.epoch == crate::control::flow_recording_epoch()
            && self.clear_epoch == CLEAR_EPOCH.load(Ordering::Acquire)
    }
}

const STATES: [&str; 8] = [
    "observed", "routing", "dialing", "active", "closed", "blocked", "failed", "unknown",
];

pub struct Flow {
    pub lan: bool,
    pub process: Option<crate::platform::process::ProcessInfo>,
    pub seq: u64,
    pub id: String,
    pub revision: u64,
    pub network: &'static str,
    pub port: u16,
    pub via: &'static str,
    pub http_method: Option<String>,
    pub state: &'static str,
    pub outbound: String,
    pub chain: Vec<String>,
    pub rule_id: String,
    pub rule_generation: String,
    pub rule_expression: String,
    pub domain_source: Option<&'static str>,
    pub started_at: SystemTime,
    pub ended_at: Option<SystemTime>,
    pub src: String,
    pub dst: String,
    pub domain: Option<String>,
    pub connection_id: Option<String>,
    pub counters: Option<Arc<Counters>>,
    pub initial_upload: u64,
    pub decision_ms: Option<u64>,
    pub dial_ms: Option<u64>,
    pub remote_ip: Option<String>,
    pub relay_endpoint: Option<String>,
    pub error: Option<String>,
    pub failure_stage: Option<&'static str>,
    pub http_preview: Option<HttpPreview>,
}

static NEXT: AtomicU64 = AtomicU64::new(1);
static DROPPED: AtomicU64 = AtomicU64::new(0);
static FLOWS: OnceLock<Mutex<VecDeque<Flow>>> = OnceLock::new();

fn store() -> MutexGuard<'static, VecDeque<Flow>> {
    FLOWS
        .get_or_init(|| Mutex::new(VecDeque::new()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn relay_endpoint(target: &Target) -> Option<String> {
    match target {
        Target::Node(node) => Some(target_address(&node.host, node.port)),
        Target::Chain { nodes, .. } => nodes.last().map(|node| target_address(&node.host, node.port)),
        Target::Direct | Target::Block => None,
    }
}

fn new_flow(
    src: SocketAddr,
    host: &str,
    port: u16,
    domain: Option<&str>,
    domain_source: Option<&'static str>,
    decision: &Decision,
) -> Flow {
    let seq = NEXT.fetch_add(1, Ordering::Relaxed);
    let remote_ip = decision
        .answer_ips
        .first()
        .map(ToString::to_string)
        .or_else(|| host.parse::<IpAddr>().ok().map(|ip| ip.to_string()));
    Flow {
        lan: false,
        process: decision.process.clone(),
        seq,
        id: format!("flow-{}-{seq}", std::process::id()),
        revision: 1,
        network: "tcp",
        port,
        via: "unknown",
        http_method: None,
        state: "dialing",
        outbound: decision.outbound.clone(),
        chain: decision.selection_path(),
        rule_id: decision.rule_id.clone(),
        rule_generation: decision.generation.clone(),
        rule_expression: decision.expression.clone(),
        domain_source,
        started_at: SystemTime::now(),
        ended_at: None,
        src: src.to_string(),
        dst: target_address(host, port),
        domain: domain.map(str::to_owned),
        connection_id: None,
        counters: None,
        initial_upload: 0,
        decision_ms: None,
        dial_ms: None,
        remote_ip,
        relay_endpoint: relay_endpoint(&decision.target),
        error: None,
        failure_stage: None,
        http_preview: None,
    }
}

fn prune_records(flows: &mut VecDeque<Flow>, reserve: usize) -> bool {
    let maximum = crate::control::runtime_limit("flows.max_flows", MAX_FLOWS);
    let retention = Duration::from_secs(crate::control::runtime_limit(
        "flows.retention_seconds",
        RETENTION.as_secs() as usize,
    ) as u64);
    let cutoff = SystemTime::now()
        .checked_sub(retention)
        .unwrap_or(SystemTime::UNIX_EPOCH);
    flows.retain(|flow| flow.ended_at.is_none_or(|ended| ended >= cutoff));
    prune_to_capacity(flows, maximum.saturating_sub(reserve))
        && flows.len().saturating_add(reserve) <= maximum
}

fn prune_to_capacity(flows: &mut VecDeque<Flow>, capacity: usize) -> bool {
    while flows.len() > capacity {
        let Some(index) = flows.iter().position(|flow| flow.ended_at.is_some()) else {
            return false;
        };
        flows.remove(index);
        DROPPED.fetch_add(1, Ordering::Relaxed);
    }
    true
}

pub(crate) fn apply_runtime_limits() {
    prune_records(&mut store(), 0);
}
fn push(flow: Flow) -> bool {
    let mut flows = store();
    if prune_records(&mut flows, 1) {
        flows.push_back(flow);
        true
    } else {
        DROPPED.fetch_add(1, Ordering::Relaxed);
        false
    }
}

/// Records an active flow; dropping the guard marks it closed.
pub fn begin(
    src: SocketAddr,
    host: &str,
    port: u16,
    domain: Option<&str>,
    domain_source: Option<&'static str>,
    decision: &Decision,
) -> Guard {
    let recording = Recording::current();
    if recording.active() {
        let flow = new_flow(src, host, port, domain, domain_source, decision);
        let id = flow.id.clone();
        if push(flow) {
            return Guard { id, recording, finished: false };
        }
    }
    Guard { id: String::new(), recording, finished: true }
}

/// Records a terminal flow for a connection the routing rules refused.
pub fn blocked(
    src: SocketAddr,
    host: &str,
    port: u16,
    domain: Option<&str>,
    domain_source: Option<&'static str>,
    decision: &Decision,
) {
    blocked_with(
        src,
        host,
        port,
        domain,
        domain_source,
        decision,
        "unknown",
        None,
        None,
    );
}

#[allow(clippy::too_many_arguments)]
pub fn blocked_with(
    src: SocketAddr,
    host: &str,
    port: u16,
    domain: Option<&str>,
    domain_source: Option<&'static str>,
    decision: &Decision,
    via: &'static str,
    http_method: Option<&str>,
    decision_ms: Option<u64>,
) {
    if !crate::control::recording_active("record_flows") {
        return;
    }
    let mut flow = new_flow(src, host, port, domain, domain_source, decision);
    flow.via = via;
    flow.http_method = http_method.map(str::to_owned);
    flow.decision_ms = decision_ms;
    flow.state = "blocked";
    flow.failure_stage = Some("rule");
    flow.error = Some("blocked_by_rule".to_owned());
    flow.ended_at = Some(SystemTime::now());
    flow.revision = 2;
    push(flow);
}

pub struct Guard {
    recording: Recording,
    id: String,
    finished: bool,
}

pub(crate) fn begin_udp(src: SocketAddr, host: &str, port: u16, decision: &Decision) -> Guard {
    let domain = (host.parse::<std::net::IpAddr>().is_err()).then_some(host);
    let guard = begin(
        src,
        host,
        port,
        domain,
        domain.map(|_| "explicit"),
        decision,
    );
    if let Some(flow) = store().iter_mut().find(|f| f.id == guard.id) {
        flow.network = "udp";
        flow.via = "socks5-udp";
    }
    guard
}
pub(crate) fn blocked_udp(src: SocketAddr, host: &str, port: u16, decision: &Decision) {
    if !crate::control::recording_active("record_flows") {
        return;
    }
    let domain = (host.parse::<std::net::IpAddr>().is_err()).then_some(host);
    let mut flow = new_flow(
        src,
        host,
        port,
        domain,
        domain.map(|_| "explicit"),
        decision,
    );
    flow.network = "udp";
    flow.via = "socks5-udp";
    flow.state = "blocked";
    flow.failure_stage = Some("rule");
    flow.error = Some("blocked_by_rule".to_owned());
    flow.ended_at = Some(SystemTime::now());
    flow.revision = 2;
    push(flow);
}

impl Guard {
    pub(crate) fn mark_lan(&self) {
        if self.finished || self.id.is_empty() {
            return;
        }
        if let Some(flow) = store().iter_mut().find(|f| f.id == self.id) {
            flow.lan = true;
            flow.revision += 1;
        }
    }

    pub(crate) fn can_record_http(&self) -> bool {
        !self.finished && !self.id.is_empty() && self.recording.active()
    }

    pub(crate) fn id(&self) -> &str {
        &self.id
    }

    pub fn set_inbound(
        &self,
        via: &'static str,
        http_method: Option<&str>,
        decision_ms: Option<u64>,
    ) {
        if self.finished || self.id.is_empty() {
            return;
        }
        let mut flows = store();
        if let Some(flow) = flows.iter_mut().find(|flow| flow.id == self.id) {
            flow.via = via;
            if let Some(method) = http_method {
                flow.http_method = Some(method.to_owned());
            }
            if let Some(ms) = decision_ms {
                flow.decision_ms = Some(ms);
            }
        }
    }

    pub fn record_dial(&self, dial_ms: u64, direct_peer: Option<SocketAddr>) {
        if self.finished || self.id.is_empty() {
            return;
        }
        let mut flows = store();
        if let Some(flow) = flows.iter_mut().find(|flow| flow.id == self.id) {
            flow.dial_ms = Some(dial_ms);
            if let Some(peer) = direct_peer {
                if !peer.ip().is_loopback() || flow.remote_ip.is_none() {
                    flow.remote_ip = Some(peer.ip().to_string());
                }
            }
        }
    }

    pub fn add_initial_upload(&self, bytes: u64) {
        if self.finished || self.id.is_empty() || bytes == 0 {
            return;
        }
        let mut flows = store();
        if let Some(flow) = flows.iter_mut().find(|flow| flow.id == self.id) {
            flow.initial_upload = flow.initial_upload.saturating_add(bytes);
        }
    }

    pub fn record_http_request(&self, url: &str, version: &str, raw_headers: &str) {
        if !self.can_record_http() {
            return;
        }
        if let Some(preview) = preview::plain_request(url, version, raw_headers) {
            self.record_http_transaction(None, preview);
        }
    }

    pub fn request_tap(&self, target_host: &str, target_port: u16) -> Option<Arc<Mutex<HttpRequestTap>>> {
        if !self.can_record_http() {
            return None;
        }
        let host = if target_port == 80 {
            target_host.to_owned()
        } else {
            target_address(target_host, target_port)
        };
        Some(Arc::new(Mutex::new(HttpRequestTap::new(
            self.id.clone(),
            self.recording,
            Some(host),
        ))))
    }

    pub fn response_tap(&self) -> Option<Arc<Mutex<HttpResponseTap>>> {
        if !self.can_record_http() {
            return None;
        }
        Some(Arc::new(Mutex::new(HttpResponseTap::new(
            self.id.clone(),
            self.recording,
            None,
        ))))
    }

    pub fn record_http_transaction(&self, method: Option<&str>, preview: HttpPreview) {
        let mut flows = store();
        if !self.can_record_http() {
            return;
        }
        if let Some(flow) = flows.iter_mut().find(|flow| flow.id == self.id) {
            if let Some(m) = method {
                flow.http_method = Some(m.to_owned());
            }
            flow.http_preview = Some(preview);
            flow.revision += 1;
        }
    }

    pub(crate) fn link_connection(
        &self,
        id: &str,
        counters: Option<Arc<Counters>>,
    ) -> Option<(String, Option<&'static str>)> {
        let mut flows = store();
        let flow = flows
            .iter_mut()
            .find(|flow| !self.finished && flow.id == self.id)?;
        flow.connection_id = Some(id.to_owned());
        if counters.is_some() {
            flow.counters = counters;
        }
        flow.state = "active";
        flow.revision += 1;
        Some((flow.id.clone(), flow.domain_source))
    }

    pub fn finish(mut self, state: &'static str) {
        self.close(state, None, None);
    }

    pub fn fail(mut self, stage: &'static str, error: impl Into<String>) {
        self.close("failed", Some(stage), Some(error.into()));
    }

    fn close(
        &mut self,
        state: &'static str,
        stage: Option<&'static str>,
        error: Option<String>,
    ) {
        if self.finished {
            return;
        }
        self.finished = true;
        if self.id.is_empty() {
            return;
        }
        let mut flows = store();
        if let Some(flow) = flows.iter_mut().find(|flow| flow.id == self.id) {
            flow.state = state;
            if let Some(stage) = stage {
                flow.failure_stage = Some(stage);
            }
            if let Some(error) = error {
                flow.error = Some(error);
            }
            flow.ended_at = Some(SystemTime::now());
            flow.revision += 1;
        }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.close("closed", None, None);
    }
}

struct ListSnapshot {
    id: u64,
    at: Instant,
    observed: String,
    query: String,
    rows: Vec<String>,
    dropped: u64,
}
static SNAPSHOTS: OnceLock<Mutex<VecDeque<ListSnapshot>>> = OnceLock::new();
static NEXT_SNAPSHOT: AtomicU64 = AtomicU64::new(1);

#[cfg(test)]
pub fn list(
    network: &str,
    state_filter: &str,
    connection_id: Option<&str>,
    limit: usize,
) -> Result<String, &'static str> {
    list_page(network, state_filter, connection_id, limit, None)
}

pub(crate) fn list_page(
    network: &str,
    state_filter: &str,
    connection_id: Option<&str>,
    limit: usize,
    cursor: Option<&str>,
) -> Result<String, &'static str> {
    crate::control::record_demand("record_flows");
    if !matches!(network, "tcp" | "udp" | "all") {
        return Err("network must be tcp, udp or all");
    }
    if state_filter != "all" && !STATES.contains(&state_filter) {
        return Err("state is not a connection state");
    }
    if limit == 0 {
        return Err("limit must be positive");
    }
    let query = format!(
        "{network}|{state_filter}|{}",
        connection_id.unwrap_or_default()
    );
    let instance = state::instance_id();
    let cursor_prefix = format!("fp-{instance}.");
    let mut snapshots = SNAPSHOTS
        .get_or_init(|| Mutex::new(VecDeque::new()))
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    snapshots.retain(|snapshot| snapshot.at.elapsed() < Duration::from_secs(30));
    let (snapshot, offset) = if let Some(cursor) = cursor {
        let (id, offset) = cursor
            .strip_prefix(&cursor_prefix)
            .and_then(|value| value.split_once('.'))
            .ok_or("cursor_expired")?;
        let id: u64 = id.parse().map_err(|_| "cursor_expired")?;
        let offset: usize = offset.parse().map_err(|_| "cursor_expired")?;
        let snapshot = snapshots
            .iter()
            .find(|snapshot| snapshot.id == id && snapshot.query == query)
            .ok_or("cursor_expired")?;
        if offset >= snapshot.rows.len() {
            return Err("cursor_expired");
        }
        (snapshot, offset)
    } else {
        let mut flows = store();
        prune_records(&mut flows, 0);
        let local_ips = cached_local_ipv4s();
        let rows = flows
            .iter()
            .rev()
            .filter(|flow| {
                (network == "all" || flow.network == network)
                    && (state_filter == "all" || flow.state == state_filter)
                    && connection_id.is_none_or(|id| flow.connection_id.as_deref() == Some(id))
            })
            .map(|flow| format!("{{{},{}}}", fields_with_nics(flow, &local_ips), input(flow)))
            .collect();
        drop(flows);
        while snapshots.len() >= 8 {
            snapshots.pop_front();
        }
        snapshots.push_back(ListSnapshot {
            id: NEXT_SNAPSHOT.fetch_add(1, Ordering::Relaxed),
            at: Instant::now(),
            observed: state::iso8601(SystemTime::now()),
            query,
            rows,
            dropped: DROPPED.load(Ordering::Relaxed),
        });
        (snapshots.back().unwrap(), 0)
    };
    let end = offset.saturating_add(limit).min(snapshot.rows.len());
    let next = (end < snapshot.rows.len()).then(|| format!("{cursor_prefix}{}.{end}", snapshot.id));
    Ok(format!(
        r#"{{"instance_id":"{}","observed_at":"{}","coverage":{{"userspace_tcp":"full","userspace_udp":"full","kernel_direct":"none","kernel_block":"none","dns_intercept":"none","kernel_bypass":"none"}},"dropped_records":"{}","flows":[{}],"next_cursor":{}}}"#,
        instance,
        snapshot.observed,
        snapshot.dropped,
        snapshot.rows[offset..end].join(","),
        next.as_deref()
            .map(json::quoted)
            .unwrap_or_else(|| "null".to_owned())
    ))
}

pub fn clear() -> usize {
    let mut flows = store();
    CLEAR_EPOCH.fetch_add(1, Ordering::AcqRel);
    let count = flows.len();
    flows.clear();
    drop(flows);
    DROPPED.store(0, Ordering::Relaxed);
    if let Some(snapshots) = SNAPSHOTS.get() {
        snapshots.lock().unwrap_or_else(|p| p.into_inner()).clear();
    }
    count
}

pub fn recent_json(limit: usize, state_filter: &str, search: Option<&str>) -> serde_json::Value {
    crate::control::record_demand("record_flows");
    let needle = search
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let mut flows = store();
    prune_records(&mut flows, 0);
    let total = flows.len();
    let local_ips = cached_local_ipv4s();
    let items: Vec<serde_json::Value> = flows
        .iter()
        .rev()
        .filter(|flow| {
            let state_ok = state_filter.is_empty()
                || state_filter == "all"
                || flow.state == state_filter;
            let search_ok = needle.as_ref().is_none_or(|q| {
                flow.dst.to_ascii_lowercase().contains(q)
                    || flow.src.to_ascii_lowercase().contains(q)
                    || flow.outbound.to_ascii_lowercase().contains(q)
                    || flow.rule_expression.to_ascii_lowercase().contains(q)
                    || flow
                        .domain
                        .as_deref()
                        .is_some_and(|d| d.to_ascii_lowercase().contains(q))
                    || flow
                        .process
                        .as_ref()
                        .and_then(|p| p.name.as_deref())
                        .is_some_and(|p| p.to_ascii_lowercase().contains(q))
                    || flow
                        .error
                        .as_deref()
                        .is_some_and(|e| e.to_ascii_lowercase().contains(q))
            });
            state_ok && search_ok
        })
        .take(limit.clamp(1, 500))
        .map(|flow| {
            let mut val = flow_json_with_nics(flow, &local_ips);
            if let Some(obj) = val.as_object_mut() {
                obj.insert(
                    "input".to_owned(),
                    serde_json::json!({
                        "src": flow.src,
                        "dst": flow.dst,
                        "domain": flow.domain,
                        "domain_source": flow.domain_source,
                        "pid": flow.process.as_ref().and_then(|p| p.pid),
                        "process_path": flow.process.as_ref().and_then(|p| p.path.as_deref()),
                    }),
                );
            }
            val
        })
        .collect();
    serde_json::json!({
        "total_retained": total,
        "returned": items.len(),
        "dropped_records": DROPPED.load(Ordering::Relaxed),
        "requests": items,
    })
}

fn http_preview_json(preview: &HttpPreview) -> serde_json::Value {
    let req_headers: Vec<serde_json::Value> = preview
        .request_headers
        .iter()
        .map(|(k, v)| serde_json::json!([k, v]))
        .collect();
    let res_headers: Vec<serde_json::Value> = preview
        .response_headers
        .iter()
        .map(|(k, v)| serde_json::json!([k, v]))
        .collect();
    serde_json::json!({
        "request_url": preview.request_url,
        "request_version": preview.request_version,
        "request_headers": req_headers,
        "request_headers_truncated": preview.request_headers_truncated,
        "request_body_preview": preview.request_body_preview,
        "request_body_omitted": preview.request_body_omitted,
        "request_body_truncated": preview.request_body_truncated,
        "request_body_binary": preview.request_body_binary,
        "request_body_incomplete": preview.request_body_incomplete,
        "request_decode_failed": preview.request_decode_failed,
        "status_code": preview.status_code,
        "status_line": preview.status_line,
        "response_headers": res_headers,
        "response_headers_truncated": preview.response_headers_truncated,
        "content_type": preview.content_type,
        "content_encoding": preview.content_encoding,
        "decompressed": preview.decompressed,
        "mitm_decrypted": preview.mitm_decrypted,
        "response_body_bytes": preview.response_body_bytes,
        "response_body_preview": preview.response_body_preview,
        "response_body_omitted": preview.response_body_omitted,
        "response_body_truncated": preview.response_body_truncated,
        "response_body_binary": preview.response_body_binary,
        "response_body_incomplete": preview.response_body_incomplete,
        "response_decode_failed": preview.response_decode_failed,
    })
}

pub fn detail(id: &str) -> Option<String> {
    crate::control::record_demand("record_flows");
    let local_ips = cached_local_ipv4s();
    let (base_fields, base_input, domain, preview) = {
        let mut flows = store();
        prune_records(&mut flows, 0);
        let flow = flows.iter().find(|flow| flow.id == id)?;
        (
            fields_with_nics(flow, &local_ips),
            input(flow),
            flow.domain.clone(),
            flow.http_preview.clone(),
        )
    };
    let dns_records = domain
        .as_deref()
        .map(crate::dns::latest_for_domain)
        .unwrap_or_else(|| serde_json::json!([]));
    let http_json = preview
        .as_ref()
        .map(http_preview_json)
        .unwrap_or(serde_json::Value::Null);
    Some(format!(
        r#"{{{base_fields},{base_input},"http_preview":{http_json},"dns_records":{dns_records},"trace":{{"status":"disabled","missing":["not_instrumented"],"steps":[]}}}}"#
    ))
}

fn protocol_tag(flow: &Flow) -> &'static str {
    if flow.via == "http-connect" {
        return "HTTPS";
    }
    if flow.via == "http-forward" {
        return "HTTP";
    }
    if flow.network == "udp" {
        return match flow.port {
            53 | 853 => "DNS",
            443 | 8443 => "QUIC",
            _ => "UDP",
        };
    }
    match flow.port {
        443 | 8443 => "HTTPS",
        80 | 8080 => "HTTP",
        53 => "DNS",
        _ => "TCP",
    }
}

fn upload_bytes(flow: &Flow) -> u64 {
    flow.initial_upload.saturating_add(
        flow.counters
            .as_ref()
            .map_or(0, |counters| counters.upload.load(Ordering::Relaxed)),
    )
}

fn download_bytes(flow: &Flow) -> u64 {
    flow.counters
        .as_ref()
        .map_or(0, |counters| counters.download.load(Ordering::Relaxed))
}

fn duration_ms(flow: &Flow) -> u64 {
    let end = flow.ended_at.unwrap_or_else(SystemTime::now);
    end.duration_since(flow.started_at)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn input(flow: &Flow) -> String {
    format!(
        "\"input\":{}",
        serde_json::json!({"src":flow.src,"dst":flow.dst,"domain":flow.domain,"domain_source":flow.domain_source,
        "pid":flow.process.as_ref().and_then(|process|process.pid),"process_path":flow.process.as_ref().and_then(|process|process.path.as_deref()),
        "src_mac":null,"ingress":null,"domain_rule_ids":[],"dscp":null,"mark":null})
    )
}

static DEVICE_NAMES: OnceLock<Mutex<std::collections::HashMap<IpAddr, (Instant, Option<String>)>>> =
    OnceLock::new();
static LOCAL_NIC_IPS: OnceLock<Mutex<(Instant, Vec<std::net::Ipv4Addr>)>> = OnceLock::new();

pub(crate) fn cached_local_ipv4s() -> Vec<std::net::Ipv4Addr> {
    let cache = LOCAL_NIC_IPS.get_or_init(|| {
        Mutex::new((
            Instant::now() - Duration::from_secs(60),
            Vec::new(),
        ))
    });
    if let Ok(guard) = cache.lock() {
        if guard.0.elapsed() < Duration::from_secs(10) {
            return guard.1.clone();
        }
    }
    let fresh: Vec<std::net::Ipv4Addr> = crate::platform::lan::addresses()
        .map(|list| list.into_iter().map(|a| a.address).collect())
        .unwrap_or_default();
    if let Ok(mut guard) = cache.lock() {
        *guard = (Instant::now(), fresh.clone());
    }
    fresh
}

fn lookup_dhcp_lease_name(ip_str: &str) -> Option<String> {
    for path in [
        "/tmp/dhcp.leases",
        "/var/lib/misc/dnsmasq.leases",
        "/var/run/dnsmasq.leases",
    ] {
        let Ok(content) = std::fs::read_to_string(path) else {
            continue;
        };
        for line in content.lines() {
            // dnsmasq format: <expiry> <mac> <ip> <hostname> <client-id>
            let mut cols = line.split_whitespace();
            let _exp = cols.next();
            let _mac = cols.next();
            let Some(ip) = cols.next() else { continue };
            let Some(name) = cols.next() else { continue };
            if ip == ip_str && name != "*" && !name.is_empty() {
                return Some(name.to_owned());
            }
        }
    }
    None
}

fn query_reverse_ptr_name(ip: IpAddr) -> Option<String> {
    let IpAddr::V4(v4) = ip else { return None };
    let ip_str = v4.to_string();
    if let Some(name) = lookup_dhcp_lease_name(&ip_str) {
        return Some(name);
    }
    let o = v4.octets();
    let ptr_name = format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0]);
    let query = crate::dns::encode_query(0x4c56, &ptr_name, 12).ok()?;
    let (_, servers) = crate::platform::local_dns::snapshot();
    if servers.is_empty() {
        return None;
    }
    let reply = crate::dns_local::exchange(&query, servers).ok()?;
    let (_, answers) = crate::dns::parse_response(&reply).ok()?;
    answers
        .into_iter()
        .find(|a| a.kind == "PTR")
        .map(|a| {
            a.data
                .trim_end_matches('.')
                .trim_end_matches(".lan")
                .trim_end_matches(".local")
                .trim_end_matches(".home.arpa")
                .to_owned()
        })
        .filter(|s| !s.is_empty())
}

fn resolve_lan_device_name(flow: &Flow, local_ips: &[std::net::Ipv4Addr]) -> Option<String> {
    if flow.process.is_some() {
        return None;
    }
    let ip: IpAddr = flow
        .src
        .parse::<SocketAddr>()
        .map(|a| a.ip())
        .or_else(|_| flow.src.parse::<IpAddr>())
        .ok()?;
    if ip.is_loopback()
        || ip.is_unspecified()
        || crate::platform::process::is_fake_ip(ip)
        || !crate::config::is_non_public_ip(ip)
    {
        return None;
    }
    // Check against cached local NIC addresses (no per-flow OS syscall!)
    if let IpAddr::V4(v4) = ip {
        if local_ips.contains(&v4) {
            return None;
        }
    }

    let map = DEVICE_NAMES.get_or_init(Default::default);
    {
        let guard = map.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((at, cached)) = guard.get(&ip) {
            if at.elapsed() < Duration::from_secs(600) {
                return cached.clone();
            }
        }
    }

    // Insert placeholder immediately so concurrent rows never spawn duplicate background PTR queries
    {
        let mut guard = map.lock().unwrap_or_else(|p| p.into_inner());
        if guard.len() >= 512 {
            guard.clear();
        }
        guard.insert(ip, (Instant::now(), None));
    }
    let _ = std::thread::Builder::new()
        .name("lan-ptr-lookup".into())
        .spawn(move || {
            let resolved = query_reverse_ptr_name(ip);
            if let Some(m) = DEVICE_NAMES.get() {
                m.lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .insert(ip, (Instant::now(), resolved));
            }
        });
    None
}

fn flow_json_with_nics(flow: &Flow, local_ips: &[std::net::Ipv4Addr]) -> serde_json::Value {
    let device_name = resolve_lan_device_name(flow, local_ips);
    let status_code = flow.http_preview.as_ref().and_then(|p| p.status_code);
    let has_http_preview = flow.http_preview.is_some();
    let mitm_decrypted = flow.http_preview.as_ref().is_some_and(|p| p.mitm_decrypted);
    serde_json::json!({
        "id": flow.id,
        "seq": flow.seq,
        "instance_id": state::instance_id(),
        "revision": flow.revision,
        "network": flow.network,
        "protocol_tag": protocol_tag(flow),
        "via": flow.via,
        "lan": flow.lan,
        "http_method": flow.http_method,
        "http_status": status_code,
        "has_http_preview": has_http_preview,
        "mitm_decrypted": mitm_decrypted,
        "state": flow.state,
        "pname": flow.process.as_ref().and_then(|process| process.name.as_deref()),
        "device_name": device_name,
        "connection_id": flow.connection_id,
        "outbound": flow.outbound,
        "chain": flow.chain,
        "chain_source": "evaluation",
        "rule_id": flow.rule_id,
        "rule_generation_id": flow.rule_generation,
        "rule_expression": flow.rule_expression,
        "rule_source": "userspace",
        "ingress": null,
        "domain_source": flow.domain_source,
        "observed_by": "userspace",
        "started_at": state::iso8601(flow.started_at),
        "ended_at": flow.ended_at.map(state::iso8601),
        "duration_ms": duration_ms(flow),
        "upload_bytes": upload_bytes(flow),
        "download_bytes": download_bytes(flow),
        "decision_ms": flow.decision_ms,
        "dial_ms": flow.dial_ms,
        "remote_ip": flow.remote_ip,
        "relay_endpoint": flow.relay_endpoint,
        "error": flow.error,
        "failure_stage": flow.failure_stage,
        "trace_status": "disabled"
    })
}

fn fields_with_nics(flow: &Flow, local_ips: &[std::net::Ipv4Addr]) -> String {
    let body = flow_json_with_nics(flow, local_ips).to_string();
    body[1..body.len() - 1].to_owned()
}

fn nullable(value: Option<&str>) -> String {
    value
        .map(json::quoted)
        .unwrap_or_else(|| "null".to_string())
}

#[cfg(test)]
mod tests {
    use super::{begin, blocked, detail, list, Guard};
    use crate::config::Decision;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::MutexGuard;

    fn serial() -> MutexGuard<'static, ()> {
        crate::control::test_settings_lock()
    }

    fn decision(outbound: &'static str) -> Decision {
        Decision {
            epoch: crate::connections::route_epoch(outbound, "tcp"),
            answer_ips: Default::default(),
            process: None,
            outbound: outbound.to_owned(),
            chain: Vec::new(),
            dependencies: Vec::new(),
            target: crate::config::Target::Direct,
            lan_override: None,
            rule_id: "traffic:0".into(),
            generation: "generation-test".into(),
            expression: "domain(full: example.com) -> direct".into(),
        }
    }

    fn src() -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, 40000))
    }

    #[test]
    fn closes_a_flow_when_its_guard_drops() {
        let _guard = serial();
        let guard: Guard = begin(
            src(),
            "example.com",
            443,
            Some("example.com"),
            Some("http_host"),
            &decision("direct"),
        );
        let dialing = list("tcp", "dialing", None, 100).unwrap();
        assert!(dialing.contains(r#""state":"dialing""#), "{dialing}");
        assert!(guard.link_connection("test-connection", None).is_some());
        let active = list("tcp", "active", None, 100).unwrap();
        assert!(active.contains(r#""state":"active""#), "{active}");
        assert!(
            active.contains(r#""domain_source":"http_host""#),
            "{active}"
        );
        drop(guard);
        let closed = list("tcp", "closed", None, 100).unwrap();
        assert!(closed.contains(r#""state":"closed""#), "{closed}");
    }

    #[test]
    fn regression_flow_capacity_reclaims_finished_records_before_live_ones() {
        let _guard = serial();
        let active = super::new_flow(src(), "example.com", 443, None, None, &decision("direct"));
        let mut finished = super::new_flow(src(), "example.org", 443, None, None, &decision("direct"));
        finished.ended_at = Some(std::time::SystemTime::now());
        let active_id = active.id.clone();
        let mut flows = std::collections::VecDeque::from([active, finished]);
        assert!(super::prune_to_capacity(&mut flows, 1));
        assert_eq!(flows[0].id, active_id);
        assert!(!super::prune_to_capacity(&mut flows, 0));
        assert_eq!(flows[0].id, active_id);
    }

    #[test]
    fn records_blocked_flows_and_their_detail() {
        let _guard = serial();
        blocked(
            src(),
            "blocked.example",
            443,
            Some("blocked.example"),
            Some("http_host"),
            &decision("block"),
        );
        let body = list("tcp", "blocked", None, 100).unwrap();
        assert!(body.contains(r#""outbound":"block""#), "{body}");
        let id = body
            .split(r#""id":""#)
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .expect("flow id");
        let detail = detail(id).expect("flow detail");
        assert!(detail.contains(r#""input""#), "{detail}");
        assert!(
            detail.contains(r#""trace":{"status":"disabled""#),
            "{detail}"
        );
    }

    #[test]
    fn rejects_unknown_filters() {
        let _guard = serial();
        assert!(list("sctp", "all", None, 10).is_err());
        assert!(list("tcp", "bogus", None, 10).is_err());
    }

    #[test]
    fn captures_and_preserves_plain_http_request_and_response() {
        let _guard = serial();
        let guard: Guard = begin(
            src(),
            "example.com",
            80,
            Some("example.com"),
            Some("http_host"),
            &decision("direct"),
        );
        guard.set_inbound("http-forward", Some("GET"), Some(1));
        guard.record_http_request(
            "http://example.com/api/ping",
            "HTTP/1.1",
            "GET /api/ping HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer secret-tok\r\nCookie: sid=123\r\n\r\n",
        );
        let tap = guard.response_tap().unwrap();
        {
            let mut t = tap.lock().unwrap();
            t.push(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: a=b\r\n\r\n{\"ok\":true}");
            t.finalize();
        }
        let detail_json = detail(guard.id()).expect("detail");
        assert!(detail_json.contains(r#""status_code":200"#), "{detail_json}");
        assert!(detail_json.contains("Bearer secret-tok"), "{detail_json}");
        assert!(detail_json.contains("sid=123"), "{detail_json}");
        assert!(detail_json.contains(r#"["Set-Cookie","a=b"]"#), "{detail_json}");
        assert!(!detail_json.contains("REDACTED"), "{detail_json}");
        assert!(detail_json.contains(r#"{\"ok\":true}"#), "{detail_json}");
    }

    #[test]
    fn decodes_chunked_and_gzip_response_bodies() {
        use flate2::{write::GzEncoder, Compression};
        use std::io::Write;
        let payload = br#"{"hello":"lemonvpn"}"#;
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(payload).unwrap();
        let gz = encoder.finish().unwrap();

        let mut chunked = Vec::new();
        chunked.extend_from_slice(format!("{:x}\r\n", gz.len()).as_bytes());
        chunked.extend_from_slice(&gz);
        chunked.extend_from_slice(b"\r\n0\r\n\r\n");

        let mut capture = super::HttpCapture::new("example.com", 4096, true);
        capture.feed_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\nContent-Type: application/json\r\n\r\n");
        for byte in &chunked {
            capture.feed_response(std::slice::from_ref(byte));
        }
        assert!(capture.response_complete());
        let (_, preview) = capture.snapshot(true).unwrap();
        assert!(!preview.response_body_truncated);
        assert!(!preview.response_body_binary);
        assert!(!preview.response_body_incomplete);
        assert_eq!(preview.response_body_bytes, gz.len());
        assert!(preview.decompressed);
        assert_eq!(preview.response_body_preview.as_deref(), Some(r#"{"hello":"lemonvpn"}"#));
    }

    #[test]
    fn passive_http_taps_capture_tun_request_and_response() {
        let _guard = serial();
        let dec = decision("direct");
        let guard = begin(src(), "example.com", 80, Some("example.com"), Some("dns"), &dec);
        let req_tap = guard.request_tap("example.com", 80).unwrap();
        let res_tap = guard.response_tap().unwrap();
        {
            let mut r = req_tap.lock().unwrap();
            r.push(b"POST /api/ping HTTP/1.1\r\nHost: example.com\r\nCookie: s=1\r\nContent-Length: 8\r\nContent-Type: application/json\r\n\r\n{\"hi\":1}");
            r.finalize();
        }
        {
            let mut s = res_tap.lock().unwrap();
            s.push(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\npong");
            s.finalize();
        }
        let d = detail(guard.id()).expect("detail");
        assert!(d.contains(r#""http_method":"POST""#), "{d}");
        assert!(d.contains(r#""request_url":"http://example.com/api/ping""#), "{d}");
        assert!(d.contains(r#"["Cookie","s=1"]"#), "{d}");
        assert!(d.contains(r#""request_body_preview":"{\"hi\":1}""#), "{d}");
        assert!(d.contains(r#""status_code":200"#), "{d}");
        assert!(d.contains(r#""response_body_preview":"pong""#), "{d}");

        // Non-HTTP binary stream should bail cleanly without populating preview.
        let g2 = begin(src(), "157.148.62.201", 80, None, None, &dec);
        {
            let rt2 = g2.request_tap("157.148.62.201", 80).unwrap();
            let mut r = rt2.lock().unwrap();
            r.push(&[0x16, 0x03, 0x01, 0x00, 0x40]);
            r.finalize();
        }
        let d2 = detail(g2.id()).expect("detail2");
        assert!(d2.contains(r#""http_preview":null"#), "{d2}");
    }

    #[test]
    fn stale_observers_cannot_resume_after_recording_is_disabled_and_reenabled() {
        let _guard = serial();
        let dec = decision("direct");
        let guard = begin(src(), "example.test", 80, None, None, &dec);
        let response = guard.response_tap().unwrap();
        let mut response = response.lock().unwrap();
        response.push(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n");
        let before = detail(guard.id()).unwrap();
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_peer, _) = listener.accept().unwrap();
        let previous = crate::control::recording_mode("record_flows");
        crate::control::patch_settings(&mut client, "", r#"{"record_flows":"off"}"#).unwrap();
        crate::control::patch_settings(
            &mut client,
            "",
            &format!(r#"{{"record_flows":"{previous}"}}"#),
        )
        .unwrap();
        assert!(!guard.can_record_http());
        assert!(guard.response_tap().is_none());
        response.push(b"leak");
        response.finalize();
        guard.record_http_request("http://example.test/leak", "HTTP/1.1", "GET /leak HTTP/1.1\r\n\r\n");
        let after = detail(guard.id()).unwrap();
        let preview = |raw: &str| serde_json::from_str::<serde_json::Value>(raw).unwrap()["http_preview"].clone();
        assert_eq!(preview(&before), preview(&after));
        assert!(!after.contains("leak"));
    }

    #[test]
    fn plaintext_head_and_lan_info_are_visible_before_eof() {
        let _guard = serial();
        let guard = begin(src(), "example.test", 80, None, None, &decision("direct"));
        guard.mark_lan();
        guard.set_inbound("http-forward", Some("HEAD"), None);
        guard.record_http_request(
            "http://alice:leak@example.test/?password=leak",
            "HTTP/1.1",
            "HEAD /?password=leak HTTP/1.1\r\nHost: example.test\r\n\r\n",
        );
        guard.response_tap().unwrap().lock().unwrap().push(
            b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nHTTP/1.1 200 OK\r\n\r\nleak",
        );
        let d = detail(guard.id()).unwrap();
        assert!(d.contains(r#""lan":true"#), "{d}");
        assert!(d.contains(r#""http_status":200"#), "{d}");
        assert!(d.contains(r#""response_body_bytes":0"#), "{d}");
        assert!(d.contains(r#""request_url":"http://alice:leak@example.test/?password=leak""#), "{d}");
        assert!(!d.contains("REDACTED"), "{d}");
    }

    #[test]
    fn failed_plaintext_relay_does_not_imply_clean_eof() {
        let _guard = serial();
        for (has_length, incomplete) in [(false, true), (true, false)] {
            let guard = begin(src(), "example.test", 80, None, None, &decision("direct"));
            let response = guard.response_tap().unwrap();
            let mut tap = response.lock().unwrap();
            let length = if has_length { "Content-Length: 3\r\n" } else { "" };
            tap.push(format!("HTTP/1.1 200 OK\r\n{length}\r\nabc").as_bytes());
            tap.abort();
            let flow: serde_json::Value = serde_json::from_str(&detail(guard.id()).unwrap()).unwrap();
            assert_eq!(flow["http_preview"]["response_body_incomplete"], incomplete);
            assert_eq!(flow["http_preview"]["response_body_truncated"], incomplete);
        }
    }
}
