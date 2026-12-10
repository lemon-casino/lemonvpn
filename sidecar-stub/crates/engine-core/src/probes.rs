//! Node and group health probes.
//!
//! `tcp_connect` measures a direct TCP connect to the node's own address.
//! `http` and `dns` measure a real request carried through the node: an HTTP
//! GET to a connectivity-check endpoint and a DNS query to the first configured
//! upstream. DNS also supports a real UDP exchange through the node relay.
//! TCP node jobs finish before the 202; group jobs and UDP jobs run in the
//! background and finish their operation once the requested members answer.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use crate::config;
use crate::json;
use crate::outbound;
use crate::state;

#[path = "probe_udp.rs"]
mod udp;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const OPERATION_RETENTION: Duration = Duration::from_secs(300);
const MAX_OPERATIONS: usize = 64;
const MAX_SAMPLES: usize = 10;
const MAX_MEMBERS_PER_JOB: usize = 16;
const MAX_RESULTS_PER_JOB: usize = 64;
const JOB_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_PROBE_JOBS: usize = 16;
static PROBE_TARGETS: Mutex<Option<std::collections::HashSet<String>>> = Mutex::new(None);

fn run_probe_job(
    target: String,
    work: impl FnOnce(&crate::io_budget::Budget) -> String + Send + 'static,
) -> Result<Accepted, (u16, &'static str, String)> {
    struct Reservation(String);
    impl Drop for Reservation {
        fn drop(&mut self) {
            if let Some(targets) = PROBE_TARGETS.lock().unwrap().as_mut() {
                targets.remove(&self.0);
            }
        }
    }
    {
        let mut state = PROBE_TARGETS.lock().unwrap();
        let targets = state.get_or_insert_with(Default::default);
        if targets.contains(&target) {
            return Err((409, "state_conflict", "该目标已有探测正在运行".into()));
        }
        if targets.len() >= MAX_PROBE_JOBS {
            return Err((429, "rate_limited", "探测任务已达并发上限".into()));
        }
        targets.insert(target.clone());
    }
    let reservation = Reservation(target);
    let operation = create_operation("probe");
    let worker_id = operation.clone();
    let worker = thread::Builder::new()
        .name("probe-job".into())
        .spawn(move || {
            let budget = crate::io_budget::Budget::new(JOB_TIMEOUT);
            let _scope = budget.enter();
            let (sender, receiver) = std::sync::mpsc::sync_channel(1);
            let worker_budget = budget.clone();
            let spawned = thread::Builder::new()
                .name("probe-worker".into())
                .spawn(move || {
                    let _reservation = reservation;
                    let _scope = worker_budget.enter();
                    let _ = sender.send(work(&worker_budget));
                });
            if let Err(error) = spawned {
                fail_operation(&worker_id, "internal_error", &error.to_string());
                return;
            }
            match receiver.recv_timeout(budget.remaining().unwrap_or_default()) {
                Ok(result) if budget.remaining().is_ok() => finish_operation(&worker_id, result),
                Ok(_) | Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    budget.cancel();
                    if crate::runtime::stopping() {
                        fail_operation(&worker_id, "cancelled", "引擎正在退出");
                    } else {
                        fail_operation(&worker_id, "probe_timeout", "探测超过 15 秒");
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    fail_operation(&worker_id, "internal_error", "探测线程异常结束");
                }
            }
        });
    if let Err(error) = worker {
        fail_operation(&operation, "internal_error", &error.to_string());
        return Err((500, "internal_error", error.to_string()));
    }
    Ok(accepted(operation, "probe"))
}

fn probe_members(
    nodes: &[config::Node],
    budget: &crate::io_budget::Budget,
    probe: impl Fn(&config::Node) -> Vec<String> + Sync,
) -> Vec<String> {
    const MEMBERS_IN_FLIGHT: usize = 4;
    let cursor = std::sync::atomic::AtomicUsize::new(0);
    let results = Mutex::new(vec![Vec::new(); nodes.len()]);
    thread::scope(|scope| {
        for _ in 0..nodes.len().min(MEMBERS_IN_FLIGHT) {
            scope.spawn(|| {
                let _scope = budget.enter();
                while budget.remaining().is_ok() {
                    let index = cursor.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(node) = nodes.get(index) else { break };
                    let rows = probe(node);
                    results.lock().unwrap()[index] = rows;
                }
            });
        }
    });
    results
        .into_inner()
        .unwrap()
        .into_iter()
        .flatten()
        .collect()
}
// Verify a complete proxy path, including TLS and the expected HTTP status.
// A port accepting TCP or a gateway returning an error is not usable proxy RTT.
const HTTP_HOST: &str = "www.gstatic.com";
const HTTP_PORT: u16 = 443;
const HTTP_PATH: &str = "/generate_204";
const DNS_NAME: &str = "example.com";

pub struct Accepted {
    pub body: String,
    pub location: String,
}

struct Health {
    node_id: String,
    transport: &'static str,
    kind: String,
    ip_version: &'static str,
    json: String,
    samples: Vec<u32>,
    moving: Option<u32>,
}

struct Operation {
    id: String,
    kind: &'static str,
    created_at: SystemTime,
    status: &'static str,
    result: Option<String>,
    error: Option<(String, String)>,
    finished_at: Option<SystemTime>,
}

struct Store {
    health: Vec<Health>,
    operations: Vec<Operation>,
    next: u64,
}

static STORE: OnceLock<Mutex<Store>> = OnceLock::new();

fn store() -> MutexGuard<'static, Store> {
    STORE
        .get_or_init(|| {
            Mutex::new(Store {
                health: Vec::new(),
                operations: Vec::new(),
                next: 0,
            })
        })
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub fn capabilities_json() -> String {
    format!(
        concat!(
            r#""probes":{{"available":true,"targets":["node","group"],"kinds":["tcp_connect","http","dns"],"#,
            r#""transports":{transports},"ip_versions":["ipv4","ipv6"],"limits":{{"#,
            r#""max_members_per_job":{},"max_results_per_job":{},"max_active_jobs":4,"#,
            r#""max_queued_jobs":16,"max_concurrent_per_target":1,"job_timeout_ms":15000,"#,
            r#""per_principal_requests_per_minute":60,"global_requests_per_minute":240}}}},"#,
            r#""operations":{{"available":true,"retention_seconds":{}}}"#
        ),
        MAX_MEMBERS_PER_JOB,
        MAX_RESULTS_PER_JOB,
        OPERATION_RETENTION.as_secs(),
        transports = transports_json()
    )
}

pub(crate) fn transports_json() -> &'static str {
    if crate::compat::available() {
        r#"["tcp","udp"]"#
    } else {
        r#"["tcp"]"#
    }
}

/// Latest health samples for one node, as the `health` array of a Node.
pub fn health_json(node_id: &str) -> String {
    let store = store();
    let rows: Vec<&str> = store
        .health
        .iter()
        .filter(|health| health.node_id == node_id)
        .map(|health| health.json.as_str())
        .collect();
    format!("[{}]", rows.join(","))
}

pub fn operation_json(id: &str) -> Option<String> {
    let mut store = store();
    prune(&mut store);
    let operation = store
        .operations
        .iter()
        .find(|operation| operation.id == id)?;
    let at = state::iso8601(operation.created_at);
    let finished = operation.finished_at.map_or_else(
        || "null".to_owned(),
        |at| format!("\"{}\"", state::iso8601(at)),
    );
    let result = operation.result.as_deref().unwrap_or("null");
    let error = match &operation.error {
        Some((code, message)) => format!(
            r#"{{"code":"{}","message":"{}"}}"#,
            json::escape(code),
            json::escape(message)
        ),
        None => "null".to_owned(),
    };
    Some(format!(
        r#"{{"operation_id":"{}","kind":"{}","status":"{}","created_at":"{at}","started_at":"{at}","finished_at":{finished},"result":{result},"error":{error}}}"#,
        json::escape(&operation.id),
        operation.kind,
        operation.status,
    ))
}

pub fn start(body: &str) -> Result<Accepted, (u16, &'static str, String)> {
    let target = object(body, "target")
        .ok_or_else(|| (400, "invalid_request", "target 缺失或不是对象".to_owned()))?;
    let target_type = field(&target, "type")
        .ok_or_else(|| (400, "invalid_request", "target.type 缺失".to_owned()))?;
    let kind =
        field(body, "kind").ok_or_else(|| (400, "invalid_request", "kind 缺失".to_owned()))?;
    if !matches!(kind.as_str(), "tcp_connect" | "http" | "dns") {
        return Err((422, "unsupported_value", format!("不支持探测类型 {kind}")));
    }
    let transport = array(body, "transport");
    if transport.is_empty()
        || transport.len() > 2
        || transport
            .iter()
            .any(|value| value != "tcp" && value != "udp")
        || (transport.len() == 2 && transport[0] == transport[1])
    {
        return Err((
            422,
            "unsupported_value",
            "transport 只接受 tcp、udp 或两者".to_owned(),
        ));
    }
    let udp = transport.iter().any(|value| value == "udp");
    if udp && (kind != "dns" || !crate::compat::available()) {
        return Err((
            422,
            "unsupported_value",
            "UDP 需要兼容内核，且仅支持 DNS 往返探测".to_owned(),
        ));
    }
    let ip_version = field(body, "ip_version")
        .ok_or_else(|| (400, "invalid_request", "ip_version 缺失".to_owned()))?;
    let version: &'static str = match ip_version.as_str() {
        "ipv4" => "ipv4",
        "ipv6" => "ipv6",
        "any" => "any",
        _ => {
            return Err((
                422,
                "unsupported_value",
                format!("不支持 ip_version {ip_version}"),
            ))
        }
    };
    let warmth =
        field(body, "warmth").ok_or_else(|| (400, "invalid_request", "warmth 缺失".to_owned()))?;
    let warmth: &'static str = match warmth.as_str() {
        "warm" => "warm",
        "cold" => "cold",
        _ => return Err((422, "unsupported_value", format!("不支持 warmth {warmth}"))),
    };

    if udp {
        return udp::start(body, &target, &target_type, &transport, version, warmth);
    }
    match target_type.as_str() {
        "node" => start_node(body, &target, &kind, version, warmth),
        "group" => start_group(body, &target, &kind, version, warmth),
        other => Err((422, "unsupported_value", format!("不支持探测目标 {other}"))),
    }
}

fn start_node(
    body: &str,
    target: &str,
    kind: &str,
    version: &'static str,
    warmth: &'static str,
) -> Result<Accepted, (u16, &'static str, String)> {
    if has_key(body, "members") {
        return Err((
            422,
            "unsupported_value",
            "node 探测不接受 members".to_owned(),
        ));
    }
    let node_id = field(target, "node_id")
        .ok_or_else(|| (400, "invalid_request", "target.node_id 缺失".to_owned()))?;
    let node = config::node(&node_id).ok_or_else(|| {
        (
            404,
            "resource_not_found",
            "this engine has no such node".to_owned(),
        )
    })?;

    let kind = kind.to_owned();
    run_probe_job(format!("node:{}", node.name), move |budget| {
        let outcome = probe(&node, &kind, version);
        if budget.remaining().is_err() {
            return String::new();
        }
        let observed_at = state::iso8601(SystemTime::now());
        record_health(
            &node_id,
            &kind,
            outcome.ip_version,
            warmth,
            outcome.state,
            outcome.latency,
            &outcome.error,
            version,
        );
        let row = row_json(
            &node_id,
            &node_id,
            &kind,
            outcome.purpose,
            warmth,
            &outcome,
            &observed_at,
        );
        format!(
            concat!(
                r#"{{"target":{{"type":"node","node_id":"{}"}},"#,
                r#""selection_changed":{{"tcp":false,"udp":false}},"#,
                r#""selection_before":{{"tcp":null,"udp":null}},"#,
                r#""selection_after":{{"tcp":null,"udp":null}},"#,
                r#""results":[{}]}}"#
            ),
            json::escape(&node_id),
            row
        )
    })
}

fn start_group(
    body: &str,
    target: &str,
    kind: &str,
    version: &'static str,
    warmth: &'static str,
) -> Result<Accepted, (u16, &'static str, String)> {
    let group_id = field(target, "group_id")
        .ok_or_else(|| (400, "invalid_request", "target.group_id 缺失".to_owned()))?;
    if config::is_chain_group(&group_id) {
        let nodes = config::chain_probe_nodes(&group_id, "tcp")?;
        let selection = udp::selection(&group_id);
        let escaped_group = json::escape(&group_id);
        let kind = kind.to_owned();
        return run_probe_job(
            format!(
                "group:{}",
                group_id.strip_prefix("group-").unwrap_or(&group_id)
            ),
            move |budget| {
                let outcome = probe_chain_tcp(&nodes, kind.as_str());
                if budget.remaining().is_err() {
                    return String::new();
                }
                let observed_at = state::iso8601(SystemTime::now());
                let exit_id = nodes
                    .last()
                    .map(|n| format!("node-{}", n.name))
                    .unwrap_or_else(|| group_id.clone());
                let row = row_json(
                    &group_id,
                    &exit_id,
                    &kind,
                    outcome.purpose,
                    warmth,
                    &outcome,
                    &observed_at,
                );
                let after = udp::selection(&group_id);
                format!(
                    concat!(
                        r#"{{"target":{{"type":"group","group_id":"{}"}},"#,
                        r#""selection_changed":{{"tcp":{},"udp":{}}},"#,
                        r#""selection_before":{},"selection_after":{},"#,
                        r#""results":[{}]}}"#
                    ),
                    escaped_group,
                    selection["tcp"] != after["tcp"],
                    selection["udp"] != after["udp"],
                    selection,
                    after,
                    row
                )
            },
        );
    }
    let selected = group_nodes(&group_id, members_spec(body)?)?;
    if selected.is_empty() {
        return Err((422, "unsupported_value", "分组没有可探测的成员".to_owned()));
    }
    if selected.len() > MAX_RESULTS_PER_JOB {
        return Err((
            422,
            "unsupported_value",
            format!("分组超过 {MAX_RESULTS_PER_JOB} 个成员，请分批探测"),
        ));
    }

    let selection = udp::selection(&group_id);
    let target = json::escape(&group_id);
    let kind = kind.to_owned();
    run_probe_job(
        format!(
            "group:{}",
            group_id.strip_prefix("group-").unwrap_or(&group_id)
        ),
        move |budget| {
            let rows = probe_members(&selected, budget, |node| {
                let member_id = format!("node-{}", node.name);
                let outcome = probe(node, kind.as_str(), version);
                if budget.remaining().is_err() {
                    return Vec::new();
                }
                let observed_at = state::iso8601(SystemTime::now());
                record_health(
                    &member_id,
                    &kind,
                    outcome.ip_version,
                    warmth,
                    outcome.state,
                    outcome.latency,
                    &outcome.error,
                    version,
                );
                vec![row_json(
                    &member_id,
                    &member_id,
                    &kind,
                    outcome.purpose,
                    warmth,
                    &outcome,
                    &observed_at,
                )]
            });
            if budget.remaining().is_err() {
                return String::new();
            }
            let after = udp::selection(&group_id);
            format!(
                concat!(
                    r#"{{"target":{{"type":"group","group_id":"{}"}},"#,
                    r#""selection_changed":{{"tcp":{},"udp":{}}},"#,
                    r#""selection_before":{},"selection_after":{},"#,
                    r#""results":[{}]}}"#
                ),
                target,
                selection["tcp"] != after["tcp"],
                selection["udp"] != after["udp"],
                selection,
                after,
                rows.join(",")
            )
        },
    )
}

enum Members {
    Direct,
    Leaves,
    Ids(Vec<String>),
}

fn group_nodes(
    group: &str,
    members: Members,
) -> Result<Vec<config::Node>, (u16, &'static str, String)> {
    match members {
        Members::Direct => config::probe_group_nodes(group, false, None),
        Members::Leaves => config::probe_group_nodes(group, true, None),
        Members::Ids(ids) => {
            let selected: Vec<_> = ids
                .into_iter()
                .map(|id| id.strip_prefix("node-").unwrap_or(&id).to_owned())
                .collect();
            config::probe_group_nodes(group, false, Some(&selected))
        }
    }
}

fn members_spec(body: &str) -> Result<Members, (u16, &'static str, String)> {
    if !has_key(body, "members") {
        return Ok(Members::Direct);
    }
    if let Some(value) = field(body, "members") {
        return match value.as_str() {
            "direct" => Ok(Members::Direct),
            "leaves" => Ok(Members::Leaves),
            other => Err((422, "unsupported_value", format!("不支持 members {other}"))),
        };
    }
    let ids = array(body, "members");
    if ids.is_empty() {
        return Err((422, "unsupported_value", "members 数组为空".to_owned()));
    }
    Ok(Members::Ids(ids))
}

struct Outcome {
    state: &'static str,
    latency: Option<u32>,
    ip_version: &'static str,
    error: Option<String>,
    purpose: &'static str,
}

fn probe(node: &config::Node, kind: &str, version: &'static str) -> Outcome {
    let outcome = match kind {
        "http" => probe_http(node, version),
        "dns" => probe_dns(node, version),
        _ => probe_tcp(node, version),
    };
    // A failure of just one address family does not prove the entire node unavailable.
    if kind == "http"
        && crate::io_budget::remaining(JOB_TIMEOUT).is_ok()
        && outcome.state != "unknown"
        && (version == "any" || outcome.state == "healthy")
    {
        crate::group_policy::probe_result(node, "tcp", outcome.state == "healthy", outcome.latency);
    }
    outcome
}

fn probe_chain_tcp(nodes: &[config::Node], kind: &str) -> Outcome {
    let outcome = match kind {
        "dns" => probe_chain_dns_tcp(nodes),
        _ => probe_chain_http(nodes),
    };
    if crate::io_budget::remaining(JOB_TIMEOUT).is_ok() && outcome.state != "unknown" {
        crate::group_policy::chain_probe_result(
            nodes,
            "tcp",
            outcome.state == "healthy",
            outcome.latency,
            outcome.error.as_deref(),
        );
    }
    outcome
}

fn probe_chain_http(nodes: &[config::Node]) -> Outcome {
    let started = Instant::now();
    let attempt = crate::compat::connect_chain(nodes, HTTP_HOST, HTTP_PORT).and_then(|stream| {
        let budget = crate::io_budget::Budget::new(CONNECT_TIMEOUT);
        let _scope = budget.enter();
        let server_name = rustls::pki_types::ServerName::try_from(HTTP_HOST)
            .map_err(|_| io::Error::other("代理探测主机名无效"))?;
        let connection =
            rustls::ClientConnection::new(crate::fetch::tls_config().clone(), server_name)
                .map_err(|_| io::Error::other("代理探测 TLS 初始化失败"))?;
        let mut stream = rustls::StreamOwned::new(connection, crate::io_budget::Stream(stream));
        let request = format!(
            "GET {HTTP_PATH} HTTP/1.1\r\nHost: {HTTP_HOST}\r\nUser-Agent: lemonvpn-probe\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(request.as_bytes())?;
        stream.flush()?;
        let mut status = [0u8; 13];
        stream.read_exact(&mut status)?;
        validate_http_probe_status(&status)
    });
    match attempt {
        Ok(()) => Outcome {
            state: "healthy",
            latency: Some(started.elapsed().as_millis().min(u32::MAX as u128) as u32),
            ip_version: "any",
            error: None,
            purpose: "data",
        },
        Err(error) => {
            if crate::proxy::is_local_network_transient(&error) {
                return unresolved("any", "data", error.to_string());
            }
            Outcome {
                state: "unavailable",
                latency: None,
                ip_version: "any",
                error: Some(format!("链式 HTTPS 探测失败：{error}")),
                purpose: "data",
            }
        }
    }
}

fn probe_chain_dns_tcp(nodes: &[config::Node]) -> Outcome {
    let (upstream_host, upstream_port) = dns_probe_target("tcp");
    let started = Instant::now();
    let attempt =
        crate::compat::connect_chain(nodes, &upstream_host, upstream_port).and_then(|stream| {
            let budget = crate::io_budget::Budget::new(CONNECT_TIMEOUT);
            let _scope = budget.enter();
            let mut stream = crate::io_budget::Stream(stream);
            let query = dns_query(DNS_NAME);
            let mut framed = Vec::with_capacity(query.len() + 2);
            framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
            framed.extend_from_slice(&query);
            stream.write_all(&framed)?;
            stream.flush()?;
            let mut length = [0u8; 2];
            stream.read_exact(&mut length)?;
            let length = u16::from_be_bytes(length) as usize;
            if !(12..=4096).contains(&length) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "DNS 响应长度不合理",
                ));
            }
            let mut response = vec![0u8; length];
            stream.read_exact(&mut response)?;
            if response[3] & 0x0f != 0 {
                return Err(io::Error::other(format!(
                    "DNS 响应码 {}",
                    response[3] & 0x0f
                )));
            }
            Ok(())
        });
    match attempt {
        Ok(()) => Outcome {
            state: "healthy",
            latency: Some(started.elapsed().as_millis().min(u32::MAX as u128) as u32),
            ip_version: "any",
            error: None,
            purpose: "dns",
        },
        Err(error) => {
            if crate::proxy::is_local_network_transient(&error) {
                return unresolved("any", "dns", error.to_string());
            }
            Outcome {
                state: "unavailable",
                latency: None,
                ip_version: "any",
                error: Some(format!("链式 TCP DNS 探测失败：{error}")),
                purpose: "dns",
            }
        }
    }
}

pub(crate) fn check_policy_node(node: &config::Node) {
    let outcome = probe(node, "http", "any");
    record_health(
        &format!("node-{}", node.name),
        "http",
        outcome.ip_version,
        "warm",
        outcome.state,
        outcome.latency,
        &outcome.error,
        "any",
    );
    if crate::compat::available() && !crate::runtime::stopping() {
        let outcome = udp::probe(node, "any");
        record_network_health(
            &format!("node-{}", node.name),
            "udp",
            "dns",
            outcome.ip_version,
            "warm",
            outcome.state,
            outcome.latency,
            &outcome.error,
        );
    }
}

fn probe_tcp(node: &config::Node, version: &'static str) -> Outcome {
    let addresses = match addresses(&node.host, version) {
        Ok(addresses) => addresses,
        Err(error) => return unresolved(version, "data", error),
    };

    let mut last = None;
    for ip in addresses {
        let address = SocketAddr::new(ip, node.port);
        let family = if ip.is_ipv4() { "ipv4" } else { "ipv6" };
        let started = Instant::now();
        let Ok(timeout) = crate::io_budget::remaining(CONNECT_TIMEOUT) else {
            break;
        };
        match crate::platform::current().connect_tcp(address, timeout) {
            Ok(stream) => {
                let _ = stream.shutdown(std::net::Shutdown::Both);
                return Outcome {
                    state: "healthy",
                    latency: Some(started.elapsed().as_millis() as u32),
                    ip_version: family,
                    error: None,
                    purpose: "data",
                };
            }
            Err(error) => {
                last = Some(Outcome {
                    state: "unavailable",
                    latency: None,
                    ip_version: family,
                    error: Some(format!("连接 {address} 失败：{error}")),
                    purpose: "data",
                })
            }
        }
    }

    last.unwrap_or_else(|| unresolved(version, "data", "节点没有可用地址".to_owned()))
}

fn probe_http(node: &config::Node, version: &'static str) -> Outcome {
    let mut addresses = match addresses(&node.host, version) {
        Ok(addresses) => addresses,
        Err(error) => return unresolved(version, "data", error),
    };
    if !crate::compat::protocol_uses_udp_transport(&node.protocol) {
        addresses = crate::compat::rank_endpoint_ips(&node.host, node.port, addresses);
    }

    let mut last = None;
    for ip in addresses {
        if crate::io_budget::remaining(CONNECT_TIMEOUT).is_err() {
            break;
        }
        let family = if ip.is_ipv4() { "ipv4" } else { "ipv6" };
        let started = Instant::now();
        let attempt = outbound::connect_via(node, &ip.to_string(), HTTP_HOST, HTTP_PORT)
        .and_then(|stream| {
            let budget = crate::io_budget::Budget::new(CONNECT_TIMEOUT);
            let _scope = budget.enter();
            let server_name = rustls::pki_types::ServerName::try_from(HTTP_HOST)
                .map_err(|_| io::Error::other("代理探测主机名无效"))?;
            let connection = rustls::ClientConnection::new(crate::fetch::tls_config().clone(), server_name)
                .map_err(|_| io::Error::other("代理探测 TLS 初始化失败"))?;
            let mut stream = rustls::StreamOwned::new(connection, crate::io_budget::Stream(stream));
            let request = format!(
                "GET {HTTP_PATH} HTTP/1.1\r\nHost: {HTTP_HOST}\r\nUser-Agent: lemonvpn-probe\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(request.as_bytes())?;
            stream.flush()?;
            let mut status = [0u8; 13];
            stream.read_exact(&mut status)?;
            validate_http_probe_status(&status)
        });
        match attempt {
            Ok(()) => {
                return Outcome {
                    state: "healthy",
                    latency: Some(started.elapsed().as_millis() as u32),
                    ip_version: family,
                    error: None,
                    purpose: "data",
                }
            }
            Err(error) => {
                if crate::proxy::is_local_network_transient(&error) {
                    return unresolved(version, "data", error.to_string());
                }
                last = Some(Outcome {
                    state: "unavailable",
                    latency: None,
                    ip_version: family,
                    error: Some(format!("HTTP 探测经节点失败：{error}")),
                    purpose: "data",
                })
            }
        }
    }

    last.unwrap_or_else(|| unresolved(version, "data", "节点没有可用地址".to_owned()))
}

fn validate_http_probe_status(status: &[u8]) -> io::Result<()> {
    if status == b"HTTP/1.1 204 " || status == b"HTTP/1.0 204 " {
        Ok(())
    } else {
        Err(io::Error::other("代理 HTTPS 探测未返回预期的 204 响应"))
    }
}

fn dns_probe_target(protocol: &str) -> (String, u16) {
    let upstreams = config::upstreams();
    if let Some(upstream) = upstreams
        .iter()
        .find(|u| u.protocol == protocol && u.port != 0 && !u.host.is_empty())
    {
        return (upstream.host.clone(), upstream.port);
    }
    let resolvers = &crate::rules_runtime::current().document.resolvers;
    let resolver_target = |want: &str| {
        resolvers.iter().find_map(|r| {
            let url = url::Url::parse(&r.url).ok()?;
            if url.scheme() != want {
                return None;
            }
            let host = url.host_str()?.trim_matches(['[', ']']);
            let port = url.port().unwrap_or(53);
            (!host.is_empty() && port != 0).then(|| (host.to_owned(), port))
        })
    };
    if let Some(target) = resolver_target(protocol) {
        return target;
    }
    if protocol == "tcp" {
        if let Some(upstream) = upstreams
            .iter()
            .find(|u| u.protocol == "udp" && u.port != 0 && !u.host.is_empty())
        {
            return (upstream.host.clone(), upstream.port);
        }
        if let Some(target) = resolver_target("udp") {
            return target;
        }
    }
    ("223.5.5.5".to_owned(), 53)
}

fn probe_dns(node: &config::Node, version: &'static str) -> Outcome {
    let (upstream_host, upstream_port) = dns_probe_target("tcp");
    let mut addresses = match addresses(&node.host, version) {
        Ok(addresses) => addresses,
        Err(error) => return unresolved(version, "dns", error),
    };
    if !crate::compat::protocol_uses_udp_transport(&node.protocol) {
        addresses = crate::compat::rank_endpoint_ips(&node.host, node.port, addresses);
    }

    let mut last = None;
    for ip in addresses {
        if crate::io_budget::remaining(CONNECT_TIMEOUT).is_err() {
            break;
        }
        let family = if ip.is_ipv4() { "ipv4" } else { "ipv6" };
        let started = Instant::now();
        let attempt = outbound::connect_via(node, &ip.to_string(), &upstream_host, upstream_port)
            .and_then(|stream| {
                let budget = crate::io_budget::Budget::new(CONNECT_TIMEOUT);
                let _scope = budget.enter();
                let mut stream = crate::io_budget::Stream(stream);
                let query = dns_query(DNS_NAME);
                let mut framed = Vec::with_capacity(query.len() + 2);
                framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
                framed.extend_from_slice(&query);
                stream.write_all(&framed)?;
                stream.flush()?;
                let mut length = [0u8; 2];
                stream.read_exact(&mut length)?;
                let length = u16::from_be_bytes(length) as usize;
                if !(12..=4096).contains(&length) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "DNS 响应长度不合理",
                    ));
                }
                let mut response = vec![0u8; length];
                stream.read_exact(&mut response)?;
                if response[3] & 0x0f != 0 {
                    return Err(io::Error::other(format!(
                        "DNS 响应码 {}",
                        response[3] & 0x0f
                    )));
                }
                Ok(())
            });
        match attempt {
            Ok(()) => {
                return Outcome {
                    state: "healthy",
                    latency: Some(started.elapsed().as_millis() as u32),
                    ip_version: family,
                    error: None,
                    purpose: "dns",
                }
            }
            Err(error) => {
                if crate::proxy::is_local_network_transient(&error) {
                    return unresolved(version, "dns", error.to_string());
                }
                last = Some(Outcome {
                    state: "unavailable",
                    latency: None,
                    ip_version: family,
                    error: Some(format!("DNS 探测经节点失败：{error}")),
                    purpose: "dns",
                })
            }
        }
    }

    last.unwrap_or_else(|| unresolved(version, "dns", "节点没有可用地址".to_owned()))
}

fn dns_query(name: &str) -> Vec<u8> {
    let mut query = Vec::with_capacity(32);
    query.extend_from_slice(&0x4c56u16.to_be_bytes());
    query.extend_from_slice(&0x0100u16.to_be_bytes());
    query.extend_from_slice(&1u16.to_be_bytes());
    query.extend_from_slice(&0u16.to_be_bytes());
    query.extend_from_slice(&0u16.to_be_bytes());
    query.extend_from_slice(&0u16.to_be_bytes());
    for label in name.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&1u16.to_be_bytes());
    query.extend_from_slice(&1u16.to_be_bytes());
    query
}

fn addresses(host: &str, version: &'static str) -> Result<Vec<IpAddr>, String> {
    let all = match host.parse::<IpAddr>() {
        Ok(ip) => vec![ip],
        Err(_) => crate::dns::bootstrap_resolve(host)
            .map_err(|error| format!("节点地址引导解析失败：{error}"))?,
    };
    let filtered: Vec<IpAddr> = all
        .into_iter()
        .filter(|ip| match version {
            "ipv4" => ip.is_ipv4(),
            "ipv6" => ip.is_ipv6(),
            _ => true,
        })
        .collect();
    if filtered.is_empty() {
        return Err(format!("节点没有 {version} 地址"));
    }
    Ok(filtered)
}

fn unresolved(version: &'static str, purpose: &'static str, error: String) -> Outcome {
    Outcome {
        state: "unknown",
        latency: None,
        ip_version: if version == "ipv6" { "ipv6" } else { "ipv4" },
        error: Some(error),
        purpose,
    }
}

fn row_json(
    member_id: &str,
    leaf_id: &str,
    kind: &str,
    purpose: &str,
    warmth: &str,
    outcome: &Outcome,
    observed_at: &str,
) -> String {
    row_network_json(
        member_id,
        leaf_id,
        "tcp",
        kind,
        purpose,
        warmth,
        outcome,
        observed_at,
    )
}

fn row_network_json(
    member_id: &str,
    leaf_id: &str,
    transport: &str,
    kind: &str,
    purpose: &str,
    warmth: &str,
    outcome: &Outcome,
    observed_at: &str,
) -> String {
    format!(
        concat!(
            r#"{{"member_id":"{}","resolved_leaf_node_id":"{}","kind":"{}","purpose":"{}","transport":"{}","#,
            r#""ip_version":"{}","warmth":"{}","state":"{}","latency_ms":{},"health_updated":true,"#,
            r#""error":{},"observed_at":"{}"}}"#
        ),
        json::escape(member_id),
        json::escape(leaf_id),
        kind,
        purpose,
        transport,
        outcome.ip_version,
        warmth,
        outcome.state,
        optional_number(outcome.latency),
        optional_string(outcome.error.as_deref()),
        observed_at,
    )
}

fn record_health(
    node_id: &str,
    kind: &str,
    ip_version: &'static str,
    warmth: &str,
    status: &'static str,
    latency: Option<u32>,
    error: &Option<String>,
    requested_version: &str,
) {
    if requested_version == "any" {
        // An automatic probe tries every eligible family until one succeeds.
        // Its completed result supersedes old rows from the other family;
        // retaining an old IPv4 success can hide a new all-family failure.
        store().health.retain(|health| {
            health.node_id != node_id
                || health.transport != "tcp"
                || health.kind != kind
                || health.ip_version == ip_version
        });
    }
    record_network_health(
        node_id, "tcp", kind, ip_version, warmth, status, latency, error,
    );
}

fn record_network_health(
    node_id: &str,
    transport: &'static str,
    kind: &str,
    ip_version: &'static str,
    warmth: &str,
    status: &'static str,
    latency: Option<u32>,
    error: &Option<String>,
) {
    let observed_at = state::iso8601(SystemTime::now());
    let mut store = store();
    let existing = store.health.iter().position(|health| {
        health.node_id == node_id
            && health.ip_version == ip_version
            && health.transport == transport
            && health.kind == kind
    });
    let mut samples = existing
        .map(|index| store.health[index].samples.clone())
        .unwrap_or_default();
    if let Some(latency) = latency {
        samples.push(latency);
        if samples.len() > MAX_SAMPLES {
            samples.remove(0);
        }
    }
    let average = (!samples.is_empty()).then(|| samples.iter().sum::<u32>() / samples.len() as u32);
    let previous_moving = existing.and_then(|index| store.health[index].moving);
    let moving = latency
        .map(|latency| {
            previous_moving.map_or(latency, |previous| {
                ((previous as u64 * 7 + latency as u64 * 3) / 10) as u32
            })
        })
        .or(previous_moving);
    let purpose = if kind == "dns" { "dns" } else { "data" };
    let json = format!(
        concat!(
            r#"{{"transport":"{}","purpose":"{}","ip_version":"{}","warmth":"{}","#,
            r#""measurement":"{}","sample_source":"probe","state":"{}","#,
            r#""latency_ms":{},"moving_avg_ms":{},"avg10_ms":{},"observed_at":"{}","#,
            r#""error":{}}}"#
        ),
        transport,
        purpose,
        ip_version,
        warmth,
        match kind {
            "http" => "http_headers",
            "dns" => "dns_round_trip",
            _ => "tcp_connect",
        },
        status,
        optional_number(latency),
        optional_number(moving),
        optional_number(average),
        observed_at,
        optional_string(error.as_deref()),
    );
    let health = Health {
        node_id: node_id.to_owned(),
        transport,
        kind: kind.to_owned(),
        ip_version,
        json: json.clone(),
        samples,
        moving,
    };
    match existing {
        Some(index) => store.health[index] = health,
        None => store.health.push(health),
    }
}

pub fn create_operation(kind: &'static str) -> String {
    let mut store = store();
    prune(&mut store);
    store.next += 1;
    let id = format!("op-{}-{}", state::instance_id(), store.next);
    store.operations.push(Operation {
        id: id.clone(),
        kind,
        created_at: SystemTime::now(),
        status: "running",
        result: None,
        error: None,
        finished_at: None,
    });
    drop(store);
    crate::events::operation_updated(&id, "running");
    id
}

/// A reload that has already happened: writing the source and parsing it is
/// fast, so the operation is terminal before the 202 is written.
pub fn reload_accepted(result: String) -> Accepted {
    let id = create_operation("reload");
    finish_operation(&id, result);
    accepted(id, "reload")
}

pub fn finish_operation(id: &str, result: String) {
    let mut store = store();
    if let Some(operation) = store
        .operations
        .iter_mut()
        .find(|operation| operation.id == id)
    {
        operation.status = "succeeded";
        operation.result = Some(result);
        operation.error = None;
        operation.finished_at = Some(SystemTime::now());
    }
    drop(store);
    crate::events::operation_updated(id, "succeeded");
}

/// Finishes an operation that produced no result. The error is the contract's
/// `SafeError`: a stable code and a message with no raw configuration in it.
pub fn fail_operation(id: &str, code: &str, message: &str) {
    let mut store = store();
    if let Some(operation) = store
        .operations
        .iter_mut()
        .find(|operation| operation.id == id)
    {
        operation.status = "failed";
        operation.result = None;
        operation.error = Some((code.to_owned(), message.to_owned()));
        operation.finished_at = Some(SystemTime::now());
    }
    drop(store);
    crate::events::operation_updated(id, "failed");
}

pub fn accepted(id: String, kind: &str) -> Accepted {
    let href = format!("/api/v1/operations/{id}");
    Accepted {
        body: format!(
            r#"{{"operation_id":"{}","kind":"{}","status":"queued","href":"{}"}}"#,
            json::escape(&id),
            kind,
            href
        ),
        location: href,
    }
}

fn prune(store: &mut Store) {
    let now = SystemTime::now();
    store.operations.retain(|operation| {
        operation.finished_at.is_none_or(|finished_at| {
            now.duration_since(finished_at)
                .map(|age| age < OPERATION_RETENTION)
                .unwrap_or(true)
        })
    });
    // Slow downloads must remain observable until completion. Bound only the
    // terminal history and keep it for five minutes after the job finishes.
    let completed = store
        .operations
        .iter()
        .filter(|operation| operation.finished_at.is_some())
        .count();
    for _ in MAX_OPERATIONS..completed {
        if let Some((index, _)) = store
            .operations
            .iter()
            .enumerate()
            .filter_map(|(index, operation)| operation.finished_at.map(|at| (index, at)))
            .min_by_key(|(_, at)| *at)
        {
            store.operations.remove(index);
        }
    }
}

fn optional_number(value: Option<u32>) -> String {
    value.map_or_else(|| "null".to_owned(), |value| value.to_string())
}

fn optional_string(value: Option<&str>) -> String {
    value.map_or_else(
        || "null".to_owned(),
        |value| format!("\"{}\"", json::escape(value)),
    )
}

fn has_key(body: &str, key: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .is_some_and(|value| value.get(key).is_some())
}
fn field(body: &str, key: &str) -> Option<String> {
    json::field(body, key)
}
fn array(body: &str, key: &str) -> Vec<String> {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|value| value.get(key).and_then(|value| value.as_array()).cloned())
        .unwrap_or_default()
        .into_iter()
        .filter_map(|value| value.as_str().map(str::to_owned))
        .collect()
}
fn object(body: &str, key: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    value
        .get(key)
        .filter(|value| value.is_object())
        .map(|value| value.to_string())
}

#[cfg(test)]
mod tests {
    use super::{array, dns_query, field, has_key, members_spec, object, Members};

    #[test]
    fn proxy_probe_requires_the_expected_http_status() {
        for prefix in [b"HTTP/1.1 204 ".as_slice(), b"HTTP/1.0 204 "] {
            assert!(super::validate_http_probe_status(prefix).is_ok());
        }
        for prefix in [
            b"HTTP/1.1 403 ".as_slice(),
            b"HTTP/1.1 401 ",
            b"HTTP/1.1 302 ",
            b"HTTP/1.1 200 ",
            b"HTTP/1.1 502 ",
            b"H",
            b"arbitrary-data",
        ] {
            assert!(super::validate_http_probe_status(prefix).is_err());
        }
    }

    #[test]
    fn completed_any_family_failure_replaces_old_success() {
        let id = "node-expiry-any-family-regression";
        super::record_health(
            id,
            "http",
            "ipv4",
            "warm",
            "healthy",
            Some(23),
            &None,
            "ipv4",
        );
        super::record_health(
            id,
            "http",
            "ipv6",
            "warm",
            "unavailable",
            None,
            &Some("probe_failed".to_owned()),
            "any",
        );
        let health: serde_json::Value = serde_json::from_str(&super::health_json(id)).unwrap();
        assert_eq!(health.as_array().unwrap().len(), 1);
        assert_eq!(health[0]["state"], "unavailable");
        assert!(health[0]["latency_ms"].is_null());
    }

    #[test]
    fn explicit_family_probe_preserves_other_family_observations() {
        let id = "node-expiry-explicit-family-regression";
        super::record_health(
            id,
            "http",
            "ipv4",
            "warm",
            "healthy",
            Some(23),
            &None,
            "ipv4",
        );
        super::record_health(
            id,
            "http",
            "ipv6",
            "warm",
            "unavailable",
            None,
            &Some("probe_failed".to_owned()),
            "ipv6",
        );
        let health: serde_json::Value = serde_json::from_str(&super::health_json(id)).unwrap();
        assert_eq!(health.as_array().unwrap().len(), 2);
        assert_eq!(health[0]["state"], "healthy");
        assert_eq!(health[1]["state"], "unavailable");
    }

    #[test]
    fn reads_the_node_target_object() {
        let body = r#"{"target":{"type":"node","node_id":"node-lan"},"kind":"tcp_connect","transport":["tcp"],"ip_version":"any","warmth":"warm"}"#;
        let target = object(body, "target").unwrap();
        assert_eq!(field(&target, "type").as_deref(), Some("node"));
        assert_eq!(field(&target, "node_id").as_deref(), Some("node-lan"));
        assert_eq!(field(body, "kind").as_deref(), Some("tcp_connect"));
        assert_eq!(array(body, "transport"), ["tcp"]);
        assert!(has_key(body, "target"));
        assert!(!has_key(body, "members"));
    }

    #[test]
    fn finds_a_nested_target_without_matching_outer_braces() {
        let body = r#"{"extra":{"a":1},"target":{"type":"node","node_id":"node-a"}}"#;
        let target = object(body, "target").unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&target).unwrap(),
            serde_json::json!({"type":"node","node_id":"node-a"})
        );
    }

    #[test]
    fn reads_group_member_specs() {
        assert!(matches!(
            members_spec(r#"{"target":{"type":"group","group_id":"proxy"}}"#).unwrap(),
            Members::Direct
        ));
        assert!(matches!(
            members_spec(r#"{"members":"leaves"}"#).unwrap(),
            Members::Leaves
        ));
        match members_spec(r#"{"members":["node-a","node-b"]}"#).unwrap() {
            Members::Ids(ids) => assert_eq!(ids, ["node-a", "node-b"]),
            _ => panic!("expected ids"),
        }
    }

    #[test]
    fn builds_a_dns_query_for_a_name() {
        let query = dns_query("example.com");
        assert_eq!(&query[..2], &0x4c56u16.to_be_bytes());
        assert_eq!(query[12], 7);
        assert_eq!(&query[13..20], b"example");
        assert_eq!(query[20], 3);
        assert_eq!(&query[21..24], b"com");
        assert_eq!(query.last(), Some(&1));
    }
}
