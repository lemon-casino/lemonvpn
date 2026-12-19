//! Smart LAN Direct (Split-Horizon DNS + Physical-NIC Reachability Probe + Direct Dial Override).
//!
//! Solves the Cloudflare / public reverse-proxy hairpin problem:
//! - When on the user's home/office LAN and the target service (static LAN IP or LAN DNS private answer)
//!   is reachable over the physical NIC (bypassing TUN), requests resolve to the LAN IP and dial `DIRECT`
//!   (with optional port mapping), bypassing Cloudflare and any foreign-domain proxy rules.
//! - When outside the LAN (gateway MAC / gateway IP / subnet guard mismatch, or fast TCP/DNS probe timeout),
//!   requests immediately fall back to public DNS (Cloudflare) and normal routing rules with cached 0ms overhead.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{config, state, storage};

pub const STORE_FILE: &str = "lan-direct.json";
const DEFAULT_TIMEOUT_MS: u64 = 220;
const HIT_TTL: Duration = Duration::from_secs(60);
const MISS_TTL: Duration = Duration::from_secs(30);

static DNS_TX_ID: AtomicU16 = AtomicU16::new(1000);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LanMode {
    StaticIp,
    LanDns,
}

impl Default for LanMode {
    fn default() -> Self {
        Self::StaticIp
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LanDirectRule {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Exact domain (`nas.example.com`), wildcard (`*.example.com`), or bare domain with `include_subdomains`.
    pub domain: String,
    #[serde(default)]
    pub include_subdomains: bool,
    #[serde(default)]
    pub mode: LanMode,
    /// Target LAN IP when `mode == StaticIp` (e.g. `192.168.0.6`).
    #[serde(default)]
    pub lan_ip: String,
    /// Optional TCP port used solely for reachability probing (defaults to incoming port, or 443/80 on DNS queries).
    #[serde(default)]
    pub probe_port: Option<u16>,
    /// Optional destination port rewrite when connecting on LAN (e.g. public 443 -> LAN 5666 or 8443).
    #[serde(default)]
    pub override_port: Option<u16>,
    /// LAN DNS server when `mode == LanDns` (`"auto"` or `"192.168.0.1"` / `"192.168.0.1:53"`).
    #[serde(default = "default_auto")]
    pub dns_server: String,
    /// Require LAN DNS to return a private/ULA address; if it returns a public IP (e.g. CF), fall back cleanly.
    #[serde(default = "default_true")]
    pub require_private_ip: bool,
    /// Verify TCP port reachability of the private IP returned by LAN DNS so powered-off hosts fall back cleanly.
    #[serde(default = "default_true")]
    pub verify_tcp: bool,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// Optional LAN identity anchors to prevent 192.168.0.x subnet collisions on external Wi-Fi.
    #[serde(default)]
    pub guard_gateway_ip: Option<String>,
    #[serde(default)]
    pub guard_gateway_mac: Option<String>,
    #[serde(default)]
    pub guard_subnet: Option<String>,
}

fn default_true() -> bool {
    true
}
fn default_auto() -> String {
    "auto".to_owned()
}
fn default_timeout_ms() -> u64 {
    DEFAULT_TIMEOUT_MS
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LanDirectConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub rules: Vec<LanDirectRule>,
}

impl Default for LanDirectConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            rules: Vec::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct LanHit {
    pub rule_id: String,
    pub pattern: String,
    pub ip: IpAddr,
    pub effective_port: u16,
    pub latency_ms: u64,
}

#[derive(Clone, Debug)]
enum ProbeOutcome {
    Reachable {
        ip: IpAddr,
        latency_ms: u64,
    },
    Fallback {
        reason: String,
    },
}

#[derive(Clone, Debug)]
struct CacheEntry {
    at: Instant,
    route_revision: u64,
    outcome: ProbeOutcome,
}

#[derive(Clone, Debug)]
struct RuleLastStatus {
    state: &'static str, // "lan_active" | "fallback_public"
    resolved_ip: Option<String>,
    latency_ms: Option<u64>,
    reason: Option<String>,
    checked_at: SystemTime,
}

#[derive(Default)]
struct StoreState {
    loaded_dir: Option<PathBuf>,
    revision: u64,
    config: LanDirectConfig,
    cache: HashMap<(String, String, u16), CacheEntry>,
    last_status: HashMap<String, RuleLastStatus>,
    gateway_mac_cache: Option<(String, u64, Option<String>)>,
}

static STORE: OnceLock<Mutex<StoreState>> = OnceLock::new();

fn lock_store() -> std::sync::MutexGuard<'static, StoreState> {
    let mut guard = STORE
        .get_or_init(|| Mutex::new(StoreState::default()))
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let dir = config::data_dir();
    if guard.loaded_dir.as_deref() != Some(dir.as_path()) {
        let path = dir.join(STORE_FILE);
        let cfg = fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str::<LanDirectConfig>(&raw).ok())
            .unwrap_or_default();
        guard.loaded_dir = Some(dir);
        guard.config = cfg;
        guard.revision = guard.revision.wrapping_add(1).max(1);
        guard.cache.clear();
        guard.last_status.clear();
    }
    guard
}

pub fn normalize_mac(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parts: Vec<&str> = trimmed.split([':', '-']).collect();
    if parts.len() != 6 {
        return None;
    }
    let mut bytes = [0u8; 6];
    for (idx, part) in parts.iter().enumerate() {
        if part.len() > 2 || part.is_empty() {
            return None;
        }
        bytes[idx] = u8::from_str_radix(part, 16).ok()?;
    }
    if bytes == [0; 6] || bytes == [0xff; 6] {
        return None;
    }
    Some(format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    ))
}

pub fn normalize_domain_pattern(raw: &str) -> Result<String, String> {
    let s = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if s.is_empty() {
        return Err("域名不能为空".to_owned());
    }
    let check = s.strip_prefix("*.").or_else(|| s.strip_prefix('.')).unwrap_or(&s);
    if check.is_empty()
        || check.contains('/')
        || check.contains(':')
        || check.contains(char::is_whitespace)
    {
        return Err(format!("无效的域名格式 `{raw}`"));
    }
    Ok(s)
}

pub fn domain_matches(pattern: &str, include_subdomains: bool, host: &str) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.parse::<IpAddr>().is_ok() {
        return false;
    }
    let pat = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some(base) = pat.strip_prefix("*.") {
        return (include_subdomains && host == base)
            || (host.len() > base.len()
                && host.ends_with(base)
                && host.as_bytes()[host.len() - base.len() - 1] == b'.');
    }
    if let Some(base) = pat.strip_prefix('.') {
        return host == base
            || (host.len() > base.len()
                && host.ends_with(base)
                && host.as_bytes()[host.len() - base.len() - 1] == b'.');
    }
    if host == pat {
        return true;
    }
    include_subdomains
        && host.len() > pat.len()
        && host.ends_with(&pat)
        && host.as_bytes()[host.len() - pat.len() - 1] == b'.'
}

fn parse_cidr_v4(cidr: &str) -> Option<(u32, u32)> {
    let (ip_part, prefix_part) = cidr.trim().split_once('/')?;
    let ip: Ipv4Addr = ip_part.trim().parse().ok()?;
    let prefix: u32 = prefix_part.trim().parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let mask = if prefix == 0 { 0 } else { !0u32 << (32 - prefix) };
    Some((u32::from(ip) & mask, mask))
}

fn ipv4_in_cidr(ip: Ipv4Addr, cidr: &str) -> bool {
    let Some((net, mask)) = parse_cidr_v4(cidr) else {
        return false;
    };
    (u32::from(ip) & mask) == net
}

pub fn validate_rule(rule: &mut LanDirectRule) -> Result<(), String> {
    if rule.id.trim().is_empty() {
        rule.id = format!(
            "lan_{}_{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        );
    }
    rule.domain = normalize_domain_pattern(&rule.domain)?;
    if rule.name.trim().is_empty() {
        rule.name = rule.domain.clone();
    } else {
        rule.name = rule.name.trim().to_owned();
    }
    rule.timeout_ms = rule.timeout_ms.clamp(50, 3000);
    if rule.probe_port == Some(0) {
        rule.probe_port = None;
    }
    if rule.override_port == Some(0) {
        rule.override_port = None;
    }

    match rule.mode {
        LanMode::StaticIp => {
            let ip: IpAddr = rule
                .lan_ip
                .trim()
                .parse()
                .map_err(|_| format!("内网 IP `{}` 格式无效", rule.lan_ip))?;
            if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
                return Err("内网直通目标 IP 不能为回环（127.0.0.1）、未指定或组播地址".to_owned());
            }
            rule.lan_ip = ip.to_string();
        }
        LanMode::LanDns => {
            let s = rule.dns_server.trim();
            if s.is_empty() || s.eq_ignore_ascii_case("auto") {
                rule.dns_server = "auto".to_owned();
            } else {
                let addr = parse_dns_server_addr(s)
                    .ok_or_else(|| format!("内网 DNS 地址 `{s}` 无效（示例：`192.168.0.1` 或 `192.168.0.1:53`）"))?;
                if addr.ip().is_unspecified() || addr.ip().is_multicast() {
                    return Err("内网 DNS 地址不能为 0.0.0.0 或组播地址".to_owned());
                }
                rule.dns_server = if addr.port() == 53 {
                    addr.ip().to_string()
                } else {
                    addr.to_string()
                };
            }
        }
    }

    rule.guard_gateway_ip = rule
        .guard_gateway_ip
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.parse::<IpAddr>()
                .map(|ip| ip.to_string())
                .map_err(|_| format!("绑定网关 IP `{s}` 格式无效"))
        })
        .transpose()?;

    rule.guard_gateway_mac = rule
        .guard_gateway_mac
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            normalize_mac(s)
                .ok_or_else(|| format!("绑定网关 MAC `{s}` 格式无效（示例：`aa:bb:cc:dd:ee:ff`）"))
        })
        .transpose()?;

    rule.guard_subnet = rule
        .guard_subnet
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            if parse_cidr_v4(s).is_none() {
                Err(format!("绑定局域网网段 `{s}` 无效（示例：`192.168.0.0/24`）"))
            } else {
                Ok(s.to_owned())
            }
        })
        .transpose()?;

    Ok(())
}

fn parse_dns_server_addr(raw: &str) -> Option<SocketAddr> {
    let s = raw.trim();
    if let Ok(addr) = s.parse::<SocketAddr>() {
        return Some(addr);
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, 53));
    }
    None
}

#[derive(Clone, Debug, Default)]
struct LocalEnv {
    revision: u64,
    interface: Option<String>,
    gateway_ip: Option<String>,
    gateway_mac: Option<String>,
    local_ipv4s: Vec<Ipv4Addr>,
    local_dns_servers: Vec<SocketAddr>,
}

fn lookup_arp_mac_uncached(gateway_ip: &str) -> Option<String> {
    let target_ip: IpAddr = gateway_ip.parse().ok()?;
    #[cfg(target_os = "linux")]
    {
        if let Ok(arp_table) = fs::read_to_string("/proc/net/arp") {
            for line in arp_table.lines().skip(1) {
                let mut cols = line.split_whitespace();
                let Some(ip) = cols.next() else { continue };
                let _hw_type = cols.next();
                let _flags = cols.next();
                let Some(mac) = cols.next() else { continue };
                if ip == gateway_ip {
                    if let Some(norm) = normalize_mac(mac) {
                        return Some(norm);
                    }
                }
            }
        }
    }

    let mut cmd = if cfg!(windows) {
        let mut c = Command::new("arp");
        c.args(["-a", &target_ip.to_string()]);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            c.creation_flags(CREATE_NO_WINDOW);
        }
        c
    } else {
        let mut c = Command::new("arp");
        c.args(["-n", &target_ip.to_string()]);
        c
    };

    let output = cmd.output().ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    let ip_str = target_ip.to_string();
    for line in text.lines() {
        if !line.contains(&ip_str) {
            continue;
        }
        for token in line.split(|c: char| c.is_whitespace() || c == '(' || c == ')' || c == '[') {
            if let Some(mac) = normalize_mac(token) {
                return Some(mac);
            }
        }
    }
    None
}

fn observe_local_env() -> LocalEnv {
    let gw_pair = crate::platform::lan::default_gateway_v4();
    let interface = gw_pair.as_ref().map(|(iface, _)| iface.clone()).filter(|s| !s.is_empty());
    let gateway_ip = gw_pair.as_ref().map(|(_, ip)| ip.to_string());

    let mut local_ipv4s = Vec::new();
    if let Ok(nics) = crate::platform::lan::addresses() {
        for nic in nics {
            if !local_ipv4s.contains(&nic.address) {
                local_ipv4s.push(nic.address);
            }
        }
    }

    let (dns_rev, mut local_dns_servers) = crate::platform::local_dns::snapshot();
    local_dns_servers.retain(|srv| {
        !crate::dns_server::owns_server(*srv)
            && match srv.ip() {
                IpAddr::V4(ip) => ip.is_private() || ip.is_link_local(),
                IpAddr::V6(ip) => ip.is_unique_local() || ip.is_unicast_link_local(),
            }
    });
    if let Some(gw) = gateway_ip.as_deref().and_then(|g| g.parse::<IpAddr>().ok()) {
        let gw_dns = SocketAddr::new(gw, 53);
        if !crate::dns_server::owns_server(gw_dns) && !local_dns_servers.contains(&gw_dns) {
            local_dns_servers.push(gw_dns);
        }
    }

    let fingerprint_seed = format!(
        "{:?}|{:?}|{:?}|{dns_rev}",
        interface, gateway_ip, local_ipv4s
    );
    let rev_hex = &crate::sha256::hex(fingerprint_seed.as_bytes())[..16];
    let env_revision = u64::from_str_radix(rev_hex, 16).unwrap_or(1);

    let gateway_mac = if let Some(gw) = gateway_ip.as_deref() {
        let cached = {
            let store = lock_store();
            store
                .gateway_mac_cache
                .as_ref()
                .filter(|(c_gw, c_rev, _)| c_gw == gw && *c_rev == env_revision)
                .map(|(_, _, mac)| mac.clone())
        };
        if let Some(mac) = cached {
            mac
        } else {
            let mac = lookup_arp_mac_uncached(gw);
            let mut store = lock_store();
            store.gateway_mac_cache = Some((gw.to_owned(), env_revision, mac.clone()));
            mac
        }
    } else {
        None
    };

    LocalEnv {
        revision: env_revision,
        interface,
        gateway_ip,
        gateway_mac,
        local_ipv4s,
        local_dns_servers,
    }
}

pub fn current_network_json() -> Value {
    let env = observe_local_env();
    let suggested_subnet = env
        .local_ipv4s
        .first()
        .map(|ip| {
            let o = ip.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        });
    json!({
        "observed_at": state::iso8601(SystemTime::now()),
        "route_revision": env.revision,
        "interface": env.interface,
        "gateway_ip": env.gateway_ip,
        "gateway_mac": env.gateway_mac,
        "local_ipv4s": env.local_ipv4s.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "suggested_subnet": suggested_subnet,
        "local_dns_servers": env.local_dns_servers.iter().map(ToString::to_string).collect::<Vec<_>>(),
    })
}

fn check_network_guards(rule: &LanDirectRule, env: &LocalEnv) -> Result<(), String> {
    if let Some(ref expected_gw) = rule.guard_gateway_ip {
        let actual = env.gateway_ip.as_deref().unwrap_or("");
        if !actual.eq_ignore_ascii_case(expected_gw) {
            return Err(format!(
                "当前网关 IP ({}) 与绑定网关 ({expected_gw}) 不一致",
                if actual.is_empty() { "无" } else { actual }
            ));
        }
    }
    if let Some(ref expected_mac) = rule.guard_gateway_mac {
        let actual = env.gateway_mac.as_deref().unwrap_or("");
        if !actual.eq_ignore_ascii_case(expected_mac) {
            return Err(format!(
                "当前网关 MAC ({}) 与绑定网关 MAC ({expected_mac}) 不一致",
                if actual.is_empty() { "未识别" } else { actual }
            ));
        }
    }
    if let Some(ref subnet) = rule.guard_subnet {
        if !env.local_ipv4s.iter().any(|ip| ipv4_in_cidr(*ip, subnet)) {
            return Err(format!("当前本机网卡不在绑定网段 {subnet} 内"));
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn is_macos_host_unreach_error(err: &io::Error) -> bool {
    err.raw_os_error() == Some(libc::EHOSTUNREACH) || err.kind() == io::ErrorKind::HostUnreachable
}

#[cfg(target_os = "macos")]
fn is_macos_host_unreach_text(text: &str) -> bool {
    text.contains("os error 65")
        || text.contains("No route to host")
        || text.contains("HostUnreachable")
}

#[cfg(target_os = "macos")]
fn annotate_macos_lnp_error(base: String) -> String {
    let installed = crate::platform::service_macos::installed();
    let needs_update = installed && crate::platform::service_macos::update_required();
    if needs_update {
        format!(
            "{base}（macOS 本地网络权限拦截了引擎子进程：请在「设置 → TUN 模式」点击修复/更新服务以启用系统守护进程免权限直通，或在 macOS「系统设置 → 隐私与安全性 → 本地网络」将 LemonVPN 关闭后重开）"
        )
    } else {
        format!(
            "{base}（macOS 本地网络权限拦截：请在 macOS「系统设置 → 隐私与安全性 → 本地网络」将 LemonVPN 关闭后重新开启，或在「设置 → TUN 模式」安装系统服务）"
        )
    }
}

fn probe_physical_tcp(
    ip: IpAddr,
    ports: &[u16],
    timeout: Duration,
    preferred_iface: Option<&str>,
) -> Result<u64, String> {
    let _ = preferred_iface;
    let started = Instant::now();
    if ports.is_empty() {
        return Ok(0);
    }
    if ports.len() == 1 {
        let addr = SocketAddr::new(ip, ports[0]);
        return match crate::platform::current().connect_tcp(addr, timeout) {
            Ok(sock) => {
                let _ = sock.shutdown(std::net::Shutdown::Both);
                Ok(started.elapsed().as_millis() as u64)
            }
            Err(e) => {
                #[cfg(target_os = "macos")]
                if is_macos_host_unreach_error(&e) {
                    let iface = crate::platform::lan::interface_for_ip(ip)
                        .map(|(n, _)| n)
                        .or_else(|| preferred_iface.map(str::to_owned));
                    if let Some(daemon_res) = crate::platform::service_macos::lan_probe_tcp(
                        ip,
                        ports,
                        timeout,
                        iface.as_deref(),
                    ) {
                        return daemon_res;
                    }
                    return Err(annotate_macos_lnp_error(format!(
                        "内网 TCP 探测 {addr} 不可达: {e}"
                    )));
                }
                Err(format!("内网 TCP 探测 {addr} 不可达: {e}"))
            }
        };
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let mut spawned = 0usize;
    for &port in ports {
        let addr = SocketAddr::new(ip, port);
        let sender = tx.clone();
        if std::thread::Builder::new()
            .name("lan-direct-probe".into())
            .spawn(move || {
                let res = crate::platform::current().connect_tcp(addr, timeout);
                if let Ok(sock) = &res {
                    let _ = sock.shutdown(std::net::Shutdown::Both);
                }
                let raw_code = res.as_ref().err().and_then(io::Error::raw_os_error);
                let _ = sender.send((
                    addr,
                    res.is_ok(),
                    raw_code,
                    res.err().map(|e| e.to_string()),
                ));
            })
            .is_ok()
        {
            spawned += 1;
        }
    }
    drop(tx);
    let mut last_err = "内网端口未响应".to_owned();
    #[cfg(target_os = "macos")]
    let mut saw_host_unreach = false;
    let deadline = Instant::now() + timeout + Duration::from_millis(30);
    for _ in 0..spawned {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok((_, true, _, _)) => return Ok(started.elapsed().as_millis() as u64),
            Ok((addr, false, raw_code, Some(e))) => {
                #[cfg(target_os = "macos")]
                if raw_code == Some(libc::EHOSTUNREACH) || is_macos_host_unreach_text(&e) {
                    saw_host_unreach = true;
                }
                #[cfg(not(target_os = "macos"))]
                let _ = raw_code;
                last_err = format!("内网探测 {addr} 失败: {e}");
            }
            Ok((_, false, _, None)) => {}
            Err(_) => break,
        }
    }
    #[cfg(target_os = "macos")]
    if saw_host_unreach {
        let iface = crate::platform::lan::interface_for_ip(ip)
            .map(|(n, _)| n)
            .or_else(|| preferred_iface.map(str::to_owned));
        if let Some(daemon_res) =
            crate::platform::service_macos::lan_probe_tcp(ip, ports, timeout, iface.as_deref())
        {
            return daemon_res;
        }
        return Err(annotate_macos_lnp_error(last_err));
    }
    Err(last_err)
}

fn query_lan_dns_private_ip(
    rule: &LanDirectRule,
    host: &str,
    env: &LocalEnv,
    timeout: Duration,
) -> Result<(IpAddr, u64), String> {
    let servers: Vec<SocketAddr> = if rule.dns_server.eq_ignore_ascii_case("auto") {
        env.local_dns_servers.clone()
    } else {
        parse_dns_server_addr(&rule.dns_server).into_iter().collect()
    };
    if servers.is_empty() {
        return Err("当前未发现可用的局域网 DNS 服务器".to_owned());
    }

    let tx_id = DNS_TX_ID.fetch_add(1, Ordering::Relaxed);
    let query = super::encode_query(tx_id, host, 1).map_err(|e| e.to_string())?;
    let started = Instant::now();
    let timeout_ms = timeout.as_millis().clamp(50, 3000) as u64;
    let mut last_err = "内网 DNS 未响应".to_owned();

    for (idx, server) in servers.into_iter().enumerate() {
        if crate::dns_server::owns_server(server) {
            continue;
        }
        let resolver = crate::rules_runtime::model::Resolver {
            id: format!("lan-direct-{idx}"),
            name: "内网直通 DNS".into(),
            url: format!("udp://{}", SocketAddr::new(server.ip(), server.port())),
            timeout_ms,
            ..Default::default()
        };
        let raw_reply = match crate::dns_transport::exchange_local(&resolver, &query, server) {
            Ok(reply) => Ok(reply),
            Err(e) => {
                #[cfg(target_os = "macos")]
                if is_macos_host_unreach_error(&e) || is_macos_host_unreach_text(&e.to_string()) {
                    let iface = crate::platform::lan::interface_for_ip(server.ip())
                        .map(|(n, _)| n)
                        .or_else(|| env.interface.clone());
                    match crate::platform::service_macos::lan_dns_query(
                        server,
                        &query,
                        timeout,
                        iface.as_deref(),
                    ) {
                        Some(Ok(reply)) => Ok(reply),
                        Some(Err(daemon_err)) => Err(daemon_err),
                        None => Err(annotate_macos_lnp_error(format!(
                            "查询内网 DNS ({server}) 失败: {e}"
                        ))),
                    }
                } else {
                    Err(format!("查询内网 DNS ({server}) 失败: {e}"))
                }
                #[cfg(not(target_os = "macos"))]
                {
                    Err(format!("查询内网 DNS ({server}) 失败: {e}"))
                }
            }
        };
        match raw_reply {
            Ok(reply) => match super::parse_response(&reply) {
                Ok((status, answers)) => {
                    let ips: Vec<IpAddr> = answers
                        .iter()
                        .filter(|a| a.kind == "A" || a.kind == "AAAA")
                        .filter_map(|a| a.data.parse::<IpAddr>().ok())
                        .collect();
                    if ips.is_empty() {
                        last_err = format!("内网 DNS ({server}) 返回 {status}（无记录）");
                        continue;
                    }
                    for ip in ips {
                        if ip.is_loopback() || ip.is_unspecified() {
                            continue;
                        }
                        if rule.require_private_ip && !config::is_non_public_ip(ip) {
                            last_err = format!(
                                "内网 DNS ({server}) 返回公网 IP ({ip})，已自动交还公网/CF 链路"
                            );
                            continue;
                        }
                        return Ok((ip, started.elapsed().as_millis() as u64));
                    }
                }
                Err(e) => last_err = format!("解析内网 DNS ({server}) 响应失败: {e}"),
            },
            Err(err_msg) => last_err = err_msg,
        }
    }
    Err(last_err)
}

fn evaluate_rule(
    rule: &LanDirectRule,
    host: &str,
    incoming_port: u16,
    force_refresh: bool,
) -> Result<LanHit, String> {
    let env = observe_local_env();
    if let Err(guard_reason) = check_network_guards(rule, &env) {
        record_rule_status(&rule.id, "fallback_public", None, None, Some(guard_reason.clone()));
        return Err(guard_reason);
    }

    let probe_port_key = rule
        .probe_port
        .or(rule.override_port)
        .or((incoming_port > 0).then_some(incoming_port))
        .unwrap_or(0);
    let domain_key = match rule.mode {
        LanMode::StaticIp => String::new(),
        LanMode::LanDns => host.trim_end_matches('.').to_ascii_lowercase(),
    };
    let cache_key = (rule.id.clone(), domain_key, probe_port_key);

    if !force_refresh {
        let cached = {
            let store = lock_store();
            store.cache.get(&cache_key).cloned()
        };
        if let Some(entry) = cached {
            if entry.route_revision == env.revision {
                match entry.outcome {
                    ProbeOutcome::Reachable { ip, latency_ms } if entry.at.elapsed() < HIT_TTL => {
                        let effective_port = if incoming_port > 0 {
                            rule.override_port.unwrap_or(incoming_port)
                        } else {
                            rule.override_port.or(rule.probe_port).unwrap_or(443)
                        };
                        return Ok(LanHit {
                            rule_id: rule.id.clone(),
                            pattern: rule.domain.clone(),
                            ip,
                            effective_port,
                            latency_ms,
                        });
                    }
                    ProbeOutcome::Fallback { reason } if entry.at.elapsed() < MISS_TTL => {
                        return Err(reason);
                    }
                    _ => {}
                }
            }
        }
    }

    let timeout = Duration::from_millis(rule.timeout_ms.clamp(50, 3000));
    let probe_ports: Vec<u16> = if probe_port_key > 0 {
        vec![probe_port_key]
    } else {
        vec![443, 80]
    };

    let outcome = match rule.mode {
        LanMode::StaticIp => match rule.lan_ip.parse::<IpAddr>() {
            Ok(ip) => match probe_physical_tcp(ip, &probe_ports, timeout, env.interface.as_deref()) {
                Ok(ms) => ProbeOutcome::Reachable { ip, latency_ms: ms },
                Err(reason) => ProbeOutcome::Fallback { reason },
            },
            Err(_) => ProbeOutcome::Fallback {
                reason: "配置的内网 IP 无效".to_owned(),
            },
        },
        LanMode::LanDns => match query_lan_dns_private_ip(rule, host, &env, timeout) {
            Ok((ip, dns_ms)) => {
                if rule.verify_tcp {
                    match probe_physical_tcp(ip, &probe_ports, timeout, env.interface.as_deref()) {
                        Ok(tcp_ms) => ProbeOutcome::Reachable {
                            ip,
                            latency_ms: dns_ms.saturating_add(tcp_ms),
                        },
                        Err(reason) => ProbeOutcome::Fallback { reason },
                    }
                } else {
                    ProbeOutcome::Reachable {
                        ip,
                        latency_ms: dns_ms,
                    }
                }
            }
            Err(reason) => ProbeOutcome::Fallback { reason },
        },
    };

    {
        let mut store = lock_store();
        if store.cache.len() >= 512 {
            store.cache.clear();
        }
        store.cache.insert(
            cache_key,
            CacheEntry {
                at: Instant::now(),
                route_revision: env.revision,
                outcome: outcome.clone(),
            },
        );
    }

    match outcome {
        ProbeOutcome::Reachable { ip, latency_ms } => {
            record_rule_status(
                &rule.id,
                "lan_active",
                Some(ip.to_string()),
                Some(latency_ms),
                None,
            );
            let effective_port = if incoming_port > 0 {
                rule.override_port.unwrap_or(incoming_port)
            } else {
                rule.override_port.or(rule.probe_port).unwrap_or(443)
            };
            Ok(LanHit {
                rule_id: rule.id.clone(),
                pattern: rule.domain.clone(),
                ip,
                effective_port,
                latency_ms,
            })
        }
        ProbeOutcome::Fallback { reason } => {
            record_rule_status(&rule.id, "fallback_public", None, None, Some(reason.clone()));
            Err(reason)
        }
    }
}

fn record_rule_status(
    rule_id: &str,
    state_label: &'static str,
    resolved_ip: Option<String>,
    latency_ms: Option<u64>,
    reason: Option<String>,
) {
    let mut store = lock_store();
    store.last_status.insert(
        rule_id.to_owned(),
        RuleLastStatus {
            state: state_label,
            resolved_ip,
            latency_ms,
            reason,
            checked_at: SystemTime::now(),
        },
    );
}

fn matching_rule(host: &str) -> Option<LanDirectRule> {
    let store = lock_store();
    if !store.config.enabled {
        return None;
    }
    store
        .config
        .rules
        .iter()
        .find(|r| r.enabled && domain_matches(&r.domain, r.include_subdomains, host))
        .cloned()
}

/// Called during `config::decide_connection_for` before regular routing rules.
/// Returns `Some(LanHit)` only when `host` matches an enabled LAN-direct rule AND
/// the LAN service is currently verified reachable on the user's LAN.
pub fn resolve_for_connection(host: &str, port: u16) -> Option<LanHit> {
    let rule = matching_rule(host)?;
    evaluate_rule(&rule, host, port, false).ok()
}

/// Called during `dns::forward_wire` / `dns::lookup` for `A` and `AAAA` queries.
/// - When LAN is reachable with an IPv4 target: `A` returns `Some(Some(ipv4))`, while `AAAA` returns
///   `Some(None)` (`NOERROR` empty `NODATA`) so browsers do not Happy-Eyeballs over IPv6 to Cloudflare!
/// - When LAN is NOT reachable (outside LAN / fallback): returns `None` so normal public DNS handles both `A` and `AAAA`.
pub fn resolve_for_dns(host: &str, kind: &str) -> Option<Option<IpAddr>> {
    if !matches!(kind, "A" | "AAAA") {
        return None;
    }
    let rule = matching_rule(host)?;
    let hit = evaluate_rule(&rule, host, 0, false).ok()?;
    match (kind, hit.ip) {
        ("A", IpAddr::V4(_)) | ("AAAA", IpAddr::V6(_)) => Some(Some(hit.ip)),
        ("AAAA", IpAddr::V4(_)) | ("A", IpAddr::V6(_)) => Some(None),
        _ => None,
    }
}

pub fn synthesize_dns_wire_reply(query: &[u8], ip: Option<IpAddr>, ttl_secs: u32) -> io::Result<Vec<u8>> {
    let mut reply = super::empty_reply(query, 0)?;
    if let Some(ip) = ip {
        let (rtype, octets): (u16, Vec<u8>) = match ip {
            IpAddr::V4(v4) => (1, v4.octets().to_vec()),
            IpAddr::V6(v6) => (28, v6.octets().to_vec()),
        };
        reply[7] = 1; // ANCOUNT = 1
        reply.extend_from_slice(&[0xc0, 0x0c]); // Name pointer to QNAME at offset 12
        reply.extend_from_slice(&rtype.to_be_bytes());
        reply.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        reply.extend_from_slice(&ttl_secs.to_be_bytes());
        reply.extend_from_slice(&(octets.len() as u16).to_be_bytes());
        reply.extend_from_slice(&octets);
    }
    Ok(reply)
}

pub fn status_json() -> Value {
    let (rev, cfg, statuses) = {
        let store = lock_store();
        (
            store.revision,
            store.config.clone(),
            store.last_status.clone(),
        )
    };
    let rules_json: Vec<Value> = cfg
        .rules
        .iter()
        .map(|r| {
            let st = statuses.get(&r.id);
            json!({
                "id": r.id,
                "name": r.name,
                "enabled": r.enabled,
                "domain": r.domain,
                "include_subdomains": r.include_subdomains,
                "mode": r.mode,
                "lan_ip": r.lan_ip,
                "probe_port": r.probe_port,
                "override_port": r.override_port,
                "dns_server": r.dns_server,
                "require_private_ip": r.require_private_ip,
                "verify_tcp": r.verify_tcp,
                "timeout_ms": r.timeout_ms,
                "guard_gateway_ip": r.guard_gateway_ip,
                "guard_gateway_mac": r.guard_gateway_mac,
                "guard_subnet": r.guard_subnet,
                "runtime": match st {
                    Some(s) => json!({
                        "state": s.state,
                        "resolved_ip": s.resolved_ip,
                        "latency_ms": s.latency_ms,
                        "reason": s.reason,
                        "checked_at": state::iso8601(s.checked_at),
                    }),
                    None => json!({
                        "state": "idle",
                        "resolved_ip": null,
                        "latency_ms": null,
                        "reason": null,
                        "checked_at": null,
                    }),
                }
            })
        })
        .collect();

    json!({
        "observed_at": state::iso8601(SystemTime::now()),
        "revision": format!("lan-direct-{rev}"),
        "enabled": cfg.enabled,
        "rules": rules_json,
        "network": current_network_json(),
    })
}

/// Projects enabled LAN-Direct rules (without `override_port`) into Mihomo classical
/// domain entries (`DOMAIN,...` / `DOMAIN-SUFFIX,...`) so TUN Fake-IP resolves them
/// in `real-ip` mode via `dns::forward_wire`, returning the real LAN IP directly to
/// local browsers and CLI tools instead of allocating a Fake-IP `198.18.x.x`.
pub fn real_ip_domain_entries() -> Vec<String> {
    let rules = {
        let store = lock_store();
        if !store.config.enabled {
            return Vec::new();
        }
        store
            .config
            .rules
            .iter()
            .filter(|r| r.enabled && r.override_port.is_none())
            .map(|r| (r.domain.clone(), r.include_subdomains))
            .collect::<Vec<_>>()
    };
    project_real_ip_entries(&rules)
}

fn project_real_ip_entries(rules: &[(String, bool)]) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_unique = |entry: String| {
        if !out.contains(&entry) {
            out.push(entry);
        }
    };
    for (domain, include_subdomains) in rules {
        let pat = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if pat.is_empty() || pat.contains([',', '\r', '\n', '\0']) {
            continue;
        }
        if let Some(base) = pat.strip_prefix("*.") {
            if base.is_empty() {
                continue;
            }
            if *include_subdomains {
                push_unique(format!("DOMAIN-SUFFIX,{base}"));
            } else {
                let mut escaped = String::with_capacity(base.len() + 8);
                for ch in base.chars() {
                    if matches!(ch, '.' | '-' | '+' | '*' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '^' | '$' | '|' | '\\') {
                        escaped.push('\\');
                    }
                    escaped.push(ch);
                }
                push_unique(format!("DOMAIN-REGEX,^[^.]+\\.{escaped}$"));
            }
        } else if let Some(base) = pat.strip_prefix('.') {
            if !base.is_empty() {
                push_unique(format!("DOMAIN-SUFFIX,{base}"));
            }
        } else if *include_subdomains {
            push_unique(format!("DOMAIN-SUFFIX,{pat}"));
        } else {
            push_unique(format!("DOMAIN,{pat}"));
        }
    }
    out
}

fn sync_tun_dns_and_fakeip() {
    if let Ok(effective) = crate::dns_settings::effective() {
        let _ = crate::compat::apply_dns_settings(&effective);
    }
    let _ = crate::compat::flush_tun_fake_ip();
    let _ = super::flush_all();
}

pub fn replace_config(mut next: LanDirectConfig) -> Result<Value, String> {
    if next.rules.len() > 256 {
        return Err("内网直通规则数量最多支持 256 条".to_owned());
    }
    let mut seen_ids = std::collections::HashSet::new();
    for rule in &mut next.rules {
        validate_rule(rule)?;
        if !seen_ids.insert(rule.id.clone()) {
            rule.id = format!(
                "lan_{}_{}",
                std::process::id(),
                NEXT_ID.fetch_add(1, Ordering::Relaxed)
            );
            seen_ids.insert(rule.id.clone());
        }
    }
    let serialized = serde_json::to_vec_pretty(&next)
        .map_err(|e| format!("序列化内网直通配置失败: {e}"))?;
    let path = config::data_dir().join(STORE_FILE);
    storage::write_atomic(&path, &serialized)
        .map_err(|e| format!("保存内网直通配置失败: {e}"))?;

    {
        let mut store = lock_store();
        store.config = next;
        store.revision = store.revision.wrapping_add(1).max(1);
        store.cache.clear();
        store.last_status.clear();
    }
    sync_tun_dns_and_fakeip();
    Ok(status_json())
}

/// Immediately probes one rule (by `rule_id`) or all enabled rules, bypassing the probe cache.
pub fn probe_rules(rule_id: Option<&str>) -> Value {
    let rules: Vec<LanDirectRule> = {
        let store = lock_store();
        store
            .config
            .rules
            .iter()
            .filter(|r| match rule_id {
                Some(id) => r.id == id,
                None => r.enabled,
            })
            .cloned()
            .collect()
    };
    for rule in rules {
        let sample_host = rule
            .domain
            .strip_prefix("*.")
            .map(|base| format!("probe.{base}"))
            .or_else(|| rule.domain.strip_prefix('.').map(str::to_owned))
            .unwrap_or_else(|| rule.domain.clone());
        let port = rule.probe_port.or(rule.override_port).unwrap_or(0);
        let _ = evaluate_rule(&rule, &sample_host, port, true);
    }
    let _ = crate::compat::flush_tun_fake_ip();
    let _ = super::flush_all();
    status_json()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_exact_wildcard_and_subdomain_patterns() {
        assert!(domain_matches("nas.example.com", false, "nas.example.com"));
        assert!(!domain_matches("nas.example.com", false, "sub.nas.example.com"));
        assert!(domain_matches("example.com", true, "example.com"));
        assert!(domain_matches("example.com", true, "nas.example.com"));
        assert!(!domain_matches("example.com", true, "badexample.com"));
        assert!(domain_matches("*.example.com", false, "nas.example.com"));
        assert!(!domain_matches("*.example.com", false, "example.com"));
        assert!(domain_matches("*.example.com", true, "example.com"));
        assert!(!domain_matches("*.example.com", true, "192.168.0.6"));
    }

    #[test]
    fn normalizes_mac_addresses_and_validates_cidr() {
        assert_eq!(
            normalize_mac("AA-BB-CC-11-22-33").as_deref(),
            Some("aa:bb:cc:11:22:33")
        );
        assert_eq!(
            normalize_mac("a:b:c:1:2:3").as_deref(),
            Some("0a:0b:0c:01:02:03")
        );
        assert!(normalize_mac("ff:ff:ff:ff:ff:ff").is_none());
        assert!(normalize_mac("invalid").is_none());

        assert!(ipv4_in_cidr(Ipv4Addr::new(192, 168, 0, 108), "192.168.0.0/24"));
        assert!(!ipv4_in_cidr(Ipv4Addr::new(192, 168, 1, 108), "192.168.0.0/24"));
    }

    #[test]
    fn synthesizes_valid_dns_wire_a_and_nodata_replies() {
        let query = super::super::encode_query(42, "nas.example.com", 1).unwrap();
        let reply = synthesize_dns_wire_reply(&query, Some(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 6))), 15).unwrap();
        let (status, answers) = super::super::parse_response(&reply).unwrap();
        assert_eq!(status, "NOERROR");
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0].data, "192.168.0.6");

        let aaaa_query = super::super::encode_query(43, "nas.example.com", 28).unwrap();
        let nodata = synthesize_dns_wire_reply(&aaaa_query, None, 15).unwrap();
        let (status2, answers2) = super::super::parse_response(&nodata).unwrap();
        assert_eq!(status2, "NOERROR");
        assert!(answers2.is_empty());
    }

    #[test]
    fn validates_rules_and_enforces_gateway_mac_and_subnet_guards() {
        let mut bad_loopback = LanDirectRule {
            id: String::new(),
            name: String::new(),
            enabled: true,
            domain: "nas.example.com".into(),
            include_subdomains: false,
            mode: LanMode::StaticIp,
            lan_ip: "127.0.0.1".into(),
            probe_port: None,
            override_port: None,
            dns_server: "auto".into(),
            require_private_ip: true,
            verify_tcp: true,
            timeout_ms: 200,
            guard_gateway_ip: None,
            guard_gateway_mac: None,
            guard_subnet: None,
        };
        assert!(validate_rule(&mut bad_loopback).is_err());

        let mut good_rule = LanDirectRule {
            lan_ip: "192.168.0.6".into(),
            guard_gateway_mac: Some("AA-BB-CC-11-22-33".into()),
            guard_subnet: Some("192.168.0.0/24".into()),
            ..bad_loopback
        };
        assert!(validate_rule(&mut good_rule).is_ok());
        assert_eq!(
            good_rule.guard_gateway_mac.as_deref(),
            Some("aa:bb:cc:11:22:33")
        );

        let home_env = LocalEnv {
            revision: 1,
            interface: Some("eth0".into()),
            gateway_ip: Some("192.168.0.1".into()),
            gateway_mac: Some("aa:bb:cc:11:22:33".into()),
            local_ipv4s: vec![Ipv4Addr::new(192, 168, 0, 105)],
            local_dns_servers: vec![],
        };
        assert!(check_network_guards(&good_rule, &home_env).is_ok());

        // Same 192.168.0.0/24 subnet at a coffee shop, but different router MAC -> 0ms guard rejection!
        let cafe_env = LocalEnv {
            gateway_mac: Some("de:ad:be:ef:00:01".into()),
            ..home_env
        };
        assert!(check_network_guards(&good_rule, &cafe_env).is_err());
    }

    #[test]
    fn projects_lan_direct_rules_into_valid_fakeip_realip_entries() {
        let entries = project_real_ip_entries(&[
            ("gitlab.verydao.com".into(), false),
            ("verydao.com".into(), true),
            ("*.nas.local".into(), false),
            ("*.home.example.com".into(), true),
        ]);
        assert_eq!(
            entries,
            vec![
                "DOMAIN,gitlab.verydao.com",
                "DOMAIN-SUFFIX,verydao.com",
                "DOMAIN-REGEX,^[^.]+\\.nas\\.local$",
                "DOMAIN-SUFFIX,home.example.com",
            ]
        );
        // Verify DnsSettings validation accepts the generated DomainSet without error!
        let mut ds = crate::platform::dns_settings::DnsSettings::default();
        ds.domain_sets.push(crate::platform::dns_settings::DomainSet {
            id: "lan-direct-realip".into(),
            entries,
        });
        ds.address_rules.push(crate::platform::dns_settings::AddressRule {
            set_id: "lan-direct-realip".into(),
            mode: "real-ip".into(),
        });
        assert!(ds.validated().is_ok());
    }
}
