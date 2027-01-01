//! Pinned mihomo protocol backend. Routing and observation remain in this engine.
//! Fixed per-outbound SOCKS listeners keep a decision immutable across selection changes.
use crate::{
    config,
    platform::{
        managed::{self, CoreProcess},
        tun_bridge::TunBridge,
    },
};
#[path = "compat_endpoint_dns.rs"]
mod endpoint_dns;
use endpoint_dns::{tls_endpoint, EndpointDns, Endpoints};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream, UdpSocket},
    sync::{
        atomic::{AtomicBool, AtomicU16, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

static ROUTER: AtomicU16 = AtomicU16::new(0);
static DNS_PORT: AtomicU16 = AtomicU16::new(0);
static PROTOCOL_HEALTH_REQUESTED: AtomicBool = AtomicBool::new(false);
static BACKEND: Mutex<Option<Backend>> = Mutex::new(None);
static BACKEND_V6: Mutex<Option<Backend>> = Mutex::new(None);
static UDP_LEASES:Mutex<BTreeMap<u16,usize>>=Mutex::new(BTreeMap::new());
struct UdpLease(u16);
impl UdpLease{fn new(port:u16)->Self{*UDP_LEASES.lock().unwrap_or_else(|p|p.into_inner()).entry(port).or_default()+=1;Self(port)}}
impl Drop for UdpLease{fn drop(&mut self){let mut leases=UDP_LEASES.lock().unwrap_or_else(|p|p.into_inner());if let Some(count)=leases.get_mut(&self.0){*count-=1;if *count==0{leases.remove(&self.0);}}}}
fn backend_slot(ipv6: bool) -> &'static Mutex<Option<Backend>> {
    if ipv6 && managed::egress_families().is_some() { &BACKEND_V6 } else { &BACKEND }
}

static TUN: Mutex<Option<TunBridge>> = Mutex::new(None);
static ROUTER_PASSWORD: std::sync::OnceLock<String> = std::sync::OnceLock::new();
static HOT_PENDING: AtomicBool = AtomicBool::new(false);
static HOT_ERROR: Mutex<Option<String>> = Mutex::new(None);

pub(crate) fn queue_hot_apply() {
    HOT_PENDING.store(true, Ordering::Release);
}
pub(crate) fn hot_apply_json() -> String {
    json!({"available":true,"configuration":true,"group_selection":true,
        "existing_connections":"reconnect","dns_cache":"invalidate",
        "kernel_sync_pending":HOT_PENDING.load(Ordering::Acquire),
        "kernel_sync_error":*HOT_ERROR.lock().unwrap(),"chain_health":crate::group_policy::chain_statistics()})
    .to_string()
}

struct Backend {
    process: Option<CoreProcess>,
    endpoint_dns: EndpointDns,
    password: Arc<str>,
    health_check: Instant,
    failures: u8,
    verified: BTreeMap<String, Instant>,
    entries: BTreeMap<String, (Value, u16)>,
    used: BTreeMap<String, Instant>,
    collected: Instant,
    direct_port: u16,
    uplink: Option<String>,
    ipv6: bool,
}

pub(crate) fn random_secret() -> io::Result<String> {
    use ring::rand::SecureRandom;
    let mut bytes = [0u8; 32];
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| io::Error::other("无法生成内核凭证"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}
pub(crate) fn set_router_port(port: u16) {
    ROUTER.store(port, Ordering::Relaxed);
}
pub(crate) fn set_dns_port(port: u16) {
    DNS_PORT.store(port, Ordering::Relaxed);
}
pub(crate) fn router_password() -> &'static str {
    ROUTER_PASSWORD.get().map(String::as_str).unwrap_or("")
}
pub(crate) fn available() -> bool {
    managed::core_path().is_some()
}
pub(crate) fn tun_active() -> bool {
    TUN.lock().unwrap().as_mut().is_some_and(TunBridge::alive)
}
pub(crate) fn tun_status() -> (bool, bool, Option<String>) {
    let mut guard = TUN.lock().unwrap();
    let Some(bridge) = guard.as_mut() else {
        return (false, false, None);
    };
    let enabled = bridge.alive();
    if bridge.stop_requested() {
        return (enabled, false, Some("正在等待 TUN 服务确认关闭".to_owned()));
    }
    (enabled, true, bridge.recovery().map(str::to_owned))
}

pub(crate) fn apply_dns_settings(settings: &crate::platform::dns_settings::DnsSettings) -> io::Result<()> {
    if let Some(bridge) = TUN.lock().unwrap().as_mut() {
        bridge.update_dns(settings.clone())?;
    }
    Ok(())
}
pub(crate) fn dns_endpoint() -> io::Result<SocketAddr> {
    TUN.lock().unwrap().as_ref().ok_or_else(||io::Error::other("Fake-IP DNS 需要开启 TUN"))?.dns_endpoint()
}
pub(crate) fn flush_tun_dns()->io::Result<()> {
    let mut errors=Vec::new();
    for slot in [&BACKEND,&BACKEND_V6] {if let Some(backend)=slot.lock().unwrap().as_ref(){if let Err(e)=backend.process().and_then(|process| process.request("POST","/cache/dns/flush",None)){errors.push(e.to_string());}}}
    if let Some(bridge)=TUN.lock().unwrap().as_ref(){if let Err(e)=bridge.flush_dns(){errors.push(e.to_string());}}
    if errors.is_empty(){Ok(())}else{Err(io::Error::other(errors.join("；")))}
}
pub(crate) fn flush_tun_fake_ip() -> io::Result<()> {
    if let Some(bridge) = TUN.lock().unwrap().as_ref() {
        bridge.flush_fake_ip()?;
    }
    Ok(())
}

fn base_config(
    entries: &BTreeMap<String, (Value, u16)>,
    direct_port: u16,
    uplink: &Option<String>,
    ipv6: bool,
    endpoint_dns_port: u16,
    password: &str,
) -> Value {
    let mut listeners = vec![
        json!({"name":"lemonvpn-direct","type":"socks","listen":"127.0.0.1","port":direct_port,"udp":true,"proxy":"DIRECT"}),
    ];
    let mut proxies = Vec::new();
    let mut hosts=serde_json::Map::new();
    if managed::egress_families().is_some() {
        proxies.push(json!({"name":"LemonVPN-Direct","type":"direct","ip-version":if ipv6 {"ipv6"}else{"ipv4"}}));
        listeners[0]["proxy"] = "LemonVPN-Direct".into();
    }
    for (key, (node, port)) in entries {
        let name = format!("node-{key}");
        if let Some(hops) = node.as_array() {
            for (index, hop) in hops.iter().enumerate() {
                let mut hop = hop.clone();
                register_endpoint(&mut hop,&mut hosts);
                hop["name"] = if index + 1 == hops.len() {
                    name.clone()
                } else {
                    format!("hop-{key}-{index}")
                }
                .into();
                if index > 0 {
                    hop["dialer-proxy"] = format!("hop-{key}-{}", index - 1).into();
                }
                proxies.push(hop);
            }
        } else {
            let mut node = node.clone();
            register_endpoint(&mut node,&mut hosts);
            node["name"] = name.clone().into();
            proxies.push(node);
        }
        listeners.push(json!({"name":name,"type":"socks","listen":"127.0.0.1","port":port,"udp":true,"proxy":format!("node-{key}")}));
    }
    for listener in &mut listeners {
        listener["users"] = json!([{"username":managed::SOCKS_USER,"password":password}]);
    }
    let mut config = json!({"ipv6":true,"allow-lan":false,"mode":"rule","log-level":"warning","find-process-mode":"off","listeners":listeners,"proxies":proxies,"rules":["MATCH,REJECT"],"tun":{"enable":false},"profile":{"store-selected":false,"store-fake-ip":false},"dns":{"enable":true,"ipv6":true,"enhanced-mode":"redir-host","default-nameserver":["223.5.5.5","1.1.1.1"],"nameserver":["223.5.5.5","1.1.1.1"]}});
    config["tcp-concurrent"]=true.into();
    config["hosts"]=Value::Object(hosts);
    config["dns"]["use-hosts"]=true.into();
    if let Some(name) = uplink {
        config["interface-name"] = name.clone().into();
    }
    if DNS_PORT.load(Ordering::Relaxed) != 0 {
        config["dns"]["nameserver"] = json!([format!(
            "udp://127.0.0.1:{}",
            DNS_PORT.load(Ordering::Relaxed)
        )]);
    }
    let server = format!("udp://127.0.0.1:{endpoint_dns_port}");
    let policies: serde_json::Map<String, Value> = entries.values()
        .filter_map(|(node, _)| tls_endpoint(node))
        .map(|(name, _)| (name, Value::String(server.clone())))
        .collect();
    if !policies.is_empty() {
        config["dns"]["proxy-server-nameserver"] = config["dns"]["nameserver"].clone();
        config["dns"]["proxy-server-nameserver-policy"] = Value::Object(policies);
    }
    config
}

struct LocalListener {
    port: u16,
    password: Arc<str>,
}

fn listener(node: Option<&config::Node>, address: Option<&str>) -> io::Result<LocalListener> {
    if crate::runtime::stopping() {
        return Err(io::Error::new(io::ErrorKind::Interrupted, "引擎正在停止"));
    }
    // Render outside the backend lock; parsing config/providers must never invert locks.
    let rendered = node.map(|node| {
        let addresses = node_endpoint_addresses(node, address)?;
        render_endpoints(node, addresses)
    }).transpose()?;
    listener_rendered(rendered)
}

/// Keep bootstrap answers explicit; the protocol core races those addresses
/// without recursively consulting the DNS policy that needs this very node.
fn render_endpoints(node:&config::Node,mut addresses:Vec<String>)->io::Result<Value>{
    let first=addresses.first().ok_or_else(||io::Error::other("节点没有可用地址"))?.clone();
    if managed::egress_families().is_some(){let ipv6=first.parse::<std::net::IpAddr>().unwrap().is_ipv6();addresses.retain(|a|a.parse::<std::net::IpAddr>().is_ok_and(|ip|ip.is_ipv6()==ipv6));}
    let mut value=render_node(node,Some(&first))?;
    if tls_socks(&value) && value["server"].as_str().is_some_and(|name| name.parse::<std::net::IpAddr>().is_err()) {
        value["_lemonvpn_tls_addresses"] = json!(addresses);
    } else if addresses.len() > 1 {
        value["_lemonvpn_addresses"] = json!(addresses);
    }
    Ok(value)
}
fn tls_socks(value: &Value) -> bool {
    value["type"].as_str() == Some("socks5") && value["tls"].as_bool() == Some(true)
}

fn register_endpoint(value:&mut Value,hosts:&mut serde_json::Map<String,Value>){
    if let Some(object) = value.as_object_mut() {
        object.remove("_lemonvpn_tls_addresses");
    }
    if let Some(addresses)=value.as_object_mut().and_then(|v|v.remove("_lemonvpn_addresses")){
        let alias=format!("endpoint-{}.invalid",crate::sha256::hex(addresses.to_string().as_bytes()));
        hosts.insert(alias.clone(),addresses);value["server"]=alias.into();
    }
}

fn listener_rendered(rendered: Option<Value>) -> io::Result<LocalListener> {
    if crate::runtime::stopping() {
        return Err(io::Error::new(io::ErrorKind::Interrupted, "引擎正在停止"));
    }
    let key = rendered
        .as_ref()
        .map(|n| crate::sha256::hex(n.to_string().as_bytes()));
    let ipv6 = if managed::egress_families().is_some() {
        let first = rendered.as_ref().and_then(|v|v.as_array().and_then(|a|a.first()).or(Some(v)));
        first.and_then(|value| value["_lemonvpn_tls_addresses"].get(0).or_else(|| value.get("server"))).and_then(Value::as_str)
            .and_then(|v|v.parse::<std::net::IpAddr>().ok()).map(|ip|ip.is_ipv6())
            .unwrap_or_else(||managed::egress_families()==Some([false,true]))
    } else { false };
    let uplink = if managed::egress_families().is_some() { managed::uplink_for(ipv6)? } else { managed::uplink_name() };
    let mut guard = backend_slot(ipv6).lock().unwrap();
    if guard.as_ref().is_some_and(|backend| backend.uplink != uplink) {
        guard.take();
    }
    if guard.is_none() {
        let removed = crate::platform::protocol_cleanup::collect(&config::data_dir().join("compat"));
        if removed > 0 {
            crate::logs::info("engine::protocols", "已清理旧进程的临时配置。", Some(crate::logs::fields(&[("released", &removed.to_string())])));
        }
        let mut backend = Backend {
            process: None,
            endpoint_dns: EndpointDns::bind()?,
            password: random_secret()?.into(),
            health_check: Instant::now(),
            failures: 0,
            verified: BTreeMap::new(),
            entries: BTreeMap::new(),
            used: BTreeMap::new(),
            collected: Instant::now(),
            direct_port: managed::free_datagram_port()?,
            uplink,
            ipv6,
        };
        let mut last = None;
        for _ in 0..3 {
            match backend.restart() {
                Ok(()) => {
                    last = None;
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
                    last = Some(error);
                    backend.direct_port = managed::free_datagram_port()?;
                }
                Err(error) => return Err(error),
            }
        }
        if let Some(error) = last {
            return Err(error);
        }
        *guard = Some(backend);
    }
    let backend = guard.as_mut().unwrap();
    if backend.process.as_mut().is_some_and(|process| !process.alive()) {
        backend.process.take();
        backend.health_check = Instant::now() - Duration::from_secs(2);
    }
    backend.process()?;
    let Some(key) = key else {
        return Ok(backend.listener(backend.direct_port));
    };
    if let Some((_, port)) = backend.entries.get(&key) {
        let port = *port;
        if backend.verified.get(&key).is_some_and(|at| at.elapsed() < Duration::from_secs(2)) {
            backend.used.insert(key, Instant::now());
            return Ok(backend.listener(port));
        }
        if backend.process()?.probe_socks_listener(port, &backend.password).is_ok() {
            backend.verified.insert(key.clone(), Instant::now());
            backend.used.insert(key, Instant::now());
            return Ok(backend.listener(port));
        }
    }
    let at_capacity = backend.entries.len() >= 1024 && !backend.entries.contains_key(&key);
    if let Err(error) = collect_entries(backend, at_capacity) {
        if at_capacity { return Err(error); }
        crate::logs::warn("engine::protocols","空闲配置回收暂未完成，保留原配置。",None);
    }
    if backend.entries.len() >= 1024 && !backend.entries.contains_key(&key) {
        return Err(io::Error::other(
            "同时使用的协议配置已达 1024 项，请稍后重试",
        ));
    }
    let rendered = rendered.unwrap();
    let mut last = None;
    for _ in 0..3 {
        let port = managed::free_datagram_port()?;
        let mut pending = backend.entries.clone();
        pending.insert(key.clone(), (rendered.clone(), port));
        let payload = backend.configuration(&pending);
        let requested = backend.process()?.configure_incremental(payload);
        let applied = requested.is_ok();
        match requested.and_then(|()| backend.process()?.probe_socks_listener(port, &backend.password)) {
            Ok(()) => {
                backend.endpoint_dns.publish(roster_endpoints(&pending), Some(&rendered));
                backend.entries = pending;
                backend.verified.insert(key.clone(), Instant::now());
                backend.used.insert(key, Instant::now());
                return Ok(backend.listener(port));
            }
            Err(error) => {
                if let Err(rollback) = backend.restore_roster() {
                    return Err(io::Error::other(format!("内核监听配置失败：{error}，恢复失败：{rollback}")));
                }
                if !applied {
                    return Err(error);
                }
                last = Some(error);
            }
        }
    }
    Err(last.unwrap_or_else(|| io::Error::other("内核监听器未就绪")))
}

fn roster_endpoints(entries: &BTreeMap<String, (Value, u16)>) -> Endpoints {
    entries.values().filter_map(|(node, _)| tls_endpoint(node)).collect()
}

impl Backend {
    fn configuration(&self, entries: &BTreeMap<String, (Value, u16)>) -> Value {
        base_config(entries, self.direct_port, &self.uplink, self.ipv6, self.endpoint_dns.port(), &self.password)
    }

    fn listener(&self, port: u16) -> LocalListener {
        LocalListener { port, password: Arc::clone(&self.password) }
    }

    fn process(&self) -> io::Result<&CoreProcess> {
        self.process.as_ref().ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "协议内核恢复中"))
    }

    fn restore_roster(&mut self) -> io::Result<()> {
        let payload = self.configuration(&self.entries);
        if let Err(error) = self.process()?.configure_incremental(payload) {
            self.process.take();
            return Err(error);
        }
        Ok(())
    }

    fn restart(&mut self) -> io::Result<()> {
        self.process.take();
        let directory = config::data_dir().join("compat")
            .join(format!("protocols-{}-{}", std::process::id(), if self.ipv6 { 6 } else { 4 }));
        let process = CoreProcess::start(
            &managed::core_path()
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "缺少协议兼容内核"))?,
            directory,
            self.configuration(&self.entries),
            random_secret()?,
        )?;
        process.probe_socks_listener(self.direct_port, &self.password)
            .map_err(|error| io::Error::new(io::ErrorKind::AddrInUse, format!("内核直连监听未就绪：{error}")))?;
        // Reopening cached ports is best-effort. A later use revalidates them
        // and assigns a new port if a different process obtained one.
        self.verified.clear();
        self.process = Some(process);
        self.failures = 0;
        Ok(())
    }

    fn maintain(&mut self) {
        if self.health_check.elapsed() < Duration::from_secs(2) {
            return;
        }
        self.health_check = Instant::now();
        let alive = self.process.as_mut().is_some_and(CoreProcess::alive);
        let responsive = alive
            && self.process.as_ref().is_some_and(|process| {
                process.probe_controller(Duration::from_millis(500)).is_ok()
                    && process.probe_socks_listener(self.direct_port, &self.password).is_ok()
            });
        if responsive {
            self.failures = 0;
            let _ = collect_entries(self, false);
            return;
        }
        if !alive {
            self.process.take();
        }
        self.failures = self.failures.saturating_add(1);
        if self.process.is_some() && self.failures < 3 {
            return;
        }
        let mut result = self.restart();
        if result.as_ref().is_err_and(|error| error.kind() == io::ErrorKind::AddrInUse) {
            result = managed::free_datagram_port().and_then(|port| {
                self.direct_port = port;
                self.restart()
            });
        }
        match result {
            Ok(()) => crate::logs::info("engine::protocols", "协议内核已恢复。", None),
            Err(error) => {
                crate::logs::warn("engine::protocols", "协议内核恢复失败，将重试。", Some(crate::logs::fields(&[("error", &error.to_string())])));
                self.health_check = Instant::now() + Duration::from_secs(3);
            }
        }
    }
}

/// Only retire idle listeners absent from the core's TCP/UDP tracker snapshot.
/// A grace period also covers handshakes not yet visible to that tracker.
fn collect_entries(backend:&mut Backend,force:bool)->io::Result<()> {
    if backend.entries.is_empty() || (!force && backend.collected.elapsed()<Duration::from_secs(60)){return Ok(())}
    backend.collected=Instant::now();
    let text=backend.process()?.request("GET","/connections",None)?;
    let snapshot:Value=serde_json::from_str(&text).map_err(io::Error::other)?;
    let rows=snapshot["connections"].as_array().ok_or_else(||io::Error::other("内核连接快照无效，保留协议配置"))?;
    let active=rows.iter().filter_map(|v|v["chains"].as_array()).flatten().filter_map(Value::as_str).collect::<std::collections::HashSet<_>>();
    let leases=UDP_LEASES.lock().unwrap_or_else(|p|p.into_inner());
    let remove=backend.entries.keys().filter(|key|!leases.contains_key(&backend.entries[*key].1) && backend.used.get(*key).is_some_and(|at|at.elapsed()>Duration::from_secs(120)) && !active.contains(format!("node-{key}").as_str()) && !active.iter().any(|name|name.starts_with(&format!("hop-{key}-")))).cloned().collect::<Vec<_>>();
    drop(leases);
    if remove.is_empty(){return Ok(())}
    let mut pending = backend.entries.clone();
    for key in &remove { pending.remove(key); }
    if let Err(error) = backend.process()?.configure_incremental(backend.configuration(&pending)) {
        backend.restore_roster()?;
        return Err(error);
    }
    backend.endpoint_dns.publish(roster_endpoints(&pending), None);
    backend.entries = pending;
    for key in &remove {
        backend.used.remove(key);
        backend.verified.remove(key);
    }
    crate::logs::info("engine::protocols","已回收空闲协议配置。",Some(crate::logs::fields(&[("released",&remove.len().to_string())])));
    Ok(())
}

fn control(
    listener: LocalListener,
    command: u8,
    host: &str,
    target_port: u16,
) -> io::Result<(TcpStream, SocketAddr)> {
    let budget=crate::io_budget::Budget::new(Duration::from_secs(12));
    let _scope=budget.enter();
    let stream = managed::connect_loopback(
        listener.port,
        crate::io_budget::remaining(Duration::from_secs(3))?,
    )?;
    let mut stream=crate::io_budget::Stream(stream);
    managed::socks_handshake(&mut stream, &listener.password)?;
    let mut request = vec![5, command, 0];
    write_address(&mut request, host, target_port)?;
    stream.write_all(&request)?;
    let mut head = [0; 4];
    stream.read_exact(&mut head)?;
    if head[0] != 5 || head[1] != 0 {
        return Err(io::Error::other(format!(
            "协议内核连接失败（SOCKS {}）",
            head[1]
        )));
    }
    let address = read_address(&mut stream, head[3])?;
    stream.0.set_read_timeout(None)?;
    stream.0.set_write_timeout(None)?;
    Ok((stream.0, address))
}

fn endpoint_addresses(host: &str) -> io::Result<Vec<String>> {
    let addresses = if let Ok(ip)=host.parse(){vec![ip]}else{crate::dns::bootstrap_resolve(host)?};
    let families = managed::egress_families();
    let ipv6=crate::dns_settings::current()?.ipv6_enabled;
    let result: Vec<_> = addresses.into_iter().filter(|ip|ip.is_loopback() || (ip.is_ipv4() || ipv6) && families.map_or(true,|f|f[usize::from(ip.is_ipv6())]))
        .map(|ip|ip.to_string()).collect();
    if result.is_empty() { return Err(io::Error::new(io::ErrorKind::NotConnected,"没有对应地址族的可用出口")); }
    Ok(result)
}

#[derive(Clone)]
struct RankedEndpointCache {
    epoch: u64,
    ranked: Vec<std::net::IpAddr>,
    at: Instant,
}

static ENDPOINT_RTT_CACHE: std::sync::OnceLock<Mutex<BTreeMap<(String, u16), RankedEndpointCache>>> =
    std::sync::OnceLock::new();

fn endpoint_rtt_cache() -> &'static Mutex<BTreeMap<(String, u16), RankedEndpointCache>> {
    ENDPOINT_RTT_CACHE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

pub(crate) fn invalidate_endpoint_ips(host: &str, port: u16) {
    let key = (host.trim().to_ascii_lowercase(), port);
    if let Ok(mut guard) = endpoint_rtt_cache().lock() {
        guard.remove(&key);
    }
}

/// Races a quick TCP handshake across multi-IP hostname answers (e.g. a shared
/// CFIP domain with 5 `A` records), sorting responsive IPs fastest-first and
/// pruning dead/timed-out IPs. Falls back to the original list if 0 TCP probes
/// succeed (preserving UDP-only or congested endpoints).
pub(crate) fn rank_endpoint_ips(
    host: &str,
    port: u16,
    addresses: Vec<std::net::IpAddr>,
) -> Vec<std::net::IpAddr> {
    if addresses.len() < 2
        || port == 0
        || host.trim().parse::<std::net::IpAddr>().is_ok()
        || addresses.iter().all(|ip| ip.is_loopback())
    {
        return addresses;
    }
    let normalized = host.trim().to_ascii_lowercase();
    let epoch = crate::dns_transport::epoch();
    let cache_key = (normalized, port);
    if let Ok(mut guard) = endpoint_rtt_cache().lock() {
        guard.retain(|_, v| v.at.elapsed() < Duration::from_secs(120) && v.epoch == epoch);
        if let Some(entry) = guard.get(&cache_key) {
            let mut cached: Vec<std::net::IpAddr> = entry
                .ranked
                .iter()
                .copied()
                .filter(|ip| addresses.contains(ip))
                .collect();
            if !cached.is_empty() {
                for ip in &addresses {
                    if !cached.contains(ip) && !entry.ranked.contains(ip) {
                        cached.push(*ip);
                    }
                }
                return cached;
            }
        }
    }

    let timeout = match crate::io_budget::remaining(Duration::from_millis(1200)) {
        Ok(rem) if rem >= Duration::from_millis(150) => rem.min(Duration::from_millis(1200)),
        _ => return addresses,
    };

    let probe_slice: Vec<(usize, std::net::IpAddr)> =
        addresses.iter().copied().enumerate().take(8).collect();
    let outcomes: Mutex<Vec<(Duration, usize, std::net::IpAddr)>> = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for (idx, ip) in probe_slice {
            let outcomes = &outcomes;
            scope.spawn(move || {
                let started = Instant::now();
                let addr = SocketAddr::new(ip, port);
                if let Ok(stream) = crate::platform::current().connect_tcp(addr, timeout) {
                    let elapsed = started.elapsed();
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                    if let Ok(mut list) = outcomes.lock() {
                        list.push((elapsed, idx, ip));
                    }
                }
            });
        }
    });

    let mut good = outcomes.into_inner().unwrap_or_default();
    let ranked = if good.is_empty() {
        addresses
    } else {
        good.sort_by_key(|(elapsed, idx, _)| (*elapsed, *idx));
        let mut ordered: Vec<std::net::IpAddr> = good.into_iter().map(|(_, _, ip)| ip).collect();
        for ip in addresses.into_iter().skip(8) {
            if !ordered.contains(&ip) {
                ordered.push(ip);
            }
        }
        ordered
    };

    if let Ok(mut guard) = endpoint_rtt_cache().lock() {
        if guard.len() >= 128 && !guard.contains_key(&cache_key) {
            if let Some(oldest) = guard
                .iter()
                .min_by_key(|(_, v)| v.at)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest);
            }
        }
        guard.insert(
            cache_key,
            RankedEndpointCache {
                epoch,
                ranked: ranked.clone(),
                at: Instant::now(),
            },
        );
    }
    ranked
}

pub(crate) fn protocol_uses_udp_transport(protocol: &str) -> bool {
    matches!(
        protocol.trim().to_ascii_lowercase().as_str(),
        "wireguard" | "hysteria" | "hysteria2" | "hy2" | "tuic"
    )
}

fn node_endpoint_addresses(node: &config::Node, address: Option<&str>) -> io::Result<Vec<String>> {
    let endpoint = address.unwrap_or(&node.host);
    if let Ok(ip) = endpoint.parse::<std::net::IpAddr>() {
        if node.host.parse::<std::net::IpAddr>().is_err() && tls_socks(&render_node(node, None)?) {
            // The pinned SOCKS adapter selects addresses by TLS name. Keep
            // the full bootstrap answer for concurrent connections, while
            // selecting the backend matching the requested address family.
            let mut addresses = endpoint_addresses(&node.host)?;
            addresses.retain(|address| address.parse::<std::net::IpAddr>()
                .is_ok_and(|candidate| candidate.is_ipv6() == ip.is_ipv6()));
            if !addresses.iter().any(|address| address == endpoint) {
                return Err(io::Error::other("待探测地址已离开节点的引导 DNS 答案"));
            }
            return Ok(addresses);
        }
    }
    let raw = endpoint_addresses(endpoint)?;
    if address.is_none()
        && raw.len() >= 2
        && node.port > 0
        && !protocol_uses_udp_transport(&node.protocol)
    {
        let parsed: Vec<std::net::IpAddr> =
            raw.iter().filter_map(|s| s.parse().ok()).collect();
        if parsed.len() >= 2 {
            return Ok(rank_endpoint_ips(&node.host, node.port, parsed)
                .into_iter()
                .map(|ip| ip.to_string())
                .collect());
        }
    }
    Ok(raw)
}

pub(crate) fn connect(
    node: Option<&config::Node>,
    address: Option<&str>,
    host: &str,
    port: u16,
) -> io::Result<TcpStream> {
    if managed::egress_families().is_some() {
        if let Some(node) = node {
            let mut last = io::Error::other("节点没有可用地址");
            let addresses = node_endpoint_addresses(node, address)?;
            let multiple = addresses.len() > 1;
            let mut tried = [0u8; 2];
            for (index, endpoint) in addresses.iter().enumerate() {
                let family = usize::from(endpoint.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_ipv6()));
                if tried[family] >= 2 {
                    continue;
                }
                tried[family] += 1;
                let mut endpoints = addresses.clone();
                endpoints.swap(0, index);
                let result = render_endpoints(node, endpoints)
                    .and_then(|rendered| listener_rendered(Some(rendered)))
                    .and_then(|listener| control(listener, 1, host, port));
                match result {
                    Ok((stream, _)) => return Ok(stream),
                    Err(error) => {
                        if multiple && address.is_none() {
                            invalidate_endpoint_ips(&node.host, node.port);
                        }
                        last = error;
                    }
                }
            }
            return Err(last);
        }
        // Native direct sockets select their family and avoid a global core bind.
        return crate::proxy::dial(host,port);
    }
    control(listener(node, address)?, 1, host, port).map(|(stream, _)| stream)
}

/// Resolves an intermediate/exit hop hostname through bootstrap DNS without
/// applying the local host's IPv4/IPv6 egress filter (a remote front proxy may
/// be dual-stack even when the local host is IPv4-only). Orders IPv4 before IPv6.
fn remote_hop_addresses(host: &str) -> io::Result<Vec<String>> {
    let mut addresses = if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        vec![ip]
    } else {
        crate::dns::bootstrap_resolve(host)?
    };
    addresses.sort_by_key(|ip| ip.is_ipv6());
    let result: Vec<String> = addresses.into_iter().map(|ip| ip.to_string()).collect();
    if result.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "落地节点没有可用地址",
        ));
    }
    Ok(result)
}

/// TCP proxy protocols carry hostnames verbatim through Mihomo's `dialer-proxy`
/// so the preceding hop resolves them remotely (immune to local DNS poisoning,
/// GeoDNS mismatch, and local address-family limits). UDP/QUIC/WireGuard hops
/// (or hops dialed over a WireGuard front) require an IP before entering the
/// dialer and therefore use loop-free bootstrap resolution instead.
fn hop_needs_local_ip_resolution(
    prev_node: &config::Node,
    node: &config::Node,
    rendered: &Value,
) -> bool {
    if node.host.parse::<std::net::IpAddr>().is_ok() || tls_socks(rendered) {
        return false;
    }
    let kind = rendered.get("type").and_then(Value::as_str).unwrap_or("");
    let prev_kind = prev_node.protocol.trim().to_ascii_lowercase();
    matches!(kind, "hysteria" | "hysteria2" | "tuic" | "wireguard")
        || rendered.get("network").and_then(Value::as_str) == Some("quic")
        || prev_kind == "wireguard"
}

fn chain_listener_at(
    nodes: &[config::Node],
    network: &str,
    endpoint: Option<&str>,
    exit_ip_index: usize,
) -> io::Result<LocalListener> {
    if let Some(error) = chain_error(nodes, network) {
        return Err(io::Error::new(io::ErrorKind::Unsupported, error));
    }
    let proxies: Vec<_> = nodes
        .iter()
        .enumerate()
        .map(|(index, node)| {
            if index == 0 {
                let mut addresses = node_endpoint_addresses(node, None)?;
                if let Some(endpoint) = endpoint {
                    addresses.retain(|a| a != endpoint);
                    addresses.insert(0, endpoint.into());
                }
                return render_endpoints(node, addresses);
            }
            let proxy = render_node(node, None)?;
            if !hop_needs_local_ip_resolution(&nodes[index - 1], node, &proxy) {
                return Ok(proxy);
            }
            let addresses = remote_hop_addresses(&node.host)?;
            let chosen = &addresses[exit_ip_index % addresses.len()];
            render_node(node, Some(chosen))
        })
        .collect::<io::Result<_>>()?;
    listener_rendered(Some(Value::Array(proxies)))
}

fn chain_has_multi_ip_resolved_exit(nodes: &[config::Node]) -> bool {
    nodes.iter().enumerate().skip(1).any(|(index, node)| {
        let Ok(proxy) = render_node(node, None) else {
            return false;
        };
        hop_needs_local_ip_resolution(&nodes[index - 1], node, &proxy)
            && remote_hop_addresses(&node.host).is_ok_and(|addrs| addrs.len() > 1)
    })
}

pub(crate) fn connect_chain(
    nodes: &[config::Node],
    host: &str,
    port: u16,
) -> io::Result<TcpStream> {
    if nodes.is_empty() {
        return Err(io::Error::other("代理链为空"));
    }
    let front_addresses = node_endpoint_addresses(&nodes[0], None)?;
    let multi_front = front_addresses.len() > 1;
    if managed::egress_families().is_some() {
        let mut last = io::Error::other("前置节点没有可用地址");
        let mut tried = [0u8; 2];
        for endpoint in &front_addresses {
            let family = usize::from(
                endpoint
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_ipv6()),
            );
            if tried[family] >= 2 {
                continue;
            }
            tried[family] += 1;
            match chain_listener_at(nodes, "tcp", Some(endpoint), 0)
                .and_then(|p| control(p, 1, host, port))
            {
                Ok((stream, _)) => return Ok(stream),
                Err(error) => {
                    if multi_front {
                        invalidate_endpoint_ips(&nodes[0].host, nodes[0].port);
                    }
                    last = error;
                }
            }
        }
        return Err(last);
    }
    let first = chain_listener_at(nodes, "tcp", None, 0)
        .and_then(|p| control(p, 1, host, port))
        .map(|(stream, _)| stream);
    match first {
        Ok(stream) => Ok(stream),
        Err(error) => {
            if multi_front {
                invalidate_endpoint_ips(&nodes[0].host, nodes[0].port);
            }
            if chain_has_multi_ip_resolved_exit(nodes)
                && crate::io_budget::remaining(Duration::from_secs(2)).is_ok()
            {
                if let Ok((stream, _)) = chain_listener_at(nodes, "tcp", None, 1)
                    .and_then(|p| control(p, 1, host, port))
                {
                    return Ok(stream);
                }
            }
            Err(error)
        }
    }
}

fn hop_supports_udp_value(value: &Value) -> bool {
    let kind = value.get("type").and_then(Value::as_str).unwrap_or("");
    match kind {
        "http" | "ssh" => false,
        "snell" => {
            value.get("version").and_then(Value::as_u64).unwrap_or(1) >= 3
                && value.get("udp").and_then(Value::as_bool) == Some(true)
        }
        "hysteria" | "hysteria2" | "tuic" | "wireguard" => true,
        _ => value.get("udp").and_then(Value::as_bool) == Some(true),
    }
}

fn hop_requires_upstream_udp_value(value: &Value, carrying_udp: bool) -> bool {
    let kind = value.get("type").and_then(Value::as_str).unwrap_or("");
    matches!(kind, "hysteria" | "hysteria2" | "tuic" | "wireguard")
        || value.get("network").and_then(Value::as_str) == Some("quic")
        || (carrying_udp
            && matches!(kind, "ss" | "ssr" | "socks5" | "snell")
            && value.get("udp-over-tcp").and_then(Value::as_bool) != Some(true))
}

/// Computes the transport network (`"tcp"` or `"udp"`) that the preceding hop
/// must carry to reach `exit_nodes` for traffic on `outer_network`.
pub(crate) fn front_network_for_exit(exit_nodes: &[config::Node], outer_network: &str) -> &'static str {
    let mut udp = outer_network == "udp";
    for node in exit_nodes.iter().rev() {
        let Ok(value) = render_node(node, None) else {
            continue;
        };
        udp = hop_requires_upstream_udp_value(&value, udp);
    }
    if udp { "udp" } else { "tcp" }
}

/// Static transport checks only. This never dials or resolves an endpoint.
pub(crate) fn chain_error(nodes: &[config::Node], network: &str) -> Option<String> {
    if !(2..=8).contains(&nodes.len()) {
        return Some("代理链需要 2 至 8 个节点".into());
    }
    let mut udp = network == "udp";
    for node in nodes.iter().rev() {
        let value = match render_node(node, None) {
            Ok(value) => value,
            Err(error) => return Some(error.to_string()),
        };
        if udp && !hop_supports_udp_value(&value) {
            return Some(format!(
                "节点“{}”未支持或未开启 UDP，无法承载此段链路",
                node.name
            ));
        }
        udp = hop_requires_upstream_udp_value(&value, udp);
    }
    None
}

pub(crate) struct Datagram {
    _lease:UdpLease,
    control: TcpStream,
    socket: UdpSocket,
    host: String,
    port: u16,
    policy_node: Option<config::Node>,
    policy_chain: Vec<config::Node>,
    first_reply: AtomicBool,
    opened_at: Instant,
}
impl Datagram {
    pub(crate) fn open(decision: &config::Decision, host: &str, port: u16) -> io::Result<Self> {
        if let config::Target::Chain{nodes,..}=&decision.target{if !crate::group_policy::chain_ready(nodes,"udp",true){return Err(io::Error::new(io::ErrorKind::NotConnected,"UDP 链路处于失败退避期"));}}
        let started = Instant::now();
        let result = Self::open_inner(decision, host, port);
        let local_transient = result
            .as_ref()
            .err()
            .is_some_and(crate::proxy::is_local_network_transient);
        if result.is_err() && !local_transient && !crate::io_budget::cancelled() {
            if let config::Target::Chain{nodes,..}=&decision.target{crate::group_policy::chain_dial_failure(nodes,"udp",Some(host));}
            if let config::Target::Node(node) = &decision.target {
                crate::group_policy::dial_result(node, "udp", false, started.elapsed());
            }
        }
        result
    }

    fn open_chain_relay(
        nodes: &[config::Node],
        host: &str,
        port: u16,
    ) -> io::Result<Self> {
        if nodes.is_empty() {
            return Err(io::Error::other("代理链为空"));
        }
        let front_addresses = node_endpoint_addresses(&nodes[0], None)?;
        let multi_front = front_addresses.len() > 1;
        if managed::egress_families().is_some() {
            let mut last = io::Error::other("前置节点没有可用地址");
            let mut tried = [0u8; 2];
            for endpoint in &front_addresses {
                let family = usize::from(
                    endpoint
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_ipv6()),
                );
                if tried[family] >= 2 {
                    continue;
                }
                tried[family] += 1;
                match chain_listener_at(nodes, "udp", Some(endpoint), 0)
                    .and_then(|l| Self::open_port(l, None, host, port))
                {
                    Ok(relay) => return Ok(relay),
                    Err(error) => {
                        if multi_front {
                            invalidate_endpoint_ips(&nodes[0].host, nodes[0].port);
                        }
                        last = error;
                    }
                }
            }
            return Err(last);
        }
        match chain_listener_at(nodes, "udp", None, 0)
            .and_then(|l| Self::open_port(l, None, host, port))
        {
            Ok(relay) => Ok(relay),
            Err(error) => {
                if multi_front {
                    invalidate_endpoint_ips(&nodes[0].host, nodes[0].port);
                }
                if chain_has_multi_ip_resolved_exit(nodes)
                    && crate::io_budget::remaining(Duration::from_secs(2)).is_ok()
                {
                    if let Ok(relay) = chain_listener_at(nodes, "udp", None, 1)
                        .and_then(|l| Self::open_port(l, None, host, port))
                    {
                        return Ok(relay);
                    }
                }
                Err(error)
            }
        }
    }

    pub(crate) fn open_chain_probe(
        nodes: &[config::Node],
        host: &str,
        port: u16,
    ) -> io::Result<Self> {
        Self::open_chain_relay(nodes, host, port)
    }

    fn open_inner(decision: &config::Decision, host: &str, port: u16) -> io::Result<Self> {
        let node = match &decision.target {
            config::Target::Block => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "UDP 被规则阻止",
                ))
            }
            config::Target::Direct => None,
            config::Target::Node(node) => Some(node.as_ref()),
            config::Target::Chain { nodes, .. } => {
                let mut relay = Self::open_chain_relay(nodes, host, port)?;
                relay.policy_chain = nodes.clone();
                return Ok(relay);
            }
        };
        if let (None, Some(addr)) = (node, decision.lan_override) {
            return Self::open_target(None, None, &addr.ip().to_string(), addr.port());
        }
        Self::open_target(node, None, host, port)
    }

    pub(crate) fn open_probe(
        node: &config::Node,
        address: &str,
        host: &str,
        port: u16,
    ) -> io::Result<Self> {
        let mut relay = Self::open_target(Some(node), Some(address), host, port)?;
        // A health check is recorded as a probe, independently of real connection quality.
        relay.policy_node = None;
        Ok(relay)
    }

    fn open_target(
        node: Option<&config::Node>,
        address: Option<&str>,
        host: &str,
        port: u16,
    ) -> io::Result<Self> {
        if node.is_none() && managed::egress_families().is_some() {
            let endpoint=endpoint_addresses(host)?[0].clone();
            let proxy=json!({"type":"direct","server":endpoint,"udp":true});
            return Self::open_port(listener_rendered(Some(proxy))?,node,&endpoint,port);
        }
        Self::open_port(listener(node, address)?, node, host, port)
    }

    fn open_port(
        listener: LocalListener,
        node: Option<&config::Node>,
        host: &str,
        port: u16,
    ) -> io::Result<Self> {
        let listener_port = listener.port;
        let (control, mut relay) = control(listener, 3, "0.0.0.0", 0)?;
        if relay.ip().is_unspecified() {
            relay.set_ip("127.0.0.1".parse().unwrap());
        }
        if !relay.ip().is_loopback() || relay.port() == 0 {
            return Err(io::Error::other("内核返回了无效 UDP 中继地址"));
        }
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        socket.connect(relay)?;
        socket.set_nonblocking(true)?;
        control.set_nonblocking(true)?;
        Ok(Self {
            _lease:UdpLease::new(listener_port),
            control,
            socket,
            host: host.to_owned(),
            port,
            policy_node: node.cloned(),
            policy_chain: Vec::new(),
            first_reply: AtomicBool::new(false),
            opened_at: Instant::now(),
        })
    }
    pub(crate) fn send(&self, payload: &[u8]) -> io::Result<()> {
        let mut byte = [0];
        match self.control.peek(&mut byte) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            _ => {
                // Only penalize the chain when the association died before any
                // reply arrived; a previously working UDP association closing
                // later is typically a normal Mihomo idle timeout or hot-apply
                // listener recycle and must not trigger 15s-300s backoff.
                if !self.policy_chain.is_empty()
                    && !self.first_reply.load(Ordering::Relaxed)
                    && !crate::runtime::stopping()
                {
                    crate::group_policy::chain_result_for_target(
                        &self.policy_chain,
                        "udp",
                        Some(&self.host),
                        false,
                    );
                }
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "UDP 中继已关闭",
                ));
            }
        }
        let mut packet = vec![0, 0, 0];
        write_address(&mut packet, &self.host, self.port)?;
        packet.extend_from_slice(payload);
        self.socket.send(&packet).map(|_| ())
    }
    pub(crate) fn recv(&self, buffer: &mut [u8]) -> io::Result<(usize, String, u16)> {
        let size = self.socket.recv(buffer)?;
        let (host, port, offset) = parse_datagram(&buffer[..size])?;
        if !self.first_reply.swap(true, Ordering::Relaxed) {
            if !self.policy_chain.is_empty(){crate::group_policy::chain_result(&self.policy_chain,"udp",true);}
            if let Some(node) = &self.policy_node {
                crate::group_policy::dial_result(node, "udp", true, self.opened_at.elapsed());
            }
        }
        buffer.copy_within(offset..size, 0);
        Ok((size - offset, host, port))
    }
}

pub(crate) fn write_address(bytes: &mut Vec<u8>, host: &str, port: u16) -> io::Result<()> {
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => {
            bytes.push(1);
            bytes.extend_from_slice(&ip.octets());
        }
        Ok(std::net::IpAddr::V6(ip)) => {
            bytes.push(4);
            bytes.extend_from_slice(&ip.octets());
        }
        Err(_) if !host.is_empty() && host.len() <= 255 => {
            bytes.extend_from_slice(&[3, host.len() as u8]);
            bytes.extend_from_slice(host.as_bytes());
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SOCKS 目标地址无效",
            ))
        }
    }
    bytes.extend_from_slice(&port.to_be_bytes());
    Ok(())
}
fn read_address(reader: &mut impl Read, atyp: u8) -> io::Result<SocketAddr> {
    let ip = match atyp {
        1 => {
            let mut b = [0; 4];
            reader.read_exact(&mut b)?;
            std::net::IpAddr::from(b)
        }
        4 => {
            let mut b = [0; 16];
            reader.read_exact(&mut b)?;
            std::net::IpAddr::from(b)
        }
        3 => {
            let mut len = [0];
            reader.read_exact(&mut len)?;
            let mut b = vec![0; len[0] as usize];
            reader.read_exact(&mut b)?;
            "127.0.0.1".parse().unwrap()
        }
        _ => return Err(io::Error::other("无效 SOCKS 地址类型")),
    };
    let mut port = [0; 2];
    reader.read_exact(&mut port)?;
    Ok(SocketAddr::new(ip, u16::from_be_bytes(port)))
}
pub(crate) fn parse_datagram(packet: &[u8]) -> io::Result<(String, u16, usize)> {
    if packet.len() < 4 || packet[..3] != [0, 0, 0] {
        return Err(io::Error::other("不支持分片或无效 SOCKS UDP 报文"));
    }
    let (host, end) = match packet[3] {
        1 if packet.len() >= 10 => (
            std::net::Ipv4Addr::from(<[u8; 4]>::try_from(&packet[4..8]).unwrap()).to_string(),
            8,
        ),
        4 if packet.len() >= 22 => (
            std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&packet[4..20]).unwrap()).to_string(),
            20,
        ),
        3 if packet.len() >= 7 && packet.len() >= 7 + packet[4] as usize => {
            let end = 5 + packet[4] as usize;
            (
                String::from_utf8(packet[5..end].to_vec())
                    .map_err(|_| io::Error::other("UDP 域名编码无效"))?,
                end,
            )
        }
        _ => return Err(io::Error::other("UDP 地址截断")),
    };
    Ok((
        host,
        u16::from_be_bytes([packet[end], packet[end + 1]]),
        end + 2,
    ))
}

static PROCESS_NAMES: Mutex<Vec<String>> = Mutex::new(Vec::new());
fn remember_process_names() -> Vec<String> {
    let names = config::process_names();
    let mut previous = PROCESS_NAMES.lock().unwrap();
    if previous.len() + names.len() > 1024 {
        previous.clear();
    }
    for name in &names {
        if !previous.contains(name) {
            previous.push(name.clone());
        }
    }
    names
}
pub(crate) fn bridge_process(
    username: &[u8],
) -> Option<Option<crate::platform::process::ProcessInfo>> {
    if username == b"lemonvpn-tun" {
        return Some(None);
    }
    PROCESS_NAMES
        .lock()
        .unwrap()
        .iter()
        .find(|name| crate::platform::tun_bridge::process_token(name).as_bytes() == username)
        .map(|name| Some(crate::platform::process::ProcessInfo::selector(name)))
}

struct TunConnectionsCache {
    fetched_at: Instant,
    unsupported_until: Option<Instant>,
    entries: Vec<Value>,
    claimed_ids: std::collections::HashMap<String, Instant>,
}

static TUN_CONNS_CACHE: std::sync::OnceLock<Mutex<TunConnectionsCache>> =
    std::sync::OnceLock::new();

fn fetch_tun_connections_snapshot(force: bool) -> Vec<Value> {
    let cache = TUN_CONNS_CACHE.get_or_init(|| {
        Mutex::new(TunConnectionsCache {
            fetched_at: Instant::now() - Duration::from_secs(10),
            unsupported_until: None,
            entries: Vec::new(),
            claimed_ids: std::collections::HashMap::new(),
        })
    });
    {
        let guard = cache.lock().unwrap_or_else(|p| p.into_inner());
        if guard
            .unsupported_until
            .is_some_and(|until| Instant::now() < until)
        {
            return Vec::new();
        }
        let max_age = if force {
            Duration::from_millis(12)
        } else {
            Duration::from_millis(90)
        };
        if guard.fetched_at.elapsed() < max_age && !guard.entries.is_empty() {
            return guard.entries.clone();
        }
    }

    let queried = {
        let tun_guard = TUN.lock().unwrap();
        tun_guard.as_ref().map(TunBridge::connections)
    };

    let mut guard = cache.lock().unwrap_or_else(|p| p.into_inner());
    guard
        .claimed_ids
        .retain(|_, at| at.elapsed() < Duration::from_secs(180));
    match queried {
        Some(Ok(val)) => {
            let list = val
                .get("connections")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            guard.fetched_at = Instant::now();
            guard.entries = list.clone();
            list
        }
        Some(Err(err)) => {
            let msg = err.to_string();
            if msg.contains("未知")
                || msg.contains("action")
                || msg.contains("不支持")
                || msg.contains("需要更新")
            {
                guard.unsupported_until = Some(Instant::now() + Duration::from_secs(30));
            }
            guard.fetched_at = Instant::now();
            Vec::new()
        }
        None => Vec::new(),
    }
}

type TunAttribution = (Option<SocketAddr>, Option<crate::platform::process::ProcessInfo>, bool);

fn match_tun_connection_in(
    entries: &[Value],
    host: &str,
    port: u16,
    network: &str,
) -> Option<TunAttribution> {
    let port_str = port.to_string();
    let cache = TUN_CONNS_CACHE.get()?;
    let mut guard = cache.lock().unwrap_or_else(|p| p.into_inner());

    let mut matches_list = Vec::new();
    for item in entries {
        let id = item.get("id").and_then(Value::as_str).unwrap_or("");
        let Some(meta) = item.get("metadata") else {
            continue;
        };
        let net = meta.get("network").and_then(Value::as_str).unwrap_or("");
        if !net.eq_ignore_ascii_case(network) {
            continue;
        }
        let dport = meta
            .get("destinationPort")
            .and_then(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .or_else(|| v.as_u64().map(|n| n.to_string()))
            })
            .unwrap_or_default();
        if dport != port_str {
            continue;
        }
        let m_host = meta.get("host").and_then(Value::as_str).unwrap_or("");
        let m_dip = meta.get("destinationIP").and_then(Value::as_str).unwrap_or("");
        let host_ok = (!m_host.is_empty() && m_host.eq_ignore_ascii_case(host))
            || (!m_dip.is_empty() && m_dip.eq_ignore_ascii_case(host));
        if !host_ok {
            continue;
        }
        let claimed = !id.is_empty() && guard.claimed_ids.contains_key(id);
        matches_list.push((claimed, id.to_owned(), meta.clone()));
    }
    if matches_list.is_empty() {
        return None;
    }
    matches_list.sort_by_key(|(claimed, _, _)| *claimed);
    let (_, chosen_id, meta) = &matches_list[0];
    if !chosen_id.is_empty() {
        guard
            .claimed_ids
            .insert(chosen_id.clone(), Instant::now());
    }
    drop(guard);

    let sip = meta
        .get("sourceIP")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::< std::net::IpAddr >().ok());
    let sport = meta.get("sourcePort").and_then(|v| {
        v.as_str()
            .and_then(|s| s.parse::<u16>().ok())
            .or_else(|| v.as_u64().and_then(|n| u16::try_from(n).ok()))
    });
    let real_src = match (sip, sport) {
        (Some(ip), Some(p)) if !ip.is_unspecified() => Some(SocketAddr::new(ip, p)),
        _ => None,
    };
    // The best match is useful for display, but destination alone cannot tell
    // us which device sent this connection if there are foreign/mixed source IPs.
    let is_local_candidate = |ip: std::net::IpAddr| -> bool {
        ip.is_loopback()
            || crate::platform::process::is_fake_ip(ip)
            || matches!(ip, std::net::IpAddr::V4(v4) if crate::flows::cached_local_ipv4s().contains(&v4))
    };
    let unambiguous = real_src.is_some_and(|source| {
        matches_list.iter().all(|(_, _, candidate)| {
            candidate
                .get("sourceIP")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<std::net::IpAddr>().ok())
                .is_some_and(|cand_ip| {
                    cand_ip == source.ip()
                        || (is_local_candidate(source.ip()) && is_local_candidate(cand_ip))
                })
        })
    });

    let raw_proc_path = meta
        .get("processPath")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let raw_proc_name = meta
        .get("process")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let mut pinfo = raw_proc_path
        .or(raw_proc_name)
        .map(crate::platform::process::ProcessInfo::selector)
        .filter(|info| {
            !info
                .name
                .as_deref()
                .is_some_and(crate::platform::process::is_internal_process_name)
        });
    if pinfo.is_none() {
        if let Some(src_addr) = real_src {
            pinfo = crate::platform::process::owner(src_addr, network);
        }
    }
    Some((real_src, pinfo, unambiguous))
}

/// Resolves the real client (LAN device IP/port + local desktop application process)
/// behind a TUN-bridged connection, combining the TUN kernel's `/connections` table
/// with direct OS socket-table attribution as a zero-service-reinstall fallback.
pub(crate) fn resolve_tun_client(
    host: &str,
    port: u16,
    network: &str,
) -> TunAttribution {
    let entries = fetch_tun_connections_snapshot(false);
    let mut result = match_tun_connection_in(&entries, host, port, network);
    if result.is_none() {
        let fresh = fetch_tun_connections_snapshot(true);
        if !fresh.is_empty() {
            result = match_tun_connection_in(&fresh, host, port, network);
        }
    }
    let had_tun_entry = result.is_some();
    let (mut src, mut proc_info, mut unambiguous) = result.unwrap_or((None, None, false));
    if proc_info.is_none() {
        if let Some((os_src, os_proc)) = crate::platform::process::tun_owner(host, port, network) {
            if src.is_none() {
                src = os_src;
            }
            // When the TUN kernel's /connections snapshot has not indexed a
            // brand-new local socket yet, direct OS socket-table ownership proves
            // the connection originates from a local desktop process.
            if !had_tun_entry {
                unambiguous = true;
            }
            proc_info = Some(os_proc);
        }
    }
    (src, proc_info, unambiguous)
}
pub(crate) fn refresh_tun_processes() {
    // Query accepted configuration before acquiring the bridge lock (fixed lock order).
    let names = remember_process_names();
    if !HOT_PENDING.swap(false, Ordering::AcqRel) {
        return;
    }
    // Both owners get a chance to synchronize even if one kernel is down.
    let tun = (|| {
        if let Some(bridge) = TUN.lock().unwrap().as_mut() {
            bridge.update_processes(names)?;
            bridge.flush_dns()?;
        }
        Ok::<(), io::Error>(())
    })();
    let mut result = tun;
    for slot in [&BACKEND, &BACKEND_V6] {
        if let Some(backend) = slot.lock().unwrap().as_ref() {
            let flush = backend.process().and_then(|process| process.request("POST", "/cache/dns/flush", None));
            result = result.and(flush.map(|_| ()));
        }
    }
    let mut last = HOT_ERROR.lock().unwrap();
    if let Err(error) = result {
        HOT_PENDING.store(true, Ordering::Release);
        let message = error.to_string();
        if last.as_deref() != Some(&message) {
            crate::logs::warn(
                "engine::config",
                "内核热更新同步未完成，将重试。",
                Some(crate::logs::fields(&[("error", &message)])),
            );
        }
        *last = Some(message);
    } else {
        *last = None;
    }
}

pub(crate) fn refresh_network() {
    use std::sync::atomic::AtomicU64;
    static REVISION: AtomicU64 = AtomicU64::new(0);
    if let Ok(mut guard) = TUN.try_lock() {
        if guard.as_ref().is_some_and(TunBridge::stop_requested) {
            let _ = stop_bridge(&mut guard);
        } else if let Some(bridge) = guard.as_mut() {
            bridge.alive();
        }
    }
    let Some(revision)=managed::network_revision() else {return};
    let previous=REVISION.swap(revision,Ordering::AcqRel);
    if previous==0 || previous==revision {return}
    // Only POSIX hosts report revisions. Do not alter Windows recovery paths.
    crate::connections::close_all();
    crate::dns::flush();
    BACKEND.lock().unwrap().take();
    BACKEND_V6.lock().unwrap().take();
    HOT_PENDING.store(true,Ordering::Release);
    crate::logs::info("engine::network","Network changed or resumed; stale connections and resolver state released.",None);
}

pub(crate) fn maintain_protocol_backend() {
    if PROTOCOL_HEALTH_REQUESTED.load(Ordering::Acquire)
        && [&BACKEND, &BACKEND_V6].iter().all(|slot| slot.try_lock().is_ok_and(|guard| guard.is_none()))
    {
        let _ = listener_rendered(None);
    }
    for slot in [&BACKEND, &BACKEND_V6] {
        if let Ok(mut guard) = slot.try_lock() {
            if let Some(backend) = guard.as_mut() {
                backend.maintain();
            }
        }
    }
}

fn try_lock_briefly<T>(
    mutex: &Mutex<T>,
    budget: Duration,
) -> Option<std::sync::MutexGuard<'_, T>> {
    let deadline = Instant::now() + budget;
    loop {
        match mutex.try_lock() {
            Ok(guard) => return Some(guard),
            Err(std::sync::TryLockError::Poisoned(poisoned)) => return Some(poisoned.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => {
                if Instant::now() >= deadline {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

pub(crate) fn protocol_health() -> io::Result<()> {
    PROTOCOL_HEALTH_REQUESTED.store(true, Ordering::Release);
    let mut running = false;
    for slot in [&BACKEND, &BACKEND_V6] {
        let guard = try_lock_briefly(slot, Duration::from_millis(1500))
            .ok_or_else(|| io::Error::other("协议内核正在更新"))?;
        if let Some(backend) = guard.as_ref() {
            if backend.process.is_none() || backend.failures != 0 {
                return Err(io::Error::other("协议内核正在恢复"));
            }
            running = true;
        }
    }
    if running {
        return Ok(());
    }
    if managed::egress_families() == Some([false, false]) {
        return Ok(());
    }
    listener_rendered(None).map(|_| ())
}

pub(crate) fn enable_tun() -> io::Result<()> {
    // Read preferences and process names before the bridge mutex:
    // config/settings writes take config/settings -> TUN.
    let dns_settings = crate::dns_settings::effective().map_err(io::Error::other)?;
    let process_names = remember_process_names();
    if !crate::platform::current().tun_supported() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "当前平台尚未提供可用的 TUN 适配器",
        ));
    }
    let mut tun = TUN.lock().unwrap();
    if let Some(bridge) = tun.as_ref() {
        // An existing bridge owns its own recovery. Dropping a temporarily
        // unreachable broker would also send a stop to its current session.
        return if bridge.stop_requested() {
            Err(io::Error::other("TUN 仍在关闭，请稍后再试"))
        } else {
            Ok(())
        };
    }
    // Start the non-privileged protocol backend before installing capture routes.
    listener(None, None)?;
    if ROUTER_PASSWORD.get().is_none() {
        let _ = ROUTER_PASSWORD.set(random_secret()?);
    }
    let password = ROUTER_PASSWORD.get().unwrap();
    crate::platform::current().external_tun(true)?;
    let bridge = match TunBridge::start(
        ROUTER.load(Ordering::Relaxed),
        DNS_PORT.load(Ordering::Relaxed),
        password,
        config::data_dir().join("compat"),
        process_names,
        dns_settings,
    ) {
        Ok(bridge) => bridge,
        Err(error) => {
            let _ = crate::platform::current().external_tun(false);
            return Err(error);
        }
    };
    *tun = Some(bridge);
    Ok(())
}
pub(crate) fn disable_tun() -> io::Result<()> {
    stop_bridge(&mut TUN.lock().unwrap())
}
fn stop_bridge(guard: &mut Option<TunBridge>) -> io::Result<()> {
    if let Some(bridge) = guard.as_mut() {
        bridge.shutdown()?;
        guard.take();
        crate::platform::current().external_tun(false)?;
    }
    Ok(())
}
pub(crate) fn shutdown() {
    PROTOCOL_HEALTH_REQUESTED.store(false, Ordering::Release);
    let _ = disable_tun();
    BACKEND.lock().unwrap().take();
    BACKEND_V6.lock().unwrap().take();
}

pub(crate) fn stream_transport(node: &config::Node) -> String {
    render_node(node, None)
        .ok()
        .and_then(|proxy| proxy.get("network").and_then(Value::as_str).map(str::to_owned))
        .unwrap_or_else(|| "tcp".to_owned())
}

fn render_node(node: &config::Node, address: Option<&str>) -> io::Result<Value> {
    let mut result = if let Some(data) = node
        .link
        .as_deref()
        .and_then(|v| v.strip_prefix("mihomo://"))
    {
        let bytes = crate::base64::decode(data).ok_or_else(|| io::Error::other("节点编码无效"))?;
        serde_json::from_slice(&bytes).map_err(|_| io::Error::other("节点参数无效"))?
    } else if node.protocol == "socks5" && (node.username.is_some() || node.password.is_some() || node.link.is_none()) {
        let mut value = json!({"type":"socks5","server":node.host,"port":node.port,"udp":true});
        if let Some(user) = &node.username {
            value["username"] = user.clone().into();
        }
        if let Some(pass) = &node.password {
            value["password"] = pass.clone().into();
        }
        value
    } else {
        let link = node
            .link
            .as_deref()
            .ok_or_else(|| io::Error::other("节点缺少协议参数"))?;
        if let Some(data) = link.strip_prefix("mihomo://") {
            let bytes =
                crate::base64::decode(data).ok_or_else(|| io::Error::other("节点编码无效"))?;
            serde_json::from_slice(&bytes).map_err(|_| io::Error::other("节点参数无效"))?
        } else {
            render_share(link)?
        }
    };
    // Never accept listener/command settings from subscriptions. Only proxy entries reach the core.
    if !result.is_object() {
        return Err(io::Error::other("节点必须为对象"));
    }
    crate::share::validate_native_dialer(&result).map_err(io::Error::other)?;
    result.as_object_mut().unwrap().remove("dialer-proxy");
    result.as_object_mut().unwrap().remove("interface-name");
    result.as_object_mut().unwrap().remove("routing-mark");
    result.as_object_mut().unwrap().remove("_lemonvpn_addresses");
    result.as_object_mut().unwrap().remove("_lemonvpn_tls_addresses");
    if result.get("tls").and_then(Value::as_bool) == Some(true)
        || matches!(
            node.protocol.as_str(),
            "trojan" | "hysteria" | "hysteria2" | "tuic" | "anytls"
        )
    {
        let sni_key = if matches!(
            node.protocol.as_str(),
            "hysteria" | "hysteria2" | "tuic" | "anytls"
        ) {
            "sni"
        } else {
            "servername"
        };
        if result
            .get(sni_key)
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
        {
            result[sni_key] = node.host.clone().into();
        }
    }
    preserve_http_host_before_ip_pin(&mut result, &node.host);
    if let Some(address) = address {
        // This Mihomo adapter derives its TLS server name from server itself.
        if !tls_socks(&result) || node.host.parse::<std::net::IpAddr>().is_ok() {
            result["server"] = address.into();
        }
    }
    result["name"] = node.name.clone().into();
    result["port"] = node.port.into();
    Ok(result)
}

/// Before `server` is rewritten to a resolved IP or `endpoint-<sha256>.invalid`,
/// preserve the original domain name as the HTTP/WebSocket `Host` header whenever
/// the link omitted an explicit `Host`.
fn preserve_http_host_before_ip_pin(result: &mut Value, node_host: &str) {
    let fallback_host = result
        .get("servername")
        .or_else(|| result.get("sni"))
        .and_then(Value::as_str)
        .filter(|h| !h.is_empty() && h.parse::<std::net::IpAddr>().is_err())
        .or_else(|| {
            (!node_host.is_empty() && node_host.parse::<std::net::IpAddr>().is_err())
                .then_some(node_host)
        })
        .map(str::to_owned);
    let Some(http_host) = fallback_host else {
        return;
    };
    match result.get("network").and_then(Value::as_str) {
        Some("ws") => {
            let has_host = result
                .get("ws-opts")
                .and_then(|opts| opts.get("headers"))
                .and_then(Value::as_object)
                .is_some_and(|headers| {
                    headers
                        .iter()
                        .any(|(k, v)| k.eq_ignore_ascii_case("host") && v.as_str().is_some_and(|s| !s.is_empty()))
                });
            if !has_host {
                if !result.get("ws-opts").is_some_and(Value::is_object) {
                    result["ws-opts"] = json!({"path": "/"});
                }
                if !result["ws-opts"].get("headers").is_some_and(Value::is_object) {
                    result["ws-opts"]["headers"] = json!({});
                }
                result["ws-opts"]["headers"]["Host"] = Value::String(http_host.clone());
            }
        }
        Some("http") => {
            let has_host = result
                .get("http-opts")
                .and_then(|opts| opts.get("headers"))
                .and_then(Value::as_object)
                .is_some_and(|headers| {
                    headers.iter().any(|(k, v)| {
                        k.eq_ignore_ascii_case("host")
                            && v.as_array()
                                .is_some_and(|arr| arr.iter().any(|item| item.as_str().is_some_and(|s| !s.is_empty())))
                    })
                });
            if !has_host {
                if !result.get("http-opts").is_some_and(Value::is_object) {
                    result["http-opts"] = json!({"path": ["/"]});
                }
                if !result["http-opts"].get("headers").is_some_and(Value::is_object) {
                    result["http-opts"]["headers"] = json!({});
                }
                result["http-opts"]["headers"]["Host"] = json!([http_host]);
            }
        }
        Some("h2") => {
            let has_host = result
                .get("h2-opts")
                .and_then(|opts| opts.get("host"))
                .and_then(Value::as_array)
                .is_some_and(|arr| arr.iter().any(|item| item.as_str().is_some_and(|s| !s.is_empty())));
            if !has_host {
                if !result.get("h2-opts").is_some_and(Value::is_object) {
                    result["h2-opts"] = json!({"path": "/"});
                }
                result["h2-opts"]["host"] = json!([http_host]);
            }
        }
        Some("xhttp") => {
            let has_host = result
                .get("xhttp-opts")
                .and_then(|opts| opts.get("host"))
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty());
            if !has_host {
                if !result.get("xhttp-opts").is_some_and(Value::is_object) {
                    result["xhttp-opts"] = json!({"path": "/"});
                }
                result["xhttp-opts"]["host"] = Value::String(http_host.clone());
            }
        }
        _ => {}
    }
    if result.get("type").and_then(Value::as_str) == Some("ss")
        && matches!(
            result.get("plugin").and_then(Value::as_str),
            Some("obfs" | "v2ray-plugin")
        )
    {
        let has_host = result
            .get("plugin-opts")
            .and_then(|opts| opts.get("host"))
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty());
        if !has_host {
            if !result.get("plugin-opts").is_some_and(Value::is_object) {
                result["plugin-opts"] = json!({});
            }
            result["plugin-opts"]["host"] = Value::String(http_host);
        }
    }
}

fn vmess_json_bool(value: &Value, key: &str) -> Option<bool> {
    let field = value.get(key)?;
    if let Some(b) = field.as_bool() {
        return Some(b);
    }
    if let Some(n) = field.as_i64() {
        return Some(n != 0);
    }
    let text = field.as_str()?.trim().to_ascii_lowercase();
    match text.as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn render_share(raw_link: &str) -> io::Result<Value> {
    let share = crate::share::parse(raw_link).map_err(io::Error::other)?;
    if let Some(data) = share.link.strip_prefix("mihomo://") {
        let bytes = crate::base64::decode(data).ok_or_else(|| io::Error::other("节点编码无效"))?;
        return serde_json::from_slice(&bytes).map_err(|_| io::Error::other("节点参数无效"));
    }
    let link = share.link.as_str();
    let query = link
        .split_once('?')
        .map(|(_, v)| v.split('#').next().unwrap_or(""))
        .unwrap_or("");
    let params = crate::share::query_params(query);
    let get = |key: &str| {
        params
            .get(&key.to_ascii_lowercase())
            .map(String::as_str)
            .unwrap_or("")
    };
    let mut n = json!({"type":share.protocol,"server":share.host,"port":share.port,"udp":true});
    let mut vmess_skip_verify = false;
    match share.protocol.as_str() {
        "vless" => {
            n["uuid"] = share.secret.into();
            let flow = get("flow");
            if !flow.is_empty() && !flow.eq_ignore_ascii_case("none") {
                n["flow"] = flow.into();
            }
            if !get("encryption").is_empty() {
                n["encryption"] = get("encryption").into();
            }
            if !get("packetEncoding").is_empty() {
                n["packet-encoding"] = get("packetEncoding").into();
            }
        }
        "vmess" => {
            let (_, rest) = link
                .split_once("://")
                .ok_or_else(|| io::Error::other("VMess 编码无效"))?;
            let (data, _, _) = crate::share::split_opaque_link(rest);
            let mut bytes = crate::base64::decode_flexible(data)
                .or_else(|| crate::base64::decode_flexible(data.trim_end_matches('/')))
                .ok_or_else(|| io::Error::other("VMess 编码无效"))?;
            while bytes.last() == Some(&0) {
                bytes.pop();
            }
            let text_body = String::from_utf8_lossy(&bytes);
            let value: Value = serde_json::from_str(text_body.trim())
                .map_err(|_| io::Error::other("VMess 参数无效"))?;
            let text = |key: &str| value.get(key).and_then(Value::as_str).map(str::trim).unwrap_or("");
            n["uuid"] = share.secret.clone().into();
            n["alterId"] = value
                .get("aid")
                .or_else(|| value.get("alterId"))
                .and_then(|v| v.as_u64().or_else(|| v.as_str()?.trim().parse().ok()))
                .unwrap_or(0)
                .into();
            let cipher = if !text("scy").is_empty() {
                text("scy")
            } else if !text("security").is_empty() {
                text("security")
            } else {
                "auto"
            };
            n["cipher"] = cipher.into();
            let net = text("net");
            let typ = text("type");
            let effective_net = if (net.is_empty()
                || net.eq_ignore_ascii_case("tcp")
                || net.eq_ignore_ascii_case("raw"))
                && typ.eq_ignore_ascii_case("http")
            {
                "http"
            } else {
                net
            };
            let service = if !text("serviceName").is_empty() {
                text("serviceName")
            } else {
                text("path")
            };
            let mode = if !text("mode").is_empty() {
                text("mode")
            } else {
                typ
            };
            transport_with_mode(
                &mut n,
                effective_net,
                text("path"),
                text("host"),
                service,
                mode,
            )?;
            if !text("fp").is_empty() {
                n["client-fingerprint"] = text("fp").into();
            }
            if let Some(alpn_val) = value.get("alpn") {
                if let Some(arr) = alpn_val.as_array() {
                    let list: Vec<Value> = arr
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(Value::from)
                        .collect();
                    if !list.is_empty() {
                        n["alpn"] = Value::Array(list);
                    }
                } else if let Some(s) = alpn_val.as_str() {
                    let list: Vec<Value> = s
                        .split(',')
                        .map(str::trim)
                        .filter(|v| !v.is_empty())
                        .map(Value::from)
                        .collect();
                    if !list.is_empty() {
                        n["alpn"] = Value::Array(list);
                    }
                }
            }
            vmess_skip_verify = vmess_json_bool(&value, "allowInsecure") == Some(true)
                || vmess_json_bool(&value, "insecure") == Some(true)
                || vmess_json_bool(&value, "scv") == Some(true)
                || vmess_json_bool(&value, "skip-cert-verify") == Some(true)
                || vmess_json_bool(&value, "verify_cert") == Some(false);
        }
        "trojan" | "hysteria2" => {
            n["password"] = share.secret.clone().into();
        }
        "ss" => {
            let (method, password) = share
                .secret
                .split_once(':')
                .ok_or_else(|| io::Error::other("SS 参数无效"))?;
            n["cipher"] = method.into();
            n["password"] = password.into();
            if !get("plugin").is_empty() {
                let mut fields = get("plugin").split(';');
                let plugin = fields.next().unwrap_or("").trim();
                let plugin = match plugin {
                    "obfs" | "obfs-local" | "simple-obfs" => "obfs",
                    "v2ray-plugin" => "v2ray-plugin",
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::Unsupported,
                            "SS 插件不在兼容内核支持范围内",
                        ))
                    }
                };
                n["plugin"] = plugin.into();
                let mut opts = json!({});
                for field in fields {
                    if field.trim().is_empty() {
                        continue;
                    }
                    let (key, value) = field.split_once('=').unwrap_or((field, "true"));
                    let key = key.trim();
                    let key = if key == "obfs" {
                        "mode"
                    } else {
                        key.strip_prefix("obfs-").unwrap_or(key)
                    };
                    opts[key] = match value.trim() {
                        "true" => true.into(),
                        "false" => false.into(),
                        other => other.into(),
                    };
                }
                if plugin == "v2ray-plugin" && opts.get("mode").is_none() {
                    opts["mode"] = "websocket".into();
                }
                n["plugin-opts"] = opts;
            }
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "分享协议不在支持范围内",
            ))
        }
    }
    if share.protocol != "vmess" && share.protocol != "ss" && share.protocol != "hysteria2" {
        let raw_type = get("type");
        let obfs = get("obfs");
        let header_type = get("headerType");
        let effective_type = if (raw_type.is_empty()
            || raw_type.eq_ignore_ascii_case("tcp")
            || raw_type.eq_ignore_ascii_case("raw"))
            && (header_type.eq_ignore_ascii_case("http") || obfs.eq_ignore_ascii_case("http"))
        {
            "http"
        } else if raw_type.is_empty()
            && (obfs.eq_ignore_ascii_case("websocket") || obfs.eq_ignore_ascii_case("ws"))
        {
            "ws"
        } else {
            raw_type
        };
        let host_param = if !get("host").is_empty() {
            get("host")
        } else {
            get("obfsParam")
        };
        let service_param = if !get("serviceName").is_empty() {
            get("serviceName")
        } else {
            get("path")
        };
        transport_with_mode(
            &mut n,
            effective_type,
            get("path"),
            host_param,
            service_param,
            get("mode"),
        )?;
    }
    if share.tls && share.protocol != "ss" {
        n["tls"] = true.into();
    }
    if let Some(sni) = share.sni {
        n[if share.protocol == "hysteria2" {
            "sni"
        } else {
            "servername"
        }] = sni.into();
    }
    if !get("alpn").is_empty() {
        n["alpn"] = get("alpn")
            .split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(Value::from)
            .collect();
    }
    let query_skip_verify = [
        get("allowInsecure"),
        get("insecure"),
        get("allow_insecure"),
        get("skip-cert-verify"),
        get("scv"),
    ]
    .iter()
    .any(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true"));
    n["skip-cert-verify"] = (vmess_skip_verify || query_skip_verify).into();
    if !get("fp").is_empty() {
        n["client-fingerprint"] = get("fp").into();
    }
    if share.reality {
        if get("pbk").is_empty() {
            return Err(io::Error::other("REALITY 节点缺少 public key"));
        }
        n["reality-opts"] = json!({"public-key":get("pbk"),"short-id":get("sid")});
        if get("fp").is_empty() {
            n["client-fingerprint"] = "chrome".into();
        }
    }
    if share.protocol == "hysteria2" {
        for (key, target) in [
            ("obfs", "obfs"),
            ("obfs-password", "obfs-password"),
            ("mport", "ports"),
            ("ports", "ports"),
            ("upmbps", "up"),
            ("up", "up"),
            ("downmbps", "down"),
            ("down", "down"),
        ] {
            if !get(key).is_empty() && n.get(target).is_none() {
                n[target] = get(key).into();
            }
        }
    }
    Ok(n)
}

fn transport_with_mode(
    node: &mut Value,
    network: &str,
    path: &str,
    host: &str,
    service: &str,
    mode: &str,
) -> io::Result<()> {
    let lower = network.trim().to_ascii_lowercase();
    let canonical = match lower.as_str() {
        "" | "tcp" | "raw" | "none" => "tcp",
        "ws" | "websocket" => "ws",
        "httpupgrade" => "httpupgrade",
        "grpc" | "gun" => "grpc",
        "h2" | "http2" => "h2",
        "http" => "http",
        "xhttp" | "splithttp" => "xhttp",
        "kcp" | "mkcp" => "mkcp",
        "mekya" => "mekya",
        other => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("不支持的传输方式：{other}"),
            ));
        }
    };
    node["network"] = canonical.into();
    let host = host.trim();
    match canonical {
        "ws" | "httpupgrade" => {
            node["ws-opts"] = json!({"path":if path.is_empty(){"/"}else{path}});
            if !host.is_empty() {
                let first_host = host.split(',').next().unwrap_or(host).trim();
                if !first_host.is_empty() {
                    node["ws-opts"]["headers"] = json!({"Host":first_host});
                }
            }
            if canonical == "httpupgrade" {
                node["network"] = "ws".into();
                node["ws-opts"]["v2ray-http-upgrade"] = true.into();
            }
        }
        "grpc" => node["grpc-opts"] = json!({"grpc-service-name":service}),
        "h2" => {
            let mut opts = json!({"path": if path.is_empty() { "/" } else { path }});
            let hosts: Vec<_> = host
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if !hosts.is_empty() {
                opts["host"] = json!(hosts);
            }
            node["h2-opts"] = opts;
        }
        "http" => {
            let mut opts = json!({"path":[if path.is_empty() { "/" } else { path }]});
            let hosts: Vec<_> = host
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if !hosts.is_empty() {
                opts["headers"] = json!({"Host":hosts});
            }
            node["http-opts"] = opts;
        }
        "xhttp" => {
            let mut opts = json!({"path": if path.is_empty() { "/" } else { path }});
            if !host.is_empty() {
                let first_host = host.split(',').next().unwrap_or(host).trim();
                if !first_host.is_empty() {
                    opts["host"] = first_host.into();
                }
            }
            let mode = mode.trim();
            if !mode.is_empty() && !mode.eq_ignore_ascii_case("none") {
                opts["mode"] = mode.into();
            }
            node["xhttp-opts"] = opts;
        }
        _ => {}
    }
    Ok(())
}

pub(crate) fn flush_fake_ip()->io::Result<()>{let tun=TUN.lock().unwrap();let bridge=tun.as_ref().ok_or_else(||io::Error::other("TUN 未启用，未清理映射"))?;bridge.flush_fake_ip()}

pub(crate) fn apply_process_names(names:Vec<String>)->io::Result<()>{
    {let mut previous=PROCESS_NAMES.lock().unwrap();if previous.len()+names.len()>1024{previous.clear()}for name in &names{if !previous.contains(name){previous.push(name.clone());}}}
    if let Some(bridge)=TUN.lock().unwrap().as_mut(){bridge.update_processes(names)?;}Ok(())
}

#[cfg(test)]
mod health_lock_tests {
    use super::*;

    #[test]
    fn mixed_tun_sources_do_not_authorize_inspection_by_destination() {
        TUN_CONNS_CACHE.get_or_init(|| Mutex::new(TunConnectionsCache {
            fetched_at: Instant::now(),
            unsupported_until: None,
            entries: vec![],
            claimed_ids: Default::default(),
        }));
        let entry = |ip: &str| serde_json::json!({
            "metadata": {
                "sourceIP": ip, "sourcePort": "12345", "network": "tcp",
                "host": "preview.example.test", "destinationPort": "443", "process": "sample"
            }
        });
        let entries = [entry("127.0.0.1"), entry("192.0.2.5")];
        let local = match_tun_connection_in(&entries[..1], "preview.example.test", 443, "tcp").unwrap();
        let mixed = match_tun_connection_in(&entries, "preview.example.test", 443, "tcp").unwrap();
        let both_local = [entry("127.0.0.1"), entry("198.18.0.1")];
        let local_multi = match_tun_connection_in(&both_local, "preview.example.test", 443, "tcp").unwrap();
        assert!(local.2);
        assert!(local_multi.2);
        assert!(!mixed.2);
    }

    #[test]
    fn try_lock_briefly_waits_for_short_contention_and_times_out_when_wedged() {
        let mutex = Arc::new(Mutex::new(42u32));
        let hold = Arc::clone(&mutex);
        let guard = hold.lock().unwrap();
        let waiter = std::thread::spawn(move || {
            let acquired = try_lock_briefly(&mutex, Duration::from_millis(400));
            acquired.map(|g| *g)
        });
        std::thread::sleep(Duration::from_millis(60));
        drop(guard);
        assert_eq!(waiter.join().unwrap(), Some(42));

        let stuck = Mutex::new(1u32);
        let _held = stuck.lock().unwrap();
        assert!(try_lock_briefly(&stuck, Duration::from_millis(50)).is_none());
    }

    #[test]
    fn renders_v2rayn_shares_with_exact_transport_tls_and_host_headers() {
        // 1. VLESS gRPC + allowInsecure + packetEncoding (verifies case-insensitive query lookup)
        let vless_grpc = config::Node {
            name: "vless-grpc".into(),
            protocol: "vless".into(),
            host: "198.51.100.1".into(),
            port: 443,
            username: None,
            password: None,
            link: Some("vless://11111111-2222-3333-4444-555555555555@198.51.100.1:443?encryption=none&security=tls&sni=grpc.example.com&type=grpc&serviceName=GunService&allowInsecure=1&packetEncoding=xudp&flow=none#gRPC".into()),
            provider: Some("sub".into()),
            subscription_tag: Some("sub".into()),
        };
        let rendered = render_node(&vless_grpc, Some("198.51.100.1")).unwrap();
        assert_eq!(rendered["network"], "grpc");
        assert_eq!(rendered["grpc-opts"]["grpc-service-name"], "GunService");
        assert_eq!(rendered["skip-cert-verify"], true);
        assert_eq!(rendered["packet-encoding"], "xudp");
        assert!(rendered.get("flow").is_none());
        assert_eq!(rendered["servername"], "grpc.example.com");

        // 2. VLESS XHTTP + REALITY + `type=xhttp`
        let vless_xhttp = config::Node {
            name: "vless-xhttp".into(),
            protocol: "vless".into(),
            host: "xhttp.example.com".into(),
            port: 443,
            username: None,
            password: None,
            link: Some("vless://11111111-2222-3333-4444-555555555555@xhttp.example.com:443?security=reality&pbk=testpubkey&sid=01ab&sni=www.microsoft.com&type=xhttp&path=%2Fsplit&mode=auto#XHTTP".into()),
            provider: Some("sub".into()),
            subscription_tag: Some("sub".into()),
        };
        let rendered_xhttp = render_node(&vless_xhttp, Some("203.0.113.10")).unwrap();
        assert_eq!(rendered_xhttp["network"], "xhttp");
        assert_eq!(rendered_xhttp["xhttp-opts"]["path"], "/split");
        assert_eq!(rendered_xhttp["xhttp-opts"]["mode"], "auto");
        // Preserves domain host before `server` is rewritten to resolved IP!
        assert_eq!(rendered_xhttp["xhttp-opts"]["host"], "www.microsoft.com");
        assert_eq!(rendered_xhttp["server"], "203.0.113.10");

        // 3. VMess WS (port 80 plain WS with empty `host` in JSON, domain in `add`) + VMess TLS with `alpn` & `allowInsecure`
        let vmess_plain_ws_json = r#"{"v":"2","ps":"CF-80","add":"cdn80.example.com","port":"80","id":"11111111-2222-3333-4444-555555555555","aid":"0","net":"ws","type":"none","host":"","path":"/ws","tls":""}"#;
        let vmess_plain_ws = config::Node {
            name: "cf-80".into(),
            protocol: "vmess".into(),
            host: "cdn80.example.com".into(),
            port: 80,
            username: None,
            password: None,
            link: Some(format!("vmess://{}", crate::base64::encode(vmess_plain_ws_json.as_bytes()))),
            provider: Some("sub".into()),
            subscription_tag: Some("sub".into()),
        };
        let rendered_ws80 = render_node(&vmess_plain_ws, Some("104.21.1.2")).unwrap();
        assert_eq!(rendered_ws80["server"], "104.21.1.2");
        assert_eq!(rendered_ws80["ws-opts"]["headers"]["Host"], "cdn80.example.com");

        let vmess_tls_json = r#"{"v":"2","ps":"CF-TLS","add":"104.16.1.1","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","net":"raw","type":"none","host":"sni.example.com","path":"","tls":"tls","sni":"","alpn":"h2,http/1.1","allowInsecure":true}"#;
        let vmess_tls_share = crate::share::parse(&format!(
            "vmess://{}",
            crate::base64::encode(vmess_tls_json.as_bytes())
        ))
        .unwrap();
        let vmess_tls = config::Node {
            name: "cf-tls".into(),
            protocol: "vmess".into(),
            host: vmess_tls_share.host,
            port: vmess_tls_share.port,
            username: None,
            password: None,
            link: Some(vmess_tls_share.link),
            provider: Some("sub".into()),
            subscription_tag: Some("sub".into()),
        };
        let rendered_vmess_tls = render_node(&vmess_tls, Some("104.16.1.1")).unwrap();
        assert_eq!(rendered_vmess_tls["network"], "tcp");
        assert_eq!(rendered_vmess_tls["tls"], true);
        assert_eq!(rendered_vmess_tls["servername"], "sni.example.com");
        assert_eq!(rendered_vmess_tls["alpn"], json!(["h2", "http/1.1"]));
        assert_eq!(rendered_vmess_tls["skip-cert-verify"], true);
    }

    #[test]
    fn chain_transport_requirements_and_remote_hop_resolution() {
        let mk = |name: &str, proto: &str, host: &str, link: &str| config::Node {
            name: name.into(),
            protocol: proto.into(),
            host: host.into(),
            port: 443,
            username: None,
            password: None,
            link: Some(link.into()),
            provider: None,
            subscription_tag: None,
        };
        let vless = mk(
            "vless-front",
            "vless",
            "front.example.com",
            "vless://11111111-2222-3333-4444-555555555555@front.example.com:443?security=tls&type=tcp#vless",
        );
        let http_front = mk(
            "http-front",
            "http",
            "http.example.com",
            &format!(
                "mihomo://{}",
                crate::base64::encode(
                    json!({"type":"http","server":"http.example.com","port":8080}).to_string().as_bytes()
                )
            ),
        );
        let hy2 = mk(
            "hy2-exit",
            "hysteria2",
            "hy2.example.com",
            "hysteria2://secret@hy2.example.com:443/?sni=hy2.example.com#hy2",
        );
        let snell = mk(
            "snell-exit",
            "snell",
            "snell.example.com",
            &format!(
                "mihomo://{}",
                crate::base64::encode(
                    json!({"type":"snell","server":"snell.example.com","port":8443,"psk":"secret","version":4,"udp":true})
                        .to_string()
                        .as_bytes()
                )
            ),
        );
        let wg_front = mk(
            "wg-front",
            "wireguard",
            "wg.example.com",
            &format!(
                "mihomo://{}",
                crate::base64::encode(
                    json!({"type":"wireguard","server":"wg.example.com","port":51820,"ip":"10.0.0.2","private-key":"k","public-key":"p"})
                        .to_string()
                        .as_bytes()
                )
            ),
        );

        // TCP traffic through Hysteria2 exit requires UDP on the front hop.
        assert_eq!(front_network_for_exit(std::slice::from_ref(&hy2), "tcp"), "udp");
        // UDP traffic through VLESS TCP exit only requires TCP on the front hop.
        assert_eq!(front_network_for_exit(std::slice::from_ref(&vless), "udp"), "tcp");
        // UDP traffic through Snell v4 exit requires UDP on the front hop, so HTTP front must fail chain_error.
        assert_eq!(front_network_for_exit(std::slice::from_ref(&snell), "udp"), "udp");
        assert!(chain_error(&[http_front.clone(), snell.clone()], "udp").is_some());
        assert!(chain_error(&[http_front.clone(), hy2.clone()], "tcp").is_some());
        assert!(chain_error(&[vless.clone(), hy2.clone()], "tcp").is_none());

        // TCP exit hops keep their domain name for remote resolution by the front proxy,
        // while QUIC/UDP exit hops (or hops over WireGuard) resolve via loop-free bootstrap DNS.
        let rendered_vless = render_node(&vless, None).unwrap();
        let rendered_hy2 = render_node(&hy2, None).unwrap();
        assert!(!hop_needs_local_ip_resolution(&vless, &vless, &rendered_vless));
        assert!(hop_needs_local_ip_resolution(&vless, &hy2, &rendered_hy2));
        assert!(hop_needs_local_ip_resolution(&wg_front, &vless, &rendered_vless));
    }
}
