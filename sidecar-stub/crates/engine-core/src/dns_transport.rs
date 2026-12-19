//! DNS-only transports. All dials retain the engine's protected egress and
//! explicit outbound choice; TLS verification is never disabled.
use crate::rules_runtime::model::Resolver;
use rustls::{pki_types::ServerName, ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde_json::{json, Value};
use std::{
    cell::Cell,
    collections::BTreeMap,
    io::{self, Read, Write},
    net::{IpAddr, Shutdown, SocketAddr, TcpStream},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::{Duration, Instant},
};
trait Wire: Read + Write + Send {}
impl<T: Read + Write + Send> Wire for T {}
struct Idle {
    decision: Option<crate::config::Decision>,
    wire: Box<dyn Wire>,
    socket: TcpStream,
    at: Instant,
}
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const IDLE_SWEEP_INTERVAL: Duration = Duration::from_secs(1);
const MAX_POOL_KEYS: usize = 128;
#[derive(Default)]
struct Stat {
    name: String,
    server: String,
    outbound: String,
    error_domain: Option<String>,
    error_type: Option<String>,
    queries: u64,
    failures: u64,
    samples: Vec<u64>,
    error: Option<String>,
    warned:Option<Instant>,
}
static POOL: OnceLock<Mutex<BTreeMap<String, Vec<Idle>>>> = OnceLock::new();
static LIVE: OnceLock<Mutex<BTreeMap<u64, TcpStream>>> = OnceLock::new();
static STATS: OnceLock<Mutex<BTreeMap<String, Stat>>> = OnceLock::new();
static NEXT: AtomicU64 = AtomicU64::new(1);
static EPOCH: AtomicU64 = AtomicU64::new(0);
thread_local! {static BOOTSTRAP:Cell<bool>=const{Cell::new(false)};static ENDPOINT:std::cell::RefCell<Option<String>>=const{std::cell::RefCell::new(None)};}
pub fn last_endpoint() -> Option<String> {
    ENDPOINT.with(|v| v.borrow().clone())
}
pub(crate) fn clear_last_endpoint() {
    ENDPOINT.with(|endpoint| *endpoint.borrow_mut() = None);
}
pub fn bootstrapping() -> bool {
    BOOTSTRAP.with(Cell::get)
}
pub fn with_bootstrap<T>(f: impl FnOnce() -> T) -> T {
    struct Reset(bool);
    impl Drop for Reset {
        fn drop(&mut self) {
            BOOTSTRAP.with(|b| b.set(self.0));
        }
    }
    let old = BOOTSTRAP.with(|b| b.replace(true));
    let _r = Reset(old);
    f()
}
fn invalid(e: impl ToString) -> io::Error {
    io::Error::other(e.to_string())
}
fn endpoint(resolver: &Resolver) -> Result<(url::Url, String, u16), String> {
    let url = url::Url::parse(&resolver.url).map_err(|e| e.to_string())?;
    if !matches!(url.scheme(), "udp" | "tcp" | "tls" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err("DNS 上游须为 udp/tcp/tls/https URL，不接受账号或片段".into());
    }
    let host = url.host_str().unwrap().trim_matches(['[', ']']).to_owned();
    let port = url.port().unwrap_or(match url.scheme() {
        "https" => 443,
        "tls" => 853,
        _ => 53,
    });
    if port == 0 {
        return Err("DNS 端口不能为 0".into());
    }
    Ok((url, host, port))
}
pub fn validate(resolver: &Resolver) -> Result<(), String> {
    endpoint(resolver)?;
    if !(250..=15000).contains(&resolver.timeout_ms)
        || resolver.bootstrap.len() > 8
        || resolver
            .bootstrap
            .iter()
            .any(|ip| ip.parse::<IpAddr>().is_err())
        || resolver.outbound.is_empty()
    {
        return Err(format!("{}：超时、引导地址或出站设置无效", resolver.name));
    }
    if !resolver.tls_name.is_empty() {
        ServerName::try_from(resolver.tls_name.clone()).map_err(|_| "TLS 校验名无效")?;
    }
    Ok(())
}
pub(crate) fn endpoint_available(value: &str, ipv6: bool, egress: Option<[bool; 2]>) -> bool {
    let Ok(url) = url::Url::parse(value) else {
        return true;
    };
    let Some(ip) = url.host_str().and_then(|host| host.trim_matches(['[', ']']).parse::<IpAddr>().ok()) else {
        return true;
    };
    address_available(ip, ipv6, egress)
}
fn address_available(ip: IpAddr, ipv6: bool, egress: Option<[bool; 2]>) -> bool {
    ip.is_loopback()
        || (ip.is_ipv4() || ipv6) && egress.is_none_or(|families| families[usize::from(ip.is_ipv6())])
}
fn tls(doh: bool) -> Arc<ClientConfig> {
    static TLS: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    let config = TLS
        .get_or_init(|| {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let mut config = ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
            Arc::new(config)
        })
        .clone();
    if doh {
        config
    } else {
        let mut dot = (*config).clone();
        dot.alpn_protocols.clear();
        Arc::new(dot)
    }
}
pub fn flush() {
    EPOCH.fetch_add(1, Ordering::AcqRel);
    if let Some(p) = POOL.get() {
        p.lock().unwrap().clear();
    }
    if let Some(live) = LIVE.get() {
        for socket in live.lock().unwrap().values() {
            let _ = socket.shutdown(Shutdown::Both);
        }
    }
}

fn expire_idle(pool: &mut BTreeMap<String, Vec<Idle>>) {
    pool.retain(|_, connections| {
        connections.retain(|entry| entry.at.elapsed() < IDLE_TIMEOUT);
        !connections.is_empty()
    });
}

pub(crate) fn start_idle_reaper(shutdown: crate::runtime::Shutdown) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        while !shutdown.wait(IDLE_SWEEP_INTERVAL) {
            if let Some(pool) = POOL.get() {
                expire_idle(&mut pool.lock().unwrap());
            }
        }
    })
}

#[cfg(test)]
#[test]
fn expired_idle_socket_is_closed_without_a_cache_lookup() {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let socket = TcpStream::connect(address).unwrap();
    let (mut peer, _) = listener.accept().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let fresh_socket = TcpStream::connect(address).unwrap();
    let _fresh_peer = listener.accept().unwrap();
    let mut pool = BTreeMap::from([
        ("expired".to_owned(), vec![Idle {
            decision: None,
            wire: Box::new(socket.try_clone().unwrap()),
            socket,
            at: Instant::now() - IDLE_TIMEOUT,
        }]),
        ("fresh".to_owned(), vec![Idle {
            decision: None,
            wire: Box::new(fresh_socket.try_clone().unwrap()),
            socket: fresh_socket,
            at: Instant::now(),
        }]),
    ]);
    expire_idle(&mut pool);
    assert!(!pool.contains_key("expired"));
    assert_eq!(pool["fresh"].len(), 1);
    assert_eq!(peer.read(&mut [0]).unwrap(), 0);
}

pub fn epoch() -> u64 {
    EPOCH.load(Ordering::Acquire)
}
pub fn route_key(pool: &str) -> String {
    let snapshot = crate::rules_runtime::current();
    let Some(pool) = snapshot.document.pools.iter().find(|p| p.id == pool) else {
        return "legacy".into();
    };
    let mut ids = pool.members.clone();
    let mut cursor = pool;
    for _ in 0..3 {
        let Some(next) = snapshot.document.pools.iter().find(|p| p.id == cursor.failover) else { break; };
        ids.extend(next.members.iter().cloned()); cursor = next;
    }
    let targets = ids
        .iter()
        .filter_map(|id| snapshot.document.resolvers.iter().find(|r| &r.id == id))
        .map(|resolver| {
            if resolver.outbound == "direct" {
                return "direct".to_string();
            }
            crate::config::infrastructure_decision(
                &resolver.outbound,
                if resolver.url.starts_with("udp:") {
                    "udp"
                } else {
                    "tcp"
                },
                false,
            )
            .map(|d| format!("{:?}", d.target))
            .unwrap_or_else(|_| "unavailable".into())
        })
        .collect::<Vec<_>>();
    crate::sha256::hex(targets.join("|").as_bytes())
}
pub fn refresh_network() {
    static LAST: Mutex<Option<(std::time::SystemTime, String)>> = Mutex::new(None);
    let now = std::time::SystemTime::now();
    let mut last = LAST.lock().unwrap();
    if last.as_ref().is_some_and(|(at, _)| {
        now.duration_since(*at)
            .is_ok_and(|d| d < Duration::from_secs(5))
    }) {
        return;
    }
    let value = crate::platform::lan::addresses()
        .ok()
        .and_then(|addresses| serde_json::to_string(&addresses).ok())
        .unwrap_or_default();
    let changed = last.as_ref().is_some_and(|(at, old)| {
        *old != value
            || now
                .duration_since(*at)
                .map_or(true, |d| d > Duration::from_secs(12))
    });
    *last = Some((now, value));
    drop(last);
    if changed {
        crate::dns::flush();
        crate::compat::queue_hot_apply();
    }
    #[cfg(windows)]
    refresh_windows_dns_servers();
}

#[cfg(windows)]
fn refresh_windows_dns_servers() {
    use std::sync::atomic::AtomicU64;

    static FLUSHED_REVISION: AtomicU64 = AtomicU64::new(0);
    let (revision, _) = crate::platform::local_dns::snapshot();
    if revision == FLUSHED_REVISION.load(Ordering::Relaxed) {
        return;
    }
    // A core cache hit can bypass the Rust forwarder and its revisioned cache.
    match crate::compat::flush_tun_dns() {
        Ok(()) => FLUSHED_REVISION.store(revision, Ordering::Relaxed),
        Err(error) => crate::logs::warn(
            "engine::dns",
            "系统 DNS 服务器变更后未能清理协议内核的 DNS 缓存。",
            Some(crate::logs::fields(&[("error", &error.to_string())])),
        ),
    }
}
pub fn statistics() -> Value {
    let stats = STATS.get_or_init(Default::default).lock().unwrap();
    json!({"scope":"Rust upstream exchanges","endpoints":stats.iter().map(|(id,s)|{
        let mut samples=s.samples.clone();samples.sort_unstable();let quantile=|p:usize|samples.get(samples.len().saturating_sub(1)*p/100).copied();
        json!({"id":id,"name":s.name,"server":s.server,"outbound":s.outbound,"queries":s.queries,"failures":s.failures,"p50_ms":quantile(50),"p95_ms":quantile(95),"last_error":s.error,"last_error_domain":s.error_domain,"last_error_type":s.error_type})
    }).collect::<Vec<_>>()})
}
pub fn exchange_pool(id: &str, query: &[u8]) -> io::Result<Vec<u8>> {
    let budget = crate::io_budget::Budget::new(Duration::from_secs(10));
    let _scope = budget.enter();
    let snapshot = crate::rules_runtime::current();
    let mut id = id;
    let mut visited = std::collections::HashSet::new();
    loop {
        budget.remaining()?;
        if !visited.insert(id) || visited.len() > 4 { return Err(invalid("DNS 故障回退循环")); }
        let pool = snapshot.document.pools.iter().find(|p| p.id == id)
            .ok_or_else(|| invalid("解析池不存在"))?;
        match exchange_pool_once(pool, &snapshot.document, query) {
            Ok(reply) => return Ok(reply),
            Err(error) if pool.failover.is_empty() => return Err(error),
            Err(_) => id = &pool.failover,
        }
    }
}
fn exchange_pool_once(pool: &crate::rules_runtime::model::Pool, document: &crate::rules_runtime::model::Document, query: &[u8]) -> io::Result<Vec<u8>> {
    let ipv6 = crate::dns_settings::current()?.ipv6_enabled;
    let direct_egress = crate::platform::managed::egress_families();
    let members = pool
        .members
        .iter()
        .filter_map(|id| {
            document
                .resolvers
                .iter()
                .find(|r| &r.id == id)
                .cloned()
        })
        .filter(|resolver| {
            // A proxy can carry the DNS request over a different address family.
            let egress = if resolver.outbound == "direct" { direct_egress } else { None };
            endpoint_available(&resolver.url, ipv6, egress)
        })
        .collect::<Vec<_>>();
    let mut last = invalid("没有可用 DNS 上游");
    if pool.strategy == "race" {
        static ACTIVE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let budget = crate::io_budget::Budget::new(Duration::from_secs(10));
        let (tx, rx) = std::sync::mpsc::channel();
        let mut count = 0;
        for resolver in members.iter().take(8) {
            if !crate::admission::reserve(&ACTIVE,64) { last=invalid("DNS 并发查询已达上限");break; }
            let tx = tx.clone();
            let query = query.to_vec();
            let mut resolver = resolver.clone();
            resolver.timeout_ms = resolver.timeout_ms.min(10000);
            let worker_budget = budget.clone();
            let spawned = std::thread::Builder::new().name("dns-race".into()).spawn(move || {
                struct Permit;impl Drop for Permit {fn drop(&mut self){ACTIVE.fetch_sub(1,Ordering::AcqRel);}}let _permit=Permit;
                let _scope = worker_budget.enter();
                let result = exchange(&resolver, &query).map(|wire| (resolver.id, wire));
                let _ = tx.send(result);
            });
            if let Err(e)=spawned { ACTIVE.fetch_sub(1,Ordering::AcqRel);last=e;break; }
            count += 1;
        }
        drop(tx);
        for _ in 0..count {
            let left=match budget.remaining(){Ok(left)=>left,Err(error)=>{budget.cancel();return Err(error)}};
            let result = match rx.recv_timeout(left) {Ok(result)=>result,Err(_)=>{budget.cancel();return Err(io::Error::new(io::ErrorKind::TimedOut,"DNS 竞速查询超时"));}};
            match result {
                Ok((id, reply)) => {
                    budget.cancel();
                    ENDPOINT.with(|v| *v.borrow_mut() = Some(id));
                    return Ok(reply);
                }
                Err(e) => last = e,
            }
        }
        budget.cancel();
    } else {
        let budget = Instant::now();
        let single_member = members.len() == 1;
        for mut resolver in members {
            let left = 10000u64.saturating_sub(budget.elapsed().as_millis() as u64);
            if left < 250 {
                break;
            }
            if single_member
                && resolver.outbound != "direct"
                && resolver.url.starts_with("https://")
            {
                resolver.timeout_ms = resolver.timeout_ms.max(7000).min(left);
            } else {
                resolver.timeout_ms = resolver.timeout_ms.min(left);
            }
            match exchange(&resolver, query) {
                Ok(reply) => {
                    ENDPOINT.with(|v| *v.borrow_mut() = Some(resolver.id));
                    return Ok(reply);
                }
                Err(e) => last = e,
            }
        }
    }
    Err(last)
}
pub fn exchange(resolver: &Resolver, query: &[u8]) -> io::Result<Vec<u8>> {
    exchange_at(resolver, query, None, true)
}
pub(crate) fn exchange_legacy(resolver: &Resolver, query: &[u8]) -> io::Result<Vec<u8>> {
    // Legacy response rules still receive the original DNS response codes.
    exchange_at(resolver, query, None, false)
}
pub(crate) fn exchange_local(
    resolver: &Resolver,
    query: &[u8],
    server: SocketAddr,
) -> io::Result<Vec<u8>> {
    exchange_at(resolver, query, Some(server), true)
}
fn exchange_at(
    resolver: &Resolver,
    query: &[u8],
    local_server: Option<SocketAddr>,
    reject_dns_errors: bool,
) -> io::Result<Vec<u8>> {
    let budget=crate::io_budget::Budget::new(Duration::from_millis(resolver.timeout_ms));
    let _scope=budget.enter();
    let started = Instant::now();
    let question = crate::dns::read_name(query,12).ok().and_then(|(name,end)| {
        let kind=u16::from_be_bytes(query.get(end..end+2)?.try_into().ok()?);
        Some((name.trim_end_matches('.').to_owned(),match kind {1=>"A".into(),28=>"AAAA".into(),_=>format!("TYPE{kind}")}))
    });
    // Keep URL queries/paths out of diagnostics: custom DoH URLs can contain tokens.
    let server=endpoint(resolver).map(|(url,_,port)|format!("{}://{}:{port}",url.scheme(),url.host().unwrap())).unwrap_or_default();
    let result = with_bootstrap(|| {
        let first = once_retry(resolver, query, local_server, true);
        // A failed encrypted proxy path already feeds back its chosen node.
        // Allow one fresh selection within the original endpoint time budget.
        let retryable = first.as_ref().err().is_some_and(|e| matches!(e.kind(),
            io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset |
            io::ErrorKind::ConnectionAborted | io::ErrorKind::BrokenPipe |
            io::ErrorKind::NotConnected));
        let left = resolver.timeout_ms.saturating_sub(started.elapsed().as_millis() as u64);
        if retryable && resolver.outbound != "direct" && left >= 1500 {
            let mut next = resolver.clone(); next.timeout_ms = left;
            once_retry(&next, query, local_server, true)
        } else { first }
    }).and_then(|reply| {
        if reject_dns_errors && reply.get(3).is_some_and(|flags|!matches!(flags&15,0|3)) {
            let code=reply[3]&15;
            let label=match code {1=>"FORMERR",2=>"SERVFAIL",4=>"NOTIMP",5=>"REFUSED",_=>"DNS_ERROR"};
            return Err(invalid(format!("DNS 返回 {label}（RCODE {code}）")));
        }
        Ok(reply)
    }).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!(
                "{} {}：{}（{}，{}）查询失败：{error}",
                question.as_ref().map_or("未知域名",|q|q.0.as_str()),question.as_ref().map_or("",|q|q.1.as_str()),resolver.name,server,resolver.outbound
            ),
        )
    });
    if crate::io_budget::cancelled(){return result;}
    let mut all = STATS.get_or_init(Default::default).lock().unwrap();
    if all.len() >= 256 && !all.contains_key(&resolver.id) {
        all.pop_first();
    }
    let stats = all.entry(resolver.id.clone()).or_default();
    stats.name = resolver.name.clone();
    stats.server = server;
    stats.outbound = resolver.outbound.clone();
    stats.queries += 1;
    let mut warning=None;
    if let Err(e) = &result {
        if stats.warned.is_none_or(|at|at.elapsed()>=Duration::from_secs(30)){
            stats.warned=Some(Instant::now());
            warning=Some(crate::logs::fields(&[("resolver_id",&resolver.id),("server",&stats.server),("outbound",&resolver.outbound),("domain",question.as_ref().map_or("",|q|q.0.as_str())),("query_type",question.as_ref().map_or("",|q|q.1.as_str())),("kind",&format!("{:?}",e.kind())),("elapsed_ms",&started.elapsed().as_millis().to_string())]));
        }
        stats.failures += 1;
        stats.error = Some(e.to_string());
        stats.error_domain=question.as_ref().map(|q|q.0.clone());
        stats.error_type=question.as_ref().map(|q|q.1.clone());
    } else {
        stats.error = None;
        stats.error_domain=None;
        stats.error_type=None;
        stats.samples.push(started.elapsed().as_millis() as u64);
        if stats.samples.len() > 256 {
            stats.samples.remove(0);
        }
    }
    drop(all);
    if let Some(fields)=warning{crate::logs::warn("engine::dns","DNS 上游查询失败。",Some(fields));}
    result
}
fn addresses(resolver: &Resolver, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    let ips = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![ip]
    } else if !resolver.bootstrap.is_empty() {
        resolver
            .bootstrap
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect()
    } else {
        crate::dns::bootstrap_resolve(host)?
    };
    let ipv6 = crate::dns_settings::current()?.ipv6_enabled;
    let egress = if resolver.outbound == "direct" {
        crate::platform::managed::egress_families()
    } else {
        None
    };
    Ok(ips
        .into_iter()
        .filter(|ip| address_available(*ip, ipv6, egress))
        .map(|ip| SocketAddr::new(ip, port))
        .collect())
}
fn connect(
    resolver: &Resolver,
    host: &str,
    port: u16,
    local_server: Option<SocketAddr>,
    decision: Option<&crate::config::Decision>,
) -> io::Result<TcpStream> {
    let mut last = invalid("DNS 服务器无可用地址");
    let timeout = crate::io_budget::remaining(Duration::from_millis(resolver.timeout_ms))?;
    let Some(decision) = decision else {
        if let Some(server) = local_server {
            // A scoped link-local address already selects the LAN interface.
            let socket = if scoped_link_local(&server) {
                TcpStream::connect_timeout(&server, timeout)?
            } else {
                crate::platform::current().connect_tcp(server, timeout)?
            };
            return Ok(socket);
        }
        let candidates = addresses(resolver, host, port)?;
        let remaining = crate::io_budget::remaining(timeout)?;
        return crate::dial::connect(candidates, remaining);
    };
    for address in addresses(resolver, host, port)? {
        crate::io_budget::remaining(timeout)?;
        let result =
            crate::config::connect_infrastructure(decision, &address.ip().to_string(), port);
        match result {
            Ok(socket) => {
                socket.set_read_timeout(Some(timeout))?;
                socket.set_write_timeout(Some(timeout))?;
                socket.set_nodelay(true)?;
                return Ok(socket);
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}
fn scoped_link_local(address: &SocketAddr) -> bool {
    matches!(address, SocketAddr::V6(ip) if ip.ip().is_unicast_link_local() && ip.scope_id() != 0)
}
fn direct_udp(address: SocketAddr, query: &[u8], timeout: Duration) -> io::Result<Vec<u8>> {
    let budget = crate::io_budget::Budget::new(timeout);
    let _scope = budget.enter();
    let local = if address.is_ipv6() {
        SocketAddr::from(([0u16; 8], 0))
    } else {
        SocketAddr::from(([0u8; 4], 0))
    };
    let open_and_send = || -> io::Result<std::net::UdpSocket> {
        let socket = if scoped_link_local(&address) {
            std::net::UdpSocket::bind(local)
        } else {
            crate::platform::current().bind_udp_for(local, Some(address))
        }?;
        socket.connect(address)?;
        socket.send(query)?;
        Ok(socket)
    };
    let socket = match open_and_send() {
        Ok(sock) => sock,
        Err(err) => {
            #[cfg(target_os = "macos")]
            if err.raw_os_error() == Some(libc::EHOSTUNREACH)
                && crate::platform::lan::is_lan_ip(address.ip())
                && budget.remaining().is_ok_and(|r| r >= Duration::from_millis(200))
            {
                std::thread::sleep(Duration::from_millis(120));
                open_and_send()?
            } else {
                return Err(err);
            }
            #[cfg(not(target_os = "macos"))]
            return Err(err);
        }
    };
    let mut reply = vec![0; 65535];
    let count = crate::io_budget::recv_udp(&socket, &mut reply)?;
    reply.truncate(count);
    crate::dns::validate_wire(query, &reply)?;
    Ok(reply)
}

fn once_retry(
    resolver: &Resolver,
    query: &[u8],
    local_server: Option<SocketAddr>,
    retry: bool,
) -> io::Result<Vec<u8>> {
    if query.len() < 12 || query.len() > 65535 {
        return Err(invalid("DNS 查询大小无效"));
    }
    let (url, host, port) = endpoint(resolver).map_err(invalid)?;
    if url.scheme() == "udp" {
        let mut last = invalid("UDP DNS 无可用地址");
        let candidates = match local_server {
            Some(server) => vec![server],
            None => addresses(resolver, &host, port)?,
        };
        let candidate_count = candidates.len();
        for (index, address) in candidates.into_iter().enumerate() {
            if resolver.outbound != "direct" {
                let decision = match crate::config::infrastructure_decision(
                    &resolver.outbound,
                    "udp",
                    true,
                ) {
                    Ok(decision) => decision,
                    Err(e) => {
                        last = e;
                        continue;
                    }
                };
                let mut opened = false;
                let attempt = (|| -> io::Result<Vec<u8>> {
                    let relay =
                        crate::compat::Datagram::open(&decision, &address.ip().to_string(), port)?;
                    opened = true;
                    relay.send(query)?;
                    let mut reply = vec![0; 65535];
                    let wait = Instant::now();
                    let (n, _, _) = loop {
                        match relay.recv(&mut reply) {
                            Ok(value) => break value,
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                crate::io_budget::remaining(Duration::from_millis(resolver.timeout_ms))?;
                                if wait.elapsed() >= Duration::from_millis(resolver.timeout_ms) {
                                    return Err(io::Error::new(
                                        io::ErrorKind::TimedOut,
                                        "代理 UDP DNS 查询超时",
                                    ));
                                }
                                std::thread::sleep(Duration::from_millis(5));
                            }
                            Err(e) => return Err(e),
                        }
                    };
                    reply.truncate(n);
                    crate::dns::validate_wire(query, &reply)?;
                    Ok(reply)
                })();
                match attempt {
                    Ok(reply) => {
                        crate::config::infrastructure_success_for(&decision, "udp");
                        if reply[2] & 2 != 0 {
                            let mut tcp = resolver.clone();
                            let mut tcp_url = url.clone();
                            let _ = tcp_url.set_scheme("tcp");
                            tcp.url = tcp_url.into();
                            match once_retry(&tcp, query, Some(address), true) {
                                Ok(reply) => return Ok(reply),
                                Err(error) => last = error,
                            }
                        } else {
                            return Ok(reply);
                        }
                    }
                    Err(e) => {
                        if opened && !crate::io_budget::cancelled() {
                            crate::config::infrastructure_failure_for(&decision, Some(&host), "udp", &e);
                        }
                        last = e;
                    }
                }
                continue;
            }
            // Leave time for another address if the first one drops packets.
            let remaining = crate::io_budget::remaining(Duration::from_millis(resolver.timeout_ms))?;
            let candidates_left = u32::try_from(candidate_count - index).unwrap_or(u32::MAX);
            match direct_udp(address, query, remaining / candidates_left) {
                Ok(reply) => {
                    if reply[2] & 2 != 0 {
                        let mut tcp = resolver.clone();
                        let mut tcp_url = url.clone();
                        let _ = tcp_url.set_scheme("tcp");
                        tcp.url = tcp_url.into();
                        match once_retry(&tcp, query, Some(address), true) {
                            Ok(reply) => return Ok(reply),
                            Err(error) => last = error,
                        }
                    } else {
                        return Ok(reply);
                    }
                }
                Err(e) => last = e,
            }
        }
        return Err(last);
    }
    let generation = crate::config::generation();
    let epoch = epoch();
    let decision = (resolver.outbound != "direct")
        .then(|| crate::config::infrastructure_decision(&resolver.outbound, "tcp", true))
        .transpose()?;
    let egress = decision.as_ref().map_or_else(
        || "direct".to_owned(),
        |d| crate::sha256::hex(format!("{:?}", d.target).as_bytes()),
    );
    let key = format!(
        "{}|{}|{epoch}|{egress}|{local_server:?}",
        serde_json::to_string(resolver).map_err(invalid)?,
        generation
    );
    let cached = {
        let mut pool = POOL.get_or_init(Default::default).lock().unwrap();
        pool.get_mut(&key).and_then(|list| {
            list.retain(|entry| entry.at.elapsed() < IDLE_TIMEOUT);
            list.pop()
        })
    };
    let reused = cached.is_some();
    let (mut wire, socket, decision) = if let Some(idle) = cached {
        (idle.wire, idle.socket, idle.decision)
    } else {
        let socket = connect(resolver, &host, port, local_server, decision.as_ref())?;
        let monitor = socket.try_clone()?;
        let wire = if matches!(url.scheme(), "https" | "tls") {
            let name = if resolver.tls_name.is_empty() {
                host.clone()
            } else {
                resolver.tls_name.clone()
            };
            let connection = ClientConnection::new(
                tls(url.scheme() == "https"),
                ServerName::try_from(name).map_err(invalid)?,
            )
            .map_err(invalid)?;
            Box::new(StreamOwned::new(connection, crate::io_budget::Stream(socket))) as Box<dyn Wire>
        } else {
            Box::new(crate::io_budget::Stream(socket)) as Box<dyn Wire>
        };
        (wire, monitor, decision)
    };
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    LIVE.get_or_init(Default::default)
        .lock()
        .unwrap()
        .insert(id, socket.try_clone()?);
    struct Active(u64);
    impl Drop for Active {
        fn drop(&mut self) {
            LIVE.get().unwrap().lock().unwrap().remove(&self.0);
        }
    }
    let _active = Active(id);
    let exchanged = (|| {
        let (reply, reusable) = if url.scheme() == "https" {
            let mut path = url.path().to_owned();
            if path.is_empty() {
                path.push('/')
            }
            if let Some(query) = url.query() {
                path.push('?');
                path.push_str(query);
            }
            let host_header = if host.contains(':') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            };
            write!(wire,"POST {path} HTTP/1.1\r\nHost: {host_header}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nAccept-Encoding: identity\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",query.len())?;
            wire.write_all(query)?;
            wire.flush()?;
            read_http(wire.as_mut())?
        } else {
            wire.write_all(&(query.len() as u16).to_be_bytes())?;
            wire.write_all(query)?;
            wire.flush()?;
            let mut size = [0; 2];
            wire.read_exact(&mut size)?;
            let n = u16::from_be_bytes(size) as usize;
            if n < 12 {
                return Err(invalid("DNS 回应过短"));
            }
            let mut reply = vec![0; n];
            wire.read_exact(&mut reply)?;
            (reply, true)
        };
        crate::dns::validate_wire(query, &reply)?;
        Ok::<_, io::Error>((reply, reusable))
    })();
    let (reply, reusable) = match exchanged {
        Ok(value) => value,
        Err(_e) if reused && retry => {
            let _ = socket.shutdown(Shutdown::Both);
            drop(wire);
            drop(socket);
            drop(_active);
            return once_retry(resolver, query, local_server, false);
        }
        Err(e) => {
            if !crate::io_budget::cancelled() {
                if let Some(decision) = &decision {
                    crate::config::infrastructure_failure_for(decision, Some(&host), "tcp", &e);
                }
            }
            return Err(e);
        },
    };
    if let Some(decision) = &decision {
        crate::config::infrastructure_success_for(decision, "tcp");
    }
    if reusable && generation == crate::config::generation() {
        let mut pool = POOL.get().unwrap().lock().unwrap();
        if epoch == self::epoch() && !crate::runtime::stopping() {
            if pool.len() >= MAX_POOL_KEYS && !pool.contains_key(&key) {
                expire_idle(&mut pool);
            }
            if pool.len() < MAX_POOL_KEYS || pool.contains_key(&key) {
                let list = pool.entry(key).or_default();
                if list.len() < 4 {
                    list.push(Idle {
                        decision,
                        wire,
                        socket,
                        at: Instant::now(),
                    });
                }
            }
        }
    }
    Ok(reply)
}
fn line(reader: &mut dyn Wire, limit: usize) -> io::Result<String> {
    let mut text = Vec::new();
    let mut b = [0];
    while text.len() < limit {
        reader.read_exact(&mut b)?;
        text.push(b[0]);
        if text.ends_with(b"\r\n") {
            return String::from_utf8(text).map_err(invalid);
        }
    }
    Err(invalid("DoH 响应头过长"))
}
fn read_http(reader: &mut dyn Wire) -> io::Result<(Vec<u8>, bool)> {
    let status = line(reader, 1024)?;
    if status.split_whitespace().nth(1) != Some("200") {
        return Err(invalid(format!("DoH HTTP 状态：{}", status.trim())));
    }
    let mut size = None;
    let mut chunked = false;
    let mut reusable = status.starts_with("HTTP/1.1 ");
    let mut bytes = 0;
    let mut content_type = false;
    loop {
        let header = line(reader, 16 * 1024)?;
        bytes += header.len();
        if bytes > 16 * 1024 {
            return Err(invalid("DoH 头超限"));
        }
        if header == "\r\n" {
            break;
        }
        let (name, value) = header
            .split_once(':')
            .ok_or_else(|| invalid("DoH 响应头无效"))?;
        let value = value.trim();
        match name.to_ascii_lowercase().as_str() {
            "content-length" => {
                let n = value.parse::<usize>().map_err(invalid)?;
                if size.replace(n).is_some() || n > 65535 {
                    return Err(invalid("DoH 长度无效"));
                }
            }
            "content-type" => {
                content_type = value
                    .split(';')
                    .next()
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/dns-message"))
            }
            "transfer-encoding" => {
                if !value.eq_ignore_ascii_case("chunked") {
                    return Err(invalid("DoH 编码不受支持"));
                }
                chunked = true
            }
            "content-encoding" if !value.eq_ignore_ascii_case("identity") => {
                return Err(invalid("DoH 压缩编码未请求"))
            }
            "connection" if value.eq_ignore_ascii_case("close") => reusable = false,
            _ => {}
        }
    }
    if !content_type || chunked && size.is_some() {
        return Err(invalid("DoH 响应类型或长度冲突"));
    }
    let mut reply = Vec::new();
    if chunked {
        loop {
            let header = line(reader, 128)?;
            let size = usize::from_str_radix(header.trim().split(';').next().unwrap_or(""), 16)
                .map_err(invalid)?;
            if size == 0 {
                let mut trailers = 0;
                loop {
                    let trailer = line(reader, 4096)?;
                    trailers += trailer.len();
                    if trailers > 4096 {
                        return Err(invalid("DoH trailer 超限"));
                    }
                    if trailer == "\r\n" {
                        break;
                    }
                }
                break;
            }
            if size > 65535usize.saturating_sub(reply.len()) {
                return Err(invalid("DoH 数据超限"));
            }
            let start = reply.len();
            reply.resize(start + size, 0);
            reader.read_exact(&mut reply[start..])?;
            let mut crlf = [0; 2];
            reader.read_exact(&mut crlf)?;
            if crlf != *b"\r\n" {
                return Err(invalid("DoH chunk 无效"));
            }
        }
    } else {
        let size = size.ok_or_else(|| invalid("DoH 缺少长度，不能安全复用连接"))?;
        reply.resize(size, 0);
        reader.read_exact(&mut reply)?;
    }
    Ok((reply, reusable))
}
