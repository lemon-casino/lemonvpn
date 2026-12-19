//! macOS TUN broker: root LaunchDaemon, a root-owned Unix domain socket,
//! peer-euid validation, fixed config and an owned process group that ends
//! when the engine exits. The wire protocol matches the Windows pipe broker.
use crate::service_install::{lock_installation, StagedFiles};
use serde_json::{json, Value};
use std::{
    fs,
    io::{self, Read, Write},
    os::unix::{fs::PermissionsExt, io::AsRawFd, net::UnixListener},
    path::{Path, PathBuf},
    process::Command,
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex, OnceLock,
    },
    thread,
    time::{Duration, Instant},
};
use std::os::unix::net::UnixStream;

const NAME: &str = "org.lemonvpn.tun";
const PLIST: &str = "/Library/LaunchDaemons/org.lemonvpn.tun.plist";
const SOCKET: &str = "/var/run/lemonvpn-tun.sock";
const PRODUCT: &str = "/Library/Application Support/LemonVPN";
const SERVICE_DIR: &str = "/Library/Application Support/LemonVPN/Service";
const SOL_LOCAL: i32 = 0;
const LOCAL_PEERPID: i32 = 0x0002;

static STOP: AtomicBool = AtomicBool::new(false);
static SESSION: Mutex<Option<Session>> = Mutex::new(None);
struct Session {
    pid: u32,
    process: Option<crate::managed::CoreProcess>,
    config: Value,
    // Drop capture before its egress routes.
    egress: Option<crate::egress::Egress>,
    retry_at: Instant,
    recovering: Option<String>,
    next_health: Instant,
    health_failures: u8,
}
impl Session {
    fn process(&self) -> io::Result<&crate::managed::CoreProcess> {
        self.process.as_ref().ok_or_else(|| err("TUN 内核恢复中"))
    }
}
fn err(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

extern "C" {
    fn geteuid() -> u32;
    fn getpeereid(socket: i32, uid: *mut u32, gid: *mut u32) -> i32;
    fn getsockopt(
        socket: i32,
        level: i32,
        name: i32,
        value: *mut core::ffi::c_void,
        length: *mut u32,
    ) -> i32;
    fn kill(pid: i32, signal: i32) -> i32;
    fn chown(path: *const core::ffi::c_char, owner: u32, group: u32) -> i32;
    fn signal(signum: i32, handler: usize) -> usize;
}

/// launchd terminates the daemon with SIGTERM on bootout/uninstall/reinstall.
/// The default disposition would skip the process teardown and orphan the
/// owned core, so every caught signal only flips the stop flag.
extern "C" fn stop_requested(_: i32) {
    STOP.store(true, Ordering::Relaxed);
}

pub fn is_elevated() -> bool {
    unsafe { geteuid() == 0 }
}
pub fn current_uid() -> io::Result<u32> {
    let uid = unsafe { geteuid() };
    (uid != 0)
        .then_some(uid)
        .ok_or_else(|| err("当前进程不应以 root 运行"))
}

/// The service binary shipped next to the engine: `Contents/MacOS/lemonvpn-*`
/// resolves to `Contents/Resources/lemonvpn-service` inside a .app bundle.
fn bundled_service_path() -> Option<PathBuf> {
    crate::managed::resource_path("lemonvpn-service")
}

pub fn installed() -> bool {
    Path::new(PLIST).is_file() && Path::new(SERVICE_DIR).join("lemonvpn-service").is_file()
}

/// Compare files only: detecting an obsolete service must not start it or
/// contact its old IPC implementation while the user is using the client.
pub fn update_required() -> bool {
    use sha2::{Digest, Sha256};
    use std::time::SystemTime;
    static EXPECTED: OnceLock<Option<[u8; 32]>> = OnceLock::new();
    static CACHED: Mutex<Option<(SystemTime, u64, bool)>> = Mutex::new(None);
    if !installed() {
        return false;
    }
    let expected = EXPECTED.get_or_init(|| {
        bundled_service_path().and_then(|file| fs::read(file).ok()).map(|bytes| Sha256::digest(bytes).into())
    });
    let Some(expected) = expected else {
        return true;
    };
    let path = Path::new(SERVICE_DIR).join("lemonvpn-service");
    let Ok(metadata) = fs::metadata(&path) else {
        return true;
    };
    let Ok(modified) = metadata.modified() else {
        return true;
    };
    let mut cached = CACHED.lock().unwrap();
    if let Some((time, size, required)) = *cached {
        if time == modified && size == metadata.len() {
            return required;
        }
    }
    let required = fs::read(&path)
        .map(|bytes| <[u8; 32]>::from(Sha256::digest(bytes)) != *expected)
        .unwrap_or(true);
    *cached = Some((modified, metadata.len(), required));
    required
}

/// Bounded reads/writes on the socket: timeouts only gate each chunk, the
/// deadline decides when the whole transfer has failed.
fn transfer(
    stream: &mut UnixStream,
    bytes: &mut [u8],
    write: bool,
    deadline: Instant,
) -> io::Result<()> {
    let mut offset = 0;
    while offset < bytes.len() {
        if Instant::now() >= deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "TUN 服务通信超时"));
        }
        let step = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(500));
        stream.set_read_timeout(Some(step))?;
        stream.set_write_timeout(Some(step))?;
        let result = if write {
            stream.write(&bytes[offset..])
        } else {
            stream.read(&mut bytes[offset..])
        };
        match result {
            Ok(0) => {
                return Err(io::Error::new(
                    if write {
                        io::ErrorKind::WriteZero
                    } else {
                        io::ErrorKind::UnexpectedEof
                    },
                    if write {
                        "TUN 服务写入未完成"
                    } else {
                        "TUN 服务响应提前结束"
                    },
                ))
            }
            Ok(n) => offset += n,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
fn send(stream: &mut UnixStream, value: &Value, deadline: Instant) -> io::Result<()> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > 128 * 1024 {
        return Err(err("服务消息过大"));
    }
    let mut frame = (bytes.len() as u32).to_le_bytes().to_vec();
    frame.extend(bytes);
    transfer(stream, &mut frame, true, deadline)
}
fn receive(stream: &mut UnixStream, deadline: Instant) -> io::Result<Value> {
    let mut len = [0; 4];
    transfer(stream, &mut len, false, deadline)?;
    let length = u32::from_le_bytes(len) as usize;
    if length > 128 * 1024 {
        return Err(err("服务消息过大"));
    }
    let mut bytes = vec![0; length];
    transfer(stream, &mut bytes, false, deadline)?;
    serde_json::from_slice(&bytes).map_err(|_| err("服务消息无效"))
}

pub fn request(value: &Value) -> io::Result<Value> {
    if update_required() {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "TUN 服务需要更新，请在 TUN 模式内点击修复服务并完成管理员授权",
        ));
    }
    let deadline = Instant::now() + Duration::from_secs(18);
    let mut stream = loop {
        match UnixStream::connect(SOCKET) {
            Ok(stream) => break stream,
            Err(e)
                if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused)
                    && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(30))
            }
            Err(e) => return Err(e),
        }
    };
    let mut uid = u32::MAX;
    let mut gid = u32::MAX;
    if unsafe { getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if uid != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "TUN 服务端身份异常",
        ));
    }
    send(&mut stream, value, deadline)?;
    let response = receive(&mut stream, deadline)?;
    let mut ack = [1];
    let _ = transfer(&mut stream, &mut ack, true, deadline);
    if response.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err(err(response
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("TUN 服务请求失败")));
    }
    Ok(response)
}

fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let val = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    for pair in bytes.chunks_exact(2) {
        out.push((val(pair[0])? << 4) | val(pair[1])?);
    }
    Some(out)
}

fn resolve_lan_if_index(
    target: std::net::IpAddr,
    requested_iface: Option<&str>,
    tun_running: bool,
) -> u32 {
    if let Some((_, idx)) = crate::lan::interface_for_ip(target) {
        if idx != 0 {
            return idx;
        }
    }
    if let Some(iface) = requested_iface.map(str::trim).filter(|s| !s.is_empty()) {
        let lower = iface.to_ascii_lowercase();
        if !lower.starts_with("utun") && !lower.starts_with("tun") && !lower.starts_with("lo") {
            let idx = crate::darwin::interface_index_by_name(iface);
            if idx != 0 {
                return idx;
            }
        }
    }
    if tun_running {
        if let Ok(iface) = crate::network::interface(target.is_ipv6()) {
            return crate::darwin::interface_index_by_name(&iface);
        }
    }
    0
}

fn request_fast(value: &Value, budget: Duration) -> Option<io::Result<Value>> {
    if !installed() || update_required() {
        return None;
    }
    let mut stream = UnixStream::connect(SOCKET).ok()?;
    let deadline = Instant::now() + budget;
    let mut uid = u32::MAX;
    let mut gid = u32::MAX;
    if unsafe { getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 || uid != 0 {
        return None;
    }
    let res = (|| -> io::Result<Value> {
        send(&mut stream, value, deadline)?;
        let response = receive(&mut stream, deadline)?;
        let mut ack = [1];
        let _ = transfer(&mut stream, &mut ack, true, deadline);
        if response.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err(err(response
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("TUN 服务请求失败")));
        }
        Ok(response)
    })();
    Some(res)
}

/// Local-Network-Privacy-exempt LAN TCP reachability probe executed by the root
/// LaunchDaemon (`org.lemonvpn.tun`, TN3179 root daemon exemption) when user-space
/// probes hit `EHOSTUNREACH (os error 65)`. Strictly bounded to non-loopback LAN IPs.
pub fn lan_probe_tcp(
    ip: std::net::IpAddr,
    ports: &[u16],
    timeout: Duration,
    interface: Option<&str>,
) -> Option<Result<u64, String>> {
    if !crate::lan::is_lan_ip(ip) || ports.is_empty() {
        return None;
    }
    let timeout_ms = timeout.as_millis().clamp(50, 1200) as u64;
    let port_list: Vec<u16> = ports.iter().copied().filter(|&p| p > 0).take(4).collect();
    if port_list.is_empty() {
        return None;
    }
    let payload = json!({
        "action": "lan_probe_tcp",
        "ip": ip.to_string(),
        "ports": port_list,
        "timeout_ms": timeout_ms,
        "interface": interface.unwrap_or(""),
    });
    let resp = request_fast(&payload, Duration::from_millis(timeout_ms + 800))?;
    match resp {
        Ok(val) => {
            if val.get("reachable").and_then(Value::as_bool) == Some(true) {
                let ms = val.get("latency_ms").and_then(Value::as_u64).unwrap_or(1);
                Some(Ok(ms))
            } else {
                let reason = val
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("内网端口未响应")
                    .to_owned();
                Some(Err(reason))
            }
        }
        Err(_) => None,
    }
}

/// Local-Network-Privacy-exempt LAN DNS query executed by the root LaunchDaemon
/// (`org.lemonvpn.tun`) when user-space UDP queries to a private LAN DNS server
/// hit `EHOSTUNREACH (os error 65)`. Strictly bounded to private LAN DNS servers.
pub fn lan_dns_query(
    server: std::net::SocketAddr,
    query: &[u8],
    timeout: Duration,
    interface: Option<&str>,
) -> Option<Result<Vec<u8>, String>> {
    if !crate::lan::is_lan_ip(server.ip()) || !(12..=512).contains(&query.len()) {
        return None;
    }
    let timeout_ms = timeout.as_millis().clamp(50, 1200) as u64;
    let payload = json!({
        "action": "lan_dns_query",
        "server": server.to_string(),
        "query_hex": hex_encode(query),
        "timeout_ms": timeout_ms,
        "interface": interface.unwrap_or(""),
    });
    let resp = request_fast(&payload, Duration::from_millis(timeout_ms + 800))?;
    match resp {
        Ok(val) => {
            if let Some(hex) = val.get("reply_hex").and_then(Value::as_str) {
                hex_decode(hex)
                    .map(Ok)
                    .or_else(|| Some(Err("内网 DNS 响应解码失败".to_owned())))
            } else {
                Some(Err(val
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("内网 DNS 未响应")
                    .to_owned()))
            }
        }
        Err(_) => None,
    }
}

fn peer_pid(stream: &UnixStream) -> io::Result<u32> {
    use std::os::unix::io::AsRawFd;
    let mut pid: i32 = 0;
    let mut length = std::mem::size_of::<i32>() as u32;
    let ok = unsafe {
        getsockopt(
            stream.as_raw_fd(),
            SOL_LOCAL,
            LOCAL_PEERPID,
            (&mut pid as *mut i32).cast(),
            &mut length,
        )
    };
    if ok != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(pid as u32)
}
fn process_alive(pid: u32) -> bool {
    // Signal 0 only probes permission and existence; a dead pid reports ESRCH.
    unsafe { kill(pid as i32, 0) == 0 }
}

fn handle(stream: &mut UnixStream, owner: u32) -> io::Result<Value> {
    use std::os::unix::io::AsRawFd;
    let mut uid = 0;
    let mut gid = 0;
    if unsafe { getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if uid != owner {
        return Err(err("当前用户无权使用此服务"));
    }
    let pid = peer_pid(stream)?;
    let value = receive(stream, Instant::now() + Duration::from_secs(3));
    let result = (|| {
        let value = value?;
        let mut session = SESSION.lock().unwrap();
        if session.as_ref().is_some_and(|s| s.pid != pid) {
            return Err(err("TUN 已由其他引擎使用"));
        }
        match value.get("action").and_then(Value::as_str).unwrap_or("") {
            "start" => {
                if let Some(session) = session.as_mut() {
                    return if session.process.as_mut().is_some_and(|process| process.alive()) {
                        Ok(json!({"ok":true,"enabled":true}))
                    } else {
                        Err(err("TUN 内核恢复中"))
                    };
                }
                let port = value
                    .get("router_port")
                    .and_then(Value::as_u64)
                    .filter(|p| *p >= 1024 && *p <= 65535)
                    .ok_or_else(|| err("无效引擎端口"))? as u16;
                let password = value
                    .get("password")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err("缺少桥接凭证"))?;
                let dns_port = value
                    .get("dns_port")
                    .and_then(Value::as_u64)
                    .filter(|p| *p >= 1024 && *p <= 65535)
                    .ok_or_else(|| err("无效 DNS 端口"))? as u16;
                let mut config = crate::tun_bridge::configuration(port, dns_port, password)?;
                crate::dns_settings::DnsSettings::from_request(&value)?.apply(&mut config);
                crate::tun_bridge::apply_processes(
                    &mut config,
                    &crate::tun_bridge::process_list(&value)?,
                )?;
                // RAII also rolls back when secret generation/core startup fails.
                let egress = crate::egress::Egress::new()?;
                let binary = std::env::current_exe()?
                    .parent()
                    .ok_or_else(|| err("无效服务目录"))?
                    .join(crate::managed::CORE_BINARY_NAME);
                let directory = binary
                    .parent()
                    .ok_or_else(|| err("无效服务目录"))?
                    .join("runtime");
                let process =
                    crate::tun_bridge::start_tun_core(&binary, directory, &mut config)?;
                *session = Some(Session {
                    pid,
                    process: Some(process),
                    config,
                    egress: Some(egress),
                    retry_at: Instant::now(),
                    recovering: None,
                    next_health: Instant::now() + Duration::from_secs(2),
                    health_failures: 0,
                });
                Ok(json!({"ok":true,"enabled":true}))
            }
            "dns_artifact_begin" | "dns_artifact_part" | "dns_artifact_commit" => crate::dns_artifact::handle(&value).unwrap(),
            "dns_settings" => {
                let settings = crate::dns_settings::DnsSettings::from_request(&value)?;
                let session = session.as_mut().ok_or_else(||err("TUN 未运行"))?;
                let mut next = session.config.clone();
                settings.apply(&mut next);
                crate::dns_settings::hot_apply(session.process()?,&session.config,&next)?;
                session.config = next;
                Ok(json!({"ok":true,"enabled":true,"dns_settings_version":3,"dns_settings_sha256":crate::dns_artifact::settings_digest(&settings)?}))
            }
            "process_rules" => {
                let names = crate::tun_bridge::process_list(&value)?;
                let session = session.as_mut().ok_or_else(|| err("TUN 未运行"))?;
                let mut next = session.config.clone();
                crate::tun_bridge::apply_processes(&mut next, &names)?;
                session.process()?.configure(next.clone())?;
                session.config = next;
                Ok(json!({"ok":true,"enabled":true}))
            }
            "flush_fakeip" => {
                let session = session.as_ref().ok_or_else(|| err("TUN 未运行"))?;
                session.process()?.request("POST", "/cache/fakeip/flush", None)?;
                Ok(json!({"ok":true,"enabled":true}))
            }
            "connections" => {
                let session = session.as_ref().ok_or_else(|| err("TUN 未运行"))?;
                let raw = session.process()?.request("GET", "/connections", None)?;
                Ok(crate::tun_bridge::compact_connections_response(&raw))
            }
            "dns_endpoint" => {
                let session = session.as_ref().ok_or_else(|| err("TUN 未运行"))?;
                session.process()?;
                Ok(json!({"ok":true,"address":session.config["dns"]["listen"]}))
            }
            "flush_dns" => {
                let session = session.as_ref().ok_or_else(|| err("TUN 未运行"))?;
                session.process()?.request("POST", "/cache/dns/flush", None)?;
                Ok(json!({"ok":true,"enabled":true}))
            }
            "stop" => {
                session.take();
                crate::dns_artifact::clear();
                Ok(json!({"ok":true,"enabled":false}))
            }
            "status" => {
                if session.as_ref().is_some_and(|s|!process_alive(s.pid)) {session.take();}
                let enabled=session.is_some();
                let recovering=session.as_mut().and_then(|s| {
                    if !s.process.as_mut().is_some_and(|p| p.alive()) {
                        Some(s.recovering.clone().unwrap_or_else(|| "协议内核恢复中".to_owned()))
                    } else {
                        s.recovering.clone()
                    }
                });
                Ok(json!({"ok":true,"enabled":enabled,"recovering":recovering,"dns_settings_version":3}))
            }
            "lan_probe_tcp" => {
                let tun_running = session.is_some();
                drop(session);
                let ip: std::net::IpAddr = value
                    .get("ip")
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse().ok())
                    .filter(|&ip| crate::lan::is_lan_ip(ip))
                    .ok_or_else(|| err("仅允许探测局域网私网目标"))?;
                let ports: Vec<u16> = value
                    .get("ports")
                    .and_then(Value::as_array)
                    .ok_or_else(|| err("缺少探测端口"))?
                    .iter()
                    .filter_map(Value::as_u64)
                    .filter_map(|p| u16::try_from(p).ok())
                    .filter(|&p| p > 0)
                    .take(4)
                    .collect();
                if ports.is_empty() {
                    return Err(err("探测端口为空"));
                }
                let timeout_ms = value
                    .get("timeout_ms")
                    .and_then(Value::as_u64)
                    .unwrap_or(400)
                    .clamp(50, 1200);
                let iface = value.get("interface").and_then(Value::as_str);
                let if_index = resolve_lan_if_index(ip, iface, tun_running);
                let timeout = Duration::from_millis(timeout_ms);
                let started = Instant::now();
                let mut last_err = String::from("内网端口未响应");
                for port in ports {
                    let addr = std::net::SocketAddr::new(ip, port);
                    match crate::darwin::connect_tcp_with_index(addr, timeout, if_index) {
                        Ok(sock) => {
                            let _ = sock.shutdown(std::net::Shutdown::Both);
                            let ms = started.elapsed().as_millis() as u64;
                            return Ok(json!({"ok":true,"reachable":true,"port":port,"latency_ms":ms}));
                        }
                        Err(e) => {
                            last_err = format!("内网探测 {addr} 失败: {e}");
                        }
                    }
                }
                Ok(json!({"ok":true,"reachable":false,"error":last_err}))
            }
            "lan_dns_query" => {
                let tun_running = session.is_some();
                drop(session);
                let server: std::net::SocketAddr = value
                    .get("server")
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse().ok())
                    .filter(|s: &std::net::SocketAddr| crate::lan::is_lan_ip(s.ip()))
                    .ok_or_else(|| err("仅允许查询局域网私网 DNS"))?;
                let query = value
                    .get("query_hex")
                    .and_then(Value::as_str)
                    .filter(|s| s.len() <= 1024)
                    .and_then(hex_decode)
                    .filter(|q| (12..=512).contains(&q.len()) && (q[2] & 0x80) == 0)
                    .ok_or_else(|| err("无效的 DNS 查询载荷"))?;
                let timeout_ms = value
                    .get("timeout_ms")
                    .and_then(Value::as_u64)
                    .unwrap_or(400)
                    .clamp(50, 1200);
                let iface = value.get("interface").and_then(Value::as_str);
                let if_index = resolve_lan_if_index(server.ip(), iface, tun_running);
                let local: std::net::SocketAddr = if server.is_ipv6() {
                    "[::]:0".parse().unwrap()
                } else {
                    "0.0.0.0:0".parse().unwrap()
                };
                let timeout = Duration::from_millis(timeout_ms);
                let reply_res = (|| -> io::Result<Vec<u8>> {
                    let sock = crate::darwin::bind_udp_with_index(local, if_index)?;
                    sock.set_read_timeout(Some(timeout))?;
                    sock.set_write_timeout(Some(timeout))?;
                    sock.connect(server)?;
                    sock.send(&query)?;
                    let mut buf = vec![0u8; 4096];
                    let n = sock.recv(&mut buf)?;
                    if n < 12 || buf[0..2] != query[0..2] {
                        return Err(err("内网 DNS 响应事务 ID 不匹配"));
                    }
                    buf.truncate(n);
                    Ok(buf)
                })();
                match reply_res {
                    Ok(reply) => Ok(json!({"ok":true,"reply_hex":hex_encode(&reply)})),
                    Err(e) => Ok(json!({"ok":true,"error":format!("查询内网 DNS ({server}) 失败: {e}")})),
                }
            }
            _ => Err(err("未知服务操作")),
        }
    })();
    result
}

fn run(owner: u32) -> io::Result<()> {
    let _instance=crate::egress::lock_broker()?;
    // A previous daemon may have been hard-killed with a session still up;
    // only this service ever spawns the core from the protected directory.
    let _ = Command::new("/usr/bin/pkill")
        .args([
            "-u",
            "0",
            "-f",
            &format!("{SERVICE_DIR}/{}", crate::managed::CORE_BINARY_NAME),
        ])
        .status();
    for signum in [1, 2, 15] {
        unsafe { signal(signum, stop_requested as extern "C" fn(i32) as usize) };
    }
    crate::egress::cleanup_stale()?;
    let _ = fs::remove_file(SOCKET);
    let listener = UnixListener::bind(SOCKET)?;
    fs::set_permissions(SOCKET, fs::Permissions::from_mode(0o666))?;
    let watcher = thread::spawn(|| {
        enum CoreAction {
            Restart {
                pid: u32,
                previous: Option<crate::managed::CoreProcess>,
                config: Value,
            },
            Reconfigure {
                pid: u32,
                process: crate::managed::CoreProcess,
                config: Value,
                changed: bool,
            },
        }
        while !STOP.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(250));
            let refresh_work = {
                let mut session = SESSION.lock().unwrap();
                if session.as_ref().is_some_and(|s| !process_alive(s.pid)) {
                    session.take();
                    None
                } else if let Some(s) = session.as_mut() {
                    s.egress.take().map(|egress| (s.pid, egress))
                } else {
                    None
                }
            };
            let Some((pid, mut egress)) = refresh_work else {
                continue;
            };
            let refresh_result = egress.refresh();
            let has_routes = egress.routes.any();
            let (changed, health_work) = {
                let mut session = SESSION.lock().unwrap();
                let Some(s) = session
                    .as_mut()
                    .filter(|s| s.pid == pid && process_alive(s.pid) && !STOP.load(Ordering::Relaxed))
                else {
                    drop(session);
                    drop(egress);
                    continue;
                };
                s.egress = Some(egress);
                let changed = match refresh_result {
                    Ok(changed) => changed,
                    Err(error) => {
                        s.recovering = Some(error.to_string());
                        continue;
                    }
                };
                if !has_routes {
                    s.recovering = Some(
                        io::Error::new(io::ErrorKind::NotConnected, "等待网络恢复").to_string(),
                    );
                    continue;
                }
                let alive = s.process.as_mut().is_some_and(|p| p.alive());
                let health_work = if alive && s.next_health <= Instant::now() {
                    s.next_health = Instant::now() + Duration::from_secs(2);
                    s.process
                        .as_ref()
                        .map(|process| process.health_probe(s.config.clone()))
                } else {
                    None
                };
                (changed, health_work)
            };
            if let Some(probe) = health_work {
                let health = probe.verify();
                let mut session = SESSION.lock().unwrap();
                let Some(s) = session
                    .as_mut()
                    .filter(|s| s.pid == pid && process_alive(s.pid) && !STOP.load(Ordering::Relaxed))
                else {
                    continue;
                };
                if s.process.as_ref().is_some_and(|p| p.matches_probe(&probe))
                    && s.config["dns"]["listen"].as_str() == probe.dns_listen()
                {
                    match health {
                        Ok(()) => s.health_failures = 0,
                        Err(error) => {
                            s.health_failures = s.health_failures.saturating_add(1);
                            if s.health_failures < 3 {
                                s.recovering = Some(error.to_string());
                                continue;
                            }
                        }
                    }
                }
            }
            let action = {
                let mut session = SESSION.lock().unwrap();
                let Some(s) = session
                    .as_mut()
                    .filter(|s| s.pid == pid && process_alive(s.pid) && !STOP.load(Ordering::Relaxed))
                else {
                    continue;
                };
                let alive = s.process.as_mut().is_some_and(|p| p.alive());
                if !alive || s.health_failures >= 3 {
                    if !alive && s.retry_at > Instant::now() {
                        s.recovering
                            .get_or_insert_with(|| "协议内核恢复中".to_owned());
                        None
                    } else {
                        s.retry_at = Instant::now() + Duration::from_secs(3);
                        s.next_health = Instant::now() + Duration::from_secs(3);
                        Some(CoreAction::Restart {
                            pid,
                            previous: s.process.take(),
                            config: s.config.clone(),
                        })
                    }
                } else if s.health_failures != 0 {
                    s.recovering = Some("TUN 内核健康检查失败，正在确认".to_owned());
                    None
                } else if changed || s.recovering.is_some() {
                    s.process.take().map(|process| CoreAction::Reconfigure {
                        pid,
                        process,
                        config: s.config.clone(),
                        changed,
                    })
                } else {
                    None
                }
            };
            match action {
                Some(CoreAction::Restart {
                    pid,
                    previous,
                    mut config,
                }) => {
                    if let Some(mut previous) = previous {
                        previous.terminate_failed_tun();
                        drop(previous);
                    }
                    let result = (|| {
                        let executable = std::env::current_exe()?;
                        let directory = executable
                            .parent()
                            .ok_or_else(|| err("无效服务目录"))?;
                        let next = crate::tun_bridge::start_tun_core(
                            &directory.join(crate::managed::CORE_BINARY_NAME),
                            directory.join("runtime"),
                            &mut config,
                        )?;
                        next.request("DELETE", "/connections", None)?;
                        next.configure(config.clone())?;
                        next.request("POST", "/cache/dns/flush", None)?;
                        Ok::<_, io::Error>(next)
                    })();
                    let orphaned = {
                        let mut session = SESSION.lock().unwrap();
                        if let Some(s) = session.as_mut().filter(|s| {
                            s.pid == pid && process_alive(s.pid) && !STOP.load(Ordering::Relaxed)
                        }) {
                            match result {
                                Ok(process) => {
                                    s.process = Some(process);
                                    s.config = config;
                                    s.health_failures = 0;
                                    s.recovering = None;
                                    s.next_health = Instant::now() + Duration::from_secs(2);
                                }
                                Err(error) => s.recovering = Some(error.to_string()),
                            }
                            s.retry_at = Instant::now() + Duration::from_secs(3);
                            None
                        } else {
                            result.ok()
                        }
                    };
                    drop(orphaned);
                }
                Some(CoreAction::Reconfigure {
                    pid,
                    process,
                    config,
                    changed,
                }) => {
                    let result = (|| {
                        if changed {
                            process.request("DELETE", "/connections", None)?;
                        }
                        process.configure(config)?;
                        process.request("POST", "/cache/dns/flush", None)?;
                        Ok::<(), io::Error>(())
                    })();
                    let orphaned = {
                        let mut session = SESSION.lock().unwrap();
                        if let Some(s) = session.as_mut().filter(|s| {
                            s.pid == pid && process_alive(s.pid) && !STOP.load(Ordering::Relaxed)
                        }) {
                            s.process = Some(process);
                            s.recovering = result.err().map(|e| e.to_string());
                            None
                        } else {
                            Some(process)
                        }
                    };
                    drop(orphaned);
                }
                None => {}
            }
        }
        SESSION.lock().unwrap().take();
    });
    listener.set_nonblocking(true)?;
    while !STOP.load(Ordering::Relaxed) {
        // Large DNS artifacts use sequential frames; wake as soon as the next
        // request arrives rather than adding a fixed delay to every frame.
        let mut readiness = libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut readiness, 1, 200) };
        if ready <= 0 {
            if ready < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                thread::sleep(Duration::from_millis(100));
            }
            continue;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                let mut stream = stream;
                let _ = stream.set_nonblocking(false);
                let response = match handle(&mut stream, owner) {
                    Ok(v) => v,
                    Err(e) => json!({"ok":false,"error":e.to_string()}),
                };
                if send(&mut stream, &response, Instant::now() + Duration::from_secs(2)).is_ok() {
                    let mut ack = [0];
                    let _ = transfer(
                        &mut stream,
                        &mut ack,
                        false,
                        Instant::now() + Duration::from_secs(2),
                    );
                }
            }
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => {}
            Err(_) => thread::sleep(Duration::from_millis(100)),
        }
    }
    let _ = watcher.join();
    let _ = fs::remove_file(SOCKET);
    Ok(())
}

fn reject_symlink(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(err("服务目录不允许使用符号链接")),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// `fs::copy` inherits the source's owner through fcopyfile, which would leave
/// the root-executed binaries writable by the installing user. Force root:wheel.
fn root_own(path: &Path) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let text = CString::new(path.as_os_str().as_bytes())?;
    if unsafe { chown(text.as_ptr(), 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn plist_content(executable: &str, owner: u32) -> String {
    let executable = xml_escape(executable);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{NAME}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{executable}</string>
    <string>--run</string>
    <string>--owner-uid</string>
    <string>{owner}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ProcessType</key>
  <string>Background</string>
</dict>
</plist>
"#
    )
}

fn launchctl(args: &[&str]) -> io::Result<bool> {
    Command::new("/bin/launchctl").args(args).status().map(|s| s.success())
}

/// launchd returns from `bootout` before the daemon has finished its SIGTERM
/// teardown. Removing the service directory (and with it the egress journal)
/// during that window would lose the only record of routes still installed.
fn daemon_alive() -> bool {
    Command::new("/usr/bin/pgrep")
        .args([
            "-u",
            "0",
            "-f",
            &format!("{SERVICE_DIR}/lemonvpn-service --run"),
        ])
        .output()
        .is_ok_and(|output| output.status.success() && !output.stdout.is_empty())
}

fn wait_for_daemon_exit(timeout: Duration) -> io::Result<()> {
    let deadline = Instant::now() + timeout;
    while daemon_alive() {
        if Instant::now() >= deadline {
            return Err(io::Error::other("TUN 服务未能停止，保留现有文件"));
        }
        thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

fn install(owner: u32) -> io::Result<()> {
    if !is_elevated() {
        return Err(err("安装 TUN 服务需要管理员权限"));
    }
    let source = std::env::current_exe()?
        .parent()
        .ok_or_else(|| err("无效安装目录"))?
        .to_path_buf();
    use sha2::{Digest, Sha256};
    let core_bytes = fs::read(source.join(crate::managed::CORE_BINARY_NAME))?;
    let digest = Sha256::digest(&core_bytes);
    let actual: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    if actual != include_str!("../assets/mihomo-darwin.sha256").trim() {
        return Err(err("协议内核校验失败，拒绝安装提权服务"));
    }
    let product = Path::new(PRODUCT);
    let directory = Path::new(SERVICE_DIR);
    for path in [product, directory] {
        reject_symlink(path)?;
        fs::create_dir_all(path)?;
        root_own(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    }
    let _lock = lock_installation(product)?;

    let mut files = StagedFiles::new(product)?;
    fs::set_permissions(files.directory(), fs::Permissions::from_mode(0o700))?;
    root_own(files.directory())?;
    for name in [
        "lemonvpn-service",
        crate::managed::CORE_BINARY_NAME,
        "mihomo.LICENSE.txt",
    ] {
        let target = directory.join(name);
        reject_symlink(&target)?;
        let staged = files.stage(target);
        if name == crate::managed::CORE_BINARY_NAME {
            fs::write(&staged, &core_bytes)?;
        } else {
            fs::copy(source.join(name), &staged)
                .map_err(|error| err(format!("无法暂存 {name}：{error}")))?;
        }
        let mode = if name.ends_with(".txt") { 0o644 } else { 0o755 };
        root_own(&staged)?;
        fs::set_permissions(&staged, fs::Permissions::from_mode(mode))?;
    }
    let plist = Path::new(PLIST);
    reject_symlink(plist)?;
    let staged = files.stage(plist.to_path_buf());
    let executable = directory.join("lemonvpn-service");
    fs::write(
        &staged,
        plist_content(&executable.display().to_string(), owner),
    )?;
    root_own(&staged)?;
    fs::set_permissions(&staged, fs::Permissions::from_mode(0o644))?;

    let job = format!("system/{NAME}");
    let was_loaded = launchd_registered(&job)?;
    // If launchd still holds an orphaned registration whose plist was removed
    // externally, allow a clean reinstall by booting it out instead of trapping
    // the user (installed() is false so uninstall isn't offered either).
    let can_restore_previous = was_loaded && plist.is_file();
    let mut bootstrapped = false;
    let install_result = (|| {
        stop_launchd_broker(&job)?;
        crate::egress::cleanup_stale()?;
        files.replace()?;
        bootstrapped = true;
        start_launchd_broker()
    })();
    if let Err(error) = install_result {
        let rollback = (|| {
            if bootstrapped {
                stop_launchd_broker(&job)?;
            }
            files.rollback()?;
            if can_restore_previous && !launchd_registered(&job)? {
                wait_for_daemon_exit(Duration::from_secs(10))?;
                start_launchd_broker()?;
            }
            Ok::<(), io::Error>(())
        })();
        return match rollback {
            Ok(()) => Err(error),
            Err(rollback) => Err(err(format!(
                "{error}。回滚失败：{rollback}（暂存目录 {}）",
                files.directory().display()
            ))),
        };
    }
    files.commit();
    Ok(())
}

fn launchd_registered(job: &str) -> io::Result<bool> {
    Command::new("/bin/launchctl")
        .args(["print", job])
        .output()
        .map(|output| output.status.success())
}

fn stop_launchd_broker(job: &str) -> io::Result<()> {
    if launchd_registered(job)? && !launchctl(&["bootout", job])? && launchd_registered(job)? {
        return Err(err("无法停止 TUN 服务（launchctl bootout）"));
    }
    wait_for_daemon_exit(Duration::from_secs(10))
}

fn start_launchd_broker() -> io::Result<()> {
    if !launchctl(&["bootstrap", "system", PLIST])? {
        return Err(err("无法注册 TUN 服务（launchctl bootstrap）"));
    }

    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if daemon_alive() && UnixStream::connect(SOCKET).is_ok() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err(err("TUN 服务启动后未能提供 IPC"))
}

fn uninstall() -> io::Result<()> {
    if !is_elevated() {
        return Err(err("卸载 TUN 服务需要管理员权限"));
    }
    if !installed() {
        return Err(err("TUN 服务尚未安装"));
    }
    let product = Path::new(PRODUCT);
    let _lock = if product.exists() {
        reject_symlink(product)?;
        Some(lock_installation(product)?)
    } else {
        None
    };
    let _ = launchctl(&["bootout", &format!("system/{NAME}")]);
    wait_for_daemon_exit(Duration::from_secs(10))?;
    // Remove routes recorded by a daemon that was killed before it could take
    // them down; never delete the journal first.
    crate::egress::cleanup_stale()?;
    fs::remove_file(PLIST)?;
    fs::remove_dir_all(SERVICE_DIR)?;
    Ok(())
}

pub fn entry() -> io::Result<()> {
    let args: Vec<_> = std::env::args().collect();
    let owner = |args: &[String]| -> io::Result<u32> {
        args.windows(2)
            .find(|w| w[0] == "--owner-uid")
            .and_then(|w| w[1].parse::<u32>().ok())
            .filter(|uid| *uid != 0)
            .ok_or_else(|| err("缺少用户标识"))
    };
    if args.iter().any(|a| a == "--install") {
        return install(owner(&args)?);
    }
    if args.iter().any(|a| a == "--uninstall") {
        return uninstall();
    }
    run(owner(&args)?)
}
