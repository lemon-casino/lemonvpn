//! Linux TUN broker: root platform service, a root-owned Unix domain socket,
//! peer-credential validation, fixed config and an owned process group that
//! ends when the engine exits. The wire protocol matches the Windows pipe
//! broker and the macOS LaunchDaemon broker.
//!
//! Only SO_BINDTODEVICE sockets bypass capture via per-interface rules.
//! Ordinary same-user browser sockets remain captured.
use serde_json::{json, Value};
use std::os::unix::net::UnixStream;
use std::{
    fs,
    io::{self, Read, Write},
    os::unix::{fs::PermissionsExt, io::AsRawFd, net::UnixListener},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex, OnceLock,
    },
    thread,
    time::{Duration, Instant},
};

const SOCKET: &str = "/run/lemonvpn-tun.sock";
const SERVICE_DIR: &str = "/var/lib/lemonvpn/Service";
static STOP: AtomicBool = AtomicBool::new(false);
static SESSION: Mutex<Option<Session>> = Mutex::new(None);
struct Session {
    pid: u32,
    process: Option<crate::managed::CoreProcess>,
    config: Value,
    egress: Option<crate::egress::Egress>,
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
    fn signal(signum: i32, handler: usize) -> usize;
    fn getsockopt(fd: i32, level: i32, optname: i32, optval: *mut u8, optlen: *mut u32) -> i32;
}

/// Linux ABI constants for SO_PEERCRED; glibc has no stable binding for the
/// ucred payload this crate needs, so the struct is spelled out here.
#[repr(C)]
struct Ucred {
    pid: i32,
    uid: u32,
    gid: u32,
}
const SOL_SOCKET: i32 = 1;
const SO_PEERCRED: i32 = 17;

/// Credentials the kernel attached when the engine connected: one read
/// carries the peer pid, uid and gid at once.
fn peer_credentials(stream: &UnixStream) -> io::Result<Ucred> {
    let mut credentials = Ucred {
        pid: -1,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut length = std::mem::size_of::<Ucred>() as u32;
    if unsafe {
        getsockopt(
            stream.as_raw_fd(),
            SOL_SOCKET,
            SO_PEERCRED,
            &mut credentials as *mut Ucred as *mut u8,
            &mut length,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(credentials)
}

/// systemd stops the unit with SIGTERM. The default disposition would skip
/// the process teardown and orphan the owned core, so every caught signal
/// only flips the stop flag.
extern "C" fn stop_requested(_: i32) {
    STOP.store(true, Ordering::Relaxed);
}

/// Full-system capture fans out into one descriptor per flow; systemd's
/// 1024 soft limit exhausts within seconds of enabling TUN. The unit file
/// sets LimitNOFILE too — this covers manual `sudo lemonvpn-service --run`.
fn raise_nofile() {
    unsafe {
        extern "C" {
            fn getrlimit(resource: i32, limit: *mut Rlimit) -> i32;
            fn setrlimit(resource: i32, limit: *const Rlimit) -> i32;
        }
        #[repr(C)]
        struct Rlimit {
            current: u64,
            maximum: u64,
        }
        const RLIMIT_NOFILE: i32 = 7;
        const RLIM_INFINITY: u64 = u64::MAX;
        const OPEN_MAX: u64 = 10240;
        let mut limit = Rlimit {
            current: 0,
            maximum: 0,
        };
        if getrlimit(RLIMIT_NOFILE, &mut limit) == 0 {
            let ceiling = if limit.maximum == RLIM_INFINITY {
                OPEN_MAX
            } else {
                limit.maximum.min(OPEN_MAX)
            };
            limit.current = limit.current.max(ceiling);
            setrlimit(RLIMIT_NOFILE, &limit);
        }
    }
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

/// The service binary shipped next to the engine: the deb/appimage layout
/// puts it in `/usr/lib/LemonVPN` beside `Contents/Resources`' counterpart.
fn bundled_service_path() -> Option<PathBuf> {
    crate::managed::resource_path("lemonvpn-service")
}

pub fn installed() -> bool {
    crate::linux_service_manager::installed()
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
        bundled_service_path()
            .and_then(|file| fs::read(file).ok())
            .map(|bytes| Sha256::digest(bytes).into())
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
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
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

pub(crate) fn reachable()->bool {
    // A normal user may not read /proc/<root-pid>/exe (ptrace restrictions).
    // Kernel-authenticated socket credentials still identify the root broker.
    UnixStream::connect(SOCKET).is_ok_and(|stream|peer_credentials(&stream).is_ok_and(|peer|peer.uid==0))
}
pub fn needs_start()->bool {installed() && !crate::linux_service_manager::running()}

pub fn request(value: &Value) -> io::Result<Value> {
    if needs_start() {return Err(io::Error::new(io::ErrorKind::PermissionDenied,"TUN 需要先安装管理员服务或启动现有服务"));}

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
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(30))
            }
            Err(e) => return Err(e),
        }
    };
    if peer_credentials(&stream)?.uid!=0 {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied,"TUN 服务端身份异常"));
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

fn process_alive(pid: u32) -> bool {
    // procfs keeps a zombie's entry, but the engine is not our child, so a
    // vanished pid means its process is gone.
    Path::new(&format!("/proc/{pid}")).exists()
}

fn handle(stream: &mut UnixStream, owner: u32) -> io::Result<Value> {
    // Only the installing user's engine may drive the broker.
    let credentials = peer_credentials(stream)?;
    if credentials.uid != owner {
        return Err(err("当前用户无权使用此服务"));
    }
    let pid = u32::try_from(credentials.pid).map_err(|_| err("无法识别引擎进程"))?;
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
                if let Some(reason) = crate::egress::foreign_tun()? {
                    return Err(err(reason));
                }
                if Path::new("/sys/class/net/LemonVPN").exists() {
                    return Err(err("上一个 TUN 内核尚未退出，请稍后重试"));
                }
                crate::egress::cleanup_stale()?;
                crate::egress::capture_slots_available()?;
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
                let process = crate::tun_bridge::start_tun_core(&binary, directory, &mut config)?;
                *session = Some(Session {
                    pid,
                    process: Some(process),
                    config,
                    egress: Some(egress),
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
                if session.as_ref().is_some_and(|s| !process_alive(s.pid)) {
                    session.take();
                }
                let enabled = session.is_some();
                let recovering = session.as_mut().and_then(|s| {
                    if !s.process.as_mut().is_some_and(|p| p.alive()) {
                        Some(s.recovering.clone().unwrap_or_else(|| "协议内核恢复中".to_owned()))
                    } else {
                        s.recovering.clone()
                    }
                });
                Ok(json!({"ok":true,"enabled":enabled,"recovering":recovering,"dns_settings_version":3}))
            }
            _ => Err(err("未知服务操作")),
        }
    })();
    result
}

fn run(owner: u32) -> io::Result<()> {
    let _instance = crate::egress::lock_broker()?;
    // A previous daemon may have been hard-killed with a session still up.
    // Only kill a core in our own mount namespace: a host-network container
    // runs the same path but must be left alone.
    let foreign = crate::egress::foreign_tun()?;
    crate::egress::kill_own_cores();
    for signum in [1, 2, 15] {
        unsafe { signal(signum, stop_requested as extern "C" fn(i32) as usize) };
    }
    raise_nofile();
    if let Some(reason) = foreign {
        eprintln!("lemonvpn-service: {reason}");
    } else if crate::egress::wait_for_device_gone(Duration::from_secs(3)) {
        crate::egress::cleanup_stale()?;
    }
    let _ = fs::remove_file(SOCKET);
    let listener = UnixListener::bind(SOCKET)?;
    fs::set_permissions(SOCKET, fs::Permissions::from_mode(0o666))?;
    let _ready=crate::linux_service_manager::mark_ready()?;
    let watcher = thread::spawn(move || {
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
                    if !alive && s.next_health > Instant::now() {
                        s.recovering = Some("TUN 内核恢复中".to_owned());
                        None
                    } else {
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
                    // Close the previously owned adapter and sockets before
                    // a new process applies this session's capture settings.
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
                                }
                                Err(error) => s.recovering = Some(error.to_string()),
                            }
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
        // Wait for readiness instead of sleeping between sequential artifact
        // frames. poll wakes immediately for the next authenticated request.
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
                if send(
                    &mut stream,
                    &response,
                    Instant::now() + Duration::from_secs(2),
                )
                .is_ok()
                {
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
    if fs::symlink_metadata(path)?.file_type().is_symlink() {
        return Err(err("服务目录不允许使用符号链接"));
    }
    Ok(())
}

/// The install happens as root, but the copied files keep the packaging
/// user's ownership without an explicit chown.
fn root_own(path: &Path) -> io::Result<()> {
    std::os::unix::fs::chown(path, Some(0), Some(0)).map_err(io::Error::from)
}

fn install(owner: u32) -> io::Result<()> {
    if !crate::current().tun_supported() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TUN 需要 Linux 5.7+ 与 iproute2",
        ));
    }

    if !is_elevated() {
        return Err(err("安装 TUN 服务需要管理员权限"));
    }
    let source = std::env::current_exe()?
        .parent()
        .ok_or_else(|| err("无效安装目录"))?
        .to_path_buf();
    use sha2::{Digest, Sha256};
    #[cfg(target_arch = "x86_64")]
    const KERNEL_SHA: &str = include_str!("../assets/mihomo-linux-amd64.sha256");
    #[cfg(target_arch = "aarch64")]
    const KERNEL_SHA: &str = include_str!("../assets/mihomo-linux-arm64.sha256");
    let names = [
        "lemonvpn-service",
        crate::managed::CORE_BINARY_NAME,
        "mihomo.LICENSE.txt",
    ];
    let product = Path::new(SERVICE_DIR)
        .parent()
        .ok_or_else(|| err("无效安装目录"))?;
    if product.exists() {
        reject_symlink(product)?;
    }
    let directory = Path::new(SERVICE_DIR);
    if directory.exists() {
        reject_symlink(directory)?;
    }
    fs::create_dir_all(product)?;
    fs::set_permissions(product, fs::Permissions::from_mode(0o755))?;
    root_own(product)?;
    // World-readable but root-writable, like the Windows service directory:
    // the unprivileged client must stat and hash the installed binaries.
    fs::create_dir_all(directory)?;
    fs::set_permissions(directory, fs::Permissions::from_mode(0o755))?;
    root_own(directory)?;
    use crate::linux_service_manager as manager;
    use crate::service_install::{lock_installation, StagedFiles};
    let _install_lock = lock_installation(product)?;
    let previous = manager::previous()?;
    let was_running = manager::running();
    let was_enabled = previous.as_ref().is_some_and(manager::enabled);
    let mut files = StagedFiles::new(product)?;
    fs::set_permissions(files.directory(), fs::Permissions::from_mode(0o700))?;
    for name in names {
        let file = source.join(name);
        if !file.is_file() {
            return Err(err(format!("安装包缺少 {name}")));
        }
        let staged = files.stage(directory.join(name));
        fs::copy(&file, &staged)?;
        if name == crate::managed::CORE_BINARY_NAME {
            let actual = format!("{:x}", Sha256::digest(fs::read(&staged)?));
            if actual != KERNEL_SHA.trim() {
                return Err(err("协议内核校验失败，拒绝安装提权服务"));
            }
        }
        let mode = if name.ends_with(".txt") { 0o644 } else { 0o755 };
        fs::set_permissions(&staged, fs::Permissions::from_mode(mode))?;
        root_own(&staged)?;
    }
    let mut registration = manager::PreparedRegistration::stage(owner, previous.as_ref(), &mut files)?;
    let mut activation_attempted = false;
    let result = (|| {
        if previous.is_some() || was_running {
            manager::stop()?;
        }
        files.replace()?;
        registration.replace()?;
        activation_attempted = true;
        registration.activate()
    })();
    if let Err(error) = result {
        if activation_attempted {
            manager::stop().map_err(|stop| err(format!("TUN 升级失败：{error}；无法停止新服务以回滚：{stop}")))?;
        }
        let manager_rollback = registration.rollback();
        let files_rollback = files.rollback();
        manager_rollback.and(files_rollback)
            .map_err(|rollback| err(format!("TUN 升级失败：{error}；恢复文件失败：{rollback}")))?;
        if let Some(previous) = previous.as_ref() {
            manager::restore(previous, was_running, was_enabled)
                .map_err(|restore| err(format!("TUN 升级失败：{error}；恢复原服务失败：{restore}")))?;
        }
        return Err(error);
    }
    files.commit();
    registration.commit();
    Ok(())
}

fn uninstall() -> io::Result<()> {
    if !is_elevated() {
        return Err(err("卸载 TUN 服务需要管理员权限"));
    }
    if !installed() {
        return Err(err("TUN 服务尚未安装"));
    }
    let service = Path::new(SERVICE_DIR);
    let _install_lock = crate::service_install::lock_installation(service.parent().unwrap())?;
    crate::linux_service_manager::unregister()?;
    fs::remove_dir_all(service)?;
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
