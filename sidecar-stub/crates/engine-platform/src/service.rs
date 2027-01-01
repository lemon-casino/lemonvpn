//! Windows TUN broker: owner-SID pipe ACL, peer PID validation, fixed config,
//! bounded IPC and an owned process/job that ends when the engine exits.
use crate::service_install::{lock_installation, StagedFiles};
use serde_json::{json, Value};
use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io,
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle},
    },
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Condvar, Mutex, OnceLock,
    },
    thread,
    time::{Duration, Instant},
};
use windows_service::{
    service::{
        Service, ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl,
        ServiceExitCode, ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
    service_manager::{ServiceManager, ServiceManagerAccess},
};
use windows_support::Win32::{
    Foundation::*,
    Security::Authorization::*,
    Security::*,
    System::{Pipes::*, Services as Scm, Threading::*},
};

const NAME: &str = "LemonVPN.Tun";
const PIPE: &str = r"\\.\pipe\LemonVPN.Tun.v2";
#[cfg(target_arch = "aarch64")]
const DRIVER_SHA256: &str = include_str!("../assets/wintun-arm64.sha256");
#[cfg(not(target_arch = "aarch64"))]
const DRIVER_SHA256: &str = include_str!("../assets/wintun.sha256");
#[cfg(target_arch = "aarch64")]
const KERNEL_SHA256: &str = include_str!("../assets/mihomo-arm64.sha256");
#[cfg(not(target_arch = "aarch64"))]
const KERNEL_SHA256: &str = include_str!("../assets/mihomo.sha256");
#[path = "pipe_io.rs"]
mod pipe_io;
static OWNER: OnceLock<String> = OnceLock::new();
static STOP: AtomicBool = AtomicBool::new(false);
static SESSION: Mutex<Option<Session>> = Mutex::new(None);
static SESSION_RELEASED: Condvar = Condvar::new();
const HEALTH_FAILURE_LIMIT: u8 = 3;
const RETRY_DELAY: Duration = Duration::from_secs(3);

// The watcher temporarily owns the core outside SESSION. Keep its lease in
// the slot until the watcher has published the replacement or removed all
// orphaned routes, even when the same engine PID calls stop and start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RestartState {
    AwaitingAck,
    ReadyAt(Instant),
    Restarting,
    Stopping,
}

impl RestartState {
    // The broker handles one pipe request at a time. Only a newly created
    // session depends on this reply. Losing a repeated start/status reply
    // must not cancel an already established session.
    fn accept_reply(&mut self, acknowledged: bool) -> bool {
        if *self == Self::AwaitingAck {
            if !acknowledged {
                return false;
            }
            *self = Self::ReadyAt(Instant::now());
        }
        true
    }

    fn begin_if_due(&mut self, now: Instant, alive: bool, failures: u8) -> bool {
        if matches!(*self, Self::ReadyAt(at) if at <= now)
            && (!alive || failures >= HEALTH_FAILURE_LIMIT)
        {
            *self = Self::Restarting;
            return true;
        }
        false
    }

    fn cancel_in_flight(&mut self) -> bool {
        if matches!(*self, Self::ReadyAt(_) | Self::AwaitingAck) {
            return false;
        }
        *self = Self::Stopping;
        true
    }

    fn still_wanted(self, owner_alive: bool, service_stopping: bool) -> bool {
        self == Self::Restarting && owner_alive && !service_stopping
    }

    fn finish(&mut self, now: Instant) {
        debug_assert_eq!(*self, Self::Restarting);
        *self = Self::ReadyAt(now + RETRY_DELAY);
    }
}

struct Session {
    pid: u32,
    parent: usize,
    process: Option<crate::managed::CoreProcess>,
    binary: PathBuf,
    directory: PathBuf,
    config: Value,
    restart: RestartState,
    recovery: Option<String>,
    next_health: Instant,
    health_failures: u8,
}
impl Session {
    fn process(&self) -> io::Result<&crate::managed::CoreProcess> {
        self.process.as_ref().ok_or_else(|| err("TUN 内核恢复中"))
    }

    fn restart_wanted(&self) -> bool {
        self.restart.still_wanted(
            unsafe { WaitForSingleObject(self.parent as HANDLE, 0) } == WAIT_TIMEOUT,
            STOP.load(Ordering::Relaxed),
        )
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        self.process.take();
        unsafe {
            CloseHandle(self.parent as HANDLE);
        }
        // The core is killed by its job object when this session ends, so its
        // own route cleanup may not run. Restore the physical path here.
        crate::windows::cleanup_stale();
    }
}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}
fn err(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

fn sid_for_process(process: HANDLE) -> io::Result<String> {
    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(process, TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut length = 0;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut length);
        let mut bytes = vec![0u64; length as usize / 8 + 1];
        if GetTokenInformation(
            token,
            TokenUser,
            bytes.as_mut_ptr().cast(),
            length,
            &mut length,
        ) == 0
        {
            CloseHandle(token);
            return Err(io::Error::last_os_error());
        }
        let user = &*bytes.as_ptr().cast::<TOKEN_USER>();
        let mut text = std::ptr::null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut text) == 0 {
            CloseHandle(token);
            return Err(io::Error::last_os_error());
        }
        let mut len = 0;
        while *text.add(len) != 0 {
            len += 1;
        }
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
        LocalFree(text.cast());
        CloseHandle(token);
        Ok(sid)
    }
}
pub fn current_sid() -> io::Result<String> {
    sid_for_process(unsafe { GetCurrentProcess() })
}
pub fn is_elevated() -> bool {
    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation: TOKEN_ELEVATION = std::mem::zeroed();
        let mut length = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of_val(&elevation) as u32,
            &mut length,
        ) != 0
            && elevation.TokenIsElevated != 0;
        CloseHandle(token);
        ok
    }
}
pub fn installed() -> bool {
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .ok()
        .and_then(|m| m.open_service(NAME, ServiceAccess::QUERY_STATUS).ok())
        .is_some()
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
        let file = crate::managed::resource_path("lemonvpn-service.exe")?;
        Some(Sha256::digest(fs::read(file).ok()?).into())
    });
    let Some(expected) = expected else {
        return true;
    };
    let Some(path) = program_files_dir()
        .ok()
        .map(|p| p.join("LemonVPN/Service/lemonvpn-service.exe"))
    else {
        return true;
    };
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

fn transfer(file: &mut File, bytes: &mut [u8], write: bool, deadline: Instant) -> io::Result<()> {
    pipe_io::transfer(file, bytes, write, deadline, &STOP)
}
fn send(file: &mut File, value: &Value, deadline: Instant) -> io::Result<()> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > 128 * 1024 {
        return Err(err("服务消息过大"));
    }
    let mut frame = (bytes.len() as u32).to_le_bytes().to_vec();
    frame.extend(bytes);
    transfer(file, &mut frame, true, deadline)
}
fn receive(file: &mut File, deadline: Instant) -> io::Result<Value> {
    let mut len = [0; 4];
    transfer(file, &mut len, false, deadline)?;
    let length = u32::from_le_bytes(len) as usize;
    if length > 128 * 1024 {
        return Err(err("服务消息过大"));
    }
    let mut bytes = vec![0; length];
    transfer(file, &mut bytes, false, deadline)?;
    serde_json::from_slice(&bytes).map_err(|_| err("服务消息无效"))
}

fn open_broker_pipe() -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(windows_support::Win32::Storage::FileSystem::FILE_FLAG_OVERLAPPED)
        .open(PIPE)
}

fn broker_pipe_pid(file: &File) -> io::Result<u32> {
    let mut pid = 0;
    if unsafe { GetNamedPipeServerProcessId(file.as_raw_handle(), &mut pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(pid)
}

pub fn request(value: &Value) -> io::Result<Value> {
    if update_required() {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "TUN 服务需要更新，请在 TUN 模式内点击修复服务并完成管理员授权",
        ));
    }
    let manager =
        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).map_err(err)?;
    let service = manager
        .open_service(NAME, ServiceAccess::QUERY_STATUS)
        .map_err(err)?;
    if service.query_status().map_err(err)?.current_state == ServiceState::Stopped {
        match value.get("action").and_then(Value::as_str) {
            Some("start" | "dns_artifact_begin" | "dns_artifact_part" | "dns_artifact_commit") => {
                match manager
                    .open_service(NAME, ServiceAccess::START)
                    .map_err(err)?
                    .start::<&str>(&[])
                {
                    Ok(()) => {}
                    Err(windows_service::Error::Winapi(error))
                        if error.raw_os_error() == Some(ERROR_SERVICE_ALREADY_RUNNING as i32) => {}
                    Err(error) => return Err(err(error)),
                }
            }
            Some("status" | "stop") => {
                return Ok(json!({"ok":true,"enabled":false,"dns_settings_version":3}));
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "TUN 服务未运行",
                ));
            }
        }
    }
    let deadline = Instant::now() + Duration::from_secs(18);
    let mut file = loop {
        match open_broker_pipe() {
            Ok(f) => break f,
            Err(e) if matches!(e.raw_os_error(), Some(2 | 231)) && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(30))
            }
            Err(e) => return Err(e),
        }
    };
    // Only accept the registered service as the server (prevents pipe squatting).
    let pid = broker_pipe_pid(&file)?;
    let manager =
        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).map_err(err)?;
    let status = manager
        .open_service(NAME, ServiceAccess::QUERY_STATUS)
        .map_err(err)?
        .query_status()
        .map_err(err)?;
    if status.process_id != Some(pid) {
        return Err(err("TUN 服务身份不匹配"));
    }
    send(&mut file, value, deadline)?;
    let response = receive(&mut file, deadline)?;
    let mut ack = [1];
    let _ = transfer(&mut file, &mut ack, true, deadline);
    if response.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err(err(response
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("TUN 服务请求失败")));
    }
    Ok(response)
}

fn handle(file: &mut File, owner: &str) -> io::Result<Value> {
    let mut pid = 0;
    if unsafe { GetNamedPipeClientProcessId(file.as_raw_handle(), &mut pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let parent = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | 0x00100000, 0, pid) };
    if parent.is_null() {
        return Err(io::Error::last_os_error());
    }
    let sid = sid_for_process(parent);
    if !matches!(sid.as_deref(),Ok(value) if value==owner) {
        unsafe {
            CloseHandle(parent);
        }
        return Err(err("当前用户无权使用此服务"));
    }
    let value = receive(file, Instant::now() + Duration::from_secs(3));
    let result = (|| {
        let value = value?;
        let mut session = SESSION.lock().unwrap();
        if session.as_ref().is_some_and(|s| s.pid != pid) {
            return Err(err("TUN 已由其他引擎使用"));
        }
        match value.get("action").and_then(Value::as_str).unwrap_or("") {
            "start" => {
                if STOP.load(Ordering::Relaxed) {
                    return Err(err("TUN 服务正在停止"));
                }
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
                let binary = std::env::current_exe()?
                    .parent()
                    .ok_or_else(|| err("无效服务目录"))?
                    .join(crate::managed::CORE_BINARY_NAME);
                let directory = binary
                    .parent()
                    .ok_or_else(|| err("无效服务目录"))?
                    .join("runtime");
                let process = crate::tun_bridge::start_tun_core(&binary, directory.clone(), &mut config)?;
                let owned = unsafe { OpenProcess(0x00100000, 0, pid) };
                if owned.is_null() {
                    return Err(io::Error::last_os_error());
                }
                *session = Some(Session {
                    pid,
                    parent: owned as usize,
                    process: Some(process),
                    binary,
                    directory,
                    config,
                    restart: RestartState::AwaitingAck,
                    recovery: None,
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
                if session
                    .as_mut()
                    .is_some_and(|s| s.restart.cancel_in_flight())
                {
                    // Release SESSION while the watcher finishes the outstanding
                    // start. Never acknowledge stop before its routes are gone.
                    let (guard, _) = SESSION_RELEASED
                        .wait_timeout_while(session, Duration::from_secs(14), |slot| {
                            slot.as_ref()
                                .is_some_and(|s| s.restart == RestartState::Stopping)
                        })
                        .unwrap();
                    if guard.is_some() {
                        return Err(err("TUN 内核仍在关闭，等待清理超时"));
                    }
                } else {
                    session.take();
                }
                crate::dns_artifact::clear();
                Ok(json!({"ok":true,"enabled":false}))
            }
            "status" => {
                let mut enabled = false;
                let mut recovery = None;
                if let Some(session) = session.as_mut() {
                    enabled = session.process.as_mut().is_some_and(|process| process.alive());
                    if !enabled {
                        recovery = Some(session.recovery.as_deref().unwrap_or("TUN 内核恢复中"));
                    } else {
                        recovery = session.recovery.as_deref();
                    }
                }
                Ok(json!({"ok":true,"enabled":enabled,"recovering":recovery,"dns_settings_version":3}))
            }
            _ => Err(err("未知服务操作")),
        }
    })();
    unsafe {
        CloseHandle(parent);
    }
    result
}

windows_service::define_windows_service!(service_entry, service_main);
fn service_main(_: Vec<OsString>) {
    let _ = run();
}
fn run() -> io::Result<()> {
    // A previous broker may have been terminated with a session still up.
    // Nothing owns the stale adapter's routes at this point, so take them down
    // before the next core can reuse the adapter.
    crate::windows::cleanup_stale();
    let status = service_control_handler::register(NAME, |event| match event {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            STOP.store(true, Ordering::Relaxed);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })
    .map_err(err)?;
    let state = |current_state| ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::ZERO,
        process_id: None,
    };
    status
        .set_service_status(state(ServiceState::Running))
        .map_err(err)?;
    let watcher = thread::spawn(|| {
        while !STOP.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(250));
            let health_work = {
                let mut session = SESSION.lock().unwrap();
                if session.as_ref().is_some_and(
                    |s| unsafe { WaitForSingleObject(s.parent as HANDLE, 0) } != WAIT_TIMEOUT,
                ) {
                    session.take();
                    None
                } else if let Some(s) = session.as_mut() {
                    let alive = s.process.as_mut().is_some_and(|process| process.alive());
                    if alive && s.next_health <= Instant::now() && !STOP.load(Ordering::Relaxed) {
                        s.next_health = Instant::now() + Duration::from_secs(2);
                        s.process
                            .as_ref()
                            .map(|process| (s.pid, process.health_probe(s.config.clone())))
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            if let Some((pid, probe)) = health_work {
                let health = probe.verify();
                let mut session = SESSION.lock().unwrap();
                if let Some(s) = session.as_mut().filter(|s| {
                    s.pid == pid
                        && unsafe { WaitForSingleObject(s.parent as HANDLE, 0) } == WAIT_TIMEOUT
                        && !STOP.load(Ordering::Relaxed)
                }) {
                    if s.process.as_ref().is_some_and(|p| p.matches_probe(&probe))
                        && s.config["dns"]["listen"].as_str() == probe.dns_listen()
                    {
                        match health {
                            Ok(()) => {
                                if s.health_failures != 0 {
                                    s.health_failures = 0;
                                    s.recovery = None;
                                }
                            }
                            Err(error) => {
                                s.health_failures = s.health_failures.saturating_add(1);
                                if s.health_failures < HEALTH_FAILURE_LIMIT {
                                    s.recovery = Some(error.to_string());
                                    continue;
                                }
                            }
                        }
                    }
                } else {
                    continue;
                }
            }
            let restart = {
                let mut session = SESSION.lock().unwrap();
                if session.as_ref().is_some_and(
                    |s| unsafe { WaitForSingleObject(s.parent as HANDLE, 0) } != WAIT_TIMEOUT,
                ) {
                    session.take();
                    None
                } else if let Some(s) = session.as_mut() {
                    if STOP.load(Ordering::Relaxed) {
                        None
                    } else {
                        let alive = s.process.as_mut().is_some_and(|process| process.alive());
                        if s.restart
                            .begin_if_due(Instant::now(), alive, s.health_failures)
                        {
                            let previous = s.process.take();
                            s.health_failures = 0;
                            s.recovery = Some("TUN 内核恢复中".to_owned());
                            Some((
                                previous,
                                s.binary.clone(),
                                s.directory.clone(),
                                s.config.clone(),
                            ))
                        } else if s.health_failures != 0 {
                            s.recovery = Some("TUN 内核健康检查失败，正在确认".to_owned());
                            None
                        } else {
                            None
                        }
                    }
                } else {
                    None
                }
            };
            if let Some((previous, binary, directory, mut config)) = restart {
                if let Some(mut previous) = previous {
                    previous.terminate_failed_tun();
                    drop(previous);
                }
                crate::windows::cleanup_stale();
                let wanted = SESSION
                    .lock()
                    .unwrap()
                    .as_ref()
                    .is_some_and(Session::restart_wanted);
                let result = if wanted {
                    crate::tun_bridge::start_tun_core(&binary, directory, &mut config)
                } else {
                    Err(err("TUN 恢复已取消"))
                };
                let mut session = SESSION.lock().unwrap();
                if let Some(s) = session.as_mut().filter(|s| s.restart_wanted()) {
                    match result {
                        Ok(process) => {
                            s.process = Some(process);
                            s.config = config;
                            s.recovery = None;
                            s.next_health = Instant::now() + Duration::from_secs(2);
                        }
                        Err(error) => s.recovery = Some(error.to_string()),
                    }
                    s.restart.finish(Instant::now());
                } else {
                    // Session::drop removes stale routes. Finish both drops
                    // before another call can acquire the adapter.
                    drop(result);
                    session.take();
                    SESSION_RELEASED.notify_all();
                }
            }
        }
        SESSION.lock().unwrap().take();
    });
    let owner = OWNER.get().ok_or_else(|| err("服务缺少用户标识"))?;
    let sddl = wide(&format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{owner})"));
    let mut descriptor = std::ptr::null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let pipe = unsafe {
        CreateNamedPipeW(
            wide(PIPE).as_ptr(),
            3 | 0x00080000 | windows_support::Win32::Storage::FileSystem::FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            8192,
            8192,
            1000,
            &mut attributes,
        )
    };
    if pipe == INVALID_HANDLE_VALUE {
        let error = io::Error::last_os_error();
        STOP.store(true, Ordering::Relaxed);
        unsafe {
            LocalFree(descriptor);
        }
        let _ = watcher.join();
        let _ = status.set_service_status(state(ServiceState::Stopped));
        return Err(error);
    }
    let mut file = unsafe { File::from_raw_handle(pipe) };
    // Reuse the first secured instance. Recreating it with FIRST_PIPE_INSTANCE
    // can fail while the previous client is still closing its own handle.
    while !STOP.load(Ordering::Relaxed) {
        let connected = pipe_io::connect(&file, &STOP).is_ok();
        if connected {
            let response = match handle(&mut file, owner) {
                Ok(v) => v,
                Err(e) => json!({"ok":false,"error":e.to_string()}),
            };
            let mut ack = [0];
            let acknowledged = send(
                &mut file,
                &response,
                Instant::now() + Duration::from_secs(2),
            )
            .is_ok() && transfer(
                    &mut file,
                    &mut ack,
                    false,
                    Instant::now() + Duration::from_secs(2),
                ).is_ok() && ack == [1];
            let mut session = SESSION.lock().unwrap();
            if session.as_mut().is_some_and(|s| !s.restart.accept_reply(acknowledged)) {
                session.take();
                crate::dns_artifact::clear();
            }
        }
        unsafe {
            DisconnectNamedPipe(pipe);
        }
    }
    drop(file);
    unsafe {
        LocalFree(descriptor);
    }
    STOP.store(true, Ordering::Relaxed);
    let _ = watcher.join();
    status
        .set_service_status(state(ServiceState::Stopped))
        .map_err(err)?;
    Ok(())
}

pub fn entry() -> io::Result<()> {
    let args: Vec<_> = std::env::args().collect();
    if args.iter().any(|a| a == "--install") {
        let owner = args
            .windows(2)
            .find(|w| w[0] == "--owner-sid")
            .map(|w| w[1].clone())
            .ok_or_else(|| err("缺少用户标识"))?;
        if !owner.starts_with("S-1-")
            || !owner
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b'S' || b == b'-')
        {
            return Err(err("无效用户标识"));
        }
        return install(&owner);
    }
    if args.iter().any(|a| a == "--uninstall") {
        return uninstall();
    }
    let owner = args
        .windows(2)
        .find(|w| w[0] == "--owner-sid")
        .map(|w| w[1].clone())
        .ok_or_else(|| err("缺少用户标识"))?;
    let _ = OWNER.set(owner);
    service_dispatcher::start(NAME, service_entry).map_err(err)
}

fn reject_reparse(path: &std::path::Path) -> io::Result<()> {
    use std::os::windows::fs::MetadataExt;
    if fs::symlink_metadata(path)?.file_attributes() & 0x400 != 0 {
        return Err(err("服务目录不允许使用重解析点"));
    }
    Ok(())
}
fn protect_program(path: &std::path::Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    let text = wide("O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)");
    let mut descriptor = std::ptr::null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text.as_ptr(),
            1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let path: Vec<_> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let ok = unsafe {
        SetFileSecurityW(
            path.as_ptr(),
            OWNER_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION,
            descriptor,
        )
    };
    let error = io::Error::last_os_error();
    unsafe {
        LocalFree(descriptor);
    }
    if ok == 0 {
        return Err(error);
    }
    Ok(())
}

fn program_files_dir() -> io::Result<PathBuf> {
    use windows_support::Win32::System::Registry::*;
    let mut path = vec![0u16; 32768];
    let mut length = (path.len() * 2) as u32;
    let result = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            wide(r"SOFTWARE\Microsoft\Windows\CurrentVersion").as_ptr(),
            wide("ProgramFilesDir").as_ptr(),
            RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
            std::ptr::null_mut(),
            path.as_mut_ptr().cast(),
            &mut length,
        )
    };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    let length = (length as usize / 2).saturating_sub(1).min(path.len());
    let result = PathBuf::from(String::from_utf16_lossy(&path[..length]));
    if !result.is_absolute() {
        return Err(err("系统程序目录无效"));
    }
    Ok(result)
}

fn install(owner: &str) -> io::Result<()> {
    if !is_elevated() {
        return Err(err("安装 TUN 服务需要管理员权限"));
    }
    let source = std::env::current_exe()?
        .parent()
        .ok_or_else(|| err("无效安装目录"))?
        .to_path_buf();
    use sha2::{Digest, Sha256};
    let core_bytes = fs::read(source.join(crate::managed::CORE_BINARY_NAME))?;
    let driver_bytes = fs::read(source.join("wintun.dll"))?;
    let driver_hash: String = Sha256::digest(&driver_bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if driver_hash != DRIVER_SHA256.trim() {
        return Err(err("Wintun 校验失败，拒绝安装提权服务"));
    }
    let digest = Sha256::digest(&core_bytes);
    let actual: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    if actual != KERNEL_SHA256.trim() {
        return Err(err("协议内核校验失败，拒绝安装提权服务"));
    }
    let program_files = program_files_dir()?;
    reject_reparse(&program_files)?;
    let product = program_files.join("LemonVPN");
    if product.exists() {
        reject_reparse(&product)?;
    } else {
        fs::create_dir(&product)?;
    }
    protect_program(&product)?;
    let directory = product.join("Service");
    if directory.exists() {
        reject_reparse(&directory)?;
    } else {
        fs::create_dir(&directory)?;
    }
    // The owner must also be protected: a filtered administrator token must
    // not retain file-owner WRITE_DAC through the original per-user SID.
    protect_program(&directory)?;
    let _lock = lock_installation(&product)?;
    let mut files = StagedFiles::new(&product)?;
    protect_program(files.directory())?;
    for name in [
        "lemonvpn-service.exe",
        crate::managed::CORE_BINARY_NAME,
        "wintun.dll",
        "mihomo.LICENSE.txt",
        "wintun.LICENSE.txt",
    ] {
        let target = directory.join(name);
        if fs::symlink_metadata(&target).is_ok() {
            reject_reparse(&target)?;
        }
        let staged = files.stage(target);
        match name {
            crate::managed::CORE_BINARY_NAME => fs::write(&staged, &core_bytes)?,
            "wintun.dll" => fs::write(&staged, &driver_bytes)?,
            _ => {
                fs::copy(source.join(name), &staged)
                    .map_err(|error| err(format!("无法暂存 {name}：{error}")))?;
            }
        }
        protect_program(&staged)?;
    }

    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(err)?;
    let access = ServiceAccess::START
        | ServiceAccess::STOP
        | ServiceAccess::QUERY_STATUS
        | ServiceAccess::CHANGE_CONFIG;
    let existing = match manager.open_service(
        NAME,
        access
            | ServiceAccess::QUERY_CONFIG
            | ServiceAccess::READ_CONTROL
            | ServiceAccess::WRITE_DAC,
    ) {
        Ok(service) => Some(service),
        Err(windows_service::Error::Winapi(error))
            if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) =>
        {
            None
        }
        Err(error) => return Err(err(error)),
    };
    let executable = directory.join("lemonvpn-service.exe");
    let command = format!("\"{}\" --run --owner-sid {owner}", executable.display());
    let dacl = format!("D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWRPLORC;;;{owner})");
    let descriptor = ServiceDacl::from_sddl(&dacl)?;
    let previous = if let Some(service) = &existing {
        let config = service.query_config().map_err(err)?;
        let old_dacl = service_dacl(service)?;
        let state = service.query_status().map_err(err)?.current_state;
        let was_running = !matches!(state, ServiceState::Stopped | ServiceState::StopPending);
        Some((config, old_dacl, was_running))
    } else {
        None
    };

    let mut created = None;
    let mut stopped = false;
    let install_result = (|| {
        if let Some(service) = &existing {
            // Block an on-demand start while the broker files are being replaced.
            change_broker_config(service, None, Scm::SERVICE_DISABLED)?;
            stop_broker(service)?;
            stopped = true;
        }
        files.replace()?;
        let service = if let (Some(service), Some((config, _, _))) = (&existing, &previous) {
            set_service_dacl(service, descriptor.0)?;
            let start_type = if config.start_type == ServiceStartType::Disabled {
                ServiceStartType::OnDemand
            } else {
                config.start_type
            };
            change_broker_config(
                service,
                Some(std::ffi::OsStr::new(&command)),
                start_type as u32,
            )?;
            service
        } else {
            let service = created.insert(
                manager
                    .create_service(
                        &ServiceInfo {
                            name: NAME.into(),
                            display_name: "LemonVPN TUN 服务".into(),
                            service_type: ServiceType::OWN_PROCESS,
                            start_type: ServiceStartType::OnDemand,
                            error_control: ServiceErrorControl::Normal,
                            executable_path: executable,
                            launch_arguments: vec![
                                "--run".into(),
                                "--owner-sid".into(),
                                owner.into(),
                            ],
                            dependencies: vec![],
                            account_name: None,
                            account_password: None,
                        },
                        access | ServiceAccess::DELETE | ServiceAccess::WRITE_DAC,
                    )
                    .map_err(err)?,
            );
            set_service_dacl(service, descriptor.0)?;
            service
        };
        start_broker(service)
    })();

    if let Err(error) = install_result {
        let rollback = (|| {
            if let Some(service) = existing.as_ref().filter(|_| stopped).or(created.as_ref()) {
                change_broker_config(service, None, Scm::SERVICE_DISABLED)?;
                stop_broker(service)?;
            }
            files.rollback()?;
            if let (Some(service), Some((config, old_dacl, was_running))) = (&existing, previous) {
                set_service_dacl(service, old_dacl.as_ptr() as PSECURITY_DESCRIPTOR)?;
                change_broker_config(
                    service,
                    Some(config.executable_path.as_os_str()),
                    config.start_type as u32,
                )?;
                if was_running
                    && (stopped
                        || service.query_status().map_err(err)?.current_state
                            == ServiceState::Stopped)
                {
                    start_broker(service)?;
                }
            }
            if let Some(service) = &created {
                service.delete().map_err(err)?;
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
    // Keep recovery settings on upgrades. A newly registered broker needs a
    // recovery policy in case it exits after the installer has completed.
    if let Some(service) = created {
        use windows_service::service::{
            ServiceAction, ServiceActionType, ServiceFailureActions, ServiceFailureResetPeriod,
        };
        let actions = [2, 5, 10]
            .into_iter()
            .map(|seconds| ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(seconds),
            })
            .collect();
        if let Err(error) = service.update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86400)),
            reboot_msg: None,
            command: None,
            actions: Some(actions),
        }) {
            eprintln!("lemonvpn-service: 无法设置服务自动恢复策略：{error}");
        }
    }
    Ok(())
}

fn stop_broker(service: &Service) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut stop_sent = false;
    loop {
        match service.query_status().map_err(err)?.current_state {
            ServiceState::Stopped => return Ok(()),
            ServiceState::StartPending | ServiceState::StopPending => {}
            _ if !stop_sent => match service.stop() {
                Ok(_) => stop_sent = true,
                Err(windows_service::Error::Winapi(error))
                    if error.raw_os_error() == Some(ERROR_SERVICE_NOT_ACTIVE as i32) =>
                {
                    return Ok(())
                }
                Err(error) => return Err(err(error)),
            },
            _ => {}
        }
        if Instant::now() >= deadline {
            return Err(err("TUN 服务未能停止"));
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn start_broker(service: &Service) -> io::Result<()> {
    match service.start::<&str>(&[]) {
        Ok(()) => {}
        Err(windows_service::Error::Winapi(error))
            if error.raw_os_error() == Some(ERROR_SERVICE_ALREADY_RUNNING as i32) => {}
        Err(error) => return Err(err(error)),
    }
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let status = service.query_status().map_err(err)?;
        match status.current_state {
            ServiceState::Running => {
                if let Ok(pid) = open_broker_pipe().and_then(|file| broker_pipe_pid(&file)) {
                    if status.process_id == Some(pid) {
                        return Ok(());
                    }
                }
            }
            ServiceState::Stopped => {
                return Err(err(format!("TUN 服务启动后退出（{:?}）", status.exit_code)))
            }
            _ => {}
        }
        if Instant::now() >= deadline {
            return Err(err("TUN 服务启动后未能提供 IPC"));
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn change_broker_config(
    service: &Service,
    command: Option<&std::ffi::OsStr>,
    start_type: u32,
) -> io::Result<()> {
    use std::{os::windows::ffi::OsStrExt, ptr::null};
    let command = command.map(|value| value.encode_wide().chain([0]).collect::<Vec<u16>>());
    let ok = unsafe {
        Scm::ChangeServiceConfigW(
            service.raw_handle().cast(),
            Scm::SERVICE_NO_CHANGE,
            start_type,
            Scm::SERVICE_NO_CHANGE,
            command.as_ref().map_or(null(), |value| value.as_ptr()),
            null(),
            std::ptr::null_mut(),
            null(),
            null(),
            null(),
            null(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

struct ServiceDacl(PSECURITY_DESCRIPTOR);

impl ServiceDacl {
    fn from_sddl(value: &str) -> io::Result<Self> {
        let mut descriptor = std::ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(value).as_ptr(),
                1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(descriptor))
    }
}

impl Drop for ServiceDacl {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

fn service_dacl(service: &Service) -> io::Result<Vec<u32>> {
    let mut size = 0;
    let ok = unsafe {
        Scm::QueryServiceObjectSecurity(
            service.raw_handle().cast(),
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            0,
            &mut size,
        )
    };
    if ok == 0
        && io::Error::last_os_error().raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32)
    {
        return Err(io::Error::last_os_error());
    }
    let mut buffer = vec![0u32; (size as usize).div_ceil(4)];
    let ok = unsafe {
        Scm::QueryServiceObjectSecurity(
            service.raw_handle().cast(),
            DACL_SECURITY_INFORMATION,
            buffer.as_mut_ptr().cast(),
            size,
            &mut size,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(buffer)
}

fn set_service_dacl(service: &Service, descriptor: PSECURITY_DESCRIPTOR) -> io::Result<()> {
    if unsafe {
        Scm::SetServiceObjectSecurity(
            service.raw_handle().cast(),
            DACL_SECURITY_INFORMATION,
            descriptor,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn uninstall() -> io::Result<()> {
    if !is_elevated() {
        return Err(err("卸载 TUN 服务需要管理员权限"));
    }
    let program_files = program_files_dir()?;
    reject_reparse(&program_files)?;
    let product = program_files.join("LemonVPN");
    let _lock = if product.exists() {
        reject_reparse(&product)?;
        Some(lock_installation(&product)?)
    } else {
        None
    };
    let manager =
        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).map_err(err)?;
    let service = manager
        .open_service(
            NAME,
            ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS,
        )
        .map_err(err)?;
    stop_broker(&service)?;
    service.delete().map_err(err)?;
    // The service is gone, so no session can own these routes any more.
    crate::windows::cleanup_stale();
    let directory = product.join("Service");
    if fs::symlink_metadata(&directory).is_ok() {
        reject_reparse(&directory)?;
        if let Err(error) = fs::remove_dir_all(&directory) {
            eprintln!("lemonvpn-service: 无法清理服务目录：{error}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Duration, Instant, RestartState, HEALTH_FAILURE_LIMIT, RETRY_DELAY};

    #[test]
    fn lost_start_ack_discards_only_an_unconfirmed_lease() {
        let mut state = RestartState::AwaitingAck;
        assert!(!state.begin_if_due(Instant::now(), false, u8::MAX));
        assert!(!state.accept_reply(false));
        assert!(state.accept_reply(true));
        assert!(state.accept_reply(false));
        assert!(state.begin_if_due(Instant::now(), false, 0));
        assert!(state.accept_reply(false));
        assert_eq!(state, RestartState::Restarting);
    }

    #[test]
    fn unhealthy_core_obeys_backoff_after_a_failed_restart() {
        let now = Instant::now();
        let mut state = RestartState::ReadyAt(now);
        assert!(!state.begin_if_due(now, true, HEALTH_FAILURE_LIMIT - 1));
        assert!(state.begin_if_due(now, true, HEALTH_FAILURE_LIMIT));

        // Retry timing starts after the attempt, even if the old failure
        // counter was already at its limit and no process remains.
        let finished = now + Duration::from_secs(5);
        state.finish(finished);
        assert!(!state.begin_if_due(finished + Duration::from_millis(250), false, u8::MAX));
        assert!(!state.begin_if_due(finished + Duration::from_secs(2), true, u8::MAX));
        assert!(state.begin_if_due(finished + RETRY_DELAY, false, 0));
    }

    #[test]
    fn stop_reserves_the_adapter_until_in_flight_restart_is_discarded() {
        let now = Instant::now();
        let mut state = RestartState::ReadyAt(now);
        assert!(!state.cancel_in_flight());
        assert!(state.begin_if_due(now, false, 0));
        assert!(state.still_wanted(true, false));
        assert!(!state.begin_if_due(now + RETRY_DELAY, false, u8::MAX));
        assert!(state.cancel_in_flight());
        assert!(!state.still_wanted(true, false));
        assert!(!state.begin_if_due(now + RETRY_DELAY, false, u8::MAX));
        assert!(state.cancel_in_flight());
        assert_eq!(state, RestartState::Stopping);
    }

    #[test]
    fn owner_exit_or_service_shutdown_discards_restart() {
        let state = RestartState::Restarting;
        assert!(!state.still_wanted(false, false));
        assert!(!state.still_wanted(true, true));
    }
}
