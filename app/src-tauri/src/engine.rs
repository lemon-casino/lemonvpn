//! Engine sidecar supervision for the LemonVPN desktop shell.
//!
//! The shell never proxies traffic itself: it starts the engine as a separate
//! process, waits for its loopback health endpoint, and kills it on exit. The
//! sidecar hosts the shared engine library; its legacy filename is retained
//! for compatibility with existing installations.

use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
#[cfg(test)]
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Port the engine listens on unless `LEMONVPN_ENGINE_PORT` overrides it.
pub const DEFAULT_PORT: u16 = 18080;

const HEALTH_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_millis(700);
const READ_TIMEOUT: Duration = Duration::from_millis(500);
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const RETRY_INTERVAL: Duration = Duration::from_millis(150);

/// Exit code the engine uses when it cannot bind its port; see
/// `sidecar-stub/src/main.rs`.
const ENGINE_EXIT_PORT_IN_USE: i32 = 3;

/// Lines kept for the log window; the oldest are dropped first.
const LOG_CAPACITY: usize = 500;
static JOURNAL: OnceLock<Option<lemonvpn_engine_platform::diagnostics::Journal>> = OnceLock::new();

/// Restart attempts before the supervisor gives up and turns the proxy off.
const MAX_RESTARTS: u32 = 5;
/// Require repeated failed local checks before recovering a live but hung child.
const MAX_HEALTH_FAILURES: u32 = 3;
// Three full probe budgets plus two 2s supervisor intervals. Fast failures
// (e.g. connections reset under load) must not shorten this grace period.
const SILENCE_GRACE: Duration = Duration::from_secs(10);

/// An engine that stays up this long earns a fresh restart budget.
const STABLE_PERIOD: Duration = Duration::from_secs(60);

/// What the shell reports to the UI.
#[derive(Clone, serde::Serialize)]
pub struct EngineStatus {
    /// One of `running`, `restarting`, `port_in_use`, `unhealthy`, `failed`,
    /// `missing`, `stopped`.
    pub state: String,
    /// Human-readable detail: which binary, which port, or what failed.
    pub detail: String,
}

pub struct Engine {
    /// Serializes spawn/health/restart against shutdown.
    lifecycle: Mutex<()>,
    wake: (Mutex<()>, Condvar),
    child: Mutex<Option<Child>>,
    status: Mutex<EngineStatus>,
    port: u16,
    desktop_proxy_secret: Option<String>,
    // Non-secret. The same desktop's replacement engines share this ID.
    desktop_session: Option<String>,
    /// Engine stderr plus the shell's supervision lines, shared with the
    /// reader thread and the log window.
    logs: Arc<Mutex<VecDeque<String>>>,
    started: Instant,
    /// Set by `shutdown` so the supervisor does not fight an intentional stop.
    stopping: AtomicBool,
    restarts: Mutex<u32>,
    health_failures: Mutex<HealthFailures>,
    last_start: Mutex<Option<Instant>>,
    path: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    resources: Option<PathBuf>,
    owned_datapath: AtomicBool,
}

impl Engine {
    /// Builds the supervisor and performs the first start.
    pub fn start(resources: PathBuf) -> Self {
        JOURNAL.get_or_init(|| {
            lemonvpn_engine_platform::diagnostics::Journal::new(
                crate::instance::data_dir().join("logs"),
                "desktop",
            )
            .ok()
        });
        Self::start_configured(
            port_from_env(), resolve_engine_path(), Some(crate::instance::data_dir()), Some(resources),
        )
    }

    #[cfg(test)]
    fn start_at(port: u16, path: Option<PathBuf>, data_dir: Option<PathBuf>) -> Self {
        Self::start_configured(port, path, data_dir, None)
    }

    fn start_configured(port: u16, path: Option<PathBuf>, data_dir: Option<PathBuf>, resources: Option<PathBuf>) -> Self {
        let engine = Engine {
            lifecycle: Mutex::new(()),
            wake: (Mutex::new(()), Condvar::new()),
            child: Mutex::new(None),
            port,
            desktop_proxy_secret: lemonvpn_engine_platform::managed::random_secret().ok(),
            desktop_session: lemonvpn_engine_platform::managed::random_secret().ok(),
            logs: Arc::new(Mutex::new(VecDeque::new())),
            started: Instant::now(),
            stopping: AtomicBool::new(false),
            restarts: Mutex::new(0),
            health_failures: Mutex::new(HealthFailures::default()),
            last_start: Mutex::new(None),
            path,
            data_dir,
            resources,
            owned_datapath: AtomicBool::new(false),
            status: Mutex::new(EngineStatus {
                state: "stopped".to_string(),
                detail: String::new(),
            }),
        };
        engine.spawn_once();
        engine
    }

    fn child_command(&self, path: &std::path::Path) -> Command {
        let mut command = Command::new(path);
        command.env("LEMONVPN_ENGINE_PORT", self.port.to_string());
        command.env("LEMONVPN_PARENT_PID", std::process::id().to_string());
        command.env_remove("LEMONVPN_DESKTOP_SESSION");
        if let Some(session) = &self.desktop_session {
            command.env("LEMONVPN_DESKTOP_SESSION", session);
        }
        command.env_remove("LEMONVPN_DESKTOP_PROXY_SECRET");
        if let Some(secret) = &self.desktop_proxy_secret {
            command.env("LEMONVPN_DESKTOP_PROXY_SECRET", secret);
        }
        if let Some(directory) = &self.data_dir {
            command.env("LEMONVPN_DATA_DIR", directory);
        }
        if let Some(directory) = &self.resources {
            command.env("LEMONVPN_RESOURCE_DIR", directory);
        }
        // Piped so the log window can show what the engine says; in a GUI
        // build inherited stdio goes nowhere.
        command.stderr(Stdio::piped());
        suppress_console_window(&mut command);
        command
    }

    /// Spawns the engine and waits for health. Used for the first start and
    /// for every restart.
    fn spawn_once(&self) {
        let port = self.port;
        if self.stopping.load(Ordering::SeqCst) {
            return;
        }
        let Some(path) = self.path.as_ref() else {
            let detail =
                "未找到引擎二进制:设置 LEMONVPN_ENGINE,或把 lemonvpn-engine-stub 放到应用同目录"
                    .to_string();
            self.log(&detail);
            *self.status.lock().unwrap() = EngineStatus {
                state: "missing".to_string(),
                detail,
            };
            return;
        };

        self.log(format!("启动引擎 {} (端口 {port})", path.display()));

        match self.child_command(path).spawn() {
            Ok(mut child) => {
                if let Some(stderr) = child.stderr.take() {
                    let logs = Arc::clone(&self.logs);
                    let started = self.started;
                    std::thread::spawn(move || {
                        const MAX_LINE_BYTES: usize = 64 * 1024;
                        let mut reader = BufReader::new(stderr);
                        let mut buf = Vec::new();
                        loop {
                            buf.clear();
                            match reader
                                .by_ref()
                                .take(MAX_LINE_BYTES as u64)
                                .read_until(b'\n', &mut buf)
                            {
                                Ok(0) => break,
                                Ok(_) => {
                                    while matches!(buf.last(), Some(b'\n' | b'\r')) {
                                        buf.pop();
                                    }
                                    let line = String::from_utf8_lossy(&buf).into_owned();
                                    push_line(&logs, started, line);
                                }
                                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {
                                    continue
                                }
                                Err(_) => break,
                            }
                        }
                    });
                }

                let status = match wait_for_health(port, &mut child, HEALTH_TIMEOUT, &self.stopping)
                {
                    Ok(()) => EngineStatus {
                        state: "running".to_string(),
                        detail: format!("{} 已在 127.0.0.1:{port} 就绪", path.display()),
                    },
                    Err(HealthFailure::PortInUse) => {
                        self.owned_datapath.store(false, Ordering::SeqCst);
                        EngineStatus {
                            state: "port_in_use".to_string(),
                            detail: format!(
                                "127.0.0.1:{port} 已被其他进程占用,本次启动的 {} 无法绑定该端口",
                                path.display()
                            ),
                        }
                    }
                    Err(HealthFailure::ChildExited(code)) => EngineStatus {
                        state: "unhealthy".to_string(),
                        detail: match code {
                            Some(code) => {
                                format!("{} 启动后立即退出(退出码 {code})", path.display())
                            }
                            None => format!("{} 启动后立即退出", path.display()),
                        },
                    },
                    Err(HealthFailure::TimedOut) => EngineStatus {
                        state: "unhealthy".to_string(),
                        detail: format!("{} 已启动,但 /health 未在 10 秒内响应", path.display()),
                    },
                    Err(HealthFailure::Cancelled) => EngineStatus {
                        state: "stopped".to_string(),
                        detail: "引擎启动已取消".to_string(),
                    },
                };
                self.log(&status.detail);
                if status.state == "running" {
                    *self.health_failures.lock().unwrap() = HealthFailures::default();
                    *self.last_start.lock().unwrap() = Some(Instant::now());
                    self.owned_datapath.store(true, Ordering::SeqCst);
                    *self.child.lock().unwrap() = Some(child);
                } else {
                    // A failed health check must not leave a live child holding
                    // the port while the supervisor starts another process.
                    terminate_child(&mut child);
                }
                *self.status.lock().unwrap() = status;
            }
            Err(err) => {
                let detail = format!("启动 {} 失败:{err}", path.display());
                self.log(&detail);
                *self.status.lock().unwrap() = EngineStatus {
                    state: "unhealthy".to_string(),
                    detail,
                };
            }
        }
    }

    /// One supervision step: restarts a dead engine with exponential backoff.
    /// Returns true when the engine gave up, in which case the caller must
    /// turn the system proxy off so it does not point at a dead port.
    pub fn tick(&self, on_exit: impl FnOnce()) -> bool {
        let _lifecycle = self.lifecycle.lock().unwrap();
        if self.stopping.load(Ordering::SeqCst) {
            return false;
        }

        match self.child_state() {
            ChildState::Running => {
                let pid = self.child.lock().unwrap().as_ref().map(Child::id);
                let started = Instant::now();
                let health = pid
                    .map(|pid| probe_until(self.port, pid, started + PROBE_TIMEOUT, &self.stopping))
                    .unwrap_or(Probe::Silent);
                if self.stopping.load(Ordering::SeqCst) {
                    return false;
                }
                let (recover, failures) = {
                    let mut streak = self.health_failures.lock().unwrap();
                    let recover = streak.record(&health, started, Instant::now());
                    (recover, streak.count)
                };
                if matches!(health, Probe::Ready) {
                    if let Some(started) = *self.last_start.lock().unwrap() {
                        if started.elapsed() >= STABLE_PERIOD {
                            *self.restarts.lock().unwrap() = 0;
                        }
                    }
                    return false;
                }
                if !recover {
                    let reason = if health == Probe::Foreign {
                        "响应身份不匹配"
                    } else {
                        "未收到完整响应"
                    };
                    self.log(format!(
                        "本机引擎健康检查失败，已连续 {failures} 次（{reason}）"
                    ));
                    return false;
                }
                // Kill only the child we spawned. A different process answering
                // on this port is never sent TUN/API commands or adopted.
                if let Some(mut child) = self.child.lock().unwrap().take() {
                    terminate_child(&mut child);
                }
                if matches!(health, Probe::Foreign) {
                    self.owned_datapath.store(false, Ordering::SeqCst);
                    *self.status.lock().unwrap() = EngineStatus {
                        state: "port_in_use".into(),
                        detail: "引擎端口由其他进程响应，已停止接管".into(),
                    };
                    return true;
                }
                self.log("引擎进程仍在，但本机接口连续无响应，开始恢复");
                on_exit();
                *self.status.lock().unwrap() = EngineStatus {
                    state: "unhealthy".into(),
                    detail: "本机引擎接口连续无响应".into(),
                };
            }
            ChildState::Exited(code) => {
                self.log(match code {
                    Some(code) => format!("引擎进程已退出(退出码 {code})"),
                    None => "引擎进程已退出".to_string(),
                });
                // Restore capture routes before attempting another process,
                // rather than leaving traffic trapped throughout retry backoff.
                on_exit();
            }
            ChildState::Absent => {}
        }

        let state = self.status().state;
        if matches!(
            state.as_str(),
            "missing" | "failed" | "stopped" | "port_in_use"
        ) {
            return false;
        }

        let attempt = {
            let mut restarts = self.restarts.lock().unwrap();
            *restarts += 1;
            *restarts
        };

        if attempt > MAX_RESTARTS {
            let detail = format!("引擎连续 {MAX_RESTARTS} 次重启失败,已停止自动重启");
            self.log(&detail);
            eprintln!("lemonvpn: {detail}");
            *self.status.lock().unwrap() = EngineStatus {
                state: "failed".to_string(),
                detail,
            };
            return true;
        }

        let backoff = backoff_for(attempt);
        self.log(format!(
            "第 {attempt} 次重启将在 {:.0} 秒后开始",
            backoff.as_secs_f32()
        ));
        eprintln!(
            "lemonvpn: 引擎退出,第 {attempt} 次重启将在 {:.0} 秒后开始",
            backoff.as_secs_f32()
        );
        *self.status.lock().unwrap() = EngineStatus {
            state: "restarting".to_string(),
            detail: format!(
                "引擎已退出,{:.0} 秒后第 {attempt} 次重启",
                backoff.as_secs_f32()
            ),
        };

        let _wait = self
            .wake
            .1
            .wait_timeout_while(self.wake.0.lock().unwrap(), backoff, |_| {
                !self.stopping.load(Ordering::SeqCst)
            })
            .unwrap();
        drop(_wait);
        if self.stopping.load(Ordering::SeqCst) {
            return false;
        }
        self.spawn_once();
        self.status().state == "port_in_use"
    }

    fn child_state(&self) -> ChildState {
        let mut child = self.child.lock().unwrap();
        let Some(running) = child.as_mut() else {
            return ChildState::Absent;
        };
        match running.try_wait() {
            Ok(Some(exit)) => {
                *child = None;
                ChildState::Exited(exit.code())
            }
            Ok(None) | Err(_) => ChildState::Running,
        }
    }

    pub fn status(&self) -> EngineStatus {
        self.status.lock().unwrap().clone()
    }

    /// The loopback port this engine was started on.
    pub fn system_proxy_port(&self) -> u16 {
        self.data_dir.as_ref()
            .and_then(|dir| std::fs::read(dir.join("desktop-proxy-port.json")).ok())
            .and_then(|raw| serde_json::from_slice::<u16>(&raw).ok())
            .filter(|port| *port != 0)
            .unwrap_or(self.port)
    }

    pub fn proxy_port_request(&self, port: Option<u16>) -> Result<serde_json::Value, String> {
        let _lifecycle = self.lifecycle.lock().unwrap();
        if self.stopping.load(Ordering::SeqCst) || self.status().state != "running" {
            return Err("引擎未就绪".into());
        }
        let secret = self.desktop_proxy_secret.as_deref().ok_or("无法初始化系统代理设置通道")?;
        let address = SocketAddr::from(([127, 0, 0, 1], self.port));
        let method = if port.is_some() { "PUT" } else { "GET" };
        let body = port.map(|port| port.to_string()).unwrap_or_default();
        let result = (|| -> std::io::Result<String> {
            let mut stream = lemonvpn_engine_platform::managed::connect_loopback(self.port, CONNECT_TIMEOUT)?;
            stream.set_read_timeout(Some(Duration::from_secs(90)))?;
            stream.set_write_timeout(Some(Duration::from_secs(3)))?;
            write!(stream,
                "{method} /api/v1/desktop/proxy-port HTTP/1.1\r\nHost: {address}\r\nX-LemonVPN-Desktop-Proxy: {secret}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )?;
            let mut response = String::new();
            stream.take(32 * 1024).read_to_string(&mut response)?;
            Ok(response)
        })().map_err(|e| format!("读取引擎端口设置失败：{e}"))?;
        let (head, body) = result.split_once("\r\n\r\n").ok_or("引擎响应格式无效")?;
        let value: serde_json::Value = serde_json::from_str(body).map_err(|e| e.to_string())?;
        if head.lines().next().and_then(|line| line.split_whitespace().nth(1)) != Some("200") {
            return Err(value.pointer("/error/message").and_then(|v| v.as_str())
                .unwrap_or("当前引擎不支持修改系统代理端口").to_owned());
        }
        Ok(value)
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// A failed or foreign listener never grants permission to clean up TUN.
    pub fn owned_datapath(&self) -> bool {
        self.owned_datapath.load(Ordering::SeqCst)
    }

    /// The recent engine output, oldest first.
    pub fn logs(&self) -> String {
        let logs = self.logs.lock().unwrap();
        let memory=logs.iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join("\n");
        drop(logs);
        let warnings=self.data_dir.as_ref().map(|dir|lemonvpn_engine_platform::diagnostics::tail(&dir.join("logs"),"engine")).unwrap_or_default();
        if warnings.is_empty(){memory}else{format!("{memory}\n\n--- 引擎警告与错误（包含历史记录） ---\n{warnings}")}
    }

    fn log(&self, line: impl AsRef<str>) {
        let line = line.as_ref();
        if let Some(journal) = JOURNAL.get().and_then(Option::as_ref) {
            journal.append(serde_json::json!({
                "unix_ms": std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis(),
                "message": line,
            }));
        }
        push_line(&self.logs, self.started, line);
    }

    /// Kills the engine process and stops the supervisor from restarting it.
    /// Safe to call more than once.
    pub fn shutdown(&self) {
        {
            let _wake = self.wake.0.lock().unwrap();
            self.stopping.store(true, Ordering::SeqCst);
            self.wake.1.notify_all();
        }
        let _lifecycle = self.lifecycle.lock().unwrap();
        if let Some(mut child) = self.child.lock().unwrap().take() {
            terminate_child(&mut child);
        }
        *self.status.lock().unwrap() = EngineStatus {
            state: "stopped".to_string(),
            detail: "引擎已停止".to_string(),
        };
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Prefixes the line with elapsed seconds so the log window can show ordering
/// without depending on the engine's own timestamps.
fn push_line(logs: &Mutex<VecDeque<String>>, started: Instant, line: impl AsRef<str>) {
    let mut logs = logs.lock().unwrap();
    if logs.len() >= LOG_CAPACITY {
        logs.pop_front();
    }
    logs.push_back(format!(
        "[{:>7.2}s] {}",
        started.elapsed().as_secs_f32(),
        line.as_ref()
    ));
}

/// The port the next engine start will use, read before the engine exists.
pub fn configured_port() -> u16 {
    port_from_env()
}

fn port_from_env() -> u16 {
    std::env::var("LEMONVPN_ENGINE_PORT")
        .ok()
        .and_then(|value| value.trim().parse().ok())
        .unwrap_or(DEFAULT_PORT)
}

/// Order: `LEMONVPN_ENGINE` → the bundled
/// stub (`lemonvpn-engine-stub`, what `bundle.externalBin` installs) beside the
/// shell binary → in debug builds, the stub built from this workspace.
fn resolve_engine_path() -> Option<PathBuf> {
    if let Ok(value) = std::env::var("LEMONVPN_ENGINE") {
        let path = PathBuf::from(&value);
        if path.is_file() {
            return Some(path);
        }
    }

    let exe_dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
    // Tauri strips the target triple from externalBin, so the sidecar lands next
    // to the shell as a plain `lemonvpn-engine-stub.exe`.
    let stub = exe_dir.join(exe_name("lemonvpn-engine-stub"));
    if stub.is_file() {
        return Some(stub);
    }

    if cfg!(debug_assertions) {
        // app/src-tauri/target/debug → four levels up is the repository root.
        let stub = exe_dir
            .join("../../../../sidecar-stub/target/debug")
            .join(exe_name("lemonvpn-engine-stub"));
        if stub.is_file() {
            return Some(stub);
        }
    }

    None
}

fn exe_name(base: &str) -> String {
    if cfg!(windows) {
        format!("{base}.exe")
    } else {
        base.to_string()
    }
}

/// What the supervisor sees when it looks at the child.
enum ChildState {
    Running,
    Exited(Option<i32>),
    Absent,
}

/// 1s, 2s, 4s, 8s, then 16s for every further attempt.
fn backoff_for(attempt: u32) -> Duration {
    Duration::from_secs(1 << attempt.saturating_sub(1).min(4))
}

/// Why the engine never became reachable.
enum HealthFailure {
    /// Another process holds the port, so the engine we spawned cannot bind it.
    PortInUse,
    /// The engine process exited before answering.
    ChildExited(Option<i32>),
    /// Nothing usable answered before the deadline.
    TimedOut,
    Cancelled,
}

/// One probe of the loopback health endpoint.
#[derive(Debug, PartialEq, Eq)]
enum Probe {
    /// Our child answered under its own identity.
    Ready,
    /// Something answered, but it is not the process we spawned.
    Foreign,
    /// Nothing answered this time.
    Silent,
}

#[derive(Default)]
struct HealthFailures {
    count: u32,
    since: Option<Instant>,
}

impl HealthFailures {
    fn record(&mut self, probe: &Probe, started: Instant, now: Instant) -> bool {
        if *probe == Probe::Ready {
            *self = Self::default();
            return false;
        }
        let since = *self.since.get_or_insert(started);
        self.count = self.count.saturating_add(1);
        self.count >= MAX_HEALTH_FAILURES
            && (*probe == Probe::Foreign || now.duration_since(since) >= SILENCE_GRACE)
    }
}

fn wait_for_health(
    port: u16,
    child: &mut Child,
    timeout: Duration,
    stopping: &AtomicBool,
) -> Result<(), HealthFailure> {
    let pid = child.id();
    let deadline = Instant::now() + timeout;

    while Instant::now() < deadline {
        if stopping.load(Ordering::SeqCst) {
            return Err(HealthFailure::Cancelled);
        }
        match child.try_wait() {
            Ok(Some(exit)) if exit.code() == Some(ENGINE_EXIT_PORT_IN_USE) => {
                return Err(HealthFailure::PortInUse)
            }
            Ok(Some(exit)) => return Err(HealthFailure::ChildExited(exit.code())),
            Ok(None) => {}
            Err(_) => return Err(HealthFailure::ChildExited(None)),
        }

        let result = probe_until(
            port,
            pid,
            deadline.min(Instant::now() + PROBE_TIMEOUT),
            stopping,
        );
        if stopping.load(Ordering::SeqCst) {
            return Err(HealthFailure::Cancelled);
        }
        match result {
            Probe::Ready => return Ok(()),
            Probe::Foreign => return Err(HealthFailure::PortInUse),
            Probe::Silent => {}
        }

        std::thread::sleep(RETRY_INTERVAL.min(deadline.saturating_duration_since(Instant::now())));
    }

    Err(HealthFailure::TimedOut)
}

/// Only a listener that names itself as `lemonvpn-{pid}` for the child we just
/// spawned is adopted: a bare `200` could come from any process that won the
/// port first, which is exactly the silent failure this check exists to catch.
fn probe_until(port: u16, pid: u32, deadline: Instant, stopping: &AtomicBool) -> Probe {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if stopping.load(Ordering::SeqCst) || remaining.is_zero() {
        return Probe::Silent;
    }
    let Ok(mut stream) = lemonvpn_engine_platform::managed::connect_loopback(port, CONNECT_TIMEOUT.min(remaining))
    else {
        return Probe::Silent;
    };
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero()
        || stream
            .set_write_timeout(Some(READ_TIMEOUT.min(remaining)))
            .is_err()
        || stream
            .write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .is_err()
    {
        return Probe::Silent;
    }

    let mut response = [0u8; 4096];
    let mut used = 0;
    while used < response.len() && !stopping.load(Ordering::SeqCst) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero()
            || stream
                .set_read_timeout(Some(READ_TIMEOUT.min(remaining)))
                .is_err()
        {
            break;
        }
        match stream.read(&mut response[used..]) {
            Ok(0) => return probe_response(&response[..used], pid, true).unwrap_or(Probe::Silent),
            Ok(read) => {
                used += read;
                if let Some(result) = probe_response(&response[..used], pid, false) {
                    return result;
                }
            }
            // A read timeout is only a cancellation checkpoint. Neither a
            // timeout nor a partial response resets the overall budget.
            Err(err) => match err.kind() {
                std::io::ErrorKind::Interrupted
                | std::io::ErrorKind::TimedOut
                | std::io::ErrorKind::WouldBlock => continue,
                _ => break,
            },
        }
    }
    Probe::Silent
}

// Never accept an identity from a header or a truncated response, nor mistake
// a slow partial body for a complete response from a foreign process.
fn probe_response(response: &[u8], pid: u32, eof: bool) -> Option<Probe> {
    let end = response.windows(4).position(|b| b == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&response[..end]);
    let body = &response[end + 4..];
    let length = head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("content-length")
            .then(|| value.trim())
    });
    let body = match length {
        Some(len) => body.get(..len.parse::<usize>().ok()?)?,
        None if eof => body,
        None => return None,
    };
    let mut status = head.lines().next()?.split_whitespace();
    let ours = status.next() == Some("HTTP/1.1")
        && status.next() == Some("200")
        && serde_json::from_slice::<serde_json::Value>(body).is_ok_and(|value| {
            value["instance"] == format!("lemonvpn-{pid}") && value["pid"] == pid
        });
    Some(if ours { Probe::Ready } else { Probe::Foreign })
}

#[cfg(unix)]
fn terminate_child(child: &mut Child) {
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    const SIGTERM: i32 = 15;
    if let Ok(Some(_)) = child.try_wait() {
        return;
    }
    let pid = child.id() as i32;
    if pid > 0 {
        unsafe {
            kill(pid, SIGTERM);
        }
    }
    let deadline = Instant::now() + Duration::from_millis(2500);
    while Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(_) => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(not(unix))]
fn terminate_child(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(windows)]
fn suppress_console_window(command: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    command.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(not(windows))]
fn suppress_console_window(_command: &mut Command) {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn probe(port: u16, pid: u32) -> Probe {
        probe_until(
            port,
            pid,
            Instant::now() + PROBE_TIMEOUT,
            &AtomicBool::new(false),
        )
    }

    #[test]
    fn replacement_commands_share_only_the_current_desktop_session() {
        let session_env = |engine: &Engine| {
            engine
                .child_command(std::path::Path::new("unused"))
                .get_envs()
                .find(|(key, _)| *key == "LEMONVPN_DESKTOP_SESSION")
                .expect("session must be explicitly set or removed")
                .1
                .map(|v| v.to_str().unwrap().to_owned())
        };
        let mut engine = Engine::start_at(0, None, None);
        let session = session_env(&engine).unwrap();
        assert_eq!(session.len(), 64);
        assert!(session.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(Some(&session), engine.desktop_proxy_secret.as_ref());
        assert_eq!(session_env(&engine).as_ref(), Some(&session));
        assert_ne!(
            session_env(&Engine::start_at(0, None, None)).as_ref(),
            Some(&session)
        );
        engine.desktop_session = None;
        assert_eq!(session_env(&engine), None);
    }

    #[cfg(windows)]
    fn sidecar() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("binaries")
            .join("lemonvpn-engine-stub-x86_64-pc-windows-msvc.exe")
    }

    #[test]
    #[cfg(windows)]
    fn supervisor_recovers_child_exit_cancels_restart_and_does_not_adopt_foreign_port() {
        let directory =
            std::env::temp_dir().join(format!("lemonvpn-supervisor-{}", std::process::id()));
        let port = TcpListener::bind(("127.0.0.1", 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let engine = Arc::new(Engine::start_at(port, Some(sidecar()), Some(directory)));
        assert_eq!(engine.status().state, "running");
        let first_pid = engine.child.lock().unwrap().as_ref().unwrap().id();
        engine
            .child
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .kill()
            .unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let crash_notified = AtomicBool::new(false);
        assert!(!engine.tick(|| crash_notified.store(true, Ordering::SeqCst)));
        assert!(crash_notified.load(Ordering::SeqCst));
        assert_eq!(engine.status().state, "running");
        let second_pid = engine.child.lock().unwrap().as_ref().unwrap().id();
        assert_ne!(first_pid, second_pid);
        // Health must belong to the replacement process, not a stale listener.
        assert_eq!(probe(port, second_pid), Probe::Ready);
        engine
            .child
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .kill()
            .unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let ticking = Arc::clone(&engine);
        let tick = std::thread::spawn(move || ticking.tick(|| {}));
        let deadline = Instant::now() + Duration::from_secs(2);
        while engine.status().state != "restarting" {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        let stopped = Instant::now();
        engine.shutdown();
        tick.join().unwrap();
        assert!(
            stopped.elapsed() < Duration::from_secs(1),
            "shutdown must cancel restart backoff"
        );
        assert!(engine.child.lock().unwrap().is_none());
        let listener = TcpListener::bind(("127.0.0.1", port)).expect("shutdown released the port");
        drop(engine);
        drop(listener);

        let foreign = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = foreign.local_addr().unwrap().port();
        let (release, held) = std::sync::mpsc::channel::<()>();
        let foreign_server = std::thread::spawn(move || {
            if let Ok((mut socket, _)) = foreign.accept() {
                // Consume the request before closing to avoid a Windows TCP
                // reset. Keep the listener bound until the spawn has resolved.
                let mut request = [0u8; 256];
                let _ = socket.read(&mut request);
                let _ = socket.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                );
                let _ = held.recv_timeout(HEALTH_TIMEOUT);
            }
        });
        let directory =
            std::env::temp_dir().join(format!("lemonvpn-foreign-port-{}", std::process::id()));
        let engine = Engine::start_at(port, Some(sidecar()), Some(directory));
        drop(release);
        assert_eq!(engine.status().state, "port_in_use");
        assert!(!engine.owned_datapath());
        assert!(engine.child.lock().unwrap().is_none());
        assert!(!engine.tick(|| {}));
        assert_eq!(engine.status().state, "port_in_use");
        foreign_server.join().unwrap();
    }

    #[test]
    #[cfg(windows)]
    fn supervisor_reports_a_port_conflict_during_restart_once() {
        let directory =
            std::env::temp_dir().join(format!("lemonvpn-restart-conflict-{}", std::process::id()));
        let port = TcpListener::bind(("127.0.0.1", 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let engine = Engine::start_at(port, Some(sidecar()), Some(directory));
        assert_eq!(engine.status().state, "running");
        {
            let mut child = engine.child.lock().unwrap();
            let child = child.as_mut().unwrap();
            child.kill().unwrap();
            child.wait().unwrap();
        }

        let mut occupying_listener = None;
        assert!(engine.tick(|| {
            occupying_listener = Some(TcpListener::bind(("127.0.0.1", port)).unwrap());
        }));
        assert_eq!(engine.status().state, "port_in_use");
        assert!(!engine.owned_datapath());
        assert!(!engine.tick(|| panic!("unexpected second exit notification")));
        drop(occupying_listener);
    }

    fn serve_with(handler: impl FnOnce(TcpStream) + Send + 'static) -> u16 {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("绑定测试端口");
        let port = listener.local_addr().expect("读取端口").port();
        std::thread::spawn(move || {
            if let Ok((mut socket, _)) = listener.accept() {
                let mut request = [0u8; 256];
                let _ = socket.read(&mut request);
                handler(socket);
            }
        });
        port
    }

    fn serve_once(response: &'static str) -> u16 {
        serve_with(move |mut socket| {
            let _ = socket.write_all(response.as_bytes());
        })
    }

    const HEALTH_RESPONSE: &str =
        "HTTP/1.1 200 OK\r\nContent-Length: 53\r\nConnection: close\r\n\r\n\
        {\"status\":\"ok\",\"instance\":\"lemonvpn-4242\",\"pid\":4242}";

    #[test]
    fn probe_accepts_its_own_identity() {
        let port = serve_once(HEALTH_RESPONSE);
        assert_eq!(probe(port, 4242), Probe::Ready);
    }

    #[test]
    fn probe_waits_across_read_timeouts_but_not_for_eof() {
        let (release, held) = std::sync::mpsc::channel::<()>();
        let delay = READ_TIMEOUT + Duration::from_millis(200);
        let port = serve_with(move |mut socket| {
            let (first, last) = HEALTH_RESPONSE.split_at(HEALTH_RESPONSE.len() - 10);
            let _ = socket.write_all(first.as_bytes());
            std::thread::sleep(delay);
            let _ = socket.write_all(last.as_bytes());
            let _ = held.recv_timeout(Duration::from_secs(3));
        });
        let started = Instant::now();
        assert_eq!(probe(port, 4242), Probe::Ready);
        let elapsed = started.elapsed();
        drop(release);
        assert!(elapsed >= delay && elapsed < PROBE_TIMEOUT);
    }

    #[test]
    fn slow_bytes_do_not_extend_the_probe_deadline() {
        let port = serve_with(move |mut socket| {
            for byte in HEALTH_RESPONSE.bytes().take(15) {
                if socket.write_all(&[byte]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        });
        let started = Instant::now();
        let deadline = started + Duration::from_millis(600);
        assert_eq!(
            probe_until(port, 4242, deadline, &AtomicBool::new(false)),
            Probe::Silent
        );
        assert!(Instant::now() >= deadline && started.elapsed() < Duration::from_millis(1200));
    }

    #[test]
    fn incomplete_response_is_silent_even_if_it_contains_the_instance() {
        let partial = &HEALTH_RESPONSE[..HEALTH_RESPONSE.len() - 2];
        assert_eq!(probe(serve_once(partial), 4242), Probe::Silent);
        let (release, held) = std::sync::mpsc::channel::<()>();
        let port = serve_with(move |mut socket| {
            let _ = socket.write_all(partial.as_bytes());
            let _ = held.recv_timeout(Duration::from_secs(4));
        });
        let started = Instant::now();
        assert_eq!(probe(port, 4242), Probe::Silent);
        let elapsed = started.elapsed();
        drop(release);
        assert!(elapsed >= PROBE_TIMEOUT && elapsed < Duration::from_secs(3));
    }

    #[test]
    fn probe_cancels_a_stalled_read_before_the_full_deadline() {
        let stopping = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stopping);
        let (release, held) = std::sync::mpsc::channel::<()>();
        let port = serve_with(move |_socket| {
            flag.store(true, Ordering::SeqCst);
            let _ = held.recv_timeout(Duration::from_secs(3));
        });
        let started = Instant::now();
        assert_eq!(
            probe_until(port, 4242, started + PROBE_TIMEOUT, &stopping),
            Probe::Silent
        );
        drop(release);
        assert!(stopping.load(Ordering::SeqCst));
        assert!(started.elapsed() < PROBE_TIMEOUT);
    }

    #[test]
    fn recovery_requires_consecutive_failures_and_a_bounded_silence() {
        let mut streak = HealthFailures::default();
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        for t in [0, 2, 4, 6, 8] {
            assert!(!streak.record(&Probe::Silent, at(t), at(t)));
        }
        assert!(streak.record(&Probe::Silent, at(10), at(10)));
        assert!(!streak.record(&Probe::Ready, at(11), at(11)));
        assert_eq!(streak.count, 0);
        assert!(!streak.record(&Probe::Silent, at(12), at(14)));
        assert!(!streak.record(&Probe::Silent, at(16), at(18)));
        assert!(streak.record(&Probe::Silent, at(20), at(22)));
        assert!(!streak.record(&Probe::Ready, at(23), at(23)));
        assert!(!streak.record(&Probe::Foreign, at(24), at(24)));
        assert!(!streak.record(&Probe::Foreign, at(26), at(26)));
        assert!(streak.record(&Probe::Foreign, at(28), at(28)));
    }

    #[test]
    fn probe_rejects_another_engine() {
        let port = serve_once(
            "HTTP/1.1 200 OK\r\nContent-Length: 53\r\nConnection: close\r\n\r\n\
             {\"status\":\"ok\",\"instance\":\"lemonvpn-1111\",\"pid\":1111}",
        );
        assert_eq!(probe(port, 4242), Probe::Foreign);
        let mismatch = HEALTH_RESPONSE.replace("\"pid\":4242", "\"pid\":1111");
        assert_eq!(
            probe_response(mismatch.as_bytes(), 4242, false),
            Some(Probe::Foreign)
        );
    }

    #[test]
    fn probe_rejects_a_bare_200() {
        let port =
            serve_once("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        assert_eq!(probe(port, 4242), Probe::Foreign);
    }

    #[test]
    fn restart_backoff_doubles_then_caps() {
        let seconds: Vec<u64> = (1..=6)
            .map(|attempt| backoff_for(attempt).as_secs())
            .collect();
        assert_eq!(seconds, vec![1, 2, 4, 8, 16, 16]);
    }

    #[test]
    fn log_buffer_drops_the_oldest_line() {
        let logs = Mutex::new(VecDeque::new());
        let started = Instant::now();
        for index in 0..LOG_CAPACITY + 5 {
            push_line(&logs, started, format!("line {index}"));
        }

        let logs = logs.into_inner().unwrap();
        assert_eq!(logs.len(), LOG_CAPACITY);
        assert!(logs.front().unwrap().ends_with("line 5"));
        assert!(logs
            .back()
            .unwrap()
            .ends_with(&format!("line {}", LOG_CAPACITY + 4)));
    }

    #[test]
    fn probe_reports_silence_when_nothing_listens() {
        let port = TcpListener::bind(("127.0.0.1", 0))
            .expect("取一个空闲端口")
            .local_addr()
            .expect("读取端口")
            .port();
        assert_eq!(probe(port, 4242), Probe::Silent);
    }
}
