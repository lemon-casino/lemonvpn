//! Owned auxiliary cores. Dropping the owner terminates only its own process.
#[cfg(windows)]
use crate::kernel_windows::KernelChild as Child;
use serde_json::Value;
#[cfg(not(windows))]
use std::process::{Child, Stdio};
use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

pub fn random_secret() -> io::Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(windows)]
pub fn system_tool(name: &str) -> io::Result<PathBuf> {
    let mut path = vec![0u16; 32768];
    let size = unsafe {
        windows_support::Win32::System::SystemInformation::GetSystemDirectoryW(
            path.as_mut_ptr(),
            path.len() as u32,
        )
    } as usize;
    if size == 0 || size >= path.len() {
        return Err(io::Error::last_os_error());
    }
    Ok(PathBuf::from(String::from_utf16_lossy(&path[..size])).join(name))
}

pub const CORE_BINARY_NAME: &str = if cfg!(windows) {
    "lemonvpn-kernel.exe"
} else {
    "lemonvpn-kernel"
};

pub fn core_path() -> Option<PathBuf> {
    resource_path(CORE_BINARY_NAME)
}

/// The shell supplies Tauri's resolved resource directory. In particular Linux
/// uses the bundle's package name, whose spelling/case must not be guessed.
pub fn resource_path(name: &str) -> Option<PathBuf> {
    if let Some(directory) = std::env::var_os("LEMONVPN_RESOURCE_DIR") {
        let path = PathBuf::from(directory).join(name);
        if path.is_file() {
            return Some(path);
        }
    }
    let directory = std::env::current_exe().ok()?.parent()?.to_path_buf();
    // `../Resources` matches the macOS .app layout next to Contents/MacOS,
    // `../lib/LemonVPN` the Linux deb/appimage layout beside /usr/bin.
    [
        directory.join(name),
        directory.join("resources").join(name),
        directory.join("../Resources").join(name),
        directory.join("../lib/lemonvpn").join(name),
        directory.join("../lib/LemonVPN").join(name),
    ]
    .into_iter()
    .find(|p| p.is_file())
}

pub fn free_port() -> io::Result<u16> {
    Ok(TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
}

/// Select a port available for both transports before handing it to Mihomo.
pub fn free_datagram_port() -> io::Result<u16> {
    for _ in 0..8 {
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = tcp.local_addr()?.port();
        match UdpSocket::bind((Ipv4Addr::LOCALHOST, port)) {
            Ok(_) => return Ok(port),
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrInUse,
        "无法分配内核 TCP/UDP 端口",
    ))
}

pub fn private_dir(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_support::Win32::{
            Foundation::LocalFree, Security::Authorization::*, Security::*,
        };
        let sid = crate::service::current_sid()?;
        let sddl: Vec<u16> = format!("D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let name: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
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
        let result = unsafe {
            SetFileSecurityW(
                name.as_ptr(),
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                descriptor,
            )
        };
        let error = io::Error::last_os_error();
        unsafe {
            LocalFree(descriptor);
        }
        if result == 0 {
            return Err(error);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn spawn_linux_child(command: Command) -> io::Result<Child> {
    use std::sync::{mpsc, OnceLock};
    type Job = (Command, mpsc::SyncSender<io::Result<Child>>);
    static SPAWNER: OnceLock<mpsc::Sender<Job>> = OnceLock::new();
    let tx = SPAWNER.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<Job>();
        // On Linux PR_SET_PDEATHSIG fires when the spawning *thread* exits, not
        // when the whole process exits. Route every kernel spawn through one
        // process-lived thread so short-lived HTTP/SOCKS workers exiting never
        // SIGKILL the child kernel, while process termination still reaps it.
        thread::Builder::new()
            .name("linux-core-spawner".into())
            .spawn(move || {
                while let Ok((mut cmd, reply)) = rx.recv() {
                    let _ = reply.send(cmd.spawn());
                }
            })
            .expect("spawn linux-core-spawner thread");
        tx
    });
    let (reply_tx, reply_rx) = mpsc::sync_channel(1);
    tx.send((command, reply_tx))
        .map_err(|_| io::Error::other("内核启动线程已停止"))?;
    reply_rx
        .recv()
        .map_err(|_| io::Error::other("内核启动线程异常退出"))?
}

pub struct CoreProcess {
    child: Child,
    #[cfg(windows)]
    job: windows_support::Win32::Foundation::HANDLE,
    pub api_port: u16,
    secret: String,
    directory: PathBuf,
    persistent_dns: AtomicBool,
    tun: bool,
}
unsafe impl Send for CoreProcess {}

// Network changes reapply the same configuration. The watcher needs only
// the controller, leaving the child in the session for liveness/DNS queries.
#[cfg(any(target_os = "macos", target_os = "linux", test))]
pub(crate) struct TunReload {
    port: u16,
    secret: String,
    config: Value,
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
impl TunReload {
    pub(crate) fn run(self, changed: bool, check: impl Fn() -> io::Result<()>) -> io::Result<()> {
        if changed {
            check()?;
            api(self.port, &self.secret, "DELETE", "/connections", None)?;
        }
        check()?;
        apply_configuration(self.port, &self.secret, self.config, true)?;
        check()?;
        api(self.port, &self.secret, "POST", "/cache/dns/flush", None)?;
        Ok(())
    }
}

fn apply_configuration(port: u16, secret: &str, mut config: Value, force: bool) -> io::Result<()> {
    config["external-controller"] = format!("127.0.0.1:{port}").into();
    config["secret"] = secret.into();
    api(
        port,
        secret,
        "PUT",
        if force {
            "/configs?force=true"
        } else {
            "/configs?force=false"
        },
        Some(&serde_json::json!({"payload":config.to_string()})),
    )?;
    verify_tun_endpoint(port, secret, &config)
}

impl CoreProcess {
    pub fn start(
        binary: &Path,
        directory: PathBuf,
        mut config: Value,
        secret: String,
    ) -> io::Result<Self> {
        private_dir(&directory)?;
        let api_port = free_port()?;
        config["external-controller"] = format!("127.0.0.1:{api_port}").into();
        config["secret"] = secret.clone().into();
        let tun = config["tun"]["enable"].as_bool() == Some(true);
        let file = directory.join("runtime.json");
        fs::write(&file, serde_json::to_vec(&config)?)?;
        #[cfg(not(windows))]
        let mut command = Command::new(binary);
        #[cfg(not(windows))]
        command
            .arg("-d")
            .arg(&directory)
            .arg("-f")
            .arg(&file)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // A dedicated process group lets Drop reach helper children too.
            command.process_group(0);
            #[cfg(target_os = "linux")]
            {
                let parent_pid = unsafe { libc::getpid() };
                unsafe {
                    command.pre_exec(move || {
                        if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                            return Err(io::Error::last_os_error());
                        }
                        if libc::getppid() != parent_pid {
                            libc::raise(libc::SIGKILL);
                        }
                        Ok(())
                    });
                }
            }
        }
        #[cfg(windows)]
        let mut child = Child::spawn(binary, &directory, &file, tun)?;
        #[cfg(target_os = "linux")]
        let child = spawn_linux_child(command)?;
        #[cfg(all(not(windows), not(target_os = "linux")))]
        let child = command.spawn()?;
        #[cfg(windows)]
        let job = unsafe {
            use std::os::windows::io::AsRawHandle;
            use windows_support::Win32::{Foundation::CloseHandle, System::JobObjects::*};
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if job.is_null()
                || SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                    std::mem::size_of_val(&limits) as u32,
                ) == 0
                || AssignProcessToJobObject(job, child.as_raw_handle()) == 0
            {
                let error = io::Error::last_os_error();
                let _ = child.kill();
                let _ = child.wait();
                if !job.is_null() {
                    CloseHandle(job);
                }
                return Err(error);
            }
            job
        };
        let mut process = Self {
            child,
            #[cfg(windows)]
            job,
            api_port,
            secret,
            directory,
            tun,
            persistent_dns: AtomicBool::new(
                config["profile"]["store-fake-ip"].as_bool() == Some(true),
            ),
        };
        let deadline = Instant::now() + Duration::from_secs(12);
        let mut last_error: Option<io::Error> = None;
        while Instant::now() < deadline {
            if process.child.try_wait()?.is_some() {
                return Err(io::Error::other(
                    "兼容内核启动失败；TUN 需要安装管理员服务，或检查配置与端口",
                ));
            }
            if process
                .probe_controller(remaining(deadline)?.min(Duration::from_millis(350)))
                .is_ok()
            {
                match process.verify_tun(&config) {
                    Ok(()) => return Ok(process),
                    Err(error) => {
                        // Mihomo exposes the controller before Windows finishes
                        // creating the adapter. Allow that to use the startup
                        // deadline, while still retrying DNS port conflicts promptly.
                        if error.kind() != io::ErrorKind::WouldBlock
                            && last_error.as_ref().is_some_and(|last| last.kind() == error.kind())
                        {
                            return Err(error);
                        }
                        last_error = Some(error);
                    }
                }
            }
            thread::sleep(Duration::from_millis(50));
        }
        Err(last_error
            .unwrap_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "兼容内核启动超时")))
    }
    pub fn request(&self, method: &str, path: &str, body: Option<&Value>) -> io::Result<String> {
        api(self.api_port, &self.secret, method, path, body)
    }
    pub fn probe_controller(&self, timeout: Duration) -> io::Result<()> {
        let version = api_with_timeout(
            self.api_port,
            &self.secret,
            "GET",
            "/version",
            None,
            timeout,
        )?;
        let version: Value = serde_json::from_str(&version)?;
        if version["version"].as_str().is_none_or(str::is_empty) {
            return Err(invalid_response());
        }
        Ok(())
    }

    pub(crate) fn verify_tun(&self, config: &Value) -> io::Result<()> {
        verify_tun_endpoint(self.api_port, &self.secret, config)
    }

    #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
    pub(crate) fn health_probe(&self, config: Value) -> TunHealthProbe {
        TunHealthProbe {
            child_id: self.child.id(),
            api_port: self.api_port,
            secret: self.secret.clone(),
            config,
        }
    }

    #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
    pub(crate) fn matches_probe(&self, probe: &TunHealthProbe) -> bool {
        self.child.id() == probe.child_id && self.api_port == probe.api_port
    }

    /// Reloads must retain the private controller and its authentication.
    pub fn configure(&self, config: Value) -> io::Result<()> {
        self.configure_with_force(config, true)
    }
    /// Preserve identical listeners while changing the protocol roster.
    pub fn configure_incremental(&self, config: Value) -> io::Result<()> {
        self.configure_with_force(config, false)
    }
    fn configure_with_force(&self, config: Value, force: bool) -> io::Result<()> {
        let persistent = config["profile"]["store-fake-ip"].as_bool() == Some(true);
        apply_configuration(self.api_port, &self.secret, config, force)?;
        self.persistent_dns.store(persistent, Ordering::Relaxed);
        Ok(())
    }
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub(crate) fn tun_reload(&self, config: Value) -> TunReload {
        TunReload {
            port: self.api_port,
            secret: self.secret.clone(),
            config,
        }
    }
    pub fn probe_socks_listener(&self, port: u16, password: &str) -> io::Result<()> {
        probe_socks(port, password)?;
        #[cfg(any(windows, target_os = "linux"))]
        self.verify_udp_owner(port)?;
        Ok(())
    }

    #[cfg(windows)]
    fn verify_udp_owner(&self, port: u16) -> io::Result<()> {
        use windows_sys::Win32::{
            Foundation::ERROR_INSUFFICIENT_BUFFER,
            NetworkManagement::IpHelper::{GetExtendedUdpTable, UDP_TABLE_OWNER_PID},
            Networking::WinSock::AF_INET,
        };
        // MIB_UDPTABLE_OWNER_PID is a count followed by three u32s per row.
        let mut size = 0;
        let mut table: Vec<u32> = Vec::new();
        for _ in 0..3 {
            let ptr = if table.is_empty() {
                std::ptr::null_mut()
            } else {
                table.as_mut_ptr().cast()
            };
            let status = unsafe {
                GetExtendedUdpTable(ptr, &mut size, 0, AF_INET as u32, UDP_TABLE_OWNER_PID, 0)
            };
            if status == ERROR_INSUFFICIENT_BUFFER {
                if size > 16 * 1024 * 1024 {
                    return Err(io::Error::other("系统 UDP 端口列表过大"));
                }
                table.resize((size as usize).div_ceil(4), 0);
                continue;
            }
            if status != 0 {
                return Err(io::Error::from_raw_os_error(status as i32));
            }
            let (count, rows) = table.split_first().ok_or_else(invalid_response)?;
            let fields = rows
                .get(..(*count as usize).saturating_mul(3))
                .ok_or_else(invalid_response)?;
            let mut listeners = fields.chunks_exact(3).filter(|row| {
                let local = Ipv4Addr::from(row[0].to_ne_bytes());
                (local.is_unspecified() || local == Ipv4Addr::LOCALHOST)
                    && u16::from_be(row[1] as u16) == port
            });
            return match listeners.next() {
                Some(row)
                    if row[2] == self.child.id()
                        && listeners.all(|row| row[2] == self.child.id()) =>
                {
                    Ok(())
                }
                _ => Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "Mihomo UDP 监听器未就绪或端口已被占用",
                )),
            };
        }
        Err(io::Error::other("无法读取 Mihomo UDP 监听器"))
    }

    #[cfg(target_os = "linux")]
    fn verify_udp_owner(&self, port: u16) -> io::Result<()> {
        let process = PathBuf::from(format!("/proc/{}", self.child.id()));
        let table = fs::read_to_string(process.join("net/udp"))?;
        let mut sockets = std::collections::HashSet::new();
        for line in table.lines().skip(1) {
            let mut fields = line.split_whitespace();
            let Some((ip, local_port)) = fields.nth(1).and_then(|addr| addr.split_once(':')) else {
                continue;
            };
            let loopback = u32::from_str_radix(ip, 16).is_ok_and(|address| {
                matches!(
                    Ipv4Addr::from(address.to_ne_bytes()),
                    Ipv4Addr::LOCALHOST | Ipv4Addr::UNSPECIFIED
                )
            });
            if loopback && u16::from_str_radix(local_port, 16) == Ok(port) {
                if let Some(inode) = fields.nth(7) {
                    sockets.insert(format!("socket:[{inode}]"));
                }
            }
        }
        if sockets.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "Mihomo UDP 监听器未就绪",
            ));
        }
        for file in fs::read_dir(process.join("fd"))? {
            if let Ok(link) = file.and_then(|file| fs::read_link(file.path())) {
                sockets.remove(link.to_string_lossy().as_ref());
            }
        }
        if !sockets.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "Mihomo UDP 监听端口已被占用",
            ));
        }
        Ok(())
    }

    #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
    pub(crate) fn terminate_failed_tun(&mut self) {
        if self.alive() {
            #[cfg(unix)]
            {
                unsafe { libc::killpg(self.child.id() as i32, libc::SIGTERM) };
                let limit = Instant::now() + Duration::from_millis(600);
                while self.alive() && Instant::now() < limit {
                    thread::sleep(Duration::from_millis(20));
                }
                if self.alive() {
                    unsafe { libc::killpg(self.child.id() as i32, libc::SIGKILL) };
                }
            }
            #[cfg(windows)]
            {
                let _ = self.child.kill();
            }
            let _ = self.child.wait();
        }
    }

    pub fn alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
}

impl Drop for CoreProcess {
    fn drop(&mut self) {
        // Request graceful adapter/DNS/route cleanup before the owned process exits.
        if self.tun && self.alive() {
            let _ = self.request(
                "PATCH",
                "/configs",
                Some(&serde_json::json!({"tun":{"enable":false}})),
            );
        }
        if self.persistent_dns.load(Ordering::Relaxed) && self.alive() {
            #[cfg(windows)]
            if let Some(helper) = resource_path("lemonvpn-service.exe") {
                use std::os::windows::process::CommandExt;
                if let Ok(mut helper) = Command::new(helper)
                    .args(["--kernel-stop", &self.child.id().to_string()])
                    .creation_flags(0x0800_0000)
                    .spawn()
                {
                    let deadline = Instant::now() + Duration::from_secs(2);
                    while Instant::now() < deadline && matches!(helper.try_wait(), Ok(None)) {
                        thread::sleep(Duration::from_millis(10));
                    }
                    let _ = helper.kill();
                    let _ = helper.wait();
                }
            }
            #[cfg(unix)]
            unsafe {
                extern "C" {
                    fn kill(pid: i32, signal: i32) -> i32;
                }
                kill(self.child.id() as i32, 15);
            }
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline && self.alive() {
                thread::sleep(Duration::from_millis(10));
            }
        }
        let _ = self.child.kill();
        #[cfg(unix)]
        unsafe {
            extern "C" {
                fn killpg(pgrp: i32, sig: i32) -> i32;
            }
            // SIGKILL the group started by `process_group(0)` so helpers the
            // kernel spawned cannot outlive the owner either.
            let _ = killpg(self.child.id() as i32, 9);
        }
        let _ = self.child.wait();
        #[cfg(windows)]
        unsafe {
            windows_support::Win32::Foundation::CloseHandle(self.job);
        }
        let file = self.directory.join("runtime.json");
        // A recovery may already own this stable directory. Never remove its credentials.
        if fs::read(&file)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .is_some_and(|value| value["secret"].as_str() == Some(&self.secret))
        {
            let _ = fs::remove_file(file);
        }
    }
}

const PROBE_TIMEOUT: Duration = Duration::from_millis(350);

fn timed_out(error: &io::Error) -> bool {
    matches!(error.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)
}

/// A lost loopback SYN can outlast a local watchdog. Try one fresh socket
/// inside the caller's deadline, before sending any request bytes.
pub fn connect_loopback(port: u16, timeout: Duration) -> io::Result<TcpStream> {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let deadline = Instant::now() + timeout;
    match TcpStream::connect_timeout(&address, timeout.min(PROBE_TIMEOUT)) {
        Err(error) if timed_out(&error) && timeout > PROBE_TIMEOUT => {
            TcpStream::connect_timeout(&address, remaining(deadline)?)
        }
        result => result,
    }
}

// Only for read-only readiness checks. Never replay a configuration write
// or a forwarded user's request after an ambiguous response.
fn confirm_probe<T>(mut probe: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    match probe() {
        Err(error) if timed_out(&error) => probe(),
        result => result,
    }
}

#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
pub(crate) struct TunHealthProbe {
    child_id: u32,
    api_port: u16,
    secret: String,
    config: Value,
}

#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
impl TunHealthProbe {
    pub(crate) fn verify(&self) -> io::Result<()> {
        verify_tun_endpoint(self.api_port, &self.secret, &self.config)
    }

    pub(crate) fn dns_listen(&self) -> Option<&str> {
        self.config["dns"]["listen"].as_str()
    }
}

fn verify_tun_endpoint(api_port: u16, secret: &str, config: &Value) -> io::Result<()> {
    if config["tun"]["enable"].as_bool() != Some(true) {
        return Ok(());
    }
    let state = confirm_probe(|| api_with_timeout(api_port, secret, "GET", "/configs", None, PROBE_TIMEOUT))?;
    let state: Value = serde_json::from_str(&state)?;
    if state["tun"]["enable"].as_bool() != Some(true) {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "Mihomo 未启动 TUN 适配器",
        ));
    }
    let dns = config["dns"]["listen"]
        .as_str()
        .and_then(|address| address.parse().ok())
        .filter(|address: &SocketAddr| address.ip().is_loopback())
        .ok_or_else(|| io::Error::other("TUN 本地 DNS 地址无效"))?;
    confirm_probe(|| probe_dns(dns)).map_err(|error| {
        io::Error::new(
            io::ErrorKind::AddrInUse,
            format!("TUN 本地 DNS 未就绪：{error}"),
        )
    })
}

pub const SOCKS_USER: &str = "lemonvpn-core";

pub fn socks_handshake(stream: &mut (impl Read + Write), password: &str) -> io::Result<()> {
    stream.write_all(&[5, 1, 2])?;
    let mut reply = [0; 2];
    stream.read_exact(&mut reply)?;
    if reply != [5, 2] {
        return Err(io::Error::other("Mihomo SOCKS 监听器握手失败"));
    }
    let mut auth = Vec::with_capacity(3 + SOCKS_USER.len() + password.len());
    auth.extend_from_slice(&[1, SOCKS_USER.len() as u8]);
    auth.extend_from_slice(SOCKS_USER.as_bytes());
    auth.push(u8::try_from(password.len()).map_err(|_| io::Error::other("SOCKS 凭证无效"))?);
    auth.extend_from_slice(password.as_bytes());
    stream.write_all(&auth)?;
    stream.read_exact(&mut reply)?;
    if reply != [1, 0] {
        return Err(io::Error::other("Mihomo SOCKS 监听器身份校验失败"));
    }
    Ok(())
}

pub fn probe_socks(port: u16, password: &str) -> io::Result<()> {
    confirm_probe(|| {
        let mut stream = connect_loopback(port, PROBE_TIMEOUT)?;
        stream.set_write_timeout(Some(PROBE_TIMEOUT))?;
        stream.set_read_timeout(Some(PROBE_TIMEOUT))?;
        socks_handshake(&mut stream, password)
    })
}

pub(crate) const DNS_HEALTH_NAME: &str = "lemonvpn-kernel-health.invalid";

pub(crate) fn add_dns_probe_host(config: &mut Value) {
    config["hosts"][DNS_HEALTH_NAME] = "127.0.0.1".into();
    config["dns"]["use-hosts"] = true.into();
}

fn probe_dns(address: SocketAddr) -> io::Result<()> {
    let mut query = vec![0x4c, 0x56, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in DNS_HEALTH_NAME.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    udp.set_read_timeout(Some(PROBE_TIMEOUT))?;
    udp.set_write_timeout(Some(PROBE_TIMEOUT))?;
    udp.connect(address)?;
    udp.send(&query)?;
    let mut response = [0; 512];
    let size = udp.recv(&mut response)?;
    validate_dns_probe(&response[..size], &query)?;

    let mut tcp = TcpStream::connect_timeout(&address, PROBE_TIMEOUT)?;
    tcp.set_read_timeout(Some(PROBE_TIMEOUT))?;
    tcp.set_write_timeout(Some(PROBE_TIMEOUT))?;
    let mut length = (query.len() as u16).to_be_bytes();
    tcp.write_all(&length)?;
    tcp.write_all(&query)?;
    tcp.read_exact(&mut length)?;
    let length = usize::from(u16::from_be_bytes(length));
    if length > response.len() {
        return Err(invalid_response());
    }
    tcp.read_exact(&mut response[..length])?;
    validate_dns_probe(&response[..length], &query)
}

fn validate_dns_probe(response: &[u8], query: &[u8]) -> io::Result<()> {
    if response.len() < query.len() + 16
        || response[..2] != query[..2]
        || response[2] & 0x82 != 0x80
        || response[3] & 0x0f != 0
        || response[4..8] != [0, 1, 0, 1]
        || response[12..query.len()] != query[12..]
        || !response.ends_with(&[0, 4, 127, 0, 0, 1])
    {
        return Err(io::Error::other("Mihomo DNS 健康查询响应无效"));
    }
    Ok(())
}

pub fn api(
    port: u16,
    secret: &str,
    method: &str,
    path: &str,
    value: Option<&Value>,
) -> io::Result<String> {
    api_with_timeout(port, secret, method, path, value, Duration::from_secs(3))
}

fn api_with_timeout(
    port: u16,
    secret: &str,
    method: &str,
    path: &str,
    value: Option<&Value>,
    timeout: Duration,
) -> io::Result<String> {
    let deadline = Instant::now() + timeout;
    let mut socket = connect_loopback(port, timeout)?;
    socket.set_write_timeout(Some(remaining(deadline)?))?;
    let body = value.map(Value::to_string).unwrap_or_default();
    write!(socket, "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {secret}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())?;
    read_response(BufReader::new(DeadlineReader { socket, deadline }))
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    let time = deadline.saturating_duration_since(Instant::now());
    if time.is_zero() {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "内核响应超时"));
    }
    Ok(time)
}

struct DeadlineReader {
    socket: TcpStream,
    deadline: Instant,
}

impl Read for DeadlineReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.socket
            .set_read_timeout(Some(remaining(self.deadline)?))?;
        self.socket.read(buffer)
    }
}

const MAX_RESPONSE: usize = 2 * 1024 * 1024;

fn invalid_response() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "内核 API 响应无效或超出上限")
}

fn read_line(reader: &mut impl BufRead, budget: &mut usize) -> io::Result<String> {
    let mut line = Vec::new();
    let size = reader.take(*budget as u64).read_until(b'\n', &mut line)?;
    *budget -= size;
    let line = line.strip_suffix(b"\r\n").ok_or_else(invalid_response)?;
    String::from_utf8(line.to_vec()).map_err(|_| invalid_response())
}

fn read_response(mut reader: impl BufRead) -> io::Result<String> {
    let mut header_budget = 16 * 1024;
    let status = read_line(&mut reader, &mut header_budget)?;
    let mut fields = status.split_whitespace();
    if !matches!(fields.next(), Some("HTTP/1.0" | "HTTP/1.1")) {
        return Err(invalid_response());
    }
    let code: u16 = fields
        .next()
        .filter(|code| code.len() == 3)
        .and_then(|code| code.parse().ok())
        .ok_or_else(invalid_response)?;
    if !(200..300).contains(&code) {
        return Err(io::Error::other(format!("内核 API 返回 HTTP {code}")));
    }

    let mut length = None;
    let mut chunked = false;
    loop {
        let line = read_line(&mut reader, &mut header_budget)?;
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':').ok_or_else(invalid_response)?;
        if name.eq_ignore_ascii_case("Content-Length") {
            let size: usize = value.trim().parse().map_err(|_| invalid_response())?;
            if size > MAX_RESPONSE || length.replace(size).is_some() {
                return Err(invalid_response());
            }
        } else if name.eq_ignore_ascii_case("Transfer-Encoding") {
            if chunked || !value.trim().eq_ignore_ascii_case("chunked") {
                return Err(invalid_response());
            }
            chunked = true;
        }
    }
    if chunked && length.is_some() {
        return Err(invalid_response());
    }
    if matches!(code, 204 | 205) {
        return Ok(String::new());
    }
    let mut body = Vec::new();
    if chunked {
        let mut framing_budget = MAX_RESPONSE;
        loop {
            let line = read_line(&mut reader, &mut framing_budget)?;
            let size = line.split(';').next().unwrap();
            let size = usize::from_str_radix(size, 16).map_err(|_| invalid_response())?;
            if size == 0 {
                let mut trailer_budget = 16 * 1024;
                while !read_line(&mut reader, &mut trailer_budget)?.is_empty() {}
                break;
            }
            if size > MAX_RESPONSE - body.len() {
                return Err(invalid_response());
            }
            let start = body.len();
            body.resize(start + size, 0);
            reader.read_exact(&mut body[start..])?;
            let mut delimiter = [0; 2];
            reader.read_exact(&mut delimiter)?;
            if delimiter != *b"\r\n" {
                return Err(invalid_response());
            }
        }
    } else if let Some(size) = length {
        body.resize(size, 0);
        reader.read_exact(&mut body)?;
    } else {
        reader
            .take((MAX_RESPONSE + 1) as u64)
            .read_to_end(&mut body)?;
        if body.len() > MAX_RESPONSE {
            return Err(invalid_response());
        }
    }
    String::from_utf8(body).map_err(|_| invalid_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirms_transient_probe_timeouts_only_once() {
        let mut calls = 0;
        let result = confirm_probe(|| {
            calls += 1;
            if calls == 1 { Err(io::ErrorKind::TimedOut.into()) } else { Ok(42) }
        });
        assert_eq!(result.unwrap(), 42);
        for (kind, attempts) in [(io::ErrorKind::WouldBlock, 2), (io::ErrorKind::InvalidData, 1)] {
            let mut calls = 0;
            let error = confirm_probe::<()>(|| {
                calls += 1;
                Err(kind.into())
            }).unwrap_err();
            assert_eq!(error.kind(), kind);
            assert_eq!(calls, attempts);
        }
    }

    #[test]
    fn pinned_kernel_checks_datapath_endpoints() {
        let Some(binary) = std::env::var_os("LEMONVPN_PINNED_KERNEL_TEST") else {
            return;
        };
        let binary = PathBuf::from(binary);
        let directory =
            std::env::temp_dir().join(format!("lemonvpn-kernel-test-{}", random_secret().unwrap()));
        struct Remove(PathBuf);
        impl Drop for Remove {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _directory = Remove(directory.clone());
        let mut config = crate::tun_bridge::configuration(
            free_port().unwrap(),
            free_datagram_port().unwrap(),
            &random_secret().unwrap(),
        )
        .unwrap();
        crate::dns_settings::DnsSettings::default().apply(&mut config);
        config["tun"]["enable"] = false.into();
        let dns = config["dns"]["listen"].as_str().unwrap().parse().unwrap();
        let core = CoreProcess::start(&binary, directory, config.clone(), random_secret().unwrap())
            .unwrap();
        probe_dns(dns).unwrap();

        // Mihomo acknowledges these reloads even when the data socket did not bind.
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let udp_port = free_datagram_port().unwrap();
        #[cfg(windows)]
        let udp = {
            use std::os::windows::io::AsRawSocket;
            use windows_sys::Win32::Networking::WinSock::{setsockopt, SOL_SOCKET};
            let socket =
                socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).unwrap();
            let exclusive = 1i32;
            // A normal Windows UDP socket may share the port with SO_REUSEADDR.
            assert_eq!(
                unsafe {
                    setsockopt(
                        socket.as_raw_socket() as _,
                        SOL_SOCKET,
                        -5,
                        (&exclusive as *const i32).cast(),
                        4,
                    )
                },
                0
            );
            socket
                .bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, udp_port)).into())
                .unwrap();
            socket
        };
        #[cfg(not(windows))]
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, udp_port)).unwrap();
        let password = random_secret().unwrap();
        for (kind, port) in [("TCP", tcp.local_addr().unwrap().port()), ("UDP", udp_port)] {
            let listener = serde_json::json!({
                "name":"fixture","type":"socks","listen":"127.0.0.1","port":port,"proxy":"DIRECT","udp":true,
                "users":[{"username":SOCKS_USER,"password":password}]
            });
            config["listeners"] = serde_json::json!([listener]);
            core.configure_incremental(config.clone()).unwrap();
            // Some kernels retain the TCP half even after the UDP bind fails.
            // Verify ownership where the platform exposes it.
            if kind == "TCP" || cfg!(any(windows, target_os = "linux")) {
                assert!(
                    core.probe_socks_listener(port, &password).is_err(),
                    "{kind} port {port} was already occupied"
                );
            }
        }
        drop(udp);
        config["listeners"][0]["port"] = free_datagram_port().unwrap().into();
        core.configure_incremental(config.clone()).unwrap();
        let available = config["listeners"][0]["port"].as_u64().unwrap() as u16;
        core.probe_socks_listener(available, &password).unwrap();
        probe_dns(dns).unwrap();
    }

    #[test]
    fn reload_preserves_controller_and_cancellation_skips_flush() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let cancelled = std::sync::Arc::new(AtomicBool::new(false));
        let stop = cancelled.clone();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut reader = BufReader::new(&socket);
            let headers: Vec<_> = reader.by_ref().lines().map(Result::unwrap)
                .take_while(|line| !line.is_empty()).collect();
            assert_eq!(headers[0], "PUT /configs?force=true HTTP/1.1");
            let size: usize = headers.iter().find_map(|s| s.strip_prefix("Content-Length: "))
                .unwrap().parse().unwrap();
            let mut body = vec![0; size];
            reader.read_exact(&mut body).unwrap();
            let request: Value = serde_json::from_slice(&body).unwrap();
            let config: Value = serde_json::from_str(request["payload"].as_str().unwrap()).unwrap();
            assert_eq!(config["external-controller"], format!("127.0.0.1:{port}"));
            assert_eq!(config["secret"], "fixture");
            stop.store(true, Ordering::Release);
            socket.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
        });
        let reload = TunReload {
            port,
            secret: "fixture".to_owned(),
            config: serde_json::json!({}),
        };
        let result = reload.run(false, || {
            if cancelled.load(Ordering::Acquire) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            Ok(())
        });
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
        server.join().unwrap();
    }

    #[test]
    fn controller_checks_framing_before_decoding_utf8() {
        let split_utf8 = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n\xe4\r\n2\r\n\xb8\xad\r\n0\r\nX-End: yes\r\n\r\n";
        assert_eq!(read_response(&split_utf8[..]).unwrap(), "中");
        assert!(read_response(&b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n{}"[..]).is_err());
        assert!(read_response(
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n"[..]
        )
        .is_err());
        assert!(read_response(&b"HTTP/1.1 200 OK\r\nContent-Length: 2097153\r\n\r\n"[..]).is_err());
        assert_eq!(
            read_response(&b"HTTP/1.1 204 No Content\r\n\r\n"[..]).unwrap(),
            ""
        );
    }

    #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
    #[test]
    fn tun_health_probe_verifies_controller_state_and_dns_liveness() {
        let controller = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let api_port = controller.local_addr().unwrap().port();

        let (tcp_dns, udp_dns, dns_addr) = (0..32)
            .find_map(|_| {
                let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).ok()?;
                let addr = tcp.local_addr().ok()?;
                let udp = UdpSocket::bind(addr).ok()?;
                Some((tcp, udp, addr))
            })
            .expect("failed to bind matching loopback TCP+UDP DNS fixture port");

        let tun_enabled = std::sync::Arc::new(AtomicBool::new(false));
        let dns_enabled = std::sync::Arc::new(AtomicBool::new(false));
        let stop = std::sync::Arc::new(AtomicBool::new(false));

        let tun_flag = std::sync::Arc::clone(&tun_enabled);
        let stop_http = std::sync::Arc::clone(&stop);
        controller.set_nonblocking(true).unwrap();
        let http_worker = thread::spawn(move || {
            while !stop_http.load(Ordering::Relaxed) {
                match controller.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                        let mut req = [0u8; 512];
                        let _ = stream.read(&mut req);
                        let body = if tun_flag.load(Ordering::Acquire) {
                            r#"{"tun":{"enable":true}}"#
                        } else {
                            r#"{"tun":{"enable":false}}"#
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let dns_flag_udp = std::sync::Arc::clone(&dns_enabled);
        let stop_udp = std::sync::Arc::clone(&stop);
        let _ = udp_dns.set_read_timeout(Some(Duration::from_millis(50)));
        let udp_worker = thread::spawn(move || {
            let mut buf = [0u8; 512];
            while !stop_udp.load(Ordering::Relaxed) {
                if let Ok((n, peer)) = udp_dns.recv_from(&mut buf) {
                    if dns_flag_udp.load(Ordering::Acquire) && n >= 12 {
                        let mut resp = Vec::with_capacity(n + 16);
                        resp.extend_from_slice(&buf[..2]);
                        resp.extend_from_slice(&[0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
                        resp.extend_from_slice(&buf[12..n]);
                        resp.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 127, 0, 0, 1]);
                        let _ = udp_dns.send_to(&resp, peer);
                    }
                }
            }
        });

        let dns_flag_tcp = std::sync::Arc::clone(&dns_enabled);
        let stop_tcp = std::sync::Arc::clone(&stop);
        tcp_dns.set_nonblocking(true).unwrap();
        let tcp_worker = thread::spawn(move || {
            while !stop_tcp.load(Ordering::Relaxed) {
                match tcp_dns.accept() {
                    Ok((mut stream, _)) => {
                        if !dns_flag_tcp.load(Ordering::Acquire) {
                            drop(stream);
                            continue;
                        }
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                        let mut len_buf = [0u8; 2];
                        if stream.read_exact(&mut len_buf).is_ok() {
                            let qlen = u16::from_be_bytes(len_buf) as usize;
                            let mut q = vec![0u8; qlen];
                            if stream.read_exact(&mut q).is_ok() && qlen >= 12 {
                                let mut resp = Vec::with_capacity(qlen + 16);
                                resp.extend_from_slice(&q[..2]);
                                resp.extend_from_slice(&[0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
                                resp.extend_from_slice(&q[12..]);
                                resp.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 127, 0, 0, 1]);
                                let rlen = (resp.len() as u16).to_be_bytes();
                                let _ = stream.write_all(&rlen);
                                let _ = stream.write_all(&resp);
                            }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let probe = TunHealthProbe {
            child_id: 42,
            api_port,
            secret: "test-secret".to_owned(),
            config: serde_json::json!({
                "tun": { "enable": true },
                "dns": { "listen": dns_addr.to_string() }
            }),
        };

        assert_eq!(probe.verify().unwrap_err().kind(), io::ErrorKind::WouldBlock);

        tun_enabled.store(true, Ordering::Release);
        assert_eq!(probe.verify().unwrap_err().kind(), io::ErrorKind::AddrInUse);

        dns_enabled.store(true, Ordering::Release);
        probe.verify().unwrap();

        stop.store(true, Ordering::Release);
        let _ = http_worker.join();
        let _ = udp_worker.join();
        let _ = tcp_worker.join();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_pdeathsig_child_survives_caller_thread_exit() {
        use std::os::unix::process::CommandExt;
        let parent_pid = unsafe { libc::getpid() };
        let mut child = thread::spawn(move || {
            let mut cmd = Command::new("/bin/sleep");
            cmd.arg("10")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            unsafe {
                cmd.pre_exec(move || {
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::getppid() != parent_pid {
                        libc::raise(libc::SIGKILL);
                    }
                    Ok(())
                });
            }
            spawn_linux_child(cmd).unwrap()
        })
        .join()
        .unwrap();
        thread::sleep(Duration::from_millis(200));
        let exited = child.try_wait().unwrap();
        let _ = child.kill();
        let _ = child.wait();
        assert!(
            exited.is_none(),
            "child was killed by PR_SET_PDEATHSIG after worker thread exited: {exited:?}"
        );
    }
}

pub fn uplink_name() -> Option<String> {
    #[cfg(windows)]
    {
        crate::windows::uplink_name().ok()
    }
    #[cfg(target_os = "macos")]
    {
        crate::darwin::uplink_name()
    }
    #[cfg(target_os = "linux")]
    {
        if !crate::linux::supported() {
            return None;
        }
        crate::network::interface(false)
            .or_else(|_| crate::network::interface(true))
            .ok()
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        None
    }
}

/// Auxiliary protocol cores select a family before assigning their interface;
/// a global IPv4 interface must never be reused for a distinct IPv6 uplink.
pub fn uplink_for(ipv6: bool) -> io::Result<Option<String>> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        crate::network::interface(ipv6).map(Some)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = ipv6;
        Ok(uplink_name())
    }
}

pub fn egress_families() -> Option<[bool; 2]> {
    #[cfg(target_os = "linux")]
    if !crate::linux::supported() {
        return None;
    }
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        Some(
            crate::network::snapshot(false)
                .map(|s| [s.routes.ipv4.is_some(), s.routes.ipv6.is_some()])
                .unwrap_or([false, false]),
        )
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        None
    }
}
pub fn network_revision() -> Option<u64> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        crate::network::snapshot(false).ok().map(|s| s.revision)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        None
    }
}
