//! Linux TUN broker: root platform service, a root-owned Unix domain socket,
//! peer-credential validation, fixed config and an owned process group that
//! ends when the engine exits. The wire protocol matches the Windows pipe
//! broker and the macOS LaunchDaemon broker.
//!
//! Only SO_BINDTODEVICE sockets bypass capture via per-interface rules.
//! Ordinary same-user browser sockets remain captured.
use crate::{service_socket, service_unix};
use serde_json::{json, Value};
use std::os::unix::net::UnixStream;
use std::{
    fs,
    io,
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

pub(crate) fn reachable()->bool {
    // A normal user may not read /proc/<root-pid>/exe (ptrace restrictions).
    // Kernel-authenticated socket credentials still identify the root broker.
    service_socket::try_connect(SOCKET, Instant::now() + Duration::from_millis(100))
        .is_ok_and(|stream| peer_credentials(&stream).is_ok_and(|peer| peer.uid == 0))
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
    let deadline = service_socket::request_deadline(value);
    let mut stream = service_socket::connect(SOCKET, deadline)?;
    if peer_credentials(&stream)?.uid!=0 {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied,"TUN 服务端身份异常"));
    }
    service_socket::exchange(&mut stream, value, deadline)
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
    let value = service_socket::receive(stream, Instant::now() + Duration::from_secs(3))?;
    service_unix::handle(pid, value, &STOP)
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
    let watcher = thread::spawn(|| service_unix::watch(&STOP, process_alive));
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
                service_unix::accept_reply(service_socket::reply(&mut stream, &response));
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
