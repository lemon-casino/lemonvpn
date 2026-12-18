//! Desktop executable host for the shared engine library.
use lemonvpn_engine_core::{Engine, EngineOptions};
use std::{env, io, process, thread};

const DEFAULT_PORT: u16 = 18080;

#[cfg(unix)]
static SHUTDOWN_REQUESTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_shutdown_signal(_sig: i32) {
    SHUTDOWN_REQUESTED.store(true, std::sync::atomic::Ordering::SeqCst);
}

fn run_mcp_stdio(args: &[String], default_port: u16) -> i32 {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpStream;
    use std::path::PathBuf;
    use std::time::Duration;

    let mut explicit_url: Option<String> = env::var("LEMONVPN_MCP_URL")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut explicit_token: Option<String> = env::var("LEMONVPN_MCP_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut explicit_data_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mcp-stdio" => {}
            "--url" if i + 1 < args.len() => {
                i += 1;
                explicit_url = Some(args[i].clone());
            }
            "--token" if i + 1 < args.len() => {
                i += 1;
                explicit_token = Some(args[i].clone());
            }
            "--data-dir" if i + 1 < args.len() => {
                i += 1;
                explicit_data_dir = Some(PathBuf::from(&args[i]));
            }
            other if other.starts_with("--url=") => {
                explicit_url = Some(other["--url=".len()..].to_owned());
            }
            other if other.starts_with("--token=") => {
                explicit_token = Some(other["--token=".len()..].to_owned());
            }
            other if other.starts_with("--data-dir=") => {
                explicit_data_dir = Some(PathBuf::from(&other["--data-dir=".len()..]));
            }
            _ => {}
        }
        i += 1;
    }

    let token = explicit_token.unwrap_or_else(|| {
        let (_, discovered) =
            lemonvpn_engine_core::mcp::discover_stdio_credentials(explicit_data_dir.as_deref());
        discovered
    });
    let endpoint = explicit_url.unwrap_or_else(|| format!("http://127.0.0.1:{default_port}/mcp"));
    let (host_port, path) = {
        let stripped = endpoint
            .trim()
            .strip_prefix("http://")
            .unwrap_or(endpoint.trim());
        match stripped.find('/') {
            Some(slash) => (stripped[..slash].to_owned(), stripped[slash..].to_owned()),
            None => (stripped.to_owned(), "/mcp".to_owned()),
        }
    };
    let connect_target = if host_port.contains(':') {
        host_port.clone()
    } else {
        format!("{host_port}:80")
    };

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = stdout.lock();

    let extract_rpc_id_raw = |msg: &str| -> Option<String> {
        let id_pos = msg.find("\"id\"")?;
        let after_colon = msg[id_pos + 4..].trim_start().strip_prefix(':')?.trim_start();
        if after_colon.starts_with('"') {
            let bytes = after_colon.as_bytes();
            let mut idx = 1;
            let mut escaped = false;
            while idx < bytes.len() {
                if escaped {
                    escaped = false;
                } else if bytes[idx] == b'\\' {
                    escaped = true;
                } else if bytes[idx] == b'"' {
                    return Some(after_colon[..=idx].to_owned());
                }
                idx += 1;
            }
            None
        } else {
            let end = after_colon
                .find(|c: char| matches!(c, ',' | '}' | ']' | ' ' | '\r' | '\n' | '\t'))
                .unwrap_or(after_colon.len());
            let token_val = after_colon[..end].trim();
            (!token_val.is_empty()).then(|| token_val.to_owned())
        }
    };

    let forward_one = |payload: &str| -> Result<Option<String>, String> {
        let mut stream = TcpStream::connect(&connect_target).map_err(|e| {
            format!("无法连接到正在运行的 LemonVPN 引擎 ({connect_target})：{e}。请确认 LemonVPN 已启动。")
        })?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(65)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        stream
            .write_all(req.as_bytes())
            .and_then(|_| stream.flush())
            .map_err(|e| format!("发送 MCP 请求失败：{e}"))?;
        let mut raw = Vec::new();
        stream
            .read_to_end(&mut raw)
            .map_err(|e| format!("读取 MCP 响应失败：{e}"))?;
        let sep = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| "MCP HTTP 响应格式无效".to_owned())?;
        let head = String::from_utf8_lossy(&raw[..sep]);
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(500);
        let body = String::from_utf8_lossy(&raw[sep + 4..]).trim().to_owned();
        if status == 202 || body.is_empty() {
            return Ok(None);
        }
        if status == 200 {
            return Ok(Some(body));
        }
        Err(format!("MCP HTTP {status}: {body}"))
    };

    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) => {
                let _ = writeln!(io::stderr(), "lemonvpn-mcp-stdio: stdin error: {e}");
                return 1;
            }
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let (use_lsp_framing, payload) = if trimmed
            .to_ascii_lowercase()
            .starts_with("content-length:")
        {
            let Some(len) = trimmed["content-length:".len()..]
                .trim()
                .parse::<usize>()
                .ok()
            else {
                continue;
            };
            loop {
                let mut hdr = String::new();
                if reader.read_line(&mut hdr).unwrap_or(0) == 0 || hdr.trim().is_empty() {
                    break;
                }
            }
            let mut buf = vec![0u8; len];
            if reader.read_exact(&mut buf).is_err() {
                break;
            }
            (true, String::from_utf8_lossy(&buf).into_owned())
        } else {
            (false, trimmed.to_owned())
        };

        let outbound_reply = match forward_one(&payload) {
            Ok(Some(resp)) => Some(resp),
            Ok(None) => None,
            Err(err_msg) => extract_rpc_id_raw(&payload).map(|id_raw| {
                let escaped = err_msg
                    .replace('\\', "\\\\")
                    .replace('"', "\\\"")
                    .replace('\n', " ")
                    .replace('\r', "");
                format!(
                    r#"{{"jsonrpc":"2.0","id":{id_raw},"error":{{"code":-32000,"message":"{escaped}"}}}}"#
                )
            }),
        };

        if let Some(reply) = outbound_reply {
            let one_line = reply.replace('\r', "").replace('\n', "");
            let write_res = if use_lsp_framing {
                write!(writer, "Content-Length: {}\r\n\r\n{}", one_line.len(), one_line)
            } else {
                writeln!(writer, "{one_line}")
            };
            if write_res.and_then(|_| writer.flush()).is_err() {
                break;
            }
        }
    }
    0
}

fn main() {
    let port = match env::var("LEMONVPN_ENGINE_PORT") {
        Ok(value) => value.trim().parse::<u16>().unwrap_or_else(|_| {
            eprintln!("lemonvpn-engine-stub: invalid LEMONVPN_ENGINE_PORT={value:?}, using {DEFAULT_PORT}");
            DEFAULT_PORT
        }),
        Err(_) => DEFAULT_PORT,
    };
    let cli_args: Vec<String> = env::args().skip(1).collect();
    if cli_args.iter().any(|a| a == "--mcp-stdio") {
        process::exit(run_mcp_stdio(&cli_args, port));
    }
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        // Full-system TUN traffic fans out into one socket per flow; the
        // default 256 soft file-descriptor limit exhausts within seconds.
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
            #[cfg(target_os = "macos")]
            const RLIMIT_NOFILE: i32 = 8;
            #[cfg(target_os = "linux")]
            const RLIMIT_NOFILE: i32 = 7;
            const OPEN_MAX: u64 = 10240;
            let mut limit = Rlimit {
                current: 0,
                maximum: 0,
            };
            if getrlimit(RLIMIT_NOFILE, &mut limit) == 0 {
                let ceiling = limit.maximum.min(OPEN_MAX);
                limit.current = limit.current.max(ceiling);
                setrlimit(RLIMIT_NOFILE, &limit);
            }
        }
    }
    #[cfg(windows)]
    let parent = env::var("LEMONVPN_PARENT_PID")
        .ok()
        .and_then(|pid| pid.parse::<u32>().ok())
        .map(|pid| {
            (
                pid,
                lemonvpn_engine_core::platform::parent::ParentProcess::open(pid),
            )
        });
    #[cfg(windows)]
    if let Some((pid, Err(error))) = &parent {
        let _ = lemonvpn_engine_core::platform::system_proxy::disable_owned(
            &format!("127.0.0.1:{port}"),
            *pid,
        );
        use std::io::Write;
        let _ = writeln!(
            io::stderr(),
            "lemonvpn-engine-stub: parent {pid} is unavailable: {error}"
        );
        return;
    }
    #[cfg(unix)]
    unsafe {
        extern "C" {
            fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
        }
        const SIGINT: i32 = 2;
        const SIGTERM: i32 = 15;
        signal(SIGINT, handle_shutdown_signal);
        signal(SIGTERM, handle_shutdown_signal);
    }
    #[cfg(not(windows))]
    extern "C" {
        fn getppid() -> i32;
    }
    #[cfg(not(windows))]
    let parent_pid = env::var("LEMONVPN_PARENT_PID")
        .ok()
        .and_then(|pid| pid.parse::<u32>().ok());
    #[cfg(not(windows))]
    if let Some(pid) = parent_pid {
        if unsafe { getppid() } != pid as i32 {
            let _ = lemonvpn_engine_core::platform::system_proxy::disable_owned(
                &format!("127.0.0.1:{port}"),
                pid,
            );
            use std::io::Write;
            let _ = writeln!(
                io::stderr(),
                "lemonvpn-engine-stub: parent {pid} is unavailable"
            );
            return;
        }
    }
    let mut engine = Engine::start(EngineOptions {
        port,
        data_dir: None,
    })
    .unwrap_or_else(|err| {
        eprintln!("lemonvpn-engine-stub: failed to start on 127.0.0.1:{port}: {err}");
        // Preserve the shell's special port-ownership failure code.
        process::exit(if err.kind() == io::ErrorKind::AddrInUse {
            3
        } else {
            1
        });
    });
    eprintln!(
        "lemonvpn-engine-stub listening on http://{}",
        engine.local_addr()
    );
    #[cfg(windows)]
    if let Some((pid, Ok(parent))) = parent {
        if let Err(error) = parent.wait() {
            eprintln!("lemonvpn-engine-stub: parent watch failed: {error}");
        } else {
            // Release the proxy first, even if an in-flight remote dial takes
            // longer to cancel while the engine drains its own connections.
            let _ = lemonvpn_engine_core::platform::system_proxy::disable_owned(
                &format!("127.0.0.1:{}", engine.local_addr().port()),
                pid,
            );
            let _ = engine.shutdown();
            // The desktop owned stderr's read end and may have crashed. Never
            // panic on a broken log pipe before restoring the user's network.
            use std::io::Write;
            let _ = writeln!(
                io::stderr(),
                "lemonvpn-engine-stub: parent exited; owned state restored"
            );
            return;
        }
    }
    #[cfg(unix)]
    {
        let mut last_parent_check = std::time::Instant::now();
        loop {
            if SHUTDOWN_REQUESTED.load(std::sync::atomic::Ordering::SeqCst) {
                let _ = engine.shutdown();
                use std::io::Write;
                let _ = writeln!(
                    io::stderr(),
                    "lemonvpn-engine-stub: received termination signal; shutdown complete"
                );
                return;
            }
            if let Some(pid) = parent_pid {
                if last_parent_check.elapsed() >= std::time::Duration::from_secs(2) {
                    last_parent_check = std::time::Instant::now();
                    if unsafe { getppid() } != pid as i32 {
                        let _ = lemonvpn_engine_core::platform::system_proxy::disable_owned(
                            &format!("127.0.0.1:{}", engine.local_addr().port()),
                            pid,
                        );
                        let _ = engine.shutdown();
                        use std::io::Write;
                        let _ = writeln!(
                            io::stderr(),
                            "lemonvpn-engine-stub: parent exited; owned state restored"
                        );
                        return;
                    }
                }
            }
            thread::sleep(std::time::Duration::from_millis(50));
        }
    }
    #[cfg(not(unix))]
    loop {
        thread::park();
    }
}
