use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::Mutex;

use serde::Serialize;

use crate::platform::system_proxy;

const FILE: &str = "desktop-proxy-port.json";
pub(crate) const PATH: &str = "/api/v1/desktop/proxy-port";

#[derive(Clone, Debug, PartialEq, Serialize)]
pub(crate) struct Status {
    port: u16,
    engine_port: u16,
    error: Option<String>,
}

struct DesktopProxy {
    owner: u32,
    secret: String,
    status: Status,
    closing: bool,
}

static STATE: Mutex<Option<DesktopProxy>> = Mutex::new(None);
#[derive(Default)]
struct Listeners {
    active: Option<TcpListener>,
    pending: Option<TcpListener>,
}

static LISTENERS: Mutex<Listeners> = Mutex::new(Listeners {
    active: None,
    pending: None,
});

fn bind(port: u16, engine_port: u16) -> Result<Option<TcpListener>, String> {
    match port {
        0 => Err("系统代理端口必须在 1–65535 之间".into()),
        port if port == engine_port => Ok(None),
        port => {
            let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).map_err(|error| {
                if error.kind() == io::ErrorKind::AddrInUse {
                    format!("系统代理端口 {port} 已被占用，请选择其他端口")
                } else {
                    format!("无法监听系统代理端口 {port}：{error}")
                }
            })?;
            socket.set_nonblocking(true).map_err(|e| e.to_string())?;
            Ok(Some(socket))
        }
    }
}

pub(crate) fn start(engine_port: u16) {
    let Some((owner, secret)) = std::env::var("LEMONVPN_PARENT_PID")
        .ok()
        .and_then(|pid| pid.parse::<u32>().ok())
        .filter(|pid| *pid != 0)
        .zip(
            std::env::var("LEMONVPN_DESKTOP_PROXY_SECRET")
                .ok()
                .filter(|value| !value.is_empty()),
        )
    else {
        return;
    };
    let port = std::fs::read(crate::config::data_dir().join(FILE))
        .ok()
        .and_then(|raw| serde_json::from_slice::<u16>(&raw).ok())
        .filter(|port| *port != 0)
        .unwrap_or(engine_port);
    let error = match bind(port, engine_port) {
        Ok(listener) => {
            LISTENERS.lock().unwrap().active = listener;
            None
        }
        Err(error) => Some(error),
    };
    *STATE.lock().unwrap() = Some(DesktopProxy {
        owner,
        secret,
        status: Status {
            port,
            engine_port,
            error,
        },
        closing: false,
    });
}

pub(crate) fn accept() -> io::Result<(TcpStream, SocketAddr)> {
    let listeners = LISTENERS.lock().unwrap();
    for listener in [&listeners.pending, &listeners.active]
        .into_iter()
        .flatten()
    {
        match listener.accept() {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            result => return result,
        }
    }
    Err(io::ErrorKind::WouldBlock.into())
}

pub(crate) fn configured() -> bool {
    STATE.lock().unwrap().is_some()
}

pub(crate) fn restore(owner: u32) -> Result<(), String> {
    if let Some(state) = STATE
        .lock()
        .unwrap()
        .as_mut()
        .filter(|state| state.owner == owner)
    {
        state.closing = true;
    }
    system_proxy::release_owner(owner)
}

pub(crate) fn shutdown() {
    *STATE.lock().unwrap() = None;
    *LISTENERS.lock().unwrap() = Listeners::default();
}

type ApiError = (u16, &'static str, String);

pub(crate) fn request(method: &str, headers: &str, body: &str) -> Result<Status, ApiError> {
    let mut state = STATE.lock().unwrap();
    let Some(state) = state.as_mut().filter(|state| !state.closing) else {
        return Err((404, "not_found", "桌面系统代理设置不可用".into()));
    };
    if crate::http::header_value(headers, "Origin").is_some()
        || crate::http::header_value(headers, "X-LemonVPN-Desktop-Proxy")
            != Some(state.secret.as_str())
    {
        return Err((403, "forbidden", "仅允许桌面程序调整系统代理端口".into()));
    }
    match method {
        "GET" => Ok(state.status.clone()),
        "PUT" => {
            let port = serde_json::from_str::<u16>(body)
                .ok()
                .filter(|port| *port != 0)
                .ok_or_else(|| {
                    (
                        400,
                        "invalid_port",
                        "系统代理端口必须在 1–65535 之间".into(),
                    )
                })?;
            state
                .apply(port)
                .map_err(|e| (409, "proxy_port_change_failed", e))?;
            Ok(state.status.clone())
        }
        _ => Err((405, "method_not_allowed", "不支持此请求方法".into())),
    }
}

impl DesktopProxy {
    fn apply(&mut self, port: u16) -> Result<(), String> {
        if port == self.status.port && self.status.error.is_none() {
            return Ok(());
        }

        let listener = bind(port, self.status.engine_port)?;
        let old_server = format!("127.0.0.1:{}", self.status.port);
        let new_server = format!("127.0.0.1:{port}");
        let switched = if port != self.status.port && system_proxy::owns(&old_server, self.owner)? {
            let current = system_proxy::status();
            if let Some(error) = current.error {
                return Err(error);
            }
            current.enabled && current.server.as_deref() == Some(&old_server)
        } else {
            false
        };
        let rollback = |error| match system_proxy::enable_owned(&old_server, self.owner) {
            Ok(()) => error,
            Err(restore) => format!("{error}；原系统代理恢复失败：{restore}"),
        };
        LISTENERS.lock().unwrap().pending = listener;
        let result = (|| {
            if switched {
                system_proxy::enable_owned(&new_server, self.owner).map_err(rollback)?;
            }
            let stored = if port == self.status.engine_port {
                "null".to_owned()
            } else {
                port.to_string()
            };
            crate::storage::write_atomic(&crate::config::data_dir().join(FILE), stored.as_bytes())
                .map_err(|error| {
                    let message = format!("无法保存系统代理端口：{error}");
                    if switched {
                        rollback(message)
                    } else {
                        message
                    }
                })
        })();
        let mut listeners = LISTENERS.lock().unwrap();
        let pending = listeners.pending.take();
        result?;
        listeners.active = pending;
        self.status.port = port;
        self.status.error = None;
        Ok(())
    }
}
