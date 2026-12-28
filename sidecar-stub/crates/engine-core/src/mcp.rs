//! Model Context Protocol (MCP) server for LemonVPN (Desktop & Docker).
//!
//! Supports Streamable HTTP (`2025-06-18`, `2025-03-26`, `2024-11-05`) at `/mcp`
//! and `/api/v1/mcp`, authenticated via a persistent 256-bit Bearer token stored
//! in `<data_dir>/mcp.json` (plus a built-in `--mcp-stdio` CLI bridge in the
//! engine binary for stdio-only clients such as Claude Desktop or `docker exec`).

use std::fs;
use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{config, connections, control, dns, http, logs, probes, providers, share, state};

const STORE_FILE: &str = "mcp.json";
const MAX_MCP_BODY_BYTES: usize = 2 * 1024 * 1024;
const SUPPORTED_PROTOCOLS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];
const DEFAULT_PROTOCOL: &str = "2025-03-26";

const MCP_CORS_HEADERS: &str = concat!(
    "Access-Control-Allow-Origin: *\r\n",
    "Access-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\n",
    "Access-Control-Allow-Headers: Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version, X-LemonVPN-MCP-Token\r\n",
    "Access-Control-Expose-Headers: Mcp-Session-Id\r\n",
    "Cache-Control: no-store\r\n",
    "X-Content-Type-Options: nosniff\r\n",
);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct McpSettings {
    pub enabled: bool,
    pub allow_writes: bool,
}

impl Default for McpSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            allow_writes: true,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredMcpConfig {
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default = "default_true")]
    allow_writes: bool,
    token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
}

fn default_true() -> bool {
    true
}

struct State {
    config: StoredMcpConfig,
    listener: Option<TcpListener>,
    port_error: Option<String>,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

impl State {
    fn load() -> Self {
        let config = load_or_init_in(&config::data_dir());
        let (listener, port_error) = match config.port.filter(|_| config.enabled).map(bind_port) {
            Some(Ok(listener)) => (Some(listener), None),
            Some(Err((_, _, message))) => (None, Some(message)),
            None => (None, None),
        };
        Self { config, listener, port_error }
    }
}

fn with_state<T>(operation: impl FnOnce(&mut State) -> T) -> T {
    let mut state = STATE.lock().unwrap_or_else(|p| p.into_inner());
    operation(state.get_or_insert_with(State::load))
}

pub(crate) fn start() {
    with_state(|_| {});
}

pub(crate) fn shutdown() {
    *STATE.lock().unwrap_or_else(|p| p.into_inner()) = None;
}

pub(crate) fn accept() -> io::Result<(TcpStream, SocketAddr)> {
    let state = STATE.lock().unwrap_or_else(|p| p.into_inner());
    match state.as_ref().and_then(|state| state.listener.as_ref()) {
        Some(listener) => listener.accept(),
        None => Err(io::ErrorKind::WouldBlock.into()),
    }
}

type SettingsError = (u16, &'static str, String);

fn bind_port(port: u16) -> Result<TcpListener, SettingsError> {
    if port == 0 {
        return Err((400, "invalid_port", "MCP 端口必须在 1–65535 之间".to_owned()));
    }
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).map_err(|e| {
        if e.kind() == io::ErrorKind::AddrInUse {
            (409, "mcp_port_in_use", format!("MCP 端口 {port} 已被占用，请选择其他端口"))
        } else {
            (409, "mcp_bind_failed", format!("无法监听 MCP 端口 {port}：{e}"))
        }
    })?;
    listener.set_nonblocking(true)
        .map_err(|e| (500, "mcp_bind_failed", format!("无法监听 MCP 端口 {port}：{e}")))?;
    Ok(listener)
}

pub fn is_mcp_path(path: &str) -> bool {
    matches!(path, "/mcp" | "/api/v1/mcp")
}

pub fn store_path_in(dir: &Path) -> PathBuf {
    dir.join(STORE_FILE)
}

fn store_path() -> PathBuf {
    store_path_in(&config::data_dir())
}

fn generate_token() -> String {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 32];
    if rng.fill(&mut bytes).is_err() {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seed = format!("lemonvpn-mcp-{}-{nanos}", std::process::id());
        return format!("mcp_{}", crate::sha256::hex(seed.as_bytes()));
    }
    let mut hex = String::with_capacity(68);
    hex.push_str("mcp_");
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn env_bool(name: &str) -> Option<bool> {
    let val = std::env::var(name).ok()?;
    match val.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn env_token() -> Option<String> {
    if let Ok(path) = std::env::var("LEMONVPN_MCP_TOKEN_FILE") {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            if let Ok(contents) = fs::read_to_string(trimmed) {
                let tok = contents.trim();
                if tok.len() >= 16 {
                    return Some(tok.to_owned());
                }
            }
        }
    }
    if let Ok(tok) = std::env::var("LEMONVPN_MCP_TOKEN") {
        let trimmed = tok.trim();
        if trimmed.len() >= 16 {
            return Some(trimmed.to_owned());
        }
    }
    None
}

fn load_or_init_in(dir: &Path) -> StoredMcpConfig {
    let path = store_path_in(dir);
    let mut cfg = fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str::<StoredMcpConfig>(&raw).ok())
        .filter(|c| c.token.trim().len() >= 16)
        .unwrap_or_else(|| StoredMcpConfig {
            enabled: env_bool("LEMONVPN_MCP_ENABLED").unwrap_or(true),
            allow_writes: !env_bool("LEMONVPN_MCP_READ_ONLY").unwrap_or(false),
            token: env_token().unwrap_or_else(generate_token),
            port: None,
        });

    if let Some(enabled) = env_bool("LEMONVPN_MCP_ENABLED") {
        cfg.enabled = enabled;
    }
    if let Some(ro) = env_bool("LEMONVPN_MCP_READ_ONLY") {
        cfg.allow_writes = !ro;
    }
    if let Some(tok) = env_token() {
        cfg.token = tok;
    }

    let _ = save_to(&path, &cfg);
    cfg
}

fn save_to(path: &Path, cfg: &StoredMcpConfig) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let bytes = serde_json::to_vec_pretty(cfg).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("json.tmp");
    {
        let mut file = fs::File::create(&tmp).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        }
        file.write_all(&bytes).map_err(|e| e.to_string())?;
        file.flush().map_err(|e| e.to_string())?;
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        e.to_string()
    })
}

/// Discovers or initializes the MCP token in `data_dir` (or the default platform
/// data directory) so `--mcp-stdio` can connect without manual flags.
pub fn discover_stdio_credentials(explicit_data_dir: Option<&Path>) -> (PathBuf, String) {
    let dir = explicit_data_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(config::data_dir);
    let cfg = load_or_init_in(&dir);
    (dir, cfg.token)
}

fn revision_of(cfg: &StoredMcpConfig) -> String {
    let payload = format!(
        "enabled={};allow_writes={};port={:?};token_sha={}",
        cfg.enabled,
        cfg.allow_writes,
        cfg.port,
        &crate::sha256::hex(cfg.token.as_bytes())[..16]
    );
    crate::sha256::hex(payload.as_bytes())[..16].to_owned()
}

fn is_docker_env() -> bool {
    std::env::var("LEMONVPN_DATA_DIR").as_deref() == Ok("/data")
        || Path::new("/.dockerenv").exists()
}

fn status_payload(state: &State, local_port: Option<u16>) -> Value {
    let cfg = &state.config;
    let engine_port = local_port.unwrap_or_else(|| {
        std::env::var("LEMONVPN_ENGINE_PORT")
            .ok()
            .and_then(|v| v.trim().parse::<u16>().ok())
            .unwrap_or(18080)
    });
    let port = cfg.port.filter(|_| state.port_error.is_none()).unwrap_or(engine_port);
    let is_docker = is_docker_env();
    let binary_hint = if is_docker {
        "docker".to_owned()
    } else {
        std::env::current_exe()
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| "lemonvpn-engine-stub".to_owned())
    };
    let stdio_args = if is_docker {
        vec![
            "exec".to_owned(),
            "-i".to_owned(),
            "lemonvpn".to_owned(),
            "lemonvpn-engine".to_owned(),
            "--mcp-stdio".to_owned(),
        ]
    } else {
        vec!["--mcp-stdio".to_owned()]
    };
    json!({
        "settings": {
            "enabled": cfg.enabled,
            "allow_writes": cfg.allow_writes,
            "port": cfg.port,
        },
        "shared_port": engine_port,
        "port_error": state.port_error,
        "token": cfg.token,
        "revision": revision_of(cfg),
        "endpoint_path": "/mcp",
        "local_url": format!("http://127.0.0.1:{port}/mcp"),
        "stdio_command": binary_hint,
        "stdio_args": stdio_args,
        "is_docker": is_docker,
        "platform": std::env::consts::OS,
        "protocol_version": DEFAULT_PROTOCOL,
        "tool_count": tool_definitions().len(),
    })
}

pub fn settings_json(local_port: Option<u16>) -> String {
    with_state(|state| status_payload(state, local_port).to_string())
}

pub fn update_settings(body: &str, local_port: Option<u16>) -> Result<String, SettingsError> {
    fn present_port<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Option<u16>>, D::Error> {
        Option::<u16>::deserialize(d).map(Some)
    }

    #[derive(Deserialize)]
    struct SettingsUpdate {
        #[serde(flatten)]
        flags: McpSettings,
        #[serde(default, deserialize_with = "present_port")]
        port: Option<Option<u16>>,
    }

    #[derive(Deserialize)]
    struct UpdateReq {
        revision: Option<String>,
        settings: SettingsUpdate,
    }
    let req: UpdateReq = serde_json::from_str(body)
        .map_err(|_| (400, "invalid_request", "请求 JSON 格式或端口无效".to_owned()))?;
    with_state(|state| {
        let cfg = &state.config;
        if let Some(ref rev) = req.revision {
            if !rev.is_empty() && rev != &revision_of(cfg) {
                return Err((
                    409,
                    "stale_revision",
                    "MCP 设置已被更新，请刷新后重试".to_owned(),
                ));
            }
        }
        let mut next = cfg.clone();
        next.enabled = req.settings.flags.enabled;
        next.allow_writes = req.settings.flags.allow_writes;
        next.port = req.settings.port.unwrap_or(cfg.port);
        let changed = next.port != cfg.port;
        let keep_listener = next.enabled && !changed && state.listener.is_some();
        let listener = match next.port {
            Some(port) if !keep_listener && (changed || next.enabled) => {
                if Some(port) == local_port {
                    return Err((409, "mcp_port_in_use", format!(
                        "端口 {port} 已由 LemonVPN 引擎使用；可清空独立端口以继续共用"
                    )));
                }
                Some(bind_port(port)?)
            }
            _ => None,
        };
        save_to(&store_path(), &next).map_err(|e| (500, "mcp_save_failed", format!("保存失败：{e}")))?;
        if !keep_listener {
            state.listener = listener.filter(|_| next.enabled);
        }
        state.config = next;
        state.port_error = None;
        Ok(status_payload(state, local_port).to_string())
    })
}

pub fn rotate_token(local_port: Option<u16>) -> Result<String, SettingsError> {
    with_state(|state| {
        let mut next = state.config.clone();
        next.token = generate_token();
        save_to(&store_path(), &next).map_err(|e| (500, "mcp_save_failed", format!("保存失败：{e}")))?;
        state.config = next;
        Ok(status_payload(state, local_port).to_string())
    })
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn extract_request_token(target: &str, headers: &str) -> Option<String> {
    if let Some(auth) = http::header_value(headers, "Authorization") {
        if let Some((scheme, rest)) = auth.split_once(' ') {
            if scheme.eq_ignore_ascii_case("Bearer") {
                let tok = rest.trim();
                if !tok.is_empty() {
                    return Some(tok.to_owned());
                }
            }
        }
    }
    if let Some(tok) = http::header_value(headers, "X-LemonVPN-MCP-Token") {
        let tok = tok.trim();
        if !tok.is_empty() {
            return Some(tok.to_owned());
        }
    }
    if let Some((_, query)) = target.split_once('?') {
        for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
            if k == "token" && !v.trim().is_empty() {
                return Some(v.trim().to_owned());
            }
        }
    }
    None
}

fn read_mcp_body(client: &mut TcpStream, headers: &str) -> Result<String, String> {
    let length = headers
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    if length > MAX_MCP_BODY_BYTES {
        return Err("MCP 请求体超过 2 MiB".into());
    }
    if length == 0 {
        return Ok(String::new());
    }
    let mut buf = vec![0u8; length];
    crate::proxy::read_handshake(client, &mut buf).map_err(|_| "MCP 请求体被截断".to_owned())?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

pub fn handle_http(
    mut client: TcpStream,
    method: &str,
    target: &str,
    headers: &str,
) -> io::Result<()> {
    if method.eq_ignore_ascii_case("OPTIONS") {
        let resp = format!(
            "HTTP/1.1 204 No Content\r\n{MCP_CORS_HEADERS}Access-Control-Max-Age: 600\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        client.write_all(resp.as_bytes())?;
        return client.flush();
    }

    let body = match read_mcp_body(&mut client, headers) {
        Ok(b) => b,
        Err(msg) => {
            let payload = json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": msg }
            })
            .to_string();
            return http::respond_with(&mut client, 400, &payload, MCP_CORS_HEADERS);
        }
    };

    let snapshot = with_state(|state| state.config.clone());
    if !snapshot.enabled {
        let payload = json!({
            "error": {
                "code": "mcp_disabled",
                "message": "LemonVPN MCP 服务当前已关闭，请在「设置 → MCP 服务」中开启"
            }
        })
        .to_string();
        return http::respond_with(&mut client, 403, &payload, MCP_CORS_HEADERS);
    }

    let supplied = extract_request_token(target, headers);
    let authorized = supplied
        .as_deref()
        .is_some_and(|tok| constant_time_eq(tok.as_bytes(), snapshot.token.as_bytes()));
    if !authorized {
        let extra = format!(
            "{MCP_CORS_HEADERS}WWW-Authenticate: Bearer realm=\"LemonVPN MCP\"\r\n"
        );
        let payload = json!({
            "error": {
                "code": "unauthorized",
                "message": "MCP Bearer Token 无效或缺失，请在「设置 → MCP 服务」复制最新密钥"
            }
        })
        .to_string();
        return http::respond_with(&mut client, 401, &payload, &extra);
    }

    if method.eq_ignore_ascii_case("GET") {
        let extra = format!("{MCP_CORS_HEADERS}Allow: POST, DELETE, OPTIONS\r\n");
        let payload = json!({
            "error": {
                "code": "method_not_allowed",
                "message": "Use HTTP POST for Streamable HTTP JSON-RPC messages"
            }
        })
        .to_string();
        return http::respond_with(&mut client, 405, &payload, &extra);
    }

    if method.eq_ignore_ascii_case("DELETE") {
        return http::respond_with(&mut client, 200, r#"{"ok":true}"#, MCP_CORS_HEADERS);
    }

    if !method.eq_ignore_ascii_case("POST") {
        let extra = format!("{MCP_CORS_HEADERS}Allow: POST, DELETE, OPTIONS\r\n");
        return http::respond_with(
            &mut client,
            405,
            r#"{"error":{"code":"method_not_allowed","message":"Only POST, DELETE, OPTIONS are supported"}}"#,
            &extra,
        );
    }

    let session_id = http::header_value(headers, "Mcp-Session-Id")
        .map(str::to_owned)
        .unwrap_or_else(|| format!("lemonvpn-mcp-{}", state::instance_id()));
    let extra = format!("{MCP_CORS_HEADERS}Mcp-Session-Id: {session_id}\r\n");

    match dispatch_jsonrpc_payload(&body, snapshot.allow_writes) {
        Some(response_json) => http::respond_with(&mut client, 200, &response_json, &extra),
        None => {
            let head = format!(
                "HTTP/1.1 202 Accepted\r\n{extra}Content-Length: 0\r\nConnection: close\r\n\r\n"
            );
            client.write_all(head.as_bytes())?;
            client.flush()
        }
    }
}

/// Evaluates a raw JSON-RPC 2.0 request/notification/batch string.
/// Returns `None` when the payload consists solely of JSON-RPC notifications.
pub fn dispatch_jsonrpc_payload(raw: &str, allow_writes: bool) -> Option<String> {
    let parsed: Value = match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(err) => {
            return Some(
                json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {err}") }
                })
                .to_string(),
            );
        }
    };

    if let Some(batch) = parsed.as_array() {
        if batch.is_empty() {
            return Some(
                json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32600, "message": "Empty batch" }
                })
                .to_string(),
            );
        }
        let mut replies = Vec::new();
        for item in batch {
            if let Some(reply) = handle_single_rpc(item, allow_writes) {
                replies.push(reply);
            }
        }
        if replies.is_empty() {
            None
        } else {
            Some(Value::Array(replies).to_string())
        }
    } else {
        handle_single_rpc(&parsed, allow_writes).map(|v| v.to_string())
    }
}

fn rpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn rpc_err(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        }
    })
}

fn handle_single_rpc(msg: &Value, allow_writes: bool) -> Option<Value> {
    let Some(obj) = msg.as_object() else {
        return Some(rpc_err(Value::Null, -32600, "Invalid Request"));
    };
    let id = obj.get("id").cloned();
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        // Ignore JSON-RPC responses sent by client; reject malformed requests with id.
        return id.map(|id_val| rpc_err(id_val, -32600, "Missing method"));
    };
    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

    // Notifications do not carry `id`.
    let Some(id) = id else {
        return None;
    };

    match method {
        "initialize" => {
            let requested = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_PROTOCOL);
            let negotiated = SUPPORTED_PROTOCOLS
                .iter()
                .copied()
                .find(|v| *v == requested)
                .unwrap_or(DEFAULT_PROTOCOL);
            Some(rpc_ok(
                id,
                json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": { "listChanged": false },
                        "resources": { "subscribe": false, "listChanged": false },
                        "prompts": { "listChanged": false },
                    },
                    "serverInfo": {
                        "name": "lemonvpn-mcp",
                        "title": "LemonVPN MCP Server",
                        "version": env!("CARGO_PKG_VERSION"),
                    },
                    "instructions": concat!(
                        "LemonVPN MCP controls and diagnoses the LemonVPN proxy/TUN/DNS engine on Desktop (Windows/macOS/Linux) and Docker. ",
                        "Start with `lemonvpn_get_overview` or `lemonvpn_diagnose` to understand current mode (rule/global/direct), active policy groups, subscriptions, and recent warnings. ",
                        "Use `lemonvpn_trace_route` to simulate DNS + Fake-IP + routing rule matches for any domain or IP before editing rules. ",
                        "Use `lemonvpn_upsert_dispatch_rule` to add/update routing rules in Rule Dispatch (e.g. `domain(suffix: \"example.com\")` -> `direct` or a policy group), ",
                        "and `lemonvpn_flush_and_reset_connections` afterwards if existing browser sockets or DNS cache entries need immediate refresh."
                    ),
                }),
            ))
        }
        "ping" => Some(rpc_ok(id, json!({}))),
        "tools/list" => Some(rpc_ok(id, json!({ "tools": tool_definitions() }))),
        "tools/call" => {
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                return Some(rpc_err(id, -32602, "Missing tool `name`"));
            };
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            Some(rpc_ok(id, execute_tool(name, &args, allow_writes)))
        }
        "resources/list" => Some(rpc_ok(id, json!({ "resources": resource_definitions() }))),
        "resources/read" => {
            let Some(uri) = params.get("uri").and_then(Value::as_str) else {
                return Some(rpc_err(id, -32602, "Missing resource `uri`"));
            };
            match read_resource(uri) {
                Ok(contents) => Some(rpc_ok(id, json!({ "contents": [contents] }))),
                Err(msg) => Some(rpc_err(id, -32602, msg)),
            }
        }
        "prompts/list" => Some(rpc_ok(id, json!({ "prompts": prompt_definitions() }))),
        "prompts/get" => {
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                return Some(rpc_err(id, -32602, "Missing prompt `name`"));
            };
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            match build_prompt(name, &args) {
                Ok(val) => Some(rpc_ok(id, val)),
                Err(msg) => Some(rpc_err(id, -32602, msg)),
            }
        }
        _ => Some(rpc_err(id, -32601, format!("Method not found: {method}"))),
    }
}

fn tool_ok(payload: Value) -> Value {
    let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string());
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": payload,
        "isError": false,
    })
}

fn tool_err(message: impl Into<String>) -> Value {
    let msg = message.into();
    json!({
        "content": [{ "type": "text", "text": msg }],
        "isError": true,
    })
}

fn parse_json_or_raw(raw: &str) -> Value {
    serde_json::from_str(raw).unwrap_or_else(|_| Value::String(raw.to_owned()))
}

fn wait_for_operation(op_body: &str, timeout_secs: u64) -> Value {
    let parsed = parse_json_or_raw(op_body);
    let op_id = parsed
        .get("operation_id")
        .or_else(|| parsed.get("id"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let Some(op_id) = op_id else {
        return parsed;
    };
    let deadline = Instant::now() + Duration::from_secs(timeout_secs.clamp(1, 60));
    loop {
        if let Some(raw) = probes::operation_json(&op_id) {
            let state = parse_json_or_raw(&raw);
            let status = state.get("status").and_then(Value::as_str).unwrap_or("");
            if matches!(status, "succeeded" | "failed") || Instant::now() >= deadline {
                return state;
            }
        } else {
            return parsed;
        }
        std::thread::sleep(Duration::from_millis(120));
    }
}

fn build_overview_value() -> Value {
    let active_outbound = parse_json_or_raw(&config::routing_handoff::active_outbound_json());
    let providers_val = providers::list(Some(200), None)
        .ok()
        .map(|s| parse_json_or_raw(&s))
        .unwrap_or_else(|| json!({}));
    let groups_val = parse_json_or_raw(&config::groups_json());
    let nodes_val = parse_json_or_raw(&config::nodes_json(None));
    let rules_rt = crate::rules_runtime::status();
    let tun_val = parse_json_or_raw(&crate::tun::status_json());
    let lan_val = crate::lan::status_json()
        .ok()
        .map(|s| parse_json_or_raw(&s))
        .unwrap_or_else(|| json!(null));
    let conns = connections::snapshot();
    let tcp_count = conns.iter().filter(|c| c.network == "tcp").count();
    let udp_count = conns.iter().filter(|c| c.network == "udp").count();

    json!({
        "engine_version": env!("CARGO_PKG_VERSION"),
        "platform": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "is_docker": is_docker_env(),
        "runtime_state": control::runtime_state(),
        "suspended": control::suspended(),
        "routing": {
            "mode": active_outbound.get("mode").cloned().unwrap_or(json!("rule")),
            "global_target": active_outbound.get("global_target").cloned().unwrap_or(Value::Null),
            "fallback": active_outbound.get("fallback").cloned().unwrap_or(json!("direct")),
            "primary_rule_group": active_outbound.get("active_group").cloned().unwrap_or(Value::Null),
        },
        "tun": tun_val,
        "lan_sharing": lan_val.get("active").map(|active| json!({
            "active": active,
            "settings": lan_val.get("settings"),
            "addresses": lan_val.get("addresses"),
            "error": lan_val.get("error"),
        })).unwrap_or(Value::Null),
        "counts": {
            "providers": providers_val.get("providers").and_then(Value::as_array).map_or(0, Vec::len),
            "nodes": nodes_val.get("nodes").and_then(Value::as_array).map_or(0, Vec::len),
            "groups": groups_val.get("groups").and_then(Value::as_array).map_or(0, Vec::len),
            "dispatch_bindings": rules_rt["document"]["bindings"].as_array().map_or(0, Vec::len),
            "rule_sets": rules_rt["document"]["providers"].as_array().map_or(0, Vec::len),
            "active_connections_tcp": tcp_count,
            "active_connections_udp": udp_count,
        },
        "dns": {
            "wire_cache": crate::dns_wire_cache::statistics(),
            "bootstrap": dns::bootstrap_statistics(),
        }
    })
}

fn build_diagnose_value(log_limit: usize) -> Value {
    let overview = build_overview_value();
    let handoff = parse_json_or_raw(&config::routing_handoff::status_json());
    let providers_val = providers::list(Some(200), None)
        .ok()
        .map(|s| parse_json_or_raw(&s))
        .unwrap_or_else(|| json!({}));
    let groups_summary = parse_json_or_raw(&config::groups_json());
    let mut detailed_groups = Vec::new();
    if let Some(arr) = groups_summary.get("groups").and_then(Value::as_array) {
        for g in arr {
            if let Some(gid) = g.get("id").and_then(Value::as_str) {
                if let Some(detail) = config::group_json(gid) {
                    detailed_groups.push(parse_json_or_raw(&detail));
                }
            }
        }
    }
    let rules_rt = crate::rules_runtime::status();
    let priority_rules = parse_json_or_raw(&config::rules_json());
    let recent_warnings = logs::store().recent_values(logs::Level::Warn, log_limit.clamp(1, 200), None);
    let kernel_health = match crate::compat::protocol_health() {
        Ok(()) => json!({ "ready": true }),
        Err(e) => json!({ "ready": false, "error": e.to_string() }),
    };

    json!({
        "observed_at": state::iso8601(SystemTime::now()),
        "overview": overview,
        "health": {
            "compat_kernel": kernel_health,
            "dns_listener_healthy": crate::dns_server::healthy(),
            "lan_listener_healthy": crate::lan::healthy(),
        },
        "routing_handoff": handoff,
        "groups": detailed_groups,
        "providers": providers_val.get("providers").cloned().unwrap_or_else(|| json!([])),
        "priority_rules": priority_rules,
        "dispatch_rules": {
            "revision": rules_rt.get("revision"),
            "bindings": rules_rt["document"]["bindings"],
            "resolvers": rules_rt["document"]["resolvers"],
            "pools": rules_rt["document"]["pools"],
            "dns_policies": rules_rt["document"]["policies"],
        },
        "recent_warnings_and_errors": recent_warnings,
    })
}

fn is_write_tool(name: &str, args: &Value) -> bool {
    match name {
        "lemonvpn_get_overview"
        | "lemonvpn_diagnose"
        | "lemonvpn_get_logs"
        | "lemonvpn_list_requests"
        | "lemonvpn_list_connections"
        | "lemonvpn_trace_route"
        | "lemonvpn_list_rules"
        | "lemonvpn_list_groups"
        | "lemonvpn_list_providers"
        | "lemonvpn_list_nodes" => false,
        "lemonvpn_manage_config_and_inbounds" => {
            let action = args.get("action").and_then(Value::as_str).unwrap_or("get_config");
            !matches!(action, "get_config" | "validate_config")
        }
        "lemonvpn_manage_lan_direct" => {
            let action = args.get("action").and_then(Value::as_str).unwrap_or("list");
            !matches!(action, "list" | "probe")
        }
        _ => true,
    }
}

fn slugify_id(prefix: &str, name: &str) -> String {
    let mut slug = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
        } else if matches!(ch, '-' | '_' | '.') && !slug.ends_with('_') {
            slug.push('_');
        }
    }
    let trimmed = slug.trim_matches('_');
    let suffix = &crate::sha256::hex(format!("{name}-{:?}", SystemTime::now()).as_bytes())[..8];
    if trimmed.is_empty() {
        format!("{prefix}_{suffix}")
    } else {
        let short: String = trimmed.chars().take(24).collect();
        format!("{prefix}_{short}_{suffix}")
    }
}

fn execute_tool(name: &str, args: &Value, allow_writes: bool) -> Value {
    if !allow_writes && is_write_tool(name, args) {
        return tool_err(
            "当前 LemonVPN MCP 处于「只读诊断模式」（allow_writes = false），拒绝执行修改操作。如需允许 AI 修改规则、节点或模式，请在 LemonVPN「设置 → MCP 服务」中开启「允许 AI 修改配置」。",
        );
    }

    match name {
        "lemonvpn_get_overview" => tool_ok(build_overview_value()),

        "lemonvpn_diagnose" => {
            let limit = args
                .get("warning_log_limit")
                .and_then(Value::as_u64)
                .unwrap_or(50) as usize;
            tool_ok(build_diagnose_value(limit))
        }

        "lemonvpn_get_logs" => {
            let min_level = args
                .get("level")
                .and_then(Value::as_str)
                .and_then(logs::Level::parse)
                .unwrap_or(logs::Level::Info);
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(100)
                .clamp(1, 256) as usize;
            let contains = args.get("contains").and_then(Value::as_str);
            let records = logs::store().recent_values(min_level, limit, contains);
            tool_ok(json!({
                "count": records.len(),
                "min_level": min_level.as_str(),
                "records": records,
            }))
        }

        "lemonvpn_list_connections" => {
            control::record_demand("record_flows");
            let net_filter = args
                .get("network")
                .and_then(Value::as_str)
                .unwrap_or("all");
            let needle = args
                .get("search")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(100)
                .clamp(1, 500) as usize;
            let all = connections::snapshot();
            let mut items = Vec::new();
            for entry in &all {
                if net_filter != "all" && entry.network != net_filter {
                    continue;
                }
                let outbound = entry
                    .route
                    .as_ref()
                    .map(|r| r.outbound.as_str())
                    .unwrap_or("");
                let domain = entry.domain.as_deref().unwrap_or("");
                if let Some(ref q) = needle {
                    let hit = domain.to_ascii_lowercase().contains(q)
                        || entry.dst.to_ascii_lowercase().contains(q)
                        || entry.src.to_ascii_lowercase().contains(q)
                        || outbound.to_ascii_lowercase().contains(q);
                    if !hit {
                        continue;
                    }
                }
                items.push(json!({
                    "id": entry.id,
                    "network": entry.network,
                    "domain": entry.domain,
                    "dst": entry.dst,
                    "src": entry.src,
                    "outbound": if outbound.is_empty() { Value::Null } else { json!(outbound) },
                    "chain": entry.route.as_ref().map(|r| &r.chain),
                    "matched_rule": entry.route.as_ref().map(|r| r.expression.as_str()),
                    "upload_bytes": entry.upload,
                    "download_bytes": entry.download,
                }));
                if items.len() >= limit {
                    break;
                }
            }
            tool_ok(json!({
                "total_open": all.len(),
                "returned": items.len(),
                "connections": items,
            }))
        }

        "lemonvpn_list_requests" => {
            let state_filter = args
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or("all");
            let search = args.get("search").and_then(Value::as_str);
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(100)
                .clamp(1, 500) as usize;
            tool_ok(crate::flows::recent_json(limit, state_filter, search))
        }

        "lemonvpn_manage_lan_direct" => {
            use crate::dns::lan_direct::{self, LanDirectConfig, LanDirectRule, LanMode};
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("list");
            match action {
                "list" => tool_ok(lan_direct::status_json()),
                "probe" => {
                    let rule_id = args.get("rule_id").and_then(Value::as_str);
                    tool_ok(lan_direct::probe_rules(rule_id))
                }
                "set_global_enabled" => {
                    let Some(enabled) = args.get("enabled").and_then(Value::as_bool) else {
                        return tool_err("`set_global_enabled` 需要布尔字段 `enabled`");
                    };
                    let cur = lan_direct::status_json();
                    let rules: Vec<LanDirectRule> =
                        serde_json::from_value(cur["rules"].clone()).unwrap_or_default();
                    match lan_direct::replace_config(LanDirectConfig { enabled, rules }) {
                        Ok(v) => tool_ok(v),
                        Err(e) => tool_err(e),
                    }
                }
                "delete_rule" => {
                    let id = args.get("rule_id").and_then(Value::as_str).unwrap_or("");
                    let dom = args.get("domain").and_then(Value::as_str).unwrap_or("");
                    if id.is_empty() && dom.is_empty() {
                        return tool_err("`delete_rule` 需提供 `rule_id` 或 `domain`");
                    }
                    let cur = lan_direct::status_json();
                    let enabled = cur["enabled"].as_bool().unwrap_or(true);
                    let mut rules: Vec<LanDirectRule> =
                        serde_json::from_value(cur["rules"].clone()).unwrap_or_default();
                    let before = rules.len();
                    rules.retain(|r| {
                        !((!id.is_empty() && r.id == id)
                            || (!dom.is_empty() && r.domain.eq_ignore_ascii_case(dom.trim())))
                    });
                    if rules.len() == before {
                        return tool_err("未找到匹配的内网直通规则");
                    }
                    match lan_direct::replace_config(LanDirectConfig { enabled, rules }) {
                        Ok(v) => tool_ok(v),
                        Err(e) => tool_err(e),
                    }
                }
                "toggle_rule" => {
                    let Some(id) = args.get("rule_id").and_then(Value::as_str) else {
                        return tool_err("`toggle_rule` 需要 `rule_id`");
                    };
                    let Some(rule_enabled) = args.get("enabled").and_then(Value::as_bool) else {
                        return tool_err("`toggle_rule` 需要布尔字段 `enabled`");
                    };
                    let cur = lan_direct::status_json();
                    let enabled = cur["enabled"].as_bool().unwrap_or(true);
                    let mut rules: Vec<LanDirectRule> =
                        serde_json::from_value(cur["rules"].clone()).unwrap_or_default();
                    let Some(target) = rules.iter_mut().find(|r| r.id == id) else {
                        return tool_err(format!("未找到规则 `{id}`"));
                    };
                    target.enabled = rule_enabled;
                    match lan_direct::replace_config(LanDirectConfig { enabled, rules }) {
                        Ok(v) => tool_ok(v),
                        Err(e) => tool_err(e),
                    }
                }
                "upsert_rule" => {
                    let Some(domain) = args
                        .get("domain")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    else {
                        return tool_err("`upsert_rule` 缺少 `domain`（如 `nas.example.com` 或 `*.example.com`）");
                    };
                    let mode = match args.get("mode").and_then(Value::as_str).unwrap_or("static_ip") {
                        "lan_dns" => LanMode::LanDns,
                        _ => LanMode::StaticIp,
                    };
                    let lan_ip = args
                        .get("lan_ip")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim()
                        .to_owned();
                    let dns_server = args
                        .get("dns_server")
                        .and_then(Value::as_str)
                        .unwrap_or("auto")
                        .trim()
                        .to_owned();
                    let cur = lan_direct::status_json();
                    let global_enabled = cur["enabled"].as_bool().unwrap_or(true);
                    let mut rules: Vec<LanDirectRule> =
                        serde_json::from_value(cur["rules"].clone()).unwrap_or_default();
                    let bind_gw = args
                        .get("bind_current_gateway")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let cur_gw_ip = cur["network"]["gateway_ip"].as_str().map(str::to_owned);
                    let cur_gw_mac = cur["network"]["gateway_mac"].as_str().map(str::to_owned);

                    let rule_id = args
                        .get("rule_id")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                        .or_else(|| {
                            rules
                                .iter()
                                .find(|r| r.domain.eq_ignore_ascii_case(domain))
                                .map(|r| r.id.clone())
                        })
                        .unwrap_or_else(|| slugify_id("lan", domain));

                    let new_rule = LanDirectRule {
                        id: rule_id.clone(),
                        name: args
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or(domain)
                            .to_owned(),
                        enabled: args.get("enabled").and_then(Value::as_bool).unwrap_or(true),
                        domain: domain.to_owned(),
                        include_subdomains: args
                            .get("include_subdomains")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        mode,
                        lan_ip,
                        probe_port: args
                            .get("probe_port")
                            .and_then(Value::as_u64)
                            .and_then(|p| u16::try_from(p).ok()),
                        override_port: args
                            .get("override_port")
                            .and_then(Value::as_u64)
                            .and_then(|p| u16::try_from(p).ok()),
                        dns_server,
                        require_private_ip: args
                            .get("require_private_ip")
                            .and_then(Value::as_bool)
                            .unwrap_or(true),
                        verify_tcp: args
                            .get("verify_tcp")
                            .and_then(Value::as_bool)
                            .unwrap_or(true),
                        timeout_ms: args
                            .get("timeout_ms")
                            .and_then(Value::as_u64)
                            .unwrap_or(220),
                        guard_gateway_ip: args
                            .get("guard_gateway_ip")
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                            .or_else(|| bind_gw.then_some(cur_gw_ip).flatten()),
                        guard_gateway_mac: args
                            .get("guard_gateway_mac")
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                            .or_else(|| bind_gw.then_some(cur_gw_mac).flatten()),
                        guard_subnet: args
                            .get("guard_subnet")
                            .and_then(Value::as_str)
                            .map(str::to_owned),
                    };

                    if let Some(existing) = rules.iter_mut().find(|r| r.id == rule_id) {
                        *existing = new_rule;
                    } else {
                        rules.push(new_rule);
                    }

                    match lan_direct::replace_config(LanDirectConfig {
                        enabled: global_enabled,
                        rules,
                    }) {
                        Ok(_) => tool_ok(lan_direct::probe_rules(Some(&rule_id))),
                        Err(e) => tool_err(e),
                    }
                }
                other => tool_err(format!("未知 action: `{other}`")),
            }
        }

        "lemonvpn_trace_route" => {
            let domain = args
                .get("domain")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let dst_ip = args
                .get("dst_ip")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if domain.is_none() && dst_ip.is_none() {
                return tool_err("必须至少提供 `domain` 或 `dst_ip` 之一");
            }
            let network = args
                .get("network")
                .and_then(Value::as_str)
                .unwrap_or("tcp");
            if !matches!(network, "tcp" | "udp") {
                return tool_err("`network` 只接受 `tcp` 或 `udp`");
            }
            let port = args
                .get("port")
                .and_then(Value::as_u64)
                .and_then(|v| u16::try_from(v).ok())
                .unwrap_or(443);
            let live_dns = args
                .get("live_dns")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let qtype = args
                .get("qtype")
                .and_then(Value::as_str)
                .unwrap_or("A");

            let dns_trace = if let Some(d) = domain {
                let mut req = json!({
                    "domain": d,
                    "type": qtype,
                    "live": live_dns,
                    "network": network,
                    "port": port,
                });
                if let Some(ip_str) = dst_ip {
                    req["destination_ip"] = json!(ip_str);
                }
                match crate::rules_runtime::trace::run(&req.to_string()) {
                    Ok(v) => Some(v),
                    Err(e) => Some(json!({ "error": e })),
                }
            } else {
                None
            };

            let host = domain.or(dst_ip).unwrap_or("");
            let mut input = config::RoutingInput::new(host, network);
            input.destination_port = Some(port);
            input.destination_ip = dst_ip.and_then(|ip| ip.parse().ok()).or_else(|| {
                if live_dns && domain.is_some() {
                    dns::resolve(host)
                        .ok()
                        .and_then(|addrs| addrs.first().map(ToString::to_string))
                        .and_then(|ip| ip.parse().ok())
                } else {
                    None
                }
            });
            let routing_eval = config::trace_input(input);
            let decision = config::decide_connection(host, port, None, network);
            tool_ok(json!({
                "query": {
                    "domain": domain,
                    "dst_ip": dst_ip,
                    "port": port,
                    "network": network,
                    "live_dns": live_dns,
                },
                "runtime_decision": {
                    "outbound": decision.outbound,
                    "rule_id": decision.rule_id,
                    "matched_expression": decision.expression,
                },
                "dns_and_fakeip_trace": dns_trace,
                "routing_evaluation": routing_eval,
            }))
        }

        "lemonvpn_list_rules" => {
            let active = parse_json_or_raw(&config::routing_handoff::active_outbound_json());
            let priority_rules = parse_json_or_raw(&config::rules_json());
            let rt = crate::rules_runtime::status();
            let providers_summary: Vec<Value> = rt["document"]["providers"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .map(|p| {
                            let id = p.get("id").and_then(Value::as_str).unwrap_or("");
                            let stats = rt["runtime"]["sets"].get(id).cloned().unwrap_or(Value::Null);
                            json!({
                                "id": id,
                                "name": p.get("name"),
                                "source": p.get("source"),
                                "format": p.get("format"),
                                "behavior": p.get("behavior"),
                                "stats": stats,
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            tool_ok(json!({
                "routing_mode": active.get("mode"),
                "global_target": active.get("global_target"),
                "fallback": active.get("fallback"),
                "active_outbound": active,
                "priority_and_effective_rules": priority_rules,
                "dispatch": {
                    "revision": rt.get("revision"),
                    "bindings": rt["document"]["bindings"],
                    "rule_sets": providers_summary,
                    "dns_resolvers": rt["document"]["resolvers"],
                    "dns_pools": rt["document"]["pools"],
                    "dns_policies": rt["document"]["policies"],
                }
            }))
        }

        "lemonvpn_upsert_dispatch_rule" => {
            let Some(condition_str) = args
                .get("condition")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return tool_err("缺少 `condition`（例如 `domain(suffix: \"example.com\")` 或 `ip(cidr: \"10.0.0.0/8\")`）");
            };
            let Some(outbound) = args
                .get("outbound")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return tool_err("缺少 `outbound`（例如 `direct`、`block` 或策略组名称如 `US`）");
            };
            if let Err(e) = crate::rules_runtime::condition(condition_str) {
                return tool_err(format!("规则条件语法无效：{e}"));
            }
            let enabled = args.get("enabled").and_then(Value::as_bool).unwrap_or(true);
            let position = args
                .get("position")
                .and_then(Value::as_str)
                .unwrap_or("top");
            let explicit_id = args
                .get("id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let rule_name = args
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(condition_str);

            let current_status = crate::rules_runtime::status();
            let revision = current_status["revision"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            let mut doc = current_status["document"].clone();
            let Some(bindings) = doc.get_mut("bindings").and_then(Value::as_array_mut) else {
                return tool_err("无法读取当前规则调配列表");
            };

            let existing_idx = bindings.iter().position(|b| {
                if let Some(id) = explicit_id {
                    b.get("id").and_then(Value::as_str) == Some(id)
                } else {
                    b.get("condition")
                        .and_then(Value::as_str)
                        .is_some_and(|c| c.trim() == condition_str)
                }
            });

            let final_id = if let Some(idx) = existing_idx {
                let id = bindings[idx]
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                bindings[idx] = json!({
                    "id": id,
                    "name": rule_name,
                    "condition": condition_str,
                    "outbound": outbound,
                    "enabled": enabled,
                });
                if position == "top" && idx > 0 {
                    let item = bindings.remove(idx);
                    bindings.insert(0, item);
                } else if position == "bottom" && idx + 1 < bindings.len() {
                    let item = bindings.remove(idx);
                    bindings.push(item);
                }
                id
            } else {
                let id = explicit_id
                    .map(str::to_owned)
                    .unwrap_or_else(|| slugify_id("mcp_rule", rule_name));
                let entry = json!({
                    "id": id,
                    "name": rule_name,
                    "condition": condition_str,
                    "outbound": outbound,
                    "enabled": enabled,
                });
                if position == "bottom" {
                    bindings.push(entry);
                } else {
                    bindings.insert(0, entry);
                }
                id
            };

            let update_body = json!({
                "revision": revision,
                "document": doc,
            })
            .to_string();
            match crate::rules_runtime::update(&update_body) {
                Ok(updated) => tool_ok(json!({
                    "action": if existing_idx.is_some() { "updated" } else { "created" },
                    "rule_id": final_id,
                    "name": rule_name,
                    "condition": condition_str,
                    "outbound": outbound,
                    "enabled": enabled,
                    "revision": updated.get("revision"),
                })),
                Err((_, code, msg)) => tool_err(format!("保存分流规则失败 ({code})：{msg}")),
            }
        }

        "lemonvpn_delete_or_toggle_dispatch_rule" => {
            let target_id = args.get("id").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
            let target_name = args.get("name").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
            let target_cond = args.get("condition").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
            if target_id.is_none() && target_name.is_none() && target_cond.is_none() {
                return tool_err("请提供 `id`、`name` 或 `condition` 以定位要操作的分流规则");
            }
            let current_status = crate::rules_runtime::status();
            let revision = current_status["revision"].as_str().unwrap_or_default().to_owned();
            let mut doc = current_status["document"].clone();
            let Some(bindings) = doc.get_mut("bindings").and_then(Value::as_array_mut) else {
                return tool_err("无法读取当前规则调配列表");
            };
            let Some(idx) = bindings.iter().position(|b| {
                target_id.is_some_and(|id| b.get("id").and_then(Value::as_str) == Some(id))
                    || target_name.is_some_and(|n| b.get("name").and_then(Value::as_str) == Some(n))
                    || target_cond.is_some_and(|c| b.get("condition").and_then(Value::as_str).map(str::trim) == Some(c))
            }) else {
                return tool_err("未找到匹配的分流规则");
            };

            let delete = args.get("delete").and_then(Value::as_bool).unwrap_or(false);
            let matched_snapshot = bindings[idx].clone();
            if delete {
                bindings.remove(idx);
            } else {
                if let Some(enabled) = args.get("enabled").and_then(Value::as_bool) {
                    bindings[idx]["enabled"] = json!(enabled);
                }
                if let Some(outbound) = args.get("outbound").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                    bindings[idx]["outbound"] = json!(outbound);
                }
                if let Some(pos) = args.get("position").and_then(Value::as_str) {
                    if pos == "top" && idx > 0 {
                        let item = bindings.remove(idx);
                        bindings.insert(0, item);
                    } else if pos == "bottom" && idx + 1 < bindings.len() {
                        let item = bindings.remove(idx);
                        bindings.push(item);
                    }
                }
            }

            let update_body = json!({
                "revision": revision,
                "document": doc,
            })
            .to_string();
            match crate::rules_runtime::update(&update_body) {
                Ok(updated) => tool_ok(json!({
                    "deleted": delete,
                    "rule": matched_snapshot,
                    "revision": updated.get("revision"),
                })),
                Err((_, code, msg)) => tool_err(format!("更新分流规则失败 ({code})：{msg}")),
            }
        }

        "lemonvpn_set_routing_mode" => {
            if let Some(suspend) = args.get("suspended").and_then(Value::as_bool) {
                let state = control::set_suspended(suspend);
                if args.get("mode").is_none() && args.get("fallback").is_none() {
                    return tool_ok(json!({ "runtime_state": state, "suspended": suspend }));
                }
            }
            if let Some(fb) = args.get("fallback").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                let body = json!({
                    "action": "set_fallback",
                    "target_group": fb,
                })
                .to_string();
                if let Err(err) = config::routing_handoff::switch_active_outbound(&body) {
                    return tool_err(format!("修改默认兜底出站失败 ({})：{}", err.code, err.message));
                }
            }
            if let Some(mode) = args.get("mode").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                let global_target = args.get("global_target").and_then(Value::as_str);
                return match config::routing_handoff::set_routing_mode(mode, global_target) {
                    Ok(res) => tool_ok(parse_json_or_raw(&res)),
                    Err(err) => tool_err(format!("切换路由模式失败 ({})：{}", err.code, err.message)),
                };
            }
            tool_ok(parse_json_or_raw(&config::routing_handoff::active_outbound_json()))
        }

        "lemonvpn_batch_reassign_outbound" => {
            let Some(target_group) = args
                .get("target_group")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return tool_err("缺少 `target_group`（目标策略组名称，或 `direct`）");
            };
            let scope = args.get("scope").and_then(Value::as_str).unwrap_or("recommended_direct");
            let req = if scope == "dns" {
                json!({
                    "action": "set_dns_outbound",
                    "target_group": target_group,
                })
            } else {
                json!({
                    "action": "switch",
                    "scope": scope,
                    "target_group": target_group,
                    "from_group": args.get("from_group").and_then(Value::as_str),
                })
            };
            match config::routing_handoff::switch_active_outbound(&req.to_string()) {
                Ok(res) => tool_ok(parse_json_or_raw(&res)),
                Err(err) => tool_err(format!("批量切换出站失败 ({})：{}", err.code, err.message)),
            }
        }

        "lemonvpn_list_groups" => {
            let summary = parse_json_or_raw(&config::groups_json());
            let mut details = Vec::new();
            if let Some(arr) = summary.get("groups").and_then(Value::as_array) {
                for g in arr {
                    if let Some(gid) = g.get("id").and_then(Value::as_str) {
                        if let Some(d) = config::group_json(gid) {
                            details.push(parse_json_or_raw(&d));
                        }
                    }
                }
            }
            tool_ok(json!({
                "count": details.len(),
                "groups": details,
            }))
        }

        "lemonvpn_select_group_node" => {
            let Some(group) = args
                .get("group")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return tool_err("缺少 `group`（策略组名称或 ID）");
            };
            let network = args
                .get("network")
                .and_then(Value::as_str)
                .unwrap_or("both");
            let clear = args
                .get("clear_override")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if clear {
                return match control::clear_group_selection_direct(group, network) {
                    Ok(val) => tool_ok(val),
                    Err(msg) => tool_err(msg),
                };
            }
            let Some(node) = args
                .get("node")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return tool_err("需要提供 `node`（节点名称或 ID），或传 `clear_override: true` 恢复自动选择");
            };
            match control::select_group_member_direct(group, node, network) {
                Ok(val) => tool_ok(val),
                Err(msg) => tool_err(msg),
            }
        }

        "lemonvpn_list_providers" => match providers::list(Some(200), None) {
            Ok(body) => tool_ok(parse_json_or_raw(&body)),
            Err((_, code, msg)) => tool_err(format!("读取订阅列表失败 ({code})：{msg}")),
        },

        "lemonvpn_list_nodes" => {
            let group_id = args
                .get("group_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|g| {
                    if g.starts_with("group-") {
                        g.to_owned()
                    } else {
                        format!("group-{g}")
                    }
                });
            let parsed = parse_json_or_raw(&config::nodes_json(group_id.as_deref()));
            let provider_filter = args
                .get("provider_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let proto_filter = args
                .get("protocol")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            let search_filter = args
                .get("search")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(200)
                .clamp(1, 1000) as usize;

            let all_nodes = parsed
                .get("nodes")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let total = all_nodes.len();
            let filtered: Vec<Value> = all_nodes
                .into_iter()
                .filter(|n| {
                    if let Some(pid) = provider_filter {
                        if n.get("provider_id").and_then(Value::as_str) != Some(pid) {
                            return false;
                        }
                    }
                    if let Some(ref proto) = proto_filter {
                        if !n
                            .get("protocol")
                            .and_then(Value::as_str)
                            .is_some_and(|p| p.to_ascii_lowercase() == *proto)
                        {
                            return false;
                        }
                    }
                    if let Some(ref q) = search_filter {
                        if !n
                            .get("name")
                            .and_then(Value::as_str)
                            .is_some_and(|name| name.to_ascii_lowercase().contains(q))
                        {
                            return false;
                        }
                    }
                    true
                })
                .take(limit)
                .collect();
            tool_ok(json!({
                "total": total,
                "returned": filtered.len(),
                "nodes": filtered,
            }))
        }

        "lemonvpn_manage_subscriptions" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("refresh");
            let timeout_secs = args
                .get("timeout_secs")
                .and_then(Value::as_u64)
                .unwrap_or(25);
            match action {
                "add_subscription" => {
                    let Some(sub_name) = args.get("name").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) else {
                        return tool_err("添加订阅需要 `name`（仅限字母、数字、`-`、`_`、`.`）");
                    };
                    let Some(url) = args.get("url").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) else {
                        return tool_err("添加订阅需要有效的 `url`");
                    };
                    let mut payload = json!({
                        "name": sub_name,
                        "kind": "subscription",
                        "url": url,
                    });
                    if let Some(interval) = args.get("update_interval").and_then(Value::as_u64) {
                        payload["update_interval"] = json!(interval);
                    }
                    if let Some(ua) = args.get("user_agent").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                        payload["user_agent"] = json!(ua);
                    }
                    match providers::create(&payload.to_string()) {
                        Ok((body, _)) => tool_ok(parse_json_or_raw(&body)),
                        Err((_, code, msg)) => tool_err(format!("添加订阅失败 ({code})：{msg}")),
                    }
                }
                "refresh" => {
                    let refresh_all = args.get("all").and_then(Value::as_bool).unwrap_or(false);
                    if refresh_all {
                        let list = match providers::list(Some(200), None) {
                            Ok(s) => parse_json_or_raw(&s),
                            Err((_, code, msg)) => return tool_err(format!("读取订阅失败 ({code})：{msg}")),
                        };
                        let mut results = Vec::new();
                        if let Some(arr) = list.get("providers").and_then(Value::as_array) {
                            for p in arr {
                                if p.get("kind").and_then(Value::as_str) == Some("subscription") {
                                    if let Some(pid) = p.get("id").and_then(Value::as_str) {
                                        match providers::refresh(pid) {
                                            Ok((op_body, _)) => results.push(json!({
                                                "id": pid,
                                                "operation": wait_for_operation(&op_body, timeout_secs),
                                            })),
                                            Err((_, code, msg)) => results.push(json!({
                                                "id": pid,
                                                "error": format!("{code}: {msg}"),
                                            })),
                                        }
                                    }
                                }
                            }
                        }
                        tool_ok(json!({ "refreshed": results }))
                    } else {
                        let Some(id) = args.get("id").or_else(|| args.get("name")).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) else {
                            return tool_err("请指定要刷新的订阅 `id`，或传 `all: true` 刷新全部订阅");
                        };
                        match providers::refresh(id) {
                            Ok((op_body, _)) => tool_ok(wait_for_operation(&op_body, timeout_secs)),
                            Err((_, code, msg)) => tool_err(format!("刷新订阅失败 ({code})：{msg}")),
                        }
                    }
                }
                "add_nodes" => {
                    let mut raw_links: Vec<String> = Vec::new();
                    if let Some(arr) = args.get("links").and_then(Value::as_array) {
                        for v in arr {
                            if let Some(s) = v.as_str() {
                                for line in s.lines() {
                                    let trimmed = line.trim();
                                    if !trimmed.is_empty() {
                                        raw_links.push(trimmed.to_owned());
                                    }
                                }
                            }
                        }
                    } else if let Some(s) = args.get("links").and_then(Value::as_str) {
                        for line in s.lines() {
                            let trimmed = line.trim();
                            if !trimmed.is_empty() {
                                raw_links.push(trimmed.to_owned());
                            }
                        }
                    }
                    if raw_links.is_empty() {
                        return tool_err("请在 `links` 中提供至少一条节点分享链接");
                    }
                    let mut added = Vec::new();
                    let mut errors = Vec::new();
                    for (idx, link) in raw_links.iter().enumerate() {
                        let parsed_name = share::parse(link)
                            .ok()
                            .and_then(|s| s.name)
                            .filter(|n| !n.trim().is_empty())
                            .unwrap_or_else(|| format!("mcp-node-{}", idx + 1));
                        let body = json!({
                            "name": parsed_name,
                            "link": link,
                        })
                        .to_string();
                        match providers::add_node(&body) {
                            Ok((node_json, _)) => added.push(parse_json_or_raw(&node_json)),
                            Err((_, code, msg)) => errors.push(json!({ "link_index": idx, "code": code, "message": msg })),
                        }
                    }
                    tool_ok(json!({
                        "added_count": added.len(),
                        "added": added,
                        "errors": errors,
                    }))
                }
                "remove_provider" => {
                    let Some(id) = args.get("id").or_else(|| args.get("name")).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) else {
                        return tool_err("缺少要移除的订阅 `id`");
                    };
                    match config::delete_managed_provider(id) {
                        Ok(body) => tool_ok(parse_json_or_raw(&body)),
                        Err((_, code, msg)) => tool_err(format!("移除订阅失败 ({code})：{msg}")),
                    }
                }
                "remove_node" => {
                    let Some(raw_id) = args.get("id").or_else(|| args.get("name")).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) else {
                        return tool_err("缺少要移除的节点 `id` 或 `name`");
                    };
                    let id = if raw_id.starts_with("node-") {
                        raw_id.to_owned()
                    } else {
                        format!("node-{raw_id}")
                    };
                    match providers::delete_node(&id) {
                        Ok(body) => tool_ok(parse_json_or_raw(&body)),
                        Err((_, code, msg)) => tool_err(format!("移除节点失败 ({code})：{msg}")),
                    }
                }
                _ => tool_err(format!("未知的 `action`：{action}")),
            }
        }

        "lemonvpn_probe_latency" => {
            let scope = args.get("scope").and_then(Value::as_str).unwrap_or("all");
            let timeout_secs = args
                .get("timeout_secs")
                .and_then(Value::as_u64)
                .unwrap_or(15);
            let req = match scope {
                "group" => {
                    let Some(g) = args.get("group").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) else {
                        return tool_err("`scope: \"group\"` 需要提供 `group`（策略组名称或 ID）");
                    };
                    let gid = if g.starts_with("group-") { g.to_owned() } else { format!("group-{g}") };
                    json!({ "target": { "kind": "group", "group_id": gid } })
                }
                "node" => {
                    let Some(n) = args.get("node").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) else {
                        return tool_err("`scope: \"node\"` 需要提供 `node`（节点名称或 ID）");
                    };
                    let nid = if n.starts_with("node-") { n.to_owned() } else { format!("node-{n}") };
                    json!({ "target": { "kind": "node", "node_id": nid } })
                }
                _ => json!({ "target": { "kind": "all" } }),
            };
            match probes::start(&req.to_string()) {
                Ok(accepted) => tool_ok(wait_for_operation(&accepted.body, timeout_secs)),
                Err((_, code, msg)) => tool_err(format!("启动延迟测速失败 ({code})：{msg}")),
            }
        }

        "lemonvpn_flush_and_reset_connections" => {
            let flush_dns = args.get("flush_dns").and_then(Value::as_bool).unwrap_or(true);
            let flush_fakeip = args.get("flush_fakeip").and_then(Value::as_bool).unwrap_or(false);
            let close_conns = args.get("close_connections").and_then(Value::as_bool).unwrap_or(false);
            let clear_requests = args.get("clear_requests").and_then(Value::as_bool).unwrap_or(false);
            let domain = args.get("domain").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());

            let dns_result = if flush_dns {
                if let Some(d) = domain {
                    match dns::delete_wire_name(d) {
                        Ok(n) => json!({ "flushed_domain": d, "removed": n }),
                        Err(e) => json!({ "error": e.to_string() }),
                    }
                } else {
                    match dns::flush_all() {
                        Ok(s) => parse_json_or_raw(&s),
                        Err(e) => json!({ "error": e.to_string() }),
                    }
                }
            } else {
                Value::Null
            };

            let fakeip_result = if flush_fakeip {
                match crate::compat::flush_fake_ip() {
                    Ok(()) => json!({ "flushed": true }),
                    Err(e) => json!({ "flushed": false, "error": e.to_string() }),
                }
            } else {
                Value::Null
            };

            let closed_ids = if close_conns {
                let mut closed = Vec::new();
                for entry in connections::snapshot() {
                    let matches_domain = match domain {
                        None => true,
                        Some(d) => entry
                            .domain
                            .as_deref()
                            .is_some_and(|ed| ed.eq_ignore_ascii_case(d) || ed.ends_with(&format!(".{d}")))
                            || entry.dst.to_ascii_lowercase().contains(&d.to_ascii_lowercase()),
                    };
                    if matches_domain && connections::close(&entry.id) {
                        closed.push(entry.id);
                    }
                }
                closed
            } else {
                Vec::new()
            };

            let requests_cleared = if clear_requests {
                crate::flows::clear()
            } else {
                0
            };

            tool_ok(json!({
                "dns_cache": dns_result,
                "fakeip": fakeip_result,
                "connections_closed_count": closed_ids.len(),
                "connections_closed": closed_ids,
                "requests_cleared_count": requests_cleared,
            }))
        }

        "lemonvpn_manage_config_and_inbounds" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("get_config");
            match action {
                "get_config" => {
                    let source = config::config_source_json(config::SOURCE_PATH)
                        .map(|s| parse_json_or_raw(&s))
                        .unwrap_or(Value::Null);
                    tool_ok(json!({
                        "main_source": source,
                        "effective": parse_json_or_raw(&config::effective_json()),
                    }))
                }
                "validate_config" => {
                    let Some(content) = args.get("content").and_then(Value::as_str) else {
                        return tool_err("缺少要校验的 `content`");
                    };
                    let sources = vec![(
                        config::SOURCE_PATH.to_owned(),
                        config::SOURCE_PATH.to_owned(),
                        content.to_owned(),
                    )];
                    let (valid, diag) = config::validate_sources(&sources, "full");
                    tool_ok(json!({
                        "valid": valid,
                        "diagnostics": parse_json_or_raw(&diag),
                    }))
                }
                "update_config" => {
                    let Some(content) = args.get("content").and_then(Value::as_str) else {
                        return tool_err("缺少要写入的 `content`");
                    };
                    let Some(cur) = config::config_source_json(config::SOURCE_PATH)
                        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                    else {
                        return tool_err("未找到主配置源");
                    };
                    let sha = cur["content_sha256"].as_str();
                    match config::replace_source(config::SOURCE_PATH, content, sha) {
                        Ok(()) => tool_ok(parse_json_or_raw(&config::reload_result_json())),
                        Err(err) => tool_err(format!("更新配置失败 ({})：{}", err.code, err.message)),
                    }
                }
                "set_tun" => {
                    let Some(enabled) = args.get("enabled").and_then(Value::as_bool) else {
                        return tool_err("`set_tun` 需要布尔字段 `enabled`");
                    };
                    if !crate::tun::supported() {
                        return tool_err("当前平台或容器未提供 TUN 适配器支持");
                    }
                    if !enabled && std::env::var("LEMONVPN_DOCKER_TUN_REQUIRED").as_deref() == Ok("1") {
                        return tool_err("当前 Docker 容器配置要求 TUN 常开（LEMONVPN_DOCKER_TUN_REQUIRED=1）");
                    }
                    let res = if enabled {
                        crate::tun::enable()
                    } else if crate::tun::active() {
                        crate::tun::disable()
                    } else {
                        Ok(())
                    };
                    match res {
                        Ok(()) => tool_ok(parse_json_or_raw(&crate::tun::status_json())),
                        Err(e) => tool_err(format!("切换 TUN 状态失败：{e}")),
                    }
                }
                "set_lan_sharing" => {
                    let Some(enabled) = args.get("enabled").and_then(Value::as_bool) else {
                        return tool_err("`set_lan_sharing` 需要布尔字段 `enabled`");
                    };
                    let cur = match crate::lan::status_json() {
                        Ok(s) => parse_json_or_raw(&s),
                        Err(e) => return tool_err(format!("读取局域网共享状态失败：{e}")),
                    };
                    let rev = cur["revision"].as_str().unwrap_or_default();
                    let mut settings = cur["settings"].clone();
                    settings["enabled"] = json!(enabled);
                    let body = json!({ "revision": rev, "settings": settings }).to_string();
                    match crate::lan::update(&body) {
                        Ok(updated) => tool_ok(parse_json_or_raw(&updated)),
                        Err((_, code, msg)) => tool_err(format!("切换局域网共享失败 ({code})：{msg}")),
                    }
                }
                _ => tool_err(format!("未知 `action`：{action}")),
            }
        }

        _ => tool_err(format!("未知工具：{name}")),
    }
}

fn resource_definitions() -> Vec<Value> {
    vec![
        json!({
            "uri": "lemonvpn://overview",
            "name": "LemonVPN Overview",
            "description": "Current engine runtime overview, routing mode, active outbound, TUN/LAN state, and entity counts.",
            "mimeType": "application/json",
        }),
        json!({
            "uri": "lemonvpn://diagnostics",
            "name": "LemonVPN Full Diagnostics",
            "description": "Comprehensive diagnostic bundle including health checks, groups, subscriptions, rules, and recent warnings.",
            "mimeType": "application/json",
        }),
        json!({
            "uri": "lemonvpn://rules",
            "name": "LemonVPN Routing & Dispatch Rules",
            "description": "Active priority rules, Rule Dispatch bindings, rule-sets, and DNS policies.",
            "mimeType": "application/json",
        }),
        json!({
            "uri": "lemonvpn://providers",
            "name": "LemonVPN Subscriptions & Airport Notices",
            "description": "All configured node subscriptions, traffic quotas, status, errors, and stripped airport notices.",
            "mimeType": "application/json",
        }),
        json!({
            "uri": "lemonvpn://logs/warnings",
            "name": "LemonVPN Recent Warnings & Errors",
            "description": "Recent WARN and ERROR records from the engine log ring.",
            "mimeType": "application/json",
        }),
        json!({
            "uri": "lemonvpn://requests",
            "name": "LemonVPN Recent Requests",
            "description": "Recent active, completed, blocked, and failed requests with process/client, matched rule, outbound chain, bytes, timing, and error details.",
            "mimeType": "application/json",
        }),
        json!({
            "uri": "lemonvpn://lan_direct",
            "name": "LemonVPN Smart LAN Direct Rules",
            "description": "Split-Horizon / Smart LAN Direct rules, probe statuses, and current physical network gateway/MAC info.",
            "mimeType": "application/json",
        }),
    ]
}

fn read_resource(uri: &str) -> Result<Value, String> {
    let payload = match uri {
        "lemonvpn://overview" => build_overview_value(),
        "lemonvpn://diagnostics" => build_diagnose_value(80),
        "lemonvpn://rules" => {
            let rt = crate::rules_runtime::status();
            json!({
                "active_outbound": parse_json_or_raw(&config::routing_handoff::active_outbound_json()),
                "priority_rules": parse_json_or_raw(&config::rules_json()),
                "dispatch_runtime": rt,
            })
        }
        "lemonvpn://providers" => providers::list(Some(200), None)
            .map(|s| parse_json_or_raw(&s))
            .map_err(|(_, c, m)| format!("{c}: {m}"))?,
        "lemonvpn://logs/warnings" => json!({
            "records": logs::store().recent_values(logs::Level::Warn, 100, None),
        }),
        "lemonvpn://requests" => crate::flows::recent_json(100, "all", None),
        "lemonvpn://lan_direct" => crate::dns::lan_direct::status_json(),
        _ => return Err(format!("Unknown resource URI: {uri}")),
    };
    let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string());
    Ok(json!({
        "uri": uri,
        "mimeType": "application/json",
        "text": text,
    }))
}

fn prompt_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "diagnose_network",
            "description": "排查某个域名/网站无法访问或未按预期走直连/代理的原因",
            "arguments": [
                { "name": "target", "description": "要排查的目标域名或 IP（可选）", "required": false }
            ]
        }),
        json!({
            "name": "audit_subscriptions",
            "description": "检查所有节点订阅的更新状态、报错、剩余流量及机场公告，并对策略组测速优选",
            "arguments": []
        }),
    ]
}

fn build_prompt(name: &str, args: &Value) -> Result<Value, String> {
    match name {
        "diagnose_network" => {
            let target = args
                .get("target")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let instruction = if let Some(t) = target {
                format!(
                    "请帮我排查为什么目标 `{t}` 在 LemonVPN 中连接异常或分流不符合预期：\n1. 调用 `lemonvpn_diagnose` 检查当前路由模式（是否为全局模式）、内核与 DNS 健康状态及最近告警日志；\n2. 调用 `lemonvpn_trace_route` 对 `{t}` 执行 DNS + Fake-IP + 路由规则追踪模拟；\n3. 调用 `lemonvpn_list_requests` 和 `lemonvpn_list_connections` 搜索 `{t}` 查看近期请求（含已结束短连接、拨号耗时、报错原因）与当前活跃连接；\n4. 给出明确结论，并在需要时用 `lemonvpn_upsert_dispatch_rule` 修正规则并清理缓存。"
                )
            } else {
                "请调用 `lemonvpn_diagnose` 和 `lemonvpn_get_logs` 全面检查当前 LemonVPN 的运行状态、分流规则、策略组健康度与近期告警，指出问题并给出修复操作。".to_owned()
            };
            Ok(json!({
                "description": "LemonVPN 网络与分流诊断流程",
                "messages": [
                    { "role": "user", "content": { "type": "text", "text": instruction } }
                ]
            }))
        }
        "audit_subscriptions" => Ok(json!({
            "description": "LemonVPN 订阅健康度与机场公告巡检",
            "messages": [
                {
                    "role": "user",
                    "content": {
                        "type": "text",
                        "text": "请调用 `lemonvpn_list_providers` 和 `lemonvpn_list_groups` 检查我的所有节点订阅（状态、报错、流量用量以及 `x-lemonvpn-notices` 机场公告），如果发现过期或异常请提醒我，并对主要出站策略组调用 `lemonvpn_probe_latency` 测速。"
                    }
                }
            ]
        })),
        _ => Err(format!("Unknown prompt: {name}")),
    }
}

fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "lemonvpn_get_overview",
            "description": "获取 LemonVPN 全局运行概览：版本、平台/Docker 模式、运行状态、当前路由模式（规则/全局/直连）、TUN 与局域网共享状态、DNS 缓存统计，以及订阅/节点/策略组/分流规则/活跃连接数量。",
            "annotations": { "readOnlyHint": true, "destructiveHint": false },
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        }),
        json!({
            "name": "lemonvpn_diagnose",
            "description": "一键获取 LemonVPN 完整诊断报告：协议内核/DNS/LAN 健康状态、路由模式与接管状态、所有策略组及成员健康度、所有订阅状态与机场公告、优先规则与规则调配摘要、以及最近的 WARN/ERROR 日志。",
            "annotations": { "readOnlyHint": true, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "warning_log_limit": { "type": "integer", "description": "返回的近期告警/错误日志最大条数（1..200，默认 50）" }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "lemonvpn_get_logs",
            "description": "查询 LemonVPN 引擎内存日志环中的近期运行日志，支持按最低级别和关键字过滤（例如排查连接转发失败或 DNS 解析失败）。",
            "annotations": { "readOnlyHint": true, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "level": { "type": "string", "enum": ["debug", "info", "warn", "error"], "description": "最低日志级别，默认 info" },
                    "limit": { "type": "integer", "description": "返回条数上限（1..256，默认 100）" },
                    "contains": { "type": "string", "description": "按目标模块、消息或字段子串不区分大小写过滤（如域名、NotFound、upstream_eof）" }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "lemonvpn_list_requests",
            "description": "查看近期所有网络请求记录（包含已完成的短连接、进行中、被拦截、拨号/转发失败请求），展示客户端进程/IP、协议标签（HTTPS/HTTP/QUIC/DNS/UDP/TCP）、命中规则、出站链路、上下行流量、拨号耗时、远端 IP 与失败报错原因。",
            "annotations": { "readOnlyHint": true, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "state": { "type": "string", "enum": ["all", "active", "closed", "failed", "blocked", "dialing"], "description": "请求状态过滤，默认 all" },
                    "search": { "type": "string", "description": "按域名、目标地址、客户端进程/IP、命中规则、出站或报错文本过滤" },
                    "limit": { "type": "integer", "description": "最大返回条数（1..500，默认 100）" }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "lemonvpn_list_connections",
            "description": "查看当前活跃的 TCP/UDP 代理与直连连接列表（包含目标域名、IP、端口、命中的规则、所走出站与实际节点、上下行流量）。",
            "annotations": { "readOnlyHint": true, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "network": { "type": "string", "enum": ["all", "tcp", "udp"], "description": "协议过滤，默认 all" },
                    "search": { "type": "string", "description": "按目标域名、IP 或出站名称过滤" },
                    "limit": { "type": "integer", "description": "最大返回条数（1..500，默认 100）" }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "lemonvpn_trace_route",
            "description": "对指定域名或目标 IP 执行完整的 DNS 选择 + 上游解析 + Fake-IP + 路由分流规则追踪模拟，精确定位流量命中了哪条规则、走哪个出站。",
            "annotations": { "readOnlyHint": true, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "domain": { "type": "string", "description": "要追踪的域名，如 `my.ippure.com` 或 `iwings.sjtu.edu.cn`" },
                    "dst_ip": { "type": "string", "description": "要追踪的目标 IP（纯 IP 连接或指定解析结果时填写）" },
                    "port": { "type": "integer", "description": "目标端口，默认 443" },
                    "network": { "type": "string", "enum": ["tcp", "udp"], "description": "传输协议，默认 tcp" },
                    "live_dns": { "type": "boolean", "description": "是否执行实时上游 DNS 查询，默认 true" },
                    "qtype": { "type": "string", "enum": ["A", "AAAA"], "description": "DNS 记录类型，默认 A" }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "lemonvpn_list_rules",
            "description": "列出当前全部路由与分流配置：路由模式（规则/全局/直连）、默认兜底出站、优先规则（config.dae）、规则调配（Rule Dispatch）分流绑定、规则集统计及 DNS 策略。",
            "annotations": { "readOnlyHint": true, "destructiveHint": false },
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        }),
        json!({
            "name": "lemonvpn_upsert_dispatch_rule",
            "description": "在「规则 → 规则调配」中新增或更新一条分流规则并立即热生效。例如将 `domain(suffix: \"sjtu.edu.cn\")` 或 `domain(suffix: \"icanhazip.com\")` 设为 `direct`（直连）、`block`（拦截）或某个策略组名称（如 `US`）。",
            "annotations": { "readOnlyHint": false, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "required": ["condition", "outbound"],
                "properties": {
                    "id": { "type": "string", "description": "更新已有规则时可指定其 ID；不填则按相同 condition 更新或自动新建" },
                    "name": { "type": "string", "description": "规则显示名称，如 `交大校园网` 或 `IPPure 测 IP`" },
                    "condition": { "type": "string", "description": "dae 路由条件表达式，如 `domain(suffix: \"sjtu.edu.cn\")`、`domain(full: \"example.com\")`、`ip(cidr: \"10.0.0.0/8\")`" },
                    "outbound": { "type": "string", "description": "目标出站：`direct`、`block` 或已存在的策略组名称" },
                    "enabled": { "type": "boolean", "description": "是否启用，默认 true" },
                    "position": { "type": "string", "enum": ["top", "bottom", "keep"], "description": "插入/移动位置：top（最前，优先于宽泛规则集，默认）、bottom（末尾）或 keep" }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "lemonvpn_delete_or_toggle_dispatch_rule",
            "description": "按 ID、名称或条件表达式启用、停用、改出站、置顶/置底或删除「规则调配」中的某条分流规则。",
            "annotations": { "readOnlyHint": false, "destructiveHint": true },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string", "description": "分流规则 ID" },
                    "name": { "type": "string", "description": "分流规则名称" },
                    "condition": { "type": "string", "description": "分流规则条件表达式" },
                    "enabled": { "type": "boolean", "description": "启用或停用该规则" },
                    "outbound": { "type": "string", "description": "修改目标出站" },
                    "position": { "type": "string", "enum": ["top", "bottom"], "description": "调整优先级到顶部或底部" },
                    "delete": { "type": "boolean", "description": "设为 true 则删除该分流规则" }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "lemonvpn_set_routing_mode",
            "description": "切换 LemonVPN 全局路由模式（`rule` 规则模式 / `global` 全局模式 / `direct` 直连模式）、修改默认兜底出站（`fallback`），或暂停/恢复数据面转发。",
            "annotations": { "readOnlyHint": false, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "mode": { "type": "string", "enum": ["rule", "global", "direct"], "description": "目标路由模式" },
                    "global_target": { "type": "string", "description": "切换到 `global` 模式时使用的策略组或节点名称（不填则自动选择当前主策略组）" },
                    "fallback": { "type": "string", "description": "可选：修改规则模式的默认兜底出站（`direct` 或策略组名称）" },
                    "suspended": { "type": "boolean", "description": "可选：true 暂停数据面新建连接，false 恢复" }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "lemonvpn_batch_reassign_outbound",
            "description": "批量换组：一键将海外预设规则集（AI 服务、Google、GitHub、YouTube、Telegram、国外域名等）、现有代理规则或远程 DNS 解析出站批量切换到指定策略组。",
            "annotations": { "readOnlyHint": false, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "required": ["target_group"],
                "properties": {
                    "target_group": { "type": "string", "description": "目标策略组名称（或切回 `direct`）" },
                    "scope": { "type": "string", "enum": ["recommended_direct", "all_proxy", "dns"], "description": "`recommended_direct` 将处于直连的海外规则集绑定到目标组；`all_proxy` 替换全部代理组引用；`dns` 切换远程 DNS 出站" },
                    "from_group": { "type": "string", "description": "可选：仅替换原出站为该组名的规则" }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "lemonvpn_list_groups",
            "description": "列出所有出站策略组及其选路策略、当前选中的 TCP/UDP 节点、成员节点延迟及降级健康状态。",
            "annotations": { "readOnlyHint": true, "destructiveHint": false },
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        }),
        json!({
            "name": "lemonvpn_select_group_node",
            "description": "在指定出站策略组中手动切换/固定某个节点（支持分别指定 tcp/udp/both），或解除手动固定恢复自动选路。",
            "annotations": { "readOnlyHint": false, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "required": ["group"],
                "properties": {
                    "group": { "type": "string", "description": "策略组名称或 ID（如 `US` 或 `group-US`）" },
                    "node": { "type": "string", "description": "要选中的成员节点名称或 ID" },
                    "network": { "type": "string", "enum": ["both", "tcp", "udp"], "description": "生效协议栈，默认 both" },
                    "clear_override": { "type": "boolean", "description": "设为 true 则解除手动固定，恢复策略组自动优选" }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "lemonvpn_list_providers",
            "description": "列出所有节点订阅来源与本地节点快照，包含节点数量、更新时间、到期时间、流量配额、更新报错以及剥离保存的机场公告（`x-lemonvpn-notices`，如剩余流量/防失联官网）。",
            "annotations": { "readOnlyHint": true, "destructiveHint": false },
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        }),
        json!({
            "name": "lemonvpn_list_nodes",
            "description": "列出可用代理节点，支持按订阅来源、所属策略组、协议类型和名称关键字筛选，返回延迟与健康观测状态。",
            "annotations": { "readOnlyHint": true, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "provider_id": { "type": "string", "description": "按订阅来源 ID 过滤" },
                    "group_id": { "type": "string", "description": "按策略组名称或 ID 过滤" },
                    "protocol": { "type": "string", "description": "按协议过滤，如 vless、vmess、trojan、ss、hysteria2、socks5、http" },
                    "search": { "type": "string", "description": "按节点名称子串过滤" },
                    "limit": { "type": "integer", "description": "最大返回数量（1..1000，默认 200）" }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "lemonvpn_manage_subscriptions",
            "description": "管理订阅与节点：添加订阅链接（自动剥离外部规则并提取机场公告）、刷新单个或全部订阅、批量导入分享链接节点，或移除订阅/节点。",
            "annotations": { "readOnlyHint": false, "destructiveHint": true },
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": { "type": "string", "enum": ["add_subscription", "refresh", "add_nodes", "remove_provider", "remove_node"] },
                    "id": { "type": "string", "description": "刷新或移除时指定订阅 ID 或节点名称/ID" },
                    "name": { "type": "string", "description": "添加订阅时的标识名称（仅字母数字与 `-_.`）" },
                    "url": { "type": "string", "description": "添加订阅时的 http(s) 订阅地址" },
                    "update_interval": { "type": "integer", "description": "可选：自动更新间隔秒数" },
                    "user_agent": { "type": "string", "description": "可选：自定义订阅拉取 User-Agent" },
                    "all": { "type": "boolean", "description": "`action: \"refresh\"` 时设为 true 则刷新全部订阅" },
                    "links": { "type": "array", "items": { "type": "string" }, "description": "`action: \"add_nodes\"` 时传入一条或多条节点分享链接" },
                    "timeout_secs": { "type": "integer", "description": "等待刷新完成的超时秒数（默认 25）" }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "lemonvpn_probe_latency",
            "description": "对全部节点、指定策略组或单个节点执行延迟测速并等待返回测速结果。",
            "annotations": { "readOnlyHint": false, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scope": { "type": "string", "enum": ["all", "group", "node"], "description": "测速范围，默认 all" },
                    "group": { "type": "string", "description": "`scope: \"group\"` 时指定策略组名称或 ID" },
                    "node": { "type": "string", "description": "`scope: \"node\"` 时指定节点名称或 ID" },
                    "timeout_secs": { "type": "integer", "description": "等待测速完成的秒数（1..60，默认 15）" }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "lemonvpn_flush_and_reset_connections",
            "description": "刷新 DNS 缓存、清理 Fake-IP 映射或断开旧的活跃连接（支持按特定域名精准清理），使新修改的分流规则立即对浏览器生效。",
            "annotations": { "readOnlyHint": false, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "flush_dns": { "type": "boolean", "description": "是否刷新 DNS 缓存，默认 true" },
                    "flush_fakeip": { "type": "boolean", "description": "是否刷新 Fake-IP 池，默认 false" },
                    "close_connections": { "type": "boolean", "description": "是否关闭匹配的活跃连接以打断浏览器长连接复用，默认 false" },
                    "clear_requests": { "type": "boolean", "description": "是否同时清空历史请求记录队列，默认 false" },
                    "domain": { "type": "string", "description": "可选：仅针对某个域名（含其子域名）清理 DNS 缓存与活跃连接" }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "lemonvpn_manage_config_and_inbounds",
            "description": "读取、校验或原子热更新主配置文件（config.dae，可用于新建复杂策略组、链式代理或优先规则），以及开关 TUN 模式和局域网代理共享。",
            "annotations": { "readOnlyHint": false, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": { "type": "string", "enum": ["get_config", "validate_config", "update_config", "set_tun", "set_lan_sharing"] },
                    "content": { "type": "string", "description": "`validate_config` 或 `update_config` 时传入完整的 config.dae 文本" },
                    "enabled": { "type": "boolean", "description": "`set_tun` 或 `set_lan_sharing` 时的目标开关状态" }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "lemonvpn_manage_lan_direct",
            "description": "管理「内网直通（智能内外网切换 / Split-DNS）」规则：当域名挂了 Cloudflare 等公网反代但服务同时在局域网内时，在局域网内自动解析并强制直连内网 IP，离开局域网或探测不可达时自动回退公网 CF 解析与原分流规则。",
            "annotations": { "readOnlyHint": false, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": { "type": "string", "enum": ["list", "probe", "upsert_rule", "delete_rule", "toggle_rule", "set_global_enabled"] },
                    "rule_id": { "type": "string", "description": "规则 ID（编辑、删除、开关或单独检测时可选）" },
                    "name": { "type": "string", "description": "规则备注名称，如 `家里 NAS`" },
                    "domain": { "type": "string", "description": "匹配域名，支持精确域名 `nas.example.com` 或泛域名 `*.example.com`" },
                    "include_subdomains": { "type": "boolean", "description": "是否同时匹配根域名与所有子域名，默认 false" },
                    "mode": { "type": "string", "enum": ["static_ip", "lan_dns"], "description": "`static_ip`（直接指定内网 IP 并探测）或 `lan_dns`（优先查局域网 DNS 私网记录）" },
                    "lan_ip": { "type": "string", "description": "`static_ip` 模式下的内网目标 IP，如 `192.168.0.6`" },
                    "probe_port": { "type": "integer", "description": "可选：指定可达性探测 TCP 端口（不填则自动跟随访问端口或探测 443/80）" },
                    "override_port": { "type": "integer", "description": "可选：内网目标端口重写（如外网 443 映射到内网 8443）" },
                    "dns_server": { "type": "string", "description": "`lan_dns` 模式下的内网 DNS 服务器，`auto` 为当前网卡网关/DHCP DNS，或填如 `192.168.0.1`" },
                    "require_private_ip": { "type": "boolean", "description": "`lan_dns` 模式下是否要求返回私网 IP 才走内网直通，默认 true" },
                    "verify_tcp": { "type": "boolean", "description": "`lan_dns` 模式下是否探测返回的内网 IP 端口可达，默认 true" },
                    "timeout_ms": { "type": "integer", "description": "内网探测超时毫秒数（50..3000，默认 220）" },
                    "bind_current_gateway": { "type": "boolean", "description": "是否一键绑定当前局域网网关 IP 与 MAC 地址防止外部同网段误判" },
                    "guard_gateway_ip": { "type": "string", "description": "可选：限定网关 IP" },
                    "guard_gateway_mac": { "type": "string", "description": "可选：限定网关硬件 MAC（如 `aa:bb:cc:11:22:33`）" },
                    "guard_subnet": { "type": "string", "description": "可选：限定本机所属网段 CIDR（如 `192.168.0.0/24`）" },
                    "enabled": { "type": "boolean", "description": "启用状态" }
                },
                "additionalProperties": false
            }
        }),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_strong_prefixed_tokens_and_compares_in_constant_time() {
        let tok1 = generate_token();
        let tok2 = generate_token();
        assert!(tok1.starts_with("mcp_"));
        assert_eq!(tok1.len(), 68);
        assert_ne!(tok1, tok2);
        assert!(constant_time_eq(tok1.as_bytes(), tok1.as_bytes()));
        assert!(!constant_time_eq(tok1.as_bytes(), tok2.as_bytes()));
        assert!(!constant_time_eq(b"short", tok1.as_bytes()));
    }

    #[test]
    fn extracts_bearer_header_custom_header_and_query_token() {
        let h1 = "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:18080\r\nAuthorization: Bearer mcp_secret123\r\n\r\n";
        assert_eq!(extract_request_token("/mcp", h1).as_deref(), Some("mcp_secret123"));

        let h2 = "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:18080\r\nX-LemonVPN-MCP-Token: mcp_header456\r\n\r\n";
        assert_eq!(extract_request_token("/mcp", h2).as_deref(), Some("mcp_header456"));

        let h3 = "POST /mcp?token=mcp_query789 HTTP/1.1\r\nHost: 127.0.0.1:18080\r\n\r\n";
        assert_eq!(
            extract_request_token("/mcp?token=mcp_query789", h3).as_deref(),
            Some("mcp_query789")
        );
    }

    #[test]
    fn jsonrpc_initialize_tools_list_notifications_and_readonly_guard_work() {
        let init_req = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}"#;
        let init_resp: Value =
            serde_json::from_str(&dispatch_jsonrpc_payload(init_req, true).unwrap()).unwrap();
        assert_eq!(init_resp["result"]["protocolVersion"], "2025-03-26");
        assert_eq!(init_resp["result"]["serverInfo"]["name"], "lemonvpn-mcp");

        // Notification returns None -> HTTP 202 Accepted
        let notif = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        assert!(dispatch_jsonrpc_payload(notif, true).is_none());

        // tools/list returns all 20 tools
        let list_req = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;
        let list_resp: Value =
            serde_json::from_str(&dispatch_jsonrpc_payload(list_req, true).unwrap()).unwrap();
        let tools = list_resp["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 20);

        // Read-only mode blocks write tools while allowing read-only tools and get_config
        let blocked_write = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"lemonvpn_upsert_dispatch_rule","arguments":{"condition":"domain(suffix: \"example.com\")","outbound":"direct"}}}"#;
        let blocked_resp: Value =
            serde_json::from_str(&dispatch_jsonrpc_payload(blocked_write, false).unwrap()).unwrap();
        assert_eq!(blocked_resp["result"]["isError"], true);
        assert!(blocked_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("只读诊断模式"));

        let allowed_read = r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"lemonvpn_get_logs","arguments":{"limit":5}}}"#;
        let allowed_resp: Value =
            serde_json::from_str(&dispatch_jsonrpc_payload(allowed_read, false).unwrap()).unwrap();
        assert_eq!(allowed_resp["result"]["isError"], false);
    }
}
