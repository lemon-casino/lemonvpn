use lemonvpn_engine_core::{Engine, EngineOptions};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{SystemTime, UNIX_EPOCH};

fn http_call(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).expect("connect to test engine");
    let payload = body.unwrap_or("");
    let auth = token
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        addr.port(),
        payload.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).unwrap();
    let sep = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("valid HTTP response");
    let head = String::from_utf8_lossy(&resp[..sep]).into_owned();
    let status = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    let body_text = String::from_utf8_lossy(&resp[sep + 4..]).into_owned();
    (status, head, body_text)
}

#[test]
fn mcp_http_end_to_end_lifecycle_rules_trace_and_readonly_guard() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("lemonvpn-mcp-e2e-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    let mut engine = Engine::start(EngineOptions {
        port: 0,
        data_dir: Some(dir.clone()),
    })
    .expect("start engine");
    let addr = engine.local_addr();

    // 1. Capabilities advertise x-mcp
    let (cap_status, _, cap_body) = http_call(addr, "GET", "/api/v1/capabilities", None, None);
    assert_eq!(cap_status, 200);
    let caps: Value = serde_json::from_str(&cap_body).unwrap();
    assert_eq!(caps["resources"]["x-mcp"]["available"], true);

    // 2. Management settings return auto-generated 256-bit mcp_ token
    let (set_status, _, set_body) = http_call(addr, "GET", "/api/v1/mcp/settings", None, None);
    assert_eq!(set_status, 200);
    let settings_doc: Value = serde_json::from_str(&set_body).unwrap();
    assert_eq!(settings_doc["settings"]["enabled"], true);
    assert_eq!(settings_doc["settings"]["allow_writes"], true);
    let token = settings_doc["token"].as_str().unwrap().to_owned();
    assert!(token.starts_with("mcp_"));
    let revision = settings_doc["revision"].as_str().unwrap().to_owned();

    // 3. Unauthenticated /mcp call is rejected with 401
    let init_payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "mcp-e2e", "version": "1.0" }
        }
    })
    .to_string();
    let (unauth_status, _, _) = http_call(addr, "POST", "/mcp", None, Some(&init_payload));
    assert_eq!(unauth_status, 401);

    // 4. Authenticated initialize + notification (202 Accepted)
    let (init_status, init_headers, init_body) =
        http_call(addr, "POST", "/mcp", Some(&token), Some(&init_payload));
    assert_eq!(init_status, 200);
    assert!(init_headers.to_ascii_lowercase().contains("mcp-session-id:"));
    let init_json: Value = serde_json::from_str(&init_body).unwrap();
    assert_eq!(init_json["result"]["serverInfo"]["name"], "lemonvpn-mcp");

    let (notif_status, _, notif_body) = http_call(
        addr,
        "POST",
        "/mcp",
        Some(&token),
        Some(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#),
    );
    assert_eq!(notif_status, 202);
    assert!(notif_body.is_empty());

    // 5. Upsert a Rule Dispatch direct rule for sjtu.edu.cn and verify via lemonvpn_trace_route
    let upsert_call = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "lemonvpn_upsert_dispatch_rule",
            "arguments": {
                "name": "交大校园网",
                "condition": "domain(suffix: \"sjtu.edu.cn\")",
                "outbound": "direct",
                "position": "top"
            }
        }
    })
    .to_string();
    let (up_status, _, up_body) =
        http_call(addr, "POST", "/api/v1/mcp", Some(&token), Some(&upsert_call));
    assert_eq!(up_status, 200);
    let up_json: Value = serde_json::from_str(&up_body).unwrap();
    assert_eq!(up_json["result"]["isError"], false);
    assert_eq!(up_json["result"]["structuredContent"]["action"], "created");

    let trace_call = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "lemonvpn_trace_route",
            "arguments": {
                "domain": "iwings.sjtu.edu.cn",
                "dst_ip": "202.120.2.100",
                "port": 443,
                "live_dns": false
            }
        }
    })
    .to_string();
    let (tr_status, _, tr_body) =
        http_call(addr, "POST", "/mcp", Some(&token), Some(&trace_call));
    assert_eq!(tr_status, 200);
    let tr_json: Value = serde_json::from_str(&tr_body).unwrap();
    assert_eq!(tr_json["result"]["isError"], false);
    assert!(tr_json["result"]["structuredContent"]["dns_and_fakeip_trace"]["error"].is_null());
    assert_eq!(
        tr_json["result"]["structuredContent"]["runtime_decision"]["outbound"],
        "direct"
    );
    assert_eq!(
        tr_json["result"]["structuredContent"]["routing_evaluation"]["evaluation"]["outbound"],
        "direct"
    );

    // 6. Diagnose & Resources work
    let diag_call = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": { "name": "lemonvpn_diagnose", "arguments": { "warning_log_limit": 10 } }
    })
    .to_string();
    let (dg_status, _, dg_body) =
        http_call(addr, "POST", "/mcp", Some(&token), Some(&diag_call));
    assert_eq!(dg_status, 200);
    let dg_json: Value = serde_json::from_str(&dg_body).unwrap();
    assert_eq!(dg_json["result"]["isError"], false);

    let res_call = json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "resources/read",
        "params": { "uri": "lemonvpn://overview" }
    })
    .to_string();
    let (rs_status, _, rs_body) =
        http_call(addr, "POST", "/mcp", Some(&token), Some(&res_call));
    assert_eq!(rs_status, 200);
    let rs_json: Value = serde_json::from_str(&rs_body).unwrap();
    assert_eq!(rs_json["result"]["contents"][0]["uri"], "lemonvpn://overview");

    // 7. Toggle allow_writes = false via management API and verify write tool is blocked
    let ro_update = json!({
        "revision": revision,
        "settings": { "enabled": true, "allow_writes": false }
    })
    .to_string();
    let (put_status, _, _) =
        http_call(addr, "PUT", "/api/v1/mcp/settings", None, Some(&ro_update));
    assert_eq!(put_status, 200);

    let (_, _, blocked_body) =
        http_call(addr, "POST", "/mcp", Some(&token), Some(&upsert_call));
    let blocked_json: Value = serde_json::from_str(&blocked_body).unwrap();
    assert_eq!(blocked_json["result"]["isError"], true);

    let _ = engine.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}
