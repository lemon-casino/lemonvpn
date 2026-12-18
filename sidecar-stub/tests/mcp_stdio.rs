use lemonvpn_engine_core::{Engine, EngineOptions};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn mcp_stdio_bridge_auto_discovers_token_and_forwards_jsonrpc() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("lemonvpn-mcp-stdio-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    // Ensure LEMONVPN_DATA_DIR points to our temp dir when engine starts
    std::env::set_var("LEMONVPN_DATA_DIR", &dir);
    let mut engine = Engine::start(EngineOptions {
        port: 0,
        data_dir: Some(dir.clone()),
    })
    .expect("start engine");
    let addr = engine.local_addr();

    let bin = env!("CARGO_BIN_EXE_lemonvpn-engine-stub");
    let mut child = Command::new(bin)
        .args([
            "--mcp-stdio",
            "--url",
            &format!("http://127.0.0.1:{}/mcp", addr.port()),
            "--data-dir",
            &dir.to_string_lossy(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn --mcp-stdio");

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    // 1. Send initialize + notification (notification must NOT emit a line on stdout)
    writeln!(
        stdin,
        "{}",
        json!({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "stdio-test", "version": "1.0" }
            }
        })
    )
    .unwrap();
    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
    )
    .unwrap();
    writeln!(
        stdin,
        "{}",
        json!({
            "jsonrpc": "2.0",
            "id": 102,
            "method": "tools/call",
            "params": { "name": "lemonvpn_get_overview", "arguments": {} }
        })
    )
    .unwrap();
    stdin.flush().unwrap();
    drop(stdin);

    let mut line1 = String::new();
    stdout.read_line(&mut line1).unwrap();
    let resp1: Value = serde_json::from_str(line1.trim()).unwrap();
    assert_eq!(resp1["id"], 101);
    assert_eq!(resp1["result"]["serverInfo"]["name"], "lemonvpn-mcp");

    let mut line2 = String::new();
    stdout.read_line(&mut line2).unwrap();
    let resp2: Value = serde_json::from_str(line2.trim()).unwrap();
    assert_eq!(resp2["id"], 102);
    assert_eq!(resp2["result"]["isError"], false);
    assert!(resp2["result"]["structuredContent"]["engine_version"].is_string());

    let status = child.wait().unwrap();
    assert!(status.success());

    let _ = engine.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}
