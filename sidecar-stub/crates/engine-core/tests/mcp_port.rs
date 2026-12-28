use lemonvpn_engine_core::{Engine, EngineOptions};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn request(addr: SocketAddr, method: &str, path: &str, token: &str, body: &str) -> (u16, Value) {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap();
    let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    (status, serde_json::from_str(body).unwrap())
}

#[test]
fn mcp_custom_port_is_live_persistent_and_keeps_previous_port_on_conflict() {
    let id = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory =
        std::env::temp_dir().join(format!("lemonvpn-mcp-port-{}-{id}", std::process::id()));
    let options = EngineOptions {
        port: 0,
        data_dir: Some(directory.clone()),
    };
    let mut engine = Engine::start(options.clone()).unwrap();
    let api = engine.local_addr();
    let settings = "/api/v1/mcp/settings";
    let get = |addr| request(addr, "GET", settings, "", "").1;
    let (status, current) = request(api, "GET", settings, "", "");
    assert_eq!(status, 200);
    assert_eq!(current["settings"]["port"], Value::Null);
    assert_eq!(current["local_url"], format!("http://{api}/mcp"));
    let token = current["token"].as_str().unwrap();
    let ping = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let mcp = |addr, token| request(addr, "POST", "/mcp", token, ping).0;
    assert_eq!(mcp(api, token), 200);

    let reserve = || TcpListener::bind("127.0.0.1:0").unwrap();
    let update = |addr, current: &Value, settings_value: Value| {
        request(
            addr,
            "PUT",
            settings,
            "",
            &json!({"revision": current["revision"], "settings": settings_value}).to_string(),
        )
    };
    let settings_for = |port| json!({"enabled": true, "allow_writes": true, "port": port});
    let candidate = reserve();
    let custom = candidate.local_addr().unwrap();
    let conflict = reserve();
    let occupied = conflict.local_addr().unwrap().port();
    drop(candidate);

    for port in [0, 65536] {
        assert_eq!(update(api, &current, settings_for(json!(port))).0, 400);
    }
    assert_eq!(
        update(api, &current, settings_for(json!(api.port()))).0,
        409
    );
    let (status, saved) = update(api, &current, settings_for(json!(custom.port())));
    assert_eq!(status, 200);
    assert_eq!(saved["settings"]["port"], custom.port());
    assert_eq!(saved["local_url"], format!("http://{custom}/mcp"));
    assert_eq!(mcp(custom, ""), 401);
    assert_eq!(mcp(custom, token), 200);
    assert_eq!(request(custom, "GET", settings, token, "").0, 404);
    assert_eq!(mcp(api, token), 200);

    let (status, failure) = update(api, &saved, settings_for(json!(occupied)));
    assert_eq!(status, 409);
    assert_eq!(failure["error"]["code"], "mcp_port_in_use");
    assert_eq!(get(api)["revision"], saved["revision"]);
    assert_eq!(mcp(custom, token), 200);

    engine.shutdown().unwrap();
    let hold = TcpListener::bind(custom).unwrap();
    let mut restarted = Engine::start(options).unwrap();
    let api = restarted.local_addr();
    let degraded = get(api);
    assert_eq!(degraded["settings"]["port"], custom.port());
    assert!(degraded["port_error"].is_string());
    assert_eq!(degraded["local_url"], format!("http://{api}/mcp"));
    assert_eq!(mcp(api, token), 200);

    drop(hold);
    let (status, recovered) = update(api, &degraded, settings_for(json!(custom.port())));
    assert_eq!(status, 200);
    assert_eq!(recovered["port_error"], Value::Null);
    let (status, compatible) = update(
        api,
        &recovered,
        json!({"enabled": true, "allow_writes": false}),
    );
    assert_eq!(status, 200);
    assert_eq!(compatible["settings"]["port"], custom.port());
    assert_eq!(mcp(custom, token), 200);

    let (status, disabled) = update(
        api,
        &compatible,
        json!({"enabled": false, "allow_writes": false}),
    );
    assert_eq!(status, 200);
    assert_eq!(mcp(api, token), 403);
    assert!(TcpStream::connect_timeout(&custom, Duration::from_millis(250)).is_err());
    let (status, reset) = update(api, &disabled, settings_for(Value::Null));
    assert_eq!(status, 200);
    assert_eq!(reset["local_url"], format!("http://{api}/mcp"));
    assert_eq!(mcp(api, token), 200);
    restarted.shutdown().unwrap();
    std::fs::remove_dir_all(directory).unwrap();
}
