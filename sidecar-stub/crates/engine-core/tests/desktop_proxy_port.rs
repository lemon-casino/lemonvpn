use lemonvpn_engine_core::{Engine, EngineOptions};
use serde_json::Value;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SETTINGS: &str = "/api/v1/desktop/proxy-port";
const SECRET: &str = "test-only-desktop-control";

fn request(addr: SocketAddr, method: &str, path: &str, headers: &str, body: &str) -> String {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(stream, "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}

fn status(response: &str) -> u16 {
    response.split_whitespace().nth(1).unwrap().parse().unwrap()
}

fn body(response: &str) -> Value {
    serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap()
}

#[test]
fn proxy_port_hot_swap_keeps_management_and_rejects_conflicts() {
    let id = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("lemonvpn-desktop-port-{}-{id}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::env::set_var("LEMONVPN_DATA_DIR", &dir);
    std::env::set_var("LEMONVPN_PARENT_PID", std::process::id().to_string());
    std::env::set_var("LEMONVPN_DESKTOP_PROXY_SECRET", SECRET);
    let options = EngineOptions {
        port: 0,
        data_dir: Some(dir.clone()),
    };
    let mut engine = Engine::start(options.clone()).unwrap();
    let api = engine.local_addr();
    let reserve = || TcpListener::bind("127.0.0.1:0").unwrap();
    let candidate = reserve();
    let port = candidate.local_addr().unwrap();
    let occupied = reserve();
    let auth = format!("X-LemonVPN-Desktop-Proxy: {SECRET}\r\nContent-Type: application/json\r\n");
    let get = |addr| body(&request(addr, "GET", SETTINGS, &auth, ""));
    let set = |addr, port: u16| request(addr, "PUT", SETTINGS, &auth, &port.to_string());

    assert_eq!(get(api)["port"], api.port());
    assert_eq!(status(&request(api, "GET", SETTINGS, "", "")), 403);
    assert_eq!(
        status(&request(
            api,
            "GET",
            SETTINGS,
            &format!("{auth}Origin: http://localhost\r\n"),
            ""
        )),
        403
    );
    assert_eq!(status(&set(api, 0)), 400);
    assert_eq!(
        status(&set(api, occupied.local_addr().unwrap().port())),
        409
    );
    assert_eq!(get(api)["port"], api.port());

    // Never replace a system proxy belonging to the test machine.
    let os = lemonvpn_engine_core::platform::system_proxy::status();
    assert!(!os.enabled || os.server.as_deref() != Some(api.to_string().as_str()));
    drop(candidate);
    assert_eq!(status(&set(api, port.port())), 200);
    assert_eq!(get(api)["port"], port.port());
    assert_eq!(status(&request(api, "GET", "/health", "", "")), 200);
    for path in ["/health", SETTINGS, "/mcp"] {
        assert_eq!(status(&request(port, "GET", path, "", "")), 403);
    }
    assert_eq!(
        status(&set(api, occupied.local_addr().unwrap().port())),
        409
    );
    assert_eq!(get(api)["port"], port.port());

    let mut socks = TcpStream::connect(port).unwrap();
    socks
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    socks.write_all(&[5, 1, 0]).unwrap();
    let mut greeting = [0; 2];
    socks.read_exact(&mut greeting).unwrap();
    assert_eq!(greeting, [5, 0]);
    drop(socks);

    engine.shutdown().unwrap();
    let hold = TcpListener::bind(port).unwrap();
    let mut engine = Engine::start(options).unwrap();
    let api = engine.local_addr();
    assert_eq!(get(api)["port"], port.port());
    assert!(get(api)["error"].is_string());
    drop(hold);
    assert_eq!(status(&set(api, port.port())), 200);
    assert!(get(api)["error"].is_null());
    assert!(!os.enabled || os.server.as_deref() != Some(port.to_string().as_str()));
    assert_eq!(status(&set(api, api.port())), 200);
    assert_eq!(get(api)["port"], api.port());
    assert!(TcpStream::connect_timeout(&port, Duration::from_millis(200)).is_err());
    engine.shutdown().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}
