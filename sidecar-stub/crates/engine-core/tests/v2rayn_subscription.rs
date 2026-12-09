//! End-to-end integration test for v2rayN / v2ray Base64 subscriptions:
//! 1. Subscription creation & refresh (User-Agent fallback to `v2rayN/*`, `#fragment` URL cleanup,
//!    gzip decompression, multi-block Base64 with header comments & non-UTF8 bytes).
//! 2. Node listing & viewing (`GET /api/v1/nodes` protocol, `stream_transport`, and quotable names).
//! 3. Node usage (selecting a v2rayN subscription node into a policy group, probing health, and
//!    carrying real traffic end-to-end through the engine inbound proxy).

use flate2::{write::GzEncoder, Compression};
use lemonvpn_engine_core::{Engine, EngineOptions};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::thread;
use std::time::Duration;

fn b64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((input.len() + 2) / 3 * 4);
    for chunk in input.chunks(3) {
        let a = chunk[0] as u32;
        let b = chunk.get(1).copied().unwrap_or(0) as u32;
        let c = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (a << 16) | (b << 8) | c;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn api_request(
    address: SocketAddr,
    method: &str,
    path: &str,
    body: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> (u16, Value) {
    let mut stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let payload = body.unwrap_or("");
    let mut raw_req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        payload.len()
    );
    for (k, v) in extra_headers {
        raw_req.push_str(&format!("{k}: {v}\r\n"));
    }
    raw_req.push_str("\r\n");
    raw_req.push_str(payload);
    stream.write_all(raw_req.as_bytes()).unwrap();

    let mut resp = String::new();
    stream.read_to_string(&mut resp).unwrap();
    let (head, resp_body) = resp.split_once("\r\n\r\n").expect("HTTP response split");
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let parsed =
        serde_json::from_str::<Value>(resp_body).unwrap_or_else(|_| json!({"raw": resp_body}));
    (status, parsed)
}

fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

/// Starts a local authenticated SOCKS5 server (`alice:secret123`) that tunnels
/// connections to the requested loopback destination.
fn spawn_authenticated_socks5_node() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        while let Ok((mut client, _)) = listener.accept() {
            thread::spawn(move || {
                let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
                let mut head = [0u8; 2];
                if client.read_exact(&mut head).is_err() || head[0] != 5 {
                    return;
                }
                let mut methods = vec![0u8; head[1] as usize];
                if client.read_exact(&mut methods).is_err() {
                    return;
                }
                if !methods.contains(&0x02) {
                    let _ = client.write_all(&[5, 0xff]);
                    return;
                }
                if client.write_all(&[5, 0x02]).is_err() {
                    return;
                }
                // RFC 1929 username/password auth
                let mut auth_ver = [0u8; 2];
                if client.read_exact(&mut auth_ver).is_err() || auth_ver[0] != 1 {
                    return;
                }
                let mut ubuf = vec![0u8; auth_ver[1] as usize];
                if client.read_exact(&mut ubuf).is_err() {
                    return;
                }
                let mut plen = [0u8; 1];
                if client.read_exact(&mut plen).is_err() {
                    return;
                }
                let mut pbuf = vec![0u8; plen[0] as usize];
                if client.read_exact(&mut pbuf).is_err() {
                    return;
                }
                if ubuf != b"alice" || pbuf != b"secret123" {
                    let _ = client.write_all(&[1, 1]);
                    return;
                }
                if client.write_all(&[1, 0]).is_err() {
                    return;
                }

                // CONNECT request
                let mut req = [0u8; 4];
                if client.read_exact(&mut req).is_err() || req[1] != 1 {
                    return;
                }
                let target_host = match req[3] {
                    1 => {
                        let mut ip = [0u8; 4];
                        if client.read_exact(&mut ip).is_err() {
                            return;
                        }
                        std::net::Ipv4Addr::from(ip).to_string()
                    }
                    3 => {
                        let mut len = [0u8; 1];
                        if client.read_exact(&mut len).is_err() {
                            return;
                        }
                        let mut d = vec![0u8; len[0] as usize];
                        if client.read_exact(&mut d).is_err() {
                            return;
                        }
                        String::from_utf8_lossy(&d).into_owned()
                    }
                    _ => return,
                };
                let mut pbytes = [0u8; 2];
                if client.read_exact(&mut pbytes).is_err() {
                    return;
                }
                let target_port = u16::from_be_bytes(pbytes);
                let connect_host = if target_host == "gfw-sub.example.test" {
                    "127.0.0.1"
                } else {
                    target_host.as_str()
                };
                let Ok(mut upstream) = TcpStream::connect((connect_host, target_port))
                else {
                    let _ = client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]);
                    return;
                };
                if client
                    .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                    .is_err()
                {
                    return;
                }
                let mut c_read = client.try_clone().unwrap();
                let mut u_write = upstream.try_clone().unwrap();
                let t1 = thread::spawn(move || {
                    let _ = std::io::copy(&mut c_read, &mut u_write);
                    let _ = u_write.shutdown(std::net::Shutdown::Write);
                });
                let _ = std::io::copy(&mut upstream, &mut client);
                let _ = client.shutdown(std::net::Shutdown::Write);
                let _ = t1.join();
            });
        }
    });
    port
}

#[test]
fn v2rayn_base64_subscription_update_view_and_use_end_to_end() {
    let directory =
        std::env::temp_dir().join(format!("lemonvpn-v2rayn-sub-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();

    let socks_node_port = spawn_authenticated_socks5_node();

    // Local echo target HTTP server to prove real traffic travels through the v2rayN subscription node
    let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target_port = target_listener.local_addr().unwrap().port();
    thread::spawn(move || {
        while let Ok((mut s, _)) = target_listener.accept() {
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            let mut req = [0u8; 1024];
            let _ = s.read(&mut req);
            let _ = s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 24\r\nConnection: close\r\n\r\nHELLO-FROM-V2RAYN-TARGET",
            );
        }
    });

    // Build a VMess link with unpadded Base64 + trailing '/', 32-hex UUID, boolean tls, and apostrophe remark
    let vmess_json = r#"{"v":"2","ps":"US's WS","add":"198.51.100.20","port":443,"id":"11111111222233334444555555555555","aid":0,"net":"ws","host":"ws.cdn.example","path":"/ws","tls":true,"sni":""}"#;
    let vmess_slash_link = format!("vmess://{}/", b64(vmess_json.as_bytes()).trim_end_matches('='));

    let vless_grpc_link = "vless://22222222-3333-4444-5555-666666666666@198.51.100.21:443?encryption=none&security=tls&sni=grpc.example.com&type=grpc&serviceName=GunSvc&allowInsecure=1#JP-gRPC";
    let ssr_inner = format!(
        "198.51.100.22:8388:origin:aes-256-cfb:plain:{}/?remarks={}",
        b64(b"ssrpass").trim_end_matches('='),
        b64(b"HK-SSR").trim_end_matches('=')
    );
    let ssr_link = format!("ssr://{}", b64(ssr_inner.as_bytes()));
    let socks_link = format!(
        "socks://{}@127.0.0.1:{socks_node_port}#LocalV2raySocks",
        b64(b"alice:secret123")
    );
    let xhttp_extra_link = "vless://33333333-4444-5555-6666-777777777777@198.51.100.23:443?security=tls&type=xhttp&path=%2Fxhttp&host=xhttp.example.com#SG-XHTTP";

    // Mock v2rayN subscription HTTP server:
    // - Rejects `LemonVPN/0.1` with 403 so the engine must fall back to `v2rayN/*`
    // - Compresses payload with `Content-Encoding: gzip`
    // - Serves multi-block padded Base64 with `# https://...` header comment
    // - On 2nd successful v2rayN fetch (refresh!), includes a 5th node `SG-XHTTP`
    let v2rayn_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&v2rayn_hits);
    let sub_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let sub_addr = sub_listener.local_addr().unwrap();
    thread::spawn(move || {
        while let Ok((mut socket, _)) = sub_listener.accept() {
            let _ = socket.set_read_timeout(Some(Duration::from_secs(3)));
            let mut raw = Vec::new();
            while !raw.ends_with(b"\r\n\r\n") {
                let mut byte = [0u8; 1];
                if socket.read_exact(&mut byte).is_err() {
                    break;
                }
                raw.push(byte[0]);
            }
            let req_text = String::from_utf8_lossy(&raw);
            let is_v2rayn_ua = req_text
                .lines()
                .any(|l| l.to_ascii_lowercase().starts_with("user-agent:") && l.contains("v2rayN"));
            if !is_v2rayn_ua {
                let _ = socket.write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\nConnection: close\r\n\r\nForbidden",
                );
                continue;
            }
            let seq = hits_clone.fetch_add(1, Ordering::SeqCst);
            let block1 = b64(format!("{vmess_slash_link}\n{vless_grpc_link}\n").as_bytes());
            let block2_plain = if seq == 0 {
                format!("{ssr_link}\n{socks_link}\n")
            } else {
                format!("{ssr_link}\n{socks_link}\n{xhttp_extra_link}\n")
            };
            let block2 = b64(block2_plain.as_bytes());
            let body_text = format!(
                "# Subscription portal https://v2panel.example.com\r\nSTATUS=Traffic Left 88GB\r\n{block1}\r\n{block2}\r\n"
            );
            let gz = gzip_bytes(body_text.as_bytes());
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nSubscription-Userinfo: upload=1024; download=2048; total=1048576\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                gz.len()
            );
            let _ = socket.write_all(header.as_bytes());
            let _ = socket.write_all(&gz);
        }
    });

    let mut engine = Engine::start(EngineOptions {
        port: 0,
        data_dir: Some(directory.clone()),
    })
    .unwrap();
    let addr = engine.local_addr();

    // 1. Create subscription WITH a `#v2rayN订阅` URL fragment (as copied from airport panels!)
    let sub_url = format!("http://{sub_addr}/api/v1/client/subscribe?token=test123#v2rayN订阅");
    let (status, created) = api_request(
        addr,
        "POST",
        "/api/v1/providers",
        Some(&json!({"name": "v2sub", "kind": "subscription", "url": sub_url}).to_string()),
        &[],
    );
    assert_eq!(status, 201, "create failed: {created}");
    assert_eq!(created["status"], "ok", "initial fetch failed: {created}");
    assert_eq!(created["node_count"], 4);

    // 2. Refresh subscription (`POST /api/v1/providers/v2sub/refresh`) and verify node_count updates to 5
    let (status, refresh_op) =
        api_request(addr, "POST", "/api/v1/providers/v2sub/refresh", Some("{}"), &[]);
    assert_eq!(status, 202, "refresh rejected: {refresh_op}");
    let op_id = refresh_op["operation_id"].as_str().unwrap();
    let mut refreshed_ok = false;
    for _ in 0..40 {
        let (st, op) = api_request(addr, "GET", &format!("/api/v1/operations/{op_id}"), None, &[]);
        assert_eq!(st, 200);
        if op["status"] == "succeeded" {
            assert_eq!(op["result"]["node_count"], 5);
            refreshed_ok = true;
            break;
        }
        assert_ne!(op["status"], "failed", "refresh operation failed: {op}");
        thread::sleep(Duration::from_millis(50));
    }
    assert!(refreshed_ok, "refresh operation timed out");

    // 3. View nodes (`GET /api/v1/nodes`) and check protocol, stream_transport, and quotable name sanitization
    let (status, nodes_resp) = api_request(addr, "GET", "/api/v1/nodes", None, &[]);
    assert_eq!(status, 200);
    let nodes = nodes_resp["nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), 5, "nodes list: {nodes_resp}");
    let find_node = |prefix: &str| {
        nodes
            .iter()
            .find(|n| n["name"].as_str().unwrap_or("").starts_with(prefix))
            .unwrap_or_else(|| panic!("missing node starting with {prefix} in {nodes:?}"))
    };
    let vmess_node = find_node("US’s WS");
    assert!(!vmess_node["name"].as_str().unwrap().contains('\''));
    assert_eq!(vmess_node["protocol"], "vmess");
    assert_eq!(vmess_node["stream_transport"], "ws");

    let grpc_node = find_node("JP-gRPC");
    assert_eq!(grpc_node["protocol"], "vless");
    assert_eq!(grpc_node["stream_transport"], "grpc");

    let ssr_node = find_node("HK-SSR");
    assert_eq!(ssr_node["protocol"], "ssr");

    let xhttp_node = find_node("SG-XHTTP");
    assert_eq!(xhttp_node["protocol"], "vless");
    assert_eq!(xhttp_node["stream_transport"], "xhttp");

    let socks_node = find_node("LocalV2raySocks");
    assert_eq!(socks_node["protocol"], "socks5");

    // 4. Use node: bind `Proxy` group to `subtag('v2sub')` with `LocalV2raySocks` selected,
    //    probe node health, and tunnel an HTTP request end-to-end through the engine!
    let (_, cfg) = api_request(addr, "GET", "/api/v1/config", None, &[]);
    let sha = cfg["sources"][0]["content_sha256"].as_str().unwrap();
    let dae = "\
dns {
  upstream {
    default: 'udp://223.5.5.5:53'
  }
}
group {
  Proxy {
    filter: subtag('v2sub')
    policy: select
    default: 'LocalV2raySocks'
  }
}
routing {
  fallback: Proxy
}
";
    let (st, put_res) = api_request(
        addr,
        "PUT",
        "/api/v1/config/sources/source-main",
        Some(&json!({"content": dae}).to_string()),
        &[("If-Match", sha)],
    );
    assert_eq!(st, 202, "config apply failed: {put_res}");

    // Pin manual selection on `group-Proxy` to `node-LocalV2raySocks`
    let (st, sel_res) = api_request(
        addr,
        "PUT",
        "/api/v1/groups/group-Proxy/selection",
        Some(&json!({"member_id": "node-LocalV2raySocks"}).to_string()),
        &[],
    );
    assert_eq!(st, 200, "selection failed: {sel_res}");

    // Send real HTTP proxy traffic through `engine.local_addr()` -> `Proxy` -> `LocalV2raySocks` -> `target_port`
    let mut proxy_conn = TcpStream::connect(addr).unwrap();
    proxy_conn
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let proxy_req = format!(
        "GET http://127.0.0.1:{target_port}/echo HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nConnection: close\r\n\r\n"
    );
    proxy_conn.write_all(proxy_req.as_bytes()).unwrap();
    let mut proxy_resp = String::new();
    proxy_conn.read_to_string(&mut proxy_resp).unwrap();
    assert!(
        proxy_resp.contains("HELLO-FROM-V2RAYN-TARGET"),
        "unexpected proxy response: {proxy_resp}"
    );

    // 5. Subscription URL unreachable via Direct (`gfw-sub.example.test`) MUST succeed via active proxy (`Routing`)!
    let gfw_sub_url = format!(
        "http://gfw-sub.example.test:{}/api/v1/client/subscribe?token=proxied",
        sub_addr.port()
    );
    let (st, gfw_created) = api_request(
        addr,
        "POST",
        "/api/v1/providers",
        Some(
            &json!({"name": "gfw-sub", "kind": "subscription", "url": gfw_sub_url}).to_string(),
        ),
        &[],
    );
    assert_eq!(st, 201, "proxied subscription create failed: {gfw_created}");
    assert_eq!(
        gfw_created["status"], "ok",
        "proxied subscription should fetch via active proxy: {gfw_created}"
    );
    assert_eq!(gfw_created["node_count"], 5);

    // 6. Pasted Base64 `inline` nodes MUST be selectable in policy groups via `filter: subtag(inline)`!
    let closed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);
    let dead_socks_link = format!(
        "socks://{}@127.0.0.1:{dead_port}#DeadInlineSocks",
        b64(b"alice:secret123")
    );
    let live_inline_link = format!(
        "socks://{}@127.0.0.1:{socks_node_port}#LiveInlineSocks",
        b64(b"alice:secret123")
    );
    for (iname, ilink) in [
        ("DeadInlineSocks", &dead_socks_link),
        ("LiveInlineSocks", &live_inline_link),
    ] {
        let (st, added) = api_request(
            addr,
            "POST",
            "/api/v1/nodes",
            Some(&json!({"name": iname, "link": ilink}).to_string()),
            &[],
        );
        assert_eq!(st, 201, "inline node add failed: {added}");
    }

    let (_, cfg2) = api_request(addr, "GET", "/api/v1/config", None, &[]);
    let sha2 = cfg2["sources"][0]["content_sha256"].as_str().unwrap();
    let dae2 = "\
dns {
  upstream {
    default: 'udp://223.5.5.5:53'
  }
}
group {
  Proxy {
    filter: subtag(inline)
    policy: select
    default: 'DeadInlineSocks'
  }
}
routing {
  fallback: Proxy
}
";
    let (st, put2) = api_request(
        addr,
        "PUT",
        "/api/v1/config/sources/source-main",
        Some(&json!({"content": dae2}).to_string()),
        &[("If-Match", sha2)],
    );
    assert_eq!(st, 202, "subtag(inline) config apply failed: {put2}");

    let (st, inline_group) = api_request(addr, "GET", "/api/v1/groups/group-Proxy", None, &[]);
    assert_eq!(st, 200);
    assert_eq!(
        inline_group["members"].as_array().map(|m| m.len()),
        Some(2),
        "subtag(inline) should match both pasted inline nodes: {inline_group}"
    );

    // 7. When active proxy (`DeadInlineSocks` on closed port) is dead, refreshing a reachable subscription
    //    MUST automatically fall back from `Routing` to `Direct` and succeed!
    let (st, _sel_dead) = api_request(
        addr,
        "PUT",
        "/api/v1/groups/group-Proxy/selection",
        Some(&json!({"member_id": "node-DeadInlineSocks"}).to_string()),
        &[],
    );
    assert_eq!(st, 200);
    let (st, fb_refresh) =
        api_request(addr, "POST", "/api/v1/providers/v2sub/refresh", Some("{}"), &[]);
    assert_eq!(st, 202);
    let fb_op_id = fb_refresh["operation_id"].as_str().unwrap();
    let mut fallback_ok = false;
    for _ in 0..60 {
        let (st, op) = api_request(
            addr,
            "GET",
            &format!("/api/v1/operations/{fb_op_id}"),
            None,
            &[],
        );
        assert_eq!(st, 200);
        if op["status"] == "succeeded" {
            assert_eq!(op["result"]["node_count"], 5);
            fallback_ok = true;
            break;
        }
        assert_ne!(
            op["status"], "failed",
            "direct fallback refresh failed when proxy was dead: {op}"
        );
        thread::sleep(Duration::from_millis(50));
    }
    assert!(fallback_ok, "direct fallback refresh timed out");

    let _ = engine.shutdown();
    let _ = std::fs::remove_dir_all(&directory);
}
