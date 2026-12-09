//! End-to-end integration test for multi-subscription replacement and
//! single-subscription routing-split placeholder + new-group inheritance.

use lemonvpn_engine_core::{Engine, EngineOptions};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

fn request(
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
    let parsed = serde_json::from_str::<Value>(resp_body).unwrap_or_else(|_| json!({"raw": resp_body}));
    (status, parsed)
}

fn serve_subscription_once(body: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });
    format!("http://{addr}/sub")
}

#[test]
fn multi_subscription_replacement_and_single_subscription_placeholder_inheritance() {
    let directory =
        std::env::temp_dir().join(format!("lemonvpn-routing-handoff-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();

    let mut engine = Engine::start(EngineOptions {
        port: 0,
        data_dir: Some(directory.clone()),
    })
    .unwrap();
    let addr = engine.local_addr();

    // 1. Add two subscriptions: `sub1` (with node Sub1-HK) and `sub2` (with node Sub2-SG).
    let url1 = serve_subscription_once(
        "vless://11111111-2222-3333-4444-555555555555@127.0.0.1:10443?security=none#Sub1-HK\n",
    );
    let (st, _) = request(
        addr,
        "POST",
        "/api/v1/providers",
        Some(&json!({"name": "sub1", "kind": "subscription", "url": url1}).to_string()),
        &[],
    );
    assert_eq!(st, 201);

    let url2 = serve_subscription_once(
        "vless://22222222-2222-3333-4444-555555555555@127.0.0.1:10444?security=none#Sub2-SG\n",
    );
    let (st, _) = request(
        addr,
        "POST",
        "/api/v1/providers",
        Some(&json!({"name": "sub2", "kind": "subscription", "url": url2}).to_string()),
        &[],
    );
    assert_eq!(st, 201);

    // 2. Write config.dae with group `Proxy` using `subtag('sub1')` and split rules.
    let (_, cfg) = request(addr, "GET", "/api/v1/config", None, &[]);
    let sha = cfg["sources"][0]["content_sha256"].as_str().unwrap();
    let dae = "\
dns {
  upstream {
    default: 'udp://223.5.5.5:53'
  }
}
group {
  Proxy {
    filter: subtag('sub1')
    policy: select
  }
}
routing {
  domain(full: localhost) -> direct
  domain(suffix: google.com) -> Proxy
  fallback: Proxy
}
";
    let (st, _) = request(
        addr,
        "PUT",
        "/api/v1/config/sources/source-main",
        Some(&json!({"content": dae}).to_string()),
        &[("If-Match", sha)],
    );
    assert_eq!(st, 202);

    // 3. Configure rules_runtime:
    //    - `代理域名解析` binding directly pointing to raw node `Sub1-HK` (exact screenshot bug!)
    //    - `代理域名解析` resolver pointing to `Proxy`
    //    Also verify `outbounds` lists `Proxy` (group) BEFORE `Sub1-HK` (node)!
    let (st, rr) = request(addr, "GET", "/api/v1/rules/runtime", None, &[]);
    assert_eq!(st, 200);
    let outbounds = rr["outbounds"].as_array().unwrap();
    let group_idx = outbounds.iter().position(|o| o["id"] == "Proxy").unwrap();
    let node_idx = outbounds.iter().position(|o| o["id"] == "Sub1-HK").unwrap();
    assert!(
        group_idx < node_idx,
        "policy groups must precede individual nodes in outbound seed"
    );

    let mut doc = rr["document"].clone();
    doc["bindings"] = json!([{
        "id": "b_foreign",
        "name": "代理域名解析",
        "enabled": true,
        "condition": "domain(regex: \".*\")",
        "outbound": "Sub1-HK"
    }]);
    doc["resolvers"] = json!([{
        "id": "r_foreign",
        "name": "代理域名解析",
        "url": "https://cloudflare-dns.com/dns-query",
        "outbound": "Proxy",
        "bootstrap": ["1.1.1.1"],
        "tls_name": "",
        "timeout_ms": 3000
    }]);
    let (st, _) = request(
        addr,
        "PUT",
        "/api/v1/rules/runtime",
        Some(&json!({"revision": rr["revision"], "document": doc}).to_string()),
        &[],
    );
    assert_eq!(st, 200);

    // 4. Scenario A (2 subscriptions): preview removal of `sub1`, then replace `Proxy` -> `sub2`
    //    and rebind `代理域名解析` -> `Proxy` in one atomic operation.
    let (st, plan1) = request(
        addr,
        "GET",
        "/api/v1/rules/runtime/removal-plan?kind=provider&id=sub1",
        None,
        &[],
    );
    assert_eq!(st, 200);
    assert_eq!(plan1["remaining_node_count"], 1);
    assert_eq!(plan1["emptied_groups"][0]["name"], "Proxy");
    assert_eq!(plan1["direct_references"][0]["current_outbound"], "Sub1-HK");

    let (st, rem1) = request(
        addr,
        "POST",
        "/api/v1/rules/runtime/remove-source",
        Some(
            &json!({
                "target_kind": "provider",
                "target_id": "sub1",
                "generation_id": plan1["generation_id"],
                "group_actions": {
                    "Proxy": {"action": "replace_provider", "provider_id": "sub2"}
                },
                "direct_action": "replace",
                "direct_replacement": "Proxy"
            })
            .to_string(),
        ),
        &[],
    );
    assert_eq!(st, 200, "multi-sub atomic removal failed: {rem1}");
    assert_eq!(rem1["handoff_saved"], false);

    let (_, groups_after_1) = request(addr, "GET", "/api/v1/groups", None, &[]);
    assert_eq!(groups_after_1[0]["name"], "Proxy");
    assert_eq!(groups_after_1[0]["member_count"], 1);

    let (_, rr_after_1) = request(addr, "GET", "/api/v1/rules/runtime", None, &[]);
    assert_eq!(
        rr_after_1["document"]["bindings"][0]["outbound"], "Proxy",
        "direct node binding must be upgraded to Proxy"
    );

    // 5. Scenario B (Only 1 subscription `sub2` remains):
    //    Enable Global Mode -> `Proxy` as well, then remove `sub2` into placeholder!
    let (_, cfg2) = request(addr, "GET", "/api/v1/config", None, &[]);
    let sha2 = cfg2["sources"][0]["content_sha256"].as_str().unwrap();
    let content2 = cfg2["sources"][0]["content"]
        .as_str()
        .unwrap()
        .replace(
            "routing {\n",
            "routing {\n  l4proto(tcp, udp) -> Proxy # doona: outbound mode\n",
        );
    let (st, _) = request(
        addr,
        "PUT",
        "/api/v1/config/sources/source-main",
        Some(&json!({"content": content2}).to_string()),
        &[("If-Match", sha2)],
    );
    assert_eq!(st, 202);

    let (st, plan2) = request(
        addr,
        "GET",
        "/api/v1/rules/runtime/removal-plan?kind=provider&id=sub2",
        None,
        &[],
    );
    assert_eq!(st, 200);
    assert_eq!(plan2["remaining_node_count"], 0);
    assert_eq!(plan2["emptied_groups"][0]["name"], "Proxy");

    let (st, rem2) = request(
        addr,
        "POST",
        "/api/v1/rules/runtime/remove-source",
        Some(
            &json!({
                "target_kind": "provider",
                "target_id": "sub2",
                "generation_id": plan2["generation_id"],
                "group_actions": {
                    "Proxy": {"action": "placeholder", "keep_empty_group": false}
                },
                "direct_action": "none"
            })
            .to_string(),
        ),
        &[],
    );
    assert_eq!(st, 200, "zero-node placeholder removal failed: {rem2}");
    assert_eq!(rem2["handoff_saved"], true);

    // During zero-node gap: empty group removed, rules & DNS safely parked on `direct`,
    // and handoff endpoint reports pending slot!
    let (_, groups_gap) = request(addr, "GET", "/api/v1/groups", None, &[]);
    assert_eq!(groups_gap.as_array().unwrap().len(), 0);

    let (_, rr_gap) = request(addr, "GET", "/api/v1/rules/runtime", None, &[]);
    assert_eq!(rr_gap["document"]["bindings"][0]["outbound"], "direct");
    assert_eq!(rr_gap["document"]["resolvers"][0]["outbound"], "direct");

    let (st, handoff) = request(addr, "GET", "/api/v1/rules/runtime/handoff", None, &[]);
    assert_eq!(st, 200);
    assert_eq!(handoff["has_pending"], true);
    assert_eq!(handoff["slots"][0]["original_name"], "Proxy");
    assert_eq!(handoff["slots"][0]["had_global_mode"], true);

    // 6. User adds a new subscription `sub3`, creates a new policy group `主力自动` on
    //    Policies page, and confirms inheritance in Rule Mode!
    let url3 = serve_subscription_once(
        "vless://33333333-2222-3333-4444-555555555555@127.0.0.1:10445?security=none#Sub3-JP\n",
    );
    let (st, _) = request(
        addr,
        "POST",
        "/api/v1/providers",
        Some(&json!({"name": "sub3", "kind": "subscription", "url": url3}).to_string()),
        &[],
    );
    assert_eq!(st, 201);

    let (_, cfg3) = request(addr, "GET", "/api/v1/config", None, &[]);
    let sha3 = cfg3["sources"][0]["content_sha256"].as_str().unwrap();
    let content3 = format!(
        "{}\ngroup {{\n  主力自动 {{\n    filter: subtag('sub3')\n    policy: min_moving_avg\n  }}\n}}\n",
        cfg3["sources"][0]["content"].as_str().unwrap().trim_end()
    );
    let (st, _) = request(
        addr,
        "PUT",
        "/api/v1/config/sources/source-main",
        Some(&json!({"content": content3}).to_string()),
        &[("If-Match", sha3)],
    );
    assert_eq!(st, 202);

    let (_, handoff_ready) = request(addr, "GET", "/api/v1/rules/runtime/handoff", None, &[]);
    let (st, applied) = request(
        addr,
        "POST",
        "/api/v1/rules/runtime/handoff/apply",
        Some(
            &json!({
                "revision": handoff_ready["revision"],
                "target_group": "主力自动",
                "mode_action": "ensure_rule",
                "cleanup_empty_groups": true
            })
            .to_string(),
        ),
        &[],
    );
    assert_eq!(st, 200, "handoff inheritance failed: {applied}");
    assert_eq!(applied["mode"], "rule");
    assert_eq!(applied["restored_count"], 4); // google rule + fallback + binding + resolver
    assert_eq!(applied["handoff"]["has_pending"], false);

    // Verify Rule Mode is active and all rules/bindings/resolvers now target `主力自动`!
    let (_, final_cfg) = request(addr, "GET", "/api/v1/config", None, &[]);
    let final_dae = final_cfg["sources"][0]["content"].as_str().unwrap();
    assert!(!final_dae.contains("# doona: outbound mode"));
    assert!(final_dae.contains("domain(suffix: google.com) -> 主力自动"));
    assert!(final_dae.contains("fallback: 主力自动"));

    let (_, final_rr) = request(addr, "GET", "/api/v1/rules/runtime", None, &[]);
    assert_eq!(final_rr["document"]["bindings"][0]["outbound"], "主力自动");
    assert_eq!(final_rr["document"]["resolvers"][0]["outbound"], "主力自动");

    engine.shutdown().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
}
