//! HTTP side of the mixed inbound: health endpoint, CONNECT tunnels and
//! absolute-form forwarding (what a system proxy sends for plain HTTP).

use std::io::{self, Write};
use std::net::TcpStream;

use crate::api;
use crate::config;
use crate::control;
use crate::flows;
use crate::logs;
use crate::proxy;
use crate::state;

#[cfg(test)]
pub fn handle(client: TcpStream) -> io::Result<()> {
    handle_inner(client, false, None, None, None, false, false, false)
}
pub(crate) fn handle_local_with_mode(
    client: TcpStream,
    headers: crate::admission::Permit,
    health_only: bool,
    proxy_only: bool,
) -> io::Result<()> {
    handle_inner(client, false, None, None, Some(headers), health_only, false, proxy_only)
}
pub(crate) fn handle_mcp(
    client: TcpStream,
    headers: crate::admission::Permit,
    health_only: bool,
) -> io::Result<()> {
    handle_inner(client, false, None, None, Some(headers), health_only, true, false)
}
pub(crate) fn handle_lan(
    client: TcpStream,
    auth: Option<&crate::lan::Credentials>,
    stop: &std::sync::atomic::AtomicBool,
) -> io::Result<()> {
    handle_inner(client, true, auth, Some(stop), None, false, false, false)
}
fn handle_inner(
    mut client: TcpStream,
    lan: bool,
    auth: Option<&crate::lan::Credentials>,
    stop: Option<&std::sync::atomic::AtomicBool>,
    headers_permit: Option<crate::admission::Permit>,
    health_only: bool,
    mcp_only: bool,
    proxy_only: bool,
) -> io::Result<()> {
    let headers = proxy::read_headers(&mut client)?;
    drop(headers_permit);
    let Some(line_end) = headers.windows(2).position(|w| w == b"\r\n") else {
        return respond(&mut client, 400, r#"{"error":"bad_request"}"#);
    };
    let Ok(request_line) = std::str::from_utf8(&headers[..line_end]) else {
        return respond(&mut client, 400, r#"{"error":"bad_request"}"#);
    };
    let request_line = request_line.to_string();
    let text = String::from_utf8_lossy(&headers).into_owned();

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let version = parts.next().unwrap_or("HTTP/1.1").to_string();
    if method.is_empty() || target.is_empty() {
        return respond(&mut client, 400, r#"{"error":"bad_request"}"#);
    }

    let path = path_of(&target);
    if proxy_only && (target.starts_with('/')
        || !(method.eq_ignore_ascii_case("CONNECT") || target.starts_with("http://")))
    {
        return respond(&mut client, 403, r#"{"error":"proxy_only"}"#);
    }
    if mcp_only {
        if !target.starts_with('/') || !crate::mcp::is_mcp_path(path) {
            return respond(&mut client, 404, r#"{"error":"not_found"}"#);
        }
        let Some(_permit) = (!health_only).then(crate::admission::api).flatten() else {
            return respond(&mut client, 503, r#"{"error":"connection_limit"}"#);
        };
        return crate::mcp::handle_http(client, &method, &target, &text);
    }
    if !lan && !proxy_only
        && method == "GET"
        && path == "/health"
        && (target.starts_with('/') || local_api_authority(&text))
    {
        return respond(&mut client, 200, &health());
    }
    if !lan && method == "GET" && matches!(target.as_str(), "/health/lan" | "/health/dns") {
        let healthy = if target == "/health/lan" {
            crate::lan::healthy()
        } else {
            crate::dns_server::healthy()
        };
        return if healthy {
            respond(&mut client, 200, r#"{"ready":true}"#)
        } else {
            respond(&mut client, 503, r#"{"ready":false}"#)
        };
    }
    if !lan && method == "GET" && target == "/health/kernel" {
        return match crate::compat::protocol_health() {
            Ok(()) => respond(&mut client, 200, r#"{"ready":true}"#),
            Err(_) => respond(&mut client, 503, r#"{"ready":false}"#),
        };
    }
    if health_only {
        return respond(&mut client, 503, r#"{"error":"connection_limit"}"#);
    }
    let management = !lan && target.starts_with('/');
    let streaming = management && method == "GET" && matches!(path, "/api/v1/logs" | "/api/v1/events");
    let _permit = if streaming {
        // Each stream acquires its own admission slot after request validation.
        None
    } else {
        let permit = if management { crate::admission::api() } else { crate::admission::proxy() };
        if permit.is_none() {
            return respond(&mut client, 503, r#"{"error":"connection_limit"}"#);
        }
        permit
    };

    if lan {
        if target.starts_with('/')
            || !(method.eq_ignore_ascii_case("CONNECT") || target.starts_with("http://"))
        {
            return respond(&mut client, 403, r#"{"error":"proxy_only"}"#);
        }
        if let Some(auth) = auth {
            let accepted = header_value(&text, "Proxy-Authorization")
                .and_then(|value| value.split_once(' '))
                .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Basic"))
                .and_then(|(_, value)| crate::base64::decode(value))
                .is_some_and(|value| {
                    value
                        .iter()
                        .position(|byte| *byte == b':')
                        .is_some_and(|index| auth.matches(&value[..index], &value[index + 1..]))
                });
            if !accepted {
                return respond_with(
                    &mut client,
                    407,
                    r#"{"error":"proxy_authentication_required"}"#,
                    "Proxy-Authenticate: Basic realm=\"LemonVPN LAN\"\r\n",
                );
            }
        }
    }

    // The desktop WebView runs on its own origin, so its API calls are
    // cross-origin: preflights are answered here and every API response carries
    // the matching allow-origin header.
    let cors = cors_headers(&text);
    if method == "OPTIONS"
        && target.starts_with('/')
        && is_api_path(path_of(&target))
        && !cors.is_empty()
    {
        return preflight(&mut client, &cors);
    }

    // The native API is this listener's own; only origin-form requests address
    // it, so an absolute URI for another host keeps going to that host.
    if !lan && target.starts_with('/') {
        let path = path_of(&target);
        if crate::mcp::is_mcp_path(path) {
            return crate::mcp::handle_http(client, &method, &target, &text);
        }
        if is_api_path(path) {
            // Only loopback authorities address this control listener. A public
            // hostname resolving to loopback must not turn DNS rebinding into
            // same-origin access to the unauthenticated desktop API. Docker's
            // authenticated reverse proxy rewrites Host to its loopback upstream.
            if !local_api_authority(&text) {
                return respond(
                    &mut client,
                    403,
                    r#"{"error":{"code":"invalid_host","message":"管理 API 仅接受本机地址"}}"#,
                );
            }
            // CORS alone does not prevent a browser from sending a simple POST
            // containing JSON as text/plain. JSON POSTs require a preflight
            // across origins. PUT/PATCH/DELETE already require one, including
            // bodyless DELETE calls; trusted WebViews and native callers keep
            // their existing contract.
            if method == "POST"
                && cors.is_empty()
                && !same_ui_origin(&text)
                && header_value(&text, "Origin").is_some()
                && !header_value(&text, "Content-Type").is_some_and(|value| {
                    value
                        .split(';')
                        .next()
                        .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"))
                })
            {
                return respond(
                    &mut client,
                    415,
                    r#"{"error":{"code":"unsupported_media_type","message":"浏览器写入请求须使用 application/json"}}"#,
                );
            }
            return api::handle(client, &method, &target, &text, &cors);
        }
    }

    // A suspended datapath keeps serving the API above, but refuses new
    // tunnels; resume stays reachable on the same listener.
    if control::suspended() {
        return respond(&mut client, 503, r#"{"error":"engine_suspended"}"#);
    }

    // Everything past the API and health branches is proxied traffic. Logging
    // the UI's own polling here would crowd the bounded log ring with
    // self-traffic, so only the proxy's inbound connections are recorded.
    logs::debug(
        "engine::inbound",
        "Inbound connection accepted.",
        Some(logs::fields(&[("protocol", "http")])),
    );

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((host, port)) = proxy::parse_authority(&target, 443) else {
            return respond(&mut client, 400, r#"{"error":"bad_connect_target"}"#);
        };
        let peer = client.peer_addr().ok();
        let decide_started = std::time::Instant::now();
        let decision = config::decide_connection(&host, port, peer, "tcp");
        let decision_ms = decide_started.elapsed().as_millis() as u64;
        let domain = domain_of(&host);
        let domain_source = domain.map(|_| "explicit");
        if decision.blocked() {
            if let Some(peer) = peer {
                flows::blocked_with(
                    peer,
                    &host,
                    port,
                    domain,
                    domain_source,
                    &decision,
                    "http-connect",
                    Some("CONNECT"),
                    Some(decision_ms),
                );
            }
            return respond(&mut client, 403, r#"{"error":"blocked_by_rule"}"#);
        }
        let flow = peer.map(|peer| {
            let guard = flows::begin(peer, &host, port, domain, domain_source, &decision);
            guard.set_inbound("http-connect", Some("CONNECT"), Some(decision_ms));
            if lan {
                guard.mark_lan();
            }
            guard
        });
        let dial_started = std::time::Instant::now();
        let upstream = match proxy::connect_inbound(&decision, &host, port, lan) {
            Ok(stream) => {
                if let Some(flow) = &flow {
                    let direct_peer = matches!(decision.target, config::Target::Direct)
                        .then(|| stream.peer_addr().ok())
                        .flatten();
                    flow.record_dial(dial_started.elapsed().as_millis() as u64, direct_peer);
                }
                stream
            }
            Err(err) => {
                if let Some(flow) = flow {
                    flow.fail("dial", err.to_string());
                }
                log_dial_failure("http-connect", &host, port, &decision.outbound, &err);
                return respond(
                    &mut client,
                    502,
                    &format!(
                        r#"{{"error":"connect_failed","detail":"{}"}}"#,
                        crate::json::escape(&err.to_string())
                    ),
                );
            }
        };
        logs::info(
            "engine::tunnel",
            "Tunnel established.",
            Some(logs::fields(&[("via", "http-connect")])),
        );
        client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
        client.flush()?;
        if !lan && port == 443 && domain.is_some() && crate::mitm::should_intercept(&host) {
            return crate::mitm::relay_tls_http(client, upstream, peer, flow, &decision, &host, port, stop);
        }
        return proxy::tunnel(client, upstream, flow, &decision, (&host, port), stop);
    }

    let Some((host, port, path)) = split_absolute(&target) else {
        return respond(&mut client, 400, r#"{"error":"absolute_uri_required"}"#);
    };
    let peer = client.peer_addr().ok();
    let decide_started = std::time::Instant::now();
    let decision = config::decide_connection(&host, port, peer, "tcp");
    let decision_ms = decide_started.elapsed().as_millis() as u64;
    let domain = domain_of(&host);
    let domain_source = domain.map(|_| "http_host");
    if decision.blocked() {
        if let Some(peer) = peer {
            flows::blocked_with(
                peer,
                &host,
                port,
                domain,
                domain_source,
                &decision,
                "http-forward",
                Some(&method),
                Some(decision_ms),
            );
        }
        return respond(&mut client, 403, r#"{"error":"blocked_by_rule"}"#);
    }
    let flow = peer.map(|peer| {
        let guard = flows::begin(peer, &host, port, domain, domain_source, &decision);
        guard.set_inbound("http-forward", Some(&method), Some(decision_ms));
        if lan {
            guard.mark_lan();
        }
        guard
    });
    let dial_started = std::time::Instant::now();
    let upstream = match proxy::connect_inbound(&decision, &host, port, lan) {
        Ok(stream) => {
            if let Some(flow) = &flow {
                let direct_peer = matches!(decision.target, config::Target::Direct)
                    .then(|| stream.peer_addr().ok())
                    .flatten();
                flow.record_dial(dial_started.elapsed().as_millis() as u64, direct_peer);
            }
            stream
        }
        Err(err) => {
            if let Some(flow) = flow {
                flow.fail("dial", err.to_string());
            }
            log_dial_failure("http-forward", &host, port, &decision.outbound, &err);
            return respond(
                &mut client,
                502,
                &format!(
                    r#"{{"error":"connect_failed","detail":"{}"}}"#,
                    crate::json::escape(&err.to_string())
                ),
            );
        }
    };
    logs::info(
        "engine::tunnel",
        "Tunnel established.",
        Some(logs::fields(&[("via", "http-forward")])),
    );

    // read_headers leaves the entire body in the socket.
    let mut request = format!("{method} {path} {version}\r\n").into_bytes();
    append_origin_headers(&mut request, &headers[line_end + 2..]);

    let mut upstream_write = upstream.try_clone()?;
    upstream_write.write_all(&request)?;
    upstream_write.flush()?;
    drop(upstream_write);
    // The request line and headers never pass through the counted tunnel, so
    // charge them here; a body still in the socket is counted by the tunnel.
    state::add_upload(request.len() as u64);
    if let Some(flow) = &flow {
        flow.add_initial_upload(request.len() as u64);
        if !lan {
            let cleaned_req = String::from_utf8_lossy(&request);
            flow.record_http_request(&target, &version, &cleaned_req);
        }
    }
    let response_tap = flow.as_ref().filter(|_| !lan).and_then(|f| f.response_tap());

    proxy::tunnel_with_tap(client, upstream, flow, &decision, (&host, port), stop, response_tap)
}

/// Proxy credentials are hop-specific on both listeners. Preserve the bytes of
/// the origin's own fields (including Authorization and non-UTF8 values).
fn append_origin_headers(out: &mut Vec<u8>, headers: &[u8]) {
    let mut skip = false;
    for line in headers.split_inclusive(|b| *b == b'\n') {
        if !matches!(line.first(), Some(b' ' | b'\t')) {
            let name = line.split(|b| *b == b':').next().unwrap_or_default().trim_ascii();
            skip = name.eq_ignore_ascii_case(b"Proxy-Authorization")
                || name.eq_ignore_ascii_case(b"Proxy-Connection");
        }
        if !skip {
            out.extend_from_slice(line);
        }
    }
}

/// A target is a domain only when it is not already an IP literal; the flow
/// record must not claim a domain source for an address.
fn domain_of(host: &str) -> Option<&str> {
    host.parse::<std::net::IpAddr>().is_err().then_some(host)
}

pub(crate) fn path_of(target: &str) -> &str {
    let without_query = target.split('?').next().unwrap_or("");
    match without_query.find("://") {
        Some(index) => match without_query[index + 3..].find('/') {
            Some(slash) => &without_query[index + 3 + slash..],
            None => "/",
        },
        None => without_query,
    }
}

fn is_api_path(path: &str) -> bool {
    path == "/api" || path.starts_with("/api/")
}

/// First value of a header, matched case-insensitively; the request line is
/// skipped and scanning stops at the blank line that ends the headers.
pub(crate) fn header_value<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
    headers
        .split("\r\n")
        .skip(1)
        .take_while(|line| !line.is_empty())
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name).then(|| value.trim())
        })
}

/// nginx overwrites this non-safelisted header with the authenticated UI's
/// authority. It preserves bodyless same-origin operation starts, including a
/// TLS frontend proxy, without trusting browser-supplied forwarding headers.
fn same_ui_origin(headers: &str) -> bool {
    match (
        header_value(headers, "Origin"),
        header_value(headers, "X-LemonVPN-UI-Authority"),
    ) {
        (Some(origin), Some(authority)) => {
            origin == format!("http://{authority}") || origin == format!("https://{authority}")
        }
        _ => false,
    }
}

fn local_api_authority(headers: &str) -> bool {
    let Some(authority) = header_value(headers, "Host") else {
        return false;
    };
    let Ok(url) = url::Url::parse(&format!("http://{authority}/")) else {
        return false;
    };
    url.username().is_empty()
        && url.password().is_none()
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none()
        && match url.host() {
            Some(url::Host::Domain(name)) => name.eq_ignore_ascii_case("localhost"),
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            None => false,
        }
}

/// The only cross-origin caller is the shell's own WebView, whose origin is
/// fixed per platform. Any other origin keeps the browser's default deny.
pub(crate) fn cors_headers(headers: &str) -> String {
    const DESKTOP_ORIGINS: [&str; 3] = [
        "http://tauri.localhost",
        "https://tauri.localhost",
        "tauri://localhost",
    ];
    match header_value(headers, "Origin") {
        Some(origin) if DESKTOP_ORIGINS.contains(&origin) => {
            format!("Access-Control-Allow-Origin: {origin}\r\nVary: Origin\r\n")
        }
        _ => String::new(),
    }
}

fn split_absolute(target: &str) -> Option<(String, u16, String)> {
    let rest = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("HTTP://"))?;
    // Never let a query or fragment become a routing key, flow host or log field.
    let rest = rest.split('#').next()?;
    let (authority, suffix) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
    let path = if suffix.starts_with('/') { suffix.to_owned() } else { format!("/{suffix}") };
    let (host, port) = proxy::parse_authority(authority, 80)?;
    Some((host, port, path))
}

/// Health carries the process identity so the shell can tell its own engine
/// from whatever else may be holding the port.
fn health() -> String {
    let pid = std::process::id();
    format!(r#"{{"status":"ok","instance":"lemonvpn-{pid}","pid":{pid}}}"#)
}

fn respond(client: &mut TcpStream, status: u16, body: &str) -> io::Result<()> {
    respond_with(client, status, body, "")
}

fn log_dial_failure(via: &str, host: &str, port: u16, outbound: &str, err: &io::Error) {
    let kind = format!("{:?}", err.kind());
    let target = crate::connections::target_address(host, port);
    let err_msg = err.to_string();
    logs::warn(
        "engine::tunnel",
        "Tunnel dial failed.",
        Some(logs::fields(&[
            ("via", via),
            ("kind", &kind),
            ("outbound", outbound),
            ("target", &target),
            ("error", &err_msg),
        ])),
    );
}

/// Answers a CORS preflight for the API. `Last-Event-ID`, `Authorization` and
/// `Idempotency-Key` are not simple headers, so the log stream, authenticated
/// calls and operation starts need it.
fn preflight(client: &mut TcpStream, cors: &str) -> io::Result<()> {
    let response = format!(
        "HTTP/1.1 204 No Content\r\n{cors}Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS\r\nAccess-Control-Allow-Headers: Authorization, Content-Type, Idempotency-Key, If-Match, Last-Event-ID\r\nAccess-Control-Max-Age: 600\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    client.write_all(response.as_bytes())?;
    client.flush()
}

pub(crate) fn respond_with(
    client: &mut TcpStream,
    status: u16,
    body: &str,
    extra: &str,
) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        415 => "Unsupported Media Type",
        404 => "Not Found",
        405 => "Method Not Allowed",
        407 => "Proxy Authentication Required",
        409 => "Conflict",
        422 => "Unprocessable Entity",
        502 => "Bad Gateway",
        _ => "Error",
    };
    let default_type = if extra.lines().any(|line| {
        line.split_once(':').is_some_and(|(key, _)| key.eq_ignore_ascii_case("content-type"))
    }) {
        ""
    } else {
        "Content-Type: application/json\r\n"
    };
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\n{default_type}Content-Length: {}\r\n{extra}Connection: close\r\n\r\n{body}",
        body.len()
    );
    client.write_all(response.as_bytes())?;
    client.flush()
}

#[cfg(test)]
mod tests {
    use super::{cors_headers, path_of, split_absolute};

    #[test]
    fn proxy_credentials_never_reach_origin_headers() {
        let mut header = Vec::new();
        super::append_origin_headers(
            &mut header,
            b"pROXY-authorization: test\r\n folded\r\nAuthorization: keep\r\nX-Test: \xff\r\nProxy-Connection: close\r\n\r\n",
        );
        assert_eq!(header, b"Authorization: keep\r\nX-Test: \xff\r\n\r\n");
    }

    #[test]
    fn health_path_is_recognised_in_both_forms() {
        assert_eq!(path_of("/health"), "/health");
        assert_eq!(path_of("/health?probe=1"), "/health");
        assert_eq!(path_of("http://127.0.0.1:18080/health"), "/health");
        assert_eq!(path_of("http://127.0.0.1:18080"), "/");
        assert_eq!(path_of("/healthz"), "/healthz");
    }

    #[test]
    fn splits_absolute_targets() {
        assert_eq!(
            split_absolute("http://example.com/a?b=1"),
            Some(("example.com".to_string(), 80, "/a?b=1".to_string()))
        );
        assert_eq!(
            split_absolute("http://example.com:8080"),
            Some(("example.com".to_string(), 8080, "/".to_string()))
        );
        assert_eq!(split_absolute("/relative"), None);
        assert_eq!(split_absolute("https://example.com/"), None);
        assert_eq!(
            split_absolute("http://example.test?token=test#fragment"),
            Some(("example.test".into(), 80, "/?token=test".into()))
        );
        assert!(split_absolute("http://user:pwd@example.test/").is_none());
    }

    #[test]
    fn cors_is_granted_only_to_the_shell_origins() {
        let shell = "GET /api/v1/runtime HTTP/1.1\r\nOrigin: http://tauri.localhost\r\n\r\n";
        assert_eq!(
            cors_headers(shell),
            "Access-Control-Allow-Origin: http://tauri.localhost\r\nVary: Origin\r\n"
        );
        let foreign = "GET /api/v1/runtime HTTP/1.1\r\nOrigin: https://example.com\r\n\r\n";
        assert_eq!(cors_headers(foreign), "");
        assert_eq!(cors_headers("GET /api/v1/runtime HTTP/1.1\r\n\r\n"), "");
    }

    #[test]
    fn health_only_fallback_serves_health_and_rejects_other_requests() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};

        let run_one = |raw_req: &'static [u8]| -> String {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let worker = std::thread::spawn(move || {
                let (server_stream, _) = listener.accept().unwrap();
                let permit = crate::admission::health_fallback().unwrap();
                super::handle_local_with_mode(server_stream, permit, true, false).unwrap();
            });
            let mut client = TcpStream::connect(addr).unwrap();
            client.write_all(raw_req).unwrap();
            let mut out = String::new();
            client.read_to_string(&mut out).unwrap();
            worker.join().unwrap();
            out
        };

        let ok = run_one(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(ok.starts_with("HTTP/1.1 200 OK"), "unexpected response: {ok}");
        assert!(ok.contains("\"instance\":\"lemonvpn-"));

        let limited = run_one(b"GET /api/v1/runtime HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(
            limited.starts_with("HTTP/1.1 503"),
            "expected 503 connection_limit, got: {limited}"
        );
        assert!(limited.contains("\"connection_limit\""));
    }
}
