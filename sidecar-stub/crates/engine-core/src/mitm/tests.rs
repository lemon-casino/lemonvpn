//! Isolated TLS peers only. No system roots, user config or external destinations.
use super::*;
use rustls::StreamOwned;
use std::io::Read;
use std::net::TcpListener;
use std::thread;

const HOST: &str = "preview.example.test";
type Client = StreamOwned<ClientConnection, TcpStream>;
type Server = StreamOwned<ServerConnection, TcpStream>;

fn sockets() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let a = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let b = listener.accept().unwrap().0;
    for s in [&a, &b] {
        s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(15))).unwrap();
        s.set_nodelay(true).unwrap();
    }
    (a, b)
}

fn fixtures() -> (Client, Endpoint, Endpoint, Server) {
    let (a, b) = sockets();
    let (c, d) = sockets();
    let (local_server, local_client) = test_tls_configs(HOST);
    let (origin_server, origin_client) = test_tls_configs(HOST);
    let name = ServerName::try_from(HOST).unwrap();
    let cli = StreamOwned::new(
        ClientConnection::new(local_client, name.clone()).unwrap(),
        a,
    );
    let left = Endpoint::new(
        b,
        Connection::Server(ServerConnection::new(local_server).unwrap()),
        "client",
    )
    .unwrap();
    let right = Endpoint::new(
        c,
        Connection::Client(ClientConnection::new(origin_client, name).unwrap()),
        "upstream",
    )
    .unwrap();
    let srv = StreamOwned::new(ServerConnection::new(origin_server).unwrap(), d);
    (cli, left, right, srv)
}

#[test]
fn preserves_both_directions_under_partial_writes_and_slow_readers() {
    let (mut cli, mut left, mut right, mut srv) = fixtures();
    // Force partial plaintext acceptance in addition to socket backpressure.
    left.tls.set_buffer_limit(Some(8192));
    right.tls.set_buffer_limit(Some(8192));
    const LEN: usize = 8 * 1024 * 1024;
    let bytes: Arc<[u8]> = (0..LEN)
        .map(|i| (i.wrapping_mul(37) ^ (i >> 13)) as u8)
        .collect();
    let expected = bytes.clone();
    let relay = thread::spawn(move || {
        let mut totals = [0u64; 2];
        pump(
            left,
            right,
            None,
            || Ok(false),
            |up, n| totals[up as usize] += n,
        )
        .unwrap();
        totals
    });
    let server = thread::spawn(move || {
        // Read one byte first to finish the handshake.
        let mut data = vec![0; 1];
        srv.read_exact(&mut data).unwrap();
        thread::sleep(Duration::from_millis(1100));
        srv.read_to_end(&mut data).unwrap();
        assert_eq!(data.len(), LEN);
        assert!(data == expected.as_ref(), "upload corruption");
        srv.write_all(&expected).unwrap();
        srv.conn.send_close_notify();
        srv.flush().unwrap();
        srv
    });
    cli.write_all(&bytes).unwrap();
    cli.conn.send_close_notify();
    cli.flush().unwrap();
    let mut reply = vec![0; 1];
    cli.read_exact(&mut reply).unwrap();
    thread::sleep(Duration::from_millis(1100));
    cli.read_to_end(&mut reply).unwrap();
    assert_eq!(reply.len(), LEN);
    assert!(reply == bytes.as_ref(), "download corruption");
    let _server = server.join().unwrap();
    assert_eq!(relay.join().unwrap(), [LEN as u64; 2]);
}

#[test]
fn premature_tcp_eof_reports_the_failing_side() {
    let (cli, left, right, _srv) = fixtures();
    drop(cli);
    let (stage, err) =
        pump(left, right, None, || Ok(false), |_, _| panic!("no payload")).unwrap_err();
    assert_eq!(stage, "client");
    assert!(matches!(
        err.kind(),
        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
    ));
}

fn flow() -> flows::Guard {
    let decision = config::Decision {
        epoch: connections::route_epoch_for(&[], "tcp"),
        answer_ips: Default::default(),
        process: None,
        outbound: "direct".into(),
        chain: vec![],
        dependencies: vec![],
        target: config::Target::Direct,
        lan_override: None,
        rule_id: "traffic:0".into(),
        generation: "test".into(),
        expression: "test".into(),
    };
    flows::begin(
        ([127, 0, 0, 1], 12345).into(),
        HOST,
        443,
        Some(HOST),
        Some("explicit"),
        &decision,
    )
}

fn preview(id: &str) -> serde_json::Value {
    let mut flow: serde_json::Value = serde_json::from_str(&flows::detail(id).unwrap()).unwrap();
    flow["http_preview"].take()
}

#[test]
fn split_response_published_while_keep_alive_is_idle() {
    let _lock = crate::control::test_settings_lock();
    let guard = flow();
    let mut observer = Observer::new(&guard, HOST, (policy_epoch(), true, 4096)).unwrap();
    observer.feed(
        true,
        b"GET / HTTP/1.1\r\nHost: preview.example.test\r\n\r\n",
    );
    observer.feed(
        false,
        b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n",
    );
    observer.publish(false);
    assert_eq!(preview(guard.id())["status_code"], 200);
    observer.feed(false, b"test");
    observer.publish(false);
    let p = preview(guard.id());
    assert_eq!(p["response_body_preview"], "test");
    assert_eq!(p["response_body_incomplete"], false);
    observer.feed(true, b"GET /another HTTP/1.1\r\n\r\n");
    observer.feed(false, b"HTTP/1.1 204 No Content\r\n\r\n");
    observer.publish(true);
    assert_eq!(preview(guard.id()), p);
}

#[test]
fn interrupted_close_delimited_response_is_not_complete() {
    let _lock = crate::control::test_settings_lock();
    let guard = flow();
    let mut observer = Observer::new(&guard, HOST, (policy_epoch(), true, 4096)).unwrap();
    observer.feed(true, b"GET / HTTP/1.1\r\n\r\n");
    observer.feed(false, b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhalf");
    observer.capture.interrupt_response();
    observer.publish(true);
    let partial = preview(guard.id());
    assert_eq!(partial["response_body_incomplete"], true);
    assert_eq!(partial["response_body_truncated"], true);
}

#[test]
fn revoked_preview_cannot_publish_during_shutdown() {
    let _lock = crate::control::test_settings_lock();
    let guard = flow();
    let mut observer = Observer::new(&guard, HOST, (policy_epoch(), true, 4096)).unwrap();
    observer.feed(true, b"GET / HTTP/1.1\r\n\r\n");
    observer.feed(false, b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n");
    observer.publish(false);
    let before = preview(guard.id());
    observer.epoch = observer.epoch.wrapping_sub(1);
    observer.feed(false, b"test");
    observer.publish(true);
    assert_eq!(preview(guard.id()), before);
}
