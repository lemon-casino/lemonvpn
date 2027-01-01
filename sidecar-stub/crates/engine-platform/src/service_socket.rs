//! Connect to a local broker within the same budget as the subsequent IPC.
use serde_json::Value;
use socket2::{Domain, SockAddr, Socket, Type};
use std::{
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    thread,
    time::{Duration, Instant},
};

// Reachability and LAN fallback must not wait for a stopped broker to boot.
pub(crate) fn try_connect(path: &str, deadline: Instant) -> io::Result<UnixStream> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let address = SockAddr::unix(path)?;
    let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    // Linux AF_UNIX returns EAGAIN for a full accept queue. No connection
    // is pending in that case, so polling for writability is misleading.
    #[cfg(target_os = "linux")]
    {
        socket.set_nonblocking(true)?;
        socket.connect(&address)?;
        socket.set_nonblocking(false)?;
    }
    #[cfg(target_os = "macos")]
    socket.connect_timeout(&address, remaining)?;
    Ok(socket.into())
}

pub(crate) fn connect(path: &str, deadline: Instant) -> io::Result<UnixStream> {
    loop {
        match try_connect(path, deadline) {
            Ok(stream) => return Ok(stream),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound
                        | io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::WouldBlock
                ) =>
            {
                let remaining = deadline.saturating_duration_since(Instant::now());
                thread::sleep(remaining.min(Duration::from_millis(30)));
            }
            Err(e) => return Err(e),
        }
    }
}

/// Bounded reads/writes on the socket: timeouts only gate each chunk, the
/// deadline decides when the whole transfer has failed.
fn transfer(
    stream: &mut UnixStream,
    bytes: &mut [u8],
    write: bool,
    deadline: Instant,
) -> io::Result<()> {
    let mut offset = 0;
    while offset < bytes.len() {
        if Instant::now() >= deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "TUN 服务通信超时"));
        }
        let step = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(500));
        stream.set_read_timeout(Some(step))?;
        stream.set_write_timeout(Some(step))?;
        let result = if write {
            stream.write(&bytes[offset..])
        } else {
            stream.read(&mut bytes[offset..])
        };
        match result {
            Ok(0) => {
                return Err(io::Error::new(
                    if write {
                        io::ErrorKind::WriteZero
                    } else {
                        io::ErrorKind::UnexpectedEof
                    },
                    if write {
                        "TUN 服务写入未完成"
                    } else {
                        "TUN 服务响应提前结束"
                    },
                ))
            }
            Ok(n) => offset += n,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
fn send(stream: &mut UnixStream, value: &Value, deadline: Instant) -> io::Result<()> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > 128 * 1024 {
        return Err(io::Error::other("服务消息过大"));
    }
    let mut frame = (bytes.len() as u32).to_le_bytes().to_vec();
    frame.extend(bytes);
    transfer(stream, &mut frame, true, deadline)
}
pub(crate) fn receive(stream: &mut UnixStream, deadline: Instant) -> io::Result<Value> {
    let mut len = [0; 4];
    transfer(stream, &mut len, false, deadline)?;
    let length = u32::from_le_bytes(len) as usize;
    if length > 128 * 1024 {
        return Err(io::Error::other("服务消息过大"));
    }
    let mut bytes = vec![0; length];
    transfer(stream, &mut bytes, false, deadline)?;
    serde_json::from_slice(&bytes).map_err(|_| io::Error::other("服务消息无效"))
}

pub(crate) fn request_deadline(value: &Value) -> Instant {
    Instant::now()
        + if value["action"] == "status" {
            Duration::from_secs(2)
        } else {
            Duration::from_secs(18)
        }
}

pub(crate) fn exchange(
    stream: &mut UnixStream,
    value: &Value,
    deadline: Instant,
) -> io::Result<Value> {
    send(stream, value, deadline)?;
    let response = receive(stream, deadline)?;
    let ack = transfer(stream, &mut [1], true, deadline);
    if response.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err(io::Error::other(
            response
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("TUN 服务请求失败")
                .to_owned(),
        ));
    }
    if value["action"] == "start" {
        ack?;
    }
    Ok(response)
}

pub(crate) fn reply(stream: &mut UnixStream, response: &Value) -> bool {
    let mut ack = [0];
    send(stream, response, Instant::now() + Duration::from_secs(2)).is_ok()
        && transfer(
            stream,
            &mut ack,
            false,
            Instant::now() + Duration::from_secs(2),
        )
        .is_ok()
        && ack == [1]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    struct TestPath(String);

    impl TestPath {
        fn new() -> Self {
            let mut bytes = [0; 8];
            getrandom::getrandom(&mut bytes).unwrap();
            Self(format!("/tmp/lv-ipc-{:x}", u64::from_ne_bytes(bytes)))
        }
    }

    impl Drop for TestPath {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn start_reply_requires_a_positive_ack() {
        for ack in [None, Some(0), Some(1)] {
            let (mut server, mut client) = UnixStream::pair().unwrap();
            let worker = thread::spawn(move || {
                reply(&mut server, &serde_json::json!({"ok":true,"enabled":true}))
            });
            let deadline = Instant::now() + Duration::from_secs(2);
            assert_eq!(receive(&mut client, deadline).unwrap()["enabled"], true);
            if let Some(byte) = ack {
                client.write_all(&[byte]).unwrap();
            }
            drop(client);
            assert_eq!(worker.join().unwrap(), ack == Some(1));
        }
    }

    #[test]
    fn status_roundtrip_and_missing_broker_fallback() {
        let path = TestPath::new();
        let request = serde_json::json!({"action":"status"});
        let deadline = request_deadline(&request);
        assert_eq!(
            try_connect(&path.0, deadline).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        let (mut server, mut client) = UnixStream::pair().unwrap();
        let worker = thread::spawn(move || {
            assert_eq!(receive(&mut server, deadline).unwrap()["action"], "status");
            reply(
                &mut server,
                &serde_json::json!({"ok":true,"enabled":false,"recovering":"retry"}),
            )
        });
        let response = exchange(&mut client, &request, deadline).unwrap();
        assert_eq!(response["recovering"], "retry");
        assert!(worker.join().unwrap());
    }

    #[test]
    fn waits_for_listener_and_returns_a_blocking_stream() {
        let path = TestPath::new();
        let address = path.0.clone();
        let server = thread::spawn(move || {
            thread::sleep(Duration::from_millis(45));
            UnixListener::bind(address).unwrap()
        });
        let stream = connect(&path.0, Instant::now() + Duration::from_secs(2)).unwrap();
        let _listener = server.join().unwrap();
        assert!(!Socket::from(stream).nonblocking().unwrap());
    }

    #[test]
    fn stale_socket_retries_until_deadline() {
        let path = TestPath::new();
        drop(UnixListener::bind(&path.0).unwrap());
        let deadline = Instant::now() + Duration::from_millis(45);
        let error = connect(&path.0, deadline).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(Instant::now() >= deadline);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn full_accept_queue_neither_hangs_nor_reports_a_connection() {
        let path = TestPath::new();
        let listener = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        listener.bind(&SockAddr::unix(&path.0).unwrap()).unwrap();
        listener.listen(0).unwrap();
        // Linux admits one pending connection even with a zero backlog.
        let _queued = connect(&path.0, Instant::now() + Duration::from_secs(1)).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let address = path.0.clone();
        let worker = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_millis(60);
            let _ = tx.send(connect(&address, deadline));
        });
        let result = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        worker.join().unwrap();
    }
}
