//! Shared plumbing for the inbound: dialing upstreams and shuttling bytes.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::config;
use crate::connections;
use crate::flows;
use crate::outbounds;
use crate::state;

/// Time allowed to complete a handshake or a request header block. Cleared once
/// a tunnel is established: idle tunnels are legitimate.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HEADER_BYTES: usize = 16 * 1024;

pub fn configure(stream: &TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT))
}

fn handshake_io<T>(
    stream: &mut TcpStream,
    read: impl FnOnce(&mut TcpStream, Instant) -> io::Result<T>,
) -> io::Result<T> {
    let timeout = stream.read_timeout()?;
    stream.set_read_timeout(Some(Duration::from_millis(250)))?;
    let result = read(
        stream,
        Instant::now() + timeout.unwrap_or(HANDSHAKE_TIMEOUT),
    );
    let restored = stream.set_read_timeout(timeout);
    match result {
        Ok(value) => restored.map(|()| value),
        Err(error) => Err(error),
    }
}

fn check_handshake(deadline: Instant) -> io::Result<()> {
    if crate::runtime::stopping() {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "引擎正在停止",
        ));
    }
    if Instant::now() >= deadline {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "握手读取超时"));
    }
    Ok(())
}

fn read_exact_until(stream: &mut TcpStream, bytes: &mut [u8], deadline: Instant) -> io::Result<()> {
    let mut offset = 0;
    while offset < bytes.len() {
        check_handshake(deadline)?;
        match stream.read(&mut bytes[offset..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "握手内容被截断",
                ))
            }
            Ok(length) => offset += length,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Poll cancellation without losing partial bytes or shortening the original
/// handshake deadline. Restore the socket timeout before ordinary data IO.
pub fn read_handshake(stream: &mut TcpStream, bytes: &mut [u8]) -> io::Result<()> {
    handshake_io(stream, |stream, deadline| {
        read_exact_until(stream, bytes, deadline)
    })
}

pub fn peek_protocol(stream: &mut TcpStream) -> io::Result<Option<u8>> {
    handshake_io(stream, |stream, deadline| {
        let mut first = [0];
        loop {
            check_handshake(deadline)?;
            match stream.peek(&mut first) {
                Ok(0) => return Ok(None),
                Ok(_) => return Ok(Some(first[0])),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) => {}
                Err(error) => return Err(error),
            }
        }
    })
}

/// Opens the target through the outbound the routing decision resolved to.
pub(crate) fn connect_inbound(
    decision: &config::Decision,
    host: &str,
    port: u16,
    lan: bool,
) -> io::Result<TcpStream> {
    if !lan {
        return connect(decision, host, port);
    }
    // LAN users must never tunnel into the loopback management API. Resolve
    // direct destinations once and pin the checked address against rebinding.
    let permitted = |ip: IpAddr| match ip {
        IpAddr::V4(ip) => {
            !ip.is_loopback()
                && !ip.is_unspecified()
                && !ip.is_private()
                && !ip.is_link_local()
                && !ip.is_multicast()
                && !ip.is_broadcast()
                && ip.octets()[0] != 0
                && ip.octets()[0] < 224
        }
        IpAddr::V6(ip) => {
            !ip.is_loopback()
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && !ip.is_unicast_link_local()
                && !ip.is_unique_local()
                && ip.to_ipv4_mapped().is_none()
        }
    };
    if let Ok(ip) = host.parse::<IpAddr>() {
        if !permitted(ip) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "局域网共享仅代理公网目标",
            ));
        }
    }
    if matches!(decision.target, config::Target::Direct) {
        let addresses: Vec<IpAddr> = if let Ok(ip) = host.parse() {
            vec![ip]
        } else if crate::dns::available() {
            crate::dns::resolve(host)?
        } else {
            (host, port)
                .to_socket_addrs()?
                .map(|address| address.ip())
                .collect()
        };
        let mut last = io::Error::new(io::ErrorKind::PermissionDenied, "局域网共享仅代理公网目标");
        for address in addresses.into_iter().filter(|ip| permitted(*ip)) {
            match connect(decision, &address.to_string(), port) {
                Ok(stream) => return Ok(stream),
                Err(error) => last = error,
            }
        }
        return Err(last);
    }
    connect(decision, host, port)
}

pub(crate) fn lan_datagram_target(decision: &config::Decision, host: &str) -> io::Result<String> {
    let permitted = |ip: IpAddr| match ip {
        IpAddr::V4(v) => !v.is_private() && !v.is_loopback() && !v.is_link_local() && !v.is_multicast() && !v.is_broadcast() && v.octets()[0] != 0 && v.octets()[0] < 224,
        IpAddr::V6(v) => !v.is_unspecified() && !v.is_loopback() && !v.is_multicast() && !v.is_unique_local() && !v.is_unicast_link_local() && v.to_ipv4_mapped().is_none(),
    };
    if let Ok(ip)=host.parse::<IpAddr>() {
        return permitted(ip).then(||host.to_owned()).ok_or_else(||io::Error::new(io::ErrorKind::PermissionDenied,"局域网共享仅代理公网目标"));
    }
    if matches!(decision.target, config::Target::Direct) {
        return crate::dns::resolve(host)?.into_iter().find(|ip|permitted(*ip)).map(|ip|ip.to_string())
            .ok_or_else(||io::Error::new(io::ErrorKind::PermissionDenied,"局域网共享仅代理公网目标"));
    }
    Ok(host.to_owned())
}

pub fn connect(decision: &config::Decision, host: &str, port: u16) -> io::Result<TcpStream> {
    if let config::Target::Chain{nodes,..}=&decision.target {if !crate::group_policy::chain_ready(nodes,"tcp",true){return Err(io::Error::new(io::ErrorKind::NotConnected,"链路处于失败退避期，稍后自动恢复"));}}
    let started = Instant::now();
    let result = match &decision.target {
        config::Target::Direct => dial(host, port),
        config::Target::Block => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "blocked by rule",
        )),
        config::Target::Node(node) => crate::outbound::connect(node, host, port),
        config::Target::Chain { nodes, .. } => crate::compat::connect_chain(nodes, host, port),
    };
    if let config::Target::Node(node) = &decision.target {
        if result.is_err() || !crate::compat::available() {
            if !crate::io_budget::cancelled(){crate::group_policy::dial_result(node, "tcp", result.is_ok(), started.elapsed());}
        }
    }
    if result.is_err() && !crate::io_budget::cancelled() {
        if let config::Target::Chain{nodes,..}=&decision.target{crate::group_policy::chain_result(nodes,"tcp",false);}
        outbounds::record_error(decision);
    }
    result
}

/// Resolves and connects to `host:port`, trying every resolved address. Direct
/// dials resolve through the configured DNS upstreams; the system resolver is
/// only the fallback when no upstream is configured.
pub fn dial(host: &str, port: u16) -> io::Result<TcpStream> {
    if crate::platform::managed::egress_families().is_none()
        && crate::compat::tun_active()
        && !host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
    {
        return crate::compat::connect(None, None, host, port);
    }
    let addrs: Vec<SocketAddr> = if let Ok(address) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(address, port)]
    } else if crate::dns::available() {
        crate::dns::resolve(host)?
            .into_iter()
            .map(|address| SocketAddr::new(address, port))
            .collect()
    } else {
        (host, port).to_socket_addrs()?.collect()
    };
    crate::dial::connect(addrs, CONNECT_TIMEOUT)
}

/// Reads a request header block up to and including the terminating CRLFCRLF.
/// Reads one byte at a time so no body byte is consumed from the stream.
pub fn read_headers(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    handshake_io(stream, |stream, deadline| {
        let mut buf = Vec::with_capacity(1024);
        let mut byte = [0u8; 1];

        while buf.len() < MAX_HEADER_BYTES {
            read_exact_until(stream, &mut byte, deadline)?;
            buf.push(byte[0]);
            if buf.ends_with(b"\r\n\r\n") {
                return Ok(buf);
            }
        }

        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "请求头超过大小上限",
        ))
    })
}

/// Relays both directions, preserving an actively draining half-close.
/// Both directions count as they are read, so the traffic ring sees a long
/// transfer instead of one jump when it ends.
pub fn tunnel(
    client: TcpStream,
    upstream: TcpStream,
    flow: Option<flows::Guard>,
    decision: &config::Decision,
    target: (&str, u16),
    inbound_stop: Option<&std::sync::atomic::AtomicBool>,
) -> io::Result<()> {
    let mut flow = flow;
    let flow_id = flow.as_ref().map(|flow| flow.id().to_owned()).unwrap_or_default();
    let started = Instant::now();
    let meter = outbounds::Meter::open(decision);
    for stream in [&client, &upstream] {
        // Periodic reads let an embedded host stop idle tunnels even when an
        // OS does not interrupt a pending recv on a duplicated socket.
        stream.set_read_timeout(Some(Duration::from_millis(250)))?;
        stream.set_write_timeout(Some(Duration::from_millis(250)))?;
    }

    let _open = OpenConnection::new();
    let live = client
        .peer_addr()
        .ok()
        .map(|src| connections::Live::tcp_target(src, target.0, target.1, client.try_clone().ok()));
    if let Some(live) = &live {
        live.set_route(decision, flow.as_ref());
    }
    if let (Some(live), Ok(socket)) = (&live, upstream.try_clone()) {
        live.attach_socket(socket);
    }
    if crate::runtime::stopping()
        || inbound_stop.is_some_and(|stop| stop.load(Ordering::Acquire))
        || live.as_ref().is_some_and(|live| live.closed())
    {
        return Ok(());
    }
    let retired = live.as_ref().map(|live| live.cancellation());
    let counters = live
        .as_ref()
        .map(|live| Arc::clone(&live.counters))
        .unwrap_or_default();
    let relay = Arc::new(RelayState {
        cancelled: AtomicBool::new(false),
        client_done: AtomicBool::new(false),
        half_closed: Mutex::new(None),
        retired,
        sockets: [client.try_clone()?, upstream.try_clone()?],
        first_error: Mutex::new(None),
    });
    let feedback = match &decision.target {
        config::Target::Node(node) if crate::compat::available() => Some(Feedback::Node(node.as_ref().clone())),
        config::Target::Chain{nodes,..}=>Some(Feedback::Chain(nodes.clone())),
        _ => None,
    };
    let outbound = meter.handle();

    let mut client_read = Counted {
        inner: client.try_clone()?,
        add: state::add_upload,
        counter: Arc::clone(&counters),
        outbound: Some(outbound.clone()),
        upload: true,
        relay: Arc::clone(&relay),
        feedback: None,
    };
    let mut upstream_write = RelayWriter {
        inner: upstream.try_clone()?,
        relay: Arc::clone(&relay),
        stage: RelayStage::UpstreamWrite,
    };
    let upload_relay = Arc::clone(&relay);
    let upload = thread::Builder::new()
        .name("tunnel-upload".into())
        .spawn(move || {
            let result = io::copy(&mut client_read, &mut upstream_write);
            upload_relay.client_done.store(true, Ordering::Release);
            if result.is_err() {
                upload_relay.abort();
            } else {
                upload_relay.half_close();
            }
            let _ = upstream_write.inner.shutdown(Shutdown::Write);
            result
        })?;

    let mut upstream_read = Counted {
        inner: upstream,
        add: state::add_download,
        counter: Arc::clone(&counters),
        outbound: Some(outbound),
        upload: false,
        relay: Arc::clone(&relay),
        feedback: feedback.clone(),
    };
    let mut client_write = RelayWriter {
        inner: client,
        relay: Arc::clone(&relay),
        stage: RelayStage::ClientWrite,
    };
    let download = io::copy(&mut upstream_read, &mut client_write);
    let download_error = download.as_ref().err().map(|e| format!("{:?}", e.kind())).unwrap_or_default();
    let cancelled = relay.external_stop();
    // Preserve the health signal for a clean upstream EOF before a response
    // while the client still has its sending side open.
    let no_response = !cancelled
        && download.is_ok()
        && relay.first_error().is_none()
        && !relay.client_done.load(Ordering::Acquire)
        && counters.upload.load(Ordering::Relaxed) > 0
        && counters.download.load(Ordering::Relaxed) == 0;
    if no_response {
        if let Some(node) = &feedback {
            node.record(false);
        }
    }
    if download.is_err() {
        relay.abort();
    } else {
        relay.half_close();
    }
    let _ = client_write.inner.shutdown(Shutdown::Write);
    let upload = upload
        .join()
        .unwrap_or_else(|_| Err(io::Error::other("转发线程异常结束")));
    let cancelled = cancelled || relay.external_stop();
    let upload_error = upload.as_ref().err().map(|e| format!("{:?}", e.kind())).unwrap_or_default();
    let first_error = relay.first_error();
    let upstream_failed = matches!(
        first_error,
        Some((RelayStage::UpstreamRead | RelayStage::UpstreamWrite, _))
    );
    let client_disconnected = matches!(
        first_error,
        Some((
            RelayStage::ClientRead | RelayStage::ClientWrite,
            io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::BrokenPipe
                | io::ErrorKind::UnexpectedEof,
        ))
    );
    // The upload worker exits after an upstream write failure too. Its exit
    // alone cannot tell us whether the client cancelled the transfer.
    if !cancelled && !no_response && upstream_failed && counters.download.load(Ordering::Relaxed) == 0 {
        if let Some(node) = &feedback {
            node.record(false);
        }
    }
    relay.abort();
    let result = download.and(upload);
    if !cancelled && !client_disconnected && (result.is_err() || no_response) {
        outbounds::record_error(decision);
        if let Some(flow) = flow.take() {
            flow.finish("failed");
        }
        let kind = first_error
            .map(|(_, kind)| kind)
            .or_else(|| result.as_ref().err().map(io::Error::kind))
            .map(|kind| format!("{kind:?}"))
            .unwrap_or_else(|| "NoResponse".into());
        let failure_stage = first_error.map_or_else(
            || if no_response { "upstream_eof" } else { "relay" },
            |(stage, _)| stage.as_str(),
        );
        crate::logs::warn(
            "engine::tunnel",
            "连接转发失败。",
            Some(crate::logs::fields(&[
                ("kind", &kind),
                ("outbound", &decision.outbound),
                ("flow_id", &flow_id),
                ("target", &connections::target_address(target.0, target.1)),
                ("network", "tcp"),
                ("upload_error", &upload_error),
                ("download_error", &download_error),
                ("upload_bytes", &counters.upload.load(Ordering::Relaxed).to_string()),
                ("download_bytes", &counters.download.load(Ordering::Relaxed).to_string()),
                ("elapsed_ms", &started.elapsed().as_millis().to_string()),
                ("failure_stage", failure_stage),
            ])),
        );
    }

    result.map(|_| ())
}

/// Fully open idle tunnels remain unlimited. After either peer sends EOF,
/// retain the other direction while it makes progress, with a bounded idle
/// drain so abandoned clients cannot exhaust the LAN worker limit.
struct RelayState {
    cancelled: AtomicBool,
    client_done: AtomicBool,
    half_closed: Mutex<Option<Instant>>,
    retired: Option<Arc<AtomicBool>>,
    sockets: [TcpStream; 2],
    first_error: Mutex<Option<(RelayStage, io::ErrorKind)>>,
}
impl RelayState {
    fn record_error(&self, stage: RelayStage, kind: io::ErrorKind) {
        self.first_error.lock().unwrap().get_or_insert((stage, kind));
    }
    fn first_error(&self) -> Option<(RelayStage, io::ErrorKind)> {
        *self.first_error.lock().unwrap()
    }
    fn stopped(&self) -> bool {
        self.cancelled.load(Ordering::Acquire) || self.external_stop()
    }
    fn external_stop(&self) -> bool {
        crate::runtime::stopping()
            || self
                .retired
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::Acquire))
            || self
                .half_closed
                .lock()
                .unwrap()
                .is_some_and(|at| at.elapsed() >= Duration::from_secs(30))
    }
    fn half_close(&self) {
        self.half_closed
            .lock()
            .unwrap()
            .get_or_insert_with(Instant::now);
    }
    fn progress(&self) {
        if let Some(at) = self.half_closed.lock().unwrap().as_mut() {
            *at = Instant::now();
        }
    }
    fn abort(&self) {
        self.cancelled.store(true, Ordering::Release);
        for socket in &self.sockets {
            let _ = socket.shutdown(Shutdown::Both);
        }
    }
}

#[derive(Clone, Copy)]
enum RelayStage {
    ClientRead,
    ClientWrite,
    UpstreamRead,
    UpstreamWrite,
}
impl RelayStage {
    fn as_str(self) -> &'static str {
        match self {
            Self::ClientRead => "client_read",
            Self::ClientWrite => "client_write",
            Self::UpstreamRead => "upstream_read",
            Self::UpstreamWrite => "upstream_write",
        }
    }
}

struct RelayWriter {
    inner: TcpStream,
    relay: Arc<RelayState>,
    stage: RelayStage,
}
impl Write for RelayWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        loop {
            if self.relay.stopped() {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "转发已结束",
                ));
            }
            match self.inner.write(bytes) {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue
                }
                result => {
                    if let Err(error) = &result {
                        self.relay.record_error(self.stage, error.kind());
                    }
                    if result.as_ref().is_ok_and(|n| *n > 0) {
                        self.relay.progress();
                    }
                    return result;
                }
            }
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Counts one open tunnel for as long as it exists, however it ends.
struct OpenConnection;

impl OpenConnection {
    fn new() -> OpenConnection {
        state::connection_opened();
        OpenConnection
    }
}

impl Drop for OpenConnection {
    fn drop(&mut self) {
        state::connection_closed();
    }
}

struct Counted<R> {
    inner: R,
    add: fn(u64),
    counter: Arc<connections::Counters>,
    outbound: Option<outbounds::Handle>,
    upload: bool,
    relay: Arc<RelayState>,
    feedback: Option<Feedback>,
}
#[derive(Clone)]
enum Feedback {Node(config::Node),Chain(Vec<config::Node>)}
impl Feedback{fn record(&self,good:bool){match self{Self::Node(node)=>crate::group_policy::relay_result(node,good),Self::Chain(nodes)=>crate::group_policy::chain_result(nodes,"tcp",good)}}}

impl<R: Read> Read for Counted<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let count = loop {
            if self.relay.stopped() {
                return Ok(0);
            }
            match self.inner.read(buf) {
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue
                }
                Err(error) => {
                    let stage = if self.upload {
                        RelayStage::ClientRead
                    } else {
                        RelayStage::UpstreamRead
                    };
                    self.relay.record_error(stage, error.kind());
                    return Err(error);
                }
                Ok(count) => break count,
            }
        };
        if count > 0 {
            (self.add)(count as u64);
            self.relay.progress();
            let counter = if self.upload {
                &self.counter.upload
            } else {
                &self.counter.download
            };
            counter.fetch_add(count as u64, Ordering::Relaxed);
            if let Some(node) = self.feedback.take() {
                node.record(true);
            }
            if let Some(outbound) = &self.outbound {
                if self.upload {
                    outbound.upload(count as u64);
                } else {
                    outbound.download(count as u64);
                }
            }
        }
        Ok(count)
    }
}

/// Splits `host:port`, `[v6]:port` or a bare host into its parts.
pub fn parse_authority(value: &str, default_port: u16) -> Option<(String, u16)> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }

    if let Some(rest) = value.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        if host.is_empty() {
            return None;
        }
        return match tail {
            "" => (default_port != 0).then(|| (host.to_string(), default_port)),
            _ => {
                let port: u16 = tail.strip_prefix(':')?.parse().ok()?;
                (port != 0).then(|| (host.to_string(), port))
            }
        };
    }

    match value.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && !host.contains(':') => {
            let port: u16 = port.parse().ok()?;
            (port != 0).then(|| (host.to_string(), port))
        }
        Some(_) => None,
        None => (default_port != 0).then(|| (value.to_string(), default_port)),
    }
}

#[cfg(test)]
mod tests {
    use super::parse_authority;

    #[test]
    fn parses_host_and_port() {
        assert_eq!(
            parse_authority("example.com:8080", 80),
            Some(("example.com".to_string(), 8080))
        );
        assert_eq!(
            parse_authority("example.com", 80),
            Some(("example.com".to_string(), 80))
        );
        assert_eq!(
            parse_authority("127.0.0.1:443", 80),
            Some(("127.0.0.1".to_string(), 443))
        );
    }

    #[test]
    fn parses_bracketed_ipv6() {
        assert_eq!(
            parse_authority("[::1]:8080", 80),
            Some(("::1".to_string(), 8080))
        );
        assert_eq!(parse_authority("[::1]", 80), Some(("::1".to_string(), 80)));
    }

    #[test]
    fn rejects_malformed_authority() {
        assert_eq!(parse_authority("", 80), None);
        assert_eq!(parse_authority("example.com:notaport", 80), None);
        assert_eq!(parse_authority(":80", 80), None);
        assert_eq!(parse_authority("[::1", 80), None);
    }
}
