//! Opt-in HTTP/1.1 inspection for eligible local connections only.
//! A policy change invalidates the observer, including any unpublished snapshot.

use std::io::{self, BufRead, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConnection, Connection, ServerConnection};

use crate::{config, connections, flows, outbounds, proxy, state};

mod settings;
pub(crate) use settings::*;
#[cfg(test)]
mod tests;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(12);
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const SNAPSHOT_INTERVAL: Duration = Duration::from_millis(500);

struct Observer<'a> {
    flow: &'a flows::Guard,
    epoch: u64,
    capture: flows::HttpCapture,
    dirty: bool,
    published_headers: bool,
    published_complete: bool,
    last_update: Instant,
}

impl<'a> Observer<'a> {
    fn new(flow: &'a flows::Guard, host: &str, policy: (u64, bool, usize)) -> Option<Self> {
        let (epoch, bodies, limit) = policy;
        flow.can_record_http().then(|| Self {
            flow,
            epoch,
            capture: flows::HttpCapture::new(host, limit, bodies),
            dirty: false,
            published_headers: false,
            published_complete: false,
            last_update: Instant::now(),
        })
    }

    fn current(&self) -> bool {
        self.epoch == policy_epoch() && self.flow.can_record_http()
    }

    fn feed(&mut self, upload: bool, bytes: &[u8]) {
        self.dirty |= if upload {
            self.capture.feed_request(bytes)
        } else {
            self.capture.feed_response(bytes)
        };
    }

    fn publish(&mut self, finalizing: bool) {
        if !self.dirty && !finalizing {
            return;
        }
        let headers = self.capture.response_headers_ready();
        let complete = self.capture.response_complete();
        if !finalizing
            && (!headers || self.published_headers)
            && (!complete || self.published_complete)
            && self.last_update.elapsed() < SNAPSHOT_INTERVAL
        {
            return;
        }
        self.last_update = Instant::now();
        self.dirty = false;
        self.published_headers |= headers;
        self.published_complete |= complete;
        if !self.current() {
            return;
        }
        if let Some((method, preview)) = self.capture.snapshot(finalizing) {
            // Decoding can take time. Validate again at the actual publication boundary.
            with_current_policy(self.epoch, || {
                self.flow
                    .record_http_transaction(method.as_deref(), preview);
            });
        }
    }
}

type RelayResult<T> = Result<T, (&'static str, io::Error)>;

struct Endpoint {
    socket: TcpStream,
    tls: Connection,
    stage: &'static str,
    eof: bool,
    // Only charge a plaintext batch after its encrypted output has drained.
    pending_bytes: u64,
}

impl Endpoint {
    fn new(socket: TcpStream, tls: Connection, stage: &'static str) -> RelayResult<Self> {
        socket
            .set_read_timeout(None)
            .and_then(|_| socket.set_write_timeout(None))
            .and_then(|_| socket.set_nonblocking(true))
            .and_then(|_| socket.set_nodelay(true))
            .map_err(|e| (stage, e))?;
        Ok(Self {
            socket,
            tls,
            stage,
            eof: false,
            pending_bytes: 0,
        })
    }

    fn flush(&mut self, charge: impl FnOnce(u64)) -> RelayResult<bool> {
        let mut progress = false;
        while self.tls.wants_write() {
            match self.tls.write_tls(&mut self.socket) {
                Ok(0) => return Err((self.stage, io::ErrorKind::WriteZero.into())),
                Ok(_) => progress = true,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(progress),
                Err(e) => return Err((self.stage, e)),
            }
        }
        if self.pending_bytes != 0 {
            charge(std::mem::take(&mut self.pending_bytes));
        }
        Ok(progress)
    }

    fn receive(&mut self) -> RelayResult<bool> {
        if self.eof || !self.tls.wants_read() {
            return Ok(false);
        }
        match self.tls.read_tls(&mut self.socket) {
            Ok(0) => Err((
                self.stage,
                io::Error::new(io::ErrorKind::UnexpectedEof, "TLS 连接在收到关闭通知前中断"),
            )),
            Ok(_) => {
                self.tls
                    .process_new_packets()
                    .map_err(|e| (self.stage, io::Error::new(io::ErrorKind::InvalidData, e)))?;
                Ok(true)
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                Ok(false)
            }
            Err(e) => Err((self.stage, e)),
        }
    }

    /// Leave unaccepted bytes in the source's bounded TLS receive buffer. Its
    /// wants_read() remains false until we consume them, propagating backpressure.
    fn forward(&mut self, dst: &mut Self, observe: impl FnOnce(&[u8])) -> RelayResult<bool> {
        if self.eof
            || self.tls.is_handshaking()
            || dst.tls.is_handshaking()
            || dst.tls.wants_write()
        {
            return Ok(false);
        }
        let mut reader = self.tls.reader();
        let bytes = match reader.fill_buf() {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(e) => return Err((self.stage, e)),
        };
        if bytes.is_empty() {
            self.eof = true;
            dst.tls.send_close_notify();
            return Ok(true);
        }
        let n = match dst.tls.writer().write(bytes) {
            Ok(0) => return Err((dst.stage, io::ErrorKind::WriteZero.into())),
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                return Ok(false)
            }
            Err(e) => return Err((dst.stage, e)),
        };
        observe(&bytes[..n]);
        reader.consume(n);
        dst.pending_bytes += n as u64;
        Ok(true)
    }
}

fn pump(
    mut client: Endpoint,
    mut upstream: Endpoint,
    mut observer: Option<Observer<'_>>,
    mut stop: impl FnMut() -> RelayResult<bool>,
    mut charge: impl FnMut(bool, u64),
) -> RelayResult<()> {
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let mut last_progress = Instant::now();
    let mut idle_ms = 1;
    let result = (|| {
        loop {
            if stop()? {
                return Ok(());
            }
            if observer.as_ref().is_some_and(|o| !o.current()) {
                observer = None;
            }
            if (client.tls.is_handshaking() || upstream.tls.is_handshaking())
                && Instant::now() > deadline
            {
                return Err((
                    "mitm_handshake",
                    io::Error::new(io::ErrorKind::TimedOut, "TLS 握手超时"),
                ));
            }
            let mut progressed = client.flush(|n| charge(false, n))?;
            progressed |= upstream.flush(|n| charge(true, n))?;
            if client.eof
                && upstream.eof
                && !client.tls.wants_write()
                && !upstream.tls.wants_write()
            {
                return Ok(());
            }

            // Avoid reading a later EOF/error while the previous batch still needs delivery.
            if upstream.pending_bytes == 0 {
                progressed |= client.receive()?;
            }
            if client.pending_bytes == 0 {
                progressed |= upstream.receive()?;
            }
            progressed |= client.forward(&mut upstream, |bytes| {
                if let Some(o) = &mut observer {
                    o.feed(true, bytes);
                }
            })?;
            let response_was_closed = upstream.eof;
            progressed |= upstream.forward(&mut client, |bytes| {
                if let Some(o) = &mut observer {
                    o.feed(false, bytes);
                }
            })?;
            if let Some(o) = &mut observer {
                // Also publish a short, split response when no further packets arrive.
                o.publish(upstream.eof && !response_was_closed);
            }
            if progressed {
                last_progress = Instant::now();
                idle_ms = 1;
                continue;
            }
            let timeout = if client.eof || upstream.eof {
                Duration::from_secs(30)
            } else {
                IDLE_TIMEOUT
            };
            if last_progress.elapsed() >= timeout {
                if client.tls.wants_write()
                    || upstream.tls.wants_write()
                    || client.pending_bytes != 0
                    || upstream.pending_bytes != 0
                {
                    return Err((
                        "mitm_write",
                        io::Error::new(io::ErrorKind::TimedOut, "TLS 写入超时，数据未完整发送"),
                    ));
                }
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(idle_ms));
            idle_ms = (idle_ms * 2).min(16);
        }
    })();
    if let Some(o) = &mut observer {
        if !upstream.eof {
            o.capture.interrupt_response();
        }
        o.publish(true);
    }
    result
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn relay_tls_http(
    client_sock: TcpStream,
    upstream_sock: TcpStream,
    peer: Option<SocketAddr>,
    flow: Option<flows::Guard>,
    decision: &config::Decision,
    host: &str,
    port: u16,
    inbound_stop: Option<&AtomicBool>,
) -> io::Result<()> {
    // A settings change between the route decision and the handshake must not
    // turn a newly excluded tunnel into a TLS endpoint.
    let Some(policy) = capture_policy(host) else {
        return proxy::tunnel_with_peer(
            client_sock,
            upstream_sock,
            peer,
            flow,
            decision,
            (host, port),
            inbound_stop,
        );
    };
    let _open = proxy::OpenConnection::new();
    let meter = outbounds::Meter::open(decision);
    let out = meter.handle();
    let live = peer
        .or_else(|| client_sock.peer_addr().ok())
        .map(|src| connections::Live::tcp_target(src, host, port, client_sock.try_clone().ok()));
    if let Some(live) = &live {
        live.set_route(decision, flow.as_ref());
        if let Ok(dup) = upstream_sock.try_clone() {
            live.attach_socket(dup);
        }
    }
    let counters = live
        .as_ref()
        .map(|l| Arc::clone(&l.counters))
        .unwrap_or_default();

    let result = (|| {
        let server_cfg = server_config_for(host).map_err(|e| ("mitm_ca", io::Error::other(e)))?;
        let server_name =
            ServerName::try_from(host.trim_end_matches('.').to_owned()).map_err(|_| {
                (
                    "mitm_upstream_tls",
                    io::Error::new(io::ErrorKind::InvalidInput, "无效的 TLS 主机名"),
                )
            })?;
        let client = ServerConnection::new(server_cfg)
            .map_err(|e| ("mitm_client_tls", io::Error::other(e)))?;
        let upstream = ClientConnection::new(Arc::clone(upstream_client_config()), server_name)
            .map_err(|e| ("mitm_upstream_tls", io::Error::other(e)))?;
        let mut epoch = policy.0;
        pump(
            Endpoint::new(client_sock, Connection::Server(client), "mitm_client_tls")?,
            Endpoint::new(
                upstream_sock,
                Connection::Client(upstream),
                "mitm_upstream_tls",
            )?,
            flow.as_ref().and_then(|f| Observer::new(f, host, policy)),
            || {
                if crate::runtime::stopping()
                    || inbound_stop.is_some_and(|s| s.load(Ordering::Acquire))
                    || live.as_ref().is_some_and(|l| l.closed())
                {
                    return Ok(true);
                }
                if policy_epoch() != epoch {
                    // TLS termination cannot be converted to a transparent tunnel mid-stream.
                    // Stop revoked sessions; a reconnect will use the updated policy.
                    let Some(next) = capture_policy(host) else {
                        return Err((
                            "mitm_policy",
                            io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "解密授权已撤销，连接已关闭",
                            ),
                        ));
                    };
                    epoch = next.0;
                }
                Ok(false)
            },
            |upload, n| {
                if upload {
                    state::add_upload(n);
                    counters.upload.fetch_add(n, Ordering::Relaxed);
                    out.upload(n);
                } else {
                    state::add_download(n);
                    counters.download.fetch_add(n, Ordering::Relaxed);
                    out.download(n);
                }
            },
        )
    })();
    if let Err((stage, error)) = result {
        if stage == "mitm_upstream_tls" {
            outbounds::record_error(decision);
        }
        if let Some(flow) = flow {
            flow.fail(stage, error.to_string());
        }
        return Err(error);
    }
    Ok(())
}
