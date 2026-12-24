//! SOCKS5 CONNECT and bounded, cancellable UDP associations.

use std::io::{self, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use crate::config;
use crate::flows;
use crate::logs;
use crate::proxy;

pub const VERSION: u8 = 0x05;

const METHOD_NO_AUTH: u8 = 0x00;
const METHOD_NONE_ACCEPTABLE: u8 = 0xff;

const CMD_CONNECT: u8 = 0x01;
const REP_SUCCEEDED: u8 = 0x00;
const REP_GENERAL_FAILURE: u8 = 0x01;
const REP_CONNECTION_NOT_ALLOWED: u8 = 0x02;
const REP_COMMAND_NOT_SUPPORTED: u8 = 0x07;
const REP_ADDRESS_TYPE_NOT_SUPPORTED: u8 = 0x08;

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

// A loopback bridge socket can also carry traffic from another device.
// Never use the router's loopback address as proof of the original sender.
fn local_inspection_allowed(
    lan: bool,
    bridged: bool,
    source: Option<SocketAddr>,
    has_local_process: bool,
) -> bool {
    if lan || !bridged {
        return !lan;
    }
    match source.map(|addr| addr.ip()) {
        Some(ip) if ip.is_loopback() => true,
        Some(ip) if crate::platform::process::is_fake_ip(ip) => has_local_process,
        Some(std::net::IpAddr::V4(ip)) => flows::cached_local_ipv4s().contains(&ip),
        Some(std::net::IpAddr::V6(_)) => false,
        None => has_local_process,
    }
}

pub fn handle(client: TcpStream) -> io::Result<()> {
    handle_inner(client, false, None, None)
}
pub(crate) fn handle_lan(
    client: TcpStream,
    auth: Option<&crate::lan::Credentials>,
    stop: &std::sync::atomic::AtomicBool,
) -> io::Result<()> {
    handle_inner(client, true, auth, Some(stop))
}
fn handle_inner(
    mut client: TcpStream,
    lan: bool,
    auth: Option<&crate::lan::Credentials>,
    stop: Option<&std::sync::atomic::AtomicBool>,
) -> io::Result<()> {
    // A suspended datapath refuses new tunnels before the greeting; the API
    let Some(_permit)=crate::admission::proxy() else {return Ok(())};
    // stays reachable so resume can still arrive on the same listener.
    if crate::control::suspended() {
        return Ok(());
    }
    let mut greeting = [0u8; 2];
    proxy::read_handshake(&mut client, &mut greeting)?;
    if greeting[0] != VERSION {
        return Err(invalid("SOCKS 版本不是 5"));
    }

    let mut methods = vec![0u8; greeting[1] as usize];
    proxy::read_handshake(&mut client, &mut methods)?;
    let mut bridged = false;
    let mut process = None;
    if lan && auth.is_some() && !methods.contains(&2) {
        client.write_all(&[VERSION, METHOD_NONE_ACCEPTABLE])?;
        return Ok(());
    }
    if (lan && auth.is_some())
        || (!lan && methods.contains(&2) && !crate::compat::router_password().is_empty())
    {
        client.write_all(&[VERSION, 2])?;
        let mut head = [0; 2];
        proxy::read_handshake(&mut client, &mut head)?;
        if head[0] != 1 {
            return Err(invalid("SOCKS 认证版本无效"));
        }
        let mut username = vec![0; head[1] as usize];
        proxy::read_handshake(&mut client, &mut username)?;
        let mut length = [0];
        proxy::read_handshake(&mut client, &mut length)?;
        let mut password = vec![0; length[0] as usize];
        proxy::read_handshake(&mut client, &mut password)?;
        let accepted = if lan {
            auth.is_some_and(|auth| auth.matches(&username, &password))
        } else {
            crate::compat::bridge_process(&username).is_some()
                && password == crate::compat::router_password().as_bytes()
        };
        if !accepted {
            client.write_all(&[1, 1])?;
            return Ok(());
        }
        bridged = !lan;
        if !lan {
            process = crate::compat::bridge_process(&username).flatten();
        }
        client.write_all(&[1, 0])?;
    } else if !methods.contains(&METHOD_NO_AUTH) {
        client.write_all(&[VERSION, METHOD_NONE_ACCEPTABLE])?;
        return Ok(());
    } else {
        client.write_all(&[VERSION, METHOD_NO_AUTH])?;
    }

    let mut request = [0u8; 4];
    proxy::read_handshake(&mut client, &mut request)?;
    if request[0] != VERSION {
        return Err(invalid("SOCKS 请求版本不是 5"));
    }
    if request[1] != CMD_CONNECT && request[1] != 3 {
        // Consume the rest of the request before closing: Windows resets a
        // socket that is closed with unread data, which can discard the reply.
        let _ = read_address(&mut client, request[3]);
        let mut port_bytes = [0u8; 2];
        let _ = proxy::read_handshake(&mut client, &mut port_bytes);
        return reply(&mut client, REP_COMMAND_NOT_SUPPORTED);
    }

    let Some((host, is_domain)) = read_address(&mut client, request[3])? else {
        return reply(&mut client, REP_ADDRESS_TYPE_NOT_SUPPORTED);
    };

    let mut port_bytes = [0u8; 2];
    proxy::read_handshake(&mut client, &mut port_bytes)?;
    let port = u16::from_be_bytes(port_bytes);

    // The client may have finished authentication before the pause and
    // submitted this tunnel request afterwards.
    if crate::control::suspended() {
        return reply(&mut client, REP_CONNECTION_NOT_ALLOWED);
    }
    if request[1] == 3 {
        return udp_associate(client, process, bridged, lan, port, stop);
    }

    let raw_peer = client.peer_addr().ok();
    let (tun_src, tun_proc, unambiguous) = if bridged {
        crate::compat::resolve_tun_client(&host, port, "tcp")
    } else {
        (None, None, true)
    };
    if process.is_none() {
        process = tun_proc;
    }
    let inspect = unambiguous && local_inspection_allowed(lan, bridged, tun_src, process.is_some());
    let peer = tun_src.or(raw_peer);
    let decide_started = Instant::now();
    let decision = config::decide_connection_for(&host, port, peer, "tcp", process, bridged);
    let decision_ms = decide_started.elapsed().as_millis() as u64;
    let domain = is_domain.then_some(host.as_str());
    let domain_source = domain.map(|_| "explicit");
    let via_tag = if bridged { "tun" } else { "socks5" };
    if decision.blocked() {
        if let Some(peer) = peer {
            flows::blocked_with(
                peer,
                &host,
                port,
                domain,
                domain_source,
                &decision,
                via_tag,
                None,
                Some(decision_ms),
            );
        }
        return reply(&mut client, REP_CONNECTION_NOT_ALLOWED);
    }
    let flow = peer.map(|peer| {
        let guard = flows::begin(peer, &host, port, domain, domain_source, &decision);
        guard.set_inbound(via_tag, None, Some(decision_ms));
        if !inspect {
            guard.mark_lan();
        }
        guard
    });

    let dial_started = Instant::now();
    match proxy::connect_inbound(&decision, &host, port, lan) {
        Ok(upstream) => {
            if let Some(flow) = &flow {
                let direct_peer = matches!(decision.target, config::Target::Direct)
                    .then(|| upstream.peer_addr().ok())
                    .flatten();
                flow.record_dial(dial_started.elapsed().as_millis() as u64, direct_peer);
            }
            if crate::control::suspended() {
                if let Some(flow) = flow {
                    flow.finish("blocked");
                }
                return reply(&mut client, REP_CONNECTION_NOT_ALLOWED);
            }
            logs::info(
                "engine::tunnel",
                "Tunnel established.",
                Some(logs::fields(&[("via", via_tag)])),
            );
            reply(&mut client, REP_SUCCEEDED)?;
            if inspect && port == 443 && domain.is_some() && crate::mitm::should_intercept(&host) {
                return crate::mitm::relay_tls_http(client, upstream, peer, flow, &decision, &host, port, stop);
            }
            if inspect && port != 443 && port != 8443 {
                let req_tap = flow.as_ref().and_then(|f| f.request_tap(&host, port));
                let res_tap = flow.as_ref().and_then(|f| f.response_tap());
                return proxy::tunnel_with_peer_and_taps(
                    client,
                    upstream,
                    peer,
                    flow,
                    &decision,
                    (&host, port),
                    stop,
                    req_tap,
                    res_tap,
                );
            }
            proxy::tunnel_with_peer(client, upstream, peer, flow, &decision, (&host, port), stop)
        }
        Err(err) => {
            if let Some(flow) = flow {
                flow.fail("dial", err.to_string());
            }
            let kind = format!("{:?}", err.kind());
            let target_addr = crate::connections::target_address(&host, port);
            let err_msg = err.to_string();
            logs::warn(
                "engine::tunnel",
                "Tunnel dial failed.",
                Some(logs::fields(&[
                    ("via", "socks5"),
                    ("kind", &kind),
                    ("outbound", &decision.outbound),
                    ("target", &target_addr),
                    ("error", &err_msg),
                ])),
            );
            eprintln!("lemonvpn-engine-stub: socks5 connect {host}:{port} 失败: {err}");
            reply(&mut client, REP_GENERAL_FAILURE)
        }
    }
}

struct UdpFlow {
    local: bool,
    live: crate::connections::Live,
    relay: crate::compat::Datagram,
    last: Instant,
    meter: crate::outbounds::Meter,
    _flow: crate::flows::Guard,
}
enum AssociationSocket { Local(UdpSocket), Lan(crate::lan_udp::Association) }
impl AssociationSocket {
    fn local_addr(&self)->io::Result<SocketAddr>{match self{Self::Local(s)=>s.local_addr(),Self::Lan(s)=>s.local_addr()}}
    fn recv_from(&self,b:&mut[u8])->io::Result<(usize,SocketAddr)>{match self{Self::Local(s)=>s.recv_from(b),Self::Lan(s)=>s.recv_from(b)}}
    fn send_to(&self,b:&[u8],to:SocketAddr)->io::Result<usize>{match self{Self::Local(s)=>s.send_to(b,to),Self::Lan(s)=>s.send_to(b,to)}}
}
impl Drop for UdpFlow {
    fn drop(&mut self) {
        crate::state::connection_closed();
    }
}

fn udp_associate(
    mut client: TcpStream,
    process: Option<crate::platform::process::ProcessInfo>,
    bridged: bool,
    lan: bool,
    requested_port: u16,
    stop: Option<&std::sync::atomic::AtomicBool>,
) -> io::Result<()> {
    if !crate::compat::available() {
        return reply(&mut client, REP_COMMAND_NOT_SUPPORTED);
    }
    let peer = client.peer_addr()?;
    let socket = if lan {
        crate::lan_udp::Association::open(SocketAddr::new(peer.ip(), requested_port))
            .map(AssociationSocket::Lan)
    } else {
        UdpSocket::bind(SocketAddr::new(client.local_addr()?.ip(), 0)).and_then(|socket| {
            socket.set_nonblocking(true)?;
            Ok(AssociationSocket::Local(socket))
        })
    };
    let socket = match socket {
        Ok(socket) => socket,
        Err(error) => {
            reply(&mut client, REP_GENERAL_FAILURE)?;
            return Err(error);
        }
    };
    let mut address = socket.local_addr()?;
    if address.ip().is_unspecified()
        && (!lan || std::env::var("LEMONVPN_LAN_UDP_USE_TCP_HOST").as_deref() != Ok("1"))
    {
        address.set_ip(client.local_addr()?.ip());
    }
    let mut response = vec![5, 0, 0];
    crate::compat::write_address(&mut response, &address.ip().to_string(), address.port())?;
    if crate::control::suspended() {
        return reply(&mut client, REP_CONNECTION_NOT_ALLOWED);
    }
    client.write_all(&response)?;
    client.set_nonblocking(true)?;
    let mut recipient: Option<SocketAddr> = None;
    let mut flows: HashMap<(String, u16), UdpFlow> = HashMap::new();
    let mut bytes = vec![0; 65535];
    while !crate::runtime::stopping() && !crate::control::suspended() && !stop.is_some_and(|s|s.load(std::sync::atomic::Ordering::SeqCst)) {
        let mut peek = [0];
        match client.peek(&mut peek) {
            Ok(0) => break,
            Ok(_) => break,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(_) => break,
        }
        for _ in 0..32 {
            let (length, from) = match socket.recv_from(&mut bytes) {
                Ok(v) => v,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            };
            if from.ip() != peer.ip() || recipient.is_some_and(|r| r != from) {
                continue;
            }
            let Ok((host, port, offset)) = crate::compat::parse_datagram(&bytes[..length]) else {
                continue;
            };
            if port == 0 {
                continue;
            }
            recipient.get_or_insert(from);
            let key = (host.clone(), port);
            // Retire the old relay before handling this packet so a hot change
            // does not consume the first datagram with an already closed path.
            if flows.get(&key).is_some_and(|flow| flow.live.closed()) {
                flows.remove(&key);
            }
            // Matching a TUN source claims a connection. Reuse that decision
            // for the whole association, including the UDP policy check.
            let block_quic = !lan && port == 443 && crate::mitm::should_block_quic(&host);
            if block_quic && flows.get(&key).is_some_and(|flow| flow.local) {
                continue;
            }
            let mut sent = false;
            for attempt in 0..2 {
                if !flows.contains_key(&key) {
                    if flows.len() >= 128 {
                        break;
                    }
                    let (tun_src, tun_proc, unambiguous) = if bridged {
                        crate::compat::resolve_tun_client(&host, port, "udp")
                    } else {
                        (None, None, true)
                    };
                    let effective_from = tun_src.unwrap_or(from);
                    let effective_proc = process.clone().or(tun_proc);
                    let local = unambiguous
                        && local_inspection_allowed(lan, bridged, tun_src, effective_proc.is_some());
                    if local && block_quic {
                        break;
                    }
                    let via_udp = if bridged { "tun-udp" } else { "socks5-udp" };
                    let decide_started = Instant::now();
                    let decision = config::decide_connection_for(
                        &host,
                        port,
                        Some(effective_from),
                        "udp",
                        effective_proc,
                        bridged,
                    );
                    let decision_ms = decide_started.elapsed().as_millis() as u64;
                    if decision.blocked() {
                        flows::blocked_udp(effective_from, &host, port, &decision);
                        break;
                    }
                    let target = if lan {
                        match crate::proxy::lan_datagram_target(&decision, &host) { Ok(host)=>host, Err(_)=>break }
                    } else { host.clone() };
                    let dial_started = Instant::now();
                    let relay = match crate::compat::Datagram::open(&decision, &target, port) {
                        Ok(r) => r,
                        Err(err) => {
                            let failed_flow = flows::begin_udp(effective_from, &host, port, &decision);
                            failed_flow.set_inbound(via_udp, None, Some(decision_ms));
                            if !local {
                                failed_flow.mark_lan();
                            }
                            failed_flow.fail("dial", err.to_string());
                            crate::outbounds::record_error(&decision);
                            break;
                        }
                    };
                    let flow = flows::begin_udp(effective_from, &host, port, &decision);
                    flow.set_inbound(via_udp, None, Some(decision_ms));
                    if !local {
                        flow.mark_lan();
                    }
                    flow.record_dial(dial_started.elapsed().as_millis() as u64, None);
                    let meter = crate::outbounds::Meter::open(&decision);
                    crate::state::connection_opened();
                    let live = crate::connections::Live::udp(effective_from, &host, port);
                    live.set_route(&decision, Some(&flow));
                    flows.insert(
                        key.clone(),
                        UdpFlow {
                            local,
                            live,
                            relay,
                            last: Instant::now(),
                            meter,
                            _flow: flow,
                        },
                    );
                }
                let flow = flows.get_mut(&key).unwrap();
                if flow.live.closed() {
                    flows.remove(&key);
                    continue;
                }
                match flow.relay.send(&bytes[offset..length]) {
                    Ok(()) => {
                        let n = (length - offset) as u64;
                        crate::state::add_upload(n);
                        flow.live
                            .counters
                            .upload
                            .fetch_add(n, std::sync::atomic::Ordering::Relaxed);
                        flow.meter.handle().upload(n);
                        flow.last = Instant::now();
                        sent = true;
                        break;
                    }
                    Err(err) if err.kind() == io::ErrorKind::ConnectionAborted && attempt == 0 => {
                        // Normal idle UDP association expiration: reopen transparently once.
                        flows.remove(&key);
                    }
                    Err(_) => {
                        flows.remove(&key);
                        break;
                    }
                }
            }
            let _ = sent;
        }
        if let Some(recipient) = recipient {
            for flow in flows.values_mut() {
                if flow.live.closed() {
                    continue;
                }
                for _ in 0..8 {
                    match flow.relay.recv(&mut bytes) {
                        Ok((length, host, port)) => {
                            let mut packet = vec![0, 0, 0];
                            if crate::compat::write_address(&mut packet, &host, port).is_err() {
                                continue;
                            }
                            packet.extend_from_slice(&bytes[..length]);
                            if !flow.live.closed() && socket.send_to(&packet, recipient).is_ok() {
                                crate::state::add_download(length as u64);
                                flow.live
                                    .counters
                                    .download
                                    .fetch_add(length as u64, std::sync::atomic::Ordering::Relaxed);
                                flow.meter.handle().download(length as u64);
                                flow.last = Instant::now();
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(_) => break,
                    }
                }
            }
        }
        flows.retain(|_, flow| {
            !flow.live.closed() && flow.last.elapsed() < Duration::from_secs(120)
        });
        std::thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}

/// Returns the target host and whether the client sent it as a domain name.
fn read_address(client: &mut TcpStream, atyp: u8) -> io::Result<Option<(String, bool)>> {
    match atyp {
        ATYP_IPV4 => {
            let mut raw = [0u8; 4];
            proxy::read_handshake(client, &mut raw)?;
            Ok(Some((Ipv4Addr::from(raw).to_string(), false)))
        }
        ATYP_IPV6 => {
            let mut raw = [0u8; 16];
            proxy::read_handshake(client, &mut raw)?;
            Ok(Some((Ipv6Addr::from(raw).to_string(), false)))
        }
        ATYP_DOMAIN => {
            let mut length = [0u8; 1];
            proxy::read_handshake(client, &mut length)?;
            if length[0] == 0 {
                return Ok(None);
            }
            let mut raw = vec![0u8; length[0] as usize];
            proxy::read_handshake(client, &mut raw)?;
            Ok(Some((String::from_utf8_lossy(&raw).into_owned(), true)))
        }
        _ => Ok(None),
    }
}

fn reply(client: &mut TcpStream, code: u8) -> io::Result<()> {
    client.write_all(&[VERSION, code, 0x00, ATYP_IPV4, 0, 0, 0, 0, 0, 0])?;
    client.flush()
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::local_inspection_allowed;

    #[test]
    fn shared_or_unattributed_bridged_connections_are_not_local() {
        let loopback = Some(([127, 0, 0, 1], 12000).into());
        assert!(!local_inspection_allowed(true, false, loopback, true));
        assert!(!local_inspection_allowed(true, true, loopback, true));
        assert!(!local_inspection_allowed(false, true, None, false));
        assert!(local_inspection_allowed(false, false, None, false));
        assert!(local_inspection_allowed(false, true, loopback, false));
    }
}
