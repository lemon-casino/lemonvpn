//! Read the host's DNS servers; never changes adapter or resolver settings.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
use std::net::{Ipv6Addr, SocketAddrV6};
use std::{
    net::SocketAddr,
    sync::Mutex,
    time::{Duration, Instant},
};

struct ResolverSnapshot {
    read_at: Instant,
    revision: u64,
    servers: Vec<SocketAddr>,
}

static CACHE: Mutex<Option<ResolverSnapshot>> = Mutex::new(None);

pub fn snapshot() -> (u64, Vec<SocketAddr>) {
    let mut cache = CACHE.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(snapshot) = cache.as_ref() {
        if snapshot.read_at.elapsed() < Duration::from_secs(5) {
            return (snapshot.revision, snapshot.servers.clone());
        }
    }
    let mut servers = read();
    let mut seen = std::collections::HashSet::new();
    servers.retain(|server| seen.insert(*server));
    let revision = cache.as_ref().map_or(0, |previous| {
        previous.revision.wrapping_add(u64::from(previous.servers != servers))
    });
    *cache = Some(ResolverSnapshot { read_at: Instant::now(), revision, servers: servers.clone() });
    (revision, servers)
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn ipv6_server(ip: Ipv6Addr, scope_id: u32) -> Option<SocketAddr> {
    if ip.is_unicast_link_local() && scope_id == 0 {
        return None;
    }
    Some(SocketAddrV6::new(ip, 53, 0, scope_id).into())
}

#[cfg(windows)]
fn read() -> Vec<SocketAddr> {
    use windows_sys::Win32::{
        NetworkManagement::{IpHelper::*, Ndis::IfOperStatusUp},
        Networking::WinSock::*,
    };
    let mut result = Vec::new();
    let mut size = 16 * 1024u32;
    let mut bytes = vec![0u64; size as usize / 8];
    for _ in 0..3 {
        let code = unsafe {
            GetAdaptersAddresses(
                0,
                GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
                std::ptr::null(),
                bytes.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if code == 111 {
            bytes.resize(size as usize / 8 + 1, 0);
            continue;
        }
        if code != 0 {
            return result;
        }
        let mut ptr = bytes.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !ptr.is_null() {
            let adapter = unsafe { &*ptr };
            if adapter.OperStatus == IfOperStatusUp
                && adapter.IfType != IF_TYPE_TUNNEL
                && adapter.PhysicalAddressLength > 0
            {
                let mut server = adapter.FirstDnsServerAddress;
                while !server.is_null() {
                    let row = unsafe { &*server };
                    let addr = row.Address.lpSockaddr;
                    if !addr.is_null() {
                        unsafe {
                            match (*addr).sa_family {
                                AF_INET => {
                                    let a = &*addr.cast::<SOCKADDR_IN>();
                                    let ip = std::net::Ipv4Addr::from(
                                        a.sin_addr.S_un.S_addr.to_ne_bytes(),
                                    );
                                    result.push(SocketAddr::from((ip, 53)));
                                }
                                AF_INET6 => {
                                    let a = &*addr.cast::<SOCKADDR_IN6>();
                                    let ip = Ipv6Addr::from(a.sin6_addr.u.Byte);
                                    let mut scope_id = a.Anonymous.sin6_scope_id;
                                    if ip.is_unicast_link_local() && scope_id == 0 {
                                        scope_id = adapter.Ipv6IfIndex;
                                    }
                                    result.extend(ipv6_server(ip, scope_id));
                                }
                                _ => {}
                            }
                        }
                    }
                    server = row.Next;
                }
            }
            ptr = adapter.Next;
        }
        break;
    }
    result
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn parse_nameserver(value: &str, interface: u32) -> Option<SocketAddr> {
    if let Some((address, zone)) = value.split_once('%') {
        let ip = address.parse::<Ipv6Addr>().ok()?;
        let scope_id = if let Ok(index) = zone.parse::<u32>() {
            index
        } else {
            let name = std::ffi::CString::new(zone).ok()?;
            unsafe { libc::if_nametoindex(name.as_ptr()) }
        };
        if scope_id == 0 {
            return None;
        }
        return ipv6_server(ip, scope_id);
    }
    match value.parse::<std::net::IpAddr>().ok()? {
        std::net::IpAddr::V4(ip) => Some(SocketAddr::from((ip, 53))),
        std::net::IpAddr::V6(ip) => {
            let scope_id = if ip.is_unicast_link_local() {
                interface
            } else {
                0
            };
            ipv6_server(ip, scope_id)
        }
    }
}

#[cfg(target_os = "linux")]
fn read() -> Vec<SocketAddr> {
    std::fs::read_to_string("/etc/resolv.conf")
        .unwrap_or_default()
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            if fields.next()? != "nameserver" {
                return None;
            }
            parse_nameserver(fields.next()?, 0)
        })
        .collect()
}
#[cfg(target_os = "macos")]
fn read() -> Vec<SocketAddr> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    let Ok(mut child) = Command::new("/usr/sbin/scutil")
        .arg("--dns")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return vec![];
    };
    let output = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(stdout) = output {
            let _ = stdout.take(128 * 1024).read_to_end(&mut bytes);
        }
        bytes
    });
    let deadline = Instant::now() + Duration::from_millis(500);
    while child.try_wait().ok().flatten().is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader.join();
            return vec![];
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let _ = child.wait();
    reader
        .join()
        .ok()
        .map(|output| {
            String::from_utf8_lossy(&output)
                .split("\nresolver #")
                .flat_map(|resolver| {
                    let interface = resolver
                        .lines()
                        .find_map(|line| {
                            let (key, value) = line.split_once(':')?;
                            if key.trim() != "if_index" {
                                return None;
                            }
                            value.split_whitespace().next()?.parse().ok()
                        })
                        .unwrap_or(0);
                    resolver.lines().filter_map(move |line| {
                        let (key, value) = line.split_once(':')?;
                        if !key.trim_start().starts_with("nameserver[") {
                            return None;
                        }
                        parse_nameserver(value.trim(), interface)
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn read() -> Vec<SocketAddr> {
    vec![]
}
