//! Local interface enumeration only; never opens a connection or changes routes.
use serde::Serialize;
use std::{
    io,
    net::{IpAddr, Ipv4Addr},
};

#[derive(Clone, Serialize)]
pub struct Address {
    pub interface: String,
    pub address: Ipv4Addr,
}

#[derive(Clone, Debug)]
struct SubnetEntry {
    interface: String,
    address: Ipv4Addr,
    prefix_len: u8,
    if_index: u32,
}

/// True for RFC1918 private, link-local, CGNAT/mesh (`100.64/10`), and IPv6 ULA / link-local
/// destinations (excluding loopback, unspecified, and multicast).
pub fn is_lan_ip(ip: IpAddr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_link_local()
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6.to_ipv4_mapped().is_some_and(|v4| is_lan_ip(IpAddr::V4(v4)))
        }
    }
}

/// Finds the active non-tunnel physical interface whose directly connected IPv4 subnet
/// contains `ip` (longest prefix match), returning `(interface_name, if_index)`.
pub fn interface_for_ip(ip: IpAddr) -> Option<(String, u32)> {
    let target = match ip {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(v6) => v6.to_ipv4_mapped()?,
    };
    if target.is_loopback() || target.is_unspecified() {
        return None;
    }
    let entries = enumerate_subnets().ok()?;
    let target_u32 = u32::from(target);
    let mut best: Option<(u8, String, u32)> = None;
    for entry in entries {
        if !(1..=32).contains(&entry.prefix_len) {
            continue;
        }
        let mask = if entry.prefix_len == 32 {
            u32::MAX
        } else {
            !0u32 << (32 - entry.prefix_len)
        };
        if (u32::from(entry.address) & mask) == (target_u32 & mask) {
            if best.as_ref().map_or(true, |(best_plen, _, _)| entry.prefix_len > *best_plen) {
                best = Some((entry.prefix_len, entry.interface, entry.if_index));
            }
        }
    }
    best.map(|(_, iface, idx)| (iface, idx))
}

pub fn addresses() -> io::Result<Vec<Address>> {
    let mut addresses: Vec<Address> = enumerate_subnets()?
        .into_iter()
        .map(|entry| Address {
            interface: entry.interface,
            address: entry.address,
        })
        .collect();
    addresses.retain(|entry| entry.address.is_private());
    addresses.sort_by_key(|entry| (entry.address, entry.interface.clone()));
    addresses.dedup_by_key(|entry| entry.address);
    Ok(addresses)
}

pub fn default_gateway_v4() -> Option<(String, Ipv4Addr)> {
    #[cfg(windows)]
    {
        windows_default_gateway_v4()
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let snap = crate::network::snapshot(false).ok()?;
        let route = snap.routes.ipv4?;
        let gw: Ipv4Addr = route.gateway.parse().ok()?;
        Some((route.interface, gw))
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

#[cfg(windows)]
fn windows_default_gateway_v4() -> Option<(String, Ipv4Addr)> {
    use windows_sys::Win32::{
        Foundation::ERROR_BUFFER_OVERFLOW,
        NetworkManagement::{
            IpHelper::{
                GetAdaptersAddresses, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST,
                GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, IF_TYPE_TUNNEL,
                IP_ADAPTER_ADDRESSES_LH,
            },
            Ndis::IfOperStatusUp,
        },
        Networking::WinSock::{AF_INET, SOCKADDR_IN},
    };
    let mut size = 16384u32;
    let mut buffer = vec![0u64; size as usize / 8];
    for _ in 0..3 {
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_INET as u32,
                GAA_FLAG_INCLUDE_GATEWAYS
                    | GAA_FLAG_SKIP_ANYCAST
                    | GAA_FLAG_SKIP_MULTICAST
                    | GAA_FLAG_SKIP_DNS_SERVER,
                std::ptr::null(),
                buffer.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if rc == ERROR_BUFFER_OVERFLOW {
            buffer.resize(size as usize / 8 + 1, 0);
            continue;
        }
        if rc != 0 {
            return None;
        }
        let mut best: Option<(u32, String, Ipv4Addr)> = None;
        let mut current = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !current.is_null() {
            let adapter = unsafe { &*current };
            let name = wide(adapter.FriendlyName);
            let desc = wide(adapter.Description).to_ascii_lowercase();
            let tunnel = adapter.IfType == IF_TYPE_TUNNEL
                || name.eq_ignore_ascii_case("LemonVPN")
                || desc.contains("wintun");
            if adapter.OperStatus == IfOperStatusUp
                && !tunnel
                && adapter.PhysicalAddressLength > 0
                && !adapter.FirstGatewayAddress.is_null()
            {
                let gw_entry = unsafe { &*adapter.FirstGatewayAddress };
                let sock = gw_entry.Address;
                if !sock.lpSockaddr.is_null()
                    && sock.iSockaddrLength as usize >= std::mem::size_of::<SOCKADDR_IN>()
                    && unsafe { (*sock.lpSockaddr).sa_family } == AF_INET
                {
                    let addr = unsafe { &*sock.lpSockaddr.cast::<SOCKADDR_IN>() };
                    let ip = Ipv4Addr::from(unsafe { addr.sin_addr.S_un.S_addr }.to_ne_bytes());
                    if !ip.is_unspecified()
                        && best
                            .as_ref()
                            .map_or(true, |(metric, _, _)| adapter.Ipv4Metric < *metric)
                    {
                        best = Some((adapter.Ipv4Metric, name, ip));
                    }
                }
            }
            current = adapter.Next;
        }
        return best.map(|(_, name, ip)| (name, ip));
    }
    None
}

#[cfg(windows)]
fn enumerate_subnets() -> io::Result<Vec<SubnetEntry>> {
    use windows_sys::Win32::{
        Foundation::ERROR_BUFFER_OVERFLOW,
        NetworkManagement::{
            IpHelper::{
                GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
                GAA_FLAG_SKIP_MULTICAST, IF_TYPE_TUNNEL, IP_ADAPTER_ADDRESSES_LH,
            },
            Ndis::IfOperStatusUp,
        },
        Networking::WinSock::{AF_INET, SOCKADDR_IN},
    };
    let mut size = 16384u32;
    let mut buffer = vec![0u64; size as usize / 8];
    for _ in 0..3 {
        let result = unsafe {
            GetAdaptersAddresses(
                AF_INET as u32,
                GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                std::ptr::null(),
                buffer.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if result == ERROR_BUFFER_OVERFLOW {
            buffer.resize(size as usize / 8 + 1, 0);
            continue;
        }
        if result != 0 {
            return Err(io::Error::from_raw_os_error(result as i32));
        }
        let mut output = Vec::new();
        let mut current = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !current.is_null() {
            let adapter = unsafe { &*current };
            let name = wide(adapter.FriendlyName);
            let tunnel = adapter.IfType == IF_TYPE_TUNNEL
                || name.eq_ignore_ascii_case("LemonVPN")
                || wide(adapter.Description)
                    .to_ascii_lowercase()
                    .contains("wintun");
            let if_index = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
            if adapter.OperStatus == IfOperStatusUp && !tunnel {
                let mut unicast = adapter.FirstUnicastAddress;
                while !unicast.is_null() {
                    let entry = unsafe { &*unicast };
                    let socket = entry.Address;
                    if !socket.lpSockaddr.is_null()
                        && socket.iSockaddrLength as usize >= std::mem::size_of::<SOCKADDR_IN>()
                        && unsafe { (*socket.lpSockaddr).sa_family } == AF_INET
                    {
                        let address = unsafe { &*socket.lpSockaddr.cast::<SOCKADDR_IN>() };
                        let ip =
                            Ipv4Addr::from(unsafe { address.sin_addr.S_un.S_addr }.to_ne_bytes());
                        let prefix_len = if entry.OnLinkPrefixLength <= 32 && entry.OnLinkPrefixLength > 0 {
                            entry.OnLinkPrefixLength
                        } else {
                            24
                        };
                        output.push(SubnetEntry {
                            interface: name.clone(),
                            address: ip,
                            prefix_len,
                            if_index,
                        });
                    }
                    unicast = entry.Next;
                }
            }
            current = adapter.Next;
        }
        return Ok(output);
    }
    Err(io::Error::other("无法读取局域网网卡地址"))
}

#[cfg(windows)]
fn wide(pointer: *const u16) -> String {
    if pointer.is_null() {
        return String::new();
    }
    let mut len = 0;
    while unsafe { *pointer.add(len) } != 0 {
        len += 1;
    }
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(pointer, len) })
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn enumerate_subnets() -> io::Result<Vec<SubnetEntry>> {
    let mut head = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    struct List(*mut libc::ifaddrs);
    impl Drop for List {
        fn drop(&mut self) {
            unsafe {
                libc::freeifaddrs(self.0);
            }
        }
    }
    let _list = List(head);
    let mut output = Vec::new();
    let mut current = head;
    while !current.is_null() {
        let entry = unsafe { &*current };
        let skip = (libc::IFF_LOOPBACK | libc::IFF_POINTOPOINT) as u32;
        if entry.ifa_flags & libc::IFF_UP as u32 != 0
            && entry.ifa_flags & skip == 0
            && !entry.ifa_addr.is_null()
            && !entry.ifa_name.is_null()
            && unsafe { (*entry.ifa_addr).sa_family as i32 } == libc::AF_INET
        {
            let name = unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) }
                .to_string_lossy()
                .into_owned();
            let lower = name.to_ascii_lowercase();
            if !lower.starts_with("tun")
                && !lower.starts_with("utun")
                && !name.eq_ignore_ascii_case("LemonVPN")
            {
                let address = unsafe { &*entry.ifa_addr.cast::<libc::sockaddr_in>() };
                let ip = Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes());
                let prefix_len = if !entry.ifa_netmask.is_null()
                    && unsafe { (*entry.ifa_netmask).sa_family as i32 } == libc::AF_INET
                {
                    let nm = unsafe { &*entry.ifa_netmask.cast::<libc::sockaddr_in>() };
                    let mask_ip = Ipv4Addr::from(nm.sin_addr.s_addr.to_ne_bytes());
                    u32::from(mask_ip).leading_ones() as u8
                } else {
                    24
                };
                let if_index = unsafe { libc::if_nametoindex(entry.ifa_name) };
                output.push(SubnetEntry {
                    interface: name,
                    address: ip,
                    prefix_len,
                    if_index,
                });
            }
        }
        current = entry.ifa_next;
    }
    Ok(output)
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
fn enumerate_subnets() -> io::Result<Vec<SubnetEntry>> {
    Ok(Vec::new())
}
