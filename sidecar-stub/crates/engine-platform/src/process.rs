//! Owner metadata for local proxy and TUN clients.
use std::net::{IpAddr, SocketAddr};

#[derive(Clone, Debug, Default)]
pub struct ProcessInfo {
    pub pid: Option<u32>,
    pub name: Option<String>,
    pub path: Option<String>,
}

impl ProcessInfo {
    pub fn selector(value: &str) -> Self {
        let path = value.contains(['/', '\\']).then(|| value.to_owned());
        let name = value.rsplit(['/', '\\']).next().map(str::to_owned);
        Self {
            pid: None,
            name,
            path,
        }
    }
    pub fn matches(&self, value: &str) -> bool {
        let observed = if value.contains(['/', '\\']) {
            self.path.as_deref()
        } else {
            self.name.as_deref()
        };
        observed.is_some_and(|observed| {
            if cfg!(windows) {
                observed
                    .replace('/', "\\")
                    .eq_ignore_ascii_case(&value.replace('/', "\\"))
            } else {
                observed == value
            }
        })
    }
}

pub fn is_internal_process_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "lemonvpn-kernel"
            | "lemonvpn-kernel.exe"
            | "lemonvpn-engine"
            | "lemonvpn-engine.exe"
            | "lemonvpn-engine-stub"
            | "lemonvpn-engine-stub.exe"
            | "lemonvpn-service"
            | "lemonvpn-service.exe"
    )
}

pub fn is_fake_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 198 && (o[1] == 18 || o[1] == 19)
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            (seg[0] & 0xffc0) == 0xfc00 || (seg[0] == 0xfdfe && seg[1] == 0xdcba)
        }
    }
}

pub fn owner(source: SocketAddr, network: &str) -> Option<ProcessInfo> {
    #[cfg(windows)]
    {
        native::owner(source, network)
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        posix::owner(source, network)
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = (source, network);
        None
    }
}

/// Best-effort attribution for TUN-bridged connections when the TUN kernel did not
/// supply process metadata directly (e.g. before a privileged TUN service binary update).
pub fn tun_owner(host: &str, port: u16, network: &str) -> Option<(Option<SocketAddr>, ProcessInfo)> {
    #[cfg(windows)]
    {
        native::tun_owner(host, port, network)
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        posix::tun_owner(host, port, network)
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = (host, port, network);
        None
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "process_posix.rs"]
mod posix;

#[cfg(windows)]
mod native {
    use super::*;
    use std::{
        collections::{HashMap, HashSet},
        net::{Ipv4Addr, Ipv6Addr},
        sync::{Mutex, OnceLock},
        time::{Duration, Instant},
    };
    use windows_sys::Win32::{
        Foundation::CloseHandle, NetworkManagement::IpHelper::*, System::Threading::*,
    };

    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    const INVALID_HANDLE: isize = -1;

    #[repr(C)]
    struct ProcessEntry32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; 260],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> isize;
        fn Process32FirstW(h_snapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(h_snapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
    }

    static SNAPSHOT_NAMES: OnceLock<Mutex<(Instant, HashMap<u32, String>)>> = OnceLock::new();
    static CLAIMED_TCP: OnceLock<Mutex<HashMap<(IpAddr, u16, IpAddr, u16), (u32, Instant)>>> =
        OnceLock::new();
    static SEEN_UDP: OnceLock<Mutex<HashMap<(IpAddr, u16), (u32, Instant)>>> = OnceLock::new();

    fn toolhelp_process_name(pid: u32) -> Option<String> {
        let mutex = SNAPSHOT_NAMES
            .get_or_init(|| Mutex::new((Instant::now() - Duration::from_secs(10), HashMap::new())));
        let mut guard = mutex.lock().unwrap_or_else(|p| p.into_inner());
        if guard.0.elapsed() >= Duration::from_secs(2) || !guard.1.contains_key(&pid) {
            if guard.0.elapsed() >= Duration::from_millis(250) {
                let mut map = HashMap::new();
                unsafe {
                    let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
                    if snap != 0 && snap != INVALID_HANDLE {
                        let mut entry: ProcessEntry32W = std::mem::zeroed();
                        entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
                        if Process32FirstW(snap, &mut entry) != 0 {
                            loop {
                                let nul = entry
                                    .sz_exe_file
                                    .iter()
                                    .position(|&c| c == 0)
                                    .unwrap_or(entry.sz_exe_file.len());
                                if nul > 0 {
                                    let name = String::from_utf16_lossy(&entry.sz_exe_file[..nul]);
                                    map.insert(entry.th32_process_id, name);
                                }
                                if Process32NextW(snap, &mut entry) == 0 {
                                    break;
                                }
                            }
                        }
                        CloseHandle(snap);
                    }
                }
                if !map.is_empty() {
                    *guard = (Instant::now(), map);
                }
            }
        }
        guard.1.get(&pid).cloned()
    }

    fn pid_info(pid: u32) -> Option<ProcessInfo> {
        if pid == std::process::id() {
            return None;
        }
        if pid == 0 || pid == 4 {
            return Some(ProcessInfo {
                pid: Some(pid),
                name: Some("System".to_owned()),
                path: Some("System".to_owned()),
            });
        }
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle != 0 {
                let mut buf = vec![0u16; 4096];
                let mut length = buf.len() as u32;
                let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut length);
                CloseHandle(handle);
                if ok != 0 && length > 0 {
                    let path = String::from_utf16_lossy(&buf[..length as usize]);
                    let mut info = ProcessInfo::selector(&path);
                    if info.name.as_deref().is_some_and(is_internal_process_name) {
                        return None;
                    }
                    info.pid = Some(pid);
                    return Some(info);
                }
            }
        }
        // Fallback for elevated or protected processes (e.g. svchost.exe, MsMpEng.exe)
        let exe_name = toolhelp_process_name(pid)?;
        if is_internal_process_name(&exe_name) {
            return None;
        }
        Some(ProcessInfo {
            pid: Some(pid),
            name: Some(exe_name),
            path: None,
        })
    }

    pub(super) fn owner(source: SocketAddr, network: &str) -> Option<ProcessInfo> {
        let family = if source.is_ipv4() { 2 } else { 23 };
        let mut size = 0u32;
        let tcp = network == "tcp";
        unsafe {
            if tcp {
                GetExtendedTcpTable(
                    std::ptr::null_mut(),
                    &mut size,
                    0,
                    family,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                );
            } else {
                GetExtendedUdpTable(
                    std::ptr::null_mut(),
                    &mut size,
                    0,
                    family,
                    UDP_TABLE_OWNER_PID,
                    0,
                );
            }
            if size < 4 || size > 16 * 1024 * 1024 {
                return None;
            }
            let mut bytes = vec![0u64; (size as usize).div_ceil(8)];
            let result = if tcp {
                GetExtendedTcpTable(
                    bytes.as_mut_ptr().cast(),
                    &mut size,
                    0,
                    family,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            } else {
                GetExtendedUdpTable(
                    bytes.as_mut_ptr().cast(),
                    &mut size,
                    0,
                    family,
                    UDP_TABLE_OWNER_PID,
                    0,
                )
            };
            if result != 0 {
                return None;
            }
            let count = *(bytes.as_ptr().cast::<u32>()) as usize;
            let data = bytes.as_ptr().cast::<u8>().add(4);
            let mut owners = HashSet::new();
            macro_rules! rows {
                ($ty:ty, $addr:ident, $convert:expr) => {{
                    let stride = std::mem::size_of::<$ty>();
                    if count > (size as usize - 4) / stride {
                        return None;
                    }
                    for index in 0..count {
                        let row = std::ptr::read_unaligned(data.add(index * stride).cast::<$ty>());
                        let ip: IpAddr = ($convert)(row.$addr);
                        if u16::from_be(row.dwLocalPort as u16) == source.port()
                            && (ip == source.ip() || (!tcp && ip.is_unspecified()))
                        {
                            owners.insert(row.dwOwningPid);
                        }
                    }
                }};
            }
            match (tcp, source.is_ipv4()) {
                (true, true) => rows!(MIB_TCPROW_OWNER_PID, dwLocalAddr, |v: u32| {
                    Ipv4Addr::from(v.to_ne_bytes()).into()
                }),
                (true, false) => rows!(MIB_TCP6ROW_OWNER_PID, ucLocalAddr, |v: [u8; 16]| {
                    Ipv6Addr::from(v).into()
                }),
                (false, true) => rows!(MIB_UDPROW_OWNER_PID, dwLocalAddr, |v: u32| {
                    Ipv4Addr::from(v.to_ne_bytes()).into()
                }),
                (false, false) => rows!(MIB_UDP6ROW_OWNER_PID, ucLocalAddr, |v: [u8; 16]| {
                    Ipv6Addr::from(v).into()
                }),
            }
            if owners.len() != 1 {
                return None;
            }
            pid_info(*owners.iter().next()?)
        }
    }

    #[derive(Clone)]
    struct TcpRow {
        local: SocketAddr,
        remote: SocketAddr,
        state: u32,
        pid: u32,
    }

    fn dump_active_tcp_rows() -> Vec<TcpRow> {
        let mut out = Vec::new();
        unsafe {
            for family in [2u32, 23u32] {
                let mut size = 0u32;
                GetExtendedTcpTable(
                    std::ptr::null_mut(),
                    &mut size,
                    0,
                    family,
                    TCP_TABLE_OWNER_PID_CONNECTIONS,
                    0,
                );
                if size < 4 || size > 16 * 1024 * 1024 {
                    continue;
                }
                let mut bytes = vec![0u64; (size as usize).div_ceil(8)];
                if GetExtendedTcpTable(
                    bytes.as_mut_ptr().cast(),
                    &mut size,
                    0,
                    family,
                    TCP_TABLE_OWNER_PID_CONNECTIONS,
                    0,
                ) != 0
                {
                    continue;
                }
                let count = *(bytes.as_ptr().cast::<u32>()) as usize;
                let data = bytes.as_ptr().cast::<u8>().add(4);
                if family == 2 {
                    let stride = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
                    if count > (size as usize - 4) / stride {
                        continue;
                    }
                    for i in 0..count {
                        let r = std::ptr::read_unaligned(
                            data.add(i * stride).cast::<MIB_TCPROW_OWNER_PID>(),
                        );
                        if r.dwState <= 2 || r.dwState >= 11 {
                            continue;
                        }
                        let lip = IpAddr::V4(Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes()));
                        let rip = IpAddr::V4(Ipv4Addr::from(r.dwRemoteAddr.to_ne_bytes()));
                        let lport = u16::from_be(r.dwLocalPort as u16);
                        let rport = u16::from_be(r.dwRemotePort as u16);
                        out.push(TcpRow {
                            local: SocketAddr::new(lip, lport),
                            remote: SocketAddr::new(rip, rport),
                            state: r.dwState,
                            pid: r.dwOwningPid,
                        });
                    }
                } else {
                    let stride = std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
                    if count > (size as usize - 4) / stride {
                        continue;
                    }
                    for i in 0..count {
                        let r = std::ptr::read_unaligned(
                            data.add(i * stride).cast::<MIB_TCP6ROW_OWNER_PID>(),
                        );
                        if r.dwState <= 2 || r.dwState >= 11 {
                            continue;
                        }
                        let lip = IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr));
                        let rip = IpAddr::V6(Ipv6Addr::from(r.ucRemoteAddr));
                        let lport = u16::from_be(r.dwLocalPort as u16);
                        let rport = u16::from_be(r.dwRemotePort as u16);
                        out.push(TcpRow {
                            local: SocketAddr::new(lip, lport),
                            remote: SocketAddr::new(rip, rport),
                            state: r.dwState,
                            pid: r.dwOwningPid,
                        });
                    }
                }
            }
        }
        out
    }

    fn tun_tcp_owner(host: &str, port: u16) -> Option<(Option<SocketAddr>, ProcessInfo)> {
        let rows = dump_active_tcp_rows();
        let target_ip = host.parse::<IpAddr>().ok();
        let live_keys: HashSet<(IpAddr, u16, IpAddr, u16)> = rows
            .iter()
            .map(|r| (r.local.ip(), r.local.port(), r.remote.ip(), r.remote.port()))
            .collect();

        let mut tier1 = Vec::new();
        let mut tier2 = Vec::new();
        let mut tier3 = Vec::new();

        for row in rows {
            if row.remote.port() != port
                || row.local.ip().is_loopback()
                || row.local.ip().is_unspecified()
                || row.remote.ip().is_loopback()
                || row.remote.ip().is_unspecified()
            {
                continue;
            }
            let Some(info) = pid_info(row.pid) else {
                continue;
            };
            if let Some(tip) = target_ip {
                if row.remote.ip() == tip {
                    tier1.push((row, info));
                    continue;
                }
            }
            if is_fake_ip(row.remote.ip()) {
                tier2.push((row, info));
            } else if target_ip.is_none() {
                tier3.push((row, info));
            }
        }

        let candidates = if !tier1.is_empty() {
            tier1
        } else if !tier2.is_empty() {
            tier2
        } else if !tier3.is_empty() {
            tier3
        } else {
            return None;
        };

        let mut claimed = CLAIMED_TCP
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        claimed.retain(|k, (_, at)| live_keys.contains(k) && at.elapsed() < Duration::from_secs(180));

        // Prefer newly opened (unclaimed) 4-tuples, prioritizing ESTABLISHED / SYN_SENT.
        let mut unclaimed: Vec<_> = candidates
            .iter()
            .filter(|(r, _)| {
                !claimed.contains_key(&(
                    r.local.ip(),
                    r.local.port(),
                    r.remote.ip(),
                    r.remote.port(),
                ))
            })
            .collect();
        unclaimed.sort_by_key(|(r, _)| {
            let state_rank = if r.state == 5 || r.state == 3 { 0 } else { 1 };
            (state_rank, std::cmp::Reverse(r.local.port()))
        });

        if let Some((chosen, info)) = unclaimed.first() {
            claimed.insert(
                (
                    chosen.local.ip(),
                    chosen.local.port(),
                    chosen.remote.ip(),
                    chosen.remote.port(),
                ),
                (chosen.pid, Instant::now()),
            );
            return Some((Some(chosen.local), (*info).clone()));
        }

        // If all candidates belong to the same application, attribution is still unambiguous.
        let first_name = candidates[0].1.name.as_deref();
        if first_name.is_some()
            && candidates
                .iter()
                .all(|(_, info)| info.name.as_deref() == first_name)
        {
            return Some((Some(candidates[0].0.local), candidates[0].1.clone()));
        }
        None
    }

    fn tun_udp_owner(port: u16) -> Option<(Option<SocketAddr>, ProcessInfo)> {
        if matches!(port, 5353 | 5355 | 1900 | 137 | 138) {
            return None;
        }
        let mut current_rows = Vec::new();
        unsafe {
            for family in [2u32, 23u32] {
                let mut size = 0u32;
                GetExtendedUdpTable(
                    std::ptr::null_mut(),
                    &mut size,
                    0,
                    family,
                    UDP_TABLE_OWNER_PID,
                    0,
                );
                if size < 4 || size > 16 * 1024 * 1024 {
                    continue;
                }
                let mut bytes = vec![0u64; (size as usize).div_ceil(8)];
                if GetExtendedUdpTable(
                    bytes.as_mut_ptr().cast(),
                    &mut size,
                    0,
                    family,
                    UDP_TABLE_OWNER_PID,
                    0,
                ) != 0
                {
                    continue;
                }
                let count = *(bytes.as_ptr().cast::<u32>()) as usize;
                let data = bytes.as_ptr().cast::<u8>().add(4);
                if family == 2 {
                    let stride = std::mem::size_of::<MIB_UDPROW_OWNER_PID>();
                    if count > (size as usize - 4) / stride {
                        continue;
                    }
                    for i in 0..count {
                        let r = std::ptr::read_unaligned(
                            data.add(i * stride).cast::<MIB_UDPROW_OWNER_PID>(),
                        );
                        let lip = IpAddr::V4(Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes()));
                        let lport = u16::from_be(r.dwLocalPort as u16);
                        if !lip.is_loopback()
                            && lport >= 1024
                            && !matches!(lport, 5353 | 5355 | 1900 | 137 | 138)
                        {
                            current_rows.push((SocketAddr::new(lip, lport), r.dwOwningPid));
                        }
                    }
                } else {
                    let stride = std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>();
                    if count > (size as usize - 4) / stride {
                        continue;
                    }
                    for i in 0..count {
                        let r = std::ptr::read_unaligned(
                            data.add(i * stride).cast::<MIB_UDP6ROW_OWNER_PID>(),
                        );
                        let lip = IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr));
                        let lport = u16::from_be(r.dwLocalPort as u16);
                        if !lip.is_loopback()
                            && lport >= 1024
                            && !matches!(lport, 5353 | 5355 | 1900 | 137 | 138)
                        {
                            current_rows.push((SocketAddr::new(lip, lport), r.dwOwningPid));
                        }
                    }
                }
            }
        }

        let live_keys: HashSet<(IpAddr, u16)> =
            current_rows.iter().map(|(a, _)| (a.ip(), a.port())).collect();
        let mut seen = SEEN_UDP
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let was_empty = seen.is_empty();
        seen.retain(|k, _| live_keys.contains(k));

        let mut newly_opened = Vec::new();
        for (addr, pid) in &current_rows {
            let key = (addr.ip(), addr.port());
            if !seen.contains_key(&key) {
                seen.insert(key, (*pid, Instant::now()));
                if !was_empty {
                    if let Some(info) = pid_info(*pid) {
                        newly_opened.push((*addr, info));
                    }
                }
            }
        }

        if newly_opened.len() == 1 {
            let (addr, info) = newly_opened.remove(0);
            return Some((Some(addr), info));
        }
        if !newly_opened.is_empty() {
            let first = newly_opened[0].1.name.as_deref();
            if first.is_some()
                && newly_opened
                    .iter()
                    .all(|(_, info)| info.name.as_deref() == first)
            {
                return Some((Some(newly_opened[0].0), newly_opened[0].1.clone()));
            }
        }
        None
    }

    pub(super) fn tun_owner(
        host: &str,
        port: u16,
        network: &str,
    ) -> Option<(Option<SocketAddr>, ProcessInfo)> {
        if network == "tcp" {
            tun_tcp_owner(host, port)
        } else if network == "udp" {
            tun_udp_owner(port)
        } else {
            None
        }
    }
}
