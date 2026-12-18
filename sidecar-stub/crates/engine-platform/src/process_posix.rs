//! Best-effort local ownership; ambiguous endpoints are never attributed.
use super::{is_fake_ip, is_internal_process_name, ProcessInfo};
use std::net::IpAddr;
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

fn info(pid: u32) -> Option<ProcessInfo> {
    if pid == std::process::id() {
        return None;
    }
    #[cfg(target_os = "linux")]
    let path = std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .and_then(|p| p.to_str().map(|s| s.trim_end_matches(" (deleted)").to_owned()))
        .or_else(|| {
            std::fs::read_to_string(format!("/proc/{pid}/comm"))
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        })?;
    #[cfg(target_os = "macos")]
    let path = {
        #[link(name = "proc")]
        extern "C" {
            fn proc_pidpath(pid: i32, buffer: *mut core::ffi::c_void, size: u32) -> i32;
        }
        let mut bytes = vec![0u8; 4096];
        if unsafe { proc_pidpath(pid as i32, bytes.as_mut_ptr().cast(), bytes.len() as u32) } <= 0 {
            return None;
        }
        let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
        String::from_utf8(bytes[..end].to_vec()).ok()?
    };
    let mut value = ProcessInfo::selector(&path);
    if value.name.as_deref().is_some_and(is_internal_process_name) {
        return None;
    }
    value.pid = Some(pid);
    Some(value)
}

#[cfg(target_os = "linux")]
fn address(text: &str) -> Option<SocketAddr> {
    let (ip, port) = text.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let ip = match ip.len() {
        8 => IpAddr::from(u32::from_str_radix(ip, 16).ok()?.to_ne_bytes()),
        32 => {
            let mut bytes = [0; 16];
            for (index, part) in ip.as_bytes().chunks_exact(8).enumerate() {
                bytes[index * 4..index * 4 + 4].copy_from_slice(
                    &u32::from_str_radix(std::str::from_utf8(part).ok()?, 16)
                        .ok()?
                        .to_ne_bytes(),
                );
            }
            IpAddr::from(bytes)
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

#[cfg(target_os = "linux")]
pub(super) fn owner(source: SocketAddr, network: &str) -> Option<ProcessInfo> {
    use std::{fs, os::unix::fs::MetadataExt};
    if !matches!(network, "tcp" | "udp") {
        return None;
    }
    let table = fs::read_to_string(format!(
        "/proc/self/net/{network}{}",
        if source.is_ipv6() { "6" } else { "" }
    ))
    .ok()?;
    let mut inodes = HashSet::new();
    for row in table.lines().skip(1) {
        let fields: Vec<_> = row.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        let Some(local) = address(fields[1]) else {
            continue;
        };
        if local.port() == source.port()
            && (local.ip() == source.ip() || (network == "udp" && local.ip().is_unspecified()))
        {
            if let Ok(inode) = fields[9].parse::<u64>() {
                if inode != 0 {
                    inodes.insert(inode);
                }
            }
        }
    }
    if inodes.is_empty() {
        return None;
    }
    let uid = fs::metadata("/proc/self").ok()?.uid();
    let mut owners = HashSet::new();
    for entry in fs::read_dir("/proc").ok()?.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|v| v.parse::<u32>().ok())
        else {
            continue;
        };
        if entry.metadata().ok().is_none_or(|m| m.uid() != uid) {
            continue;
        }
        let Ok(fds) = fs::read_dir(entry.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            let Ok(link) = fs::read_link(fd.path()) else {
                continue;
            };
            let Some(inode) = link
                .to_str()
                .and_then(|s| s.strip_prefix("socket:["))
                .and_then(|s| s.strip_suffix(']'))
                .and_then(|s| s.parse::<u64>().ok())
            else {
                continue;
            };
            if inodes.contains(&inode) {
                owners.insert(pid);
                break;
            }
        }
        if owners.len() > 1 {
            return None;
        }
    }
    let pid = *owners.iter().next()?;
    // Re-read the socket table after walking procfs, avoiding a vanished or
    // reused inode becoming a stale process condition.
    let current = fs::read_to_string(format!(
        "/proc/self/net/{network}{}",
        if source.is_ipv6() { "6" } else { "" }
    ))
    .ok()?;
    if !current.lines().skip(1).any(|r| {
        let f: Vec<_> = r.split_whitespace().collect();
        f.len() > 9
            && f[9]
                .parse::<u64>()
                .ok()
                .is_some_and(|i| inodes.contains(&i))
            && address(f[1]).is_some_and(|local| {
                local.port() == source.port()
                    && (local.ip() == source.ip()
                        || (network == "udp" && local.ip().is_unspecified()))
            })
    }) {
        return None;
    }
    info(pid)
}

#[cfg(target_os = "macos")]
pub(super) fn owner(source: SocketAddr, network: &str) -> Option<ProcessInfo> {
    use std::{
        io::Read,
        process::{Command, Stdio},
        time::{Duration, Instant},
    };
    if !matches!(network, "tcp" | "udp") {
        return None;
    }
    let selection = format!("{}:{}", network.to_uppercase(), source.port());
    let mut child = Command::new("/usr/sbin/lsof")
        .args(["-w", "-n", "-P", "-a", "-i", &selection, "-F0pfn"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = stdout.take(256 * 1024).read_to_end(&mut bytes);
        bytes
    });
    let deadline = Instant::now() + Duration::from_millis(1200);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return None;
            }
        }
    }
    let bytes = reader.join().ok()?;
    if bytes.len() == 256 * 1024 {
        return None;
    }
    let mut pid = None;
    let mut owners = HashSet::new();
    for field in bytes.split(|b| *b == 0) {
        let text = std::str::from_utf8(field).ok()?.trim_start_matches('\n');
        if let Some(value) = text.strip_prefix('p') {
            pid = value.parse::<u32>().ok();
        }
        if let Some(value) = text.strip_prefix('n') {
            let local = value.split("->").next()?.trim();
            let parsed = local.parse::<SocketAddr>().ok().or_else(|| {
                let (host, port) = local.rsplit_once(':')?;
                if host == "*" && network == "udp" {
                    Some(SocketAddr::new(
                        if source.is_ipv6() {
                            "::".parse().ok()?
                        } else {
                            "0.0.0.0".parse().ok()?
                        },
                        port.parse().ok()?,
                    ))
                } else {
                    None
                }
            });
            if parsed.is_some_and(|s| {
                s.port() == source.port()
                    && (s.ip() == source.ip() || (network == "udp" && s.ip().is_unspecified()))
            }) {
                if let Some(pid) = pid {
                    owners.insert(pid);
                }
            }
        }
    }
    if owners.len() != 1 {
        return None;
    }
    info(*owners.iter().next()?)
}

static CLAIMED_POSIX_TCP: OnceLock<Mutex<HashMap<(IpAddr, u16, IpAddr, u16), Instant>>> =
    OnceLock::new();

#[cfg(target_os = "linux")]
pub(super) fn tun_owner(
    host: &str,
    port: u16,
    network: &str,
) -> Option<(Option<SocketAddr>, ProcessInfo)> {
    use std::fs;
    if network != "tcp" {
        return None;
    }
    let target_ip = host.parse::<IpAddr>().ok();
    let mut candidates: Vec<(SocketAddr, SocketAddr, u64, u8)> = Vec::new();
    for table_path in ["/proc/self/net/tcp", "/proc/self/net/tcp6"] {
        let Ok(table) = fs::read_to_string(table_path) else {
            continue;
        };
        for row in table.lines().skip(1) {
            let fields: Vec<_> = row.split_whitespace().collect();
            if fields.len() < 10 {
                continue;
            }
            let (Some(local), Some(remote)) = (address(fields[1]), address(fields[2])) else {
                continue;
            };
            if remote.port() != port
                || local.ip().is_loopback()
                || local.ip().is_unspecified()
                || remote.ip().is_loopback()
                || remote.ip().is_unspecified()
            {
                continue;
            }
            let Ok(inode) = fields[9].parse::<u64>() else {
                continue;
            };
            if inode == 0 {
                continue;
            }
            let tier = if Some(remote.ip()) == target_ip {
                1
            } else if is_fake_ip(remote.ip()) {
                2
            } else if target_ip.is_none() {
                3
            } else {
                continue;
            };
            candidates.push((local, remote, inode, tier));
        }
    }
    if candidates.is_empty() {
        return None;
    }
    let best_tier = candidates.iter().map(|c| c.3).min().unwrap_or(3);
    candidates.retain(|c| c.3 == best_tier);

    let inode_set: HashSet<u64> = candidates.iter().map(|c| c.2).collect();
    let mut inode_to_pid = HashMap::new();
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let Some(pid) = entry.file_name().to_str().and_then(|v| v.parse::<u32>().ok()) else {
                continue;
            };
            let Ok(fds) = fs::read_dir(entry.path().join("fd")) else {
                continue;
            };
            for fd in fds.flatten() {
                let Ok(link) = fs::read_link(fd.path()) else {
                    continue;
                };
                let Some(inode) = link
                    .to_str()
                    .and_then(|s| s.strip_prefix("socket:["))
                    .and_then(|s| s.strip_suffix(']'))
                    .and_then(|s| s.parse::<u64>().ok())
                else {
                    continue;
                };
                if inode_set.contains(&inode) {
                    inode_to_pid.insert(inode, pid);
                }
            }
        }
    }

    let mut claimed = CLAIMED_POSIX_TCP
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    claimed.retain(|_, at| at.elapsed() < Duration::from_secs(180));

    let mut resolved = Vec::new();
    for (local, remote, inode, _) in candidates {
        let Some(&pid) = inode_to_pid.get(&inode) else {
            continue;
        };
        let Some(pinfo) = info(pid) else {
            continue;
        };
        resolved.push((local, remote, pinfo));
    }
    if resolved.is_empty() {
        return None;
    }
    if let Some((local, remote, pinfo)) = resolved
        .iter()
        .find(|(l, r, _)| !claimed.contains_key(&(l.ip(), l.port(), r.ip(), r.port())))
    {
        claimed.insert(
            (local.ip(), local.port(), remote.ip(), remote.port()),
            Instant::now(),
        );
        return Some((Some(*local), pinfo.clone()));
    }
    let first_name = resolved[0].2.name.as_deref();
    if first_name.is_some()
        && resolved
            .iter()
            .all(|(_, _, p)| p.name.as_deref() == first_name)
    {
        return Some((Some(resolved[0].0), resolved[0].2.clone()));
    }
    None
}

#[cfg(target_os = "macos")]
pub(super) fn tun_owner(
    host: &str,
    port: u16,
    network: &str,
) -> Option<(Option<SocketAddr>, ProcessInfo)> {
    use std::{
        io::Read,
        process::{Command, Stdio},
    };
    if network != "tcp" {
        return None;
    }
    let target_ip = host.parse::<IpAddr>().ok();
    let selection = format!("TCP:{port}");
    let mut child = Command::new("/usr/sbin/lsof")
        .args(["-w", "-n", "-P", "-a", "-i", &selection, "-F0pfn"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = stdout.take(256 * 1024).read_to_end(&mut bytes);
        bytes
    });
    let deadline = Instant::now() + Duration::from_millis(800);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return None;
            }
        }
    }
    let bytes = reader.join().ok()?;
    let mut cur_pid = None;
    let mut matches_vec = Vec::new();
    for field in bytes.split(|b| *b == 0) {
        let Ok(text) = std::str::from_utf8(field) else {
            continue;
        };
        let text = text.trim_start_matches('\n');
        if let Some(v) = text.strip_prefix('p') {
            cur_pid = v.parse::<u32>().ok();
        } else if let Some(v) = text.strip_prefix('n') {
            let Some((l_str, r_str)) = v.split_once("->") else {
                continue;
            };
            let (Ok(local), Ok(remote)) = (
                l_str.trim().parse::<SocketAddr>(),
                r_str.trim().parse::<SocketAddr>(),
            ) else {
                continue;
            };
            if remote.port() != port || local.ip().is_loopback() || remote.ip().is_loopback() {
                continue;
            }
            if let Some(tip) = target_ip {
                if remote.ip() != tip && !is_fake_ip(remote.ip()) {
                    continue;
                }
            }
            if let Some(pid) = cur_pid {
                if let Some(pinfo) = info(pid) {
                    matches_vec.push((local, remote, pinfo));
                }
            }
        }
    }
    if matches_vec.is_empty() {
        return None;
    }
    let mut claimed = CLAIMED_POSIX_TCP
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    claimed.retain(|_, at| at.elapsed() < Duration::from_secs(180));
    if let Some((local, remote, pinfo)) = matches_vec
        .iter()
        .find(|(l, r, _)| !claimed.contains_key(&(l.ip(), l.port(), r.ip(), r.port())))
    {
        claimed.insert(
            (local.ip(), local.port(), remote.ip(), remote.port()),
            Instant::now(),
        );
        return Some((Some(*local), pinfo.clone()));
    }
    let first_name = matches_vec[0].2.name.as_deref();
    if first_name.is_some()
        && matches_vec
            .iter()
            .all(|(_, _, p)| p.name.as_deref() == first_name)
    {
        return Some((Some(matches_vec[0].0), matches_vec[0].2.clone()));
    }
    None
}
