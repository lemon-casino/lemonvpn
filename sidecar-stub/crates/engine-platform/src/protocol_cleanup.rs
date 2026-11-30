//! Remove abandoned generated configs only; never touch TUN mapping databases.
use std::{
    path::Path,
    time::{Duration, SystemTime},
};
pub fn collect(directory: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        if !entry
            .file_type()
            .is_ok_and(|v| v.is_dir() && !v.is_symlink())
        {
            continue;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str().and_then(|v| v.strip_prefix("protocols-")) else {
            continue;
        };
        let mut parts = name.split('-');
        let Some(pid) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if parts.next().is_some_and(|v| v != "4" && v != "6")
            || parts.next().is_some()
            || pid == 0
            || pid == std::process::id()
            || running(pid)
        {
            continue;
        }
        let file = entry.path().join("runtime.json");
        if file.symlink_metadata().is_ok_and(|m| m.is_symlink()) {
            continue;
        }
        if file
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|at| SystemTime::now().duration_since(at).ok())
            .is_some_and(|age| age > Duration::from_secs(7 * 86400))
        {
            if std::fs::remove_file(&file).is_ok() {
                removed += 1;
            }
        }
        let _ = std::fs::remove_dir(entry.path());
    }
    removed
}
fn running(pid: u32) -> bool {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::{
            Foundation::{CloseHandle, GetLastError, ERROR_INVALID_PARAMETER},
            System::Threading::{
                GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
            },
        };
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle == 0 {
            return GetLastError() != ERROR_INVALID_PARAMETER;
        }
        let mut exit = 259;
        let okay = GetExitCodeProcess(handle, &mut exit);
        CloseHandle(handle);
        return okay == 0 || exit == 259;
    }
    #[cfg(unix)]
    unsafe {
        return libc::kill(pid as i32, 0) == 0
            || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = pid;
        true
    }
}
