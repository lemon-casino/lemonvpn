//! Local-only rule editor IPC. Never launch a selected program or query the engine.
use std::path::PathBuf;
use std::sync::Mutex;

#[derive(serde::Serialize, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct Program {
    name: String,
    path: Option<String>,
}

fn normalize(mut rows: Vec<Program>) -> Vec<Program> {
    rows.sort_unstable();
    rows.dedup();
    rows
}

fn require_main(view: &tauri::WebviewWindow) -> Result<(), String> {
    if view.label() == "main" {
        Ok(())
    } else {
        Err("仅限桌面主窗口".into())
    }
}

#[tauri::command]
pub(crate) async fn list_rule_programs(
    window: tauri::WebviewWindow,
) -> Result<Vec<Program>, String> {
    require_main(&window)?;
    tauri::async_runtime::spawn_blocking(|| platform::list().map(normalize))
        .await
        .map_err(|e| e.to_string())?
}

fn selected(path: PathBuf) -> Result<String, String> {
    let metadata = path.metadata().map_err(|e| e.to_string())?;
    if !path.is_absolute() || !metadata.is_file() {
        return Err("请选择可执行文件".into());
    }
    #[cfg(windows)]
    if !path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
    {
        return Err("请选择 .exe 文件".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o111 == 0 {
            return Err("所选文件没有执行权限位".into());
        }
    }
    path.into_os_string()
        .into_string()
        .map_err(|_| "路径不是有效的 Unicode".into())
}

#[tauri::command]
pub(crate) async fn pick_rule_program(
    window: tauri::WebviewWindow,
) -> Result<Option<String>, String> {
    require_main(&window)?;
    #[cfg(windows)]
    let owner = window.hwnd().map_err(|e| e.to_string())?.0 as isize;
    #[cfg(not(windows))]
    let owner = 0;
    tauri::async_runtime::spawn_blocking(move || {
        static PICKING: Mutex<()> = Mutex::new(());
        let _guard = PICKING
            .try_lock()
            .map_err(|_| "程序选择器已打开".to_owned())?;
        platform::pick(owner)?.map(selected).transpose()
    })
    .await
    .map_err(|e| e.to_string())?
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::{
        mem::size_of,
        os::windows::io::{FromRawHandle, OwnedHandle},
    };
    use windows_sys::Win32::{
        Foundation::{ERROR_NO_MORE_FILES, INVALID_HANDLE_VALUE},
        System::{Diagnostics::ToolHelp::*, Threading::*},
        UI::Controls::Dialogs::*,
    };

    pub(super) fn list() -> Result<Vec<Program>, String> {
        unsafe {
            let raw = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if raw == INVALID_HANDLE_VALUE {
                return Err(std::io::Error::last_os_error().to_string());
            }
            let _snapshot = OwnedHandle::from_raw_handle(raw);
            let mut entry = PROCESSENTRY32W {
                dwSize: size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            let mut buf = vec![0u16; 32768];
            let mut rows = Vec::new();
            let mut ok = Process32FirstW(raw, &mut entry);
            while ok != 0 {
                let end = entry
                    .szExeFile
                    .iter()
                    .position(|v| *v == 0)
                    .unwrap_or(entry.szExeFile.len());
                if let Ok(name) = String::from_utf16(&entry.szExeFile[..end]) {
                    if !name.is_empty() && entry.th32ProcessID != 0 {
                        let process =
                            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, entry.th32ProcessID);
                        let path = if process.is_null() {
                            None
                        } else {
                            let _handle = OwnedHandle::from_raw_handle(process);
                            let mut len = buf.len() as u32;
                            (QueryFullProcessImageNameW(process, 0, buf.as_mut_ptr(), &mut len)
                                != 0)
                                .then(|| String::from_utf16(&buf[..len as usize]).ok())
                                .flatten()
                        };
                        rows.push(Program { name, path });
                    }
                }
                ok = Process32NextW(raw, &mut entry);
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_NO_MORE_FILES as i32) {
                return Err(err.to_string());
            }
            Ok(rows)
        }
    }

    pub(super) fn pick(owner: isize) -> Result<Option<PathBuf>, String> {
        let mut buffer = vec![0u16; 32768];
        let filter: Vec<_> = "可执行文件 (*.exe)\0*.exe\0\0".encode_utf16().collect();
        let mut ofn = OPENFILENAMEW {
            lStructSize: size_of::<OPENFILENAMEW>() as u32,
            hwndOwner: owner as _,
            lpstrFilter: filter.as_ptr(),
            nFilterIndex: 1,
            lpstrFile: buffer.as_mut_ptr(),
            nMaxFile: buffer.len() as u32,
            Flags: OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_EXPLORER,
            ..Default::default()
        };
        unsafe {
            if GetOpenFileNameW(&mut ofn) == 0 {
                return match CommDlgExtendedError() {
                    0 => Ok(None),
                    code => Err(format!("打开程序选择器失败：0x{code:X}")),
                };
            }
        }
        use std::os::windows::ffi::OsStringExt;
        let end = buffer
            .iter()
            .position(|v| *v == 0)
            .ok_or("程序路径未终止")?;
        Ok(Some(std::ffi::OsString::from_wide(&buffer[..end]).into()))
    }
}

#[cfg(unix)]
mod platform {
    use super::*;
    use std::process::Command;
    #[cfg(target_os = "linux")]
    pub(super) fn list() -> Result<Vec<Program>, String> {
        let mut rows = Vec::new();
        for entry in std::fs::read_dir("/proc")
            .map_err(|e| e.to_string())?
            .flatten()
        {
            if !entry
                .file_name()
                .as_encoded_bytes()
                .iter()
                .all(u8::is_ascii_digit)
            {
                continue;
            }
            let dir = entry.path();
            let exe = std::fs::read_link(dir.join("exe")).ok();
            let name = exe
                .as_ref()
                .and_then(|p| p.file_name()?.to_str())
                .map(str::to_owned)
                .or_else(|| {
                    std::fs::read_to_string(dir.join("comm"))
                        .ok()
                        .map(|s| s.trim_end_matches('\n').to_owned())
                });
            if let Some(name) = name.filter(|s| !s.is_empty()) {
                rows.push(Program {
                    name,
                    path: exe.and_then(|p| p.into_os_string().into_string().ok()),
                });
            }
        }
        Ok(rows)
    }
    #[cfg(not(target_os = "linux"))]
    pub(super) fn list() -> Result<Vec<Program>, String> {
        // comm, not command/args: do not expose command-line arguments.
        let out = Command::new("/bin/ps")
            .args(["-axww", "-o", "comm="])
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err("读取进程列表失败".into());
        }
        Ok(out
            .stdout
            .split(|b| *b == b'\n')
            .filter_map(|line| {
                let value = std::str::from_utf8(line).ok()?.trim_start();
                let p = std::path::Path::new(value);
                Some(Program {
                    name: p.file_name()?.to_str()?.into(),
                    path: p.is_absolute().then(|| value.to_owned()),
                })
            })
            .collect())
    }

    pub(super) fn pick(_owner: isize) -> Result<Option<PathBuf>, String> {
        #[cfg(target_os = "macos")]
        let out = Command::new("/usr/bin/osascript").args(["-e", "try\nreturn POSIX path of (choose file with prompt \"选择可执行文件\")\non error number -128\nreturn \"\"\nend try"]).output();
        #[cfg(not(target_os = "macos"))]
        let out = match Command::new("/usr/bin/zenity")
            .args(["--file-selection", "--title=选择可执行文件"])
            .output()
        {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Command::new("/usr/bin/kdialog")
                .arg("--getopenfilename")
                .output(),
            other => other,
        };
        let out = out.map_err(|e| format!("无法启动系统文件选择器：{e}"))?;
        #[cfg(not(target_os = "macos"))]
        if out.status.code() == Some(1) && out.stderr.is_empty() {
            return Ok(None);
        }
        if !out.status.success() {
            return Err("系统文件选择器失败".into());
        }
        use std::os::unix::ffi::OsStrExt;
        let bytes = out.stdout.strip_suffix(b"\n").unwrap_or(&out.stdout);
        Ok((!bytes.is_empty()).then(|| PathBuf::from(std::ffi::OsStr::from_bytes(bytes))))
    }
}

#[cfg(test)]
#[path = "rule_programs_tests.rs"]
mod tests;
