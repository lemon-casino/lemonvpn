//! Remember a successful TUN switch across sidecar replacements only. The
//! desktop generates a fresh, non-credential ID on every application launch.
use crate::{config, logs, runtime, storage};
use std::{
    fs, io,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
    time::Duration,
};

struct Session {
    marker: PathBuf,
    id: String,
}

// Serialize switch requests, retry attempts and teardown. In particular, a
// retry that woke before a successful disable must never reinstall routes.
static SESSION: Mutex<Option<Session>> = Mutex::new(None);
// Only switch/teardown paths under SESSION may change this flag. Status
// queries can read it without waiting for a slow driver or broker.
static PENDING: AtomicBool = AtomicBool::new(false);

impl Session {
    fn load(marker: PathBuf, parent: u32, id: String) -> Option<Self> {
        if parent == 0 || id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let id = format!("{parent}:{id}");
        Some(Self { marker, id })
    }

    fn requested(&self) -> bool {
        fs::read(&self.marker).is_ok_and(|bytes| bytes == self.id.as_bytes())
    }

    fn save(&self) -> io::Result<()> {
        storage::write_atomic(&self.marker, self.id.as_bytes())
    }

    fn cancel(&self) -> io::Result<()> {
        match fs::remove_file(&self.marker) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(_) => storage::write_atomic(&self.marker, b"off"),
        }
    }
}

pub(crate) fn init() -> bool {
    let session = (|| {
        Session::load(
            config::data_dir().join("desktop-tun.session"),
            std::env::var("LEMONVPN_PARENT_PID").ok()?.parse().ok()?,
            std::env::var("LEMONVPN_DESKTOP_SESSION").ok()?,
        )
    })();
    let resume = session.as_ref().is_some_and(Session::requested);
    let mut guard = SESSION.lock().unwrap();
    *guard = session;
    PENDING.store(resume, Ordering::Release);
    resume
}

pub(super) fn pending() -> bool {
    PENDING.load(Ordering::Acquire)
}

pub(crate) fn enable() -> io::Result<()> {
    let session = SESSION.lock().unwrap();
    if runtime::stopping() {
        return Err(io::Error::new(io::ErrorKind::Interrupted, "引擎正在停止"));
    }
    super::start_capture()?;
    PENDING.store(false, Ordering::Release);
    if let Some(session) = session.as_ref() {
        if let Err(error) = session.save() {
            logs::warn(
                "engine::tun",
                "未能记录本次 TUN 状态，引擎重启后可能无法恢复。",
                Some(logs::fields(&[("error", &error.to_string())])),
            );
        }
    }
    Ok(())
}

pub(crate) fn disable() -> io::Result<()> {
    let session = SESSION.lock().unwrap();
    // Revoke intent even when the adapter is already down or stop must retry.
    PENDING.store(false, Ordering::Release);
    let cleared = session.as_ref().map(Session::cancel).transpose();
    super::stop_capture()?;
    cleared.map(|_| ()).map_err(|error| {
        io::Error::other(format!("TUN 已关闭，但无法清除引擎重启恢复标记：{error}"))
    })
}

pub(crate) fn shutdown() -> io::Result<()> {
    // A supervised SIGTERM can precede a restart. An explicit switch-off is
    // handled separately, and a different desktop never matches this marker.
    let mut session = SESSION.lock().unwrap();
    session.take();
    PENDING.store(false, Ordering::Release);
    super::stop_capture()
}

pub(crate) fn resume(shutdown: runtime::Shutdown) {
    let mut delay = Duration::from_secs(1);
    let mut last_error = None;
    loop {
        let error = {
            let _session = SESSION.lock().unwrap();
            if !pending() || runtime::stopping() {
                return;
            }
            match super::start_capture() {
                Ok(()) => {
                    PENDING.store(false, Ordering::Release);
                    logs::info("engine::tun", "引擎重启后已恢复 TUN。", None);
                    return;
                }
                Err(error) => error.to_string(),
            }
        };
        if last_error.as_ref() != Some(&error) {
            logs::warn(
                "engine::tun",
                "引擎重启后暂时无法恢复 TUN，将重试。",
                Some(logs::fields(&[("error", &error)])),
            );
            last_error = Some(error);
        }
        if shutdown.wait(delay) {
            return;
        }
        delay = (delay * 2).min(Duration::from_secs(30));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_same_desktop_can_resume_and_manual_off_revokes_the_marker() {
        let path =
            std::env::temp_dir().join(format!("lemonvpn-tun-{}.session", std::process::id()));
        let id = "a".repeat(64);
        let load = || Session::load(path.clone(), 123, id.clone()).unwrap();
        assert!(Session::load(path.clone(), 0, id.clone()).is_none());
        assert!(Session::load(path.clone(), 123, String::new()).is_none());
        fs::write(&path, "123:a").unwrap();
        let first = load();
        assert!(!first.requested());
        first.save().unwrap();
        assert!(!Session::load(path.clone(), 124, id.clone())
            .unwrap()
            .requested());
        assert!(!Session::load(path.clone(), 123, "b".repeat(64))
            .unwrap()
            .requested());
        let replacement = load();
        assert!(replacement.requested());
        replacement.cancel().unwrap();
        replacement.cancel().unwrap();
        assert!(!replacement.requested());
        assert!(!load().requested());
    }
}
