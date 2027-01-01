//! One owner and one recovery worker for the Linux and macOS TUN brokers.
//! Keep the slot occupied until all borrowed resources have been returned or
//! destroyed. A PID identifies the client, not a particular use of the adapter.
use serde_json::{json, Value};
use std::{
    io,
    sync::{
        atomic::{AtomicBool, Ordering},
        Condvar, Mutex, MutexGuard,
    },
    time::{Duration, Instant},
};

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod native;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) use native::*;

const HEALTH_INTERVAL: Duration = Duration::from_secs(2);
const RETRY_DELAY: Duration = Duration::from_secs(3);
const FAILURE_LIMIT: u8 = 3;

#[derive(PartialEq, Eq, Debug)]
enum Phase {
    AwaitingAck,
    Idle,
    Working,
    Reloading,
    Stopping,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Reload {
    Config,
    RoutesChanged,
}

struct Session<P, E> {
    pid: u32,
    // Capture must be dropped before the egress routes it depends on.
    process: Option<P>,
    egress: Option<E>,
    config: Value,
    phase: Phase,
    recovering: Option<String>,
    next_health: Instant,
    health_failures: u8,
    retry_at: Instant,
    reload: Option<Reload>,
}

impl<P, E> Session<P, E> {
    fn new(pid: u32, process: P, egress: E, config: Value) -> Self {
        let now = Instant::now();
        Self {
            pid,
            process: Some(process),
            egress: Some(egress),
            config,
            phase: Phase::AwaitingAck,
            recovering: None,
            next_health: now + HEALTH_INTERVAL,
            health_failures: 0,
            retry_at: now,
            reload: None,
        }
    }

    fn process(&self) -> io::Result<&P> {
        self.process
            .as_ref()
            .ok_or_else(|| io::Error::other("TUN 内核恢复中"))
    }

    fn status(session: Option<&mut Self>, alive: impl FnOnce(&mut P) -> bool) -> Value {
        let (enabled, recovering) = match session {
            None => (false, None),
            Some(s) if s.phase == Phase::Stopping => (false, Some("TUN 内核正在关闭")),
            Some(s) => {
                let enabled = s.process.as_mut().is_some_and(alive);
                let reason = s
                    .recovering
                    .as_deref()
                    .filter(|text| !text.trim().is_empty());
                // An absent reason with enabled=false invites the client to
                // issue another start. The broker owns recovery until stop.
                (
                    enabled,
                    reason.or_else(|| (!enabled).then_some("TUN 内核恢复中")),
                )
            }
        };
        json!({"ok":true,"enabled":enabled,"recovering":recovering,"dns_settings_version":3})
    }

    fn health_result(&mut self, result: io::Result<()>) {
        match result {
            Ok(()) => {
                if self.health_failures != 0 && self.reload.is_none() {
                    self.recovering = None;
                }
                self.health_failures = 0;
            }
            Err(error) => {
                self.health_failures = self.health_failures.saturating_add(1);
                self.recovering = Some(error.to_string());
            }
        }
    }

    fn needs_restart(&self, alive: bool, now: Instant) -> bool {
        (!alive || self.health_failures >= FAILURE_LIMIT) && now >= self.retry_at
    }

    fn restarted(&mut self, result: io::Result<P>, config: Value, finished: Instant) {
        // A slow failed start must still get a full backoff period.
        self.retry_at = finished + RETRY_DELAY;
        match result {
            Ok(process) => {
                self.process = Some(process);
                self.config = config;
                self.health_failures = 0;
                self.recovering = None;
                self.reload = None;
                self.next_health = finished + HEALTH_INTERVAL;
            }
            Err(error) => self.recovering = Some(error.to_string()),
        }
    }

    fn reloaded(&mut self, result: io::Result<()>, finished: Instant) {
        match result {
            Ok(()) => {
                self.reload = None;
                self.recovering = None;
            }
            Err(error) => {
                self.retry_at = finished + RETRY_DELAY;
                self.recovering = Some(error.to_string());
            }
        }
    }
}

type Slot<'a, P, E> = MutexGuard<'a, Option<Session<P, E>>>;

struct Broker<P, E> {
    session: Mutex<Option<Session<P, E>>>,
    released: Condvar,
}

impl<P, E> Broker<P, E> {
    const fn new() -> Self {
        Self {
            session: Mutex::new(None),
            released: Condvar::new(),
        }
    }

    fn for_client(&self, pid: u32, action: &str) -> io::Result<Slot<'_, P, E>> {
        let slot = self.session.lock().unwrap();
        if let Some(s) = slot.as_ref() {
            if s.pid != pid {
                return Err(io::Error::other("TUN 已由其他引擎使用"));
            }
            if s.phase == Phase::Stopping && !matches!(action, "status" | "stop") {
                return Err(io::Error::other("TUN 内核正在关闭，请稍后重试"));
            }
            if s.phase == Phase::Reloading && matches!(action, "dns_settings" | "process_rules") {
                return Err(io::Error::other("TUN 正在重新加载配置，请稍后重试"));
            }
        }
        Ok(slot)
    }

    // The socket server handles one request at a time. Only a newly created
    // session depends on this ACK, never a status read or a repeated start.
    fn accept_reply(&self, acknowledged: bool) -> bool {
        let mut slot = self.session.lock().unwrap();
        if let Some(s) = slot.as_mut().filter(|s| s.phase == Phase::AwaitingAck) {
            if !acknowledged {
                slot.take();
                return false;
            }
            s.phase = Phase::Idle;
        }
        true
    }

    fn stop(&self, mut slot: Slot<'_, P, E>, timeout: Duration) -> io::Result<()> {
        if let Some(s) = slot
            .as_mut()
            .filter(|s| matches!(s.phase, Phase::Working | Phase::Reloading | Phase::Stopping))
        {
            s.phase = Phase::Stopping;
            let (slot, _) = self
                .released
                .wait_timeout_while(slot, timeout, |s| {
                    s.as_ref().is_some_and(|s| s.phase == Phase::Stopping)
                })
                .unwrap();
            if slot.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "TUN 内核仍在关闭，等待清理超时",
                ));
            }
        } else {
            slot.take();
        }
        Ok(())
    }

    fn begin<'a>(
        &'a self,
        stop: &'a AtomicBool,
        owner_alive: fn(u32) -> bool,
    ) -> Option<Work<'a, P, E>> {
        let mut slot = self.session.lock().unwrap();
        let s = slot.as_mut()?;
        if s.phase != Phase::Idle {
            return None;
        }
        if stop.load(Ordering::Relaxed) || !owner_alive(s.pid) {
            slot.take();
            return None;
        }
        s.phase = Phase::Working;
        Some(Work {
            broker: self,
            stop,
            owner_alive,
        })
    }
}

// Spans the complete watcher iteration, including the destruction of an
// unpublished core. No round-trip through the session mutex can replace it.
struct Work<'a, P, E> {
    broker: &'a Broker<P, E>,
    stop: &'a AtomicBool,
    owner_alive: fn(u32) -> bool,
}

impl<P, E> Work<'_, P, E> {
    fn wanted(&self, s: &Session<P, E>) -> bool {
        matches!(s.phase, Phase::Working | Phase::Reloading)
            && !self.stop.load(Ordering::Relaxed)
            && (self.owner_alive)(s.pid)
    }

    fn update<R>(&self, apply: impl FnOnce(&mut Session<P, E>) -> R) -> Option<R> {
        let mut slot = self.broker.session.lock().unwrap();
        let s = slot.as_mut().filter(|s| self.wanted(s))?;
        Some(apply(s))
    }

    fn check(&self) -> io::Result<()> {
        self.update(|_| ())
            .ok_or_else(|| io::Error::new(io::ErrorKind::Interrupted, "TUN 恢复已取消"))
    }

    fn refresh(&self, refresh: impl FnOnce(&mut E) -> io::Result<bool>) -> Option<()> {
        let mut egress = self.update(|s| s.egress.take())??;
        let result = refresh(&mut egress);
        let mut slot = self.broker.session.lock().unwrap();
        let s = slot.as_mut()?;
        // Even cancellation returns the routes to their original owner so
        // teardown can release the adapter first.
        s.egress = Some(egress);
        if !self.wanted(s) {
            return None;
        }
        match result {
            Ok(changed) => {
                // A route change can coincide with a health check or retry
                // delay. Keep the need to close stale connections until success.
                if changed {
                    s.reload = Some(Reload::RoutesChanged);
                }
                Some(())
            }
            Err(error) => {
                s.reload.get_or_insert(Reload::Config);
                s.recovering = Some(error.to_string());
                None
            }
        }
    }
}

impl<P, E> Drop for Work<'_, P, E> {
    fn drop(&mut self) {
        let mut slot = self.broker.session.lock().unwrap();
        if let Some(s) = slot.as_mut() {
            if self.wanted(s) {
                s.phase = Phase::Idle;
            } else {
                // Cleanup can block. Reserve the slot but let status and the
                // caller's bounded stop wait proceed while we release it.
                s.phase = Phase::Stopping;
                let resources = (s.process.take(), s.egress.take());
                drop(slot);
                drop(resources);
                self.broker.session.lock().unwrap().take();
                self.broker.released.notify_all();
            }
        }
    }
}

#[cfg(test)]
mod tests;
