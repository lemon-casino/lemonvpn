//! Simulate supervisor replacements without installing a driver or changing routes.
#![cfg(windows)]

use lemonvpn_engine_core::{
    platform::{self, OpenedTun, Platform, TunConfig, TunSession},
    Engine, EngineOptions,
};
use std::{
    io::{self, Read, Write},
    net::TcpStream,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
        mpsc, Arc,
    },
    time::{Duration, Instant},
};

#[derive(Default)]
struct Adapter {
    unsupported: AtomicBool,
    delayed: AtomicBool,
    available: AtomicBool,
    starts: AtomicUsize,
}

struct Session;
impl TunSession for Session {
    fn shutdown(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl Platform for Adapter {
    fn tun_supported(&self) -> bool {
        !self.unsupported.load(SeqCst)
    }
    fn open_tun(&self, _: &TunConfig) -> io::Result<OpenedTun> {
        self.starts.fetch_add(1, SeqCst);
        if self.delayed.load(SeqCst) {
            std::thread::sleep(Duration::from_secs(1));
        }
        if !self.available.load(SeqCst) {
            return Err(io::Error::other("fixture offline"));
        }
        Ok(OpenedTun {
            incoming: mpsc::channel().1,
            outgoing: mpsc::channel().0,
            session: Box::new(Session),
        })
    }
}

fn wait_for(condition: impl Fn() -> bool) {
    let until = Instant::now() + Duration::from_secs(5);
    while !condition() {
        assert!(Instant::now() < until, "timed out waiting for TUN");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn abrupt_exit_preserves_only_the_last_desktop_switch() {
    const PHASE: &str = "LEMONVPN_TEST_TUN_PHASE";
    if let Ok(phase) = std::env::var(PHASE) {
        assert!(platform::managed::core_path().is_none());
        let adapter = Arc::new(Adapter::default());
        adapter.available.store(true, SeqCst);
        platform::install(adapter).unwrap();
        let engine = Engine::start(EngineOptions {
            port: 0,
            data_dir: Some(std::env::var_os("LEMONVPN_TEST_TUN_DIR").unwrap().into()),
        })
        .unwrap();
        let status =
            || serde_json::from_str::<serde_json::Value>(&engine.tun_status_json()).unwrap();
        match phase.as_str() {
            "on" => {
                assert_eq!(status()["desired"], false);
                engine.set_tun(true).unwrap();
                assert_eq!(status()["enabled"], true);
            }
            "restored" => {
                wait_for(|| status()["enabled"] == true);
                engine.set_tun(false).unwrap();
            }
            "off" => {
                assert_eq!(status()["desired"], false);
                assert_eq!(status()["enabled"], false);
            }
            _ => unreachable!(),
        }
        // Deliberately skip Engine::drop and all graceful shutdown paths.
        std::process::exit(41);
    }
    let id = platform::managed::random_secret().unwrap();
    let root = std::env::temp_dir().join(format!("lemonvpn-abrupt-exit-{id}"));
    for phase in ["on", "restored", "off"] {
        let exit = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "abrupt_exit_preserves_only_the_last_desktop_switch",
                "--nocapture",
            ])
            .env_remove("LEMONVPN_RESOURCE_DIR")
            .env("LEMONVPN_TEST_TUN_DIR", &root)
            .env("LEMONVPN_PARENT_PID", std::process::id().to_string())
            .env("LEMONVPN_DESKTOP_SESSION", &id)
            .env(PHASE, phase)
            .status()
            .unwrap();
        assert_eq!(exit.code(), Some(41), "phase {phase}");
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn replacement_restores_capture_and_off_cancels_a_failed_recovery() {
    assert!(
        platform::managed::core_path().is_none(),
        "run without a real compatibility kernel"
    );
    let adapter = Arc::new(Adapter::default());
    platform::install(adapter.clone()).unwrap();
    let root = std::env::temp_dir().join(format!(
        "lemonvpn-tun-test-{}",
        platform::managed::random_secret().unwrap()
    ));
    std::env::set_var("LEMONVPN_PARENT_PID", std::process::id().to_string());
    std::env::set_var("LEMONVPN_DESKTOP_SESSION", "1".repeat(64));
    let start = || {
        Engine::start(EngineOptions {
            port: 0,
            data_dir: Some(root.clone()),
        })
        .unwrap()
    };
    let status = |engine: &Engine| {
        serde_json::from_str::<serde_json::Value>(&engine.tun_status_json()).unwrap()
    };

    let mut first = start();
    assert!(first.set_tun(true).is_err());
    assert_eq!(status(&first)["desired"], false);
    first.shutdown().unwrap();
    adapter.available.store(true, SeqCst);
    let mut next = start();
    assert_eq!(status(&next)["desired"], false);
    next.set_tun(true).unwrap();
    next.shutdown().unwrap();

    let before = adapter.starts.load(SeqCst);
    adapter.delayed.store(true, SeqCst);
    let mut restored = start();
    wait_for(|| adapter.starts.load(SeqCst) > before);
    let queried = Instant::now();
    assert_eq!(status(&restored)["enabled"], false);
    assert_eq!(status(&restored)["desired"], true);
    assert!(queried.elapsed() < Duration::from_millis(700));
    adapter.delayed.store(false, SeqCst);
    wait_for(|| status(&restored)["enabled"] == true);
    assert_eq!(status(&restored)["desired"], true);
    restored.shutdown().unwrap();

    adapter.available.store(false, SeqCst);
    let before = adapter.starts.load(SeqCst);
    let mut offline = start();
    wait_for(|| adapter.starts.load(SeqCst) > before);
    adapter.unsupported.store(true, SeqCst);
    assert_eq!(status(&offline)["enabled"], false);
    assert_eq!(status(&offline)["desired"], true);
    assert_eq!(
        status(&offline)["supported"],
        true,
        "off must remain available"
    );
    let mut socket = TcpStream::connect(offline.local_addr()).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let body = r#"{"enabled":false}"#;
    write!(socket, "POST /api/v1/tun/set HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
    let mut response = String::new();
    socket.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert_eq!(status(&offline)["desired"], false);
    adapter.unsupported.store(false, SeqCst);
    adapter.available.store(true, SeqCst);
    let cancelled = adapter.starts.load(SeqCst);
    std::thread::sleep(Duration::from_millis(1250));
    assert_eq!(adapter.starts.load(SeqCst), cancelled);
    offline.shutdown().unwrap();
    let mut off = start();
    assert_eq!(status(&off)["desired"], false);
    off.set_tun(true).unwrap();
    off.shutdown().unwrap();

    std::env::set_var("LEMONVPN_DESKTOP_SESSION", "2".repeat(64));
    let mut fresh = start();
    assert_eq!(status(&fresh)["desired"], false);
    fresh.shutdown().unwrap();
    std::fs::remove_dir_all(root).unwrap();
}
