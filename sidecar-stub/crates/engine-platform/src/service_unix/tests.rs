use super::*;
use std::{sync::mpsc, thread};

const PID: u32 = 42;

fn start<P, E>(broker: &Broker<P, E>, process: P, egress: E) {
    let mut slot = broker.for_client(PID, "start").unwrap();
    assert!(slot.is_none());
    *slot = Some(Session::new(PID, process, egress, json!({})));
}

#[test]
fn status_distinguishes_off_dead_restarting_and_running() {
    fn status(s: Option<&mut Session<bool, ()>>) -> Value {
        Session::status(s, |alive| *alive)
    }
    let off = status(None);
    assert_eq!(off["enabled"], false);
    assert!(off["recovering"].is_null());

    let mut s = Session::new(PID, false, (), json!({}));
    s.recovering = Some("  ".into());
    let dead = status(Some(&mut s));
    assert_eq!(dead["enabled"], false);
    assert!(!dead["recovering"].as_str().unwrap().trim().is_empty());
    s.process.take();
    assert!(s.process().is_err());
    s.recovering = Some("retry pending".into());
    let restarting = status(Some(&mut s));
    assert_eq!(restarting["enabled"], false);
    assert_eq!(restarting["recovering"], "retry pending");
    s.restarted(Ok(true), json!({}), Instant::now());
    let running = status(Some(&mut s));
    assert_eq!(running["enabled"], true);
    assert!(running["recovering"].is_null());
}

#[test]
fn only_a_new_session_is_rolled_back_on_lost_ack() {
    let broker = Broker::new();
    let stop = AtomicBool::new(false);
    start(&broker, 1, ());
    assert!(broker.begin(&stop, |_| true).is_none());
    assert!(!broker.accept_reply(false));
    start(&broker, 2, ());
    assert!(broker.accept_reply(true));
    assert!(broker.accept_reply(false));
    assert!(broker.for_client(PID + 1, "stop").is_err());
    let work = broker.begin(&stop, |_| true).unwrap();
    assert_eq!(work.update(|s| *s.process().unwrap()), Some(2));
    assert!(broker.begin(&stop, |_| true).is_none());
    drop(work);
    broker
        .stop(broker.for_client(PID, "stop").unwrap(), Duration::ZERO)
        .unwrap();
    assert!(broker.for_client(PID, "status").unwrap().is_none());
}

#[test]
fn timed_out_stop_during_refresh_prevents_same_pid_replacement_and_writeback() {
    let broker = Broker::new();
    let stop = AtomicBool::new(false);
    start(&broker, 1, ());
    assert!(broker.accept_reply(true));
    let work = broker.begin(&stop, |_| true).unwrap();
    let changed = work.refresh(|_| {
        let slot = broker.for_client(PID, "stop")?;
        assert_eq!(
            broker.stop(slot, Duration::ZERO).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        Ok(true)
    });
    assert_eq!(changed, None);
    assert!(broker.for_client(PID, "start").is_err());
    assert_eq!(work.check().unwrap_err().kind(), io::ErrorKind::Interrupted);
    assert!(work.update(|s| s.process = Some(99)).is_none());
    {
        let mut slot = broker.for_client(PID, "status").unwrap();
        let status = Session::status(slot.as_mut(), |_| true);
        assert_eq!(status["enabled"], false);
        assert!(status["recovering"].is_string());
        let old = slot.as_ref().unwrap();
        assert!(old.egress.is_some());
        assert!(old.reload.is_none());
        assert_eq!(old.process, Some(1));
    }
    drop(work);
    start(&broker, 2, ());
}

#[test]
fn cancelled_restart_discards_unpublished_core_outside_the_session_lock() {
    struct Core<F: Fn()>(F);
    impl<F: Fn()> Drop for Core<F> {
        fn drop(&mut self) {
            (self.0)();
        }
    }

    let unlocked = std::cell::Cell::new(false);
    let broker = Broker::new();
    let stop = AtomicBool::new(false);
    start(&broker, (), ());
    assert!(broker.accept_reply(true));
    let work = broker.begin(&stop, |_| true).unwrap();
    let next = Core(|| unlocked.set(broker.session.try_lock().is_ok()));
    stop.store(true, Ordering::Relaxed);
    assert!(work.update(|_| next).is_none());
    assert!(unlocked.get());
}

#[test]
fn stop_waits_for_process_then_routes_before_reopening() {
    const TIMEOUT: Duration = Duration::from_secs(5);
    struct Resource(
        &'static str,
        mpsc::Sender<&'static str>,
        Option<mpsc::Receiver<()>>,
    );
    impl Drop for Resource {
        fn drop(&mut self) {
            let _ = self.1.send(self.0);
            if let Some(release) = &self.2 {
                let _ = release.recv_timeout(TIMEOUT);
            }
        }
    }

    let broker = Broker::new();
    let stop = AtomicBool::new(false);
    let (tx, events) = mpsc::channel();
    let (release, blocked) = mpsc::channel();
    start(
        &broker,
        Resource("core", tx.clone(), Some(blocked)),
        Resource("routes", tx.clone(), None),
    );
    assert!(broker.accept_reply(true));
    let work = broker.begin(&stop, |_| true).unwrap();
    thread::scope(|scope| {
        scope.spawn(|| {
            let slot = broker.for_client(PID, "stop").unwrap();
            tx.send("stopping").unwrap();
            broker.stop(slot, TIMEOUT).unwrap();
            tx.send("stopped").unwrap();
        });
        assert_eq!(events.recv_timeout(TIMEOUT).unwrap(), "stopping");
        assert!(work.check().is_err());
        scope.spawn(move || drop(work));
        assert_eq!(events.recv_timeout(TIMEOUT).unwrap(), "core");
        assert!(broker.for_client(PID, "start").is_err());
        assert!(events.try_recv().is_err());
        release.send(()).unwrap();
        assert_eq!(events.recv_timeout(TIMEOUT).unwrap(), "routes");
        assert_eq!(events.recv_timeout(TIMEOUT).unwrap(), "stopped");
    });
    start(
        &broker,
        Resource("new", tx.clone(), None),
        Resource("routes", tx, None),
    );
}

#[test]
fn owner_exit_and_service_shutdown_discard_work() {
    let broker = Broker::new();
    let stop = AtomicBool::new(false);
    start(&broker, (), ());
    assert!(broker.accept_reply(true));
    assert!(broker.begin(&stop, |_| false).is_none());
    start(&broker, (), ());
    assert!(broker.accept_reply(true));
    let work = broker.begin(&stop, |_| true).unwrap();
    stop.store(true, Ordering::Relaxed);
    assert!(work.check().is_err());
    drop(work);
    assert!(broker.for_client(PID, "status").unwrap().is_none());
}

#[test]
fn transient_health_failure_clears_and_slow_restarts_back_off_from_completion() {
    let mut s = Session::new(PID, 1, (), json!({}));
    let now = Instant::now();
    s.health_result(Err(io::Error::other("transient")));
    s.health_result(Ok(()));
    assert!(s.recovering.is_none());
    for _ in 0..FAILURE_LIMIT {
        assert!(!s.needs_restart(true, now));
        s.health_result(Err(io::Error::other("offline")));
    }
    assert!(s.needs_restart(true, now));
    s.process.take();
    let finished = now + RETRY_DELAY * 2;
    s.restarted(Err(io::Error::other("start failed")), json!(1), finished);
    assert!(!s.needs_restart(false, finished + RETRY_DELAY - Duration::from_millis(1)));
    let retry = finished + RETRY_DELAY;
    assert!(s.needs_restart(false, retry));
    s.restarted(Ok(2), json!(2), retry);
    assert_eq!(s.config, json!(2));
    assert_eq!(s.next_health, retry + HEALTH_INTERVAL);
    assert!(!s.needs_restart(true, retry + RETRY_DELAY));
}

#[test]
fn reload_keeps_live_status_and_dns_available_but_excludes_config_writes() {
    let broker = Broker::new();
    let stop = AtomicBool::new(false);
    start(&broker, true, ());
    broker.accept_reply(true);
    let work = broker.begin(&stop, |_| true).unwrap();
    work.update(|s| s.phase = Phase::Reloading).unwrap();
    let status = |s: &mut Session<bool, ()>| Session::status(Some(s), |p| *p);
    assert_eq!(work.update(status).unwrap()["enabled"], true);
    assert!(broker
        .for_client(PID, "dns_endpoint")
        .unwrap()
        .as_ref()
        .unwrap()
        .process()
        .is_ok());
    for action in ["dns_settings", "process_rules"] {
        assert!(broker.for_client(PID, action).is_err());
    }
    work.update(|s| s.process = Some(false)).unwrap();
    assert_eq!(work.update(status).unwrap()["enabled"], false);
    let slot = broker.for_client(PID, "stop").unwrap();
    assert_eq!(
        broker.stop(slot, Duration::ZERO).unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert!(work.check().is_err());
    drop(work);
    assert!(broker.for_client(PID, "start").unwrap().is_none());
}

#[test]
fn pending_route_change_survives_retry_delay_and_network_errors() {
    let broker = Broker::new();
    let stop = AtomicBool::new(false);
    start(&broker, (), ());
    broker.accept_reply(true);
    let work = broker.begin(&stop, |_| true).unwrap();
    work.refresh(|_| Ok(true)).unwrap();
    let now = Instant::now();
    work.update(|s| s.reloaded(Err(io::Error::other("busy")), now))
        .unwrap();
    assert!(work.refresh(|_| Err(io::Error::other("offline"))).is_none());
    work.refresh(|_| Ok(false)).unwrap();
    work.update(|s| {
        assert_eq!(s.reload, Some(Reload::RoutesChanged));
        assert_eq!(s.retry_at, now + RETRY_DELAY);
        s.reloaded(Ok(()), s.retry_at);
        assert!(s.reload.is_none());
        assert!(s.recovering.is_none());
    })
    .unwrap();
}
