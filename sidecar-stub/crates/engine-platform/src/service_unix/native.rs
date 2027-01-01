use super::*;
use crate::{
    egress::Egress,
    managed::{CoreProcess, TunReload},
    tun_bridge,
};
use std::thread;

static BROKER: Broker<CoreProcess, Egress> = Broker::new();

#[cfg(target_os = "macos")]
pub(crate) fn occupied(pid: u32) -> io::Result<bool> {
    Ok(BROKER.for_client(pid, "lan")?.is_some())
}

pub(crate) fn accept_reply(acknowledged: bool) {
    if !BROKER.accept_reply(acknowledged) {
        crate::dns_artifact::clear();
    }
}

fn check_running(stop: &AtomicBool) -> io::Result<()> {
    if stop.load(Ordering::Relaxed) {
        return Err(io::Error::other("TUN 服务正在停止"));
    }
    Ok(())
}

// Both platform socket servers authenticate the peer before dispatch.
pub(crate) fn handle(pid: u32, value: Value, stop: &AtomicBool) -> io::Result<Value> {
    let action = value.get("action").and_then(Value::as_str).unwrap_or("");
    let mut session = BROKER.for_client(pid, action)?;
    match action {
        "start" => {
            check_running(stop)?;
            if let Some(s) = session.as_mut() {
                return if s.process.as_mut().is_some_and(CoreProcess::alive) {
                    Ok(json!({"ok":true,"enabled":true}))
                } else {
                    Err(io::Error::other("TUN 内核恢复中"))
                };
            }
            #[cfg(target_os = "linux")]
            {
                if let Some(reason) = crate::egress::foreign_tun()? {
                    return Err(io::Error::other(reason));
                }
                if std::path::Path::new("/sys/class/net/LemonVPN").exists() {
                    return Err(io::Error::other("上一个 TUN 内核尚未退出，请稍后重试"));
                }
                crate::egress::cleanup_stale()?;
                crate::egress::capture_slots_available()?;
            }
            let port = value
                .get("router_port")
                .and_then(Value::as_u64)
                .filter(|p| *p >= 1024 && *p <= 65535)
                .ok_or_else(|| io::Error::other("无效引擎端口"))? as u16;
            let password = value
                .get("password")
                .and_then(Value::as_str)
                .ok_or_else(|| io::Error::other("缺少桥接凭证"))?;
            let dns_port = value
                .get("dns_port")
                .and_then(Value::as_u64)
                .filter(|p| *p >= 1024 && *p <= 65535)
                .ok_or_else(|| io::Error::other("无效 DNS 端口"))?
                as u16;
            let mut config = tun_bridge::configuration(port, dns_port, password)?;
            crate::dns_settings::DnsSettings::from_request(&value)?.apply(&mut config);
            tun_bridge::apply_processes(&mut config, &tun_bridge::process_list(&value)?)?;
            // RAII also rolls back when secret generation/core startup fails.
            let egress = crate::egress::Egress::new()?;
            let binary = std::env::current_exe()?
                .parent()
                .ok_or_else(|| io::Error::other("无效服务目录"))?
                .join(crate::managed::CORE_BINARY_NAME);
            let directory = binary
                .parent()
                .ok_or_else(|| io::Error::other("无效服务目录"))?
                .join("runtime");
            check_running(stop)?;
            let process = tun_bridge::start_tun_core(&binary, directory, &mut config)?;
            check_running(stop)?;
            *session = Some(Session::new(pid, process, egress, config));
            Ok(json!({"ok":true,"enabled":true}))
        }
        "dns_artifact_begin" | "dns_artifact_part" | "dns_artifact_commit" => {
            crate::dns_artifact::handle(&value).unwrap()
        }
        "dns_settings" => {
            let settings = crate::dns_settings::DnsSettings::from_request(&value)?;
            let session = session
                .as_mut()
                .ok_or_else(|| io::Error::other("TUN 未运行"))?;
            let mut next = session.config.clone();
            settings.apply(&mut next);
            crate::dns_settings::hot_apply(session.process()?, &session.config, &next)?;
            session.config = next;
            Ok(
                json!({"ok":true,"enabled":true,"dns_settings_version":3,"dns_settings_sha256":crate::dns_artifact::settings_digest(&settings)?}),
            )
        }
        "process_rules" => {
            let names = tun_bridge::process_list(&value)?;
            let session = session
                .as_mut()
                .ok_or_else(|| io::Error::other("TUN 未运行"))?;
            let mut next = session.config.clone();
            tun_bridge::apply_processes(&mut next, &names)?;
            session.process()?.configure(next.clone())?;
            session.config = next;
            Ok(json!({"ok":true,"enabled":true}))
        }
        "flush_fakeip" => {
            let session = session
                .as_ref()
                .ok_or_else(|| io::Error::other("TUN 未运行"))?;
            session
                .process()?
                .request("POST", "/cache/fakeip/flush", None)?;
            Ok(json!({"ok":true,"enabled":true}))
        }
        "connections" => {
            let session = session
                .as_ref()
                .ok_or_else(|| io::Error::other("TUN 未运行"))?;
            let raw = session.process()?.request("GET", "/connections", None)?;
            Ok(tun_bridge::compact_connections_response(&raw))
        }
        "dns_endpoint" => {
            let session = session
                .as_ref()
                .ok_or_else(|| io::Error::other("TUN 未运行"))?;
            session.process()?;
            Ok(json!({"ok":true,"address":session.config["dns"]["listen"]}))
        }
        "flush_dns" => {
            let session = session
                .as_ref()
                .ok_or_else(|| io::Error::other("TUN 未运行"))?;
            session
                .process()?
                .request("POST", "/cache/dns/flush", None)?;
            Ok(json!({"ok":true,"enabled":true}))
        }
        "stop" => {
            BROKER.stop(session, Duration::from_secs(14))?;
            crate::dns_artifact::clear();
            Ok(json!({"ok":true,"enabled":false}))
        }
        "status" => Ok(Session::status(session.as_mut(), CoreProcess::alive)),
        _ => Err(io::Error::other("未知服务操作")),
    }
}

pub(crate) fn watch(stop: &AtomicBool, owner_alive: fn(u32) -> bool) {
    while !stop.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(250));
        if let Some(work) = BROKER.begin(stop, owner_alive) {
            tick(&work);
        }
    }
    BROKER.session.lock().unwrap().take();
}

type Recovery<'a> = Work<'a, CoreProcess, Egress>;

enum Action {
    Restart(Option<CoreProcess>, Value),
    Reload(TunReload, Reload),
}

fn tick(work: &Recovery<'_>) {
    let Some(()) = work.refresh(|egress| {
        let changed = egress.refresh()?;
        if !egress.routes.any() {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "等待网络恢复"));
        }
        Ok(changed)
    }) else {
        return;
    };

    let probe = work
        .update(|s| {
            if s.next_health > Instant::now() || !s.process.as_mut().is_some_and(CoreProcess::alive)
            {
                return None;
            }
            s.next_health = Instant::now() + HEALTH_INTERVAL;
            s.process.as_ref().map(|p| p.health_probe(s.config.clone()))
        })
        .flatten();
    if let Some(probe) = probe {
        let health = probe.verify();
        work.update(|s| {
            if s.process.as_ref().is_some_and(|p| p.matches_probe(&probe))
                && s.config["dns"]["listen"].as_str() == probe.dns_listen()
            {
                s.health_result(health);
            }
        });
    }

    let action = work
        .update(|s| {
            let alive = s.process.as_mut().is_some_and(CoreProcess::alive);
            let now = Instant::now();
            if s.needs_restart(alive, now) {
                Some(Action::Restart(s.process.take(), s.config.clone()))
            } else if alive && s.health_failures == 0 && now >= s.retry_at {
                let reload = s.reload?;
                let controller = s.process.as_ref()?.tun_reload(s.config.clone());
                s.phase = Phase::Reloading;
                Some(Action::Reload(controller, reload))
            } else {
                None
            }
        })
        .flatten();
    match action {
        Some(Action::Restart(previous, mut config)) => {
            if let Some(mut previous) = previous {
                previous.terminate_failed_tun();
            }
            let result = restart(work, &mut config);
            work.update(|s| s.restarted(result, config, Instant::now()));
        }
        Some(Action::Reload(controller, reason)) => {
            let result = controller.run(reason == Reload::RoutesChanged, || work.check());
            work.update(|s| s.reloaded(result, Instant::now()));
        }
        None => {}
    }
}

fn restart(work: &Recovery<'_>, config: &mut Value) -> io::Result<CoreProcess> {
    work.check()?;
    let executable = std::env::current_exe()?;
    let directory = executable
        .parent()
        .ok_or_else(|| io::Error::other("无效服务目录"))?;
    let next = tun_bridge::start_tun_core(
        &directory.join(crate::managed::CORE_BINARY_NAME),
        directory.join("runtime"),
        config,
    )?;
    next.tun_reload(config.clone()).run(true, || work.check())?;
    Ok(next)
}
