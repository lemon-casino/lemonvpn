//! Shared LemonVPN engine: protocols, configuration, API and user-space IP stack.
//!
//! The desktop sidecar is a thin host for this library. Platform-specific device,
//! routing and socket operations belong to `platform`. Embedded hosts can install
//! a backend before startup; no desktop shell or process exit is required here.
//! There is currently one configuration and platform backend per process.

mod api;
mod admission;
mod base64;
mod compat;
mod config;
mod connections;
mod control;
mod crypto;
mod dns;
mod dns_local;
mod desktop_proxy;
mod dial;
mod io_budget;
mod dns_settings;
mod dns_server;
mod dns_transport;
mod dns_wire_cache;
mod domain_regex;
mod events;
mod fetch;
mod flows;
mod geodata;
mod geodata_updates;
mod group_filter;
mod group_policy;
mod http;
mod hysteria2;
mod json;
mod lan;
mod lan_udp;
mod logs;
pub mod mcp;
mod mitm;
mod outbound;
mod outbounds;
mod probes;
mod providers;
mod proxy;
mod rules_runtime;
mod runtime;
mod sha256;
mod shadowsocks;
mod share;
mod socks5;
mod state;
mod storage;
mod tls;
mod trojan;
mod tun;
mod tunnel;
mod vless;
mod vmess;

pub use lemonvpn_engine_platform as platform;
pub use runtime::{Engine, EngineOptions};
