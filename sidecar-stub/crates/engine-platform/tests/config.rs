use lemonvpn_engine_platform::{
    dns_settings::{is_builtin_exclusion, DnsSettings},
    tun_bridge, Ipv4Route, Platform, PortablePlatform, TunConfig,
};
use std::net::Ipv4Addr;

#[test]
fn rejects_inconsistent_stack_addresses_and_invalid_route_prefixes() {
    let mut config = TunConfig::default();
    assert!(config.validate().is_ok());
    config.host_address = config.stack_address;
    assert!(config.validate().is_err());
    config.host_address = Ipv4Addr::new(192, 0, 2, 1);
    assert!(config.validate().is_err());
    config = TunConfig::default();
    config.prefix_len = 33;
    assert!(config.validate().is_err());
    config = TunConfig::default();
    config.routes = vec![Ipv4Route {
        network: Ipv4Addr::UNSPECIFIED,
        prefix_len: 33,
    }];
    assert!(config.validate().is_err());
}

#[test]
fn portable_backend_reports_missing_tun_instead_of_a_false_success() {
    assert!(!PortablePlatform.tun_supported());
    assert!(matches!(PortablePlatform.open_tun(&TunConfig::default()),
        Err(error) if error.kind() == std::io::ErrorKind::Unsupported));
}

#[test]
fn tun_configuration_excludes_cloudflare_tunnel_ranges_and_domains() {
    let password = "a".repeat(64);
    let mut config = tun_bridge::configuration(18080, 1053, &password).expect("tun config");
    let initial_excludes: Vec<&str> = config["tun"]["route-exclude-address"]
        .as_array()
        .expect("route-exclude-address array")
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    for cidr in [
        "127.0.0.0/8",
        "::1/128",
        "198.41.192.0/24",
        "198.41.200.0/24",
        "2606:4700:a0::/48",
        "2606:4700:a8::/48",
    ] {
        assert!(initial_excludes.contains(&cidr), "missing {cidr}");
    }

    let mut settings = DnsSettings::default();
    settings.ipv6_enabled = false;
    settings.filters = vec!["+.argotunnel.com".into()];
    settings.apply(&mut config);

    let ipv4_excludes: Vec<&str> = config["tun"]["route-exclude-address"]
        .as_array()
        .expect("ipv4 route-exclude-address")
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert_eq!(
        ipv4_excludes,
        vec!["127.0.0.0/8", "198.41.192.0/24", "198.41.200.0/24"]
    );

    let filters: Vec<&str> = config["dns"]["fake-ip-filter"]
        .as_array()
        .expect("fake-ip-filter")
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert_eq!(
        filters.iter().filter(|&&entry| entry == "+.argotunnel.com").count(),
        1,
        "user and built-in tunnel exclusions must not duplicate"
    );
    assert!(filters.contains(&"+.cftunnel.com"));
    assert!(is_builtin_exclusion("region1.v2.argotunnel.com"));
    assert!(is_builtin_exclusion("edge.cftunnel.com"));
    assert!(!is_builtin_exclusion("example.com"));
}
