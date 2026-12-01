//! Keep private names and reverse discovery on the local network.
use std::{io, net::{IpAddr, SocketAddr}};
pub(crate) const POOL: &str = "system-local";
pub(crate) fn private_name(name: &str) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    if ["localhost", "local", "lan", "localdomain", "home.arpa"]
        .iter()
        .any(|suffix| name == *suffix || name.ends_with(&format!(".{suffix}")))
    {
        return true;
    }
    if let Some(prefix) = name.strip_suffix(".in-addr.arpa") {
        let Some(mut octets) = prefix
            .split('.')
            .map(|v| v.parse::<u8>().ok())
            .collect::<Option<Vec<u8>>>()
        else {
            return false;
        };
        if !(1..=4).contains(&octets.len()) {
            return false;
        }
        octets.reverse();
        return matches!(
            octets.as_slice(),
            [10, ..] | [127, ..] | [192, 168, ..] | [169, 254, ..]
        ) || octets.len() >= 2 && octets[0] == 172 && (16..=31).contains(&octets[1]);
    }
    name.ends_with(".c.f.ip6.arpa")
        || name.ends_with(".d.f.ip6.arpa")
        || [
            "8.e.f.ip6.arpa",
            "9.e.f.ip6.arpa",
            "a.e.f.ip6.arpa",
            "b.e.f.ip6.arpa",
        ]
        .iter()
        .any(|suffix| name == *suffix || name.ends_with(&format!(".{suffix}")))
        || name == format!("1.{}ip6.arpa", "0.".repeat(31))
}
pub(crate) fn exchange(query: &[u8], servers: Vec<SocketAddr>) -> io::Result<Vec<u8>> {
    let (name, end) = crate::dns::read_name(query, 12)?;
    if name.trim_end_matches('.').eq_ignore_ascii_case("localhost")
        || name
            .trim_end_matches('.')
            .to_ascii_lowercase()
            .ends_with(".localhost")
    {
        let kind = query
            .get(end..end + 2)
            .and_then(|b| b.try_into().ok())
            .map(u16::from_be_bytes)
            .unwrap_or(0);
        let data = match kind {
            1 => vec![127, 0, 0, 1],
            28 if crate::dns_settings::current()?.ipv6_enabled => {
                std::net::Ipv6Addr::LOCALHOST.octets().to_vec()
            }
            _ => vec![],
        };
        let mut reply = crate::dns::empty_reply(query, 0)?;
        if !data.is_empty() {
            reply[7] = 1;
            reply.extend_from_slice(&[0xc0, 0x0c]);
            reply.extend_from_slice(&kind.to_be_bytes());
            reply.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
            reply.extend_from_slice(&(data.len() as u16).to_be_bytes());
            reply.extend(data);
        }
        return Ok(reply);
    }
    let ipv6 = crate::dns_settings::current()?.ipv6_enabled;
    let mut last = None;
    for (index, server) in servers.into_iter().enumerate() {
        let local = match server.ip() {
            IpAddr::V4(ip) => ip.is_private() || ip.is_loopback() || ip.is_link_local(),
            IpAddr::V6(ip) => {
                ipv6 && (ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local())
            }
        };
        // The same listener on port 53 would recurse into this request.
        if !local || crate::dns_server::owns_server(server) {
            continue;
        }
        let resolver = crate::rules_runtime::model::Resolver {
            id: format!("local-{index}"),
            name: "局域网解析".into(),
            // Keep the scoped address separate because a URL cannot hold its interface ID.
            url: format!("udp://{}", std::net::SocketAddr::new(server.ip(), server.port())),
            timeout_ms: 1500,
            ..Default::default()
        };
        match crate::dns_transport::exchange_local(&resolver, query, server) {
            Ok(reply) => return Ok(reply),
            Err(error) => last = Some(error),
        }
    }
    if let Some(error) = last {
        return Err(error);
    }
    // No LAN resolver is available. Refuse without leaking the name upstream.
    crate::dns::empty_reply(query, 5)
}
