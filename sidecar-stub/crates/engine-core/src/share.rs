//! Share links: the one representation of a proxy node.
//!
//! A subscription body or an inline node is parsed into a [`Share`] that keeps
//! the link verbatim, so the outbound layer can read the protocol parameters
//! from the same text the configuration shows. Clash-style YAML proxies have no
//! link of their own and are converted to the equivalent share link.

use std::collections::BTreeMap;

use crate::base64;
use crate::json;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Share {
    /// `vless`, `vmess`, `trojan`, `ss` or `hysteria2`.
    pub protocol: String,
    pub host: String,
    pub port: u16,
    /// UUID for VLESS/VMess, password for Trojan/Hysteria2, `method:password` for Shadowsocks.
    pub secret: String,
    pub name: Option<String>,
    pub link: String,
    pub tls: bool,
    pub reality: bool,
    pub sni: Option<String>,
}

/// Parses one share link. The error is a sanitized reason safe to return to the
/// caller: it never contains the link's credentials.
pub fn parse(link: &str) -> Result<Share, String> {
    parse_link(link, true)
}

/// Keep older saved entries addressable so rules cannot silently fall back;
/// the outbound rejects these entries until the dependency is configured.
pub(crate) fn parse_stored(link: &str) -> Result<Share, String> {
    parse_link(link, false)
}

fn parse_link(link: &str, validate_dialer: bool) -> Result<Share, String> {
    let link = link.trim();
    let Some((scheme, rest)) = link.split_once("://") else {
        return Err("分享链接缺少 scheme".to_owned());
    };
    let lower_scheme = scheme.to_ascii_lowercase();
    match lower_scheme.as_str() {
        "mihomo" => {
            let value = decode_native(rest)?;
            if validate_dialer {
                validate_native_dialer(&value)?;
            }
            native_share(value)
        }
        "vless" => parse_vless(link, rest),
        "vmess" => parse_vmess(link, rest),
        "trojan" | "trojan-go" => parse_trojan(&lower_scheme, link, rest),
        "ss" => parse_ss(link, rest),
        "ssr" => parse_ssr(rest),
        "socks" | "socks5" | "socks5h" => parse_socks(rest),
        "hysteria2" | "hy2" => parse_hysteria2(link, rest),
        "hysteria" | "hy" => parse_hysteria1(rest),
        "tuic" => parse_tuic(rest),
        "anytls" => parse_anytls(rest),
        other => Err(format!("不支持分享链接协议 `{other}`")),
    }
}

fn non_empty_trimmed(value: Option<&String>) -> Option<String> {
    value
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn first_host_value(value: Option<&String>) -> Option<String> {
    value
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn strip_ipv6_brackets(host: &str) -> String {
    let trimmed = host.trim();
    trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed)
        .trim()
        .to_owned()
}

fn parse_vless(link: &str, rest: &str) -> Result<Share, String> {
    let (authority, query, name) = split_link(rest);
    let params = query_params(query);
    if !authority.contains('@') {
        let (raw_body, _, _) = split_opaque_link(rest);
        if let Some(decoded) = base64::decode_flexible(raw_body)
            .or_else(|| base64::decode_flexible(raw_body.trim_end_matches('/')))
        {
            let text = String::from_utf8_lossy(&decoded);
            if let Some((userinfo, hostport)) = text.trim().rsplit_once('@') {
                let raw_uuid = userinfo
                    .rsplit_once(':')
                    .map(|(_, id)| id)
                    .unwrap_or(userinfo);
                let uuid = normalize_uuid(raw_uuid)
                    .ok_or_else(|| "VLESS 链接缺少有效的 UUID".to_owned())?;
                let (host, port) = host_port(hostport)?;
                return build_shadowrocket_vless(uuid, host, port, &params, name);
            }
        }
    }
    let (raw_uuid, host, port) = split_authority(authority)?;
    let uuid =
        normalize_uuid(&raw_uuid).ok_or_else(|| "VLESS 链接缺少有效的 UUID".to_owned())?;
    let security = params
        .get("security")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let reality = security == "reality";
    let tls = reality
        || matches!(security.as_str(), "tls" | "xtls")
        || params
            .get("tls")
            .is_some_and(|value| matches!(value.trim().to_ascii_lowercase().as_str(), "1" | "true" | "tls"));
    let sni = non_empty_trimmed(params.get("sni"))
        .or_else(|| non_empty_trimmed(params.get("peer")))
        .or_else(|| non_empty_trimmed(params.get("servername")))
        .or_else(|| {
            if tls && !reality {
                first_host_value(params.get("host").or_else(|| params.get("obfsparam")))
            } else {
                None
            }
        });
    let resolved_name = name
        .or_else(|| non_empty_trimmed(params.get("remarks")))
        .or_else(|| non_empty_trimmed(params.get("remark")))
        .or_else(|| non_empty_trimmed(params.get("ps")));
    let canonical_link = if raw_uuid == uuid && link.starts_with("vless://") {
        link.to_owned()
    } else {
        let host_fmt = format_host_for_uri(&host);
        let mut rebuilt = format!("vless://{uuid}@{host_fmt}:{port}");
        if !query.is_empty() {
            rebuilt.push('?');
            rebuilt.push_str(query);
        }
        if let Some(n) = &resolved_name {
            rebuilt.push('#');
            rebuilt.push_str(&percent_encode(n));
        }
        rebuilt
    };
    Ok(Share {
        protocol: "vless".to_owned(),
        host,
        port,
        secret: uuid,
        name: resolved_name,
        link: canonical_link,
        tls,
        reality,
        sni,
    })
}

fn build_shadowrocket_vless(
    uuid: String,
    host: String,
    port: u16,
    params: &BTreeMap<String, String>,
    fragment_name: Option<String>,
) -> Result<Share, String> {
    let obfs = params
        .get("obfs")
        .or_else(|| params.get("type"))
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let net = match obfs.as_str() {
        "websocket" | "ws" => "ws",
        "grpc" | "gun" => "grpc",
        "h2" | "http2" => "h2",
        "http" => "http",
        "httpupgrade" => "httpupgrade",
        "xhttp" | "splithttp" => "xhttp",
        _ => "tcp",
    };
    let reality = params.get("pbk").is_some_and(|v| !v.trim().is_empty())
        || params
            .get("security")
            .is_some_and(|v| v.eq_ignore_ascii_case("reality"));
    let tls = reality
        || params
            .get("tls")
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "tls"))
        || params
            .get("security")
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "tls" | "xtls"));
    let ws_host = non_empty_trimmed(params.get("obfsparam").or_else(|| params.get("host")));
    let sni = non_empty_trimmed(params.get("peer").or_else(|| params.get("sni")))
        .or_else(|| if tls && !reality { ws_host.clone() } else { None });
    let name = fragment_name
        .or_else(|| non_empty_trimmed(params.get("remarks")))
        .or_else(|| non_empty_trimmed(params.get("remark")));
    let mut q = vec![format!("type={net}")];
    if reality {
        q.push("security=reality".to_owned());
        if let Some(pbk) = non_empty_trimmed(params.get("pbk")) {
            q.push(format!("pbk={}", percent_encode(&pbk)));
        }
        if let Some(sid) = non_empty_trimmed(params.get("sid")) {
            q.push(format!("sid={}", percent_encode(&sid)));
        }
    } else if tls {
        q.push("security=tls".to_owned());
    }
    if let Some(sni_val) = &sni {
        q.push(format!("sni={}", percent_encode(sni_val)));
    }
    if let Some(h) = &ws_host {
        q.push(format!("host={}", percent_encode(h)));
    }
    if let Some(path) = non_empty_trimmed(params.get("path")) {
        if net == "grpc" {
            q.push(format!("serviceName={}", percent_encode(&path)));
        } else {
            q.push(format!("path={}", percent_encode(&path)));
        }
    }
    if let Some(flow) = non_empty_trimmed(params.get("flow").or_else(|| params.get("xtls"))) {
        let mapped_flow = if flow == "2" {
            "xtls-rprx-vision"
        } else {
            flow.as_str()
        };
        if mapped_flow != "none" && mapped_flow != "0" {
            q.push(format!("flow={}", percent_encode(mapped_flow)));
        }
    }
    if params
        .get("allowinsecure")
        .or_else(|| params.get("insecure"))
        .is_some_and(|v| matches!(v.trim(), "1" | "true"))
    {
        q.push("allowInsecure=1".to_owned());
    }
    let host_fmt = format_host_for_uri(&host);
    let mut rebuilt = format!("vless://{uuid}@{host_fmt}:{port}?{}", q.join("&"));
    if let Some(n) = &name {
        rebuilt.push('#');
        rebuilt.push_str(&percent_encode(n));
    }
    Ok(Share {
        protocol: "vless".to_owned(),
        host,
        port,
        secret: uuid,
        name,
        link: rebuilt,
        tls,
        reality,
        sni,
    })
}

fn format_host_for_uri(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

fn parse_vmess(link: &str, rest: &str) -> Result<Share, String> {
    let (raw_body, query, name) = split_opaque_link(rest);
    if raw_body.contains('@') {
        return parse_vmess_uri(raw_body, query, name);
    }
    let (decoded_text, mut needs_canonical) = decode_vmess_body(raw_body)?;
    let trimmed = decoded_text.trim_matches(|c: char| c.is_whitespace() || c == '\0');
    if !trimmed.starts_with('{') {
        if trimmed.contains('@') {
            return parse_vmess_shadowrocket(trimmed, query, name);
        }
        return Err("VMess 链接不是有效的 JSON".to_owned());
    }
    let mut value: serde_json::Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(_) => {
            // Retry stripping a trailing URL slash `/` if one was appended after Base64.
            let stripped = raw_body.trim_end_matches('/');
            if stripped != raw_body {
                let (alt_text, _) = decode_vmess_body(stripped)?;
                needs_canonical = true;
                serde_json::from_str(alt_text.trim_matches(|c: char| c.is_whitespace() || c == '\0'))
                    .map_err(|_| "VMess 链接不是有效的 JSON".to_owned())?
            } else {
                return Err("VMess 链接不是有效的 JSON".to_owned());
            }
        }
    };
    let object = value
        .as_object()
        .ok_or_else(|| "VMess 链接不是有效的 JSON".to_owned())?;
    let string_field = |obj: &serde_json::Map<String, serde_json::Value>, key: &str| -> Option<String> {
        match obj.get(key)? {
            serde_json::Value::String(s) => Some(s.clone()),
            serde_json::Value::Number(n) => Some(n.to_string()),
            serde_json::Value::Bool(b) => Some(if *b { "true" } else { "false" }.to_owned()),
            _ => None,
        }
    };
    let raw_id = string_field(object, "id").ok_or_else(|| "VMess 链接缺少 id".to_owned())?;
    let uuid =
        normalize_uuid(&raw_id).ok_or_else(|| "VMess 链接缺少有效的 UUID".to_owned())?;
    if raw_id != uuid {
        needs_canonical = true;
    }
    let raw_host = string_field(object, "add")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "VMess 链接缺少 add".to_owned())?;
    let host = strip_ipv6_brackets(&raw_host);
    if host.is_empty() {
        return Err("VMess 链接缺少 add".to_owned());
    }
    if host != raw_host {
        needs_canonical = true;
    }
    let port = parse_json_port(object.get("port"))
        .ok_or_else(|| "VMess 链接缺少有效端口".to_owned())?;
    let raw_tls = string_field(object, "tls")
        .or_else(|| string_field(object, "security"))
        .unwrap_or_default();
    let tls = matches!(
        raw_tls.trim().to_ascii_lowercase().as_str(),
        "tls" | "true" | "1" | "xtls" | "reality" | "ssl"
    );
    let raw_tls_exact = object.get("tls").and_then(serde_json::Value::as_str);
    if tls && raw_tls_exact != Some("tls") {
        needs_canonical = true;
    }
    let ws_host = string_field(object, "host")
        .and_then(|s| s.split(',').next().map(str::trim).map(str::to_owned))
        .filter(|s| !s.is_empty());
    let explicit_sni = string_field(object, "sni")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let peer_sni = string_field(object, "peer")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let sni = explicit_sni
        .clone()
        .or(peer_sni)
        .or_else(|| if tls { ws_host } else { None });
    if explicit_sni.is_none() && sni.is_some() {
        needs_canonical = true;
    }
    let params = if query.is_empty() {
        BTreeMap::new()
    } else {
        needs_canonical = true;
        query_params(query)
    };
    let resolved_name = name
        .or_else(|| non_empty_trimmed(params.get("remarks")))
        .or_else(|| string_field(object, "ps").map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()))
        .or_else(|| string_field(object, "remarks").map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()));

    let final_link = if !needs_canonical && link.starts_with("vmess://") {
        link.to_owned()
    } else {
        let obj = value.as_object_mut().unwrap();
        obj.insert("id".to_owned(), serde_json::Value::String(uuid.clone()));
        obj.insert("add".to_owned(), serde_json::Value::String(host.clone()));
        obj.insert("port".to_owned(), serde_json::Value::String(port.to_string()));
        obj.insert(
            "tls".to_owned(),
            serde_json::Value::String(if tls { "tls" } else { "" }.to_owned()),
        );
        if let Some(sni_val) = &sni {
            obj.insert("sni".to_owned(), serde_json::Value::String(sni_val.clone()));
        }
        if let Some(n) = &resolved_name {
            obj.insert("ps".to_owned(), serde_json::Value::String(n.clone()));
        }
        format!("vmess://{}", base64::encode(value.to_string().as_bytes()))
    };
    Ok(Share {
        protocol: "vmess".to_owned(),
        host,
        port,
        secret: uuid,
        name: resolved_name,
        link: final_link,
        tls,
        reality: false,
        sni,
    })
}

fn decode_vmess_body(raw_body: &str) -> Result<(String, bool), String> {
    if let Some(mut bytes) = base64::decode(raw_body) {
        while bytes.last() == Some(&0) {
            bytes.pop();
        }
        match String::from_utf8(bytes) {
            Ok(text) => return Ok((text, false)),
            Err(err) => {
                return Ok((
                    String::from_utf8_lossy(&err.into_bytes()).into_owned(),
                    true,
                ));
            }
        }
    }
    let mut bytes = base64::decode_flexible(raw_body)
        .ok_or_else(|| "VMess 链接不是有效的 Base64".to_owned())?;
    while bytes.last() == Some(&0) {
        bytes.pop();
    }
    Ok((String::from_utf8_lossy(&bytes).into_owned(), true))
}

fn parse_json_port(value: Option<&serde_json::Value>) -> Option<u16> {
    let value = value?;
    if let Some(n) = value.as_u64() {
        return u16::try_from(n).ok().filter(|&p| p != 0);
    }
    if let Some(f) = value.as_f64() {
        if f.is_finite() && f >= 1.0 && f <= 65535.0 && f.fract() == 0.0 {
            return Some(f as u16);
        }
    }
    let text = value.as_str()?.trim();
    text.parse::<u16>().ok().filter(|&p| p != 0)
}

fn parse_vmess_uri(
    authority: &str,
    query: &str,
    fragment_name: Option<String>,
) -> Result<Share, String> {
    let authority = authority.trim_end_matches('/');
    let (userinfo, host, port) = split_authority(authority)?;
    let (cipher_from_user, raw_uuid) = match userinfo.split_once(':') {
        Some((c, u)) => (Some(c.trim()), u.trim()),
        None => (None, userinfo.trim()),
    };
    let uuid =
        normalize_uuid(raw_uuid).ok_or_else(|| "VMess 链接缺少有效的 UUID".to_owned())?;
    let params = query_params(query);
    build_canonical_vmess_from_params(uuid, host, port, cipher_from_user, &params, fragment_name)
}

fn parse_vmess_shadowrocket(
    decoded_authority: &str,
    query: &str,
    fragment_name: Option<String>,
) -> Result<Share, String> {
    let (authority_part, inner_query) = match decoded_authority.split_once('?') {
        Some((a, q)) => (a.trim_end_matches('/'), q),
        None => (decoded_authority.trim_end_matches('/'), ""),
    };
    let (userinfo, hostport) = authority_part
        .rsplit_once('@')
        .ok_or_else(|| "VMess 链接不是有效的 JSON".to_owned())?;
    let (host, port) = host_port(hostport)?;
    let unescaped_user = percent_decode(userinfo);
    let (cipher_from_user, raw_uuid) = match unescaped_user.split_once(':') {
        Some((c, u)) => (Some(c.trim()), u.trim()),
        None => (None, unescaped_user.trim()),
    };
    let uuid =
        normalize_uuid(raw_uuid).ok_or_else(|| "VMess 链接缺少有效的 UUID".to_owned())?;
    let mut params = query_params(inner_query);
    for (k, v) in query_params(query) {
        params.insert(k, v);
    }
    build_canonical_vmess_from_params(uuid, host, port, cipher_from_user, &params, fragment_name)
}

fn build_canonical_vmess_from_params(
    uuid: String,
    host: String,
    port: u16,
    cipher_from_user: Option<&str>,
    params: &BTreeMap<String, String>,
    fragment_name: Option<String>,
) -> Result<Share, String> {
    let raw_net = params
        .get("type")
        .or_else(|| params.get("net"))
        .or_else(|| params.get("obfs"))
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let header_type = params
        .get("headertype")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let (net, typ) = match raw_net.as_str() {
        "ws" | "websocket" => ("ws", "none"),
        "grpc" | "gun" => ("grpc", "none"),
        "h2" | "http2" => ("h2", "none"),
        "httpupgrade" => ("httpupgrade", "none"),
        "xhttp" | "splithttp" => ("xhttp", "none"),
        "http" => ("tcp", "http"),
        "kcp" | "mkcp" => ("kcp", if header_type.is_empty() { "none" } else { header_type.as_str() }),
        _ if header_type == "http" => ("tcp", "http"),
        _ => ("tcp", "none"),
    };
    let scy = cipher_from_user
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| non_empty_trimmed(params.get("encryption").or_else(|| params.get("scy"))))
        .unwrap_or_else(|| "auto".to_owned());
    let aid = params
        .get("aid")
        .or_else(|| params.get("alterid"))
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let security = params
        .get("security")
        .or_else(|| params.get("tls"))
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let tls = matches!(security.as_str(), "tls" | "1" | "true" | "xtls" | "ssl");
    let ws_host = non_empty_trimmed(
        params
            .get("host")
            .or_else(|| params.get("obfsparam"))
            .or_else(|| params.get("wshost")),
    );
    let path = non_empty_trimmed(params.get("servicename").or_else(|| params.get("path")))
        .unwrap_or_default();
    let sni = non_empty_trimmed(params.get("sni").or_else(|| params.get("peer")))
        .or_else(|| if tls { first_host_value(ws_host.as_ref()) } else { None });
    let name = fragment_name
        .or_else(|| non_empty_trimmed(params.get("remarks")))
        .or_else(|| non_empty_trimmed(params.get("remark")))
        .or_else(|| non_empty_trimmed(params.get("ps")));
    let mut obj = serde_json::json!({
        "v": "2",
        "ps": name.clone().unwrap_or_default(),
        "add": host,
        "port": port.to_string(),
        "id": uuid,
        "aid": aid.to_string(),
        "scy": scy,
        "net": net,
        "type": typ,
        "host": ws_host.unwrap_or_default(),
        "path": path,
        "tls": if tls { "tls" } else { "" },
        "sni": sni.clone().unwrap_or_default(),
    });
    if let Some(alpn) = non_empty_trimmed(params.get("alpn")) {
        obj["alpn"] = serde_json::Value::String(alpn);
    }
    if let Some(fp) = non_empty_trimmed(params.get("fp")) {
        obj["fp"] = serde_json::Value::String(fp);
    }
    if let Some(mode) = non_empty_trimmed(params.get("mode")) {
        obj["mode"] = serde_json::Value::String(mode);
    }
    if params
        .get("allowinsecure")
        .or_else(|| params.get("insecure"))
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true"))
    {
        obj["allowInsecure"] = serde_json::Value::Bool(true);
    }
    let canonical_link = format!("vmess://{}", base64::encode(obj.to_string().as_bytes()));
    Ok(Share {
        protocol: "vmess".to_owned(),
        host,
        port,
        secret: uuid,
        name,
        link: canonical_link,
        tls,
        reality: false,
        sni,
    })
}

fn parse_trojan(scheme: &str, link: &str, rest: &str) -> Result<Share, String> {
    let (authority, query, name) = split_link(rest);
    let (password, host, port) = split_authority(authority)?;
    if password.is_empty() {
        return Err("Trojan 链接缺少密码".to_owned());
    }
    let params = query_params(query);
    let security = params
        .get("security")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "tls".to_owned());
    let reality = security == "reality";
    let tls = reality || !matches!(security.as_str(), "none" | "0" | "false");
    let sni = non_empty_trimmed(params.get("sni"))
        .or_else(|| non_empty_trimmed(params.get("peer")))
        .or_else(|| non_empty_trimmed(params.get("servername")))
        .or_else(|| {
            if tls && !reality {
                first_host_value(params.get("host"))
            } else {
                None
            }
        });
    let resolved_name = name
        .or_else(|| non_empty_trimmed(params.get("remarks")))
        .or_else(|| non_empty_trimmed(params.get("remark")));
    let canonical_link = if scheme == "trojan" && link.starts_with("trojan://") {
        link.to_owned()
    } else {
        format!("trojan://{rest}")
    };
    Ok(Share {
        protocol: "trojan".to_owned(),
        host,
        port,
        secret: password,
        name: resolved_name,
        link: canonical_link,
        tls,
        reality,
        sni,
    })
}

fn parse_ss(link: &str, rest: &str) -> Result<Share, String> {
    let (raw_authority, query, mut name) = split_opaque_link(rest);
    let mut needs_canonical = !link.starts_with("ss://");
    let mut extra_query = String::new();
    // SIP002 keeps the userinfo in Base64; the legacy form encodes the whole
    // `method:password@host:port` in Base64.
    let (secret, host, port) = match raw_authority.trim_end_matches('/').rsplit_once('@') {
        Some((userinfo, hostport)) => {
            let unescaped = percent_decode(userinfo);
            let decoded = if unescaped.contains(':') {
                unescaped
            } else {
                base64::decode_flexible(&unescaped)
                    .and_then(|bytes| String::from_utf8(bytes).ok())
                    .filter(|s| s.contains(':'))
                    .unwrap_or(unescaped)
            };
            let (host, port) = host_port(hostport)?;
            (decoded, host, port)
        }
        None => {
            let decoded_bytes = base64::decode_flexible(raw_authority)
                .or_else(|| base64::decode_flexible(raw_authority.trim_end_matches('/')))
                .ok_or_else(|| "Shadowsocks 链接不是有效的 Base64".to_owned())?;
            let decoded = String::from_utf8_lossy(&decoded_bytes).into_owned();
            let (before_frag, inner_frag) = match decoded.split_once('#') {
                Some((b, f)) => (b, Some(percent_decode(f))),
                None => (decoded.as_str(), None),
            };
            if name.is_none() {
                name = inner_frag.filter(|s| !s.trim().is_empty());
            }
            let (addr_part, inner_q) = match before_frag.split_once('?') {
                Some((a, q)) => (a.trim_end_matches('/'), q),
                None => (before_frag.trim_end_matches('/'), ""),
            };
            if !inner_q.is_empty() {
                extra_query = inner_q.to_owned();
                needs_canonical = true;
            }
            let (userinfo, hostport) = addr_part
                .rsplit_once('@')
                .ok_or_else(|| "Shadowsocks 链接缺少 host:port".to_owned())?;
            let (host, port) = host_port(hostport)?;
            if raw_authority.ends_with('/') || raw_authority.contains('%') {
                needs_canonical = true;
            }
            (percent_decode(userinfo), host, port)
        }
    };
    let (method, password) = secret
        .split_once(':')
        .ok_or_else(|| "Shadowsocks 链接缺少 method:password".to_owned())?;
    let method = method.trim();
    if method.is_empty() || password.is_empty() {
        return Err("Shadowsocks 链接缺少 method:password".to_owned());
    }
    let final_link = if !needs_canonical {
        link.to_owned()
    } else {
        let userinfo = base64::encode(format!("{method}:{password}").as_bytes());
        let host_fmt = format_host_for_uri(&host);
        let merged_q = match (!extra_query.is_empty(), !query.is_empty()) {
            (true, true) => format!("{extra_query}&{query}"),
            (true, false) => extra_query,
            (false, true) => query.to_owned(),
            (false, false) => String::new(),
        };
        let mut rebuilt = format!("ss://{userinfo}@{host_fmt}:{port}");
        if !merged_q.is_empty() {
            rebuilt.push_str("/?");
            rebuilt.push_str(&merged_q);
        }
        if let Some(n) = &name {
            rebuilt.push('#');
            rebuilt.push_str(&percent_encode(n));
        }
        rebuilt
    };
    Ok(Share {
        protocol: "ss".to_owned(),
        host,
        port,
        secret: format!("{method}:{password}"),
        name,
        link: final_link,
        tls: false,
        reality: false,
        sni: None,
    })
}

fn decode_b64_param(value: &str) -> String {
    base64::decode_flexible(value)
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_else(|| value.to_owned())
}

fn parse_ssr(rest: &str) -> Result<Share, String> {
    let (raw_body, outer_query, outer_name) = split_opaque_link(rest);
    let bytes = base64::decode_flexible(raw_body)
        .or_else(|| base64::decode_flexible(raw_body.trim_end_matches('/')))
        .ok_or_else(|| "SSR 链接不是有效的 Base64".to_owned())?;
    let decoded = String::from_utf8_lossy(&bytes);
    let (main_and_query, inner_frag) = match decoded.trim().split_once('#') {
        Some((b, f)) => (b, Some(percent_decode(f))),
        None => (decoded.trim(), None),
    };
    let (main_part, inner_query) = match main_and_query.split_once("/?") {
        Some((m, q)) => (m, q),
        None => match main_and_query.split_once('?') {
            Some((m, q)) => (m.trim_end_matches('/'), q),
            None => (main_and_query.trim_end_matches('/'), ""),
        },
    };
    // SSR format: `server:port:protocol:method:obfs:base64pass`
    // Split from the right so IPv6 literals containing `:` in `server` remain intact.
    let parts: Vec<&str> = main_part.rsplitn(6, ':').collect();
    if parts.len() != 6 {
        return Err("SSR 链接字段不完整".to_owned());
    }
    let host = strip_ipv6_brackets(parts[5]);
    if host.is_empty() {
        return Err("SSR 链接缺少服务器地址".to_owned());
    }
    let port = parts[4]
        .trim()
        .parse::<u16>()
        .ok()
        .filter(|&p| p != 0)
        .ok_or_else(|| "SSR 链接端口无效".to_owned())?;
    let ssr_protocol = parts[3].trim();
    let method = parts[2].trim();
    let obfs = parts[1].trim();
    let password = decode_b64_param(parts[0].trim());
    if method.is_empty() || password.is_empty() {
        return Err("SSR 链接缺少加密方式或密码".to_owned());
    }
    let mut params = query_params(inner_query);
    for (k, v) in query_params(outer_query) {
        params.insert(k, v);
    }
    let remarks = params
        .get("remarks")
        .filter(|s| !s.is_empty())
        .map(|s| decode_b64_param(s).trim().to_owned())
        .filter(|s| !s.is_empty());
    let name = outer_name
        .or_else(|| inner_frag.filter(|s| !s.trim().is_empty()))
        .or(remarks);
    let mut value = serde_json::json!({
        "type": "ssr",
        "server": host,
        "port": port,
        "cipher": method,
        "password": password,
        "protocol": if ssr_protocol.is_empty() { "origin" } else { ssr_protocol },
        "obfs": if obfs.is_empty() { "plain" } else { obfs },
        "udp": true,
    });
    if let Some(n) = &name {
        value["name"] = serde_json::Value::String(n.clone());
    }
    if let Some(op) = params.get("obfsparam").filter(|s| !s.is_empty()) {
        value["obfs-param"] = serde_json::Value::String(decode_b64_param(op));
    }
    if let Some(pp) = params.get("protoparam").filter(|s| !s.is_empty()) {
        value["protocol-param"] = serde_json::Value::String(decode_b64_param(pp));
    }
    native_share(value)
}

fn parse_socks(rest: &str) -> Result<Share, String> {
    let (raw_authority, query, mut name) = split_opaque_link(rest);
    let authority_trimmed = raw_authority.trim_end_matches('/');
    let (creds, host, port) = if let Some((userinfo, hostport)) = authority_trimmed.rsplit_once('@')
    {
        let (host, port) = host_port(hostport)?;
        let unescaped = percent_decode(userinfo);
        let decoded_user = if unescaped.contains(':') {
            unescaped
        } else {
            base64::decode_flexible(&unescaped)
                .and_then(|b| String::from_utf8(b).ok())
                .filter(|s| s.contains(':'))
                .unwrap_or(unescaped)
        };
        let pair = match decoded_user.split_once(':') {
            Some((u, p)) if !u.is_empty() || !p.is_empty() => Some((u.to_owned(), p.to_owned())),
            _ => None,
        };
        (pair, host, port)
    } else if let Ok((host, port)) = host_port(authority_trimmed) {
        (None, host, port)
    } else {
        let bytes = base64::decode_flexible(raw_authority)
            .or_else(|| base64::decode_flexible(authority_trimmed))
            .ok_or_else(|| "SOCKS 链接格式无效".to_owned())?;
        let decoded = String::from_utf8_lossy(&bytes);
        let (addr_part, inner_frag) = match decoded.trim().split_once('#') {
            Some((a, f)) => (a, Some(percent_decode(f))),
            None => (decoded.trim(), None),
        };
        if name.is_none() {
            name = inner_frag.filter(|s| !s.trim().is_empty());
        }
        if let Some((userinfo, hostport)) = addr_part.rsplit_once('@') {
            let (host, port) = host_port(hostport)?;
            let unescaped = percent_decode(userinfo);
            let pair = unescaped
                .split_once(':')
                .map(|(u, p)| (u.to_owned(), p.to_owned()));
            (pair, host, port)
        } else {
            let (host, port) = host_port(addr_part)?;
            (None, host, port)
        }
    };
    let params = query_params(query);
    if name.is_none() {
        name = non_empty_trimmed(params.get("remarks")).or_else(|| non_empty_trimmed(params.get("remark")));
    }
    let tls = params
        .get("tls")
        .or_else(|| params.get("security"))
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "tls"));
    let skip_verify = params
        .get("allowinsecure")
        .or_else(|| params.get("insecure"))
        .or_else(|| params.get("skip-cert-verify"))
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true"));
    let mut value = serde_json::json!({
        "type": "socks5",
        "server": host,
        "port": port,
        "udp": true,
    });
    let mut secret = String::new();
    if let Some((user, pass)) = creds {
        secret = format!("{user}:{pass}");
        value["username"] = serde_json::Value::String(user);
        value["password"] = serde_json::Value::String(pass);
    }
    if tls {
        value["tls"] = serde_json::Value::Bool(true);
    }
    if skip_verify {
        value["skip-cert-verify"] = serde_json::Value::Bool(true);
    }
    if let Some(n) = &name {
        value["name"] = serde_json::Value::String(n.clone());
    }
    let mut share = native_share(value)?;
    share.secret = secret;
    Ok(share)
}

fn parse_hysteria1(rest: &str) -> Result<Share, String> {
    let (authority, query, name) = split_link(rest);
    let (inline_auth, hostport) = match authority.rsplit_once('@') {
        Some((u, hp)) => (Some(percent_decode(u)), hp),
        None => (None, authority),
    };
    let (host, port, mport) = host_port_with_hopping(hostport)?;
    let params = query_params(query);
    let auth = inline_auth
        .filter(|s| !s.is_empty())
        .or_else(|| non_empty_trimmed(params.get("auth")))
        .unwrap_or_default();
    let sni = non_empty_trimmed(params.get("peer").or_else(|| params.get("sni")));
    let resolved_name = name
        .or_else(|| non_empty_trimmed(params.get("remarks")))
        .or_else(|| non_empty_trimmed(params.get("remark")));
    let mut value = serde_json::json!({
        "type": "hysteria",
        "server": host,
        "port": port,
        "up": non_empty_trimmed(params.get("upmbps").or_else(|| params.get("up"))).unwrap_or_else(|| "50".to_owned()),
        "down": non_empty_trimmed(params.get("downmbps").or_else(|| params.get("down"))).unwrap_or_else(|| "200".to_owned()),
        "udp": true,
    });
    if !auth.is_empty() {
        value["auth-str"] = serde_json::Value::String(auth);
    }
    if let Some(ports) = mport.or_else(|| non_empty_trimmed(params.get("mport"))) {
        value["ports"] = serde_json::Value::String(ports);
    }
    if let Some(sni_val) = &sni {
        value["sni"] = serde_json::Value::String(sni_val.clone());
    }
    if let Some(obfs) = non_empty_trimmed(params.get("obfsParam").or_else(|| params.get("obfsparam")).or_else(|| params.get("obfs"))) {
        if !obfs.eq_ignore_ascii_case("none") && !obfs.eq_ignore_ascii_case("plain") {
            value["obfs"] = serde_json::Value::String(obfs);
        }
    }
    if let Some(alpn) = non_empty_trimmed(params.get("alpn")) {
        value["alpn"] = alpn.split(',').map(|s| serde_json::Value::String(s.trim().to_owned())).collect();
    }
    if params
        .get("insecure")
        .or_else(|| params.get("allowinsecure"))
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true"))
    {
        value["skip-cert-verify"] = serde_json::Value::Bool(true);
    }
    if let Some(n) = &resolved_name {
        value["name"] = serde_json::Value::String(n.clone());
    }
    native_share(value)
}

fn parse_tuic(rest: &str) -> Result<Share, String> {
    let (authority, query, name) = split_link(rest);
    let (userinfo, hostport) = authority
        .rsplit_once('@')
        .ok_or_else(|| "TUIC 链接缺少用户信息".to_owned())?;
    let (host, port) = host_port(hostport)?;
    let unescaped = percent_decode(userinfo);
    let params = query_params(query);
    let sni = non_empty_trimmed(params.get("sni").or_else(|| params.get("peer")));
    let resolved_name = name
        .or_else(|| non_empty_trimmed(params.get("remarks")))
        .or_else(|| non_empty_trimmed(params.get("remark")));
    let mut value = serde_json::json!({
        "type": "tuic",
        "server": host,
        "port": port,
        "udp": true,
    });
    if let Some((raw_uuid, pass)) = unescaped.split_once(':') {
        let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "TUIC 链接缺少有效的 UUID".to_owned())?;
        value["uuid"] = serde_json::Value::String(uuid);
        value["password"] = serde_json::Value::String(pass.to_owned());
    } else if let Some(uuid) = normalize_uuid(&unescaped) {
        value["uuid"] = serde_json::Value::String(uuid);
        value["password"] = serde_json::Value::String(
            params.get("password").cloned().unwrap_or_default(),
        );
    } else {
        value["token"] = serde_json::Value::String(unescaped);
    }
    if let Some(cc) = non_empty_trimmed(params.get("congestion_control").or_else(|| params.get("congestion-controller"))) {
        value["congestion-controller"] = serde_json::Value::String(cc);
    }
    if let Some(mode) = non_empty_trimmed(params.get("udp_relay_mode").or_else(|| params.get("udp-relay-mode"))) {
        value["udp-relay-mode"] = serde_json::Value::String(mode);
    }
    if let Some(alpn) = non_empty_trimmed(params.get("alpn")) {
        value["alpn"] = alpn.split(',').map(|s| serde_json::Value::String(s.trim().to_owned())).collect();
    }
    if let Some(sni_val) = &sni {
        value["sni"] = serde_json::Value::String(sni_val.clone());
    }
    if params
        .get("allow_insecure")
        .or_else(|| params.get("allowinsecure"))
        .or_else(|| params.get("insecure"))
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true"))
    {
        value["skip-cert-verify"] = serde_json::Value::Bool(true);
    }
    if let Some(n) = &resolved_name {
        value["name"] = serde_json::Value::String(n.clone());
    }
    native_share(value)
}

fn parse_anytls(rest: &str) -> Result<Share, String> {
    let (authority, query, name) = split_link(rest);
    let (password, host, port) = split_authority(authority)?;
    if password.is_empty() {
        return Err("AnyTLS 链接缺少密码".to_owned());
    }
    let params = query_params(query);
    let sni = non_empty_trimmed(params.get("sni").or_else(|| params.get("peer")));
    let resolved_name = name
        .or_else(|| non_empty_trimmed(params.get("remarks")))
        .or_else(|| non_empty_trimmed(params.get("remark")));
    let mut value = serde_json::json!({
        "type": "anytls",
        "server": host,
        "port": port,
        "password": password,
        "udp": true,
    });
    if let Some(sni_val) = &sni {
        value["sni"] = serde_json::Value::String(sni_val.clone());
    }
    if let Some(fp) = non_empty_trimmed(params.get("fp")) {
        value["client-fingerprint"] = serde_json::Value::String(fp);
    }
    if let Some(alpn) = non_empty_trimmed(params.get("alpn")) {
        value["alpn"] = alpn.split(',').map(|s| serde_json::Value::String(s.trim().to_owned())).collect();
    }
    if params
        .get("insecure")
        .or_else(|| params.get("allowinsecure"))
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true"))
    {
        value["skip-cert-verify"] = serde_json::Value::Bool(true);
    }
    if let Some(n) = &resolved_name {
        value["name"] = serde_json::Value::String(n.clone());
    }
    native_share(value)
}

pub(crate) fn decode_native(data: &str) -> Result<serde_json::Value, String> {
    let bytes = base64::decode(data).ok_or_else(|| "节点编码无效".to_owned())?;
    serde_json::from_slice(&bytes).map_err(|_| "节点参数无效".to_owned())
}

pub(crate) fn validate_native_dialer(value: &serde_json::Value) -> Result<(), String> {
    if value.get("dialer-proxy").is_some_and(|dialer| {
        !dialer.is_null() && !dialer.as_str().is_some_and(|name| name.trim().is_empty())
    }) {
        return Err("该节点包含 dialer-proxy 前置依赖，请在 LemonVPN 中显式配置代理链".to_owned());
    }
    Ok(())
}

fn native_share(value: serde_json::Value) -> Result<Share, String> {
    let protocol = value
        .get("type")
        .and_then(serde_json::Value::as_str)
        .ok_or("节点缺少 type")?;
    if !matches!(
        protocol,
        "socks5"
            | "http"
            | "ss"
            | "ssr"
            | "vmess"
            | "vless"
            | "trojan"
            | "hysteria"
            | "hysteria2"
            | "tuic"
            | "anytls"
            | "snell"
            | "wireguard"
            | "ssh"
    ) {
        return Err("节点协议不在兼容范围内".to_owned());
    }
    let host = value
        .get("server")
        .and_then(serde_json::Value::as_str)
        .filter(|v| !v.is_empty())
        .ok_or("节点缺少 server")?
        .to_owned();
    let port = value
        .get("port")
        .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()))
        .filter(|v| *v > 0 && *v <= 65535)
        .ok_or("节点端口无效")? as u16;
    let link = format!("mihomo://{}", base64::encode(value.to_string().as_bytes()));
    Ok(Share {
        protocol: protocol.to_owned(),
        host,
        port,
        secret: String::new(),
        name: value
            .get("name")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        link,
        tls: value
            .get("tls")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        reality: value.get("reality-opts").is_some(),
        sni: value
            .get("servername")
            .or_else(|| value.get("sni"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
    })
}

fn parse_hysteria2(link: &str, rest: &str) -> Result<Share, String> {
    let (authority, query, name) = split_link(rest);
    let params = query_params(query);
    let (password, host, port, mport) = if let Some((userinfo, hostport)) = authority.rsplit_once('@')
    {
        let (host, port, mport) = host_port_with_hopping(hostport)?;
        (percent_decode(userinfo), host, port, mport)
    } else {
        let (host, port, mport) = host_port_with_hopping(authority)?;
        let pw = params
            .get("auth")
            .or_else(|| params.get("password"))
            .cloned()
            .unwrap_or_default();
        (pw, host, port, mport)
    };
    if password.is_empty() {
        return Err("Hysteria2 链接缺少密码".to_owned());
    }
    let sni = non_empty_trimmed(params.get("sni").or_else(|| params.get("peer")));
    let resolved_name = name
        .or_else(|| non_empty_trimmed(params.get("remarks")))
        .or_else(|| non_empty_trimmed(params.get("remark")));
    let canonical_link = if mport.is_none() && authority.contains('@') && (link.starts_with("hysteria2://") || link.starts_with("hy2://")) {
        link.to_owned()
    } else {
        let host_fmt = format_host_for_uri(&host);
        let mut q = if query.is_empty() {
            Vec::new()
        } else {
            vec![query.to_owned()]
        };
        if let Some(ports) = mport {
            if !params.contains_key("mport") {
                q.push(format!("mport={}", percent_encode(&ports)));
            }
        }
        let mut rebuilt = format!(
            "hysteria2://{}@{host_fmt}:{port}",
            percent_encode(&password)
        );
        if !q.is_empty() {
            rebuilt.push_str("/?");
            rebuilt.push_str(&q.join("&"));
        }
        if let Some(n) = &resolved_name {
            rebuilt.push('#');
            rebuilt.push_str(&percent_encode(n));
        }
        rebuilt
    };
    Ok(Share {
        protocol: "hysteria2".to_owned(),
        host,
        port,
        secret: password,
        name: resolved_name,
        link: canonical_link,
        tls: true,
        reality: false,
        sni,
    })
}

/// Splits `opaque?query#name` without stripping trailing `/` from `opaque`
/// (critical for Base64 payloads where `/` is Base64 index 63).
pub(crate) fn split_opaque_link(rest: &str) -> (&str, &str, Option<String>) {
    let (before, fragment) = match rest.split_once('#') {
        Some((before, fragment)) => (before, Some(percent_decode(fragment))),
        None => (rest, None),
    };
    let (opaque, query) = match before.split_once('?') {
        Some((opaque, query)) => (opaque, query),
        None => (before, ""),
    };
    let name = fragment
        .map(|n| n.trim().to_owned())
        .filter(|name| !name.is_empty());
    (opaque.trim(), query, name)
}

/// Splits `authority?query#name` (the part after `scheme://`).
fn split_link(rest: &str) -> (&str, &str, Option<String>) {
    let (before, fragment) = match rest.split_once('#') {
        Some((before, fragment)) => (before, Some(percent_decode(fragment))),
        None => (rest, None),
    };
    let (authority, query) = match before.split_once('?') {
        Some((authority, query)) => (authority, query),
        None => (before, ""),
    };
    let authority = authority.trim_end_matches('/');
    let name = fragment
        .map(|n| n.trim().to_owned())
        .filter(|name| !name.is_empty());
    (authority, query, name)
}

fn split_authority(authority: &str) -> Result<(String, String, u16), String> {
    let (userinfo, hostport) = authority
        .rsplit_once('@')
        .ok_or_else(|| "分享链接缺少用户信息".to_owned())?;
    let (host, port) = host_port(hostport)?;
    Ok((percent_decode(userinfo), host, port))
}

fn host_port(value: &str) -> Result<(String, u16), String> {
    let value = value.trim();
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| "分享链接的 IPv6 地址缺少 `]`".to_owned())?;
        let port = tail
            .strip_prefix(':')
            .ok_or_else(|| "分享链接缺少端口".to_owned())?;
        (host.to_owned(), port)
    } else {
        let (host, port) = value
            .rsplit_once(':')
            .ok_or_else(|| "分享链接缺少 host:port".to_owned())?;
        (host.to_owned(), port)
    };
    if host.is_empty() {
        return Err("分享链接缺少主机名".to_owned());
    }
    let port = port
        .trim()
        .parse::<u16>()
        .map_err(|_| "分享链接的端口无效".to_owned())?;
    if port == 0 {
        return Err("分享链接的端口无效".to_owned());
    }
    Ok((host, port))
}

fn host_port_with_hopping(value: &str) -> Result<(String, u16, Option<String>), String> {
    let value = value.trim();
    let (host, raw_port) = if let Some(rest) = value.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| "分享链接的 IPv6 地址缺少 `]`".to_owned())?;
        let port = tail
            .strip_prefix(':')
            .ok_or_else(|| "分享链接缺少端口".to_owned())?;
        (host.to_owned(), port.trim())
    } else {
        let (host, port) = value
            .rsplit_once(':')
            .ok_or_else(|| "分享链接缺少 host:port".to_owned())?;
        (host.to_owned(), port.trim())
    };
    if host.is_empty() {
        return Err("分享链接缺少主机名".to_owned());
    }
    if let Ok(port) = raw_port.parse::<u16>() {
        if port == 0 {
            return Err("分享链接的端口无效".to_owned());
        }
        return Ok((host, port, None));
    }
    // Port hopping syntax: `443,8443` or `20000-30000` or `443,20000-30000`
    let first_token = raw_port
        .split(',')
        .next()
        .unwrap_or("")
        .split('-')
        .next()
        .unwrap_or("")
        .trim();
    let primary_port = first_token
        .parse::<u16>()
        .ok()
        .filter(|&p| p != 0)
        .ok_or_else(|| "分享链接的端口无效".to_owned())?;
    Ok((host, primary_port, Some(raw_port.to_owned())))
}

pub(crate) fn query_params(query: &str) -> BTreeMap<String, String> {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((key, value)) => (key.to_ascii_lowercase(), percent_decode(value)),
            None => (pair.to_ascii_lowercase(), String::new()),
        })
        .collect()
}

pub fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let hex = |byte: u8| match byte {
                b'0'..=b'9' => Some(byte - b'0'),
                b'a'..=b'f' => Some(byte - b'a' + 10),
                b'A'..=b'F' => Some(byte - b'A' + 10),
                _ => None,
            };
            if let (Some(high), Some(low)) = (hex(bytes[index + 1]), hex(bytes[index + 2])) {
                decoded.push(high * 16 + low);
                index += 3;
                continue;
            }
        }
        decoded.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

pub(crate) fn query_decode(value: &str) -> String {
    percent_decode(&value.replace('+', " "))
}

fn normalize_uuid(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if is_uuid(trimmed) {
        return Some(trimmed.to_owned());
    }
    if trimmed.len() == 32 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some(format!(
            "{}-{}-{}-{}-{}",
            &trimmed[0..8],
            &trimmed[8..12],
            &trimmed[12..16],
            &trimmed[16..20],
            &trimmed[20..32]
        ));
    }
    None
}

fn is_uuid(value: &str) -> bool {
    let groups: Vec<&str> = value.split('-').collect();
    groups.len() == 5
        && groups.iter().map(|group| group.len()).eq([8, 4, 4, 4, 12])
        && value
            .chars()
            .all(|character| character.is_ascii_hexdigit() || character == '-')
}

fn is_html_document(body: &str) -> bool {
    let head = body.trim_start();
    let lower: String = head.chars().take(64).collect::<String>().to_ascii_lowercase();
    lower.starts_with("<!doctype html") || lower.starts_with("<html")
}

fn has_share_scheme_line(body: &str) -> bool {
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        for token in line.split_whitespace() {
            if let Some((scheme, _)) = token.split_once("://") {
                if !scheme.is_empty()
                    && scheme
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
                    && !scheme.eq_ignore_ascii_case("http")
                    && !scheme.eq_ignore_ascii_case("https")
                {
                    return true;
                }
            }
        }
    }
    false
}

fn decode_subscription_base64(body: &str) -> Option<String> {
    if let Some(bytes) = base64::decode_flexible(body) {
        let text = String::from_utf8_lossy(&bytes).into_owned();
        if !text.trim().is_empty() {
            return Some(text);
        }
    }
    // Strip metadata/comment lines (`# ...`, `// ...`, `STATUS=...`, `REMARKS=...`) before Base64 decode.
    let filtered: Vec<&str> = body
        .lines()
        .map(str::trim)
        .filter(|line| {
            !line.is_empty()
                && !line.starts_with('#')
                && !line.starts_with("//")
                && !line
                    .get(..7)
                    .is_some_and(|p| p.eq_ignore_ascii_case("status="))
                && !line
                    .get(..8)
                    .is_some_and(|p| p.eq_ignore_ascii_case("remarks="))
        })
        .collect();
    if !filtered.is_empty() {
        let joined = filtered.join("");
        if let Some(bytes) = base64::decode_flexible(&joined) {
            let text = String::from_utf8_lossy(&bytes).into_owned();
            if has_share_scheme_line(&text) || is_clash(&text) || text.trim_start().starts_with('{') {
                return Some(text);
            }
        }
        // Fallback: per-line unpadded Base64 entries.
        let mut per_line = Vec::new();
        for line in &filtered {
            if let Some(bytes) = base64::decode_flexible(line) {
                let text = String::from_utf8_lossy(&bytes).into_owned();
                if has_share_scheme_line(&text) {
                    per_line.push(text);
                }
            }
        }
        if !per_line.is_empty() {
            return Some(per_line.join("\n"));
        }
    }
    None
}

fn parse_sip008_or_v2ray_json(body: &str) -> Option<Result<Vec<Share>, String>> {
    let trimmed = body.trim();
    if !trimmed.starts_with('{') && !trimmed.starts_with('[') {
        return None;
    }
    let value: serde_json::Value = serde_json::from_str(trimmed).ok()?;
    // SIP008 Shadowsocks JSON: `{"version": 1, "servers": [...]}` or top-level array of SIP008 entries
    let servers = value
        .get("servers")
        .and_then(serde_json::Value::as_array)
        .or_else(|| {
            value.as_array().filter(|arr| {
                arr.first()
                    .and_then(|v| v.get("server_port").or_else(|| v.get("method")))
                    .is_some()
            })
        });
    if let Some(servers) = servers {
        let mut shares = Vec::new();
        for item in servers {
            let Some(host) = item.get("server").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let Some(port) = parse_json_port(item.get("server_port").or_else(|| item.get("port")))
            else {
                continue;
            };
            let Some(method) = item.get("method").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let Some(password) = item.get("password").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let remarks = item
                .get("remarks")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let userinfo = base64::encode(format!("{method}:{password}").as_bytes());
            let host_fmt = format_host_for_uri(&strip_ipv6_brackets(host));
            let mut link = format!("ss://{userinfo}@{host_fmt}:{port}");
            if let Some(plugin) = item
                .get("plugin")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
            {
                let full_plugin = match item
                    .get("plugin_opts")
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    Some(opts) => format!("{plugin};{opts}"),
                    None => plugin.to_owned(),
                };
                link.push_str("/?plugin=");
                link.push_str(&percent_encode(&full_plugin));
            }
            if let Some(n) = &remarks {
                link.push('#');
                link.push_str(&percent_encode(n));
            }
            if let Ok(mut share) = parse(&link) {
                share.name = remarks;
                shares.push(share);
            }
        }
        if shares.is_empty() {
            return Some(Err("SIP008 订阅里没有可用的节点".to_owned()));
        }
        return Some(Ok(shares));
    }
    if let Some(outbounds) = value.get("outbounds").and_then(serde_json::Value::as_array) {
        // Sing-box / v2ray JSON subscription: strip `route`, `dns`, `inbounds`,
        // `selector`/`urltest` groups, and keep only usable proxy outbounds.
        let mut shares = Vec::new();
        for item in outbounds {
            if let Some(share) = singbox_outbound_to_share(item) {
                shares.push(share);
            }
        }
        if !shares.is_empty() {
            return Some(Ok(shares));
        }
        if value.get("route").is_some()
            || value.get("inbounds").is_some()
            || outbounds
                .iter()
                .any(|o| o.get("type").or_else(|| o.get("protocol")).is_some())
        {
            return Some(Err("JSON 订阅里没有可用的节点".to_owned()));
        }
    }
    None
}

fn singbox_outbound_to_share(item: &serde_json::Value) -> Option<Share> {
    let raw_type = item
        .get("type")
        .or_else(|| item.get("protocol"))
        .and_then(serde_json::Value::as_str)?
        .trim()
        .to_ascii_lowercase();
    let mapped = match raw_type.as_str() {
        "shadowsocks" | "ss" => "ss",
        "vmess" => "vmess",
        "vless" => "vless",
        "trojan" => "trojan",
        "socks" | "socks5" => "socks5",
        "http" => "http",
        "hysteria2" | "hy2" => "hysteria2",
        "hysteria" | "hy" => "hysteria",
        "tuic" => "tuic",
        "anytls" => "anytls",
        "wireguard" | "wg" => "wireguard",
        "ssh" => "ssh",
        // Skip direct, block, dns, selector, urltest, etc.
        _ => return None,
    };
    if item
        .get("detour")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|d| !d.trim().is_empty())
    {
        return None;
    }
    let server = item
        .get("server")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let port = parse_json_port(item.get("server_port").or_else(|| item.get("port")))?;
    let name = item
        .get("tag")
        .or_else(|| item.get("name"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let mut proxy = serde_json::json!({
        "type": mapped,
        "server": server,
        "port": port,
    });
    if let Some(n) = &name {
        proxy["name"] = serde_json::Value::String(n.clone());
    }
    if let Some(v) = item.get("method").and_then(serde_json::Value::as_str) {
        proxy["cipher"] = serde_json::Value::String(v.to_owned());
    }
    if let Some(v) = item.get("password").and_then(serde_json::Value::as_str) {
        proxy["password"] = serde_json::Value::String(v.to_owned());
    }
    if let Some(v) = item.get("uuid").and_then(serde_json::Value::as_str) {
        proxy["uuid"] = serde_json::Value::String(v.to_owned());
    }
    if let Some(v) = item.get("username").and_then(serde_json::Value::as_str) {
        proxy["username"] = serde_json::Value::String(v.to_owned());
    }
    if let Some(v) = item.get("flow").and_then(serde_json::Value::as_str) {
        if !v.is_empty() {
            proxy["flow"] = serde_json::Value::String(v.to_owned());
        }
    }
    if let Some(tls) = item.get("tls").and_then(serde_json::Value::as_object) {
        if tls.get("enabled").and_then(serde_json::Value::as_bool) == Some(true) {
            proxy["tls"] = serde_json::Value::Bool(true);
            if let Some(sni) = tls.get("server_name").and_then(serde_json::Value::as_str) {
                if !sni.is_empty() {
                    proxy["servername"] = serde_json::Value::String(sni.to_owned());
                    proxy["sni"] = serde_json::Value::String(sni.to_owned());
                }
            }
            if tls.get("insecure").and_then(serde_json::Value::as_bool) == Some(true) {
                proxy["skip-cert-verify"] = serde_json::Value::Bool(true);
            }
            if let Some(alpn) = tls.get("alpn").and_then(serde_json::Value::as_array) {
                proxy["alpn"] = serde_json::Value::Array(alpn.clone());
            }
            if let Some(utls) = tls.get("utls").and_then(serde_json::Value::as_object) {
                if let Some(fp) = utls.get("fingerprint").and_then(serde_json::Value::as_str) {
                    if !fp.is_empty() {
                        proxy["client-fingerprint"] = serde_json::Value::String(fp.to_owned());
                    }
                }
            }
            if let Some(reality) = tls.get("reality").and_then(serde_json::Value::as_object) {
                if reality.get("enabled").and_then(serde_json::Value::as_bool) == Some(true) {
                    let mut opts = serde_json::Map::new();
                    if let Some(pbk) = reality.get("public_key").and_then(serde_json::Value::as_str) {
                        opts.insert("public-key".into(), serde_json::Value::String(pbk.to_owned()));
                    }
                    if let Some(sid) = reality.get("short_id").and_then(serde_json::Value::as_str) {
                        opts.insert("short-id".into(), serde_json::Value::String(sid.to_owned()));
                    }
                    if !opts.is_empty() {
                        proxy["reality-opts"] = serde_json::Value::Object(opts);
                    }
                }
            }
        }
    }
    if let Some(tr) = item.get("transport").and_then(serde_json::Value::as_object) {
        if let Some(kind) = tr.get("type").and_then(serde_json::Value::as_str) {
            proxy["network"] = serde_json::Value::String(kind.to_owned());
            if kind == "ws" {
                let mut opts = serde_json::Map::new();
                if let Some(p) = tr.get("path").and_then(serde_json::Value::as_str) {
                    opts.insert("path".into(), serde_json::Value::String(p.to_owned()));
                }
                if let Some(h) = tr.get("headers") {
                    opts.insert("headers".into(), h.clone());
                }
                if !opts.is_empty() {
                    proxy["ws-opts"] = serde_json::Value::Object(opts);
                }
            } else if kind == "grpc" {
                if let Some(sn) = tr.get("service_name").and_then(serde_json::Value::as_str) {
                    proxy["grpc-opts"] = serde_json::json!({"grpc-service-name": sn});
                }
            }
        }
    }
    native_share(proxy).ok()
}

/// Splits a subscription body into shares.
///
/// Providers answer with a Base64-wrapped share-link list, the list itself,
/// SIP008 JSON, or a Clash-style YAML document; all are accepted.
pub fn parse_subscription(body: &str) -> Result<Vec<Share>, String> {
    parse_subscription_depth(body, 0)
}

fn parse_subscription_depth(body: &str, depth: u8) -> Result<Vec<Share>, String> {
    let body = body.trim_start_matches('\u{feff}').trim();
    if body.is_empty() {
        return Err("订阅内容为空".to_owned());
    }
    if is_html_document(body) {
        return Err("订阅地址返回了网页（HTML），请检查订阅链接是否正确".to_owned());
    }
    if is_clash(body) {
        return parse_clash(body);
    }
    if let Some(result) = parse_sip008_or_v2ray_json(body) {
        return result;
    }
    let text = if has_share_scheme_line(body) {
        body.to_owned()
    } else if depth < 2 {
        let decoded = decode_subscription_base64(body)
            .ok_or_else(|| "订阅内容既不是分享链接也不是 Base64".to_owned())?;
        return parse_subscription_depth(&decoded, depth + 1);
    } else {
        return Err("订阅内容既不是分享链接也不是 Base64".to_owned());
    };
    let mut shares = Vec::new();
    let mut first_error = None;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with("//")
            || line
                .get(..7)
                .is_some_and(|p| p.eq_ignore_ascii_case("status="))
            || line
                .get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case("remarks="))
        {
            continue;
        }
        // Support lines containing multiple whitespace-separated share links as well as single links
        // (note: a single link might contain unencoded spaces in its `#remark` fragment!).
        let candidates: Vec<&str> = if !line.contains('#')
            && line.split_whitespace().count() > 1
            && line.split_whitespace().all(|tok| tok.contains("://"))
        {
            line.split_whitespace().collect()
        } else {
            vec![line]
        };
        for item in candidates {
            let parsed = match item.split_once("://") {
                Some((scheme, encoded)) if scheme.eq_ignore_ascii_case("mihomo") => {
                    match decode_native(encoded) {
                        Ok(value) => {
                            validate_native_dialer(&value)?;
                            native_share(value)
                        }
                        Err(error) => Err(error),
                    }
                }
                _ => parse(item),
            };
            match parsed {
                Ok(share) => shares.push(share),
                Err(message) => {
                    if first_error.is_none() {
                        first_error = Some(message);
                    }
                }
            }
        }
    }
    if shares.is_empty() {
        return Err(first_error.unwrap_or_else(|| "订阅里没有可用的节点".to_owned()));
    }
    Ok(shares)
}

fn is_clash_proxies_key(line: &str) -> bool {
    if line.starts_with(' ') || line.starts_with('\t') {
        return false;
    }
    let trimmed = line.trim_start_matches('\u{feff}');
    let Some((key, rest)) = trimmed.split_once(':') else {
        return false;
    };
    if !key.eq_ignore_ascii_case("proxies") && !key.eq_ignore_ascii_case("proxy") {
        return false;
    }
    let after = rest.trim();
    after.is_empty() || after.starts_with('[') || after.starts_with('#')
}

fn is_clash(body: &str) -> bool {
    body.lines().any(is_clash_proxies_key)
}

/// Extracts only the top-level `proxies:` section from a Clash YAML subscription,
/// stripping `rules:`, `rule-providers:`, `proxy-groups:`, `dns:`, `tun:`, etc.
/// Returns `None` if YAML anchors/aliases are referenced so callers can fall back.
fn extract_clash_proxies_yaml(body: &str) -> Option<String> {
    let mut collecting = false;
    let mut out = Vec::new();
    for raw in body.lines() {
        let line = raw.trim_start_matches('\u{feff}');
        if !collecting {
            if is_clash_proxies_key(line) {
                collecting = true;
                let rest = line.split_once(':').map(|(_, r)| r).unwrap_or("");
                out.push(format!("proxies:{rest}"));
            }
            continue;
        }
        let is_top_level = !line.is_empty()
            && !line.starts_with(' ')
            && !line.starts_with('\t')
            && !line.starts_with('#')
            && !line.starts_with('-');
        if is_top_level {
            break;
        }
        out.push(line.to_owned());
    }
    if out.is_empty() {
        return None;
    }
    let section = out.join("\n");
    // If the proxies section references anchors defined outside `proxies:`, let full YAML parse resolve them.
    if section.contains("<<:") || section.contains(" *") || section.contains(": *") {
        return None;
    }
    Some(section)
}

fn strip_native_routing_overrides(value: &mut serde_json::Value) {
    if let Some(map) = value.as_object_mut() {
        map.remove("interface-name");
        map.remove("routing-mark");
    }
}

/// A Clash document's `proxies` entries, converted to the equivalent links.
/// All subscription-bundled rules, rule-providers, proxy-groups, DNS, TUN, and
/// listener sections are stripped so LemonVPN's own rules remain authoritative.
fn parse_clash(body: &str) -> Result<Vec<Share>, String> {
    let stripped = extract_clash_proxies_yaml(body);
    let value: serde_json::Value = match stripped
        .as_deref()
        .and_then(|s| serde_yaml::from_str::<serde_json::Value>(s).ok())
    {
        Some(v) => v,
        None => serde_yaml::from_str(body).map_err(|_| "Clash 订阅不是有效的 YAML".to_owned())?,
    };
    let items = value
        .get("proxies")
        .or_else(|| value.get("Proxy"))
        .and_then(serde_json::Value::as_array)
        .ok_or("Clash 订阅缺少 proxies 列表")?;
    let mut dialer_error: Option<String> = None;
    let shares: Vec<_> = items
        .iter()
        .filter_map(|v| {
            if let Err(err) = validate_native_dialer(v) {
                if dialer_error.is_none() {
                    dialer_error = Some(err);
                }
                return None;
            }
            let mut clean = v.clone();
            strip_native_routing_overrides(&mut clean);
            native_share(clean).ok()
        })
        .collect();
    if shares.is_empty() {
        return Err(dialer_error.unwrap_or_else(|| "Clash 订阅里没有支持的节点".to_owned()));
    }
    Ok(shares)
}

#[allow(dead_code)]
fn parse_clash_legacy(body: &str) -> Result<Vec<Share>, String> {
    let document = parse_yaml(body);
    let Some(Value::Map(root)) = Some(document) else {
        return Err("Clash 订阅不是有效的 YAML".to_owned());
    };
    let Some(proxies) = root.get("proxies") else {
        return Err("Clash 订阅缺少 proxies".to_owned());
    };
    let Value::Seq(items) = proxies else {
        return Err("Clash 订阅的 proxies 不是列表".to_owned());
    };
    let mut shares = Vec::new();
    let mut first_error = None;
    for item in items {
        match clash_share(item) {
            Ok(Some(share)) => shares.push(share),
            Ok(None) => {}
            Err(message) => {
                if first_error.is_none() {
                    first_error = Some(message);
                }
            }
        }
    }
    if shares.is_empty() {
        return Err(first_error.unwrap_or_else(|| "订阅里没有可用的节点".to_owned()));
    }
    Ok(shares)
}

fn clash_share(item: &Value) -> Result<Option<Share>, String> {
    let Value::Map(map) = item else {
        return Ok(None);
    };
    let text = |key: &str| map.get(key).and_then(Value::as_str).map(str::to_owned);
    let protocol = text("type").unwrap_or_default().to_ascii_lowercase();
    let host = text("server").ok_or_else(|| format!("Clash 节点缺少 server"))?;
    let port = text("port")
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| "Clash 节点缺少有效 port".to_owned())?;
    if port == 0 {
        return Err("Clash 节点缺少有效 port".to_owned());
    }
    let name = text("name").unwrap_or_default();
    let name = (!name.is_empty()).then_some(name);
    let fragment = name
        .as_deref()
        .map(|name| format!("#{}", percent_encode(name)))
        .unwrap_or_default();
    let tls = map.get("tls").and_then(Value::as_bool).unwrap_or(false);
    let sni = text("servername")
        .or_else(|| text("sni"))
        .filter(|value| !value.is_empty());
    let network = text("network").unwrap_or_else(|| "tcp".to_owned());
    let ws = map.get("ws-opts").and_then(Value::as_map);
    let path = ws
        .and_then(|ws| ws.get("path"))
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty());
    let host_header = ws
        .and_then(|ws| ws.get("headers"))
        .and_then(Value::as_map)
        .and_then(|headers| headers.get("Host").or_else(|| headers.get("host")))
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty());

    match protocol.as_str() {
        "vless" => {
            let uuid = text("uuid").ok_or_else(|| "Clash VLESS 节点缺少 uuid".to_owned())?;
            if !is_uuid(&uuid) {
                return Err("Clash VLESS 节点的 uuid 无效".to_owned());
            }
            let reality = map.get("reality-opts").and_then(Value::as_map);
            let mut query = vec![format!("type={network}")];
            if let Some(reality) = reality {
                query.push("security=reality".to_owned());
                if let Some(key) = reality.get("public-key").and_then(Value::as_str) {
                    query.push(format!("pbk={}", percent_encode(key)));
                }
                if let Some(id) = reality.get("short-id").and_then(Value::as_str) {
                    query.push(format!("sid={}", percent_encode(id)));
                }
            } else if tls {
                query.push("security=tls".to_owned());
            }
            if let Some(sni) = &sni {
                query.push(format!("sni={}", percent_encode(sni)));
            }
            if let Some(flow) = text("flow").filter(|value| !value.is_empty()) {
                query.push(format!("flow={}", percent_encode(&flow)));
            }
            if let Some(fp) = text("client-fingerprint").filter(|value| !value.is_empty()) {
                query.push(format!("fp={}", percent_encode(&fp)));
            }
            if let Some(path) = path {
                query.push(format!("path={}", percent_encode(path)));
            }
            if let Some(host) = host_header {
                query.push(format!("host={}", percent_encode(host)));
            }
            let link = format!("vless://{uuid}@{host}:{port}?{}{fragment}", query.join("&"));
            let mut share = parse_vless(&link, &link["vless://".len()..])?;
            share.name = name;
            Ok(Some(share))
        }
        "vmess" => {
            let uuid = text("uuid").ok_or_else(|| "Clash VMess 节点缺少 uuid".to_owned())?;
            if !is_uuid(&uuid) {
                return Err("Clash VMess 节点的 uuid 无效".to_owned());
            }
            let json = format!(
                concat!(
                    r#"{{"v":"2","ps":"{}","add":"{}","port":"{}","id":"{}","aid":"{}","scy":"{}","net":"{}","#,
                    r#""type":"none","host":"{}","path":"{}","tls":"{}","sni":"{}"}}"#
                ),
                json::escape(name.as_deref().unwrap_or("")),
                json::escape(&host),
                port,
                uuid,
                text("alterId").unwrap_or_else(|| "0".to_owned()),
                text("cipher").unwrap_or_else(|| "auto".to_owned()),
                network,
                json::escape(host_header.unwrap_or("")),
                json::escape(path.unwrap_or("")),
                if tls { "tls" } else { "" },
                json::escape(sni.as_deref().unwrap_or("")),
            );
            let link = format!("vmess://{}{fragment}", base64::encode(json.as_bytes()));
            let mut share = parse_vmess(&link, &link["vmess://".len()..])?;
            share.name = name;
            Ok(Some(share))
        }
        "trojan" => {
            let password =
                text("password").ok_or_else(|| "Clash Trojan 节点缺少 password".to_owned())?;
            let mut query = Vec::new();
            if let Some(sni) = &sni {
                query.push(format!("sni={}", percent_encode(sni)));
            }
            let link = if query.is_empty() {
                format!(
                    "trojan://{}@{host}:{port}{fragment}",
                    percent_encode(&password)
                )
            } else {
                format!(
                    "trojan://{}@{host}:{port}?{}{fragment}",
                    percent_encode(&password),
                    query.join("&")
                )
            };
            let mut share = parse_trojan("trojan", &link, &link["trojan://".len()..])?;
            share.name = name;
            Ok(Some(share))
        }
        "ss" => {
            let method =
                text("cipher").ok_or_else(|| "Clash Shadowsocks 节点缺少 cipher".to_owned())?;
            let password =
                text("password").ok_or_else(|| "Clash Shadowsocks 节点缺少 password".to_owned())?;
            let userinfo = base64::encode(format!("{method}:{password}").as_bytes());
            let link = format!("ss://{userinfo}@{host}:{port}{fragment}");
            let mut share = parse_ss(&link, &link["ss://".len()..])?;
            share.name = name;
            Ok(Some(share))
        }
        "hysteria2" | "hy2" => {
            let password =
                text("password").ok_or_else(|| "Clash Hysteria2 节点缺少 password".to_owned())?;
            let mut query = Vec::new();
            if let Some(sni) = &sni {
                query.push(format!("sni={}", percent_encode(sni)));
            }
            let link = if query.is_empty() {
                format!(
                    "hysteria2://{}@{host}:{port}{fragment}",
                    percent_encode(&password)
                )
            } else {
                format!(
                    "hysteria2://{}@{host}:{port}/?{}{fragment}",
                    percent_encode(&password),
                    query.join("&")
                )
            };
            let mut share = parse_hysteria2(&link, &link["hysteria2://".len()..])?;
            share.name = name;
            Ok(Some(share))
        }
        // A protocol this engine cannot carry is skipped rather than failing
        // the whole subscription: one unknown node must not hide the rest.
        _ => Ok(None),
    }
}

pub fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

// --- Minimal YAML -----------------------------------------------------------
//
// Clash documents use a small subset: block mappings and sequences, quoted or
// bare scalars, and flow maps. That is all this reader accepts; anything else
// is skipped rather than guessed at.

#[derive(Debug)]
enum Value {
    Map(BTreeMap<String, Value>),
    Seq(Vec<Value>),
    Scalar(String),
}

impl Value {
    fn as_str(&self) -> Option<&str> {
        match self {
            Value::Scalar(value) => Some(value.as_str()),
            _ => None,
        }
    }

    fn as_map(&self) -> Option<&BTreeMap<String, Value>> {
        match self {
            Value::Map(map) => Some(map),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self.as_str()? {
            "true" | "yes" | "on" => Some(true),
            "false" | "no" | "off" => Some(false),
            _ => None,
        }
    }
}

fn parse_yaml(body: &str) -> Value {
    let mut lines: Vec<(usize, String)> = Vec::new();
    for raw in body.lines() {
        let trimmed = raw.trim_end();
        if trimmed.trim().is_empty() || trimmed.trim_start().starts_with('#') {
            continue;
        }
        let indent = trimmed.len() - trimmed.trim_start().len();
        let text = trimmed.trim_start();
        if text == "---" || text == "..." {
            continue;
        }
        lines.push((indent, text.to_owned()));
    }
    let mut index = 0;
    parse_block(&mut lines, &mut index, 0)
}

fn parse_block(lines: &mut Vec<(usize, String)>, index: &mut usize, indent: usize) -> Value {
    if *index >= lines.len() || lines[*index].0 < indent {
        return Value::Map(BTreeMap::new());
    }
    if is_item(&lines[*index].1) {
        let mut items = Vec::new();
        while *index < lines.len() && lines[*index].0 == indent && is_item(&lines[*index].1) {
            let text = lines[*index].1.clone();
            let rest = text[1..].trim_start().to_owned();
            if rest.is_empty() {
                *index += 1;
                if *index < lines.len() && lines[*index].0 > indent {
                    let child = lines[*index].0;
                    items.push(parse_block(lines, index, child));
                } else {
                    items.push(Value::Scalar(String::new()));
                }
            } else if rest.starts_with('{') || rest.starts_with('[') || split_key(&rest).is_none() {
                // A flow collection or plain scalar item.
                *index += 1;
                items.push(parse_scalar(&rest));
            } else {
                // `- key: value` is the first entry of a mapping two columns in.
                lines[*index] = (indent + 2, rest);
                items.push(parse_block(lines, index, indent + 2));
            }
        }
        return Value::Seq(items);
    }

    let mut map = BTreeMap::new();
    while *index < lines.len() && lines[*index].0 == indent && !is_item(&lines[*index].1) {
        let text = lines[*index].1.clone();
        let Some((key, value)) = split_key(&text) else {
            *index += 1;
            continue;
        };
        *index += 1;
        if value.is_empty() {
            let next = if *index < lines.len() && lines[*index].0 > indent {
                Some(lines[*index].0)
            } else {
                None
            };
            let child = match next {
                Some(child) => parse_block(lines, index, child),
                None => Value::Scalar(String::new()),
            };
            map.insert(key, child);
        } else {
            map.insert(key, parse_scalar(value));
        }
    }
    Value::Map(map)
}

fn is_item(text: &str) -> bool {
    text == "-" || text.starts_with("- ")
}

fn split_key(text: &str) -> Option<(String, &str)> {
    let mut quote = None;
    for (index, character) in text.char_indices() {
        match character {
            '"' | '\'' if quote == Some(character) => quote = None,
            '"' | '\'' if quote.is_none() => quote = Some(character),
            ':' if quote.is_none() => {
                let raw = &text[index + 1..];
                if raw.is_empty() || raw.starts_with(' ') || raw.starts_with('\t') {
                    return Some((unquote(text[..index].trim()), raw.trim_start()));
                }
                // `key:value` without a space is a scalar in YAML, but Clash
                // files always use a space; keep the stricter reading.
            }
            _ => {}
        }
    }
    None
}

fn parse_scalar(value: &str) -> Value {
    let value = value.trim();
    if value.starts_with('{') {
        return parse_flow_map(value);
    }
    if value.starts_with('[') {
        return parse_flow_seq(value);
    }
    Value::Scalar(unquote(value))
}

fn parse_flow_map(text: &str) -> Value {
    let inner = text
        .strip_prefix('{')
        .and_then(|rest| rest.strip_suffix('}'))
        .unwrap_or(text);
    let mut map = BTreeMap::new();
    for entry in split_flow(inner) {
        if let Some((key, value)) = split_key(entry.trim()) {
            map.insert(key, parse_scalar(value));
        }
    }
    Value::Map(map)
}

fn parse_flow_seq(text: &str) -> Value {
    let inner = text
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(text);
    Value::Seq(split_flow(inner).into_iter().map(parse_scalar).collect())
}

fn split_flow(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut quote = None;
    let mut start = 0;
    for (index, character) in text.char_indices() {
        match character {
            '"' | '\'' if quote == Some(character) => quote = None,
            '"' | '\'' if quote.is_none() => quote = Some(character),
            '{' | '[' if quote.is_none() => depth += 1,
            '}' | ']' if quote.is_none() => depth -= 1,
            ',' if quote.is_none() && depth == 0 => {
                parts.push(&text[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    if start < text.len() {
        parts.push(&text[start..]);
    }
    parts
        .into_iter()
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect()
}

fn unquote(value: &str) -> String {
    let value = value.trim();
    if value.len() >= 2 {
        let first = value.as_bytes()[0];
        let last = value.as_bytes()[value.len() - 1];
        if (first == b'"' && last == b'"') || (first == b'\'' && last == b'\'') {
            let inner = &value[1..value.len() - 1];
            return if first == b'"' {
                inner.replace("\\\"", "\"").replace("\\\\", "\\")
            } else {
                inner.replace("''", "'")
            };
        }
    }
    value.to_owned()
}

#[cfg(test)]
mod tests {
    use super::{parse, parse_subscription};

    #[test]
    fn parses_vless_with_reality() {
        let share = parse(
            "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=tcp&security=reality&pbk=abc&sid=12&sni=www.apple.com&fp=chrome#HK%2001",
        )
        .unwrap();
        assert_eq!(share.protocol, "vless");
        assert_eq!(share.host, "example.com");
        assert_eq!(share.port, 443);
        assert!(share.reality && share.tls);
        assert_eq!(share.sni.as_deref(), Some("www.apple.com"));
        assert_eq!(share.name.as_deref(), Some("HK 01"));
    }

    #[test]
    fn parses_vmess_base64_json() {
        let json = r#"{"v":"2","ps":"东京","add":"1.2.3.4","port":"8443","id":"11111111-2222-3333-4444-555555555555","aid":"0","net":"ws","tls":"tls","sni":"a.example"}"#;
        let link = format!("vmess://{}", crate::base64::encode(json.as_bytes()));
        let share = parse(&link).unwrap();
        assert_eq!(share.host, "1.2.3.4");
        assert_eq!(share.port, 8443);
        assert!(share.tls);
        assert_eq!(share.name.as_deref(), Some("东京"));
    }

    #[test]
    fn parses_trojan_and_hysteria2() {
        let trojan = parse("trojan://pass%40word@h.example:443?sni=h.example#t").unwrap();
        assert_eq!(trojan.secret, "pass@word");
        assert!(trojan.tls);
        let hy = parse("hysteria2://secret@h.example:8443/?sni=h.example#h").unwrap();
        assert_eq!(hy.protocol, "hysteria2");
        assert_eq!(hy.port, 8443);
    }

    #[test]
    fn parses_both_shadowsocks_forms() {
        let sip002 = parse("ss://YWVzLTI1Ni1nY206cGFzcw==@1.2.3.4:8388#n").unwrap();
        assert_eq!(sip002.secret, "aes-256-gcm:pass");
        assert_eq!(sip002.host, "1.2.3.4");
        let legacy = format!(
            "ss://{}#n",
            crate::base64::encode(b"aes-128-gcm:pw@5.6.7.8:8388")
        );
        let parsed = parse(&legacy).unwrap();
        assert_eq!(parsed.secret, "aes-128-gcm:pw");
        assert_eq!(parsed.host, "5.6.7.8");
    }

    #[test]
    fn rejects_unknown_and_malformed_links() {
        assert!(parse("foo://bar").is_err());
        assert!(parse("vless://not-a-uuid@h:1").is_err());
        assert!(parse("trojan://h:1").is_err());
        assert!(parse("ss://").is_err());
    }

    #[test]
    fn reads_base64_and_plain_subscriptions() {
        let plain = "vless://11111111-2222-3333-4444-555555555555@a.example:443#a\nss://YWVzLTI1Ni1nY206cGFzcw==@b.example:8388#b\n";
        assert_eq!(parse_subscription(plain).unwrap().len(), 2);
        let encoded = crate::base64::encode(plain.as_bytes());
        assert_eq!(parse_subscription(&encoded).unwrap().len(), 2);
        assert_eq!(parse_subscription("").unwrap_err(), "订阅内容为空");
    }

    #[test]
    fn reads_clash_yaml_proxies() {
        let yaml = r#"
port: 7890
proxies:
  - name: "HK 01"
    type: vless
    server: a.example
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: www.apple.com
    network: ws
    ws-opts:
      path: /ray
      headers:
        Host: cdn.example
    reality-opts:
      public-key: abc
      short-id: "12"
  - name: ss-1
    type: ss
    server: b.example
    port: 8388
    cipher: aes-256-gcm
    password: pw
  - {name: inline, type: trojan, server: c.example, port: 443, password: x}
  - name: ignored
    type: unsupported-test-protocol
    server: d.example
    port: 1
"#;
        let shares = parse_subscription(yaml).unwrap();
        assert_eq!(shares.len(), 3);
        assert_eq!(shares[0].protocol, "vless");
        assert!(shares[0].reality);
        assert_eq!(shares[0].name.as_deref(), Some("HK 01"));
        let ss = super::decode_native(shares[1].link.strip_prefix("mihomo://").unwrap()).unwrap();
        assert_eq!(ss["cipher"], "aes-256-gcm");
        assert_eq!(ss["password"], "pw");
        let vless = super::decode_native(shares[0].link.strip_prefix("mihomo://").unwrap()).unwrap();
        assert_eq!(vless["ws-opts"]["headers"]["Host"], "cdn.example");
        assert_eq!(shares[2].protocol, "trojan");
        assert_eq!(shares[2].name.as_deref(), Some("inline"));
    }

    #[test]
    fn parses_v2rayn_vmess_trailing_slash_and_base64_ending_in_slash_and_variants() {
        // 1. `vmess://<base64>/` with a linkifier-appended trailing `/` plus 32-hex UUID,
        //    bracketed IPv6 `add`, numeric `port`, boolean `tls`, and empty `sni` falling back to `host`.
        let json = r#"{"v":"2","ps":"新加坡","add":"[2001:db8::1]","port":443,"id":"11111111222233334444555555555555","aid":0,"net":"ws","host":"ws.cdn.example","path":"/?ed=2048","tls":true,"sni":""}"#;
        let b64 = crate::base64::encode(json.as_bytes());
        let link = format!("vmess://{}/", b64.trim_end_matches('='));
        let share = parse(&link).unwrap();
        assert_eq!(share.protocol, "vmess");
        assert_eq!(share.host, "2001:db8::1");
        assert_eq!(share.port, 443);
        assert_eq!(share.secret, "11111111-2222-3333-4444-555555555555");
        assert!(share.tls);
        assert_eq!(share.sni.as_deref(), Some("ws.cdn.example"));

        // 2. Genuine Base64 payload whose final character is `/` (byte & 0x3f == 63, e.g. `?` = 0x3f
        //    at a 3-byte boundary) in `ssr://` — previously corrupted by `trim_end_matches('/')`!
        let mut ssr_raw = b"1.2.3.4:8388:origin:aes-256-cfb:plain:cHc/?group=".to_vec();
        while (ssr_raw.len() + 1) % 3 != 0 {
            ssr_raw.push(b'a');
        }
        ssr_raw.push(b'?'); // 0x3f -> final 6-bit Base64 quantum is 63 == '/'!
        let ssr_b64 = crate::base64::encode(&ssr_raw);
        assert!(ssr_b64.ends_with('/'), "expected Base64 ending in '/': {ssr_b64}");
        let ssr_share = parse(&format!("ssr://{ssr_b64}")).unwrap();
        assert_eq!(ssr_share.protocol, "ssr");
        assert_eq!(ssr_share.host, "1.2.3.4");
        assert_eq!(ssr_share.port, 8388);

        // Xray / v2rayN standard VMess URI format
        let uri_vmess = parse(
            "vmess://11111111-2222-3333-4444-555555555555@1.2.3.4:443?encryption=auto&type=ws&security=tls&host=cdn.example&path=%2Fws#URI-VMess",
        )
        .unwrap();
        assert_eq!(uri_vmess.protocol, "vmess");
        assert!(uri_vmess.tls);
        assert_eq!(uri_vmess.sni.as_deref(), Some("cdn.example"));
        assert_eq!(uri_vmess.name.as_deref(), Some("URI-VMess"));

        // Shadowrocket / general v2ray Base64 VMess format
        let sr_payload =
            crate::base64::encode(b"aes-128-gcm:11111111-2222-3333-4444-555555555555@5.6.7.8:8443");
        let sr_vmess = parse(&format!(
            "vmess://{sr_payload}?remarks=SR-Node&obfs=websocket&obfsParam=sr.example&path=/ray&tls=1"
        ))
        .unwrap();
        assert_eq!(sr_vmess.protocol, "vmess");
        assert_eq!(sr_vmess.host, "5.6.7.8");
        assert_eq!(sr_vmess.port, 8443);
        assert!(sr_vmess.tls);
        assert_eq!(sr_vmess.sni.as_deref(), Some("sr.example"));
        assert_eq!(sr_vmess.name.as_deref(), Some("SR-Node"));
    }

    #[test]
    fn parses_v2rayn_ssr_socks_trojan_peer_and_multi_block_non_utf8_base64_sub() {
        // SSR link
        let ssr_pw = crate::base64::encode(b"mypassword").trim_end_matches('=').to_owned();
        let ssr_remarks = crate::base64::encode("香港 SSR".as_bytes())
            .trim_end_matches('=')
            .to_owned();
        let ssr_inner = format!(
            "ssr.example.com:8388:auth_aes128_md5:aes-256-cfb:tls1.2_ticket_auth:{ssr_pw}/?obfsparam=&remarks={ssr_remarks}"
        );
        let ssr_link = format!("ssr://{}", crate::base64::encode(ssr_inner.as_bytes()));
        let ssr = parse(&ssr_link).unwrap();
        assert_eq!(ssr.protocol, "ssr");
        assert_eq!(ssr.host, "ssr.example.com");
        assert_eq!(ssr.port, 8388);
        assert_eq!(ssr.name.as_deref(), Some("香港 SSR"));

        // v2rayN SOCKS link (`socks://base64(user:pass)@host:port#name`)
        let socks_auth = crate::base64::encode(b"alice:secret123");
        let socks_link = format!("socks://{socks_auth}@10.0.0.2:1080#MySocks");
        let socks = parse(&socks_link).unwrap();
        assert_eq!(socks.protocol, "socks5");
        assert_eq!(socks.host, "10.0.0.2");
        assert_eq!(socks.port, 1080);
        assert_eq!(socks.name.as_deref(), Some("MySocks"));

        // Trojan with `?peer=` (common in v2ray Base64 subscriptions)
        let trojan_link = "trojan://secret@198.51.100.10:443?peer=trojan.example.com&allowInsecure=1#TrojanPeer";
        let trojan = parse(trojan_link).unwrap();
        assert_eq!(trojan.sni.as_deref(), Some("trojan.example.com"));

        // Concatenated padded Base64 subscription with header comment containing `https://`
        // AND a truncated non-UTF8 byte inside a node remark!
        let block1 = crate::base64::encode(format!("{ssr_link}\n").as_bytes());
        let mut raw_block2 = format!("{socks_link}\n{trojan_link}_").into_bytes();
        raw_block2.push(0xE4); // truncated UTF-8 lead byte from buggy PHP `substr`
        raw_block2.push(b'\n');
        let block2 = crate::base64::encode(&raw_block2);
        let sub_body = format!(
            "# Subscription from https://panel.example.com/sub\nSTATUS=Remaining 100GB\n{block1}\n{block2}\n"
        );
        let shares = parse_subscription(&sub_body).unwrap();
        assert_eq!(shares.len(), 3);
        assert_eq!(shares[0].protocol, "ssr");
        assert_eq!(shares[1].protocol, "socks5");
        assert_eq!(shares[2].protocol, "trojan");
    }

    #[test]
    fn parse_clash_skips_dialer_proxy_entry_without_failing_whole_subscription() {
        let yaml = r#"
proxies:
  - name: "Normal"
    type: ss
    server: 198.51.100.1
    port: 8388
    cipher: aes-256-gcm
    password: pw
  - name: "ChainedInClash"
    type: trojan
    server: 198.51.100.2
    port: 443
    password: secret
    dialer-proxy: "Normal"
"#;
        let shares = parse_subscription(yaml).unwrap();
        assert_eq!(shares.len(), 1);
        assert_eq!(shares[0].name.as_deref(), Some("Normal"));
    }

    #[test]
    fn parse_clash_strips_rules_groups_and_routing_overrides_even_when_rules_malformed() {
        let yaml = r#"
port: 7890
dns:
  enable: true
proxies:
  - name: "US-01"
    type: trojan
    server: us.example.com
    port: 443
    password: secret
    interface-name: eth9
    routing-mark: 666
proxy-groups:
  - name: Auto
    type: url-test
    proxies: [US-01]
rules:
  - DOMAIN-SUFFIX,google.com,Auto
  - [broken: yaml: : : in rules section
"#;
        let shares = parse_subscription(yaml).unwrap();
        assert_eq!(shares.len(), 1);
        assert_eq!(shares[0].name.as_deref(), Some("US-01"));
        let decoded = super::decode_native(shares[0].link.strip_prefix("mihomo://").unwrap()).unwrap();
        assert!(decoded.get("interface-name").is_none());
        assert!(decoded.get("routing-mark").is_none());
    }

    #[test]
    fn parse_singbox_json_strips_route_rules_and_keeps_only_usable_proxy_outbounds() {
        let json = r#"{
          "dns": {"servers": [{"tag": "google", "address": "https://8.8.8.8/dns-query"}]},
          "route": {"rules": [{"geosite": "cn", "outbound": "direct"}]},
          "outbounds": [
            {"type": "selector", "tag": "PROXY", "outbounds": ["HK-1"]},
            {"type": "direct", "tag": "direct"},
            {"type": "block", "tag": "block"},
            {"type": "vless", "tag": "HK-1", "server": "hk.example.com", "server_port": 443, "uuid": "11111111-2222-3333-4444-555555555555", "tls": {"enabled": true, "server_name": "hk.example.com"}},
            {"type": "trojan", "tag": "JP-Chain", "server": "jp.example.com", "server_port": 443, "password": "pw", "detour": "HK-1"}
          ]
        }"#;
        let shares = parse_subscription(json).unwrap();
        assert_eq!(shares.len(), 1);
        assert_eq!(shares[0].protocol, "vless");
        assert_eq!(shares[0].name.as_deref(), Some("HK-1"));
    }
}
