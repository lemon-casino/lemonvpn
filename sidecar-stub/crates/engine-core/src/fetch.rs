//! Bounded HTTP/1.1 downloads with verified TLS and explicit egress.
//! Retries restart a GET; incomplete TLS/HTTP bodies are never accepted as files.
use rustls::{pki_types::ServerName, ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
    net::{IpAddr, TcpStream},
    sync::{Arc, OnceLock},
    time::Duration,
};
const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_REDIRECTS: usize = 5;
const TIMEOUT: Duration = Duration::from_secs(15);
const ATTEMPTS: usize = 2;
#[derive(Clone, Debug)]
pub(crate) enum DownloadRoute {
    Direct,
    Routing,
    Outbound(String),
}
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub download_outbound: Option<String>,
    pub fetched_url: String,
}
impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}
struct Failure {
    message: String,
    retryable: bool,
}
impl Failure {
    fn invalid(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            retryable: false,
        }
    }
    fn io(stage: &str, error: io::Error) -> Self {
        let retryable = matches!(
            error.kind(),
            io::ErrorKind::UnexpectedEof
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::TimedOut
                | io::ErrorKind::BrokenPipe
                | io::ErrorKind::Interrupted
                | io::ErrorKind::WouldBlock
                | io::ErrorKind::NotConnected
        );
        Self {
            message: format!("{stage}：{error}"),
            retryable,
        }
    }
    fn closed(stage: &str) -> Self {
        Self {
            message: format!("{stage}：服务器提前关闭连接"),
            retryable: true,
        }
    }
}
pub fn get(url: &str, user_agent: &str, max_bytes: usize) -> Result<Response, String> {
    get_via(url, user_agent, max_bytes, "direct")
}
pub(crate) fn get_via(
    url: &str,
    user_agent: &str,
    max_bytes: usize,
    outbound: &str,
) -> Result<Response, String> {
    get_via_headers(url, user_agent, max_bytes, outbound, &BTreeMap::new())
}
pub(crate) fn get_via_headers(
    url: &str,
    user_agent: &str,
    max_bytes: usize,
    outbound: &str,
    headers: &BTreeMap<String, String>,
) -> Result<Response, String> {
    let route = if outbound == "direct" {
        DownloadRoute::Direct
    } else {
        DownloadRoute::Outbound(outbound.to_owned())
    };
    download(url, user_agent, max_bytes, &route, headers)
}
pub(crate) fn get_via_headers_cancellable(
    url: &str,
    user_agent: &str,
    max_bytes: usize,
    outbound: &str,
    headers: &BTreeMap<String, String>,
    cancel: Arc<std::sync::atomic::AtomicBool>,
) -> Result<Response, String> {
    let budget = crate::io_budget::Budget::new(Duration::from_secs(120)).observe(cancel);
    let _scope = budget.enter();
    get_via_headers(url, user_agent, max_bytes, outbound, headers)
}
pub(crate) fn get_routed(
    url: &str,
    user_agent: &str,
    max_bytes: usize,
    route: &DownloadRoute,
) -> Result<Response, String> {
    download(url, user_agent, max_bytes, route, &BTreeMap::new())
}
pub(crate) fn valid_url(value: &str) -> Result<url::Url, String> {
    if value.len() > 8192 || value.chars().any(char::is_control) {
        return Err("下载地址过长或含控制字符".into());
    }
    let url = url::Url::parse(value).map_err(|_| "下载地址格式无效")?;
    if !matches!(url.scheme(), "https" | "http")
        || url.host_str().is_none()
        || url.fragment().is_some()
    {
        return Err("下载地址须为不含片段的 HTTP(S) URL".into());
    }
    Ok(url)
}
fn download(
    address: &str,
    user_agent: &str,
    max_bytes: usize,
    route: &DownloadRoute,
    headers: &BTreeMap<String, String>,
) -> Result<Response, String> {
    // All downloads are infrastructure requests, including subscriptions using
    // the default direct route. Resolve their endpoints independently of the
    // user's domain policies so they can repair an unavailable proxy group.
    crate::dns_transport::with_bootstrap(|| {
        download_inner(address, user_agent, max_bytes, route, headers)
    })
}
fn download_inner(
    address: &str,
    user_agent: &str,
    max_bytes: usize,
    route: &DownloadRoute,
    headers: &BTreeMap<String, String>,
) -> Result<Response, String> {
    if user_agent.len() > 512
        || user_agent.contains(['\r', '\n', '\0'])
        || headers.len() > 32
        || headers
            .iter()
            .map(|(k, v)| k.len() + v.len() + 4)
            .sum::<usize>()
            > 16384
    {
        return Err("下载请求头超过上限".into());
    }
    if headers.iter().any(|(key, value)| {
        matches!(
            key.to_ascii_lowercase().as_str(),
            "host" | "content-length" | "transfer-encoding" | "connection" | "accept-encoding"
        ) || key.is_empty()
            || key.len() > 128
            || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || value.len() > 4096
            || value.contains(['\r', '\n', '\0'])
    }) {
        return Err("下载请求头无效".into());
    }
    let mut url = valid_url(address)?;
    let mut headers = headers.clone();
    if !url.username().is_empty() || url.password().is_some() {
        let user = crate::share::percent_decode(url.username());
        let password = crate::share::percent_decode(url.password().unwrap_or(""));
        headers.entry("Authorization".into()).or_insert_with(|| {
            format!(
                "Basic {}",
                crate::base64::encode(format!("{user}:{password}").as_bytes())
            )
        });
    }
    let _ = url.set_username("");
    let _ = url.set_password(None);
    for redirects in 0..=MAX_REDIRECTS {
        let mut response = None;
        let mut failure = None;
        for attempt in 0..ATTEMPTS {
            check_download()?;
            match once(&url, user_agent, max_bytes, route, &headers, attempt) {
                Ok(value)
                    if matches!(value.status, 408 | 429 | 500 | 502 | 503 | 504)
                        && attempt + 1 < ATTEMPTS =>
                {
                    let delay = value
                        .header("retry-after")
                        .and_then(|v| v.parse::<u64>().ok())
                        .unwrap_or(1)
                        .min(2);
                    retry_delay(Duration::from_secs(delay))?;
                }
                Ok(value) => {
                    response = Some(value);
                    break;
                }
                Err(error) => {
                    check_download()?;
                    let retry = error.retryable;
                    failure = Some(error.message);
                    if !retry || attempt + 1 == ATTEMPTS {
                        break;
                    }
                    retry_delay(Duration::from_millis(150))?;
                }
            }
        }
        let mut response = response.ok_or_else(|| {
            format!(
                "{}：{}",
                url.host_str().unwrap_or("下载服务器"),
                failure.unwrap_or_else(|| "下载失败".into())
            )
        })?;
        if !matches!(response.status, 301 | 302 | 303 | 307 | 308) {
            response.fetched_url = url.to_string();
            return Ok(response);
        }
        if redirects == MAX_REDIRECTS {
            return Err("下载地址重定向次数超过上限".into());
        }
        let location = response
            .header("location")
            .ok_or("下载重定向缺少 Location")?;
        let next = url.join(location).map_err(|_| "下载重定向地址无效")?;
        let next = valid_url(next.as_str())?;
        if !next.username().is_empty() || next.password().is_some() {
            return Err("下载重定向不能引入认证信息".into());
        }
        if url.scheme() == "https" && next.scheme() != "https" {
            return Err("HTTPS 来源不能重定向到明文 HTTP".into());
        }
        if url.origin() != next.origin() {
            headers.retain(|k, _| {
                !k.eq_ignore_ascii_case("authorization") && !k.eq_ignore_ascii_case("cookie")
            });
        }
        url = next;
    }
    Err("下载重定向次数超过上限".into())
}

fn check_download() -> Result<(), String> {
    if crate::runtime::stopping() || crate::io_budget::cancelled() {
        return Err("下载已取消".into());
    }
    crate::io_budget::remaining(TIMEOUT)
        .map(|_| ())
        .map_err(|error| error.to_string())
}

fn retry_delay(delay: Duration) -> Result<(), String> {
    let end = std::time::Instant::now() + delay;
    while let Some(remaining) = end.checked_duration_since(std::time::Instant::now()) {
        check_download()?;
        std::thread::sleep(remaining.min(Duration::from_millis(50)));
    }
    Ok(())
}
fn direct(host: &str, port: u16, attempt: usize) -> io::Result<TcpStream> {
    let ips = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![ip]
    } else {
        crate::dns::resolve(host)?
    };
    if ips.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "下载主机没有可用地址",
        ));
    }
    let mut error = io::Error::new(io::ErrorKind::NotConnected, "下载连接不可用");
    for index in 0..ips.len().min(8) {
        let ip = ips[(index + attempt) % ips.len()];
        check_download().map_err(io::Error::other)?;
        match crate::proxy::dial(&ip.to_string(), port) {
            Ok(socket) => return Ok(socket),
            Err(e) => error = e,
        }
    }
    Err(error)
}
fn connect(
    route: &DownloadRoute,
    host: &str,
    port: u16,
    attempt: usize,
) -> io::Result<(TcpStream, Option<String>, Option<crate::config::Decision>)> {
    match route {
        DownloadRoute::Direct => {
            direct(host, port, attempt).map(|socket| (socket, Some("direct".into()), None))
        }
        DownloadRoute::Routing => {
            let decision = crate::config::decide_connection(host, port, None, "tcp");
            let socket = if matches!(decision.target, crate::config::Target::Direct) {
                direct(host, port, attempt)
            } else {
                crate::proxy::connect(&decision, host, port)
            }?;
            Ok((socket, Some(decision.outbound.clone()), Some(decision)))
        }
        DownloadRoute::Outbound(name) => crate::config::connect_outbound_tracked(name, host, port)
            .map(|(socket, decision)| (socket, Some(name.clone()), Some(decision))),
    }
}

fn once(
    url: &url::Url,
    user_agent: &str,
    max_bytes: usize,
    route: &DownloadRoute,
    headers: &BTreeMap<String, String>,
    attempt: usize,
) -> Result<Response, Failure> {
    let host = url.host_str().unwrap().trim_matches(['[', ']']);
    let port = url
        .port_or_known_default()
        .ok_or_else(|| Failure::invalid("下载端口无效"))?;
    let (socket, download_outbound, decision) =
        connect(route, host, port, attempt).map_err(|e| Failure::io("连接下载服务器失败", e))?;
    let transport_error = |label: &str, error: io::Error| {
        if !crate::io_budget::cancelled() {
            if let Some(decision) = &decision {
                crate::config::infrastructure_failure_for(decision, Some(host), "tcp", &error);
            }
        }
        Failure::io(label, error)
    };
    socket
        .set_read_timeout(Some(TIMEOUT))
        .map_err(|e| transport_error("设置下载超时失败", e))?;
    socket
        .set_write_timeout(Some(TIMEOUT))
        .map_err(|e| transport_error("设置下载超时失败", e))?;
    let mut target = url.path().to_string();
    if target.is_empty() {
        target.push('/')
    }
    if let Some(query) = url.query() {
        target.push('?');
        target.push_str(query)
    }
    let mut authority = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if let Some(port) = url.port() {
        authority.push_str(&format!(":{port}"))
    }
    let extra = headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}\r\n"))
        .collect::<String>();
    let request=format!("GET {target} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: {user_agent}\r\nAccept: */*\r\nAccept-Encoding: gzip, deflate, zstd, identity\r\nConnection: close\r\n{extra}\r\n");
    let mut response = if crate::io_budget::scoped() {
        exchange_http(
            crate::io_budget::Stream(socket),
            url,
            host,
            &request,
            max_bytes,
            transport_error,
        )?
    } else {
        exchange_http(socket, url, host, &request, max_bytes, transport_error)?
    };
    response.download_outbound = download_outbound;
    Ok(response)
}

fn exchange_http(
    mut socket: impl Read + Write,
    url: &url::Url,
    host: &str,
    request: &str,
    max_bytes: usize,
    transport_error: impl Fn(&str, io::Error) -> Failure,
) -> Result<Response, Failure> {
    if url.scheme() == "https" {
        let name = ServerName::try_from(host.to_owned())
            .map_err(|_| Failure::invalid("下载 TLS 主机名无效"))?;
        let mut connection = ClientConnection::new(tls_config().clone(), name)
            .map_err(|e| Failure::invalid(format!("下载 TLS 初始化失败：{e}")))?;
        while connection.is_handshaking() {
            connection
                .complete_io(&mut socket)
                .map_err(|e| transport_error("下载 TLS 握手失败", e))?;
        }
        let mut stream = StreamOwned::new(connection, socket);
        stream
            .write_all(request.as_bytes())
            .map_err(|e| transport_error("发送下载请求失败", e))?;
        stream
            .flush()
            .map_err(|e| transport_error("发送下载请求失败", e))?;
        read_response(&mut stream, max_bytes)
    } else {
        socket
            .write_all(request.as_bytes())
            .map_err(|e| transport_error("发送下载请求失败", e))?;
        socket
            .flush()
            .map_err(|e| transport_error("发送下载请求失败", e))?;
        read_response(&mut socket, max_bytes)
    }
}
pub(crate) fn tls_config() -> &'static Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CONFIG.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect(),
        };
        let mut config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(config)
    })
}
fn line(stream: &mut dyn Read, limit: usize) -> Result<Vec<u8>, Failure> {
    let mut line = Vec::new();
    let mut byte = [0];
    while line.len() < limit {
        match stream.read(&mut byte) {
            Ok(0) => return Err(Failure::closed("读取下载响应失败")),
            Ok(_) => line.push(byte[0]),
            Err(e) => return Err(Failure::io("读取下载响应失败", e)),
        }
        if line.ends_with(b"\r\n") {
            return Ok(line);
        }
    }
    Err(Failure::invalid("下载响应行超过上限"))
}
fn read_response(stream: &mut dyn Read, max_bytes: usize) -> Result<Response, Failure> {
    for _ in 0..4 {
        let status_line = line(stream, MAX_HEADER_BYTES)?;
        let text = std::str::from_utf8(&status_line)
            .map_err(|_| Failure::invalid("下载响应状态行无效"))?;
        let mut status_parts = text.split_whitespace();
        if !matches!(status_parts.next(), Some("HTTP/1.1" | "HTTP/1.0")) {
            return Err(Failure::invalid("下载服务器未返回 HTTP/1.x"));
        }
        let status = status_parts
            .next()
            .and_then(|v| v.parse::<u16>().ok())
            .filter(|s| (100..600).contains(s))
            .ok_or_else(|| Failure::invalid("下载 HTTP 状态无效"))?;
        let mut total = status_line.len();
        let mut headers = Vec::new();
        loop {
            let bytes = line(stream, MAX_HEADER_BYTES)?;
            total += bytes.len();
            if total > MAX_HEADER_BYTES {
                return Err(Failure::invalid("下载响应头超过上限"));
            }
            if bytes == b"\r\n" {
                break;
            }
            let text =
                std::str::from_utf8(&bytes).map_err(|_| Failure::invalid("下载响应头编码无效"))?;
            let (name, value) = text
                .trim_end_matches("\r\n")
                .split_once(':')
                .ok_or_else(|| Failure::invalid("下载响应头格式无效"))?;
            if name.is_empty()
                || name
                    .bytes()
                    .any(|b| !b.is_ascii_alphanumeric() && b != b'-')
            {
                return Err(Failure::invalid("下载响应头名称无效"));
            }
            headers.push((name.to_ascii_lowercase(), value.trim().to_owned()));
        }
        if status < 200 {
            continue;
        }
        let header = |name: &'static str| {
            headers
                .iter()
                .filter(move |(k, _)| k == name)
                .map(|(_, v)| v.as_str())
        };
        let lengths = header("content-length").collect::<Vec<_>>();
        if lengths.len() > 1 {
            return Err(Failure::invalid("下载响应包含重复长度"));
        }
        let length = lengths
            .first()
            .map(|v| {
                v.parse::<usize>()
                    .map_err(|_| Failure::invalid("下载内容长度无效"))
            })
            .transpose()?;
        let encodings = header("transfer-encoding").collect::<Vec<_>>();
        if encodings.len() > 1 {
            return Err(Failure::invalid("下载传输编码重复"));
        }
        let chunked = encodings
            .first()
            .is_some_and(|v| v.eq_ignore_ascii_case("chunked"));
        if !encodings.is_empty() && !chunked {
            return Err(Failure::invalid("下载传输编码不受支持"));
        }
        if chunked && length.is_some() {
            return Err(Failure::invalid("下载响应长度与分块编码冲突"));
        }
        let content_encodings = header("content-encoding").collect::<Vec<_>>();
        let raw_body = if matches!(status, 204 | 304) {
            Vec::new()
        } else if chunked {
            read_chunked(stream, max_bytes)?
        } else if let Some(length) = length {
            if length > max_bytes {
                return Err(Failure::invalid(format!(
                    "下载内容超过 {max_bytes} 字节上限"
                )));
            }
            let mut body = vec![0; length];
            stream
                .read_exact(&mut body)
                .map_err(|e| Failure::io("下载内容不完整", e))?;
            body
        } else {
            let mut body = Vec::new();
            stream
                .take(max_bytes as u64 + 1)
                .read_to_end(&mut body)
                .map_err(|e| Failure::io("下载内容不完整", e))?;
            if body.len() > max_bytes {
                return Err(Failure::invalid(format!(
                    "下载内容超过 {max_bytes} 字节上限"
                )));
            }
            body
        };
        let body = if raw_body.is_empty() || content_encodings.is_empty() {
            raw_body
        } else {
            decode_content_encoding(raw_body, &content_encodings, max_bytes)?
        };
        return Ok(Response {
            status,
            headers,
            body,
            download_outbound: None,
            fetched_url: String::new(),
        });
    }
    Err(Failure::invalid("下载服务器返回过多临时响应"))
}
fn read_bounded_decoder(
    decoder: impl Read,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, Failure> {
    let mut out = Vec::new();
    decoder
        .take(max_bytes as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| Failure::invalid(format!("解压 {label} 下载内容失败：{e}")))?;
    if out.len() > max_bytes {
        return Err(Failure::invalid(format!(
            "下载内容超过 {max_bytes} 字节上限"
        )));
    }
    Ok(out)
}

fn decode_content_encoding(
    mut body: Vec<u8>,
    encodings: &[&str],
    max_bytes: usize,
) -> Result<Vec<u8>, Failure> {
    let codings: Vec<&str> = encodings
        .iter()
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .filter(|value| !value.is_empty() && !value.eq_ignore_ascii_case("identity"))
        .collect();
    for coding in codings.into_iter().rev() {
        body = match coding.to_ascii_lowercase().as_str() {
            "gzip" | "x-gzip" => {
                read_bounded_decoder(flate2::read::MultiGzDecoder::new(&body[..]), max_bytes, "gzip")?
            }
            "deflate" => match read_bounded_decoder(
                flate2::read::ZlibDecoder::new(&body[..]),
                max_bytes,
                "deflate",
            ) {
                Ok(decoded) => decoded,
                Err(err) if err.message.contains("上限") => return Err(err),
                Err(_) => read_bounded_decoder(
                    flate2::read::DeflateDecoder::new(&body[..]),
                    max_bytes,
                    "deflate",
                )?,
            },
            "zstd" => {
                let decoder = zstd::stream::read::Decoder::new(&body[..])
                    .map_err(|e| Failure::invalid(format!("解压 zstd 下载内容失败：{e}")))?;
                read_bounded_decoder(decoder, max_bytes, "zstd")?
            }
            other => {
                return Err(Failure::invalid(format!("不支持的下载压缩编码：{other}")));
            }
        };
    }
    Ok(body)
}

fn read_chunked(stream: &mut dyn Read, max_bytes: usize) -> Result<Vec<u8>, Failure> {
    let mut body = Vec::new();
    loop {
        let bytes = line(stream, 1024)?;
        let text =
            std::str::from_utf8(&bytes).map_err(|_| Failure::invalid("下载分块长度编码无效"))?;
        let size = usize::from_str_radix(text.trim().split(';').next().unwrap_or(""), 16)
            .map_err(|_| Failure::invalid("下载分块长度无效"))?;
        if size == 0 {
            let mut trailers = 0;
            loop {
                let bytes = line(stream, MAX_HEADER_BYTES)?;
                trailers += bytes.len();
                if trailers > MAX_HEADER_BYTES {
                    return Err(Failure::invalid("下载尾部响应头超过上限"));
                }
                if bytes == b"\r\n" {
                    return Ok(body);
                }
            }
        }
        if size > max_bytes.saturating_sub(body.len()) {
            return Err(Failure::invalid(format!(
                "下载内容超过 {max_bytes} 字节上限"
            )));
        }
        let at = body.len();
        body.resize(at + size, 0);
        stream
            .read_exact(&mut body[at..])
            .map_err(|e| Failure::io("下载分块内容不完整", e))?;
        let mut end = [0; 2];
        stream
            .read_exact(&mut end)
            .map_err(|e| Failure::io("下载分块内容不完整", e))?;
        if end != *b"\r\n" {
            return Err(Failure::invalid("下载分块结束标记无效"));
        }
    }
}

/// The `subscription-userinfo` values some providers send, in bytes and Unix
/// seconds. Missing or zero quantities stay `None`.
pub struct UserInfo {
    pub upload: Option<u64>,
    pub download: Option<u64>,
    pub total: Option<u64>,
    pub expire: Option<u64>,
}

pub fn user_info(response: &Response) -> Option<UserInfo> {
    let value = response.header("subscription-userinfo")?;
    let mut info = UserInfo {
        upload: None,
        download: None,
        total: None,
        expire: None,
    };
    for pair in value.split(';') {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        let number = value.trim().parse::<u64>().ok().filter(|value| *value > 0);
        match key.trim() {
            "upload" => info.upload = number,
            "download" => info.download = number,
            "total" => info.total = number,
            "expire" => info.expire = number,
            _ => {}
        }
    }
    Some(info)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        net::TcpListener,
        sync::{
            atomic::{AtomicBool, Ordering},
            mpsc,
        },
        thread,
    };

    #[test]
    fn cancels_a_stalled_http_body() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/rules", listener.local_addr().unwrap());
        let (headers_sent, headers_ready) = mpsc::channel();
        let (release_server, server_done) = mpsc::channel();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                socket.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 32\r\n\r\n")
                .unwrap();
            headers_sent.send(()).unwrap();
            let _ = server_done.recv_timeout(Duration::from_secs(5));
        });
        let cancelled = Arc::new(AtomicBool::new(false));
        let token = Arc::clone(&cancelled);
        let (finished, result) = mpsc::channel();
        let downloader = thread::spawn(move || {
            let download = get_via_headers_cancellable(
                &url,
                "LemonVPN-Rules/1",
                1024,
                "direct",
                &BTreeMap::new(),
                token,
            );
            let _ = finished.send(download.err());
        });
        headers_ready.recv_timeout(Duration::from_secs(3)).unwrap();
        cancelled.store(true, Ordering::Release);
        let outcome = result.recv_timeout(Duration::from_secs(2));
        let _ = release_server.send(());
        server.join().unwrap();
        downloader.join().unwrap();
        assert_eq!(outcome.unwrap().as_deref(), Some("下载已取消"));
    }

    #[test]
    fn decompresses_gzip_and_deflate_subscription_bodies() {
        use flate2::{write::GzEncoder, Compression};
        let payload = crate::base64::encode(
            b"vless://11111111-2222-3333-4444-555555555555@example.com:443#GzipNode\n",
        );
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(payload.as_bytes()).unwrap();
        let compressed = encoder.finish().unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/sub", listener.local_addr().unwrap());
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                socket.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
                compressed.len()
            );
            socket.write_all(header.as_bytes()).unwrap();
            socket.write_all(&compressed).unwrap();
        });

        let response = get(&url, "LemonVPN/0.1", 65536).unwrap();
        server.join().unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, payload.as_bytes());
        let shares = crate::share::parse_subscription(&String::from_utf8(response.body).unwrap()).unwrap();
        assert_eq!(shares.len(), 1);
        assert_eq!(shares[0].name.as_deref(), Some("GzipNode"));
    }
}
