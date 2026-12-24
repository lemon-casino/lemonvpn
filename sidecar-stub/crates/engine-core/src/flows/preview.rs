//! A bounded, passive observer of the first HTTP/1.x exchange on a connection.
//! A malformed/oversized message disables that direction instead of searching
//! later payloads for a new header or combining subsequent transactions.

use std::io::{self, Read};
use std::time::{Duration, Instant};

use super::{store, HttpPreview, Recording, MAX_HTTP_BODY_BYTES, MAX_HTTP_HEADERS_BYTES};

#[cfg(test)]
mod tests;

const MAX_FIELDS: usize = 64;
const MAX_FIELD_VALUE: usize = 4096;

fn sensitive(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|part| {
            matches!(
                part,
                "key" | "code" | "sig" | "sid" | "pwd" | "pass" | "otp" | "pin"
            )
        })
    {
        return true;
    }
    let normalized: String = lower.chars().filter(char::is_ascii_alphanumeric).collect();
    [
        "auth",
        "cookie",
        "apikey",
        "password",
        "passwd",
        "token",
        "secret",
        "signature",
        "session",
        "accesskey",
        "privatekey",
        "credential",
        "csrf",
        "xsrf",
        "jwt",
        "bearer",
        "secwebsocketprotocol",
    ]
    .iter()
    .any(|key| normalized.contains(key))
}

// Keep the original escaping and order of nonsensitive query arguments.
fn redact_url(value: &str) -> String {
    let stripped = value.split('#').next().unwrap_or_default();
    let (base, query) = stripped
        .split_once('?')
        .map_or((stripped, None), |(b, q)| (b, Some(q)));
    let mut out = base.to_owned();
    let authority = base
        .find("://")
        .map(|p| p + 3)
        .or_else(|| base.starts_with("//").then_some(2));
    if let Some(start) = authority {
        let host = base[start..].split('/').next().unwrap_or_default();
        if let Some(at) = host.rfind('@') {
            out.replace_range(start..=start + at, "REDACTED@");
        }
    }
    if let Some(query) = query {
        out.push('?');
        for (idx, pair) in query.split('&').enumerate() {
            if idx > 0 {
                out.push('&');
            }
            let name = pair.split('=').next().unwrap_or_default();
            if url::form_urlencoded::parse(pair.as_bytes())
                .next()
                .is_some_and(|(key, v)| sensitive(&key) || v.contains("://") || auth_value(&v))
            {
                out.push_str(name);
                out.push_str("=REDACTED");
            } else {
                out.push_str(pair);
            }
        }
    }
    out
}

fn auth_value(value: &str) -> bool {
    value.split_ascii_whitespace().next().is_some_and(|scheme| {
        scheme.eq_ignore_ascii_case("basic") || scheme.eq_ignore_ascii_case("bearer")
    })
}

fn redact_header(name: &str, value: &str) -> String {
    if sensitive(name)
        || auth_value(value)
        || (name.eq_ignore_ascii_case("host") && value.contains('@'))
        || name.eq_ignore_ascii_case("link")
        || name.eq_ignore_ascii_case("refresh")
    {
        return "REDACTED".into();
    }
    let mut result = if [
        "referer",
        "location",
        "content-location",
        "origin",
        "x-original-url",
        "x-rewrite-url",
    ]
    .iter()
    .any(|n| name.eq_ignore_ascii_case(n))
    {
        redact_url(value)
    } else {
        value.to_owned()
    };
    if result.len() > MAX_FIELD_VALUE {
        let mut end = MAX_FIELD_VALUE;
        while !result.is_char_boundary(end) {
            end -= 1;
        }
        result.truncate(end);
        result.push('…');
    }
    result
}

#[derive(Default)]
struct Head {
    method: Option<String>,
    target: Option<String>,
    version: Option<String>,
    status: Option<u16>,
    status_line: Option<String>,
    headers: Vec<(String, String)>,
    headers_truncated: bool,
    content_type: Option<String>,
    encoding: Option<String>,
}

#[derive(Default)]
enum Framing {
    #[default]
    Headers,
    Fixed(usize),
    Chunked(Chunks),
    UntilClose,
    Done,
    Invalid,
}

fn token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

impl Head {
    fn parse(
        bytes: &[u8],
        request: bool,
        request_method: Option<&str>,
    ) -> Result<(Self, Framing), ()> {
        let text = String::from_utf8_lossy(bytes);
        let mut lines = text.split("\r\n");
        let first = lines.next().ok_or(())?;
        if first.chars().any(char::is_control) {
            return Err(());
        }
        let mut fields = first.split_ascii_whitespace();
        let mut head = Self::default();
        if request {
            let method = fields
                .next()
                .filter(|m| token(m) && m.len() <= 32)
                .ok_or(())?;
            let target = fields.next().ok_or(())?;
            let version = fields.next().ok_or(())?;
            if !matches!(version, "HTTP/1.0" | "HTTP/1.1") || fields.next().is_some() {
                return Err(());
            }
            head.method = Some(method.to_owned());
            head.target = Some(redact_url(target));
            head.version = Some(version.to_owned());
        } else {
            if !matches!(fields.next(), Some("HTTP/1.0" | "HTTP/1.1")) {
                return Err(());
            }
            let status = fields
                .next()
                .filter(|s| s.len() == 3)
                .and_then(|s| s.parse::<u16>().ok())
                .filter(|code| (100..=599).contains(code))
                .ok_or(())?;
            // An interim response has no body. Leave the observer waiting for
            // the final response, except when switching protocols.
            if status < 200 && status != 101 {
                return Ok((head, Framing::Headers));
            }
            head.status = Some(status);
            head.status_line = Some(first.to_owned());
        }
        let mut length = None;
        let mut transfer = None;
        let mut malformed = false;
        for line in lines {
            let (key, raw) = line.split_once(':').ok_or(())?;
            if !token(key) || raw.bytes().any(|b| (b < 32 && b != b'\t') || b == 127) {
                return Err(());
            }
            let value = raw.trim();
            // Always process framing fields, including those beyond the UI's
            // display limit. A field cap must not change message boundaries.
            if key.eq_ignore_ascii_case("content-length") {
                for field in value.split(',').map(str::trim) {
                    if let Some(n) = field
                        .parse::<usize>()
                        .ok()
                        .filter(|_| field.bytes().all(|b| b.is_ascii_digit()))
                    {
                        malformed |= length.replace(n).is_some_and(|old| old != n);
                    } else {
                        malformed = true;
                    }
                }
            } else if key.eq_ignore_ascii_case("transfer-encoding") {
                malformed |= transfer.replace(value).is_some();
            } else if key.eq_ignore_ascii_case("content-encoding") {
                if head.encoding.is_some() {
                    head.encoding = Some("multiple".into());
                } else {
                    head.encoding = Some(value.to_owned());
                }
            } else if key.eq_ignore_ascii_case("content-type") {
                head.content_type = Some(value.to_owned());
            }
            if head.headers.len() < MAX_FIELDS {
                head.headers_truncated |= value.len() > MAX_FIELD_VALUE;
                head.headers
                    .push((key.to_owned(), redact_header(key, value)));
            } else {
                head.headers_truncated = true;
            }
        }
        let no_body = !request
            && (request_method == Some("HEAD")
                || matches!(head.status, Some(101 | 204 | 205 | 304))
                || (request_method == Some("CONNECT") && matches!(head.status, Some(200..=299))));
        let frame = if no_body {
            Framing::Done
        } else if malformed || (length.is_some() && transfer.is_some()) {
            Framing::Invalid
        } else if let Some(te) = transfer {
            if te.eq_ignore_ascii_case("chunked") {
                Framing::Chunked(Chunks::default())
            } else {
                Framing::Invalid
            }
        } else {
            match length {
                Some(0) => Framing::Done,
                Some(n) => Framing::Fixed(n),
                None if request => Framing::Done,
                None => Framing::UntilClose,
            }
        };
        Ok((head, frame))
    }

    fn url(&self, host: &str, tls: bool) -> Option<String> {
        let target = self.target.as_deref()?;
        if target.starts_with("https://") || target.starts_with("http://") {
            return Some(target.to_owned());
        }
        let scheme = if tls { "https" } else { "http" };
        let host = if tls {
            host
        } else {
            self.headers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case("host"))
                .map(|(_, val)| val.as_str())
                .unwrap_or(host)
        };
        let sep = if target.starts_with('/') { "" } else { "/" };
        Some(redact_url(&format!("{scheme}://{host}{sep}{target}")))
    }
}

#[derive(Default)]
struct Body {
    data: Vec<u8>,
    total: usize,
    limit: usize,
    capture: bool,
}

impl Body {
    fn append(&mut self, bytes: &[u8]) {
        self.total = self.total.saturating_add(bytes.len());
        if self.capture {
            let remaining = self.limit.saturating_mul(2).saturating_sub(self.data.len());
            self.data
                .extend_from_slice(&bytes[..bytes.len().min(remaining)]);
        }
    }
}

#[derive(Default)]
enum ChunkState {
    #[default]
    Size,
    Data(usize),
    Cr,
    Lf,
    Trailers,
}

#[derive(Default)]
struct Chunks {
    state: ChunkState,
    line: Vec<u8>,
    trailer_bytes: usize,
}

impl Chunks {
    // Consume only payload octets. Do not retain framing or trailer fields.
    fn feed(&mut self, mut bytes: &[u8], body: &mut Body) -> Result<bool, ()> {
        while let Some((&b, tail)) = bytes.split_first() {
            match self.state {
                ChunkState::Data(n) => {
                    let take = n.min(bytes.len());
                    body.append(&bytes[..take]);
                    bytes = &bytes[take..];
                    self.state = if take == n {
                        ChunkState::Cr
                    } else {
                        ChunkState::Data(n - take)
                    };
                    continue;
                }
                ChunkState::Cr if b == b'\r' => self.state = ChunkState::Lf,
                ChunkState::Lf if b == b'\n' => self.state = ChunkState::Size,
                ChunkState::Size | ChunkState::Trailers => {
                    if self.line.len() >= MAX_HTTP_HEADERS_BYTES {
                        return Err(());
                    }
                    self.line.push(b);
                    if matches!(self.state, ChunkState::Trailers) {
                        self.trailer_bytes += 1;
                        if self.trailer_bytes > MAX_HTTP_HEADERS_BYTES {
                            return Err(());
                        }
                    }
                    if b == b'\n' {
                        let line = self.line.strip_suffix(b"\r\n").ok_or(())?;
                        if matches!(self.state, ChunkState::Trailers) {
                            if line.is_empty() {
                                return Ok(true);
                            }
                            if !line.contains(&b':') {
                                return Err(());
                            }
                        } else {
                            let hex = line.split(|c| *c == b';').next().ok_or(())?;
                            let size = std::str::from_utf8(hex).map_err(|_| ())?.trim();
                            if !size.bytes().all(|b| b.is_ascii_hexdigit()) {
                                return Err(());
                            }
                            let n = usize::from_str_radix(size, 16).map_err(|_| ())?;
                            self.state = if n == 0 {
                                ChunkState::Trailers
                            } else {
                                ChunkState::Data(n)
                            };
                        }
                        self.line.clear();
                    }
                }
                _ => return Err(()),
            }
            bytes = tail;
        }
        Ok(false)
    }
}

struct Message {
    request: bool,
    header_limit: usize,
    raw: Vec<u8>,
    head: Head,
    frame: Framing,
    body: Body,
}

impl Message {
    fn new(request: bool, header_limit: usize, limit: usize, capture: bool) -> Self {
        Self {
            request,
            header_limit,
            raw: Vec::new(),
            head: Head::default(),
            frame: Framing::Headers,
            body: Body {
                limit,
                capture,
                ..Body::default()
            },
        }
    }

    fn ready(&self) -> bool {
        self.head.method.is_some() || self.head.status.is_some()
    }

    fn finished(&self) -> bool {
        matches!(self.frame, Framing::Done | Framing::Invalid)
    }

    fn feed(&mut self, mut bytes: &[u8], method: Option<&str>) {
        while !bytes.is_empty() && matches!(self.frame, Framing::Headers) {
            let old = self.raw.len();
            let take = bytes.len().min(self.header_limit - old);
            self.raw.extend_from_slice(&bytes[..take]);
            let prefix_ok = if self.request {
                self.raw[0].is_ascii_uppercase()
            } else {
                b"HTTP/".iter().zip(&self.raw).all(|(a, b)| a == b)
            };
            if !prefix_ok {
                self.raw.clear();
                self.frame = Framing::Invalid;
                return;
            }
            let start = old.saturating_sub(3);
            let Some(end) = self.raw[start..]
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .map(|n| n + start)
            else {
                if self.raw.len() == self.header_limit {
                    self.raw.clear();
                    self.frame = Framing::Invalid;
                }
                return;
            };
            let parsed = Head::parse(&self.raw[..end], self.request, method);
            self.raw = Vec::new();
            bytes = &bytes[end + 4 - old..];
            match parsed {
                Ok((head, frame)) => {
                    self.head = head;
                    self.frame = frame;
                }
                Err(()) => self.frame = Framing::Invalid,
            }
        }
        match &mut self.frame {
            Framing::Fixed(remaining) => {
                let n = bytes.len().min(*remaining);
                self.body.append(&bytes[..n]);
                *remaining -= n;
                if *remaining == 0 {
                    self.frame = Framing::Done;
                }
            }
            Framing::Chunked(chunks) => match chunks.feed(bytes, &mut self.body) {
                Ok(true) => self.frame = Framing::Done,
                Err(()) => self.frame = Framing::Invalid,
                Ok(false) => {}
            },
            Framing::UntilClose => self.body.append(bytes),
            _ => {}
        }
    }

    fn preview(&self, finalizing: bool) -> BodyPreview {
        if !self.ready() {
            return BodyPreview::default();
        }
        let incomplete = match self.frame {
            Framing::Done => false,
            Framing::UntilClose => !finalizing,
            _ => true,
        };
        let beyond_limit = self.body.capture && self.body.total > self.body.data.len();
        let mut preview = BodyPreview {
            incomplete,
            truncated: beyond_limit || (finalizing && incomplete),
            ..Default::default()
        };
        if self.body.data.is_empty() {
            return preview;
        }
        let encoding = self
            .head
            .encoding
            .as_deref()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let limit = self.body.limit;
        let data = if encoding.is_empty() || encoding == "identity" {
            &self.body.data
        } else {
            match decode(&self.body.data, &encoding, limit + 1) {
                Ok(decoded) => {
                    preview.decompressed = !incomplete && !beyond_limit && decoded.len() <= limit;
                    preview.set_data(&decoded, limit, self.head.content_type.as_deref());
                }
                Err(_) if !incomplete && !beyond_limit => preview.decode_failed = true,
                Err(_) => {}
            }
            return preview;
        };
        preview.set_data(data, limit, self.head.content_type.as_deref());
        preview
    }

    fn update(&self, dest: &mut HttpPreview, body: BodyPreview, host: &str) {
        if !self.ready() {
            return;
        }
        if self.request {
            dest.request_url = self.head.url(host, dest.mitm_decrypted);
            dest.request_version = self.head.version.clone();
            dest.request_headers = self.head.headers.clone();
            dest.request_headers_truncated = self.head.headers_truncated;
            dest.request_body_omitted = !self.body.capture && self.body.total != 0;
            dest.request_body_preview = body.text;
            dest.request_body_truncated = body.truncated;
            dest.request_body_binary = body.binary;
            dest.request_body_incomplete = body.incomplete;
            dest.request_decode_failed = body.decode_failed;
        } else {
            dest.status_code = self.head.status;
            dest.status_line = self.head.status_line.clone();
            dest.response_headers = self.head.headers.clone();
            dest.response_headers_truncated = self.head.headers_truncated;
            dest.response_body_omitted = !self.body.capture && self.body.total != 0;
            dest.content_type = self.head.content_type.clone();
            dest.content_encoding = self.head.encoding.clone();
            dest.response_body_bytes = self.body.total;
            dest.response_body_preview = body.text;
            dest.response_body_truncated = body.truncated;
            dest.response_body_binary = body.binary;
            dest.response_body_incomplete = body.incomplete;
            dest.response_decode_failed = body.decode_failed;
            dest.decompressed = body.decompressed;
        }
    }
}

#[derive(Default)]
struct BodyPreview {
    text: Option<String>,
    truncated: bool,
    incomplete: bool,
    binary: bool,
    decompressed: bool,
    decode_failed: bool,
}

impl BodyPreview {
    fn set_data(&mut self, bytes: &[u8], limit: usize, content_type: Option<&str>) {
        self.truncated |= bytes.len() > limit;
        let data = &bytes[..bytes.len().min(limit)];
        let ty = content_type.unwrap_or("").to_ascii_lowercase();
        self.binary = ["image/", "audio/", "video/", "font/"]
            .iter()
            .any(|t| ty.starts_with(t))
            || ["octet-stream", "pdf", "zip", "wasm"]
                .iter()
                .any(|t| ty.contains(t))
            || data.contains(&0);
        if !self.binary && !data.is_empty() {
            self.text = Some(String::from_utf8_lossy(data).into_owned());
        }
    }
}

// Bound decoded output even for tiny compressed inputs. "deflate" means a
// zlib stream in HTTP. Require a real end marker before claiming success.
fn decode(raw: &[u8], encoding: &str, cap: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    match encoding {
        "gzip" | "x-gzip" => {
            flate2::read::MultiGzDecoder::new(raw)
                .take(cap as u64)
                .read_to_end(&mut out)?;
        }
        "deflate" => {
            use flate2::{Decompress, FlushDecompress, Status};
            let mut d = Decompress::new(true);
            out.resize(cap, 0);
            let status = d.decompress(raw, &mut out, FlushDecompress::Finish)?;
            out.truncate(d.total_out() as usize);
            if out.len() < cap && (status != Status::StreamEnd || d.total_in() != raw.len() as u64)
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        "zstd" => {
            let mut decoder = zstd::stream::read::Decoder::new(raw)?;
            decoder.window_log_max(23)?;
            decoder.take(cap as u64).read_to_end(&mut out)?;
        }
        _ => return Err(io::ErrorKind::Unsupported.into()),
    }
    Ok(out)
}

pub(crate) struct HttpCapture {
    host: String,
    request: Message,
    response: Message,
}

impl HttpCapture {
    pub(crate) fn new(host: &str, max_body: usize, capture_bodies: bool) -> Self {
        let message =
            |request| Message::new(request, 16 * 1024, max_body.min(262_144), capture_bodies);
        Self {
            host: host.to_owned(),
            request: message(true),
            response: message(false),
        }
    }

    pub(crate) fn feed_request(&mut self, bytes: &[u8]) -> bool {
        if self.request.finished() || bytes.is_empty() {
            return false;
        }
        self.request.feed(bytes, None);
        true
    }

    pub(crate) fn feed_response(&mut self, bytes: &[u8]) -> bool {
        if self.response.finished() || bytes.is_empty() {
            return false;
        }
        self.response
            .feed(bytes, self.request.head.method.as_deref());
        true
    }

    pub(crate) fn response_complete(&self) -> bool {
        self.response.finished()
    }

    pub(crate) fn response_headers_ready(&self) -> bool {
        self.response.ready()
    }

    pub(crate) fn interrupt_response(&mut self) {
        // An absent length is only delimited by a clean end of the TLS stream.
        if !self.response.finished() {
            self.response.frame = Framing::Invalid;
        }
    }

    pub(crate) fn snapshot(&mut self, finalizing: bool) -> Option<(Option<String>, HttpPreview)> {
        if !self.request.ready() && !self.response.ready() {
            return None;
        }
        let mut dest = HttpPreview {
            mitm_decrypted: true,
            ..Default::default()
        };
        self.request
            .update(&mut dest, self.request.preview(finalizing), &self.host);
        self.response
            .update(&mut dest, self.response.preview(finalizing), &self.host);
        Some((self.request.head.method.clone(), dest))
    }
}

/// Both cleartext directions use the same framing and redaction rules as
/// HttpCapture. Only their own half of the transaction is committed.
pub struct HttpTap {
    id: String,
    recording: Recording,
    message: Message,
    host: String,
    request_method: Option<String>,
    last: Option<Instant>,
}

impl HttpTap {
    pub(super) fn new(id: String, recording: Recording, host: Option<String>) -> Self {
        Self {
            id,
            recording,
            message: Message::new(
                host.is_some(),
                MAX_HTTP_HEADERS_BYTES,
                MAX_HTTP_BODY_BYTES,
                true,
            ),
            host: host.unwrap_or_default(),
            request_method: None,
            last: None,
        }
    }

    pub fn push(&mut self, bytes: &[u8]) {
        if self.message.finished() || bytes.is_empty() {
            return;
        }
        if !self.recording.active() {
            self.message.frame = Framing::Invalid;
            self.message.body.data.clear();
            self.message.raw.clear();
            return;
        }
        if !self.message.request && self.request_method.is_none() && !self.message.ready() {
            self.request_method = store()
                .iter()
                .find(|f| f.id == self.id)
                .and_then(|f| f.http_method.clone());
        }
        self.message.feed(bytes, self.request_method.as_deref());
        if self.message.finished()
            || self
                .last
                .is_none_or(|last| last.elapsed() >= Duration::from_millis(500))
        {
            self.commit(false);
        }
    }

    pub fn finalize(&mut self) {
        if !self.message.finished() || self.last.is_none() {
            self.commit(true);
        }
    }

    /// A failed relay is not a clean EOF for a close-delimited response.
    /// A complete first transaction is unaffected by later connection errors.
    pub fn abort(&mut self) {
        if !self.message.finished() {
            self.message.frame = Framing::Invalid;
            self.commit(true);
        }
    }

    fn commit(&mut self, finalizing: bool) {
        if !self.message.ready() || !self.recording.active() {
            return;
        }
        let body = self.message.preview(finalizing);
        let mut flows = store();
        if !self.recording.active() {
            return;
        }
        if let Some(flow) = flows.iter_mut().find(|flow| flow.id == self.id) {
            if self.message.request {
                flow.http_method = self.message.head.method.clone();
            }
            self.message.update(
                flow.http_preview.get_or_insert_with(HttpPreview::default),
                body,
                &self.host,
            );
            flow.revision += 1;
            self.last = Some(Instant::now());
        }
    }
}

pub(super) fn plain_request(url: &str, version: &str, raw: &str) -> Option<HttpPreview> {
    let mut request = Message::new(true, MAX_HTTP_HEADERS_BYTES, 0, false);
    request.feed(raw.as_bytes(), None);
    if !request.ready() {
        return None;
    }
    let mut result = HttpPreview::default();
    request.update(&mut result, request.preview(false), "");
    result.request_url = Some(redact_url(url));
    result.request_version = Some(version.to_owned());
    Some(result)
}
