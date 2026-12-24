use super::*;
use std::io::Write;

fn response(request: &[u8], response: &[u8]) -> HttpPreview {
    let mut capture = HttpCapture::new("example.test", 8192, true);
    capture.feed_request(request);
    capture.feed_response(response);
    capture.snapshot(true).unwrap().1
}

#[test]
fn keeps_only_first_exchange_and_skips_interim_headers() {
    let mut capture = HttpCapture::new("example.test", 4096, true);
    capture.feed_request(b"GET /one HTTP/1.1\r\nHost: example.test\r\n\r\nGET /two HTTP/1.1\r\nCookie: skipped\r\n\r\n");
    assert!(!capture.feed_request(b"POST /third HTTP/1.1\r\n\r\n"));
    capture.feed_response(
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nX-Hint: ignored\r\n\r\n",
    );
    assert!(!capture.response_headers_ready());
    let interim = capture.snapshot(false).unwrap().1;
    assert_eq!(interim.status_code, None);
    assert!(!interim.response_body_incomplete);
    for byte in b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n" {
        capture.feed_response(std::slice::from_ref(byte));
    }
    assert!(capture.response_headers_ready());
    assert!(!capture.response_complete());
    assert!(capture.snapshot(false).unwrap().1.response_body_incomplete);
    capture.feed_response(b"oneHTTP/1.1 204 No Content\r\nSet-Cookie: skipped\r\n\r\n");
    assert!(capture.response_complete());
    assert!(!capture.feed_response(b"HTTP/1.1 404 Not Found\r\n\r\n"));
    let (method, p) = capture.snapshot(false).unwrap();
    assert_eq!(method.as_deref(), Some("GET"));
    assert_eq!(p.request_url.as_deref(), Some("https://example.test/one"));
    assert_eq!(p.request_body_preview, None);
    assert_eq!(p.status_code, Some(200));
    assert_eq!(p.response_headers.len(), 1);
    assert_eq!(p.response_body_preview.as_deref(), Some("one"));
    assert_eq!(p.response_body_bytes, 3);
    assert!(!p.response_body_incomplete);
    assert!(p.mitm_decrypted);
}

#[test]
fn suppresses_bodies_for_bodyless_and_upgraded_responses() {
    for (method, status) in [
        ("HEAD", 200),
        ("GET", 204),
        ("GET", 205),
        ("GET", 304),
        ("GET", 101),
        ("CONNECT", 200),
    ] {
        let p = response(
            format!("{method} / HTTP/1.1\r\n\r\n").as_bytes(),
            format!("HTTP/1.1 {status} OK\r\nContent-Length: 4\r\n\r\nskip").as_bytes(),
        );
        assert_eq!(p.response_body_bytes, 0);
        assert!(!p.response_body_incomplete);
    }
}

#[test]
fn bounds_chunked_bodies_and_stops_at_trailers() {
    let mut capture = HttpCapture::new("example.test", 4, true);
    let request=b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2;tag=yes\r\nhi\r\n3\r\nabc\r\n0\r\nX-More: trailer\r\n\r\nGET /second HTTP/1.1\r\n\r\n";
    for byte in request {
        capture.feed_request(std::slice::from_ref(byte));
    }
    capture.feed_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhey\r\n0\r\n\r\nHTTP/1.1 200 OK\r\n\r\n");
    let p = capture.snapshot(true).unwrap().1;
    assert_eq!(p.request_body_preview.as_deref(), Some("hiab"));
    assert!(p.request_body_truncated && !p.request_body_incomplete);
    assert_eq!(p.response_body_preview.as_deref(), Some("hey"));
    assert_eq!(p.response_body_bytes, 3);
    assert!(!p.response_body_truncated);
}

#[test]
fn marks_invalid_or_interrupted_frames_without_consuming_following_messages() {
    for rest in [
        "Content-Length: 100\r\n\r\nabc",
        "Transfer-Encoding: chunked\r\n\r\n7\r\nabc",
        "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n",
        "Transfer-Encoding: chunked\r\n\r\n3\r\nabcXXnot-another-chunk",
        "Content-Length: 5\r\nContent-Length: 7\r\n\r\nabc",
        "Content-Length: +3\r\n\r\nabc",
        "Transfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\nabc",
    ] {
        let p = response(b"", format!("HTTP/1.1 200 OK\r\n{rest}").as_bytes());
        assert!(
            p.response_body_incomplete && p.response_body_truncated,
            "{rest}"
        );
        assert!(p.response_body_bytes <= 3);
    }
    let p = response(b"POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\nab", b"");
    assert!(p.request_body_incomplete && p.request_body_truncated);
    assert!(!p.response_body_incomplete);
}

#[test]
fn oversized_headers_do_not_become_body_and_late_framing_is_honored() {
    let mut capture = HttpCapture::new("example.test", 4096, true);
    capture.feed_response(format!("HTTP/1.1 200 OK\r\nX: {}", "x".repeat(16384)).as_bytes());
    capture.feed_response(b"\r\nCookie: skipped\r\n\r\nsecret");
    assert!(capture.snapshot(true).is_none());
    let headers = "X: a\r\n".repeat(64);
    let p = response(
        b"",
        format!("HTTP/1.1 200 OK\r\n{headers}Content-Length: 2\r\n\r\nokskip").as_bytes(),
    );
    assert_eq!(p.response_body_preview.as_deref(), Some("ok"));
    assert_eq!(p.response_headers.len(), 64);
    assert!(p.response_headers_truncated);
    let p = response(
        format!("GET / HTTP/1.1\r\n{headers}Cookie: hidden\r\n\r\n").as_bytes(),
        b"HTTP/1.1 204 No Content\r\n\r\n",
    );
    assert!(p.request_headers_truncated && !p.response_headers_truncated);
    assert!(!format!("{p:?}").contains("hidden"));
}

#[test]
fn preserves_headers_and_urls_and_omits_bodies_when_disabled() {
    let mut capture = HttpCapture::new("example.test", 4096, false);
    capture.feed_request(b"POST /?q=a%2Bb&access_%74oken=raw HTTP/1.1\r\nAuThoriZation: Bearer raw\r\nProxy-Authorization: raw\r\nCOOKIE: raw\r\nX-API-Key: raw\r\nReferer: https://a:raw@example.test/?code=raw\r\nContent-Length: 4\r\n\r\nbody");
    capture.feed_response(b"HTTP/1.1 200 OK\r\nLocation: /?sid=raw\r\nSet-Cookie: raw\r\nContent-Length: 4\r\n\r\nbody");
    let p = capture.snapshot(true).unwrap().1;
    assert_eq!(
        p.request_url.as_deref(),
        Some("https://example.test/?q=a%2Bb&access_%74oken=raw")
    );
    assert!(p.request_headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("authorization") && v == "Bearer raw"));
    assert!(p.response_headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("set-cookie") && v == "raw"));
    assert!(!format!("{p:?}").contains("REDACTED"));
    assert_eq!(p.response_body_bytes, 4);
    assert!(p.request_body_omitted && p.response_body_omitted);
    assert!(!p.request_body_incomplete && !p.response_body_incomplete);
    assert!(capture.request.body.data.is_empty() && capture.response.body.data.is_empty());
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut w = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    w.write_all(bytes).unwrap();
    w.finish().unwrap()
}

fn compressed(encoding: &str, bytes: &[u8]) -> HttpPreview {
    let mut msg = format!(
        "HTTP/1.1 200 OK\r\nContent-Encoding: {encoding}\r\nContent-Length: {}\r\n\r\n",
        bytes.len()
    )
    .into_bytes();
    msg.extend_from_slice(bytes);
    response(b"", &msg)
}

#[test]
fn validates_compression_trailers_and_concatenated_members() {
    let mut data = gzip(b"part1");
    data.extend(gzip(b"part2"));
    let p = compressed("GZip", &data);
    assert!(p.decompressed && !p.response_decode_failed);
    assert_eq!(p.response_body_preview.as_deref(), Some("part1part2"));
    let pos = data.len() - 8;
    data[pos] ^= 1;
    for part in [data.as_slice(), &data[..pos]] {
        let p = compressed("gzip", part);
        assert!(p.response_decode_failed && !p.decompressed);
        assert!(p.response_body_preview.is_none());
    }
    let p = compressed("gzip", &gzip(&vec![b'x'; 10000]));
    assert_eq!(p.response_body_preview.unwrap().len(), 8192);
    assert!(p.response_body_truncated && !p.response_body_incomplete);
}

#[test]
fn validates_deflate_zstd_and_unknown_encodings() {
    let mut writer = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    writer.write_all(b"test").unwrap();
    for (encoding, bytes) in [
        ("deflate", writer.finish().unwrap()),
        ("zstd", zstd::stream::encode_all(&b"test"[..], 1).unwrap()),
    ] {
        let p = compressed(encoding, &bytes);
        assert!(p.decompressed, "{encoding}");
        assert_eq!(p.response_body_preview.as_deref(), Some("test"));
        assert!(
            compressed(encoding, &bytes[..bytes.len() - 2]).response_decode_failed,
            "{encoding}"
        );
    }
    for encoding in ["br", "gzip, deflate", "fakegzip"] {
        let p = compressed(encoding, b"plain");
        assert!(p.response_decode_failed && p.response_body_preview.is_none());
    }
}

#[test]
fn body_counts_and_binary_flags_are_independent_of_preview_limit() {
    let mut capture = HttpCapture::new("example.test", 3, true);
    capture.feed_request(b"POST / HTTP/1.1\r\nContent-Length: 2\r\n\r\n\0a");
    capture.feed_response(b"HTTP/1.0 200 OK\r\n\r\n123");
    capture.feed_response(b"4567890");
    let p = capture.snapshot(true).unwrap().1;
    assert!(p.request_body_binary && p.request_body_preview.is_none());
    assert!(p.response_body_truncated && !p.response_body_incomplete);
    assert_eq!(p.response_body_bytes, 10);
    assert_eq!(p.response_body_preview.as_deref(), Some("123"));
}
