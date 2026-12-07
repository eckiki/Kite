//! Same-process Cover service and unified secret-redacting request logger (§3.4, §8 T7).
//!
//! Guarantees:
//! - Unauthenticated GET/POST requests are handed to `Cover` WITHOUT stripping any headers.
//! - Unified request logger redacts `Authorization` and `Cookie` on BOTH `T7-OFF` and `Kite-ON`.
//! - Duplicate `Authorization` or conflicting `Host` vs `:authority` returns `400 Bad Request` identically.

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode};
use kite_core::{PATH_SYNC_CHANNEL, PATH_SYNC_SESSION};

/// Format request headers for structured logging with `Authorization` and `Cookie` redacted.
pub fn redact_headers_for_log(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| {
            let name = k.as_str().to_ascii_lowercase();
            if name == "authorization" || name == "cookie" || name == "set-cookie" {
                (name, "<redacted>".to_string())
            } else {
                (name, v.to_str().unwrap_or("<non-utf8>").to_string())
            }
        })
        .collect()
}

/// Emit a unified access log entry (never logs raw `Authorization` or `Cookie`).
pub fn log_http_request(method: &Method, path: &str, status: StatusCode, headers: &HeaderMap) {
    let safe_headers = redact_headers_for_log(headers);
    tracing::debug!(
        method = %method,
        path = %path,
        status = status.as_u16(),
        headers = ?safe_headers,
        "http request handled"
    );
}

/// Build an identical JSON error response for `Cover` (`T7-OFF` and `Kite-ON` unauthenticated miss).
pub fn cover_response(status: StatusCode, body_json: &'static str) -> (Response<()>, Bytes) {
    let resp = Response::builder()
        .status(status)
        .header("content-type", HeaderValue::from_static("application/json"))
        .header("cache-control", HeaderValue::from_static("no-store"))
        .body(())
        .expect("static response valid");
    (resp, Bytes::from_static(body_json.as_bytes()))
}

/// Same-process Cover router receiving requests unmodified (zero header stripping).
pub fn handle_cover_request(
    method: &Method,
    path: &str,
    headers: &HeaderMap,
) -> (Response<()>, Bytes) {
    let res = match (method, path) {
        (&Method::GET, PATH_SYNC_SESSION) | (&Method::POST, PATH_SYNC_CHANNEL) => {
            cover_response(StatusCode::UNAUTHORIZED, r#"{"error":"unauthorized"}"#)
        }
        (&Method::GET, "/healthz") => cover_response(StatusCode::OK, r#"{"status":"ok"}"#),
        _ => cover_response(StatusCode::NOT_FOUND, r#"{"error":"not_found"}"#),
    };
    log_http_request(method, path, res.0.status(), headers);
    res
}

/// Identical `400 Bad Request` response for duplicate `Authorization` or conflicting `Host`.
pub fn bad_request_response(method: &Method, path: &str, headers: &HeaderMap) -> (Response<()>, Bytes) {
    let res = cover_response(StatusCode::BAD_REQUEST, r#"{"error":"bad_request"}"#);
    log_http_request(method, path, res.0.status(), headers);
    res
}

/// Identical `429 Too Many Requests` response for Stage 1 / Stage 4 rate-limit hits.
pub fn too_many_requests_response(
    method: &Method,
    path: &str,
    headers: &HeaderMap,
) -> (Response<()>, Bytes) {
    let res = cover_response(StatusCode::TOO_MANY_REQUESTS, r#"{"error":"rate_limited"}"#);
    log_http_request(method, path, res.0.status(), headers);
    res
}
