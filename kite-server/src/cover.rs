//! Same-process Cover service (Builtin HTML / Static Dir / Local Reverse Proxy),
//! HTTP/1.1 Cover responder, and unified secret-redacting request logger (§3.4, §8 T7, v1.4 D6/D7).
//!
//! Guarantees:
//! - Unauthenticated requests (including `/v1/sync/*`, TLS 1.2, and HTTP/1.1) are served identically
//!   to a real website (real HTML/CSS/JS/ICO on known paths, identical HTML 404 on unknown paths,
//!   NEVER returning characteristic `401 {"error":"unauthorized"}` JSON).
//! - Unified request logger redacts `Authorization`, `Cookie`, and `Set-Cookie` on BOTH `T7-OFF` and `Kite-ON`.
//! - Duplicate `Authorization` or conflicting `Host` vs `:authority` returns `400 Bad Request` identically.

use std::io;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::server::PreAuthBudget;

/// Cover backend serving mode (Kite v1.4 D7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoverMode {
    /// Built-in realistic HTML5 + static asset fallback (zero external setup required).
    BuiltinHtml,
    /// Serve real static files from a local directory on disk (with path-traversal protection).
    StaticDir(PathBuf),
    /// Forward unauthenticated requests to a local HTTP/1.1 upstream (e.g. `127.0.0.1:8080` nginx/Caddy).
    ReverseProxy(String),
}

impl Default for CoverMode {
    fn default() -> Self {
        Self::BuiltinHtml
    }
}

/// Cover service configuration (v1.4 D7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverConfig {
    pub mode: CoverMode,
    /// Optional `Server` header (follows actual deployment backend; `None` omits blind spoofing).
    pub server_header: Option<String>,
    /// Optional `Alt-Svc` header (only emit if actually configured to match site deployment).
    pub alt_svc: Option<String>,
    /// Emit `Strict-Transport-Security` header on HTTPS responses (default `true`).
    pub hsts: bool,
}

impl Default for CoverConfig {
    fn default() -> Self {
        Self {
            mode: CoverMode::BuiltinHtml,
            server_header: None,
            alt_svc: None,
            hsts: true,
        }
    }
}

const INDEX_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Edge Status</title>
  <link rel="icon" href="/favicon.ico">
  <link rel="manifest" href="/manifest.webmanifest">
  <link rel="stylesheet" href="/assets/css/main.css">
</head>
<body>
  <main>
    <h1>Service Operational</h1>
    <p>All edge endpoints are healthy and serving normally.</p>
  </main>
  <script src="/assets/js/app.js" defer></script>
</body>
</html>
"#;

const NOT_FOUND_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>404 Not Found</title>
</head>
<body>
  <h1>404 Not Found</h1>
  <p>The requested resource could not be found on this server.</p>
</body>
</html>
"#;

const APP_JS: &str = "(() => { const el = document.querySelector('main'); if (el) { el.dataset.ready = '1'; } })();\n";
const MAIN_CSS: &str = "body{font-family:system-ui,-apple-system,sans-serif;max-width:42rem;margin:4rem auto;padding:0 1rem;color:#1f2937}h1{font-size:1.5rem}\n";
const MANIFEST_JSON: &str = r#"{"name":"Edge Status","short_name":"Status","display":"standalone","start_url":"/"}"#;
const ROBOTS_TXT: &str = "User-agent: *\nDisallow:\n";
// Minimal valid 1x1 ICO icon (70 bytes)
const FAVICON_ICO: &[u8] = &[
    0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x20, 0x00, 0x30,
    0x00, 0x00, 0x00, 0x16, 0x00, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x3b, 0x82, 0xf6, 0xff, 0x00, 0x00, 0x00, 0x00,
];

/// Format request headers for structured logging with `Authorization`, `Cookie`, and `Set-Cookie` redacted.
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

/// Apply common Cover response security/identity headers (HSTS, optional `server`/`alt-svc`).
pub fn apply_cover_baseline_headers(
    mut builder: http::response::Builder,
    cfg: &CoverConfig,
) -> http::response::Builder {
    builder = builder.header("x-content-type-options", HeaderValue::from_static("nosniff"));
    if cfg.hsts {
        builder = builder.header(
            "strict-transport-security",
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    if let Some(ref srv) = cfg.server_header {
        if let Ok(v) = HeaderValue::from_str(srv) {
            builder = builder.header("server", v);
        }
    }
    if let Some(ref alt) = cfg.alt_svc {
        if let Ok(v) = HeaderValue::from_str(alt) {
            builder = builder.header("alt-svc", v);
        }
    }
    builder
}

fn build_static_response(
    cfg: &CoverConfig,
    status: StatusCode,
    content_type: &'static str,
    cache_control: &'static str,
    body: Bytes,
) -> (Response<()>, Bytes) {
    let builder = apply_cover_baseline_headers(
        Response::builder()
            .status(status)
            .header("content-type", HeaderValue::from_static(content_type))
            .header("cache-control", HeaderValue::from_static(cache_control)),
        cfg,
    );
    (builder.body(()).expect("static response valid"), body)
}

/// Build an identical JSON error response for protocol-level `400` / `429` responses.
pub fn cover_response(status: StatusCode, body_json: &'static str) -> (Response<()>, Bytes) {
    let resp = Response::builder()
        .status(status)
        .header("content-type", HeaderValue::from_static("application/json"))
        .header("cache-control", HeaderValue::from_static("no-store"))
        .body(())
        .expect("static response valid");
    (resp, Bytes::from_static(body_json.as_bytes()))
}

fn strip_query(path: &str) -> &str {
    path.split('?').next().unwrap_or(path)
}

fn guess_content_type(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("html") | Some("htm") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js") | Some("mjs") => "application/javascript; charset=utf-8",
        Some("json") | Some("webmanifest") => "application/json; charset=utf-8",
        Some("ico") => "image/x-icon",
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("svg") => "image/svg+xml",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn handle_builtin_html(cfg: &CoverConfig, method: &Method, path: &str) -> (Response<()>, Bytes) {
    let clean_path = strip_query(path);
    match (method, clean_path) {
        (&Method::GET | &Method::HEAD, "/" | "/index.html") => {
            let body = if method == Method::HEAD {
                Bytes::new()
            } else {
                Bytes::from_static(INDEX_HTML.as_bytes())
            };
            build_static_response(
                cfg,
                StatusCode::OK,
                "text/html; charset=utf-8",
                "public, max-age=300",
                body,
            )
        }
        (&Method::GET | &Method::HEAD, "/favicon.ico") => {
            let body = if method == Method::HEAD {
                Bytes::new()
            } else {
                Bytes::from_static(FAVICON_ICO)
            };
            build_static_response(
                cfg,
                StatusCode::OK,
                "image/x-icon",
                "public, max-age=86400",
                body,
            )
        }
        (&Method::GET | &Method::HEAD, "/assets/js/app.js") => {
            let body = if method == Method::HEAD {
                Bytes::new()
            } else {
                Bytes::from_static(APP_JS.as_bytes())
            };
            build_static_response(
                cfg,
                StatusCode::OK,
                "application/javascript; charset=utf-8",
                "public, max-age=3600",
                body,
            )
        }
        (&Method::GET | &Method::HEAD, "/assets/css/main.css") => {
            let body = if method == Method::HEAD {
                Bytes::new()
            } else {
                Bytes::from_static(MAIN_CSS.as_bytes())
            };
            build_static_response(
                cfg,
                StatusCode::OK,
                "text/css; charset=utf-8",
                "public, max-age=3600",
                body,
            )
        }
        (&Method::GET | &Method::HEAD, "/manifest.webmanifest") => {
            let body = if method == Method::HEAD {
                Bytes::new()
            } else {
                Bytes::from_static(MANIFEST_JSON.as_bytes())
            };
            build_static_response(
                cfg,
                StatusCode::OK,
                "application/manifest+json",
                "public, max-age=3600",
                body,
            )
        }
        (&Method::GET | &Method::HEAD, "/robots.txt") => {
            let body = if method == Method::HEAD {
                Bytes::new()
            } else {
                Bytes::from_static(ROBOTS_TXT.as_bytes())
            };
            build_static_response(
                cfg,
                StatusCode::OK,
                "text/plain; charset=utf-8",
                "public, max-age=86400",
                body,
            )
        }
        // D7: Unauthenticated /v1/sync/* and unknown paths ALL return identical HTML 404!
        _ => {
            let body = if method == Method::HEAD {
                Bytes::new()
            } else {
                Bytes::from_static(NOT_FOUND_HTML.as_bytes())
            };
            build_static_response(
                cfg,
                StatusCode::NOT_FOUND,
                "text/html; charset=utf-8",
                "no-store",
                body,
            )
        }
    }
}

async fn handle_static_dir(
    cfg: &CoverConfig,
    root: &Path,
    method: &Method,
    path: &str,
) -> (Response<()>, Bytes) {
    if method != Method::GET && method != Method::HEAD {
        return handle_builtin_html(cfg, method, path);
    }
    let clean = strip_query(path);
    let rel = if clean == "/" || clean.is_empty() {
        PathBuf::from("index.html")
    } else {
        let mut p = PathBuf::new();
        for comp in Path::new(clean.trim_start_matches('/')).components() {
            match comp {
                Component::Normal(seg) => p.push(seg),
                _ => return handle_builtin_html(cfg, method, "/__not_found__"),
            }
        }
        p
    };
    let full = root.join(&rel);
    if let Ok(data) = tokio::fs::read(&full).await {
        let ct = guess_content_type(&full);
        let body = if method == Method::HEAD {
            Bytes::new()
        } else {
            Bytes::from(data)
        };
        return build_static_response(cfg, StatusCode::OK, ct, "public, max-age=300", body);
    }
    // Check for custom 404.html inside static_dir before builtin fallback
    let custom_404 = root.join("404.html");
    if let Ok(data) = tokio::fs::read(&custom_404).await {
        let body = if method == Method::HEAD {
            Bytes::new()
        } else {
            Bytes::from(data)
        };
        return build_static_response(
            cfg,
            StatusCode::NOT_FOUND,
            "text/html; charset=utf-8",
            "no-store",
            body,
        );
    }
    handle_builtin_html(cfg, method, "/__not_found__")
}

fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

/// Minimal `hyper::rt::{Read, Write}` adapter over Tokio `AsyncRead + AsyncWrite` (zero extra crate deps).
struct TokioIo<T>(T);

impl<T: AsyncRead + Unpin> hyper::rt::Read for TokioIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let n = unsafe {
            let mut tbuf = tokio::io::ReadBuf::uninit(buf.as_mut());
            match Pin::new(&mut self.0).poll_read(cx, &mut tbuf) {
                Poll::Ready(Ok(())) => tbuf.filled().len(),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        };
        unsafe { buf.advance(n) };
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncWrite + Unpin> hyper::rt::Write for TokioIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write_vectored(cx, bufs)
    }
}

/// Zero-copy streaming `http_body::Body` adapter wrapping `h2::RecvStream` for `reverse_proxy` Cover (v1.5 P1-2).
struct H2RecvBody {
    recv: h2::RecvStream,
}

impl Body for H2RecvBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.recv.poll_data(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(chunk))) => {
                let n = chunk.len();
                if n > 0 {
                    let _ = self.recv.flow_control().release_capacity(n);
                }
                Poll::Ready(Some(Ok(Frame::data(chunk))))
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(io::Error::other(e)))),
            Poll::Ready(None) => Poll::Ready(None),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.recv.is_end_stream()
    }
}

/// Write a `Bytes` chunk to an `h2::SendStream` respecting H2 flow control (zero unbounded buffering).
async fn write_h2_chunk(send: &mut h2::SendStream<Bytes>, mut data: Bytes) -> Result<(), h2::Error> {
    while !data.is_empty() {
        let want = data.len().min(16_384);
        send.reserve_capacity(want);
        let cap = std::future::poll_fn(|cx| send.poll_capacity(cx)).await;
        match cap {
            Some(Ok(n)) if n > 0 => {
                let piece = data.split_to(n.min(data.len()));
                send.send_data(piece, false)?;
            }
            Some(Ok(_)) => continue,
            Some(Err(e)) => return Err(e),
            None => return Err(h2::Error::from(h2::Reason::CANCEL)),
        }
    }
    Ok(())
}

fn build_upstream_http1_request<B>(
    upstream: &str,
    method: &Method,
    path: &str,
    authority_host: Option<&str>,
    headers: &HeaderMap,
    body: B,
) -> Option<Request<B>> {
    let addr = upstream
        .strip_prefix("http://")
        .unwrap_or(upstream)
        .trim_end_matches('/');
    let host = authority_host
        .or_else(|| headers.get("host").and_then(|v| v.to_str().ok()))
        .unwrap_or(addr);
    let safe_path = if path.starts_with('/') { path } else { "/" };
    let mut builder = Request::builder()
        .method(method.clone())
        .uri(safe_path)
        .header("host", host)
        .header("connection", "close");
    for (k, v) in headers {
        let name = k.as_str().to_ascii_lowercase();
        if name == "host" || is_hop_by_hop(&name) {
            continue;
        }
        builder = builder.header(k, v);
    }
    builder.body(body).ok()
}

fn build_cover_h2_response_head(
    cfg: &CoverConfig,
    up_status: StatusCode,
    up_headers: &HeaderMap,
) -> Option<Response<()>> {
    let mut builder = Response::builder().status(up_status);
    let mut has_hsts = false;
    for (k, v) in up_headers {
        let lower = k.as_str().to_ascii_lowercase();
        if is_hop_by_hop(&lower) {
            continue;
        }
        if lower == "strict-transport-security" {
            has_hsts = true;
        }
        builder = builder.header(k, v);
    }
    if cfg.hsts && !has_hsts {
        builder = builder.header(
            "strict-transport-security",
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    builder.body(()).ok()
}

/// Streaming bidirectional `hyper` HTTP/1.1 reverse-proxy forwarder for H2 Cover requests (v1.5 P1-2):
/// - Streams BOTH request body (`h2::RecvStream`) AND response body (`hyper::body::Incoming`) chunk-by-chunk
///   with zero 2 MiB full-body buffering.
/// - Accounted under `PreAuthBudget` (64 KiB streaming reservation); returns `429` if saturated.
pub async fn serve_h2_cover_response(
    req: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    cfg: &CoverConfig,
    preauth_budget: &Arc<PreAuthBudget>,
) {
    let method = req.method().clone();
    let path_raw = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| req.uri().path().to_string());
    let authority_host = req.uri().authority().map(|a| a.as_str().to_string());
    let headers = req.headers().clone();

    if let CoverMode::ReverseProxy(ref upstream) = cfg.mode {
        const REVERSE_PROXY_RESERVE_BYTES: usize = 64 * 1024;
        let Some(_budget_ticket) = preauth_budget.try_acquire_early_pending(REVERSE_PROXY_RESERVE_BYTES) else {
            let (r, b) = too_many_requests_response(&method, &path_raw, &headers);
            send_h2_simple(respond, r, b);
            return;
        };

        let addr = upstream
            .strip_prefix("http://")
            .unwrap_or(upstream)
            .trim_end_matches('/');
        let stream_res = timeout(Duration::from_secs(3), TcpStream::connect(addr)).await;
        let Ok(Ok(tcp)) = stream_res else {
            let (r, b) = handle_builtin_html(cfg, &method, &path_raw);
            log_http_request(&method, &path_raw, r.status(), &headers);
            send_h2_simple(respond, r, b);
            return;
        };

        let hs_res = timeout(
            Duration::from_secs(3),
            hyper::client::conn::http1::handshake(TokioIo(tcp)),
        )
        .await;
        let Ok(Ok((mut sender, conn))) = hs_res else {
            let (r, b) = handle_builtin_html(cfg, &method, &path_raw);
            log_http_request(&method, &path_raw, r.status(), &headers);
            send_h2_simple(respond, r, b);
            return;
        };
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        let body = H2RecvBody {
            recv: req.into_body(),
        };
        let Some(up_req) = build_upstream_http1_request(
            upstream,
            &method,
            &path_raw,
            authority_host.as_deref(),
            &headers,
            body,
        ) else {
            conn_task.abort();
            let (r, b) = handle_builtin_html(cfg, &method, &path_raw);
            log_http_request(&method, &path_raw, r.status(), &headers);
            send_h2_simple(respond, r, b);
            return;
        };

        let resp_res = timeout(Duration::from_secs(10), sender.send_request(up_req)).await;
        let Ok(Ok(up_resp)) = resp_res else {
            conn_task.abort();
            let (r, b) = handle_builtin_html(cfg, &method, &path_raw);
            log_http_request(&method, &path_raw, r.status(), &headers);
            send_h2_simple(respond, r, b);
            return;
        };

        let up_status = up_resp.status();
        let Some(h2_resp) = build_cover_h2_response_head(cfg, up_status, up_resp.headers()) else {
            conn_task.abort();
            let (r, b) = handle_builtin_html(cfg, &method, &path_raw);
            log_http_request(&method, &path_raw, r.status(), &headers);
            send_h2_simple(respond, r, b);
            return;
        };
        log_http_request(&method, &path_raw, up_status, &headers);

        let is_head = method == Method::HEAD;
        if is_head {
            let _ = respond.send_response(h2_resp, true);
            conn_task.abort();
            return;
        }
        let Ok(mut send_stream) = respond.send_response(h2_resp, false) else {
            conn_task.abort();
            return;
        };

        let mut up_body = up_resp.into_body();
        while let Ok(Some(frame_res)) = timeout(Duration::from_secs(10), up_body.frame()).await {
            match frame_res {
                Ok(frame) => {
                    if let Ok(data) = frame.into_data() {
                        if !data.is_empty() && write_h2_chunk(&mut send_stream, data).await.is_err() {
                            conn_task.abort();
                            return;
                        }
                    }
                }
                Err(_) => {
                    send_stream.send_reset(h2::Reason::INTERNAL_ERROR);
                    conn_task.abort();
                    return;
                }
            }
        }
        let _ = send_stream.send_data(Bytes::new(), true);
        return;
    }

    let (r, b) = handle_cover_request_with_config(cfg, &method, &path_raw, &headers).await;
    send_h2_simple(respond, r, b);
}

fn send_h2_simple(
    mut respond: h2::server::SendResponse<Bytes>,
    resp: Response<()>,
    body: Bytes,
) {
    if body.is_empty() {
        let _ = respond.send_response(resp, true);
    } else if let Ok(mut send_stream) = respond.send_response(resp, false) {
        let _ = send_stream.send_data(body, true);
    }
}

/// `hyper` HTTP/1.1 reverse-proxy forwarder for non-streaming / HTTP/1.1 Cover callers (v1.5 P1-2).
async fn handle_reverse_proxy_with_body(
    cfg: &CoverConfig,
    upstream: &str,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    req_body: Bytes,
) -> Option<(Response<()>, Bytes)> {
    let addr = upstream
        .strip_prefix("http://")
        .unwrap_or(upstream)
        .trim_end_matches('/');
    let tcp = timeout(Duration::from_secs(3), TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;
    let (mut sender, conn) = timeout(
        Duration::from_secs(3),
        hyper::client::conn::http1::handshake(TokioIo(tcp)),
    )
    .await
    .ok()?
    .ok()?;
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let up_req = build_upstream_http1_request(
        upstream,
        method,
        path,
        None,
        headers,
        Full::new(req_body),
    )?;
    let up_resp = timeout(Duration::from_secs(10), sender.send_request(up_req))
        .await
        .ok()?
        .ok()?;

    let resp_head = build_cover_h2_response_head(cfg, up_resp.status(), up_resp.headers())?;
    let body = if method == Method::HEAD {
        Bytes::new()
    } else {
        let collected = timeout(Duration::from_secs(10), up_resp.into_body().collect())
            .await
            .ok()?
            .ok()?;
        collected.to_bytes()
    };
    conn_task.abort();
    Some((resp_head, body))
}

async fn handle_reverse_proxy(
    cfg: &CoverConfig,
    upstream: &str,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
) -> Option<(Response<()>, Bytes)> {
    handle_reverse_proxy_with_body(cfg, upstream, method, path, headers, Bytes::new()).await
}

/// Async Cover router supporting BuiltinHtml, StaticDir, and ReverseProxy (Kite v1.4 D7).
pub async fn handle_cover_request_with_config(
    cfg: &CoverConfig,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
) -> (Response<()>, Bytes) {
    let res = match &cfg.mode {
        CoverMode::BuiltinHtml => handle_builtin_html(cfg, method, path),
        CoverMode::StaticDir(dir) => handle_static_dir(cfg, dir, method, path).await,
        CoverMode::ReverseProxy(upstream) => {
            match handle_reverse_proxy(cfg, upstream, method, path, headers).await {
                Some(r) => r,
                None => handle_builtin_html(cfg, method, path),
            }
        }
    };
    log_http_request(method, path, res.0.status(), headers);
    res
}

/// Synchronous BuiltinHtml Cover router (retains direct compatibility for synchronous call sites).
pub fn handle_cover_request(
    method: &Method,
    path: &str,
    headers: &HeaderMap,
) -> (Response<()>, Bytes) {
    let cfg = CoverConfig::default();
    let res = handle_builtin_html(&cfg, method, path);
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

/// Lightweight HTTP/1.1 Cover responder for ALPN `http/1.1` / TLS 1.2 probe connections (Kite v1.4 D6).
///
/// Hard security invariant: this handler NEVER accesses Kite credentials, NEVER performs KEM,
/// and NEVER upgrades to a Kite channel.
pub async fn serve_http1_cover_connection<IO>(
    mut io: IO,
    cfg: CoverConfig,
    read_timeout: Duration,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    const MAX_H1_HEAD: usize = 16 * 1024;
    let mut buf = BytesMut::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    loop {
        buf.clear();
        let hdr_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break Some(pos);
            }
            if buf.len() >= MAX_H1_HEAD {
                break None;
            }
            match timeout(read_timeout, io.read(&mut tmp)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
                Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
            }
        };
        let Some(hdr_end) = hdr_end else {
            let _ = io
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            let _ = io.flush().await;
            return;
        };
        let Ok(head_str) = std::str::from_utf8(&buf[..hdr_end]) else {
            return;
        };
        let mut lines = head_str.split("\r\n");
        let Some(req_line) = lines.next() else {
            return;
        };
        let mut parts = req_line.split_whitespace();
        let Some(m_str) = parts.next() else {
            return;
        };
        let Some(path_str) = parts.next() else {
            return;
        };
        let Ok(method) = Method::from_bytes(m_str.as_bytes()) else {
            return;
        };

        let mut headers = HeaderMap::new();
        let mut content_length: usize = 0;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let lower = k.trim().to_ascii_lowercase();
                if lower == "content-length" {
                    content_length = v.trim().parse::<usize>().unwrap_or(0);
                }
                if let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(lower.as_bytes()),
                    HeaderValue::from_str(v.trim()),
                ) {
                    headers.append(hn, hv);
                }
            }
        }

        // Read bounded HTTP/1.1 request body (up to 64 KiB) when forwarding POST to ReverseProxy (v1.5 P1-2)
        const MAX_H1_REQ_BODY: usize = 64 * 1024;
        let mut req_body = BytesMut::new();
        if content_length > 0 && content_length <= MAX_H1_REQ_BODY {
            let already = &buf[hdr_end + 4..];
            let take = already.len().min(content_length);
            req_body.extend_from_slice(&already[..take]);
            while req_body.len() < content_length {
                let need = content_length - req_body.len();
                let mut rbuf = [0u8; 4096];
                let to_read = need.min(rbuf.len());
                match timeout(read_timeout, io.read(&mut rbuf[..to_read])).await {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                    Ok(Ok(n)) => req_body.extend_from_slice(&rbuf[..n]),
                }
            }
        }

        let (resp, body) = match &cfg.mode {
            CoverMode::ReverseProxy(upstream) => {
                match handle_reverse_proxy_with_body(
                    &cfg,
                    upstream,
                    &method,
                    path_str,
                    &headers,
                    req_body.freeze(),
                )
                .await
                {
                    Some(r) => {
                        log_http_request(&method, path_str, r.0.status(), &headers);
                        r
                    }
                    None => handle_cover_request_with_config(&cfg, &method, path_str, &headers).await,
                }
            }
            _ => handle_cover_request_with_config(&cfg, &method, path_str, &headers).await,
        };
        let status = resp.status();
        let reason = status.canonical_reason().unwrap_or("OK");
        let mut wire = format!(
            "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
            status.as_u16(),
            reason,
            body.len()
        );
        for (k, v) in resp.headers() {
            if k.as_str().eq_ignore_ascii_case("content-length") {
                continue;
            }
            if let Ok(vs) = v.to_str() {
                wire.push_str(&format!("{}: {}\r\n", k.as_str(), vs));
            }
        }
        wire.push_str("\r\n");

        if io.write_all(wire.as_bytes()).await.is_err() {
            return;
        }
        if !body.is_empty() && io.write_all(&body).await.is_err() {
            return;
        }
        let _ = io.flush().await;
        // Send TLS close_notify cleanly before closing so curl/rustls never see UnexpectedEof
        let _ = io.shutdown().await;
        // Single clean response per H1 probe connection keeps pre-auth slots bounded
        return;
    }
}
