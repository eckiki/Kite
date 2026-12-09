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
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::body::{Body, Frame, Incoming};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{timeout, timeout_at};

/// Independent resource budget strictly for Cover `reverse_proxy` forwarding (V1.6 P0-3).
/// Completely isolated from `PreAuthBudget` so slow Cover readers can NEVER starve 0x03 auth slots!
#[derive(Debug)]
pub struct CoverProxyBudget {
    max_concurrent: AtomicUsize,
    max_bytes: AtomicUsize,
    active_requests: AtomicUsize,
    allocated_bytes: AtomicUsize,
}

/// V1.7.1 P1-3: Tightly bounded reverse-proxy Cover budget so unauthenticated slow readers
/// (M-4) stay strictly bounded (<= 8 MiB total across <= 64 concurrent upstream streams, with
/// hyper HTTP/1.1 buffers capped at 32 KiB instead of hyper's 400 KiB default!).
pub const DEFAULT_COVER_PROXY_MAX_CONCURRENT: usize = 64;
pub const DEFAULT_COVER_PROXY_MAX_BYTES: usize = 8 * 1024 * 1024;
const COVER_PROXY_RESERVE_BYTES: usize = 128 * 1024;
const COVER_PROXY_HYPER_MAX_BUF: usize = 32 * 1024;
const COVER_PROXY_IO_TIMEOUT: Duration = Duration::from_secs(10);
const COVER_PROXY_TOTAL_DEADLINE: Duration = Duration::from_secs(60);

impl Default for CoverProxyBudget {
    fn default() -> Self {
        Self {
            max_concurrent: AtomicUsize::new(DEFAULT_COVER_PROXY_MAX_CONCURRENT),
            max_bytes: AtomicUsize::new(DEFAULT_COVER_PROXY_MAX_BYTES),
            active_requests: AtomicUsize::new(0),
            allocated_bytes: AtomicUsize::new(0),
        }
    }
}

impl CoverProxyBudget {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn with_limits(max_concurrent: usize, max_bytes: usize) -> Arc<Self> {
        Arc::new(Self {
            max_concurrent: AtomicUsize::new(max_concurrent.max(1)),
            max_bytes: AtomicUsize::new(max_bytes.max(COVER_PROXY_RESERVE_BYTES)),
            active_requests: AtomicUsize::new(0),
            allocated_bytes: AtomicUsize::new(0),
        })
    }

    pub fn active_requests(&self) -> usize {
        self.active_requests.load(Ordering::Acquire)
    }

    pub fn try_acquire(self: &Arc<Self>, reserve_bytes: usize) -> Option<CoverProxyTicket> {
        let mut cur = self.active_requests.load(Ordering::Acquire);
        loop {
            let cap = self.max_concurrent.load(Ordering::Acquire);
            if cur >= cap {
                return None;
            }
            match self.active_requests.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
        let mut cur_b = self.allocated_bytes.load(Ordering::Acquire);
        loop {
            let cap_b = self.max_bytes.load(Ordering::Acquire);
            if cur_b.saturating_add(reserve_bytes) > cap_b {
                self.active_requests.fetch_sub(1, Ordering::AcqRel);
                return None;
            }
            match self.allocated_bytes.compare_exchange_weak(
                cur_b,
                cur_b + reserve_bytes,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(CoverProxyTicket {
                        budget: Arc::clone(self),
                        reserved_bytes: reserve_bytes,
                    });
                }
                Err(actual) => cur_b = actual,
            }
        }
    }
}

pub struct CoverProxyTicket {
    budget: Arc<CoverProxyBudget>,
    reserved_bytes: usize,
}

impl Drop for CoverProxyTicket {
    fn drop(&mut self) {
        self.budget
            .allocated_bytes
            .fetch_sub(self.reserved_bytes, Ordering::AcqRel);
        self.budget
            .active_requests
            .fetch_sub(1, Ordering::AcqRel);
    }
}

/// Cover backend serving mode (Kite v1.4 D7).
#[derive(Debug, Clone, PartialEq, Eq)]
#[derive(Default)]
pub enum CoverMode {
    /// Built-in realistic HTML5 + static asset fallback (zero external setup required).
    #[default]
    BuiltinHtml,
    /// Serve real static files from a local directory on disk (with path-traversal protection).
    StaticDir(PathBuf),
    /// Forward unauthenticated requests to a local HTTP/1.1 upstream (e.g. `127.0.0.1:8080` nginx/Caddy).
    ReverseProxy(String),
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
    if let Some(ref srv) = cfg.server_header
        && let Ok(v) = HeaderValue::from_str(srv) {
            builder = builder.header("server", v);
        }
    if let Some(ref alt) = cfg.alt_svc
        && let Ok(v) = HeaderValue::from_str(alt) {
            builder = builder.header("alt-svc", v);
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

/// Maximum file size served from `CoverMode::StaticDir` (V1.7 P1-11: prevents OOM on huge files).
const STATIC_DIR_MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

async fn read_bounded_static_file(path: &Path) -> Option<Vec<u8>> {
    let meta = tokio::fs::metadata(path).await.ok()?;
    if !meta.is_file() || meta.len() > STATIC_DIR_MAX_FILE_BYTES {
        return None;
    }
    tokio::fs::read(path).await.ok()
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
    if let Some(data) = read_bounded_static_file(&full).await {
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
    if let Some(data) = read_bounded_static_file(&custom_404).await {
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

/// Zero-copy streaming `http_body::Body` adapter wrapping an optional already-read `prefix`
/// plus `h2::RecvStream` for `reverse_proxy` Cover (v1.5 P1-2 + V1.6 P1-6 anti-oracle).
struct PrefixedH2RecvBody {
    prefix: Option<Bytes>,
    recv: h2::RecvStream,
}

impl Body for PrefixedH2RecvBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(pref) = self.prefix.take()
            && !pref.is_empty() {
                return Poll::Ready(Some(Ok(Frame::data(pref))));
            }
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
        self.prefix.as_ref().is_none_or(|b| b.is_empty()) && self.recv.is_end_stream()
    }
}

/// Write a `Bytes` chunk to an `h2::SendStream` respecting H2 flow control AND bounded deadlines
/// (V1.6 P0-3: slow H2 reader can never pin a reverse-proxy slot indefinitely!).
async fn write_h2_chunk(
    send: &mut h2::SendStream<Bytes>,
    mut data: Bytes,
    end_stream: bool,
    total_deadline: tokio::time::Instant,
) -> Result<(), ()> {
    while !data.is_empty() {
        let want = data.len().min(16_384);
        send.reserve_capacity(want);
        let step_deadline = (tokio::time::Instant::now() + COVER_PROXY_IO_TIMEOUT).min(total_deadline);
        let cap = match timeout_at(step_deadline, std::future::poll_fn(|cx| send.poll_capacity(cx))).await {
            Ok(c) => c,
            Err(_) => {
                send.send_reset(h2::Reason::CANCEL);
                return Err(());
            }
        };
        match cap {
            Some(Ok(n)) if n > 0 => {
                let take = n.min(data.len());
                let is_last = end_stream && take == data.len();
                let piece = data.split_to(take);
                if send.send_data(piece, is_last).is_err() {
                    return Err(());
                }
            }
            Some(Ok(_)) => continue,
            Some(Err(_)) | None => return Err(()),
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

/// Streaming bidirectional `hyper` HTTP/1.1 reverse-proxy forwarder for H2 Cover requests (V1.6 P0-3/P1-6):
/// - Streams BOTH request body (optional `prefix` + `h2::RecvStream`) AND response body chunk-by-chunk.
/// - Accounted under independent `CoverProxyBudget` (NEVER starves 0x03 `PreAuthBudget` slots!).
/// - Enforces per-chunk H2 write timeout + 60s total deadline and resets stream on upstream timeout/error!
pub async fn serve_h2_cover_response(
    req: Request<h2::RecvStream>,
    respond: h2::server::SendResponse<Bytes>,
    cfg: &CoverConfig,
    cover_budget: &Arc<CoverProxyBudget>,
) {
    let method = req.method().clone();
    let path_raw = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| req.uri().path().to_string());
    let authority_host = req.uri().authority().map(|a| a.as_str().to_string());
    let headers = req.headers().clone();
    serve_h2_cover_response_with_prefix(
        method,
        path_raw,
        authority_host,
        headers,
        Bytes::new(),
        req.into_body(),
        respond,
        cfg,
        cover_budget,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
pub async fn serve_h2_cover_response_with_prefix(
    method: Method,
    path_raw: String,
    authority_host: Option<String>,
    headers: HeaderMap,
    prefix: Bytes,
    recv_stream: h2::RecvStream,
    mut respond: h2::server::SendResponse<Bytes>,
    cfg: &CoverConfig,
    cover_budget: &Arc<CoverProxyBudget>,
) {
    if let CoverMode::ReverseProxy(ref upstream) = cfg.mode {
        let Some(_budget_ticket) = cover_budget.try_acquire(COVER_PROXY_RESERVE_BYTES) else {
            let (r, b) = too_many_requests_response(&method, &path_raw, &headers);
            send_h2_simple(respond, r, b);
            return;
        };

        let total_deadline =
            tokio::time::Instant::from_std(Instant::now() + COVER_PROXY_TOTAL_DEADLINE);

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
        let _ = tcp.set_nodelay(true);

        let mut client_builder = hyper::client::conn::http1::Builder::new();
        client_builder
            .max_buf_size(COVER_PROXY_HYPER_MAX_BUF)
            .read_buf_exact_size(Some(16 * 1024));
        let hs_res = timeout(
            Duration::from_secs(3),
            client_builder.handshake(TokioIo(tcp)),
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

        let body = PrefixedH2RecvBody {
            prefix: if prefix.is_empty() { None } else { Some(prefix) },
            recv: recv_stream,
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

        let head_deadline = (tokio::time::Instant::now() + COVER_PROXY_IO_TIMEOUT).min(total_deadline);
        let resp_res = timeout_at(head_deadline, sender.send_request(up_req)).await;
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

        // V1.8 P1-10: Empty upstream bodies (HEAD, 204, 304, Content-Length: 0) set END_STREAM
        // directly on HEADERS (0 trailing empty DATA frame -> 0 standalone 26 B TLS record!).
        let is_empty_body = method == Method::HEAD
            || up_status == StatusCode::NO_CONTENT
            || up_status == StatusCode::NOT_MODIFIED
            || up_resp.body().is_end_stream();
        if is_empty_body {
            let _ = respond.send_response(h2_resp, true);
            conn_task.abort();
            return;
        }
        let Ok(mut send_stream) = respond.send_response(h2_resp, false) else {
            conn_task.abort();
            return;
        };

        // V1.8 P1-10: Stream each chunk immediately (0-chunk lag for SSE/streaming upstreams!),
        // checking `up_body.is_end_stream()` right after reading so Content-Length responses carry
        // `END_STREAM=true` on the final data chunk with zero trailing empty DATA frame!
        let mut up_body = up_resp.into_body();
        loop {
            let step_deadline =
                (tokio::time::Instant::now() + COVER_PROXY_IO_TIMEOUT).min(total_deadline);
            match timeout_at(step_deadline, up_body.frame()).await {
                Ok(Some(Ok(frame))) => {
                    if let Ok(data) = frame.into_data()
                        && !data.is_empty()
                    {
                        let end_now = up_body.is_end_stream();
                        if write_h2_chunk(&mut send_stream, data, end_now, total_deadline)
                            .await
                            .is_err()
                        {
                            conn_task.abort();
                            return;
                        }
                        if end_now {
                            conn_task.abort();
                            return;
                        }
                    }
                }
                Ok(None) => {
                    let _ = send_stream.send_data(Bytes::new(), true);
                    conn_task.abort();
                    return;
                }
                Ok(Some(Err(_))) | Err(_) => {
                    // V1.6 P0-3: Upstream error or timeout MUST reset the H2 stream rather than
                    // silently sending a clean END_STREAM truncation!
                    send_stream.send_reset(h2::Reason::INTERNAL_ERROR);
                    conn_task.abort();
                    return;
                }
            }
        }
    }

    // V1.7.1 P1-3: Charge StaticDir file reads against `cover_budget` too so slow unauthenticated
    // readers hitting large static assets stay bounded inside `CoverProxyBudget`!
    let _static_ticket = if matches!(cfg.mode, CoverMode::StaticDir(_)) {
        match cover_budget.try_acquire(COVER_PROXY_RESERVE_BYTES) {
            Some(t) => Some(t),
            None => {
                let (r, b) = too_many_requests_response(&method, &path_raw, &headers);
                send_h2_simple(respond, r, b);
                return;
            }
        }
    } else {
        None
    };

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

/// Async Cover router for non-ReverseProxy modes (`BuiltinHtml`, `StaticDir`).
/// V1.6.1 P1-2: All `ReverseProxy` H2/H1 paths MUST go through the budgeted streaming handlers
/// (`serve_h2_cover_response*` / `serve_http1_cover_connection`); unbudgeted `.collect()` removed!
pub async fn handle_cover_request_with_config(
    cfg: &CoverConfig,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
) -> (Response<()>, Bytes) {
    let res = match &cfg.mode {
        CoverMode::BuiltinHtml => handle_builtin_html(cfg, method, path),
        CoverMode::StaticDir(dir) => handle_static_dir(cfg, dir, method, path).await,
        CoverMode::ReverseProxy(_) => handle_builtin_html(cfg, method, path),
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

type CoverBoxBody = BoxBody<Bytes, io::Error>;

fn full_box_body(bytes: Bytes) -> CoverBoxBody {
    Full::new(bytes)
        .map_err(|never| match never {})
        .boxed()
}

/// Streaming `hyper::server::conn::http1` Cover responder for ALPN `http/1.1` / TLS 1.2 connections
/// (Kite v1.4 D6 + V1.6 P1-5):
/// - Supports arbitrary request bodies (> 64 KiB, `Transfer-Encoding: chunked`) via zero-buffering
///   bidirectional `hyper` streaming under independent `CoverProxyBudget`!
/// - Hard security invariant: NEVER accesses Kite credentials, NEVER performs KEM, NEVER upgrades!
pub async fn serve_http1_cover_connection<IO>(
    io: IO,
    cfg: CoverConfig,
    cover_budget: Arc<CoverProxyBudget>,
    read_timeout: Duration,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
        let cfg = cfg.clone();
        let budget = Arc::clone(&cover_budget);
        async move {
            let method = req.method().clone();
            let path_raw = req
                .uri()
                .path_and_query()
                .map(|pq| pq.as_str().to_string())
                .unwrap_or_else(|| req.uri().path().to_string());
            let authority_host = req.uri().authority().map(|a| a.as_str().to_string());
            let headers = req.headers().clone();

            if let CoverMode::ReverseProxy(ref upstream) = cfg.mode {
                let Some(ticket) = budget.try_acquire(COVER_PROXY_RESERVE_BYTES) else {
                    let (head, body) = too_many_requests_response(&method, &path_raw, &headers);
                    let (parts, _) = head.into_parts();
                    return Ok::<Response<CoverBoxBody>, io::Error>(Response::from_parts(
                        parts,
                        full_box_body(body),
                    ));
                };
                let addr = upstream
                    .strip_prefix("http://")
                    .unwrap_or(upstream)
                    .trim_end_matches('/');
                if let Ok(Ok(tcp)) = timeout(Duration::from_secs(3), TcpStream::connect(addr)).await {
                    let _ = tcp.set_nodelay(true);
                    let mut h1_cli = hyper::client::conn::http1::Builder::new();
                    h1_cli
                        .max_buf_size(COVER_PROXY_HYPER_MAX_BUF)
                        .read_buf_exact_size(Some(16 * 1024));
                    if let Ok(Ok((mut sender, conn))) = timeout(
                        Duration::from_secs(3),
                        h1_cli.handshake(TokioIo(tcp)),
                    )
                    .await
                    {
                        let conn_task = tokio::spawn(async move {
                            let _ = conn.await;
                        });
                        if let Some(up_req) = build_upstream_http1_request(
                            upstream,
                            &method,
                            &path_raw,
                            authority_host.as_deref(),
                            &headers,
                            req.into_body(),
                        )
                            && let Ok(Ok(up_resp)) =
                                timeout(COVER_PROXY_IO_TIMEOUT, sender.send_request(up_req)).await
                            {
                                let up_status = up_resp.status();
                                if let Some(head) =
                                    build_cover_h2_response_head(&cfg, up_status, up_resp.headers())
                                {
                                    log_http_request(&method, &path_raw, up_status, &headers);
                                    let (parts, _) = head.into_parts();
                                    let body: CoverBoxBody = if method == Method::HEAD {
                                        conn_task.abort();
                                        drop(ticket);
                                        full_box_body(Bytes::new())
                                    } else {
                                        struct GuardedIncoming {
                                            inner: Incoming,
                                            _ticket: CoverProxyTicket,
                                            conn_task: tokio::task::JoinHandle<()>,
                                        }
                                        impl Body for GuardedIncoming {
                                            type Data = Bytes;
                                            type Error = io::Error;
                                            fn poll_frame(
                                                mut self: Pin<&mut Self>,
                                                cx: &mut Context<'_>,
                                            ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>>
                                            {
                                                Pin::new(&mut self.inner)
                                                    .poll_frame(cx)
                                                    .map_err(io::Error::other)
                                            }
                                            fn is_end_stream(&self) -> bool {
                                                self.inner.is_end_stream()
                                            }
                                        }
                                        impl Drop for GuardedIncoming {
                                            fn drop(&mut self) {
                                                self.conn_task.abort();
                                            }
                                        }
                                        GuardedIncoming {
                                            inner: up_resp.into_body(),
                                            _ticket: ticket,
                                            conn_task,
                                        }
                                        .boxed()
                                    };
                                    return Ok(Response::from_parts(parts, body));
                                }
                            }
                        conn_task.abort();
                    }
                }
                drop(ticket);
                let (head, body) = handle_builtin_html(&cfg, &method, &path_raw);
                log_http_request(&method, &path_raw, head.status(), &headers);
                let (parts, _) = head.into_parts();
                return Ok(Response::from_parts(parts, full_box_body(body)));
            }

            let (head, body) = handle_cover_request_with_config(&cfg, &method, &path_raw, &headers).await;
            let (parts, _) = head.into_parts();
            Ok(Response::from_parts(parts, full_box_body(body)))
        }
    });

    #[derive(Clone, Default)]
    struct TokioTimer;
    struct TokioSleep(Pin<Box<tokio::time::Sleep>>);
    impl std::future::Future for TokioSleep {
        type Output = ();
        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            self.0.as_mut().poll(cx)
        }
    }
    impl hyper::rt::Sleep for TokioSleep {}
    impl hyper::rt::Timer for TokioTimer {
        fn sleep(&self, duration: Duration) -> Pin<Box<dyn hyper::rt::Sleep>> {
            Box::pin(TokioSleep(Box::pin(tokio::time::sleep(duration))))
        }
        fn sleep_until(&self, deadline: Instant) -> Pin<Box<dyn hyper::rt::Sleep>> {
            Box::pin(TokioSleep(Box::pin(tokio::time::sleep_until(
                tokio::time::Instant::from_std(deadline),
            ))))
        }
    }

    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .keep_alive(false)
        .max_buf_size(COVER_PROXY_HYPER_MAX_BUF)
        .timer(TokioTimer)
        .header_read_timeout(read_timeout);
    let mut conn = builder.serve_connection(TokioIo(io), svc);
    if let Ok(Ok(())) = timeout(COVER_PROXY_TOTAL_DEADLINE, &mut conn).await {
        let mut raw_io = conn.into_parts().io.0;
        let _ = raw_io.flush().await;
        let _ = raw_io.shutdown().await;
    }
}
