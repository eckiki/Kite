//! Core Kite v1.0 HTTP/2 server runtime:
//! - Dedicated per-physical-connection `accept()` driver task (Coding Note #2)
//! - Connection-private state machine `UNAUTH -> AUTHED -> CHANNEL_ACTIVE -> CLOSED` (`ZeroizeOnDrop`)
//! - Process-wide `GlobalCreditBudget` `ΣG` + cross-connection `MemEvict` (P0-2 / P1-14)
//! - T7 ON/OFF indistinguishability: shared Stage 1/3/4 rate limits, shared 3-failure cap,
//!   matched dummy crypto work on T7-OFF invalid 123-char tokens, dual-Host -> 400 (P1-1 / P2-5)
//! - TLS/H2 handshake timeouts, global connection cap Semaphore, idle H2 timeout (P1-10)
//! - Cancel-aware slow dial & RAII `active_carrier` cleanup (P1-11)
//! - Pre-`CHANNEL_ACTIVE` credential re-check against `ArcSwap<CredentialStore>` (P1-12)
//! - Zero-output-byte connection-fatal teardown aborting H2 driver BEFORE dropping streams (P1-8)
//! - Outbound `CountingTcpStream` per-user payload accounting (K2) with `InitialPayload` via `poll_read` (P1-6)

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use bytes::Bytes;
use http::{HeaderMap, Method, Request, Response, StatusCode};
use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{Notify, Semaphore};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroize;

use kite_core::credit::GlobalCreditBudget;
use kite_core::crypto::{
    SessionToken, compute_server_mac_for_version, decode_strict_b64url, encode_auth_response_json,
    encode_one_step_etag, normalize_authority, open_auth_token_with_method,
    run_matched_dummy_step1_kem_with_method,
};
use kite_core::frame::{ErrCode, PROFILE_PUSH_PAYLOAD_LEN};
use kite_core::scheduler::TierManifest;
use kite_core::ssrf::{SsrfError, connect_validated};
use kite_core::transport::{
    ConnectionAbortHandle, CountingIo, IncomingKiteStream, KiteServerCarrier,
    build_h2_server_builder, configure_tcp_socket, export_tls_binding_server,
};
use kite_core::{
    AUTH_TOKEN_B64_LEN, CONTROL_ZERO_PROGRESS_TIMEOUT_MS, H2_MAX_HEADER_LIST_SIZE,
    PATH_SYNC_CHANNEL, PATH_SYNC_SESSION, PROTOCOL_VERSION_V1_1, RAW_TOKEN_LEN,
    SESSION_TOKEN_B64_LEN,
};

use crate::config::CredentialStore;
use crate::cover::{
    bad_request_response, handle_cover_request, log_http_request, too_many_requests_response,
};
use crate::ratelimit::{AntiDosLimiter, MAX_CONN_AUTH_FAILURES};
use crate::stats::{ConnectionGuard, CountingTcpStream, StatsAndRegistry};
use crate::udp_proxy::{UdpNodeLimits, proxy_incoming_udp_stream};

/// Default connection limits & timeouts applied identically on `T7-OFF` and `Kite-ON` (P1-10).
pub const DEFAULT_MAX_CONNECTIONS: usize = 4_096;
pub const DEFAULT_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_H2_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_H2_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Runtime options for `KiteServer`.
#[derive(Clone)]
pub struct KiteServerOptions {
    pub tls_config: Arc<ServerConfig>,
    /// Hot-reloadable credential store swapped atomically via `PUT /configs` (K1).
    pub credentials: Arc<ArcSwap<CredentialStore>>,
    /// Hot-reloadable optional pre-signed 76-byte `PROFILE_PUSH` payload (K9).
    pub profile_push_payload: Arc<ArcSwap<Option<[u8; PROFILE_PUSH_PAYLOAD_LEN]>>>,
    /// Per-user payload accounting & `CHANNEL_ACTIVE` connection registry (K2/K3/K4/P0-2).
    /// NEVER participates in authentication decisions (§3.4).
    pub stats: Arc<StatsAndRegistry>,
    /// Process-wide (node-level) `ΣG` & cached cgroup `memory.current` (P0-2, P1-14).
    pub global_budget: Arc<GlobalCreditBudget>,
    /// Node-wide v1.1 UDP resource governor, DNS cache, and anti-abuse rate limits (v1.1 P0-3..P0-6).
    pub udp_limits: Arc<UdpNodeLimits>,
    pub limiter: AntiDosLimiter,
    pub manifest: TierManifest,
    /// `false` = `T7-OFF` (disable Kite auth/channel middleware; all requests go to Cover).
    pub kite_enabled: bool,
    /// `false` = `Ablation-OFF` (auth enabled, traffic shaping disabled).
    pub shaping_enabled: bool,
    pub connect_timeout: Duration,
    /// P1-10: Shared connection limits & timeouts (identical on T7-OFF and Kite-ON).
    pub max_connections: usize,
    pub tls_handshake_timeout: Duration,
    pub h2_handshake_timeout: Duration,
    pub h2_idle_timeout: Duration,
    /// Must be `false` in production; `true` ONLY in local integration test harnesses.
    pub allow_loopback_for_tests: bool,
}

impl KiteServerOptions {
    pub fn new(tls_config: Arc<ServerConfig>, credentials: Arc<CredentialStore>) -> Self {
        Self::new_with_swap(tls_config, Arc::new(ArcSwap::new(credentials)))
    }

    pub fn new_with_swap(
        tls_config: Arc<ServerConfig>,
        credentials: Arc<ArcSwap<CredentialStore>>,
    ) -> Self {
        Self {
            tls_config,
            credentials,
            profile_push_payload: Arc::new(ArcSwap::from_pointee(None)),
            stats: StatsAndRegistry::new(),
            global_budget: GlobalCreditBudget::new(),
            udp_limits: UdpNodeLimits::default_production(),
            limiter: AntiDosLimiter::default_production(),
            manifest: TierManifest::baseline_v1(),
            kite_enabled: true,
            shaping_enabled: true,
            connect_timeout: Duration::from_millis(kite_core::DEFAULT_CONNECT_TIMEOUT_MS),
            max_connections: DEFAULT_MAX_CONNECTIONS,
            tls_handshake_timeout: DEFAULT_TLS_HANDSHAKE_TIMEOUT,
            h2_handshake_timeout: DEFAULT_H2_HANDSHAKE_TIMEOUT,
            h2_idle_timeout: DEFAULT_H2_IDLE_TIMEOUT,
            allow_loopback_for_tests: false,
        }
    }
}

/// Per-physical-connection private authentication state (NO global session map! §3.4).
enum ConnAuthState {
    Unauth,
    Authed {
        version: u8,
        user_id: [u8; 8],
        user_name: String,
        secret_hash: [u8; 32],
        session_token: SessionToken,
    },
    ChannelActive,
    Closed,
}

impl Drop for ConnAuthState {
    fn drop(&mut self) {
        if let ConnAuthState::Authed {
            user_id,
            secret_hash,
            ..
        } = self
        {
            user_id.zeroize();
            secret_hash.zeroize();
        }
    }
}

struct ConnContext {
    state: ConnAuthState,
    auth_failures: u32,
}

impl ConnContext {
    fn new() -> Self {
        Self {
            state: ConnAuthState::Unauth,
            auth_failures: 0,
        }
    }
}

/// RAII guard clearing `active_carrier`, aborting its writer task on non-kick exit,
/// and notifying the H2 driver on exit (P0-A, P1-11).
///
/// When `conn_cancel` is cancelled (K4 kick), `handle_h2_connection` owns the `CARRIER_DRAIN`
/// flush-then-abort sequence so this guard MUST NOT prematurely abort the carrier before DRAIN flushes.
struct ActiveCarrierSlotGuard {
    slot: Arc<Mutex<Option<Arc<KiteServerCarrier>>>>,
    notify: Arc<Notify>,
    conn_cancel: CancellationToken,
}

impl Drop for ActiveCarrierSlotGuard {
    fn drop(&mut self) {
        if !self.conn_cancel.is_cancelled() {
            if let Some(c) = self.slot.lock().unwrap().take() {
                c.abort();
            }
        }
        self.notify.notify_one();
    }
}

/// RAII guard tracking in-flight HTTP/2 streams on a physical connection so idle timeout
/// NEVER fires while a request or active carrier stream is executing (P0-A).
struct InFlightRequestGuard {
    count: Arc<AtomicUsize>,
    notify: Arc<Notify>,
}

impl InFlightRequestGuard {
    fn acquire(count: Arc<AtomicUsize>, notify: Arc<Notify>) -> Self {
        count.fetch_add(1, Ordering::AcqRel);
        notify.notify_one();
        Self { count, notify }
    }
}

impl Drop for InFlightRequestGuard {
    fn drop(&mut self) {
        self.count.fetch_sub(1, Ordering::AcqRel);
        self.notify.notify_one();
    }
}

/// Accept loop serving incoming TLS 1.3 + H2 connections with connection cap & handshake timeout (P1-10).
pub async fn run_server(listener: TcpListener, opts: KiteServerOptions) -> std::io::Result<()> {
    let acceptor = TlsAcceptor::from(Arc::clone(&opts.tls_config));
    let conn_sem = Arc::new(Semaphore::new(opts.max_connections.max(1)));

    loop {
        let (tcp, peer_addr) = listener.accept().await?;
        let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
            tracing::warn!(
                peer = %peer_addr,
                max_connections = opts.max_connections,
                "max_connections reached; dropping incoming TCP"
            );
            drop(tcp);
            continue;
        };
        configure_tcp_socket(&tcp);
        let acceptor = acceptor.clone();
        let opts = opts.clone();
        tokio::spawn(async move {
            let _conn_permit = permit;
            match timeout(opts.tls_handshake_timeout, acceptor.accept(tcp)).await {
                Ok(Ok(tls_stream)) => {
                    // Explicitly verify negotiated ALPN is strictly `h2` (v1.1 TLS alignment)
                    if tls_stream.get_ref().1.alpn_protocol() != Some(b"h2") {
                        tracing::debug!(peer = %peer_addr, "non-h2 ALPN rejected before H2 handshake");
                        return;
                    }
                    let tls_binding = match export_tls_binding_server(tls_stream.get_ref().1) {
                        Ok(b) => b,
                        Err(_) => return,
                    };
                    let (counting_tls, written_counter) = CountingIo::new(tls_stream);
                    handle_h2_connection(counting_tls, peer_addr, tls_binding, written_counter, opts)
                        .await;
                }
                Ok(Err(e)) => {
                    tracing::debug!(peer = %peer_addr, error = %e, "tls handshake failed");
                }
                Err(_) => {
                    tracing::debug!(peer = %peer_addr, "tls handshake timed out");
                }
            }
        });
    }
}

/// Coding Note #2 + K4 + P1-8 + P1-10:
/// Dedicated per-physical-connection driver looping `h2_conn.accept()` alongside:
/// - `fatal_abort_rx` (P1-8: immediate drop with 0 `RST_STREAM` frames on Step 1/3 fatal)
/// - `conn_cancel.cancelled()` (K4: sends `CARRIER_DRAIN(1000ms)`, flushes briefly, closes TLS < 1s)
/// - `h2_idle_timeout` when no carrier is active (P1-10)
pub async fn handle_h2_connection<IO>(
    io: IO,
    peer_addr: SocketAddr,
    tls_binding: [u8; 32],
    written_counter: Arc<AtomicU64>,
    opts: KiteServerOptions,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut h2_conn = match timeout(
        opts.h2_handshake_timeout,
        build_h2_server_builder().handshake(io),
    )
    .await
    {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            tracing::debug!(peer = %peer_addr, error = %e, "h2 server handshake failed");
            return;
        }
        Err(_) => {
            tracing::debug!(peer = %peer_addr, "h2 server handshake timed out");
            return;
        }
    };

    let conn_ctx = Arc::new(Mutex::new(ConnContext::new()));
    let conn_cancel = CancellationToken::new();
    let (conn_abort, mut fatal_abort_rx) = ConnectionAbortHandle::new();
    let active_carrier: Arc<Mutex<Option<Arc<KiteServerCarrier>>>> = Arc::new(Mutex::new(None));
    let in_flight_requests = Arc::new(AtomicUsize::new(0));
    let carrier_state_notify = Arc::new(Notify::new());

    loop {
        let is_busy = active_carrier.lock().unwrap().is_some()
            || in_flight_requests.load(Ordering::Acquire) > 0;
        let idle_sleep = async {
            if is_busy {
                std::future::pending::<()>().await;
            } else {
                tokio::time::sleep(opts.h2_idle_timeout).await;
            }
        };

        tokio::select! {
            biased;
            _ = &mut fatal_abort_rx => {
                // P1-8: Connection-fatal -> drop h2_conn & TLS immediately with 0 new H2 frames!
                break;
            }
            _ = conn_cancel.cancelled() => {
                // K4: Emit CARRIER_DRAIN(1000ms) first, flush briefly, then tear down TLS (< 1s).
                let carrier_opt = active_carrier.lock().unwrap().take();
                if let Some(carrier) = carrier_opt {
                    carrier.send_drain(1_000);
                    let _ = tokio::time::timeout(Duration::from_millis(150), async {
                        while h2_conn.accept().await.is_some() {}
                    })
                    .await;
                    carrier.abort();
                }
                break;
            }
            _ = carrier_state_notify.notified() => {
                // P0-A: Carrier or in-flight request state changed; re-evaluate idle timer immediately.
                continue;
            }
            _ = idle_sleep => {
                // P0-A: Re-check active carrier & in-flight requests before closing on idle timeout!
                if active_carrier.lock().unwrap().is_some()
                    || in_flight_requests.load(Ordering::Acquire) > 0
                {
                    continue;
                }
                // P1-10: Close truly idle non-carrier H2 connection cleanly
                break;
            }
            stream_res = h2_conn.accept() => {
                let (req, respond) = match stream_res {
                    Some(Ok(pair)) => pair,
                    Some(Err(e)) => {
                        tracing::debug!(peer = %peer_addr, error = %e, "h2 accept error");
                        break;
                    }
                    None => break,
                };

                // P0-A: Increment in-flight count synchronously BEFORE spawning so idle timeout
                // is immediately disarmed for the accepted request / carrier stream!
                let in_flight_guard = InFlightRequestGuard::acquire(
                    Arc::clone(&in_flight_requests),
                    Arc::clone(&carrier_state_notify),
                );
                let opts = opts.clone();
                let conn_ctx = Arc::clone(&conn_ctx);
                let written_counter = Arc::clone(&written_counter);
                let conn_cancel = conn_cancel.clone();
                let conn_abort = conn_abort.clone();
                let active_carrier = Arc::clone(&active_carrier);
                let carrier_notify = Arc::clone(&carrier_state_notify);
                tokio::spawn(async move {
                    let _in_flight_guard = in_flight_guard;
                    handle_http_request(
                        req,
                        respond,
                        peer_addr,
                        tls_binding,
                        conn_ctx,
                        written_counter,
                        conn_cancel,
                        conn_abort,
                        active_carrier,
                        carrier_notify,
                        opts,
                    )
                    .await;
                });
            }
        }
    }

    conn_cancel.cancel();
    let mut ctx = conn_ctx.lock().unwrap();
    ctx.state = ConnAuthState::Closed;
}

/// Estimate total header list size per RFC 9113 §6.5.2 (name + value + 32 overhead per field).
fn estimate_header_list_size(headers: &HeaderMap) -> usize {
    headers
        .iter()
        .map(|(k, v)| k.as_str().len() + v.len() + 32)
        .sum()
}

/// Validate `:authority`, duplicate/conflicting `Host` headers (P2-5), and duplicate `Authorization`
/// on BOTH `T7-OFF` and `Kite-ON`. Returns `Err(())` -> `400 Bad Request` identically on both sides.
fn validate_authority_and_headers(req: &Request<h2::RecvStream>) -> Result<String, ()> {
    let headers = req.headers();

    // Duplicate Authorization -> 400 Bad Request identically on both sides (§3.4, §8 T7)
    if headers.get_all("authorization").iter().count() > 1 {
        return Err(());
    }

    // P2-5: Multiple Host headers -> 400 Bad Request identically on both sides
    if headers.get_all("host").iter().count() > 1 {
        return Err(());
    }

    // Header list size check (<= 8 KiB)
    if estimate_header_list_size(headers) > H2_MAX_HEADER_LIST_SIZE as usize {
        return Err(());
    }

    // Extract & normalize :authority
    let raw_authority = req
        .uri()
        .authority()
        .map(|a| a.as_str())
        .or_else(|| headers.get("host").and_then(|v| v.to_str().ok()))
        .ok_or(())?;
    let auth_norm = normalize_authority(raw_authority).map_err(|_| ())?;

    // If Host header is also present, it must normalize identically to :authority
    for host_val in headers.get_all("host") {
        let host_str = host_val.to_str().map_err(|_| ())?;
        let host_norm = normalize_authority(host_str).map_err(|_| ())?;
        if host_norm != auth_norm {
            return Err(());
        }
    }

    Ok(auth_norm)
}

fn send_simple_response(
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

/// Matched constant-work Step 1 KEM + 2× HKDF-Expand + ChaCha20-Poly1305 AEAD decrypt executed
/// on `T7-OFF` when a 123-char Base64URL token reaches Stage 4 so timing & work match `Kite-ON`
/// known-epoch AND unknown-epoch failed auth identically (P1-1, P1-e, F5).
fn run_t7_off_matched_dummy_kem(
    method: &str,
    raw_92: &[u8],
    authority_norm: &str,
    path_raw: &str,
    tls_binding: &[u8; 32],
) {
    run_matched_dummy_step1_kem_with_method(method, raw_92, authority_norm, path_raw, tls_binding);
}

/// Atomically check cap and record one auth failure under `conn_ctx` lock (P1-e).
/// Returns `true` if `MAX_CONN_AUTH_FAILURES` was already reached (emit `429`), else increments and returns `false`.
fn record_auth_failure_atomic(conn_ctx: &Mutex<ConnContext>) -> bool {
    let mut ctx = conn_ctx.lock().unwrap();
    if ctx.auth_failures >= MAX_CONN_AUTH_FAILURES {
        true
    } else {
        ctx.auth_failures = ctx.auth_failures.saturating_add(1);
        false
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_http_request(
    req: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    peer_addr: SocketAddr,
    tls_binding: [u8; 32],
    conn_ctx: Arc<Mutex<ConnContext>>,
    written_counter: Arc<AtomicU64>,
    conn_cancel: CancellationToken,
    conn_abort: ConnectionAbortHandle,
    active_carrier: Arc<Mutex<Option<Arc<KiteServerCarrier>>>>,
    carrier_state_notify: Arc<Notify>,
    opts: KiteServerOptions,
) {
    let method = req.method().clone();
    let path_raw = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| req.uri().path().to_string());
    let headers = req.headers().clone();

    // Stage 1 (cheap per-IP rate limit, identical on T7-OFF and Kite-ON)
    if !opts.limiter.allow_cheap(peer_addr.ip()) {
        let (r, b) = too_many_requests_response(&method, &path_raw, &headers);
        send_simple_response(respond, r, b);
        return;
    }

    // Per-connection failure cap (3 failures -> 429; shared identically on T7-OFF and Kite-ON; P1-1!)
    {
        let ctx = conn_ctx.lock().unwrap();
        if ctx.auth_failures >= MAX_CONN_AUTH_FAILURES {
            let (r, b) = too_many_requests_response(&method, &path_raw, &headers);
            send_simple_response(respond, r, b);
            return;
        }
    }

    // Syntax / duplicate Authorization / duplicate or conflicting Host check (identical on T7-OFF and Kite-ON)
    let authority_norm = match validate_authority_and_headers(&req) {
        Ok(a) => a,
        Err(()) => {
            let (r, b) = bad_request_response(&method, &path_raw, &headers);
            send_simple_response(respond, r, b);
            return;
        }
    };

    // Route 1: GET /v1/sync/session (shared Stage 3 + Stage 4 + failure counter for T7-OFF & Kite-ON! P1-1)
    if method == Method::GET && path_raw == PATH_SYNC_SESSION {
        let token_123 = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "));

        let Some(tok) = token_123 else {
            let (r, b) = handle_cover_request(&method, &path_raw, &headers);
            send_simple_response(respond, r, b);
            return;
        };

        // Stage 3: strict 123-char Base64URL pre-check BEFORE touching Stage 4 KEM quota
        let decoded_raw = if tok.len() == AUTH_TOKEN_B64_LEN {
            decode_strict_b64url(tok).ok().filter(|v| v.len() == RAW_TOKEN_LEN)
        } else {
            None
        };
        let Some(raw_92) = decoded_raw else {
            // Failed Stage 3 -> Cover 401 unmodified, does NOT consume Stage 4 KEM quota!
            let (r, b) = handle_cover_request(&method, &path_raw, &headers);
            send_simple_response(respond, r, b);
            return;
        };

        // Stage 4: heavy-crypto resource gate (IDENTICAL on T7-OFF and Kite-ON; P1-1!)
        let Some(_kem_permit) = opts.limiter.try_acquire_kem(peer_addr.ip()) else {
            tracing::warn!(peer = %peer_addr, "KEM rate-limit triggered on /v1/sync/session");
            let (r, b) = too_many_requests_response(&method, &path_raw, &headers);
            send_simple_response(respond, r, b);
            return;
        };

        // P1-1 / P1-e / F5: On T7-OFF, execute identical Step 1 KEM+Expand+AEAD + atomic failure check!
        if !opts.kite_enabled {
            run_t7_off_matched_dummy_kem("GET", &raw_92, &authority_norm, &path_raw, &tls_binding);
            let (r, b) = if record_auth_failure_atomic(&conn_ctx) {
                too_many_requests_response(&method, &path_raw, &headers)
            } else {
                handle_cover_request(&method, &path_raw, &headers)
            };
            send_simple_response(respond, r, b);
            return;
        }

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // K1: Load current CredentialStore snapshot lock-free via ArcSwap on every auth
        let creds = opts.credentials.load();
        let opened = open_auth_token_with_method(
            "GET",
            tok,
            &authority_norm,
            &path_raw,
            &tls_binding,
            now_unix,
            |ep| creds.key_epochs.get(&ep).copied(),
            |uid| creds.users.get(uid).map(|u| u.secret),
        );

        let opened = match opened {
            Ok(o) => o,
            Err(_) => {
                let (r, b) = if record_auth_failure_atomic(&conn_ctx) {
                    too_many_requests_response(&method, &path_raw, &headers)
                } else {
                    handle_cover_request(&method, &path_raw, &headers)
                };
                send_simple_response(respond, r, b);
                return;
            }
        };

        let Some(user_rec) = creds.users.get(&opened.user_id) else {
            let (r, b) = if record_auth_failure_atomic(&conn_ctx) {
                too_many_requests_response(&method, &path_raw, &headers)
            } else {
                handle_cover_request(&method, &path_raw, &headers)
            };
            send_simple_response(respond, r, b);
            return;
        };
        let user_name = user_rec.name.clone();
        let secret_hash = user_rec.secret_hash;

        let session_token = SessionToken::generate();
        let (_, mac_b64) = compute_server_mac_for_version(
            opened.version,
            &opened.k_srv.0,
            &opened.aad_common,
            session_token.as_str(),
        );
        let body_json = match encode_auth_response_json(session_token.as_str(), &mac_b64) {
            Ok(s) => s,
            Err(_) => {
                let (r, b) = handle_cover_request(&method, &path_raw, &headers);
                send_simple_response(respond, r, b);
                return;
            }
        };

        // Transition connection-private state: UNAUTH -> AUTHED (only if still UNAUTH)
        {
            let mut ctx = conn_ctx.lock().unwrap();
            match ctx.state {
                ConnAuthState::Unauth => {
                    ctx.state = ConnAuthState::Authed {
                        version: opened.version,
                        user_id: opened.user_id,
                        user_name,
                        secret_hash,
                        session_token,
                    };
                }
                _ => {
                    let (r, b) = if ctx.auth_failures >= MAX_CONN_AUTH_FAILURES {
                        too_many_requests_response(&method, &path_raw, &headers)
                    } else {
                        ctx.auth_failures = ctx.auth_failures.saturating_add(1);
                        handle_cover_request(&method, &path_raw, &headers)
                    };
                    drop(ctx);
                    send_simple_response(respond, r, b);
                    return;
                }
            }
        }

        let resp = Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .header("cache-control", "no-store")
            .body(())
            .unwrap();
        log_http_request(&method, &path_raw, StatusCode::OK, &headers);
        send_simple_response(respond, resp, Bytes::from(body_json));
        return;
    }

    // Route 2: POST /v1/sync/channel (supports BOTH v1.0/v1.1 2-step 43-char token AND v1.1 Option B 3-RTT 123-char AuthToken!)
    if method == Method::POST && path_raw == PATH_SYNC_CHANNEL {
        let presented = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "));

        // Option B 3-RTT branch: 123-char Base64URL AuthToken directly on POST /v1/sync/channel (`Version = 0x02`)
        let (authed_version, authed_user_id, user_name, authed_secret_hash, one_step_etag) =
            if let Some(tok) = presented.filter(|t| t.len() == AUTH_TOKEN_B64_LEN) {
                let decoded_raw = decode_strict_b64url(tok)
                    .ok()
                    .filter(|v| v.len() == RAW_TOKEN_LEN);
                let Some(raw_92) = decoded_raw else {
                    let (r, b) = if record_auth_failure_atomic(&conn_ctx) {
                        too_many_requests_response(&method, &path_raw, &headers)
                    } else {
                        handle_cover_request(&method, &path_raw, &headers)
                    };
                    send_simple_response(respond, r, b);
                    return;
                };

                let Some(_kem_permit) = opts.limiter.try_acquire_kem(peer_addr.ip()) else {
                    tracing::warn!(peer = %peer_addr, "KEM rate-limit triggered on 1-step /v1/sync/channel");
                    let (r, b) = too_many_requests_response(&method, &path_raw, &headers);
                    send_simple_response(respond, r, b);
                    return;
                };

                if !opts.kite_enabled {
                    run_t7_off_matched_dummy_kem(
                        "POST",
                        &raw_92,
                        &authority_norm,
                        &path_raw,
                        &tls_binding,
                    );
                    let (r, b) = if record_auth_failure_atomic(&conn_ctx) {
                        too_many_requests_response(&method, &path_raw, &headers)
                    } else {
                        handle_cover_request(&method, &path_raw, &headers)
                    };
                    send_simple_response(respond, r, b);
                    return;
                }

                let now_unix = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let creds = opts.credentials.load();
                let opened = match open_auth_token_with_method(
                    "POST",
                    tok,
                    &authority_norm,
                    &path_raw,
                    &tls_binding,
                    now_unix,
                    |ep| creds.key_epochs.get(&ep).copied(),
                    |uid| creds.users.get(uid).map(|u| u.secret),
                ) {
                    Ok(o) if o.version == PROTOCOL_VERSION_V1_1 => o,
                    _ => {
                        let (r, b) = if record_auth_failure_atomic(&conn_ctx) {
                            too_many_requests_response(&method, &path_raw, &headers)
                        } else {
                            handle_cover_request(&method, &path_raw, &headers)
                        };
                        send_simple_response(respond, r, b);
                        return;
                    }
                };

                let Some(user_rec) = creds.users.get(&opened.user_id) else {
                    let (r, b) = if record_auth_failure_atomic(&conn_ctx) {
                        too_many_requests_response(&method, &path_raw, &headers)
                    } else {
                        handle_cover_request(&method, &path_raw, &headers)
                    };
                    send_simple_response(respond, r, b);
                    return;
                };
                let uname = user_rec.name.clone();
                let shash = user_rec.secret_hash;

                let session_token = SessionToken::generate();
                let (_, mac_b64) = compute_server_mac_for_version(
                    PROTOCOL_VERSION_V1_1,
                    &opened.k_srv.0,
                    &opened.aad_common,
                    session_token.as_str(),
                );
                let Ok(etag) = encode_one_step_etag(session_token.as_str(), &mac_b64) else {
                    let (r, b) = handle_cover_request(&method, &path_raw, &headers);
                    send_simple_response(respond, r, b);
                    return;
                };

                // Transition connection-private state: UNAUTH -> CHANNEL_ACTIVE atomically
                {
                    let mut ctx = conn_ctx.lock().unwrap();
                    match ctx.state {
                        ConnAuthState::Unauth => {
                            ctx.state = ConnAuthState::ChannelActive;
                        }
                        _ => {
                            let (r, b) = if ctx.auth_failures >= MAX_CONN_AUTH_FAILURES {
                                too_many_requests_response(&method, &path_raw, &headers)
                            } else {
                                ctx.auth_failures = ctx.auth_failures.saturating_add(1);
                                handle_cover_request(&method, &path_raw, &headers)
                            };
                            drop(ctx);
                            send_simple_response(respond, r, b);
                            return;
                        }
                    }
                }

                (
                    PROTOCOL_VERSION_V1_1,
                    opened.user_id,
                    uname,
                    shash,
                    Some(etag),
                )
            } else {
                // Standard 2-step flow (43-char SessionToken from GET /v1/sync/session)
                if !opts.kite_enabled {
                    let (r, b) = if record_auth_failure_atomic(&conn_ctx) {
                        too_many_requests_response(&method, &path_raw, &headers)
                    } else {
                        handle_cover_request(&method, &path_raw, &headers)
                    };
                    send_simple_response(respond, r, b);
                    return;
                }

                let authed_identity = match presented {
                    Some(tok) if tok.len() == SESSION_TOKEN_B64_LEN => {
                        let live_creds = opts.credentials.load();
                        let mut ctx = conn_ctx.lock().unwrap();
                        match &ctx.state {
                            ConnAuthState::Authed {
                                version,
                                user_id,
                                user_name,
                                secret_hash,
                                session_token,
                            } if session_token.ct_eq_bytes(tok.as_bytes()) => {
                                let still_valid = live_creds
                                    .users
                                    .get(user_id)
                                    .map(|u| u.secret_hash == *secret_hash && u.name == *user_name)
                                    .unwrap_or(false);
                                if still_valid {
                                    let ver = *version;
                                    let uid = *user_id;
                                    let name = user_name.clone();
                                    let sh = *secret_hash;
                                    ctx.state = ConnAuthState::ChannelActive;
                                    Some((ver, uid, name, sh))
                                } else {
                                    None
                                }
                            }
                            _ => None,
                        }
                    }
                    _ => None,
                };

                let Some((ver, uid, uname, shash)) = authed_identity else {
                    let (r, b) = if record_auth_failure_atomic(&conn_ctx) {
                        too_many_requests_response(&method, &path_raw, &headers)
                    } else {
                        handle_cover_request(&method, &path_raw, &headers)
                    };
                    send_simple_response(respond, r, b);
                    return;
                };
                (ver, uid, uname, shash, None)
            };

        // §3.4 Full-duplex: MUST immediately send 200 OK headers BEFORE awaiting recv_stream.data()!
        let mut resp_builder = Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/octet-stream")
            .header("cache-control", "no-store");
        if let Some(etag) = one_step_etag {
            resp_builder = resp_builder.header("etag", etag);
        }
        let resp = resp_builder.body(()).unwrap();
        log_http_request(&method, &path_raw, StatusCode::OK, &headers);

        let send_stream = match respond.send_response(resp, false) {
            Ok(s) => s,
            Err(_) => return,
        };
        let recv_stream = req.into_body();

        let (carrier, mut incoming_rx) = KiteServerCarrier::spawn_with_version(
            send_stream,
            recv_stream,
            written_counter,
            conn_abort,
            opts.manifest.clone(),
            opts.shaping_enabled,
            Arc::clone(&opts.global_budget),
            None,
            Duration::from_millis(CONTROL_ZERO_PROGRESS_TIMEOUT_MS),
            authed_version,
        );
        let carrier = Arc::new(carrier);

        // P0-A + P1-11: Set active_carrier, notify H2 loop, and attach RAII guard
        *active_carrier.lock().unwrap() = Some(Arc::clone(&carrier));
        carrier_state_notify.notify_one();
        let _carrier_slot_guard = ActiveCarrierSlotGuard {
            slot: Arc::clone(&active_carrier),
            notify: Arc::clone(&carrier_state_notify),
            conn_cancel: conn_cancel.clone(),
        };

        // K3 + P0-2: Register active carrier ONLY after entering CHANNEL_ACTIVE
        let conn_guard = Arc::new(opts.stats.register_connection(
            user_name.clone(),
            peer_addr,
            conn_cancel.clone(),
            Arc::downgrade(&carrier),
        ));

        // P1-d: Post-registration credential re-check closes the race window where PUT /configs
        // swaps credentials and runs kick_user() right before register_connection() finishes!
        let still_authorized = {
            let live_creds = opts.credentials.load();
            live_creds
                .users
                .get(&authed_user_id)
                .map(|u| u.secret_hash == authed_secret_hash && u.name == user_name)
                .unwrap_or(false)
        };
        if !still_authorized {
            let _ = active_carrier.lock().unwrap().take();
            carrier.abort();
            conn_cancel.cancel();
            return;
        }

        // K9: If pre-signed 76-byte PROFILE_PUSH is configured, emit one 0x9 frame immediately
        if let Some(payload_76) = **opts.profile_push_payload.load() {
            carrier.send_profile_push(payload_76);
        }

        loop {
            tokio::select! {
                biased;
                _ = conn_cancel.cancelled() => break,
                inc_opt = incoming_rx.recv() => {
                    let Some(inc) = inc_opt else {
                        break;
                    };
                    let carrier = Arc::clone(&carrier);
                    let conn_guard = Arc::clone(&conn_guard);
                    let connect_timeout = opts.connect_timeout;
                    let allow_loopback = opts.allow_loopback_for_tests;
                    let stream_cancel = conn_cancel.clone();
                    if inc.is_udp {
                        let uname = user_name.clone();
                        let udp_limits = Arc::clone(&opts.udp_limits);
                        tokio::spawn(async move {
                            proxy_incoming_udp_stream(
                                inc,
                                carrier,
                                conn_guard,
                                uname,
                                udp_limits,
                                allow_loopback,
                                stream_cancel,
                            )
                            .await;
                        });
                    } else {
                        tokio::spawn(async move {
                            proxy_incoming_stream(
                                inc,
                                carrier,
                                conn_guard,
                                connect_timeout,
                                allow_loopback,
                                stream_cancel,
                            )
                            .await;
                        });
                    }
                }
            }
        }
        return;
    }

    // All other routes -> same-process Cover unmodified
    let (r, b) = handle_cover_request(&method, &path_raw, &headers);
    send_simple_response(respond, r, b);
}

/// Dial validated target via §7.4 four-step anti-SSRF and bidirectionally proxy the Kite stream.
/// - P1-11: Cancellation immediately aborts slow outbound TCP dials (never leaves ghost `/connections`).
/// - P1-6 + K2: `BUNDLE_OPEN` `InitialPayload` is seeded into `inc.stream.read_buf` so
///   `copy_bidirectional` delivers it through `CountingTcpStream` AND accounts `P -= n` uniformly!
async fn proxy_incoming_stream(
    mut inc: IncomingKiteStream,
    carrier: Arc<KiteServerCarrier>,
    conn_guard: Arc<ConnectionGuard>,
    connect_timeout: Duration,
    allow_loopback_for_tests: bool,
    conn_cancel: CancellationToken,
) {
    let _stream_counter = conn_guard.track_stream();

    let dial_res = tokio::select! {
        biased;
        _ = conn_cancel.cancelled() => return,
        res = connect_validated(
            &inc.open.addr,
            inc.open.port,
            Some(connect_timeout),
            allow_loopback_for_tests,
        ) => res,
    };

    let outbound_tcp = match dial_res {
        Ok(s) => s,
        Err(SsrfError::Blocked(_)) => {
            carrier.send_rst(inc.stream_id, ErrCode::SsrfBlocked);
            return;
        }
        Err(SsrfError::Timeout) => {
            carrier.send_rst(inc.stream_id, ErrCode::Timeout);
            return;
        }
        Err(_) => {
            carrier.send_rst(inc.stream_id, ErrCode::Refused);
            return;
        }
    };

    let mut outbound = CountingTcpStream::new(
        outbound_tcp,
        Arc::clone(&conn_guard.user_counters),
        Arc::clone(&conn_guard.upload),
        Arc::clone(&conn_guard.download),
    );

    tokio::select! {
        biased;
        _ = conn_cancel.cancelled() => {}
        _ = tokio::io::copy_bidirectional(&mut inc.stream, &mut outbound) => {}
    }
}
