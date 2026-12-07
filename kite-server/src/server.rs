//! Core Kite v1.0 HTTP/2 server runtime:
//! - Dedicated per-physical-connection `accept()` driver task (Coding Note #2)
//! - Connection-private state machine `UNAUTH -> AUTHED -> CHANNEL_ACTIVE -> CLOSED` (`ZeroizeOnDrop`)
//! - Hot-reloadable `ArcSwap<CredentialStore>` (K1) and optional pre-signed `PROFILE_PUSH` (K9)
//! - Outbound `CountingTcpStream` per-user payload accounting (K2)
//! - `CHANNEL_ACTIVE`-only connection registry for `/connections` & kick/drain (K3/K4, never used for auth)
//! - 4-stage anti-DoS pipeline (§4.1), duplicate `Authorization` / conflicting `Host` -> `400`
//! - Unauthenticated miss passed to same-process `Cover` WITHOUT stripping any headers
//! - Full-duplex `POST /v1/sync/channel` sends `200 OK` headers BEFORE awaiting `recv_stream.data()`

use std::net::SocketAddr;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use bytes::Bytes;
use http::{HeaderMap, Method, Request, Response, StatusCode};
use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroize;

use kite_core::crypto::{
    SessionToken, compute_server_mac, decode_strict_b64url, encode_auth_response_json,
    normalize_authority, open_auth_token,
};
use kite_core::frame::{ErrCode, PROFILE_PUSH_PAYLOAD_LEN};
use kite_core::scheduler::TierManifest;
use kite_core::ssrf::{SsrfError, connect_validated};
use kite_core::transport::{
    CountingIo, IncomingKiteStream, KiteServerCarrier, build_h2_server_builder,
    export_tls_binding_server,
};
use kite_core::{
    AUTH_TOKEN_B64_LEN, H2_MAX_HEADER_LIST_SIZE, PATH_SYNC_CHANNEL, PATH_SYNC_SESSION,
    RAW_TOKEN_LEN, SESSION_TOKEN_B64_LEN,
};

use crate::cgroup::default_memory_provider;
use crate::config::CredentialStore;
use crate::cover::{
    bad_request_response, handle_cover_request, log_http_request, too_many_requests_response,
};
use crate::ratelimit::{AntiDosLimiter, MAX_CONN_AUTH_FAILURES};
use crate::stats::{ConnectionGuard, CountingTcpStream, StatsAndRegistry};

/// Runtime options for `KiteServer`.
#[derive(Clone)]
pub struct KiteServerOptions {
    pub tls_config: Arc<ServerConfig>,
    /// Hot-reloadable credential store swapped atomically via `PUT /configs` (K1).
    pub credentials: Arc<ArcSwap<CredentialStore>>,
    /// Hot-reloadable optional pre-signed 76-byte `PROFILE_PUSH` payload (K9).
    pub profile_push_payload: Arc<ArcSwap<Option<[u8; PROFILE_PUSH_PAYLOAD_LEN]>>>,
    /// Per-user payload accounting & `CHANNEL_ACTIVE` connection registry (K2/K3/K4).
    /// NEVER participates in authentication decisions (§3.4).
    pub stats: Arc<StatsAndRegistry>,
    pub limiter: AntiDosLimiter,
    pub manifest: TierManifest,
    /// `false` = `T7-OFF` (disable Kite auth/channel middleware; all requests go to Cover).
    pub kite_enabled: bool,
    /// `false` = `Ablation-OFF` (auth enabled, traffic shaping disabled).
    pub shaping_enabled: bool,
    pub connect_timeout: Duration,
    /// Must be `false` in production; `true` ONLY in local integration test harnesses.
    pub allow_loopback_for_tests: bool,
    pub memory_provider: Arc<dyn Fn() -> u64 + Send + Sync>,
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
            limiter: AntiDosLimiter::default_production(),
            manifest: TierManifest::baseline_v1(),
            kite_enabled: true,
            shaping_enabled: true,
            connect_timeout: Duration::from_millis(kite_core::DEFAULT_CONNECT_TIMEOUT_MS),
            allow_loopback_for_tests: false,
            memory_provider: default_memory_provider(),
        }
    }
}

/// Per-physical-connection private authentication state (NO global session map! §3.4).
enum ConnAuthState {
    Unauth,
    Authed {
        user_id: [u8; 8],
        user_name: String,
        session_token: SessionToken,
    },
    ChannelActive,
    Closed,
}

impl Drop for ConnAuthState {
    fn drop(&mut self) {
        if let ConnAuthState::Authed { user_id, .. } = self {
            user_id.zeroize();
            // SessionToken automatically zeroizes via ZeroizeOnDrop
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

/// Accept loop serving incoming TLS 1.3 + H2 connections.
pub async fn run_server(listener: TcpListener, opts: KiteServerOptions) -> std::io::Result<()> {
    let acceptor = TlsAcceptor::from(Arc::clone(&opts.tls_config));
    loop {
        let (tcp, peer_addr) = listener.accept().await?;
        let _ = tcp.set_nodelay(true);
        let acceptor = acceptor.clone();
        let opts = opts.clone();
        tokio::spawn(async move {
            match acceptor.accept(tcp).await {
                Ok(tls_stream) => {
                    let tls_binding = match export_tls_binding_server(tls_stream.get_ref().1) {
                        Ok(b) => b,
                        Err(_) => return,
                    };
                    let (counting_tls, written_counter) = CountingIo::new(tls_stream);
                    handle_h2_connection(counting_tls, peer_addr, tls_binding, written_counter, opts)
                        .await;
                }
                Err(e) => {
                    tracing::debug!(peer = %peer_addr, error = %e, "tls handshake failed");
                }
            }
        });
    }
}

/// Coding Note #2 + K4: dedicated per-physical-connection driver looping `h2_conn.accept()`
/// alongside `conn_cancel.cancelled()`. On kick/cancellation, emits `CARRIER_DRAIN(1000ms)`,
/// drives H2 briefly so the drain frame flushes over TLS, and disconnects within < 1 second.
pub async fn handle_h2_connection<IO>(
    io: IO,
    peer_addr: SocketAddr,
    tls_binding: [u8; 32],
    written_counter: Arc<AtomicU64>,
    opts: KiteServerOptions,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut h2_conn = match build_h2_server_builder().handshake(io).await {
        Ok(c) => c,
        Err(e) => {
            tracing::debug!(peer = %peer_addr, error = %e, "h2 server handshake failed");
            return;
        }
    };

    let conn_ctx = Arc::new(Mutex::new(ConnContext::new()));
    let conn_cancel = CancellationToken::new();
    let active_carrier: Arc<Mutex<Option<Arc<KiteServerCarrier>>>> = Arc::new(Mutex::new(None));

    loop {
        tokio::select! {
            biased;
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
            stream_res = h2_conn.accept() => {
                let (req, respond) = match stream_res {
                    Some(Ok(pair)) => pair,
                    Some(Err(e)) => {
                        tracing::debug!(peer = %peer_addr, error = %e, "h2 accept error");
                        break;
                    }
                    None => break,
                };

                let opts = opts.clone();
                let conn_ctx = Arc::clone(&conn_ctx);
                let written_counter = Arc::clone(&written_counter);
                let conn_cancel = conn_cancel.clone();
                let active_carrier = Arc::clone(&active_carrier);
                tokio::spawn(async move {
                    handle_http_request(
                        req,
                        respond,
                        peer_addr,
                        tls_binding,
                        conn_ctx,
                        written_counter,
                        conn_cancel,
                        active_carrier,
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

/// Validate `:authority`, optional `Host` conflict, and duplicate `Authorization` on BOTH `T7-OFF` and `Kite-ON`.
/// Returns `Err(())` when `400 Bad Request` MUST be returned identically on both sides.
fn validate_authority_and_headers(req: &Request<h2::RecvStream>) -> Result<String, ()> {
    let headers = req.headers();

    // Duplicate Authorization -> 400 Bad Request identically on both sides (§3.4, §8 T7)
    if headers.get_all("authorization").iter().count() > 1 {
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
    if let Some(host_val) = headers.get("host") {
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

#[allow(clippy::too_many_arguments)]
async fn handle_http_request(
    req: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    peer_addr: SocketAddr,
    tls_binding: [u8; 32],
    conn_ctx: Arc<Mutex<ConnContext>>,
    written_counter: Arc<AtomicU64>,
    conn_cancel: CancellationToken,
    active_carrier: Arc<Mutex<Option<Arc<KiteServerCarrier>>>>,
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

    // Per-connection failure cap (3 failures -> 429)
    {
        let ctx = conn_ctx.lock().unwrap();
        if ctx.auth_failures >= MAX_CONN_AUTH_FAILURES {
            let (r, b) = too_many_requests_response(&method, &path_raw, &headers);
            send_simple_response(respond, r, b);
            return;
        }
    }

    // Syntax / duplicate Authorization / conflicting Host check (identical on T7-OFF and Kite-ON)
    let authority_norm = match validate_authority_and_headers(&req) {
        Ok(a) => a,
        Err(()) => {
            let (r, b) = bad_request_response(&method, &path_raw, &headers);
            send_simple_response(respond, r, b);
            return;
        }
    };

    // If T7-OFF (kite_enabled == false), hand unmodified request directly to Cover
    if !opts.kite_enabled {
        let (r, b) = handle_cover_request(&method, &path_raw, &headers);
        send_simple_response(respond, r, b);
        return;
    }

    // Route 1: GET /v1/sync/session (two-step X25519 KEM + server_mac)
    if method == Method::GET && path_raw == PATH_SYNC_SESSION {
        // Stage 3: strict 123-char Base64URL pre-check BEFORE touching Stage 4 KEM quota
        let token_123 = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "));

        let Some(tok) = token_123 else {
            // Unauthenticated miss -> Cover unmodified (zero header stripping!)
            let (r, b) = handle_cover_request(&method, &path_raw, &headers);
            send_simple_response(respond, r, b);
            return;
        };

        if tok.len() != AUTH_TOKEN_B64_LEN
            || decode_strict_b64url(tok).map(|v| v.len()) != Ok(RAW_TOKEN_LEN)
        {
            // Failed Stage 3 -> Cover 401 unmodified, does NOT consume Stage 4 KEM quota!
            let (r, b) = handle_cover_request(&method, &path_raw, &headers);
            send_simple_response(respond, r, b);
            return;
        }

        // Stage 4: heavy-crypto resource gate (5 KEM/s/IP, 32 concurrent, 500 KEM/s global)
        let Some(_kem_permit) = opts.limiter.try_acquire_kem(peer_addr.ip()) else {
            let (r, b) = too_many_requests_response(&method, &path_raw, &headers);
            send_simple_response(respond, r, b);
            return;
        };

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // K1: Load current CredentialStore snapshot lock-free via ArcSwap on every auth
        let creds = opts.credentials.load();
        let opened = open_auth_token(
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
                {
                    let mut ctx = conn_ctx.lock().unwrap();
                    ctx.auth_failures = ctx.auth_failures.saturating_add(1);
                }
                let (r, b) = handle_cover_request(&method, &path_raw, &headers);
                send_simple_response(respond, r, b);
                return;
            }
        };

        let user_name = creds
            .users
            .get(&opened.user_id)
            .map(|u| u.name.clone())
            .unwrap_or_else(|| hex::encode(opened.user_id));

        let session_token = SessionToken::generate();
        let (_, mac_b64) = compute_server_mac(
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
                        user_id: opened.user_id,
                        user_name,
                        session_token,
                    };
                }
                _ => {
                    let (r, b) = handle_cover_request(&method, &path_raw, &headers);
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

    // Route 2: POST /v1/sync/channel (full-duplex bidirectional Kite carrier)
    if method == Method::POST && path_raw == PATH_SYNC_CHANNEL {
        let presented = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "));

        let authed_user_name = match presented {
            Some(tok) if tok.len() == SESSION_TOKEN_B64_LEN => {
                let mut ctx = conn_ctx.lock().unwrap();
                match &ctx.state {
                    ConnAuthState::Authed {
                        user_name,
                        session_token,
                        ..
                    } if session_token.ct_eq_bytes(tok.as_bytes()) => {
                        let name = user_name.clone();
                        // Atomic state transition AUTHED -> CHANNEL_ACTIVE (single-use claim)
                        ctx.state = ConnAuthState::ChannelActive;
                        Some(name)
                    }
                    _ => None,
                }
            }
            _ => None,
        };

        let Some(user_name) = authed_user_name else {
            {
                let mut ctx = conn_ctx.lock().unwrap();
                ctx.auth_failures = ctx.auth_failures.saturating_add(1);
            }
            // Unauthenticated POST miss -> Cover unmodified (zero header stripping!)
            let (r, b) = handle_cover_request(&method, &path_raw, &headers);
            send_simple_response(respond, r, b);
            return;
        };

        // §3.4 Full-duplex: MUST immediately send 200 OK headers BEFORE awaiting recv_stream.data()!
        let resp = Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/octet-stream")
            .header("cache-control", "no-store")
            .body(())
            .unwrap();
        log_http_request(&method, &path_raw, StatusCode::OK, &headers);

        let send_stream = match respond.send_response(resp, false) {
            Ok(s) => s,
            Err(_) => return,
        };
        let recv_stream = req.into_body();

        // K3: Register active carrier for stats & kick handle ONLY after entering CHANNEL_ACTIVE
        // (RAII guard automatically unregisters when carrier ends; NEVER used for auth!).
        let conn_guard = Arc::new(opts.stats.register_connection(
            user_name,
            peer_addr,
            conn_cancel.clone(),
        ));

        let (carrier, mut incoming_rx) = KiteServerCarrier::spawn(
            send_stream,
            recv_stream,
            written_counter,
            opts.manifest.clone(),
            opts.shaping_enabled,
            Arc::clone(&opts.memory_provider),
        );

        let carrier = Arc::new(carrier);
        *active_carrier.lock().unwrap() = Some(Arc::clone(&carrier));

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
        return;
    }

    // All other routes -> same-process Cover unmodified
    let (r, b) = handle_cover_request(&method, &path_raw, &headers);
    send_simple_response(respond, r, b);
}

/// Dial validated target via §7.4 four-step anti-SSRF and bidirectionally proxy the Kite stream.
/// K2: Wraps ONLY the outbound `TcpStream` in `CountingTcpStream` so only effective payload bytes
/// (including `InitialPayload` upload) are counted — zero frame headers, padding, or CHAFF.
async fn proxy_incoming_stream(
    mut inc: IncomingKiteStream,
    carrier: Arc<KiteServerCarrier>,
    conn_guard: Arc<ConnectionGuard>,
    connect_timeout: Duration,
    allow_loopback_for_tests: bool,
    conn_cancel: CancellationToken,
) {
    let _stream_counter = conn_guard.track_stream();

    let outbound_tcp = match connect_validated(
        &inc.open.addr,
        inc.open.port,
        Some(connect_timeout),
        allow_loopback_for_tests,
    )
    .await
    {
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

    // Deliver BUNDLE_OPEN initial payload through CountingTcpStream so upload counter includes it (K2)
    if !inc.open.initial_payload.is_empty() {
        if outbound.write_all(&inc.open.initial_payload).await.is_err() {
            carrier.send_rst(inc.stream_id, ErrCode::Refused);
            return;
        }
    }

    tokio::select! {
        _ = tokio::io::copy_bidirectional(&mut inc.stream, &mut outbound) => {}
        _ = conn_cancel.cancelled() => {}
    }
}

/// Convenience helper for tests/production to build default memory provider.
pub fn production_memory_provider() -> Arc<dyn Fn() -> u64 + Send + Sync> {
    default_memory_provider()
}
