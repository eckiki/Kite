//! Locked Rust TLS 1.3 (`ring`) + `h2 0.4` transport layer, counting `AsyncWrite` stall monitor,
//! State B `16,375 B` `poll_capacity` writer (P0-1), immediate H2 `release_capacity` reader (P0-2),
//! and full-duplex Kite carrier / stream multiplexers.

use std::collections::{HashMap, VecDeque};
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::{Bytes, BytesMut};
use http::{HeaderValue, Method, Request, Uri};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::credit::{DEFAULT_TRIGGER_RATIO, HighWatermarkState};
use crate::crypto::{
    CryptoError, decode_auth_response_json, normalize_authority, seal_auth_token,
    verify_server_mac,
};
use crate::frame::{
    ErrCode, FrameError, FrameType, PROFILE_PUSH_PAYLOAD_LEN, RawFrame, StreamOpenPayload,
    TargetAddr, make_chaff_frame, make_profile_push_frame, make_stream_credit_frame,
    make_stream_data_frame, make_stream_fin_frame, make_stream_open_frame, make_stream_rst_frame,
};
use crate::scheduler::{PendingAdmissionQueue, ShapingState, TierManifest, TrafficScheduler};
use crate::validator::{CarrierValidator, EndpointRole, ProfileVerifyContext, ValidationAction};
use crate::{
    CONTROL_ZERO_PROGRESS_TIMEOUT_MS, EXPORTER_LABEL, H2_INITIAL_CONN_WINDOW,
    H2_INITIAL_STREAM_WINDOW, H2_MAX_CONCURRENT_STREAMS, H2_MAX_FRAME_SIZE,
    H2_MAX_HEADER_LIST_SIZE, PATH_SYNC_CHANNEL, PATH_SYNC_SESSION, STATE_B_H2_DATA_PAYLOAD,
};

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("tls config error: {0}")]
    TlsConfig(#[from] rustls::Error),
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("h2 error: {0}")]
    H2(#[from] h2::Error),
    #[error("http error: {0}")]
    Http(#[from] http::Error),
    #[error("crypto/auth error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("frame error: {0}")]
    Frame(#[from] FrameError),
    #[error("invalid server name: {0}")]
    InvalidServerName(String),
    #[error("authentication rejected with HTTP status {0}")]
    AuthHttpStatus(u16),
    #[error("channel rejected with HTTP status {0}")]
    ChannelHttpStatus(u16),
    #[error("zero write progress stall timeout (>10000ms) while control frame queued")]
    ZeroProgressStall,
    #[error("connection fatal: {0}")]
    ConnectionFatal(String),
    #[error("carrier closed")]
    CarrierClosed,
    #[error("admission queue full or timed out (>1500ms)")]
    AdmissionRejected,
}

/// Explicitly build Kite/Group-A `rustls::ClientConfig`:
/// - Explicit `ring` CryptoProvider (P1-3, never relies on process default)
/// - TLS 1.3 ONLY (P1-2)
/// - ALPN strictly `["h2"]` (P1-4)
/// - Early Data disabled (`enable_early_data = false`)
pub fn build_client_tls_config(root_certs: RootCertStore) -> Result<Arc<ClientConfig>, rustls::Error> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(root_certs)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    cfg.enable_early_data = false;
    Ok(Arc::new(cfg))
}

/// Explicitly build Kite/Group-A `rustls::ServerConfig` with a single static cert/key:
/// - Explicit `ring` CryptoProvider (P1-3)
/// - TLS 1.3 ONLY (P1-2)
/// - ALPN strictly `["h2"]` (P1-4; rejects `http/1.1` and `acme-tls/1`)
/// - `max_early_data_size = 0` (§4.1)
pub fn build_server_tls_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<ServerConfig>, rustls::Error> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    cfg.max_early_data_size = 0;
    Ok(Arc::new(cfg))
}

/// Explicitly build Kite `rustls::ServerConfig` with a hot-reloadable DNS-01 `ResolvesServerCert` (P1-4).
pub fn build_server_tls_config_with_resolver(
    resolver: Arc<dyn rustls::server::ResolvesServerCert>,
) -> Result<Arc<ServerConfig>, rustls::Error> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    cfg.max_early_data_size = 0;
    Ok(Arc::new(cfg))
}

/// Export the 32-byte RFC 8446 §7.5 TLS 1.3 channel binding (`EXPORTER-KITE1-BIND`, context = `None`).
pub fn export_tls_binding_client(
    conn: &rustls::ClientConnection,
) -> Result<[u8; 32], rustls::Error> {
    let mut out = [0u8; 32];
    conn.export_keying_material(&mut out, EXPORTER_LABEL, None)?;
    Ok(out)
}

/// Server-side 32-byte RFC 8446 §7.5 TLS 1.3 channel binding (`EXPORTER-KITE1-BIND`, context = `None`).
pub fn export_tls_binding_server(
    conn: &rustls::ServerConnection,
) -> Result<[u8; 32], rustls::Error> {
    let mut out = [0u8; 32];
    conn.export_keying_material(&mut out, EXPORTER_LABEL, None)?;
    Ok(out)
}

/// Build `h2 0.4` client Builder matching §3.2 / Group A `hyper 1.x` SETTINGS byte-for-byte.
///
/// Verified live against Group A (`hyper 1.x` client `http2::Builder`, Coding Note #5):
/// client sends `ENABLE_PUSH=0`, `INITIAL_WINDOW_SIZE=4_194_304`, `MAX_FRAME_SIZE=16_384`,
/// `MAX_HEADER_LIST_SIZE=8_192`, and connection `WINDOW_UPDATE=8_323_073`, and omits
/// `MAX_CONCURRENT_STREAMS` (which `hyper 1.x` client Builder does not emit).
pub fn build_h2_client_builder() -> h2::client::Builder {
    let mut b = h2::client::Builder::new();
    b.enable_push(false)
        .initial_window_size(H2_INITIAL_STREAM_WINDOW)
        .initial_connection_window_size(H2_INITIAL_CONN_WINDOW)
        .max_frame_size(H2_MAX_FRAME_SIZE)
        .max_header_list_size(H2_MAX_HEADER_LIST_SIZE);
    b
}

/// Build `h2 0.4` server Builder matching §3.2 / Group A `hyper 1.x` SETTINGS byte-for-byte.
pub fn build_h2_server_builder() -> h2::server::Builder {
    let mut b = h2::server::Builder::new();
    b.initial_window_size(H2_INITIAL_STREAM_WINDOW)
        .initial_connection_window_size(H2_INITIAL_CONN_WINDOW)
        .max_frame_size(H2_MAX_FRAME_SIZE)
        .max_header_list_size(H2_MAX_HEADER_LIST_SIZE)
        .max_concurrent_streams(H2_MAX_CONCURRENT_STREAMS);
    b
}

/// Counting `AsyncRead + AsyncWrite` wrapper around `TlsStream` (P1-5 & Coding Note #4).
///
/// Increments `written_bytes` ONLY when actual non-zero bytes are written to the underlying
/// `TlsStream`, providing the primary signal for the 10,000 ms zero-progress stall detector.
pub struct CountingIo<T> {
    inner: T,
    written_bytes: Arc<AtomicU64>,
}

impl<T> CountingIo<T> {
    pub fn new(inner: T) -> (Self, Arc<AtomicU64>) {
        let counter = Arc::new(AtomicU64::new(0));
        (
            Self {
                inner,
                written_bytes: Arc::clone(&counter),
            },
            counter,
        )
    }

    pub fn into_inner(self) -> T {
        self.inner
    }

    pub fn get_ref(&self) -> &T {
        &self.inner
    }

    pub fn get_mut(&mut self) -> &mut T {
        &mut self.inner
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for CountingIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for CountingIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = res {
            if n > 0 {
                self.written_bytes.fetch_add(n as u64, Ordering::Relaxed);
            }
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Tracks write progress via `CountingIo` TLS bytes written and `h2` capacity advances (P1-5).
#[derive(Debug, Clone)]
pub struct WriteProgressTracker {
    tls_written_counter: Arc<AtomicU64>,
    last_tls_written: u64,
    last_progress_at: Instant,
    stall_timeout: Duration,
}

impl WriteProgressTracker {
    pub fn new(tls_written_counter: Arc<AtomicU64>, stall_timeout: Duration) -> Self {
        let cur = tls_written_counter.load(Ordering::Relaxed);
        Self {
            tls_written_counter,
            last_tls_written: cur,
            last_progress_at: Instant::now(),
            stall_timeout,
        }
    }

    pub fn default_10s(tls_written_counter: Arc<AtomicU64>) -> Self {
        Self::new(
            tls_written_counter,
            Duration::from_millis(CONTROL_ZERO_PROGRESS_TIMEOUT_MS),
        )
    }

    /// Poll whether TLS bytes have advanced; updates `last_progress_at` if so.
    pub fn observe_tls_progress(&mut self, now: Instant) -> bool {
        let cur = self.tls_written_counter.load(Ordering::Relaxed);
        if cur > self.last_tls_written {
            self.last_tls_written = cur;
            self.last_progress_at = now;
            true
        } else {
            false
        }
    }

    /// Record explicit `h2` capacity release / `WINDOW_UPDATE` progress.
    pub fn mark_capacity_progress(&mut self, now: Instant) {
        self.observe_tls_progress(now);
        self.last_progress_at = now;
    }

    /// Remaining duration before 10,000 ms zero-progress stall triggers.
    pub fn remaining(&mut self, now: Instant) -> Option<Duration> {
        self.observe_tls_progress(now);
        let elapsed = now.saturating_duration_since(self.last_progress_at);
        self.stall_timeout.checked_sub(elapsed)
    }
}

/// P0-1 State B writer: MUST reserve and loop `poll_capacity` until `capacity() >= 16_375`
/// before calling `send_data(chunk_16375, false)`. Never submits early!
///
/// If a control frame was written prior to calling this function, the loop naturally
/// re-checks `send_stream.capacity() >= 16_375` and re-reserves if needed.
pub async fn send_state_b_full_frame(
    send_stream: &mut h2::SendStream<Bytes>,
    chunk_16375: Bytes,
    progress: &mut WriteProgressTracker,
    has_control_queued: bool,
) -> Result<(), TransportError> {
    assert_eq!(
        chunk_16375.len(),
        STATE_B_H2_DATA_PAYLOAD,
        "State B H2 DATA payload MUST be exactly 16,375 bytes"
    );

    loop {
        if send_stream.capacity() >= STATE_B_H2_DATA_PAYLOAD {
            break;
        }
        send_stream.reserve_capacity(STATE_B_H2_DATA_PAYLOAD);
        let wait_fut = poll_fn(|cx| send_stream.poll_capacity(cx));
        let cap_opt = if has_control_queued {
            let rem = progress
                .remaining(Instant::now())
                .ok_or(TransportError::ZeroProgressStall)?;
            timeout(rem, wait_fut)
                .await
                .map_err(|_| TransportError::ZeroProgressStall)?
        } else {
            wait_fut.await
        };

        match cap_opt {
            Some(Ok(granted)) => {
                if granted > 0 {
                    progress.mark_capacity_progress(Instant::now());
                }
                if send_stream.capacity() >= STATE_B_H2_DATA_PAYLOAD {
                    break;
                }
            }
            Some(Err(e)) => return Err(TransportError::H2(e)),
            None => return Err(TransportError::CarrierClosed),
        }
    }

    send_stream.send_data(chunk_16375, false)?;
    Ok(())
}

/// Write arbitrary-length bytes (control frames or State C native frames) respecting `h2` flow control
/// and enforcing the 10,000 ms zero-progress stall timer when `enforce_stall_timer` is true.
pub async fn send_h2_bytes(
    send_stream: &mut h2::SendStream<Bytes>,
    mut data: Bytes,
    end_stream: bool,
    progress: &mut WriteProgressTracker,
    enforce_stall_timer: bool,
) -> Result<(), TransportError> {
    if data.is_empty() {
        if end_stream {
            send_stream.send_data(Bytes::new(), true)?;
        }
        return Ok(());
    }

    while !data.is_empty() {
        let want = data.len().min(STATE_B_H2_DATA_PAYLOAD);
        let avail = if send_stream.capacity() > 0 {
            send_stream.capacity()
        } else {
            send_stream.reserve_capacity(want);
            let wait_fut = poll_fn(|cx| send_stream.poll_capacity(cx));
            let cap_opt = if enforce_stall_timer {
                let rem = progress
                    .remaining(Instant::now())
                    .ok_or(TransportError::ZeroProgressStall)?;
                timeout(rem, wait_fut)
                    .await
                    .map_err(|_| TransportError::ZeroProgressStall)?
            } else {
                wait_fut.await
            };
            match cap_opt {
                Some(Ok(n)) => {
                    if n > 0 {
                        progress.mark_capacity_progress(Instant::now());
                    }
                    n
                }
                Some(Err(e)) => return Err(TransportError::H2(e)),
                None => return Err(TransportError::CarrierClosed),
            }
        };

        if avail == 0 {
            continue;
        }
        let take = data.len().min(avail).min(STATE_B_H2_DATA_PAYLOAD);
        let chunk = data.split_to(take);
        let is_last = end_stream && data.is_empty();
        send_stream.send_data(chunk, is_last)?;
    }

    Ok(())
}

/// P0-2 H2 Receive Adapter: parses Kite frames from `h2::RecvStream` and calls
/// `recv_stream.flow_control().release_capacity(n)` IMMEDIATELY AND EXACTLY ONCE
/// upon reading `n` DATA bytes from `h2` (Coding Note #3).
pub struct H2FrameReader {
    recv_stream: h2::RecvStream,
    buf: BytesMut,
    eof: bool,
}

impl H2FrameReader {
    pub fn new(recv_stream: h2::RecvStream) -> Self {
        Self {
            recv_stream,
            buf: BytesMut::with_capacity(65_568),
            eof: false,
        }
    }

    /// Read and decode the next complete `RawFrame`.
    /// Returns `Ok(None)` cleanly on H2 `END_STREAM` with 0 leftover bytes.
    pub async fn next_frame(&mut self) -> Result<Option<RawFrame>, TransportError> {
        loop {
            if let Some(frame) = RawFrame::try_decode(&mut self.buf)? {
                return Ok(Some(frame));
            }
            if self.eof {
                if !self.buf.is_empty() {
                    return Err(TransportError::ConnectionFatal(format!(
                        "truncated Kite frame ({} trailing bytes before END_STREAM)",
                        self.buf.len()
                    )));
                }
                return Ok(None);
            }

            match self.recv_stream.data().await {
                Some(Ok(chunk)) => {
                    let n = chunk.len();
                    if n > 0 {
                        self.buf.extend_from_slice(&chunk);
                        // P0-2 / Coding Note #3: release_capacity EXACTLY ONCE right here on H2 read.
                        // Never release again upon upper-layer delivery or stream close!
                        let _ = self.recv_stream.flow_control().release_capacity(n);
                    }
                }
                Some(Err(e)) => {
                    self.eof = true;
                    return Err(TransportError::H2(e));
                }
                None => {
                    self.eof = true;
                }
            }
        }
    }
}

/// Client connection configuration for establishing a Kite v1.0 physical carrier.
#[derive(Clone)]
pub struct KiteClientConfig {
    pub server_addr: String,
    pub server_name: String,
    pub authority: String,
    pub key_epoch: u8,
    pub server_static_pub: [u8; 32],
    pub user_id: [u8; 8],
    pub user_secret: [u8; 32],
    pub tls_config: Arc<ClientConfig>,
    pub manifest: TierManifest,
    pub shaping_enabled: bool,
    pub profile_ctx: Option<ProfileVerifyContext>,
}

/// Internal commands sent from logical `KiteStream` handles to the carrier writer task.
#[derive(Debug)]
enum WriterCmd {
    /// Client open request (initially unnumbered; enters PendingAdmissionQueue if shaping enabled).
    OpenStream {
        addr: TargetAddr,
        port: u16,
        initial_payload: Bytes,
        reply: oneshot::Sender<Result<(u32, mpsc::UnboundedReceiver<StreamEvent>), TransportError>>,
    },
    /// Outbound payload data for an active stream.
    SendData { stream_id: u32, data: Bytes },
    /// Outbound `STREAM_FIN` for an active stream.
    SendFin { stream_id: u32 },
    /// Local `STREAM_RST` for an active stream (purges unsent DATA/FIN for this stream).
    SendRst { stream_id: u32, err_code: ErrCode },
    /// Control frame `STREAM_CREDIT` committed atomically under carrier state lock.
    SendCredit { stream_id: u32, delta: u32 },
    /// Connection-level `CARRIER_DRAIN`.
    SendDrain { deadline_ms: u32 },
    /// Server-to-client pre-signed 76-byte `PROFILE_PUSH` frame (`0x9`).
    SendProfilePush { payload: [u8; PROFILE_PUSH_PAYLOAD_LEN] },
    /// Purge all queued frames (including CREDIT) for a stream after receiving peer `STREAM_RST`.
    PurgeStreamOnPeerRst { stream_id: u32 },
    /// Notify writer that `send_credit` increased for `stream_id` so credit-blocked chunks can flush.
    CreditUpdated { stream_id: u32 },
    /// Immediately terminate carrier with 0 new output bytes (Step 1 / Step 3 fatal).
    FatalAbort,
}

/// Optional callback invoked on the client when a verified `PROFILE_PUSH` advances `persisted_ver`.
pub type ProfileAppliedCallback = Arc<dyn Fn(u32, u16) + Send + Sync>;

#[derive(Debug)]
pub(crate) enum StreamEvent {
    Data(Bytes),
    Fin,
    Rst(ErrCode),
}

struct SharedCarrierState {
    validator: CarrierValidator,
    stream_sinks: HashMap<u32, mpsc::UnboundedSender<StreamEvent>>,
    watermark: HighWatermarkState,
    memory_provider: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl SharedCarrierState {
    /// Atomically compute & commit `STREAM_CREDIT` under the single per-connection credit lock (§5.4).
    /// Returns `Some(delta)` if a credit frame must be emitted.
    fn try_commit_credit_grant(&mut self, stream_id: u32, now: Instant, force_first: bool) -> Option<u32> {
        let mem_cur = (self.memory_provider)();
        let high_wm = self.watermark.update(mem_cur);
        let sum_g = self.validator.total_granted_unconsumed();

        let st = self.validator.active_streams.get_mut(&stream_id)?;
        if !force_first && !st.recv_credit.should_replenish(now, DEFAULT_TRIGGER_RATIO) {
            return None;
        }
        let (delta, eff_win) = st.recv_credit.compute_grant_delta(mem_cur, sum_g, high_wm);
        if delta > 0 {
            st.recv_credit.commit_grant(delta, eff_win, now);
            Some(delta)
        } else {
            None
        }
    }
}

/// Client-side handle to an established physical Kite v1.0 carrier (one TLS 1.3 + H2 connection).
#[derive(Clone)]
pub struct KiteClientCarrier {
    cmd_tx: mpsc::UnboundedSender<WriterCmd>,
    shared: Arc<Mutex<SharedCarrierState>>,
    _h2_client: Arc<h2::client::SendRequest<Bytes>>,
}

impl KiteClientCarrier {
    /// Connect TCP -> TLS 1.3 (`ring`, ALPN `h2`) -> `GET /v1/sync/session` (two-step KEM + `server_mac`)
    /// -> `POST /v1/sync/channel` on the EXACT SAME physical `TlsStream` connection (§1.2, §4.2).
    pub async fn connect(cfg: KiteClientConfig) -> Result<Self, TransportError> {
        let tcp = TcpStream::connect(&cfg.server_addr).await?;
        let _ = tcp.set_nodelay(true);
        Self::connect_over_stream_with_profile_hook(tcp, cfg, None).await
    }

    /// Connect with an optional callback invoked whenever a verified `PROFILE_PUSH` updates `persisted_ver`.
    pub async fn connect_with_profile_hook(
        cfg: KiteClientConfig,
        on_profile_applied: Option<ProfileAppliedCallback>,
    ) -> Result<Self, TransportError> {
        let tcp = TcpStream::connect(&cfg.server_addr).await?;
        let _ = tcp.set_nodelay(true);
        Self::connect_over_stream_with_profile_hook(tcp, cfg, on_profile_applied).await
    }

    /// Establish a Kite carrier over an already-connected `AsyncRead + AsyncWrite` stream
    /// (useful for `clash-rs` custom dialers and T1/MITM tests).
    pub async fn connect_over_stream<S>(
        io: S,
        cfg: KiteClientConfig,
    ) -> Result<Self, TransportError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::connect_over_stream_with_profile_hook(io, cfg, None).await
    }

    /// Establish a Kite carrier over an already-connected stream with a `PROFILE_PUSH` persistence hook.
    pub async fn connect_over_stream_with_profile_hook<S>(
        io: S,
        cfg: KiteClientConfig,
        on_profile_applied: Option<ProfileAppliedCallback>,
    ) -> Result<Self, TransportError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let server_name = ServerName::try_from(cfg.server_name.clone())
            .map_err(|_| TransportError::InvalidServerName(cfg.server_name.clone()))?;
        let connector = TlsConnector::from(Arc::clone(&cfg.tls_config));
        let tls = connector.connect(server_name, io).await?;

        let tls_binding = export_tls_binding_client(tls.get_ref().1)?;
        let (counting_tls, tls_written_counter) = CountingIo::new(tls);

        let (mut h2_client, h2_conn) = build_h2_client_builder().handshake(counting_tls).await?;

        // Coding Note #2: dedicated per-physical-connection client Connection driver task
        tokio::spawn(async move {
            let _ = h2_conn.await;
        });

        let authority_norm = normalize_authority(&cfg.authority)?;
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as u32;

        // Step 1: GET /v1/sync/session with 123-char AuthToken
        let sealed = seal_auth_token(
            cfg.key_epoch,
            &cfg.server_static_pub,
            &cfg.user_id,
            &cfg.user_secret,
            now_unix,
            &authority_norm,
            PATH_SYNC_SESSION,
            &tls_binding,
        )?;

        let auth_header = format!("Bearer {}", sealed.auth_token_123);
        let uri_session: Uri = format!("https://{}{}", cfg.authority, PATH_SYNC_SESSION)
            .parse()
            .map_err(http::Error::from)?;
        let req_get = Request::builder()
            .method(Method::GET)
            .uri(uri_session)
            .header("authorization", HeaderValue::from_str(&auth_header).map_err(http::Error::from)?)
            .body(())?;

        let (resp_fut, _send_get) = h2_client.send_request(req_get, true)?;
        let resp = resp_fut.await?;
        let status = resp.status().as_u16();
        if status != 200 {
            return Err(TransportError::AuthHttpStatus(status));
        }

        let mut body_stream = resp.into_body();
        let mut resp_bytes = BytesMut::with_capacity(128);
        while let Some(chunk) = body_stream.data().await {
            let chunk = chunk?;
            let n = chunk.len();
            resp_bytes.extend_from_slice(&chunk);
            if n > 0 {
                let _ = body_stream.flow_control().release_capacity(n);
            }
            if resp_bytes.len() > 256 {
                return Err(TransportError::Crypto(CryptoError::InvalidAuthResponseJson));
            }
        }

        // Verify canonical 121B 200 OK JSON and server_mac BEFORE sending POST!
        let (session_token, sig_43) = decode_auth_response_json(&resp_bytes)?;
        verify_server_mac(
            &sealed.k_srv.0,
            &sealed.aad_common,
            session_token.as_str(),
            &sig_43,
        )?;

        // Step 2: POST /v1/sync/channel on the SAME physical H2 connection
        let post_auth = format!("Bearer {}", session_token.as_str());
        let uri_channel: Uri = format!("https://{}{}", cfg.authority, PATH_SYNC_CHANNEL)
            .parse()
            .map_err(http::Error::from)?;
        let req_post = Request::builder()
            .method(Method::POST)
            .uri(uri_channel)
            .header("authorization", HeaderValue::from_str(&post_auth).map_err(http::Error::from)?)
            .header("content-type", "application/octet-stream")
            .body(())?;

        let (chan_resp_fut, send_stream) = h2_client.send_request(req_post, false)?;
        // Server MUST immediately send 200 response headers before awaiting request body (§3.4)
        let chan_resp = chan_resp_fut.await?;
        let chan_status = chan_resp.status().as_u16();
        if chan_status != 200 {
            return Err(TransportError::ChannelHttpStatus(chan_status));
        }
        let recv_stream = chan_resp.into_body();

        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let shared = Arc::new(Mutex::new(SharedCarrierState {
            validator: CarrierValidator::new(EndpointRole::Client, cfg.profile_ctx),
            stream_sinks: HashMap::new(),
            watermark: HighWatermarkState::new(),
            memory_provider: Arc::new(|| 0),
        }));

        // Spawn reader and single ordered writer tasks
        let reader_shared = Arc::clone(&shared);
        let reader_cmd = cmd_tx.clone();
        tokio::spawn(async move {
            run_carrier_reader(
                recv_stream,
                reader_shared,
                reader_cmd,
                None,
                on_profile_applied,
            )
            .await;
        });

        let writer_shared = Arc::clone(&shared);
        let progress = WriteProgressTracker::default_10s(tls_written_counter);
        tokio::spawn(async move {
            run_carrier_writer(
                send_stream,
                cmd_rx,
                writer_shared,
                progress,
                cfg.manifest,
                cfg.shaping_enabled,
                EndpointRole::Client,
            )
            .await;
        });

        Ok(Self {
            cmd_tx,
            shared,
            _h2_client: Arc::new(h2_client),
        })
    }

    /// Open a new logical TCP stream over this physical Kite carrier.
    pub async fn open_stream(
        &self,
        addr: TargetAddr,
        port: u16,
        initial_payload: Bytes,
    ) -> Result<KiteStream, TransportError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(WriterCmd::OpenStream {
                addr,
                port,
                initial_payload,
                reply: tx,
            })
            .map_err(|_| TransportError::CarrierClosed)?;
        let (stream_id, event_rx) = rx.await.map_err(|_| TransportError::CarrierClosed)??;
        Ok(KiteStream::new(
            stream_id,
            self.cmd_tx.clone(),
            Arc::clone(&self.shared),
            event_rx,
            EndpointRole::Client,
        ))
    }

    /// Initiate graceful `CARRIER_DRAIN`.
    pub fn drain(&self, deadline_ms: u32) {
        let _ = self.cmd_tx.send(WriterCmd::SendDrain { deadline_ms });
    }

    /// Return the active drain deadline if a local or peer `CARRIER_DRAIN` has been observed.
    pub fn drain_deadline(&self) -> Option<Instant> {
        self.shared.lock().unwrap().validator.drain_deadline
    }

    /// Return the current persisted `PROFILE_PUSH` version if a verification context is configured.
    pub fn persisted_profile_ver(&self) -> Option<u32> {
        self.shared
            .lock()
            .unwrap()
            .validator
            .profile_ctx
            .as_ref()
            .map(|c| c.persisted_ver)
    }

    /// Returns true if the carrier writer task has terminated.
    pub fn is_closed(&self) -> bool {
        self.cmd_tx.is_closed()
    }
}

/// Server-side active carrier runner for a verified `POST /v1/sync/channel` stream.
pub struct KiteServerCarrier {
    cmd_tx: mpsc::UnboundedSender<WriterCmd>,
    shared: Arc<Mutex<SharedCarrierState>>,
}

/// Incoming stream opened by a Kite client on the server.
pub struct IncomingKiteStream {
    pub stream_id: u32,
    pub open: StreamOpenPayload,
    pub stream: KiteStream,
}

impl KiteServerCarrier {
    /// Start server-side carrier tasks on an established H2 `SendStream` + `RecvStream`.
    /// Returns `(carrier_handle, incoming_streams_rx)`.
    pub fn spawn(
        send_stream: h2::SendStream<Bytes>,
        recv_stream: h2::RecvStream,
        tls_written_counter: Arc<AtomicU64>,
        manifest: TierManifest,
        shaping_enabled: bool,
        memory_provider: Arc<dyn Fn() -> u64 + Send + Sync>,
    ) -> (Self, mpsc::UnboundedReceiver<IncomingKiteStream>) {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (incoming_tx, incoming_rx) = mpsc::unbounded_channel();
        let shared = Arc::new(Mutex::new(SharedCarrierState {
            validator: CarrierValidator::new(EndpointRole::Server, None),
            stream_sinks: HashMap::new(),
            watermark: HighWatermarkState::new(),
            memory_provider,
        }));

        let reader_shared = Arc::clone(&shared);
        let reader_cmd = cmd_tx.clone();
        tokio::spawn(async move {
            run_carrier_reader(
                recv_stream,
                reader_shared,
                reader_cmd,
                Some(incoming_tx),
                None,
            )
            .await;
        });

        let writer_shared = Arc::clone(&shared);
        let progress = WriteProgressTracker::default_10s(tls_written_counter);
        tokio::spawn(async move {
            run_carrier_writer(
                send_stream,
                cmd_rx,
                writer_shared,
                progress,
                manifest,
                shaping_enabled,
                EndpointRole::Server,
            )
            .await;
        });

        (Self { cmd_tx, shared }, incoming_rx)
    }

    pub fn send_rst(&self, stream_id: u32, err_code: ErrCode) {
        {
            let mut st = self.shared.lock().unwrap();
            st.validator.mark_local_rst(stream_id);
            st.stream_sinks.remove(&stream_id);
        }
        let _ = self.cmd_tx.send(WriterCmd::SendRst {
            stream_id,
            err_code,
        });
    }

    pub fn drain(&self, deadline_ms: u32) {
        let _ = self.cmd_tx.send(WriterCmd::SendDrain { deadline_ms });
    }

    /// Emit `CARRIER_DRAIN(deadline_ms)` on this server carrier (K4 kick/shutdown path).
    pub fn send_drain(&self, deadline_ms: u32) {
        self.drain(deadline_ms);
    }

    /// Emit a pre-signed 76-byte `PROFILE_PUSH` (`0x9`) frame on this server carrier (K9).
    pub fn send_profile_push(&self, payload_76: [u8; PROFILE_PUSH_PAYLOAD_LEN]) {
        let _ = self
            .cmd_tx
            .send(WriterCmd::SendProfilePush { payload: payload_76 });
    }

    /// Immediately terminate the server carrier writer task without emitting further frames.
    pub fn abort(&self) {
        let _ = self.cmd_tx.send(WriterCmd::FatalAbort);
    }
}

/// Full-duplex logical TCP stream multiplexed over a Kite v1.0 carrier (`AsyncRead + AsyncWrite`).
pub struct KiteStream {
    stream_id: u32,
    role: EndpointRole,
    cmd_tx: mpsc::UnboundedSender<WriterCmd>,
    shared: Arc<Mutex<SharedCarrierState>>,
    event_rx: mpsc::UnboundedReceiver<StreamEvent>,
    read_buf: BytesMut,
    read_eof: bool,
    reset_err: Option<ErrCode>,
    first_data_delivered: bool,
    write_closed: bool,
}

impl KiteStream {
    fn new(
        stream_id: u32,
        cmd_tx: mpsc::UnboundedSender<WriterCmd>,
        shared: Arc<Mutex<SharedCarrierState>>,
        event_rx: mpsc::UnboundedReceiver<StreamEvent>,
        role: EndpointRole,
    ) -> Self {
        Self {
            stream_id,
            role,
            cmd_tx,
            shared,
            event_rx,
            read_buf: BytesMut::new(),
            read_eof: false,
            reset_err: None,
            first_data_delivered: false,
            write_closed: false,
        }
    }

    pub fn stream_id(&self) -> u32 {
        self.stream_id
    }

    /// Explicitly reset this stream with a Kite `ErrCode`.
    pub fn reset(&mut self, err_code: ErrCode) {
        if !self.write_closed {
            self.write_closed = true;
            {
                let mut st = self.shared.lock().unwrap();
                st.validator.mark_local_rst(self.stream_id);
                st.stream_sinks.remove(&self.stream_id);
            }
            let _ = self.cmd_tx.send(WriterCmd::SendRst {
                stream_id: self.stream_id,
                err_code,
            });
        }
    }

    /// Account for `n` bytes delivered to the upper layer and trigger §5.4 credit replenishment.
    /// NEVER calls H2 `release_capacity` here (Coding Note #3).
    fn account_upper_delivery(&mut self, n: usize) {
        if n == 0 {
            return;
        }
        let now = Instant::now();
        let force_first = self.role == EndpointRole::Client && !self.first_data_delivered;
        self.first_data_delivered = true;

        let delta_opt = {
            let mut st = self.shared.lock().unwrap();
            if let Some(active) = st.validator.active_streams.get_mut(&self.stream_id) {
                let _ = active.recv_credit.on_deliver_upper(n as u32);
            }
            st.try_commit_credit_grant(self.stream_id, now, force_first)
        };

        if let Some(delta) = delta_opt {
            let _ = self.cmd_tx.send(WriterCmd::SendCredit {
                stream_id: self.stream_id,
                delta,
            });
        }
    }
}

impl AsyncRead for KiteStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // Always drain buffered received_pending BEFORE reporting EOF (§5.2)
        if !self.read_buf.is_empty() {
            let take = buf.remaining().min(self.read_buf.len());
            let chunk = self.read_buf.split_to(take);
            buf.put_slice(&chunk);
            self.account_upper_delivery(take);
            return Poll::Ready(Ok(()));
        }

        if let Some(code) = self.reset_err {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                format!("kite stream reset: {:?}", code),
            )));
        }

        if self.read_eof {
            return Poll::Ready(Ok(()));
        }

        loop {
            match self.event_rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.read_eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(StreamEvent::Data(data))) => {
                    if data.is_empty() {
                        continue;
                    }
                    self.read_buf.extend_from_slice(&data);
                    let take = buf.remaining().min(self.read_buf.len());
                    let chunk = self.read_buf.split_to(take);
                    buf.put_slice(&chunk);
                    self.account_upper_delivery(take);
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(StreamEvent::Fin)) => {
                    self.read_eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(StreamEvent::Rst(code))) => {
                    self.reset_err = Some(code);
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        format!("kite stream reset: {:?}", code),
                    )));
                }
            }
        }
    }
}

impl AsyncWrite for KiteStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "kite stream write half closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Cap individual frame chunk to safe payload limit (<= 32 KiB)
        let n = buf.len().min(32_768);
        let data = Bytes::copy_from_slice(&buf[..n]);
        self.cmd_tx
            .send(WriterCmd::SendData {
                stream_id: self.stream_id,
                data,
            })
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "kite carrier closed"))?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_closed {
            self.write_closed = true;
            let _ = self.cmd_tx.send(WriterCmd::SendFin {
                stream_id: self.stream_id,
            });
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for KiteStream {
    fn drop(&mut self) {
        if !self.write_closed && !self.read_eof {
            // Best-effort FIN on normal drop
            let _ = self.cmd_tx.send(WriterCmd::SendFin {
                stream_id: self.stream_id,
            });
        }
    }
}

/// Reader loop: reads frames via `H2FrameReader` (single `release_capacity`), runs 4-step validator,
/// delivers events to logical streams, and sends `STREAM_RST` or triggers 0-byte fatal close.
async fn run_carrier_reader(
    recv_stream: h2::RecvStream,
    shared: Arc<Mutex<SharedCarrierState>>,
    cmd_tx: mpsc::UnboundedSender<WriterCmd>,
    incoming_tx: Option<mpsc::UnboundedSender<IncomingKiteStream>>,
    on_profile_applied: Option<ProfileAppliedCallback>,
) {
    let mut reader = H2FrameReader::new(recv_stream);
    loop {
        match reader.next_frame().await {
            Ok(Some(frame)) => {
                let now = Instant::now();
                let now_unix = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();

                let mut first_credit_to_send: Option<(u32, u32)> = None;
                let mut open_to_dispatch: Option<IncomingKiteStream> = None;

                let action = {
                    let mut st = shared.lock().unwrap();
                    let act = st.validator.validate_frame(frame, now, now_unix);
                    match &act {
                        ValidationAction::StreamOpened { stream_id, open } => {
                            let (ev_tx, ev_rx) = mpsc::unbounded_channel();
                            st.stream_sinks.insert(*stream_id, ev_tx);
                            // Server C->S first credit expansion at first writable opportunity (§5.4)
                            if let Some(delta) = st.try_commit_credit_grant(*stream_id, now, true) {
                                first_credit_to_send = Some((*stream_id, delta));
                            }
                            if incoming_tx.is_some() {
                                let stream = KiteStream::new(
                                    *stream_id,
                                    cmd_tx.clone(),
                                    Arc::clone(&shared),
                                    ev_rx,
                                    EndpointRole::Server,
                                );
                                open_to_dispatch = Some(IncomingKiteStream {
                                    stream_id: *stream_id,
                                    open: open.clone(),
                                    stream,
                                });
                            }
                        }
                        ValidationAction::StreamData { stream_id, data, .. } => {
                            if let Some(tx) = st.stream_sinks.get(stream_id) {
                                let _ = tx.send(StreamEvent::Data(data.clone()));
                            }
                        }
                        ValidationAction::StreamFin {
                            stream_id,
                            became_inactive,
                            ..
                        } => {
                            if let Some(tx) = st.stream_sinks.get(stream_id) {
                                let _ = tx.send(StreamEvent::Fin);
                            }
                            if *became_inactive {
                                st.stream_sinks.remove(stream_id);
                            }
                        }
                        ValidationAction::StreamPeerRst {
                            stream_id,
                            err_code,
                        } => {
                            if let Some(tx) = st.stream_sinks.remove(stream_id) {
                                let _ = tx.send(StreamEvent::Rst(*err_code));
                            }
                        }
                        ValidationAction::StreamRst { stream_id, .. } => {
                            st.stream_sinks.remove(stream_id);
                        }
                        _ => {}
                    }
                    act
                };

                match action {
                    ValidationAction::ConnectionFatal(_reason) => {
                        // Step 1 / Step 3 fatal: 0 new output bytes, close carrier immediately!
                        let _ = cmd_tx.send(WriterCmd::FatalAbort);
                        break;
                    }
                    ValidationAction::StreamRst {
                        stream_id,
                        err_code,
                    } => {
                        let _ = cmd_tx.send(WriterCmd::SendRst {
                            stream_id,
                            err_code,
                        });
                    }
                    ValidationAction::StreamPeerRst { stream_id, .. } => {
                        // Do NOT send second RST; purge all unsent frames incl. CREDIT (§5.2)
                        let _ = cmd_tx.send(WriterCmd::PurgeStreamOnPeerRst { stream_id });
                    }
                    ValidationAction::StreamOpened { .. } => {
                        if let Some((sid, delta)) = first_credit_to_send {
                            let _ = cmd_tx.send(WriterCmd::SendCredit {
                                stream_id: sid,
                                delta,
                            });
                        }
                        if let (Some(tx), Some(inc)) = (&incoming_tx, open_to_dispatch) {
                            let _ = tx.send(inc);
                        }
                    }
                    ValidationAction::StreamCredit { stream_id, .. } => {
                        let _ = cmd_tx.send(WriterCmd::CreditUpdated { stream_id });
                    }
                    ValidationAction::ProfileApplied(pp) => {
                        if let Some(cb) = &on_profile_applied {
                            cb(pp.profile_ver, pp.tier_id);
                        }
                    }
                    ValidationAction::SilentDrop
                    | ValidationAction::StreamData { .. }
                    | ValidationAction::StreamFin { .. }
                    | ValidationAction::CarrierDrain { .. } => {}
                }
            }
            Ok(None) => {
                // Verify peer END_STREAM legality (§5.2: fatal truncation if any active stream)
                let ok = {
                    let st = shared.lock().unwrap();
                    st.validator.on_peer_end_stream().is_ok()
                };
                if !ok {
                    let _ = cmd_tx.send(WriterCmd::FatalAbort);
                }
                break;
            }
            Err(_) => {
                let _ = cmd_tx.send(WriterCmd::FatalAbort);
                break;
            }
        }
    }

    // Close all remaining stream event sinks
    let mut st = shared.lock().unwrap();
    st.stream_sinks.clear();
}

/// Queued non-control frame awaiting serialization/transmission.
struct QueuedDataFrame {
    stream_id: u32,
    frame: RawFrame,
    is_fin: bool,
}

/// Queued control frame (high-priority, subject to §5.1 3 dependency invariants).
struct QueuedControlFrame {
    stream_id: u32, // 0 for connection-level frames
    frame: RawFrame,
}

/// Single ordered frame writer enforcing:
/// - Irrevocable StreamID claim right before encoding `OPEN`
/// - 3 control-frame dependency invariants
/// - Purge unsent `DATA`/`FIN` on `RST` (and `CREDIT` on peer `RST`)
/// - State B exact `16,375 B` H2 DATA payload loop (`send_state_b_full_frame`, P0-1)
/// - 10,000 ms zero-progress stall timer when control frames are queued (P1-5)
async fn run_carrier_writer(
    mut send_stream: h2::SendStream<Bytes>,
    mut cmd_rx: mpsc::UnboundedReceiver<WriterCmd>,
    shared: Arc<Mutex<SharedCarrierState>>,
    mut progress: WriteProgressTracker,
    manifest: TierManifest,
    shaping_enabled: bool,
    role: EndpointRole,
) {
    let mut scheduler = TrafficScheduler::new(manifest.clone(), shaping_enabled);
    let mut pending_opens: PendingAdmissionQueue<(
        TargetAddr,
        u16,
        Bytes,
        oneshot::Sender<Result<(u32, mpsc::UnboundedReceiver<StreamEvent>), TransportError>>,
    )> = PendingAdmissionQueue::new(&manifest);

    let mut control_queue: VecDeque<QueuedControlFrame> = VecDeque::new();
    let mut data_queue: VecDeque<QueuedDataFrame> = VecDeque::new();
    let mut data_queue_bytes: usize = 0;
    let mut credit_wait_queues: HashMap<u32, VecDeque<Bytes>> = HashMap::new();
    let mut pending_fin_streams: HashMap<u32, bool> = HashMap::new();

    // State B packing buffer for exact 16,375B H2 DATA payloads
    let mut state_b_buf = BytesMut::with_capacity(STATE_B_H2_DATA_PAYLOAD * 2);

    loop {
        // Wait for first command when completely idle
        if control_queue.is_empty()
            && data_queue.is_empty()
            && pending_opens.is_empty()
            && state_b_buf.is_empty()
        {
            match cmd_rx.recv().await {
                Some(cmd) => {
                    if !handle_writer_cmd(
                        cmd,
                        &shared,
                        &mut control_queue,
                        &mut data_queue,
                        &mut data_queue_bytes,
                        &mut credit_wait_queues,
                        &mut pending_fin_streams,
                        &mut pending_opens,
                        role,
                    ) {
                        return; // FatalAbort: 0 new output bytes
                    }
                }
                None => break,
            }
        }

        // Drain any immediately ready commands without blocking
        while let Ok(cmd) = cmd_rx.try_recv() {
            if !handle_writer_cmd(
                cmd,
                &shared,
                &mut control_queue,
                &mut data_queue,
                &mut data_queue_bytes,
                &mut credit_wait_queues,
                &mut pending_fin_streams,
                &mut pending_opens,
                role,
            ) {
                return;
            }
        }

        let now = Instant::now();

        // Expire any client PendingAdmissionQueue items past 1,500 ms (local-only failure, unnumbered)
        for (_, _, _, reply) in pending_opens.expire(now) {
            let _ = reply.send(Err(TransportError::AdmissionRejected));
        }

        // Admit pending client opens (irrevocable StreamID claim right before encoding OPEN)
        while let Some(entry) = pending_opens.pop_front() {
            let (addr, port, initial_payload, reply) = entry.item;
            let open_res = {
                let mut st = shared.lock().unwrap();
                match st
                    .validator
                    .claim_client_stream_id(initial_payload.len() as u32, now)
                {
                    Some(Ok(sid)) => {
                        let open = StreamOpenPayload {
                            addr,
                            port,
                            initial_payload,
                        };
                        match make_stream_open_frame(sid, &open, 0) {
                            Ok(frame) => {
                                let (ev_tx, ev_rx) = mpsc::unbounded_channel();
                                st.stream_sinks.insert(sid, ev_tx);
                                Ok((sid, frame, ev_rx))
                            }
                            Err(e) => {
                                st.validator.mark_local_rst(sid);
                                Err(TransportError::Frame(e))
                            }
                        }
                    }
                    Some(Err(_)) => Err(TransportError::AdmissionRejected),
                    None => Err(TransportError::CarrierClosed),
                }
            };

            match open_res {
                Ok((sid, frame, ev_rx)) => {
                    data_queue_bytes += frame.encoded_len();
                    data_queue.push_back(QueuedDataFrame {
                        stream_id: sid,
                        frame,
                        is_fin: false,
                    });
                    let _ = reply.send(Ok((sid, ev_rx)));
                }
                Err(e) => {
                    let _ = reply.send(Err(e));
                }
            }
        }

        // Update scheduler state
        let high_wm = {
            let mut st = shared.lock().unwrap();
            let mem = (st.memory_provider)();
            st.watermark.update(mem)
        };
        let total_non_ctrl = data_queue_bytes + state_b_buf.len();
        match scheduler.state {
            ShapingState::StateC => {
                scheduler.step_from_c(now, false, total_non_ctrl, high_wm);
            }
            ShapingState::StateB { .. } => {
                scheduler.update_state_b(now, total_non_ctrl, !pending_opens.is_empty(), high_wm);
            }
            ShapingState::StateA { .. } => {
                scheduler.check_state_a_exit(now, true, !pending_opens.is_empty(), high_wm);
            }
        }

        // 1. High-priority control frames (emitted independently; never packed into State B 16,375B!)
        while let Some(ctrl) = control_queue.pop_front() {
            let mut raw = BytesMut::with_capacity(ctrl.frame.encoded_len());
            if ctrl.frame.encode(&mut raw).is_err() {
                return;
            }
            if send_h2_bytes(
                &mut send_stream,
                raw.freeze(),
                false,
                &mut progress,
                true,
            )
            .await
            .is_err()
            {
                return;
            }
            // Note: After any control frame, State B below re-checks send_stream.capacity() >= 16_375 (P0-1)!
        }

        // 2. Non-control frames (OPEN / DATA / FIN / CHAFF)
        if scheduler.is_state_b() {
            // Pack queued non-control frames into state_b_buf
            while let Some(item) = data_queue.pop_front() {
                data_queue_bytes = data_queue_bytes.saturating_sub(item.frame.encoded_len());
                if item.frame.encode(&mut state_b_buf).is_err() {
                    return;
                }
                if item.is_fin {
                    let mut st = shared.lock().unwrap();
                    st.validator.mark_local_fin_sent(item.stream_id);
                }
            }

            // Emit ONLY exact 16,375 B H2 DATA frames while in State B (P0-1)
            while state_b_buf.len() >= STATE_B_H2_DATA_PAYLOAD {
                let chunk = state_b_buf.split_to(STATE_B_H2_DATA_PAYLOAD).freeze();
                let has_ctrl = !control_queue.is_empty();
                if send_state_b_full_frame(&mut send_stream, chunk, &mut progress, has_ctrl)
                    .await
                    .is_err()
                {
                    return;
                }
                // Check for newly arrived high-priority control frames between 16,375B batches
                while let Ok(cmd) = cmd_rx.try_recv() {
                    if !handle_writer_cmd(
                        cmd,
                        &shared,
                        &mut control_queue,
                        &mut data_queue,
                        &mut data_queue_bytes,
                        &mut credit_wait_queues,
                        &mut pending_fin_streams,
                        &mut pending_opens,
                        role,
                    ) {
                        return;
                    }
                }
                if !control_queue.is_empty() {
                    break;
                }
            }

            // If residual < 16,375 B and no more queued data, pad with CHAFF_NOISE to exact 16,375 B
            // (or wait briefly for hysteresis exit if below 4,096 B)
            if !state_b_buf.is_empty()
                && state_b_buf.len() < STATE_B_H2_DATA_PAYLOAD
                && data_queue.is_empty()
                && !high_wm
            {
                let rem = STATE_B_H2_DATA_PAYLOAD - state_b_buf.len();
                if rem >= 12 {
                    let chaff = make_chaff_frame(rem - 12);
                    if chaff.encode(&mut state_b_buf).is_ok()
                        && state_b_buf.len() == STATE_B_H2_DATA_PAYLOAD
                    {
                        let chunk = state_b_buf.split_to(STATE_B_H2_DATA_PAYLOAD).freeze();
                        if send_state_b_full_frame(
                            &mut send_stream,
                            chunk,
                            &mut progress,
                            !control_queue.is_empty(),
                        )
                        .await
                        .is_err()
                        {
                            return;
                        }
                    }
                }
            }
        } else {
            // State C (or State A flush): flush any residual buffer first, then native h2 writes
            if !state_b_buf.is_empty() {
                let chunk = state_b_buf.split().freeze();
                if send_h2_bytes(
                    &mut send_stream,
                    chunk,
                    false,
                    &mut progress,
                    !control_queue.is_empty(),
                )
                .await
                .is_err()
                {
                    return;
                }
            }
            while let Some(item) = data_queue.pop_front() {
                data_queue_bytes = data_queue_bytes.saturating_sub(item.frame.encoded_len());
                let mut raw = BytesMut::with_capacity(item.frame.encoded_len());
                if item.frame.encode(&mut raw).is_err() {
                    return;
                }
                if item.is_fin {
                    let mut st = shared.lock().unwrap();
                    st.validator.mark_local_fin_sent(item.stream_id);
                }
                if send_h2_bytes(
                    &mut send_stream,
                    raw.freeze(),
                    false,
                    &mut progress,
                    !control_queue.is_empty(),
                )
                .await
                .is_err()
                {
                    return;
                }
            }
        }
    }
}

/// Drain credit-blocked payload chunks (and any deferred FIN) for `stream_id` into `data_queue`.
fn flush_credit_wait_for_stream(
    stream_id: u32,
    shared: &Arc<Mutex<SharedCarrierState>>,
    data_queue: &mut VecDeque<QueuedDataFrame>,
    data_queue_bytes: &mut usize,
    credit_wait_queues: &mut HashMap<u32, VecDeque<Bytes>>,
    pending_fin_streams: &mut HashMap<u32, bool>,
) {
    let mut st = shared.lock().unwrap();
    let Some(active) = st.validator.active_streams.get_mut(&stream_id) else {
        credit_wait_queues.remove(&stream_id);
        pending_fin_streams.remove(&stream_id);
        return;
    };

    if let Some(q) = credit_wait_queues.get_mut(&stream_id) {
        while let Some(mut chunk) = q.pop_front() {
            let avail = active.send_credit.send_credit as usize;
            if avail == 0 {
                q.push_front(chunk);
                break;
            }
            let take = chunk.len().min(avail).min(32_768);
            let piece = chunk.split_to(take);
            if !chunk.is_empty() {
                q.push_front(chunk);
            }
            if active.send_credit.try_consume(piece.len() as u32) {
                if let Ok(seq) = active.take_send_seq() {
                    let frame = make_stream_data_frame(stream_id, seq, piece, 0);
                    *data_queue_bytes += frame.encoded_len();
                    data_queue.push_back(QueuedDataFrame {
                        stream_id,
                        frame,
                        is_fin: false,
                    });
                }
            }
        }
        if q.is_empty() {
            credit_wait_queues.remove(&stream_id);
        }
    }

    // Invariant #2: emit deferred FIN only after all buffered DATA for this stream is queued
    if !credit_wait_queues.contains_key(&stream_id)
        && pending_fin_streams.remove(&stream_id).unwrap_or(false)
        && !active.local_fin_sent
    {
        if let Ok(seq) = active.take_send_seq() {
            let frame = make_stream_fin_frame(stream_id, seq);
            *data_queue_bytes += frame.encoded_len();
            data_queue.push_back(QueuedDataFrame {
                stream_id,
                frame,
                is_fin: true,
            });
        }
    }
}

/// Process one `WriterCmd`. Returns `false` on `FatalAbort` (immediate stop, 0 new output bytes).
#[allow(clippy::too_many_arguments)]
fn handle_writer_cmd(
    cmd: WriterCmd,
    shared: &Arc<Mutex<SharedCarrierState>>,
    control_queue: &mut VecDeque<QueuedControlFrame>,
    data_queue: &mut VecDeque<QueuedDataFrame>,
    data_queue_bytes: &mut usize,
    credit_wait_queues: &mut HashMap<u32, VecDeque<Bytes>>,
    pending_fin_streams: &mut HashMap<u32, bool>,
    pending_opens: &mut PendingAdmissionQueue<(
        TargetAddr,
        u16,
        Bytes,
        oneshot::Sender<Result<(u32, mpsc::UnboundedReceiver<StreamEvent>), TransportError>>,
    )>,
    _role: EndpointRole,
) -> bool {
    match cmd {
        WriterCmd::FatalAbort => return false,
        WriterCmd::OpenStream {
            addr,
            port,
            initial_payload,
            reply,
        } => {
            let approx = 20 + initial_payload.len();
            if let Err((_, _, _, r)) =
                pending_opens.push((addr, port, initial_payload, reply), approx, Instant::now())
            {
                let _ = r.send(Err(TransportError::AdmissionRejected));
            }
        }
        WriterCmd::SendData { stream_id, data } => {
            credit_wait_queues
                .entry(stream_id)
                .or_default()
                .push_back(data);
            flush_credit_wait_for_stream(
                stream_id,
                shared,
                data_queue,
                data_queue_bytes,
                credit_wait_queues,
                pending_fin_streams,
            );
        }
        WriterCmd::SendFin { stream_id } => {
            pending_fin_streams.insert(stream_id, true);
            flush_credit_wait_for_stream(
                stream_id,
                shared,
                data_queue,
                data_queue_bytes,
                credit_wait_queues,
                pending_fin_streams,
            );
        }
        WriterCmd::CreditUpdated { stream_id } => {
            flush_credit_wait_for_stream(
                stream_id,
                shared,
                data_queue,
                data_queue_bytes,
                credit_wait_queues,
                pending_fin_streams,
            );
        }
        WriterCmd::SendRst {
            stream_id,
            err_code,
        } => {
            // Invariant #3: purge all unsent DATA/FIN for this stream before emitting RST
            credit_wait_queues.remove(&stream_id);
            pending_fin_streams.remove(&stream_id);
            data_queue.retain(|q| {
                if q.stream_id == stream_id && q.frame.frame_type != FrameType::StreamOpen {
                    *data_queue_bytes = data_queue_bytes.saturating_sub(q.frame.encoded_len());
                    false
                } else {
                    true
                }
            });
            control_queue.push_back(QueuedControlFrame {
                stream_id,
                frame: make_stream_rst_frame(stream_id, err_code),
            });
        }
        WriterCmd::SendCredit { stream_id, delta } => {
            control_queue.push_back(QueuedControlFrame {
                stream_id,
                frame: make_stream_credit_frame(stream_id, delta),
            });
        }
        WriterCmd::SendDrain { deadline_ms } => {
            {
                let mut st = shared.lock().unwrap();
                st.validator.apply_drain(deadline_ms, Instant::now());
            }
            control_queue.push_back(QueuedControlFrame {
                stream_id: 0,
                frame: crate::frame::make_carrier_drain_frame(deadline_ms),
            });
        }
        WriterCmd::SendProfilePush { payload } => {
            control_queue.push_back(QueuedControlFrame {
                stream_id: 0,
                frame: make_profile_push_frame(payload),
            });
        }
        WriterCmd::PurgeStreamOnPeerRst { stream_id } => {
            // §5.2: receiving valid RST purges ALL unsent frames (DATA/FIN/CREDIT) for that stream
            credit_wait_queues.remove(&stream_id);
            pending_fin_streams.remove(&stream_id);
            data_queue.retain(|q| {
                if q.stream_id == stream_id {
                    *data_queue_bytes = data_queue_bytes.saturating_sub(q.frame.encoded_len());
                    false
                } else {
                    true
                }
            });
            control_queue.retain(|q| q.stream_id != stream_id);
        }
    }
    true
}
