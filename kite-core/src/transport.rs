//! Locked Rust TLS 1.3 (`ring`) + `h2 0.4` transport layer:
//! - Counting `AsyncWrite` stall monitor (P1-5 / P1-7 / Coding Note #4)
//! - State B exact `16,375 B` `poll_capacity` writer with `rem < 12` pad folding & 200ms hysteresis (P0-1 / P0-3)
//! - Full §6.2 State A coalesced RTCD scheduling + State B handshake absorption (P1-2)
//! - Bounded per-stream send buffers with `Poll::Pending` backpressure & `poll_flush` (P0-1)
//! - Process-wide `GlobalCreditBudget` `ΣG` & cross-connection `MemEvict` hooks (P0-2 / P1-14)
//! - Immediate single-call H2 `release_capacity` receive adapter (P0-2 / Coding Note #3)
//! - Zero-output-byte connection-fatal teardown aborting the H2 driver BEFORE dropping streams (P1-8)
//! - Full `CARRIER_DRAIN` deadline timer (`DrainExpired` + `END_STREAM`) (P1-9)

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::{BufMut, Bytes, BytesMut};
use http::{HeaderValue, Method, Request, Uri};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::credit::{GlobalCreditBudget, INIT_STREAM_CREDIT};
use crate::crypto::{
    CryptoError, decode_auth_response_json, decode_one_step_etag, normalize_authority,
    seal_auth_token_with_options, seal_early_once, verify_server_mac_for_version,
    verify_server_mac_v3,
};
use crate::frame::{
    BASE_HEADER_LEN, DRAIN_DEADLINE_MAX_MS, DRAIN_DEADLINE_MIN_MS, ErrCode, FLAG_BUNDLE_OPEN,
    FLAG_EXT_PAD, FLAG_UDP, FrameError, FrameType, MAX_TOTAL_FRAME_LEN, PROFILE_PUSH_PAYLOAD_LEN,
    RawFrame, StreamOpenPayload, TargetAddr, encode_stream_open_payload, make_carrier_drain_frame,
    make_chaff_frame, make_profile_push_frame, make_stream_credit_frame, make_stream_data_frame,
    make_stream_fin_frame, make_stream_rst_frame, stamp_stream_data_header,
};
use crate::scheduler::{PendingAdmissionQueue, ShapingState, TierManifest, TrafficScheduler};
use crate::shape_adv::{
    DEFAULT_CHANNEL_PATH_POOL, DEFAULT_NOISE_PATH_POOL, ShapeAdvConfig,
};
use crate::tls_profile::{
    ClientFingerprint, H2_V1_3_MAX_SEND_BUFFER_SIZE, ResolvedFingerprint,
    build_h2_client_builder_for_fingerprint, build_h2_client_builder_v1_3,
};
use crate::udp::{
    UDP_STREAM_SEND_STALL_TIMEOUT, UdpBoundedQueue, UdpCodecError, UdpPacket, UdpRecordDecoder,
};
use crate::validator::{
    CarrierValidator, EndpointRole, ProfileVerifyContext, StreamKind, ValidationAction,
};
use crate::{
    CONTROL_ZERO_PROGRESS_TIMEOUT_MS, EARLY_PLAINTEXT_MAX, EXPORTER_LABEL, H2_INITIAL_CONN_WINDOW,
    H2_INITIAL_STREAM_WINDOW, H2_MAX_CONCURRENT_STREAMS, H2_MAX_FRAME_SIZE,
    H2_MAX_HEADER_LIST_SIZE, H2_V1_1_INITIAL_CONN_WINDOW, H2_V1_1_INITIAL_STREAM_WINDOW,
    H2_V1_2_INITIAL_CONN_WINDOW, H2_V1_2_INITIAL_STREAM_WINDOW, PATH_SYNC_CHANNEL,
    PATH_SYNC_SESSION, PROTOCOL_VERSION, PROTOCOL_VERSION_V1_1, PROTOCOL_VERSION_V1_2,
    STATE_B_H2_DATA_PAYLOAD, format_auth_cookie_header,
};

/// Default timeout awaiting `200 + ETag` response on v1.2 `0x03` 3-RTT carrier connect (§5.4).
pub const CARRIER_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Hard per-stream outbound send buffer cap when peer credit or H2 window stalls (v1.5 P1-3: 2 MiB;
/// throttled to 128 KiB under server high-watermark so 1C1G memory stays strictly bounded).
pub const MAX_STREAM_SEND_BUF: usize = 2 * 1024 * 1024;
pub const MAX_STREAM_SEND_BUF_HIGH_WM: usize = 128 * 1024;

/// Hard per-carrier queued non-control frame cap so slow H2 delivery propagates backpressure
/// directly into per-stream `StreamSendBuffer`s (v1.5 P1-3: ~1 MiB = 64 full frames).
pub const MAX_CARRIER_DATA_QUEUE_BYTES: usize = 64 * STATE_B_H2_DATA_PAYLOAD; // 1,048,000 B
pub const MAX_CARRIER_DATA_QUEUE_BYTES_HIGH_WM: usize = 8 * STATE_B_H2_DATA_PAYLOAD;

/// Pre-auth server H2 initial stream receive window (V1.6 P1-1: full 16 MiB stream window at byte 0;
/// connection receive window stays strictly capped at 64 KiB until authenticated so pre-auth memory
/// ceiling is 100% unchanged while authenticated uploads hit 16 MiB with 0 SETTINGS ACK delay!).
pub const H2_PREAUTH_INITIAL_STREAM_WINDOW: u32 = H2_V1_2_INITIAL_STREAM_WINDOW; // 16 MiB

/// Atomic wire-level framing telemetry counters exposed via `kite-server` `/stats` (v1.5 P1-5).
#[derive(Debug, Default)]
pub struct CarrierWireCounters {
    pub payload_bytes: AtomicU64,
    pub padding_bytes: AtomicU64,
    pub chaff_bytes: AtomicU64,
    pub frame_count: AtomicU64,
}

impl CarrierWireCounters {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    #[inline]
    pub fn record_frames(&self, frames: &[RawFrame]) {
        let mut payload = 0u64;
        let mut padding = 0u64;
        let mut chaff = 0u64;
        for f in frames {
            match f.frame_type {
                FrameType::StreamData | FrameType::StreamOpen => {
                    payload += f.payload.len() as u64;
                    padding += f.pad_len as u64;
                }
                FrameType::ChaffNoise => {
                    chaff += f.encoded_len() as u64;
                }
                _ => {
                    padding += f.pad_len as u64;
                }
            }
        }
        if payload > 0 {
            self.payload_bytes.fetch_add(payload, Ordering::Relaxed);
        }
        if padding > 0 {
            self.padding_bytes.fetch_add(padding, Ordering::Relaxed);
        }
        if chaff > 0 {
            self.chaff_bytes.fetch_add(chaff, Ordering::Relaxed);
        }
        self.frame_count.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_single_data_frame(&self, payload_len: usize, pad_len: usize) {
        if payload_len > 0 {
            self.payload_bytes
                .fetch_add(payload_len as u64, Ordering::Relaxed);
        }
        if pad_len > 0 {
            self.padding_bytes
                .fetch_add(pad_len as u64, Ordering::Relaxed);
        }
        self.frame_count.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> (u64, u64, u64, u64) {
        (
            self.payload_bytes.load(Ordering::Relaxed),
            self.padding_bytes.load(Ordering::Relaxed),
            self.chaff_bytes.load(Ordering::Relaxed),
            self.frame_count.load(Ordering::Relaxed),
        )
    }
}

/// Maximum single `STREAM_DATA` payload size so any frame fits inside a `16,375 B` State B H2 DATA frame.
pub const MAX_STREAM_DATA_CHUNK: usize = STATE_B_H2_DATA_PAYLOAD - BASE_HEADER_LEN; // 16,363 B

/// State B partial-frame coalesce wait (10 ms per P1-5 spec): holds partial TCP chunks until
/// exact `16,363 B`, stream FIN, or 10 ms upstream pause (keeps bulk CHAFF + padding <= 1%!).
const STATE_B_PARTIAL_COALESCE_WAIT: Duration = Duration::from_millis(10);

/// Maximum consecutive 16,375 B H2 DATA frames emitted per bulk writer tick (16 frames = ~256 KiB).
const BULK_BURST_FRAMES: usize = 16;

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
    #[error("udp codec error: {0}")]
    UdpCodec(#[from] UdpCodecError),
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
    #[error("invalid drain deadline {0}ms (must be in [1000, 60000])")]
    InvalidDrainDeadline(u32),
    #[error("v3 early envelope handshake failed after transmission (data may have been delivered): {0}")]
    EarlyEnvelopeMayHaveBeenDelivered(String),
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
    #[cfg(feature = "test-keylog")]
    {
        cfg.key_log = Arc::new(rustls::KeyLogFile::new());
    }
    Ok(Arc::new(cfg))
}

/// Build explicit `ring` `CryptoProvider` with TLS 1.3 + safe AEAD ECDHE TLS 1.2 suites (Kite v1.4 D6).
///
/// NOTE: TLS 1.2 is enabled on the server ONLY to serve the Cover site to active probes;
/// `kite-server` enforces a hard security boundary rejecting Kite authentication on any
/// connection that did not negotiate BOTH `TLSv1_3` AND `ALPN == h2`!
fn build_dual_stack_ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    use rustls::crypto::ring::cipher_suite;
    let mut provider = rustls::crypto::ring::default_provider();
    provider.cipher_suites = vec![
        cipher_suite::TLS13_AES_128_GCM_SHA256,
        cipher_suite::TLS13_AES_256_GCM_SHA384,
        cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        cipher_suite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    ];
    Arc::new(provider)
}

/// Explicitly build Kite v1.4 dual-stack `rustls::ServerConfig` with a single static cert/key:
/// - Explicit `ring` CryptoProvider with TLS 1.3 + safe AEAD ECDHE TLS 1.2 suites (D6)
/// - ALPN `["h2", "http/1.1"]` (rejects `acme-tls/1`; `http/1.1` & `TLS 1.2` strictly route to Cover!)
/// - `max_early_data_size = 0` (§4.1)
pub fn build_server_tls_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<ServerConfig>, rustls::Error> {
    let provider = build_dual_stack_ring_provider();
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    cfg.max_early_data_size = 0;
    #[cfg(feature = "test-keylog")]
    {
        cfg.key_log = Arc::new(rustls::KeyLogFile::new());
    }
    Ok(Arc::new(cfg))
}

/// Explicitly build Kite v1.4 dual-stack `rustls::ServerConfig` with a hot-reloadable DNS-01 `ResolvesServerCert` (P1-4, D6).
pub fn build_server_tls_config_with_resolver(
    resolver: Arc<dyn rustls::server::ResolvesServerCert>,
) -> Result<Arc<ServerConfig>, rustls::Error> {
    let provider = build_dual_stack_ring_provider();
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    cfg.max_early_data_size = 0;
    #[cfg(feature = "test-keylog")]
    {
        cfg.key_log = Arc::new(rustls::KeyLogFile::new());
    }
    Ok(Arc::new(cfg))
}

/// Strict TLS 1.3-only `ServerConfig` helper retained for callers/tests opting out of TLS 1.2 Cover.
pub fn build_server_tls_config_tls13_only(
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
    #[cfg(feature = "test-keylog")]
    {
        cfg.key_log = Arc::new(rustls::KeyLogFile::new());
    }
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

/// Build v1.1 high-BDP `h2` client Builder (8 MiB stream / 16 MiB conn window for 85ms+ RTT links).
pub fn build_h2_client_builder_v1_1() -> h2::client::Builder {
    let mut b = h2::client::Builder::new();
    b.enable_push(false)
        .initial_window_size(H2_V1_1_INITIAL_STREAM_WINDOW)
        .initial_connection_window_size(H2_V1_1_INITIAL_CONN_WINDOW)
        .max_frame_size(H2_MAX_FRAME_SIZE)
        .max_header_list_size(H2_MAX_HEADER_LIST_SIZE);
    b
}

/// Build `h2` server Builder matching §3.2 / Group A `hyper 1.x` SETTINGS byte-for-byte.
pub fn build_h2_server_builder() -> h2::server::Builder {
    let mut b = h2::server::Builder::new();
    b.initial_window_size(H2_INITIAL_STREAM_WINDOW)
        .initial_connection_window_size(H2_INITIAL_CONN_WINDOW)
        .max_frame_size(H2_MAX_FRAME_SIZE)
        .max_header_list_size(H2_MAX_HEADER_LIST_SIZE)
        .max_concurrent_streams(H2_MAX_CONCURRENT_STREAMS);
    b
}

/// Build v1.2/v1.3 high-BDP `h2` server Builder (16 MiB stream / 32 MiB conn window + full-frame send buffer).
pub fn build_h2_server_builder_v1_2() -> h2::server::Builder {
    let mut b = h2::server::Builder::new();
    b.initial_window_size(H2_V1_2_INITIAL_STREAM_WINDOW)
        .initial_connection_window_size(H2_V1_2_INITIAL_CONN_WINDOW)
        .max_frame_size(H2_MAX_FRAME_SIZE)
        .max_header_list_size(H2_MAX_HEADER_LIST_SIZE)
        .max_concurrent_streams(H2_MAX_CONCURRENT_STREAMS)
        .max_send_buffer_size(H2_V1_3_MAX_SEND_BUFFER_SIZE);
    b
}

/// Build C4 pre-auth `h2` server Builder (v1.5 P0-1 Plan A):
/// - Connection receive window starts strictly at `65,535 B` (64 KiB pre-auth memory ceiling unchanged!)
/// - Initial stream window starts at `6 MiB` (`H2_PREAUTH_INITIAL_STREAM_WINDOW`), eliminating the v1.3/v1.4
///   post-auth `set_initial_window_size` `SettingsAckPending` failure that capped uploads to 0.5 MB/s!
/// - After `ChannelActive`, server immediately expands connection window to 32 MiB via `set_target_window_size`
///   and dynamically upgrades stream window to 16 MiB once the client's `SETTINGS ACK` arrives!
pub fn build_h2_server_builder_preauth() -> h2::server::Builder {
    let mut b = h2::server::Builder::new();
    b.initial_window_size(H2_PREAUTH_INITIAL_STREAM_WINDOW)
        .initial_connection_window_size(65_535)
        .max_frame_size(H2_MAX_FRAME_SIZE)
        .max_header_list_size(H2_MAX_HEADER_LIST_SIZE)
        .max_concurrent_streams(H2_MAX_CONCURRENT_STREAMS)
        .max_send_buffer_size(H2_V1_3_MAX_SEND_BUFFER_SIZE);
    b
}

/// Apply `TCP_NODELAY` on Kite carrier sockets (v1.3 #7: NEVER applies `TCP_NOTSENT_LOWAT`
/// unconditionally to pure-TCP sockets; dynamic LOWAT is toggled ONLY while UDP streams are active!).
pub fn configure_tcp_socket(tcp: &TcpStream) {
    let _ = tcp.set_nodelay(true);
}

/// Dynamic per-carrier `TCP_NOTSENT_LOWAT` controller (v1.3 #7/#10):
/// enables `16 KiB` LOWAT on Linux ONLY while the carrier has >= 1 active UDP stream,
/// and restores `0` (kernel default/unlimited) when UDP streams are absent so TCP throughput & CPU stay peak.
#[derive(Clone, Default)]
pub struct CarrierLowatControl {
    #[cfg(target_os = "linux")]
    fd: Arc<Mutex<Option<std::os::fd::OwnedFd>>>,
    #[cfg(target_os = "linux")]
    active: Arc<AtomicBool>,
    /// When true, `set_udp_lowat` is a no-op (handle used only for delayed-ACK priming).
    #[cfg(target_os = "linux")]
    udp_lowat_disabled: bool,
}

/// Snapshot of Linux `TCP_INFO` fields used for local BBR/RTO health retirement
/// (zero wire bytes, zero protocol changes).
#[derive(Debug, Clone, Copy, Default)]
pub struct TcpHealthSnapshot {
    pub retransmits: u8,
    pub backoff: u8,
    pub snd_cwnd: u32,
    pub total_retrans: u32,
    pub pacing_rate: u64,
    pub delivery_rate: u64,
}

/// Sender-idle gap after which a carrier primes delayed ACKs for the next burst
/// (see [`CarrierLowatControl::prime_delayed_ack`]).
pub const ACK_PRIME_IDLE: Duration = Duration::from_millis(250);

impl CarrierLowatControl {
    #[cfg(target_os = "linux")]
    pub fn from_tcp_stream(tcp: &TcpStream) -> Self {
        use std::os::fd::AsFd;
        let dup = tcp.as_fd().try_clone_to_owned().ok();
        Self {
            fd: Arc::new(Mutex::new(dup)),
            active: Arc::new(AtomicBool::new(false)),
            udp_lowat_disabled: false,
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub fn from_tcp_stream(_tcp: &TcpStream) -> Self {
        Self {}
    }

    /// Handle that only performs [`Self::prime_delayed_ack`] (never touches `TCP_NOTSENT_LOWAT`),
    /// for callers that own a TCP socket but keep default LOWAT behaviour.
    #[cfg(target_os = "linux")]
    pub fn ack_prime_only(tcp: &TcpStream) -> Self {
        let mut ctrl = Self::from_tcp_stream(tcp);
        ctrl.udp_lowat_disabled = true;
        ctrl
    }

    #[cfg(not(target_os = "linux"))]
    pub fn ack_prime_only(_tcp: &TcpStream) -> Self {
        Self {}
    }

    /// Put the carrier socket's receive side into delayed-ACK ("pingpong") mode before the next
    /// burst after an idle gap.
    ///
    /// When a long-idle carrier resumes, the peer's first segment is usually a lone runt (stream
    /// OPEN / reply record). A quick-ACK for that runt alone is classified by the peer's BBR as
    /// "maybe delayed": it clears BBR's idle-restart flag without refreshing the expired `min_rtt`,
    /// so the very next ACK drops the peer into `PROBE_RTT` (cwnd = 4 for >= 200 ms) at the start of
    /// the transfer. With delayed ACKs the runt is acknowledged together with the following
    /// segments, the peer refreshes `min_rtt` and keeps its full rate. Purely a local ACK-timing
    /// option: no bytes, records or frames on the wire change.
    #[cfg(target_os = "linux")]
    pub fn prime_delayed_ack(&self) {
        use std::os::fd::AsRawFd;
        let guard = self.fd.lock().unwrap();
        if let Some(ref owned) = *guard {
            let val: libc::c_int = 0;
            // SAFETY: valid owned TCP fd and properly sized `c_int` option value.
            unsafe {
                let _ = libc::setsockopt(
                    owned.as_raw_fd(),
                    libc::IPPROTO_TCP,
                    libc::TCP_QUICKACK,
                    (&val as *const libc::c_int).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub fn prime_delayed_ack(&self) {}

    /// Read local Linux `TCP_INFO` from the duplicated carrier fd to detect BBR `lt_bw`/policer
    /// or RTO collapse without touching the wire format.
    #[cfg(target_os = "linux")]
    pub fn read_tcp_health(&self) -> Option<TcpHealthSnapshot> {
        #[repr(C)]
        struct LinuxTcpInfoPrefix {
            tcpi_state: u8,
            tcpi_ca_state: u8,
            tcpi_retransmits: u8,
            tcpi_probes: u8,
            tcpi_backoff: u8,
            tcpi_options: u8,
            tcpi_snd_rcv_wscale: u8,
            tcpi_delivery_rate_app_limited: u8,
            tcpi_rto: u32,
            tcpi_ato: u32,
            tcpi_snd_mss: u32,
            tcpi_rcv_mss: u32,
            tcpi_unacked: u32,
            tcpi_sacked: u32,
            tcpi_lost: u32,
            tcpi_retrans: u32,
            tcpi_fackets: u32,
            tcpi_last_data_sent: u32,
            tcpi_last_ack_sent: u32,
            tcpi_last_data_recv: u32,
            tcpi_last_ack_recv: u32,
            tcpi_pmtu: u32,
            tcpi_rcv_ssthresh: u32,
            tcpi_rtt: u32,
            tcpi_rttvar: u32,
            tcpi_snd_ssthresh: u32,
            tcpi_snd_cwnd: u32,
            tcpi_advmss: u32,
            tcpi_reordering: u32,
            tcpi_rcv_rtt: u32,
            tcpi_rcv_space: u32,
            tcpi_total_retrans: u32,
            tcpi_pacing_rate: u64,
            tcpi_max_pacing_rate: u64,
            tcpi_bytes_acked: u64,
            tcpi_bytes_received: u64,
            tcpi_segs_out: u32,
            tcpi_segs_in: u32,
            tcpi_notsent_bytes: u32,
            tcpi_min_rtt: u32,
            tcpi_data_segs_in: u32,
            tcpi_data_segs_out: u32,
            tcpi_delivery_rate: u64,
        }

        use std::os::fd::AsRawFd;
        let guard = self.fd.lock().unwrap();
        let owned = guard.as_ref()?;
        let mut info: LinuxTcpInfoPrefix = unsafe { std::mem::zeroed() };
        let mut optlen = std::mem::size_of::<LinuxTcpInfoPrefix>() as libc::socklen_t;
        // SAFETY: valid owned TCP fd and properly sized output buffer for `TCP_INFO`.
        let rc = unsafe {
            libc::getsockopt(
                owned.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_INFO,
                (&mut info as *mut LinuxTcpInfoPrefix).cast::<libc::c_void>(),
                &mut optlen,
            )
        };
        if rc != 0 || (optlen as usize) < 104 {
            return None;
        }
        let pacing_rate = if (optlen as usize) >= 112 {
            info.tcpi_pacing_rate
        } else {
            0
        };
        let delivery_rate = if (optlen as usize) >= 168 {
            info.tcpi_delivery_rate
        } else {
            0
        };
        Some(TcpHealthSnapshot {
            retransmits: info.tcpi_retransmits,
            backoff: info.tcpi_backoff,
            snd_cwnd: info.tcpi_snd_cwnd,
            total_retrans: info.tcpi_total_retrans,
            pacing_rate,
            delivery_rate,
        })
    }

    #[cfg(not(target_os = "linux"))]
    pub fn read_tcp_health(&self) -> Option<TcpHealthSnapshot> {
        None
    }

    /// Toggle `TCP_NOTSENT_LOWAT` (`16_384` when `enable == true`, `0` kernel default when `false`).
    #[cfg(target_os = "linux")]
    pub fn set_udp_lowat(&self, enable: bool) {
        if self.udp_lowat_disabled {
            return;
        }
        if self.active.swap(enable, Ordering::AcqRel) == enable {
            return;
        }
        use std::os::fd::AsRawFd;
        let guard = self.fd.lock().unwrap();
        if let Some(ref owned) = *guard {
            let val: libc::c_int = if enable { 16_384 } else { 0 };
            // SAFETY: valid owned TCP fd and properly sized `c_int` option value.
            unsafe {
                let _ = libc::setsockopt(
                    owned.as_raw_fd(),
                    libc::IPPROTO_TCP,
                    libc::TCP_NOTSENT_LOWAT,
                    (&val as *const libc::c_int).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub fn set_udp_lowat(&self, _enable: bool) {}

    /// Immediately drop the duplicated fd on carrier teardown so TCP FIN is never delayed.
    #[cfg(target_os = "linux")]
    pub fn close(&self) {
        let _ = self.fd.lock().unwrap().take();
    }

    #[cfg(not(target_os = "linux"))]
    pub fn close(&self) {}
}

/// Handle releasing startup H2 preface coalescing in [`CountingIo`] (v1.3 #4: kills 41 B standalone record).
#[derive(Clone)]
pub struct PrefaceCoalesceHandle {
    armed: Arc<AtomicBool>,
}

impl PrefaceCoalesceHandle {
    pub fn release(&self) {
        self.armed.store(false, Ordering::Release);
    }
}

/// Handle releasing post-handshake H2 control coalescing in [`CountingIo`] (V1.6 P1-9:
/// coalesces `SETTINGS ACK (9B) + WINDOW_UPDATE (13B) + SETTINGS (15B) + padded Kite frame`
/// into ONE randomized TLS record, eliminating fixed 26 B / 45 B post-Finished records!).
pub struct PostAuthCoalesceHandle {
    armed: Arc<AtomicBool>,
    early_wire_bytes: Arc<AtomicU64>,
}

impl PostAuthCoalesceHandle {
    /// Register the H2 wire byte length (`9 + early_envelope.len()`) of an async `EarlyEnvelope`
    /// so `CountingIo` engages Phase-2 coalescing immediately AFTER `EarlyEnvelope` is flushed.
    pub fn expect_early_bytes(&self, bytes: u64) {
        self.early_wire_bytes.store(bytes, Ordering::Release);
    }

    pub fn release(&self) {
        self.armed.store(false, Ordering::Release);
    }
}

impl Drop for PostAuthCoalesceHandle {
    fn drop(&mut self) {
        self.armed.store(false, Ordering::Release);
    }
}

/// Ciphertext batching `AsyncRead + AsyncWrite` wrapper placed underneath `TlsStream` (V1.6 P1-8).
///
/// - Starts disabled (`pass-through`) during TLS handshake so neither `tokio-rustls` nor
///   `tokio-btls` ever depends on handshake-time BIO flushing.
/// - Once `CiphertextBatchEnableHandle::enable()` is called post-handshake, coalesces consecutive
///   16 KiB TLS ciphertext records up to 128 KiB (~8 records) before invoking a single kernel TCP
///   `write()` syscall, cutting syscalls/GB by up to 8x while `poll_flush()` flushes immediately
///   with 0 ms latency!
#[derive(Clone)]
pub struct CiphertextBatchEnableHandle {
    enabled: Arc<AtomicBool>,
}

impl CiphertextBatchEnableHandle {
    pub fn enable(&self) {
        self.enabled.store(true, Ordering::Release);
    }
}

const CIPHERTEXT_BATCH_CAP: usize = 131_072; // 128 KiB (~8 full 16,406 B TLS records)

pub struct CiphertextBatchWriter<T> {
    inner: T,
    buf: Vec<u8>,
    pos: usize,
    enabled: Arc<AtomicBool>,
}

impl<T> CiphertextBatchWriter<T> {
    pub fn new(inner: T) -> (Self, CiphertextBatchEnableHandle) {
        let enabled = Arc::new(AtomicBool::new(false));
        (
            Self {
                inner,
                buf: Vec::new(),
                pos: 0,
                enabled: Arc::clone(&enabled),
            },
            CiphertextBatchEnableHandle { enabled },
        )
    }

    pub fn get_ref(&self) -> &T {
        &self.inner
    }

    pub fn get_mut(&mut self) -> &mut T {
        &mut self.inner
    }

    fn poll_flush_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        T: AsyncWrite + Unpin,
    {
        while self.pos < self.buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.buf[self.pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ciphertext batch writer write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.pos += n;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }
        self.buf.clear();
        self.pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for CiphertextBatchWriter<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for CiphertextBatchWriter<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if !this.enabled.load(Ordering::Acquire) {
            if this.pos < this.buf.len() {
                match this.poll_flush_buf(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {}
                }
            }
            return Pin::new(&mut this.inner).poll_write(cx, data);
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let buffered = this.buf.len() - this.pos;
        // V1.8 P1-6: If empty and incoming write already reaches 64 KiB (>= 4 full TLS records),
        // write directly with 0 copy!
        if buffered == 0 && data.len() >= 65_536 {
            this.buf.clear();
            this.pos = 0;
            return Pin::new(&mut this.inner).poll_write(cx, data);
        }
        // V1.6.1 P0-1: Always flush BEFORE exceeding CIPHERTEXT_BATCH_CAP so slow readers NEVER
        // cause unbounded `Vec<u8>` growth!
        if buffered > 0 && buffered + data.len() > CIPHERTEXT_BATCH_CAP {
            match this.poll_flush_buf(cx) {
                Poll::Pending => {
                    // Compact consumed prefix before checking if partial progress freed enough space
                    let rem = this.buf.len() - this.pos;
                    if this.pos > 0 {
                        if rem > 0 {
                            this.buf.copy_within(this.pos.., 0);
                        }
                        this.buf.truncate(rem);
                        this.pos = 0;
                    }
                    if rem + data.len() > CIPHERTEXT_BATCH_CAP {
                        return Poll::Pending;
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        if data.len() >= 65_536 && this.pos == this.buf.len() {
            this.buf.clear();
            this.pos = 0;
            return Pin::new(&mut this.inner).poll_write(cx, data);
        }
        // V1.8 P1-6: Only compact consumed prefix (`copy_within`) when `buf.len() + data.len()`
        // would exceed `CIPHERTEXT_BATCH_CAP` (cuts unnecessary `copy_within` memcpy by ~8x while
        // keeping `buf.len()` strictly `<= 128 KiB` forever!).
        if this.pos > 0 && this.buf.len() + data.len() > CIPHERTEXT_BATCH_CAP {
            let rem = this.buf.len() - this.pos;
            if rem > 0 {
                this.buf.copy_within(this.pos.., 0);
            }
            this.buf.truncate(rem);
            this.pos = 0;
        } else if this.pos == this.buf.len() {
            this.buf.clear();
            this.pos = 0;
        }
        if this.buf.capacity() < CIPHERTEXT_BATCH_CAP {
            this.buf.reserve(CIPHERTEXT_BATCH_CAP - this.buf.len());
        }
        this.buf.extend_from_slice(data);
        // Once we hit >= 64 KiB (~4 full TLS records), proactively push a non-blocking write!
        if this.buf.len() - this.pos >= 65_536
            && let Poll::Ready(Err(e)) = this.poll_flush_buf(cx)
        {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(data.len()))
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    /// V1.8 P1-6: Zero-copy vectored write fast-path when rustls already batched `>= 32 KiB`
    /// (>= 2 full TLS records) across its `ChunkVecBuffer` slices, eliminating 100% of
    /// `CiphertextBatchWriter` ciphertext `memcpy` during bulk downloads and uploads!
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if !this.enabled.load(Ordering::Acquire) {
            if this.pos < this.buf.len() {
                match this.poll_flush_buf(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {}
                }
            }
            return Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        }
        let total: usize = bufs.iter().map(|b| b.len()).sum();
        if total == 0 {
            return Poll::Ready(Ok(0));
        }
        let buffered = this.buf.len() - this.pos;
        if buffered == 0 && total >= 32_768 {
            this.buf.clear();
            this.pos = 0;
            return Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        }
        // Fallback: copy first non-empty slice into our bounded batch buffer
        for s in bufs {
            if !s.is_empty() {
                return Pin::new(this).poll_write(cx, s);
            }
        }
        Poll::Ready(Ok(0))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.pos < this.buf.len() {
            match this.poll_flush_buf(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.pos < this.buf.len() {
            match this.poll_flush_buf(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// Zero-overhead event-driven wakeup handle wired from [`CountingIo`] to the carrier writer
/// so State B partial-capacity waits wake immediately on TLS write/read progress (v1.3 #8).
#[derive(Clone, Default)]
pub struct IoWakeHandle {
    armed: Arc<AtomicBool>,
    notify: Arc<Mutex<Option<Arc<Notify>>>>,
    /// V1.7 P1-9: When true (active server Kite carrier), a lone 9 B H2 `SETTINGS ACK` is held
    /// momentarily in `CountingIo::coalesce_buf` and merged with the next H2 DATA frame (killing 26 B downlink!).
    ack_coalesce_active: Arc<AtomicBool>,
    ack_held: Arc<AtomicBool>,
}

impl IoWakeHandle {
    pub fn new() -> Self {
        Self {
            armed: Arc::new(AtomicBool::new(false)),
            notify: Arc::new(Mutex::new(None)),
            ack_coalesce_active: Arc::new(AtomicBool::new(false)),
            ack_held: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn bind_notify(&self, notify: Arc<Notify>) {
        *self.notify.lock().unwrap() = Some(notify);
    }

    /// Enable 1-shot lone `SETTINGS ACK` coalescing once server carrier promotes to `ChannelActive` (V1.7 P1-9).
    #[inline]
    pub fn enable_server_ack_coalesce(&self) {
        self.ack_coalesce_active.store(true, Ordering::Release);
    }

    /// Disable lone `SETTINGS ACK` coalescing when server carrier writer exits so teardown never stalls.
    #[inline]
    pub fn disable_server_ack_coalesce(&self) {
        self.ack_coalesce_active.store(false, Ordering::Release);
        self.ack_held.store(false, Ordering::Release);
    }

    #[inline]
    pub fn is_server_ack_coalesce_active(&self) -> bool {
        self.ack_coalesce_active.load(Ordering::Acquire)
    }

    #[inline]
    pub fn mark_server_ack_held(&self) {
        self.ack_held.store(true, Ordering::Release);
        if let Some(ref n) = *self.notify.lock().unwrap() {
            n.notify_one();
        }
    }

    #[inline]
    pub fn take_server_ack_held(&self) -> bool {
        self.ack_held.swap(false, Ordering::AcqRel)
    }

    #[inline]
    pub fn arm(&self) {
        self.armed.store(true, Ordering::Release);
    }

    #[inline]
    pub fn disarm(&self) {
        self.armed.store(false, Ordering::Relaxed);
    }

    #[inline]
    fn maybe_wake(&self) {
        if self.armed.load(Ordering::Relaxed)
            && self.armed.swap(false, Ordering::AcqRel)
            && let Some(ref n) = *self.notify.lock().unwrap()
        {
            n.notify_one();
        }
    }
}

/// Counting `AsyncRead + AsyncWrite` wrapper around `TlsStream` (P1-5, Coding Note #4, v1.3 #4/#8).
///
/// - Tracks actual TLS bytes written for the zero-progress stall monitor.
/// - Optionally coalesces the initial 24 B HTTP/2 client preface (`PRI * HTTP/2.0...`) with
///   `SETTINGS` + `WINDOW_UPDATE` + `HEADERS` + `EarlyEnvelope` into ONE single TLS record (kills 41 B DPI signature!).
/// - Optionally fires `IoWakeHandle` when armed during State B partial-capacity waits.
pub struct CountingIo<T> {
    inner: T,
    written_bytes: Arc<AtomicU64>,
    /// V1.6 P1-9: When `true` (`new_with_coalesce` / `new_with_coalesce_v3`), small writes (< 16 KiB)
    /// coalesce into `coalesce_buf` and flush as ONE TLS record on `poll_flush()` or at 16 KiB,
    /// eliminating split Phase-1 records and standalone 26 B / 45 B H2 control TLS records.
    coalesce_records: bool,
    coalesce_armed: Option<Arc<AtomicBool>>,
    coalesce_buf: BytesMut,
    coalesce_done: bool,
    /// V1.6 P1-9: Becomes `true` only after Phase-1 (`PRI + SETTINGS + WU + HEADERS + DATA(EarlyEnvelope)`)
    /// has been completely flushed to `inner` via `poll_flush`, preventing Phase-2 coalescing from
    /// ever swallowing `EarlyEnvelope` on the second `poll_write`/`poll_write_vectored` call!
    phase1_flushed: bool,
    early_wire_bytes: Option<Arc<AtomicU64>>,
    phase1_target_written: Option<u64>,
    /// V1.6 P1-9: Phase-2 post-handshake coalescer combining `SETTINGS ACK (9B) + WINDOW_UPDATE (13B)
    /// + SETTINGS (15B) + first padded Kite frame` into ONE randomized TLS record (kills 26 B / 45 B!).
    post_auth_armed: Option<Arc<AtomicBool>>,
    post_auth_done: bool,
    io_wake: Option<IoWakeHandle>,
    /// Reusable 16 KiB staging buffer for coalescing vectored writes when `inner.is_write_vectored() == false`
    /// (e.g. `tokio_btls::SslStream`), eliminating 273 + 16145 TLS splits and halving AEAD calls (v1.5 P0-2)!
    vec_buf: Vec<u8>,
}

impl<T> CountingIo<T> {
    pub fn new(inner: T) -> (Self, Arc<AtomicU64>) {
        let counter = Arc::new(AtomicU64::new(0));
        (
            Self {
                inner,
                written_bytes: Arc::clone(&counter),
                coalesce_records: false,
                coalesce_armed: None,
                coalesce_buf: BytesMut::new(),
                coalesce_done: true,
                phase1_flushed: true,
                early_wire_bytes: None,
                phase1_target_written: None,
                post_auth_armed: None,
                post_auth_done: true,
                io_wake: None,
                vec_buf: Vec::with_capacity(16_384),
            },
            counter,
        )
    }

    /// Create a `CountingIo` with startup H2 preface coalescing and event-driven IO wakeup hooks (v1.3 #4/#8).
    pub fn new_with_coalesce(
        inner: T,
    ) -> (Self, Arc<AtomicU64>, PrefaceCoalesceHandle, IoWakeHandle) {
        let counter = Arc::new(AtomicU64::new(0));
        let armed = Arc::new(AtomicBool::new(true));
        let io_wake = IoWakeHandle::new();
        (
            Self {
                inner,
                written_bytes: Arc::clone(&counter),
                coalesce_records: true,
                coalesce_armed: Some(Arc::clone(&armed)),
                coalesce_buf: BytesMut::with_capacity(2048),
                coalesce_done: false,
                phase1_flushed: true,
                early_wire_bytes: None,
                phase1_target_written: None,
                post_auth_armed: None,
                post_auth_done: true,
                io_wake: Some(io_wake.clone()),
                vec_buf: Vec::with_capacity(16_384),
            },
            counter,
            PrefaceCoalesceHandle { armed },
            io_wake,
        )
    }

    /// Create a `CountingIo` with 2-phase coalescing (Phase 1: startup preface + EarlyEnvelope;
    /// Phase 2: post-auth `SETTINGS ACK` + `WINDOW_UPDATE` + `SETTINGS` + first padded Kite frame, V1.6 P1-9).
    pub fn new_with_coalesce_v3(
        inner: T,
    ) -> (
        Self,
        Arc<AtomicU64>,
        PrefaceCoalesceHandle,
        PostAuthCoalesceHandle,
        IoWakeHandle,
    ) {
        let counter = Arc::new(AtomicU64::new(0));
        let armed = Arc::new(AtomicBool::new(true));
        let post_armed = Arc::new(AtomicBool::new(true));
        let early_wire_bytes = Arc::new(AtomicU64::new(0));
        let io_wake = IoWakeHandle::new();
        (
            Self {
                inner,
                written_bytes: Arc::clone(&counter),
                coalesce_records: true,
                coalesce_armed: Some(Arc::clone(&armed)),
                coalesce_buf: BytesMut::with_capacity(2048),
                coalesce_done: false,
                phase1_flushed: false,
                early_wire_bytes: Some(Arc::clone(&early_wire_bytes)),
                phase1_target_written: None,
                post_auth_armed: Some(Arc::clone(&post_armed)),
                post_auth_done: false,
                io_wake: Some(io_wake.clone()),
                vec_buf: Vec::with_capacity(16_384),
            },
            counter,
            PrefaceCoalesceHandle { armed },
            PostAuthCoalesceHandle {
                armed: post_armed,
                early_wire_bytes,
            },
            io_wake,
        )
    }

    /// Create a `CountingIo` with event-driven IO wakeup hook & record coalescing (for server-side carriers, v1.3 #8 + V1.7 P1-9).
    pub fn new_with_io_wake(inner: T) -> (Self, Arc<AtomicU64>, IoWakeHandle) {
        let counter = Arc::new(AtomicU64::new(0));
        let io_wake = IoWakeHandle::new();
        (
            Self {
                inner,
                written_bytes: Arc::clone(&counter),
                coalesce_records: true,
                coalesce_armed: None,
                coalesce_buf: BytesMut::with_capacity(2048),
                coalesce_done: true,
                phase1_flushed: true,
                early_wire_bytes: None,
                phase1_target_written: None,
                post_auth_armed: None,
                post_auth_done: true,
                io_wake: Some(io_wake.clone()),
                vec_buf: Vec::with_capacity(16_384),
            },
            counter,
            io_wake,
        )
    }

    #[inline]
    fn is_coalesce_held(&self) -> bool {
        (!self.coalesce_done
            && self
                .coalesce_armed
                .as_ref()
                .is_some_and(|a| a.load(Ordering::Acquire)))
            || (self.phase1_flushed
                && !self.post_auth_done
                && self
                    .post_auth_armed
                    .as_ref()
                    .is_some_and(|a| a.load(Ordering::Acquire)))
    }

    fn poll_flush_coalesce_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        T: AsyncWrite + Unpin,
    {
        while !self.coalesce_buf.is_empty() {
            let chunk_len = self.coalesce_buf.len().min(16_384);
            match Pin::new(&mut self.inner).poll_write(cx, &self.coalesce_buf[..chunk_len]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "coalesced write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    let _ = self.coalesce_buf.split_to(n);
                    self.written_bytes.fetch_add(n as u64, Ordering::Relaxed);
                    if let Some(ref w) = self.io_wake {
                        w.maybe_wake();
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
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
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(res, Poll::Ready(Ok(()))) && buf.filled().len() > before
            && let Some(ref w) = self.io_wake {
                w.maybe_wake();
            }
        res
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for CountingIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.coalesce_records {
            let this = self.as_mut().get_mut();
            let held = this.is_coalesce_held();
            if this.coalesce_buf.is_empty() && buf.len() >= 16_384 && !held {
                let res = Pin::new(&mut this.inner).poll_write(cx, buf);
                if let Poll::Ready(Ok(n)) = res
                    && n > 0 {
                        this.written_bytes.fetch_add(n as u64, Ordering::Relaxed);
                        if let Some(ref w) = this.io_wake {
                            w.maybe_wake();
                        }
                    }
                return res;
            }
            if this.coalesce_buf.len() + buf.len() < 16_384
                || (held && this.coalesce_buf.len() + buf.len() <= 16_384)
            {
                this.coalesce_buf.extend_from_slice(buf);
                return Poll::Ready(Ok(buf.len()));
            }
            // Reach or exceed 16,384 B: top up to one TLS record and flush!
            // V1.8 P1-10: If a held 9 B SETTINGS ACK precedes a full 16,384 B frame, splitting at
            // 16,384 leaves a 9 B orphan that flushes as a 26 B TLS record -> cap at 16,128 B so
            // the trailing remainder is >= 256 B (0 standalone 26 B downlink records!).
            let combined = this.coalesce_buf.len() + buf.len();
            let flush_target: usize = if !this.coalesce_buf.is_empty()
                && combined > 16_384
                && combined % 16_384 <= 16
            {
                16_128
            } else {
                16_384
            };
            let space = flush_target.saturating_sub(this.coalesce_buf.len());
            if space > 0 {
                let take = buf.len().min(space);
                this.coalesce_buf.extend_from_slice(&buf[..take]);
                if !held {
                    let _ = this.poll_flush_coalesce_buf(cx);
                }
                return Poll::Ready(Ok(take));
            }
            match this.poll_flush_coalesce_buf(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }

        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = res
            && n > 0 {
                self.written_bytes.fetch_add(n as u64, Ordering::Relaxed);
                if let Some(ref w) = self.io_wake {
                    w.maybe_wake();
                }
            }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if !this.coalesce_done {
            let armed = this
                .coalesce_armed
                .as_ref()
                .is_some_and(|a| a.load(Ordering::Acquire));
            if armed {
                return Pin::new(&mut this.inner).poll_flush(cx);
            }
            match this.poll_flush_coalesce_buf(cx) {
                Poll::Ready(Ok(())) => {
                    this.coalesce_done = true;
                    let extra = this
                        .early_wire_bytes
                        .as_ref()
                        .map(|a| a.load(Ordering::Acquire))
                        .unwrap_or(0);
                    this.phase1_target_written = Some(
                        this.written_bytes
                            .load(Ordering::Relaxed)
                            .saturating_add(extra),
                    );
                }
                other => return other,
            }
        }
        if this.coalesce_done && !this.phase1_flushed {
            if !this.coalesce_buf.is_empty() {
                match this.poll_flush_coalesce_buf(cx) {
                    Poll::Ready(Ok(())) => {}
                    other => return other,
                }
            }
            match Pin::new(&mut this.inner).poll_flush(cx) {
                Poll::Ready(Ok(())) => {
                    if this.written_bytes.load(Ordering::Relaxed)
                        >= this.phase1_target_written.unwrap_or(0)
                    {
                        this.phase1_flushed = true;
                    }
                    return Poll::Ready(Ok(()));
                }
                other => return other,
            }
        }
        if this.phase1_flushed && !this.post_auth_done {
            let armed = this
                .post_auth_armed
                .as_ref()
                .is_some_and(|a| a.load(Ordering::Acquire));
            if armed {
                // Flush anything already committed to `inner` (e.g. Phase-1 EarlyEnvelope sitting
                // in CiphertextBatchWriter) while keeping Phase-2 `coalesce_buf` held in CountingIo!
                return Pin::new(&mut this.inner).poll_flush(cx);
            }
            match this.poll_flush_coalesce_buf(cx) {
                Poll::Ready(Ok(())) => {
                    this.post_auth_done = true;
                }
                other => return other,
            }
        }
        if this.coalesce_records && !this.coalesce_buf.is_empty() {
            // V1.7 P1-9: On an active server Kite carrier, hold a lone 9 B `SETTINGS ACK`
            // (reply to client post-auth `win_expand` SETTINGS) for a few microseconds so the
            // writer's next H2 DATA frame (or 1-shot CHAFF_NOISE) merges with it (kills 26 B downlink!).
            let is_lone_settings_ack = this.coalesce_buf.len() == 9
                && this.coalesce_buf[0] == 0
                && this.coalesce_buf[1] == 0
                && this.coalesce_buf[2] == 0
                && this.coalesce_buf[3] == 0x04
                && (this.coalesce_buf[4] & 0x01) != 0;
            if is_lone_settings_ack
                && let Some(ref w) = this.io_wake
                && w.is_server_ack_coalesce_active()
            {
                w.mark_server_ack_held();
                return Pin::new(&mut this.inner).poll_flush(cx);
            }
            match this.poll_flush_coalesce_buf(cx) {
                Poll::Ready(Ok(())) => {}
                other => return other,
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if !this.coalesce_buf.is_empty() {
            match this.poll_flush_coalesce_buf(cx) {
                Poll::Ready(Ok(())) => {}
                other => return other,
            }
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }

    /// v1.5 P0-2: ALWAYS report `true` for vectored writes so `h2` passes header+payload slices together
    /// even over non-vectored TLS streams like `tokio_btls::SslStream` (eliminates 273 + 16145 split!).
    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if self.coalesce_records {
            let total_in: usize = bufs.iter().map(|b| b.len()).sum();
            if total_in == 0 {
                return Poll::Ready(Ok(0));
            }
            let this = self.as_mut().get_mut();
            let held = this.is_coalesce_held();
            if this.coalesce_buf.len() + total_in < 16_384
                || (held && this.coalesce_buf.len() + total_in <= 16_384)
            {
                for b in bufs {
                    this.coalesce_buf.extend_from_slice(b);
                }
                return Poll::Ready(Ok(total_in));
            }
            if !this.coalesce_buf.is_empty() {
                // V1.8 P1-10: Never split a `9 B ACK + 16,384 B DATA` write into `16,384 + 9 B`
                // (which emits a lone 26 B TLS record on flush!). Cap at 16,128 so remainder >= 256 B.
                let combined = this.coalesce_buf.len() + total_in;
                let flush_target: usize = if combined > 16_384 && combined % 16_384 <= 16 {
                    16_128
                } else {
                    16_384
                };
                let space = flush_target.saturating_sub(this.coalesce_buf.len());
                if space > 0 {
                    let mut copied = 0usize;
                    for b in bufs {
                        if b.is_empty() {
                            continue;
                        }
                        let take = b.len().min(space - copied);
                        this.coalesce_buf.extend_from_slice(&b[..take]);
                        copied += take;
                        if copied >= space {
                            break;
                        }
                    }
                    if !held {
                        let _ = this.poll_flush_coalesce_buf(cx);
                    }
                    return Poll::Ready(Ok(copied));
                }
                match this.poll_flush_coalesce_buf(cx) {
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
        }

        // v1.5 P0-2: When inner does NOT natively support vectored writes (e.g. `tokio_btls::SslStream`),
        // coalesce up to one full 16,384 B TLS plaintext record into `vec_buf` and submit ONE `poll_write`!
        if !self.inner.is_write_vectored() {
            let mut non_empty_count = 0usize;
            let mut single_idx = 0usize;
            for (i, s) in bufs.iter().enumerate() {
                if !s.is_empty() {
                    non_empty_count += 1;
                    single_idx = i;
                }
            }
            if non_empty_count == 0 {
                return Poll::Ready(Ok(0));
            }
            if non_empty_count == 1 {
                let res = Pin::new(&mut self.inner).poll_write(cx, &bufs[single_idx]);
                if let Poll::Ready(Ok(n)) = res
                    && n > 0 {
                        self.written_bytes.fetch_add(n as u64, Ordering::Relaxed);
                        if let Some(ref w) = self.io_wake {
                            w.maybe_wake();
                        }
                    }
                return res;
            }
            let this = self.as_mut().get_mut();
            this.vec_buf.clear();
            let mut copied = 0usize;
            for s in bufs {
                if s.is_empty() {
                    continue;
                }
                let take = s.len().min(16_384 - copied);
                this.vec_buf.extend_from_slice(&s[..take]);
                copied += take;
                if copied >= 16_384 {
                    break;
                }
            }
            let res = Pin::new(&mut this.inner).poll_write(cx, &this.vec_buf[..copied]);
            if let Poll::Ready(Ok(n)) = res
                && n > 0 {
                    this.written_bytes.fetch_add(n as u64, Ordering::Relaxed);
                    if let Some(ref w) = this.io_wake {
                        w.maybe_wake();
                    }
                }
            return res;
        }

        let res = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(n)) = res
            && n > 0 {
                self.written_bytes.fetch_add(n as u64, Ordering::Relaxed);
                if let Some(ref w) = self.io_wake {
                    w.maybe_wake();
                }
            }
        res
    }
}

/// Tracks write progress via `CountingIo` TLS bytes written and `h2` capacity advances (P1-5, P1-7).
#[derive(Debug, Clone)]
pub struct WriteProgressTracker {
    tls_written_counter: Arc<AtomicU64>,
    last_tls_written: u64,
    last_progress_at: Instant,
    stall_timeout: Duration,
    control_timer_armed: bool,
}

impl WriteProgressTracker {
    pub fn new(tls_written_counter: Arc<AtomicU64>, stall_timeout: Duration) -> Self {
        let cur = tls_written_counter.load(Ordering::Relaxed);
        Self {
            tls_written_counter,
            last_tls_written: cur,
            last_progress_at: Instant::now(),
            stall_timeout,
            control_timer_armed: false,
        }
    }

    pub fn default_10s(tls_written_counter: Arc<AtomicU64>) -> Self {
        Self::new(
            tls_written_counter,
            Duration::from_millis(CONTROL_ZERO_PROGRESS_TIMEOUT_MS),
        )
    }

    /// P1-7 #1: Anchor the zero-progress timer at `now` when the control queue transitions
    /// from empty -> non-empty, preventing false timeouts after >10s of carrier idle time.
    pub fn anchor_control_queued(&mut self, now: Instant) {
        if !self.control_timer_armed {
            self.last_tls_written = self.tls_written_counter.load(Ordering::Relaxed);
            self.last_progress_at = now;
            self.control_timer_armed = true;
        }
    }

    /// Clear armed flag once all queued control frames have been written.
    pub fn disarm_control_timer(&mut self) {
        self.control_timer_armed = false;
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

    /// Remaining duration before stall triggers; returns `None` ONLY if `CountingIo` has genuinely
    /// made zero progress for the full `stall_timeout` (P1-7 #2).
    pub fn remaining(&mut self, now: Instant) -> Option<Duration> {
        self.observe_tls_progress(now);
        let elapsed = now.saturating_duration_since(self.last_progress_at);
        self.stall_timeout.checked_sub(elapsed)
    }
}

/// P0-1 State B writer: MUST reserve and loop `poll_capacity` until `capacity() >= 16_375`
/// before calling `send_data(chunk_16375, false)`. Never submits early!
///
/// Re-checks `CountingIo` progress on timeout before declaring `ZeroProgressStall` (P1-7 #2).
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

    if has_control_queued {
        progress.anchor_control_queued(Instant::now());
    }

    loop {
        if send_stream.capacity() >= STATE_B_H2_DATA_PAYLOAD {
            break;
        }
        send_stream.reserve_capacity(STATE_B_H2_DATA_PAYLOAD);
        let wait_fut = poll_fn(|cx| send_stream.poll_capacity(cx));
        let cap_opt = if has_control_queued {
            let Some(rem) = progress.remaining(Instant::now()) else {
                return Err(TransportError::ZeroProgressStall);
            };
            match timeout(rem, wait_fut).await {
                Ok(v) => v,
                Err(_) => {
                    // P1-7 #2: Re-check CountingIo before declaring stall!
                    if progress.observe_tls_progress(Instant::now()) {
                        continue;
                    }
                    return Err(TransportError::ZeroProgressStall);
                }
            }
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
/// and enforcing the 10,000 ms zero-progress stall timer when `enforce_stall_timer` is true (P1-7).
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

    if enforce_stall_timer {
        progress.anchor_control_queued(Instant::now());
    }

    while !data.is_empty() {
        let want = data.len().min(STATE_B_H2_DATA_PAYLOAD);
        let avail = if send_stream.capacity() > 0 {
            send_stream.capacity()
        } else {
            send_stream.reserve_capacity(want);
            let wait_fut = poll_fn(|cx| send_stream.poll_capacity(cx));
            let cap_opt = if enforce_stall_timer {
                let Some(rem) = progress.remaining(Instant::now()) else {
                    return Err(TransportError::ZeroProgressStall);
                };
                match timeout(rem, wait_fut).await {
                    Ok(v) => v,
                    Err(_) => {
                        if progress.observe_tls_progress(Instant::now()) {
                            continue;
                        }
                        return Err(TransportError::ZeroProgressStall);
                    }
                }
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

/// P0-3: Pack queued non-control frames into an EXACT `16,375 B` State B H2 DATA payload,
/// cleanly handling `1 <= rem < 12` by folding the remainder into the last frame's `pad_len`.
///
/// Returns `Ok(Some((bytes_16375, emitted_frames_meta)))` when a full `16,375 B` chunk is ready,
/// or `Ok(None)` when `frames` is empty or `high_watermark` prohibits `CHAFF_NOISE` padding
/// (caller exits State B cleanly and flushes residual bytes natively).
pub type StateBPackedChunk = (Bytes, Vec<(FrameType, u32)>);
pub type StateBPackedChunkWithLens = (Bytes, Vec<(FrameType, u32, usize)>);
type OpenStreamReplyPayload = (
    u32,
    mpsc::UnboundedReceiver<StreamEvent>,
    Arc<Mutex<StreamSendBuffer>>,
);
type OpenStreamReplyTx = oneshot::Sender<Result<OpenStreamReplyPayload, TransportError>>;

pub fn pack_state_b_chunk(
    frames: &mut VecDeque<RawFrame>,
    high_watermark: bool,
) -> Result<Option<StateBPackedChunk>, FrameError> {
    Ok(pack_state_b_chunk_with_lens(frames, high_watermark)?.map(|(bytes, meta)| {
        let slim = meta.into_iter().map(|(ft, sid, _)| (ft, sid)).collect();
        (bytes, slim)
    }))
}

/// Zero-copy outbound frame queue item (V1.6 P1-8):
/// - `PreEncodedData` carries a pre-framed `STREAM_DATA` slab whose 12-byte base header was stamped
///   in-place right into `StreamSendBuffer`'s slab -> 0 extra memcpy & 0 heap allocation!
/// - `Raw` handles control frames, `STREAM_OPEN`, `STREAM_FIN`, `CHAFF_NOISE`, or padded/split frames.
enum OutboundFrame {
    PreEncodedData {
        stream_id: u32,
        stream_seq: u32,
        payload_len: usize,
        wire: Bytes,
    },
    Raw(RawFrame),
}

impl OutboundFrame {
    #[inline]
    fn encoded_len(&self) -> usize {
        match self {
            Self::PreEncodedData { wire, .. } => wire.len(),
            Self::Raw(f) => f.encoded_len(),
        }
    }

    #[inline]
    fn frame_type(&self) -> FrameType {
        match self {
            Self::PreEncodedData { .. } => FrameType::StreamData,
            Self::Raw(f) => f.frame_type,
        }
    }

    #[inline]
    fn stream_id(&self) -> u32 {
        match self {
            Self::PreEncodedData { stream_id, .. } => *stream_id,
            Self::Raw(f) => f.stream_id,
        }
    }

    #[inline]
    fn into_raw(self) -> RawFrame {
        match self {
            Self::PreEncodedData {
                stream_id,
                stream_seq,
                wire,
                ..
            } => RawFrame {
                frame_type: FrameType::StreamData,
                flags: 0,
                stream_id,
                stream_seq,
                ext_type: None,
                payload: wire.slice(BASE_HEADER_LEN..),
                pad_len: 0,
            },
            Self::Raw(f) => f,
        }
    }
}

/// Pack queued non-control `OutboundFrame`s into an EXACT `16,375 B` State B H2 DATA payload:
/// - 99.9% bulk fast-path: `OutboundFrame::PreEncodedData` of exact `16,375 B` returns `wire`
///   directly with ZERO memcpy and ZERO heap allocation (V1.6 P1-8)!
fn pack_state_b_chunk_outbound(
    frames: &mut VecDeque<OutboundFrame>,
    high_watermark: bool,
    encode_buf: &mut BytesMut,
    wire_counters: Option<&CarrierWireCounters>,
    meta_out: &mut Vec<(FrameType, u32, usize)>,
) -> Result<Option<Bytes>, FrameError> {
    if frames.is_empty() {
        return Ok(None);
    }

    // Ultra-fast TRUE zero-copy path: pre-framed exact 16,375 B bulk STREAM_DATA!
    if matches!(
        frames.front(),
        Some(OutboundFrame::PreEncodedData { wire, .. }) if wire.len() == STATE_B_H2_DATA_PAYLOAD
    )
        && let Some(OutboundFrame::PreEncodedData {
            stream_id,
            payload_len,
            wire,
            ..
        }) = frames.pop_front()
        {
            if let Some(wc) = wire_counters {
                wc.record_single_data_frame(payload_len, 0);
            }
            meta_out.push((FrameType::StreamData, stream_id, payload_len));
            return Ok(Some(wire));
        }

    // Fast path for exact 16,375 B `RawFrame`
    if let Some(exact) =
        frames.pop_front_if(|f| f.encoded_len() == STATE_B_H2_DATA_PAYLOAD)
    {
        let f = exact.into_raw();
        if let Some(wc) = wire_counters {
            wc.record_frames(std::slice::from_ref(&f));
        }
        encode_buf.clear();
        encode_buf.reserve(STATE_B_H2_DATA_PAYLOAD);
        f.encode(encode_buf)?;
        let data_len = if f.frame_type == FrameType::StreamData {
            f.payload.len()
        } else {
            0
        };
        meta_out.push((f.frame_type, f.stream_id, data_len));
        debug_assert_eq!(encode_buf.len(), STATE_B_H2_DATA_PAYLOAD);
        return Ok(Some(encode_buf.split().freeze()));
    }

    let mut taken: Vec<RawFrame> = Vec::with_capacity(4);
    let mut total = 0usize;

    while let Some(front) = frames.front() {
        let len = front.encoded_len();
        if total + len > STATE_B_H2_DATA_PAYLOAD {
            break;
        }
        total += len;
        taken.push(frames.pop_front().unwrap().into_raw());
    }

    if taken.is_empty() {
        return Ok(None);
    }

    let rem = STATE_B_H2_DATA_PAYLOAD - total;
    if rem > 0 {
        if rem < BASE_HEADER_LEN {
            let last = taken.last_mut().unwrap();
            let already_ext = (last.flags & FLAG_EXT_PAD) != 0 || last.pad_len > 255;
            if already_ext || (last.pad_len as usize + rem) <= 255 {
                last.pad_len += rem as u16;
            } else if rem >= 2 {
                last.flags |= FLAG_EXT_PAD;
                last.pad_len += (rem - 2) as u16;
            } else if taken.len() > 1 {
                let popped = taken.pop().unwrap();
                let new_rem = rem + popped.encoded_len();
                frames.push_front(OutboundFrame::Raw(popped));
                if !high_watermark && new_rem >= BASE_HEADER_LEN {
                    taken.push(make_chaff_frame(new_rem - BASE_HEADER_LEN));
                } else {
                    for f in taken.into_iter().rev() {
                        frames.push_front(OutboundFrame::Raw(f));
                    }
                    return Ok(None);
                }
            } else {
                for f in taken.into_iter().rev() {
                    frames.push_front(OutboundFrame::Raw(f));
                }
                return Ok(None);
            }
        } else if !high_watermark {
            taken.push(make_chaff_frame(rem - BASE_HEADER_LEN));
        } else {
            for f in taken.into_iter().rev() {
                frames.push_front(OutboundFrame::Raw(f));
            }
            return Ok(None);
        }
    }

    if let Some(wc) = wire_counters {
        wc.record_frames(&taken);
    }

    encode_buf.clear();
    encode_buf.reserve(STATE_B_H2_DATA_PAYLOAD);
    for f in &taken {
        f.encode(encode_buf)?;
        let data_len = if f.frame_type == FrameType::StreamData {
            f.payload.len()
        } else {
            0
        };
        meta_out.push((f.frame_type, f.stream_id, data_len));
    }
    debug_assert_eq!(encode_buf.len(), STATE_B_H2_DATA_PAYLOAD);
    Ok(Some(encode_buf.split().freeze()))
}

/// Pack queued non-control frames into an EXACT `16,375 B` State B H2 DATA payload using
/// a reusable caller `encode_buf` & `meta_out` (retained for standalone public helpers/tests).
fn pack_state_b_chunk_into(
    frames: &mut VecDeque<RawFrame>,
    high_watermark: bool,
    encode_buf: &mut BytesMut,
    wire_counters: Option<&CarrierWireCounters>,
    meta_out: &mut Vec<(FrameType, u32, usize)>,
) -> Result<Option<Bytes>, FrameError> {
    let mut outbound: VecDeque<OutboundFrame> = frames.drain(..).map(OutboundFrame::Raw).collect();
    let res = pack_state_b_chunk_outbound(
        &mut outbound,
        high_watermark,
        encode_buf,
        wire_counters,
        meta_out,
    );
    frames.extend(outbound.into_iter().map(OutboundFrame::into_raw));
    res
}

/// Pack queued non-control frames into an EXACT `16,375 B` State B H2 DATA payload,
/// returning `(FrameType, stream_id, stream_data_payload_len)` for exact `poll_flush` tracking.
pub fn pack_state_b_chunk_with_lens(
    frames: &mut VecDeque<RawFrame>,
    high_watermark: bool,
) -> Result<Option<StateBPackedChunkWithLens>, FrameError> {
    let mut tmp = BytesMut::with_capacity(STATE_B_H2_DATA_PAYLOAD);
    let mut meta = Vec::with_capacity(4);
    Ok(
        pack_state_b_chunk_into(frames, high_watermark, &mut tmp, None, &mut meta)?
            .map(|bytes| (bytes, meta)),
    )
}

/// P1-g / F4: Pack queued business frames into one State A RTCD slot of target size `slot_bytes`:
/// - First takes any pre-queued frames in `data_queue` (e.g., newly admitted `STREAM_OPEN`s) that fit.
/// - Then pulls fresh `STREAM_DATA`/`STREAM_FIN` directly from active streams' `StreamSendBuffer`s
///   truncated to the exact remaining slot budget so NO business response frame exceeds `slot_bytes`!
/// - Pads any remaining gap with `pad_len` folding or `CHAFF_NOISE` when not in high-watermark.
#[allow(clippy::too_many_arguments)]
fn pack_state_a_slot(
    shared: &Arc<Mutex<SharedCarrierState>>,
    data_queue: &mut VecDeque<OutboundFrame>,
    data_queue_bytes: &mut usize,
    control_queue: &mut VecDeque<QueuedControlFrame>,
    deferred_after_open: &mut HashMap<u32, Vec<QueuedControlFrame>>,
    queued_open_sids: &HashSet<u32>,
    state_a_emit_queue: &mut VecDeque<RawFrame>,
    progress: &mut WriteProgressTracker,
    rr_cursor: &mut usize,
    slot_bytes: usize,
    high_watermark: bool,
    now: Instant,
) -> Vec<RawFrame> {
    let mut taken: Vec<RawFrame> = Vec::new();
    let mut total = 0usize;

    // 1. Drain any already-queued frames (e.g. STREAM_OPEN) that fit within `slot_bytes`.
    while let Some(front) = data_queue.front() {
        let len = front.encoded_len();
        if total + len > slot_bytes {
            if taken.is_empty() && front.frame_type() == FrameType::StreamOpen {
                let frame = data_queue.pop_front().unwrap().into_raw();
                *data_queue_bytes = data_queue_bytes.saturating_sub(len);
                total += len;
                taken.push(frame);
            }
            break;
        }
        let frame = data_queue.pop_front().unwrap().into_raw();
        *data_queue_bytes = data_queue_bytes.saturating_sub(len);
        total += len;
        taken.push(frame);
        if total >= slot_bytes {
            break;
        }
    }

    // K-7 fix (v1.2 P0 #2 / rc18): Never pull a fresh StreamSeq `K+1` from StreamSendBuffer
    // for any stream that STILL has an earlier frame `K` sitting in `data_queue`!
    let blocked_sids: HashSet<u32> = data_queue
        .iter()
        .filter(|f| f.stream_id() != 0)
        .map(|f| f.stream_id())
        .collect();

    // 2. F4: Pull STREAM_DATA / STREAM_FIN directly from StreamSendBuffers capped to `slot_bytes - total`
    if total < slot_bytes {
        let pulled = pull_stream_frames_bounded(
            shared,
            slot_bytes - total,
            &blocked_sids,
            control_queue,
            deferred_after_open,
            queued_open_sids,
            data_queue,
            data_queue_bytes,
            state_a_emit_queue,
            progress,
            rr_cursor,
            now,
        );
        for f in pulled {
            total += f.encoded_len();
            taken.push(f);
        }
    }

    // 3. Pad any remaining space in the RTCD slot with pad_len folding or CHAFF_NOISE when !high_wm
    if !high_watermark && total < slot_bytes {
        let rem = slot_bytes - total;
        if rem >= BASE_HEADER_LEN {
            taken.push(make_chaff_frame(rem - BASE_HEADER_LEN));
        } else if rem > 0
            && let Some(last) = taken.last_mut() {
                let already_ext = (last.flags & FLAG_EXT_PAD) != 0 || last.pad_len > 255;
                if already_ext || (last.pad_len as usize + rem) <= 255 {
                    last.pad_len += rem as u16;
                } else if rem >= 2 {
                    last.flags |= FLAG_EXT_PAD;
                    last.pad_len += (rem - 2) as u16;
                }
            }
    }

    taken
}

/// P0-2 H2 Receive Adapter: parses Kite frames from `h2::RecvStream` and calls
/// `recv_stream.flow_control().release_capacity(n)` IMMEDIATELY AND EXACTLY ONCE
/// upon reading `n` DATA bytes from `h2` (Coding Note #3).
pub struct H2FrameReader {
    recv_stream: h2::RecvStream,
    /// Zero-copy staging chunk from the most recent `h2` DATA frame when `buf` is empty.
    pending_chunk: Bytes,
    /// Reassembly buffer used only when a Kite frame spans multiple H2 DATA chunks.
    buf: BytesMut,
    eof: bool,
    negotiated_version: u8,
}

impl H2FrameReader {
    pub fn new(recv_stream: h2::RecvStream) -> Self {
        Self::new_with_version(recv_stream, PROTOCOL_VERSION)
    }

    pub fn new_with_version(recv_stream: h2::RecvStream, negotiated_version: u8) -> Self {
        Self::new_with_prelude(recv_stream, negotiated_version, Bytes::new())
    }

    /// Construct an H2 frame reader seeded with any leftover bytes (`prelude_tail`) received
    /// immediately after a v1.2 `0x03` `EarlyEnvelope` in the same H2 DATA chunk (§4.1).
    pub fn new_with_prelude(
        recv_stream: h2::RecvStream,
        negotiated_version: u8,
        prelude_tail: Bytes,
    ) -> Self {
        Self {
            recv_stream,
            pending_chunk: prelude_tail,
            buf: BytesMut::new(),
            eof: false,
            negotiated_version,
        }
    }

    /// Read and decode the next complete `RawFrame` with zero-copy slicing when a frame fits inside
    /// a single `h2` DATA chunk (99.9% of bulk traffic!).
    /// Returns `Ok(None)` cleanly on H2 `END_STREAM` with 0 leftover bytes.
    pub async fn next_frame(&mut self) -> Result<Option<RawFrame>, TransportError> {
        loop {
            if !self.buf.is_empty() {
                if let Some(frame) =
                    RawFrame::try_decode_for_version(&mut self.buf, self.negotiated_version)?
                {
                    return Ok(Some(frame));
                }
            } else if !self.pending_chunk.is_empty() {
                if let Some(frame) = RawFrame::try_decode_from_bytes(
                    &mut self.pending_chunk,
                    self.negotiated_version,
                )? {
                    return Ok(Some(frame));
                }
                // Partial frame at chunk boundary -> move tail into reassembly `buf`
                self.buf.extend_from_slice(&self.pending_chunk);
                self.pending_chunk = Bytes::new();
            }

            if self.eof {
                let trailing = self.buf.len() + self.pending_chunk.len();
                if trailing > 0 {
                    return Err(TransportError::ConnectionFatal(format!(
                        "truncated Kite frame ({trailing} trailing bytes before END_STREAM)"
                    )));
                }
                return Ok(None);
            }

            match self.recv_stream.data().await {
                Some(Ok(chunk)) => {
                    let n = chunk.len();
                    if n > 0 {
                        // P0-2 / Coding Note #3: release_capacity EXACTLY ONCE right here on H2 read.
                        // Never release again upon upper-layer delivery or stream close!
                        let _ = self.recv_stream.flow_control().release_capacity(n);
                        if self.buf.is_empty() {
                            self.pending_chunk = chunk;
                        } else {
                            self.buf.extend_from_slice(&chunk);
                        }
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

/// Client connection configuration for establishing a Kite physical carrier.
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

/// How `0x03` clients present their encrypted `AuthToken` on the HTTP/2 POST channel request (Kite v1.4 D5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialCarrier {
    /// v1.4 default: carries the 123-char `AuthToken` inside variable-length `Cookie: ...; __k=<123..160>`
    /// with NO `Authorization: Bearer` header (eliminates fixed-123 Bearer regex fingerprints).
    Cookie,
    /// Legacy fallback for talking to un-upgraded v1.2/v1.3 servers (`Authorization: Bearer <123>`).
    Authorization,
}

/// Chrome 131 User-Agent string aligned with `BoringTlsProfileSpec::CHROME` (`tls_profile.rs`).
pub const UA_CHROME_131: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

/// Safari 18 User-Agent string aligned with `BoringTlsProfileSpec::SAFARI` (`tls_profile.rs`).
pub const UA_SAFARI_18: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15";

/// Attach fingerprint-consistent browser headers (14–15 headers for Chrome 131, consistent Safari 18
/// headers without Chrome-only `sec-ch-ua*` for Safari) to a `0x03` channel POST request (D3).
pub fn apply_browser_post_headers(
    mut builder: http::request::Builder,
    resolved_fp: ResolvedFingerprint,
    authority: &str,
) -> http::request::Builder {
    let origin = format!("https://{authority}");
    let referer = format!("https://{authority}/");
    match resolved_fp {
        ResolvedFingerprint::Safari => {
            builder = builder
                .header("accept", "*/*")
                .header("accept-encoding", "gzip, deflate, br")
                .header("accept-language", "en-US,en;q=0.9")
                .header("cache-control", "no-cache")
                .header("content-type", "application/json")
                .header("origin", origin)
                .header("pragma", "no-cache")
                .header("referer", referer)
                .header("sec-fetch-dest", "empty")
                .header("sec-fetch-mode", "cors")
                .header("sec-fetch-site", "same-origin")
                .header("user-agent", UA_SAFARI_18);
        }
        ResolvedFingerprint::Chrome | ResolvedFingerprint::Rustls => {
            builder = builder
                .header("accept", "*/*")
                .header("accept-encoding", "gzip, deflate, br, zstd")
                .header("accept-language", "zh-CN,zh;q=0.9,en;q=0.8")
                .header("cache-control", "no-cache")
                .header("content-type", "application/json")
                .header("origin", origin)
                .header("pragma", "no-cache")
                .header("priority", "u=1, i")
                .header("referer", referer)
                .header("sec-ch-ua", r#""Chromium";v="131", "Not_A Brand";v="24""#)
                .header("sec-ch-ua-mobile", "?0")
                .header("sec-ch-ua-platform", r#""Windows""#)
                .header("sec-fetch-dest", "empty")
                .header("sec-fetch-mode", "cors")
                .header("sec-fetch-site", "same-origin")
                .header("user-agent", UA_CHROME_131);
        }
    }
    builder
}

/// Build a realistic browser Cover noise `GET` request matching the resource suffix (`.js`, `.css`,
/// `.ico`, `.webmanifest`, etc.) with >= 12 fingerprint-consistent headers (Kite v1.4 D10).
pub fn build_noise_get_request(
    resolved_fp: ResolvedFingerprint,
    authority: &str,
    path: &str,
) -> Result<Request<()>, http::Error> {
    let uri: Uri = format!("https://{authority}{path}").parse()?;
    let (accept, dest, mode, priority) = if path.ends_with(".js") {
        ("*/*", "script", "no-cors", "u=1")
    } else if path.ends_with(".css") {
        ("text/css,*/*;q=0.1", "style", "no-cors", "u=0")
    } else if path.ends_with(".ico") || path.ends_with(".png") || path.ends_with(".webp") {
        (
            "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8",
            "image",
            "no-cors",
            "u=2, i",
        )
    } else if path.ends_with(".webmanifest") {
        ("*/*", "manifest", "cors", "u=2")
    } else {
        ("*/*", "empty", "cors", "u=1, i")
    };
    let referer = format!("https://{authority}/");
    let mut builder = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header("accept", accept)
        .header("accept-language", "zh-CN,zh;q=0.9,en;q=0.8")
        .header("cache-control", "no-cache")
        .header("pragma", "no-cache")
        .header("referer", referer)
        .header("sec-fetch-dest", dest)
        .header("sec-fetch-mode", mode)
        .header("sec-fetch-site", "same-origin");

    builder = match resolved_fp {
        ResolvedFingerprint::Safari => builder
            .header("accept-encoding", "gzip, deflate, br")
            .header("user-agent", UA_SAFARI_18),
        ResolvedFingerprint::Chrome | ResolvedFingerprint::Rustls => builder
            .header("accept-encoding", "gzip, deflate, br, zstd")
            .header("priority", priority)
            .header("sec-ch-ua", r#""Chromium";v="131", "Not_A Brand";v="24""#)
            .header("sec-ch-ua-mobile", "?0")
            .header("sec-ch-ua-platform", r#""Windows""#)
            .header("user-agent", UA_CHROME_131),
    };
    builder.body(())
}

/// Per-carrier HTTP/2 Cover noise-stream controller (Kite v1.4 D10):
/// every `sample_noise_stream_interval` (`[8, 20]`) real opened streams, issues one concurrent
/// `GET` Cover request on the same H2 connection and cleanly drains its entire body so
/// `h2` NEVER emits `RST_STREAM(CANCEL)`.
struct NoiseStreamController {
    h2_client: h2::client::SendRequest<Bytes>,
    authority: String,
    resolved_fp: ResolvedFingerprint,
    paths: Vec<String>,
    shape_adv: ShapeAdvConfig,
    state: Mutex<(usize, usize)>, // (streams_since_noise, next_threshold)
}

impl NoiseStreamController {
    fn new(
        h2_client: h2::client::SendRequest<Bytes>,
        authority: String,
        resolved_fp: ResolvedFingerprint,
        paths: Vec<String>,
        shape_adv: ShapeAdvConfig,
    ) -> Self {
        let mut rng = rand::thread_rng();
        let next = shape_adv.sample_noise_stream_interval(&mut rng);
        Self {
            h2_client,
            authority,
            resolved_fp,
            paths,
            shape_adv,
            state: Mutex::new((0, next)),
        }
    }

    fn on_stream_opened(&self) {
        if self.paths.is_empty() {
            return;
        }
        let should_fire = {
            let mut g = self.state.lock().unwrap();
            g.0 += 1;
            if g.0 >= g.1 {
                g.0 = 0;
                let mut rng = rand::thread_rng();
                g.1 = self.shape_adv.sample_noise_stream_interval(&mut rng);
                true
            } else {
                false
            }
        };
        if !should_fire {
            return;
        }
        let path = {
            let mut rng = rand::thread_rng();
            self.paths[rng.gen_range(0..self.paths.len())].clone()
        };
        let Ok(req) = build_noise_get_request(self.resolved_fp, &self.authority, &path) else {
            return;
        };
        let cli = self.h2_client.clone();
        tokio::spawn(async move {
            // Poll SendRequest readiness before sending so concurrent stream slots never error!
            let Ok(mut ready_cli) = cli.ready().await else {
                return;
            };
            let Ok((resp_fut, _send)) = ready_cli.send_request(req, true) else {
                return;
            };
            if let Ok(resp) = resp_fut.await {
                let mut body = resp.into_body();
                // Drain entire body with release_capacity so h2 NEVER sends RST_STREAM(CANCEL)!
                while let Some(chunk) = body.data().await {
                    match chunk {
                        Ok(buf) => {
                            let n = buf.len();
                            if n > 0 {
                                let _ = body.flow_control().release_capacity(n);
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        });
    }
}

/// Optional connection protocol & handshake controls (preserves v1.0 `KiteClientConfig` compatibility).
#[derive(Clone)]
pub struct KiteConnectOptions {
    /// Wire protocol version (`0x01` v1.0 legacy pure-TCP, `0x03` v1.2/v1.3/v1.4 default 3-RTT TCP+UDP).
    pub protocol_version: u8,
    /// When `true` and `protocol_version == 0x03`, use true 3-RTT `POST` with `EarlyEnvelope`
    /// and `ETag` `server_mac_v3` verification.
    pub one_step_auth: bool,
    /// Client TLS & HTTP/2 fingerprint profile (`Rustls`, `Auto`, `Chrome`, `Safari`).
    pub fingerprint: ClientFingerprint,
    /// Optional callback invoked when a verified `PROFILE_PUSH` updates `persisted_ver`.
    pub on_profile_applied: Option<ProfileAppliedCallback>,
    /// Optional extra X.509 DER root certificates for `tls-btls` (e.g. local integration tests).
    pub extra_root_certs_der: Vec<Vec<u8>>,
    /// Optional dynamic TCP_NOTSENT_LOWAT controller attached to the underlying TCP socket (v1.3 #7/#10).
    pub lowat_ctrl: CarrierLowatControl,
    /// Credential carrier for `0x03` POST (`Cookie` default in v1.4, `Authorization` legacy fallback; D5).
    pub credential_carrier: CredentialCarrier,
    /// Dynamic channel path pool for `0x03` POST (empty -> `DEFAULT_CHANNEL_PATH_POOL`; D4).
    pub channel_paths: Vec<String>,
    /// Cover noise GET path pool on the same H2 connection (empty -> `DEFAULT_NOISE_PATH_POOL`; D10).
    pub noise_paths: Vec<String>,
    /// Enable concurrent H2 Cover noise GET streams every `[8, 20]` real streams (D10).
    pub noise_streams_enabled: bool,
    /// Kite v1.4 continuous shaping & timing parameters (`rev 3`).
    pub shape_adv: ShapeAdvConfig,
    /// Enable randomized connection lifetime `CARRIER_DRAIN` (`LogNormal(480s, 0.6)`, max `2700s`).
    pub conn_lifetime_enabled: bool,
}

impl Default for KiteConnectOptions {
    fn default() -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            one_step_auth: false,
            fingerprint: ClientFingerprint::Rustls,
            on_profile_applied: None,
            extra_root_certs_der: Vec::new(),
            lowat_ctrl: CarrierLowatControl::default(),
            credential_carrier: CredentialCarrier::Authorization,
            channel_paths: Vec::new(),
            noise_paths: Vec::new(),
            noise_streams_enabled: false,
            shape_adv: ShapeAdvConfig::default(),
            conn_lifetime_enabled: false,
        }
    }
}

/// Single-owner first-frame intent carried inside a Kite v1.2/v1.3/v1.4 (`Version = 0x03`) 3-RTT `EarlyEnvelope` (§5.1, C2).
#[derive(Debug, Clone)]
pub struct FirstFrameIntent {
    pub addr: TargetAddr,
    pub port: u16,
    pub is_udp: bool,
    pub initial: Bytes,
}

impl KiteConnectOptions {
    /// Kite v1.4 (`Version = 0x03`) with true 3-RTT EarlyEnvelope `POST`, browser headers,
    /// variable-length `__k` Cookie credential, dynamic paths, H2 noise streams, native UDP,
    /// 16 MiB credit ceiling, and browser TLS/H2 fingerprint alignment.
    pub fn v1_4() -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION_V1_2,
            one_step_auth: true,
            fingerprint: ClientFingerprint::Auto,
            on_profile_applied: None,
            extra_root_certs_der: Vec::new(),
            lowat_ctrl: CarrierLowatControl::default(),
            credential_carrier: CredentialCarrier::Cookie,
            channel_paths: Vec::new(),
            noise_paths: Vec::new(),
            noise_streams_enabled: true,
            shape_adv: ShapeAdvConfig::default(),
            conn_lifetime_enabled: true,
        }
    }

    /// Kite v1.2/v1.3/v1.4 (`Version = 0x03`) default 3-RTT options.
    pub fn v1_2() -> Self {
        Self::v1_4()
    }

    /// Alias transitioning v1.1 callers to Kite v1.4 (`Version = 0x03`, per D4).
    pub fn v1_1() -> Self {
        Self::v1_4()
    }

    pub fn with_fingerprint(mut self, fingerprint: ClientFingerprint) -> Self {
        self.fingerprint = fingerprint;
        self
    }

    pub fn with_profile_hook(mut self, hook: Option<ProfileAppliedCallback>) -> Self {
        self.on_profile_applied = hook;
        self
    }

    pub fn with_extra_root_certs_der(mut self, certs_der: Vec<Vec<u8>>) -> Self {
        self.extra_root_certs_der = certs_der;
        self
    }

    pub fn with_lowat_ctrl(mut self, lowat_ctrl: CarrierLowatControl) -> Self {
        self.lowat_ctrl = lowat_ctrl;
        self
    }

    pub fn with_credential_carrier(mut self, carrier: CredentialCarrier) -> Self {
        self.credential_carrier = carrier;
        self
    }

    pub fn with_channel_paths(mut self, paths: Vec<String>) -> Self {
        self.channel_paths = paths;
        self
    }

    pub fn with_noise_paths(mut self, paths: Vec<String>) -> Self {
        self.noise_paths = paths;
        self
    }

    pub fn with_noise_streams_enabled(mut self, enabled: bool) -> Self {
        self.noise_streams_enabled = enabled;
        self
    }

    pub fn with_shape_adv(mut self, shape_adv: ShapeAdvConfig) -> Self {
        self.shape_adv = shape_adv;
        self
    }

    pub fn with_conn_lifetime_enabled(mut self, enabled: bool) -> Self {
        self.conn_lifetime_enabled = enabled;
        self
    }
}

/// Per-stream bounded outbound send buffer providing true `Poll::Pending` backpressure for TCP,
/// pre-framed zero-copy `16,375 B` slabs (12 B header headroom + payload, V1.6 P1-8),
/// global outbound budget accounting (V1.6 P1-7), and bounded head-drop semantics for UDP streams.
struct StreamSendBuffer {
    /// Pre-framed TCP slabs: each `BytesMut` holds `[0..12]` reserved Kite base-header headroom
    /// followed by `1..=MAX_STREAM_DATA_CHUNK` payload bytes (total `<= STATE_B_H2_DATA_PAYLOAD`).
    chunks: VecDeque<BytesMut>,
    /// Present for UDP streams (512 KiB / 250ms head-drop + 15s stall timeout).
    udp_queue: Option<UdpBoundedQueue>,
    buffered_bytes: usize,
    written_total: u64,
    flushed_total: u64,
    fin_requested: bool,
    fin_queued: bool,
    /// True while this stream's ID is already queued in `SharedCarrierState::ready_send_sids` (v1.3 #7).
    ready_queued: bool,
    closed_err: Option<io::ErrorKind>,
    write_waker: Option<Waker>,
    flush_waker: Option<Waker>,
    /// Carrier-wide atomic count of streams with an armed `flush_waker` (O(1) `has_any_flush_waiter`, v1.3 #7).
    flush_counter: Arc<AtomicUsize>,
    /// Process-wide outbound buffer budget for P1-7 global RSS capping.
    global_budget: Arc<GlobalCreditBudget>,
}

impl StreamSendBuffer {
    fn new_with_kind(
        kind: StreamKind,
        flush_counter: Arc<AtomicUsize>,
        global_budget: Arc<GlobalCreditBudget>,
    ) -> Self {
        Self {
            chunks: VecDeque::new(),
            udp_queue: match kind {
                StreamKind::Tcp => None,
                StreamKind::Udp => Some(UdpBoundedQueue::new()),
            },
            buffered_bytes: 0,
            written_total: 0,
            flushed_total: 0,
            fin_requested: false,
            fin_queued: false,
            ready_queued: false,
            closed_err: None,
            write_waker: None,
            flush_waker: None,
            flush_counter,
            global_budget,
        }
    }

    /// Append TCP payload bytes into pre-framed `16,375 B` slabs (12-byte header headroom at `[0..12]`),
    /// coalescing into any partial tail slab first and batch-allocating remaining slabs in ONE allocation!
    /// When `already_reserved` is true, caller already atomically reserved `src.len()` in `global_budget`.
    fn push_tcp_preframed_inner(&mut self, mut src: &[u8], already_reserved: bool) {
        if src.is_empty() {
            return;
        }
        let added = src.len();
        if let Some(tail) = self.chunks.back_mut() {
            let room = STATE_B_H2_DATA_PAYLOAD.saturating_sub(tail.len());
            if room > 0 {
                let take = src.len().min(room);
                tail.extend_from_slice(&src[..take]);
                src = &src[take..];
            }
        }
        if !src.is_empty() {
            let num_slabs = src.len().div_ceil(MAX_STREAM_DATA_CHUNK);
            let total_cap = num_slabs * BASE_HEADER_LEN + src.len();
            let mut arena = BytesMut::with_capacity(total_cap);
            while !src.is_empty() {
                let take = src.len().min(MAX_STREAM_DATA_CHUNK);
                arena.extend_from_slice(&[0u8; BASE_HEADER_LEN]);
                arena.extend_from_slice(&src[..take]);
                let slab = arena.split_to(BASE_HEADER_LEN + take);
                self.chunks.push_back(slab);
                src = &src[take..];
            }
        }
        self.buffered_bytes += added;
        self.written_total += added as u64;
        if !already_reserved {
            self.global_budget.add_outbound_buffered(added);
        }
    }

    fn push_tcp_preframed_prereserved(&mut self, src: &[u8]) {
        self.push_tcp_preframed_inner(src, true);
    }

    /// V1.6.1 P0-2 / V1.7.1 P1-2 / V1.8 P1-6: Push an already pre-framed `BytesMut` slab
    /// (`[0..12]` header headroom + `payload_len` bytes already reserved in `global_budget`) with ZERO `memcpy`!
    fn push_preframed_slab_prereserved(&mut self, slab: BytesMut) {
        let added = slab.len().saturating_sub(BASE_HEADER_LEN);
        if added == 0 {
            return;
        }
        // Coalesce tiny reads into a partial tail slab only when both fit in one 16,375 B frame
        // and the incoming slab is small (< 4 KiB) so bulk 16 KiB reads stay strictly 0-copy!
        if added < 4096
            && let Some(tail) = self.chunks.back_mut()
            && tail.len() + added <= STATE_B_H2_DATA_PAYLOAD
        {
            tail.extend_from_slice(&slab[BASE_HEADER_LEN..]);
        } else {
            self.chunks.push_back(slab);
        }
        self.buffered_bytes += added;
        self.written_total += added as u64;
    }

    #[inline]
    fn sub_buffered(&mut self, n: usize) {
        let actual = n.min(self.buffered_bytes);
        self.buffered_bytes -= actual;
        self.global_budget.sub_outbound_buffered(actual);
    }

    #[inline]
    fn set_udp_buffered(&mut self, new_total: usize) {
        if new_total > self.buffered_bytes {
            self.global_budget
                .add_outbound_buffered(new_total - self.buffered_bytes);
        } else if self.buffered_bytes > new_total {
            self.global_budget
                .sub_outbound_buffered(self.buffered_bytes - new_total);
        }
        self.buffered_bytes = new_total;
    }

    fn set_flush_waker(&mut self, waker: Waker) {
        if self.flush_waker.replace(waker).is_none() {
            self.flush_counter.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn take_flush_waker(&mut self) -> Option<Waker> {
        let w = self.flush_waker.take();
        if w.is_some() {
            self.flush_counter.fetch_sub(1, Ordering::Relaxed);
        }
        w
    }

    fn wake_all(&mut self) {
        if let Some(w) = self.write_waker.take() {
            w.wake();
        }
        if let Some(w) = self.take_flush_waker() {
            w.wake();
        }
    }

    fn close_with_error(&mut self, kind: io::ErrorKind) {
        if self.closed_err.is_none() {
            self.closed_err = Some(kind);
        }
        self.chunks.clear();
        if let Some(uq) = self.udp_queue.as_mut() {
            uq.clear();
        }
        if self.buffered_bytes > 0 {
            self.global_budget.sub_outbound_buffered(self.buffered_bytes);
            self.buffered_bytes = 0;
        }
        self.ready_queued = false;
        self.wake_all();
    }
}

impl Drop for StreamSendBuffer {
    fn drop(&mut self) {
        let _ = self.take_flush_waker();
        if self.buffered_bytes > 0 {
            self.global_budget.sub_outbound_buffered(self.buffered_bytes);
            self.buffered_bytes = 0;
        }
    }
}

/// Internal control commands sent to the carrier writer task.
enum WriterCmd {
    /// Client open request (pre-validated before entering PendingAdmissionQueue; P1-4, F1).
    OpenStream {
        open: StreamOpenPayload,
        encoded_payload: Bytes,
        is_udp: bool,
        reservation: Option<StreamSlotReservation>,
        reply: OpenStreamReplyTx,
    },
    /// Server-side notification that first verified `STREAM_OPEN` arrived (enters State A; P1-2).
    ServerOpenReceived,
    /// Local `STREAM_RST` for an active stream (purges unsent DATA/FIN; respects OPEN ordering P1-3).
    SendRst { stream_id: u32, err_code: ErrCode },
    /// Control frame `STREAM_CREDIT` committed atomically under carrier state lock.
    SendCredit { stream_id: u32, delta: u32 },
    /// Connection-level `CARRIER_DRAIN` (validated `[1_000, 60_000]` ms).
    SendDrain { deadline_ms: u32 },
    /// Server-to-client pre-signed 76-byte `PROFILE_PUSH` frame (`0x9`).
    SendProfilePush { payload: [u8; PROFILE_PUSH_PAYLOAD_LEN] },
    /// Purge all queued frames (including CREDIT) for a stream after receiving peer `STREAM_RST`.
    PurgeStreamOnPeerRst { stream_id: u32 },
    /// Notify writer that `send_credit` increased or stream send buffer has new data/FIN.
    WakeData,
    /// Re-evaluate credit expansion across all active streams (called on high-watermark exit; P0-2).
    ReevaluateCredits,
    /// Immediately terminate carrier with 0 new output bytes (Step 1 / Step 3 fatal; P1-8).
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

/// Handle used to abort the underlying H2 connection driver BEFORE dropping H2 streams on fatal error (P1-8).
#[derive(Clone, Default)]
pub struct ConnectionAbortHandle {
    tx: Arc<Mutex<Option<oneshot::Sender<()>>>>,
}

impl ConnectionAbortHandle {
    pub fn new() -> (Self, oneshot::Receiver<()>) {
        let (tx, rx) = oneshot::channel();
        (
            Self {
                tx: Arc::new(Mutex::new(Some(tx))),
            },
            rx,
        )
    }

    pub fn abort(&self) {
        if let Some(tx) = self.tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
    }
}

/// RAII reservation of one active stream slot on a `KiteClientCarrier` (F1).
///
/// Atomically accounts for an in-flight `open_stream` before admission so concurrent client
/// callers exceeding 128 streams cleanly overflow to a second carrier without racing!
pub struct StreamSlotReservation {
    shared: Arc<Mutex<SharedCarrierState>>,
    is_udp: bool,
    active: bool,
}

impl StreamSlotReservation {
    fn consume_locked(&mut self, st: &mut SharedCarrierState) {
        if self.active {
            self.active = false;
            st.pending_stream_reservations = st.pending_stream_reservations.saturating_sub(1);
            if self.is_udp {
                st.pending_udp_reservations = st.pending_udp_reservations.saturating_sub(1);
            }
        }
    }
}

impl Drop for StreamSlotReservation {
    fn drop(&mut self) {
        if self.active {
            self.active = false;
            let mut st = self.shared.lock().unwrap();
            st.pending_stream_reservations = st.pending_stream_reservations.saturating_sub(1);
            if self.is_udp {
                st.pending_udp_reservations = st.pending_udp_reservations.saturating_sub(1);
            }
        }
    }
}

struct SharedCarrierState {
    validator: CarrierValidator,
    stream_sinks: HashMap<u32, mpsc::UnboundedSender<StreamEvent>>,
    stream_send_bufs: HashMap<u32, Arc<Mutex<StreamSendBuffer>>>,
    /// Ready-to-send streams FIFO (v1.3 #7 CPU fix: writer ONLY visits ready streams, 0 idle scans!).
    ready_send_sids: VecDeque<u32>,
    /// Active UDP stream IDs (O(0) on TCP-only carriers & drives dynamic `TCP_NOTSENT_LOWAT`, v1.3 #7/#10).
    udp_sids: HashSet<u32>,
    /// Streams with `consumed_unreported > 0` awaiting credit replenishment (O(active_pending), v1.3 #7).
    credit_pending_sids: HashSet<u32>,
    /// O(1) atomic count of active `poll_flush` waiters across all streams on this carrier (v1.3 #7).
    active_flush_waiters: Arc<AtomicUsize>,
    /// Dynamic Linux `TCP_NOTSENT_LOWAT` controller (enabled ONLY while `!udp_sids.is_empty()`).
    lowat_ctrl: CarrierLowatControl,
    /// In-flight client `StreamSlotReservation` count not yet inserted into `validator.active_streams` (F1).
    pending_stream_reservations: usize,
    /// In-flight client UDP `StreamSlotReservation` count (v1.1 P0-5: enforces 32 UDP/carrier cap).
    pending_udp_reservations: usize,
    /// Max pending un-admitted OPENs allowed before overflowing to another carrier when shaping is ON (F1).
    max_pending_opens: usize,
    shaping_enabled: bool,
    /// Process-wide (node-level) `ΣG` & cached cgroup memory budget (P0-2, P1-14).
    /// Note (P2-16): For client-side carriers, `memory_current` remains 0 because cgroup
    /// budget governance applies to the 1C1G server node.
    global_budget: Arc<GlobalCreditBudget>,
    /// Handle to abort the H2 connection driver on Step 1/Step 3 fatal (P1-8).
    conn_abort: ConnectionAbortHandle,
    /// Last activity timestamp (stream open, data rx/tx, close) for K-4 idle carrier reclamation.
    last_activity: Instant,
    /// Negotiated wire protocol version (`0x01` or `0x03`).
    protocol_version: u8,
    /// Soft connection-lifetime retirement flag (v1.5 P1-1): once true, pool stops allocating NEW
    /// streams to this carrier while existing active streams run to natural completion (0 forced RST!).
    soft_retired: bool,
    /// Cumulative payload bytes moved across active streams on this carrier (reset when idle);
    /// lets client pool keep small interactive requests on 1–2 warm Chrome-like carriers while
    /// spreading bulk flows (>= 64 KiB) across up to 4 physical carriers!
    active_bulk_bytes: Arc<AtomicU64>,
    /// Lifetime payload bytes received/transmitted on this carrier (never reset when idle)
    /// so client pool prefers BBR-warmed healthy carriers over cold prewarmed carriers for d1/u1.
    total_rx_bytes: Arc<AtomicU64>,
    total_tx_bytes: Arc<AtomicU64>,
}

impl SharedCarrierState {
    fn register_stream_kind(&mut self, stream_id: u32, is_udp: bool) {
        if is_udp {
            let was_empty = self.udp_sids.is_empty();
            self.udp_sids.insert(stream_id);
            if was_empty {
                self.lowat_ctrl.set_udp_lowat(true);
            }
        }
    }

    fn unregister_stream_metadata(&mut self, stream_id: u32) {
        self.credit_pending_sids.remove(&stream_id);
        if self.udp_sids.remove(&stream_id) && self.udp_sids.is_empty() {
            self.lowat_ctrl.set_udp_lowat(false);
        }
    }

    /// Push `stream_id` into `ready_send_sids` if its `StreamSendBuffer` is not already queued.
    fn enqueue_ready_stream(&mut self, stream_id: u32) {
        if let Some(sb_arc) = self.stream_send_bufs.get(&stream_id) {
            let mut sb = sb_arc.lock().unwrap();
            if !sb.ready_queued
                && (sb.buffered_bytes > 0
                    || sb.fin_requested
                    || sb.udp_queue.as_ref().is_some_and(|uq| !uq.is_empty()))
            {
                sb.ready_queued = true;
                self.ready_send_sids.push_back(stream_id);
            }
        }
    }

    /// Remove an active stream and subtract its remaining `granted_unconsumed` from process-wide `ΣG` (P0-2).
    fn remove_active_stream_accounted(&mut self, stream_id: u32) -> bool {
        self.unregister_stream_metadata(stream_id);
        if let Some(removed) = self.validator.active_streams.remove(&stream_id) {
            self.global_budget
                .sub_granted(removed.recv_credit.granted_unconsumed as u64);
            true
        } else {
            false
        }
    }

    /// Release all remaining active streams' `G` from `global_budget` on carrier teardown.
    fn release_all_granted_to_global(&mut self) {
        let mut sum = 0u64;
        for (_, st) in self.validator.active_streams.drain() {
            sum += st.recv_credit.granted_unconsumed as u64;
        }
        self.global_budget.sub_granted(sum);
        self.udp_sids.clear();
        self.credit_pending_sids.clear();
        self.ready_send_sids.clear();
        self.lowat_ctrl.close();
    }

    /// Atomically compute & commit `STREAM_CREDIT` under the single per-connection credit lock
    /// using demand-driven target growth and exponential backoff on `delta == 0` (R-1 & P1 #9).
    fn try_commit_credit_grant(
        &mut self,
        stream_id: u32,
        now: Instant,
        force_first: bool,
    ) -> Option<u32> {
        let active_count = self.validator.active_streams.len();
        let has_headroom = self.protocol_version >= PROTOCOL_VERSION_V1_2
            && active_count <= 16
            && self.global_budget.has_fast_init_headroom();
        let st = self.validator.active_streams.get_mut(&stream_id)?;
        if !force_first && !st.recv_credit.should_replenish_auto(now) {
            if st.recv_credit.consumed_unreported > 0 {
                self.credit_pending_sids.insert(stream_id);
            }
            return None;
        }
        let live = st.recv_credit.live_ceiling();
        let max_c = st.recv_credit.max_credit;
        let desired = st
            .recv_credit
            .desired_target_window_scaled(force_first, active_count, has_headroom);
        let (delta, eff_win) = self
            .global_budget
            .try_reserve_grant_for_target(live, desired, max_c);
        if delta > 0 {
            st.recv_credit.commit_grant(delta, eff_win, now);
            self.credit_pending_sids.remove(&stream_id);
            Some(delta)
        } else {
            // R-1 fix: Never leave next_fallback_deadline() in the past when budget is saturated!
            if st.recv_credit.consumed_unreported > 0 {
                st.recv_credit.record_grant_deferred(now);
                self.credit_pending_sids.insert(stream_id);
            }
            None
        }
    }

    /// Re-evaluate credit expansion for every active stream (invoked on high-watermark exit or fallback wakeup).
    fn collect_due_credit_grants(&mut self, now: Instant, force_expand: bool) -> Vec<(u32, u32)> {
        let ids: Vec<u32> = if force_expand {
            for st in self.validator.active_streams.values_mut() {
                st.recv_credit.reset_retry_backoff();
            }
            self.validator.active_streams.keys().copied().collect()
        } else {
            if self.credit_pending_sids.is_empty() {
                return Vec::new();
            }
            self.credit_pending_sids.iter().copied().collect()
        };
        let mut out = Vec::new();
        for sid in ids {
            if let Some(delta) = self.try_commit_credit_grant(sid, now, force_expand) {
                out.push((sid, delta));
            }
        }
        out
    }

    /// O(1) check whether any active stream currently has a pending `poll_flush` waiter (v1.3 #7).
    #[inline]
    fn has_any_flush_waiter(&self) -> bool {
        self.active_flush_waiters.load(Ordering::Relaxed) > 0
    }

    /// Earliest UDP 15s send-stall deadline across active UDP streams (O(0) on TCP-only carriers; v1.3 #7).
    fn next_udp_stall_deadline(&self) -> Option<Instant> {
        if self.udp_sids.is_empty() {
            return None;
        }
        let mut earliest: Option<Instant> = None;
        for sid in &self.udp_sids {
            if let Some(sb) = self.stream_send_bufs.get(sid) {
                let g = sb.lock().unwrap();
                if let Some(uq) = g.udp_queue.as_ref()
                    && let Some(dl) = uq.next_stall_deadline(UDP_STREAM_SEND_STALL_TIMEOUT) {
                        earliest = Some(match earliest {
                            Some(cur) => cur.min(dl),
                            None => dl,
                        });
                    }
            }
        }
        earliest
    }

    /// Earliest credit fallback deadline across streams with `consumed_unreported > 0` (v1.3 #7).
    /// Returns `None` in O(1) when `credit_pending_sids` is empty!
    fn next_credit_fallback_deadline(&self) -> Option<Instant> {
        if self.credit_pending_sids.is_empty() {
            return None;
        }
        let mut earliest: Option<Instant> = None;
        for sid in &self.credit_pending_sids {
            if let Some(st) = self.validator.active_streams.get(sid)
                && let Some(dl) = st.recv_credit.next_fallback_deadline() {
                    earliest = Some(match earliest {
                        Some(cur) => cur.min(dl),
                        None => dl,
                    });
                }
        }
        earliest
    }

    /// Close all stream sinks with explicit `Rst(Refused)` and wake all blocked writers on teardown (P1-a).
    fn close_all_streams(&mut self) {
        self.release_all_granted_to_global();
        for (_, tx) in self.stream_sinks.drain() {
            let _ = tx.send(StreamEvent::Rst(ErrCode::Refused));
        }
        for (_, sb) in self.stream_send_bufs.drain() {
            sb.lock().unwrap().close_with_error(io::ErrorKind::BrokenPipe);
        }
    }
}

/// Client-side handle to an established physical Kite carrier (one TLS 1.3 + H2 connection).
#[derive(Clone)]
pub struct KiteClientCarrier {
    cmd_tx: mpsc::UnboundedSender<WriterCmd>,
    writer_notify: Arc<Notify>,
    shared: Arc<Mutex<SharedCarrierState>>,
    _h2_client: Arc<h2::client::SendRequest<Bytes>>,
    noise_ctrl: Option<Arc<NoiseStreamController>>,
}

impl KiteClientCarrier {
    /// Connect TCP -> TLS 1.3 (`ring`, ALPN `h2`) -> `GET /v1/sync/session` (two-step KEM + `server_mac`)
    /// -> `POST /v1/sync/channel` on the EXACT SAME physical `TlsStream` connection (§1.2, §4.2).
    pub async fn connect(cfg: KiteClientConfig) -> Result<Self, TransportError> {
        let tcp = TcpStream::connect(&cfg.server_addr).await?;
        configure_tcp_socket(&tcp);
        Self::connect_over_stream_with_options(tcp, cfg, KiteConnectOptions::default()).await
    }

    /// Connect using explicit v1.0 / v1.1 protocol & handshake options (e.g. Option B 3-RTT auth).
    pub async fn connect_with_options(
        cfg: KiteClientConfig,
        opts: KiteConnectOptions,
    ) -> Result<Self, TransportError> {
        let tcp = TcpStream::connect(&cfg.server_addr).await?;
        configure_tcp_socket(&tcp);
        Self::connect_over_stream_with_options(tcp, cfg, opts).await
    }

    /// Connect with an optional callback invoked whenever a verified `PROFILE_PUSH` updates `persisted_ver`.
    pub async fn connect_with_profile_hook(
        cfg: KiteClientConfig,
        on_profile_applied: Option<ProfileAppliedCallback>,
    ) -> Result<Self, TransportError> {
        let tcp = TcpStream::connect(&cfg.server_addr).await?;
        configure_tcp_socket(&tcp);
        Self::connect_over_stream_with_options(
            tcp,
            cfg,
            KiteConnectOptions::default().with_profile_hook(on_profile_applied),
        )
        .await
    }

    /// Establish a Kite carrier over an already-connected `AsyncRead + AsyncWrite` stream.
    pub async fn connect_over_stream<S>(
        io: S,
        cfg: KiteClientConfig,
    ) -> Result<Self, TransportError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::connect_over_stream_with_options(io, cfg, KiteConnectOptions::default()).await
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
        Self::connect_over_stream_with_options(
            io,
            cfg,
            KiteConnectOptions::default().with_profile_hook(on_profile_applied),
        )
        .await
    }

    /// Establish a Kite v1.2/v1.3 (`Version = 0x03`) 3-RTT carrier with an optional `FirstFrameIntent`
    /// (`STREAM_OPEN` with optional `BUNDLE_OPEN` / `FLAG_UDP`, or `None` for prewarm `CHAFF_NOISE`).
    pub async fn connect_v3_with_early_frame(
        cfg: KiteClientConfig,
        mut opts: KiteConnectOptions,
        intent: Option<FirstFrameIntent>,
        prewarm_chaff_len: Option<usize>,
    ) -> Result<(Self, Option<KiteStream>), TransportError> {
        let tcp = TcpStream::connect(&cfg.server_addr).await?;
        configure_tcp_socket(&tcp);
        opts.lowat_ctrl = CarrierLowatControl::from_tcp_stream(&tcp);
        Self::connect_over_stream_v3_with_intent(tcp, cfg, opts, intent, prewarm_chaff_len).await
    }

    /// Establish a Kite v1.2/v1.3 (`Version = 0x03`) 3-RTT carrier over an already-connected stream (§5.1–§5.4).
    ///
    /// - Seals the single early frame (`STREAM_OPEN(sid=1)` with §2.4 `U[0, 255]` padding, or prewarm `CHAFF_NOISE`)
    ///   using `seal_early_once` (D3).
    /// - Coalesces `PRI(24B) + SETTINGS + WINDOW_UPDATE + HEADERS + DATA(EarlyEnvelope)` into ONE TLS write (v1.3 #4).
    /// - Expands H2 receive windows to 16 MiB stream / 32 MiB connection on BOTH Rustls and btls (v1.3 #1).
    /// - On ANY failure after sending `EarlyEnvelope`, aborts TLS immediately and returns
    ///   `EarlyEnvelopeMayHaveBeenDelivered` (NEVER downgrades to 0x01, NEVER replays!).
    pub async fn connect_over_stream_v3_with_intent<S>(
        io: S,
        cfg: KiteClientConfig,
        opts: KiteConnectOptions,
        intent: Option<FirstFrameIntent>,
        prewarm_chaff_len: Option<usize>,
    ) -> Result<(Self, Option<KiteStream>), TransportError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        // Pre-construct and validate the single early frame BEFORE opening TLS/sending anything!
        let early_meta: Option<(StreamKind, usize)> = if let Some(ref it) = intent {
            let kind = if it.is_udp {
                StreamKind::Udp
            } else {
                StreamKind::Tcp
            };
            Some((kind, it.initial.len()))
        } else {
            None
        };

        let early_frame = if let Some(it) = intent {
            let open = StreamOpenPayload {
                addr: it.addr,
                port: it.port,
                initial_payload: it.initial,
            };
            let encoded = encode_stream_open_payload(&open)?;
            let mut flags = if open.initial_payload.is_empty() {
                0
            } else {
                FLAG_BUNDLE_OPEN
            };
            if it.is_udp {
                flags |= FLAG_UDP;
            }
            let base_len = BASE_HEADER_LEN + encoded.len();
            if base_len > EARLY_PLAINTEXT_MAX {
                return Err(TransportError::Frame(FrameError::TotalFrameTooLarge(base_len)));
            }
            // v1.3 #4 (§2.4): Always randomize EarlyEnvelope padding in U[0, 255] capped by EARLY_PLAINTEXT_MAX
            // so empty/DNS/HTTP early envelopes NEVER cluster at fixed lengths (63/101/180 B)!
            let max_pad = (EARLY_PLAINTEXT_MAX - base_len).min(255) as u16;
            let pad_len = if max_pad > 0 {
                rand::thread_rng().gen_range(0..=max_pad)
            } else {
                0
            };
            RawFrame {
                frame_type: FrameType::StreamOpen,
                flags,
                stream_id: 1,
                stream_seq: 0,
                ext_type: None,
                payload: encoded,
                pad_len,
            }
        } else {
            let max_chaff = EARLY_PLAINTEXT_MAX - BASE_HEADER_LEN;
            let base_len = prewarm_chaff_len
                .unwrap_or_else(|| rand::thread_rng().gen_range(128..=1400));
            let jitter: usize = rand::thread_rng().gen_range(0..=255);
            let len = base_len.saturating_add(jitter).min(max_chaff);
            make_chaff_frame(len)
        };

        let mut early_pt = BytesMut::with_capacity(early_frame.encoded_len());
        early_frame.encode(&mut early_pt)?;

        // Establish TLS and run h2::client::Builder::handshake with preface coalescing armed.
        // We hold spawning the H2 connection driver until HEADERS + EarlyEnvelope DATA are queued,
        // then release coalescing so PRI(24B) + SETTINGS + WINDOW_UPDATE + HEADERS + DATA(EarlyEnvelope)
        // flush in ONE single TLS record (eliminating the standalone 41 B H2 preface record, v1.3 #4!).
        enum PendingH2Conn<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> {
            Rustls(
                h2::client::Connection<
                    CountingIo<tokio_rustls::client::TlsStream<CiphertextBatchWriter<S>>>,
                    Bytes,
                >,
            ),
            #[cfg(feature = "tls-btls")]
            Btls(
                h2::client::Connection<
                    CountingIo<tokio_btls::SslStream<CiphertextBatchWriter<S>>>,
                    Bytes,
                >,
            ),
        }

        let (batched_io, batch_enable) = CiphertextBatchWriter::new(io);

        let (
            mut h2_client,
            pending_conn,
            tls_binding,
            tls_written_counter,
            preface_coalesce,
            post_auth_coalesce,
            io_wake,
            needs_post_handshake_window_expand,
        ) = {
            #[cfg(feature = "tls-btls")]
            let use_btls = !matches!(
                opts.fingerprint.resolve(),
                crate::tls_profile::ResolvedFingerprint::Rustls
            );
            #[cfg(not(feature = "tls-btls"))]
            let use_btls = false;

            if use_btls {
                #[cfg(feature = "tls-btls")]
                {
                    let resolved = opts.fingerprint.resolve();
                    let connector = crate::tls_btls::build_btls_connector_with_roots(
                        resolved,
                        &opts.extra_root_certs_der,
                    )?;
                    let (btls_stream, binding) = crate::tls_btls::connect_btls_and_export_binding(
                        &connector,
                        resolved,
                        &cfg.server_name,
                        batched_io,
                    )
                    .await?;
                    batch_enable.enable();
                    let (counting_tls, counter, coalesce, post_coalesce, wake) =
                        CountingIo::new_with_coalesce_v3(btls_stream);
                    let h2_builder = build_h2_client_builder_v1_3(opts.fingerprint);
                    let (client, conn) = h2_builder.handshake(counting_tls).await?;
                    (
                        client,
                        PendingH2Conn::Btls(conn),
                        binding,
                        counter,
                        coalesce,
                        post_coalesce,
                        wake,
                        true,
                    )
                }
                #[cfg(not(feature = "tls-btls"))]
                unreachable!()
            } else {
                let server_name = ServerName::try_from(cfg.server_name.clone())
                    .map_err(|_| TransportError::InvalidServerName(cfg.server_name.clone()))?;
                let connector = TlsConnector::from(Arc::clone(&cfg.tls_config));
                let tls = connector.connect(server_name, batched_io).await?;
                batch_enable.enable();

                let binding = export_tls_binding_client(tls.get_ref().1)?;
                let (counting_tls, counter, coalesce, post_coalesce, wake) =
                    CountingIo::new_with_coalesce_v3(tls);

                // v1.3 #1: Rustls uses 16 MiB stream / 32 MiB conn H2 windows directly (fixes 19 MB/s cap!)
                let h2_builder = build_h2_client_builder_v1_3(ClientFingerprint::Rustls);
                let (client, conn) = h2_builder.handshake(counting_tls).await?;
                (
                    client,
                    PendingH2Conn::Rustls(conn),
                    binding,
                    counter,
                    coalesce,
                    post_coalesce,
                    wake,
                    false,
                )
            }
        };

        let authority_norm = normalize_authority(&cfg.authority)?;
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as u32;

        // Pick dynamic channel path from pool (Kite v1.4 D4); path_raw is bound directly into AAD!
        let channel_path: String = if !opts.channel_paths.is_empty() {
            let idx = rand::thread_rng().gen_range(0..opts.channel_paths.len());
            opts.channel_paths[idx].clone()
        } else if opts.credential_carrier == CredentialCarrier::Cookie {
            let idx = rand::thread_rng().gen_range(0..DEFAULT_CHANNEL_PATH_POOL.len());
            DEFAULT_CHANNEL_PATH_POOL[idx].to_string()
        } else {
            PATH_SYNC_CHANNEL.to_string()
        };

        // One-shot seal (D3): fresh ek_priv + nonce_auth inside, K_early zeroized immediately.
        let sealed = seal_early_once(
            cfg.key_epoch,
            &cfg.server_static_pub,
            &cfg.user_id,
            &cfg.user_secret,
            now_unix,
            &authority_norm,
            &channel_path,
            &tls_binding,
            &early_pt,
        )?;
        // Scrub early_pt buffer immediately after sealing
        for b in early_pt.as_mut() {
            *b = 0;
        }

        let uri_channel: Uri = format!("https://{}{}", cfg.authority, channel_path)
            .parse()
            .map_err(http::Error::from)?;
        let resolved_fp = opts.fingerprint.resolve();
        let mut req_builder = Request::builder().method(Method::POST).uri(uri_channel);
        req_builder = apply_browser_post_headers(req_builder, resolved_fp, &cfg.authority);
        req_builder = match opts.credential_carrier {
            CredentialCarrier::Cookie => {
                // v1.4 D5: carry AuthToken ONLY in variable-length `__k` Cookie (NO Authorization header!).
                let mut rng = rand::thread_rng();
                let cookie_val = format_auth_cookie_header(&sealed.auth_token_123, &mut rng);
                req_builder.header(
                    "cookie",
                    HeaderValue::from_str(&cookie_val).map_err(http::Error::from)?,
                )
            }
            CredentialCarrier::Authorization => {
                let post_auth = format!("Bearer {}", sealed.auth_token_123);
                req_builder.header(
                    "authorization",
                    HeaderValue::from_str(&post_auth).map_err(http::Error::from)?,
                )
            }
        };
        let req_post = req_builder.body(())?;

        let (chan_resp_fut, mut send_stream) = h2_client.send_request(req_post, false)?;

        // Queue EarlyEnvelope synchronously before spawning the H2 driver so PRI + SETTINGS +
        // WINDOW_UPDATE + HEADERS + DATA(EarlyEnvelope) coalesce into ONE single TLS record!
        let env_bytes = Bytes::copy_from_slice(&sealed.early_envelope);
        send_stream.reserve_capacity(env_bytes.len());
        let sent_sync = if send_stream.capacity() >= env_bytes.len() {
            send_stream.send_data(env_bytes.clone(), false).is_ok()
        } else {
            false
        };

        // Release preface coalescing ONLY after EarlyEnvelope is queued when synchronous (P0-2)
        if sent_sync {
            preface_coalesce.release();
        } else {
            // Async EarlyEnvelope will follow HEADERS as a 9B DATA header + env_bytes payload;
            // tell CountingIo to hold Phase-2 coalescing until those bytes are flushed!
            post_auth_coalesce.expect_early_bytes(9 + env_bytes.len() as u64);
        }
        let (conn_abort, abort_rx) = ConnectionAbortHandle::new();
        let (win_expand_tx, win_expand_rx) = oneshot::channel::<oneshot::Sender<()>>();
        match pending_conn {
            PendingH2Conn::Rustls(mut conn) => {
                tokio::spawn(async move {
                    let mut expand_rx = Some(win_expand_rx);
                    let mut pending_stream_win_expand = false;
                    let mut expand_done_tx: Option<oneshot::Sender<()>> = None;
                    tokio::pin!(abort_rx);
                    loop {
                        if pending_stream_win_expand {
                            match conn.set_initial_window_size(H2_V1_2_INITIAL_STREAM_WINDOW) {
                                Ok(()) => pending_stream_win_expand = false,
                                Err(e) => {
                                    tracing::debug!(error = %e, "client rustls set_initial_window_size awaiting SETTINGS ACK");
                                }
                            }
                        }
                        tokio::select! {
                            biased;
                            _ = &mut abort_rx => break,
                            done_res = async {
                                if let Some(rx) = expand_rx.as_mut() {
                                    rx.await.ok()
                                } else {
                                    std::future::pending::<Option<oneshot::Sender<()>>>().await
                                }
                            }, if expand_rx.is_some() => {
                                expand_rx = None;
                                conn.set_target_window_size(H2_V1_2_INITIAL_CONN_WINDOW);
                                if let Err(e) = conn.set_initial_window_size(H2_V1_2_INITIAL_STREAM_WINDOW) {
                                    tracing::warn!(error = %e, "client rustls post-handshake set_initial_window_size failed; will retry after SETTINGS ACK");
                                    pending_stream_win_expand = true;
                                }
                                expand_done_tx = done_res;
                            }
                            res = poll_fn(|cx| {
                                if pending_stream_win_expand
                                    && conn.set_initial_window_size(H2_V1_2_INITIAL_STREAM_WINDOW).is_ok() {
                                        pending_stream_win_expand = false;
                                    }
                                let polled = Pin::new(&mut conn).poll(cx);
                                if pending_stream_win_expand && polled.is_pending()
                                    && conn.set_initial_window_size(H2_V1_2_INITIAL_STREAM_WINDOW).is_ok() {
                                        pending_stream_win_expand = false;
                                        let _ = Pin::new(&mut conn).poll(cx);
                                    }
                                if let Some(tx) = expand_done_tx.take() {
                                    let _ = tx.send(());
                                }
                                polled
                            }) => {
                                let _ = res;
                                break;
                            }
                        }
                    }
                });
            }
            #[cfg(feature = "tls-btls")]
            PendingH2Conn::Btls(mut conn) => {
                tokio::spawn(async move {
                    let mut expand_rx = Some(win_expand_rx);
                    let mut pending_stream_win_expand = false;
                    let mut expand_done_tx: Option<oneshot::Sender<()>> = None;
                    tokio::pin!(abort_rx);
                    loop {
                        if pending_stream_win_expand {
                            match conn.set_initial_window_size(H2_V1_2_INITIAL_STREAM_WINDOW) {
                                Ok(()) => pending_stream_win_expand = false,
                                Err(e) => {
                                    tracing::debug!(error = %e, "client btls set_initial_window_size awaiting SETTINGS ACK");
                                }
                            }
                        }
                        tokio::select! {
                            biased;
                            _ = &mut abort_rx => break,
                            done_res = async {
                                if let Some(rx) = expand_rx.as_mut() {
                                    rx.await.ok()
                                } else {
                                    std::future::pending::<Option<oneshot::Sender<()>>>().await
                                }
                            }, if expand_rx.is_some() => {
                                expand_rx = None;
                                conn.set_target_window_size(H2_V1_2_INITIAL_CONN_WINDOW);
                                if let Err(e) = conn.set_initial_window_size(H2_V1_2_INITIAL_STREAM_WINDOW) {
                                    tracing::warn!(error = %e, "client btls post-handshake set_initial_window_size failed; will retry after SETTINGS ACK");
                                    pending_stream_win_expand = true;
                                }
                                expand_done_tx = done_res;
                            }
                            res = poll_fn(|cx| {
                                if pending_stream_win_expand {
                                    if conn.set_initial_window_size(H2_V1_2_INITIAL_STREAM_WINDOW).is_ok() {
                                        pending_stream_win_expand = false;
                                    }
                                }
                                let polled = Pin::new(&mut conn).poll(cx);
                                if pending_stream_win_expand && polled.is_pending() {
                                    if conn.set_initial_window_size(H2_V1_2_INITIAL_STREAM_WINDOW).is_ok() {
                                        pending_stream_win_expand = false;
                                        let _ = Pin::new(&mut conn).poll(cx);
                                    }
                                }
                                if let Some(tx) = expand_done_tx.take() {
                                    let _ = tx.send(());
                                }
                                polled
                            }) => {
                                let _ = res;
                                break;
                            }
                        }
                    }
                });
            }
        }

        if !sent_sync {
            preface_coalesce.release();
            let mut progress = WriteProgressTracker::new(
                Arc::clone(&tls_written_counter),
                CARRIER_CONNECT_TIMEOUT,
            );
            if let Err(e) =
                send_h2_bytes(&mut send_stream, env_bytes, false, &mut progress, true).await
            {
                conn_abort.abort();
                opts.lowat_ctrl.close();
                return Err(TransportError::EarlyEnvelopeMayHaveBeenDelivered(
                    e.to_string(),
                ));
            }
        }

        // Wait for 200 OK + ETag within CARRIER_CONNECT_TIMEOUT (15s); on ANY error abort TLS immediately!
        let chan_resp = match timeout(CARRIER_CONNECT_TIMEOUT, chan_resp_fut).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                conn_abort.abort();
                opts.lowat_ctrl.close();
                return Err(TransportError::EarlyEnvelopeMayHaveBeenDelivered(
                    e.to_string(),
                ));
            }
            Err(_) => {
                conn_abort.abort();
                opts.lowat_ctrl.close();
                return Err(TransportError::EarlyEnvelopeMayHaveBeenDelivered(
                    "connect timeout awaiting 200 OK".into(),
                ));
            }
        };

        let chan_status = chan_resp.status().as_u16();
        if chan_status != 200 {
            conn_abort.abort();
            opts.lowat_ctrl.close();
            return Err(TransportError::EarlyEnvelopeMayHaveBeenDelivered(format!(
                "unexpected HTTP status {chan_status}"
            )));
        }

        let etag_str = match chan_resp.headers().get("etag").and_then(|v| v.to_str().ok()) {
            Some(s) => s,
            None => {
                conn_abort.abort();
                opts.lowat_ctrl.close();
                return Err(TransportError::EarlyEnvelopeMayHaveBeenDelivered(
                    "missing ETag header".into(),
                ));
            }
        };
        let (session_token, sig_43) = match decode_one_step_etag(etag_str) {
            Ok(v) => v,
            Err(e) => {
                conn_abort.abort();
                opts.lowat_ctrl.close();
                return Err(TransportError::EarlyEnvelopeMayHaveBeenDelivered(format!(
                    "malformed ETag: {e}"
                )));
            }
        };
        if let Err(e) = verify_server_mac_v3(
            &sealed.k_ack.0,
            &sealed.aad_common,
            session_token.as_str(),
            &sealed.early_envelope_sha256,
            &sig_43,
        ) {
            conn_abort.abort();
            opts.lowat_ctrl.close();
            return Err(TransportError::EarlyEnvelopeMayHaveBeenDelivered(format!(
                "invalid server_mac_v3: {e}"
            )));
        }

        // For btls Chrome/Safari, expand H2 receive window to 16/32 MiB now that handshake & ETag succeeded,
        // and await the H2 driver's local poll (~5 µs, 0 RTT) so `SETTINGS ACK + WINDOW_UPDATE + SETTINGS`
        // are buffered inside `CountingIo` BEFORE the first randomized post-auth Kite frame releases them
        // as ONE randomized TLS record (V1.6 P1-9: eliminates fixed 26 B & 45 B records!).
        if needs_post_handshake_window_expand {
            let (done_tx, done_rx) = oneshot::channel();
            if win_expand_tx.send(done_tx).is_ok() {
                let _ = timeout(Duration::from_millis(50), done_rx).await;
            }
        } else {
            drop(win_expand_tx);
        }

        // Build optional H2 Cover noise-stream controller (Kite v1.4 D10)
        let noise_ctrl = if opts.noise_streams_enabled {
            let paths = if !opts.noise_paths.is_empty() {
                opts.noise_paths.clone()
            } else {
                DEFAULT_NOISE_PATH_POOL
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect()
            };
            Some(Arc::new(NoiseStreamController::new(
                h2_client.clone(),
                cfg.authority.clone(),
                resolved_fp,
                paths,
                opts.shape_adv.clone(),
            )))
        } else {
            None
        };

        // Verified! Spawn carrier and pre-register stream 1 if an early STREAM_OPEN was sent (§5.2 #6).
        let (carrier, early_stream) = Self::from_h2_channel_streams_v3(
            h2_client,
            send_stream,
            chan_resp.into_body(),
            tls_written_counter,
            conn_abort,
            cfg.manifest,
            cfg.shaping_enabled,
            cfg.profile_ctx,
            opts.on_profile_applied,
            None,
            Duration::from_millis(CONTROL_ZERO_PROGRESS_TIMEOUT_MS),
            early_meta,
            opts.lowat_ctrl,
            Some(io_wake),
            opts.shape_adv,
            opts.conn_lifetime_enabled,
            noise_ctrl,
            Some(post_auth_coalesce),
        );
        Ok((carrier, early_stream))
    }

    /// Establish a Kite v1.0 (`0x01`) or v1.2 (`0x03`) carrier over an already-connected stream.
    ///
    /// - When `opts.protocol_version == 0x03`: uses true 3-RTT `POST /v1/sync/channel` with a
    ///   prewarm `CHAFF_NOISE` `EarlyEnvelope` and `K_ack` `ETag` verification.
    /// - When `opts.protocol_version == 0x01`: uses frozen v1.0 2-step `GET /v1/sync/session` + `POST /v1/sync/channel`.
    pub async fn connect_over_stream_with_options<S>(
        io: S,
        cfg: KiteClientConfig,
        opts: KiteConnectOptions,
    ) -> Result<Self, TransportError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        if opts.protocol_version == PROTOCOL_VERSION_V1_2 {
            let (carrier, _) =
                Self::connect_over_stream_v3_with_intent(io, cfg, opts, None, None).await?;
            return Ok(carrier);
        }

        let (mut h2_client, tls_binding, tls_written_counter, conn_abort) = {
            #[cfg(feature = "tls-btls")]
            let use_btls = !matches!(
                opts.fingerprint.resolve(),
                crate::tls_profile::ResolvedFingerprint::Rustls
            );
            #[cfg(not(feature = "tls-btls"))]
            let use_btls = false;

            if use_btls {
                #[cfg(feature = "tls-btls")]
                {
                    let resolved = opts.fingerprint.resolve();
                    let connector = crate::tls_btls::build_btls_connector_with_roots(
                        resolved,
                        &opts.extra_root_certs_der,
                    )?;
                    let (btls_stream, binding) = crate::tls_btls::connect_btls_and_export_binding(
                        &connector,
                        resolved,
                        &cfg.server_name,
                        io,
                    )
                    .await?;
                    let (counting_tls, counter) = CountingIo::new(btls_stream);
                    let h2_builder = build_h2_client_builder_for_fingerprint(opts.fingerprint);
                    let (client, conn) = h2_builder.handshake(counting_tls).await?;
                    let (abort, abort_rx) = ConnectionAbortHandle::new();
                    tokio::spawn(async move {
                        tokio::select! {
                            biased;
                            _ = abort_rx => {}
                            _ = conn => {}
                        }
                    });
                    (client, binding, counter, abort)
                }
                #[cfg(not(feature = "tls-btls"))]
                unreachable!()
            } else {
                let server_name = ServerName::try_from(cfg.server_name.clone())
                    .map_err(|_| TransportError::InvalidServerName(cfg.server_name.clone()))?;
                let connector = TlsConnector::from(Arc::clone(&cfg.tls_config));
                let tls = connector.connect(server_name, io).await?;

                let binding = export_tls_binding_client(tls.get_ref().1)?;
                let (counting_tls, counter) = CountingIo::new(tls);

                // P0 #7: When rustls is active, ALWAYS use Rustls H2 SETTINGS (no rustls+Chrome mismatch!)
                let h2_builder = build_h2_client_builder_for_fingerprint(ClientFingerprint::Rustls);
                let (client, conn) = h2_builder.handshake(counting_tls).await?;

                let (abort, abort_rx) = ConnectionAbortHandle::new();
                tokio::spawn(async move {
                    tokio::select! {
                        biased;
                        _ = abort_rx => {}
                        _ = conn => {}
                    }
                });
                (client, binding, counter, abort)
            }
        };

        let authority_norm = normalize_authority(&cfg.authority)?;
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as u32;

        // Frozen v1.0 2-step GET /v1/sync/session + POST /v1/sync/channel
        let sealed = seal_auth_token_with_options(
            cfg.key_epoch,
            &cfg.server_static_pub,
            &cfg.user_id,
            &cfg.user_secret,
            now_unix,
            "GET",
            &authority_norm,
            PATH_SYNC_SESSION,
            &tls_binding,
            opts.protocol_version,
        )?;

        let auth_header = format!("Bearer {}", sealed.auth_token_123);
        let uri_session: Uri = format!("https://{}{}", cfg.authority, PATH_SYNC_SESSION)
            .parse()
            .map_err(http::Error::from)?;
        let req_get = Request::builder()
            .method(Method::GET)
            .uri(uri_session)
            .header(
                "authorization",
                HeaderValue::from_str(&auth_header).map_err(http::Error::from)?,
            )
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

        let (session_token, sig_43) = decode_auth_response_json(&resp_bytes)?;
        verify_server_mac_for_version(
            opts.protocol_version,
            &sealed.k_srv.0,
            &sealed.aad_common,
            session_token.as_str(),
            &sig_43,
        )?;

        let post_auth = format!("Bearer {}", session_token.as_str());
        let uri_channel: Uri = format!("https://{}{}", cfg.authority, PATH_SYNC_CHANNEL)
            .parse()
            .map_err(http::Error::from)?;
        let req_post = Request::builder()
            .method(Method::POST)
            .uri(uri_channel)
            .header(
                "authorization",
                HeaderValue::from_str(&post_auth).map_err(http::Error::from)?,
            )
            .header("content-type", "application/octet-stream")
            .body(())?;

        let (chan_resp_fut, send_stream) = h2_client.send_request(req_post, false)?;
        let chan_resp = chan_resp_fut.await?;
        let chan_status = chan_resp.status().as_u16();
        if chan_status != 200 {
            return Err(TransportError::ChannelHttpStatus(chan_status));
        }
        let recv_stream = chan_resp.into_body();

        let carrier = Self::from_h2_channel_streams_with_version(
            h2_client,
            send_stream,
            recv_stream,
            tls_written_counter,
            conn_abort,
            cfg.manifest,
            cfg.shaping_enabled,
            cfg.profile_ctx,
            opts.on_profile_applied,
            None,
            Duration::from_millis(CONTROL_ZERO_PROGRESS_TIMEOUT_MS),
            opts.protocol_version,
        );
        Ok(carrier)
    }

    /// Construct a Kite v1.2/v1.3/v1.4 (`Version = 0x03`) client carrier, optionally pre-registering stream 1
    /// that was already transmitted inside `EarlyEnvelope` (§5.2 #6).
    #[allow(clippy::too_many_arguments)]
    fn from_h2_channel_streams_v3(
        h2_client: h2::client::SendRequest<Bytes>,
        send_stream: h2::SendStream<Bytes>,
        recv_stream: h2::RecvStream,
        tls_written_counter: Arc<AtomicU64>,
        conn_abort: ConnectionAbortHandle,
        manifest: TierManifest,
        shaping_enabled: bool,
        profile_ctx: Option<ProfileVerifyContext>,
        on_profile_applied: Option<ProfileAppliedCallback>,
        rng_seed: Option<u64>,
        stall_timeout: Duration,
        early_stream_meta: Option<(StreamKind, usize)>,
        lowat_ctrl: CarrierLowatControl,
        io_wake: Option<IoWakeHandle>,
        shape_adv: ShapeAdvConfig,
        conn_lifetime_enabled: bool,
        noise_ctrl: Option<Arc<NoiseStreamController>>,
        post_auth_coalesce: Option<PostAuthCoalesceHandle>,
    ) -> (Self, Option<KiteStream>) {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let writer_notify = Arc::new(Notify::new());
        if let Some(ref w) = io_wake {
            w.bind_notify(Arc::clone(&writer_notify));
        }
        let global_budget = GlobalCreditBudget::new();
        let active_flush_waiters = Arc::new(AtomicUsize::new(0));
        let now = Instant::now();

        let mut validator = CarrierValidator::new_with_version(
            EndpointRole::Client,
            profile_ctx,
            PROTOCOL_VERSION_V1_2,
        );
        let mut stream_sinks = HashMap::new();
        let mut stream_send_bufs = HashMap::new();
        let mut udp_sids = HashSet::new();
        let mut early_stream_parts: Option<(
            mpsc::UnboundedReceiver<StreamEvent>,
            Arc<Mutex<StreamSendBuffer>>,
        )> = None;

        if let Some((kind, initial_len)) = early_stream_meta {
            let sid = validator
                .claim_client_stream_id_with_kind(kind, initial_len as u32, now)
                .expect("fresh v3 validator must accept stream 1")
                .expect("validated early initial_len <= INIT_STREAM_CREDIT");
            debug_assert_eq!(sid, 1);
            global_budget.add_granted(INIT_STREAM_CREDIT as u64);
            let (ev_tx, ev_rx) = mpsc::unbounded_channel();
            let send_buf = Arc::new(Mutex::new(StreamSendBuffer::new_with_kind(
                kind,
                Arc::clone(&active_flush_waiters),
                Arc::clone(&global_budget),
            )));
            stream_sinks.insert(sid, ev_tx);
            stream_send_bufs.insert(sid, Arc::clone(&send_buf));
            if kind == StreamKind::Udp {
                udp_sids.insert(sid);
                lowat_ctrl.set_udp_lowat(true);
            }
            early_stream_parts = Some((ev_rx, send_buf));
        }

        let shared = Arc::new(Mutex::new(SharedCarrierState {
            validator,
            stream_sinks,
            stream_send_bufs,
            ready_send_sids: VecDeque::new(),
            udp_sids,
            credit_pending_sids: HashSet::new(),
            active_flush_waiters,
            lowat_ctrl,
            pending_stream_reservations: 0,
            pending_udp_reservations: 0,
            max_pending_opens: manifest.max_pending_admission,
            shaping_enabled,
            global_budget,
            conn_abort,
            last_activity: now,
            protocol_version: PROTOCOL_VERSION_V1_2,
            soft_retired: false,
            active_bulk_bytes: Arc::new(AtomicU64::new(0)),
            total_rx_bytes: Arc::new(AtomicU64::new(0)),
            total_tx_bytes: Arc::new(AtomicU64::new(0)),
        }));

        // Immediately expand Stream 1 S->C receive credit on BOTH TCP and UDP 0x03 streams so
        // bulk downloads and 40 Mbps UDP bursts start past 256 KiB (0 slow-start RTT)!
        if early_stream_meta.is_some() {
            let delta_opt = shared.lock().unwrap().try_commit_credit_grant(1, now, true);
            if let Some(delta) = delta_opt {
                let _ = cmd_tx.send(WriterCmd::SendCredit {
                    stream_id: 1,
                    delta,
                });
                writer_notify.notify_one();
            }
        }

        let early_stream = early_stream_parts.map(|(ev_rx, send_buf)| {
            KiteStream::new(
                1,
                cmd_tx.clone(),
                Arc::clone(&writer_notify),
                Arc::clone(&shared),
                ev_rx,
                send_buf,
                BytesMut::new(),
                EndpointRole::Client,
            )
        });

        let reader_shared = Arc::clone(&shared);
        let reader_cmd = cmd_tx.clone();
        let reader_notify = Arc::clone(&writer_notify);
        tokio::spawn(async move {
            run_carrier_reader(
                recv_stream,
                reader_shared,
                reader_cmd,
                reader_notify,
                None,
                on_profile_applied,
                None,
                Bytes::new(),
            )
            .await;
        });

        let writer_shared = Arc::clone(&shared);
        let wn = Arc::clone(&writer_notify);
        let progress = WriteProgressTracker::new(tls_written_counter, stall_timeout);
        let rng = match rng_seed {
            Some(s) => StdRng::seed_from_u64(s),
            None => StdRng::from_entropy(),
        };
        tokio::spawn(async move {
            run_carrier_writer(
                send_stream,
                cmd_rx,
                wn,
                writer_shared,
                progress,
                manifest,
                shaping_enabled,
                EndpointRole::Client,
                rng,
                io_wake,
                shape_adv,
                conn_lifetime_enabled,
                None,
                post_auth_coalesce,
            )
            .await;
        });

        (
            Self {
                cmd_tx,
                writer_notify,
                shared,
                _h2_client: Arc::new(h2_client),
                noise_ctrl,
            },
            early_stream,
        )
    }

    /// Construct a client carrier directly from established H2 `SendStream` + `RecvStream`
    /// (also used by deterministic transport unit tests with optional fixed RNG seed).
    #[allow(clippy::too_many_arguments)]
    pub fn from_h2_channel_streams(
        h2_client: h2::client::SendRequest<Bytes>,
        send_stream: h2::SendStream<Bytes>,
        recv_stream: h2::RecvStream,
        tls_written_counter: Arc<AtomicU64>,
        conn_abort: ConnectionAbortHandle,
        manifest: TierManifest,
        shaping_enabled: bool,
        profile_ctx: Option<ProfileVerifyContext>,
        on_profile_applied: Option<ProfileAppliedCallback>,
        rng_seed: Option<u64>,
    ) -> Self {
        Self::from_h2_channel_streams_with_stall_timeout(
            h2_client,
            send_stream,
            recv_stream,
            tls_written_counter,
            conn_abort,
            manifest,
            shaping_enabled,
            profile_ctx,
            on_profile_applied,
            rng_seed,
            Duration::from_millis(CONTROL_ZERO_PROGRESS_TIMEOUT_MS),
        )
    }

    /// Construct a client carrier with an explicit zero-progress stall timeout (for deterministic tests).
    #[allow(clippy::too_many_arguments)]
    pub fn from_h2_channel_streams_with_stall_timeout(
        h2_client: h2::client::SendRequest<Bytes>,
        send_stream: h2::SendStream<Bytes>,
        recv_stream: h2::RecvStream,
        tls_written_counter: Arc<AtomicU64>,
        conn_abort: ConnectionAbortHandle,
        manifest: TierManifest,
        shaping_enabled: bool,
        profile_ctx: Option<ProfileVerifyContext>,
        on_profile_applied: Option<ProfileAppliedCallback>,
        rng_seed: Option<u64>,
        stall_timeout: Duration,
    ) -> Self {
        Self::from_h2_channel_streams_with_version(
            h2_client,
            send_stream,
            recv_stream,
            tls_written_counter,
            conn_abort,
            manifest,
            shaping_enabled,
            profile_ctx,
            on_profile_applied,
            rng_seed,
            stall_timeout,
            PROTOCOL_VERSION,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn from_h2_channel_streams_with_version(
        h2_client: h2::client::SendRequest<Bytes>,
        send_stream: h2::SendStream<Bytes>,
        recv_stream: h2::RecvStream,
        tls_written_counter: Arc<AtomicU64>,
        conn_abort: ConnectionAbortHandle,
        manifest: TierManifest,
        shaping_enabled: bool,
        profile_ctx: Option<ProfileVerifyContext>,
        on_profile_applied: Option<ProfileAppliedCallback>,
        rng_seed: Option<u64>,
        stall_timeout: Duration,
        protocol_version: u8,
    ) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let writer_notify = Arc::new(Notify::new());
        // Client-side GlobalCreditBudget: memory_current stays 0 (cgroup budget applies to 1C1G server, P2-16)
        let global_budget = GlobalCreditBudget::new();
        let shared = Arc::new(Mutex::new(SharedCarrierState {
            validator: CarrierValidator::new_with_version(
                EndpointRole::Client,
                profile_ctx,
                protocol_version,
            ),
            stream_sinks: HashMap::new(),
            stream_send_bufs: HashMap::new(),
            ready_send_sids: VecDeque::new(),
            udp_sids: HashSet::new(),
            credit_pending_sids: HashSet::new(),
            active_flush_waiters: Arc::new(AtomicUsize::new(0)),
            lowat_ctrl: CarrierLowatControl::default(),
            pending_stream_reservations: 0,
            pending_udp_reservations: 0,
            max_pending_opens: manifest.max_pending_admission,
            shaping_enabled,
            global_budget,
            conn_abort,
            last_activity: Instant::now(),
            protocol_version,
            soft_retired: false,
            active_bulk_bytes: Arc::new(AtomicU64::new(0)),
            total_rx_bytes: Arc::new(AtomicU64::new(0)),
            total_tx_bytes: Arc::new(AtomicU64::new(0)),
        }));

        let reader_shared = Arc::clone(&shared);
        let reader_cmd = cmd_tx.clone();
        let reader_notify = Arc::clone(&writer_notify);
        tokio::spawn(async move {
            run_carrier_reader(
                recv_stream,
                reader_shared,
                reader_cmd,
                reader_notify,
                None,
                on_profile_applied,
                None,
                Bytes::new(),
            )
            .await;
        });

        let writer_shared = Arc::clone(&shared);
        let wn = Arc::clone(&writer_notify);
        let progress = WriteProgressTracker::new(tls_written_counter, stall_timeout);
        let rng = match rng_seed {
            Some(s) => StdRng::seed_from_u64(s),
            None => StdRng::from_entropy(),
        };
        tokio::spawn(async move {
            run_carrier_writer(
                send_stream,
                cmd_rx,
                wn,
                writer_shared,
                progress,
                manifest,
                shaping_enabled,
                EndpointRole::Client,
                rng,
                None,
                ShapeAdvConfig::default(),
                false,
                None,
                None,
            )
            .await;
        });

        Self {
            cmd_tx,
            writer_notify,
            shared,
            _h2_client: Arc::new(h2_client),
            noise_ctrl: None,
        }
    }

    /// Build a client carrier from already-established H2 channel streams with explicit `ShapeAdvConfig`
    /// and connection-lifetime soft-retirement toggle (v1.5 P1-1 / P1-5).
    #[allow(clippy::too_many_arguments)]
    pub fn from_h2_channel_streams_v1_5(
        h2_client: h2::client::SendRequest<Bytes>,
        send_stream: h2::SendStream<Bytes>,
        recv_stream: h2::RecvStream,
        tls_written_counter: Arc<AtomicU64>,
        conn_abort: ConnectionAbortHandle,
        manifest: TierManifest,
        shaping_enabled: bool,
        protocol_version: u8,
        shape_adv: ShapeAdvConfig,
        conn_lifetime_enabled: bool,
    ) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let writer_notify = Arc::new(Notify::new());
        let global_budget = GlobalCreditBudget::new();
        let shared = Arc::new(Mutex::new(SharedCarrierState {
            validator: CarrierValidator::new_with_version(
                EndpointRole::Client,
                None,
                protocol_version,
            ),
            stream_sinks: HashMap::new(),
            stream_send_bufs: HashMap::new(),
            ready_send_sids: VecDeque::new(),
            udp_sids: HashSet::new(),
            credit_pending_sids: HashSet::new(),
            active_flush_waiters: Arc::new(AtomicUsize::new(0)),
            lowat_ctrl: CarrierLowatControl::default(),
            pending_stream_reservations: 0,
            pending_udp_reservations: 0,
            max_pending_opens: manifest.max_pending_admission,
            shaping_enabled,
            global_budget,
            conn_abort,
            last_activity: Instant::now(),
            protocol_version,
            soft_retired: false,
            active_bulk_bytes: Arc::new(AtomicU64::new(0)),
            total_rx_bytes: Arc::new(AtomicU64::new(0)),
            total_tx_bytes: Arc::new(AtomicU64::new(0)),
        }));

        let reader_shared = Arc::clone(&shared);
        let reader_cmd = cmd_tx.clone();
        let reader_notify = Arc::clone(&writer_notify);
        tokio::spawn(async move {
            run_carrier_reader(
                recv_stream,
                reader_shared,
                reader_cmd,
                reader_notify,
                None,
                None,
                None,
                Bytes::new(),
            )
            .await;
        });

        let writer_shared = Arc::clone(&shared);
        let wn = Arc::clone(&writer_notify);
        let progress = WriteProgressTracker::new(
            tls_written_counter,
            Duration::from_millis(CONTROL_ZERO_PROGRESS_TIMEOUT_MS),
        );
        let rng = StdRng::from_entropy();
        tokio::spawn(async move {
            run_carrier_writer(
                send_stream,
                cmd_rx,
                wn,
                writer_shared,
                progress,
                manifest,
                shaping_enabled,
                EndpointRole::Client,
                rng,
                None,
                shape_adv,
                conn_lifetime_enabled,
                None,
                None,
            )
            .await;
        });

        Self {
            cmd_tx,
            writer_notify,
            shared,
            _h2_client: Arc::new(h2_client),
            noise_ctrl: None,
        }
    }

    /// Atomically reserve one logical stream slot up to `max_active_streams` (F1).
    /// Returns `None` if carrier is closed, draining, exhausted, or at capacity.
    pub fn try_reserve_stream_slot(&self, max_active_streams: usize) -> Option<StreamSlotReservation> {
        if self.cmd_tx.is_closed() {
            return None;
        }
        let mut st = self.shared.lock().unwrap();
        if st.soft_retired || st.validator.drain_deadline.is_some() || st.validator.stream_id_exhausted {
            return None;
        }
        let used = st.validator.active_streams.len() + st.pending_stream_reservations;
        if used >= max_active_streams {
            return None;
        }
        // F1: When shaping is ON, don't pack more simultaneous un-admitted OPENs onto one carrier
        // than its PendingAdmissionQueue capacity (64); overflow excess concurrent opens cleanly!
        if st.shaping_enabled && st.pending_stream_reservations >= st.max_pending_opens {
            return None;
        }
        st.pending_stream_reservations += 1;
        Some(StreamSlotReservation {
            shared: Arc::clone(&self.shared),
            is_udp: false,
            active: true,
        })
    }

    /// Atomically reserve one UDP stream slot enforcing BOTH total stream cap (`128`) AND
    /// per-carrier UDP stream cap (`32`) on `Version = 0x02` carriers (v1.1 P0-5).
    pub fn try_reserve_udp_stream_slot(
        &self,
        max_total_streams: usize,
        max_udp_streams: usize,
    ) -> Option<StreamSlotReservation> {
        if self.cmd_tx.is_closed() {
            return None;
        }
        let mut st = self.shared.lock().unwrap();
        if st.protocol_version < PROTOCOL_VERSION_V1_1
            || st.soft_retired
            || st.validator.drain_deadline.is_some()
            || st.validator.stream_id_exhausted
        {
            return None;
        }
        let used_total = st.validator.active_streams.len() + st.pending_stream_reservations;
        let used_udp = st.validator.active_udp_count() + st.pending_udp_reservations;
        if used_total >= max_total_streams || used_udp >= max_udp_streams {
            return None;
        }
        st.pending_stream_reservations += 1;
        st.pending_udp_reservations += 1;
        Some(StreamSlotReservation {
            shared: Arc::clone(&self.shared),
            is_udp: true,
            active: true,
        })
    }

    /// Number of currently active plus reserved-pending logical streams on this carrier (F1).
    pub fn active_and_reserved_streams(&self) -> usize {
        let st = self.shared.lock().unwrap();
        st.validator.active_streams.len() + st.pending_stream_reservations
    }

    /// Number of currently active plus reserved-pending UDP streams on this carrier (v1.1).
    pub fn active_and_reserved_udp_streams(&self) -> usize {
        let st = self.shared.lock().unwrap();
        st.validator.active_udp_count() + st.pending_udp_reservations
    }

    /// Open a new logical TCP stream over this physical Kite carrier.
    /// P1-4: Validates & encodes `STREAM_OPEN` payload BEFORE claiming any `StreamID`!
    pub async fn open_stream(
        &self,
        addr: TargetAddr,
        port: u16,
        initial_payload: Bytes,
    ) -> Result<KiteStream, TransportError> {
        self.open_stream_internal(addr, port, initial_payload, false, None)
            .await
    }

    /// Open a new logical TCP or UDP stream consuming a previously acquired `StreamSlotReservation`.
    pub async fn open_stream_with_kind_and_reservation(
        &self,
        reservation: StreamSlotReservation,
        addr: TargetAddr,
        port: u16,
        initial_payload: Bytes,
        is_udp: bool,
    ) -> Result<KiteStream, TransportError> {
        self.open_stream_internal(addr, port, initial_payload, is_udp, Some(reservation))
            .await
    }

    /// Open a new logical TCP stream consuming a previously acquired `StreamSlotReservation` (F1).
    pub async fn open_stream_with_reservation(
        &self,
        reservation: StreamSlotReservation,
        addr: TargetAddr,
        port: u16,
        initial_payload: Bytes,
    ) -> Result<KiteStream, TransportError> {
        self.open_stream_internal(addr, port, initial_payload, false, Some(reservation))
            .await
    }

    /// Open a new Kite v1.1 (`Version = 0x02`) native UDP stream (`FLAG_UDP = 0x04`).
    /// Bypasses State A slot pacing (P0-2) and supports optional 0-RTT `initial_udp_record` via `BUNDLE_OPEN`.
    pub async fn open_udp_stream(
        &self,
        addr: TargetAddr,
        port: u16,
        initial_udp_record: Bytes,
    ) -> Result<KiteUdpStream, TransportError> {
        let stream = self
            .open_stream_internal(addr, port, initial_udp_record, true, None)
            .await?;
        Ok(stream.into_udp())
    }

    /// Open a new Kite v1.1 native UDP stream consuming a `StreamSlotReservation`.
    pub async fn open_udp_stream_with_reservation(
        &self,
        reservation: StreamSlotReservation,
        addr: TargetAddr,
        port: u16,
        initial_udp_record: Bytes,
    ) -> Result<KiteUdpStream, TransportError> {
        let stream = self
            .open_stream_internal(addr, port, initial_udp_record, true, Some(reservation))
            .await?;
        Ok(stream.into_udp())
    }

    async fn open_stream_internal(
        &self,
        addr: TargetAddr,
        port: u16,
        initial_payload: Bytes,
        is_udp: bool,
        reservation: Option<StreamSlotReservation>,
    ) -> Result<KiteStream, TransportError> {
        if is_udp && self.protocol_version() < PROTOCOL_VERSION_V1_1 {
            return Err(TransportError::ConnectionFatal(
                "UDP stream requires negotiated Kite Version 0x02".into(),
            ));
        }
        let open = StreamOpenPayload {
            addr,
            port,
            initial_payload,
        };
        // Pre-validate address/FQDN/port!=0/payload length BEFORE claiming a StreamID (P1-4)!
        let encoded_payload = encode_stream_open_payload(&open)?;
        if BASE_HEADER_LEN + encoded_payload.len() > MAX_TOTAL_FRAME_LEN
            || open.initial_payload.len() > INIT_STREAM_CREDIT as usize
        {
            return Err(TransportError::Frame(FrameError::TotalFrameTooLarge(
                BASE_HEADER_LEN + encoded_payload.len(),
            )));
        }

        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(WriterCmd::OpenStream {
                open,
                encoded_payload,
                is_udp,
                reservation,
                reply: tx,
            })
            .map_err(|_| TransportError::CarrierClosed)?;
        self.writer_notify.notify_one();
        let (stream_id, event_rx, send_buf) = rx.await.map_err(|_| TransportError::CarrierClosed)??;
        if let Some(ref noise) = self.noise_ctrl {
            noise.on_stream_opened();
        }
        Ok(KiteStream::new(
            stream_id,
            self.cmd_tx.clone(),
            Arc::clone(&self.writer_notify),
            Arc::clone(&self.shared),
            event_rx,
            send_buf,
            BytesMut::new(),
            EndpointRole::Client,
        ))
    }

    /// Initiate graceful `CARRIER_DRAIN` (validates `[1_000, 60_000]` ms; P1-9).
    pub fn drain(&self, deadline_ms: u32) {
        let clamped = deadline_ms.clamp(DRAIN_DEADLINE_MIN_MS, DRAIN_DEADLINE_MAX_MS);
        let _ = self
            .cmd_tx
            .send(WriterCmd::SendDrain { deadline_ms: clamped });
        self.writer_notify.notify_one();
    }

    /// Fallible drain variant rejecting out-of-range deadlines explicitly (P1-9).
    pub fn try_drain(&self, deadline_ms: u32) -> Result<(), TransportError> {
        if !(DRAIN_DEADLINE_MIN_MS..=DRAIN_DEADLINE_MAX_MS).contains(&deadline_ms) {
            return Err(TransportError::InvalidDrainDeadline(deadline_ms));
        }
        self.cmd_tx
            .send(WriterCmd::SendDrain { deadline_ms })
            .map_err(|_| TransportError::CarrierClosed)?;
        self.writer_notify.notify_one();
        Ok(())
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

    /// Returns true once soft connection-lifetime retirement has started (v1.5 P1-1):
    /// pool stops assigning NEW streams, while existing active streams run to natural completion!
    pub fn is_retiring(&self) -> bool {
        self.shared.lock().unwrap().soft_retired
    }

    /// Mark this carrier soft-retired (no new streams assigned; existing streams finish cleanly).
    pub fn soft_retire(&self) {
        self.shared.lock().unwrap().soft_retired = true;
        self.writer_notify.notify_one();
    }

    /// Returns true if local Linux `TCP_INFO` reports active RTO retransmit/backoff degradation.
    pub fn is_tcp_degraded(&self) -> bool {
        self.shared
            .lock()
            .unwrap()
            .lowat_ctrl
            .read_tcp_health()
            .is_some_and(|h| h.retransmits > 0 || h.backoff > 0)
    }

    /// Returns true once this carrier has transferred >= 1 MiB of real payload (so its TCP/BBR
    /// cwnd and bandwidth estimate are already warmed up, avoiding cold-start slow-start on d1/u1).
    pub fn is_bbr_warmed(&self) -> bool {
        let st = self.shared.lock().unwrap();
        st.total_rx_bytes.load(Ordering::Relaxed) >= 1_048_576
            || st.total_tx_bytes.load(Ordering::Relaxed) >= 1_048_576
    }

    /// Returns true if active streams on this carrier have already transferred >= 64 KiB
    /// (signals bulk traffic so concurrent bulk flows spread across up to 4 carriers while
    /// small interactive HTTP requests keep reusing 1–2 warm Chrome-like carriers!).
    pub fn is_bulk_active(&self) -> bool {
        let st = self.shared.lock().unwrap();
        if st.validator.active_streams.is_empty() {
            st.active_bulk_bytes.store(0, Ordering::Relaxed);
            false
        } else {
            st.active_bulk_bytes.load(Ordering::Relaxed) >= 65_536
        }
    }

    /// Last activity timestamp on this carrier (for K-4 idle carrier reclamation).
    pub fn last_activity(&self) -> Instant {
        self.shared.lock().unwrap().last_activity
    }

    /// Negotiated wire protocol version (`0x01` or `0x02`).
    pub fn protocol_version(&self) -> u8 {
        self.shared.lock().unwrap().protocol_version
    }

    /// Gracefully abort/close this client carrier (used when reaping excess idle carriers, K-4).
    pub fn close_idle(&self) {
        self.drain(1_000);
    }
}

/// Server-side active carrier runner for a verified `POST /v1/sync/channel` stream.
pub struct KiteServerCarrier {
    cmd_tx: mpsc::UnboundedSender<WriterCmd>,
    writer_notify: Arc<Notify>,
    shared: Arc<Mutex<SharedCarrierState>>,
}

/// Incoming stream opened by a Kite client on the server (TCP or v1.1 native UDP).
pub struct IncomingKiteStream {
    pub stream_id: u32,
    pub open: StreamOpenPayload,
    pub is_udp: bool,
    pub stream: KiteStream,
}

impl KiteServerCarrier {
    /// Start server-side carrier tasks on an established H2 `SendStream` + `RecvStream`
    /// backed by the process-wide `GlobalCreditBudget` (P0-2, P1-14) and connection abort handle (P1-8).
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_with_budget(
        send_stream: h2::SendStream<Bytes>,
        recv_stream: h2::RecvStream,
        tls_written_counter: Arc<AtomicU64>,
        conn_abort: ConnectionAbortHandle,
        manifest: TierManifest,
        shaping_enabled: bool,
        global_budget: Arc<GlobalCreditBudget>,
        rng_seed: Option<u64>,
    ) -> (Self, mpsc::UnboundedReceiver<IncomingKiteStream>) {
        Self::spawn_with_options(
            send_stream,
            recv_stream,
            tls_written_counter,
            conn_abort,
            manifest,
            shaping_enabled,
            global_budget,
            rng_seed,
            Duration::from_millis(CONTROL_ZERO_PROGRESS_TIMEOUT_MS),
        )
    }

    /// Start server-side carrier tasks with an explicit zero-progress stall timeout and protocol version.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_with_options(
        send_stream: h2::SendStream<Bytes>,
        recv_stream: h2::RecvStream,
        tls_written_counter: Arc<AtomicU64>,
        conn_abort: ConnectionAbortHandle,
        manifest: TierManifest,
        shaping_enabled: bool,
        global_budget: Arc<GlobalCreditBudget>,
        rng_seed: Option<u64>,
        stall_timeout: Duration,
    ) -> (Self, mpsc::UnboundedReceiver<IncomingKiteStream>) {
        Self::spawn_with_version(
            send_stream,
            recv_stream,
            tls_written_counter,
            conn_abort,
            manifest,
            shaping_enabled,
            global_budget,
            rng_seed,
            stall_timeout,
            PROTOCOL_VERSION,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn spawn_with_version(
        send_stream: h2::SendStream<Bytes>,
        recv_stream: h2::RecvStream,
        tls_written_counter: Arc<AtomicU64>,
        conn_abort: ConnectionAbortHandle,
        manifest: TierManifest,
        shaping_enabled: bool,
        global_budget: Arc<GlobalCreditBudget>,
        rng_seed: Option<u64>,
        stall_timeout: Duration,
        protocol_version: u8,
    ) -> (Self, mpsc::UnboundedReceiver<IncomingKiteStream>) {
        Self::spawn_with_v3_prelude(
            send_stream,
            recv_stream,
            tls_written_counter,
            conn_abort,
            manifest,
            shaping_enabled,
            global_budget,
            rng_seed,
            stall_timeout,
            protocol_version,
            None,
            Bytes::new(),
        )
    }

    /// Start server-side carrier tasks for Kite v1.2/v1.3 (`Version = 0x03`), feeding the decrypted
    /// single early frame (`prelude_frame`) and any leftover H2 bytes (`prelude_tail`) into the
    /// EXACT SAME 4-step validator, atomic `ΣG` admission, F-3 check, and G/P/C ledger (§4.6, C5).
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_with_v3_prelude(
        send_stream: h2::SendStream<Bytes>,
        recv_stream: h2::RecvStream,
        tls_written_counter: Arc<AtomicU64>,
        conn_abort: ConnectionAbortHandle,
        manifest: TierManifest,
        shaping_enabled: bool,
        global_budget: Arc<GlobalCreditBudget>,
        rng_seed: Option<u64>,
        stall_timeout: Duration,
        protocol_version: u8,
        prelude_frame: Option<RawFrame>,
        prelude_tail: Bytes,
    ) -> (Self, mpsc::UnboundedReceiver<IncomingKiteStream>) {
        Self::spawn_with_v3_prelude_and_controls(
            send_stream,
            recv_stream,
            tls_written_counter,
            conn_abort,
            manifest,
            shaping_enabled,
            global_budget,
            rng_seed,
            stall_timeout,
            protocol_version,
            prelude_frame,
            prelude_tail,
            CarrierLowatControl::default(),
            None,
        )
    }

    /// Server-side v1.3 carrier spawner wired with dynamic `CarrierLowatControl` and `IoWakeHandle`.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_with_v3_prelude_and_controls(
        send_stream: h2::SendStream<Bytes>,
        recv_stream: h2::RecvStream,
        tls_written_counter: Arc<AtomicU64>,
        conn_abort: ConnectionAbortHandle,
        manifest: TierManifest,
        shaping_enabled: bool,
        global_budget: Arc<GlobalCreditBudget>,
        rng_seed: Option<u64>,
        stall_timeout: Duration,
        protocol_version: u8,
        prelude_frame: Option<RawFrame>,
        prelude_tail: Bytes,
        lowat_ctrl: CarrierLowatControl,
        io_wake: Option<IoWakeHandle>,
    ) -> (Self, mpsc::UnboundedReceiver<IncomingKiteStream>) {
        Self::spawn_with_v3_prelude_and_controls_and_stats(
            send_stream,
            recv_stream,
            tls_written_counter,
            conn_abort,
            manifest,
            shaping_enabled,
            global_budget,
            rng_seed,
            stall_timeout,
            protocol_version,
            prelude_frame,
            prelude_tail,
            lowat_ctrl,
            io_wake,
            ShapeAdvConfig::default(),
            None,
        )
    }

    /// Server-side v1.5 carrier spawner wired with configurable `ShapeAdvConfig` and `/stats` wire counters (P1-5).
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_with_v3_prelude_and_controls_and_stats(
        send_stream: h2::SendStream<Bytes>,
        recv_stream: h2::RecvStream,
        tls_written_counter: Arc<AtomicU64>,
        conn_abort: ConnectionAbortHandle,
        manifest: TierManifest,
        shaping_enabled: bool,
        global_budget: Arc<GlobalCreditBudget>,
        rng_seed: Option<u64>,
        stall_timeout: Duration,
        protocol_version: u8,
        prelude_frame: Option<RawFrame>,
        prelude_tail: Bytes,
        lowat_ctrl: CarrierLowatControl,
        io_wake: Option<IoWakeHandle>,
        shape_adv: ShapeAdvConfig,
        wire_counters: Option<Arc<CarrierWireCounters>>,
    ) -> (Self, mpsc::UnboundedReceiver<IncomingKiteStream>) {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let writer_notify = Arc::new(Notify::new());
        if let Some(ref w) = io_wake {
            w.bind_notify(Arc::clone(&writer_notify));
            if protocol_version >= PROTOCOL_VERSION_V1_2 {
                w.enable_server_ack_coalesce();
            }
        }
        let (incoming_tx, incoming_rx) = mpsc::unbounded_channel();
        let shared = Arc::new(Mutex::new(SharedCarrierState {
            validator: CarrierValidator::new_with_version(
                EndpointRole::Server,
                None,
                protocol_version,
            ),
            stream_sinks: HashMap::new(),
            stream_send_bufs: HashMap::new(),
            ready_send_sids: VecDeque::new(),
            udp_sids: HashSet::new(),
            credit_pending_sids: HashSet::new(),
            active_flush_waiters: Arc::new(AtomicUsize::new(0)),
            lowat_ctrl,
            pending_stream_reservations: 0,
            pending_udp_reservations: 0,
            max_pending_opens: manifest.max_pending_admission,
            shaping_enabled,
            global_budget,
            conn_abort,
            last_activity: Instant::now(),
            protocol_version,
            soft_retired: false,
            active_bulk_bytes: Arc::new(AtomicU64::new(0)),
            total_rx_bytes: Arc::new(AtomicU64::new(0)),
            total_tx_bytes: Arc::new(AtomicU64::new(0)),
        }));

        let reader_shared = Arc::clone(&shared);
        let reader_cmd = cmd_tx.clone();
        let reader_notify = Arc::clone(&writer_notify);
        tokio::spawn(async move {
            run_carrier_reader(
                recv_stream,
                reader_shared,
                reader_cmd,
                reader_notify,
                Some(incoming_tx),
                None,
                prelude_frame,
                prelude_tail,
            )
            .await;
        });

        let writer_shared = Arc::clone(&shared);
        let wn = Arc::clone(&writer_notify);
        let progress = WriteProgressTracker::new(tls_written_counter, stall_timeout);
        let rng = match rng_seed {
            Some(s) => StdRng::seed_from_u64(s),
            None => StdRng::from_entropy(),
        };
        tokio::spawn(async move {
            run_carrier_writer(
                send_stream,
                cmd_rx,
                wn,
                writer_shared,
                progress,
                manifest,
                shaping_enabled,
                EndpointRole::Server,
                rng,
                io_wake,
                shape_adv,
                false,
                wire_counters,
                None,
            )
            .await;
        });

        (
            Self {
                cmd_tx,
                writer_notify,
                shared,
            },
            incoming_rx,
        )
    }

    /// Convenience constructor for standalone callers/tests using a dedicated `GlobalCreditBudget`.
    pub fn spawn(
        send_stream: h2::SendStream<Bytes>,
        recv_stream: h2::RecvStream,
        tls_written_counter: Arc<AtomicU64>,
        manifest: TierManifest,
        shaping_enabled: bool,
        global_budget: Arc<GlobalCreditBudget>,
    ) -> (Self, mpsc::UnboundedReceiver<IncomingKiteStream>) {
        Self::spawn_with_budget(
            send_stream,
            recv_stream,
            tls_written_counter,
            ConnectionAbortHandle::default(),
            manifest,
            shaping_enabled,
            global_budget,
            None,
        )
    }

    /// Snapshot `(stream_id, granted_unconsumed, received_pending)` across all active streams on this carrier (P0-2).
    pub fn snapshot_stream_credits(&self) -> Vec<(u32, u32, u32)> {
        self.shared.lock().unwrap().validator.active_stream_credits()
    }

    /// Evict a specific victim stream with `STREAM_RST(MemEvict)` during high-watermark (P0-2).
    pub fn evict_stream_mem(&self, stream_id: u32) {
        self.send_rst(stream_id, ErrCode::MemEvict);
    }

    /// Trigger credit window re-evaluation across all active streams upon exiting high-watermark (P0-2).
    pub fn reevaluate_credits(&self) {
        let _ = self.cmd_tx.send(WriterCmd::ReevaluateCredits);
        self.writer_notify.notify_one();
    }

    pub fn send_rst(&self, stream_id: u32, err_code: ErrCode) {
        {
            let mut st = self.shared.lock().unwrap();
            st.remove_active_stream_accounted(stream_id);
            if let Some(tx) = st.stream_sinks.remove(&stream_id) {
                let _ = tx.send(StreamEvent::Rst(err_code));
            }
            if let Some(sb) = st.stream_send_bufs.remove(&stream_id) {
                sb.lock()
                    .unwrap()
                    .close_with_error(io::ErrorKind::ConnectionReset);
            }
        }
        let _ = self.cmd_tx.send(WriterCmd::SendRst {
            stream_id,
            err_code,
        });
        self.writer_notify.notify_one();
    }

    /// Reset all currently active UDP streams on this carrier without disturbing TCP streams
    /// (V1.6 P2: immediate enforcement when node/user UDP permission is revoked via `PUT /configs`).
    pub fn reset_udp_streams(&self, err_code: ErrCode) -> usize {
        let udp_ids: Vec<u32> = {
            let mut st = self.shared.lock().unwrap();
            let ids: Vec<u32> = st.udp_sids.iter().copied().collect();
            for &sid in &ids {
                st.remove_active_stream_accounted(sid);
                if let Some(tx) = st.stream_sinks.remove(&sid) {
                    let _ = tx.send(StreamEvent::Rst(err_code));
                }
                if let Some(sb) = st.stream_send_bufs.remove(&sid) {
                    sb.lock()
                        .unwrap()
                        .close_with_error(io::ErrorKind::PermissionDenied);
                }
            }
            ids
        };
        let count = udp_ids.len();
        for sid in udp_ids {
            let _ = self.cmd_tx.send(WriterCmd::SendRst {
                stream_id: sid,
                err_code,
            });
        }
        if count > 0 {
            self.writer_notify.notify_one();
        }
        count
    }

    /// Override per-carrier concurrent active stream cap (P0-B, default 128).
    pub fn set_max_active_streams(&self, max: usize) {
        self.shared
            .lock()
            .unwrap()
            .validator
            .set_max_active_streams(max);
    }

    /// Returns true if the server carrier writer task has terminated.
    pub fn is_closed(&self) -> bool {
        self.cmd_tx.is_closed()
    }

    pub fn drain(&self, deadline_ms: u32) {
        let clamped = deadline_ms.clamp(DRAIN_DEADLINE_MIN_MS, DRAIN_DEADLINE_MAX_MS);
        let _ = self
            .cmd_tx
            .send(WriterCmd::SendDrain { deadline_ms: clamped });
        self.writer_notify.notify_one();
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
        self.writer_notify.notify_one();
    }

    /// Immediately terminate the server carrier (connection driver, reader, and writer)
    /// without emitting further frames.
    pub fn abort(&self) {
        {
            let mut st = self.shared.lock().unwrap();
            st.conn_abort.abort();
            st.close_all_streams();
        }
        let _ = self.cmd_tx.send(WriterCmd::FatalAbort);
        self.writer_notify.notify_one();
    }
}

/// Full-duplex logical TCP stream multiplexed over a Kite v1.0 carrier (`AsyncRead + AsyncWrite`)
/// with bounded send backpressure (P0-1) and clean RST/FIN drop semantics (P1-5).
pub struct KiteStream {
    stream_id: u32,
    role: EndpointRole,
    cmd_tx: mpsc::UnboundedSender<WriterCmd>,
    writer_notify: Arc<Notify>,
    shared: Arc<Mutex<SharedCarrierState>>,
    event_rx: mpsc::UnboundedReceiver<StreamEvent>,
    send_buf: Arc<Mutex<StreamSendBuffer>>,
    read_buf: BytesMut,
    read_eof: bool,
    reset_err: Option<ErrCode>,
    first_data_delivered: bool,
    write_closed: bool,
    /// Per-stream latency timestamps for P2-1 diagnostics (OPEN enqueued / written / first response byte).
    open_enqueued_at: Instant,
    first_byte_logged: bool,
}

impl KiteStream {
    #[allow(clippy::too_many_arguments)]
    fn new(
        stream_id: u32,
        cmd_tx: mpsc::UnboundedSender<WriterCmd>,
        writer_notify: Arc<Notify>,
        shared: Arc<Mutex<SharedCarrierState>>,
        event_rx: mpsc::UnboundedReceiver<StreamEvent>,
        send_buf: Arc<Mutex<StreamSendBuffer>>,
        initial_read_buf: BytesMut,
        role: EndpointRole,
    ) -> Self {
        Self {
            stream_id,
            role,
            cmd_tx,
            writer_notify,
            shared,
            event_rx,
            send_buf,
            read_buf: initial_read_buf,
            read_eof: false,
            reset_err: None,
            first_data_delivered: false,
            write_closed: false,
            open_enqueued_at: Instant::now(),
            first_byte_logged: false,
        }
    }

    pub fn stream_id(&self) -> u32 {
        self.stream_id
    }

    /// Convert this `KiteStream` into a Kite v1.1 `KiteUdpStream` with self-delimiting `UdpRecord`
    /// framing, 32 KiB / 250 ms head-drop send queue, and unique final `on_deliver_upper(R)` settlement.
    pub fn into_udp(mut self) -> KiteUdpStream {
        let allow_fqdn = self.role == EndpointRole::Server;
        let mut decoder = UdpRecordDecoder::new(allow_fqdn);
        if !self.read_buf.is_empty() {
            decoder.push_bytes(&self.read_buf);
            self.read_buf.clear();
        }
        KiteUdpStream {
            inner: self,
            decoder,
        }
    }

    /// Explicitly reset this stream with a Kite `ErrCode`.
    pub fn reset(&mut self, err_code: ErrCode) {
        if !self.write_closed {
            self.write_closed = true;
            self.reset_err = Some(err_code);
            {
                let mut st = self.shared.lock().unwrap();
                st.remove_active_stream_accounted(self.stream_id);
                st.stream_sinks.remove(&self.stream_id);
                st.stream_send_bufs.remove(&self.stream_id);
            }
            self.send_buf
                .lock()
                .unwrap()
                .close_with_error(io::ErrorKind::ConnectionReset);
            let _ = self.cmd_tx.send(WriterCmd::SendRst {
                stream_id: self.stream_id,
                err_code,
            });
            self.writer_notify.notify_one();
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

        let (delta_opt, armed_pending_credit) = {
            let mut st = self.shared.lock().unwrap();
            let was_empty = st.credit_pending_sids.is_empty();
            st.active_bulk_bytes.fetch_add(n as u64, Ordering::Relaxed);
            st.total_rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
            if let Some(active) = st.validator.active_streams.get_mut(&self.stream_id) {
                let _ = active.recv_credit.on_deliver_upper(n as u32);
            }
            let d = st.try_commit_credit_grant(self.stream_id, now, force_first);
            let became_pending = was_empty && !st.credit_pending_sids.is_empty();
            (d, became_pending)
        };

        if let Some(delta) = delta_opt {
            let _ = self.cmd_tx.send(WriterCmd::SendCredit {
                stream_id: self.stream_id,
                delta,
            });
            self.writer_notify.notify_one();
        } else if armed_pending_credit {
            // V1.7.1 P1-4: Wake sleeping carrier writer whenever `credit_pending_sids` transitions
            // empty -> non-empty so the 100 ms credit fallback timer ALWAYS arms (kills 88s/38s stalls!).
            self.writer_notify.notify_one();
        }
    }
}

impl AsyncRead for KiteStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let mut total_copied = 0usize;

        // 1. Drain any buffered received_pending (including BUNDLE_OPEN InitialPayload; P1-6)
        //    BEFORE reporting EOF (§5.2).
        if !self.read_buf.is_empty() {
            let take = buf.remaining().min(self.read_buf.len());
            let chunk = self.read_buf.split_to(take);
            buf.put_slice(&chunk);
            total_copied += take;
        }

        // 2. Opportunistically coalesce additional already-queued frames via `try_recv` up to
        //    `buf.remaining()` (up to 128-256 KiB per poll_read!) with ZERO intermediate memcpy!
        if total_copied > 0 {
            while buf.remaining() > 0 && self.read_buf.is_empty() && !self.read_eof && self.reset_err.is_none() {
                match self.event_rx.try_recv() {
                    Ok(StreamEvent::Data(data)) => {
                        if data.is_empty() {
                            continue;
                        }
                        let rem = buf.remaining();
                        if data.len() <= rem {
                            buf.put_slice(&data);
                            total_copied += data.len();
                        } else {
                            buf.put_slice(&data[..rem]);
                            self.read_buf.extend_from_slice(&data[rem..]);
                            total_copied += rem;
                            break;
                        }
                    }
                    Ok(StreamEvent::Fin) => {
                        self.read_eof = true;
                        break;
                    }
                    Ok(StreamEvent::Rst(code)) => {
                        self.reset_err = Some(code);
                        break;
                    }
                    Err(_) => break,
                }
            }
            self.account_upper_delivery(total_copied);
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
                    // P1-a: Channel closed WITHOUT prior StreamEvent::Fin means abrupt carrier
                    // teardown or local reset — NEVER report clean Ok(0) EOF!
                    self.reset_err = Some(ErrCode::Refused);
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "kite carrier closed before stream FIN",
                    )));
                }
                Poll::Ready(Some(StreamEvent::Data(data))) => {
                    if data.is_empty() {
                        continue;
                    }
                    if !self.first_byte_logged && self.role == EndpointRole::Client {
                        self.first_byte_logged = true;
                        let first_byte_ms = self.open_enqueued_at.elapsed().as_secs_f64() * 1000.0;
                        tracing::debug!(
                            stream_id = self.stream_id,
                            first_byte_ms = first_byte_ms,
                            "kite stream first response byte delivered"
                        );
                    }
                    let rem = buf.remaining();
                    if data.len() <= rem {
                        buf.put_slice(&data);
                        total_copied += data.len();
                    } else {
                        buf.put_slice(&data[..rem]);
                        self.read_buf.extend_from_slice(&data[rem..]);
                        total_copied += rem;
                    }
                    // Coalesce any more queued frames immediately without extra syscalls or locks!
                    while buf.remaining() > 0 && self.read_buf.is_empty() {
                        match self.event_rx.try_recv() {
                            Ok(StreamEvent::Data(more)) => {
                                if more.is_empty() {
                                    continue;
                                }
                                let rem = buf.remaining();
                                if more.len() <= rem {
                                    buf.put_slice(&more);
                                    total_copied += more.len();
                                } else {
                                    buf.put_slice(&more[..rem]);
                                    self.read_buf.extend_from_slice(&more[rem..]);
                                    total_copied += rem;
                                    break;
                                }
                            }
                            Ok(StreamEvent::Fin) => {
                                self.read_eof = true;
                                break;
                            }
                            Ok(StreamEvent::Rst(code)) => {
                                self.reset_err = Some(code);
                                break;
                            }
                            Err(_) => break,
                        }
                    }
                    self.account_upper_delivery(total_copied);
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

impl KiteStream {
    /// V1.6.1 P0-2 + V1.7 P1-6: Zero-copy, zero-pinned-buffer bidirectional bridge between a
    /// [`KiteStream`] and an outbound TCP stream (e.g. `CountingTcpStream<TcpStream>`):
    /// - **Peer -> Kite (Download)**: checks `StreamSendBuffer` + `GlobalCreditBudget` space BEFORE
    ///   allocating or reading a single byte from TCP (0 bytes pinned when blocked on slow readers!),
    ///   then reads directly into offset `12` of a pre-framed `BytesMut` slab (0 `memcpy`, 0 `memset`!).
    /// - **Kite -> Peer (Upload)**: drains zero-copy `Bytes` chunks directly from `event_rx`/`read_buf`
    ///   and writes up to 8 chunks in one `poll_write_vectored` syscall (0 `memcpy`, 0 pinned buffer!).
    pub async fn bridge_bidirectional_zero_copy<P>(
        mut self,
        mut peer: P,
    ) -> io::Result<(u64, u64)>
    where
        P: AsyncRead + AsyncWrite + Unpin,
    {
        let mut peer_to_kite_done = false;
        let mut kite_to_peer_done = false;
        let mut peer_shutdown_pending = false;
        let mut pending_to_peer: VecDeque<Bytes> = VecDeque::with_capacity(8);
        let global_budget = Arc::clone(&self.shared.lock().unwrap().global_budget);

        // V1.7.1 P1-2 + V1.8 P1-6: RAII arena holding a pre-framed read slab + its exact
        // atomically-reserved `GlobalCreditBudget` bytes.
        // - For bulk downloads (`down_bytes >= 65_536` under < 50% budget), allocates a 256 KiB
        //   contiguous bump-arena and slices 16,375 B slabs via `split_to` (eliminating 9% kernel
        //   `clear_page_erms` + 16x malloc/free churn!).
        // - Immediately drops to 0 B when `space == 0` (slow readers in M-1 pin 0 bytes!).
        // - Drop automatically releases any un-pushed `reserved_bytes` so cancellation/errors NEVER leak!
        struct PendingReadArena {
            buf: BytesMut,
            reserved_bytes: usize,
            budget: Arc<GlobalCreditBudget>,
        }
        impl PendingReadArena {
            fn take_payload_slab(&mut self) -> Option<BytesMut> {
                let plen = self.buf.len().saturating_sub(BASE_HEADER_LEN);
                if plen == 0 {
                    return None;
                }
                let slab = if plen < 4096 && self.buf.capacity() >= STATE_B_H2_DATA_PAYLOAD {
                    // Copy tiny interactive reads into exact-sized BytesMut so they never pin 256 KiB!
                    let mut exact = BytesMut::with_capacity(BASE_HEADER_LEN + plen);
                    exact.extend_from_slice(&self.buf[..BASE_HEADER_LEN + plen]);
                    self.buf.clear();
                    exact
                } else {
                    self.buf.split_to(BASE_HEADER_LEN + plen)
                };
                self.reserved_bytes = self.reserved_bytes.saturating_sub(plen);
                Some(slab)
            }
            fn release_scratch_if_empty(&mut self) {
                if self.buf.len() <= BASE_HEADER_LEN {
                    self.buf = BytesMut::new();
                    if self.reserved_bytes > 0 {
                        let rem = self.reserved_bytes;
                        self.reserved_bytes = 0;
                        self.budget.sub_outbound_buffered(rem);
                    }
                }
            }
        }
        impl Drop for PendingReadArena {
            fn drop(&mut self) {
                if self.reserved_bytes > 0 {
                    let rem = self.reserved_bytes;
                    self.reserved_bytes = 0;
                    self.budget.sub_outbound_buffered(rem);
                }
            }
        }

        let mut arena = PendingReadArena {
            buf: BytesMut::new(),
            reserved_bytes: 0,
            budget: Arc::clone(&global_budget),
        };
        let mut up_bytes = 0u64;
        let mut down_bytes = 0u64;

        if !self.read_buf.is_empty() {
            pending_to_peer.push_back(self.read_buf.split().freeze());
        }

        poll_fn(|cx| {
            let mut hit_batch_cap = false;

            // Direction 1: peer -> KiteStream (atomic CAS budget + zero-copy bump-arena read!)
            if !peer_to_kite_done {
                let mut pushed_any = false;
                let mut need_enqueue = false;
                for i in 0..16 {
                    if self.write_closed || self.cmd_tx.is_closed() {
                        peer_to_kite_done = true;
                        arena.release_scratch_if_empty();
                        break;
                    }
                    let observed_epoch = global_budget.outbound_freed_epoch();
                    let cur_payload = arena.buf.len().saturating_sub(BASE_HEADER_LEN);
                    let want_more = MAX_STREAM_DATA_CHUNK.saturating_sub(cur_payload);
                    if want_more == 0 {
                        if let Some(full) = arena.take_payload_slab() {
                            let mut sb = self.send_buf.lock().unwrap();
                            sb.push_preframed_slab_prereserved(full);
                            if !sb.ready_queued {
                                sb.ready_queued = true;
                                need_enqueue = true;
                            }
                            pushed_any = true;
                        }
                        continue;
                    }

                    // V1.7.1 P1-1 + P1-2: Check stream state AND atomically CAS-reserve global
                    // outbound bytes BEFORE touching TCP or allocating memory!
                    let reservation = {
                        let mut sb = self.send_buf.lock().unwrap();
                        if let Some(kind) = sb.closed_err {
                            return Poll::Ready(Err(io::Error::new(kind, "kite stream closed")));
                        }
                        if sb.fin_requested {
                            peer_to_kite_done = true;
                            None
                        } else {
                            let effective_buffered = sb.buffered_bytes.saturating_add(cur_payload);
                            if let Some(res) = global_budget.try_reserve_outbound_bytes(
                                effective_buffered,
                                want_more,
                                MAX_STREAM_SEND_BUF,
                                MAX_STREAM_SEND_BUF_HIGH_WM,
                                MAX_STREAM_DATA_CHUNK,
                            ) {
                                Some(res)
                            } else {
                                sb.write_waker = Some(cx.waker().clone());
                                // Only register global waker when global cap constrained us
                                // (observed_epoch prevents 100% CPU busy-spin at 56-64 MiB & HW!).
                                if effective_buffered < MAX_STREAM_SEND_BUF {
                                    global_budget.register_outbound_waker(cx.waker(), observed_epoch);
                                }
                                None
                            }
                        }
                    };
                    let Some(reservation) = reservation else {
                        // Flush any partial bytes already buffered before parking, or drop empty scratch
                        if let Some(partial) = arena.take_payload_slab() {
                            let mut sb = self.send_buf.lock().unwrap();
                            sb.push_preframed_slab_prereserved(partial);
                            if !sb.ready_queued {
                                sb.ready_queued = true;
                                need_enqueue = true;
                            }
                            pushed_any = true;
                        }
                        arena.release_scratch_if_empty();
                        break;
                    };

                    let want = reservation.bytes();
                    if arena.buf.is_empty() {
                        if arena.buf.capacity() < BASE_HEADER_LEN + want {
                            let cap = if down_bytes >= 65_536
                                && want == MAX_STREAM_DATA_CHUNK
                                && global_budget.outbound_buffered()
                                    < global_budget.outbound_budget_bytes() / 2
                            {
                                16 * STATE_B_H2_DATA_PAYLOAD
                            } else {
                                BASE_HEADER_LEN + want
                            };
                            arena.buf = BytesMut::with_capacity(cap);
                        }
                        arena.buf.put_slice(&[0u8; BASE_HEADER_LEN]);
                    } else if arena.buf.capacity() < arena.buf.len() + want {
                        arena.buf.reserve(want);
                    }

                    let dst = &mut arena.buf.spare_capacity_mut()[..want];
                    let mut rbuf = ReadBuf::uninit(dst);
                    match Pin::new(&mut peer).poll_read(cx, &mut rbuf) {
                        Poll::Pending => {
                            drop(reservation);
                            // Flush any partial interactive bytes immediately (0 ms latency!)
                            if let Some(partial) = arena.take_payload_slab() {
                                let mut sb = self.send_buf.lock().unwrap();
                                sb.push_preframed_slab_prereserved(partial);
                                if !sb.ready_queued {
                                    sb.ready_queued = true;
                                    need_enqueue = true;
                                }
                                pushed_any = true;
                            }
                            break;
                        }
                        Poll::Ready(Err(e)) => {
                            drop(reservation);
                            if let Some(partial) = arena.take_payload_slab() {
                                let mut sb = self.send_buf.lock().unwrap();
                                sb.push_preframed_slab_prereserved(partial);
                                if !sb.ready_queued {
                                    sb.ready_queued = true;
                                    need_enqueue = true;
                                }
                                pushed_any = true;
                            }
                            if pushed_any {
                                if need_enqueue {
                                    self.shared
                                        .lock()
                                        .unwrap()
                                        .ready_send_sids
                                        .push_back(self.stream_id);
                                }
                                self.writer_notify.notify_one();
                            }
                            return Poll::Ready(Err(e));
                        }
                        Poll::Ready(Ok(())) => {
                            let n = rbuf.filled().len();
                            if n == 0 {
                                drop(reservation);
                                peer_to_kite_done = true;
                                let trailing = arena.take_payload_slab();
                                arena.release_scratch_if_empty();
                                if !self.write_closed {
                                    self.write_closed = true;
                                    let mut sb = self.send_buf.lock().unwrap();
                                    if let Some(partial) = trailing {
                                        sb.push_preframed_slab_prereserved(partial);
                                    }
                                    sb.fin_requested = true;
                                    if !sb.ready_queued {
                                        sb.ready_queued = true;
                                        need_enqueue = true;
                                    }
                                    pushed_any = true;
                                }
                                break;
                            }
                            // SAFETY: `poll_read` initialized the first `n` bytes of `dst`.
                            unsafe {
                                arena.buf.advance_mut(n);
                            }
                            // Settle reservation: keep exact `n` bytes reserved, release `want - n` immediately!
                            reservation.commit(n);
                            arena.reserved_bytes += n;
                            down_bytes += n as u64;
                            let filled_payload = arena.buf.len() - BASE_HEADER_LEN;
                            // Push immediately once we reach a full 16,363 B frame (or filled `want`).
                            if (filled_payload >= MAX_STREAM_DATA_CHUNK || n == want)
                                && let Some(full) = arena.take_payload_slab()
                            {
                                let mut sb = self.send_buf.lock().unwrap();
                                sb.push_preframed_slab_prereserved(full);
                                if !sb.ready_queued {
                                    sb.ready_queued = true;
                                    need_enqueue = true;
                                }
                                pushed_any = true;
                            }
                            if i == 15 {
                                if let Some(partial) = arena.take_payload_slab() {
                                    let mut sb = self.send_buf.lock().unwrap();
                                    sb.push_preframed_slab_prereserved(partial);
                                    if !sb.ready_queued {
                                        sb.ready_queued = true;
                                        need_enqueue = true;
                                    }
                                    pushed_any = true;
                                }
                                hit_batch_cap = true;
                            }
                        }
                    }
                }
                if pushed_any {
                    if need_enqueue {
                        self.shared
                            .lock()
                            .unwrap()
                            .ready_send_sids
                            .push_back(self.stream_id);
                    }
                    self.writer_notify.notify_one();
                }
            }

            // Direction 2: KiteStream -> peer (zero-copy vectored write of `Bytes` chunks!)
            if !kite_to_peer_done {
                for i in 0..16 {
                    if pending_to_peer.is_empty() && !peer_shutdown_pending {
                        if let Some(code) = self.reset_err {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::ConnectionReset,
                                format!("kite stream reset: {:?}", code),
                            )));
                        }
                        if self.read_eof {
                            peer_shutdown_pending = true;
                        } else {
                            match self.event_rx.poll_recv(cx) {
                                Poll::Pending => break,
                                Poll::Ready(None) => {
                                    self.reset_err = Some(ErrCode::Refused);
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::ConnectionReset,
                                        "kite carrier closed before stream FIN",
                                    )));
                                }
                                Poll::Ready(Some(StreamEvent::Data(b))) => {
                                    if !b.is_empty() {
                                        pending_to_peer.push_back(b);
                                    }
                                    while pending_to_peer.len() < 8 {
                                        match self.event_rx.try_recv() {
                                            Ok(StreamEvent::Data(more)) => {
                                                if !more.is_empty() {
                                                    pending_to_peer.push_back(more);
                                                }
                                            }
                                            Ok(StreamEvent::Fin) => {
                                                self.read_eof = true;
                                                break;
                                            }
                                            Ok(StreamEvent::Rst(code)) => {
                                                self.reset_err = Some(code);
                                                break;
                                            }
                                            Err(_) => break,
                                        }
                                    }
                                }
                                Poll::Ready(Some(StreamEvent::Fin)) => {
                                    self.read_eof = true;
                                    peer_shutdown_pending = true;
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

                    if !pending_to_peer.is_empty() {
                        let write_res = if pending_to_peer.len() == 1 {
                            Pin::new(&mut peer).poll_write(cx, &pending_to_peer[0])
                        } else {
                            let mut slices = [io::IoSlice::new(&[]); 8];
                            let cnt = pending_to_peer.len().min(8);
                            for (slot, chunk) in
                                slices.iter_mut().zip(pending_to_peer.iter().take(cnt))
                            {
                                *slot = io::IoSlice::new(chunk);
                            }
                            Pin::new(&mut peer).poll_write_vectored(cx, &slices[..cnt])
                        };
                        match write_res {
                            Poll::Pending => break,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(0)) => {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::WriteZero,
                                    "outbound write zero",
                                )));
                            }
                            Poll::Ready(Ok(mut written)) => {
                                let delivered = written;
                                up_bytes += delivered as u64;
                                while written > 0 {
                                    let Some(front) = pending_to_peer.front_mut() else {
                                        break;
                                    };
                                    if written >= front.len() {
                                        written -= front.len();
                                        pending_to_peer.pop_front();
                                    } else {
                                        let _ = front.split_to(written);
                                        written = 0;
                                    }
                                }
                                self.account_upper_delivery(delivered);
                                if i == 15 {
                                    hit_batch_cap = true;
                                }
                                continue;
                            }
                        }
                    }

                    if peer_shutdown_pending && pending_to_peer.is_empty() {
                        match Pin::new(&mut peer).poll_shutdown(cx) {
                            Poll::Pending => break,
                            Poll::Ready(Ok(())) => {
                                kite_to_peer_done = true;
                                peer_shutdown_pending = false;
                                break;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        }
                    }
                    break;
                }
            }

            if peer_to_kite_done && kite_to_peer_done {
                return Poll::Ready(Ok((up_bytes, down_bytes)));
            }
            if hit_batch_cap {
                cx.waker().wake_by_ref();
            }
            Poll::Pending
        })
        .await
    }
}

impl AsyncWrite for KiteStream {
    /// P0-1 + V1.6.1 P1-1: Bounded per-stream & global send buffer backpressure (`<= MAX_STREAM_SEND_BUF`).
    /// Registers both per-stream and global outbound budget wakers so budget release ALWAYS wakes blocked streams!
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "kite stream write half closed",
            )));
        }
        if self.cmd_tx.is_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "kite carrier closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let global_budget = Arc::clone(&self.shared.lock().unwrap().global_budget);
        let observed_epoch = global_budget.outbound_freed_epoch();
        let mut sb = self.send_buf.lock().unwrap();
        if let Some(kind) = sb.closed_err {
            return Poll::Ready(Err(io::Error::new(kind, "kite stream closed")));
        }
        if sb.fin_requested {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "kite stream write half closed",
            )));
        }
        let Some(reservation) = global_budget.try_reserve_outbound_bytes(
            sb.buffered_bytes,
            buf.len(),
            MAX_STREAM_SEND_BUF,
            MAX_STREAM_SEND_BUF_HIGH_WM,
            MAX_STREAM_DATA_CHUNK,
        ) else {
            sb.write_waker = Some(cx.waker().clone());
            if sb.buffered_bytes < MAX_STREAM_SEND_BUF {
                global_budget.register_outbound_waker(cx.waker(), observed_epoch);
            }
            return Poll::Pending;
        };

        let n = reservation.bytes();
        reservation.commit(n);
        sb.push_tcp_preframed_prereserved(&buf[..n]);
        let need_enqueue = !sb.ready_queued;
        if need_enqueue {
            sb.ready_queued = true;
        }
        drop(sb);

        if need_enqueue {
            self.shared.lock().unwrap().ready_send_sids.push_back(self.stream_id);
        }
        self.writer_notify.notify_one();
        Poll::Ready(Ok(n))
    }

    /// P0-1 + V1.7 P1-8: Wait until written bytes are submitted; on active bulk TCP uploads
    /// (`written_total >= 65_536`) with only a tiny sub-frame remainder (`< 16,363 B`) held for State B
    /// full-frame coalescing, return `Ready` immediately so `CopyBuffer` keeps pipelining without
    /// per-64KiB stop-and-wait bubbles (the 10 ms State B timer and `FIN` still flush true tails!).
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut sb = self.send_buf.lock().unwrap();
        if let Some(kind) = sb.closed_err {
            return Poll::Ready(Err(io::Error::new(kind, "kite stream closed")));
        }
        if sb.flushed_total >= sb.written_total {
            return Poll::Ready(Ok(()));
        }
        if sb.written_total >= 65_536
            && sb.buffered_bytes < MAX_STREAM_DATA_CHUNK
            && !sb.fin_requested
            && sb.udp_queue.is_none()
        {
            return Poll::Ready(Ok(()));
        }
        if self.cmd_tx.is_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "kite carrier closed",
            )));
        }
        let had_waker = sb.flush_waker.is_some();
        sb.set_flush_waker(cx.waker().clone());
        drop(sb);
        // V1.6 P0-1: Wake carrier writer immediately when an explicit flush waiter arms so
        // interactive partial frames held in State B flush without waiting the 10 ms coalesce timer!
        if !had_waker {
            self.writer_notify.notify_one();
        }
        Poll::Pending
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_closed {
            self.write_closed = true;
            let need_enqueue = {
                let mut sb = self.send_buf.lock().unwrap();
                sb.fin_requested = true;
                let ne = !sb.ready_queued;
                if ne {
                    sb.ready_queued = true;
                }
                ne
            };
            if need_enqueue {
                self.shared.lock().unwrap().ready_send_sids.push_back(self.stream_id);
            }
            self.writer_notify.notify_one();
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for KiteStream {
    /// P1-5 + K-1:
    /// - If peer already sent FIN and all read data was drained (`read_eof && read_buf.is_empty()`),
    ///   emit `STREAM_FIN` (if not already sent) so the stream becomes bilaterally inactive.
    /// - Otherwise (dropped abruptly mid-stream, EVEN if local `write_closed == true` after HTTP GET
    ///   `shutdown()`!), immediately remove from `active_streams` (reclaiming slot & `ΣG`) and emit
    ///   `STREAM_RST(Refused)` so neither side leaks stream slots (K-1 fix!).
    fn drop(&mut self) {
        if self.reset_err.is_some() {
            return;
        }
        // Check if peer FIN is already queued in event_rx (e.g. caller read exact bytes without extra EOF poll)
        if !self.read_eof && self.read_buf.is_empty() {
            while let Ok(ev) = self.event_rx.try_recv() {
                match ev {
                    StreamEvent::Fin => {
                        self.read_eof = true;
                        break;
                    }
                    StreamEvent::Rst(code) => {
                        self.reset_err = Some(code);
                        return;
                    }
                    StreamEvent::Data(d) if !d.is_empty() => {
                        self.read_buf.extend_from_slice(&d);
                        break;
                    }
                    StreamEvent::Data(_) => {}
                }
            }
        }
        if self.read_eof && self.read_buf.is_empty() {
            if !self.write_closed {
                let need_enqueue = {
                    let mut sb = self.send_buf.lock().unwrap();
                    sb.fin_requested = true;
                    let ne = !sb.ready_queued;
                    if ne {
                        sb.ready_queued = true;
                    }
                    ne
                };
                if need_enqueue {
                    self.shared.lock().unwrap().ready_send_sids.push_back(self.stream_id);
                }
                self.writer_notify.notify_one();
            }
            return;
        }
        // When `self.write_closed == true`, only emit immediate RST if our `STREAM_FIN` has
        // ALREADY been emitted on the wire (`active.local_fin_sent == true`, i.e., client sent
        // HTTP GET + FIN and later cancelled — K-1!). If our reply + FIN are still flushing out
        // to H2 (`!local_fin_sent`), let the writer finish sending them without truncating!
        let should_rst_now = {
            let mut st = self.shared.lock().unwrap();
            let can_abort = !self.write_closed
                || st
                    .validator
                    .active_streams
                    .get(&self.stream_id)
                    .is_some_and(|a| a.local_fin_sent);
            if can_abort {
                let removed = st.remove_active_stream_accounted(self.stream_id);
                st.stream_sinks.remove(&self.stream_id);
                st.stream_send_bufs.remove(&self.stream_id);
                removed
            } else {
                false
            }
        };
        if should_rst_now {
            self.send_buf
                .lock()
                .unwrap()
                .close_with_error(io::ErrorKind::ConnectionReset);
            let _ = self.cmd_tx.send(WriterCmd::SendRst {
                stream_id: self.stream_id,
                err_code: ErrCode::Refused,
            });
            self.writer_notify.notify_one();
        }
    }
}

/// Kite v1.1 (`Version = 0x02`) native UDP stream multiplexed over a physical Kite carrier.
///
/// Enforces:
/// - Self-delimiting `UdpRecord` encoding/decoding (`AddrType=0x03` rejected S->C, `Port!=0`, `<=16,000 B`)
/// - Bounded `32 KiB` / `250 ms` head-drop outbound queue (`try_send_packet` NEVER blocks; P0-2, P1-4)
/// - Unique final credit settlement `on_deliver_upper(record_wire_len)` per complete record (P0-4)
/// - `STREAM_RST(ProtoErr)` on any malformed record or truncated trailing bytes at `STREAM_FIN`
pub struct KiteUdpStream {
    inner: KiteStream,
    decoder: UdpRecordDecoder,
}

impl KiteUdpStream {
    #[inline]
    pub fn stream_id(&self) -> u32 {
        self.inner.stream_id()
    }

    /// Reset this UDP stream with a Kite `ErrCode`.
    pub fn reset(&mut self, err_code: ErrCode) {
        self.inner.reset(err_code);
    }

    /// Non-blocking head-drop send of one `UdpPacket` (P0-2, P1-4).
    /// Returns `Ok(dropped_oldest_count)` on success (NEVER stalls caller!).
    pub fn try_send_packet(&self, pkt: &UdpPacket) -> Result<usize, TransportError> {
        if self.inner.write_closed || self.inner.cmd_tx.is_closed() {
            return Err(TransportError::CarrierClosed);
        }
        let encoded = pkt.encode_to_bytes()?;
        let now = Instant::now();
        let (dropped, need_enqueue) = {
            let mut sb = self.inner.send_buf.lock().unwrap();
            if sb.closed_err.is_some() || sb.fin_requested {
                return Err(TransportError::CarrierClosed);
            }
            let uq = sb.udp_queue.get_or_insert_with(UdpBoundedQueue::new);
            let d = uq.push_record(encoded, now);
            let new_bytes = uq.total_bytes();
            sb.set_udp_buffered(new_bytes);
            let ne = !sb.ready_queued;
            if ne {
                sb.ready_queued = true;
            }
            (d, ne)
        };
        if need_enqueue {
            self.inner
                .shared
                .lock()
                .unwrap()
                .ready_send_sids
                .push_back(self.inner.stream_id);
        }
        self.inner.writer_notify.notify_one();
        Ok(dropped)
    }

    /// Poll for the next decoded `(UdpPacket, wire_record_len)`.
    /// Settles `on_deliver_upper(wire_record_len)` EXACTLY ONCE per complete record (P0-4).
    pub fn poll_recv_packet(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<Option<(UdpPacket, usize)>>> {
        loop {
            match self.decoder.try_decode_next() {
                Ok(Some((pkt, wire_len))) => {
                    self.inner.account_upper_delivery(wire_len);
                    return Poll::Ready(Ok(Some((pkt, wire_len))));
                }
                Ok(None) => {}
                Err(e) => {
                    self.inner.reset(ErrCode::ProtoErr);
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("kite udp decode error: {e}"),
                    )));
                }
            }

            if let Some(code) = self.inner.reset_err {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    format!("kite udp stream reset: {:?}", code),
                )));
            }
            if self.inner.read_eof {
                if let Err(e) = self.decoder.check_clean_fin() {
                    self.inner.reset(ErrCode::ProtoErr);
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("kite udp truncated FIN: {e}"),
                    )));
                }
                return Poll::Ready(Ok(None));
            }

            match self.inner.event_rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.inner.reset_err = Some(ErrCode::Refused);
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "kite carrier closed before udp stream FIN",
                    )));
                }
                Poll::Ready(Some(StreamEvent::Data(data))) => {
                    if !data.is_empty() {
                        self.decoder.push_bytes(&data);
                    }
                }
                Poll::Ready(Some(StreamEvent::Fin)) => {
                    self.inner.read_eof = true;
                }
                Poll::Ready(Some(StreamEvent::Rst(code))) => {
                    self.inner.reset_err = Some(code);
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        format!("kite udp stream reset: {:?}", code),
                    )));
                }
            }
        }
    }

    /// Receive the next decoded `(UdpPacket, wire_record_len)`.
    pub async fn recv_packet(&mut self) -> io::Result<Option<(UdpPacket, usize)>> {
        poll_fn(|cx| self.poll_recv_packet(cx)).await
    }
}

/// Reader loop: reads frames via `H2FrameReader` (single `release_capacity`), runs 4-step validator,
/// maintains process-wide `GlobalCreditBudget` `ΣG`, delivers events to logical streams, and
/// aborts the H2 connection driver BEFORE dropping streams on Step 1/3 fatal (P1-8).
#[allow(clippy::too_many_arguments)]
async fn run_carrier_reader(
    recv_stream: h2::RecvStream,
    shared: Arc<Mutex<SharedCarrierState>>,
    cmd_tx: mpsc::UnboundedSender<WriterCmd>,
    writer_notify: Arc<Notify>,
    incoming_tx: Option<mpsc::UnboundedSender<IncomingKiteStream>>,
    on_profile_applied: Option<ProfileAppliedCallback>,
    mut prelude_frame: Option<RawFrame>,
    prelude_tail: Bytes,
) {
    let negotiated_version = shared.lock().unwrap().protocol_version;
    let mut reader = H2FrameReader::new_with_prelude(recv_stream, negotiated_version, prelude_tail);

    loop {
        let next = if let Some(first) = prelude_frame.take() {
            Ok(Some(first))
        } else {
            reader.next_frame().await
        };
        match next {
            Ok(Some(frame)) => {
                let now = Instant::now();
                let now_unix = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();

                let mut first_credit_to_send: Option<(u32, u32)> = None;
                let mut open_to_dispatch: Option<IncomingKiteStream> = None;
                let mut dropped_sink_rst: Option<u32> = None;

                let action = {
                    let mut st = shared.lock().unwrap();
                    st.last_activity = now;
                    // Snapshot pre-validation granted_unconsumed for affected stream so ΣG delta is exact!
                    let pre_g = if frame.frame_type.is_stream_frame() {
                        st.validator
                            .active_streams
                            .get(&frame.stream_id)
                            .map(|s| s.recv_credit.granted_unconsumed as u64)
                            .unwrap_or(0)
                    } else {
                        0
                    };

                    let mut act = st.validator.validate_frame(frame, now, now_unix);

                    match &act {
                        ValidationAction::StreamOpened {
                            stream_id,
                            open,
                            is_udp,
                        } => {
                            let sid = *stream_id;
                            let init_g = st
                                .validator
                                .active_streams
                                .get(&sid)
                                .map(|a| a.recv_credit.granted_unconsumed)
                                .unwrap_or(0);

                            // C5 (§4.6): Atomic `ΣG + INIT_STREAM_CREDIT` admission check BEFORE
                            // registering stream sinks, emitting initial CREDIT, or dialing target!
                            if !st
                                .global_budget
                                .try_reserve_initial_credit(INIT_STREAM_CREDIT, init_g)
                            {
                                st.validator.active_streams.remove(&sid);
                                act = ValidationAction::StreamRst {
                                    stream_id: sid,
                                    err_code: ErrCode::MemEvict,
                                };
                            } else {
                                let (ev_tx, ev_rx) = mpsc::unbounded_channel();
                                let kind = if *is_udp {
                                    StreamKind::Udp
                                } else {
                                    StreamKind::Tcp
                                };
                                let send_buf = Arc::new(Mutex::new(StreamSendBuffer::new_with_kind(
                                    kind,
                                    Arc::clone(&st.active_flush_waiters),
                                    Arc::clone(&st.global_budget),
                                )));
                                st.stream_sinks.insert(sid, ev_tx);
                                st.stream_send_bufs.insert(sid, Arc::clone(&send_buf));
                                st.register_stream_kind(sid, *is_udp);

                                // Server C->S first credit expansion at first writable opportunity (§5.4)
                                // (Only runs AFTER F-3 UDP record validation & atomic ΣG admission passed!)
                                if let Some(delta) = st.try_commit_credit_grant(sid, now, true) {
                                    first_credit_to_send = Some((sid, delta));
                                }
                                if incoming_tx.is_some() {
                                    let mut init_buf = BytesMut::new();
                                    if !open.initial_payload.is_empty() {
                                        init_buf.extend_from_slice(&open.initial_payload);
                                    }
                                    let stream = KiteStream::new(
                                        sid,
                                        cmd_tx.clone(),
                                        Arc::clone(&writer_notify),
                                        Arc::clone(&shared),
                                        ev_rx,
                                        send_buf,
                                        init_buf,
                                        EndpointRole::Server,
                                    );
                                    open_to_dispatch = Some(IncomingKiteStream {
                                        stream_id: sid,
                                        open: open.clone(),
                                        is_udp: *is_udp,
                                        stream,
                                    });
                                }
                            }
                        }
                        ValidationAction::StreamData { stream_id, data, .. } => {
                            // Subtract received payload bytes from process-wide ΣG
                            st.global_budget.sub_granted(data.len() as u64);
                            let send_failed = match st.stream_sinks.get(stream_id) {
                                Some(tx) => tx.send(StreamEvent::Data(data.clone())).is_err(),
                                None => true,
                            };
                            if send_failed {
                                // K-1: Local KiteStream already dropped; reclaim stream & notify peer!
                                if st.remove_active_stream_accounted(*stream_id) {
                                    st.stream_sinks.remove(stream_id);
                                    if let Some(sb) = st.stream_send_bufs.remove(stream_id) {
                                        sb.lock()
                                            .unwrap()
                                            .close_with_error(io::ErrorKind::ConnectionReset);
                                    }
                                    dropped_sink_rst = Some(*stream_id);
                                }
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
                                st.global_budget.sub_granted(pre_g);
                                st.unregister_stream_metadata(*stream_id);
                                st.stream_sinks.remove(stream_id);
                                if let Some(sb) = st.stream_send_bufs.remove(stream_id) {
                                    sb.lock().unwrap().wake_all();
                                }
                            }
                        }
                        ValidationAction::StreamPeerRst {
                            stream_id,
                            err_code,
                        } => {
                            st.global_budget.sub_granted(pre_g);
                            st.unregister_stream_metadata(*stream_id);
                            if let Some(tx) = st.stream_sinks.remove(stream_id) {
                                let _ = tx.send(StreamEvent::Rst(*err_code));
                            }
                            if let Some(sb) = st.stream_send_bufs.remove(stream_id) {
                                sb.lock()
                                    .unwrap()
                                    .close_with_error(io::ErrorKind::ConnectionReset);
                            }
                        }
                        ValidationAction::StreamRst {
                            stream_id,
                            err_code,
                        } => {
                            st.global_budget.sub_granted(pre_g);
                            st.unregister_stream_metadata(*stream_id);
                            if let Some(tx) = st.stream_sinks.remove(stream_id) {
                                let _ = tx.send(StreamEvent::Rst(*err_code));
                            }
                            if let Some(sb) = st.stream_send_bufs.remove(stream_id) {
                                sb.lock()
                                    .unwrap()
                                    .close_with_error(io::ErrorKind::ConnectionReset);
                            }
                        }
                        ValidationAction::StreamCredit { stream_id, .. } => {
                            st.enqueue_ready_stream(*stream_id);
                        }
                        _ => {}
                    }
                    act
                };

                match action {
                    ValidationAction::ConnectionFatal(reason) => {
                        tracing::warn!(reason = %reason, "kite connection-fatal protocol error; closing TLS with 0 new output bytes");
                        // P1-8: Abort H2 connection driver FIRST so h2 emits ZERO RST_STREAM(CANCEL) frames!
                        {
                            let st = shared.lock().unwrap();
                            st.conn_abort.abort();
                        }
                        let _ = cmd_tx.send(WriterCmd::FatalAbort);
                        writer_notify.notify_one();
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
                        writer_notify.notify_one();
                    }
                    ValidationAction::StreamPeerRst { stream_id, .. } => {
                        // Do NOT send second RST; purge all unsent frames incl. CREDIT (§5.2)
                        let _ = cmd_tx.send(WriterCmd::PurgeStreamOnPeerRst { stream_id });
                        writer_notify.notify_one();
                    }
                    ValidationAction::StreamOpened { is_udp, .. } => {
                        // P1-g & v1.1 P0-2: TCP opens trigger server State A; UDP opens bypass State A!
                        if !is_udp {
                            let _ = cmd_tx.send(WriterCmd::ServerOpenReceived);
                        }
                        if let Some((sid, delta)) = first_credit_to_send {
                            let _ = cmd_tx.send(WriterCmd::SendCredit {
                                stream_id: sid,
                                delta,
                            });
                        }
                        writer_notify.notify_one();
                        if let (Some(tx), Some(inc)) = (&incoming_tx, open_to_dispatch) {
                            let _ = tx.send(inc);
                        }
                    }
                    ValidationAction::StreamCredit { .. } => {
                        writer_notify.notify_one();
                    }
                    ValidationAction::CarrierDrain { .. } => {
                        // Wake writer so it arms the drain deadline timer (P1-9)
                        let _ = cmd_tx.send(WriterCmd::WakeData);
                        writer_notify.notify_one();
                    }
                    ValidationAction::CarrierSoftRetire => {
                        shared.lock().unwrap().soft_retired = true;
                        let _ = cmd_tx.send(WriterCmd::WakeData);
                        writer_notify.notify_one();
                    }
                    ValidationAction::ProfileApplied(pp) => {
                        if let Some(cb) = &on_profile_applied {
                            cb(pp.profile_ver, pp.tier_id);
                        }
                    }
                    ValidationAction::SilentDrop
                    | ValidationAction::StreamData { .. } => {
                        if let Some(sid) = dropped_sink_rst {
                            let _ = cmd_tx.send(WriterCmd::SendRst {
                                stream_id: sid,
                                err_code: ErrCode::Refused,
                            });
                            writer_notify.notify_one();
                        }
                    }
                    ValidationAction::StreamFin {
                        became_inactive, ..
                    } => {
                        if let Some(sid) = dropped_sink_rst {
                            let _ = cmd_tx.send(WriterCmd::SendRst {
                                stream_id: sid,
                                err_code: ErrCode::Refused,
                            });
                            writer_notify.notify_one();
                        } else if became_inactive {
                            // V1.6 P1-3: Wake writer when the last active stream finishes via peer FIN
                            // so a soft-retired or draining carrier emits H2 END_STREAM promptly!
                            writer_notify.notify_one();
                        }
                    }
                }
            }
            Ok(None) => {
                // Verify peer END_STREAM legality (§5.2: fatal truncation if any active stream)
                let ok = {
                    let st = shared.lock().unwrap();
                    st.validator.on_peer_end_stream().is_ok()
                };
                if !ok {
                    tracing::warn!("kite carrier truncated: peer sent END_STREAM with active streams");
                    {
                        let st = shared.lock().unwrap();
                        st.conn_abort.abort();
                    }
                    let _ = cmd_tx.send(WriterCmd::FatalAbort);
                    writer_notify.notify_one();
                }
                break;
            }
            Err(e) => {
                tracing::debug!(error = %e, "kite frame reader terminated");
                {
                    let st = shared.lock().unwrap();
                    st.conn_abort.abort();
                }
                let _ = cmd_tx.send(WriterCmd::FatalAbort);
                writer_notify.notify_one();
                break;
            }
        }
    }

    let mut st = shared.lock().unwrap();
    st.close_all_streams();
}

/// Queued control frame (high-priority, subject to §5.1 3 dependency invariants).
struct QueuedControlFrame {
    stream_id: u32, // 0 for connection-level frames
    frame: RawFrame,
}

/// Partially-written frame tail that MUST finish contiguously on the H2 byte stream (P1-b).
struct InFlightWrite {
    bytes: Bytes,
    is_control: bool,
    control_stream_id: u32,
    meta: Vec<(FrameType, u32, usize)>,
}

/// State A RTCD scheduling runtime state (P1-2 / P1-g).
struct StateARuntime {
    batch_admitted: bool,
    next_slot_at: Instant,
    remaining_tail_slots: usize,
    tail_dt: Duration,
}

type PendingOpenEntry = (
    StreamOpenPayload,
    Bytes,
    bool,
    Option<StreamSlotReservation>,
    oneshot::Sender<
        Result<
            (
                u32,
                mpsc::UnboundedReceiver<StreamEvent>,
                Arc<Mutex<StreamSendBuffer>>,
            ),
            TransportError,
        >,
    >,
);

/// Single unified event-driven ordered frame writer enforcing:
/// - Pre-validated irrevocable StreamID claim right before encoding `OPEN` (P1-4, P2-14)
/// - 3 control-frame dependency invariants incl. OPEN-before-RST ordering (P1-3)
/// - Bounded per-stream & per-carrier pull with round-robin fairness & backpressure wakers (P0-1, P0-B)
/// - Full §6.2 State A coalescing + real RTCD slot pacing on both client & server per cycle (P1-2, P1-g)
/// - Exact `16,375 B` State B packing ONLY once `capacity() >= 16,375` so short control frames
///   immediately preempt State B and peer `RST` purges frames before packing (P0-1, P0-3, P1-b)
/// - Unified `select!` across commands, capacity, 10s zero-progress stall, DRAIN, hysteresis,
///   State A timers, and 50ms credit fallback tick (P1-b, P1-7, P1-9, P2-1)
#[allow(clippy::too_many_arguments)]
async fn run_carrier_writer(
    mut send_stream: h2::SendStream<Bytes>,
    mut cmd_rx: mpsc::UnboundedReceiver<WriterCmd>,
    writer_notify: Arc<Notify>,
    shared: Arc<Mutex<SharedCarrierState>>,
    mut progress: WriteProgressTracker,
    manifest: TierManifest,
    shaping_enabled: bool,
    role: EndpointRole,
    mut rng: StdRng,
    io_wake: Option<IoWakeHandle>,
    shape_adv: ShapeAdvConfig,
    conn_lifetime_enabled: bool,
    wire_counters: Option<Arc<CarrierWireCounters>>,
    mut post_auth_coalesce: Option<PostAuthCoalesceHandle>,
) {
    struct ServerAckCoalesceGuard(Option<IoWakeHandle>);
    impl Drop for ServerAckCoalesceGuard {
        fn drop(&mut self) {
            if let Some(ref w) = self.0 {
                w.disable_server_ack_coalesce();
            }
        }
    }
    let _server_ack_guard = ServerAckCoalesceGuard(if role == EndpointRole::Server {
        io_wake.clone()
    } else {
        None
    });

    let mut scheduler = TrafficScheduler::new(manifest.clone(), shaping_enabled);
    let mut pending_opens: PendingAdmissionQueue<PendingOpenEntry> =
        PendingAdmissionQueue::new(&manifest);
    let use_continuous_v1_4 = manifest.tier_id >= 3;
    let mut conn_lifetime_deadline: Option<Instant> = if conn_lifetime_enabled && role == EndpointRole::Client {
        let secs = shape_adv.sample_conn_lifetime_secs(&mut rng);
        Some(Instant::now() + Duration::from_secs(secs))
    } else {
        None
    };

    let mut control_queue: VecDeque<QueuedControlFrame> = VecDeque::new();
    // P1-3: Control frames (e.g. rapid local RST) whose stream's OPEN is still queued in `data_queue`.
    let mut deferred_after_open: HashMap<u32, Vec<QueuedControlFrame>> = HashMap::new();
    let mut queued_open_sids: HashSet<u32> = HashSet::new();
    let mut data_queue: VecDeque<OutboundFrame> = VecDeque::new();
    let mut data_queue_bytes: usize = 0;
    // v1.2 P0 #4: Dedicated high-priority UDP data lane sent BEFORE TCP State A/B/C!
    let mut udp_data_queue: VecDeque<RawFrame> = VecDeque::new();
    let mut udp_data_queue_bytes: usize = 0;
    // P1-g: Frames released by fired State A RTCD slots awaiting H2 send capacity.
    let mut state_a_emit_queue: VecDeque<RawFrame> = VecDeque::new();
    // P1-b: Remaining tail bytes of an already-started non-State-B write (contiguous on H2).
    let mut in_flight: Option<InFlightWrite> = None;
    let mut reserved_target: usize = 0;
    // v1.3 #7: Single reusable slab buffer for non-preframed batch encoding.
    let mut encode_buf = BytesMut::with_capacity(64 * 1024);
    let mut burst_meta: Vec<(FrameType, u32, usize)> = Vec::with_capacity(BULK_BURST_FRAMES * 2);
    // v1.3 #9: Tracks whether this carrier is already warm (single OPEN on tier>=2 skips State A wait).
    let mut has_sent_any_frame = false;
    let mut post_auth_seeded = false;

    let mut state_a_rt: Option<StateARuntime> = None;
    let mut state_b_flush_deadline: Option<Instant> = None;
    let mut drain_expired_handled = false;
    let mut rr_cursor: usize = 0;
    // Sender-idle tracking for delayed-ACK priming (see `CarrierLowatControl::prime_delayed_ack`).
    let mut tx_idle_since: Option<Instant> = Some(Instant::now());
    let mut ack_primed = false;
    // Local TCP_INFO BBR/RTO health tracking for non-destructive soft-retire (`CARRIER_DRAIN(0)`).
    const HEALTH_CHECK_INTERVAL: Duration = Duration::from_millis(500);
    let mut last_health_check: Instant = Instant::now();
    let mut peak_rate_bps: u64 = 0;
    let mut last_total_retrans: u32 = 0;
    let mut degraded_strikes: u8 = 0;
    let mut health_retired = false;
    let mut was_tx_busy = false;
    let mut burst_start_tx_bytes: u64 = 0;

    loop {
        // 1. Drain any immediately ready commands without blocking
        let mut cmd_channel_closed = false;
        loop {
            match cmd_rx.try_recv() {
                Ok(cmd) => {
                    if !handle_writer_cmd(
                        cmd,
                        &shared,
                        &mut scheduler,
                        &mut state_a_rt,
                        &mut control_queue,
                        &mut deferred_after_open,
                        &mut queued_open_sids,
                        &mut data_queue,
                        &mut data_queue_bytes,
                        &mut udp_data_queue,
                        &mut udp_data_queue_bytes,
                        &mut state_a_emit_queue,
                        &mut pending_opens,
                        &mut progress,
                        role,
                        &mut rng,
                    ) {
                        // FatalAbort: stop immediately with 0 new output bytes!
                        let mut st = shared.lock().unwrap();
                        st.conn_abort.abort();
                        st.close_all_streams();
                        return;
                    }
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    cmd_channel_closed = true;
                    break;
                }
            }
        }

        let now = Instant::now();
        // V1.6 P1-9: For 0x03 client carriers with post-auth coalescing armed, if no initial
        // STREAM_CREDIT is already queued (e.g. prewarm carrier), enqueue one small randomized
        // CHAFF_NOISE frame (24..=240 B) so `SETTINGS ACK + WINDOW_UPDATE + SETTINGS + H2 DATA`
        // flush as ONE variable-length TLS record instead of fixed 26 B / 45 B records!
        if !post_auth_seeded {
            post_auth_seeded = true;
            if post_auth_coalesce.is_some() && control_queue.is_empty() {
                let chaff_len = rng.gen_range(24..=240);
                control_queue.push_back(QueuedControlFrame {
                    stream_id: 0,
                    frame: make_chaff_frame(chaff_len),
                });
            }
        }
        // V1.7 P1-9: If server CountingIo held a lone 9 B `SETTINGS ACK` (reply to client btls
        // `win_expand` SETTINGS) and no other outbound frame is queued yet, emit one small
        // randomized CHAFF_NOISE so `SETTINGS ACK + CHAFF_NOISE` flush as ONE randomized TLS record!
        if role == EndpointRole::Server
            && io_wake.as_ref().is_some_and(|w| w.take_server_ack_held())
            && control_queue.is_empty()
            && data_queue.is_empty()
            && udp_data_queue.is_empty()
            && state_a_emit_queue.is_empty()
        {
            let chaff_len = rng.gen_range(24..=240);
            control_queue.push_back(QueuedControlFrame {
                stream_id: 0,
                frame: make_chaff_frame(chaff_len),
            });
        }
        let (high_wm, next_credit_dl, any_flush_waiter, next_udp_stall_dl, is_soft_retired) = {
            let mut st = shared.lock().unwrap();
            let hw = st.global_budget.is_high_watermark();
            // v1.1 P1-3 + v1.2 R-1: Event-driven credit fallback with exponential backoff (0 spin!)
            let dl = st.next_credit_fallback_deadline();
            let final_dl = if let Some(due_at) = dl {
                if now >= due_at {
                    let due = st.collect_due_credit_grants(now, false);
                    for (sid, delta) in due {
                        let ctrl = QueuedControlFrame {
                            stream_id: sid,
                            frame: make_stream_credit_frame(sid, delta),
                        };
                        if queued_open_sids.contains(&sid) {
                            deferred_after_open.entry(sid).or_default().push(ctrl);
                        } else {
                            if control_queue.is_empty() {
                                progress.anchor_control_queued(now);
                            }
                            control_queue.push_back(ctrl);
                        }
                    }
                    st.next_credit_fallback_deadline()
                } else {
                    Some(due_at)
                }
            } else {
                None
            };
            let flush_wait = st.has_any_flush_waiter();
            let udp_stall_dl = st.next_udp_stall_deadline();
            let sr = st.soft_retired;
            (hw, final_dl, flush_wait, udp_stall_dl, sr)
        };

        // 2. Pull newly buffered payload/FIN from active streams' bounded StreamSendBuffers.
        // v1.5 P1-5: When in State B bulk shaping (`!high_wm`), hold partial TCP reads (< 16,363 B)
        // in `sb.chunks` until they coalesce to exact `16,363 B`, stream FIN, or 10 ms tail wait!
        // This cuts State B CHAFF overhead from 1.25x -> ~1.005x (well under the <= 1.05 target!).
        let pull_tcp = !shaping_enabled || !matches!(scheduler.state, ShapingState::StateA { .. });
        let check_udp_stalls = next_udp_stall_dl.is_some_and(|dl| now >= dl);
        let state_b_tail_wait_elapsed = state_b_flush_deadline.is_some_and(|dl| now >= dl);
        let hold_partial_tcp = shaping_enabled
            && scheduler.is_state_b()
            && !high_wm
            && !state_b_tail_wait_elapsed;
        let mut held_partial_tcp = false;
        pull_stream_send_buffers(
            &shared,
            pull_tcp,
            check_udp_stalls,
            hold_partial_tcp,
            &mut held_partial_tcp,
            &mut data_queue,
            &mut data_queue_bytes,
            &mut udp_data_queue,
            &mut udp_data_queue_bytes,
            &mut control_queue,
            &mut deferred_after_open,
            &queued_open_sids,
            &mut state_a_emit_queue,
            &mut progress,
            now,
        );
        if held_partial_tcp && state_b_flush_deadline.is_none() {
            state_b_flush_deadline = Some(now + STATE_B_PARTIAL_COALESCE_WAIT);
        }
        // Prime delayed ACKs once the sender has been idle for `ACK_PRIME_IDLE`, and again when payload
        // resumes after such a gap, so the peer's first post-idle runt is never quick-ACKed alone
        // (which pins the peer's BBR in PROBE_RTT at the start of the next transfer).
        let tx_busy = !data_queue.is_empty()
            || !udp_data_queue.is_empty()
            || in_flight.is_some()
            || !control_queue.is_empty()
            || !state_a_emit_queue.is_empty()
            || !pending_opens.is_empty();
        if tx_busy {
            if let Some(since) = tx_idle_since.take()
                && now.saturating_duration_since(since) >= ACK_PRIME_IDLE
            {
                shared.lock().unwrap().lowat_ctrl.prime_delayed_ack();
            }
            ack_primed = false;
        } else if tx_idle_since.is_none() {
            tx_idle_since = Some(now);
        } else if !ack_primed
            && tx_idle_since
                .is_some_and(|since| now.saturating_duration_since(since) >= ACK_PRIME_IDLE)
        {
            shared.lock().unwrap().lowat_ctrl.prime_delayed_ack();
            ack_primed = true;
        }

        // Periodic + end-of-bulk-burst local TCP_INFO health check: if BBR enters severe
        // `lt_bw`/policer collapse (< 12 Mbps after >= 80 Mbps peak) or TCP enters RTO backoff
        // (>= 2), soft-retire this carrier (`CARRIER_DRAIN(0)` / `soft_retired = true`, 0 forced
        // RST). Conservative thresholds avoid false-retiring healthy warm carriers on normal links.
        let burst_started = !was_tx_busy && tx_busy;
        let burst_ended = was_tx_busy && !tx_busy;
        was_tx_busy = tx_busy;
        if burst_started {
            burst_start_tx_bytes = shared.lock().unwrap().total_tx_bytes.load(Ordering::Relaxed);
        }
        let bulk_burst_ended = burst_ended
            && shared
                .lock()
                .unwrap()
                .total_tx_bytes
                .load(Ordering::Relaxed)
                .saturating_sub(burst_start_tx_bytes)
                >= 2 * 1024 * 1024;
        let should_check_health = !health_retired
            && (bulk_burst_ended
                || (tx_busy
                    && now.saturating_duration_since(last_health_check) >= HEALTH_CHECK_INTERVAL));
        if should_check_health {
            last_health_check = now;
            let health_opt = shared.lock().unwrap().lowat_ctrl.read_tcp_health();
            if let Some(h) = health_opt {
                let rate = h.delivery_rate.max(h.pacing_rate);
                if rate > peak_rate_bps {
                    peak_rate_bps = rate;
                }
                let retrans_delta = h.total_retrans.saturating_sub(last_total_retrans);
                last_total_retrans = h.total_retrans;
                let rto_collapse = h.retransmits >= 2 || h.backoff >= 2;
                let bbr_policer = peak_rate_bps >= 10_000_000
                    && rate > 0
                    && rate < peak_rate_bps / 6
                    && rate < 1_500_000;
                let cwnd_collapse = peak_rate_bps >= 10_000_000
                    && h.snd_cwnd > 0
                    && h.snd_cwnd < 20
                    && retrans_delta >= 32;
                let degraded_now = rto_collapse || bbr_policer || cwnd_collapse;
                if degraded_now {
                    degraded_strikes = degraded_strikes.saturating_add(1);
                } else {
                    degraded_strikes = 0;
                }
                if (bulk_burst_ended && degraded_now) || degraded_strikes >= 2 {
                    health_retired = true;
                    tracing::debug!(
                        role = ?role,
                        bulk_burst_ended,
                        cwnd = h.snd_cwnd,
                        rate_bps = rate,
                        peak_rate_bps,
                        retransmits = h.retransmits,
                        backoff = h.backoff,
                        "kite carrier BBR/RTO degradation detected; soft-retiring carrier (0 forced RST)"
                    );
                    shared.lock().unwrap().soft_retired = true;
                    if role == EndpointRole::Server {
                        if control_queue.is_empty() {
                            progress.anchor_control_queued(now);
                        }
                        control_queue.push_back(QueuedControlFrame {
                            stream_id: 0,
                            frame: make_carrier_drain_frame(0),
                        });
                    }
                }
            }
        }

        // 3. Expire any client PendingAdmissionQueue items past 1,500 ms (local-only failure, unnumbered)
        for (_, _, _, _res, reply) in pending_opens.expire(now) {
            let _ = reply.send(Err(TransportError::AdmissionRejected));
        }

        // 4. Handle State A / State B / State C transitions and admission (P1-2, P1-g, P0-3, F3, F4, v1.3 #9)
        if !shaping_enabled {
            // Ablation-OFF: admit all pending opens immediately in State C
            while let Some(entry) = pending_opens.pop_front() {
                admit_client_open(
                    entry.item,
                    &shared,
                    &mut data_queue,
                    &mut data_queue_bytes,
                    &mut queued_open_sids,
                    &mut deferred_after_open,
                    now,
                );
            }
            scheduler.state = ShapingState::StateC;
            state_a_rt = None;
        } else {
            match scheduler.state {
                ShapingState::StateC => {
                    // v1.5 P2-1 + V1.8 P1-11: On a warmed v1.4+ (`tier_id >= 3`) client carrier, admit
                    // ready OPENs immediately with U[16, 255] B random padding (instead of serializing
                    // 30 concurrent interactive requests across 5 State A RTCD cycles -> ~138 ms shaped!).
                    // On `tier_id == 2`, keep single-OPEN fast path.
                    if role == EndpointRole::Client
                        && has_sent_any_frame
                        && data_queue_bytes <= 4_096
                        && ((manifest.tier_id >= 3 && !pending_opens.is_empty())
                            || (manifest.tier_id == 2 && pending_opens.len() == 1))
                    {
                        let max_fast = if manifest.tier_id >= 3 { 32 } else { 1 };
                        let mut admitted_any = false;
                        for _ in 0..max_fast {
                            let Some(entry) = pending_opens.pop_front() else {
                                break;
                            };
                            admit_client_open(
                                entry.item,
                                &shared,
                                &mut data_queue,
                                &mut data_queue_bytes,
                                &mut queued_open_sids,
                                &mut deferred_after_open,
                                now,
                            );
                            admitted_any = true;
                        }
                        if admitted_any
                            && !high_wm
                            && let Some(OutboundFrame::Raw(last)) = data_queue.back_mut()
                        {
                            let room = STATE_B_H2_DATA_PAYLOAD.saturating_sub(last.encoded_len());
                            let max_pad = room.min(255) as u16;
                            if max_pad > 0 && last.pad_len == 0 && (last.flags & FLAG_EXT_PAD) == 0 {
                                let min_pad = if manifest.tier_id >= 3 {
                                    16u16.min(max_pad)
                                } else {
                                    0
                                };
                                let pad = rng.gen_range(min_pad..=max_pad);
                                last.pad_len = pad;
                                data_queue_bytes += pad as usize;
                            }
                        }
                    }

                    let has_open_trigger = !pending_opens.is_empty();
                    // F3: Do NOT transition StateC -> StateB while a half-written State C frame tail
                    // (`in_flight`) or State A emit queue is still draining, guaranteeing 100% of
                    // State B non-control business H2 DATA frames are exactly 16,375 B!
                    let eligible_for_b_bytes = if state_a_emit_queue.is_empty() && in_flight.is_none()
                    {
                        data_queue_bytes
                    } else {
                        0
                    };
                    let next = scheduler.step_from_c(
                        now,
                        has_open_trigger,
                        eligible_for_b_bytes,
                        high_wm,
                    );
                    if let ShapingState::StateA { batch_deadline, .. } = next {
                        let tail = manifest.sample_tail(&mut rng);
                        state_a_rt = Some(StateARuntime {
                            batch_admitted: false,
                            next_slot_at: batch_deadline,
                            remaining_tail_slots: tail.cnt,
                            tail_dt: Duration::from_millis(tail.dt_ms),
                        });
                    } else if matches!(next, ShapingState::StateC) && high_wm {
                        // High-watermark disables new RTCD State A slots (§7.3): admit pending opens directly
                        while let Some(entry) = pending_opens.pop_front() {
                            admit_client_open(
                                entry.item,
                                &shared,
                                &mut data_queue,
                                &mut data_queue_bytes,
                                &mut queued_open_sids,
                                &mut deferred_after_open,
                                now,
                            );
                        }
                    }
                }
                ShapingState::StateA {
                    batch_deadline,
                    rtcd_deadline,
                    ..
                } => {
                    let should_admit_now = now >= batch_deadline
                        || pending_opens.len() >= manifest.max_batch_streams;
                    if let Some(rt) = state_a_rt.as_mut() {
                        if !rt.batch_admitted && should_admit_now {
                            rt.batch_admitted = true;
                            let batch = pending_opens
                                .drain_batch(manifest.max_batch_streams, manifest.max_batch_bytes);
                            for entry in batch {
                                admit_client_open(
                                    entry.item,
                                    &shared,
                                    &mut data_queue,
                                    &mut data_queue_bytes,
                                    &mut queued_open_sids,
                                    &mut deferred_after_open,
                                    now,
                                );
                            }
                            // P1-g / F4 / v1.4 D2: On tier >= 3 sample interactive State A slot bytes & dt_ms
                            // continuously from `ShapeAdvConfig` (eliminates discrete fixed-dt spikes!).
                            let (slot_bytes, slot_dt_ms) = if use_continuous_v1_4 {
                                (
                                    shape_adv.interactive_frame_len(&mut rng),
                                    shape_adv.sample_state_a_dt_ms(&mut rng),
                                )
                            } else {
                                let slot = match role {
                                    EndpointRole::Client => manifest.sample_uplink_slot(&mut rng),
                                    EndpointRole::Server => manifest.sample_downlink_slot(&mut rng),
                                };
                                (slot.bytes, slot.dt_ms)
                            };
                            let slot_frames = pack_state_a_slot(
                                &shared,
                                &mut data_queue,
                                &mut data_queue_bytes,
                                &mut control_queue,
                                &mut deferred_after_open,
                                &queued_open_sids,
                                &mut state_a_emit_queue,
                                &mut progress,
                                &mut rr_cursor,
                                slot_bytes,
                                high_wm,
                                now,
                            );
                            state_a_emit_queue.extend(slot_frames);
                            if !high_wm {
                                rt.next_slot_at = now + Duration::from_millis(slot_dt_ms);
                            } else {
                                rt.remaining_tail_slots = 0;
                            }
                        } else if rt.batch_admitted
                            && rt.remaining_tail_slots > 0
                            && now >= rt.next_slot_at
                            && now < rtcd_deadline
                        {
                            rt.remaining_tail_slots -= 1;
                            let (slot_bytes, tail_dt) = if use_continuous_v1_4 {
                                (
                                    shape_adv.interactive_frame_len(&mut rng),
                                    Duration::from_millis(shape_adv.sample_state_a_dt_ms(&mut rng)),
                                )
                            } else {
                                let slot = match role {
                                    EndpointRole::Client => manifest.sample_uplink_slot(&mut rng),
                                    EndpointRole::Server => manifest.sample_downlink_slot(&mut rng),
                                };
                                (slot.bytes, rt.tail_dt)
                            };
                            let slot_frames = pack_state_a_slot(
                                &shared,
                                &mut data_queue,
                                &mut data_queue_bytes,
                                &mut control_queue,
                                &mut deferred_after_open,
                                &queued_open_sids,
                                &mut state_a_emit_queue,
                                &mut progress,
                                &mut rr_cursor,
                                slot_bytes,
                                high_wm,
                                now,
                            );
                            state_a_emit_queue.extend(slot_frames);
                            rt.next_slot_at = now + tail_dt;
                        }

                        let rtcd_done = rt.batch_admitted && rt.remaining_tail_slots == 0;
                        if rtcd_done || now >= rtcd_deadline {
                            let next = scheduler.check_state_a_exit(
                                now,
                                rtcd_done,
                                !pending_opens.is_empty(),
                                high_wm,
                            );
                            if let ShapingState::StateA {
                                batch_deadline: next_bd,
                                ..
                            } = next
                            {
                                let tail = manifest.sample_tail(&mut rng);
                                state_a_rt = Some(StateARuntime {
                                    batch_admitted: false,
                                    next_slot_at: next_bd,
                                    remaining_tail_slots: tail.cnt,
                                    tail_dt: Duration::from_millis(tail.dt_ms),
                                });
                            } else {
                                state_a_rt = None;
                                // F4: Immediately pull any residual StreamSendBuffer bytes on StateA -> StateC exit
                                let mut _held = false;
                                pull_stream_send_buffers(
                                    &shared,
                                    true,
                                    false,
                                    false,
                                    &mut _held,
                                    &mut data_queue,
                                    &mut data_queue_bytes,
                                    &mut udp_data_queue,
                                    &mut udp_data_queue_bytes,
                                    &mut control_queue,
                                    &mut deferred_after_open,
                                    &queued_open_sids,
                                    &mut state_a_emit_queue,
                                    &mut progress,
                                    now,
                                );
                            }
                        }
                    }
                }
                ShapingState::StateB { .. } => {
                    // State B handshake absorption (§6.2): absorb ONLY if existing queue ALREADY >= 16,375 B
                    while !pending_opens.is_empty()
                        && scheduler.can_absorb_handshake_in_state_b(data_queue_bytes)
                    {
                        if let Some(entry) = pending_opens.pop_front() {
                            admit_client_open(
                                entry.item,
                                &shared,
                                &mut data_queue,
                                &mut data_queue_bytes,
                                &mut queued_open_sids,
                                &mut deferred_after_open,
                                now,
                            );
                        }
                    }

                    let next = scheduler.update_state_b(
                        now,
                        data_queue_bytes,
                        !pending_opens.is_empty(),
                        high_wm,
                    );
                    if let ShapingState::StateA { batch_deadline, .. } = next {
                        let tail = manifest.sample_tail(&mut rng);
                        state_a_rt = Some(StateARuntime {
                            batch_admitted: false,
                            next_slot_at: batch_deadline,
                            remaining_tail_slots: tail.cnt,
                            tail_dt: Duration::from_millis(tail.dt_ms),
                        });
                    }
                }
            }
        }

        // 4b. Kite v1.5 P1-1 soft connection-lifetime retirement:
        // On expiry, mark `soft_retired = true` so the pool stops assigning NEW streams,
        // while existing active streams (SSH/WebSocket/voice/games) run to natural completion
        // with ZERO forced RST! Carrier closes cleanly via H2 END_STREAM only once active_empty!
        let mut soft_retired_now = is_soft_retired;
        if let Some(life_dl) = conn_lifetime_deadline
            && now >= life_dl {
                conn_lifetime_deadline = None;
                shared.lock().unwrap().soft_retired = true;
                soft_retired_now = true;
                tracing::debug!("kite carrier soft-retired at connection lifetime; existing streams preserved");
            }

        // 5. Check CARRIER_DRAIN expiry & bilateral END_STREAM completion (P1-9, V1.6 P1-3)
        let (drain_deadline, active_empty, pending_reservations) = {
            let st = shared.lock().unwrap();
            (
                st.validator.drain_deadline,
                st.validator.active_streams.is_empty(),
                st.pending_stream_reservations,
            )
        };
        if let Some(dl) = drain_deadline
            && now >= dl && !drain_expired_handled {
                drain_expired_handled = true;
                let victims: Vec<u32> = {
                    let mut st = shared.lock().unwrap();
                    let ids: Vec<u32> = st.validator.active_streams.keys().copied().collect();
                    for &sid in &ids {
                        st.remove_active_stream_accounted(sid);
                        if let Some(tx) = st.stream_sinks.remove(&sid) {
                            let _ = tx.send(StreamEvent::Rst(ErrCode::DrainExpired));
                        }
                        if let Some(sb) = st.stream_send_bufs.remove(&sid) {
                            sb.lock()
                                .unwrap()
                                .close_with_error(io::ErrorKind::ConnectionReset);
                        }
                    }
                    ids
                };
                for sid in victims {
                    enqueue_rst_respecting_open(
                        sid,
                        ErrCode::DrainExpired,
                        &mut control_queue,
                        &mut deferred_after_open,
                        &queued_open_sids,
                        &mut data_queue,
                        &mut data_queue_bytes,
                        &mut udp_data_queue,
                        &mut udp_data_queue_bytes,
                        &mut state_a_emit_queue,
                        &mut progress,
                        now,
                    );
                }
            }

        // 6. Non-blocking transmit step (P1-b unified event-driven state machine):
        //    - Finish any already-started contiguous `in_flight` frame first
        //    - High-priority control frames preempt State B / State A / State C whenever `capacity() > 0`
        //    - State B packs `16,375 B` ONLY once `control_queue.is_empty() && capacity() >= 16,375`
        let mut want_capacity: Option<usize> = None;
        let mut want_min_ready: usize = 1;

        if let Some(mut fl) = in_flight.take() {
            let avail = send_stream.capacity();
            if avail > 0 {
                let take = fl.bytes.len().min(avail).min(STATE_B_H2_DATA_PAYLOAD);
                let piece = fl.bytes.split_to(take);
                if send_stream.send_data(piece, false).is_err() {
                    shared.lock().unwrap().close_all_streams();
                    return;
                }
                reserved_target = 0;
                if fl.bytes.is_empty() {
                    if !fl.meta.is_empty() {
                        on_frames_emitted(
                            &fl.meta,
                            &shared,
                            &mut queued_open_sids,
                            &mut deferred_after_open,
                            &mut control_queue,
                            &mut progress,
                            Instant::now(),
                        );
                    }
                    if fl.is_control && control_queue.is_empty() {
                        progress.disarm_control_timer();
                    }
                } else {
                    in_flight = Some(fl);
                }
                continue;
            } else {
                want_capacity = Some(fl.bytes.len().min(STATE_B_H2_DATA_PAYLOAD));
                in_flight = Some(fl);
            }
        } else if !control_queue.is_empty() {
            // V1.6 P1-9: Pre-reserve `front_len + 255` headroom so control frames NEVER emit at
            // fixed bare lengths (kills 42 B / 45 B D-2 clusters while still preempting immediately!).
            let front_len = control_queue
                .front()
                .map(|c| c.frame.encoded_len())
                .unwrap_or(1);
            let ctrl_pad_headroom = if high_wm { 0 } else { 255 };
            let desired = front_len
                .saturating_add(ctrl_pad_headroom)
                .min(STATE_B_H2_DATA_PAYLOAD);
            if send_stream.capacity() < desired {
                send_stream.reserve_capacity(desired);
            }
            let avail = send_stream.capacity();
            if avail > 0 {
                let budget = avail.min(STATE_B_H2_DATA_PAYLOAD);
                let mut batch: Vec<RawFrame> = Vec::new();
                let mut first_ctrl_sid = 0u32;
                let mut total_len = 0usize;
                while let Some(front) = control_queue.front() {
                    let flen = front.frame.encoded_len();
                    if !batch.is_empty() && total_len + flen > budget {
                        break;
                    }
                    let ctrl = control_queue.pop_front().unwrap();
                    if batch.is_empty() {
                        first_ctrl_sid = ctrl.stream_id;
                    }
                    total_len += flen;
                    batch.push(ctrl.frame);
                    if total_len >= budget {
                        break;
                    }
                }
                if !high_wm && total_len < budget
                    && let Some(last) = batch.last_mut() {
                        let max_extra = (budget - total_len).min(255);
                        if max_extra > 0 && last.pad_len == 0 && (last.flags & FLAG_EXT_PAD) == 0 {
                            let min_pad = if post_auth_coalesce.is_some() {
                                24.min(max_extra)
                            } else {
                                16.min(max_extra)
                            };
                            let pad = rng.gen_range(min_pad as u16..=max_extra as u16);
                            last.pad_len = pad;
                            total_len += pad as usize;
                        }
                    }
                if let Some(ref wc) = wire_counters {
                    wc.record_frames(&batch);
                }
                encode_buf.clear();
                encode_buf.reserve(total_len);
                let mut encode_ok = true;
                for frame in &batch {
                    if frame.encode(&mut encode_buf).is_err() {
                        encode_ok = false;
                        break;
                    }
                }
                if !encode_ok {
                    shared.lock().unwrap().close_all_streams();
                    return;
                }
                let mut bytes = encode_buf.split().freeze();
                let take = bytes.len().min(avail).min(STATE_B_H2_DATA_PAYLOAD);
                let piece = bytes.split_to(take);
                if send_stream.send_data(piece, false).is_err() {
                    shared.lock().unwrap().close_all_streams();
                    return;
                }
                if let Some(h) = post_auth_coalesce.take() {
                    h.release();
                }
                has_sent_any_frame = true;
                reserved_target = 0;
                if !bytes.is_empty() {
                    in_flight = Some(InFlightWrite {
                        bytes,
                        is_control: true,
                        control_stream_id: first_ctrl_sid,
                        meta: Vec::new(),
                    });
                } else if control_queue.is_empty() {
                    progress.disarm_control_timer();
                }
                continue;
            } else {
                want_capacity = Some(desired.max(1));
            }
        } else {
            progress.disarm_control_timer();

            // v1.5 P0-2 + P2-2: Dedicated high-priority UDP lane preempts TCP State A/B/C!
            // - Single-frame direct write with immediate flush (eliminates multi-datagram coalescing jitter!)
            // - Pre-reserves `flen + 255` capacity BEFORE writing so UDP frames NEVER emit starved fixed
            //   lengths (kills both 1247 B and 1256 B fixed-length signatures across shaping ON & OFF!).
            if !udp_data_queue.is_empty() {
                let mut udp_burst_sent = 0usize;
                let mut udp_need_cap: Option<usize> = None;
                while udp_burst_sent < 8 && control_queue.is_empty() && !udp_data_queue.is_empty() {
                    let front_len = udp_data_queue
                        .front()
                        .map(|f| f.encoded_len())
                        .unwrap_or(1);
                    let udp_pad_headroom = if high_wm { 0 } else { 255 };
                    let desired = front_len
                        .saturating_add(udp_pad_headroom)
                        .min(STATE_B_H2_DATA_PAYLOAD);
                    if send_stream.capacity() < desired {
                        send_stream.reserve_capacity(desired);
                    }
                    let avail = send_stream.capacity();
                    if avail >= front_len && avail > 0 {
                        let budget = avail.min(STATE_B_H2_DATA_PAYLOAD);
                        let mut frame = udp_data_queue.pop_front().unwrap();
                        let flen = frame.encoded_len();
                        udp_data_queue_bytes = udp_data_queue_bytes.saturating_sub(flen);
                        let data_len = if frame.frame_type == FrameType::StreamData {
                            frame.payload.len()
                        } else {
                            0
                        };
                        let meta = vec![(frame.frame_type, frame.stream_id, data_len)];
                        let mut total_len = flen;
                        if !high_wm && total_len < budget {
                            let max_extra = (budget - total_len).min(255);
                            if max_extra > 0
                                && frame.pad_len == 0
                                && (frame.flags & FLAG_EXT_PAD) == 0
                            {
                                let min_pad = if total_len <= 64 {
                                    16.min(max_extra)
                                } else {
                                    0
                                };
                                let pad = rng.gen_range(min_pad as u16..=max_extra as u16);
                                frame.pad_len = pad;
                                total_len += pad as usize;
                            }
                        }
                        if let Some(ref wc) = wire_counters {
                            wc.record_frames(std::slice::from_ref(&frame));
                        }
                        encode_buf.clear();
                        encode_buf.reserve(total_len);
                        if frame.encode(&mut encode_buf).is_err() {
                            shared.lock().unwrap().close_all_streams();
                            return;
                        }
                        let mut bytes = encode_buf.split().freeze();
                        let take = bytes.len().min(avail).min(STATE_B_H2_DATA_PAYLOAD);
                        let piece = bytes.split_to(take);
                        if send_stream.send_data(piece, false).is_err() {
                            shared.lock().unwrap().close_all_streams();
                            return;
                        }
                        has_sent_any_frame = true;
                        reserved_target = 0;
                        udp_burst_sent += 1;
                        if bytes.is_empty() {
                            on_frames_emitted(
                                &meta,
                                &shared,
                                &mut queued_open_sids,
                                &mut deferred_after_open,
                                &mut control_queue,
                                &mut progress,
                                Instant::now(),
                            );
                        } else {
                            in_flight = Some(InFlightWrite {
                                bytes,
                                is_control: false,
                                control_stream_id: 0,
                                meta,
                            });
                            break;
                        }
                    } else {
                        udp_need_cap = Some(desired.max(1));
                        break;
                    }
                }
                if udp_burst_sent > 0 {
                    continue;
                }
                if let Some(cap) = udp_need_cap {
                    want_capacity = Some(cap);
                }
            } else if !state_a_emit_queue.is_empty() {
                // v1.3 #4: Coalesce all frames belonging to the State A slot into ONE H2 DATA write!
                let avail = send_stream.capacity();
                if avail > 0 {
                    let budget = avail.min(STATE_B_H2_DATA_PAYLOAD);
                    let mut batch: Vec<RawFrame> = Vec::new();
                    let mut meta: Vec<(FrameType, u32, usize)> = Vec::new();
                    let mut total_len = 0usize;
                    while let Some(front) = state_a_emit_queue.front() {
                        let flen = front.encoded_len();
                        if !batch.is_empty() && total_len + flen > budget {
                            break;
                        }
                        let frame = state_a_emit_queue.pop_front().unwrap();
                        let data_len = if frame.frame_type == FrameType::StreamData {
                            frame.payload.len()
                        } else {
                            0
                        };
                        meta.push((frame.frame_type, frame.stream_id, data_len));
                        total_len += flen;
                        batch.push(frame);
                        if total_len >= budget {
                            break;
                        }
                    }
                    if let Some(ref wc) = wire_counters {
                        wc.record_frames(&batch);
                    }
                    encode_buf.clear();
                    encode_buf.reserve(total_len);
                    let mut encode_ok = true;
                    for frame in &batch {
                        if frame.encode(&mut encode_buf).is_err() {
                            encode_ok = false;
                            break;
                        }
                    }
                    if !encode_ok {
                        shared.lock().unwrap().close_all_streams();
                        return;
                    }
                    let mut bytes = encode_buf.split().freeze();
                    let take = bytes.len().min(avail).min(STATE_B_H2_DATA_PAYLOAD);
                    let piece = bytes.split_to(take);
                    if send_stream.send_data(piece, false).is_err() {
                        shared.lock().unwrap().close_all_streams();
                        return;
                    }
                    has_sent_any_frame = true;
                    reserved_target = 0;
                    if bytes.is_empty() {
                        on_frames_emitted(
                            &meta,
                            &shared,
                            &mut queued_open_sids,
                            &mut deferred_after_open,
                            &mut control_queue,
                            &mut progress,
                            Instant::now(),
                        );
                    } else {
                        in_flight = Some(InFlightWrite {
                            bytes,
                            is_control: false,
                            control_stream_id: 0,
                            meta,
                        });
                    }
                    continue;
                } else {
                    want_capacity = Some(STATE_B_H2_DATA_PAYLOAD);
                }
            } else if scheduler.is_state_b() && !data_queue.is_empty() {
                // v1.5 P1-5 + V1.6 P0-1: Tail frame flushes on FIN, explicit flush waiter, or >= 10 ms wait!
                let has_fin_in_queue = data_queue.iter().any(|f| f.frame_type() == FrameType::StreamFin);
                let ready_to_pack = data_queue_bytes >= STATE_B_H2_DATA_PAYLOAD
                    || high_wm
                    || drain_deadline.is_some()
                    || has_fin_in_queue
                    || any_flush_waiter
                    || state_b_flush_deadline.is_some_and(|dl| now >= dl);

                if !ready_to_pack {
                    let desired = now + STATE_B_PARTIAL_COALESCE_WAIT;
                    state_b_flush_deadline = Some(match state_b_flush_deadline {
                        Some(cur) => cur.min(desired),
                        None => desired,
                    });
                } else {
                    state_b_flush_deadline = None;
                    let is_v1_4_tail = use_continuous_v1_4 && data_queue_bytes < STATE_B_H2_DATA_PAYLOAD;
                    if is_v1_4_tail {
                        // Kite v1.5 P1-5 + V1.6 P0-1: Tail padding on FIN, explicit flush, or >=10ms wait (<= 255 B).
                        let allow_tail_pad = !high_wm
                            && (has_fin_in_queue || any_flush_waiter || state_b_tail_wait_elapsed);
                        let target_len = if allow_tail_pad {
                            if data_queue_bytes <= 64 {
                                let max_p = shape_adv.tail_pad_max.max(16);
                                data_queue_bytes
                                    .saturating_add(rng.gen_range(16..=max_p))
                                    .min(STATE_B_H2_DATA_PAYLOAD)
                            } else {
                                shape_adv.tail_frame_len(&mut rng, data_queue_bytes)
                            }
                        } else {
                            data_queue_bytes.min(STATE_B_H2_DATA_PAYLOAD)
                        };
                        let avail = send_stream.capacity();
                        if avail >= target_len && avail > 0 {
                            let budget = target_len.min(STATE_B_H2_DATA_PAYLOAD);
                            let mut batch: Vec<RawFrame> = Vec::new();
                            let mut meta: Vec<(FrameType, u32, usize)> = Vec::new();
                            let mut total_len = 0usize;
                            while let Some(front) = data_queue.front() {
                                let flen = front.encoded_len();
                                if !batch.is_empty() && total_len + flen > budget {
                                    break;
                                }
                                let frame = data_queue.pop_front().unwrap().into_raw();
                                data_queue_bytes = data_queue_bytes.saturating_sub(flen);
                                let data_len = if frame.frame_type == FrameType::StreamData {
                                    frame.payload.len()
                                } else {
                                    0
                                };
                                meta.push((frame.frame_type, frame.stream_id, data_len));
                                total_len += flen;
                                batch.push(frame);
                                if total_len >= budget {
                                    break;
                                }
                            }
                            if allow_tail_pad && total_len < budget {
                                let mut pad = (budget - total_len).min(shape_adv.tail_pad_max);
                                if total_len <= 64 {
                                    let max_p = (budget - total_len).min(shape_adv.tail_pad_max);
                                    if max_p > 0 && pad < 16.min(max_p) {
                                        pad = rng.gen_range(16.min(max_p)..=max_p);
                                    }
                                }
                                if let Some(last) = batch.last_mut()
                                    && pad > 0
                                    && last.pad_len == 0
                                    && (last.flags & FLAG_EXT_PAD) == 0
                                {
                                    last.pad_len = pad as u16;
                                    total_len += pad;
                                }
                            } else if !high_wm && total_len <= 64 && total_len < avail.min(STATE_B_H2_DATA_PAYLOAD) {
                                // V1.7 P1-9: Never emit a bare 12 B STREAM_FIN (38 B TLS record)!
                                let max_p = (avail.min(STATE_B_H2_DATA_PAYLOAD) - total_len).min(255);
                                if max_p > 0
                                    && let Some(last) = batch.last_mut()
                                    && last.pad_len == 0
                                    && (last.flags & FLAG_EXT_PAD) == 0
                                {
                                    let pad = rng.gen_range(16.min(max_p) as u16..=max_p as u16);
                                    last.pad_len = pad;
                                    total_len += pad as usize;
                                }
                            }
                            if let Some(ref wc) = wire_counters {
                                wc.record_frames(&batch);
                            }
                            encode_buf.clear();
                            encode_buf.reserve(total_len);
                            let mut encode_ok = true;
                            for frame in &batch {
                                if frame.encode(&mut encode_buf).is_err() {
                                    encode_ok = false;
                                    break;
                                }
                            }
                            if !encode_ok {
                                shared.lock().unwrap().close_all_streams();
                                return;
                            }
                            let piece = encode_buf.split().freeze();
                            if send_stream.send_data(piece, false).is_err() {
                                shared.lock().unwrap().close_all_streams();
                                return;
                            }
                            if let Some(h) = post_auth_coalesce.take() {
                                h.release();
                            }
                            has_sent_any_frame = true;
                            reserved_target = 0;
                            on_frames_emitted(
                                &meta,
                                &shared,
                                &mut queued_open_sids,
                                &mut deferred_after_open,
                                &mut control_queue,
                                &mut progress,
                                Instant::now(),
                            );
                            continue;
                        } else {
                            want_capacity = Some(target_len.clamp(1, STATE_B_H2_DATA_PAYLOAD));
                            want_min_ready = target_len.clamp(1, STATE_B_H2_DATA_PAYLOAD);
                        }
                    } else {
                        // Pre-reserve batch H2 capacity (up to 16 full 16,375 B frames = ~256 KiB)
                        let desired_cap = data_queue_bytes.clamp(
                            STATE_B_H2_DATA_PAYLOAD,
                            BULK_BURST_FRAMES * STATE_B_H2_DATA_PAYLOAD,
                        );
                        if send_stream.capacity() < desired_cap {
                            send_stream.reserve_capacity(desired_cap);
                        }
                        if send_stream.capacity() >= STATE_B_H2_DATA_PAYLOAD {
                            let mut burst_sent = 0usize;
                            let mut exited_to_c = false;
                            burst_meta.clear();
                            while burst_sent < BULK_BURST_FRAMES
                                && control_queue.is_empty()
                                && !data_queue.is_empty()
                                && (burst_sent == 0 || data_queue_bytes >= STATE_B_H2_DATA_PAYLOAD)
                                && send_stream.capacity() >= STATE_B_H2_DATA_PAYLOAD
                            {
                                let prev_len = data_queue.len();
                                let front_single_exact = data_queue
                                    .front()
                                    .is_some_and(|f| f.encoded_len() == STATE_B_H2_DATA_PAYLOAD);
                                match pack_state_b_chunk_outbound(
                                    &mut data_queue,
                                    high_wm,
                                    &mut encode_buf,
                                    wire_counters.as_deref(),
                                    &mut burst_meta,
                                ) {
                                    Ok(Some(chunk_16375)) => {
                                        if front_single_exact && data_queue.len() + 1 == prev_len {
                                            data_queue_bytes =
                                                data_queue_bytes.saturating_sub(STATE_B_H2_DATA_PAYLOAD);
                                        } else {
                                            data_queue_bytes =
                                                data_queue.iter().map(|f| f.encoded_len()).sum();
                                        }
                                        if send_stream.send_data(chunk_16375, false).is_err() {
                                            shared.lock().unwrap().close_all_streams();
                                            return;
                                        }
                                        if let Some(h) = post_auth_coalesce.take() {
                                            h.release();
                                        }
                                        has_sent_any_frame = true;
                                        reserved_target = 0;
                                        burst_sent += 1;
                                    }
                                    Ok(None) => {
                                        scheduler.state = ShapingState::StateC;
                                        exited_to_c = true;
                                        break;
                                    }
                                    Err(_) => {
                                        shared.lock().unwrap().close_all_streams();
                                        return;
                                    }
                                }
                            }
                            if !burst_meta.is_empty() {
                                on_frames_emitted(
                                    &burst_meta,
                                    &shared,
                                    &mut queued_open_sids,
                                    &mut deferred_after_open,
                                    &mut control_queue,
                                    &mut progress,
                                    Instant::now(),
                                );
                            }
                            if burst_sent > 0 || exited_to_c {
                                continue;
                            }
                        } else {
                            want_capacity = Some(desired_cap);
                            want_min_ready = STATE_B_H2_DATA_PAYLOAD;
                        }
                    }
                }
            } else if matches!(scheduler.state, ShapingState::StateC) && !data_queue.is_empty() {
                state_b_flush_deadline = None;
                // Pre-reserve batch H2 capacity (up to 16 frames = ~256 KiB) for true multi-frame State C bursts!
                let desired_cap = data_queue_bytes.clamp(
                    STATE_B_H2_DATA_PAYLOAD,
                    BULK_BURST_FRAMES * STATE_B_H2_DATA_PAYLOAD,
                );
                if send_stream.capacity() < desired_cap {
                    send_stream.reserve_capacity(desired_cap);
                }
                if send_stream.capacity() > 0 {
                    let mut burst_sent = 0usize;
                    burst_meta.clear();
                    while burst_sent < BULK_BURST_FRAMES
                        && control_queue.is_empty()
                        && !data_queue.is_empty()
                    {
                        let avail = send_stream.capacity();
                        if avail == 0 {
                            break;
                        }
                        // TRUE zero-copy fast path (V1.6 P1-8): pre-framed STREAM_DATA slab (exact 16,375 B
                        // OR sole queued frame > 64 B fitting in `avail`) goes straight to `h2` with 0 memcpy!
                        let can_zero_copy = match data_queue.front() {
                            Some(OutboundFrame::PreEncodedData { wire, .. }) => {
                                avail >= wire.len()
                                    && (wire.len() == STATE_B_H2_DATA_PAYLOAD
                                        || (data_queue.len() == 1 && wire.len() > 64))
                            }
                            _ => false,
                        };
                        if can_zero_copy
                            && let Some(OutboundFrame::PreEncodedData {
                                stream_id,
                                payload_len,
                                wire,
                                ..
                            }) = data_queue.pop_front()
                            {
                                data_queue_bytes = data_queue_bytes.saturating_sub(wire.len());
                                if let Some(ref wc) = wire_counters {
                                    wc.record_single_data_frame(payload_len, 0);
                                }
                                if send_stream.send_data(wire, false).is_err() {
                                    shared.lock().unwrap().close_all_streams();
                                    return;
                                }
                                if let Some(h) = post_auth_coalesce.take() {
                                    h.release();
                                }
                                burst_meta.push((FrameType::StreamData, stream_id, payload_len));
                                has_sent_any_frame = true;
                                reserved_target = 0;
                                burst_sent += 1;
                                continue;
                            }

                        // General coalescing path for smaller/mixed State C frames
                        let budget = avail.min(STATE_B_H2_DATA_PAYLOAD);
                        let mut batch: Vec<RawFrame> = Vec::with_capacity(4);
                        let mut frame_meta: Vec<(FrameType, u32, usize)> = Vec::with_capacity(4);
                        let mut total_len = 0usize;
                        while let Some(front) = data_queue.front() {
                            let flen = front.encoded_len();
                            if !batch.is_empty() && total_len + flen > budget {
                                break;
                            }
                            let frame = data_queue.pop_front().unwrap().into_raw();
                            data_queue_bytes = data_queue_bytes.saturating_sub(flen);
                            let data_len = if frame.frame_type == FrameType::StreamData {
                                frame.payload.len()
                            } else {
                                0
                            };
                            frame_meta.push((frame.frame_type, frame.stream_id, data_len));
                            total_len += flen;
                            batch.push(frame);
                            if total_len >= budget {
                                break;
                            }
                        }
                        // V1.7 P1-9: Pad tiny standalone State C frames (<= 64 B, e.g. bare 12 B STREAM_FIN
                        // -> 38 B TLS record) with U[16, 255] B random padding so Kite never emits a
                        // unique 38 B fixed-length signature even when shaping is OFF (~0.001% overhead!).
                        if !high_wm && total_len <= 64 && total_len < budget {
                            let max_extra = (budget - total_len).min(255);
                            if max_extra > 0
                                && let Some(last) = batch.last_mut()
                                && last.pad_len == 0
                                && (last.flags & FLAG_EXT_PAD) == 0
                            {
                                let pad = rng.gen_range(16.min(max_extra) as u16..=max_extra as u16);
                                last.pad_len = pad;
                                total_len += pad as usize;
                            }
                        }
                        if let Some(ref wc) = wire_counters {
                            wc.record_frames(&batch);
                        }
                        encode_buf.clear();
                        encode_buf.reserve(total_len);
                        let mut encode_ok = true;
                        for frame in &batch {
                            if frame.encode(&mut encode_buf).is_err() {
                                encode_ok = false;
                                break;
                            }
                        }
                        if !encode_ok {
                            shared.lock().unwrap().close_all_streams();
                            return;
                        }
                        let mut bytes = encode_buf.split().freeze();
                        let take = bytes.len().min(avail).min(STATE_B_H2_DATA_PAYLOAD);
                        let piece = bytes.split_to(take);
                        if send_stream.send_data(piece, false).is_err() {
                            shared.lock().unwrap().close_all_streams();
                            return;
                        }
                        if let Some(h) = post_auth_coalesce.take() {
                            h.release();
                        }
                        has_sent_any_frame = true;
                        reserved_target = 0;
                        burst_sent += 1;
                        if bytes.is_empty() {
                            burst_meta.extend_from_slice(&frame_meta);
                        } else {
                            in_flight = Some(InFlightWrite {
                                bytes,
                                is_control: false,
                                control_stream_id: 0,
                                meta: frame_meta,
                            });
                            break;
                        }
                    }
                    if !burst_meta.is_empty() {
                        on_frames_emitted(
                            &burst_meta,
                            &shared,
                            &mut queued_open_sids,
                            &mut deferred_after_open,
                            &mut control_queue,
                            &mut progress,
                            Instant::now(),
                        );
                    }
                    if burst_sent > 0 {
                        continue;
                    }
                } else {
                    want_capacity = Some(desired_cap);
                    want_min_ready = 1;
                }
            }
        }

        // 7. If draining OR soft-retired & all active/reserved/pending streams cleared & queues empty
        //    -> send H2 END_STREAM and exit (P1-9, P1-1, V1.6 P1-3)!
        if (drain_deadline.is_some() || soft_retired_now)
            && active_empty
            && pending_reservations == 0
            && pending_opens.is_empty()
            && in_flight.is_none()
            && control_queue.is_empty()
            && udp_data_queue.is_empty()
            && state_a_emit_queue.is_empty()
            && data_queue.is_empty()
            && deferred_after_open.is_empty()
        {
            let _ = send_stream.send_data(Bytes::new(), true);
            shared.lock().unwrap().close_all_streams();
            return;
        }

        if cmd_channel_closed
            && in_flight.is_none()
            && control_queue.is_empty()
            && udp_data_queue.is_empty()
            && state_a_emit_queue.is_empty()
            && data_queue.is_empty()
        {
            shared.lock().unwrap().close_all_streams();
            return;
        }

        // 8. Reserve H2 capacity if needed and arm 10,000 ms zero-progress stall timer when control waits
        let mut partial_cap_wait = false;
        if let Some(target) = want_capacity {
            let cur_cap = send_stream.capacity();
            if cur_cap > 0 && cur_cap < want_min_ready {
                // v1.3 #8: Event-driven wakeup via `IoWakeHandle` on TLS write/read progress
                // (only when capacity is strictly below the minimum ready frame threshold!).
                partial_cap_wait = true;
                if let Some(ref w) = io_wake {
                    w.arm();
                }
            } else if let Some(ref w) = io_wake {
                w.disarm();
            }
            if reserved_target < target {
                send_stream.reserve_capacity(target);
                reserved_target = target;
            }
        } else if let Some(ref w) = io_wake {
            w.disarm();
        }
        let poll_cap_immediately = want_capacity.is_some() && !partial_cap_wait;

        let has_control_waiting = !control_queue.is_empty()
            || in_flight.as_ref().is_some_and(|f| f.is_control);
        let stall_rem = if has_control_waiting {
            progress.anchor_control_queued(now);
            match progress.remaining(now) {
                Some(rem) => Some(rem),
                None => {
                    // v1.3 #12: Stream-scoped zero-progress stall only closes that stream;
                    // connection-level stall (stream_id == 0) closes the carrier.
                    let stalled_sid = in_flight
                        .as_ref()
                        .filter(|f| f.is_control)
                        .map(|f| f.control_stream_id)
                        .or_else(|| control_queue.front().map(|c| c.stream_id))
                        .unwrap_or(0);
                    if stalled_sid == 0 {
                        tracing::warn!("kite carrier zero write progress stall timeout; closing carrier");
                        let mut st = shared.lock().unwrap();
                        st.conn_abort.abort();
                        st.close_all_streams();
                        return;
                    } else {
                        tracing::warn!(stream_id = stalled_sid, "kite stream-level zero progress stall; isolating stream");
                        control_queue.retain(|c| c.stream_id != stalled_sid);
                        if in_flight.as_ref().is_some_and(|f| f.is_control && f.control_stream_id == stalled_sid) {
                            in_flight = None;
                        }
                        {
                            let mut st = shared.lock().unwrap();
                            st.remove_active_stream_accounted(stalled_sid);
                            if let Some(tx) = st.stream_sinks.remove(&stalled_sid) {
                                let _ = tx.send(StreamEvent::Rst(ErrCode::Timeout));
                            }
                            if let Some(sb) = st.stream_send_bufs.remove(&stalled_sid) {
                                sb.lock().unwrap().close_with_error(io::ErrorKind::TimedOut);
                            }
                        }
                        progress.disarm_control_timer();
                        continue;
                    }
                }
            }
        } else {
            progress.disarm_control_timer();
            None
        };

        // 9. Compute next state/drain timer wakeup (NEVER spin-loop!)
        let mut next_wakeup: Option<Instant> = None;
        let mut consider = |t: Instant| {
            next_wakeup = Some(match next_wakeup {
                Some(cur) => cur.min(t),
                None => t,
            });
        };

        if let Some(dl) = next_credit_dl {
            consider(dl);
        }
        if let Some(dl) = next_udp_stall_dl {
            consider(dl);
        }
        if partial_cap_wait {
            // Event-driven `io_wake` fires in microseconds; 25 ms (5 ms if no io_wake) is safety fallback only.
            let fallback_ms = if io_wake.is_some() { 25 } else { 5 };
            consider(now + Duration::from_millis(fallback_ms));
        }
        if let Some(dl) = state_b_flush_deadline {
            if scheduler.is_state_b() && (!data_queue.is_empty() || held_partial_tcp) {
                consider(dl);
            } else {
                state_b_flush_deadline = None;
            }
        }
        if let Some(dl) = drain_deadline
            && !drain_expired_handled {
                consider(dl);
            }
        if let Some(dl) = conn_lifetime_deadline {
            consider(dl);
        }
        if data_queue.is_empty()
            && udp_data_queue.is_empty()
            && in_flight.is_none()
            && control_queue.is_empty()
            && state_a_emit_queue.is_empty()
            && pending_opens.is_empty()
        {
            let since = *tx_idle_since.get_or_insert(now);
            if !ack_primed {
                consider(since + ACK_PRIME_IDLE);
            }
        }
        match scheduler.state {
            ShapingState::StateA {
                batch_deadline,
                rtcd_deadline,
                ..
            } => {
                consider(rtcd_deadline);
                if let Some(rt) = &state_a_rt {
                    if !rt.batch_admitted {
                        consider(batch_deadline);
                    } else if rt.remaining_tail_slots > 0 {
                        consider(rt.next_slot_at);
                    }
                }
            }
            ShapingState::StateB {
                low_since: Some(since),
            } => {
                consider(since + Duration::from_millis(manifest.hysteresis_ms));
            }
            _ => {}
        }

        let timer_sleep = async {
            if let Some(target) = next_wakeup {
                tokio::time::sleep_until(tokio::time::Instant::from_std(target)).await;
            } else {
                std::future::pending::<()>().await;
            }
        };

        let stall_sleep = async {
            if let Some(rem) = stall_rem {
                tokio::time::sleep(rem).await;
            } else {
                std::future::pending::<()>().await;
            }
        };

        // Unified select!: commands, notify, H2 capacity, 10s stall timer, state/DRAIN timers, 50ms credit tick!
        tokio::select! {
            biased;
            cmd_opt = cmd_rx.recv() => {
                match cmd_opt {
                    Some(cmd) => {
                        if !handle_writer_cmd(
                            cmd,
                            &shared,
                            &mut scheduler,
                            &mut state_a_rt,
                            &mut control_queue,
                            &mut deferred_after_open,
                            &mut queued_open_sids,
                            &mut data_queue,
                            &mut data_queue_bytes,
                            &mut udp_data_queue,
                            &mut udp_data_queue_bytes,
                            &mut state_a_emit_queue,
                            &mut pending_opens,
                            &mut progress,
                            role,
                            &mut rng,
                        ) {
                            // P1 #15: FatalAbort MUST abort H2 driver first so 0 RST_STREAM bytes escape!
                            let mut st = shared.lock().unwrap();
                            st.conn_abort.abort();
                            st.close_all_streams();
                            return;
                        }
                    }
                    None => {
                        if in_flight.is_none()
                            && control_queue.is_empty()
                            && udp_data_queue.is_empty()
                            && state_a_emit_queue.is_empty()
                            && data_queue.is_empty()
                        {
                            shared.lock().unwrap().close_all_streams();
                            return;
                        }
                    }
                }
            }
            _ = writer_notify.notified() => {}
            cap_opt = poll_fn(|cx| send_stream.poll_capacity(cx)), if poll_cap_immediately => {
                reserved_target = 0;
                match cap_opt {
                    Some(Ok(granted)) => {
                        if granted > 0 {
                            progress.mark_capacity_progress(Instant::now());
                        }
                    }
                    Some(Err(_)) | None => {
                        shared.lock().unwrap().close_all_streams();
                        return;
                    }
                }
            }
            _ = stall_sleep, if has_control_waiting => {
                // P1-7 #2 + v1.3 #12: Re-check CountingIo before declaring ZeroProgressStall;
                // isolate stream-level stalls without killing the whole healthy carrier!
                let check_now = Instant::now();
                if !progress.observe_tls_progress(check_now) && progress.remaining(check_now).is_none() {
                    let stalled_sid = in_flight
                        .as_ref()
                        .filter(|f| f.is_control)
                        .map(|f| f.control_stream_id)
                        .or_else(|| control_queue.front().map(|c| c.stream_id))
                        .unwrap_or(0);
                    if stalled_sid == 0 {
                        tracing::warn!("kite carrier zero write progress stall timeout; closing carrier");
                        let mut st = shared.lock().unwrap();
                        st.conn_abort.abort();
                        st.close_all_streams();
                        return;
                    } else {
                        tracing::warn!(stream_id = stalled_sid, "kite stream-level zero progress stall; isolating stream");
                        control_queue.retain(|c| c.stream_id != stalled_sid);
                        if in_flight.as_ref().is_some_and(|f| f.is_control && f.control_stream_id == stalled_sid) {
                            in_flight = None;
                        }
                        {
                            let mut st = shared.lock().unwrap();
                            st.remove_active_stream_accounted(stalled_sid);
                            if let Some(tx) = st.stream_sinks.remove(&stalled_sid) {
                                let _ = tx.send(StreamEvent::Rst(ErrCode::Timeout));
                            }
                            if let Some(sb) = st.stream_send_bufs.remove(&stalled_sid) {
                                sb.lock().unwrap().close_with_error(io::ErrorKind::TimedOut);
                            }
                        }
                        progress.disarm_control_timer();
                    }
                }
            }
            _ = timer_sleep => {}
        }
    }
}

/// Update `queued_open_sids`, release any P1-3 deferred control frames, mark emitted FINs (P2-14),
/// and advance exact `flushed_total` by committed `STREAM_DATA` payload bytes (GPT N2).
fn on_frames_emitted(
    meta: &[(FrameType, u32, usize)],
    shared: &Arc<Mutex<SharedCarrierState>>,
    queued_open_sids: &mut HashSet<u32>,
    deferred_after_open: &mut HashMap<u32, Vec<QueuedControlFrame>>,
    control_queue: &mut VecDeque<QueuedControlFrame>,
    progress: &mut WriteProgressTracker,
    now: Instant,
) {
    let mut st = shared.lock().unwrap();
    st.last_activity = now;
    for &(ftype, sid, payload_len) in meta {
        match ftype {
            FrameType::StreamOpen => {
                queued_open_sids.remove(&sid);
                tracing::debug!(stream_id = sid, "kite stream OPEN written to H2");
                if let Some(deferred) = deferred_after_open.remove(&sid) {
                    if control_queue.is_empty() && !deferred.is_empty() {
                        progress.anchor_control_queued(now);
                    }
                    for c in deferred {
                        control_queue.push_back(c);
                    }
                }
            }
            FrameType::StreamData => {
                if payload_len > 0 {
                    st.active_bulk_bytes
                        .fetch_add(payload_len as u64, Ordering::Relaxed);
                    st.total_tx_bytes
                        .fetch_add(payload_len as u64, Ordering::Relaxed);
                }
                if let Some(sb) = st.stream_send_bufs.get(&sid) {
                    let mut g = sb.lock().unwrap();
                    g.flushed_total = g.flushed_total.saturating_add(payload_len as u64);
                    if g.flushed_total >= g.written_total
                        && let Some(w) = g.take_flush_waker() {
                            w.wake();
                        }
                }
            }
            FrameType::StreamFin => {
                let pre_g = st
                    .validator
                    .active_streams
                    .get(&sid)
                    .map(|s| s.recv_credit.granted_unconsumed as u64)
                    .unwrap_or(0);
                if st.validator.mark_local_fin_sent(sid) {
                    st.global_budget.sub_granted(pre_g);
                    st.unregister_stream_metadata(sid);
                    st.stream_sinks.remove(&sid);
                    if let Some(sb) = st.stream_send_bufs.remove(&sid) {
                        sb.lock().unwrap().wake_all();
                    }
                }
            }
            _ => {}
        }
    }
}

/// Pull payload chunks and pending `FIN` ONLY from streams in `SharedCarrierState::ready_send_sids`
/// (v1.3 #7 CPU fix: O(ready_streams) with 0 full-map scans, 0 `Vec` allocs, 0 sorting!),
/// strictly respecting per-stream `send_credit` and `MAX_CARRIER_DATA_QUEUE_BYTES`.
#[allow(clippy::too_many_arguments)]
fn pull_stream_send_buffers(
    shared: &Arc<Mutex<SharedCarrierState>>,
    pull_tcp: bool,
    check_udp_stalls: bool,
    hold_partial_tcp_for_full_frame: bool,
    held_partial_tcp: &mut bool,
    data_queue: &mut VecDeque<OutboundFrame>,
    data_queue_bytes: &mut usize,
    udp_data_queue: &mut VecDeque<RawFrame>,
    udp_data_queue_bytes: &mut usize,
    control_queue: &mut VecDeque<QueuedControlFrame>,
    deferred_after_open: &mut HashMap<u32, Vec<QueuedControlFrame>>,
    queued_open_sids: &HashSet<u32>,
    state_a_emit_queue: &mut VecDeque<RawFrame>,
    progress: &mut WriteProgressTracker,
    now: Instant,
) {
    let mut seq_exhausted_sids = Vec::new();
    let mut udp_stalled_sids = Vec::new();

    {
        let mut st = shared.lock().unwrap();
        let high_wm = st.global_budget.is_high_watermark();
        let max_carrier_q = if high_wm {
            MAX_CARRIER_DATA_QUEUE_BYTES_HIGH_WM
        } else {
            MAX_CARRIER_DATA_QUEUE_BYTES
        };
        let max_stream_buf = st
            .global_budget
            .effective_stream_send_buf_cap(MAX_STREAM_SEND_BUF, MAX_STREAM_SEND_BUF_HIGH_WM);

        // Only inspect UDP stall timers when a UDP stall deadline is actually due (O(0) on TCP-only carriers!)
        if check_udp_stalls && !st.udp_sids.is_empty() {
            let udp_ids: Vec<u32> = st.udp_sids.iter().copied().collect();
            for sid in udp_ids {
                if let Some(sb_arc) = st.stream_send_bufs.get(&sid) {
                    let sb = sb_arc.lock().unwrap();
                    if sb
                        .udp_queue
                        .as_ref()
                        .is_some_and(|uq| uq.is_send_stalled(now, UDP_STREAM_SEND_STALL_TIMEOUT))
                    {
                        udp_stalled_sids.push(sid);
                    }
                }
            }
        }

        let mut deferred_ready: Vec<u32> = Vec::new();
        while !st.ready_send_sids.is_empty() {
            let tcp_full = !pull_tcp || *data_queue_bytes >= max_carrier_q;
            let udp_full = *udp_data_queue_bytes >= max_carrier_q;
            if tcp_full && udp_full {
                break;
            }

            let Some(sid) = st.ready_send_sids.pop_front() else {
                break;
            };
            let Some(sb_arc) = st.stream_send_bufs.get(&sid).cloned() else {
                continue;
            };
            let Some(active) = st.validator.active_streams.get_mut(&sid) else {
                sb_arc.lock().unwrap().ready_queued = false;
                continue;
            };

            let mut sb = sb_arc.lock().unwrap();
            let is_udp = sb.udp_queue.is_some();

            if !is_udp && (!pull_tcp || *data_queue_bytes >= max_carrier_q) {
                deferred_ready.push(sid);
                continue;
            }
            if is_udp && *udp_data_queue_bytes >= max_carrier_q {
                deferred_ready.push(sid);
                continue;
            }

            // v1.5 P1-5 + V1.6 P0-1: In State B bulk shaping, hold partial TCP chunks (< 16,363 B)
            // until they coalesce to exact 16,363 B, FIN arrives, an explicit `poll_flush` waiter
            // is armed (`sb.flush_waker.is_some()`), or 10 ms elapses!
            if !is_udp
                && hold_partial_tcp_for_full_frame
                && !sb.chunks.is_empty()
                && sb.buffered_bytes < MAX_STREAM_DATA_CHUNK
                && !sb.fin_requested
                && sb.flush_waker.is_none()
                && active.send_credit.send_credit as usize >= MAX_STREAM_DATA_CHUNK
            {
                *held_partial_tcp = true;
                deferred_ready.push(sid);
                continue;
            }

            let mut woke_writer = false;
            let mut exhausted = false;

            if sb.udp_queue.is_some() {
                let mut new_udp_total: Option<usize> = None;
                let mut udp_stalled = false;
                if let Some(ref mut uq) = sb.udp_queue {
                    if uq.is_send_stalled(now, UDP_STREAM_SEND_STALL_TIMEOUT) {
                        udp_stalled = true;
                    } else {
                        // V1.7 P2: Pull up to 4 UDP chunks per ready stream turn so 40 Mbps UDP bursts
                        // never starve behind 1-chunk-per-loop scheduling!
                        for _ in 0..4 {
                            if *udp_data_queue_bytes >= max_carrier_q {
                                break;
                            }
                            let avail = active.send_credit.send_credit as usize;
                            if avail == 0 {
                                break;
                            }
                            let Some(piece) =
                                uq.take_burst_bytes(avail.min(MAX_STREAM_DATA_CHUNK), now)
                            else {
                                break;
                            };
                            new_udp_total = Some(uq.total_bytes());
                            if active.send_credit.try_consume(piece.len() as u32) {
                                match active.take_send_seq() {
                                    Ok(seq) => {
                                        let frame = make_stream_data_frame(sid, seq, piece, 0);
                                        *udp_data_queue_bytes += frame.encoded_len();
                                        udp_data_queue.push_back(frame);
                                    }
                                    Err(ErrCode::SeqExhausted) => {
                                        exhausted = true;
                                        seq_exhausted_sids.push(sid);
                                        break;
                                    }
                                    Err(_) => break,
                                }
                            }
                        }
                    }
                }
                if udp_stalled {
                    exhausted = true;
                    sb.ready_queued = false;
                    if !udp_stalled_sids.contains(&sid) {
                        udp_stalled_sids.push(sid);
                    }
                } else {
                    if let Some(nt) = new_udp_total {
                        sb.set_udp_buffered(nt);
                    }
                    if exhausted {
                        sb.ready_queued = false;
                    }
                }
            } else if !sb.chunks.is_empty() {
                let avail = active.send_credit.send_credit as usize;
                let limit = avail.min(MAX_STREAM_DATA_CHUNK);
                if limit > 0 {
                    let mut first = sb.chunks.pop_front().unwrap();
                    let first_plen = first.len().saturating_sub(BASE_HEADER_LEN);
                    if first_plen == 0 {
                        // Defensive: drop empty slab
                    } else if first_plen <= limit && (first_plen == MAX_STREAM_DATA_CHUNK || sb.chunks.is_empty()) {
                        // V1.6 P1-8 TRUE ZERO-COPY FAST PATH: stamp 12-byte header in-place & freeze!
                        sb.sub_buffered(first_plen);
                        woke_writer = true;
                        if active.send_credit.try_consume(first_plen as u32) {
                            match active.take_send_seq() {
                                Ok(seq) => {
                                    stamp_stream_data_header(
                                        &mut first[..BASE_HEADER_LEN],
                                        sid,
                                        seq,
                                        first_plen as u16,
                                    );
                                    let wire = first.freeze();
                                    *data_queue_bytes += wire.len();
                                    data_queue.push_back(OutboundFrame::PreEncodedData {
                                        stream_id: sid,
                                        stream_seq: seq,
                                        payload_len: first_plen,
                                        wire,
                                    });
                                }
                                Err(ErrCode::SeqExhausted) => {
                                    exhausted = true;
                                    sb.ready_queued = false;
                                    seq_exhausted_sids.push(sid);
                                }
                                Err(_) => {}
                            }
                        }
                    } else {
                        // Partial credit or merging two partial slabs into one pre-framed slab
                        let mut merged = BytesMut::with_capacity(
                            BASE_HEADER_LEN + sb.buffered_bytes.min(limit),
                        );
                        merged.extend_from_slice(&[0u8; BASE_HEADER_LEN]);
                        let take0 = first_plen.min(limit);
                        merged.extend_from_slice(&first[BASE_HEADER_LEN..BASE_HEADER_LEN + take0]);
                        if take0 < first_plen {
                            let mut rem = BytesMut::with_capacity(
                                BASE_HEADER_LEN + (first_plen - take0),
                            );
                            rem.extend_from_slice(&[0u8; BASE_HEADER_LEN]);
                            rem.extend_from_slice(&first[BASE_HEADER_LEN + take0..]);
                            sb.chunks.push_front(rem);
                        }
                        while merged.len() - BASE_HEADER_LEN < limit {
                            let Some(next_c) = sb.chunks.pop_front() else {
                                break;
                            };
                            let nplen = next_c.len().saturating_sub(BASE_HEADER_LEN);
                            if nplen == 0 {
                                continue;
                            }
                            let room = limit - (merged.len() - BASE_HEADER_LEN);
                            if nplen <= room {
                                merged.extend_from_slice(&next_c[BASE_HEADER_LEN..]);
                            } else {
                                merged.extend_from_slice(
                                    &next_c[BASE_HEADER_LEN..BASE_HEADER_LEN + room],
                                );
                                let mut rem = BytesMut::with_capacity(
                                    BASE_HEADER_LEN + (nplen - room),
                                );
                                rem.extend_from_slice(&[0u8; BASE_HEADER_LEN]);
                                rem.extend_from_slice(&next_c[BASE_HEADER_LEN + room..]);
                                sb.chunks.push_front(rem);
                                break;
                            }
                        }
                        let plen = merged.len() - BASE_HEADER_LEN;
                        sb.sub_buffered(plen);
                        woke_writer = true;
                        if active.send_credit.try_consume(plen as u32) {
                            match active.take_send_seq() {
                                Ok(seq) => {
                                    stamp_stream_data_header(
                                        &mut merged[..BASE_HEADER_LEN],
                                        sid,
                                        seq,
                                        plen as u16,
                                    );
                                    let wire = merged.freeze();
                                    *data_queue_bytes += wire.len();
                                    data_queue.push_back(OutboundFrame::PreEncodedData {
                                        stream_id: sid,
                                        stream_seq: seq,
                                        payload_len: plen,
                                        wire,
                                    });
                                }
                                Err(ErrCode::SeqExhausted) => {
                                    exhausted = true;
                                    sb.ready_queued = false;
                                    seq_exhausted_sids.push(sid);
                                }
                                Err(_) => {}
                            }
                        }
                    }
                }
            }

            let no_more_data =
                sb.chunks.is_empty() && sb.udp_queue.as_ref().is_none_or(|uq| uq.is_empty());
            if !exhausted
                && no_more_data
                && sb.fin_requested
                && !sb.fin_queued
                && !active.local_fin_sent
            {
                sb.fin_queued = true;
                match active.take_send_seq() {
                    Ok(seq) => {
                        let frame = make_stream_fin_frame(sid, seq);
                        if is_udp {
                            *udp_data_queue_bytes += frame.encoded_len();
                            udp_data_queue.push_back(frame);
                        } else {
                            *data_queue_bytes += frame.encoded_len();
                            data_queue.push_back(OutboundFrame::Raw(frame));
                        }
                    }
                    Err(ErrCode::SeqExhausted) => {
                        exhausted = true;
                        sb.ready_queued = false;
                        seq_exhausted_sids.push(sid);
                    }
                    Err(_) => {}
                }
            }

            // V1.6.1 P1-1: Unconditionally wake stream writer whenever bytes drained so
            // dynamic global budget re-evaluation NEVER misses a wakeup!
            if woke_writer
                && (sb.buffered_bytes < max_stream_buf || sb.buffered_bytes == 0)
                && let Some(w) = sb.write_waker.take()
            {
                w.wake();
            }

            // Re-enqueue at tail ONLY if stream STILL has sendable data (with credit) or unqueued FIN!
            if !exhausted {
                let has_more_data = !sb.chunks.is_empty()
                    || sb.udp_queue.as_ref().is_some_and(|uq| !uq.is_empty());
                let still_sendable = (has_more_data && active.send_credit.send_credit > 0)
                    || (sb.fin_requested && !sb.fin_queued && !active.local_fin_sent && !has_more_data);
                if still_sendable {
                    drop(sb);
                    st.ready_send_sids.push_back(sid);
                } else {
                    sb.ready_queued = false;
                }
            }
        }

        for sid in deferred_ready {
            st.ready_send_sids.push_back(sid);
        }

        for &sid in &seq_exhausted_sids {
            st.remove_active_stream_accounted(sid);
            if let Some(tx) = st.stream_sinks.remove(&sid) {
                let _ = tx.send(StreamEvent::Rst(ErrCode::SeqExhausted));
            }
            if let Some(sb) = st.stream_send_bufs.remove(&sid) {
                sb.lock()
                    .unwrap()
                    .close_with_error(io::ErrorKind::ConnectionReset);
            }
        }
        for &sid in &udp_stalled_sids {
            st.remove_active_stream_accounted(sid);
            if let Some(tx) = st.stream_sinks.remove(&sid) {
                let _ = tx.send(StreamEvent::Rst(ErrCode::Timeout));
            }
            if let Some(sb) = st.stream_send_bufs.remove(&sid) {
                sb.lock().unwrap().close_with_error(io::ErrorKind::TimedOut);
            }
        }
    }

    // P1 #15: Route SeqExhausted & Timeout RSTs through `enqueue_rst_respecting_open`!
    for sid in seq_exhausted_sids {
        enqueue_rst_respecting_open(
            sid,
            ErrCode::SeqExhausted,
            control_queue,
            deferred_after_open,
            queued_open_sids,
            data_queue,
            data_queue_bytes,
            udp_data_queue,
            udp_data_queue_bytes,
            state_a_emit_queue,
            progress,
            now,
        );
    }
    for sid in udp_stalled_sids {
        enqueue_rst_respecting_open(
            sid,
            ErrCode::Timeout,
            control_queue,
            deferred_after_open,
            queued_open_sids,
            data_queue,
            data_queue_bytes,
            udp_data_queue,
            udp_data_queue_bytes,
            state_a_emit_queue,
            progress,
            now,
        );
    }
}

/// F4 + K-7 fix: Pull TCP `STREAM_DATA` and `STREAM_FIN` frames directly from active streams'
/// `StreamSendBuffer`s capped to `<= max_encoded_bytes`, SKIPPING any `sid` in `blocked_sids`
/// (which still has an earlier sequenced frame sitting in `data_queue`, preventing out-of-order Seq!).
#[allow(clippy::too_many_arguments)]
fn pull_stream_frames_bounded(
    shared: &Arc<Mutex<SharedCarrierState>>,
    max_encoded_bytes: usize,
    blocked_sids: &HashSet<u32>,
    control_queue: &mut VecDeque<QueuedControlFrame>,
    deferred_after_open: &mut HashMap<u32, Vec<QueuedControlFrame>>,
    queued_open_sids: &HashSet<u32>,
    data_queue: &mut VecDeque<OutboundFrame>,
    data_queue_bytes: &mut usize,
    state_a_emit_queue: &mut VecDeque<RawFrame>,
    progress: &mut WriteProgressTracker,
    rr_cursor: &mut usize,
    now: Instant,
) -> Vec<RawFrame> {
    let mut out = Vec::new();
    let mut rem = max_encoded_bytes;
    if rem < BASE_HEADER_LEN {
        return out;
    }

    let mut seq_exhausted_sids = Vec::new();
    {
        let mut st = shared.lock().unwrap();
        let max_stream_buf = st
            .global_budget
            .effective_stream_send_buf_cap(MAX_STREAM_SEND_BUF, MAX_STREAM_SEND_BUF_HIGH_WM);
        let mut sids: Vec<u32> = st.stream_send_bufs.keys().copied().collect();
        if sids.is_empty() {
            return out;
        }
        sids.sort_unstable();
        let n_streams = sids.len();
        let mut exhausted_set: HashSet<u32> = HashSet::new();

        loop {
            let mut made_progress = false;
            let start = *rr_cursor % n_streams;

            for offset in 0..n_streams {
                if rem < BASE_HEADER_LEN {
                    break;
                }
                let idx = (start + offset) % n_streams;
                let sid = sids[idx];
                if exhausted_set.contains(&sid) || blocked_sids.contains(&sid) {
                    continue;
                }
                let Some(sb_arc) = st.stream_send_bufs.get(&sid).cloned() else {
                    continue;
                };
                let Some(active) = st.validator.active_streams.get_mut(&sid) else {
                    continue;
                };

                let mut sb = sb_arc.lock().unwrap();
                // UDP streams bypass State A entirely via `udp_data_queue` (P0 #4)
                if sb.udp_queue.is_some() {
                    continue;
                }
                let mut woke_writer = false;

                if rem > BASE_HEADER_LEN {
                    let avail = active.send_credit.send_credit as usize;
                    let max_payload = (rem - BASE_HEADER_LEN).min(MAX_STREAM_DATA_CHUNK);
                    if let Some(slab) = sb.chunks.pop_front() {
                        let plen = slab.len().saturating_sub(BASE_HEADER_LEN);
                        if avail == 0 || max_payload == 0 || plen == 0 {
                            if plen > 0 {
                                sb.chunks.push_front(slab);
                            }
                        } else {
                            let take = plen.min(avail).min(max_payload);
                            let piece = if take == plen {
                                slab.freeze().slice(BASE_HEADER_LEN..)
                            } else {
                                let p = Bytes::copy_from_slice(&slab[BASE_HEADER_LEN..BASE_HEADER_LEN + take]);
                                let mut leftover = BytesMut::with_capacity(BASE_HEADER_LEN + (plen - take));
                                leftover.extend_from_slice(&[0u8; BASE_HEADER_LEN]);
                                leftover.extend_from_slice(&slab[BASE_HEADER_LEN + take..]);
                                sb.chunks.push_front(leftover);
                                p
                            };
                            sb.sub_buffered(piece.len());
                            woke_writer = true;

                            if active.send_credit.try_consume(piece.len() as u32) {
                                match active.take_send_seq() {
                                    Ok(seq) => {
                                        let frame = make_stream_data_frame(sid, seq, piece, 0);
                                        let flen = frame.encoded_len();
                                        rem = rem.saturating_sub(flen);
                                        out.push(frame);
                                        made_progress = true;
                                        *rr_cursor = (idx + 1) % n_streams;
                                    }
                                    Err(ErrCode::SeqExhausted) => {
                                        exhausted_set.insert(sid);
                                        seq_exhausted_sids.push(sid);
                                    }
                                    Err(_) => {}
                                }
                            }
                        }
                    }
                }

                let no_more_data = sb.chunks.is_empty()
                    && sb.udp_queue.as_ref().is_none_or(|uq| uq.is_empty());
                if !exhausted_set.contains(&sid)
                    && rem >= BASE_HEADER_LEN
                    && no_more_data
                    && sb.fin_requested
                    && !sb.fin_queued
                    && !active.local_fin_sent
                {
                    sb.fin_queued = true;
                    match active.take_send_seq() {
                        Ok(seq) => {
                            let frame = make_stream_fin_frame(sid, seq);
                            rem = rem.saturating_sub(frame.encoded_len());
                            out.push(frame);
                            made_progress = true;
                        }
                        Err(ErrCode::SeqExhausted) => {
                            exhausted_set.insert(sid);
                            seq_exhausted_sids.push(sid);
                        }
                        Err(_) => {}
                    }
                }

                if woke_writer
                    && (sb.buffered_bytes < max_stream_buf || sb.buffered_bytes == 0)
                    && let Some(w) = sb.write_waker.take()
                {
                    w.wake();
                }
            }

            if !made_progress || rem < BASE_HEADER_LEN {
                break;
            }
        }

        for &sid in &seq_exhausted_sids {
            st.remove_active_stream_accounted(sid);
            if let Some(tx) = st.stream_sinks.remove(&sid) {
                let _ = tx.send(StreamEvent::Rst(ErrCode::SeqExhausted));
            }
            if let Some(sb) = st.stream_send_bufs.remove(&sid) {
                sb.lock()
                    .unwrap()
                    .close_with_error(io::ErrorKind::ConnectionReset);
            }
        }
    }

    let mut dummy_udp = VecDeque::new();
    let mut dummy_udp_bytes = 0usize;
    for sid in seq_exhausted_sids {
        enqueue_rst_respecting_open(
            sid,
            ErrCode::SeqExhausted,
            control_queue,
            deferred_after_open,
            queued_open_sids,
            data_queue,
            data_queue_bytes,
            &mut dummy_udp,
            &mut dummy_udp_bytes,
            state_a_emit_queue,
            progress,
            now,
        );
    }

    out
}

/// Irrevocably claim `StreamID` right before encoding an already-validated `STREAM_OPEN` (P1-4, P2-14, F1).
/// On `0x03` TCP streams, immediately queues first-round S->C `STREAM_CREDIT` (16 MiB) right behind
/// `STREAM_OPEN` via `deferred_after_open` so bulk downloads eliminate the 256 KiB slow-start RTT!
#[allow(clippy::too_many_arguments)]
fn admit_client_open_impl<Q>(
    entry: PendingOpenEntry,
    shared: &Arc<Mutex<SharedCarrierState>>,
    target_queue: &mut VecDeque<Q>,
    target_queue_bytes: &mut usize,
    wrap: impl FnOnce(RawFrame) -> Q,
    queued_open_sids: &mut HashSet<u32>,
    deferred_after_open: &mut HashMap<u32, Vec<QueuedControlFrame>>,
    now: Instant,
) {
    let (open, pre_encoded, is_udp, mut reservation, reply) = entry;
    let kind = if is_udp {
        StreamKind::Udp
    } else {
        StreamKind::Tcp
    };
    let res = {
        let mut st = shared.lock().unwrap();
        match st
            .validator
            .claim_client_stream_id_with_kind(kind, open.initial_payload.len() as u32, now)
        {
            Some(Ok(sid)) => {
                if let Some(ref mut r) = reservation {
                    r.consume_locked(&mut st);
                }
                st.global_budget.add_granted(INIT_STREAM_CREDIT as u64);
                st.last_activity = now;
                let mut flags = if open.initial_payload.is_empty() {
                    0
                } else {
                    FLAG_BUNDLE_OPEN
                };
                if is_udp {
                    flags |= FLAG_UDP;
                }
                let frame = RawFrame {
                    frame_type: FrameType::StreamOpen,
                    ext_type: None,
                    flags,
                    pad_len: 0,
                    stream_id: sid,
                    stream_seq: 0,
                    payload: pre_encoded,
                };
                let (ev_tx, ev_rx) = mpsc::unbounded_channel();
                let send_buf = Arc::new(Mutex::new(StreamSendBuffer::new_with_kind(
                    kind,
                    Arc::clone(&st.active_flush_waiters),
                    Arc::clone(&st.global_budget),
                )));
                st.stream_sinks.insert(sid, ev_tx);
                st.stream_send_bufs.insert(sid, Arc::clone(&send_buf));
                st.register_stream_kind(sid, is_udp);
                // V1.7 P2: Grant initial fast-init credit on BOTH TCP and UDP 0x03 streams
                // (40 Mbps × 83 ms RTT = 415 KiB > 256 KiB INIT_STREAM_CREDIT, preventing initial UDP loss!).
                let init_credit_delta = if st.protocol_version >= PROTOCOL_VERSION_V1_2 {
                    st.try_commit_credit_grant(sid, now, true)
                } else {
                    None
                };
                Ok((sid, frame, ev_rx, send_buf, init_credit_delta))
            }
            Some(Err(_)) => Err(TransportError::AdmissionRejected),
            None => Err(TransportError::CarrierClosed),
        }
    };

    match res {
        Ok((sid, frame, ev_rx, send_buf, init_credit_delta)) => {
            tracing::debug!(stream_id = sid, is_udp, "kite stream OPEN enqueued");
            *target_queue_bytes += frame.encoded_len();
            target_queue.push_back(wrap(frame));
            queued_open_sids.insert(sid);
            if let Some(delta) = init_credit_delta {
                deferred_after_open
                    .entry(sid)
                    .or_default()
                    .push(QueuedControlFrame {
                        stream_id: sid,
                        frame: make_stream_credit_frame(sid, delta),
                    });
            }
            let _ = reply.send(Ok((sid, ev_rx, send_buf)));
        }
        Err(e) => {
            let _ = reply.send(Err(e));
        }
    }
}

fn admit_client_open(
    entry: PendingOpenEntry,
    shared: &Arc<Mutex<SharedCarrierState>>,
    target_queue: &mut VecDeque<OutboundFrame>,
    target_queue_bytes: &mut usize,
    queued_open_sids: &mut HashSet<u32>,
    deferred_after_open: &mut HashMap<u32, Vec<QueuedControlFrame>>,
    now: Instant,
) {
    admit_client_open_impl(
        entry,
        shared,
        target_queue,
        target_queue_bytes,
        OutboundFrame::Raw,
        queued_open_sids,
        deferred_after_open,
        now,
    );
}

fn admit_client_open_udp(
    entry: PendingOpenEntry,
    shared: &Arc<Mutex<SharedCarrierState>>,
    target_queue: &mut VecDeque<RawFrame>,
    target_queue_bytes: &mut usize,
    queued_open_sids: &mut HashSet<u32>,
    deferred_after_open: &mut HashMap<u32, Vec<QueuedControlFrame>>,
    now: Instant,
) {
    admit_client_open_impl(
        entry,
        shared,
        target_queue,
        target_queue_bytes,
        |f| f,
        queued_open_sids,
        deferred_after_open,
        now,
    );
}

/// Enqueue `STREAM_RST` upholding §5.1 invariants #1 (never overtake own `OPEN`) & #3 (purge unsent `DATA`/`FIN`) (P1-3).
#[allow(clippy::too_many_arguments)]
fn enqueue_rst_respecting_open(
    stream_id: u32,
    err_code: ErrCode,
    control_queue: &mut VecDeque<QueuedControlFrame>,
    deferred_after_open: &mut HashMap<u32, Vec<QueuedControlFrame>>,
    queued_open_sids: &HashSet<u32>,
    data_queue: &mut VecDeque<OutboundFrame>,
    data_queue_bytes: &mut usize,
    udp_data_queue: &mut VecDeque<RawFrame>,
    udp_data_queue_bytes: &mut usize,
    state_a_emit_queue: &mut VecDeque<RawFrame>,
    progress: &mut WriteProgressTracker,
    now: Instant,
) {
    // Purge all unsent DATA/FIN for this stream (keep OPEN so odd StreamIDs never gap!)
    data_queue.retain(|f| {
        if f.stream_id() == stream_id && f.frame_type() != FrameType::StreamOpen {
            *data_queue_bytes = data_queue_bytes.saturating_sub(f.encoded_len());
            false
        } else {
            true
        }
    });
    udp_data_queue.retain(|f| {
        if f.stream_id == stream_id && f.frame_type != FrameType::StreamOpen {
            *udp_data_queue_bytes = udp_data_queue_bytes.saturating_sub(f.encoded_len());
            false
        } else {
            true
        }
    });
    state_a_emit_queue.retain(|f| !(f.stream_id == stream_id && f.frame_type != FrameType::StreamOpen));

    let ctrl = QueuedControlFrame {
        stream_id,
        frame: make_stream_rst_frame(stream_id, err_code),
    };

    if queued_open_sids.contains(&stream_id) {
        deferred_after_open.entry(stream_id).or_default().push(ctrl);
    } else {
        if control_queue.is_empty() {
            progress.anchor_control_queued(now);
        }
        control_queue.push_back(ctrl);
    }
}

/// Process one `WriterCmd`. Returns `false` on `FatalAbort` (immediate stop, 0 new output bytes).
#[allow(clippy::too_many_arguments)]
fn handle_writer_cmd(
    cmd: WriterCmd,
    shared: &Arc<Mutex<SharedCarrierState>>,
    scheduler: &mut TrafficScheduler,
    state_a_rt: &mut Option<StateARuntime>,
    control_queue: &mut VecDeque<QueuedControlFrame>,
    deferred_after_open: &mut HashMap<u32, Vec<QueuedControlFrame>>,
    queued_open_sids: &mut HashSet<u32>,
    data_queue: &mut VecDeque<OutboundFrame>,
    data_queue_bytes: &mut usize,
    udp_data_queue: &mut VecDeque<RawFrame>,
    udp_data_queue_bytes: &mut usize,
    state_a_emit_queue: &mut VecDeque<RawFrame>,
    pending_opens: &mut PendingAdmissionQueue<PendingOpenEntry>,
    progress: &mut WriteProgressTracker,
    _role: EndpointRole,
    rng: &mut StdRng,
) -> bool {
    let now = Instant::now();
    match cmd {
        WriterCmd::FatalAbort => return false,
        WriterCmd::WakeData => {}
        WriterCmd::OpenStream {
            open,
            encoded_payload,
            is_udp,
            reservation,
            reply,
        } => {
            if is_udp {
                // v1.2 P0 #4: UDP STREAM_OPEN enters the dedicated high-priority `udp_data_queue`!
                admit_client_open_udp(
                    (open, encoded_payload, true, reservation, reply),
                    shared,
                    udp_data_queue,
                    udp_data_queue_bytes,
                    queued_open_sids,
                    deferred_after_open,
                    now,
                );
            } else if !scheduler.shaping_enabled {
                admit_client_open(
                    (open, encoded_payload, false, reservation, reply),
                    shared,
                    data_queue,
                    data_queue_bytes,
                    queued_open_sids,
                    deferred_after_open,
                    now,
                );
            } else {
                let approx = BASE_HEADER_LEN + encoded_payload.len();
                if let Err((_, _, _, _res, r)) = pending_opens.push(
                    (open, encoded_payload, false, reservation, reply),
                    approx,
                    now,
                ) {
                    let _ = r.send(Err(TransportError::AdmissionRejected));
                }
            }
        }
        WriterCmd::ServerOpenReceived => {
            // V1.8 P1-11: On continuous v1.4+ (`tier_id >= 3`) servers, interactive responses are
            // already randomized at the frame level without needing legacy State A RTCD stalls
            // (eliminates +48 ms shaped 30-concurrent latency and shaped UDP concurrent jitter!).
            if scheduler.manifest.tier_id < 3 {
                let high_wm = shared.lock().unwrap().global_budget.is_high_watermark();
                if matches!(scheduler.state, ShapingState::StateC) {
                    let next = scheduler.step_from_c(now, true, *data_queue_bytes, high_wm);
                    if let ShapingState::StateA { batch_deadline, .. } = next {
                        let tail = scheduler.manifest.sample_tail(rng);
                        *state_a_rt = Some(StateARuntime {
                            batch_admitted: false,
                            next_slot_at: batch_deadline,
                            remaining_tail_slots: tail.cnt,
                            tail_dt: Duration::from_millis(tail.dt_ms),
                        });
                    }
                }
            }
        }
        WriterCmd::SendRst {
            stream_id,
            err_code,
        } => {
            enqueue_rst_respecting_open(
                stream_id,
                err_code,
                control_queue,
                deferred_after_open,
                queued_open_sids,
                data_queue,
                data_queue_bytes,
                udp_data_queue,
                udp_data_queue_bytes,
                state_a_emit_queue,
                progress,
                now,
            );
        }
        WriterCmd::SendCredit { stream_id, delta } => {
            let ctrl = QueuedControlFrame {
                stream_id,
                frame: make_stream_credit_frame(stream_id, delta),
            };
            if queued_open_sids.contains(&stream_id) {
                deferred_after_open.entry(stream_id).or_default().push(ctrl);
            } else {
                if control_queue.is_empty() {
                    progress.anchor_control_queued(now);
                }
                control_queue.push_back(ctrl);
            }
        }
        WriterCmd::SendDrain { deadline_ms } => {
            let clamped = deadline_ms.clamp(DRAIN_DEADLINE_MIN_MS, DRAIN_DEADLINE_MAX_MS);
            {
                let mut st = shared.lock().unwrap();
                st.validator.apply_drain(clamped, now);
            }
            if control_queue.is_empty() {
                progress.anchor_control_queued(now);
            }
            control_queue.push_back(QueuedControlFrame {
                stream_id: 0,
                frame: make_carrier_drain_frame(clamped),
            });
        }
        WriterCmd::SendProfilePush { payload } => {
            if control_queue.is_empty() {
                progress.anchor_control_queued(now);
            }
            control_queue.push_back(QueuedControlFrame {
                stream_id: 0,
                frame: make_profile_push_frame(payload),
            });
        }
        WriterCmd::PurgeStreamOnPeerRst { stream_id } => {
            data_queue.retain(|f| {
                if f.stream_id() == stream_id && f.frame_type() != FrameType::StreamOpen {
                    *data_queue_bytes = data_queue_bytes.saturating_sub(f.encoded_len());
                    false
                } else {
                    true
                }
            });
            udp_data_queue.retain(|f| {
                if f.stream_id == stream_id && f.frame_type != FrameType::StreamOpen {
                    *udp_data_queue_bytes = udp_data_queue_bytes.saturating_sub(f.encoded_len());
                    false
                } else {
                    true
                }
            });
            state_a_emit_queue
                .retain(|f| !(f.stream_id == stream_id && f.frame_type != FrameType::StreamOpen));
            control_queue.retain(|q| q.stream_id != stream_id);
            deferred_after_open.remove(&stream_id);
        }
        WriterCmd::ReevaluateCredits => {
            // P0-2 + P1 #15: Re-evaluate expansion & respect `queued_open_sids` ordering!
            let due = {
                let mut st = shared.lock().unwrap();
                st.collect_due_credit_grants(now, true)
            };
            for (sid, delta) in due {
                let ctrl = QueuedControlFrame {
                    stream_id: sid,
                    frame: make_stream_credit_frame(sid, delta),
                };
                if queued_open_sids.contains(&sid) {
                    deferred_after_open.entry(sid).or_default().push(ctrl);
                } else {
                    if control_queue.is_empty() {
                        progress.anchor_control_queued(now);
                    }
                    control_queue.push_back(ctrl);
                }
            }
        }
    }
    true
}
