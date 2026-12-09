//! Kite v1.0 pure-TCP HTTP/2 outbound handler for `clash-rs` (§1.2, P2-7, K9, P1-13, P1-17, P2-8/15).
//!
//! Hard client integration contracts:
//! 1. Physical-connection-level `KiteCarrierPool` keyed by `(connector, iface, so_mark)` (P1-13):
//!    `GET /v1/sync/session` and `POST /v1/sync/channel` ALWAYS run on the exact same physical
//!    `TlsStream`, never shared with other `clash-rs` components, with connect timeout outside
//!    the pool lock, CAS generation invalidation, and drain-aware reuse.
//! 2. Strict Fake-IP anti-leak: prefers FQDN (`AddrType = 0x03`), checks BOTH `SocksAddr::Ip`
//!    AND IP-literal `SocksAddr::Domain` (P2-15); unresolvable Fake-IPs are REJECTED LOCALLY.
//! 3. Pure TCP only: `support_udp() -> false`, `connect_datagram* -> Err(Unsupported)`.
//! 4. Explicit `rustls` `ring` provider + TLS 1.3 only + ALPN `["h2"]`.
//! 5. Phase 2 `PROFILE_PUSH` (`0x9`): verifies Pure Ed25519 primary/backup public keys
//!    and locally persists `persisted_ver` keyed by `authority_norm` via unique temp file
//!    on a blocking thread (P1-17, P2-8).

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use erased_serde::Serialize as ErasedSerialize;
use futures::{Sink, Stream};
use kite_core::crypto::normalize_authority;
use kite_core::frame::{BASE_HEADER_LEN, TargetAddr, encode_stream_open_payload, validate_fqdn};
use kite_core::scheduler::{
    TierManifest, baseline_tier_manifest_hash, v1_2_tier_manifest_hash, v1_4_tier_manifest_hash,
};
use kite_core::shape_adv::ShapeAdvConfig;
use kite_core::tls_profile::ClientFingerprint;
use kite_core::transport::{
    CarrierLowatControl, CredentialCarrier, FirstFrameIntent, KiteClientCarrier, KiteClientConfig,
    KiteConnectOptions,
    KiteStream, KiteUdpStream, ProfileAppliedCallback, StreamSlotReservation, TransportError,
    build_client_tls_config,
};
use kite_core::udp::{
    MAX_ACTIVE_UDP_STREAMS_PER_CARRIER, UdpPacket as KiteUdpPacket, canonicalize_ip,
};
use kite_core::validator::{DEFAULT_MAX_ACTIVE_STREAMS_PER_CARRIER, ProfileVerifyContext};
use kite_core::{EARLY_PLAINTEXT_MAX, PROTOCOL_VERSION_V1_2};
use rustls::RootCertStore;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;
use tokio::time::{Instant as TokioInstant, timeout, timeout_at};
use tracing::{debug, warn};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::app::dispatcher::{
    BoxedInstrumentedDatagram, BoxedInstrumentedStream, InstrumentedDatagram,
    InstrumentedDatagramWrapper, InstrumentedStream, InstrumentedStreamWrapper,
};
use crate::app::dns::ThreadSafeDNSResolver;
use crate::impl_default_connector;
use crate::proxy::datagram::{UdpPacket as ClashUdpPacket, sink_closed};
use crate::proxy::utils::{GLOBAL_DIRECT_CONNECTOR, RemoteConnector};
use crate::proxy::{
    AnyOutboundDatagram, AnyStream, ConnectorType, DialWithConnector, HandlerCommonOptions,
    OutboundHandler, OutboundType, PlainProxyAPIResponse, ProxyStream,
};
use crate::session::{Session, SocksAddr};

/// Connect timeout for establishing a physical Kite carrier (P1-13: prevents blackhole hang).
const CARRIER_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Reap excess zero-stream idle carriers after 60s while retaining 1 warm carrier per key (v1.1 K-4).
const IDLE_CARRIER_REAP_AFTER: Duration = Duration::from_secs(60);

/// Maximum parallel carriers automatically scaled out per pool key before saturating 128/carrier.
const MAX_SOFT_PARALLEL_CARRIERS: usize = 4;

/// Hard upper bound on total live + in-flight overflow carriers per pool key (V1.8 P2).
const MAX_HARD_OVERFLOW_CARRIERS: usize = 16;

/// C2 (§5.1): Maximum wait on `poll_read` before triggering empty-OPEN lazy dial for server-speaks-first protocols.
const LAZY_DIAL_FALLBACK_TIMEOUT: Duration = Duration::from_millis(50);

/// Carrier socket handle used only to prime delayed ACKs when a warm carrier goes idle / resumes
/// (see `CarrierLowatControl::prime_delayed_ack`). Needs the raw TCP socket, which is only
/// reachable on Linux with `zero_copy`; otherwise a no-op handle is returned.
fn ack_prime_ctrl(stream: &mut AnyStream) -> CarrierLowatControl {
    #[cfg(all(target_os = "linux", feature = "zero_copy"))]
    if let Some(tcp) = stream.underlying_socket() {
        return CarrierLowatControl::ack_prime_only(tcp);
    }
    let _ = stream;
    CarrierLowatControl::default()
}

/// Recent real early envelope sample window for prewarm CHAFF length sampling (§2.4).
const RECENT_ENVELOPE_SAMPLE_CAP: usize = 64;

/// Consecutive node failure threshold before exponential backoff (`1s -> 2s -> ... -> 30s`, §5.4).
const CONSECUTIVE_FAILURE_BACKOFF_THRESHOLD: u32 = 3;
const MAX_NODE_BACKOFF_SECS: u64 = 30;

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Zero-overhead `Sync` wrapper for `KiteStream` using `Mutex::get_mut` on `&mut Self`.
pub struct SyncKiteStream(Mutex<KiteStream>);

impl SyncKiteStream {
    pub fn new(inner: KiteStream) -> Self {
        Self(Mutex::new(inner))
    }
}

impl AsyncRead for SyncKiteStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let inner = self.0.get_mut().expect("kite stream mutex poisoned");
        Pin::new(inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for SyncKiteStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let inner = self.0.get_mut().expect("kite stream mutex poisoned");
        Pin::new(inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let inner = self.0.get_mut().expect("kite stream mutex poisoned");
        Pin::new(inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let inner = self.0.get_mut().expect("kite stream mutex poisoned");
        Pin::new(inner).poll_shutdown(cx)
    }
}

impl ProxyStream for SyncKiteStream {}

/// Bounded per-UDP-stream reverse lookup table restoring original Fake-IP / domain `SocksAddr`
/// on multi-target replies from server (`AddrType = 0x01/0x04`) (v1.2 P0 #3).
///
/// Tracks exact `(canonical_ip, port)` with true bounded LRU (`<= 256`) and marks any port shared
/// by `> 1` distinct domain as `Ambiguous` so two domains on the same port NEVER cross-contaminate!
const FAKE_IP_REVERSE_CAP: usize = 256;

#[derive(Clone, PartialEq, Eq)]
enum PortDomainBinding {
    Unique(SocksAddr),
    Ambiguous,
}

struct FakeIpReverseMap {
    by_ip_port: HashMap<(IpAddr, u16), (SocksAddr, u64)>,
    by_port: HashMap<u16, PortDomainBinding>,
    port_order: VecDeque<u16>,
    order: VecDeque<((IpAddr, u16), u64)>,
    seq: u64,
}

impl FakeIpReverseMap {
    fn new(initial_dst: Option<SocksAddr>) -> Self {
        let mut map = Self {
            by_ip_port: HashMap::new(),
            by_port: HashMap::new(),
            port_order: VecDeque::new(),
            order: VecDeque::new(),
            seq: 0,
        };
        if let Some(sa) = initial_dst {
            let resolved = match &sa {
                SocksAddr::Ip(sock) => Some(sock.ip()),
                SocksAddr::Domain(host, _) => host.parse::<IpAddr>().ok(),
            };
            map.record_outbound(&sa, resolved);
        }
        map
    }

    fn record_outbound(&mut self, logical_dst: &SocksAddr, resolved_ip: Option<IpAddr>) {
        let port = logical_dst.port();
        if port == 0 {
            return;
        }
        if let Some(ip) = resolved_ip {
            let ip = canonicalize_ip(ip);
            let key = (ip, port);
            // V1.7 P1-11: Fast-path in-place update when `(ip, port)` is already tracked so
            // high-rate UDP streams NEVER grow `self.order` unboundedly!
            if let Some((existing_dst, existing_stamp)) = self.by_ip_port.get_mut(&key) {
                if existing_dst == logical_dst {
                    return;
                }
                *existing_dst = logical_dst.clone();
                let _ = existing_stamp;
            } else {
                self.seq = self.seq.wrapping_add(1);
                let stamp = self.seq;
                self.by_ip_port.insert(key, (logical_dst.clone(), stamp));
                self.order.push_back((key, stamp));
                while self.by_ip_port.len() > FAKE_IP_REVERSE_CAP
                    || self.order.len() > FAKE_IP_REVERSE_CAP * 2
                {
                    if let Some((old_key, old_stamp)) = self.order.pop_front() {
                        if self
                            .by_ip_port
                            .get(&old_key)
                            .is_some_and(|(_, s)| *s == old_stamp)
                        {
                            self.by_ip_port.remove(&old_key);
                        }
                    } else {
                        break;
                    }
                }
            }
        }
        if matches!(logical_dst, SocksAddr::Domain(_, _)) {
            match self.by_port.get_mut(&port) {
                None => {
                    // v1.3 #12: Strictly bound `by_port` to FAKE_IP_REVERSE_CAP (256) entries!
                    while self.by_port.len() >= FAKE_IP_REVERSE_CAP {
                        if let Some(old_port) = self.port_order.pop_front() {
                            self.by_port.remove(&old_port);
                        } else {
                            break;
                        }
                    }
                    self.by_port
                        .insert(port, PortDomainBinding::Unique(logical_dst.clone()));
                    self.port_order.push_back(port);
                }
                Some(PortDomainBinding::Unique(existing)) if existing != logical_dst => {
                    *self.by_port.get_mut(&port).unwrap() = PortDomainBinding::Ambiguous;
                }
                _ => {}
            }
        }
    }

    fn restore_src_addr(&self, wire_addr: &TargetAddr, wire_port: u16) -> SocksAddr {
        let wire_sa = match wire_addr {
            TargetAddr::Ipv4(v4) => {
                let ip = IpAddr::V4(*v4);
                if let Some((orig, _)) = self.by_ip_port.get(&(ip, wire_port)) {
                    return orig.clone();
                }
                SocksAddr::Ip(SocketAddr::new(ip, wire_port))
            }
            TargetAddr::Ipv6(v6) => {
                let ip = canonicalize_ip(IpAddr::V6(*v6));
                if let Some((orig, _)) = self.by_ip_port.get(&(ip, wire_port)) {
                    return orig.clone();
                }
                SocksAddr::Ip(SocketAddr::new(ip, wire_port))
            }
            TargetAddr::Fqdn(d) => SocksAddr::Domain(d.clone(), wire_port),
        };

        // Only fall back to domain-by-port when EXACTLY ONE domain was ever sent on `wire_port`!
        if let Some(PortDomainBinding::Unique(mapped)) = self.by_port.get(&wire_port) {
            return mapped.clone();
        }
        wire_sa
    }
}

/// Kite v1.1 (`Version = 0x02`) `OutboundDatagram` adapter for `clash-rs` (P1-1, P1-2, P1-4).
pub struct KiteOutboundDatagram {
    stream: Mutex<KiteUdpStream>,
    local_src_addr: SocksAddr,
    allow_udp_443: bool,
    reverse_map: Mutex<FakeIpReverseMap>,
    pub dropped_packets: AtomicU64,
}

impl KiteOutboundDatagram {
    fn new(
        stream: KiteUdpStream,
        local_src_addr: SocksAddr,
        initial_dst: Option<SocksAddr>,
        allow_udp_443: bool,
    ) -> Self {
        Self {
            stream: Mutex::new(stream),
            local_src_addr,
            allow_udp_443,
            reverse_map: Mutex::new(FakeIpReverseMap::new(initial_dst)),
            dropped_packets: AtomicU64::new(0),
        }
    }
}

impl Stream for KiteOutboundDatagram {
    type Item = ClashUdpPacket;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let mut guard = self.stream.lock().unwrap();
        match guard.poll_recv_packet(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(Some((pkt, _wire_len)))) => {
                let src_addr = self
                    .reverse_map
                    .lock()
                    .unwrap()
                    .restore_src_addr(&pkt.addr, pkt.port);
                Poll::Ready(Some(ClashUdpPacket::new(
                    pkt.payload.to_vec(),
                    src_addr,
                    self.local_src_addr.clone(),
                )))
            }
            Poll::Ready(Ok(None)) | Poll::Ready(Err(_)) => Poll::Ready(None),
        }
    }
}

impl Sink<ClashUdpPacket> for KiteOutboundDatagram {
    type Error = io::Error;

    fn poll_ready(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn start_send(self: Pin<&mut Self>, item: ClashUdpPacket) -> Result<(), Self::Error> {
        let port = item.dst_addr.port();
        if port == 0 {
            self.dropped_packets.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        if port == 443 && !self.allow_udp_443 {
            self.dropped_packets.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }

        let (target_addr, resolved_ip) = match &item.dst_addr {
            SocksAddr::Ip(sa) => {
                let ip = canonicalize_ip(sa.ip());
                let ta = match ip {
                    IpAddr::V4(v4) => TargetAddr::Ipv4(v4),
                    IpAddr::V6(v6) => TargetAddr::Ipv6(v6),
                };
                (ta, Some(ip))
            }
            SocksAddr::Domain(host, _) => {
                if let Ok(ip) = host.parse::<IpAddr>() {
                    let ip = canonicalize_ip(ip);
                    let ta = match ip {
                        IpAddr::V4(v4) => TargetAddr::Ipv4(v4),
                        IpAddr::V6(v6) => TargetAddr::Ipv6(v6),
                    };
                    (ta, Some(ip))
                } else if validate_fqdn(host) {
                    (TargetAddr::Fqdn(host.clone()), None)
                } else {
                    self.dropped_packets.fetch_add(1, Ordering::Relaxed);
                    return Ok(());
                }
            }
        };

        self.reverse_map
            .lock()
            .unwrap()
            .record_outbound(&item.dst_addr, resolved_ip);

        let kite_pkt = KiteUdpPacket {
            addr: target_addr,
            port,
            payload: Bytes::from(item.data),
        };
        let guard = self.stream.lock().unwrap();
        match guard.try_send_packet(&kite_pkt) {
            Ok(dropped) => {
                if dropped > 0 {
                    self.dropped_packets
                        .fetch_add(dropped as u64, Ordering::Relaxed);
                }
                Ok(())
            }
            Err(TransportError::UdpCodec(_)) => {
                self.dropped_packets.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(e) => Err(sink_closed(io::ErrorKind::BrokenPipe, e.to_string())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        let mut guard = self.stream.lock().unwrap();
        guard.reset(kite_core::frame::ErrCode::Refused);
        Poll::Ready(Ok(()))
    }
}

/// Zeroized 32-byte user secret wrapper stored inside `HandlerOptions`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ZeroizedSecret32(pub [u8; 32]);

/// Load persisted `PROFILE_PUSH` version for `authority_norm` from local JSON state file.
pub fn load_persisted_profile_ver(state_path: &Path, authority_norm: &str) -> u32 {
    let Ok(raw) = std::fs::read_to_string(state_path) else {
        return 0;
    };
    let Ok(map) = serde_json::from_str::<HashMap<String, u32>>(&raw) else {
        return 0;
    };
    map.get(authority_norm).copied().unwrap_or(0)
}

/// Atomically persist `PROFILE_PUSH` version for `authority_norm` into local JSON state file
/// using a unique per-write temp filename to avoid collisions (P2-8).
pub fn save_persisted_profile_ver(
    state_path: &Path,
    authority_norm: &str,
    ver: u32,
) -> io::Result<()> {
    let mut map: HashMap<String, u32> = std::fs::read_to_string(state_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let cur = map.get(authority_norm).copied().unwrap_or(0);
    if ver <= cur {
        return Ok(());
    }
    map.insert(authority_norm.to_string(), ver);

    if let Some(parent) = state_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }

    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let fname = state_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("kite_profile_state.json");
    let tmp_path = state_path.with_file_name(format!(".{fname}.{pid}.{seq}.tmp"));

    let json = serde_json::to_vec_pretty(&map).map_err(io::Error::other)?;
    std::fs::write(&tmp_path, json)?;
    if let Err(e) = std::fs::rename(&tmp_path, state_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

/// Options for the Kite v1.0 / v1.1 outbound handler.
pub struct HandlerOptions {
    pub name: String,
    pub common_opts: HandlerCommonOptions,
    pub server: String,
    pub port: u16,
    pub sni: String,
    pub authority: String,
    pub key_epoch: u8,
    pub server_public_key: [u8; 32],
    pub user_id: [u8; 8],
    pub user_secret: ZeroizedSecret32,
    pub shaping_enabled: bool,
    /// Enable Kite v1.1 (`Version = 0x02`) native UDP + 3-RTT Option B auth (default `false` -> `0x01`; P0-7).
    pub udp: bool,
    /// Allow forwarding UDP/443 (QUIC) on Kite v1.1 UDP streams (default `false`; P1-2).
    pub allow_udp_443: bool,
    /// Client TLS & HTTP/2 fingerprint profile (`Auto`/`Chrome`/`Safari`/`Rustls`).
    pub client_fingerprint: ClientFingerprint,
    /// Credential carrier (`Cookie` v1.4 default or `Authorization` legacy fallback; D5).
    pub credential_carrier: CredentialCarrier,
    /// Dynamic channel path pool (empty -> built-in pool; D4).
    pub channel_paths: Vec<String>,
    /// Cover noise GET path pool (empty -> built-in pool; D10).
    pub noise_paths: Vec<String>,
    /// Enable concurrent H2 Cover noise GET streams (D10).
    pub noise_streams_enabled: bool,
    /// Enable randomized carrier connection lifetime soft-retirement (v1.5 P1-1).
    pub conn_lifetime_enabled: bool,
    /// Enable background prewarm replenishment on recently used nodes (V1.6 P1-4).
    pub prewarm_enabled: bool,
    /// Advanced shaping parameters exposed from YAML config (v1.5 P1-5).
    pub shape_adv: ShapeAdvConfig,
    pub root_certs: RootCertStore,
    /// Optional Pure Ed25519 `(primary, backup)` public keys for `PROFILE_PUSH` (`0x9`).
    pub profile_public_keys: Option<([u8; 32], Option<[u8; 32]>)>,
    /// Optional JSON file path for persisting `persisted_ver` per `authority_norm`.
    pub profile_state_path: Option<PathBuf>,
}

/// Pool key segregating carriers by unambiguous `(connector_chain, iface, so_mark, protocol_version, is_udp_carrier)`
/// so relay/interface/mark/version routes NEVER collide AND UDP gets its own dedicated carrier (v1.3 #10).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CarrierPoolKey {
    connector_chain: Vec<String>,
    iface: Option<String>,
    so_mark: Option<String>,
    protocol_version: u8,
    is_udp_carrier: bool,
}

impl CarrierPoolKey {
    /// Returns `Some(key)` for TCP carriers when `connector` exposes a stable hop chain.
    fn from_session(
        sess: &Session,
        connector: &dyn RemoteConnector,
        protocol_version: u8,
    ) -> Option<Self> {
        Self::from_session_for_traffic(sess, connector, protocol_version, false)
    }

    /// Returns `Some(key)` segregated by traffic class (`is_udp_carrier == true` dedicates an isolated
    /// UDP carrier free of TCP bulk congestion & bufferbloat, v1.3 #10).
    fn from_session_for_traffic(
        sess: &Session,
        connector: &dyn RemoteConnector,
        protocol_version: u8,
        is_udp_carrier: bool,
    ) -> Option<Self> {
        let connector_chain = connector.stable_pool_chain()?;
        let iface = sess.iface.as_ref().map(|i| format!("{i:?}"));
        let so_mark = sess.so_mark.as_ref().map(|m| format!("{m:?}"));
        Some(Self {
            connector_chain,
            iface,
            so_mark,
            protocol_version,
            is_udp_carrier,
        })
    }
}

#[derive(Clone)]
struct PooledCarrierEntry {
    generation: u64,
    carrier: KiteClientCarrier,
}

type DialWatchResult = Option<Result<u64, String>>;

/// RAII cleanup guard removing an in-flight singleflight entry if the leader task is cancelled (F7).
struct InFlightDialGuard<'a> {
    pool: &'a KiteCarrierPool,
    key: CarrierPoolKey,
    dial_id: u64,
    tx: Option<watch::Sender<DialWatchResult>>,
}

impl<'a> InFlightDialGuard<'a> {
    fn finish(mut self, outcome: Result<u64, String>) {
        self.pool.remove_in_flight(&self.key, self.dial_id);
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(Some(outcome));
        }
    }
}

impl Drop for InFlightDialGuard<'_> {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            self.pool.remove_in_flight(&self.key, self.dial_id);
            let _ = tx.send(Some(Err("kite carrier connect cancelled".to_string())));
        }
    }
}

struct NodeFailureBackoff {
    consecutive_failures: u32,
    backoff_until: Option<Instant>,
}

impl NodeFailureBackoff {
    fn new() -> Self {
        Self {
            consecutive_failures: 0,
            backoff_until: None,
        }
    }

    fn check_backoff(&self) -> Option<Duration> {
        let until = self.backoff_until?;
        let now = Instant::now();
        if now < until {
            Some(until.saturating_duration_since(now))
        } else {
            None
        }
    }

    fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.backoff_until = None;
    }

    fn record_failure(&mut self) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.consecutive_failures >= CONSECUTIVE_FAILURE_BACKOFF_THRESHOLD {
            let exp = self
                .consecutive_failures
                .saturating_sub(CONSECUTIVE_FAILURE_BACKOFF_THRESHOLD)
                .min(5);
            let secs = (1u64 << exp).min(MAX_NODE_BACKOFF_SECS);
            self.backoff_until = Some(Instant::now() + Duration::from_secs(secs));
        }
    }
}

/// Private per-handler physical-connection pool (`KiteCarrierPool`, §1.2 P2-7, P1-13, F1, F6, F7, v1.2 C2):
/// - Segregated by unambiguous `(connector_chain, iface, so_mark, protocol_version)` (F6)
/// - Multi-carrier overflow per route key once a carrier reaches 128 active/reserved streams (F1)
/// - Automatic dead/draining slot cleanup on access + background K-4 idle reaper
/// - Per-key singleflight dial sharing BOTH success AND failure within a single 15s budget (F7)
/// - Tracks recent 64 real early envelope lengths for prewarm CHAFF sampling (§2.4)
/// - Enforces consecutive-failure exponential backoff `1s -> 2s -> ... -> 30s` (§5.4)
struct KiteCarrierPool {
    created_at: Instant,
    next_gen: AtomicU64,
    next_dial_id: AtomicU64,
    last_bulk_or_burst_ms: AtomicU64,
    slots: Mutex<HashMap<CarrierPoolKey, Vec<PooledCarrierEntry>>>,
    in_flight_dials: Mutex<HashMap<CarrierPoolKey, Vec<(u64, watch::Receiver<DialWatchResult>)>>>,
    recent_envelope_lens: Mutex<VecDeque<usize>>,
    failure_backoff: Mutex<NodeFailureBackoff>,
}

impl KiteCarrierPool {
    fn new() -> Self {
        Self {
            created_at: Instant::now(),
            next_gen: AtomicU64::new(1),
            next_dial_id: AtomicU64::new(1),
            last_bulk_or_burst_ms: AtomicU64::new(0),
            slots: Mutex::new(HashMap::new()),
            in_flight_dials: Mutex::new(HashMap::new()),
            recent_envelope_lens: Mutex::new(VecDeque::with_capacity(RECENT_ENVELOPE_SAMPLE_CAP)),
            failure_backoff: Mutex::new(NodeFailureBackoff::new()),
        }
    }

    fn record_bulk_or_burst(&self) {
        let elapsed_ms = self.created_at.elapsed().as_millis().max(1) as u64;
        self.last_bulk_or_burst_ms.store(elapsed_ms, Ordering::Relaxed);
    }

    fn desired_warm_carriers(&self) -> usize {
        let last_ms = self.last_bulk_or_burst_ms.load(Ordering::Relaxed);
        if last_ms == 0 {
            return 1;
        }
        let now_ms = self.created_at.elapsed().as_millis() as u64;
        if now_ms.saturating_sub(last_ms) < 900_000 {
            MAX_SOFT_PARALLEL_CARRIERS
        } else {
            1
        }
    }

    fn remove_in_flight(&self, key: &CarrierPoolKey, dial_id: u64) {
        let mut map = self.in_flight_dials.lock().unwrap();
        if let Some(list) = map.get_mut(key) {
            list.retain(|(id, _)| *id != dial_id);
            if list.is_empty() {
                map.remove(key);
            }
        }
    }

    fn live_carrier_count(&self, key: &CarrierPoolKey) -> usize {
        let mut guard = self.slots.lock().unwrap();
        self.purge_dead_slots(&mut guard);
        guard.get(key).map(|v| v.len()).unwrap_or(0)
    }

    fn live_and_inflight_count(&self, key: &CarrierPoolKey) -> usize {
        let live = self.live_carrier_count(key);
        let inflight = self
            .in_flight_dials
            .lock()
            .unwrap()
            .get(key)
            .map(|v| v.len())
            .unwrap_or(0);
        live + inflight
    }

    /// Reserve a non-blocking background scale-out dial slot when an active node has `>= 2`
    /// concurrent streams or active bulk traffic and `< MAX_SOFT_PARALLEL_CARRIERS` (4) carriers.
    /// Keeps 30-concurrent interactive requests 100% off cold-dial blocking while ensuring
    /// 8-concurrent bulk transfers always fan out across 4 physical TCP connections!
    fn try_begin_background_scale_out(
        &self,
        key: &CarrierPoolKey,
    ) -> Option<(u64, watch::Sender<DialWatchResult>)> {
        let mut in_flight = self.in_flight_dials.lock().unwrap();
        let live = self.live_carrier_count(key);
        let inflight_len = in_flight.get(key).map(|v| v.len()).unwrap_or(0);
        if live + inflight_len >= MAX_SOFT_PARALLEL_CARRIERS {
            return None;
        }
        let (tx, rx) = watch::channel(None);
        let dial_id = self.next_dial_id.fetch_add(1, Ordering::AcqRel);
        in_flight.entry(key.clone()).or_default().push((dial_id, rx));
        Some((dial_id, tx))
    }

    fn finish_background_scale_out(&self, key: &CarrierPoolKey, dial_id: u64) {
        let mut in_flight = self.in_flight_dials.lock().unwrap();
        if let Some(list) = in_flight.get_mut(key) {
            list.retain(|(id, _)| *id != dial_id);
            if list.is_empty() {
                in_flight.remove(key);
            }
        }
    }

    fn record_envelope_len(&self, len: usize) {
        let mut q = self.recent_envelope_lens.lock().unwrap();
        if q.len() >= RECENT_ENVELOPE_SAMPLE_CAP {
            q.pop_front();
        }
        q.push_back(len);
    }

    /// Sample prewarm `CHAFF_NOISE` payload length from recent 64 real early envelopes, or `U[128, 1400]` (§2.4).
    fn sample_prewarm_chaff_len(&self) -> usize {
        use rand::RngExt;
        let mut rng = rand::rng();
        let q = self.recent_envelope_lens.lock().unwrap();
        if q.is_empty() {
            rng.random_range(128..=1400)
        } else {
            let idx = rng.random_range(0..q.len());
            q[idx].saturating_sub(BASE_HEADER_LEN).clamp(64, 4096)
        }
    }

    fn check_node_backoff(&self) -> io::Result<()> {
        if let Some(rem) = self.failure_backoff.lock().unwrap().check_backoff() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!(
                    "kite node dial backoff active ({}ms remaining after consecutive failures)",
                    rem.as_millis()
                ),
            ));
        }
        Ok(())
    }

    fn record_dial_success(&self) {
        self.failure_backoff.lock().unwrap().record_success();
    }

    fn record_dial_failure(&self) {
        self.failure_backoff.lock().unwrap().record_failure();
    }

    fn purge_dead_slots(&self, guard: &mut HashMap<CarrierPoolKey, Vec<PooledCarrierEntry>>) {
        let keep_idle_target = self.desired_warm_carriers();
        guard.retain(|_, list| {
            list.retain(|entry| {
                !entry.carrier.is_closed()
                    && entry.carrier.drain_deadline().is_none()
                    && !entry.carrier.is_retiring()
            });
            // Keep up to `keep_idle_target` healthy idle carriers, preferring BBR-warmed carriers
            // (already past slow-start) and newer generations among equals.
            if list.len() > keep_idle_target {
                let mut idle_candidates: Vec<(bool, u64)> = list
                    .iter()
                    .filter(|entry| {
                        entry.carrier.active_and_reserved_streams() == 0
                            && entry.carrier.last_activity().elapsed() >= IDLE_CARRIER_REAP_AFTER
                    })
                    .map(|entry| (entry.carrier.is_bbr_warmed(), entry.generation))
                    .collect();
                if idle_candidates.len() > keep_idle_target {
                    idle_candidates.sort_unstable_by(|a, b| b.cmp(a));
                    let keep_set: std::collections::HashSet<u64> = idle_candidates
                        .into_iter()
                        .take(keep_idle_target)
                        .map(|(_, g)| g)
                        .collect();
                    list.retain(|entry| {
                        let is_stale_idle = entry.carrier.active_and_reserved_streams() == 0
                            && entry.carrier.last_activity().elapsed() >= IDLE_CARRIER_REAP_AFTER;
                        if is_stale_idle && !keep_set.contains(&entry.generation) {
                            entry.carrier.close_idle();
                            false
                        } else {
                            true
                        }
                    });
                }
            }
            !list.is_empty()
        });
    }

    /// Atomically pick the least-loaded healthy carrier for `key` and reserve 1 stream slot (F1, P0-4, V1.7 P1-10).
    /// - Interactive requests (`!min_bulk`) ALWAYS reuse warm carriers immediately (1 RTT, eliminating
    ///   30-concurrent cold-dial stalls!).
    /// - Active bulk flows (`min_bulk && min_load >= 1`) scale out up to `MAX_SOFT_PARALLEL_CARRIERS` (4)
    ///   so 8-concurrent bulk transfers spread evenly across 4 physical TCP connections!
    fn try_acquire_slot(
        &self,
        key: &CarrierPoolKey,
        max_per_carrier: usize,
    ) -> Option<(PooledCarrierEntry, StreamSlotReservation)> {
        self.try_acquire_slot_skipping(key, max_per_carrier, &[])
    }

    fn try_acquire_slot_skipping(
        &self,
        key: &CarrierPoolKey,
        max_per_carrier: usize,
        skip_gens: &[u64],
    ) -> Option<(PooledCarrierEntry, StreamSlotReservation)> {
        let mut guard = self.slots.lock().unwrap();
        self.purge_dead_slots(&mut guard);
        let list = guard.get(key)?;
        if list.is_empty() {
            return None;
        }

        let mut indices: Vec<(usize, bool, usize, bool, bool, u64)> = list
            .iter()
            .enumerate()
            .filter(|(_, e)| !skip_gens.contains(&e.generation))
            .map(|(i, e)| {
                (
                    i,
                    e.carrier.is_tcp_degraded(),
                    e.carrier.active_and_reserved_streams(),
                    e.carrier.is_bulk_active(),
                    e.carrier.is_bbr_warmed(),
                    e.generation,
                )
            })
            .collect();
        if indices.is_empty() {
            return None;
        }
        // Prefer healthy, non-bulk, lowest-load, already BBR-warmed carriers, oldest generation
        // first, so idle d1/u1 reuse a proven warm carrier instead of a cold cwnd=10 prewarmed
        // one, while d8/u8 still spread across all carriers. Do NOT rank by local pacing rate:
        // a young carrier still in BBR STARTUP reports a 2.89x-inflated pacing rate and would
        // outrank a settled PROBE_BW carrier, making single-stream uploads overshoot.
        indices.sort_by_key(|&(_, degraded, load, bulk, warmed, generation)| {
            (degraded, bulk, load, !warmed, generation)
        });

        let (_, _, min_load, min_bulk, _, _) = indices[0];
        if min_bulk || min_load >= 1 {
            self.record_bulk_or_burst();
        }
        let should_scale_out =
            list.len() < MAX_SOFT_PARALLEL_CARRIERS && min_load >= 1 && min_bulk;
        if should_scale_out {
            return None;
        }

        for (idx, _, _, _, _, _) in indices {
            let entry = &list[idx];
            if let Some(res) = entry.carrier.try_reserve_stream_slot(max_per_carrier) {
                return Some((entry.clone(), res));
            }
        }
        None
    }

    /// Atomically pick the least-loaded healthy carrier for `key` and reserve 1 UDP stream slot
    /// enforcing BOTH `max_total` (`128`) AND `max_udp` (`32`) per carrier (v1.1 P0-5).
    fn try_acquire_udp_slot(
        &self,
        key: &CarrierPoolKey,
        max_total: usize,
        max_udp: usize,
    ) -> Option<(PooledCarrierEntry, StreamSlotReservation)> {
        self.try_acquire_udp_slot_skipping(key, max_total, max_udp, &[])
    }

    fn try_acquire_udp_slot_skipping(
        &self,
        key: &CarrierPoolKey,
        max_total: usize,
        max_udp: usize,
        skip_gens: &[u64],
    ) -> Option<(PooledCarrierEntry, StreamSlotReservation)> {
        let mut guard = self.slots.lock().unwrap();
        self.purge_dead_slots(&mut guard);
        let list = guard.get(key)?;
        if list.is_empty() {
            return None;
        }
        let mut indices: Vec<(usize, usize)> = list
            .iter()
            .enumerate()
            .filter(|(_, e)| !skip_gens.contains(&e.generation))
            .map(|(i, e)| (i, e.carrier.active_and_reserved_udp_streams()))
            .collect();
        indices.sort_by_key(|&(_, load)| load);
        for (idx, _) in indices {
            let entry = &list[idx];
            if let Some(res) = entry
                .carrier
                .try_reserve_udp_stream_slot(max_total, max_udp)
            {
                return Some((entry.clone(), res));
            }
        }
        None
    }

    /// Acquire a UDP stream slot enforcing `max_total = 128` and `max_udp = 32` per carrier,
    /// cleanly overflowing to a fresh carrier via singleflight when existing carriers hit 32 UDP streams!
    async fn acquire_udp_slot_with_dialer<F, Fut>(
        &self,
        key: &CarrierPoolKey,
        max_total: usize,
        max_udp: usize,
        total_timeout: Duration,
        dial_fn: F,
    ) -> io::Result<(PooledCarrierEntry, StreamSlotReservation)>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = io::Result<KiteClientCarrier>>,
    {
        let deadline = TokioInstant::now() + total_timeout;

        loop {
            if let Some(pair) = self.try_acquire_udp_slot(key, max_total, max_udp) {
                return Ok(pair);
            }

            enum Role<'a> {
                Leader(InFlightDialGuard<'a>),
                Waiter(watch::Receiver<DialWatchResult>),
                Acquired(PooledCarrierEntry, StreamSlotReservation),
            }

            let role = {
                let mut in_flight = self.in_flight_dials.lock().unwrap();
                if let Some((entry, res)) = self.try_acquire_udp_slot(key, max_total, max_udp) {
                    Role::Acquired(entry, res)
                } else if let Some(rx) = in_flight.get(key).and_then(|v| v.first()).map(|(_, r)| r) {
                    Role::Waiter(rx.clone())
                } else {
                    let (tx, rx) = watch::channel(None);
                    let dial_id = self.next_dial_id.fetch_add(1, Ordering::AcqRel);
                    in_flight.entry(key.clone()).or_default().push((dial_id, rx));
                    Role::Leader(InFlightDialGuard {
                        pool: self,
                        key: key.clone(),
                        dial_id,
                        tx: Some(tx),
                    })
                }
            };

            match role {
                Role::Acquired(entry, res) => return Ok((entry, res)),
                Role::Waiter(mut rx) => {
                    let wait_res = timeout_at(deadline, rx.wait_for(|v| v.is_some())).await;
                    match wait_res {
                        Err(_) => {
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "kite carrier connect timed out (15s)",
                            ));
                        }
                        Ok(Err(_)) => continue,
                        Ok(Ok(guard)) => match guard.as_ref() {
                            Some(Ok(_)) => continue,
                            Some(Err(msg)) => return Err(io::Error::other(msg.clone())),
                            None => continue,
                        },
                    }
                }
                Role::Leader(dial_guard) => {
                    let dial_res = match timeout_at(deadline, dial_fn()).await {
                        Ok(r) => r,
                        Err(_) => Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "kite carrier connect timed out (15s)",
                        )),
                    };
                    match dial_res {
                        Ok(carrier) => {
                            let res = carrier.try_reserve_udp_stream_slot(max_total, max_udp);
                            let entry = self.install(key.clone(), carrier);
                            dial_guard.finish(Ok(entry.generation));
                            if let Some(res) = res {
                                return Ok((entry, res));
                            }
                            self.invalidate_if_gen(key, entry.generation);
                            continue;
                        }
                        Err(e) => {
                            let msg = e.to_string();
                            dial_guard.finish(Err(msg));
                            return Err(e);
                        }
                    }
                }
            }
        }
    }

    /// Reap excess idle zero-stream carriers across all pool keys (v1.1 K-4).
    fn reap_idle(&self) {
        let mut guard = self.slots.lock().unwrap();
        self.purge_dead_slots(&mut guard);
    }

    fn install(&self, key: CarrierPoolKey, carrier: KiteClientCarrier) -> PooledCarrierEntry {
        let generation = self.next_gen.fetch_add(1, Ordering::AcqRel);
        let entry = PooledCarrierEntry {
            generation,
            carrier,
        };
        let mut guard = self.slots.lock().unwrap();
        self.purge_dead_slots(&mut guard);
        guard.entry(key).or_default().push(entry.clone());
        entry
    }

    /// CAS invalidation: only removes the carrier matching `expected_gen` from `key` (P1-13, F1).
    fn invalidate_if_gen(&self, key: &CarrierPoolKey, expected_gen: u64) {
        let mut guard = self.slots.lock().unwrap();
        if let Some(list) = guard.get_mut(key) {
            list.retain(|e| e.generation != expected_gen);
        }
        self.purge_dead_slots(&mut guard);
    }

    /// Acquire a carrier stream slot for `key`, coalescing concurrent dials via singleflight
    /// (sharing both success and failure within `total_timeout`) and overflowing to additional
    /// carriers once existing carriers reach `max_per_carrier` streams (F1, F7).
    async fn acquire_slot_with_dialer<F, Fut>(
        &self,
        key: &CarrierPoolKey,
        max_per_carrier: usize,
        total_timeout: Duration,
        dial_fn: F,
    ) -> io::Result<(PooledCarrierEntry, StreamSlotReservation)>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = io::Result<KiteClientCarrier>>,
    {
        let deadline = TokioInstant::now() + total_timeout;

        loop {
            if let Some(pair) = self.try_acquire_slot(key, max_per_carrier) {
                return Ok(pair);
            }

            // Decide leader vs waiter atomically under in_flight_dials lock
            enum Role<'a> {
                Leader(InFlightDialGuard<'a>),
                Waiter(watch::Receiver<DialWatchResult>),
                Acquired(PooledCarrierEntry, StreamSlotReservation),
            }

            let role = {
                let mut in_flight = self.in_flight_dials.lock().unwrap();
                // Double-check pool under lock so a just-finished leader is never missed
                if let Some((entry, res)) = self.try_acquire_slot(key, max_per_carrier) {
                    Role::Acquired(entry, res)
                } else if let Some(rx) = in_flight.get(key).and_then(|v| v.first()).map(|(_, r)| r) {
                    Role::Waiter(rx.clone())
                } else {
                    let (tx, rx) = watch::channel(None);
                    let dial_id = self.next_dial_id.fetch_add(1, Ordering::AcqRel);
                    in_flight.entry(key.clone()).or_default().push((dial_id, rx));
                    Role::Leader(InFlightDialGuard {
                        pool: self,
                        key: key.clone(),
                        dial_id,
                        tx: Some(tx),
                    })
                }
            };

            match role {
                Role::Acquired(entry, res) => return Ok((entry, res)),
                Role::Waiter(mut rx) => {
                    let wait_res = timeout_at(deadline, rx.wait_for(|v| v.is_some())).await;
                    match wait_res {
                        Err(_) => {
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "kite carrier connect timed out (15s)",
                            ));
                        }
                        Ok(Err(_)) => {
                            // Leader dropped unexpectedly; retry within remaining budget
                            continue;
                        }
                        Ok(Ok(guard)) => match guard.as_ref() {
                            Some(Ok(_gen)) => {
                                // Leader installed a healthy carrier; loop to claim a slot
                                // (or overflow to another carrier if waiters already filled 128!)
                                continue;
                            }
                            Some(Err(msg)) => {
                                // F7: Share leader's connect failure immediately without cascading re-dials!
                                return Err(io::Error::other(msg.clone()));
                            }
                            None => continue,
                        },
                    }
                }
                Role::Leader(dial_guard) => {
                    let dial_res = match timeout_at(deadline, dial_fn()).await {
                        Ok(r) => r,
                        Err(_) => Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "kite carrier connect timed out (15s)",
                        )),
                    };

                    match dial_res {
                        Ok(carrier) => {
                            let res = carrier.try_reserve_stream_slot(max_per_carrier);
                            let entry = self.install(key.clone(), carrier);
                            dial_guard.finish(Ok(entry.generation));
                            if let Some(res) = res {
                                return Ok((entry, res));
                            }
                            // Carrier closed immediately after handshake; retry if budget remains
                            self.invalidate_if_gen(key, entry.generation);
                            continue;
                        }
                        Err(e) => {
                            let msg = e.to_string();
                            dial_guard.finish(Err(msg));
                            return Err(e);
                        }
                    }
                }
            }
        }
    }
    /// C2 (§5.1): Singleflight v1.2 `0x03` 3-RTT dial with `FirstFrameIntent`:
    /// - If a warm carrier already exists in pool -> opens a normal stream with `BUNDLE_OPEN` (1 RTT!).
    /// - If NO carrier exists and we become the singleflight **leader** -> consumes `FirstFrameIntent`
    ///   into `EarlyEnvelope` (3 RTT!), installs carrier on 200+ETag, and returns stream 1!
    /// - If we become a singleflight **follower** -> waits for leader's carrier to become ACTIVE, then
    ///   opens a normal `STREAM_OPEN(+BUNDLE_OPEN)` on it!
    /// - On `EarlyEnvelopeMayHaveBeenDelivered` -> NEVER retries, NEVER downgrades, returns `ConnectionAborted`!
    async fn acquire_or_dial_v3_with_intent<F, Fut>(
        &self,
        key: &CarrierPoolKey,
        intent: FirstFrameIntent,
        total_timeout: Duration,
        dial_leader_fn: F,
    ) -> io::Result<KiteStream>
    where
        F: FnOnce(FirstFrameIntent) -> Fut,
        Fut: Future<Output = Result<(KiteClientCarrier, Option<KiteStream>), TransportError>>,
    {
        self.check_node_backoff()?;
        let deadline = TokioInstant::now() + total_timeout;
        let is_udp = intent.is_udp;
        let mut dial_leader_opt = Some(dial_leader_fn);
        let mut skip_gens: Vec<u64> = Vec::new();

        loop {
            // Fast path: warm carrier already exists in pool
            let warm = if is_udp {
                self.try_acquire_udp_slot_skipping(
                    key,
                    DEFAULT_MAX_ACTIVE_STREAMS_PER_CARRIER,
                    MAX_ACTIVE_UDP_STREAMS_PER_CARRIER,
                    &skip_gens,
                )
            } else {
                self.try_acquire_slot_skipping(
                    key,
                    DEFAULT_MAX_ACTIVE_STREAMS_PER_CARRIER,
                    &skip_gens,
                )
            };
            if let Some((entry, res)) = warm {
                let open_res = entry
                    .carrier
                    .open_stream_with_kind_and_reservation(
                        res,
                        intent.addr.clone(),
                        intent.port,
                        intent.initial.clone(),
                        is_udp,
                    )
                    .await;
                match open_res {
                    Ok(s) => return Ok(s),
                    Err(TransportError::CarrierClosed) => {
                        self.invalidate_if_gen(key, entry.generation);
                        continue;
                    }
                    Err(TransportError::AdmissionRejected) => {
                        // V1.6.1 P1-4: Carrier pending-open queue full -> skip it and expand to
                        // an overflow carrier instead of failing the request with 502!
                        skip_gens.push(entry.generation);
                        continue;
                    }
                    Err(e) => return Err(io::Error::other(format!("kite open_stream failed: {e}"))),
                }
            }

            enum Role<'a> {
                Leader(InFlightDialGuard<'a>),
                Waiter(watch::Receiver<DialWatchResult>),
                RetryWarm,
            }

            let role = {
                let mut in_flight = self.in_flight_dials.lock().unwrap();
                let still_warm = if is_udp {
                    self.try_acquire_udp_slot_skipping(
                        key,
                        DEFAULT_MAX_ACTIVE_STREAMS_PER_CARRIER,
                        MAX_ACTIVE_UDP_STREAMS_PER_CARRIER,
                        &skip_gens,
                    )
                    .is_some()
                } else {
                    self.try_acquire_slot_skipping(
                        key,
                        DEFAULT_MAX_ACTIVE_STREAMS_PER_CARRIER,
                        &skip_gens,
                    )
                    .is_some()
                };
                if still_warm {
                    Role::RetryWarm
                } else {
                    let in_flight_len = in_flight.get(key).map(|v| v.len()).unwrap_or(0);
                    let live_len = self.live_carrier_count(key);
                    let under_hard_cap = (live_len + in_flight_len) < MAX_HARD_OVERFLOW_CARRIERS;
                    // v1.5 P2-1 + V1.6.1 P1-4 + V1.8 P2: Cold-start 4-way parallel fan-out, AND
                    // bounded overflow up to MAX_HARD_OVERFLOW_CARRIERS (16) when saturated!
                    let allow_parallel_cold_leader = !is_udp
                        && dial_leader_opt.is_some()
                        && (live_len + in_flight_len) < MAX_SOFT_PARALLEL_CARRIERS;
                    if allow_parallel_cold_leader
                        || (under_hard_cap && in_flight_len == 0 && dial_leader_opt.is_some())
                    {
                        let (tx, rx) = watch::channel(None);
                        let dial_id = self.next_dial_id.fetch_add(1, Ordering::AcqRel);
                        in_flight.entry(key.clone()).or_default().push((dial_id, rx));
                        Role::Leader(InFlightDialGuard {
                            pool: self,
                            key: key.clone(),
                            dial_id,
                            tx: Some(tx),
                        })
                    } else if let Some(list) = in_flight.get(key)
                        && !list.is_empty()
                    {
                        // Spread waking waiters round-robin across parallel in-flight leaders
                        // instead of all piling onto the first finishing carrier!
                        let rr = (self.next_dial_id.fetch_add(1, Ordering::Relaxed) as usize)
                            % list.len();
                        Role::Waiter(list[rr].1.clone())
                    } else {
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            "kite v3 early intent already consumed (never replayed)",
                        ));
                    }
                }
            };

            match role {
                Role::RetryWarm => continue,
                Role::Waiter(mut rx) => {
                    let wait_res = timeout_at(deadline, rx.wait_for(|v| v.is_some())).await;
                    match wait_res {
                        Err(_) => {
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "kite carrier connect timed out (15s)",
                            ));
                        }
                        Ok(Err(_)) => continue,
                        Ok(Ok(guard)) => match guard.as_ref() {
                            Some(Ok(_)) => continue,
                            Some(Err(msg)) => return Err(io::Error::other(msg.clone())),
                            None => continue,
                        },
                    }
                }
                Role::Leader(dial_guard) => {
                    let env_approx = BASE_HEADER_LEN + intent.initial.len() + 32;
                    let dial_fn = dial_leader_opt.take().unwrap();
                    let dial_res = match timeout_at(deadline, dial_fn(intent)).await {
                        Ok(r) => r,
                        Err(_) => Err(TransportError::EarlyEnvelopeMayHaveBeenDelivered(
                            "carrier connect timed out (15s)".into(),
                        )),
                    };

                    match dial_res {
                        Ok((carrier, Some(stream_1))) => {
                            self.record_envelope_len(env_approx);
                            self.record_dial_success();
                            let entry = self.install(key.clone(), carrier);
                            dial_guard.finish(Ok(entry.generation));
                            return Ok(stream_1);
                        }
                        Ok((carrier, None)) => {
                            self.record_dial_success();
                            let entry = self.install(key.clone(), carrier);
                            dial_guard.finish(Ok(entry.generation));
                            return Err(io::Error::other(
                                "kite v3 leader returned no early stream",
                            ));
                        }
                        Err(TransportError::EarlyEnvelopeMayHaveBeenDelivered(reason)) => {
                            // §5.4: NEVER retry, NEVER downgrade, NEVER replay!
                            self.record_dial_failure();
                            let msg = format!(
                                "kite v3 early envelope failed (may have been delivered): {reason}"
                            );
                            dial_guard.finish(Err(msg.clone()));
                            return Err(io::Error::new(io::ErrorKind::ConnectionAborted, msg));
                        }
                        Err(e) => {
                            self.record_dial_failure();
                            let msg = format!("kite v3 carrier connect failed: {e}");
                            dial_guard.finish(Err(msg.clone()));
                            return Err(io::Error::other(msg));
                        }
                    }
                }
            }
        }
    }
}

/// Owned `'static` context allowing `LazyKiteStream` / `LazyKiteOutboundDatagram` to perform
/// true 3-RTT lazy dial on first write (or 50ms fallback) (C2 / §5.1).
struct LazyDialContext {
    server: String,
    port: u16,
    sni: String,
    authority: String,
    key_epoch: u8,
    server_public_key: [u8; 32],
    user_id: [u8; 8],
    user_secret: ZeroizedSecret32,
    shaping_enabled: bool,
    client_fingerprint: ClientFingerprint,
    credential_carrier: CredentialCarrier,
    channel_paths: Vec<String>,
    noise_paths: Vec<String>,
    noise_streams_enabled: bool,
    conn_lifetime_enabled: bool,
    shape_adv: ShapeAdvConfig,
    tls_config: Arc<rustls::ClientConfig>,
    profile_ctx: Option<ProfileVerifyContext>,
    profile_cb: Option<ProfileAppliedCallback>,
    pool: Arc<KiteCarrierPool>,
    pool_key: Option<CarrierPoolKey>,
    connector: Arc<dyn RemoteConnector>,
    resolver: ThreadSafeDNSResolver,
    iface: Option<crate::app::net::OutboundInterface>,
    so_mark: Option<crate::app::net::SocketMark>,
    target_addr: TargetAddr,
    target_port: u16,
    is_udp: bool,
}

impl LazyDialContext {
    /// Maximum initial payload bytes that fit inside one `EarlyPlaintext` (`<= 16,357 B`, §2.2).
    fn max_early_initial_len(&self) -> usize {
        let empty_open = kite_core::frame::StreamOpenPayload {
            addr: self.target_addr.clone(),
            port: self.target_port,
            initial_payload: Bytes::new(),
        };
        let overhead = BASE_HEADER_LEN
            + encode_stream_open_payload(&empty_open)
                .map(|b| b.len())
                .unwrap_or(260);
        EARLY_PLAINTEXT_MAX.saturating_sub(overhead)
    }

    async fn execute_dial(self, initial: Bytes) -> io::Result<(KiteStream, usize)> {
        let initial_len = initial.len();
        let intent = FirstFrameIntent {
            addr: self.target_addr.clone(),
            port: self.target_port,
            is_udp: self.is_udp,
            initial,
        };

        let dial_one = |it: FirstFrameIntent| {
            let server = self.server.clone();
            let port = self.port;
            let sni = self.sni.clone();
            let authority = self.authority.clone();
            let key_epoch = self.key_epoch;
            let server_public_key = self.server_public_key;
            let user_id = self.user_id;
            let user_secret = self.user_secret.clone();
            let shaping_enabled = self.shaping_enabled;
            let client_fingerprint = self.client_fingerprint;
            let credential_carrier = self.credential_carrier;
            let channel_paths = self.channel_paths.clone();
            let noise_paths = self.noise_paths.clone();
            let noise_streams_enabled = self.noise_streams_enabled;
            let conn_lifetime_enabled = self.conn_lifetime_enabled;
            let shape_adv = self.shape_adv.clone();
            let tls_config = Arc::clone(&self.tls_config);
            let profile_ctx = self.profile_ctx.clone();
            let profile_cb = self.profile_cb.clone();
            let connector = Arc::clone(&self.connector);
            let resolver = self.resolver.clone();
            let iface = self.iface.clone();
            let so_mark = self.so_mark;

            async move {
                let mut raw_tcp = connector
                    .connect_stream(resolver, server.as_str(), port, iface.as_ref(), so_mark)
                    .await
                    .map_err(TransportError::Io)?;
                let connect_opts = KiteConnectOptions {
                    protocol_version: PROTOCOL_VERSION_V1_2,
                    one_step_auth: true,
                    fingerprint: client_fingerprint,
                    on_profile_applied: profile_cb,
                    credential_carrier,
                    channel_paths,
                    noise_paths,
                    noise_streams_enabled,
                    conn_lifetime_enabled,
                    shape_adv,
                    lowat_ctrl: ack_prime_ctrl(&mut raw_tcp),
                    ..KiteConnectOptions::v1_4()
                };
                KiteClientCarrier::connect_over_stream_v3_with_intent(
                    raw_tcp,
                    KiteClientConfig {
                        server_addr: format!("{server}:{port}"),
                        server_name: sni,
                        authority,
                        key_epoch,
                        server_static_pub: server_public_key,
                        user_id,
                        user_secret: user_secret.0,
                        tls_config,
                        manifest: TierManifest::v1_4_continuous(),
                        shaping_enabled,
                        profile_ctx,
                    },
                    connect_opts,
                    Some(it),
                    None,
                )
                .await
            }
        };

        if let Some(ref key) = self.pool_key {
            let stream = self
                .pool
                .acquire_or_dial_v3_with_intent(key, intent, CARRIER_CONNECT_TIMEOUT, dial_one)
                .await?;
            Ok((stream, initial_len))
        } else {
            self.pool.check_node_backoff()?;
            let res = timeout(CARRIER_CONNECT_TIMEOUT, dial_one(intent))
                .await
                .map_err(|_| {
                    self.pool.record_dial_failure();
                    io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "kite v3 early envelope timed out (may have been delivered)",
                    )
                })?;
            match res {
                Ok((_, Some(stream_1))) => {
                    self.pool.record_dial_success();
                    Ok((stream_1, initial_len))
                }
                Ok((_, None)) => Err(io::Error::other("kite v3 unpooled dial returned no stream")),
                Err(TransportError::EarlyEnvelopeMayHaveBeenDelivered(reason)) => {
                    self.pool.record_dial_failure();
                    Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        format!(
                            "kite v3 early envelope failed (may have been delivered): {reason}"
                        ),
                    ))
                }
                Err(e) => {
                    self.pool.record_dial_failure();
                    Err(io::Error::other(format!("kite v3 dial failed: {e}")))
                }
            }
        }
    }
}

type LazyDialFuture = Pin<Box<dyn Future<Output = io::Result<(KiteStream, usize)>> + Send>>;

enum LazyStreamState {
    Pending {
        ctx: Option<Box<LazyDialContext>>,
        fallback_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    },
    Dialing {
        fut: LazyDialFuture,
        triggered_by_write: bool,
    },
    Ready {
        stream: KiteStream,
        /// v1.3 P0 #2: If `poll_read`/`poll_flush`/`poll_shutdown` drove a write-triggered dial to
        /// `Ready`, retain `early_written` here so the next `poll_write` returns `Ok(early_written)`
        /// immediately instead of transmitting the first packet a second time!
        pending_early_ack: Option<usize>,
    },
    Failed(io::ErrorKind, String),
}

/// Kite v1.2/v1.3 (`Version = 0x03`) lazy-dial TCP stream (C2 / §5.1 / v1.3 P0 #2):
/// - First `poll_write` immediately captures up to `EarlyPlaintext` bytes into `FirstFrameIntent`
///   and dials in true 3 RTT!
/// - Preserves `pending_early_ack` if `poll_read` advances a write-triggered dial to `Ready` first
///   (0 duplicate first-packet writes!).
/// - Server-speaks-first protocols hitting `poll_read` wait at most 50ms before triggering empty-OPEN dial.
/// - Never downgrades or replays sealed bytes on failure (`ConnectionAborted`).
pub struct LazyKiteStream(Mutex<LazyStreamState>);

impl LazyKiteStream {
    fn new(ctx: LazyDialContext) -> Self {
        Self(Mutex::new(LazyStreamState::Pending {
            ctx: Some(Box::new(ctx)),
            fallback_sleep: None,
        }))
    }
}

impl AsyncRead for LazyKiteStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let state = self.0.get_mut().expect("lazy kite stream mutex poisoned");
        loop {
            match state {
                LazyStreamState::Ready { stream, .. } => return Pin::new(stream).poll_read(cx, buf),
                LazyStreamState::Failed(kind, msg) => {
                    return Poll::Ready(Err(io::Error::new(*kind, msg.clone())));
                }
                LazyStreamState::Pending {
                    ctx,
                    fallback_sleep,
                } => {
                    let sleep = fallback_sleep.get_or_insert_with(|| {
                        Box::pin(tokio::time::sleep(LAZY_DIAL_FALLBACK_TIMEOUT))
                    });
                    match sleep.as_mut().poll(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(()) => {
                            let dial_ctx = ctx.take().expect("lazy dial ctx present");
                            let fut = Box::pin(dial_ctx.execute_dial(Bytes::new()));
                            *state = LazyStreamState::Dialing {
                                fut,
                                triggered_by_write: false,
                            };
                        }
                    }
                }
                LazyStreamState::Dialing {
                    fut,
                    triggered_by_write,
                } => match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok((stream, early_written))) => {
                        let pending_early_ack = if *triggered_by_write {
                            Some(early_written)
                        } else {
                            None
                        };
                        *state = LazyStreamState::Ready {
                            stream,
                            pending_early_ack,
                        };
                    }
                    Poll::Ready(Err(e)) => {
                        let kind = e.kind();
                        let msg = e.to_string();
                        *state = LazyStreamState::Failed(kind, msg);
                    }
                },
            }
        }
    }
}

impl AsyncWrite for LazyKiteStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let state = self.0.get_mut().expect("lazy kite stream mutex poisoned");
        loop {
            match state {
                LazyStreamState::Ready {
                    stream,
                    pending_early_ack,
                } => {
                    if let Some(ack) = pending_early_ack.take() {
                        return Poll::Ready(Ok(ack.min(buf.len())));
                    }
                    return Pin::new(stream).poll_write(cx, buf);
                }
                LazyStreamState::Failed(kind, msg) => {
                    return Poll::Ready(Err(io::Error::new(*kind, msg.clone())));
                }
                LazyStreamState::Pending { ctx, .. } => {
                    let dial_ctx = ctx.take().expect("lazy dial ctx present");
                    let max_fit = dial_ctx.max_early_initial_len();
                    let take = buf.len().min(max_fit);
                    let initial = Bytes::copy_from_slice(&buf[..take]);
                    let fut = Box::pin(dial_ctx.execute_dial(initial));
                    *state = LazyStreamState::Dialing {
                        fut,
                        triggered_by_write: true,
                    };
                }
                LazyStreamState::Dialing {
                    fut,
                    triggered_by_write,
                } => match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok((stream, early_written))) => {
                        let by_write = *triggered_by_write;
                        *state = LazyStreamState::Ready {
                            stream,
                            pending_early_ack: None,
                        };
                        if by_write {
                            return Poll::Ready(Ok(early_written.min(buf.len())));
                        }
                        // Was triggered by 50ms read fallback (empty OPEN): now write `buf` to Ready stream!
                    }
                    Poll::Ready(Err(e)) => {
                        let kind = e.kind();
                        let msg = e.to_string();
                        *state = LazyStreamState::Failed(kind, msg);
                    }
                },
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let state = self.0.get_mut().expect("lazy kite stream mutex poisoned");
        loop {
            match state {
                LazyStreamState::Ready { stream, .. } => return Pin::new(stream).poll_flush(cx),
                LazyStreamState::Failed(kind, msg) => {
                    return Poll::Ready(Err(io::Error::new(*kind, msg.clone())));
                }
                LazyStreamState::Pending { ctx, .. } => {
                    let dial_ctx = ctx.take().expect("lazy dial ctx present");
                    let fut = Box::pin(dial_ctx.execute_dial(Bytes::new()));
                    *state = LazyStreamState::Dialing {
                        fut,
                        triggered_by_write: false,
                    };
                }
                LazyStreamState::Dialing {
                    fut,
                    triggered_by_write,
                } => match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok((stream, early_written))) => {
                        let pending_early_ack = if *triggered_by_write {
                            Some(early_written)
                        } else {
                            None
                        };
                        *state = LazyStreamState::Ready {
                            stream,
                            pending_early_ack,
                        };
                    }
                    Poll::Ready(Err(e)) => {
                        let kind = e.kind();
                        let msg = e.to_string();
                        *state = LazyStreamState::Failed(kind, msg);
                    }
                },
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let state = self.0.get_mut().expect("lazy kite stream mutex poisoned");
        loop {
            match state {
                LazyStreamState::Ready { stream, .. } => return Pin::new(stream).poll_shutdown(cx),
                LazyStreamState::Failed(_, _) => return Poll::Ready(Ok(())),
                LazyStreamState::Pending { ctx, .. } => {
                    let dial_ctx = ctx.take().expect("lazy dial ctx present");
                    let fut = Box::pin(dial_ctx.execute_dial(Bytes::new()));
                    *state = LazyStreamState::Dialing {
                        fut,
                        triggered_by_write: false,
                    };
                }
                LazyStreamState::Dialing {
                    fut,
                    triggered_by_write,
                } => match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok((stream, early_written))) => {
                        let pending_early_ack = if *triggered_by_write {
                            Some(early_written)
                        } else {
                            None
                        };
                        *state = LazyStreamState::Ready {
                            stream,
                            pending_early_ack,
                        };
                    }
                    Poll::Ready(Err(e)) => {
                        let kind = e.kind();
                        let msg = e.to_string();
                        *state = LazyStreamState::Failed(kind, msg);
                    }
                },
            }
        }
    }
}

impl ProxyStream for LazyKiteStream {}

enum LazyUdpState {
    Pending(Option<Box<LazyDialContext>>),
    Dialing {
        queued_after_first: VecDeque<KiteUdpPacket>,
    },
    Ready(KiteUdpStream),
    Failed(io::ErrorKind, String),
}

struct LazyUdpShared {
    state: LazyUdpState,
    read_waker: Option<Waker>,
    flush_waker: Option<Waker>,
}

impl LazyUdpShared {
    fn wake_all(&mut self) {
        if let Some(w) = self.read_waker.take() {
            w.wake();
        }
        if let Some(w) = self.flush_waker.take() {
            w.wake();
        }
    }
}

/// Kite v1.2/v1.3 (`Version = 0x03`) lazy-dial UDP datagram adapter (C2 / P-2 / v1.3 P0 #2):
/// - Packs the first arriving `UdpRecord` directly into the `EarlyEnvelope` for true 3-RTT DNS/UDP cold start!
/// - Runs dial in a dedicated spawned task waking BOTH `read_waker` and `flush_waker` on completion/error,
///   completely eliminating reader hangs when `Stream::poll_next` runs before `Sink::start_send`!
pub struct LazyKiteOutboundDatagram {
    shared: Arc<Mutex<LazyUdpShared>>,
    local_src_addr: SocksAddr,
    allow_udp_443: bool,
    reverse_map: Mutex<FakeIpReverseMap>,
    pub dropped_packets: AtomicU64,
}

impl LazyKiteOutboundDatagram {
    fn new(
        ctx: LazyDialContext,
        local_src_addr: SocksAddr,
        initial_dst: Option<SocksAddr>,
        allow_udp_443: bool,
    ) -> Self {
        Self {
            shared: Arc::new(Mutex::new(LazyUdpShared {
                state: LazyUdpState::Pending(Some(Box::new(ctx))),
                read_waker: None,
                flush_waker: None,
            })),
            local_src_addr,
            allow_udp_443,
            reverse_map: Mutex::new(FakeIpReverseMap::new(initial_dst)),
            dropped_packets: AtomicU64::new(0),
        }
    }

    /// Spawn a dedicated dial task that transitions `Dialing -> Ready/Failed` and wakes both reader & writer.
    fn spawn_dial_task(shared: Arc<Mutex<LazyUdpShared>>, fut: LazyDialFuture) {
        tokio::spawn(async move {
            let res = fut.await;
            let mut guard = shared.lock().unwrap();
            match res {
                Ok((stream, _)) => {
                    let udp_stream = stream.into_udp();
                    if let LazyUdpState::Dialing { queued_after_first } = &mut guard.state {
                        for pkt in queued_after_first.drain(..) {
                            let _ = udp_stream.try_send_packet(&pkt);
                        }
                    }
                    guard.state = LazyUdpState::Ready(udp_stream);
                }
                Err(e) => {
                    guard.state = LazyUdpState::Failed(e.kind(), e.to_string());
                }
            }
            guard.wake_all();
        });
    }
}

impl Stream for LazyKiteOutboundDatagram {
    type Item = ClashUdpPacket;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let mut guard = self.shared.lock().unwrap();
        match &mut guard.state {
            LazyUdpState::Pending(_) | LazyUdpState::Dialing { .. } => {
                // v1.3 P0 #2: Register reader waker so split reader tasks NEVER hang waiting for dial!
                guard.read_waker = Some(cx.waker().clone());
                Poll::Pending
            }
            LazyUdpState::Failed(_, _) => Poll::Ready(None),
            LazyUdpState::Ready(udp_stream) => match udp_stream.poll_recv_packet(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(Some((pkt, _)))) => {
                    let src_addr = self
                        .reverse_map
                        .lock()
                        .unwrap()
                        .restore_src_addr(&pkt.addr, pkt.port);
                    Poll::Ready(Some(ClashUdpPacket::new(
                        pkt.payload.to_vec(),
                        src_addr,
                        self.local_src_addr.clone(),
                    )))
                }
                Poll::Ready(Ok(None)) | Poll::Ready(Err(_)) => Poll::Ready(None),
            },
        }
    }
}

impl Sink<ClashUdpPacket> for LazyKiteOutboundDatagram {
    type Error = io::Error;

    fn poll_ready(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        let guard = self.shared.lock().unwrap();
        if let LazyUdpState::Failed(kind, msg) = &guard.state {
            return Poll::Ready(Err(io::Error::new(*kind, msg.clone())));
        }
        Poll::Ready(Ok(()))
    }

    fn start_send(self: Pin<&mut Self>, item: ClashUdpPacket) -> Result<(), Self::Error> {
        let port = item.dst_addr.port();
        if port == 0 || (port == 443 && !self.allow_udp_443) {
            self.dropped_packets.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        let (target_addr, resolved_ip) = match &item.dst_addr {
            SocksAddr::Ip(sa) => {
                let ip = canonicalize_ip(sa.ip());
                let ta = match ip {
                    IpAddr::V4(v4) => TargetAddr::Ipv4(v4),
                    IpAddr::V6(v6) => TargetAddr::Ipv6(v6),
                };
                (ta, Some(ip))
            }
            SocksAddr::Domain(host, _) => {
                if let Ok(ip) = host.parse::<IpAddr>() {
                    let ip = canonicalize_ip(ip);
                    let ta = match ip {
                        IpAddr::V4(v4) => TargetAddr::Ipv4(v4),
                        IpAddr::V6(v6) => TargetAddr::Ipv6(v6),
                    };
                    (ta, Some(ip))
                } else if validate_fqdn(host) {
                    (TargetAddr::Fqdn(host.clone()), None)
                } else {
                    self.dropped_packets.fetch_add(1, Ordering::Relaxed);
                    return Ok(());
                }
            }
        };
        self.reverse_map
            .lock()
            .unwrap()
            .record_outbound(&item.dst_addr, resolved_ip);

        let kite_pkt = KiteUdpPacket {
            addr: target_addr,
            port,
            payload: Bytes::from(item.data),
        };

        let mut guard = self.shared.lock().unwrap();
        match &mut guard.state {
            LazyUdpState::Pending(ctx_opt) => {
                let encoded = match kite_pkt.encode_to_bytes() {
                    Ok(b) => b,
                    Err(_) => {
                        self.dropped_packets.fetch_add(1, Ordering::Relaxed);
                        return Ok(());
                    }
                };
                let dial_ctx = ctx_opt.take().expect("lazy udp dial ctx present");
                let max_fit = dial_ctx.max_early_initial_len();
                let (initial, queued_after_first) = if encoded.len() <= max_fit {
                    (encoded, VecDeque::new())
                } else {
                    let mut q = VecDeque::new();
                    q.push_back(kite_pkt);
                    (Bytes::new(), q)
                };
                guard.state = LazyUdpState::Dialing { queued_after_first };
                drop(guard);
                let fut: LazyDialFuture = Box::pin(dial_ctx.execute_dial(initial));
                Self::spawn_dial_task(Arc::clone(&self.shared), fut);
                Ok(())
            }
            LazyUdpState::Dialing { queued_after_first } => {
                if queued_after_first.len() >= 64 {
                    queued_after_first.pop_front();
                    self.dropped_packets.fetch_add(1, Ordering::Relaxed);
                }
                queued_after_first.push_back(kite_pkt);
                Ok(())
            }
            LazyUdpState::Ready(udp_stream) => match udp_stream.try_send_packet(&kite_pkt) {
                Ok(dropped) => {
                    if dropped > 0 {
                        self.dropped_packets
                            .fetch_add(dropped as u64, Ordering::Relaxed);
                    }
                    Ok(())
                }
                Err(TransportError::UdpCodec(_)) => {
                    self.dropped_packets.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                }
                Err(e) => Err(sink_closed(io::ErrorKind::BrokenPipe, e.to_string())),
            },
            LazyUdpState::Failed(kind, msg) => Err(io::Error::new(*kind, msg.clone())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        let mut guard = self.shared.lock().unwrap();
        match &guard.state {
            LazyUdpState::Pending(_) | LazyUdpState::Ready(_) => Poll::Ready(Ok(())),
            LazyUdpState::Dialing { .. } => {
                guard.flush_waker = Some(cx.waker().clone());
                Poll::Pending
            }
            LazyUdpState::Failed(kind, msg) => {
                Poll::Ready(Err(io::Error::new(*kind, msg.clone())))
            }
        }
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        let mut guard = self.shared.lock().unwrap();
        if let LazyUdpState::Ready(udp_stream) = &mut guard.state {
            udp_stream.reset(kite_core::frame::ErrCode::Refused);
        }
        guard.wake_all();
        Poll::Ready(Ok(()))
    }
}

pub struct Handler {
    opts: HandlerOptions,
    authority_norm: String,
    persisted_profile_ver: Arc<AtomicU32>,
    profile_persist_lock: Arc<Mutex<()>>,
    tls_config: Arc<rustls::ClientConfig>,
    pool: Arc<KiteCarrierPool>,
    /// v1.3 #12: Lazily starts K-4 background idle reaper inside any active Tokio runtime
    /// even when `Handler::new` was constructed on a synchronous config-loading thread!
    reaper_started: AtomicBool,
    /// v1.5 P2-1 + V1.6 P1-4: Lazily starts background prewarm replenishment ONLY once this node is
    /// actually used (never dials unused subscription nodes, uses clash RemoteConnector + TCP_NODELAY!).
    prewarm_started: AtomicBool,
    last_used_at: Arc<Mutex<Option<Instant>>>,
    connector: tokio::sync::RwLock<Option<Arc<dyn RemoteConnector>>>,
}

impl_default_connector!(Handler);

impl std::fmt::Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Kite")
            .field("name", &self.opts.name)
            .field("server", &self.opts.server)
            .field("port", &self.opts.port)
            .field("key_epoch", &self.opts.key_epoch)
            .finish()
    }
}

impl Handler {
    pub fn new(opts: HandlerOptions) -> Result<Self, crate::Error> {
        let tls_config = build_client_tls_config(opts.root_certs.clone())
            .map_err(|e| crate::Error::InvalidConfig(format!("kite TLS config error: {e}")))?;
        let authority_norm = normalize_authority(&opts.authority)
            .map_err(|e| crate::Error::InvalidConfig(format!("kite invalid authority: {e}")))?;

        let initial_ver = opts
            .profile_state_path
            .as_deref()
            .map(|p| load_persisted_profile_ver(p, &authority_norm))
            .unwrap_or(0);

        let pool = Arc::new(KiteCarrierPool::new());
        let handler = Self {
            opts,
            authority_norm,
            persisted_profile_ver: Arc::new(AtomicU32::new(initial_ver)),
            profile_persist_lock: Arc::new(Mutex::new(())),
            tls_config,
            pool,
            reaper_started: AtomicBool::new(false),
            prewarm_started: AtomicBool::new(false),
            last_used_at: Arc::new(Mutex::new(None)),
            connector: Default::default(),
        };
        handler.ensure_background_reaper();
        Ok(handler)
    }

    /// V1.6 P0-2 + P1-4: Replenish 1 warm authenticated TCP carrier in the background ONLY for
    /// recently used nodes (within 15 min), dialing strictly through Clash's `RemoteConnector`
    /// (preserving DNS, `iface`, `so_mark`, `TCP_NODELAY`, and zero TUN/fake-ip loopback!).
    fn ensure_background_prewarm(
        &self,
        pool_key: Option<CarrierPoolKey>,
        connector: Arc<dyn RemoteConnector>,
        resolver: ThreadSafeDNSResolver,
        iface: Option<crate::app::net::OutboundInterface>,
        so_mark: Option<crate::app::net::SocketMark>,
    ) {
        if !self.opts.prewarm_enabled
            || self.prewarm_started.load(Ordering::Acquire)
            || self.opts.root_certs.is_empty()
        {
            return;
        }
        let Some(key) = pool_key else {
            return;
        };
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if self
            .prewarm_started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let weak_pool = Arc::downgrade(&self.pool);
        let last_used_at = Arc::clone(&self.last_used_at);
        let server = self.opts.server.clone();
        let port = self.opts.port;
        let sni = self.opts.sni.clone();
        let authority = self.opts.authority.clone();
        let key_epoch = self.opts.key_epoch;
        let server_public_key = self.opts.server_public_key;
        let user_id = self.opts.user_id;
        let user_secret = self.opts.user_secret.clone();
        let shaping_enabled = self.opts.shaping_enabled;
        let client_fingerprint = self.opts.client_fingerprint;
        let credential_carrier = self.opts.credential_carrier;
        let channel_paths = self.opts.channel_paths.clone();
        let noise_paths = self.opts.noise_paths.clone();
        let noise_streams_enabled = self.opts.noise_streams_enabled;
        let conn_lifetime_enabled = self.opts.conn_lifetime_enabled;
        let shape_adv = self.opts.shape_adv.clone();
        let tls_config = Arc::clone(&self.tls_config);
        let (profile_ctx, profile_cb) = self.build_profile_verify_context();
        const PREWARM_ACTIVE_WINDOW: Duration = Duration::from_secs(900);

        handle.spawn(async move {
            let mut next_sleep = Duration::from_secs(15);
            loop {
                tokio::time::sleep(next_sleep).await;
                let Some(pool) = weak_pool.upgrade() else {
                    break;
                };
                let recently_used = last_used_at
                    .lock()
                    .unwrap()
                    .is_some_and(|t| t.elapsed() < PREWARM_ACTIVE_WINDOW);
                let target_warm = pool.desired_warm_carriers();
                let current_carriers = pool.live_and_inflight_count(&key);
                if !recently_used
                    || current_carriers >= target_warm
                    || pool.check_node_backoff().is_err()
                {
                    next_sleep = Duration::from_secs(15);
                    continue;
                }
                next_sleep = if current_carriers + 1 < target_warm {
                    Duration::from_secs(3)
                } else {
                    Duration::from_secs(15)
                };
                let chaff_len = pool.sample_prewarm_chaff_len();
                let addr_str = format!("{server}:{port}");
                let tcp_res = timeout(
                    CARRIER_CONNECT_TIMEOUT,
                    connector.connect_stream(
                        resolver.clone(),
                        server.as_str(),
                        port,
                        iface.as_ref(),
                        so_mark,
                    ),
                )
                .await;
                let Ok(Ok(mut raw_tcp)) = tcp_res else {
                    pool.record_dial_failure();
                    continue;
                };
                let connect_opts = KiteConnectOptions {
                    protocol_version: PROTOCOL_VERSION_V1_2,
                    one_step_auth: true,
                    fingerprint: client_fingerprint,
                    on_profile_applied: profile_cb.clone(),
                    credential_carrier,
                    channel_paths: channel_paths.clone(),
                    noise_paths: noise_paths.clone(),
                    noise_streams_enabled,
                    conn_lifetime_enabled,
                    shape_adv: shape_adv.clone(),
                    lowat_ctrl: ack_prime_ctrl(&mut raw_tcp),
                    ..KiteConnectOptions::v1_4()
                };
                let cfg = KiteClientConfig {
                    server_addr: addr_str,
                    server_name: sni.clone(),
                    authority: authority.clone(),
                    key_epoch,
                    server_static_pub: server_public_key,
                    user_id,
                    user_secret: user_secret.0,
                    tls_config: Arc::clone(&tls_config),
                    manifest: TierManifest::v1_4_continuous(),
                    shaping_enabled,
                    profile_ctx: profile_ctx.clone(),
                };
                let dial_res = timeout(
                    CARRIER_CONNECT_TIMEOUT,
                    KiteClientCarrier::connect_over_stream_v3_with_intent(
                        raw_tcp,
                        cfg,
                        connect_opts,
                        None,
                        Some(chaff_len),
                    ),
                )
                .await;
                match dial_res {
                    Ok(Ok((carrier, _))) => {
                        pool.record_dial_success();
                        pool.install(key.clone(), carrier);
                        debug!(server = %server, port, "kite: background prewarm carrier ready");
                    }
                    _ => {
                        pool.record_dial_failure();
                    }
                }
            }
        });
    }

    /// Ensure the K-4 idle carrier reaper is running once a Tokio runtime is available (v1.3 #12).
    fn ensure_background_reaper(&self) {
        if self.reaper_started.load(Ordering::Acquire) {
            return;
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            if self
                .reaper_started
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let weak_pool = Arc::downgrade(&self.pool);
                handle.spawn(async move {
                    let mut interval = tokio::time::interval(Duration::from_secs(30));
                    interval.tick().await;
                    loop {
                        interval.tick().await;
                        let Some(p) = weak_pool.upgrade() else {
                            break;
                        };
                        p.reap_idle();
                    }
                });
            }
        }
    }

    /// Build `ProfileVerifyContext` + non-blocking persistence callback if `profile_public_keys` is configured (K9, P2-8).
    fn build_profile_verify_context(
        &self,
    ) -> (Option<ProfileVerifyContext>, Option<ProfileAppliedCallback>) {
        let Some((primary_pub, backup_pub)) = self.opts.profile_public_keys else {
            return (None, None);
        };
        let mut known_tiers = HashMap::new();
        known_tiers.insert(1u16, baseline_tier_manifest_hash());
        known_tiers.insert(2u16, v1_2_tier_manifest_hash());
        known_tiers.insert(3u16, v1_4_tier_manifest_hash());

        let persisted_ver = self.persisted_profile_ver.load(Ordering::Acquire);
        let ctx = ProfileVerifyContext {
            authority_norm: self.authority_norm.clone(),
            primary_pub,
            backup_pub,
            known_tiers,
            persisted_ver,
            disabled: false,
        };

        let ver_atomic = Arc::clone(&self.persisted_profile_ver);
        let lock = Arc::clone(&self.profile_persist_lock);
        let state_path = self.opts.profile_state_path.clone();
        let authority_norm = self.authority_norm.clone();
        let cb: ProfileAppliedCallback = Arc::new(move |new_ver, tier_id| {
            let prev = ver_atomic.fetch_max(new_ver, Ordering::AcqRel);
            if new_ver > prev {
                debug!(
                    authority = %authority_norm,
                    ver = new_ver,
                    tier_id = tier_id,
                    "kite: verified PROFILE_PUSH update"
                );
                if let Some(path) = state_path.clone() {
                    let lock = Arc::clone(&lock);
                    let auth = authority_norm.clone();
                    // P2-8: Persist off the async reader task via spawn_blocking
                    if let Ok(handle) = tokio::runtime::Handle::try_current() {
                        handle.spawn_blocking(move || {
                            let _g = lock.lock().unwrap();
                            if let Err(e) = save_persisted_profile_ver(&path, &auth, new_ver) {
                                warn!(
                                    error = %e,
                                    authority = %auth,
                                    ver = new_ver,
                                    "kite: failed to persist PROFILE_PUSH version"
                                );
                            }
                        });
                    } else {
                        let _g = lock.lock().unwrap();
                        if let Err(e) = save_persisted_profile_ver(&path, &auth, new_ver) {
                            warn!(
                                error = %e,
                                authority = %auth,
                                ver = new_ver,
                                "kite: failed to persist PROFILE_PUSH version"
                            );
                        }
                    }
                }
            }
        });

        (Some(ctx), Some(cb))
    }

    /// Resolve `Session.destination` into `(TargetAddr, port)` enforcing P2-7, P1-4, and P2-15:
    /// - Rejects `port == 0` and invalid FQDNs locally BEFORE touching any carrier (P1-4).
    /// - Checks Fake-IP reverse-lookup for BOTH `SocksAddr::Ip` AND IP-literal `SocksAddr::Domain` (P2-15).
    /// - REJECTS LOCALLY if an address hits the Fake-IP range and cannot be reverse-resolved.
    async fn resolve_target_addr(
        sess: &Session,
        resolver: &ThreadSafeDNSResolver,
    ) -> io::Result<(TargetAddr, u16)> {
        let resolve_ip = |ip: IpAddr, port: u16| async move {
            if port == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "kite: target port 0 rejected locally",
                ));
            }
            if resolver.is_fake_ip(ip).await {
                if let Some(domain) = resolver.reverse_lookup(ip).await {
                    if !validate_fqdn(&domain) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("kite: invalid reverse-resolved FQDN `{domain}`"),
                        ));
                    }
                    return Ok((TargetAddr::Fqdn(domain), port));
                }
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "kite: unresolvable Fake-IP {ip} rejected locally (never dialed to server)"
                    ),
                ));
            }
            match ip {
                IpAddr::V4(v4) => Ok((TargetAddr::Ipv4(v4), port)),
                IpAddr::V6(v6) => Ok((TargetAddr::Ipv6(v6), port)),
            }
        };

        match &sess.destination {
            SocksAddr::Ip(sock_addr) => resolve_ip(sock_addr.ip(), sock_addr.port()).await,
            SocksAddr::Domain(host, port) => {
                if *port == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "kite: target port 0 rejected locally",
                    ));
                }
                // P2-15: If a Domain variant actually carries an IP literal, run Fake-IP check!
                if let Ok(ip) = host.parse::<IpAddr>() {
                    return resolve_ip(ip, *port).await;
                }
                if !validate_fqdn(host) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("kite: invalid target FQDN `{host}` rejected locally"),
                    ));
                }
                Ok((TargetAddr::Fqdn(host.clone()), *port))
            }
        }
    }

    /// D2 (v1.3): ALL Kite clients unconditionally negotiate `Version = 0x03` (3-RTT EarlyEnvelope,
    /// 16 MiB credit ceiling, tier 2 low-overhead manifest). `self.opts.udp` controls UDP forwarding only!
    #[inline]
    fn protocol_version(&self) -> u8 {
        PROTOCOL_VERSION_V1_2
    }

    fn build_lazy_dial_context(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: Arc<dyn RemoteConnector>,
        pool_key: Option<CarrierPoolKey>,
        target_addr: TargetAddr,
        target_port: u16,
        is_udp: bool,
    ) -> LazyDialContext {
        let (profile_ctx, profile_cb) = self.build_profile_verify_context();
        LazyDialContext {
            server: self.opts.server.clone(),
            port: self.opts.port,
            sni: self.opts.sni.clone(),
            authority: self.opts.authority.clone(),
            key_epoch: self.opts.key_epoch,
            server_public_key: self.opts.server_public_key,
            user_id: self.opts.user_id,
            user_secret: self.opts.user_secret.clone(),
            // v1.5 P2-2: Dedicated UDP carriers disable TCP State A/B shaping & coalesce waits
            // for minimal jitter while preserving U[0, 255] random per-frame padding!
            shaping_enabled: if is_udp {
                false
            } else {
                self.opts.shaping_enabled
            },
            client_fingerprint: self.opts.client_fingerprint,
            credential_carrier: self.opts.credential_carrier,
            channel_paths: self.opts.channel_paths.clone(),
            noise_paths: self.opts.noise_paths.clone(),
            noise_streams_enabled: self.opts.noise_streams_enabled,
            conn_lifetime_enabled: self.opts.conn_lifetime_enabled,
            shape_adv: self.opts.shape_adv.clone(),
            tls_config: Arc::clone(&self.tls_config),
            profile_ctx,
            profile_cb,
            pool: Arc::clone(&self.pool),
            pool_key,
            connector,
            resolver,
            iface: sess.iface.clone(),
            so_mark: sess.so_mark,
            target_addr,
            target_port,
            is_udp,
        }
    }

    /// Dial one fresh physical Kite carrier (raw dial + TLS + auth + channel; caller applies timeout).
    async fn dial_fresh_carrier_raw(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
        is_udp_carrier: bool,
    ) -> io::Result<KiteClientCarrier> {
        self.pool.check_node_backoff()?;
        let mut raw_tcp: AnyStream = connector
            .connect_stream(
                resolver,
                self.opts.server.as_str(),
                self.opts.port,
                sess.iface.as_ref(),
                sess.so_mark,
            )
            .await?;

        let (profile_ctx, profile_cb) = self.build_profile_verify_context();
        let proto_ver = self.protocol_version();
        let manifest = if proto_ver == PROTOCOL_VERSION_V1_2 {
            TierManifest::v1_4_continuous()
        } else {
            TierManifest::baseline_v1()
        };
        let connect_opts = KiteConnectOptions {
            protocol_version: proto_ver,
            one_step_auth: proto_ver == PROTOCOL_VERSION_V1_2,
            fingerprint: self.opts.client_fingerprint,
            on_profile_applied: profile_cb,
            credential_carrier: self.opts.credential_carrier,
            channel_paths: self.opts.channel_paths.clone(),
            noise_paths: self.opts.noise_paths.clone(),
            noise_streams_enabled: self.opts.noise_streams_enabled,
            conn_lifetime_enabled: self.opts.conn_lifetime_enabled,
            shape_adv: self.opts.shape_adv.clone(),
            lowat_ctrl: ack_prime_ctrl(&mut raw_tcp),
            ..KiteConnectOptions::v1_4()
        };
        let cfg = KiteClientConfig {
            server_addr: format!("{}:{}", self.opts.server, self.opts.port),
            server_name: self.opts.sni.clone(),
            authority: self.opts.authority.clone(),
            key_epoch: self.opts.key_epoch,
            server_static_pub: self.opts.server_public_key,
            user_id: self.opts.user_id,
            user_secret: self.opts.user_secret.0,
            tls_config: Arc::clone(&self.tls_config),
            manifest,
            shaping_enabled: if is_udp_carrier {
                false
            } else {
                self.opts.shaping_enabled
            },
            profile_ctx,
        };
        let res = if proto_ver == PROTOCOL_VERSION_V1_2 {
            let chaff_len = self.pool.sample_prewarm_chaff_len();
            KiteClientCarrier::connect_over_stream_v3_with_intent(
                raw_tcp,
                cfg,
                connect_opts,
                None,
                Some(chaff_len),
            )
            .await
            .map(|(c, _)| c)
        } else {
            KiteClientCarrier::connect_over_stream_with_options(raw_tcp, cfg, connect_opts).await
        };
        match res {
            Ok(c) => {
                self.pool.record_dial_success();
                Ok(c)
            }
            Err(e) => {
                self.pool.record_dial_failure();
                Err(io::Error::other(format!("kite carrier connect failed: {e}")))
            }
        }
    }

    /// Dial one fresh unpooled physical Kite carrier under `CARRIER_CONNECT_TIMEOUT` (15s).
    async fn dial_fresh_carrier(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
        is_udp_carrier: bool,
    ) -> io::Result<KiteClientCarrier> {
        timeout(
            CARRIER_CONNECT_TIMEOUT,
            self.dial_fresh_carrier_raw(sess, resolver, connector, is_udp_carrier),
        )
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "kite carrier connect timed out (15s)",
            )
        })?
    }

    /// Acquire a carrier stream slot for `key` with F1 128-stream multi-carrier overflow and
    /// F7 singleflight success/failure sharing bounded by a single 15s timeout budget.
    async fn acquire_carrier_slot(
        &self,
        key: &CarrierPoolKey,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<(PooledCarrierEntry, StreamSlotReservation)> {
        self.pool
            .acquire_slot_with_dialer(
                key,
                DEFAULT_MAX_ACTIVE_STREAMS_PER_CARRIER,
                CARRIER_CONNECT_TIMEOUT,
                || self.dial_fresh_carrier_raw(sess, resolver.clone(), connector, false),
            )
            .await
    }
    async fn acquire_udp_carrier_slot(
        &self,
        key: &CarrierPoolKey,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<(PooledCarrierEntry, StreamSlotReservation)> {
        self.pool
            .acquire_udp_slot_with_dialer(
                key,
                DEFAULT_MAX_ACTIVE_STREAMS_PER_CARRIER,
                MAX_ACTIVE_UDP_STREAMS_PER_CARRIER,
                CARRIER_CONNECT_TIMEOUT,
                || self.dial_fresh_carrier_raw(sess, resolver.clone(), connector, true),
            )
            .await
    }

    /// V1.7 P1-10: Non-blocking background carrier scale-out (up to 4 carriers for the active node)
    /// triggered when concurrency >= 2 or bulk traffic is active on a warm carrier.
    /// Interactive 30-concurrent requests NEVER wait on these dials, while 8-concurrent bulk transfers
    /// get full 4-carrier parallelism (reaped back to 1 warm carrier after 60s idle!).
    fn maybe_spawn_background_scale_out(
        &self,
        key: &CarrierPoolKey,
        entry: &PooledCarrierEntry,
        connector: Arc<dyn RemoteConnector>,
        resolver: ThreadSafeDNSResolver,
        iface: Option<crate::app::net::OutboundInterface>,
        so_mark: Option<crate::app::net::SocketMark>,
    ) {
        if self.opts.root_certs.is_empty()
            || self.pool.check_node_backoff().is_err()
            || (entry.carrier.active_and_reserved_streams() < 2 && !entry.carrier.is_bulk_active())
            || self.pool.live_and_inflight_count(key) >= MAX_SOFT_PARALLEL_CARRIERS
        {
            return;
        }
        let Some((dial_id, watch_tx)) = self.pool.try_begin_background_scale_out(key) else {
            return;
        };
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            self.pool.finish_background_scale_out(key, dial_id);
            return;
        };
        let pool = Arc::clone(&self.pool);
        let key_owned = key.clone();
        let server = self.opts.server.clone();
        let port = self.opts.port;
        let sni = self.opts.sni.clone();
        let authority = self.opts.authority.clone();
        let key_epoch = self.opts.key_epoch;
        let server_public_key = self.opts.server_public_key;
        let user_id = self.opts.user_id;
        let user_secret = self.opts.user_secret.clone();
        let shaping_enabled = self.opts.shaping_enabled;
        let client_fingerprint = self.opts.client_fingerprint;
        let credential_carrier = self.opts.credential_carrier;
        let channel_paths = self.opts.channel_paths.clone();
        let noise_paths = self.opts.noise_paths.clone();
        let noise_streams_enabled = self.opts.noise_streams_enabled;
        let conn_lifetime_enabled = self.opts.conn_lifetime_enabled;
        let shape_adv = self.opts.shape_adv.clone();
        let tls_config = Arc::clone(&self.tls_config);
        let (profile_ctx, profile_cb) = self.build_profile_verify_context();

        handle.spawn(async move {
            struct Cleanup<'a> {
                pool: &'a KiteCarrierPool,
                key: &'a CarrierPoolKey,
                dial_id: u64,
            }
            impl Drop for Cleanup<'_> {
                fn drop(&mut self) {
                    self.pool.finish_background_scale_out(self.key, self.dial_id);
                }
            }
            let _cleanup = Cleanup {
                pool: &pool,
                key: &key_owned,
                dial_id,
            };

            let chaff_len = pool.sample_prewarm_chaff_len();
            let tcp_res = timeout(
                CARRIER_CONNECT_TIMEOUT,
                connector.connect_stream(
                    resolver,
                    server.as_str(),
                    port,
                    iface.as_ref(),
                    so_mark,
                ),
            )
            .await;
            let Ok(Ok(mut raw_tcp)) = tcp_res else {
                pool.record_dial_failure();
                let _ = watch_tx.send(Some(Err("background scale-out tcp failed".into())));
                return;
            };
            let connect_opts = KiteConnectOptions {
                protocol_version: PROTOCOL_VERSION_V1_2,
                one_step_auth: true,
                fingerprint: client_fingerprint,
                on_profile_applied: profile_cb,
                credential_carrier,
                channel_paths,
                noise_paths,
                noise_streams_enabled,
                conn_lifetime_enabled,
                shape_adv,
                lowat_ctrl: ack_prime_ctrl(&mut raw_tcp),
                ..KiteConnectOptions::v1_4()
            };
            let cfg = KiteClientConfig {
                server_addr: format!("{server}:{port}"),
                server_name: sni,
                authority,
                key_epoch,
                server_static_pub: server_public_key,
                user_id,
                user_secret: user_secret.0,
                tls_config,
                manifest: TierManifest::v1_4_continuous(),
                shaping_enabled,
                profile_ctx,
            };
            match timeout(
                CARRIER_CONNECT_TIMEOUT,
                KiteClientCarrier::connect_over_stream_v3_with_intent(
                    raw_tcp,
                    cfg,
                    connect_opts,
                    None,
                    Some(chaff_len),
                ),
            )
            .await
            {
                Ok(Ok((carrier, _))) => {
                    pool.record_dial_success();
                    let installed = pool.install(key_owned.clone(), carrier);
                    let _ = watch_tx.send(Some(Ok(installed.generation)));
                }
                _ => {
                    pool.record_dial_failure();
                    let _ = watch_tx.send(Some(Err("background scale-out handshake failed".into())));
                }
            }
        });
    }
}

#[async_trait]
impl OutboundHandler for Handler {
    fn name(&self) -> &str {
        &self.opts.name
    }

    fn server_name(&self) -> Option<&str> {
        Some(&self.opts.server)
    }

    fn proto(&self) -> OutboundType {
        OutboundType::Kite
    }

    async fn support_udp(&self) -> bool {
        // v1.1 P0-7: Defaults to `false` (Version 0x01) unless explicitly enabled (`udp: true` -> Version 0x02).
        self.opts.udp
    }

    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedInstrumentedStream> {
        let dialer = self.connector.read().await;
        if let Some(dialer) = dialer.as_ref() {
            debug!("{:?} is connecting via {:?}", self, dialer);
        }
        let conn_arc: Arc<dyn RemoteConnector> = dialer
            .clone()
            .unwrap_or_else(|| GLOBAL_DIRECT_CONNECTOR.clone());
        drop(dialer);

        // v1.3 #12 + V1.6 P1-4: Track active node usage & arm background prewarm using Clash's real connector
        *self.last_used_at.lock().unwrap() = Some(Instant::now());
        self.ensure_background_reaper();

        // C2 + D2 (v1.3): ALL clients use `Version = 0x03`. When a warm pooled carrier exists,
        // open directly (1 RTT); otherwise return `LazyKiteStream` for true 3-RTT cold start!
        let (target_addr, target_port) = Self::resolve_target_addr(sess, &resolver).await?;
        let pool_key = CarrierPoolKey::from_session_for_traffic(
            sess,
            conn_arc.as_ref(),
            PROTOCOL_VERSION_V1_2,
            false,
        );
        self.ensure_background_prewarm(
            pool_key.clone(),
            Arc::clone(&conn_arc),
            resolver.clone(),
            sess.iface.clone(),
            sess.so_mark,
        );
        if let Some(ref key) = pool_key {
            if let Some((entry, reservation)) = self
                .pool
                .try_acquire_slot(key, DEFAULT_MAX_ACTIVE_STREAMS_PER_CARRIER)
            {
                match entry
                    .carrier
                    .open_stream_with_reservation(
                        reservation,
                        target_addr.clone(),
                        target_port,
                        Bytes::new(),
                    )
                    .await
                {
                    Ok(s) => {
                        self.maybe_spawn_background_scale_out(
                            key,
                            &entry,
                            Arc::clone(&conn_arc),
                            resolver.clone(),
                            sess.iface.clone(),
                            sess.so_mark,
                        );
                        let boxed: AnyStream = Box::new(SyncKiteStream::new(s));
                        let chained = InstrumentedStreamWrapper::new(boxed);
                        chained.append_to_chain(self.name()).await;
                        return Ok(Box::new(chained));
                    }
                    Err(TransportError::CarrierClosed) => {
                        self.pool.invalidate_if_gen(key, entry.generation);
                    }
                    Err(TransportError::AdmissionRejected) => {
                        // V1.6.1 P1-4: Carrier pending-open queue full -> fall through to LazyKiteStream
                        // to dial an overflow carrier instead of returning 502!
                    }
                    Err(e) => {
                        // v1.3 #12: Non-fatal stream rejection MUST NOT evict a healthy carrier!
                        return Err(io::Error::other(format!("kite open_stream failed: {e}")));
                    }
                }
            }
        }
        let lazy_ctx = self.build_lazy_dial_context(
            sess,
            resolver,
            conn_arc,
            pool_key,
            target_addr,
            target_port,
            false,
        );
        let boxed: AnyStream = Box::new(LazyKiteStream::new(lazy_ctx));
        let chained = InstrumentedStreamWrapper::new(boxed);
        chained.append_to_chain(self.name()).await;
        Ok(Box::new(chained))
    }

    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedInstrumentedDatagram> {
        self.ensure_background_reaper();
        let dialer = self.connector.read().await;
        let conn_arc: Arc<dyn RemoteConnector> = dialer
            .clone()
            .unwrap_or_else(|| GLOBAL_DIRECT_CONNECTOR.clone());
        drop(dialer);

        // C2 + v1.3 #10: Dedicated UDP carrier key (`is_udp_carrier = true`) isolates UDP from TCP bulk downloads!
        if self.opts.udp {
            let (target_addr, target_port) = Self::resolve_target_addr(sess, &resolver).await?;
            if target_port == 443 && !self.opts.allow_udp_443 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "kite v1.5 rejects UDP/443 (QUIC) by default; set allow-udp-443: true to enable",
                ));
            }
            let pool_key = CarrierPoolKey::from_session_for_traffic(
                sess,
                conn_arc.as_ref(),
                PROTOCOL_VERSION_V1_2,
                true,
            );
            if let Some(ref key) = pool_key {
                if let Some((entry, reservation)) = self.pool.try_acquire_udp_slot(
                    key,
                    DEFAULT_MAX_ACTIVE_STREAMS_PER_CARRIER,
                    MAX_ACTIVE_UDP_STREAMS_PER_CARRIER,
                ) {
                    match entry
                        .carrier
                        .open_udp_stream_with_reservation(
                            reservation,
                            target_addr.clone(),
                            target_port,
                            Bytes::new(),
                        )
                        .await
                    {
                        Ok(kite_udp) => {
                            let dgram: AnyOutboundDatagram = Box::new(KiteOutboundDatagram::new(
                                kite_udp,
                                SocksAddr::Ip(sess.source),
                                Some(sess.destination.clone()),
                                self.opts.allow_udp_443,
                            ));
                            let wrapped = InstrumentedDatagramWrapper::new(dgram);
                            wrapped.append_to_chain(self.name()).await;
                            return Ok(Box::new(wrapped));
                        }
                        Err(TransportError::CarrierClosed) => {
                            self.pool.invalidate_if_gen(key, entry.generation);
                        }
                        Err(e) => {
                            return Err(io::Error::other(format!(
                                "kite open_udp_stream failed: {e}"
                            )));
                        }
                    }
                }
            }
            let lazy_ctx = self.build_lazy_dial_context(
                sess,
                resolver,
                conn_arc,
                pool_key,
                target_addr,
                target_port,
                true,
            );
            let dgram: AnyOutboundDatagram = Box::new(LazyKiteOutboundDatagram::new(
                lazy_ctx,
                SocksAddr::Ip(sess.source),
                Some(sess.destination.clone()),
                self.opts.allow_udp_443,
            ));
            let wrapped = InstrumentedDatagramWrapper::new(dgram);
            wrapped.append_to_chain(self.name()).await;
            return Ok(Box::new(wrapped));
        }

        self.connect_datagram_with_connector(sess, resolver, conn_arc.as_ref())
            .await
    }

    async fn connect_datagram_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<BoxedInstrumentedDatagram> {
        if !self.opts.udp {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "kite outbound has udp=false",
            ));
        }

        let (target_addr, target_port) = Self::resolve_target_addr(sess, &resolver).await?;
        if target_port == 443 && !self.opts.allow_udp_443 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "kite v1.5 rejects UDP/443 (QUIC) by default; set allow-udp-443: true to enable",
            ));
        }

        let proto_ver = self.protocol_version();
        // V1.6 P1-2: Segregate UDP carriers into dedicated `is_udp_carrier = true` bucket so
        // proxy-chain TCP streams NEVER inherit an unshaped UDP carrier!
        let kite_udp = if let Some(pool_key) =
            CarrierPoolKey::from_session_for_traffic(sess, connector, proto_ver, true)
        {
            let (entry, reservation) = self
                .acquire_udp_carrier_slot(&pool_key, sess, resolver.clone(), connector)
                .await?;
            match entry
                .carrier
                .open_udp_stream_with_reservation(
                    reservation,
                    target_addr.clone(),
                    target_port,
                    Bytes::new(),
                )
                .await
            {
                Ok(s) => s,
                Err(TransportError::CarrierClosed) => {
                    self.pool.invalidate_if_gen(&pool_key, entry.generation);
                    let (fresh, fresh_res) = self
                        .acquire_udp_carrier_slot(&pool_key, sess, resolver, connector)
                        .await?;
                    fresh
                        .carrier
                        .open_udp_stream_with_reservation(
                            fresh_res,
                            target_addr,
                            target_port,
                            Bytes::new(),
                        )
                        .await
                        .map_err(|e| io::Error::other(format!("kite open_udp_stream failed: {e}")))?
                }
                Err(e) => {
                    return Err(io::Error::other(format!("kite open_udp_stream failed: {e}")));
                }
            }
        } else {
            let carrier = self
                .dial_fresh_carrier(sess, resolver, connector, true)
                .await?;
            carrier
                .open_udp_stream(target_addr, target_port, Bytes::new())
                .await
                .map_err(|e| io::Error::other(format!("kite open_udp_stream failed: {e}")))?
        };

        let dgram: AnyOutboundDatagram = Box::new(KiteOutboundDatagram::new(
            kite_udp,
            SocksAddr::Ip(sess.source),
            Some(sess.destination.clone()),
            self.opts.allow_udp_443,
        ));
        let wrapped = InstrumentedDatagramWrapper::new(dgram);
        wrapped.append_to_chain(self.name()).await;
        Ok(Box::new(wrapped))
    }

    async fn support_connector(&self) -> ConnectorType {
        ConnectorType::Tcp
    }

    async fn connect_stream_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<BoxedInstrumentedStream> {
        // Enforce P2-7 Fake-IP & P1-4 target validation locally BEFORE touching any carrier
        let (target_addr, target_port) = Self::resolve_target_addr(sess, &resolver).await?;

        let proto_ver = self.protocol_version();
        let kite_stream =
            if let Some(pool_key) = CarrierPoolKey::from_session(sess, connector, proto_ver) {
            let (entry, reservation) = self
                .acquire_carrier_slot(&pool_key, sess, resolver.clone(), connector)
                .await?;

            match entry
                .carrier
                .open_stream_with_reservation(
                    reservation,
                    target_addr.clone(),
                    target_port,
                    Bytes::new(),
                )
                .await
            {
                Ok(s) => s,
                Err(TransportError::CarrierClosed) => {
                    // P1-13: Only invalidate on CarrierClosed/drain using generation CAS, then retry once!
                    self.pool.invalidate_if_gen(&pool_key, entry.generation);
                    let (fresh, fresh_res) = self
                        .acquire_carrier_slot(&pool_key, sess, resolver, connector)
                        .await?;
                    fresh
                        .carrier
                        .open_stream_with_reservation(
                            fresh_res,
                            target_addr,
                            target_port,
                            Bytes::new(),
                        )
                        .await
                        .map_err(|e| io::Error::other(format!("kite open_stream failed: {e}")))?
                }
                Err(e) => {
                    // Non-fatal error (e.g. local AdmissionRejected or invalid frame): keep healthy carrier!
                    return Err(io::Error::other(format!("kite open_stream failed: {e}")));
                }
            }
        } else {
            // P1-f: Anonymous connector without stable_pool_chain() -> dial fresh unpooled carrier
            let carrier = self
                .dial_fresh_carrier(sess, resolver, connector, false)
                .await?;
            carrier
                .open_stream(target_addr, target_port, Bytes::new())
                .await
                .map_err(|e| io::Error::other(format!("kite open_stream failed: {e}")))?
        };

        let boxed: AnyStream = Box::new(SyncKiteStream::new(kite_stream));
        let chained = InstrumentedStreamWrapper::new(boxed);
        chained.append_to_chain(self.name()).await;
        Ok(Box::new(chained))
    }

    fn try_as_plain_handler(&self) -> Option<&dyn PlainProxyAPIResponse> {
        Some(self as _)
    }
}

#[async_trait]
impl PlainProxyAPIResponse for Handler {
    async fn as_map(&self) -> HashMap<String, Box<dyn ErasedSerialize + Send>> {
        let mut m = HashMap::new();
        m.insert("server".to_owned(), Box::new(self.opts.server.clone()) as _);
        m.insert("port".to_owned(), Box::new(self.opts.port) as _);
        m.insert("sni".to_owned(), Box::new(self.opts.sni.clone()) as _);
        m.insert(
            "key-epoch".to_owned(),
            Box::new(self.opts.key_epoch) as _,
        );
        m
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kite_core::PROTOCOL_VERSION;
    use crate::app::dns::MockClashResolver;
    use crate::config::internal::proxy::{OutboundKite, OutboundProxyProtocol};
    use crate::config::safe_paths::SafePaths;

    #[tokio::test]
    async fn test_unresolvable_fake_ip_rejected_locally() {
        let mut mock = MockClashResolver::new();
        mock.expect_is_fake_ip().returning(|_| true);
        mock.expect_reverse_lookup().returning(|_| None);
        let resolver: ThreadSafeDNSResolver = Arc::new(mock);

        // Both SocksAddr::Ip AND IP-literal SocksAddr::Domain (P2-15) must be rejected!
        for dest in [
            SocksAddr::Ip("198.18.0.42:443".parse().unwrap()),
            SocksAddr::Domain("198.18.0.42".to_string(), 443),
        ] {
            let mut sess = Session::default();
            sess.destination = dest;
            let err = Handler::resolve_target_addr(&sess, &resolver)
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }
    }

    #[tokio::test]
    async fn test_fake_ip_reverse_lookup_upgrades_to_fqdn() {
        let mut mock = MockClashResolver::new();
        mock.expect_is_fake_ip().returning(|_| true);
        mock.expect_reverse_lookup()
            .returning(|_| Some("example.com".to_string()));
        let resolver: ThreadSafeDNSResolver = Arc::new(mock);

        let mut sess = Session::default();
        sess.destination = SocksAddr::Ip("198.18.0.42:443".parse().unwrap());

        let (addr, port) = Handler::resolve_target_addr(&sess, &resolver)
            .await
            .unwrap();
        assert_eq!(addr, TargetAddr::Fqdn("example.com".to_string()));
        assert_eq!(port, 443);
    }

    #[test]
    fn test_profile_push_context_and_persisted_ver_file() {
        let dir = tempfile::tempdir().unwrap();
        let state_file = dir.path().join("kite_profile_state.json");

        assert_eq!(
            load_persisted_profile_ver(&state_file, "sync.example.com"),
            0
        );
        save_persisted_profile_ver(&state_file, "sync.example.com", 3).unwrap();
        assert_eq!(
            load_persisted_profile_ver(&state_file, "sync.example.com"),
            3
        );
        // Never rolls back to lower version
        save_persisted_profile_ver(&state_file, "sync.example.com", 2).unwrap();
        assert_eq!(
            load_persisted_profile_ver(&state_file, "sync.example.com"),
            3
        );

        let primary = [0xAAu8; 32];
        let backup = [0xBBu8; 32];
        let handler = Handler::new(HandlerOptions {
            name: "kite-prof".to_string(),
            common_opts: HandlerCommonOptions::default(),
            server: "sync.example.com".to_string(),
            port: 443,
            sni: "sync.example.com".to_string(),
            authority: "SYNC.EXAMPLE.COM:443".to_string(),
            key_epoch: 1,
            server_public_key: [0x11u8; 32],
            user_id: [1, 2, 3, 4, 5, 6, 7, 8],
            user_secret: ZeroizedSecret32([0x22u8; 32]),
            shaping_enabled: true,
            udp: false,
            allow_udp_443: false,
            client_fingerprint: ClientFingerprint::Rustls,
            credential_carrier: CredentialCarrier::Cookie,
            channel_paths: Vec::new(),
            noise_paths: Vec::new(),
            noise_streams_enabled: true,
            conn_lifetime_enabled: true,
            prewarm_enabled: true,
            shape_adv: ShapeAdvConfig::default(),
            root_certs: RootCertStore::empty(),
            profile_public_keys: Some((primary, Some(backup))),
            profile_state_path: Some(state_file.clone()),
        })
        .unwrap();

        let (ctx_opt, cb_opt) = handler.build_profile_verify_context();
        let ctx = ctx_opt.expect("profile_ctx must be wired when profile_public_keys is set");
        assert_eq!(ctx.authority_norm, "sync.example.com");
        assert_eq!(ctx.primary_pub, primary);
        assert_eq!(ctx.backup_pub, Some(backup));
        assert_eq!(ctx.persisted_ver, 3);

        // Callback advances both in-memory atomic and disk JSON file
        cb_opt.unwrap()(5, 1);
        assert_eq!(
            load_persisted_profile_ver(&state_file, "sync.example.com"),
            5
        );
        let (ctx2, _) = handler.build_profile_verify_context();
        assert_eq!(ctx2.unwrap().persisted_ver, 5);
    }

    #[test]
    fn test_kite_safe_paths_rejects_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let sp = SafePaths::from_settings(
            dir.path(),
            false,
            std::ffi::OsStr::new(""),
            "",
        )
        .unwrap();
        let mut bad = OutboundProxyProtocol::Kite(OutboundKite {
            profile_state_path: Some("../escape.json".to_string()),
            ..Default::default()
        });
        assert!(
            sp.outbound(&mut bad).is_err(),
            "SafePaths MUST reject ../ path traversal in kite profile-state-path (P1-17)"
        );

        let mut good = OutboundProxyProtocol::Kite(OutboundKite {
            profile_state_path: Some("kite_profile.json".to_string()),
            ..Default::default()
        });
        assert!(sp.outbound(&mut good).is_ok());
    }

    #[test]
    fn test_p1_f_stable_pool_key_for_direct_relay_and_anonymous_connectors() {
        use crate::proxy::direct::Handler as DirectHandler;
        use crate::proxy::utils::{DirectConnector, ProxyConnector};

        #[derive(Debug)]
        struct AnonymousConnector;

        #[async_trait]
        impl RemoteConnector for AnonymousConnector {
            async fn connect_stream(
                &self,
                _resolver: ThreadSafeDNSResolver,
                _address: &str,
                _port: u16,
                _iface: Option<&crate::app::net::OutboundInterface>,
                _packet_mark: Option<crate::app::net::SocketMark>,
            ) -> io::Result<AnyStream> {
                Err(io::Error::other("unused"))
            }

            async fn connect_datagram(
                &self,
                _resolver: ThreadSafeDNSResolver,
                _src: Option<std::net::SocketAddr>,
                _destination: SocksAddr,
                _iface: Option<&crate::app::net::OutboundInterface>,
                _packet_mark: Option<crate::app::net::SocketMark>,
            ) -> io::Result<crate::proxy::AnyOutboundDatagram> {
                Err(io::Error::other("unused"))
            }
        }

        let sess = Session::default();

        // 1. Two distinct DirectConnector instances produce the EXACT same stable chain key
        let d1 = DirectConnector::new();
        let d2 = DirectConnector::new();
        let k_d1 = CarrierPoolKey::from_session(&sess, &d1, PROTOCOL_VERSION)
            .expect("direct must pool");
        let k_d2 = CarrierPoolKey::from_session(&sess, &d2, PROTOCOL_VERSION)
            .expect("direct must pool");
        assert_eq!(k_d1, k_d2);
        assert_eq!(k_d1.connector_chain, vec!["direct".to_string()]);

        // 2. Two distinct heap-allocated ProxyConnector instances wrapping the same relay hop name
        //    MUST produce the exact same stable key (fixing P1-f pointer-key leak & miss)
        let hop_a1: crate::proxy::AnyOutboundHandler = Arc::new(DirectHandler::new("relay-hop-a"));
        let hop_a2: crate::proxy::AnyOutboundHandler = Arc::new(DirectHandler::new("relay-hop-a"));
        let hop_b: crate::proxy::AnyOutboundHandler = Arc::new(DirectHandler::new("relay-hop-b"));

        let pc_a1 = ProxyConnector::new(hop_a1, Box::new(DirectConnector::new()));
        let pc_a2 = ProxyConnector::new(hop_a2, Box::new(DirectConnector::new()));
        let pc_b = ProxyConnector::new(hop_b, Box::new(DirectConnector::new()));

        let k_a1 = CarrierPoolKey::from_session(&sess, &pc_a1, PROTOCOL_VERSION)
            .expect("relay A must pool");
        let k_a2 = CarrierPoolKey::from_session(&sess, &pc_a2, PROTOCOL_VERSION)
            .expect("relay A must pool");
        let k_b = CarrierPoolKey::from_session(&sess, &pc_b, PROTOCOL_VERSION)
            .expect("relay B must pool");

        assert_eq!(k_a1, k_a2);
        assert_eq!(
            k_a1.connector_chain,
            vec!["direct".to_string(), "relay-hop-a".to_string()]
        );
        assert_ne!(k_a1, k_d1);
        assert_ne!(k_a1, k_b);

        // 3. F6: Proxy names containing delimiters (`>proxy:`) MUST NEVER collide with multi-hop chains!
        let tricky_single = ProxyConnector::new(
            Arc::new(DirectHandler::new("a>proxy:b")),
            Box::new(DirectConnector::new()),
        );
        let two_hop = ProxyConnector::new(
            Arc::new(DirectHandler::new("b")),
            Box::new(ProxyConnector::new(
                Arc::new(DirectHandler::new("a")),
                Box::new(DirectConnector::new()),
            )),
        );
        let k_tricky = CarrierPoolKey::from_session(&sess, &tricky_single, PROTOCOL_VERSION).unwrap();
        let k_two_hop = CarrierPoolKey::from_session(&sess, &two_hop, PROTOCOL_VERSION).unwrap();
        assert_ne!(
            k_tricky, k_two_hop,
            "F6: delimiter-bearing proxy name MUST NOT collide with 2-hop relay chain"
        );

        // 4. Anonymous connector with no stable_pool_chain() returns None (never pooled)
        let anon = AnonymousConnector;
        assert!(CarrierPoolKey::from_session(&sess, &anon, PROTOCOL_VERSION).is_none());
        let pc_anon = ProxyConnector::new(
            Arc::new(DirectHandler::new("relay-over-anon")),
            Box::new(AnonymousConnector),
        );
        assert!(CarrierPoolKey::from_session(&sess, &pc_anon, PROTOCOL_VERSION).is_none());
    }

    #[tokio::test]
    async fn test_f7_singleflight_shares_connect_failure_without_cascading_redials() {
        let pool = Arc::new(KiteCarrierPool::new());
        let key = CarrierPoolKey {
            connector_chain: vec!["direct".to_string()],
            iface: None,
            so_mark: None,
            protocol_version: PROTOCOL_VERSION,
            is_udp_carrier: false,
        };
        let dial_calls = Arc::new(AtomicU32::new(0));

        let mut tasks = Vec::new();
        for _ in 0..5 {
            let p = Arc::clone(&pool);
            let k = key.clone();
            let calls = Arc::clone(&dial_calls);
            tasks.push(tokio::spawn(async move {
                p.acquire_slot_with_dialer(
                    &k,
                    DEFAULT_MAX_ACTIVE_STREAMS_PER_CARRIER,
                    Duration::from_secs(5),
                    || {
                        let calls = Arc::clone(&calls);
                        async move {
                            calls.fetch_add(1, Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_millis(80)).await;
                            Err(io::Error::new(
                                io::ErrorKind::ConnectionRefused,
                                "simulated server down",
                            ))
                        }
                    },
                )
                .await
            }));
        }

        for t in tasks {
            let res = t.await.unwrap();
            let err = res.err().expect("all 5 concurrent callers MUST receive failure");
            assert!(
                err.to_string().contains("simulated server down"),
                "expected shared failure message, got {err}"
            );
        }
        assert_eq!(
            dial_calls.load(Ordering::SeqCst),
            1,
            "F7: 5 concurrent callers on a failing route MUST share 1 singleflight dial attempt"
        );
    }

    #[tokio::test]
    async fn test_f1_200_concurrent_streams_overflow_across_two_carriers() {
        use http::{Method, Request, Response};
        use kite_core::credit::GlobalCreditBudget;
        use kite_core::transport::{
            ConnectionAbortHandle, CountingIo, KiteServerCarrier, build_h2_client_builder,
            build_h2_server_builder,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let pool = Arc::new(KiteCarrierPool::new());
        let key = CarrierPoolKey {
            connector_chain: vec!["direct".to_string()],
            iface: None,
            so_mark: None,
            protocol_version: PROTOCOL_VERSION,
            is_udp_carrier: false,
        };
        let dial_count = Arc::new(AtomicU32::new(0));
        let server_carriers = Arc::new(Mutex::new(Vec::<KiteServerCarrier>::new()));

        let dial_carrier = {
            let dial_count = Arc::clone(&dial_count);
            let server_carriers = Arc::clone(&server_carriers);
            move || {
                let dial_count = Arc::clone(&dial_count);
                let server_carriers = Arc::clone(&server_carriers);
                async move {
                    dial_count.fetch_add(1, Ordering::SeqCst);
                    let (cli_io, srv_io) = tokio::io::duplex(2 * 1024 * 1024);
                    let (counting_cli, cli_cnt) = CountingIo::new(cli_io);
                    let (counting_srv, srv_cnt) = CountingIo::new(srv_io);
                    let (cli_abort, cli_abort_rx) = ConnectionAbortHandle::new();
                    let (srv_abort, srv_abort_rx) = ConnectionAbortHandle::new();

                    let (srv_ready_tx, srv_ready_rx) = tokio::sync::oneshot::channel();
                    tokio::spawn(async move {
                        let mut h2_srv = build_h2_server_builder()
                            .handshake::<_, Bytes>(counting_srv)
                            .await
                            .unwrap();
                        let (req, mut respond) = h2_srv.accept().await.unwrap().unwrap();
                        let send_s = respond.send_response(Response::new(()), false).unwrap();
                        let recv_s = req.into_body();
                        let _ = srv_ready_tx.send((send_s, recv_s));
                        tokio::select! {
                            biased;
                            _ = srv_abort_rx => {}
                            _ = async { while h2_srv.accept().await.is_some() {} } => {}
                        }
                    });

                    let (mut h2_cli, h2_conn) = build_h2_client_builder()
                        .handshake::<_, Bytes>(counting_cli)
                        .await
                        .unwrap();
                    tokio::spawn(async move {
                        tokio::select! {
                            biased;
                            _ = cli_abort_rx => {}
                            _ = h2_conn => {}
                        }
                    });

                    let req = Request::builder()
                        .method(Method::POST)
                        .uri("https://sync.example.com/v1/sync/channel")
                        .body(())
                        .unwrap();
                    let (resp_fut, cli_send) = h2_cli.send_request(req, false).unwrap();
                    let cli_recv = resp_fut.await.unwrap().into_body();
                    let (srv_send, srv_recv) = srv_ready_rx.await.unwrap();

                    // Server carrier enforces default 128 active stream cap!
                    let (srv_carrier, mut inc_rx) = KiteServerCarrier::spawn_with_budget(
                        srv_send,
                        srv_recv,
                        srv_cnt,
                        srv_abort,
                        TierManifest::baseline_v1(),
                        false,
                        GlobalCreditBudget::new(),
                        None,
                    );
                    server_carriers.lock().unwrap().push(srv_carrier);

                    // Echo every accepted stream back to client
                    tokio::spawn(async move {
                        while let Some(mut inc) = inc_rx.recv().await {
                            tokio::spawn(async move {
                                let mut buf = [0u8; 8];
                                if inc.stream.read_exact(&mut buf).await.is_ok() {
                                    let _ = inc.stream.write_all(&buf).await;
                                    let _ = inc.stream.shutdown().await;
                                }
                            });
                        }
                    });

                    Ok(KiteClientCarrier::from_h2_channel_streams(
                        h2_cli,
                        cli_send,
                        cli_recv,
                        cli_cnt,
                        cli_abort,
                        TierManifest::baseline_v1(),
                        false,
                        None,
                        None,
                        None,
                    ))
                }
            }
        };

        // Fire 200 concurrent streams simultaneously on the SAME route key!
        // Hold all 200 streams open at the same time before echoing so concurrency truly hits 200 (> 128)!
        let barrier = Arc::new(tokio::sync::Barrier::new(200));
        let mut tasks = Vec::with_capacity(200);
        for i in 0..200u16 {
            let p = Arc::clone(&pool);
            let k = key.clone();
            let d = dial_carrier.clone();
            let bar = Arc::clone(&barrier);
            tasks.push(tokio::spawn(async move {
                let (entry, res) = p
                    .acquire_slot_with_dialer(
                        &k,
                        DEFAULT_MAX_ACTIVE_STREAMS_PER_CARRIER,
                        Duration::from_secs(10),
                        d,
                    )
                    .await
                    .unwrap();
                let mut stream = entry
                    .carrier
                    .open_stream_with_reservation(
                        res,
                        TargetAddr::Fqdn(format!("s{i}.example.com")),
                        443,
                        Bytes::new(),
                    )
                    .await
                    .unwrap();
                let msg = format!("msg-{i:04}");
                stream.write_all(msg.as_bytes()).await.unwrap();
                // Wait until ALL 200 streams are concurrently open!
                bar.wait().await;
                let mut reply = [0u8; 8];
                stream.read_exact(&mut reply).await.unwrap();
                assert_eq!(&reply, msg.as_bytes());
                stream.shutdown().await.unwrap();
            }));
        }

        for t in tasks {
            tokio::time::timeout(Duration::from_secs(15), t)
                .await
                .expect("F1: 200 concurrent streams timed out")
                .unwrap();
        }
        let dials = dial_count.load(Ordering::SeqCst);
        assert!(
            (2..=4).contains(&dials),
            "F1 + P0-4: 200 concurrent streams MUST cleanly scale & overflow across 2..=4 parallel carriers, got {dials}"
        );
    }

    #[tokio::test]
    async fn test_v1_1_udp_default_false_and_fake_ip_reverse_map() {
        // 1. Default `udp: false` keeps Version = 0x01 and support_udp() == false (P0-7)
        let h_v1 = Handler::new(HandlerOptions {
            name: "kite-v1".to_string(),
            common_opts: HandlerCommonOptions::default(),
            server: "sync.example.com".to_string(),
            port: 443,
            sni: "sync.example.com".to_string(),
            authority: "sync.example.com".to_string(),
            key_epoch: 1,
            server_public_key: [0x11u8; 32],
            user_id: [1, 2, 3, 4, 5, 6, 7, 8],
            user_secret: ZeroizedSecret32([0x22u8; 32]),
            shaping_enabled: true,
            udp: false,
            allow_udp_443: false,
            client_fingerprint: ClientFingerprint::Rustls,
            credential_carrier: CredentialCarrier::Cookie,
            channel_paths: Vec::new(),
            noise_paths: Vec::new(),
            noise_streams_enabled: true,
            conn_lifetime_enabled: true,
            prewarm_enabled: true,
            shape_adv: ShapeAdvConfig::default(),
            root_certs: RootCertStore::empty(),
            profile_public_keys: None,
            profile_state_path: None,
        })
        .unwrap();
        assert!(!h_v1.support_udp().await);
        // D2 (v1.3): ALL clients unconditionally use Version = 0x03 regardless of `udp: false/true`!
        assert_eq!(h_v1.protocol_version(), PROTOCOL_VERSION_V1_2);

        // 2. Explicit `udp: true` switches to Version = 0x02 and support_udp() == true
        let h_v2 = Handler::new(HandlerOptions {
            name: "kite-v2".to_string(),
            common_opts: HandlerCommonOptions::default(),
            server: "sync.example.com".to_string(),
            port: 443,
            sni: "sync.example.com".to_string(),
            authority: "sync.example.com".to_string(),
            key_epoch: 1,
            server_public_key: [0x11u8; 32],
            user_id: [1, 2, 3, 4, 5, 6, 7, 8],
            user_secret: ZeroizedSecret32([0x22u8; 32]),
            shaping_enabled: true,
            udp: true,
            allow_udp_443: false,
            client_fingerprint: ClientFingerprint::Auto,
            credential_carrier: CredentialCarrier::Cookie,
            channel_paths: Vec::new(),
            noise_paths: Vec::new(),
            noise_streams_enabled: true,
            conn_lifetime_enabled: true,
            prewarm_enabled: true,
            shape_adv: ShapeAdvConfig::default(),
            root_certs: RootCertStore::empty(),
            profile_public_keys: None,
            profile_state_path: None,
        })
        .unwrap();
        assert!(h_v2.support_udp().await);
        assert_eq!(h_v2.protocol_version(), PROTOCOL_VERSION_V1_2);

        // 3. P1-1 & v1.2 P0 #3: Fake-IP multi-target reverse map restores unique domain on port,
        //    AND marks port Ambiguous when two distinct domains share the same port (zero cross-talk)!
        let mut rmap = FakeIpReverseMap::new(Some(SocksAddr::Domain("dns.google".to_string(), 53)));
        rmap.record_outbound(
            &SocksAddr::Domain("stun.example.com".to_string(), 3478),
            None,
        );
        assert_eq!(
            rmap.restore_src_addr(&TargetAddr::Ipv4(std::net::Ipv4Addr::new(8, 8, 8, 8)), 53),
            SocksAddr::Domain("dns.google".to_string(), 53)
        );
        assert_eq!(
            rmap.restore_src_addr(&TargetAddr::Ipv4(std::net::Ipv4Addr::new(93, 184, 216, 34)), 3478),
            SocksAddr::Domain("stun.example.com".to_string(), 3478)
        );
        // Second distinct domain on port 53 -> port 53 becomes Ambiguous, never misattributes to domain B!
        rmap.record_outbound(
            &SocksAddr::Domain("one.one.one.one".to_string(), 53),
            None,
        );
        assert_eq!(
            rmap.restore_src_addr(&TargetAddr::Ipv4(std::net::Ipv4Addr::new(8, 8, 8, 8)), 53),
            SocksAddr::Ip(SocketAddr::new(
                IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8)),
                53
            ))
        );
        // Bounded LRU <= 256 for BOTH `by_ip_port` AND `by_port` (v1.3 #12)
        for i in 0..300u32 {
            let ip = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, (i >> 8) as u8, (i & 0xff) as u8));
            rmap.record_outbound(&SocksAddr::Ip(SocketAddr::new(ip, 5000)), Some(ip));
            rmap.record_outbound(
                &SocksAddr::Domain(format!("d{i}.example.com"), (1000 + i) as u16),
                None,
            );
        }
        assert!(rmap.by_ip_port.len() <= FAKE_IP_REVERSE_CAP);
        assert!(rmap.by_port.len() <= FAKE_IP_REVERSE_CAP);

        // 4. §5.4 NodeFailureBackoff: 3 consecutive failures trigger exponential backoff 1s -> 2s -> 4s
        let mut bo = NodeFailureBackoff::new();
        assert!(bo.check_backoff().is_none());
        bo.record_failure();
        assert!(bo.check_backoff().is_none());
        bo.record_failure();
        assert!(bo.check_backoff().is_none());
        bo.record_failure();
        let d1 = bo.check_backoff().expect("3rd failure must arm 1s backoff");
        assert!(d1 <= Duration::from_secs(1));
        bo.record_failure();
        let d2 = bo.check_backoff().expect("4th failure must arm 2s backoff");
        assert!(d2 > Duration::from_secs(1) && d2 <= Duration::from_secs(2));
        bo.record_success();
        assert!(bo.check_backoff().is_none());
    }

    /// v1.3 P0 #2: Regression test proving `LazyKiteStream` NEVER sends the first packet twice
    /// when `poll_read` advances a write-triggered dial to `Ready` before the next `poll_write`!
    #[tokio::test]
    async fn test_v1_3_lazy_kite_stream_no_duplicate_first_write_when_read_completes_dial() {
        use kite_core::credit::GlobalCreditBudget;
        use kite_core::transport::{
            ConnectionAbortHandle, CountingIo, KiteServerCarrier, build_h2_client_builder,
            build_h2_server_builder,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (cli_io, srv_io) = tokio::io::duplex(512 * 1024);
        let (c_cli, cli_cnt) = CountingIo::new(cli_io);
        let (c_srv, srv_cnt) = CountingIo::new(srv_io);
        let (cli_abort, cli_abort_rx) = ConnectionAbortHandle::new();
        let (srv_abort, srv_abort_rx) = ConnectionAbortHandle::new();

        let (srv_tx, srv_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let mut h2_srv = build_h2_server_builder()
                .handshake::<_, Bytes>(c_srv)
                .await
                .unwrap();
            let (req, mut resp) = h2_srv.accept().await.unwrap().unwrap();
            let send_s = resp.send_response(http::Response::new(()), false).unwrap();
            let _ = srv_tx.send((send_s, req.into_body()));
            tokio::select! {
                _ = srv_abort_rx => {}
                _ = async { while h2_srv.accept().await.is_some() {} } => {}
            }
        });

        let (mut h2_cli, h2_conn) = build_h2_client_builder()
            .handshake::<_, Bytes>(c_cli)
            .await
            .unwrap();
        tokio::spawn(async move {
            tokio::select! {
                _ = cli_abort_rx => {}
                _ = h2_conn => {}
            }
        });
        let req = http::Request::builder()
            .method(http::Method::POST)
            .uri("https://sync.example.com/v1/sync/channel")
            .body(())
            .unwrap();
        let (resp_fut, cli_send) = h2_cli.send_request(req, false).unwrap();
        let (srv_send, srv_recv) = srv_rx.await.unwrap();
        let cli_recv = resp_fut.await.unwrap().into_body();

        let (_srv_carrier, mut inc_rx) = KiteServerCarrier::spawn_with_version(
            srv_send,
            srv_recv,
            srv_cnt,
            srv_abort,
            TierManifest::v1_2_low_overhead(),
            false,
            GlobalCreditBudget::new(),
            None,
            Duration::from_secs(10),
            PROTOCOL_VERSION_V1_2,
        );
        let cli_carrier = KiteClientCarrier::from_h2_channel_streams_with_version(
            h2_cli,
            cli_send,
            cli_recv,
            cli_cnt,
            cli_abort,
            TierManifest::v1_2_low_overhead(),
            false,
            None,
            None,
            None,
            Duration::from_secs(10),
            PROTOCOL_VERSION_V1_2,
        );

        // Simulate `LazyKiteStream` in `Dialing { triggered_by_write: true }` carrying "HELLO-ONCE"
        let (dial_gate_tx, dial_gate_rx) = tokio::sync::oneshot::channel::<()>();
        let dial_fut: LazyDialFuture = Box::pin(async move {
            let _ = dial_gate_rx.await;
            let s = cli_carrier
                .open_stream(
                    TargetAddr::Ipv4(std::net::Ipv4Addr::LOCALHOST),
                    8080,
                    Bytes::from_static(b"HELLO-ONCE"),
                )
                .await
                .map_err(|e| io::Error::other(e.to_string()))?;
            Ok((s, 10usize))
        });

        let mut lazy = LazyKiteStream(Mutex::new(LazyStreamState::Dialing {
            fut: dial_fut,
            triggered_by_write: true,
        }));

        // Server reads everything the client sends and replies "DONE"
        let srv_task = tokio::spawn(async move {
            let mut inc = inc_rx.recv().await.unwrap();
            let mut got = Vec::new();
            inc.stream.read_to_end(&mut got).await.unwrap();
            inc.stream.write_all(b"DONE").await.unwrap();
            inc.stream.shutdown().await.unwrap();
            got
        });

        // Release dial gate, then drive `poll_read` FIRST so `poll_read` moves `Dialing -> Ready`!
        let _ = dial_gate_tx.send(());
        let mut rbuf_arr = [0u8; 16];
        let mut rbuf = ReadBuf::new(&mut rbuf_arr);
        let waker = futures::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        for _ in 0..50 {
            let _ = Pin::new(&mut lazy).poll_read(&mut cx, &mut rbuf);
            if matches!(*lazy.0.lock().unwrap(), LazyStreamState::Ready { .. }) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(matches!(
            *lazy.0.lock().unwrap(),
            LazyStreamState::Ready {
                pending_early_ack: Some(10),
                ..
            }
        ));

        // Now caller retries `write(b"HELLO-ONCE")` -> MUST return Ok(10) WITHOUT sending it again!
        let n = lazy.write(b"HELLO-ONCE").await.unwrap();
        assert_eq!(n, 10);
        lazy.shutdown().await.unwrap();

        let mut reply = Vec::new();
        lazy.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"DONE");

        let server_received = srv_task.await.unwrap();
        assert_eq!(
            server_received, b"HELLO-ONCE",
            "server MUST receive first packet EXACTLY ONCE (never duplicated!)"
        );
    }

    /// v1.3 P0 #2: Regression test proving `LazyKiteOutboundDatagram` NEVER hangs when split
    /// and the reader polls `Stream::poll_next` FIRST while state is `Pending`!
    #[tokio::test]
    async fn test_v1_3_lazy_udp_datagram_split_reader_polls_first_no_hang() {
        use futures::{SinkExt, StreamExt};
        use kite_core::credit::GlobalCreditBudget;
        use kite_core::transport::{
            ConnectionAbortHandle, CountingIo, KiteServerCarrier, build_h2_client_builder,
            build_h2_server_builder,
        };

        let (cli_io, srv_io) = tokio::io::duplex(512 * 1024);
        let (c_cli, cli_cnt) = CountingIo::new(cli_io);
        let (c_srv, srv_cnt) = CountingIo::new(srv_io);
        let (cli_abort, cli_abort_rx) = ConnectionAbortHandle::new();
        let (srv_abort, srv_abort_rx) = ConnectionAbortHandle::new();

        let (srv_tx, srv_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let mut h2_srv = build_h2_server_builder()
                .handshake::<_, Bytes>(c_srv)
                .await
                .unwrap();
            let (req, mut resp) = h2_srv.accept().await.unwrap().unwrap();
            let send_s = resp.send_response(http::Response::new(()), false).unwrap();
            let _ = srv_tx.send((send_s, req.into_body()));
            tokio::select! {
                _ = srv_abort_rx => {}
                _ = async { while h2_srv.accept().await.is_some() {} } => {}
            }
        });

        let (mut h2_cli, h2_conn) = build_h2_client_builder()
            .handshake::<_, Bytes>(c_cli)
            .await
            .unwrap();
        tokio::spawn(async move {
            tokio::select! {
                _ = cli_abort_rx => {}
                _ = h2_conn => {}
            }
        });
        let req = http::Request::builder()
            .method(http::Method::POST)
            .uri("https://sync.example.com/v1/sync/channel")
            .body(())
            .unwrap();
        let (resp_fut, cli_send) = h2_cli.send_request(req, false).unwrap();
        let (srv_send, srv_recv) = srv_rx.await.unwrap();
        let cli_recv = resp_fut.await.unwrap().into_body();

        let (_srv_carrier, mut inc_rx) = KiteServerCarrier::spawn_with_version(
            srv_send,
            srv_recv,
            srv_cnt,
            srv_abort,
            TierManifest::v1_2_low_overhead(),
            false,
            GlobalCreditBudget::new(),
            None,
            Duration::from_secs(10),
            PROTOCOL_VERSION_V1_2,
        );
        let cli_carrier = KiteClientCarrier::from_h2_channel_streams_with_version(
            h2_cli,
            cli_send,
            cli_recv,
            cli_cnt,
            cli_abort,
            TierManifest::v1_2_low_overhead(),
            false,
            None,
            None,
            None,
            Duration::from_secs(10),
            PROTOCOL_VERSION_V1_2,
        );

        // Echo UDP packets on server side (keep `u` alive until client closes so reply isn't RST-purged!)
        tokio::spawn(async move {
            let inc = inc_rx.recv().await.unwrap();
            let mut u = inc.stream.into_udp();
            while let Ok(Some((pkt, _))) = u.recv_packet().await {
                let mut reply = b"PONG:".to_vec();
                reply.extend_from_slice(&pkt.payload);
                let _ = u.try_send_packet(&KiteUdpPacket {
                    addr: pkt.addr,
                    port: pkt.port,
                    payload: Bytes::from(reply),
                });
            }
        });

        let shared = Arc::new(Mutex::new(LazyUdpShared {
            state: LazyUdpState::Dialing {
                queued_after_first: VecDeque::new(),
            },
            read_waker: None,
            flush_waker: None,
        }));
        let dgram = LazyKiteOutboundDatagram {
            shared: Arc::clone(&shared),
            local_src_addr: SocksAddr::Ip("127.0.0.1:12345".parse().unwrap()),
            allow_udp_443: false,
            reverse_map: Mutex::new(FakeIpReverseMap::new(None)),
            dropped_packets: AtomicU64::new(0),
        };

        let (mut tx, mut rx) = dgram.split();

        // Spawn reader FIRST while state is still Dialing (no Ready stream yet!)
        let reader_task = tokio::spawn(async move { rx.next().await });
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Now trigger spawned dial task and send packet -> reader MUST wake and receive reply!
        let dial_fut: LazyDialFuture = Box::pin(async move {
            let res = cli_carrier
                .try_reserve_udp_stream_slot(
                    DEFAULT_MAX_ACTIVE_STREAMS_PER_CARRIER,
                    MAX_ACTIVE_UDP_STREAMS_PER_CARRIER,
                )
                .expect("fresh carrier must grant UDP slot");
            let s = cli_carrier
                .open_stream_with_kind_and_reservation(
                    res,
                    TargetAddr::Ipv4(std::net::Ipv4Addr::new(8, 8, 8, 8)),
                    53,
                    Bytes::new(),
                    true,
                )
                .await
                .map_err(|e| io::Error::other(e.to_string()))?;
            Ok((s, 0))
        });
        LazyKiteOutboundDatagram::spawn_dial_task(shared, dial_fut);

        tx.send(ClashUdpPacket::new(
            b"dns-q".to_vec(),
            SocksAddr::Ip("127.0.0.1:12345".parse().unwrap()),
            SocksAddr::Ip("8.8.8.8:53".parse().unwrap()),
        ))
        .await
        .unwrap();

        let reply = tokio::time::timeout(Duration::from_secs(3), reader_task)
            .await
            .expect("split UDP reader MUST wake up and NEVER hang!")
            .unwrap()
            .expect("must receive UDP reply packet");
        assert_eq!(reply.data, b"PONG:dns-q");
    }
}
