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

use std::collections::HashMap;
use std::future::poll_fn;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use bytes::{Bytes, BytesMut};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{Notify, Semaphore};
use tokio::time::{timeout, timeout_at};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroize;

use kite_core::credit::GlobalCreditBudget;
use kite_core::crypto::{
    SessionToken, compute_server_mac_for_version, compute_server_mac_v3, decode_strict_b64url,
    encode_auth_response_json, encode_one_step_etag, normalize_authority, open_auth_header_v3,
    open_auth_token_with_method, open_early_envelope_v3, run_matched_dummy_step1_kem_with_method,
};
use kite_core::frame::{ErrCode, PROFILE_PUSH_PAYLOAD_LEN, RawFrame};
use kite_core::scheduler::TierManifest;
use kite_core::shape_adv::ShapeAdvConfig;
use kite_core::ssrf::{SsrfError, connect_validated};
use kite_core::transport::{
    CarrierLowatControl, CiphertextBatchEnableHandle, CiphertextBatchWriter, ConnectionAbortHandle,
    CountingIo, IncomingKiteStream, IoWakeHandle, KiteServerCarrier,
    build_h2_server_builder_preauth, configure_tcp_socket, export_tls_binding_server,
};
use kite_core::{
    AUTH_TOKEN_B64_LEN, CONTROL_ZERO_PROGRESS_TIMEOUT_MS, EARLY_ENVELOPE_MAX, EARLY_LEN_MAX,
    EARLY_LEN_MIN, EARLY_MAX_PENDING_GLOBAL_DEFAULT, EARLY_MAX_PENDING_GLOBAL_HARD_MAX,
    EARLY_READ_TIMEOUT_DEFAULT_MS, EARLY_READ_TIMEOUT_HARD_MAX_MS, H2_MAX_HEADER_LIST_SIZE,
    H2_V1_2_INITIAL_CONN_WINDOW, PATH_SYNC_CHANNEL,
    PATH_SYNC_SESSION, PREAUTH_BUDGET_BYTES_DEFAULT, PREAUTH_BUDGET_BYTES_HARD_MAX, PREAUTH_MAX_CONNS_DEFAULT,
    PREAUTH_MAX_CONNS_HARD_MAX, PROTOCOL_VERSION_V1_2, RAW_TOKEN_LEN, SESSION_TOKEN_B64_LEN,
    extract_auth_cookie_token,
};

use crate::config::CredentialStore;
use crate::cover::{
    CoverConfig, CoverMode, CoverProxyBudget, apply_cover_baseline_headers, bad_request_response,
    log_http_request, serve_h2_cover_response, serve_h2_cover_response_with_prefix,
    serve_http1_cover_connection, too_many_requests_response,
};
use crate::ratelimit::{AntiDosLimiter, MAX_CONN_AUTH_FAILURES};
use crate::stats::{ConnectionGuard, CountingTcpStream, StatsAndRegistry};
use crate::udp_proxy::{UdpNodeLimits, proxy_incoming_udp_stream};

/// Default connection limits & timeouts applied identically on `T7-OFF` and `Kite-ON` (P1-10).
pub const DEFAULT_MAX_CONNECTIONS: usize = 4_096;
pub const DEFAULT_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_H2_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_H2_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Default per-source-IP (IPv4 `/32`, IPv6 `/64`) pre-auth connection cap (v1.5 P2-3).
pub const DEFAULT_PREAUTH_MAX_CONNS_PER_IP: usize = 64;

/// Canonical per-source-IP bucket key: IPv4 `/32` (incl. IPv4-mapped IPv6), IPv6 `/64` prefix (v1.5 P2-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum IpBucketKey {
    V4([u8; 4]),
    V6Prefix64([u8; 8]),
}

fn ip_to_bucket_key(ip: IpAddr) -> IpBucketKey {
    match ip {
        IpAddr::V4(v4) => IpBucketKey::V4(v4.octets()),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpBucketKey::V4(v4.octets())
            } else {
                let o = v6.octets();
                IpBucketKey::V6Prefix64([o[0], o[1], o[2], o[3], o[4], o[5], o[6], o[7]])
            }
        }
    }
}

/// Global node-level pre-auth & `EarlyPending` resource budget governor (v1.2 C4 / §4.4 / v1.5 P2-3).
///
/// Hot-reloadable for new connections via `update_limits(...)` while rejecting any value
/// exceeding frozen hard upper bounds. All permits/bytes (including per-IP slots) are RAII-released on drop!
#[derive(Debug)]
pub struct PreAuthBudget {
    early_read_timeout_ms: AtomicU64,
    early_max_pending_global: AtomicUsize,
    preauth_budget_bytes: AtomicUsize,
    preauth_max_conns: AtomicUsize,
    preauth_max_conns_per_ip: AtomicUsize,
    pending_early_count: AtomicUsize,
    allocated_preauth_bytes: AtomicUsize,
    active_preauth_conns: AtomicUsize,
    per_ip_preauth_conns: Mutex<HashMap<IpBucketKey, usize>>,
}

impl Default for PreAuthBudget {
    fn default() -> Self {
        Self {
            early_read_timeout_ms: AtomicU64::new(EARLY_READ_TIMEOUT_DEFAULT_MS),
            early_max_pending_global: AtomicUsize::new(EARLY_MAX_PENDING_GLOBAL_DEFAULT),
            preauth_budget_bytes: AtomicUsize::new(PREAUTH_BUDGET_BYTES_DEFAULT),
            preauth_max_conns: AtomicUsize::new(PREAUTH_MAX_CONNS_DEFAULT),
            preauth_max_conns_per_ip: AtomicUsize::new(DEFAULT_PREAUTH_MAX_CONNS_PER_IP),
            pending_early_count: AtomicUsize::new(0),
            allocated_preauth_bytes: AtomicUsize::new(0),
            active_preauth_conns: AtomicUsize::new(0),
            per_ip_preauth_conns: Mutex::new(HashMap::new()),
        }
    }
}

impl PreAuthBudget {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn with_limits(
        early_read_timeout_ms: u64,
        early_max_pending_global: usize,
        preauth_budget_bytes: usize,
        preauth_max_conns: usize,
    ) -> Result<Arc<Self>, String> {
        let b = Self::new();
        b.update_limits(
            early_read_timeout_ms,
            early_max_pending_global,
            preauth_budget_bytes,
            preauth_max_conns,
        )?;
        Ok(b)
    }

    /// Hot-reload pre-auth limits for new connections, enforcing frozen §4.4 hard upper bounds.
    pub fn update_limits(
        &self,
        early_read_timeout_ms: u64,
        early_max_pending_global: usize,
        preauth_budget_bytes: usize,
        preauth_max_conns: usize,
    ) -> Result<(), String> {
        if early_read_timeout_ms == 0 || early_read_timeout_ms > EARLY_READ_TIMEOUT_HARD_MAX_MS {
            return Err(format!(
                "early_read_timeout_ms {early_read_timeout_ms} exceeds hard max {EARLY_READ_TIMEOUT_HARD_MAX_MS}"
            ));
        }
        if early_max_pending_global == 0
            || early_max_pending_global > EARLY_MAX_PENDING_GLOBAL_HARD_MAX
        {
            return Err(format!(
                "early_max_pending_global {early_max_pending_global} exceeds hard max {EARLY_MAX_PENDING_GLOBAL_HARD_MAX}"
            ));
        }
        if !(EARLY_ENVELOPE_MAX..=PREAUTH_BUDGET_BYTES_HARD_MAX).contains(&preauth_budget_bytes)
        {
            return Err(format!(
                "preauth_budget_bytes {preauth_budget_bytes} out of range {EARLY_ENVELOPE_MAX}..={PREAUTH_BUDGET_BYTES_HARD_MAX}"
            ));
        }
        if preauth_max_conns == 0 || preauth_max_conns > PREAUTH_MAX_CONNS_HARD_MAX {
            return Err(format!(
                "preauth_max_conns {preauth_max_conns} exceeds hard max {PREAUTH_MAX_CONNS_HARD_MAX}"
            ));
        }
        self.early_read_timeout_ms
            .store(early_read_timeout_ms, Ordering::Release);
        self.early_max_pending_global
            .store(early_max_pending_global, Ordering::Release);
        self.preauth_budget_bytes
            .store(preauth_budget_bytes, Ordering::Release);
        self.preauth_max_conns
            .store(preauth_max_conns, Ordering::Release);
        Ok(())
    }

    #[inline]
    pub fn early_read_timeout(&self) -> Duration {
        Duration::from_millis(self.early_read_timeout_ms.load(Ordering::Acquire))
    }

    #[inline]
    pub fn pending_early_count(&self) -> usize {
        self.pending_early_count.load(Ordering::Acquire)
    }

    #[inline]
    pub fn allocated_preauth_bytes(&self) -> usize {
        self.allocated_preauth_bytes.load(Ordering::Acquire)
    }

    /// Set per-source-IP (IPv4 /32, IPv6 /64) max concurrent pre-auth connections (v1.5 P2-3).
    pub fn set_max_conns_per_ip(&self, cap: usize) -> Result<(), String> {
        if cap == 0 || cap > PREAUTH_MAX_CONNS_HARD_MAX {
            return Err(format!(
                "preauth_max_conns_per_ip {cap} out of range 1..={PREAUTH_MAX_CONNS_HARD_MAX}"
            ));
        }
        self.preauth_max_conns_per_ip.store(cap, Ordering::Release);
        Ok(())
    }

    /// Atomically claim a global pre-auth connection slot (without per-IP accounting; legacy/tests).
    pub fn try_acquire_preauth_conn(self: &Arc<Self>) -> Option<PreAuthConnGuard> {
        let mut cur = self.active_preauth_conns.load(Ordering::Acquire);
        loop {
            let cap = self.preauth_max_conns.load(Ordering::Acquire);
            if cur >= cap {
                return None;
            }
            match self.active_preauth_conns.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(PreAuthConnGuard {
                        budget: Arc::clone(self),
                        ip_bucket: None,
                        active: true,
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }

    /// Atomically claim a global + per-source-IP (IPv4 `/32`, IPv6 `/64`) pre-auth slot (v1.5 P2-3).
    /// Ensures a single flooding IP (or IPv6 `/64`) can NEVER starve other clients' connections!
    pub fn try_acquire_preauth_conn_for_ip(
        self: &Arc<Self>,
        ip: IpAddr,
    ) -> Option<PreAuthConnGuard> {
        let mut cur = self.active_preauth_conns.load(Ordering::Acquire);
        loop {
            let cap = self.preauth_max_conns.load(Ordering::Acquire);
            if cur >= cap {
                return None;
            }
            match self.active_preauth_conns.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }

        let bucket = ip_to_bucket_key(ip);
        let per_ip_cap = self.preauth_max_conns_per_ip.load(Ordering::Acquire);
        {
            let mut map = self.per_ip_preauth_conns.lock().unwrap();
            let entry = map.entry(bucket).or_insert(0);
            if *entry >= per_ip_cap {
                self.active_preauth_conns.fetch_sub(1, Ordering::AcqRel);
                return None;
            }
            *entry += 1;
        }

        Some(PreAuthConnGuard {
            budget: Arc::clone(self),
            ip_bucket: Some(bucket),
            active: true,
        })
    }

    /// Atomically claim one global `EarlyPending` slot AND `reserve_bytes` from `PREAUTH_BUDGET_BYTES` (C4).
    /// Returns `None` on overload (caller immediately returns Cover 429, NOT counted as auth failure).
    pub fn try_acquire_early_pending(
        self: &Arc<Self>,
        reserve_bytes: usize,
    ) -> Option<EarlyBudgetTicket> {
        // 1. Reserve global EarlyPending slot
        let mut cur_cnt = self.pending_early_count.load(Ordering::Acquire);
        loop {
            let cap = self.early_max_pending_global.load(Ordering::Acquire);
            if cur_cnt >= cap {
                return None;
            }
            match self.pending_early_count.compare_exchange_weak(
                cur_cnt,
                cur_cnt + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur_cnt = actual,
            }
        }

        // 2. Reserve pre-auth memory bytes (roll back slot on failure)
        let mut cur_bytes = self.allocated_preauth_bytes.load(Ordering::Acquire);
        loop {
            let cap = self.preauth_budget_bytes.load(Ordering::Acquire);
            if cur_bytes.saturating_add(reserve_bytes) > cap {
                self.pending_early_count.fetch_sub(1, Ordering::AcqRel);
                return None;
            }
            match self.allocated_preauth_bytes.compare_exchange_weak(
                cur_bytes,
                cur_bytes + reserve_bytes,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(EarlyBudgetTicket {
                        budget: Arc::clone(self),
                        reserved_bytes: reserve_bytes,
                    });
                }
                Err(actual) => cur_bytes = actual,
            }
        }
    }
}

pub struct PreAuthConnGuard {
    budget: Arc<PreAuthBudget>,
    ip_bucket: Option<IpBucketKey>,
    active: bool,
}

impl PreAuthConnGuard {
    pub fn release(&mut self) {
        if self.active {
            self.active = false;
            if let Some(bucket) = self.ip_bucket.take() {
                let mut map = self.budget.per_ip_preauth_conns.lock().unwrap();
                if let Some(cnt) = map.get_mut(&bucket) {
                    *cnt = cnt.saturating_sub(1);
                    if *cnt == 0 {
                        map.remove(&bucket);
                    }
                }
            }
            self.budget
                .active_preauth_conns
                .fetch_sub(1, Ordering::AcqRel);
        }
    }
}

impl Drop for PreAuthConnGuard {
    fn drop(&mut self) {
        self.release();
    }
}

pub struct EarlyBudgetTicket {
    budget: Arc<PreAuthBudget>,
    reserved_bytes: usize,
}

impl Drop for EarlyBudgetTicket {
    fn drop(&mut self) {
        self.budget
            .allocated_preauth_bytes
            .fetch_sub(self.reserved_bytes, Ordering::AcqRel);
        self.budget
            .pending_early_count
            .fetch_sub(1, Ordering::AcqRel);
    }
}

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
    /// Node-wide v1.2 `EarlyPending` & pre-auth budget governor (C4 / §4.4).
    pub preauth_budget: Arc<PreAuthBudget>,
    /// Node-wide UDP resource governor, DNS cache, and anti-abuse rate limits (v1.2 P1 #11/#12).
    pub udp_limits: Arc<UdpNodeLimits>,
    pub limiter: AntiDosLimiter,
    /// v1.0 (`0x01`) shaping manifest (frozen `baseline_v1()`).
    pub manifest: TierManifest,
    /// v1.4 (`0x03`) continuous traffic-shaping manifest (`v1_4_continuous()`, `tier_id: 3`, D2).
    pub manifest_v1_2: TierManifest,
    /// Same-process Cover backend configuration (BuiltinHtml / StaticDir / ReverseProxy; v1.4 D7).
    pub cover: CoverConfig,
    /// Independent resource budget strictly for Cover `reverse_proxy` (V1.6 P0-3: isolated from 0x03 auth!).
    pub cover_budget: Arc<CoverProxyBudget>,
    /// Hot-reloadable advanced shaping parameters exposed from TOML config (v1.5 P1-5, V1.6 P2).
    pub shape_adv: Arc<ArcSwap<ShapeAdvConfig>>,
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
            preauth_budget: PreAuthBudget::new(),
            udp_limits: UdpNodeLimits::default_production(),
            limiter: AntiDosLimiter::default_production(),
            manifest: TierManifest::baseline_v1(),
            manifest_v1_2: TierManifest::v1_4_continuous(),
            cover: CoverConfig::default(),
            cover_budget: CoverProxyBudget::new(),
            shape_adv: Arc::new(ArcSwap::from_pointee(ShapeAdvConfig::default())),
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

/// Per-physical-connection private authentication state (NO global session map! §3.4, §4.2 C1).
enum ConnAuthState {
    Unauth,
    Authed {
        version: u8,
        user_id: [u8; 8],
        user_name: String,
        secret_hash: [u8; 32],
        session_token: SessionToken,
    },
    /// v1.2 (`0x03`) single-owner claim while reading `EarlyEnvelope` (mutually exclusive with GET & other POSTs).
    /// Any failure transitions strictly to `Closed` (NEVER back to `Unauth`!).
    EarlyPending {
        owner_id: u64,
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
    next_owner_id: u64,
}

impl ConnContext {
    fn new() -> Self {
        Self {
            state: ConnAuthState::Unauth,
            auth_failures: 0,
            next_owner_id: 1,
        }
    }
}

/// C1 RAII guard owning `EarlyPending` state transition, global pending slot, and pre-auth memory budget.
/// If dropped without calling `commit()`, atomically transitions `EarlyPending(owner) -> Closed`!
struct EarlyPendingGuard {
    owner_id: u64,
    conn_ctx: Arc<Mutex<ConnContext>>,
    budget_ticket: Option<EarlyBudgetTicket>,
    committed: bool,
}

impl EarlyPendingGuard {
    fn commit(&mut self) {
        self.committed = true;
        self.budget_ticket = None;
    }
}

impl Drop for EarlyPendingGuard {
    fn drop(&mut self) {
        self.budget_ticket = None;
        if !self.committed {
            let mut ctx = self.conn_ctx.lock().unwrap();
            if matches!(ctx.state, ConnAuthState::EarlyPending { owner_id } if owner_id == self.owner_id)
            {
                ctx.state = ConnAuthState::Closed;
            }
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
        if !self.conn_cancel.is_cancelled()
            && let Some(c) = self.slot.lock().unwrap().take() {
                c.abort();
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
        // V1.7 P1-11: Acquire per-source-IP & global pre-auth slot BEFORE TLS handshake and
        // global connection permit so unauthenticated TLS floods from one IP cannot starve others!
        let Some(preauth_slot) = opts
            .preauth_budget
            .try_acquire_preauth_conn_for_ip(peer_addr.ip())
        else {
            tracing::warn!(
                peer = %peer_addr,
                "preauth connection cap (global or per-IP) reached before TLS; dropping TCP"
            );
            drop(tcp);
            continue;
        };
        let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
            tracing::warn!(
                peer = %peer_addr,
                max_connections = opts.max_connections,
                "max_connections reached; dropping incoming TCP"
            );
            drop(preauth_slot);
            drop(tcp);
            continue;
        };
        configure_tcp_socket(&tcp);
        let lowat_ctrl = CarrierLowatControl::from_tcp_stream(&tcp);
        let acceptor = acceptor.clone();
        let opts = opts.clone();
        tokio::spawn(async move {
            let _conn_permit = permit;
            let (batched_tcp, batch_enable) = CiphertextBatchWriter::new(tcp);
            match timeout(opts.tls_handshake_timeout, acceptor.accept(batched_tcp)).await {
                Ok(Ok(tls_stream)) => {
                    // V1.6.1 P0-1: Keep CiphertextBatchWriter disabled (0 bytes allocated) for
                    // unauthenticated & Cover connections; enable ONLY once promoted to ChannelActive!
                    // Kite v1.4 D6 Hard Security Redline:
                    // ONLY `TLSv1_3` + `ALPN == h2` may export the TLS 1.3 Exporter binding and
                    // enter Kite authentication. `TLS 1.2 + h2` and ALL `http/1.1` / no-ALPN
                    // connections route strictly to Cover (0 KEM, 0 Exporter, 0 Kite upgrade)!
                    let negotiated_alpn = tls_stream.get_ref().1.alpn_protocol().map(|p| p.to_vec());
                    let negotiated_ver = tls_stream.get_ref().1.protocol_version();
                    let is_tls13_h2 = negotiated_ver == Some(rustls::ProtocolVersion::TLSv1_3)
                        && negotiated_alpn.as_deref() == Some(b"h2");
                    if !is_tls13_h2 {
                        if negotiated_alpn.as_deref() == Some(b"h2") {
                            serve_h2_cover_only(
                                tls_stream,
                                peer_addr,
                                opts.cover.clone(),
                                Arc::clone(&opts.cover_budget),
                                opts.h2_handshake_timeout,
                                opts.h2_idle_timeout,
                            )
                            .await;
                        } else {
                            serve_http1_cover_connection(
                                tls_stream,
                                opts.cover.clone(),
                                Arc::clone(&opts.cover_budget),
                                opts.h2_handshake_timeout,
                            )
                            .await;
                        }
                        drop(preauth_slot);
                        lowat_ctrl.close();
                        return;
                    }
                    let tls_binding = match export_tls_binding_server(tls_stream.get_ref().1) {
                        Ok(b) => b,
                        Err(_) => {
                            drop(preauth_slot);
                            lowat_ctrl.close();
                            return;
                        }
                    };
                    let (counting_tls, written_counter, io_wake) =
                        CountingIo::new_with_io_wake(tls_stream);
                    handle_h2_connection_with_controls(
                        counting_tls,
                        peer_addr,
                        tls_binding,
                        written_counter,
                        opts,
                        Some(preauth_slot),
                        lowat_ctrl,
                        Some(io_wake),
                        Some(batch_enable),
                    )
                    .await;
                }
                Ok(Err(e)) => {
                    drop(preauth_slot);
                    lowat_ctrl.close();
                    tracing::debug!(peer = %peer_addr, error = %e, "tls handshake failed");
                }
                Err(_) => {
                    drop(preauth_slot);
                    lowat_ctrl.close();
                    tracing::debug!(peer = %peer_addr, "tls handshake timed out");
                }
            }
        });
    }
}

/// Cover-only HTTP/2 driver for downgraded `TLS 1.2 + h2` connections (Kite v1.4 D6 redline).
/// NEVER exports TLS Exporter, NEVER runs Kite authentication, NEVER expands H2 windows.
async fn serve_h2_cover_only<IO>(
    io: IO,
    peer_addr: SocketAddr,
    cover_cfg: CoverConfig,
    cover_budget: Arc<CoverProxyBudget>,
    handshake_timeout: Duration,
    idle_timeout: Duration,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut h2_conn = match timeout(
        handshake_timeout,
        build_h2_server_builder_preauth().handshake(io),
    )
    .await
    {
        Ok(Ok(c)) => c,
        _ => return,
    };

    while let Ok(Some(Ok((req, respond)))) = timeout(idle_timeout, h2_conn.accept()).await {
        let cfg = cover_cfg.clone();
        let budget = Arc::clone(&cover_budget);
        tokio::spawn(async move {
            serve_h2_cover_response(req, respond, &cfg, &budget).await;
        });
    }
    tracing::debug!(peer = %peer_addr, "closed TLS 1.2 + h2 cover-only connection");
}

/// Extract the `0x03` / `0x01` POST credential with v1.4 dual-compatibility:
/// 1. Prefer `Cookie: ...; __k=<123..=160 B64URL>` (across all HTTP/2 `cookie` header fields; D5).
/// 2. Fall back to legacy `Authorization: Bearer <token>` for rolling upgrade compatibility.
fn extract_presented_post_credential(headers: &HeaderMap) -> Option<String> {
    for val in headers.get_all("cookie") {
        if let Ok(s) = val.to_str()
            && let Some(tok_123) = extract_auth_cookie_token(s) {
                return Some(tok_123.to_string());
            }
    }
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(|s| s.to_string())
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
    let Some(preauth_slot) = opts
        .preauth_budget
        .try_acquire_preauth_conn_for_ip(peer_addr.ip())
    else {
        tracing::warn!(peer = %peer_addr, "preauth connection cap reached; dropping connection");
        return;
    };
    handle_h2_connection_with_controls(
        io,
        peer_addr,
        tls_binding,
        written_counter,
        opts,
        Some(preauth_slot),
        CarrierLowatControl::default(),
        None,
        None,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn handle_h2_connection_with_controls<IO>(
    io: IO,
    peer_addr: SocketAddr,
    tls_binding: [u8; 32],
    written_counter: Arc<AtomicU64>,
    opts: KiteServerOptions,
    preauth_slot: Option<PreAuthConnGuard>,
    lowat_ctrl: CarrierLowatControl,
    io_wake: Option<IoWakeHandle>,
    batch_enable: Option<CiphertextBatchEnableHandle>,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // C4 (v1.3 #5): Pre-auth slot is ALREADY held during H2 handshake!
    let preauth_conn_slot: Arc<Mutex<Option<PreAuthConnGuard>>> =
        Arc::new(Mutex::new(preauth_slot));

    // C4 (v1.3 #5): Start H2 server at 64 KiB stream & connection window before authentication;
    // expand dynamically to 48 MiB / 64 MiB immediately once promoted to ChannelActive!
    let mut h2_conn = match timeout(
        opts.h2_handshake_timeout,
        build_h2_server_builder_preauth().handshake(io),
    )
    .await
    {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            lowat_ctrl.close();
            tracing::debug!(peer = %peer_addr, error = %e, "h2 server handshake failed");
            return;
        }
        Err(_) => {
            lowat_ctrl.close();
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
    let expand_h2_window_pending = Arc::new(AtomicBool::new(false));

    loop {
        if expand_h2_window_pending.swap(false, Ordering::AcqRel) {
            // V1.6 P1-1 / P1-9: Initial stream window is already 48 MiB from pre-auth handshake
            // (memory bounded by 64 KiB conn window), so post-auth only expands the connection
            // window via WINDOW_UPDATE — zero redundant server SETTINGS, zero client 26 B ACK!
            h2_conn.set_target_window_size(H2_V1_2_INITIAL_CONN_WINDOW);
        }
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
                // P0-A + C4: Carrier/auth state changed; expand H2 window if pending and re-evaluate idle timer.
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
                let preauth_conn_slot = Arc::clone(&preauth_conn_slot);
                let expand_win = Arc::clone(&expand_h2_window_pending);
                let req_lowat = lowat_ctrl.clone();
                let req_io_wake = io_wake.clone();
                let req_batch_enable = batch_enable.clone();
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
                        preauth_conn_slot,
                        expand_win,
                        req_lowat,
                        req_io_wake,
                        req_batch_enable,
                        opts,
                    )
                    .await;
                });
            }
        }
    }

    lowat_ctrl.close();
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
    preauth_conn_slot: Arc<Mutex<Option<PreAuthConnGuard>>>,
    expand_h2_window_pending: Arc<AtomicBool>,
    lowat_ctrl: CarrierLowatControl,
    io_wake: Option<IoWakeHandle>,
    batch_enable: Option<CiphertextBatchEnableHandle>,
    opts: KiteServerOptions,
) {
    let method = req.method().clone();
    let path_raw = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| req.uri().path().to_string());
    let headers = req.headers().clone();
    let is_reverse_proxy = matches!(opts.cover.mode, CoverMode::ReverseProxy(_));

    // Stage 1 (cheap per-IP rate limit, identical on T7-OFF and Kite-ON)
    if !opts.limiter.allow_cheap(peer_addr.ip()) {
        let (r, b) = too_many_requests_response(&method, &path_raw, &headers);
        send_simple_response(respond, r, b);
        return;
    }

    // Per-connection failure cap (3 failures -> 429 on BuiltinHtml/StaticDir for T7 equivalence;
    // in ReverseProxy mode skip KEM cleanly and forward straight to Cover to eliminate any 4th-request oracle! V1.6.1 P1-3)
    let auth_failures_now = conn_ctx.lock().unwrap().auth_failures;
    if auth_failures_now >= MAX_CONN_AUTH_FAILURES {
        if is_reverse_proxy {
            serve_h2_cover_response(req, respond, &opts.cover, &opts.cover_budget).await;
            return;
        }
        let (r, b) = too_many_requests_response(&method, &path_raw, &headers);
        send_simple_response(respond, r, b);
        return;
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
            serve_h2_cover_response(req, respond, &opts.cover, &opts.cover_budget).await;
            return;
        };

        // Stage 3: strict 123-char Base64URL pre-check BEFORE touching Stage 4 KEM quota
        let decoded_raw = if tok.len() == AUTH_TOKEN_B64_LEN {
            decode_strict_b64url(tok).ok().filter(|v| v.len() == RAW_TOKEN_LEN)
        } else {
            None
        };
        let Some(raw_92) = decoded_raw else {
            // Failed Stage 3 -> Cover unmodified, does NOT consume Stage 4 KEM quota!
            serve_h2_cover_response(req, respond, &opts.cover, &opts.cover_budget).await;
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
            if record_auth_failure_atomic(&conn_ctx) && !is_reverse_proxy {
                let (r, b) = too_many_requests_response(&method, &path_raw, &headers);
                send_simple_response(respond, r, b);
            } else {
                serve_h2_cover_response(req, respond, &opts.cover, &opts.cover_budget).await;
            }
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
                if record_auth_failure_atomic(&conn_ctx) && !is_reverse_proxy {
                    let (r, b) = too_many_requests_response(&method, &path_raw, &headers);
                    send_simple_response(respond, r, b);
                } else {
                    serve_h2_cover_response(req, respond, &opts.cover, &opts.cover_budget).await;
                }
                return;
            }
        };

        let Some(user_rec) = creds.users.get(&opened.user_id) else {
            if record_auth_failure_atomic(&conn_ctx) && !is_reverse_proxy {
                let (r, b) = too_many_requests_response(&method, &path_raw, &headers);
                send_simple_response(respond, r, b);
            } else {
                serve_h2_cover_response(req, respond, &opts.cover, &opts.cover_budget).await;
            }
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
                serve_h2_cover_response(req, respond, &opts.cover, &opts.cover_budget).await;
                return;
            }
        };

        // Transition connection-private state: UNAUTH -> AUTHED (only if still UNAUTH)
        let transition_err: Option<bool> = {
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
                    None
                }
                _ => {
                    let over = ctx.auth_failures >= MAX_CONN_AUTH_FAILURES;
                    if !over {
                        ctx.auth_failures = ctx.auth_failures.saturating_add(1);
                    }
                    Some(over)
                }
            }
        };
        if let Some(over) = transition_err {
            if over && !is_reverse_proxy {
                let (r, b) = too_many_requests_response(&method, &path_raw, &headers);
                send_simple_response(respond, r, b);
            } else {
                serve_h2_cover_response(req, respond, &opts.cover, &opts.cover_budget).await;
            }
            return;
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

    // Route 2: POST (ANY path for 0x03 credential-based upgrade per v1.4 D4/D5;
    // legacy `/v1/sync/channel` also retains 43-char 0x01 SessionToken 2-step compatibility!)
    // - 123-char AuthToken (via Cookie `__k=<123..160>` OR legacy `Authorization: Bearer <123>`)
    //   -> Kite v1.4 (`0x03`) true 3-RTT EarlyEnvelope with `path_raw` bound into AAD (C1/C4/C5/D4)
    // - 43-char SessionToken on `/v1/sync/channel` -> Kite v1.0 (`0x01`) 2-step flow (frozen)
    // - Any other POST (missing or non-credential) -> falls through cleanly to Cover!
    let presented_post = if method == Method::POST {
        extract_presented_post_credential(&headers)
    } else {
        None
    };
    let is_v3_post_candidate =
        presented_post.as_deref().is_some_and(|t| t.len() == AUTH_TOKEN_B64_LEN);
    let is_v1_post_candidate = path_raw == PATH_SYNC_CHANNEL
        && presented_post
            .as_deref()
            .is_some_and(|t| t.len() == SESSION_TOKEN_B64_LEN);

    if method == Method::POST && (is_v3_post_candidate || is_v1_post_candidate) {
        let authority_host = req.uri().authority().map(|a| a.as_str().to_string());
        let presented = presented_post.as_deref();

        let (
            authed_version,
            authed_user_id,
            user_name,
            authed_secret_hash,
            one_step_etag,
            recv_stream,
            prelude_frame,
            prelude_tail,
        ) = if let Some(tok) = presented.filter(|t| t.len() == AUTH_TOKEN_B64_LEN) {
            // Stage 3: strict 123-char canonical Base64URL pre-check BEFORE KEM quota (P1 #14: NEVER counts auth failure!)
            let decoded_raw = decode_strict_b64url(tok)
                .ok()
                .filter(|v| v.len() == RAW_TOKEN_LEN);
            let Some(raw_92) = decoded_raw else {
                serve_h2_cover_response(req, respond, &opts.cover, &opts.cover_budget).await;
                return;
            };

            // Stage 4: heavy-crypto resource gate (identical on T7-OFF and Kite-ON).
            // V1.8 P1-10: In ReverseProxy mode, KEM per-IP rate-limit hits skip KEM and forward
            // identically to Cover upstream so 6+ rapid valid-format fake `__k` cookies NEVER leak a 429 oracle!
            let Some(kem_permit) = opts.limiter.try_acquire_kem(peer_addr.ip()) else {
                tracing::warn!(peer = %peer_addr, "KEM rate-limit triggered on 3-RTT POST");
                if is_reverse_proxy {
                    serve_h2_cover_response(req, respond, &opts.cover, &opts.cover_budget).await;
                } else {
                    let (r, b) = too_many_requests_response(&method, &path_raw, &headers);
                    send_simple_response(respond, r, b);
                }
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
                drop(kem_permit);
                if record_auth_failure_atomic(&conn_ctx) && !is_reverse_proxy {
                    let (r, b) = too_many_requests_response(&method, &path_raw, &headers);
                    send_simple_response(respond, r, b);
                } else {
                    serve_h2_cover_response(req, respond, &opts.cover, &opts.cover_budget).await;
                }
                return;
            }

            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let creds = opts.credentials.load();
            // D4: open_auth_header_v3 accepts ONLY Version == 0x03 and binds the exact `path_raw` in AAD!
            let opened = match open_auth_header_v3(
                tok,
                &authority_norm,
                &path_raw,
                &tls_binding,
                now_unix,
                |ep| creds.key_epochs.get(&ep).copied(),
                |uid| creds.users.get(uid).map(|u| u.secret),
            ) {
                Ok(o) => o,
                Err(_) => {
                    drop(kem_permit);
                    if record_auth_failure_atomic(&conn_ctx) && !is_reverse_proxy {
                        let (r, b) = too_many_requests_response(&method, &path_raw, &headers);
                        send_simple_response(respond, r, b);
                    } else {
                        // V1.6 P1-6 + V1.6.1 P1-3: Stream full POST body identically to non-__k Cover reverse_proxy!
                        serve_h2_cover_response(req, respond, &opts.cover, &opts.cover_budget).await;
                    }
                    return;
                }
            };

            let Some(user_rec) = creds.users.get(&opened.user_id) else {
                drop(kem_permit);
                if record_auth_failure_atomic(&conn_ctx) && !is_reverse_proxy {
                    let (r, b) = too_many_requests_response(&method, &path_raw, &headers);
                    send_simple_response(respond, r, b);
                } else {
                    serve_h2_cover_response(req, respond, &opts.cover, &opts.cover_budget).await;
                }
                return;
            };
            let uname = user_rec.name.clone();
            let shash = user_rec.secret_hash;

            // C4 (§4.4): Reserve global EarlyPending slot + pre-auth memory budget BEFORE claiming EarlyPending.
            // Over-budget returns Cover 429 immediately, NOT counted as auth failure!
            let Some(budget_ticket) = opts
                .preauth_budget
                .try_acquire_early_pending(EARLY_ENVELOPE_MAX)
            else {
                drop(kem_permit);
                tracing::warn!(peer = %peer_addr, "EarlyPending / pre-auth budget saturated; returning 429");
                let (r, b) = too_many_requests_response(&method, &path_raw, &headers);
                send_simple_response(respond, r, b);
                return;
            };

            // C1 (§4.2): Atomically claim `Unauth -> EarlyPending(owner_id)` BEFORE reading body.
            let claim_res: Result<u64, bool> = {
                let mut ctx = conn_ctx.lock().unwrap();
                match ctx.state {
                    ConnAuthState::Unauth => {
                        let oid = ctx.next_owner_id;
                        ctx.next_owner_id = ctx.next_owner_id.saturating_add(1);
                        ctx.state = ConnAuthState::EarlyPending { owner_id: oid };
                        Ok(oid)
                    }
                    _ => {
                        let over = ctx.auth_failures >= MAX_CONN_AUTH_FAILURES;
                        if !over {
                            ctx.auth_failures = ctx.auth_failures.saturating_add(1);
                        }
                        Err(over)
                    }
                }
            };
            let owner_id = match claim_res {
                Ok(oid) => oid,
                Err(over) => {
                    drop(budget_ticket);
                    drop(kem_permit);
                    if over && !is_reverse_proxy {
                        let (r, b) = too_many_requests_response(&method, &path_raw, &headers);
                        send_simple_response(respond, r, b);
                    } else {
                        serve_h2_cover_response(req, respond, &opts.cover, &opts.cover_budget).await;
                    }
                    return;
                }
            };

            // Attach RAII EarlyPendingGuard (transitions EarlyPending(owner) -> Closed & releases budget on ANY early return!)
            let mut early_guard = EarlyPendingGuard {
                owner_id,
                conn_ctx: Arc::clone(&conn_ctx),
                budget_ticket: Some(budget_ticket),
                committed: false,
            };

            // §4.4: Release KEM permit AFTER claiming EarlyPending and BEFORE awaiting EarlyEnvelope bytes!
            drop(kem_permit);

            // Absolute read deadline from claim instant (NOT idle reset!)
            let read_deadline =
                tokio::time::Instant::from_std(Instant::now() + opts.preauth_budget.early_read_timeout());
            let mut recv_stream = req.into_body();
            let mut early_buf = BytesMut::with_capacity(2048);
            let mut expected_total: Option<usize> = None;

            loop {
                if let Some(need) = expected_total
                    && early_buf.len() >= need {
                        break;
                    }
                match timeout_at(read_deadline, recv_stream.data()).await {
                    Ok(Some(Ok(chunk))) => {
                        let n = chunk.len();
                        if n > 0 {
                            early_buf.extend_from_slice(&chunk);
                            let _ = recv_stream.flow_control().release_capacity(n);
                        }
                        if expected_total.is_none() && early_buf.len() >= 2 {
                            let early_len = u16::from_be_bytes([early_buf[0], early_buf[1]]) as usize;
                            if !(EARLY_LEN_MIN..=EARLY_LEN_MAX).contains(&early_len) {
                                drop(early_guard);
                                if record_auth_failure_atomic(&conn_ctx) && !is_reverse_proxy {
                                    let (r, b) = too_many_requests_response(&method, &path_raw, &headers);
                                    send_simple_response(respond, r, b);
                                } else {
                                    serve_h2_cover_response_with_prefix(
                                        method,
                                        path_raw,
                                        authority_host,
                                        headers,
                                        early_buf.freeze(),
                                        recv_stream,
                                        respond,
                                        &opts.cover,
                                        &opts.cover_budget,
                                    )
                                    .await;
                                }
                                return;
                            }
                            expected_total = Some(2 + early_len);
                        }
                        if let Some(need) = expected_total
                            && early_buf.len() >= need {
                                break;
                            }
                    }
                    Ok(Some(Err(_))) | Ok(None) | Err(_) => {
                        // Premature EOF, RST, H2 error, or absolute timeout -> Closed, count failure, Cover
                        drop(early_guard);
                        if record_auth_failure_atomic(&conn_ctx) && !is_reverse_proxy {
                            let (r, b) = too_many_requests_response(&method, &path_raw, &headers);
                            send_simple_response(respond, r, b);
                        } else {
                            serve_h2_cover_response_with_prefix(
                                method,
                                path_raw,
                                authority_host,
                                headers,
                                early_buf.freeze(),
                                recv_stream,
                                respond,
                                &opts.cover,
                                &opts.cover_budget,
                            )
                            .await;
                        }
                        return;
                    }
                }
            }

            let need = expected_total.unwrap();
            // C1 (v1.3 #5): Reject BOTH `END_STREAM = 1` on the EarlyEnvelope DATA frame AND
            // a standalone empty DATA frame carrying `END_STREAM = 1` immediately following it!
            let mut saw_end_stream = recv_stream.is_end_stream();
            if !saw_end_stream {
                loop {
                    let poll_res = poll_fn(|cx| match recv_stream.poll_data(cx) {
                        Poll::Ready(item) => Poll::Ready(Some(item)),
                        Poll::Pending => Poll::Ready(None),
                    })
                    .await;
                    match poll_res {
                        None => break,
                        Some(None) => {
                            // Standalone empty DATA frame with END_STREAM=1 -> MUST reject!
                            saw_end_stream = true;
                            break;
                        }
                        Some(Some(Ok(chunk))) => {
                            let n = chunk.len();
                            if n > 0 {
                                early_buf.extend_from_slice(&chunk);
                                let _ = recv_stream.flow_control().release_capacity(n);
                            }
                            if recv_stream.is_end_stream() {
                                saw_end_stream = true;
                                break;
                            }
                        }
                        Some(Some(Err(_))) => {
                            saw_end_stream = true;
                            break;
                        }
                    }
                }
            }
            if saw_end_stream {
                drop(early_guard);
                if record_auth_failure_atomic(&conn_ctx) && !is_reverse_proxy {
                    let (r, b) = too_many_requests_response(&method, &path_raw, &headers);
                    send_simple_response(respond, r, b);
                } else {
                    serve_h2_cover_response_with_prefix(
                        method,
                        path_raw,
                        authority_host,
                        headers,
                        early_buf.freeze(),
                        recv_stream,
                        respond,
                        &opts.cover,
                        &opts.cover_budget,
                    )
                    .await;
                }
                return;
            }

            let early_envelope = early_buf.split_to(need).freeze();
            let prelude_tail = early_buf.freeze();

            // Decrypt EarlyEnvelope and run strict single-frame v3 parser (§2.3, §3.3, C5)
            let early_pt = match open_early_envelope_v3(&opened, &early_envelope) {
                Ok(pt) => pt,
                Err(_) => {
                    drop(early_guard);
                    if record_auth_failure_atomic(&conn_ctx) && !is_reverse_proxy {
                        let (r, b) = too_many_requests_response(&method, &path_raw, &headers);
                        send_simple_response(respond, r, b);
                    } else {
                        let mut full_prefix =
                            BytesMut::with_capacity(early_envelope.len() + prelude_tail.len());
                        full_prefix.extend_from_slice(&early_envelope);
                        full_prefix.extend_from_slice(&prelude_tail);
                        serve_h2_cover_response_with_prefix(
                            method,
                            path_raw,
                            authority_host,
                            headers,
                            full_prefix.freeze(),
                            recv_stream,
                            respond,
                            &opts.cover,
                            &opts.cover_budget,
                        )
                        .await;
                    }
                    return;
                }
            };
            let early_frame = match RawFrame::decode_v3_early_strict(&early_pt) {
                Ok(f) => f,
                Err(_) => {
                    drop(early_pt);
                    drop(early_guard);
                    if record_auth_failure_atomic(&conn_ctx) && !is_reverse_proxy {
                        let (r, b) = too_many_requests_response(&method, &path_raw, &headers);
                        send_simple_response(respond, r, b);
                    } else {
                        let mut full_prefix =
                            BytesMut::with_capacity(early_envelope.len() + prelude_tail.len());
                        full_prefix.extend_from_slice(&early_envelope);
                        full_prefix.extend_from_slice(&prelude_tail);
                        serve_h2_cover_response_with_prefix(
                            method,
                            path_raw,
                            authority_host,
                            headers,
                            full_prefix.freeze(),
                            recv_stream,
                            respond,
                            &opts.cover,
                            &opts.cover_budget,
                        )
                        .await;
                    }
                    return;
                }
            };
            drop(early_pt); // Zeroizing drops & scrubs plaintext immediately!

            let session_token = SessionToken::generate();
            let (_, mac_b64) = compute_server_mac_v3(
                &opened.early_keys.k_ack.0,
                &opened.aad_common,
                session_token.as_str(),
                &early_envelope,
            );
            let Ok(etag) = encode_one_step_etag(session_token.as_str(), &mac_b64) else {
                let mut full_prefix =
                    BytesMut::with_capacity(early_envelope.len() + prelude_tail.len());
                full_prefix.extend_from_slice(&early_envelope);
                full_prefix.extend_from_slice(&prelude_tail);
                serve_h2_cover_response_with_prefix(
                    method,
                    path_raw,
                    authority_host,
                    headers,
                    full_prefix.freeze(),
                    recv_stream,
                    respond,
                    &opts.cover,
                    &opts.cover_budget,
                )
                .await;
                return;
            };
            let authed_uid = opened.user_id;
            let authed_epoch = opened.key_epoch;
            drop(opened); // ZeroizeOnDrop scrubs EarlyKeys immediately!

            // Linearization Point (§4.1 #5, §4.2): under conn_ctx lock, verify owner_id AND live credentials + key_epoch!
            let commit_err: Option<bool> = {
                let live_creds = opts.credentials.load();
                let cred_ok = live_creds.key_epochs.contains_key(&authed_epoch)
                    && live_creds
                        .users
                        .get(&authed_uid)
                        .is_some_and(|u| u.secret_hash == shash && u.name == uname);
                let mut ctx = conn_ctx.lock().unwrap();
                let owner_ok = matches!(ctx.state, ConnAuthState::EarlyPending { owner_id: o } if o == owner_id);
                if !owner_ok || !cred_ok {
                    let over = ctx.auth_failures >= MAX_CONN_AUTH_FAILURES;
                    if !over {
                        ctx.auth_failures = ctx.auth_failures.saturating_add(1);
                    }
                    ctx.state = ConnAuthState::Closed;
                    Some(over)
                } else {
                    ctx.state = ConnAuthState::ChannelActive;
                    early_guard.commit();
                    None
                }
            };
            if let Some(over) = commit_err {
                if over && !is_reverse_proxy {
                    let (r, b) = too_many_requests_response(&method, &path_raw, &headers);
                    send_simple_response(respond, r, b);
                } else {
                    let mut full_prefix =
                        BytesMut::with_capacity(early_envelope.len() + prelude_tail.len());
                    full_prefix.extend_from_slice(&early_envelope);
                    full_prefix.extend_from_slice(&prelude_tail);
                    serve_h2_cover_response_with_prefix(
                        method,
                        path_raw,
                        authority_host,
                        headers,
                        full_prefix.freeze(),
                        recv_stream,
                        respond,
                        &opts.cover,
                        &opts.cover_budget,
                    )
                    .await;
                }
                return;
            }
            // Connection promoted to ChannelActive: release pre-auth connection slot (C4)
            if let Some(mut g) = preauth_conn_slot.lock().unwrap().take() {
                g.release();
            }

            (
                PROTOCOL_VERSION_V1_2,
                authed_uid,
                uname,
                shash,
                Some(etag),
                recv_stream,
                Some(early_frame),
                prelude_tail,
            )
        } else {
            // Standard v1.0 (0x01) 2-step flow (43-char SessionToken from GET /v1/sync/session)
            let valid_stage3_session_tok = presented.filter(|tok| {
                tok.len() == SESSION_TOKEN_B64_LEN
                    && decode_strict_b64url(tok).is_ok_and(|v| v.len() == 32)
            });
            let Some(tok) = valid_stage3_session_tok else {
                serve_h2_cover_response(req, respond, &opts.cover, &opts.cover_budget).await;
                return;
            };

            if !opts.kite_enabled {
                if record_auth_failure_atomic(&conn_ctx) && !is_reverse_proxy {
                    let (r, b) = too_many_requests_response(&method, &path_raw, &headers);
                    send_simple_response(respond, r, b);
                } else {
                    serve_h2_cover_response(req, respond, &opts.cover, &opts.cover_budget).await;
                }
                return;
            }

            let authed_identity = {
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
            };

            let Some((ver, uid, uname, shash)) = authed_identity else {
                if record_auth_failure_atomic(&conn_ctx) && !is_reverse_proxy {
                    let (r, b) = too_many_requests_response(&method, &path_raw, &headers);
                    send_simple_response(respond, r, b);
                } else {
                    serve_h2_cover_response(req, respond, &opts.cover, &opts.cover_budget).await;
                }
                return;
            };
            if let Some(mut g) = preauth_conn_slot.lock().unwrap().take() {
                g.release();
            }
            (
                ver,
                uid,
                uname,
                shash,
                None,
                req.into_body(),
                None,
                Bytes::new(),
            )
        };

        // §3.4 / §4.2 / v1.4 §5.2: Send 200 OK (+ ETag for 0x03). The response body IS the Kite
        // binary tunnel stream (NEVER inject Cover HTML into 0x03 200 OK body!).
        let mut resp_builder = apply_cover_baseline_headers(
            Response::builder()
                .status(StatusCode::OK)
                .header(
                    "content-type",
                    if authed_version == PROTOCOL_VERSION_V1_2 {
                        "application/json"
                    } else {
                        "application/octet-stream"
                    },
                )
                .header("cache-control", "no-store"),
            &opts.cover,
        );
        if let Some(etag) = one_step_etag {
            resp_builder = resp_builder.header("etag", etag);
        }
        let resp = resp_builder.body(()).unwrap();
        log_http_request(&method, &path_raw, StatusCode::OK, &headers);

        let send_stream = match respond.send_response(resp, false) {
            Ok(s) => s,
            Err(_) => {
                conn_ctx.lock().unwrap().state = ConnAuthState::Closed;
                return;
            }
        };

        // V1.6.1 P0-1: Enable 128 KiB ciphertext write batching ONLY now that connection is
        // authenticated `ChannelActive` (unauthenticated Cover connections stay 0-buffer pass-through!).
        if let Some(ref b) = batch_enable {
            b.enable();
        }
        // C4 (v1.3 #5): Connection is now authenticated ChannelActive -> expand H2 server receive windows
        // dynamically from 64 KiB pre-auth cap up to 48 MiB stream / 64 MiB connection!
        expand_h2_window_pending.store(true, Ordering::Release);
        carrier_state_notify.notify_one();

        // P0 #5: Select low-overhead v1.3 manifest (`tier_id: 2`) for 0x03, frozen baseline_v1 for 0x01!
        let carrier_manifest = if authed_version == PROTOCOL_VERSION_V1_2 {
            opts.manifest_v1_2.clone()
        } else {
            opts.manifest.clone()
        };

        let (carrier, mut incoming_rx) =
            KiteServerCarrier::spawn_with_v3_prelude_and_controls_and_stats(
                send_stream,
                recv_stream,
                written_counter,
                conn_abort,
                carrier_manifest,
                opts.shaping_enabled,
                Arc::clone(&opts.global_budget),
                None,
                Duration::from_millis(CONTROL_ZERO_PROGRESS_TIMEOUT_MS),
                authed_version,
                prelude_frame,
                prelude_tail,
                lowat_ctrl,
                io_wake,
                (**opts.shape_adv.load()).clone(),
                Some(Arc::clone(&opts.stats.wire_counters)),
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
                        // v1.5 P0-4: Enforce node-wide + per-user UDP permissions on UDP STREAM_OPEN!
                        // When denied, reply `STREAM_RST(Refused)` immediately without affecting TCP.
                        if !opts.credentials.load().is_udp_allowed(&authed_user_id) {
                            tracing::debug!(
                                user = %user_name,
                                stream_id = inc.stream_id,
                                "rejecting UDP STREAM_OPEN: UDP disabled for node or user"
                            );
                            carrier.send_rst(inc.stream_id, ErrCode::Refused);
                            continue;
                        }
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

    // All other routes -> same-process Cover (streaming bidirectional hyper ReverseProxy / StaticDir / BuiltinHtml)
    serve_h2_cover_response(req, respond, &opts.cover, &opts.cover_budget).await;
}

/// Dial validated target via §7.4 four-step anti-SSRF and bidirectionally proxy the Kite stream.
/// - P1-11: Cancellation immediately aborts slow outbound TCP dials (never leaves ghost `/connections`).
/// - P1-6 + K2: `BUNDLE_OPEN` `InitialPayload` is seeded into `inc.stream.read_buf` so
///   `copy_bidirectional` delivers it through `CountingTcpStream` AND accounts `P -= n` uniformly!
async fn proxy_incoming_stream(
    inc: IncomingKiteStream,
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

    let outbound = CountingTcpStream::new(
        outbound_tcp,
        Arc::clone(&conn_guard.user_counters),
        Arc::clone(&conn_guard.upload),
        Arc::clone(&conn_guard.download),
    );

    tokio::select! {
        biased;
        _ = conn_cancel.cancelled() => {}
        // V1.6.1 P0-2 + V1.7 P1-6: True zero-copy, zero-pinned-buffer bidirectional bridge!
        // Reads from `outbound` directly into pre-framed 12+N slabs ONLY after verifying global
        // outbound budget headroom (0 pinned 512 KiB copy buffers on 96 slow streams; 0 memcpy!).
        _ = inc.stream.bridge_bidirectional_zero_copy(outbound) => {}
    }
}
