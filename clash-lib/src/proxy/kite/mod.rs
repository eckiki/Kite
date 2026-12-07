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

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use erased_serde::Serialize as ErasedSerialize;
use kite_core::crypto::normalize_authority;
use kite_core::frame::{TargetAddr, validate_fqdn};
use kite_core::scheduler::{TierManifest, baseline_tier_manifest_hash};
use kite_core::transport::{
    KiteClientCarrier, KiteClientConfig, KiteStream, ProfileAppliedCallback,
    StreamSlotReservation, TransportError, build_client_tls_config,
};
use kite_core::validator::{DEFAULT_MAX_ACTIVE_STREAMS_PER_CARRIER, ProfileVerifyContext};
use rustls::RootCertStore;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;
use tokio::time::{Instant as TokioInstant, timeout, timeout_at};
use tracing::{debug, warn};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::app::dispatcher::{
    BoxedInstrumentedDatagram, BoxedInstrumentedStream, InstrumentedStream,
    InstrumentedStreamWrapper,
};
use crate::app::dns::ThreadSafeDNSResolver;
use crate::impl_default_connector;
use crate::proxy::utils::{GLOBAL_DIRECT_CONNECTOR, RemoteConnector};
use crate::proxy::{
    AnyStream, ConnectorType, DialWithConnector, HandlerCommonOptions, OutboundHandler,
    OutboundType, PlainProxyAPIResponse, ProxyStream,
};
use crate::session::{Session, SocksAddr};

/// Connect timeout for establishing a physical Kite carrier (P1-13: prevents blackhole hang).
const CARRIER_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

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

/// Options for the Kite v1.0 outbound handler.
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
    pub root_certs: RootCertStore,
    /// Optional Pure Ed25519 `(primary, backup)` public keys for `PROFILE_PUSH` (`0x9`).
    pub profile_public_keys: Option<([u8; 32], Option<[u8; 32]>)>,
    /// Optional JSON file path for persisting `persisted_ver` per `authority_norm`.
    pub profile_state_path: Option<PathBuf>,
}

/// Pool key segregating carriers by unambiguous hop chain `(connector_chain, iface, so_mark)`
/// so relay/interface/mark routes NEVER collide even if proxy names contain delimiters (P1-f, F6).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CarrierPoolKey {
    connector_chain: Vec<String>,
    iface: Option<String>,
    so_mark: Option<String>,
}

impl CarrierPoolKey {
    /// Returns `Some(key)` when `connector` exposes a stable hop chain (`DirectConnector`,
    /// `ProxyConnector` chains), or `None` for anonymous connectors (which bypass pooling).
    fn from_session(sess: &Session, connector: &dyn RemoteConnector) -> Option<Self> {
        let connector_chain = connector.stable_pool_chain()?;
        let iface = sess.iface.as_ref().map(|i| format!("{i:?}"));
        let so_mark = sess.so_mark.as_ref().map(|m| format!("{m:?}"));
        Some(Self {
            connector_chain,
            iface,
            so_mark,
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
    tx: Option<watch::Sender<DialWatchResult>>,
}

impl<'a> InFlightDialGuard<'a> {
    fn finish(mut self, outcome: Result<u64, String>) {
        self.pool.in_flight_dials.lock().unwrap().remove(&self.key);
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(Some(outcome));
        }
    }
}

impl Drop for InFlightDialGuard<'_> {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            self.pool.in_flight_dials.lock().unwrap().remove(&self.key);
            let _ = tx.send(Some(Err("kite carrier connect cancelled".to_string())));
        }
    }
}

/// Private per-handler physical-connection pool (`KiteCarrierPool`, §1.2 P2-7, P1-13, F1, F6, F7):
/// - Segregated by unambiguous `(connector_chain, iface, so_mark)` (F6)
/// - Multi-carrier overflow per route key once a carrier reaches 128 active/reserved streams (F1)
/// - Automatic dead/draining slot cleanup on access
/// - Per-key singleflight dial sharing BOTH success AND failure within a single 15s budget (F7)
/// - Generation-based CAS invalidation (never evicts sibling or fresh carriers)
struct KiteCarrierPool {
    next_gen: AtomicU64,
    slots: Mutex<HashMap<CarrierPoolKey, Vec<PooledCarrierEntry>>>,
    in_flight_dials: Mutex<HashMap<CarrierPoolKey, watch::Receiver<DialWatchResult>>>,
}

impl KiteCarrierPool {
    fn new() -> Self {
        Self {
            next_gen: AtomicU64::new(1),
            slots: Mutex::new(HashMap::new()),
            in_flight_dials: Mutex::new(HashMap::new()),
        }
    }

    fn purge_dead_slots(guard: &mut HashMap<CarrierPoolKey, Vec<PooledCarrierEntry>>) {
        guard.retain(|_, list| {
            list.retain(|entry| {
                !entry.carrier.is_closed() && entry.carrier.drain_deadline().is_none()
            });
            !list.is_empty()
        });
    }

    /// Atomically find a healthy carrier for `key` with `< max_per_carrier` active+reserved streams
    /// and reserve 1 stream slot on it (F1).
    fn try_acquire_slot(
        &self,
        key: &CarrierPoolKey,
        max_per_carrier: usize,
    ) -> Option<(PooledCarrierEntry, StreamSlotReservation)> {
        let mut guard = self.slots.lock().unwrap();
        Self::purge_dead_slots(&mut guard);
        let list = guard.get(key)?;
        for entry in list {
            if let Some(res) = entry.carrier.try_reserve_stream_slot(max_per_carrier) {
                return Some((entry.clone(), res));
            }
        }
        None
    }

    fn install(&self, key: CarrierPoolKey, carrier: KiteClientCarrier) -> PooledCarrierEntry {
        let generation = self.next_gen.fetch_add(1, Ordering::AcqRel);
        let entry = PooledCarrierEntry {
            generation,
            carrier,
        };
        let mut guard = self.slots.lock().unwrap();
        Self::purge_dead_slots(&mut guard);
        guard.entry(key).or_default().push(entry.clone());
        entry
    }

    /// CAS invalidation: only removes the carrier matching `expected_gen` from `key` (P1-13, F1).
    fn invalidate_if_gen(&self, key: &CarrierPoolKey, expected_gen: u64) {
        let mut guard = self.slots.lock().unwrap();
        if let Some(list) = guard.get_mut(key) {
            list.retain(|e| e.generation != expected_gen);
        }
        Self::purge_dead_slots(&mut guard);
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
                } else if let Some(rx) = in_flight.get(key) {
                    Role::Waiter(rx.clone())
                } else {
                    let (tx, rx) = watch::channel(None);
                    in_flight.insert(key.clone(), rx);
                    Role::Leader(InFlightDialGuard {
                        pool: self,
                        key: key.clone(),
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
}

pub struct Handler {
    opts: HandlerOptions,
    authority_norm: String,
    persisted_profile_ver: Arc<AtomicU32>,
    profile_persist_lock: Arc<Mutex<()>>,
    tls_config: Arc<rustls::ClientConfig>,
    pool: KiteCarrierPool,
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

        Ok(Self {
            opts,
            authority_norm,
            persisted_profile_ver: Arc::new(AtomicU32::new(initial_ver)),
            profile_persist_lock: Arc::new(Mutex::new(())),
            tls_config,
            pool: KiteCarrierPool::new(),
            connector: Default::default(),
        })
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

    /// Dial one fresh physical Kite carrier (raw dial + TLS + auth + channel; caller applies timeout).
    async fn dial_fresh_carrier_raw(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<KiteClientCarrier> {
        let raw_tcp: AnyStream = connector
            .connect_stream(
                resolver,
                self.opts.server.as_str(),
                self.opts.port,
                sess.iface.as_ref(),
                sess.so_mark,
            )
            .await?;

        let (profile_ctx, profile_cb) = self.build_profile_verify_context();
        KiteClientCarrier::connect_over_stream_with_profile_hook(
            raw_tcp,
            KiteClientConfig {
                server_addr: format!("{}:{}", self.opts.server, self.opts.port),
                server_name: self.opts.sni.clone(),
                authority: self.opts.authority.clone(),
                key_epoch: self.opts.key_epoch,
                server_static_pub: self.opts.server_public_key,
                user_id: self.opts.user_id,
                user_secret: self.opts.user_secret.0,
                tls_config: Arc::clone(&self.tls_config),
                manifest: TierManifest::baseline_v1(),
                shaping_enabled: self.opts.shaping_enabled,
                profile_ctx,
            },
            profile_cb,
        )
        .await
        .map_err(|e| io::Error::other(format!("kite carrier connect failed: {e}")))
    }

    /// Dial one fresh unpooled physical Kite carrier under `CARRIER_CONNECT_TIMEOUT` (15s).
    async fn dial_fresh_carrier(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<KiteClientCarrier> {
        timeout(
            CARRIER_CONNECT_TIMEOUT,
            self.dial_fresh_carrier_raw(sess, resolver, connector),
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
                || self.dial_fresh_carrier_raw(sess, resolver.clone(), connector),
            )
            .await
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
        // Kite v1.0 is strictly 100% pure TCP (§1.1, §2).
        false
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
        self.connect_stream_with_connector(
            sess,
            resolver,
            dialer
                .as_ref()
                .unwrap_or(&GLOBAL_DIRECT_CONNECTOR.clone())
                .as_ref(),
        )
        .await
    }

    async fn connect_datagram(
        &self,
        _sess: &Session,
        _resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedInstrumentedDatagram> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "kite v1.0 is pure-TCP only and does not support UDP/datagrams",
        ))
    }

    async fn connect_datagram_with_connector(
        &self,
        _sess: &Session,
        _resolver: ThreadSafeDNSResolver,
        _connector: &dyn RemoteConnector,
    ) -> io::Result<BoxedInstrumentedDatagram> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "kite v1.0 is pure-TCP only and does not support UDP/datagrams",
        ))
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

        let kite_stream = if let Some(pool_key) = CarrierPoolKey::from_session(sess, connector) {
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
            let carrier = self.dial_fresh_carrier(sess, resolver, connector).await?;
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
        let k_d1 = CarrierPoolKey::from_session(&sess, &d1).expect("direct must pool");
        let k_d2 = CarrierPoolKey::from_session(&sess, &d2).expect("direct must pool");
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

        let k_a1 = CarrierPoolKey::from_session(&sess, &pc_a1).expect("relay A must pool");
        let k_a2 = CarrierPoolKey::from_session(&sess, &pc_a2).expect("relay A must pool");
        let k_b = CarrierPoolKey::from_session(&sess, &pc_b).expect("relay B must pool");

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
        let k_tricky = CarrierPoolKey::from_session(&sess, &tricky_single).unwrap();
        let k_two_hop = CarrierPoolKey::from_session(&sess, &two_hop).unwrap();
        assert_ne!(
            k_tricky, k_two_hop,
            "F6: delimiter-bearing proxy name MUST NOT collide with 2-hop relay chain"
        );

        // 4. Anonymous connector with no stable_pool_chain() returns None (never pooled)
        let anon = AnonymousConnector;
        assert!(CarrierPoolKey::from_session(&sess, &anon).is_none());
        let pc_anon = ProxyConnector::new(
            Arc::new(DirectHandler::new("relay-over-anon")),
            Box::new(AnonymousConnector),
        );
        assert!(CarrierPoolKey::from_session(&sess, &pc_anon).is_none());
    }

    #[tokio::test]
    async fn test_f7_singleflight_shares_connect_failure_without_cascading_redials() {
        let pool = Arc::new(KiteCarrierPool::new());
        let key = CarrierPoolKey {
            connector_chain: vec!["direct".to_string()],
            iface: None,
            so_mark: None,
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
        assert_eq!(
            dial_count.load(Ordering::SeqCst),
            2,
            "F1: 200 concurrent streams MUST cleanly overflow across exactly 2 carriers (128 + 72)"
        );
    }
}
