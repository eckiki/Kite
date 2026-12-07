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
    KiteClientCarrier, KiteClientConfig, KiteStream, ProfileAppliedCallback, TransportError,
    build_client_tls_config,
};
use kite_core::validator::ProfileVerifyContext;
use rustls::RootCertStore;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::timeout;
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

/// Pool key segregating carriers by stable logical `(connector_id, iface, so_mark)` so
/// relay/interface/mark routes NEVER contaminate each other, while distinct `ProxyConnector`
/// allocations representing the same relay chain safely reuse one physical carrier (P1-f).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CarrierPoolKey {
    connector_id: String,
    iface: Option<String>,
    so_mark: Option<String>,
}

impl CarrierPoolKey {
    /// Returns `Some(key)` when `connector` exposes a stable logical identity (`DirectConnector`,
    /// `ProxyConnector` chains), or `None` for anonymous connectors (which bypass pooling).
    fn from_session(sess: &Session, connector: &dyn RemoteConnector) -> Option<Self> {
        let connector_id = connector.stable_pool_id()?;
        let iface = sess.iface.as_ref().map(|i| format!("{i:?}"));
        let so_mark = sess.so_mark.as_ref().map(|m| format!("{m:?}"));
        Some(Self {
            connector_id,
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

/// Private per-handler physical-connection pool (`KiteCarrierPool`, §1.2 P2-7, P1-13, P1-f, P1-h):
/// - Segregated by stable logical `(connector_id, iface, so_mark)` (never raw pointers!)
/// - Automatic dead/draining slot cleanup on access
/// - Per-key singleflight connect guard coalescing concurrent first connects into 1 carrier
/// - Generation-based CAS invalidation (never evicts another task's fresh carrier)
struct KiteCarrierPool {
    next_gen: AtomicU64,
    slots: Mutex<HashMap<CarrierPoolKey, PooledCarrierEntry>>,
    connect_locks: Mutex<HashMap<CarrierPoolKey, Arc<tokio::sync::Mutex<()>>>>,
}

impl KiteCarrierPool {
    fn new() -> Self {
        Self {
            next_gen: AtomicU64::new(1),
            slots: Mutex::new(HashMap::new()),
            connect_locks: Mutex::new(HashMap::new()),
        }
    }

    fn purge_dead_slots(guard: &mut HashMap<CarrierPoolKey, PooledCarrierEntry>) {
        guard.retain(|_, entry| {
            !entry.carrier.is_closed() && entry.carrier.drain_deadline().is_none()
        });
    }

    fn get_healthy(&self, key: &CarrierPoolKey) -> Option<PooledCarrierEntry> {
        let mut guard = self.slots.lock().unwrap();
        Self::purge_dead_slots(&mut guard);
        guard.get(key).cloned()
    }

    fn connect_lock(&self, key: &CarrierPoolKey) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.connect_locks.lock().unwrap();
        // Opportunistically reclaim idle per-key locks when map grows
        if locks.len() > 16 {
            let slots = self.slots.lock().unwrap();
            locks.retain(|k, v| slots.contains_key(k) || Arc::strong_count(v) > 1);
        }
        Arc::clone(
            locks
                .entry(key.clone())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    fn install(&self, key: CarrierPoolKey, carrier: KiteClientCarrier) -> PooledCarrierEntry {
        let generation = self.next_gen.fetch_add(1, Ordering::AcqRel);
        let entry = PooledCarrierEntry {
            generation,
            carrier,
        };
        let mut guard = self.slots.lock().unwrap();
        Self::purge_dead_slots(&mut guard);
        guard.insert(key, entry.clone());
        entry
    }

    /// CAS invalidation: only removes the slot if its generation matches `expected_gen` (P1-13).
    fn invalidate_if_gen(&self, key: &CarrierPoolKey, expected_gen: u64) {
        let mut guard = self.slots.lock().unwrap();
        if let Some(cur) = guard.get(key)
            && cur.generation == expected_gen
        {
            guard.remove(key);
        }
        Self::purge_dead_slots(&mut guard);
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

    /// Dial one fresh physical Kite carrier under `CARRIER_CONNECT_TIMEOUT` (15s).
    async fn dial_fresh_carrier(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<KiteClientCarrier> {
        let dial_and_handshake = async {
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
        };

        timeout(CARRIER_CONNECT_TIMEOUT, dial_and_handshake)
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "kite carrier connect timed out (15s)",
                )
            })?
    }

    /// Obtain a healthy pooled carrier for `key`, or coalesce concurrent first connects via
    /// per-key singleflight guard outside the pool slots lock with 15s connect timeout (P1-13, P1-h).
    async fn get_or_connect_carrier(
        &self,
        key: &CarrierPoolKey,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<PooledCarrierEntry> {
        if let Some(existing) = self.pool.get_healthy(key) {
            return Ok(existing);
        }

        let sf_lock = self.pool.connect_lock(key);
        let _sf_guard = sf_lock.lock().await;

        // Re-check after acquiring per-key singleflight guard so concurrent callers reuse 1 carrier
        if let Some(existing) = self.pool.get_healthy(key) {
            return Ok(existing);
        }

        let carrier = self.dial_fresh_carrier(sess, resolver, connector).await?;
        Ok(self.pool.install(key.clone(), carrier))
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
            let entry = self
                .get_or_connect_carrier(&pool_key, sess, resolver.clone(), connector)
                .await?;

            match entry
                .carrier
                .open_stream(target_addr.clone(), target_port, Bytes::new())
                .await
            {
                Ok(s) => s,
                Err(TransportError::CarrierClosed) => {
                    // P1-13: Only invalidate on CarrierClosed/drain using generation CAS, then retry once!
                    self.pool.invalidate_if_gen(&pool_key, entry.generation);
                    let fresh = self
                        .get_or_connect_carrier(&pool_key, sess, resolver, connector)
                        .await?;
                    fresh
                        .carrier
                        .open_stream(target_addr, target_port, Bytes::new())
                        .await
                        .map_err(|e| io::Error::other(format!("kite open_stream failed: {e}")))?
                }
                Err(e) => {
                    // Non-fatal error (e.g. local AdmissionRejected or invalid frame): keep healthy carrier!
                    return Err(io::Error::other(format!("kite open_stream failed: {e}")));
                }
            }
        } else {
            // P1-f: Anonymous connector without stable_pool_id() -> dial fresh unpooled carrier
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

        // 1. Two distinct DirectConnector instances produce the EXACT same stable key
        let d1 = DirectConnector::new();
        let d2 = DirectConnector::new();
        let k_d1 = CarrierPoolKey::from_session(&sess, &d1).expect("direct must pool");
        let k_d2 = CarrierPoolKey::from_session(&sess, &d2).expect("direct must pool");
        assert_eq!(k_d1, k_d2);
        assert_eq!(k_d1.connector_id, "direct");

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
        assert_eq!(k_a1.connector_id, "proxy:relay-hop-a>direct");
        assert_ne!(k_a1, k_d1);
        assert_ne!(k_a1, k_b);

        // 3. Anonymous connector with no stable_pool_id() returns None (never pooled)
        let anon = AnonymousConnector;
        assert!(CarrierPoolKey::from_session(&sess, &anon).is_none());
        let pc_anon = ProxyConnector::new(
            Arc::new(DirectHandler::new("relay-over-anon")),
            Box::new(AnonymousConnector),
        );
        assert!(CarrierPoolKey::from_session(&sess, &pc_anon).is_none());
    }
}
