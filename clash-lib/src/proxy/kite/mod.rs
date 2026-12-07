//! Kite v1.0 pure-TCP HTTP/2 outbound handler for `clash-rs` (§1.2, P2-7, K9).
//!
//! Hard client integration contracts:
//! 1. Physical-connection-level `KiteCarrierPool`: `GET /v1/sync/session` and
//!    `POST /v1/sync/channel` ALWAYS run on the exact same physical `TlsStream`,
//!    never shared with other `clash-rs` components.
//! 2. Strict Fake-IP anti-leak: prefers FQDN (`AddrType = 0x03`); if an address
//!    hits the Fake-IP range and cannot be reverse-resolved locally, it is
//!    REJECTED LOCALLY and NEVER dialed to the Kite server.
//! 3. Pure TCP only: `support_udp() -> false`, `connect_datagram -> Err(Unsupported)`.
//! 4. Explicit `rustls` `ring` provider + TLS 1.3 only + ALPN `["h2"]`.
//! 5. Phase 2 `PROFILE_PUSH` (`0x9`): verifies Pure Ed25519 primary/backup public keys
//!    and locally persists `persisted_ver` keyed by `authority_norm`.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use async_trait::async_trait;
use bytes::Bytes;
use erased_serde::Serialize as ErasedSerialize;
use kite_core::crypto::normalize_authority;
use kite_core::frame::TargetAddr;
use kite_core::scheduler::{TierManifest, baseline_tier_manifest_hash};
use kite_core::transport::{
    KiteClientCarrier, KiteClientConfig, KiteStream, ProfileAppliedCallback,
    build_client_tls_config,
};
use kite_core::validator::ProfileVerifyContext;
use rustls::RootCertStore;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Mutex as AsyncMutex;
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

/// Atomically persist `PROFILE_PUSH` version for `authority_norm` into local JSON state file.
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
    let tmp_path = state_path.with_extension("tmp");
    let json = serde_json::to_vec_pretty(&map).map_err(io::Error::other)?;
    std::fs::write(&tmp_path, json)?;
    std::fs::rename(&tmp_path, state_path)?;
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

/// Private per-handler physical-connection pool (`KiteCarrierPool`, §1.2 P2-7).
struct KiteCarrierPool {
    active: AsyncMutex<Option<KiteClientCarrier>>,
}

impl KiteCarrierPool {
    fn new() -> Self {
        Self {
            active: AsyncMutex::new(None),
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

    /// Build `ProfileVerifyContext` + persistence callback if `profile_public_keys` is configured (K9).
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
        let cb: ProfileAppliedCallback = Arc::new(move |new_ver, _tier_id| {
            let _g = lock.lock().unwrap();
            let cur = ver_atomic.load(Ordering::Acquire);
            if new_ver > cur {
                ver_atomic.store(new_ver, Ordering::Release);
                if let Some(path) = &state_path
                    && let Err(e) = save_persisted_profile_ver(path, &authority_norm, new_ver)
                {
                    warn!(
                        error = %e,
                        authority = %authority_norm,
                        ver = new_ver,
                        "kite: failed to persist PROFILE_PUSH version"
                    );
                }
            }
        });

        (Some(ctx), Some(cb))
    }

    /// Resolve `Session.destination` into `(TargetAddr, port)` enforcing P2-7:
    /// - Prefer `TargetAddr::Fqdn` when destination is a domain or Fake-IP reverse-lookup succeeds.
    /// - REJECT LOCALLY if destination is a Fake-IP that cannot be reverse-resolved.
    async fn resolve_target_addr(
        sess: &Session,
        resolver: &ThreadSafeDNSResolver,
    ) -> io::Result<(TargetAddr, u16)> {
        match &sess.destination {
            SocksAddr::Domain(host, port) => Ok((TargetAddr::Fqdn(host.clone()), *port)),
            SocksAddr::Ip(sock_addr) => {
                let ip = sock_addr.ip();
                let port = sock_addr.port();
                if resolver.is_fake_ip(ip).await {
                    if let Some(domain) = resolver.reverse_lookup(ip).await {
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
            }
        }
    }

    /// Obtain an active physical `KiteClientCarrier` from the private pool or dial a new one.
    async fn get_or_connect_carrier(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<KiteClientCarrier> {
        let mut guard = self.pool.active.lock().await;
        if let Some(existing) = guard.as_ref()
            && !existing.is_closed()
        {
            return Ok(existing.clone());
        }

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
        let carrier = KiteClientCarrier::connect_over_stream_with_profile_hook(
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
        .map_err(|e| io::Error::other(format!("kite carrier connect failed: {e}")))?;

        *guard = Some(carrier.clone());
        Ok(carrier)
    }

    async fn invalidate_carrier(&self) {
        let mut guard = self.pool.active.lock().await;
        *guard = None;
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

    async fn support_connector(&self) -> ConnectorType {
        ConnectorType::Tcp
    }

    async fn connect_stream_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<BoxedInstrumentedStream> {
        // Enforce P2-7 Fake-IP local rejection BEFORE touching any carrier
        let (target_addr, target_port) = Self::resolve_target_addr(sess, &resolver).await?;

        let carrier = self
            .get_or_connect_carrier(sess, resolver.clone(), connector)
            .await?;

        let kite_stream = match carrier
            .open_stream(target_addr.clone(), target_port, Bytes::new())
            .await
        {
            Ok(s) => s,
            Err(_) => {
                // Physical carrier died/drained: drop stale handle and reconnect once
                self.invalidate_carrier().await;
                let fresh = self
                    .get_or_connect_carrier(sess, resolver, connector)
                    .await?;
                fresh
                    .open_stream(target_addr, target_port, Bytes::new())
                    .await
                    .map_err(|e| io::Error::other(format!("kite open_stream failed: {e}")))?
            }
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

    #[tokio::test]
    async fn test_unresolvable_fake_ip_rejected_locally() {
        let mut mock = MockClashResolver::new();
        mock.expect_is_fake_ip().returning(|_| true);
        mock.expect_reverse_lookup().returning(|_| None);
        let resolver: ThreadSafeDNSResolver = Arc::new(mock);

        let mut sess = Session::default();
        sess.destination = SocksAddr::Ip("198.18.0.42:443".parse().unwrap());

        let err = Handler::resolve_target_addr(&sess, &resolver)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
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
}
