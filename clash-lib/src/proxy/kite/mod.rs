//! Kite v1.0 pure-TCP HTTP/2 outbound handler for `clash-rs` (§1.2, P2-7).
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

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use async_trait::async_trait;
use bytes::Bytes;
use erased_serde::Serialize as ErasedSerialize;
use kite_core::frame::TargetAddr;
use kite_core::scheduler::TierManifest;
use kite_core::transport::{
    KiteClientCarrier, KiteClientConfig, KiteStream, build_client_tls_config,
};
use rustls::RootCertStore;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Mutex as AsyncMutex;
use tracing::debug;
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
}

/// Private per-handler physical-connection pool (`KiteCarrierPool`, §1.2 P2-7).
/// Holds at most one active physical TLS 1.3 + H2 carrier at a time, automatically
/// re-establishing on error so `GET /v1/sync/session` and `POST /v1/sync/channel`
/// are ALWAYS bound to the exact same physical `TlsStream`.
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
        Ok(Self {
            opts,
            tls_config,
            pool: KiteCarrierPool::new(),
            connector: Default::default(),
        })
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
        if let Some(existing) = guard.as_ref() {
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

        let carrier = KiteClientCarrier::connect_over_stream(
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
                profile_ctx: None,
            },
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
}
