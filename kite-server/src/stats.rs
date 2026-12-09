//! Per-user payload traffic accounting (K2) and active carrier connection registry (K3/K4/P0-2/P2-7).
//!
//! Boundary guarantees:
//! - Traffic counters ONLY wrap outbound `TcpStream` via [`CountingTcpStream`], counting
//!   only effective payload bytes (upload includes `InitialPayload`, download is target read
//!   bytes); Kite frame headers, padding, and `CHAFF_NOISE` are NEVER counted.
//! - The connection registry ONLY records carriers that have ALREADY completed authentication
//!   and entered `CHANNEL_ACTIVE`, solely for `/connections` telemetry, kick/drain handles,
//!   and process-wide `MemEvict` victim selection (P0-2). It NEVER participates in
//!   authentication or session claim checks (§3.4).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};

use chrono::Utc;
use kite_core::transport::{CarrierWireCounters, KiteServerCarrier};
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::CancellationToken;

/// Atomic per-user payload counters (reset on `GET /user-stats`).
#[derive(Debug, Default)]
pub struct UserCounters {
    pub upload: AtomicU64,
    pub download: AtomicU64,
}

impl UserCounters {
    #[inline]
    pub fn add_upload(&self, n: u64) {
        if n > 0 {
            self.upload.fetch_add(n, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn add_download(&self, n: u64) {
        if n > 0 {
            self.download.fetch_add(n, Ordering::Relaxed);
        }
    }

    pub fn take_snapshot_and_reset(&self) -> UserTrafficStats {
        UserTrafficStats {
            upload: self.upload.swap(0, Ordering::AcqRel),
            download: self.download.swap(0, Ordering::AcqRel),
        }
    }
}

/// JSON value per user returned by `GET /user-stats`: `{"<name>":{"upload":u,"download":d}}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct UserTrafficStats {
    pub upload: u64,
    pub download: u64,
}

/// Outbound target `TcpStream` wrapper counting ONLY effective payload bytes (K2).
/// - `poll_write` (towards target) -> upload (including `InitialPayload`)
/// - `poll_read` (from target) -> download
pub struct CountingTcpStream<T> {
    inner: T,
    user_counters: Arc<UserCounters>,
    conn_upload: Arc<AtomicU64>,
    conn_download: Arc<AtomicU64>,
}

impl<T> CountingTcpStream<T> {
    pub fn new(
        inner: T,
        user_counters: Arc<UserCounters>,
        conn_upload: Arc<AtomicU64>,
        conn_download: Arc<AtomicU64>,
    ) -> Self {
        Self {
            inner,
            user_counters,
            conn_upload,
            conn_download,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for CountingTcpStream<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let n = buf.filled().len().saturating_sub(before) as u64;
            if n > 0 {
                self.user_counters.add_download(n);
                self.conn_download.fetch_add(n, Ordering::Relaxed);
            }
        }
        res
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for CountingTcpStream<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = res
            && n > 0 {
                let n64 = n as u64;
                self.user_counters.add_upload(n64);
                self.conn_upload.fetch_add(n64, Ordering::Relaxed);
            }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(n)) = res
            && n > 0
        {
            let n64 = n as u64;
            self.user_counters.add_upload(n64);
            self.conn_upload.fetch_add(n64, Ordering::Relaxed);
        }
        res
    }
}

/// Live carrier record stored ONLY while connection is in `CHANNEL_ACTIVE`.
#[derive(Clone)]
struct ActiveConnectionRecord {
    id: String,
    user_name: String,
    peer_addr: SocketAddr,
    started_at: String,
    streams: Arc<AtomicUsize>,
    upload: Arc<AtomicU64>,
    download: Arc<AtomicU64>,
    cancel: CancellationToken,
    carrier: Weak<KiteServerCarrier>,
}

/// Mirage-rs / Clash REST compatible metadata object for `GET /connections` (K3).
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct ConnectionMetadata {
    pub network: String,
    #[serde(rename = "type")]
    pub conn_type: String,
    #[serde(rename = "sourceIP")]
    pub source_ip: String,
    #[serde(rename = "sourcePort")]
    pub source_port: String,
    #[serde(rename = "inboundUser")]
    pub inbound_user: String,
}

/// Single connection snapshot returned inside `GET /connections`.
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct ConnectionSnapshot {
    pub id: String,
    pub upload: u64,
    pub download: u64,
    pub start: String,
    pub streams: usize,
    pub metadata: ConnectionMetadata,
}

/// Top-level JSON response for `GET /connections`.
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct ConnectionsResponse {
    pub connections: Vec<ConnectionSnapshot>,
}

/// Wire-level framing counters returned by `GET /stats` (v1.5 P1-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct WireStatsSnapshot {
    pub payload_bytes: u64,
    pub padding_bytes: u64,
    pub chaff_bytes: u64,
    pub frame_count: u64,
}

/// Shared traffic stats + active carrier registry (telemetry, kick & MemEvict only; NEVER used for auth).
#[derive(Default)]
pub struct StatsAndRegistry {
    next_id: AtomicU64,
    users: Mutex<HashMap<String, Arc<UserCounters>>>,
    connections: Mutex<HashMap<String, ActiveConnectionRecord>>,
    /// Node-wide wire framing telemetry (payload / padding / CHAFF / frames; v1.5 P1-5).
    pub wire_counters: Arc<CarrierWireCounters>,
}

impl StatsAndRegistry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Snapshot cumulative wire-level payload, padding, CHAFF, and frame counters (`GET /stats`, v1.5 P1-5).
    pub fn wire_stats_snapshot(&self) -> WireStatsSnapshot {
        let (payload_bytes, padding_bytes, chaff_bytes, frame_count) = self.wire_counters.snapshot();
        WireStatsSnapshot {
            payload_bytes,
            padding_bytes,
            chaff_bytes,
            frame_count,
        }
    }

    /// Get or create atomic payload counters for `user_name`.
    pub fn user_counters(&self, user_name: &str) -> Arc<UserCounters> {
        let mut guard = self.users.lock().unwrap();
        Arc::clone(
            guard
                .entry(user_name.to_string())
                .or_insert_with(|| Arc::new(UserCounters::default())),
        )
    }

    /// Snapshot all user traffic counters (`{"<name>":{"upload":u,"download":d}}`), atomically reset
    /// to 0 (K2), and reclaim idle zeroed counter entries whose user has no active carriers (P2-7).
    pub fn snapshot_and_reset_user_stats(&self) -> BTreeMap<String, UserTrafficStats> {
        let active_users: HashSet<String> = {
            let cg = self.connections.lock().unwrap();
            cg.values().map(|r| r.user_name.clone()).collect()
        };

        let mut guard = self.users.lock().unwrap();
        let mut out = BTreeMap::new();
        guard.retain(|name, counters| {
            let snap = counters.take_snapshot_and_reset();
            if snap.upload > 0 || snap.download > 0 {
                out.insert(name.clone(), snap);
            }
            // Keep entry while user has active carriers or strong references elsewhere; drop orphaned zero entries
            active_users.contains(name) || Arc::strong_count(counters) > 1
        });
        out
    }

    /// Register an authenticated `CHANNEL_ACTIVE` carrier.
    /// Returns a RAII [`ConnectionGuard`] that automatically unregisters on drop.
    pub fn register_connection(
        self: &Arc<Self>,
        user_name: String,
        peer_addr: SocketAddr,
        cancel: CancellationToken,
        carrier: Weak<KiteServerCarrier>,
    ) -> ConnectionGuard {
        let seq = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let id = format!("kite-{seq}");
        let streams = Arc::new(AtomicUsize::new(0));
        let upload = Arc::new(AtomicU64::new(0));
        let download = Arc::new(AtomicU64::new(0));
        let user_counters = self.user_counters(&user_name);

        let rec = ActiveConnectionRecord {
            id: id.clone(),
            user_name,
            peer_addr,
            started_at: Utc::now().to_rfc3339(),
            streams: Arc::clone(&streams),
            upload: Arc::clone(&upload),
            download: Arc::clone(&download),
            cancel,
            carrier,
        };
        self.connections.lock().unwrap().insert(id.clone(), rec);

        ConnectionGuard {
            registry: Arc::clone(self),
            id,
            user_counters,
            streams,
            upload,
            download,
        }
    }

    /// Snapshot `(carrier, stream_id, G, P)` across ALL active carriers in the node (P0-2 `MemEvict`).
    pub fn snapshot_all_carrier_streams(&self) -> Vec<(Arc<KiteServerCarrier>, u32, u32, u32)> {
        let carriers: Vec<Arc<KiteServerCarrier>> = {
            let guard = self.connections.lock().unwrap();
            guard
                .values()
                .filter_map(|r| r.carrier.upgrade())
                .collect()
        };
        let mut out = Vec::new();
        for c in carriers {
            for (sid, g, p) in c.snapshot_stream_credits() {
                out.push((Arc::clone(&c), sid, g, p));
            }
        }
        out
    }

    /// Trigger window expansion re-evaluation across ALL active carriers upon high-watermark exit (P0-2).
    pub fn reevaluate_all_carrier_credits(&self) {
        let carriers: Vec<Arc<KiteServerCarrier>> = {
            let guard = self.connections.lock().unwrap();
            guard
                .values()
                .filter_map(|r| r.carrier.upgrade())
                .collect()
        };
        for c in carriers {
            c.reevaluate_credits();
        }
    }

    /// List all currently active carriers (`GET /connections`, K3).
    pub fn list_connections(&self) -> ConnectionsResponse {
        let guard = self.connections.lock().unwrap();
        let mut list: Vec<ConnectionSnapshot> = guard
            .values()
            .map(|r| ConnectionSnapshot {
                id: r.id.clone(),
                upload: r.upload.load(Ordering::Relaxed),
                download: r.download.load(Ordering::Relaxed),
                start: r.started_at.clone(),
                streams: r.streams.load(Ordering::Relaxed),
                metadata: ConnectionMetadata {
                    network: "tcp".to_string(),
                    conn_type: "kite".to_string(),
                    source_ip: r.peer_addr.ip().to_string(),
                    source_port: r.peer_addr.port().to_string(),
                    inbound_user: r.user_name.clone(),
                },
            })
            .collect();
        list.sort_by(|a, b| a.id.cmp(&b.id));
        ConnectionsResponse { connections: list }
    }

    /// Cancel (kick) a specific carrier by connection `id` (`DELETE /connections/{id}`, K4).
    pub fn kick_connection(&self, id: &str) -> bool {
        let guard = self.connections.lock().unwrap();
        if let Some(rec) = guard.get(id) {
            rec.cancel.cancel();
            true
        } else {
            false
        }
    }

    /// Cancel (kick) all active carriers belonging to `user_name` (K4 / P1-12).
    pub fn kick_user(&self, user_name: &str) -> usize {
        let guard = self.connections.lock().unwrap();
        let mut count = 0usize;
        for rec in guard.values() {
            if rec.user_name == user_name {
                rec.cancel.cancel();
                count += 1;
            }
        }
        count
    }

    /// Reset all active UDP streams belonging to `user_name` without disturbing TCP streams (V1.6 P2).
    pub fn reset_udp_for_user(&self, user_name: &str) -> usize {
        let carriers: Vec<Arc<KiteServerCarrier>> = {
            let guard = self.connections.lock().unwrap();
            guard
                .values()
                .filter(|r| r.user_name == user_name)
                .filter_map(|r| r.carrier.upgrade())
                .collect()
        };
        let mut count = 0usize;
        for c in carriers {
            count += c.reset_udp_streams(kite_core::frame::ErrCode::Refused);
        }
        count
    }

    /// Reset all active UDP streams across the entire node without disturbing TCP streams (V1.6 P2).
    pub fn reset_all_udp(&self) -> usize {
        let carriers: Vec<Arc<KiteServerCarrier>> = {
            let guard = self.connections.lock().unwrap();
            guard
                .values()
                .filter_map(|r| r.carrier.upgrade())
                .collect()
        };
        let mut count = 0usize;
        for c in carriers {
            count += c.reset_udp_streams(kite_core::frame::ErrCode::Refused);
        }
        count
    }

    fn unregister(&self, id: &str) {
        self.connections.lock().unwrap().remove(id);
    }
}

/// RAII guard for a registered `CHANNEL_ACTIVE` carrier. Unregisters automatically on drop.
pub struct ConnectionGuard {
    registry: Arc<StatsAndRegistry>,
    pub id: String,
    pub user_counters: Arc<UserCounters>,
    pub streams: Arc<AtomicUsize>,
    pub upload: Arc<AtomicU64>,
    pub download: Arc<AtomicU64>,
}

impl ConnectionGuard {
    pub fn track_stream(&self) -> StreamCounterGuard {
        self.streams.fetch_add(1, Ordering::Relaxed);
        StreamCounterGuard {
            streams: Arc::clone(&self.streams),
        }
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.registry.unregister(&self.id);
    }
}

/// RAII decrement guard for an active logical stream inside a carrier.
pub struct StreamCounterGuard {
    streams: Arc<AtomicUsize>,
}

impl Drop for StreamCounterGuard {
    fn drop(&mut self) {
        self.streams.fetch_sub(1, Ordering::Relaxed);
    }
}
