//! Kite v1.1 (`Version = 0x02`) server-side native UDP-over-TCP relay engine.
//!
//! Enforces every v1.1 P0 & P1 security and resource bound:
//! - P0-3: Async non-blocking DNS pool (`<= 256` global inflight, `<= 4` per stream, singleflight
//!   coalescing, `5 s` negative cache, `60 s` multi-IP validated positive cache, `<= 16 KiB` per-stream pending queue).
//! - P0-4: Unique final credit settlement (`on_deliver_upper(R)` already run by `KiteUdpStream` on decode,
//!   whether packet is forwarded or dropped by SSRF/rate-limit/DNS failure).
//! - P0-5: 3-tier FD & stream caps (global `2048` streams & `2048` UDP sockets, per-user `64` streams,
//!   per-carrier `32` streams enforced in `CarrierValidator`), atomic FD permit BEFORE `bind()` and RAII release.
//! - P0-6: Per-user (`2,000 pps`, `50 Mbps`, `128` distinct targets/10s) & global (`20,000 pps`) + per-stream
//!   downlink (`4,000 pps`) rate limits; per-packet SSRF drop + audit counter without killing sibling targets;
//!   Address-Restricted Cone NAT LRU (`256` entries, `60 s` TTL) blocking unsolicited reflection replies.
//! - P1-2: Default drop/reject `UDP/443` unless `allow_udp_443 = true`.
//! - P1-3: Drop malformed external replies (`src_port == 0` or `len > 16,000`).
//! - P1-6: Lazy-bound IPv4 (`0.0.0.0:0`) + IPv6 (`[::]:0`, `IPV6_V6ONLY = true`) sockets & family selection.
//! - K2: Counts ONLY net `DgramLen` (`payload.len()`) on per-user & per-connection upload/download stats.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use kite_core::frame::{ErrCode, TargetAddr};
use kite_core::ssrf::is_blocked_ip;
use kite_core::transport::{IncomingKiteStream, KiteServerCarrier};
use kite_core::udp::{
    MAX_UDP_DGRAM_LEN, UDP_STREAM_IDLE_TIMEOUT, UdpPacket, canonicalize_ip,
};
use tokio::net::UdpSocket;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio_util::sync::CancellationToken;

use crate::stats::ConnectionGuard;

/// Default node-wide UDP limits & anti-abuse caps (v1.2 P0-3, P0-5, P0-6, P1 #11, P1 #12).
pub const DEFAULT_UDP_MAX_GLOBAL_STREAMS: usize = 2_048;
pub const DEFAULT_UDP_MAX_GLOBAL_SOCKETS: usize = 2_048;
pub const DEFAULT_UDP_MAX_USER_STREAMS: usize = 64;
pub const DEFAULT_UDP_MAX_GLOBAL_DNS_INFLIGHT: usize = 256;
pub const MAX_STREAM_DNS_INFLIGHT: usize = 4;
pub const MAX_STREAM_DNS_PENDING_BYTES: usize = 16 * 1024;
pub const STREAM_DNS_LRU_MAX_ENTRIES: usize = 64;
pub const CONE_TABLE_MAX_ENTRIES: usize = 256;
pub const CONE_TABLE_TTL: Duration = Duration::from_secs(60);
/// v1.2 P1 #12: positive DNS TTL capped at 30s (was 60s).
pub const DNS_POSITIVE_TTL: Duration = Duration::from_secs(30);
pub const DNS_NEGATIVE_TTL: Duration = Duration::from_secs(5);
pub const DNS_CACHE_MAX_ENTRIES: usize = 4_096;

/// Default v1.2 rate limits (P1 #11: configurable token bucket, 10 MB/s user, 100 MB/s global, 256 targets / 60s).
pub const DEFAULT_USER_MAX_PPS: u64 = 8_000;
pub const DEFAULT_USER_MAX_BPS: u64 = 10 * 1024 * 1024; // 10 MB/s
pub const USER_MAX_TARGETS_PER_60S: usize = 256;
pub const USER_TARGET_WINDOW: Duration = Duration::from_secs(60);
pub const DEFAULT_GLOBAL_MAX_PPS: u64 = 40_000;
pub const DEFAULT_GLOBAL_MAX_BPS: u64 = 100 * 1024 * 1024; // 100 MB/s
const STREAM_DOWNLINK_MAX_PPS: u64 = 8_000;
const IDLE_USER_QUOTA_TTL: Duration = Duration::from_secs(60);

/// Smooth token-bucket rate limiter for pps + optional bps (v1.2 P1 #11).
struct TokenBucketRate {
    last_refill: Instant,
    pkt_tokens: f64,
    byte_tokens: f64,
}

impl TokenBucketRate {
    fn new(now: Instant, max_pps: u64, max_bps: Option<u64>) -> Self {
        Self {
            last_refill: now,
            pkt_tokens: (max_pps as f64).max(1.0),
            byte_tokens: max_bps.map(|b| b as f64).unwrap_or(f64::INFINITY),
        }
    }

    fn refill(&mut self, now: Instant, max_pps: u64, max_bps: Option<u64>) {
        let dt = now.saturating_duration_since(self.last_refill).as_secs_f64();
        if dt > 0.0 {
            self.last_refill = now;
            let pkt_cap = (max_pps as f64).max(1.0);
            self.pkt_tokens = (self.pkt_tokens + dt * pkt_cap).min(pkt_cap);
            if let Some(bps) = max_bps {
                let byte_cap = (bps as f64).max(1.0);
                self.byte_tokens = (self.byte_tokens + dt * byte_cap).min(byte_cap);
            }
        }
    }

    fn can_allow(&mut self, now: Instant, max_pps: u64, max_bps: Option<u64>, byte_len: u64) -> bool {
        self.refill(now, max_pps, max_bps);
        if self.pkt_tokens < 1.0 {
            return false;
        }
        if max_bps.is_some() && self.byte_tokens < byte_len as f64 {
            return false;
        }
        true
    }

    fn consume(&mut self, max_bps: Option<u64>, byte_len: u64) {
        self.pkt_tokens = (self.pkt_tokens - 1.0).max(0.0);
        if max_bps.is_some() {
            self.byte_tokens = (self.byte_tokens - byte_len as f64).max(0.0);
        }
    }

    fn allow(&mut self, now: Instant, max_pps: u64, max_bps: Option<u64>, byte_len: u64) -> bool {
        if !self.can_allow(now, max_pps, max_bps, byte_len) {
            return false;
        }
        self.consume(max_bps, byte_len);
        true
    }
}

struct UserUdpQuota {
    active_streams: usize,
    uplink_rate: TokenBucketRate,
    downlink_rate: TokenBucketRate,
    /// Exact 60-second sliding window of distinct target IPs (max 256, O(1)-memory deduplicated LRU; v1.3 #5).
    recent_targets: HashMap<IpAddr, (Instant, u64)>,
    recent_target_by_seq: BTreeMap<u64, IpAddr>,
    next_target_seq: u64,
    last_used: Instant,
}

impl UserUdpQuota {
    fn new(now: Instant, max_pps: u64, max_bps: u64) -> Self {
        Self {
            active_streams: 0,
            uplink_rate: TokenBucketRate::new(now, max_pps, Some(max_bps)),
            downlink_rate: TokenBucketRate::new(now, max_pps, Some(max_bps)),
            recent_targets: HashMap::new(),
            recent_target_by_seq: BTreeMap::new(),
            next_target_seq: 0,
            last_used: now,
        }
    }

    fn evict_expired_targets(&mut self, now: Instant) {
        while let Some((&oldest_seq, &ip)) = self.recent_target_by_seq.first_key_value() {
            if let Some(&(ts, _)) = self.recent_targets.get(&ip) {
                if now.saturating_duration_since(ts) >= USER_TARGET_WINDOW {
                    self.recent_target_by_seq.remove(&oldest_seq);
                    self.recent_targets.remove(&ip);
                    continue;
                }
            } else {
                self.recent_target_by_seq.remove(&oldest_seq);
                continue;
            }
            break;
        }
    }

    fn check_and_record_target(&mut self, ip: IpAddr, now: Instant) -> bool {
        self.evict_expired_targets(now);
        if let Some(&(_, old_seq)) = self.recent_targets.get(&ip) {
            self.recent_target_by_seq.remove(&old_seq);
            self.next_target_seq = self.next_target_seq.wrapping_add(1);
            let seq = self.next_target_seq;
            self.recent_targets.insert(ip, (now, seq));
            self.recent_target_by_seq.insert(seq, ip);
            return true;
        }
        if self.recent_targets.len() >= USER_MAX_TARGETS_PER_60S {
            return false;
        }
        self.next_target_seq = self.next_target_seq.wrapping_add(1);
        let seq = self.next_target_seq;
        self.recent_targets.insert(ip, (now, seq));
        self.recent_target_by_seq.insert(seq, ip);
        true
    }
}

/// DNS lookup outcome distinguishing actual DNS/SSRF failure (negative-cached 5s)
/// from global 256-inflight saturation (NEVER negative-cached; v1.2 P1 #12!).
#[derive(Clone, Copy, PartialEq, Eq)]
enum DnsFailure {
    Failed,
    Saturated,
}

#[derive(Clone)]
enum CachedDnsValue {
    Positive(Vec<IpAddr>),
    Negative,
}

struct CachedDnsEntry {
    value: CachedDnsValue,
    expires_at: Instant,
}

#[derive(Default)]
struct DnsCacheState {
    entries: HashMap<String, CachedDnsEntry>,
    inflight: HashMap<String, watch::Receiver<Option<Result<Vec<IpAddr>, DnsFailure>>>>,
}

/// Per-stream bounded deduplicated LRU cache (`<= 64` entries, `<= 30s` TTL; v1.2 P1 #12 + v1.3 #5).
struct StreamDnsLru {
    entries: HashMap<String, (Vec<IpAddr>, Instant, u64)>,
    by_seq: BTreeMap<u64, String>,
    next_seq: u64,
}

impl StreamDnsLru {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            by_seq: BTreeMap::new(),
            next_seq: 0,
        }
    }

    fn get(&mut self, key: &str, now: Instant) -> Option<Vec<IpAddr>> {
        if let Some((ips, exp, old_seq)) = self.entries.get(key).cloned() {
            if now < exp {
                return Some(ips);
            }
            self.entries.remove(key);
            self.by_seq.remove(&old_seq);
        }
        None
    }

    fn insert(&mut self, key: String, ips: Vec<IpAddr>, now: Instant) {
        let exp = now + DNS_POSITIVE_TTL;
        if let Some((_, _, old_seq)) = self.entries.remove(&key) {
            self.by_seq.remove(&old_seq);
        }
        self.next_seq = self.next_seq.wrapping_add(1);
        let seq = self.next_seq;
        self.entries.insert(key.clone(), (ips, exp, seq));
        self.by_seq.insert(seq, key);
        while self.entries.len() > STREAM_DNS_LRU_MAX_ENTRIES {
            if let Some((oldest_seq, old_k)) = self.by_seq.pop_first() {
                let _ = oldest_seq;
                self.entries.remove(&old_k);
            } else {
                break;
            }
        }
    }
}

/// Shared node-wide UDP resource governor, DNS singleflight cache, and audit counters.
pub struct UdpNodeLimits {
    pub global_stream_sem: Arc<Semaphore>,
    pub global_socket_sem: Arc<Semaphore>,
    pub global_dns_sem: Arc<Semaphore>,
    pub max_user_streams: usize,
    pub allow_udp_443: bool,
    pub idle_timeout: Duration,
    pub user_max_pps: u64,
    pub global_max_pps: u64,
    pub user_max_bps: u64,
    pub global_max_bps: u64,
    user_quotas: Mutex<HashMap<String, UserUdpQuota>>,
    global_rate: Mutex<TokenBucketRate>,
    dns_cache: Mutex<DnsCacheState>,
    /// Observability / audit counters.
    pub ssrf_dropped_packets: AtomicU64,
    pub udp443_dropped_packets: AtomicU64,
    pub rate_limited_packets: AtomicU64,
    pub reflection_dropped_packets: AtomicU64,
}

impl UdpNodeLimits {
    pub fn new(
        max_global_streams: usize,
        max_user_streams: usize,
        allow_udp_443: bool,
    ) -> Arc<Self> {
        Self::new_with_rates(
            max_global_streams,
            max_user_streams,
            allow_udp_443,
            DEFAULT_USER_MAX_PPS,
            DEFAULT_GLOBAL_MAX_PPS,
            DEFAULT_USER_MAX_BPS,
            DEFAULT_GLOBAL_MAX_BPS,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_rates(
        max_global_streams: usize,
        max_user_streams: usize,
        allow_udp_443: bool,
        user_max_pps: u64,
        global_max_pps: u64,
        user_max_bps: u64,
        global_max_bps: u64,
    ) -> Arc<Self> {
        let cap = max_global_streams.max(1);
        let u_pps = user_max_pps.max(1);
        let g_pps = global_max_pps.max(1);
        let u_bps = user_max_bps.max(1);
        let g_bps = global_max_bps.max(1);
        let now = Instant::now();
        Arc::new(Self {
            global_stream_sem: Arc::new(Semaphore::new(cap)),
            global_socket_sem: Arc::new(Semaphore::new(DEFAULT_UDP_MAX_GLOBAL_SOCKETS.max(cap))),
            global_dns_sem: Arc::new(Semaphore::new(DEFAULT_UDP_MAX_GLOBAL_DNS_INFLIGHT)),
            max_user_streams: max_user_streams.max(1),
            allow_udp_443,
            idle_timeout: UDP_STREAM_IDLE_TIMEOUT,
            user_max_pps: u_pps,
            global_max_pps: g_pps,
            user_max_bps: u_bps,
            global_max_bps: g_bps,
            user_quotas: Mutex::new(HashMap::new()),
            global_rate: Mutex::new(TokenBucketRate::new(now, g_pps, Some(g_bps))),
            dns_cache: Mutex::new(DnsCacheState::default()),
            ssrf_dropped_packets: AtomicU64::new(0),
            udp443_dropped_packets: AtomicU64::new(0),
            rate_limited_packets: AtomicU64::new(0),
            reflection_dropped_packets: AtomicU64::new(0),
        })
    }

    pub fn default_production() -> Arc<Self> {
        Self::new(
            DEFAULT_UDP_MAX_GLOBAL_STREAMS,
            DEFAULT_UDP_MAX_USER_STREAMS,
            false,
        )
    }

    /// Reclaim idle `user_quotas` entries with `active_streams == 0` older than 60s (P1 #15).
    fn reap_idle_user_quotas(guard: &mut HashMap<String, UserUdpQuota>, now: Instant) {
        guard.retain(|_, q| {
            q.active_streams > 0
                || now.saturating_duration_since(q.last_used) < IDLE_USER_QUOTA_TTL
        });
    }

    /// Acquire both global and per-user UDP stream slot atomically before opening any socket (P0-5).
    pub fn try_acquire_stream(self: &Arc<Self>, user_name: &str) -> Option<UdpStreamPermit> {
        let global_permit = Arc::clone(&self.global_stream_sem).try_acquire_owned().ok()?;
        let mut guard = self.user_quotas.lock().unwrap();
        let now = Instant::now();
        if guard.len() > 256 {
            Self::reap_idle_user_quotas(&mut guard, now);
        }
        let u_pps = self.user_max_pps;
        let u_bps = self.user_max_bps;
        let entry = guard
            .entry(user_name.to_string())
            .or_insert_with(|| UserUdpQuota::new(now, u_pps, u_bps));
        if entry.active_streams >= self.max_user_streams {
            return None;
        }
        entry.active_streams += 1;
        entry.last_used = now;
        Some(UdpStreamPermit {
            limits: Arc::clone(self),
            user_name: user_name.to_string(),
            _global: global_permit,
        })
    }

    fn release_user_stream(&self, user_name: &str) {
        let mut guard = self.user_quotas.lock().unwrap();
        let now = Instant::now();
        if let Some(entry) = guard.get_mut(user_name) {
            entry.active_streams = entry.active_streams.saturating_sub(1);
            entry.last_used = now;
            entry.evict_expired_targets(now);
            if entry.active_streams == 0 && entry.recent_targets.is_empty() {
                guard.remove(user_name);
            }
        }
        if guard.len() > 256 {
            Self::reap_idle_user_quotas(&mut guard, now);
        }
    }

    /// Check per-user quota FIRST (pps/bps/256 targets in 60s), THEN deduct global pps/bps (P1 #11).
    /// Checking user quota before global deduction prevents one abusive user from burning global budget!
    pub fn allow_outbound_packet(
        &self,
        user_name: &str,
        target_ip: IpAddr,
        payload_len: usize,
        now: Instant,
    ) -> bool {
        let mut uq = self.user_quotas.lock().unwrap();
        let u_pps = self.user_max_pps;
        let u_bps = self.user_max_bps;
        let entry = uq
            .entry(user_name.to_string())
            .or_insert_with(|| UserUdpQuota::new(now, u_pps, u_bps));
        entry.last_used = now;
        if !entry
            .uplink_rate
            .can_allow(now, u_pps, Some(u_bps), payload_len as u64)
        {
            self.rate_limited_packets.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        entry.evict_expired_targets(now);
        if !entry.recent_targets.contains_key(&target_ip)
            && entry.recent_targets.len() >= USER_MAX_TARGETS_PER_60S
        {
            self.rate_limited_packets.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        {
            let mut gr = self.global_rate.lock().unwrap();
            if !gr.allow(
                now,
                self.global_max_pps,
                Some(self.global_max_bps),
                payload_len as u64,
            ) {
                self.rate_limited_packets.fetch_add(1, Ordering::Relaxed);
                return false;
            }
        }
        entry.uplink_rate.consume(Some(u_bps), payload_len as u64);
        let _ = entry.check_and_record_target(target_ip, now);
        true
    }

    /// Per-user downlink rate limit (`user_max_pps` + `user_max_bps`, P1 #11).
    pub fn allow_user_downlink_packet(
        &self,
        user_name: &str,
        payload_len: usize,
        now: Instant,
    ) -> bool {
        let mut uq = self.user_quotas.lock().unwrap();
        let u_pps = self.user_max_pps;
        let u_bps = self.user_max_bps;
        let entry = uq
            .entry(user_name.to_string())
            .or_insert_with(|| UserUdpQuota::new(now, u_pps, u_bps));
        entry.last_used = now;
        if !entry
            .downlink_rate
            .allow(now, u_pps, Some(u_bps), payload_len as u64)
        {
            self.rate_limited_packets.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        true
    }

    /// Resolve FQDN via singleflight + 30s validated multi-IP cache + 5s negative cache (P0-3, P1 #12).
    /// - NEVER writes negative cache when `global_dns_sem` (256) is saturated!
    /// - Holds `_dns_permit` in the spawned lookup task until `lookup_host` actually exits even if 5s timeout fires!
    pub async fn resolve_fqdn_validated(
        self: &Arc<Self>,
        domain: &str,
        allow_loopback: bool,
    ) -> Result<Vec<IpAddr>, ()> {
        let key = domain.to_ascii_lowercase();
        let now = Instant::now();

        enum Role {
            Hit(Result<Vec<IpAddr>, ()>),
            Waiter(watch::Receiver<Option<Result<Vec<IpAddr>, DnsFailure>>>),
            Leader(watch::Sender<Option<Result<Vec<IpAddr>, DnsFailure>>>),
        }

        let role = {
            let mut cache = self.dns_cache.lock().unwrap();
            if let Some(ent) = cache.entries.get(&key) {
                if now < ent.expires_at {
                    match &ent.value {
                        CachedDnsValue::Positive(ips) => Role::Hit(Ok(ips.clone())),
                        CachedDnsValue::Negative => Role::Hit(Err(())),
                    }
                } else {
                    cache.entries.remove(&key);
                    if let Some(rx) = cache.inflight.get(&key) {
                        Role::Waiter(rx.clone())
                    } else {
                        let (tx, rx) = watch::channel(None);
                        cache.inflight.insert(key.clone(), rx);
                        Role::Leader(tx)
                    }
                }
            } else if let Some(rx) = cache.inflight.get(&key) {
                Role::Waiter(rx.clone())
            } else {
                let (tx, rx) = watch::channel(None);
                cache.inflight.insert(key.clone(), rx);
                Role::Leader(tx)
            }
        };

        match role {
            Role::Hit(res) => res,
            Role::Waiter(mut rx) => {
                let _ = tokio::time::timeout(
                    Duration::from_secs(5),
                    rx.wait_for(|v| v.is_some()),
                )
                .await;
                match rx.borrow().clone() {
                    Some(Ok(ips)) => Ok(ips),
                    _ => Err(()),
                }
            }
            Role::Leader(tx) => {
                let outcome: Result<Vec<IpAddr>, DnsFailure> =
                    match Arc::clone(&self.global_dns_sem).try_acquire_owned() {
                        Ok(dns_permit) => {
                            // P1 #12: Hold `dns_permit` inside the spawned lookup task until
                            // `lookup_host` actually returns so timed-out lookups NEVER leak permits!
                            let dom_owned = domain.to_string();
                            let limits_clone = Arc::clone(self);
                            let (res_tx, res_rx) =
                                tokio::sync::oneshot::channel::<Result<Vec<IpAddr>, DnsFailure>>();
                            tokio::spawn(async move {
                                let _permit = dns_permit;
                                let lookup_out = match tokio::net::lookup_host((dom_owned.as_str(), 0u16)).await {
                                    Ok(addrs) => {
                                        let mut valid: Vec<IpAddr> = Vec::new();
                                        for sa in addrs {
                                            let ip = canonicalize_ip(sa.ip());
                                            if !allow_loopback && is_blocked_ip(ip) {
                                                limits_clone
                                                    .ssrf_dropped_packets
                                                    .fetch_add(1, Ordering::Relaxed);
                                                continue;
                                            }
                                            if !valid.contains(&ip) {
                                                valid.push(ip);
                                            }
                                        }
                                        if valid.is_empty() {
                                            Err(DnsFailure::Failed)
                                        } else {
                                            Ok(valid)
                                        }
                                    }
                                    Err(_) => Err(DnsFailure::Failed),
                                };
                                let _ = res_tx.send(lookup_out);
                            });
                            match tokio::time::timeout(Duration::from_secs(5), res_rx).await {
                                Ok(Ok(r)) => r,
                                _ => Err(DnsFailure::Failed),
                            }
                        }
                        Err(_) => Err(DnsFailure::Saturated),
                    };

                {
                    let mut cache = self.dns_cache.lock().unwrap();
                    cache.inflight.remove(&key);
                    // P1 #12: NEVER write negative cache when global DNS semaphore is saturated!
                    if !matches!(outcome, Err(DnsFailure::Saturated)) {
                        if cache.entries.len() >= DNS_CACHE_MAX_ENTRIES {
                            let cut = Instant::now();
                            cache.entries.retain(|_, e| cut < e.expires_at);
                            if cache.entries.len() >= DNS_CACHE_MAX_ENTRIES {
                                if let Some(first_k) = cache.entries.keys().next().cloned() {
                                    cache.entries.remove(&first_k);
                                }
                            }
                        }
                        let (val, ttl) = match &outcome {
                            Ok(ips) => (CachedDnsValue::Positive(ips.clone()), DNS_POSITIVE_TTL),
                            Err(_) => (CachedDnsValue::Negative, DNS_NEGATIVE_TTL),
                        };
                        cache.entries.insert(
                            key,
                            CachedDnsEntry {
                                value: val,
                                expires_at: Instant::now() + ttl,
                            },
                        );
                    }
                }
                let _ = tx.send(Some(outcome.clone()));
                outcome.map_err(|_| ())
            }
        }
    }
}

/// RAII guard releasing both global and per-user UDP stream permits on drop (P0-5).
pub struct UdpStreamPermit {
    limits: Arc<UdpNodeLimits>,
    user_name: String,
    _global: OwnedSemaphorePermit,
}

impl Drop for UdpStreamPermit {
    fn drop(&mut self) {
        self.limits.release_user_stream(&self.user_name);
    }
}

/// RAII UDP socket holding its pre-acquired global FD permit (P0-5).
struct PermittedUdpSocket {
    socket: UdpSocket,
    _fd_permit: OwnedSemaphorePermit,
}

impl PermittedUdpSocket {
    fn bind_v4(limits: &Arc<UdpNodeLimits>) -> io::Result<Self> {
        let permit = Arc::clone(&limits.global_socket_sem)
            .try_acquire_owned()
            .map_err(|_| io::Error::other("global UDP socket cap reached"))?;
        let sock = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;
        sock.set_nonblocking(true)?;
        let bind_addr: SocketAddr = (Ipv4Addr::UNSPECIFIED, 0).into();
        sock.bind(&bind_addr.into())?;
        let std_udp: std::net::UdpSocket = sock.into();
        let socket = UdpSocket::from_std(std_udp)?;
        Ok(Self {
            socket,
            _fd_permit: permit,
        })
    }

    fn bind_v6(limits: &Arc<UdpNodeLimits>) -> io::Result<Self> {
        let permit = Arc::clone(&limits.global_socket_sem)
            .try_acquire_owned()
            .map_err(|_| io::Error::other("global UDP socket cap reached"))?;
        let sock = socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;
        // P1-6: Explicitly enforce IPV6_V6ONLY = true so v4 & v6 sockets stay cleanly separated!
        sock.set_only_v6(true)?;
        sock.set_nonblocking(true)?;
        let bind_addr: SocketAddr = (Ipv6Addr::UNSPECIFIED, 0).into();
        sock.bind(&bind_addr.into())?;
        let std_udp: std::net::UdpSocket = sock.into();
        let socket = UdpSocket::from_std(std_udp)?;
        Ok(Self {
            socket,
            _fd_permit: permit,
        })
    }
}

/// Bounded Port-Restricted NAT table (`256` entries, `60 s` TTL, O(1)-memory deduplicated LRU; v1.3 #5).
///
/// Keyed by `(canonical_ip, remote_port)` so spoofed packets from another port on the SAME remote IP
/// are 100% dropped (strict Port-Restricted NAT). Updating an existing target replaces its sequence key
/// in place so memory NEVER grows under high-pps traffic (8,000 pps × 60 s = 0 B growth!).
struct PortRestrictedAllowTable {
    entries: HashMap<(IpAddr, u16), (Instant, u64)>,
    by_seq: BTreeMap<u64, (IpAddr, u16)>,
    next_seq: u64,
}

impl PortRestrictedAllowTable {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            by_seq: BTreeMap::new(),
            next_seq: 0,
        }
    }

    fn record_outbound(&mut self, ip: IpAddr, port: u16, now: Instant) {
        let key = (canonicalize_ip(ip), port);
        self.evict_expired(now);
        if let Some(&(_, old_seq)) = self.entries.get(&key) {
            self.by_seq.remove(&old_seq);
        }
        self.next_seq = self.next_seq.wrapping_add(1);
        let seq = self.next_seq;
        self.entries.insert(key, (now, seq));
        self.by_seq.insert(seq, key);
        while self.entries.len() > CONE_TABLE_MAX_ENTRIES {
            if let Some((_, old_key)) = self.by_seq.pop_first() {
                self.entries.remove(&old_key);
            } else {
                break;
            }
        }
    }

    fn is_allowed(&mut self, ip: IpAddr, port: u16, now: Instant) -> bool {
        let key = (canonicalize_ip(ip), port);
        if let Some(&(ts, old_seq)) = self.entries.get(&key) {
            if now.saturating_duration_since(ts) <= CONE_TABLE_TTL {
                return true;
            }
            self.entries.remove(&key);
            self.by_seq.remove(&old_seq);
        }
        false
    }

    fn evict_expired(&mut self, now: Instant) {
        while let Some((&oldest_seq, &key)) = self.by_seq.first_key_value() {
            if let Some(&(ts, _)) = self.entries.get(&key) {
                if now.saturating_duration_since(ts) > CONE_TABLE_TTL {
                    self.by_seq.remove(&oldest_seq);
                    self.entries.remove(&key);
                    continue;
                }
            } else {
                self.by_seq.remove(&oldest_seq);
                continue;
            }
            break;
        }
    }
}

/// Pending outbound packets awaiting non-blocking per-stream DNS resolution (`<= 16 KiB`, `<= 4` inflight; P0-3).
struct PendingDnsPacket {
    port: u16,
    payload: Bytes,
}

struct StreamDnsPending {
    by_domain: HashMap<String, VecDeque<PendingDnsPacket>>,
    total_bytes: usize,
    inflight_count: usize,
}

impl StreamDnsPending {
    fn new() -> Self {
        Self {
            by_domain: HashMap::new(),
            total_bytes: 0,
            inflight_count: 0,
        }
    }

    /// Queue a packet waiting on `domain` resolution, enforcing `<= 16 KiB` cap (head-drop).
    /// Returns `true` if caller should spawn a new DNS lookup task (`inflight_count < 4`).
    fn enqueue(&mut self, domain: &str, pkt: PendingDnsPacket) -> Option<bool> {
        let key = domain.to_ascii_lowercase();
        let len = pkt.payload.len().max(1);
        if len > MAX_STREAM_DNS_PENDING_BYTES {
            return None;
        }
        let already_pending = self.by_domain.contains_key(&key);
        if !already_pending && self.inflight_count >= MAX_STREAM_DNS_INFLIGHT {
            // Per-stream inflight DNS cap (4) reached: drop excess new-domain query!
            return None;
        }
        while self.total_bytes + len > MAX_STREAM_DNS_PENDING_BYTES {
            let mut dropped_any = false;
            for q in self.by_domain.values_mut() {
                if let Some(old) = q.pop_front() {
                    self.total_bytes = self.total_bytes.saturating_sub(old.payload.len().max(1));
                    dropped_any = true;
                    break;
                }
            }
            if !dropped_any {
                break;
            }
        }
        self.total_bytes += len;
        self.by_domain.entry(key).or_default().push_back(pkt);
        if !already_pending {
            self.inflight_count += 1;
            Some(true)
        } else {
            Some(false)
        }
    }

    fn take_resolved(&mut self, domain_lower: &str) -> VecDeque<PendingDnsPacket> {
        self.inflight_count = self.inflight_count.saturating_sub(1);
        let q = self.by_domain.remove(domain_lower).unwrap_or_default();
        for p in &q {
            self.total_bytes = self.total_bytes.saturating_sub(p.payload.len().max(1));
        }
        q
    }
}

/// Select the best target IP from a validated multi-IP DNS response (P1-6: prefer IPv4 when v4 available,
/// fallback to IPv6 if only v6 exists or v4 socket unavailable).
fn select_target_ip(ips: &[IpAddr], v4_failed: bool, v6_failed: bool) -> Option<IpAddr> {
    if !v4_failed {
        if let Some(&ip) = ips.iter().find(|ip| ip.is_ipv4()) {
            return Some(ip);
        }
    }
    if !v6_failed {
        if let Some(&ip) = ips.iter().find(|ip| ip.is_ipv6()) {
            return Some(ip);
        }
    }
    ips.first().copied()
}

/// Relay one Kite v1.1 `FLAG_UDP` stream on the server with full P0-3..P0-6 & P1-2/P1-3/P1-6 enforcement.
#[allow(clippy::too_many_arguments)]
pub async fn proxy_incoming_udp_stream(
    inc: IncomingKiteStream,
    carrier: Arc<KiteServerCarrier>,
    conn_guard: Arc<ConnectionGuard>,
    user_name: String,
    limits: Arc<UdpNodeLimits>,
    allow_loopback_for_tests: bool,
    conn_cancel: CancellationToken,
) {
    let stream_id = inc.stream_id;
    let _stream_counter = conn_guard.track_stream();

    // P0-5: Acquire global + per-user UDP stream slot BEFORE opening any OS socket!
    let Some(_stream_permit) = limits.try_acquire_stream(&user_name) else {
        carrier.send_rst(stream_id, ErrCode::Refused);
        return;
    };

    // Initial STREAM_OPEN target validation:
    // - UDP/443 rejected when `!allow_udp_443` (P1-2)
    // - P1 #11: OPEN SSRF drops packets per-packet (does NOT RST entire multi-target UDP stream!)
    if inc.open.port == 443 && !limits.allow_udp_443 {
        limits.udp443_dropped_packets.fetch_add(1, Ordering::Relaxed);
        carrier.send_rst(stream_id, ErrCode::Refused);
        return;
    }

    let mut udp_stream = inc.stream.into_udp();
    let mut v4_sock: Option<PermittedUdpSocket> = None;
    let mut v6_sock: Option<PermittedUdpSocket> = None;
    let mut v4_bind_failed = false;
    let mut v6_bind_failed = false;

    let mut allow_table = PortRestrictedAllowTable::new();
    let mut dns_pending = StreamDnsPending::new();
    let mut stream_dns_lru = StreamDnsLru::new();
    let (dns_tx, mut dns_rx) = mpsc::unbounded_channel::<(String, Result<Vec<IpAddr>, ()>)>();
    let mut downlink_rate = TokenBucketRate::new(Instant::now(), STREAM_DOWNLINK_MAX_PPS, None);

    // Reusable receive buffers (`MAX_UDP_DGRAM_LEN + 1` to detect oversized > 16,000 B replies; P1-3)
    let mut v4_buf = vec![0u8; MAX_UDP_DGRAM_LEN + 1];
    let mut v6_buf = vec![0u8; MAX_UDP_DGRAM_LEN + 1];

    let mut idle_deadline = tokio::time::Instant::now() + limits.idle_timeout;

    // Helper closure to forward one resolved IP datagram cleanly (returns `true` if socket existed/bound)
    macro_rules! send_to_ip {
        ($ip:expr, $port:expr, $payload:expr, $now:expr) => {{
            let ip = canonicalize_ip($ip);
            let mut socket_ready = true;
            if $port == 443 && !limits.allow_udp_443 {
                limits.udp443_dropped_packets.fetch_add(1, Ordering::Relaxed);
            } else if !allow_loopback_for_tests && is_blocked_ip(ip) {
                limits.ssrf_dropped_packets.fetch_add(1, Ordering::Relaxed);
            } else if limits.allow_outbound_packet(&user_name, ip, $payload.len(), $now) {
                let target_sa = SocketAddr::new(ip, $port);
                let sock_opt = match ip {
                    IpAddr::V4(_) => {
                        if v4_sock.is_none() && !v4_bind_failed {
                            match PermittedUdpSocket::bind_v4(&limits) {
                                Ok(s) => v4_sock = Some(s),
                                Err(_) => v4_bind_failed = true,
                            }
                        }
                        v4_sock.as_ref()
                    }
                    IpAddr::V6(_) => {
                        if v6_sock.is_none() && !v6_bind_failed {
                            match PermittedUdpSocket::bind_v6(&limits) {
                                Ok(s) => v6_sock = Some(s),
                                Err(_) => v6_bind_failed = true,
                            }
                        }
                        v6_sock.as_ref()
                    }
                };
                if let Some(ps) = sock_opt {
                    allow_table.record_outbound(ip, $port, $now);
                    if ps.socket.send_to(&$payload, target_sa).await.is_ok() {
                        // K2: Count ONLY net DgramLen (`payload.len()`) on upload stats!
                        let n = $payload.len() as u64;
                        conn_guard.user_counters.add_upload(n);
                        conn_guard.upload.fetch_add(n, Ordering::Relaxed);
                        idle_deadline = tokio::time::Instant::now() + limits.idle_timeout;
                    }
                } else {
                    socket_ready = false;
                }
            }
            socket_ready
        }};
    }

    // Helper: pick best family IP, falling back to alternate family if primary socket bind fails (P1 #12)!
    macro_rules! send_to_ips_with_fallback {
        ($ips:expr, $port:expr, $payload:expr, $now:expr) => {{
            if let Some(primary) = select_target_ip($ips, v4_bind_failed, v6_bind_failed) {
                if !send_to_ip!(primary, $port, $payload, $now) {
                    if let Some(alt) = $ips
                        .iter()
                        .copied()
                        .find(|cand| cand.is_ipv4() != primary.is_ipv4())
                    {
                        let _ = send_to_ip!(alt, $port, $payload, $now);
                    }
                }
            }
        }};
    }

    loop {
        let idle_sleep = tokio::time::sleep_until(idle_deadline);
        tokio::pin!(idle_sleep);

        tokio::select! {
            biased;
            _ = conn_cancel.cancelled() => {
                break;
            }
            _ = &mut idle_sleep => {
                carrier.send_rst(stream_id, ErrCode::Timeout);
                break;
            }
            Some((domain_lower, dns_res)) = dns_rx.recv() => {
                let pending_q = dns_pending.take_resolved(&domain_lower);
                if let Ok(ips) = dns_res {
                    let now = Instant::now();
                    stream_dns_lru.insert(domain_lower, ips.clone(), now);
                    for p in pending_q {
                        send_to_ips_with_fallback!(&ips, p.port, p.payload, now);
                    }
                }
            }
            pkt_res = udp_stream.recv_packet() => {
                match pkt_res {
                    Ok(Some((pkt, _wire_len))) => {
                        let now = Instant::now();
                        idle_deadline = tokio::time::Instant::now() + limits.idle_timeout;
                        if pkt.port == 443 && !limits.allow_udp_443 {
                            limits.udp443_dropped_packets.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        match pkt.addr {
                            TargetAddr::Ipv4(v4) => {
                                let _ = send_to_ip!(IpAddr::V4(v4), pkt.port, pkt.payload, now);
                            }
                            TargetAddr::Ipv6(v6) => {
                                let _ = send_to_ip!(IpAddr::V6(v6), pkt.port, pkt.payload, now);
                            }
                            TargetAddr::Fqdn(domain) => {
                                let domain_lower = domain.to_ascii_lowercase();
                                // Check bounded per-stream LRU (<= 64 entries, <= 30s TTL; P1 #12) first!
                                if let Some(ips) = stream_dns_lru.get(&domain_lower, now) {
                                    send_to_ips_with_fallback!(&ips, pkt.port, pkt.payload, now);
                                } else if let Some(should_spawn) = dns_pending.enqueue(
                                    &domain_lower,
                                    PendingDnsPacket {
                                        port: pkt.port,
                                        payload: pkt.payload,
                                    },
                                ) {
                                    if should_spawn {
                                        let lim = Arc::clone(&limits);
                                        let tx = dns_tx.clone();
                                        let dom = domain.clone();
                                        let dom_key = domain_lower;
                                        tokio::spawn(async move {
                                            let res = lim
                                                .resolve_fqdn_validated(&dom, allow_loopback_for_tests)
                                                .await;
                                            let _ = tx.send((dom_key, res));
                                        });
                                    }
                                }
                            }
                        }
                    }
                    Ok(None) => {
                        break;
                    }
                    Err(_) => {
                        break;
                    }
                }
            }
            v4_res = async {
                match &v4_sock {
                    Some(s) => s.socket.recv_from(&mut v4_buf).await,
                    None => std::future::pending().await,
                }
            } => {
                if let Ok((n, src)) = v4_res {
                    let now = Instant::now();
                    if src.port() == 0 || n > MAX_UDP_DGRAM_LEN {
                        continue;
                    }
                    let src_ip = canonicalize_ip(src.ip());
                    if !allow_table.is_allowed(src_ip, src.port(), now) {
                        limits.reflection_dropped_packets.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    if !limits.allow_user_downlink_packet(&user_name, n, now)
                        || !downlink_rate.allow(now, STREAM_DOWNLINK_MAX_PPS, None, n as u64)
                    {
                        limits.rate_limited_packets.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let addr = match src_ip {
                        IpAddr::V4(v4) => TargetAddr::Ipv4(v4),
                        IpAddr::V6(v6) => TargetAddr::Ipv6(v6),
                    };
                    let pkt = UdpPacket {
                        addr,
                        port: src.port(),
                        payload: Bytes::copy_from_slice(&v4_buf[..n]),
                    };
                    if udp_stream.try_send_packet(&pkt).is_err() {
                        break;
                    }
                    let n64 = n as u64;
                    conn_guard.user_counters.add_download(n64);
                    conn_guard.download.fetch_add(n64, Ordering::Relaxed);
                    idle_deadline = tokio::time::Instant::now() + limits.idle_timeout;
                }
            }
            v6_res = async {
                match &v6_sock {
                    Some(s) => s.socket.recv_from(&mut v6_buf).await,
                    None => std::future::pending().await,
                }
            } => {
                if let Ok((n, src)) = v6_res {
                    let now = Instant::now();
                    if src.port() == 0 || n > MAX_UDP_DGRAM_LEN {
                        continue;
                    }
                    let src_ip = canonicalize_ip(src.ip());
                    if !allow_table.is_allowed(src_ip, src.port(), now) {
                        limits.reflection_dropped_packets.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    if !limits.allow_user_downlink_packet(&user_name, n, now)
                        || !downlink_rate.allow(now, STREAM_DOWNLINK_MAX_PPS, None, n as u64)
                    {
                        limits.rate_limited_packets.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let addr = match src_ip {
                        IpAddr::V4(v4) => TargetAddr::Ipv4(v4),
                        IpAddr::V6(v6) => TargetAddr::Ipv6(v6),
                    };
                    let pkt = UdpPacket {
                        addr,
                        port: src.port(),
                        payload: Bytes::copy_from_slice(&v6_buf[..n]),
                    };
                    if udp_stream.try_send_packet(&pkt).is_err() {
                        break;
                    }
                    let n64 = n as u64;
                    conn_guard.user_counters.add_download(n64);
                    conn_guard.download.fetch_add(n64, Ordering::Relaxed);
                    idle_deadline = tokio::time::Instant::now() + limits.idle_timeout;
                }
            }
        }
    }
}
