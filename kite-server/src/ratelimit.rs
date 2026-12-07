//! Four-stage anti-DoS rate limiters (§4.1).
//!
//! - Stage 1 (cheap, every request): per-IP token bucket (bounded 65,536-entry LRU) +
//!   per-connection 3-failure cap. Zero KEM ops, zero auth session allocations.
//! - Stage 4 (heavy-crypto gate, only requests passing Stage 3 strict 123-char Base64URL):
//!   per-IP `5 KEM ops/s` + global concurrency `32` + global `500 KEM ops/s`.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Maximum tracked IP entries before LRU eviction (§4.1).
pub const MAX_IP_TABLE_ENTRIES: usize = 65_536;

/// Per-connection authentication failure cap before reject/disconnect (§4.1).
pub const MAX_CONN_AUTH_FAILURES: u32 = 3;

/// Heavy-crypto gate defaults (§4.1).
pub const PER_IP_KEM_RATE_PER_SEC: f64 = 5.0;
pub const PER_IP_KEM_BURST: f64 = 5.0;
pub const GLOBAL_KEM_CONCURRENCY: usize = 32;
pub const GLOBAL_KEM_RATE_PER_SEC: f64 = 500.0;
pub const GLOBAL_KEM_BURST: f64 = 500.0;

#[derive(Debug, Clone)]
struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
    capacity: f64,
    rate_per_sec: f64,
}

impl TokenBucket {
    fn new(capacity: f64, rate_per_sec: f64, now: Instant) -> Self {
        Self {
            tokens: capacity,
            last_refill: now,
            capacity,
            rate_per_sec,
        }
    }

    fn try_take(&mut self, now: Instant) -> bool {
        let dt = now.saturating_duration_since(self.last_refill).as_secs_f64();
        if dt > 0.0 {
            self.tokens = (self.tokens + dt * self.rate_per_sec).min(self.capacity);
            self.last_refill = now;
        }
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Bounded `MAX_IP_TABLE_ENTRIES` (65,536) LRU-evicting per-IP token bucket table.
struct BoundedIpLimiter {
    entries: HashMap<IpAddr, (TokenBucket, u64)>,
    order: VecDeque<(IpAddr, u64)>,
    seq: u64,
    max_entries: usize,
    capacity: f64,
    rate_per_sec: f64,
}

impl BoundedIpLimiter {
    fn new(max_entries: usize, capacity: f64, rate_per_sec: f64) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            seq: 0,
            max_entries,
            capacity,
            rate_per_sec,
        }
    }

    fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        self.seq = self.seq.wrapping_add(1);
        let cur_seq = self.seq;

        if let Some((bucket, stamp)) = self.entries.get_mut(&ip) {
            *stamp = cur_seq;
            self.order.push_back((ip, cur_seq));
            return bucket.try_take(now);
        }

        // Evict oldest active entry if at cap (65,536)
        while self.entries.len() >= self.max_entries {
            if let Some((old_ip, old_seq)) = self.order.pop_front() {
                if let Some((_, live_seq)) = self.entries.get(&old_ip) {
                    if *live_seq == old_seq {
                        self.entries.remove(&old_ip);
                    }
                }
            } else {
                break;
            }
        }

        let mut bucket = TokenBucket::new(self.capacity, self.rate_per_sec, now);
        let ok = bucket.try_take(now);
        self.entries.insert(ip, (bucket, cur_seq));
        self.order.push_back((ip, cur_seq));
        ok
    }
}

/// Combined Stage 1 (cheap) + Stage 4 (heavy KEM) rate limiter shared across server connections.
/// Used identically on both `T7-OFF` and `Kite-ON` paths for Stage 1 (§4.1, §8 T7).
#[derive(Clone)]
pub struct AntiDosLimiter {
    cheap_per_ip: Arc<Mutex<BoundedIpLimiter>>,
    kem_per_ip: Arc<Mutex<BoundedIpLimiter>>,
    kem_global: Arc<Mutex<TokenBucket>>,
    kem_concurrency: Arc<Semaphore>,
}

impl AntiDosLimiter {
    pub fn new(cheap_ip_rate: f64, cheap_ip_burst: f64) -> Self {
        let now = Instant::now();
        Self {
            cheap_per_ip: Arc::new(Mutex::new(BoundedIpLimiter::new(
                MAX_IP_TABLE_ENTRIES,
                cheap_ip_burst,
                cheap_ip_rate,
            ))),
            kem_per_ip: Arc::new(Mutex::new(BoundedIpLimiter::new(
                MAX_IP_TABLE_ENTRIES,
                PER_IP_KEM_BURST,
                PER_IP_KEM_RATE_PER_SEC,
            ))),
            kem_global: Arc::new(Mutex::new(TokenBucket::new(
                GLOBAL_KEM_BURST,
                GLOBAL_KEM_RATE_PER_SEC,
                now,
            ))),
            kem_concurrency: Arc::new(Semaphore::new(GLOBAL_KEM_CONCURRENCY)),
        }
    }

    pub fn default_production() -> Self {
        Self::new(200.0, 200.0)
    }

    /// Stage 1: cheap per-IP gate (all requests pass through).
    pub fn allow_cheap(&self, ip: IpAddr) -> bool {
        let mut guard = self.cheap_per_ip.lock().unwrap();
        guard.allow(ip, Instant::now())
    }

    /// Stage 4: heavy-crypto gate (only called AFTER Stage 3 strict 123-char Base64URL passes).
    /// Enforces per-IP `5 KEM/s`, global `500 KEM/s`, and `32` concurrent permits.
    pub fn try_acquire_kem(&self, ip: IpAddr) -> Option<OwnedSemaphorePermit> {
        let permit = Arc::clone(&self.kem_concurrency).try_acquire_owned().ok()?;
        let now = Instant::now();
        {
            let mut per_ip = self.kem_per_ip.lock().unwrap();
            if !per_ip.allow(ip, now) {
                return None;
            }
        }
        {
            let mut global = self.kem_global.lock().unwrap();
            if !global.try_take(now) {
                return None;
            }
        }
        Some(permit)
    }
}
