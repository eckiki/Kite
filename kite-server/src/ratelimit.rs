//! Four-stage anti-DoS rate limiters (§4.1, P0-4, P2-11).
//!
//! - Stage 1 (cheap, every request): per-IP token bucket backed by a strict fixed-capacity O(1)
//!   indexed doubly-linked LRU (max `65,536` entries; zero allocations & zero memory growth on
//!   repeated requests from existing IPs — fixes P0-4!) + per-connection 3-failure cap.
//! - Stage 4 (heavy-crypto gate, only requests passing Stage 3 strict 123-char Base64URL):
//!   per-IP `5 KEM ops/s` + global concurrency `32` + global `500 KEM ops/s` (checks global
//!   availability before deducting per-IP tokens — fixes P2-11).

use std::collections::HashMap;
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

    fn refill(&mut self, now: Instant) {
        let dt = now.saturating_duration_since(self.last_refill).as_secs_f64();
        if dt > 0.0 {
            self.tokens = (self.tokens + dt * self.rate_per_sec).min(self.capacity);
            self.last_refill = now;
        }
    }

    fn can_take(&mut self, now: Instant) -> bool {
        self.refill(now);
        self.tokens >= 1.0
    }

    fn try_take(&mut self, now: Instant) -> bool {
        if self.can_take(now) {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

struct LruNode {
    ip: IpAddr,
    bucket: TokenBucket,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Strictly bounded O(1) indexed doubly-linked LRU per-IP token bucket table (P0-4).
///
/// Memory is strictly capped at `max_entries` (`65,536`): updating an existing IP moves its
/// node to the MRU head in-place without appending to any auxiliary queue or allocating.
struct BoundedIpLimiter {
    nodes: Vec<LruNode>,
    index: HashMap<IpAddr, usize>,
    head: Option<usize>, // Most recently used
    tail: Option<usize>, // Least recently used (eviction candidate)
    max_entries: usize,
    capacity: f64,
    rate_per_sec: f64,
}

impl BoundedIpLimiter {
    fn new(max_entries: usize, capacity: f64, rate_per_sec: f64) -> Self {
        Self {
            nodes: Vec::new(),
            index: HashMap::new(),
            head: None,
            tail: None,
            max_entries: max_entries.max(1),
            capacity,
            rate_per_sec,
        }
    }

    fn move_to_front(&mut self, idx: usize) {
        if self.head == Some(idx) {
            return;
        }
        let prev = self.nodes[idx].prev;
        let next = self.nodes[idx].next;

        if let Some(p) = prev {
            self.nodes[p].next = next;
        }
        if let Some(n) = next {
            self.nodes[n].prev = prev;
        } else {
            // idx was tail
            self.tail = prev;
        }

        let old_head = self.head;
        self.nodes[idx].prev = None;
        self.nodes[idx].next = old_head;
        if let Some(h) = old_head {
            self.nodes[h].prev = Some(idx);
        } else {
            self.tail = Some(idx);
        }
        self.head = Some(idx);
    }

    /// Touch or insert `ip`, moving it to MRU head, and return its mutable `TokenBucket`.
    fn get_or_insert_bucket(&mut self, ip: IpAddr, now: Instant) -> &mut TokenBucket {
        if let Some(&idx) = self.index.get(&ip) {
            self.move_to_front(idx);
            return &mut self.nodes[idx].bucket;
        }

        if self.nodes.len() < self.max_entries {
            let idx = self.nodes.len();
            let old_head = self.head;
            self.nodes.push(LruNode {
                ip,
                bucket: TokenBucket::new(self.capacity, self.rate_per_sec, now),
                prev: None,
                next: old_head,
            });
            if let Some(h) = old_head {
                self.nodes[h].prev = Some(idx);
            } else {
                self.tail = Some(idx);
            }
            self.head = Some(idx);
            self.index.insert(ip, idx);
            &mut self.nodes[idx].bucket
        } else {
            // Reuse tail (LRU) slot in-place with ZERO allocation!
            let evict_idx = self.tail.expect("non-empty LRU has tail");
            let old_ip = self.nodes[evict_idx].ip;
            self.index.remove(&old_ip);
            self.nodes[evict_idx].ip = ip;
            self.nodes[evict_idx].bucket = TokenBucket::new(self.capacity, self.rate_per_sec, now);
            self.index.insert(ip, evict_idx);
            self.move_to_front(evict_idx);
            &mut self.nodes[evict_idx].bucket
        }
    }

    fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        self.get_or_insert_bucket(ip, now).try_take(now)
    }

    fn len(&self) -> usize {
        self.nodes.len()
    }
}

/// Combined Stage 1 (cheap) + Stage 4 (heavy KEM) rate limiter shared across server connections.
/// Used identically on both `T7-OFF` and `Kite-ON` paths (§4.1, §8 T7, P1-1).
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
    /// Enforces global concurrency `32`, global `500 KEM/s`, and per-IP `5 KEM/s`.
    /// P2-11: Checks global availability BEFORE deducting from per-IP bucket so global exhaustion
    /// never wastes a legitimate IP's quota.
    pub fn try_acquire_kem(&self, ip: IpAddr) -> Option<OwnedSemaphorePermit> {
        let permit = Arc::clone(&self.kem_concurrency).try_acquire_owned().ok()?;
        let now = Instant::now();

        let mut global = self.kem_global.lock().unwrap();
        if !global.can_take(now) {
            return None;
        }
        let mut per_ip = self.kem_per_ip.lock().unwrap();
        if !per_ip.allow(ip, now) {
            return None;
        }
        let _ = global.try_take(now);
        Some(permit)
    }

    /// Diagnostic entry count for bounded-memory unit tests (P0-4).
    pub fn tracked_cheap_ips(&self) -> usize {
        self.cheap_per_ip.lock().unwrap().len()
    }
}
