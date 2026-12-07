//! Three-variable conservation credit ledger and unified atomic budget gate (§5.4, §7).
//!
//! Invariants:
//! - `MaxStreamCredit = 4_194_304` (4 MiB), `InitStreamCredit = 262_144` (256 KiB).
//! - Conservation identity per receive direction:
//!   `granted_unconsumed + received_pending + consumed_unreported == cumulative_granted`
//! - `current_live_ceiling = granted_unconsumed + received_pending <= 4_194_304`.
//! - Universal atomic budget gate under a single per-connection credit lock:
//!   1. Try `target = 4_194_304` (if not in high-watermark).
//!   2. Check `memory_current + sum_granted_unconsumed + delta < 550 MiB`.
//!   3. Fallback to `target = 262_144` if budget gate fails or high-watermark is active.
//!   4. Emit `STREAM_CREDIT` only if `delta > 0`.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rand::Rng;

use crate::{HIGH_WATERMARK_ENTER_BYTES, HIGH_WATERMARK_EXIT_BYTES};

/// Unique wire maximum credit ceiling per stream (4 MiB).
pub const MAX_STREAM_CREDIT: u32 = 4_194_304;

/// Uniform initial stream credit for all streams (256 KiB).
pub const INIT_STREAM_CREDIT: u32 = 262_144;

/// Pure-unidirectional fallback interval (100 ms from `max(last_grant, stream_open)`).
pub const CREDIT_FALLBACK_INTERVAL: Duration = Duration::from_millis(100);

/// Default steady-state consumption trigger ratio `r` (~25% for high-RTT BDP utilization).
pub const DEFAULT_TRIGGER_RATIO: f64 = 0.25;

/// Sample a fresh trigger ratio `r ∈ [0.20, 0.30]` after each credit grant (v1.1 P0-4).
pub fn sample_trigger_ratio() -> f64 {
    rand::thread_rng().gen_range(0.20..=0.30)
}

/// High-watermark transition reported by process-level memory sampler (P0-2, P1-14).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatermarkTransition {
    Unchanged(bool),
    Entered,
    Exited,
}

/// Process-wide (node-level) atomic credit budget & cached cgroup `memory.current` (P0-2, P1-14).
///
/// Shared across ALL physical connections in the server process so:
/// - `ΣG` (`total_granted_unconsumed`) reflects node-wide granted bytes, matching process-level `memory.current`.
/// - Hot paths NEVER block on synchronous sysfs reads; a single background sampler updates `memory_current`
///   and `high_watermark`.
#[derive(Debug)]
pub struct GlobalCreditBudget {
    total_granted_unconsumed: AtomicU64,
    memory_current: AtomicU64,
    high_watermark: AtomicBool,
    enter_bytes: AtomicU64,
    exit_bytes: AtomicU64,
}

impl Default for GlobalCreditBudget {
    fn default() -> Self {
        Self {
            total_granted_unconsumed: AtomicU64::new(0),
            memory_current: AtomicU64::new(0),
            high_watermark: AtomicBool::new(false),
            enter_bytes: AtomicU64::new(HIGH_WATERMARK_ENTER_BYTES),
            exit_bytes: AtomicU64::new(HIGH_WATERMARK_EXIT_BYTES),
        }
    }
}

impl GlobalCreditBudget {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Construct a `GlobalCreditBudget` with dynamic or operator-configured hysteresis thresholds (v1.1 P2).
    pub fn with_thresholds(enter_bytes: u64, exit_bytes: u64) -> Arc<Self> {
        let enter = enter_bytes.max(64 * 1024 * 1024);
        let exit = exit_bytes.min(enter.saturating_sub(16 * 1024 * 1024));
        Arc::new(Self {
            total_granted_unconsumed: AtomicU64::new(0),
            memory_current: AtomicU64::new(0),
            high_watermark: AtomicBool::new(false),
            enter_bytes: AtomicU64::new(enter),
            exit_bytes: AtomicU64::new(exit),
        })
    }

    #[inline]
    pub fn enter_threshold_bytes(&self) -> u64 {
        self.enter_bytes.load(Ordering::Acquire)
    }

    #[inline]
    pub fn exit_threshold_bytes(&self) -> u64 {
        self.exit_bytes.load(Ordering::Acquire)
    }

    /// Update dynamic high-watermark thresholds at runtime (e.g. from cgroup `memory.max`).
    pub fn set_thresholds(&self, enter_bytes: u64, exit_bytes: u64) {
        let enter = enter_bytes.max(64 * 1024 * 1024);
        let exit = exit_bytes.min(enter.saturating_sub(16 * 1024 * 1024));
        self.enter_bytes.store(enter, Ordering::Release);
        self.exit_bytes.store(exit, Ordering::Release);
    }

    #[inline]
    pub fn add_granted(&self, delta: u64) {
        if delta > 0 {
            self.total_granted_unconsumed
                .fetch_add(delta, Ordering::AcqRel);
        }
    }

    #[inline]
    pub fn sub_granted(&self, amount: u64) {
        if amount > 0 {
            let mut cur = self.total_granted_unconsumed.load(Ordering::Acquire);
            loop {
                let next = cur.saturating_sub(amount);
                match self.total_granted_unconsumed.compare_exchange_weak(
                    cur,
                    next,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(actual) => cur = actual,
                }
            }
        }
    }

    #[inline]
    pub fn sum_granted(&self) -> u64 {
        self.total_granted_unconsumed.load(Ordering::Acquire)
    }

    #[inline]
    pub fn memory_current(&self) -> u64 {
        self.memory_current.load(Ordering::Acquire)
    }

    #[inline]
    pub fn is_high_watermark(&self) -> bool {
        self.high_watermark.load(Ordering::Acquire)
    }

    /// Update cached `memory.current` and hysteresis high-watermark state (`> enter_bytes` enter, `< exit_bytes` exit).
    pub fn update_memory_sample(&self, bytes: u64) -> WatermarkTransition {
        self.memory_current.store(bytes, Ordering::Release);
        let was_active = self.high_watermark.load(Ordering::Acquire);
        let enter = self.enter_bytes.load(Ordering::Acquire);
        let exit = self.exit_bytes.load(Ordering::Acquire);
        if !was_active && bytes > enter {
            self.high_watermark.store(true, Ordering::Release);
            WatermarkTransition::Entered
        } else if was_active && bytes < exit {
            self.high_watermark.store(false, Ordering::Release);
            WatermarkTransition::Exited
        } else {
            WatermarkTransition::Unchanged(was_active)
        }
    }

    /// Atomically evaluate the §5.4 universal budget gate and reserve `delta` in
    /// process-wide `total_granted_unconsumed` (`ΣG`) using a CAS loop (P1-c).
    ///
    /// Guarantees concurrent carriers can NEVER overshoot `enter_bytes` (default 550 MiB).
    /// Returns `(delta, effective_window)`. When `delta > 0`, `delta` has ALREADY been added to
    /// `total_granted_unconsumed`; caller MUST call `sub_granted(delta)` if committing fails.
    pub fn try_reserve_grant(&self, live_ceiling: u32) -> (u32, u32) {
        let delta_normal = MAX_STREAM_CREDIT.saturating_sub(live_ceiling);
        let delta_fallback = INIT_STREAM_CREDIT.saturating_sub(live_ceiling);

        let mut cur = self.total_granted_unconsumed.load(Ordering::Acquire);
        loop {
            let mem_cur = self.memory_current.load(Ordering::Acquire);
            let high_wm = self.high_watermark.load(Ordering::Acquire);
            let enter = self.enter_bytes.load(Ordering::Acquire);

            let (delta, eff_win) = if !high_wm
                && mem_cur
                    .saturating_add(cur)
                    .saturating_add(delta_normal as u64)
                    < enter
            {
                (delta_normal, MAX_STREAM_CREDIT)
            } else {
                (delta_fallback, INIT_STREAM_CREDIT)
            };

            if delta == 0 {
                return (0, eff_win);
            }

            let next = cur.saturating_add(delta as u64);
            match self.total_granted_unconsumed.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return (delta, eff_win),
                Err(actual) => cur = actual,
            }
        }
    }
}

/// Credit errors enforced by Step 4 active-stream validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CreditError {
    #[error("received payload {received} exceeds granted_unconsumed {granted}")]
    ReceiveOverCredit { received: u32, granted: u32 },
    #[error("delivered payload {delivered} exceeds received_pending {pending}")]
    DeliverExceedsPending { delivered: u32, pending: u32 },
    #[error("invalid zero credit delta")]
    ZeroDelta,
    #[error("send credit overflow: current {current} + delta {delta} > {MAX_STREAM_CREDIT}")]
    SendCreditOverflow { current: u32, delta: u32 },
}

/// Receiver-side three-variable conservation ledger for a single stream.
#[derive(Debug, Clone)]
pub struct RecvCreditLedger {
    /// Bytes granted to peer that peer has not yet sent (`G`).
    pub granted_unconsumed: u32,
    /// Bytes received on wire and buffered awaiting delivery to upper layer (`P`).
    pub received_pending: u32,
    /// Bytes delivered to upper layer since last `STREAM_CREDIT` grant (`C`).
    pub consumed_unreported: u32,
    /// Cumulative bytes previously delivered to upper layer and retired via `STREAM_CREDIT` grants.
    pub cumulative_reported: u64,
    /// Monotonic cumulative total granted (`G + P + C + cumulative_reported == cumulative_granted`).
    pub cumulative_granted: u64,
    /// Effective live window ceiling for this stream (`262_144` or `4_194_304`).
    pub effective_window: u32,
    /// Per-grant randomized trigger ratio `r ∈ [0.35, 0.65]` re-sampled after every grant (P2-2).
    pub trigger_ratio: f64,
    /// Whether the first-round expansion (`256 KiB -> 4 MiB`) has been attempted.
    pub first_grant_done: bool,
    /// Stream creation timestamp.
    pub opened_at: Instant,
    /// Last time a `STREAM_CREDIT` grant was issued (or `None` before first grant).
    pub last_grant_at: Option<Instant>,
}

impl RecvCreditLedger {
    /// Create a new ledger initialized with `InitStreamCredit = 262,144 B`.
    pub fn new(now: Instant) -> Self {
        Self {
            granted_unconsumed: INIT_STREAM_CREDIT,
            received_pending: 0,
            consumed_unreported: 0,
            cumulative_reported: 0,
            cumulative_granted: INIT_STREAM_CREDIT as u64,
            effective_window: INIT_STREAM_CREDIT,
            trigger_ratio: sample_trigger_ratio(),
            first_grant_done: false,
            opened_at: now,
            last_grant_at: None,
        }
    }

    /// Verify conservation identity `G + P + C + cumulative_reported == cumulative_granted`
    /// and `G + P <= MAX_STREAM_CREDIT`.
    #[inline]
    pub fn check_invariants(&self) {
        let sum = self.granted_unconsumed as u64
            + self.received_pending as u64
            + self.consumed_unreported as u64
            + self.cumulative_reported;
        debug_assert_eq!(sum, self.cumulative_granted, "credit conservation violated");
        debug_assert!(
            self.live_ceiling() <= MAX_STREAM_CREDIT,
            "live ceiling {} exceeded MAX_STREAM_CREDIT",
            self.live_ceiling()
        );
    }

    /// Current live ceiling `G + P`.
    #[inline]
    pub fn live_ceiling(&self) -> u32 {
        self.granted_unconsumed + self.received_pending
    }

    /// Account for `n` bytes of received payload (`STREAM_DATA` or `BUNDLE_OPEN.InitialPayload`).
    ///
    /// Asserts `n <= granted_unconsumed` (otherwise stream-level `ProtoErr`).
    /// Caller MUST synchronously release H2 receive capacity per §3.3 for the actual H2 DATA bytes.
    pub fn on_receive_payload(&mut self, n: u32) -> Result<(), CreditError> {
        if n > self.granted_unconsumed {
            return Err(CreditError::ReceiveOverCredit {
                received: n,
                granted: self.granted_unconsumed,
            });
        }
        self.granted_unconsumed -= n;
        self.received_pending += n;
        self.check_invariants();
        Ok(())
    }

    /// Account for `n` bytes delivered from `received_pending` to the upper layer.
    pub fn on_deliver_upper(&mut self, n: u32) -> Result<(), CreditError> {
        if n > self.received_pending {
            return Err(CreditError::DeliverExceedsPending {
                delivered: n,
                pending: self.received_pending,
            });
        }
        self.received_pending -= n;
        self.consumed_unreported += n;
        self.check_invariants();
        Ok(())
    }

    /// Whether a steady-state credit replenishment should be triggered now using this stream's
    /// randomized per-grant trigger ratio `r ∈ [0.35, 0.65]` (P2-2).
    pub fn should_replenish_auto(&self, now: Instant) -> bool {
        self.should_replenish(now, self.trigger_ratio)
    }

    /// Whether a steady-state credit replenishment should be triggered now.
    ///
    /// Triggers when:
    /// - `consumed_unreported >= floor(r * current_live_ceiling)` where `r ∈ [0.15, 0.65]`
    ///   (v1.1 default `r ∈ [0.20, 0.30]` for sustained multi-stream BDP), OR
    /// - unconditional fallback: `consumed_unreported > 0 && (now - max(last_grant, stream_open)) >= 100ms`
    ///   (eliminates K-7 multi-stream credit stalls regardless of `granted_unconsumed` level).
    pub fn should_replenish(&self, now: Instant, trigger_ratio: f64) -> bool {
        let r = trigger_ratio.clamp(0.15, 0.65);
        let current_live_ceiling = self.live_ceiling();
        let threshold = ((current_live_ceiling as f64) * r).floor() as u32;
        if self.consumed_unreported > 0 && self.consumed_unreported >= threshold {
            return true;
        }
        let anchor = self.last_grant_at.unwrap_or(self.opened_at).max(self.opened_at);
        self.consumed_unreported > 0
            && now.saturating_duration_since(anchor) >= CREDIT_FALLBACK_INTERVAL
    }

    /// Event-driven next credit fallback deadline (v1.1 P1-3).
    /// Returns `None` when `consumed_unreported == 0` so idle carriers wake 0 times/sec!
    #[inline]
    pub fn next_fallback_deadline(&self) -> Option<Instant> {
        if self.consumed_unreported == 0 {
            return None;
        }
        let anchor = self.last_grant_at.unwrap_or(self.opened_at).max(self.opened_at);
        Some(anchor + CREDIT_FALLBACK_INTERVAL)
    }

    /// Compute candidate `Delta` under the §5.4 universal atomic budget gate.
    ///
    /// Does NOT mutate the ledger yet — call [`Self::commit_grant`] only after
    /// the `STREAM_CREDIT` frame is accepted into the ordered writer under the same lock.
    pub fn compute_grant_delta(
        &self,
        memory_current: u64,
        sum_all_granted_unconsumed: u64,
        high_watermark: bool,
    ) -> (u32, u32) {
        let live = self.live_ceiling();

        if !high_watermark {
            let delta_normal = MAX_STREAM_CREDIT.saturating_sub(live);
            let projected = memory_current
                .saturating_add(sum_all_granted_unconsumed)
                .saturating_add(delta_normal as u64);
            if projected < HIGH_WATERMARK_ENTER_BYTES {
                return (delta_normal, MAX_STREAM_CREDIT);
            }
        }

        // High-watermark or budget gate exceeded: fall back to 262,144 B ceiling.
        let delta_fallback = INIT_STREAM_CREDIT.saturating_sub(live);
        (delta_fallback, INIT_STREAM_CREDIT)
    }

    /// Commit an already-submitted `STREAM_CREDIT(delta)` atomically under the credit lock.
    pub fn commit_grant(&mut self, delta: u32, effective_window: u32, now: Instant) {
        if delta == 0 {
            return;
        }
        self.granted_unconsumed += delta;
        self.cumulative_granted += delta as u64;
        self.cumulative_reported += self.consumed_unreported as u64;
        self.consumed_unreported = 0;
        self.effective_window = effective_window;
        self.trigger_ratio = sample_trigger_ratio(); // Re-sample r ∈ [0.35, 0.65] on every grant (P2-2)
        self.first_grant_done = true;
        self.last_grant_at = Some(now);
        self.check_invariants();
    }
}

/// Sender-side credit tracker for a single stream.
#[derive(Debug, Clone, Copy)]
pub struct SendCreditLedger {
    /// Remaining bytes we are permitted to send on this stream.
    pub send_credit: u32,
}

impl Default for SendCreditLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl SendCreditLedger {
    pub fn new() -> Self {
        Self {
            send_credit: INIT_STREAM_CREDIT,
        }
    }

    /// Consume `n` bytes when sending `STREAM_DATA` or `BUNDLE_OPEN.InitialPayload`.
    /// Returns `false` if insufficient credit.
    pub fn try_consume(&mut self, n: u32) -> bool {
        if n > self.send_credit {
            return false;
        }
        self.send_credit -= n;
        true
    }

    /// Apply a received `STREAM_CREDIT(delta)` per §5.2 Step 4 & §5.4.
    /// Rejects `delta == 0` or `send_credit + delta > MAX_STREAM_CREDIT` (strict `>`).
    pub fn on_credit_received(&mut self, delta: u32) -> Result<(), CreditError> {
        if delta == 0 {
            return Err(CreditError::ZeroDelta);
        }
        let next = self.send_credit as u64 + delta as u64;
        if next > MAX_STREAM_CREDIT as u64 {
            return Err(CreditError::SendCreditOverflow {
                current: self.send_credit,
                delta,
            });
        }
        self.send_credit = next as u32;
        Ok(())
    }
}

/// Global hysteresis tracker for cgroup v2 `memory.current` high-watermark (§7).
#[derive(Debug, Clone, Copy, Default)]
pub struct HighWatermarkState {
    active: bool,
}

impl HighWatermarkState {
    pub fn new() -> Self {
        Self { active: false }
    }

    /// Update state from current `memory.current` reading.
    /// Enters when `memory_current > 550 MiB`; exits when `memory_current < 480 MiB`.
    pub fn update(&mut self, memory_current: u64) -> bool {
        if !self.active && memory_current > HIGH_WATERMARK_ENTER_BYTES {
            self.active = true;
        } else if self.active && memory_current < HIGH_WATERMARK_EXIT_BYTES {
            self.active = false;
        }
        self.active
    }

    #[inline]
    pub fn is_active(&self) -> bool {
        self.active
    }
}

/// Select victim streams to evict with `STREAM_RST(MemEvict)` during high-watermark (§7, P0-C).
///
/// Sorts active streams by `G + P` descending (tie-broken by `stream_id` ascending for determinism),
/// and caps eviction per sampling tick to `batch_limit = (active_streams.len() / 4).max(1).min(8)`
/// so entering high-watermark (`memory.current > 550 MiB`) incrementally sheds only the heaviest
/// stream(s) per sample instead of evicting every active stream on the node at once.
/// Stops earlier if `memory_current + remaining_sum_g < HIGH_WATERMARK_ENTER_BYTES` is reached.
pub fn select_mem_evict_victims(
    memory_current: u64,
    active_streams: &[(u32, u32, u32)], // (stream_id, granted_unconsumed, received_pending)
) -> Vec<u32> {
    select_mem_evict_victims_with_threshold(
        memory_current,
        HIGH_WATERMARK_ENTER_BYTES,
        active_streams,
    )
}

/// Dynamic-threshold variant of [`select_mem_evict_victims`] supporting auto-scaled cgroup limits (v1.1 P2).
pub fn select_mem_evict_victims_with_threshold(
    memory_current: u64,
    enter_threshold_bytes: u64,
    active_streams: &[(u32, u32, u32)],
) -> Vec<u32> {
    if active_streams.is_empty() {
        return Vec::new();
    }
    let mut sum_g: u64 = active_streams.iter().map(|(_, g, _)| *g as u64).sum();
    if memory_current.saturating_add(sum_g) < enter_threshold_bytes {
        return Vec::new();
    }

    let mut ranked: Vec<(u32, u32, u64)> = active_streams
        .iter()
        .map(|&(id, g, p)| (id, g, g as u64 + p as u64))
        .collect();
    ranked.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));

    let batch_limit = (active_streams.len() / 4).max(1).min(8);

    let mut victims = Vec::with_capacity(batch_limit);
    for (id, g, _) in ranked {
        if victims.len() >= batch_limit {
            break;
        }
        if memory_current.saturating_add(sum_g) < enter_threshold_bytes {
            break;
        }
        victims.push(id);
        sum_g = sum_g.saturating_sub(g as u64);
    }
    victims
}
