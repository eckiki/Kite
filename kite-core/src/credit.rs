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

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Waker;
use std::time::{Duration, Instant};

use rand::Rng;

use crate::{HIGH_WATERMARK_ENTER_BYTES, HIGH_WATERMARK_EXIT_BYTES, PROTOCOL_VERSION_V1_2};

/// Unique wire maximum credit ceiling per stream for Kite v1.0 (`0x01`, 4 MiB).
pub const MAX_STREAM_CREDIT: u32 = 4_194_304;

/// High-BDP wire maximum credit ceiling per stream for Kite v1.2 (`0x03`, 32 MiB since v1.8.1).
///
/// The full 32 MiB is only granted to a stream that is alone on its connection (dynamic
/// single-stream window). While a connection carries two or more active streams each
/// stream's target is capped at [`MAX_SHARED_STREAM_CREDIT`], so the per-connection worst
/// case stays at the previous `2 x 16 MiB`.
pub const MAX_STREAM_CREDIT_V1_2: u32 = 32 * 1024 * 1024;

/// Per-stream receive credit target cap while a connection has two or more active streams (16 MiB).
pub const MAX_SHARED_STREAM_CREDIT: u32 = 16 * 1024 * 1024;

/// Return the maximum per-stream credit ceiling for the negotiated protocol version.
#[inline]
pub fn max_stream_credit_for_version(version: u8) -> u32 {
    if version >= PROTOCOL_VERSION_V1_2 {
        MAX_STREAM_CREDIT_V1_2
    } else {
        MAX_STREAM_CREDIT
    }
}

/// Uniform initial stream credit for all streams (256 KiB).
pub const INIT_STREAM_CREDIT: u32 = 262_144;

/// Pure-unidirectional fallback interval (100 ms from `max(last_grant, stream_open)`).
pub const CREDIT_FALLBACK_INTERVAL: Duration = Duration::from_millis(100);

/// Maximum exponential backoff for credit retry when `ΣG` budget gate returns `delta == 0` (R-1 fix).
pub const CREDIT_RETRY_MAX_BACKOFF_MS: u64 = 1_000;

/// Default steady-state consumption trigger ratio `r` (~25% for v1.0, ~12.5% for v1.2).
pub const DEFAULT_TRIGGER_RATIO: f64 = 0.25;

/// Sample a fresh trigger ratio `r ∈ [0.20, 0.30]` for v1.0 (`0x01`).
pub fn sample_trigger_ratio() -> f64 {
    rand::thread_rng().gen_range(0.20..=0.30)
}

/// Sample a fresh trigger ratio appropriate for `max_credit` (16 MiB and above use `[0.08, 0.14]` for faster pipelining).
pub fn sample_trigger_ratio_for_max(max_credit: u32) -> f64 {
    if max_credit > MAX_STREAM_CREDIT {
        rand::thread_rng().gen_range(0.08..=0.14)
    } else {
        sample_trigger_ratio()
    }
}

/// High-watermark transition reported by process-level memory sampler (P0-2, P1-14).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatermarkTransition {
    Unchanged(bool),
    Entered,
    Exited,
}

/// Default global outbound send-buffer memory budget across all streams on a node (V1.6 P1-7: 64 MiB).
pub const DEFAULT_GLOBAL_OUTBOUND_BUF_BUDGET: usize = 64 * 1024 * 1024;
/// Maximum configurable global outbound send-buffer budget (128 MiB).
pub const MAX_GLOBAL_OUTBOUND_BUF_BUDGET: usize = 128 * 1024 * 1024;
/// Minimum dynamic per-stream send buffer floor under global outbound pressure (64 KiB).
pub const MIN_DYNAMIC_STREAM_SEND_BUF: usize = 64 * 1024;
/// Small soft reserve above `outbound_budget_bytes` strictly for empty (`buffered_bytes == 0`)
/// brand-new interactive streams so `/204` probes never starve behind saturated slow readers (V1.6.1 P1-1).
pub const EMPTY_STREAM_EMERGENCY_OVERHEAD: usize = 1024 * 1024;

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
    /// Node-wide total bytes currently queued in `StreamSendBuffer`s (V1.6 P1-7).
    outbound_buffered_bytes: AtomicUsize,
    /// Node-wide soft ceiling for outbound send buffers (default 64 MiB, max 128 MiB).
    outbound_budget_bytes: AtomicUsize,
    /// Fast atomic flag indicating >= 1 writer is awaiting global outbound budget release (V1.7.1 P1-1).
    outbound_wakers_pending: AtomicBool,
    /// Monotonic epoch incremented ONLY when outbound buffer bytes are freed or cap increases.
    outbound_freed_epoch: AtomicU64,
    /// FIFO queue of wakers blocked on global outbound budget saturation (bounded wakeup -> zero thundering herd!).
    outbound_wakers: Mutex<VecDeque<Waker>>,
}

/// RAII reservation of `bytes` inside `GlobalCreditBudget::outbound_buffered_bytes` (V1.7.1 P1-2).
/// Guarantees atomic check+reserve BEFORE reading TCP and zero leaked budget on partial reads/errors!
pub struct OutboundBytesReservation {
    budget: Arc<GlobalCreditBudget>,
    reserved: usize,
}

impl OutboundBytesReservation {
    #[inline]
    pub fn bytes(&self) -> usize {
        self.reserved
    }

    /// Commit `used` bytes (moving them into `StreamSendBuffer` ownership) and immediately release
    /// any unused remainder `reserved - used` back to `GlobalCreditBudget`.
    #[inline]
    pub fn commit(mut self, used: usize) {
        let actual = used.min(self.reserved);
        let unused = self.reserved - actual;
        self.reserved = 0;
        if unused > 0 {
            self.budget.sub_outbound_buffered(unused);
        }
    }
}

impl Drop for OutboundBytesReservation {
    fn drop(&mut self) {
        if self.reserved > 0 {
            let rem = self.reserved;
            self.reserved = 0;
            self.budget.sub_outbound_buffered(rem);
        }
    }
}

impl Default for GlobalCreditBudget {
    fn default() -> Self {
        Self {
            total_granted_unconsumed: AtomicU64::new(0),
            memory_current: AtomicU64::new(0),
            high_watermark: AtomicBool::new(false),
            enter_bytes: AtomicU64::new(HIGH_WATERMARK_ENTER_BYTES),
            exit_bytes: AtomicU64::new(HIGH_WATERMARK_EXIT_BYTES),
            outbound_buffered_bytes: AtomicUsize::new(0),
            outbound_budget_bytes: AtomicUsize::new(DEFAULT_GLOBAL_OUTBOUND_BUF_BUDGET),
            outbound_wakers_pending: AtomicBool::new(false),
            outbound_freed_epoch: AtomicU64::new(0),
            outbound_wakers: Mutex::new(VecDeque::new()),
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
            outbound_buffered_bytes: AtomicUsize::new(0),
            outbound_budget_bytes: AtomicUsize::new(DEFAULT_GLOBAL_OUTBOUND_BUF_BUDGET),
            outbound_wakers_pending: AtomicBool::new(false),
            outbound_freed_epoch: AtomicU64::new(0),
            outbound_wakers: Mutex::new(VecDeque::new()),
        })
    }

    #[inline]
    pub fn set_outbound_budget_bytes(&self, bytes: usize) {
        let clamped = bytes.clamp(1024 * 1024, MAX_GLOBAL_OUTBOUND_BUF_BUDGET);
        self.outbound_budget_bytes.store(clamped, Ordering::Release);
        self.outbound_freed_epoch.fetch_add(1, Ordering::SeqCst);
        self.wake_outbound_waiters_all();
    }

    #[inline]
    pub fn outbound_budget_bytes(&self) -> usize {
        self.outbound_budget_bytes.load(Ordering::Acquire)
    }

    #[inline]
    pub fn outbound_buffered(&self) -> usize {
        self.outbound_buffered_bytes.load(Ordering::Acquire)
    }

    /// Current monotonic epoch incremented whenever outbound buffer bytes are freed or cap increases.
    #[inline]
    pub fn outbound_freed_epoch(&self) -> u64 {
        self.outbound_freed_epoch.load(Ordering::SeqCst)
    }

    /// Register a waker to be notified ONLY when global outbound bytes are actually freed after
    /// `observed_epoch` (V1.7.1 P1-1: eliminates 100% CPU busy-spin at 56–64 MiB & high watermark!).
    pub fn register_outbound_waker(&self, waker: &Waker, observed_epoch: u64) {
        {
            let mut guard = self.outbound_wakers.lock().unwrap();
            if !guard.iter().any(|existing| existing.will_wake(waker)) {
                if guard.len() >= 16_384 {
                    guard.pop_front();
                }
                guard.push_back(waker.clone());
            }
            self.outbound_wakers_pending.store(true, Ordering::SeqCst);
        }
        if self.outbound_freed_epoch.load(Ordering::SeqCst) != observed_epoch {
            self.wake_outbound_waiters_bounded(2);
        }
    }

    /// Wake up to `max_wake` FIFO waiters when outbound buffer bytes are freed (zero thundering herd!).
    pub fn wake_outbound_waiters_bounded(&self, max_wake: usize) {
        if !self.outbound_wakers_pending.load(Ordering::Acquire) {
            return;
        }
        let mut to_wake: Vec<Waker> = Vec::with_capacity(max_wake.min(16));
        {
            let mut guard = self.outbound_wakers.lock().unwrap();
            for _ in 0..max_wake {
                if let Some(w) = guard.pop_front() {
                    to_wake.push(w);
                } else {
                    break;
                }
            }
            if guard.is_empty() {
                self.outbound_wakers_pending.store(false, Ordering::Release);
            }
        }
        for w in to_wake {
            w.wake();
        }
    }

    /// Wake all streams currently blocked on global outbound send-buffer saturation.
    pub fn wake_outbound_waiters_all(&self) {
        if self
            .outbound_wakers_pending
            .swap(false, Ordering::AcqRel)
        {
            let to_wake = {
                let mut guard = self.outbound_wakers.lock().unwrap();
                std::mem::take(&mut *guard)
            };
            for w in to_wake {
                w.wake();
            }
        }
    }

    /// Atomically check & reserve up to `want` outbound send-buffer bytes via CAS BEFORE reading
    /// upstream TCP (V1.7.1 P1-2: eliminates 96-stream concurrent check-then-read overshoot!).
    /// Returns `Some(OutboundBytesReservation)` with `bytes() >= 1`, or `None` if stream is blocked.
    pub fn try_reserve_outbound_bytes(
        self: &Arc<Self>,
        stream_buffered: usize,
        want: usize,
        max_cap: usize,
        high_wm_cap: usize,
        emergency_slab_len: usize,
    ) -> Option<OutboundBytesReservation> {
        if want == 0 {
            return None;
        }
        let high_wm = self.is_high_watermark();
        let budget = self.outbound_budget_bytes.load(Ordering::Acquire);
        let mut cur = self.outbound_buffered_bytes.load(Ordering::Acquire);
        loop {
            let grant = if high_wm {
                let rem = budget.saturating_sub(cur);
                let per_stream = high_wm_cap.min(rem);
                let avail = per_stream.saturating_sub(stream_buffered).min(rem);
                if avail > 0 {
                    want.min(avail)
                } else if stream_buffered == 0
                    && cur < budget.saturating_add(EMPTY_STREAM_EMERGENCY_OVERHEAD)
                {
                    let emerg_rem = budget
                        .saturating_add(EMPTY_STREAM_EMERGENCY_OVERHEAD)
                        .saturating_sub(cur);
                    want.min(emergency_slab_len).min(emerg_rem)
                } else {
                    0
                }
            } else if cur >= budget {
                if stream_buffered == 0
                    && cur < budget.saturating_add(EMPTY_STREAM_EMERGENCY_OVERHEAD)
                {
                    let emerg_rem = budget
                        .saturating_add(EMPTY_STREAM_EMERGENCY_OVERHEAD)
                        .saturating_sub(cur);
                    want.min(emergency_slab_len).min(emerg_rem)
                } else {
                    0
                }
            } else {
                let rem = budget - cur;
                let per_stream = if cur < budget / 2 {
                    max_cap.min(rem)
                } else {
                    (rem / 4).clamp(MIN_DYNAMIC_STREAM_SEND_BUF.min(rem), max_cap)
                };
                let avail = per_stream.saturating_sub(stream_buffered).min(rem);
                if avail > 0 {
                    want.min(avail)
                } else if stream_buffered == 0
                    && cur < budget.saturating_add(EMPTY_STREAM_EMERGENCY_OVERHEAD)
                {
                    let emerg_rem = budget
                        .saturating_add(EMPTY_STREAM_EMERGENCY_OVERHEAD)
                        .saturating_sub(cur);
                    want.min(emergency_slab_len).min(emerg_rem)
                } else {
                    0
                }
            };

            if grant == 0 {
                return None;
            }
            let next = cur.saturating_add(grant);
            match self.outbound_buffered_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(OutboundBytesReservation {
                        budget: Arc::clone(self),
                        reserved: grant,
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }

    /// True when an empty (`buffered_bytes == 0`) stream may still enqueue 1 single slab (`<= 16 KiB`)
    /// so new interactive requests never starve behind saturated slow readers (V1.6.1 P1-1).
    #[inline]
    pub fn allow_empty_stream_slab(&self) -> bool {
        let budget = self.outbound_budget_bytes.load(Ordering::Relaxed);
        let used = self.outbound_buffered_bytes.load(Ordering::Relaxed);
        used < budget.saturating_add(EMPTY_STREAM_EMERGENCY_OVERHEAD)
    }

    #[inline]
    pub fn add_outbound_buffered(&self, n: usize) {
        if n > 0 {
            self.outbound_buffered_bytes.fetch_add(n, Ordering::AcqRel);
        }
    }

    #[inline]
    pub fn sub_outbound_buffered(&self, n: usize) {
        if n > 0 {
            let mut cur = self.outbound_buffered_bytes.load(Ordering::Acquire);
            let final_val = loop {
                let next = cur.saturating_sub(n);
                match self.outbound_buffered_bytes.compare_exchange_weak(
                    cur,
                    next,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break next,
                    Err(actual) => cur = actual,
                }
            };
            self.outbound_freed_epoch.fetch_add(1, Ordering::SeqCst);
            let budget = self.outbound_budget_bytes.load(Ordering::Acquire);
            if self.outbound_wakers_pending.load(Ordering::SeqCst)
                && final_val < budget.saturating_add(EMPTY_STREAM_EMERGENCY_OVERHEAD)
            {
                let wake_n = (n / 16_384).clamp(1, 4);
                self.wake_outbound_waiters_bounded(wake_n);
            }
        }
    }

    /// Dynamically cap per-stream outbound `StreamSendBuffer` under the global outbound budget (V1.6 P1-7):
    /// - Under `high_watermark`: strictly capped at `high_wm_cap` (128 KiB).
    /// - Under `< 50%` global outbound usage: full `max_cap` (2 MiB) for peak single/8-stream BDP.
    /// - At `>= 50%` global outbound usage: scales smoothly down to `remaining / 4` (floor `64 KiB`,
    ///   and `0` once the global outbound budget is 100% exhausted) so slow readers never blow 1C1G RSS!
    #[inline]
    pub fn effective_stream_send_buf_cap(&self, max_cap: usize, high_wm_cap: usize) -> usize {
        if self.is_high_watermark() {
            return high_wm_cap;
        }
        let budget = self.outbound_budget_bytes.load(Ordering::Relaxed);
        let used = self.outbound_buffered_bytes.load(Ordering::Relaxed);
        if used >= budget {
            return 0;
        }
        let rem = budget - used;
        if used < budget / 2 {
            max_cap.min(rem)
        } else {
            (rem / 4).clamp(MIN_DYNAMIC_STREAM_SEND_BUF.min(rem), max_cap)
        }
    }

    /// True when the global credit budget has ample headroom (`< 50%` of `enter_bytes` and not in HW),
    /// allowing `0x03` streams to start at `4 MiB` on `STREAM_OPEN` for 0-ramp BDP saturation (V1.6).
    #[inline]
    pub fn has_fast_init_headroom(&self) -> bool {
        if self.is_high_watermark() {
            return false;
        }
        let enter = self.enter_bytes.load(Ordering::Relaxed);
        let used = self
            .memory_current
            .load(Ordering::Relaxed)
            .saturating_add(self.total_granted_unconsumed.load(Ordering::Relaxed));
        used < enter / 2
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
            self.outbound_freed_epoch.fetch_add(1, Ordering::SeqCst);
            self.wake_outbound_waiters_all();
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
        self.try_reserve_grant_for_target(live_ceiling, MAX_STREAM_CREDIT, MAX_STREAM_CREDIT)
    }

    /// Atomically reserve initial stream credit `reserve_bytes` ONLY IF
    /// `memory_current + ΣG + check_bytes <= enter_bytes` (C5 atomic `ΣG + INIT_STREAM_CREDIT` admission).
    pub fn try_reserve_initial_credit(&self, check_bytes: u32, reserve_bytes: u32) -> bool {
        let mut cur = self.total_granted_unconsumed.load(Ordering::Acquire);
        loop {
            let mem_cur = self.memory_current.load(Ordering::Acquire);
            let enter = self.enter_bytes.load(Ordering::Acquire);
            if mem_cur
                .saturating_add(cur)
                .saturating_add(check_bytes as u64)
                > enter
            {
                return false;
            }
            if reserve_bytes == 0 {
                return true;
            }
            let next = cur.saturating_add(reserve_bytes as u64);
            match self.total_granted_unconsumed.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Demand-driven atomic budget reservation (v1.2 R-1 & P1 #9):
    /// - Normal path: tries `desired_target.clamp(INIT_STREAM_CREDIT, max_credit)` if under `enter_bytes`
    ///   and not in high-watermark.
    /// - Fallback path: returns consumed credit up to `INIT_STREAM_CREDIT` so active streams NEVER deadlock
    ///   even when `ΣG` is saturated, without blowing past `INIT_STREAM_CREDIT`.
    pub fn try_reserve_grant_for_target(
        &self,
        live_ceiling: u32,
        desired_target: u32,
        max_credit: u32,
    ) -> (u32, u32) {
        let target = desired_target.clamp(INIT_STREAM_CREDIT, max_credit);
        let delta_normal = target.saturating_sub(live_ceiling);
        let delta_fallback = INIT_STREAM_CREDIT.saturating_sub(live_ceiling);

        let mut cur = self.total_granted_unconsumed.load(Ordering::Acquire);
        loop {
            let mem_cur = self.memory_current.load(Ordering::Acquire);
            let high_wm = self.high_watermark.load(Ordering::Acquire);
            let enter = self.enter_bytes.load(Ordering::Acquire);

            let (delta, eff_win) = if !high_wm
                && delta_normal > 0
                && mem_cur
                    .saturating_add(cur)
                    .saturating_add(delta_normal as u64)
                    < enter
            {
                (delta_normal, target)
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
    /// Maximum permitted live window ceiling for this stream (`4 MiB` v1.0, `32 MiB` v1.2).
    pub max_credit: u32,
    /// Effective live window ceiling for this stream (`262_144` ..= `max_credit`).
    pub effective_window: u32,
    /// Per-grant randomized trigger ratio re-sampled after every grant.
    pub trigger_ratio: f64,
    /// Whether the first-round expansion has been attempted.
    pub first_grant_done: bool,
    /// Stream creation timestamp.
    pub opened_at: Instant,
    /// Last time a `STREAM_CREDIT` grant was issued (or `None` before first grant).
    pub last_grant_at: Option<Instant>,
    /// R-1 fix: exponential backoff retry deadline when `try_reserve_grant` returns `delta == 0`.
    pub next_retry_at: Option<Instant>,
    /// Current retry backoff duration in ms (`100 -> 200 -> 400 -> 800 -> 1000`).
    pub retry_backoff_ms: u64,
}

impl RecvCreditLedger {
    /// Create a new ledger initialized with `InitStreamCredit = 262,144 B` and v1.0 `4 MiB` max.
    pub fn new(now: Instant) -> Self {
        Self::new_with_max(now, MAX_STREAM_CREDIT)
    }

    /// Create a new ledger with an explicit version-specific `max_credit` (`4 MiB` v1.0 / `32 MiB` v1.2).
    pub fn new_with_max(now: Instant, max_credit: u32) -> Self {
        let max_c = max_credit.max(INIT_STREAM_CREDIT);
        Self {
            granted_unconsumed: INIT_STREAM_CREDIT,
            received_pending: 0,
            consumed_unreported: 0,
            cumulative_reported: 0,
            cumulative_granted: INIT_STREAM_CREDIT as u64,
            max_credit: max_c,
            effective_window: INIT_STREAM_CREDIT,
            trigger_ratio: sample_trigger_ratio_for_max(max_c),
            first_grant_done: false,
            opened_at: now,
            last_grant_at: None,
            next_retry_at: None,
            retry_backoff_ms: 0,
        }
    }

    /// Verify conservation identity `G + P + C + cumulative_reported == cumulative_granted`
    /// and `G + P <= max_credit`.
    #[inline]
    pub fn check_invariants(&self) {
        let sum = self.granted_unconsumed as u64
            + self.received_pending as u64
            + self.consumed_unreported as u64
            + self.cumulative_reported;
        debug_assert_eq!(sum, self.cumulative_granted, "credit conservation violated");
        debug_assert!(
            self.live_ceiling() <= self.max_credit,
            "live ceiling {} exceeded max_credit {}",
            self.live_ceiling(),
            self.max_credit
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
        if self.next_retry_at.is_some_and(|retry| now < retry) {
            return false;
        }
        let r = trigger_ratio.clamp(0.10, 0.65);
        let current_live_ceiling = self.live_ceiling();
        let threshold = ((current_live_ceiling as f64) * r).floor() as u32;
        if self.consumed_unreported > 0 && self.consumed_unreported >= threshold {
            return true;
        }
        let anchor = self.last_grant_at.unwrap_or(self.opened_at).max(self.opened_at);
        self.consumed_unreported > 0
            && now.saturating_duration_since(anchor) >= CREDIT_FALLBACK_INTERVAL
    }

    /// Event-driven next credit fallback deadline (v1.1 P1-3 + v1.2 R-1 backoff).
    /// Returns `None` when `consumed_unreported == 0` so idle carriers wake 0 times/sec!
    /// Never stays in the past when `delta == 0` (honors exponential `next_retry_at`).
    #[inline]
    pub fn next_fallback_deadline(&self) -> Option<Instant> {
        if self.consumed_unreported == 0 {
            return None;
        }
        let anchor = self.last_grant_at.unwrap_or(self.opened_at).max(self.opened_at);
        let base = anchor + CREDIT_FALLBACK_INTERVAL;
        Some(match self.next_retry_at {
            Some(retry) => base.max(retry),
            None => base,
        })
    }

    /// R-1 fix: Record that a due grant returned `delta == 0` (budget gate saturated),
    /// advancing `next_retry_at` with exponential backoff `100 -> 200 -> 400 -> 800 -> 1000 ms`
    /// so `sleep_until` NEVER spins on a stale past deadline!
    pub fn record_grant_deferred(&mut self, now: Instant) {
        let next_ms = if self.retry_backoff_ms == 0 {
            100
        } else {
            (self.retry_backoff_ms.saturating_mul(2)).min(CREDIT_RETRY_MAX_BACKOFF_MS)
        };
        self.retry_backoff_ms = next_ms;
        self.next_retry_at = Some(now + Duration::from_millis(next_ms));
    }

    /// Clear retry backoff when global budget frees up or high-watermark exits.
    #[inline]
    pub fn reset_retry_backoff(&mut self) {
        self.next_retry_at = None;
        self.retry_backoff_ms = 0;
    }

    /// Compute demand-driven target live ceiling (v1.2 R-1 + V1.6 fast 1-RTT BDP ramp):
    /// - Initial grant with zero consumed bytes stays lean (`512 KiB`) under pressure or high concurrency,
    ///   or starts at `4 MiB` on `0x03` when `fast_init_4m` is true (plenty of `ΣG` headroom + low stream count).
    /// - Active bulk traffic (`consumed_unreported > 0`) jumps aggressively (`>= 8 MiB` / `4x` on `0x03`,
    ///   reaching the full cap (16 MiB shared, 32 MiB lone) within 1 RTT instead of crawling 4 RTTs!).
    #[inline]
    pub fn desired_target_window(&self, force_expand: bool) -> u32 {
        self.desired_target_window_with_headroom(force_expand, false)
    }

    #[inline]
    pub fn desired_target_window_with_headroom(
        &self,
        force_expand: bool,
        fast_init_4m: bool,
    ) -> u32 {
        self.desired_target_window_scaled(force_expand, if fast_init_4m { 16 } else { 64 }, fast_init_4m)
    }
    /// V1.7 P1-7 concurrency-aware fast-init receive credit target + v1.8.1 dynamic single-stream window:
    /// - A stream alone on its connection may grow to the full `max_credit` (32 MiB on `0x03`); with two or
    ///   more active streams every target is capped at [`MAX_SHARED_STREAM_CREDIT`] (16 MiB).
    /// - Single/dual streams (`<= 2`) under ample headroom start at that cap (0-RTT BDP ramp).
    /// - Medium concurrency (`<= 8`) starts at `8 MiB`; `<= 16` starts at `4 MiB`.
    /// - High concurrency (`> 16`, e.g. M-1 96 slow streams) stays strictly lean at `512 KiB`.
    #[inline]
    pub fn desired_target_window_scaled(
        &self,
        force_expand: bool,
        active_streams: usize,
        has_headroom: bool,
    ) -> u32 {
        let live = self.live_ceiling();
        // v1.8.1 dynamic single-stream window: only a lone stream may use the full ceiling.
        let cap = if active_streams <= 1 {
            self.max_credit
        } else {
            self.max_credit.min(MAX_SHARED_STREAM_CREDIT)
        };
        if self.consumed_unreported == 0 {
            if force_expand {
                if has_headroom && self.max_credit > MAX_STREAM_CREDIT {
                    let init_target = if active_streams <= 2 {
                        cap
                    } else if active_streams <= 8 {
                        8 * 1024 * 1024u32
                    } else if active_streams <= 16 {
                        4 * 1024 * 1024u32
                    } else {
                        live.max(INIT_STREAM_CREDIT).saturating_add(INIT_STREAM_CREDIT)
                    };
                    init_target.max(live).min(self.max_credit)
                } else {
                    (live.max(INIT_STREAM_CREDIT).saturating_add(INIT_STREAM_CREDIT))
                        .min(self.max_credit)
                }
            } else {
                live.max(INIT_STREAM_CREDIT).min(self.max_credit)
            }
        } else if self.max_credit > MAX_STREAM_CREDIT {
            let ramp = live
                .saturating_mul(4)
                .max(live.saturating_add(self.consumed_unreported.saturating_mul(8)))
                .max(8 * 1024 * 1024)
                .min(cap);
            ramp.max(live).clamp(INIT_STREAM_CREDIT, self.max_credit)
        } else {
            let ramp = live
                .saturating_mul(2)
                .max(live.saturating_add(self.consumed_unreported.saturating_mul(4)))
                .max(2 * 1024 * 1024);
            ramp.clamp(INIT_STREAM_CREDIT, self.max_credit)
        }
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
        self.trigger_ratio = sample_trigger_ratio_for_max(self.max_credit);
        self.first_grant_done = true;
        self.last_grant_at = Some(now);
        self.next_retry_at = None;
        self.retry_backoff_ms = 0;
        self.check_invariants();
    }
}

/// Sender-side credit tracker for a single stream.
#[derive(Debug, Clone, Copy)]
pub struct SendCreditLedger {
    /// Remaining bytes we are permitted to send on this stream.
    pub send_credit: u32,
    /// Maximum allowed send credit (`4 MiB` v1.0, `32 MiB` v1.2).
    pub max_credit: u32,
}

impl Default for SendCreditLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl SendCreditLedger {
    pub fn new() -> Self {
        Self::new_with_max(MAX_STREAM_CREDIT)
    }

    pub fn new_with_max(max_credit: u32) -> Self {
        Self {
            send_credit: INIT_STREAM_CREDIT,
            max_credit: max_credit.max(INIT_STREAM_CREDIT),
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
    /// Rejects `delta == 0` or `send_credit + delta > max_credit` (strict `>`).
    pub fn on_credit_received(&mut self, delta: u32) -> Result<(), CreditError> {
        if delta == 0 {
            return Err(CreditError::ZeroDelta);
        }
        let next = self.send_credit as u64 + delta as u64;
        if next > self.max_credit as u64 {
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

    let batch_limit = (active_streams.len() / 4).clamp(1, 8);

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
