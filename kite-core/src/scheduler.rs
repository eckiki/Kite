//! Three-state traffic scheduler and RFC 8785 JCS `TierManifest v1` (§6.1, §6.2).
//!
//! Unique State C transition order:
//! 1. New stream open intent (client) or verified first `OPEN` (server) -> State A.
//! 2. Else non-control pending queue >= `32,768 B` -> State B.
//! 3. Else remain in State C (immediate native `h2` writes).
//!
//! State B invariant (P0-1):
//! - Non-control batches (`OPEN`/`DATA`/`CHAFF`) MUST be packed to exactly `16,375 B` H2 DATA payload
//!   (`16,375 + 9B H2 header = 16,384 B`).
//! - Hysteresis exit: non-control queue `< 4,096 B` continuously for `200 ms`.
//! - Handshake absorption: if a `16,375 B` frame would already be emitted at the same scheduling
//!   instant without the pending handshake bytes, the handshake is absorbed; otherwise it waits
//!   until `B -> C` and becomes FIFO #1 of the next State A batch (with non-resetting `1,500 ms` deadline).

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use rand::Rng;
use sha2::{Digest, Sha256};

use crate::STATE_B_H2_DATA_PAYLOAD;

/// Frozen RFC 8785 JCS canonical `TierManifest v1` JSON string (§6.1).
///
/// SHA-256 of this exact byte sequence MUST equal Appendix A.2 `TierManifestHash`:
/// `a9650318d07179e0504d30ff0a9aa4473f059750b58fbbec7b2cf7a5e60fc3d6`.
pub const TIER_MANIFEST_V1_JCS: &str = r#"{"batch_coalesce_ms":20,"downlink_slots":[{"bytes":1024,"dt_ms":25,"w":2000},{"bytes":2048,"dt_ms":55,"w":3000},{"bytes":4096,"dt_ms":95,"w":2500},{"bytes":5120,"dt_ms":150,"w":1500},{"bytes":6144,"dt_ms":210,"w":1000}],"high_thresh_bytes":32768,"hysteresis_ms":200,"low_thresh_bytes":4096,"max_admission_wait_ms":1500,"max_batch_bytes":65568,"max_batch_streams":32,"max_pending_admission":64,"record_size_bytes":16384,"t_rtcd_max_ms":1200,"t_slot_max_ms":220,"tail_dist":[{"cnt":1,"dt_ms":45,"w":3000},{"cnt":2,"dt_ms":70,"w":3500},{"cnt":3,"dt_ms":95,"w":2500},{"cnt":4,"dt_ms":130,"w":1000}],"tier_id":1,"uplink_slots":[{"bytes":160,"dt_ms":18,"w":2500},{"bytes":288,"dt_ms":35,"w":3500},{"bytes":448,"dt_ms":65,"w":2500},{"bytes":608,"dt_ms":105,"w":1500}]}"#;

/// Frozen RFC 8785 JCS canonical `TierManifest v1.3` low-overhead profile (`tier_id: 2`).
/// - `batch_coalesce_ms = 2` (v1.3 #9: cuts 30-concurrent & warm-request added latency)
/// - `uplink_slots` start at `>= 4096 B` so interactive requests fit in the first uplink slot
/// - Independent JCS hash so `PROFILE_PUSH` binds cleanly without colliding with `tier_id: 1`.
pub const TIER_MANIFEST_V1_2_JCS: &str = r#"{"batch_coalesce_ms":2,"downlink_slots":[{"bytes":4096,"dt_ms":3,"w":2500},{"bytes":6144,"dt_ms":6,"w":3500},{"bytes":8192,"dt_ms":10,"w":2500},{"bytes":12288,"dt_ms":14,"w":1500}],"high_thresh_bytes":32768,"hysteresis_ms":80,"low_thresh_bytes":4096,"max_admission_wait_ms":1500,"max_batch_bytes":65568,"max_batch_streams":32,"max_pending_admission":64,"record_size_bytes":16384,"t_rtcd_max_ms":120,"t_slot_max_ms":20,"tail_dist":[{"cnt":0,"dt_ms":5,"w":7000},{"cnt":1,"dt_ms":8,"w":3000}],"tier_id":2,"uplink_slots":[{"bytes":4096,"dt_ms":2,"w":3000},{"bytes":6144,"dt_ms":4,"w":3500},{"bytes":8192,"dt_ms":6,"w":2500},{"bytes":12288,"dt_ms":8,"w":1000}]}"#;

/// Frozen RFC 8785 JCS canonical `TierManifest v1.4` continuous-shaping profile (`tier_id: 3`).
/// - Retains exact `16,375 B` State B bulk non-tail framing
/// - Signals `run_carrier_writer` to sample interactive State A slots and tail padding continuously
///   from `ShapeAdvConfig` instead of discrete table entries (eliminating D2 fixed-dt spikes).
pub const TIER_MANIFEST_V1_4_JCS: &str = r#"{"batch_coalesce_ms":2,"downlink_slots":[{"bytes":4096,"dt_ms":3,"w":2500},{"bytes":6144,"dt_ms":6,"w":3500},{"bytes":8192,"dt_ms":10,"w":2500},{"bytes":12288,"dt_ms":14,"w":1500}],"high_thresh_bytes":32768,"hysteresis_ms":250,"low_thresh_bytes":4096,"max_admission_wait_ms":1500,"max_batch_bytes":65568,"max_batch_streams":32,"max_pending_admission":64,"record_size_bytes":16384,"shape_mode":"continuous_v1_4","t_rtcd_max_ms":120,"t_slot_max_ms":20,"tail_dist":[{"cnt":0,"dt_ms":5,"w":7000},{"cnt":1,"dt_ms":8,"w":3000}],"tier_id":3,"uplink_slots":[{"bytes":4096,"dt_ms":2,"w":3000},{"bytes":6144,"dt_ms":4,"w":3500},{"bytes":8192,"dt_ms":6,"w":2500},{"bytes":12288,"dt_ms":8,"w":1000}]}"#;

/// Compute SHA-256 of the frozen v1.2 low-overhead `TIER_MANIFEST_V1_2_JCS`.
pub fn v1_2_tier_manifest_hash() -> [u8; 32] {
    tier_manifest_hash(TIER_MANIFEST_V1_2_JCS)
}

/// Compute SHA-256 of the frozen v1.4 continuous-shaping `TIER_MANIFEST_V1_4_JCS`.
pub fn v1_4_tier_manifest_hash() -> [u8; 32] {
    tier_manifest_hash(TIER_MANIFEST_V1_4_JCS)
}

/// Exact sum of integer weights in every distribution table (`10000`).
pub const WEIGHT_SUM: u32 = 10_000;

/// Compute SHA-256 of a JCS-canonicalized TierManifest JSON string.
pub fn tier_manifest_hash(jcs_json: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(jcs_json.as_bytes());
    h.finalize().into()
}

/// Compute SHA-256 of the frozen baseline `TIER_MANIFEST_V1_JCS`.
pub fn baseline_tier_manifest_hash() -> [u8; 32] {
    tier_manifest_hash(TIER_MANIFEST_V1_JCS)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotEntry {
    pub bytes: usize,
    pub dt_ms: u64,
    pub w: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TailEntry {
    pub cnt: usize,
    pub dt_ms: u64,
    pub w: u32,
}

/// Parsed & validated TierManifest parameters.
#[derive(Debug, Clone)]
pub struct TierManifest {
    pub tier_id: u16,
    pub batch_coalesce_ms: u64,
    pub max_batch_streams: usize,
    pub max_batch_bytes: usize,
    pub max_pending_admission: usize,
    pub max_admission_wait_ms: u64,
    pub t_rtcd_max_ms: u64,
    pub t_slot_max_ms: u64,
    pub high_thresh_bytes: usize,
    pub low_thresh_bytes: usize,
    pub hysteresis_ms: u64,
    pub record_size_bytes: usize,
    pub uplink_slots: Vec<SlotEntry>,
    pub downlink_slots: Vec<SlotEntry>,
    pub tail_dist: Vec<TailEntry>,
    pub jcs_hash: [u8; 32],
}

impl TierManifest {
    /// Frozen baseline `TierManifest v1` (§6.1).
    pub fn baseline_v1() -> Self {
        let m = Self {
            tier_id: 1,
            batch_coalesce_ms: 20,
            max_batch_streams: 32,
            max_batch_bytes: 65_568,
            max_pending_admission: 64,
            max_admission_wait_ms: 1_500,
            t_rtcd_max_ms: 1_200,
            t_slot_max_ms: 220,
            high_thresh_bytes: 32_768,
            low_thresh_bytes: 4_096,
            hysteresis_ms: 200,
            record_size_bytes: 16_384,
            uplink_slots: vec![
                SlotEntry { bytes: 160, dt_ms: 18, w: 2500 },
                SlotEntry { bytes: 288, dt_ms: 35, w: 3500 },
                SlotEntry { bytes: 448, dt_ms: 65, w: 2500 },
                SlotEntry { bytes: 608, dt_ms: 105, w: 1500 },
            ],
            downlink_slots: vec![
                SlotEntry { bytes: 1024, dt_ms: 25, w: 2000 },
                SlotEntry { bytes: 2048, dt_ms: 55, w: 3000 },
                SlotEntry { bytes: 4096, dt_ms: 95, w: 2500 },
                SlotEntry { bytes: 5120, dt_ms: 150, w: 1500 },
                SlotEntry { bytes: 6144, dt_ms: 210, w: 1000 },
            ],
            tail_dist: vec![
                TailEntry { cnt: 1, dt_ms: 45, w: 3000 },
                TailEntry { cnt: 2, dt_ms: 70, w: 3500 },
                TailEntry { cnt: 3, dt_ms: 95, w: 2500 },
                TailEntry { cnt: 4, dt_ms: 130, w: 1000 },
            ],
            jcs_hash: baseline_tier_manifest_hash(),
        };
        debug_assert!(m.validate_weights());
        m
    }

    /// Low-overhead Kite v1.3 traffic shaping profile (`tier_id: 2`, independent JCS hash):
    /// - `batch_coalesce_ms = 2`, first uplink slot `>= 4096 B` (v1.3 #9)
    /// - Preserves exact `16,375 B` State B framing with its own `TIER_MANIFEST_V1_2_JCS` hash.
    pub fn v1_2_low_overhead() -> Self {
        let m = Self {
            tier_id: 2,
            batch_coalesce_ms: 2,
            max_batch_streams: 32,
            max_batch_bytes: 65_568,
            max_pending_admission: 64,
            max_admission_wait_ms: 1_500,
            t_rtcd_max_ms: 120,
            t_slot_max_ms: 20,
            high_thresh_bytes: 32_768,
            low_thresh_bytes: 4_096,
            hysteresis_ms: 80,
            record_size_bytes: 16_384,
            uplink_slots: vec![
                SlotEntry { bytes: 4096, dt_ms: 2, w: 3000 },
                SlotEntry { bytes: 6144, dt_ms: 4, w: 3500 },
                SlotEntry { bytes: 8192, dt_ms: 6, w: 2500 },
                SlotEntry { bytes: 12288, dt_ms: 8, w: 1000 },
            ],
            downlink_slots: vec![
                SlotEntry { bytes: 4096, dt_ms: 3, w: 2500 },
                SlotEntry { bytes: 6144, dt_ms: 6, w: 3500 },
                SlotEntry { bytes: 8192, dt_ms: 10, w: 2500 },
                SlotEntry { bytes: 12288, dt_ms: 14, w: 1500 },
            ],
            tail_dist: vec![
                TailEntry { cnt: 0, dt_ms: 5, w: 7000 },
                TailEntry { cnt: 1, dt_ms: 8, w: 3000 },
            ],
            jcs_hash: v1_2_tier_manifest_hash(),
        };
        debug_assert!(m.validate_weights());
        m
    }

    /// Alias retained for callers transitioning from v1.1 -> v1.2 low-overhead shaping profile.
    pub fn v1_1_low_overhead() -> Self {
        Self::v1_2_low_overhead()
    }

    /// Kite v1.5 continuous-shaping profile (`tier_id: 3`, independent JCS hash):
    /// - Preserves full `16,375 B` State B bulk non-tail framing
    /// - Hysteresis raised to `250 ms` so bulk downloads never drop back into State A mid-stream (P1-5)
    /// - Uses continuous `ShapeAdvConfig` distributions for State A interactive slots & tail padding (D2).
    pub fn v1_4_continuous() -> Self {
        let mut m = Self::v1_2_low_overhead();
        m.tier_id = 3;
        m.hysteresis_ms = 250;
        m.jcs_hash = v1_4_tier_manifest_hash();
        m
    }

    /// Assert all three discrete integer weight tables sum to exactly `10,000`.
    pub fn validate_weights(&self) -> bool {
        let up: u32 = self.uplink_slots.iter().map(|e| e.w).sum();
        let dn: u32 = self.downlink_slots.iter().map(|e| e.w).sum();
        let tl: u32 = self.tail_dist.iter().map(|e| e.w).sum();
        up == WEIGHT_SUM && dn == WEIGHT_SUM && tl == WEIGHT_SUM
    }

    pub fn sample_uplink_slot<R: Rng + ?Sized>(&self, rng: &mut R) -> SlotEntry {
        let mut pick = rng.gen_range(0..WEIGHT_SUM);
        for &entry in &self.uplink_slots {
            if pick < entry.w {
                return entry;
            }
            pick -= entry.w;
        }
        *self.uplink_slots.last().unwrap()
    }

    pub fn sample_downlink_slot<R: Rng + ?Sized>(&self, rng: &mut R) -> SlotEntry {
        let mut pick = rng.gen_range(0..WEIGHT_SUM);
        for &entry in &self.downlink_slots {
            if pick < entry.w {
                return entry;
            }
            pick -= entry.w;
        }
        *self.downlink_slots.last().unwrap()
    }

    pub fn sample_tail<R: Rng + ?Sized>(&self, rng: &mut R) -> TailEntry {
        let mut pick = rng.gen_range(0..WEIGHT_SUM);
        for &entry in &self.tail_dist {
            if pick < entry.w {
                return entry;
            }
            pick -= entry.w;
        }
        *self.tail_dist.last().unwrap()
    }

    /// State B H2 DATA payload size (`record_size_bytes - 9 = 16,375 B`).
    #[inline]
    pub fn state_b_data_payload_len(&self) -> usize {
        self.record_size_bytes.saturating_sub(9).max(STATE_B_H2_DATA_PAYLOAD)
    }
}

/// Three mutually exclusive traffic-shaping states (§6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShapingState {
    /// State A: Coalesced coupled RTCD shaping state for handshakes.
    StateA {
        t0: Instant,
        batch_deadline: Instant,
        rtcd_deadline: Instant,
    },
    /// State B: Bulk sustained traffic; enforces exact `16,375 B` H2 DATA frames.
    StateB {
        low_since: Option<Instant>,
    },
    /// State C: Steady-state immediate native `h2` transmission.
    StateC,
}

/// Pending unnumbered open intent in the client-only Pending Admission Queue (max 64, 1500ms).
#[derive(Debug, Clone)]
pub struct PendingAdmission<T> {
    pub item: T,
    pub approx_bytes: usize,
    pub enqueued_at: Instant,
    pub deadline: Instant,
}

/// Client-only unnumbered Pending Admission Queue (`MaxPendingAdmission = 64`, `1,500 ms` non-resetting).
#[derive(Debug)]
pub struct PendingAdmissionQueue<T> {
    queue: VecDeque<PendingAdmission<T>>,
    max_len: usize,
    max_wait: Duration,
}

impl<T> PendingAdmissionQueue<T> {
    pub fn new(manifest: &TierManifest) -> Self {
        Self {
            queue: VecDeque::with_capacity(manifest.max_pending_admission),
            max_len: manifest.max_pending_admission,
            max_wait: Duration::from_millis(manifest.max_admission_wait_ms),
        }
    }

    /// Enqueue a new unnumbered open intent.
    /// Returns `Err(item)` (local-only failure, no StreamID claimed, no wire frame) if full (`>= 64`).
    pub fn push(&mut self, item: T, approx_bytes: usize, now: Instant) -> Result<(), T> {
        if self.queue.len() >= self.max_len {
            return Err(item);
        }
        self.queue.push_back(PendingAdmission {
            item,
            approx_bytes,
            enqueued_at: now,
            deadline: now + self.max_wait,
        });
        Ok(())
    }

    /// Evict and return all items whose `1,500 ms` non-resetting admission deadline has expired.
    /// Expired items fail locally ONLY (never numbered, never sent on wire).
    pub fn expire(&mut self, now: Instant) -> Vec<T> {
        let mut expired = Vec::new();
        while let Some(front) = self.queue.front() {
            if now >= front.deadline {
                if let Some(entry) = self.queue.pop_front() {
                    expired.push(entry.item);
                }
            } else {
                break;
            }
        }
        expired
    }

    /// Drain FIFO batch up to `max_streams` and `max_bytes` (guaranteeing at least 1 if non-empty
    /// and its own size fits `max_bytes`).
    pub fn drain_batch(&mut self, max_streams: usize, max_bytes: usize) -> Vec<PendingAdmission<T>> {
        let mut batch = Vec::new();
        let mut total_bytes = 0usize;
        while batch.len() < max_streams {
            let Some(front) = self.queue.front() else {
                break;
            };
            if !batch.is_empty() && total_bytes + front.approx_bytes > max_bytes {
                break;
            }
            let entry = self.queue.pop_front().unwrap();
            total_bytes += entry.approx_bytes;
            batch.push(entry);
        }
        batch
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    pub fn len(&self) -> usize {
        self.queue.len()
    }

    pub fn pop_front(&mut self) -> Option<PendingAdmission<T>> {
        self.queue.pop_front()
    }
}

/// Three-state scheduler implementing §6.2 unique transition table.
#[derive(Debug, Clone)]
pub struct TrafficScheduler {
    pub manifest: TierManifest,
    pub state: ShapingState,
    pub shaping_enabled: bool,
}

impl TrafficScheduler {
    pub fn new(manifest: TierManifest, shaping_enabled: bool) -> Self {
        Self {
            manifest,
            state: ShapingState::StateC,
            shaping_enabled,
        }
    }

    /// Evaluate State C unique transition order (§6.2):
    /// 1. New open intent (client) or verified first OPEN (server) -> State A (unless high-watermark)
    /// 2. Else non-control queued bytes >= 32,768 B -> State B
    /// 3. Else remain in State C
    pub fn step_from_c(
        &mut self,
        now: Instant,
        has_open_trigger: bool,
        non_control_queued_bytes: usize,
        high_watermark: bool,
    ) -> ShapingState {
        if !self.shaping_enabled {
            self.state = ShapingState::StateC;
            return self.state;
        }
        if !matches!(self.state, ShapingState::StateC) {
            return self.state;
        }
        if has_open_trigger && !high_watermark {
            self.enter_state_a(now);
        } else if non_control_queued_bytes >= self.manifest.high_thresh_bytes {
            self.state = ShapingState::StateB { low_since: None };
        }
        self.state
    }

    /// Enter State A at `t0 = now`.
    pub fn enter_state_a(&mut self, now: Instant) {
        self.state = ShapingState::StateA {
            t0: now,
            batch_deadline: now + Duration::from_millis(self.manifest.batch_coalesce_ms),
            rtcd_deadline: now + Duration::from_millis(self.manifest.t_rtcd_max_ms),
        };
    }

    /// Check State A `T_rtcd_max = 1,200 ms` exit condition (exits A -> C, NEVER kills streams).
    /// If `has_pending_admission` is true on exit (and not high-watermark), immediately starts
    /// the next round of State A (never falls through directly to C).
    pub fn check_state_a_exit(
        &mut self,
        now: Instant,
        rtcd_completed: bool,
        has_pending_admission: bool,
        high_watermark: bool,
    ) -> ShapingState {
        if let ShapingState::StateA { rtcd_deadline, .. } = self.state {
            if rtcd_completed || now >= rtcd_deadline {
                if has_pending_admission && !high_watermark && self.shaping_enabled {
                    self.enter_state_a(now);
                } else {
                    self.state = ShapingState::StateC;
                }
            }
        }
        self.state
    }

    /// Update State B hysteresis exit (`non_control_queued_bytes < 4,096 B` continuously for `200 ms`).
    /// On exit from B -> C, if `has_pending_admission` is true (and not high-watermark), immediately
    /// enters State A so queued handshakes become FIFO #1 of the next A batch.
    pub fn update_state_b(
        &mut self,
        now: Instant,
        non_control_queued_bytes: usize,
        has_pending_admission: bool,
        high_watermark: bool,
    ) -> ShapingState {
        if let ShapingState::StateB { low_since } = self.state {
            if non_control_queued_bytes < self.manifest.low_thresh_bytes {
                let since = low_since.unwrap_or(now);
                if now.saturating_duration_since(since)
                    >= Duration::from_millis(self.manifest.hysteresis_ms)
                {
                    if has_pending_admission && !high_watermark && self.shaping_enabled {
                        self.enter_state_a(now);
                    } else {
                        self.state = ShapingState::StateC;
                    }
                } else {
                    self.state = ShapingState::StateB {
                        low_since: Some(since),
                    };
                }
            } else {
                self.state = ShapingState::StateB { low_since: None };
            }
        }
        self.state
    }

    /// State B handshake absorption check (§6.2):
    /// True ONLY if the existing non-control queue ALREADY has at least `16,375 B`
    /// (i.e., even without this handshake's bytes, a full `16,375 B` H2 DATA frame would
    /// be emitted at the exact same scheduling instant).
    #[inline]
    pub fn can_absorb_handshake_in_state_b(&self, existing_non_control_bytes: usize) -> bool {
        matches!(self.state, ShapingState::StateB { .. })
            && existing_non_control_bytes >= self.manifest.state_b_data_payload_len()
    }

    /// Whether the scheduler is currently in State B (enforcing exact `16,375 B` H2 DATA frames).
    #[inline]
    pub fn is_state_b(&self) -> bool {
        matches!(self.state, ShapingState::StateB { .. })
    }
}
