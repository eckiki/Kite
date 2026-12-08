//! Kite v1.4 advanced continuous traffic shaping, tail padding, connection lifetime,
//! and H2 noise-stream scheduling (`rev 3` + performance/security guardrails).
//!
//! Core invariants:
//! - State B bulk non-tail frames ALWAYS stay at full `16,375 B` (`16,384 B` TLS plaintext)
//!   so HTTPS bulk downloads match real Chrome/nginx/Cloudflare and retain peak throughput/CPU.
//! - State B tail frames are padded by at most `U[0, tail_pad_max]` (`<= 255 B`) and NEVER
//!   inflated to multi-KB sizes.
//! - State A interactive slots use continuous Truncated LogNormal sampling for both size and
//!   interval, eliminating fixed discrete-table spikes (D2).
//! - Event-driven jitter multiplier is strictly `>= 1.0` (`1.0 + U[0, jitter_delay_frac_max]`),
//!   and applied ONLY to State A interactive slots (NEVER to State B bulk or real-time UDP).
//! - Idle timer uses exponential backoff capped at `30_000 ms` with bounded post-burst decay
//!   (`idle_max_burst_chaff`, default 2) so 10,000 idle connections incur ~0 CPU/bandwidth.
//! - CBR padding is disabled by default (`cbr_enabled = false`).

use rand::Rng;
use serde::{Deserialize, Serialize};

use crate::STATE_B_H2_DATA_PAYLOAD;

/// Default noise-stream path pool (rotated across realistic cacheable/dynamic site assets).
pub const DEFAULT_NOISE_PATH_POOL: &[&str] = &[
    "/favicon.ico",
    "/assets/js/app.js",
    "/assets/css/main.css",
    "/manifest.webmanifest",
    "/robots.txt",
];

/// Default channel path pool for dynamic `0x03` POST paths (D4).
pub const DEFAULT_CHANNEL_PATH_POOL: &[&str] = &[
    "/api/v2/sync",
    "/api/v2/telemetry",
    "/events/collect",
    "/api/v1/metrics",
];

/// Kite v1.5 continuous traffic-shaping & camouflage timing configuration (`rev 3`, configurable).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ShapeAdvConfig {
    /// Fixed bulk non-tail H2 DATA payload size (`16_375 B`, matching 16 KiB TLS plaintext).
    pub bulk_full_len: usize,
    /// Maximum random padding added to State B tail / non-full frames (`255 B`).
    pub tail_pad_max: usize,
    /// LogNormal μ for interactive/State A slot size (`ln(765) ≈ 6.64`).
    pub interactive_len_mu: f64,
    /// LogNormal σ for interactive/State A slot size (`0.85`).
    pub interactive_len_sigma: f64,
    /// Lower truncation bound for interactive/State A slot size (`128 B`).
    pub interactive_len_lo: usize,
    /// Upper truncation bound for interactive/State A slot size (`16_375 B`).
    pub interactive_len_hi: usize,
    /// LogNormal μ for State A interactive slot interval in ms (`ln(5) ≈ 1.61`).
    pub state_a_dt_mu_ms: f64,
    /// LogNormal σ for State A interactive slot interval (`0.65`).
    pub state_a_dt_sigma: f64,
    /// Minimum State A slot interval in ms (`1 ms`).
    pub state_a_dt_lo_ms: u64,
    /// Maximum State A slot interval in ms (`35 ms`).
    pub state_a_dt_hi_ms: u64,
    /// LogNormal μ for initial idle gap in ms (`ln(38) ≈ 3.64`).
    pub idle_gap_mu: f64,
    /// LogNormal σ for initial idle gap (`0.55`).
    pub idle_gap_sigma: f64,
    /// Lower truncation bound for initial idle gap (`8 ms`).
    pub idle_gap_lo_ms: u64,
    /// Upper truncation bound for initial idle gap (`400 ms`).
    pub idle_gap_hi_ms: u64,
    /// Probability of an order-of-magnitude idle jump (`0.05`).
    pub idle_gap_jump_prob: f64,
    /// Range for idle jump in ms (`[600, 2400]`).
    pub idle_gap_jump_ms: [u64; 2],
    /// Maximum exponential backoff cap for idle timer (`30_000 ms`).
    pub idle_backoff_max_ms: u64,
    /// Maximum decaying post-burst idle chaff frames before going completely silent (`2`).
    /// Prevents 10k-connection idle wakeups and periodic 30s heartbeat signatures.
    pub idle_max_burst_chaff: u8,
    /// Maximum non-negative fractional RTT delay for State A interactive jitter (`0.05`).
    pub jitter_delay_frac_max: f64,
    /// Constant-Bit-Rate random-walk chaff (disabled by default; must be opted in explicitly).
    pub cbr_enabled: bool,
    /// Base CBR target rate in bits/s when `cbr_enabled == true` (`24_000`).
    pub cbr_base_bps: u64,
    /// Per-step geometric random walk σ for CBR (`0.05`).
    pub cbr_walk_sigma: f64,
    /// LogNormal μ for carrier connection lifetime in seconds (`ln(480) ≈ 6.17`).
    pub conn_life_mu_s: f64,
    /// LogNormal σ for carrier connection lifetime (`0.6`).
    pub conn_life_sigma: f64,
    /// Minimum carrier connection lifetime in seconds (`180 s`).
    pub conn_life_lo_s: u64,
    /// Hard maximum carrier connection lifetime in seconds (`2_700 s` = 45 min).
    pub conn_life_max_s: u64,
    /// Number of real opened streams between H2 cover noise GET streams (`[8, 20]`).
    pub noise_stream_every: [usize; 2],
}

impl Default for ShapeAdvConfig {
    fn default() -> Self {
        Self {
            bulk_full_len: STATE_B_H2_DATA_PAYLOAD,
            tail_pad_max: 255,
            interactive_len_mu: 6.64,
            interactive_len_sigma: 0.85,
            interactive_len_lo: 128,
            interactive_len_hi: STATE_B_H2_DATA_PAYLOAD,
            state_a_dt_mu_ms: 1.61,
            state_a_dt_sigma: 0.65,
            state_a_dt_lo_ms: 1,
            state_a_dt_hi_ms: 35,
            idle_gap_mu: 3.64,
            idle_gap_sigma: 0.55,
            idle_gap_lo_ms: 8,
            idle_gap_hi_ms: 400,
            idle_gap_jump_prob: 0.05,
            idle_gap_jump_ms: [600, 2_400],
            idle_backoff_max_ms: 30_000,
            idle_max_burst_chaff: 2,
            jitter_delay_frac_max: 0.05,
            cbr_enabled: false,
            cbr_base_bps: 24_000,
            cbr_walk_sigma: 0.05,
            conn_life_mu_s: 6.17,
            conn_life_sigma: 0.6,
            conn_life_lo_s: 180,
            conn_life_max_s: 2_700,
            noise_stream_every: [8, 20],
        }
    }
}

/// Box-Muller standard normal `N(0, 1)` sampler without extra crate dependencies.
#[inline]
fn sample_standard_normal<R: Rng + ?Sized>(rng: &mut R) -> f64 {
    let mut u1: f64 = rng.gen_range(0.0..1.0);
    if u1 < 1e-12 {
        u1 = 1e-12;
    }
    let u2: f64 = rng.gen_range(0.0..1.0);
    (-2.0 * u1.ln()).sqrt() * (std::f64::consts::TAU * u2).cos()
}

/// Sample from `LogNormal(mu, sigma)` truncated via bounded rejection into `[lo, hi]`.
#[inline]
fn sample_truncated_lognormal_f64<R: Rng + ?Sized>(
    rng: &mut R,
    mu: f64,
    sigma: f64,
    lo: f64,
    hi: f64,
) -> f64 {
    let lo = lo.max(0.0);
    let hi = hi.max(lo);
    if (hi - lo).abs() < f64::EPSILON {
        return lo;
    }
    for _ in 0..32 {
        let z = sample_standard_normal(rng);
        let v = (mu + sigma * z).exp();
        if v >= lo && v <= hi {
            return v;
        }
    }
    // Fallback if parameters are extreme: clamp a fresh draw
    let z = sample_standard_normal(rng);
    (mu + sigma * z).exp().clamp(lo, hi)
}

impl ShapeAdvConfig {
    /// Validate all fields against NaN/Inf, inverted bounds, and protocol wire limits (V1.6 P2).
    pub fn validate(&self) -> Result<(), String> {
        let check_finite = |name: &str, v: f64| -> Result<(), String> {
            if !v.is_finite() {
                return Err(format!("shape.{name} must be finite, got {v}"));
            }
            Ok(())
        };
        if self.bulk_full_len < 128 || self.bulk_full_len > STATE_B_H2_DATA_PAYLOAD {
            return Err(format!(
                "shape.bulk_full_len {} out of range 128..={STATE_B_H2_DATA_PAYLOAD}",
                self.bulk_full_len
            ));
        }
        if self.tail_pad_max > 255 {
            return Err(format!(
                "shape.tail_pad_max {} exceeds max 255",
                self.tail_pad_max
            ));
        }
        check_finite("interactive_len_mu", self.interactive_len_mu)?;
        check_finite("interactive_len_sigma", self.interactive_len_sigma)?;
        if self.interactive_len_sigma < 0.0 || self.interactive_len_sigma > 5.0 {
            return Err("shape.interactive_len_sigma out of range 0.0..=5.0".into());
        }
        if self.interactive_len_lo == 0
            || self.interactive_len_lo > self.interactive_len_hi
            || self.interactive_len_hi > STATE_B_H2_DATA_PAYLOAD
        {
            return Err(format!(
                "shape.interactive_len bounds [{}..={}] invalid (max {STATE_B_H2_DATA_PAYLOAD})",
                self.interactive_len_lo, self.interactive_len_hi
            ));
        }
        check_finite("state_a_dt_mu_ms", self.state_a_dt_mu_ms)?;
        check_finite("state_a_dt_sigma", self.state_a_dt_sigma)?;
        if self.state_a_dt_sigma < 0.0 || self.state_a_dt_sigma > 5.0 {
            return Err("shape.state_a_dt_sigma out of range 0.0..=5.0".into());
        }
        if self.state_a_dt_lo_ms == 0
            || self.state_a_dt_lo_ms > self.state_a_dt_hi_ms
            || self.state_a_dt_hi_ms > 1_000
        {
            return Err("shape.state_a_dt bounds invalid (1..=1000 ms)".into());
        }
        check_finite("idle_gap_mu", self.idle_gap_mu)?;
        check_finite("idle_gap_sigma", self.idle_gap_sigma)?;
        if self.idle_gap_sigma < 0.0 || self.idle_gap_sigma > 5.0 {
            return Err("shape.idle_gap_sigma out of range 0.0..=5.0".into());
        }
        if self.idle_gap_lo_ms == 0 || self.idle_gap_lo_ms > self.idle_gap_hi_ms {
            return Err("shape.idle_gap bounds invalid".into());
        }
        check_finite("idle_gap_jump_prob", self.idle_gap_jump_prob)?;
        if !(0.0..=1.0).contains(&self.idle_gap_jump_prob) {
            return Err("shape.idle_gap_jump_prob must be in [0.0, 1.0]".into());
        }
        if self.idle_gap_jump_ms[0] == 0 || self.idle_gap_jump_ms[0] > self.idle_gap_jump_ms[1] {
            return Err("shape.idle_gap_jump_ms bounds invalid".into());
        }
        if self.idle_backoff_max_ms == 0 || self.idle_backoff_max_ms > 300_000 {
            return Err("shape.idle_backoff_max_ms out of range 1..=300000".into());
        }
        check_finite("jitter_delay_frac_max", self.jitter_delay_frac_max)?;
        if !(0.0..=0.5).contains(&self.jitter_delay_frac_max) {
            return Err("shape.jitter_delay_frac_max must be in [0.0, 0.5]".into());
        }
        check_finite("cbr_walk_sigma", self.cbr_walk_sigma)?;
        if !(0.0..=2.0).contains(&self.cbr_walk_sigma) {
            return Err("shape.cbr_walk_sigma must be in [0.0, 2.0]".into());
        }
        check_finite("conn_life_mu_s", self.conn_life_mu_s)?;
        check_finite("conn_life_sigma", self.conn_life_sigma)?;
        if self.conn_life_sigma < 0.0 || self.conn_life_sigma > 5.0 {
            return Err("shape.conn_life_sigma out of range 0.0..=5.0".into());
        }
        if self.conn_life_lo_s == 0
            || self.conn_life_lo_s > self.conn_life_max_s
            || self.conn_life_max_s > 86_400
        {
            return Err("shape.conn_life bounds invalid (1..=86400 s)".into());
        }
        if self.noise_stream_every[0] == 0
            || self.noise_stream_every[0] > self.noise_stream_every[1]
        {
            return Err("shape.noise_stream_every bounds invalid".into());
        }
        Ok(())
    }

    /// State B bulk frame target length:
    /// - Non-tail frames are ALWAYS exact `bulk_full_len` (`16,375 B`) for full HTTPS parity & peak throughput.
    /// - Tail frames add ONLY `U[0, tail_pad_max]` capped by `bulk_full_len`.
    #[inline]
    pub fn bulk_frame_len<R: Rng + ?Sized>(
        &self,
        rng: &mut R,
        is_tail: bool,
        remaining: usize,
    ) -> usize {
        if !is_tail {
            self.bulk_full_len
        } else {
            self.tail_frame_len(rng, remaining)
        }
    }

    /// Tail frame target length: strictly within `[min(remaining, bulk_full_len), min(remaining + tail_pad_max, bulk_full_len)]`.
    /// A small tail (e.g. 200 B) is NEVER inflated beyond `remaining + tail_pad_max`.
    #[inline]
    pub fn tail_frame_len<R: Rng + ?Sized>(&self, rng: &mut R, remaining: usize) -> usize {
        let base = remaining.min(self.bulk_full_len);
        let max_pad = self.bulk_full_len.saturating_sub(base).min(self.tail_pad_max);
        if max_pad == 0 {
            base
        } else {
            base + rng.gen_range(0..=max_pad)
        }
    }

    /// Continuous Truncated LogNormal target byte budget for interactive / State A frames.
    /// Eliminates discrete fixed-size table spikes (D2).
    #[inline]
    pub fn interactive_frame_len<R: Rng + ?Sized>(&self, rng: &mut R) -> usize {
        let lo = self.interactive_len_lo.max(1);
        let hi = self.interactive_len_hi.max(lo);
        let v = sample_truncated_lognormal_f64(
            rng,
            self.interactive_len_mu,
            self.interactive_len_sigma,
            lo as f64,
            hi as f64,
        );
        (v.round() as usize).clamp(lo, hi)
    }

    /// Continuous State A interactive slot interval in milliseconds (replaces 9 fixed discrete `dt_ms`).
    /// Includes non-negative interactive jitter multiplier `>= 1.0`.
    #[inline]
    pub fn sample_state_a_dt_ms<R: Rng + ?Sized>(&self, rng: &mut R) -> u64 {
        let lo = self.state_a_dt_lo_ms.max(1);
        let hi = self.state_a_dt_hi_ms.max(lo);
        let base = sample_truncated_lognormal_f64(
            rng,
            self.state_a_dt_mu_ms,
            self.state_a_dt_sigma,
            lo as f64,
            hi as f64,
        );
        let mult = self.jitter_multiplier(rng);
        ((base * mult).round() as u64).clamp(lo, hi.saturating_mul(2))
    }

    /// Exponentially backed-off idle gap in ms, strictly `>= prev_ms * 2` (unless already at cap)
    /// and capped at `idle_backoff_max_ms` (default 30,000 ms).
    pub fn next_idle_gap_ms<R: Rng + ?Sized>(&self, rng: &mut R, prev_ms: u64) -> u64 {
        let cap = self.idle_backoff_max_ms.max(1);
        if prev_ms == 0 {
            if self.idle_gap_jump_prob > 0.0
                && rng.gen_range(0.0..1.0) < self.idle_gap_jump_prob
            {
                let j_lo = self.idle_gap_jump_ms[0].min(self.idle_gap_jump_ms[1]);
                let j_hi = self.idle_gap_jump_ms[0].max(self.idle_gap_jump_ms[1]);
                return rng.gen_range(j_lo..=j_hi).min(cap).max(1);
            }
            let lo = self.idle_gap_lo_ms.max(1);
            let hi = self.idle_gap_hi_ms.max(lo);
            let v = sample_truncated_lognormal_f64(
                rng,
                self.idle_gap_mu,
                self.idle_gap_sigma,
                lo as f64,
                hi as f64,
            );
            return (v.round() as u64).clamp(lo, hi).min(cap);
        }
        let doubled = prev_ms.saturating_mul(2);
        if doubled >= cap {
            return cap;
        }
        // Small positive continuous jitter above `2 * prev_ms`, strictly `>= 2 * prev_ms` and `<= cap`
        let extra_max = (doubled / 4).min(cap - doubled);
        let extra = if extra_max > 0 {
            rng.gen_range(0..=extra_max)
        } else {
            0
        };
        (doubled + extra).min(cap)
    }

    /// Non-negative jitter multiplier strictly in `[1.0, 1.0 + jitter_delay_frac_max]`.
    /// Applied ONLY to State A interactive pacing (NEVER to State B bulk or real-time UDP).
    #[inline]
    pub fn jitter_multiplier<R: Rng + ?Sized>(&self, rng: &mut R) -> f64 {
        let max_f = self.jitter_delay_frac_max.clamp(0.0, 0.25);
        if max_f <= 0.0 {
            1.0
        } else {
            1.0 + rng.gen_range(0.0..=max_f)
        }
    }

    /// Optional geometric random-walk CBR target rate in bits/s (`None` when `cbr_enabled == false`).
    pub fn cbr_target_bps<R: Rng + ?Sized>(&self, rng: &mut R, current_bps: Option<u64>) -> Option<u64> {
        if !self.cbr_enabled || self.cbr_base_bps == 0 {
            return None;
        }
        let r0 = self.cbr_base_bps as f64;
        let cur = current_bps.unwrap_or(self.cbr_base_bps) as f64;
        let step = (self.cbr_walk_sigma * sample_standard_normal(rng)).exp();
        let next = (cur * step).clamp(0.6 * r0, 1.6 * r0);
        Some(next.round().max(1.0) as u64)
    }

    /// Sample carrier connection lifetime in seconds (`LogNormal(6.17, 0.6)` clamped to `[180, 2700]`).
    pub fn sample_conn_lifetime_secs<R: Rng + ?Sized>(&self, rng: &mut R) -> u64 {
        let lo = self.conn_life_lo_s.max(1);
        let hi = self.conn_life_max_s.max(lo);
        let v = sample_truncated_lognormal_f64(
            rng,
            self.conn_life_mu_s,
            self.conn_life_sigma,
            lo as f64,
            hi as f64,
        );
        (v.round() as u64).clamp(lo, hi)
    }

    /// Sample the number of real opened streams before issuing one H2 Cover noise GET stream.
    #[inline]
    pub fn sample_noise_stream_interval<R: Rng + ?Sized>(&self, rng: &mut R) -> usize {
        let lo = self.noise_stream_every[0].min(self.noise_stream_every[1]).max(1);
        let hi = self.noise_stream_every[0].max(self.noise_stream_every[1]).max(lo);
        rng.gen_range(lo..=hi)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use std::collections::HashMap;

    #[test]
    fn bulk_non_tail_always_full() {
        let cfg = ShapeAdvConfig::default();
        let mut rng = StdRng::seed_from_u64(0x1401);
        for rem in [1usize, 500, 8192, 16_375, 65_536] {
            for _ in 0..200 {
                assert_eq!(cfg.bulk_frame_len(&mut rng, false, rem), 16_375);
            }
        }
    }

    #[test]
    fn tail_never_inflated_beyond_pad_max() {
        let cfg = ShapeAdvConfig::default();
        let mut rng = StdRng::seed_from_u64(0x1402);
        for rem in [1usize, 64, 200, 1200, 16_200, 16_375] {
            for _ in 0..500 {
                let len = cfg.tail_frame_len(&mut rng, rem);
                assert!(len >= rem.min(cfg.bulk_full_len));
                assert!(len <= rem.saturating_add(cfg.tail_pad_max).min(cfg.bulk_full_len));
            }
        }
    }

    #[test]
    fn small_tail_stays_small() {
        let cfg = ShapeAdvConfig::default();
        let mut rng = StdRng::seed_from_u64(0x1403);
        for _ in 0..1000 {
            let len = cfg.tail_frame_len(&mut rng, 200);
            assert!(
                (200..=455).contains(&len),
                "200B tail inflated unexpectedly to {len}"
            );
        }
    }

    #[test]
    fn interactive_entropy_max_share_and_acf1() {
        let cfg = ShapeAdvConfig::default();
        let mut rng = StdRng::seed_from_u64(0x1404);
        let n = 20_000usize;
        let mut samples = Vec::with_capacity(n);
        let mut counts: HashMap<usize, usize> = HashMap::new();
        for _ in 0..n {
            let v = cfg.interactive_frame_len(&mut rng);
            assert!((cfg.interactive_len_lo..=cfg.interactive_len_hi).contains(&v));
            samples.push(v as f64);
            *counts.entry(v).or_insert(0) += 1;
        }
        let max_share = *counts.values().max().unwrap() as f64 / n as f64;
        assert!(
            max_share <= 0.15,
            "interactive max_share {max_share:.4} > 0.15"
        );
        let entropy: f64 = counts
            .values()
            .map(|&c| {
                let p = c as f64 / n as f64;
                -p * p.log2()
            })
            .sum();
        assert!(
            entropy >= 9.0,
            "interactive Shannon entropy {entropy:.3} < 9.0 bits"
        );
        // Lag-1 autocorrelation
        let mean = samples.iter().sum::<f64>() / n as f64;
        let var: f64 = samples.iter().map(|x| (x - mean).powi(2)).sum();
        let cov1: f64 = samples
            .windows(2)
            .map(|w| (w[0] - mean) * (w[1] - mean))
            .sum();
        let acf1 = (cov1 / var).abs();
        assert!(acf1 <= 0.10, "interactive |ACF1| {acf1:.4} > 0.10");
    }

    #[test]
    fn idle_gap_backs_off_and_caps() {
        let cfg = ShapeAdvConfig::default();
        let mut rng = StdRng::seed_from_u64(0x1405);
        let mut prev = 0u64;
        for step in 0..20 {
            let g = cfg.next_idle_gap_ms(&mut rng, prev);
            assert!(g <= cfg.idle_backoff_max_ms);
            if step > 0 && prev < cfg.idle_backoff_max_ms {
                assert!(
                    g >= prev.saturating_mul(2).min(cfg.idle_backoff_max_ms),
                    "expected exponential backoff: prev={prev}, g={g}"
                );
            }
            prev = g;
        }
        assert_eq!(prev, cfg.idle_backoff_max_ms);
    }

    #[test]
    fn jitter_never_negative() {
        let cfg = ShapeAdvConfig::default();
        let mut rng = StdRng::seed_from_u64(0x1406);
        for _ in 0..5_000 {
            let m = cfg.jitter_multiplier(&mut rng);
            assert!(m >= 1.0 && m <= 1.0 + cfg.jitter_delay_frac_max + 1e-12);
        }
    }

    #[test]
    fn cbr_disabled_by_default_and_random_walk_bounded() {
        let mut cfg = ShapeAdvConfig::default();
        let mut rng = StdRng::seed_from_u64(0x1407);
        assert!(cfg.cbr_target_bps(&mut rng, None).is_none());

        cfg.cbr_enabled = true;
        let mut cur = None;
        for _ in 0..1000 {
            let next = cfg.cbr_target_bps(&mut rng, cur).unwrap();
            let lo = (0.6 * cfg.cbr_base_bps as f64).floor() as u64;
            let hi = (1.6 * cfg.cbr_base_bps as f64).ceil() as u64;
            assert!((lo..=hi).contains(&next), "cbr {next} out of [{lo}, {hi}]");
            cur = Some(next);
        }
    }

    #[test]
    fn conn_lifetime_and_noise_interval_in_bounds() {
        let cfg = ShapeAdvConfig::default();
        let mut rng = StdRng::seed_from_u64(0x1408);
        for _ in 0..2_000 {
            let life = cfg.sample_conn_lifetime_secs(&mut rng);
            assert!((cfg.conn_life_lo_s..=cfg.conn_life_max_s).contains(&life));
            let n = cfg.sample_noise_stream_interval(&mut rng);
            assert!((8..=20).contains(&n));
        }
    }
}
