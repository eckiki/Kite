//! cgroup v2 `memory.current` path derivation, strict checks, and process-level sampler
//! (§7.3, K7, P0-2, P1-14, P2-12).
//!
//! - Uses explicit TOML `memory_cgroup_path` if configured.
//! - Otherwise parses `/proc/self/cgroup` (`0::<rel_path>`) to derive
//!   `/sys/fs/cgroup<rel_path>/memory.current`, falling back to `/sys/fs/cgroup/memory.current`
//!   if inside a container where the relative slice is mounted at root (P2-12).
//! - Drives a single process-level background sampling task (`spawn_memory_monitor`) so hot
//!   credit paths NEVER block Tokio worker threads with synchronous sysfs reads (P1-14), and
//!   triggers cross-connection `STREAM_RST(MemEvict)` / high-watermark exit re-evaluation (P0-2).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use kite_core::credit::{
    GlobalCreditBudget, WatermarkTransition, select_mem_evict_victims_with_threshold,
};

use crate::stats::StatsAndRegistry;

/// Default minimum cooldown between consecutive high-watermark `MemEvict` batches (F2).
pub const DEFAULT_EVICT_COOLDOWN: Duration = Duration::from_secs(1);

/// One cgroup v2 `memory.current` reading tagged with freshness (F2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemorySample {
    /// Sampled memory usage in bytes (retains last valid value on transient read error
    /// so the §5.4 budget gate stays conservative).
    pub bytes: u64,
    /// `true` iff this sample came from a live, successful sysfs read.
    /// High-watermark eviction ONLY executes on fresh samples!
    pub fresh: bool,
}

/// Per-node eviction cooldown state preventing repeated evictions before memory drops (F2).
#[derive(Debug, Clone)]
pub struct EvictionCooldown {
    pub min_interval: Duration,
    last_evict_at: Option<Instant>,
    last_evict_mem: u64,
}

impl EvictionCooldown {
    pub fn new(min_interval: Duration) -> Self {
        Self {
            min_interval,
            last_evict_at: None,
            last_evict_mem: 0,
        }
    }

    pub fn default_1s() -> Self {
        Self::new(DEFAULT_EVICT_COOLDOWN)
    }

    pub fn reset(&mut self) {
        self.last_evict_at = None;
        self.last_evict_mem = 0;
    }

    pub fn allow_eviction(&self, now: Instant) -> bool {
        match self.last_evict_at {
            None => true,
            Some(t) => now.saturating_duration_since(t) >= self.min_interval,
        }
    }

    pub fn record_eviction(&mut self, now: Instant, mem_bytes: u64) {
        self.last_evict_at = Some(now);
        self.last_evict_mem = mem_bytes;
    }

    pub fn last_evict_mem(&self) -> u64 {
        self.last_evict_mem
    }
}

/// Parse `/proc/self/cgroup` content and derive the cgroup v2 `memory.current` file path.
pub fn parse_proc_self_cgroup_v2(content: &str) -> Option<PathBuf> {
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(rel) = trimmed.strip_prefix("0::") {
            let rel_clean = rel.trim_start_matches('/');
            let mut base = PathBuf::from("/sys/fs/cgroup");
            if !rel_clean.is_empty() {
                base.push(rel_clean);
            }
            base.push("memory.current");
            return Some(base);
        }
    }
    None
}

/// Resolve cgroup v2 `memory.current` path strictly (P2-12).
/// On Linux, returns `Err(...)` if neither derived nor root `/sys/fs/cgroup/memory.current`
/// is readable when `allow_missing_cgroup == false`.
pub fn resolve_memory_cgroup_path_checked(
    explicit: Option<&Path>,
    allow_missing_cgroup: bool,
) -> Result<Option<PathBuf>, String> {
    if let Some(p) = explicit {
        if p.exists() && std::fs::read_to_string(p).is_ok() {
            return Ok(Some(p.to_path_buf()));
        }
        if allow_missing_cgroup {
            tracing::warn!(
                path = %p.display(),
                "configured memory_cgroup_path is unreadable; continuing because allow_missing_cgroup=true"
            );
            return Ok(Some(p.to_path_buf()));
        }
        return Err(format!(
            "configured memory_cgroup_path `{}` does not exist or is unreadable",
            p.display()
        ));
    }

    #[cfg(target_os = "linux")]
    {
        let root_fallback = PathBuf::from("/sys/fs/cgroup/memory.current");
        let derived = std::fs::read_to_string("/proc/self/cgroup")
            .ok()
            .and_then(|c| parse_proc_self_cgroup_v2(&c));

        if let Some(path) = derived {
            if path.exists() && std::fs::read_to_string(&path).is_ok() {
                return Ok(Some(path));
            }
            // P2-12: Inside containers, /proc/self/cgroup slice may be mounted at /sys/fs/cgroup
            if root_fallback.exists() && std::fs::read_to_string(&root_fallback).is_ok() {
                tracing::warn!(
                    derived = %path.display(),
                    fallback = %root_fallback.display(),
                    "derived cgroup v2 path missing (container namespace); falling back to root cgroup"
                );
                return Ok(Some(root_fallback));
            }
        } else if root_fallback.exists() && std::fs::read_to_string(&root_fallback).is_ok() {
            return Ok(Some(root_fallback));
        }

        if allow_missing_cgroup {
            tracing::warn!(
                "cgroup v2 memory.current unavailable; continuing because allow_missing_cgroup=true"
            );
            Ok(None)
        } else {
            Err(
                "cgroup v2 memory.current not found or unreadable (set `memory_cgroup_path` or `allow_missing_cgroup = true` for non-cgroup dev hosts)".into()
            )
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = allow_missing_cgroup;
        Ok(None)
    }
}

/// Resolve the `memory.current` path without failing startup (legacy helper for tests).
pub fn resolve_memory_cgroup_path(explicit: Option<&Path>) -> Option<PathBuf> {
    resolve_memory_cgroup_path_checked(explicit, true)
        .ok()
        .flatten()
}

/// Read current memory usage in bytes from a resolved `memory.current` path,
/// returning `None` on transient sysfs read or parse errors (P2-12).
pub fn read_memory_current_opt(path: &Path) -> Option<u64> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
}

/// Derive dynamic `(enter_bytes, exit_bytes)` high-watermark thresholds from sibling `memory.max`
/// (v1.1 P2): enters at 65% of cgroup `memory.max`, exits at 55%, clamped safely to `[128 MiB, 8 GiB]`.
/// Returns `None` if `memory.max` is `"max"` or unreadable (caller falls back to 550/480 MiB).
pub fn derive_dynamic_watermarks_from_cgroup(memory_current_path: &Path) -> Option<(u64, u64)> {
    let mem_max_path = memory_current_path.with_file_name("memory.max");
    let raw = std::fs::read_to_string(&mem_max_path).ok()?;
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("max") {
        return None;
    }
    let max_bytes = trimmed.parse::<u64>().ok()?;
    const MIN_ENTER: u64 = 128 * 1024 * 1024;
    const MAX_ENTER: u64 = 8 * 1024 * 1024 * 1024;
    let enter = (max_bytes.saturating_mul(65) / 100).clamp(MIN_ENTER, MAX_ENTER);
    let exit = (max_bytes.saturating_mul(55) / 100)
        .min(enter.saturating_sub(32 * 1024 * 1024))
        .max(96 * 1024 * 1024);
    Some((enter, exit))
}

/// Read current memory usage in bytes from a resolved `memory.current` path.
pub fn read_memory_current_from_path(path: &Path) -> u64 {
    read_memory_current_opt(path).unwrap_or(0)
}

/// Build a freshness-tagged memory reader closure for an already-resolved cgroup path (F2).
///
/// On transient sysfs read error:
/// - `bytes` retains `last_valid` so the budget gate continues behaving conservatively.
/// - `fresh` is `false` so high-watermark eviction NEVER fires on stale cached values!
pub fn fresh_memory_provider_for_resolved(
    resolved: Option<PathBuf>,
) -> Arc<dyn Fn() -> MemorySample + Send + Sync> {
    let last_valid = AtomicU64::new(0);
    Arc::new(move || match &resolved {
        Some(p) => match read_memory_current_opt(p) {
            Some(v) => {
                last_valid.store(v, Ordering::Relaxed);
                MemorySample {
                    bytes: v,
                    fresh: true,
                }
            }
            None => MemorySample {
                bytes: last_valid.load(Ordering::Relaxed),
                fresh: false,
            },
        },
        None => MemorySample {
            bytes: 0,
            fresh: false,
        },
    })
}

/// Build a resilient memory reader closure for an already-resolved cgroup path that retains
/// the last valid non-zero sample on transient sysfs read failures (P2-12).
pub fn memory_provider_for_resolved(
    resolved: Option<PathBuf>,
) -> Arc<dyn Fn() -> u64 + Send + Sync> {
    let inner = fresh_memory_provider_for_resolved(resolved);
    Arc::new(move || inner().bytes)
}

/// Build a memory reader closure backed by explicit or auto-derived cgroup v2 path.
pub fn memory_provider_for_config(explicit: Option<&Path>) -> Arc<dyn Fn() -> u64 + Send + Sync> {
    memory_provider_for_resolved(resolve_memory_cgroup_path(explicit))
}

/// Default production memory reader closure.
pub fn default_memory_provider() -> Arc<dyn Fn() -> u64 + Send + Sync> {
    memory_provider_for_config(None)
}

/// Run ONE process-level memory sample + cross-connection `MemEvict` / exit re-evaluation pass
/// enforcing F2 sample freshness (no eviction on stale/failed reads) and eviction cooldown!
pub fn poll_memory_budget_with_cooldown(
    budget: &GlobalCreditBudget,
    stats: &StatsAndRegistry,
    sample: MemorySample,
    cooldown: &mut EvictionCooldown,
    now: Instant,
) -> usize {
    let transition = budget.update_memory_sample(sample.bytes);
    let enter_thresh = budget.enter_threshold_bytes();
    let mut evicted_count = 0usize;

    if matches!(transition, WatermarkTransition::Entered) {
        tracing::warn!(
            memory_current = sample.bytes,
            enter_threshold = enter_thresh,
            sum_granted = budget.sum_granted(),
            "entered high-watermark mode"
        );
    } else if matches!(transition, WatermarkTransition::Exited) {
        tracing::info!(
            memory_current = sample.bytes,
            exit_threshold = budget.exit_threshold_bytes(),
            sum_granted = budget.sum_granted(),
            "exited high-watermark mode; re-evaluating stream credit windows"
        );
        // Exited high-watermark: reset cooldown & re-evaluate window expansion (P0-2)
        cooldown.reset();
        stats.reevaluate_all_carrier_credits();
        return 0;
    }

    // F2: Budget gate uses cached `sample.bytes`, but active eviction ONLY runs on fresh samples
    // after the eviction cooldown has elapsed!
    if sample.fresh
        && budget.is_high_watermark()
        && sample.bytes.saturating_add(budget.sum_granted()) >= enter_thresh
        && cooldown.allow_eviction(now)
    {
        // Collect ALL active streams across ALL carriers in this node (P0-2!)
        let global_streams = stats.snapshot_all_carrier_streams();
        if !global_streams.is_empty() {
            // Assign synthetic dense index 0..N so `select_mem_evict_victims` ranks globally by G+P desc
            let ranked_input: Vec<(u32, u32, u32)> = global_streams
                .iter()
                .enumerate()
                .map(|(idx, (_, _, g, p))| (idx as u32, *g, *p))
                .collect();

            let victim_indices = select_mem_evict_victims_with_threshold(
                sample.bytes,
                enter_thresh,
                &ranked_input,
            );
            for v_idx in victim_indices {
                if let Some((carrier, stream_id, _, _)) = global_streams.get(v_idx as usize) {
                    carrier.evict_stream_mem(*stream_id);
                    evicted_count += 1;
                }
            }
            if evicted_count > 0 {
                cooldown.record_eviction(now, sample.bytes);
            }
        }
    }

    evicted_count
}

/// Run ONE process-level memory sample pass (convenience helper treating `memory_current` as fresh).
pub fn poll_memory_budget_once(
    budget: &GlobalCreditBudget,
    stats: &StatsAndRegistry,
    memory_current: u64,
) -> usize {
    let mut one_shot = EvictionCooldown::new(Duration::ZERO);
    poll_memory_budget_with_cooldown(
        budget,
        stats,
        MemorySample {
            bytes: memory_current,
            fresh: true,
        },
        &mut one_shot,
        Instant::now(),
    )
}

/// Spawn the single process-level cgroup memory sampler task with F2 freshness & cooldown (P0-2, P1-14, F2).
pub fn spawn_memory_monitor_with_freshness(
    budget: Arc<GlobalCreditBudget>,
    stats: Arc<StatsAndRegistry>,
    reader: Arc<dyn Fn() -> MemorySample + Send + Sync>,
    interval: Duration,
    evict_cooldown: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut cooldown = EvictionCooldown::new(evict_cooldown);
        loop {
            tick.tick().await;
            let r = Arc::clone(&reader);
            let sample = tokio::task::spawn_blocking(move || r())
                .await
                .unwrap_or_else(|_| MemorySample {
                    bytes: budget.memory_current(),
                    fresh: false,
                });
            let evicted =
                poll_memory_budget_with_cooldown(&budget, &stats, sample, &mut cooldown, Instant::now());
            if evicted > 0 {
                tracing::warn!(
                    memory_current = sample.bytes,
                    sum_granted = budget.sum_granted(),
                    evicted_streams = evicted,
                    "high-watermark MemEvict triggered across carriers"
                );
            }
        }
    })
}

/// Spawn the single process-level cgroup memory sampler task (legacy `Fn() -> u64` wrapper).
pub fn spawn_memory_monitor(
    budget: Arc<GlobalCreditBudget>,
    stats: Arc<StatsAndRegistry>,
    reader: Arc<dyn Fn() -> u64 + Send + Sync>,
    interval: Duration,
) -> tokio::task::JoinHandle<()> {
    let wrapped: Arc<dyn Fn() -> MemorySample + Send + Sync> = Arc::new(move || MemorySample {
        bytes: reader(),
        fresh: true,
    });
    spawn_memory_monitor_with_freshness(budget, stats, wrapped, interval, DEFAULT_EVICT_COOLDOWN)
}
