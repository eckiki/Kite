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
use std::time::Duration;

use kite_core::HIGH_WATERMARK_ENTER_BYTES;
use kite_core::credit::{GlobalCreditBudget, WatermarkTransition, select_mem_evict_victims};

use crate::stats::StatsAndRegistry;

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

/// Read current memory usage in bytes from a resolved `memory.current` path.
pub fn read_memory_current_from_path(path: &Path) -> u64 {
    read_memory_current_opt(path).unwrap_or(0)
}

/// Build a resilient memory reader closure for an already-resolved cgroup path that retains
/// the last valid non-zero sample on transient sysfs read failures (P2-12).
pub fn memory_provider_for_resolved(
    resolved: Option<PathBuf>,
) -> Arc<dyn Fn() -> u64 + Send + Sync> {
    let last_valid = AtomicU64::new(0);
    Arc::new(move || match &resolved {
        Some(p) => match read_memory_current_opt(p) {
            Some(v) => {
                last_valid.store(v, Ordering::Relaxed);
                v
            }
            None => last_valid.load(Ordering::Relaxed),
        },
        None => 0,
    })
}

/// Build a memory reader closure backed by explicit or auto-derived cgroup v2 path.
pub fn memory_provider_for_config(explicit: Option<&Path>) -> Arc<dyn Fn() -> u64 + Send + Sync> {
    memory_provider_for_resolved(resolve_memory_cgroup_path(explicit))
}

/// Default production memory reader closure.
pub fn default_memory_provider() -> Arc<dyn Fn() -> u64 + Send + Sync> {
    memory_provider_for_config(None)
}

/// Run ONE process-level memory sample + cross-connection `MemEvict` / exit re-evaluation pass (P0-2, P1-14).
///
/// Exposed publicly so integration tests can drive deterministic `MemEvict` checks directly.
pub fn poll_memory_budget_once(
    budget: &GlobalCreditBudget,
    stats: &StatsAndRegistry,
    memory_current: u64,
) -> usize {
    let transition = budget.update_memory_sample(memory_current);
    let mut evicted_count = 0usize;

    if budget.is_high_watermark()
        && memory_current.saturating_add(budget.sum_granted()) >= HIGH_WATERMARK_ENTER_BYTES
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

            let victim_indices = select_mem_evict_victims(memory_current, &ranked_input);
            for v_idx in victim_indices {
                if let Some((carrier, stream_id, _, _)) = global_streams.get(v_idx as usize) {
                    carrier.evict_stream_mem(*stream_id);
                    evicted_count += 1;
                }
            }
        }
    } else if matches!(transition, WatermarkTransition::Exited) {
        // Exited high-watermark (< 480 MiB): re-evaluate window expansion across ALL active carriers (P0-2)
        stats.reevaluate_all_carrier_credits();
    }

    evicted_count
}

/// Spawn the single process-level cgroup memory sampler task (P0-2 + P1-14).
/// Reads sysfs asynchronously on a blocking pool off the hot lock, updates `GlobalCreditBudget`,
/// drives cross-connection `MemEvict`, and re-evaluates expansion on high-watermark exit.
pub fn spawn_memory_monitor(
    budget: Arc<GlobalCreditBudget>,
    stats: Arc<StatsAndRegistry>,
    reader: Arc<dyn Fn() -> u64 + Send + Sync>,
    interval: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            let r = Arc::clone(&reader);
            let mem_cur = tokio::task::spawn_blocking(move || r())
                .await
                .unwrap_or(0);
            let evicted = poll_memory_budget_once(&budget, &stats, mem_cur);
            if evicted > 0 {
                tracing::warn!(
                    memory_current = mem_cur,
                    sum_granted = budget.sum_granted(),
                    evicted_streams = evicted,
                    "high-watermark MemEvict triggered across carriers"
                );
            }
        }
    })
}
