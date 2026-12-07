//! cgroup v2 `memory.current` path derivation and reader (§7.3, K7).
//!
//! Under systemd services/scopes, `/sys/fs/cgroup/memory.current` is the root cgroup
//! (which does not exist or reads as 0). This module:
//! 1. Uses explicit TOML `memory_cgroup_path` if configured.
//! 2. Otherwise parses `/proc/self/cgroup` (v2 unified hierarchy `0::<rel_path>`) to
//!    derive `/sys/fs/cgroup<rel_path>/memory.current`, logging a warning on failure.

use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Parse `/proc/self/cgroup` content and derive the cgroup v2 `memory.current` file path.
///
/// Examples:
/// - `"0::/system.slice/kite-server.service\n"` -> `Some("/sys/fs/cgroup/system.slice/kite-server.service/memory.current")`
/// - `"0::/\n"` -> `Some("/sys/fs/cgroup/memory.current")`
pub fn parse_proc_self_cgroup_v2(content: &str) -> Option<PathBuf> {
    for line in content.lines() {
        let trimmed = line.trim();
        // cgroup v2 unified hierarchy line has the form `0::<path>`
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

/// Resolve the `memory.current` path from explicit config or `/proc/self/cgroup`.
pub fn resolve_memory_cgroup_path(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }

    #[cfg(target_os = "linux")]
    {
        match std::fs::read_to_string("/proc/self/cgroup") {
            Ok(content) => match parse_proc_self_cgroup_v2(&content) {
                Some(path) => {
                    if path.exists() {
                        return Some(path);
                    }
                    tracing::warn!(
                        path = %path.display(),
                        "derived cgroup v2 memory.current path does not exist; high-watermark memory reading will be 0"
                    );
                    return Some(path);
                }
                None => {
                    tracing::warn!(
                        "could not find cgroup v2 unified entry (`0::`) in /proc/self/cgroup; high-watermark memory reading will be 0"
                    );
                    return None;
                }
            },
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "failed to read /proc/self/cgroup; high-watermark memory reading will be 0"
                );
                return None;
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Read current memory usage in bytes from a resolved `memory.current` path.
pub fn read_memory_current_from_path(path: &Path) -> u64 {
    if let Ok(s) = std::fs::read_to_string(path) {
        if let Ok(v) = s.trim().parse::<u64>() {
            return v;
        }
    }
    0
}

/// Build a memory provider closure backed by explicit or auto-derived cgroup v2 path.
pub fn memory_provider_for_config(explicit: Option<&Path>) -> Arc<dyn Fn() -> u64 + Send + Sync> {
    let resolved = resolve_memory_cgroup_path(explicit);
    Arc::new(move || match &resolved {
        Some(p) => read_memory_current_from_path(p),
        None => 0,
    })
}

/// Default production memory provider (auto-derives from `/proc/self/cgroup` on Linux).
pub fn default_memory_provider() -> Arc<dyn Fn() -> u64 + Send + Sync> {
    memory_provider_for_config(None)
}
