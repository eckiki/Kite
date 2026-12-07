//! cgroup v2 `memory.current` reader (§7.3).

use std::sync::Arc;

/// Read `/sys/fs/cgroup/memory.current` on Linux; returns `0` if unavailable or on non-Linux hosts.
pub fn read_cgroup_memory_current() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(s) = std::fs::read_to_string("/sys/fs/cgroup/memory.current") {
            if let Ok(v) = s.trim().parse::<u64>() {
                return v;
            }
        }
    }
    0
}

/// Default production memory provider closure for `KiteServerCarrier`.
pub fn default_memory_provider() -> Arc<dyn Fn() -> u64 + Send + Sync> {
    Arc::new(read_cgroup_memory_current)
}
