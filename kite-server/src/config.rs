//! TOML configuration for `kite-server` (K1, K7, K8, K9, P1-12, P2-7, P2-8, P2-9, P2-12).

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use kite_core::frame::{PROFILE_PUSH_PAYLOAD_LEN, decode_profile_push_payload};
use kite_core::shape_adv::ShapeAdvConfig;
use kite_core::validator::{PROFILE_MAX_FUTURE_SECS, PROFILE_MAX_PAST_SECS};
use kite_core::{
    EARLY_ENVELOPE_MAX, EARLY_MAX_PENDING_GLOBAL_DEFAULT, EARLY_MAX_PENDING_GLOBAL_HARD_MAX,
    EARLY_READ_TIMEOUT_DEFAULT_MS, EARLY_READ_TIMEOUT_HARD_MAX_MS, PREAUTH_BUDGET_BYTES_DEFAULT,
    PREAUTH_BUDGET_BYTES_HARD_MAX, PREAUTH_MAX_CONNS_DEFAULT, PREAUTH_MAX_CONNS_HARD_MAX,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::cover::{CoverConfig, CoverMode};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerFileConfig {
    /// Listening TCP socket address, e.g. `"0.0.0.0:443"`.
    /// Not hot-reloadable via `PUT /configs` (requires node restart).
    pub listen_addr: String,
    /// Path to PEM certificate chain (issued out-of-process via DNS-01).
    pub cert_path: PathBuf,
    /// Path to PEM private key.
    pub key_path: PathBuf,
    /// Certificate reload interval in seconds (default 300s). Not hot-reloadable.
    #[serde(default = "default_cert_reload_secs")]
    pub cert_reload_secs: u64,
    /// Optional explicit cgroup v2 `memory.current` path (K7). Not hot-reloadable.
    #[serde(default)]
    pub memory_cgroup_path: Option<PathBuf>,
    /// Allow startup when cgroup v2 `memory.current` is missing/unreadable (dev hosts only; P2-12).
    #[serde(default)]
    pub allow_missing_cgroup: bool,
    /// Enable Kite protocol middleware (`false` = `T7-OFF` cover-only mode). Not hot-reloadable.
    #[serde(default = "default_true")]
    pub kite_enabled: bool,
    /// Enable State A/B/C traffic shaping (`false` = `Ablation-OFF` mode). Not hot-reloadable.
    #[serde(default = "default_true")]
    pub shaping_enabled: bool,
    /// Outbound TCP connect timeout (`T_connect_max`, default 10,000 ms). Not hot-reloadable.
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    /// Maximum concurrent TCP/TLS connections accepted by this server (default 4,096; v1.1 P2).
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    /// TCP listen socket backlog (default 1,024; v1.1 P2).
    #[serde(default = "default_listen_backlog")]
    pub listen_backlog: u32,
    /// Optional explicit high-watermark enter threshold in MiB (overrides cgroup auto-65% / 550 MiB).
    #[serde(default)]
    pub high_watermark_enter_mb: Option<u64>,
    /// Optional explicit high-watermark exit threshold in MiB (overrides cgroup auto-55% / 480 MiB).
    #[serde(default)]
    pub high_watermark_exit_mb: Option<u64>,
    /// Node-wide UDP permission switch (default `true`, hot-reloadable; v1.5 P0-4).
    /// When `false`, all UDP `STREAM_OPEN` requests are rejected with `STREAM_RST(Refused)` while TCP stays unaffected.
    #[serde(default = "default_true")]
    pub udp_enabled: bool,
    /// Allow forwarding UDP/443 (QUIC) on v1.1 UDP streams (default `false`; v1.1 P1-2).
    #[serde(default)]
    pub allow_udp_443: bool,
    /// Global node cap on concurrent v1.1 UDP streams/sockets (default 2,048; v1.1 P0-5).
    #[serde(default = "default_udp_max_global_streams")]
    pub udp_max_global_streams: usize,
    /// Per-user cap on concurrent UDP streams (default 64; v1.1 P0-5).
    #[serde(default = "default_udp_max_user_streams")]
    pub udp_max_user_streams: usize,
    /// Per-user UDP uplink/downlink pps limit (token bucket, default 8,000 pps; v1.2 P1 #11).
    #[serde(default = "default_udp_user_max_pps")]
    pub udp_user_max_pps: u64,
    /// Global node UDP uplink pps limit (token bucket, default 40,000 pps; v1.2 P1 #11).
    #[serde(default = "default_udp_global_max_pps")]
    pub udp_global_max_pps: u64,
    /// Per-user UDP uplink/downlink byte rate limit (default 10 MB/s; v1.2 P1 #11).
    #[serde(default = "default_udp_user_max_bps")]
    pub udp_user_max_bps: u64,
    /// Global node UDP uplink byte rate limit (default 100 MB/s; v1.2 P1 #11).
    #[serde(default = "default_udp_global_max_bps")]
    pub udp_global_max_bps: u64,
    /// Kite v1.2 (`0x03`) EarlyEnvelope absolute read timeout in ms (default 3,000, hard max 5,000; C4).
    #[serde(default = "default_early_read_timeout_ms")]
    pub early_read_timeout_ms: u64,
    /// Kite v1.2 (`0x03`) global max concurrent `EarlyPending` requests (default 256, hard max 1,024; C4).
    #[serde(default = "default_early_max_pending_global")]
    pub early_max_pending_global: usize,
    /// Kite v1.2 (`0x03`) global pre-auth memory budget in bytes (default 64 MiB, hard max 256 MiB; C4).
    #[serde(default = "default_preauth_budget_bytes")]
    pub preauth_budget_bytes: usize,
    /// Kite v1.2 (`0x03`) max concurrent pre-auth connections (default 4,096, hard max 16,384; C4).
    #[serde(default = "default_preauth_max_conns")]
    pub preauth_max_conns: usize,
    /// Per-source-IP (IPv4 /32, IPv6 /64) max concurrent pre-auth connections (default 64; v1.5 P2-3).
    #[serde(default = "default_preauth_max_conns_per_ip")]
    pub preauth_max_conns_per_ip: usize,
    /// Advanced traffic-shaping parameters (`ShapeAdvConfig`, exposed for v1.5 P1-5 tuning).
    #[serde(default)]
    pub shape: ShapeAdvConfig,
    /// Cover backend mode: `"builtin_html"` (default), `"static_dir"`, or `"reverse_proxy"` (v1.4 D7).
    #[serde(default)]
    pub cover_mode: Option<String>,
    /// Local directory path when `cover_mode = "static_dir"`.
    #[serde(default)]
    pub cover_static_dir: Option<PathBuf>,
    /// Local HTTP upstream address when `cover_mode = "reverse_proxy"`, e.g. `"http://127.0.0.1:8080"`.
    #[serde(default)]
    pub cover_upstream: Option<String>,
    /// Optional `Server` response header matching actual deployment backend (never blind-spoofed).
    #[serde(default)]
    pub cover_server_header: Option<String>,
    /// Optional `Alt-Svc` response header matching actual deployment backend.
    #[serde(default)]
    pub cover_alt_svc: Option<String>,
    /// Emit `Strict-Transport-Security` header on HTTPS Cover responses (default `true`).
    #[serde(default = "default_true")]
    pub cover_hsts: bool,
    /// Optional pre-signed 76-byte `PROFILE_PUSH` payload pushed after carrier setup (K9).
    /// `kite-server` NEVER holds an Ed25519 signing key.
    #[serde(default)]
    pub profile_push: Option<ProfilePushConfig>,
    /// Server static X25519 private keys keyed by `KeyEpoch` (hex 64 chars = 32 bytes).
    pub key_epochs: Vec<KeyEpochConfig>,
    /// Authorized users (`user_id` hex 16 chars = 8 bytes, `secret` hex 64 chars = 32 bytes).
    /// Defaults to empty list for clean empty-user node sync (V1.6 P2).
    #[serde(default)]
    pub users: Vec<UserConfig>,
}

impl ServerFileConfig {
    /// Enforce hard upper bounds on v1.2 pre-auth budget & UDP parameters (C4 / §4.4 / P1 #15).
    /// Rejected on both startup and `PUT /configs` hot reload.
    pub fn validate_v1_2_bounds(&self) -> Result<(), String> {
        if self.early_read_timeout_ms == 0
            || self.early_read_timeout_ms > EARLY_READ_TIMEOUT_HARD_MAX_MS
        {
            return Err(format!(
                "early_read_timeout_ms {} out of range 1..={EARLY_READ_TIMEOUT_HARD_MAX_MS}",
                self.early_read_timeout_ms
            ));
        }
        if self.early_max_pending_global == 0
            || self.early_max_pending_global > EARLY_MAX_PENDING_GLOBAL_HARD_MAX
        {
            return Err(format!(
                "early_max_pending_global {} out of range 1..={EARLY_MAX_PENDING_GLOBAL_HARD_MAX}",
                self.early_max_pending_global
            ));
        }
        if self.preauth_budget_bytes < EARLY_ENVELOPE_MAX
            || self.preauth_budget_bytes > PREAUTH_BUDGET_BYTES_HARD_MAX
        {
            return Err(format!(
                "preauth_budget_bytes {} out of range {EARLY_ENVELOPE_MAX}..={PREAUTH_BUDGET_BYTES_HARD_MAX}",
                self.preauth_budget_bytes
            ));
        }
        if self.preauth_max_conns == 0 || self.preauth_max_conns > PREAUTH_MAX_CONNS_HARD_MAX {
            return Err(format!(
                "preauth_max_conns {} out of range 1..={PREAUTH_MAX_CONNS_HARD_MAX}",
                self.preauth_max_conns
            ));
        }
        if self.preauth_max_conns_per_ip == 0
            || self.preauth_max_conns_per_ip > PREAUTH_MAX_CONNS_HARD_MAX
        {
            return Err(format!(
                "preauth_max_conns_per_ip {} out of range 1..={PREAUTH_MAX_CONNS_HARD_MAX}",
                self.preauth_max_conns_per_ip
            ));
        }
        if self.udp_user_max_pps == 0 || self.udp_global_max_pps == 0 {
            return Err("udp_*_max_pps must be > 0".into());
        }
        if self.udp_user_max_bps == 0 || self.udp_global_max_bps == 0 {
            return Err("udp_*_max_bps must be > 0".into());
        }
        self.shape.validate()?;
        let _ = self.to_cover_config()?;
        Ok(())
    }

    /// Resolve Kite v1.4 Cover service configuration (D7).
    pub fn to_cover_config(&self) -> Result<CoverConfig, String> {
        let mode = match self.cover_mode.as_deref().unwrap_or("builtin_html") {
            "builtin_html" | "builtin" => CoverMode::BuiltinHtml,
            "static_dir" | "static" => {
                let dir = self
                    .cover_static_dir
                    .clone()
                    .ok_or_else(|| "cover_mode=static_dir requires cover_static_dir".to_string())?;
                CoverMode::StaticDir(dir)
            }
            "reverse_proxy" | "proxy" => {
                let up = self
                    .cover_upstream
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| "cover_mode=reverse_proxy requires cover_upstream".to_string())?;
                CoverMode::ReverseProxy(up)
            }
            other => {
                return Err(format!(
                    "unsupported cover_mode `{other}` (expected builtin_html, static_dir, or reverse_proxy)"
                ));
            }
        };
        Ok(CoverConfig {
            mode,
            server_header: self.cover_server_header.clone(),
            alt_svc: self.cover_alt_svc.clone(),
            hsts: self.cover_hsts,
        })
    }
}

/// Snapshot of non-hot-reloadable startup fields; changing any of these in `PUT /configs`
/// returns `400 Bad Request` so `mirage-node` performs a clean restart (P2-9, v1.2 P1 #15).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticServerSettings {
    pub listen_addr: String,
    pub cert_reload_secs: u64,
    pub memory_cgroup_path: Option<PathBuf>,
    pub allow_missing_cgroup: bool,
    pub kite_enabled: bool,
    pub shaping_enabled: bool,
    pub connect_timeout_ms: u64,
    pub max_connections: usize,
    pub listen_backlog: u32,
    pub high_watermark_enter_mb: Option<u64>,
    pub high_watermark_exit_mb: Option<u64>,
    pub allow_udp_443: bool,
    pub udp_max_global_streams: usize,
    pub udp_max_user_streams: usize,
    pub udp_user_max_pps: u64,
    pub udp_global_max_pps: u64,
    pub udp_user_max_bps: u64,
    pub udp_global_max_bps: u64,
    pub cover_mode: Option<String>,
    pub cover_static_dir: Option<PathBuf>,
    pub cover_upstream: Option<String>,
    pub cover_server_header: Option<String>,
    pub cover_alt_svc: Option<String>,
    pub cover_hsts: bool,
}

impl StaticServerSettings {
    pub fn from_file_config(cfg: &ServerFileConfig) -> Self {
        Self {
            listen_addr: cfg.listen_addr.clone(),
            cert_reload_secs: cfg.cert_reload_secs,
            memory_cgroup_path: cfg.memory_cgroup_path.clone(),
            allow_missing_cgroup: cfg.allow_missing_cgroup,
            kite_enabled: cfg.kite_enabled,
            shaping_enabled: cfg.shaping_enabled,
            connect_timeout_ms: cfg.connect_timeout_ms,
            max_connections: cfg.max_connections,
            listen_backlog: cfg.listen_backlog,
            high_watermark_enter_mb: cfg.high_watermark_enter_mb,
            high_watermark_exit_mb: cfg.high_watermark_exit_mb,
            allow_udp_443: cfg.allow_udp_443,
            udp_max_global_streams: cfg.udp_max_global_streams,
            udp_max_user_streams: cfg.udp_max_user_streams,
            udp_user_max_pps: cfg.udp_user_max_pps,
            udp_global_max_pps: cfg.udp_global_max_pps,
            udp_user_max_bps: cfg.udp_user_max_bps,
            udp_global_max_bps: cfg.udp_global_max_bps,
            cover_mode: cfg.cover_mode.clone(),
            cover_static_dir: cfg.cover_static_dir.clone(),
            cover_upstream: cfg.cover_upstream.clone(),
            cover_server_header: cfg.cover_server_header.clone(),
            cover_alt_svc: cfg.cover_alt_svc.clone(),
            cover_hsts: cfg.cover_hsts,
        }
    }

    pub fn from_listen_addr_only(listen_addr: String) -> Self {
        Self {
            listen_addr,
            cert_reload_secs: default_cert_reload_secs(),
            memory_cgroup_path: None,
            allow_missing_cgroup: false,
            kite_enabled: true,
            shaping_enabled: true,
            connect_timeout_ms: default_connect_timeout_ms(),
            max_connections: default_max_connections(),
            listen_backlog: default_listen_backlog(),
            high_watermark_enter_mb: None,
            high_watermark_exit_mb: None,
            allow_udp_443: false,
            udp_max_global_streams: default_udp_max_global_streams(),
            udp_max_user_streams: default_udp_max_user_streams(),
            udp_user_max_pps: default_udp_user_max_pps(),
            udp_global_max_pps: default_udp_global_max_pps(),
            udp_user_max_bps: default_udp_user_max_bps(),
            udp_global_max_bps: default_udp_global_max_bps(),
            cover_mode: None,
            cover_static_dir: None,
            cover_upstream: None,
            cover_server_header: None,
            cover_alt_svc: None,
            cover_hsts: true,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfilePushConfig {
    /// 76-byte pre-signed `PROFILE_PUSH` payload in hex (152 hex chars).
    pub payload_hex: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyEpochConfig {
    pub epoch: u8,
    pub private_key_hex: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserConfig {
    /// Logical user name used as key in `/user-stats`, `/connections`, and kick logic (K8).
    /// Defaults to lowercase `user_id_hex` when omitted. Must be unique across users (P2-7).
    #[serde(default)]
    pub name: Option<String>,
    pub user_id_hex: String,
    pub secret_hex: String,
    /// Per-user UDP permission switch (default `true`, hot-reloadable; v1.5 P0-4).
    #[serde(default = "default_true")]
    pub udp: bool,
}

fn default_cert_reload_secs() -> u64 {
    300
}
fn default_true() -> bool {
    true
}
fn default_connect_timeout_ms() -> u64 {
    kite_core::DEFAULT_CONNECT_TIMEOUT_MS
}
fn default_max_connections() -> usize {
    4_096
}
fn default_listen_backlog() -> u32 {
    1_024
}
fn default_udp_max_global_streams() -> usize {
    2_048
}
fn default_udp_max_user_streams() -> usize {
    64
}
fn default_udp_user_max_pps() -> u64 {
    8_000
}
fn default_udp_global_max_pps() -> u64 {
    40_000
}
fn default_udp_user_max_bps() -> u64 {
    10 * 1024 * 1024 // 10 MB/s
}
fn default_udp_global_max_bps() -> u64 {
    100 * 1024 * 1024 // 100 MB/s
}
fn default_early_read_timeout_ms() -> u64 {
    EARLY_READ_TIMEOUT_DEFAULT_MS
}
fn default_early_max_pending_global() -> usize {
    EARLY_MAX_PENDING_GLOBAL_DEFAULT
}
fn default_preauth_budget_bytes() -> usize {
    PREAUTH_BUDGET_BYTES_DEFAULT
}
fn default_preauth_max_conns() -> usize {
    PREAUTH_MAX_CONNS_DEFAULT
}
fn default_preauth_max_conns_per_ip() -> usize {
    64
}

/// Compute SHA-256 fingerprint of a 32-byte user secret for safe equality checks without storing raw secrets.
pub fn secret_fingerprint(secret: &[u8; 32]) -> [u8; 32] {
    Sha256::digest(secret).into()
}

/// Per-user credential record with zeroized secret on drop (never logs raw secret).
#[derive(Clone)]
pub struct UserCredential {
    pub name: String,
    pub secret: [u8; 32],
    pub secret_hash: [u8; 32],
    /// Per-user UDP permission (`true` by default; v1.5 P0-4).
    pub udp_enabled: bool,
}

impl UserCredential {
    pub fn new(name: String, secret: [u8; 32]) -> Self {
        Self::with_udp(name, secret, true)
    }

    pub fn with_udp(name: String, secret: [u8; 32], udp_enabled: bool) -> Self {
        let secret_hash = secret_fingerprint(&secret);
        Self {
            name,
            secret,
            secret_hash,
            udp_enabled,
        }
    }
}

impl std::fmt::Debug for UserCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserCredential")
            .field("name", &self.name)
            .field("udp_enabled", &self.udp_enabled)
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl Drop for UserCredential {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

/// Parsed in-memory cryptographic credential store (swapped atomically via `ArcSwap`).
#[derive(Clone)]
pub struct CredentialStore {
    pub key_epochs: HashMap<u8, [u8; 32]>,
    pub users: HashMap<[u8; 8], UserCredential>,
    /// Node-level UDP permission switch (hot-reloadable; v1.5 P0-4).
    pub node_udp_enabled: bool,
}

impl Default for CredentialStore {
    fn default() -> Self {
        Self {
            key_epochs: HashMap::new(),
            users: HashMap::new(),
            node_udp_enabled: true,
        }
    }
}

impl Drop for CredentialStore {
    fn drop(&mut self) {
        for v in self.key_epochs.values_mut() {
            v.zeroize();
        }
    }
}

impl CredentialStore {
    /// Build a `CredentialStore` from raw maps (convenience for tests; names default to hex user_id).
    pub fn from_raw_maps(
        key_epochs: HashMap<u8, [u8; 32]>,
        raw_users: HashMap<[u8; 8], [u8; 32]>,
    ) -> Self {
        let users = raw_users
            .into_iter()
            .map(|(uid, secret)| {
                let name = hex::encode(uid);
                (uid, UserCredential::new(name, secret))
            })
            .collect();
        Self {
            key_epochs,
            users,
            node_udp_enabled: true,
        }
    }

    /// Parse and validate `key_epochs` and `users` from `ServerFileConfig`.
    /// Rejects duplicate `epoch`, duplicate `user_id`, and duplicate `name` (P2-7).
    pub fn from_config(cfg: &ServerFileConfig) -> Result<Self, String> {
        if cfg.key_epochs.is_empty() {
            return Err("key_epochs must not be empty".into());
        }
        let mut key_epochs = HashMap::new();
        for ke in &cfg.key_epochs {
            let bytes = hex::decode(ke.private_key_hex.trim())
                .map_err(|e| format!("invalid key_epoch {} hex: {e}", ke.epoch))?;
            if bytes.len() != 32 {
                return Err(format!("key_epoch {} must be 32 bytes", ke.epoch));
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            if key_epochs.insert(ke.epoch, arr).is_some() {
                return Err(format!("duplicate key_epoch {}", ke.epoch));
            }
        }

        let mut users = HashMap::new();
        let mut seen_names = HashSet::new();
        for u in &cfg.users {
            let uid = hex::decode(u.user_id_hex.trim())
                .map_err(|e| format!("invalid user_id hex: {e}"))?;
            let sec = hex::decode(u.secret_hex.trim())
                .map_err(|e| format!("invalid user secret hex: {e}"))?;
            if uid.len() != 8 || sec.len() != 32 {
                return Err("user_id must be 8 bytes and secret 32 bytes".into());
            }
            let mut uid_arr = [0u8; 8];
            let mut sec_arr = [0u8; 32];
            uid_arr.copy_from_slice(&uid);
            sec_arr.copy_from_slice(&sec);
            let name = match &u.name {
                Some(n) if !n.trim().is_empty() => n.trim().to_string(),
                _ => hex::encode(uid_arr),
            };
            if !seen_names.insert(name.clone()) {
                return Err(format!("duplicate user name `{name}`"));
            }
            if users
                .insert(uid_arr, UserCredential::with_udp(name, sec_arr, u.udp))
                .is_some()
            {
                return Err(format!("duplicate user_id {}", hex::encode(uid_arr)));
            }
        }

        Ok(Self {
            key_epochs,
            users,
            node_udp_enabled: cfg.udp_enabled,
        })
    }

    /// Check whether UDP forwarding is permitted for `user_id` (both node-level AND user-level; v1.5 P0-4).
    #[inline]
    pub fn is_udp_allowed(&self, user_id: &[u8; 8]) -> bool {
        self.node_udp_enabled
            && self
                .users
                .get(user_id)
                .is_some_and(|u| u.udp_enabled)
    }

    /// Return the set of active user names in this store.
    pub fn user_names(&self) -> HashSet<String> {
        self.users.values().map(|u| u.name.clone()).collect()
    }

    /// Return user names whose `(user_id, secret)` was removed OR whose `secret` changed (P1-12).
    pub fn revoked_user_names(&self, next: &CredentialStore) -> HashSet<String> {
        let mut revoked = HashSet::new();
        for (uid, old_u) in &self.users {
            match next.users.get(uid) {
                None => {
                    revoked.insert(old_u.name.clone());
                }
                Some(new_u) if new_u.secret_hash != old_u.secret_hash || new_u.name != old_u.name => {
                    revoked.insert(old_u.name.clone());
                }
                Some(_) => {}
            }
        }
        revoked
    }

    /// True if node-wide `udp_enabled` transitioned from `true -> false` (V1.6 P2).
    #[inline]
    pub fn node_udp_revoked(&self, next: &CredentialStore) -> bool {
        self.node_udp_enabled && !next.node_udp_enabled
    }

    /// Return user names whose per-user `udp_enabled` transitioned from `true -> false` (V1.6 P2).
    pub fn udp_revoked_user_names(&self, next: &CredentialStore) -> HashSet<String> {
        let mut revoked = HashSet::new();
        for (uid, old_u) in &self.users {
            if old_u.udp_enabled {
                if let Some(new_u) = next.users.get(uid) {
                    if !new_u.udp_enabled {
                        revoked.insert(old_u.name.clone());
                    }
                }
            }
        }
        revoked
    }
}

/// Parse and structurally validate optional `[profile_push] payload_hex` (exact 76B, `BodyLen == 2`,
/// and `IssuedAt ∈ [now - 30d, now + 300s]`; P2-8).
pub fn parse_profile_push_payload(
    cfg: &ServerFileConfig,
) -> Result<Option<[u8; PROFILE_PUSH_PAYLOAD_LEN]>, String> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    parse_profile_push_payload_at(cfg, now_unix)
}

pub fn parse_profile_push_payload_at(
    cfg: &ServerFileConfig,
    now_unix: u64,
) -> Result<Option<[u8; PROFILE_PUSH_PAYLOAD_LEN]>, String> {
    let Some(pp) = &cfg.profile_push else {
        return Ok(None);
    };
    let raw = hex::decode(pp.payload_hex.trim())
        .map_err(|e| format!("invalid profile_push.payload_hex: {e}"))?;
    if raw.len() != PROFILE_PUSH_PAYLOAD_LEN {
        return Err(format!(
            "profile_push.payload_hex must be exactly {} bytes ({} hex chars), got {}",
            PROFILE_PUSH_PAYLOAD_LEN,
            PROFILE_PUSH_PAYLOAD_LEN * 2,
            raw.len()
        ));
    }
    let decoded = decode_profile_push_payload(&raw)
        .map_err(|e| format!("invalid profile_push payload structure: {e}"))?;

    // P2-8: Validate IssuedAt window [now - 30d, now + 300s]
    let issued = decoded.issued_at as u64;
    let min_ts = now_unix.saturating_sub(PROFILE_MAX_PAST_SECS);
    let max_ts = now_unix.saturating_add(PROFILE_MAX_FUTURE_SECS);
    if issued < min_ts || issued > max_ts {
        return Err(format!(
            "profile_push IssuedAt {} outside valid window [{}, {}]",
            issued, min_ts, max_ts
        ));
    }

    let mut out = [0u8; PROFILE_PUSH_PAYLOAD_LEN];
    out.copy_from_slice(&raw);
    Ok(Some(out))
}

/// Extract `profile_ver` (first 4 bytes BE) from an already-validated 76-byte `PROFILE_PUSH` payload.
pub fn profile_push_version(payload: &[u8; PROFILE_PUSH_PAYLOAD_LEN]) -> u32 {
    u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
}
