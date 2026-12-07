//! TOML configuration for `kite-server` (K1, K7, K8, K9, P1-12, P2-7, P2-8, P2-9, P2-12).

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use kite_core::frame::{PROFILE_PUSH_PAYLOAD_LEN, decode_profile_push_payload};
use kite_core::validator::{PROFILE_MAX_FUTURE_SECS, PROFILE_MAX_PAST_SECS};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

#[derive(Debug, Clone, Deserialize)]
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
    /// Allow forwarding UDP/443 (QUIC) on v1.1 UDP streams (default `false`; v1.1 P1-2).
    #[serde(default)]
    pub allow_udp_443: bool,
    /// Global node cap on concurrent v1.1 UDP streams/sockets (default 2,048; v1.1 P0-5).
    #[serde(default = "default_udp_max_global_streams")]
    pub udp_max_global_streams: usize,
    /// Per-user cap on concurrent v1.1 UDP streams (default 64; v1.1 P0-5).
    #[serde(default = "default_udp_max_user_streams")]
    pub udp_max_user_streams: usize,
    /// Optional pre-signed 76-byte `PROFILE_PUSH` payload pushed after carrier setup (K9).
    /// `kite-server` NEVER holds an Ed25519 signing key.
    #[serde(default)]
    pub profile_push: Option<ProfilePushConfig>,
    /// Server static X25519 private keys keyed by `KeyEpoch` (hex 64 chars = 32 bytes).
    pub key_epochs: Vec<KeyEpochConfig>,
    /// Authorized users (`user_id` hex 16 chars = 8 bytes, `secret` hex 64 chars = 32 bytes).
    pub users: Vec<UserConfig>,
}

/// Snapshot of non-hot-reloadable startup fields; changing any of these in `PUT /configs`
/// returns `400 Bad Request` so `mirage-node` performs a clean restart (P2-9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticServerSettings {
    pub listen_addr: String,
    pub cert_reload_secs: u64,
    pub memory_cgroup_path: Option<PathBuf>,
    pub allow_missing_cgroup: bool,
    pub kite_enabled: bool,
    pub shaping_enabled: bool,
    pub connect_timeout_ms: u64,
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
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProfilePushConfig {
    /// 76-byte pre-signed `PROFILE_PUSH` payload in hex (152 hex chars).
    pub payload_hex: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct KeyEpochConfig {
    pub epoch: u8,
    pub private_key_hex: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UserConfig {
    /// Logical user name used as key in `/user-stats`, `/connections`, and kick logic (K8).
    /// Defaults to lowercase `user_id_hex` when omitted. Must be unique across users (P2-7).
    #[serde(default)]
    pub name: Option<String>,
    pub user_id_hex: String,
    pub secret_hex: String,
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
}

impl UserCredential {
    pub fn new(name: String, secret: [u8; 32]) -> Self {
        let secret_hash = secret_fingerprint(&secret);
        Self {
            name,
            secret,
            secret_hash,
        }
    }
}

impl std::fmt::Debug for UserCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserCredential")
            .field("name", &self.name)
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
#[derive(Clone, Default)]
pub struct CredentialStore {
    pub key_epochs: HashMap<u8, [u8; 32]>,
    pub users: HashMap<[u8; 8], UserCredential>,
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
        Self { key_epochs, users }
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
                .insert(uid_arr, UserCredential::new(name, sec_arr))
                .is_some()
            {
                return Err(format!("duplicate user_id {}", hex::encode(uid_arr)));
            }
        }

        Ok(Self { key_epochs, users })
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
