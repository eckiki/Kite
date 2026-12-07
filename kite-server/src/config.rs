//! TOML configuration for `kite-server` (K1, K7, K8, K9).

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use kite_core::frame::{PROFILE_PUSH_PAYLOAD_LEN, decode_profile_push_payload};
use serde::Deserialize;
use zeroize::Zeroize;

#[derive(Debug, Clone, Deserialize)]
pub struct ServerFileConfig {
    /// Listening TCP socket address, e.g. `"0.0.0.0:443"`.
    /// Not hot-reloadable via `PUT /configs` (listen address changes require node restart).
    pub listen_addr: String,
    /// Path to PEM certificate chain (issued out-of-process via DNS-01).
    pub cert_path: PathBuf,
    /// Path to PEM private key.
    pub key_path: PathBuf,
    /// Certificate reload interval in seconds (default 300s).
    #[serde(default = "default_cert_reload_secs")]
    pub cert_reload_secs: u64,
    /// Optional explicit cgroup v2 `memory.current` path (K7).
    /// When omitted on Linux, automatically derived from `/proc/self/cgroup`.
    #[serde(default)]
    pub memory_cgroup_path: Option<PathBuf>,
    /// Enable Kite protocol middleware (`false` = `T7-OFF` cover-only mode).
    #[serde(default = "default_true")]
    pub kite_enabled: bool,
    /// Enable State A/B/C traffic shaping (`false` = `Ablation-OFF` mode).
    #[serde(default = "default_true")]
    pub shaping_enabled: bool,
    /// Outbound TCP connect timeout (`T_connect_max`, default 10,000 ms).
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    /// Optional pre-signed 76-byte `PROFILE_PUSH` payload pushed after carrier setup (K9).
    /// `kite-server` NEVER holds an Ed25519 signing key.
    #[serde(default)]
    pub profile_push: Option<ProfilePushConfig>,
    /// Server static X25519 private keys keyed by `KeyEpoch` (hex 64 chars = 32 bytes).
    pub key_epochs: Vec<KeyEpochConfig>,
    /// Authorized users (`user_id` hex 16 chars = 8 bytes, `secret` hex 64 chars = 32 bytes).
    pub users: Vec<UserConfig>,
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
    /// Defaults to lowercase `user_id_hex` when omitted.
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

/// Per-user credential record with zeroized secret on drop (never logs raw secret).
#[derive(Clone)]
pub struct UserCredential {
    pub name: String,
    pub secret: [u8; 32],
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
                (uid, UserCredential { name, secret })
            })
            .collect();
        Self { key_epochs, users }
    }

    /// Parse and validate `key_epochs` and `users` from `ServerFileConfig`.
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
            if users.insert(uid_arr, UserCredential { name, secret: sec_arr }).is_some() {
                return Err(format!("duplicate user_id {}", hex::encode(uid_arr)));
            }
        }

        Ok(Self { key_epochs, users })
    }

    /// Return the set of active user names in this store (used by K4 to detect removed users).
    pub fn user_names(&self) -> HashSet<String> {
        self.users.values().map(|u| u.name.clone()).collect()
    }
}

/// Parse and structurally validate optional `[profile_push] payload_hex` (exact 76B, `BodyLen == 2`).
pub fn parse_profile_push_payload(
    cfg: &ServerFileConfig,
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
    decode_profile_push_payload(&raw)
        .map_err(|e| format!("invalid profile_push payload structure: {e}"))?;
    let mut out = [0u8; PROFILE_PUSH_PAYLOAD_LEN];
    out.copy_from_slice(&raw);
    Ok(Some(out))
}
