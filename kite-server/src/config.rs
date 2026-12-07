//! TOML configuration for `kite-server`.

use std::collections::HashMap;
use std::path::PathBuf;

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct ServerFileConfig {
    /// Listening TCP socket address, e.g. `"0.0.0.0:443"`.
    pub listen_addr: String,
    /// Path to PEM certificate chain (issued out-of-process via DNS-01).
    pub cert_path: PathBuf,
    /// Path to PEM private key.
    pub key_path: PathBuf,
    /// Certificate reload interval in seconds (default 300s).
    #[serde(default = "default_cert_reload_secs")]
    pub cert_reload_secs: u64,
    /// Enable Kite protocol middleware (`false` = `T7-OFF` cover-only mode).
    #[serde(default = "default_true")]
    pub kite_enabled: bool,
    /// Enable State A/B/C traffic shaping (`false` = `Ablation-OFF` mode).
    #[serde(default = "default_true")]
    pub shaping_enabled: bool,
    /// Outbound TCP connect timeout (`T_connect_max`, default 10,000 ms).
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    /// Server static X25519 private keys keyed by `KeyEpoch` (hex 64 chars = 32 bytes).
    pub key_epochs: Vec<KeyEpochConfig>,
    /// Authorized users (`user_id` hex 16 chars = 8 bytes, `secret` hex 64 chars = 32 bytes).
    pub users: Vec<UserConfig>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct KeyEpochConfig {
    pub epoch: u8,
    pub private_key_hex: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UserConfig {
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

/// Parsed in-memory cryptographic credential store.
#[derive(Clone, Default)]
pub struct CredentialStore {
    pub key_epochs: HashMap<u8, [u8; 32]>,
    pub users: HashMap<[u8; 8], [u8; 32]>,
}

impl CredentialStore {
    pub fn from_config(cfg: &ServerFileConfig) -> Result<Self, String> {
        let mut key_epochs = HashMap::new();
        for ke in &cfg.key_epochs {
            let bytes = hex::decode(&ke.private_key_hex)
                .map_err(|e| format!("invalid key_epoch {} hex: {e}", ke.epoch))?;
            if bytes.len() != 32 {
                return Err(format!("key_epoch {} must be 32 bytes", ke.epoch));
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            key_epochs.insert(ke.epoch, arr);
        }

        let mut users = HashMap::new();
        for u in &cfg.users {
            let uid = hex::decode(&u.user_id_hex)
                .map_err(|e| format!("invalid user_id hex: {e}"))?;
            let sec = hex::decode(&u.secret_hex)
                .map_err(|e| format!("invalid user secret hex: {e}"))?;
            if uid.len() != 8 || sec.len() != 32 {
                return Err("user_id must be 8 bytes and secret 32 bytes".into());
            }
            let mut uid_arr = [0u8; 8];
            let mut sec_arr = [0u8; 32];
            uid_arr.copy_from_slice(&uid);
            sec_arr.copy_from_slice(&sec);
            users.insert(uid_arr, sec_arr);
        }

        Ok(Self { key_epochs, users })
    }
}
