//! Local loopback-only HTTP/1.1 control plane for Mirage integration (K5, K1–K6, K9, P1-12, P2-4/8/9/10).
//!
//! Security & isolation invariants:
//! - Runs on a completely separate `TcpListener` (NEVER mounted on the public 443 Cover/H2 router).
//! - Refuses to bind/start if the configured address is NOT loopback (`!addr.ip().is_loopback()`).
//! - Authenticates every request via `Authorization: Bearer <secret>` using SHA-256 + `ConstantTimeEq`
//!   (no length oracle; P2-10) BEFORE reading the request body (P2-4).
//! - Enforces read timeout (`5s`), max header line length (`4 KiB`), and max headers (`64`) (P2-4).
//! - Serializes concurrent `PUT /configs` via `reload_lock` (P1-12), rejects non-hot-reloadable
//!   field changes (`400`; P2-9), enforces monotonic `PROFILE_PUSH` version (`P2-8`), and kicks
//!   carriers for BOTH removed users AND secret-rotated users (P1-12).
//! - NEVER logs the secret, private keys, or raw `Authorization` header.

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use kite_core::frame::PROFILE_PUSH_PAYLOAD_LEN;
use kite_core::shape_adv::ShapeAdvConfig;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::cert_reload::ReloadableCertResolver;
use crate::config::{
    CredentialStore, ServerFileConfig, StaticServerSettings, parse_profile_push_payload,
    profile_push_version,
};
use crate::server::PreAuthBudget;
use crate::stats::StatsAndRegistry;

const MAX_CONTROLLER_HEADERS: usize = 64;
const MAX_CONTROLLER_LINE_BYTES: usize = 4_096;
const MAX_CONTROLLER_BODY_BYTES: usize = 1024 * 1024; // 1 MiB
const CONTROLLER_READ_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ControllerSecret(pub String);

impl std::fmt::Debug for ControllerSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ControllerSecret(<redacted>)")
    }
}

/// Shared state accessed by the loopback HTTP/1.1 controller.
#[derive(Clone)]
pub struct ControllerState {
    pub secret: Arc<ControllerSecret>,
    pub config_path: Arc<Mutex<PathBuf>>,
    pub static_settings: StaticServerSettings,
    pub reload_lock: Arc<Mutex<()>>,
    pub credentials: Arc<ArcSwap<CredentialStore>>,
    pub profile_push_payload: Arc<ArcSwap<Option<[u8; PROFILE_PUSH_PAYLOAD_LEN]>>>,
    /// P2-8: Highest `ProfileVer` ever accepted during this process lifetime so disabling and
    /// later re-enabling `[profile_push]` cannot bypass monotonic version enforcement.
    pub max_seen_profile_ver: Arc<AtomicU32>,
    pub cert_resolver: Option<Arc<ReloadableCertResolver>>,
    pub stats: Arc<StatsAndRegistry>,
    /// Optional live `PreAuthBudget` updated on hot reload for new connections (C4 / §4.4).
    pub preauth_budget: Option<Arc<PreAuthBudget>>,
    /// Optional live `ShapeAdvConfig` updated on hot reload for new carriers (V1.6 P2).
    pub shape_adv: Option<Arc<ArcSwap<ShapeAdvConfig>>>,
}

#[derive(Debug, Serialize, Deserialize)]
struct VersionResponse {
    version: &'static str,
    protocol: &'static str,
    wire_version: u8,
    supported_wire_versions: &'static [u8],
}

#[derive(Debug, Deserialize)]
struct ReloadRequestBody {
    path: Option<PathBuf>,
}

/// Validate that `addr` is strictly a loopback address and bind the independent controller listener.
pub async fn bind_controller_listener(addr: SocketAddr) -> io::Result<TcpListener> {
    if !addr.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to start controller on non-loopback address {addr}; only 127.0.0.1 / ::1 allowed"
            ),
        ));
    }
    TcpListener::bind(addr).await
}

/// Serve the HTTP/1.1 control plane accept loop on an already-validated loopback `TcpListener`.
pub async fn run_controller(listener: TcpListener, state: ControllerState) -> io::Result<()> {
    loop {
        let (stream, _peer) = listener.accept().await?;
        let state = state.clone();
        tokio::spawn(async move {
            let _ = handle_controller_conn(stream, state).await;
        });
    }
}

/// Constant-time check of `Authorization: Bearer <secret>` via SHA-256 digest comparison (P2-10: no length leak!).
fn verify_bearer_constant_time(auth_header: Option<&str>, expected_secret: &str) -> bool {
    if expected_secret.is_empty() {
        return false;
    }
    let Some(raw) = auth_header else {
        return false;
    };
    let Some(token) = raw.strip_prefix("Bearer ") else {
        return false;
    };
    let h_got = Sha256::digest(token.as_bytes());
    let h_exp = Sha256::digest(expected_secret.as_bytes());
    bool::from(h_got.as_slice().ct_eq(h_exp.as_slice()))
}

/// Read one bounded line (`<= MAX_CONTROLLER_LINE_BYTES`) under `CONTROLLER_READ_TIMEOUT` (P2-4).
async fn read_bounded_line(reader: &mut BufReader<TcpStream>) -> io::Result<Option<String>> {
    let mut buf = Vec::new();
    loop {
        let available = timeout(CONTROLLER_READ_TIMEOUT, reader.fill_buf())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "controller read timed out"))??;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            if buf.len() + pos + 1 > MAX_CONTROLLER_LINE_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "controller header line too long",
                ));
            }
            buf.extend_from_slice(&available[..=pos]);
            reader.consume(pos + 1);
            break;
        } else {
            if buf.len() + available.len() > MAX_CONTROLLER_LINE_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "controller header line too long",
                ));
            }
            let len = available.len();
            buf.extend_from_slice(available);
            reader.consume(len);
        }
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid utf-8 header"))
}

async fn write_http_response(
    stream: &mut TcpStream,
    status_line: &str,
    content_type: Option<&str>,
    body: &[u8],
) -> io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(ct) = content_type {
        head.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await
}

async fn handle_controller_conn(stream: TcpStream, state: ControllerState) -> io::Result<()> {
    let mut reader = BufReader::new(stream);
    let Some(req_line) = read_bounded_line(&mut reader).await? else {
        return Ok(());
    };

    let parts: Vec<&str> = req_line
        .trim_end_matches(['\r', '\n'])
        .split_whitespace()
        .collect();
    if parts.len() < 2 {
        let mut s = reader.into_inner();
        return write_http_response(
            &mut s,
            "400 Bad Request",
            Some("application/json"),
            br#"{"error":"malformed request line"}"#,
        )
        .await;
    }
    let method = parts[0].to_string();
    let raw_target = parts[1].to_string();
    let path = raw_target
        .split('?')
        .next()
        .unwrap_or(&raw_target)
        .to_string();

    let mut auth_header: Option<String> = None;
    let mut content_length: usize = 0;
    let mut header_end = false;

    for _ in 0..MAX_CONTROLLER_HEADERS {
        let Some(line) = read_bounded_line(&mut reader).await? else {
            break;
        };
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            header_end = true;
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let k_lower = k.trim().to_ascii_lowercase();
            let v_trim = v.trim();
            if k_lower == "authorization" {
                auth_header = Some(v_trim.to_string());
            } else if k_lower == "content-length" {
                content_length = v_trim.parse::<usize>().unwrap_or(usize::MAX);
            }
        }
    }

    if !header_end {
        let mut s = reader.into_inner();
        return write_http_response(
            &mut s,
            "431 Request Header Fields Too Large",
            Some("application/json"),
            br#"{"error":"too many headers"}"#,
        )
        .await;
    }

    // P2-4 & P2-10: Authenticate BEFORE reading request body (zero unauthenticated body allocation!)
    if !verify_bearer_constant_time(auth_header.as_deref(), &state.secret.0) {
        let mut s = reader.into_inner();
        return write_http_response(
            &mut s,
            "401 Unauthorized",
            Some("application/json"),
            br#"{"error":"unauthorized"}"#,
        )
        .await;
    }

    if content_length > MAX_CONTROLLER_BODY_BYTES {
        let mut s = reader.into_inner();
        return write_http_response(
            &mut s,
            "413 Payload Too Large",
            Some("application/json"),
            br#"{"error":"body too large"}"#,
        )
        .await;
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        timeout(CONTROLLER_READ_TIMEOUT, reader.read_exact(&mut body))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "controller body read timed out"))??;
    }

    let mut stream = reader.into_inner();

    match (method.as_str(), path.as_str()) {
        ("GET", "/version") => {
            let payload = serde_json::to_vec(&VersionResponse {
                version: env!("CARGO_PKG_VERSION"),
                protocol: "kite",
                wire_version: kite_core::PROTOCOL_VERSION_V1_2,
                supported_wire_versions: &[
                    kite_core::PROTOCOL_VERSION,
                    kite_core::PROTOCOL_VERSION_V1_2,
                ],
            })
            .unwrap();
            write_http_response(&mut stream, "200 OK", Some("application/json"), &payload).await
        }
        ("GET", "/user-stats") => {
            let snap = state.stats.snapshot_and_reset_user_stats();
            let payload = serde_json::to_vec(&snap).unwrap();
            write_http_response(&mut stream, "200 OK", Some("application/json"), &payload).await
        }
        ("GET", "/stats") => {
            let snap = state.stats.wire_stats_snapshot();
            let payload = serde_json::to_vec(&snap).unwrap();
            write_http_response(&mut stream, "200 OK", Some("application/json"), &payload).await
        }
        ("GET", "/connections") => {
            let snap = state.stats.list_connections();
            let payload = serde_json::to_vec(&snap).unwrap();
            write_http_response(&mut stream, "200 OK", Some("application/json"), &payload).await
        }
        ("PUT", "/configs") => match handle_reload_configs(&state, &body) {
            Ok(()) => write_http_response(&mut stream, "204 No Content", None, &[]).await,
            Err(msg) => {
                let err_json = serde_json::to_vec(&serde_json::json!({ "error": msg })).unwrap();
                write_http_response(
                    &mut stream,
                    "400 Bad Request",
                    Some("application/json"),
                    &err_json,
                )
                .await
            }
        },
        ("DELETE", p) if p.starts_with("/connections/") => {
            let id = &p["/connections/".len()..];
            if id.is_empty() || id.contains('/') {
                return write_http_response(
                    &mut stream,
                    "404 Not Found",
                    Some("application/json"),
                    br#"{"error":"connection not found"}"#,
                )
                .await;
            }
            if state.stats.kick_connection(id) {
                write_http_response(&mut stream, "204 No Content", None, &[]).await
            } else {
                write_http_response(
                    &mut stream,
                    "404 Not Found",
                    Some("application/json"),
                    br#"{"error":"connection not found"}"#,
                )
                .await
            }
        }
        _ => {
            write_http_response(
                &mut stream,
                "404 Not Found",
                Some("application/json"),
                br#"{"error":"not found"}"#,
            )
            .await
        }
    }
}

/// Atomic serialized TOML hot reload (K1 + K4 + K6 + K9 + P1-12 + P2-4/8/9):
/// 1. Acquires `reload_lock` to serialize concurrent `PUT /configs`.
/// 2. Rejects arbitrary `path` overrides that differ from the configured `config_path` (P2-4).
/// 3. Rejects ANY change to non-hot-reloadable startup fields with 400 (P2-9).
/// 4. Validates `CredentialStore` (incl. unique names) and `profile_push` (`IssuedAt` + monotonic `ver >= old_ver`, P2-8).
/// 5. Triggers certificate reload with `CertifiedKey::keys_match()` (K6).
/// 6. Atomically swaps `credentials` & `profile_push`, then kicks all removed OR secret-changed users (P1-12)!
fn handle_reload_configs(state: &ControllerState, body: &[u8]) -> Result<(), String> {
    let _reload_guard = state.reload_lock.lock().unwrap();
    let configured_path = state.config_path.lock().unwrap().clone();

    if !body.is_empty() {
        let parsed: ReloadRequestBody = serde_json::from_slice(body)
            .map_err(|e| format!("invalid reload request JSON: {e}"))?;
        if let Some(req_path) = parsed.path {
            // P2-4: Only allow reloading the configured path (prevents arbitrary local file reads)
            let same = match (
                std::fs::canonicalize(&req_path),
                std::fs::canonicalize(&configured_path),
            ) {
                (Ok(a), Ok(b)) => a == b,
                _ => req_path == configured_path,
            };
            if !same {
                return Err(
                    "PUT /configs path override outside configured config path is forbidden".into(),
                );
            }
        }
    }

    let raw = std::fs::read_to_string(&configured_path)
        .map_err(|e| format!("failed to read config {}: {e}", configured_path.display()))?;
    let new_cfg: ServerFileConfig =
        toml::from_str(&raw).map_err(|e| format!("failed to parse TOML config: {e}"))?;

    // P2-9 + P1 #15: Reject changes to ANY non-hot-reloadable field with 400 so mirage-node restarts
    let new_static = StaticServerSettings::from_file_config(&new_cfg);
    if new_static != state.static_settings {
        return Err(
            "non-hot-reloadable server settings changed; restart required".into(),
        );
    }
    // C4 / §4.4: Enforce frozen hard upper bounds on pre-auth budget & UDP fields before applying!
    new_cfg.validate_v1_2_bounds()?;

    let new_creds = CredentialStore::from_config(&new_cfg)?;
    let new_profile = parse_profile_push_payload(&new_cfg)?;

    // P2-8: Enforce monotonic ProfileVer (`new_ver >= max_seen_profile_ver`) across reloads,
    // even if `[profile_push]` was temporarily disabled (`None`) and later re-enabled!
    let active_ver = (**state.profile_push_payload.load())
        .map(|p| profile_push_version(&p))
        .unwrap_or(0);
    let min_allowed_ver = state
        .max_seen_profile_ver
        .load(Ordering::Acquire)
        .max(active_ver);
    if let Some(new_p) = new_profile {
        let new_ver = profile_push_version(&new_p);
        if new_ver < min_allowed_ver {
            return Err(format!(
                "profile_push version rollback rejected ({new_ver} < {min_allowed_ver})"
            ));
        }
    }

    // K6: Reload cert & verify keys_match() BEFORE committing new credentials
    if let Some(resolver) = &state.cert_resolver {
        resolver
            .reload_from_paths(new_cfg.cert_path.clone(), new_cfg.key_path.clone())
            .map_err(|e| format!("certificate reload failed (old certificate retained): {e}"))?;
    }

    let old_creds = state.credentials.load();
    // P1-12: Kick BOTH deleted users AND users whose secret/name changed!
    let revoked_users = old_creds.revoked_user_names(&new_creds);
    let node_udp_revoked = old_creds.node_udp_revoked(&new_creds);
    let udp_revoked_users = old_creds.udp_revoked_user_names(&new_creds);
    let user_count = new_creds.users.len();

    // Atomically commit new credentials, profile_push, shape config, and hot-reloadable pre-auth budget limits
    if let Some(budget) = &state.preauth_budget {
        budget.update_limits(
            new_cfg.early_read_timeout_ms,
            new_cfg.early_max_pending_global,
            new_cfg.preauth_budget_bytes,
            new_cfg.preauth_max_conns,
        )?;
        budget.set_max_conns_per_ip(new_cfg.preauth_max_conns_per_ip)?;
    }
    if let Some(shape_swap) = &state.shape_adv {
        shape_swap.store(Arc::new(new_cfg.shape.clone()));
    }
    state.credentials.store(Arc::new(new_creds));
    state.profile_push_payload.store(Arc::new(new_profile));
    if let Some(new_p) = new_profile {
        state
            .max_seen_profile_ver
            .fetch_max(profile_push_version(&new_p), Ordering::AcqRel);
    }

    let mut kicked = 0usize;
    for revoked in &revoked_users {
        kicked += state.stats.kick_user(revoked);
    }
    // V1.6 P2: Immediately terminate active UDP streams when node or user UDP permission is revoked!
    let mut udp_reset = 0usize;
    if node_udp_revoked {
        udp_reset += state.stats.reset_all_udp();
    } else {
        for uname in &udp_revoked_users {
            udp_reset += state.stats.reset_udp_for_user(uname);
        }
    }

    tracing::info!(
        users = user_count,
        kicked_carriers = kicked,
        udp_streams_reset = udp_reset,
        "reloaded kite-server configuration"
    );
    Ok(())
}
