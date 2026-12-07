//! Local loopback-only HTTP/1.1 control plane for Mirage integration (K5, K1–K6, K9).
//!
//! Security & isolation invariants:
//! - Runs on a completely separate `TcpListener` (NEVER mounted on the public 443 Cover/H2 router).
//! - Refuses to bind/start if the configured address is NOT loopback (`!addr.ip().is_loopback()`).
//! - Authenticates every request via `Authorization: Bearer <secret>` using constant-time equality
//!   (`subtle::ConstantTimeEq`).
//! - NEVER logs the secret, private keys, or raw `Authorization` header.
//!
//! Endpoints (aligned with `mirage-rs`):
//! - `GET /version`
//! - `PUT /configs`
//! - `GET /user-stats`
//! - `GET /connections`
//! - `DELETE /connections/{id}`

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use kite_core::frame::PROFILE_PUSH_PAYLOAD_LEN;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::cert_reload::ReloadableCertResolver;
use crate::config::{CredentialStore, ServerFileConfig, parse_profile_push_payload};
use crate::stats::StatsAndRegistry;

const MAX_CONTROLLER_HEADERS: usize = 64;
const MAX_CONTROLLER_BODY_BYTES: usize = 1024 * 1024; // 1 MiB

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
    pub listen_addr: String,
    pub credentials: Arc<ArcSwap<CredentialStore>>,
    pub profile_push_payload: Arc<ArcSwap<Option<[u8; PROFILE_PUSH_PAYLOAD_LEN]>>>,
    pub cert_resolver: Option<Arc<ReloadableCertResolver>>,
    pub stats: Arc<StatsAndRegistry>,
}

#[derive(Debug, Serialize, Deserialize)]
struct VersionResponse {
    version: &'static str,
    protocol: &'static str,
    wire_version: u8,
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

/// Constant-time check of `Authorization: Bearer <secret>`.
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
    let a = token.as_bytes();
    let b = expected_secret.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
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
    let mut req_line = String::new();
    let n = reader.read_line(&mut req_line).await?;
    if n == 0 {
        return Ok(());
    }

    let parts: Vec<&str> = req_line.trim_end_matches(['\r', '\n']).split_whitespace().collect();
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

    for _ in 0..MAX_CONTROLLER_HEADERS {
        let mut line = String::new();
        let read_n = reader.read_line(&mut line).await?;
        if read_n == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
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
        reader.read_exact(&mut body).await?;
    }

    let mut stream = reader.into_inner();

    // Constant-time Bearer auth check (never log Authorization or secret!)
    if !verify_bearer_constant_time(auth_header.as_deref(), &state.secret.0) {
        return write_http_response(
            &mut stream,
            "401 Unauthorized",
            Some("application/json"),
            br#"{"error":"unauthorized"}"#,
        )
        .await;
    }

    match (method.as_str(), path.as_str()) {
        ("GET", "/version") => {
            let payload = serde_json::to_vec(&VersionResponse {
                version: env!("CARGO_PKG_VERSION"),
                protocol: "kite",
                wire_version: kite_core::PROTOCOL_VERSION,
            })
            .unwrap();
            write_http_response(&mut stream, "200 OK", Some("application/json"), &payload).await
        }
        ("GET", "/user-stats") => {
            let snap = state.stats.snapshot_and_reset_user_stats();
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

/// Atomic TOML hot reload (K1 + K4 + K6 + K9):
/// 1. Reads TOML from optional `{"path": ...}` or configured `config_path`.
/// 2. Rejects `listen_addr` changes with 400 (requires node restart).
/// 3. Validates `CredentialStore` and optional `profile_push` payload.
/// 4. Triggers certificate reload with `CertifiedKey::keys_match()` check (K6).
///    On ANY error above, returns `Err` and preserves old config & old certificate untouched!
/// 5. Atomically swaps `credentials` & `profile_push_payload`, then kicks carriers of removed users (K4).
fn handle_reload_configs(state: &ControllerState, body: &[u8]) -> Result<(), String> {
    let target_path = if !body.is_empty() {
        let parsed: ReloadRequestBody = serde_json::from_slice(body)
            .map_err(|e| format!("invalid reload request JSON: {e}"))?;
        parsed
            .path
            .unwrap_or_else(|| state.config_path.lock().unwrap().clone())
    } else {
        state.config_path.lock().unwrap().clone()
    };

    let raw = std::fs::read_to_string(&target_path)
        .map_err(|e| format!("failed to read config {}: {e}", target_path.display()))?;
    let new_cfg: ServerFileConfig =
        toml::from_str(&raw).map_err(|e| format!("failed to parse TOML config: {e}"))?;

    // K1: listen_addr changes cannot be hot-reloaded -> return 400 so mirage-node restarts
    if new_cfg.listen_addr != state.listen_addr {
        return Err(format!(
            "listen_addr change ({} -> {}) is not supported via hot reload; restart required",
            state.listen_addr, new_cfg.listen_addr
        ));
    }

    let new_creds = CredentialStore::from_config(&new_cfg)?;
    let new_profile = parse_profile_push_payload(&new_cfg)?;

    // K6: Reload cert & verify keys_match() BEFORE committing new credentials
    if let Some(resolver) = &state.cert_resolver {
        resolver
            .reload_from_paths(new_cfg.cert_path.clone(), new_cfg.key_path.clone())
            .map_err(|e| format!("certificate reload failed (old certificate retained): {e}"))?;
    }

    let old_creds = state.credentials.load();
    let old_names = old_creds.user_names();
    let new_names = new_creds.user_names();

    // Atomically commit new credentials and profile_push
    state.credentials.store(Arc::new(new_creds));
    state.profile_push_payload.store(Arc::new(new_profile));
    *state.config_path.lock().unwrap() = target_path;

    // K4: Automatically kick active carriers belonging to removed users
    let mut kicked = 0usize;
    for removed in old_names.difference(&new_names) {
        kicked += state.stats.kick_user(removed);
    }

    tracing::info!(
        users = new_names.len(),
        kicked_carriers = kicked,
        "reloaded kite-server configuration"
    );
    Ok(())
}
