//! Kite v1.2 (Wire Version `0x01` & `0x03`) protocol core crate.
//!
//! Preserves 100% backward compatibility with frozen Kite v1.0 (`0x01`) while implementing
//! Kite v1.2 (`0x03`) true 3-RTT EarlyEnvelope, native UDP-over-TCP, low-overhead shaping,
//! high-BDP credit/H2 flow control, and browser TLS/H2 fingerprint alignment.

pub mod credit;
pub mod crypto;
pub mod frame;
pub mod scheduler;
pub mod shape_adv;
pub mod ssrf;
#[cfg(feature = "tls-btls")]
pub mod tls_btls;
pub mod tls_profile;
pub mod transport;
pub mod udp;
pub mod validator;

/// Frozen wire protocol version byte for Kite v1.0 (pure TCP, 2-step GET+POST).
pub const PROTOCOL_VERSION: u8 = 0x01;

/// Unreleased v1.1 protocol version byte (explicitly rejected by v1.2 servers per D4).
pub const PROTOCOL_VERSION_V1_1: u8 = 0x02;

/// Frozen wire protocol version byte for Kite v1.2 (true 3-RTT EarlyEnvelope POST + TCP + native UDP).
pub const PROTOCOL_VERSION_V1_2: u8 = 0x03;

/// Neutral HTTP/2 bootstrap session endpoint (GET-only KEM auth, Version 0x01 only).
pub const PATH_SYNC_SESSION: &str = "/v1/sync/session";

/// Neutral HTTP/2 bidirectional data channel endpoint (POST full-duplex: 43B SessionToken for 0x01, 123B AuthToken+EarlyEnvelope for 0x03).
pub const PATH_SYNC_CHANNEL: &str = "/v1/sync/channel";

/// RFC 8446 §7.5 TLS 1.3 Exporter label (context = None / empty string).
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-KITE1-BIND";

/// Domain-separated KDF and MAC info prefixes.
pub const INFO_LOC_KEY: &[u8] = b"kite1-loc-key";
pub const INFO_LOC_NONCE: &[u8] = b"kite1-loc-nonce";
pub const INFO_AUTH_KEY: &[u8] = b"kite1-auth-key";
pub const INFO_SRV_MAC: &[u8] = b"kite1-srv-mac";
pub const INFO_EARLY_KEY: &[u8] = b"kite1-early-key";
pub const INFO_EARLY_NONCE: &[u8] = b"kite1-early-nonce";
pub const INFO_EARLY_ACK: &[u8] = b"kite1-early-ack";
pub const PREFIX_SRV_ACK: &[u8] = b"kite1-srv-ack";
pub const PREFIX_PROFILE_V1: &[u8] = b"kite1-profile-v1";

/// Kite v1.2 (`0x03`) EarlyEnvelope wire length bounds (hard non-overridable constants, §2.2).
pub const EARLY_PLAINTEXT_MIN: usize = 12;
pub const EARLY_PLAINTEXT_MAX: usize = 16_357;
pub const EARLY_LEN_MIN: usize = 28;
pub const EARLY_LEN_MAX: usize = 16_373;
pub const EARLY_ENVELOPE_MIN: usize = 30;
pub const EARLY_ENVELOPE_MAX: usize = 16_375;

/// Kite v1.2 (`0x03`) server pre-auth resource budgets & hard upper bounds (§4.1 / C4).
pub const EARLY_READ_TIMEOUT_DEFAULT_MS: u64 = 3_000;
pub const EARLY_READ_TIMEOUT_HARD_MAX_MS: u64 = 5_000;
pub const EARLY_MAX_PENDING_GLOBAL_DEFAULT: usize = 256;
pub const EARLY_MAX_PENDING_GLOBAL_HARD_MAX: usize = 1_024;
pub const PREAUTH_BUDGET_BYTES_DEFAULT: usize = 64 * 1024 * 1024;
pub const PREAUTH_BUDGET_BYTES_HARD_MAX: usize = 256 * 1024 * 1024;
pub const PREAUTH_MAX_CONNS_DEFAULT: usize = 4_096;
pub const PREAUTH_MAX_CONNS_HARD_MAX: usize = 16_384;

/// Frozen H2 flow control & framing constants (matched identically with Group A `hyper 1.x`).
pub const H2_INITIAL_STREAM_WINDOW: u32 = 4_194_304; // 4 MiB
pub const H2_INITIAL_CONN_WINDOW: u32 = 8_388_608; // 8 MiB (WINDOW_UPDATE = 8,323,073)
/// High-BDP v1.1 H2 flow control windows (8 MiB stream / 16 MiB conn).
pub const H2_V1_1_INITIAL_STREAM_WINDOW: u32 = 8_388_608; // 8 MiB
pub const H2_V1_1_INITIAL_CONN_WINDOW: u32 = 16_777_216; // 16 MiB
/// High-BDP v1.2 H2 flow control windows (48 MiB stream / 64 MiB conn since v1.8.1).
///
/// Kite carries one H2 stream per carrier, so the H2 stream window must stay above the
/// largest per-connection Kite credit (32 MiB lone stream, or 2 x 16 MiB shared) plus
/// framing overhead. Real buffering is bounded by Kite credit and `ΣG`, not by H2.
pub const H2_V1_2_INITIAL_STREAM_WINDOW: u32 = 48 * 1024 * 1024; // 48 MiB
pub const H2_V1_2_INITIAL_CONN_WINDOW: u32 = 64 * 1024 * 1024; // 64 MiB
pub const H2_MAX_FRAME_SIZE: u32 = 16_384;
pub const H2_MAX_HEADER_LIST_SIZE: u32 = 8_192;
/// Aligned with nginx / Cloudflare default (`128`, Kite v1.4 D9 residual).
pub const H2_MAX_CONCURRENT_STREAMS: u32 = 128;

/// Exact State B H2 DATA payload size (16,375 + 9B H2 frame header = 16,384B).
pub const STATE_B_H2_DATA_PAYLOAD: usize = 16_375;

/// Fixed AuthToken dimensions (`P = 0`) and v1.4 variable-length Cookie credential bounds (`U[123, 160]`).
pub const RAW_TOKEN_LEN: usize = 92;
pub const AUTH_TOKEN_B64_LEN: usize = 123;
pub const AUTH_COOKIE_NAME: &str = "__k";
pub const AUTH_COOKIE_MIN_LEN: usize = AUTH_TOKEN_B64_LEN;
pub const AUTH_COOKIE_MAX_LEN: usize = 160;
pub const SESSION_TOKEN_RAW_LEN: usize = 32;
pub const SESSION_TOKEN_B64_LEN: usize = 43;
pub const AUTH_RESPONSE_JSON_LEN: usize = 121;
pub const TIMESTAMP_WINDOW_SECS: u64 = 120;

/// Format a browser-like `Cookie` header carrying the 123-char `0x03` `AuthToken` inside `__k`
/// padded with `U[0, 37]` random Base64URL suffix characters (total `__k` length `U[123, 160]`)
/// alongside realistic decoy analytics cookies (Kite v1.4 D5).
pub fn format_auth_cookie_header<R: rand::Rng + ?Sized>(token_123: &str, rng: &mut R) -> String {
    const B64URL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let pad_len = rng.gen_range(0..=(AUTH_COOKIE_MAX_LEN - AUTH_COOKIE_MIN_LEN));
    let mut k_val = String::with_capacity(token_123.len() + pad_len);
    k_val.push_str(token_123);
    for _ in 0..pad_len {
        let idx = rng.gen_range(0..B64URL.len());
        k_val.push(B64URL[idx] as char);
    }
    let ga_a: u32 = rng.gen_range(100_000_000..=999_999_999);
    let ga_b: u32 = rng.gen_range(1_700_000_000..=1_799_999_999);
    let gid_len = rng.gen_range(12..=20);
    let mut gid = String::with_capacity(gid_len);
    for _ in 0..gid_len {
        let idx = rng.gen_range(0..B64URL.len());
        gid.push(B64URL[idx] as char);
    }
    if rng.gen_bool(0.5) {
        format!("_ga=GA1.1.{ga_a}.{ga_b}; {AUTH_COOKIE_NAME}={k_val}; _gid={gid}")
    } else {
        format!("_gid={gid}; _ga=GA1.1.{ga_a}.{ga_b}; {AUTH_COOKIE_NAME}={k_val}")
    }
}

/// Extract the 123-char `AuthToken` prefix from a `Cookie` header carrying `__k=<123..=160 B64URL>`.
/// Tolerates arbitrary cookie order and surrounding cookies; returns `None` if `__k` is missing,
/// out of `[123, 160]`, or contains any non-Base64URL character (Stage 3 pre-check, non-counting).
pub fn extract_auth_cookie_token(cookie_header: &str) -> Option<&str> {
    for part in cookie_header.split(';') {
        let trimmed = part.trim();
        let Some((name, val)) = trimmed.split_once('=') else {
            continue;
        };
        if name.trim() != AUTH_COOKIE_NAME {
            continue;
        }
        let val = val.trim();
        if !(AUTH_COOKIE_MIN_LEN..=AUTH_COOKIE_MAX_LEN).contains(&val.len()) {
            return None;
        }
        let all_b64url = val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !all_b64url {
            return None;
        }
        return Some(&val[..AUTH_TOKEN_B64_LEN]);
    }
    None
}

/// High-watermark thresholds on cgroup `memory.current` (bytes).
pub const HIGH_WATERMARK_ENTER_BYTES: u64 = 550 * 1024 * 1024;
pub const HIGH_WATERMARK_EXIT_BYTES: u64 = 480 * 1024 * 1024;

/// Zero-progress stall timeout when any control frame is queued (ms).
pub const CONTROL_ZERO_PROGRESS_TIMEOUT_MS: u64 = 10_000;

/// Default server outbound TCP connect timeout (`T_connect_max`, ms).
pub const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 10_000;
