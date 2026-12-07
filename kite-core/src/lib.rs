//! Kite v1.1 (Wire Version `0x01` & `0x02`) protocol core crate.
//!
//! Preserves 100% backward compatibility with frozen Kite v1.0 (`0x01`) while adding
//! v1.1 (`0x02`) native UDP-over-TCP, 3-RTT Option B auth, low-overhead shaping, and
//! browser TLS/H2 fingerprint alignment.

pub mod credit;
pub mod crypto;
pub mod frame;
pub mod scheduler;
pub mod ssrf;
#[cfg(feature = "tls-btls")]
pub mod tls_btls;
pub mod tls_profile;
pub mod transport;
pub mod udp;
pub mod validator;

/// Frozen wire protocol version byte for Kite v1.0 (pure TCP).
pub const PROTOCOL_VERSION: u8 = 0x01;

/// Frozen wire protocol version byte for Kite v1.1 (TCP + native UDP + 3-RTT Option B auth).
pub const PROTOCOL_VERSION_V1_1: u8 = 0x02;

/// Neutral HTTP/2 bootstrap session endpoint (GET-only KEM auth).
pub const PATH_SYNC_SESSION: &str = "/v1/sync/session";

/// Neutral HTTP/2 bidirectional data channel endpoint (POST full-duplex).
pub const PATH_SYNC_CHANNEL: &str = "/v1/sync/channel";

/// RFC 8446 §7.5 TLS 1.3 Exporter label (context = None / empty string).
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-KITE1-BIND";

/// Domain-separated KDF and MAC info prefixes.
pub const INFO_LOC_KEY: &[u8] = b"kite1-loc-key";
pub const INFO_LOC_NONCE: &[u8] = b"kite1-loc-nonce";
pub const INFO_AUTH_KEY: &[u8] = b"kite1-auth-key";
pub const INFO_SRV_MAC: &[u8] = b"kite1-srv-mac";
pub const PREFIX_SRV_ACK: &[u8] = b"kite1-srv-ack";
pub const PREFIX_PROFILE_V1: &[u8] = b"kite1-profile-v1";

/// Frozen H2 flow control & framing constants (matched identically with Group A `hyper 1.x`).
pub const H2_INITIAL_STREAM_WINDOW: u32 = 4_194_304; // 4 MiB
pub const H2_INITIAL_CONN_WINDOW: u32 = 8_388_608; // 8 MiB (WINDOW_UPDATE = 8,323,073)
/// High-BDP v1.1 H2 flow control windows (8 MiB stream / 16 MiB conn).
pub const H2_V1_1_INITIAL_STREAM_WINDOW: u32 = 8_388_608; // 8 MiB
pub const H2_V1_1_INITIAL_CONN_WINDOW: u32 = 16_777_216; // 16 MiB
pub const H2_MAX_FRAME_SIZE: u32 = 16_384;
pub const H2_MAX_HEADER_LIST_SIZE: u32 = 8_192;
pub const H2_MAX_CONCURRENT_STREAMS: u32 = 100;

/// Exact State B H2 DATA payload size (16,375 + 9B H2 frame header = 16,384B).
pub const STATE_B_H2_DATA_PAYLOAD: usize = 16_375;

/// Fixed AuthToken dimensions (`P = 0`).
pub const RAW_TOKEN_LEN: usize = 92;
pub const AUTH_TOKEN_B64_LEN: usize = 123;
pub const SESSION_TOKEN_RAW_LEN: usize = 32;
pub const SESSION_TOKEN_B64_LEN: usize = 43;
pub const AUTH_RESPONSE_JSON_LEN: usize = 121;
pub const TIMESTAMP_WINDOW_SECS: u64 = 120;

/// High-watermark thresholds on cgroup `memory.current` (bytes).
pub const HIGH_WATERMARK_ENTER_BYTES: u64 = 550 * 1024 * 1024;
pub const HIGH_WATERMARK_EXIT_BYTES: u64 = 480 * 1024 * 1024;

/// Zero-progress stall timeout when any control frame is queued (ms).
pub const CONTROL_ZERO_PROGRESS_TIMEOUT_MS: u64 = 10_000;

/// Default server outbound TCP connect timeout (`T_connect_max`, ms).
pub const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 10_000;
