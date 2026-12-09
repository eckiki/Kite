//! Cryptographic primitives, X25519 KEM two-step auth, `server_mac`,
//! 121-byte canonical `200 OK` JSON, Pure Ed25519 `PROFILE_PUSH`, and TLS 1.3 Exporter.

use crate::{
    AUTH_RESPONSE_JSON_LEN, AUTH_TOKEN_B64_LEN, EARLY_ENVELOPE_MAX, EARLY_ENVELOPE_MIN,
    EARLY_LEN_MAX, EARLY_LEN_MIN, EARLY_PLAINTEXT_MAX, EARLY_PLAINTEXT_MIN, INFO_AUTH_KEY,
    INFO_EARLY_ACK, INFO_EARLY_KEY, INFO_EARLY_NONCE, INFO_LOC_KEY, INFO_LOC_NONCE, INFO_SRV_MAC,
    PREFIX_PROFILE_V1, PREFIX_SRV_ACK, PROTOCOL_VERSION, PROTOCOL_VERSION_V1_2, RAW_TOKEN_LEN,
    SESSION_TOKEN_B64_LEN, SESSION_TOKEN_RAW_LEN, TIMESTAMP_WINDOW_SECS,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("invalid base64url encoding")]
    InvalidBase64,
    #[error("invalid length")]
    InvalidLength,
    #[error("x25519 low-order or all-zero shared secret rejected")]
    LowOrderPoint,
    #[error("aead authentication failed")]
    AeadFailed,
    #[error("unknown key epoch")]
    UnknownKeyEpoch,
    #[error("unknown user")]
    UnknownUser,
    #[error("unsupported protocol version: 0x{0:02x}")]
    UnsupportedVersion(u8),
    #[error("non-zero auth flags: 0x{0:02x}")]
    NonZeroFlags(u8),
    #[error("non-zero pad len (P=0 required): {0}")]
    InvalidPadLen(u8),
    #[error("timestamp outside Â±120s window")]
    TimestampOutOfWindow,
    #[error("invalid server_mac")]
    InvalidServerMac,
    #[error("invalid canonical 200 OK JSON")]
    InvalidAuthResponseJson,
    #[error("ed25519 signature verification failed")]
    InvalidSignature,
    #[error("invalid authority")]
    InvalidAuthority,
}

/// Zeroizing 32-byte key wrapper.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes32(pub [u8; 32]);

impl std::fmt::Debug for SecretBytes32 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretBytes32(<redacted>)")
    }
}

/// Zeroizing 43-byte ASCII Base64URL session token wrapper.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SessionToken(pub [u8; SESSION_TOKEN_B64_LEN]);

impl std::fmt::Debug for SessionToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionToken(<redacted>)")
    }
}

impl SessionToken {
    /// Generate a fresh 32-byte CSPRNG session token encoded as 43-char Base64URL.
    pub fn generate() -> Self {
        let mut raw = [0u8; SESSION_TOKEN_RAW_LEN];
        OsRng.fill_bytes(&mut raw);
        let tok = Self::from_raw_32(&raw);
        raw.zeroize();
        tok
    }

    pub fn from_raw_32(raw: &[u8; SESSION_TOKEN_RAW_LEN]) -> Self {
        let encoded = URL_SAFE_NO_PAD.encode(raw);
        let mut out = [0u8; SESSION_TOKEN_B64_LEN];
        out.copy_from_slice(encoded.as_bytes());
        Self(out)
    }

    pub fn from_ascii_43(s: &str) -> Result<Self, CryptoError> {
        if s.len() != SESSION_TOKEN_B64_LEN {
            return Err(CryptoError::InvalidLength);
        }
        let decoded = decode_strict_b64url(s)?;
        if decoded.len() != SESSION_TOKEN_RAW_LEN {
            return Err(CryptoError::InvalidLength);
        }
        let mut out = [0u8; SESSION_TOKEN_B64_LEN];
        out.copy_from_slice(s.as_bytes());
        Ok(Self(out))
    }

    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).expect("base64url is always valid ascii")
    }

    pub fn ct_eq_bytes(&self, other: &[u8]) -> bool {
        if other.len() != SESSION_TOKEN_B64_LEN {
            return false;
        }
        bool::from(self.0.ct_eq(other))
    }
}

/// Strict canonical Base64URL decoder (no `=`, no whitespace, no non-zero trailing pad bits).
pub fn decode_strict_b64url(input: &str) -> Result<Vec<u8>, CryptoError> {
    if !input
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(CryptoError::InvalidBase64);
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(input.as_bytes())
        .map_err(|_| CryptoError::InvalidBase64)?;
    // Re-encode check enforces canonical trailing zero bits.
    if URL_SAFE_NO_PAD.encode(&decoded) != input {
        return Err(CryptoError::InvalidBase64);
    }
    Ok(decoded)
}

/// RFC 5869 `HKDF-Extract(salt, IKM)` using SHA-256.
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(salt).expect("HMAC accepts any key length");
    mac.update(ikm);
    let res = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&res);
    out
}

/// RFC 5869 `HKDF-Expand(PRK, info, L)` using SHA-256 (`L <= 255 * 32`).
pub fn hkdf_expand(prk: &[u8; 32], info: &[u8], len: usize) -> Vec<u8> {
    assert!(len <= 255 * 32, "HKDF-Expand output length exceeds 255*32");
    let mut out = Vec::with_capacity(len);
    let mut t: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while out.len() < len {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(prk).expect("HMAC accepts any key length");
        mac.update(&t);
        mac.update(info);
        mac.update(&[counter]);
        t = mac.finalize().into_bytes().to_vec();
        let take = (len - out.len()).min(t.len());
        out.extend_from_slice(&t[..take]);
        if out.len() < len {
            counter = counter.checked_add(1).expect("HKDF output length overflow");
        }
    }
    t.zeroize();
    out
}

/// RFC 8446 Â§7.1 `HKDF-Expand-Label` with SHA-256.
pub fn hkdf_expand_label_sha256(secret: &[u8; 32], label: &[u8], context: &[u8], len: usize) -> Vec<u8> {
    let mut full_label = Vec::with_capacity(6 + label.len());
    full_label.extend_from_slice(b"tls13 ");
    full_label.extend_from_slice(label);

    let mut hkdf_label = Vec::with_capacity(2 + 1 + full_label.len() + 1 + context.len());
    hkdf_label.extend_from_slice(&(len as u16).to_be_bytes());
    hkdf_label.push(full_label.len() as u8);
    hkdf_label.extend_from_slice(&full_label);
    hkdf_label.push(context.len() as u8);
    hkdf_label.extend_from_slice(context);
    hkdf_expand(secret, &hkdf_label, len)
}

/// RFC 8446 Â§7.5 `TLS-Exporter(label, context, key_length)` using SHA-256.
pub fn tls13_exporter_sha256(
    exporter_master_secret: &[u8; 32],
    label: &[u8],
    context: &[u8],
) -> [u8; 32] {
    let empty_hash = Sha256::digest(b"");
    let derived_vec = hkdf_expand_label_sha256(exporter_master_secret, label, &empty_hash, 32);
    let mut derived = [0u8; 32];
    derived.copy_from_slice(&derived_vec);
    let ctx_hash = Sha256::digest(context);
    let out_vec = hkdf_expand_label_sha256(&derived, b"exporter", &ctx_hash, 32);
    let mut out = [0u8; 32];
    out.copy_from_slice(&out_vec);
    derived.zeroize();
    out
}

/// Normalize HTTP/2 `:authority`: ASCII lowercase, preserve IPv6 brackets, strip default `:443`.
/// Rejects empty hosts, control characters, whitespace, and malformed `":443"` / `"[]"`.
pub fn normalize_authority(raw: &str) -> Result<String, CryptoError> {
    if raw.is_empty()
        || !raw.is_ascii()
        || raw.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(CryptoError::InvalidAuthority);
    }
    let lower = raw.to_ascii_lowercase();
    if let Some(stripped) = lower.strip_suffix(":443") {
        if stripped.is_empty() {
            return Err(CryptoError::InvalidAuthority);
        }
        // Ensure we don't strip inside an unbracketed IPv6 literal.
        if stripped.starts_with('[') {
            if stripped.ends_with(']') && stripped.len() > 2 {
                return Ok(stripped.to_string());
            }
            return Err(CryptoError::InvalidAuthority);
        }
        if !stripped.contains(':') {
            return Ok(stripped.to_string());
        }
        return Err(CryptoError::InvalidAuthority);
    }
    if lower.starts_with('[') {
        if lower == "[]" || lower.starts_with("[]:") {
            return Err(CryptoError::InvalidAuthority);
        }
    } else if lower.starts_with(':') {
        return Err(CryptoError::InvalidAuthority);
    }
    Ok(lower)
}

/// Canonical length-prefixed binary `AAD_common` (75 bytes for standard paths).
pub fn build_aad_common(
    method: &str,
    authority_norm: &str,
    path_raw: &str,
    tls_binding: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        2 + method.len() + 2 + authority_norm.len() + 2 + path_raw.len() + 2 + 32,
    );
    out.extend_from_slice(&(method.len() as u16).to_be_bytes());
    out.extend_from_slice(method.as_bytes());
    out.extend_from_slice(&(authority_norm.len() as u16).to_be_bytes());
    out.extend_from_slice(authority_norm.as_bytes());
    out.extend_from_slice(&(path_raw.len() as u16).to_be_bytes());
    out.extend_from_slice(path_raw.as_bytes());
    out.extend_from_slice(&32u16.to_be_bytes());
    out.extend_from_slice(tls_binding);
    out
}

/// Explicit constant-time X25519 scalar multiplication rejecting all-zero shared secrets (RFC 7748 Â§6.1).
pub fn x25519_checked(priv_bytes: &[u8; 32], peer_pub_bytes: &[u8; 32]) -> Result<SecretBytes32, CryptoError> {
    let secret = X25519StaticSecret::from(*priv_bytes);
    let peer_pub = X25519PublicKey::from(*peer_pub_bytes);
    let shared = secret.diffie_hellman(&peer_pub);
    let ss = shared.to_bytes();
    let zero = [0u8; 32];
    if bool::from(ss.ct_eq(&zero)) {
        return Err(CryptoError::LowOrderPoint);
    }
    Ok(SecretBytes32(ss))
}

/// Derive public key from 32-byte X25519 static secret.
pub fn x25519_public_from_secret(priv_bytes: &[u8; 32]) -> [u8; 32] {
    let secret = X25519StaticSecret::from(*priv_bytes);
    X25519PublicKey::from(&secret).to_bytes()
}

/// Output of client-side auth sealing (keeps `K_srv` for verifying `server_mac`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SealedAuth {
    #[zeroize(skip)]
    pub raw_token: [u8; RAW_TOKEN_LEN],
    #[zeroize(skip)]
    pub auth_token_123: String,
    pub k_srv: SecretBytes32,
    #[zeroize(skip)]
    pub aad_common: Vec<u8>,
}

/// Deterministic two-step X25519 KEM + User AEAD sealing for Kite v1.0 (`GET`, `Version = 0x01`).
#[allow(clippy::too_many_arguments)]
pub fn seal_auth_token_deterministic(
    key_epoch: u8,
    server_static_pub: &[u8; 32],
    ek_priv_bytes: &[u8; 32],
    user_id: &[u8; 8],
    user_secret: &[u8; 32],
    nonce_auth: &[u8; 12],
    timestamp: u32,
    authority_norm: &str,
    path_raw: &str,
    tls_binding: &[u8; 32],
) -> Result<SealedAuth, CryptoError> {
    seal_auth_token_deterministic_with_options(
        key_epoch,
        server_static_pub,
        ek_priv_bytes,
        user_id,
        user_secret,
        nonce_auth,
        timestamp,
        "GET",
        authority_norm,
        path_raw,
        tls_binding,
        PROTOCOL_VERSION,
    )
}

/// Deterministic X25519 KEM + User AEAD sealing supporting both `Version = 0x01` and `0x02`
/// and both `"GET"` (`/v1/sync/session`) and `"POST"` (`/v1/sync/channel`, Option B 3-RTT).
#[allow(clippy::too_many_arguments)]
pub fn seal_auth_token_deterministic_with_options(
    key_epoch: u8,
    server_static_pub: &[u8; 32],
    ek_priv_bytes: &[u8; 32],
    user_id: &[u8; 8],
    user_secret: &[u8; 32],
    nonce_auth: &[u8; 12],
    timestamp: u32,
    method: &str,
    authority_norm: &str,
    path_raw: &str,
    tls_binding: &[u8; 32],
    protocol_version: u8,
) -> Result<SealedAuth, CryptoError> {
    if protocol_version != PROTOCOL_VERSION && protocol_version != PROTOCOL_VERSION_V1_2 {
        return Err(CryptoError::UnsupportedVersion(protocol_version));
    }
    let ek_pub = x25519_public_from_secret(ek_priv_bytes);
    let kem_ss = x25519_checked(ek_priv_bytes, server_static_pub)?;
    let aad_common = build_aad_common(method, authority_norm, path_raw, tls_binding);

    // Step 1: KEM User Locator (Zeroizing guards guarantee cleanup on early `?` return)
    let mut salt_loc = Vec::with_capacity(64);
    salt_loc.extend_from_slice(tls_binding);
    salt_loc.extend_from_slice(&ek_pub);
    let prk_loc = Zeroizing::new(hkdf_extract(&salt_loc, &kem_ss.0));

    let mut info_loc_key = Vec::with_capacity(INFO_LOC_KEY.len() + 1);
    info_loc_key.extend_from_slice(INFO_LOC_KEY);
    info_loc_key.push(key_epoch);
    let k_loc_v = Zeroizing::new(hkdf_expand(&prk_loc, &info_loc_key, 32));

    let mut info_loc_nonce = Vec::with_capacity(INFO_LOC_NONCE.len() + 1);
    info_loc_nonce.extend_from_slice(INFO_LOC_NONCE);
    info_loc_nonce.push(key_epoch);
    let nonce_loc_v = Zeroizing::new(hkdf_expand(&prk_loc, &info_loc_nonce, 12));

    let mut aad_loc = Vec::with_capacity(aad_common.len() + 1);
    aad_loc.extend_from_slice(&aad_common);
    aad_loc.push(key_epoch);

    let cipher_loc = ChaCha20Poly1305::new(Key::from_slice(&k_loc_v));
    let enc_user_id = cipher_loc
        .encrypt(
            Nonce::from_slice(&nonce_loc_v),
            Payload {
                msg: user_id,
                aad: &aad_loc,
            },
        )
        .map_err(|_| CryptoError::AeadFailed)?;

    // Step 2: User Auth Envelope + independent K_srv
    let mut salt_auth = Vec::with_capacity(72);
    salt_auth.extend_from_slice(tls_binding);
    salt_auth.extend_from_slice(&ek_pub);
    salt_auth.extend_from_slice(user_id);
    let prk_auth = Zeroizing::new(hkdf_extract(&salt_auth, user_secret));

    let mut info_auth_key = Vec::with_capacity(INFO_AUTH_KEY.len() + 1);
    info_auth_key.extend_from_slice(INFO_AUTH_KEY);
    info_auth_key.push(key_epoch);
    let k_auth_v = Zeroizing::new(hkdf_expand(&prk_auth, &info_auth_key, 32));

    let mut info_srv_mac = Vec::with_capacity(INFO_SRV_MAC.len() + 1);
    info_srv_mac.extend_from_slice(INFO_SRV_MAC);
    info_srv_mac.push(key_epoch);
    let k_srv_v = Zeroizing::new(hkdf_expand(&prk_auth, &info_srv_mac, 32));
    let mut k_srv = Zeroizing::new([0u8; 32]);
    k_srv.copy_from_slice(&k_srv_v);

    let mut plaintext = [0u8; 7];
    plaintext[0] = protocol_version;
    plaintext[1] = 0x00;
    plaintext[2..6].copy_from_slice(&timestamp.to_be_bytes());
    plaintext[6] = 0x00; // P = 0

    let mut aad_auth = Vec::with_capacity(aad_common.len() + 1 + enc_user_id.len());
    aad_auth.extend_from_slice(&aad_common);
    aad_auth.push(key_epoch);
    aad_auth.extend_from_slice(&enc_user_id);

    let cipher_auth = ChaCha20Poly1305::new(Key::from_slice(&k_auth_v));
    let auth_body = cipher_auth
        .encrypt(
            Nonce::from_slice(nonce_auth),
            Payload {
                msg: &plaintext,
                aad: &aad_auth,
            },
        )
        .map_err(|_| CryptoError::AeadFailed)?;

    let mut raw_token = [0u8; RAW_TOKEN_LEN];
    raw_token[0] = key_epoch;
    raw_token[1..33].copy_from_slice(&ek_pub);
    raw_token[33..57].copy_from_slice(&enc_user_id);
    raw_token[57..69].copy_from_slice(nonce_auth);
    raw_token[69..92].copy_from_slice(&auth_body);

    let auth_token_123 = URL_SAFE_NO_PAD.encode(raw_token);
    debug_assert_eq!(auth_token_123.len(), AUTH_TOKEN_B64_LEN);

    Ok(SealedAuth {
        raw_token,
        auth_token_123,
        k_srv: SecretBytes32(*k_srv),
        aad_common,
    })
}

/// Production randomized client-side auth sealing for Kite v1.0 (`GET`, `Version = 0x01`).
#[allow(clippy::too_many_arguments)]
pub fn seal_auth_token(
    key_epoch: u8,
    server_static_pub: &[u8; 32],
    user_id: &[u8; 8],
    user_secret: &[u8; 32],
    timestamp: u32,
    authority_norm: &str,
    path_raw: &str,
    tls_binding: &[u8; 32],
) -> Result<SealedAuth, CryptoError> {
    seal_auth_token_with_options(
        key_epoch,
        server_static_pub,
        user_id,
        user_secret,
        timestamp,
        "GET",
        authority_norm,
        path_raw,
        tls_binding,
        PROTOCOL_VERSION,
    )
}

/// Production randomized client-side auth sealing supporting `Version = 0x01` / `0x02`
/// and `"GET"` / `"POST"` (Option B 3-RTT).
#[allow(clippy::too_many_arguments)]
pub fn seal_auth_token_with_options(
    key_epoch: u8,
    server_static_pub: &[u8; 32],
    user_id: &[u8; 8],
    user_secret: &[u8; 32],
    timestamp: u32,
    method: &str,
    authority_norm: &str,
    path_raw: &str,
    tls_binding: &[u8; 32],
    protocol_version: u8,
) -> Result<SealedAuth, CryptoError> {
    let mut ek_priv = [0u8; 32];
    let mut nonce_auth = [0u8; 12];
    OsRng.fill_bytes(&mut ek_priv);
    OsRng.fill_bytes(&mut nonce_auth);
    let res = seal_auth_token_deterministic_with_options(
        key_epoch,
        server_static_pub,
        &ek_priv,
        user_id,
        user_secret,
        &nonce_auth,
        timestamp,
        method,
        authority_norm,
        path_raw,
        tls_binding,
        protocol_version,
    );
    ek_priv.zeroize();
    res
}

/// Verified server-side auth outcome.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct OpenedAuth {
    #[zeroize(skip)]
    pub version: u8,
    #[zeroize(skip)]
    pub user_id: [u8; 8],
    #[zeroize(skip)]
    pub key_epoch: u8,
    #[zeroize(skip)]
    pub timestamp: u32,
    pub k_srv: SecretBytes32,
    #[zeroize(skip)]
    pub aad_common: Vec<u8>,
}

/// Matched constant-work Step 1 KEM + 2Ã— HKDF-Expand + ChaCha20-Poly1305 AEAD decrypt (`GET`).
pub fn run_matched_dummy_step1_kem(
    raw_92: &[u8],
    authority_norm: &str,
    path_raw: &str,
    tls_binding: &[u8; 32],
) {
    run_matched_dummy_step1_kem_with_method("GET", raw_92, authority_norm, path_raw, tls_binding);
}

/// Matched constant-work Step 1 KEM + 2Ã— HKDF-Expand + ChaCha20-Poly1305 AEAD decrypt for any HTTP method.
pub fn run_matched_dummy_step1_kem_with_method(
    method: &str,
    raw_92: &[u8],
    authority_norm: &str,
    path_raw: &str,
    tls_binding: &[u8; 32],
) {
    if raw_92.len() != RAW_TOKEN_LEN {
        return;
    }
    let key_epoch = raw_92[0];
    let mut ek_pub = [0u8; 32];
    ek_pub.copy_from_slice(&raw_92[1..33]);
    let enc_user_id = &raw_92[33..57];

    let dummy_priv = [0x42u8; 32];
    let Ok(ss) = x25519_checked(&dummy_priv, &ek_pub) else {
        return;
    };

    let aad_common = build_aad_common(method, authority_norm, path_raw, tls_binding);

    let mut salt_loc = Vec::with_capacity(64);
    salt_loc.extend_from_slice(tls_binding);
    salt_loc.extend_from_slice(&ek_pub);
    let prk_loc = Zeroizing::new(hkdf_extract(&salt_loc, &ss.0));

    let mut info_loc_key = Vec::with_capacity(INFO_LOC_KEY.len() + 1);
    info_loc_key.extend_from_slice(INFO_LOC_KEY);
    info_loc_key.push(key_epoch);
    let k_loc_v = Zeroizing::new(hkdf_expand(&prk_loc, &info_loc_key, 32));

    let mut info_loc_nonce = Vec::with_capacity(INFO_LOC_NONCE.len() + 1);
    info_loc_nonce.extend_from_slice(INFO_LOC_NONCE);
    info_loc_nonce.push(key_epoch);
    let nonce_loc_v = Zeroizing::new(hkdf_expand(&prk_loc, &info_loc_nonce, 12));

    let mut aad_loc = Vec::with_capacity(aad_common.len() + 1);
    aad_loc.extend_from_slice(&aad_common);
    aad_loc.push(key_epoch);

    let cipher_loc = ChaCha20Poly1305::new(Key::from_slice(&k_loc_v));
    let res = cipher_loc.decrypt(
        Nonce::from_slice(&nonce_loc_v),
        Payload {
            msg: enc_user_id,
            aad: &aad_loc,
        },
    );
    let _ = std::hint::black_box(res);
}

/// Server-side two-step X25519 KEM + User AEAD verification (`GET`, accepts `0x01` & `0x02`).
/// Caller MUST enforce the 4-stage anti-DoS pipeline before invoking this function.
pub fn open_auth_token<FKey, FUser>(
    token_123: &str,
    authority_norm: &str,
    path_raw: &str,
    tls_binding: &[u8; 32],
    now_unix: u64,
    lookup_server_priv: FKey,
    lookup_user_secret: FUser,
) -> Result<OpenedAuth, CryptoError>
where
    FKey: Fn(u8) -> Option<[u8; 32]>,
    FUser: Fn(&[u8; 8]) -> Option<[u8; 32]>,
{
    open_auth_token_with_method(
        "GET",
        token_123,
        authority_norm,
        path_raw,
        tls_binding,
        now_unix,
        lookup_server_priv,
        lookup_user_secret,
    )
}

/// Server-side X25519 KEM + User AEAD verification supporting `"GET"` (`0x01`/`0x02`)
/// and Option B 3-RTT `"POST"` (`0x02` only).
#[allow(clippy::too_many_arguments)]
pub fn open_auth_token_with_method<FKey, FUser>(
    method: &str,
    token_123: &str,
    authority_norm: &str,
    path_raw: &str,
    tls_binding: &[u8; 32],
    now_unix: u64,
    lookup_server_priv: FKey,
    lookup_user_secret: FUser,
) -> Result<OpenedAuth, CryptoError>
where
    FKey: Fn(u8) -> Option<[u8; 32]>,
    FUser: Fn(&[u8; 8]) -> Option<[u8; 32]>,
{
    if token_123.len() != AUTH_TOKEN_B64_LEN {
        return Err(CryptoError::InvalidLength);
    }
    let raw = decode_strict_b64url(token_123)?;
    if raw.len() != RAW_TOKEN_LEN {
        return Err(CryptoError::InvalidLength);
    }

    let key_epoch = raw[0];
    let mut ek_pub = [0u8; 32];
    ek_pub.copy_from_slice(&raw[1..33]);
    let enc_user_id = &raw[33..57];
    let nonce_auth = &raw[57..69];
    let auth_body = &raw[69..92];

    let mut srv_priv = match lookup_server_priv(key_epoch) {
        Some(k) => k,
        None => {
            // P1-e / F5: Execute the exact same full Step 1 KEM + 2Ã— HKDF-Expand + AEAD work
            // as T7-OFF and known-epoch AEAD failures.
            run_matched_dummy_step1_kem_with_method(
                method,
                &raw,
                authority_norm,
                path_raw,
                tls_binding,
            );
            return Err(CryptoError::UnknownKeyEpoch);
        }
    };
    let kem_ss = x25519_checked(&srv_priv, &ek_pub);
    srv_priv.zeroize();
    let kem_ss = kem_ss?;

    let aad_common = build_aad_common(method, authority_norm, path_raw, tls_binding);

    // Step 1 decrypt (Zeroizing guards guarantee cleanup on early `?` return)
    let mut salt_loc = Vec::with_capacity(64);
    salt_loc.extend_from_slice(tls_binding);
    salt_loc.extend_from_slice(&ek_pub);
    let prk_loc = Zeroizing::new(hkdf_extract(&salt_loc, &kem_ss.0));

    let mut info_loc_key = Vec::with_capacity(INFO_LOC_KEY.len() + 1);
    info_loc_key.extend_from_slice(INFO_LOC_KEY);
    info_loc_key.push(key_epoch);
    let k_loc_v = Zeroizing::new(hkdf_expand(&prk_loc, &info_loc_key, 32));

    let mut info_loc_nonce = Vec::with_capacity(INFO_LOC_NONCE.len() + 1);
    info_loc_nonce.extend_from_slice(INFO_LOC_NONCE);
    info_loc_nonce.push(key_epoch);
    let nonce_loc_v = Zeroizing::new(hkdf_expand(&prk_loc, &info_loc_nonce, 12));

    let mut aad_loc = Vec::with_capacity(aad_common.len() + 1);
    aad_loc.extend_from_slice(&aad_common);
    aad_loc.push(key_epoch);

    let cipher_loc = ChaCha20Poly1305::new(Key::from_slice(&k_loc_v));
    let uid_vec = cipher_loc
        .decrypt(
            Nonce::from_slice(&nonce_loc_v),
            Payload {
                msg: enc_user_id,
                aad: &aad_loc,
            },
        )
        .map_err(|_| CryptoError::AeadFailed)?;

    if uid_vec.len() != 8 {
        return Err(CryptoError::InvalidLength);
    }
    let mut user_id = [0u8; 8];
    user_id.copy_from_slice(&uid_vec);

    // Step 2 decrypt
    let user_secret = Zeroizing::new(lookup_user_secret(&user_id).ok_or(CryptoError::UnknownUser)?);
    let mut salt_auth = Vec::with_capacity(72);
    salt_auth.extend_from_slice(tls_binding);
    salt_auth.extend_from_slice(&ek_pub);
    salt_auth.extend_from_slice(&user_id);
    let prk_auth = Zeroizing::new(hkdf_extract(&salt_auth, &*user_secret));

    let mut info_auth_key = Vec::with_capacity(INFO_AUTH_KEY.len() + 1);
    info_auth_key.extend_from_slice(INFO_AUTH_KEY);
    info_auth_key.push(key_epoch);
    let k_auth_v = Zeroizing::new(hkdf_expand(&prk_auth, &info_auth_key, 32));

    let mut info_srv_mac = Vec::with_capacity(INFO_SRV_MAC.len() + 1);
    info_srv_mac.extend_from_slice(INFO_SRV_MAC);
    info_srv_mac.push(key_epoch);
    let k_srv_v = Zeroizing::new(hkdf_expand(&prk_auth, &info_srv_mac, 32));
    let mut k_srv = Zeroizing::new([0u8; 32]);
    k_srv.copy_from_slice(&k_srv_v);

    let mut aad_auth = Vec::with_capacity(aad_common.len() + 1 + enc_user_id.len());
    aad_auth.extend_from_slice(&aad_common);
    aad_auth.push(key_epoch);
    aad_auth.extend_from_slice(enc_user_id);

    let cipher_auth = ChaCha20Poly1305::new(Key::from_slice(&k_auth_v));
    let pt = Zeroizing::new(
        cipher_auth
            .decrypt(
                Nonce::from_slice(nonce_auth),
                Payload {
                    msg: auth_body,
                    aad: &aad_auth,
                },
            )
            .map_err(|_| CryptoError::AeadFailed)?,
    );

    if pt.len() != 7 {
        return Err(CryptoError::InvalidLength);
    }
    let version = pt[0];
    // D4 Version Matrix: GET accepts ONLY 0x01; POST accepts ONLY 0x03 (0x02 explicitly rejected).
    let version_ok = if method == "POST" {
        version == PROTOCOL_VERSION_V1_2
    } else {
        version == PROTOCOL_VERSION
    };
    if !version_ok {
        return Err(CryptoError::UnsupportedVersion(version));
    }
    if pt[1] != 0x00 {
        return Err(CryptoError::NonZeroFlags(pt[1]));
    }
    if pt[6] != 0x00 {
        return Err(CryptoError::InvalidPadLen(pt[6]));
    }
    let timestamp = u32::from_be_bytes([pt[2], pt[3], pt[4], pt[5]]);
    let diff = (now_unix).abs_diff(timestamp as u64);
    if diff > TIMESTAMP_WINDOW_SECS {
        return Err(CryptoError::TimestampOutOfWindow);
    }

    Ok(OpenedAuth {
        version,
        user_id,
        key_epoch,
        timestamp,
        k_srv: SecretBytes32(*k_srv),
        aad_common,
    })
}

/// Compute 43-char Base64URL `server_mac` using independent `K_srv` for Kite v1.0 (`Version = 0x01`).
pub fn compute_server_mac(
    k_srv: &[u8; 32],
    aad_common: &[u8],
    session_token_43: &str,
) -> ([u8; 32], String) {
    compute_server_mac_for_version(PROTOCOL_VERSION, k_srv, aad_common, session_token_43)
}

/// Compute 43-char Base64URL `server_mac` explicitly binding `negotiated_version` (`0x01` or `0x02`).
pub fn compute_server_mac_for_version(
    version: u8,
    k_srv: &[u8; 32],
    aad_common: &[u8],
    session_token_43: &str,
) -> ([u8; 32], String) {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(k_srv).expect("HMAC accepts any key length");
    mac.update(PREFIX_SRV_ACK);
    mac.update(&[version]);
    mac.update(aad_common);
    mac.update(session_token_43.as_bytes());
    let res = mac.finalize().into_bytes();
    let mut raw = [0u8; 32];
    raw.copy_from_slice(&res);
    let b64 = URL_SAFE_NO_PAD.encode(raw);
    (raw, b64)
}

/// Verify 43-char `server_mac` in constant time for Kite v1.0 (`Version = 0x01`).
pub fn verify_server_mac(
    k_srv: &[u8; 32],
    aad_common: &[u8],
    session_token_43: &str,
    sig_43: &str,
) -> Result<(), CryptoError> {
    verify_server_mac_for_version(PROTOCOL_VERSION, k_srv, aad_common, session_token_43, sig_43)
}

/// Verify 43-char `server_mac` in constant time binding `version` (`0x01` or `0x02`).
pub fn verify_server_mac_for_version(
    version: u8,
    k_srv: &[u8; 32],
    aad_common: &[u8],
    session_token_43: &str,
    sig_43: &str,
) -> Result<(), CryptoError> {
    if sig_43.len() != SESSION_TOKEN_B64_LEN {
        return Err(CryptoError::InvalidServerMac);
    }
    let (_, expected) = compute_server_mac_for_version(version, k_srv, aad_common, session_token_43);
    if bool::from(expected.as_bytes().ct_eq(sig_43.as_bytes())) {
        Ok(())
    } else {
        Err(CryptoError::InvalidServerMac)
    }
}

/// Encode Option B 3-RTT neutral `ETag` response header: `"\"<token_43>.<sig_43>\""`.
pub fn encode_one_step_etag(session_token_43: &str, server_mac_43: &str) -> Result<String, CryptoError> {
    if session_token_43.len() != SESSION_TOKEN_B64_LEN || server_mac_43.len() != SESSION_TOKEN_B64_LEN {
        return Err(CryptoError::InvalidLength);
    }
    Ok(format!("\"{session_token_43}.{server_mac_43}\""))
}

/// Strictly parse Option B 3-RTT `ETag` response header: `"\"<token_43>.<sig_43>\""`.
pub fn decode_one_step_etag(header_val: &str) -> Result<(SessionToken, String), CryptoError> {
    let inner = header_val
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .ok_or(CryptoError::InvalidAuthResponseJson)?;
    if inner.len() != SESSION_TOKEN_B64_LEN + 1 + SESSION_TOKEN_B64_LEN || !inner.is_ascii() {
        return Err(CryptoError::InvalidAuthResponseJson);
    }
    let bytes = inner.as_bytes();
    if bytes[SESSION_TOKEN_B64_LEN] != b'.' {
        return Err(CryptoError::InvalidAuthResponseJson);
    }
    let token_str = &inner[..SESSION_TOKEN_B64_LEN];
    let sig_str = &inner[SESSION_TOKEN_B64_LEN + 1..];
    let token = SessionToken::from_ascii_43(token_str)?;
    let sig_decoded = decode_strict_b64url(sig_str)?;
    if sig_decoded.len() != 32 {
        return Err(CryptoError::InvalidAuthResponseJson);
    }
    Ok((token, sig_str.to_string()))
}

/// Build the exact canonical 121-byte UTF-8 `200 OK` JSON response.
pub fn encode_auth_response_json(session_token_43: &str, server_mac_43: &str) -> Result<String, CryptoError> {
    if session_token_43.len() != SESSION_TOKEN_B64_LEN || server_mac_43.len() != SESSION_TOKEN_B64_LEN {
        return Err(CryptoError::InvalidLength);
    }
    let s = format!(
        "{{\"status\":\"ok\",\"token\":\"{session_token_43}\",\"sig\":\"{server_mac_43}\"}}"
    );
    if s.len() != AUTH_RESPONSE_JSON_LEN {
        return Err(CryptoError::InvalidAuthResponseJson);
    }
    Ok(s)
}

/// Strictly parse the 121-byte canonical `200 OK` JSON (UTF-8 no BOM, pure ASCII, no whitespace,
/// no duplicate/unknown keys). Slices raw bytes after ASCII check so multi-byte UTF-8 NEVER panics (P1-16).
pub fn decode_auth_response_json(body: &[u8]) -> Result<(SessionToken, String), CryptoError> {
    if body.len() != AUTH_RESPONSE_JSON_LEN || !body.is_ascii() {
        return Err(CryptoError::InvalidAuthResponseJson);
    }
    const PREFIX: &[u8] = b"{\"status\":\"ok\",\"token\":\"";
    const MID: &[u8] = b"\",\"sig\":\"";
    const SUFFIX: &[u8] = b"\"}";

    let rest = body
        .strip_prefix(PREFIX)
        .ok_or(CryptoError::InvalidAuthResponseJson)?;
    if rest.len() != SESSION_TOKEN_B64_LEN + MID.len() + SESSION_TOKEN_B64_LEN + SUFFIX.len() {
        return Err(CryptoError::InvalidAuthResponseJson);
    }
    let token_bytes = &rest[..SESSION_TOKEN_B64_LEN];
    let after_tok = &rest[SESSION_TOKEN_B64_LEN..];
    let after_mid = after_tok
        .strip_prefix(MID)
        .ok_or(CryptoError::InvalidAuthResponseJson)?;
    let sig_bytes_ascii = &after_mid[..SESSION_TOKEN_B64_LEN];
    if &after_mid[SESSION_TOKEN_B64_LEN..] != SUFFIX {
        return Err(CryptoError::InvalidAuthResponseJson);
    }
    let token_str =
        std::str::from_utf8(token_bytes).map_err(|_| CryptoError::InvalidAuthResponseJson)?;
    let sig_str =
        std::str::from_utf8(sig_bytes_ascii).map_err(|_| CryptoError::InvalidAuthResponseJson)?;
    let token = SessionToken::from_ascii_43(token_str)?;
    let sig_decoded = decode_strict_b64url(sig_str)?;
    if sig_decoded.len() != 32 {
        return Err(CryptoError::InvalidAuthResponseJson);
    }
    Ok((token, sig_str.to_string()))
}

/// Zeroizing derived keys for Kite v1.2 (`Version = 0x03`) 3-RTT EarlyEnvelope (Â§3.2).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct EarlyKeys {
    pub k_early: SecretBytes32,
    pub nonce_early: [u8; 12],
    pub k_ack: SecretBytes32,
}

impl std::fmt::Debug for EarlyKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EarlyKeys(<redacted>)")
    }
}

/// Derive `(K_early, Nonce_early, K_ack)` from joint `IKM = kem_ss || UserSecret` (Â§3.2, C3).
pub fn derive_early_keys(
    tls_binding: &[u8; 32],
    ek_pub: &[u8; 32],
    user_id: &[u8; 8],
    kem_ss: &[u8; 32],
    user_secret: &[u8; 32],
    key_epoch: u8,
) -> EarlyKeys {
    let mut salt_early = Vec::with_capacity(72);
    salt_early.extend_from_slice(tls_binding);
    salt_early.extend_from_slice(ek_pub);
    salt_early.extend_from_slice(user_id);

    let mut ikm_early = Zeroizing::new([0u8; 64]);
    ikm_early[0..32].copy_from_slice(kem_ss);
    ikm_early[32..64].copy_from_slice(user_secret);

    let prk_early = Zeroizing::new(hkdf_extract(&salt_early, &*ikm_early));

    let mut info_key = Vec::with_capacity(INFO_EARLY_KEY.len() + 1);
    info_key.extend_from_slice(INFO_EARLY_KEY);
    info_key.push(key_epoch);
    let k_early_v = Zeroizing::new(hkdf_expand(&prk_early, &info_key, 32));
    let mut k_early = [0u8; 32];
    k_early.copy_from_slice(&k_early_v);

    let mut info_nonce = Vec::with_capacity(INFO_EARLY_NONCE.len() + 1);
    info_nonce.extend_from_slice(INFO_EARLY_NONCE);
    info_nonce.push(key_epoch);
    let nonce_v = Zeroizing::new(hkdf_expand(&prk_early, &info_nonce, 12));
    let mut nonce_early = [0u8; 12];
    nonce_early.copy_from_slice(&nonce_v);

    let mut info_ack = Vec::with_capacity(INFO_EARLY_ACK.len() + 1);
    info_ack.extend_from_slice(INFO_EARLY_ACK);
    info_ack.push(key_epoch);
    let k_ack_v = Zeroizing::new(hkdf_expand(&prk_early, &info_ack, 32));
    let mut k_ack = [0u8; 32];
    k_ack.copy_from_slice(&k_ack_v);

    EarlyKeys {
        k_early: SecretBytes32(k_early),
        nonce_early,
        k_ack: SecretBytes32(k_ack),
    }
}

/// Output of one-shot client-side Kite v1.2 (`Version = 0x03`) EarlyEnvelope sealing (D3).
/// Intentionally does NOT retain `K_early` or `Nonce_early` so key+nonce reuse is impossible by type.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SealedEarlyV3 {
    #[zeroize(skip)]
    pub raw_token: [u8; RAW_TOKEN_LEN],
    #[zeroize(skip)]
    pub auth_token_123: String,
    #[zeroize(skip)]
    pub early_envelope: Vec<u8>,
    #[zeroize(skip)]
    pub early_envelope_sha256: [u8; 32],
    pub k_ack: SecretBytes32,
    #[zeroize(skip)]
    pub aad_common: Vec<u8>,
}

/// Internal implementation for Kite v1.2/v1.3 (`Version = 0x03`) AuthToken + EarlyEnvelope sealing.
#[allow(clippy::too_many_arguments)]
fn seal_early_v3_inner(
    key_epoch: u8,
    server_static_pub: &[u8; 32],
    ek_priv_bytes: &[u8; 32],
    user_id: &[u8; 8],
    user_secret: &[u8; 32],
    nonce_auth: &[u8; 12],
    timestamp: u32,
    authority_norm: &str,
    path_raw: &str,
    tls_binding: &[u8; 32],
    early_plaintext: &[u8],
) -> Result<SealedEarlyV3, CryptoError> {
    if !(EARLY_PLAINTEXT_MIN..=EARLY_PLAINTEXT_MAX).contains(&early_plaintext.len()) {
        return Err(CryptoError::InvalidLength);
    }

    let ek_pub = x25519_public_from_secret(ek_priv_bytes);
    let kem_ss = x25519_checked(ek_priv_bytes, server_static_pub)?;
    let aad_common = build_aad_common("POST", authority_norm, path_raw, tls_binding);

    // Step 1: KEM User Locator
    let mut salt_loc = Vec::with_capacity(64);
    salt_loc.extend_from_slice(tls_binding);
    salt_loc.extend_from_slice(&ek_pub);
    let prk_loc = Zeroizing::new(hkdf_extract(&salt_loc, &kem_ss.0));

    let mut info_loc_key = Vec::with_capacity(INFO_LOC_KEY.len() + 1);
    info_loc_key.extend_from_slice(INFO_LOC_KEY);
    info_loc_key.push(key_epoch);
    let k_loc_v = Zeroizing::new(hkdf_expand(&prk_loc, &info_loc_key, 32));

    let mut info_loc_nonce = Vec::with_capacity(INFO_LOC_NONCE.len() + 1);
    info_loc_nonce.extend_from_slice(INFO_LOC_NONCE);
    info_loc_nonce.push(key_epoch);
    let nonce_loc_v = Zeroizing::new(hkdf_expand(&prk_loc, &info_loc_nonce, 12));

    let mut aad_loc = Vec::with_capacity(aad_common.len() + 1);
    aad_loc.extend_from_slice(&aad_common);
    aad_loc.push(key_epoch);

    let cipher_loc = ChaCha20Poly1305::new(Key::from_slice(&k_loc_v));
    let enc_user_id = cipher_loc
        .encrypt(
            Nonce::from_slice(&nonce_loc_v),
            Payload {
                msg: user_id,
                aad: &aad_loc,
            },
        )
        .map_err(|_| CryptoError::AeadFailed)?;

    // Step 2: User Auth Envelope (Version = 0x03)
    let mut salt_auth = Vec::with_capacity(72);
    salt_auth.extend_from_slice(tls_binding);
    salt_auth.extend_from_slice(&ek_pub);
    salt_auth.extend_from_slice(user_id);
    let prk_auth = Zeroizing::new(hkdf_extract(&salt_auth, user_secret));

    let mut info_auth_key = Vec::with_capacity(INFO_AUTH_KEY.len() + 1);
    info_auth_key.extend_from_slice(INFO_AUTH_KEY);
    info_auth_key.push(key_epoch);
    let k_auth_v = Zeroizing::new(hkdf_expand(&prk_auth, &info_auth_key, 32));

    let mut plaintext = [0u8; 7];
    plaintext[0] = PROTOCOL_VERSION_V1_2;
    plaintext[1] = 0x00;
    plaintext[2..6].copy_from_slice(&timestamp.to_be_bytes());
    plaintext[6] = 0x00;

    let mut aad_auth = Vec::with_capacity(aad_common.len() + 1 + enc_user_id.len());
    aad_auth.extend_from_slice(&aad_common);
    aad_auth.push(key_epoch);
    aad_auth.extend_from_slice(&enc_user_id);

    let cipher_auth = ChaCha20Poly1305::new(Key::from_slice(&k_auth_v));
    let auth_body = cipher_auth
        .encrypt(
            Nonce::from_slice(nonce_auth),
            Payload {
                msg: &plaintext,
                aad: &aad_auth,
            },
        )
        .map_err(|_| CryptoError::AeadFailed)?;

    let mut raw_token = [0u8; RAW_TOKEN_LEN];
    raw_token[0] = key_epoch;
    raw_token[1..33].copy_from_slice(&ek_pub);
    raw_token[33..57].copy_from_slice(&enc_user_id);
    raw_token[57..69].copy_from_slice(nonce_auth);
    raw_token[69..92].copy_from_slice(&auth_body);
    let auth_token_123 = URL_SAFE_NO_PAD.encode(raw_token);
    debug_assert_eq!(auth_token_123.len(), AUTH_TOKEN_B64_LEN);

    // Step 3: Joint KEM + UserSecret EarlyKeys & single-shot EarlyEnvelope AEAD (Â§3.2-3.3)
    let early_keys = derive_early_keys(
        tls_binding,
        &ek_pub,
        user_id,
        &kem_ss.0,
        user_secret,
        key_epoch,
    );
    let mut aad_early = Vec::with_capacity(aad_common.len() + RAW_TOKEN_LEN);
    aad_early.extend_from_slice(&aad_common);
    aad_early.extend_from_slice(&raw_token);

    let cipher_early = ChaCha20Poly1305::new(Key::from_slice(&early_keys.k_early.0));
    let early_ct = cipher_early
        .encrypt(
            Nonce::from_slice(&early_keys.nonce_early),
            Payload {
                msg: early_plaintext,
                aad: &aad_early,
            },
        )
        .map_err(|_| CryptoError::AeadFailed)?;

    let early_len = early_ct.len();
    debug_assert!((EARLY_LEN_MIN..=EARLY_LEN_MAX).contains(&early_len));
    let mut early_envelope = Vec::with_capacity(2 + early_len);
    early_envelope.extend_from_slice(&(early_len as u16).to_be_bytes());
    early_envelope.extend_from_slice(&early_ct);
    debug_assert!((EARLY_ENVELOPE_MIN..=EARLY_ENVELOPE_MAX).contains(&early_envelope.len()));

    let early_envelope_sha256: [u8; 32] = Sha256::digest(&early_envelope).into();
    let k_ack = SecretBytes32(early_keys.k_ack.0);
    // `early_keys` drops here, zeroizing `k_early`, `nonce_early`, and its copy of `k_ack`.

    Ok(SealedEarlyV3 {
        raw_token,
        auth_token_123,
        early_envelope,
        early_envelope_sha256,
        k_ack,
        aad_common,
    })
}

/// Deterministic Kite v1.2/v1.3 (`Version = 0x03`) AuthToken + EarlyEnvelope sealing for
/// Appendix A-v1.2 KATs ONLY. Gated behind `test` / `test-utils` so production code cannot
/// supply fixed ephemeral keys or nonces (D3).
#[cfg(any(test, feature = "test-utils"))]
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn seal_early_v3_deterministic(
    key_epoch: u8,
    server_static_pub: &[u8; 32],
    ek_priv_bytes: &[u8; 32],
    user_id: &[u8; 8],
    user_secret: &[u8; 32],
    nonce_auth: &[u8; 12],
    timestamp: u32,
    authority_norm: &str,
    path_raw: &str,
    tls_binding: &[u8; 32],
    early_plaintext: &[u8],
) -> Result<SealedEarlyV3, CryptoError> {
    seal_early_v3_inner(
        key_epoch,
        server_static_pub,
        ek_priv_bytes,
        user_id,
        user_secret,
        nonce_auth,
        timestamp,
        authority_norm,
        path_raw,
        tls_binding,
        early_plaintext,
    )
}

/// Production one-shot client sealing for Kite v1.2/v1.3 (`Version = 0x03`, `POST /v1/sync/channel`, D3).
/// Generates fresh CSPRNG `ek_priv` and `nonce_auth`, seals AuthToken + EarlyEnvelope once,
/// and zeroizes all ephemeral keys immediately.
#[allow(clippy::too_many_arguments)]
pub fn seal_early_once(
    key_epoch: u8,
    server_static_pub: &[u8; 32],
    user_id: &[u8; 8],
    user_secret: &[u8; 32],
    timestamp: u32,
    authority_norm: &str,
    path_raw: &str,
    tls_binding: &[u8; 32],
    early_plaintext: &[u8],
) -> Result<SealedEarlyV3, CryptoError> {
    let mut ek_priv = Zeroizing::new([0u8; 32]);
    let mut nonce_auth = Zeroizing::new([0u8; 12]);
    OsRng.fill_bytes(&mut *ek_priv);
    OsRng.fill_bytes(&mut *nonce_auth);
    seal_early_v3_inner(
        key_epoch,
        server_static_pub,
        &ek_priv,
        user_id,
        user_secret,
        &nonce_auth,
        timestamp,
        authority_norm,
        path_raw,
        tls_binding,
        early_plaintext,
    )
}

/// Verified server-side Kite v1.2 (`Version = 0x03`) `POST` header auth outcome.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct OpenedAuthV3 {
    #[zeroize(skip)]
    pub version: u8,
    #[zeroize(skip)]
    pub user_id: [u8; 8],
    #[zeroize(skip)]
    pub key_epoch: u8,
    #[zeroize(skip)]
    pub timestamp: u32,
    #[zeroize(skip)]
    pub raw_token: [u8; RAW_TOKEN_LEN],
    #[zeroize(skip)]
    pub aad_common: Vec<u8>,
    pub early_keys: EarlyKeys,
}

/// Server-side Kite v1.2 (`Version = 0x03`) `POST /v1/sync/channel` header auth verification.
/// Enforces D4 (`Version == 0x03` ONLY; `0x01`/`0x02`/other return `UnsupportedVersion`).
#[allow(clippy::too_many_arguments)]
pub fn open_auth_header_v3<FKey, FUser>(
    token_123: &str,
    authority_norm: &str,
    path_raw: &str,
    tls_binding: &[u8; 32],
    now_unix: u64,
    lookup_server_priv: FKey,
    lookup_user_secret: FUser,
) -> Result<OpenedAuthV3, CryptoError>
where
    FKey: Fn(u8) -> Option<[u8; 32]>,
    FUser: Fn(&[u8; 8]) -> Option<[u8; 32]>,
{
    if token_123.len() != AUTH_TOKEN_B64_LEN {
        return Err(CryptoError::InvalidLength);
    }
    let raw = decode_strict_b64url(token_123)?;
    if raw.len() != RAW_TOKEN_LEN {
        return Err(CryptoError::InvalidLength);
    }
    let mut raw_token = [0u8; RAW_TOKEN_LEN];
    raw_token.copy_from_slice(&raw);

    let key_epoch = raw_token[0];
    let mut ek_pub = [0u8; 32];
    ek_pub.copy_from_slice(&raw_token[1..33]);
    let enc_user_id = &raw_token[33..57];
    let nonce_auth = &raw_token[57..69];
    let auth_body = &raw_token[69..92];

    let mut srv_priv = match lookup_server_priv(key_epoch) {
        Some(k) => k,
        None => {
            run_matched_dummy_step1_kem_with_method(
                "POST",
                &raw_token,
                authority_norm,
                path_raw,
                tls_binding,
            );
            return Err(CryptoError::UnknownKeyEpoch);
        }
    };
    let kem_ss = x25519_checked(&srv_priv, &ek_pub);
    srv_priv.zeroize();
    let kem_ss = kem_ss?;

    let aad_common = build_aad_common("POST", authority_norm, path_raw, tls_binding);

    // Step 1: KEM User Locator
    let mut salt_loc = Vec::with_capacity(64);
    salt_loc.extend_from_slice(tls_binding);
    salt_loc.extend_from_slice(&ek_pub);
    let prk_loc = Zeroizing::new(hkdf_extract(&salt_loc, &kem_ss.0));

    let mut info_loc_key = Vec::with_capacity(INFO_LOC_KEY.len() + 1);
    info_loc_key.extend_from_slice(INFO_LOC_KEY);
    info_loc_key.push(key_epoch);
    let k_loc_v = Zeroizing::new(hkdf_expand(&prk_loc, &info_loc_key, 32));

    let mut info_loc_nonce = Vec::with_capacity(INFO_LOC_NONCE.len() + 1);
    info_loc_nonce.extend_from_slice(INFO_LOC_NONCE);
    info_loc_nonce.push(key_epoch);
    let nonce_loc_v = Zeroizing::new(hkdf_expand(&prk_loc, &info_loc_nonce, 12));

    let mut aad_loc = Vec::with_capacity(aad_common.len() + 1);
    aad_loc.extend_from_slice(&aad_common);
    aad_loc.push(key_epoch);

    let cipher_loc = ChaCha20Poly1305::new(Key::from_slice(&k_loc_v));
    let uid_vec = cipher_loc
        .decrypt(
            Nonce::from_slice(&nonce_loc_v),
            Payload {
                msg: enc_user_id,
                aad: &aad_loc,
            },
        )
        .map_err(|_| CryptoError::AeadFailed)?;
    if uid_vec.len() != 8 {
        return Err(CryptoError::InvalidLength);
    }
    let mut user_id = [0u8; 8];
    user_id.copy_from_slice(&uid_vec);

    // Step 2: User Auth Envelope
    let user_secret = Zeroizing::new(lookup_user_secret(&user_id).ok_or(CryptoError::UnknownUser)?);
    let mut salt_auth = Vec::with_capacity(72);
    salt_auth.extend_from_slice(tls_binding);
    salt_auth.extend_from_slice(&ek_pub);
    salt_auth.extend_from_slice(&user_id);
    let prk_auth = Zeroizing::new(hkdf_extract(&salt_auth, &*user_secret));

    let mut info_auth_key = Vec::with_capacity(INFO_AUTH_KEY.len() + 1);
    info_auth_key.extend_from_slice(INFO_AUTH_KEY);
    info_auth_key.push(key_epoch);
    let k_auth_v = Zeroizing::new(hkdf_expand(&prk_auth, &info_auth_key, 32));

    let mut aad_auth = Vec::with_capacity(aad_common.len() + 1 + enc_user_id.len());
    aad_auth.extend_from_slice(&aad_common);
    aad_auth.push(key_epoch);
    aad_auth.extend_from_slice(enc_user_id);

    let cipher_auth = ChaCha20Poly1305::new(Key::from_slice(&k_auth_v));
    let pt = Zeroizing::new(
        cipher_auth
            .decrypt(
                Nonce::from_slice(nonce_auth),
                Payload {
                    msg: auth_body,
                    aad: &aad_auth,
                },
            )
            .map_err(|_| CryptoError::AeadFailed)?,
    );

    if pt.len() != 7 {
        return Err(CryptoError::InvalidLength);
    }
    let version = pt[0];
    if version != PROTOCOL_VERSION_V1_2 {
        return Err(CryptoError::UnsupportedVersion(version));
    }
    if pt[1] != 0x00 {
        return Err(CryptoError::NonZeroFlags(pt[1]));
    }
    if pt[6] != 0x00 {
        return Err(CryptoError::InvalidPadLen(pt[6]));
    }
    let timestamp = u32::from_be_bytes([pt[2], pt[3], pt[4], pt[5]]);
    let diff = now_unix.abs_diff(timestamp as u64);
    if diff > TIMESTAMP_WINDOW_SECS {
        return Err(CryptoError::TimestampOutOfWindow);
    }

    let early_keys = derive_early_keys(
        tls_binding,
        &ek_pub,
        &user_id,
        &kem_ss.0,
        &user_secret,
        key_epoch,
    );

    Ok(OpenedAuthV3 {
        version,
        user_id,
        key_epoch,
        timestamp,
        raw_token,
        aad_common,
        early_keys,
    })
}

/// Server-side decryption of `EarlyEnvelope = EarlyLen(2B BE) || EarlyCiphertext` (Â§2.2, Â§3.3).
pub fn open_early_envelope_v3(
    auth: &OpenedAuthV3,
    early_envelope: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if !(EARLY_ENVELOPE_MIN..=EARLY_ENVELOPE_MAX).contains(&early_envelope.len()) {
        return Err(CryptoError::InvalidLength);
    }
    let early_len = u16::from_be_bytes([early_envelope[0], early_envelope[1]]) as usize;
    if !(EARLY_LEN_MIN..=EARLY_LEN_MAX).contains(&early_len) || early_envelope.len() != 2 + early_len
    {
        return Err(CryptoError::InvalidLength);
    }
    let mut aad_early = Vec::with_capacity(auth.aad_common.len() + RAW_TOKEN_LEN);
    aad_early.extend_from_slice(&auth.aad_common);
    aad_early.extend_from_slice(&auth.raw_token);

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&auth.early_keys.k_early.0));
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&auth.early_keys.nonce_early),
                Payload {
                    msg: &early_envelope[2..],
                    aad: &aad_early,
                },
            )
            .map_err(|_| CryptoError::AeadFailed)?,
    );
    if !(EARLY_PLAINTEXT_MIN..=EARLY_PLAINTEXT_MAX).contains(&pt.len()) {
        return Err(CryptoError::InvalidLength);
    }
    Ok(pt)
}

/// Compute 43-char Base64URL `server_mac_v3` using KEM-bound `K_ack` and `SHA-256(EarlyEnvelope)` (Â§3.4, C3).
pub fn compute_server_mac_v3(
    k_ack: &[u8; 32],
    aad_common: &[u8],
    session_token_43: &str,
    early_envelope: &[u8],
) -> ([u8; 32], String) {
    let early_hash = Sha256::digest(early_envelope);
    compute_server_mac_v3_from_hash(k_ack, aad_common, session_token_43, &early_hash.into())
}

/// Compute `server_mac_v3` from precomputed `SHA-256(EarlyEnvelope)`.
pub fn compute_server_mac_v3_from_hash(
    k_ack: &[u8; 32],
    aad_common: &[u8],
    session_token_43: &str,
    early_envelope_sha256: &[u8; 32],
) -> ([u8; 32], String) {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(k_ack).expect("HMAC accepts any key length");
    mac.update(PREFIX_SRV_ACK);
    mac.update(&[PROTOCOL_VERSION_V1_2]);
    mac.update(aad_common);
    mac.update(session_token_43.as_bytes());
    mac.update(early_envelope_sha256);
    let res = mac.finalize().into_bytes();
    let mut raw = [0u8; 32];
    raw.copy_from_slice(&res);
    let b64 = URL_SAFE_NO_PAD.encode(raw);
    (raw, b64)
}

/// Verify `server_mac_v3` in constant time using `K_ack` and `SHA-256(EarlyEnvelope)`.
pub fn verify_server_mac_v3(
    k_ack: &[u8; 32],
    aad_common: &[u8],
    session_token_43: &str,
    early_envelope_sha256: &[u8; 32],
    sig_43: &str,
) -> Result<(), CryptoError> {
    if sig_43.len() != SESSION_TOKEN_B64_LEN {
        return Err(CryptoError::InvalidServerMac);
    }
    let (_, expected) =
        compute_server_mac_v3_from_hash(k_ack, aad_common, session_token_43, early_envelope_sha256);
    if bool::from(expected.as_bytes().ct_eq(sig_43.as_bytes())) {
        Ok(())
    } else {
        Err(CryptoError::InvalidServerMac)
    }
}

/// Build the exact fixed 92-byte `PROFILE_PUSH` RFC 8032 Pure Ed25519 signing input.
pub fn build_profile_sig_input(
    profile_ver: u32,
    issued_at: u32,
    tier_id: u16,
    authority_norm: &str,
    tier_manifest_hash: &[u8; 32],
) -> [u8; 92] {
    let auth_hash = Sha256::digest(authority_norm.as_bytes());
    let mut out = [0u8; 92];
    out[0..16].copy_from_slice(PREFIX_PROFILE_V1);
    out[16..20].copy_from_slice(&profile_ver.to_be_bytes());
    out[20..24].copy_from_slice(&issued_at.to_be_bytes());
    out[24..26].copy_from_slice(&2u16.to_be_bytes()); // BodyLen == 0x0002
    out[26..28].copy_from_slice(&tier_id.to_be_bytes());
    out[28..60].copy_from_slice(&auth_hash);
    out[60..92].copy_from_slice(tier_manifest_hash);
    out
}

/// Sign `PROFILE_PUSH` using RFC 8032 Pure Ed25519 (no prehash, no context).
pub fn sign_profile_push(
    ed25519_seed: &[u8; 32],
    profile_ver: u32,
    issued_at: u32,
    tier_id: u16,
    authority_norm: &str,
    tier_manifest_hash: &[u8; 32],
) -> ([u8; 32], [u8; 64], [u8; 76]) {
    let signing_key = SigningKey::from_bytes(ed25519_seed);
    let pub_key = signing_key.verifying_key().to_bytes();
    let sig_input = build_profile_sig_input(
        profile_ver,
        issued_at,
        tier_id,
        authority_norm,
        tier_manifest_hash,
    );
    let sig: Signature = signing_key.sign(&sig_input);
    let sig_bytes = sig.to_bytes();

    let mut payload = [0u8; 76];
    payload[0..4].copy_from_slice(&profile_ver.to_be_bytes());
    payload[4..8].copy_from_slice(&issued_at.to_be_bytes());
    payload[8..10].copy_from_slice(&2u16.to_be_bytes());
    payload[10..12].copy_from_slice(&tier_id.to_be_bytes());
    payload[12..76].copy_from_slice(&sig_bytes);

    (pub_key, sig_bytes, payload)
}

/// Verify `PROFILE_PUSH` trying primary public key first, then optional backup public key.
#[allow(clippy::too_many_arguments)]
pub fn verify_profile_push_sig(
    primary_pub: &[u8; 32],
    backup_pub: Option<&[u8; 32]>,
    profile_ver: u32,
    issued_at: u32,
    tier_id: u16,
    authority_norm: &str,
    tier_manifest_hash: &[u8; 32],
    sig_bytes: &[u8; 64],
) -> Result<(), CryptoError> {
    let sig_input = build_profile_sig_input(
        profile_ver,
        issued_at,
        tier_id,
        authority_norm,
        tier_manifest_hash,
    );
    let sig = Signature::from_bytes(sig_bytes);

    if let Ok(vk) = VerifyingKey::from_bytes(primary_pub)
        && vk.verify_strict(&sig_input, &sig).is_ok() {
            return Ok(());
        }
    if let Some(b_pub) = backup_pub
        && let Ok(vk) = VerifyingKey::from_bytes(b_pub)
            && vk.verify_strict(&sig_input, &sig).is_ok() {
                return Ok(());
            }
    Err(CryptoError::InvalidSignature)
}
