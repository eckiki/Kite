//! Browser TLS & HTTP/2 fingerprint profiles (Chrome & Safari, v1.1 P0-1).
//!
//! Internalizes verified Chrome (Linux/Windows/Android default) and Safari (macOS/iOS default)
//! HTTP/2 `SETTINGS` order/values, connection `WINDOW_UPDATE`, pseudo-header ordering, and
//! BoringSSL TLS ClientHello parameters (`tls-btls` feature) while preserving the v1.0
//! Group A `rustls + hyper 1.x` fallback profile (`ClientFingerprint::Rustls`).

use h2::frame::{PseudoId, PseudoOrder, SettingId, SettingsOrder};

use crate::{
    H2_INITIAL_CONN_WINDOW, H2_INITIAL_STREAM_WINDOW, H2_MAX_FRAME_SIZE, H2_MAX_HEADER_LIST_SIZE,
    H2_V1_2_INITIAL_CONN_WINDOW, H2_V1_2_INITIAL_STREAM_WINDOW, STATE_B_H2_DATA_PAYLOAD,
};

/// Exact full-frame multiple for `h2` `max_send_buffer_size` (`64 * 16,375 = 1,048,000 B`, ~1 MiB).
/// Eliminates the default 400 KiB non-multiple remainder that previously caused State B partial-cap waits (v1.3 #1/#8).
pub const H2_V1_3_MAX_SEND_BUFFER_SIZE: usize = 64 * STATE_B_H2_DATA_PAYLOAD;

/// User-configurable client TLS/H2 fingerprint selection (`client-fingerprint` in clash-rs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ClientFingerprint {
    /// Platform-native default: `Safari` on macOS/iOS, `Chrome` on Linux/Windows/Android.
    #[default]
    Auto,
    /// Chrome 131+ TLS 1.3 (BoringSSL under `tls-btls`) + Chrome H2 SETTINGS/WINDOW_UPDATE/PseudoOrder.
    Chrome,
    /// Safari 18+ TLS 1.3 (BoringSSL under `tls-btls`) + Safari H2 SETTINGS/WINDOW_UPDATE/PseudoOrder.
    Safari,
    /// v1.0 Group A `rustls + ring` + `hyper 1.x` SETTINGS fallback profile.
    Rustls,
}

/// Concrete resolved fingerprint profile after applying platform default for `Auto`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResolvedFingerprint {
    Chrome,
    Safari,
    Rustls,
}

impl ClientFingerprint {
    /// Parse from YAML/config string (`"auto"`, `"chrome"`, `"safari"`, `"rustls"`).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Some(Self::Auto),
            "chrome" | "chrome131" | "chrome133" => Some(Self::Chrome),
            "safari" | "safari18" => Some(Self::Safari),
            "rustls" | "v1" | "default" => Some(Self::Rustls),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Chrome => "chrome",
            Self::Safari => "safari",
            Self::Rustls => "rustls",
        }
    }

    /// Resolve `Auto` according to target OS (Apple platforms -> Safari; others -> Chrome).
    pub fn resolve(self) -> ResolvedFingerprint {
        match self {
            Self::Chrome => ResolvedFingerprint::Chrome,
            Self::Safari => ResolvedFingerprint::Safari,
            Self::Rustls => ResolvedFingerprint::Rustls,
            Self::Auto => {
                #[cfg(any(target_os = "macos", target_os = "ios"))]
                {
                    ResolvedFingerprint::Safari
                }
                #[cfg(not(any(target_os = "macos", target_os = "ios")))]
                {
                    ResolvedFingerprint::Chrome
                }
            }
        }
    }
}

/// Chrome 131+ HTTP/2 constants (`1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p`).
pub const CHROME_H2_HEADER_TABLE_SIZE: u32 = 65_536;
pub const CHROME_H2_INITIAL_WINDOW_SIZE: u32 = 6_291_456; // 6 MiB
pub const CHROME_H2_MAX_HEADER_LIST_SIZE: u32 = 262_144;
pub const CHROME_H2_CONN_WINDOW_SIZE: u32 = 15_728_640; // 65,535 + 15,663,105

/// Safari 18+ HTTP/2 constants (`2:0;3:100;4:2097152;9:1|10420225|0|m,s,p,a`).
pub const SAFARI_H2_MAX_CONCURRENT_STREAMS: u32 = 100;
pub const SAFARI_H2_INITIAL_WINDOW_SIZE: u32 = 2_097_152; // 2 MiB
pub const SAFARI_H2_CONN_WINDOW_SIZE: u32 = 10_485_760; // 65,535 + 10,420,225

/// Build an `http2` (`h2`) client `Builder` matching the selected browser fingerprint's exact
/// `SETTINGS` order & values, connection `WINDOW_UPDATE`, and pseudo-header ordering (v1.1 P0-1),
/// with exact full-frame-multiple `max_send_buffer_size` (v1.3 #1/#8).
pub fn build_h2_client_builder_for_fingerprint(fp: ClientFingerprint) -> h2::client::Builder {
    match fp.resolve() {
        ResolvedFingerprint::Chrome => {
            let mut b = h2::client::Builder::new();
            let settings_order = SettingsOrder::builder()
                .push(SettingId::HeaderTableSize)
                .push(SettingId::EnablePush)
                .push(SettingId::InitialWindowSize)
                .push(SettingId::MaxHeaderListSize)
                .build();
            let pseudo_order = PseudoOrder::builder()
                .push(PseudoId::Method)
                .push(PseudoId::Authority)
                .push(PseudoId::Scheme)
                .push(PseudoId::Path)
                .build();
            b.header_table_size(CHROME_H2_HEADER_TABLE_SIZE)
                .enable_push(false)
                .initial_window_size(CHROME_H2_INITIAL_WINDOW_SIZE)
                .max_header_list_size(CHROME_H2_MAX_HEADER_LIST_SIZE)
                .initial_connection_window_size(CHROME_H2_CONN_WINDOW_SIZE)
                .max_send_buffer_size(H2_V1_3_MAX_SEND_BUFFER_SIZE)
                .settings_order(settings_order)
                .headers_pseudo_order(pseudo_order);
            b
        }
        ResolvedFingerprint::Safari => {
            let mut b = h2::client::Builder::new();
            let settings_order = SettingsOrder::builder()
                .push(SettingId::EnablePush)
                .push(SettingId::MaxConcurrentStreams)
                .push(SettingId::InitialWindowSize)
                .push(SettingId::NoRfc7540Priorities)
                .build();
            let pseudo_order = PseudoOrder::builder()
                .push(PseudoId::Method)
                .push(PseudoId::Scheme)
                .push(PseudoId::Path)
                .push(PseudoId::Authority)
                .build();
            b.enable_push(false)
                .max_concurrent_streams(SAFARI_H2_MAX_CONCURRENT_STREAMS)
                .initial_window_size(SAFARI_H2_INITIAL_WINDOW_SIZE)
                .no_rfc7540_priorities(true)
                .initial_connection_window_size(SAFARI_H2_CONN_WINDOW_SIZE)
                .max_send_buffer_size(H2_V1_3_MAX_SEND_BUFFER_SIZE)
                .settings_order(settings_order)
                .headers_pseudo_order(pseudo_order);
            b
        }
        ResolvedFingerprint::Rustls => {
            let mut b = h2::client::Builder::new();
            b.enable_push(false)
                .initial_window_size(H2_INITIAL_STREAM_WINDOW)
                .initial_connection_window_size(H2_INITIAL_CONN_WINDOW)
                .max_frame_size(H2_MAX_FRAME_SIZE)
                .max_header_list_size(H2_MAX_HEADER_LIST_SIZE)
                .max_send_buffer_size(H2_V1_3_MAX_SEND_BUFFER_SIZE);
            b
        }
    }
}

/// Build Kite v1.3 (`0x03`) high-BDP `h2` client `Builder`:
/// - For `Chrome` / `Safari`: keeps exact browser initial `SETTINGS` wire fingerprint; caller expands
///   connection/stream receive windows to 16/32 MiB dynamically once the channel is established.
/// - For `Rustls`: directly sets 16 MiB stream / 32 MiB connection receive windows (fixes v1.2 19 MB/s download cap!).
pub fn build_h2_client_builder_v1_3(fp: ClientFingerprint) -> h2::client::Builder {
    match fp.resolve() {
        ResolvedFingerprint::Rustls => {
            let mut b = h2::client::Builder::new();
            b.enable_push(false)
                .initial_window_size(H2_V1_2_INITIAL_STREAM_WINDOW)
                .initial_connection_window_size(H2_V1_2_INITIAL_CONN_WINDOW)
                .max_frame_size(H2_MAX_FRAME_SIZE)
                .max_header_list_size(H2_MAX_HEADER_LIST_SIZE)
                .max_send_buffer_size(H2_V1_3_MAX_SEND_BUFFER_SIZE);
            b
        }
        _ => build_h2_client_builder_for_fingerprint(fp),
    }
}

/// BoringSSL TLS ClientHello profile descriptor consumed by `tls_btls` when `feature = "tls-btls"` is enabled.
#[derive(Debug, Clone, Copy)]
pub struct BoringTlsProfileSpec {
    pub cipher_list: &'static str,
    pub curves_list: &'static str,
    pub sigalgs_list: &'static str,
    pub grease_enabled: bool,
    pub permute_extensions: bool,
    pub enable_alps_h2: bool,
    pub enable_ech_grease: bool,
    pub enable_ocsp_stapling: bool,
    pub enable_sct: bool,
}

impl BoringTlsProfileSpec {
    /// Chrome 131+ TLS 1.3 BoringSSL profile:
    /// full 15 cipher suites (+ GREASE), extension permutation, X25519MLKEM768,
    /// OCSP stapling, SCT, Brotli cert compression, ALPS new codepoint, ECH GREASE (v1.3 #3).
    pub const CHROME: Self = Self {
        cipher_list: "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA",
        curves_list: "X25519MLKEM768:X25519:P-256:P-384",
        sigalgs_list: "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512",
        grease_enabled: true,
        permute_extensions: true,
        enable_alps_h2: true,
        enable_ech_grease: true,
        enable_ocsp_stapling: true,
        enable_sct: true,
    };

    /// Safari 18+ TLS 1.3 BoringSSL profile (GREASE, fixed extension order, X25519/P-256/P-384/P-521, OCSP, SCT).
    pub const SAFARI: Self = Self {
        cipher_list: "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-RSA-AES256-SHA:ECDHE-RSA-AES128-SHA",
        curves_list: "X25519:P-256:P-384:P-521",
        sigalgs_list: "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512",
        grease_enabled: true,
        permute_extensions: false,
        enable_alps_h2: false,
        enable_ech_grease: false,
        enable_ocsp_stapling: true,
        enable_sct: true,
    };

    pub fn for_resolved(fp: ResolvedFingerprint) -> Option<Self> {
        match fp {
            ResolvedFingerprint::Chrome => Some(Self::CHROME),
            ResolvedFingerprint::Safari => Some(Self::SAFARI),
            ResolvedFingerprint::Rustls => None,
        }
    }
}

/// Parsed TLS ClientHello fingerprint metadata for automated JA4 / Chrome parity verification (v1.3 #3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedClientHelloJa4 {
    pub record_len: usize,
    pub has_sni: bool,
    pub highest_version: u16,
    pub alpn_first: Option<String>,
    pub non_grease_ciphers: Vec<u16>,
    pub grease_ciphers: usize,
    pub non_grease_extensions: Vec<u16>,
    pub grease_extensions: usize,
    pub signature_algorithms: Vec<u16>,
    pub ja4: String,
}

#[inline]
fn is_grease_u16(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && ((v >> 8) == (v & 0xff))
}

fn sha256_trunc12_hex(input: &str) -> String {
    use sha2::{Digest, Sha256};
    if input.is_empty() {
        return "000000000000".to_string();
    }
    let digest = Sha256::digest(input.as_bytes());
    let mut out = String::with_capacity(12);
    for b in &digest[..6] {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Parse a raw TLS ClientHello record (`0x16 0x03 ...`) and compute its JA4 fingerprint.
pub fn parse_client_hello_ja4(buf: &[u8]) -> Option<ParsedClientHelloJa4> {
    if buf.len() < 9 || buf[0] != 0x16 {
        return None;
    }
    let rec_payload_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let record_len = 5 + rec_payload_len;
    if buf.len() < record_len {
        return None;
    }
    let hs = &buf[5..record_len];
    if hs.len() < 4 || hs[0] != 0x01 {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    if hs.len() < 4 + hs_len {
        return None;
    }
    let body = &hs[4..4 + hs_len];
    if body.len() < 35 {
        return None;
    }
    let mut highest_version = u16::from_be_bytes([body[0], body[1]]);
    let mut pos = 34; // version(2) + random(32)
    let sid_len = body[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > body.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if pos + cs_len > body.len() || cs_len % 2 != 0 {
        return None;
    }
    let mut non_grease_ciphers = Vec::new();
    let mut grease_ciphers = 0usize;
    for chunk in body[pos..pos + cs_len].chunks_exact(2) {
        let cs = u16::from_be_bytes([chunk[0], chunk[1]]);
        if is_grease_u16(cs) {
            grease_ciphers += 1;
        } else {
            non_grease_ciphers.push(cs);
        }
    }
    pos += cs_len;
    if pos + 1 > body.len() {
        return None;
    }
    let comp_len = body[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > body.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if pos + ext_total > body.len() {
        return None;
    }
    let ext_end = pos + ext_total;

    let mut has_sni = false;
    let mut alpn_first: Option<String> = None;
    let mut non_grease_extensions = Vec::new();
    let mut grease_extensions = 0usize;
    let mut signature_algorithms = Vec::new();

    while pos + 4 <= ext_end {
        let ext_id = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            return None;
        }
        let edata = &body[pos..pos + ext_len];
        pos += ext_len;

        if is_grease_u16(ext_id) {
            grease_extensions += 1;
            continue;
        }
        non_grease_extensions.push(ext_id);

        match ext_id {
            0x0000 => has_sni = !edata.is_empty(),
            0x000d => {
                // signature_algorithms
                if edata.len() >= 2 {
                    let slen = u16::from_be_bytes([edata[0], edata[1]]) as usize;
                    if 2 + slen <= edata.len() && slen % 2 == 0 {
                        for c in edata[2..2 + slen].chunks_exact(2) {
                            signature_algorithms.push(u16::from_be_bytes([c[0], c[1]]));
                        }
                    }
                }
            }
            0x0010 => {
                // ALPN
                if edata.len() >= 3 {
                    let alen = edata[2] as usize;
                    if 3 + alen <= edata.len() {
                        if let Ok(s) = std::str::from_utf8(&edata[3..3 + alen]) {
                            alpn_first = Some(s.to_string());
                        }
                    }
                }
            }
            0x002b => {
                // supported_versions
                if !edata.is_empty() {
                    let vlen = edata[0] as usize;
                    if 1 + vlen <= edata.len() && vlen % 2 == 0 {
                        for c in edata[1..1 + vlen].chunks_exact(2) {
                            let v = u16::from_be_bytes([c[0], c[1]]);
                            if !is_grease_u16(v) && v > highest_version {
                                highest_version = v;
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let ver_str = match highest_version {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        _ => "00",
    };
    let sni_char = if has_sni { 'd' } else { 'i' };
    let cs_count = non_grease_ciphers.len().min(99);
    let ext_count = non_grease_extensions.len().min(99);
    let alpn_code = match alpn_first.as_deref() {
        Some(s) if s.len() >= 2 && s.is_ascii() => {
            let b = s.as_bytes();
            format!("{}{}", b[0] as char, b[b.len() - 1] as char)
        }
        Some(s) if s.len() == 1 && s.is_ascii() => {
            let c = s.as_bytes()[0] as char;
            format!("{c}{c}")
        }
        _ => "00".to_string(),
    };
    let ja4_a = format!("t{ver_str}{sni_char}{cs_count:02}{ext_count:02}{alpn_code}");

    let mut sorted_cs = non_grease_ciphers.clone();
    sorted_cs.sort_unstable();
    let cs_csv = sorted_cs
        .iter()
        .map(|c| format!("{c:04x}"))
        .collect::<Vec<_>>()
        .join(",");
    let ja4_b = sha256_trunc12_hex(&cs_csv);

    let mut sorted_ext: Vec<u16> = non_grease_extensions
        .iter()
        .copied()
        .filter(|&e| e != 0x0000 && e != 0x0010)
        .collect();
    sorted_ext.sort_unstable();
    let ext_csv = sorted_ext
        .iter()
        .map(|e| format!("{e:04x}"))
        .collect::<Vec<_>>()
        .join(",");
    let sig_csv = signature_algorithms
        .iter()
        .map(|s| format!("{s:04x}"))
        .collect::<Vec<_>>()
        .join(",");
    let ja4_c_raw = if sig_csv.is_empty() {
        ext_csv
    } else {
        format!("{ext_csv}_{sig_csv}")
    };
    let ja4_c = sha256_trunc12_hex(&ja4_c_raw);

    Some(ParsedClientHelloJa4 {
        record_len,
        has_sni,
        highest_version,
        alpn_first,
        non_grease_ciphers,
        grease_ciphers,
        non_grease_extensions,
        grease_extensions,
        signature_algorithms,
        ja4: format!("{ja4_a}_{ja4_b}_{ja4_c}"),
    })
}
