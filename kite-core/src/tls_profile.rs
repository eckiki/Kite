//! Browser TLS & HTTP/2 fingerprint profiles (Chrome & Safari, v1.1 P0-1).
//!
//! Internalizes verified Chrome (Linux/Windows/Android default) and Safari (macOS/iOS default)
//! HTTP/2 `SETTINGS` order/values, connection `WINDOW_UPDATE`, pseudo-header ordering, and
//! BoringSSL TLS ClientHello parameters (`tls-btls` feature) while preserving the v1.0
//! Group A `rustls + hyper 1.x` fallback profile (`ClientFingerprint::Rustls`).

use h2::frame::{PseudoId, PseudoOrder, SettingId, SettingsOrder};

use crate::{
    H2_INITIAL_CONN_WINDOW, H2_INITIAL_STREAM_WINDOW, H2_MAX_FRAME_SIZE, H2_MAX_HEADER_LIST_SIZE,
};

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
/// `SETTINGS` order & values, connection `WINDOW_UPDATE`, and pseudo-header ordering (v1.1 P0-1).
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
                .max_header_list_size(H2_MAX_HEADER_LIST_SIZE);
            b
        }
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
}

impl BoringTlsProfileSpec {
    /// Chrome 131+ TLS 1.3 BoringSSL profile (GREASE, extension permutation, X25519MLKEM768, ALPS, ECH GREASE).
    pub const CHROME: Self = Self {
        cipher_list: "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305",
        curves_list: "X25519MLKEM768:X25519:P-256:P-384",
        sigalgs_list: "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512",
        grease_enabled: true,
        permute_extensions: true,
        enable_alps_h2: true,
        enable_ech_grease: true,
    };

    /// Safari 18+ TLS 1.3 BoringSSL profile (GREASE, fixed extension order, X25519/P-256/P-384/P-521).
    pub const SAFARI: Self = Self {
        cipher_list: "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-CHACHA20-POLY1305",
        curves_list: "X25519:P-256:P-384:P-521",
        sigalgs_list: "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512",
        grease_enabled: true,
        permute_extensions: false,
        enable_alps_h2: false,
        enable_ech_grease: false,
    };

    pub fn for_resolved(fp: ResolvedFingerprint) -> Option<Self> {
        match fp {
            ResolvedFingerprint::Chrome => Some(Self::CHROME),
            ResolvedFingerprint::Safari => Some(Self::SAFARI),
            ResolvedFingerprint::Rustls => None,
        }
    }
}
