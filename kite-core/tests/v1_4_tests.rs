//! Kite v1.4 DPI hardening unit & protocol tests (rev 3):
//! - D3: Browser POST header count >= 14 (Chrome) / >= 12 (Safari), UA/CH parity, noise GET headers >= 12
//! - D5: Variable-length `__k` Cookie credential (`U[123, 160]`, NO `Authorization` header, strict Stage 3 parsing)
//! - D9: `H2_MAX_CONCURRENT_STREAMS == 128`
//! - `tier_id: 3` independent JCS hash (`TIER_MANIFEST_V1_4_JCS`)

use std::collections::HashSet;

use http::{Method, Request};
use kite_core::scheduler::{
    TierManifest, baseline_tier_manifest_hash, v1_2_tier_manifest_hash, v1_4_tier_manifest_hash,
};
use kite_core::tls_profile::ResolvedFingerprint;
use kite_core::transport::{apply_browser_post_headers, build_noise_get_request};
use kite_core::{
    AUTH_COOKIE_MAX_LEN, AUTH_COOKIE_MIN_LEN, H2_MAX_CONCURRENT_STREAMS,
    extract_auth_cookie_token, format_auth_cookie_header,
};
use rand::SeedableRng;
use rand::rngs::StdRng;

#[test]
fn v1_4_cookie_credential_length_distribution_and_strict_extraction() {
    let mut rng = StdRng::seed_from_u64(0x14_001);
    let token_123 = "A".repeat(123);
    let mut lengths = HashSet::new();
    for _ in 0..1_000 {
        let cookie = format_auth_cookie_header(&token_123, &mut rng);
        assert!(cookie.contains("_ga=GA1.1."));
        assert!(cookie.contains("__k="));
        assert!(!cookie.contains("Bearer "));
        let k_val = cookie
            .split(';')
            .map(str::trim)
            .find_map(|p| p.strip_prefix("__k="))
            .expect("__k cookie present");
        assert!(
            (AUTH_COOKIE_MIN_LEN..=AUTH_COOKIE_MAX_LEN).contains(&k_val.len()),
            "__k length {} out of [{AUTH_COOKIE_MIN_LEN}, {AUTH_COOKIE_MAX_LEN}]",
            k_val.len()
        );
        lengths.insert(k_val.len());
        let extracted = extract_auth_cookie_token(&cookie).expect("valid cookie must extract");
        assert_eq!(extracted, token_123);
    }
    // Must span almost the entire [123, 160] range (38 distinct values)
    assert!(
        lengths.len() >= 35,
        "expected wide __k length spread in [123,160], got {} distinct",
        lengths.len()
    );

    // Negative Stage 3 cases: < 123, > 160, invalid non-Base64URL char, missing __k
    assert!(extract_auth_cookie_token(&format!("__k={}", "A".repeat(122))).is_none());
    assert!(extract_auth_cookie_token(&format!("__k={}", "A".repeat(161))).is_none());
    assert!(extract_auth_cookie_token(&format!("__k={}!", "A".repeat(122))).is_none());
    assert!(extract_auth_cookie_token("_ga=GA1.1.123.456; _gid=abc").is_none());
}

#[test]
fn v1_4_browser_post_and_noise_get_headers_meet_rev3_gates() {
    let chrome_post = apply_browser_post_headers(
        Request::builder()
            .method(Method::POST)
            .uri("https://sync.example.com/api/v2/sync"),
        ResolvedFingerprint::Chrome,
        "sync.example.com",
    )
    .body(())
    .unwrap();
    assert!(
        chrome_post.headers().len() >= 14,
        "Chrome POST must have >= 14 headers, got {}",
        chrome_post.headers().len()
    );
    assert_eq!(
        chrome_post.headers().get("content-type").unwrap(),
        "application/json"
    );
    assert!(chrome_post.headers().contains_key("sec-ch-ua"));
    assert!(chrome_post.headers().contains_key("priority"));
    assert!(!chrome_post.headers().contains_key("authorization"));

    // Safari 18 profile MUST NOT emit Chrome-only `sec-ch-ua*` headers
    let safari_post = apply_browser_post_headers(
        Request::builder()
            .method(Method::POST)
            .uri("https://sync.example.com/api/v2/sync"),
        ResolvedFingerprint::Safari,
        "sync.example.com",
    )
    .body(())
    .unwrap();
    assert!(safari_post.headers().len() >= 12);
    assert!(!safari_post.headers().contains_key("sec-ch-ua"));
    assert!(
        safari_post
            .headers()
            .get("user-agent")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("Safari/605.1.15")
    );

    // Noise GET requests must match resource suffix AND carry >= 12 headers (Chrome)
    for (path, expected_dest) in [
        ("/favicon.ico", "image"),
        ("/assets/js/app.js", "script"),
        ("/assets/css/main.css", "style"),
        ("/manifest.webmanifest", "manifest"),
        ("/robots.txt", "empty"),
    ] {
        let req =
            build_noise_get_request(ResolvedFingerprint::Chrome, "sync.example.com", path).unwrap();
        assert!(
            req.headers().len() >= 12,
            "noise GET {path} has only {} headers (< 12)",
            req.headers().len()
        );
        assert_eq!(req.headers().get("sec-fetch-dest").unwrap(), expected_dest);
    }
}

#[test]
fn v1_4_settings_and_tier3_manifest_invariants() {
    assert_eq!(H2_MAX_CONCURRENT_STREAMS, 128);
    let m3 = TierManifest::v1_4_continuous();
    assert_eq!(m3.tier_id, 3);
    assert!(m3.validate_weights());
    assert_ne!(v1_4_tier_manifest_hash(), baseline_tier_manifest_hash());
    assert_ne!(v1_4_tier_manifest_hash(), v1_2_tier_manifest_hash());
}
