use bytes::{Bytes, BytesMut};
use kite_core::crypto::{
    build_aad_common, compute_server_mac_v3, decode_one_step_etag,
    derive_early_keys, encode_one_step_etag, open_auth_header_v3, open_auth_token_with_method,
    open_early_envelope_v3, seal_auth_token_deterministic_with_options, seal_early_once,
    seal_early_v3_deterministic, verify_server_mac_v3, x25519_checked, x25519_public_from_secret,
    CryptoError,
};
use kite_core::frame::{
    make_chaff_frame, make_stream_data_frame, make_stream_open_frame, make_udp_stream_open_frame,
    FrameError, FrameType, RawFrame, StreamOpenPayload, TargetAddr, FLAG_BUNDLE_OPEN, FLAG_EXT_PAD,
    FLAG_UDP,
};
use kite_core::scheduler::{
    baseline_tier_manifest_hash, v1_2_tier_manifest_hash, TierManifest, TIER_MANIFEST_V1_2_JCS,
};
use kite_core::{
    EARLY_ENVELOPE_MAX, EARLY_LEN_MAX, EARLY_LEN_MIN, PATH_SYNC_CHANNEL, PATH_SYNC_SESSION,
    PROTOCOL_VERSION, PROTOCOL_VERSION_V1_1, PROTOCOL_VERSION_V1_2,
};

fn seq_32(start: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = start.wrapping_add(i as u8);
    }
    out
}

fn seq_12(start: u8) -> [u8; 12] {
    let mut out = [0u8; 12];
    for (i, b) in out.iter_mut().enumerate() {
        *b = start.wrapping_add(i as u8);
    }
    out
}

/// K-1: Independent verification of every single frozen hex vector in Appendix A-v1.2
/// (`Kite-v1.2-3RTT首帧加密规范定稿.md` §A-v1.2: E-1, E-2, N-1..N-6).
#[test]
fn kat_v1_2_appendix_a_exact_vectors() {
    let server_priv = seq_32(0x10);
    let server_pub = x25519_public_from_secret(&server_priv);
    let ek_priv = seq_32(0x30);
    let ek_pub = x25519_public_from_secret(&ek_priv);
    let user_id: [u8; 8] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    let user_secret = seq_32(0x50);
    let nonce_auth = seq_12(0x70);
    let tls_binding = seq_32(0x00);
    let key_epoch = 0x01u8;
    let timestamp = 1_765_000_000u32; // 0x6933c340
    let authority = "sync.example.com";
    let session_token = "A".repeat(43);

    // 1. Check derived EarlyKeys against Appendix A-v1.2 hex constants
    let kem_ss = x25519_checked(&ek_priv, &server_pub).unwrap();
    let keys = derive_early_keys(
        &tls_binding,
        &ek_pub,
        &user_id,
        &kem_ss.0,
        &user_secret,
        key_epoch,
    );
    assert_eq!(
        hex::encode(keys.k_early.0),
        "1c120b551c91c5de3b4f8ce447d57a2030412eb379ef9011cc8643417a9ef775"
    );
    assert_eq!(hex::encode(keys.nonce_early), "889bb40c31ecd12af6ee0b90");
    assert_eq!(
        hex::encode(keys.k_ack.0),
        "e091c1712cf9e986edf571ee0189aa3f874552100055fc1c69a3beda4d048478"
    );

    // 2. E-1: TCP STREAM_OPEN(example.com:443, BUNDLE_OPEN, 37B HTTP GET)
    let open = StreamOpenPayload {
        addr: TargetAddr::Fqdn("example.com".to_string()),
        port: 443,
        initial_payload: Bytes::from_static(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
    };
    let open_frame = make_stream_open_frame(1, &open, 0).unwrap();
    let mut open_pt = BytesMut::new();
    open_frame.encode(&mut open_pt).unwrap();
    assert_eq!(open_pt.len(), 64);
    assert_eq!(
        hex::encode(&open_pt),
        "120000340000000100000000030b6578616d706c652e636f6d01bb474554202f20485454502f312e310d0a486f73743a206578616d706c652e636f6d0d0a0d0a"
    );

    let sealed_e1 = seal_early_v3_deterministic(
        key_epoch,
        &server_pub,
        &ek_priv,
        &user_id,
        &user_secret,
        &nonce_auth,
        timestamp,
        authority,
        PATH_SYNC_CHANNEL,
        &tls_binding,
        &open_pt,
    )
    .unwrap();

    assert_eq!(
        sealed_e1.auth_token_123,
        "ATTkLUr175SgejqEIBuInUzRp0PLJ7EbahBDio_rjlhHQM54T8iwcEYgL5Fy5KMatTV_CAsK7xnzcHFyc3R1dnd4eXp75G_oGcdeZ6gidCQkCPUAr2wPb1F4rus"
    );
    assert_eq!(
        hex::encode(&sealed_e1.raw_token[33..57]),
        "40ce784fc8b07046202f9172e4a31ab5357f080b0aef19f3"
    );
    assert_eq!(
        hex::encode(&sealed_e1.raw_token[69..92]),
        "e46fe819c75e67a82274242408f500af6c0f6f5178aeeb"
    );
    assert_eq!(sealed_e1.early_envelope.len(), 82);
    assert_eq!(
        hex::encode(&sealed_e1.early_envelope),
        "0050b49ffef34e962e46a2f58cc088695c2d21e8725d988df45958161aa76391e619d7e19798ef7e6dcf2ad0c33c218c82f0d4d874d6efa46b615ff91deb869186f6e487f69b8abfbe1ef9bffc8e6fbffcfb"
    );
    assert_eq!(
        hex::encode(sealed_e1.early_envelope_sha256),
        "ac4e1430aff30ccae11342a1b43429c37bda6922a25bbfa40b47f0da30bea3c9"
    );

    let (mac_e1_raw, mac_e1_b64) = compute_server_mac_v3(
        &sealed_e1.k_ack.0,
        &sealed_e1.aad_common,
        &session_token,
        &sealed_e1.early_envelope,
    );
    assert_eq!(
        hex::encode(mac_e1_raw),
        "8363c1a1c446c25e8c6bcb381243d2c89e76f7f12ab47c111544b998584d17a8"
    );
    assert_eq!(mac_e1_b64, "g2PBocRGwl6Ma8s4EkPSyJ529_EqtHwRFUS5mFhNF6g");
    let etag_e1 = encode_one_step_etag(&session_token, &mac_e1_b64).unwrap();
    assert_eq!(
        etag_e1,
        "\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.g2PBocRGwl6Ma8s4EkPSyJ529_EqtHwRFUS5mFhNF6g\""
    );
    let (parsed_tok, parsed_sig) = decode_one_step_etag(&etag_e1).unwrap();
    assert_eq!(parsed_tok.as_str(), session_token);
    assert_eq!(parsed_sig, mac_e1_b64);

    // Server opens E-1 and decodes strict early frame
    let opened = open_auth_header_v3(
        &sealed_e1.auth_token_123,
        authority,
        PATH_SYNC_CHANNEL,
        &tls_binding,
        timestamp as u64,
        |ep| (ep == key_epoch).then_some(server_priv),
        |uid| (*uid == user_id).then_some(user_secret),
    )
    .unwrap();
    let pt_opened = open_early_envelope_v3(&opened, &sealed_e1.early_envelope).unwrap();
    assert_eq!(&*pt_opened, &open_pt[..]);
    let decoded_frame = RawFrame::decode_v3_early_strict(&pt_opened).unwrap();
    assert_eq!(decoded_frame, open_frame);
    verify_server_mac_v3(
        &sealed_e1.k_ack.0,
        &sealed_e1.aad_common,
        &session_token,
        &sealed_e1.early_envelope_sha256,
        &mac_e1_b64,
    )
    .unwrap();

    // 3. E-2: Prewarm CHAFF_NOISE (500 x 0x00)
    let chaff = make_chaff_frame(500);
    let mut chaff_pt = BytesMut::new();
    chaff.encode(&mut chaff_pt).unwrap();
    assert_eq!(chaff_pt.len(), 512);
    let sealed_e2 = seal_early_v3_deterministic(
        key_epoch,
        &server_pub,
        &ek_priv,
        &user_id,
        &user_secret,
        &nonce_auth,
        timestamp,
        authority,
        PATH_SYNC_CHANNEL,
        &tls_binding,
        &chaff_pt,
    )
    .unwrap();
    assert_eq!(sealed_e2.early_envelope.len(), 530);
    assert_eq!(&sealed_e2.early_envelope[0..2], &[0x02, 0x10]);
    assert_eq!(
        hex::encode(&sealed_e2.early_envelope[..32]),
        "0210069fff334e962e47a2f58cc08b62395540850231fda397363517a1e026c5"
    );
    assert_eq!(
        hex::encode(&sealed_e2.early_envelope[sealed_e2.early_envelope.len() - 16..]),
        "8e1ef93b84bfc7143bf4de79e0be9b5a"
    );
    assert_eq!(
        hex::encode(sealed_e2.early_envelope_sha256),
        "8cd15971b488c38b4bd4aa4c7a2d17ab68101d42874c99930318d24c3155694b"
    );
    let (mac_e2_raw, mac_e2_b64) = compute_server_mac_v3(
        &sealed_e2.k_ack.0,
        &sealed_e2.aad_common,
        &session_token,
        &sealed_e2.early_envelope,
    );
    assert_eq!(
        hex::encode(mac_e2_raw),
        "ecac94421ae2c455dbbe697b00afc4c4b64947a67cbb31cc62414bff1eb35a86"
    );
    assert_eq!(mac_e2_b64, "7KyUQhrixFXbvml7AK_ExLZJR6Z8uzHMYkFL_x6zWoY");

    // 4. N-1: Cross-TLS-session replay fails AEAD (and K_early' matches A-v1.2)
    let tls_binding_alt = seq_32(0x20);
    let keys_alt = derive_early_keys(
        &tls_binding_alt,
        &ek_pub,
        &user_id,
        &kem_ss.0,
        &user_secret,
        key_epoch,
    );
    assert_eq!(
        hex::encode(keys_alt.k_early.0),
        "ed52d63d1d0922b4dd9f8b08ad92aea8525a0e309c43ee7c27576a0ae0323797"
    );
    assert!(open_auth_header_v3(
        &sealed_e1.auth_token_123,
        authority,
        PATH_SYNC_CHANNEL,
        &tls_binding_alt,
        timestamp as u64,
        |ep| (ep == key_epoch).then_some(server_priv),
        |uid| (*uid == user_id).then_some(user_secret),
    )
    .is_err());

    // 5. N-2: 1-bit flip in EarlyCiphertext -> AEAD fail
    let mut tampered = sealed_e1.early_envelope.clone();
    tampered[2] ^= 0x01;
    assert_eq!(
        open_early_envelope_v3(&opened, &tampered).unwrap_err(),
        CryptoError::AeadFailed
    );

    // 6. N-4 / N-5: 0x01 on POST and 0x02 on GET/POST rejected (D4)
    let v1_post = seal_auth_token_deterministic_with_options(
        key_epoch,
        &server_pub,
        &ek_priv,
        &user_id,
        &user_secret,
        &nonce_auth,
        timestamp,
        "POST",
        authority,
        PATH_SYNC_CHANNEL,
        &tls_binding,
        PROTOCOL_VERSION,
    )
    .unwrap();
    assert_eq!(
        open_auth_header_v3(
            &v1_post.auth_token_123,
            authority,
            PATH_SYNC_CHANNEL,
            &tls_binding,
            timestamp as u64,
            |ep| (ep == key_epoch).then_some(server_priv),
            |uid| (*uid == user_id).then_some(user_secret),
        )
        .err(),
        Some(CryptoError::UnsupportedVersion(PROTOCOL_VERSION))
    );
    // 0x03 on GET rejected
    let v3_get = seal_auth_token_deterministic_with_options(
        key_epoch,
        &server_pub,
        &ek_priv,
        &user_id,
        &user_secret,
        &nonce_auth,
        timestamp,
        "GET",
        authority,
        PATH_SYNC_SESSION,
        &tls_binding,
        PROTOCOL_VERSION_V1_2,
    )
    .unwrap();
    assert_eq!(
        open_auth_token_with_method(
            "GET",
            &v3_get.auth_token_123,
            authority,
            PATH_SYNC_SESSION,
            &tls_binding,
            timestamp as u64,
            |ep| (ep == key_epoch).then_some(server_priv),
            |uid| (*uid == user_id).then_some(user_secret),
        )
        .err(),
        Some(CryptoError::UnsupportedVersion(PROTOCOL_VERSION_V1_2))
    );
    // 0x02 sealing itself is rejected
    assert_eq!(
        seal_auth_token_deterministic_with_options(
            key_epoch,
            &server_pub,
            &ek_priv,
            &user_id,
            &user_secret,
            &nonce_auth,
            timestamp,
            "POST",
            authority,
            PATH_SYNC_CHANNEL,
            &tls_binding,
            PROTOCOL_VERSION_V1_1,
        )
        .err(),
        Some(CryptoError::UnsupportedVersion(PROTOCOL_VERSION_V1_1))
    );

    // 7. N-6: Attacker knowing UserSecret (computing old K_srv) CANNOT forge server_mac_v3
    let v3_old_ksrv = seal_auth_token_deterministic_with_options(
        key_epoch,
        &server_pub,
        &ek_priv,
        &user_id,
        &user_secret,
        &nonce_auth,
        timestamp,
        "POST",
        authority,
        PATH_SYNC_CHANNEL,
        &tls_binding,
        PROTOCOL_VERSION_V1_2,
    )
    .unwrap();
    let (_, forged_old_mac) = compute_server_mac_v3(
        &v3_old_ksrv.k_srv.0,
        &build_aad_common("POST", authority, PATH_SYNC_CHANNEL, &tls_binding),
        &session_token,
        &sealed_e1.early_envelope,
    );
    assert_eq!(forged_old_mac, "vIu1_T3HZZ5vUyr1u4sh8p4Ru5Tgd8J-PX2WNeTBdho");
    assert_eq!(
        verify_server_mac_v3(
            &sealed_e1.k_ack.0,
            &sealed_e1.aad_common,
            &session_token,
            &sealed_e1.early_envelope_sha256,
            &forged_old_mac,
        ),
        Err(CryptoError::InvalidServerMac)
    );

    // 8. Production one-shot API roundtrip
    let oneshot = seal_early_once(
        key_epoch,
        &server_pub,
        &user_id,
        &user_secret,
        timestamp,
        authority,
        PATH_SYNC_CHANNEL,
        &tls_binding,
        &open_pt,
    )
    .unwrap();
    let opened_os = open_auth_header_v3(
        &oneshot.auth_token_123,
        authority,
        PATH_SYNC_CHANNEL,
        &tls_binding,
        timestamp as u64,
        |ep| (ep == key_epoch).then_some(server_priv),
        |uid| (*uid == user_id).then_some(user_secret),
    )
    .unwrap();
    let pt_os = open_early_envelope_v3(&opened_os, &oneshot.early_envelope).unwrap();
    assert_eq!(&*pt_os, &open_pt[..]);
}

/// K-3: Strict single-frame EarlyPlaintext parser negatives & boundary checks (§2.3, C5).
#[test]
fn v3_strict_early_frame_parser_boundaries_and_negatives() {
    let open = StreamOpenPayload {
        addr: TargetAddr::Fqdn("example.com".to_string()),
        port: 443,
        initial_payload: Bytes::new(),
    };
    let ok_open = make_stream_open_frame(1, &open, 16).unwrap();
    let mut b = BytesMut::new();
    ok_open.encode(&mut b).unwrap();
    assert_eq!(RawFrame::decode_v3_early_strict(&b).unwrap(), ok_open);

    // Valid UDP + BUNDLE_OPEN
    let udp_open = make_udp_stream_open_frame(
        1,
        &StreamOpenPayload {
            addr: TargetAddr::Fqdn("dns.google".to_string()),
            port: 53,
            initial_payload: Bytes::from_static(b"\x01\x02\x03\x04"),
        },
        300,
    )
    .unwrap();
    assert_ne!(udp_open.flags & FLAG_UDP, 0);
    assert_ne!(udp_open.flags & FLAG_BUNDLE_OPEN, 0);
    assert_ne!(udp_open.flags & FLAG_EXT_PAD, 0);
    let mut ub = BytesMut::new();
    udp_open.encode(&mut ub).unwrap();
    assert_eq!(RawFrame::decode_v3_early_strict(&ub).unwrap(), udp_open);

    // Non-zero base padding byte -> rejected
    let mut bad_base_pad = b.clone();
    *bad_base_pad.last_mut().unwrap() = 0x01;
    assert_eq!(
        RawFrame::decode_v3_early_strict(&bad_base_pad),
        Err(FrameError::NonZeroEarlyPadding)
    );

    // Non-zero ExtPadLen padding byte -> rejected
    let mut bad_ext_pad = ub.clone();
    *bad_ext_pad.last_mut().unwrap() = 0xff;
    assert_eq!(
        RawFrame::decode_v3_early_strict(&bad_ext_pad),
        Err(FrameError::NonZeroEarlyPadding)
    );

    // 1 trailing byte -> rejected
    let mut trailing = b.clone();
    trailing.extend_from_slice(&[0x00]);
    assert_eq!(
        RawFrame::decode_v3_early_strict(&trailing),
        Err(FrameError::EarlyFrameLengthMismatch)
    );

    // Two concatenated frames -> rejected
    let mut two_frames = b.clone();
    two_frames.extend_from_slice(&b);
    assert_eq!(
        RawFrame::decode_v3_early_strict(&two_frames),
        Err(FrameError::EarlyFrameLengthMismatch)
    );

    // STREAM_DATA -> rejected
    let data = make_stream_data_frame(1, 0, Bytes::from_static(b"hi"), 0);
    let mut db = BytesMut::new();
    data.encode(&mut db).unwrap();
    assert_eq!(
        RawFrame::decode_v3_early_strict(&db),
        Err(FrameError::IllegalEarlyFrame)
    );

    // STREAM_OPEN with StreamID = 3 -> rejected
    let bad_sid = make_stream_open_frame(3, &open, 0).unwrap();
    let mut sb = BytesMut::new();
    bad_sid.encode(&mut sb).unwrap();
    assert_eq!(
        RawFrame::decode_v3_early_strict(&sb),
        Err(FrameError::IllegalEarlyFrame)
    );

    // STREAM_OPEN with StreamSeq = 1 -> rejected
    let mut bad_seq = ok_open.clone();
    bad_seq.stream_seq = 1;
    let mut q = BytesMut::new();
    bad_seq.encode(&mut q).unwrap();
    assert_eq!(
        RawFrame::decode_v3_early_strict(&q),
        Err(FrameError::IllegalEarlyFrame)
    );

    // STREAM_OPEN with reserved flag bit 3 (0x08) -> rejected
    let mut raw_bit3 = b.clone();
    raw_bit3[0] |= 0x08;
    assert_eq!(
        RawFrame::decode_v3_early_strict(&raw_bit3),
        Err(FrameError::ReservedFlagSet(raw_bit3[0] & 0x0f))
    );

    // CHAFF_NOISE with non-zero payload -> rejected
    let chaff = make_chaff_frame(32);
    let mut cb = BytesMut::new();
    chaff.encode(&mut cb).unwrap();
    assert_eq!(
        RawFrame::decode_v3_early_strict(&cb).unwrap().frame_type,
        FrameType::ChaffNoise
    );
    cb[12 + 5] = 0x42;
    assert_eq!(
        RawFrame::decode_v3_early_strict(&cb),
        Err(FrameError::NonZeroEarlyChaffPayload)
    );

    // Envelope length bounds sanity
    assert_eq!(EARLY_LEN_MIN, 28);
    assert_eq!(EARLY_LEN_MAX, 16_373);
    assert_eq!(EARLY_ENVELOPE_MAX, 16_375);
}

/// Independent JCS hash check for TierManifest v1.2 low-overhead (`tier_id: 2`).
#[test]
fn v1_2_tier_manifest_independent_jcs_hash() {
    let m1 = TierManifest::baseline_v1();
    let m2 = TierManifest::v1_2_low_overhead();
    assert_eq!(m1.tier_id, 1);
    assert_eq!(m2.tier_id, 2);
    assert!(m2.validate_weights());
    assert_ne!(m1.jcs_hash, m2.jcs_hash);
    assert_eq!(m1.jcs_hash, baseline_tier_manifest_hash());
    assert_eq!(m2.jcs_hash, v1_2_tier_manifest_hash());
    assert!(TIER_MANIFEST_V1_2_JCS.contains("\"tier_id\":2"));
}

/// R-1 regression test (P0 #1): when GlobalCreditBudget is saturated and returns delta == 0,
/// RecvCreditLedger advances `next_fallback_deadline()` with exponential backoff (100->200->400->800->1000ms)
/// and NEVER leaves a stale past deadline (eliminating 98% CPU busy-loop at 10k connections!).
#[test]
fn v1_2_r1_saturated_budget_exponential_backoff_no_spin() {
    use kite_core::credit::{
        GlobalCreditBudget, INIT_STREAM_CREDIT, MAX_STREAM_CREDIT_V1_2, RecvCreditLedger,
    };
    use std::time::{Duration, Instant};

    let budget = GlobalCreditBudget::new();
    // Saturate memory_current above 550 MiB enter threshold so normal expansion returns delta == 0
    budget.update_memory_sample(600 * 1024 * 1024);
    assert!(budget.is_high_watermark());

    let t0 = Instant::now();
    let mut ledger = RecvCreditLedger::new_with_max(t0, MAX_STREAM_CREDIT_V1_2);
    // Receive and deliver 64 KiB -> live_ceiling is 256 KiB - 64 KiB = 192 KiB; first grant returns 64 KiB to INIT_STREAM_CREDIT
    ledger.on_receive_payload(64 * 1024).unwrap();
    ledger.on_deliver_upper(64 * 1024).unwrap();
    let (delta_fb, eff_fb) = budget.try_reserve_grant_for_target(
        ledger.live_ceiling(),
        ledger.desired_target_window(false),
        ledger.max_credit,
    );
    assert_eq!(delta_fb, 64 * 1024);
    assert_eq!(eff_fb, INIT_STREAM_CREDIT);
    ledger.commit_grant(delta_fb, eff_fb, t0);

    // Now suppose live_ceiling is ALREADY >= INIT_STREAM_CREDIT (e.g., expanded earlier to 512 KiB before HW)
    // and then HW enters while 1 KiB is consumed -> delta == 0!
    budget.update_memory_sample(100 * 1024 * 1024); // exit HW briefly to grow window to 512 KiB
    let (grow_delta, grow_eff) = budget.try_reserve_grant_for_target(
        ledger.live_ceiling(),
        512 * 1024,
        ledger.max_credit,
    );
    assert_eq!(grow_delta, 256 * 1024);
    ledger.commit_grant(grow_delta, grow_eff, t0);

    budget.update_memory_sample(600 * 1024 * 1024); // re-enter HW!
    ledger.on_receive_payload(1024).unwrap();
    ledger.on_deliver_upper(1024).unwrap();
    let t1 = t0 + Duration::from_millis(120);
    assert!(ledger.should_replenish_auto(t1));

    let expected_ms = [100u64, 200, 400, 800, 1000, 1000];
    let mut cur = t1;
    for &ms in &expected_ms {
        let (d, _) = budget.try_reserve_grant_for_target(
            ledger.live_ceiling(),
            ledger.desired_target_window(false),
            ledger.max_credit,
        );
        assert_eq!(d, 0);
        ledger.record_grant_deferred(cur);
        let dl = ledger.next_fallback_deadline().unwrap();
        assert!(
            dl >= cur + Duration::from_millis(ms),
            "deadline must strictly advance by >= {ms}ms to prevent spin"
        );
        // Must NOT trigger before deadline
        assert!(!ledger.should_replenish_auto(cur + Duration::from_millis(ms / 2)));
        cur = dl;
    }

    // Exiting HW + resetting backoff immediately allows expansion again
    ledger.reset_retry_backoff();
    assert!(ledger.should_replenish_auto(cur));
}

/// P0 #3 regression test: 1,000 rounds of partial `UdpBoundedQueue::take_bytes` + aggressive
/// head-drop overflow & expiry MUST NEVER drop the remainder of a half-sent `UdpRecord`!
#[test]
fn v1_2_udp_partial_record_head_drop_zero_desync() {
    use kite_core::udp::{UdpBoundedQueue, UdpPacket, UdpRecordDecoder};
    use std::net::Ipv4Addr;
    use std::time::{Duration, Instant};

    let mut q = UdpBoundedQueue::with_limits(4096, Duration::from_millis(50));
    let mut dec = UdpRecordDecoder::new(true);
    let mut now = Instant::now();
    let mut decoded_count = 0usize;

    for i in 0..1_000u32 {
        let pkt = UdpPacket {
            addr: TargetAddr::Ipv4(Ipv4Addr::new(8, 8, 8, (i % 250 + 1) as u8)),
            port: 53 + (i % 100) as u16,
            payload: Bytes::from(vec![(i & 0xff) as u8; 600]),
        };
        let encoded = pkt.encode_to_bytes().unwrap();
        q.push_record(encoded, now);

        // Take a tiny partial slice (e.g. 113 bytes < 609B record), then flood queue & advance time past max_age!
        if let Some(chunk) = q.take_bytes(113, now) {
            dec.push_bytes(&chunk);
        }
        now += Duration::from_millis(60); // exceeds 50ms max_age!
        for j in 0..10u8 {
            let flood = UdpPacket {
                addr: TargetAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1)),
                port: 53,
                payload: Bytes::from(vec![j; 700]),
            };
            q.push_record(flood.encode_to_bytes().unwrap(), now);
        }
        // Drain a bit more; decoder MUST NEVER error!
        while let Some(chunk) = q.take_bytes(257, now) {
            dec.push_bytes(&chunk);
            while let Some((out, _)) = dec.try_decode_next().expect("NEVER desync / ProtoErr!") {
                assert!(out.payload.len() == 600 || out.payload.len() == 700);
                decoded_count += 1;
            }
        }
    }
    dec.check_clean_fin()
        .expect("all started records must terminate cleanly with 0 trailing bytes");
    assert!(decoded_count > 500);
}

/// P0 #8 (F-3) & P1 #9 (16 MiB credit ceiling for 0x03 vs 4 MiB for 0x01):
/// Malformed `FLAG_UDP + BUNDLE_OPEN` initial payload returns `STREAM_RST(ProtoErr)`
/// with ZERO `STREAM_CREDIT`, ZERO active streams, and ZERO residual `ΣG`!
#[test]
fn v1_2_f3_malformed_udp_bundle_open_zero_credit_zero_residual_and_16mib_cap() {
    use kite_core::credit::{INIT_STREAM_CREDIT, MAX_STREAM_CREDIT, MAX_STREAM_CREDIT_V1_2};
    use kite_core::frame::{make_stream_credit_frame, ErrCode};
    use kite_core::validator::{CarrierValidator, EndpointRole, ValidationAction};
    use std::net::Ipv4Addr;
    use std::time::Instant;

    let mut srv =
        CarrierValidator::new_with_version(EndpointRole::Server, None, PROTOCOL_VERSION_V1_2);
    let now = Instant::now();

    // 1. Malformed AddrType = 0x99 inside FLAG_UDP + BUNDLE_OPEN
    let bad_open = make_udp_stream_open_frame(
        1,
        &StreamOpenPayload {
            addr: TargetAddr::Ipv4(Ipv4Addr::new(8, 8, 8, 8)),
            port: 53,
            initial_payload: Bytes::from_static(&[0x99, 1, 2, 3, 4, 0, 53, 0, 1, 0xAA]),
        },
        0,
    )
    .unwrap();
    let act = srv.validate_frame(bad_open, now, 1_765_000_000);
    assert_eq!(
        act,
        ValidationAction::StreamRst {
            stream_id: 1,
            err_code: ErrCode::ProtoErr
        }
    );
    assert!(srv.active_streams.is_empty());
    assert_eq!(srv.total_granted_unconsumed(), 0);
    assert_eq!(srv.max_seen, 1);
    assert_eq!(srv.expected_next_odd, 3);

    // 2. Truncated UdpRecord inside FLAG_UDP + BUNDLE_OPEN -> ProtoErr, zero residual
    let trunc_open = make_udp_stream_open_frame(
        3,
        &StreamOpenPayload {
            addr: TargetAddr::Ipv4(Ipv4Addr::new(8, 8, 8, 8)),
            port: 53,
            initial_payload: Bytes::from_static(&[0x01, 8, 8, 8, 8, 0, 53, 0, 10, 0xAA, 0xBB]),
        },
        0,
    )
    .unwrap();
    assert_eq!(
        srv.validate_frame(trunc_open, now, 1_765_000_000),
        ValidationAction::StreamRst {
            stream_id: 3,
            err_code: ErrCode::ProtoErr
        }
    );
    assert!(srv.active_streams.is_empty());
    assert_eq!(srv.total_granted_unconsumed(), 0);

    // 3. Valid TCP open on 0x03 accepts STREAM_CREDIT up to MAX_STREAM_CREDIT_V1_2 (32 MiB since v1.8.1)!
    let good_open = make_stream_open_frame(
        5,
        &StreamOpenPayload {
            addr: TargetAddr::Ipv4(Ipv4Addr::new(93, 184, 216, 34)),
            port: 443,
            initial_payload: Bytes::new(),
        },
        0,
    )
    .unwrap();
    assert!(matches!(
        srv.validate_frame(good_open, now, 1_765_000_000),
        ValidationAction::StreamOpened { stream_id: 5, .. }
    ));
    let delta_16m = MAX_STREAM_CREDIT_V1_2 - INIT_STREAM_CREDIT;
    let act_16m = srv.validate_frame(make_stream_credit_frame(5, delta_16m), now, 1_765_000_000);
    assert_eq!(
        act_16m,
        ValidationAction::StreamCredit {
            stream_id: 5,
            delta: delta_16m,
            new_send_credit: MAX_STREAM_CREDIT_V1_2
        }
    );

    // 4. v1.0 (0x01) still strictly caps STREAM_CREDIT at 4 MiB!
    let mut srv_v1 =
        CarrierValidator::new_with_version(EndpointRole::Server, None, PROTOCOL_VERSION);
    let open_v1 = make_stream_open_frame(
        1,
        &StreamOpenPayload {
            addr: TargetAddr::Ipv4(Ipv4Addr::new(93, 184, 216, 34)),
            port: 443,
            initial_payload: Bytes::new(),
        },
        0,
    )
    .unwrap();
    assert!(matches!(
        srv_v1.validate_frame(open_v1, now, 1_765_000_000),
        ValidationAction::StreamOpened { stream_id: 1, .. }
    ));
    let over_4m = MAX_STREAM_CREDIT - INIT_STREAM_CREDIT + 1;
    assert_eq!(
        srv_v1.validate_frame(make_stream_credit_frame(1, over_4m), now, 1_765_000_000),
        ValidationAction::StreamRst {
            stream_id: 1,
            err_code: ErrCode::ProtoErr
        }
    );
}


/// v1.8.1 dynamic single-stream window: a stream alone on its connection may ramp to the
/// full 32 MiB `MAX_STREAM_CREDIT_V1_2`, while two or more active streams stay capped at
/// `MAX_SHARED_STREAM_CREDIT` (16 MiB) so the per-connection worst case does not grow.
#[test]
fn v1_8_1_dynamic_single_stream_window_cap() {
    use kite_core::credit::{MAX_SHARED_STREAM_CREDIT, MAX_STREAM_CREDIT_V1_2, RecvCreditLedger};
    use std::time::Instant;

    assert_eq!(MAX_STREAM_CREDIT_V1_2, 32 * 1024 * 1024);
    assert_eq!(MAX_SHARED_STREAM_CREDIT, 16 * 1024 * 1024);
    const { assert!(kite_core::H2_V1_2_INITIAL_STREAM_WINDOW > MAX_STREAM_CREDIT_V1_2) };
    const { assert!(kite_core::H2_V1_2_INITIAL_CONN_WINDOW >= kite_core::H2_V1_2_INITIAL_STREAM_WINDOW) };

    let t0 = Instant::now();
    let ledger = RecvCreditLedger::new_with_max(t0, MAX_STREAM_CREDIT_V1_2);
    // First grant with ample headroom.
    assert_eq!(ledger.desired_target_window_scaled(true, 1, true), MAX_STREAM_CREDIT_V1_2);
    assert_eq!(ledger.desired_target_window_scaled(true, 2, true), MAX_SHARED_STREAM_CREDIT);
    assert_eq!(ledger.desired_target_window_scaled(true, 8, true), 8 * 1024 * 1024);

    // Bulk ramp after consumption.
    let mut ledger = RecvCreditLedger::new_with_max(t0, MAX_STREAM_CREDIT_V1_2);
    ledger.on_receive_payload(128 * 1024).unwrap();
    ledger.on_deliver_upper(128 * 1024).unwrap();
    assert!(ledger.consumed_unreported > 0);
    assert_eq!(
        ledger.desired_target_window_scaled(false, 1, true),
        8 * 1024 * 1024,
        "lone stream ramps by at least 8 MiB per grant"
    );
    for n in [2usize, 3, 8, 64] {
        assert!(ledger.desired_target_window_scaled(false, n, true) <= MAX_SHARED_STREAM_CREDIT);
        assert!(ledger.desired_target_window_scaled(true, n, false) <= MAX_SHARED_STREAM_CREDIT);
    }
}
