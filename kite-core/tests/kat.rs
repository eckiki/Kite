//! Exhaustive Appendix A KAT, 4-step validator, credit ledger, scheduler, and SSRF tests.
//! Every single hex byte matches `docs/kite_v1_rfc.md` Appendix A (four-party verified & frozen).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use sha2::{Digest, Sha256};

use kite_core::credit::{
    HighWatermarkState, INIT_STREAM_CREDIT, MAX_STREAM_CREDIT, RecvCreditLedger,
    SendCreditLedger, select_mem_evict_victims,
};
use kite_core::crypto::{
    CryptoError, build_aad_common, build_profile_sig_input, compute_server_mac,
    decode_auth_response_json, encode_auth_response_json, hkdf_expand, hkdf_extract,
    normalize_authority, open_auth_token, seal_auth_token_deterministic, sign_profile_push,
    tls13_exporter_sha256, verify_profile_push_sig, verify_server_mac, x25519_checked,
    x25519_public_from_secret,
};
use kite_core::frame::{
    ErrCode, FrameError, FrameType, RawFrame, StreamOpenPayload, TargetAddr,
    make_stream_credit_frame, make_stream_data_frame, make_stream_open_frame,
    make_stream_rst_frame,
};
use kite_core::scheduler::{
    PendingAdmissionQueue, ShapingState, TIER_MANIFEST_V1_JCS, TierManifest, TrafficScheduler,
    baseline_tier_manifest_hash,
};
use kite_core::ssrf::is_blocked_ip;
use kite_core::validator::{
    CarrierValidator, EndpointRole, ProfileVerifyContext, ValidationAction,
};
use kite_core::{
    EXPORTER_LABEL, HIGH_WATERMARK_ENTER_BYTES, HIGH_WATERMARK_EXIT_BYTES, INFO_AUTH_KEY,
    INFO_LOC_KEY, INFO_LOC_NONCE, INFO_SRV_MAC, PATH_SYNC_SESSION,
};

fn decode_hex_arr<const N: usize>(s: &str) -> [u8; N] {
    let v = hex::decode(s).expect("valid hex");
    assert_eq!(v.len(), N);
    let mut out = [0u8; N];
    out.copy_from_slice(&v);
    out
}

#[test]
fn kat_a1_full_two_step_kem_auth_and_server_mac() {
    let key_epoch: u8 = 0x01;
    let user_id: [u8; 8] = decode_hex_arr("0102030405060708");
    let timestamp: u32 = 1_765_000_000; // 0x6933c340
    let authority_norm = normalize_authority("SYNC.EXAMPLE.COM:443").unwrap();
    assert_eq!(authority_norm, "sync.example.com");

    let srv_priv: [u8; 32] =
        decode_hex_arr("101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f");
    let ek_priv: [u8; 32] =
        decode_hex_arr("303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f");
    let user_secret: [u8; 32] =
        decode_hex_arr("505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f");
    let nonce_auth: [u8; 12] = decode_hex_arr("707172737475767778797a7b");
    let tls_binding: [u8; 32] =
        decode_hex_arr("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");

    // Public keys & KEM shared secret
    let srv_pub = x25519_public_from_secret(&srv_priv);
    assert_eq!(
        hex::encode(srv_pub),
        "d89e3bad79437dbed9f843418304f460ff05c7fe81fe4a9577a804cb9367ff66"
    );
    let ek_pub = x25519_public_from_secret(&ek_priv);
    assert_eq!(
        hex::encode(ek_pub),
        "34e42d4af5ef94a07a3a84201b889d4cd1a743cb27b11b6a10438a8feb8e5847"
    );
    let kem_ss = x25519_checked(&ek_priv, &srv_pub).unwrap();
    assert_eq!(
        hex::encode(kem_ss.0),
        "6e3c33b4c96fcb38dfa7862eae5bb902fe66cc2a41ca553280ded9dc363c852f"
    );

    // Intermediate HKDF outputs
    let mut salt_loc = Vec::new();
    salt_loc.extend_from_slice(&tls_binding);
    salt_loc.extend_from_slice(&ek_pub);
    let prk_loc = hkdf_extract(&salt_loc, &kem_ss.0);
    assert_eq!(
        hex::encode(prk_loc),
        "d9641c6595808a048d0c3be8718fe7113932c0cd514bbbf484e7f0d5bfc47975"
    );
    let k_loc = hkdf_expand(&prk_loc, &[INFO_LOC_KEY, &[key_epoch]].concat(), 32);
    assert_eq!(
        hex::encode(&k_loc),
        "90df807b4cbe2bd482e5ddbeb1f7090a04a88440c13e6af01d509a8005892a45"
    );
    let nonce_loc = hkdf_expand(&prk_loc, &[INFO_LOC_NONCE, &[key_epoch]].concat(), 12);
    assert_eq!(hex::encode(&nonce_loc), "d2139a50e2906709c0fd0175");

    let mut salt_auth = Vec::new();
    salt_auth.extend_from_slice(&tls_binding);
    salt_auth.extend_from_slice(&ek_pub);
    salt_auth.extend_from_slice(&user_id);
    let prk_auth = hkdf_extract(&salt_auth, &user_secret);
    assert_eq!(
        hex::encode(prk_auth),
        "881cfed3c96426db4f74ddc6db317042e52d1a3ccf715f61f77bc6838dcb41fb"
    );
    let k_auth = hkdf_expand(&prk_auth, &[INFO_AUTH_KEY, &[key_epoch]].concat(), 32);
    assert_eq!(
        hex::encode(&k_auth),
        "aa1bc737f4c7415d912c73e50d61758a3d16fcc3c20ea499506eed78e553ebf6"
    );
    let k_srv = hkdf_expand(&prk_auth, &[INFO_SRV_MAC, &[key_epoch]].concat(), 32);
    assert_eq!(
        hex::encode(&k_srv),
        "2141b4fb443a6023b710005ae46fde76552474b9d28684289013ea1efdf6d22e"
    );

    // AAD_common (75B)
    let aad = build_aad_common("GET", &authority_norm, PATH_SYNC_SESSION, &tls_binding);
    assert_eq!(aad.len(), 75);
    assert_eq!(
        hex::encode(&aad),
        "0003474554001073796e632e6578616d706c652e636f6d00102f76312f73796e632f73657373696f6e0020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    );

    // Deterministic seal -> EncUserID, AuthBody, RawToken, AuthToken
    let sealed = seal_auth_token_deterministic(
        key_epoch,
        &srv_pub,
        &ek_priv,
        &user_id,
        &user_secret,
        &nonce_auth,
        timestamp,
        &authority_norm,
        PATH_SYNC_SESSION,
        &tls_binding,
    )
    .unwrap();

    assert_eq!(
        hex::encode(&sealed.raw_token[33..57]),
        "40ce784fc8b07046a19a6d74ba389d46854112bb80d643a4"
    );
    assert_eq!(
        hex::encode(&sealed.raw_token[69..92]),
        "e66fe819c75e676c215e607b640a86d42ed5bdba414613"
    );
    assert_eq!(
        hex::encode(sealed.raw_token),
        "0134e42d4af5ef94a07a3a84201b889d4cd1a743cb27b11b6a10438a8feb8e584740ce784fc8b07046a19a6d74ba389d46854112bb80d643a4707172737475767778797a7be66fe819c75e676c215e607b640a86d42ed5bdba414613"
    );
    assert_eq!(
        sealed.auth_token_123,
        "ATTkLUr175SgejqEIBuInUzRp0PLJ7EbahBDio_rjlhHQM54T8iwcEahmm10ujidRoVBEruA1kOkcHFyc3R1dnd4eXp75m_oGcdeZ2whXmB7ZAqG1C7VvbpBRhM"
    );
    assert_eq!(hex::encode(sealed.k_srv.0), hex::encode(&k_srv));

    // Server open round-trip
    let opened = open_auth_token(
        &sealed.auth_token_123,
        &authority_norm,
        PATH_SYNC_SESSION,
        &tls_binding,
        timestamp as u64,
        |ep| if ep == 0x01 { Some(srv_priv) } else { None },
        |uid| if uid == &user_id { Some(user_secret) } else { None },
    )
    .unwrap();
    assert_eq!(opened.user_id, user_id);
    assert_eq!(opened.timestamp, timestamp);
    assert_eq!(opened.k_srv.0, sealed.k_srv.0);

    // server_mac & canonical 121B 200 OK JSON
    let test_session_token = "A".repeat(43);
    let (mac_raw, mac_b64) =
        compute_server_mac(&opened.k_srv.0, &opened.aad_common, &test_session_token);
    assert_eq!(
        hex::encode(mac_raw),
        "d805f048c8a923f60b44ef0284207c5b22b4bd8c4b43be2d3c25e476784a856d"
    );
    assert_eq!(mac_b64, "2AXwSMipI_YLRO8ChCB8WyK0vYxLQ74tPCXkdnhKhW0");
    verify_server_mac(&sealed.k_srv.0, &sealed.aad_common, &test_session_token, &mac_b64).unwrap();

    let json = encode_auth_response_json(&test_session_token, &mac_b64).unwrap();
    assert_eq!(json.len(), 121);
    assert_eq!(
        json,
        r#"{"status":"ok","token":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","sig":"2AXwSMipI_YLRO8ChCB8WyK0vYxLQ74tPCXkdnhKhW0"}"#
    );
    let (parsed_tok, parsed_sig) = decode_auth_response_json(json.as_bytes()).unwrap();
    assert_eq!(parsed_tok.as_str(), test_session_token);
    assert_eq!(parsed_sig, mac_b64);

    // X1 & X2 low-order point rejections (RFC 7748 §6.1)
    let x1_zero = [0u8; 32];
    let x2_order8: [u8; 32] =
        decode_hex_arr("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800");
    assert_eq!(x25519_checked(&srv_priv, &x1_zero).unwrap_err(), CryptoError::LowOrderPoint);
    assert_eq!(x25519_checked(&srv_priv, &x2_order8).unwrap_err(), CryptoError::LowOrderPoint);
}

#[test]
fn kat_a2_profile_push_pure_ed25519_and_negatives_p1_to_p4() {
    let authority_norm = "sync.example.com";
    let auth_hash = Sha256::digest(authority_norm.as_bytes());
    assert_eq!(
        hex::encode(auth_hash),
        "b4384b0789535ee953075af33fc577997c039a85b984da19029bccb5b525ede2"
    );

    let manifest_hash = baseline_tier_manifest_hash();
    assert_eq!(
        hex::encode(manifest_hash),
        "a9650318d07179e0504d30ff0a9aa4473f059750b58fbbec7b2cf7a5e60fc3d6"
    );
    assert!(TierManifest::baseline_v1().validate_weights());
    assert_eq!(
        hex::encode(Sha256::digest(TIER_MANIFEST_V1_JCS.as_bytes())),
        "a9650318d07179e0504d30ff0a9aa4473f059750b58fbbec7b2cf7a5e60fc3d6"
    );

    let sig_input = build_profile_sig_input(1, 1_765_000_000, 1, authority_norm, &manifest_hash);
    assert_eq!(
        hex::encode(sig_input),
        "6b697465312d70726f66696c652d7631000000016933c34000020001b4384b0789535ee953075af33fc577997c039a85b984da19029bccb5b525ede2a9650318d07179e0504d30ff0a9aa4473f059750b58fbbec7b2cf7a5e60fc3d6"
    );

    let ed_seed: [u8; 32] =
        decode_hex_arr("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    let (ed_pub, ed_sig, payload_76) =
        sign_profile_push(&ed_seed, 1, 1_765_000_000, 1, authority_norm, &manifest_hash);
    assert_eq!(
        hex::encode(ed_pub),
        "cd14b37f956e953194ff7fb73b3d81dcc561d61a7538094b7c3e1a643ee5f3aa"
    );
    assert_eq!(
        hex::encode(ed_sig),
        "c811dcade2cf3558fed2b70659e898e18d92487e63e2430552e5133a880ffdbdd4dba12247c9dfd7022ce649b987947f7f49d764d5c58c832447a29c8f570f03"
    );
    assert_eq!(
        hex::encode(payload_76),
        "000000016933c34000020001c811dcade2cf3558fed2b70659e898e18d92487e63e2430552e5133a880ffdbdd4dba12247c9dfd7022ce649b987947f7f49d764d5c58c832447a29c8f570f03"
    );

    verify_profile_push_sig(
        &ed_pub,
        None,
        1,
        1_765_000_000,
        1,
        authority_norm,
        &manifest_hash,
        &ed_sig,
    )
    .unwrap();

    // P1: wrong authority -> Step 1 fatal
    assert_eq!(
        verify_profile_push_sig(
            &ed_pub,
            None,
            1,
            1_765_000_000,
            1,
            "evil.example.com",
            &manifest_hash,
            &ed_sig
        )
        .unwrap_err(),
        CryptoError::InvalidSignature
    );

    // P2: wrong TierManifestHash -> Step 1 fatal
    let mut wrong_hash = manifest_hash;
    wrong_hash[0] ^= 0xff;
    assert_eq!(
        verify_profile_push_sig(
            &ed_pub,
            None,
            1,
            1_765_000_000,
            1,
            authority_norm,
            &wrong_hash,
            &ed_sig
        )
        .unwrap_err(),
        CryptoError::InvalidSignature
    );

    // P3: exact 90B hex (BodyLen=4, 64B all-zero sig) -> Step 1 fatal before allocating/accepting
    let p3_bytes = hex::decode(
        "9000004e0000000000000000000000016933c34000040001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    )
    .unwrap();
    assert_eq!(p3_bytes.len(), 90);
    let mut p3_buf = BytesMut::from(&p3_bytes[..]);
    assert_eq!(
        RawFrame::try_decode(&mut p3_buf).unwrap_err(),
        FrameError::InvalidControlPayloadLen
    );

    // P4: version rollback (persisted=2, recv=1 -> Step 1 fatal; persisted=1, recv=1 -> silent no-op)
    let mut known_tiers = HashMap::new();
    known_tiers.insert(1u16, manifest_hash);

    let make_valid_profile_frame = || RawFrame {
        frame_type: FrameType::ProfilePush,
        flags: 0,
        stream_id: 0,
        stream_seq: 0,
        ext_type: None,
        payload: Bytes::copy_from_slice(&payload_76),
        pad_len: 0,
    };

    // Equal version (persisted=1, recv=1) -> silent no-op after verify
    let mut v_eq = CarrierValidator::new(
        EndpointRole::Client,
        Some(ProfileVerifyContext {
            authority_norm: authority_norm.to_string(),
            primary_pub: ed_pub,
            backup_pub: None,
            known_tiers: known_tiers.clone(),
            persisted_ver: 1,
            disabled: false,
        }),
    );
    assert_eq!(
        v_eq.validate_frame(make_valid_profile_frame(), Instant::now(), 1_765_000_000),
        ValidationAction::SilentDrop
    );

    // Rollback (persisted=2, recv=1) -> Step 1 ConnectionFatal
    let mut v_rb = CarrierValidator::new(
        EndpointRole::Client,
        Some(ProfileVerifyContext {
            authority_norm: authority_norm.to_string(),
            primary_pub: ed_pub,
            backup_pub: None,
            known_tiers,
            persisted_ver: 2,
            disabled: false,
        }),
    );
    assert!(matches!(
        v_rb.validate_frame(make_valid_profile_frame(), Instant::now(), 1_765_000_000),
        ValidationAction::ConnectionFatal(_)
    ));
}

#[test]
fn kat_a2_1_rfc8446_tls13_exporter() {
    let ems: [u8; 32] =
        decode_hex_arr("a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf");
    let binding = tls13_exporter_sha256(&ems, EXPORTER_LABEL, b"");
    assert_eq!(
        hex::encode(binding),
        "d85accd0cc7ede02718c626cf758bac85066b81f22863d76c538252d2ac73681"
    );
}

#[test]
fn kat_a3_wire_frames_ledger_tombstone_and_trajectories() {
    let now = Instant::now();
    let now_unix = 1_765_000_000u64;

    // Frame 1 (C -> S, OPEN(BUNDLE_OPEN=1), example.com:443, 5B initial payload, 32B)
    let f1 = make_stream_open_frame(
        1,
        &StreamOpenPayload {
            addr: TargetAddr::Fqdn("example.com".to_string()),
            port: 443,
            initial_payload: Bytes::from_static(&[0x16, 0x03, 0x01, 0x00, 0x05]),
        },
        0,
    )
    .unwrap();
    let mut f1_bytes = BytesMut::new();
    f1.encode(&mut f1_bytes).unwrap();
    assert_eq!(f1_bytes.len(), 32);
    assert_eq!(
        hex::encode(&f1_bytes),
        "120000140000000100000000030b6578616d706c652e636f6d01bb1603010005"
    );

    // Server validates Frame 1 -> max_seen=1, expected_next_odd=3, (G,P,C)=(262139, 5, 0)
    let mut srv = CarrierValidator::new(EndpointRole::Server, None);
    let mut cli = CarrierValidator::new(EndpointRole::Client, None);
    assert_eq!(cli.claim_client_stream_id(5, now), Some(Ok(1)));

    let decoded_f1 = RawFrame::try_decode(&mut f1_bytes).unwrap().unwrap();
    assert!(matches!(
        srv.validate_frame(decoded_f1, now, now_unix),
        ValidationAction::StreamOpened { stream_id: 1, .. }
    ));
    assert_eq!(srv.max_seen, 1);
    assert_eq!(srv.expected_next_odd, 3);
    {
        let st = srv.active_streams.get(&1).unwrap();
        assert_eq!(st.recv_credit.granted_unconsumed, 262_139);
        assert_eq!(st.recv_credit.received_pending, 5);
        assert_eq!(st.recv_credit.consumed_unreported, 0);
    }

    // Branch 2b (before upper delivery: G=262139, P=5, C=0) -> Delta = 3,932,160 (0x003c0000)
    {
        let st = srv.active_streams.get(&1).unwrap();
        let (delta_2b, _) = st.recv_credit.compute_grant_delta(0, 262_139, false);
        assert_eq!(delta_2b, 3_932_160);
        let f2b = make_stream_credit_frame(1, delta_2b);
        let mut b = BytesMut::new();
        f2b.encode(&mut b).unwrap();
        assert_eq!(hex::encode(&b), "700000040000000100000000003c0000");
    }

    // Branch 2a (after upper delivery of 5B: G=262139, P=0, C=5) -> Delta = 3,932,165 (0x003c0005)
    let delta_2a = {
        let st = srv.active_streams.get_mut(&1).unwrap();
        st.recv_credit.on_deliver_upper(5).unwrap();
        assert_eq!(
            (
                st.recv_credit.granted_unconsumed,
                st.recv_credit.received_pending,
                st.recv_credit.consumed_unreported
            ),
            (262_139, 0, 5)
        );
        let (d, eff) = st.recv_credit.compute_grant_delta(0, 262_139, false);
        assert_eq!(d, 3_932_165);
        st.recv_credit.commit_grant(d, eff, now);
        assert_eq!(
            (
                st.recv_credit.granted_unconsumed,
                st.recv_credit.received_pending,
                st.recv_credit.consumed_unreported
            ),
            (4_194_304, 0, 0)
        );
        d
    };
    let f2a = make_stream_credit_frame(1, delta_2a);
    let mut b2a = BytesMut::new();
    f2a.encode(&mut b2a).unwrap();
    assert_eq!(hex::encode(&b2a), "700000040000000100000000003c0005");

    // Client receives Frame 2a -> send_credit = 4,194,304
    let dec_2a = RawFrame::try_decode(&mut b2a).unwrap().unwrap();
    assert_eq!(
        cli.validate_frame(dec_2a, now, now_unix),
        ValidationAction::StreamCredit {
            stream_id: 1,
            delta: 3_932_165,
            new_send_credit: 4_194_304
        }
    );

    // Frame 1b (C -> S, Seq=1, 4B "ping", 16B)
    let f1b = make_stream_data_frame(1, 1, Bytes::from_static(b"ping"), 0);
    let mut b1b = BytesMut::new();
    f1b.encode(&mut b1b).unwrap();
    assert_eq!(b1b.len(), 16);
    assert_eq!(hex::encode(&b1b), "20000004000000010000000170696e67");
    let dec_1b = RawFrame::try_decode(&mut b1b).unwrap().unwrap();
    assert!(matches!(
        srv.validate_frame(dec_1b, now, now_unix),
        ValidationAction::StreamData { stream_id: 1, stream_seq: 1, .. }
    ));
    {
        let st = srv.active_streams.get_mut(&1).unwrap();
        assert_eq!(
            (st.recv_credit.granted_unconsumed, st.recv_credit.received_pending, st.recv_credit.consumed_unreported),
            (4_194_300, 4, 0)
        );
        st.recv_credit.on_deliver_upper(4).unwrap();
        assert_eq!(
            (st.recv_credit.granted_unconsumed, st.recv_credit.received_pending, st.recv_credit.consumed_unreported),
            (4_194_300, 0, 4)
        );
    }

    // Frame 2c-pre (S -> C, Seq=0, 10B 00..09, 22B)
    let f2c_pre = make_stream_data_frame(
        1,
        0,
        Bytes::from_static(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]),
        0,
    );
    let mut b2c_pre = BytesMut::new();
    f2c_pre.encode(&mut b2c_pre).unwrap();
    assert_eq!(b2c_pre.len(), 22);
    assert_eq!(
        hex::encode(&b2c_pre),
        "2000000a000000010000000000010203040506070809"
    );
    let dec_2c_pre = RawFrame::try_decode(&mut b2c_pre).unwrap().unwrap();
    assert!(matches!(
        cli.validate_frame(dec_2c_pre, now, now_unix),
        ValidationAction::StreamData { stream_id: 1, stream_seq: 0, .. }
    ));
    let delta_2c = {
        let st = cli.active_streams.get_mut(&1).unwrap();
        assert_eq!(
            (st.recv_credit.granted_unconsumed, st.recv_credit.received_pending, st.recv_credit.consumed_unreported),
            (262_134, 10, 0)
        );
        st.recv_credit.on_deliver_upper(10).unwrap();
        assert_eq!(
            (st.recv_credit.granted_unconsumed, st.recv_credit.received_pending, st.recv_credit.consumed_unreported),
            (262_134, 0, 10)
        );
        let (d, eff) = st.recv_credit.compute_grant_delta(0, 262_134, false);
        assert_eq!(d, 3_932_170);
        st.recv_credit.commit_grant(d, eff, now);
        assert_eq!(
            (st.recv_credit.granted_unconsumed, st.recv_credit.received_pending, st.recv_credit.consumed_unreported),
            (4_194_304, 0, 0)
        );
        d
    };

    // Frame 2c (C -> S, Delta = 3,932,170 = 0x003c000a)
    let f2c = make_stream_credit_frame(1, delta_2c);
    let mut b2c = BytesMut::new();
    f2c.encode(&mut b2c).unwrap();
    assert_eq!(hex::encode(&b2c), "700000040000000100000000003c000a");

    // Frame 3 (C -> S, RST(Refused)) & Frame 4 (S -> C in-flight DATA hits tombstone)
    let f3 = make_stream_rst_frame(1, ErrCode::Refused);
    let mut b3 = BytesMut::new();
    f3.encode(&mut b3).unwrap();
    assert_eq!(hex::encode(&b3), "40000001000000010000000001");
    cli.mark_local_rst(1);
    let dec_f3 = RawFrame::try_decode(&mut b3).unwrap().unwrap();
    assert_eq!(
        srv.validate_frame(dec_f3, now, now_unix),
        ValidationAction::StreamPeerRst {
            stream_id: 1,
            err_code: ErrCode::Refused
        }
    );

    let mut b4 = BytesMut::from(&hex::decode("20000004000000010000000174657374").unwrap()[..]);
    let dec_f4 = RawFrame::try_decode(&mut b4).unwrap().unwrap();
    assert_eq!(cli.validate_frame(dec_f4, now, now_unix), ValidationAction::SilentDrop);

    // T-O1 (independent fresh connection initial state: max_seen=0, expected_next_odd=1)
    let mut srv_to1 = CarrierValidator::new(EndpointRole::Server, None);
    let mut bad_open_buf =
        BytesMut::from(&hex::decode("100000070000000100000000015db8d8220000").unwrap()[..]);
    let bad_open = RawFrame::try_decode(&mut bad_open_buf).unwrap().unwrap();
    assert_eq!(
        srv_to1.validate_frame(bad_open, now, now_unix),
        ValidationAction::StreamRst {
            stream_id: 1,
            err_code: ErrCode::ProtoErr
        }
    );
    assert_eq!(srv_to1.max_seen, 1);
    assert_eq!(srv_to1.expected_next_odd, 3);

    let rst_proto = make_stream_rst_frame(1, ErrCode::ProtoErr);
    let mut rst_buf = BytesMut::new();
    rst_proto.encode(&mut rst_buf).unwrap();
    assert_eq!(hex::encode(&rst_buf), "40000001000000010000000005");

    let mut good_open_buf =
        BytesMut::from(&hex::decode("100000070000000300000000015db8d82201bb").unwrap()[..]);
    let good_open = RawFrame::try_decode(&mut good_open_buf).unwrap().unwrap();
    assert!(matches!(
        srv_to1.validate_frame(good_open, now, now_unix),
        ValidationAction::StreamOpened { stream_id: 3, .. }
    ));
    assert_eq!(srv_to1.max_seen, 3);
    assert_eq!(srv_to1.expected_next_odd, 5);

    // Negatives 1, 2, 3 (each starting from independent post-Frame-3 state: max_seen=1, expected=3, sid=1 inactive)
    let make_post_f3_server = || {
        let mut s = CarrierValidator::new(EndpointRole::Server, None);
        s.max_seen = 1;
        s.expected_next_odd = 3;
        s
    };

    // Negative 1: future odd StreamID=3 -> Step 3 ConnectionFatal, max_seen unchanged (1)
    let mut s_neg1 = make_post_f3_server();
    let mut n1_buf =
        BytesMut::from(&hex::decode("20000004000000030000000074657374").unwrap()[..]);
    let n1 = RawFrame::try_decode(&mut n1_buf).unwrap().unwrap();
    assert!(matches!(
        s_neg1.validate_frame(n1, now, now_unix),
        ValidationAction::ConnectionFatal(_)
    ));
    assert_eq!(s_neg1.max_seen, 1);

    // Negative 2: control frame Seq != 0 -> Step 1 ConnectionFatal (even on tombstoned StreamID=1!)
    let mut s_neg2 = make_post_f3_server();
    let mut n2_buf =
        BytesMut::from(&hex::decode("70000004000000010000000100000100").unwrap()[..]);
    let n2 = RawFrame::try_decode(&mut n2_buf).unwrap().unwrap();
    assert!(matches!(
        s_neg2.validate_frame(n2, now, now_unix),
        ValidationAction::ConnectionFatal(_)
    ));

    // Negative 3: StreamID = 0 on stream frame -> Step 1 ConnectionFatal
    let mut s_neg3 = make_post_f3_server();
    let mut n3_buf =
        BytesMut::from(&hex::decode("20000004000000000000000074657374").unwrap()[..]);
    let n3 = RawFrame::try_decode(&mut n3_buf).unwrap().unwrap();
    assert!(matches!(
        s_neg3.validate_frame(n3, now, now_unix),
        ValidationAction::ConnectionFatal(_)
    ));

    // P2-3: StreamID = 0xFFFF_FFFF on STREAM_OPEN -> Step 1 ConnectionFatal
    let mut s_max = CarrierValidator::new(EndpointRole::Server, None);
    s_max.max_seen = 0xFFFF_FFFD;
    s_max.expected_next_odd = 0xFFFF_FFFF;
    let f_max = RawFrame {
        frame_type: FrameType::StreamOpen,
        flags: 0,
        stream_id: 0xFFFF_FFFF,
        stream_seq: 0,
        ext_type: None,
        payload: Bytes::from_static(&[0x01, 93, 184, 216, 34, 0x01, 0xbb]),
        pad_len: 0,
    };
    assert!(matches!(
        s_max.validate_frame(f_max, now, now_unix),
        ValidationAction::ConnectionFatal(_)
    ));
}

#[test]
fn unit_credit_high_watermark_scheduler_and_ssrf() {
    let now = Instant::now();

    // Credit budget gate & high-watermark hysteresis
    let mut wm = HighWatermarkState::new();
    assert!(!wm.update(HIGH_WATERMARK_ENTER_BYTES)); // > 550 MiB enters
    assert!(wm.update(HIGH_WATERMARK_ENTER_BYTES + 1));
    assert!(wm.update(HIGH_WATERMARK_EXIT_BYTES)); // < 480 MiB exits
    assert!(!wm.update(HIGH_WATERMARK_EXIT_BYTES - 1));

    let ledger = RecvCreditLedger::new(now);
    let (delta_hw, eff_hw) = ledger.compute_grant_delta(HIGH_WATERMARK_ENTER_BYTES + 1, 0, true);
    assert_eq!(delta_hw, 0);
    assert_eq!(eff_hw, INIT_STREAM_CREDIT);

    // MemEvict ranking by G+P descending
    let victims = select_mem_evict_victims(
        HIGH_WATERMARK_ENTER_BYTES - 1_000_000,
        &[(1, 500_000, 100_000), (3, 800_000, 400_000), (5, 200_000, 50_000)],
    );
    assert_eq!(victims, vec![3]);

    // Sender strict > 4 MiB check
    let mut sc = SendCreditLedger::new();
    assert!(sc.on_credit_received(0).is_err());
    assert!(sc.on_credit_received(MAX_STREAM_CREDIT - INIT_STREAM_CREDIT).is_ok());
    assert!(sc.on_credit_received(1).is_err());

    // Scheduler unique State C transition order & admission queue 64-cap / 1500ms expiry
    let m = TierManifest::baseline_v1();
    let mut sched = TrafficScheduler::new(m.clone(), true);
    assert!(matches!(sched.step_from_c(now, true, 65_536, false), ShapingState::StateA { .. }));
    sched.state = ShapingState::StateC;
    assert!(matches!(sched.step_from_c(now, false, 32_768, false), ShapingState::StateB { .. }));
    assert!(sched.can_absorb_handshake_in_state_b(16_375));
    assert!(!sched.can_absorb_handshake_in_state_b(16_374));
    assert!(matches!(
        sched.update_state_b(now + Duration::from_millis(50), 1000, false, false),
        ShapingState::StateB { .. }
    ));
    assert!(matches!(
        sched.update_state_b(now + Duration::from_millis(260), 1000, false, false),
        ShapingState::StateC
    ));

    let mut q = PendingAdmissionQueue::new(&m);
    for i in 0..64 {
        assert!(q.push(i, 100, now).is_ok());
    }
    assert!(q.push(64, 100, now).is_err());
    assert_eq!(q.expire(now + Duration::from_millis(1499)).len(), 0);
    assert_eq!(q.expire(now + Duration::from_millis(1500)).len(), 64);

    // SSRF full IPv4/IPv6/NAT64/RFC8215 checks
    assert!(is_blocked_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
    assert!(is_blocked_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
    assert!(is_blocked_ip(IpAddr::V4(Ipv4Addr::new(172, 16, 5, 1))));
    assert!(is_blocked_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
    assert!(is_blocked_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))));
    assert!(is_blocked_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
    assert!(is_blocked_ip(IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200))));
    assert!(is_blocked_ip(IpAddr::V4(Ipv4Addr::new(0, 1, 2, 3))));
    assert!(is_blocked_ip(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1))));
    assert!(is_blocked_ip(IpAddr::V4(Ipv4Addr::new(240, 0, 0, 1))));
    assert!(!is_blocked_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))));

    assert!(is_blocked_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    assert!(is_blocked_ip(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
    assert!(is_blocked_ip(IpAddr::V6("fc00::1".parse().unwrap())));
    assert!(is_blocked_ip(IpAddr::V6("fe80::1".parse().unwrap())));
    assert!(is_blocked_ip(IpAddr::V6("ff02::1".parse().unwrap())));
    // ::ffff:127.0.0.1 and ::ffff:169.254.169.254 blocked; ::ffff:93.184.216.34 allowed
    assert!(is_blocked_ip(IpAddr::V6("::ffff:127.0.0.1".parse().unwrap())));
    assert!(is_blocked_ip(IpAddr::V6("::ffff:169.254.169.254".parse().unwrap())));
    assert!(!is_blocked_ip(IpAddr::V6("::ffff:93.184.216.34".parse().unwrap())));
    // RFC 6052 64:ff9b::127.0.0.1 blocked; 64:ff9b::93.184.216.34 allowed
    assert!(is_blocked_ip(IpAddr::V6("64:ff9b::127.0.0.1".parse().unwrap())));
    assert!(!is_blocked_ip(IpAddr::V6("64:ff9b::93.184.216.34".parse().unwrap())));
    // RFC 8215 64:ff9b:1::/48 unconditionally blocked even for public embedded IPv4
    assert!(is_blocked_ip(IpAddr::V6("64:ff9b:1::5db8:d822".parse().unwrap())));
}
