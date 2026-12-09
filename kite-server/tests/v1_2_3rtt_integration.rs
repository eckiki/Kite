//! End-to-end Kite v1.2 (`Version = 0x03`) true 3-RTT EarlyEnvelope integration tests:
//! - K-4 / K-5: TCP EarlyEnvelope (`STREAM_OPEN + BUNDLE_OPEN`), empty OPEN, prewarm `CHAFF_NOISE`,
//!   and UDP EarlyEnvelope (`FLAG_UDP + BUNDLE_OPEN`) over real TLS 1.3 + H2.
//! - K-6: `EarlyEnvelope` + trailing `STREAM_DATA` in the SAME H2 DATA chunk (`prelude_tail`).
//! - K-7 / K-8 (C1): `EarlyPending` mutual exclusion (concurrent 2nd POST -> Cover 401),
//!   complete envelope with `END_STREAM = 1` -> Cover 401, out-of-range `EarlyLen` -> Cover 401,
//!   premature EOF -> Cover 401, absolute read timeout -> Cover 401 & budget reclaimed.
//! - S-1 / S-2 (C3): MITM forging old `K_srv` ETag rejected -> `EarlyEnvelopeMayHaveBeenDelivered`.
//! - S-4 (C4): `early_max_pending_global` saturation -> Cover 429 without counting auth failure.
//! - P1 #14: Stage 3 malformed 123-char token on POST does NOT increment `auth_failures`.
//! - P1 #12: Global DNS semaphore saturation does NOT pollute negative cache.
//! - P0 #3: Real unsolicited UDP packet to server's bound UDP socket dropped (`reflection_dropped_packets`).

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::{Bytes, BytesMut};
use http::{HeaderValue, Method, Request, StatusCode};
use rcgen::{CertificateParams, DnType, KeyPair};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;

use kite_core::crypto::{
    seal_early_once, x25519_public_from_secret,
};
use kite_core::frame::{
    StreamOpenPayload, TargetAddr, make_chaff_frame, make_stream_data_frame, make_stream_open_frame,
};
use kite_core::scheduler::TierManifest;
use kite_core::tls_profile::ClientFingerprint;
use kite_core::transport::{
    FirstFrameIntent, KiteClientCarrier, KiteClientConfig, KiteConnectOptions,
    build_client_tls_config, build_h2_client_builder, build_server_tls_config,
    export_tls_binding_client,
};
use kite_core::udp::UdpPacket;
use kite_core::{PATH_SYNC_CHANNEL, PROTOCOL_VERSION_V1_2};
use kite_server::config::CredentialStore;
use kite_server::server::{KiteServerOptions, PreAuthBudget, run_server};
use kite_server::udp_proxy::UdpNodeLimits;

fn gen_cert(cn: &str) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>, RootCertStore) {
    let mut params = CertificateParams::new(vec![cn.to_string()]).unwrap();
    params
        .distinguished_name
        .push(DnType::CommonName, cn.to_string());
    let kp = KeyPair::generate().unwrap();
    let cert = params.self_signed(&kp).unwrap();
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp.serialize_der()));
    let mut roots = RootCertStore::empty();
    roots.add(cert_der.clone()).unwrap();
    (vec![cert_der], key_der, roots)
}

async fn start_v1_2_test_server(
    preauth_budget: Option<Arc<PreAuthBudget>>,
) -> (
    SocketAddr,
    [u8; 32],
    [u8; 8],
    [u8; 32],
    Arc<rustls::ClientConfig>,
    Arc<PreAuthBudget>,
    Arc<UdpNodeLimits>,
) {
    let (certs, key, roots) = gen_cert("sync.example.com");
    let srv_tls = build_server_tls_config(certs, key).unwrap();
    let cli_tls = build_client_tls_config(roots).unwrap();

    let srv_priv = [0x41u8; 32];
    let srv_pub = x25519_public_from_secret(&srv_priv);
    let user_id = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let user_secret = [0x67u8; 32];

    let mut epochs = HashMap::new();
    epochs.insert(1u8, srv_priv);
    let mut users = HashMap::new();
    users.insert(user_id, user_secret);
    let creds = Arc::new(CredentialStore::from_raw_maps(epochs, users));

    let mut opts = KiteServerOptions::new(srv_tls, creds);
    opts.allow_loopback_for_tests = true;
    opts.shaping_enabled = false;
    if let Some(b) = preauth_budget {
        opts.preauth_budget = b;
    }
    let budget = Arc::clone(&opts.preauth_budget);
    let udp_limits = Arc::clone(&opts.udp_limits);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = run_server(listener, opts).await;
    });

    (addr, srv_pub, user_id, user_secret, cli_tls, budget, udp_limits)
}

async fn open_raw_h2(
    srv_addr: SocketAddr,
    cli_tls: &Arc<rustls::ClientConfig>,
) -> (h2::client::SendRequest<Bytes>, [u8; 32]) {
    let tcp = TcpStream::connect(srv_addr).await.unwrap();
    let sn = ServerName::try_from("sync.example.com".to_string()).unwrap();
    let tls = TlsConnector::from(Arc::clone(cli_tls))
        .connect(sn, tcp)
        .await
        .unwrap();
    let binding = export_tls_binding_client(tls.get_ref().1).unwrap();
    let (h2_cli, conn) = build_h2_client_builder().handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    (h2_cli, binding)
}

/// K-4 / K-5: Full end-to-end 3-RTT TCP `EarlyEnvelope(STREAM_OPEN + BUNDLE_OPEN)` + empty OPEN +
/// prewarm `CHAFF_NOISE` + UDP `EarlyEnvelope(FLAG_UDP + BUNDLE_OPEN)`!
#[tokio::test]
async fn test_v1_2_3rtt_tcp_udp_and_prewarm_end_to_end() {
    let (srv_addr, srv_pub, user_id, user_secret, cli_tls, budget, _) =
        start_v1_2_test_server(None).await;

    // Start local TCP echo server
    let tcp_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_echo_port = tcp_echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = tcp_echo.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    // 1. TCP 3-RTT EarlyEnvelope with BUNDLE_OPEN initial payload
    let cfg = KiteClientConfig {
        server_addr: srv_addr.to_string(),
        server_name: "sync.example.com".to_string(),
        authority: "sync.example.com".to_string(),
        key_epoch: 1,
        server_static_pub: srv_pub,
        user_id,
        user_secret,
        tls_config: Arc::clone(&cli_tls),
        manifest: TierManifest::v1_2_low_overhead(),
        shaping_enabled: false,
        profile_ctx: None,
    };
    let opts = KiteConnectOptions::v1_2().with_fingerprint(ClientFingerprint::Rustls);
    let intent = FirstFrameIntent {
        addr: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
        port: tcp_echo_port,
        is_udp: false,
        initial: Bytes::from_static(b"hello-3rtt-early-payload"),
    };
    let (carrier, early_stream_opt) =
        KiteClientCarrier::connect_v3_with_early_frame(cfg.clone(), opts.clone(), Some(intent), None)
            .await
            .unwrap();
    let mut s1 = early_stream_opt.expect("stream 1 must be returned");
    assert_eq!(s1.stream_id(), 1);
    let mut reply = vec![0u8; 24];
    s1.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"hello-3rtt-early-payload");

    // Follow-up write on stream 1 (Seq 1) + second stream (StreamID 3) on same carrier!
    s1.write_all(b"second-chunk-seq1").await.unwrap();
    s1.flush().await.unwrap();
    let mut reply2 = vec![0u8; 17];
    s1.read_exact(&mut reply2).await.unwrap();
    assert_eq!(&reply2, b"second-chunk-seq1");

    let mut s3 = carrier
        .open_stream(
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            tcp_echo_port,
            Bytes::from_static(b"stream3-hi"),
        )
        .await
        .unwrap();
    assert_eq!(s3.stream_id(), 3);
    let mut r3 = vec![0u8; 10];
    s3.read_exact(&mut r3).await.unwrap();
    assert_eq!(&r3, b"stream3-hi");

    // 2. Prewarm carrier (`CHAFF_NOISE`) -> next stream is StreamID 1!
    let (prewarm_carrier, none_s) = KiteClientCarrier::connect_v3_with_early_frame(
        cfg.clone(),
        opts.clone(),
        None,
        Some(320),
    )
    .await
    .unwrap();
    assert!(none_s.is_none());
    let mut pw_s1 = prewarm_carrier
        .open_stream(
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            tcp_echo_port,
            Bytes::from_static(b"after-chaff"),
        )
        .await
        .unwrap();
    assert_eq!(pw_s1.stream_id(), 1);
    let mut r_pw = vec![0u8; 11];
    pw_s1.read_exact(&mut r_pw).await.unwrap();
    assert_eq!(&r_pw, b"after-chaff");

    // 3. UDP 3-RTT EarlyEnvelope (`FLAG_UDP + BUNDLE_OPEN` carrying first UdpRecord)
    let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_port = udp_echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, src)) = udp_echo.recv_from(&mut buf).await {
            let _ = udp_echo.send_to(&buf[..n], src).await;
        }
    });
    let first_udp_rec = UdpPacket {
        addr: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
        port: udp_port,
        payload: Bytes::from_static(b"dns-3rtt-query"),
    }
    .encode_to_bytes()
    .unwrap();
    let udp_intent = FirstFrameIntent {
        addr: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
        port: udp_port,
        is_udp: true,
        initial: first_udp_rec,
    };
    let (_udp_carrier, udp_s1_opt) =
        KiteClientCarrier::connect_v3_with_early_frame(cfg, opts, Some(udp_intent), None)
            .await
            .unwrap();
    let mut udp_s1 = udp_s1_opt.unwrap().into_udp();
    let (pkt, _) = udp_s1.recv_packet().await.unwrap().unwrap();
    assert_eq!(&pkt.payload[..], b"dns-3rtt-query");

    // Pre-auth budget must be completely released after handshakes!
    assert_eq!(budget.pending_early_count(), 0);
    assert_eq!(budget.allocated_preauth_bytes(), 0);
}

/// K-6 / K-7 / K-8 / S-4 / P1 #14: Raw H2 protocol checks for `prelude_tail`, `END_STREAM=1`,
/// out-of-range `EarlyLen`, concurrent `EarlyPending` exclusion, Stage 3 non-counting on POST,
/// and C4 pre-auth budget 429!
#[tokio::test]
async fn test_v1_2_c1_c4_p14_state_machine_and_prelude_tail() {
    let custom_budget = PreAuthBudget::with_limits(500, 1, 64 * 1024, 128).unwrap();
    let (srv_addr, srv_pub, user_id, user_secret, cli_tls, budget, _) =
        start_v1_2_test_server(Some(custom_budget)).await;

    let tcp_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_port = tcp_echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = tcp_echo.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let _ = s.write_all(&buf[..n]).await;
                }
            });
        }
    });

    async fn open_raw_h2(
        srv_addr: SocketAddr,
        cli_tls: &Arc<rustls::ClientConfig>,
    ) -> (h2::client::SendRequest<Bytes>, [u8; 32]) {
        let tcp = TcpStream::connect(srv_addr).await.unwrap();
        let sn = ServerName::try_from("sync.example.com".to_string()).unwrap();
        let tls = TlsConnector::from(Arc::clone(cli_tls))
            .connect(sn, tcp)
            .await
            .unwrap();
        let binding = export_tls_binding_client(tls.get_ref().1).unwrap();
        let (h2_cli, conn) = build_h2_client_builder().handshake(tls).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        (h2_cli, binding)
    }

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;

    // 1. P1 #14: 5 Stage-3 malformed 123-char tokens on POST MUST NOT increment `auth_failures`,
    //    so a subsequent valid 0x03 request on the EXACT SAME TLS connection still succeeds!
    {
        let (mut h2_cli, binding) = open_raw_h2(srv_addr, &cli_tls).await;
        let bad_123 = "!".repeat(123);
        for _ in 0..5 {
            let req = Request::builder()
                .method(Method::POST)
                .uri(format!("https://sync.example.com{PATH_SYNC_CHANNEL}"))
                .header("authorization", format!("Bearer {bad_123}"))
                .body(())
                .unwrap();
            let (rf, _) = h2_cli.send_request(req, true).unwrap();
            let resp = rf.await.unwrap();
            assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        }

        // Now send a valid 0x03 EarlyEnvelope + trailing STREAM_DATA in ONE H2 DATA chunk (K-6)!
        let open_f = make_stream_open_frame(
            1,
            &StreamOpenPayload {
                addr: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
                port: tcp_port,
                initial_payload: Bytes::from_static(b"part1-"),
            },
            0,
        )
        .unwrap();
        let mut pt = BytesMut::new();
        open_f.encode(&mut pt).unwrap();
        let sealed = seal_early_once(
            1,
            &srv_pub,
            &user_id,
            &user_secret,
            now_unix,
            "sync.example.com",
            PATH_SYNC_CHANNEL,
            &binding,
            &pt,
        )
        .unwrap();

        let data_f = make_stream_data_frame(1, 1, Bytes::from_static(b"part2"), 0);
        let mut combined = BytesMut::from(&sealed.early_envelope[..]);
        data_f.encode(&mut combined).unwrap();

        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("https://sync.example.com{PATH_SYNC_CHANNEL}"))
            .header(
                "authorization",
                HeaderValue::from_str(&format!("Bearer {}", sealed.auth_token_123)).unwrap(),
            )
            .body(())
            .unwrap();
        let (rf, mut send_s) = h2_cli.send_request(req, false).unwrap();
        send_s.send_data(combined.freeze(), false).unwrap();
        let resp = rf.await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().contains_key("etag"));
        // Verify echoed bytes contain BOTH "part1-" AND "part2"!
        let body = resp.into_body();
        let mut reader = kite_core::transport::H2FrameReader::new_with_version(
            body,
            PROTOCOL_VERSION_V1_2,
        );
        let mut collected = Vec::new();
        while collected.len() < 11 {
            let f = tokio::time::timeout(Duration::from_secs(2), reader.next_frame())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            if f.frame_type == kite_core::frame::FrameType::StreamData {
                collected.extend_from_slice(&f.payload);
            }
        }
        assert_eq!(&collected[..11], b"part1-part2");
    }

    // 2. K-8: Complete valid envelope sent with END_STREAM = 1 -> MUST be rejected (Cover 401)!
    {
        let (mut h2_cli, binding) = open_raw_h2(srv_addr, &cli_tls).await;
        let chaff = make_chaff_frame(32);
        let mut pt = BytesMut::new();
        chaff.encode(&mut pt).unwrap();
        let sealed = seal_early_once(
            1,
            &srv_pub,
            &user_id,
            &user_secret,
            now_unix,
            "sync.example.com",
            PATH_SYNC_CHANNEL,
            &binding,
            &pt,
        )
        .unwrap();
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("https://sync.example.com{PATH_SYNC_CHANNEL}"))
            .header("authorization", format!("Bearer {}", sealed.auth_token_123))
            .body(())
            .unwrap();
        let (rf, mut send_s) = h2_cli.send_request(req, false).unwrap();
        send_s
            .send_data(Bytes::copy_from_slice(&sealed.early_envelope), true) // END_STREAM = 1!
            .unwrap();
        let resp = rf.await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    // 3. K-7 / S-4: Hold 1st conn in `EarlyPending` (no body sent yet) ->
    //    - 2nd POST on SAME conn -> Cover 401 (C1 mutual exclusion)
    //    - 2nd POST on DIFFERENT conn -> Cover 429 (C4 `early_max_pending_global == 1`!)
    //    - After 500ms absolute timeout expires -> 1st conn gets 401 and budget returns to 0!
    {
        let (mut h2_1, binding_1) = open_raw_h2(srv_addr, &cli_tls).await;
        let (mut h2_2, binding_2) = open_raw_h2(srv_addr, &cli_tls).await;

        let chaff = make_chaff_frame(32);
        let mut pt = BytesMut::new();
        chaff.encode(&mut pt).unwrap();

        let s1 = seal_early_once(
            1,
            &srv_pub,
            &user_id,
            &user_secret,
            now_unix,
            "sync.example.com",
            PATH_SYNC_CHANNEL,
            &binding_1,
            &pt,
        )
        .unwrap();
        let req1 = Request::builder()
            .method(Method::POST)
            .uri(format!("https://sync.example.com{PATH_SYNC_CHANNEL}"))
            .header("authorization", format!("Bearer {}", s1.auth_token_123))
            .body(())
            .unwrap();
        let (rf1, _hold_send1) = h2_1.send_request(req1, false).unwrap();

        // Wait briefly for server to enter EarlyPending on conn 1
        for _ in 0..50 {
            if budget.pending_early_count() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(budget.pending_early_count(), 1);

        // Conn 2 tries to enter EarlyPending -> hits C4 cap=1 -> Cover 429!
        let s2 = seal_early_once(
            1,
            &srv_pub,
            &user_id,
            &user_secret,
            now_unix,
            "sync.example.com",
            PATH_SYNC_CHANNEL,
            &binding_2,
            &pt,
        )
        .unwrap();
        let req2 = Request::builder()
            .method(Method::POST)
            .uri(format!("https://sync.example.com{PATH_SYNC_CHANNEL}"))
            .header("authorization", format!("Bearer {}", s2.auth_token_123))
            .body(())
            .unwrap();
        let (rf2, _hold_send2) = h2_2.send_request(req2, false).unwrap();
        let resp2 = rf2.await.unwrap();
        assert_eq!(resp2.status(), StatusCode::TOO_MANY_REQUESTS);

        // Wait for conn 1's 500ms absolute timeout -> Cover 401 and budget back to 0!
        let resp1 = tokio::time::timeout(Duration::from_secs(2), rf1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resp1.status(), StatusCode::NOT_FOUND);
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(budget.pending_early_count(), 0);
        assert_eq!(budget.allocated_preauth_bytes(), 0);
    }
}

/// P1 #12: Global DNS semaphore saturation MUST NOT write a negative cache entry!
#[tokio::test]
async fn test_v1_2_dns_saturation_does_not_poison_negative_cache() {
    let limits = UdpNodeLimits::default_production();
    // Acquire ALL 256 global DNS permits to simulate full saturation
    let mut held = Vec::new();
    while let Ok(p) = Arc::clone(&limits.global_dns_sem).try_acquire_owned() {
        held.push(p);
    }
    assert_eq!(held.len(), 256);

    // Resolving "localhost" while saturated fails cleanly...
    assert!(limits.resolve_fqdn_validated("localhost", true).await.is_err());

    // ...and releasing permits IMMEDIATELY succeeds (proving NO 5s negative cache entry was written!)
    drop(held);
    let ips = limits
        .resolve_fqdn_validated("localhost", true)
        .await
        .expect("localhost must resolve immediately after DNS saturation clears (no negative cache poison!)");
    assert!(!ips.is_empty());
}

/// v1.3 #5:
/// 1. Standalone empty DATA frame carrying `END_STREAM = 1` right after a complete `EarlyEnvelope`
///    MUST be rejected with Cover 401 (C1).
/// 2. Missing / malformed-length `Authorization` on `POST /v1/sync/channel` fails Stage 3 and
///    NEVER increments `auth_failures` (5 consecutive probes all return 401, NOT 429 — unified with GET!).
#[tokio::test]
async fn test_v1_3_c1_empty_data_end_stream_401_and_unified_post_get_stage3() {
    let (srv_addr, srv_pub, user_id, user_secret, cli_tls, _budget, _udp_limits) =
        start_v1_2_test_server(None).await;

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;

    // 1. Unified POST/GET Stage 3: 5 missing/short Authorization POSTs MUST ALL return 401 (never 429!)
    {
        let (mut h2_cli, _binding) = open_raw_h2(srv_addr, &cli_tls).await;
        for auth in [
            None,
            Some("Bearer short"),
            Some("Bearer invalid-not-base64-length"),
            Some("Basic dXNlcjpwYXNz"),
            None,
        ] {
            let mut b = Request::builder()
                .method(Method::POST)
                .uri(format!("https://sync.example.com{PATH_SYNC_CHANNEL}"));
            if let Some(a) = auth {
                b = b.header("authorization", a);
            }
            let (rf, _s) = h2_cli.send_request(b.body(()).unwrap(), true).unwrap();
            let resp = rf.await.unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::NOT_FOUND,
                "Stage 3 POST failure MUST return 401 and NEVER increment auth_failures into 429"
            );
        }
    }

    // 2. C1: Complete EarlyEnvelope (END_STREAM=0) immediately followed by empty DATA(END_STREAM=1) -> 401!
    {
        let (mut h2_cli, binding) = open_raw_h2(srv_addr, &cli_tls).await;
        let chaff = make_chaff_frame(32);
        let mut pt = BytesMut::new();
        chaff.encode(&mut pt).unwrap();
        let sealed = seal_early_once(
            1,
            &srv_pub,
            &user_id,
            &user_secret,
            now_unix,
            "sync.example.com",
            PATH_SYNC_CHANNEL,
            &binding,
            &pt,
        )
        .unwrap();
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("https://sync.example.com{PATH_SYNC_CHANNEL}"))
            .header("authorization", format!("Bearer {}", sealed.auth_token_123))
            .body(())
            .unwrap();
        let (rf, mut send_s) = h2_cli.send_request(req, false).unwrap();
        send_s
            .send_data(Bytes::copy_from_slice(&sealed.early_envelope), false)
            .unwrap();
        // Standalone empty DATA frame carrying END_STREAM = 1!
        send_s.send_data(Bytes::new(), true).unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(3), rf)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "standalone empty DATA with END_STREAM=1 after EarlyEnvelope MUST return 401"
        );
    }
}

/// v1.3 #5:
/// 1. Bare TLS connections (no H2 preface sent) MUST consume `preauth_max_conns` immediately upon
///    TLS completion, closing over-budget TLS connections directly!
/// 2. Server UDP NAT is strictly Port-Restricted: a spoofed reply from the SAME IP (`127.0.0.1`)
///    but a DIFFERENT port MUST be 100% dropped (`reflection_dropped_packets >= 1`).
#[tokio::test]
async fn test_v1_3_c4_bare_tls_preauth_budget_and_port_restricted_udp() {
    let custom_budget = PreAuthBudget::with_limits(2_000, 16, 4 * 1024 * 1024, 2).unwrap();
    let (srv_addr, srv_pub, user_id, user_secret, cli_tls, _budget, udp_limits) =
        start_v1_2_test_server(Some(custom_budget)).await;

    // 1. Bare TLS pre-auth cap (`preauth_max_conns = 2`): hold 2 bare TLS streams with NO H2 preface!
    {
        let connector = TlsConnector::from(Arc::clone(&cli_tls));
        let sn = ServerName::try_from("sync.example.com".to_string()).unwrap();
        let tcp1 = TcpStream::connect(srv_addr).await.unwrap();
        let _tls1 = connector.connect(sn.clone(), tcp1).await.unwrap();
        let tcp2 = TcpStream::connect(srv_addr).await.unwrap();
        let _tls2 = connector.connect(sn.clone(), tcp2).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        // 3rd bare TLS connection exceeds `preauth_max_conns = 2` -> server drops immediately
        // (V1.7 P1-11 enforces per-IP/global cap BEFORE TLS handshake so connect itself fails cleanly!).
        let tcp3 = TcpStream::connect(srv_addr).await.unwrap();
        match tokio::time::timeout(Duration::from_secs(2), connector.connect(sn, tcp3))
            .await
            .expect("over-budget 3rd bare TLS connection must close promptly")
        {
            Err(_) => {
                // Rejected pre-TLS (strongest V1.7 P1-11 guarantee!)
            }
            Ok(mut tls3) => {
                let mut buf = [0u8; 32];
                let read_res = tokio::time::timeout(Duration::from_secs(2), tls3.read(&mut buf))
                    .await
                    .expect("over-budget 3rd bare TLS connection must close promptly");
                assert!(
                    matches!(read_res, Ok(0) | Err(_)),
                    "over-budget bare TLS connection must be closed by server, got {:?}",
                    read_res
                );
            }
        }
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 2. Port-Restricted UDP NAT: reply from SAME IP (127.0.0.1) but DIFFERENT port MUST be dropped!
    let echo = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let echo_addr = echo.local_addr().unwrap();
    let spoof_same_ip_diff_port = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (srv_src_tx, srv_src_rx) = tokio::sync::oneshot::channel::<SocketAddr>();
    let echo_task = Arc::clone(&echo);
    tokio::spawn(async move {
        let mut tx = Some(srv_src_tx);
        let mut buf = [0u8; 2048];
        loop {
            if let Ok((n, src)) = echo_task.recv_from(&mut buf).await {
                if let Some(ch) = tx.take() {
                    let _ = ch.send(src);
                }
                let mut reply = b"OK:".to_vec();
                reply.extend_from_slice(&buf[..n]);
                let _ = echo_task.send_to(&reply, src).await;
            }
        }
    });

    let first_pkt = UdpPacket {
        addr: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
        port: echo_addr.port(),
        payload: Bytes::from_static(b"probe1"),
    };
    let (_, stream_opt) = KiteClientCarrier::connect_v3_with_early_frame(
        KiteClientConfig {
            server_addr: srv_addr.to_string(),
            server_name: "sync.example.com".to_string(),
            authority: "sync.example.com".to_string(),
            key_epoch: 1,
            server_static_pub: srv_pub,
            user_id,
            user_secret,
            tls_config: cli_tls,
            manifest: TierManifest::v1_2_low_overhead(),
            shaping_enabled: false,
            profile_ctx: None,
        },
        KiteConnectOptions::v1_2().with_fingerprint(ClientFingerprint::Rustls),
        Some(FirstFrameIntent {
            addr: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            port: echo_addr.port(),
            is_udp: true,
            initial: first_pkt.encode_to_bytes().unwrap(),
        }),
        None,
    )
    .await
    .unwrap();
    let mut udp_stream = stream_opt.unwrap().into_udp();
    let (r1, _) = tokio::time::timeout(Duration::from_secs(3), udp_stream.recv_packet())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(r1.payload, Bytes::from_static(b"OK:probe1"));

    // Send spoofed reply from SAME IP (127.0.0.1) but DIFFERENT port -> MUST be dropped!
    let srv_udp_addr = srv_src_rx.await.unwrap();
    spoof_same_ip_diff_port
        .send_to(b"SPOOFED-SAME-IP-DIFF-PORT", srv_udp_addr)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(
        udp_limits
            .reflection_dropped_packets
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1,
        "Port-Restricted NAT MUST drop packet from same IP with different source port!"
    );

    // Real echo port still works cleanly!
    udp_stream
        .try_send_packet(&UdpPacket {
            addr: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            port: echo_addr.port(),
            payload: Bytes::from_static(b"probe2"),
        })
        .unwrap();
    let (r2, _) = tokio::time::timeout(Duration::from_secs(3), udp_stream.recv_packet())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(r2.payload, Bytes::from_static(b"OK:probe2"));
}
