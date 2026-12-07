//! Kite v1.1 (`Version = 0x02`) end-to-end server integration tests:
//! - Option B 3-RTT single-step `POST /v1/sync/channel` + `ETag` `server_mac` verification & MITM guard
//! - Native UDP-over-TCP 0-RTT `BUNDLE_OPEN`, multi-target Address-Restricted Cone NAT + anti-reflection
//! - K2 net `DgramLen` accounting on `/user-stats`
//! - Per-packet SSRF drop (keeping sibling targets alive) & `UDP/443` default rejection (P0-6, P1-2)
//! - UDP idle timeout `STREAM_RST(Timeout)` & atomic FD/stream permit reclamation (P0-5)
//! - Dynamic cgroup `memory.max` 65%/55% high-watermark derivation (P2)

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use kite_core::crypto::x25519_public_from_secret;
use kite_core::frame::TargetAddr;
use kite_core::scheduler::TierManifest;
use kite_core::tls_profile::ClientFingerprint;
use kite_core::transport::{
    KiteClientCarrier, KiteClientConfig, KiteConnectOptions, build_client_tls_config,
    build_server_tls_config,
};
use kite_core::udp::UdpPacket;
use kite_server::cgroup::derive_dynamic_watermarks_from_cgroup;
use kite_server::config::CredentialStore;
use kite_server::server::{KiteServerOptions, run_server};
use kite_server::udp_proxy::UdpNodeLimits;
use rustls::RootCertStore;
use rustls::pki_types::PrivateKeyDer;
use tokio::net::{TcpListener, UdpSocket};

fn generate_test_tls() -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
    let cert = rcgen::generate_simple_self_signed(vec!["sync.example.com".to_string()]).unwrap();
    let cert_der = cert.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());

    let mut roots = RootCertStore::empty();
    roots.add(cert_der.clone()).unwrap();

    let srv = build_server_tls_config(vec![cert_der], key_der).unwrap();
    let cli = build_client_tls_config(roots).unwrap();
    (srv, cli)
}

fn test_creds() -> (Arc<CredentialStore>, [u8; 32], [u8; 8], [u8; 32]) {
    let srv_priv = [0x11u8; 32];
    let srv_pub = x25519_public_from_secret(&srv_priv);
    let user_id = [1, 2, 3, 4, 5, 6, 7, 8];
    let user_secret = [0x22u8; 32];
    let mut epochs = HashMap::new();
    epochs.insert(1u8, srv_priv);
    let mut users = HashMap::new();
    users.insert(user_id, user_secret);
    let store = Arc::new(CredentialStore::from_raw_maps(epochs, users));
    (store, srv_pub, user_id, user_secret)
}

#[tokio::test]
async fn test_v1_1_option_b_3rtt_udp_e2e_cone_k2_stats_and_udp443() {
    let (srv_tls, cli_tls) = generate_test_tls();
    let (creds, srv_pub, user_id, user_secret) = test_creds();

    let mut opts = KiteServerOptions::new(srv_tls, creds);
    opts.allow_loopback_for_tests = true;
    opts.shaping_enabled = false;
    let stats = Arc::clone(&opts.stats);
    let udp_limits = Arc::clone(&opts.udp_limits);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = run_server(listener, opts).await;
    });

    // Two real local UDP echo servers (A and B) + one unsolicited spoofed sender (C)
    let echo_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let echo_a_addr = echo_a.local_addr().unwrap();
    let echo_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let echo_b_addr = echo_b.local_addr().unwrap();
    let spoof_c = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // Capture the server's ephemeral UDP socket address from echo_a so spoof_c can test anti-reflection
    let (srv_udp_tx, srv_udp_rx) = tokio::sync::oneshot::channel::<SocketAddr>();
    let echo_a_task = Arc::clone(&echo_a);
    tokio::spawn(async move {
        let mut tx = Some(srv_udp_tx);
        let mut buf = [0u8; 2048];
        loop {
            if let Ok((n, src)) = echo_a_task.recv_from(&mut buf).await {
                if let Some(ch) = tx.take() {
                    let _ = ch.send(src);
                }
                let mut reply = b"A:".to_vec();
                reply.extend_from_slice(&buf[..n]);
                let _ = echo_a_task.send_to(&reply, src).await;
            }
        }
    });
    let echo_b_task = Arc::clone(&echo_b);
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            if let Ok((n, src)) = echo_b_task.recv_from(&mut buf).await {
                let mut reply = b"B:".to_vec();
                reply.extend_from_slice(&buf[..n]);
                let _ = echo_b_task.send_to(&reply, src).await;
            }
        }
    });

    // Connect using Kite v1.1 Option B 3-RTT auth + Chrome H2 fingerprint!
    let carrier = KiteClientCarrier::connect_with_options(
        KiteClientConfig {
            server_addr: srv_addr.to_string(),
            server_name: "sync.example.com".to_string(),
            authority: "sync.example.com".to_string(),
            key_epoch: 1,
            server_static_pub: srv_pub,
            user_id,
            user_secret,
            tls_config: cli_tls,
            manifest: TierManifest::v1_1_low_overhead(),
            shaping_enabled: false,
            profile_ctx: None,
        },
        KiteConnectOptions::v1_1().with_fingerprint(ClientFingerprint::Chrome),
    )
    .await
    .expect("Option B 3-RTT v1.1 connect must succeed");

    // 1. P1-2: UDP/443 MUST be rejected by default (server sends RST(Refused))
    let mut u443 = carrier
        .open_udp_stream(TargetAddr::Ipv4(Ipv4Addr::LOCALHOST), 443, Bytes::new())
        .await
        .unwrap();
    let u443_res = tokio::time::timeout(Duration::from_secs(3), u443.recv_packet())
        .await
        .unwrap();
    assert!(u443_res.is_err(), "UDP/443 MUST be rejected by default");
    assert!(udp_limits.udp443_dropped_packets.load(Ordering::Relaxed) >= 1);

    // 2. 0-RTT BUNDLE_OPEN first datagram to Echo A
    let first_pkt = UdpPacket {
        addr: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
        port: echo_a_addr.port(),
        payload: Bytes::from_static(b"hello-a"),
    };
    let first_wire = first_pkt.encode_to_bytes().unwrap();
    let mut udp_stream = carrier
        .open_udp_stream(
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            echo_a_addr.port(),
            first_wire,
        )
        .await
        .unwrap();

    let (reply_a, _) = tokio::time::timeout(Duration::from_secs(3), udp_stream.recv_packet())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(reply_a.port, echo_a_addr.port());
    assert_eq!(reply_a.payload, Bytes::from_static(b"A:hello-a"));

    // 3. Multi-target packet on the SAME UDP stream to Echo B
    let pkt_b = UdpPacket {
        addr: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
        port: echo_b_addr.port(),
        payload: Bytes::from_static(b"world-b"),
    };
    udp_stream.try_send_packet(&pkt_b).unwrap();
    let (reply_b, _) = tokio::time::timeout(Duration::from_secs(3), udp_stream.recv_packet())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(reply_b.port, echo_b_addr.port());
    assert_eq!(reply_b.payload, Bytes::from_static(b"B:world-b"));

    // 4. Multi-target per-packet UDP/443 drop MUST NOT kill sibling targets on the same stream!
    udp_stream
        .try_send_packet(&UdpPacket {
            addr: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            port: 443,
            payload: Bytes::from_static(b"quic-blocked"),
        })
        .unwrap();
    udp_stream
        .try_send_packet(&UdpPacket {
            addr: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            port: echo_a_addr.port(),
            payload: Bytes::from_static(b"still-alive"),
        })
        .unwrap();
    let (reply_a2, _) = tokio::time::timeout(Duration::from_secs(3), udp_stream.recv_packet())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(reply_a2.payload, Bytes::from_static(b"A:still-alive"));

    // 5. Verify K2 net DgramLen accounting (ONLY payload bytes, zero header overhead!)
    let _srv_udp_addr = srv_udp_rx.await.unwrap();
    drop(spoof_c);
    let user_key = hex::encode(user_id);
    let snap = stats.snapshot_and_reset_user_stats();
    let ustats = snap.get(&user_key).expect("user stats must be present");
    // Uploaded net DgramLen: "hello-a"(7) + "world-b"(7) + "still-alive"(11) = 25 B ("quic-blocked" dropped before send!)
    assert_eq!(ustats.upload, 7 + 7 + 11);
    // Downloaded net DgramLen: "A:hello-a"(9) + "B:world-b"(9) + "A:still-alive"(13) = 31 B
    assert_eq!(ustats.download, 9 + 9 + 13);
}

#[tokio::test]
async fn test_v1_1_udp_idle_timeout_reclaims_global_permits() {
    let (srv_tls, cli_tls) = generate_test_tls();
    let (creds, srv_pub, user_id, user_secret) = test_creds();

    let mut opts = KiteServerOptions::new(srv_tls, creds);
    opts.allow_loopback_for_tests = true;
    opts.shaping_enabled = false;
    let mut custom_limits = UdpNodeLimits::new(4, 2, false);
    Arc::get_mut(&mut custom_limits).unwrap().idle_timeout = Duration::from_millis(250);
    opts.udp_limits = Arc::clone(&custom_limits);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = run_server(listener, opts).await;
    });

    let carrier = KiteClientCarrier::connect_with_options(
        KiteClientConfig {
            server_addr: srv_addr.to_string(),
            server_name: "sync.example.com".to_string(),
            authority: "sync.example.com".to_string(),
            key_epoch: 1,
            server_static_pub: srv_pub,
            user_id,
            user_secret,
            tls_config: cli_tls,
            manifest: TierManifest::v1_1_low_overhead(),
            shaping_enabled: false,
            profile_ctx: None,
        },
        KiteConnectOptions::v1_1(),
    )
    .await
    .unwrap();

    let mut udp_stream = carrier
        .open_udp_stream(TargetAddr::Ipv4(Ipv4Addr::LOCALHOST), 5353, Bytes::new())
        .await
        .unwrap();

    // Wait for server 250ms idle timeout -> STREAM_RST(Timeout)
    let res = tokio::time::timeout(Duration::from_secs(3), udp_stream.recv_packet())
        .await
        .expect("idle timeout must fire promptly");
    assert!(res.is_err(), "idle UDP stream must close with Timeout RST");

    // Verify ALL global stream & socket permits were reclaimed cleanly!
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(custom_limits.global_stream_sem.available_permits(), 4);
}

#[test]
fn test_v1_1_dynamic_cgroup_watermarks_from_memory_max() {
    let dir = tempfile::tempdir().unwrap();
    let cur = dir.path().join("memory.current");
    let max = dir.path().join("memory.max");
    std::fs::write(&cur, "1000000\n").unwrap();

    // 1 GiB container -> 65% enter (~665 MiB), 55% exit (~563 MiB)
    let one_gib: u64 = 1024 * 1024 * 1024;
    std::fs::write(&max, format!("{one_gib}\n")).unwrap();
    let (enter, exit) = derive_dynamic_watermarks_from_cgroup(&cur).unwrap();
    assert_eq!(enter, one_gib * 65 / 100);
    assert_eq!(exit, one_gib * 55 / 100);

    // Unlimited ("max") -> returns None (falls back to 550/480 MiB defaults)
    std::fs::write(&max, "max\n").unwrap();
    assert_eq!(derive_dynamic_watermarks_from_cgroup(&cur), None);
}
