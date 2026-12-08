//! Mirage control plane (K1–K8) and Phase 2 `PROFILE_PUSH` (K9) integration test suite.
//!
//! Covers all 6 Phase 1 groups + Phase 2 K9:
//! 1. K5: Loopback-only controller binding, constant-time Bearer 401/200, 443 Cover isolation
//! 2. K1 + K4: Hot reload via `PUT /configs` (new user + new KeyEpoch works, removed user kicked
//!    within < 1s with CARRIER_DRAIN, bad TOML / changed listen_addr returns 400 & retains old)
//! 3. K2: 64 MiB download + upload (incl. InitialPayload) exact payload accounting & read-and-zero
//! 4. K3 + K4: `/connections` (`metadata.inboundUser`, `metadata.sourceIP`) + `DELETE /connections/{id}`
//! 5. K6: Mismatched cert/key reload rejected via `keys_match()`, old cert continues serving
//! 6. K7: Systemd scope cgroup v2 path derivation & high-watermark trigger from `memory.current`
//! 7. K9: End-to-end `PROFILE_PUSH` (server pushes pre-signed 76B 0x9, client verifies & persists)

use std::collections::{BTreeMap, HashMap};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use bytes::Bytes;
use http::{Method, Request, StatusCode};
use rcgen::{CertificateParams, DnType, KeyPair};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

use kite_core::credit::HighWatermarkState;
use kite_core::crypto::{sign_profile_push, x25519_public_from_secret};
use kite_core::frame::TargetAddr;
use kite_core::scheduler::{TierManifest, baseline_tier_manifest_hash};
use kite_core::transport::{
    KiteClientCarrier, KiteClientConfig, build_client_tls_config, build_h2_client_builder,
    build_server_tls_config, build_server_tls_config_with_resolver,
};
use kite_core::validator::ProfileVerifyContext;
use kite_server::cert_reload::ReloadableCertResolver;
use kite_server::cgroup::{
    EvictionCooldown, MemorySample, memory_provider_for_config, parse_proc_self_cgroup_v2,
    poll_memory_budget_once, poll_memory_budget_with_cooldown,
};
use kite_server::config::{
    CredentialStore, ServerFileConfig, StaticServerSettings, UserCredential,
};
use kite_server::controller::{
    ControllerSecret, ControllerState, bind_controller_listener, run_controller,
};
use kite_server::ratelimit::AntiDosLimiter;
use kite_server::server::{KiteServerOptions, run_server};
use kite_server::stats::{ConnectionsResponse, UserTrafficStats};

/// Generate a self-signed cert+key pair returning both PEM strings and rustls DER/RootCertStore.
fn generate_pem_cert(
    cn: &str,
) -> (
    String,
    String,
    CertificateDer<'static>,
    PrivateKeyDer<'static>,
    RootCertStore,
) {
    let mut params = CertificateParams::new(vec![cn.to_string()]).unwrap();
    params
        .distinguished_name
        .push(DnType::CommonName, cn.to_string());
    let kp = KeyPair::generate().unwrap();
    let cert = params.self_signed(&kp).unwrap();
    let cert_pem = cert.pem();
    let key_pem = kp.serialize_pem();
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp.serialize_der()));
    let mut roots = RootCertStore::empty();
    roots.add(cert_der.clone()).unwrap();
    (cert_pem, key_pem, cert_der, key_der, roots)
}

/// Minimal HTTP/1.1 client for talking to the loopback controller.
async fn http1_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: &[u8],
) -> (u16, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(tok) = bearer {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    if !body.is_empty() {
        stream.write_all(body).await.unwrap();
    }
    stream.flush().await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("valid HTTP/1.1 response");
    let head = std::str::from_utf8(&raw[..split]).unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let resp_body = raw[split + 4..].to_vec();
    (status, resp_body)
}

#[tokio::test]
async fn test_k5_controller_loopback_auth_and_443_isolation() {
    // 1. Non-loopback controller address MUST be rejected at startup
    let non_loopback: SocketAddr = "0.0.0.0:0".parse().unwrap();
    assert!(
        bind_controller_listener(non_loopback).await.is_err(),
        "0.0.0.0 MUST be rejected by controller binder"
    );
    let public_ip: SocketAddr = "192.0.2.1:9090".parse().unwrap();
    assert!(
        bind_controller_listener(public_ip).await.is_err(),
        "non-loopback IP MUST be rejected by controller binder"
    );

    // 2. Start loopback controller + public Kite H2 server separately
    let (_, _, cert_der, key_der, roots) = generate_pem_cert("sync.example.com");
    let srv_tls = build_server_tls_config(vec![cert_der], key_der).unwrap();
    let cli_tls = build_client_tls_config(roots).unwrap();

    let mut creds = CredentialStore::default();
    creds.key_epochs.insert(1, [0x11u8; 32]);
    let creds_swap = Arc::new(ArcSwap::from_pointee(creds));

    let kite_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let kite_addr = kite_listener.local_addr().unwrap();
    let srv_opts = KiteServerOptions::new_with_swap(srv_tls, Arc::clone(&creds_swap));
    let stats = Arc::clone(&srv_opts.stats);
    let profile_swap = Arc::clone(&srv_opts.profile_push_payload);
    tokio::spawn(async move {
        let _ = run_server(kite_listener, srv_opts).await;
    });

    let ctrl_listener = bind_controller_listener("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let ctrl_addr = ctrl_listener.local_addr().unwrap();
    let ctrl_state = ControllerState {
        secret: Arc::new(ControllerSecret("super-secret-token".to_string())),
        config_path: Arc::new(Mutex::new(PathBuf::from("nonexistent.toml"))),
        static_settings: StaticServerSettings::from_listen_addr_only(kite_addr.to_string()),
        reload_lock: Arc::new(Mutex::new(())),
        credentials: creds_swap,
        profile_push_payload: profile_swap,
        max_seen_profile_ver: Arc::new(AtomicU32::new(0)),
        cert_resolver: None,
        stats,
        preauth_budget: None,
        shape_adv: None,
    };
    tokio::spawn(async move {
        let _ = run_controller(ctrl_listener, ctrl_state).await;
    });

    // 3. Missing / wrong Bearer -> 401; valid Bearer -> 200
    let (s_no_auth, _) = http1_request(ctrl_addr, "GET", "/version", None, &[]).await;
    assert_eq!(s_no_auth, 401);
    let (s_bad_auth, _) =
        http1_request(ctrl_addr, "GET", "/version", Some("wrong-secret"), &[]).await;
    assert_eq!(s_bad_auth, 401);

    let (s_ok, body) =
        http1_request(ctrl_addr, "GET", "/version", Some("super-secret-token"), &[]).await;
    assert_eq!(s_ok, 200);
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["protocol"], "kite");
    assert_eq!(v["wire_version"], 3);
    assert_eq!(v["supported_wire_versions"], serde_json::json!([1, 3]));

    // 4. Probe public Kite 443 H2 server for controller endpoints -> MUST NOT exist (404 Cover)!
    let tcp = TcpStream::connect(kite_addr).await.unwrap();
    let tls_s = TlsConnector::from(cli_tls)
        .connect(ServerName::try_from("sync.example.com").unwrap(), tcp)
        .await
        .unwrap();
    let (mut h2_cli, h2_conn) = build_h2_client_builder()
        .handshake::<_, Bytes>(tls_s)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    for (method, path) in [
        (Method::GET, "/version"),
        (Method::GET, "/user-stats"),
        (Method::GET, "/connections"),
        (Method::PUT, "/configs"),
        (Method::DELETE, "/connections/kite-1"),
    ] {
        let req = Request::builder()
            .method(method)
            .uri(format!("https://sync.example.com{path}"))
            .header("authorization", "Bearer super-secret-token")
            .body(())
            .unwrap();
        let (rf, _) = h2_cli.send_request(req, true).unwrap();
        let resp = rf.await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "public 443 must NEVER expose controller route {path}"
        );
    }
}

#[tokio::test]
async fn test_k1_k4_hot_reload_users_key_epoch_and_removed_user_kick() {
    let tmp = tempfile::tempdir().unwrap();
    let cert_path = tmp.path().join("cert.pem");
    let key_path = tmp.path().join("key.pem");
    let cfg_path = tmp.path().join("kite-server.toml");

    let (cert_pem, key_pem, _, _, roots) = generate_pem_cert("sync.example.com");
    std::fs::write(&cert_path, &cert_pem).unwrap();
    std::fs::write(&key_path, &key_pem).unwrap();

    let ep1_priv = [0x11u8; 32];
    let ep1_pub = x25519_public_from_secret(&ep1_priv);
    let ep2_priv = [0x22u8; 32];
    let ep2_pub = x25519_public_from_secret(&ep2_priv);
    let alice_uid = [0x01u8; 8];
    let alice_sec = [0xAAu8; 32];
    let bob_uid = [0x02u8; 8];
    let bob_sec = [0xBBu8; 32];

    let kite_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let kite_addr = kite_listener.local_addr().unwrap();

    let write_toml = |listen: &str, include_alice: bool, include_bob: bool| {
        let mut s = format!(
            "listen_addr = \"{listen}\"\ncert_path = {:?}\nkey_path = {:?}\n",
            cert_path, key_path
        );
        s.push_str(&format!(
            "\n[[key_epochs]]\nepoch = 1\nprivate_key_hex = \"{}\"\n",
            hex::encode(ep1_priv)
        ));
        if include_bob {
            s.push_str(&format!(
                "\n[[key_epochs]]\nepoch = 2\nprivate_key_hex = \"{}\"\n",
                hex::encode(ep2_priv)
            ));
        }
        if include_alice {
            s.push_str(&format!(
                "\n[[users]]\nname = \"alice\"\nuser_id_hex = \"{}\"\nsecret_hex = \"{}\"\n",
                hex::encode(alice_uid),
                hex::encode(alice_sec)
            ));
        }
        if include_bob {
            s.push_str(&format!(
                "\n[[users]]\nname = \"bob\"\nuser_id_hex = \"{}\"\nsecret_hex = \"{}\"\n",
                hex::encode(bob_uid),
                hex::encode(bob_sec)
            ));
        }
        std::fs::write(&cfg_path, s).unwrap();
    };

    write_toml(&kite_addr.to_string(), true, false);
    let initial_cfg: ServerFileConfig =
        toml::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
    let initial_creds = CredentialStore::from_config(&initial_cfg).unwrap();

    let resolver =
        ReloadableCertResolver::from_pem_files(cert_path.clone(), key_path.clone()).unwrap();
    let srv_tls = build_server_tls_config_with_resolver(Arc::clone(&resolver) as _).unwrap();
    let cli_tls = build_client_tls_config(roots).unwrap();

    let creds_swap = Arc::new(ArcSwap::from_pointee(initial_creds));
    let mut srv_opts = KiteServerOptions::new_with_swap(srv_tls, Arc::clone(&creds_swap));
    srv_opts.allow_loopback_for_tests = true;
    srv_opts.shaping_enabled = false;
    let stats = Arc::clone(&srv_opts.stats);
    let profile_swap = Arc::clone(&srv_opts.profile_push_payload);
    tokio::spawn(async move {
        let _ = run_server(kite_listener, srv_opts).await;
    });

    let ctrl_listener = bind_controller_listener("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let ctrl_addr = ctrl_listener.local_addr().unwrap();
    let secret = "reload-secret";
    let ctrl_state = ControllerState {
        secret: Arc::new(ControllerSecret(secret.to_string())),
        config_path: Arc::new(Mutex::new(cfg_path.clone())),
        static_settings: StaticServerSettings::from_file_config(&initial_cfg),
        reload_lock: Arc::new(Mutex::new(())),
        credentials: Arc::clone(&creds_swap),
        profile_push_payload: profile_swap,
        max_seen_profile_ver: Arc::new(AtomicU32::new(0)),
        cert_resolver: Some(resolver),
        stats: Arc::clone(&stats),
        preauth_budget: None,
        shape_adv: None,
    };
    tokio::spawn(async move {
        let _ = run_controller(ctrl_listener, ctrl_state).await;
    });

    // Alice connects before reload
    let alice_carrier = KiteClientCarrier::connect(KiteClientConfig {
        server_addr: kite_addr.to_string(),
        server_name: "sync.example.com".to_string(),
        authority: "sync.example.com:443".to_string(),
        key_epoch: 1,
        server_static_pub: ep1_pub,
        user_id: alice_uid,
        user_secret: alice_sec,
        tls_config: Arc::clone(&cli_tls),
        manifest: TierManifest::baseline_v1(),
        shaping_enabled: false,
        profile_ctx: None,
    })
    .await
    .unwrap();

    // Error case 1: listen_addr changed -> 400 and old config kept
    write_toml("127.0.0.1:19999", true, true);
    let (s_listen, _) = http1_request(ctrl_addr, "PUT", "/configs", Some(secret), &[]).await;
    assert_eq!(s_listen, 400);
    assert!(!alice_carrier.is_closed());

    // Error case 2: broken TOML -> 400 and old config kept
    std::fs::write(&cfg_path, "not valid = [toml").unwrap();
    let (s_bad, _) = http1_request(ctrl_addr, "PUT", "/configs", Some(secret), &[]).await;
    assert_eq!(s_bad, 400);
    assert!(!alice_carrier.is_closed());

    // Valid hot reload: remove alice, add bob on KeyEpoch 2
    write_toml(&kite_addr.to_string(), false, true);
    let t_reload = Instant::now();
    let (s_reload, _) = http1_request(ctrl_addr, "PUT", "/configs", Some(secret), &[]).await;
    assert_eq!(s_reload, 204);

    // Acceptance #3: deleted user alice MUST receive CARRIER_DRAIN and disconnect within < 1s!
    let mut disconnected = false;
    let mut saw_drain = false;
    while t_reload.elapsed() < Duration::from_millis(950) {
        if alice_carrier.drain_deadline().is_some() {
            saw_drain = true;
        }
        if alice_carrier.is_closed() {
            disconnected = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(saw_drain, "kicked alice carrier MUST receive CARRIER_DRAIN");
    assert!(
        disconnected,
        "deleted user alice MUST be disconnected within 1 second"
    );

    // Alice can no longer authenticate
    let alice_retry = KiteClientCarrier::connect(KiteClientConfig {
        server_addr: kite_addr.to_string(),
        server_name: "sync.example.com".to_string(),
        authority: "sync.example.com:443".to_string(),
        key_epoch: 1,
        server_static_pub: ep1_pub,
        user_id: alice_uid,
        user_secret: alice_sec,
        tls_config: Arc::clone(&cli_tls),
        manifest: TierManifest::baseline_v1(),
        shaping_enabled: false,
        profile_ctx: None,
    })
    .await;
    assert!(alice_retry.is_err());

    // Bob on new KeyEpoch 2 connects immediately!
    let bob_carrier = KiteClientCarrier::connect(KiteClientConfig {
        server_addr: kite_addr.to_string(),
        server_name: "sync.example.com".to_string(),
        authority: "sync.example.com:443".to_string(),
        key_epoch: 2,
        server_static_pub: ep2_pub,
        user_id: bob_uid,
        user_secret: bob_sec,
        tls_config: cli_tls,
        manifest: TierManifest::baseline_v1(),
        shaping_enabled: false,
        profile_ctx: None,
    })
    .await
    .expect("new user bob on KeyEpoch 2 must connect after hot reload");
    bob_carrier.drain(5_000);
}

#[tokio::test]
async fn test_k2_per_user_64mib_download_and_initial_payload_upload_reset() {
    let (_, _, cert_der, key_der, roots) = generate_pem_cert("sync.example.com");
    let srv_tls = build_server_tls_config(vec![cert_der], key_der).unwrap();
    let cli_tls = build_client_tls_config(roots).unwrap();

    let srv_priv = [0x33u8; 32];
    let srv_pub = x25519_public_from_secret(&srv_priv);
    let uid = [0x09u8; 8];
    let usec = [0x77u8; 32];

    let mut creds = CredentialStore::default();
    creds.key_epochs.insert(1, srv_priv);
    creds.users.insert(uid, UserCredential::new("alice".to_string(), usec));
    let creds_swap = Arc::new(ArcSwap::from_pointee(creds));

    // Target TCP server: reads 5,120 B upload (1,024 B InitialPayload + 4,096 B),
    // then streams exactly 64 MiB download.
    const EXPECTED_UPLOAD: usize = 1024 + 4096;
    const EXPECTED_DOWNLOAD: usize = 64 * 1024 * 1024;
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = target_listener.accept().await {
            let mut up_buf = vec![0u8; EXPECTED_UPLOAD];
            sock.read_exact(&mut up_buf).await.unwrap();
            let chunk = vec![0x42u8; 64 * 1024];
            let mut sent = 0usize;
            while sent < EXPECTED_DOWNLOAD {
                let take = (EXPECTED_DOWNLOAD - sent).min(chunk.len());
                sock.write_all(&chunk[..take]).await.unwrap();
                sent += take;
            }
            let _ = sock.shutdown().await;
        }
    });

    let kite_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let kite_addr = kite_listener.local_addr().unwrap();
    let mut srv_opts = KiteServerOptions::new_with_swap(srv_tls, Arc::clone(&creds_swap));
    srv_opts.allow_loopback_for_tests = true;
    // Keep shaping enabled so State B 16,375B padding/CHAFF runs on wire, proving stats exclude it!
    srv_opts.shaping_enabled = true;
    let stats = Arc::clone(&srv_opts.stats);
    let profile_swap = Arc::clone(&srv_opts.profile_push_payload);
    tokio::spawn(async move {
        let _ = run_server(kite_listener, srv_opts).await;
    });

    let ctrl_listener = bind_controller_listener("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let ctrl_addr = ctrl_listener.local_addr().unwrap();
    let secret = "stats-secret";
    let ctrl_state = ControllerState {
        secret: Arc::new(ControllerSecret(secret.to_string())),
        config_path: Arc::new(Mutex::new(PathBuf::from("unused.toml"))),
        static_settings: StaticServerSettings::from_listen_addr_only(kite_addr.to_string()),
        reload_lock: Arc::new(Mutex::new(())),
        credentials: creds_swap,
        profile_push_payload: profile_swap,
        max_seen_profile_ver: Arc::new(AtomicU32::new(0)),
        cert_resolver: None,
        stats,
        preauth_budget: None,
        shape_adv: None,
    };
    tokio::spawn(async move {
        let _ = run_controller(ctrl_listener, ctrl_state).await;
    });

    let carrier = KiteClientCarrier::connect(KiteClientConfig {
        server_addr: kite_addr.to_string(),
        server_name: "sync.example.com".to_string(),
        authority: "sync.example.com:443".to_string(),
        key_epoch: 1,
        server_static_pub: srv_pub,
        user_id: uid,
        user_secret: usec,
        tls_config: cli_tls,
        manifest: TierManifest::baseline_v1(),
        shaping_enabled: false,
        profile_ctx: None,
    })
    .await
    .unwrap();

    let mut stream = carrier
        .open_stream(
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            target_addr.port(),
            Bytes::from(vec![0x11u8; 1024]), // InitialPayload counted in upload!
        )
        .await
        .unwrap();
    stream.write_all(&vec![0x22u8; 4096]).await.unwrap();

    let mut got = 0usize;
    let mut rbuf = vec![0u8; 64 * 1024];
    while got < EXPECTED_DOWNLOAD {
        let n = stream.read(&mut rbuf).await.unwrap();
        assert!(n > 0, "unexpected EOF at {got}/{EXPECTED_DOWNLOAD}");
        got += n;
    }
    assert_eq!(got, EXPECTED_DOWNLOAD);

    // Query GET /user-stats -> exact payload bytes (< 1% error; actually 0% error!)
    let (status, body) = http1_request(ctrl_addr, "GET", "/user-stats", Some(secret), &[]).await;
    assert_eq!(status, 200);
    let map: BTreeMap<String, UserTrafficStats> = serde_json::from_slice(&body).unwrap();
    let alice = map.get("alice").expect("alice entry in /user-stats");
    assert_eq!(alice.upload, EXPECTED_UPLOAD as u64);
    assert_eq!(alice.download, EXPECTED_DOWNLOAD as u64);

    // Second GET /user-stats MUST be zeroed after read!
    let (status2, body2) = http1_request(ctrl_addr, "GET", "/user-stats", Some(secret), &[]).await;
    assert_eq!(status2, 200);
    let map2: BTreeMap<String, UserTrafficStats> = serde_json::from_slice(&body2).unwrap();
    assert!(map2.is_empty(), "counters must reset to 0 after read");
}

#[tokio::test]
async fn test_k3_k4_connections_registry_and_delete_kick_sends_drain() {
    let (_, _, cert_der, key_der, roots) = generate_pem_cert("sync.example.com");
    let srv_tls = build_server_tls_config(vec![cert_der], key_der).unwrap();
    let cli_tls = build_client_tls_config(roots).unwrap();

    let srv_priv = [0x44u8; 32];
    let srv_pub = x25519_public_from_secret(&srv_priv);
    let uid = [0x05u8; 8];
    let usec = [0x88u8; 32];

    let mut creds = CredentialStore::default();
    creds.key_epochs.insert(1, srv_priv);
    creds.users.insert(uid, UserCredential::new("charlie".to_string(), usec));
    let creds_swap = Arc::new(ArcSwap::from_pointee(creds));

    let hold_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hold_addr = hold_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = hold_listener.accept().await {
            let mut b = [0u8; 16];
            let _ = sock.read(&mut b).await;
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    });

    let kite_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let kite_addr = kite_listener.local_addr().unwrap();
    let mut srv_opts = KiteServerOptions::new_with_swap(srv_tls, Arc::clone(&creds_swap));
    srv_opts.allow_loopback_for_tests = true;
    srv_opts.shaping_enabled = false;
    let stats = Arc::clone(&srv_opts.stats);
    let profile_swap = Arc::clone(&srv_opts.profile_push_payload);
    tokio::spawn(async move {
        let _ = run_server(kite_listener, srv_opts).await;
    });

    let ctrl_listener = bind_controller_listener("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let ctrl_addr = ctrl_listener.local_addr().unwrap();
    let secret = "kick-secret";
    let ctrl_state = ControllerState {
        secret: Arc::new(ControllerSecret(secret.to_string())),
        config_path: Arc::new(Mutex::new(PathBuf::from("unused.toml"))),
        static_settings: StaticServerSettings::from_listen_addr_only(kite_addr.to_string()),
        reload_lock: Arc::new(Mutex::new(())),
        credentials: creds_swap,
        profile_push_payload: profile_swap,
        max_seen_profile_ver: Arc::new(AtomicU32::new(0)),
        cert_resolver: None,
        stats,
        preauth_budget: None,
        shape_adv: None,
    };
    tokio::spawn(async move {
        let _ = run_controller(ctrl_listener, ctrl_state).await;
    });

    let carrier = KiteClientCarrier::connect(KiteClientConfig {
        server_addr: kite_addr.to_string(),
        server_name: "sync.example.com".to_string(),
        authority: "sync.example.com:443".to_string(),
        key_epoch: 1,
        server_static_pub: srv_pub,
        user_id: uid,
        user_secret: usec,
        tls_config: cli_tls,
        manifest: TierManifest::baseline_v1(),
        shaping_enabled: false,
        profile_ctx: None,
    })
    .await
    .unwrap();

    let _s = carrier
        .open_stream(
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            hold_addr.port(),
            Bytes::from_static(b"hi"),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // GET /connections aligns metadata.inboundUser & metadata.sourceIP with mirage-rs
    let (status, body) = http1_request(ctrl_addr, "GET", "/connections", Some(secret), &[]).await;
    assert_eq!(status, 200);
    let parsed: ConnectionsResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed.connections.len(), 1);
    let c = &parsed.connections[0];
    assert_eq!(c.metadata.inbound_user, "charlie");
    assert_eq!(c.metadata.source_ip, "127.0.0.1");
    assert_eq!(c.streams, 1);

    // DELETE /connections/{id} -> sends CARRIER_DRAIN(1000ms) and tears down carrier < 1s
    let del_path = format!("/connections/{}", c.id);
    let t0 = Instant::now();
    let (del_status, _) = http1_request(ctrl_addr, "DELETE", &del_path, Some(secret), &[]).await;
    assert_eq!(del_status, 204);

    let mut saw_drain = false;
    let mut closed = false;
    while t0.elapsed() < Duration::from_millis(950) {
        if carrier.drain_deadline().is_some() {
            saw_drain = true;
        }
        if carrier.is_closed() {
            closed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(saw_drain, "DELETE /connections/{{id}} MUST emit CARRIER_DRAIN");
    assert!(closed, "kicked carrier MUST close within < 1s");

    // Registry unregisters automatically on carrier exit
    tokio::time::sleep(Duration::from_millis(50)).await;
    let (status2, body2) = http1_request(ctrl_addr, "GET", "/connections", Some(secret), &[]).await;
    assert_eq!(status2, 200);
    let parsed2: ConnectionsResponse = serde_json::from_slice(&body2).unwrap();
    assert!(parsed2.connections.is_empty());

    // Nonexistent connection returns 404
    let (s404, _) =
        http1_request(ctrl_addr, "DELETE", "/connections/kite-9999", Some(secret), &[]).await;
    assert_eq!(s404, 404);
}

#[tokio::test]
async fn test_k6_cert_mismatch_reload_retains_old_certificate() {
    let tmp = tempfile::tempdir().unwrap();
    let cert_path = tmp.path().join("fullchain.pem");
    let key_path = tmp.path().join("privkey.pem");
    let cfg_path = tmp.path().join("kite-server.toml");

    let (cert_a_pem, key_a_pem, _, _, roots_a) = generate_pem_cert("sync.example.com");
    let (cert_b_pem, key_b_pem, _, _, roots_b) = generate_pem_cert("sync.example.com");

    std::fs::write(&cert_path, &cert_a_pem).unwrap();
    std::fs::write(&key_path, &key_a_pem).unwrap();

    let srv_priv = [0x55u8; 32];
    let srv_pub = x25519_public_from_secret(&srv_priv);
    let uid = [0x06u8; 8];
    let usec = [0x99u8; 32];

    let kite_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let kite_addr = kite_listener.local_addr().unwrap();

    let toml_str = format!(
        "listen_addr = \"{kite_addr}\"\ncert_path = {:?}\nkey_path = {:?}\n\n[[key_epochs]]\nepoch = 1\nprivate_key_hex = \"{}\"\n\n[[users]]\nname = \"u1\"\nuser_id_hex = \"{}\"\nsecret_hex = \"{}\"\n",
        cert_path,
        key_path,
        hex::encode(srv_priv),
        hex::encode(uid),
        hex::encode(usec)
    );
    std::fs::write(&cfg_path, &toml_str).unwrap();

    let resolver =
        ReloadableCertResolver::from_pem_files(cert_path.clone(), key_path.clone()).unwrap();
    let srv_tls = build_server_tls_config_with_resolver(Arc::clone(&resolver) as _).unwrap();

    let file_cfg: ServerFileConfig = toml::from_str(&toml_str).unwrap();
    let creds_swap = Arc::new(ArcSwap::from_pointee(
        CredentialStore::from_config(&file_cfg).unwrap(),
    ));
    let srv_opts = KiteServerOptions::new_with_swap(srv_tls, Arc::clone(&creds_swap));
    let stats = Arc::clone(&srv_opts.stats);
    let profile_swap = Arc::clone(&srv_opts.profile_push_payload);
    tokio::spawn(async move {
        let _ = run_server(kite_listener, srv_opts).await;
    });

    let ctrl_listener = bind_controller_listener("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let ctrl_addr = ctrl_listener.local_addr().unwrap();
    let secret = "cert-secret";
    let ctrl_state = ControllerState {
        secret: Arc::new(ControllerSecret(secret.to_string())),
        config_path: Arc::new(Mutex::new(cfg_path)),
        static_settings: StaticServerSettings::from_file_config(&file_cfg),
        reload_lock: Arc::new(Mutex::new(())),
        credentials: creds_swap,
        profile_push_payload: profile_swap,
        max_seen_profile_ver: Arc::new(AtomicU32::new(0)),
        cert_resolver: Some(Arc::clone(&resolver)),
        stats,
        preauth_budget: None,
        shape_adv: None,
    };
    tokio::spawn(async move {
        let _ = run_controller(ctrl_listener, ctrl_state).await;
    });

    // Replace ONLY private key with key_b (mismatched with cert_a!)
    std::fs::write(&key_path, &key_b_pem).unwrap();
    assert!(
        resolver.reload().is_err(),
        "mismatched cert/key MUST fail reload via keys_match()"
    );
    let (s_bad, _) = http1_request(ctrl_addr, "PUT", "/configs", Some(secret), &[]).await;
    assert_eq!(s_bad, 400, "PUT /configs MUST return 400 on cert/key mismatch");

    // Old cert A MUST still work seamlessly!
    let c_a = KiteClientCarrier::connect(KiteClientConfig {
        server_addr: kite_addr.to_string(),
        server_name: "sync.example.com".to_string(),
        authority: "sync.example.com:443".to_string(),
        key_epoch: 1,
        server_static_pub: srv_pub,
        user_id: uid,
        user_secret: usec,
        tls_config: build_client_tls_config(roots_a).unwrap(),
        manifest: TierManifest::baseline_v1(),
        shaping_enabled: false,
        profile_ctx: None,
    })
    .await
    .expect("server MUST keep serving valid cert A after mismatch failure");
    c_a.drain(5_000);

    // Now write matching cert_b -> PUT /configs succeeds and clients trusting cert B connect!
    std::fs::write(&cert_path, &cert_b_pem).unwrap();
    let (s_good, _) = http1_request(ctrl_addr, "PUT", "/configs", Some(secret), &[]).await;
    assert_eq!(s_good, 204);

    let c_b = KiteClientCarrier::connect(KiteClientConfig {
        server_addr: kite_addr.to_string(),
        server_name: "sync.example.com".to_string(),
        authority: "sync.example.com:443".to_string(),
        key_epoch: 1,
        server_static_pub: srv_pub,
        user_id: uid,
        user_secret: usec,
        tls_config: build_client_tls_config(roots_b).unwrap(),
        manifest: TierManifest::baseline_v1(),
        shaping_enabled: false,
        profile_ctx: None,
    })
    .await
    .expect("server MUST serve cert B after valid reload");
    c_b.drain(5_000);
}

#[test]
fn test_k7_cgroup_v2_systemd_scope_derivation_and_high_watermark() {
    assert_eq!(
        parse_proc_self_cgroup_v2("0::/system.slice/kite-server.service\n"),
        Some(PathBuf::from(
            "/sys/fs/cgroup/system.slice/kite-server.service/memory.current"
        ))
    );
    assert_eq!(
        parse_proc_self_cgroup_v2("12:memory:/legacy\n0::/user.slice/user-0.slice/session-1.scope\n"),
        Some(PathBuf::from(
            "/sys/fs/cgroup/user.slice/user-0.slice/session-1.scope/memory.current"
        ))
    );
    assert_eq!(
        parse_proc_self_cgroup_v2("0::/\n"),
        Some(PathBuf::from("/sys/fs/cgroup/memory.current"))
    );
    assert_eq!(parse_proc_self_cgroup_v2("1:cpu:/only-v1\n"), None);

    // Simulated systemd scope memory.current reading > 550 MiB enters high-watermark
    let tmp = tempfile::tempdir().unwrap();
    let mem_file = tmp.path().join("memory.current");
    std::fs::write(&mem_file, "600000000\n").unwrap();
    let provider = memory_provider_for_config(Some(&mem_file));
    let reading = provider();
    assert_eq!(reading, 600_000_000);

    let mut wm = HighWatermarkState::new();
    assert!(wm.update(reading), "600 MB > 550 MiB MUST trigger high-watermark");
}

#[tokio::test]
async fn test_k9_profile_push_end_to_end_server_push_and_client_verify_persist() {
    let (_, _, cert_der, key_der, roots) = generate_pem_cert("sync.example.com");
    let srv_tls = build_server_tls_config(vec![cert_der], key_der).unwrap();
    let cli_tls = build_client_tls_config(roots).unwrap();

    let srv_priv = [0x66u8; 32];
    let srv_pub = x25519_public_from_secret(&srv_priv);
    let uid = [0x07u8; 8];
    let usec = [0xCCu8; 32];

    let mut creds = CredentialStore::default();
    creds.key_epochs.insert(1, srv_priv);
    creds.users.insert(uid, UserCredential::new("prof-user".to_string(), usec));

    // Panel pre-signs a 76B PROFILE_PUSH (ProfileVer=2, TierID=1); server NEVER holds Ed25519 privkey!
    let ed_seed = [0x88u8; 32];
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    let manifest_hash = baseline_tier_manifest_hash();
    let (ed_pub, _sig, payload_76) = sign_profile_push(
        &ed_seed,
        2,
        now_unix,
        1,
        "sync.example.com",
        &manifest_hash,
    );

    let kite_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let kite_addr = kite_listener.local_addr().unwrap();
    let srv_opts = KiteServerOptions::new(srv_tls, Arc::new(creds));
    srv_opts.profile_push_payload.store(Arc::new(Some(payload_76)));
    tokio::spawn(async move {
        let _ = run_server(kite_listener, srv_opts).await;
    });

    let mut known_tiers = HashMap::new();
    known_tiers.insert(1u16, manifest_hash);
    let observed_ver = Arc::new(AtomicU32::new(1));
    let observed_cb = Arc::clone(&observed_ver);

    let carrier = KiteClientCarrier::connect_with_profile_hook(
        KiteClientConfig {
            server_addr: kite_addr.to_string(),
            server_name: "sync.example.com".to_string(),
            authority: "SYNC.EXAMPLE.COM:443".to_string(),
            key_epoch: 1,
            server_static_pub: srv_pub,
            user_id: uid,
            user_secret: usec,
            tls_config: cli_tls,
            manifest: TierManifest::baseline_v1(),
            shaping_enabled: false,
            profile_ctx: Some(ProfileVerifyContext {
                authority_norm: "sync.example.com".to_string(),
                primary_pub: ed_pub,
                backup_pub: None,
                known_tiers,
                persisted_ver: 1,
                disabled: false,
            }),
        },
        Some(Arc::new(move |new_ver, tier_id| {
            assert_eq!(tier_id, 1);
            observed_cb.store(new_ver, Ordering::Release);
        })),
    )
    .await
    .unwrap();

    // Wait briefly for the 0x9 PROFILE_PUSH frame pushed right after carrier setup
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(2) {
        if observed_ver.load(Ordering::Acquire) == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(
        observed_ver.load(Ordering::Acquire),
        2,
        "client persistence hook MUST receive verified ProfileVer=2"
    );
    assert_eq!(carrier.persisted_profile_ver(), Some(2));
    assert!(!carrier.is_closed());
}

#[test]
fn test_k8_cli_check_valid_and_invalid_configs() {
    let tmp = tempfile::tempdir().unwrap();
    let cert_path = tmp.path().join("cert.pem");
    let key_path = tmp.path().join("key.pem");
    let cfg_path = tmp.path().join("kite-server.toml");

    let (cert_a, key_a, _, _, _) = generate_pem_cert("sync.example.com");
    let (_, key_b, _, _, _) = generate_pem_cert("sync.example.com");
    std::fs::write(&cert_path, &cert_a).unwrap();
    std::fs::write(&key_path, &key_a).unwrap();

    let toml_str = format!(
        "listen_addr = \"127.0.0.1:443\"\ncert_path = {:?}\nkey_path = {:?}\n\n[[key_epochs]]\nepoch = 1\nprivate_key_hex = \"101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f\"\n\n[[users]]\nuser_id_hex = \"0102030405060708\"\nsecret_hex = \"505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f\"\n",
        cert_path, key_path
    );
    std::fs::write(&cfg_path, &toml_str).unwrap();

    let bin = env!("CARGO_BIN_EXE_kite-server");
    let out_ok = std::process::Command::new(bin)
        .arg("--check")
        .arg(&cfg_path)
        .output()
        .expect("run kite-server --check");
    assert!(
        out_ok.status.success(),
        "--check should succeed on valid config: {}",
        String::from_utf8_lossy(&out_ok.stderr)
    );

    // Mismatched key MUST fail --check
    std::fs::write(&key_path, &key_b).unwrap();
    let out_bad = std::process::Command::new(bin)
        .arg("--check")
        .arg(&cfg_path)
        .output()
        .expect("run kite-server --check mismatched");
    assert!(
        !out_bad.status.success(),
        "--check MUST fail on mismatched cert/key"
    );

    // K5: Running with --controller and empty KITE_CONTROLLER_SECRET MUST refuse startup!
    std::fs::write(&key_path, &key_a).unwrap();
    let out_empty_secret = std::process::Command::new(bin)
        .env("KITE_CONTROLLER_SECRET", "")
        .arg("--controller")
        .arg("127.0.0.1:0")
        .arg(&cfg_path)
        .output()
        .expect("run kite-server empty controller secret");
    assert!(
        !out_empty_secret.status.success(),
        "empty KITE_CONTROLLER_SECRET MUST refuse startup"
    );
}

#[test]
fn test_p0_4_ratelimit_bounded_memory_under_high_frequency_same_ip() {
    let limiter = AntiDosLimiter::new(1_000_000.0, 1_000_000.0);
    let ip = std::net::IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
    for _ in 0..100_000 {
        let _ = limiter.allow_cheap(ip);
    }
    assert_eq!(
        limiter.tracked_cheap_ips(),
        1,
        "P0-4: 100k requests from same IP MUST keep LRU table size strictly 1"
    );
}

#[tokio::test]
async fn test_p0_2_global_mem_evict_across_multiple_connections() {
    let (_, _, cert_der, key_der, roots) = generate_pem_cert("sync.example.com");
    let srv_tls = build_server_tls_config(vec![cert_der], key_der).unwrap();
    let cli_tls = build_client_tls_config(roots).unwrap();

    let srv_priv = [0x71u8; 32];
    let srv_pub = x25519_public_from_secret(&srv_priv);
    let uid = [0x11u8; 8];
    let usec = [0x72u8; 32];

    let mut creds = CredentialStore::default();
    creds.key_epochs.insert(1, srv_priv);
    creds.users.insert(uid, UserCredential::new("evict-u".to_string(), usec));

    // Hold target open
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = target.accept().await {
            tokio::spawn(async move {
                let mut b = [0u8; 64];
                let _ = s.read(&mut b).await;
                tokio::time::sleep(Duration::from_secs(30)).await;
            });
        }
    });

    let kite_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let kite_addr = kite_listener.local_addr().unwrap();
    let mut srv_opts = KiteServerOptions::new(srv_tls, Arc::new(creds));
    srv_opts.allow_loopback_for_tests = true;
    srv_opts.shaping_enabled = false;
    let budget = Arc::clone(&srv_opts.global_budget);
    let stats = Arc::clone(&srv_opts.stats);
    tokio::spawn(async move {
        let _ = run_server(kite_listener, srv_opts).await;
    });

    // Open 2 independent client connections, each with 1 active stream (4 MiB granted each -> ΣG = 8 MiB!)
    let mut streams = Vec::new();
    let mut carriers = Vec::new();
    for _ in 0..2 {
        let c = KiteClientCarrier::connect(KiteClientConfig {
            server_addr: kite_addr.to_string(),
            server_name: "sync.example.com".to_string(),
            authority: "sync.example.com:443".to_string(),
            key_epoch: 1,
            server_static_pub: srv_pub,
            user_id: uid,
            user_secret: usec,
            tls_config: Arc::clone(&cli_tls),
            manifest: TierManifest::baseline_v1(),
            shaping_enabled: false,
            profile_ctx: None,
        })
        .await
        .unwrap();
        let s = c
            .open_stream(
                TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
                target_addr.port(),
                Bytes::from_static(b"hi"),
            )
            .await
            .unwrap();
        streams.push(s);
        carriers.push(c);
    }
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Process-wide ΣG MUST aggregate across BOTH connections (v1.2 R-1 demand-driven: 2 × 512 KiB ≈ 1 MiB)
    assert!(
        budget.sum_granted() >= 768 * 1024,
        "process-wide ΣG must aggregate across connections, got {}",
        budget.sum_granted()
    );

    // Trigger high-watermark (> 550 MiB) -> cross-connection MemEvict MUST evict streams!
    let evicted = poll_memory_budget_once(&budget, &stats, 560 * 1024 * 1024);
    assert!(
        evicted >= 1,
        "high-watermark poll_memory_budget_once MUST evict at least 1 stream via MemEvict"
    );

    // At least one client stream receives STREAM_RST(MemEvict)
    let mut saw_mem_evict = false;
    for s in &mut streams {
        let mut b = [0u8; 16];
        if let Ok(Err(e)) = tokio::time::timeout(Duration::from_millis(500), s.read(&mut b)).await {
            if e.to_string().contains("MemEvict") {
                saw_mem_evict = true;
            }
        }
    }
    assert!(saw_mem_evict, "evicted stream MUST receive STREAM_RST(MemEvict)");
    drop(carriers);
}

#[tokio::test]
async fn test_p1_12_concurrent_put_secret_rotation_and_authed_revocation() {
    let tmp = tempfile::tempdir().unwrap();
    let cert_path = tmp.path().join("cert.pem");
    let key_path = tmp.path().join("key.pem");
    let cfg_path = tmp.path().join("kite-server.toml");

    let (cert_pem, key_pem, _, _, roots) = generate_pem_cert("sync.example.com");
    std::fs::write(&cert_path, &cert_pem).unwrap();
    std::fs::write(&key_path, &key_pem).unwrap();

    let ep1_priv = [0x81u8; 32];
    let ep1_pub = x25519_public_from_secret(&ep1_priv);
    let alice_uid = [0x21u8; 8];
    let alice_sec1 = [0xA1u8; 32];
    let alice_sec2 = [0xA2u8; 32];

    let kite_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let kite_addr = kite_listener.local_addr().unwrap();

    let write_cfg = |sec: [u8; 32]| {
        let s = format!(
            "listen_addr = \"{kite_addr}\"\ncert_path = {:?}\nkey_path = {:?}\n\n[[key_epochs]]\nepoch = 1\nprivate_key_hex = \"{}\"\n\n[[users]]\nname = \"alice\"\nuser_id_hex = \"{}\"\nsecret_hex = \"{}\"\n",
            cert_path,
            key_path,
            hex::encode(ep1_priv),
            hex::encode(alice_uid),
            hex::encode(sec)
        );
        std::fs::write(&cfg_path, s).unwrap();
    };
    write_cfg(alice_sec1);

    let initial_cfg: ServerFileConfig =
        toml::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
    let resolver =
        ReloadableCertResolver::from_pem_files(cert_path.clone(), key_path.clone()).unwrap();
    let srv_tls = build_server_tls_config_with_resolver(Arc::clone(&resolver) as _).unwrap();
    let cli_tls = build_client_tls_config(roots).unwrap();

    let creds_swap = Arc::new(ArcSwap::from_pointee(
        CredentialStore::from_config(&initial_cfg).unwrap(),
    ));
    let mut srv_opts = KiteServerOptions::new_with_swap(srv_tls, Arc::clone(&creds_swap));
    srv_opts.allow_loopback_for_tests = true;
    srv_opts.shaping_enabled = false;
    let stats = Arc::clone(&srv_opts.stats);
    let profile_swap = Arc::clone(&srv_opts.profile_push_payload);
    tokio::spawn(async move {
        let _ = run_server(kite_listener, srv_opts).await;
    });

    let ctrl_listener = bind_controller_listener("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let ctrl_addr = ctrl_listener.local_addr().unwrap();
    let secret = "p1-12-secret";
    let ctrl_state = ControllerState {
        secret: Arc::new(ControllerSecret(secret.to_string())),
        config_path: Arc::new(Mutex::new(cfg_path.clone())),
        static_settings: StaticServerSettings::from_file_config(&initial_cfg),
        reload_lock: Arc::new(Mutex::new(())),
        credentials: Arc::clone(&creds_swap),
        profile_push_payload: profile_swap,
        max_seen_profile_ver: Arc::new(AtomicU32::new(0)),
        cert_resolver: Some(resolver),
        stats,
        preauth_budget: None,
        shape_adv: None,
    };
    tokio::spawn(async move {
        let _ = run_controller(ctrl_listener, ctrl_state).await;
    });

    // 1. Alice connects with secret 1
    let alice_c1 = KiteClientCarrier::connect(KiteClientConfig {
        server_addr: kite_addr.to_string(),
        server_name: "sync.example.com".to_string(),
        authority: "sync.example.com:443".to_string(),
        key_epoch: 1,
        server_static_pub: ep1_pub,
        user_id: alice_uid,
        user_secret: alice_sec1,
        tls_config: Arc::clone(&cli_tls),
        manifest: TierManifest::baseline_v1(),
        shaping_enabled: false,
        profile_ctx: None,
    })
    .await
    .unwrap();

    // 2. Also open a second connection that completes GET /v1/sync/session (AUTHED state) BEFORE reload!
    let tcp_authed = TcpStream::connect(kite_addr).await.unwrap();
    let tls_authed = TlsConnector::from(Arc::clone(&cli_tls))
        .connect(ServerName::try_from("sync.example.com").unwrap(), tcp_authed)
        .await
        .unwrap();
    let tls_binding =
        kite_core::transport::export_tls_binding_client(tls_authed.get_ref().1).unwrap();
    let (mut h2_authed, h2_conn) = build_h2_client_builder()
        .handshake::<_, Bytes>(tls_authed)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });
    let now_u32 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    let sealed = kite_core::crypto::seal_auth_token(
        1,
        &ep1_pub,
        &alice_uid,
        &alice_sec1,
        now_u32,
        "sync.example.com",
        kite_core::PATH_SYNC_SESSION,
        &tls_binding,
    )
    .unwrap();
    let get_req = Request::builder()
        .method(Method::GET)
        .uri("https://sync.example.com/v1/sync/session")
        .header("authorization", format!("Bearer {}", sealed.auth_token_123))
        .body(())
        .unwrap();
    let (rf, _) = h2_authed.send_request(get_req, true).unwrap();
    let get_resp = rf.await.unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    let mut b_stream = get_resp.into_body();
    let mut json_buf = Vec::new();
    while let Some(Ok(c)) = b_stream.data().await {
        json_buf.extend_from_slice(&c);
    }
    let (session_tok, _) = kite_core::crypto::decode_auth_response_json(&json_buf).unwrap();

    // 3. Rotate alice's secret (keeping name = "alice"!) and fire 4 concurrent PUT /configs!
    write_cfg(alice_sec2);
    let (r1, r2, r3, r4) = tokio::join!(
        http1_request(ctrl_addr, "PUT", "/configs", Some(secret), &[]),
        http1_request(ctrl_addr, "PUT", "/configs", Some(secret), &[]),
        http1_request(ctrl_addr, "PUT", "/configs", Some(secret), &[]),
        http1_request(ctrl_addr, "PUT", "/configs", Some(secret), &[]),
    );
    assert_eq!((r1.0, r2.0, r3.0, r4.0), (204, 204, 204, 204));

    // P1-12: Secret rotation (same name!) MUST kick old active carrier within < 1s!
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_millis(950) && !alice_c1.is_closed() {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        alice_c1.is_closed(),
        "P1-12: rotating user secret (same name) MUST kick existing carrier"
    );

    // P1-12: Pre-reload AUTHED connection trying POST /v1/sync/channel MUST now be rejected (401)!
    let post_req = Request::builder()
        .method(Method::POST)
        .uri("https://sync.example.com/v1/sync/channel")
        .header("authorization", format!("Bearer {}", session_tok.as_str()))
        .body(())
        .unwrap();
    let (post_rf, _post_send) = h2_authed.send_request(post_req, false).unwrap();
    let post_resp = post_rf.await.unwrap();
    assert_eq!(
        post_resp.status(),
        StatusCode::NOT_FOUND,
        "P1-12: revoked AUTHED session MUST NOT enter CHANNEL_ACTIVE (returns uniform Cover 404)"
    );
}

#[tokio::test]
async fn test_p0_a_active_carrier_survives_idle_timeout_and_idle_conn_closes() {
    // Exact P0-A dual probe from Round 2 re-review:
    // 1. Set h2_idle_timeout = 300ms; active Kite carrier continuously echoing across 900ms
    //    (3x idle timeout) MUST remain alive and healthy (!is_closed()).
    // 2. Truly idle H2 connection without active carrier MUST close cleanly after ~300ms.
    let (_cert_pem, _key_pem, cert_der, key_der, roots) = generate_pem_cert("sync.example.com");
    let srv_tls = build_server_tls_config(vec![cert_der], key_der).unwrap();
    let cli_tls = build_client_tls_config(roots).unwrap();

    let ep1_priv = [0x91u8; 32];
    let ep1_pub = x25519_public_from_secret(&ep1_priv);
    let uid = [0x44u8; 8];
    let usec = [0x55u8; 32];
    let mut eps = HashMap::new();
    eps.insert(1u8, ep1_priv);
    let mut users = HashMap::new();
    users.insert(uid, UserCredential::new("alice".into(), usec));
    let creds = Arc::new(CredentialStore {
        key_epochs: eps,
        users,
        node_udp_enabled: true,
    });

    // Local TCP echo server
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let kite_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let kite_addr = kite_listener.local_addr().unwrap();
    let mut srv_opts = KiteServerOptions::new(srv_tls, creds);
    srv_opts.allow_loopback_for_tests = true;
    srv_opts.shaping_enabled = false;
    srv_opts.h2_idle_timeout = Duration::from_millis(300);
    tokio::spawn(async move {
        let _ = run_server(kite_listener, srv_opts).await;
    });

    // Part 1: Active carrier echoing across 900ms (> 3x 300ms idle timeout) MUST survive!
    let carrier = KiteClientCarrier::connect(KiteClientConfig {
        server_addr: kite_addr.to_string(),
        server_name: "sync.example.com".to_string(),
        authority: "sync.example.com:443".to_string(),
        key_epoch: 1,
        server_static_pub: ep1_pub,
        user_id: uid,
        user_secret: usec,
        tls_config: Arc::clone(&cli_tls),
        manifest: TierManifest::baseline_v1(),
        shaping_enabled: false,
        profile_ctx: None,
    })
    .await
    .unwrap();

    let mut stream = carrier
        .open_stream(
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            echo_addr.port(),
            Bytes::new(),
        )
        .await
        .unwrap();

    for i in 0..9u8 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let msg = [0xA0 + i; 16];
        stream
            .write_all(&msg)
            .await
            .expect("P0-A: active carrier MUST NOT disconnect on h2_idle_timeout");
        let mut resp = [0u8; 16];
        tokio::time::timeout(Duration::from_secs(1), stream.read_exact(&mut resp))
            .await
            .unwrap()
            .expect("P0-A: active carrier echo MUST succeed past idle timeout");
        assert_eq!(resp, msg);
        assert!(
            !carrier.is_closed(),
            "P0-A: active carrier must stay open at tick {i}"
        );
    }

    // Part 2: Truly idle H2 connection (no carrier) MUST close after ~300ms!
    let tcp_idle = TcpStream::connect(kite_addr).await.unwrap();
    let tls_idle = TlsConnector::from(cli_tls)
        .connect(ServerName::try_from("sync.example.com").unwrap(), tcp_idle)
        .await
        .unwrap();
    let (_h2_idle_cli, h2_idle_conn) = build_h2_client_builder()
        .handshake::<_, Bytes>(tls_idle)
        .await
        .unwrap();
    let idle_t0 = Instant::now();
    let closed_in_time = tokio::time::timeout(Duration::from_millis(1_200), h2_idle_conn)
        .await
        .is_ok();
    assert!(
        closed_in_time,
        "P0-A: truly idle H2 connection MUST close after h2_idle_timeout (300ms)"
    );
    assert!(
        idle_t0.elapsed() >= Duration::from_millis(220),
        "P0-A: idle H2 connection closed too early ({:?})",
        idle_t0.elapsed()
    );
}

#[tokio::test]
async fn test_p1_d_and_p2_8_revocation_race_and_profile_disable_rollback_guard() {
    let tmp = tempfile::tempdir().unwrap();
    let cert_path = tmp.path().join("cert.pem");
    let key_path = tmp.path().join("key.pem");
    let cfg_path = tmp.path().join("kite-server.toml");

    let (cert_pem, key_pem, _, _, roots) = generate_pem_cert("sync.example.com");
    std::fs::write(&cert_path, &cert_pem).unwrap();
    std::fs::write(&key_path, &key_pem).unwrap();

    let ep1_priv = [0x92u8; 32];
    let ep1_pub = x25519_public_from_secret(&ep1_priv);
    let uid = [0x33u8; 8];
    let usec = [0x66u8; 32];
    let ed_seed = [0x77u8; 32];
    let now_u32 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    let manifest_hash = baseline_tier_manifest_hash();
    let (_, _, payload_v2) =
        sign_profile_push(&ed_seed, 2, now_u32, 1, "sync.example.com", &manifest_hash);
    let (_, _, payload_v1) =
        sign_profile_push(&ed_seed, 1, now_u32, 1, "sync.example.com", &manifest_hash);

    let kite_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let kite_addr = kite_listener.local_addr().unwrap();

    let bob_uid = [0x34u8; 8];
    let bob_sec = [0x67u8; 32];
    let write_cfg = |include_alice: bool, profile_hex: Option<String>| {
        let mut s = format!(
            "listen_addr = \"{kite_addr}\"\ncert_path = {:?}\nkey_path = {:?}\n\n[[key_epochs]]\nepoch = 1\nprivate_key_hex = \"{}\"\n\n[[users]]\nname = \"bob\"\nuser_id_hex = \"{}\"\nsecret_hex = \"{}\"\n",
            cert_path,
            key_path,
            hex::encode(ep1_priv),
            hex::encode(bob_uid),
            hex::encode(bob_sec),
        );
        if include_alice {
            s.push_str(&format!(
                "\n[[users]]\nname = \"alice\"\nuser_id_hex = \"{}\"\nsecret_hex = \"{}\"\n",
                hex::encode(uid),
                hex::encode(usec),
            ));
        }
        if let Some(p_hex) = profile_hex {
            s.push_str(&format!("\n[profile_push]\npayload_hex = \"{p_hex}\"\n"));
        }
        std::fs::write(&cfg_path, s).unwrap();
    };

    // Start with ProfileVer = 2
    write_cfg(true, Some(hex::encode(payload_v2)));
    let initial_cfg: ServerFileConfig =
        toml::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
    let resolver =
        ReloadableCertResolver::from_pem_files(cert_path.clone(), key_path.clone()).unwrap();
    let srv_tls = build_server_tls_config_with_resolver(Arc::clone(&resolver) as _).unwrap();
    let cli_tls = build_client_tls_config(roots).unwrap();

    let creds_swap = Arc::new(ArcSwap::from_pointee(
        CredentialStore::from_config(&initial_cfg).unwrap(),
    ));
    let mut srv_opts = KiteServerOptions::new_with_swap(srv_tls, Arc::clone(&creds_swap));
    srv_opts.allow_loopback_for_tests = true;
    srv_opts.shaping_enabled = false;
    srv_opts
        .profile_push_payload
        .store(Arc::new(Some(payload_v2)));
    let stats = Arc::clone(&srv_opts.stats);
    let profile_swap = Arc::clone(&srv_opts.profile_push_payload);
    tokio::spawn(async move {
        let _ = run_server(kite_listener, srv_opts).await;
    });

    let ctrl_listener = bind_controller_listener("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let ctrl_addr = ctrl_listener.local_addr().unwrap();
    let secret = "p2-8-secret";
    let ctrl_state = ControllerState {
        secret: Arc::new(ControllerSecret(secret.to_string())),
        config_path: Arc::new(Mutex::new(cfg_path.clone())),
        static_settings: StaticServerSettings::from_file_config(&initial_cfg),
        reload_lock: Arc::new(Mutex::new(())),
        credentials: Arc::clone(&creds_swap),
        profile_push_payload: profile_swap,
        max_seen_profile_ver: Arc::new(AtomicU32::new(2)),
        cert_resolver: Some(resolver),
        stats: Arc::clone(&stats),
        preauth_budget: None,
        shape_adv: None,
    };
    tokio::spawn(async move {
        let _ = run_controller(ctrl_listener, ctrl_state).await;
    });

    // P2-8: Disable [profile_push] (v2 -> None) -> 204 OK
    write_cfg(true, None);
    let (st_disable, _) = http1_request(ctrl_addr, "PUT", "/configs", Some(secret), &[]).await;
    assert_eq!(st_disable, 204);

    // P2-8: Re-enable [profile_push] with rolled-back ver=1 (< max_seen_profile_ver=2) -> MUST reject 400!
    write_cfg(true, Some(hex::encode(payload_v1)));
    let (st_rollback, body_rb) =
        http1_request(ctrl_addr, "PUT", "/configs", Some(secret), &[]).await;
    assert_eq!(
        st_rollback, 400,
        "P2-8: disabling then re-enabling profile_push with ver=1 < 2 MUST be rejected: {}",
        String::from_utf8_lossy(&body_rb)
    );

    // P1-d: Concurrent connect (GET + POST registration) raced against user revocation MUST leave
    // zero lingering active carriers for revoked user alice!
    write_cfg(false, None);
    let cli_cfg = KiteClientConfig {
        server_addr: kite_addr.to_string(),
        server_name: "sync.example.com".to_string(),
        authority: "sync.example.com:443".to_string(),
        key_epoch: 1,
        server_static_pub: ep1_pub,
        user_id: uid,
        user_secret: usec,
        tls_config: cli_tls,
        manifest: TierManifest::baseline_v1(),
        shaping_enabled: false,
        profile_ctx: None,
    };
    let (conn_res, (reload_st, _)) = tokio::join!(
        KiteClientCarrier::connect(cli_cfg),
        http1_request(ctrl_addr, "PUT", "/configs", Some(secret), &[]),
    );
    assert_eq!(reload_st, 204);

    if let Ok(carrier) = conn_res {
        // If connect won the initial GET/POST handshake right as revocation ran, post-registration
        // check or kick_user MUST close it cleanly within < 1s!
        let t0 = Instant::now();
        while !carrier.is_closed() && t0.elapsed() < Duration::from_secs(1) {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(
            carrier.is_closed(),
            "P1-d: carrier opened concurrently with revocation MUST be closed immediately"
        );
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        stats.list_connections().connections.is_empty(),
        "P1-d: zero active connections may remain for revoked user"
    );
}

#[tokio::test]
async fn test_f2_stale_cgroup_read_never_evicts_and_cooldown_throttles() {
    // F2:
    // 1. Entering high-watermark on a FRESH sample evicts 1 heaviest stream (out of 3).
    // 2. Subsequent STALE read (fresh: false, retaining high cached bytes) NEVER evicts,
    //    while keeping budget.memory_current() high for the conservative budget gate.
    // 3. Subsequent FRESH read within the 1s cooldown NEVER evicts.
    // 4. Subsequent FRESH read AFTER the 1s cooldown evicts the next heaviest stream.
    let (_cert_pem, _key_pem, cert_der, key_der, roots) = generate_pem_cert("sync.example.com");
    let srv_tls = build_server_tls_config(vec![cert_der], key_der).unwrap();
    let cli_tls = build_client_tls_config(roots).unwrap();

    let ep1_priv = [0x95u8; 32];
    let ep1_pub = x25519_public_from_secret(&ep1_priv);
    let uid = [0x51u8; 8];
    let usec = [0x61u8; 32];
    let mut eps = HashMap::new();
    eps.insert(1u8, ep1_priv);
    let mut users = HashMap::new();
    users.insert(uid, UserCredential::new("alice".into(), usec));
    let creds = Arc::new(CredentialStore {
        key_epochs: eps,
        users,
        node_udp_enabled: true,
    });

    // Silent TCP sink so streams stay open
    let sink_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink_addr = sink_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = sink_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                }
            });
        }
    });

    let kite_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let kite_addr = kite_listener.local_addr().unwrap();
    let mut srv_opts = KiteServerOptions::new(srv_tls, creds);
    srv_opts.allow_loopback_for_tests = true;
    srv_opts.shaping_enabled = false;
    let budget = Arc::clone(&srv_opts.global_budget);
    let stats = Arc::clone(&srv_opts.stats);
    tokio::spawn(async move {
        let _ = run_server(kite_listener, srv_opts).await;
    });

    let carrier = KiteClientCarrier::connect(KiteClientConfig {
        server_addr: kite_addr.to_string(),
        server_name: "sync.example.com".to_string(),
        authority: "sync.example.com:443".to_string(),
        key_epoch: 1,
        server_static_pub: ep1_pub,
        user_id: uid,
        user_secret: usec,
        tls_config: cli_tls,
        manifest: TierManifest::baseline_v1(),
        shaping_enabled: false,
        profile_ctx: None,
    })
    .await
    .unwrap();

    let mut streams = Vec::new();
    for _ in 0..3 {
        let mut s = carrier
            .open_stream(
                TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
                sink_addr.port(),
                Bytes::new(),
            )
            .await
            .unwrap();
        s.write_all(b"hi").await.unwrap();
        streams.push(s);
    }
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(stats.snapshot_all_carrier_streams().len(), 3);

    let hw_bytes = kite_core::HIGH_WATERMARK_ENTER_BYTES + 1;
    let mut cooldown = EvictionCooldown::default_1s();
    let t0 = Instant::now();

    // 1. Fresh high-watermark sample -> evicts 1 stream (incremental P0-C)
    let ev1 = poll_memory_budget_with_cooldown(
        &budget,
        &stats,
        MemorySample {
            bytes: hw_bytes,
            fresh: true,
        },
        &mut cooldown,
        t0,
    );
    assert_eq!(ev1, 1, "F2: first fresh high-watermark sample should evict 1 stream");
    assert!(budget.is_high_watermark());

    // 2. Stale sample (transient sysfs read failure) even AFTER 2s -> MUST evict 0!
    let ev_stale = poll_memory_budget_with_cooldown(
        &budget,
        &stats,
        MemorySample {
            bytes: hw_bytes,
            fresh: false,
        },
        &mut cooldown,
        t0 + Duration::from_secs(2),
    );
    assert_eq!(ev_stale, 0, "F2: stale cgroup read MUST NEVER trigger eviction");
    assert_eq!(
        budget.memory_current(),
        hw_bytes,
        "F2: budget gate retains conservative cached memory_current on stale read"
    );

    // 3. Fresh sample within 1s cooldown (t0 + 200ms) -> MUST evict 0!
    let ev_cool = poll_memory_budget_with_cooldown(
        &budget,
        &stats,
        MemorySample {
            bytes: hw_bytes,
            fresh: true,
        },
        &mut cooldown,
        t0 + Duration::from_millis(200),
    );
    assert_eq!(ev_cool, 0, "F2: fresh sample inside 1s cooldown MUST NOT evict again");

    // 4. Fresh sample AFTER 1s cooldown (t0 + 1,100ms) -> evicts next 1 stream!
    let ev2 = poll_memory_budget_with_cooldown(
        &budget,
        &stats,
        MemorySample {
            bytes: hw_bytes,
            fresh: true,
        },
        &mut cooldown,
        t0 + Duration::from_millis(1_100),
    );
    assert_eq!(ev2, 1, "F2: fresh sample after 1s cooldown should evict next stream");
    drop(streams);
}
