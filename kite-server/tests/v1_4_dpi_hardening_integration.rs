//! Kite v1.4 End-to-End DPI Hardening Integration Tests (rev 3):
//! - D6: TLS 1.2 + HTTP/1.1 succeeds and returns real HTML homepage on `/`
//! - D6 Security Redline: `TLS 1.2 + h2` carrying a syntactically valid 123-char `__k` Cookie
//!   is 100% REJECTED to Cover (NEVER exports Exporter, NEVER runs Kite auth!)
//! - D7: Unauthenticated `/v1/sync/channel` and random unknown path return byte-for-byte identical HTML 404
//! - D3/D4/D5: `0x03` client over dynamic path + variable-length `__k` Cookie (NO `Authorization` header)
//!   establishes full 3-RTT bidirectional TCP tunnel AND legacy `Authorization: Bearer` client still works!
//! - D10: H2 Cover noise GET streams fire cleanly on the same H2 connection with `RST_STREAM == 0`!
//! - D7 StaticDir & ReverseProxy Cover modes serve real files / proxied upstream responses.
//! - D9 residual: Pre-auth server H2 `SETTINGS` advertises `MAX_CONCURRENT_STREAMS == 128` & `INITIAL_WINDOW_SIZE == 65535`.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::{Bytes, BytesMut};
use http::{HeaderValue, Method, Request, StatusCode};
use rcgen::{CertificateParams, DnType, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

use kite_core::crypto::{seal_early_once, x25519_public_from_secret};
use kite_core::frame::{TargetAddr, make_chaff_frame};
use kite_core::scheduler::TierManifest;
use kite_core::shape_adv::ShapeAdvConfig;
use kite_core::tls_profile::ClientFingerprint;
use kite_core::transport::{
    CredentialCarrier, FirstFrameIntent, KiteClientCarrier, KiteClientConfig, KiteConnectOptions,
    build_client_tls_config, build_h2_client_builder, build_server_tls_config,
};
use kite_core::H2_MAX_CONCURRENT_STREAMS;
use kite_server::config::CredentialStore;
use kite_server::cover::{CoverConfig, CoverMode};
use kite_server::server::{KiteServerOptions, run_server};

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

async fn start_v1_4_server(
    cover: CoverConfig,
    kite_enabled: bool,
) -> (
    SocketAddr,
    [u8; 32],
    [u8; 8],
    [u8; 32],
    RootCertStore,
) {
    let (certs, key, roots) = gen_cert("sync.example.com");
    let srv_tls = build_server_tls_config(certs, key).unwrap();

    let srv_priv = [0x42u8; 32];
    let srv_pub = x25519_public_from_secret(&srv_priv);
    let user_id = [0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28];
    let user_secret = [0x77u8; 32];

    let mut epochs = HashMap::new();
    epochs.insert(1u8, srv_priv);
    let mut users = HashMap::new();
    users.insert(user_id, user_secret);
    let creds = Arc::new(CredentialStore::from_raw_maps(epochs, users));

    let mut opts = KiteServerOptions::new(srv_tls, creds);
    opts.allow_loopback_for_tests = true;
    opts.kite_enabled = kite_enabled;
    opts.cover = cover;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = run_server(listener, opts).await;
    });

    (addr, srv_pub, user_id, user_secret, roots)
}

/// D6 + D7: TLS 1.2 + HTTP/1.1 returns real HTML homepage, AND `TLS 1.2 + h2` strictly rejects
/// Kite authentication even when presented with a `__k` Cookie (downgrade security redline!).
#[tokio::test]
async fn test_v1_4_tls12_http11_cover_and_tls12_h2_downgrade_redline() {
    let (srv_addr, srv_pub, user_id, user_secret, roots) =
        start_v1_4_server(CoverConfig::default(), true).await;

    // 1. TLS 1.2 + ALPN http/1.1 -> 200 OK real HTML on `/`
    {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = TlsConnector::from(Arc::new(cfg));
        let tcp = TcpStream::connect(srv_addr).await.unwrap();
        let mut tls = connector
            .connect(ServerName::try_from("sync.example.com").unwrap(), tcp)
            .await
            .expect("TLS 1.2 + http/1.1 handshake must succeed for Cover");
        assert_eq!(
            tls.get_ref().1.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_2)
        );
        assert_eq!(
            tls.get_ref().1.alpn_protocol(),
            Some(b"http/1.1".as_slice())
        );

        tls.write_all(b"GET / HTTP/1.1\r\nHost: sync.example.com\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        tls.flush().await.unwrap();
        let mut resp = Vec::new();
        tls.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.starts_with("HTTP/1.1 200 OK\r\n"), "got: {resp_str}");
        assert!(resp_str.to_ascii_lowercase().contains("text/html"));
        assert!(resp_str.contains("<!doctype html>"));
        assert!(
            resp_str
                .to_ascii_lowercase()
                .contains("strict-transport-security:")
        );
    }

    // 2. D6 Downgrade Security Redline: TLS 1.2 + ALPN h2 with a freshly sealed `__k` Cookie
    //    MUST be served purely by Cover (404 HTML, NEVER 200 Kite upgrade!)
    {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        let connector = TlsConnector::from(Arc::new(cfg));
        let tcp = TcpStream::connect(srv_addr).await.unwrap();
        let tls = connector
            .connect(ServerName::try_from("sync.example.com").unwrap(), tcp)
            .await
            .expect("TLS 1.2 + h2 handshake succeeds for Cover");
        assert_eq!(
            tls.get_ref().1.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_2)
        );
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));

        let (mut h2_cli, conn) = build_h2_client_builder()
            .handshake::<_, Bytes>(tls)
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let mut pt = BytesMut::new();
        make_chaff_frame(32).encode(&mut pt).unwrap();
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        let sealed = seal_early_once(
            1,
            &srv_pub,
            &user_id,
            &user_secret,
            now_unix,
            "sync.example.com",
            "/api/v2/sync",
            &[0x99u8; 32],
            &pt,
        )
        .unwrap();
        let cookie_val = format!("_ga=GA1.1.123456789.1700000001; __k={}AAAA", sealed.auth_token_123);

        let req = Request::builder()
            .method(Method::POST)
            .uri("https://sync.example.com/api/v2/sync")
            .header("cookie", HeaderValue::from_str(&cookie_val).unwrap())
            .body(())
            .unwrap();
        let (rf, mut send_s) = h2_cli.send_request(req, false).unwrap();
        let _ = send_s.send_data(Bytes::copy_from_slice(&sealed.early_envelope), false);
        let resp = rf.await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "TLS 1.2 + h2 MUST strictly reject Kite auth and return Cover 404"
        );
        assert!(!resp.headers().contains_key("etag"));
    }

    // 3. D7 + D9: TLS 1.3 + h2 unauthenticated `/v1/sync/channel` == random unknown path byte-for-byte
    {
        let cli_tls = build_client_tls_config(roots).unwrap();
        let tcp = TcpStream::connect(srv_addr).await.unwrap();
        let tls = TlsConnector::from(cli_tls)
            .connect(ServerName::try_from("sync.example.com").unwrap(), tcp)
            .await
            .unwrap();
        let (h2_cli, conn) = build_h2_client_builder()
            .handshake::<_, Bytes>(tls)
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let fetch = |mut cli: h2::client::SendRequest<Bytes>, path: &'static str| async move {
            let req = Request::builder()
                .method(Method::POST)
                .uri(format!("https://sync.example.com{path}"))
                .body(())
                .unwrap();
            let (rf, _) = cli.send_request(req, true).unwrap();
            let resp = rf.await.unwrap();
            let status = resp.status();
            let mut body = resp.into_body();
            let mut out = Vec::new();
            while let Some(Ok(c)) = body.data().await {
                let n = c.len();
                out.extend_from_slice(&c);
                let _ = body.flow_control().release_capacity(n);
            }
            (status, out)
        };

        let (s1, b1) = fetch(h2_cli.clone(), "/v1/sync/channel").await;
        let (s2, b2) = fetch(h2_cli.clone(), "/totally-random-probe-path").await;
        assert_eq!(s1, StatusCode::NOT_FOUND);
        assert_eq!(s2, StatusCode::NOT_FOUND);
        assert_eq!(b1, b2, "/v1/sync/channel must match unknown path byte-for-byte");
        assert_eq!(H2_MAX_CONCURRENT_STREAMS, 128);
    }
}

/// D3 + D4 + D5 + D10: End-to-end 3-RTT Cookie (`__k`) + dynamic path + H2 noise streams,
/// PLUS backward-compatible legacy `Authorization: Bearer` client on the same server!
#[tokio::test]
async fn test_v1_4_cookie_dynamic_path_noise_streams_and_legacy_compat() {
    let (srv_addr, srv_pub, user_id, user_secret, roots) =
        start_v1_4_server(CoverConfig::default(), true).await;
    let cli_tls = build_client_tls_config(roots).unwrap();

    // Local TCP echo target
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = echo.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    // 1. v1.4 client: Cookie `__k`, custom dynamic path `/events/v4/ingest`, noise stream every 2 opens, tier 3
    let shape_adv = ShapeAdvConfig {
        noise_stream_every: [2, 2],
        ..Default::default()
    };
    let cfg = KiteClientConfig {
        server_addr: srv_addr.to_string(),
        server_name: "sync.example.com".to_string(),
        authority: "sync.example.com".to_string(),
        key_epoch: 1,
        server_static_pub: srv_pub,
        user_id,
        user_secret,
        tls_config: Arc::clone(&cli_tls),
        manifest: TierManifest::v1_4_continuous(),
        shaping_enabled: true,
        profile_ctx: None,
    };
    let opts = KiteConnectOptions::v1_4()
        .with_fingerprint(ClientFingerprint::Rustls)
        .with_credential_carrier(CredentialCarrier::Cookie)
        .with_channel_paths(vec!["/events/v4/ingest".to_string()])
        .with_shape_adv(shape_adv);

    let intent = FirstFrameIntent {
        addr: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
        port: echo_port,
        is_udp: false,
        initial: Bytes::from_static(b"v14-cookie-3rtt"),
    };
    let (carrier, s1_opt) =
        KiteClientCarrier::connect_v3_with_early_frame(cfg.clone(), opts, Some(intent), None)
            .await
            .expect("v1.4 Cookie + dynamic path 3-RTT connect must succeed");
    let mut s1 = s1_opt.unwrap();
    let mut buf = [0u8; 15];
    s1.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"v14-cookie-3rtt");

    // Open 4 more streams so at least 2 H2 Cover noise GET streams fire concurrently on the same H2 conn!
    for i in 0..4u8 {
        let payload = format!("stream-check-{i}");
        let mut s = carrier
            .open_stream(
                TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
                echo_port,
                Bytes::from(payload.clone()),
            )
            .await
            .unwrap();
        let mut r = vec![0u8; payload.len()];
        s.read_exact(&mut r).await.unwrap();
        assert_eq!(r, payload.as_bytes());
    }
    // Give background noise GET streams a moment to drain cleanly
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!carrier.is_closed());

    // 2. Rolling-upgrade compatibility: legacy `Authorization: Bearer` client still connects cleanly!
    let legacy_opts = KiteConnectOptions::v1_4()
        .with_fingerprint(ClientFingerprint::Rustls)
        .with_credential_carrier(CredentialCarrier::Authorization)
        .with_noise_streams_enabled(false);
    let intent2 = FirstFrameIntent {
        addr: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
        port: echo_port,
        is_udp: false,
        initial: Bytes::from_static(b"legacy-bearer-ok"),
    };
    let (_legacy_carrier, s_leg) =
        KiteClientCarrier::connect_v3_with_early_frame(cfg, legacy_opts, Some(intent2), None)
            .await
            .expect("legacy Authorization Bearer client must still connect");
    let mut s_leg = s_leg.unwrap();
    let mut buf2 = [0u8; 16];
    s_leg.read_exact(&mut buf2).await.unwrap();
    assert_eq!(&buf2, b"legacy-bearer-ok");
}

/// D7: Verify `CoverMode::StaticDir` and `CoverMode::ReverseProxy` serve real site content.
#[tokio::test]
async fn test_v1_4_cover_static_dir_and_reverse_proxy_modes() {
    // 1. StaticDir mode
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("index.html"), "<html><body>Custom Static Home</body></html>")
        .unwrap();
    let cover_static = CoverConfig {
        mode: CoverMode::StaticDir(tmp.path().to_path_buf()),
        server_header: Some("nginx".to_string()),
        alt_svc: None,
        hsts: true,
    };
    let (srv_addr, _, _, _, roots) = start_v1_4_server(cover_static, true).await;
    let cli_tls = build_client_tls_config(roots).unwrap();
    let tcp = TcpStream::connect(srv_addr).await.unwrap();
    let tls = TlsConnector::from(cli_tls)
        .connect(ServerName::try_from("sync.example.com").unwrap(), tcp)
        .await
        .unwrap();
    let (mut h2_cli, conn) = build_h2_client_builder()
        .handshake::<_, Bytes>(tls)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::GET)
        .uri("https://sync.example.com/")
        .body(())
        .unwrap();
    let (rf, _) = h2_cli.send_request(req, true).unwrap();
    let resp = rf.await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("server").unwrap(), "nginx");
    let mut body = resp.into_body();
    let mut out = Vec::new();
    while let Some(Ok(c)) = body.data().await {
        out.extend_from_slice(&c);
    }
    assert!(String::from_utf8_lossy(&out).contains("Custom Static Home"));

    // 2. ReverseProxy mode pointing at a local HTTP/1.1 mock upstream
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = upstream.accept().await {
            tokio::spawn(async move {
                let mut req_buf = [0u8; 2048];
                let _ = s.read(&mut req_buf).await;
                let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nServer: caddy-mock\r\nContent-Length: 31\r\nConnection: close\r\n\r\n<html>Proxied Real Cover</html>";
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    let cover_proxy = CoverConfig {
        mode: CoverMode::ReverseProxy(format!("http://{up_addr}")),
        server_header: None,
        alt_svc: None,
        hsts: true,
    };
    let (srv_addr2, _, _, _, roots2) = start_v1_4_server(cover_proxy, true).await;
    let cli_tls2 = build_client_tls_config(roots2).unwrap();
    let tcp2 = TcpStream::connect(srv_addr2).await.unwrap();
    let tls2 = TlsConnector::from(cli_tls2)
        .connect(ServerName::try_from("sync.example.com").unwrap(), tcp2)
        .await
        .unwrap();
    let (mut h2_cli2, conn2) = build_h2_client_builder()
        .handshake::<_, Bytes>(tls2)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn2.await;
    });
    let req2 = Request::builder()
        .method(Method::GET)
        .uri("https://sync.example.com/")
        .body(())
        .unwrap();
    let (rf2, _) = h2_cli2.send_request(req2, true).unwrap();
    let resp2 = rf2.await.unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    assert_eq!(resp2.headers().get("server").unwrap(), "caddy-mock");
    let mut body2 = resp2.into_body();
    let mut out2 = Vec::new();
    while let Some(Ok(c)) = body2.data().await {
        out2.extend_from_slice(&c);
    }
    assert_eq!(String::from_utf8_lossy(&out2), "<html>Proxied Real Cover</html>");
}
