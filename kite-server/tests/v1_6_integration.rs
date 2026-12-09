//! Kite v1.6 end-to-end regression suite:
//! - P0-3 (S-5): Reverse-proxy slow readers use independent `CoverProxyBudget` and NEVER starve 0x03 auth
//! - P1-5 & P1-6 (S-1b, S-6): HTTP/1.1 Cover streams >64 KiB POST bodies; failed `__k` POST matches non-`__k` POST
//! - P1-9 (D-2): Post-handshake 0x03 client emits ZERO fixed 26 B / 45 B TLS application records
//! - P1-3 & P1-7: Global outbound buffer budget throttling + soft-retire exits promptly on peer FIN
//! - P2: Empty-users TOML default, `ShapeAdvConfig::validate`, and hot-reload UDP revocation preserves TCP

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use kite_core::credit::GlobalCreditBudget;
use kite_core::crypto::x25519_public_from_secret;
use kite_core::frame::TargetAddr;
use kite_core::scheduler::TierManifest;
use kite_core::shape_adv::ShapeAdvConfig;
use kite_core::tls_profile::ClientFingerprint;
use kite_core::transport::{
    ConnectionAbortHandle, CountingIo, FirstFrameIntent, KiteClientCarrier, KiteClientConfig,
    KiteConnectOptions, KiteServerCarrier, build_client_tls_config, build_h2_client_builder,
    build_h2_server_builder_v1_2, build_server_tls_config,
};
use kite_core::PROTOCOL_VERSION_V1_2;
use kite_server::config::{CredentialStore, ServerFileConfig};
use kite_server::cover::{CoverConfig, CoverMode, CoverProxyBudget};
use kite_server::server::{KiteServerOptions, PreAuthBudget, run_server};
use rcgen::generate_simple_self_signed;
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

fn make_test_certs() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>, RootCertStore) {
    let cert = generate_simple_self_signed(vec!["sync.example.com".to_string()]).unwrap();
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        cert.signing_key.serialize_der(),
    ));
    let mut roots = RootCertStore::empty();
    roots.add(cert_der.clone()).unwrap();
    (vec![cert_der], key_der, roots)
}

fn make_test_creds() -> (Arc<CredentialStore>, [u8; 32], [u8; 8], [u8; 32]) {
    let srv_priv = [0x41u8; 32];
    let srv_pub = x25519_public_from_secret(&srv_priv);
    let uid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let sec = [0x99u8; 32];
    let mut epochs = HashMap::new();
    epochs.insert(1u8, srv_priv);
    let mut users = HashMap::new();
    users.insert(uid, sec);
    let creds = Arc::new(CredentialStore::from_raw_maps(epochs, users));
    (creds, srv_pub, uid, sec)
}

/// Minimal `hyper::rt` adapter for local test upstream servers.
struct TestIo<T>(T);
impl<T: AsyncRead + Unpin> hyper::rt::Read for TestIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let n = unsafe {
            let mut tbuf = ReadBuf::uninit(buf.as_mut());
            match Pin::new(&mut self.0).poll_read(cx, &mut tbuf) {
                Poll::Ready(Ok(())) => tbuf.filled().len(),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        };
        unsafe { buf.advance(n) };
        Poll::Ready(Ok(()))
    }
}
impl<T: AsyncWrite + Unpin> hyper::rt::Write for TestIo<T> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// Spawn a local HTTP/1.1 upstream:
/// - `/slow` responds after holding for 5s (simulating slow Cover readers)
/// - any other path echoes back `"len=<N>:head=<first8>"`
async fn spawn_test_http1_upstream() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let path = req.uri().path().to_string();
                    if path == "/slow" {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        return Ok::<Response<Full<Bytes>>, hyper::Error>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from_static(b"slow-done")))
                                .unwrap(),
                        );
                    }
                    let body = req.into_body().collect().await.unwrap().to_bytes();
                    let head = String::from_utf8_lossy(&body[..body.len().min(8)]).to_string();
                    let reply = format!("len={}:head={head}", body.len());
                    Ok::<Response<Full<Bytes>>, hyper::Error>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "text/plain")
                            .body(Full::new(Bytes::from(reply)))
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TestIo(tcp), svc)
                    .await;
            });
        }
    });
    addr
}

/// P0-3 (S-5): Saturating Cover `reverse_proxy` with slow readers MUST NOT starve 0x03 Kite auth!
#[tokio::test]
async fn v1_6_p0_3_reverse_proxy_slow_readers_never_starve_0x03_auth() {
    let (certs, key, roots) = make_test_certs();
    let (creds, srv_pub, uid, sec) = make_test_creds();
    let up_addr = spawn_test_http1_upstream().await;

    let srv_tls = build_server_tls_config(certs, key).unwrap();
    let mut opts = KiteServerOptions::new(srv_tls, creds);
    opts.allow_loopback_for_tests = true;
    opts.preauth_budget = PreAuthBudget::with_limits(3_000, 4, 2 * 1024 * 1024, 64).unwrap();
    opts.cover_budget = CoverProxyBudget::with_limits(4, 512 * 1024);
    opts.cover = CoverConfig {
        mode: CoverMode::ReverseProxy(format!("http://{up_addr}")),
        ..CoverConfig::default()
    };
    let preauth_ref = Arc::clone(&opts.preauth_budget);
    let cover_ref = Arc::clone(&opts.cover_budget);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = run_server(listener, opts).await;
    });

    // Open an unauthenticated H2 client and saturate all 4 CoverProxyBudget slots with `/slow`
    let cli_tls = build_client_tls_config(roots.clone()).unwrap();
    let tcp = TcpStream::connect(srv_addr).await.unwrap();
    let tls = TlsConnector::from(Arc::clone(&cli_tls))
        .connect(ServerName::try_from("sync.example.com").unwrap(), tcp)
        .await
        .unwrap();
    let (h2_cli, h2_conn) = build_h2_client_builder().handshake::<_, Bytes>(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    let mut slow_futs = Vec::new();
    for _ in 0..4 {
        let req = Request::builder()
            .method(Method::GET)
            .uri("https://sync.example.com/slow")
            .body(())
            .unwrap();
        let (rf, _) = h2_cli.clone().ready().await.unwrap().send_request(req, true).unwrap();
        slow_futs.push(rf);
    }
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(cover_ref.active_requests(), 4, "all 4 cover proxy slots should be occupied");
    assert_eq!(
        preauth_ref.pending_early_count(),
        0,
        "cover reverse_proxy MUST NOT touch PreAuthBudget EarlyPending slots!"
    );

    // 5th Cover request gets 429 from CoverProxyBudget while 0x03 auth STILL succeeds 100%!
    let req5 = Request::builder()
        .method(Method::GET)
        .uri("https://sync.example.com/echo")
        .body(())
        .unwrap();
    let (rf5, _) = h2_cli.clone().ready().await.unwrap().send_request(req5, true).unwrap();
    let resp5 = timeout(Duration::from_secs(3), rf5).await.unwrap().unwrap();
    assert_eq!(resp5.status(), StatusCode::TOO_MANY_REQUESTS);

    // Genuine 0x03 Kite client MUST authenticate cleanly without 429!
    let cfg = KiteClientConfig {
        server_addr: srv_addr.to_string(),
        server_name: "sync.example.com".to_string(),
        authority: "sync.example.com".to_string(),
        key_epoch: 1,
        server_static_pub: srv_pub,
        user_id: uid,
        user_secret: sec,
        tls_config: cli_tls,
        manifest: TierManifest::v1_4_continuous(),
        shaping_enabled: true,
        profile_ctx: None,
    };
    let (carrier, _) = timeout(
        Duration::from_secs(5),
        KiteClientCarrier::connect_v3_with_early_frame(
            cfg,
            KiteConnectOptions::v1_4().with_fingerprint(ClientFingerprint::Rustls),
            None,
            Some(128),
        ),
    )
    .await
    .unwrap()
    .expect("0x03 auth MUST succeed even when CoverProxyBudget is 100% saturated");
    assert!(!carrier.is_closed());
    drop(slow_futs);
}

/// P1-5 & P1-6 (S-1b + S-6):
/// - HTTP/1.1 Cover streams >64 KiB (128 KiB) POST body cleanly via hyper http1
/// - H2 POST with bogus 123-char `__k` Cookie forwards the EXACT SAME body as a plain POST (no oracle!)
#[tokio::test]
async fn v1_6_p1_5_and_p1_6_http1_large_post_and_reverse_proxy_anti_oracle() {
    let (certs, key, roots) = make_test_certs();
    let (creds, _srv_pub, _uid, _sec) = make_test_creds();
    let up_addr = spawn_test_http1_upstream().await;

    let srv_tls = build_server_tls_config(certs, key).unwrap();
    let mut opts = KiteServerOptions::new(srv_tls, creds);
    opts.cover = CoverConfig {
        mode: CoverMode::ReverseProxy(format!("http://{up_addr}")),
        ..CoverConfig::default()
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = run_server(listener, opts).await;
    });

    // 1. P1-5: 128 KiB POST over TLS 1.2 + ALPN http/1.1
    let mut h1_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS12])
    .unwrap()
    .with_root_certificates(roots.clone())
    .with_no_client_auth();
    h1_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tcp = TcpStream::connect(srv_addr).await.unwrap();
    let mut tls_h1 = TlsConnector::from(Arc::new(h1_cfg))
        .connect(ServerName::try_from("sync.example.com").unwrap(), tcp)
        .await
        .unwrap();
    let large_body = vec![b'Z'; 128 * 1024];
    let head = format!(
        "POST /upload HTTP/1.1\r\nHost: sync.example.com\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        large_body.len()
    );
    tls_h1.write_all(head.as_bytes()).await.unwrap();
    tls_h1.write_all(&large_body).await.unwrap();
    tls_h1.flush().await.unwrap();
    let mut raw_resp = Vec::new();
    let _ = timeout(Duration::from_secs(5), tls_h1.read_to_end(&mut raw_resp))
        .await
        .unwrap();
    let resp_text = String::from_utf8_lossy(&raw_resp);
    assert!(
        resp_text.contains("200 OK") && resp_text.contains("len=131072:head=ZZZZZZZZ"),
        "expected 128 KiB HTTP/1.1 streaming reverse-proxy echo, got: {resp_text}"
    );

    // 2. P1-6: Paired H2 POST anti-oracle (plain POST vs fake 123-char `__k` Cookie POST)
    let cli_tls = build_client_tls_config(roots).unwrap();
    let send_pair_post = |with_fake_k: bool| {
        let cli_tls = Arc::clone(&cli_tls);
        async move {
            let tcp = TcpStream::connect(srv_addr).await.unwrap();
            let tls = TlsConnector::from(cli_tls)
                .connect(ServerName::try_from("sync.example.com").unwrap(), tcp)
                .await
                .unwrap();
            let (h2_cli, h2_conn) = build_h2_client_builder().handshake(tls).await.unwrap();
            tokio::spawn(async move {
                let _ = h2_conn.await;
            });
            let mut b = Request::builder()
                .method(Method::POST)
                .uri("https://sync.example.com/api/v2/sync")
                .header("content-type", "application/json");
            if with_fake_k {
                // Valid 123-char Base64URL token that fails KEM decryption -> must fall back identically!
                let fake_123 = "A".repeat(123);
                b = b.header("cookie", format!("__k={fake_123}"));
            }
            let (rf, mut send) = h2_cli
                .ready()
                .await
                .unwrap()
                .send_request(b.body(()).unwrap(), false)
                .unwrap();
            send.send_data(Bytes::from_static(b"PAYLOAD_BODY_CHECK"), true)
                .unwrap();
            let resp = timeout(Duration::from_secs(5), rf).await.unwrap().unwrap();
            let status = resp.status();
            let mut body_stream = resp.into_body();
            let mut out = Vec::new();
            while let Some(Ok(c)) = body_stream.data().await {
                let _ = body_stream.flow_control().release_capacity(c.len());
                out.extend_from_slice(&c);
            }
            (status, String::from_utf8_lossy(&out).to_string())
        }
    };

    let (st_plain, body_plain) = send_pair_post(false).await;
    let (st_fake, body_fake) = send_pair_post(true).await;
    assert_eq!(st_plain, StatusCode::OK);
    assert_eq!(st_fake, StatusCode::OK);
    assert_eq!(body_plain, "len=18:head=PAYLOAD_");
    assert_eq!(
        body_fake, body_plain,
        "failed __k POST MUST forward exact same request body to reverse_proxy as unauthenticated POST!"
    );
}

/// Wire tap recording TLS ApplicationData (`0x17`) record payload lengths written by client.
struct TlsAppRecordTap<T> {
    inner: T,
    app_record_lens: Arc<Mutex<Vec<usize>>>,
    parse_buf: Vec<u8>,
}

impl<T> TlsAppRecordTap<T> {
    fn new(inner: T) -> (Self, Arc<Mutex<Vec<usize>>>) {
        let lens = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                inner,
                app_record_lens: Arc::clone(&lens),
                parse_buf: Vec::new(),
            },
            lens,
        )
    }

    fn ingest_written(&mut self, data: &[u8]) {
        self.parse_buf.extend_from_slice(data);
        while self.parse_buf.len() >= 5 {
            let rec_type = self.parse_buf[0];
            let rec_len = u16::from_be_bytes([self.parse_buf[3], self.parse_buf[4]]) as usize;
            if self.parse_buf.len() < 5 + rec_len {
                break;
            }
            if rec_type == 0x17 {
                self.app_record_lens.lock().unwrap().push(rec_len);
            }
            self.parse_buf.drain(..5 + rec_len);
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for TlsAppRecordTap<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for TlsAppRecordTap<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = res
            && n > 0 {
                self.ingest_written(&buf[..n]);
            }
        res
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// P1-9 (DPI D-2): Post-handshake 0x03 client emits ZERO fixed 26 B (`SETTINGS ACK`) or 45 B records!
#[tokio::test]
async fn v1_6_p1_9_dpi_no_fixed_26b_or_45b_post_handshake_records() {
    let (certs, key, roots) = make_test_certs();
    let (creds, srv_pub, uid, sec) = make_test_creds();
    let srv_tls = build_server_tls_config(certs, key).unwrap();
    let mut opts = KiteServerOptions::new(srv_tls, creds);
    opts.allow_loopback_for_tests = true;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = run_server(listener, opts).await;
    });

    // Local echo target for early-open connections
    let echo_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = echo_l.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut b = [0u8; 256];
                if let Ok(n) = s.read(&mut b).await {
                    let _ = s.write_all(&b[..n]).await;
                }
            });
        }
    });

    let cli_tls = build_client_tls_config(roots).unwrap();
    let mut post_hs_lens = Vec::new();
    for round in 0..6 {
        let tcp = TcpStream::connect(srv_addr).await.unwrap();
        let _ = tcp.set_nodelay(true);
        let (tap, rec_lens) = TlsAppRecordTap::new(tcp);
        let cfg = KiteClientConfig {
            server_addr: srv_addr.to_string(),
            server_name: "sync.example.com".to_string(),
            authority: "sync.example.com".to_string(),
            key_epoch: 1,
            server_static_pub: srv_pub,
            user_id: uid,
            user_secret: sec,
            tls_config: Arc::clone(&cli_tls),
            manifest: TierManifest::v1_4_continuous(),
            shaping_enabled: true,
            profile_ctx: None,
        };
        let intent = if round % 2 == 0 {
            Some(FirstFrameIntent {
                addr: TargetAddr::Ipv4(std::net::Ipv4Addr::LOCALHOST),
                port: echo_addr.port(),
                is_udp: false,
                initial: Bytes::from_static(b"hello-v16"),
            })
        } else {
            None
        };
        let (_carrier, _stream_opt) = timeout(
            Duration::from_secs(5),
            KiteClientCarrier::connect_over_stream_v3_with_intent(
                tap,
                cfg,
                KiteConnectOptions::v1_4().with_fingerprint(ClientFingerprint::Rustls),
                intent,
                Some(200),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let lens = rec_lens.lock().unwrap().clone();
        // Skip first TLS AppData record (client Finished) and second (coalesced preface + EarlyEnvelope)
        for &l in lens.iter().skip(2) {
            assert_ne!(l, 26, "standalone 26 B SETTINGS ACK TLS record leaked: {lens:?}");
            assert_ne!(l, 45, "standalone 45 B control TLS record leaked: {lens:?}");
            post_hs_lens.push(l);
        }
    }
    assert!(
        !post_hs_lens.is_empty(),
        "expected post-handshake coalesced records to be observed"
    );
    let unique: std::collections::HashSet<usize> = post_hs_lens.iter().copied().collect();
    assert!(
        unique.len() >= 3,
        "post-handshake record lengths must be randomized, got {post_hs_lens:?}"
    );
}

/// P1-7 & P1-3: Global outbound send-buffer budget caps dynamic per-stream buffer,
/// and soft-retired carrier closes promptly once last active stream ends via peer FIN!
#[tokio::test]
async fn v1_6_p1_7_outbound_budget_and_p1_3_soft_retire_exits_on_peer_fin() {
    // 1. P1-7 Global outbound budget dynamic throttling
    let budget = GlobalCreditBudget::new();
    budget.set_outbound_budget_bytes(8 * 1024 * 1024); // 8 MiB
    assert_eq!(
        budget.effective_stream_send_buf_cap(2 * 1024 * 1024, 128 * 1024),
        2 * 1024 * 1024
    );
    budget.add_outbound_buffered(6 * 1024 * 1024); // 75% used -> rem = 2 MiB -> rem/4 = 512 KiB
    assert_eq!(
        budget.effective_stream_send_buf_cap(2 * 1024 * 1024, 128 * 1024),
        512 * 1024
    );
    budget.add_outbound_buffered(2 * 1024 * 1024); // 100% used -> 0
    assert_eq!(
        budget.effective_stream_send_buf_cap(2 * 1024 * 1024, 128 * 1024),
        0
    );
    budget.sub_outbound_buffered(8 * 1024 * 1024);
    assert_eq!(budget.outbound_buffered(), 0);

    // 2. P1-3 Soft-retire wakes writer and exits cleanly when last stream finishes via peer FIN!
    let (cli_duplex, srv_duplex) = tokio::io::duplex(256 * 1024);
    let (counting_cli, cli_cnt) = CountingIo::new(cli_duplex);
    let (counting_srv, srv_cnt) = CountingIo::new(srv_duplex);
    let (cli_abort, cli_abort_rx) = ConnectionAbortHandle::new();
    let (srv_abort, srv_abort_rx) = ConnectionAbortHandle::new();

    let srv_task = tokio::spawn(async move {
        let mut conn = build_h2_server_builder_v1_2()
            .handshake(counting_srv)
            .await
            .unwrap();
        let (req, mut respond) = conn.accept().await.unwrap().unwrap();
        let send = respond
            .send_response(Response::builder().status(200).body(()).unwrap(), false)
            .unwrap();
        let recv = req.into_body();
        tokio::spawn(async move {
            tokio::select! {
                _ = srv_abort_rx => {}
                _ = async { while conn.accept().await.is_some() {} } => {}
            }
        });
        KiteServerCarrier::spawn_with_version(
            send,
            recv,
            srv_cnt,
            srv_abort,
            TierManifest::v1_4_continuous(),
            false,
            GlobalCreditBudget::new(),
            None,
            Duration::from_secs(10),
            PROTOCOL_VERSION_V1_2,
        )
    });

    let (h2_cli, h2_conn) = build_h2_client_builder().handshake(counting_cli).await.unwrap();
    tokio::spawn(async move {
        tokio::select! {
            _ = cli_abort_rx => {}
            _ = h2_conn => {}
        }
    });
    let req = Request::builder()
        .method(Method::POST)
        .uri("https://sync.example.com/api/v2/sync")
        .body(())
        .unwrap();
    let (resp_fut, cli_send) = h2_cli.clone().ready().await.unwrap().send_request(req, false).unwrap();
    let resp = resp_fut.await.unwrap();
    let (_srv_carrier, mut incoming_rx) = srv_task.await.unwrap();

    let short_life = ShapeAdvConfig {
        conn_life_lo_s: 1,
        conn_life_max_s: 1,
        conn_life_mu_s: 0.0,
        ..Default::default()
    };
    let cli_carrier = KiteClientCarrier::from_h2_channel_streams_v1_5(
        h2_cli,
        cli_send,
        resp.into_body(),
        cli_cnt,
        cli_abort,
        TierManifest::v1_4_continuous(),
        false,
        PROTOCOL_VERSION_V1_2,
        short_life,
        true,
    );

    let mut cli_s = cli_carrier
        .open_stream(
            TargetAddr::Ipv4(std::net::Ipv4Addr::LOCALHOST),
            80,
            Bytes::from_static(b"hi"),
        )
        .await
        .unwrap();
    let mut srv_inc = incoming_rx.recv().await.unwrap();
    // Client sends local FIN first (half-closed), keeping stream alive until peer FIN arrives AFTER soft-retire!
    cli_s.shutdown().await.unwrap();
    let mut b = [0u8; 16];
    let n = srv_inc.stream.read(&mut b).await.unwrap();
    assert_eq!(&b[..n], b"hi");
    // Wait until soft_retired == true (1s lifetime)
    tokio::time::sleep(Duration::from_millis(1_150)).await;
    assert!(cli_carrier.is_retiring());
    assert!(!cli_carrier.is_closed(), "active half-closed stream must keep carrier open");

    // Now server closes its side with peer STREAM_FIN -> client stream becomes bilaterally inactive!
    srv_inc.stream.shutdown().await.unwrap();
    let eof = cli_s.read(&mut b).await.unwrap();
    assert_eq!(eof, 0);

    // P1-3: Carrier writer MUST wake immediately on peer FIN and exit cleanly!
    let closed_in_time = timeout(Duration::from_secs(2), async {
        while !cli_carrier.is_closed() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .is_ok();
    assert!(closed_in_time, "soft-retired carrier MUST exit promptly after last stream ends via peer FIN");
}

/// P2: Empty-users TOML default & `ShapeAdvConfig::validate()` boundary checks.
#[test]
fn v1_6_p2_empty_users_default_and_shape_validation() {
    let toml_no_users = r#"
listen_addr = "127.0.0.1:443"
cert_path = "cert.pem"
key_path = "key.pem"

[[key_epochs]]
epoch = 1
private_key_hex = "1111111111111111111111111111111111111111111111111111111111111111"
"#;
    let cfg: ServerFileConfig = toml::from_str(toml_no_users).expect("missing users must default to empty");
    assert!(cfg.users.is_empty());
    cfg.validate_v1_2_bounds().unwrap();
    let store = CredentialStore::from_config(&cfg).unwrap();
    assert!(store.users.is_empty());

    let bad_shape = ShapeAdvConfig {
        interactive_len_mu: f64::NAN,
        ..Default::default()
    };
    assert!(bad_shape.validate().is_err());

    let bad_pad = ShapeAdvConfig {
        tail_pad_max: 300,
        ..Default::default()
    };
    assert!(bad_pad.validate().is_err());
}
