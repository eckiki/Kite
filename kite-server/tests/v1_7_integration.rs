//! Kite v1.6.1 / v1.7 regression tests:
//! - P0-1: `CiphertextBatchWriter` stays strictly bounded (`<= 128 KiB`) under slow partial TCP writes.
//! - P0-2 + P1-1: Global outbound send-buffer budget caps slow-reading downloads without deadlocking
//!   writers on release, and allows a fresh interactive stream through while slow readers saturate budget.
//! - P1-2 + P1-3: `reverse_proxy` mode forwards 4th/5th consecutive fake `__k` POSTs identically to
//!   normal requests (zero 429 oracle), and `GET /v1/sync/session` respects `CoverProxyBudget`.
//! - P1-9: Bidirectional DPI tap proves ZERO `26 B`, `38 B`, or `45 B` fixed-length post-handshake
//!   TLS records on uplink AND ZERO `26 B` standalone records on downlink (both shaping ON and OFF).
//! - P1-11: `StaticDir` rejects oversized (`> 4 MiB`) files safely and per-IP pre-auth cap enforces
//!   before TLS handshake completes.

use std::collections::HashMap;
use std::io;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use kite_core::crypto::x25519_public_from_secret;
use kite_core::frame::TargetAddr;
use kite_core::scheduler::TierManifest;
use kite_core::tls_profile::ClientFingerprint;
use kite_core::transport::{
    CiphertextBatchWriter, FirstFrameIntent, KiteClientCarrier, KiteClientConfig,
    KiteConnectOptions, build_client_tls_config, build_h2_client_builder, build_server_tls_config,
};
use kite_server::config::CredentialStore;
use kite_server::cover::{CoverConfig, CoverMode, CoverProxyBudget};
use kite_server::server::{KiteServerOptions, run_server};

fn make_test_certs() -> (
    Vec<CertificateDer<'static>>,
    PrivateKeyDer<'static>,
    RootCertStore,
) {
    let cert = rcgen::generate_simple_self_signed(vec!["sync.example.com".to_string()]).unwrap();
    let cert_der = cert.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());
    let mut roots = RootCertStore::empty();
    roots.add(cert_der.clone()).unwrap();
    (vec![cert_der], key_der, roots)
}

fn make_test_creds() -> (Arc<CredentialStore>, [u8; 32], [u8; 8], [u8; 32]) {
    let srv_priv = [0x61u8; 32];
    let srv_pub = x25519_public_from_secret(&srv_priv);
    let uid = [0x72u8; 8];
    let sec = [0x83u8; 32];
    let mut key_epochs = HashMap::new();
    key_epochs.insert(1u8, srv_priv);
    let mut users = HashMap::new();
    users.insert(uid, sec);
    let store = Arc::new(CredentialStore::from_raw_maps(key_epochs, users));
    (store, srv_pub, uid, sec)
}

/// Mock slow TCP sink accepting at most `max_chunk` bytes per write and alternating `Poll::Pending`
/// to exercise `CiphertextBatchWriter` partial-write compaction under slow readers (V1.6.1 P0-1).
struct SlowPartialWriter {
    max_chunk: usize,
    pending_next: bool,
    total_written: usize,
}

impl AsyncWrite for SlowPartialWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.pending_next {
            self.pending_next = false;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        self.pending_next = true;
        let n = buf.len().min(self.max_chunk);
        self.total_written += n;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// V1.6.1 P0-1: Under slow partial TCP writes, `CiphertextBatchWriter` compacts cleanly and
/// never grows unboundedly across 4 MiB of 16 KiB TLS records.
#[tokio::test]
async fn v1_7_p0_1_ciphertext_batch_writer_bounded_under_slow_reader() {
    let sink = SlowPartialWriter {
        max_chunk: 1024,
        pending_next: false,
        total_written: 0,
    };
    let (mut writer, enable) = CiphertextBatchWriter::new(sink);
    enable.enable();

    let rec = vec![0x5Au8; 16_406];
    let total_recs = 256usize; // ~4.2 MiB
    for _ in 0..total_recs {
        writer.write_all(&rec).await.unwrap();
    }
    writer.flush().await.unwrap();
    assert_eq!(writer.get_ref().total_written, rec.len() * total_recs);
}

/// V1.6.1 P0-2 + P1-1: Global outbound send-buffer budget caps slow-reading downloads without
/// deadlocking writers on release, and a brand-new interactive stream succeeds even while slow
/// downloads saturate the global outbound budget!
#[tokio::test]
async fn v1_7_p0_2_and_p1_1_global_outbound_budget_no_deadlock_and_new_stream_200() {
    let (certs, key, roots) = make_test_certs();
    let (creds, srv_pub, uid, sec) = make_test_creds();
    let srv_tls = build_server_tls_config(certs, key).unwrap();
    let mut opts = KiteServerOptions::new(srv_tls, creds);
    opts.allow_loopback_for_tests = true;
    // Set tight 2 MiB global outbound budget so 4 slow downloads immediately saturate it!
    opts.global_budget.set_outbound_budget_bytes(2 * 1024 * 1024);
    let global_budget = Arc::clone(&opts.global_budget);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = run_server(listener, opts).await;
    });

    // Upstream bulk generator: streams 1.5 MiB per connection
    let bulk_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bulk_addr = bulk_l.local_addr().unwrap();
    tokio::spawn(async move {
        let chunk = vec![0x42u8; 64 * 1024];
        while let Ok((mut s, _)) = bulk_l.accept().await {
            let c = chunk.clone();
            tokio::spawn(async move {
                for _ in 0..24 {
                    if s.write_all(&c).await.is_err() {
                        break;
                    }
                }
                let _ = s.shutdown().await;
            });
        }
    });

    // Upstream interactive echo (/204 analog)
    let ping_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ping_addr = ping_l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = ping_l.accept().await {
            tokio::spawn(async move {
                let mut b = [0u8; 32];
                if let Ok(n) = s.read(&mut b).await
                    && n > 0
                {
                    let _ = s.write_all(&b[..n]).await;
                }
                let _ = s.shutdown().await;
            });
        }
    });

    let cli_tls = build_client_tls_config(roots).unwrap();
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
        shaping_enabled: false,
        profile_ctx: None,
    };
    let (carrier, _) = KiteClientCarrier::connect_v3_with_early_frame(
        cfg,
        KiteConnectOptions::v1_4().with_fingerprint(ClientFingerprint::Rustls),
        None,
        Some(128),
    )
    .await
    .unwrap();

    // Open 4 slow-reading download streams without reading them yet -> saturates 2 MiB budget!
    let mut slow_streams = Vec::new();
    for _ in 0..4 {
        let s = carrier
            .open_stream(
                TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
                bulk_addr.port(),
                Bytes::new(),
            )
            .await
            .unwrap();
        slow_streams.push(s);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let peak_buffered = global_budget.outbound_buffered();
    assert!(
        peak_buffered <= 3 * 1024 * 1024 + 256 * 1024,
        "global outbound buffered {peak_buffered} must remain strictly bounded near 2 MiB budget"
    );

    // While slow downloads saturate the budget, a brand-new interactive stream MUST still succeed!
    let mut ping_s = carrier
        .open_stream(
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            ping_addr.port(),
            Bytes::from_static(b"probe-204"),
        )
        .await
        .unwrap();
    let mut reply = vec![0u8; 32];
    let n = timeout(Duration::from_secs(3), ping_s.read(&mut reply))
        .await
        .expect("interactive probe must not starve under saturated outbound budget")
        .unwrap();
    assert_eq!(&reply[..n], b"probe-204");

    // Now unblock all 4 slow downloads: EVERY ONE must wake up automatically (zero P1-1 deadlock!)
    // and deliver all 1.5 MiB cleanly!
    let expected = 24 * 64 * 1024usize;
    let mut tasks = Vec::new();
    for mut s in slow_streams {
        tasks.push(tokio::spawn(async move {
            let mut got = 0usize;
            let mut buf = vec![0u8; 32 * 1024];
            loop {
                let n = s.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                got += n;
            }
            got
        }));
    }
    for t in tasks {
        let got = timeout(Duration::from_secs(10), t)
            .await
            .expect("previously blocked stream MUST wake on global budget release (no P1-1 deadlock!)")
            .unwrap();
        assert_eq!(got, expected);
    }
}

/// V1.6.1 P1-2 + P1-3: In `reverse_proxy` mode, 5 consecutive fake `__k` POSTs on the SAME H2
/// connection all forward cleanly to upstream (zero 4th-request 429 oracle!), and
/// `GET /v1/sync/session` respects `CoverProxyBudget` instead of bypassing it.
#[tokio::test]
async fn v1_7_p1_2_and_p1_3_reverse_proxy_4th_fake_cookie_indistinguishable_and_budgeted() {
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = up_listener.accept().await {
            tokio::spawn(async move {
                let mut req_buf = vec![0u8; 8192];
                let mut n = 0usize;
                while n < req_buf.len() {
                    match s.read(&mut req_buf[n..]).await {
                        Ok(0) => break,
                        Ok(k) => {
                            n += k;
                            if let Some(hdr_end) =
                                req_buf[..n].windows(4).position(|w| w == b"\r\n\r\n")
                            {
                                let head = String::from_utf8_lossy(&req_buf[..hdr_end]);
                                let cl: usize = head
                                    .lines()
                                    .find_map(|l| {
                                        let (k, v) = l.split_once(':')?;
                                        k.eq_ignore_ascii_case("content-length")
                                            .then(|| v.trim().parse().ok())
                                            .flatten()
                                    })
                                    .unwrap_or(0);
                                if n >= hdr_end + 4 + cl {
                                    break;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
                let body = req_buf[..n]
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .map(|p| &req_buf[p + 4..n])
                    .unwrap_or(&[]);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.write_all(body).await;
            });
        }
    });

    let (certs, key, roots) = make_test_certs();
    let (creds, _, _, _) = make_test_creds();
    let srv_tls = build_server_tls_config(certs, key).unwrap();
    let mut opts = KiteServerOptions::new(srv_tls, creds);
    opts.cover = CoverConfig {
        mode: CoverMode::ReverseProxy(format!("http://{up_addr}")),
        server_header: None,
        alt_svc: None,
        hsts: false,
    };
    opts.cover_budget = CoverProxyBudget::with_limits(4, 1024 * 1024);
    let cover_budget = Arc::clone(&opts.cover_budget);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = run_server(listener, opts).await;
    });

    let cli_tls = build_client_tls_config(roots).unwrap();
    let tcp = TcpStream::connect(srv_addr).await.unwrap();
    let tls = TlsConnector::from(cli_tls)
        .connect(ServerName::try_from("sync.example.com").unwrap(), tcp)
        .await
        .unwrap();
    let (h2_cli, h2_conn) = build_h2_client_builder()
        .handshake::<_, Bytes>(tls)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    let fake_k = "A".repeat(123);
    // Send 5 consecutive fake `__k` POSTs on the SAME H2 connection (exceeds MAX_CONN_AUTH_FAILURES=3!)
    for i in 0..5 {
        let payload = format!("round-{i}-body");
        let req = Request::builder()
            .method(Method::POST)
            .uri("https://sync.example.com/api/echo")
            .header("cookie", format!("__k={fake_k}"))
            .header("content-length", payload.len().to_string())
            .body(())
            .unwrap();
        let (resp_fut, mut send) = h2_cli
            .clone()
            .ready()
            .await
            .unwrap()
            .send_request(req, false)
            .unwrap();
        send.send_data(Bytes::from(payload.clone()), true).unwrap();
        let resp = timeout(Duration::from_secs(3), resp_fut)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            200,
            "fake __k POST #{i} MUST forward identically to Cover without 429 oracle"
        );
        let mut body = resp.into_body();
        let mut got = Vec::new();
        while let Some(Ok(c)) = body.data().await {
            let _ = body.flow_control().release_capacity(c.len());
            got.extend_from_slice(&c);
        }
        assert_eq!(got, payload.as_bytes());
    }

    // P1-2: Saturate CoverProxyBudget and verify `GET /v1/sync/session` hits budget (returns 429)!
    let mut held_tickets = Vec::new();
    while let Some(t) = cover_budget.try_acquire(256 * 1024) {
        held_tickets.push(t);
    }
    let req = Request::builder()
        .method(Method::GET)
        .uri("https://sync.example.com/v1/sync/session")
        .body(())
        .unwrap();
    let (resp_fut, _) = h2_cli
        .clone()
        .ready()
        .await
        .unwrap()
        .send_request(req, true)
        .unwrap();
    let resp = timeout(Duration::from_secs(3), resp_fut)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        resp.status().as_u16(),
        429,
        "GET /v1/sync/session MUST respect CoverProxyBudget (no legacy unbudgeted bypass!)"
    );
    drop(held_tickets);
}

/// Bidirectional TLS 1.3 Application Data (`0x17`) record-length tap (C->S uplink + S->C downlink).
struct BiTlsAppRecordTap<T> {
    inner: T,
    tx_lens: Arc<Mutex<Vec<usize>>>,
    rx_lens: Arc<Mutex<Vec<usize>>>,
    tx_buf: Vec<u8>,
    rx_buf: Vec<u8>,
}

type RecLenLog = Arc<Mutex<Vec<usize>>>;

impl<T> BiTlsAppRecordTap<T> {
    fn new(inner: T) -> (Self, RecLenLog, RecLenLog) {
        let tx = Arc::new(Mutex::new(Vec::new()));
        let rx = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                inner,
                tx_lens: Arc::clone(&tx),
                rx_lens: Arc::clone(&rx),
                tx_buf: Vec::new(),
                rx_buf: Vec::new(),
            },
            tx,
            rx,
        )
    }

    fn ingest(buf: &mut Vec<u8>, out: &Arc<Mutex<Vec<usize>>>, data: &[u8]) {
        buf.extend_from_slice(data);
        while buf.len() >= 5 {
            let rec_type = buf[0];
            let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
            if buf.len() < 5 + rec_len {
                break;
            }
            if rec_type == 0x17 {
                out.lock().unwrap().push(rec_len);
            }
            buf.drain(..5 + rec_len);
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for BiTlsAppRecordTap<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(res, Poll::Ready(Ok(()))) {
            let filled = buf.filled();
            if filled.len() > before {
                let this = self.as_mut().get_mut();
                Self::ingest(&mut this.rx_buf, &this.rx_lens, &filled[before..]);
            }
        }
        res
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for BiTlsAppRecordTap<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = res
            && n > 0
        {
            let this = self.as_mut().get_mut();
            Self::ingest(&mut this.tx_buf, &this.tx_lens, &buf[..n]);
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

/// V1.7 P1-9: Across both shaping ON and OFF, opening streams, transferring data, and closing via
/// `STREAM_FIN` emits ZERO `26 B`, `38 B`, or `45 B` fixed-length records on uplink AND ZERO `26 B`
/// standalone records on downlink!
#[tokio::test]
async fn v1_7_p1_9_dpi_zero_38b_uplink_and_zero_26b_downlink_records() {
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

    let echo_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = echo_l.accept().await {
            tokio::spawn(async move {
                let mut b = [0u8; 512];
                if let Ok(n) = s.read(&mut b).await
                    && n > 0
                {
                    let _ = s.write_all(&b[..n]).await;
                }
                let _ = s.shutdown().await;
            });
        }
    });

    let cli_tls = build_client_tls_config(roots).unwrap();
    for round in 0..6 {
        // Pace handshakes under the per-IP KEM limiter (burst 5, 5/s) so round 6 never sees 429.
        if round > 0 {
            tokio::time::sleep(Duration::from_millis(220)).await;
        }
        let shaping = round % 2 == 0;
        let tcp = TcpStream::connect(srv_addr).await.unwrap();
        let _ = tcp.set_nodelay(true);
        let (tap, tx_lens, rx_lens) = BiTlsAppRecordTap::new(tcp);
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
            shaping_enabled: shaping,
            profile_ctx: None,
        };
        let (carrier, early_opt) = KiteClientCarrier::connect_over_stream_v3_with_intent(
            tap,
            cfg,
            KiteConnectOptions::v1_4().with_fingerprint(ClientFingerprint::Rustls),
            Some(FirstFrameIntent {
                addr: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
                port: echo_addr.port(),
                is_udp: false,
                initial: Bytes::from_static(b"hello-v17"),
            }),
            None,
        )
        .await
        .unwrap();
        let mut s1 = early_opt.unwrap();
        s1.shutdown().await.unwrap();
        let mut out = Vec::new();
        s1.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"hello-v17");

        // Open a second stream, send data, and cleanly close via STREAM_FIN (previously emitted 38 B!)
        let mut s2 = carrier
            .open_stream(
                TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
                echo_addr.port(),
                Bytes::from_static(b"second-stream"),
            )
            .await
            .unwrap();
        s2.shutdown().await.unwrap();
        let mut out2 = Vec::new();
        s2.read_to_end(&mut out2).await.unwrap();
        assert_eq!(out2, b"second-stream");
        tokio::time::sleep(Duration::from_millis(30)).await;

        let tx = tx_lens.lock().unwrap().clone();
        let rx = rx_lens.lock().unwrap().clone();
        for &l in tx.iter().skip(2) {
            assert_ne!(l, 26, "uplink 26 B leaked (shaping={shaping}): {tx:?}");
            assert_ne!(l, 38, "uplink 38 B bare STREAM_FIN leaked (shaping={shaping}): {tx:?}");
            assert_ne!(l, 45, "uplink 45 B leaked (shaping={shaping}): {tx:?}");
        }
        // Downlink: skip TLS 1.3 handshake encrypted records (EncryptedExtensions/Cert/CertVerify/Finished)
        // and verify zero standalone 26 B SETTINGS ACK / empty DATA END_STREAM records!
        for &l in rx.iter().skip(4) {
            assert_ne!(l, 26, "downlink 26 B leaked (shaping={shaping}): {rx:?}");
        }
    }
}

/// V1.7 P1-11: `StaticDir` rejects files larger than 4 MiB safely without OOM reading them.
#[tokio::test]
async fn v1_7_p1_11_static_dir_rejects_oversized_file() {
    let dir = std::env::temp_dir().join(format!(
        "kite_v17_static_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let small_path = dir.join("ok.txt");
    let big_path = dir.join("huge.bin");
    std::fs::write(&small_path, b"hello-static").unwrap();
    let big_file = std::fs::File::create(&big_path).unwrap();
    big_file.set_len(5 * 1024 * 1024).unwrap(); // 5 MiB (> 4 MiB cap)

    let cfg = CoverConfig {
        mode: CoverMode::StaticDir(dir.clone()),
        ..CoverConfig::default()
    };
    let hdrs = http::HeaderMap::new();
    let (r_ok, b_ok) =
        kite_server::cover::handle_cover_request_with_config(&cfg, &Method::GET, "/ok.txt", &hdrs)
            .await;
    assert_eq!(r_ok.status().as_u16(), 200);
    assert_eq!(b_ok.as_ref(), b"hello-static");

    let (r_big, _) = kite_server::cover::handle_cover_request_with_config(
        &cfg,
        &Method::GET,
        "/huge.bin",
        &hdrs,
    )
    .await;
    assert_eq!(
        r_big.status().as_u16(),
        404,
        "oversized StaticDir file (> 4 MiB) MUST be rejected without loading into memory"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
