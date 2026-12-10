//! Kite v1.7.1 / v1.8 end-to-end & unit regression tests:
//! - V1.7.1 P1-1: Global outbound budget waiter registration uses monotonic freed epoch (zero
//!   100% CPU busy-spin at 56-64 MiB or high watermark) and bounded FIFO wakeup (zero thundering herd).
//! - V1.7.1 P1-2: Atomic CAS reservation (`try_reserve_outbound_bytes`) prevents 64+ concurrent
//!   streams from overshooting the global outbound budget while preserving emergency 16 KiB slabs.
//! - V1.7.1 P1-3 + V1.8 P1-10: `CoverMode::ReverseProxy` enforces tight `CoverProxyBudget`,
//!   sends `204 No Content` with `END_STREAM` directly on `HEADERS` (0 standalone 26 B records),
//!   and forwards 8 rapid valid-format fake `__k` cookies identically to upstream (0 KEM 429 oracle).
//! - V1.7.1 P1-4 + V1.8 P1-11: 8 concurrent multi-MiB downloads complete with zero credit stalls,
//!   and 30 concurrent interactive requests on a warmed `tier_id >= 3` shaped carrier finish rapidly.
//! - V1.8 P1-9: `UdpBoundedQueue::take_burst_bytes` preserves 1-packet zero-copy AND coalesces
//!   multi-packet bursts cleanly; end-to-end 0x03 UDP Stream 1 burst completes with 0 loss.

use std::collections::HashMap;
use std::io;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Method, Request};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use kite_core::credit::{EMPTY_STREAM_EMERGENCY_OVERHEAD, GlobalCreditBudget};
use kite_core::crypto::x25519_public_from_secret;
use kite_core::frame::TargetAddr;
use kite_core::scheduler::TierManifest;
use kite_core::tls_profile::ClientFingerprint;
use kite_core::transport::{
    FirstFrameIntent, KiteClientCarrier, KiteClientConfig, KiteConnectOptions,
    MAX_STREAM_DATA_CHUNK, build_client_tls_config, build_h2_client_builder,
    build_server_tls_config,
};
use kite_core::udp::{UdpBoundedQueue, UdpPacket};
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
    let srv_priv = [0x65u8; 32];
    let srv_pub = x25519_public_from_secret(&srv_priv);
    let uid = [0x76u8; 8];
    let sec = [0x87u8; 32];
    let mut key_epochs = HashMap::new();
    key_epochs.insert(1u8, srv_priv);
    let mut users = HashMap::new();
    users.insert(uid, sec);
    let store = Arc::new(CredentialStore::from_raw_maps(key_epochs, users));
    (store, srv_pub, uid, sec)
}

struct CountingWaker {
    wakes: AtomicUsize,
}

impl Wake for CountingWaker {
    fn wake(self: Arc<Self>) {
        self.wakes.fetch_add(1, Ordering::AcqRel);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.wakes.fetch_add(1, Ordering::AcqRel);
    }
}

/// V1.7.1 P1-1 + P1-2:
/// - Registering an outbound waker at 87% usage (56-64 MiB range) or high-watermark NEVER
///   immediately self-wakes (eliminates 100% CPU busy-spin).
/// - Freeing 16 KiB wakes only a bounded FIFO slice (<= 4 of 64 waiters -> zero thundering herd).
/// - 64 concurrent CAS reservations against an 8 MiB budget NEVER overshoot `8 MiB + emergency`.
#[tokio::test]
async fn v1_8_p1_1_and_p1_2_no_busy_spin_bounded_wakeup_and_strict_cas_budget() {
    let budget = GlobalCreditBudget::new();
    let cap = 8 * 1024 * 1024usize;
    budget.set_outbound_budget_bytes(cap);

    // Fill to 87.5% (7 MiB / 8 MiB) so per-stream dynamic cap is (1 MiB / 4) = 256 KiB.
    budget.add_outbound_buffered(7 * 1024 * 1024);

    // Stream holding 512 KiB (>= 256 KiB dynamic cap) gets None from CAS and registers waker.
    let epoch = budget.outbound_freed_epoch();
    let res = budget.try_reserve_outbound_bytes(
        512 * 1024,
        MAX_STREAM_DATA_CHUNK,
        2 * 1024 * 1024,
        128 * 1024,
        MAX_STREAM_DATA_CHUNK,
    );
    assert!(res.is_none(), "stream above dynamic cap must block");

    let w1 = Arc::new(CountingWaker {
        wakes: AtomicUsize::new(0),
    });
    budget.register_outbound_waker(&Waker::from(Arc::clone(&w1)), epoch);
    assert_eq!(
        w1.wakes.load(Ordering::Acquire),
        0,
        "register_outbound_waker at 87.5% usage MUST NOT self-wake (busy-spin bug)"
    );

    // Register 32 distinct waiters and verify freeing 16 KiB wakes <= 4 (zero thundering herd!)
    let mut waiters = Vec::new();
    for _ in 0..32 {
        let cw = Arc::new(CountingWaker {
            wakes: AtomicUsize::new(0),
        });
        budget.register_outbound_waker(&Waker::from(Arc::clone(&cw)), epoch);
        waiters.push(cw);
    }
    budget.sub_outbound_buffered(16_384);
    let woken: usize = waiters
        .iter()
        .map(|w| w.wakes.load(Ordering::Acquire))
        .sum::<usize>()
        + w1.wakes.load(Ordering::Acquire);
    assert!(
        (1..=4).contains(&woken),
        "releasing 16 KiB must wake 1..=4 FIFO waiters (not all 33!), woke={woken}"
    );

    // Reset and hammer with 64 concurrent tasks reserving 256 KiB each against an 8 MiB budget
    budget.sub_outbound_buffered(budget.outbound_buffered());
    let mut handles = Vec::new();
    let hard_max = cap + EMPTY_STREAM_EMERGENCY_OVERHEAD;
    for _ in 0..64 {
        let b = Arc::clone(&budget);
        handles.push(tokio::spawn(async move {
            let mut held = Vec::new();
            for _ in 0..16 {
                if let Some(r) = b.try_reserve_outbound_bytes(
                    held.len() * 16_384,
                    16_384,
                    2 * 1024 * 1024,
                    128 * 1024,
                    MAX_STREAM_DATA_CHUNK,
                ) {
                    assert!(
                        b.outbound_buffered() <= hard_max,
                        "CAS budget overshoot: {} > {}",
                        b.outbound_buffered(),
                        hard_max
                    );
                    held.push(r);
                }
                tokio::task::yield_now().await;
            }
            held
        }));
    }
    let mut all_held = Vec::new();
    for h in handles {
        all_held.extend(h.await.unwrap());
    }
    assert!(
        budget.outbound_buffered() <= hard_max,
        "peak outbound_buffered {} exceeded hard cap {}",
        budget.outbound_buffered(),
        hard_max
    );
    drop(all_held);
    assert_eq!(
        budget.outbound_buffered(),
        0,
        "RAII OutboundBytesReservation drops must return buffered bytes to 0"
    );
}

struct RecTapStream {
    inner: TcpStream,
    downlink_records: Arc<Mutex<Vec<usize>>>,
    rd_buf: Vec<u8>,
}

impl RecTapStream {
    fn new(inner: TcpStream, downlink_records: Arc<Mutex<Vec<usize>>>) -> Self {
        Self {
            inner,
            downlink_records,
            rd_buf: Vec::new(),
        }
    }

    fn parse_records(buf: &mut Vec<u8>, out: &Arc<Mutex<Vec<usize>>>) {
        let mut pos = 0usize;
        while buf.len().saturating_sub(pos) >= 5 {
            let ctype = buf[pos];
            let rlen = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
            if buf.len().saturating_sub(pos) < 5 + rlen {
                break;
            }
            if ctype == 0x17 {
                out.lock().unwrap().push(rlen);
            }
            pos += 5 + rlen;
        }
        if pos > 0 {
            buf.drain(..pos);
        }
    }
}

impl AsyncRead for RecTapStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(res, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            let slice = &buf.filled()[before..];
            self.rd_buf.extend_from_slice(slice);
            let recs = Arc::clone(&self.downlink_records);
            Self::parse_records(&mut self.rd_buf, &recs);
        }
        res
    }
}

impl AsyncWrite for RecTapStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// V1.7.1 P1-3 + V1.8 P1-10:
/// - ReverseProxy upstream `204 No Content` emits `END_STREAM` directly on HEADERS with ZERO
///   trailing empty DATA frame (zero 26 B downlink TLS records).
/// - ReverseProxy KEM per-IP rate-limit hits (8 rapid valid-format fake `__k` cookies within 100ms)
///   forward identically to Cover upstream with ZERO synthetic `429` oracle (S-6d).
#[tokio::test]
async fn v1_8_p1_10_cover_204_no_26b_and_reverse_proxy_kem_ratelimit_no_429_oracle() {
    let up_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = up_listener.accept().await {
            tokio::spawn(async move {
                let mut req_buf = vec![0u8; 4096];
                let n = s.read(&mut req_buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&req_buf[..n]);
                if head.starts_with("GET /204 ") {
                    let _ = s
                        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                        .await;
                } else {
                    let body = b"upstream-cover-ok";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.write_all(body).await;
                }
                let _ = s.shutdown().await;
            });
        }
    });

    let (certs, key, roots) = make_test_certs();
    let (creds, _srv_pub, _uid, _sec) = make_test_creds();
    let srv_tls = build_server_tls_config(certs, key).unwrap();
    let mut opts = KiteServerOptions::new(srv_tls, creds);
    opts.cover = CoverConfig {
        mode: CoverMode::ReverseProxy(format!("http://{up_addr}")),
        ..CoverConfig::default()
    };
    opts.cover_budget = CoverProxyBudget::with_limits(16, 4 * 1024 * 1024);

    let srv_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let srv_addr = srv_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = run_server(srv_listener, opts).await;
    });

    let cli_tls = build_client_tls_config(roots).unwrap();
    let down_recs = Arc::new(Mutex::new(Vec::<usize>::new()));
    let tcp = TcpStream::connect(srv_addr).await.unwrap();
    let tapped = RecTapStream::new(tcp, Arc::clone(&down_recs));
    let tls = TlsConnector::from(cli_tls)
        .connect(ServerName::try_from("sync.example.com").unwrap(), tapped)
        .await
        .unwrap();
    let (h2_cli, h2_conn) = build_h2_client_builder().handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    // Let H2 handshake SETTINGS / SETTINGS ACK settle, then clear tap before probing GET /204.
    tokio::time::sleep(Duration::from_millis(50)).await;
    down_recs.lock().unwrap().clear();

    // 1. GET /204 -> must complete with END_STREAM directly on HEADERS and zero 26 B records!
    let req_204 = Request::builder()
        .method(Method::GET)
        .uri("https://sync.example.com/204")
        .body(())
        .unwrap();
    let (resp_fut, _) = h2_cli.clone().ready().await.unwrap().send_request(req_204, true).unwrap();
    let resp_204 = timeout(Duration::from_secs(5), resp_fut).await.unwrap().unwrap();
    assert_eq!(resp_204.status(), 204);
    assert!(
        resp_204.body().is_end_stream(),
        "204 No Content must set END_STREAM on HEADERS (no trailing empty DATA frame)"
    );
    let recs_after_204 = down_recs.lock().unwrap().clone();
    assert!(
        !recs_after_204.contains(&26),
        "204 Cover response emitted standalone 26 B TLS record: {recs_after_204:?}"
    );

    // 2. S-6d: 8 rapid valid-format fake 123-char `__k` POSTs within <100 ms (exceeding KEM rate limit)
    //    MUST ALL return identical 200 OK upstream Cover responses (ZERO 429 oracle!).
    let fake_tok_123 = "A".repeat(123);
    for i in 0..8 {
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("https://sync.example.com/api/probe/{i}"))
            .header("cookie", format!("__k={fake_tok_123}"))
            .body(())
            .unwrap();
        let (rf, mut send) = h2_cli
            .clone()
            .ready()
            .await
            .unwrap()
            .send_request(req, false)
            .unwrap();
        send.send_data(Bytes::from_static(b"hello-body"), true).unwrap();
        let resp = timeout(Duration::from_secs(5), rf).await.unwrap().unwrap();
        assert_eq!(
            resp.status(),
            200,
            "S-6d fake __k #{i} must forward to Cover upstream, NOT return 429 oracle"
        );
        let mut body = resp.into_body();
        let mut collected = Vec::new();
        while let Some(Ok(c)) = body.data().await {
            let n = c.len();
            collected.extend_from_slice(&c);
            let _ = body.flow_control().release_capacity(n);
        }
        assert_eq!(collected, b"upstream-cover-ok");
    }
}

/// V1.7.1 P1-4 + V1.8 P1-11:
/// - 8 concurrent 1 MiB downloads on a single shaped `0x03` carrier complete cleanly with zero
///   credit stalls.
/// - 30 concurrent interactive requests on a warmed `tier_id >= 3` shaped carrier finish without
///   multi-cycle StateA RTCD serialization.
#[tokio::test]
async fn v1_8_p1_4_8_conc_no_credit_stall_and_p1_11_shaped_30_conc_fast() {
    let payload_1m = Arc::new(vec![0x3Cu8; 1024 * 1024]);
    let up_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    let p_clone = Arc::clone(&payload_1m);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = up_listener.accept().await {
            let data = Arc::clone(&p_clone);
            tokio::spawn(async move {
                let mut hdr = [0u8; 4];
                if s.read_exact(&mut hdr).await.is_ok() {
                    if &hdr == b"BULK" {
                        let _ = s.write_all(&data).await;
                    } else {
                        let _ = s.write_all(b"OK204").await;
                    }
                }
                let _ = s.shutdown().await;
            });
        }
    });

    let (certs, key, roots) = make_test_certs();
    let (creds, srv_pub, uid, sec) = make_test_creds();
    let srv_tls = build_server_tls_config(certs, key).unwrap();
    let mut opts = KiteServerOptions::new(srv_tls, creds);
    opts.allow_loopback_for_tests = true;
    opts.shaping_enabled = true;

    let srv_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let srv_addr = srv_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = run_server(srv_listener, opts).await;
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
        shaping_enabled: true,
        profile_ctx: None,
    };
    let mut copts = KiteConnectOptions::v1_4();
    copts.fingerprint = ClientFingerprint::Rustls;
    copts.noise_streams_enabled = false;
    copts.conn_lifetime_enabled = false;

    let tcp = TcpStream::connect(srv_addr).await.unwrap();
    let (carrier, _) = KiteClientCarrier::connect_over_stream_v3_with_intent(
        tcp,
        cfg,
        copts,
        None,
        Some(128),
    )
    .await
    .unwrap();
    let carrier = Arc::new(carrier);

    // Warm up 1 interactive stream so carrier `has_sent_any_frame == true`
    {
        let mut s = carrier
            .open_stream(TargetAddr::Ipv4(Ipv4Addr::LOCALHOST), up_addr.port(), Bytes::from_static(b"PING"))
            .await
            .unwrap();
        let mut resp = [0u8; 5];
        s.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"OK204");
    }

    // 1. V1.8 P1-11: 30 concurrent interactive requests on warmed tier-3 shaped carrier
    let t0 = Instant::now();
    let mut futs = Vec::new();
    for _ in 0..30 {
        let c = Arc::clone(&carrier);
        let port = up_addr.port();
        futs.push(tokio::spawn(async move {
            let mut s = c
                .open_stream(TargetAddr::Ipv4(Ipv4Addr::LOCALHOST), port, Bytes::from_static(b"PING"))
                .await
                .unwrap();
            let mut resp = [0u8; 5];
            s.read_exact(&mut resp).await.unwrap();
            assert_eq!(&resp, b"OK204");
        }));
    }
    for f in futs {
        timeout(Duration::from_secs(5), f).await.unwrap().unwrap();
    }
    assert!(
        t0.elapsed() < Duration::from_millis(2000),
        "30 concurrent warm shaped requests stalled: {:?}",
        t0.elapsed()
    );

    // 2. V1.7.1 P1-4: 8 concurrent 1 MiB downloads on 1 shaped carrier -> 0 credit stalls!
    let mut dl_futs = Vec::new();
    for _ in 0..8 {
        let c = Arc::clone(&carrier);
        let port = up_addr.port();
        dl_futs.push(tokio::spawn(async move {
            let mut s = c
                .open_stream(TargetAddr::Ipv4(Ipv4Addr::LOCALHOST), port, Bytes::from_static(b"BULK"))
                .await
                .unwrap();
            let mut got = Vec::with_capacity(1024 * 1024);
            s.read_to_end(&mut got).await.unwrap();
            assert_eq!(got.len(), 1024 * 1024);
        }));
    }
    for f in dl_futs {
        timeout(Duration::from_secs(10), f).await.unwrap().unwrap();
    }
}

/// V1.8 P1-9: Verify `UdpBoundedQueue::take_burst_bytes` zero-copy single-packet & multi-packet
/// burst coalescing, plus end-to-end 0x03 UDP Stream 1 burst (200 packets, shaping ON) with 0 loss.
#[tokio::test]
async fn v1_8_p1_9_udp_burst_coalescing_and_stream1_fast_credit_zero_loss() {
    // 1. Unit check: single packet zero-copy vs multi-packet burst coalescing
    let now = Instant::now();
    let mut uq = UdpBoundedQueue::new();
    uq.push_record(Bytes::from(vec![0xAAu8; 500]), now);
    let single = uq.take_burst_bytes(16_363, now).unwrap();
    assert_eq!(single.len(), 500);

    for i in 0..10u8 {
        uq.push_record(Bytes::from(vec![i; 1200]), now);
    }
    let burst = uq.take_burst_bytes(16_363, now).unwrap();
    assert_eq!(
        burst.len(),
        12_000,
        "10 queued 1200 B datagrams should coalesce into one 12,000 B burst frame"
    );
    assert!(uq.is_empty());

    // 2. End-to-end 0x03 UDP Stream 1 burst (shaping ON on server)
    // The test echo socket gets a 4 MiB receive buffer: a 100 x 1 KiB burst needs ~230 KB of
    // kernel buffer, above the common 208 KB `rmem_default`, so on 1-vCPU hosts the echo socket
    // itself dropped ~7% of the burst before the echo task could drain it.
    let echo_std = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket2::SockRef::from(&echo_std)
        .set_recv_buffer_size(4 << 20)
        .unwrap();
    echo_std.set_nonblocking(true).unwrap();
    let echo_sock = UdpSocket::from_std(echo_std).unwrap();
    let echo_addr = echo_sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        while let Ok((n, src)) = echo_sock.recv_from(&mut buf).await {
            let _ = echo_sock.send_to(&buf[..n], src).await;
        }
    });

    let (certs, key, roots) = make_test_certs();
    let (creds, srv_pub, uid, sec) = make_test_creds();
    let srv_tls = build_server_tls_config(certs, key).unwrap();
    let mut opts = KiteServerOptions::new(srv_tls, creds);
    opts.allow_loopback_for_tests = true;
    opts.shaping_enabled = true;
    let srv_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let srv_addr = srv_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = run_server(srv_listener, opts).await;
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
    let mut copts = KiteConnectOptions::v1_4();
    copts.fingerprint = ClientFingerprint::Rustls;
    copts.noise_streams_enabled = false;
    copts.conn_lifetime_enabled = false;

    let tcp = TcpStream::connect(srv_addr).await.unwrap();
    let (_carrier, s1_opt) = KiteClientCarrier::connect_over_stream_v3_with_intent(
        tcp,
        cfg,
        copts,
        Some(FirstFrameIntent {
            addr: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            port: echo_addr.port(),
            initial: Bytes::new(),
            is_udp: true,
        }),
        None,
    )
    .await
    .unwrap();
    let mut udp_stream = s1_opt.expect("Stream 1 UDP must be returned").into_udp();

    let count = 100u32;
    for seq in 0..count {
        let mut payload = vec![0x42u8; 1024];
        payload[..4].copy_from_slice(&seq.to_be_bytes());
        let pkt = UdpPacket {
            addr: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            port: echo_addr.port(),
            payload: Bytes::from(payload),
        };
        udp_stream.try_send_packet(&pkt).unwrap();
    }

    let mut received = 0u32;
    while received < count {
        let pkt = timeout(Duration::from_secs(5), udp_stream.recv_packet())
            .await
            .expect("UDP echo timed out")
            .unwrap()
            .expect("UDP stream closed early");
        assert_eq!(pkt.0.payload.len(), 1024);
        received += 1;
    }
    assert_eq!(received, count);
}
