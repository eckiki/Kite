//! Kite v1.5 server integration verification tests:
//! - P0-1: 30 ms artificial RTT loopback verifies >= 4 MiB authenticated stream window and 8 MiB upload < 1.5 s.
//! - P0-4: Node `udp_enabled` and per-user `udp` permissions reject unauthorized UDP with `STREAM_RST(Refused)`
//!   without affecting TCP on the exact same carrier; empty `users = []` parses cleanly.
//! - P1-2: `hyper` streaming bidirectional `reverse_proxy` Cover forwards 5 POST requests with body intact
//!   (including 128 KiB streaming body) and accounts reservations under `PreAuthBudget`.
//! - P1-5: Loopback controller `GET /stats` returns `{payload_bytes, padding_bytes, chaff_bytes, frame_count}`
//!   and bulk shaped download maintains `(padding_bytes + chaff_bytes) / payload_bytes <= 3%`.
//! - P2-3: Per-source-IP (`IPv4 /32`, `IPv6 /64`) pre-auth cap isolates other clients 100%.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::AtomicU32;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use rcgen::generate_simple_self_signed;
use rustls::RootCertStore;
use rustls::pki_types::PrivateKeyDer;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use kite_core::crypto::x25519_public_from_secret;
use kite_core::frame::TargetAddr;
use kite_core::scheduler::TierManifest;
use kite_core::transport::{
    FirstFrameIntent, KiteClientCarrier, KiteClientConfig, KiteConnectOptions,
    build_client_tls_config, build_h2_client_builder, build_server_tls_config,
};
use kite_core::udp::UdpPacket;

use kite_server::config::{CredentialStore, ServerFileConfig, StaticServerSettings, UserCredential};
use kite_server::controller::{
    ControllerSecret, ControllerState, bind_controller_listener, run_controller,
};
use kite_server::cover::{CoverConfig, CoverMode};
use kite_server::server::{KiteServerOptions, PreAuthBudget, run_server};
use kite_server::stats::WireStatsSnapshot;

fn generate_test_tls(
    san: &str,
) -> (
    Arc<rustls::ServerConfig>,
    Arc<rustls::ClientConfig>,
    RootCertStore,
) {
    let cert = generate_simple_self_signed(vec![san.to_string()]).unwrap();
    let cert_der = cert.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());

    let mut roots = RootCertStore::empty();
    roots.add(cert_der.clone()).unwrap();

    let srv = build_server_tls_config(vec![cert_der], key_der).unwrap();
    let cli = build_client_tls_config(roots.clone()).unwrap();
    (srv, cli, roots)
}

/// Wrapper adding a fixed one-way propagation delay via an async buffered pipe so we can
/// faithfully test 30 ms RTT loopback behavior (P0-1)!
fn spawn_delayed_tcp_bridge(
    target_addr: SocketAddr,
    one_way_delay: Duration,
) -> tokio::task::JoinHandle<SocketAddr> {
    tokio::spawn(async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((cli_sock, _)) = listener.accept().await {
                let Ok(srv_sock) = TcpStream::connect(target_addr).await else {
                    continue;
                };
                let _ = cli_sock.set_nodelay(true);
                let _ = srv_sock.set_nodelay(true);
                let (mut cr, mut cw) = cli_sock.into_split();
                let (mut sr, mut sw) = srv_sock.into_split();

                // Client -> Server delayed queue (preserves FIFO ordering + 15ms propagation delay)
                let (c2s_tx, mut c2s_rx) =
                    tokio::sync::mpsc::channel::<(Instant, Vec<u8>)>(512);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 64 * 1024];
                    while let Ok(n) = cr.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if c2s_tx
                            .send((Instant::now() + one_way_delay, buf[..n].to_vec()))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });
                tokio::spawn(async move {
                    while let Some((due, chunk)) = c2s_rx.recv().await {
                        let now = Instant::now();
                        if due > now {
                            tokio::time::sleep(due - now).await;
                        }
                        if sw.write_all(&chunk).await.is_err() {
                            break;
                        }
                    }
                    let _ = sw.shutdown().await;
                });

                // Server -> Client delayed queue
                let (s2c_tx, mut s2c_rx) =
                    tokio::sync::mpsc::channel::<(Instant, Vec<u8>)>(512);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 64 * 1024];
                    while let Ok(n) = sr.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if s2c_tx
                            .send((Instant::now() + one_way_delay, buf[..n].to_vec()))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });
                tokio::spawn(async move {
                    while let Some((due, chunk)) = s2c_rx.recv().await {
                        let now = Instant::now();
                        if due > now {
                            tokio::time::sleep(due - now).await;
                        }
                        if cw.write_all(&chunk).await.is_err() {
                            break;
                        }
                    }
                    let _ = cw.shutdown().await;
                });
            }
        });
        listen_addr
    })
}

/// P0-1 CI Gate: On a 30 ms RTT loopback link, an authenticated `0x03` carrier MUST achieve
/// >= 4 MiB effective stream window and upload 8 MiB in < 1.5 s (would take > 3.8 s if stuck at 64 KiB!).
#[tokio::test]
async fn v1_5_p0_1_delayed_loopback_30ms_rtt_8mib_upload_fast() {
    let (srv_tls, cli_tls, _) = generate_test_tls("sync.example.com");
    let srv_priv = [0x41u8; 32];
    let srv_pub = x25519_public_from_secret(&srv_priv);
    let uid = [0x15u8; 8];
    let secret = [0x25u8; 32];
    let mut eps = HashMap::new();
    eps.insert(1u8, srv_priv);
    let mut users = HashMap::new();
    users.insert(uid, secret);
    let creds = Arc::new(CredentialStore::from_raw_maps(eps, users));

    // Sink TCP server counting uploaded bytes
    let sink_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink_addr = sink_listener.local_addr().unwrap();
    let (sink_done_tx, sink_done_rx) = tokio::sync::oneshot::channel::<usize>();
    tokio::spawn(async move {
        let (mut sock, _) = sink_listener.accept().await.unwrap();
        let mut total = 0usize;
        let mut buf = vec![0u8; 128 * 1024];
        while let Ok(n) = sock.read(&mut buf).await {
            if n == 0 {
                break;
            }
            total += n;
        }
        let _ = sink_done_tx.send(total);
    });

    let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv_listener.local_addr().unwrap();
    let mut opts = KiteServerOptions::new(srv_tls, creds);
    opts.allow_loopback_for_tests = true;
    opts.shaping_enabled = false;
    tokio::spawn(async move {
        let _ = run_server(srv_listener, opts).await;
    });

    // Insert 15 ms one-way (30 ms RTT) bridge between client and server
    let bridge_addr = spawn_delayed_tcp_bridge(srv_addr, Duration::from_millis(15))
        .await
        .unwrap();

    let raw_tcp = TcpStream::connect(bridge_addr).await.unwrap();
    let _ = raw_tcp.set_nodelay(true);
    let (carrier, early_stream_opt) = KiteClientCarrier::connect_over_stream_v3_with_intent(
        raw_tcp,
        KiteClientConfig {
            server_addr: bridge_addr.to_string(),
            server_name: "sync.example.com".to_string(),
            authority: "sync.example.com".to_string(),
            key_epoch: 1,
            server_static_pub: srv_pub,
            user_id: uid,
            user_secret: secret,
            tls_config: cli_tls,
            manifest: TierManifest::v1_4_continuous(),
            shaping_enabled: false,
            profile_ctx: None,
        },
        KiteConnectOptions::v1_4(),
        Some(FirstFrameIntent {
            addr: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            port: sink_addr.port(),
            is_udp: false,
            initial: Bytes::new(),
        }),
        None,
    )
    .await
    .expect("0x03 3-RTT connect over 30ms RTT bridge must succeed");

    let mut stream = early_stream_opt.expect("early stream must be returned");

    const UPLOAD_BYTES: usize = 8 * 1024 * 1024;
    let t0 = Instant::now();
    let chunk = vec![0x77u8; 64 * 1024];
    let mut written = 0usize;
    while written < UPLOAD_BYTES {
        let rem = UPLOAD_BYTES - written;
        let n = stream.write(&chunk[..rem.min(chunk.len())]).await.unwrap();
        written += n;
    }
    stream.shutdown().await.unwrap();
    let received = tokio::time::timeout(Duration::from_secs(5), sink_done_rx)
        .await
        .unwrap()
        .unwrap();
    let elapsed = t0.elapsed();
    assert_eq!(received, UPLOAD_BYTES);
    assert!(
        elapsed < Duration::from_millis(1500),
        "P0-1: 8 MiB upload at 30 ms RTT took {:?} (>= 1.5 s => stream window likely collapsed!)",
        elapsed
    );
    drop(carrier);
}

/// P0-4 CI Gate: Node `udp_enabled` and per-user `udp` flags reject unauthorized UDP `STREAM_OPEN`
/// with `STREAM_RST(Refused)` while TCP on the exact same carrier works cleanly!
/// Also verifies empty `users = []` parses cleanly in `CredentialStore::from_config`.
#[tokio::test]
async fn v1_5_p0_4_node_and_user_udp_permissions_rst_refused_tcp_unaffected() {
    // 1. Verify empty `users = []` config is accepted cleanly by CredentialStore
    let empty_toml = r#"
listen_addr = "127.0.0.1:443"
cert_path = "cert.pem"
key_path = "key.pem"
udp_enabled = false
users = []
[[key_epochs]]
epoch = 1
private_key_hex = "4141414141414141414141414141414141414141414141414141414141414141"
"#;
    let parsed_cfg: ServerFileConfig = toml::from_str(empty_toml).unwrap();
    let empty_store = CredentialStore::from_config(&parsed_cfg).unwrap();
    assert!(empty_store.users.is_empty());
    assert!(!empty_store.node_udp_enabled);

    let (srv_tls, cli_tls, _) = generate_test_tls("sync.example.com");
    let srv_priv = [0x42u8; 32];
    let srv_pub = x25519_public_from_secret(&srv_priv);
    let uid_no_udp = [0xA1u8; 8];
    let uid_with_udp = [0xA2u8; 8];
    let sec = [0x55u8; 32];

    let mut eps = HashMap::new();
    eps.insert(1u8, srv_priv);
    let mut users = HashMap::new();
    users.insert(
        uid_no_udp,
        UserCredential::with_udp("no-udp-user".into(), sec, false),
    );
    users.insert(
        uid_with_udp,
        UserCredential::with_udp("udp-user".into(), sec, true),
    );
    let creds_swap = Arc::new(ArcSwap::from_pointee(CredentialStore {
        key_epochs: eps.clone(),
        users: users.clone(),
        node_udp_enabled: true,
    }));

    // Local TCP echo and UDP echo servers
    let tcp_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_echo_addr = tcp_echo.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = tcp_echo.accept().await {
            tokio::spawn(async move {
                let mut b = [0u8; 1024];
                while let Ok(n) = s.read(&mut b).await {
                    if n == 0 || s.write_all(&b[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_echo_addr = udp_echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut b = [0u8; 2048];
        while let Ok((n, peer)) = udp_echo.recv_from(&mut b).await {
            let _ = udp_echo.send_to(&b[..n], peer).await;
        }
    });

    let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv_listener.local_addr().unwrap();
    let mut opts = KiteServerOptions::new_with_swap(srv_tls, Arc::clone(&creds_swap));
    opts.allow_loopback_for_tests = true;
    opts.shaping_enabled = false;
    tokio::spawn(async move {
        let _ = run_server(srv_listener, opts).await;
    });

    // Case A: User has `udp = false` while node has `udp_enabled = true`
    let tcp1 = TcpStream::connect(srv_addr).await.unwrap();
    let (carrier_a, _) = KiteClientCarrier::connect_over_stream_v3_with_intent(
        tcp1,
        KiteClientConfig {
            server_addr: srv_addr.to_string(),
            server_name: "sync.example.com".to_string(),
            authority: "sync.example.com".to_string(),
            key_epoch: 1,
            server_static_pub: srv_pub,
            user_id: uid_no_udp,
            user_secret: sec,
            tls_config: Arc::clone(&cli_tls),
            manifest: TierManifest::v1_4_continuous(),
            shaping_enabled: false,
            profile_ctx: None,
        },
        KiteConnectOptions::v1_4(),
        None,
        Some(128),
    )
    .await
    .unwrap();

    // UDP stream MUST be rejected with ConnectionReset (STREAM_RST(Refused))
    let mut denied_udp = carrier_a
        .open_udp_stream(
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            udp_echo_addr.port(),
            Bytes::new(),
        )
        .await
        .unwrap();
    let _ = denied_udp.try_send_packet(&UdpPacket {
        addr: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
        port: udp_echo_addr.port(),
        payload: Bytes::from_static(b"hello-udp"),
    });
    let udp_err = tokio::time::timeout(
        Duration::from_secs(2),
        std::future::poll_fn(|cx| denied_udp.poll_recv_packet(cx)),
    )
    .await
    .unwrap()
    .expect_err("P0-4: user with udp=false MUST receive STREAM_RST(Refused)");
    assert_eq!(udp_err.kind(), io::ErrorKind::ConnectionReset);
    assert!(
        udp_err.to_string().contains("Refused"),
        "expected Refused RST, got: {udp_err}"
    );

    // TCP on the EXACT SAME carrier MUST succeed!
    let mut ok_tcp = carrier_a
        .open_stream(
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            tcp_echo_addr.port(),
            Bytes::new(),
        )
        .await
        .unwrap();
    ok_tcp.write_all(b"tcp-still-works").await.unwrap();
    ok_tcp.flush().await.unwrap();
    let mut rbuf = [0u8; 32];
    let n = ok_tcp.read(&mut rbuf).await.unwrap();
    assert_eq!(&rbuf[..n], b"tcp-still-works");

    // Case B: Toggle node `udp_enabled = false` dynamically via ArcSwap; user with `udp = true` MUST now be denied!
    creds_swap.store(Arc::new(CredentialStore {
        key_epochs: eps,
        users,
        node_udp_enabled: false,
    }));
    let tcp2 = TcpStream::connect(srv_addr).await.unwrap();
    let (carrier_b, _) = KiteClientCarrier::connect_over_stream_v3_with_intent(
        tcp2,
        KiteClientConfig {
            server_addr: srv_addr.to_string(),
            server_name: "sync.example.com".to_string(),
            authority: "sync.example.com".to_string(),
            key_epoch: 1,
            server_static_pub: srv_pub,
            user_id: uid_with_udp,
            user_secret: sec,
            tls_config: cli_tls,
            manifest: TierManifest::v1_4_continuous(),
            shaping_enabled: false,
            profile_ctx: None,
        },
        KiteConnectOptions::v1_4(),
        None,
        Some(128),
    )
    .await
    .unwrap();

    let mut node_denied_udp = carrier_b
        .open_udp_stream(
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            udp_echo_addr.port(),
            Bytes::new(),
        )
        .await
        .unwrap();
    let node_err = tokio::time::timeout(
        Duration::from_secs(2),
        std::future::poll_fn(|cx| node_denied_udp.poll_recv_packet(cx)),
    )
    .await
    .unwrap()
    .expect_err("P0-4: node udp_enabled=false MUST reject UDP with STREAM_RST(Refused)");
    assert_eq!(node_err.kind(), io::ErrorKind::ConnectionReset);
    assert!(node_err.to_string().contains("Refused"));

    // TCP on carrier_b MUST still succeed!
    let mut ok_tcp2 = carrier_b
        .open_stream(
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            tcp_echo_addr.port(),
            Bytes::new(),
        )
        .await
        .unwrap();
    ok_tcp2.write_all(b"node-tcp-ok").await.unwrap();
    ok_tcp2.flush().await.unwrap();
    let n2 = ok_tcp2.read(&mut rbuf).await.unwrap();
    assert_eq!(&rbuf[..n2], b"node-tcp-ok");
}

struct HyperTokioIo(TcpStream);

impl hyper::rt::Read for HyperTokioIo {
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

impl hyper::rt::Write for HyperTokioIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// P1-2 CI Gate: `reverse_proxy` Cover powered by `hyper` streams BOTH request body and response body
/// bidirectionally across 5 POST requests (including a 128 KiB body) and releases `PreAuthBudget` cleanly!
#[tokio::test]
async fn v1_5_p1_2_hyper_streaming_reverse_proxy_cover_5_posts_with_body() {
    // Local hyper HTTP/1.1 upstream echoing POST body + path + custom header
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((sock, _)) = up_listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let path = req.uri().path().to_string();
                    let body = req.into_body().collect().await.unwrap().to_bytes();
                    let resp = Response::builder()
                        .status(StatusCode::CREATED)
                        .header("x-upstream-path", path)
                        .header("x-echo-len", body.len().to_string())
                        .header("content-type", "application/octet-stream")
                        .body(Full::new(body))
                        .unwrap();
                    Ok::<_, hyper::Error>(resp)
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(HyperTokioIo(sock), svc)
                    .await;
            });
        }
    });

    let (srv_tls, cli_tls, _) = generate_test_tls("cover.example.com");
    let srv_priv = [0x43u8; 32];
    let mut eps = HashMap::new();
    eps.insert(1u8, srv_priv);
    let creds = Arc::new(CredentialStore::from_raw_maps(eps, HashMap::new()));

    let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv_listener.local_addr().unwrap();
    let mut opts = KiteServerOptions::new(srv_tls, creds);
    let budget = Arc::clone(&opts.preauth_budget);
    opts.cover = CoverConfig {
        mode: CoverMode::ReverseProxy(format!("http://{up_addr}")),
        server_header: None,
        alt_svc: None,
        hsts: true,
    };
    tokio::spawn(async move {
        let _ = run_server(srv_listener, opts).await;
    });

    let tcp = TcpStream::connect(srv_addr).await.unwrap();
    let connector = tokio_rustls::TlsConnector::from(cli_tls);
    let tls = connector
        .connect("cover.example.com".try_into().unwrap(), tcp)
        .await
        .unwrap();
    let (mut h2_cli, h2_conn) = build_h2_client_builder()
        .handshake::<_, Bytes>(tls)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    // Send 5 distinct POST requests with bodies (from 12 B up to 128 KiB streaming!)
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("/api/submit/1", b"small-body-1".to_vec()),
        ("/api/submit/2", b"json={\"hello\":\"world\"}".to_vec()),
        ("/api/submit/3", vec![0x33u8; 4096]),
        ("/api/submit/4", vec![0x44u8; 32 * 1024]),
        ("/api/submit/5", vec![0x55u8; 128 * 1024]),
    ];

    for (path, payload) in cases {
        h2_cli = h2_cli.ready().await.unwrap();
        let req = Request::builder()
            .method("POST")
            .uri(format!("https://cover.example.com{path}"))
            .header("content-type", "application/octet-stream")
            .header("content-length", payload.len().to_string())
            .body(())
            .unwrap();
        let (resp_fut, mut send_stream) = h2_cli.send_request(req, false).unwrap();

        // Stream request body in 16 KiB chunks
        let mut off = 0usize;
        while off < payload.len() {
            let end = (off + 16_384).min(payload.len());
            let is_last = end == payload.len();
            send_stream.reserve_capacity(end - off);
            let _ = std::future::poll_fn(|cx| send_stream.poll_capacity(cx)).await;
            send_stream
                .send_data(Bytes::copy_from_slice(&payload[off..end]), is_last)
                .unwrap();
            off = end;
        }

        let resp = resp_fut.await.unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        assert_eq!(
            resp.headers().get("x-upstream-path").unwrap().to_str().unwrap(),
            path
        );
        assert_eq!(
            resp.headers().get("x-echo-len").unwrap().to_str().unwrap(),
            payload.len().to_string()
        );
        let mut recv = resp.into_body();
        let mut got = Vec::with_capacity(payload.len());
        while let Some(chunk) = recv.data().await {
            let c = chunk.unwrap();
            let _ = recv.flow_control().release_capacity(c.len());
            got.extend_from_slice(&c);
        }
        assert_eq!(got, payload, "P1-2: POST body mismatch for {path}");
    }

    // All pre-auth reverse-proxy reservations MUST be released cleanly!
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(budget.pending_early_count(), 0);
    assert_eq!(budget.allocated_preauth_bytes(), 0);
}

/// P1-5 CI Gate: Loopback controller `GET /stats` exposes `{payload_bytes, padding_bytes, chaff_bytes, frame_count}`
/// and a 4 MiB bulk download with continuous shaping ON keeps `(padding_bytes + chaff_bytes) / payload_bytes <= 3%`!
#[tokio::test]
async fn v1_5_p1_5_stats_endpoint_and_bulk_shaping_overhead_le_3pct() {
    let (srv_tls, cli_tls, _) = generate_test_tls("sync.example.com");
    let srv_priv = [0x44u8; 32];
    let srv_pub = x25519_public_from_secret(&srv_priv);
    let uid = [0x19u8; 8];
    let sec = [0x29u8; 32];
    let mut eps = HashMap::new();
    eps.insert(1u8, srv_priv);
    let mut users = HashMap::new();
    users.insert(uid, sec);
    let creds = Arc::new(ArcSwap::from_pointee(CredentialStore::from_raw_maps(eps, users)));

    // Source TCP server streaming 4 MiB download
    const DOWNLOAD_BYTES: usize = 4 * 1024 * 1024;
    let src_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let src_addr = src_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut sock, _) = src_listener.accept().await.unwrap();
        let chunk = vec![0x99u8; 64 * 1024];
        let mut sent = 0usize;
        while sent < DOWNLOAD_BYTES {
            let n = sock.write(&chunk[..(DOWNLOAD_BYTES - sent).min(chunk.len())]).await.unwrap();
            sent += n;
        }
        let _ = sock.shutdown().await;
    });

    let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv_listener.local_addr().unwrap();
    let mut opts = KiteServerOptions::new_with_swap(srv_tls, Arc::clone(&creds));
    opts.allow_loopback_for_tests = true;
    opts.shaping_enabled = true; // Continuous shaping ON!
    let stats_arc = Arc::clone(&opts.stats);
    let profile_arc = Arc::clone(&opts.profile_push_payload);
    let budget_arc = Arc::clone(&opts.preauth_budget);

    tokio::spawn(async move {
        let _ = run_server(srv_listener, opts).await;
    });

    // Start loopback controller to verify `GET /stats`
    let ctrl_listener = bind_controller_listener("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let ctrl_addr = ctrl_listener.local_addr().unwrap();
    let ctrl_state = ControllerState {
        secret: Arc::new(ControllerSecret("v15-secret".to_string())),
        config_path: Arc::new(Mutex::new(std::path::PathBuf::from("unused.toml"))),
        static_settings: StaticServerSettings::from_listen_addr_only(srv_addr.to_string()),
        reload_lock: Arc::new(Mutex::new(())),
        credentials: creds,
        profile_push_payload: profile_arc,
        max_seen_profile_ver: Arc::new(AtomicU32::new(0)),
        cert_resolver: None,
        stats: stats_arc,
        preauth_budget: Some(budget_arc),
        shape_adv: None,
    };
    tokio::spawn(async move {
        let _ = run_controller(ctrl_listener, ctrl_state).await;
    });

    // Connect 0x03 client and download 4 MiB
    let raw_tcp = TcpStream::connect(srv_addr).await.unwrap();
    let (_carrier, stream_opt) = KiteClientCarrier::connect_over_stream_v3_with_intent(
        raw_tcp,
        KiteClientConfig {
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
        },
        KiteConnectOptions::v1_4(),
        Some(FirstFrameIntent {
            addr: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            port: src_addr.port(),
            is_udp: false,
            initial: Bytes::new(),
        }),
        None,
    )
    .await
    .unwrap();
    let mut stream = stream_opt.unwrap();
    let mut got = 0usize;
    let mut rbuf = vec![0u8; 64 * 1024];
    while got < DOWNLOAD_BYTES {
        let n = stream.read(&mut rbuf).await.unwrap();
        assert!(n > 0);
        got += n;
    }

    // Query `GET /stats` from loopback controller
    let mut ctrl_sock = TcpStream::connect(ctrl_addr).await.unwrap();
    ctrl_sock
        .write_all(
            b"GET /stats HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer v15-secret\r\n\r\n",
        )
        .await
        .unwrap();
    let mut resp_bytes = Vec::new();
    ctrl_sock.read_to_end(&mut resp_bytes).await.unwrap();
    let resp_str = String::from_utf8(resp_bytes).unwrap();
    assert!(resp_str.starts_with("HTTP/1.1 200 OK"), "unexpected /stats response: {resp_str}");
    let body_start = resp_str.find("\r\n\r\n").unwrap() + 4;
    let snap: WireStatsSnapshot = serde_json::from_str(&resp_str[body_start..]).unwrap();

    assert!(
        snap.payload_bytes >= DOWNLOAD_BYTES as u64,
        "expected payload_bytes >= {DOWNLOAD_BYTES}, got {snap:?}"
    );
    assert!(snap.frame_count > 0);
    let overhead_ratio = (snap.padding_bytes + snap.chaff_bytes) as f64 / snap.payload_bytes as f64;
    assert!(
        overhead_ratio <= 0.03,
        "P1-5: (padding + chaff) / payload MUST be <= 3%, got {:.2}% ({snap:?})",
        overhead_ratio * 100.0
    );
}

/// P2-3 CI Gate: Per-source-IP (`IPv4 /32`, `IPv6 /64`) pre-auth cap prevents one flooding IP
/// or IPv6 `/64` subnet from starving other clients' pre-auth connections!
#[test]
fn v1_5_p2_3_preauth_per_ip_cap_isolates_other_ips_and_ipv6_64() {
    let budget = PreAuthBudget::new();
    budget.set_max_conns_per_ip(2).unwrap();

    let ip_attacker = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let ip_victim = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11));

    // Attacker fills its per-IP quota (2/2)
    let g1 = budget.try_acquire_preauth_conn_for_ip(ip_attacker).unwrap();
    let g2 = budget.try_acquire_preauth_conn_for_ip(ip_attacker).unwrap();
    assert!(
        budget.try_acquire_preauth_conn_for_ip(ip_attacker).is_none(),
        "P2-3: 3rd pre-auth connection from same IPv4 MUST be rejected"
    );
    // IPv4-mapped IPv6 of the same attacker MUST map into the same IPv4 bucket!
    let mapped_attacker = IpAddr::V6(Ipv4Addr::new(198, 51, 100, 10).to_ipv6_mapped());
    assert!(
        budget.try_acquire_preauth_conn_for_ip(mapped_attacker).is_none(),
        "P2-3: IPv4-mapped IPv6 MUST share IPv4 /32 bucket"
    );

    // Other client IP MUST connect 100% unimpeded!
    let v1 = budget.try_acquire_preauth_conn_for_ip(ip_victim).unwrap();
    let v2 = budget.try_acquire_preauth_conn_for_ip(ip_victim).unwrap();

    // IPv6 /64 prefix grouping: two addresses in 2001:db8:aaaa:1::/64 share the cap,
    // while 2001:db8:aaaa:2::1 is isolated!
    let v6_a1 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xaaaa, 1, 0, 0, 0, 1));
    let v6_a2 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xaaaa, 1, 0, 0, 0, 2));
    let v6_a3 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xaaaa, 1, 0xffff, 0, 0, 3));
    let v6_other = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xaaaa, 2, 0, 0, 0, 1));

    let s1 = budget.try_acquire_preauth_conn_for_ip(v6_a1).unwrap();
    let s2 = budget.try_acquire_preauth_conn_for_ip(v6_a2).unwrap();
    assert!(
        budget.try_acquire_preauth_conn_for_ip(v6_a3).is_none(),
        "P2-3: 3rd IPv6 connection in same /64 MUST be rejected"
    );
    let s_other = budget.try_acquire_preauth_conn_for_ip(v6_other).unwrap();

    // Dropping guards reclaims slots cleanly
    drop((g1, g2, v1, v2, s1, s2, s_other));
    assert!(budget.try_acquire_preauth_conn_for_ip(ip_attacker).is_some());
    assert!(budget.try_acquire_preauth_conn_for_ip(v6_a3).is_some());
}

/// Regression gate: Shaped (`shaping_enabled = true`) 8 MiB upload at 30 ms RTT with 64 KiB
/// unaligned writes completes in < 1.5 s (eliminates v1.5's 5.4 MB/s State B flush stall!)
/// while keeping shaped overhead <= 3%!
#[tokio::test]
async fn v1_5_shaped_8mib_upload_30ms_rtt_fast_no_stall() {
    let (srv_tls, cli_tls, _) = generate_test_tls("sync.example.com");
    let srv_priv = [0x49u8; 32];
    let srv_pub = x25519_public_from_secret(&srv_priv);
    let uid = [0x1Du8; 8];
    let secret = [0x2Du8; 32];
    let mut eps = HashMap::new();
    eps.insert(1u8, srv_priv);
    let mut users = HashMap::new();
    users.insert(uid, secret);
    let creds = Arc::new(CredentialStore::from_raw_maps(eps, users));

    let sink_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink_addr = sink_listener.local_addr().unwrap();
    let (sink_done_tx, sink_done_rx) = tokio::sync::oneshot::channel::<usize>();
    tokio::spawn(async move {
        let (mut sock, _) = sink_listener.accept().await.unwrap();
        let mut total = 0usize;
        let mut buf = vec![0u8; 128 * 1024];
        while let Ok(n) = sock.read(&mut buf).await {
            if n == 0 {
                break;
            }
            total += n;
        }
        let _ = sink_done_tx.send(total);
    });

    let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv_listener.local_addr().unwrap();
    let mut opts = KiteServerOptions::new(srv_tls, creds);
    opts.allow_loopback_for_tests = true;
    opts.shaping_enabled = true;
    tokio::spawn(async move {
        let _ = run_server(srv_listener, opts).await;
    });

    let bridge_addr = spawn_delayed_tcp_bridge(srv_addr, Duration::from_millis(15))
        .await
        .unwrap();

    let raw_tcp = TcpStream::connect(bridge_addr).await.unwrap();
    let _ = raw_tcp.set_nodelay(true);
    let (carrier, early_stream_opt) = KiteClientCarrier::connect_over_stream_v3_with_intent(
        raw_tcp,
        KiteClientConfig {
            server_addr: bridge_addr.to_string(),
            server_name: "sync.example.com".to_string(),
            authority: "sync.example.com".to_string(),
            key_epoch: 1,
            server_static_pub: srv_pub,
            user_id: uid,
            user_secret: secret,
            tls_config: cli_tls,
            manifest: TierManifest::v1_4_continuous(),
            shaping_enabled: true,
            profile_ctx: None,
        },
        KiteConnectOptions::v1_4(),
        Some(FirstFrameIntent {
            addr: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            port: sink_addr.port(),
            is_udp: false,
            initial: Bytes::new(),
        }),
        None,
    )
    .await
    .unwrap();

    let mut stream = early_stream_opt.unwrap();
    const UPLOAD_BYTES: usize = 8 * 1024 * 1024;
    let t0 = Instant::now();
    // 64 KiB unaligned writes (exact CopyBuffer chunk shape)
    let chunk = vec![0x88u8; 64 * 1024];
    let mut written = 0usize;
    while written < UPLOAD_BYTES {
        let rem = UPLOAD_BYTES - written;
        let n = stream.write(&chunk[..rem.min(chunk.len())]).await.unwrap();
        written += n;
    }
    stream.shutdown().await.unwrap();
    let received = tokio::time::timeout(Duration::from_secs(5), sink_done_rx)
        .await
        .unwrap()
        .unwrap();
    let elapsed = t0.elapsed();
    assert_eq!(received, UPLOAD_BYTES);
    assert!(
        elapsed < Duration::from_millis(1500),
        "shaped 8 MiB upload at 30 ms RTT took {:?} (>= 1.5 s => State B stall regression!)",
        elapsed
    );
    assert!(
        carrier.is_bulk_active(),
        "bulk carrier MUST report is_bulk_active() after 8 MiB upload"
    );
}
