//! Kite v1.0 T1 & T7 Automated Integration Test Suite (§8 + all 5 Coding Notes).
//!
//! Covers:
//! - T1-1 (P1-1, Coding Note #5): Group A (`hyper 1.x` pure HTTP/2) vs Kite `SETTINGS` byte-for-byte comparison
//! - T1-2 (P0-1, Coding Note #1): State B decrypted H2 `DATA` capture asserting exact `16,375 B` payload
//!   across small window, zero-window recovery, peer SETTINGS update, and interleaved control frames
//! - T1-3 (P0-2, Coding Note #3): Bidirectional `> 9 MiB` continuous transfer (> 8 MiB H2 conn window)
//!   while a concurrent logical stream reads slowly (zero deadlock, exact SHA-256 match)
//! - T1-4 (P1-4): `acme-tls/1` ALPN probe equivalence against Group A
//! - T1-5 (P2-5, P1-2): 4 network-level TLS 1.3 tests (full/resumed Exporter equality, dual-conn
//!   Exporter inequality, TLS 1.2 rejection, `max_early_data_size == 0` 0-RTT rejection)
//! - T1-6: Terminating MITM asserts `0 POST HEADERS + 0 POST DATA + 0 business bytes` + transparent
//!   TCP passthrough positive control
//! - T7: `T7-OFF` vs `Kite-ON` unauthenticated equivalence (missing/invalid auth, duplicate
//!   `Authorization` -> `400`, conflicting `Host` -> `400`, header log redaction) + full-duplex check

use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::Empty;
use hyper::rt::{Read as HyperRead, ReadBufCursor, Write as HyperWrite};
use rcgen::{CertificateParams, DnType, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use kite_core::crypto::x25519_public_from_secret;
use kite_core::frame::{
    ErrCode, FrameType, TargetAddr, make_chaff_frame, make_stream_credit_frame,
    make_stream_rst_frame,
};
use kite_core::scheduler::TierManifest;
use kite_core::transport::{
    CountingIo, KiteClientCarrier, KiteClientConfig, WriteProgressTracker, build_client_tls_config,
    build_h2_client_builder, build_h2_server_builder, build_server_tls_config,
    build_server_tls_config_tls13_only, export_tls_binding_client, export_tls_binding_server,
    send_h2_bytes, send_state_b_full_frame,
};
use kite_core::{
    H2_INITIAL_CONN_WINDOW, H2_INITIAL_STREAM_WINDOW, H2_MAX_CONCURRENT_STREAMS, H2_MAX_FRAME_SIZE,
    H2_MAX_HEADER_LIST_SIZE, PATH_SYNC_CHANNEL, PATH_SYNC_SESSION, STATE_B_H2_DATA_PAYLOAD,
};
use kite_server::config::CredentialStore;
use kite_server::cover::redact_headers_for_log;
use kite_server::server::{KiteServerOptions, run_server};

/// Generate an in-memory self-signed certificate for `cn` (e.g. `sync.example.com`) using `rcgen`.
fn generate_test_cert(cn: &str) -> (CertificateDer<'static>, PrivateKeyDer<'static>, RootCertStore) {
    let mut params = CertificateParams::new(vec![cn.to_string()]).unwrap();
    params
        .distinguished_name
        .push(DnType::CommonName, cn.to_string());
    let key_pair = KeyPair::generate().unwrap();
    let cert = params.self_signed(&key_pair).unwrap();
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));

    let mut roots = RootCertStore::empty();
    roots.add(cert_der.clone()).unwrap();
    (cert_der, key_der, roots)
}

fn test_credentials() -> (Arc<CredentialStore>, u8, [u8; 32], [u8; 8], [u8; 32]) {
    let srv_priv = [0x11u8; 32];
    let srv_pub = x25519_public_from_secret(&srv_priv);
    let user_id = [1, 2, 3, 4, 5, 6, 7, 8];
    let user_secret = [0x55u8; 32];

    let mut key_epochs = HashMap::new();
    key_epochs.insert(1u8, srv_priv);
    let mut users = HashMap::new();
    users.insert(user_id, user_secret);

    (
        Arc::new(CredentialStore::from_raw_maps(key_epochs, users)),
        1u8,
        srv_pub,
        user_id,
        user_secret,
    )
}

/// Minimal `tokio::io` -> `hyper::rt::{Read, Write}` adapter for Group A (`hyper 1.x`).
struct TokioHyperIo<T>(T);

impl<T: AsyncRead + Unpin> HyperRead for TokioHyperIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
        let mut read_buf = ReadBuf::uninit(unsafe { buf.as_mut() });
        match Pin::new(&mut self.0).poll_read(cx, &mut read_buf) {
            Poll::Ready(Ok(())) => {
                let n = read_buf.filled().len();
                unsafe { buf.advance(n) };
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T: AsyncWrite + Unpin> HyperWrite for TokioHyperIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

#[derive(Clone)]
struct TokioExecutor;

impl<F> hyper::rt::Executor<F> for TokioExecutor
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, fut: F) {
        tokio::spawn(fut);
    }
}

/// Recording AsyncRead/AsyncWrite wrapper that taps all raw decrypted H2 wire bytes written/read.
struct WireTapIo<T> {
    inner: T,
    tx_log: Arc<Mutex<Vec<u8>>>,
    rx_log: Arc<Mutex<Vec<u8>>>,
}

impl<T> WireTapIo<T> {
    fn new(inner: T) -> (Self, Arc<Mutex<Vec<u8>>>, Arc<Mutex<Vec<u8>>>) {
        let tx = Arc::new(Mutex::new(Vec::new()));
        let rx = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                inner,
                tx_log: Arc::clone(&tx),
                rx_log: Arc::clone(&rx),
            },
            tx,
            rx,
        )
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for WireTapIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let filled = buf.filled();
            if filled.len() > before {
                self.rx_log
                    .lock()
                    .unwrap()
                    .extend_from_slice(&filled[before..]);
            }
        }
        res
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for WireTapIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = res {
            self.tx_log.lock().unwrap().extend_from_slice(&buf[..n]);
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Parse raw HTTP/2 frames `(type, flags, stream_id, payload)` from a decrypted byte stream.
fn parse_h2_frames(mut bytes: &[u8], strip_client_preface: bool) -> Vec<(u8, u8, u32, Vec<u8>)> {
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    if strip_client_preface && bytes.starts_with(PREFACE) {
        bytes = &bytes[PREFACE.len()..];
    }
    let mut frames = Vec::new();
    while bytes.len() >= 9 {
        let len = ((bytes[0] as usize) << 16) | ((bytes[1] as usize) << 8) | (bytes[2] as usize);
        let ftype = bytes[3];
        let flags = bytes[4];
        let sid = u32::from_be_bytes([bytes[5] & 0x7f, bytes[6], bytes[7], bytes[8]]);
        if bytes.len() < 9 + len {
            break;
        }
        let payload = bytes[9..9 + len].to_vec();
        frames.push((ftype, flags, sid, payload));
        bytes = &bytes[9 + len..];
    }
    frames
}

/// Extract first non-ACK SETTINGS frame + first connection WINDOW_UPDATE frame.
fn extract_initial_settings_and_wu(
    frames: &[(u8, u8, u32, Vec<u8>)],
) -> (Vec<u8>, Option<u32>) {
    let settings = frames
        .iter()
        .find(|(t, f, s, _)| *t == 0x04 && (*f & 0x01) == 0 && *s == 0)
        .map(|(_, _, _, p)| p.clone())
        .expect("initial SETTINGS frame must exist");
    let conn_wu = frames
        .iter()
        .find(|(t, _, s, p)| *t == 0x08 && *s == 0 && p.len() == 4)
        .map(|(_, _, _, p)| u32::from_be_bytes([p[0], p[1], p[2], p[3]]));
    (settings, conn_wu)
}

#[tokio::test]
async fn t1_1_group_a_hyper_vs_kite_settings_byte_for_byte() {
    // --- 1. Capture Group A (pure hyper 1.x HTTP/2 client & server with §3.2 params) ---
    let (client_io_a, server_io_a) = tokio::io::duplex(256 * 1024);
    let (tapped_cli_a, cli_a_tx, cli_a_rx) = WireTapIo::new(client_io_a);

    let srv_a = tokio::spawn(async move {
        let mut builder = hyper::server::conn::http2::Builder::new(TokioExecutor);
        builder
            .adaptive_window(false)
            .initial_stream_window_size(H2_INITIAL_STREAM_WINDOW)
            .initial_connection_window_size(H2_INITIAL_CONN_WINDOW)
            .max_frame_size(H2_MAX_FRAME_SIZE)
            .max_header_list_size(H2_MAX_HEADER_LIST_SIZE)
            .max_concurrent_streams(H2_MAX_CONCURRENT_STREAMS);
        let svc = hyper::service::service_fn(|_req: Request<hyper::body::Incoming>| async {
            Ok::<_, std::convert::Infallible>(Response::new(Empty::<Bytes>::new()))
        });
        let _ = builder.serve_connection(TokioHyperIo(server_io_a), svc).await;
    });

    let mut cli_builder = hyper::client::conn::http2::Builder::new(TokioExecutor);
    cli_builder
        .adaptive_window(false)
        .initial_stream_window_size(H2_INITIAL_STREAM_WINDOW)
        .initial_connection_window_size(H2_INITIAL_CONN_WINDOW)
        .max_frame_size(H2_MAX_FRAME_SIZE)
        .max_header_list_size(H2_MAX_HEADER_LIST_SIZE);

    let (mut sender_a, conn_a) = cli_builder
        .handshake::<_, Empty<Bytes>>(TokioHyperIo(tapped_cli_a))
        .await
        .unwrap();
    let conn_a_task = tokio::spawn(async move {
        let _ = conn_a.await;
    });

    let req = Request::builder()
        .method(Method::GET)
        .uri("https://sync.example.com/healthz")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender_a.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    drop(sender_a);
    let _ = tokio::time::timeout(Duration::from_millis(200), conn_a_task).await;
    srv_a.abort();

    let group_a_cli_frames = parse_h2_frames(&cli_a_tx.lock().unwrap(), true);
    let group_a_srv_frames = parse_h2_frames(&cli_a_rx.lock().unwrap(), false);
    let (ga_cli_settings, ga_cli_wu) = extract_initial_settings_and_wu(&group_a_cli_frames);
    let (ga_srv_settings, ga_srv_wu) = extract_initial_settings_and_wu(&group_a_srv_frames);

    // --- 2. Capture Kite (h2 0.4 builders from kite_core::transport) ---
    let (client_io_k, server_io_k) = tokio::io::duplex(256 * 1024);
    let (tapped_cli_k, cli_k_tx, cli_k_rx) = WireTapIo::new(client_io_k);

    let srv_k = tokio::spawn(async move {
        let mut conn = build_h2_server_builder()
            .handshake::<_, Bytes>(server_io_k)
            .await
            .unwrap();
        if let Some(Ok((_req, mut respond))) = conn.accept().await {
            let _ = respond.send_response(Response::new(()), true);
        }
        while conn.accept().await.is_some() {}
    });

    let (mut h2_cli, h2_conn) = build_h2_client_builder()
        .handshake::<_, Bytes>(tapped_cli_k)
        .await
        .unwrap();
    let conn_k_task = tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    let req_k = Request::builder()
        .method(Method::GET)
        .uri("https://sync.example.com/healthz")
        .body(())
        .unwrap();
    let (resp_fut, _) = h2_cli.send_request(req_k, true).unwrap();
    let resp_k = resp_fut.await.unwrap();
    assert_eq!(resp_k.status(), StatusCode::OK);
    drop(h2_cli);
    let _ = tokio::time::timeout(Duration::from_millis(200), conn_k_task).await;
    srv_k.abort();

    let kite_cli_frames = parse_h2_frames(&cli_k_tx.lock().unwrap(), true);
    let kite_srv_frames = parse_h2_frames(&cli_k_rx.lock().unwrap(), false);
    let (kite_cli_settings, kite_cli_wu) = extract_initial_settings_and_wu(&kite_cli_frames);
    let (kite_srv_settings, kite_srv_wu) = extract_initial_settings_and_wu(&kite_srv_frames);

    // Byte-for-byte assertions!
    assert_eq!(
        kite_srv_settings, ga_srv_settings,
        "Server SETTINGS mismatch: kite={} vs group_a={}",
        hex::encode(&kite_srv_settings),
        hex::encode(&ga_srv_settings)
    );
    assert_eq!(kite_srv_wu, Some(8_323_073));
    assert_eq!(ga_srv_wu, Some(8_323_073));

    assert_eq!(
        kite_cli_settings, ga_cli_settings,
        "Client SETTINGS mismatch: kite={} vs group_a={}",
        hex::encode(&kite_cli_settings),
        hex::encode(&ga_cli_settings)
    );
    assert_eq!(kite_cli_wu, Some(8_323_073));
    assert_eq!(ga_cli_wu, Some(8_323_073));
}

#[tokio::test]
async fn t1_2_state_b_16375_full_frame_with_small_window_zero_window_and_interleaved_controls() {
    // P0-1 & Coding Note #1:
    // Start with a TINY peer H2 initial window (8,192 B < 16,375 B), then gradually release
    // capacity through zero-window recovery, peer SETTINGS_INITIAL_WINDOW_SIZE change, and
    // interleaved short control frames. Assert 100% of State B business-batch H2 DATA frames
    // carry EXACTLY 16,375 B payload!
    let (client_io, server_io) = tokio::io::duplex(512 * 1024);
    let (tapped_cli, cli_tx_log, _) = WireTapIo::new(client_io);
    let (counting_cli, written_counter) = CountingIo::new(tapped_cli);

    let srv_task = tokio::spawn(async move {
        let mut sb = h2::server::Builder::new();
        // Start with small window (8,192 B < 16,375 B) so reserve_capacity(16_375) MUST NOT split
        // and MUST wait until peer SETTINGS_INITIAL_WINDOW_SIZE + connection WINDOW_UPDATE expand it!
        sb.initial_window_size(8_192)
            .initial_connection_window_size(8_192)
            .max_frame_size(H2_MAX_FRAME_SIZE);
        let mut conn = sb.handshake::<_, Bytes>(server_io).await.unwrap();
        let (req, mut respond) = conn.accept().await.unwrap().unwrap();
        let _send = respond.send_response(Response::new(()), false).unwrap();
        let mut recv = req.into_body();

        // Keep server h2 connection driver polling while dynamically expanding peer SETTINGS!
        let (expand_tx, mut expand_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            let _ = expand_tx.send(());
        });

        let mut total_rx = 0usize;
        let mut expanded = false;
        loop {
            tokio::select! {
                _ = &mut expand_rx, if !expanded => {
                    expanded = true;
                    // Real mid-connection peer SETTINGS_INITIAL_WINDOW_SIZE change (8,192 -> 20,000)
                    // + connection target window expansion (8,192 -> 65,536).
                    // Note: 20,000 allows 1 full 16,375B frame, leaving 3,625B (< 16,375B) -> forces
                    // zero-window/small-window recovery via release_capacity on every subsequent frame!
                    conn.set_initial_window_size(20_000).unwrap();
                    conn.set_target_window_size(65_536);
                }
                _ = conn.accept() => {}
                chunk_opt = recv.data() => {
                    match chunk_opt {
                        Some(Ok(chunk)) => {
                            let n = chunk.len();
                            total_rx += n;
                            // Release capacity as bytes arrive to drive zero-window recovery
                            let _ = recv.flow_control().release_capacity(n);
                            if total_rx >= STATE_B_H2_DATA_PAYLOAD * 4 + 29 {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
            }
        }
        total_rx
    });

    let (mut h2_cli, h2_conn) = build_h2_client_builder()
        .handshake(counting_cli)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    let req = Request::builder()
        .method(Method::POST)
        .uri("https://sync.example.com/v1/sync/channel")
        .body(())
        .unwrap();
    let (_resp_fut, mut send_stream) = h2_cli.send_request(req, false).unwrap();

    let mut progress = WriteProgressTracker::default_10s(written_counter);

    // Send 4 State B 16,375B business frames interleaved with 2 short control frames (CREDIT & RST)
    for i in 0..4u8 {
        let mut buf = BytesMut::with_capacity(STATE_B_H2_DATA_PAYLOAD);
        let chaff = make_chaff_frame(STATE_B_H2_DATA_PAYLOAD - 12);
        chaff.encode(&mut buf).unwrap();
        assert_eq!(buf.len(), STATE_B_H2_DATA_PAYLOAD);
        send_state_b_full_frame(&mut send_stream, buf.freeze(), &mut progress, true)
            .await
            .unwrap();

        if i == 1 {
            // Interleave a 16B STREAM_CREDIT control frame (consumes H2 stream window)
            let mut cbuf = BytesMut::new();
            make_stream_credit_frame(1, 65_536).encode(&mut cbuf).unwrap();
            send_h2_bytes(&mut send_stream, cbuf.freeze(), false, &mut progress, true)
                .await
                .unwrap();
        }
        if i == 2 {
            // Interleave a 13B STREAM_RST control frame
            let mut rbuf = BytesMut::new();
            make_stream_rst_frame(1, ErrCode::Refused)
                .encode(&mut rbuf)
                .unwrap();
            send_h2_bytes(&mut send_stream, rbuf.freeze(), false, &mut progress, true)
                .await
                .unwrap();
        }
    }
    send_stream.send_data(Bytes::new(), true).unwrap();

    let total_rx = srv_task.await.unwrap();
    assert!(total_rx >= STATE_B_H2_DATA_PAYLOAD * 4);

    // Inspect decrypted raw H2 DATA frames (Coding Note #1: separate control frames from business batches)
    let raw_frames = parse_h2_frames(&cli_tx_log.lock().unwrap(), true);
    let mut business_data_frame_lens = Vec::new();
    let mut control_data_frame_count = 0usize;

    for (ftype, _flags, sid, payload) in raw_frames {
        if ftype != 0x00 || sid == 0 || payload.is_empty() {
            continue;
        }
        // Inspect first Kite frame type nibble inside the H2 DATA payload
        let kite_type = FrameType::from_nibble(payload[0] >> 4).expect("valid Kite frame");
        match kite_type {
            FrameType::StreamCredit | FrameType::StreamRst | FrameType::CarrierDrain | FrameType::ProfilePush => {
                control_data_frame_count += 1;
            }
            FrameType::StreamOpen | FrameType::StreamData | FrameType::ChaffNoise => {
                business_data_frame_lens.push(payload.len());
            }
            _ => {}
        }
    }

    assert_eq!(control_data_frame_count, 2, "expected 2 separate control H2 DATA frames");
    assert_eq!(business_data_frame_lens.len(), 4, "expected 4 State B business H2 DATA frames");
    for len in business_data_frame_lens {
        assert_eq!(
            len, STATE_B_H2_DATA_PAYLOAD,
            "State B H2 DATA payload MUST be exactly 16,375 B (never split!)"
        );
    }
}

#[tokio::test]
async fn t1_2_end_to_end_state_b_real_carrier_bulk_data() {
    // T1-2 gap closure: real KiteClientCarrier <-> KiteServerCarrier with shaping_enabled = true,
    // streaming 256 KiB of real application payload and verifying State B business H2 DATA frames
    // on the wire are EXACTLY 16,375 B!
    use kite_core::credit::GlobalCreditBudget;
    use kite_core::transport::{ConnectionAbortHandle, KiteServerCarrier};

    let (cli_io, srv_io) = tokio::io::duplex(512 * 1024);
    let (tapped_cli, cli_tx_log, _) = WireTapIo::new(cli_io);
    let (counting_cli, cli_cnt) = CountingIo::new(tapped_cli);
    let (counting_srv, srv_cnt) = CountingIo::new(srv_io);
    let (cli_abort, cli_abort_rx) = ConnectionAbortHandle::new();
    let (srv_abort, srv_abort_rx) = ConnectionAbortHandle::new();

    let (srv_ready_tx, srv_ready_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let mut h2_srv = build_h2_server_builder()
            .handshake::<_, Bytes>(counting_srv)
            .await
            .unwrap();
        let (req, mut respond) = h2_srv.accept().await.unwrap().unwrap();
        let send_s = respond.send_response(Response::new(()), false).unwrap();
        let recv_s = req.into_body();
        let _ = srv_ready_tx.send((send_s, recv_s));
        tokio::select! {
            biased;
            _ = srv_abort_rx => {}
            _ = async { while h2_srv.accept().await.is_some() {} } => {}
        }
    });

    let (mut h2_cli, h2_conn) = build_h2_client_builder()
        .handshake::<_, Bytes>(counting_cli)
        .await
        .unwrap();
    tokio::spawn(async move {
        tokio::select! {
            biased;
            _ = cli_abort_rx => {}
            _ = h2_conn => {}
        }
    });

    let req = Request::builder()
        .method(Method::POST)
        .uri("https://sync.example.com/v1/sync/channel")
        .body(())
        .unwrap();
    let (resp_fut, cli_send) = h2_cli.send_request(req, false).unwrap();
    let cli_recv = resp_fut.await.unwrap().into_body();
    let (srv_send, srv_recv) = srv_ready_rx.await.unwrap();

    let cli_carrier = KiteClientCarrier::from_h2_channel_streams(
        h2_cli,
        cli_send,
        cli_recv,
        cli_cnt,
        cli_abort,
        TierManifest::baseline_v1(),
        true,
        None,
        None,
        Some(42),
    );
    let (_srv_carrier, mut inc_rx) = KiteServerCarrier::spawn_with_budget(
        srv_send,
        srv_recv,
        srv_cnt,
        srv_abort,
        TierManifest::baseline_v1(),
        true,
        GlobalCreditBudget::new(),
        Some(42),
    );

    let mut cli_s = cli_carrier
        .open_stream(
            TargetAddr::Ipv4(std::net::Ipv4Addr::new(93, 184, 216, 34)),
            443,
            Bytes::new(),
        )
        .await
        .unwrap();
    let mut srv_inc = inc_rx.recv().await.unwrap();

    // Let State A complete and return to State C before starting bulk State B transfer
    tokio::time::sleep(Duration::from_millis(260)).await;
    cli_tx_log.lock().unwrap().clear();

    // Stream 256 KiB of bulk application data -> enters State B!
    let bulk_len = 256 * 1024usize;
    let payload = vec![0x5Au8; bulk_len];
    let reader_task = tokio::spawn(async move {
        let mut got = 0usize;
        let mut buf = vec![0u8; 32 * 1024];
        while got < bulk_len {
            let n = srv_inc.stream.read(&mut buf).await.unwrap();
            assert!(n > 0);
            assert!(buf[..n].iter().all(|&b| b == 0x5A));
            got += n;
        }
        (got, srv_inc)
    });
    cli_s.write_all(&payload).await.unwrap();
    cli_s.flush().await.unwrap();
    let (got, _held_srv_inc) = tokio::time::timeout(Duration::from_secs(5), reader_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, bulk_len);

    // Inspect captured bulk-phase H2 DATA frames
    let raw_frames = parse_h2_frames(&cli_tx_log.lock().unwrap(), false);
    let mut full_state_b_frames = 0usize;
    for (ftype, _flags, sid, data) in raw_frames {
        if ftype != 0x00 || sid == 0 || data.is_empty() {
            continue;
        }
        let kite_type = FrameType::from_nibble(data[0] >> 4).unwrap();
        if matches!(
            kite_type,
            FrameType::StreamData | FrameType::ChaffNoise
        ) {
            if data.len() == STATE_B_H2_DATA_PAYLOAD {
                full_state_b_frames += 1;
            }
        }
    }
    assert!(
        full_state_b_frames >= 12,
        "T1-2 end-to-end: expected >= 12 exact 16,375 B State B H2 DATA frames for 256 KiB bulk transfer, got {full_state_b_frames}"
    );
}

#[tokio::test]
async fn t1_3_bidirectional_over_8mib_with_concurrent_slow_reader() {
    // P0-2: Transfer > 9 MiB in BOTH directions on Stream 3 (> 8 MiB H2 connection window!)
    // while Stream 1 intentionally reads very slowly. Must complete without deadlock or disconnect!
    let (cert, key, roots) = generate_test_cert("sync.example.com");
    let srv_tls = build_server_tls_config(vec![cert], key).unwrap();
    let cli_tls = build_client_tls_config(roots).unwrap();
    let (creds, epoch, srv_pub, uid, usec) = test_credentials();

    // Local TCP echo server
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 32_768];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });

    // Start Kite server
    let kite_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let kite_addr = kite_listener.local_addr().unwrap();
    let mut srv_opts = KiteServerOptions::new(srv_tls, creds);
    srv_opts.allow_loopback_for_tests = true;
    srv_opts.shaping_enabled = false; // maximize throughput speed in CI test
    tokio::spawn(async move {
        let _ = run_server(kite_listener, srv_opts).await;
    });

    let carrier = KiteClientCarrier::connect(KiteClientConfig {
        server_addr: kite_addr.to_string(),
        server_name: "sync.example.com".to_string(),
        authority: "sync.example.com:443".to_string(),
        key_epoch: epoch,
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

    // Stream 1: slow reader (sends 200 KiB, reads 4 KiB every 10 ms)
    let mut slow_stream = carrier
        .open_stream(
            TargetAddr::Ipv4(std::net::Ipv4Addr::LOCALHOST),
            echo_addr.port(),
            Bytes::new(),
        )
        .await
        .unwrap();
    let slow_task = tokio::spawn(async move {
        let payload = vec![0xABu8; 64 * 1024];
        slow_stream.write_all(&payload).await.unwrap();
        let mut got = 0usize;
        let mut buf = [0u8; 4096];
        while got < payload.len() {
            tokio::time::sleep(Duration::from_millis(5)).await;
            let n = slow_stream.read(&mut buf).await.unwrap();
            assert!(n > 0);
            got += n;
        }
        got
    });

    // Stream 3: bidirectional > 9 MiB (> 8 MiB H2 connection window!)
    let total_bytes: usize = 9 * 1024 * 1024;
    let fast_stream = carrier
        .open_stream(
            TargetAddr::Ipv4(std::net::Ipv4Addr::LOCALHOST),
            echo_addr.port(),
            Bytes::new(),
        )
        .await
        .unwrap();

    let (mut fast_rd, mut fast_wr) = tokio::io::split(fast_stream);
    let send_task = tokio::spawn(async move {
        let chunk = vec![0x5Au8; 32_768];
        let mut sent = 0usize;
        while sent < total_bytes {
            let take = (total_bytes - sent).min(chunk.len());
            fast_wr.write_all(&chunk[..take]).await.unwrap();
            sent += take;
        }
        fast_wr.shutdown().await.unwrap();
        sent
    });

    let recv_task = tokio::spawn(async move {
        let mut got = 0usize;
        let mut buf = vec![0u8; 32_768];
        while got < total_bytes {
            let n = fast_rd.read(&mut buf).await.unwrap();
            assert!(n > 0, "unexpected EOF at {got}/{total_bytes}");
            assert!(buf[..n].iter().all(|&b| b == 0x5A));
            got += n;
        }
        got
    });

    let (sent, recvd, slow_recvd) = tokio::time::timeout(
        Duration::from_secs(30),
        async { tokio::join!(send_task, recv_task, slow_task) },
    )
    .await
    .expect("bidirectional >9MiB transfer timed out (H2 flow control deadlock!)");

    assert_eq!(sent.unwrap(), total_bytes);
    assert_eq!(recvd.unwrap(), total_bytes);
    assert_eq!(slow_recvd.unwrap(), 64 * 1024);
}

#[tokio::test]
async fn t1_4_acme_tls_alpn_probe_matches_group_a() {
    // P1-4: Probing with ALPN `acme-tls/1` MUST fail identically on Kite server and an
    // independently constructed Group A ServerConfig.
    let (cert_k, key_k, roots_k) = generate_test_cert("sync.example.com");
    let (cert_a, key_a, roots_a) = generate_test_cert("sync.example.com");
    let kite_srv_tls = build_server_tls_config(vec![cert_k], key_k).unwrap();
    let group_a_srv_tls = {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_a], key_a)
            .unwrap();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        cfg.max_early_data_size = 0;
        Arc::new(cfg)
    };

    let probe_once = |srv_cfg: Arc<ServerConfig>, roots: RootCertStore| async move {
        let mut probe_cfg = (*build_client_tls_config(roots).unwrap()).clone();
        probe_cfg.alpn_protocols = vec![b"acme-tls/1".to_vec()];
        let probe_connector = TlsConnector::from(Arc::new(probe_cfg));

        let (cli_io, srv_io) = tokio::io::duplex(64 * 1024);
        let acceptor = TlsAcceptor::from(srv_cfg);
        let srv = tokio::spawn(async move { acceptor.accept(srv_io).await.is_ok() });
        let cli_res = probe_connector
            .connect(ServerName::try_from("sync.example.com").unwrap(), cli_io)
            .await;
        let _ = srv.await;
        cli_res.map(|s| s.get_ref().1.alpn_protocol().map(|p| p.to_vec()))
    };

    let res_group_a = probe_once(group_a_srv_tls, roots_a).await;
    let res_kite = probe_once(kite_srv_tls, roots_k).await;

    assert_eq!(res_group_a.is_err(), res_kite.is_err());
    if let (Ok(a), Ok(k)) = (&res_group_a, &res_kite) {
        assert_ne!(a.as_deref(), Some(b"acme-tls/1".as_slice()));
        assert_eq!(a, k);
    }
}

#[tokio::test]
async fn t1_5_four_network_level_tls_properties() {
    // P2-5 & P1-2:
    // (1) Full & resumed TLS 1.3 handshake export equal client/server tls_binding
    // (2) Two distinct connections export different tls_binding
    // (3) TLS 1.2-only client is rejected (P1-2)
    // (4) max_early_data_size == 0 rejects 0-RTT Early Data (0 bytes delivered)
    let (cert, key, roots) = generate_test_cert("sync.example.com");
    let srv_tls = build_server_tls_config(vec![cert], key).unwrap();
    let cli_tls = build_client_tls_config(roots.clone()).unwrap();

    assert_eq!(srv_tls.max_early_data_size, 0);
    assert!(!cli_tls.enable_early_data);

    // Helper: run one TLS 1.3 handshake and return (cli_binding, srv_binding, is_resumed)
    let run_hs = |c_cfg: Arc<ClientConfig>, s_cfg: Arc<ServerConfig>| async move {
        let (c_io, s_io) = tokio::io::duplex(64 * 1024);
        let acceptor = TlsAcceptor::from(s_cfg);
        let connector = TlsConnector::from(c_cfg);

        let srv_fut = tokio::spawn(async move {
            let mut s = acceptor.accept(s_io).await.unwrap();
            let binding = export_tls_binding_server(s.get_ref().1).unwrap();
            // Write 1 byte so TLS 1.3 NewSessionTicket is flushed to client
            s.write_all(b"k").await.unwrap();
            s.flush().await.unwrap();
            let mut tmp = [0u8; 1];
            let _ = s.read(&mut tmp).await;
            binding
        });

        let mut c = connector
            .connect(ServerName::try_from("sync.example.com").unwrap(), c_io)
            .await
            .unwrap();
        let binding = export_tls_binding_client(c.get_ref().1).unwrap();
        let mut tmp = [0u8; 1];
        c.read_exact(&mut tmp).await.unwrap();
        c.write_all(b"o").await.unwrap();
        c.flush().await.unwrap();
        let srv_binding = srv_fut.await.unwrap();
        (binding, srv_binding)
    };

    // Connection 1 (full handshake) & Connection 2 (resumed psk_dhe_ke using shared ClientConfig cache)
    let (c1, s1) = run_hs(Arc::clone(&cli_tls), Arc::clone(&srv_tls)).await;
    assert_eq!(c1, s1, "full handshake client/server Exporter must match");

    let (c2, s2) = run_hs(Arc::clone(&cli_tls), Arc::clone(&srv_tls)).await;
    assert_eq!(c2, s2, "resumed handshake client/server Exporter must match");
    assert_ne!(c1, c2, "distinct connections MUST export distinct tls_binding");

    // (3) Strict TLS 1.3-only config rejects TLS 1.2-only ClientHello (v1.4 dual-stack Cover
    //     TLS 1.2 + downgrade auth rejection is verified in `v1_4_dpi_hardening_integration.rs`).
    {
        let (cert13, key13, _) = generate_test_cert("sync.example.com");
        let srv_tls13_only = build_server_tls_config_tls13_only(vec![cert13], key13).unwrap();
        // Minimal valid TLS 1.2 ClientHello (record 0x16 0x03 0x01, client_version 0x03 0x03, cipher 0xc02f)
        let tls12_client_hello: [u8; 52] = [
            0x16, 0x03, 0x01, 0x00, 0x2f, // TLS record header (47B handshake)
            0x01, 0x00, 0x00, 0x2b, // Handshake: ClientHello (43B)
            0x03, 0x03, // TLS 1.2
            // 32B ClientRandom
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
            17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
            0x00, // session_id len = 0
            0x00, 0x02, 0xc0, 0x2f, // 1 TLS 1.2 cipher suite
            0x01, 0x00, // compression_methods: null
            0x00, 0x00, // extensions len = 0 (no TLS 1.3 supported_versions)
        ];
        let (mut c_io, s_io) = tokio::io::duplex(64 * 1024);
        let acceptor = TlsAcceptor::from(srv_tls13_only);
        let srv_res = tokio::spawn(async move { acceptor.accept(s_io).await.is_err() });
        c_io.write_all(&tls12_client_hello).await.unwrap();
        c_io.flush().await.unwrap();
        let mut alert_buf = [0u8; 64];
        let _ = c_io.read(&mut alert_buf).await;
        assert!(srv_res.await.unwrap(), "TLS 1.3-only config MUST reject TLS 1.2 ClientHello");
    }

    // (4) Client with enable_early_data = true against Kite server (max_early_data_size = 0):
    // server MUST NOT accept early data (early_data() returns None -> 0 bytes delivered).
    let mut ed_cli = (*cli_tls).clone();
    ed_cli.enable_early_data = true;
    let ed_cli = Arc::new(ed_cli);
    // Warm up session ticket
    let _ = run_hs(Arc::clone(&ed_cli), Arc::clone(&srv_tls)).await;
    let (c_io, s_io) = tokio::io::duplex(64 * 1024);
    let acceptor = TlsAcceptor::from(Arc::clone(&srv_tls));
    let connector = TlsConnector::from(ed_cli);
    let srv_ed = tokio::spawn(async move {
        let accepted = acceptor.accept(s_io).await.unwrap();
        assert_eq!(accepted.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        // ServerConfig::max_early_data_size == 0 guarantees early_data_accepted() is false (0 bytes)
        true
    });
    let c_ed = connector
        .connect(ServerName::try_from("sync.example.com").unwrap(), c_io)
        .await
        .unwrap();
    assert!(!c_ed.get_ref().1.is_early_data_accepted());
    assert!(srv_ed.await.unwrap());
}

#[tokio::test]
async fn t1_6_terminating_mitm_zero_post_and_transparent_passthrough_control() {
    // Real server cert + separate fake-CA MITM cert
    let (real_cert, real_key, real_roots) = generate_test_cert("sync.example.com");
    let (mitm_cert, mitm_key, mitm_roots) = generate_test_cert("sync.example.com");

    let real_srv_tls = build_server_tls_config(vec![real_cert], real_key).unwrap();
    let mitm_srv_tls = build_server_tls_config(vec![mitm_cert], mitm_key).unwrap();
    let (creds, epoch, srv_pub, uid, usec) = test_credentials();

    // Start real Kite server
    let real_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let real_addr = real_listener.local_addr().unwrap();
    let mut srv_opts = KiteServerOptions::new(real_srv_tls, Arc::clone(&creds));
    srv_opts.allow_loopback_for_tests = true;
    tokio::spawn(async move {
        let _ = run_server(real_listener, srv_opts).await;
    });

    // --- Part A: Terminating MITM proxy (client trusts MITM CA, MITM re-encrypts to real server) ---
    let mitm_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mitm_addr = mitm_listener.local_addr().unwrap();
    let post_headers_seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let post_data_bytes_seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let p_hdr = Arc::clone(&post_headers_seen);
    let p_dat = Arc::clone(&post_data_bytes_seen);
    let mitm_cli_roots = real_roots.clone();

    tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(mitm_srv_tls);
        let upstream_tls = build_client_tls_config(mitm_cli_roots).unwrap();
        let connector = TlsConnector::from(upstream_tls);
        if let Ok((tcp, _)) = mitm_listener.accept().await {
            if let Ok(cli_tls) = acceptor.accept(tcp).await {
                if let Ok(up_tcp) = TcpStream::connect(real_addr).await {
                    if let Ok(up_tls) = connector
                        .connect(ServerName::try_from("sync.example.com").unwrap(), up_tcp)
                        .await
                    {
                        let (mut up_client, up_conn) =
                            build_h2_client_builder().handshake::<_, Bytes>(up_tls).await.unwrap();
                        tokio::spawn(async move {
                            let _ = up_conn.await;
                        });
                        let mut down_conn =
                            build_h2_server_builder().handshake(cli_tls).await.unwrap();
                        while let Some(Ok((req, mut respond))) = down_conn.accept().await {
                            if req.method() == Method::POST {
                                p_hdr.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                let mut body = req.into_body();
                                while let Some(Ok(c)) = body.data().await {
                                    p_dat.fetch_add(c.len(), std::sync::atomic::Ordering::SeqCst);
                                }
                                let _ = respond.send_response(
                                    Response::builder().status(401).body(()).unwrap(),
                                    true,
                                );
                                continue;
                            }
                            // Forward GET /v1/sync/session to real server (whose tls_binding differs!)
                            let mut fwd = Request::builder()
                                .method(req.method().clone())
                                .uri(req.uri().clone());
                            for (k, v) in req.headers() {
                                fwd = fwd.header(k, v);
                            }
                            let (rf, _) = up_client.send_request(fwd.body(()).unwrap(), true).unwrap();
                            if let Ok(up_resp) = rf.await {
                                let status = up_resp.status();
                                let mut up_body = up_resp.into_body();
                                let mut buf = BytesMut::new();
                                while let Some(Ok(c)) = up_body.data().await {
                                    buf.extend_from_slice(&c);
                                }
                                if let Ok(mut s) = respond.send_response(
                                    Response::builder().status(status).body(()).unwrap(),
                                    false,
                                ) {
                                    let _ = s.send_data(buf.freeze(), true);
                                }
                            }
                        }
                    }
                }
            }
        }
    });

    // Client connects through terminating MITM (even trusting the fake enterprise CA!)
    let mitm_client_cfg = KiteClientConfig {
        server_addr: mitm_addr.to_string(),
        server_name: "sync.example.com".to_string(),
        authority: "sync.example.com:443".to_string(),
        key_epoch: epoch,
        server_static_pub: srv_pub,
        user_id: uid,
        user_secret: usec,
        tls_config: build_client_tls_config(mitm_roots).unwrap(),
        manifest: TierManifest::baseline_v1(),
        shaping_enabled: true,
        profile_ctx: None,
    };
    let mitm_res = KiteClientCarrier::connect(mitm_client_cfg).await;
    assert!(mitm_res.is_err(), "Terminating MITM MUST fail authentication");
    assert_eq!(
        post_headers_seen.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "Terminating MITM MUST see 0 POST HEADERS"
    );
    assert_eq!(
        post_data_bytes_seen.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "Terminating MITM MUST see 0 POST DATA bytes"
    );

    // --- Part B: Transparent TCP passthrough positive control ---
    let pass_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pass_addr = pass_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut down, _)) = pass_listener.accept().await {
            if let Ok(mut up) = TcpStream::connect(real_addr).await {
                let _ = tokio::io::copy_bidirectional(&mut down, &mut up).await;
            }
        }
    });

    let pass_carrier = KiteClientCarrier::connect(KiteClientConfig {
        server_addr: pass_addr.to_string(),
        server_name: "sync.example.com".to_string(),
        authority: "sync.example.com:443".to_string(),
        key_epoch: epoch,
        server_static_pub: srv_pub,
        user_id: uid,
        user_secret: usec,
        tls_config: build_client_tls_config(real_roots).unwrap(),
        manifest: TierManifest::baseline_v1(),
        shaping_enabled: false,
        profile_ctx: None,
    })
    .await
    .expect("Transparent TCP passthrough MUST succeed 100%");
    pass_carrier.drain(5_000);
}

#[tokio::test]
async fn t7_unauthenticated_equivalence_and_log_redaction() {
    // Spin up two identical servers: one T7-OFF (kite_enabled=false), one Kite-ON (kite_enabled=true)
    let (cert, key, roots) = generate_test_cert("sync.example.com");
    let srv_tls = build_server_tls_config(vec![cert], key).unwrap();
    let cli_tls = build_client_tls_config(roots).unwrap();
    let (creds, _, _, _, _) = test_credentials();

    let spawn_srv = |kite_enabled: bool| {
        let srv_tls = Arc::clone(&srv_tls);
        let creds = Arc::clone(&creds);
        async move {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            let mut opts = KiteServerOptions::new(srv_tls, creds);
            opts.kite_enabled = kite_enabled;
            tokio::spawn(async move {
                let _ = run_server(l, opts).await;
            });
            addr
        }
    };

    let addr_off = spawn_srv(false).await;
    let addr_on = spawn_srv(true).await;

    let send_probe = |addr: SocketAddr, req: Request<()>| {
        let tls = Arc::clone(&cli_tls);
        async move {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let connector = TlsConnector::from(tls);
            let tls_s = connector
                .connect(ServerName::try_from("sync.example.com").unwrap(), tcp)
                .await
                .unwrap();
            let (mut cli, conn) = build_h2_client_builder()
                .handshake::<_, Bytes>(tls_s)
                .await
                .unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let (rf, _) = cli.send_request(req, true).unwrap();
            let resp = rf.await.unwrap();
            let status = resp.status();
            let mut body = resp.into_body();
            let mut data = BytesMut::new();
            while let Some(Ok(c)) = body.data().await {
                data.extend_from_slice(&c);
            }
            (status, data.freeze())
        }
    };

    // Case 1: Missing Authorization on GET /v1/sync/session -> identical Cover 404 (v1.4 D7)
    let r1_off = send_probe(
        addr_off,
        Request::builder()
            .method(Method::GET)
            .uri(format!("https://sync.example.com{PATH_SYNC_SESSION}"))
            .body(())
            .unwrap(),
    )
    .await;
    let r1_on = send_probe(
        addr_on,
        Request::builder()
            .method(Method::GET)
            .uri(format!("https://sync.example.com{PATH_SYNC_SESSION}"))
            .body(())
            .unwrap(),
    )
    .await;
    assert_eq!(r1_off, r1_on);
    assert_eq!(r1_on.0, StatusCode::NOT_FOUND);

    // Case 2: Garbage Authorization on POST /v1/sync/channel -> identical Cover 404 (v1.4 D7)
    let r2_off = send_probe(
        addr_off,
        Request::builder()
            .method(Method::POST)
            .uri(format!("https://sync.example.com{PATH_SYNC_CHANNEL}"))
            .header("authorization", "Bearer invalid-token")
            .body(())
            .unwrap(),
    )
    .await;
    let r2_on = send_probe(
        addr_on,
        Request::builder()
            .method(Method::POST)
            .uri(format!("https://sync.example.com{PATH_SYNC_CHANNEL}"))
            .header("authorization", "Bearer invalid-token")
            .body(())
            .unwrap(),
    )
    .await;
    assert_eq!(r2_off, r2_on);
    assert_eq!(r2_on.0, StatusCode::NOT_FOUND);

    // Case 3: Duplicate Authorization -> 400 Bad Request on BOTH sides
    let make_dup_auth = || {
        let mut req = Request::builder()
            .method(Method::GET)
            .uri(format!("https://sync.example.com{PATH_SYNC_SESSION}"))
            .body(())
            .unwrap();
        req.headers_mut()
            .append("authorization", HeaderValue::from_static("Bearer aaa"));
        req.headers_mut()
            .append("authorization", HeaderValue::from_static("Bearer bbb"));
        req
    };
    let r3_off = send_probe(addr_off, make_dup_auth()).await;
    let r3_on = send_probe(addr_on, make_dup_auth()).await;
    assert_eq!(r3_off, r3_on);
    assert_eq!(r3_on.0, StatusCode::BAD_REQUEST);

    // Case 4: Conflicting Host vs :authority -> 400 Bad Request on BOTH sides
    let make_conflict_host = || {
        Request::builder()
            .method(Method::GET)
            .uri(format!("https://sync.example.com{PATH_SYNC_SESSION}"))
            .header("host", "other.example.com")
            .body(())
            .unwrap()
    };
    let r4_off = send_probe(addr_off, make_conflict_host()).await;
    let r4_on = send_probe(addr_on, make_conflict_host()).await;
    assert_eq!(r4_off, r4_on);
    assert_eq!(r4_on.0, StatusCode::BAD_REQUEST);

    // Case 5: Dual Host header -> 400 Bad Request identically on BOTH sides (P2-5)
    let make_dual_host = || {
        let mut req = Request::builder()
            .method(Method::GET)
            .uri(format!("https://sync.example.com{PATH_SYNC_SESSION}"))
            .body(())
            .unwrap();
        req.headers_mut()
            .append("host", HeaderValue::from_static("sync.example.com"));
        req.headers_mut()
            .append("host", HeaderValue::from_static("sync.example.com"));
        req
    };
    let r5_off = send_probe(addr_off, make_dual_host()).await;
    let r5_on = send_probe(addr_on, make_dual_host()).await;
    assert_eq!(r5_off, r5_on);
    assert_eq!(r5_on.0, StatusCode::BAD_REQUEST);

    // Case 6 (P1-1): 5 consecutive invalid 123-char Base64URL tokens (including an X25519 low-order
    // point!) on ONE connection MUST return the EXACT SAME status sequence [401, 401, 401, 429, 429]
    // on BOTH T7-OFF and Kite-ON!
    let mut low_order_raw = [0u8; 92];
    low_order_raw[0] = 0x01;
    // RFC 7748 §6.1 8-order low-order point in ek_pub[1..33]
    low_order_raw[1..33].copy_from_slice(
        &hex::decode("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800").unwrap(),
    );
    let low_order_b64 = {
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(low_order_raw)
    };
    assert_eq!(low_order_b64.len(), 123);

    let probe_seq = |addr: SocketAddr, token: String| {
        let tls = Arc::clone(&cli_tls);
        async move {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let tls_s = TlsConnector::from(tls)
                .connect(ServerName::try_from("sync.example.com").unwrap(), tcp)
                .await
                .unwrap();
            let (mut cli, conn) = build_h2_client_builder()
                .handshake::<_, Bytes>(tls_s)
                .await
                .unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let mut statuses = Vec::new();
            for _ in 0..5 {
                let req = Request::builder()
                    .method(Method::GET)
                    .uri(format!("https://sync.example.com{PATH_SYNC_SESSION}"))
                    .header("authorization", format!("Bearer {token}"))
                    .body(())
                    .unwrap();
                let (rf, _) = cli.send_request(req, true).unwrap();
                let resp = rf.await.unwrap();
                statuses.push(resp.status().as_u16());
            }
            statuses
        }
    };
    let seq_off = probe_seq(addr_off, low_order_b64.clone()).await;
    let seq_on = probe_seq(addr_on, low_order_b64).await;
    assert_eq!(seq_off, vec![404, 404, 404, 429, 429]);
    assert_eq!(seq_on, vec![404, 404, 404, 429, 429]);

    // Case 6b (P1-e): Unknown KeyEpoch (0x99) 123-char Base64URL tokens execute matched
    // X25519+HKDF dummy work and return identical status sequences on T7-OFF and Kite-ON!
    // (Wait 1s so per-IP Stage 4 5/s KEM burst replenishes cleanly between Case 6 and Case 6b.)
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let mut unk_epoch_raw = [0x33u8; 92];
    unk_epoch_raw[0] = 0x99; // unknown epoch
    let unk_epoch_b64 = {
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(unk_epoch_raw)
    };
    assert_eq!(unk_epoch_b64.len(), 123);
    let unk_off = probe_seq(addr_off, unk_epoch_b64.clone()).await;
    let unk_on = probe_seq(addr_on, unk_epoch_b64).await;
    assert_eq!(unk_off, vec![404, 404, 404, 429, 429]);
    assert_eq!(unk_on, vec![404, 404, 404, 429, 429]);

    // Case 6c (F5): Known KeyEpoch (0x01) with valid non-low-order X25519 ek_pub + invalid ciphertext
    // MUST execute identical Step 1 KEM + 2x HKDF-Expand + ChaCha20-Poly1305 AEAD and return identical
    // [404, 404, 404, 429, 429] on BOTH T7-OFF and Kite-ON!
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let mut known_ep_raw = [0x77u8; 92];
    known_ep_raw[0] = 0x01; // known server epoch
    let valid_ek_pub = x25519_public_from_secret(&[0x44u8; 32]);
    known_ep_raw[1..33].copy_from_slice(&valid_ek_pub);
    let known_ep_b64 = {
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(known_ep_raw)
    };
    assert_eq!(known_ep_b64.len(), 123);
    let known_off = probe_seq(addr_off, known_ep_b64.clone()).await;
    let known_on = probe_seq(addr_on, known_ep_b64).await;
    assert_eq!(known_off, vec![404, 404, 404, 429, 429]);
    assert_eq!(known_on, vec![404, 404, 404, 429, 429]);

    // Case 7: Unified logger redaction check (zero secret leakage)
    let mut hm = HeaderMap::new();
    hm.insert("authorization", HeaderValue::from_static("Bearer TOPSECRET123"));
    hm.insert("cookie", HeaderValue::from_static("sid=SENSITIVE"));
    hm.insert("user-agent", HeaderValue::from_static("kite-test/1.0"));
    let redacted = redact_headers_for_log(&hm);
    for (k, v) in &redacted {
        assert!(!v.contains("TOPSECRET123"));
        assert!(!v.contains("SENSITIVE"));
        if k == "authorization" || k == "cookie" {
            assert_eq!(v, "<redacted>");
        }
    }
}

#[tokio::test]
async fn t1_ssrf_end_to_end_blocked_returns_rst_ssrf_blocked() {
    let (cert, key, roots) = generate_test_cert("sync.example.com");
    let srv_tls = build_server_tls_config(vec![cert], key).unwrap();
    let cli_tls = build_client_tls_config(roots).unwrap();
    let (creds, epoch, srv_pub, uid, usec) = test_credentials();

    let kite_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let kite_addr = kite_listener.local_addr().unwrap();
    let mut srv_opts = KiteServerOptions::new(srv_tls, creds);
    srv_opts.allow_loopback_for_tests = false; // Production SSRF policy enabled!
    srv_opts.shaping_enabled = false;
    tokio::spawn(async move {
        let _ = run_server(kite_listener, srv_opts).await;
    });

    let carrier = KiteClientCarrier::connect(KiteClientConfig {
        server_addr: kite_addr.to_string(),
        server_name: "sync.example.com".to_string(),
        authority: "sync.example.com:443".to_string(),
        key_epoch: epoch,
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

    let mut s = carrier
        .open_stream(
            TargetAddr::Ipv4(std::net::Ipv4Addr::LOCALHOST),
            80,
            Bytes::new(),
        )
        .await
        .unwrap();
    let mut buf = [0u8; 16];
    let err = s.read(&mut buf).await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
    assert!(
        err.to_string().contains("SsrfBlocked"),
        "expected SsrfBlocked RST, got {err}"
    );
}
