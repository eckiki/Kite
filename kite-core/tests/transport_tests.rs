//! Comprehensive transport, backpressure, State A/B, fatal-close, DRAIN, validator, and SSRF tests
//! closing every test gap identified in the Kite v1.0 code review.

use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use http::{Method, Request, Response};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use kite_core::credit::{GlobalCreditBudget, INIT_STREAM_CREDIT, MAX_STREAM_CREDIT};
use kite_core::crypto::{CryptoError, decode_auth_response_json, hkdf_expand, normalize_authority};
use kite_core::frame::{
    ErrCode, FrameType, RawFrame, TargetAddr, make_stream_credit_frame, make_stream_data_frame,
    make_stream_fin_frame, make_stream_open_frame, StreamOpenPayload,
};
use kite_core::scheduler::TierManifest;
use kite_core::ssrf::is_blocked_ip;
use kite_core::transport::{
    ConnectionAbortHandle, CountingIo, KiteClientCarrier, KiteServerCarrier, MAX_STREAM_SEND_BUF,
    WriteProgressTracker, build_h2_client_builder, build_h2_server_builder, pack_state_b_chunk,
};
use kite_core::validator::{CarrierValidator, EndpointRole, ValidationAction};
use kite_core::STATE_B_H2_DATA_PAYLOAD;

struct TapIo<T> {
    inner: T,
    tx: Arc<Mutex<Vec<u8>>>,
}

impl<T> TapIo<T> {
    fn new(inner: T) -> (Self, Arc<Mutex<Vec<u8>>>) {
        let tx = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                inner,
                tx: Arc::clone(&tx),
            },
            tx,
        )
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for TapIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for TapIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = r {
            self.tx.lock().unwrap().extend_from_slice(&buf[..n]);
        }
        r
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Spin up an in-memory H2 carrier pair `(client_carrier, server_carrier, incoming_rx, srv_tx_tap)`.
async fn make_duplex_carriers(
    shaping: bool,
    rng_seed: Option<u64>,
) -> (
    KiteClientCarrier,
    KiteServerCarrier,
    tokio::sync::mpsc::UnboundedReceiver<kite_core::transport::IncomingKiteStream>,
    Arc<Mutex<Vec<u8>>>,
) {
    let (cli_io, srv_io) = tokio::io::duplex(2 * 1024 * 1024);
    let (tapped_srv, srv_tx_tap) = TapIo::new(srv_io);
    let (counting_cli, cli_cnt) = CountingIo::new(cli_io);
    let (counting_srv, srv_cnt) = CountingIo::new(tapped_srv);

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
    let resp = resp_fut.await.unwrap();
    let cli_recv = resp.into_body();

    let (srv_send, srv_recv) = srv_ready_rx.await.unwrap();

    let cli_carrier = KiteClientCarrier::from_h2_channel_streams(
        h2_cli,
        cli_send,
        cli_recv,
        cli_cnt,
        cli_abort,
        TierManifest::baseline_v1(),
        shaping,
        None,
        None,
        rng_seed,
    );

    let (srv_carrier, incoming_rx) = KiteServerCarrier::spawn_with_budget(
        srv_send,
        srv_recv,
        srv_cnt,
        srv_abort,
        TierManifest::baseline_v1(),
        shaping,
        GlobalCreditBudget::new(),
        rng_seed,
    );

    (cli_carrier, srv_carrier, incoming_rx, srv_tx_tap)
}

#[tokio::test]
async fn test_p0_1_backpressure_bounded_send_buffer() {
    let (cli, _srv, mut inc_rx, _) = make_duplex_carriers(false, None).await;
    let mut cli_s = cli
        .open_stream(TargetAddr::Ipv4(Ipv4Addr::new(93, 184, 216, 34)), 443, Bytes::new())
        .await
        .unwrap();
    let mut srv_inc = inc_rx.recv().await.unwrap();

    // Server tries writing 2 MiB while client NEVER reads (so client never sends S->C STREAM_CREDIT!).
    // Server's initial send_credit is 256 KiB + bounded StreamSendBuffer is 256 KiB (~512 KiB max).
    // Writing 2 MiB MUST stall with backpressure (Poll::Pending) instead of buffering 2 MiB in RAM!
    let write_task = tokio::spawn(async move {
        let chunk = vec![0x7Au8; 16 * 1024];
        let mut written = 0usize;
        while written < 2 * 1024 * 1024 {
            let n = srv_inc.stream.write(&chunk).await.unwrap();
            written += n;
        }
        srv_inc.stream.flush().await.unwrap();
        written
    });

    // Give writer 150ms to hit backpressure wall
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        !write_task.is_finished(),
        "P0-1: server write MUST block on backpressure when client stalls reading (no unbounded RAM!)"
    );

    // Verify bounded cap constant is sane
    assert_eq!(MAX_STREAM_SEND_BUF, 256 * 1024);

    // Now client reads all 2 MiB -> sends STREAM_CREDIT -> server writer wakes and completes!
    let mut got = 0usize;
    let mut rbuf = vec![0u8; 32 * 1024];
    while got < 2 * 1024 * 1024 {
        let n = cli_s.read(&mut rbuf).await.unwrap();
        assert!(n > 0);
        got += n;
    }
    let total_written = tokio::time::timeout(Duration::from_secs(5), write_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(total_written, 2 * 1024 * 1024);
}

#[test]
fn test_p0_3_state_b_rem_boundary_and_high_watermark() {
    // Test EVERY remainder boundary rem = 0..=20 including 1 <= rem < 12 (16,364..16,374 B)!
    for rem in 0..=20usize {
        let target_frame_len = STATE_B_H2_DATA_PAYLOAD - rem;
        let payload_len = target_frame_len - 12; // 12B base header
        let f = make_stream_data_frame(1, 1, Bytes::from(vec![0xABu8; payload_len]), 0);
        assert_eq!(f.encoded_len(), target_frame_len);

        let mut q = std::collections::VecDeque::new();
        q.push_back(f);
        let (chunk, meta) = pack_state_b_chunk(&mut q, false)
            .unwrap()
            .expect("must pack cleanly when not in high-watermark");
        assert_eq!(
            chunk.len(),
            STATE_B_H2_DATA_PAYLOAD,
            "rem={rem} MUST pack to exact 16,375 B"
        );
        assert!(q.is_empty());
        assert_eq!(meta[0], (FrameType::StreamData, 1));

        // Wire round-trip decode check
        let mut decode_buf = BytesMut::from(&chunk[..]);
        let decoded = RawFrame::try_decode(&mut decode_buf).unwrap().unwrap();
        assert_eq!(decoded.frame_type, FrameType::StreamData);
        assert_eq!(decoded.payload.len(), payload_len);
        if rem >= 12 {
            // Trailing CHAFF_NOISE frame
            let chaff = RawFrame::try_decode(&mut decode_buf).unwrap().unwrap();
            assert_eq!(chaff.frame_type, FrameType::ChaffNoise);
        }
        assert!(decode_buf.is_empty());
    }

    // High-watermark with rem >= 12 (CHAFF disabled) returns Ok(None) cleanly without spinning!
    let mut q_hw = std::collections::VecDeque::new();
    q_hw.push_back(make_stream_data_frame(1, 1, Bytes::from(vec![1u8; 5000]), 0));
    assert!(pack_state_b_chunk(&mut q_hw, true).unwrap().is_none());
    assert_eq!(q_hw.len(), 1, "frames preserved for native State C flush on HW exit");
}

#[tokio::test]
async fn test_p1_2_state_a_deterministic_open_burst_timeline() {
    let (cli, _srv, mut inc_rx, _) = make_duplex_carriers(true, Some(42)).await;

    let t0 = Instant::now();
    // Fire 4 concurrent OPENs in State C -> enters State A [t0, t0+20ms) coalescing!
    let mut handles = Vec::new();
    for i in 0..4u16 {
        let c = cli.clone();
        handles.push(tokio::spawn(async move {
            c.open_stream(
                TargetAddr::Fqdn(format!("s{i}.example.com")),
                443,
                Bytes::from_static(b"hello"),
            )
            .await
            .unwrap()
        }));
    }

    let mut opened_ids = Vec::new();
    for h in handles {
        let s = tokio::time::timeout(Duration::from_secs(2), h)
            .await
            .unwrap()
            .unwrap();
        opened_ids.push(s.stream_id());
    }
    let elapsed = t0.elapsed();
    // State A coalesced for ~20ms before admitting the batch
    assert!(
        elapsed >= Duration::from_millis(12),
        "State A should coalesce OPEN burst (~20ms), got {elapsed:?}"
    );
    opened_ids.sort();
    assert_eq!(opened_ids, vec![1, 3, 5, 7]);

    for _ in 0..4 {
        let inc = tokio::time::timeout(Duration::from_secs(2), inc_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(inc.open.initial_payload, Bytes::from_static(b"hello"));
    }
}

#[tokio::test]
async fn test_p1_3_rapid_open_then_immediate_rst_preserves_order() {
    let (cli, _srv, mut inc_rx, _) = make_duplex_carriers(false, None).await;

    // Open stream 1 and immediately reset it before/as OPEN flushes; carrier MUST NOT fatally break!
    let mut s1 = cli
        .open_stream(TargetAddr::Fqdn("fast-rst.example.com".into()), 443, Bytes::new())
        .await
        .unwrap();
    s1.reset(ErrCode::Refused);

    // Stream 3 opened right after MUST succeed cleanly (proving server did NOT trigger Step 3 future-ID fatal!)
    let mut s3 = cli
        .open_stream(TargetAddr::Fqdn("ok.example.com".into()), 443, Bytes::from_static(b"ping"))
        .await
        .unwrap();
    assert_eq!(s3.stream_id(), 3);

    // Drain incoming stream 1 & stream 3 on server
    let mut got_s3 = false;
    let mut held_s3 = None;
    for _ in 0..2 {
        let mut inc = tokio::time::timeout(Duration::from_secs(2), inc_rx.recv())
            .await
            .unwrap()
            .unwrap();
        if inc.stream_id == 3 {
            let mut b = [0u8; 4];
            inc.stream.read_exact(&mut b).await.unwrap();
            assert_eq!(&b, b"ping");
            inc.stream.write_all(b"pong").await.unwrap();
            inc.stream.shutdown().await.unwrap();
            held_s3 = Some(inc);
            got_s3 = true;
        }
    }
    assert!(got_s3);
    let mut resp = [0u8; 4];
    s3.read_exact(&mut resp).await.unwrap();
    assert_eq!(&resp, b"pong");
    drop(held_s3);
}

#[tokio::test]
async fn test_p1_4_invalid_open_target_does_not_skip_stream_id() {
    let (cli, _srv, mut inc_rx, _) = make_duplex_carriers(false, None).await;

    // Port 0 and invalid FQDN must fail locally BEFORE claiming StreamID!
    assert!(
        cli.open_stream(TargetAddr::Ipv4(Ipv4Addr::new(93, 184, 216, 34)), 0, Bytes::new())
            .await
            .is_err()
    );
    assert!(
        cli.open_stream(TargetAddr::Fqdn("-bad..domain".into()), 443, Bytes::new())
            .await
            .is_err()
    );

    // Next valid open MUST still receive StreamID = 1!
    let s1 = cli
        .open_stream(TargetAddr::Fqdn("valid.example.com".into()), 443, Bytes::new())
        .await
        .unwrap();
    assert_eq!(s1.stream_id(), 1);
    let inc = inc_rx.recv().await.unwrap();
    assert_eq!(inc.stream_id, 1);
}

#[tokio::test]
async fn test_p1_5_abrupt_drop_sends_rst_and_p1_6_bundle_open_accounting() {
    let (cli, _srv, mut inc_rx, _) = make_duplex_carriers(false, None).await;

    // P1-6: BUNDLE_OPEN initial payload is delivered via server's poll_read & accounts P -= n!
    let mut s1 = cli
        .open_stream(
            TargetAddr::Fqdn("bundle.example.com".into()),
            443,
            Bytes::from_static(b"initial-hello"),
        )
        .await
        .unwrap();
    let mut inc1 = inc_rx.recv().await.unwrap();
    let mut b = [0u8; 13];
    inc1.stream.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"initial-hello");

    // P1-5: Dropping s1 mid-stream WITHOUT calling shutdown() MUST send STREAM_RST (ConnectionReset),
    // NOT clean EOF!
    s1.write_all(b"partial").await.unwrap();
    s1.flush().await.unwrap();
    drop(s1);

    let mut drain_buf = [0u8; 64];
    let mut saw_reset = false;
    for _ in 0..5 {
        match inc1.stream.read(&mut drain_buf).await {
            Ok(0) => break,
            Ok(_) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {
                saw_reset = true;
                break;
            }
            Err(_) => break,
        }
    }
    assert!(
        saw_reset,
        "P1-5: abrupt mid-stream drop without shutdown() MUST deliver RST (ConnectionReset) to peer"
    );
}

#[test]
fn test_p1_7_zero_progress_timer_idle_anchor_and_counting_io_progress() {
    let counter = Arc::new(AtomicU64::new(0));
    let mut tracker = WriteProgressTracker::new(Arc::clone(&counter), Duration::from_millis(50));

    // Carrier sits idle for 80ms (> 50ms timeout) with NO control frames queued
    let t_later = Instant::now() + Duration::from_millis(80);
    // P1-7 #1: Anchoring when control queue transitions empty -> non-empty resets baseline to t_later!
    tracker.anchor_control_queued(t_later);
    assert!(
        tracker.remaining(t_later + Duration::from_millis(20)).is_some(),
        "timer must anchor at control enqueue, not carrier start"
    );

    // P1-7 #2: Advancing CountingIo resets stall timer even after >50ms elapsed!
    counter.fetch_add(128, Ordering::Relaxed);
    assert!(tracker.observe_tls_progress(t_later + Duration::from_millis(60)));
    assert!(
        tracker.remaining(t_later + Duration::from_millis(80)).is_some(),
        "real CountingIo write progress must clear stall"
    );
}

#[tokio::test]
async fn test_p1_8_connection_fatal_emits_zero_rst_stream_frames() {
    // Inject a Step 1 connection-fatal frame (StreamID=0 STREAM_DATA) from raw H2 client into KiteServerCarrier,
    // and assert server's raw H2 TX log contains ZERO H2 RST_STREAM (type 0x03) frames!
    let (cli_io, srv_io) = tokio::io::duplex(256 * 1024);
    let (tapped_srv, srv_tx_log) = TapIo::new(srv_io);
    let (counting_srv, srv_cnt) = CountingIo::new(tapped_srv);
    let (srv_abort, srv_abort_rx) = ConnectionAbortHandle::new();

    tokio::spawn(async move {
        let mut h2_srv = build_h2_server_builder()
            .handshake::<_, Bytes>(counting_srv)
            .await
            .unwrap();
        let (req, mut respond) = h2_srv.accept().await.unwrap().unwrap();
        let send_s = respond.send_response(Response::new(()), false).unwrap();
        let recv_s = req.into_body();
        let (_carrier, _inc_rx) = KiteServerCarrier::spawn_with_budget(
            send_s,
            recv_s,
            srv_cnt,
            srv_abort,
            TierManifest::baseline_v1(),
            false,
            GlobalCreditBudget::new(),
            None,
        );
        tokio::select! {
            biased;
            _ = srv_abort_rx => {}
            _ = async { while h2_srv.accept().await.is_some() {} } => {}
        }
    });

    let (mut h2_cli, h2_conn) = build_h2_client_builder()
        .handshake::<_, Bytes>(cli_io)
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
    let (resp_fut, mut send_s) = h2_cli.send_request(req, false).unwrap();
    let _resp = resp_fut.await.unwrap();

    // Send Appendix A.3 Negative 3: StreamID=0 STREAM_DATA (Step 1 ConnectionFatal!)
    let fatal_bytes = Bytes::from(hex::decode("20000004000000000000000074657374").unwrap());
    send_s.send_data(fatal_bytes, false).unwrap();

    tokio::time::sleep(Duration::from_millis(80)).await;

    // Parse all raw H2 frames emitted by the server and assert ZERO RST_STREAM (0x03) frames!
    let raw = srv_tx_log.lock().unwrap().clone();
    let mut slice = raw.as_slice();
    let mut rst_stream_count = 0usize;
    while slice.len() >= 9 {
        let len = ((slice[0] as usize) << 16) | ((slice[1] as usize) << 8) | (slice[2] as usize);
        let ftype = slice[3];
        if slice.len() < 9 + len {
            break;
        }
        if ftype == 0x03 {
            rst_stream_count += 1;
        }
        slice = &slice[9 + len..];
    }
    assert_eq!(
        rst_stream_count, 0,
        "P1-8: Step 1 connection-fatal MUST emit ZERO H2 RST_STREAM frames!"
    );
}

#[tokio::test]
async fn test_p1_9_carrier_drain_expiry_sends_drain_expired_and_end_stream() {
    let (cli, srv, mut inc_rx, _) = make_duplex_carriers(false, None).await;

    let mut cli_s = cli
        .open_stream(TargetAddr::Fqdn("drain.example.com".into()), 443, Bytes::new())
        .await
        .unwrap();
    let _srv_inc = inc_rx.recv().await.unwrap();

    // Server initiates CARRIER_DRAIN with minimum legal 1,000 ms deadline
    srv.send_drain(1_000);

    // Within ~1.3s, active stream MUST receive STREAM_RST(DrainExpired) and carrier closes!
    let mut buf = [0u8; 16];
    let res = tokio::time::timeout(Duration::from_millis(1_600), cli_s.read(&mut buf))
        .await
        .expect("drain deadline must expire within ~1s");
    let err = res.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
    assert!(
        err.to_string().contains("DrainExpired"),
        "expected DrainExpired RST, got {err}"
    );
}

#[test]
fn test_p1_16_and_p2_14_crypto_and_validator_table() {
    // P1-16: Multi-byte UTF-8 121-byte JSON MUST return Err cleanly, NEVER panic!
    let mut multibyte = b"{\"status\":\"ok\",\"token\":\"".to_vec();
    multibyte.extend_from_slice("中".repeat(25).as_bytes()); // 75 bytes UTF-8
    multibyte.extend_from_slice(&vec![b'A'; 121 - multibyte.len()]);
    assert_eq!(multibyte.len(), 121);
    assert_eq!(
        decode_auth_response_json(&multibyte).unwrap_err(),
        CryptoError::InvalidAuthResponseJson
    );

    // P2-14: hkdf_expand max length (255 * 32 = 8160) does NOT panic!
    let max_out = hkdf_expand(&[0x11u8; 32], b"max", 255 * 32);
    assert_eq!(max_out.len(), 255 * 32);

    // P2-14: normalize_authority rejects ":443", control chars, "[]"
    assert!(normalize_authority(":443").is_err());
    assert!(normalize_authority("[]").is_err());
    assert!(normalize_authority("a\x00b.com").is_err());
    assert_eq!(normalize_authority("[2001:DB8::1]:443").unwrap(), "[2001:db8::1]");

    // Table-driven Validator Step 4 ErrCodes
    let now = Instant::now();
    let open = make_stream_open_frame(
        1,
        &StreamOpenPayload {
            addr: TargetAddr::Fqdn("ok.example.com".into()),
            port: 443,
            initial_payload: Bytes::new(),
        },
        0,
    )
    .unwrap();

    // Helper: fresh server with Stream 1 active
    let make_srv_with_s1 = || {
        let mut s = CarrierValidator::new(EndpointRole::Server, None);
        assert!(matches!(
            s.validate_frame(open.clone(), now, 1_765_000_000),
            ValidationAction::StreamOpened { stream_id: 1, .. }
        ));
        s
    };

    // 1. Empty STREAM_DATA -> Step 4 ProtoErr
    assert_eq!(
        make_srv_with_s1().validate_frame(
            make_stream_data_frame(1, 1, Bytes::new(), 0),
            now,
            1_765_000_000
        ),
        ValidationAction::StreamRst {
            stream_id: 1,
            err_code: ErrCode::ProtoErr
        }
    );
    // 2. Seq gap (expected 1, got 2) -> Step 4 ProtoErr
    assert_eq!(
        make_srv_with_s1().validate_frame(
            make_stream_data_frame(1, 2, Bytes::from_static(b"x"), 0),
            now,
            1_765_000_000
        ),
        ValidationAction::StreamRst {
            stream_id: 1,
            err_code: ErrCode::ProtoErr
        }
    );
    // 3. DATA after FIN -> Step 4 ProtoErr
    let mut s_fin = make_srv_with_s1();
    assert!(matches!(
        s_fin.validate_frame(make_stream_fin_frame(1, 1), now, 1_765_000_000),
        ValidationAction::StreamFin { stream_id: 1, .. }
    ));
    assert_eq!(
        s_fin.validate_frame(
            make_stream_data_frame(1, 2, Bytes::from_static(b"x"), 0),
            now,
            1_765_000_000
        ),
        ValidationAction::StreamRst {
            stream_id: 1,
            err_code: ErrCode::ProtoErr
        }
    );
    // 4. CREDIT delta == 0 -> Step 4 ProtoErr
    assert_eq!(
        make_srv_with_s1().validate_frame(make_stream_credit_frame(1, 0), now, 1_765_000_000),
        ValidationAction::StreamRst {
            stream_id: 1,
            err_code: ErrCode::ProtoErr
        }
    );
    // 5. CREDIT overflow > 4 MiB -> Step 4 ProtoErr
    assert_eq!(
        make_srv_with_s1().validate_frame(
            make_stream_credit_frame(1, MAX_STREAM_CREDIT - INIT_STREAM_CREDIT + 1),
            now,
            1_765_000_000
        ),
        ValidationAction::StreamRst {
            stream_id: 1,
            err_code: ErrCode::ProtoErr
        }
    );

    // Table-driven SSRF boundary checks
    let ssrf_cases: &[(&str, bool)] = &[
        ("127.0.0.1", true),
        ("10.0.0.1", true),
        ("172.16.0.1", true),
        ("192.168.1.1", true),
        ("169.254.169.254", true),
        ("100.64.0.1", true),
        ("100.100.100.200", true),
        ("::1", true),
        ("::ffff:127.0.0.1", true),
        ("64:ff9b::a00:1", true),
        ("64:ff9b:1::5db8:d822", true),
        ("93.184.216.34", false),
        ("64:ff9b::5db8:d822", false),
    ];
    for &(ip_str, expected_blocked) in ssrf_cases {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert_eq!(
            is_blocked_ip(ip),
            expected_blocked,
            "SSRF mismatch for {ip_str}"
        );
    }
}
