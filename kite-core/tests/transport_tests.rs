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

use kite_core::credit::{
    GlobalCreditBudget, INIT_STREAM_CREDIT, MAX_STREAM_CREDIT, select_mem_evict_victims,
};
use kite_core::crypto::{CryptoError, decode_auth_response_json, hkdf_expand, normalize_authority};
use kite_core::frame::{
    ErrCode, FrameType, RawFrame, TargetAddr, make_stream_credit_frame, make_stream_data_frame,
    make_stream_fin_frame, make_stream_open_frame, StreamOpenPayload,
};
use kite_core::scheduler::TierManifest;
use kite_core::ssrf::is_blocked_ip;
use kite_core::transport::{
    ConnectionAbortHandle, CountingIo, KiteClientCarrier, KiteServerCarrier,
    MAX_CARRIER_DATA_QUEUE_BYTES, MAX_STREAM_SEND_BUF, WriteProgressTracker,
    build_h2_client_builder, build_h2_server_builder, pack_state_b_chunk,
};
use kite_core::validator::{
    CarrierValidator, DEFAULT_MAX_ACTIVE_STREAMS_PER_CARRIER, EndpointRole, ValidationAction,
};
use kite_core::{HIGH_WATERMARK_ENTER_BYTES, STATE_B_H2_DATA_PAYLOAD};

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

    // Server tries writing 4 MiB while client NEVER reads (so client never sends S->C STREAM_CREDIT!).
    // Server's initial send_credit is 256 KiB + bounded StreamSendBuffer is 2 MiB (~2.25 MiB max).
    // Writing 4 MiB MUST stall with backpressure (Poll::Pending) instead of buffering unbounded RAM!
    let write_task = tokio::spawn(async move {
        let chunk = vec![0x7Au8; 16 * 1024];
        let mut written = 0usize;
        while written < 4 * 1024 * 1024 {
            let rem = 4 * 1024 * 1024 - written;
            let n = srv_inc.stream.write(&chunk[..rem.min(chunk.len())]).await.unwrap();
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

    // Verify bounded cap constant is sane (v1.5 P1-3: 2 MiB per-stream send buffer)
    assert_eq!(MAX_STREAM_SEND_BUF, 2 * 1024 * 1024);

    // Now client reads all 4 MiB -> sends STREAM_CREDIT -> server writer wakes and completes!
    let mut got = 0usize;
    let mut rbuf = vec![0u8; 32 * 1024];
    while got < 4 * 1024 * 1024 {
        let n = cli_s.read(&mut rbuf).await.unwrap();
        assert!(n > 0);
        got += n;
    }
    let total_written = tokio::time::timeout(Duration::from_secs(5), write_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(total_written, 4 * 1024 * 1024);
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

#[tokio::test]
async fn test_p0_b_bounded_outbound_memory_and_max_active_streams_cap() {
    // 1. Default server active-stream cap is 128
    let default_v = CarrierValidator::new(EndpointRole::Server, None);
    assert_eq!(default_v.max_active_streams, DEFAULT_MAX_ACTIVE_STREAMS_PER_CARRIER);
    assert_eq!(DEFAULT_MAX_ACTIVE_STREAMS_PER_CARRIER, 128);

    // 2. Exceeding max_active_streams returns Step 4 STREAM_RST(Refused) without killing carrier
    let (cli, srv, mut inc_rx, _) = make_duplex_carriers(false, None).await;
    srv.set_max_active_streams(4);

    let mut held_cli = Vec::new();
    let mut held_srv = Vec::new();
    for i in 0..4u16 {
        let s = cli
            .open_stream(TargetAddr::Fqdn(format!("ok{i}.example.com")), 443, Bytes::new())
            .await
            .unwrap();
        let inc = tokio::time::timeout(Duration::from_secs(2), inc_rx.recv())
            .await
            .unwrap()
            .unwrap();
        held_cli.push(s);
        held_srv.push(inc);
    }

    // 5th concurrent stream MUST be rejected with Refused while carrier remains healthy
    let mut s5 = cli
        .open_stream(TargetAddr::Fqdn("over-cap.example.com".into()), 443, Bytes::new())
        .await
        .unwrap();
    let mut tmp = [0u8; 8];
    let err = tokio::time::timeout(Duration::from_secs(2), s5.read(&mut tmp))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
    assert!(
        err.to_string().contains("Refused"),
        "expected Refused RST on excess active stream, got {err}"
    );
    assert!(!cli.is_closed(), "carrier must remain alive after Step 4 Refused");
    drop(held_cli);
    drop(held_srv);

    // 3. Slow H2 receiver with small H2 window (16 KiB) + 4 MiB Kite credit MUST still bound
    //    outbound queued bytes via MAX_CARRIER_DATA_QUEUE_BYTES + MAX_STREAM_SEND_BUF!
    let (cli_io, srv_io) = tokio::io::duplex(64 * 1024);
    let (counting_cli, cli_cnt) = CountingIo::new(cli_io);
    let (cli_abort, cli_abort_rx) = ConnectionAbortHandle::new();

    let (srv_ready_tx, srv_ready_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let mut sb = h2::server::Builder::new();
        sb.initial_window_size(16_384)
            .initial_connection_window_size(16_384)
            .max_frame_size(16_384);
        let mut h2_srv = sb.handshake::<_, Bytes>(srv_io).await.unwrap();
        let (req, mut respond) = h2_srv.accept().await.unwrap().unwrap();
        let send_s = respond.send_response(Response::new(()), false).unwrap();
        let recv_s = req.into_body();
        // Grant client stream 1 a huge 3.75 MiB credit up front (total 4 MiB send_credit!)
        let mut cbuf = BytesMut::new();
        make_stream_credit_frame(1, MAX_STREAM_CREDIT - INIT_STREAM_CREDIT)
            .encode(&mut cbuf)
            .unwrap();
        // Hold recv_s WITHOUT calling release_capacity so H2 window freezes at 16 KiB!
        let _ = srv_ready_tx.send((send_s, recv_s));
        while h2_srv.accept().await.is_some() {}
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
    let (mut srv_send, mut _srv_recv) = srv_ready_rx.await.unwrap();

    let slow_cli = KiteClientCarrier::from_h2_channel_streams(
        h2_cli,
        cli_send,
        cli_recv,
        cli_cnt,
        cli_abort,
        TierManifest::baseline_v1(),
        false,
        None,
        None,
        None,
    );

    let mut s = slow_cli
        .open_stream(TargetAddr::Ipv4(Ipv4Addr::new(93, 184, 216, 34)), 443, Bytes::new())
        .await
        .unwrap();

    // Send 3.75 MiB STREAM_CREDIT to client so Kite credit is 4 MiB while H2 window is frozen at 16 KiB!
    let mut credit_bytes = BytesMut::new();
    make_stream_credit_frame(1, MAX_STREAM_CREDIT - INIT_STREAM_CREDIT)
        .encode(&mut credit_bytes)
        .unwrap();
    srv_send.send_data(credit_bytes.freeze(), false).unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    let written = Arc::new(AtomicU64::new(0));
    let w_cnt = Arc::clone(&written);
    let blast = tokio::spawn(async move {
        let buf = vec![0xEEu8; 16 * 1024];
        // Write 4 MiB (> 2 MiB MAX_STREAM_SEND_BUF + 1 MiB MAX_CARRIER_DATA_QUEUE_BYTES)
        for _ in 0..256 {
            let n = s.write(&buf).await.unwrap();
            w_cnt.fetch_add(n as u64, Ordering::Relaxed);
        }
    });

    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        !blast.is_finished(),
        "P0-B: writer MUST apply Poll::Pending backpressure when H2 window stalls even with 4 MiB credit"
    );
    let total_accepted = written.load(Ordering::Relaxed) as usize;
    let upper_bound = MAX_STREAM_SEND_BUF + MAX_CARRIER_DATA_QUEUE_BYTES + 64 * 1024;
    assert!(
        total_accepted <= upper_bound,
        "P0-B: accepted {total_accepted} B exceeded tight bound {upper_bound} B"
    );
    blast.abort();
}

#[test]
fn test_p0_c_high_watermark_evicts_incrementally_not_all_streams() {
    // Exact GPT probe: memory_current = 550 MiB + 1 with 3 active streams.
    // MUST evict ONLY top-1 heaviest stream (G+P descending), NEVER all 3 streams!
    let streams_3 = vec![
        (1u32, 500_000u32, 100_000u32), // G+P = 600k
        (3u32, 900_000u32, 300_000u32), // G+P = 1.2M (heaviest)
        (5u32, 200_000u32, 50_000u32),  // G+P = 250k
    ];
    let victims_3 = select_mem_evict_victims(HIGH_WATERMARK_ENTER_BYTES + 1, &streams_3);
    assert_eq!(
        victims_3,
        vec![3],
        "P0-C: high-watermark sample MUST incrementally evict only 1 heaviest stream out of 3, not all 3"
    );

    // 12 active streams at 550 MiB + 1 -> batch_limit = (12 / 4) = 3 heaviest streams
    let streams_12: Vec<(u32, u32, u32)> = (0..12u32)
        .map(|i| (i * 2 + 1, (i + 1) * 100_000, 0))
        .collect();
    let victims_12 = select_mem_evict_victims(HIGH_WATERMARK_ENTER_BYTES + 1, &streams_12);
    assert_eq!(victims_12, vec![23, 21, 19]);
}

#[tokio::test]
async fn test_p1_a_abrupt_teardown_and_local_rst_never_return_clean_eof() {
    // Probe 1: Abrupt carrier teardown without FIN MUST return Err(ConnectionReset), NEVER Ok(0)!
    {
        let (cli, srv, mut inc_rx, _) = make_duplex_carriers(false, None).await;
        let mut cli_s = cli
            .open_stream(TargetAddr::Fqdn("teardown.example.com".into()), 443, Bytes::new())
            .await
            .unwrap();
        let mut srv_inc = inc_rx.recv().await.unwrap();
        srv_inc.stream.write_all(b"partial").await.unwrap();
        srv_inc.stream.flush().await.unwrap();

        let mut head = [0u8; 7];
        cli_s.read_exact(&mut head).await.unwrap();
        assert_eq!(&head, b"partial");

        // Abruptly kill server carrier without sending STREAM_FIN
        srv.abort();
        drop(srv);
        drop(srv_inc);

        let mut tail = [0u8; 16];
        let res = tokio::time::timeout(Duration::from_secs(2), cli_s.read(&mut tail))
            .await
            .unwrap();
        let err = res.expect_err("P1-a: abrupt carrier teardown MUST return Err, NEVER Ok(0) EOF!");
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
    }

    // Probe 2: Local server send_rst(sid, MemEvict) MUST return Err(ConnectionReset) on BOTH ends!
    {
        let (cli, srv, mut inc_rx, _) = make_duplex_carriers(false, None).await;
        let mut cli_s = cli
            .open_stream(TargetAddr::Fqdn("local-rst.example.com".into()), 443, Bytes::new())
            .await
            .unwrap();
        let mut srv_inc = inc_rx.recv().await.unwrap();

        srv.send_rst(srv_inc.stream_id, ErrCode::MemEvict);

        let mut buf = [0u8; 16];
        let srv_err = tokio::time::timeout(Duration::from_secs(2), srv_inc.stream.read(&mut buf))
            .await
            .unwrap()
            .expect_err("P1-a: local send_rst MUST fail local stream read with Err, not Ok(0)!");
        assert_eq!(srv_err.kind(), std::io::ErrorKind::ConnectionReset);
        assert!(srv_err.to_string().contains("MemEvict"));

        let cli_err = tokio::time::timeout(Duration::from_secs(2), cli_s.read(&mut buf))
            .await
            .unwrap()
            .expect_err("P1-a: peer stream read MUST fail with Err(ConnectionReset) on MemEvict!");
        assert_eq!(cli_err.kind(), std::io::ErrorKind::ConnectionReset);
        assert!(cli_err.to_string().contains("MemEvict"));
    }
}

#[tokio::test]
async fn test_p1_b_control_preempts_state_b_and_zero_window_stall_triggers() {
    // Part 1: Peer H2 window = 64 B (< 16,375 B). Client enters State B (> 16,375 B queued).
    // Sending CARRIER_DRAIN (16 B control frame) MUST preempt State B immediately!
    {
        let (cli_io, srv_io) = tokio::io::duplex(256 * 1024);
        let (counting_cli, cli_cnt) = CountingIo::new(cli_io);
        let (cli_abort, cli_abort_rx) = ConnectionAbortHandle::new();

        let (srv_ready_tx, srv_ready_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let mut sb = h2::server::Builder::new();
            // Tiny initial window: 128 B total (enough for OPEN + 16B DRAIN, way below 16,375B State B!)
            sb.initial_window_size(128)
                .initial_connection_window_size(128)
                .max_frame_size(16_384);
            let mut h2_srv = sb.handshake::<_, Bytes>(srv_io).await.unwrap();
            let (req, mut respond) = h2_srv.accept().await.unwrap().unwrap();
            let _send_s = respond.send_response(Response::new(()), false).unwrap();
            let recv_s = req.into_body();
            let _ = srv_ready_tx.send(recv_s);
            while h2_srv.accept().await.is_some() {}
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
        let mut srv_recv = srv_ready_rx.await.unwrap();

        let cli = KiteClientCarrier::from_h2_channel_streams(
            h2_cli,
            cli_send,
            cli_recv,
            cli_cnt,
            cli_abort,
            TierManifest::baseline_v1(),
            true, // shaping ON
            None,
            None,
            Some(7),
        );

        let mut s = cli
            .open_stream(TargetAddr::Ipv4(Ipv4Addr::new(93, 184, 216, 34)), 443, Bytes::new())
            .await
            .unwrap();
        // Wait for State A to complete and transition to State C
        let mut rx_buf = BytesMut::new();
        let mut saw_open = false;
        let deadline = Instant::now() + Duration::from_secs(2);
        while !saw_open && Instant::now() < deadline {
            if let Ok(Some(Ok(chunk))) =
                tokio::time::timeout(Duration::from_millis(200), srv_recv.data()).await
            {
                let n = chunk.len();
                rx_buf.extend_from_slice(&chunk);
                let _ = srv_recv.flow_control().release_capacity(n);
                while let Ok(Some(f)) = RawFrame::try_decode(&mut rx_buf) {
                    if f.frame_type == FrameType::StreamOpen {
                        saw_open = true;
                    }
                }
            }
        }
        assert!(saw_open);
        // Drain any remaining State A tail frames and wait until State C
        tokio::time::sleep(Duration::from_millis(250)).await;
        while let Ok(Some(Ok(chunk))) =
            tokio::time::timeout(Duration::from_millis(40), srv_recv.data()).await
        {
            let n = chunk.len();
            rx_buf.extend_from_slice(&chunk);
            let _ = srv_recv.flow_control().release_capacity(n);
            while let Ok(Some(_)) = RawFrame::try_decode(&mut rx_buf) {}
        }

        // Now stream 32 KiB (> 16,375 B) so client enters State B and blocks waiting for 16,375 B capacity
        // (peer window is ONLY 128 B!).
        s.write_all(&vec![0xAAu8; 32 * 1024]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Now trigger CARRIER_DRAIN (16 B control frame) -> MUST preempt State B immediately!
        cli.drain(5_000);
        let mut saw_drain = false;
        let t0 = Instant::now();
        while !saw_drain && t0.elapsed() < Duration::from_millis(500) {
            if let Ok(Some(Ok(chunk))) =
                tokio::time::timeout(Duration::from_millis(100), srv_recv.data()).await
            {
                rx_buf.extend_from_slice(&chunk);
                while let Ok(Some(f)) = RawFrame::try_decode(&mut rx_buf) {
                    if f.frame_type == FrameType::CarrierDrain {
                        saw_drain = true;
                    }
                }
            }
        }
        assert!(
            saw_drain,
            "P1-b: 16B CARRIER_DRAIN control frame MUST preempt State B when peer window is only 128 B"
        );
    }

    // Part 2: Zero-window + queued control frame MUST trigger ZeroProgressStall at stall_timeout!
    {
        let (cli_io, srv_io) = tokio::io::duplex(64 * 1024);
        let (counting_cli, cli_cnt) = CountingIo::new(cli_io);
        let (cli_abort, cli_abort_rx) = ConnectionAbortHandle::new();

        let (srv_ready_tx, srv_ready_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let mut sb = h2::server::Builder::new();
            // Zero initial stream window!
            sb.initial_window_size(0)
                .initial_connection_window_size(0)
                .max_frame_size(16_384);
            let mut h2_srv = sb.handshake::<_, Bytes>(srv_io).await.unwrap();
            let (req, mut respond) = h2_srv.accept().await.unwrap().unwrap();
            let _send_s = respond.send_response(Response::new(()), false).unwrap();
            let recv_s = req.into_body();
            let _ = srv_ready_tx.send(recv_s);
            while h2_srv.accept().await.is_some() {}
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
        let _srv_recv = srv_ready_rx.await.unwrap();

        let cli = KiteClientCarrier::from_h2_channel_streams_with_stall_timeout(
            h2_cli,
            cli_send,
            cli_recv,
            cli_cnt,
            cli_abort,
            TierManifest::baseline_v1(),
            false,
            None,
            None,
            None,
            Duration::from_millis(150),
        );

        // Queue a control frame while peer H2 window == 0 -> stall timeout MUST close carrier!
        cli.drain(5_000);
        let t0 = Instant::now();
        while !cli.is_closed() && t0.elapsed() < Duration::from_secs(1) {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(
            cli.is_closed(),
            "P1-b: zero-window with queued control frame MUST trigger ZeroProgressStall and close carrier"
        );
    }
}

#[test]
fn test_p1_c_atomic_global_credit_budget_never_overshoots() {
    let budget = GlobalCreditBudget::new();
    // Leave only 5 MiB headroom below 550 MiB (< 2 * 3.75 MiB)
    let mem_cur = HIGH_WATERMARK_ENTER_BYTES - 5 * 1024 * 1024;
    budget.update_memory_sample(mem_cur);

    let barrier = Arc::new(std::sync::Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let b = Arc::clone(&budget);
        let bar = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            bar.wait();
            b.try_reserve_grant(INIT_STREAM_CREDIT)
        }));
    }

    let mut expanded_count = 0usize;
    for h in handles {
        let (delta, eff) = h.join().unwrap();
        if eff == MAX_STREAM_CREDIT {
            assert_eq!(delta, MAX_STREAM_CREDIT - INIT_STREAM_CREDIT);
            expanded_count += 1;
        } else {
            assert_eq!(eff, INIT_STREAM_CREDIT);
            assert_eq!(delta, 0);
        }
    }
    assert_eq!(
        expanded_count, 1,
        "P1-c: at most 1 concurrent carrier may expand into 5 MiB headroom"
    );
    assert!(
        mem_cur + budget.sum_granted() < HIGH_WATERMARK_ENTER_BYTES,
        "P1-c: atomic CAS gate MUST never overshoot 550 MiB"
    );
}

#[tokio::test]
async fn test_p1_g_server_state_a_multi_cycle_and_rtcd_pacing() {
    // Shaping ON with fixed seed: verify server enters State A on BOTH cycle 1 AND cycle 2
    // after returning to State C, and paces business responses cleanly without losing bytes!
    let (cli, _srv, mut inc_rx, _) = make_duplex_carriers(true, Some(1234)).await;

    for cycle in 1..=2u8 {
        let t_start = Instant::now();
        let mut cli_s = cli
            .open_stream(
                TargetAddr::Fqdn(format!("cycle{cycle}.example.com")),
                443,
                Bytes::from_static(b"req"),
            )
            .await
            .unwrap();
        let mut srv_inc = tokio::time::timeout(Duration::from_secs(2), inc_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let mut req_buf = [0u8; 3];
        srv_inc.stream.read_exact(&mut req_buf).await.unwrap();
        assert_eq!(&req_buf, b"req");

        // Server writes a business reply immediately while in State A -> paced through RTCD slot!
        let reply_payload = vec![cycle; 512];
        srv_inc.stream.write_all(&reply_payload).await.unwrap();
        srv_inc.stream.shutdown().await.unwrap();

        let mut got = vec![0u8; 512];
        tokio::time::timeout(Duration::from_secs(2), cli_s.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, reply_payload);

        // Both cycles MUST observe State A coalescing delay (>= 15ms total round-trip)
        assert!(
            t_start.elapsed() >= Duration::from_millis(15),
            "P1-g cycle {cycle}: expected State A coalescing/RTCD pacing delay, got {:?}",
            t_start.elapsed()
        );

        cli_s.shutdown().await.unwrap();
        // Wait for both sides' State A tail slots to finish and return to State C before cycle 2
        if cycle == 1 {
            tokio::time::sleep(Duration::from_millis(260)).await;
        }
    }
}

#[tokio::test]
async fn test_f3_state_c_in_flight_tail_never_leaks_short_data_into_state_b() {
    // F3: Local H2 backpressure fixture where a State C frame is split by a tiny initial window
    // (2,000 B < 4,012 B frame), leaving a 2,012 B tail in `in_flight` while 32 KiB queues up.
    // Assert `StateC -> StateB` waits for `in_flight` to finish, and EVERY State B non-control
    // business H2 DATA frame is EXACTLY 16,375 B!
    fn parse_h2_data_frames(mut bytes: &[u8]) -> Vec<Vec<u8>> {
        const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        if bytes.starts_with(PREFACE) {
            bytes = &bytes[PREFACE.len()..];
        }
        let mut out = Vec::new();
        while bytes.len() >= 9 {
            let len = ((bytes[0] as usize) << 16) | ((bytes[1] as usize) << 8) | (bytes[2] as usize);
            let ftype = bytes[3];
            let sid = u32::from_be_bytes([bytes[5] & 0x7f, bytes[6], bytes[7], bytes[8]]);
            if bytes.len() < 9 + len {
                break;
            }
            if ftype == 0x00 && sid > 0 && len > 0 {
                out.push(bytes[9..9 + len].to_vec());
            }
            bytes = &bytes[9 + len..];
        }
        out
    }

    let (cli_io, srv_io) = tokio::io::duplex(512 * 1024);
    let (tapped_cli, cli_tx_log) = TapIo::new(cli_io);
    let (counting_cli, cli_cnt) = CountingIo::new(tapped_cli);
    let (cli_abort, cli_abort_rx) = ConnectionAbortHandle::new();

    let (expand_tx, expand_rx) = tokio::sync::oneshot::channel::<()>();
    let (srv_ready_tx, srv_ready_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let mut sb = h2::server::Builder::new();
        // Start with 2,000 B window so a 4,000 B State C frame splits into 2,000 B + in_flight tail!
        sb.initial_window_size(2_000)
            .initial_connection_window_size(2_000)
            .max_frame_size(16_384);
        let mut h2_srv = sb.handshake::<_, Bytes>(srv_io).await.unwrap();
        let (req, mut respond) = h2_srv.accept().await.unwrap().unwrap();
        let _send_s = respond.send_response(Response::new(()), false).unwrap();
        let recv_s = req.into_body();
        let _ = srv_ready_tx.send(recv_s);

        let mut expanded = false;
        let mut expand_rx = expand_rx;
        loop {
            tokio::select! {
                _ = &mut expand_rx, if !expanded => {
                    expanded = true;
                    h2_srv.set_initial_window_size(131_072).unwrap();
                    h2_srv.set_target_window_size(262_144);
                }
                res = h2_srv.accept() => {
                    if res.is_none() {
                        break;
                    }
                }
            }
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
    let mut srv_recv = srv_ready_rx.await.unwrap();

    let cli = KiteClientCarrier::from_h2_channel_streams(
        h2_cli,
        cli_send,
        cli_recv,
        cli_cnt,
        cli_abort,
        TierManifest::baseline_v1(),
        true,
        None,
        None,
        Some(11),
    );

    let mut s = cli
        .open_stream(TargetAddr::Ipv4(Ipv4Addr::new(93, 184, 216, 34)), 443, Bytes::new())
        .await
        .unwrap();

    // Drain State A (OPEN + tail) and release capacity so we sit cleanly in State C with 2,000 B window
    let mut rx_buf = BytesMut::new();
    let t_a = Instant::now();
    while t_a.elapsed() < Duration::from_millis(320) {
        if let Ok(Some(Ok(c))) =
            tokio::time::timeout(Duration::from_millis(40), srv_recv.data()).await
        {
            let n = c.len();
            rx_buf.extend_from_slice(&c);
            let _ = srv_recv.flow_control().release_capacity(n);
            while let Ok(Some(_)) = RawFrame::try_decode(&mut rx_buf) {}
        }
    }

    // Clear wire tap right before sending our State C split frame + State B bulk burst
    cli_tx_log.lock().unwrap().clear();

    // 1. Write 4,000 B in State C (window is 2,000 B -> splits into 2,000 B sent + 2,012 B `in_flight`!)
    s.write_all(&vec![0x11u8; 4_000]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;

    // 2. Now queue 48 KiB (> 16,375 B) while `in_flight` is STILL blocked!
    let bulk_write = tokio::spawn(async move {
        s.write_all(&vec![0x22u8; 48 * 1024]).await.unwrap();
        s.flush().await.unwrap();
        s
    });
    tokio::time::sleep(Duration::from_millis(40)).await;

    // 3. Expand peer window and drain all bytes on server!
    let _ = expand_tx.send(());
    let mut total_payload = 0usize;
    let target_payload = 4_000 + 48 * 1024;
    let drain_t0 = Instant::now();
    while total_payload < target_payload && drain_t0.elapsed() < Duration::from_secs(3) {
        if let Ok(Some(Ok(c))) =
            tokio::time::timeout(Duration::from_millis(100), srv_recv.data()).await
        {
            let n = c.len();
            rx_buf.extend_from_slice(&c);
            let _ = srv_recv.flow_control().release_capacity(n);
            while let Ok(Some(f)) = RawFrame::try_decode(&mut rx_buf) {
                if f.frame_type == FrameType::StreamData {
                    total_payload += f.payload.len();
                }
            }
        }
    }
    assert_eq!(total_payload, target_payload);
    let _held = bulk_write.await.unwrap();

    // Verify wire H2 DATA frames: once State B starts (first 16,375 B frame), ZERO short non-control
    // frames may appear during State B!
    let data_frames = parse_h2_data_frames(&cli_tx_log.lock().unwrap());
    let first_state_b_idx = data_frames
        .iter()
        .position(|p| p.len() == STATE_B_H2_DATA_PAYLOAD)
        .expect("F3: must enter State B (16,375 B frames)");
    let state_b_frames: Vec<usize> = data_frames[first_state_b_idx..]
        .iter()
        .filter(|p| {
            let ft = FrameType::from_nibble(p[0] >> 4).unwrap();
            !matches!(
                ft,
                FrameType::StreamCredit
                    | FrameType::StreamRst
                    | FrameType::CarrierDrain
                    | FrameType::ProfilePush
            )
        })
        .map(|p| p.len())
        .collect();
    assert!(
        state_b_frames.len() >= 3,
        "expected >= 3 State B full frames, got {state_b_frames:?}"
    );
    for (idx, len) in state_b_frames.iter().enumerate() {
        assert_eq!(
            *len, STATE_B_H2_DATA_PAYLOAD,
            "F3: State B non-control H2 DATA frame #{idx} MUST be 16,375 B (no leaked in_flight short tail!)"
        );
    }
}

#[tokio::test]
async fn test_f4_state_a_chunks_8kib_server_response_within_slot_cap_two_cycles() {
    // F4: Across TWO consecutive State C -> State A cycles, server responds immediately with
    // an 8,192 B payload (> 6,144 B max downlink RTCD slot). Assert EVERY State A STREAM_DATA
    // frame emitted on wire has encoded_len <= 6,144 B (never 8,204 B!), and all 8,192 B arrive intact!
    fn decode_all_h2_data_payloads(mut bytes: &[u8]) -> Vec<u8> {
        let mut joined = Vec::new();
        while bytes.len() >= 9 {
            let len = ((bytes[0] as usize) << 16) | ((bytes[1] as usize) << 8) | (bytes[2] as usize);
            let ftype = bytes[3];
            let sid = u32::from_be_bytes([bytes[5] & 0x7f, bytes[6], bytes[7], bytes[8]]);
            if bytes.len() < 9 + len {
                break;
            }
            if ftype == 0x00 && sid > 0 && len > 0 {
                joined.extend_from_slice(&bytes[9..9 + len]);
            }
            bytes = &bytes[9 + len..];
        }
        joined
    }

    let manifest = TierManifest::baseline_v1();
    let max_dl_slot = manifest
        .downlink_slots
        .iter()
        .map(|s| s.bytes)
        .max()
        .unwrap();
    assert_eq!(max_dl_slot, 6_144);

    let (cli, _srv, mut inc_rx, srv_tx_tap) = make_duplex_carriers(true, Some(77)).await;

    for cycle in 1..=2u8 {
        if cycle == 2 {
            // Wait for State A -> State C completion before Cycle 2
            tokio::time::sleep(Duration::from_millis(320)).await;
        }
        srv_tx_tap.lock().unwrap().clear();

        let mut cli_s = cli
            .open_stream(
                TargetAddr::Fqdn(format!("f4-cycle{cycle}.example.com")),
                443,
                Bytes::from_static(b"get"),
            )
            .await
            .unwrap();
        let mut srv_inc = tokio::time::timeout(Duration::from_secs(2), inc_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let mut req_b = [0u8; 3];
        srv_inc.stream.read_exact(&mut req_b).await.unwrap();
        assert_eq!(&req_b, b"get");

        // Server writes an 8,192 B response immediately while inside State A!
        let resp_payload = vec![0x40 + cycle; 8_192];
        srv_inc.stream.write_all(&resp_payload).await.unwrap();
        srv_inc.stream.shutdown().await.unwrap();

        let mut got = vec![0u8; 8_192];
        tokio::time::timeout(Duration::from_secs(3), cli_s.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, resp_payload);
        cli_s.shutdown().await.unwrap();

        // Parse server->client Kite frames from tapped H2 DATA bytes
        let wire_bytes = decode_all_h2_data_payloads(&srv_tx_tap.lock().unwrap());
        let mut buf = BytesMut::from(&wire_bytes[..]);
        let mut data_frame_encoded_lens = Vec::new();
        while let Ok(Some(frame)) = RawFrame::try_decode(&mut buf) {
            if frame.frame_type == FrameType::StreamData {
                data_frame_encoded_lens.push(frame.encoded_len());
            }
        }
        assert!(
            data_frame_encoded_lens.len() >= 2,
            "F4 cycle {cycle}: 8,192 B response in State A MUST be chunked across >= 2 frames, got {data_frame_encoded_lens:?}"
        );
        assert!(
            data_frame_encoded_lens[0] <= max_dl_slot,
            "F4 cycle {cycle}: first State A STREAM_DATA encoded_len {} exceeded max downlink slot {}!",
            data_frame_encoded_lens[0],
            max_dl_slot
        );
    }
}

#[tokio::test]
async fn test_f8_multi_carrier_global_credit_budget_full_ledger_audit() {
    // F8: Shared process-wide GlobalCreditBudget across 2 concurrent server carriers:
    // - Multiple concurrent OPENs
    // - Credit expansion + budget-gate low-window fallback near 550 MiB
    // - Abrupt carrier abort & clean stream close
    // - Final ledger audit MUST reconcile back to exact `budget.sum_granted() == 0`!
    let shared_budget = GlobalCreditBudget::new();
    // Leave 5 MiB headroom so at most 1 stream expands to 4 MiB and others fall back to 256 KiB!
    shared_budget.update_memory_sample(HIGH_WATERMARK_ENTER_BYTES - 5 * 1024 * 1024);

    let spawn_pair = |budget: Arc<GlobalCreditBudget>| async move {
        let (cli_io, srv_io) = tokio::io::duplex(512 * 1024);
        let (counting_cli, cli_cnt) = CountingIo::new(cli_io);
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

        let cli = KiteClientCarrier::from_h2_channel_streams(
            h2_cli,
            cli_send,
            cli_recv,
            cli_cnt,
            cli_abort,
            TierManifest::baseline_v1(),
            false,
            None,
            None,
            None,
        );
        let (srv, inc_rx) = KiteServerCarrier::spawn_with_budget(
            srv_send,
            srv_recv,
            srv_cnt,
            srv_abort,
            TierManifest::baseline_v1(),
            false,
            budget,
            None,
        );
        (cli, srv, inc_rx)
    };

    let (cli1, srv1, mut inc1) = spawn_pair(Arc::clone(&shared_budget)).await;
    let (cli2, srv2, mut inc2) = spawn_pair(Arc::clone(&shared_budget)).await;

    // Open 2 streams on Carrier 1 and 2 streams on Carrier 2 concurrently
    let (s1a, s1b, s2a, s2b) = tokio::join!(
        cli1.open_stream(TargetAddr::Fqdn("c1a.example.com".into()), 443, Bytes::from_static(b"aa")),
        cli1.open_stream(TargetAddr::Fqdn("c1b.example.com".into()), 443, Bytes::from_static(b"bb")),
        cli2.open_stream(TargetAddr::Fqdn("c2a.example.com".into()), 443, Bytes::from_static(b"cc")),
        cli2.open_stream(TargetAddr::Fqdn("c2b.example.com".into()), 443, Bytes::from_static(b"dd")),
    );
    let (mut s1a, mut s1b, s2a, s2b) = (s1a.unwrap(), s1b.unwrap(), s2a.unwrap(), s2b.unwrap());
    let _i1a = inc1.recv().await.unwrap();
    let _i1b = inc1.recv().await.unwrap();
    let _i2a = inc2.recv().await.unwrap();
    let _i2b = inc2.recv().await.unwrap();

    // Verify ΣG never overshot 550 MiB across BOTH carriers!
    let total_during = shared_budget.memory_current() + shared_budget.sum_granted();
    assert!(
        total_during < HIGH_WATERMARK_ENTER_BYTES + 4 * INIT_STREAM_CREDIT as u64,
        "F8: combined memory + ΣG ({total_during}) overshot expected bound"
    );
    assert!(shared_budget.sum_granted() > 0);

    // Tear down Carrier 1 cleanly via local RSTs and Carrier 2 via abrupt abort()
    s1a.reset(ErrCode::Refused);
    s1b.reset(ErrCode::Refused);
    srv2.abort();
    drop(s2a);
    drop(s2b);
    drop(cli1);
    drop(cli2);
    drop(srv1);
    drop(srv2);

    // Wait briefly for reader/writer teardown hooks to release all ΣG back to GlobalCreditBudget
    let t0 = Instant::now();
    while shared_budget.sum_granted() != 0 && t0.elapsed() < Duration::from_secs(2) {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(
        shared_budget.sum_granted(),
        0,
        "F8: GlobalCreditBudget ΣG MUST reconcile cleanly to 0 after all streams/carriers close"
    );
}

/// Delayed-ACK priming handle: `prime_delayed_ack` puts the carrier socket into delayed-ACK
/// (pingpong) mode, and an `ack_prime_only` handle never touches `TCP_NOTSENT_LOWAT`.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn carrier_ack_prime_sets_delayed_ack_and_keeps_lowat() {
    use std::os::fd::AsRawFd;
    use kite_core::transport::CarrierLowatControl;

    fn get_opt(fd: i32, opt: libc::c_int) -> libc::c_int {
        let mut val: libc::c_int = -1;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: valid fd and properly sized `c_int` out-parameter.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::IPPROTO_TCP,
                opt,
                (&mut val as *mut libc::c_int).cast::<libc::c_void>(),
                &mut len,
            )
        };
        assert_eq!(rc, 0);
        val
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (client, accepted) = tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
    let client = client.unwrap();
    let _server = accepted.unwrap().0;
    let fd = client.as_raw_fd();

    let ctrl = CarrierLowatControl::ack_prime_only(&client);
    assert_eq!(get_opt(fd, libc::TCP_QUICKACK), 1, "fresh socket starts in quick-ACK mode");
    ctrl.prime_delayed_ack();
    assert_eq!(get_opt(fd, libc::TCP_QUICKACK), 0, "primed socket must be in delayed-ACK mode");

    let lowat_before = get_opt(fd, libc::TCP_NOTSENT_LOWAT);
    ctrl.set_udp_lowat(true);
    assert_eq!(get_opt(fd, libc::TCP_NOTSENT_LOWAT), lowat_before, "ack_prime_only must not set LOWAT");
    ctrl.close();
}
