//! Kite v1.1 (`Version = 0x02`) unit & integration tests covering:
//! - Frozen Appendix A-v1.1 `Version = 0x02` KAT vectors + Option B 3-RTT `POST` / `ETag`
//! - P0-2 `CountingIo` vectored write (single `16,384 B` write eliminating `1041/15377` alternation)
//! - K-1 half-closed stream drop reclaiming slot & sending `STREAM_RST`
//! - K-7 8-concurrent-stream multi-round stress with low-overhead shaping ON & OFF
//! - v1.1 `UdpRecord` codec, IPv4-mapped canonicalization, S->C FQDN rejection, 32 KiB/250 ms queue,
//!   15s send-stall detection, and `FLAG_UDP` Step 1 version/frame enforcement
//! - P0-1 Chrome & Safari `http2 0.5.20` wire `SETTINGS` order/values & `WINDOW_UPDATE` verification

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use http::{Method, Request, Response};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use kite_core::credit::GlobalCreditBudget;
use kite_core::crypto::{
    compute_server_mac_for_version, decode_one_step_etag, encode_one_step_etag,
    open_auth_token_with_method, seal_auth_token_deterministic_with_options,
    verify_server_mac_for_version, x25519_public_from_secret,
};
use kite_core::frame::{FLAG_UDP, FrameError, RawFrame, TargetAddr, make_udp_stream_open_frame};
use kite_core::scheduler::TierManifest;
use kite_core::tls_profile::{
    CHROME_H2_CONN_WINDOW_SIZE, CHROME_H2_HEADER_TABLE_SIZE, CHROME_H2_INITIAL_WINDOW_SIZE,
    CHROME_H2_MAX_HEADER_LIST_SIZE, ClientFingerprint, SAFARI_H2_CONN_WINDOW_SIZE,
    SAFARI_H2_INITIAL_WINDOW_SIZE, SAFARI_H2_MAX_CONCURRENT_STREAMS,
    build_h2_client_builder_for_fingerprint,
};
use kite_core::transport::{
    ConnectionAbortHandle, CountingIo, KiteClientCarrier, KiteServerCarrier,
    build_h2_client_builder, build_h2_server_builder,
};
use kite_core::udp::{
    MAX_UDP_DGRAM_LEN, UdpBoundedQueue, UdpCodecError, UdpPacket, UdpRecordDecoder,
};
use kite_core::validator::{CarrierValidator, EndpointRole, ValidationAction};
use kite_core::{
    PATH_SYNC_CHANNEL, PATH_SYNC_SESSION, PROTOCOL_VERSION, PROTOCOL_VERSION_V1_1,
};

#[test]
fn test_v1_1_kat_version_0x02_auth_and_option_b_etag() {
    let srv_priv: [u8; 32] = hex::decode(
        "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
    )
    .unwrap()
    .try_into()
    .unwrap();
    let srv_pub = x25519_public_from_secret(&srv_priv);
    let ek_priv: [u8; 32] = hex::decode(
        "303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
    )
    .unwrap()
    .try_into()
    .unwrap();
    let user_id: [u8; 8] = hex::decode("0102030405060708").unwrap().try_into().unwrap();
    let user_secret: [u8; 32] = hex::decode(
        "505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f",
    )
    .unwrap()
    .try_into()
    .unwrap();
    let nonce_auth: [u8; 12] = hex::decode("707172737475767778797a7b")
        .unwrap()
        .try_into()
        .unwrap();
    let tls_binding: [u8; 32] = hex::decode(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    )
    .unwrap()
    .try_into()
    .unwrap();
    let timestamp = 1_765_000_000u32;

    // 1. Frozen Appendix A-v1.1 GET /v1/sync/session Version = 0x02 exact KAT vectors
    let sealed = seal_auth_token_deterministic_with_options(
        1,
        &srv_pub,
        &ek_priv,
        &user_id,
        &user_secret,
        &nonce_auth,
        timestamp,
        "GET",
        "sync.example.com",
        PATH_SYNC_SESSION,
        &tls_binding,
        PROTOCOL_VERSION_V1_1,
    )
    .unwrap();
    assert_eq!(
        hex::encode(&sealed.raw_token[69..92]),
        "e56fe819c75e67d4e711785d3bdb5c56e4631e1e0a20e7"
    );
    assert_eq!(
        sealed.auth_token_123,
        "ATTkLUr175SgejqEIBuInUzRp0PLJ7EbahBDio_rjlhHQM54T8iwcEahmm10ujidRoVBEruA1kOkcHFyc3R1dnd4eXp75W_oGcdeZ9TnEXhdO9tcVuRjHh4KIOc"
    );

    let opened = open_auth_token_with_method(
        "GET",
        &sealed.auth_token_123,
        "sync.example.com",
        PATH_SYNC_SESSION,
        &tls_binding,
        timestamp as u64,
        |ep| (ep == 1).then_some(srv_priv),
        |uid| (*uid == user_id).then_some(user_secret),
    )
    .unwrap();
    assert_eq!(opened.version, PROTOCOL_VERSION_V1_1);

    let session_token_43 = "A".repeat(43);
    let session_token_43 = session_token_43.as_str();
    let (mac_raw, mac_b64) = compute_server_mac_for_version(
        PROTOCOL_VERSION_V1_1,
        &opened.k_srv.0,
        &opened.aad_common,
        session_token_43,
    );
    assert_eq!(
        hex::encode(mac_raw),
        "863b11e8848c4942bb7d44ff8213fe75e658c486b2a79bcbff054b321cf495e5"
    );
    assert_eq!(mac_b64, "hjsR6ISMSUK7fUT_ghP-deZYxIayp5vL_wVLMhz0leU");
    // Cross-version mac MUST fail verification!
    assert!(
        verify_server_mac_for_version(
            PROTOCOL_VERSION,
            &sealed.k_srv.0,
            &sealed.aad_common,
            session_token_43,
            &mac_b64,
        )
        .is_err()
    );
    verify_server_mac_for_version(
        PROTOCOL_VERSION_V1_1,
        &sealed.k_srv.0,
        &sealed.aad_common,
        session_token_43,
        &mac_b64,
    )
    .unwrap();

    // 2. Option B 3-RTT POST /v1/sync/channel token + ETag roundtrip
    let sealed_post = seal_auth_token_deterministic_with_options(
        1,
        &srv_pub,
        &ek_priv,
        &user_id,
        &user_secret,
        &nonce_auth,
        timestamp,
        "POST",
        "sync.example.com",
        PATH_SYNC_CHANNEL,
        &tls_binding,
        PROTOCOL_VERSION_V1_1,
    )
    .unwrap();
    let opened_post = open_auth_token_with_method(
        "POST",
        &sealed_post.auth_token_123,
        "sync.example.com",
        PATH_SYNC_CHANNEL,
        &tls_binding,
        timestamp as u64,
        |ep| (ep == 1).then_some(srv_priv),
        |uid| (*uid == user_id).then_some(user_secret),
    )
    .unwrap();
    assert_eq!(opened_post.version, PROTOCOL_VERSION_V1_1);

    // Version 0x01 MUST be rejected on Option B POST!
    let sealed_v1_post = seal_auth_token_deterministic_with_options(
        1,
        &srv_pub,
        &ek_priv,
        &user_id,
        &user_secret,
        &nonce_auth,
        timestamp,
        "POST",
        "sync.example.com",
        PATH_SYNC_CHANNEL,
        &tls_binding,
        PROTOCOL_VERSION,
    )
    .unwrap();
    assert!(
        open_auth_token_with_method(
            "POST",
            &sealed_v1_post.auth_token_123,
            "sync.example.com",
            PATH_SYNC_CHANNEL,
            &tls_binding,
            timestamp as u64,
            |ep| (ep == 1).then_some(srv_priv),
            |uid| (*uid == user_id).then_some(user_secret),
        )
        .is_err()
    );

    let (_, post_mac) = compute_server_mac_for_version(
        PROTOCOL_VERSION_V1_1,
        &opened_post.k_srv.0,
        &opened_post.aad_common,
        session_token_43,
    );
    let etag = encode_one_step_etag(session_token_43, &post_mac).unwrap();
    let (tok_out, sig_out) = decode_one_step_etag(&etag).unwrap();
    assert_eq!(tok_out.as_str(), session_token_43);
    assert_eq!(sig_out, post_mac);
}

struct VectoredRecorder {
    write_calls: Arc<Mutex<Vec<usize>>>,
}

impl AsyncRead for VectoredRecorder {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for VectoredRecorder {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.write_calls.lock().unwrap().push(buf.len());
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let total: usize = bufs.iter().map(|b| b.len()).sum();
        self.write_calls.lock().unwrap().push(total);
        Poll::Ready(Ok(total))
    }
}

#[tokio::test]
async fn test_v1_1_p0_2_counting_io_vectored_write_prevents_1041_15377_split() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let rec = VectoredRecorder {
        write_calls: Arc::clone(&calls),
    };
    let (mut cio, counter) = CountingIo::new(rec);
    assert!(
        cio.is_write_vectored(),
        "CountingIo MUST preserve is_write_vectored() == true"
    );

    // Simulate h2's 1024 B + 15360 B chained buffer for a full 16,384 B H2 DATA frame
    let a = vec![0xAAu8; 1024];
    let b = vec![0xBBu8; 15360];
    let bufs = [io::IoSlice::new(&a), io::IoSlice::new(&b)];
    let written = std::future::poll_fn(|cx| Pin::new(&mut cio).poll_write_vectored(cx, &bufs))
        .await
        .unwrap();
    assert_eq!(written, 16_384);
    assert_eq!(counter.load(std::sync::atomic::Ordering::Relaxed), 16_384);
    assert_eq!(
        *calls.lock().unwrap(),
        vec![16_384],
        "MUST coalesce 1024+15360 into a single 16,384 B vectored write (no 1041/15377 split!)"
    );
}

async fn make_duplex_v1_1_carriers(
    shaping: bool,
) -> (
    KiteClientCarrier,
    KiteServerCarrier,
    tokio::sync::mpsc::UnboundedReceiver<kite_core::transport::IncomingKiteStream>,
) {
    let (cli_io, srv_io) = tokio::io::duplex(4 * 1024 * 1024);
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

    let manifest = TierManifest::v1_1_low_overhead();
    let cli = KiteClientCarrier::from_h2_channel_streams_with_version(
        h2_cli,
        cli_send,
        cli_recv,
        cli_cnt,
        cli_abort,
        manifest.clone(),
        shaping,
        None,
        None,
        Some(42),
        Duration::from_secs(10),
        PROTOCOL_VERSION_V1_1,
    );
    let (srv, inc_rx) = KiteServerCarrier::spawn_with_version(
        srv_send,
        srv_recv,
        srv_cnt,
        srv_abort,
        manifest,
        shaping,
        GlobalCreditBudget::new(),
        Some(99),
        Duration::from_secs(10),
        PROTOCOL_VERSION_V1_1,
    );
    (cli, srv, inc_rx)
}

#[tokio::test]
async fn test_v1_1_k1_half_closed_drop_reclaims_slot_and_resets_peer() {
    let (cli, _srv, mut inc_rx) = make_duplex_v1_1_carriers(false).await;
    let mut cli_s = cli
        .open_stream(TargetAddr::Ipv4(Ipv4Addr::new(93, 184, 216, 34)), 80, Bytes::new())
        .await
        .unwrap();
    let mut srv_inc = inc_rx.recv().await.unwrap();

    // Client sends HTTP GET and calls shutdown() (half-closing write side, write_closed = true)
    cli_s.write_all(b"GET /big HTTP/1.1\r\n\r\n").await.unwrap();
    cli_s.shutdown().await.unwrap();
    let mut req_buf = [0u8; 21];
    srv_inc.stream.read_exact(&mut req_buf).await.unwrap();

    assert_eq!(cli.active_and_reserved_streams(), 1);

    // Client cancels and drops KiteStream BEFORE receiving peer FIN!
    drop(cli_s);

    // K-1 fix: Client slot MUST drop to 0 immediately AND server write/read MUST receive ConnectionReset!
    assert_eq!(
        cli.active_and_reserved_streams(),
        0,
        "K-1: dropping half-closed KiteStream MUST reclaim active slot immediately"
    );

    let srv_res: io::Result<()> = tokio::time::timeout(Duration::from_secs(3), async {
        let mut buf = [0u8; 64];
        loop {
            match srv_inc.stream.read(&mut buf).await {
                Ok(0) => {
                    // Server may first see client's FIN before RST arrives; keep writing until RST!
                    if let Err(e) = srv_inc.stream.write_all(&[0x55u8; 1024]).await {
                        return Err(e);
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Ok(_) => {}
                Err(e) => return Err(e),
            }
        }
    })
    .await
    .expect("K-1: server MUST observe client RST after half-closed drop");
    assert!(srv_res.is_err());
}

#[tokio::test]
async fn test_v1_1_k7_eight_concurrent_downloads_multi_round_shaping_on_and_off() {
    for shaping in [false, true] {
        let (cli, _srv, mut inc_rx) = make_duplex_v1_1_carriers(shaping).await;

        // Server echoes 256 KiB per incoming stream
        const PAYLOAD_BYTES: usize = 256 * 1024;
        tokio::spawn(async move {
            while let Some(mut inc) = inc_rx.recv().await {
                tokio::spawn(async move {
                    let mut tag = [0u8; 4];
                    if inc.stream.read_exact(&mut tag).await.is_ok() {
                        let block = vec![tag[0]; 16 * 1024];
                        let mut sent = 0usize;
                        while sent < PAYLOAD_BYTES {
                            if inc.stream.write_all(&block).await.is_err() {
                                return;
                            }
                            sent += block.len();
                        }
                        let _ = inc.stream.flush().await;
                        let _ = inc.stream.shutdown().await;
                        // Drain peer FIN so drop sees clean bilateral EOF (matching copy_bidirectional)
                        let mut eof_buf = [0u8; 16];
                        let _ = inc.stream.read(&mut eof_buf).await;
                    }
                });
            }
        });

        // 3 rounds x 8 concurrent streams = 24 concurrent downloads per mode
        for round in 0..3u8 {
            let mut tasks = Vec::new();
            for idx in 0..8u8 {
                let c = cli.clone();
                tasks.push(tokio::spawn(async move {
                    let mut s = c
                        .open_stream(
                            TargetAddr::Fqdn(format!("r{round}-s{idx}.example.com")),
                            443,
                            Bytes::new(),
                        )
                        .await
                        .unwrap();
                    let marker = round * 16 + idx + 1;
                    s.write_all(&[marker, 0, 0, 0]).await.unwrap();
                    s.shutdown().await.unwrap();
                    let mut got = Vec::with_capacity(PAYLOAD_BYTES);
                    s.read_to_end(&mut got).await.unwrap();
                    assert_eq!(got.len(), PAYLOAD_BYTES);
                    assert!(got.iter().all(|&b| b == marker));
                }));
            }
            for t in tasks {
                tokio::time::timeout(Duration::from_secs(15), t)
                    .await
                    .unwrap_or_else(|_| panic!("K-7 stall detected (shaping={shaping}, round={round})"))
                    .unwrap();
            }
        }
    }
}

#[test]
fn test_v1_1_udp_codec_queue_and_flag_validation() {
    // 1. IPv4-mapped IPv6 canonicalization + FQDN roundtrip
    let mapped = UdpPacket {
        addr: TargetAddr::Ipv6("::ffff:93.184.216.34".parse::<Ipv6Addr>().unwrap()),
        port: 53,
        payload: Bytes::from_static(b"dns-query"),
    };
    let wire = mapped.encode_to_bytes().unwrap();
    assert_eq!(wire[0], 0x01, "::ffff:a.b.c.d MUST canonicalize to AddrType=0x01");
    let mut dec_s2c = UdpRecordDecoder::new(false);
    dec_s2c.push_bytes(&wire);
    let (decoded, wlen) = dec_s2c.try_decode_next().unwrap().unwrap();
    assert_eq!(wlen, wire.len());
    assert_eq!(decoded.addr, TargetAddr::Ipv4(Ipv4Addr::new(93, 184, 216, 34)));
    assert_eq!(decoded.port, 53);
    assert_eq!(decoded.payload, Bytes::from_static(b"dns-query"));

    // 2. FQDN allowed C->S, forbidden S->C!
    let fqdn_pkt = UdpPacket {
        addr: TargetAddr::Fqdn("dns.google".to_string()),
        port: 53,
        payload: Bytes::from_static(b"q"),
    };
    let fqdn_wire = fqdn_pkt.encode_to_bytes().unwrap();
    let mut dec_c2s = UdpRecordDecoder::new(true);
    dec_c2s.push_bytes(&fqdn_wire);
    assert_eq!(dec_c2s.try_decode_next().unwrap().unwrap().0, fqdn_pkt);

    let mut dec_s2c_bad = UdpRecordDecoder::new(false);
    dec_s2c_bad.push_bytes(&fqdn_wire);
    assert_eq!(
        dec_s2c_bad.try_decode_next(),
        Err(UdpCodecError::FqdnForbiddenS2C)
    );

    // 3. Reject Port == 0 and DgramLen > 16,000
    assert_eq!(
        UdpPacket {
            addr: TargetAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1)),
            port: 0,
            payload: Bytes::from_static(b"x"),
        }
        .encode_to_bytes(),
        Err(UdpCodecError::ZeroPort)
    );
    assert_eq!(
        UdpPacket {
            addr: TargetAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1)),
            port: 53,
            payload: Bytes::from(vec![0u8; MAX_UDP_DGRAM_LEN + 1]),
        }
        .encode_to_bytes(),
        Err(UdpCodecError::DgramTooLarge(MAX_UDP_DGRAM_LEN + 1))
    );

    // 4. Bounded 32 KiB / 250 ms head-drop queue + 15s send-stall detection (P0-1, P0-2)
    let t0 = Instant::now();
    let mut q = UdpBoundedQueue::new();
    let mut total_dropped = 0usize;
    for i in 0..10u8 {
        total_dropped += q.push_record(Bytes::from(vec![i; 8 * 1024]), t0);
    }
    assert!(q.total_bytes() <= 32 * 1024);
    assert!(total_dropped >= 6);
    assert!(!q.is_send_stalled(t0 + Duration::from_secs(14), Duration::from_secs(15)));
    assert!(q.is_send_stalled(t0 + Duration::from_secs(15), Duration::from_secs(15)));
    // Age expiry after 250ms drops stale packets cleanly
    assert_eq!(q.pop_fresh(t0 + Duration::from_millis(260)), None);
    assert!(q.is_empty());

    // 5. FLAG_UDP rejected on Version = 0x01 (Step 1 fatal) and on non-OPEN in Version = 0x02!
    let open = kite_core::frame::StreamOpenPayload {
        addr: TargetAddr::Ipv4(Ipv4Addr::new(8, 8, 8, 8)),
        port: 53,
        initial_payload: Bytes::new(),
    };
    let udp_open_frame = make_udp_stream_open_frame(1, &open, 0).unwrap();
    assert_eq!(udp_open_frame.flags & FLAG_UDP, FLAG_UDP);
    let mut wire_buf = BytesMut::new();
    udp_open_frame.encode(&mut wire_buf).unwrap();

    // Version 0x01 decode rejects FLAG_UDP immediately
    let mut b_v1 = wire_buf.clone();
    assert!(matches!(
        RawFrame::try_decode_for_version(&mut b_v1, PROTOCOL_VERSION),
        Err(FrameError::ReservedFlagSet(_))
    ));
    // Version 0x02 decode accepts FLAG_UDP on STREAM_OPEN
    let mut b_v2 = wire_buf;
    let decoded_v2 = RawFrame::try_decode_for_version(&mut b_v2, PROTOCOL_VERSION_V1_1)
        .unwrap()
        .unwrap();
    // Validator on v1.0 rejects FLAG_UDP as ConnectionFatal; v1.1 accepts as StreamOpened { is_udp: true }
    let mut val_v1 = CarrierValidator::new_with_version(EndpointRole::Server, None, PROTOCOL_VERSION);
    assert!(matches!(
        val_v1.validate_frame(decoded_v2.clone(), Instant::now(), 1_765_000_000),
        ValidationAction::ConnectionFatal(_)
    ));
    let mut val_v2 =
        CarrierValidator::new_with_version(EndpointRole::Server, None, PROTOCOL_VERSION_V1_1);
    assert!(matches!(
        val_v2.validate_frame(decoded_v2, Instant::now(), 1_765_000_000),
        ValidationAction::StreamOpened {
            stream_id: 1,
            is_udp: true,
            ..
        }
    ));
}

#[tokio::test]
async fn test_v1_1_p0_1_chrome_and_safari_h2_wire_settings_order_and_window_update() {
    for (fp, expected_settings, expected_wu) in [
        (
            ClientFingerprint::Chrome,
            vec![
                (1u16, CHROME_H2_HEADER_TABLE_SIZE),
                (2u16, 0u32),
                (4u16, CHROME_H2_INITIAL_WINDOW_SIZE),
                (6u16, CHROME_H2_MAX_HEADER_LIST_SIZE),
            ],
            CHROME_H2_CONN_WINDOW_SIZE - 65_535,
        ),
        (
            ClientFingerprint::Safari,
            vec![
                (2u16, 0u32),
                (3u16, SAFARI_H2_MAX_CONCURRENT_STREAMS),
                (4u16, SAFARI_H2_INITIAL_WINDOW_SIZE),
                (9u16, 1u32),
            ],
            SAFARI_H2_CONN_WINDOW_SIZE - 65_535,
        ),
    ] {
        let (cli_io, mut srv_io) = tokio::io::duplex(64 * 1024);
        let builder = build_h2_client_builder_for_fingerprint(fp);
        let cli_task = tokio::spawn(async move {
            let (_sr, conn) = builder.handshake::<_, Bytes>(cli_io).await.unwrap();
            let _ = conn.await;
        });

        // Read 24-byte H2 preface
        let mut preface = [0u8; 24];
        srv_io.read_exact(&mut preface).await.unwrap();
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");

        // Frame 1: SETTINGS (type 0x04)
        let mut hdr = [0u8; 9];
        srv_io.read_exact(&mut hdr).await.unwrap();
        let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
        assert_eq!(hdr[3], 0x04, "first frame must be SETTINGS for {fp:?}");
        let mut payload = vec![0u8; len];
        srv_io.read_exact(&mut payload).await.unwrap();

        let mut got_settings = Vec::new();
        for chunk in payload.chunks_exact(6) {
            let id = u16::from_be_bytes([chunk[0], chunk[1]]);
            let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
            got_settings.push((id, val));
        }
        assert_eq!(
            got_settings, expected_settings,
            "H2 SETTINGS order & values MUST match {fp:?} browser profile byte-for-byte!"
        );

        // Frame 2: Connection WINDOW_UPDATE (type 0x08)
        srv_io.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[3], 0x08, "second frame must be WINDOW_UPDATE for {fp:?}");
        let mut wu_payload = [0u8; 4];
        srv_io.read_exact(&mut wu_payload).await.unwrap();
        let wu_inc = u32::from_be_bytes(wu_payload) & 0x7FFF_FFFF;
        assert_eq!(
            wu_inc, expected_wu,
            "H2 connection WINDOW_UPDATE MUST match {fp:?} browser profile!"
        );

        cli_task.abort();
    }
}
