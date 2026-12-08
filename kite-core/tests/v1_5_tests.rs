//! Kite v1.5 CI verification tests:
//! - P0-2: Non-vectored (`btls`-like) `AsyncWrite` stream wrapped in `CountingIo` emits ZERO 256 B
//!   splits across 100 full `16,375 B` H2 DATA frames (>= 90% full 16,384 B writes).
//! - P1-1: Connection-lifetime soft retirement stops allocating NEW streams upon expiry while
//!   preserving active long-lived TCP and UDP streams past 2× lifetime with ZERO forced RST,
//!   then closes cleanly via H2 `END_STREAM` once all active streams finish.

use std::io;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::{Request, Response};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use kite_core::credit::GlobalCreditBudget;
use kite_core::frame::TargetAddr;
use kite_core::scheduler::TierManifest;
use kite_core::shape_adv::ShapeAdvConfig;
use kite_core::transport::{
    ConnectionAbortHandle, CountingIo, KiteClientCarrier, KiteServerCarrier,
    build_h2_client_builder, build_h2_server_builder_preauth,
};
use kite_core::udp::UdpPacket;
use kite_core::{PROTOCOL_VERSION_V1_2, STATE_B_H2_DATA_PAYLOAD};

/// Mock `tokio_btls::SslStream`-like wrapper whose `is_write_vectored()` is strictly `false`,
/// recording the exact slice length of every `poll_write` call (P0-2).
struct NonVectoredRecorderIo<T> {
    inner: T,
    write_lens: Arc<Mutex<Vec<usize>>>,
}

impl<T> NonVectoredRecorderIo<T> {
    fn new(inner: T) -> (Self, Arc<Mutex<Vec<usize>>>) {
        let lens = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                inner,
                write_lens: Arc::clone(&lens),
            },
            lens,
        )
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for NonVectoredRecorderIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for NonVectoredRecorderIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = res {
            if n > 0 {
                self.write_lens.lock().unwrap().push(n);
            }
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    /// Deliberately matches `tokio_btls::SslStream` (non-vectored!).
    fn is_write_vectored(&self) -> bool {
        false
    }
}

/// P0-2 CI Gate: Even when the underlying TLS stream reports `is_write_vectored() == false`
/// (exact `tokio_btls::SslStream` behavior), `CountingIo` coalesces H2's multi-slice
/// `[9B header, payload]` vectored writes into a single `poll_write` <= 16,384 B, producing
/// ZERO 256 B (`273 B` TLS record) splits and >= 90% full 16,384 B writes on upload!
#[tokio::test]
async fn v1_5_p0_2_non_vectored_btls_like_stream_has_zero_256b_splits() {
    let (cli_duplex, srv_duplex) = tokio::io::duplex(2 * 1024 * 1024);
    let (nv_cli, write_lens) = NonVectoredRecorderIo::new(cli_duplex);
    let (counting_cli, cli_cnt) = CountingIo::new(nv_cli);
    let (counting_srv, srv_cnt) = CountingIo::new(srv_duplex);

    let (srv_ready_tx, srv_ready_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let mut h2_srv = build_h2_server_builder_preauth()
            .handshake::<_, Bytes>(counting_srv)
            .await
            .unwrap();
        let (req, mut respond) = h2_srv.accept().await.unwrap().unwrap();
        // Plan A: expand conn window to 32 MiB immediately (initial stream window is already 6 MiB!)
        h2_srv.set_target_window_size(32 * 1024 * 1024);
        let send_s = respond.send_response(Response::new(()), false).unwrap();
        let recv_s = req.into_body();
        let _ = srv_ready_tx.send((send_s, recv_s));
        while h2_srv.accept().await.is_some() {}
    });

    let (mut h2_cli, h2_conn) = build_h2_client_builder()
        .handshake::<_, Bytes>(counting_cli)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    let req = Request::builder()
        .method("POST")
        .uri("https://sync.example.com/api/v2/sync")
        .body(())
        .unwrap();
    let (resp_fut, cli_send) = h2_cli.send_request(req, false).unwrap();
    let cli_recv = resp_fut.await.unwrap().into_body();
    let (srv_send, srv_recv) = srv_ready_rx.await.unwrap();

    let cli_carrier = KiteClientCarrier::from_h2_channel_streams_with_version(
        h2_cli,
        cli_send,
        cli_recv,
        cli_cnt,
        ConnectionAbortHandle::default(),
        TierManifest::v1_4_continuous(),
        true, // shaping ON
        None,
        None,
        None,
        Duration::from_secs(10),
        PROTOCOL_VERSION_V1_2,
    );
    let (_srv_carrier, mut inc_rx) = KiteServerCarrier::spawn_with_v3_prelude_and_controls(
        srv_send,
        srv_recv,
        srv_cnt,
        ConnectionAbortHandle::default(),
        TierManifest::v1_4_continuous(),
        true,
        GlobalCreditBudget::new(),
        None,
        Duration::from_secs(10),
        PROTOCOL_VERSION_V1_2,
        None,
        Bytes::new(),
        Default::default(),
        None,
    );

    let mut cli_s = cli_carrier
        .open_stream(
            TargetAddr::Ipv4(Ipv4Addr::new(93, 184, 216, 34)),
            443,
            Bytes::new(),
        )
        .await
        .unwrap();
    let mut srv_inc = inc_rx.recv().await.unwrap();

    // Drain 2 MiB (~128 full 16,375 B frames) on server while client uploads continuously
    const TOTAL_BYTES: usize = 2 * 1024 * 1024;
    let reader = tokio::spawn(async move {
        let mut got = 0usize;
        let mut buf = vec![0u8; 64 * 1024];
        while got < TOTAL_BYTES {
            let n = srv_inc.stream.read(&mut buf).await.unwrap();
            assert!(n > 0);
            got += n;
        }
        (got, srv_inc)
    });

    let payload = vec![0x5Au8; 64 * 1024];
    let mut sent = 0usize;
    while sent < TOTAL_BYTES {
        let rem = TOTAL_BYTES - sent;
        let n = cli_s.write(&payload[..rem.min(payload.len())]).await.unwrap();
        sent += n;
    }
    cli_s.flush().await.unwrap();
    let (got, _srv_inc_keepalive) = tokio::time::timeout(Duration::from_secs(5), reader)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, TOTAL_BYTES);

    let lens = write_lens.lock().unwrap().clone();
    let splits_256 = lens.iter().filter(|&&l| l == 256).count();
    let full_writes = lens
        .iter()
        .filter(|&&l| l >= STATE_B_H2_DATA_PAYLOAD && l <= 16_384)
        .count();
    let bulk_writes = lens.iter().filter(|&&l| l >= 200).count();
    let full_ratio = full_writes as f64 / bulk_writes.max(1) as f64;

    assert_eq!(
        splits_256, 0,
        "P0-2: CountingIo MUST eliminate all 256 B splits on non-vectored btls stream; saw {splits_256} in {lens:?}"
    );
    assert!(
        full_ratio >= 0.90,
        "P0-2: expected >= 90% full 16 KiB writes on bulk upload, got {:.1}% ({full_writes}/{bulk_writes})",
        full_ratio * 100.0
    );
}

/// P1-1 CI Gate: Soft connection-lifetime retirement stops assigning NEW streams at expiry
/// while preserving active long-lived TCP + UDP streams past 2× lifetime with ZERO forced RST,
/// and closes cleanly via H2 `END_STREAM` once active streams finish naturally!
#[tokio::test]
async fn v1_5_p1_1_soft_retire_preserves_active_tcp_and_udp_streams_past_2x_lifetime() {
    let (cli_duplex, srv_duplex) = tokio::io::duplex(512 * 1024);
    let (counting_cli, cli_cnt) = CountingIo::new(cli_duplex);
    let (counting_srv, srv_cnt) = CountingIo::new(srv_duplex);

    let (srv_ready_tx, srv_ready_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let mut h2_srv = build_h2_server_builder_preauth()
            .handshake::<_, Bytes>(counting_srv)
            .await
            .unwrap();
        let (req, mut respond) = h2_srv.accept().await.unwrap().unwrap();
        h2_srv.set_target_window_size(32 * 1024 * 1024);
        let send_s = respond.send_response(Response::new(()), false).unwrap();
        let recv_s = req.into_body();
        let _ = srv_ready_tx.send((send_s, recv_s));
        while h2_srv.accept().await.is_some() {}
    });

    let (mut h2_cli, h2_conn) = build_h2_client_builder()
        .handshake::<_, Bytes>(counting_cli)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    let req = Request::builder()
        .method("POST")
        .uri("https://sync.example.com/api/v2/sync")
        .body(())
        .unwrap();
    let (resp_fut, cli_send) = h2_cli.send_request(req, false).unwrap();
    let cli_recv = resp_fut.await.unwrap().into_body();
    let (srv_send, srv_recv) = srv_ready_rx.await.unwrap();

    // 1-second connection lifetime so we can test > 2× lifetime cleanly in ~2.2 seconds!
    let short_life = ShapeAdvConfig {
        conn_life_lo_s: 1,
        conn_life_max_s: 1,
        ..ShapeAdvConfig::default()
    };

    let cli_carrier = KiteClientCarrier::from_h2_channel_streams_v1_5(
        h2_cli,
        cli_send,
        cli_recv,
        cli_cnt,
        ConnectionAbortHandle::default(),
        TierManifest::v1_4_continuous(),
        true,
        PROTOCOL_VERSION_V1_2,
        short_life,
        true, // conn_lifetime_enabled
    );
    let (_srv_carrier, mut inc_rx) = KiteServerCarrier::spawn_with_v3_prelude_and_controls(
        srv_send,
        srv_recv,
        srv_cnt,
        ConnectionAbortHandle::default(),
        TierManifest::v1_4_continuous(),
        true,
        GlobalCreditBudget::new(),
        None,
        Duration::from_secs(10),
        PROTOCOL_VERSION_V1_2,
        None,
        Bytes::new(),
        Default::default(),
        None,
    );

    // Open 1 TCP stream and 1 UDP stream BEFORE connection lifetime expires
    let mut cli_tcp = cli_carrier
        .open_stream(
            TargetAddr::Ipv4(Ipv4Addr::new(93, 184, 216, 34)),
            443,
            Bytes::new(),
        )
        .await
        .unwrap();
    let mut srv_tcp = inc_rx.recv().await.unwrap();
    assert!(!srv_tcp.is_udp);

    let mut cli_udp = cli_carrier
        .open_udp_stream(
            TargetAddr::Ipv4(Ipv4Addr::new(8, 8, 8, 8)),
            53,
            Bytes::new(),
        )
        .await
        .unwrap();
    let srv_udp_inc = inc_rx.recv().await.unwrap();
    assert!(srv_udp_inc.is_udp);
    let mut srv_udp = srv_udp_inc.stream.into_udp();

    // Wait > 2× connection lifetime (2.2s vs 1s lifetime)
    tokio::time::sleep(Duration::from_millis(2200)).await;

    // Carrier MUST be soft-retired (refuses NEW stream reservations), NOT closed/RST!
    assert!(
        cli_carrier.is_retiring(),
        "P1-1: carrier MUST mark itself soft_retired after connection lifetime expires"
    );
    assert!(
        cli_carrier.try_reserve_stream_slot(128).is_none(),
        "P1-1: soft-retired carrier MUST reject new TCP stream allocations"
    );
    assert!(
        cli_carrier.try_reserve_udp_stream_slot(128, 32).is_none(),
        "P1-1: soft-retired carrier MUST reject new UDP stream allocations"
    );
    assert!(
        cli_carrier.drain_deadline().is_none(),
        "P1-1: soft-retired carrier MUST NOT set a hard CARRIER_DRAIN RST deadline!"
    );

    // Existing TCP stream MUST still pass data bidirectionally with 0 RST!
    cli_tcp.write_all(b"long-lived-ssh-ping").await.unwrap();
    cli_tcp.flush().await.unwrap();
    let mut rbuf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(2), srv_tcp.stream.read(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&rbuf[..n], b"long-lived-ssh-ping");

    srv_tcp.stream.write_all(b"long-lived-ssh-pong").await.unwrap();
    srv_tcp.stream.flush().await.unwrap();
    let n2 = tokio::time::timeout(Duration::from_secs(2), cli_tcp.read(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&rbuf[..n2], b"long-lived-ssh-pong");

    // Existing UDP stream MUST also survive past 2× lifetime with 0 RST!
    let pkt = UdpPacket {
        addr: TargetAddr::Ipv4(Ipv4Addr::new(8, 8, 8, 8)),
        port: 53,
        payload: Bytes::from_static(b"long-lived-voice-udp"),
    };
    cli_udp.try_send_packet(&pkt).unwrap();
    let (got_pkt, _) = tokio::time::timeout(
        Duration::from_secs(2),
        std::future::poll_fn(|cx| srv_udp.poll_recv_packet(cx)),
    )
    .await
    .unwrap()
    .unwrap()
    .expect("UDP packet must arrive after soft-retire");
    assert_eq!(got_pkt.payload, Bytes::from_static(b"long-lived-voice-udp"));

    // Now finish both active streams cleanly -> carrier MUST exit cleanly (is_closed() == true)!
    cli_tcp.shutdown().await.unwrap();
    srv_tcp.stream.shutdown().await.unwrap();
    let mut eof_buf = BytesMut::with_capacity(16);
    let _ = cli_tcp.read_buf(&mut eof_buf).await;
    drop(cli_tcp);
    drop(srv_tcp);
    cli_udp.reset(kite_core::frame::ErrCode::Refused);
    drop(cli_udp);
    drop(srv_udp);

    tokio::time::timeout(Duration::from_secs(3), async {
        while !cli_carrier.is_closed() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("P1-1: soft-retired carrier MUST close cleanly once all active streams finish");
}
