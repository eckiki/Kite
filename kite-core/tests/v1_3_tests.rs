//! Kite v1.3 DPI fixed-length elimination, preface coalescing, UDP random padding,
//! Chrome JA4 ClientHello parser, and BoringSSL↔rustls cross-stack Exporter KAT tests.

use std::collections::HashMap;
use std::io;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use kite_core::credit::GlobalCreditBudget;
use kite_core::frame::TargetAddr;
use kite_core::scheduler::TierManifest;
use kite_core::tls_profile::{
    ClientFingerprint, build_h2_client_builder_v1_3, parse_client_hello_ja4,
};
use kite_core::transport::{
    ConnectionAbortHandle, CountingIo, KiteClientCarrier, KiteServerCarrier,
    build_h2_server_builder_v1_2,
};
use kite_core::udp::UdpPacket;
use kite_core::PROTOCOL_VERSION_V1_2;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

struct RecordingIo {
    writes: Arc<Mutex<Vec<usize>>>,
}

impl AsyncRead for RecordingIo {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for RecordingIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.writes.lock().unwrap().push(buf.len());
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// v1.3 #4: `CountingIo::new_with_coalesce` MUST merge the 24 B H2 client preface with
/// SETTINGS + HEADERS + EarlyEnvelope into ONE single write (ZERO standalone 24 B / 41 B TLS record!).
#[tokio::test]
async fn v1_3_preface_coalescing_eliminates_standalone_24b_write() {
    let writes = Arc::new(Mutex::new(Vec::new()));
    let io = RecordingIo {
        writes: Arc::clone(&writes),
    };
    let (mut cio, counter, coalesce, _wake) = CountingIo::new_with_coalesce(io);

    // H2 client handshake writes the 24-byte preface while coalescing is armed
    cio.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").await.unwrap();
    cio.flush().await.unwrap();
    assert!(
        writes.lock().unwrap().is_empty(),
        "24 B preface MUST stay buffered while coalesce is armed"
    );

    // Release coalescing right before SETTINGS + HEADERS + DATA(EarlyEnvelope)
    coalesce.release();
    let payload = vec![0xABu8; 320];
    cio.write_all(&payload).await.unwrap();
    cio.flush().await.unwrap();

    let recorded = writes.lock().unwrap().clone();
    assert_eq!(
        recorded,
        vec![24 + 320],
        "PRI(24B) and subsequent frames MUST emit as ONE single write (no 24 B / 41 B standalone record!)"
    );
    assert_eq!(counter.load(std::sync::atomic::Ordering::Relaxed), 344);
}

/// v1.3 #4: Sending 200 identical 1200 B UDP packets with BOTH shaping OFF and shaping ON
/// MUST NOT have any single wire record length exceeding 5% frequency (eliminates 1247 B 99.6% signature!).
#[tokio::test]
async fn v1_3_udp_random_padding_eliminates_1247b_fixed_length() {
    for shaping in [false, true] {
        let (cli_io, srv_io) = tokio::io::duplex(2 * 1024 * 1024);
        let (counting_cli, cli_cnt) = CountingIo::new(cli_io);
        let (counting_srv, srv_cnt) = CountingIo::new(srv_io);
        let (cli_abort, cli_abort_rx) = ConnectionAbortHandle::new();
        let (srv_abort, srv_abort_rx) = ConnectionAbortHandle::new();

        let (srv_tx, srv_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let mut h2_srv = build_h2_server_builder_v1_2()
                .handshake::<_, Bytes>(counting_srv)
                .await
                .unwrap();
            let (req, mut respond) = h2_srv.accept().await.unwrap().unwrap();
            let send_s = respond.send_response(http::Response::new(()), false).unwrap();
            let _ = srv_tx.send((send_s, req.into_body()));
            tokio::select! {
                biased;
                _ = srv_abort_rx => {}
                _ = async { while h2_srv.accept().await.is_some() {} } => {}
            }
        });

        let (mut h2_cli, h2_conn) = build_h2_client_builder_v1_3(ClientFingerprint::Rustls)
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

        let req = http::Request::builder()
            .method(http::Method::POST)
            .uri("https://sync.example.com/v1/sync/channel")
            .body(())
            .unwrap();
        let (resp_fut, cli_send) = h2_cli.send_request(req, false).unwrap();
        let (srv_send, mut srv_recv) = srv_rx.await.unwrap();
        let cli_recv = resp_fut.await.unwrap().into_body();

        // Spawn a raw observer on `srv_recv` to measure exact H2 DATA chunk lengths on the wire!
        let (len_tx, len_rx) = tokio::sync::oneshot::channel::<Vec<usize>>();
        tokio::spawn(async move {
            let mut lens = Vec::new();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            while lens.len() < 160 && tokio::time::Instant::now() < deadline {
                match tokio::time::timeout(Duration::from_millis(100), srv_recv.data()).await {
                    Ok(Some(Ok(chunk))) => {
                        let n = chunk.len();
                        let _ = srv_recv.flow_control().release_capacity(n);
                        if n >= 1000 {
                            lens.push(n);
                        }
                    }
                    _ => break,
                }
            }
            let _ = len_tx.send(lens);
        });

        let _keep_srv_send = srv_send;
        let _keep_srv_cnt = srv_cnt;
        let _keep_srv_abort = srv_abort;

        let cli = KiteClientCarrier::from_h2_channel_streams_with_version(
            h2_cli,
            cli_send,
            cli_recv,
            cli_cnt,
            cli_abort,
            TierManifest::v1_2_low_overhead(),
            shaping,
            None,
            None,
            Some(42),
            Duration::from_secs(10),
            PROTOCOL_VERSION_V1_2,
        );

        let udp = cli
            .open_udp_stream(TargetAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1)), 5000, Bytes::new())
            .await
            .unwrap();

        let pkt = UdpPacket {
            addr: TargetAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1)),
            port: 5000,
            payload: Bytes::from(vec![0x5Au8; 1200]),
        };
        for _ in 0..200 {
            udp.try_send_packet(&pkt).unwrap();
            // Space slightly so packets emit individually like realtime UDP / iperf3 pacing
            tokio::time::sleep(Duration::from_millis(1)).await;
        }

        let observed_lens = len_rx.await.unwrap();
        assert!(
            observed_lens.len() >= 100,
            "expected >= 100 observed UDP DATA chunks (shaping={shaping}), got {}",
            observed_lens.len()
        );
        let mut freq: HashMap<usize, usize> = HashMap::new();
        for &l in &observed_lens {
            *freq.entry(l).or_insert(0) += 1;
        }
        let max_count = *freq.values().max().unwrap();
        let max_ratio = (max_count as f64) / (observed_lens.len() as f64);
        assert!(
            max_ratio < 0.05,
            "shaping={shaping}: single UDP wire length ratio {:.1}% >= 5% (max_count={max_count}/{}, distinct={})",
            max_ratio * 100.0,
            observed_lens.len(),
            freq.len()
        );

        // Keep unused import check clean
        let _ = GlobalCreditBudget::new();
        let _ = std::marker::PhantomData::<KiteServerCarrier>;
    }
}

/// v1.3 #3: Verify pure-Rust JA4 ClientHello parser on synthetic Chrome 131 ClientHello
/// (15 non-GREASE ciphers + 1 GREASE cipher, 16 non-GREASE extensions + 2 GREASE extensions).
#[test]
fn v1_3_ja4_parser_matches_chrome_fingerprint_structure() {
    // Build a synthetic Chrome 131 TLS ClientHello
    let mut exts = Vec::new();
    let push_ext = |dst: &mut Vec<u8>, id: u16, data: &[u8]| {
        dst.extend_from_slice(&id.to_be_bytes());
        dst.extend_from_slice(&(data.len() as u16).to_be_bytes());
        dst.extend_from_slice(data);
    };
    push_ext(&mut exts, 0x0a0a, &[]); // GREASE 1
    push_ext(&mut exts, 0x0000, b"\x00\x0e\x00\x00\x0bexample.com"); // SNI
    push_ext(&mut exts, 0x0017, &[]); // EMS
    push_ext(&mut exts, 0xff01, &[0]); // reneg
    push_ext(&mut exts, 0x000a, &[0, 6, 0x11, 0xec, 0x00, 0x1d, 0x00, 0x17]); // groups
    push_ext(&mut exts, 0x000b, &[1, 0]); // ec_point_formats
    push_ext(&mut exts, 0x0023, &[]); // session_ticket
    push_ext(&mut exts, 0x0010, b"\x00\x0c\x02h2\x08http/1.1"); // ALPN
    push_ext(&mut exts, 0x0005, &[1, 0, 0, 0, 0]); // OCSP status_request
    push_ext(&mut exts, 0x000d, &[0, 4, 0x04, 0x03, 0x08, 0x04]); // sigalgs
    push_ext(&mut exts, 0x0012, &[]); // SCT
    push_ext(&mut exts, 0x0033, &[0, 0]); // key_share
    push_ext(&mut exts, 0x002d, &[1, 1]); // psk_key_exchange_modes
    push_ext(&mut exts, 0x002b, &[6, 0x2a, 0x2a, 0x03, 0x04, 0x03, 0x03]); // supported_versions
    push_ext(&mut exts, 0x001b, &[2, 0, 2]); // Brotli cert compression
    push_ext(&mut exts, 0x44cd, &[0, 3, 2, b'h', b'2']); // ALPS new codepoint
    push_ext(&mut exts, 0xfe0d, &[0, 0]); // ECH GREASE
    push_ext(&mut exts, 0x4a4a, &[0]); // GREASE 2

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy TLS 1.2
    body.extend_from_slice(&[0x11u8; 32]); // random
    body.push(32);
    body.extend_from_slice(&[0x22u8; 32]); // session_id

    let ciphers: [u16; 16] = [
        0x1a1a, // GREASE
        0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
        0x009c, 0x009d, 0x002f, 0x0035,
    ];
    body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for cs in ciphers {
        body.extend_from_slice(&cs.to_be_bytes());
    }
    body.extend_from_slice(&[1, 0]); // compression null
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut record = vec![0x16, 0x03, 0x01];
    let hs_total = 4 + body.len();
    record.extend_from_slice(&(hs_total as u16).to_be_bytes());
    record.push(0x01); // ClientHello
    record.push(((body.len() >> 16) & 0xff) as u8);
    record.push(((body.len() >> 8) & 0xff) as u8);
    record.push((body.len() & 0xff) as u8);
    record.extend_from_slice(&body);

    let parsed = parse_client_hello_ja4(&record).expect("must parse Chrome ClientHello");
    assert_eq!(parsed.highest_version, 0x0304);
    assert_eq!(parsed.alpn_first.as_deref(), Some("h2"));
    assert_eq!(parsed.non_grease_ciphers.len(), 15);
    assert_eq!(parsed.grease_ciphers, 1);
    assert_eq!(parsed.non_grease_extensions.len(), 16);
    assert_eq!(parsed.grease_extensions, 2);
    assert!(parsed.ja4.starts_with("t13d1516h2_"));
}

/// v1.3 #3: LIVE BoringSSL Chrome ClientHello JA4 assertion + cross-stack BoringSSL↔rustls
/// `EXPORTER-KITE1-BIND` byte-for-byte equality KAT! Runs in CI under `--features tls-btls`.
#[cfg(feature = "tls-btls")]
#[tokio::test]
async fn v1_3_btls_chrome_ja4_and_cross_stack_exporter_kat() {
    use kite_core::tls_btls::{build_btls_connector_with_roots, connect_btls_and_export_binding};
    use kite_core::tls_profile::ResolvedFingerprint;
    use kite_core::transport::{build_server_tls_config, export_tls_binding_server};
    use rustls::pki_types::PrivateKeyDer;
    use tokio::io::AsyncReadExt;

    let cert = rcgen::generate_simple_self_signed(vec!["sync.example.com".to_string()]).unwrap();
    let cert_der = cert.cert.der().clone();
    let cert_der_vec = cert_der.as_ref().to_vec();
    let key_der = PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());
    let srv_tls = build_server_tls_config(vec![cert_der], key_der).unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(srv_tls);

    // Tap raw ClientHello bytes via a small proxy wrapper on the loopback socket!
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let captured_ch = Arc::new(Mutex::new(Vec::<u8>::new()));
    let captured_srv = Arc::clone(&captured_ch);
    let (srv_bind_tx, srv_bind_rx) = tokio::sync::oneshot::channel::<[u8; 32]>();

    tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        // Peek first TLS ClientHello record without consuming it from the TCP stream!
        let mut peek_buf = vec![0u8; 4096];
        let n = tcp.peek(&mut peek_buf).await.unwrap();
        captured_srv.lock().unwrap().extend_from_slice(&peek_buf[..n]);

        let tls_srv = acceptor.accept(tcp).await.expect("rustls server must accept btls Chrome client");
        let srv_binding = export_tls_binding_server(tls_srv.get_ref().1).unwrap();
        let _ = srv_bind_tx.send(srv_binding);
        // Keep connection open briefly while client reads binding
        let mut s = tls_srv;
        let mut tmp = [0u8; 16];
        let _ = tokio::time::timeout(Duration::from_millis(500), s.read(&mut tmp)).await;
    });

    let tcp_cli = tokio::net::TcpStream::connect(addr).await.unwrap();
    let connector = build_btls_connector_with_roots(ResolvedFingerprint::Chrome, &[cert_der_vec])
        .expect("btls Chrome connector must build cleanly");
    let (_btls_stream, cli_binding) = connect_btls_and_export_binding(
        &connector,
        ResolvedFingerprint::Chrome,
        "sync.example.com",
        tcp_cli,
    )
    .await
    .expect("btls Chrome client handshake with rustls server MUST succeed");

    let srv_binding = srv_bind_rx.await.unwrap();
    assert_eq!(
        cli_binding, srv_binding,
        "BoringSSL client and rustls server MUST derive byte-for-byte identical EXPORTER-KITE1-BIND!"
    );

    let ch_bytes = captured_ch.lock().unwrap().clone();
    let ja4 = parse_client_hello_ja4(&ch_bytes).expect("captured btls ClientHello must parse");
    assert_eq!(ja4.highest_version, 0x0304, "must advertise TLS 1.3");
    assert_eq!(ja4.alpn_first.as_deref(), Some("h2"), "must advertise h2 ALPN first");
    assert_eq!(ja4.non_grease_ciphers.len(), 15, "Chrome must advertise 15 non-GREASE cipher suites");
    assert!(ja4.grease_ciphers >= 1, "Chrome must include GREASE cipher");
    assert!(ja4.grease_extensions >= 1, "Chrome must include GREASE extensions");
    assert!(ja4.non_grease_extensions.contains(&0x0005), "must include OCSP status_request (0x0005)");
    assert!(ja4.non_grease_extensions.contains(&0x0012), "must include SCT (0x0012)");
    assert!(ja4.non_grease_extensions.contains(&0x001b), "must include Brotli cert compression (0x001b)");
    assert!(ja4.non_grease_extensions.contains(&0x44cd), "must include ALPS new codepoint (0x44cd)");
    assert!(ja4.non_grease_extensions.contains(&0xfe0d), "must include ECH GREASE (0xfe0d)");
    assert!(ja4.record_len >= 400, "Chrome ClientHello with PQ key_share must be >= 400 B (not 242 B rustls!)");
    assert!(
        ja4.ja4.starts_with("t13d15"),
        "JA4 must match Chrome t13d15... profile, got {}",
        ja4.ja4
    );
}
