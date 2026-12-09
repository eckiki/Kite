//! BoringSSL (`btls` + `tokio-btls`, `prefix-symbols`) client TLS connector with
//! full Chrome 131+ & Safari 18+ ClientHello fingerprint alignment (JA4, 15 cipher suites,
//! GREASE, extension permutation, X25519MLKEM768, Brotli certificate decompression, OCSP
//! stapling, SCT, ALPS new codepoint, ECH GREASE) and RFC 8446 §7.5 TLS 1.3 Exporter.
//!
//! Enabled via `kite-core/tls-btls` feature flag. `kite-server` ALWAYS remains on `rustls + ring`.

use std::io;
use std::pin::Pin;

use btls::ssl::{
    CertificateCompressionAlgorithm, CertificateCompressor, SslConnector, SslMethod, SslVerifyMode,
    SslVersion,
};
use btls::x509::X509;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_btls::SslStream;

use crate::EXPORTER_LABEL;
use crate::tls_profile::{BoringTlsProfileSpec, ResolvedFingerprint};

/// Implements RFC 8879 Brotli certificate decompression (extension 27) in Chrome ClientHello (v1.3 #3).
struct BrotliCertCompressor;

impl CertificateCompressor for BrotliCertCompressor {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::BROTLI;
    const CAN_COMPRESS: bool = false;
    const CAN_DECOMPRESS: bool = true;

    fn decompress<W>(&self, input: &[u8], output: &mut W) -> io::Result<()>
    where
        W: io::Write,
    {
        let mut reader = input;
        brotli_decompressor::BrotliDecompress(&mut reader, output)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("brotli cert decompress failed: {e}")))
    }
}

/// Build a BoringSSL `SslConnector` configured with full Chrome 131+ or Safari 18+ ClientHello parameters (v1.3 #3):
/// - Uses `SslMethod::tls()` (verified `btls 0.5.6` API)
/// - Advertises TLS 1.2 + TLS 1.3 in `supported_versions` (post-handshake strictly enforces TLS 1.3!)
/// - Advertises ALPN `["h2", "http/1.1"]` (post-handshake strictly enforces `h2`!)
/// - Full 15 Chrome cipher suites + GREASE + extension permutation + X25519MLKEM768 + sigalgs
/// - Real RFC 8879 Brotli certificate decompression, OCSP stapling (`status_request`), and SCT
/// - Trusted Mozilla root CAs (`webpki-root-certs`) + OS default verify paths + optional custom DER roots
pub fn build_btls_connector_with_roots(
    profile: ResolvedFingerprint,
    extra_root_certs_der: &[Vec<u8>],
) -> Result<SslConnector, io::Error> {
    let spec = BoringTlsProfileSpec::for_resolved(profile)
        .unwrap_or(BoringTlsProfileSpec::CHROME);

    let mut builder = SslConnector::builder(SslMethod::tls())
        .map_err(|e| io::Error::other(format!("btls builder init failed: {e}")))?;

    // Strict peer certificate verification (never disabled)
    builder.set_verify(SslVerifyMode::PEER);

    // Load OS default CA paths + self-contained Mozilla root CAs + any caller-provided DER roots
    let _ = builder.set_default_verify_paths();
    {
        let store = builder.cert_store_mut();
        for cert_der in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
            if let Ok(x509) = X509::from_der(cert_der.as_ref()) {
                let _ = store.add_cert(x509);
            }
        }
        for der in extra_root_certs_der {
            let x509 = X509::from_der(der)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("invalid extra root cert DER: {e}")))?;
            store
                .add_cert(x509)
                .map_err(|e| io::Error::other(format!("btls add_cert failed: {e}")))?;
        }
    }

    // Advertise TLS 1.2..=1.3 like real Chrome/Safari; connect_btls_and_export_binding rejects non-1.3!
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_2))
        .map_err(|e| io::Error::other(format!("btls set_min_proto_version failed: {e}")))?;
    builder
        .set_max_proto_version(Some(SslVersion::TLS1_3))
        .map_err(|e| io::Error::other(format!("btls set_max_proto_version failed: {e}")))?;

    builder.set_grease_enabled(spec.grease_enabled);
    builder.set_permute_extensions(spec.permute_extensions);

    builder
        .set_cipher_list(spec.cipher_list)
        .map_err(|e| io::Error::other(format!("btls set_cipher_list failed: {e}")))?;

    // Prefer X25519MLKEM768 (Chrome 131+); gracefully fall back if BoringSSL build lacks PQ curve name
    if builder.set_curves_list(spec.curves_list).is_err() {
        let _ = builder.set_curves_list("X25519:P-256:P-384");
    }
    builder
        .set_sigalgs_list(spec.sigalgs_list)
        .map_err(|e| io::Error::other(format!("btls set_sigalgs_list failed: {e}")))?;

    // Advertise `h2, http/1.1` like real Chrome/Safari; post-handshake strictly requires `h2`!
    builder
        .set_alpn_protos(b"\x02h2\x08http/1.1")
        .map_err(|e| io::Error::other(format!("btls set_alpn_protos failed: {e}")))?;

    if spec.enable_ocsp_stapling {
        builder.enable_ocsp_stapling();
    }
    if spec.enable_sct {
        builder.enable_signed_cert_timestamps();
    }

    if matches!(profile, ResolvedFingerprint::Chrome) {
        builder
            .add_certificate_compression_algorithm(BrotliCertCompressor)
            .map_err(|e| io::Error::other(format!("btls add brotli cert compressor failed: {e}")))?;
    }

    #[cfg(feature = "test-keylog")]
    {
        if let Ok(path) = std::env::var("SSLKEYLOGFILE")
            && !path.is_empty()
        {
            builder.set_keylog_callback(move |_, line| {
                use std::io::Write;
                if let Ok(mut f) = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&path)
                {
                    let _ = writeln!(f, "{line}");
                }
            });
        }
    }

    Ok(builder.build())
}

/// Build a BoringSSL `SslConnector` using the default Mozilla + OS root CA bundle.
pub fn build_btls_connector(profile: ResolvedFingerprint) -> Result<SslConnector, io::Error> {
    build_btls_connector_with_roots(profile, &[])
}

/// Perform a BoringSSL TLS handshake over `io` with per-connection Chrome/Safari extensions
/// (ALPS `h2`, ECH GREASE), verify negotiated TLS == 1.3 and ALPN == `h2`, and export the 32-byte
/// RFC 8446 §7.5 `EXPORTER-KITE1-BIND` channel binding (context = `None`).
pub async fn connect_btls_and_export_binding<S>(
    connector: &SslConnector,
    profile: ResolvedFingerprint,
    server_name: &str,
    io: S,
) -> Result<(SslStream<S>, [u8; 32]), io::Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let spec = BoringTlsProfileSpec::for_resolved(profile)
        .unwrap_or(BoringTlsProfileSpec::CHROME);

    let mut config = connector
        .configure()
        .map_err(|e| io::Error::other(format!("btls configure failed: {e}")))?;
    config.set_use_server_name_indication(true);
    config.set_verify_hostname(true);

    let mut ssl = config
        .into_ssl(server_name)
        .map_err(|e| io::Error::other(format!("btls into_ssl failed: {e}")))?;

    if spec.enable_alps_h2 {
        let _ = ssl.add_application_settings(b"h2");
        ssl.set_alps_use_new_codepoint(true);
    }
    if spec.enable_ech_grease {
        ssl.set_enable_ech_grease(true);
    }

    let mut stream = SslStream::new(ssl, io)
        .map_err(|e| io::Error::other(format!("tokio-btls SslStream::new failed: {e}")))?;
    Pin::new(&mut stream)
        .connect()
        .await
        .map_err(|e| io::Error::other(format!("btls handshake failed: {e}")))?;

    // Post-handshake strict verification: TLS 1.3 AND ALPN h2 ONLY!
    if stream.ssl().version2() != Some(SslVersion::TLS1_3) {
        return Err(io::Error::other(
            "btls server negotiated non-TLS-1.3 protocol version; rejected",
        ));
    }
    if stream.ssl().selected_alpn_protocol() != Some(b"h2") {
        return Err(io::Error::other("btls server did not negotiate ALPN h2"));
    }

    let mut binding = [0u8; 32];
    stream
        .ssl()
        .export_keying_material(&mut binding, std::str::from_utf8(EXPORTER_LABEL).unwrap(), None)
        .map_err(|e| io::Error::other(format!("btls export_keying_material failed: {e}")))?;

    Ok((stream, binding))
}
