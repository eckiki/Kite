//! BoringSSL (`btls` + `tokio-btls`, `prefix-symbols`) client TLS connector with
//! Chrome & Safari ClientHello fingerprint alignment and RFC 8446 §7.5 TLS 1.3 Exporter.
//!
//! Enabled via `kite-core/tls-btls` feature flag (for Linux/macOS/Windows release builds where
//! BoringSSL builds cleanly). `kite-server` ALWAYS remains on `rustls + ring`.

use std::io;
use std::pin::Pin;

use btls::ssl::{
    CertificateCompressionAlgorithm, CertificateCompressor, SslConnector, SslMethod, SslVersion,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_btls::SslStream;

use crate::EXPORTER_LABEL;
use crate::tls_profile::{BoringTlsProfileSpec, ResolvedFingerprint};

/// Advertises RFC 8879 Brotli certificate compression (extension 27) in Chrome ClientHello (DPI R4/R9).
struct BrotliCertCompressor;

impl CertificateCompressor for BrotliCertCompressor {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::BROTLI;
    const CAN_COMPRESS: bool = false;
    const CAN_DECOMPRESS: bool = true;
}

/// Build a BoringSSL `SslConnector` configured with Chrome or Safari ClientHello parameters (v1.2 P0 #7):
/// - Advertises TLS 1.2 + TLS 1.3 in `supported_versions` (post-handshake strictly enforces TLS 1.3!)
/// - Advertises ALPN `["h2", "http/1.1"]` (post-handshake strictly enforces `h2`!)
/// - Browser GREASE, extension permutation, supported groups (incl. X25519MLKEM768 for Chrome),
///   signature algorithms, and Brotli certificate compression extension.
pub fn build_btls_connector(profile: ResolvedFingerprint) -> Result<SslConnector, io::Error> {
    let spec = BoringTlsProfileSpec::for_resolved(profile)
        .unwrap_or(BoringTlsProfileSpec::CHROME);

    let mut builder = SslConnector::builder(SslMethod::tls_client())
        .map_err(|e| io::Error::other(format!("btls builder init failed: {e}")))?;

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
    let _ = builder.set_curves_list(spec.curves_list);
    let _ = builder.set_sigalgs_list(spec.sigalgs_list);

    // Advertise `h2, http/1.1` like real Chrome/Safari; post-handshake strictly requires `h2`!
    builder
        .set_alpn_protos(b"\x02h2\x08http/1.1")
        .map_err(|e| io::Error::other(format!("btls set_alpn_protos failed: {e}")))?;

    if matches!(profile, ResolvedFingerprint::Chrome) {
        let _ = builder.add_certificate_compression_algorithm(BrotliCertCompressor);
    }

    Ok(builder.build())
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

    let config = connector
        .configure()
        .map_err(|e| io::Error::other(format!("btls configure failed: {e}")))?;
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
