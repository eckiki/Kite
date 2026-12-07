//! BoringSSL (`btls` + `tokio-btls`, `prefix-symbols`) client TLS connector with
//! Chrome & Safari ClientHello fingerprint alignment and RFC 8446 §7.5 TLS 1.3 Exporter.
//!
//! Enabled via `kite-core/tls-btls` feature flag (for Linux/macOS/Windows release builds where
//! BoringSSL builds cleanly). `kite-server` ALWAYS remains on `rustls + ring`.

use std::io;
use std::pin::Pin;

use btls::ssl::{SslConnector, SslMethod, SslVersion};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_btls::SslStream;

use crate::EXPORTER_LABEL;
use crate::tls_profile::{BoringTlsProfileSpec, ResolvedFingerprint};

/// Build a BoringSSL `SslConnector` configured with Chrome or Safari ClientHello parameters:
/// - TLS 1.3 minimum/maximum (`SslVersion::TLS1_3`)
/// - ALPN strictly `["h2"]` (`\x02h2`)
/// - Browser GREASE, extension permutation, supported groups (incl. X25519MLKEM768 for Chrome),
///   signature algorithms, and ECH GREASE / ALPS when supported.
pub fn build_btls_connector(profile: ResolvedFingerprint) -> Result<SslConnector, io::Error> {
    let spec = BoringTlsProfileSpec::for_resolved(profile)
        .unwrap_or(BoringTlsProfileSpec::CHROME);

    let mut builder = SslConnector::builder(SslMethod::tls_client())
        .map_err(|e| io::Error::other(format!("btls builder init failed: {e}")))?;

    builder
        .set_min_proto_version(Some(SslVersion::TLS1_3))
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
    builder
        .set_alpn_protos(b"\x02h2")
        .map_err(|e| io::Error::other(format!("btls set_alpn_protos failed: {e}")))?;

    Ok(builder.build())
}

/// Perform a BoringSSL TLS 1.3 handshake over `io`, verify ALPN == `h2`, and export the 32-byte
/// RFC 8446 §7.5 `EXPORTER-KITE1-BIND` channel binding (context = `None`).
pub async fn connect_btls_and_export_binding<S>(
    connector: &SslConnector,
    server_name: &str,
    io: S,
) -> Result<(SslStream<S>, [u8; 32]), io::Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let config = connector
        .configure()
        .map_err(|e| io::Error::other(format!("btls configure failed: {e}")))?;
    let ssl = config
        .into_ssl(server_name)
        .map_err(|e| io::Error::other(format!("btls into_ssl failed: {e}")))?;

    let mut stream = SslStream::new(ssl, io)
        .map_err(|e| io::Error::other(format!("tokio-btls SslStream::new failed: {e}")))?;
    Pin::new(&mut stream)
        .connect()
        .await
        .map_err(|e| io::Error::other(format!("btls handshake failed: {e}")))?;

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
