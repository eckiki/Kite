//! `kite-server` single-binary entrypoint (1C1G, zero DB, DNS-01 cert hot-reload).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

use kite_core::transport::build_server_tls_config_with_resolver;
use kite_server::cert_reload::ReloadableCertResolver;
use kite_server::config::{CredentialStore, ServerFileConfig};
use kite_server::server::{KiteServerOptions, run_server};

// P2-2: Lock jemalloc with background page decay/purge on Linux so cgroup memory.current
// reliably drops below 480 MiB to exit high-watermark.
#[cfg(target_os = "linux")]
#[global_allocator]
static GLOBAL_ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cfg_path = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("kite-server.toml"));

    let raw = std::fs::read_to_string(&cfg_path)
        .map_err(|e| format!("failed to read config {}: {e}", cfg_path.display()))?;
    let file_cfg: ServerFileConfig = toml::from_str(&raw)?;
    let creds = Arc::new(CredentialStore::from_config(&file_cfg)?);

    // Out-of-process DNS-01 certificate hot-reloader (NO rustls-acme TLS-ALPN-01!)
    let resolver =
        ReloadableCertResolver::from_pem_files(file_cfg.cert_path.clone(), file_cfg.key_path.clone())?;

    let reload_handle = Arc::clone(&resolver);
    let reload_secs = file_cfg.cert_reload_secs.max(10);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(reload_secs));
        interval.tick().await;
        loop {
            interval.tick().await;
            if let Err(e) = reload_handle.reload() {
                tracing::warn!(error = %e, "failed to reload DNS-01 TLS certificate");
            } else {
                tracing::info!("reloaded DNS-01 TLS certificate");
            }
        }
    });

    let tls_config = build_server_tls_config_with_resolver(resolver)?;
    let mut opts = KiteServerOptions::new(tls_config, creds);
    opts.kite_enabled = file_cfg.kite_enabled;
    opts.shaping_enabled = file_cfg.shaping_enabled;
    opts.connect_timeout = Duration::from_millis(file_cfg.connect_timeout_ms);

    let listener = TcpListener::bind(&file_cfg.listen_addr).await?;
    tracing::info!(
        listen = %file_cfg.listen_addr,
        kite_enabled = opts.kite_enabled,
        shaping_enabled = opts.shaping_enabled,
        "kite-server listening (TLS 1.3 ring, ALPN h2 only)"
    );
    run_server(listener, opts).await?;
    Ok(())
}
