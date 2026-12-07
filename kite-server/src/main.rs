//! `kite-server` single-binary entrypoint (1C1G, zero DB, DNS-01 cert hot-reload,
//! process-level cgroup v2 memory monitor, optional loopback-only Mirage controller, `--check`).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::AtomicU32;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

use kite_core::transport::build_server_tls_config_with_resolver;
use kite_server::cert_reload::{ReloadableCertResolver, load_certified_key_from_pem};
use kite_server::cgroup::{
    DEFAULT_EVICT_COOLDOWN, fresh_memory_provider_for_resolved,
    resolve_memory_cgroup_path_checked, spawn_memory_monitor_with_freshness,
};
use kite_server::config::{
    CredentialStore, ServerFileConfig, StaticServerSettings, parse_profile_push_payload,
    profile_push_version,
};
use kite_server::controller::{
    ControllerSecret, ControllerState, bind_controller_listener, run_controller,
};
use kite_server::server::{KiteServerOptions, run_server};

// P2-2: Lock jemalloc with background page decay/purge on Linux so cgroup memory.current
// reliably drops below 480 MiB to exit high-watermark.
#[cfg(target_os = "linux")]
#[global_allocator]
static GLOBAL_ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

struct CliArgs {
    config_path: PathBuf,
    controller_addr: Option<SocketAddr>,
    check_only: bool,
}

fn parse_cli_args() -> Result<CliArgs, String> {
    let mut args = std::env::args().skip(1);
    let mut config_path: Option<PathBuf> = None;
    let mut controller_addr: Option<SocketAddr> = None;
    let mut check_only = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--check" => check_only = true,
            "--controller" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--controller requires an <ip:port> argument".to_string())?;
                let addr: SocketAddr = raw
                    .parse()
                    .map_err(|e| format!("invalid --controller address `{raw}`: {e}"))?;
                controller_addr = Some(addr);
            }
            "--config" | "-c" => {
                let raw = args
                    .next()
                    .ok_or_else(|| format!("{arg} requires a config file path"))?;
                config_path = Some(PathBuf::from(raw));
            }
            other if !other.starts_with('-') => {
                if config_path.is_none() {
                    config_path = Some(PathBuf::from(other));
                } else {
                    return Err(format!("unexpected argument `{other}`"));
                }
            }
            other => return Err(format!("unknown flag `{other}`")),
        }
    }

    Ok(CliArgs {
        config_path: config_path.unwrap_or_else(|| PathBuf::from("kite-server.toml")),
        controller_addr,
        check_only,
    })
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = parse_cli_args().map_err(|e| format!("CLI error: {e}"))?;

    let raw = std::fs::read_to_string(&cli.config_path)
        .map_err(|e| format!("failed to read config {}: {e}", cli.config_path.display()))?;
    let file_cfg: ServerFileConfig = toml::from_str(&raw)?;
    let creds = CredentialStore::from_config(&file_cfg)?;
    let profile_push = parse_profile_push_payload(&file_cfg)?;

    // Validate listen_addr syntax, cgroup path (P2-12), and cert/key pair match (K6 + K8)
    let _parsed_listen: SocketAddr = file_cfg
        .listen_addr
        .parse()
        .map_err(|e| format!("invalid listen_addr `{}`: {e}", file_cfg.listen_addr))?;
    let cgroup_path = resolve_memory_cgroup_path_checked(
        file_cfg.memory_cgroup_path.as_deref(),
        file_cfg.allow_missing_cgroup,
    )?;
    load_certified_key_from_pem(&file_cfg.cert_path, &file_cfg.key_path)?;

    if profile_push.is_some() {
        // P1-15: Remind operators that clients MUST have matching profile-public-keys configured
        tracing::info!(
            "profile_push is enabled; ensure all connecting clients have matching profile-public-keys configured"
        );
    }

    // K8: --check validates config, keys, cgroup path, profile_push, and cert/key match then exits 0
    if cli.check_only {
        tracing::info!(
            config = %cli.config_path.display(),
            users = creds.users.len(),
            key_epochs = creds.key_epochs.len(),
            has_profile_push = profile_push.is_some(),
            cgroup_path = ?cgroup_path,
            "configuration check passed"
        );
        return Ok(());
    }

    // K5: If --controller is enabled, enforce loopback + KITE_CONTROLLER_SECRET BEFORE starting public listener
    let controller_listener = if let Some(ctrl_addr) = cli.controller_addr {
        let secret = std::env::var("KITE_CONTROLLER_SECRET").unwrap_or_default();
        if secret.is_empty() {
            return Err(
                "KITE_CONTROLLER_SECRET must be set and non-empty when --controller is enabled"
                    .into(),
            );
        }
        let l = bind_controller_listener(ctrl_addr).await?;
        Some((l, ControllerSecret(secret)))
    } else {
        None
    };

    // Out-of-process DNS-01 certificate hot-reloader (NO rustls-acme TLS-ALPN-01!)
    let resolver = ReloadableCertResolver::from_pem_files(
        file_cfg.cert_path.clone(),
        file_cfg.key_path.clone(),
    )?;

    let reload_handle = Arc::clone(&resolver);
    let reload_secs = file_cfg.cert_reload_secs.max(10);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(reload_secs));
        interval.tick().await;
        loop {
            interval.tick().await;
            if let Err(e) = reload_handle.reload() {
                tracing::warn!(
                    error = %e,
                    "failed to reload DNS-01 TLS certificate; keeping previous valid certificate"
                );
            } else {
                tracing::info!("reloaded DNS-01 TLS certificate");
            }
        }
    });

    let tls_config = build_server_tls_config_with_resolver(Arc::clone(&resolver) as _)?;
    let creds_swap = Arc::new(ArcSwap::from_pointee(creds));
    let mut opts = KiteServerOptions::new_with_swap(tls_config, Arc::clone(&creds_swap));
    opts.profile_push_payload.store(Arc::new(profile_push));
    opts.kite_enabled = file_cfg.kite_enabled;
    opts.shaping_enabled = file_cfg.shaping_enabled;
    opts.connect_timeout = Duration::from_millis(file_cfg.connect_timeout_ms);

    // P0-2 + P1-14 + P2-12 + F2: Single process-level cgroup v2 memory sampler driving node-wide
    // high-watermark & MemEvict, retaining last valid sample for budget gate while ONLY evicting
    // on fresh samples with a 1s cooldown between eviction batches.
    let mem_reader = fresh_memory_provider_for_resolved(cgroup_path);
    let _mem_monitor = spawn_memory_monitor_with_freshness(
        Arc::clone(&opts.global_budget),
        Arc::clone(&opts.stats),
        mem_reader,
        Duration::from_millis(100),
        DEFAULT_EVICT_COOLDOWN,
    );

    if let Some((ctrl_listener, ctrl_secret)) = controller_listener {
        let ctrl_local = ctrl_listener.local_addr()?;
        let init_profile_ver = profile_push.map(|p| profile_push_version(&p)).unwrap_or(0);
        let ctrl_state = ControllerState {
            secret: Arc::new(ctrl_secret),
            config_path: Arc::new(Mutex::new(cli.config_path.clone())),
            static_settings: StaticServerSettings::from_file_config(&file_cfg),
            reload_lock: Arc::new(Mutex::new(())),
            credentials: Arc::clone(&creds_swap),
            profile_push_payload: Arc::clone(&opts.profile_push_payload),
            max_seen_profile_ver: Arc::new(AtomicU32::new(init_profile_ver)),
            cert_resolver: Some(Arc::clone(&resolver)),
            stats: Arc::clone(&opts.stats),
        };
        tracing::info!(controller = %ctrl_local, "kite-server loopback controller listening");
        tokio::spawn(async move {
            if let Err(e) = run_controller(ctrl_listener, ctrl_state).await {
                tracing::error!(error = %e, "controller loop exited");
            }
        });
    }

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
