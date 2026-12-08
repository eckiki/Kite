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
    DEFAULT_EVICT_COOLDOWN, derive_dynamic_watermarks_from_cgroup,
    fresh_memory_provider_for_resolved, resolve_memory_cgroup_path_checked,
    spawn_memory_monitor_with_freshness,
};
use kite_server::config::{
    CredentialStore, ServerFileConfig, StaticServerSettings, parse_profile_push_payload,
    profile_push_version,
};
use kite_server::controller::{
    ControllerSecret, ControllerState, bind_controller_listener, run_controller,
};
use kite_server::server::{KiteServerOptions, run_server};
use kite_server::udp_proxy::UdpNodeLimits;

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

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // V1.6 P1-8: Use single-threaded Tokio runtime on 1-vCPU (1C1G) nodes to eliminate cross-thread
    // scheduler/work-stealing overhead, while scaling automatically to multi-thread on >= 2 vCPUs!
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let rt = if cpus <= 1 {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
    } else {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?
    };
    rt.block_on(async_main(cpus))
}

async fn async_main(cpus: usize) -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = parse_cli_args().map_err(|e| format!("CLI error: {e}"))?;

    let raw = std::fs::read_to_string(&cli.config_path)
        .map_err(|e| format!("failed to read config {}: {e}", cli.config_path.display()))?;
    let file_cfg: ServerFileConfig = toml::from_str(&raw)?;
    file_cfg.validate_v1_2_bounds()?;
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
    opts.cover = file_cfg.to_cover_config()?;
    opts.shape_adv.store(Arc::new(file_cfg.shape.clone()));
    opts.connect_timeout = Duration::from_millis(file_cfg.connect_timeout_ms);
    opts.max_connections = file_cfg.max_connections.max(1);
    opts.preauth_budget.update_limits(
        file_cfg.early_read_timeout_ms,
        file_cfg.early_max_pending_global,
        file_cfg.preauth_budget_bytes,
        file_cfg.preauth_max_conns,
    )?;
    opts.preauth_budget
        .set_max_conns_per_ip(file_cfg.preauth_max_conns_per_ip)?;
    opts.udp_limits = UdpNodeLimits::new_with_rates(
        file_cfg.udp_max_global_streams,
        file_cfg.udp_max_user_streams,
        file_cfg.allow_udp_443,
        file_cfg.udp_user_max_pps,
        file_cfg.udp_global_max_pps,
        file_cfg.udp_user_max_bps,
        file_cfg.udp_global_max_bps,
    );

    // v1.1 P2: Configure high-watermark thresholds (explicit TOML > cgroup memory.max 65%/55% > 550/480 MiB)
    if let (Some(enter_mb), Some(exit_mb)) = (
        file_cfg.high_watermark_enter_mb,
        file_cfg.high_watermark_exit_mb,
    ) {
        opts.global_budget
            .set_thresholds(enter_mb * 1024 * 1024, exit_mb * 1024 * 1024);
    } else if let Some(ref cg_path) = cgroup_path {
        if let Some((enter, exit)) = derive_dynamic_watermarks_from_cgroup(cg_path) {
            opts.global_budget.set_thresholds(enter, exit);
            tracing::info!(
                enter_mb = enter / (1024 * 1024),
                exit_mb = exit / (1024 * 1024),
                "derived dynamic high-watermark thresholds from cgroup memory.max"
            );
        }
    }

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
            preauth_budget: Some(Arc::clone(&opts.preauth_budget)),
            shape_adv: Some(Arc::clone(&opts.shape_adv)),
        };
        tracing::info!(controller = %ctrl_local, "kite-server loopback controller listening");
        tokio::spawn(async move {
            if let Err(e) = run_controller(ctrl_listener, ctrl_state).await {
                tracing::error!(error = %e, "controller loop exited");
            }
        });
    }

    // v1.1 P2: Bind TCP listener with configurable backlog >= 1024 via socket2
    let backlog = file_cfg.listen_backlog.max(1_024) as i32;
    let domain = if _parsed_listen.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let sock = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;
    sock.bind(&_parsed_listen.into())?;
    sock.listen(backlog)?;
    let listener = TcpListener::from_std(sock.into())?;

    tracing::info!(
        listen = %file_cfg.listen_addr,
        backlog = backlog,
        max_connections = opts.max_connections,
        kite_enabled = opts.kite_enabled,
        shaping_enabled = opts.shaping_enabled,
        high_wm_enter_mb = opts.global_budget.enter_threshold_bytes() / (1024 * 1024),
        high_wm_exit_mb = opts.global_budget.exit_threshold_bytes() / (1024 * 1024),
        runtime_mode = if cpus <= 1 { "current_thread" } else { "multi_thread" },
        "kite-server v1.6 listening (TLS 1.3+1.2 ring, ALPN h2+http/1.1, wire versions 0x01 & 0x03)"
    );
    run_server(listener, opts).await?;
    Ok(())
}
