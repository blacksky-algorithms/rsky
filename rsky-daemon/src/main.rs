use clap::Parser;
use rsky_daemon::server::notify_router;
use rsky_daemon::{
    DriverConfig, DriverStopReason, InMemoryStore, NoopAuthProvider, NoopMetrics, NotifyConfig,
    NotifyToken, RskyIdentityResolver, SpaceDriver, SpaceId, SpaceStore, SpaceSyncer,
    SpaceSyncerConfig, SyncerResources,
};
use rsky_identity::safe_fetch::{NetworkPolicy, SafeClient};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;
use url::Url;

#[derive(Parser)]
#[command(
    name = "rsky-daemon",
    about = "ATProto 0016-beta single-space syncer (standalone CLI uses NoopAuthProvider for publicRead spaces)"
)]
struct Cli {
    /// Target space URI (`at:space/{authority}/{type}/{skey}`).
    #[arg(long, env = "DAEMON_SPACE")]
    space: String,

    /// Optional SQLite database path (defaults to in-memory store when omitted).
    #[arg(long, env = "DAEMON_DB_PATH")]
    db_path: Option<PathBuf>,

    /// HTTP listen address for `confirmRegistration`, `notifySpaceUpdate`, `/_live`, `/_ready`.
    #[arg(long, env = "DAEMON_BIND", default_value = "127.0.0.1:8080")]
    bind: SocketAddr,

    /// Public notification endpoint URL advertised in `authorizeSpaceSync`.
    #[arg(long, env = "DAEMON_NOTIFY_ENDPOINT")]
    notify_endpoint: Option<Url>,

    /// HMAC secret for deterministic `NotifyToken::derive` (env-only recommended).
    #[arg(long, env = "DAEMON_NOTIFY_SECRET", hide_env_values = true)]
    notify_secret: Option<String>,

    /// Optional PLC directory base URL override.
    #[arg(long, env = "DAEMON_PLC_URL")]
    plc_url: Option<String>,

    /// Sweep interval in seconds (must be >= 1).
    #[arg(long, env = "DAEMON_SWEEP_INTERVAL_SECS", default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..))]
    sweep_interval_secs: u64,

    /// Allow private/loopback HTTP targets (local development only).
    #[arg(long, env = "DAEMON_PERMISSIVE_NETWORK", default_value_t = false)]
    permissive_network: bool,
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

async fn run_with_store<S: SpaceStore + 'static>(
    cli: &Cli,
    space: SpaceId,
    store: Arc<S>,
    policy: NetworkPolicy,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut cfg = SpaceSyncerConfig::new(space.clone());
    match (cli.notify_endpoint.clone(), cli.notify_secret.as_deref()) {
        (Some(endpoint), Some(secret)) => {
            if secret.is_empty() {
                return Err("DAEMON_NOTIFY_SECRET must not be empty".into());
            }
            let token = NotifyToken::derive(secret.as_bytes(), &space);
            cfg.notify = Some(NotifyConfig { endpoint, token });
        }
        (Some(endpoint), None) => {
            tracing::warn!(
                "DAEMON_NOTIFY_SECRET unset with DAEMON_NOTIFY_ENDPOINT; generating ephemeral random token"
            );
            cfg.notify = Some(NotifyConfig {
                endpoint,
                token: NotifyToken::random(),
            });
        }
        (None, Some(_)) => {
            tracing::warn!("DAEMON_NOTIFY_SECRET is set without DAEMON_NOTIFY_ENDPOINT; ignoring");
        }
        (None, None) => {}
    }

    let resources = SyncerResources {
        recovery_limiter: Arc::new(Semaphore::new(1)),
        blob_transfer_limiter: Arc::new(Semaphore::new(4)),
        safe_http: SafeClient::new(policy, Duration::from_secs(30))?,
        resolver: Arc::new(RskyIdentityResolver::new(cli.plc_url.clone(), policy)),
        metrics: Arc::new(NoopMetrics),
        max_blob_bytes: rsky_daemon::DEFAULT_MAX_BLOB_BYTES,
    };
    let syncer = Arc::new(SpaceSyncer::new(
        cfg,
        store,
        Arc::new(NoopAuthProvider),
        resources,
    ));

    let cancel = CancellationToken::new();
    let driver = Arc::new(SpaceDriver::new(
        syncer.clone(),
        DriverConfig {
            sweep_interval: Duration::from_secs(cli.sweep_interval_secs),
            ..DriverConfig::default()
        },
        cancel.clone(),
    ));
    let app = notify_router(syncer, driver.ready_flag());
    let listener = tokio::net::TcpListener::bind(cli.bind).await?;
    tracing::info!(bind = %cli.bind, space = %space.space_ref(), "rsky-daemon listening");

    let shutdown = cancel.clone();
    tokio::spawn(async move {
        shutdown_signal().await;
        shutdown.cancel();
    });

    let server_cancel = cancel.clone();
    let server_cancel_on_err = cancel.clone();
    let server_task = tokio::spawn(async move {
        if let Err(err) = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                server_cancel.cancelled().await;
            })
            .await
        {
            tracing::error!(error = %err, "rsky-daemon HTTP server failed");
            server_cancel_on_err.cancel();
        }
    });

    let reason = driver.run().await;
    tracing::info!(?reason, "rsky-daemon driver stopped");
    if reason != DriverStopReason::Cancelled {
        cancel.cancel();
    }
    let _ = server_task.await;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .json()
        .init();

    let cli = Cli::parse();
    let space = SpaceId::parse(&cli.space)?;
    let policy = if cli.permissive_network {
        NetworkPolicy::PERMISSIVE
    } else {
        NetworkPolicy::PUBLIC
    };

    #[cfg(feature = "sqlite")]
    if let Some(ref db_path) = cli.db_path {
        let store = Arc::new(rsky_daemon::SqliteStore::open(db_path, space.clone())?);
        return run_with_store(&cli, space, store, policy).await;
    }

    #[cfg(not(feature = "sqlite"))]
    if cli.db_path.is_some() {
        return Err("rsky-daemon was built without the `sqlite` feature".into());
    }

    let store = Arc::new(InMemoryStore::new(space.clone()));
    run_with_store(&cli, space, store, policy).await
}
