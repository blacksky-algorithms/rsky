use rsky_identity::safe_fetch::{NetworkPolicy, SafeClient};
use rsky_moderation::authz::ozone_member::OzoneMemberAuthorizer;
use rsky_moderation::clock::{Clock, SystemClock};
use rsky_moderation::config::{RuntimeConfig, TenantConfig};
use rsky_moderation::daemons::{
    spawn_daemons, DaemonRunner, EmailSender, PdsEmailSender, PdsPushClient, SafePdsPushClient,
};
use rsky_moderation::host::{AppViewProxy, OzoneHost};
use rsky_moderation::http::{build_router, AppState, IdResolverSigningKeyResolver};
use rsky_moderation::sequencer::{
    run_postgres_listener_with_tls, LabelSequencer, PgLabelSource, SequencerConfig,
};
use rsky_moderation::store::ozone_pg::{LabelSigner, OzonePgStore};
use rsky_moderation::store::pg_tls::{create_pg_pool, parse_pg_config, PgTlsMode};
use rsky_moderation::store::ModerationStorage;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

const HTTP_TIMEOUT: Duration = Duration::from_secs(10);

fn require_signing_key(tenant: &TenantConfig) -> Result<&str, rsky_moderation_core::ModError> {
    tenant
        .signing_key_hex
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .ok_or_else(|| {
            rsky_moderation_core::ModError::InvalidRequest(
                "OZONE_SIGNING_KEY_HEX is required".to_owned(),
            )
        })
}

fn network_policy(allow_loopback: bool) -> NetworkPolicy {
    if allow_loopback {
        NetworkPolicy::PERMISSIVE
    } else {
        NetworkPolicy::PUBLIC
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let tenant = TenantConfig::from_env()?;
    let _ = require_signing_key(&tenant)?;
    let runtime = RuntimeConfig::from_env()?;

    let ca_cert_pem = match runtime.db_ca_cert_path.as_deref() {
        Some(path) => Some(std::fs::read_to_string(path)?),
        None => None,
    };
    let tls_mode = PgTlsMode::from_settings(
        &runtime.database_url,
        runtime.db_ssl_mode.as_deref(),
        ca_cert_pem,
    )?;
    let pool = create_pg_pool(&runtime.database_url, &tls_mode)?;

    let mut ozone_store = OzonePgStore::new(pool.clone());
    ozone_store.verify_schema_fingerprint().await?;
    ozone_store
        .check_pending_scheduled_actions(runtime.allow_pending_scheduled_actions)
        .await?;

    let label_signer = LabelSigner::provision(&ozone_store, &tenant)
        .await?
        .ok_or_else(|| {
            rsky_moderation_core::ModError::InvalidRequest(
                "OZONE_SIGNING_KEY_HEX is required".to_owned(),
            )
        })?;
    ozone_store = ozone_store.with_label_signer(label_signer.clone());

    let ozone = Arc::new(ozone_store);
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let authorizer = Arc::new(OzoneMemberAuthorizer::with_store(Arc::clone(&ozone)));
    let daemon_cfg = tenant.daemons.clone();
    let policy = network_policy(runtime.allow_loopback_http);

    let mut raw_host = OzoneHost::new(
        tenant.clone(),
        authorizer,
        Arc::clone(&clock),
        ModerationStorage::Postgres {
            ozone: Arc::clone(&ozone),
        },
    );
    if tenant.appview_url.is_some() {
        raw_host =
            raw_host.with_appview_proxy(AppViewProxy::new(SafeClient::new(policy, HTTP_TIMEOUT)?));
    }
    if let (Some(pds_target), Some(key_hex)) = (tenant.pds_target(), tenant.signing_key_hex.clone())
    {
        let mailer = PdsEmailSender::new(
            SafeClient::new(policy, HTTP_TIMEOUT)?,
            pds_target,
            tenant.labeler_did.to_string(),
            key_hex,
            Arc::clone(&clock),
        );
        raw_host = raw_host.with_email_sender(Arc::new(mailer) as Arc<dyn EmailSender>);
    }
    let host = Arc::new(raw_host);

    let label_source = PgLabelSource::new(pool.clone()).with_signer(label_signer);
    let seq_cfg = SequencerConfig {
        channel_capacity: runtime.sequencer_subscriber_buffer,
        ..SequencerConfig::default()
    };
    let sequencer = Arc::new(LabelSequencer::new(seq_cfg, Arc::new(label_source))?);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let pg_config = parse_pg_config(&runtime.database_url, &tls_mode)?;
    let listener_task = tokio::spawn(run_postgres_listener_with_tls(
        Arc::clone(&sequencer),
        pg_config,
        tls_mode,
        shutdown_rx.clone(),
    ));

    let mut daemon_runner = DaemonRunner::new(daemon_cfg.clone(), Arc::clone(&host))?;
    if let (Some(pds_target), Some(key_hex)) = (tenant.pds_target(), tenant.signing_key_hex.clone())
    {
        let pds_client = SafePdsPushClient::new(
            SafeClient::new(policy, HTTP_TIMEOUT)?,
            pds_target,
            tenant.labeler_did.to_string(),
            key_hex,
            Arc::clone(&clock),
        );
        daemon_runner = daemon_runner.with_pds_push(Arc::new(pds_client) as Arc<dyn PdsPushClient>);
    }
    if tenant.appview_push_events {
        if let (Some(av_target), Some(key_hex)) =
            (tenant.appview_target(), tenant.signing_key_hex.clone())
        {
            let av_client = SafePdsPushClient::new(
                SafeClient::new(policy, HTTP_TIMEOUT)?,
                av_target,
                tenant.labeler_did.to_string(),
                key_hex,
                Arc::clone(&clock),
            );
            daemon_runner =
                daemon_runner.with_appview_push(Arc::new(av_client) as Arc<dyn PdsPushClient>);
        }
    } else if tenant.appview_url.is_some() {
        tracing::warn!(
            "OZONE_APPVIEW_URL is configured while OZONE_APPVIEW_PUSH_EVENTS is false; appview takedown push events are disabled"
        );
    }
    tracing::info!(
        push_targets = ?tenant.resolve_takedown_push_targets(&[]),
        appview_push_events = tenant.appview_push_events,
        "resolved takedown push targets"
    );
    let daemon_handles = spawn_daemons(Arc::new(daemon_runner), daemon_cfg, shutdown_rx.clone());

    let key_resolver = Arc::new(IdResolverSigningKeyResolver::new(
        Some(runtime.did_plc_url),
        policy,
    ));
    let app = build_router(AppState {
        host: Arc::clone(&host),
        key_resolver,
        sequencer: Some(Arc::clone(&sequencer)),
    })?;

    let addr = SocketAddr::from(([0, 0, 0, 0], runtime.port));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, "rsky-ozone listening");

    let shutdown_tx_for_server = shutdown_tx.clone();
    let sequencer_for_shutdown = Arc::clone(&sequencer);
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            tracing::info!("shutdown signal received; draining rsky-ozone");
            sequencer_for_shutdown.shutdown();
            let _ = shutdown_tx_for_server.send(true);
        })
        .await?;

    sequencer.shutdown();
    let _ = shutdown_tx.send(true);
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(async move {
        let _ = listener_task.await;
    });
    for handle in daemon_handles {
        tasks.spawn(async move {
            let _ = handle.await;
        });
    }
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    tracing::info!("rsky-ozone exited cleanly");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsky_moderation::config::{DaemonConfig, PeerModPolicy, ServiceTokens};
    use rsky_moderation_core::Did;

    fn sample_tenant(key: Option<&str>) -> TenantConfig {
        TenantConfig {
            labeler_did: Did::parse("did:plc:d2mkddsbmnrgr3domzg5qexf").expect("did"),
            public_url: "https://mod.example.test".to_owned(),
            appview_url: None,
            appview_did: None,
            appview_push_events: false,
            pds_url: None,
            pds_did: None,
            signing_key_hex: key.map(ToOwned::to_owned),
            service_tokens: ServiceTokens::default(),
            peer_mod_policy: PeerModPolicy::default(),
            daemons: DaemonConfig::default(),
        }
    }

    #[test]
    fn require_signing_key_fails_closed_when_missing_or_blank() {
        assert!(require_signing_key(&sample_tenant(None)).is_err());
        assert!(require_signing_key(&sample_tenant(Some(""))).is_err());
        assert!(require_signing_key(&sample_tenant(Some("   "))).is_err());
        assert_eq!(
            require_signing_key(&sample_tenant(Some("1111"))).expect("present"),
            "1111"
        );
    }
}
