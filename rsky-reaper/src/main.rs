//! The purge service: serve the enrolment surface, and visit each enrolled
//! account when it is worth visiting.
//!
//! Deliberately thin. Everything that decides anything lives in the library
//! and is tested there; what is here is wiring, a clock, and the two things
//! that run forever.

use rsky_identity::safe_fetch::{NetworkPolicy, SafeClient};
use rsky_identity::types::{IdentityResolverOpts, MemoryCache};
use rsky_identity::IdResolver;
use rsky_oauth_client::types::{ClientConfig, SigningKeyset};
use rsky_oauth_client::{ConfidentialOAuthClient, IdentityResolver};
use rsky_reaper::config::Config;
use rsky_reaper::error::ReaperError;
use rsky_reaper::http::{router, AppState};
use rsky_reaper::lifecycle::PublicTransport;
use rsky_reaper::runner::Runner;
use rsky_reaper::space::SpaceClient;
use rsky_reaper::store::SqliteStore;
use rsky_reaper::supervisor::{self, Visit};
use rsky_reaper::transport::OAuthTransport;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

/// How long an outbound request is given.
const OUTBOUND_TIMEOUT: Duration = Duration::from_secs(30);

/// How often an account's standing is checked when nothing has gone wrong.
/// Where it is costs a resolution and a request, and changes rarely.
const STANDING_INTERVAL: Duration = Duration::from_secs(6 * 3600);

/// The longest the service sleeps with nothing to do, so an account that
/// enrolled while it slept is picked up.
const MAX_SLEEP: Duration = Duration::from_secs(900);

/// What the supervisor remembers about an account between visits.
#[derive(Default)]
struct Known {
    consecutive_failures: u32,
    next: Option<chrono::DateTime<chrono::Utc>>,
    checked_standing_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let config = Arc::new(<Config as clap::Parser>::parse());
    config.validate()?;
    let store = Arc::new(SqliteStore::open(&config.db_path)?);
    let client = Arc::new(oauth_client(&config)?);
    let identity: Arc<dyn IdentityResolver> = Arc::new(id_resolver(&config));
    let public = Arc::new(PublicTransport::new(OUTBOUND_TIMEOUT));

    tracing::info!(
        client_id = %config.client_id(),
        bind = %config.bind,
        db = %config.db_path.display(),
        scope = %config.scope(),
        "purge service starting"
    );

    let listener = tokio::net::TcpListener::bind(&config.bind).await?;
    let state = AppState {
        config: Arc::clone(&config),
        client: Arc::clone(&client),
    };
    let serving = tokio::spawn(async move {
        axum::serve(listener, router(state))
            .with_graceful_shutdown(shutdown())
            .await
    });

    purging(config, store, client, identity, public).await;
    let _ = serving.await;
    Ok(())
}

/// Visit each enrolled account when it is worth visiting, until asked to stop.
async fn purging(
    config: Arc<Config>,
    store: Arc<SqliteStore>,
    client: Arc<ConfidentialOAuthClient>,
    identity: Arc<dyn IdentityResolver>,
    public: Arc<PublicTransport>,
) {
    let margin = match config.margin() {
        Ok(margin) => margin,
        Err(error) => {
            tracing::error!(%error, "refusing to run");
            return;
        }
    };
    // One runner per account: each carries that account's session, and holds
    // that account's schedules between passes.
    let mut runners: HashMap<String, Runner<OAuthTransport>> = HashMap::new();
    let mut known: HashMap<String, Known> = HashMap::new();
    let mut stopping = Box::pin(shutdown());

    loop {
        let now = chrono::Utc::now();
        let enrolled = match store.enrolled() {
            Ok(enrolled) => enrolled,
            Err(error) => {
                tracing::error!(%error, "cannot read the enrolments");
                Vec::new()
            }
        };
        runners.retain(|did, _| enrolled.contains(did));
        known.retain(|did, _| enrolled.contains(did));

        for did in &enrolled {
            let state = known.entry(did.clone()).or_default();
            if state.next.is_some_and(|next| next > now) {
                continue;
            }
            let check_standing = state
                .checked_standing_at
                .is_none_or(|at| now.signed_duration_since(at) >= chrono_std(STANDING_INTERVAL));
            let runner = runners.entry(did.clone()).or_insert_with(|| {
                Runner::new(
                    SpaceClient::new(OAuthTransport::new(Arc::clone(&client), did.clone())),
                    margin,
                    config.reenumerate_interval(),
                )
                .with_batch_size(config.batch())
                .with_give_up_after(config.give_up_after())
            });

            let visit = supervisor::visit(
                &store,
                runner,
                public.as_ref(),
                identity.as_ref(),
                did,
                check_standing,
                config.poll_interval(),
                now,
            )
            .await;
            report(&visit);

            let state = known.entry(did.clone()).or_default();
            if check_standing && visit.failure.is_none() {
                state.checked_standing_at = Some(now);
            }
            if visit.warrants_standing_check() {
                state.checked_standing_at = None;
            }
            state.consecutive_failures = if visit.failed() {
                state.consecutive_failures.saturating_add(1)
            } else {
                0
            };
            let visit = visit.with_backoff(
                state.consecutive_failures.saturating_sub(1),
                config.poll_interval(),
                MAX_SLEEP,
                now,
            );
            state.next = Some(visit.next);
        }

        let nexts: Vec<chrono::DateTime<chrono::Utc>> =
            known.values().filter_map(|state| state.next).collect();
        let sleep = supervisor::sleep_for(&nexts, chrono::Utc::now(), MAX_SLEEP);
        tokio::select! {
            _ = tokio::time::sleep(sleep) => {}
            _ = &mut stopping => {
                tracing::info!("stopping");
                return;
            }
        }
    }
}

fn report(visit: &Visit) {
    let did = &visit.did;
    if let Some(standing) = &visit.standing {
        if !standing.is_servable() {
            tracing::warn!(did, ?standing, "not serving this account");
        }
    }
    if let Some(report) = &visit.report {
        if report.deleted_records > 0 || report.abandoned > 0 || report.unusable > 0 {
            tracing::info!(
                did,
                deleted = report.deleted_records,
                cancelled = report.cancelled,
                abandoned = report.abandoned,
                unusable = report.unusable,
                "pass complete"
            );
        }
    }
    if let Some(failure) = &visit.failure {
        tracing::warn!(did, %failure, "visit did not complete");
    }
}

fn chrono_std(duration: Duration) -> chrono::Duration {
    chrono::Duration::from_std(duration).unwrap_or(chrono::Duration::MAX)
}

fn oauth_client(config: &Config) -> Result<ConfidentialOAuthClient, ReaperError> {
    let keyset = SigningKeyset::new(vec![config.client_key()?])
        .map_err(|error| ReaperError::Config(format!("unusable client key: {error}")))?;
    let client_config = ClientConfig::new(
        config.client_id(),
        config.redirect_uri(),
        config.scope(),
        keyset,
    )
    .map_err(|error| ReaperError::Config(error.to_string()))?;
    let safe = SafeClient::new(NetworkPolicy::PUBLIC, OUTBOUND_TIMEOUT)
        .map_err(|error| ReaperError::Config(error.to_string()))?;
    Ok(ConfidentialOAuthClient::with_components(
        client_config,
        safe,
        Arc::new(id_resolver(config)),
        Arc::new(rsky_oauth_client::types::SystemClock),
    ))
}

/// A DID is re-resolved rather than remembered, so the cache is short: it
/// exists to stop one pass resolving the same account twice, not to save a
/// lookup across hours. Treating a resolution as permanent is what turns a
/// migration into a silent failure.
fn id_resolver(config: &Config) -> IdResolver {
    IdResolver::new(IdentityResolverOpts {
        timeout: Some(OUTBOUND_TIMEOUT),
        plc_url: Some(config.plc_url.clone()),
        did_cache: Some(Arc::new(MemoryCache::new(
            Some(Duration::from_secs(60)),
            Some(Duration::from_secs(300)),
        ))),
        backup_nameservers: None,
    })
}

async fn shutdown() {
    let _ = tokio::signal::ctrl_c().await;
}
