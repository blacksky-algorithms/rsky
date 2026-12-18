use async_trait::async_trait;
use rsky_moderation::authz::ozone_member::OzoneMemberAuthorizer;
use rsky_moderation::clock::SystemClock;
use rsky_moderation::config::TenantConfig;
use rsky_moderation::host::OzoneHost;
use rsky_moderation::http::{build_router, AppState};
use rsky_moderation::store::ModerationStorage;
use rsky_oauth::service_jwt::{ServiceJwtError, SigningKeyResolver};
use std::net::SocketAddr;
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

struct UnconfiguredResolver;

#[async_trait]
impl SigningKeyResolver for UnconfiguredResolver {
    async fn resolve_signing_key(
        &self,
        _iss: &str,
        _force_refresh: bool,
    ) -> Result<String, ServiceJwtError> {
        Err(ServiceJwtError::KeyResolution(
            "DID key resolver not yet wired in Commit 0a skeleton".to_owned(),
        ))
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let tenant = TenantConfig::from_env()?;
    let host = Arc::new(OzoneHost::new(
        tenant,
        Arc::new(OzoneMemberAuthorizer::new()),
        Arc::new(SystemClock),
        ModerationStorage::InMemoryStub,
    ));
    let app = build_router(AppState {
        host,
        key_resolver: Arc::new(UnconfiguredResolver),
    })?;

    let addr = SocketAddr::from(([0, 0, 0, 0], 3000));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, "rsky-ozone listening");
    axum::serve(listener, app).await?;
    Ok(())
}
