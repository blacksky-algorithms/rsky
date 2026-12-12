//! Space-host service entrypoint: parse config, wire the authority, policy,
//! stores, and HTTP surface, and serve until shutdown.

use clap::Parser;
use rsky_identity::did::did_resolver::DidResolver;
use rsky_identity::types::{DidResolverOpts, MemoryCache};
use rsky_oauth::dpop::{DpopManager, InMemoryReplayStore};
use rsky_space::space_id::SpaceId;
use rsky_space_host::attestation::HttpMetadataFetcher;
use rsky_space_host::authority::Authority;
use rsky_space_host::config::{Config, PolicyMode};
use rsky_space_host::http::{router, AppState, DEFAULT_REGISTRATION_TTL_SECS};
use rsky_space_host::keys::{DocKeyResolver, ResolverDocSource};
use rsky_space_host::managing_app::HttpManagingApp;
use rsky_space_host::membership::InMemoryMembership;
use rsky_space_host::notify::HttpNotifier;
use rsky_space_host::policy::Policy;
use rsky_space_host::signing::Signer;
use rsky_space_host::store::SqliteStore;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock before unix epoch")
        .as_secs()
}

fn random_jti() -> String {
    hex::encode(rand::random::<[u8; 16]>())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("shutdown signal received");
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cfg = Config::parse();
    cfg.validate()?;
    let signer = Signer::from_hex(&cfg.signing_key_hex)?;
    let space = SpaceId::new(
        cfg.authority_did.clone(),
        cfg.space_type().to_string(),
        cfg.space_skey().to_string(),
    );
    let authority = Authority::new(space, signer.clone());

    let now: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(unix_now);
    let jti: Arc<dyn Fn() -> String + Send + Sync> = Arc::new(random_jti);
    let docs = Arc::new(ResolverDocSource::new(DidResolver::new(DidResolverOpts {
        timeout: None,
        plc_url: Some(cfg.plc_url.clone()),
        did_cache: std::sync::Arc::new(MemoryCache::new(None, None)),
    })));
    let policy = policy_from_config(&cfg, &signer, &docs, &now, &jti);
    let store = Arc::new(SqliteStore::open(&cfg.db_path)?);
    let state = AppState {
        authority: Arc::new(authority),
        policy: Arc::new(policy),
        keys: Arc::new(DocKeyResolver::new(docs.clone())),
        docs,
        metadata: Arc::new(HttpMetadataFetcher::new()),
        jti_store: store.clone(),
        writers: store.clone(),
        registrations: store,
        notifier: Arc::new(HttpNotifier::new(
            cfg.authority_did.clone(),
            signer,
            now.clone(),
            jti.clone(),
        )),
        dpop: Arc::new(DpopManager::new(
            None,
            Box::new(InMemoryReplayStore::default()),
        )),
        public_url: cfg.public_url.clone(),
        now,
        jti,
        registration_ttl_secs: DEFAULT_REGISTRATION_TTL_SECS,
    };

    let listener = tokio::net::TcpListener::bind(&cfg.bind).await?;
    tracing::info!(
        space = %state.authority.space_uri(),
        authority_key = %state.authority.signer.did_key(),
        policy = ?cfg.policy,
        bind = %cfg.bind,
        db = %cfg.db_path,
        "space-host serving"
    );
    axum::serve(listener, router(state))
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

/// Build the space's policy from the configuration.
///
/// Extracted from `main` so it can be tested. It is the one piece of real
/// decision-making in the startup path -- every other line here is wiring --
/// and it decides an authorization policy: which reads are public, which
/// writes are, and which apps may ask at all. Transposing two of those
/// fields would be a security bug that compiles, runs, and looks right.
fn policy_from_config(
    cfg: &Config,
    signer: &Signer,
    docs: &Arc<ResolverDocSource>,
    now: &Arc<dyn Fn() -> u64 + Send + Sync>,
    jti: &Arc<dyn Fn() -> String + Send + Sync>,
) -> Policy {
    match cfg.policy {
        PolicyMode::Personalspace => Policy::Personalspace,
        PolicyMode::Memberspace => Policy::Memberspace {
            public_read: cfg.public_read,
            public_write: cfg.public_write,
            allowed_apps: cfg.allowed_app_list(),
            publish_policy: false,
            publish_members: false,
            members: Arc::new(InMemoryMembership::new(cfg.member_dids())),
        },
        PolicyMode::Managedspace => Policy::Managedspace {
            service_id: cfg.managing_app.clone(),
            publish_policy: false,
            client: Arc::new(HttpManagingApp::new(
                cfg.managing_app.clone(),
                cfg.authority_did.clone(),
                signer.clone(),
                docs.clone(),
                now.clone(),
                jti.clone(),
            )),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_from(args: &[&str]) -> Config {
        let mut all = vec![
            "rsky-space-host",
            "--authority-did",
            "did:plc:authority",
            "--signing-key-hex",
        ];
        let key = "aa".repeat(32);
        all.push(&key);
        all.extend_from_slice(args);
        Config::try_parse_from(all).expect("parses")
    }

    fn deps() -> (
        Signer,
        Arc<ResolverDocSource>,
        Arc<dyn Fn() -> u64 + Send + Sync>,
        Arc<dyn Fn() -> String + Send + Sync>,
    ) {
        let signer = Signer::from_hex(&"aa".repeat(32)).expect("a valid key");
        let docs = Arc::new(ResolverDocSource::new(DidResolver::new(DidResolverOpts {
            timeout: None,
            plc_url: Some("https://plc.example".to_string()),
            did_cache: std::sync::Arc::new(MemoryCache::new(None, None)),
        })));
        let now: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(|| 1000);
        let jti: Arc<dyn Fn() -> String + Send + Sync> = Arc::new(|| "jti".to_string());
        (signer, docs, now, jti)
    }

    /// Each mode builds the policy it names, and the two public flags do not
    /// cross.
    ///
    /// This is the only decision `main` makes. `public_read` and
    /// `public_write` are the same type, sit next to each other, and are set
    /// from fields of the same name -- which is exactly the shape of a
    /// transposition that compiles, runs, and quietly opens a space's writes
    /// to anyone. The test sets them differently so a swap cannot pass.
    #[test]
    fn the_policy_follows_the_configured_mode() {
        let (signer, docs, now, jti) = deps();
        let build = |args: &[&str]| policy_from_config(&cfg_from(args), &signer, &docs, &now, &jti);

        assert!(matches!(
            build(&["--policy", "personalspace"]),
            Policy::Personalspace
        ));

        // Deliberately asymmetric: read public, write not.
        match build(&["--policy", "memberspace", "--public-read"]) {
            Policy::Memberspace {
                public_read,
                public_write,
                allowed_apps,
                ..
            } => {
                assert!(public_read, "--public-read did not reach public_read");
                assert!(!public_write, "write was opened by a read-only flag");
                assert_eq!(allowed_apps, None, "no --allowed-apps must not gate");
            }
            _ => panic!("expected a memberspace policy"),
        }

        // And the other way round, so neither flag can stand in for the other.
        match build(&["--policy", "memberspace", "--public-write"]) {
            Policy::Memberspace {
                public_read,
                public_write,
                ..
            } => {
                assert!(!public_read, "read was opened by a write-only flag");
                assert!(public_write, "--public-write did not reach public_write");
            }
            _ => panic!("expected a memberspace policy"),
        }

        match build(&[
            "--policy",
            "managedspace",
            "--managing-app",
            "did:web:app.example#managing_app",
        ]) {
            Policy::Managedspace { service_id, .. } => {
                assert_eq!(service_id, "did:web:app.example#managing_app");
            }
            _ => panic!("expected a managedspace policy"),
        }
    }
}
