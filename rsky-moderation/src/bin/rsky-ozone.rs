use async_trait::async_trait;
use rsky_common::sign::{public_key_from_secret, secret_key_from_hex};
use rsky_crypto::constants::SECP256K1_JWT_ALG;
use rsky_crypto::did::format_did_key;
use rsky_identity::safe_fetch::{NetworkPolicy, Redirects, SafeClient};
use rsky_moderation::authz::ozone_member::OzoneMemberAuthorizer;
use rsky_moderation::clock::{Clock, SystemClock};
use rsky_moderation::config::{RuntimeConfig, TenantConfig};
use rsky_moderation::daemons::{
    spawn_daemons, DaemonRunner, EmailSender, PdsEmailSender, PdsPushClient, SafePdsPushClient,
    XrpcServiceTarget,
};
use rsky_moderation::host::OzoneHost;
use rsky_moderation::http::{build_router_with_sequencer, AppState};
use rsky_moderation::sequencer::{
    run_postgres_listener_with_tls, LabelSequencer, PgLabelSource, SequencerConfig,
};
use rsky_moderation::store::ozone_pg::{LabelSigner, OzonePgStore};
use rsky_moderation::store::pg_tls::{create_pg_pool, parse_pg_config, PgTlsMode};
use rsky_moderation::store::space_pg::PgSpaceModStore;
use rsky_moderation::store::ModerationStorage;
use rsky_moderation_core::Did;
use rsky_oauth::service_jwt::{ServiceJwtError, SigningKeyResolver};
use serde_json::Value;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{watch, RwLock};
use tracing_subscriber::EnvFilter;

const MAX_DID_DOC_BYTES: usize = 512 * 1024;
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_DID_CACHE_ENTRIES: usize = 1024;
const DID_CACHE_TTL: Duration = Duration::from_secs(600);

fn network_policy(allow_loopback: bool) -> NetworkPolicy {
    if allow_loopback {
        NetworkPolicy {
            allow_loopback: true,
            allow_private: true,
            allow_http: true,
        }
    } else {
        NetworkPolicy::PUBLIC
    }
}

struct CachedKey {
    did_key: String,
    inserted_at: Instant,
}

struct HttpDidKeyResolver {
    plc_url: String,
    allow_loopback: bool,
    client: SafeClient,
    cache: RwLock<HashMap<String, CachedKey>>,
}

impl HttpDidKeyResolver {
    fn new(plc_url: String, allow_loopback: bool) -> Result<Self, Box<dyn std::error::Error>> {
        let client = SafeClient::new(network_policy(allow_loopback), HTTP_TIMEOUT)?;
        Ok(Self {
            plc_url: plc_url.trim_end_matches('/').to_owned(),
            allow_loopback,
            client,
            cache: RwLock::new(HashMap::new()),
        })
    }

    fn did_doc_url(&self, did: &str) -> Result<String, ServiceJwtError> {
        Did::parse(did).map_err(|_| ServiceJwtError::BadJwtIss)?;
        if let Some(suffix) = did.strip_prefix("did:plc:") {
            let valid_plc = suffix.len() == 24
                && suffix
                    .bytes()
                    .all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'));
            if !valid_plc {
                return Err(ServiceJwtError::BadJwtIss);
            }
            return Ok(format!("{}/{did}", self.plc_url));
        }
        if let Some(rest) = did.strip_prefix("did:web:") {
            if rest.is_empty()
                || rest.contains('/')
                || rest.contains('?')
                || rest.contains('#')
                || rest.contains('@')
                || rest.contains("..")
                || rest.chars().any(char::is_whitespace)
            {
                return Err(ServiceJwtError::BadJwtIss);
            }
            let mut segments = rest.split(':');
            let raw_host = segments.next().ok_or(ServiceJwtError::BadJwtIss)?;
            let host_port = raw_host.replace("%3A", ":").replace("%3a", ":");
            let host_only = host_port.split(':').next().unwrap_or_default();
            if host_only.is_empty()
                || !host_only
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
            {
                return Err(ServiceJwtError::BadJwtIss);
            }
            if let Some((_, port_str)) = host_port.split_once(':') {
                if port_str.parse::<u16>().is_err() {
                    return Err(ServiceJwtError::BadJwtIss);
                }
            }
            let is_exact_loopback = host_only == "localhost" || host_only == "127.0.0.1";
            let scheme = if self.allow_loopback && is_exact_loopback {
                "http"
            } else {
                "https"
            };
            let path_parts: Vec<&str> = segments.collect();
            if path_parts.is_empty() {
                return Ok(format!("{scheme}://{host_port}/.well-known/did.json"));
            }
            for seg in &path_parts {
                if seg.is_empty() || *seg == "." || *seg == ".." {
                    return Err(ServiceJwtError::BadJwtIss);
                }
            }
            return Ok(format!(
                "{scheme}://{host_port}/{}/did.json",
                path_parts.join("/")
            ));
        }
        Err(ServiceJwtError::KeyResolution(format!(
            "unsupported DID method: {did}"
        )))
    }
}

#[async_trait]
impl SigningKeyResolver for HttpDidKeyResolver {
    async fn resolve_signing_key(
        &self,
        iss: &str,
        force_refresh: bool,
    ) -> Result<String, ServiceJwtError> {
        let now = Instant::now();
        if !force_refresh {
            if let Some(entry) = self.cache.read().await.get(iss) {
                if now.duration_since(entry.inserted_at) < DID_CACHE_TTL {
                    return Ok(entry.did_key.clone());
                }
            }
        }
        let url_str = self.did_doc_url(iss)?;
        let parsed = url_str
            .parse()
            .map_err(|e| ServiceJwtError::KeyResolution(format!("invalid DID URL: {e}")))?;
        let resp = self
            .client
            .get(parsed, Redirects::None)
            .await
            .map_err(|e| ServiceJwtError::KeyResolution(format!("DID fetch failed: {e}")))?;
        let (status, body) = SafeClient::read_bounded(resp, MAX_DID_DOC_BYTES)
            .await
            .map_err(|e| ServiceJwtError::KeyResolution(format!("DID read failed: {e}")))?;
        if !status.is_success() {
            return Err(ServiceJwtError::KeyResolution(format!(
                "DID doc returned status {status}"
            )));
        }
        let doc: Value = serde_json::from_slice(&body)
            .map_err(|e| ServiceJwtError::KeyResolution(format!("invalid DID doc JSON: {e}")))?;
        let methods = doc
            .get("verificationMethod")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                ServiceJwtError::KeyResolution("DID doc missing verificationMethod".to_owned())
            })?;
        let multibase = methods
            .iter()
            .find(|m| {
                m.get("id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| id.ends_with("#atproto"))
            })
            .and_then(|m| m.get("publicKeyMultibase"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ServiceJwtError::KeyResolution("DID doc missing #atproto key".to_owned())
            })?;
        let did_key = if multibase.starts_with("did:key:") {
            multibase.to_owned()
        } else {
            format!("did:key:{multibase}")
        };
        let mut cache = self.cache.write().await;
        cache.retain(|_, v| now.duration_since(v.inserted_at) < DID_CACHE_TTL);
        if cache.len() >= MAX_DID_CACHE_ENTRIES {
            if let Some(oldest_key) = cache
                .iter()
                .min_by_key(|(_, v)| v.inserted_at)
                .map(|(k, _)| k.clone())
            {
                cache.remove(&oldest_key);
            }
        }
        cache.insert(
            iss.to_owned(),
            CachedKey {
                did_key: did_key.clone(),
                inserted_at: now,
            },
        );
        Ok(did_key)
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

    let mut label_signer: Option<LabelSigner> = None;
    if let Some(signing_key_hex) = tenant.signing_key_hex.as_deref() {
        let sk = secret_key_from_hex(signing_key_hex)
            .map_err(|e| format!("invalid OZONE_SIGNING_KEY_HEX: {e}"))?;
        let pk = public_key_from_secret(&sk);
        let did_key = format_did_key(
            SECP256K1_JWT_ALG.to_owned(),
            pk.serialize_uncompressed().to_vec(),
        )
        .map_err(|e| format!("failed to format signing did:key: {e}"))?;
        let signing_key_id = ozone_store.ensure_signing_key(&did_key).await?;
        let signer = LabelSigner {
            src: tenant.labeler_did.to_string(),
            signing_key_hex: signing_key_hex.to_owned(),
            signing_key_id,
        };
        ozone_store = ozone_store.with_label_signer(signer.clone());
        label_signer = Some(signer);
    }

    let ozone = Arc::new(ozone_store);
    let spaces = Arc::new(PgSpaceModStore::new(pool.clone()));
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
            spaces,
        },
    );
    if let (Some(pds_url), Some(pds_did), Some(key_hex)) = (
        tenant.pds_url.clone(),
        tenant.pds_did.clone(),
        tenant.signing_key_hex.clone(),
    ) {
        let mailer = PdsEmailSender::new(
            SafeClient::new(policy, HTTP_TIMEOUT)?,
            XrpcServiceTarget {
                url: pds_url,
                did: pds_did,
            },
            tenant.labeler_did.to_string(),
            key_hex,
            Arc::clone(&clock),
        );
        raw_host = raw_host.with_email_sender(Arc::new(mailer) as Arc<dyn EmailSender>);
    }
    let host = Arc::new(raw_host);

    let mut label_source = PgLabelSource::new(pool.clone());
    if let Some(signer) = label_signer {
        label_source = label_source.with_signer(signer);
    }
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
    if let (Some(pds_url), Some(pds_did), Some(key_hex)) = (
        tenant.pds_url.clone(),
        tenant.pds_did.clone(),
        tenant.signing_key_hex.clone(),
    ) {
        let pds_client = SafePdsPushClient::new(
            SafeClient::new(policy, HTTP_TIMEOUT)?,
            XrpcServiceTarget {
                url: pds_url,
                did: pds_did,
            },
            tenant.labeler_did.to_string(),
            key_hex,
            Arc::clone(&clock),
        );
        daemon_runner = daemon_runner.with_pds_push(Arc::new(pds_client) as Arc<dyn PdsPushClient>);
    }
    if let (Some(av_url), Some(av_did), Some(key_hex)) = (
        tenant.appview_url.clone(),
        tenant.appview_did.clone(),
        tenant.signing_key_hex.clone(),
    ) {
        let av_client = SafePdsPushClient::new(
            SafeClient::new(policy, HTTP_TIMEOUT)?,
            XrpcServiceTarget {
                url: av_url,
                did: av_did,
            },
            tenant.labeler_did.to_string(),
            key_hex,
            Arc::clone(&clock),
        );
        daemon_runner =
            daemon_runner.with_appview_push(Arc::new(av_client) as Arc<dyn PdsPushClient>);
    }
    let daemon_handles = spawn_daemons(Arc::new(daemon_runner), daemon_cfg, shutdown_rx.clone());

    let key_resolver = Arc::new(HttpDidKeyResolver::new(
        runtime.did_plc_url,
        runtime.allow_loopback_http,
    )?);
    let app = build_router_with_sequencer(
        AppState {
            host: Arc::clone(&host),
            key_resolver,
        },
        Some(Arc::clone(&sequencer)),
    )?;

    let addr = SocketAddr::from(([0, 0, 0, 0], runtime.port));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, "rsky-ozone listening");

    let shutdown_tx_for_server = shutdown_tx.clone();
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            tracing::info!("shutdown signal received; draining rsky-ozone");
            let _ = shutdown_tx_for_server.send(true);
        })
        .await?;

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(5), listener_task).await;
    for handle in daemon_handles {
        let _ = tokio::time::timeout(Duration::from_secs(5), handle).await;
    }
    tracing::info!("rsky-ozone exited cleanly");
    Ok(())
}
