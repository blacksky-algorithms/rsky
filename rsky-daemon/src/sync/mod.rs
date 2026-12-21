pub mod notify;
pub mod repo;
pub mod writers;

use crate::auth::{SyncAssertions, SyncAuthProvider};
use crate::client::repo_host::HttpRepoHost;
use crate::client::space_host::HttpSpaceHost;
use crate::error::{DaemonError, ErrorDisposition};
use crate::identity::IdentityResolver;
use crate::metrics::SyncMetrics;
use crate::store::SpaceStore;
use crate::types::{Did, NotifyConfig, SpaceCredential, SpaceSyncerConfig, Tid};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use lexicon_cid::Cid;
use rsky_identity::safe_fetch::SafeClient;
use rsky_lexicon::com::atproto::space::{
    ConfirmRegistrationInput, ConfirmRegistrationOutput, NotifySpaceUpdateInput,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::{Mutex, Semaphore};
use tokio_util::sync::CancellationToken;
use url::Url;

pub use notify::confirm_registration;

/// Default cap on a single `getBlob` response body.
pub const DEFAULT_MAX_BLOB_BYTES: usize = 20 * 1024 * 1024;

/// Shared cross-space resource governance passed into every [`SpaceSyncer`] by
/// a multi-space host.
#[derive(Clone)]
pub struct SyncerResources {
    pub recovery_limiter: Arc<Semaphore>,
    pub blob_transfer_limiter: Arc<Semaphore>,
    pub safe_http: SafeClient,
    pub resolver: Arc<dyn IdentityResolver>,
    pub metrics: Arc<dyn SyncMetrics>,
    pub max_blob_bytes: usize,
}

/// Summary returned by a single [`SpaceSyncer::sweep`] pass.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SweepReport {
    pub writers_synced: usize,
    pub writers_removed: usize,
    pub writers_unavailable: usize,
    pub writers_failed: usize,
    pub full_resweep: bool,
}

/// Outcome of handling an inbound `com.atproto.space.notifySpaceUpdate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateAction {
    /// Synced the updated writer repo.
    RepoSynced(Did),
    /// Removed the writer from the local store.
    RepoRemoved(Did),
    /// Space revision gap detected; performed `listWriters` catch-up.
    GapCaughtUp(SweepReport),
    /// Registration expired; reauthorized and caught up.
    Reauthorized,
    /// Confirmed `SpaceDeleted` with authority and purged local state.
    SpacePurged,
    /// `spaceDeleted` notice arrived, but authority did not confirm `SpaceDeleted`; retained state.
    DeletionUnconfirmed,
    /// Duplicate or already-processed notification; no work needed.
    Ignored,
}

/// Pure, deterministic single-space 0016-beta sync state machine (zero `tokio::sleep`).
pub struct SpaceSyncer<S: SpaceStore> {
    pub(crate) config: SpaceSyncerConfig,
    pub(crate) store: Arc<S>,
    pub(crate) auth: Arc<dyn SyncAuthProvider>,
    pub(crate) resources: SyncerResources,
    pub(crate) credential: Mutex<Option<SpaceCredential>>,
    auth_lock: Mutex<()>,
    registered: AtomicBool,
    pub(crate) listed_all_at: Mutex<Option<DateTime<Utc>>>,
    deleted: CancellationToken,
}

impl<S: SpaceStore> SpaceSyncer<S> {
    pub fn new(
        config: SpaceSyncerConfig,
        store: Arc<S>,
        auth: Arc<dyn SyncAuthProvider>,
        resources: SyncerResources,
    ) -> Self {
        Self {
            config,
            store,
            auth,
            resources,
            credential: Mutex::new(None),
            auth_lock: Mutex::new(()),
            registered: AtomicBool::new(false),
            listed_all_at: Mutex::new(None),
            deleted: CancellationToken::new(),
        }
    }

    /// Token cancelled as soon as confirmed `SpaceDeleted` purges local state
    /// (whether triggered by `authorize`, `sweep`, or inbound `notifySpaceUpdate`).
    #[must_use]
    pub fn deleted_token(&self) -> CancellationToken {
        self.deleted.clone()
    }

    /// Whether the authority confirmed the notice registration of the current
    /// credential. Without one no notices come, and the space must be polled.
    #[must_use]
    pub fn is_registered(&self) -> bool {
        self.registered.load(Ordering::Acquire)
    }

    /// Forget `rejected` so that the next call authorizes anew, unless another
    /// caller has already replaced it.
    pub(crate) async fn discard_credential(&self, rejected: &SpaceCredential) {
        let mut cached = self.credential.lock().await;
        if cached.as_ref().is_some_and(|c| c.jti == rejected.jti) {
            *cached = None;
        }
    }

    /// Ask the authority whether the space is deleted, and purge it if so. A
    /// deleted space is answered as such whoever asks (0016, "Space deletion").
    pub async fn confirm_deleted(&self) -> Result<bool, DaemonError> {
        let authority = Did::parse(&self.config.space.authority)?;
        let id = self.resources.resolver.resolve(&authority, false).await?;
        self.confirm_deleted_at(&id.pds_url).await
    }

    async fn confirm_deleted_at(&self, pds_url: &Url) -> Result<bool, DaemonError> {
        let answer = HttpSpaceHost::new(&self.resources.safe_http)
            .authorize_space_sync(
                pds_url,
                &self.config.space,
                &SyncAssertions::default(),
                None,
            )
            .await;
        match answer {
            Err(DaemonError::SpaceDeleted) => {
                self.mark_deleted_and_purge().await?;
                Ok(true)
            }
            Ok(_) => Ok(false),
            Err(err) if err.disposition() == ErrorDisposition::PermanentPark => Ok(false),
            Err(err) => Err(err),
        }
    }

    pub(crate) async fn mark_deleted_and_purge(&self) -> Result<(), DaemonError> {
        *self.credential.lock().await = None;
        self.store.purge_space().await?;
        self.deleted.cancel();
        Ok(())
    }

    pub fn config(&self) -> &SpaceSyncerConfig {
        &self.config
    }

    pub fn store(&self) -> &Arc<S> {
        &self.store
    }

    pub fn auth(&self) -> &Arc<dyn SyncAuthProvider> {
        &self.auth
    }

    pub fn resources(&self) -> &SyncerResources {
        &self.resources
    }

    /// Access the cached credential slot (populated by [`Self::authorize`]).
    pub async fn cached_credential(&self) -> Option<SpaceCredential> {
        self.credential.lock().await.clone()
    }

    /// Ensure a valid, non-stale credential is cached, renewing automatically at
    /// 80% of `(exp - iat)` or when the authority's `#atproto_pds` migrates.
    pub(crate) async fn ensure_credential(&self) -> Result<SpaceCredential, DaemonError> {
        let authority_did = Did::parse(&self.config.space.authority)?;
        let authority_id = self
            .resources
            .resolver
            .resolve(&authority_did, false)
            .await?;
        let meta = self.store.space_meta().await?;
        let migrated = meta
            .authority_pds
            .as_ref()
            .is_some_and(|prev| prev != &authority_id.pds_url);

        let now = self.config.clock.now().timestamp().max(0) as u64;
        if !migrated {
            let guard = self.credential.lock().await;
            if let Some(ref cred) = *guard {
                if now < cred.renew_at() {
                    return Ok(cred.clone());
                }
            }
        }
        let _auth_guard = self.auth_lock.lock().await;
        // Re-check once inside single-flight lock in case another caller just renewed.
        let now2 = self.config.clock.now().timestamp().max(0) as u64;
        let meta2 = self.store.space_meta().await?;
        let migrated2 = meta2
            .authority_pds
            .as_ref()
            .is_some_and(|prev| prev != &authority_id.pds_url);
        if !migrated2 {
            let guard = self.credential.lock().await;
            if let Some(ref cred) = *guard {
                if now2 < cred.renew_at() {
                    return Ok(cred.clone());
                }
            }
        }
        let (cred, _) = self.authorize_locked().await?;
        Ok(cred)
    }

    /// Authorize (or reauthorize) sync for this space with a fresh ephemeral P-256 key.
    pub async fn authorize(&self) -> Result<(SpaceCredential, Option<Tid>), DaemonError> {
        let _auth_guard = self.auth_lock.lock().await;
        self.authorize_locked().await
    }

    async fn authorize_locked(&self) -> Result<(SpaceCredential, Option<Tid>), DaemonError> {
        let authority_did = Did::parse(&self.config.space.authority)?;
        let authority_id = self
            .resources
            .resolver
            .resolve(&authority_did, false)
            .await?;
        let mut notify = self.config.notify.as_ref();
        let mut answer = self.request_credential(&authority_id.pds_url, notify).await;
        if let Err(DaemonError::RegistrationNotConfirmed(reason)) = &answer {
            let space = self.config.space.space_ref();
            tracing::warn!(space, reason, "authorizing without unconfirmed notices");
            notify = None;
            answer = self.request_credential(&authority_id.pds_url, None).await;
        }
        let (cred, space_rev) = match answer {
            Ok(res) => res,
            Err(DaemonError::SpaceDeleted) => {
                self.mark_deleted_and_purge().await?;
                return Err(DaemonError::SpaceDeleted);
            }
            Err(err @ DaemonError::AuthProvider(_)) => {
                return Err(match self.confirm_deleted_at(&authority_id.pds_url).await {
                    Ok(true) => DaemonError::SpaceDeleted,
                    _ => err,
                });
            }
            Err(e) => return Err(e),
        };
        self.registered.store(notify.is_some(), Ordering::Release);

        *self.credential.lock().await = Some(cred.clone());
        let mut meta = self.store.space_meta().await?;
        if meta.authority_pds.as_ref() != Some(&authority_id.pds_url) {
            meta.authority_pds = Some(authority_id.pds_url);
            self.store.save_space_meta(&meta).await?;
        }
        Ok((cred, space_rev))
    }

    /// One `authorizeSpaceSync` call. Assertions are single-use, so each call
    /// asks the provider for new ones.
    async fn request_credential(
        &self,
        pds_url: &Url,
        notify: Option<&NotifyConfig>,
    ) -> Result<(SpaceCredential, Option<Tid>), DaemonError> {
        let audience = format!("{}#atproto_pds", self.config.space.authority);
        let assertions = self
            .auth
            .auth_assertions(&self.config.space, &audience)
            .await?;
        HttpSpaceHost::new(&self.resources.safe_http)
            .authorize_space_sync(pds_url, &self.config.space, &assertions, notify)
            .await
    }

    /// Run a full or incremental `listWriters` sweep and sync every updated writer repo.
    pub async fn sweep(&self) -> Result<SweepReport, DaemonError> {
        self.sweep_inner().await
    }

    /// Incrementally sync a single writer repo via `listRepoOps`, falling back to
    /// framed STAR recovery if history is unavailable or diverged.
    pub async fn sync_repo(&self, repo: &Did) -> Result<(), DaemonError> {
        self.sync_repo_inner(repo).await
    }

    /// Force a full-state framed STAR recovery (`getRepo`) for a single writer repo.
    pub async fn recover_repo(&self, repo: &Did) -> Result<(), DaemonError> {
        self.recover_repo_inner(repo).await
    }

    /// Enumerate blob CIDs in a writer's space repo with cycle protection.
    pub async fn list_blobs(&self, repo: &Did) -> Result<Vec<Cid>, DaemonError> {
        let cred = self.ensure_credential().await?;
        let id = self.resources.resolver.resolve(repo, false).await?;
        let client = HttpRepoHost::new(&self.resources.safe_http);
        client
            .list_blobs(&id.pds_url, &self.config.space, repo, &cred)
            .await
    }

    /// Fetch and CIDv1-raw-SHA256-verify a single blob from a writer's repo host.
    pub async fn fetch_blob(&self, repo: &Did, cid: &Cid) -> Result<Bytes, DaemonError> {
        let id = self.resources.resolver.resolve(repo, false).await?;
        self.fetch_blob_from(&id.pds_url, repo, cid).await
    }

    /// As [`Self::fetch_blob`], from a PDS the caller has already resolved.
    pub async fn fetch_blob_from(
        &self,
        host: &Url,
        repo: &Did,
        cid: &Cid,
    ) -> Result<Bytes, DaemonError> {
        let _permit = self
            .resources
            .blob_transfer_limiter
            .acquire()
            .await
            .map_err(|_| DaemonError::Store("blob limiter closed".into()))?;
        let cred = self.ensure_credential().await?;
        let client = HttpRepoHost::new(&self.resources.safe_http);
        client
            .get_blob(
                host,
                &self.config.space,
                repo,
                cid,
                &cred,
                self.resources.max_blob_bytes,
            )
            .await
    }

    /// Statelessly validate a `com.atproto.space.confirmRegistration` request.
    pub fn confirm_registration(
        &self,
        input: &ConfirmRegistrationInput,
    ) -> Result<ConfirmRegistrationOutput, DaemonError> {
        let Some(notify) = &self.config.notify else {
            return Err(DaemonError::InvalidNotifyToken);
        };
        confirm_registration(&self.config.space, &notify.token, input)
    }

    /// Validate and process an inbound `com.atproto.space.notifySpaceUpdate`.
    pub async fn handle_space_update(
        &self,
        input: NotifySpaceUpdateInput,
    ) -> Result<UpdateAction, DaemonError> {
        self.handle_space_update_inner(input).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::NoopAuthProvider;
    use crate::identity::ResolvedIdentity;
    use crate::metrics::NoopMetrics;
    use crate::store::InMemoryStore;
    use crate::types::{NotifyConfig, NotifyToken};
    use async_trait::async_trait;
    use rsky_identity::safe_fetch::NetworkPolicy;
    use rsky_space::SpaceId;
    use std::time::Duration;
    use url::Url;

    struct DummyResolver;

    #[async_trait]
    impl IdentityResolver for DummyResolver {
        async fn resolve(
            &self,
            _did: &Did,
            _force_refresh: bool,
        ) -> Result<ResolvedIdentity, DaemonError> {
            Err(DaemonError::Identity("unused".into()))
        }
    }

    #[tokio::test]
    async fn space_syncer_and_stateless_confirm_registration() {
        let space = SpaceId::parse("at:space/did:plc:auth/com.example.f/main").unwrap();
        let other_space = SpaceId::parse("at:space/did:plc:auth/com.example.f/other").unwrap();
        let token = NotifyToken::derive(b"secret", &space);

        let cfg_no_notify = SpaceSyncerConfig::new(space.clone());
        let store = Arc::new(InMemoryStore::new(space.clone()));
        let auth = Arc::new(NoopAuthProvider);
        let resources = SyncerResources {
            recovery_limiter: Arc::new(Semaphore::new(1)),
            blob_transfer_limiter: Arc::new(Semaphore::new(4)),
            safe_http: SafeClient::new(NetworkPolicy::PERMISSIVE, Duration::from_secs(5)).unwrap(),
            resolver: Arc::new(DummyResolver),
            metrics: Arc::new(NoopMetrics),
            max_blob_bytes: DEFAULT_MAX_BLOB_BYTES,
        };
        let syncer_no_notify = SpaceSyncer::new(
            cfg_no_notify,
            store.clone(),
            auth.clone(),
            resources.clone(),
        );
        assert!(matches!(
            syncer_no_notify.confirm_registration(&ConfirmRegistrationInput {
                space: space.space_ref(),
                token: token.as_str().to_string(),
                challenge: "c".into(),
            }),
            Err(DaemonError::InvalidNotifyToken)
        ));

        let mut cfg = SpaceSyncerConfig::new(space.clone());
        cfg.notify = Some(NotifyConfig {
            endpoint: Url::parse("https://syncer.example").unwrap(),
            token: token.clone(),
        });
        let syncer = SpaceSyncer::new(cfg.clone(), store.clone(), auth, resources);
        assert_eq!(syncer.config().space, cfg.space);
        assert!(Arc::ptr_eq(syncer.store(), &store));
        let _ = syncer.auth();
        assert_eq!(syncer.resources().recovery_limiter.available_permits(), 1);
        assert!(syncer.cached_credential().await.is_none());

        let out = syncer
            .confirm_registration(&ConfirmRegistrationInput {
                space: space.space_ref(),
                token: token.as_str().to_string(),
                challenge: "chal-1".into(),
            })
            .unwrap();
        assert_eq!(out.challenge, "chal-1");

        assert!(matches!(
            syncer.confirm_registration(&ConfirmRegistrationInput {
                space: space.space_ref(),
                token: "wrong".into(),
                challenge: "chal-1".into(),
            }),
            Err(DaemonError::InvalidNotifyToken)
        ));
        assert!(matches!(
            syncer.confirm_registration(&ConfirmRegistrationInput {
                space: other_space.space_ref(),
                token: token.as_str().to_string(),
                challenge: "chal-1".into(),
            }),
            Err(DaemonError::SpaceMismatch { .. })
        ));
    }

    #[tokio::test]
    async fn ensure_credential_single_flights_concurrent_callers() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        struct UrlResolver(Url);
        #[async_trait::async_trait]
        impl IdentityResolver for UrlResolver {
            async fn resolve(
                &self,
                _did: &Did,
                _force_refresh: bool,
            ) -> Result<ResolvedIdentity, DaemonError> {
                Ok(ResolvedIdentity {
                    pds_url: self.0.clone(),
                    kem_key: None,
                    signing_key: None,
                })
            }
        }

        let server = MockServer::start().await;
        let space = SpaceId::parse("at:space/did:plc:auth/com.example.f/main").unwrap();
        let sp_ref = space.space_ref();
        let sp_auth = space.authority.clone();
        Mock::given(method("POST"))
            .and(path("/xrpc/com.atproto.space.authorizeSpaceSync"))
            .respond_with(move |req: &wiremock::Request| {
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let kid = body["credentialKey"].as_str().unwrap().to_string();
                let h = base64::Engine::encode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    serde_json::to_vec(
                        &serde_json::json!({"typ": "atproto-space-credential+jwt", "alg": "ES256K"}),
                    )
                    .unwrap(),
                );
                let p = base64::Engine::encode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    serde_json::to_vec(&serde_json::json!({
                        "iss": sp_auth,
                        "sub": sp_ref,
                        "jti": "j1",
                        "iat": 1,
                        "exp": 4102444800u64,
                        "cnf": {"kid": kid}
                    }))
                    .unwrap(),
                );
                ResponseTemplate::new(200)
                    .set_delay(std::time::Duration::from_millis(50))
                    .set_body_json(serde_json::json!({"credential": format!("{h}.{p}.sig")}))
            })
            .expect(1)
            .mount(&server)
            .await;

        let resources = SyncerResources {
            recovery_limiter: Arc::new(Semaphore::new(1)),
            blob_transfer_limiter: Arc::new(Semaphore::new(1)),
            safe_http: SafeClient::new(
                NetworkPolicy::PERMISSIVE,
                std::time::Duration::from_secs(5),
            )
            .unwrap(),
            resolver: Arc::new(UrlResolver(Url::parse(&server.uri()).unwrap())),
            metrics: Arc::new(NoopMetrics),
            max_blob_bytes: DEFAULT_MAX_BLOB_BYTES,
        };
        let syncer = SpaceSyncer::new(
            SpaceSyncerConfig::new(space.clone()),
            Arc::new(InMemoryStore::new(space)),
            Arc::new(NoopAuthProvider),
            resources,
        );
        let (c1, c2) = tokio::join!(syncer.ensure_credential(), syncer.ensure_credential());
        assert_eq!(c1.unwrap().credential_key, c2.unwrap().credential_key);
    }
}
