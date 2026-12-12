use crate::auth::SyncAuthProvider;
use crate::error::DaemonError;
use crate::identity::IdentityResolver;
use crate::metrics::SyncMetrics;
use crate::store::SpaceStore;
use crate::types::{Did, NotifyToken, SpaceCredential, SpaceSyncerConfig, Tid};
use bytes::Bytes;
use lexicon_cid::Cid;
use rsky_identity::safe_fetch::SafeClient;
use rsky_lexicon::com::atproto::space::{
    ConfirmRegistrationInput, ConfirmRegistrationOutput, NotifySpaceUpdateInput,
};
use rsky_space::SpaceId;
use std::sync::Arc;
use tokio::sync::{Mutex, Semaphore};

/// Shared cross-space resource governance passed into every [`SpaceSyncer`] by
/// a multi-space host.
#[derive(Clone)]
pub struct SyncerResources {
    pub recovery_limiter: Arc<Semaphore>,
    pub blob_transfer_limiter: Arc<Semaphore>,
    pub safe_http: SafeClient,
    pub resolver: Arc<dyn IdentityResolver>,
    pub metrics: Arc<dyn SyncMetrics>,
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

/// Statelessly verify a `com.atproto.space.confirmRegistration` request against
/// the expected space and [`NotifyToken`], echoing the challenge on success.
///
/// Multi-replica hosts (e.g., `acorn-syncer`) can call this directly from any
/// replica without instantiating a [`SpaceSyncer`].
pub fn confirm_registration(
    expected_space: &SpaceId,
    expected_token: &NotifyToken,
    input: &ConfirmRegistrationInput,
) -> Result<ConfirmRegistrationOutput, DaemonError> {
    if !expected_token.verify(&input.token) {
        return Err(DaemonError::InvalidNotifyToken);
    }
    let incoming = SpaceId::parse(&input.space)?;
    if &incoming != expected_space {
        return Err(DaemonError::SpaceMismatch {
            expected: expected_space.space_ref(),
            actual: input.space.clone(),
        });
    }
    Ok(ConfirmRegistrationOutput {
        challenge: input.challenge.clone(),
    })
}

/// Pure, deterministic single-space 0016-beta sync state machine (zero `tokio::sleep`).
pub struct SpaceSyncer<S: SpaceStore> {
    config: SpaceSyncerConfig,
    store: Arc<S>,
    auth: Arc<dyn SyncAuthProvider>,
    resources: SyncerResources,
    credential: Mutex<Option<SpaceCredential>>,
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
        }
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

    /// Authorize (or reauthorize) sync for this space with a fresh ephemeral P-256 key.
    pub async fn authorize(&self) -> Result<(SpaceCredential, Option<Tid>), DaemonError> {
        todo!("implemented in S1a")
    }

    /// Run a full or incremental `listWriters` sweep and sync every updated writer repo.
    pub async fn sweep(&self) -> Result<SweepReport, DaemonError> {
        todo!("implemented in S1a")
    }

    /// Incrementally sync a single writer repo via `listRepoOps`, falling back to
    /// framed STAR recovery if history is unavailable or diverged.
    pub async fn sync_repo(&self, _repo: &Did) -> Result<(), DaemonError> {
        todo!("implemented in S1a")
    }

    /// Force a full-state framed STAR recovery (`getRepo`) for a single writer repo.
    pub async fn recover_repo(&self, _repo: &Did) -> Result<(), DaemonError> {
        todo!("implemented in S1a")
    }

    /// Enumerate blob CIDs in a writer's space repo with cycle protection.
    pub async fn list_blobs(&self, _repo: &Did) -> Result<Vec<Cid>, DaemonError> {
        todo!("implemented in S1a")
    }

    /// Fetch and CIDv1-raw-SHA256-verify a single blob from a writer's repo host.
    pub async fn fetch_blob(&self, _repo: &Did, _cid: &Cid) -> Result<Bytes, DaemonError> {
        todo!("implemented in S1a")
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
        _input: NotifySpaceUpdateInput,
    ) -> Result<UpdateAction, DaemonError> {
        todo!("implemented in S1a")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::NoopAuthProvider;
    use crate::identity::ResolvedIdentity;
    use crate::metrics::NoopMetrics;
    use crate::store::InMemoryStore;
    use crate::types::NotifyConfig;
    use async_trait::async_trait;
    use rsky_identity::safe_fetch::NetworkPolicy;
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

        // Without notify configured, confirm_registration rejects.
        let cfg_no_notify = SpaceSyncerConfig::new(space.clone());
        let store = Arc::new(InMemoryStore::new(space.clone()));
        let auth = Arc::new(NoopAuthProvider);
        let resources = SyncerResources {
            recovery_limiter: Arc::new(Semaphore::new(1)),
            blob_transfer_limiter: Arc::new(Semaphore::new(4)),
            safe_http: SafeClient::new(NetworkPolicy::PERMISSIVE, Duration::from_secs(5)).unwrap(),
            resolver: Arc::new(DummyResolver),
            metrics: Arc::new(NoopMetrics),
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

        // With notify configured, echoes valid challenge and rejects wrong token/space.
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
}
