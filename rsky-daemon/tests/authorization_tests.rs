//! What the syncer does when an authority or a writer's host refuses it.

use async_trait::async_trait;
use chrono::{Duration as ChronoDuration, Utc};
use rsky_daemon::test_support::{build_syncer, MockClock, MockIdentityResolver, MockPds, RepoData};
use rsky_daemon::{
    DaemonError, Did, InMemoryStore, NoopMetrics, NotifyConfig, NotifyToken, RepoHead, SpaceId,
    SpaceStore, SpaceSyncer, SpaceSyncerConfig, SqliteStore, SyncAssertions, SyncAuthProvider,
    SyncerResources, Tid, UpdateAction, VerifiedRepoDelta, VerifiedRepoSnapshot, WriterStatus,
    DEFAULT_MAX_BLOB_BYTES,
};
use rsky_identity::safe_fetch::{NetworkPolicy, SafeClient};
use rsky_lexicon::com::atproto::space::{NotifySpaceUpdateInput, SpaceUpdateEvent};
use rsky_space::LtHash;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use url::Url;

const AUTHORITY: &str = "did:plc:auth00000000000000000001";
const ALICE: &str = "did:plc:alice0000000000000000001";

fn space() -> SpaceId {
    SpaceId::parse(&format!("at:space/{AUTHORITY}/com.example.forum/main")).unwrap()
}

fn alice() -> Did {
    Did::parse(ALICE).unwrap()
}

struct World {
    pds: MockPds,
    resolver: Arc<MockIdentityResolver>,
    clock: Arc<MockClock>,
}

impl World {
    /// An authority whose space Alice, on the same host, has written to once.
    async fn new() -> (World, RepoData) {
        let clock = Arc::new(MockClock::new(Utc::now()));
        let pds = MockPds::start(AUTHORITY, AUTHORITY, space(), clock.clone()).await;
        let mut repo = RepoData::new("3jzfcijpj2z2a");
        repo.put_record(
            "3jzfcijpj2z2a",
            "com.example.post",
            "3jzfcijpj2z2a",
            &json!({"$type": "com.example.post", "text": "hello"}),
        );
        pds.add_writer(ALICE, repo.clone(), "3jzfcijpj2z2b");
        let resolver = Arc::new(MockIdentityResolver::new());
        let key = Some(pds.authority_signing_key());
        resolver.register(AUTHORITY, pds.url.clone(), None, key);
        resolver.register(ALICE, pds.url.clone(), Some(repo.kem_did_key()), None);
        let world = World {
            pds,
            resolver,
            clock,
        };
        (world, repo)
    }

    fn syncer(
        &self,
        notify: Option<NotifyConfig>,
    ) -> (SpaceSyncer<InMemoryStore>, Arc<InMemoryStore>) {
        build_syncer(
            space(),
            self.resolver.clone(),
            self.clock.clone(),
            notify,
            NetworkPolicy::PERMISSIVE,
        )
    }

    fn syncer_without_delegation(&self) -> (SpaceSyncer<InMemoryStore>, Arc<InMemoryStore>) {
        let store = Arc::new(InMemoryStore::new(space()));
        let mut config = SpaceSyncerConfig::new(space());
        config.clock = self.clock.clone();
        config.notify = Some(unreachable_endpoint());
        let resources = SyncerResources {
            recovery_limiter: Arc::new(Semaphore::new(1)),
            blob_transfer_limiter: Arc::new(Semaphore::new(1)),
            safe_http: SafeClient::new(NetworkPolicy::PERMISSIVE, Duration::from_secs(5)).unwrap(),
            resolver: self.resolver.clone(),
            metrics: Arc::new(NoopMetrics),
            max_blob_bytes: DEFAULT_MAX_BLOB_BYTES,
        };
        let syncer = SpaceSyncer::new(config, store.clone(), Arc::new(NoDelegation), resources);
        (syncer, store)
    }

    fn times_authorized(&self) -> usize {
        self.pds.state.read().unwrap().issued_kids.len()
    }

    fn reject_credentials_so_far(&self) {
        let mut state = self.pds.state.write().unwrap();
        let issued = state.issued_kids.clone();
        state.faults.reject_old_kids.extend(issued);
    }
}

/// The member who vouched for the syncer left, say.
struct NoDelegation;

#[async_trait]
impl SyncAuthProvider for NoDelegation {
    async fn auth_assertions(&self, _: &SpaceId, _: &str) -> Result<SyncAssertions, DaemonError> {
        Err(DaemonError::AuthProvider("no member to delegate".into()))
    }
}

/// Nothing listens there, so no registration is ever confirmed.
fn unreachable_endpoint() -> NotifyConfig {
    NotifyConfig {
        endpoint: Url::parse("http://127.0.0.1:1").unwrap(),
        token: NotifyToken::derive(b"test-secret", &space()),
    }
}

#[tokio::test]
async fn a_credential_a_writers_host_rejects_is_replaced_once() {
    let (world, _) = World::new().await;
    let (syncer, store) = world.syncer(None);
    syncer.authorize().await.unwrap();
    world.reject_credentials_so_far();
    syncer.sync_repo(&alice()).await.unwrap();
    assert_eq!(world.times_authorized(), 2);
    assert_eq!(store.repo_records(&alice()).len(), 1);

    world.pds.state.write().unwrap().faults.writer_errors =
        [(ALICE.to_string(), (401, "CredentialRevoked".to_string()))].into();
    let err = syncer.sync_repo(&alice()).await.unwrap_err();
    assert!(matches!(err, DaemonError::CredentialRejected(_)), "{err}");
    assert_eq!(world.times_authorized(), 3);
    assert_eq!(store.repo_records(&alice()).len(), 1);
}

#[tokio::test]
async fn a_credential_the_authority_rejects_is_replaced() {
    let (world, _) = World::new().await;
    let (syncer, store) = world.syncer(None);
    syncer.authorize().await.unwrap();
    world.reject_credentials_so_far();
    syncer.sweep().await.unwrap();
    assert_eq!(world.times_authorized(), 2);
    assert_eq!(store.repo_records(&alice()).len(), 1);
}

/// The host a writer left answers that it has no such repo. That is not the
/// writer's word that the repo is empty.
#[tokio::test]
async fn a_writer_that_moved_is_looked_up_again_not_removed() {
    let (world, mut repo) = World::new().await;
    let (syncer, store) = world.syncer(None);
    syncer.sweep().await.unwrap();

    let new_host = MockPds::start(ALICE, AUTHORITY, space(), world.clock.clone()).await;
    new_host.state.write().unwrap().authority_secret =
        world.pds.state.read().unwrap().authority_secret;
    repo.put_record(
        "3jzfcijpj2z2c",
        "com.example.post",
        "3jzfcijpj2z2c",
        &json!({"$type": "com.example.post", "text": "from the new host"}),
    );
    new_host.add_writer(ALICE, repo, "3jzfcijpj2z2d");
    world.pds.state.write().unwrap().repos.remove(ALICE);
    world.resolver.move_pds(ALICE, new_host.url.clone());

    syncer.sync_repo(&alice()).await.unwrap();
    assert_eq!(world.resolver.refresh_count(), 1);
    assert_eq!(store.repo_records(&alice()).len(), 2);
}

#[tokio::test]
async fn a_writers_host_that_says_the_space_is_unknown_removes_nothing() {
    let (world, _) = World::new().await;
    let (syncer, store) = world.syncer(None);
    syncer.sweep().await.unwrap();
    world.pds.state.write().unwrap().faults.writer_errors =
        [(ALICE.to_string(), (404, "SpaceNotFound".to_string()))].into();
    let err = syncer.sync_repo(&alice()).await.unwrap_err();
    assert!(matches!(err, DaemonError::SpaceNotFound(_)), "{err}");
    assert_eq!(store.repo_records(&alice()).len(), 1);
}

#[tokio::test]
async fn a_space_found_deleted_is_purged_without_a_delegation() {
    let (world, _) = World::new().await;
    let (syncer, store) = world.syncer_without_delegation();
    let err = syncer.authorize().await.unwrap_err();
    assert!(matches!(err, DaemonError::AuthProvider(_)), "{err}");
    let notice = || NotifySpaceUpdateInput {
        space: space().space_ref(),
        token: unreachable_endpoint().token.as_str().to_string(),
        update: SpaceUpdateEvent::SpaceDeleted,
    };
    let action = syncer.handle_space_update(notice()).await.unwrap();
    assert_eq!(action, UpdateAction::DeletionUnconfirmed);
    assert!(!store.is_purged());

    world.pds.state.write().unwrap().faults.space_deleted = true;
    let err = syncer.authorize().await.unwrap_err();
    assert!(matches!(err, DaemonError::SpaceDeleted), "{err}");
    assert!(store.is_purged());
}

/// An authority that does not admit the syncer has still said that the space
/// is there.
#[tokio::test]
async fn a_refusal_does_not_confirm_a_deletion() {
    let (world, _) = World::new().await;
    let (syncer, store) = world.syncer(None);
    world.pds.state.write().unwrap().faults.app_not_authorized = true;
    assert!(!syncer.confirm_deleted().await.unwrap());
    assert!(!store.is_purged());
}

#[tokio::test]
async fn a_space_is_synced_without_notices_when_they_cannot_be_registered_for() {
    let (world, _) = World::new().await;
    let (syncer, store) = world.syncer(Some(unreachable_endpoint()));
    syncer.sweep().await.unwrap();
    assert!(!syncer.is_registered());
    assert_eq!(store.repo_records(&alice()).len(), 1);

    let token = NotifyToken::derive(b"test-secret", &space());
    let reachable = rsky_daemon::test_support::start_confirm_server(space(), token).await;
    let (syncer, _) = world.syncer(Some(reachable));
    syncer.sweep().await.unwrap();
    assert!(syncer.is_registered());
    world.clock.advance(ChronoDuration::seconds(500));
    syncer.sweep().await.unwrap();
    assert!(syncer.is_registered());
}

/// Two syncs of one writer can finish in either order.
#[tokio::test]
async fn a_store_keeps_the_newer_of_two_heads() {
    let memory = InMemoryStore::new(space());
    let sqlite = SqliteStore::open_in_memory(space()).unwrap();
    let stores: [&dyn SpaceStore; 2] = [&memory, &sqlite];
    for store in stores {
        let tid = |rev: &str| Tid::parse(rev).unwrap();
        let head = |rev: &str, status| RepoHead {
            rev: Some(tid(rev)),
            data: LtHash::new().hash(),
            lthash_state: LtHash::new().state_bytes(),
            status,
            host: None,
        };
        let delta = |rev: &str| VerifiedRepoDelta {
            ops: vec![],
            final_rev: tid(rev),
            final_data: LtHash::new().hash(),
        };
        let (old, new) = ("3jzfcijpj2z2a", "3jzfcijpj2z2b");
        let kept = head(new, WriterStatus::Active);
        store
            .commit_repo_delta(&alice(), &delta(new), &kept)
            .await
            .unwrap();
        let late = head(old, WriterStatus::Active);
        store
            .commit_repo_delta(&alice(), &delta(old), &late)
            .await
            .unwrap();
        assert_eq!(store.repo_head(&alice()).await.unwrap(), Some(kept.clone()));

        let snapshot = VerifiedRepoSnapshot {
            records: vec![],
            rev: tid(old),
            data: late.data,
        };
        let err = store
            .replace_repo_snapshot(&alice(), &snapshot, &late)
            .await
            .unwrap_err();
        assert!(matches!(err, DaemonError::StaleSnapshot { .. }), "{err}");
        assert_eq!(store.repo_head(&alice()).await.unwrap(), Some(kept));

        let suspended = head(new, WriterStatus::Suspended);
        store
            .commit_repo_delta(&alice(), &delta(new), &suspended)
            .await
            .unwrap();
        assert_eq!(store.repo_head(&alice()).await.unwrap(), Some(suspended));
    }
}
