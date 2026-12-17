pub mod memory;
#[cfg(feature = "sqlite")]
pub mod sqlite;

use crate::error::DaemonError;
use crate::types::{
    Did, RepoHead, SpaceMeta, Tid, VerifiedRepoDelta, VerifiedRepoSnapshot, WriterStatus,
};
use async_trait::async_trait;
use std::sync::Arc;
use tokio::sync::Notify;

pub use memory::InMemoryStore;
#[cfg(feature = "sqlite")]
pub use sqlite::SqliteStore;

/// Single atomic durability boundary for one space (Option B).
///
/// Implementations must commit records, `LtHash`, `RepoHead`, and any derived
/// outbox/blob state atomically so a crash never leaves a repo head advanced
/// without its records.
#[async_trait]
pub trait SpaceStore: Send + Sync {
    async fn space_meta(&self) -> Result<SpaceMeta, DaemonError>;
    async fn save_space_meta(&self, meta: &SpaceMeta) -> Result<(), DaemonError>;
    async fn repo_head(&self, repo: &Did) -> Result<Option<RepoHead>, DaemonError>;
    /// A delta that ends below the stored head changes nothing.
    async fn commit_repo_delta(
        &self,
        repo: &Did,
        delta: &VerifiedRepoDelta,
        new_head: &RepoHead,
    ) -> Result<(), DaemonError>;
    /// A snapshot below the stored head fails with [`DaemonError::StaleSnapshot`].
    async fn replace_repo_snapshot(
        &self,
        repo: &Did,
        snapshot: &VerifiedRepoSnapshot,
        new_head: &RepoHead,
    ) -> Result<(), DaemonError>;
    async fn remove_repo(&self, repo: &Did, space_rev: Option<&Tid>) -> Result<(), DaemonError>;
    /// The writer has emptied its repo.
    async fn empty_repo(&self, repo: &Did) -> Result<(), DaemonError> {
        self.remove_repo(repo, None).await
    }
    async fn set_writer_status(&self, repo: &Did, status: WriterStatus) -> Result<(), DaemonError>;
    async fn list_repos(&self) -> Result<Vec<Did>, DaemonError>;
    async fn purge_space(&self) -> Result<(), DaemonError>;
}

/// What a store does with a verified change, given the head it already has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeadOrder {
    Apply,
    Stale,
}

/// A change below the stored head was overtaken by a concurrent sync. One at
/// the same revision still applies: it carries the writer's status.
pub(crate) fn head_order(stored: Option<&Tid>, incoming: &Tid) -> HeadOrder {
    if stored.is_some_and(|head| incoming < head) {
        HeadOrder::Stale
    } else {
        HeadOrder::Apply
    }
}

/// Thin decorator over any [`SpaceStore`] that fires a post-commit [`Notify`]
/// wake-up after durable mutations succeed.
#[derive(Clone)]
pub struct NotifyingStore<S> {
    inner: S,
    notify: Arc<Notify>,
}

impl<S> NotifyingStore<S> {
    pub fn new(inner: S, notify: Arc<Notify>) -> Self {
        Self { inner, notify }
    }

    pub fn inner(&self) -> &S {
        &self.inner
    }

    pub fn notifier(&self) -> &Arc<Notify> {
        &self.notify
    }
}

#[async_trait]
impl<S: SpaceStore> SpaceStore for NotifyingStore<S> {
    async fn space_meta(&self) -> Result<SpaceMeta, DaemonError> {
        self.inner.space_meta().await
    }

    async fn save_space_meta(&self, meta: &SpaceMeta) -> Result<(), DaemonError> {
        self.inner.save_space_meta(meta).await?;
        self.notify.notify_waiters();
        Ok(())
    }

    async fn repo_head(&self, repo: &Did) -> Result<Option<RepoHead>, DaemonError> {
        self.inner.repo_head(repo).await
    }

    async fn commit_repo_delta(
        &self,
        repo: &Did,
        delta: &VerifiedRepoDelta,
        new_head: &RepoHead,
    ) -> Result<(), DaemonError> {
        self.inner.commit_repo_delta(repo, delta, new_head).await?;
        self.notify.notify_waiters();
        Ok(())
    }

    async fn replace_repo_snapshot(
        &self,
        repo: &Did,
        snapshot: &VerifiedRepoSnapshot,
        new_head: &RepoHead,
    ) -> Result<(), DaemonError> {
        self.inner
            .replace_repo_snapshot(repo, snapshot, new_head)
            .await?;
        self.notify.notify_waiters();
        Ok(())
    }

    async fn remove_repo(&self, repo: &Did, space_rev: Option<&Tid>) -> Result<(), DaemonError> {
        self.inner.remove_repo(repo, space_rev).await?;
        self.notify.notify_waiters();
        Ok(())
    }

    async fn empty_repo(&self, repo: &Did) -> Result<(), DaemonError> {
        self.inner.empty_repo(repo).await?;
        self.notify.notify_waiters();
        Ok(())
    }

    async fn set_writer_status(&self, repo: &Did, status: WriterStatus) -> Result<(), DaemonError> {
        self.inner.set_writer_status(repo, status).await?;
        self.notify.notify_waiters();
        Ok(())
    }

    async fn list_repos(&self) -> Result<Vec<Did>, DaemonError> {
        self.inner.list_repos().await
    }

    async fn purge_space(&self) -> Result<(), DaemonError> {
        self.inner.purge_space().await?;
        self.notify.notify_waiters();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{CanonicalRecord, Nsid, RecordKey, RecordOp};
    use bytes::Bytes;
    use rsky_space::car::cid_for_block;
    use rsky_space::star::json_to_canonical_cbor;
    use rsky_space::{LtHash, SpaceId};

    #[tokio::test]
    async fn notifying_store_forwards_all_ops_and_notifies() {
        let space = SpaceId::parse("at:space/did:plc:auth/com.example.f/main").unwrap();
        let notify = Arc::new(Notify::new());
        let store = NotifyingStore::new(InMemoryStore::new(space.clone()), notify.clone());
        assert!(Arc::ptr_eq(store.notifier(), &notify));

        let mut meta = store.space_meta().await.unwrap();
        meta.space_rev = Some(Tid::parse("3jzfcijpj2z2a").unwrap());
        store.save_space_meta(&meta).await.unwrap();
        assert_eq!(store.space_meta().await.unwrap().space_rev, meta.space_rev);

        let repo = Did::parse("did:plc:alice").unwrap();
        let rev = Tid::parse("3jzfcijpj2z2b").unwrap();
        let cbor = Bytes::from(json_to_canonical_cbor(&serde_json::json!({"text": "a"})).unwrap());
        let cid = cid_for_block(0x71, &cbor);
        let rec = CanonicalRecord {
            collection: Nsid::parse("com.example.post").unwrap(),
            rkey: RecordKey::parse("3jzfcijpj2z2a").unwrap(),
            cid,
            cbor,
        };
        let mut lt = LtHash::new();
        lt.add(&rsky_space::lthash::element(
            rec.collection.as_str(),
            rec.rkey.as_str(),
            &cid.to_string(),
        ));
        let head = RepoHead {
            rev: Some(rev.clone()),
            data: lt.hash(),
            lthash_state: lt.state_bytes(),
            status: WriterStatus::Active,
            host: None,
        };
        let delta = VerifiedRepoDelta {
            ops: vec![RecordOp::Create(rec.clone())],
            final_rev: rev.clone(),
            final_data: lt.hash(),
        };
        let woke = notify.notified();
        store.commit_repo_delta(&repo, &delta, &head).await.unwrap();
        woke.await;
        assert_eq!(store.repo_head(&repo).await.unwrap(), Some(head.clone()));
        assert_eq!(store.list_repos().await.unwrap(), vec![repo.clone()]);

        let snap = VerifiedRepoSnapshot {
            records: vec![rec],
            rev: rev.clone(),
            data: lt.hash(),
        };
        store
            .replace_repo_snapshot(&repo, &snap, &head)
            .await
            .unwrap();
        store
            .set_writer_status(&repo, WriterStatus::Takendown)
            .await
            .unwrap();
        assert_eq!(
            store.repo_head(&repo).await.unwrap().unwrap().status,
            WriterStatus::Takendown
        );

        let woke = notify.notified();
        store.empty_repo(&repo).await.unwrap();
        woke.await;
        assert!(store.repo_head(&repo).await.unwrap().is_none());
        store.commit_repo_delta(&repo, &delta, &head).await.unwrap();

        let sr = Tid::parse("3jzfcijpj2z2c").unwrap();
        store.remove_repo(&repo, Some(&sr)).await.unwrap();
        assert!(store.repo_head(&repo).await.unwrap().is_none());

        store.purge_space().await.unwrap();
        assert!(store.inner().is_purged());
    }
}
