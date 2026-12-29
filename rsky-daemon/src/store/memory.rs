use crate::error::DaemonError;
use crate::store::{head_order, HeadOrder, SpaceStore};
use crate::types::{
    CanonicalRecord, Did, Nsid, RecordKey, RecordOp, RepoHead, SpaceMeta, Tid, VerifiedRepoDelta,
    VerifiedRepoSnapshot, WriterStatus,
};
use async_trait::async_trait;
use rsky_space::SpaceId;
use std::collections::BTreeMap;
use std::sync::RwLock;

type RecordPath = (Nsid, RecordKey);

#[derive(Debug)]
struct Inner {
    meta: SpaceMeta,
    heads: BTreeMap<Did, RepoHead>,
    records: BTreeMap<Did, BTreeMap<RecordPath, CanonicalRecord>>,
    purged: bool,
}

/// In-memory [`SpaceStore`] implementation suitable for tests and ephemeral syncers.
#[derive(Debug)]
pub struct InMemoryStore {
    inner: RwLock<Inner>,
}

impl InMemoryStore {
    #[must_use]
    pub fn new(space: SpaceId) -> Self {
        Self {
            inner: RwLock::new(Inner {
                meta: SpaceMeta {
                    space,
                    space_rev: None,
                    last_synced_at: None,
                    authority_pds: None,
                    listed_pds: None,
                },
                heads: BTreeMap::new(),
                records: BTreeMap::new(),
                purged: false,
            }),
        }
    }

    #[must_use]
    pub fn get_record(
        &self,
        repo: &Did,
        collection: &Nsid,
        rkey: &RecordKey,
    ) -> Option<CanonicalRecord> {
        let guard = self.inner.read().expect("store lock poisoned");
        guard
            .records
            .get(repo)
            .and_then(|m| m.get(&(collection.clone(), rkey.clone())))
            .cloned()
    }

    #[must_use]
    pub fn repo_records(&self, repo: &Did) -> Vec<CanonicalRecord> {
        let guard = self.inner.read().expect("store lock poisoned");
        guard
            .records
            .get(repo)
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }

    #[must_use]
    pub fn is_purged(&self) -> bool {
        self.inner.read().expect("store lock poisoned").purged
    }
}

#[async_trait]
impl SpaceStore for InMemoryStore {
    async fn space_meta(&self) -> Result<SpaceMeta, DaemonError> {
        Ok(self.inner.read().expect("store lock poisoned").meta.clone())
    }

    async fn save_space_meta(&self, meta: &SpaceMeta) -> Result<(), DaemonError> {
        let mut guard = self.inner.write().expect("store lock poisoned");
        if guard.purged {
            return Err(DaemonError::SpaceDeleted);
        }
        guard.meta = meta.clone();
        Ok(())
    }

    async fn repo_head(&self, repo: &Did) -> Result<Option<RepoHead>, DaemonError> {
        Ok(self
            .inner
            .read()
            .expect("store lock poisoned")
            .heads
            .get(repo)
            .cloned())
    }

    async fn commit_repo_delta(
        &self,
        repo: &Did,
        delta: &VerifiedRepoDelta,
        new_head: &RepoHead,
    ) -> Result<(), DaemonError> {
        let mut guard = self.inner.write().expect("store lock poisoned");
        if guard.purged {
            return Err(DaemonError::SpaceDeleted);
        }
        let stored = guard.heads.get(repo).and_then(|h| h.rev.as_ref());
        if head_order(stored, &delta.final_rev) == HeadOrder::Stale {
            return Ok(());
        }
        let entry = guard.records.entry(repo.clone()).or_default();
        for op in &delta.ops {
            match op {
                RecordOp::Create(rec) | RecordOp::Update { record: rec, .. } => {
                    entry.insert((rec.collection.clone(), rec.rkey.clone()), rec.clone());
                }
                RecordOp::Superseded { .. } => {}
                RecordOp::Delete {
                    collection, rkey, ..
                } => {
                    entry.remove(&(collection.clone(), rkey.clone()));
                }
            }
        }
        guard.heads.insert(repo.clone(), new_head.clone());
        Ok(())
    }

    async fn replace_repo_snapshot(
        &self,
        repo: &Did,
        snapshot: &VerifiedRepoSnapshot,
        new_head: &RepoHead,
    ) -> Result<(), DaemonError> {
        let mut guard = self.inner.write().expect("store lock poisoned");
        if guard.purged {
            return Err(DaemonError::SpaceDeleted);
        }
        if let Some(head) = guard.heads.get(repo).and_then(|h| h.rev.as_ref()) {
            if head_order(Some(head), &snapshot.rev) == HeadOrder::Stale {
                return Err(DaemonError::StaleSnapshot {
                    snapshot: snapshot.rev.as_str().to_string(),
                    head: head.as_str().to_string(),
                });
            }
        }
        let mut map = BTreeMap::new();
        for rec in &snapshot.records {
            map.insert((rec.collection.clone(), rec.rkey.clone()), rec.clone());
        }
        guard.records.insert(repo.clone(), map);
        guard.heads.insert(repo.clone(), new_head.clone());
        Ok(())
    }

    async fn remove_repo(&self, repo: &Did, space_rev: Option<&Tid>) -> Result<(), DaemonError> {
        let mut guard = self.inner.write().expect("store lock poisoned");
        if guard.purged {
            return Err(DaemonError::SpaceDeleted);
        }
        guard.records.remove(repo);
        guard.heads.remove(repo);
        if let Some(sr) = space_rev {
            if guard.meta.space_rev.as_ref().is_none_or(|cur| sr > cur) {
                guard.meta.space_rev = Some(sr.clone());
            }
        }
        Ok(())
    }

    async fn set_writer_status(&self, repo: &Did, status: WriterStatus) -> Result<(), DaemonError> {
        let mut guard = self.inner.write().expect("store lock poisoned");
        if guard.purged {
            return Err(DaemonError::SpaceDeleted);
        }
        if let Some(head) = guard.heads.get_mut(repo) {
            head.status = status;
        } else {
            guard.heads.insert(
                repo.clone(),
                RepoHead {
                    rev: None,
                    data: rsky_space::LtHash::new().hash(),
                    lthash_state: rsky_space::LtHash::new().state_bytes(),
                    status,
                    host: None,
                },
            );
        }
        Ok(())
    }

    async fn list_repos(&self) -> Result<Vec<Did>, DaemonError> {
        Ok(self
            .inner
            .read()
            .expect("store lock poisoned")
            .heads
            .keys()
            .cloned()
            .collect())
    }

    async fn purge_space(&self) -> Result<(), DaemonError> {
        let mut guard = self.inner.write().expect("store lock poisoned");
        guard.heads.clear();
        guard.records.clear();
        guard.meta.space_rev = None;
        guard.meta.last_synced_at = None;
        guard.meta.authority_pds = None;
        guard.purged = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use rsky_space::car::cid_for_block;
    use rsky_space::star::json_to_canonical_cbor;
    use rsky_space::LtHash;

    fn make_rec(rkey: &str, text: &str) -> CanonicalRecord {
        let cbor = Bytes::from(json_to_canonical_cbor(&serde_json::json!({"text": text})).unwrap());
        let cid = cid_for_block(0x71, &cbor);
        CanonicalRecord {
            collection: Nsid::parse("com.example.post").unwrap(),
            rkey: RecordKey::parse(rkey).unwrap(),
            cid,
            cbor,
        }
    }

    #[tokio::test]
    async fn in_memory_store_handles_delta_snapshot_status_remove_and_purge_fence() {
        let space = SpaceId::parse("at:space/did:plc:auth/com.example.f/main").unwrap();
        let store = InMemoryStore::new(space);
        let alice = Did::parse("did:plc:alice").unwrap();
        let bob = Did::parse("did:plc:bob").unwrap();

        let rec1 = make_rec("3jzfcijpj2z2a", "v1");
        let rec1_v2 = make_rec("3jzfcijpj2z2a", "v2");
        let rec2 = make_rec("3jzfcijpj2z2b", "b");

        let lt = LtHash::new();
        let rev = Tid::parse("3jzfcijpj2z2c").unwrap();
        let head = RepoHead {
            rev: Some(rev.clone()),
            data: lt.hash(),
            lthash_state: lt.state_bytes(),
            status: WriterStatus::Active,
            host: None,
        };
        let delta = VerifiedRepoDelta {
            ops: vec![
                RecordOp::Superseded {
                    collection: rec1.collection.clone(),
                    rkey: rec1.rkey.clone(),
                    cid: rec1.cid,
                    prev_cid: None,
                },
                RecordOp::Create(rec2.clone()),
                RecordOp::Update {
                    record: rec1_v2.clone(),
                    prev_cid: rec1.cid,
                },
                RecordOp::Delete {
                    collection: rec2.collection.clone(),
                    rkey: rec2.rkey.clone(),
                    prev_cid: rec2.cid,
                },
            ],
            final_rev: rev.clone(),
            final_data: head.data,
        };
        store
            .commit_repo_delta(&alice, &delta, &head)
            .await
            .unwrap();
        assert_eq!(
            store.get_record(&alice, &rec1.collection, &rec1.rkey),
            Some(rec1_v2.clone())
        );
        assert!(store
            .get_record(&alice, &rec2.collection, &rec2.rkey)
            .is_none());
        assert_eq!(store.repo_records(&alice), vec![rec1_v2.clone()]);

        // Status on unknown writer records rev = None.
        store
            .set_writer_status(&bob, WriterStatus::Suspended)
            .await
            .unwrap();
        let bob_head = store.repo_head(&bob).await.unwrap().unwrap();
        assert_eq!(bob_head.rev, None);
        assert_eq!(bob_head.status, WriterStatus::Suspended);
        assert_eq!(
            store.list_repos().await.unwrap(),
            vec![alice.clone(), bob.clone()]
        );

        // remove_repo advances space_rev monotonically.
        let sr_high = Tid::parse("3jzfcijpj2z2f").unwrap();
        let sr_low = Tid::parse("3jzfcijpj2z2a").unwrap();
        store.remove_repo(&bob, Some(&sr_high)).await.unwrap();
        assert_eq!(
            store.space_meta().await.unwrap().space_rev,
            Some(sr_high.clone())
        );
        store.remove_repo(&bob, Some(&sr_low)).await.unwrap();
        assert_eq!(store.space_meta().await.unwrap().space_rev, Some(sr_high));

        store.purge_space().await.unwrap();
        assert!(store.is_purged());
        assert!(store.list_repos().await.unwrap().is_empty());
        assert!(store.repo_records(&alice).is_empty());

        // Post-purge write fence rejects concurrent/stale writes.
        let meta = store.space_meta().await.unwrap();
        assert!(matches!(
            store.save_space_meta(&meta).await,
            Err(DaemonError::SpaceDeleted)
        ));
        assert!(matches!(
            store.commit_repo_delta(&alice, &delta, &head).await,
            Err(DaemonError::SpaceDeleted)
        ));
        let snap = VerifiedRepoSnapshot {
            records: vec![rec1_v2],
            rev,
            data: head.data,
        };
        assert!(matches!(
            store.replace_repo_snapshot(&alice, &snap, &head).await,
            Err(DaemonError::SpaceDeleted)
        ));
        assert!(matches!(
            store.remove_repo(&alice, None).await,
            Err(DaemonError::SpaceDeleted)
        ));
        assert!(matches!(
            store.set_writer_status(&alice, WriterStatus::Active).await,
            Err(DaemonError::SpaceDeleted)
        ));
    }
}
