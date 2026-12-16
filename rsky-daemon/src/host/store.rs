//! One space's part of the host's database.

use crate::error::DaemonError;
use crate::host::db::{self, Db};
use crate::host::outbox::{self, Projector};
use crate::store::sqlite::{db_err, status_from_str, status_to_str};
use crate::store::{head_order, HeadOrder, SpaceStore};
use crate::types::{
    CanonicalRecord, Did, RecordOp, RepoHead, SpaceMeta, Tid, VerifiedRepoDelta,
    VerifiedRepoSnapshot, WriterStatus,
};
use async_trait::async_trait;
use chrono::DateTime;
use rsky_space::{LtHash, SpaceId};
use rusqlite::{params, OptionalExtension, Transaction};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::Notify;
use url::Url;

/// A space as one binding of it sees the database. What is written is put in
/// the outbox in the same transaction, so a destination misses nothing that is
/// stored. Once the space is bound anew, this handle no longer writes.
#[derive(Clone)]
pub struct SpaceHandle {
    pub(crate) db: Db,
    pub(crate) id: i64,
    pub(crate) generation: i64,
    pub(crate) space: SpaceId,
    pub(crate) projectors: Arc<[Projector]>,
    pub(crate) written: Arc<Notify>,
}

/// What a write to one space's rows needs.
struct Scope<'a> {
    tx: &'a Transaction<'a>,
    id: i64,
    authority: &'a str,
    projectors: &'a [Projector],
}

impl Scope<'_> {
    fn put(&self, repo: &Did, record: &CanonicalRecord, rev: &str) -> Result<(), DaemonError> {
        let (collection, rkey) = (record.collection.as_str(), record.rkey.as_str());
        self.tx
            .execute(
                "INSERT INTO records (space_id, repo, collection, rkey, cid, cbor)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT (space_id, repo, collection, rkey)
                 DO UPDATE SET cid = excluded.cid, cbor = excluded.cbor",
                params![
                    self.id,
                    repo.as_str(),
                    collection,
                    rkey,
                    record.cid.to_string(),
                    record.cbor.as_ref()
                ],
            )
            .map_err(db_err)?;
        self.enqueue(repo, collection, rkey, rev)
    }

    fn remove(
        &self,
        repo: &Did,
        collection: &str,
        rkey: &str,
        rev: &str,
    ) -> Result<(), DaemonError> {
        self.tx
            .execute(
                "DELETE FROM records
                 WHERE space_id = ?1 AND repo = ?2 AND collection = ?3 AND rkey = ?4",
                params![self.id, repo.as_str(), collection, rkey],
            )
            .map_err(db_err)?;
        self.enqueue(repo, collection, rkey, rev)
    }

    fn enqueue(
        &self,
        repo: &Did,
        collection: &str,
        rkey: &str,
        rev: &str,
    ) -> Result<(), DaemonError> {
        for projector in self.projectors {
            if projector.takes(collection, repo.as_str() == self.authority) {
                let path = (repo.as_str(), collection, rkey);
                outbox::enqueue(self.tx, *projector, self.id, path, rev)?;
            }
        }
        Ok(())
    }

    /// The path and CID of every record held of `repo`.
    fn held(&self, repo: &Did) -> Result<HashMap<(String, String), String>, DaemonError> {
        let mut rows = self
            .tx
            .prepare("SELECT collection, rkey, cid FROM records WHERE space_id = ?1 AND repo = ?2")
            .map_err(db_err)?;
        let rows = rows
            .query_map(params![self.id, repo.as_str()], |row| {
                Ok(((row.get(0)?, row.get(1)?), row.get(2)?))
            })
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    fn stored_rev(&self, repo: &Did) -> Result<Option<Tid>, DaemonError> {
        let rev: Option<Option<String>> = self
            .tx
            .query_row(
                "SELECT rev FROM repo_heads WHERE space_id = ?1 AND repo = ?2",
                params![self.id, repo.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(db_err)?;
        rev.flatten().map(Tid::parse).transpose()
    }

    fn set_head(&self, repo: &Did, head: &RepoHead) -> Result<(), DaemonError> {
        self.tx
            .execute(
                "INSERT INTO repo_heads (space_id, repo, rev, data, lthash_state, status)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT (space_id, repo) DO UPDATE SET rev = excluded.rev,
                 data = excluded.data, lthash_state = excluded.lthash_state,
                 status = excluded.status",
                params![
                    self.id,
                    repo.as_str(),
                    head.rev.as_ref().map(Tid::as_str),
                    head.data.as_slice(),
                    head.lthash_state.as_slice(),
                    status_to_str(head.status)
                ],
            )
            .map_err(db_err)?;
        Ok(())
    }
}

impl SpaceHandle {
    async fn write<T, F>(&self, work: F) -> Result<T, DaemonError>
    where
        T: Send + 'static,
        F: FnOnce(&Scope<'_>) -> Result<T, DaemonError> + Send + 'static,
    {
        let (id, generation) = (self.id, self.generation);
        let (authority, projectors) = (self.space.authority.clone(), self.projectors.clone());
        let done = self
            .db
            .write(move |tx| {
                let (status, bound): (String, i64) = tx
                    .query_row(
                        "SELECT status, generation FROM spaces WHERE id = ?1",
                        [id],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .map_err(db_err)?;
                if bound != generation {
                    return Err(DaemonError::LeaseLost("the space was bound anew".into()));
                }
                if status == "deleted" {
                    return Err(DaemonError::SpaceDeleted);
                }
                work(&Scope {
                    tx,
                    id,
                    authority: &authority,
                    projectors: &projectors,
                })
            })
            .await?;
        self.written.notify_waiters();
        Ok(done)
    }
}

fn blob<const N: usize>(bytes: Vec<u8>) -> Result<[u8; N], DaemonError> {
    bytes
        .try_into()
        .map_err(|_| DaemonError::Store("a repo head of the wrong length".into()))
}

#[async_trait]
impl SpaceStore for SpaceHandle {
    async fn space_meta(&self) -> Result<SpaceMeta, DaemonError> {
        let (id, space) = (self.id, self.space.clone());
        let row: (Option<String>, Option<i64>, Option<String>) = self
            .db
            .read(move |tx| {
                tx.query_row(
                    "SELECT space_rev, last_synced_at, authority_pds FROM spaces WHERE id = ?1",
                    [id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .map_err(db_err)
            })
            .await?;
        Ok(SpaceMeta {
            space,
            space_rev: row.0.map(Tid::parse).transpose()?,
            last_synced_at: row.1.and_then(|at| DateTime::from_timestamp(at, 0)),
            authority_pds: row.2.and_then(|url| Url::parse(&url).ok()),
        })
    }

    async fn save_space_meta(&self, meta: &SpaceMeta) -> Result<(), DaemonError> {
        let meta = meta.clone();
        self.write(move |scope| {
            scope
                .tx
                .execute(
                    "UPDATE spaces SET space_rev = ?2, last_synced_at = ?3, authority_pds = ?4
                     WHERE id = ?1",
                    params![
                        scope.id,
                        meta.space_rev.as_ref().map(Tid::as_str),
                        meta.last_synced_at.map(|at| at.timestamp()),
                        meta.authority_pds.as_ref().map(Url::as_str)
                    ],
                )
                .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn repo_head(&self, repo: &Did) -> Result<Option<RepoHead>, DaemonError> {
        let (id, repo) = (self.id, repo.clone());
        let row: Option<(Option<String>, Vec<u8>, Vec<u8>, String)> = self
            .db
            .read(move |tx| {
                tx.query_row(
                    "SELECT rev, data, lthash_state, status FROM repo_heads
                     WHERE space_id = ?1 AND repo = ?2",
                    params![id, repo.as_str()],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .optional()
                .map_err(db_err)
            })
            .await?;
        row.map(|(rev, data, state, status)| {
            Ok(RepoHead {
                rev: rev.map(Tid::parse).transpose()?,
                data: blob(data)?,
                lthash_state: blob(state)?,
                status: status_from_str(&status)?,
            })
        })
        .transpose()
    }

    async fn commit_repo_delta(
        &self,
        repo: &Did,
        delta: &VerifiedRepoDelta,
        new_head: &RepoHead,
    ) -> Result<(), DaemonError> {
        let (repo, delta, head) = (repo.clone(), delta.clone(), new_head.clone());
        self.write(move |scope| {
            let stored = scope.stored_rev(&repo)?;
            if head_order(stored.as_ref(), &delta.final_rev) == HeadOrder::Stale {
                return Ok(());
            }
            let rev = delta.final_rev.as_str();
            // Without a head to go on from, the changes are all there ever
            // were, and what they do not leave is gone.
            let mut gone = match stored {
                Some(_) => HashMap::new(),
                None => scope.held(&repo)?,
            };
            for op in &delta.ops {
                match op {
                    RecordOp::Create(record) | RecordOp::Update { record, .. } => {
                        let path = (record.collection.to_string(), record.rkey.to_string());
                        if gone.remove(&path) != Some(record.cid.to_string()) {
                            scope.put(&repo, record, rev)?;
                        }
                    }
                    RecordOp::Delete {
                        collection, rkey, ..
                    } => {
                        gone.remove(&(collection.to_string(), rkey.to_string()));
                        scope.remove(&repo, collection.as_str(), rkey.as_str(), rev)?;
                    }
                    RecordOp::Superseded { .. } => {}
                }
            }
            for (collection, rkey) in gone.keys() {
                scope.remove(&repo, collection, rkey, rev)?;
            }
            scope.set_head(&repo, &head)
        })
        .await
    }

    async fn replace_repo_snapshot(
        &self,
        repo: &Did,
        snapshot: &VerifiedRepoSnapshot,
        new_head: &RepoHead,
    ) -> Result<(), DaemonError> {
        let (repo, snapshot, head) = (repo.clone(), snapshot.clone(), new_head.clone());
        self.write(move |scope| {
            if let Some(stored) = scope.stored_rev(&repo)? {
                if head_order(Some(&stored), &snapshot.rev) == HeadOrder::Stale {
                    return Err(DaemonError::StaleSnapshot {
                        snapshot: snapshot.rev.as_str().to_string(),
                        head: stored.as_str().to_string(),
                    });
                }
            }
            let rev = snapshot.rev.as_str();
            let mut gone = scope.held(&repo)?;
            for record in &snapshot.records {
                let path = (record.collection.to_string(), record.rkey.to_string());
                if gone.remove(&path) != Some(record.cid.to_string()) {
                    scope.put(&repo, record, rev)?;
                }
            }
            for (collection, rkey) in gone.keys() {
                scope.remove(&repo, collection, rkey, rev)?;
            }
            scope.set_head(&repo, &head)
        })
        .await
    }

    async fn remove_repo(&self, repo: &Did, space_rev: Option<&Tid>) -> Result<(), DaemonError> {
        let (repo, space_rev) = (repo.clone(), space_rev.cloned());
        self.write(move |scope| {
            let last = scope.stored_rev(&repo)?;
            let rev = last.as_ref().map_or("", Tid::as_str);
            for (collection, rkey) in scope.held(&repo)?.keys() {
                scope.remove(&repo, collection, rkey, rev)?;
            }
            scope
                .tx
                .execute(
                    "DELETE FROM repo_heads WHERE space_id = ?1 AND repo = ?2",
                    params![scope.id, repo.as_str()],
                )
                .map_err(db_err)?;
            if let Some(space_rev) = space_rev {
                scope
                    .tx
                    .execute(
                        "UPDATE spaces SET space_rev = ?2
                         WHERE id = ?1 AND (space_rev IS NULL OR space_rev < ?2)",
                        params![scope.id, space_rev.as_str()],
                    )
                    .map_err(db_err)?;
            }
            Ok(())
        })
        .await
    }

    async fn set_writer_status(&self, repo: &Did, status: WriterStatus) -> Result<(), DaemonError> {
        let repo = repo.clone();
        self.write(move |scope| {
            let changed = scope
                .tx
                .execute(
                    "UPDATE repo_heads SET status = ?3 WHERE space_id = ?1 AND repo = ?2",
                    params![scope.id, repo.as_str(), status_to_str(status)],
                )
                .map_err(db_err)?;
            if changed > 0 {
                return Ok(());
            }
            let empty = LtHash::new();
            let head = RepoHead {
                rev: None,
                data: empty.hash(),
                lthash_state: empty.state_bytes(),
                status,
            };
            scope.set_head(&repo, &head)
        })
        .await
    }

    async fn list_repos(&self) -> Result<Vec<Did>, DaemonError> {
        let id = self.id;
        let repos: Vec<String> = self
            .db
            .read(move |tx| {
                let mut rows = tx
                    .prepare("SELECT repo FROM repo_heads WHERE space_id = ?1 ORDER BY repo")
                    .map_err(db_err)?;
                let rows = rows.query_map([id], |row| row.get(0)).map_err(db_err)?;
                rows.collect::<Result<_, _>>().map_err(db_err)
            })
            .await?;
        repos.into_iter().map(Did::parse).collect()
    }

    async fn purge_space(&self) -> Result<(), DaemonError> {
        match self.write(|scope| db::purge(scope.tx, scope.id)).await {
            Err(DaemonError::SpaceDeleted) => Ok(()),
            done => done,
        }
    }
}
